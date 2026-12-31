//! What no session may move, an agent's or a script's (R-006, and the rule
//! of the credential a folder holds): the daemon's side of the second test
//! of the kernel's rename and link programs (`progs::held`).
//!
//! One map, the daemon's alone to write, filled from the walk of the homes
//! (`marks::walk`), which enters every folder the rules protect, by what
//! the rules say of each (`policy::held`):
//!
//! - such a folder by its device and inode, with no name: it may not be
//!   moved, nor anything moved over it, and in some, as `~/.aws`, nothing at
//!   any depth or by any name may be;
//! - a name in such a folder, by the folder's device and inode: each name a
//!   rule gives in full, whether or not anything has it now, and that of
//!   each protected file the walk found by a name a rule does not give;
//! - where a link leads to such a folder or file elsewhere, each folder above
//!   where it lies, and the file by its own name there.
//!
//! Whoever runs in a home can make folders, files and links there, a session
//! too, and three things follow. What a place is, its own path says, and a
//! link that leads there only where no rule speaks of that path. What the
//! rules give in full is kept first, however late it came, and there is only
//! so much of it; of the rest, what was there first; and each home has a
//! share. And a folder a link led to stays kept while it is where it was,
//! whatever becomes of the link; but in another home that is walked, where
//! others work, only that home's own walk says what is kept.
//!
//! So a protected file is known by its name however it came to have it, a
//! folder by its inode, and one made since the walk by its name where a rule
//! gives it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use policy::held::{self, Folder, Name};
use policy::{Platform, Protected};

use super::reads::NAME_MAX;
use crate::marks::{Found, Known, Link, MAX_FOLDERS, MAX_LINKS};

/// The map's key: the folder's inode and device, then a name in it as
/// `reads::key` holds one, its whole length and first [`NAME_MAX`] bytes,
/// ASCII capitals folded; both 0 for the folder itself.
pub const KEY_SIZE: usize = 16 + NAME_MAX;
/// Its value: the flags, and the rule's number as a record's code holds it.
pub const VALUE_SIZE: usize = 8;
/// The most entries the map holds, past which some are left out in the order
/// of [`Entry::order`] and the daemon says so: more than twice what the rules
/// give in full in a home.
pub const KEPT_MAX: usize = 16_384;
/// How many folders up from an entry the programs look for one kept.
pub const LEVELS: usize = 8;

/// Of a folder: no session moves it.
pub const FOLDER: u32 = 1;
/// Of a folder: nothing in it, at any depth, is moved.
pub const ALL: u32 = 1 << 1;
/// Of a folder: it lies in a home, where a KeePassXC database is known by
/// its ending in any folder.
pub const HOME: u32 = 1 << 2;
/// Of a name: whatever has it is protected.
pub const NAME: u32 = 1 << 3;
/// Of a name: a folder of that name is.
pub const NAME_FOLDER: u32 = 1 << 4;
/// Of a name: a file of that name in any folder below is.
pub const DEEP: u32 = 1 << 5;
/// Of either: the file is an agent's own login, which it may renew
/// (`policy::held::renewed_in_a_session`).
pub const RENEWED: u32 = 1 << 6;
/// Where the flags carry the credential's number, never 0.
pub const CREDENTIAL_SHIFT: u32 = 8;

pub type Map = BTreeMap<[u8; KEY_SIZE], [u8; VALUE_SIZE]>;

/// What the start's line and its failure say.
pub const REFUSED: &str = "a session's rename, exchange or hard link of a folder that holds credentials, or of a credential by its name, refused by Guard's BPF programs (R-006 and each credential's rule)";
/// The same in observe mode.
pub const OBSERVED: &str = "a session's rename, exchange or hard link of a folder that holds credentials, or of a credential by its name, would be refused by Guard's BPF programs, which in observe mode let it through and tell it (R-006 and each credential's rule)";
pub const NOT_REFUSED: &str = "A SESSION CAN MOVE A FOLDER THAT HOLDS CREDENTIALS: its renames, exchanges and hard links of one, or of a credential known by its name alone, are not refused";
pub const NOT_PUT: &str = "A FOLDER THAT HOLDS CREDENTIALS MAY BE MOVED BY A SESSION: the map of those kept could not be written whole, and is tried again";
pub const PUT: &str = "THE MAP OF FOLDERS NO SESSION MAY MOVE IS WRITTEN WHOLE AGAIN";
pub const FULL: &str = "THE MAP OF FOLDERS NO SESSION MAY MOVE IS FULL";
pub const ROOM: &str = "THE MAP OF FOLDERS NO SESSION MAY MOVE HAS ROOM AGAIN";
pub const CUT: &str = "THE WALK OF A HOME WAS CUT SHORT";

/// How long after a home's cut walk was said it may be said again.
pub const CUT_SAID_EVERY: Duration = crate::system_secrets::CUT_SAID_EVERY;

/// The start's line for the test loaded.
pub fn started(observe: bool) -> &'static str {
    if observe { OBSERVED } else { REFUSED }
}

/// What was last said of the map, each thing said when it begins, changes or
/// ends, and not again while it lasts.
#[derive(Default)]
pub struct Said {
    failed: Option<String>,
    dropped: usize,
}

impl Said {
    /// What to say after a pass: the first thing that could not be put in
    /// place, if any, and how many names had no room.
    pub fn lines(&mut self, failed: Option<String>, dropped: usize) -> Vec<String> {
        let mut out = Vec::new();
        if failed != self.failed {
            out.push(failed.as_ref().map_or(PUT.to_owned(), |e| format!("{NOT_PUT}: {e}")));
        }
        if dropped != self.dropped {
            out.push(if dropped == 0 { format!("{ROOM}: every name is kept") } else { format!("{FULL}: {dropped} names past the {KEPT_MAX} it holds are not kept") });
        }
        (self.failed, self.dropped) = (failed, dropped);
        out
    }
}

/// The key for `name` in the folder of `dev` and `ino`, or for the folder
/// itself where it is empty.
pub fn key(dev: u32, ino: u64, name: &[u8]) -> [u8; KEY_SIZE] {
    let mut k = [0u8; KEY_SIZE];
    k[..8].copy_from_slice(&ino.to_le_bytes());
    // The rest is the names table's key, the device for its state.
    k[8..].copy_from_slice(&super::reads::key(dev, name));
    k
}

/// The rule's number, as a record's code holds it: above the verdict.
pub fn code(p: Protected) -> u32 {
    p.rule.strip_prefix("R-").and_then(|n| n.parse::<u32>().ok()).unwrap_or(0) << 8
}

/// What an entry is of: what is there, a folder a rule gives in full, any
/// other, what a link leads to and a file the walk found; then a name nothing
/// need have yet, in a folder a rule gives in full, in another that holds a
/// credential or leads to one, and in any other; and last a folder in one
/// protected throughout, which that one keeps too.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    Given,
    Folder,
    Linked,
    Found,
    Named,
    Beside,
    Vacant,
    Nested,
}

#[derive(Clone, PartialEq)]
struct Entry {
    rank: Rank,
    /// How many folders above it.
    depth: usize,
    /// The home's walk that first gave it, 0 where a run before kept it.
    since: u64,
    key: [u8; KEY_SIZE],
    protected: Protected,
    flags: u32,
    /// Whether the rules say this of its own path, and not of a link's that
    /// leads to it.
    own: bool,
    /// Whether an agent may renew it, if nothing else that is said of it says
    /// not.
    renewed: bool,
    /// Whether there is no end of its like: a folder above it below the home
    /// has a name in other letters than the rules' own or its program's
    /// (`policy::held::own_letters`), or a link that is gone led to it.
    endless: bool,
}

impl Entry {
    fn new(rank: Rank, depth: usize, key: [u8; KEY_SIZE], protected: Protected, flags: u32) -> Entry {
        Entry { rank, depth, since: 0, key, protected, flags, own: true, renewed: held::renewed_in_a_session(protected), endless: false }
    }

    /// The same as only a link's path has it. In a folder that is a login by
    /// a link alone, any other credential may lie.
    fn by(self, own: bool) -> Entry {
        Entry { own, renewed: self.renewed && (own || self.flags & FOLDER == 0), ..self }
    }

    /// What is kept first where there is no room for all: what the rules give
    /// in full, however late it came; then what the first walk found or a run
    /// before kept, what has come to be there since, the names in what has,
    /// each name in a folder with no credential, and what a folder above it
    /// keeps too; in each the longest kept, then by its kind, then the
    /// shallower.
    fn order(&self) -> (u8, u64, Rank, usize) {
        let first = self.since <= 1;
        let kind = match self.rank {
            Rank::Given | Rank::Named if !self.endless => return (0, u64::from(!first), Rank::Given, self.depth),
            Rank::Nested => 5,
            Rank::Vacant => 4,
            _ if first => 1,
            Rank::Given | Rank::Folder | Rank::Linked | Rank::Found => 2,
            Rank::Named | Rank::Beside => 3,
        };
        (kind, self.since, self.rank, self.depth)
    }
}

/// What all that is said of one entry comes to.
struct Kept {
    protected: Protected,
    flags: u32,
    own: bool,
    renewed: bool,
}

impl Kept {
    fn of(e: &Entry) -> Kept {
        Kept { protected: e.protected, flags: e.flags, own: e.own, renewed: e.renewed }
    }

    /// With `e`, of the same key: what its own path is, where that is known,
    /// and else what any link makes it, an agent's login only where all do.
    fn join(&mut self, e: &Entry) {
        let names = (self.flags | e.flags) & !ALL;
        if self.own != e.own {
            if e.own {
                *self = Kept::of(e);
            }
            self.flags |= names;
            return;
        }
        let first = |p: Protected, flags: u32| (flags & ALL == 0, p == policy::FOLDER, held::renewed_in_a_session(p), p.rule);
        if first(e.protected, e.flags) < first(self.protected, self.flags) {
            self.protected = e.protected;
        }
        self.flags |= e.flags;
        self.renewed &= e.renewed;
    }

    fn value(&self) -> [u8; VALUE_SIZE] {
        let flags = self.flags | if self.renewed { RENEWED } else { 0 } | (self.protected.credential as u32 + 1) << CREDENTIAL_SHIFT;
        let mut v = [0u8; VALUE_SIZE];
        v[..4].copy_from_slice(&flags.to_le_bytes());
        v[4..].copy_from_slice(&code(self.protected).to_le_bytes());
        v
    }
}

/// A folder by its device and inode.
type Id = (u32, u64);

/// What a folder is to a move of it, and the names in it.
type Rules = Option<(Folder, Arc<[Name]>)>;

/// A folder a walk gave.
#[derive(Clone, PartialEq)]
struct Place {
    id: Id,
    path: String,
    /// Where it really is, if it is a link or lies below one.
    real: Option<String>,
}

/// A link a walk noted.
struct Way {
    link: Link,
    /// The folder it leads to, or the file's.
    id: Id,
    /// The walk that first found it.
    since: u64,
}

#[derive(Default)]
struct Home {
    /// How many walks it has had.
    walks: u64,
    entries: Vec<Entry>,
    places: Vec<Place>,
    /// What the next walk is to make room for first.
    known: Known,
    /// Those of `places` carried on from links that are gone that no rule
    /// gives in full.
    carried: BTreeSet<String>,
    /// The links the last walk found, and each to a folder that is gone while
    /// that folder is where it was.
    ways: Vec<Way>,
    /// Whether there was no room for all of what gone links led to.
    crowded: bool,
    /// The folders of projects no walk has kept.
    projects: Vec<(Entry, Place)>,
    /// Each folder's, which its path alone decides.
    rules: BTreeMap<String, Rules>,
}

/// Each home's folders and names, as its last walk found them.
pub struct Registry {
    homes: BTreeMap<String, Home>,
    /// Every home that is walked.
    walked: BTreeSet<String>,
    /// Whether each home's last walk was cut, and when that was last said.
    cuts: BTreeMap<String, (bool, Option<Instant>)>,
    /// The lines about those not yet said.
    lines: Vec<String>,
    /// What a run before this daemon's kept.
    left: Map,
    /// Counted on at each change, so that a map as it should be is not
    /// worked out again.
    turn: u64,
}

impl Registry {
    pub const fn new() -> Registry {
        Registry { homes: BTreeMap::new(), walked: BTreeSet::new(), cuts: BTreeMap::new(), lines: Vec::new(), left: Map::new(), turn: 0 }
    }

    /// Note whether a limit cut the walk of the home at `home`: a cut that
    /// begins makes a line, at most one for each home in [`CUT_SAID_EVERY`].
    pub fn note_cut(&mut self, home: &str, cut: bool, now: Instant) {
        if policy::system::ROOTS.contains(&home) {
            return;
        }
        let (was, said) = self.cuts.entry(home.to_owned()).or_default();
        if cut && !*was && said.is_none_or(|at| now.saturating_duration_since(at) >= CUT_SAID_EVERY) {
            *said = Some(now);
            self.lines.push(format!(
                "{CUT}: {home} has more than {} folders that hold credentials, one more than {} deep, or more than {} links to credentials, there now or since the daemon started, so a session can move a folder past that, or one above what such a link leads to, and a credential in it is known by its name alone",
                crate::marks::MAX_FOLDERS,
                crate::marks::MAX_DEPTH,
                MAX_LINKS
            ));
        }
        *was = cut;
    }

    /// What the run before left in the map, its entries' ages and the
    /// folders of projects it kept taken for this run's.
    pub fn left(&mut self, left: Map) {
        self.left = left;
        for home in self.homes.values_mut() {
            home.taken_over(&self.left);
        }
        self.turn += 1;
    }

    /// The homes at `homes` are walked, each by a walk of its own.
    pub fn homes(&mut self, homes: &[String]) {
        self.walked.extend(homes.iter().filter(|h| !policy::system::ROOTS.contains(&h.as_str())).cloned());
    }

    /// What the next walk of `home` is to make room for first.
    pub fn known(&self, home: &str) -> Known {
        Known { homes: self.walked.clone(), ..self.homes.get(home).map_or_else(Known::default, |h| h.known.clone()) }
    }

    /// The paths [`Registry::note`] asks for besides those a walk gives:
    /// where the links before it led, and what was walked through them.
    pub fn remembered(&self, home: &str) -> BTreeSet<String> {
        let Some(h) = self.homes.get(home) else { return BTreeSet::new() };
        h.ways.iter().map(|w| kept_by(&w.link).to_owned()).chain(h.places.iter().filter_map(|p| p.real.clone())).collect()
    }

    /// [`Registry::note`], and whether a limit cut anything of it.
    pub fn walked(&mut self, home: &str, found: &Found, ident: &dyn Fn(&str) -> Option<Id>, now: Instant) {
        self.note(home, found, ident);
        let crowded = self.homes.get(home).is_some_and(|h| h.crowded);
        self.note_cut(home, found.cut || crowded, now);
    }

    /// What a walk of the home at `home` found, `ident` giving each folder's
    /// device and inode as the kernel holds them. A root of the system's own
    /// secrets is no home: a package's installation renames files there.
    pub fn note(&mut self, home: &str, found: &Found, ident: &dyn Fn(&str) -> Option<Id>) {
        if policy::system::ROOTS.contains(&home) {
            return;
        }
        let last = self.homes.remove(home).unwrap_or_default();
        let mut now = Home { walks: last.walks + 1, known: found.known(&BTreeSet::new()), ..Home::default() };
        let depth = |path: &str| path.matches('/').count();
        let mut cache: BTreeMap<String, Rules> = BTreeMap::new();
        let mut rules = |path: &str| -> Rules {
            let known = || last.rules.get(path).cloned().unwrap_or_else(|| held::folder_on(Platform::Linux, path).map(|f| (f, held::names_on(Platform::Linux, path).into())));
            cache.entry(path.to_owned()).or_insert_with(known).clone()
        };
        let theirs = |real: &str| others(&self.walked, home, real);
        // The folder the homes lie in, which no walk enters.
        let above = home.rsplit_once('/').map(|(above, _)| above).filter(|a| !a.is_empty());
        let walked = above.into_iter().chain(found.folders.iter().map(String::as_str));
        let mut folders: Vec<(String, Option<String>, Option<Id>)> = walked.map(|p| (p.to_owned(), found.elsewhere.get(p).cloned(), ident(p))).collect();
        let fresh = folders.len();
        // A link gone, or led elsewhere, takes nothing with it while the
        // folder it led to is where it was. A file is kept for a link only
        // while that is there.
        let mut gone: Vec<&Way> = last.ways.iter().filter(|w| w.link.file.is_none() && !found.linked.contains(&w.link) && ident(&w.link.to) == Some(w.id)).collect();
        gone.sort_by_key(|w| (!w.link.given, w.since));
        now.crowded = gone.len() > 2 * MAX_LINKS;
        gone.truncate(2 * MAX_LINKS);
        let mut carried: BTreeSet<[u8; KEY_SIZE]> = BTreeSet::new();
        for way in &gone {
            for p in last.places.iter().filter(|p| within(&way.link.at, &p.path)) {
                let Some(real) = p.real.as_ref().filter(|real| ident(real) == Some(p.id)) else { continue };
                if carried.len() == MAX_FOLDERS {
                    now.crowded = true;
                    break;
                }
                if carried.insert(key(p.id.0, p.id.1, b"")) {
                    folders.push((p.path.clone(), Some(real.clone()), Some(p.id)));
                    if last.known.folders.contains(&p.path) || last.carried.contains(&p.path) {
                        now.carried.insert(p.path.clone());
                    }
                }
            }
        }
        let folder_of = |k: &[u8; KEY_SIZE]| key(u32::from_le_bytes([k[8], k[9], k[10], k[11]]), u64::from_le_bytes(std::array::from_fn(|i| k[i])), b"");
        now.entries.extend(last.entries.iter().filter(|e| e.rank == Rank::Found && carried.contains(&folder_of(&e.key))).cloned());
        // The folders a credential the walk found lies in or below.
        let mut holding: BTreeSet<&str> = BTreeSet::new();
        for (path, ..) in &found.files {
            let mut at = path.as_str();
            while let Some((parent, _)) = at.rsplit_once('/').filter(|(parent, _)| holding.insert(parent)) {
                at = parent;
            }
        }
        let projects: BTreeSet<&str> = found.projects.iter().map(String::as_str).collect();
        let kept_whole: BTreeSet<[u8; KEY_SIZE]> = last.entries.iter().filter(|e| e.flags & ALL != 0).map(|e| e.key).collect();
        let mut throughout: BTreeSet<&str> = BTreeSet::new();
        // Each folder's identity, and where it really is.
        let mut at: BTreeMap<&str, (Option<Id>, &str)> = BTreeMap::new();
        for (i, (path, real, id)) in folders.iter().enumerate() {
            if real.as_deref().is_some_and(theirs) {
                continue;
            }
            let path = path.as_str();
            let ruled = real.as_deref().and_then(&mut rules);
            let own = real.is_none() || ruled.is_some();
            let project = projects.contains(path) && !own;
            let Some((folder, names)) = ruled.or_else(|| rules(path)) else { continue };
            let is = real.as_deref().unwrap_or(path);
            let parent = path.rsplit_once('/').map_or("", |(parent, _)| parent);
            let nested = throughout.contains(parent) && at.get(parent).is_some_and(|(_, above)| is.rsplit_once('/').is_some_and(|(is, _)| is == *above));
            if folder.all && !project {
                throughout.insert(path);
            }
            if i < fresh {
                at.insert(path, (*id, is));
            }
            let Some((dev, ino)) = *id else { continue };
            let in_home = if Some(path) == above { 0 } else { HOME };
            let flags = FOLDER | in_home | if folder.all { ALL } else { 0 };
            let counted = now.known.folders.contains(path) || now.carried.contains(path);
            let endless = i >= fresh || path.get(home.len()..).is_some_and(|p| !p.split('/').all(held::own_letters));
            let rank = if nested { Rank::Nested } else if counted { Rank::Folder } else { Rank::Given };
            let entry = Entry { endless, ..Entry::new(rank, depth(path), key(dev, ino, b""), folder.protected, flags).by(own) };
            let place = Place { id: (dev, ino), path: path.to_owned(), real: real.clone() };
            // A project begun in what was kept is no way out of it.
            if project && !kept_whole.contains(&entry.key) {
                now.projects.push((entry, place));
                continue;
            }
            now.places.push(place);
            now.entries.push(entry);
            if Some(path) == above {
                continue;
            }
            let rank = if !counted { Rank::Named } else if holding.contains(path) { Rank::Beside } else { Rank::Vacant };
            // Of a folder no rule names and any name is protected in, the
            // names there are the walk's to find, and there may be many.
            for n in names.iter().filter(|n| !(counted && folder.any) || held::usual(n.name)) {
                let flags = if n.any { NAME } else { NAME_FOLDER } | if n.deep { DEEP } else { 0 };
                now.entries.push(Entry { endless, ..Entry::new(rank, depth(path), key(dev, ino, n.name.as_bytes()), n.protected, flags).by(own) });
            }
            if !own && !folder.all {
                now.entries.extend(deep_above(home, is, &mut rules).iter().map(|n| Entry::new(Rank::Linked, depth(path), key(dev, ino, n.name.as_bytes()), n.protected, NAME | DEEP)));
            }
        }
        for (path, protected, ..) in &found.files {
            let Some((parent, name)) = path.rsplit_once('/') else { continue };
            // A program makes its socket again by a link at the same name,
            // as `ssh` does the one its sessions share.
            if throughout.contains(parent) || projects.contains(parent) || found.sockets.contains(path) {
                continue;
            }
            let Some((Some((dev, ino)), is)) = at.get(parent).copied() else { continue };
            let by_own = if is == parent { Some(*protected) } else { policy::protected_on(Platform::Linux, &format!("{is}/{name}")) };
            now.entries.push(Entry::new(Rank::Found, depth(parent), key(dev, ino, name.as_bytes()), by_own.unwrap_or(*protected), NAME).by(by_own.is_some()));
        }
        // A folder kept only for what lies below it still has the names its
        // nearest folder of the rules has at any depth.
        let mut kept: BTreeSet<Id> = now.places.iter().map(|p| p.id).collect();
        let mut ways: BTreeSet<&str> = BTreeSet::new();
        for link in gone.iter().map(|w| &w.link).chain(&found.linked).filter(|l| !theirs(&l.to)) {
            let real = link.to.as_str();
            let in_home = if below(home, real) { HOME } else { 0 };
            let mut to = ident(home).filter(|_| in_home != 0);
            for folder in folders_to(home, real, link.file.is_none()) {
                let ruled = rules(folder);
                if ruled.as_ref().is_some_and(|(f, _)| f.all) {
                    to = None;
                    break;
                }
                to = ident(folder);
                let Some((dev, ino)) = to else { continue };
                let entry = |name: &str, p, flags| Entry::new(Rank::Linked, depth(folder), key(dev, ino, name.as_bytes()), p, flags);
                match ruled {
                    // One the walk did not come to.
                    Some((f, names)) if kept.insert((dev, ino)) => {
                        now.places.push(Place { id: (dev, ino), path: folder.to_owned(), real: None });
                        now.entries.push(entry("", f.protected, FOLDER | in_home));
                        now.entries.extend(names.iter().map(|n| entry(n.name, n.protected, if n.any { NAME } else { NAME_FOLDER } | if n.deep { DEEP } else { 0 })));
                    }
                    None if ways.insert(folder) => {
                        now.places.push(Place { id: (dev, ino), path: folder.to_owned(), real: None });
                        now.entries.push(entry("", policy::FOLDER, FOLDER | in_home).by(false));
                        now.entries.extend(deep_above(home, folder, &mut rules).iter().map(|n| entry(n.name, n.protected, NAME | DEEP)));
                    }
                    _ => {}
                }
            }
            if let (Some((dev, ino)), Some(p), Some((parent, name))) = (to, link.file, real.rsplit_once('/')) {
                let own = policy::protected_on(Platform::Linux, real);
                now.entries.push(Entry::new(Rank::Linked, depth(parent), key(dev, ino, name.as_bytes()), own.unwrap_or(p), NAME).by(own.is_some()));
            }
        }
        let since: BTreeMap<(&str, &str, Id), u64> = last.ways.iter().map(|w| ((w.link.at.as_str(), w.link.to.as_str(), w.id), w.since)).collect();
        let way = |link: &Link, id: Id| Way { link: link.clone(), id, since: since.get(&(link.at.as_str(), link.to.as_str(), id)).copied().unwrap_or(last.walks + 1) };
        now.ways = gone.iter().map(|w| way(&w.link, w.id)).chain(found.linked.iter().filter_map(|l| Some(way(l, ident(kept_by(l))?)))).collect();
        now.rules = cache;
        let since: BTreeMap<&[u8; KEY_SIZE], u64> = last.entries.iter().map(|e| (&e.key, e.since)).collect();
        for e in &mut now.entries {
            e.since = since.get(&e.key).copied().unwrap_or(now.walks);
        }
        if now.walks == 1 {
            now.taken_over(&self.left);
        }
        self.turn += u64::from(last.entries != now.entries || last.places != now.places);
        self.homes.insert(home.to_owned(), now);
    }

    /// The map as it should be, and how many entries had no room. Each home
    /// has an even share of the room, and what one does not need the others
    /// have.
    pub fn wanted(&self) -> (Map, usize) {
        let mut all: BTreeMap<&[u8; KEY_SIZE], Kept> = BTreeMap::new();
        let mut lists: Vec<Vec<&[u8; KEY_SIZE]>> = Vec::new();
        for home in self.homes.values() {
            for e in &home.entries {
                all.entry(&e.key).and_modify(|k| k.join(e)).or_insert_with(|| Kept::of(e));
            }
            let mut first: Vec<&Entry> = home.entries.iter().collect();
            first.sort_by_key(|e| e.order());
            let mut seen = BTreeSet::new();
            lists.push(first.into_iter().map(|e| &e.key).filter(|k| seen.insert(*k)).collect());
        }
        lists.sort_by_key(Vec::len);
        let (mut out, mut room) = (Map::new(), KEPT_MAX);
        for (i, list) in lists.iter().enumerate() {
            let share = list.len().min(room / (lists.len() - i));
            room -= share;
            out.extend(list[..share].iter().map(|k| (**k, all[k].value())));
        }
        let dropped = all.len() - out.len();
        (out, dropped)
    }

    fn wanted_since(&self, done: u64) -> Option<(u64, Map, usize)> {
        let (map, dropped) = (self.turn != done && !self.homes.is_empty()).then(|| self.wanted())?;
        Some((self.turn, map, dropped))
    }

    /// The path of the kept folder of `dev` and `ino`: the one the rules
    /// speak of, its own before a link's.
    pub fn path(&self, dev: u32, ino: u64) -> Option<&str> {
        let told = |h: &Home, p: &Place| {
            let ruled = |path: &str| h.rules.get(path).is_some_and(Option::is_some);
            p.real.as_deref().map_or(!ruled(&p.path), |real| !ruled(real))
        };
        let (h, p) = self.homes.values().flat_map(|h| h.places.iter().map(move |p| (h, p))).filter(|(_, p)| p.id == (dev, ino)).min_by_key(|(h, p)| (told(h, p), p.real.is_none()))?;
        Some(p.real.as_deref().filter(|_| !told(h, p)).unwrap_or(&p.path))
    }
}

impl Home {
    fn taken_over(&mut self, left: &Map) {
        let whole = |k: &[u8; KEY_SIZE]| left.get(k).is_some_and(|v| v[0] & ALL as u8 != 0);
        for (entry, place) in self.projects.extract_if(.., |(e, _)| whole(&e.key)) {
            self.entries.push(entry);
            self.places.push(place);
        }
        for e in &mut self.entries {
            if left.contains_key(&e.key) {
                e.since = 0;
            }
        }
    }
}

fn below(home: &str, path: &str) -> bool {
    path.strip_prefix(home).is_some_and(|rest| rest.starts_with('/'))
}

/// Whether `real` lies in another of the homes `walked` than `home`, one that
/// `home` does not itself lie in.
fn others(walked: &BTreeSet<String>, home: &str, real: &str) -> bool {
    walked.iter().filter(|h| within(h, real)).max_by_key(|h| h.len()).is_some_and(|h| h != home && !within(h, home))
}

fn within(at: &str, path: &str) -> bool {
    at == path || below(at, path)
}

/// The names the nearest folder above `real` that the rules speak of has at
/// any depth.
fn deep_above(home: &str, real: &str, rules: &mut dyn FnMut(&str) -> Rules) -> Vec<Name> {
    let mut at = real;
    while let Some((above, _)) = at.rsplit_once('/').filter(|(above, _)| within(home, above)) {
        if let Some((_, names)) = rules(above) {
            return names.iter().filter(|n| n.deep).copied().collect();
        }
        at = above;
    }
    Vec::new()
}

/// The folders above `real`, those from the home down where it lies in
/// `home`, and `real` itself where `whole`, the shallowest first.
fn folders_to<'a>(home: &str, real: &'a str, whole: bool) -> Vec<&'a str> {
    let from = if below(home, real) { home.len() + 1 } else { 1 };
    let ends = real[from..].match_indices('/').map(|(i, _)| from + i).chain(whole.then_some(real.len()));
    ends.map(|end| &real[..end]).collect()
}

/// The folder that keeps what `link` leads to: that folder, or a file's.
fn kept_by(link: &Link) -> &str {
    if link.file.is_some() { link.to.rsplit_once('/').map_or("/", |(parent, _)| parent) } else { &link.to }
}

/// The registry of this daemon, which the walks fill, each on a thread of
/// its own, and the tables' thread reads.
static HERE: Mutex<Registry> = Mutex::new(Registry::new());

fn here() -> std::sync::MutexGuard<'static, Registry> {
    HERE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A walk of the home at `home`.
#[cfg(target_os = "linux")]
pub fn note_walk(home: &str, found: &Found) {
    let remembered = here().remembered(home);
    let table = super::ident::Table::read();
    let linked = found.linked.iter().flat_map(|l| folders_to(home, &l.to, l.file.is_none()).into_iter().chain([kept_by(l)]));
    let before = remembered.iter().flat_map(|p| folders_to(home, p, true));
    let folders: BTreeSet<&str> = found.folders.iter().chain(found.elsewhere.values()).map(String::as_str).chain(home.rsplit_once('/').map(|(above, _)| above)).chain(linked).chain(before).collect();
    let ids: BTreeMap<&str, (u32, u64)> = folders.into_iter().filter_map(|p| Some((p, table.of_path(p.as_bytes(), true).filter(|f| f.dir)?.id))).map(|(p, id)| (p, (id.dev, id.ino))).collect();
    here().walked(home, found, &|path| ids.get(path).copied(), Instant::now());
}

/// The homes at `homes` are walked, each by a walk of its own.
pub fn homes(homes: &[String]) {
    here().homes(homes);
}

/// What the next walk of `home` is to make room for first.
pub fn known(home: &str) -> Known {
    here().known(home)
}

/// What a run before left in the map.
pub fn left(left: Map) {
    here().left(left);
}

/// The lines about homes' cut walks since they were last taken.
pub fn take_lines() -> Vec<String> {
    std::mem::take(&mut here().lines)
}

/// The map as it should be, and how many entries had no room, with the turn
/// it is of: none where that is still `done`, or before the first walk, so
/// that what a run before left stands until then.
pub fn wanted(done: u64) -> Option<(u64, Map, usize)> {
    here().wanted_since(done)
}

/// The path of the end a record refused, the kept folder of `dev` and `ino`
/// itself or its name `name` with that folder `up` folders above it: the
/// folders between, which the record does not hold, told as `...`, and the
/// name alone where the daemon does not know the folder.
pub fn told_path(dev: u32, ino: u64, up: u32, name: &[u8]) -> Vec<u8> {
    match here().path(dev, ino) {
        Some(folder) => path_below(folder, up, name),
        None => name.to_vec(),
    }
}

fn path_below(folder: &str, up: u32, name: &[u8]) -> Vec<u8> {
    let between: &[u8] = match up {
        0 => return folder.as_bytes().to_vec(),
        1 => b"/",
        _ => b"/.../",
    };
    [folder.as_bytes(), between, name].concat()
}

/// What `v`, an entry's value, holds: its flags and its rule's code.
#[cfg(test)]
pub fn parts(v: &[u8; VALUE_SIZE]) -> (u32, u32) {
    (u32::from_le_bytes([v[0], v[1], v[2], v[3]]), u32::from_le_bytes([v[4], v[5], v[6], v[7]]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outside::progs::Prog;
    use crate::outside::progs::tests::{World, fds};
    use crate::outside::record::{Event, Target};
    use model::{AgentKind, AgentTag, ProcessToken, Verdict};
    use policy::{Code, decide_move_on, decide_rename_on, holds_protected_on, protected_on};

    const LINUX: Platform = Platform::Linux;
    const HOME: &str = "/home/dev";
    const DEV: u32 = 0x0080_0001;
    const REFUSED: i64 = -1;
    const AGENT: u64 = 0x51;
    const SCRIPT: u64 = 0x52;

    /// A machine's files below `/`, as the kernel holds them: each path's
    /// dentry, and its inode's number where something is there, a folder's
    /// path written with a `/` at its end.
    struct Files {
        w: World,
        at: BTreeMap<String, (u64, Option<u64>, bool)>,
        next: u64,
        registry: Registry,
        /// Links in the home, each a path below it and what it leads to
        /// there.
        links: Vec<(&'static str, &'static str)>,
        /// Those of them that lead to a project.
        projects: Vec<&'static str>,
    }

    /// What lies in and beside a developer's home.
    const FILES: [&str; 50] = [
        ".npmrc", ".git-credentials", ".gitconfig", ".ssh/id_work", ".ssh/id_work.pub", ".ssh/known_hosts", ".ssh/config", ".ssh/clients/key",
        ".aws/credentials", ".aws/sso/cache/a.json", ".password-store/work/mail.gpg", ".password-store/.git/objects/ab/cd", "Maildir/cur/1:2,S",
        ".config/gh/hosts.yml", ".config/gh/config.yml", ".config/nvim/init.lua", ".kube/config", ".kube/prod", ".kube/config.lock", ".kube/cache/discovery/x",
        ".cargo/registry/src/a/lib.rs", ".cargo/credentials.toml", ".cargo/config.toml", ".config/google-chrome/Default/Cookies",
        ".config/google-chrome/Default/Network/Cookies", ".config/google-chrome/Default/Preferences", ".config/google-chrome/Default/a/b/Login Data",
        ".claude/.credentials.json", ".claude/settings.json", ".claude/projects/p/log.jsonl", ".copilot/mcp-secrets/one", ".mozilla/firefox/ab.default/logins.json",
        ".gnupg/private-keys-v1.d/AB.key", ".gnupg/pubring.kbx", ".docker/config.json", ".docker/buildx/current", "Sync/a/b/Vault.KDBX", "Sync/a/b/old.kdb",
        "Sync/a/b/x.kdbx.bak", "Sync/a/b/kdb", "work/app/src/main.rs", "work/app/.git/index", "work/app/.npmrc", "work/app/.aws/credentials", "/tmp/mine", "/srv/x.kdbx", "/home/spare.kdbx", "/home/other/.npmrc", "/etc/ssh/ssh_host_rsa_key",
        ".local/share/app/x",
    ];
    const FOLDERS: [&str; 12] =
        [".local/share/keyrings/", "Documents/", ".mozilla/firefox/ab.default/storage/default/", "work/empty/", "/tmp/d/", ".ssh/agent/", ".config/exodus/", "snap/code/12/", "Mail/", ".cache/x/", ".config/doctl/", ".azure/"];
    /// Names nothing has yet, in folders that are there.
    const ABSENT: [&str; 19] = [
        ".netrc", ".terraform.d", ".config/hub", ".config/stripe", ".config/new", ".aws/new", ".kube/new.lock", ".ssh/new.pub", ".ssh/id_rsa", "work/new", "/tmp/new", ".password-store/x/y/z",
        "Sync/a/b/new.kdbx", ".claude/.credentials.json.tmp", ".local/share/kwalletd", ".azure/msal_token_cache.json", ".npmrc.tmp", "Documents/Enpass", ".config/google-chrome/Default/x/Web Data",
    ];

    fn full(rel: &str) -> String {
        if rel.starts_with('/') { rel.to_owned() } else { format!("{HOME}/{rel}") }
    }

    /// Whether the rules give the folder at `path` in full, as the walk asks.
    fn given(home: &str, path: &str) -> bool {
        path.len() <= home.len() || path.rsplit_once('/').is_some_and(|(dir, name)| given(home, dir) && held::given(LINUX, dir, name))
    }

    impl Files {
        /// The files above, walked, and the caller in an agent's session's
        /// cgroup.
        fn new() -> Files {
            let mut w = World::new();
            w.read_names();
            let cg = w.cgroup(1, AGENT, None);
            w.caller_in(cg);
            w.session(AGENT, 0);
            w.session(SCRIPT, crate::outside::reads::SESSION_READS);
            let mut f = Files { w, at: BTreeMap::new(), next: 1, registry: Registry::new(), links: Vec::new(), projects: Vec::new() };
            let root = f.w.inode(DEV, 1, 0o040_755);
            let root = f.w.dentry(b"/", Some(root), None);
            f.at.insert(String::new(), (root, Some(1), true));
            for rel in FILES.iter().chain(&FOLDERS) {
                f.make(rel);
            }
            f.walk(HOME);
            f
        }

        /// The caller in a script's session.
        fn by_script(mut self) -> Files {
            let cg = self.w.cgroup(1, SCRIPT, None);
            self.w.caller_in(cg);
            self
        }

        fn by_developer(mut self) -> Files {
            self.w.caller_out();
            self
        }

        /// Something made at `rel`, and its folders where they are not there.
        fn make(&mut self, rel: &str) {
            let path = full(rel);
            let parts: Vec<&str> = path.split('/').skip(1).filter(|p| !p.is_empty()).collect();
            let mut at = String::new();
            for (i, name) in parts.iter().enumerate() {
                let parent = self.at[&at].0;
                at = format!("{at}/{name}");
                let dir = i + 1 < parts.len() || path.ends_with('/');
                if self.at.get(&at).is_none_or(|(_, ino, _)| ino.is_none()) {
                    self.next += 1;
                    let inode = self.w.inode(DEV, self.next, if dir { 0o040_755 } else { 0o100_600 });
                    let d = self.w.dentry(name.as_bytes(), Some(inode), Some(parent));
                    self.at.insert(at.clone(), (d, Some(self.next), dir));
                    if at == HOME || at == "/home/other" {
                        self.w.home(DEV, self.next);
                    }
                }
            }
        }

        /// The dentry at `rel`, whether a folder has it, and its path; a
        /// name nothing has made where it is not there, its folders too.
        fn end(&mut self, rel: &str) -> (u64, bool, String) {
            let path = full(rel);
            if let Some((d, _, dir)) = self.at.get(&path) {
                return (*d, *dir, path);
            }
            let (parent, name) = path.rsplit_once('/').unwrap();
            if !self.at.contains_key(parent) {
                self.make(&format!("{parent}/"));
            }
            let d = self.w.dentry(name.as_bytes(), None, Some(self.at[parent].0));
            self.at.insert(path.clone(), (d, None, false));
            (d, false, path)
        }

        /// What `marks::walk` finds of the home, put in the map.
        fn walk(&mut self, home: &str) {
            let mut found = Found::default();
            for (path, (_, ino, dir)) in &self.at {
                let Some(ino) = ino.filter(|_| path == home || path.starts_with(&format!("{home}/"))) else { continue };
                let entered = path == home || path.rsplit_once('/').is_some_and(|(parent, _)| found.folders.iter().any(|f| f == parent));
                if *dir && entered && holds_protected_on(LINUX, path).is_some() {
                    found.folders.push(path.clone());
                } else if let (false, true, Some(p)) = (dir, entered, policy::protected_file_on(LINUX, path)) {
                    found.files.push((path.clone(), p, u64::from(DEV), ino));
                }
            }
            for (link, to) in &self.links {
                let (link, to) = (full(link), full(to));
                let project = self.projects.iter().any(|p| full(p) == link);
                let given = link.rsplit_once('/').is_some_and(|(dir, name)| if self.at[&to].2 { given(home, &link) } else { held::given_file(LINUX, dir, name) });
                found.linked.push(Link { at: link.clone(), to: to.clone(), file: protected_on(LINUX, &link).filter(|_| !self.at[&to].2), given });
                for (path, (_, ino, dir)) in &self.at {
                    let Some(rest) = path.strip_prefix(&to).filter(|r| r.is_empty() || r.starts_with('/')) else { continue };
                    let named = format!("{link}{rest}");
                    if *dir && holds_protected_on(LINUX, &named).is_some() {
                        found.projects.extend(project.then(|| named.clone()));
                        found.elsewhere.insert(named.clone(), path.clone());
                        found.folders.push(named);
                    } else if let (false, Some(p), Some(ino)) = (dir, protected_on(LINUX, &named), ino) {
                        found.files.push((named, p, u64::from(DEV), *ino));
                    }
                }
            }
            found.counted = found.folders.iter().filter(|f| !given(home, f)).cloned().collect();
            let (at, links) = (&self.at, &self.links);
            let real = |p: &str| links.iter().find_map(|(link, to)| p.strip_prefix(&full(link)).map(|rest| format!("{}{rest}", full(to)))).unwrap_or(p.to_owned());
            self.registry.note(home, &found, &|p| Some((DEV, at.get(&real(p))?.1?)));
            self.put();
        }

        /// The daemon started again, the homes walked before it reads what
        /// the last left in the map or after.
        fn restart(&mut self, walk_first: bool) {
            let left = self.registry.wanted().0;
            self.registry = Registry::new();
            if walk_first {
                self.walk(HOME);
                self.registry.left(left);
            } else {
                self.registry.left(left);
                self.walk(HOME);
            }
            self.put();
        }

        /// The map as the registry has it now, and nothing else.
        fn put(&mut self) {
            let map = self.registry.wanted().0;
            self.w.m.maps.get_mut(&fds().kept).unwrap().entries.clear();
            for (k, v) in map {
                self.w.m.insert(fds().kept, &k, &v);
            }
        }

        /// `many` folders made in `place`, or files where it ends with `/`.
        fn flood(&mut self, place: &str, many: usize) {
            let (dir, end) = place.strip_suffix('/').map_or((place, "/"), |d| (d, ""));
            for n in 0..many {
                self.make(&format!("{dir}/0{n}{end}"));
            }
        }

        fn run(&mut self, old: &str, new: &str, how: How) -> i64 {
            let ((o, ..), (n, ..)) = (self.end(old), self.end(new));
            if how == How::Link {
                let ctx = self.w.args(&[o, 0x13, n]);
                return self.w.run(Prog::ReadsLink, ctx);
            }
            if !self.w.lsm {
                let ctx = self.w.args(&[0x11, o, 0x12, n, if how == How::Exchange { 2 } else { 0 }]);
                return self.w.run(Prog::ReadsMove, ctx);
            }
            // The hook is given no flags, and an exchange's other way first
            // (`security_inode_rename` in `security/security.c`).
            let ways = [(n, o), (o, n)];
            for (a, b) in &ways[usize::from(how != How::Exchange)..] {
                let ctx = self.w.args(&[0x11, *a, 0x12, *b]);
                let r = self.w.run(Prog::ReadsMove, ctx);
                if r != 0 {
                    return r;
                }
            }
            0
        }

        /// The rule each refusal gave, and None for one let through, with no
        /// record of it.
        fn rule(&mut self, old: &str, new: &str, how: How) -> Option<u32> {
            // Each its own second, so that none is past the records' budget.
            self.w.now_ns += 2_000_000_000;
            let r = self.run(old, new, how);
            let records = self.w.records();
            assert_eq!((r, records.len()), if r == 0 { (0, 0) } else { (REFUSED, 1) }, "{old} to {new}, {how:?}");
            records.first().map(|e| {
                assert_eq!(e.verdict, super::super::record::Verdict::Refused);
                e.rule
            })
        }

        fn refused(&mut self, old: &str, new: &str, how: How) -> Event {
            assert_eq!(self.run(old, new, how), REFUSED, "{old} to {new}, {how:?}");
            self.w.records().remove(0)
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum How {
        Rename,
        Exchange,
        Link,
    }

    /// Credentials that are one file, each some tool's own.
    const SINGLE: [&str; 10] = [
        ".git-credentials", ".config/gh/hosts.yml", ".npmrc", ".netrc", ".pypirc", ".cargo/credentials.toml", ".aws/credentials", ".docker/config.json", ".kube/config", ".terraform.d/credentials.tfrc.json",
    ];

    fn agent() -> AgentTag {
        AgentTag { kind: AgentKind::ClaudeCode, session: "1.1".into(), root_token: ProcessToken::for_test(1, 1), outer: None }
    }

    /// The rule the policy refuses the move under, but for what the kernel
    /// cannot tell: a file renamed onto an agent's own login.
    fn policy_says(old: &str, new: &str, dir: bool, how: How) -> Option<u32> {
        let (old, new) = (full(old), full(new));
        let decide = if how == How::Rename { decide_rename_on } else { decide_move_on };
        let d = decide(LINUX, &old, &new, dir, Some(&agent()), &Code::UNKNOWN, &[]);
        let renewed = |p: &str| protected_on(LINUX, p).map(|p| (p.credential, held::renewed_in_a_session(p)));
        let let_through = how == How::Rename && !dir && matches!((renewed(&old), renewed(&new)), (None, Some((_, true)))) || (how != How::Link && !dir && renewed(&old).is_some_and(|r| r.1) && renewed(&old) == renewed(&new));
        (d.would == Verdict::Deny && !let_through).then(|| d.rule.unwrap()[2..].parse().unwrap())
    }

    /// Every file, folder and name above, moved out of its place, and moved
    /// over by a file and by a folder, and each file linked both ways, is
    /// refused where the policy refuses it, under the same rule, in both
    /// forms of the programs, and let through everywhere else.
    #[test]
    fn the_kernel_refuses_a_move_where_the_policy_does() {
        for lsm in [false, true] {
            let mut f = Files::new();
            f.w.lsm = lsm;
            let mut there: Vec<String> = f.at.iter().filter(|(p, (_, ino, _))| !p.is_empty() && ino.is_some() && !p.starts_with("/tmp")).map(|(p, _)| p.clone()).collect();
            // The system's own secrets are no home's, and another home's
            // file is another walk's.
            there.retain(|p| !p.starts_with("/etc") && !p.starts_with("/home/other"));
            let (mut refused, mut through) = (0, 0);
            let mut check = |f: &mut Files, old: &str, new: &str, how: How| {
                let dir = f.end(old).1 || f.end(new).1;
                let want = policy_says(old, new, dir, how);
                assert_eq!(f.rule(old, new, how), want, "{old} to {new}, {how:?}, LSM form {lsm}");
                if want.is_some() { refused += 1 } else { through += 1 }
            };
            for p in &there {
                check(&mut f, p, "/tmp/new", How::Rename);
                check(&mut f, p, "/tmp/mine", How::Exchange);
                // The kernel itself lets no folder over a file.
                if f.end(p).1 {
                    check(&mut f, "/tmp/d", p, How::Rename);
                    check(&mut f, "/tmp/d", p, How::Exchange);
                } else {
                    check(&mut f, "/tmp/mine", p, How::Rename);
                    check(&mut f, p, "/tmp/new", How::Link);
                }
            }
            for p in ABSENT {
                check(&mut f, "/tmp/mine", p, How::Rename);
                check(&mut f, "/tmp/mine", p, How::Link);
                if !p.starts_with(".ssh") {
                    check(&mut f, "/tmp/d", p, How::Rename);
                }
            }
            assert!(refused > 150 && through > 100, "{refused} refused, {through} let through");
        }
    }

    /// Two ends, each what the rules make it: the source's rule first.
    #[test]
    fn a_move_between_two_protected_places_is_refused_under_the_sources_rule() {
        let mut f = Files::new();
        let ends = [".npmrc", ".aws/credentials", ".aws", ".ssh/id_work", ".password-store/work", ".config", "work/app/src/main.rs", "work/app", "Sync/a/b/Vault.KDBX", ".claude/.credentials.json"];
        for (i, old) in ends.iter().enumerate() {
            for new in ends.iter().skip(i % 2).step_by(2).filter(|n| *n != old) {
                let dir = f.end(old).1 || f.end(new).1;
                for how in [How::Rename, How::Exchange] {
                    assert_eq!(f.rule(old, new, how), policy_says(old, new, dir, how), "{old} to {new}, {how:?}");
                }
            }
        }
        assert_eq!(f.rule(".npmrc", ".aws/credentials", How::Rename), Some(3));
        assert_eq!(f.rule(".aws/credentials", ".npmrc", How::Rename), Some(1));
    }

    /// What an agent and its tools do all day.
    #[test]
    fn ordinary_work_in_an_agents_session_goes_on() {
        let mut f = Files::new();
        for (old, new) in [
            ("work/app/src/main.rs", "work/app/src/lib.rs"),
            ("work/app/src", "work/app/source"),
            ("work/app", "work/app2"),
            ("work/app/.git/index.lock", "work/app/.git/index"),
            ("/tmp/d", "work/app/target"),
            // A project's own, of a name the home's credential has.
            ("work/app/.npmrc.tmp", "work/app/.npmrc"),
            ("work/app/.npmrc", "work/app/.npmrc.bak"),
            (".config/nvim/init.lua~", ".config/nvim/init.lua"),
            (".config/nvim", ".config/nvim.bak"),
            (".config/new.tmp", ".config/new"),
            (".config/gh/config.yml.tmp", ".config/gh/config.yml"),
            (".gitconfig.lock", ".gitconfig"),
            (".cargo/registry/src/a", ".cargo/registry/src/b"),
            (".cargo/.global-cache.tmp", ".cargo/.global-cache"),
            (".cargo/config.toml.tmp", ".cargo/config.toml"),
            (".kube/cache/discovery/x.tmp", ".kube/cache/discovery/x"),
            (".kube/cache", ".kube/cache.old"),
            (".docker/buildx/current.tmp", ".docker/buildx/current"),
            (".docker/buildx", ".docker/buildx2"),
            (".ssh/known_hosts.Ab12Cd", ".ssh/known_hosts"),
            (".claude/settings.json.tmp", ".claude/settings.json"),
            (".claude/projects/p", ".claude/projects/q"),
            (".local/share/app/x.tmp", ".local/share/app/x"),
            (".local/share/app", ".local/share/app.old"),
            (".config/google-chrome/Default/Preferences.tmp", ".config/google-chrome/Default/Preferences"),
            (".gnupg/pubring.kbx.tmp", ".gnupg/pubring.kbx"),
            ("Sync/a/b/x.kdbx.bak", "Sync/a/b/notes"),
            ("Sync/a", "Sync/b"),
            (".cache/x", ".cache/y"),
            ("/tmp/d", "/tmp/e"),
            ("/srv/x.kdbx", "/srv/y.kdbx"),
        ] {
            f.make(old);
            assert_eq!(f.rule(old, new, How::Rename), None, "{old} to {new}");
            if !f.end(old).1 {
                assert_eq!(f.rule(old, new, How::Link), None, "{old} linked at {new}");
            }
        }
    }

    /// A session's own trees, cloned, unpacked and built since the walk or
    /// known to one: what git, pip and a package manager rename and link in
    /// them, and what R-013 lets the session do with the tree itself. A
    /// project's settings, and files there of a credential's name, are none
    /// of a home's.
    #[test]
    fn a_session_works_in_the_trees_it_made() {
        let trees = [
            "work/clone", "work/app/.claude/worktrees/one", "/tmp/clone", "/tmp/pip-build-env-x/overlay", ".cache/uv/archive-v0/a", ".cache/uv/builds-v0/b", ".cache/pnpm/dlx/a", ".cache/yarn/a",
            ".cache/deno/a", ".cargo/registry/src/index/b-1.0.0", ".cargo/git/checkouts/b/0a1b2c3", "go/pkg/mod/example.org/b@v1.0.0", ".npm/_cacache/tmp/a", ".npm/_npx/a", ".bun/install/cache/a", ".yarn/berry/cache/a",
        ];
        for walked in [false, true] {
            for script in [false, true] {
                let mut f = Files::new();
                if script {
                    f = f.by_script();
                }
                for tree in trees {
                    let inside = [
                        (".git/config.lock", ".git/config"),
                        (".git/HEAD.lock", ".git/HEAD"),
                        (".git/worktrees/one/gitdir.lock", ".git/worktrees/one/gitdir"),
                        (".git/objects/ab/tmp_obj_x", ".git/objects/ab/cd"),
                        (".git/hooks/pre-commit.tmp", ".git/hooks/pre-commit"),
                        (".github/workflows/ci.yml.tmp", ".github/workflows/ci.yml"),
                        (".vscode/settings.json.tmp", ".vscode/settings.json"),
                        (".claude/settings.json.tmp", ".claude/settings.json"),
                        (".docker/config.json.tmp", ".docker/config.json"),
                        ("src/credentials.toml.tmp", "src/credentials.toml"),
                        ("lib/python3.12/site-packages/x.pth.tmp", "lib/python3.12/site-packages/distutils-precedence.pth"),
                    ];
                    f.make(&format!("{tree}/.aws/credentials"));
                    for (old, _) in inside {
                        f.make(&format!("{tree}/{old}"));
                    }
                    if walked {
                        f.walk(HOME);
                    }
                    for (old, new) in inside {
                        let (old, new) = (format!("{tree}/{old}"), format!("{tree}/{new}"));
                        for how in [How::Rename, How::Link] {
                            assert_eq!(f.rule(&old, &new, how), None, "{old} to {new}, {how:?}, walked {walked}, script {script}");
                        }
                    }
                    for (old, new) in [(".aws", "aws"), (".git", "git"), ("", "-2")] {
                        let (old, new) = if old.is_empty() { (tree.to_owned(), format!("{tree}{new}")) } else { (format!("{tree}/{old}"), format!("{tree}/{new}")) };
                        assert_eq!(f.rule(&old, &new, How::Rename), None, "{old} to {new}, walked {walked}, script {script}");
                    }
                }
            }
        }
    }

    /// `ssh-keygen -R` and `ssh` itself link `known_hosts` at its old name and
    /// put the new one in place from a name of random letters, which goes on
    /// in a session. Any key given such a name is still refused, and what the
    /// walk finds at one is a key, as one left there is.
    #[test]
    fn openssh_puts_a_new_known_hosts_in_place_and_a_key_goes_nowhere_by_its_name() {
        for script in [false, true] {
            let mut f = Files::new();
            if script {
                f = f.by_script();
            }
            for new in [".ssh/known_hosts.AbCdEf1234", ".ssh/known_hosts.AbCdEf12345"] {
                f.make(new);
                assert_eq!(f.rule(".ssh/known_hosts", ".ssh/known_hosts.old", How::Link), None);
                assert_eq!(f.rule(new, ".ssh/known_hosts", How::Rename), None, "{new}, script {script}");
                for how in [How::Rename, How::Exchange, How::Link] {
                    assert_eq!(f.rule(".ssh/id_work", new, how), Some(2), "a key at {new}, {how:?}");
                }
            }
            f.walk(HOME);
            for new in [".ssh/known_hosts.AbCdEf1234", ".ssh/known_hosts.AbCdEf12345"] {
                for to in [".ssh/known_hosts", "/tmp/new"] {
                    assert_eq!(f.rule(new, to, How::Rename), Some(2), "{new} to {to}, found by the walk");
                }
            }
            f.make(".ssh/known_hosts.ZyXwVu9876");
            assert_eq!(f.rule(".ssh/known_hosts.ZyXwVu9876", ".ssh/known_hosts", How::Rename), None, "the next one");
        }
    }

    /// A project's list of its settings is no credential to this test: an
    /// agent makes a `.env` of one, and a script's own rule refuses it that.
    #[test]
    fn a_projects_list_of_settings_is_moved_as_before() {
        for name in [".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults", ".env.schema"] {
            for (old, new) in [(name, ".env"), (".env", name)] {
                let (old, new) = (format!("work/app/{old}"), format!("work/app/{new}"));
                for how in [How::Rename, How::Link] {
                    for script in [false, true] {
                        let mut f = Files::new();
                        if script {
                            f = f.by_script();
                        }
                        f.make(&old);
                        f.walk(HOME);
                        assert_eq!(f.rule(&old, &new, how), script.then_some(22), "{old} to {new}, {how:?}, script {script}");
                    }
                }
            }
        }
    }

    /// That a session made a tree opens no place that is kept: the tree given
    /// a credential folder's name, there or not, put over one or exchanged
    /// with it, and a tree the session made in one, are refused as another's
    /// is, before a walk knows of the tree and after.
    #[test]
    fn a_tree_a_session_made_is_no_way_to_a_place_that_is_kept() {
        for walked in [false, true] {
            let mut f = Files::new();
            for rel in ["clone/.git/HEAD", "work/clone/.git/HEAD", ".password-store/clone/.git/config.lock", ".aws/clone/.git/HEAD", ".terraform.d/clone/.git/HEAD", ".config/stripe/config.toml"] {
                f.make(rel);
            }
            if walked {
                f.walk(HOME);
            }
            let mut check = |old: &str, new: &str, how: How| {
                let dir = f.end(old).1 || f.end(new).1;
                let want = policy_says(old, new, dir, how);
                assert!(want.is_some(), "{old} to {new}");
                assert_eq!(f.rule(old, new, how), want, "{old} to {new}, {how:?}, walked {walked}");
            };
            for tree in ["clone", "work/clone"] {
                for place in [".aws", ".config", ".ssh", ".terraform.d", ".config/stripe", ".config/google-chrome", ".ssh/clients", ".mozilla", ".local"] {
                    check(tree, place, How::Rename);
                    check(tree, place, How::Exchange);
                    check(place, tree, How::Rename);
                }
                check(tree, ".password-store/clone2", How::Rename);
            }
            for (old, new) in [(".password-store/clone/.git/config.lock", ".password-store/clone/.git/config"), (".password-store/clone", "work/store"), (".aws/clone", "work/aws"), (".terraform.d", "work/t"), (".config/stripe", "work/s")] {
                check(old, new, How::Rename);
            }
        }
    }

    /// The developer's process, in no session, is never refused, told or
    /// recorded, whatever it moves, and is known for one before anything is
    /// looked up of what it moves.
    #[test]
    fn the_developer_moves_anything() {
        for lsm in [false, true] {
            let mut f = Files::new().by_developer();
            f.w.lsm = lsm;
            for old in [".aws", ".config", "", ".npmrc", ".ssh/id_work", ".password-store/work", "Sync/a/b/Vault.KDBX", ".claude/.credentials.json", "work/app/src"] {
                for how in [How::Rename, How::Exchange, How::Link] {
                    assert_eq!(f.run(old, "/tmp/new", how), 0, "{old}, {how:?}");
                    assert_eq!(f.run("/tmp/mine", old, how), 0, "over {old}, {how:?}");
                }
            }
            assert!(f.w.raw_records().is_empty());
            let looked = |f: &Files| f.w.m.lookups.get(&fds().kept).copied().unwrap_or(0);
            assert_eq!(looked(&f), 0, "the map of what is kept was asked");
            let mut f = Files::new();
            f.w.lsm = lsm;
            assert_eq!(f.run("work/app/src", "work/app/s", How::Rename), 0);
            assert!(looked(&f) > 0, "a session's move asks it");
        }
    }

    /// A process of the developer's the daemon has not yet placed, which
    /// R-022 takes for a script's, is none to this test, whose refusals an
    /// agent's session gets too.
    #[test]
    fn a_process_not_yet_placed_is_no_sessions_here() {
        let mut f = Files::new().by_developer();
        f.w.lineage(1, f.w.now_ns);
        f.w.pending(4242, 500, 2);
        assert_eq!(f.run(".aws", "/tmp/new", How::Rename), 0);
        assert!(f.w.raw_records().is_empty());
        f.make("work/app/.env");
        assert_eq!(f.rule("work/app/.env", "/tmp/new", How::Rename), Some(22), "R-022's judgement of it");
    }

    /// A process a window holds in an agent's session, before it is moved to
    /// its cgroup, is that session's.
    #[test]
    fn a_process_held_by_a_window_is_its_sessions() {
        let mut f = Files::new().by_developer();
        f.w.window_in(4242, 500, AGENT, 1, 0);
        assert_eq!(f.rule(".aws", "/tmp/new", How::Rename), Some(1));
    }

    /// An agent renews its login by a rename onto it from a file of its own
    /// beside it or elsewhere; the file moved away, linked, exchanged, or
    /// replaced by a folder is refused, and so is any of it for a credential
    /// that is no agent's own.
    #[test]
    fn a_login_renewed_by_a_rename_is_let_through_and_nothing_else_of_it() {
        for lsm in [false, true] {
            let mut f = Files::new();
            f.w.lsm = lsm;
            for tmp in [".claude/.credentials.json.tmp", "/tmp/mine"] {
                assert_eq!(f.rule(tmp, ".claude/.credentials.json", How::Rename), None, "{tmp}");
                assert_eq!(f.rule(tmp, ".claude/.credentials.json", How::Exchange), Some(11), "{tmp} exchanged, LSM form {lsm}");
                assert_eq!(f.rule(tmp, ".claude/.credentials.json", How::Link), Some(11), "{tmp} linked");
            }
            assert_eq!(f.rule("/tmp/d", ".claude/.credentials.json", How::Rename), Some(11), "a folder over it");
            assert_eq!(f.rule(".claude/.credentials.json", "/tmp/new", How::Rename), Some(11), "moved away");
            assert_eq!(f.rule(".npmrc", ".claude/.credentials.json", How::Rename), Some(3), "another's file");
            assert_eq!(f.rule(".claude/.credentials.json", ".npmrc", How::Rename), Some(11), "onto another's");
            assert_eq!(f.rule(".copilot/mcp-secrets/one", ".copilot/mcp-secrets/two", How::Rename), None, "within one agent's own places");
            assert_eq!(f.rule(".claude/.credentials.json", ".copilot/mcp-secrets/two", How::Rename), Some(11), "from one agent's to another's");
            assert_eq!(f.rule(".copilot/mcp-secrets", ".copilot/mcp-new", How::Rename), Some(11), "the folder");

            let (tmp, aws) = (".aws/sso/cache/a.json", ".aws/sso/cache/b.json");
            assert_eq!(f.rule(tmp, aws, How::Rename), Some(1), "a tool's own renewal");
            for rel in SINGLE {
                f.make(rel);
            }
            f.walk(HOME);
            for rel in SINGLE {
                let rule = protected_on(LINUX, &full(rel)).map(|p| p.rule[2..].parse().unwrap());
                assert!(rule.is_some(), "{rel}");
                assert_eq!(f.rule("/tmp/mine", rel, How::Rename), rule, "{rel}, LSM form {lsm}");
            }
        }
    }

    /// A renewal is let through in a session of any kind but a script's,
    /// known by its cgroup's entry, or its window's, and taken for a
    /// script's where no entry is held.
    #[test]
    fn a_scripts_session_renews_no_login() {
        use crate::outside::reads::{SESSION_READS, SESSION_ROOT_SOCKETS};
        let renewals = [("/tmp/mine", ".claude/.credentials.json", 11), (".copilot/mcp-secrets/one", ".copilot/mcp-secrets/two", 11)];
        for lsm in [false, true] {
            let renews = |entry: Option<u32>, window: Option<(u64, u32, u32)>, through: bool| {
                let mut f = Files::new();
                f.w.lsm = lsm;
                if window.is_some() {
                    f.w.caller_out();
                } else {
                    let cg = f.w.cgroup(1, 0x53, None);
                    f.w.caller_in(cg);
                }
                if let Some(flags) = entry {
                    f.w.session(0x53, flags);
                }
                if let Some((id, level, flags)) = window {
                    f.w.window_in(4242, 500, id, level, flags);
                }
                for (old, new, rule) in renewals {
                    assert_eq!(f.rule(old, new, How::Rename), (!through).then_some(rule), "{old} to {new}, entry {entry:?}, window {window:?}, LSM form {lsm}");
                }
            };
            renews(Some(0), None, true);
            renews(Some(SESSION_ROOT_SOCKETS), None, true);
            renews(Some(SESSION_READS), None, false);
            renews(Some(SESSION_READS | SESSION_ROOT_SOCKETS), None, false);
            renews(None, None, false);
            // The window's flags, whatever the entry of its session says.
            renews(Some(SESSION_READS), Some((0x53, 1, 0)), true);
            renews(Some(0), Some((0x53, 2, SESSION_READS)), false);
            renews(None, Some((0, 2, SESSION_READS)), false);
        }
    }

    /// The security function's one call of an exchange, where its flags
    /// cannot be read, is taken for one.
    #[test]
    fn an_exchange_that_cannot_be_told_is_taken_for_one() {
        let (mut k, f) = (crate::outside::progs::tests::kernel(), fds());
        let loads = |k: &crate::outside::progs::Kernel| crate::outside::progs::build(Prog::ReadsMove, k, &f).unwrap().len();
        let read = loads(&k);
        k.bulk = Err(vec!["no flags".into()]);
        assert!(loads(&k) < read, "no read of the flags, and no way to let one through");
        assert!(crate::outside::vm::unreachable(&crate::outside::progs::build(Prog::ReadsMove, &k, &f).unwrap()).is_empty());
    }

    /// Something made since the walk: known at once by a name a rule gives,
    /// in a folder the walk knew, or in one protected throughout; a folder
    /// made since by its inode from the next walk, and until then what is in
    /// it, but for a database, by nothing.
    #[test]
    fn what_is_made_since_the_walk_is_known_by_its_name_at_once_and_its_inode_at_the_next() {
        let mut f = Files::new();
        for (rel, rule) in [(".netrc", 9), (".terraform.d/", 15), (".aws/fresh/deep/one", 1), (".password-store/x/y.gpg", 19), ("Sync/z/new.kdbx", 19)] {
            f.make(rel);
            let rel = rel.trim_end_matches('/');
            assert_eq!(f.rule(rel, "/tmp/new", How::Rename), Some(rule), "{rel}");
        }
        f.make(".terraform.d/credentials.tfrc.json");
        f.make(".ssh/late");
        assert_eq!(f.rule("/tmp/mine", ".ssh/later", How::Rename), None, "nor is a new name put in a folder whose rule gives none");
        let late = [(".terraform.d/credentials.tfrc.json", 15), (".ssh/late", 2)];
        for (rel, _) in late {
            assert_eq!(f.rule(rel, "/tmp/new", How::Rename), None, "{rel}: known from the next walk");
        }
        f.walk(HOME);
        for (rel, rule) in late {
            assert_eq!(f.rule(rel, "/tmp/new", How::Rename), Some(rule), "{rel}");
        }
    }

    /// A record names the kept folder, how far above the end it is, and each
    /// end, and the daemon's path for it says no more than it knows.
    #[test]
    fn a_refusals_record_names_the_end_the_policy_named() {
        let mut f = Files::new();
        for (old, new, over, up, folder, path) in [
            (".aws", "/tmp/new", false, 0, ".aws", "/home/dev/.aws"),
            (".aws/credentials", "/tmp/new", false, 1, ".aws", "/home/dev/.aws/credentials"),
            (".password-store/.git/objects/ab/cd", "/tmp/new", false, 4, ".password-store", "/home/dev/.password-store/.../cd"),
            ("Sync/a/b/Vault.KDBX", "/tmp/new", false, 4, "", "/home/dev/.../Vault.KDBX"),
            ("/tmp/mine", ".npmrc", true, 1, "", "/home/dev/.npmrc"),
            ("/tmp/d", ".config/stripe", true, 1, ".config", "/home/dev/.config/stripe"),
        ] {
            let e = f.refused(old, new, How::Rename);
            let Target::Place { dev, ino, over: o, up: u, folder: whole, source, destination, .. } = &e.target else { panic!("{:?}", e.target) };
            assert_eq!((*o, *u), (over, up), "{old} to {new}");
            assert_eq!(*whole, f.end(old).1, "{old} to {new}: whether a folder moves");
            let folder = if folder.is_empty() { HOME.to_owned() } else { full(folder) };
            assert_eq!((*dev, Some(*ino)), (DEV, f.at[&folder].1), "{old} to {new}");
            let name = |p: &str| p.rsplit('/').next().unwrap().as_bytes().to_vec();
            assert_eq!((source.clone(), destination.clone()), (name(old), name(new)));
            assert_eq!(f.registry.path(*dev, *ino), Some(folder.as_str()));
            let end = if over { destination } else { source };
            assert_eq!(String::from_utf8(path_below(&folder, up, end)).unwrap(), path);
            assert!(protected_on(LINUX, path).or(holds_protected_on(LINUX, path)).is_some(), "{path} is still what the rule names");
        }
    }

    /// In observe mode the move goes on and its record says it would not
    /// have.
    #[test]
    fn observe_mode_refuses_nothing() {
        let mut f = Files::new();
        f.w.observe = true;
        assert_eq!(f.run(".aws", "/tmp/new", How::Rename), 0);
        assert_eq!(f.w.records().iter().map(|e| (e.rule, e.verdict)).collect::<Vec<_>>(), [(1, super::super::record::Verdict::WouldRefuse)]);
    }

    /// R-022 first for a script, and as it was where the kernel would not
    /// take the programs with this test in them, which then leaves an
    /// agent's moves alone.
    #[test]
    fn a_scripts_own_rule_is_asked_first_and_stands_alone() {
        for kept in [true, false] {
            let mut f = Files::new().by_script();
            f.make("work/app/.env");
            f.w.kept = kept;
            assert_eq!(f.rule("work/app/.env", "/tmp/new", How::Rename), Some(22));
            assert_eq!(f.rule("work/app/.env", "/tmp/new", How::Link), Some(22));
            assert_eq!(f.rule(".aws", "/tmp/new", How::Rename), kept.then_some(1));
            assert_eq!(f.rule("work/app/src", "work/app/s", How::Rename), None);
            let mut f = Files::new();
            f.make("work/app/.env");
            f.w.kept = kept;
            assert_eq!(f.rule("work/app/.env", "/tmp/new", How::Rename), None, "an agent's");
            assert_eq!(f.rule(".aws", "/tmp/new", How::Rename), kept.then_some(1));
        }
    }

    /// Nothing is kept of a walk of the system's own folders, whose files a
    /// package's installation renames; nor is a name kept for a socket, which
    /// its program links again.
    #[test]
    fn what_a_walk_gives_that_is_not_kept() {
        let mut r = Registry::new();
        let found = |home: &str| Found { folders: vec![home.into()], ..Found::default() };
        r.note("/etc", &found("/etc"), &|_| Some((DEV, 5)));
        assert_eq!(r.wanted(), (Map::new(), 0));
        let key_at = |name: &str| key(DEV, 6, name.as_bytes());
        let ssh = (format!("{HOME}/.ssh"), (DEV, 6));
        let mut f = Found { folders: vec![ssh.0.clone()], ..Found::default() };
        for name in ["work", "cm-1"] {
            f.files.push((format!("{}/{name}", ssh.0), policy::SSH, 0, 0));
        }
        f.sockets.push(format!("{}/cm-1", ssh.0));
        r.note(HOME, &f, &|p| (p == ssh.0).then_some(ssh.1));
        let (map, _) = r.wanted();
        assert!(map.contains_key(&key_at("")) && map.contains_key(&key_at("work")) && !map.contains_key(&key_at("cm-1")));
        // A folder gone, or a home: the next walk's alone.
        r.note(HOME, &Found::default(), &|_| None);
        assert_eq!(r.wanted(), (Map::new(), 0));
    }

    /// What a run before left stands until the first walk; then the map is
    /// worked out again only where a walk changed it.
    #[test]
    fn the_map_is_worked_out_again_only_where_something_changed() {
        let mut r = Registry::new();
        assert_eq!(r.wanted_since(0), None, "before the first walk");
        let found = |folders: &[&str]| Found { folders: folders.iter().map(|f| f.to_string()).collect(), ..Found::default() };
        let ids = |ino: u64| move |p: &str| (p != "/home").then_some((DEV, ino + p.len() as u64));
        r.note(HOME, &found(&[HOME]), &ids(1));
        let (turn, map, dropped) = r.wanted_since(0).expect("a first walk");
        assert_eq!((map, dropped), r.wanted());
        r.note(HOME, &found(&[HOME]), &ids(1));
        assert_eq!(r.wanted_since(turn), None, "the same again");
        let mut last = turn;
        for change in 0..3 {
            match change {
                0 => r.note(HOME, &found(&[HOME]), &ids(2)),
                1 => r.note(HOME, &found(&[HOME, "/home/dev/.aws"]), &ids(2)),
                _ => r.note(HOME, &found(&[HOME]), &ids(2)),
            }
            let (turn, map, _) = r.wanted_since(last).unwrap_or_else(|| panic!("change {change}"));
            assert_eq!(map, r.wanted().0);
            last = turn;
        }
    }

    /// A session's folders made by the thousand, fewer than the walk's limit,
    /// or its files by more than the map holds, push nothing out that is
    /// there, whether they were made after the first walk or before it, nor a
    /// name a rule gives in full.
    #[test]
    fn what_is_made_by_the_thousand_pushes_out_nothing_that_is_there() {
        let real = [
            (".ssh/work", 2), (".aws", 1), (".npmrc", 3), (".git-credentials", 4), (".config/gh/hosts.yml", 4), (".config/google-chrome/Default/Cookies", 5), (".config/google-chrome/Default/Network", 5),
            (".config/google-chrome/Default", 5), (".mozilla/firefox/ab.default/logins.json", 5), (".mozilla/firefox/ab.default", 5), ("dot/doctl", 15), ("dot/doctl/config.yaml", 15), ("dot", 6), ("dot/netrc", 9), (".password-store/work", 19),
        ];
        let absent = [("/tmp/mine", ".pypirc"), ("/tmp/mine", ".config/google-chrome/Default/Login Data"), ("/tmp/d", ".config/hub"), ("/tmp/d", ".local/share/kwalletd")];
        for before in [false, true] {
            for (place, many) in [(".config/google-chrome", 1_900), (".mozilla/firefox", 1_900), (".ssh", 1_900), (".ssh/", 18_000)] {
                let mut f = Files::new();
                for rel in [".ssh/work", "dot/doctl/config.yaml", "dot/netrc"] {
                    f.make(rel);
                }
                f.links = vec![(".config/doctl", "dot/doctl"), (".netrc", "dot/netrc")];
                if before {
                    f.registry = Registry::new();
                } else {
                    f.walk(HOME);
                }
                // But the names nothing has where no credential is, and what is
                // kept by the folder above it too.
                let lesser = |e: &&Entry| matches!(e.rank, Rank::Vacant | Rank::Nested);
                let kept: Vec<_> = f.registry.homes.get(HOME).map_or(Vec::new(), |h| h.entries.iter().filter(|e| !lesser(e)).map(|e| e.key).collect());
                let files = place.ends_with('/');
                if !(files && before) {
                    f.flood(place, many);
                }
                f.walk(HOME);
                let what = format!("{many} in {place}, before the first walk: {before}");
                let (map, dropped) = f.registry.wanted();
                assert!((map.len() == KEPT_MAX && dropped > 0) == (place == ".config/google-chrome" || files && !before), "{what}: {} kept, {dropped} not", map.len());
                assert!(dropped < 40_000, "{what}: {dropped}, and to be gone through at each walk");
                assert!(kept.iter().all(|k| map.contains_key(k)), "{what}: what was kept before");
                for (rel, rule) in real {
                    assert_eq!(f.rule(rel, "/tmp/new", How::Rename), Some(rule), "{rel}: {what}");
                }
                for (mine, rel) in absent {
                    let rule = policy_says(mine, rel, mine == "/tmp/d", How::Rename);
                    assert!(rule.is_some() && f.rule(mine, rel, How::Rename) == rule, "{rel}: {what}");
                }
            }
        }
        // Made while no daemon ran.
        let mut f = Files::new();
        f.make(".ssh/work");
        f.walk(HOME);
        f.flood(".ssh/", 9_000);
        for walk_first in [true, false] {
            f.restart(walk_first);
            assert_eq!(f.rule(".ssh/work", "/tmp/new", How::Rename), Some(2), "{walk_first}");
        }
        assert!(crate::outside::load::MAPS.iter().any(|m| (m.name, m.key, m.value, m.max) == ("kept", KEY_SIZE as u32, VALUE_SIZE as u32, KEPT_MAX as u32)));
    }

    /// What the rules give in full goes before all else, whenever it came. Of
    /// the rest, and of names in other letters than the rules', what was kept
    /// first goes before what came later, and of what came later what is
    /// there before a name nothing has; then its kind, then the shallower.
    #[test]
    fn what_the_rules_give_is_kept_first_and_then_what_was_there_the_longest() {
        let entry = |ino: u64, (rank, since, depth): (Rank, u64, usize), endless| Entry { since, endless, ..Entry::new(rank, depth, key(DEV, ino, b""), policy::FOLDER, FOLDER) };
        let given = [Rank::Given, Rank::Named];
        let there = [Rank::Folder, Rank::Linked, Rank::Found];
        let all = [Rank::Folder, Rank::Linked, Rank::Found, Rank::Beside];
        let mut pairs = vec![((Rank::Vacant, 9, 9), (Rank::Nested, 0, 1)), ((Rank::Found, 1, 1), (Rank::Found, 1, 2)), ((Rank::Vacant, 1, 9), (Rank::Vacant, 2, 1))];
        for a in given {
            pairs.extend(all.iter().chain(&[Rank::Vacant, Rank::Nested]).map(|b| ((a, 9, 9), (*b, 0, 1))));
            pairs.extend(given.iter().flat_map(|b| [((a, 1, 9), (*b, 2, 1)), ((a, 9, 1), (*b, 2, 2))]));
        }
        for (i, a) in all.iter().enumerate() {
            pairs.push(((*a, 9, 9), (Rank::Vacant, 0, 1)));
            // What came first goes before all that came later, and at one
            // time each kind before the next.
            pairs.extend(all.iter().flat_map(|b| [((*a, 1, 9), (*b, 2, 1)), ((*a, 0, 9), (*b, 1, 1))]));
            pairs.extend(all[i + 1..].iter().flat_map(|b| [((*a, 1, 9), (*b, 1, 1)), ((*a, 5, 9), (*b, 5, 1))]));
        }
        for a in there {
            pairs.push(((a, 9, 9), (Rank::Beside, 2, 1)));
            pairs.extend(there.iter().map(|b| ((a, 2, 9), (*b, 3, 1))));
        }
        let goes_before = |first: Entry, second: Entry, what: &str| {
            let mut r = Registry::new();
            let mut entries: Vec<Entry> = (10..KEPT_MAX as u64 + 9).map(|ino| entry(ino, (Rank::Given, 0, 0), false)).collect();
            entries.extend([second, first]);
            r.homes.insert(HOME.to_owned(), Home { entries, ..Home::default() });
            let (map, dropped) = r.wanted();
            let has = |ino: u64| map.contains_key(&key(DEV, ino, b""));
            assert_eq!((map.len(), dropped, has(1), has(2)), (KEPT_MAX, 1, true, false), "{what}");
        };
        for (first, second) in pairs {
            goes_before(entry(1, first, false), entry(2, second, false), &format!("{first:?}, {second:?}"));
        }
        for rank in given {
            goes_before(entry(1, (rank, 9, 9), false), entry(2, (rank, 1, 1), true), "as the rules have it, before other letters");
            goes_before(entry(1, (Rank::Found, 1, 9), false), entry(2, (rank, 2, 1), true), "there first, before other letters since");
        }
    }

    /// `guard-setup.sh status` finds each line by the words it starts with.
    #[test]
    fn the_setup_scripts_status_reads_these_lines() {
        let script = include_str!("../../../../packaging/linux/guard-setup.sh");
        for (line, looked_for) in [
            (format!("warning: {NOT_REFUSED}"), "warning: A SESSION CAN MOVE A FOLDER THAT HOLDS CREDENTIALS"),
            (format!("warning: {NOT_PUT}"), "warning: A FOLDER THAT HOLDS CREDENTIALS MAY BE MOVED BY A SESSION"),
            (format!("warning: {PUT}"), "warning: THE MAP OF FOLDERS NO SESSION MAY MOVE IS WRITTEN WHOLE AGAIN"),
            (format!("warning: {FULL}"), "warning: THE MAP OF FOLDERS NO SESSION MAY MOVE IS FULL"),
            (format!("warning: {ROOM}"), "warning: THE MAP OF FOLDERS NO SESSION MAY MOVE HAS ROOM AGAIN"),
            (super::OBSERVED.to_owned(), "a session's rename, exchange or hard link of a folder that holds credentials, or of a credential by its name, would be refused by Guard's BPF programs"),
            (super::REFUSED.to_owned(), "a session's rename, exchange or hard link of a folder that holds credentials, or of a credential by its name, refused by Guard's BPF programs"),
        ] {
            assert!(line.starts_with(looked_for) && script.contains(&format!("^guardd-linux: {looked_for}")), "{line}");
        }
    }

    /// What goes wrong with the map is said when it begins and when it
    /// changes, and that it is over, and nothing while it is as it was.
    #[test]
    fn the_maps_troubles_are_said_once_each_and_their_end_too() {
        let mut said = Said::default();
        let mut at = |failed: Option<&str>, dropped: usize| said.lines(failed.map(str::to_owned), dropped);
        assert_eq!(at(None, 0), Vec::<String>::new());
        let lines = at(Some("no memory"), 0);
        assert_eq!(lines, [format!("{NOT_PUT}: no memory")]);
        assert_eq!(at(Some("no memory"), 0), Vec::<String>::new(), "five seconds later");
        assert_eq!(at(Some("the map is full"), 0), [format!("{NOT_PUT}: the map is full")]);
        assert_eq!(at(None, 3), [PUT.to_owned(), format!("{FULL}: 3 names past the 16384 it holds are not kept")]);
        assert_eq!(at(None, 3), Vec::<String>::new());
        assert_eq!(at(None, 4).len(), 1);
        assert_eq!(at(None, 0), [format!("{ROOM}: every name is kept")]);
        assert_eq!(at(None, 0), Vec::<String>::new());
        assert_eq!((started(false), started(true)), (super::REFUSED, OBSERVED));
    }

    /// A home's cut walk is said when it begins, each home's by itself, and
    /// not again within the hour; the system's own roots are said elsewhere.
    #[test]
    fn a_homes_cut_walk_is_said_once_when_it_begins() {
        let mut r = Registry::new();
        let t0 = Instant::now();
        let mut said = |home: &str, cut: bool, s: u64| {
            r.note_cut(home, cut, t0 + Duration::from_secs(s));
            std::mem::take(&mut r.lines)
        };
        assert!(said(HOME, false, 0).is_empty() && said("/etc", true, 0).is_empty());
        let line = said(HOME, true, 5);
        assert!(line.len() == 1 && line[0].starts_with(&format!("{CUT}: {HOME} has more than 2000 folders")), "{line:?}");
        assert!(said(HOME, true, 10).is_empty());
        assert_eq!(said("/home/other", true, 10).len(), 1);
        assert!(said(HOME, false, 15).is_empty() && said(HOME, true, 20).is_empty(), "back within the hour");
        assert!(said(HOME, true, 4_000).is_empty(), "one that goes on");
        assert!(said(HOME, false, 4_005).is_empty());
        assert_eq!(said(HOME, true, 4_010).len(), 1);
    }

    /// One folder at two paths, through a link, is protected as either makes
    /// it, whichever comes first.
    #[test]
    fn a_folder_two_paths_lead_to_is_what_either_makes_it() {
        for (one, two) in [(".aws", ".config"), (".aws", ".zen"), (".config", "Maildir")] {
            let mut r = Registry::new();
            let folders = vec![format!("{HOME}/{one}"), format!("{HOME}/{two}")];
            r.note(HOME, &Found { folders, ..Found::default() }, &|p| p.starts_with(HOME).then_some((DEV, 9)));
            let (flags, _) = parts(&r.wanted().0[&key(DEV, 9, b"")]);
            assert_eq!(flags & (FOLDER | ALL), FOLDER | ALL, "{one}, {two}");
        }
    }

    /// Each home's walk speaks for that home alone: a second's adds to the
    /// first's, and a home's next walk replaces only its own.
    #[test]
    fn two_homes_are_kept_side_by_side() {
        let mut f = Files::new();
        f.make("/home/other/.aws/credentials");
        let moves = [("/home/dev/.aws", Some(1)), ("/home/dev/.npmrc", Some(3)), ("/home/other/.aws", Some(1)), ("/home/other/.npmrc", Some(3)), ("/home/dev/work", None)];
        for second in [None, Some("/home/other"), Some(HOME)] {
            if let Some(home) = second {
                f.walk(home);
            }
            for (old, rule) in moves {
                let rule = rule.filter(|_| second.is_some() || old.starts_with(HOME));
                assert_eq!(f.rule(old, "/tmp/new", How::Rename), rule, "{old}, then {second:?}");
            }
        }
        f.registry.note("/home/other", &Found::default(), &|_| None);
        f.put();
        assert_eq!(f.rule("/home/other/.aws", "/tmp/new", How::Rename), None, "a home gone");
        assert_eq!(f.rule("/home/dev/.aws", "/tmp/new", How::Rename), Some(1));
    }

    /// A folder of credentials, and a credential, that a link in the home
    /// leads to elsewhere in it: what is there is kept as at its own place,
    /// and so is each folder above it, while the rest of the tree they lie
    /// in is moved as before.
    #[test]
    fn what_a_link_leads_to_is_kept_with_the_folders_above_it() {
        for lsm in [false, true] {
            let mut f = Files::new();
            f.w.lsm = lsm;
            for rel in ["work/dotfiles/cloud/doctl/config.yaml", "work/dotfiles/cloud/notes", "work/dotfiles/npm/npmrc", "work/dotfiles/npm/other", "work/dotfiles/.git/index", "work/dotfiles/v.kdbx", "plain"] {
                f.make(rel);
            }
            let tree = [
                ("work", "work2"), ("work/dotfiles", "work/d2"), ("work/dotfiles/cloud", "/tmp/new"), ("work/dotfiles/cloud/doctl", "/tmp/new"),
                ("work/dotfiles/cloud/doctl/config.yaml", "/tmp/new"), ("work/dotfiles/npm", "/tmp/new"), ("work/dotfiles/npm/npmrc", "work/dotfiles/npm/x"), ("plain", "/tmp/new"),
            ];
            for (old, new) in tree {
                assert_eq!(f.rule(old, new, How::Rename), None, "{old}: no link yet");
            }
            f.links = vec![(".config/doctl", "work/dotfiles/cloud/doctl"), (".netrc", "work/dotfiles/npm/npmrc"), (".git-credentials", "plain")];
            f.walk(HOME);
            for ((old, new), rule) in tree.into_iter().zip([6, 6, 6, 15, 15, 6, 9, 4]) {
                assert_eq!(f.rule(old, new, How::Rename), Some(rule), "{old}");
            }
            assert_eq!(f.rule("/tmp/mine", "work/dotfiles/npm/npmrc", How::Rename), Some(9), "written over");
            assert_eq!(f.rule("work/dotfiles/npm/npmrc", "/tmp/new", How::Link), Some(9));
            assert_eq!(f.rule("work/dotfiles/v.kdbx", "/tmp/new", How::Rename), Some(19), "a database there as in any folder");
            for (old, new) in [
                ("work/dotfiles/cloud/notes", "work/dotfiles/cloud/n"), ("work/dotfiles/npm/other", "work/dotfiles/npm/o"), ("work/dotfiles/.git/index.lock", "work/dotfiles/.git/index"),
                ("work/dotfiles/.git", "work/dotfiles/git"), ("work/app", "work/app2"), ("work/dotfiles/cloud/doctl/other", "work/dotfiles/cloud/doctl/o"),
            ] {
                assert_eq!(f.rule(old, new, How::Rename), None, "{old}");
            }
            let mut dev = f.by_developer();
            assert_eq!(dev.rule("work/dotfiles", "work/d2", How::Rename), None, "the developer's own");
        }
    }

    /// The names a browser's folder has at any depth are still its own below
    /// a folder kept there for a link; and what a link leads to inside a
    /// folder protected throughout, or nowhere in the home, adds nothing.
    #[test]
    fn a_link_into_a_place_of_the_rules_takes_nothing_from_it() {
        let deep = ".config/google-chrome/Default/x/y/Login Data";
        for link in [false, true] {
            let mut f = Files::new();
            f.make(deep);
            f.make(".config/google-chrome/Default/x/y/key");
            f.make("a.json");
            f.links = if link { vec![(".ssh/id_far", ".config/google-chrome/Default/x/y/key"), (".ssh/id_aws", ".aws/sso/cache/a.json")] } else { Vec::new() };
            f.walk(HOME);
            assert_eq!(f.rule(deep, "/tmp/new", How::Rename), Some(5), "with a link: {link}");
            assert_eq!(f.rule(".config/google-chrome/Default/x", "/tmp/new", How::Rename), link.then_some(6));
            assert_eq!(f.rule(".config/google-chrome/Default/x/y/key", "/tmp/new", How::Rename), link.then_some(2));
            assert_eq!(f.rule(".aws/sso/cache/a.json", "/tmp/new", How::Rename), Some(1));
            assert_eq!(f.rule("a.json", "/tmp/new", How::Rename), None, "a file of the same name in the home");
        }
        assert_eq!(folders_to(HOME, "/srv/a/b", true), ["/srv", "/srv/a", "/srv/a/b"]);
        assert_eq!(folders_to(HOME, "/home/device/a", false), ["/home", "/home/device"]);
        assert_eq!(folders_to(HOME, "/x", false), Vec::<&str>::new());
        assert_eq!(folders_to(HOME, "/home/dev/a/b/c", false), ["/home/dev/a", "/home/dev/a/b"]);
        assert_eq!(folders_to(HOME, "/home/dev/a/b", true), ["/home/dev/a", "/home/dev/a/b"]);
    }

    /// A project a link inside a folder protected throughout leads to is
    /// kept where it lies, and a session's own moves in it go on.
    #[test]
    fn a_project_a_link_leads_to_is_worked_in_as_before() {
        for restarted in [false, true] {
            let mut f = Files::new();
            (f.links, f.projects) = (vec![(".password-store/team", "work/app")], vec![".password-store/team"]);
            f.walk(HOME);
            if restarted {
                f.restart(true);
            }
            for (old, new) in [("work/app/src/main.rs", "work/app/src/lib.rs"), ("work/app/src", "work/app/source"), ("work/app/.git/index.lock", "work/app/.git/index")] {
                assert_eq!(f.rule(old, new, How::Rename), None, "{old}");
            }
            assert_eq!(f.rule("work/app", "work/app2", How::Rename), Some(6));
            assert_eq!(f.rule(".password-store/work", "/tmp/new", How::Rename), Some(19));
        }
    }

    /// What a link led to is kept while it is where it was, though a project
    /// begins in it, the link goes or leads elsewhere, or the daemon starts
    /// again; a link gone is forgotten only with the daemon's run, and a
    /// folder the developer moved at the next walk.
    #[test]
    fn what_has_been_kept_stays_kept_while_it_is_where_it_was() {
        let team = [("stores/team/a.gpg", 19), ("stores/team/deep/b.gpg", 19), ("stores/team/deep", 19), ("stores/team", 19), ("stores", 6), ("dot/ssh/work", 2), ("dot/ssh", 2), ("/srv/kube/prod", 15), ("/srv/kube", 15), ("/srv", 6)];
        let links = vec![(".password-store/team", "stores/team"), (".ssh", "dot/ssh"), (".kube", "/srv/kube")];
        let start = || {
            let mut f = Files::new();
            f.at.retain(|p, _| !links.iter().any(|(l, _)| p.starts_with(&full(l))));
            for (rel, _) in team {
                if !rel.ends_with("team") && !["stores", "dot/ssh", "stores/team/deep", "/srv/kube", "/srv"].contains(&rel) {
                    f.make(rel);
                }
            }
            f.make("stores/other");
            f.registry = Registry::new();
            f.links = links.clone();
            f.walk(HOME);
            f
        };
        let kept = |f: &mut Files, what: &str| {
            for (rel, rule) in team {
                assert_eq!(f.rule(rel, "/tmp/new", How::Rename), Some(rule), "{rel}: {what}");
            }
            assert_eq!(f.rule("stores/other", "/tmp/new", How::Rename), None, "{what}");
        };
        kept(&mut start(), "as walked");
        for walk_first in [false, true] {
            let mut f = start();
            f.projects = vec![".password-store/team"];
            f.walk(HOME);
            f.walk(HOME);
            kept(&mut f, "a project begun in it");
            f.restart(walk_first);
            kept(&mut f, "and the daemon started again");
        }
        let mut f = start();
        f.links = Vec::new();
        f.make("work/else/x");
        for _ in 0..3 {
            f.walk(HOME);
            kept(&mut f, "the links gone");
        }
        f.links = vec![(".password-store/team", "work/else"), (".ssh", "work/else")];
        f.walk(HOME);
        kept(&mut f, "the links led elsewhere");
        assert_eq!(f.rule("work/else", "/tmp/new", How::Rename), Some(19), "of two links' names, the one that keeps it whole");
        f.links = Vec::new();
        let moved = f.at.remove(&full("stores/team")).unwrap();
        f.at.insert(full("stores/moved"), moved);
        f.make("stores/team/new");
        for _ in 0..2 {
            f.walk(HOME);
            for rel in ["stores/moved", "stores/team/new", "stores/team", "stores"] {
                assert_eq!(f.rule(rel, "/tmp/new", How::Rename), None, "{rel}: moved by the developer, and another made there");
            }
        }
        assert_eq!(f.rule("dot/ssh", "/tmp/new", How::Rename), Some(2));
        f.restart(true);
        assert_eq!(f.rule("dot/ssh", "/tmp/new", How::Rename), None, "a link gone, after another start");
    }

    /// The links remembered and the folders carried on are bounded, the
    /// first ones staying, and that a bound is met is known.
    #[test]
    fn the_links_remembered_are_bounded() {
        let mut r = Registry::new();
        let link = |n: usize| Link { at: format!("{HOME}/.ssh/l"), to: format!("{HOME}/work/{n}"), file: None, given: false };
        let ident = |p: &str| Some((DEV, p.bytes().fold(7u64, |h, b| h.wrapping_mul(1_000_003) ^ u64::from(b))));
        for n in 0..2 * MAX_LINKS + 5 {
            r.note(HOME, &Found { folders: vec![HOME.into(), format!("{HOME}/.ssh")], linked: vec![link(n)], ..Found::default() }, &ident);
            let h = &r.homes[HOME];
            assert_eq!((h.ways.len(), h.crowded, &h.ways[0].link), ((n + 1).min(2 * MAX_LINKS + 1), n > 2 * MAX_LINKS, &link(0)));
        }
        assert!(r.lines.is_empty());
        r.walked(HOME, &Found { folders: vec![HOME.into(), format!("{HOME}/.ssh")], linked: vec![link(9_999)], ..Found::default() }, &ident, Instant::now());
        assert!(matches!(&r.lines[..], [line] if line.starts_with(CUT)), "{:?}", r.lines);
        r.walked("/home/other", &Found { folders: vec!["/home/other".into()], ..Found::default() }, &ident, Instant::now());
        assert_eq!(r.lines.len(), 1, "a home with none");
        r.walked("/home/other", &Found { folders: vec!["/home/other".into()], cut: true, ..Found::default() }, &ident, Instant::now());
        assert_eq!(r.lines.len(), 2, "one whose walk was cut");
        let mut r = Registry::new();
        for turn in 0..3 {
            let mut folders = vec![HOME.to_owned(), format!("{HOME}/.ssh"), format!("{HOME}/.ssh/l")];
            folders.extend((0..MAX_FOLDERS - 100).map(|n| format!("{HOME}/.ssh/l/{turn}-{n}")));
            let real = |p: &str| p.replace(".ssh/l", &format!("work/{turn}"));
            let elsewhere = folders[2..].iter().map(|f| (f.clone(), real(f))).collect();
            r.note(HOME, &Found { folders, elsewhere, linked: vec![link(turn)], ..Found::default() }, &|p| ident(&real(p)));
            let h = &r.homes[HOME];
            assert!(h.places.len() <= 2 * MAX_FOLDERS + 20, "{}", h.places.len());
            assert_eq!(h.crowded, turn == 2, "{turn}");
        }
    }

    /// Every folder the rules name below the home, with it, each in lower
    /// case and as its program writes it.
    fn named() -> Vec<String> {
        let mut named = vec![HOME.to_owned()];
        let mut at = 0;
        while at < named.len() {
            let dir = named[at].clone();
            for n in held::names_on(LINUX, &dir) {
                named.extend(held::spellings(n.name).map(|s| (s, format!("{dir}/{s}"))).filter(|(s, p)| held::given(LINUX, &dir, s) && holds_protected_on(LINUX, p).is_some()).map(|(_, p)| p));
            }
            at += 1;
        }
        assert!(["Ledger Live", "ledger live"].iter().all(|n| named.contains(&format!("{HOME}/.config/{n}"))));
        named
    }

    /// What a credential's own path makes it stands alone, whichever of the
    /// two is told first, and a folder a link leads to is by its own path
    /// where no walk came to it by that; it is told by that path too.
    #[test]
    fn what_a_place_is_by_its_own_path_stands_alone() {
        let k = key(DEV, 9, b"");
        let own = Entry::new(Rank::Given, 1, k, policy::GIT_CREDENTIALS, FOLDER);
        let link = Entry { renewed: true, ..Entry::new(Rank::Given, 1, k, policy::AWS, FOLDER | ALL) }.by(false);
        for (a, b) in [(&own, &link), (&link, &own)] {
            let mut kept = Kept::of(a);
            kept.join(b);
            assert_eq!((kept.protected, kept.flags & ALL, kept.renewed), (policy::GIT_CREDENTIALS, 0, false));
        }
        let at = |rel: &str| format!("{HOME}/{rel}");
        let mut r = Registry::new();
        let found = Found { folders: vec![HOME.into(), at(".ssh"), at(".ssh/l")], elsewhere: BTreeMap::from([(at(".ssh/l"), at(".aws"))]), ..Found::default() };
        r.note(HOME, &found, &|p| Some((DEV, if p.ends_with("/l") { 9 } else { p.len() as u64 + 100 })));
        let (flags, code) = parts(&r.wanted().0[&k]);
        assert_eq!((flags & ALL, code >> 8, r.path(DEV, 9)), (ALL, 1, Some(at(".aws").as_str())));
        // One folder at a second path of its own, as a mount gives it.
        let mut r = Registry::new();
        let found = Found { folders: vec![HOME.into(), at(".aws"), at(".ssh"), at(".ssh/l")], elsewhere: BTreeMap::from([(at(".ssh/l"), "/srv/x".to_owned())]), ..Found::default() };
        r.note(HOME, &found, &|p| Some((DEV, if p.ends_with("/l") || p.ends_with(".aws") { 9 } else { p.len() as u64 + 100 })));
        assert_eq!(r.path(DEV, 9), Some(at(".aws").as_str()));
    }

    /// Each home has an even share of the room, what one does not need goes
    /// to the others, and each walk is told of every home.
    #[test]
    fn each_home_has_its_share_of_the_room() {
        let id = |p: &str| Some((DEV, p.bytes().fold(7u64, |h, b| h.wrapping_mul(1_000_003) ^ u64::from(b))));
        let mut r = Registry::new();
        let homes = ["/home/a", "/home/b", "/home/c"];
        for (home, keys) in homes.into_iter().zip([12_000, 30_000, 1]) {
            let files = (0..keys).map(|n| (format!("{home}/.ssh/key-{n}"), policy::SSH, u64::from(DEV), n)).collect();
            r.note(home, &Found { folders: vec![home.into(), format!("{home}/.ssh")], files, ..Found::default() }, &id);
        }
        let map = r.wanted().0;
        let of = |home: &str| {
            let (dev, ino) = id(&format!("{home}/.ssh")).unwrap();
            let folder = key(dev, ino, b"");
            map.keys().filter(|k| k[..12] == folder[..12]).count()
        };
        assert_eq!(map.len(), KEPT_MAX - 2, "no room is left over, but that each share has the folder above the homes");
        let [a, b, c] = homes.map(of);
        assert!(c > 1 && a.abs_diff(b) < 200 && a + 200 > KEPT_MAX / 2 - c, "{a}, {b}, {c}");
        r.homes(&["/home/a".to_owned(), "/etc".to_owned(), "/home/z".to_owned()]);
        for home in ["/home/a", "/home/new"] {
            assert_eq!(r.known(home).homes, BTreeSet::from(["/home/a".to_owned(), "/home/z".to_owned()]), "{home}");
        }
    }

    /// A tree below a name in other letters than the rules', of which a
    /// session can make any number, is not what the rules give in full.
    #[test]
    fn a_name_in_other_letters_goes_after_the_rules_own() {
        let mut r = Registry::new();
        let folders = [".config", ".CONFIG", ".CONFIG/gh", ".config/Signal", ".config/SIGNAL", "Maildir", "maildir", ".CONFIG/Signal"].map(|f| format!("{HOME}/{f}"));
        let id = |p: &str| p.bytes().fold(7u64, |h, b| h.wrapping_mul(1_000_003) ^ u64::from(b));
        r.note(HOME, &Found { folders: [vec![HOME.to_owned()], folders.to_vec()].concat(), ..Found::default() }, &|p| Some((DEV, id(p))));
        let class = |f: &str| {
            let k = key(DEV, id(f), b"");
            r.homes[HOME].entries.iter().find(|e| e.key == k).unwrap().order().0
        };
        assert_eq!(folders.each_ref().map(|f| class(f)), [0, 1, 1, 0, 1, 0, 0, 1]);
    }

    /// Trees a session leads one of the rules' own names to, one after
    /// another, each kept where it lies, take no room from a folder the rules
    /// name made after them.
    #[test]
    fn a_link_led_from_tree_to_tree_takes_no_room_from_the_rules() {
        let ident = |p: &str| Some((DEV, p.bytes().fold(7u64, |h, b| h.wrapping_mul(1_000_003) ^ u64::from(b))));
        let (config, others): (Vec<String>, Vec<String>) = named().into_iter().partition(|p| p.starts_with(&format!("{HOME}/.config")));
        let late = others.iter().max_by_key(|p| p.matches('/').count()).unwrap();
        let mut r = Registry::new();
        for turn in 0..40 {
            let real = |p: &str| p.replace("/.config", &format!("/work/{turn}"));
            let mut folders = vec![HOME.to_owned()];
            folders.extend(config.iter().cloned());
            if turn == 39 {
                folders.push(late.clone());
            }
            let elsewhere = config.iter().map(|f| (f.clone(), real(f))).collect();
            let link = Link { at: format!("{HOME}/.config"), to: real(&format!("{HOME}/.config")), file: None, given: true };
            r.note(HOME, &Found { folders, elsewhere, linked: vec![link], ..Found::default() }, &|p| ident(&real(p)));
        }
        let (map, dropped) = r.wanted();
        assert!(dropped > 0, "more than there is room for: {}", map.len());
        let (dev, ino) = ident(late).unwrap();
        assert!(map.contains_key(&key(dev, ino, b"")), "{late}");
        for n in held::names_on(LINUX, late) {
            assert!(map.contains_key(&key(dev, ino, n.name.as_bytes())), "{late}/{}", n.name);
        }
    }

    /// Every folder the rules name, made since the first walk with all the
    /// names in it, has nearly the whole map, and takes the place of nothing
    /// that was there nor of a key made after it.
    #[test]
    fn every_folder_the_rules_name_takes_the_place_of_nothing_there() {
        let ident = |p: &str| Some((DEV, p.bytes().fold(7u64, |h, b| h.wrapping_mul(1_000_003) ^ u64::from(b))));
        let mut named = named();
        let key_at = |n: usize| (format!("{HOME}/.ssh/key-{n}"), policy::SSH, u64::from(DEV), n as u64);
        let mut found = Found { folders: vec![HOME.into(), format!("{HOME}/.ssh")], files: (0..500).map(key_at).collect(), ..Found::default() };
        let mut r = Registry::new();
        r.note(HOME, &found, &ident);
        let first = r.wanted().0;
        named.sort();
        found.folders = named;
        r.note(HOME, &found, &ident);
        found.files.extend((500..2_000).map(key_at));
        r.note(HOME, &found, &ident);
        found.files.extend((2_000..12_000).map(key_at));
        r.note(HOME, &found, &ident);
        let (map, dropped) = r.wanted();
        assert!(dropped > 0, "more than there is room for");
        assert!(first.keys().all(|k| map.contains_key(k)));
        let given = r.homes[HOME].entries.iter().filter(|e| e.order().0 == 0).map(|e| e.key).collect::<BTreeSet<_>>().len();
        assert!((1_000..7_500).contains(&given) && 2 * given < KEPT_MAX, "two homes have room for all the rules give: {given}");
        let (dev, ino) = ident(&format!("{HOME}/.ssh")).unwrap();
        assert!((0..2_000).all(|n| map.contains_key(&key(dev, ino, format!("key-{n}").as_bytes()))), "each key there before the flood");
    }

    /// What has a link's name in the home is no longer there itself.
    fn linked(links: &[(&'static str, &'static str)]) -> Files {
        let mut f = Files::new();
        f.at.retain(|p, _| !links.iter().any(|(l, _)| *p == full(l) || p.starts_with(&format!("{}/", full(l)))));
        f.links = links.to_vec();
        f.registry = Registry::new();
        f.walk(HOME);
        f
    }

    /// A credential is what its own path makes it, whatever a link to it is
    /// called: one at an agent's login's name opens it to no file, and one of
    /// another credential's name closes no login to its agent, while the link
    /// is there and after.
    #[test]
    fn a_link_changes_nothing_of_what_a_credential_is_by_its_own_path() {
        let login = ".claude/.credentials.json";
        let secrets = ".copilot/mcp-secrets";
        for lsm in [false, true] {
            for (link, to, over, rule) in [
                (login, ".git-credentials", ".git-credentials", Some(4)),
                (login, ".aws/credentials", ".aws/credentials", Some(1)),
                (login, "Sync/a/b/Vault.KDBX", "Sync/a/b/Vault.KDBX", Some(19)),
                (login, ".ssh/clients/key", ".ssh/clients/key", Some(2)),
                (".claude", ".config/gh", ".config/gh/hosts.yml", Some(4)),
                (".copilot", ".docker", ".docker/config.json", Some(15)),
                (secrets, "Sync", "Sync/a/b/Vault.KDBX", None),
                (secrets, ".aws", ".aws/credentials", Some(1)),
                (".npmrc", login, login, None),
                (".ssh/x", ".claude", login, None),
                (".aws", ".claude", login, None),
                (".password-store/x", ".claude", login, None),
            ] {
                let mut f = linked(&[(link, to)]);
                f.w.lsm = lsm;
                let what = format!("{link} to {to}, LSM form {lsm}");
                for gone in [false, true] {
                    if gone {
                        f.links.clear();
                        f.walk(HOME);
                    }
                    let got = f.rule("/tmp/mine", over, How::Rename);
                    if link == secrets && to == "Sync" {
                        assert!(got.is_some(), "{what}, gone: {gone}");
                    } else {
                        assert_eq!(got, rule, "{what}, gone: {gone}");
                    }
                    assert!(f.rule(over, "/tmp/new", How::Rename).is_some(), "{what}, moved away, gone: {gone}");
                }
            }
        }
    }

    /// Where no rule speaks for the file's own path, two links to it of
    /// different credentials' names let nothing be put over it; one of an
    /// agent's login's alone lets the agent renew it.
    #[test]
    fn a_file_two_links_make_different_credentials_is_renewed_by_none() {
        let (login, npm) = ((".claude/.credentials.json", "plain/secret"), (".npmrc", "plain/secret"));
        for (links, renewed) in [(vec![login], true), (vec![npm], false), (vec![login, npm], false)] {
            let mut f = Files::new();
            f.make("plain/secret");
            f.at.retain(|p, _| !links.iter().any(|(l, _)| *p == full(l)));
            f.links = links.clone();
            f.walk(HOME);
            assert_eq!(f.rule("/tmp/mine", "plain/secret", How::Rename).is_none(), renewed, "{links:?}");
            assert!(f.rule("plain/secret", "/tmp/new", How::Rename).is_some());
        }
        let mut f = Files::new();
        f.make("plain/docker/config.json");
        f.at.retain(|p, _| ![".copilot", ".docker"].iter().any(|l| p.starts_with(&full(l))));
        f.links = vec![(".copilot", "plain/docker"), (".docker", "plain/docker")];
        f.walk(HOME);
        assert!(f.rule("/tmp/mine", "plain/docker/config.json", How::Rename).is_some());
    }

    /// The same of a link in one home to a file in another, whichever home is
    /// walked first.
    #[test]
    fn a_link_from_another_home_changes_nothing_of_a_credential() {
        let ident = |p: &str| Some((DEV, p.bytes().fold(7u64, |h, b| h.wrapping_mul(1_000_003) ^ u64::from(b))));
        let other = "/home/other";
        let cred = |home: &str, rel: &str| (format!("{home}/{rel}"), protected_on(LINUX, &format!("{home}/{rel}")).unwrap(), u64::from(DEV), 5);
        for order in [[HOME, other], [other, HOME]] {
            let mut r = Registry::new();
            for home in order {
                let mut found = Found { folders: vec![home.into(), format!("{home}/.claude")], ..Found::default() };
                if home == other {
                    found.files = vec![cred(other, ".npmrc")];
                } else {
                    found.files = vec![cred(HOME, ".claude/.credentials.json")];
                    found.linked = vec![Link { at: format!("{HOME}/.claude/.credentials.json"), to: format!("{other}/.npmrc"), file: Some(policy::CLAUDE_LOGIN), given: true }];
                }
                r.note(home, &found, &ident);
            }
            let (dev, ino) = ident(other).unwrap();
            let (flags, rule) = parts(&r.wanted().0[&key(dev, ino, b".npmrc")]);
            assert_eq!((flags & RENEWED, rule), (0, 3 << 8), "{order:?}");
        }
    }

    /// A folder or a name a rule gives in full is kept however late it comes
    /// and whatever was made before it, and one home's flood takes nothing
    /// from another's.
    #[test]
    fn a_credential_made_after_a_flood_is_kept() {
        // Each as its program writes it, which the rules' own list has not.
        let spelt = ["Maildir", "Documents", "Mail", "Monero", ".config/Bitwarden", ".config/Bitwarden CLI", ".config/Signal", ".config/Slack", ".config/Exodus", ".config/Ledger Live", ".config/Element", ".config/1Password", ".local/share/TelegramDesktop"];
        for place in [".config/google-chrome", ".mozilla/firefox", ".ssh"] {
            let mut f = Files::new();
            f.at.retain(|p, _| ![".aws", "Maildir", "Documents", "Mail"].iter().any(|gone| p.starts_with(&full(gone))));
            f.registry = Registry::new();
            f.walk(HOME);
            f.flood(place, 1_900);
            f.flood(".ssh/", 14_000);
            f.walk(HOME);
            assert!(f.registry.wanted().1 > 0, "{place}: a flood past the room there is");
            for rel in [".aws/credentials", ".config/hub", ".local/share/kwalletd/x"] {
                f.make(rel);
            }
            for rel in spelt {
                f.make(&format!("{rel}/"));
            }
            f.make(".config/Signal/config.json");
            f.make("/home/other/.aws/credentials");
            f.make("/home/other/.ssh/work");
            f.walk(HOME);
            f.walk("/home/other");
            for (rel, rule) in [(".aws", 1), (".aws/credentials", 1), (".config/hub", 15), (".local/share/kwalletd", 20), (".config/Signal/config.json", 5), ("/home/other/.aws", 1), ("/home/other/.ssh/work", 2), ("/home/other/.npmrc", 3)] {
                assert_eq!(f.rule(rel, "/tmp/new", How::Rename), Some(rule), "{rel}, after a flood in {place}");
            }
            for rel in spelt {
                let (dev, ino) = (DEV, f.at[&full(rel)].1.unwrap());
                assert!(f.registry.wanted().0.contains_key(&key(dev, ino, b"")), "{rel}, after a flood in {place}");
                let rule = policy_says(rel, "/tmp/new", true, How::Rename);
                assert!(rule.is_some() && f.rule(rel, "/tmp/new", How::Rename) == rule, "{rel}, after a flood in {place}");
            }
        }
    }

    /// What a rule names that a link leads to is what that rule says, and
    /// what the walk found in it by the link's name is kept too; an agent's
    /// own work and renewal there go on.
    #[test]
    fn what_a_link_finds_in_a_folder_the_rules_name_is_kept_too() {
        for (link, to, mine, rule) in [(".password-store", "Documents", "Documents/bank.gpg", 19), (".password-store/x", ".config", ".config/starship.toml", 19), (".aws", ".claude", ".claude/token", 1), (".password-store", ".claude", ".claude/settings.json", 19), (".password-store", ".claude", ".claude/projects/p.jsonl", 19)] {
            let mut f = Files::new();
            f.make(mine);
            f.at.retain(|p, _| *p != full(link) && !p.starts_with(&format!("{}/", full(link))));
            f.registry = Registry::new();
            f.walk(HOME);
            assert_eq!(f.rule(mine, "/tmp/new", How::Rename), None, "{mine}: no link yet");
            f.links = vec![(link, to)];
            for gone in [false, true] {
                if gone {
                    f.links.clear();
                }
                f.walk(HOME);
                assert_eq!(f.rule(mine, "/tmp/new", How::Rename), Some(rule), "{link} to {to}, gone: {gone}");
                assert_eq!(f.rule("/tmp/mine", mine, How::Rename), Some(rule), "{link} to {to}, gone: {gone}");
                let own = holds_protected_on(LINUX, &full(to)).map(|p| p.rule[2..].parse().unwrap());
                assert_eq!(f.rule(to, "/tmp/new", How::Rename), own, "{to} itself is what its own path says");
                assert_eq!(f.rule("/tmp/mine", &format!("{to}/new.txt"), How::Rename), None, "a new file there");
                assert_eq!(f.rule(".claude/.credentials.json.tmp", ".claude/.credentials.json", How::Rename), None, "the agent's renewal");
            }
        }
    }

    /// What one account's link leads to in another's home is that home's own
    /// walk's to keep: the other account's sessions work there as before.
    #[test]
    fn a_link_into_another_home_that_is_walked_keeps_nothing_there() {
        let ident = |p: &str| Some((DEV, p.bytes().fold(7u64, |h, b| h.wrapping_mul(1_000_003) ^ u64::from(b))));
        let at = |rel: &str| format!("{HOME}/{rel}");
        let link = |rel: &str, to: &str, file| Link { at: at(rel), to: to.to_owned(), file, given: false };
        let found = |to: &str| Found {
            folders: vec![HOME.into(), at(".password-store"), at(".password-store/x")],
            elsewhere: BTreeMap::from([(at(".password-store/x"), to.to_owned())]),
            files: vec![(at(".password-store/x/a.gpg"), policy::PASSWORD_STORE, u64::from(DEV), 5)],
            linked: vec![link(".netrc", &format!("{to}/rc"), protected_on(LINUX, &at(".netrc"))), link(".password-store/x", to, None)],
            ..Found::default()
        };
        let other = "/home/other".to_owned();
        for (homes, to, kept) in [(vec![HOME.to_owned(), other.clone()], "/home/other/work", false), (vec![HOME.to_owned()], "/home/other/work", true), (vec![HOME.to_owned(), other.clone()], "/home/others/work", true), (vec![HOME.to_owned(), other], "/home/dev/work", true), (vec![HOME.to_owned(), "/home".to_owned()], "/home/shared/work", true), (vec![HOME.to_owned(), "/home/dev/sub".to_owned()], "/home/dev/sub/work", false)] {
            let mut r = Registry::new();
            r.homes(&homes);
            for walk in 0..3 {
                // The last after the links are gone.
                r.note(HOME, &if walk < 2 { found(to) } else { Found { folders: vec![HOME.into()], ..Found::default() } }, &|p| ident(&p.replace(&at(".password-store/x"), to)));
                let (map, _) = r.wanted();
                let (dev, ino) = ident(to).unwrap();
                let names: &[&[u8]] = if walk < 2 { &[b"", b"rc"] } else { &[b""] };
                let whole = map.get(&key(dev, ino, b"")).is_some_and(|v| parts(v).0 & ALL != 0);
                assert_eq!(whole, kept, "{to}, walk {walk}: everything in it");
                for name in names {
                    assert_eq!(map.contains_key(&key(dev, ino, name)), kept, "{to}, walk {walk}, {}", String::from_utf8_lossy(name));
                }
                let (dev, ino) = ident(&at(".password-store")).unwrap();
                assert_eq!(map.contains_key(&key(dev, ino, b"")), walk < 2, "the home's own");
            }
        }
    }

    /// Folders carried on from links that are gone are not what the next walk
    /// makes room for.
    #[test]
    fn what_is_carried_on_takes_no_room_from_the_walk() {
        let mut f = Files::new();
        for n in 0..50 {
            f.make(&format!("plain/{n}/key"));
        }
        f.links = vec![(".ssh/l", "plain")];
        f.walk(HOME);
        assert!(f.registry.known(HOME).folders.iter().filter(|p| p.contains("/.ssh/l")).count() > 50);
        f.links.clear();
        f.walk(HOME);
        let known = f.registry.known(HOME);
        assert_eq!(known.folders.iter().filter(|p| p.contains("/.ssh/l")).count(), 0);
        assert!(known.links.is_empty(), "nor the links that are gone");
        assert_eq!(f.rule("plain/7", "/tmp/new", How::Rename), Some(2), "kept all the same");
    }

    /// An ordinary file a session's link gave a credential's name is its own
    /// again once the link is gone.
    #[test]
    fn a_file_is_kept_for_a_link_only_while_the_link_is_there() {
        let mut f = Files::new();
        f.make("work/app/src/deep/table.rs");
        f.links = vec![(".ssh/id_far", "work/app/src/deep/table.rs")];
        f.walk(HOME);
        for (old, rule) in [("work/app/src/deep/table.rs", 2), ("work/app/src/deep", 6), ("work/app", 6)] {
            assert_eq!(f.rule(old, "/tmp/new", How::Rename), Some(rule), "{old}");
        }
        f.links.clear();
        f.walk(HOME);
        for old in ["work/app/src/deep/table.rs", "work/app/src/deep", "work/app"] {
            assert_eq!(f.rule(old, "/tmp/new", How::Rename), None, "{old}, the link gone");
        }
    }

    /// With the daemon gone, a remote login's own process started since still
    /// renews a login, as the developer's own does; an agent's inside that
    /// login does not, and nothing else of the login's session is let through.
    #[test]
    fn a_daemon_gone_refuses_a_remote_login_no_renewal() {
        use crate::outside::{keep, reads::SESSION_LOGIN};
        for lsm in [false, true] {
            for window in [false, true] {
                for (flags, through) in [(SESSION_LOGIN, true), (0, false)] {
                    let mut f = Files::new();
                    f.w.lsm = lsm;
                    if window {
                        f.w.caller_out();
                        f.w.window_in(4242, 500, 0x53, 1, flags);
                    } else {
                        let cg = f.w.cgroup(1, 0x53, None);
                        f.w.caller_in(cg);
                        f.w.session(0x53, flags);
                    }
                    f.w.pending(4242, 500, 2);
                    let (now, renewal) = (f.w.now_ns, ("/tmp/mine", ".claude/.credentials.json"));
                    f.w.lineage(1, now);
                    assert_eq!(f.rule(renewal.0, renewal.1, How::Rename), Some(11), "the word standing");
                    let old = keep::lineage_value(1, now - crate::outside::progs::LIVE_NS - 1);
                    for gone in [old, keep::withdrawn(Some(&old))] {
                        f.w.m.insert(crate::outside::progs::tests::fds().lineage, &0u32.to_le_bytes(), &gone);
                        let what = format!("flags {flags}, window {window}, LSM form {lsm}");
                        assert_eq!(f.rule(renewal.0, renewal.1, How::Rename), (!through).then_some(11), "{what}");
                        assert_eq!(f.rule("/tmp/mine", ".npmrc", How::Rename), Some(3), "{what}: another credential");
                        assert_eq!(f.rule(".aws", "/tmp/new", How::Rename), Some(1), "{what}: a folder");
                    }
                }
            }
        }
    }

    /// A process the daemon has not applied yet, in an agent's session's
    /// cgroup, may be a script's, and renews nothing until it is; what it
    /// may do besides is as before, and the developer's own new process is
    /// not asked of.
    #[test]
    fn a_process_not_applied_yet_renews_no_login() {
        for lsm in [false, true] {
            let mut f = Files::new();
            f.w.lsm = lsm;
            f.w.lineage(1, f.w.now_ns + 1_000_000_000_000);
            f.w.pending(4242, 500, 2);
            assert_eq!(f.rule("/tmp/mine", ".claude/.credentials.json", How::Rename), Some(11), "LSM form {lsm}");
            let e = f.refused("/tmp/mine", ".claude/.credentials.json", How::Rename);
            assert_eq!((e.level, e.cgid), (2, 0), "told as a script's");
            assert_eq!(f.rule("work/app/src/main.rs", "work/app/src/lib.rs", How::Rename), None);
            assert_eq!(f.rule("/tmp/mine", "/tmp/new", How::Rename), None);
            let stalled = f.w.now_ns - crate::outside::progs::LIVE_NS - 1;
            f.w.lineage(1, stalled);
            assert_eq!(f.rule("/tmp/mine", ".claude/.credentials.json", How::Rename), Some(11), "a daemon that has stalled, LSM form {lsm}");
            let gone = crate::outside::keep::withdrawn(Some(&crate::outside::keep::lineage_value(1, stalled)));
            f.w.m.insert(crate::outside::progs::tests::fds().lineage, &0u32.to_le_bytes(), &gone);
            assert_eq!(f.rule("/tmp/mine", ".claude/.credentials.json", How::Rename), Some(11), "a daemon that has ended, LSM form {lsm}");
            f.w.lineage(3, stalled);
            assert_eq!(f.rule("/tmp/mine", ".claude/.credentials.json", How::Rename), None, "applied before it stalled, LSM form {lsm}");
            f.w.lineage(3, f.w.now_ns + 1_000_000_000_000);
            assert_eq!(f.rule("/tmp/mine", ".claude/.credentials.json", How::Rename), None, "applied, LSM form {lsm}");
            f.w.lineage(1, f.w.now_ns + 1_000_000_000_000);
            let mut dev = f.by_developer();
            assert_eq!(dev.rule("/tmp/mine", ".claude/.credentials.json", How::Rename), None, "the developer's own");
        }
    }
}
