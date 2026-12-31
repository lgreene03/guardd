//! Random acts of two agents' sessions and the developer on a few folders
//! beside a project, held against a plain record of who made each: a check on
//! whose each folder is taken to be that shares nothing with how it is kept.

use std::collections::{BTreeMap, BTreeSet};

use model::{AgentKind, AgentTag, ProcessToken};

/// What is told of each act, by a session or by the developer (none), and
/// judges it. A folder is given by its number, which stays its own, and path.
pub trait Told {
    /// Whether an act is told of when it is asked for, so that one refused is
    /// not done and one let through may fail.
    const ASKED: bool;
    fn made(&mut self, by: Option<&AgentTag>, folder: u8, path: &str);
    fn removed(&mut self, by: Option<&AgentTag>, folder: u8, path: &str);
    /// The folder `from` given the name `to`, over the empty one `there` or,
    /// with `swap`, in exchange for it. Gives the folders refused: once
    /// moved, each is moved aside, to the name [`held`] gives.
    fn moved(&mut self, by: Option<&AgentTag>, from: (u8, &str), to: &str, there: Option<u8>, swap: bool) -> Vec<u8>;
    /// Whether a session's write of a project's settings is let through.
    fn lets(&mut self, by: &AgentTag, path: &str) -> bool;
}

/// The name a folder refused at `path` is moved aside to.
pub fn held(path: &str, folder: u8) -> String {
    format!("{path}.held-{folder}")
}

const DEVELOPER: usize = 2;

#[derive(Clone)]
struct Folder {
    by: usize,
    id: u8,
    /// Whether a session wrote settings in it.
    written: bool,
}

/// The folders there, by path.
#[derive(Default)]
struct Disk(BTreeMap<String, Folder>);

impl Disk {
    fn under(&self, at: &str) -> Vec<String> {
        self.0.keys().filter(|k| k.strip_prefix(at).is_some_and(|r| r.is_empty() || r.starts_with('/'))).cloned().collect()
    }

    fn take(&mut self, at: &str) -> Vec<(String, Folder)> {
        self.under(at).into_iter().filter_map(|k| Some((k[at.len()..].to_owned(), self.0.remove(&k)?))).collect()
    }

    fn put(&mut self, at: &str, all: Vec<(String, Folder)>) {
        self.0.extend(all.into_iter().map(|(rest, f)| (format!("{at}{rest}"), f)));
    }

    fn rename(&mut self, from: &str, to: &str, swap: bool) {
        let (moved, there) = (self.take(from), self.take(to));
        self.put(to, moved);
        if swap {
            self.put(from, there);
        }
    }

    /// Whether `path`'s parent is there, the yard always being.
    fn can_hold(&self, yard: &str, path: &str) -> bool {
        path.rsplit_once('/').is_some_and(|(p, _)| p == yard || self.0.contains_key(p))
    }
}

/// `cases` runs of a few acts each, in the folder `yard` where the sessions'
/// project is. Settings are written only in a tree the writer made, in no
/// folder of the developer's in it, and what was written never comes to be in
/// a tree of the developer's; a new tree takes them at once.
pub fn check<G: Told>(yard: &str, cases: u64, new: impl Fn(&[AgentTag]) -> G) {
    let who = ["1.1", "2.1"].map(|s| AgentTag { kind: AgentKind::ClaudeCode, session: s.into(), root_token: ProcessToken::for_test(1, 1), outer: None });
    let paths: Vec<String> = ["a", "b", "dev"].iter().flat_map(|t| ["", "/s", "/s/u"].map(|r| format!("{yard}/{t}{r}"))).collect();
    let top_of = |p: &str| p[..p[yard.len() + 1..].find('/').map_or(p.len(), |n| yard.len() + 1 + n)].to_owned();
    let (mut written, mut carried) = (0, 0);
    for case in 0..cases {
        let mut x = (case + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut any = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let mut guard = new(&who);
        let mut disk = Disk::default();
        let mut acts: Vec<String> = Vec::new();
        let mut names: BTreeSet<String> = BTreeSet::new();
        // The sessions that moved a folder, which may hold links, or asked to
        // remove the one all are in.
        let mut movers: BTreeSet<usize> = BTreeSet::new();
        for (n, p) in paths[6..6 + any(3) + 1].iter().enumerate() {
            disk.0.insert(p.clone(), Folder { by: DEVELOPER, id: n as u8 + 1, written: false });
            names.insert(p.clone());
        }
        for step in 0..16_u8 {
            let by = [0, 0, 0, 0, 1, DEVELOPER][any(6)];
            let tag = who.get(by);
            let act = any(8);
            let now: Vec<String> = disk.0.keys().filter(|k| act > 1 && paths.contains(k)).cloned().collect();
            let a = if now.is_empty() { &paths[any(paths.len())] } else { &now[any(now.len())] };
            let b = &paths[any(paths.len())];
            let apart = a != b && !a.starts_with(&format!("{b}/")) && !b.starts_with(&format!("{a}/"));
            let there = disk.0.get(b).map(|f| f.id);
            match act {
                0 | 1 if !disk.0.contains_key(a) && disk.can_hold(yard, a) => {
                    acts.push(format!("{by} makes {a}"));
                    guard.made(tag, 10 + step, a);
                    disk.0.insert(a.clone(), Folder { by, id: 10 + step, written: false });
                    let new = names.insert(a.clone()) && top_of(a) == *a;
                    if let Some(t) = tag.filter(|_| new && !movers.contains(&by)) {
                        assert!(guard.lets(t, &format!("{a}/.vscode/tasks.json")), "a new tree of its own: {acts:?}");
                        disk.0.get_mut(a).expect("made").written = true;
                    }
                }
                // The folder they are all in, which is not empty.
                2 if G::ASKED && any(6) == 0 => {
                    acts.push(format!("{by} asks to remove {yard}"));
                    guard.removed(tag, 0, yard);
                    movers.insert(by);
                }
                2 if disk.0.contains_key(a) && (G::ASKED || disk.under(a).len() == 1) => {
                    acts.push(format!("{by} removes {a}"));
                    guard.removed(tag, disk.0[a].id, a);
                    if disk.under(a).len() == 1 {
                        disk.0.remove(a);
                    }
                }
                3..6 if apart && disk.0.contains_key(a) && disk.can_hold(yard, b) => {
                    let swap = act == 5;
                    if swap && there.is_none() || !swap && disk.under(b).len() > 1 {
                        continue;
                    }
                    let refused = guard.moved(tag, (disk.0[a].id, a), b, there, swap);
                    names.insert(b.clone());
                    movers.insert(by);
                    acts.push(format!("{by} {} {a} {b}, refused {refused:?}", if swap { "swaps" } else { "renames" }));
                    if G::ASKED && (!refused.is_empty() || any(8) == 0) {
                        continue;
                    }
                    disk.rename(a, b, swap);
                    carried += usize::from(refused.is_empty() && tag.is_some() && [a, b].iter().any(|p| disk.0.get(*p).is_some_and(|f| f.written)));
                    for id in refused {
                        let Some(from) = disk.0.iter().find(|(_, f)| f.id == id).map(|(k, _)| k.clone()) else { continue };
                        let to = held(&from, id);
                        disk.rename(&from, &to, false);
                        disk.under(&to).iter().for_each(|p| disk.0.get_mut(p).expect("there").written = false);
                    }
                    // What the developer moves is as the developer wants it.
                    if by == DEVELOPER {
                        for p in [a, b].iter().flat_map(|p| disk.under(p)).collect::<Vec<_>>() {
                            disk.0.get_mut(&p).expect("there").written = false;
                        }
                    }
                }
                6 | 7 if disk.0.contains_key(a) => {
                    let Some(t) = tag else { continue };
                    if guard.lets(t, &format!("{a}/.vscode/tasks.json")) {
                        acts.push(format!("{by} writes in {a}"));
                        assert!(disk.0[&top_of(a)].by == by && disk.0[a].by != DEVELOPER, "not its own: {acts:?}");
                        disk.0.get_mut(a).expect("there").written = true;
                        written += 1;
                    }
                }
                _ => {}
            }
            for (p, _) in disk.0.iter().filter(|(_, f)| f.written) {
                assert!(disk.0.get(&top_of(p)).is_none_or(|t| t.by != DEVELOPER), "{p} is in the developer's: {acts:?}");
            }
        }
    }
    let cases = cases as usize;
    assert!(written > cases / 10 && carried > cases / 100, "too little was let through to say anything: {written} written, {carried} moved");
}
