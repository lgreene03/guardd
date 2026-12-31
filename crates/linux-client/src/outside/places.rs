//! A socket's place: the socket files made outside every session, and the
//! folders above them, which the place programs keep from a session's
//! removal and renaming (`progs.rs`, [`Prog::Made`](super::progs::Prog)).
//! The programs keep what is made once they are loaded; what was made
//! before is found here at the start, from the kernel's own list of bound
//! sockets (`diag.rs`), each by the device and inode its socket holds, with
//! the folders above it on the way to it, but none a session's process
//! holds. Here too each place is named for the daemon's telling: its path
//! and the rule it falls under, by what it is.

use std::collections::HashMap;

use super::diag::Bound;
use super::progs::{FOLDERS_UP, GUARD_ABOVE, GUARD_FILE, GUARD_MAX, GUARD_OWN, GUARD_TRACE, TRACE_MAX, R_MULTIPLEXER, R_OTHER_APP, R_SSH_AGENT, R_USER_MANAGER};

/// What the kernel holds of a path, its last name's link not followed:
/// its superblock's device, in the kernel's own form, its inode's number,
/// its mount, and whether it is a folder or a socket file (`ident.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts {
    pub dev: u32,
    pub ino: u64,
    pub mnt: u32,
    pub dir: bool,
    pub sock: bool,
}

/// A place, named: its path, the rule a session's taking it falls under,
/// and whether it is a folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Known {
    pub path: Vec<u8>,
    pub rule: u32,
    pub folder: bool,
}

/// What the survey found: the files and folders to keep, by device and
/// inode, and each named.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Survey {
    pub files: Vec<(u32, u64)>,
    pub folders: Vec<(u32, u64)>,
    pub known: HashMap<(u32, u64), Known>,
}

/// The rule a session's taking of the place at `path` falls under, by what
/// listens there: an SSH agent's socket (R-007), as R-007 names them; the
/// account's service manager's or session bus's (R-017); a terminal
/// multiplexer's server's (R-016); any other's (R-018), whose taking would
/// have the developer's own programs act for the session.
pub fn rule_of(path: &[u8]) -> u32 {
    let p = String::from_utf8_lossy(path);
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let (dir, file) = p.rsplit_once('/').unwrap_or(("", &p));
    let parent = dir.rsplit_once('/').map_or(dir, |(_, d)| d);
    // A path in an account's runtime folder, `/run/user/UID/REST`.
    let runtime = |rest: &str| p.strip_prefix("/run/user/").and_then(|r| r.split_once('/')).is_some_and(|(uid, tail)| digits(uid) && tail == rest);
    if file == "S.gpg-agent.ssh" || runtime("gcr/ssh") || runtime("keyring/ssh") || (parent.starts_with("ssh-") && file.starts_with("agent.")) || p.contains("/.ssh/agent/") {
        R_SSH_AGENT
    } else if runtime("systemd/private") || runtime("bus") {
        R_USER_MANAGER
    } else if parent.strip_prefix("tmux-").is_some_and(digits) || p.contains("/screen/S-") {
        R_MULTIPLEXER
    } else {
        R_OTHER_APP
    }
}

/// How strong a rule is for a folder above sockets of several: the first
/// of R-007, R-017, R-016, then any other.
fn rank(rule: u32) -> usize {
    [R_SSH_AGENT, R_USER_MANAGER, R_MULTIPLEXER].iter().position(|r| *r == rule).unwrap_or(3)
}

/// The folder a path is in, none for the root.
fn parent(path: &[u8]) -> Option<&[u8]> {
    match path.iter().rposition(|c| *c == b'/')? {
        0 if path.len() > 1 => Some(&path[..1]),
        0 => None,
        i => Some(&path[..i]),
    }
}

/// Every socket file and folder to keep, from the bound sockets `bounds`,
/// only those whose socket `outside` says a process outside every session
/// holds, each file checked against what `stat` finds at its name before
/// its folders are kept by the name's way.
pub fn survey(bounds: &[Bound], outside: &dyn Fn(u32) -> bool, stat: &dyn Fn(&[u8]) -> Option<Facts>) -> Survey {
    let mut s = Survey::default();
    for b in bounds {
        let Some((dev, ino32)) = b.vfs else { continue };
        if !outside(b.sock) || b.name.first().is_none_or(|c| *c == 0) {
            continue;
        }
        let rule = rule_of(&b.name);
        // The name leads to the bound file still, here: its inode at full
        // width, and its way gives the folders above it.
        let here = if b.name[0] == b'/' { stat(&b.name).filter(|f| f.sock && f.dev == dev && f.ino as u32 == ino32) } else { None };
        let ino = here.map_or(u64::from(ino32), |f| f.ino);
        s.files.push((dev, ino));
        s.known.insert((dev, ino), Known { path: b.name.clone(), rule, folder: false });
        if here.is_none() {
            continue;
        }
        let mut at = parent(&b.name);
        for _ in 0..FOLDERS_UP {
            let Some(p) = at.filter(|p| *p != b"/") else { break };
            let (Some(f), Some(up)) = (stat(p), parent(p).and_then(stat)) else { break };
            // A mount's root is a mount point no one renames: the folder
            // above is on another mount, though it may be the same file
            // system's.
            if !f.dir || f.dev != dev || up.mnt != f.mnt {
                break;
            }
            s.folders.push((f.dev, f.ino));
            let k = s.known.entry((f.dev, f.ino)).or_insert_with(|| Known { path: p.to_vec(), rule, folder: true });
            if rank(rule) < rank(k.rule) {
                k.rule = rule;
            }
            at = parent(p);
        }
    }
    s
}

/// The folders held from a session's renaming for the paths closed to
/// sessions, `closed` (R-026): a closed path that is a folder, and every
/// folder above each closed path, from the nearest that is there, so that one
/// made later has its place held too, up to `/`, [`FOLDERS_UP`] at most for
/// each, each once, by the device and inode `stat` gives it, its last name's
/// link not followed, and named. A program outside every session, as a
/// self-hosted runner reads its own `runsvc.sh` and `.env`, reads a closed
/// path by its path, so a folder renamed above it and one of a session's own
/// made in its place would be read in its stead; a cover holds the name, not
/// the place.
pub fn closed_folders(closed: &[String], stat: &dyn Fn(&[u8]) -> Option<Facts>) -> Vec<((u32, u64), Known)> {
    let mut out: Vec<((u32, u64), Known)> = Vec::new();
    for c in closed {
        // The nearest path there, the closed one or a folder above it.
        let mut at = Some(c.as_bytes());
        let first = loop {
            match at {
                Some(p) if p != b"/" => match stat(p) {
                    Some(f) => break Some(f),
                    None => at = parent(p),
                },
                _ => break None,
            }
        };
        let Some(first) = first else { continue };
        // A closed file's place is its folder's.
        if !first.dir {
            at = at.and_then(parent);
        }
        // Each folder up to `/`, across mounts: a mount point is never
        // renamed (`vfs_rename`), and the folders above one may be.
        for _ in 0..FOLDERS_UP {
            let Some(p) = at.filter(|p| *p != b"/") else { break };
            let Some(f) = stat(p).filter(|f| f.dir) else { break };
            if !out.iter().any(|(k, _)| *k == (f.dev, f.ino)) {
                out.push(((f.dev, f.ino), Known { path: p.to_vec(), rule: super::progs::R_CLOSED, folder: true }));
            }
            at = parent(p);
        }
    }
    out
}

/// The most paths `--test-guard-place` names.
pub const TEST_PLACES_MAX: usize = 8;

/// One of Guard's own places, as the guard map holds it: its device and inode
/// as the programs read them, what it is (`GUARD_FILE`, `GUARD_OWN`,
/// `GUARD_ABOVE`, together where it is more than one), and where it was found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardPlace {
    pub dev: u32,
    pub ino: u64,
    pub bits: u32,
    pub path: Vec<u8>,
}

/// What the survey of Guard's own places found: at most `GUARD_MAX` of them,
/// and how many more there were than that, which are not kept.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct GuardSurvey {
    pub places: Vec<GuardPlace>,
    pub cut: usize,
}

/// Guard's own places by what `stat` finds now: each of `files` that is there
/// is a file of Guard's, each of `folders` a folder of its own, and each of
/// `decoys` the same by what it is; and the folders above each, up to
/// [`FOLDERS_UP`] of them and never `/`, across mounts, none twice. A place
/// that is gone, or of a kind its list does not name, is left out. Files
/// and folders of Guard's own come before the folders above them, so that a
/// full map leaves out the folders above first. The work is bounded by the
/// lists: each path is looked at once, and each folder above once, however
/// many places it is above.
pub fn guard_survey(files: &[Vec<u8>], folders: &[Vec<u8>], decoys: &[Vec<u8>], stat: &dyn Fn(&[u8]) -> Option<Facts>) -> GuardSurvey {
    let mut out = GuardSurvey::default();
    let mut at: HashMap<(u32, u64), usize> = HashMap::new();
    // Each inode left out is counted once, however many names lead to it.
    let mut cut: std::collections::HashSet<(u32, u64)> = std::collections::HashSet::new();
    let mut add = |f: Facts, bits: u32, path: &[u8], out: &mut GuardSurvey| match at.get(&(f.dev, f.ino)) {
        Some(i) => out.places[*i].bits |= bits,
        None if out.places.len() < GUARD_MAX => {
            at.insert((f.dev, f.ino), out.places.len());
            out.places.push(GuardPlace { dev: f.dev, ino: f.ino, bits, path: path.to_vec() });
        }
        None => {
            cut.insert((f.dev, f.ino));
        }
    };
    // Each path looked at once, whatever it is above.
    let mut seen: HashMap<Vec<u8>, Option<Facts>> = HashMap::new();
    let mut look = |p: &[u8]| *seen.entry(p.to_vec()).or_insert_with(|| stat(p));
    let mut above: Vec<Vec<u8>> = Vec::new();
    for (list, kind) in [(files, GUARD_FILE), (folders, GUARD_OWN), (decoys, 0)] {
        for path in list {
            let Some(f) = look(path) else { continue };
            let bits = match (kind, f.dir) {
                (GUARD_FILE, false) => GUARD_FILE,
                (GUARD_OWN, true) | (0, true) => GUARD_OWN,
                (0, false) => GUARD_FILE,
                _ => continue,
            };
            add(f, bits, path, &mut out);
            above.push(path.clone());
        }
    }
    for path in &above {
        let mut up = parent(path);
        for _ in 0..FOLDERS_UP {
            let Some(p) = up.filter(|p| *p != b"/") else { break };
            if let Some(f) = look(p).filter(|f| f.dir) {
                add(f, GUARD_ABOVE, p, &mut out);
            }
            up = parent(p);
        }
    }
    out.cut = cut.len();
    out
}

/// The records of what happened by what `stat` finds now: each of `paths` that
/// is there and is no folder, at most `TRACE_MAX` of them, each inode once and
/// none that `taken` holds already, which is Guard's own and keeps its bits.
/// What is left out for want of room is counted. Each is a place of the kind
/// `GUARD_TRACE`, which no descriptor holds open: a held descriptor would keep
/// a rotated log's blocks alive, so an inode that ends takes its entry away
/// with it, and the next pass puts back what is still there.
pub fn trace_survey(paths: &[Vec<u8>], taken: &std::collections::HashSet<(u32, u64)>, stat: &dyn Fn(&[u8]) -> Option<Facts>) -> GuardSurvey {
    let mut out = GuardSurvey::default();
    let mut seen: std::collections::HashSet<(u32, u64)> = std::collections::HashSet::new();
    let mut cut: std::collections::HashSet<(u32, u64)> = std::collections::HashSet::new();
    for path in paths {
        let Some(f) = stat(path).filter(|f| !f.dir) else { continue };
        let key = (f.dev, f.ino);
        if taken.contains(&key) || !seen.insert(key) {
            continue;
        }
        if out.places.len() < TRACE_MAX {
            out.places.push(GuardPlace { dev: f.dev, ino: f.ino, bits: GUARD_TRACE, path: path.clone() });
        } else {
            cut.insert(key);
        }
    }
    out.cut = cut.len();
    out
}

/// What a pass of holds made: each place held, by its device and inode, with
/// what holds it; what could not be held, named, and why; and what was held
/// before and is wanted no more.
pub struct GuardHeld<F> {
    pub held: std::collections::BTreeMap<(u32, u64), F>,
    pub errors: Vec<String>,
    pub not_held: Vec<String>,
    pub left: std::collections::BTreeMap<(u32, u64), F>,
}

/// Hold each of `places`: what already holds one is kept, else `open` makes
/// the hold, and `put` writes its entry in the guard map. A place that cannot
/// be opened, or whose entry cannot be written, is named and said and left
/// out, since an inode that is not in the map is not held whatever holds it,
/// and every other place goes on. Whatever was held and is no place now is
/// returned in `left`, for its entry to be taken away before it is let go.
pub fn guard_hold<F>(
    places: &[GuardPlace],
    mut before: std::collections::BTreeMap<(u32, u64), F>,
    open: &mut dyn FnMut(&GuardPlace) -> Option<F>,
    put: &mut dyn FnMut(&GuardPlace) -> Result<(), String>,
    name: &dyn Fn(&[u8]) -> String,
) -> GuardHeld<F> {
    let mut out = GuardHeld { held: std::collections::BTreeMap::new(), errors: Vec::new(), not_held: Vec::new(), left: std::collections::BTreeMap::new() };
    for p in places {
        let key = (p.dev, p.ino);
        let named = name(&p.path);
        let Some(hold) = before.remove(&key).or_else(|| open(p)) else {
            out.errors.push(format!("{named} changed as it was held"));
            out.not_held.push(named);
            continue;
        };
        if let Err(e) = put(p) {
            out.errors.push(format!("{named}: {e}"));
            out.not_held.push(named);
            continue;
        }
        out.held.insert(key, hold);
    }
    out.left = before;
    out
}

/// The keys the guard map holds that no place of `places` is: entries for
/// what is gone, to be taken away before the descriptor that held each is
/// let go.
pub fn guard_stale(keys: &[Vec<u8>], places: &[GuardPlace]) -> Vec<Vec<u8>> {
    let wanted: std::collections::HashSet<[u8; 16]> = places.iter().map(|p| super::tables::program_key(p.dev, p.ino)).collect();
    keys.iter().filter(|k| !<[u8; 16]>::try_from(k.as_slice()).is_ok_and(|a| wanted.contains(&a))).cloned().collect()
}

/// Whether an entry the map holds, `have`, is what `bits` says: the map is
/// written only where it is not.
pub fn guard_current(have: Option<&[u8]>, bits: u32) -> bool {
    have == Some(&bits.to_le_bytes()[..])
}

/// Whether `/proc/PID/cgroup`'s text puts the process in Guard's hierarchy
/// `hid` below its root: in a session. Read as bytes, Guard's line alone;
/// none for one that could not be read.
pub fn in_session(cgroup: Option<&[u8]>, hid: i32) -> bool {
    let id = hid.to_string();
    cgroup.is_some_and(|text| {
        text.split(|c| *c == b'\n').any(|l| {
            let mut f = l.splitn(3, |c| *c == b':');
            f.next() == Some(id.as_bytes()) && f.nth(1).is_some_and(|path| !path.is_empty() && path != b"/")
        })
    })
}

/// How long a place a naming of the places did not find waits before it
/// is looked for again.
const FRESH: std::time::Duration = std::time::Duration::from_secs(5);

/// Whether the places are named again from the machine for a place not
/// named: `at`, when they were last; `missed`, when one made since its
/// record came last did not find it; `now`, when its batch of records was
/// taken, after each of them was written.
pub fn remake_due(at: Option<std::time::Instant>, missed: Option<std::time::Instant>, now: std::time::Instant) -> bool {
    at.is_none_or(|t| t < now) && missed.is_none_or(|t| now.saturating_duration_since(t) >= FRESH)
}

/// The socket's inode a `/proc/PID/fd` link names, as `socket:[N]`.
pub fn socket_inode(link: &[u8]) -> Option<u32> {
    std::str::from_utf8(link.strip_prefix(b"socket:[")?.strip_suffix(b"]")?).ok()?.parse().ok()
}

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{HashMap, HashSet};
    use std::os::fd::BorrowedFd;
    use std::os::unix::ffi::OsStrExt;
    use std::time::Instant;

    use super::{FRESH, Facts, Known, Survey, in_session, remake_due, socket_inode, survey};
    use crate::outside::sys::Sys;
    use crate::outside::ident;
    use crate::outside::tables::program_key;

    /// What the kernel holds of `path`, whose last name's link is never
    /// followed, its device and inode as the programs read them.
    pub fn stat(table: &ident::Table, path: &[u8]) -> Option<Facts> {
        let f = table.of_path(path, false)?;
        Some(Facts { dev: f.id.dev, ino: f.id.ino, mnt: f.id.mnt, dir: f.dir, sock: f.sock })
    }

    /// Who holds each socket, by its inode: a process outside every
    /// session, and a session's, one in Guard's hierarchy `hid` below its
    /// root or one of `window` (a window's, not moved yet). A process whose
    /// cgroup cannot be read counts as outside, so the survey fails closed.
    #[derive(Default)]
    pub struct Holders {
        pub outside: HashSet<u32>,
        pub session: HashSet<u32>,
    }

    pub fn holders(hid: i32, window: &[u32]) -> Holders {
        let mut out = Holders::default();
        let Ok(procs) = std::fs::read_dir("/proc") else { return out };
        for p in procs.flatten() {
            let Some(pid) = p.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
            let cgroup = std::fs::read(format!("/proc/{pid}/cgroup")).ok();
            let set = if in_session(cgroup.as_deref(), hid) || window.contains(&pid) { &mut out.session } else { &mut out.outside };
            let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
            for fd in fds.flatten() {
                if let Some(ino) = std::fs::read_link(fd.path()).ok().and_then(|l| socket_inode(l.as_os_str().as_bytes())) {
                    set.insert(ino);
                }
            }
        }
        out
    }

    /// How many bound sockets the start's survey looks at, at most.
    pub const SURVEY_MAX: usize = 8192;

    /// The places now: every bound socket's that a process outside every
    /// session holds, the first [`SURVEY_MAX`] of them.
    pub fn take(hid: i32, window: &[u32]) -> Result<Survey, String> {
        let h = holders(hid, window);
        let mut bounds = crate::outside::diag::dump()?;
        bounds.retain(|b| b.vfs.is_some() && h.outside.contains(&b.sock));
        bounds.truncate(SURVEY_MAX);
        let table = ident::Table::read();
        Ok(survey(&bounds, &|s| h.outside.contains(&s), &|p| stat(&table, p)))
    }

    /// The survey's files and folders put in the maps, each for no inode in
    /// particular, where the made program has not kept it already. Gives
    /// what could not be put.
    pub fn fill(sys: &Sys, files: BorrowedFd<'_>, folders: BorrowedFd<'_>, s: &Survey) -> Vec<String> {
        let mut left = Vec::new();
        for (map, keys) in [(files, &s.files), (folders, &s.folders)] {
            for (dev, ino) in keys {
                let key = program_key(*dev, *ino);
                let r = match sys.contains(map, &key, 8) {
                    Ok(true) => Ok(()),
                    Ok(false) => sys.update(map, &key, &0u64.to_le_bytes()),
                    Err(e) => Err(e),
                };
                if let Err(e) = r {
                    left.push(format!("device {dev:#x} inode {ino}: {e}"));
                }
            }
        }
        left
    }

    /// The places named, made again from the machine when one is asked
    /// for that is not named, as [`remake_due`] says: at most once for each
    /// batch of records, `now` when it was taken, and a place that one made
    /// since its record did not find is not looked for again for five
    /// seconds.
    #[derive(Default)]
    pub struct Cache {
        at: Option<Instant>,
        known: HashMap<(u32, u64), Known>,
        missed: HashMap<(u32, u64), Instant>,
    }

    impl Cache {
        pub fn get(&mut self, dev: u32, ino: u64, now: Instant) -> Option<Known> {
            let key = (dev, ino);
            if !self.known.contains_key(&key) && remake_due(self.at, self.missed.get(&key).copied(), now) {
                self.at = Some(now);
                if let Ok(b) = crate::outside::diag::dump() {
                    let table = ident::Table::read();
                    self.known = survey(&b, &|_| true, &|p| stat(&table, p)).known;
                }
                self.missed.retain(|_, t| now.saturating_duration_since(*t) < FRESH);
                if !self.known.contains_key(&key) {
                    self.missed.insert(key, now);
                }
            }
            self.known.get(&key).cloned()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outside::progs::R_MULTIPLEXER;
    use std::collections::HashSet;

    /// A place bound just after the places were named, its record the
    /// next batch's, is looked for again at once, as tmux's default socket,
    /// bound so, would else be told by its name under R-018; within a batch,
    /// after the batch was taken, a naming has seen each of its places; and
    /// a place a naming since its record still did not find waits.
    #[test]
    fn a_place_not_named_is_looked_for_once_a_batch_and_a_missed_one_waits() {
        use std::time::{Duration, Instant};
        let t = Instant::now();
        let ms = |n| t + Duration::from_millis(n);
        assert!(remake_due(None, None, t), "never named");
        assert!(remake_due(Some(t), None, ms(10)), "named 10 ms before this batch: looked for again");
        assert!(!remake_due(Some(ms(10)), None, ms(10)), "named for this batch already");
        assert!(!remake_due(Some(ms(10)), Some(ms(10)), ms(20)), "missed since its record, 10 ms ago: waits");
        assert!(remake_due(Some(ms(10)), Some(ms(10)), ms(5010)), "missed five seconds ago: looked for again");
    }

    #[test]
    fn a_place_falls_under_the_rule_of_what_listens_there() {
        for (path, rule) in [
            ("/run/user/1000/systemd/private", R_USER_MANAGER),
            ("/run/user/1000/bus", R_USER_MANAGER),
            ("/run/user/1000/gnupg/S.gpg-agent.ssh", R_SSH_AGENT),
            ("/home/dev/.gnupg/S.gpg-agent.ssh", R_SSH_AGENT),
            ("/run/user/1000/gcr/ssh", R_SSH_AGENT),
            ("/run/user/1000/keyring/ssh", R_SSH_AGENT),
            ("/tmp/ssh-XXXXabcd/agent.4242", R_SSH_AGENT),
            ("/home/dev/.ssh/agent/s.abc.agent.def", R_SSH_AGENT),
            ("/tmp/tmux-1000/default", R_MULTIPLEXER),
            ("/run/screen/S-dev/4242.pts-0.host", R_MULTIPLEXER),
            ("/run/user/1000/gnupg/S.gpg-agent", R_OTHER_APP),
            ("/run/user/1000/systemd/private2", R_OTHER_APP),
            ("/run/user/x/bus", R_OTHER_APP),
            ("/tmp/tmux-dev/default", R_OTHER_APP),
            ("/tmp/app.sock", R_OTHER_APP),
        ] {
            assert_eq!(rule_of(path.as_bytes()), rule, "{path}");
        }
    }

    /// A machine's files: each path's facts, `/run/user/1000` a file
    /// system of its own on device 0x19, mount 40, the rest on device
    /// 0x803, mount 30, but `/srv/bound`, a folder of the same file system
    /// bound at mount 50.
    fn stat(path: &[u8]) -> Option<Facts> {
        let (dev, ino, mnt, dir, sock) = match path {
            b"/" => (0x803, 2, 30, true, false),
            b"/run" | b"/run/user" => (0x803, 10, 30, true, false),
            b"/run/user/1000" => (0x19, 1, 40, true, false),
            b"/run/user/1000/bus" => (0x19, 30, 40, false, true),
            b"/run/user/1000/gnupg" => (0x19, 20, 40, true, false),
            b"/run/user/1000/gnupg/S.gpg-agent.ssh" => (0x19, 31, 40, false, true),
            b"/run/user/1000/gnupg/S.gpg-agent" => (0x19, 32, 40, false, true),
            b"/tmp" => (0x803, 11, 30, true, false),
            b"/tmp/tmux-1000" => (0x803, 12, 30, true, false),
            b"/tmp/tmux-1000/default" => (0x803, 0x1_0000_0013, 30, false, true),
            b"/tmp/moved.sock" => (0x803, 99, 30, false, true),
            b"/srv" => (0x803, 13, 30, true, false),
            b"/srv/bound" => (0x803, 14, 50, true, false),
            b"/srv/bound/app.sock" => (0x803, 15, 50, false, true),
            _ => return None,
        };
        Some(Facts { dev, ino, mnt, dir, sock })
    }

    fn bound(sock: u32, name: &str, vfs: Option<(u32, u32)>) -> Bound {
        Bound { sock, vfs, name: name.as_bytes().to_vec(), state: crate::outside::diag::LISTEN, cookie: 0 }
    }

    /// Each bound socket's file is kept by the device and inode its socket
    /// holds, the inode's full width from `lstat` where the name still
    /// leads to that file, and then each folder above it up to the root of
    /// its file system; one whose name leads elsewhere keeps its file alone;
    /// a socket a session holds, one bound to no file and an abstract one
    /// are left out. A folder is named under the strongest rule of those
    /// below it.
    #[test]
    fn the_survey_keeps_each_bound_file_and_the_folders_above_it() {
        let bounds = [
            bound(900, "/run/user/1000/bus", Some((0x19, 30))),
            bound(901, "/run/user/1000/gnupg/S.gpg-agent", Some((0x19, 32))),
            bound(902, "/run/user/1000/gnupg/S.gpg-agent.ssh", Some((0x19, 31))),
            bound(903, "/tmp/tmux-1000/default", Some((0x803, 0x13))),
            bound(904, "/tmp/session.sock", Some((0x803, 50))),
            bound(905, "/tmp/moved.sock", Some((0x803, 98))),
            bound(906, "\0abstract", None),
            bound(907, "/tmp/unbound", None),
            bound(908, "relative.sock", Some((0x803, 60))),
            bound(909, "/srv/bound/app.sock", Some((0x803, 15))),
        ];
        // Held by a process outside every session: all but 904, a
        // session's, and 910, which no process holds, as a socket sent and
        // never received is not.
        let outside: HashSet<u32> = [900, 901, 902, 903, 905, 906, 907, 908, 909].into();
        let mut bounds = bounds.to_vec();
        bounds.push(bound(910, "/tmp/in-flight.sock", Some((0x803, 70))));
        let s = survey(&bounds, &|sock| outside.contains(&sock), &stat);
        let mut files = s.files.clone();
        files.sort_unstable();
        assert_eq!(files, vec![(0x19, 30), (0x19, 31), (0x19, 32), (0x803, 15), (0x803, 60), (0x803, 98), (0x803, 0x1_0000_0013)]);
        let mut folders = s.folders.clone();
        folders.sort_unstable();
        folders.dedup();
        assert_eq!(folders, vec![(0x19, 20), (0x803, 11), (0x803, 12)], "gnupg, /tmp and tmux-1000; never a mount's root, a bind mount's on the same device among them");
        assert_eq!(s.known[&(0x19, 31)], Known { path: b"/run/user/1000/gnupg/S.gpg-agent.ssh".to_vec(), rule: R_SSH_AGENT, folder: false });
        assert_eq!(s.known[&(0x19, 20)], Known { path: b"/run/user/1000/gnupg".to_vec(), rule: R_SSH_AGENT, folder: true }, "the strongest rule below it");
        assert_eq!(s.known[&(0x803, 12)].rule, R_MULTIPLEXER);
        assert_eq!(s.known[&(0x803, 98)].path, b"/tmp/moved.sock".to_vec(), "named by its bound name");
        assert!(!s.known.contains_key(&(0x803, 50)), "a session's own");
        assert!(!s.known.contains_key(&(0x803, 70)), "held by no process");
    }

    /// A self-hosted runner's paths: its folder in its account's home, its
    /// `.env` and `bin` there, its work folder with no `_temp` yet, all on
    /// device 0x803, mount 30, but `/home/runner/r/bin`, a bind mount of its
    /// own, mount 60.
    fn runner_stat(path: &[u8]) -> Option<Facts> {
        let (ino, mnt, dir) = match path {
            b"/" => (2, 30, true),
            b"/home" => (100, 30, true),
            b"/home/runner" => (101, 30, true),
            b"/home/runner/r" => (102, 30, true),
            b"/home/runner/r/.env" => (103, 30, false),
            b"/home/runner/r/runsvc.sh" => (104, 30, false),
            b"/home/runner/r/bin" => (105, 60, true),
            b"/home/runner/r/_work" => (106, 30, true),
            _ => return None,
        };
        Some(Facts { dev: 0x803, ino, mnt, dir, sock: false })
    }

    /// Every folder above each closed path, the runner's own folder and its
    /// home among them, is held, from the nearest that is there for one not
    /// made yet, and a closed folder itself, each once, named under R-026; `/`
    /// never, nor a path with no folder there.
    #[test]
    fn the_folders_above_each_closed_path_are_held_under_r026() {
        use crate::outside::progs::R_CLOSED;
        let closed: Vec<String> = ["/home/runner/r/.env", "/home/runner/r/runsvc.sh", "/home/runner/r/bin", "/home/runner/r/_work/_temp", "/nowhere/at/all"].map(str::to_owned).to_vec();
        let held = closed_folders(&closed, &runner_stat);
        let mut keys: Vec<(u32, u64)> = held.iter().map(|(k, _)| *k).collect();
        keys.sort_unstable();
        assert_eq!(keys, [(0x803, 100), (0x803, 101), (0x803, 102), (0x803, 105), (0x803, 106)], "/home, the account's home, the runner's folder, bin and _work, each once");
        let named = |ino: u64| held.iter().find(|(k, _)| k.1 == ino).map(|(_, n)| n.clone()).expect("held");
        assert_eq!(named(102), Known { path: b"/home/runner/r".to_vec(), rule: R_CLOSED, folder: true });
        assert_eq!(named(106).path, b"/home/runner/r/_work".to_vec(), "the work folder, above a _temp not made yet");
        assert!(held.iter().all(|(_, n)| n.rule == R_CLOSED && n.folder));
        assert!(closed_folders(&["/nowhere".to_owned()], &runner_stat).is_empty(), "nothing there but /");
        // Bounded: no more than FOLDERS_UP for one closed path.
        let deep = |path: &[u8]| -> Option<Facts> {
            let n = path.iter().filter(|c| **c == b'/').count() as u64;
            path.iter().all(|c| *c == b'/' || *c == b'd').then_some(Facts { dev: 1, ino: 1000 + n, mnt: 1, dir: true, sock: false })
        };
        let long = format!("{}/f", "/d".repeat(FOLDERS_UP + 4));
        assert_eq!(closed_folders(&[long], &deep).len(), FOLDERS_UP);
    }

    #[test]
    fn a_process_is_a_sessions_below_the_root_of_guards_hierarchy() {
        let line = |path: &str| format!("12:name=systemd:/user.slice\n61:name=guard-0011:{path}\n0::/user.slice/user-1000.slice\n");
        assert!(in_session(Some(line("/s-4242").as_bytes()), 61));
        assert!(in_session(Some(line("/s-4242/inner").as_bytes()), 61));
        assert!(!in_session(Some(line("/").as_bytes()), 61), "at the root");
        assert!(!in_session(Some(line("/s-4242").as_bytes()), 62), "another hierarchy");
        assert!(!in_session(Some(b""), 61));
        // Read as bytes, Guard's line alone: another line that is not UTF-8
        // does not hide it.
        let mut odd = b"9:name=\xff\xfe:/x\n".to_vec();
        odd.extend_from_slice(line("/s-4242").as_bytes());
        assert!(in_session(Some(&odd), 61));
        // One that cannot be read counts as outside, so its sockets are
        // kept: the survey fails closed.
        assert!(!in_session(None, 61));
        assert_eq!(socket_inode(b"socket:[12345]"), Some(12345));
        assert_eq!(socket_inode(b"pipe:[12345]"), None);
        assert_eq!(socket_inode(b"socket:[x]"), None);
        assert_eq!(socket_inode(b"/dev/null"), None);
    }

    // ---- Guard's own places (R-008) ----

    fn facts(dev: u32, ino: u64, dir: bool) -> Facts {
        Facts { dev, ino, mnt: 1, dir, sock: false }
    }

    /// A made-up file system: each path with what `stat` finds, and how many
    /// times each was looked at.
    struct Fs {
        at: std::collections::HashMap<Vec<u8>, Facts>,
        looked: std::cell::RefCell<std::collections::HashMap<Vec<u8>, usize>>,
    }

    impl Fs {
        fn new(entries: &[(&str, u64, bool)]) -> Fs {
            Fs { at: entries.iter().map(|(p, ino, dir)| (p.as_bytes().to_vec(), facts(0x19, *ino, *dir))).collect(), looked: Default::default() }
        }

        fn stat(&self, p: &[u8]) -> Option<Facts> {
            *self.looked.borrow_mut().entry(p.to_vec()).or_default() += 1;
            self.at.get(p).copied()
        }
    }

    fn paths(p: &[&str]) -> Vec<Vec<u8>> {
        p.iter().map(|s| s.as_bytes().to_vec()).collect()
    }

    fn bits_of(s: &GuardSurvey, path: &str) -> Option<u32> {
        s.places.iter().find(|p| p.path == path.as_bytes()).map(|p| p.bits)
    }

    /// Guard's own places by what `stat` finds: each file that is there a
    /// file, each folder of its own, each decoy by what it is, and the folders
    /// above each, `/` never, none twice and each looked at once, a folder
    /// that is its own and above another both; what is gone, and what is not
    /// the kind its list names, left out.
    #[test]
    fn guards_own_places_are_surveyed_as_files_folders_and_the_folders_above_them() {
        let fs = Fs::new(&[
            ("/", 2, true),
            ("/etc", 3, true),
            ("/etc/guard-linux", 10, true),
            ("/etc/guard-linux/setup.conf", 11, false),
            ("/usr", 4, true),
            ("/usr/local", 5, true),
            ("/usr/local/sbin", 6, true),
            ("/usr/local/sbin/guardd-linux", 12, false),
            ("/opt", 7, true),
            ("/opt/guard", 13, true),
            ("/tmp", 8, true),
            ("/tmp/decoy", 9, true),
            ("/tmp/decoy/prog", 14, false),
            ("/tmp/folder", 15, true),
            ("/etc/a-folder-named-as-a-file", 16, true),
            ("/etc/a-file-named-as-a-folder", 17, false),
        ]);
        let s = guard_survey(
            &paths(&["/etc/guard-linux/setup.conf", "/usr/local/sbin/guardd-linux", "/gone", "/etc/a-folder-named-as-a-file"]),
            &paths(&["/etc/guard-linux", "/opt/guard", "/nothing", "/etc/a-file-named-as-a-folder"]),
            &paths(&["/tmp/decoy/prog", "/tmp/folder"]),
            &|p| fs.stat(p),
        );
        assert_eq!(s.cut, 0);
        let want = [
            ("/etc/guard-linux/setup.conf", GUARD_FILE),
            ("/usr/local/sbin/guardd-linux", GUARD_FILE),
            ("/etc/guard-linux", GUARD_OWN | GUARD_ABOVE),
            ("/opt/guard", GUARD_OWN),
            ("/tmp/decoy/prog", GUARD_FILE),
            ("/tmp/folder", GUARD_OWN),
            ("/etc", GUARD_ABOVE),
            ("/usr/local/sbin", GUARD_ABOVE),
            ("/usr/local", GUARD_ABOVE),
            ("/usr", GUARD_ABOVE),
            ("/opt", GUARD_ABOVE),
            ("/tmp/decoy", GUARD_ABOVE),
            ("/tmp", GUARD_ABOVE),
        ];
        assert_eq!(s.places.len(), want.len(), "{:?}", s.places.iter().map(|p| String::from_utf8_lossy(&p.path).into_owned()).collect::<Vec<_>>());
        for (path, bits) in want {
            assert_eq!(bits_of(&s, path), Some(bits), "{path}");
        }
        for p in &s.places {
            assert_eq!((p.dev, fs.at[&p.path].ino), (0x19, p.ino), "{:?}", p.path);
        }
        assert_eq!(bits_of(&s, "/"), None, "the root is never renamed");
        for gone in ["/gone", "/nothing", "/etc/a-folder-named-as-a-file", "/etc/a-file-named-as-a-folder"] {
            assert_eq!(bits_of(&s, gone), None, "{gone}");
        }
        // Each path looked at once, however many places it is above.
        assert!(fs.looked.borrow().values().all(|n| *n == 1), "{:?}", fs.looked.borrow());
    }

    /// The same inode under two names, a hard link or a bind mount, is one
    /// place, its bits together.
    #[test]
    fn an_inode_found_under_two_names_is_one_place_with_both_bits() {
        let fs = Fs::new(&[("/a", 3, true), ("/a/f", 4, false), ("/b", 5, true), ("/b/f", 4, false)]);
        let s = guard_survey(&paths(&["/a/f", "/b/f"]), &[], &[], &|p| fs.stat(p));
        assert_eq!(s.places.iter().filter(|p| p.ino == 4).count(), 1);
        assert_eq!((bits_of(&s, "/a"), bits_of(&s, "/b")), (Some(GUARD_ABOVE), Some(GUARD_ABOVE)), "the folders above each name");
    }

    /// The records of what happened found now: a file that is there, once however
    /// many names it has, none that is a folder or is Guard's already, none
    /// that is gone; each of the kind `GUARD_TRACE` alone.
    #[test]
    fn a_trace_survey_finds_the_records_that_are_there_once_and_not_guards_own() {
        let fs = Fs::new(&[("/var", 2, true), ("/var/log", 3, true), ("/var/log/auth.log", 10, false), ("/run/utmp", 11, false), ("/var/run/utmp", 11, false), ("/home/dev/.bash_history", 12, false), ("/home/dev", 13, true), ("/var/log/guard", 14, false)]);
        let s = trace_survey(&paths(&["/var/log/auth.log", "/run/utmp", "/var/run/utmp", "/home/dev/.bash_history", "/home/dev", "/var/log/wtmp"]), &std::collections::HashSet::new(), &|p| fs.stat(p));
        assert_eq!(s.cut, 0);
        let got: Vec<(&[u8], u64, u32)> = s.places.iter().map(|p| (p.path.as_slice(), p.ino, p.bits)).collect();
        assert_eq!(got, [(&b"/var/log/auth.log"[..], 10, GUARD_TRACE), (b"/run/utmp", 11, GUARD_TRACE), (b"/home/dev/.bash_history", 12, GUARD_TRACE)], "a folder, a gone file and a second name are not kept");
        // An inode that is Guard's own is left to its own bits.
        let taken: std::collections::HashSet<(u32, u64)> = std::iter::once((0x19, 10)).collect();
        let s = trace_survey(&paths(&["/var/log/auth.log", "/run/utmp"]), &taken, &|p| fs.stat(p));
        assert_eq!(s.places.iter().map(|p| p.ino).collect::<Vec<_>>(), [11]);
        assert!(trace_survey(&[], &std::collections::HashSet::new(), &|p| fs.stat(p)).places.is_empty());
    }

    /// At most `TRACE_MAX` records are kept and the rest counted, however
    /// many paths there are.
    #[test]
    fn a_trace_survey_is_bounded_and_counts_what_it_leaves() {
        let names: Vec<String> = (0..TRACE_MAX + 40).map(|i| format!("/h/f{i}")).collect();
        let mut entries = vec![("/h", 2u64, true)];
        entries.extend(names.iter().enumerate().map(|(i, n)| (n.as_str(), 100 + i as u64, false)));
        let fs = Fs::new(&entries);
        let s = trace_survey(&names.iter().map(|n| n.as_bytes().to_vec()).collect::<Vec<_>>(), &std::collections::HashSet::new(), &|p| fs.stat(p));
        assert_eq!((s.places.len(), s.cut), (TRACE_MAX, 40));
        assert!(s.places.iter().all(|p| p.bits == GUARD_TRACE));
    }

    /// At most `GUARD_MAX` places are kept, the files and the folders of its
    /// own before the folders above them, the rest counted: a full map is
    /// said by the count, and what is kept is what matters most.
    #[test]
    fn a_survey_past_the_maps_room_keeps_files_and_folders_of_its_own_before_the_folders_above() {
        let mut entries: Vec<(String, u64, bool)> = Vec::new();
        let mut files = Vec::new();
        for i in 0..300u64 {
            for (n, d) in [format!("/x{i}"), format!("/x{i}/y{i}"), format!("/x{i}/y{i}/z{i}")].into_iter().enumerate() {
                entries.push((d, 1000 + 4 * i + n as u64, true));
            }
            entries.push((format!("/x{i}/y{i}/z{i}/f"), 1000 + 4 * i + 3, false));
            files.push(format!("/x{i}/y{i}/z{i}/f"));
        }
        let fs = Fs::new(&entries.iter().map(|(p, i, d)| (p.as_str(), *i, *d)).collect::<Vec<_>>());
        let files: Vec<Vec<u8>> = files.into_iter().map(String::into_bytes).collect();
        let s = guard_survey(&files, &[], &[], &|p| fs.stat(p));
        assert_eq!(s.places.len(), GUARD_MAX);
        assert_eq!(s.cut, 300 + 900 - GUARD_MAX, "what could not be kept, counted");
        assert_eq!(s.places.iter().filter(|p| p.bits == GUARD_FILE).count(), 300, "every file kept");
        assert_eq!(s.places.iter().filter(|p| p.bits == GUARD_ABOVE).count(), GUARD_MAX - 300, "the folders above fill what is left");
        // More files than the map holds: the first are kept, the rest counted.
        let mut flat = vec![("/d", 2u64, true)];
        let names: Vec<String> = (0..1100).map(|i| format!("/d/f{i}")).collect();
        flat.extend(names.iter().enumerate().map(|(i, n)| (n.as_str(), 100 + i as u64, false)));
        let fs = Fs::new(&flat);
        let files: Vec<Vec<u8>> = names.iter().map(|n| n.as_bytes().to_vec()).collect();
        let s = guard_survey(&files, &[], &[], &|p| fs.stat(p));
        assert_eq!((s.places.len(), s.cut), (GUARD_MAX, 1100 + 1 - GUARD_MAX));
        assert_eq!(bits_of(&s, "/d"), None, "a folder above is left out before a file");
    }

    /// A path of any length is looked at, and a path of any depth has at most
    /// `FOLDERS_UP` folders above it looked at, so that no list or path of a
    /// hostile size costs more than its own length in looks.
    #[test]
    fn the_survey_is_bounded_by_its_lists_and_looks_up_a_path_a_fixed_number_of_times() {
        let deep: String = (0..4096).map(|i| format!("/d{i}")).collect();
        let looked = std::cell::Cell::new(0usize);
        // Every path is there, a folder but the deepest, a file, each its own inode.
        let stat = |p: &[u8]| {
            looked.set(looked.get() + 1);
            Some(facts(0x19, p.len() as u64, p.len() != deep.len()))
        };
        let t = std::time::Instant::now();
        let s = guard_survey(&[deep.clone().into_bytes()], &[], &[], &stat);
        assert_eq!(looked.get(), 1 + FOLDERS_UP, "the file, and the folders above it up to the bound");
        assert_eq!(s.places.len(), 1 + FOLDERS_UP);
        let huge = vec![b'a'; 1 << 20];
        let s = guard_survey(std::slice::from_ref(&huge), std::slice::from_ref(&huge), std::slice::from_ref(&huge), &|p: &[u8]| (p.len() < 1000).then(|| facts(1, 1, false)));
        assert!(s.places.is_empty());
        let many: Vec<Vec<u8>> = (0..5000).map(|i| format!("/e{i}").into_bytes()).collect();
        let _ = guard_survey(&many, &many, &many, &|_| None);
        assert!(t.elapsed() < std::time::Duration::from_millis(if cfg!(debug_assertions) { 2000 } else { 200 }), "{:?}", t.elapsed());
    }

    /// What a pass takes away and what it writes: the keys of the map that no
    /// place is, and an entry only where it is not already what the survey
    /// says.
    #[test]
    fn a_pass_takes_away_what_is_gone_and_writes_only_what_changed() {
        let key = |dev, ino| crate::outside::tables::program_key(dev, ino).to_vec();
        let places = vec![GuardPlace { dev: 0x19, ino: 10, bits: GUARD_FILE, path: b"/a".to_vec() }, GuardPlace { dev: 0x19, ino: 11, bits: GUARD_OWN, path: b"/b".to_vec() }];
        let keys = vec![key(0x19, 10), key(0x19, 11), key(0x19, 12), key(0x1a, 10), vec![0u8; 3]];
        assert_eq!(guard_stale(&keys, &places), vec![key(0x19, 12), key(0x1a, 10), vec![0u8; 3]], "the other number, the other device, and a key of the wrong size");
        assert!(guard_stale(&keys[..2], &places).is_empty());
        assert_eq!(guard_stale(&keys, &[]), keys, "no place: every entry is stale");
        assert!(guard_current(Some(&GUARD_FILE.to_le_bytes()), GUARD_FILE));
        assert!(!guard_current(Some(&GUARD_FILE.to_le_bytes()), GUARD_OWN), "other bits");
        assert!(!guard_current(Some(&[1, 0]), GUARD_FILE), "a value of the wrong size");
        assert!(!guard_current(None, GUARD_FILE), "no entry");
    }

    /// A pass of holds keeps what is held, makes the hold of what is new,
    /// says and leaves out a place it cannot open or whose entry it cannot
    /// write, goes on with the rest, and gives back what is wanted no more.
    #[test]
    fn a_pass_of_holds_keeps_what_is_held_and_says_a_place_it_cannot_hold_and_goes_on() {
        let place = |ino: u64, path: &str| GuardPlace { dev: 0x19, ino, bits: GUARD_FILE, path: path.as_bytes().to_vec() };
        let places = vec![place(1, "/a"), place(2, "/b"), place(3, "/c"), place(4, "/d"), place(5, "/e")];
        let before: std::collections::BTreeMap<(u32, u64), &str> = [((0x19, 1), "old a"), ((0x19, 9), "old nine")].into_iter().collect();
        let opened = std::cell::RefCell::new(Vec::new());
        let written = std::cell::RefCell::new(Vec::new());
        let r = guard_hold(
            &places,
            before,
            &mut |p| {
                opened.borrow_mut().push(p.ino);
                (p.ino != 3).then_some("new")
            },
            &mut |p| {
                written.borrow_mut().push(p.ino);
                if p.ino == 4 { Err("no room".to_owned()) } else { Ok(()) }
            },
            &|b| String::from_utf8_lossy(b).into_owned(),
        );
        assert_eq!(r.held.keys().map(|k| k.1).collect::<Vec<_>>(), [1, 2, 5], "the held, and the rest of the places after a failure");
        assert_eq!(r.held[&(0x19, 1)], "old a", "what held it is kept, not made again");
        assert_eq!(r.held[&(0x19, 2)], "new");
        assert_eq!(*opened.borrow(), [2, 3, 4, 5], "no hold made for what is held already");
        assert_eq!(*written.borrow(), [1, 2, 4, 5], "an entry written for each place that is held, and the one that could not be opened not");
        assert_eq!(r.not_held, ["/c", "/d"]);
        assert_eq!(r.errors, ["/c changed as it was held", "/d: no room"]);
        assert_eq!(r.left.keys().map(|k| k.1).collect::<Vec<_>>(), [9], "what is wanted no more is given back to be let go");
        let r = guard_hold::<&str>(&[], std::collections::BTreeMap::new(), &mut |_| None, &mut |_| Ok(()), &|b| String::from_utf8_lossy(b).into_owned());
        assert!(r.held.is_empty() && r.errors.is_empty() && r.not_held.is_empty() && r.left.is_empty());
    }
}
