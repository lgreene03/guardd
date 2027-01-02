//! Session membership the kernel keeps: a cgroup hierarchy of
//! guardd-linux's own, version 1 and with no controller, used only as a
//! mark.
//!
//! Lineage takes each process's parent from the process events connector,
//! which names the new process's `real_parent`, and a process can choose
//! that parent: a child made with `CLONE_PARENT` is given its creator's
//! parent, and an orphan is given its reaper (`clone(2)`; `copy_process` in
//! the kernel's `kernel/fork.c`; `proc_fork_connector` in
//! `drivers/connector/cn_proc.c`). So a session's process could make a
//! child lineage puts outside it, or in an outer session. A cgroup cannot
//! be chosen that way: a new process joins every cgroup of the task that
//! made it, whatever the clone flags (`cgroup_css_set_fork` in
//! `kernel/cgroup/cgroup.c`), it keeps them across exec, and in cgroup v1
//! only root may move a process into a cgroup whose files are root's
//! (`__cgroup1_procs_write` in `kernel/cgroup/cgroup-v1.c`). Every file in
//! this hierarchy is root's, and guardd-linux makes every cgroup in it, so
//! no process of the account can leave its session's cgroup or put another
//! process in one.
//!
//! guardd-linux moves each session's root into a cgroup named for its
//! session as soon as lineage sees the root start, and judges a process by
//! the stricter of lineage and its cgroup ([`stricter`]). A hierarchy with
//! no controller changes nothing about how a process runs or is counted:
//! the unified hierarchy, where systemd, logind and every resource limit
//! live, is not touched.
//!
//! A cgroup's path here is `/` for no session, `/LEAF` for a session and
//! `/OUTER/LEAF` for a script's session inside an agent's; each leaf is
//! `KIND.PID.START`, the session's kind, and its root's pid and start in
//! clock ticks after boot, which no later process with that pid shares.

use model::{AgentKind, AgentTag, Outer, ProcessKey, ProcessToken, Users};

/// The leaf that names a session's cgroup: its kind, and its root's pid and
/// start.
pub fn leaf(kind: AgentKind, pid: u32, start: u64) -> Option<String> {
    let kind = serde_json::to_value(kind).ok()?;
    Some(format!("{}.{pid}.{start}", kind.as_str()?))
}

fn parse_leaf(s: &str) -> Option<(AgentKind, u32, u64)> {
    let mut parts = s.split('.');
    let kind: AgentKind = serde_json::from_value(serde_json::Value::String(parts.next()?.to_owned())).ok()?;
    let pid = parts.next()?.parse().ok()?;
    let start = parts.next()?.parse().ok()?;
    parts.next().is_none().then_some((kind, pid, start))
}

/// The session kind a leaf names, if it is one.
pub fn leaf_kind(leaf: &str) -> Option<AgentKind> {
    parse_leaf(leaf).map(|(k, ..)| k)
}

/// The root a leaf names, its pid and its start, if it is one.
pub fn leaf_root(leaf: &str) -> Option<(u32, u64)> {
    parse_leaf(leaf).map(|(_, pid, start)| (pid, start))
}

/// The process's path in the hierarchy named `name`, from its
/// `/proc/PID/cgroup`: `/` if it is in no session. None if no line names
/// the hierarchy. Read as bytes, line by line, and only Guard's line is
/// decoded, since a cgroup of another hierarchy, the unified one among them,
/// may be named with any bytes but a newline.
pub fn path_in(cgroup: &[u8], name: &str) -> Option<String> {
    let want = format!("name={name}");
    cgroup.split(|b| *b == b'\n').find_map(|line| {
        let mut f = line.splitn(3, |b| *b == b':');
        let (_, controllers, path) = (f.next()?, f.next()?, f.next()?);
        if !controllers.split(|b| *b == b',').any(|c| c == want.as_bytes()) {
            return None;
        }
        // Guard's line found: its path, or nothing if it is not UTF-8,
        // which no cgroup of Guard's is.
        Some(std::str::from_utf8(path).ok().map(str::to_owned))
    })?
}

/// How many sessions deep a path is: 0 for `/`.
pub fn depth(path: &str) -> usize {
    path.split('/').filter(|c| !c.is_empty()).count()
}

/// The session a path names, as a tag: its innermost session, with the one
/// around it as its outer. Its name is the leaf's, and its root's token
/// carries the root's pid alone. None for `/`, or for a path no session of
/// this hierarchy has.
pub fn tag_of(path: &str) -> Option<AgentTag> {
    let parts: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
    let (inner, outer) = match parts.as_slice() {
        [one] => (*one, None),
        [outer, inner] => (*inner, Some(*outer)),
        _ => return None,
    };
    let (kind, pid, _) = parse_leaf(inner)?;
    let outer = match outer {
        Some(o) => {
            let (kind, ..) = parse_leaf(o)?;
            Some(Outer { kind, session: o.to_owned(), outside: None })
        }
        None => None,
    };
    Some(AgentTag {
        kind,
        session: inner.to_owned(),
        root_token: ProcessToken { key: ProcessKey { pid, generation: 0 }, users: Users::default() },
        outer,
    })
}

fn tag_depth(t: &AgentTag) -> usize {
    1 + usize::from(t.outer.is_some())
}

/// How strict a kind's profile is: a script's, which nests and is never
/// covered by an exception or a pause; a CI step's, never covered either;
/// then an agent's.
fn strictness(kind: AgentKind) -> u8 {
    let p = kind.profile();
    if p.nests {
        2
    } else if !p.exception && !p.pause {
        1
    } else {
        0
    }
}

/// The session to judge a process by, from lineage's tag and its cgroup's:
/// the one more deeply nested, so a script's session inside an agent's
/// wins over the agent's; at the same depth the stricter profile, a
/// script's over a step's over an agent's; and between two sessions alike,
/// the cgroup's, since the kernel made it from the process that really
/// started this one, unless both are the same session, when lineage's tag
/// says more. A script's session from the cgroup, with none around it,
/// over lineage's CI step keeps the step as its outer one, as lineage
/// would have, so the step's record still has its refusals.
pub fn stricter(lineage: Option<AgentTag>, mark: Option<AgentTag>) -> Option<AgentTag> {
    let (l, m) = match (lineage, mark) {
        (None, m) => return m,
        (l, None) => return l,
        (Some(l), Some(m)) => (l, m),
    };
    let (dl, dm) = (tag_depth(&l), tag_depth(&m));
    if dm != dl {
        return Some(if dm > dl { m } else { l });
    }
    // A cgroup named for no root, shared by the sessions inside one session
    // past its bound (`join_in`): lineage's own session there says more,
    // where its kind is at least as strict.
    if m.root_token.key.pid == 0 && l.outer.as_ref().map(|o| &o.session) == m.outer.as_ref().map(|o| &o.session) && strictness(l.kind) >= strictness(m.kind) {
        return Some(l);
    }
    if l.kind == m.kind && l.root_token.key.pid == m.root_token.key.pid {
        return Some(l);
    }
    if strictness(l.kind) > strictness(m.kind) {
        return Some(l);
    }
    if l.kind == AgentKind::CiStep && m.outer.is_none() && m.kind.profile().nests {
        return Some(AgentTag { outer: Some(Outer { kind: l.kind, session: l.session, outside: None }), ..m });
    }
    Some(m)
}

/// A hierarchy's name: `guard-` and sixteen bytes of the kernel's
/// randomness in hex, so that no process can make one with it before
/// guardd-linux does.
pub fn random_name(bytes: &[u8; 16]) -> String {
    let mut s = String::from("guard-");
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Whether `s` is a name [`random_name`] makes.
pub fn valid_name(s: &str) -> bool {
    s.strip_prefix("guard-").is_some_and(|h| h.len() == 32 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// What a refused mount of the hierarchy means, from its error: a kernel
/// with no cgroup version 1 file system, named hierarchies turned off at
/// boot (`cgroup_no_v1=named`, which makes the mount fail with `ENOENT`, by
/// `kernel/cgroup/cgroup-v1.c`), or no right to mount.
pub fn mount_refused(errno: Option<i32>) -> &'static str {
    match errno {
        Some(libc::ENODEV) => "this kernel offers no cgroup version 1 file system",
        Some(libc::ENOENT) => "named cgroup version 1 hierarchies are turned off, as cgroup_no_v1=named on the kernel's command line does",
        Some(libc::EPERM) => "the daemon is not allowed to mount, which needs root's CAP_SYS_ADMIN",
        Some(libc::EBUSY) => "a hierarchy of that name is in use with controllers",
        _ => "the kernel refused the mount",
    }
}

/// The cgroup kept in the hierarchy for as long as the machine runs, so
/// that the hierarchy outlives its last session and a restart of
/// guardd-linux finds it again by its name (`cgroup_kill_sb` in
/// `kernel/cgroup/cgroup.c` keeps a hierarchy with a child after its last
/// unmount).
pub const KEEP: &str = "keep";

/// What the hierarchy's file system is asked, by [`join_in`] and
/// [`sweep_in`]: a cgroup made below its root, the identifier of one, a
/// process written into one's list, and one removed, each by its path from
/// the root.
pub trait CgroupFs {
    fn mkdir(&mut self, rel: &str) -> std::io::Result<()>;
    /// The cgroup's identifier: its folder's inode number, which is its
    /// kernfs node's on a 64-bit kernel (`kernfs_id_ino`).
    fn id(&mut self, rel: &str) -> std::io::Result<u64>;
    fn write_procs(&mut self, rel: &str, pid: u32) -> std::io::Result<()>;
    fn rmdir(&mut self, rel: &str) -> std::io::Result<()>;
    /// Whether a move may go on removing empty cgroups to make room.
    fn more_time(&mut self) -> bool {
        true
    }
}

/// What is told of each session's cgroup made and removed: the BPF
/// programs' sessions map (`outside/reads.rs`), which must know a session's
/// cgroup before any process is in it.
pub trait SessionsSink {
    /// The cgroup at `path`, identified `id`, inside the one identified
    /// `outer`, is made; an error is said in the log, and the cgroup is
    /// then judged by the programs the strict way.
    fn made(&mut self, path: &str, id: u64, outer: Option<u64>) -> Result<(), String>;
    /// The cgroup identified `id` is removed.
    fn gone(&mut self, id: u64);
}

/// How many sessions' cgroups one session may hold inside it, so that no
/// session, by starting nested sessions, fills the BPF programs' sessions
/// map for every other.
pub const NESTED_MAX: usize = 1024;

/// How many empty cgroups a session's move removes at that bound, the rest
/// left to the sweep: each can take the kernel tens of milliseconds on a
/// starved machine, so a thousand in one move could hold the worker for as
/// long as the watchdog lets it.
pub const NESTED_ROOM: usize = 64;

/// And how many it tries: one that still holds a process is not removed, and
/// is as slow to refuse. Where none of these was empty the new session shares
/// the cgroup for those past the bound. Both are bounded by time too
/// ([`CgroupFs::more_time`]), one at least being tried.
pub const NESTED_TRIES: usize = 256;

/// What the log says when a session reaches it, with the session after it.
pub const NESTED_FULL: &str = "A SESSION HOLDS AS MANY SESSIONS INSIDE IT AS ONE MAY: each further one's processes share one more cgroup inside it, \
     named for no root, which Guard's BPF programs judge as a script's inside another, and lineage still names each by its own";

/// Move `pid` into the cgroup at `path`, making it and the one around it if
/// need be: each made, with a sessions sink, has its identifier read and is
/// told to `sink` before any process is written into its list, so the BPF
/// programs never see a process in a session's cgroup they do not know.
/// `made` holds each cgroup made, by path, with its identifier, 0 where it
/// was not read. Gives what the sink could not take, for the log; each
/// cgroup removed at the bound put in `gone`, for lineage, as the sweep's
/// are. The session's own cgroup is told as held inside `holder`'s where one is
/// given ([`holder_of`]), else inside the one around it; the cgroup shared past
/// the bound, always the one around it.
pub fn join_in(
    fs: &mut dyn CgroupFs,
    mut sink: Option<&mut dyn SessionsSink>,
    made: &mut std::collections::BTreeMap<String, u64>,
    path: &str,
    pid: u32,
    gone: &mut Vec<String>,
    holder: Option<u64>,
) -> std::io::Result<Vec<String>> {
    let parts: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
    if parts.is_empty() || parts.len() > 2 || parts.iter().any(|p| *p == KEEP || p.starts_with('.')) {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    let mut warnings = Vec::new();
    // A session inside another, past the bound of its outer's: its empty
    // cgroups removed first, once, as the sweep removes them; then, if
    // still past it, one more cgroup inside the outer, for every further
    // session of the kind, named for no root.
    let mut overflow = None;
    if let [outer_leaf, leaf] = parts.as_slice() {
        let within = format!("/{outer_leaf}/");
        let at = format!("{within}{leaf}");
        let inside = |made: &std::collections::BTreeMap<String, u64>| made.keys().filter(|p| p.starts_with(&within)).count();
        if !made.contains_key(&at) && inside(made) >= NESTED_MAX {
            let shared = parse_leaf(leaf).and_then(|(kind, ..)| self::leaf(kind, 0, 0)).ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
            let shared_at = format!("{within}{shared}");
            if !made.contains_key(&shared_at) {
                let empty: Vec<(String, u64)> = made.iter().filter(|(p, _)| p.starts_with(&within)).take(NESTED_TRIES).map(|(p, id)| (p.clone(), *id)).collect();
                let mut room = 0;
                for (p, id) in empty {
                    if room >= NESTED_ROOM {
                        break;
                    }
                    let removed = match fs.rmdir(&p) {
                        Ok(()) => true,
                        Err(e) => e.raw_os_error() == Some(libc::ENOENT),
                    };
                    if removed {
                        room += 1;
                        made.remove(&p);
                        if let (Some(s), true) = (sink.as_deref_mut(), id != 0) {
                            s.gone(id);
                        }
                        gone.push(p);
                    }
                    if !fs.more_time() {
                        break;
                    }
                }
                if inside(made) >= NESTED_MAX {
                    warnings.push(format!("{NESTED_FULL}: {outer_leaf}"));
                    overflow = Some(shared);
                }
            } else {
                overflow = Some(shared);
            }
        }
    }
    let parts: Vec<&str> = match &overflow {
        Some(shared) => vec![parts[0], shared.as_str()],
        None => parts,
    };
    let mut rel = String::new();
    let mut outer = None;
    let last = parts.len() - 1;
    for (i, p) in parts.iter().enumerate() {
        rel.push('/');
        rel.push_str(p);
        if i == last && i > 0 && overflow.is_none() && holder.is_some() {
            outer = holder;
        }
        let id = match made.get(&rel) {
            Some(&id) if id != 0 || sink.is_none() => id,
            _ => {
                fs.mkdir(&rel)?;
                let mut id = 0;
                if let Some(s) = sink.as_deref_mut() {
                    match fs.id(&rel) {
                        Ok(i) => {
                            id = i;
                            if let Err(e) = s.made(&rel, i, outer) {
                                warnings.push(e);
                            }
                        }
                        Err(e) => warnings.push(format!("the cgroup's identifier could not be read, so the BPF programs judge its session the strict way: {e}")),
                    }
                }
                made.insert(rel.clone(), id);
                id
            }
        };
        outer = (id != 0).then_some(id);
    }
    fs.write_procs(&rel, pid)?;
    Ok(warnings)
}

/// The session a cgroup made beside `from`, two deep below the same outer
/// session, is held inside, by its cgroup's identifier, for the BPF
/// programs' sessions map: an agent's inside a remote login holds what is made
/// beside it, a script's it started, so the agent reaches that script's servers
/// and environment as at the console, where the script's cgroup is below its
/// own; a script's beside it passes on what holds it (`holders`, by path). None
/// for a script's cgroup nothing holds, as one inside an agent's at the
/// console, and for the cgroup shared past the bound, named for no root: the
/// one around it is then told, as before.
pub fn holder_of(from: &str, holders: &std::collections::BTreeMap<String, u64>, made: &std::collections::BTreeMap<String, u64>) -> Option<u64> {
    let t = tag_of(from)?;
    if depth(from) != 2 || t.root_token.key.pid == 0 {
        return None;
    }
    if t.kind.profile().nests { holders.get(from).copied() } else { made.get(from).copied().filter(|id| *id != 0) }
}

/// Remove each session's cgroup in `made` that is empty, the inner ones
/// first, each removed told to `sink`; give their paths. It goes on
/// while `more_time`, asked after each, says so, those still to try kept in
/// `left` for the next call, which goes on with them.
pub fn sweep_in(
    fs: &mut dyn CgroupFs,
    mut sink: Option<&mut dyn SessionsSink>,
    made: &mut std::collections::BTreeMap<String, u64>,
    left: &mut Vec<String>,
    mut more_time: impl FnMut() -> bool,
) -> Vec<String> {
    let mut gone = Vec::new();
    if left.is_empty() {
        left.extend(made.keys().cloned());
        // Taken from the end.
        left.sort_by_key(|p| depth(p));
    }
    while let Some(p) = left.pop() {
        let Some(id) = made.get(&p).copied() else { continue };
        // One that holds a process or a cgroup stays.
        let removed = match fs.rmdir(&p) {
            Ok(()) => true,
            Err(e) => e.raw_os_error() == Some(libc::ENOENT),
        };
        if removed {
            made.remove(&p);
            if let (Some(s), true) = (sink.as_deref_mut(), id != 0) {
                s.gone(id);
            }
            gone.push(p);
        }
        if !more_time() {
            break;
        }
    }
    gone
}

/// A [`CgroupFs`] whose every call that changes one is told to `each`, as
/// work done.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct Telling<'a> {
    pub fs: &'a mut dyn CgroupFs,
    /// Whether there is time for a move to go on making room.
    pub more_time: &'a mut dyn FnMut() -> bool,
    pub each: &'a mut dyn FnMut(),
}

impl CgroupFs for Telling<'_> {
    fn mkdir(&mut self, rel: &str) -> std::io::Result<()> {
        let done = self.fs.mkdir(rel);
        (self.each)();
        done
    }

    fn id(&mut self, rel: &str) -> std::io::Result<u64> {
        self.fs.id(rel)
    }

    fn write_procs(&mut self, rel: &str, pid: u32) -> std::io::Result<()> {
        let done = self.fs.write_procs(rel, pid);
        (self.each)();
        done
    }

    fn rmdir(&mut self, rel: &str) -> std::io::Result<()> {
        let done = self.fs.rmdir(rel);
        (self.each)();
        done
    }

    fn more_time(&mut self) -> bool {
        (self.more_time)()
    }
}

#[cfg(target_os = "linux")]
pub use hierarchy::{kept_name, Hierarchy, find_member, procs_below};

/// Which of Guard's cgroups holds any of these threads, by the hierarchy's
/// own lists: none on a system without it.
#[cfg(not(target_os = "linux"))]
pub fn find_member(_tids: &[u32]) -> Option<String> {
    None
}

/// Every process in a session's cgroup and in each below it, by the
/// hierarchy's own lists: none on a system without it.
#[cfg(not(target_os = "linux"))]
pub fn procs_below(_path: &str) -> Option<Vec<u32>> {
    None
}

/// Whether a path names a session's cgroup, as the tripwire lists one:
/// below the root, by leaves alone, no folder `.` or `..`, and not
/// Guard's own folder of the root's.
pub fn session_path(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').skip(1).collect();
    path.starts_with('/') && !parts.is_empty() && parts.iter().all(|p| !p.is_empty() && *p != "." && *p != "..") && parts[0] != KEEP
}

#[cfg(target_os = "linux")]
mod hierarchy {
    use std::collections::BTreeMap;
    use std::ffi::CString;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    use crate::calls::{Call, during};

    use super::{CgroupFs, KEEP, SessionsSink, depth, random_name, valid_name};

    /// A descriptor of the hierarchy's root for reading its lists of
    /// threads, set once it is open.
    static LISTS: std::sync::OnceLock<OwnedFd> = std::sync::OnceLock::new();

    /// Which of Guard's cgroups holds any of the threads `tids`, read from
    /// each cgroup's `tasks`, the kernel's own list of its threads, two
    /// deep: `/` if none does, and None if the hierarchy is not open or a
    /// list cannot be read. For a process whose `/proc/PID/cgroup` cannot
    /// say.
    pub fn find_member(tids: &[u32]) -> Option<String> {
        let root = LISTS.get()?;
        if tids.is_empty() {
            return None;
        }
        let base = PathBuf::from(format!("/proc/self/fd/{}", root.as_raw_fd()));
        let holds = |rel: &str| -> Option<bool> {
            let text = std::fs::read_to_string(base.join(rel.trim_start_matches('/')).join("tasks")).ok()?;
            Some(text.lines().filter_map(|l| l.trim().parse::<u32>().ok()).any(|t| tids.contains(&t)))
        };
        let mut at = vec![String::new()];
        while let Some(rel) = at.pop() {
            for e in std::fs::read_dir(base.join(rel.trim_start_matches('/'))).ok()?.flatten() {
                if !e.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                let path = format!("{rel}/{}", e.file_name().to_string_lossy());
                if path == format!("/{KEEP}") {
                    continue;
                }
                if depth(&path) < 2 {
                    at.push(path.clone());
                }
                if holds(&path)? {
                    // A thread is in one cgroup: the deepest that lists it.
                    let inner = std::fs::read_dir(base.join(path.trim_start_matches('/'))).ok()?.flatten().find_map(|c| {
                        let p = format!("{path}/{}", c.file_name().to_string_lossy());
                        (c.file_type().is_ok_and(|t| t.is_dir()) && holds(&p) == Some(true)).then_some(p)
                    });
                    return Some(inner.unwrap_or(path));
                }
            }
        }
        Some("/".to_owned())
    }

    /// Every process in the session's cgroup at `path` and in each cgroup
    /// below it, at most four deep, by each one's `cgroup.procs`, the
    /// kernel's own list: for the probing tripwire, which stops them all.
    /// None if the hierarchy is not open, `path`
    /// names no session's cgroup, or its list cannot be read.
    pub fn procs_below(path: &str) -> Option<Vec<u32>> {
        if !super::session_path(path) {
            return None;
        }
        let root = LISTS.get()?;
        let base = PathBuf::from(format!("/proc/self/fd/{}", root.as_raw_fd()));
        let mut pids = Vec::new();
        let mut at = vec![(path.to_owned(), 0usize)];
        // The session's own folder must be read; one below it that goes
        // while the walk is on is passed over, not the whole listing.
        let mut first = true;
        while let Some((rel, deep)) = at.pop() {
            let dir = base.join(rel.trim_start_matches('/'));
            match std::fs::read_to_string(dir.join("cgroup.procs")) {
                Ok(text) => pids.extend(text.lines().filter_map(|l| l.trim().parse::<u32>().ok())),
                Err(_) if first => return None,
                Err(_) => continue,
            }
            first = false;
            if deep >= 3 {
                continue;
            }
            let Ok(entries) = std::fs::read_dir(&dir) else { continue };
            for e in entries.flatten() {
                if e.file_type().is_ok_and(|t| t.is_dir()) {
                    at.push((format!("{rel}/{}", e.file_name().to_string_lossy()), deep + 1));
                }
            }
        }
        pids.sort_unstable();
        pids.dedup();
        Some(pids)
    }

    fn cstr(p: &Path) -> io::Result<CString> {
        CString::new(p.as_os_str().as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
    }

    fn check(rc: libc::c_int) -> io::Result<()> {
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    /// A folder of root's alone, made if it is not there: not a link, and
    /// no one else may write it or look in it.
    fn root_folder(p: &Path) -> Result<(), String> {
        let c = cstr(p).map_err(|e| e.to_string())?;
        // SAFETY: makes a folder at a path this function owns the string of.
        if unsafe { libc::mkdir(c.as_ptr(), 0o700) } < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
            return Err(format!("cannot make {}: {}", p.display(), io::Error::last_os_error()));
        }
        let m = std::fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
        use std::os::unix::fs::MetadataExt;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o077 != 0 {
            return Err(format!("{} is not a folder of root's alone", p.display()));
        }
        Ok(())
    }

    /// The hierarchy's name kept in `dir` since this boot, for one that only
    /// reads which session a process is in: never a new one.
    pub fn kept_name(dir: &Path) -> Result<String, String> {
        let file = dir.join("name");
        std::fs::symlink_metadata(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        root_folder(dir)?;
        name_in(&file).map(|(name, _)| name)
    }

    /// The hierarchy's name kept in `file` since this boot, or a new one,
    /// written there; and whether it was kept.
    fn name_in(file: &Path) -> Result<(String, bool), String> {
        use std::os::unix::fs::MetadataExt;
        if let Ok(m) = std::fs::symlink_metadata(file) {
            if !m.is_file() || m.uid() != 0 || m.mode() & 0o077 != 0 {
                return Err(format!("{} is not a file of root's alone", file.display()));
            }
            let s = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
            let s = s.trim();
            if !valid_name(s) {
                return Err(format!("{} holds no hierarchy's name", file.display()));
            }
            return Ok((s.to_owned(), true));
        }
        let mut bytes = [0u8; 16];
        // SAFETY: fills a buffer this function owns, at most its length.
        let n = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), 0) };
        if n != bytes.len() as isize {
            return Err(format!("no randomness for the hierarchy's name: {}", io::Error::last_os_error()));
        }
        let name = random_name(&bytes);
        let tmp = file.with_extension("new");
        let _ = std::fs::remove_file(&tmp);
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)
                .map_err(|e| format!("{}: {e}", tmp.display()))?;
            writeln!(f, "{name}").map_err(|e| format!("{}: {e}", tmp.display()))?;
        }
        std::fs::rename(&tmp, file).map_err(|e| format!("{}: {e}", file.display()))?;
        Ok((name, false))
    }

    /// guardd-linux's own hierarchy, reached through a descriptor of its
    /// root: mounted only long enough to open it, so it is in no mount
    /// table, and every cgroup in it made by this daemon.
    pub struct Hierarchy {
        root: OwnedFd,
        name: String,
        /// The sessions' cgroups, by path, that may need removing once
        /// empty, each with its identifier, 0 where it was not read.
        made: BTreeMap<String, u64>,
        /// What each cgroup made and removed is told to: the BPF programs'
        /// sessions map, while they run.
        sink: Option<Box<dyn SessionsSink>>,
        /// The cgroups a join removed at the bound, since last taken, for
        /// lineage.
        gone: Vec<String>,
        /// The cgroups a sweep that ran out of time has still to try.
        sweeping: Vec<String>,
        /// Each cgroup made beside another below a remote login, by path,
        /// with the identifier of the session it is held inside, an
        /// agent's; lost at a restart, when the one around it is told instead.
        holders: BTreeMap<String, u64>,
    }

    /// The hierarchy's file system, through its root's descriptor.
    struct RootFs<'a>(&'a OwnedFd);

    impl CgroupFs for RootFs<'_> {
        fn mkdir(&mut self, rel: &str) -> io::Result<()> {
            during(Call::CgroupWrite, || {
                let c = CString::new(rel.trim_start_matches('/')).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
                // SAFETY: makes a cgroup below the hierarchy's root descriptor.
                if unsafe { libc::mkdirat(self.0.as_raw_fd(), c.as_ptr(), 0o755) } < 0 {
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() != Some(libc::EEXIST) {
                        return Err(e);
                    }
                }
                Ok(())
            })
        }

        fn id(&mut self, rel: &str) -> io::Result<u64> {
            let c = CString::new(rel.trim_start_matches('/')).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            // SAFETY: fills a stat buffer this function owns, for a folder
            // below the hierarchy's root descriptor, its link not followed.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstatat(self.0.as_raw_fd(), c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(st.st_ino)
        }

        fn write_procs(&mut self, rel: &str, pid: u32) -> io::Result<()> {
            during(Call::CgroupWrite, || {
                let procs = CString::new(format!("{}/cgroup.procs", rel.trim_start_matches('/'))).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
                // SAFETY: opens a file below the hierarchy's root descriptor.
                let fd = unsafe { libc::openat(self.0.as_raw_fd(), procs.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: a descriptor just opened, owned here.
                let fd = unsafe { OwnedFd::from_raw_fd(fd) };
                let line = format!("{pid}\n");
                // SAFETY: writes a buffer this function owns to its descriptor.
                let n = unsafe { libc::write(fd.as_raw_fd(), line.as_ptr().cast(), line.len()) };
                if n < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
            })
        }

        fn rmdir(&mut self, rel: &str) -> io::Result<()> {
            during(Call::CgroupWrite, || {
                let c = CString::new(rel.trim_start_matches('/')).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
                // SAFETY: removes a cgroup below the hierarchy's root
                // descriptor; one that holds a process or a cgroup stays.
                if unsafe { libc::unlinkat(self.0.as_raw_fd(), c.as_ptr(), libc::AT_REMOVEDIR) } < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
            })
        }
    }

    impl Hierarchy {
        /// Open the hierarchy, in `dir`, a folder of root's alone that holds
        /// its name since this boot: mounted by that name, or made anew.
        /// Refused if any file in it is not root's, or another may write
        /// it, or if a hierarchy made anew already holds a cgroup: then
        /// someone else made it first.
        pub fn open(dir: &Path) -> Result<Hierarchy, String> {
            root_folder(dir)?;
            let (name, kept) = name_in(&dir.join("name"))?;
            let mnt: PathBuf = dir.join("mnt");
            root_folder(&mnt)?;
            let m = cstr(&mnt).map_err(|e| e.to_string())?;
            // A mount left there by a run that ended between its mount and
            // its unmount.
            // SAFETY: unmounts at a path of root's alone; may find none.
            unsafe { libc::umount2(m.as_ptr(), libc::MNT_DETACH) };
            let options = CString::new(format!("none,name={name}")).map_err(|e| e.to_string())?;
            let (source, fstype) = (c"guard-lineage", c"cgroup");
            // SAFETY: mounts a cgroup v1 hierarchy with no controller at a
            // folder of root's alone; every pointer is to a string owned here.
            check(unsafe {
                libc::mount(
                    source.as_ptr(),
                    m.as_ptr(),
                    fstype.as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    options.as_ptr().cast(),
                )
            })
            .map_err(|e| format!("cannot mount the cgroup hierarchy {name}, since {}: {e}", super::mount_refused(e.raw_os_error())))?;
            // SAFETY: opens the folder just mounted on.
            let raw = unsafe { libc::open(m.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
            let opened = if raw < 0 { Err(io::Error::last_os_error()) } else { Ok(()) };
            // SAFETY: as above; the descriptor keeps the hierarchy reachable.
            unsafe { libc::umount2(m.as_ptr(), libc::MNT_DETACH) };
            opened.map_err(|e| format!("cannot open the cgroup hierarchy {name}: {e}"))?;
            // SAFETY: a descriptor just opened, owned by nothing else.
            let root = unsafe { OwnedFd::from_raw_fd(raw) };
            let mut h = Hierarchy { root, name, made: BTreeMap::new(), sink: None, gone: Vec::new(), sweeping: Vec::new(), holders: BTreeMap::new() };
            let found = h.verify()?;
            if !kept && !found.is_empty() {
                return Err(format!("the cgroup hierarchy {} held cgroups before guardd-linux made it", h.name));
            }
            h.made = found.into_iter().filter(|p| p != &format!("/{KEEP}")).map(|p| (p, 0)).collect();
            h.mkdir(KEEP).map_err(|e| format!("cannot make {KEEP} in the cgroup hierarchy {}: {e}", h.name))?;
            if let Ok(fd) = h.root.try_clone() {
                let _ = LISTS.set(fd);
            }
            Ok(h)
        }

        pub fn name(&self) -> &str {
            &self.name
        }

        /// The folder of the hierarchy's root, through this process's
        /// descriptor of it.
        fn base(&self) -> PathBuf {
            PathBuf::from(format!("/proc/self/fd/{}", self.root.as_raw_fd()))
        }

        /// Every cgroup in the hierarchy, two deep, by path; refused if a
        /// folder or a file that moves processes is not root's, or another
        /// may write it.
        fn verify(&self) -> Result<Vec<String>, String> {
            use std::os::unix::fs::MetadataExt;
            let base = self.base();
            let check = |rel: &str| -> Result<(), String> {
                let dir = base.join(rel.trim_start_matches('/'));
                for f in ["", "cgroup.procs", "tasks"] {
                    // Through the descriptor's link to the folder itself;
                    // nothing in a cgroup file system is a link.
                    let p = if f.is_empty() { dir.join(".") } else { dir.join(f) };
                    let m = std::fs::metadata(&p).map_err(|e| format!("{}{rel}/{f}: {e}", self.name))?;
                    if m.uid() != 0 || m.mode() & 0o022 != 0 {
                        return Err(format!("{}{rel}/{f} in the cgroup hierarchy is not root's alone", self.name));
                    }
                }
                Ok(())
            };
            check("")?;
            let mut found = Vec::new();
            let mut at = vec![String::new()];
            while let Some(rel) = at.pop() {
                let dir = base.join(rel.trim_start_matches('/'));
                let entries = std::fs::read_dir(&dir).map_err(|e| format!("{}{rel}: {e}", self.name))?;
                for e in entries.flatten() {
                    if !e.file_type().is_ok_and(|t| t.is_dir()) {
                        continue;
                    }
                    let path = format!("{rel}/{}", e.file_name().to_string_lossy());
                    check(&path)?;
                    if depth(&path) < 2 {
                        at.push(path.clone());
                    }
                    found.push(path);
                }
            }
            Ok(found)
        }

        fn mkdir(&self, rel: &str) -> io::Result<()> {
            let c = CString::new(rel.trim_start_matches('/')).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            // SAFETY: makes a cgroup below the hierarchy's root descriptor.
            if unsafe { libc::mkdirat(self.root.as_raw_fd(), c.as_ptr(), 0o755) } < 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() != Some(libc::EEXIST) {
                    return Err(e);
                }
            }
            Ok(())
        }

        /// Move the process `pid`, every thread of it, into the cgroup at
        /// `path`, making it and the one around it if need be, each made
        /// told to the sessions sink first (`super::join_in`), as held inside
        /// what holds `beside`, the cgroup it is made beside if any
        /// (`super::holder_of`). Gives what the sink could not take, for the
        /// log. `each` is called as each of its calls returns.
        pub fn join(&mut self, path: &str, pid: u32, beside: Option<&str>, each: &mut dyn FnMut()) -> io::Result<Vec<String>> {
            let holder = beside.and_then(|b| super::holder_of(b, &self.holders, &self.made));
            let fresh = !self.made.contains_key(path);
            let until = std::time::Instant::now() + crate::step::DRAIN_FOR;
            let sink = self.sink.as_deref_mut().map(|s| s as &mut dyn SessionsSink);
            let said = super::join_in(&mut super::Telling { fs: &mut RootFs(&self.root), more_time: &mut || std::time::Instant::now() < until, each }, sink, &mut self.made, path, pid, &mut self.gone, holder);
            // Kept as the sessions map was told it: only for a cgroup this
            // join made.
            if let (true, Some(h)) = (fresh && self.made.get(path).is_some_and(|id| *id != 0), holder) {
                self.holders.insert(path.to_owned(), h);
            }
            let made = &self.made;
            self.holders.retain(|p, _| made.contains_key(p));
            said
        }

        /// The cgroups joins removed at the bound since this was last taken.
        pub fn take_gone(&mut self) -> Vec<String> {
            std::mem::take(&mut self.gone)
        }

        /// Remove each session's cgroup that is empty, the inner ones
        /// first, each told to the sessions sink, and give their paths, while
        /// `more_time` says so after each; those left are gone on with at the
        /// next call.
        pub fn sweep(&mut self, more_time: impl FnMut() -> bool) -> Vec<String> {
            let sink = self.sink.as_deref_mut().map(|s| s as &mut dyn SessionsSink);
            let gone = super::sweep_in(&mut RootFs(&self.root), sink, &mut self.made, &mut self.sweeping, more_time);
            let made = &self.made;
            self.holders.retain(|p, _| made.contains_key(p));
            gone
        }

        /// Whether a sweep has some still to try.
        pub fn sweeping(&self) -> bool {
            !self.sweeping.is_empty()
        }

        /// Every session's cgroup now, outer ones first, each with its
        /// identifier, read now, and its outer one's, or the one a join
        /// beside another kept as holding it: for the BPF programs'
        /// sessions map, filled before they attach. One whose identifier
        /// cannot be read is left out, to be judged the strict way.
        pub fn cgroups(&mut self) -> Vec<(String, u64, Option<u64>)> {
            let mut paths: Vec<String> = self.made.keys().cloned().collect();
            paths.sort_by_key(|p| (depth(p), p.clone()));
            let mut out = Vec::new();
            for p in paths {
                let Ok(id) = RootFs(&self.root).id(&p) else { continue };
                self.made.insert(p.clone(), id);
                let around = p.rsplit_once('/').map(|(o, _)| o).filter(|o| !o.is_empty()).and_then(|o| self.made.get(o).copied()).filter(|id| *id != 0);
                let outer = self.holders.get(&p).copied().or(around);
                out.push((p, id, outer));
            }
            out
        }

        /// Tell each cgroup made and removed from now on to `sink`.
        pub fn set_sink(&mut self, sink: Box<dyn SessionsSink>) {
            self.sink = Some(sink);
        }

        /// The path of the session's cgroup whose identifier is `id`, if it
        /// is made and was read.
        pub fn path_of(&self, id: u64) -> Option<String> {
            self.made.iter().find(|(_, i)| **i == id).map(|(p, _)| p.clone())
        }

        /// The identifier of the session's cgroup at `path`, if it is made
        /// and was read.
        pub fn id_of(&self, path: &str) -> Option<u64> {
            self.made.get(path).copied().filter(|id| *id != 0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag(kind: AgentKind, pid: u32, outer: Option<(AgentKind, &str)>) -> AgentTag {
        AgentTag {
            kind,
            session: format!("{pid}.1"),
            root_token: ProcessToken { key: ProcessKey { pid, generation: 1 }, users: Users::default() },
            outer: outer.map(|(kind, s)| Outer { kind, session: s.into(), outside: None }),
        }
    }

    /// Each way the kernel can refuse the hierarchy is said plainly.
    #[test]
    fn a_refused_mount_says_why() {
        assert!(mount_refused(Some(libc::ENODEV)).contains("no cgroup version 1"));
        assert!(mount_refused(Some(libc::ENOENT)).contains("cgroup_no_v1=named"));
        assert!(mount_refused(Some(libc::EPERM)).contains("not allowed"));
        assert!(mount_refused(Some(libc::EBUSY)).contains("controllers"));
        assert!(!mount_refused(Some(libc::EIO)).is_empty());
        assert!(!mount_refused(None).is_empty());
    }

    #[test]
    fn a_leaf_names_the_kind_the_root_and_its_start() {
        assert_eq!(leaf(AgentKind::InstallScript, 1234, 987654).as_deref(), Some("install_script.1234.987654"));
        assert_eq!(leaf(AgentKind::OpenCode, 7, 0).as_deref(), Some("opencode.7.0"));
        assert_eq!(parse_leaf("claude_code.200.5"), Some((AgentKind::ClaudeCode, 200, 5)));
        for bad in ["claude_code.200", "claude_code.200.5.6", "nobody.1.2", "keep", "claude_code.x.5"] {
            assert_eq!(parse_leaf(bad), None, "{bad}");
        }
    }

    /// The probing tripwire's reading of a session's cgroup: a leaf's kind
    /// and root, and only a session's path listed, never the root's, Guard's
    /// own folder or a path that climbs.
    #[test]
    fn the_tripwire_lists_only_a_sessions_cgroup() {
        assert_eq!(leaf_kind("remote.100.10"), Some(AgentKind::Remote));
        assert_eq!(leaf_root("claude_code.200.900"), Some((200, 900)));
        assert_eq!((leaf_kind("200.3"), leaf_root("keep")), (None, None));
        assert!(session_path("/claude_code.200.900") && session_path("/claude_code.200.900/install_script.400.950"));
        for bad in ["/", "", "claude_code.200.900", "/keep", "/keep/x", "/a/../b", "/a//b", "/a/.", "/a/"] {
            assert!(!session_path(bad), "{bad:?}");
        }
    }

    /// `/proc/PID/cgroup` has a line for each hierarchy: the unified one's
    /// `0::/path`, and one for each version 1 hierarchy, its controllers or
    /// its name between the colons. The path may hold a colon.
    #[test]
    fn the_path_is_read_from_the_line_naming_the_hierarchy() {
        let name = "guard-00112233445566778899aabbccddeeff";
        let file = format!(
            "1:name=systemd:/x\n2:name={name}:/claude_code.200.5/install_script.300.9\n0::/user.slice/user-1000.slice/a:b.scope\n"
        );
        assert_eq!(path_in(file.as_bytes(), name).as_deref(), Some("/claude_code.200.5/install_script.300.9"));
        assert_eq!(path_in(format!("3:name={name}:/\n").as_bytes(), name).as_deref(), Some("/"));
        assert_eq!(path_in(b"0::/user.slice\n", name), None, "no line for it");
        assert_eq!(path_in(format!("2:name={name}x:/a.1.2\n").as_bytes(), name), None, "only its whole name");
        assert_eq!(path_in(b"\xff\xfe", name), None);
    }

    /// A process may name a cgroup of its own in the unified
    /// hierarchy with any bytes but a newline, so another hierarchy's line
    /// that is not UTF-8 never hides Guard's; only Guard's line is decoded.
    #[test]
    fn another_hierarchys_line_that_is_not_utf8_does_not_hide_guards() {
        let name = "guard-00112233445566778899aabbccddeeff";
        let mut file = b"0::/user.slice/user-1000.slice/user@1000.service/x\xff\xfe\n".to_vec();
        file.extend_from_slice(format!("2:name={name}:/claude_code.200.5\n").as_bytes());
        assert_eq!(path_in(&file, name).as_deref(), Some("/claude_code.200.5"));
        let mut bad = format!("2:name={name}:/claude_code.200.5").into_bytes();
        bad.push(0xff);
        assert_eq!(path_in(&bad, name), None, "Guard's own line, not UTF-8, names no cgroup of Guard's");
    }

    #[test]
    fn a_path_names_its_session_and_the_one_around_it() {
        assert_eq!(tag_of("/"), None);
        assert_eq!(tag_of("/keep"), None);
        let t = tag_of("/install_script.300.9").expect("a session");
        assert_eq!((t.kind, t.session.as_str(), t.root_token.key.pid, t.outer), (AgentKind::InstallScript, "install_script.300.9", 300, None));
        let t = tag_of("/claude_code.200.5/install_script.300.9").expect("a nested session");
        assert_eq!(t.kind, AgentKind::InstallScript);
        assert_eq!(t.outer, Some(Outer { kind: AgentKind::ClaudeCode, session: "claude_code.200.5".into(), outside: None }));
        assert_eq!(tag_of("/a/b/c"), None);
        assert_eq!(tag_of("/claude_code.200.5/junk"), None);
        assert_eq!((depth("/"), depth("/a.1.2"), depth("/a.1.2/b.3.4")), (0, 1, 2));
    }

    /// The stricter of lineage's tag and the cgroup's: either alone; the
    /// deeper; a script's over an agent's at one depth; the cgroup's between
    /// two different sessions alike; lineage's for the same session.
    #[test]
    fn the_stricter_session_wins() {
        let agent = tag(AgentKind::ClaudeCode, 200, None);
        let script = tag(AgentKind::InstallScript, 300, None);
        let nested = tag(AgentKind::InstallScript, 300, Some((AgentKind::ClaudeCode, "200.1")));
        assert_eq!(stricter(None, None), None);
        assert_eq!(stricter(None, Some(agent.clone())), Some(agent.clone()), "a child lineage put outside");
        assert_eq!(stricter(Some(agent.clone()), None), Some(agent.clone()));
        assert_eq!(stricter(Some(agent.clone()), Some(nested.clone())), Some(nested.clone()), "deeper");
        assert_eq!(stricter(Some(nested.clone()), Some(agent.clone())), Some(nested.clone()), "deeper, from lineage");
        assert_eq!(stricter(Some(agent.clone()), Some(script.clone())), Some(script.clone()), "a script's");
        assert_eq!(stricter(Some(script.clone()), Some(agent.clone())), Some(script.clone()), "a script's, from lineage");
        let other_agent = tag(AgentKind::Codex, 500, None);
        assert_eq!(stricter(Some(other_agent), Some(agent.clone())), Some(agent.clone()), "the kernel's between two agents");
        let mark_of_same = tag_of("/claude_code.200.5").unwrap();
        assert_eq!(stricter(Some(agent.clone()), Some(mark_of_same)), Some(agent), "the same session: lineage's tag");
    }

    /// At one depth the stricter profile wins, not the one
    /// that nests: a CI step's over an agent's, from either side, and a
    /// script's over a step's; and a script's session from the cgroup, with
    /// no session around it, keeps lineage's step as its outer one, so the
    /// step's record still has its refusals.
    #[test]
    fn a_ci_step_outranks_an_agent_and_stays_around_a_script() {
        let agent = tag(AgentKind::ClaudeCode, 200, None);
        let step = tag(AgentKind::CiStep, 400, None);
        let script = tag(AgentKind::InstallScript, 300, None);
        assert_eq!(stricter(Some(step.clone()), Some(agent.clone())), Some(step.clone()), "the step's, from lineage");
        assert_eq!(stricter(Some(agent), Some(step.clone())), Some(step.clone()), "the step's, from the cgroup");
        let t = stricter(Some(step.clone()), Some(script.clone())).expect("a session");
        assert_eq!((t.kind, t.session.as_str()), (script.kind, script.session.as_str()), "the script's");
        assert_eq!(t.outer, Some(Outer { kind: AgentKind::CiStep, session: step.session.clone(), outside: None }), "inside the step");
        assert_eq!(stricter(Some(script.clone()), Some(step)), Some(script), "the script's, from lineage");
    }

    /// A cgroup file system and a sessions sink of the test's own, each
    /// call written to one list in the order made.
    #[derive(Default)]
    struct Log {
        calls: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
        /// Paths whose removal fails, as a cgroup that holds a process does.
        busy: Vec<&'static str>,
        /// Every removal fails so.
        busy_all: bool,
        /// Whether the sink refuses, as a full map does.
        full: bool,
    }

    impl CgroupFs for Log {
        fn mkdir(&mut self, rel: &str) -> std::io::Result<()> {
            self.calls.borrow_mut().push(format!("mkdir {rel}"));
            Ok(())
        }
        fn id(&mut self, rel: &str) -> std::io::Result<u64> {
            self.calls.borrow_mut().push(format!("id {rel}"));
            Ok(100 + rel.len() as u64)
        }
        fn write_procs(&mut self, rel: &str, pid: u32) -> std::io::Result<()> {
            self.calls.borrow_mut().push(format!("procs {rel} {pid}"));
            Ok(())
        }
        fn rmdir(&mut self, rel: &str) -> std::io::Result<()> {
            self.calls.borrow_mut().push(format!("rmdir {rel}"));
            if self.busy_all || self.busy.contains(&rel) { Err(std::io::Error::from_raw_os_error(libc::EBUSY)) } else { Ok(()) }
        }
    }

    impl SessionsSink for Log {
        fn made(&mut self, path: &str, id: u64, outer: Option<u64>) -> Result<(), String> {
            self.calls.borrow_mut().push(format!("made {path} {id} {outer:?}"));
            if self.full { Err("the map is full".into()) } else { Ok(()) }
        }
        fn gone(&mut self, id: u64) {
            self.calls.borrow_mut().push(format!("gone {id}"));
        }
    }

    /// A script's cgroup made beside an agent's inside a remote login is told
    /// as held inside the agent's, not the login's, so the BPF programs let the
    /// agent reach its own script's servers and environment as at the console;
    /// one a script beside it starts is held inside the same agent's; a
    /// script's at the console keeps the one around it; and past the bound the
    /// shared cgroup is the login's.
    #[test]
    fn a_script_beside_an_agent_inside_a_login_is_held_inside_the_agents() {
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut fs = Log { calls: calls.clone(), ..Log::default() };
        let mut sink = Log { calls: calls.clone(), ..Log::default() };
        let mut made = std::collections::BTreeMap::new();
        let mut holders = std::collections::BTreeMap::new();
        let agent = "/remote.100.1/claude_code.200.5";
        join_in(&mut fs, Some(&mut sink), &mut made, agent, 200, &mut Vec::new(), None).expect("moved");
        let (login_id, agent_id) = (100 + "/remote.100.1".len() as u64, 100 + agent.len() as u64);
        assert!(calls.take().contains(&format!("made {agent} {agent_id} Some({login_id})")), "the agent's inside the login's");
        let script = "/remote.100.1/install_script.300.9";
        let held = holder_of(agent, &holders, &made);
        assert_eq!(held, Some(agent_id), "made beside an agent's: held inside it");
        join_in(&mut fs, Some(&mut sink), &mut made, script, 300, &mut Vec::new(), held).expect("moved");
        assert!(calls.take().contains(&format!("made {script} {} Some({agent_id})", 100 + script.len() as u64)), "told as the agent's");
        holders.insert(script.to_owned(), agent_id);
        assert_eq!(holder_of(script, &holders, &made), Some(agent_id), "beside a script held inside the agent's: the same");
        assert_eq!(holder_of("/claude_code.200.5/install_script.300.9", &holders, &made), None, "a script's at the console: the one around it");
        made.insert("/remote.100.1/claude_code.0.0".to_owned(), 777);
        assert_eq!(holder_of("/remote.100.1/claude_code.0.0", &holders, &made), None, "shared past the bound: none");
        assert_eq!(holder_of("/remote.100.1/codex.400.1", &holders, &made), None, "not made: none");
    }

    /// The sessions map: each session's cgroup, and the one
    /// around it, told with its identifier
    /// once it is made and before any process is written into its list;
    /// each once; a sink that cannot take one said, the move still made; with
    /// no sink, no identifier read. Each removal told by its identifier.
    #[test]
    fn a_sessions_cgroup_is_told_before_any_process_is_moved_into_it() {
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut fs = Log { calls: calls.clone(), ..Log::default() };
        let mut sink = Log { calls: calls.clone(), ..Log::default() };
        let mut made = std::collections::BTreeMap::new();
        let path = "/claude_code.200.5/install_script.300.9";
        assert_eq!(join_in(&mut fs, Some(&mut sink), &mut made, path, 300, &mut Vec::new(), None).expect("moved"), Vec::<String>::new());
        let outer_id = 100 + "/claude_code.200.5".len() as u64;
        let inner_id = 100 + path.len() as u64;
        assert_eq!(
            calls.take(),
            [
                "mkdir /claude_code.200.5".to_owned(),
                "id /claude_code.200.5".to_owned(),
                format!("made /claude_code.200.5 {outer_id} None"),
                format!("mkdir {path}"),
                format!("id {path}"),
                format!("made {path} {inner_id} Some({outer_id})"),
                format!("procs {path} 300"),
            ]
        );
        assert_eq!(join_in(&mut fs, Some(&mut sink), &mut made, path, 301, &mut Vec::new(), None).expect("moved"), Vec::<String>::new());
        assert_eq!(calls.take(), [format!("procs {path} 301")], "made and told once");
        // A sink that cannot take it: said, and the process moved all the same.
        let mut full = Log { calls: calls.clone(), full: true, ..Log::default() };
        let warned = join_in(&mut fs, Some(&mut full), &mut made, "/build_script.400.1", 400, &mut Vec::new(), None).expect("moved");
        assert_eq!(warned.len(), 1);
        assert_eq!(calls.take().last().map(String::as_str), Some("procs /build_script.400.1 400"));
        // No sink, as when the programs are not loaded: no identifier read.
        let mut bare = std::collections::BTreeMap::new();
        join_in(&mut fs, None, &mut bare, "/codex.500.1", 500, &mut Vec::new(), None).expect("moved");
        assert_eq!(calls.take(), ["mkdir /codex.500.1", "procs /codex.500.1 500"]);
        assert!(join_in(&mut fs, Some(&mut sink), &mut made, "/keep", 1, &mut Vec::new(), None).is_err() && join_in(&mut fs, Some(&mut sink), &mut made, "/a/b/c", 1, &mut Vec::new(), None).is_err());
        assert!(calls.take().is_empty(), "nothing made for a path that is no session's");
        // The sweep: the inner first, each removed told by its identifier,
        // one still holding a process kept.
        let mut fs = Log { calls: calls.clone(), busy: vec!["/build_script.400.1"], ..Log::default() };
        let gone = sweep_in(&mut fs, Some(&mut sink), &mut made, &mut Vec::new(), || true);
        assert_eq!(gone, [path.to_owned(), "/claude_code.200.5".to_owned()]);
        let log = calls.take();
        assert_eq!(log.iter().filter(|c| c.starts_with("gone")).cloned().collect::<Vec<_>>(), [format!("gone {inner_id}"), format!("gone {outer_id}")]);
        assert!(log.iter().position(|c| c == &format!("rmdir {path}")) < log.iter().position(|c| c == "rmdir /claude_code.200.5"), "{log:?}");
        assert_eq!(made.keys().collect::<Vec<_>>(), ["/build_script.400.1"]);
    }

    /// A session holds at most `NESTED_MAX` sessions' cgroups inside it, so it
    /// cannot fill the BPF programs' sessions map for every other: past it,
    /// once its empty ones are removed, a nested session's processes are moved
    /// into one more cgroup inside it, named for no root, which the map holds
    /// as a script's inside another, said loudly once; lineage's own nested
    /// session still judges them, and the cgroup's where lineage has lost one.
    /// Another session's room is its own, and room comes back as nested
    /// sessions end.
    #[test]
    fn a_session_holds_a_bounded_number_of_sessions_inside_it() {
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut fs = Log { calls: calls.clone(), busy_all: true, ..Log::default() };
        let mut sink = Log { calls: calls.clone(), ..Log::default() };
        let mut made = std::collections::BTreeMap::new();
        let outer = "/claude_code.200.5";
        let mut warned = Vec::new();
        for i in 0..NESTED_MAX + 3 {
            let pid = 1000 + i as u32;
            warned.extend(join_in(&mut fs, Some(&mut sink), &mut made, &format!("{outer}/install_script.{pid}.9"), pid, &mut Vec::new(), None).expect("moved"));
        }
        let inside = |made: &std::collections::BTreeMap<String, u64>| made.keys().filter(|p| p.starts_with(&format!("{outer}/"))).count();
        assert_eq!(inside(&made), NESTED_MAX + 1, "the bound, and one more for those past it");
        let overflow = format!("{outer}/install_script.0.0");
        assert!(made.get(&overflow).is_some_and(|id| *id != 0), "made and told to the map");
        assert_eq!(warned.len(), 1, "said once: {warned:?}");
        assert!(warned[0].starts_with(NESTED_FULL), "{warned:?}");
        let log = calls.take();
        assert_eq!(log.iter().filter(|c| c.starts_with(&format!("procs {overflow} "))).count(), 3, "the three past it moved there");
        assert_eq!(
            crate::outside::reads::session_entry(&overflow, None)[..4],
            (crate::outside::reads::SESSION_READS | crate::outside::reads::SESSION_ROOT_SOCKETS | crate::outside::reads::SESSION_MODULES).to_le_bytes(),
            "a script's inside another to the programs"
        );
        // Lineage's own nested session judges its processes; a process
        // lineage has lost is the cgroup's, a script's inside the agent's.
        let mark = tag_of(&overflow).expect("a session");
        assert_eq!((mark.kind, mark.root_token.key.pid, mark.outer.as_ref().map(|o| o.session.as_str())), (AgentKind::InstallScript, 0, Some("claude_code.200.5")));
        let own = AgentTag { kind: AgentKind::InstallScript, session: "install_script.2030.9".into(), root_token: ProcessToken { key: ProcessKey { pid: 2030, generation: 0 }, users: Users::default() }, outer: mark.outer.clone() };
        // Lineage's tag over the shared cgroup's only where its kind is at
        // least as strict.
        let looser = AgentTag { kind: AgentKind::ClaudeCode, ..own.clone() };
        assert_eq!(stricter(Some(looser), Some(mark.clone())), Some(mark.clone()), "a looser kind of lineage's loses to the shared cgroup's");
        assert_eq!(stricter(Some(own.clone()), Some(mark.clone())), Some(own));
        assert_eq!(stricter(None, Some(mark.clone())), Some(mark));
        // Another session's room is its own.
        join_in(&mut fs, Some(&mut sink), &mut made, "/codex.300.1/install_script.77.1", 77, &mut Vec::new(), None).expect("moved");
        assert!(made.contains_key("/codex.300.1/install_script.77.1"));
        // At the bound, every one inside empty: as many removed at the join
        // as one move may, and the new one's own cgroup made, nothing said.
        let mut fresh = std::collections::BTreeMap::new();
        for i in 0..NESTED_MAX {
            let pid = 1000 + i as u32;
            join_in(&mut fs, Some(&mut sink), &mut fresh, &format!("{outer}/install_script.{pid}.9"), pid, &mut Vec::new(), None).expect("moved");
        }
        let mut empty = Log { calls: calls.clone(), ..Log::default() };
        let mut gone = Vec::new();
        let said = join_in(&mut empty, Some(&mut sink), &mut fresh, &format!("{outer}/install_script.7000.9"), 7000, &mut gone, None).expect("moved");
        assert!(said.is_empty() && fresh.contains_key(&format!("{outer}/install_script.7000.9")) && !fresh.contains_key(&overflow), "{said:?}");
        // Each removed given, for lineage to forget.
        assert_eq!(gone.len(), NESTED_ROOM, "{gone:?}");
        assert!(gone.iter().all(|g| g.starts_with(&format!("{outer}/install_script."))) && gone.contains(&format!("{outer}/install_script.1000.9")));
        assert_eq!(inside(&fresh), NESTED_MAX - NESTED_ROOM + 1, "the rest are the sweep's");
        // Every one inside busy: no more tried at one join than its bound,
        // and the new session shares the cgroup for those past the bound.
        let mut full = std::collections::BTreeMap::new();
        for i in 0..NESTED_MAX {
            let pid = 1000 + i as u32;
            join_in(&mut fs, Some(&mut sink), &mut full, &format!("{outer}/install_script.{pid}.9"), pid, &mut Vec::new(), None).expect("moved");
        }
        let tried = || calls.borrow().iter().filter(|c| c.starts_with("rmdir ")).count();
        let before = tried();
        let mut busy = Log { calls: calls.clone(), busy_all: true, ..Log::default() };
        join_in(&mut busy, Some(&mut sink), &mut full, &format!("{outer}/install_script.7001.9"), 7001, &mut Vec::new(), None).expect("moved");
        assert_eq!(tried() - before, NESTED_TRIES);
        assert!(full.contains_key(&overflow));
        // Room again once the regular sweep has removed the empty ones.
        let mut free = Log { calls: calls.clone(), ..Log::default() };
        sweep_in(&mut free, Some(&mut sink), &mut made, &mut Vec::new(), || true);
        join_in(&mut fs, Some(&mut sink), &mut made, &format!("{outer}/install_script.5000.9"), 5000, &mut Vec::new(), None).expect("moved");
        assert!(made.contains_key(&format!("{outer}/install_script.5000.9")), "its own cgroup again");
    }

    /// A move at the bound makes room for as long as it has time, whether the
    /// cgroups it tries are empty or not, each taking the kernel 40 ms, and
    /// then the process is moved: into a cgroup of its own where one was
    /// removed, else into the one shared.
    #[test]
    fn a_move_out_of_time_makes_no_more_room() {
        for (busy_all, left, want) in [(false, 100, 3), (true, 100, 3), (false, 0, 1), (true, 0, 1)] {
            let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let tried = || calls.borrow().iter().filter(|c: &&String| c.starts_with("rmdir ")).count();
            let mut fs = Log { calls: calls.clone(), busy_all, ..Log::default() };
            let mut made: std::collections::BTreeMap<String, u64> = (0..NESTED_MAX).map(|i| (format!("/claude_code.200.5/install_script.{}.9", 1000 + i), 7)).collect();
            let own = "/claude_code.200.5/install_script.7000.9";
            let mut fs = Telling { fs: &mut fs, more_time: &mut || tried() * 40 < left, each: &mut || () };
            join_in(&mut fs, None, &mut made, own, 7000, &mut Vec::new(), None).expect("moved");
            assert_eq!(tried(), want, "busy {busy_all}, {left} ms");
            let at = if busy_all { "/claude_code.200.5/install_script.0.0" } else { own };
            assert_eq!(calls.borrow().last(), Some(&format!("procs {at} 7000")), "busy {busy_all}, {left} ms");
        }
        let join = include_str!("membership.rs").split("        pub fn join(&mut self").nth(1).and_then(|r| r.split("\n        }\n").next()).expect("it");
        assert!(join.contains("let until = std::time::Instant::now() + crate::step::DRAIN_FOR;") && join.contains("more_time: &mut || std::time::Instant::now() < until"));
    }

    /// A sweep whose time is out goes on, at the next, with those it has not
    /// tried, so that ones that stay, as a session's many live scripts, never
    /// keep it from the rest; and it tries one at least each time. Every call
    /// that changes the hierarchy is told as work done.
    #[test]
    fn a_sweep_out_of_time_goes_on_with_the_rest() {
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut busy = Log { calls: calls.clone(), busy_all: true, ..Log::default() };
        let mut made = std::collections::BTreeMap::new();
        for pid in 0..5 {
            join_in(&mut busy, None, &mut made, &format!("/install_script.{}.9", 10 + pid), 10 + pid, &mut Vec::new(), None).expect("moved");
        }
        calls.take();
        let mut left = Vec::new();
        let mut told = 0;
        for tried in 1..=5 {
            let mut each = || told += 1;
            assert!(sweep_in(&mut Telling { fs: &mut busy, more_time: &mut || true, each: &mut each }, None, &mut made, &mut left, || false).is_empty(), "each holds a process");
            assert_eq!((left.len(), calls.borrow().len()), (5 - tried, tried));
        }
        let mut tried = calls.take();
        tried.sort();
        tried.dedup();
        assert_eq!((tried.len(), told), (5, 5), "each tried once: {tried:?}");
        let mut free = Log { calls: calls.clone(), ..Log::default() };
        let mut all = 0;
        let gone = sweep_in(&mut free, None, &mut made, &mut left, || {
            all += 1;
            all < 3
        });
        assert_eq!((gone.len(), left.len(), made.len()), (3, 2, 2));
        assert_eq!(sweep_in(&mut free, None, &mut made, &mut left, || true).len(), 2);
        assert!(made.is_empty() && left.is_empty());
    }

    #[test]
    fn a_name_is_random_hex_after_guard() {
        let n = random_name(&[0xab; 16]);
        assert_eq!(n, format!("guard-{}", "ab".repeat(16)));
        assert!(valid_name(&n));
        for bad in ["guard-", "guard-AB", "systemd", &format!("guard-{}", "a".repeat(31)), &format!("guard-{}", "g".repeat(32))] {
            assert!(!valid_name(bad), "{bad}");
        }
    }
}
