//! R-022's renames and links refused in the kernel, and the pieces the other
//! layers share: the daemon's side.
//!
//! - The names table: `policy::reads::NAMES_ON_LINUX` as the programs read
//!   it, a tree walked from an entry's own name up through the names of the
//!   folders above it, each step a key of the step before's state and a
//!   name, its first [`NAME_MAX`] bytes with ASCII capitals folded and its
//!   whole length; each step's flags say what is matched there, given what
//!   the folder above is. [`judge`] walks it as the programs do, so a host
//!   test holds the programs, the table and the policy alike.
//! - The sessions map: each session cgroup's entry, by its identifier, the
//!   cgroup folder's inode number, which is its kernfs node's on a 64-bit
//!   kernel (`kernfs_id_ino` in `include/linux/kernfs.h`, `kernfs_get_inode`
//!   in `fs/kernfs/inode.c`, Linux 6.8): whether R-022 applies to its kind,
//!   and its outer session's identifier. Written at the cgroup's making,
//!   before any process is moved in, so no process is ever in a session
//!   cgroup the map does not know; one with no entry is judged the strict
//!   way, as a script's.
//! - The homes map: each home folder by its device and inode, as the
//!   programs read them (`ident.rs`).
//! - The window map widened: each process a window holds, with its start,
//!   its session's cgroup identifier, its depth and its flags, so that the
//!   programs take a window's session over the cgroup's when it is the
//!   deeper.

use std::collections::BTreeMap;

use model::AgentTag;
use policy::reads::{Above, NameAt, NameKind};

/// The names table's key: the state of the step before, the name's whole
/// length, and its first [`NAME_MAX`] bytes, capitals folded, the rest 0.
pub const KEY_SIZE: usize = 40;
/// Its value: the next step's state, 0 for none, and the flags.
pub const VALUE_SIZE: usize = 8;
/// How many bytes of a name the programs read; the longest name of the
/// rule's, `claude_desktop_config.json`, is 26.
pub const NAME_MAX: usize = 32;
/// The state the names beginning so are kept under, and their length.
pub const PREFIX_STATE: u32 = u32::MAX;
pub const PREFIX_LEN: usize = 5;
/// How many names, the entry's own and the folders' above it, the programs
/// walk the table with: the longest path of the rule's,
/// `.local/share/fish/fish_history`, has four.
pub const LEVELS: usize = 4;
/// How many folders up the programs look for one an entry is within, as
/// `~/.zsh_sessions` (a choice, not from a source).
pub const WITHIN_LEVELS: usize = 8;
/// The most steps the table holds, each name's spellings among them.
pub const TABLE_MAX: usize = 4096;

/// The flags of a step: a file of the rule's in any folder, in a folder
/// that is not a home, or in a home; a folder that holds such files, in any
/// folder or in a home; and a folder every entry below which is one, in a
/// home.
pub const FILE_ANY: u32 = 1;
pub const FILE_NOT_HOME: u32 = 1 << 1;
pub const FILE_HOME: u32 = 1 << 2;
pub const DIR_ANY: u32 = 1 << 3;
pub const DIR_HOME: u32 = 1 << 4;
pub const WITHIN_HOME: u32 = 1 << 5;

/// The table, by key.
pub type Table = BTreeMap<[u8; KEY_SIZE], [u8; VALUE_SIZE]>;

/// What an end of a rename or a link matched: a file of the rule's, or a
/// folder that holds them.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Match {
    pub folder: bool,
}

/// The sessions map's key, a cgroup's identifier, and its value: the flags,
/// its counter's slot for R-014 (`bulk.rs`), the outer session's
/// identifier, 0 for none, its start as wall-clock time in nanoseconds for
/// R-014, the outermost session's making for R-014 (`bulk::ENTRY_MADE`),
/// then the network layer's profile index ([`ENTRY_PROFILE`]) and the
/// entry's layout version ([`ENTRY_VERSION`]): an entry of another version is
/// written afresh, never kept, and judged by the strictest profile.
pub const SESSION_KEY: usize = 8;
pub const SESSION_SIZE: usize = 40;
pub const ENTRY_PROFILE: usize = 32;
pub const ENTRY_VERSION: usize = 36;
/// This layout's version: the first to carry one.
pub const LAYOUT: u32 = 1;
/// Where the window map's flags carry the profile index of the session a
/// window holds a process in: their third byte, apart from every flag bit,
/// which lies in the first two.
pub const WINDOW_PROFILE_SHIFT: u32 = 16;
#[cfg(test)]
pub const WINDOW_FLAG_BITS: u32 = 0xffff;
/// R-022 applies to the session: its kind refuses scripts' reads, or it is
/// a script's session inside another.
pub const SESSION_READS: u32 = 1;
/// The sockets as good as root are refused to the session, where every
/// other session is told: it is held by a profile that refuses them
/// (`model::Profile::root_sockets_refused`), an install or build script's, an
/// exposed listener's child's or a content handler's, or it is a session no
/// profile is known for, the strict way. Read by the stream program only
/// where it is built to read it (`--root-sockets`). A bit of its own,
/// apart from R-014's two (`bulk::SESSION_COUNTED`, `SESSION_EVERY`), which
/// the same word holds.
pub const SESSION_ROOT_SOCKETS: u32 = 1 << 3;
/// The session is a remote login itself and not what runs inside it, so its
/// programs are the developer's own as those at the console are: none is
/// judged by its stamp once the daemon is gone (`progs.rs`).
pub const SESSION_LOGIN: u32 = 1 << 4;
/// Having the kernel load a module is judged for the session (R-047), by the
/// profile it is held by (`model::Profile::module_loads_judged`), or it is a
/// session no profile is known for, the strict way.
pub const SESSION_MODULES: u32 = 1 << 5;
/// The most sessions the map holds; one past it is judged the strict way.
pub const SESSIONS_MAX: usize = 16_384;

/// The window map's value: the process's start in clock ticks, kept first so
/// that the built programs read it as before; its session's cgroup
/// identifier, 0 where it is not made yet; its session's depth; its flags.
pub const WINDOW_SIZE: usize = 24;

/// The homes map's key, a folder's device and inode as the programs read
/// them, and its value.
pub const HOME_KEY: usize = 16;
pub const HOME_SIZE: usize = 4;
/// The most homes the map holds.
pub const HOMES_MAX: usize = 1_024;

// ---- implementation ----

/// The names table's key for `name` after the step whose state is `state`.
pub fn key(state: u32, name: &[u8]) -> [u8; KEY_SIZE] {
    let mut k = [0u8; KEY_SIZE];
    k[..4].copy_from_slice(&state.to_le_bytes());
    k[4..8].copy_from_slice(&u32::try_from(name.len()).unwrap_or(u32::MAX).to_le_bytes());
    for (to, from) in k[8..].iter_mut().zip(name) {
        *to = from.to_ascii_lowercase();
    }
    k
}

fn value(next: u32, flags: u32) -> [u8; VALUE_SIZE] {
    let mut v = [0u8; VALUE_SIZE];
    v[..4].copy_from_slice(&next.to_le_bytes());
    v[4..].copy_from_slice(&flags.to_le_bytes());
    v
}

/// A step's next state and flags, if the table holds it.
#[cfg(test)]
fn step(table: &Table, state: u32, name: &[u8]) -> Option<(u32, u32)> {
    let v = table.get(&key(state, name))?;
    Some((u32::from_le_bytes([v[0], v[1], v[2], v[3]]), u32::from_le_bytes([v[4], v[5], v[6], v[7]])))
}

/// The names table for `names`: each path walked from its last name up, a
/// step for each name, the flags at its first name's step. Refused, with
/// why, for a form the programs cannot read: a name not lower-case ASCII,
/// empty or longer than [`NAME_MAX`]; a path longer than [`LEVELS`]; a
/// prefix that is not [`PREFIX_LEN`] bytes in any folder, or a folder an
/// entry is within that is not one name in a home; or past [`TABLE_MAX`]
/// steps.
pub fn table(names: &[NameAt]) -> Result<Table, String> {
    let mut steps: BTreeMap<(u32, &str), (u32, u32)> = BTreeMap::new();
    let mut fresh = 1u32;
    for n in names {
        let bad = |why: &str| Err(format!("{:?}: {why}", n.path));
        if n.path.is_empty() || n.path.len() > LEVELS {
            return bad("no path, or one longer than the programs walk");
        }
        if n.path.iter().any(|s| s.is_empty() || s.len() > NAME_MAX || !s.bytes().all(|b| b.is_ascii() && !b.is_ascii_uppercase() && b != b'/')) {
            return bad("a name the programs cannot compare");
        }
        let one = n.path.len() == 1;
        let flag = match (n.kind, n.above) {
            (NameKind::File, Above::Any) => FILE_ANY,
            (NameKind::File, Above::NotHome) => FILE_NOT_HOME,
            (NameKind::File, Above::Home) => FILE_HOME,
            (NameKind::Prefix, Above::Any) if one && n.path[0].len() == PREFIX_LEN => FILE_ANY,
            (NameKind::Folder, Above::Any) => DIR_ANY,
            (NameKind::Folder, Above::Home) => DIR_HOME,
            (NameKind::Within, Above::Home) if one => WITHIN_HOME,
            _ => return bad("a form the programs do not read"),
        };
        let mut state = if n.kind == NameKind::Prefix { PREFIX_STATE } else { 0 };
        let top = n.path.len() - 1;
        for (i, name) in n.path.iter().rev().enumerate() {
            let at = steps.entry((state, name)).or_insert((0, 0));
            if i == top {
                at.1 |= flag;
                break;
            }
            if at.0 == 0 {
                at.0 = fresh;
                fresh += 1;
            }
            state = at.0;
        }
    }
    // Each step under every spelling the policy's fold takes to its name,
    // within what the programs read; a prefix's only at its own length, as the
    // programs take a name's first bytes.
    let mut out = Table::new();
    for ((state, name), (next, flags)) in steps {
        for s in spellings(name) {
            if s.len() <= NAME_MAX && (state != PREFIX_STATE || s.len() == PREFIX_LEN) {
                out.insert(key(state, &s), value(next, flags));
            }
        }
    }
    if out.len() > TABLE_MAX {
        return Err(format!("{} steps, past the table's {TABLE_MAX}", out.len()));
    }
    Ok(out)
}

/// Every spelling of `name`, a name of the rule's in lower-case ASCII,
/// that `model::name::fold` takes to it, the name itself first, in UTF-8:
/// each run of its letters that a code point of `model::name::TO_ASCII`,
/// or the Kelvin sign, folds to, as that code point, each in every way.
/// In a case-folded folder a file's dentry keeps the spelling it was first
/// looked up by, so the programs, which fold ASCII capitals alone, meet
/// these as the policy's fold does.
pub fn spellings(name: &str) -> Vec<Vec<u8>> {
    // What folds to ASCII: the policy's table, and the Kelvin sign, which
    // lower-cases to `k`.
    let folds: Vec<(char, &str)> = model::name::TO_ASCII.iter().copied().chain(std::iter::once(('\u{212A}', "k"))).collect();
    // The spellings of the rest of the name from each place, last first.
    let bytes = name.as_bytes();
    let mut from: Vec<Vec<Vec<u8>>> = vec![Vec::new(); bytes.len() + 1];
    from[bytes.len()] = vec![Vec::new()];
    for i in (0..bytes.len()).rev() {
        let mut here = Vec::new();
        for tail in &from[i + 1] {
            here.push([&bytes[i..=i], tail.as_slice()].concat());
        }
        for (c, ascii) in &folds {
            if bytes[i..].starts_with(ascii.as_bytes()) {
                let mut b = [0u8; 4];
                let c = c.encode_utf8(&mut b).as_bytes();
                for tail in &from[i + ascii.len()] {
                    here.push([c, tail.as_slice()].concat());
                }
            }
        }
        from[i] = here;
    }
    std::mem::take(&mut from[0])
}

/// What the end whose own name is `chain[0]`, and whose folders' names
/// above it are the rest of `chain`, its file system's root left out,
/// matches, as the programs walk `table`: `home_above(j)` says whether the
/// folder above `chain[j]` is a home, and `dir` whether a folder moves. The
/// programs' reference, for host tests (`progs.rs`).
#[cfg(test)]
pub fn judge(table: &Table, chain: &[&[u8]], home_above: &dyn Fn(usize) -> bool, dir: bool) -> Option<Match> {
    let file = Some(Match { folder: false });
    let first = chain.first()?;
    // A name beginning so, in any folder.
    if first.len() >= PREFIX_LEN && step(table, PREFIX_STATE, &first[..PREFIX_LEN]).is_some_and(|(_, f)| f & FILE_ANY != 0) {
        return file;
    }
    // From the entry's own name up, while a path of the rule's goes on.
    let mut state = 0;
    for (j, name) in chain.iter().take(LEVELS).enumerate() {
        let Some((next, f)) = step(table, state, name) else { break };
        if f & FILE_ANY != 0 {
            return file;
        }
        if f & (FILE_NOT_HOME | FILE_HOME | DIR_HOME) != 0 {
            let home = home_above(j);
            if (f & FILE_NOT_HOME != 0 && !home) || (f & FILE_HOME != 0 && home) {
                return file;
            }
            if f & DIR_HOME != 0 && home && dir {
                return Some(Match { folder: true });
            }
        }
        if f & DIR_ANY != 0 && dir {
            return Some(Match { folder: true });
        }
        if next == 0 {
            break;
        }
        state = next;
    }
    // Within a home's folder every entry below which is the rule's: the
    // first folder up whose own folder is a home, its name looked up.
    for i in 1..=WITHIN_LEVELS {
        let Some(name) = chain.get(i) else { break };
        if home_above(i) {
            if step(table, 0, name).is_some_and(|(_, f)| f & WITHIN_HOME != 0) {
                return file;
            }
            break;
        }
    }
    None
}

/// The sessions map's entry for the session cgroup at `path` in Guard's
/// hierarchy, inside the one identified `outer`: R-022 applies where the
/// profile its session is held by refuses scripts' reads, as its leaf's
/// kind inside its outer one's gives it, whatever its depth, since two deep
/// is an agent's inside a remote login as well as a script's inside
/// another; and, the strict way, to a path whose leaf names no kind and to the
/// cgroup `membership::join_in` shares past its bound, named for no root. The
/// sockets as good as root are refused where that profile says so
/// ([`SESSION_ROOT_SOCKETS`]).
pub fn session_entry(path: &str, outer: Option<u64>) -> [u8; SESSION_SIZE] {
    session_entry_with(path, outer, &is_python_build, &root_vouched)
}

/// The build scripts' sessions lineage made by Python's rule, each by its
/// lineage name and by its cgroup's leaf, set at its root's exec and kept
/// for its life, the oldest forgotten past [`PYTHON_BUILDS_MAX`], so a
/// build script's flavour is lineage's decision, never read from its root
/// afterwards.
struct PythonBuilds {
    seq: u64,
    by: std::collections::BTreeMap<String, (u64, String)>,
}

static PYTHON_BUILDS: std::sync::Mutex<PythonBuilds> = std::sync::Mutex::new(PythonBuilds { seq: 0, by: std::collections::BTreeMap::new() });
pub const PYTHON_BUILDS_MAX: usize = 1 << 16;

/// The session lineage names `name`, whose cgroup's leaf is `leaf`, made
/// by Python's rule.
pub fn python_build_started(name: &str, leaf: &str) {
    let mut p = PYTHON_BUILDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    p.seq += 1;
    let seq = p.seq;
    p.by.insert(name.to_owned(), (seq, leaf.to_owned()));
    if !leaf.is_empty() {
        p.by.insert(leaf.to_owned(), (seq, name.to_owned()));
    }
    while p.by.len() > PYTHON_BUILDS_MAX {
        let Some(oldest) = p.by.iter().min_by_key(|(_, (n, _))| *n).map(|(k, _)| k.clone()) else { break };
        if let Some((_, other)) = p.by.remove(&oldest) {
            p.by.remove(&other);
        }
    }
}

/// The session named `key`, by either name, ended.
pub fn python_build_ended(key: &str) {
    let mut p = PYTHON_BUILDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, other)) = p.by.remove(key) {
        p.by.remove(&other);
    }
}

/// Whether the session named `key`, by either name, was made by Python's
/// rule.
pub fn is_python_build(key: &str) -> bool {
    PYTHON_BUILDS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).by.contains_key(key)
}

/// The entry `e`, written afresh, with the profile index of the entry of
/// this layout it replaces, `old`, the one its session started with; `e` as it
/// is for another layout's.
pub fn keep_index(e: [u8; SESSION_SIZE], old: &[u8; SESSION_SIZE]) -> [u8; SESSION_SIZE] {
    let mut e = e;
    if this_layout(old) {
        e[ENTRY_PROFILE..ENTRY_PROFILE + 4].copy_from_slice(&old[ENTRY_PROFILE..ENTRY_PROFILE + 4]);
    }
    e
}

/// [`session_entry`], whether a session was made by Python's rule asked of
/// `python` by its name, for tests.
pub fn session_entry_with(path: &str, outer: Option<u64>, python: &dyn Fn(&str) -> bool, vouched: &dyn Fn(&AgentTag) -> bool) -> [u8; SESSION_SIZE] {
    let tag = crate::membership::tag_of(path);
    let reads = tag.as_ref().is_none_or(|t| t.root_token.key.pid == 0 || t.profile().secret_reads_refused);
    let root = tag.as_ref().is_none_or(|t| t.root_token.key.pid == 0 || t.profile().root_sockets_refused);
    let modules = tag.as_ref().is_none_or(|t| t.root_token.key.pid == 0 || t.profile().module_loads_judged);
    let mut e = [0u8; SESSION_SIZE];
    e[..4].copy_from_slice(&flags(reads, root, modules, tag.as_ref()).to_le_bytes());
    e[8..16].copy_from_slice(&outer.unwrap_or(0).to_le_bytes());
    e[ENTRY_PROFILE..ENTRY_PROFILE + 4].copy_from_slice(&u32::from(net_index(tag.as_ref(), python, vouched)).to_le_bytes());
    e[ENTRY_VERSION..ENTRY_VERSION + 4].copy_from_slice(&LAYOUT.to_le_bytes());
    e
}

/// Whether `e` is an entry of this layout, whose bits may be kept.
pub fn this_layout(e: &[u8; SESSION_SIZE]) -> bool {
    e[ENTRY_VERSION..ENTRY_VERSION + 4] == LAYOUT.to_le_bytes()
}

/// The network layer's profile index for the session `tag`
/// (`policy::net::Held::index`), a build script Python's where `python`
/// says lineage made it by Python's rule, by its name; 0, the strictest,
/// for none.
pub fn net_index(tag: Option<&AgentTag>, python: &dyn Fn(&str) -> bool, vouched: &dyn Fn(&AgentTag) -> bool) -> u8 {
    tag.map_or(0, |t| net_held(t, python, vouched).index())
}

/// What the network layer holds the session `tag` as, as [`net_index`]
/// numbers it.
pub fn net_held(tag: &AgentTag, python: &dyn Fn(&str) -> bool, vouched: &dyn Fn(&AgentTag) -> bool) -> policy::net::Held {
    let python_build = tag.kind == model::AgentKind::BuildScript && python(&tag.session);
    // Asked only of a kind that has a provider's list, so that no other
    // session's program is read.
    let rooted = !policy::net::kind_of(tag.kind, python_build).has_provider_list() || vouched(tag);
    policy::net::Held::of_rooted(tag, python_build, rooted)
}

/// The roots whose program was found to be root's own or not, by the root's
/// pid and generation, so that the program is read once for each.
static VOUCHED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<(u32, u32), bool>>> = std::sync::OnceLock::new();

/// The most roots remembered.
const MAX_VOUCHED: usize = 1024;

/// Whether the program that started the session `tag` is root's own, in
/// root's folders (`control::trust::root_owned_program`), read from its
/// `/proc/PID/exe`; false where it cannot be read, since the kind is a claim
/// only a program of root's makes good.
pub fn root_vouched(tag: &AgentTag) -> bool {
    let key = (tag.root_token.key.pid, tag.root_token.key.generation);
    let cache = VOUCHED.get_or_init(Default::default);
    if let Some(known) = cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&key) {
        return *known;
    }
    let vouched = key.0 != 0 && std::fs::read_link(format!("/proc/{}/exe", key.0)).is_ok_and(|exe| control::trust::root_owned_program(&exe));
    let mut cache = cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if cache.len() >= MAX_VOUCHED {
        cache.clear();
    }
    cache.insert(key, vouched);
    vouched
}

/// The window map's entry for a process started `start` clock ticks after
/// boot, judged by lineage in the session `tag`, whose cgroup is identified
/// `session` if it is made: its depth, and its flags by the profile its
/// session is held by, as [`session_entry`]'s; a process lineage puts in
/// no session, which a window holds all the same, judged the strict way at
/// depth 1.
pub fn window_entry(start: u64, session: Option<u64>, tag: Option<&AgentTag>) -> [u8; WINDOW_SIZE] {
    window_entry_with(start, session, tag, &is_python_build, &root_vouched)
}

/// [`window_entry`], whether a session was made by Python's rule asked of
/// `python`; the flags' third byte the network layer's profile index
/// ([`WINDOW_PROFILE_SHIFT`]).
pub fn window_entry_with(start: u64, session: Option<u64>, tag: Option<&AgentTag>, python: &dyn Fn(&str) -> bool, vouched: &dyn Fn(&AgentTag) -> bool) -> [u8; WINDOW_SIZE] {
    let depth: u32 = tag.map_or(1, |t| 1 + u32::from(t.outer.is_some()));
    let reads = tag.is_none_or(|t| t.profile().secret_reads_refused);
    let root = tag.is_none_or(|t| t.profile().root_sockets_refused);
    let modules = tag.is_none_or(|t| t.profile().module_loads_judged);
    let mut e = [0u8; WINDOW_SIZE];
    e[..8].copy_from_slice(&start.to_le_bytes());
    e[8..16].copy_from_slice(&session.unwrap_or(0).to_le_bytes());
    e[16..20].copy_from_slice(&depth.to_le_bytes());
    let w = flags(reads, root, modules, tag) | (u32::from(net_index(tag, python, vouched)) << WINDOW_PROFILE_SHIFT);
    e[20..].copy_from_slice(&w.to_le_bytes());
    e
}

/// A session's flags: R-022's, the sockets as good as root refused, a login,
/// and a module the kernel loads judged.
fn flags(reads: bool, root: bool, modules: bool, tag: Option<&AgentTag>) -> u32 {
    let login = tag.is_some_and(|t| t.kind == model::AgentKind::Remote);
    (if reads { SESSION_READS } else { 0 })
        | (if root { SESSION_ROOT_SOCKETS } else { 0 })
        | (if login { SESSION_LOGIN } else { 0 })
        | (if modules { SESSION_MODULES } else { 0 })
}

/// The homes the programs know: root's, each folder in `/home`, by its
/// name in `in_home`, as `policy::below_home` names homes on Linux; and
/// each account's of uid 1000 or more in `/etc/passwd`'s text, `passwd`, and
/// those `--home` gives, as the open path's walk knows them
/// (`script_reads::walk_homes`), so that a home in `/var/home` is one to
/// both. Each once, sorted.
pub fn homes_of(passwd: &str, given: &[String], in_home: &[String]) -> Vec<String> {
    let mut out = crate::script_reads::walk_homes(passwd, given);
    out.extend(in_home.iter().filter(|n| !n.is_empty() && *n != "." && *n != ".." && !n.contains('/')).map(|n| format!("/home/{n}")));
    out.sort();
    out.dedup();
    out
}

// ---- end of implementation ----

/// What the log says when the sessions map cannot take a session's cgroup:
/// such a session is judged the strict way.
pub const SESSIONS_FULL: &str = "THE SESSIONS MAP IS FULL OR REFUSED AN ENTRY: a session's cgroup it does not hold is judged by Guard's BPF programs as a script's, \
     so an agent's renames and links there of the files R-022 names are refused too, and, with the exposed or the content switch on, its connections to the sockets \
     as good as root and to rootless Docker's and Podman's, and, with --module-loads refused, its requests for a kernel module";

/// What the log says when the homes map cannot take every home.
pub const HOMES_FULL: &str = "THE HOMES MAP IS FULL: the homes past it are not known to Guard's BPF programs, so a script's renames of the files a home keeps at fixed places there are not refused";

/// What the log says when a home's identity cannot be read, with the homes
/// after it.
pub const HOMES_UNREAD: &str = "A HOME IS NOT IN THE HOMES MAP: its identity could not be read, so until it can, Guard's BPF programs know no file \
     a home keeps at fixed places there, and a script's renames of them are not refused";

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::{KEY_SIZE, SESSION_KEY, SESSIONS_FULL, session_entry, table};
    use crate::outside::sys::Sys;

    /// The sessions map, which the hierarchy tells each session's cgroup
    /// made and removed (`membership::SessionsSink`), on the worker.
    pub struct SessionsMap {
        sys: Arc<Sys>,
        fd: OwnedFd,
        /// When a refused entry was last said, once a minute at most.
        said: Option<Instant>,
        /// Each session's cgroup by its path, for the network layer's keeper
        /// to name a listener's holder by.
        pub known: Arc<std::sync::Mutex<std::collections::HashMap<String, u64>>>,
    }

    impl SessionsMap {
        pub fn new(sys: Arc<Sys>, fd: OwnedFd) -> SessionsMap {
            SessionsMap { sys, fd, said: None, known: Arc::default() }
        }

        fn knows(&self, path: &str, id: Option<u64>) {
            let mut k = self.known.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            match id {
                Some(id) => {
                    k.insert(path.to_owned(), id);
                }
                None => k.retain(|_, v| v.to_string() != path),
            }
        }

        /// The map brought to `cgroups`, each a cgroup's path, identifier
        /// and outer one's, before the programs attach; what a run before
        /// left for cgroups not among them taken away. Gives what could not
        /// be put, the first of them, for the log.
        pub fn fill(&mut self, cgroups: &[(String, u64, Option<u64>)]) -> Vec<String> {
            let mut errors = Vec::new();
            for (path, id, outer) in cgroups {
                self.knows(path, Some(*id));
                // R-014's part of the entry it replaces kept, so that the last
                // run's programs, still attached, never find a counted session
                // uncounted while the start writes every entry afresh.
                let fresh = session_entry(path, *outer);
                // An entry of another layout is written afresh, never kept.
                let e = match self.sys.lookup(self.fd.as_fd(), &id.to_le_bytes(), super::SESSION_SIZE).ok().flatten().and_then(|v| <[u8; super::SESSION_SIZE]>::try_from(v).ok()) {
                    Some(old) if super::this_layout(&old) => super::keep_index(crate::outside::bulk::keep_count(fresh, &old), &old),
                    _ => fresh,
                };
                if let Err(e) = self.sys.update(self.fd.as_fd(), &id.to_le_bytes(), &e) {
                    errors.push(format!("{SESSIONS_FULL}: {e}"));
                }
            }
            let wanted: Vec<[u8; SESSION_KEY]> = cgroups.iter().map(|(_, id, _)| id.to_le_bytes()).collect();
            for k in self.sys.keys(self.fd.as_fd(), SESSION_KEY, super::SESSIONS_MAX).unwrap_or_default() {
                if !wanted.iter().any(|w| w[..] == k[..]) {
                    let _ = self.sys.delete(self.fd.as_fd(), &k);
                }
            }
            errors.truncate(1);
            errors
        }
    }

    impl crate::membership::SessionsSink for SessionsMap {
        fn made(&mut self, path: &str, id: u64, outer: Option<u64>) -> Result<(), String> {
            self.knows(path, Some(id));
            match self.sys.update(self.fd.as_fd(), &id.to_le_bytes(), &session_entry(path, outer)) {
                Ok(()) => Ok(()),
                Err(e) if self.said.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) => {
                    self.said = Some(Instant::now());
                    Err(format!("{SESSIONS_FULL}: {e}"))
                }
                Err(_) => Ok(()),
            }
        }

        fn gone(&mut self, id: u64) {
            // A Python package's build's flavour forgotten with its session.
            let path = self.known.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().find(|(_, v)| **v == id).map(|(p, _)| p.clone());
            if let Some(t) = path.as_deref().and_then(crate::membership::tag_of) {
                super::python_build_ended(&t.session);
            }
            self.knows(&id.to_string(), None);
            let _ = self.sys.delete(self.fd.as_fd(), &id.to_le_bytes());
        }
    }

    /// R-022's names table put in its map, from `policy::reads`, each step
    /// put before what a run before left that is not wanted is taken away,
    /// so a run's programs never find a table empty. Gives how many steps.
    pub fn fill_names(sys: &Sys, fd: BorrowedFd<'_>) -> Result<usize, String> {
        let t = table(&policy::reads::NAMES_ON_LINUX)?;
        for (k, v) in &t {
            sys.update(fd, k, v).map_err(|e| format!("R-022's names table could not be put in place: {e}"))?;
        }
        for k in sys.keys(fd, KEY_SIZE, super::TABLE_MAX * 4).map_err(|e| format!("R-022's names table could not be read: {e}"))? {
            if !<[u8; KEY_SIZE]>::try_from(k.as_slice()).is_ok_and(|k| t.contains_key(&k)) {
                let _ = sys.delete(fd, &k);
            }
        }
        Ok(t.len())
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use model::{AgentKind, Outer, ProcessKey, ProcessToken, Users};
    use policy::Platform;

    fn names() -> Table {
        table(&policy::reads::NAMES_ON_LINUX).expect("the policy's names make a table")
    }

    /// A path's names from its entry up, as the programs read them through
    /// `d_parent`, its root left out; and whether the folder above each is
    /// a home, as Linux's rules name homes.
    fn chain_of(path: &str) -> (Vec<Vec<u8>>, Vec<bool>) {
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        let mut chain = Vec::new();
        let mut home = Vec::new();
        for j in (0..parts.len()).rev() {
            chain.push(parts[j].as_bytes().to_vec());
            let above = &parts[..j];
            home.push(matches!(above, ["home", n] if !n.is_empty()) || above == ["root"]);
        }
        (chain, home)
    }

    fn judged(t: &Table, path: &str, dir: bool) -> Option<Match> {
        let (chain, home) = chain_of(path);
        let chain: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
        judge(t, &chain, &|j| home[j], dir)
    }

    #[test]
    fn a_key_holds_the_state_the_length_and_the_name_folded() {
        let k = key(3, b".ENV.Local");
        assert_eq!(&k[..4], &3u32.to_le_bytes());
        assert_eq!(&k[4..8], &10u32.to_le_bytes());
        assert_eq!(&k[8..18], b".env.local");
        assert!(k[18..].iter().all(|b| *b == 0));
        let long = [b'A'; 40];
        let k = key(0, &long);
        assert_eq!(&k[4..8], &40u32.to_le_bytes(), "the whole length");
        assert_eq!(&k[8..], &[b'a'; 32], "the first 32 bytes, folded");
        assert_eq!(key(0, "Éx".as_bytes())[8..11], *"Éx".as_bytes(), "only ASCII capitals are folded");
    }

    /// No spelling of a name of the policy's is past what the programs read,
    /// so none is dropped from the table, but a prefix's at another length
    /// than its own, which the programs never compare; and the table, every
    /// spelling in it, is within its bound, with room to spare, so a name
    /// added later that folds in many ways is caught here before a start
    /// refuses R-022's group.
    #[test]
    fn no_spelling_of_the_policys_names_is_dropped_and_the_table_has_room() {
        for n in policy::reads::NAMES_ON_LINUX.iter() {
            for name in n.path {
                for s in spellings(name) {
                    let prefix = n.kind == NameKind::Prefix;
                    assert!(s.len() <= NAME_MAX || prefix, "{name}: a spelling of {} bytes dropped", s.len());
                }
            }
        }
        let t = names();
        assert!(t.len() * 2 <= TABLE_MAX, "{} entries of {TABLE_MAX}", t.len());
    }

    /// The table holds each name of the policy's once a step, walked from
    /// the last name up; the forms the programs cannot read are refused.
    #[test]
    fn the_table_is_made_from_the_policys_names() {
        let t = names();
        assert!(t.len() <= TABLE_MAX);
        let flags = |state: u32, name: &str| t.get(&key(state, name.as_bytes())).map(|v| u32::from_le_bytes(v[4..8].try_into().unwrap()));
        let next = |state: u32, name: &str| t.get(&key(state, name.as_bytes())).map(|v| u32::from_le_bytes(v[..4].try_into().unwrap()));
        assert_eq!(flags(0, ".env"), Some(FILE_ANY));
        assert_eq!(flags(0, ".npmrc"), Some(FILE_NOT_HOME));
        assert_eq!(flags(0, ".pgpass"), Some(FILE_HOME));
        assert_eq!(flags(0, ".zsh_sessions"), Some(DIR_HOME | WITHIN_HOME));
        assert_eq!(flags(0, ".cursor"), Some(DIR_ANY));
        assert_eq!(flags(0, ".local"), Some(DIR_HOME));
        assert_eq!(t.get(&key(PREFIX_STATE, b".env.")).map(|v| u32::from_le_bytes(v[4..8].try_into().unwrap())), Some(FILE_ANY));
        let fish = next(0, "fish_history").expect("a step");
        let share = next(fish, "fish").expect("a step");
        let local = next(share, "share").expect("a step");
        assert_eq!(flags(local, ".local"), Some(FILE_HOME));
        // Fish's folder, a folder of the rule's, walks from a state of its own.
        let folder = next(0, "fish").expect("a step");
        assert_ne!(folder, fish);
        assert_eq!(flags(next(folder, "share").expect("a step"), ".local"), Some(DIR_HOME));
        assert_eq!(flags(local, "share"), None, "no step of the folder's in the file's state");
        let mcp = next(0, "mcp.json").expect("a step");
        assert_eq!((flags(0, "mcp.json"), flags(mcp, ".cursor")), (Some(0), Some(FILE_ANY)));
        let at = |path: &'static [&'static str], above, kind| NameAt { path, above, kind };
        for bad in [
            at(&[".Env"], Above::Any, NameKind::File),
            at(&[""], Above::Any, NameKind::File),
            at(&["a", "b", "c", "d", "e"], Above::Any, NameKind::File),
            at(&[".env"], Above::Any, NameKind::Prefix),
            at(&[".env."], Above::Home, NameKind::Prefix),
            at(&["x", ".zsh_sessions"], Above::Home, NameKind::Within),
            at(&[".zsh_sessions"], Above::Any, NameKind::Within),
            at(&[".cursor"], Above::NotHome, NameKind::Folder),
        ] {
            assert!(table(&[bad]).is_err(), "{bad:?}");
        }
        let one = |i: usize| -> NameAt {
            let name: &'static str = Box::leak(format!("n{i}").into_boxed_str());
            let path: &'static [&'static str] = Box::leak(vec![name].into_boxed_slice());
            NameAt { path, above: Above::Any, kind: NameKind::File }
        };
        let many: Vec<NameAt> = (0..=TABLE_MAX).map(one).collect();
        assert!(table(&many).is_err(), "past its bound");
    }

    /// Every spelling the policy's fold takes to a name, the name first, each
    /// once, and nothing else.
    #[test]
    fn a_names_spellings_are_those_the_policys_fold_takes_to_it() {
        let s = |n: &str| spellings(n).into_iter().map(|b| String::from_utf8(b).expect("UTF-8")).collect::<Vec<_>>();
        let pg = s(".pgpass");
        assert_eq!(pg[0], ".pgpass");
        let mut sorted = pg.clone();
        sorted.sort();
        assert_eq!(sorted, [".pgpass", ".pgpas\u{17F}", ".pgpa\u{DF}", ".pgpa\u{17F}s", ".pgpa\u{17F}\u{17F}", ".pgpa\u{1E9E}"]);
        assert_eq!(s(".vault-token"), [".vault-token", ".vault-to\u{212A}en"]);
        assert_eq!(s(".env"), [".env"], "nothing to fold");
        for n in [".zsh_history", "claude_desktop_config.json", "fish_history", ".zsh_sessions"] {
            let all = s(n);
            assert!(all.iter().all(|v| model::name::fold(v) == n), "{n}: {all:?}");
            let mut once = all.clone();
            once.sort();
            once.dedup();
            assert_eq!(once.len(), all.len(), "{n}: each once");
        }
        assert!(s(".zsh_history").contains(&".z\u{17F}h_hi\u{FB05}ory".to_owned()));
        assert!(s("claude_desktop_config.json").contains(&"claude_de\u{17F}ktop_con\u{FB01}g.j\u{17F}on".to_owned()));
    }

    /// Paths that are and are not the rule's, on Linux, each with its folder
    /// and in other cases.
    pub fn corpus() -> Vec<String> {
        let mut out = Vec::new();
        for base in ["/home/dev", "/root", "/home/dev/work/app", "/home/dev/work/app/sub", "/tmp/x", "", "/home", "/var/home/fed", "/home/dev/.cursor", "/home/dev/.gemini", "/home/dev/.local/share"] {
            for n in policy::reads::NAMES_ON_LINUX.iter() {
                let rest = n.path.join("/");
                out.push(format!("{base}/{rest}"));
                out.push(format!("{base}/{}", rest.to_uppercase()));
                out.push(format!("{base}/{rest}x"));
                out.push(format!("{base}/x{rest}"));
                out.push(format!("{base}/{rest}/x"));
                out.push(format!("{base}/{rest}/x/y"));
                if let Some((first, _)) = rest.split_once('/') {
                    out.push(format!("{base}/{first}"));
                    out.push(format!("{base}/sub/{rest}"));
                }
                // Spellings a case-folded folder's dentry may keep, which the
                // policy's fold takes to the rule's names: the long s, the
                // Kelvin sign, the sharp s and the ligatures, one kind at a
                // time, and capitals with them.
                for (from, to) in [("s", "\u{17F}"), ("k", "\u{212A}"), ("ss", "\u{DF}"), ("ss", "\u{1E9E}"), ("st", "\u{FB05}"), ("st", "\u{FB06}"), ("fi", "\u{FB01}")] {
                    if rest.contains(from) {
                        let spelt = rest.replace(from, to);
                        out.push(format!("{base}/{spelt}"));
                        out.push(format!("{base}/{}", spelt.to_uppercase().replace('S', "\u{17F}")));
                        out.push(format!("{base}/{spelt}x"));
                    }
                }
            }
            for extra in [".env.local", ".ENV.production", ".env.", ".env.x.y", "env", "x.env", ".envrc.bak", ".npmrc.example", "mcp.json", "settings.json", ".cursor/rules/mcp.json", ".zsh_sessions/a/b/c/d/e/f/g", "Library/Application Support/Claude/claude_desktop_config.json", ".config/fish/fish_history", ".local/share/fish/fish_variables", ".codex/auth.json", ".config/gh/hosts.yml"] {
                out.push(format!("{base}/{extra}"));
            }
        }
        out
    }

    /// The table, walked as the programs walk it, matches what the policy
    /// names on Linux: a file of the rule's at either end, as `secret_on`
    /// names it; and, when a folder moves, a folder that holds them, as
    /// `moves_secret_on` names it, and the folders between a home and its
    /// fixed places. Only what the hook cannot see
    /// differs: an entry of `~/.zsh_sessions` deeper than the walk.
    #[test]
    fn the_table_walked_as_the_programs_walk_it_matches_the_policy() {
        let t = names();
        // The folders between a home and its fixed places, in any home.
        let between = |path: &str| {
            // Folded as the policy folds a name.
            let lower = model::name::fold(path);
            let parts: Vec<&str> = lower.split('/').filter(|p| !p.is_empty()).collect();
            let rest = match parts.as_slice() {
                ["home", _, rest @ ..] | ["root", rest @ ..] => rest,
                _ => return false,
            };
            [&[".local"][..], &[".local", "share"], &[".config"], &[".codex"]].contains(&rest)
        };
        let mut n = 0;
        for path in corpus() {
            let file = policy::reads::secret_on(Platform::Linux, &path).is_some();
            let folder = policy::reads::moves_secret_on(Platform::Linux, &path, "/nonexistent-x", true) || between(&path);
            assert_eq!(judged(&t, &path, false).is_some(), file, "{path}, a file");
            assert_eq!(judged(&t, &path, true).is_some(), folder, "{path}, a folder");
            if folder && !file {
                assert_eq!(judged(&t, &path, true), Some(Match { folder: true }), "{path}");
            }
            n += 1;
        }
        assert!(n > 2_000, "{n} paths");
        // Deeper than the walk looks: the policy's, not the hook's.
        let deep = "/home/dev/.zsh_sessions/a/b/c/d/e/f/g/h/i";
        assert!(policy::reads::secret_on(Platform::Linux, deep).is_some());
        assert_eq!(judged(&t, deep, false), None, "past {WITHIN_LEVELS} folders up");
        assert!(judged(&t, "/home/dev/.zsh_sessions/a/b/c/d/e/f/g/h", false).is_some(), "eight up");
    }

    fn tag(kind: AgentKind, outer: Option<AgentKind>) -> AgentTag {
        AgentTag {
            kind,
            session: "x.1.2".into(),
            root_token: ProcessToken { key: ProcessKey { pid: 1, generation: 0 }, users: Users::default() },
            outer: outer.map(|kind| Outer { kind, session: "o.1.2".into(), outside: None }),
        }
    }

    /// A session cgroup's entry: R-022's flag for a script's kind, for any
    /// cgroup at depth 2, and for a leaf naming no kind; its outer
    /// session's identifier.
    #[test]
    fn a_sessions_entry_says_whether_r022_applies_and_its_outer_session() {
        let flags = |e: [u8; SESSION_SIZE]| u32::from_le_bytes(e[..4].try_into().unwrap());
        let outer = |e: [u8; SESSION_SIZE]| u64::from_le_bytes(e[8..16].try_into().unwrap());
        let script = SESSION_READS | SESSION_ROOT_SOCKETS | SESSION_MODULES;
        assert_eq!(flags(session_entry("/install_script.300.9", None)), script);
        assert_eq!(flags(session_entry("/build_script.300.9", None)), script);
        assert_eq!(flags(session_entry("/claude_code.200.5", None)), 0, "an agent's");
        assert_eq!(flags(session_entry("/codex.200.5", None)), 0);
        let nested = session_entry("/claude_code.200.5/install_script.300.9", Some(0x51));
        assert_eq!((flags(nested), outer(nested)), (script, 0x51));
        // By the profile the session is held by, never by its depth: an
        // agent's inside a remote login is an agent's, as at the console, but
        // for a module the kernel loads, judged as the login's is; a
        // script's beside it is a script's; the cgroup shared past the bound,
        // named for no root, the strict way.
        assert_eq!(flags(session_entry("/remote.100.1", None)), SESSION_LOGIN | SESSION_MODULES, "a login's");
        assert_eq!(flags(session_entry("/remote.100.1/claude_code.200.5", Some(0x50))), SESSION_MODULES, "an agent's inside a login");
        assert_eq!(flags(session_entry("/remote.100.1/codex.200.5", Some(0x50))), SESSION_MODULES);
        for path in ["/self_test.100.1", "/ci_step.100.1"] {
            assert_eq!(flags(session_entry(path, None)) & SESSION_MODULES, 0, "{path}");
        }
        assert_eq!(flags(session_entry("/remote.100.1/install_script.300.9", Some(0x50))), script, "a script's inside a login");
        assert_eq!(flags(session_entry("/remote.100.1/claude_code.0.0", Some(0x50))), script, "shared past the bound");
        assert_eq!(flags(session_entry("/claude_code.0.0", None)), script, "shared past the bound, in no login");
        assert_eq!(flags(session_entry("/claude_code.200.5/junk", Some(0x51))), script, "no kind inside: the strict way");
        assert_eq!(flags(session_entry("/junk", None)), script, "no kind: the strict way");
        assert_eq!(outer(session_entry("/claude_code.200.5", None)), 0);
        assert!(session_entry("/claude_code.200.5", None)[4..8].iter().all(|b| *b == 0));
    }

    /// On Linux the sockets as good as root are refused to the sessions
    /// held by a profile that refuses them, an install or build script's, an
    /// exposed listener's child's and a content handler's, by a flag of its
    /// own in its entry, its window's too; every other session's, an
    /// agent's and a login's among them, carries none, so its connection
    /// stays told. A session no profile is known for carries it, the strict
    /// way.
    #[test]
    fn an_exposed_sessions_entry_says_the_sockets_as_good_as_root_are_refused() {
        let flags = |e: [u8; SESSION_SIZE]| u32::from_le_bytes(e[..4].try_into().unwrap());
        assert_eq!(flags(session_entry("/exposed.900.5", None)), SESSION_ROOT_SOCKETS | SESSION_MODULES, "an exposed listener's child: R-022 not applied, root's sockets refused");
        assert_eq!(flags(session_entry("/content.900.5", None)), SESSION_READS | SESSION_ROOT_SOCKETS | SESSION_MODULES);
        // A script's session inside either is held by the stricter of both:
        // R-022 as a script's, and the sockets as good as root refused as the
        // session's, so a session cannot start a script's to reach them. A
        // script's session carries both wherever it is, inside a login or an
        // agent's among them, being refused them in its own right.
        let both = SESSION_READS | SESSION_ROOT_SOCKETS | SESSION_MODULES;
        assert_eq!(flags(session_entry("/exposed.900.5/install_script.300.9", Some(0x51))), both, "a script inside a listener's child");
        assert_eq!(flags(session_entry("/exposed.900.5/build_script.300.9", Some(0x51))), both);
        assert_eq!(flags(session_entry("/content.900.5/install_script.300.9", Some(0x51))), both, "a script inside a handler's child");
        assert_eq!(flags(session_entry("/remote.100.1/install_script.300.9", Some(0x50))), both, "a script inside a login");
        assert_eq!(flags(session_entry("/claude_code.200.5/install_script.300.9", Some(0x51))), both, "a script inside an agent's");
        for path in ["/claude_code.200.5", "/codex.200.5", "/remote.100.1", "/remote.100.1/claude_code.200.5", "/self_test.100.1", "/ci_step.100.1"] {
            assert_eq!(flags(session_entry(path, None)) & SESSION_ROOT_SOCKETS, 0, "{path}");
        }
        for path in ["/install_script.300.9", "/build_script.300.9", "/junk"] {
            assert_eq!(flags(session_entry(path, None)) & SESSION_ROOT_SOCKETS, SESSION_ROOT_SOCKETS, "{path}");
        }
        let w = window_entry(7, None, Some(&tag(AgentKind::Exposed, None)));
        assert_eq!((u32::from_le_bytes(w[20..24].try_into().unwrap()) & WINDOW_FLAG_BITS), SESSION_ROOT_SOCKETS | SESSION_MODULES);
        let w = window_entry(7, None, Some(&tag(AgentKind::InstallScript, Some(AgentKind::Exposed))));
        assert_eq!((u32::from_le_bytes(w[20..24].try_into().unwrap()) & WINDOW_FLAG_BITS), both, "a nested script's window too");
        let none = window_entry(7, None, None);
        assert_eq!(u32::from_le_bytes(none[20..24].try_into().unwrap()) & SESSION_ROOT_SOCKETS, SESSION_ROOT_SOCKETS, "no session lineage names: the strict way");
        let agent = window_entry(7, None, Some(&tag(AgentKind::ClaudeCode, None)));
        assert_eq!(u32::from_le_bytes(agent[20..24].try_into().unwrap()) & SESSION_ROOT_SOCKETS, 0, "an agent's window");
    }

    /// A window's entry: the start first, where the built programs read it,
    /// then the session's identifier, its depth and its flags.
    #[test]
    fn a_windows_entry_names_its_session_beside_its_start() {
        let e = window_entry(500, Some(0x52), Some(&tag(AgentKind::InstallScript, Some(AgentKind::ClaudeCode))));
        assert_eq!(u64::from_le_bytes(e[..8].try_into().unwrap()), 500);
        assert_eq!(u64::from_le_bytes(e[8..16].try_into().unwrap()), 0x52);
        assert_eq!(u32::from_le_bytes(e[16..20].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(e[20..24].try_into().unwrap()) & WINDOW_FLAG_BITS, SESSION_READS | SESSION_ROOT_SOCKETS | SESSION_MODULES);
        let agent = window_entry(7, None, Some(&tag(AgentKind::ClaudeCode, None)));
        assert_eq!((u64::from_le_bytes(agent[8..16].try_into().unwrap()), u32::from_le_bytes(agent[16..20].try_into().unwrap()), u32::from_le_bytes(agent[20..24].try_into().unwrap()) & WINDOW_FLAG_BITS), (0, 1, 0));
        let none = window_entry(7, None, None);
        assert_eq!((u32::from_le_bytes(none[16..20].try_into().unwrap()), u32::from_le_bytes(none[20..24].try_into().unwrap())), (1, SESSION_READS | SESSION_ROOT_SOCKETS | SESSION_MODULES), "no session lineage names: the strict way");
        // Two deep by its held profile alone: an agent's root inside a remote
        // login, an agent's flags but for the login's on modules.
        let in_login = window_entry(7, Some(0x53), Some(&tag(AgentKind::ClaudeCode, Some(AgentKind::Remote))));
        assert_eq!((u32::from_le_bytes(in_login[16..20].try_into().unwrap()), u32::from_le_bytes(in_login[20..24].try_into().unwrap()) & WINDOW_FLAG_BITS), (2, SESSION_MODULES), "an agent's inside a login");
    }

    /// The network layer's profile index: in the sessions map's entry
    /// after R-014's making, beside the
    /// layout's version, which the bytes before it never reach; in the
    /// window's flags' third byte, apart from every flag; a build script
    /// Python's where lineage made it by Python's rule, else Cargo's; 0, the
    /// strictest, for a cgroup that names no session.
    #[test]
    fn the_profile_index_and_the_layout_version_lie_apart() {
        let cargo = |_: &str| false;
        let python = |_: &str| true;
        let unread = |_: &str| false;
        let index = |e: [u8; SESSION_SIZE]| u32::from_le_bytes(e[ENTRY_PROFILE..ENTRY_PROFILE + 4].try_into().unwrap());
        let agent = session_entry_with("/claude_code.200.5", None, &unread, &|_| true);
        assert_eq!(index(agent), u32::from(policy::net::Held { kind: policy::net::NetKind::ClaudeCode, by: policy::net::HeldBy::Nothing, outside_remote: false }.index()));
        assert!(this_layout(&agent));
        assert_eq!(u32::from_le_bytes(agent[ENTRY_VERSION..].try_into().unwrap()), LAYOUT);
        const { assert!(ENTRY_PROFILE >= crate::outside::bulk::ENTRY_MADE + 8, "after R-014's making") };
        let held = |p: &str, f: &dyn Fn(&str) -> bool| policy::net::Held::from_index(index(session_entry_with(p, None, f, &|_| true)) as u8).unwrap();
        assert_eq!(held("/build_script.300.9", &cargo).kind, policy::net::NetKind::CargoBuild);
        assert_eq!(held("/build_script.300.9", &python).kind, policy::net::NetKind::PythonBuild);
        assert_eq!(held("/install_script.300.9", &python).kind, policy::net::NetKind::InstallScript, "a build script's alone");
        assert_eq!(held("/content.900.5/install_script.300.9", &unread).by, policy::net::HeldBy::Content);
        assert_eq!(index(session_entry_with("/junk", None, &unread, &|_| true)), 0);
        let mut old = agent;
        old[ENTRY_VERSION..].copy_from_slice(&0u32.to_le_bytes());
        assert!(!this_layout(&old), "an entry of no version is another layout's");
        let w = window_entry_with(7, None, Some(&tag(AgentKind::InstallScript, Some(AgentKind::Exposed))), &unread, &|_| true);
        let flags = u32::from_le_bytes(w[20..24].try_into().unwrap());
        assert_eq!(flags & WINDOW_FLAG_BITS, SESSION_READS | SESSION_ROOT_SOCKETS | SESSION_MODULES);
        assert_eq!((flags >> WINDOW_PROFILE_SHIFT) & 0xff, u32::from(policy::net::Held { kind: policy::net::NetKind::InstallScript, by: policy::net::HeldBy::Exposed, outside_remote: false }.index()));
        for f in [SESSION_READS, SESSION_ROOT_SOCKETS, SESSION_MODULES, crate::outside::bulk::SESSION_COUNTED, crate::outside::bulk::SESSION_EVERY] {
            assert_eq!(f & !WINDOW_FLAG_BITS, 0, "flag {f:#x} within the flag bits");
            assert_eq!(f & (0xff << WINDOW_PROFILE_SHIFT), 0);
        }
        assert_eq!(u32::from_le_bytes(window_entry_with(7, None, None, &unread, &|_| true)[20..24].try_into().unwrap()) >> WINDOW_PROFILE_SHIFT, 0, "no session: the strictest");
    }

    /// A build script's flavour is the rule lineage made its session by at its
    /// root's exec, carried by the session's lineage name and its cgroup's
    /// leaf, never read from its root afterwards, so the sessions map's entry
    /// and the window's agree and a root that runs Python later changes
    /// nothing; kept for the session's life and forgotten at its end; and an
    /// entry of this layout kept at a start keeps its profile index.
    #[test]
    fn a_build_scripts_flavour_is_lineages_rule() {
        let index = |e: [u8; SESSION_SIZE]| u32::from_le_bytes(e[ENTRY_PROFILE..ENTRY_PROFILE + 4].try_into().unwrap());
        let kind = |p: &str| policy::net::Held::from_index(index(session_entry(p, None)) as u8).unwrap().kind;
        assert_eq!(kind("/build_script.4100.4100100"), policy::net::NetKind::CargoBuild, "made by Cargo's rule");
        python_build_started("4101.2", "build_script.4101.4101100");
        assert_eq!(kind("/build_script.4101.4101100"), policy::net::NetKind::PythonBuild, "by its cgroup's leaf");
        let lineage = AgentTag { session: "4101.2".into(), ..tag(AgentKind::BuildScript, None) };
        let w = window_entry(7, None, Some(&lineage));
        let python = u32::from(policy::net::Held { kind: policy::net::NetKind::PythonBuild, by: policy::net::HeldBy::Nothing, outside_remote: false }.index());
        assert_eq!((u32::from_le_bytes(w[20..24].try_into().unwrap()) >> WINDOW_PROFILE_SHIFT) & 0xff, python, "by its lineage name");
        python_build_ended("build_script.4101.4101100");
        assert!(!is_python_build("4101.2") && !is_python_build("build_script.4101.4101100"), "forgotten at its end, by either name");
        let old = session_entry_with("/build_script.300.9", None, &|_| false, &|_| true);
        let fresh = session_entry_with("/build_script.300.9", None, &|_| true, &|_| true);
        let kept = keep_index(fresh, &old);
        assert_eq!(kept[ENTRY_PROFILE..ENTRY_PROFILE + 4], old[ENTRY_PROFILE..ENTRY_PROFILE + 4], "the index the session started with");
        let mut other_layout = old;
        other_layout[ENTRY_VERSION..].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(keep_index(fresh, &other_layout), fresh, "another layout's index is not kept");
    }

    /// The homes: root's, each folder in /home, and each real account's
    /// home field and those given, each once.
    #[test]
    fn the_homes_are_roots_those_in_home_and_the_accounts() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
                      dev:x:1000:1000::/home/dev:/bin/bash\n\
                      fed:x:1001:1001::/var/home/fed/:/bin/bash\n\
                      nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n";
        let got = homes_of(passwd, &["/srv/ci".to_owned()], &["dev".to_owned(), "ops".to_owned(), "lost+found".to_owned()]);
        assert_eq!(got, ["/home/dev", "/home/lost+found", "/home/ops", "/root", "/srv/ci", "/var/home/fed"]);
        assert_eq!(homes_of("", &[], &[]), ["/root"]);
        assert_eq!(homes_of("", &[], &["..".to_owned(), ".".to_owned(), "a/b".to_owned()]), ["/root"], "no name that is not a folder's own");
    }

    /// A program that is not root's own does not give its session a
    /// provider's list: each of the four kinds that have one is held as the
    /// shared agent kind unless the program is vouched for; every other kind
    /// and every other session is held as it was; the program is asked of no
    /// session that has no list.
    #[test]
    fn a_provider_list_is_given_only_to_a_session_whose_program_is_roots_own() {
        let none = |_: &str| false;
        let asked = std::cell::Cell::new(0u32);
        let vouch = |yes: bool| move |_: &AgentTag| yes;
        for kind in [AgentKind::Codex, AgentKind::GeminiCli, AgentKind::CopilotCli, AgentKind::OpenCode] {
            let t = tag(kind, None);
            let rooted = net_index(Some(&t), &none, &vouch(true));
            let forged = net_index(Some(&t), &none, &vouch(false));
            let other = policy::net::Held { kind: policy::net::NetKind::OtherAgent, by: policy::net::HeldBy::Nothing, outside_remote: false }.index();
            assert_eq!(forged, other, "{kind:?} not vouched for is the shared agent kind");
            assert_ne!(rooted, forged, "{kind:?} vouched for keeps its own");
        }
        for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::Aider] {
            let t = tag(kind, None);
            let counting = |_: &AgentTag| {
                asked.set(asked.get() + 1);
                false
            };
            assert_eq!(net_index(Some(&t), &none, &counting), net_index(Some(&t), &none, &vouch(true)), "{kind:?}");
        }
        assert_eq!(asked.get(), 0, "the program of a session that has no list is not read");
        let t = tag(AgentKind::Codex, None);
        assert_ne!(index_of_window(Some(&t), true), index_of_window(Some(&t), false), "the window's index follows the program too");
        assert!(!root_vouched(&AgentTag { root_token: model::ProcessToken::default(), ..t.clone() }), "a root of no pid is vouched for by nothing");
        assert!(!root_vouched(&AgentTag { root_token: model::ProcessToken::for_test(4_000_000, 1), ..t }), "nor one whose program cannot be read");
    }

    fn index_of_window(tag: Option<&AgentTag>, vouched: bool) -> u32 {
        let w = window_entry_with(7, None, tag, &|_| false, &move |_| vouched);
        (u32::from_le_bytes(w[20..24].try_into().unwrap()) >> WINDOW_PROFILE_SHIFT) & 0xff
    }
}
