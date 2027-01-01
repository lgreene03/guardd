//! What fanotify cannot refuse, told after it: a file renamed, or a link
//! made, where it runs code later (R-013). A rename, a link, a symbolic link
//! and an unlink raise no permission event; each calls only fsnotify's
//! notification hooks, after the change, within the call that makes it
//! (`vfs_rename`, `vfs_link`, `vfs_symlink` and `vfs_unlink` in
//! `fs/namei.c`, Linux 6.8). Notifications that name what changed by file
//! handle need a group of the notification class, apart from the permission
//! group (`fanotify_init(2)`, EINVAL for `FAN_REPORT_FID` with
//! `FAN_CLASS_CONTENT`). So a second group reports `FAN_MOVED_TO` and
//! `FAN_CREATE` on each marked file system with the folder's handle and the
//! entry's name, and the child's handle (`FAN_REPORT_DFID_NAME_TARGET`, since
//! Linux 5.17), and the event's pid, the writer's thread group; and
//! `FAN_MOVED_FROM`, a rename from a folder, which what scripts read (R-022,
//! `script_reads.rs`), the records of what happened (R-044, `traces.rs`) and
//! the files given one new ending (R-014, `renames.rs`) read.
//!
//! A change a session could not have made on macOS is undone where that
//! loses nothing, and held where it would:
//!
//! - a symbolic link, or another name for a file that has a name elsewhere
//!   (a hard link), put in place: the name is removed, since the data stays
//!   wherever it was;
//! - a file renamed into place: held, so that no process, the developer's
//!   own included, may open or run it until it is removed; a folder renamed
//!   into place has the files in it held, two levels down.
//!
//! A held file is known by its file handle, which names it whatever it is
//! renamed to and never names another file that later has its inode. Each
//! is told. A change an agent session may make, told on macOS, is told here.
//! A file a session creates by opening it is decided at that open
//! (`decide::planting`), so its creation is not told again, nor is an empty
//! folder's.

use model::Verdict;
use policy::Decision;
use policy::persist::Reading;

/// A rename from a folder (`linux/fanotify.h`), asked for by the group for
/// what scripts read (R-022), which knows a file renamed from one of its names
/// by it, and read by R-044 and R-014 too; R-013 acts on none.
pub const FAN_MOVED_FROM: u64 = 0x0000_0040;
pub const FAN_MOVED_TO: u64 = 0x0000_0080;
pub const FAN_CREATE: u64 = 0x0000_0100;
/// A removal from a folder, which a mark asks for only while R-044 is on:
/// an unlink raises no permission event, so a session's removal of a record
/// of what happened is known after it, by this (`traces.rs`).
pub const FAN_DELETE: u64 = 0x0000_0200;
pub const FAN_ONDIR: u64 = 0x4000_0000;
/// What a volume's mark asks of the group (R-036): a write, the end of one,
/// and an open (`linux/fanotify.h`). A notification comes after the change,
/// so these tell a session's use of a volume and cannot refuse it.
pub const FAN_MODIFY: u64 = 0x0000_0002;
pub const FAN_CLOSE_WRITE: u64 = 0x0000_0008;
pub const FAN_OPEN: u64 = 0x0000_0020;
pub const VOLUME_WRITE: u64 = FAN_MODIFY | FAN_CLOSE_WRITE;
pub const VOLUME_MASK: u64 = VOLUME_WRITE | FAN_OPEN;

/// What R-044 reads of a note: a removal, and a rename away from a folder or
/// one into it, which replaces what was there.
pub const REMOVALS: u64 = FAN_DELETE | FAN_MOVED_FROM | FAN_MOVED_TO;

/// `struct fanotify_event_metadata`'s length, and the version it says.
const METADATA_LEN: usize = 24;
const METADATA_VERSION: u8 = 3;
/// The info records' types (`linux/fanotify.h`).
const INFO_FID: u8 = 1;
const INFO_DFID_NAME: u8 = 2;
const INFO_DFID: u8 = 3;

/// A file handle as fanotify reports one: the file system's identifier, and
/// `struct file_handle`'s type and bytes, which `open_by_handle_at(2)` takes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Fid {
    pub fsid: [u8; 8],
    pub kind: i32,
    pub handle: Vec<u8>,
}

/// One notification as read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    pub mask: u64,
    /// The writer's thread group ID.
    pub pid: i32,
    /// The folder the entry is in, and the entry's name.
    pub dir: Option<Fid>,
    pub name: Option<Vec<u8>>,
    /// What the entry names.
    pub child: Option<Fid>,
}

/// The events a group that reports by descriptor gives: each one's mask, its
/// process and its descriptor, which is the reader's to close, or a negative
/// number where there is none.
pub fn parse_by_descriptor(buf: &[u8]) -> Vec<(u64, i32, i32)> {
    const LEN: usize = 24;
    let mut out = Vec::new();
    let mut rest = buf;
    while rest.len() >= LEN {
        let int = |at: usize| i32::from_ne_bytes([rest[at], rest[at + 1], rest[at + 2], rest[at + 3]]);
        let len = int(0) as usize;
        if len < LEN || len > rest.len() {
            break;
        }
        let mut mask = [0u8; 8];
        mask.copy_from_slice(&rest[8..16]);
        out.push((u64::from_ne_bytes(mask), int(20), int(16)));
        rest = &rest[len..];
    }
    out
}

/// Where the symbolic link `text` in the folder `dir` leads if no other link
/// is on the way: the path, and how to reach it from `dir`. None if that is
/// not plain, as through a `..` after a name.
pub fn leads_to(dir: &str, text: &str) -> Option<(String, String)> {
    let parts = |p: &str| p.split('/').filter(|c| !matches!(*c, "" | ".")).map(str::to_owned).collect::<Vec<_>>();
    let (at, given) = (parts(dir), parts(text));
    let up = if text.starts_with('/') { at.len() } else { given.iter().take_while(|c| *c == "..").count() };
    let rest = if text.starts_with('/') { &given[..] } else { &given[up..] };
    if !dir.starts_with('/') || text.is_empty() || up > at.len() || rest.iter().any(|c| c == "..") {
        return None;
    }
    let to = [&at[..at.len() - up], rest].concat();
    let same = at.iter().zip(&to).take_while(|(a, b)| a == b).count();
    let way: Vec<&str> = std::iter::repeat_n("..", at.len() - same).chain(to[same..].iter().map(String::as_str)).collect();
    Some((format!("/{}", to.join("/")), if way.is_empty() { ".".to_owned() } else { way.join("/") }))
}

/// The notifications in one read, in order; a short or foreign one stops.
pub fn parse(buf: &[u8]) -> Vec<Note> {
    let u16_at = |b: &[u8], i: usize| u16::from_ne_bytes([b[i], b[i + 1]]) as usize;
    let mut out = Vec::new();
    let mut at = 0;
    while buf.len() >= at + METADATA_LEN {
        let b = &buf[at..];
        let len = u32::from_ne_bytes([b[0], b[1], b[2], b[3]]) as usize;
        if len < METADATA_LEN || len > b.len() || b[4] != METADATA_VERSION {
            break;
        }
        let mask = u64::from_ne_bytes(b[8..16].try_into().unwrap_or([0; 8]));
        let pid = i32::from_ne_bytes([b[20], b[21], b[22], b[23]]);
        let mut note = Note { mask, pid, dir: None, name: None, child: None };
        // The info records, each a header of type, pad and length, then its body.
        let mut r = u16_at(b, 6).max(METADATA_LEN);
        while len >= r + 4 {
            let rec = &b[r..len];
            let rlen = u16_at(rec, 2);
            if rlen < 4 || rlen > rec.len() {
                break;
            }
            let body = &rec[4..rlen];
            match rec[0] {
                INFO_FID => note.child = fid_of(body, false).map(|f| f.0),
                INFO_DFID_NAME | INFO_DFID => {
                    if let Some((fid, name)) = fid_of(body, rec[0] == INFO_DFID_NAME) {
                        note.dir = Some(fid);
                        note.name = name;
                    }
                }
                _ => {}
            }
            r += rlen;
        }
        out.push(note);
        at += len;
    }
    out
}

/// A record's body: the file system's identifier, `struct file_handle`'s
/// `handle_bytes`, `handle_type` and bytes, and with `named` a name ended by
/// a zero. None if any is cut short.
fn fid_of(body: &[u8], named: bool) -> Option<(Fid, Option<Vec<u8>>)> {
    if body.len() < 16 {
        return None;
    }
    let fsid: [u8; 8] = body[0..8].try_into().ok()?;
    let n = u32::from_ne_bytes(body[8..12].try_into().ok()?) as usize;
    let kind = i32::from_ne_bytes(body[12..16].try_into().ok()?);
    let handle = body.get(16..16usize.checked_add(n)?)?.to_vec();
    let name = if named {
        let rest = &body[16 + n..];
        Some(rest[..rest.iter().position(|c| *c == 0)?].to_vec())
    } else {
        None
    };
    Some((Fid { fsid, kind, handle }, name))
}

/// What an entry put in place names, once looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Object {
    Folder,
    /// A symbolic link.
    Link,
    /// A file with another name too: a hard link, or one renamed that has
    /// one.
    LinkedFile,
    /// A file with this name alone and some data.
    File,
    /// A file with this name alone and no data, as a refused creating open
    /// leaves.
    Empty,
    /// A FIFO, socket or device, which holds no data of its own.
    Special,
    /// Gone, or not to be looked at.
    Gone,
}

/// What to do with a change R-013 decided ([`act`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    Nothing,
    Tell(Decision),
    Hold(Decision),
    Unlink(Decision),
}

/// Why a file put in place is held.
pub const HELD: &str = "a file put where it runs code later from a session, by a rename fanotify cannot refuse: held, so nothing may open or run it until it is removed";
/// Why a folder put in place has its files held.
pub const HELD_FOLDER: &str = "a folder put where its files run code later from a session, by a rename fanotify cannot refuse: its files held, so nothing may open or run them until they are removed";
/// Why a link put in place was removed.
pub const UNLINKED: &str = "a link put where it runs code later from a session, which fanotify cannot refuse: the link removed, and what it named left as it was";
/// Why a change was told only.
pub const GONE: &str = "a file put where it runs code later from a session, which fanotify cannot refuse, and gone before it could be held";
/// Why an open of a held file is refused.
pub const HELD_OPEN: &str = "a file a session put where it runs code later, which Guard holds until it is removed";

/// Why a file given its name in place other than by an open this daemon
/// let through is held: an anonymous file linked in, a hard link whose
/// other name has gone, a FIFO, or a file whose creating open was refused.
pub const HELD_LINKED: &str = "a file made where it runs code later from a session other than by an open Guard let through, which fanotify cannot refuse: held, so nothing may open or run it until it is removed";
/// Why a second name a session made for a place's file was removed.
pub const SECOND_NAME: &str = "a second name a session made for a file that runs code later, through which it could write it: the name removed, the file left as it was";
/// Why a place's own file put back by a session is told, not held.
pub const PUT_BACK: &str = "a file that was already where code runs later, put back there from a session: told, not held, since it is the developer's own";
/// Why an empty file, or a FIFO, socket or device, made in place was
/// removed: it holds no data, and macOS leaves no file.
pub const EMPTY_REMOVED: &str = "an empty file made where it runs code later from a session other than by an open Guard let through, which fanotify cannot refuse: removed, since it held nothing";
pub const SPECIAL_REMOVED: &str = "a FIFO, socket or device put where it runs code later from a session, which fanotify cannot refuse: removed, since it holds no data";
/// Why a file a session put in place was moved aside, not held.
pub const MOVED_ASIDE: &str = "a file put where it runs code later from a session, by a rename fanotify cannot refuse, past the holds the session may have: moved aside in its folder, to a name nothing runs";

/// Why a folder a session moved was moved aside.
pub const TREE_ASIDE: &str = "a folder a session made, with start-up or settings files it wrote in it, put where it may not write them, by a rename fanotify cannot refuse: moved aside, to a name nothing runs";

/// What the daemon knows of a note's entry beyond its kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// This daemon let through the open that created this very file.
    pub opened: bool,
    /// The file is a place's: found at one, or what a place's symbolic link
    /// names, and not held.
    pub known: bool,
    /// The file was found at this very place, so is the place's own
    /// ([`Place::owns`]).
    pub own: bool,
}

/// What to do with a change of `mask` by a session whose entry names
/// `object`, which R-013 decided `d` as a write there, a folder or link
/// judged as one put there (`policy::persist::decide_put_on`). A refusal on
/// macOS is a removal of a link or a hold here, told as `Log`, since the
/// change was made; a change told on macOS is told. A file made by an open
/// this daemon let through was decided there, and an empty folder made
/// holds nothing; any other creation of a file in place is held. A second name
/// for a place's file is removed wherever it is made, and a place's own file
/// put back is told, not held.
pub fn act(mask: u64, object: Object, d: Decision, seen: Seen) -> Act {
    let (create, moved) = (mask & FAN_CREATE != 0, mask & FAN_MOVED_TO != 0);
    if !create && !moved {
        return Act::Nothing;
    }
    let log = |reason| Decision { would: Verdict::Log, rule: Some(policy::persist::RULE), reason };
    if create && object == Object::LinkedFile && seen.known {
        return Act::Unlink(log(SECOND_NAME));
    }
    if d.rule.is_none() {
        return Act::Nothing;
    }
    match (create, d.would, object) {
        (_, Verdict::Deny, Object::Link | Object::LinkedFile) => Act::Unlink(log(UNLINKED)),
        (_, Verdict::Deny, Object::Special) => Act::Unlink(log(SPECIAL_REMOVED)),
        (true, _, Object::Folder) => Act::Nothing,
        (true, _, Object::File | Object::Empty) if seen.opened => Act::Nothing,
        (true, Verdict::Deny, Object::Empty) => Act::Unlink(log(EMPTY_REMOVED)),
        (true, Verdict::Deny, Object::File) => Act::Hold(log(HELD_LINKED)),
        (false, Verdict::Deny, Object::Folder) => Act::Hold(log(HELD_FOLDER)),
        (false, Verdict::Deny, Object::File | Object::Empty) if seen.own => Act::Tell(log(PUT_BACK)),
        (false, Verdict::Deny, Object::File | Object::Empty) => Act::Hold(log(HELD)),
        (_, Verdict::Deny, Object::Gone) => Act::Tell(log(GONE)),
        (_, Verdict::Log, _) => Act::Tell(d),
        _ => Act::Nothing,
    }
}

/// What [`act`] decided for `d`, recorded under the rule that decided `d`: a
/// decision of R-038's, a name like Guard's command put on the PATH, is
/// recorded as R-038's whatever `act` names its own by.
pub fn under_rule(told: Decision, d: Decision) -> Decision {
    if d.rule == Some(policy::lookalike::RULE) { Decision { rule: d.rule, ..told } } else { told }
}

/// How many places' files learned since the start are known by device and
/// inode, past which the oldest is forgotten; how many the start's walk
/// may find, none of which is forgotten; and how many opens that created a
/// file are remembered.
pub const KNOWN: usize = 65_536;
pub const START_KNOWN: usize = 65_536;
pub const OPENED: usize = 4_096;
/// How many agents' own programs and packages are pinned past the start's
/// budget.
pub const PROGRAMS: usize = 1_024;

/// A place a file is known to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub path: String,
    /// Found at the place itself, not as what a place's symbolic link names.
    pub direct: bool,
}

impl Place {
    /// Whether this file at `path` is `path`'s own: found there, its agent's
    /// program under another of its names in its one install, or its agent's
    /// own temporary copy of it, renamed by a process that may have ended
    /// before it is asked of. A file known at any other place is not, since a
    /// session may have written it there, where it may write, to move it here,
    /// where it may not. Names differing in case are two files' on Linux.
    pub fn owns(&self, path: &str) -> bool {
        let same = std::path::Path::new(&self.path) == std::path::Path::new(path);
        self.direct && (same || policy::persist::same_agent_program_on_linux(&self.path, path) || policy::persist::own_temporary_on_linux(&self.path, path))
    }
}

/// What the daemon knows of the file at `key` that a process runs from
/// (`decide::why_not_kept`), its file system's changes seen where `marked`
/// says so, or where the file gives no handle to tell by.
pub fn program_file<'a>(known: &'a Known, held: &Held, key: (u64, u64), handle: Option<Fid>, marked: impl FnOnce(&[u8; 8]) -> bool) -> crate::decide::ProgramFile<'a> {
    let watched = handle.as_ref().is_none_or(|h| marked(&h.fsid));
    crate::decide::ProgramFile { held: held.has(key), watched, known: known.known_at(key, || handle) }
}

/// What a folder a rename put at `path` is, by what `finds` sees in it: npm's
/// library, where that has an agent's own package, or where it is too large
/// for all of it to be seen.
pub fn is_npms_library(mask: u64, path: &str, finds: impl FnOnce() -> Option<bool>) -> bool {
    mask & FAN_MOVED_TO != 0 && mask & FAN_ONDIR != 0 && policy::persist::may_be_npm_library_on_linux(path) && finds().unwrap_or(true)
}

/// Whether a session's change put another program where the folders that hold
/// an agent's own, native or a script, were: npm's library, or one above it,
/// may be any folder, so one moved aside, and a link given its name or a folder
/// that holds such a link, does. Asked only for such a name, `outside` says whether the writer is
/// in no session, `object` looks at what was put there, and `finds` looks for
/// [`another_program`] in a folder put there, `None` where not at all of it.
pub fn puts_over_a_program(
    mask: u64,
    path: &str,
    programs: &Programs,
    outside: impl FnOnce() -> bool,
    object: impl FnOnce() -> Object,
    finds: impl FnOnce() -> Option<bool>,
) -> bool {
    let moved = mask & FAN_MOVED_TO != 0;
    if !(moved || mask & FAN_CREATE != 0) || !programs.any_below(path) || outside() {
        return false;
    }
    if mask & FAN_ONDIR != 0 { moved && finds().unwrap_or(true) } else { object() == Object::Link }
}

/// Whether an entry at `path`, a link or a file known at `place`, is another
/// than the agent's own that was there.
pub fn another_program(link: bool, place: Option<&Place>, path: &str) -> bool {
    link || !place.is_some_and(|p| p.owns(path))
}

/// Whether what was put at `path` from outside every session may bring agents'
/// own programs with it, each to be known by a look into it: an editor unpacks
/// an extension beside its place and moves the folder in, so no note names the
/// program in it.
pub fn brings_programs(mask: u64, object: Object, path: &str, npms_library: bool) -> bool {
    mask & FAN_MOVED_TO != 0 && object == Object::Folder && (npms_library || policy::persist::holds_agent_program_on_linux(path))
}

/// What a file is, beyond its device and inode, whose number the kernel
/// gives again once the file is gone: its handle, which holds the inode's
/// generation as well as its number (`open_by_handle_at(2)`), and its
/// birth time (`statx(2)`'s `STATX_BTIME`), each where the file system
/// gives it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ident {
    pub handle: Option<Fid>,
    pub born: Option<(i64, u32)>,
}

/// What two identities say of two files at one device and inode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Same {
    /// The same file, or not to be told apart at all, so taken as the same.
    Yes,
    /// The same file, its handle changed: its generation was changed, as
    /// its owner may on ext4 without `metadata_csum`, while its birth
    /// time, which nothing unprivileged sets, was not.
    Changed,
    /// Another file, given the number of one that is gone.
    No,
    /// Other handles, and no birth time on one side or the other: to be
    /// told by the place's path alone.
    Untold,
}

impl Ident {
    /// Nothing known of a file but its number.
    pub const UNKNOWN: Ident = Ident { handle: None, born: None };

    #[cfg(test)]
    pub fn of_handle(fid: Fid) -> Ident {
        Ident { handle: Some(fid), born: None }
    }

    /// What this identity, recorded, says of the file at its number now,
    /// of identity `now`: the same handle, the same file; else the birth
    /// times decide, the same one a generation changed and another a reused
    /// number; with other handles and no birth time to compare, the path is
    /// to decide ([`Same::Untold`]); with nothing to compare, the number alone.
    pub fn same(&self, now: &Ident) -> Same {
        let handles_differ = match (&self.handle, &now.handle) {
            (Some(a), Some(b)) if a == b => return Same::Yes,
            (Some(_), Some(_)) => true,
            _ => false,
        };
        match (self.born, now.born) {
            (Some(a), Some(b)) if a == b => {
                if handles_differ {
                    Same::Changed
                } else {
                    Same::Yes
                }
            }
            (Some(_), Some(_)) => Same::No,
            _ if handles_differ => Same::Untold,
            _ => Same::Yes,
        }
    }
}

/// Whether `path`, following a link there or not, names the file at `key`
/// now, by a stat, which opens nothing.
pub fn names(path: &str, follow: bool, key: (u64, u64)) -> bool {
    use std::os::unix::fs::MetadataExt;
    let m = if follow { std::fs::metadata(path) } else { std::fs::symlink_metadata(path) };
    m.is_ok_and(|m| (m.dev(), m.ino()) == key)
}

/// A place's file, with its identity.
#[derive(Clone, Debug)]
struct Entry {
    place: Place,
    ident: Ident,
}

/// Entries by device and inode, kept in the order they came, at most
/// `limit`, the earliest forgotten first. Each carries the number it was
/// kept at, and the order holds each key with that number, so a key removed
/// and kept again, or dropped as stale, leaves a place in the order that is
/// skipped and never counted, and never takes the key's later entry with it. A
/// key kept again while it is still kept keeps its place.
#[derive(Debug)]
struct Fifo<V> {
    map: std::collections::HashMap<(u64, u64), (u64, V)>,
    order: std::collections::VecDeque<((u64, u64), u64)>,
    next: u64,
    limit: usize,
}

impl<V> Fifo<V> {
    fn new(limit: usize) -> Fifo<V> {
        Fifo { map: std::collections::HashMap::new(), order: std::collections::VecDeque::new(), next: 0, limit }
    }

    /// Keep `value` at `key`. Whether the key was not kept before.
    fn insert(&mut self, key: (u64, u64), value: V) -> bool {
        self.insert_evicting(key, value, &mut Vec::new())
    }

    /// [`Fifo::insert`], each key it forgets for want of room put in
    /// `evicted`.
    fn insert_evicting(&mut self, key: (u64, u64), value: V, evicted: &mut Vec<(u64, u64)>) -> bool {
        if let Some(e) = self.map.get_mut(&key) {
            e.1 = value;
            return false;
        }
        self.next += 1;
        self.map.insert(key, (self.next, value));
        self.order.push_back((key, self.next));
        while self.map.len() > self.limit {
            let Some((k, n)) = self.order.pop_front() else { break };
            if self.map.get(&k).is_some_and(|e| e.0 == n) {
                self.map.remove(&k);
                evicted.push(k);
            }
        }
        // Stale places, past as many again as are kept, swept out at once.
        if self.order.len() > 2 * self.limit.max(1) {
            let map = &self.map;
            self.order.retain(|(k, n)| map.get(k).is_some_and(|e| e.0 == *n));
        }
        true
    }

    fn get(&self, key: &(u64, u64)) -> Option<&V> {
        self.map.get(key).map(|e| &e.1)
    }

    fn get_mut(&mut self, key: &(u64, u64)) -> Option<&mut V> {
        self.map.get_mut(key).map(|e| &mut e.1)
    }

    fn remove(&mut self, key: &(u64, u64)) {
        self.map.remove(key);
    }

    fn len(&self) -> usize {
        self.map.len()
    }
}

/// Places' files by device and inode: from a walk of the places at the start,
/// kept for good, and from each note of a place outside every session and each
/// write of one let through, kept a while; and the files whose creating open
/// this daemon let through, so that any other creation in place is known as
/// made otherwise. Each with its file's identity ([`Ident`]), checked at every
/// lookup: a file given a removed place's inode number is not that place, and
/// the stale entry is dropped.
#[derive(Debug)]
pub struct Known {
    pinned: std::collections::HashMap<(u64, u64), Entry>,
    /// The most pinned; the learnt have a budget of their own, so neither
    /// takes the other's room.
    pinned_limit: usize,
    learned: Fifo<Entry>,
    opened: Fifo<Ident>,
    /// Every file known, pinned or learnt, with its handle, for the
    /// fail-closed path.
    shared: KnownView,
    programs: Programs,
}

/// The files known at a place of an agent's own program, each with that place,
/// and the manifests of the agents' npm packages, by which the place of one
/// that is a script is known.
#[derive(Clone, Debug, Default)]
pub struct Programs(std::sync::Arc<std::sync::Mutex<Installs>>);

#[derive(Debug, Default)]
struct Installs {
    programs: std::collections::BTreeMap<(u64, u64), String>,
    manifests: std::collections::BTreeMap<(u64, u64), String>,
    /// The links that led the start's look to npm's libraries, each by the
    /// path a note gives it.
    links: std::collections::BTreeSet<String>,
}

impl Programs {
    fn all(&self) -> std::sync::MutexGuard<'_, Installs> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// At most `most` of the programs, and whether that is every one.
    pub fn files(&self, most: usize) -> (Vec<(u64, u64)>, bool) {
        let programs = &self.all().programs;
        (programs.keys().take(most).copied().collect(), programs.len() <= most)
    }

    /// Whether an agent's program or package lies below `path`, or a link that
    /// led to one is there or below, so that a link given that name puts
    /// another there.
    pub fn any_below(&self, path: &str) -> bool {
        let all = self.all();
        let below = |p: &String| p.strip_prefix(path).is_some_and(|rest| rest.starts_with('/'));
        all.links.contains(path) || all.programs.values().chain(all.manifests.values()).chain(&all.links).any(below)
    }

    /// The link at `path` leads to an agent's npm library.
    pub fn led_by(&self, path: String) {
        self.all().links.insert(path);
    }
}

/// Whether `a` names an agent's own program and `b` does not.
fn outranks(a: &str, b: &str) -> bool {
    policy::persist::is_agent_program_on_linux(a) && !policy::persist::is_agent_program_on_linux(b)
}

/// The files the worker knows by their files, each by device and inode
/// with its handle where one was read.
pub type KnownKeys = std::collections::HashMap<(u64, u64), Option<Fid>>;

/// What the fail-closed path on the watchdog's thread knows of the files
/// the worker knows by their files: one map, kept by the worker entry by entry
/// as each file is learnt, given a new handle or forgotten, under a lock of its
/// own, so that no change costs more than a few map operations however many
/// files are known, and the watchdog reads it as it is.
#[derive(Clone, Debug, Default)]
pub struct KnownView {
    keys: std::sync::Arc<std::sync::Mutex<KnownKeys>>,
}

impl KnownView {
    /// Whether the opened file at `key` is one known: by its number, and by
    /// its handle, which `opened` gives, asked only for a number known and
    /// with the lock let go, so that another file given the number later
    /// is not ([`same_file`]); a file learnt with no handle by its number
    /// alone, failing closed.
    pub fn knows(&self, key: Option<(u64, u64)>, opened: impl FnOnce() -> Option<Fid>) -> bool {
        let Some(k) = key else { return false };
        let kept = self.keys.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&k).cloned();
        match kept {
            None => false,
            Some(None) => true,
            Some(Some(fid)) => same_file(&fid, opened().as_ref()),
        }
    }

    /// The file at `key` known with `handle`, or, with none, not known.
    fn set(&self, key: (u64, u64), handle: Option<Option<Fid>>) {
        let mut keys = self.keys.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match handle {
            Some(h) => {
                keys.insert(key, h);
            }
            None => {
                keys.remove(&key);
            }
        }
    }

    /// Every file known, as the map holds them now.
    #[cfg(test)]
    pub fn keys(&self) -> KnownKeys {
        self.keys.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }
}

impl Default for Known {
    /// R-013's budgets: [`START_KNOWN`] pinned and [`KNOWN`] learnt.
    fn default() -> Known {
        Known::with_limits(START_KNOWN, KNOWN)
    }
}

impl Known {
    /// No more than `pinned` pinned and `learned` learnt, each a budget of
    /// its own.
    pub fn with_limits(pinned: usize, learned: usize) -> Known {
        Known { pinned: std::collections::HashMap::new(), pinned_limit: pinned, learned: Fifo::new(learned), opened: Fifo::new(OPENED), shared: KnownView::default(), programs: Programs::default() }
    }

    /// The fail-closed path's view of every file known, pinned or learnt,
    /// which the worker keeps current: a handle on the one map, not a copy.
    pub fn view(&self) -> KnownView {
        self.shared.clone()
    }

    /// The shared map's entry for `key` brought to what is known of it now.
    fn publish(&self, key: (u64, u64)) {
        let entry = self.pinned.get(&key).or_else(|| self.learned.get(&key));
        self.shared.set(key, entry.map(|e| e.ident.handle.clone()));
        let at = entry.filter(|e| e.place.direct).map(|e| e.place.path.as_str());
        let Installs { programs, manifests, .. } = &mut *self.programs.all();
        for (kept, is) in [(programs, policy::persist::is_agent_program_on_linux as fn(&str) -> bool), (manifests, policy::persist::is_agent_manifest_on_linux)] {
            match at.filter(|p| is(p)) {
                Some(p) => kept.insert(key, p.to_owned()),
                None => kept.remove(&key),
            };
        }
    }

    /// What the shared map should hold, made afresh from what is known, a
    /// pinned entry over a learnt one of the same key, as every lookup here
    /// takes it.
    #[cfg(test)]
    pub fn rebuilt(&self) -> KnownKeys {
        self.learned.map.iter().map(|(k, (_, e))| (*k, e.ident.handle.clone())).chain(self.pinned.iter().map(|(k, e)| (*k, e.ident.handle.clone()))).collect()
    }

    /// The start's walk found the file at `key`, of identity `ident`, at the
    /// place `path`, or as what a symbolic link there names. A file of two
    /// names is known by its agent program's. False past the pinned budget.
    pub fn pin(&mut self, key: (u64, u64), ident: Ident, path: &str, direct: bool) -> bool {
        if let Some(e) = self.pinned.get_mut(&key) {
            if direct && (!e.place.direct || outranks(path, &e.place.path)) {
                *e = Entry { place: Place { path: path.to_owned(), direct }, ident };
                self.publish(key);
            }
            return true;
        }
        if self.pinned.len() >= self.pinned_limit {
            return direct && self.keep_program(key, &ident, path);
        }
        self.pinned.insert(key, Entry { place: Place { path: path.to_owned(), direct }, ident });
        self.publish(key);
        true
    }

    /// The file at `key`, of identity `ident`, is now the one at the fixed
    /// place `path`, as when a save replaces a file by a rename: pinned
    /// there in place of whatever file was pinned at that path itself, so
    /// that pinning by name keeps one file a path, however often it is
    /// saved. What a link at the path named stays as it was. False, and nothing
    /// pinned, past the pinned budget.
    pub fn repin(&mut self, key: (u64, u64), ident: Ident, path: &str) -> bool {
        let replaced: Vec<(u64, u64)> = self.pinned.iter().filter(|(k, e)| **k != key && e.place.direct && e.place.path == path).map(|(k, _)| *k).collect();
        for k in &replaced {
            self.pinned.remove(k);
            self.publish(*k);
        }
        if !self.pinned.contains_key(&key) && self.pinned.len() >= self.pinned_limit {
            return false;
        }
        self.learned.remove(&key);
        self.pinned.insert(key, Entry { place: Place { path: path.to_owned(), direct: true }, ident });
        self.publish(key);
        true
    }

    /// The file at `key`, of identity `ident`, is at the place `path`, as a
    /// note or an open says. One pinned of another identity is stale, and
    /// gives way.
    pub fn place(&mut self, key: (u64, u64), ident: Ident, path: &str) {
        // An agent's own program is its own, and its package kept from a link
        // above it, only while it is known, so a flood of other places' files
        // must not have it forgotten.
        if self.keep_program(key, &ident, path) {
            return;
        }
        if let Some(e) = self.pinned.get_mut(&key) {
            match e.ident.same(&ident) {
                Same::Yes => return,
                Same::Changed => {
                    e.ident = ident;
                    self.publish(key);
                    return;
                }
                Same::No | Same::Untold => {
                    self.pinned.remove(&key);
                }
            }
        }
        let mut evicted = Vec::new();
        self.learned.insert_evicting(key, Entry { place: Place { path: path.to_owned(), direct: true }, ident }, &mut evicted);
        self.publish(key);
        for k in evicted {
            self.publish(k);
        }
    }

    /// The file at `key`, of identity `ident`, was given the name `path`, a
    /// place, outside every session or as that place's own: that is its place
    /// from now on, whatever it was before.
    pub fn named_outside(&mut self, key: (u64, u64), ident: Ident, path: &str) {
        self.place(key, ident, path);
        let entry = match self.pinned.get_mut(&key) {
            Some(e) => Some(e),
            None => self.learned.get_mut(&key),
        };
        if let Some(e) = entry
            && !outranks(&e.place.path, path)
        {
            e.place = Place { path: path.to_owned(), direct: true };
        }
        self.publish(key);
    }

    /// Pin the agent program or package manifest at `path`, past the pinned
    /// budget too by [`PROGRAMS`]. False, and nothing pinned, past that, or for
    /// any other file. A program given a manifest's name too stays the program.
    fn keep_program(&mut self, key: (u64, u64), ident: &Ident, path: &str) -> bool {
        if !policy::persist::marks_agent_install_on_linux(path) || (!self.pinned.contains_key(&key) && self.pinned.len() >= self.pinned_limit + PROGRAMS) {
            return false;
        }
        let known = match self.pinned.get_mut(&key) {
            Some(e) => Some(e),
            None => self.learned.get_mut(&key),
        };
        if let Some(e) = known.filter(|e| e.place.direct && outranks(&e.place.path, path) && matches!(e.ident.same(ident), Same::Yes | Same::Changed)) {
            // One that could not be read says nothing of the file.
            if ident.handle.is_some() {
                e.ident = Ident { handle: ident.handle.clone(), born: ident.born.or(e.ident.born) };
            }
            self.publish(key);
            return true;
        }
        // Many names may be one file's, npm's two among them, and one path
        // many files', as each version replaces the last.
        self.learned.remove(&key);
        self.pinned.insert(key, Entry { place: Place { path: path.to_owned(), direct: true }, ident: ident.clone() });
        self.publish(key);
        true
    }

    /// The place the file at `key` is known to be, if any, and if `opened`,
    /// the identity of the file at `key` now, asked only for a key known,
    /// is that file ([`Ident::same`]): by its handle; else, its handle
    /// changed, by its birth time, which a generation changed by its owner
    /// keeps and a reused number does not, the new handle then kept;
    /// and only where no birth time can be read, by the place's path still
    /// naming that inode. One that is not is stale, and dropped.
    pub fn place_of(&mut self, key: (u64, u64), opened: impl FnOnce() -> Ident) -> Option<&Place> {
        let entry = match self.pinned.get_mut(&key) {
            Some(e) => e,
            None => self.learned.get_mut(&key)?,
        };
        let now = opened();
        let stands = match entry.ident.same(&now) {
            Same::Yes => true,
            Same::Changed => {
                entry.ident = now;
                self.publish(key);
                true
            }
            Same::No => false,
            Same::Untold => names(&entry.place.path, !entry.place.direct, key),
        };
        if !stands {
            self.forget(key);
            return None;
        }
        self.pinned.get(&key).or_else(|| self.learned.get(&key)).map(|e| &e.place)
    }

    /// The path the file at `key` is known at itself, if the handle `opened`
    /// is that file's, as [`KnownView::knows`] tells it.
    pub fn known_at(&self, key: (u64, u64), opened: impl FnOnce() -> Option<Fid>) -> Option<&str> {
        let e = self.pinned.get(&key).or_else(|| self.learned.get(&key)).filter(|e| e.place.direct)?;
        e.ident.handle.as_ref().is_none_or(|h| same_file(h, opened().as_ref())).then_some(e.place.path.as_str())
    }

    /// The agents' own programs known, as `guard status` asks of them.
    pub fn programs(&self) -> Programs {
        self.programs.clone()
    }

    /// The identity kept for the file at `key`.
    #[cfg(test)]
    pub fn identity(&self, key: (u64, u64)) -> Option<&Ident> {
        self.pinned.get(&key).or_else(|| self.learned.get(&key)).map(|e| &e.ident)
    }

    /// The file at `key` is no place's own: it is held.
    pub fn forget(&mut self, key: (u64, u64)) {
        self.pinned.remove(&key);
        self.learned.remove(&key);
        self.publish(key);
    }

    pub fn len(&self) -> usize {
        self.pinned.len() + self.learned.len()
    }

    /// How many places the order of what was learnt holds, stale or not.
    #[cfg(test)]
    pub fn order_len(&self) -> usize {
        self.learned.order.len()
    }

    /// This daemon let through the open that may have created the file at
    /// `key`, of identity `ident`.
    pub fn opened(&mut self, key: (u64, u64), ident: Ident) {
        self.opened.insert(key, ident);
    }

    /// Whether this daemon let through the open that may have created the
    /// file at `key`, whose identity `opened` gives, asked only for a key
    /// remembered; one of another identity is stale, and dropped.
    pub fn was_opened(&mut self, key: (u64, u64), opened: impl FnOnce() -> Ident) -> bool {
        let Some(ident) = self.opened.get_mut(&key) else { return false };
        let now = opened();
        match ident.same(&now) {
            Same::Yes => true,
            Same::Changed => {
                *ident = now;
                true
            }
            Same::No | Same::Untold => {
                self.opened.remove(&key);
                false
            }
        }
    }
}

/// What the start's walk did ([`walk_places`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Walked {
    /// Every folder it went into was read to its end within its budget.
    pub complete: bool,
    pub visited: usize,
}

/// Walk `roots` breadth first, before any mark is placed, going into each
/// folder `descend` names, and note in `known` each entry `is_place` names:
/// a file by its own device and inode, and a symbolic link by its own and
/// by what it names, if that is not a folder. No folder's link is followed, and
/// each folder is read once; at most `budget` entries are looked at, the
/// nearest first, so a home's own start files come before anything deeper.
/// `ident` gives each file's identity by its path, following a link or not.
/// Nothing on a share is looked at, nor followed to by a link, whichever of
/// `guard`'s table holds it.
pub fn walk_places(
    roots: &[String],
    budget: usize,
    is_place: &dyn Fn(&str) -> bool,
    descend: &dyn Fn(&str) -> bool,
    ident: &dyn Fn(&str, bool) -> Ident,
    known: &mut Known,
    guard: &crate::shares::Guard,
) -> Walked {
    use std::os::unix::fs::MetadataExt;
    let mut queue: std::collections::VecDeque<String> = roots.iter().cloned().collect();
    let mut folders = std::collections::HashSet::new();
    let mut visited = 0;
    while let Some(dir) = queue.pop_front() {
        if !guard.allows(&dir) {
            continue;
        }
        let Ok(m) = std::fs::symlink_metadata(&dir) else { continue };
        if !m.is_dir() || !folders.insert((m.dev(), m.ino())) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            if visited >= budget {
                return Walked { complete: false, visited };
            }
            visited += 1;
            let Some(name) = e.file_name().to_str().map(str::to_owned) else { continue };
            let path = format!("{}/{name}", dir.trim_end_matches('/'));
            if !guard.allows(&path) {
                continue;
            }
            let Ok(lm) = std::fs::symlink_metadata(&path) else { continue };
            if lm.is_dir() {
                if descend(&path) {
                    queue.push_back(path);
                }
                continue;
            }
            if !is_place(&path) {
                continue;
            }
            known.pin((lm.dev(), lm.ino()), ident(&path, false), &path, true);
            if lm.file_type().is_symlink()
                && !guard.leads_to_share(&path)
                && let Ok(t) = std::fs::metadata(&path)
                && !t.is_dir()
            {
                known.pin((t.dev(), t.ino()), ident(&path, true), &path, false);
            }
        }
    }
    Walked { complete: true, visited }
}

/// How many folders' paths are kept ([`DirPaths`]).
pub const DIRS: usize = 16_384;

/// Each folder's path by its handle, read once from `/proc` and kept, so
/// that a note in a folder that holds no place costs no system call. Any
/// folder's rename may change the path of every folder below it, so one empties
/// it all ([`DirPaths::clear`]).
#[derive(Debug, Default)]
pub struct DirPaths {
    paths: std::collections::HashMap<Fid, String>,
    order: std::collections::VecDeque<Fid>,
}

impl DirPaths {
    /// The folder's path, kept or read by `read`; one that cannot be read
    /// is not kept.
    pub fn get(&mut self, dir: &Fid, read: &mut impl FnMut(&Fid) -> Option<String>) -> Option<String> {
        if let Some(p) = self.paths.get(dir) {
            return Some(p.clone());
        }
        let p = read(dir)?;
        if self.paths.len() >= DIRS
            && let Some(old) = self.order.pop_front()
        {
            self.paths.remove(&old);
        }
        self.paths.insert(dir.clone(), p.clone());
        self.order.push_back(dir.clone());
        Some(p)
    }

    pub fn clear(&mut self) {
        self.paths.clear();
        self.order.clear();
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.paths.len()
    }
}

/// The most files held at once, and by one session. Past either, what is
/// put in place is moved aside in its folder (`MOVED_ASIDE`) rather than
/// held, and the log says so; none is let go to make room.
pub const HOLD: usize = 65_536;
pub const PER_SESSION: usize = 4_096;

/// The longest path kept with a hold, for the log alone, and the longest
/// session name read back: so that each line of the record is at most
/// [`MAX_LINE`] bytes, and a record of every hold there may be is shorter
/// than [`RECORD_MAX`].
pub const PATH_KEPT: usize = 256;
pub const SESSION_MAX: usize = 64;
pub const MAX_LINE: usize = "HOLD ".len() + 16 + 1 + 11 + 1 + 2 * MAX_HANDLE + 1 + SESSION_MAX + 1 + 2 * PATH_KEPT + 1;
pub const RECORD_MAX: u64 = 64 * 1024 * 1024;
const _: () = assert!((RECORD_HEADER.len() + 1 + HOLD * MAX_LINE) as u64 <= RECORD_MAX);

/// How long what a removed link named stays held (`Held::hold_briefly`).
pub const BRIEFLY: std::time::Duration = std::time::Duration::from_secs(5);

/// Why a file is held briefly: what a link a session put in place named; or a
/// file a session made in a place, which was removed, so that the open that
/// made it, decided after its removal, is refused too.
pub const BRIEF_LINKED: &str = "a link a session put in place named it, and was removed";
pub const BRIEF_REMOVED: &str = "a session made it where code runs later, and it was removed";

/// A brief hold: the held file's handle, which names it and no file given
/// its inode's number later (another generation), why, the place it was put
/// at, and until when.
#[derive(Clone, Debug)]
struct Brief {
    fid: Fid,
    why: &'static str,
    place: String,
    until: std::time::Instant,
}

/// The start of the name Guard gives an entry it removes, while it moves it
/// aside in its folder to unlink it.
pub const REMOVING: &str = ".guard-removing-";

/// Whether the opened file, by its own handle, is the held one: the same
/// handle, or a handle that could not be read, taken as the same, failing
/// closed. A file given a held inode's number later is not it.
pub fn same_file(held: &Fid, opened: Option<&Fid>) -> bool {
    opened.is_none_or(|o| o == held)
}

/// A held file: its handle, the path it was put at, and the session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldFile {
    pub fid: Fid,
    pub path: String,
    pub session: String,
}

impl HeldFile {
    /// A hold, its path cut to [`PATH_KEPT`] bytes at a character's end.
    /// The cut is not marked, as a brief hold's place is ([`marked`]): the
    /// record's lines are bounded by this length, and a mark would pass it.
    pub fn new(fid: Fid, path: &str, session: &str) -> HeldFile {
        HeldFile { fid, path: kept(path).to_owned(), session: session.to_owned() }
    }
}

/// `path` cut to [`PATH_KEPT`] bytes at a character's end.
fn kept(path: &str) -> &str {
    let mut end = path.len().min(PATH_KEPT);
    while !path.is_char_boundary(end) {
        end -= 1;
    }
    &path[..end]
}

/// What ends a path that was cut, so that it is not read for another path
/// that is there.
const CUT: &str = "[cut]";

/// `path`, or, if it is longer than [`PATH_KEPT`], its start with [`CUT`]
/// after it.
fn marked(path: &str) -> String {
    let short = kept(path);
    if short.len() < path.len() { format!("{short}{CUT}") } else { path.to_owned() }
}

/// What a refused open of a file held briefly is recorded by: `path` is the
/// file's own, and the place it was put at is `held_at`. A file removed
/// since, which `removed` tells by its count of names, has none of its own:
/// the kernel gives only the name Guard moved it to, with ` (deleted)`; the
/// place stands for it. Every other file is recorded by the path it has,
/// whatever that is. No name is taken for Guard's, since a session names its
/// own files and the folder of a place, a home's start files and `autostart`
/// among them, is its to write in; and the worker, which moves an entry
/// aside and unlinks it in one step, never decides an open between the two.
/// A file Guard failed to unlink keeps its temporary name, and is recorded
/// under it, which is where it is.
pub fn brief_refusal(
    held: &Held,
    key: (u64, u64),
    opened: Option<&Fid>,
    path: impl FnOnce() -> Option<String>,
    removed: impl FnOnce() -> bool,
) -> Option<(String, String, &'static str)> {
    let (why, place) = held.held_briefly(key, opened)?;
    let own = if removed() { None } else { path() };
    Some((own.unwrap_or_else(|| place.to_owned()), place.to_owned(), why))
}

/// Where a held handle's file is now, as `open_by_handle_at(2)` finds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// There, with this device and inode.
    At((u64, u64)),
    /// Gone: the handle names no file (ESTALE).
    Gone,
    /// It could not be told: its file system is not open to the daemon, or
    /// another error.
    Unknown,
}

/// Why every file in a place is held from a read while the record of holds
/// cannot be read.
pub const HELD_UNKNOWN: &str = "a file where code runs later, held since the record of held files could not be read, so which a session put in place is not known, \
     until root runs guard-setup.sh repair-holds";

/// Why it is held from a write or a run: the reason of a read's refusal, for
/// a refusal of an open that writes or runs. It says which the open was and
/// nothing of the session's: the probing tripwire counts such a refusal only
/// where the session's own decision at any other time refuses it too
/// (`tripwire::judged`).
pub const HELD_UNKNOWN_WRITE: &str = "a file where code runs later, written or run while the record of held files could not be read, so which a session put in place is not known, \
     until root runs guard-setup.sh repair-holds";

/// The held files, by device and inode as `fstat` gives them, kept on disk
/// in a record of root's alone (`--held-file`), so that a restart or a
/// reboot of the daemon releases none.
#[derive(Debug, Default)]
pub struct Held {
    files: std::collections::HashMap<(u64, u64), HeldFile>,
    /// Holds whose file could not be found when the record was read, as on
    /// a file system not mounted: kept, and written back.
    pending: Vec<HeldFile>,
    /// Whether a hold has been turned away for want of room.
    pub full: bool,
    /// The sessions a hold was turned away from, past their share.
    pub over: std::collections::HashSet<String>,
    /// The holds changed since the record was last written.
    pub dirty: bool,
    /// Why the record could not be read, if it could not: then every file
    /// in a place that runs code later is held ([`held_place`]), and the
    /// record is not written over.
    pub failed: Option<String>,
    /// How many files each session has held.
    by_session: std::collections::HashMap<String, usize>,
    /// What a link removed lately named, or a file removed lately, held by
    /// its handle until its time ends, and never written to the record
    /// ([`Held::hold_briefly`]). Not bounded in number, as the lasting holds
    /// are: each stays five seconds, and one let go early to make room would
    /// let through an open already made through a file removed, so its size
    /// is what a session can make in five seconds.
    brief: std::collections::HashMap<(u64, u64), Brief>,
    /// Counts every change, so the fail-closed path's view is given anew
    /// only when it changed ([`Held::view`]).
    pub version: u64,
}

impl Held {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.brief.is_empty()
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// Hold `file` at `key`, replacing any hold there.
    fn put(&mut self, key: (u64, u64), file: HeldFile) {
        self.drop_key(key);
        *self.by_session.entry(file.session.clone()).or_default() += 1;
        self.files.insert(key, file);
        self.version += 1;
    }

    /// Let go the hold at `key`.
    fn drop_key(&mut self, key: (u64, u64)) -> Option<HeldFile> {
        let old = self.files.remove(&key)?;
        if let Some(n) = self.by_session.get_mut(&old.session) {
            *n -= 1;
            if *n == 0 {
                self.by_session.remove(&old.session);
            }
        }
        self.version += 1;
        Some(old)
    }

    /// Hold the file at `key`. False if there is no room for it, in all or
    /// in its session's share ([`PER_SESSION`]).
    pub fn hold(&mut self, key: (u64, u64), file: HeldFile) -> bool {
        if !self.files.contains_key(&key) {
            if self.files.len() >= HOLD {
                self.full = true;
                return false;
            }
            if self.by_session.get(&file.session).is_some_and(|n| *n >= PER_SESSION) {
                self.over.insert(file.session.clone());
                return false;
            }
        }
        self.put(key, file);
        self.dirty = true;
        true
    }

    /// Let go the hold on the file at `key`, as the developer renames it to
    /// a name that is no place; the hold let go, if there was one.
    pub fn release_key(&mut self, key: (u64, u64)) -> Option<HeldFile> {
        let old = self.drop_key(key)?;
        self.dirty = true;
        Some(old)
    }

    /// Whether the file at `key` is held, for good or briefly.
    pub fn has(&self, key: (u64, u64)) -> bool {
        self.files.contains_key(&key) || self.brief.contains_key(&key)
    }

    /// Why the opened file at `key`, whose own handle is `opened`, is held
    /// briefly, and the place it was put at, if it is ([`Held::hold_briefly`],
    /// [`same_file`]).
    pub fn held_briefly(&self, key: (u64, u64), opened: Option<&Fid>) -> Option<(&'static str, &str)> {
        self.brief.get(&key).filter(|b| same_file(&b.fid, opened)).map(|b| (b.why, b.place.as_str()))
    }

    /// The held files' devices and inodes.
    pub fn keys(&self) -> Vec<(u64, u64)> {
        self.files.keys().copied().collect()
    }

    /// Hold the file at `key`, whose handle is `fid`, from `now` for
    /// [`BRIEFLY`], in memory alone: what a link a session put in place at
    /// `place` named, so that an open already made through the link, and
    /// waiting, is refused, or a file a session made
    /// at `place` that was removed ([`BRIEF_REMOVED`]). The place is kept
    /// for the record of a refusal, cut to [`PATH_KEPT`] bytes and marked if it was. It may be
    /// the developer's own file, so it is let go by itself; and it is held
    /// by its handle, so a file given its inode's number later is not.
    pub fn hold_briefly(&mut self, key: (u64, u64), fid: Fid, why: &'static str, place: &str, now: std::time::Instant) {
        self.brief.insert(key, Brief { fid, why, place: marked(place), until: now + BRIEFLY });
        self.version += 1;
    }

    /// Let go what was held briefly and whose time has ended at `now`.
    pub fn expire(&mut self, now: std::time::Instant) {
        let before = self.brief.len();
        self.brief.retain(|_, b| b.until > now);
        if self.brief.len() != before {
            self.version += 1;
        }
    }

    /// What the fail-closed path refuses: each held file by its device and
    /// inode, with its handle.
    pub fn view(&self) -> HeldView {
        let keys = self.files.iter().map(|(k, f)| (*k, f.fid.clone())).chain(self.brief.iter().map(|(k, b)| (*k, b.fid.clone()))).collect();
        HeldView { keys, failed: self.failed.is_some() }
    }

    /// The held file the opened file at `key` is, by what `find` says of
    /// the held handle: there at `key`, or not to be told, it is held; at
    /// another key, the hold follows it there and the file opened is not
    /// it; gone, the hold is let go. A hold is let go only once its file is
    /// gone.
    pub fn check(&mut self, key: (u64, u64), find: impl FnOnce(&Fid) -> Found) -> Option<HeldFile> {
        let file = self.files.get(&key)?.clone();
        match find(&file.fid) {
            Found::At(at) if at == key => Some(file),
            Found::Unknown => Some(file),
            Found::At(at) => {
                self.drop_key(key);
                self.put(at, file);
                self.dirty = true;
                None
            }
            Found::Gone => {
                self.drop_key(key);
                self.dirty = true;
                None
            }
        }
    }

    /// The holds the record gave, each found where it is now by `find`:
    /// held at its device and inode, let go if gone, or kept pending, and
    /// written back, if it could not be told.
    pub fn restore(records: Vec<HeldFile>, mut find: impl FnMut(&Fid) -> Found) -> Held {
        let mut held = Held::default();
        for file in records {
            match find(&file.fid) {
                Found::At(key) if held.files.len() < HOLD => held.put(key, file),
                Found::Gone => held.dirty = true,
                _ => held.pending.push(file),
            }
        }
        held
    }

    /// No holds known, since the record could not be read for `why`.
    pub fn failed(why: String) -> Held {
        Held { failed: Some(why), ..Held::default() }
    }

    /// Every hold to be written, pending ones among them, in the order of
    /// their paths; none for a record that could not be read, which is
    /// never written over.
    pub fn records(&self) -> Option<Vec<HeldFile>> {
        if self.failed.is_some() {
            return None;
        }
        let mut all: Vec<HeldFile> = self.files.values().chain(&self.pending).cloned().collect();
        all.sort_by(|a, b| a.path.cmp(&b.path).then(a.fid.handle.cmp(&b.fid.handle)));
        Some(all)
    }

    /// The record's text ([`encode_records`]); nothing for a record that
    /// could not be read.
    #[cfg(test)]
    pub fn encode(&self) -> String {
        self.records().map_or_else(String::new, |all| encode_records(&all))
    }
}

/// The record's text: its first line, then a line for each hold.
pub fn encode_records(all: &[HeldFile]) -> String {
    let mut out = format!("{RECORD_HEADER}\n");
    for f in all {
        out.push_str(&format!("HOLD {} {} {} {} {}\n", hex(&f.fid.fsid), f.fid.kind, hex(&f.fid.handle), f.session, hex(f.path.as_bytes())));
    }
    out
}

/// What the fail-closed path on the watchdog's thread refuses, as the
/// worker last gave it: the held files by device and inode, each with its
/// handle, and while the record cannot be read, every place but those spared
/// ([`spared_when_failed`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeldView {
    pub keys: std::collections::HashMap<(u64, u64), Fid>,
    pub failed: bool,
}

impl HeldView {
    /// Whether an open or a run of the file at `key`, at `path`, is refused.
    /// `opened` gives the opened file's own handle, asked only for a key
    /// held, so that a file given a held inode's number later is not
    /// refused ([`same_file`]); `writes`, whether it writes or runs, asked
    /// only at a place that is read as data while the record cannot be
    /// read, as [`held_place`].
    pub fn refuses(&self, key: Option<(u64, u64)>, opened: impl FnOnce() -> Option<Fid>, path: Option<&str>, writes: impl FnOnce() -> bool) -> bool {
        key.and_then(|k| self.keys.get(&k)).is_some_and(|fid| same_file(fid, opened().as_ref())) || (self.failed && path.is_some_and(|p| refused_when_failed(p, writes)))
    }

    /// [`HeldView::refuses`] by the path as the kernel gives it, which need
    /// not be UTF-8: read as the worker reads it, with each byte that is not
    /// a character put as one, so that a place whose name is not text is
    /// refused here as it is there.
    pub fn refuses_path(&self, key: Option<(u64, u64)>, opened: impl FnOnce() -> Option<Fid>, path: Option<&std::ffi::OsStr>, writes: impl FnOnce() -> bool) -> bool {
        let text = path.map(|p| p.to_string_lossy());
        self.refuses(key, opened, text.as_deref(), writes)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// The longest file handle the kernel gives (`MAX_HANDLE_SZ`).
const MAX_HANDLE: usize = 128;

/// One `HOLD` line's fields.
fn decode_line(line: &str) -> Option<HeldFile> {
    let f: Vec<&str> = line.split(' ').collect();
    let ["HOLD", fsid, kind, handle, session, path] = f.as_slice() else {
        return None;
    };
    let fsid: [u8; 8] = unhex(fsid)?.try_into().ok()?;
    let kind = kind.parse::<i32>().ok()?;
    let handle = unhex(handle).filter(|h| !h.is_empty() && h.len() <= MAX_HANDLE)?;
    let path = String::from_utf8(unhex(path)?).ok().filter(|p| p.starts_with('/'))?;
    (!session.is_empty() && session.len() <= SESSION_MAX).then(|| HeldFile::new(Fid { fsid, kind, handle }, &path, session))
}

/// The first line of the record of holds; and the first version's, read
/// still, whose paths were not cut short.
pub const RECORD_HEADER: &str = "guard-linux held 2";
const RECORD_HEADER_1: &str = "guard-linux held 1";

/// The holds a record's text gives: after [`RECORD_HEADER`], one `HOLD`
/// line each, with the file system's identifier and the handle in hex, the
/// handle's type, the session, and the path in hex. Any line that is not one
/// fails the whole record, which the daemon then takes as unreadable.
pub fn decode(text: &str) -> Result<Vec<HeldFile>, String> {
    let mut lines = text.lines();
    if !matches!(lines.next(), Some(RECORD_HEADER | RECORD_HEADER_1)) {
        return Err(format!("its first line is not {RECORD_HEADER:?}"));
    }
    lines.enumerate().map(|(i, line)| decode_line(line).ok_or_else(|| format!("line {} is not a hold", i + 2))).collect()
}

/// The refusal of an open or a run of a held file.
pub fn held_open() -> Decision {
    Decision { would: Verdict::Deny, rule: Some(policy::persist::RULE), reason: HELD_OPEN }
}

/// While the record of holds cannot be read, the refusal of an open or a
/// run of a file in a place that runs code later, whoever asks, by the path
/// the kernel gives it, but for those spared ([`spared_when_failed`]). A
/// place whose read runs it ([`Reading::Runs`]), which every kind is, is
/// refused to a read too; one read as data ([`Reading::Data`]), which no
/// kind is, only to an open that writes or a run. None for any other file,
/// and whenever the record was read. `writes` says the open writes or runs,
/// asked at every place, since the reason a refusal gives says which it is:
/// [`HELD_UNKNOWN`] for a read, [`HELD_UNKNOWN_WRITE`] for a write or a run.
pub fn held_place(held: &Held, path: &str, writes: impl FnOnce() -> bool) -> Option<Decision> {
    held.failed.as_ref()?;
    let reading = failed_place(path)?;
    let wrote = writes();
    refused_by(Some(reading), || wrote).then_some(Decision {
        would: Verdict::Deny,
        rule: Some(policy::persist::RULE),
        reason: if wrote { HELD_UNKNOWN_WRITE } else { HELD_UNKNOWN },
    })
}

/// What a read of the place at `path` does, if it is a place held while the
/// record cannot be read.
fn failed_place(path: &str) -> Option<Reading> {
    policy::persist::planted_on(policy::Platform::Linux, path).filter(|_| !spared_when_failed(path)).map(|p| p.reading())
}

/// Whether an open of `path` is refused while the record cannot be read.
fn refused_when_failed(path: &str, writes: impl FnOnce() -> bool) -> bool {
    refused_by(failed_place(path), writes)
}

/// Whether an open is refused while the record cannot be read, of a place
/// whose read does `reading`, None for a file in no place: a place whose
/// read runs it is refused whatever the open does, and one read as data
/// only if it writes or runs, which is asked of no other.
fn refused_by(reading: Option<Reading>, writes: impl FnOnce() -> bool) -> bool {
    match reading {
        Some(Reading::Runs) => true,
        Some(Reading::Data) => writes(),
        None => false,
    }
}

/// The places not held while the record cannot be read, by the exact path
/// the kernel gives: Guard's own, so that systemd can start guardd-linux
/// again (its unit, the unit's drop-ins and its links, apt's hook, and the
/// programs where the VM's layout puts them); and the files root needs to
/// log in and become root, so that root can repair the record
/// (`guard-setup.sh repair-holds`): PAM's and sudo's, the loader's, and the
/// environment `pam_env` reads, which Ubuntu's PAM services ask for.
pub fn spared_when_failed(path: &str) -> bool {
    const EXACT: [&str; 8] = [
        "/etc/systemd/system/guardd-linux.service",
        "/etc/apt/apt.conf.d/80guard-linux",
        "/usr/local/sbin/guardd-linux",
        "/usr/local/sbin/guard-session",
        "/usr/local/bin/guard-session",
        "/etc/environment",
        "/etc/ld.so.preload",
        "/etc/sudoers",
    ];
    const BELOW: [&str; 5] = ["/etc/systemd/system/guardd-linux.service.d/", "/etc/pam.d/", "/etc/security/", "/etc/sudoers.d/", "/etc/ld.so.conf.d/"];
    let wants = path
        .strip_prefix("/etc/systemd/system/")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(folder, name)| folder.ends_with(".wants") && name == "guardd-linux.service");
    EXACT.contains(&path) || BELOW.iter().any(|b| path.starts_with(b) && !path[b.len()..].contains("/..")) || wants
}

#[cfg(target_os = "linux")]
pub use group::{NotifyGroup, PutEntry, ShareGroup, VolumeGroup, handle_of, ident_at, ident_at_key, ident_of, mount_id, move_aside_in};

/// Whether `path` is a systemd unit's place, where the user's service
/// manager makes links for `systemctl --user link` and `enable`.
pub fn unit_place(path: &str) -> bool {
    is_unit(path) && path.contains("/systemd/user")
}

/// Whether `path` is where systemd reads a unit, root's or a user's.
pub fn is_unit(path: &str) -> bool {
    policy::persist::planted_on(policy::Platform::Linux, path).is_some_and(|p| p.what == "systemd unit")
}

/// What is recorded of a start-up entry a process outside every session put in
/// place, which is let through and told to no one: the analyser reads it.
pub const ENTRY: Decision = Decision { would: Verdict::Allow, rule: Some(policy::persist::RULE), reason: "a start-up entry put in place outside every session" };

/// Units and a drop-in Guard's installer writes that no session's rule names.
const INSTALLED: [&str; 3] = ["/etc/systemd/system/guard-analyse.service", "/etc/systemd/system/guard-dns.service", "/etc/systemd/system/apport.service.d/zz-guard-linux.conf"];

/// The event such a record gives, if what `mask` and `object` say was put at
/// `path` is one: a file or a link where Linux starts a program by itself, but
/// not Guard's own.
pub fn entry_put(mask: u64, object: Object, path: &str) -> Option<model::EventKind> {
    if mask & FAN_ONDIR != 0 || object == Object::Special || !policy::persist::starts_by_itself_on_linux(path) || policy::tamper::is_guard_linux(path.as_bytes()) || INSTALLED.contains(&path) {
        return None;
    }
    Some(match object {
        _ if mask & FAN_MOVED_TO != 0 => model::EventKind::AuthRename,
        Object::Link | Object::LinkedFile => model::EventKind::AuthLink,
        _ => model::EventKind::AuthCreate,
    })
}

/// Whether a link the user's service manager made at a unit's place names
/// something of the developer's own: a file of root's, as the units
/// packages install are, or one at a unit's place itself that is not held
/// (a session may write none: R-013 refuses it), or one the start's walk or
/// a note found, `known`, at such a place.
pub fn managers_link_is_own(uid: u32, target: Option<&str>, known: Option<&Place>, held: bool) -> bool {
    !held && (uid == 0 || known.is_some_and(|p| p.direct && is_unit(&p.path)) || target.is_some_and(is_unit))
}

/// The file systems whose files are a developer's own, marked wherever
/// they are mounted: local disks' types, and not what the kernel makes (`proc`,
/// `sysfs`, `tmpfs` and the like), a network's, or a read-only image's
/// (`squashfs`, as snaps are).
pub const LOCAL_FS: [&str; 13] = ["ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "zfs", "jfs", "reiserfs", "vfat", "exfat", "ntfs3", "bcachefs"];

/// Each mount `/proc/self/mountinfo`'s text gives (`proc_pid_mountinfo(5)`):
/// its identifier, its mount point with the kernel's octal escapes undone,
/// and its file system's type.
pub fn mounts(text: &str) -> Vec<(u64, String, String)> {
    let unescape = |s: &str| {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            let octal = b.get(i + 1..i + 4).filter(|o| b[i] == b'\\' && o.iter().all(|c| (b'0'..=b'7').contains(c)));
            match octal {
                Some(o) => {
                    out.push(o.iter().fold(0u8, |n, c| n.wrapping_mul(8).wrapping_add(c - b'0')));
                    i += 4;
                }
                None => {
                    out.push(b[i]);
                    i += 1;
                }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(' ').collect();
            let id = f.first()?.parse().ok()?;
            let point = f.get(4)?;
            let dash = f.iter().position(|x| *x == "-")?;
            Some((id, unescape(point), (*f.get(dash + 1)?).to_owned()))
        })
        .collect()
}

/// The mount points of the local file systems [`mounts`] gives, each once.
pub fn local_mount_points(text: &str) -> Vec<String> {
    let mut out: Vec<String> = mounts(text).into_iter().filter(|(_, _, fs)| LOCAL_FS.contains(&fs.as_str())).map(|(_, p, _)| p).collect();
    out.dedup();
    out
}

#[cfg(target_os = "linux")]
mod group {
    use std::ffi::{CString, OsString};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;

    /// Two events and a cut one, as the kernel lays them out: a file opened,
    /// and one the kernel could not open.
    #[test]
    fn events_by_descriptor_give_the_mask_the_process_and_the_descriptor() {
        let event = |mask: u64, fd: i32, pid: i32| {
            let mut b = 24u32.to_ne_bytes().to_vec();
            b.extend([3, 0, 24, 0]);
            b.extend(mask.to_ne_bytes());
            b.extend(fd.to_ne_bytes());
            b.extend(pid.to_ne_bytes());
            b
        };
        let mut buf = event(super::FAN_MODIFY, 9, 500);
        buf.extend(event(super::FAN_OPEN, -13, 501));
        let whole = [(super::FAN_MODIFY, 500, 9), (super::FAN_OPEN, 501, -13)];
        assert_eq!(super::parse_by_descriptor(&buf), whole);
        buf.extend(&event(super::FAN_OPEN, 4, 502)[..20]);
        assert_eq!(super::parse_by_descriptor(&buf), whole, "a cut event is left out");
        let mut short = event(super::FAN_OPEN, 4, 502);
        short[0..4].copy_from_slice(&8u32.to_ne_bytes());
        assert!(super::parse_by_descriptor(&short).is_empty(), "a length below the header's");
        assert!(super::parse_by_descriptor(&[]).is_empty());
    }

    use super::{FAN_CREATE, FAN_DELETE, FAN_MOVED_FROM, FAN_MOVED_TO, FAN_ONDIR, Fid, Found, Ident, Note, Object, REMOVING, parse};

    fn owned(raw: libc::c_int) -> io::Result<OwnedFd> {
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a descriptor a system call just returned, owned here alone.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    fn stat(fd: RawFd) -> Option<libc::stat> {
        // SAFETY: fstat into a zeroed struct this function owns.
        unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            (libc::fstat(fd, &mut st) == 0).then_some(st)
        }
    }

    fn stat_at(dir: RawFd, name: &CString) -> Option<libc::stat> {
        // SAFETY: fstatat of a name in a folder by its descriptor, following
        // no link, into a zeroed struct this function owns.
        unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            (libc::fstatat(dir, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) == 0).then_some(st)
        }
    }

    /// The handle of the file `fd` opened, with its file system's
    /// identifier: what names that file and no other given its inode's
    /// number later, since the handle holds the inode's generation. None if
    /// it cannot be read. It works for a file removed while open.
    pub fn handle_of(fd: RawFd) -> Option<Fid> {
        // SAFETY: fstatfs into a zeroed struct this function owns.
        let fsid: [u8; 8] = unsafe {
            let mut st: libc::statfs = std::mem::zeroed();
            if libc::fstatfs(fd, &mut st) != 0 {
                return None;
            }
            std::ptr::read_unaligned((&st.f_fsid as *const libc::fsid_t).cast::<[u8; 8]>())
        };
        handle_at(fd, &CString::default(), fsid)
    }

    /// The identity of the file `fd` opened ([`Ident`]): its handle, which
    /// a file system may not give (`name_to_handle_at(2)`, EOPNOTSUPP), and
    /// its birth time, which `statx(2)` gives where the file system keeps
    /// one.
    pub fn ident_of(fd: RawFd) -> Ident {
        Ident { handle: handle_of(fd), born: born_at(fd, c"", libc::AT_EMPTY_PATH) }
    }

    /// The birth time of `name` in the folder `dir`, or of `dir` itself with
    /// an empty name and `AT_EMPTY_PATH`, following no link, where the file
    /// system keeps one (`statx(2)`, `STATX_BTIME` in `stx_mask`).
    fn born_at(dir: RawFd, name: &std::ffi::CStr, flags: libc::c_int) -> Option<(i64, u32)> {
        // SAFETY: statx by a descriptor and a NUL-terminated name into a
        // zeroed struct this function owns.
        unsafe {
            let mut st: libc::statx = std::mem::zeroed();
            (libc::statx(dir, name.as_ptr(), flags | libc::AT_SYMLINK_NOFOLLOW, libc::STATX_BTIME, &mut st) == 0 && st.stx_mask & libc::STATX_BTIME != 0)
                .then_some((st.stx_btime.tv_sec, st.stx_btime.tv_nsec))
        }
    }

    /// The identity of the file at `path`, following a link there or not,
    /// opened as O_PATH, which raises no permission event.
    pub fn ident_at(path: &str, follow: bool) -> Ident {
        let Ok(c) = CString::new(path) else { return Ident::UNKNOWN };
        let flags = libc::O_PATH | libc::O_CLOEXEC | if follow { 0 } else { libc::O_NOFOLLOW };
        // SAFETY: a system call that returns a new descriptor or -1.
        match owned(unsafe { libc::open(c.as_ptr(), flags) }) {
            Ok(fd) => ident_of(fd.as_raw_fd()),
            Err(_) => Ident::UNKNOWN,
        }
    }

    /// The identity of the file at `path`, following a link, if it is still
    /// the file at `key`; else not to be told, as when it was replaced since
    /// `key` was read.
    pub fn ident_at_key(path: &str, key: (u64, u64)) -> Ident {
        let Ok(c) = CString::new(path) else { return Ident::UNKNOWN };
        // SAFETY: a system call that returns a new descriptor or -1.
        let Ok(fd) = owned(unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) }) else { return Ident::UNKNOWN };
        match stat(fd.as_raw_fd()) {
            Some(st) if (st.st_dev, st.st_ino) == key => ident_of(fd.as_raw_fd()),
            _ => Ident::UNKNOWN,
        }
    }

    /// The handle of the file `name` in the folder `dir`, following no link.
    fn handle_at(dir: RawFd, name: &CString, fsid: [u8; 8]) -> Option<Fid> {
        const MAX: usize = libc::MAX_HANDLE_SZ as usize;
        let mut buf = vec![0u32; 2 + MAX / 4];
        buf[0] = MAX as u32;
        let mut mount_id: libc::c_int = 0;
        // SAFETY: the buffer is a `struct file_handle` with room for
        // MAX_HANDLE_SZ bytes, as its first field says, aligned for it.
        // An empty name is the descriptor's own file.
        let flags = if name.as_bytes().is_empty() { libc::AT_EMPTY_PATH } else { 0 };
        let r = unsafe { libc::name_to_handle_at(dir, name.as_ptr(), buf.as_mut_ptr().cast(), &mut mount_id, flags) };
        if r != 0 {
            return None;
        }
        let n = (buf[0] as usize).min(MAX);
        // SAFETY: the kernel wrote `n` bytes of handle after the two fields.
        let handle = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>().add(8), n) }.to_vec();
        Some(Fid { fsid, kind: buf[1] as i32, handle })
    }

    /// A group of its own for the uses of the volumes R-036 tells: a write, the
    /// end of one and an open on each file system marked, by file handle, of
    /// the notification class, apart from the group of R-013's renames and
    /// links and the permission group. Its queue is the kernel's bounded one,
    /// which drops what it has no room for and says so with an overflow event,
    /// so a busy volume costs R-013 and the permission worker a bounded part
    /// of a drain and no more: told only, a use dropped is a use not told.
    pub struct VolumeGroup {
        fd: OwnedFd,
    }

    impl VolumeGroup {
        pub fn new() -> io::Result<VolumeGroup> {
            let flags = libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK | libc::FAN_REPORT_FID;
            let event_flags = (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as libc::c_uint;
            // SAFETY: a system call that returns a new descriptor or -1.
            let fd = owned(unsafe { libc::fanotify_init(flags, event_flags) })?;
            Ok(VolumeGroup { fd })
        }

        /// Its descriptor, which the daemon's end lets go first
        /// (`watchdog::Ending`).
        pub fn raw_fd(&self) -> RawFd {
            self.fd.as_raw_fd()
        }

        /// Mark the file system the folder `fd` is on for a session's use of
        /// a volume, through the descriptor, which the caller opened and
        /// checked to be the mount it means (an `O_PATH` one, which
        /// `fanotify_mark(2)` takes as the folder a path is looked up from,
        /// so the path is `.`). No path is named, so none that leads
        /// elsewhere now is marked, and the descriptor is the caller's, to
        /// close when its attempt ends, so that the volume can then be
        /// unmounted. The kernel drops the mark with the file system, so none
        /// is ever taken off.
        pub fn mark_fd(&self, fd: RawFd) -> io::Result<()> {
            // SAFETY: a system call on this group with a descriptor the
            // caller holds open and a NUL-terminated path.
            let r = unsafe { libc::fanotify_mark(self.fd.as_raw_fd(), libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM, super::VOLUME_MASK, fd, c".".as_ptr()) };
            if r < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        /// The notifications waiting; none if none is, and an end of file
        /// where the descriptor has been given up.
        pub fn read(&self, buf: &mut [u8]) -> io::Result<Vec<Note>> {
            loop {
                // SAFETY: reads into a buffer the caller owns.
                let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 {
                    let e = io::Error::last_os_error();
                    match e.kind() {
                        io::ErrorKind::Interrupted => continue,
                        io::ErrorKind::WouldBlock => return Ok(Vec::new()),
                        _ => return Err(e),
                    }
                }
                if n == 0 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                return Ok(parse(&buf[..n as usize]));
            }
        }
    }

    /// A group for one share whose file system gives no identifier, as NFS
    /// does not, which the kernel refuses to mark in a group that reports by
    /// handle. This one reports by descriptor: the kernel opens each file
    /// used again as the event is read, so a read waits where the share's
    /// server does not answer, and each share has a group and a thread of its
    /// own.
    pub struct ShareGroup {
        fd: OwnedFd,
        fsid: [u8; 8],
    }

    impl ShareGroup {
        /// The group, with the file system the folder `folder` is on marked,
        /// its uses reported as those of `fsid`.
        pub fn new(folder: RawFd, fsid: [u8; 8]) -> io::Result<ShareGroup> {
            // From Linux 6.13, an event whose file the kernel could not open
            // is given with its process all the same.
            const FAN_REPORT_FD_ERROR: libc::c_uint = 0x2000;
            let flags = libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK;
            let event_flags = (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC | libc::O_NONBLOCK) as libc::c_uint;
            // SAFETY: a system call that returns a new descriptor or -1.
            let fd = match owned(unsafe { libc::fanotify_init(flags | FAN_REPORT_FD_ERROR, event_flags) }) {
                Ok(fd) => fd,
                // SAFETY: as above.
                Err(_) => owned(unsafe { libc::fanotify_init(flags, event_flags) })?,
            };
            // SAFETY: as `VolumeGroup::mark_fd`.
            let r = unsafe { libc::fanotify_mark(fd.as_raw_fd(), libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM, super::VOLUME_MASK, folder, c".".as_ptr()) };
            if r < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(ShareGroup { fd, fsid })
        }

        /// Wait for a use, at most `within`.
        pub fn wait(&self, within: std::time::Duration) {
            let mut p = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: waits on one descriptor this group holds.
            unsafe { libc::poll(&mut p, 1, within.as_millis() as libc::c_int) };
        }

        /// Whether its mark stands: the kernel drops it when the share is
        /// unmounted.
        pub fn stands(&self) -> bool {
            std::fs::read_to_string(format!("/proc/self/fdinfo/{}", self.fd.as_raw_fd())).is_ok_and(|t| t.lines().any(|l| l.starts_with("fanotify sdev:")))
        }

        /// The next few notifications, each file closed at once; none if none
        /// is. No more, since a file held open is one NFS keeps under another
        /// name when it is deleted, in a folder that then cannot be. A use
        /// whose file the kernel could not open is passed over
        /// where the kernel gives no process for it.
        pub fn read(&self, buf: &mut [u8]) -> io::Result<Vec<Note>> {
            const FEW: usize = 8 * 24;
            // SAFETY: reads into a buffer the caller owns.
            let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len().min(FEW)) };
            if n < 0 {
                return Ok(Vec::new());
            }
            let events = super::parse_by_descriptor(&buf[..n as usize]);
            Ok(events
                .into_iter()
                .map(|(mask, pid, fd)| {
                    if fd >= 0 {
                        // SAFETY: the kernel gave this descriptor with the event, and nothing else holds it.
                        drop(unsafe { OwnedFd::from_raw_fd(fd) });
                    }
                    Note { mask, pid, dir: None, name: None, child: Some(Fid { fsid: self.fsid, kind: 0, handle: Vec::new() }) }
                })
                .collect())
        }
    }

    /// A group of fanotify's notification class that reports renames and
    /// links on the file systems it marks by file handle, and a descriptor
    /// of each such file system, by its identifier, to open handles by.
    pub struct NotifyGroup {
        fd: OwnedFd,
        mounts: Vec<([u8; 8], OwnedFd)>,
        /// Whether the marks made from now ask for removals too (R-044).
        deletes: bool,
        /// The file systems whose mark the kernel took only without them.
        no_deletes: Vec<String>,
    }

    impl NotifyGroup {
        pub fn new() -> io::Result<NotifyGroup> {
            let flags = libc::FAN_CLASS_NOTIF
                | libc::FAN_CLOEXEC
                | libc::FAN_NONBLOCK
                | libc::FAN_UNLIMITED_QUEUE
                | libc::FAN_UNLIMITED_MARKS
                | libc::FAN_REPORT_DFID_NAME_TARGET;
            let event_flags = (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as libc::c_uint;
            // SAFETY: a system call that returns a new descriptor or -1.
            let fd = owned(unsafe { libc::fanotify_init(flags, event_flags) })?;
            Ok(NotifyGroup { fd, mounts: Vec::new(), deletes: false, no_deletes: Vec::new() })
        }

        /// Whether the marks made from now on ask for removals from a
        /// folder too, which R-044 tells; off, the mask is as it was.
        pub fn report_deletes(&mut self, on: bool) {
            self.deletes = on;
        }

        /// The file systems on which the kernel refused to report removals,
        /// marked without them: a removal there is not told.
        pub fn no_deletes(&self) -> &[String] {
            &self.no_deletes
        }

        /// Its descriptor, which the daemon's end lets go first
        /// (`watchdog::Ending`).
        pub fn raw_fd(&self) -> RawFd {
            self.fd.as_raw_fd()
        }

        /// Renames into, and links made in, any folder of the file system
        /// that holds `path`, folders among them, and renames from one. The
        /// folder is kept open to open handles by, read-only and not as
        /// O_PATH, since
        /// `open_by_handle_at` takes its mount descriptor with `fdget`,
        /// which refuses an O_PATH file (`get_vfsmount_from_fd` in
        /// `fs/fhandle.c`, `__fdget` in `fs/file.c`, Linux 6.8). It is to be
        /// called before any permission mark is placed; a folder's open is
        /// reported only to a mark that asks for `FAN_ONDIR` in any case.
        pub fn mark_filesystem(&mut self, path: &str) -> io::Result<()> {
            let c = CString::new(path).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            // SAFETY: a system call that returns a new descriptor or -1.
            let dir = owned(unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) })?;
            // SAFETY: fstatfs into a zeroed struct this function owns.
            let st = unsafe {
                let mut st: libc::statfs = std::mem::zeroed();
                if libc::fstatfs(dir.as_raw_fd(), &mut st) != 0 {
                    return Err(io::Error::last_os_error());
                }
                st
            };
            // SAFETY: `f_fsid` is two ints, eight bytes, read as they lie.
            let fsid: [u8; 8] = unsafe { std::ptr::read_unaligned((&st.f_fsid as *const libc::fsid_t).cast::<[u8; 8]>()) };
            // A rename from a folder too, for R-022, R-044 and R-014.
            let mask = FAN_MOVED_TO | FAN_CREATE | FAN_MOVED_FROM | FAN_ONDIR;
            let mark = |mask: u64| {
                // SAFETY: a system call on this group with a NUL-terminated path.
                let r = unsafe { libc::fanotify_mark(self.fd.as_raw_fd(), libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM, mask, libc::AT_FDCWD, c.as_ptr()) };
                if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
            };
            // Removals too while R-044 asks; a file system whose mark the
            // kernel refuses for them alone is marked without, and said.
            match (self.deletes, mark(if self.deletes { mask | FAN_DELETE } else { mask })) {
                (true, Err(e)) if e.raw_os_error() == Some(libc::EINVAL) => {
                    mark(mask)?;
                    self.no_deletes.push(path.to_owned());
                }
                (_, r) => r?,
            }
            if !self.mounts.iter().any(|m| m.0 == fsid) {
                self.mounts.push((fsid, dir));
            }
            Ok(())
        }

        /// The notifications waiting; none if none is.
        pub fn read(&self, buf: &mut [u8]) -> io::Result<Vec<Note>> {
            loop {
                // SAFETY: reads into a buffer the caller owns.
                let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 {
                    let e = io::Error::last_os_error();
                    match e.kind() {
                        io::ErrorKind::Interrupted => continue,
                        io::ErrorKind::WouldBlock => return Ok(Vec::new()),
                        _ => return Err(e),
                    }
                }
                return Ok(parse(&buf[..n as usize]));
            }
        }

        /// What a handle names, opened as O_PATH, which raises no
        /// permission event and follows no link; None if its file system is
        /// not one this group marked.
        fn open_handle(&self, fid: &Fid, flags: libc::c_int) -> Option<io::Result<OwnedFd>> {
            let mount = self.mounts.iter().find(|m| m.0 == fid.fsid)?.1.as_raw_fd();
            let mut buf = vec![0u32; (8 + fid.handle.len()).div_ceil(4)];
            buf[0] = fid.handle.len() as u32;
            buf[1] = fid.kind as u32;
            // SAFETY: the handle's bytes go after the two fields, in a
            // buffer sized for them and aligned for `struct file_handle`.
            unsafe { std::ptr::copy_nonoverlapping(fid.handle.as_ptr(), buf.as_mut_ptr().cast::<u8>().add(8), fid.handle.len()) };
            // SAFETY: a system call with a well-formed handle buffer.
            Some(owned(unsafe { libc::open_by_handle_at(mount, buf.as_mut_ptr().cast(), flags | libc::O_PATH | libc::O_CLOEXEC) }))
        }

        fn open(&self, fid: &Fid, flags: libc::c_int) -> Option<OwnedFd> {
            self.open_handle(fid, flags)?.ok()
        }

        /// Where the file a held handle names is now: gone only when the
        /// kernel says the handle names no file (ESTALE, `open_by_handle_at(2)`).
        pub fn find(&self, fid: &Fid) -> Found {
            match self.open_handle(fid, 0) {
                Some(Ok(fd)) => stat(fd.as_raw_fd()).map_or(Found::Unknown, |st| Found::At((st.st_dev, st.st_ino))),
                Some(Err(e)) if e.raw_os_error() == Some(libc::ESTALE) => Found::Gone,
                _ => Found::Unknown,
            }
        }

        /// The path of what a handle names now, from `/proc`.
        pub fn path(&self, fid: &Fid) -> Option<OsString> {
            let fd = self.open(fid, 0)?;
            std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).ok().map(std::path::PathBuf::into_os_string)
        }

        /// When the file a handle names was born, where its file system says.
        pub fn born(&self, fid: &Fid) -> Option<std::time::SystemTime> {
            crate::outside::bulk::born(self.open(fid, 0)?.as_raw_fd())
        }

        /// What a handle names, and its device and inode.
        pub fn object(&self, child: &Fid) -> (Object, Option<(u64, u64)>) {
            let Some(st) = self.open(child, 0).and_then(|fd| stat(fd.as_raw_fd())) else {
                return (Object::Gone, None);
            };
            let kind = match st.st_mode & libc::S_IFMT {
                libc::S_IFDIR => Object::Folder,
                libc::S_IFLNK => Object::Link,
                libc::S_IFREG if st.st_nlink > 1 => Object::LinkedFile,
                libc::S_IFREG if st.st_size == 0 => Object::Empty,
                libc::S_IFREG => Object::File,
                _ => Object::Special,
            };
            (kind, Some((st.st_dev, st.st_ino)))
        }

        /// Remove the entry `name` in the folder `dir` names, only if it is
        /// the file at `key`: moved first to a name of this daemon's own
        /// and checked there ([`move_checked`]), by the folder's
        /// descriptor, so no path is followed, as root removing only what
        /// the folder's owner could.
        pub fn unlink(&self, dir: &Fid, name: &[u8], key: (u64, u64)) -> io::Result<()> {
            static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let d = self.open(dir, libc::O_DIRECTORY).ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
            let c = CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            let n = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let aside = CString::new(format!("{REMOVING}{}-{n}", std::process::id())).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            move_checked(d.as_raw_fd(), &c, &aside, key)?;
            // SAFETY: unlinkat of this daemon's own name in a folder by its
            // descriptor; a folder is removed only if empty.
            let flags = if stat_at(d.as_raw_fd(), &aside).is_some_and(|st| st.st_mode & libc::S_IFMT == libc::S_IFDIR) { libc::AT_REMOVEDIR } else { 0 };
            if unsafe { libc::unlinkat(d.as_raw_fd(), aside.as_ptr(), flags) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        /// Move the entry `name` in the folder `dir` names, only if it is
        /// the file at `key`, aside in the same folder to `NAME.guard-held`,
        /// or that with a number, a name nothing that reads a place runs. Gives
        /// the new name.
        pub fn move_aside(&self, dir: &Fid, name: &[u8], key: (u64, u64)) -> io::Result<Vec<u8>> {
            let d = self.open(dir, libc::O_DIRECTORY).ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
            move_aside_in(d.as_raw_fd(), name, key)
        }

        /// Whether this group marked the file system `fsid` names.
        pub fn marked(&self, fsid: &[u8; 8]) -> bool {
            self.mounts.iter().any(|m| &m.0 == fsid)
        }

        /// What the symbolic link or hard link `name` in the folder `dir`
        /// names, following every link: its device and inode, its owner,
        /// and its path now. None if it cannot be read.
        pub fn link_target(&self, dir: &Fid, name: &[u8]) -> Option<LinkTarget> {
            let d = self.open(dir, libc::O_DIRECTORY)?;
            let c = CString::new(name).ok()?;
            // SAFETY: an O_PATH open by a folder's descriptor, following
            // links, which raises no permission event.
            let t = owned(unsafe { libc::openat(d.as_raw_fd(), c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) }).ok()?;
            let st = stat(t.as_raw_fd())?;
            let path = std::fs::read_link(format!("/proc/self/fd/{}", t.as_raw_fd())).ok().map(|p| p.to_string_lossy().into_owned());
            Some(LinkTarget { key: (st.st_dev, st.st_ino), uid: st.st_uid, path, fid: handle_of(t.as_raw_fd()), ident: ident_of(t.as_raw_fd()) })
        }

        /// The folder the symbolic link `name` in the folder `dir` leads to,
        /// if it is there, on the same mount, with no other link on the way.
        /// Never asked of another mount, which may not answer.
        pub fn leads(&self, dir: &Fid, name: &[u8]) -> Option<String> {
            const NO_XDEV_MAGICLINKS_SYMLINKS: u64 = 0x01 | 0x02 | 0x04;
            let d = self.open(dir, libc::O_DIRECTORY)?;
            let at = std::fs::read_link(format!("/proc/self/fd/{}", d.as_raw_fd())).ok()?;
            let name = CString::new(name).ok()?;
            let mut text = vec![0u8; libc::PATH_MAX as usize];
            // SAFETY: a buffer of the length given, and a name that ends.
            let len = unsafe { libc::readlinkat(d.as_raw_fd(), name.as_ptr(), text.as_mut_ptr().cast(), text.len()) };
            text.truncate(usize::try_from(len).ok()?);
            let (to, way) = super::leads_to(at.to_str()?, std::str::from_utf8(&text).ok()?)?;
            let way = CString::new(way).ok()?;
            // `struct open_how`: flags, mode, resolve.
            let how = [(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64, 0, NO_XDEV_MAGICLINKS_SYMLINKS];
            // SAFETY: openat2(2) with a `struct open_how` of the size given.
            let fd = unsafe { libc::syscall(libc::SYS_openat2, d.as_raw_fd(), way.as_ptr(), how.as_ptr(), std::mem::size_of_val(&how)) };
            let fd = owned(libc::c_int::try_from(fd).ok()?).ok()?;
            let there = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).ok()?;
            (there.to_str() == Some(to.as_str())).then_some(to)
        }

        /// The path of the file `fd` opened, as this daemon's own mount of
        /// its file system names it: through the file's handle, so a file
        /// opened through a mount in another namespace, as a session's bind
        /// of a home elsewhere, is judged where it is. None if its file system
        /// is not one this group marked.
        pub fn real_path(&self, fd: RawFd) -> Option<OsString> {
            self.path(&handle_of(fd)?)
        }

        /// The handle of what `child` names now, as `name_to_handle_at(2)`
        /// gives it, the form [`handle_of`] gives an opened file's.
        pub fn handle(&self, child: &Fid) -> Option<Fid> {
            let fd = self.open(child, 0)?;
            handle_at(fd.as_raw_fd(), &CString::default(), child.fsid)
        }

        /// The identity of what `child` names now ([`ident_of`]).
        pub fn ident(&self, child: &Fid) -> Ident {
            self.open(child, 0).map_or(Ident::UNKNOWN, |fd| ident_of(fd.as_raw_fd()))
        }

        /// Walk the folder `dir` names, put at `path`, breadth first, by
        /// descriptors alone, following no link: going into each folder
        /// `descend` names, and giving `on` each other entry `is_place`
        /// names, at most `budget` entries looked at. False if the budget ran
        /// out first.
        pub fn walk_put(&self, dir: &Fid, path: &str, budget: usize, descend: &dyn Fn(&str) -> bool, is_place: &dyn Fn(&str) -> bool, on: &mut dyn FnMut(PutEntry<'_>)) -> bool {
            let Some(top) = self.open(dir, libc::O_DIRECTORY) else {
                return true;
            };
            let mut todo = std::collections::VecDeque::from([(top, path.to_owned(), 0usize)]);
            let mut visited = 0;
            while let Some((d, at, depth)) = todo.pop_front() {
                // The folder itself, through its descriptor: no path.
                let Ok(entries) = std::fs::read_dir(format!("/proc/self/fd/{}", d.as_raw_fd())) else {
                    continue;
                };
                for e in entries.flatten() {
                    if visited >= budget {
                        return false;
                    }
                    visited += 1;
                    let name = e.file_name();
                    let Ok(c) = CString::new(name.as_bytes()) else { continue };
                    let Some(st) = stat_at(d.as_raw_fd(), &c) else { continue };
                    let sub = format!("{at}/{}", name.to_string_lossy());
                    let kind = st.st_mode & libc::S_IFMT;
                    if kind == libc::S_IFDIR {
                        if depth < 64 && descend(&sub) {
                            // SAFETY: an O_PATH open of a folder by its parent's
                            // descriptor, following no link.
                            let fd = unsafe { libc::openat(d.as_raw_fd(), c.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
                            if let Ok(fd) = owned(fd) {
                                todo.push_back((fd, sub, depth + 1));
                            }
                        }
                        continue;
                    }
                    if !is_place(&sub) {
                        continue;
                    }
                    // A link, FIFO, socket or device is removed; a file held.
                    let link = kind != libc::S_IFREG;
                    let handle = handle_at(d.as_raw_fd(), &c, dir.fsid);
                    let ident = Ident { handle: handle.clone(), born: born_at(d.as_raw_fd(), &c, 0) };
                    let fid = if link { None } else { handle };
                    on(PutEntry { dir: d.as_raw_fd(), name: &c, path: sub, key: (st.st_dev, st.st_ino), link, fid, ident });
                }
            }
            true
        }

        /// Remove the symbolic link `name` in the folder `d`, a descriptor
        /// [`NotifyGroup::walk_put`] gave, only if it is the one at `key`.
        pub fn unlink_in(d: RawFd, name: &CString, key: (u64, u64)) -> io::Result<()> {
            let aside = CString::new(format!("{REMOVING}{}-walk", std::process::id())).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            move_checked(d, name, &aside, key)?;
            // SAFETY: unlinkat of this daemon's own name by the folder's descriptor.
            if unsafe { libc::unlinkat(d, aside.as_ptr(), 0) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    /// Rename the entry `from` in the folder `d` to `to`, replacing
    /// nothing, and check that what moved is still the file at `key`: one
    /// swapped in meanwhile is put back, so root never acts on an entry it
    /// did not mean to.
    fn move_checked(d: RawFd, from: &CString, to: &CString, key: (u64, u64)) -> io::Result<()> {
        // SAFETY: renameat2 of two names in one folder by its descriptor.
        if unsafe { libc::renameat2(d, from.as_ptr(), d, to.as_ptr(), libc::RENAME_NOREPLACE) } != 0 {
            return Err(io::Error::last_os_error());
        }
        match stat_at(d, to) {
            Some(st) if (st.st_dev, st.st_ino) == key => Ok(()),
            _ => {
                // SAFETY: as above, back again.
                unsafe { libc::renameat2(d, to.as_ptr(), d, from.as_ptr(), libc::RENAME_NOREPLACE) };
                Err(io::Error::other("the entry was replaced since"))
            }
        }
    }

    /// Move the entry `name` in the folder `d` aside, as
    /// [`NotifyGroup::move_aside`] does.
    pub fn move_aside_in(d: RawFd, name: &[u8], key: (u64, u64)) -> io::Result<Vec<u8>> {
        let c = CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        for n in 0..100 {
            let mut to = name.to_vec();
            to.extend_from_slice(b".guard-held");
            if n > 0 {
                to.extend_from_slice(format!("-{n}").as_bytes());
            }
            let t = CString::new(to.clone()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            match move_checked(d, &c, &t, key) {
                Ok(()) => return Ok(to),
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::from(io::ErrorKind::AlreadyExists))
    }

    /// What a link names ([`NotifyGroup::link_target`]).
    pub struct LinkTarget {
        pub key: (u64, u64),
        pub uid: u32,
        pub path: Option<String>,
        /// Its handle ([`handle_of`]), if it could be read, and its identity.
        pub fid: Option<Fid>,
        pub ident: Ident,
    }

    /// An entry of a folder put in place, as [`NotifyGroup::walk_put`] gives it.
    pub struct PutEntry<'a> {
        /// Its folder's descriptor, open while `on` runs.
        pub dir: RawFd,
        pub name: &'a CString,
        pub path: String,
        pub key: (u64, u64),
        /// A symbolic link, FIFO, socket or device, removed rather than held,
        /// which has no handle here.
        pub link: bool,
        pub fid: Option<Fid>,
        /// Its identity, a link's own included ([`super::Ident`]).
        pub ident: Ident,
    }

    /// The mount the file `fd` opened is on, by its identifier
    /// (`statx(2)`, `STATX_MNT_ID`, since Linux 5.8).
    pub fn mount_id(fd: RawFd) -> Option<u64> {
        // SAFETY: statx of the descriptor itself into a zeroed struct.
        unsafe {
            let mut st: libc::statx = std::mem::zeroed();
            let empty = c"";
            (libc::statx(fd, empty.as_ptr(), libc::AT_EMPTY_PATH, libc::STATX_MNT_ID, &mut st) == 0 && st.stx_mask & libc::STATX_MNT_ID != 0)
                .then_some(st.stx_mnt_id)
        }
    }
}

/// Read the notifications left unread at a drain's bound before an open
/// of a place is decided, so that a hold they make is known to it: `read` reads
/// one batch of them, and no process event, and says whether any are still
/// left; it is called while some are and `more_time` says the open may still
/// wait. Process events are not read: those made before the open were applied
/// before it is decided, and none made after it may be, so a writer that
/// started after the open is kept for the next drain. Gives whether any are
/// still left.
pub fn catch_up(mut left: bool, mut read: impl FnMut() -> bool, mut more_time: impl FnMut() -> bool) -> bool {
    while left && more_time() {
        left = read();
    }
    left
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record of `kind` with `fsid`, a handle of `htype` and `bytes`, and a
    /// name, padded to four bytes as the kernel pads it.
    fn info(kind: u8, fsid: [u8; 8], htype: i32, bytes: &[u8], name: Option<&[u8]>) -> Vec<u8> {
        let mut body = fsid.to_vec();
        body.extend_from_slice(&(bytes.len() as u32).to_ne_bytes());
        body.extend_from_slice(&htype.to_ne_bytes());
        body.extend_from_slice(bytes);
        if let Some(n) = name {
            body.extend_from_slice(n);
            body.push(0);
        }
        while !(body.len() + 4).is_multiple_of(4) {
            body.push(0);
        }
        let mut r = vec![kind, 0];
        r.extend_from_slice(&((body.len() + 4) as u16).to_ne_bytes());
        r.extend(body);
        r
    }

    fn event(mask: u64, pid: i32, records: &[Vec<u8>]) -> Vec<u8> {
        let len = METADATA_LEN + records.iter().map(Vec::len).sum::<usize>();
        let mut b = (len as u32).to_ne_bytes().to_vec();
        b.push(METADATA_VERSION);
        b.push(0);
        b.extend_from_slice(&(METADATA_LEN as u16).to_ne_bytes());
        b.extend_from_slice(&mask.to_ne_bytes());
        b.extend_from_slice(&(-1i32).to_ne_bytes());
        b.extend_from_slice(&pid.to_ne_bytes());
        for r in records {
            b.extend_from_slice(r);
        }
        b
    }

    const FS: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    fn fid(bytes: &[u8]) -> Fid {
        Fid { fsid: FS, kind: 1, handle: bytes.to_vec() }
    }

    /// The fail-closed path's view of the files the worker knows by their
    /// files: each by device and inode with its handle, so another file given
    /// the number later is not known; one whose handle could not be read known
    /// by its number, failing closed; one view, which the worker keeps current
    /// as it learns and forgets.
    #[test]
    fn the_late_path_knows_the_files_known_by_their_files() {
        let mut k = Known::with_limits(4, 4);
        let id = |h: u8| Ident { handle: Some(fid(&[h; 8])), born: None };
        let view = k.view();
        assert!(k.pin((3, 30), id(1), "/home/dev/.pgpass", true));
        k.place((3, 31), id(2), "/home/dev/work/app/.env");
        assert!(view.knows(Some((3, 30)), || Some(fid(&[1; 8]))), "by its number and handle, in the view taken before");
        assert!(!view.knows(Some((3, 30)), || Some(fid(&[9; 8]))), "another file given its number");
        assert!(view.knows(Some((3, 31)), || None), "a handle that cannot be read now: known, failing closed");
        assert!(!view.knows(Some((3, 32)), || None) && !view.knows(None, || None));
        let never = || -> Option<Fid> { panic!("the opened file's handle was asked for a number not known") };
        assert!(!view.knows(Some((3, 99)), never));
        k.forget((3, 30));
        assert!(!view.knows(Some((3, 30)), || Some(fid(&[1; 8]))), "forgotten");
        k.place((3, 33), Ident { handle: None, born: None }, "/home/dev/.netrc");
        assert!(view.knows(Some((3, 33)), || Some(fid(&[5; 8]))), "learnt with no handle: known by its number");
        assert!(k.repin((3, 34), id(4), "/home/dev/.netrc"));
        assert_eq!(view.keys(), k.rebuilt());
    }

    /// The view is the known files' own, after any order of pins, repins,
    /// files learnt past the learnt budget, handles changed and files
    /// forgotten: equal at each step to one made afresh, so keeping it entry by
    /// entry loses and keeps nothing a rebuild would not.
    #[test]
    fn the_late_paths_view_is_kept_entry_by_entry_and_stays_whole() {
        let mut k = Known::with_limits(5, 7);
        let view = k.view();
        let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        for step in 0..4000 {
            let key = (3, 100 + next(24));
            let handle = match next(3) {
                0 => None,
                h => Some(fid(&[h as u8; 8])),
            };
            let ident = Ident { handle, born: Some((7, 0)) };
            let path = format!("/home/dev/p{}", next(6));
            match next(5) {
                0 => {
                    k.pin(key, ident, &path, next(2) == 0);
                }
                1 => {
                    k.repin(key, ident, &path);
                }
                2 => k.place(key, ident, &path),
                3 => {
                    let _ = k.place_of(key, || ident);
                }
                _ => k.forget(key),
            }
            assert_eq!(view.keys(), k.rebuilt(), "step {step}");
        }
        assert!(k.len() > 0 && k.len() <= 12);
    }

    /// The cost of a teaching open: with the learnt table full, each file
    /// learnt changes the view by a few entries, not a copy of the table, so a
    /// thousand cost far less than one rebuild. Measured on the host in a debug
    /// build; the bound leaves room.
    #[test]
    fn a_file_learnt_with_the_table_full_costs_no_rebuild() {
        let mut k = Known::with_limits(4, KNOWN);
        for n in 0..KNOWN as u64 {
            k.place((3, n), Ident { handle: Some(fid(&n.to_le_bytes())), born: None }, "/home/dev/work/.env");
        }
        assert_eq!(k.view().keys().len(), KNOWN);
        let t = crate::cputime::thread_time();
        let rebuilt = k.rebuilt();
        let rebuild = crate::cputime::thread_time() - t;
        assert_eq!(rebuilt.len(), KNOWN);
        let t = crate::cputime::thread_time();
        for n in 0..1000u64 {
            k.place((4, n), Ident { handle: Some(fid(&n.to_le_bytes())), born: None }, "/home/dev/work/.env");
        }
        let thousand = crate::cputime::thread_time() - t;
        eprintln!("one rebuild of {KNOWN} files {rebuild:?}; a thousand files learnt, the table full, {thousand:?}");
        assert!(thousand < rebuild, "a thousand learnt ({thousand:?}) cost less than one rebuild ({rebuild:?})");
        assert_eq!(k.view().keys().len(), KNOWN, "each learnt file evicting one");
    }

    /// An agent's program is its own only while it is known: a flood of
    /// other files, at the start or since, does not have it forgotten, and
    /// what is kept past the budget is bounded.
    #[test]
    fn an_agents_program_is_not_forgotten_for_other_files() {
        let id = |n: u64| Ident { handle: Some(fid(&n.to_le_bytes())), born: None };
        let program = "/home/dev/.vscode/extensions/anthropic.claude-code-2.1.0/resources/native-binary/claude";
        let build = "/home/dev/.local/share/claude/versions/2.1.0";
        let mut k = Known::with_limits(2, 2);
        assert!(k.pin((1, 1), id(1), "/home/dev/.bashrc", true) && k.pin((1, 2), id(2), "/home/dev/.zshrc", true));
        assert!(!k.pin((1, 3), id(3), "/home/dev/.profile", true), "the budget is spent");
        assert!(k.pin((1, 4), id(4), build, true));
        k.place((1, 5), id(5), program);
        for n in 10..20 {
            k.place((1, n), id(n), "/home/dev/.profile");
        }
        for (n, path) in [(4, build), (5, program)] {
            assert_eq!(k.place_of((1, n), || id(n)).map(|p| p.path.clone()).as_deref(), Some(path));
            assert!(k.view().knows(Some((1, n)), || Some(fid(&n.to_le_bytes()))));
        }
        // Another file of the package is learnt as any place is.
        k.place((1, 6), id(6), "/home/dev/.npm-global/lib/node_modules/@openai/codex/bin/codex.js");
        for n in 20..30 {
            k.place((1, n), id(n), "/home/dev/.profile");
        }
        assert!(k.place_of((1, 6), || id(6)).is_none());
        for n in 100..100 + 2 * PROGRAMS as u64 {
            k.place((2, n), id(n), program);
        }
        assert!(k.len() <= 2 + PROGRAMS + 2, "{}", k.len());
        k.forget((1, 5));
        assert!(!k.view().knows(Some((1, 5)), || Some(fid(&5u64.to_le_bytes()))), "held since: no longer known");
    }

    #[test]
    fn notifications_parse_with_the_folder_the_name_and_the_child() {
        let mut two = event(FAN_MOVED_TO, 300, &[info(INFO_DFID_NAME, FS, 1, &[9; 8], Some(b"x.desktop")), info(INFO_FID, FS, 1, &[7; 8], None)]);
        two.extend(event(FAN_CREATE | FAN_ONDIR, 301, &[info(INFO_DFID_NAME, FS, 1, &[9; 8], Some(b"\xffodd")), info(INFO_FID, FS, 1, &[6; 8], None)]));
        let notes = parse(&two);
        assert_eq!(
            notes,
            vec![
                Note { mask: FAN_MOVED_TO, pid: 300, dir: Some(fid(&[9; 8])), name: Some(b"x.desktop".to_vec()), child: Some(fid(&[7; 8])) },
                Note { mask: FAN_CREATE | FAN_ONDIR, pid: 301, dir: Some(fid(&[9; 8])), name: Some(b"\xffodd".to_vec()), child: Some(fid(&[6; 8])) },
            ]
        );
        // A folder's own record, and an unknown one passed over.
        let dfid = event(FAN_MOVED_TO, 5, &[info(INFO_DFID, FS, 1, &[9; 8], None), info(42, FS, 1, &[1], None)]);
        assert_eq!(parse(&dfid), vec![Note { mask: FAN_MOVED_TO, pid: 5, dir: Some(fid(&[9; 8])), name: None, child: None }]);
        // A short one, a foreign version and a record longer than its event
        // stop the read.
        let whole = event(FAN_MOVED_TO, 300, &[info(INFO_FID, FS, 1, &[7; 8], None)]);
        assert_eq!(parse(&whole[..whole.len() - 1]), vec![]);
        let mut old = whole.clone();
        old[4] = 2;
        assert_eq!(parse(&old), vec![]);
        let mut long = whole.clone();
        let at = METADATA_LEN + 2;
        long[at..at + 2].copy_from_slice(&200u16.to_ne_bytes());
        assert_eq!(parse(&long).first().map(|n| n.child.clone()), Some(None));
        // A handle longer than its record names nothing.
        let mut lying = whole;
        let at = METADATA_LEN + 4 + 8;
        lying[at..at + 4].copy_from_slice(&64u32.to_ne_bytes());
        assert_eq!(parse(&lying).first().map(|n| n.child.clone()), Some(None));
        assert_eq!(parse(&[]), vec![]);
    }

    fn refused() -> Decision {
        Decision { would: Verdict::Deny, rule: Some("R-013"), reason: "a startup, shell or settings file written from a script's session" }
    }

    fn told() -> Decision {
        Decision { would: Verdict::Log, rule: Some("R-013"), reason: "a program put on the PATH from an agent session" }
    }

    #[test]
    fn a_link_leads_where_its_text_says_where_no_other_link_is_needed() {
        let to = |dir: &str, text: &str| leads_to(dir, text);
        let some = |a: &str, b: &str| Some((a.to_owned(), b.to_owned()));
        assert_eq!(to("/home/dev/work/a", "../b/c"), some("/home/dev/work/b/c", "../b/c"));
        assert_eq!(to("/home/dev/work/a", "/home/dev/lib"), some("/home/dev/lib", "../../lib"));
        assert_eq!(to("/home/dev", "./x//y/"), some("/home/dev/x/y", "x/y"));
        assert_eq!(to("/home/dev", "/home/dev"), some("/home/dev", "."));
        assert_eq!(to("/home/dev", "/"), some("/", "../.."));
        for (dir, text) in [("/home/dev", ""), ("/home/dev", "x/../y"), ("/home", "../../y"), ("/home/dev", "/x/../y"), ("home", "y"), ("(unknown)", "/y")] {
            assert_eq!(to(dir, text), None, "{dir} {text}");
        }
    }

    /// The notice of removals R-044 asks for: the kernel's bit, read as a
    /// note that names its folder, its entry and the entry's file, and one
    /// R-013 acts on in no way, so that asking for it changes nothing else.
    #[test]
    fn a_delete_note_names_its_folder_and_entry_and_leaves_r013_alone() {
        assert_eq!(FAN_DELETE, 0x0000_0200);
        assert_eq!(REMOVALS, FAN_DELETE | FAN_MOVED_FROM | FAN_MOVED_TO);
        assert_eq!(REMOVALS & (FAN_CREATE | FAN_ONDIR), 0, "a creation is no removal");
        let del = event(FAN_DELETE, 77, &[info(INFO_DFID_NAME, FS, 1, &[9; 8], Some(b".bash_history")), info(INFO_FID, FS, 1, &[7; 8], None)]);
        assert_eq!(parse(&del), vec![Note { mask: FAN_DELETE, pid: 77, dir: Some(fid(&[9; 8])), name: Some(b".bash_history".to_vec()), child: Some(fid(&[7; 8])) }]);
        let none = Seen::default();
        for object in [Object::File, Object::Folder, Object::Link, Object::LinkedFile, Object::Empty, Object::Special, Object::Gone] {
            assert_eq!(act(FAN_DELETE, object, refused(), none), Act::Nothing, "{object:?}");
            assert_eq!(act(FAN_DELETE | FAN_ONDIR, object, told(), none), Act::Nothing, "{object:?}, a folder");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_delete_bit_and_the_removals_are_the_kernels() {
        assert_eq!(FAN_DELETE, libc::FAN_DELETE);
        assert_eq!((FAN_MOVED_FROM, FAN_MOVED_TO, FAN_CREATE), (libc::FAN_MOVED_FROM, libc::FAN_MOVED_TO, libc::FAN_CREATE));
    }

    #[test]
    fn a_refused_change_is_undone_where_nothing_is_lost_and_held_where_it_would_be() {
        let log = |reason| Decision { would: Verdict::Log, rule: Some("R-013"), reason };
        let none = Seen::default();
        let opened = Seen { opened: true, ..none };
        // A rename into place.
        assert_eq!(act(FAN_MOVED_TO, Object::File, refused(), none), Act::Hold(log(HELD)));
        assert_eq!(act(FAN_MOVED_TO | FAN_ONDIR, Object::Folder, refused(), none), Act::Hold(log(HELD_FOLDER)));
        assert_eq!(act(FAN_MOVED_TO, Object::Link, refused(), none), Act::Unlink(log(UNLINKED)));
        assert_eq!(act(FAN_MOVED_TO, Object::LinkedFile, refused(), none), Act::Unlink(log(UNLINKED)));
        assert_eq!(act(FAN_MOVED_TO, Object::Gone, refused(), none), Act::Tell(log(GONE)));
        // A link made in place.
        assert_eq!(act(FAN_CREATE, Object::Link, refused(), none), Act::Unlink(log(UNLINKED)));
        assert_eq!(act(FAN_CREATE, Object::LinkedFile, refused(), none), Act::Unlink(log(UNLINKED)));
        // A file created by an open this daemon decided was decided there;
        // an empty folder holds nothing.
        assert_eq!(act(FAN_CREATE, Object::File, refused(), opened), Act::Nothing);
        assert_eq!(act(FAN_CREATE, Object::File, told(), opened), Act::Nothing);
        assert_eq!(act(FAN_CREATE | FAN_ONDIR, Object::Folder, refused(), none), Act::Nothing);
        // Any other creation of a file in place is a link's or an anonymous
        // file's, and is held; an empty one, as a refused creating open leaves,
        // and a FIFO, socket or device, hold no data, so are removed, as macOS
        // leaves no file.
        assert_eq!(act(FAN_CREATE, Object::File, refused(), none), Act::Hold(log(HELD_LINKED)));
        assert_eq!(act(FAN_CREATE, Object::Empty, refused(), none), Act::Unlink(log(EMPTY_REMOVED)));
        assert_eq!(act(FAN_CREATE, Object::Empty, refused(), opened), Act::Nothing);
        assert_eq!(act(FAN_CREATE, Object::Empty, told(), none), Act::Tell(told()));
        assert_eq!(act(FAN_CREATE, Object::Special, refused(), none), Act::Unlink(log(SPECIAL_REMOVED)));
        assert_eq!(act(FAN_MOVED_TO, Object::Special, refused(), none), Act::Unlink(log(SPECIAL_REMOVED)));
        assert_eq!(act(FAN_MOVED_TO, Object::Empty, refused(), none), Act::Hold(log(HELD)));
        assert_eq!(act(FAN_MOVED_TO, Object::Empty, refused(), Seen { known: true, own: true, ..none }), Act::Tell(log(PUT_BACK)));
        // What macOS tells is told; what it allows, nothing.
        assert_eq!(act(FAN_MOVED_TO, Object::File, told(), none), Act::Tell(told()));
        assert_eq!(act(FAN_CREATE, Object::Link, told(), none), Act::Tell(told()));
        assert_eq!(act(FAN_CREATE, Object::File, told(), none), Act::Tell(told()));
        assert_eq!(act(FAN_MOVED_TO, Object::File, Decision::ALLOW, none), Act::Nothing);
        let silent = Decision { would: Verdict::Allow, rule: None, reason: "the agent's own state, written by the agent itself" };
        assert_eq!(act(FAN_MOVED_TO, Object::File, silent, none), Act::Nothing);
        // Any other notification.
        assert_eq!(act(0x8, Object::File, refused(), none), Act::Nothing);
    }

    /// R-038: a name like Guard's command put on the PATH is acted on as any
    /// refused put is, a file renamed into place held, a link and an empty file
    /// removed, and told where it is told, and each is recorded under R-038 and
    /// not R-013, whatever the act names its own by; R-013's own are recorded
    /// as they were.
    #[test]
    fn a_decision_of_r038s_is_acted_on_as_any_refused_put_and_recorded_under_its_own_rule() {
        let mine = |would| Decision { would, rule: Some(policy::lookalike::RULE), reason: "a file named like one of Guard's commands put in a folder on the PATH from a session" };
        let none = Seen::default();
        let opened = Seen { opened: true, ..none };
        for (mask, object, seen, want) in [
            (FAN_MOVED_TO, Object::File, none, "hold"),
            (FAN_MOVED_TO | FAN_ONDIR, Object::Folder, none, "hold"),
            (FAN_MOVED_TO, Object::Link, none, "unlink"),
            (FAN_MOVED_TO, Object::LinkedFile, none, "unlink"),
            (FAN_CREATE, Object::Link, none, "unlink"),
            (FAN_CREATE, Object::LinkedFile, none, "unlink"),
            (FAN_CREATE, Object::Empty, none, "unlink"),
            (FAN_CREATE, Object::File, none, "hold"),
            (FAN_CREATE, Object::Special, none, "unlink"),
            (FAN_MOVED_TO, Object::Gone, none, "tell"),
            (FAN_CREATE, Object::Empty, opened, "nothing"),
        ] {
            let got = act(mask, object, mine(Verdict::Deny), seen);
            let (label, decision) = match got {
                Act::Nothing => ("nothing", None),
                Act::Tell(t) => ("tell", Some(t)),
                Act::Hold(t) => ("hold", Some(t)),
                Act::Unlink(t) => ("unlink", Some(t)),
            };
            assert_eq!(label, want, "{mask:#x} {object:?}");
            if let Some(t) = decision {
                assert_eq!(under_rule(t, mine(Verdict::Deny)), Decision { rule: Some("R-038"), ..t }, "{mask:#x} {object:?}: recorded under R-038");
                assert_eq!(under_rule(t, refused()), t, "R-013's refusal is as it was");
                assert_eq!(under_rule(t, told()), t, "R-013's telling is as it was");
            }
        }
        // Told, an agent's put is told under its own rule.
        let Act::Tell(t) = act(FAN_MOVED_TO, Object::File, mine(Verdict::Log), none) else { panic!("told") };
        assert_eq!((t.would, under_rule(t, mine(Verdict::Log)).rule), (Verdict::Log, Some("R-038")));
        // An open that made the file, let through told, is not told again.
        assert_eq!(act(FAN_CREATE, Object::File, mine(Verdict::Log), opened), Act::Nothing);
        // Its own file put back by a session is told, not held, as a place's is.
        let own = Seen { known: true, own: true, ..none };
        assert!(matches!(act(FAN_MOVED_TO, Object::File, mine(Verdict::Deny), own), Act::Tell(_)));
        let src = include_str!("daemon.rs");
        let judge = &src[src.find("\nfn judge_as(").expect("judge")..];
        let judge = &judge[..judge.find("\n}\n").expect("its end")];
        for wired in [
            "policy::lookalike::over(put, policy::lookalike::decide_with(lookalike,",
            "let rule = d.rule.unwrap_or(policy::persist::RULE);",
            "let told = notes::under_rule(told, d);",
            "let lookalike = n.lookalike;",
            "hold_put(n, j.log, tag, pid, note, dir, name, path, object, key, rule)",
        ] {
            assert!(judge.contains(wired), "judge no longer has {wired}");
        }
        assert!(src.contains("                        lookalike: config.path_lookalike,\n"), "the notes are made with the setting the daemon runs with");
    }

    /// A second name a session makes for a place's file is removed wherever it
    /// is, so no write reaches the place through it; and a place's own file put
    /// back is told, not held, so the developer's own file is never held for
    /// being moved. One known only as what a place's symbolic link names is no
    /// file of the place's own to put back.
    #[test]
    fn a_second_name_for_a_place_is_removed_and_a_place_put_back_is_told() {
        let log = |reason| Decision { would: Verdict::Log, rule: Some("R-013"), reason };
        let known = Seen { known: true, ..Seen::default() };
        let own = Seen { known: true, own: true, ..Seen::default() };
        assert_eq!(act(FAN_CREATE, Object::LinkedFile, Decision::ALLOW, known), Act::Unlink(log(SECOND_NAME)), "outside every place");
        assert_eq!(act(FAN_CREATE, Object::LinkedFile, refused(), own), Act::Unlink(log(SECOND_NAME)));
        assert_eq!(act(FAN_CREATE, Object::LinkedFile, Decision::ALLOW, Seen::default()), Act::Nothing, "a link to no place");
        assert_eq!(act(FAN_MOVED_TO, Object::File, refused(), own), Act::Tell(log(PUT_BACK)));
        assert_eq!(act(FAN_MOVED_TO, Object::File, refused(), known), Act::Hold(log(HELD)), "what a place's link names");
        assert_eq!(act(FAN_MOVED_TO, Object::LinkedFile, refused(), own), Act::Unlink(log(UNLINKED)), "a second name moved in");
        // Identities not to be told here (`Ident::UNKNOWN`), so each lookup
        // is by device and inode alone.
        let u = || Ident::UNKNOWN;
        let mut k = Known::default();
        assert_eq!(k.place_of((1, 2), u), None);
        assert!(k.pin((1, 2), u(), "/home/dev/.bashrc", true));
        assert!(k.pin((1, 4), u(), "/home/dev/.profile", false));
        assert_eq!(k.place_of((1, 2), u), Some(&Place { path: "/home/dev/.bashrc".into(), direct: true }));
        assert_eq!(k.place_of((1, 4), u).map(|p| p.direct), Some(false));
        k.place((1, 5), u(), "/home/dev/.config/autostart/a.desktop");
        assert_eq!(k.place_of((1, 5), u).map(|p| p.direct), Some(true), "learned from a note or an open");
        assert!(!k.was_opened((1, 3), u));
        k.opened((1, 3), u());
        assert!(k.was_opened((1, 3), u));
        // What is learned is forgotten oldest first; what the start's walk
        // found never is, so no session can push the developer's own files
        // out by making others.
        for n in 0..KNOWN as u64 {
            k.place((9, n), u(), "/home/dev/.local/bin/x");
        }
        assert_eq!(k.place_of((1, 5), u), None, "the oldest learned forgotten past the limit");
        assert!(k.place_of((1, 2), u).is_some(), "the start's own kept");
        for n in 0..OPENED as u64 {
            k.opened((8, n), u());
        }
        assert!(!k.was_opened((1, 3), u));
        // A file held is no place's own, wherever it was found.
        k.forget((1, 2));
        assert_eq!(k.place_of((1, 2), u), None);
        // The start's walk keeps at most so many.
        let mut full = Known::default();
        for n in 0..START_KNOWN as u64 {
            assert!(full.pin((7, n), u(), "/etc/profile", true));
        }
        assert!(!full.pin((7, u64::MAX), u(), "/etc/profile", true));
    }

    /// A key forgotten and learnt again keeps a whole turn of the order, and a
    /// stale place in the order takes no room, so as many are kept as the limit
    /// says; the opens remembered likewise. Learning one key over and over
    /// keeps the order's own length bounded.
    #[test]
    fn a_key_learnt_again_keeps_a_whole_turn_and_stale_places_take_no_room() {
        let id = |n: u8| Ident { handle: Some(Fid { fsid: [1; 8], kind: 1, handle: vec![n; 8] }), born: Some((i64::from(n), 0)) };
        let mut k = Known::default();
        k.place((1, 1), id(1), "/home/dev/.bashrc");
        k.forget((1, 1));
        k.place((1, 1), id(1), "/home/dev/.bashrc");
        for n in 0..(KNOWN - 1) as u64 {
            k.place((2, n), id(2), "/home/dev/.local/bin/x");
        }
        assert_eq!(k.len(), KNOWN, "the limit, every place in the order a live one");
        assert!(k.place_of((1, 1), || id(1)).is_some(), "learnt again, kept a whole turn");
        k.place((3, 0), id(3), "/home/dev/.profile");
        assert_eq!(k.len(), KNOWN);
        assert!(k.place_of((1, 1), || id(1)).is_none(), "then the oldest, once the turn is done");
        // A stale entry dropped by its identity takes no room either.
        let mut s = Known::default();
        s.place((5, 0), id(5), "/home/dev/.profile");
        assert!(s.place_of((5, 0), || id(6)).is_none(), "another file at its number: dropped");
        s.place((5, 0), id(6), "/home/dev/.profile");
        for n in 0..(KNOWN - 1) as u64 {
            s.place((6, n), id(2), "/home/dev/.local/bin/x");
        }
        assert!(s.place_of((5, 0), || id(6)).is_some());
        // The opens remembered: forgotten as stale, remembered again, kept.
        let mut o = Known::default();
        o.opened((4, 0), id(1));
        assert!(!o.was_opened((4, 0), || id(2)), "another file: forgotten");
        o.opened((4, 0), id(2));
        for n in 0..(OPENED - 1) as u64 {
            o.opened((4, n + 1), id(3));
        }
        assert!(o.was_opened((4, 0), || id(2)), "remembered again, kept a whole turn");
        // One key learnt over and over: its order stays bounded.
        let mut r = Known::default();
        for _ in 0..(3 * KNOWN) {
            r.place((7, 7), id(7), "/home/dev/.profile");
        }
        assert_eq!(r.len(), 1);
        assert!(r.order_len() <= 2 * KNOWN + 1, "{}", r.order_len());
    }

    /// One session's holds use no other's room. Past its own share, or past all
    /// there is, a hold is turned away, for the caller to move the file aside;
    /// a session's holds let go free its share.
    #[test]
    fn each_session_has_a_share_of_the_holds() {
        let mut held = Held::default();
        let of = |s: &str, n: u64| HeldFile::new(fid(&n.to_ne_bytes()), "/home/dev/.local/bin/x", s);
        for n in 0..PER_SESSION as u64 {
            assert!(held.hold((1, n), of("200.3", n)), "{n}");
        }
        assert!(!held.hold((1, u64::MAX), of("200.3", u64::MAX)), "past its share");
        assert!(held.over.contains("200.3"));
        assert!(held.hold((2, 0), of("201.1", 0)), "another session's room is its own");
        assert!(held.hold((1, 0), of("200.3", 0)), "a file held again takes no more room");
        assert!(held.release_key((1, 1)).is_some());
        assert!(held.hold((1, u64::MAX), of("200.3", u64::MAX)), "room again once one is let go");
        assert!(held.has((2, 0)));
        assert!(!held.has((2, 1)));
    }

    /// A hold's line is bounded, so a record of every hold there may be is
    /// shorter than the most the daemon reads, and no session can make the
    /// record too long to read. The path kept is for the log alone: the hold is
    /// by handle.
    #[test]
    fn a_full_record_of_the_longest_holds_can_be_read() {
        let long = format!("/home/dev/.config/systemd/user/{}", "d/".repeat(4_000));
        let mut held = Held::default();
        let file = HeldFile::new(Fid { fsid: [0xff; 8], kind: i32::MIN, handle: vec![0xff; MAX_HANDLE] }, &long, &"9".repeat(SESSION_MAX));
        assert!(file.path.len() <= PATH_KEPT && file.path.starts_with("/home/dev/.config/systemd/user/"), "{}", file.path.len());
        held.hold((1, 1), file.clone());
        let text = held.encode();
        let line = text.lines().nth(1).expect("a hold");
        assert!(line.len() < MAX_LINE, "{} {MAX_LINE}", line.len());
        assert!((RECORD_HEADER.len() + 1 + HOLD * MAX_LINE) as u64 <= RECORD_MAX);
        assert_eq!(decode(&text), Ok(vec![file]));
        // A path cut short keeps whole characters.
        let wide = HeldFile::new(fid(&[1]), &format!("/home/dev/{}", "é".repeat(PATH_KEPT)), "200.3");
        assert!(wide.path.len() <= PATH_KEPT && wide.path.ends_with('é'));
        // A session's name longer than any the daemon gives is no hold.
        assert!(decode(&format!("{RECORD_HEADER}\nHOLD 0102030405060708 1 dead {} 2f\n", "9".repeat(SESSION_MAX + 1))).is_err());
        // The first version's record is read still.
        assert_eq!(decode("guard-linux held 1\nHOLD 0102030405060708 1 dead 200.3 2f\n").map(|r| r.len()), Ok(1));
    }

    /// What a link a session put in place named is held a short while after the
    /// link is removed, so an open already made through the link is refused; it
    /// is let go by itself.
    #[test]
    fn what_a_removed_link_named_is_held_a_short_while() {
        let mut held = Held::default();
        let now = std::time::Instant::now();
        held.hold_briefly((3, 30), fid(&[3; 8]), BRIEF_LINKED, "/etc/profile.d/x.sh", now);
        assert!(held.has((3, 30)));
        assert_eq!(held.held_briefly((3, 30), Some(&fid(&[3; 8]))), Some((BRIEF_LINKED, "/etc/profile.d/x.sh")));
        assert!(held.view().refuses(Some((3, 30)), || Some(fid(&[3; 8])), None, || true));
        held.expire(now + BRIEFLY / 2);
        assert!(held.has((3, 30)));
        held.expire(now + BRIEFLY);
        assert!(!held.has((3, 30)));
        assert_eq!(held.held_briefly((3, 30), Some(&fid(&[3; 8]))), None);
        assert!(held.encode().lines().count() == 1, "never written to the record");
    }

    /// A place's file may be removed, and its inode's number given to a
    /// session's file renamed into autostart, which must not be told as the
    /// place's own put back, rather than held; or to an anonymous file, which
    /// must not be refused as the removed place. A place is
    /// known by its file's identity, its handle, which holds the inode's
    /// generation, and by birth time where a file system gives no handle:
    /// a file with only the number is not it, and the stale entry goes.
    #[test]
    fn a_place_known_by_inode_is_known_by_its_files_identity_not_its_number() {
        // A handle `n` and a birth time `b`, as the daemon reads both.
        let hb = |n: u8, b: i64| Ident { handle: Some(fid(&[n; 8])), born: Some((b, 0)) };
        let h = |n: u8| Ident::of_handle(fid(&[n; 8]));
        let born = |b: i64| Ident { handle: None, born: Some((b, 0)) };
        let mut known = Known::default();
        known.pin((1, 10), hb(1, 100), "/home/dev/.bashrc", true);
        assert_eq!(known.place_of((1, 10), || hb(1, 100)).map(|p| p.path.as_str()), Some("/home/dev/.bashrc"));
        assert_eq!(known.place_of((1, 10), || hb(2, 200)), None, "the number given to another file");
        assert_eq!(known.place_of((1, 10), || hb(1, 100)), None, "and the stale entry gone");
        assert_eq!(known.len(), 0);
        known.place((1, 11), hb(3, 300), "/home/dev/.config/autostart/a.desktop");
        assert!(known.place_of((1, 11), || hb(3, 300)).is_some_and(|p| p.direct));
        assert_eq!(known.place_of((1, 11), || hb(4, 400)), None);
        assert_eq!(known.place_of((1, 11), || hb(3, 300)), None, "a learned one too");
        // Where a file system gives no handle, its birth time alone.
        known.place((1, 12), born(1_700_000_000), "/home/dev/.profile");
        assert!(known.place_of((1, 12), || born(1_700_000_000)).is_some());
        assert_eq!(known.place_of((1, 12), || born(1_700_000_001)), None);
        // (b) Its owner changed its generation, so its handle, but not
        // its birth time, which nothing unprivileged sets: the same file,
        // whatever its path says, and its new handle kept.
        known.pin((1, 16), hb(5, 500), "/nowhere/.bashrc", true);
        assert!(known.place_of((1, 16), || hb(6, 500)).is_some(), "the same birth time");
        assert_eq!(known.identity((1, 16)), Some(&hb(6, 500)), "the new handle kept");
        // (a) The developer's entry at P removed, its number given to a
        // session's file, renamed onto P itself: P names that inode now, but
        // its birth time is another's, so it is not the entry put back.
        use std::os::unix::fs::MetadataExt;
        let tmp = std::env::temp_dir().join(format!("guard-ident-{}", std::process::id()));
        std::fs::write(&tmp, "x").expect("a file");
        let m = std::fs::metadata(&tmp).expect("stat");
        let (k, at) = ((m.dev(), m.ino()), tmp.to_string_lossy().into_owned());
        known.pin(k, hb(10, 1_000), &at, true);
        assert_eq!(known.place_of(k, || hb(11, 2_000)), None, "a reused number renamed onto the place's own path");
        // Only where no birth time can be read does the path decide: other
        // handles, and the place's path naming that inode, stands.
        known.pin(k, h(12), &at, true);
        assert!(known.place_of(k, || h(13)).is_some(), "no birth time: its path still names it");
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(known.place_of(k, || h(13)), None, "no birth time, its path gone: stale");
        // Not to be told, either side: kept, as before.
        known.place((1, 13), h(5), "/home/dev/.zshrc");
        assert!(known.place_of((1, 13), || Ident::UNKNOWN).is_some());
        known.place((1, 14), Ident::UNKNOWN, "/home/dev/.zprofile");
        assert!(known.place_of((1, 14), || h(6)).is_some());
        assert!(known.place_of((1, 13), || born(1)).is_some(), "a handle and a birth time: not to be told");
        // The identity is read only for a key known.
        assert_eq!(known.place_of((9, 9), || panic!("asked for a key not known")), None);
        // A place found again with another identity takes it.
        known.place((1, 13), hb(7, 700), "/home/dev/.zshrc");
        assert!(known.place_of((1, 13), || hb(7, 700)).is_some());
        // The creating opens let through, likewise.
        known.opened((1, 15), hb(8, 800));
        assert!(known.was_opened((1, 15), || hb(8, 800)));
        assert!(known.was_opened((1, 15), || hb(9, 800)), "its generation changed");
        assert!(!known.was_opened((1, 15), || hb(10, 900)), "the number given to another file");
        assert!(!known.was_opened((1, 15), || hb(9, 800)), "the stale one gone");
        assert!(!known.was_opened((9, 9), || panic!("asked for a key not opened")));
    }

    /// A file held briefly may be removed, and its inode's number given at once
    /// to a new file of root's, whose open must not be refused. A brief hold
    /// stands only while the opened file's own handle is the one held: a file
    /// that has only the number, with another generation in its handle, is not
    /// it. A handle that cannot be read is taken as the held one, failing
    /// closed.
    #[test]
    fn a_brief_hold_is_of_its_file_not_of_an_inode_number_given_again() {
        let mut held = Held::default();
        let now = std::time::Instant::now();
        held.hold_briefly((3, 30), fid(&[3; 8]), BRIEF_REMOVED, "/etc/init.d/x", now);
        assert_eq!(held.held_briefly((3, 30), Some(&fid(&[3; 8]))), Some((BRIEF_REMOVED, "/etc/init.d/x")));
        assert_eq!(held.held_briefly((3, 30), Some(&fid(&[4; 8]))), None, "the number given again");
        assert_eq!(held.held_briefly((3, 30), None), Some((BRIEF_REMOVED, "/etc/init.d/x")), "a handle not read");
        assert_eq!(held.held_briefly((3, 31), Some(&fid(&[3; 8]))), None);
        // The fail-closed path's view says the same, of brief and lasting
        // holds alike, and asks for the handle only for a key it holds.
        held.hold((1, 10), held_file(1));
        let view = held.view();
        assert!(view.refuses(Some((3, 30)), || Some(fid(&[3; 8])), None, || true));
        assert!(!view.refuses(Some((3, 30)), || Some(fid(&[4; 8])), None, || true));
        assert!(view.refuses(Some((3, 30)), || None, None, || true));
        assert!(view.refuses(Some((1, 10)), || Some(fid(&[1; 8])), None, || true));
        assert!(!view.refuses(Some((1, 10)), || Some(fid(&[9; 8])), None, || true), "a lasting hold's number given again");
        assert!(!view.refuses(Some((1, 11)), || panic!("asked for a handle of a key not held"), None, || true));
        assert!(same_file(&fid(&[3; 8]), None));
        assert!(!same_file(&fid(&[3; 8]), Some(&fid(&[4; 8]))));
    }

    /// A file a session made at a place was removed, and the open that made
    /// it was decided after, when the file has no name left and the kernel
    /// gives only the name Guard gave it as it unlinked it. The refusal is
    /// recorded by the place, with no name of Guard's in it. A file that has
    /// a name is recorded by it, as the alias of the place it was put at, as
    /// other held files are, whatever a session names it and in whichever
    /// folder, a place's own among them: no name hides where it lives.
    #[test]
    fn a_refused_open_of_a_removed_file_is_recorded_by_its_place_never_by_guards_temporary_name() {
        let now = std::time::Instant::now();
        let mut held = Held::default();
        let place = "/etc/init.d/guard-attack-probe";
        held.hold_briefly((3, 30), fid(&[3; 8]), BRIEF_REMOVED, place, now);
        let temporary = format!("/etc/init.d/{REMOVING}921887-0");
        let held_at = |opened: Option<String>, removed: bool| brief_refusal(&held, (3, 30), Some(&fid(&[3; 8])), || opened, || removed).expect("held briefly");
        // Unlinked: no name left, and the path the kernel gives is Guard's,
        // or whatever it was, with ` (deleted)`; or unread.
        for opened in [Some(format!("{temporary} (deleted)")), Some("/home/dev/payload (deleted)".to_owned()), None] {
            let (path, at, why) = held_at(opened.clone(), true);
            assert_eq!((path.as_str(), at.as_str(), why), (place, place, BRIEF_REMOVED), "{opened:?}");
            assert!(policy::same_path(&path, &at), "no alias to record: the place is the path");
        }
        // Not read: the place. Read: the file's own, whatever its name.
        assert_eq!(held_at(None, false).0, place);
        for own in [
            "/home/dev/.guard-removing-payload",
            "/etc/profile.d/.guard-removing-1-0",
            "/home/dev/payload (deleted)",
            "/etc/init.d/sub/.guard-removing-1-0",
            "/etc/init.d.guard-removing-1-0",
            // Guard's own shape, named by the session, in the place's folder,
            // or the one Guard failed to unlink: the file is there under it.
            temporary.as_str(),
            "/etc/init.d/.guard-removing-0-0",
        ] {
            let (path, at, _) = held_at(Some(own.to_owned()), false);
            assert_eq!((path.as_str(), at.as_str()), (own, place), "{own}");
            assert!(!policy::same_path(&path, &at), "{own}: the place is the alias");
        }
        // A session's file in the folder of a place that is the session's to
        // write in: still recorded, its place the alias.
        for (place, own) in [
            ("/home/dev/.bashrc", "/home/dev/.guard-removing-payload"),
            ("/home/dev/.gitconfig", "/home/dev/.guard-removing-x (deleted)"),
            ("/home/dev/.config/autostart/x.desktop", "/home/dev/.config/autostart/.guard-removing-p"),
        ] {
            held.hold_briefly((4, 40), fid(&[7; 8]), BRIEF_LINKED, place, now);
            let (path, at, why) = brief_refusal(&held, (4, 40), Some(&fid(&[7; 8])), || Some(own.to_owned()), || false).expect("held briefly");
            assert_eq!((path.as_str(), at.as_str(), why), (own, place, BRIEF_LINKED), "{place}");
        }
        held.hold_briefly((3, 31), fid(&[5; 8]), BRIEF_LINKED, "/etc/profile.d/x.sh", now);
        let (path, at, why) = brief_refusal(&held, (3, 31), Some(&fid(&[5; 8])), || Some("/home/dev/payload".to_owned()), || false).expect("held briefly");
        assert_eq!((path.as_str(), at.as_str(), why), ("/home/dev/payload", "/etc/profile.d/x.sh", BRIEF_LINKED));
        assert!(!policy::same_path(&path, &at), "the place is the alias");
        let (path, ..) = brief_refusal(&held, (3, 31), None, || panic!("a path read of a file with no name"), || true).expect("held briefly");
        assert_eq!(path, "/etc/profile.d/x.sh", "a file removed since has no name but the place");
        // Not the held file, or not held: nothing, and nothing is read.
        assert_eq!(brief_refusal(&held, (3, 30), Some(&fid(&[4; 8])), || panic!("a path read for another file"), || panic!("a count of names read")), None);
        assert_eq!(brief_refusal(&held, (9, 9), None, || panic!("a path read for a key not held"), || panic!("a count of names read")), None);
        // A place is kept cut short, at a character's end, and marked.
        let long = format!("/etc/init.d/{}", "é".repeat(PATH_KEPT));
        held.hold_briefly((3, 32), fid(&[6; 8]), BRIEF_REMOVED, &long, now);
        let (path, ..) = brief_refusal(&held, (3, 32), None, || None, || true).expect("held briefly");
        let start = path.strip_suffix(CUT).expect("a cut place is marked");
        assert!(start.len() <= PATH_KEPT && long.starts_with(start) && start.ends_with('é'), "{}", start.len());
        assert_eq!(marked("/etc/init.d/short"), "/etc/init.d/short", "a place that was not cut is not marked");
    }

    /// While the record cannot be read a place whose name is not text is
    /// refused by the fail-closed path as it is by the worker: the path as
    /// the kernel gives it is read by what characters it has, as the worker
    /// reads it, so a name that is not UTF-8 hides no place.
    #[test]
    fn a_place_whose_name_is_not_text_is_refused_while_the_record_cannot_be_read() {
        use std::os::unix::ffi::OsStrExt;
        let failed = Held::failed("the record is not root's alone".into());
        let view = failed.view();
        for name in [&b"/etc/profile.d/\xff.sh"[..], b"/home/dev/\xc3.bashrc/../.bashrc", b"/etc/cron.d/\x80\x80"] {
            let path = std::ffi::OsStr::from_bytes(name);
            assert!(std::str::from_utf8(name).is_err());
            let worker = held_place(&failed, &path.to_string_lossy(), || false).is_some();
            assert_eq!(view.refuses_path(None, || None, Some(path), || false), worker, "{path:?}: as the worker");
        }
        assert!(view.refuses_path(None, || None, Some(std::ffi::OsStr::from_bytes(b"/etc/profile.d/\xff.sh")), || false), "a read of a place named so is refused");
        assert!(!view.refuses_path(None, || None, Some(std::ffi::OsStr::from_bytes(b"/home/dev/src/\xff.rs")), || true), "a file in no place is not");
        assert!(!view.refuses_path(None, || None, None, || true));
        assert!(!Held::default().view().refuses_path(None, || None, Some(std::ffi::OsStr::from_bytes(b"/etc/profile.d/\xff.sh")), || true), "the record was read");
    }

    /// The developer lets a hold go, keeping the data, by renaming the held
    /// file, outside every session, to a name that is no place; the hold is
    /// found by the file's device and inode.
    #[test]
    fn the_developer_lets_a_hold_go_by_renaming_it_out_of_every_place() {
        let mut held = Held::default();
        held.hold((1, 10), held_file(1));
        held.dirty = false;
        assert_eq!(held.release_key((1, 11)), None);
        assert!(!held.dirty);
        assert_eq!(held.release_key((1, 10)), Some(held_file(1)));
        assert!(held.is_empty());
        assert!(held.dirty);
        assert_eq!(held.release_key((1, 10)), None);
    }

    fn held_file(n: u8) -> HeldFile {
        HeldFile { fid: fid(&[n; 8]), path: format!("/home/dev/.local/bin/x{n}"), session: "200.3".into() }
    }

    #[test]
    fn a_hold_is_let_go_only_once_its_file_is_gone() {
        let mut held = Held::default();
        assert!(held.is_empty());
        assert!(held.hold((1, 10), held_file(1)));
        assert!(held.dirty, "a new hold is to be written");
        held.dirty = false;
        assert_eq!(held.check((1, 10), |f| if f.handle == [1; 8] { Found::At((1, 10)) } else { Found::Gone }), Some(held_file(1)));
        assert_eq!(held.check((1, 11), |_| panic!("asked for another inode")), None);
        // Where it is cannot be told: still held, and the open refused.
        assert_eq!(held.check((1, 10), |_| Found::Unknown), Some(held_file(1)));
        assert!(!held.dirty);
        // Its device and inode now another file's, the held one elsewhere,
        // as after a reboot numbers the devices anew: the hold follows it,
        // and the file opened is not it.
        assert_eq!(held.check((1, 10), |_| Found::At((2, 20))), None);
        assert!(held.dirty);
        assert_eq!(held.check((2, 20), |_| Found::At((2, 20))), Some(held_file(1)));
        assert_eq!(held.check((1, 10), |_| panic!("asked for a key no longer held")), None);
        // Gone: let go, and to be written.
        held.dirty = false;
        assert_eq!(held.check((2, 20), |_| Found::Gone), None);
        assert!(held.is_empty());
        assert!(held.dirty);
        // Full: no room for another, and none let go.
        for n in 0..HOLD as u64 {
            assert!(held.hold((2, n), HeldFile { session: format!("s{}", n / PER_SESSION as u64), ..held_file(2) }));
        }
        assert!(!held.full);
        assert!(!held.hold((3, 1), HeldFile { session: "another".into(), ..held_file(3) }));
        assert!(held.full);
        assert_eq!(held.len(), HOLD);
        assert!(held.check((2, 0), |_| Found::At((2, 0))).is_some());
        // A file held again replaces its own entry, room or none.
        assert!(held.hold((2, 0), HeldFile { session: "s0".into(), ..held_file(4) }));
        assert_eq!(held.check((2, 0), |_| Found::At((2, 0))).map(|f| f.fid), Some(fid(&[4; 8])));
    }

    fn odd_path() -> HeldFile {
        HeldFile { fid: Fid { fsid: FS, kind: 0x81, handle: vec![0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8] }, path: "/home/dev/a b\nc.desktop".into(), session: "201.7".into() }
    }

    #[test]
    fn holds_are_written_and_read_back_and_a_bad_record_is_refused() {
        let mut held = Held::default();
        held.hold((1, 10), held_file(1));
        held.hold((1, 11), odd_path());
        let text = held.encode();
        assert!(text.starts_with("guard-linux held 2\n"), "{text}");
        assert_eq!(text.lines().count(), 3, "{text}");
        assert_eq!(decode(&text), Ok(vec![held_file(1), odd_path()]), "in the order of their paths");
        assert_eq!(decode("guard-linux held 1\n"), Ok(vec![]));
        let line = text.lines().nth(1).expect("a hold").to_owned();
        for bad in [
            String::new(),
            "guard-linux held 3\n".into(),
            format!("{line}\n"),
            format!("guard-linux held 1\n{line} extra\n"),
            format!("guard-linux held 1\n{}\n", line.replacen("HOLD", "KEEP", 1)),
            "guard-linux held 1\nHOLD 0102 1 dead 200.3 2f\n".into(),
            "guard-linux held 1\nHOLD 0102030405060708 x dead 200.3 2f\n".into(),
            "guard-linux held 1\nHOLD 0102030405060708 1 dea 200.3 2f\n".into(),
            "guard-linux held 1\nHOLD 0102030405060708 1 zz 200.3 2f\n".into(),
            format!("guard-linux held 1\nHOLD 0102030405060708 1 {} 200.3 2f\n", "00".repeat(129)),
            "guard-linux held 1\nHOLD 0102030405060708 1 dead 200.3 ff\n".into(),
            "guard-linux held 1\nHOLD 0102030405060708 1 dead 200.3 6869\n".into(),
            "guard-linux held 1\nHOLD 0102030405060708 1 dead 200.3\n".into(),
        ] {
            assert!(decode(&bad).is_err(), "{bad:?}");
        }
        // Read back at the start: one found, one gone.
        let records = decode(&text).expect("read back");
        let restored = Held::restore(records.clone(), |f| if f.handle == [1; 8] { Found::At((5, 50)) } else { Found::Gone });
        assert_eq!(restored.len(), 1);
        assert!(restored.dirty, "the gone one is to be written out");
        let mut restored = restored;
        assert_eq!(restored.check((5, 50), |_| Found::At((5, 50))), Some(held_file(1)));
        // Neither could be told: both kept, pending, and written back.
        let unknown = Held::restore(records, |_| Found::Unknown);
        assert!(unknown.is_empty());
        assert!(!unknown.dirty);
        assert_eq!(decode(&unknown.encode()).map(|r| r.len()), Ok(2));
    }

    #[test]
    fn while_the_record_cannot_be_read_every_file_in_a_place_is_held() {
        let failed = Held::failed("the record is not root's alone".into());
        assert_eq!(failed.failed.as_deref(), Some("the record is not root's alone"));
        for path in ["/home/dev/.bashrc", "/home/dev/.config/autostart/x.desktop", "/home/dev/.local/bin/x", "/etc/systemd/system/x.service"] {
            let d = held_place(&failed, path, || true);
            assert_eq!(d.map(|d| (d.would, d.rule, d.reason)), Some((Verdict::Deny, Some("R-013"), HELD_UNKNOWN_WRITE)), "{path}");
            let d = held_place(&failed, path, || false);
            assert_eq!(d.map(|d| (d.would, d.rule, d.reason)), Some((Verdict::Deny, Some("R-013"), HELD_UNKNOWN)), "a read of {path}");
        }
        assert_eq!(held_place(&failed, "/home/dev/src/main.rs", || true), None);
        assert_eq!(held_place(&failed, "/usr/bin/git", || true), None);
        assert_eq!(held_place(&Held::default(), "/home/dev/.bashrc", || true), None);
        assert!(failed.encode().is_empty(), "a record not read is not written over");
        // Guard's own files are spared, so systemd can start it again, and
        // so are the files root needs to log in and become root, so that
        // root can repair the record (`guard-setup.sh repair-holds`).
        for spared in [
            "/etc/systemd/system/guardd-linux.service",
            "/etc/systemd/system/guardd-linux.service.d/override.conf",
            "/etc/systemd/system/multi-user.target.wants/guardd-linux.service",
            "/etc/apt/apt.conf.d/80guard-linux",
            "/usr/local/sbin/guardd-linux",
            "/etc/pam.d/sudo",
            "/etc/pam.d/common-session",
            "/etc/security/limits.conf",
            "/etc/sudoers.d/README",
            "/etc/environment",
            "/etc/ld.so.preload",
            "/etc/ld.so.conf.d/libc.conf",
        ] {
            assert!(policy::persist::planted_on(policy::Platform::Linux, spared).is_some(), "{spared} is a place");
            assert_eq!(held_place(&failed, spared, || true), None, "{spared}");
        }
        for still in ["/etc/systemd/system/other.service", "/etc/systemd/system/guardd-linux.service.evil", "/etc/apt/apt.conf.d/99other", "/etc/profile"] {
            assert!(held_place(&failed, still, || true).is_some(), "{still}");
        }
        // The view the fail-closed path reads says the same.
        let view = failed.view();
        assert!(view.refuses(None, || None, Some("/home/dev/.bashrc"), || true));
        assert!(!view.refuses(None, || None, Some("/etc/pam.d/sudo"), || true));
        assert!(!view.refuses(Some((1, 1)), || None, None, || true));
        // A read is refused at every place, and a write and a run are: the
        // kernel's module lists, the module files, the package manager's
        // sources and keys, SSH's login files and the browsers' policies
        // among them, so that a plant held before the record was lost takes
        // no effect by being read. The question whether the open writes is
        // asked of none.
        for path in [
            "/home/dev/.bashrc",
            "/etc/profile.d/x.sh",
            "/etc/init.d/ssh",
            "/lib/modules/6.8.0-31-generic/kernel/drivers/x.ko",
            "/lib/modules/6.8.0-31-generic/modules.x.ko",
            "/etc/opt/chrome/policies/managed/x.json",
            "/usr/lib/modules/6.8.0-31-generic/modules.dep",
            "/etc/modules-load.d/x.conf",
            "/etc/apt/sources.list",
            "/usr/share/keyrings/debian-archive-keyring.gpg",
            "/etc/yum.repos.d/x.repo",
            "/root/.ssh/authorized_keys",
            "/home/admin/.ssh/authorized_keys",
        ] {
            assert!(policy::persist::planted_on(policy::Platform::Linux, path).is_some(), "{path} is a place");
            assert_eq!(held_place(&failed, path, || false).map(|d| d.reason), Some(HELD_UNKNOWN), "a read of {path}");
            assert!(view.refuses(None, || None, Some(path), || panic!("asked at a place whose read runs it")), "a late read of {path}");
            assert_eq!(held_place(&failed, path, || true).map(|d| d.reason), Some(HELD_UNKNOWN_WRITE), "a write or run of {path}");
            assert!(view.refuses(None, || None, Some(path), || true), "a late write or run of {path}");
        }
        assert_eq!(held_place(&failed, "/home/dev/src/main.rs", || panic!("asked away from a place")), None);
        assert!(!view.refuses(None, || None, Some("/home/dev/src/main.rs"), || panic!("asked away from a place")));
    }

    /// While the record cannot be read, every kind of place is refused a
    /// read, a write and a run: each kind is one whose read runs it. The
    /// question whether the open writes is asked of none, and no kind has no
    /// row here, so a kind added with no row fails.
    #[test]
    fn while_the_record_cannot_be_read_each_kind_of_place_is_refused_a_read_a_write_and_a_run() {
        use policy::persist::{FILE_KINDS, Reading, planted_on, reading_of};
        let linux = policy::Platform::Linux;
        const AT: &[(&str, &[&str])] = &[
            ("shell profile", &["/home/dev/.bashrc", "/root/.zshenv", "/etc/profile", "/etc/profile.d/x.sh", "/etc/bash.bashrc", "/etc/fish/conf.d/x.fish"]),
            ("SSH login file", &["/home/dev/.ssh/authorized_keys", "/home/dev/.ssh/rc"]),
            ("SSH configuration", &["/home/dev/.ssh/config"]),
            ("git configuration", &["/home/dev/.gitconfig", "/etc/gitconfig"]),
            ("git hook", &["/home/dev/work/app/.git/hooks/pre-commit"]),
            ("agent or editor settings", &["/home/dev/.claude/settings.json", "/home/dev/work/app/.vscode/settings.json", "/etc/codex/config.toml"]),
            ("tool settings", &["/home/dev/.cargo/config.toml", "/home/dev/.tmux.conf"]),
            ("agent instructions", &["/home/dev/work/app/.github/copilot-instructions.md", "/home/dev/work/app/.cursor/rules/x.mdc"]),
            ("program on the PATH", &["/usr/local/bin/x", "/home/dev/.local/bin/x"]),
            ("installed program code", &["/usr/local/lib/node_modules/x/index.js"]),
            ("downloaded crate source", &["/home/dev/.cargo/registry/src/x/build.rs"]),
            ("Python start-up code", &["/home/dev/.local/lib/python3.12/site-packages/x.pth"]),
            ("IDE extension", &["/home/dev/.vscode/extensions/x/extension.js"]),
            ("CI workflow", &["/home/dev/work/app/.github/workflows/ci.yml"]),
            ("cron or at job", &["/etc/cron.d/x", "/etc/crontab", "/var/spool/cron/crontabs/dev"]),
            ("systemd unit", &["/etc/systemd/system/x.service", "/home/dev/.config/systemd/user/x.service"]),
            ("Claude Code's own build", &["/home/dev/.local/share/claude/versions/1.0/claude"]),
            ("system start-up file", &["/etc/rc.local", "/etc/modprobe.d/x.conf", "/etc/apt/apt.conf.d/99x", "/etc/udev/rules.d/x.rules", "/etc/init.d/ssh", "/etc/rc2.d/S01x", "/etc/init/x.conf"]),
            ("desktop entry or service", &["/home/dev/.local/share/applications/x.desktop"]),
            ("mail reader's handlers for file types", &["/home/dev/.mailcap"]),
            ("browser's native messaging host", &["/home/dev/.config/google-chrome/NativeMessagingHosts/x.json", "/etc/opt/chrome/native-messaging-hosts/x.json"]),
            ("browser's or mail reader's handler choices", &["/home/dev/.mozilla/firefox/x/handlers.json"]),
            ("browser extension", &["/opt/google/chrome/extensions/x.json", "/usr/share/google-chrome/extensions/x.json"]),
            ("browser policy", &["/etc/opt/chrome/policies/managed/x.json", "/etc/brave/policies/managed/x.json"]),
            ("kernel module or boot image file", &["/lib/modules/6.8.0-31-generic/kernel/drivers/x.ko", "/lib/modules/6.8.0-31-generic/modules.x.ko", "/etc/dkms/framework.conf", "/etc/dracut.conf", "/etc/depmod.d/x.conf", "/var/lib/dkms/x/1/source/Makefile"]),
            ("package manager's hooks or settings", &["/etc/dpkg/dpkg.cfg", "/etc/dnf/plugins/x.conf", "/etc/pacman.d/hooks/x.hook"]),
            ("browser's certificate and module database", &["/home/dev/.pki/nssdb/pkcs11.txt"]),
            ("an agent's own npm package", &["/usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js"]),
            ("a coding agent's own program", &["/home/dev/.vscode/extensions/anthropic.claude-code-2.1.358-linux-x64/resources/native-binary/claude"]),
            ("Node.js a version manager installed", &["/home/dev/.nvm/versions/node/v22.0.0/bin/node"]),
            ("autostart entry", &["/home/dev/.config/autostart/x.desktop", "/etc/xdg/autostart/x.desktop"]),
            ("login environment file", &["/etc/environment.d/x.conf", "/home/dev/.pam_environment"]),
            ("agent skill", &["/home/dev/.claude/skills/x/SKILL.md"]),
            ("agent command", &["/home/dev/.claude/commands/x.md"]),
            ("subagent", &["/home/dev/.claude/agents/x.md"]),
            ("agent plugin", &["/home/dev/.claude/plugins/x/hook.sh"]),
            ("Claude Code's own settings", &["/home/dev/.claude.json"]),
            ("kernel module list", &["/lib/modules/6.8.0-31-generic/modules.dep", "/usr/lib/modules/6.8.0-31-generic/modules.alias"]),
            ("list of kernel modules loaded at boot", &["/etc/modules", "/etc/modules-load.d/x.conf"]),
            ("package manager's sources or keys", &["/etc/apt/sources.list", "/etc/apt/sources.list.d/x.list", "/etc/apt/trusted.gpg.d/x.gpg", "/usr/share/keyrings/x.gpg", "/etc/yum.repos.d/x.repo"]),
            ("SSH server or client settings", &["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/x.conf", "/etc/ssh/ssh_config", "/etc/ssh/ssh_config.d/x.conf", "/etc/ssh/sshrc"]),
            ("trust store source", &["/usr/local/share/ca-certificates/x.crt", "/etc/pki/ca-trust/source/anchors/x.pem"]),
            ("power settings", &["/etc/systemd/logind.conf", "/etc/systemd/logind.conf.d/x.conf", "/etc/systemd/sleep.conf", "/etc/systemd/sleep.conf.d/x.conf"]),
            ("security tool settings", &["/etc/audit/auditd.conf", "/etc/audit/rules.d/x.rules", "/etc/audit/audit.rules", "/etc/selinux/config", "/etc/apparmor.d/disable/x", "/etc/sysctl.d/x.conf", "/etc/rsyslog.d/x.conf", "/etc/fail2ban/jail.local"]),
            ("firewall settings", &["/etc/ufw/user.rules", "/etc/nftables.conf", "/etc/iptables/rules.v4", "/etc/firewalld/zones/x.xml", "/etc/sysconfig/iptables"]),
            ("mail transport settings", &["/etc/aliases", "/etc/postfix/main.cf", "/etc/postfix/master.cf", "/etc/exim4/exim4.conf.template", "/etc/exim4/conf.d/x"]),
            ("web server's code", &["/var/www/html/index.php", "/srv/http/x.jsp", "/usr/lib/cgi-bin/x.cgi"]),
            ("backup or snapshot settings", &["/etc/snapper/configs/root", "/etc/sanoid/sanoid.conf", "/etc/borgmatic/config.yaml"]),
        ];
        // Kinds whose only place is one the failed record spares, so that
        // root can still become root to repair it.
        const SPARED: &[(&str, &str)] = &[("sudo settings", "/etc/sudoers")];
        // Kinds that are macOS's alone, each with a place there that is none
        // on Linux.
        const MACOS: &[(&str, &str)] = &[
            ("startup item", "/Users/dev/Library/LaunchAgents/x.plist"),
            ("Login Items store", "/Users/dev/Library/Application Support/com.apple.backgroundtaskmanagementagent/x"),
            ("browser profile's settings", "/Users/dev/Library/Application Support/Google/Chrome/Default/Preferences"),
            ("PAM configuration", "/private/etc/pam.d/sudo"),
            ("authorisation plug-in or rule", "/private/var/db/auth.db"),
            ("kernel or system extension", "/Library/Extensions/x.kext/Contents/Info.plist"),
            ("managed preferences", "/Library/Managed Preferences/x.plist"),
            ("Dock's list of applications", "/Users/dev/Library/Preferences/com.apple.dock.plist"),
            ("shared library", "/usr/local/lib/libx.dylib"),
        ];
        let failed = Held::failed("the record is not root's alone".into());
        let view = failed.view();
        for (kind, paths) in AT {
            for path in *paths {
                let place = planted_on(linux, path).unwrap_or_else(|| panic!("{path} is a place"));
                assert_eq!(place.what, *kind, "{path}");
                assert!(!spared_when_failed(path), "{path} is not spared");
                assert_eq!(held_place(&failed, path, || true).map(|d| d.reason), Some(HELD_UNKNOWN_WRITE), "a write or run of {path}");
                assert!(view.refuses(None, || None, Some(path), || true), "a late write or run of {path}");
                assert_eq!(reading_of(kind), Reading::Runs, "{path}");
                assert_eq!(place.reading(), Reading::Runs, "{path}");
                assert_eq!(held_place(&failed, path, || false).map(|d| d.reason), Some(HELD_UNKNOWN), "a read of {path}");
                assert!(view.refuses(None, || None, Some(path), || panic!("asked at a place whose read runs it")), "a late read of {path}");
            }
        }
        for (kind, path) in SPARED {
            assert_eq!(planted_on(linux, path).map(|p| p.what), Some(*kind), "{path}");
            assert!(spared_when_failed(path), "{path} is spared");
            assert_eq!(held_place(&failed, path, || true), None, "{path}: root's way to repair the record");
            assert_eq!(reading_of(kind), Reading::Runs, "{path}");
        }
        for (kind, mac) in MACOS {
            assert_eq!(planted_on(policy::Platform::MacOs, mac).map(|p| p.what), Some(*kind), "{mac}");
            assert!(planted_on(linux, mac).is_none(), "{mac} is no place on Linux");
        }
        let mut declared: Vec<&str> = FILE_KINDS.iter().map(|(kind, _)| *kind).collect();
        let mut rows: Vec<&str> = AT.iter().map(|(kind, _)| *kind).chain(SPARED.iter().map(|(kind, _)| *kind)).chain(MACOS.iter().map(|(kind, _)| *kind)).collect();
        declared.sort_unstable();
        rows.sort_unstable();
        assert_eq!(declared, rows, "a kind of place with no row here, or a row for none");
    }

    /// The rule by what a read does: a place whose read runs it is refused
    /// whatever the open does, a place read as data only if it writes or
    /// runs, which is asked of no other, and a file in no place never. No
    /// kind is read as data, so this is the rule as a table.
    #[test]
    fn the_failed_states_rule_is_by_what_a_read_does() {
        assert!(refused_by(Some(Reading::Runs), || panic!("asked at a place whose read runs it")));
        assert!(refused_by(Some(Reading::Data), || true));
        assert!(!refused_by(Some(Reading::Data), || false));
        assert!(!refused_by(None, || panic!("asked away from a place")));
    }

    /// The fail-closed path refuses what the worker holds, from a view the
    /// worker gives it after each change.
    #[test]
    fn the_fail_closed_path_sees_the_holds() {
        let mut held = Held::default();
        assert_eq!(held.version, 0);
        held.hold((1, 10), held_file(1));
        assert!(held.version > 0);
        let view = held.view();
        assert!(view.refuses(Some((1, 10)), || Some(fid(&[1; 8])), Some("/home/dev/anything"), || true));
        assert!(!view.refuses(Some((1, 11)), || None, Some("/home/dev/.bashrc"), || true), "the record was read, so only what is held");
        assert!(!view.refuses(None, || None, None, || true));
    }

    /// Each folder's path is read once and kept, until a folder is renamed,
    /// which may change the path of every folder below it.
    #[test]
    fn folder_paths_are_kept_until_a_folder_is_renamed() {
        let mut dirs = DirPaths::default();
        let mut reads = 0;
        let mut read = |_: &Fid| {
            reads += 1;
            Some("/home/dev/.config".to_owned())
        };
        assert_eq!(dirs.get(&fid(&[1]), &mut read).as_deref(), Some("/home/dev/.config"));
        assert_eq!(dirs.get(&fid(&[1]), &mut read).as_deref(), Some("/home/dev/.config"));
        dirs.clear();
        assert_eq!(dirs.get(&fid(&[1]), &mut read).as_deref(), Some("/home/dev/.config"));
        assert_eq!(reads, 2);
        // A path that could not be read is not kept.
        assert_eq!(dirs.get(&fid(&[2]), &mut |_: &Fid| None), None);
        assert_eq!(dirs.get(&fid(&[2]), &mut |_: &Fid| Some("/x".to_owned())).as_deref(), Some("/x"));
        for n in 0..DIRS as u64 + 1 {
            dirs.get(&fid(&n.to_ne_bytes()), &mut |_: &Fid| Some("/y".to_owned()));
        }
        assert!(dirs.len() <= DIRS);
    }

    /// The start's walk notes each place's file, and what a place's symbolic
    /// link names, going down only into folders that hold places, following no
    /// folder's link, within its budget.
    #[test]
    fn the_start_walk_notes_each_place_by_its_inode() {
        use std::os::unix::fs::MetadataExt;
        let tmp = std::env::temp_dir().join(format!("guard-walk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let home = tmp.join("home");
        for d in ["places/deep", "other", "dotfiles", "linked"] {
            std::fs::create_dir_all(home.join(d)).expect("folders");
        }
        for f in ["start", "places/a", "places/deep/b", "other/c", "dotfiles/rc", "linked/d"] {
            std::fs::write(home.join(f), "x").expect("files");
        }
        std::os::unix::fs::symlink(home.join("dotfiles/rc"), home.join("rc")).expect("a file's link");
        std::os::unix::fs::symlink(home.join("linked"), home.join("places/link")).expect("a folder's link");
        let root = home.to_string_lossy().into_owned();
        let place = |p: &str| p.ends_with("/start") || p.ends_with("/rc") || p.contains("/places/");
        let descend = |p: &str| p == root || p.contains("/places");
        let key = |f: &str| {
            let m = std::fs::metadata(home.join(f)).expect("stat");
            (m.dev(), m.ino())
        };
        // Each file's identity, as the daemon reads it from a handle: here
        // the path and whether a link was followed, so each is told apart.
        let ident = |p: &str, follow: bool| Ident::of_handle(Fid { fsid: FS, kind: i32::from(follow), handle: p.as_bytes().to_vec() });
        let mut known = Known::default();
        let walked = walk_places(std::slice::from_ref(&root), 1_000, &place, &descend, &ident, &mut known, &crate::shares::Guard::none());
        assert!(walked.complete);
        let mut at = |f: &str, follow: bool| known.place_of(key(f), || ident(&format!("{root}/{f}"), follow)).cloned();
        assert_eq!(at("start", false), Some(Place { path: format!("{root}/start"), direct: true }));
        assert_eq!(at("places/a", false).map(|p| p.direct), Some(true));
        assert_eq!(at("places/deep/b", false).map(|p| p.direct), Some(true));
        assert_eq!(at("other/c", false), None, "a folder that holds no place");
        assert_eq!(at("linked/d", false), None, "a folder's link is not followed");
        let target = key("dotfiles/rc");
        assert_eq!(known.place_of(target, || ident(&format!("{root}/rc"), true)), Some(&Place { path: format!("{root}/rc"), direct: false }), "what the link names");
        let link = std::fs::symlink_metadata(home.join("rc")).expect("lstat");
        assert_eq!(known.place_of((link.dev(), link.ino()), || ident(&format!("{root}/rc"), false)).map(|p| p.direct), Some(true), "the link itself");
        // Out of budget: what was found is kept, and the walk says so.
        let mut few = Known::default();
        assert!(!walk_places(std::slice::from_ref(&root), 2, &place, &descend, &ident, &mut few, &crate::shares::Guard::none()).complete);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// The start's walk looks at nothing on a share: a folder that holds a
    /// mount of one, and a link that leads to one, are passed over, and the
    /// places beside them are noted as before.
    #[test]
    fn the_start_walk_passes_over_a_share_and_a_link_to_one() {
        let tmp = std::env::temp_dir().join(format!("guard-walk-share-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("a folder");
        let tmp = std::fs::canonicalize(&tmp).expect("a real path");
        let home = tmp.join("home");
        for d in ["places/nas", "places/local", "other"] {
            std::fs::create_dir_all(home.join(d)).expect("folders");
        }
        for f in ["places/nas/a", "places/local/b", "other/c", "start", "nas-rc"] {
            std::fs::write(home.join(f), "x").expect("files");
        }
        std::os::unix::fs::symlink(home.join("places/nas/a"), home.join("places/link")).expect("a link into the share");
        let root = home.to_string_lossy().into_owned();
        let table = format!("24 1 8:2 / / rw - ext4 /dev/a rw\n25 24 0:40 / {root}/places/nas rw - nfs4 n:/ rw\n");
        let guard = crate::shares::Guard::of(crate::shares::Table::from_bytes(table.as_bytes()));
        let place = |p: &str| p.ends_with("/start") || p.contains("/places/");
        let descend = |p: &str| p == root || p.contains("/places");
        let ident = |p: &str, follow: bool| Ident::of_handle(Fid { fsid: FS, kind: i32::from(follow), handle: p.as_bytes().to_vec() });
        let key = |f: &str| {
            use std::os::unix::fs::MetadataExt;
            let m = std::fs::metadata(home.join(f)).expect("stat");
            (m.dev(), m.ino())
        };
        let mut known = Known::default();
        assert!(walk_places(std::slice::from_ref(&root), 1_000, &place, &descend, &ident, &mut known, &guard).complete);
        assert!(known.place_of(key("places/local/b"), || ident(&format!("{root}/places/local/b"), false)).is_some(), "a local place beside it is noted");
        assert!(known.place_of(key("start"), || ident(&format!("{root}/start"), false)).is_some());
        assert!(known.place_of(key("places/nas/a"), || ident(&format!("{root}/places/nas/a"), false)).is_none(), "a share's is not looked at, nor named by a link to it");
        // A root that is a share's is not walked at all, and a file a share is mounted on is not looked at.
        let whole = format!("24 1 8:2 / / rw - ext4 /dev/a rw\n25 24 0:40 / {root} rw - nfs4 n:/ rw\n");
        let mut none = Known::default();
        let walked = walk_places(std::slice::from_ref(&root), 1_000, &place, &descend, &ident, &mut none, &crate::shares::Guard::of(crate::shares::Table::from_bytes(whole.as_bytes())));
        assert_eq!(walked.visited, 0, "nothing of a share's root is read");
        assert!(none.place_of(key("start"), || ident(&format!("{root}/start"), false)).is_none());
        let file = format!("24 1 8:2 / / rw - ext4 /dev/a rw\n25 24 0:40 / {root}/start rw - nfs4 n:/f rw\n");
        let mut one = Known::default();
        walk_places(std::slice::from_ref(&root), 1_000, &place, &descend, &ident, &mut one, &crate::shares::Guard::of(crate::shares::Table::from_bytes(file.as_bytes())));
        assert!(one.place_of(key("start"), || ident(&format!("{root}/start"), false)).is_none(), "a file a share is mounted on is not looked at");
        assert!(one.place_of(key("places/local/b"), || ident(&format!("{root}/places/local/b"), false)).is_some(), "the rest is");
        let mut open = Known::default();
        walk_places(std::slice::from_ref(&root), 1_000, &place, &descend, &ident, &mut open, &crate::shares::Guard::none());
        assert!(open.place_of(key("places/nas/a"), || ident(&format!("{root}/places/nas/a"), false)).is_some(), "with no guard it is, so the guard is what passes it over");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A session writes a file where it may, its project's settings, and
    /// moves it to where it may not: known at the one, it is not the other's
    /// own, whichever place that is. What is put back where it was is.
    #[test]
    fn a_file_known_at_one_place_is_not_anothers_own() {
        use model::AgentKind::ClaudeCode;
        let lib = "/home/dev/.npm-global/lib/node_modules/@anthropic-ai";
        let program = format!("{lib}/claude-code/bin/claude.exe");
        let extension = "/home/dev/.vscode/extensions/anthropic.claude-code-2.1.0-linux-x64/resources/native-binary/claude";
        let settings = "/home/dev/work/app/.claude/settings.json";
        let key = (1, 2);
        let (id, handle) = (Ident::of_handle(fid(&[1; 8])), || Some(fid(&[1; 8])));
        let put = |known: &mut Known, to: &str| {
            let own = known.place_of(key, || id.clone()).is_some_and(|p| p.owns(to));
            act(FAN_MOVED_TO, Object::File, refused(), Seen { opened: false, known: true, own })
        };
        let mut known = Known::default();
        known.place(key, id.clone(), settings);
        for to in [&program, extension, "/home/dev/.bashrc", "/home/dev/.config/autostart/x.desktop", "/home/dev/other/.claude/settings.json"] {
            assert!(matches!(put(&mut known, to), Act::Hold(_)), "{to}");
            let file = program_file(&known, &Held::default(), key, handle(), |_| true);
            assert!(crate::decide::why_not_kept(&program, file).is_some() && crate::decide::why_not_kept(extension, file).is_some(), "{to}: if it were not held");
        }
        assert!(matches!(put(&mut known, settings), Act::Tell(t) if t.reason == PUT_BACK), "its own place");
        // The developer's, what an install script names in its package, and
        // what an agent writes beside its own and renames.
        let build = "/home/dev/.local/share/claude/versions/2.1.0";
        for (at, to, own) in [
            ("/home/dev/.bashrc", "/home/dev/.bashrc", true),
            ("/home/dev/.bashrc", "/home/dev/.zshrc", false),
            ("/home/dev/.bashrc", "/home/dev/.BASHRC", false),
            ("/home/dev/.config/autostart/Own.desktop", "/home/dev/.config/autostart/own.desktop", false),
            (&format!("{build}.tmp.42.1700"), build, true),
            (settings, build, false),
            ("/home/dev/.local/share/claude/versions/2.0.9", build, false),
            (program.as_str(), program.as_str(), true),
            (&format!("{lib}/claude-code-linux-x64/claude"), &program, true),
            (&format!("{lib}/.claude-code-Ab12Cd34/bin/claude.exe"), &program, false),
            (extension, &program, false),
            (&program, extension, false),
            (&program, "/home/dev/.npm-other/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe", false),
        ] {
            let mut known = Known::default();
            assert!(known.pin(key, id.clone(), at, true));
            assert_eq!(matches!(put(&mut known, to), Act::Tell(_)), own, "{at} to {to}");
            assert!(!Place { path: at.to_owned(), direct: false }.owns(to), "what a link at {at} names");
        }
        // Held, it passes for no agent's wherever it was known.
        let mut known = Known::default();
        known.place(key, id.clone(), &program);
        let mut held = Held::default();
        assert_eq!(crate::decide::why_not_kept(&program, program_file(&known, &held, key, handle(), |_| true)), None);
        assert!(crate::decide::why_not_kept(&program, program_file(&known, &held, key, Some(fid(&[9; 8])), |_| true)).is_some(), "another file of its number");
        assert!(held.hold(key, HeldFile::new(fid(&[1; 8]), &program, "7.1")));
        assert!(crate::decide::why_not_kept(&program, program_file(&known, &held, key, handle(), |_| true)).is_some_and(|w| w.contains("a session put")));
        for (handle, marked, watched) in [(handle(), true, true), (handle(), false, false), (None, false, true)] {
            assert_eq!(program_file(&known, &held, key, handle, |_| marked).watched, watched);
        }
        assert!(crate::decide::native_agent_program(ClaudeCode, &program));
        let src = include_str!("daemon.rs");
        for wired in [
            "map_or((false, false), |p| (true, p.owns(path)));",
            "is_some_and(|p| p.owns(&e.path)) && !h.has(e.key)",
            "notes::program_file(&n.known, &n.held, key, handle, |fsid| n.group.marked(fsid))",
            "n.known.named_outside(k, ident, &path);",
            "if d.would == Verdict::Deny { n.known.named_outside(k, ident(), path) }",
            "let npms_library = notes::is_npms_library(note.mask, &path, || {",
            "let place = npms_library || policy::persist::places_on(",
            "let over_program = !npms_library && {\n",
            "notes::puts_over_a_program(\n",
            "|| j.procs.writer(pid) == Writer::NoSession,\n            || note.child",
            "found |= notes::another_program(e.link, known.place_of(e.key, || e.ident.clone()), &e.path)",
            "|p: &str| programs.any_below(p) || policy::persist::marks_agent_install_on_linux(p);",
            "&policy::persist::holds_agent_program_on_linux, &policy::persist::marks_agent_install_on_linux, &mut",
            "over_program.then(|| refused(",
            // A milder word on a link does not answer before them.
            "    if !folder && !npms_library && !over_program && links_elsewhere(",
            "    if !place && !over_program {\n",
            "|| link && known.programs().any_below(p))",
            "policy::persist::hold_descends_on(policy::Platform::Linux, p) || programs.any_below(p)",
            "policy::persist::planted_on(policy::Platform::Linux, p).is_some() || programs.any_below(p)",
            "&& notes::brings_programs(note.mask, object, &path, npms_library)",
            "if !e.link && !held.has(e.key) {\n                            known.place(e.key, e.ident, &e.path);",
            "notes::managers_link_is_own(t.uid, t.path.as_deref(), known, held)",
            "let _ = shared.agent_programs.set((known.programs(), !short.is_empty()));",
            "crate::agent_walk::walk(&homes, &elsewhere, &table, PROGRAMS_WALK,",
        ] {
            assert_eq!(src.matches(wired).count(), 1, "the daemon no longer has {wired}");
        }
    }

    /// What the developer moves is known at its new place, and what a session
    /// moves is known where it was; an agent's program under two names, by
    /// the agent's.
    #[test]
    fn a_files_place_is_where_the_developer_last_put_it() {
        let at = |k: &mut Known, key| k.place_of(key, || Ident::UNKNOWN).map(|p| (p.path.clone(), p.direct));
        let id = || Ident::of_handle(fid(&[1; 8]));
        let known_at = |k: &Known, key| k.known_at(key, || Some(fid(&[1; 8]))).map(str::to_owned);
        let program = "/home/dev/.local/share/claude/versions/2.1.0";
        for pinned in [true, false] {
            let mut k = Known::with_limits(usize::from(pinned), 9);
            k.pin((1, 1), id(), "/home/dev/.bashrc", true);
            k.place((1, 1), id(), "/home/dev/.bashrc");
            k.named_outside((1, 1), id(), "/home/dev/.zshrc");
            assert_eq!(known_at(&k, (1, 1)).as_deref(), Some("/home/dev/.zshrc"), "{pinned}");
            assert_eq!(k.view().keys(), k.rebuilt());
        }
        let mut k = Known::default();
        k.pin((1, 1), id(), "/home/dev/.bashrc", true);
        k.place((1, 1), id(), "/home/dev/work/app/.claude/settings.json");
        assert_eq!(known_at(&k, (1, 1)).as_deref(), Some("/home/dev/.bashrc"), "a session's move of it");
        for (first, second) in [("/home/dev/.local/bin/claude", program), (program, "/home/dev/.local/bin/claude")] {
            let mut k = Known::default();
            k.pin((1, 2), Ident::UNKNOWN, first, true);
            k.pin((1, 2), Ident::UNKNOWN, second, true);
            assert_eq!(at(&mut k, (1, 2)), Some((program.to_owned(), true)), "found as {first} first");
            k.named_outside((1, 2), Ident::UNKNOWN, "/home/dev/.local/bin/claude");
            assert_eq!(at(&mut k, (1, 2)), Some((program.to_owned(), true)));
            assert_eq!(k.programs().files(1), (vec![(1, 2)], true));
            assert_eq!(k.programs().files(0), (vec![], false));
            assert!(k.programs().any_below("/home/dev/.local/share") && !k.programs().any_below("/home/dev/.local/shar"));
            assert!(!k.programs().any_below("/home/dev/.local/bin") && !k.programs().any_below(program));
            k.forget((1, 2));
            assert_eq!(k.programs().files(1), (vec![], true), "held, it is none");
        }
        let mut k = Known::default();
        k.pin((1, 3), id(), program, false);
        assert_eq!((known_at(&k, (1, 3)), k.programs().files(1).0.len()), (None, 0), "what a link there names");
    }

    #[test]
    fn a_folder_named_npms_library_is_one_by_what_it_holds() {
        let lib = "/home/dev/.tools/lib";
        let moved = FAN_MOVED_TO | FAN_ONDIR;
        assert!(is_npms_library(moved, lib, || Some(true)));
        assert!(is_npms_library(moved, lib, || None), "too large to be seen whole");
        assert!(!is_npms_library(moved, lib, || Some(false)));
        let never = || -> Option<bool> { panic!("looked in") };
        assert!(!is_npms_library(FAN_MOVED_TO, lib, never) && !is_npms_library(FAN_CREATE | FAN_ONDIR, lib, never) && !is_npms_library(moved, "/home/dev/.tools/libs", never));
    }

    #[test]
    fn a_link_put_in_place_of_the_folders_above_an_agents_program_is_seen() {
        let mut k = Known::default();
        k.pin((1, 2), Ident::UNKNOWN, "/home/dev/.npm-global/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe", true);
        let never = || -> Object { panic!("looked at") };
        let unwalked = || -> Option<bool> { panic!("walked") };
        let over = |mask, path: &str, object| puts_over_a_program(mask, path, &k.programs(), || false, || object, unwalked);
        for path in ["/home/dev/.npm-global", "/home/dev/.npm-global/lib", "/home/dev/.npm-global/lib/node_modules"] {
            assert!(over(FAN_CREATE, path, Object::Link) && over(FAN_MOVED_TO, path, Object::Link), "{path}");
            assert!(!over(FAN_CREATE, path, Object::File) && !over(FAN_CREATE | FAN_ONDIR, path, Object::Folder) && !over(FAN_MOVED_FROM, path, Object::Link), "{path}");
            for (finds, is) in [(Some(true), true), (None, true), (Some(false), false)] {
                assert_eq!(puts_over_a_program(FAN_MOVED_TO | FAN_ONDIR, path, &k.programs(), || false, never, || finds), is, "a folder moved to {path}: {finds:?}");
            }
            assert!(!puts_over_a_program(FAN_CREATE, path, &k.programs(), || true, never, unwalked), "the developer's");
            assert!(!puts_over_a_program(FAN_MOVED_TO | FAN_ONDIR, path, &k.programs(), || true, never, unwalked), "the developer's");
        }
        // The usual prefix's library is a place of its own, whose rule tells
        // of a link there and lets it be: so a place is asked about too.
        let lib = "/home/dev/.npm-global/lib";
        assert!(policy::persist::places_on(policy::Platform::Linux, lib, true) && over(FAN_CREATE, lib, Object::Link));
        let unasked = || -> bool { panic!("asked who") };
        for path in ["/home/dev/.npm-global/bin", "/home/dev/.npm"] {
            assert!(!puts_over_a_program(FAN_CREATE, path, &k.programs(), unasked, never, unwalked));
        }
        let program = "/home/dev/.npm-global/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe";
        let place = Place { path: program.to_owned(), direct: true };
        assert!(!another_program(false, Some(&place), program), "moved away and back");
        assert!(another_program(false, None, program) && another_program(true, Some(&place), program) && another_program(true, None, "/home/dev/.npm-global/lib"));
    }

    /// Where an agent that is a script is installed: npm's prefix, the package,
    /// and each folder above it from the prefix down.
    const SCRIPTS: [(&str, &str, &[&str]); 5] = [
        ("/home/dev/.npm-global", "@google/gemini-cli", &["", "/lib", "/lib/node_modules", "/lib/node_modules/@google"]),
        ("/home/dev/.tools", "@google/gemini-cli", &["", "/lib", "/lib/node_modules", "/lib/node_modules/@google"]),
        ("/home/dev/.tools", "@openai/codex", &["", "/lib", "/lib/node_modules", "/lib/node_modules/@openai"]),
        ("/home/dev/a/b/npm", "@anthropic-ai/claude-code", &["", "/lib", "/lib/node_modules", "/lib/node_modules/@anthropic-ai"]),
        ("/home/linuxbrew/.linuxbrew/Cellar/gemini-cli/0.74.0/libexec", "@google/gemini-cli", &["", "/lib", "/lib/node_modules", "/lib/node_modules/@google"]),
    ];

    fn script_installed(prefix: &str, name: &str) -> (Known, String) {
        let manifest = format!("{prefix}/lib/node_modules/{name}/package.json");
        let mut k = Known::default();
        assert!(k.pin((1, 2), Ident::UNKNOWN, &manifest, true));
        (k, manifest)
    }

    #[test]
    fn a_link_put_in_place_of_the_folders_above_a_script_agents_package_is_seen() {
        let unlooked = || -> Object { panic!("looked at") };
        let unwalked = || -> Option<bool> { panic!("walked") };
        for (prefix, name, above) in SCRIPTS {
            let (mut k, manifest) = script_installed(prefix, name);
            let package = format!("{prefix}/lib/node_modules/{name}");
            for path in above.iter().map(|a| format!("{prefix}{a}")).chain([package.clone()]) {
                let over = |mask, object| puts_over_a_program(mask, &path, &k.programs(), || false, || object, unwalked);
                // A link made, one renamed in, and one exchanged with the
                // folder, wherever it leads and if it leads nowhere yet.
                assert!(over(FAN_CREATE, Object::Link) && over(FAN_MOVED_TO, Object::Link), "{path}");
                assert!(!over(FAN_MOVED_FROM, Object::Link), "the folder moved away: {path}");
                assert!(!over(FAN_CREATE, Object::File) && !over(FAN_CREATE | FAN_ONDIR, Object::Folder), "{path}");
                // A folder renamed in, or exchanged, by what is in it.
                for (finds, is) in [(Some(true), true), (None, true), (Some(false), false)] {
                    assert_eq!(puts_over_a_program(FAN_MOVED_TO | FAN_ONDIR, &path, &k.programs(), || false, unlooked, || finds), is, "{path}: {finds:?}");
                }
                for mask in [FAN_CREATE, FAN_MOVED_TO, FAN_MOVED_TO | FAN_ONDIR] {
                    assert!(!puts_over_a_program(mask, &path, &k.programs(), || true, unlooked, unwalked), "the developer's: {path}");
                }
            }
            // What a folder moved in has: a link, another install's package,
            // one of no install known, and the package that was there.
            let program = |path: &str| k.programs().any_below(path) || policy::persist::marks_agent_install_on_linux(path);
            assert!(program(&format!("{prefix}/lib")) && program(&manifest) && !program(&format!("{package}/README.md")));
            let there = Place { path: manifest.clone(), direct: true };
            let other = Place { path: manifest.replace(prefix, "/home/dev/.other"), direct: true };
            assert!(another_program(true, None, &format!("{prefix}/lib")) && another_program(false, Some(&other), &manifest) && another_program(false, None, &manifest));
            assert!(!another_program(false, Some(&there), &manifest), "moved away and back");
            k.forget((1, 2));
            assert!(!k.programs().any_below(prefix), "held, it is none");
        }
    }

    /// What `npm link`, nvm, fnm, mise and Homebrew swap is a link beside an
    /// install, never one above it, so not even who made it is asked.
    #[test]
    fn a_version_managers_links_are_put_over_no_agents_package() {
        let unasked = || -> bool { panic!("asked who") };
        let unlooked = || -> Object { panic!("looked at") };
        for (prefix, links) in [
            ("/home/dev/.nvm/versions/node/v24.1.0", &["/home/dev/.nvm/current", "/home/dev/.nvm/versions/node/v24.1.0/lib/node_modules/mine", "/home/dev/.nvm/versions/node/v24.1.0/bin/gemini"][..]),
            ("/home/dev/.local/share/fnm/node-versions/v24.1.0/installation", &["/home/dev/.local/share/fnm/aliases/default", "/home/dev/.local/state/fnm_multishells/42_1700"]),
            ("/home/dev/.local/share/mise/installs/node/24.1.0", &["/home/dev/.local/share/mise/installs/node/24", "/home/dev/.local/share/mise/installs/node/latest"]),
            ("/home/linuxbrew/.linuxbrew/Cellar/gemini-cli/0.74.0/libexec", &["/home/linuxbrew/.linuxbrew/opt/gemini-cli", "/home/linuxbrew/.linuxbrew/bin/gemini"]),
            ("/home/dev/.npm-global", &["/home/dev/.npm-global/lib/node_modules/mine", "/home/dev/.npm-global/lib/node_modules/@google/mine", "/home/dev/.npm-global/bin/mine"]),
        ] {
            let (k, _) = script_installed(prefix, "@google/gemini-cli");
            for link in links {
                assert!(!puts_over_a_program(FAN_CREATE, link, &k.programs(), unasked, unlooked, || None), "{link}");
                assert!(!puts_over_a_program(FAN_MOVED_TO, link, &k.programs(), unasked, unlooked, || None), "{link}");
            }
        }
    }

    /// A program that is given a manifest's name as well is still the program,
    /// and may read its login; another file of its number is not it.
    #[test]
    fn a_manifests_name_takes_no_programs_place() {
        let program = "/home/dev/.local/share/claude/versions/2.1.0";
        let manifest = "/home/dev/.tools/lib/node_modules/@google/gemini-cli/package.json";
        let id = |n: u8| Ident::of_handle(fid(&[n; 8]));
        let at = |k: &Known, n: u8| k.known_at((1, 1), || Some(fid(&[n; 8]))).map(str::to_owned);
        for pinned in [true, false] {
            for outside in [true, false] {
                let mut k = Known::with_limits(9, 9);
                if pinned {
                    k.pin((1, 1), id(1), program, true);
                } else {
                    k.learned.insert((1, 1), Entry { place: Place { path: program.to_owned(), direct: true }, ident: id(1) });
                }
                if outside { k.named_outside((1, 1), id(1), manifest) } else { k.place((1, 1), id(1), manifest) }
                assert_eq!(at(&k, 1).as_deref(), Some(program), "{pinned} {outside}");
                assert_eq!(k.programs().files(9), (vec![(1, 1)], true));
                if outside { k.named_outside((1, 1), Ident::UNKNOWN, manifest) } else { k.place((1, 1), Ident::UNKNOWN, manifest) }
                assert_eq!((at(&k, 1).as_deref(), at(&k, 2)), (Some(program), None), "its handle is kept");
                k.named_outside((1, 1), id(2), manifest);
                assert_eq!(at(&k, 2).as_deref(), Some(manifest), "another file");
                assert_eq!(k.programs().files(9), (vec![], true));
            }
        }
    }

    /// npm's update puts a new manifest where the old one was, and an install
    /// is known from its first; neither is among the programs that may read a
    /// login, nor forgotten for a flood of other files.
    #[test]
    fn a_script_agents_package_the_developer_installs_or_updates_is_known() {
        let manifest = "/home/dev/.tools/lib/node_modules/@google/gemini-cli/package.json";
        let mut k = Known::with_limits(1, 4);
        k.pin((1, 1), Ident::UNKNOWN, "/home/dev/.bashrc", true);
        assert!(!k.programs().any_below("/home/dev/.tools"));
        for (n, id) in [(2, 1), (3, 2)] {
            k.named_outside((1, n), Ident::of_handle(fid(&[id; 8])), manifest);
            for other in 0..9 {
                k.named_outside((2, 10 * n + other), Ident::UNKNOWN, &format!("/home/dev/.config/autostart/{other}.desktop"));
            }
            assert!(k.programs().any_below("/home/dev/.tools"));
            assert_eq!(k.known_at((1, n), || Some(fid(&[id; 8]))), Some(manifest));
        }
        assert_eq!(k.programs().files(9), (vec![], true), "no program");
    }

    #[test]
    fn a_folder_the_developer_moves_in_is_looked_into_where_programs_are_kept() {
        let extension = "/home/dev/.vscode/extensions/anthropic.claude-code-2.1.0-linux-x64";
        assert!(brings_programs(FAN_MOVED_TO | FAN_ONDIR, Object::Folder, extension, false));
        assert!(brings_programs(FAN_MOVED_TO | FAN_ONDIR, Object::Folder, "/home/dev/.npm-global/lib", true));
        assert!(!brings_programs(FAN_MOVED_TO | FAN_ONDIR, Object::Folder, "/home/dev/work", false));
        assert!(!brings_programs(FAN_CREATE | FAN_ONDIR, Object::Folder, extension, false) && !brings_programs(FAN_MOVED_TO, Object::Link, extension, false));
    }

    /// A link the user's service manager makes in a unit's place while a
    /// session runs is the session's unless what it names is the developer's
    /// own or root's.
    #[test]
    fn the_service_managers_links_are_judged_by_what_they_name() {
        assert!(unit_place("/home/dev/.config/systemd/user/x.service"));
        assert!(unit_place("/home/dev/.config/systemd/user/default.target.wants/x.service"));
        assert!(unit_place("/home/dev/.local/share/systemd/user/x.service"));
        assert!(!unit_place("/etc/systemd/system/x.service"), "root's, which the user's manager cannot write");
        assert!(!unit_place("/home/dev/.config/autostart/x.desktop"));
        assert!(managers_link_is_own(0, Some("/usr/lib/systemd/user/pipewire.service"), None, false));
        assert!(managers_link_is_own(1000, Some("/home/dev/.config/systemd/user/mine.service"), None, false));
        let at = |path: &str, direct| Place { path: path.to_owned(), direct };
        let unit = at("/home/dev/.config/systemd/user/mine.service", true);
        assert!(managers_link_is_own(1000, Some("/home/dev/units/mine.service"), Some(&unit), false));
        for known in [at("/home/dev/work/app/.claude/settings.json", true), at("/home/dev/.bashrc", true), at(&unit.path, false)] {
            assert!(!managers_link_is_own(1000, Some("/home/dev/units/mine.service"), Some(&known), false), "known, but at no unit's place: {known:?}");
        }
        assert!(!managers_link_is_own(1000, Some("/home/dev/.cache/x.service"), None, false));
        assert!(!managers_link_is_own(1000, None, None, false));
        let elsewhere = "/home/dev/work/app/.claude/skills/x.service";
        assert!(policy::persist::planted_on(policy::Platform::Linux, elsewhere).is_some() && !managers_link_is_own(1000, Some(elsewhere), None, false), "a place, but none of a unit's");
        assert!(!managers_link_is_own(0, Some("/usr/lib/systemd/user/x.service"), Some(&unit), true), "held");
    }

    /// A start-up entry is recorded however it is put in place, and nothing
    /// else is; the daemon asks only once no session is known to have done it.
    #[test]
    fn a_start_up_entry_is_known_however_it_is_put() {
        use model::EventKind::{AuthCreate, AuthLink, AuthRename};
        let unit = "/home/dev/.config/systemd/user/x.service";
        for at in [unit, "/home/dev/.config/autostart/x.desktop", "/etc/systemd/system/x.service", "/var/spool/cron/crontabs/dev"] {
            for (mask, object, event) in [
                (FAN_CREATE, Object::Empty, AuthCreate),
                (FAN_CREATE, Object::File, AuthCreate),
                (FAN_CREATE, Object::Gone, AuthCreate),
                (FAN_CREATE, Object::Link, AuthLink),
                (FAN_CREATE, Object::LinkedFile, AuthLink),
                (FAN_MOVED_TO, Object::File, AuthRename),
                (FAN_MOVED_TO, Object::Link, AuthRename),
            ] {
                assert_eq!(entry_put(mask, object, at), Some(event), "{at} {object:?}");
            }
        }
        assert_eq!(entry_put(FAN_CREATE | FAN_ONDIR, Object::Folder, "/home/dev/.config/systemd/user/x.service"), None, "a folder");
        assert_eq!(entry_put(FAN_CREATE, Object::Special, unit), None);
        for at in ["/home/dev/work/app/x.service", "/home/dev/.bashrc", "/tmp/x.desktop", "/etc/systemd/system/guardd-linux.service", "/etc/systemd/user/guard-notify.service"] {
            assert_eq!(entry_put(FAN_CREATE, Object::File, at), None, "{at}");
        }
        let setup = include_str!("../../../packaging/linux/guard-setup.sh");
        for at in INSTALLED {
            assert_eq!(entry_put(FAN_MOVED_TO, Object::File, at), None, "{at}");
            let (folder, name) = at.rsplit_once('/').unwrap();
            assert!(setup.contains(folder) && setup.contains(name), "the installer writes {at}");
        }
        let src = include_str!("daemon.rs");
        let on_note = &src[src.find("\nfn on_note(").expect("on_note")..];
        let outside = on_note.find("        Writer::NoSession => {\n").expect("outside every session");
        let unknown = on_note.find("        Writer::Unknown => {\n").expect("the next arm");
        let recorded = on_note.find("record_entry(j, &note, object, &path);").expect("the record");
        assert!((outside..unknown).contains(&recorded) && src.matches("record_entry(j, ").count() == 1);
        // A link the service manager made for a session is judged, and returned
        // from, before it.
        let manager = &on_note[outside..recorded];
        let judged = manager.find("let tag = strict_tag(SERVICE_MANAGER);").expect("the service manager's link");
        assert!(manager[judged..].contains("&tag, None);\n                    return;\n"));
    }

    /// The mounts, as `/proc/self/mountinfo` gives them, with the local file
    /// systems among them.
    #[test]
    fn mountinfo_gives_each_mount_and_the_local_ones() {
        let text = "\
22 1 252:0 / / rw,relatime shared:1 - ext4 /dev/mapper/vg-root rw
23 22 0:21 / /proc rw,nosuid shared:12 - proc proc rw
24 22 252:1 / /var rw,relatime shared:2 - xfs /dev/vdb rw
25 22 0:30 / /run rw shared:5 - tmpfs tmpfs rw,mode=755
26 22 7:1 / /snap/core/1 ro shared:9 - squashfs /dev/loop1 ro
27 22 252:2 / /home/dev/my\\040disk rw master:3 - btrfs /dev/vdc rw
28 22 252:3 / /boot/efi rw - vfat /dev/vda1 rw
bad line
";
        let all = mounts(text);
        assert_eq!(all.len(), 7);
        assert_eq!(all[5], (27, "/home/dev/my disk".to_owned(), "btrfs".to_owned()));
        assert_eq!(local_mount_points(text), vec!["/", "/var", "/home/dev/my disk", "/boot/efi"]);
    }

    #[test]
    fn an_open_of_a_held_file_is_refused_under_r_013() {
        let d = held_open();
        assert_eq!((d.would, d.rule, d.reason), (Verdict::Deny, Some("R-013"), HELD_OPEN));
    }

    /// The catch-up before an open of a place reads notifications alone,
    /// batch after batch while any are left and the open may still wait,
    /// and no process event: those made before the open were applied, and
    /// none made after it may be.
    #[test]
    fn catch_up_reads_notifications_alone_while_any_are_left_and_time_allows() {
        // None left: nothing read.
        let mut reads = 0;
        assert!(!catch_up(false, || {
            reads += 1;
            false
        }, || true));
        assert_eq!(reads, 0);
        // Three batches left, then none: three reads.
        let mut batches = 3;
        assert!(!catch_up(true, || {
            batches -= 1;
            batches > 0
        }, || true));
        assert_eq!(batches, 0);
        // Out of time after two reads: some still left, said so.
        let (mut reads, mut checks) = (0, 0);
        assert!(catch_up(true, || {
            reads += 1;
            true
        }, || {
            checks += 1;
            checks <= 2
        }));
        assert_eq!(reads, 2);
    }
}
