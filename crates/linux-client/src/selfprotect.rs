//! What a session runs and writes that bears on Guard itself, read from
//! the kernel's own records: the file a program's run opens, for R-027
//! (`policy::privilege`); which file systems hold programs whose set-ID
//! bits the kernel honours, so their runs are seen at all; and, for R-008's
//! Linux form (`policy::tamper::decide_linux_open`), whether an open
//! writes, which fanotify does not say, from the opener's own system call.
//! Nothing here opens a file on a marked file system: `fstat` of an
//! event's descriptor, `stat` of a path, and reads of `/proc`, which is
//! never marked.

use policy::privilege::{self, Gids, Run};

/// What R-027 reads of a file: its device and inode, its mode, and its
/// owner and group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileId {
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

impl FileId {
    pub fn of(m: &std::fs::Metadata) -> FileId {
        use std::os::unix::fs::MetadataExt;
        FileId { dev: m.dev(), ino: m.ino(), mode: m.mode(), uid: m.uid(), gid: m.gid() }
    }
}

/// The run of the file `f`, with the places R-027 names looked up by
/// `id_at`, which gives the device and inode of the file at a path,
/// following links, as `stat` does. The allow list is looked up only for a
/// set-ID file. Whether the process has `no_new_privs` is left for the
/// caller, which reads it only when it decides.
#[cfg(test)]
pub fn file_run(f: &FileId, gids: impl Into<Gids>, id_at: impl Fn(&str) -> Option<(u64, u64)>) -> Run {
    file_run_with(f, None, gids, id_at)
}

/// [`file_run`] with the file's `security.capability` attribute, if it has
/// one.
pub fn file_run_with(f: &FileId, caps: Option<&[u8]>, gids: impl Into<Gids>, id_at: impl Fn(&str) -> Option<(u64, u64)>) -> Run {
    let set_id = privilege::set_id(f.mode, f.uid, f.gid, gids)
        .or_else(|| caps.is_some_and(privilege::capabilities_raise).then_some(privilege::SetId::Capabilities));
    let is = |places: &[&str]| places.iter().any(|p| id_at(p) == Some((f.dev, f.ino)));
    Run {
        set_id,
        allowed: set_id.is_some() && is(&privilege::ALLOWED),
        asks_root: is(&privilege::ASKS_ROOT),
        no_new_privs: false,
    }
}

/// One mount whose file system may hold a program whose set-ID bits the
/// kernel honours, as `/proc/self/mountinfo` lists it
/// (`proc_pid_mountinfo(5)`): its mount ID, its device as `major:minor`,
/// and its mount point with its escapes undone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuidMount {
    pub id: u64,
    pub dev: String,
    pub point: String,
}

/// Every mount without `nosuid`, in the order `mountinfo` lists them. An
/// automounter's own mount is left out, since a mark on it would mount what
/// it stands for.
pub fn suid_mounts(mountinfo: &str) -> Vec<SuidMount> {
    let mut out: Vec<SuidMount> = Vec::new();
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let Some(dash) = fields.iter().position(|f| *f == "-") else {
            continue;
        };
        let (Some(id), Some(dev), Some(point), Some(options), Some(fstype)) =
            (fields.first().and_then(|i| i.parse().ok()), fields.get(2), fields.get(4), fields.get(5), fields.get(dash + 1))
        else {
            continue;
        };
        if dash < 6 || options.split(',').any(|o| o == "nosuid") || *fstype == "autofs" {
            continue;
        }
        out.push(SuidMount { id, dev: (*dev).to_owned(), point: unescape(point) });
    }
    out
}

/// The devices to mark on one pass, each with its mounts in `mountinfo`'s
/// order, so that one whose point no longer leads to it can be passed over
/// for the next. Every such device is marked on every pass: adding a mark
/// that is there already changes nothing, and a file system mounted again
/// on a device is a new superblock with no mark, whatever its device's
/// number or its mount's ID.
pub fn by_device(mounts: &[SuidMount]) -> Vec<(&str, Vec<&SuidMount>)> {
    let mut out: Vec<(&str, Vec<&SuidMount>)> = Vec::new();
    for m in mounts {
        match out.iter_mut().find(|(d, _)| *d == m.dev) {
            Some((_, ms)) => ms.push(m),
            None => out.push((&m.dev, vec![m])),
        }
    }
    out
}

/// What has been told of the marks for program runs, so that each mount
/// marked, and each that could not be, is said once, while every pass
/// marks again and tries again.
#[derive(Debug, Default)]
pub struct Told {
    /// Each mount told as marked, by its ID and device, as `mountinfo`
    /// gives them, and the kernel's unique ID for it where there is one.
    marked: Vec<(u64, String, Option<u64>)>,
    failed: Vec<(u64, String)>,
}

impl Told {
    /// Whether the mount's marking is to be told: the first time it is
    /// marked, by its ID and device, and by `unique`, the kernel's unique
    /// mount ID (`STATX_MNT_ID_UNIQUE`), never used again, where the
    /// kernel gives one. A mount ID and a device are handed out lowest free
    /// first, so a file system unmounted and mounted again within one pass
    /// has the same two, and only the unique ID tells the new one apart.
    pub fn marked(&mut self, m: &SuidMount, unique: Option<u64>) -> bool {
        self.failed.retain(|k| !(k.0 == m.id && k.1 == m.dev));
        if self.marked.iter().any(|k| k.0 == m.id && k.1 == m.dev && k.2 == unique) {
            return false;
        }
        self.marked.retain(|k| !(k.0 == m.id && k.1 == m.dev));
        self.marked.push((m.id, m.dev.clone(), unique));
        true
    }

    /// Whether the mount's failure is to be told: the first time.
    pub fn failed(&mut self, m: &SuidMount) -> bool {
        self.marked.retain(|k| !(k.0 == m.id && k.1 == m.dev));
        let key = (m.id, m.dev.clone());
        if self.failed.contains(&key) {
            return false;
        }
        self.failed.push(key);
        true
    }

    /// Forget the mounts no longer listed, so that one mounted again with
    /// the same ID and device is told again.
    pub fn keep_only(&mut self, mounts: &[SuidMount]) {
        let listed = |id: u64, dev: &str| mounts.iter().any(|m| m.id == id && m.dev == dev);
        self.marked.retain(|k| listed(k.0, &k.1));
        self.failed.retain(|k| listed(k.0, &k.1));
    }
}

/// The most of Guard's files on Linux known by inode, and how far down its
/// folders they are looked for.
const MAX_GUARD_FILES: usize = 256;
const GUARD_DEPTH: usize = 3;

/// One of Guard's own files as the daemon knows it: its device and inode,
/// the path it was found at, and its identity where the daemon read one
/// (`notes::Ident`), so that a file given its number once it is gone is not
/// taken for it.
#[derive(Clone, Debug)]
pub struct GuardFile {
    pub key: (u64, u64),
    pub path: std::path::PathBuf,
    pub ident: crate::notes::Ident,
}

/// Whether the file opened at `key`, of identity `opened`, is one of Guard's
/// `files`: at its number, and the same file by identity, as a credential
/// is judged (`decide::credential_still`), `still_there` deciding where the
/// identities cannot tell. Nothing is read of the opened file unless its
/// number is one of them.
pub fn guard_file_at(files: &[GuardFile], key: (u64, u64), opened: impl FnOnce() -> crate::notes::Ident, still_there: impl FnOnce(&GuardFile) -> bool) -> bool {
    let Some(f) = files.iter().find(|f| f.key == key) else {
        return false;
    };
    crate::decide::credential_still(Some(()), Some(&f.ident), opened, || still_there(f)).is_some()
}

/// Put right the entry for Guard's file at `path` once Guard has written it
/// anew, as the record's writer does by a rename: its new number and
/// identity, so the old number, free for the next new file, is no longer
/// Guard's; added, within [`MAX_GUARD_FILES`], if the snapshot had none.
pub fn refresh_guard_file(files: &mut Vec<GuardFile>, path: &std::path::Path, key: (u64, u64), ident: crate::notes::Ident) {
    files.retain(|f| f.key != key || f.path == path);
    if let Some(f) = files.iter_mut().find(|f| f.path == path) {
        f.key = key;
        f.ident = ident;
    } else if files.len() < MAX_GUARD_FILES {
        files.push(GuardFile { key, path: path.to_path_buf(), ident });
    }
}

/// The device and inode of each regular file in Guard's places on Linux,
/// with the path it was found at, below `root`, which is `/` but in tests:
/// each file the places name, and each regular file at most three folders
/// down Guard's folders, at most 256 in all, no link followed, so that one
/// of them is known under another name too, as a hard link or a bind mount
/// gives it. A file made since is known by its name until
/// the next look.
pub fn guard_files(root: &std::path::Path) -> Vec<((u64, u64), std::path::PathBuf)> {
    use std::os::unix::fs::MetadataExt;
    let under = |place: &str| root.join(place.trim_start_matches('/'));
    let mut out: Vec<((u64, u64), std::path::PathBuf)> = Vec::new();
    let keep = |m: &std::fs::Metadata, path: std::path::PathBuf, out: &mut Vec<((u64, u64), std::path::PathBuf)>| {
        if m.is_file() && out.len() < MAX_GUARD_FILES && !out.iter().any(|(k, _)| *k == (m.dev(), m.ino())) {
            out.push(((m.dev(), m.ino()), path));
        }
    };
    for place in policy::tamper::linux_places() {
        if let Ok(m) = std::fs::symlink_metadata(under(place)) {
            keep(&m, under(place), &mut out);
        }
    }
    let mut todo: Vec<(std::path::PathBuf, usize)> = policy::tamper::linux_folders().map(|f| (under(f), 0)).collect();
    while let Some((dir, depth)) = todo.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(m) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if m.is_dir() && depth < GUARD_DEPTH {
                todo.push((entry.path(), depth + 1));
            } else {
                keep(&m, entry.path(), &mut out);
            }
        }
    }
    out
}

/// The nearest of `path` and the folders above it for which `exists`
/// holds, so that the file system a place of Guard's would be made on can
/// be marked before it is.
pub fn nearest_existing(path: &str, exists: impl Fn(&str) -> bool) -> String {
    let mut p = std::path::Path::new(path);
    loop {
        if let Some(s) = p.to_str()
            && exists(s)
        {
            return s.to_owned();
        }
        match p.parent() {
            Some(up) => p = up,
            None => return "/".to_owned(),
        }
    }
}

/// A mount point as `mountinfo` writes it, with a space, tab, newline or
/// backslash as three octal digits after a backslash. An escape past
/// `\377`, which the kernel never writes, is kept as it is.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let byte = (b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|d| (b'0'..=b'7').contains(d)))
            .then(|| b[i + 1..i + 4].iter().fold(0u16, |n, d| n * 8 + u16::from(d - b'0')))
            .and_then(|n| u8::try_from(n).ok());
        if let Some(byte) = byte {
            out.push(byte);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The system calls that open a file by a path or a handle, or run a
/// program, by number on one architecture, from the kernel's own tables as
/// the `libc` crate gives them (0.2.191, `SYS_openat` and the rest). arm64
/// has no `open` or `creat`, only `openat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Calls {
    pub open: Option<i64>,
    pub creat: Option<i64>,
    pub openat: i64,
    pub openat2: i64,
    pub open_by_handle_at: i64,
    pub execve: i64,
    pub execveat: i64,
}

pub const X86_64: Calls = Calls { open: Some(2), creat: Some(85), openat: 257, openat2: 437, open_by_handle_at: 304, execve: 59, execveat: 322 };
pub const AARCH64: Calls = Calls { open: None, creat: None, openat: 56, openat2: 437, open_by_handle_at: 265, execve: 221, execveat: 281 };

/// This build's calls, if it is built for one of the two.
pub const HOST_CALLS: Option<Calls> = if cfg!(target_arch = "x86_64") {
    Some(X86_64)
} else if cfg!(target_arch = "aarch64") {
    Some(AARCH64)
} else {
    None
};

/// The open flags that write, from the kernel's `asm-generic/fcntl.h`, the
/// same on both architectures.
const O_ACCMODE: u64 = 0o3;
const O_CREAT: u64 = 0o100;
const O_TRUNC: u64 = 0o1000;
const O_APPEND: u64 = 0o2000;

/// What one thread's system call says of an open it is making.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opening {
    /// An open for reading alone, or a program's run.
    Reads,
    /// An open that writes, truncates, appends or creates, or one whose
    /// flags cannot be read here, as `openat2`'s, behind a pointer.
    Writes,
    /// No open: another call, a thread not blocked in one, or a line not
    /// understood.
    None,
}

/// How a thread opens a file, from its system call as
/// `/proc/PID/task/TID/syscall` gives it (`proc_pid_syscall(5)`): the
/// call's number, then its six arguments in hexadecimal, then two more;
/// `running` for a thread not blocked, and `-1` for one blocked outside any
/// call. A thread whose open waits for `guardd-linux`'s answer is blocked
/// in that call, so what it shows holds until the answer.
pub fn opening(line: &str, calls: &Calls) -> Opening {
    let mut fields = line.split_ascii_whitespace();
    let Some(nr) = fields.next().and_then(|n| n.parse::<i64>().ok()) else {
        return Opening::None;
    };
    let args: Vec<u64> = fields.take(6).map_while(|a| u64::from_str_radix(a.strip_prefix("0x")?, 16).ok()).collect();
    let by_flags = |at: usize| match args.get(at) {
        Some(f) if f & O_ACCMODE == 0 && f & (O_CREAT | O_TRUNC | O_APPEND) == 0 => Opening::Reads,
        _ => Opening::Writes,
    };
    if nr == calls.openat || nr == calls.open_by_handle_at {
        by_flags(2)
    } else if Some(nr) == calls.open {
        by_flags(1)
    } else if Some(nr) == calls.creat || nr == calls.openat2 {
        Opening::Writes
    } else if nr == calls.execve || nr == calls.execveat {
        Opening::Reads
    } else {
        Opening::None
    }
}

/// Whether an open writes the file it opens, judged by the opening thread's
/// own system call alone: `tid` is the thread fanotify names, since the
/// group reports threads (`FAN_REPORT_TID`), and `threads` the lines read,
/// by thread. Only a native open this table knows with read-only flags, or
/// a program's run, counts as a read. Anything else counts as a write,
/// failing closed: the thread's line missing or unreadable, as at Yama's
/// `ptrace_scope` 3, a call whose flags lie behind a pointer, as
/// `openat2`'s, an open made for it by the kernel, as `io_uring`'s, which
/// leaves the thread in another call, and a call of another table, as an
/// x86-64 process's 32-bit calls are. What other threads of
/// the process are doing counts for nothing.
pub fn opener_writes(tid: u32, threads: &[(u32, Option<String>)], calls: Option<&Calls>) -> bool {
    let line = threads.iter().find(|(t, _)| *t == tid).and_then(|(_, l)| l.as_deref());
    match (line, calls) {
        (Some(line), Some(calls)) => opening(line, calls) != Opening::Reads,
        _ => true,
    }
}

/// The thread group a thread is in, from `Tgid` in its status
/// (`proc_pid_status(5)`).
pub fn parse_tgid(status: &str) -> Option<u32> {
    crate::procfs::status_field(status.as_bytes(), "Tgid")?.parse().ok()
}

/// Whether the thread whose status this is has `no_new_privs`
/// (`proc_pid_status(5)`); false where the line is missing. The kernel
/// reads the flag of the thread that runs a program, at its exec
/// (`bprm_fill_uid`), so that thread's own status is the one read.
pub fn no_new_privs(status: &str) -> bool {
    crate::procfs::status_field(status.as_bytes(), "NoNewPrivs") == Some("1")
}

#[cfg(target_os = "linux")]
pub use linux::{exec_run, in_group, open_mount, open_writes, gids, tgid_of};

#[cfg(target_os = "linux")]
mod linux {
    use super::{FileId, file_run_with, no_new_privs};
    use policy::privilege::{self, Run};

    fn id_at(path: &str) -> Option<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
    }

    /// The mount point of `m`, opened to be marked, only if it still leads
    /// to the mount `m` names: opened with `O_PATH`, which raises no
    /// fanotify event, as a folder, which the mark is looked up from
    /// (`Group::mark_filesystem_fd`), and checked by `statx`'s mount ID, so
    /// that a point another file system was mounted over since, or a folder
    /// above it renamed, marks nothing. A point that is not
    /// a folder, as a file bound over another, is not opened, and is told;
    /// another mount of its device may still mark its file system. With
    /// the descriptor comes the kernel's unique ID for the mount, where it
    /// gives one, by which its marking is told once (`Told::marked`).
    pub fn open_mount(m: &super::SuidMount) -> Result<(std::os::fd::OwnedFd, Option<u64>), String> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let path = std::ffi::CString::new(m.point.as_bytes()).map_err(|_| "its path holds a NUL".to_owned())?;
        // SAFETY: opens a NUL-terminated path, returning a descriptor or -1.
        let raw = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        if raw < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        // SAFETY: a descriptor this process now owns alone.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: statx fills the zeroed struct, which lives across the call.
        let mut stx: libc::statx = unsafe { std::mem::zeroed() };
        let r = unsafe { libc::statx(fd.as_raw_fd(), c"".as_ptr(), libc::AT_EMPTY_PATH, libc::STATX_MNT_ID, &mut stx) };
        if r != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        if stx.stx_mask & libc::STATX_MNT_ID == 0 {
            return Err("the kernel gave no mount ID".to_owned());
        }
        if stx.stx_mnt_id != m.id {
            return Err(format!("its point now leads to mount {}, not {}", stx.stx_mnt_id, m.id));
        }
        // The unique ID (`STATX_MNT_ID_UNIQUE`, from Linux 6.8), asked for
        // alone, since it comes in the same field; a kernel without it
        // leaves its bit out of the answer.
        const STATX_MNT_ID_UNIQUE: u32 = 0x4000;
        // SAFETY: as above.
        let mut unique: libc::statx = unsafe { std::mem::zeroed() };
        let r = unsafe { libc::statx(fd.as_raw_fd(), c"".as_ptr(), libc::AT_EMPTY_PATH, STATX_MNT_ID_UNIQUE, &mut unique) };
        let unique = (r == 0 && unique.stx_mask & STATX_MNT_ID_UNIQUE != 0).then_some(unique.stx_mnt_id);
        Ok((fd, unique))
    }

    /// The `security.capability` attribute of the file an event's
    /// descriptor holds, read with `fgetxattr`, which opens nothing; None
    /// for a file with none. One that cannot be read for any other reason
    /// is given as empty, which counts as raising, failing closed.
    fn file_capabilities(fd: i32) -> Option<Vec<u8>> {
        let mut buf = [0u8; 64];
        // SAFETY: reads at most the buffer's length into it.
        let n = unsafe { libc::fgetxattr(fd, c"security.capability".as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n >= 0 {
            return Some(buf[..usize::try_from(n).unwrap_or(0)].to_vec());
        }
        match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ENODATA | libc::ENOTSUP) => None,
            _ => Some(Vec::new()),
        }
    }

    /// The groups R-027 judges a set-group-ID program by, read once at the
    /// daemon's start: the password file's, and those as good as root that
    /// `/etc/group` names, with the error if that cannot be read.
    pub fn gids() -> (privilege::Gids, Option<std::io::Error>) {
        use std::os::unix::fs::MetadataExt;
        let (groups, unread) = match std::fs::read("/etc/group") {
            Ok(b) => (String::from_utf8_lossy(&b).into_owned(), None),
            Err(e) => (String::new(), Some(e)),
        };
        let gids = privilege::Gids {
            password: std::fs::metadata(privilege::PASSWORD_FILE).ok().map(|m| m.gid()),
            root: privilege::ROOT_GROUPS.map(|g| crate::outside::keep::group_ids(&groups, &[g]).first().copied()),
        };
        (gids, unread)
    }

    /// The run of the file an exec event's descriptor `fd` holds, by the
    /// thread `tid`, which runs it, or None for its flags when `tid` is
    /// None, as the fail-closed path asks. A descriptor that cannot be read
    /// is judged as a set-user-ID program of root's, failing closed, and a
    /// thread whose status cannot be read as having no `no_new_privs`.
    pub fn exec_run(fd: i32, tid: Option<u32>, gids: privilege::Gids) -> Run {
        // SAFETY: an event's descriptor, which the caller holds open; the
        // File is forgotten, never closed here.
        let file = std::mem::ManuallyDrop::new(unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fd) });
        let Ok(meta) = file.metadata() else {
            return Run { set_id: Some(privilege::SetId::Root), ..Run::default() };
        };
        let caps = file_capabilities(fd);
        let mut run = file_run_with(&FileId::of(&meta), caps.as_deref(), gids, id_at);
        if let Some(tid) = tid
            && run.set_id.is_some()
            && !run.allowed
            && !run.asks_root
        {
            run.no_new_privs = crate::procfs::read_status(format!("/proc/{tid}/task/{tid}/status")).is_some_and(|s| no_new_privs(&s));
        }
        run
    }

    /// Whether the open the thread `tid` is making writes the file it
    /// opens, from that thread's own `/proc/TID/task/TID/syscall` alone
    /// ([`super::opener_writes`]). Reading it needs leave to attach
    /// (`ptrace_may_access`), which Yama at `ptrace_scope` 3 gives no one,
    /// so there every open counts as a write, failing closed.
    /// But as Guard's program at the open told it, of the file `fd` is open
    /// on, where it did (`opener::first`).
    /// A line that reads running is read again within `opener::REREAD`,
    /// but as the daemon ends, `once` (`opener::reread_late`): the daemon's
    /// own events, answered, wake every waiter of the group a moment.
    pub fn open_writes(fd: i32, tid: u32, once: bool) -> bool {
        if let Some(told) = crate::outside::flags::look(fd, tid) {
            return told.writes_guards(tid);
        }
        let began = std::time::Instant::now();
        let line = crate::opener::reread_late(
            || crate::opener::call_line(tid, tid).ok(),
            |l| l.as_deref().is_some_and(|l| l.trim_end() == "running"),
            once,
            || began.elapsed(),
            || std::thread::sleep(crate::opener::REREAD_PAUSE),
        );
        super::opener_writes(tid, &[(tid, line)], super::HOST_CALLS.as_ref())
    }

    /// Whether the thread `tid` is one of the process `pid`'s, as `tgkill`
    /// with signal 0 says, which sends nothing (`tgkill(2)`).
    pub fn in_group(pid: u32, tid: u32) -> bool {
        let (Ok(pid), Ok(tid)) = (libc::pid_t::try_from(pid), libc::pid_t::try_from(tid)) else {
            return false;
        };
        // SAFETY: signal 0 checks only that the thread is in the group.
        unsafe { libc::tgkill(pid, tid, 0) == 0 }
    }

    /// The process the thread `tid` is in: itself if it leads its group,
    /// as most openers do, which one call tells; else its status's `Tgid`.
    /// None if neither can be read.
    pub fn tgid_of(tid: u32) -> Option<u32> {
        if in_group(tid, tid) {
            return Some(tid);
        }
        super::parse_tgid(&crate::procfs::read_status(format!("/proc/{tid}/status"))?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use policy::privilege::SetId;

    const SUDO: FileId = FileId { dev: 8, ino: 100, mode: 0o104_755, uid: 0, gid: 0 };

    /// Places as `stat` would find them: run0 a link to systemd-run, so the
    /// same file, and fusermount3 its own.
    fn places(path: &str) -> Option<(u64, u64)> {
        match path {
            "/usr/bin/run0" | "/usr/bin/systemd-run" => Some((8, 200)),
            "/usr/bin/fusermount3" => Some((8, 300)),
            _ => None,
        }
    }

    #[test]
    fn a_program_is_judged_by_its_file_not_its_name() {
        assert_eq!(file_run(&SUDO, Some(42), places), Run { set_id: Some(SetId::Root), ..Run::default() });
        // A copy of sudo the account made: the account's, no set-ID bit.
        let copy = FileId { ino: 101, mode: 0o100_755, uid: 1000, gid: 1000, ..SUDO };
        assert_eq!(file_run(&copy, Some(42), places), Run::default());
        // fusermount3, set-user-ID root, refused as any other: a FUSE mount
        // puts a folder in place, which guardd-linux cannot see.
        let fuse = FileId { ino: 300, ..SUDO };
        assert_eq!(file_run(&fuse, Some(42), places), Run { set_id: Some(SetId::Root), ..Run::default() });
        // A set-user-ID copy of fusermount3 root put elsewhere is not it.
        let other = FileId { ino: 301, ..SUDO };
        assert!(!file_run(&other, Some(42), places).allowed);
        // systemd-run, by run0's name or its own: not set-ID, but asks.
        let run0 = FileId { ino: 200, mode: 0o100_755, ..SUDO };
        assert_eq!(file_run(&run0, Some(42), places), Run { asks_root: true, ..Run::default() });
        // A copy of systemd-run elsewhere is another file: the limit.
        let run0_copy = FileId { ino: 201, ..run0 };
        assert_eq!(file_run(&run0_copy, Some(42), places), Run::default());
        // unix_chkpwd, set-group-ID shadow.
        let chkpwd = FileId { ino: 400, mode: 0o102_755, gid: 42, ..SUDO };
        assert_eq!(file_run(&chkpwd, Some(42), places).set_id, Some(SetId::PasswordGroup));
    }

    /// File capabilities as good as root's are judged as a
    /// set-user-ID bit is, with snap-confine let through by its file, so
    /// that a session's snaps still run; ping's are not judged.
    #[test]
    fn file_capabilities_are_judged_by_the_file_too() {
        let word = |w: u32| w.to_le_bytes();
        let caps = |low: u32| [word(0x0200_0000), word(low), word(0), word(0), word(0)].concat();
        // snap-confine's, as getcap listed them in the VM: chown,
        // dac_override, dac_read_search, fowner, setgid, setuid,
        // sys_chroot, sys_ptrace, sys_admin and sys_resource.
        let snap_caps = caps([0, 1, 2, 3, 6, 7, 18, 19, 21, 24].iter().fold(0, |w, c| w | (1 << c)));
        let ping_caps = caps(1 << 13);
        let plain = FileId { mode: 0o100_755, ..SUDO };
        let snap_confine = FileId { ino: 500, ..plain };
        let at = |path: &str| if path == "/usr/lib/snapd/snap-confine" { Some((8, 500)) } else { places(path) };
        assert_eq!(file_run_with(&snap_confine, Some(&snap_caps), Some(42), at), Run { set_id: Some(SetId::Capabilities), allowed: true, ..Run::default() });
        let copy = FileId { ino: 501, ..plain };
        assert_eq!(file_run_with(&copy, Some(&snap_caps), Some(42), at), Run { set_id: Some(SetId::Capabilities), ..Run::default() }, "a copy root gave the same");
        assert_eq!(file_run_with(&copy, Some(&ping_caps), Some(42), at), Run::default(), "ping's cap_net_raw");
        assert_eq!(file_run_with(&copy, None, Some(42), at), Run::default(), "none");
        // A set-ID bit is named first.
        assert_eq!(file_run_with(&SUDO, Some(&snap_caps), Some(42), at).set_id, Some(SetId::Root));
    }

    /// The thread that runs the program is the one whose flag the kernel
    /// reads, and with `FAN_REPORT_TID` its own status is the one read.
    #[test]
    fn no_new_privs_is_the_running_threads_own() {
        let status = |nnp: &str| format!("Name:\tsudo\nUid:\t1000\t1000\t1000\t1000\nNoNewPrivs:\t{nnp}\nSeccomp:\t0\n");
        assert!(no_new_privs(&status("1")));
        assert!(!no_new_privs(&status("0")));
        assert!(!no_new_privs("Name:\tsh\n"), "no such line");
    }

    /// The Ubuntu VM's mounts, as `/proc/self/mountinfo` gave them, with a
    /// snap's squashfs, a second bind of the root and a mount point with a
    /// space added.
    const MOUNTS: &str = "\
22 28 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw
23 28 0:22 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw
24 28 0:5 / /dev rw,nosuid,relatime shared:2 - devtmpfs udev rw,size=1676732k
26 28 0:24 / /run rw,nosuid,nodev,noexec,relatime shared:5 - tmpfs tmpfs rw,size=398928k,mode=755
28 1 252:2 / / rw,relatime shared:1 - ext4 /dev/vda2 rw,discard,errors=remount-ro,commit=30
30 24 0:27 / /dev/shm rw,nosuid,nodev shared:3 - tmpfs tmpfs rw
37 23 0:33 / /proc/sys/fs/binfmt_misc rw,relatime shared:13 - autofs systemd-1 rw,fd=32
61 28 252:1 / /boot rw,relatime shared:31 - ext4 /dev/vda1 rw
64 61 252:15 / /boot/efi rw,relatime shared:33 - vfat /dev/vda15 rw,fmask=0077
70 28 7:0 / /snap/core22/1122 ro,nodev,relatime shared:35 - squashfs /dev/loop0 ro,errors=continue
71 28 252:2 /srv /mnt/the\\040root rw,relatime shared:1 - ext4 /dev/vda2 rw
72 28 252:3 / /mnt/a\\040disk rw,relatime shared:40 - ext4 /dev/vda3 rw
";

    #[test]
    fn every_mount_without_nosuid_is_listed_by_id_and_device() {
        let got = suid_mounts(MOUNTS);
        let listed: Vec<(u64, &str, &str)> = got.iter().map(|m| (m.id, m.dev.as_str(), m.point.as_str())).collect();
        assert_eq!(
            listed,
            [
                (28, "252:2", "/"),
                (61, "252:1", "/boot"),
                (64, "252:15", "/boot/efi"),
                (70, "7:0", "/snap/core22/1122"),
                (71, "252:2", "/mnt/the root"),
                (72, "252:3", "/mnt/a disk"),
            ]
        );
        // Each device once, with every mount of it, so a point that no
        // longer leads to its mount can be passed over for another.
        let devices: Vec<(&str, Vec<u64>)> = by_device(&got).into_iter().map(|(d, ms)| (d, ms.iter().map(|m| m.id).collect())).collect();
        assert_eq!(devices, [("252:2", vec![28, 71]), ("252:1", vec![61]), ("252:15", vec![64]), ("7:0", vec![70]), ("252:3", vec![72])]);
        assert!(suid_mounts("").is_empty());
        assert!(suid_mounts("not a mountinfo line\n").is_empty());
    }

    /// A file system mounted again on a device, a new superblock, is marked on
    /// the next pass whatever its device's number or its mount's ID, since
    /// every pass marks every device; and its marking, and each failure, is
    /// told once per mount.
    #[test]
    fn a_device_mounted_again_is_marked_and_told_again() {
        let snap = |id: u64| format!("{id} 28 7:12 / /snap/core22/{id} ro,nodev,relatime - squashfs /dev/loop12 ro\n");
        let mut told = Told::default();
        let pass = |told: &mut Told, info: &str| -> (Vec<String>, Vec<String>) {
            let mounts = suid_mounts(info);
            told.keep_only(&mounts);
            let to_mark: Vec<String> = by_device(&mounts).iter().map(|(d, _)| (*d).to_owned()).collect();
            let said = mounts.iter().filter(|m| told.marked(m, None)).map(|m| m.point.clone()).collect();
            (to_mark, said)
        };
        assert_eq!(pass(&mut told, &snap(80)), (vec!["7:12".to_owned()], vec!["/snap/core22/80".to_owned()]));
        assert_eq!(pass(&mut told, &snap(80)), (vec!["7:12".to_owned()], vec![]), "marked again, told once");
        assert_eq!(pass(&mut told, ""), (vec![], vec![]), "unmounted");
        assert_eq!(pass(&mut told, &snap(80)), (vec!["7:12".to_owned()], vec!["/snap/core22/80".to_owned()]), "the same ID and device again");
        assert_eq!(pass(&mut told, &snap(81)), (vec!["7:12".to_owned()], vec!["/snap/core22/81".to_owned()]), "another revision on the same loop device");
        // A failure is told once and tried again at every pass, since the
        // device is planned every time; once marked, a later failure is new.
        let m = &suid_mounts(&snap(81))[0];
        assert!(told.failed(m));
        assert!(!told.failed(m));
    }

    /// A tmpfs unmounted and mounted again at once, within one pass, has the
    /// old mount's ID and device again, since the kernel hands out the lowest
    /// free; by those alone it would be marked but not told. The kernel's
    /// unique mount ID, never reused, tells it apart; without one, as on a
    /// kernel before 6.8, the ID and device are all there is.
    #[test]
    fn a_mount_replaced_within_one_pass_is_told_by_its_unique_id() {
        let tmp = "67 1 0:42 / /mnt/guard-suid rw,relatime - tmpfs guard-suid rw\n";
        let m = &suid_mounts(tmp)[0];
        let mut told = Told::default();
        told.keep_only(&suid_mounts(tmp));
        assert!(told.marked(m, Some(1001)));
        told.keep_only(&suid_mounts(tmp));
        assert!(!told.marked(m, Some(1001)), "the same mount, told once");
        told.keep_only(&suid_mounts(tmp));
        assert!(told.marked(m, Some(1002)), "another mount with the same ID and device, told");
        assert!(!told.marked(m, Some(1002)));
        let mut old = Told::default();
        assert!(old.marked(m, None));
        assert!(!old.marked(m, None), "with no unique ID, the ID and device alone");
    }

    /// An escape the kernel never writes, past `\377`, is
    /// kept as it is rather than wrapping.
    #[test]
    fn an_escape_past_a_byte_is_kept_as_written() {
        assert_eq!(unescape("/a\\040b"), "/a b");
        assert_eq!(unescape("/a\\777b"), "/a\\777b");
        assert_eq!(unescape("/a\\04"), "/a\\04");
    }

    /// Guard's files are known by inode too, regular files
    /// alone and no link followed, so a link in Guard's folder makes no
    /// other file Guard's.
    #[test]
    fn guards_files_are_known_by_their_inodes() {
        use std::os::unix::fs::MetadataExt;
        let root = std::env::temp_dir().join(format!("guardd-linux-guard-inodes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["opt/guard/bin", "etc/guard-linux", "elsewhere"] {
            std::fs::create_dir_all(root.join(dir)).expect("a folder");
        }
        for file in ["opt/guard/bin/guardd-linux", "etc/guard-linux/consumers", "etc/ld.so.preload", "elsewhere/other"] {
            std::fs::write(root.join(file), "x\n").expect("a file");
        }
        std::os::unix::fs::symlink(root.join("elsewhere/other"), root.join("etc/guard-linux/link")).expect("a link");
        let id = |p: &str| {
            let m = std::fs::metadata(root.join(p)).expect("there");
            (m.dev(), m.ino())
        };
        let mut got: Vec<(u64, u64)> = guard_files(&root).into_iter().map(|(k, _)| k).collect();
        got.sort_unstable();
        let mut want = vec![id("opt/guard/bin/guardd-linux"), id("etc/guard-linux/consumers"), id("etc/ld.so.preload")];
        want.sort_unstable();
        assert_eq!(got, want);
        assert!(!got.contains(&id("elsewhere/other")), "a link's target is not Guard's");
        // Each with the path it was found at.
        assert!(guard_files(&root).iter().any(|(k, p)| *k == id("etc/guard-linux/consumers") && p == &root.join("etc/guard-linux/consumers")));
        std::fs::remove_dir_all(&root).expect("removed");
    }

    /// One of Guard's files is known by its number and its identity, as a
    /// credential is (`decide::credential_still`): a new file given the
    /// number of one Guard renamed over, such as the record of held files
    /// that the record's writer replaces, is not Guard's; and the snapshot's
    /// entry for a file Guard rewrote is put right.
    #[test]
    fn guards_files_are_known_by_their_identity_and_kept_right_as_guard_rewrites_them() {
        use crate::notes::{Fid, Ident};
        let fid = |n: u8| Fid { fsid: [1; 8], kind: 1, handle: vec![n; 8] };
        let ident = |n: u8, born: i64| Ident { handle: Some(fid(n)), born: Some((born, 0)) };
        let held = std::path::PathBuf::from("/var/lib/guard-linux/held");
        let mut files = vec![GuardFile { key: (8, 100), path: held.clone(), ident: ident(1, 10) }, GuardFile { key: (8, 200), path: "/opt/guard/bin/guardd-linux".into(), ident: Ident::UNKNOWN }];
        let gone = |_: &GuardFile| false;
        // The same file: Guard's.
        assert!(guard_file_at(&files, (8, 100), || ident(1, 10), gone));
        // A new file at the freed number: not.
        assert!(!guard_file_at(&files, (8, 100), || ident(7, 99), gone));
        // Another number: not.
        assert!(!guard_file_at(&files, (8, 300), || ident(1, 10), gone));
        // Nothing known but the number: Guard's.
        assert!(guard_file_at(&files, (8, 200), || ident(9, 1), gone));
        // Other handles and no birth time: the path decides.
        let untold = Ident { handle: Some(fid(5)), born: None };
        let files_untold = vec![GuardFile { key: (8, 100), path: held.clone(), ident: Ident { handle: Some(fid(1)), born: None } }];
        assert!(!guard_file_at(&files_untold, (8, 100), || untold.clone(), gone));
        assert!(guard_file_at(&files_untold, (8, 100), || untold.clone(), |_| true));
        // The record rewritten by rename: its entry moves to the new number,
        // and the old number is no longer Guard's.
        refresh_guard_file(&mut files, &held, (8, 101), ident(2, 11));
        assert!(guard_file_at(&files, (8, 101), || ident(2, 11), gone));
        assert!(!guard_file_at(&files, (8, 100), || ident(1, 10), gone));
        assert_eq!(files.len(), 2);
        // A file of Guard's made since the snapshot: added.
        refresh_guard_file(&mut files, std::path::Path::new("/var/lib/guard-linux/held.failed"), (8, 102), ident(3, 12));
        assert!(guard_file_at(&files, (8, 102), || ident(3, 12), gone));
        assert_eq!(files.len(), 3);
    }

    #[test]
    fn a_place_not_made_yet_is_marked_by_the_folder_above_it() {
        let made = |p: &str| matches!(p, "/" | "/opt" | "/etc" | "/etc/guard-linux");
        assert_eq!(nearest_existing("/opt/guard", made), "/opt");
        assert_eq!(nearest_existing("/etc/guard-linux", made), "/etc/guard-linux");
        assert_eq!(nearest_existing("/srv/x/y", made), "/");
        assert_eq!(nearest_existing("/", |_| false), "/");
    }

    /// The opening thread's own call decides, never another
    /// thread's: an `io_uring` open beside a thread in a read-only `openat`
    /// or in a program's run is a write, and so is any open whose thread's
    /// line is missing, unreadable or not a native open this table knows.
    #[test]
    fn only_the_opening_threads_own_call_decides() {
        let read = Some(at(56, 0o2_000_000));
        let uring = Some("426 0x3 0x1 0x0 0x0 0x0 0x0 0xffffc0de 0xffffbeef".to_owned());
        let exec = Some(at(221, 0));
        let c = Some(&AARCH64);
        assert!(!opener_writes(10, &[(10, read.clone())], c), "the opener reads");
        assert!(opener_writes(11, &[(10, read.clone()), (11, uring.clone())], c), "an io_uring open beside a reading thread");
        assert!(opener_writes(11, &[(10, exec), (11, uring)], c), "beside a program's run");
        assert!(!opener_writes(10, &[(10, read.clone()), (11, Some(at(56, 0o1101)))], c), "another thread writing elsewhere leaves a read a read");
        assert!(opener_writes(12, &[(10, read.clone())], c), "the opener's own line not read");
        assert!(opener_writes(10, &[(10, None)], c), "unreadable, as at ptrace_scope 3");
        assert!(opener_writes(10, &[(10, Some("running".to_owned()))], c));
        assert!(opener_writes(10, &[(10, Some(at(295, 0)))], Some(&X86_64)), "an x86-64 process's 32-bit openat");
        assert!(opener_writes(10, &[(10, read)], None), "calls not known for this architecture");
    }

    #[test]
    fn a_thread_is_known_by_its_group() {
        assert_eq!(parse_tgid("Name:\tcargo\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t4242\nNgid:\t0\nPid:\t4250\n"), Some(4242));
        assert_eq!(parse_tgid("Name:\tx\n"), None);
        assert_eq!(parse_tgid("Tgid:\tx\n"), None);
    }

    /// A line as `/proc/PID/task/TID/syscall` writes it for a thread in
    /// `openat` with these flags.
    fn at(nr: i64, flags: u64) -> String {
        format!("{nr} 0xffffffffffffff9c 0xaaaadeadbeef {flags:#x} 0x1b6 0x0 0x0 0xffffc0de 0xffffbeef")
    }

    #[test]
    fn how_a_thread_opens_is_read_from_its_system_call() {
        for (calls, openat) in [(AARCH64, 56), (X86_64, 257)] {
            assert_eq!(opening(&at(openat, 0o2_000_000), &calls), Opening::Reads, "O_RDONLY|O_CLOEXEC");
            assert_eq!(opening(&at(openat, 0o1101), &calls), Opening::Writes, "O_WRONLY|O_CREAT|O_TRUNC, as > opens");
            assert_eq!(opening(&at(openat, 0o2101), &calls), Opening::Writes, "O_WRONLY|O_CREAT|O_APPEND, as >> opens");
            assert_eq!(opening(&at(openat, 0o2), &calls), Opening::Writes, "O_RDWR");
            assert_eq!(opening(&at(openat, 0o1000), &calls), Opening::Writes, "O_TRUNC alone");
            assert_eq!(opening(&at(openat, 0o100), &calls), Opening::Writes, "O_CREAT alone");
            assert_eq!(opening(&at(openat, 0o3), &calls), Opening::Writes, "no access mode");
            assert_eq!(opening(&at(calls.open_by_handle_at, 0), &calls), Opening::Reads);
            assert_eq!(opening(&at(calls.open_by_handle_at, 0o2), &calls), Opening::Writes);
            assert_eq!(opening(&at(437, 0), &calls), Opening::Writes, "openat2: flags behind a pointer");
            assert_eq!(opening(&at(calls.execve, 0), &calls), Opening::Reads, "a program's run");
            assert_eq!(opening(&at(calls.execveat, 0o1101), &calls), Opening::Reads, "a program's run, whatever its flags");
            assert_eq!(opening(&at(98, 0o1), &calls), Opening::None, "another call");
        }
        // x86-64's own open, its flags second, and creat, which writes.
        assert_eq!(opening("2 0x5555 0x0 0x0 0x0 0x0 0x0 0x7ffd 0x7f00", &X86_64), Opening::Reads);
        assert_eq!(opening("2 0x5555 0x241 0x1b6 0x0 0x0 0x0 0x7ffd 0x7f00", &X86_64), Opening::Writes);
        assert_eq!(opening("85 0x5555 0x1b6 0x0 0x0 0x0 0x0 0x7ffd 0x7f00", &X86_64), Opening::Writes);
        assert_eq!(opening("2 0x5555 0x0 0x0 0x0 0x0 0x0 0x7ffd 0x7f00", &AARCH64), Opening::None, "arm64's 2 is no open");
        assert_eq!(opening("running", &AARCH64), Opening::None);
        assert_eq!(opening("-1 0xffffc0de 0xffffbeef", &AARCH64), Opening::None);
        assert_eq!(opening("56 0xffffff9c", &AARCH64), Opening::Writes, "cut short: its flags unread");
    }

    /// This build's numbers are the `libc` crate's.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_hosts_calls_are_the_kernels() {
        let c = HOST_CALLS.expect("x86-64 or arm64");
        assert_eq!((c.openat, c.openat2, c.open_by_handle_at), (libc::SYS_openat, libc::SYS_openat2, libc::SYS_open_by_handle_at));
        assert_eq!((c.execve, c.execveat), (libc::SYS_execve, libc::SYS_execveat));
        #[cfg(target_arch = "x86_64")]
        assert_eq!((c.open, c.creat), (Some(libc::SYS_open), Some(libc::SYS_creat)));
        #[cfg(target_arch = "aarch64")]
        assert_eq!((c.open, c.creat), (None, None));
    }
}
