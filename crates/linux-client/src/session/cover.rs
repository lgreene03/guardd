//! The covers that hide each closed path from the session (`closed.rs`),
//! made with the kernel's mount API, which takes descriptors, so that no
//! folder is made for them anywhere and no path the job's account may change
//! is ever walked as root.
//!
//! A closed folder gets an empty file system of its own, made detached
//! (`fsopen`, `fsmount`), put onto the folder by the folder's descriptor
//! (`move_mount`), with each file `--readable` keeps put back in it, a clone
//! of the account's own descriptor of that file (`open_tree`), and the
//! cover then made read-only (`mount_setattr`). A closed file, such as a
//! runner's `.env`, gets a clone of an empty file of such a file system,
//! read-only, put onto it the same way; the file system is put on `/tmp`
//! for the moment the clone takes, and taken off again (`cover_file`).
//! Every mount is in the session's own mount namespace.
//!
//! Every call is in Linux 5.12 (`mount_setattr` is the newest). What the
//! kernel lets them do was read in Linux 6.8's and 7.0's `fs/namespace.c`,
//! Ubuntu 24.04's two kernels, and shown on both; before 6.8 it is
//! unverified.
//!
//! Linux only.

use std::ffi::CStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Component, Path};

use crate::closed;

/// From the kernel's `linux/mount.h` and `fcntl.h`.
const FSOPEN_CLOEXEC: libc::c_uint = 0x1;
const FSCONFIG_SET_STRING: libc::c_uint = 1;
const FSCONFIG_CMD_CREATE: libc::c_uint = 6;
const FSMOUNT_CLOEXEC: libc::c_uint = 0x1;
const MOUNT_ATTR_RDONLY: u64 = 0x1;
const MOUNT_ATTR_NOSUID: u64 = 0x2;
const MOUNT_ATTR_NODEV: u64 = 0x4;
const MOUNT_ATTR_NOEXEC: u64 = 0x8;
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 0x4;
const MOVE_MOUNT_T_EMPTY_PATH: libc::c_uint = 0x40;
const OPEN_TREE_CLONE: libc::c_uint = 0x1;
const AT_EMPTY_PATH: libc::c_uint = 0x1000;
const AT_RECURSIVE: libc::c_uint = 0x8000;

/// `struct mount_attr`, the first version.
#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

fn check(r: libc::c_long) -> io::Result<libc::c_long> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

/// A new tmpfs, empty, mode 755, 64 KiB, with no set-user-ID, devices or
/// programs, mounted nowhere yet.
fn detached_tmpfs() -> io::Result<OwnedFd> {
    // SAFETY: each call takes NUL-terminated strings and descriptors this
    // function owns, and gives a new descriptor or -1.
    unsafe {
        let fs = OwnedFd::from_raw_fd(check(libc::syscall(libc::SYS_fsopen, c"tmpfs".as_ptr(), FSOPEN_CLOEXEC))? as libc::c_int);
        for (key, value) in [(c"mode", c"755"), (c"size", c"64k")] {
            check(libc::syscall(libc::SYS_fsconfig, fs.as_raw_fd(), FSCONFIG_SET_STRING, key.as_ptr(), value.as_ptr(), 0))?;
        }
        check(libc::syscall(libc::SYS_fsconfig, fs.as_raw_fd(), FSCONFIG_CMD_CREATE, std::ptr::null::<libc::c_char>(), std::ptr::null::<libc::c_char>(), 0))?;
        let attrs = MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC;
        Ok(OwnedFd::from_raw_fd(check(libc::syscall(libc::SYS_fsmount, fs.as_raw_fd(), FSMOUNT_CLOEXEC, attrs))? as libc::c_int))
    }
}

/// Put the mount `tree` onto what `onto` has open.
fn attach(tree: &OwnedFd, onto: &OwnedFd) -> io::Result<()> {
    // SAFETY: both are descriptors this process holds; the paths are empty.
    check(unsafe {
        libc::syscall(libc::SYS_move_mount, tree.as_raw_fd(), c"".as_ptr(), onto.as_raw_fd(), c"".as_ptr(), MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH)
    })?;
    Ok(())
}

/// Mount what `folder` has open, with all that is mounted below it, onto
/// itself, so that it is a mount point, which the kernel lets nobody in
/// this mount namespace rename or remove. Gives the new mount.
pub fn hold_folder(folder: &OwnedFd) -> io::Result<OwnedFd> {
    let flags = OPEN_TREE_CLONE | AT_RECURSIVE | AT_EMPTY_PATH | libc::O_CLOEXEC as libc::c_uint;
    // SAFETY: a descriptor this process holds and an empty name; gives a new
    // descriptor or -1.
    let tree = unsafe { OwnedFd::from_raw_fd(check(libc::syscall(libc::SYS_open_tree, folder.as_raw_fd(), c"".as_ptr(), flags))? as libc::c_int) };
    attach(&tree, folder)?;
    Ok(tree)
}

/// Make the mount `tree` read-only, with no set-user-ID or devices.
pub fn read_only(tree: &OwnedFd) -> io::Result<()> {
    let attr = MountAttr { attr_set: MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV, attr_clr: 0, propagation: 0, userns_fd: 0 };
    // SAFETY: reads `attr`, of the size given, for a descriptor this process holds.
    check(unsafe { libc::syscall(libc::SYS_mount_setattr, tree.as_raw_fd(), c"".as_ptr(), AT_EMPTY_PATH, &attr as *const MountAttr, size_of::<MountAttr>()) })?;
    Ok(())
}

/// A detached bind mount of `name` below `dir`, or of what `dir` has open
/// when `name` is empty.
fn clone_of(dir: &OwnedFd, name: &CStr) -> io::Result<OwnedFd> {
    let flags = OPEN_TREE_CLONE | libc::O_CLOEXEC as libc::c_uint | if name.is_empty() { AT_EMPTY_PATH } else { 0 };
    // SAFETY: a descriptor this process holds and a NUL-terminated name;
    // gives a new descriptor or -1.
    Ok(unsafe { OwnedFd::from_raw_fd(check(libc::syscall(libc::SYS_open_tree, dir.as_raw_fd(), name.as_ptr(), flags))? as libc::c_int) })
}

/// `openat` below `dir`, never following a link, giving the error with the
/// name.
fn open_below(dir: &OwnedFd, name: &CStr, flags: libc::c_int, mode: libc::c_uint) -> io::Result<OwnedFd> {
    // SAFETY: a descriptor this process holds and a NUL-terminated name.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_CLOEXEC, mode) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor, this process's alone.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The empty file at `rel` below `root`, a cover this process just made,
/// with its folders: a place to put a kept file back. Every part is made
/// by name below the one before, by descriptor, in a file system no other
/// process can reach yet.
fn place_below(root: &OwnedFd, rel: &Path) -> io::Result<OwnedFd> {
    let parts: Vec<&std::ffi::OsStr> = rel
        .components()
        .map(|c| match c {
            Component::Normal(p) => Ok(p),
            _ => Err(io::Error::other(format!("{} is not a plain path below the cover", rel.display()))),
        })
        .collect::<io::Result<_>>()?;
    let (last, folders) = parts.split_last().ok_or_else(|| io::Error::other("a kept file is the cover itself"))?;
    let c = |p: &std::ffi::OsStr| std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(p)).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput));
    let mut dir = root.try_clone()?;
    for f in folders {
        let name = c(f)?;
        // SAFETY: a descriptor this process holds and a NUL-terminated name.
        if unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o755) } != 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::AlreadyExists {
                return Err(e);
            }
        }
        dir = open_below(&dir, &name, libc::O_PATH | libc::O_DIRECTORY, 0)?;
    }
    let name = c(last)?;
    drop(open_below(&dir, &name, libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY, 0o644)?);
    open_below(&dir, &name, libc::O_PATH, 0)
}

/// Hide the folder `folder` has open behind an empty, read-only file
/// system, with each of `kept`, a path below the folder and the account's
/// descriptor of that file, put back in it at its place, read-only.
pub fn cover_folder(folder: &OwnedFd, kept: &[(&Path, &File)]) -> io::Result<()> {
    let tmpfs = detached_tmpfs()?;
    attach(&tmpfs, folder)?;
    for (rel, file) in kept {
        let place = place_below(&tmpfs, rel)?;
        let fd = OwnedFd::from(file.try_clone()?);
        let bind = clone_of(&fd, c"")?;
        read_only(&bind)?;
        attach(&bind, &place)?;
    }
    read_only(&tmpfs)
}

/// Where a closed file's cover is staged: a folder of root's that every
/// Linux system has, one name below `/`, so that no path the job's account
/// may change is walked.
const STAGE: &CStr = c"/tmp";

/// Why a closed file's cover could not be made.
#[derive(Debug)]
pub enum Fault {
    /// `/tmp`, its stage, could not be opened as a folder.
    NoStage(io::Error),
    /// A call of the kernel's refused it.
    Refused { call: &'static str, error: io::Error },
}

/// What `cover_file` did: the cover, and the stage's taking off again,
/// each answered, the second `Ok` when nothing was put on the stage.
#[derive(Debug)]
pub struct Covered {
    pub cover: Result<(), Fault>,
    pub stage: io::Result<()>,
}

/// The error of `call`, as the call that refused the cover.
fn at(call: &'static str) -> impl FnOnce(io::Error) -> Fault {
    move |error| Fault::Refused { call, error }
}

/// `STAGE`, opened as a place to put a mount on.
fn open_stage() -> io::Result<OwnedFd> {
    // SAFETY: an absolute, NUL-terminated path; gives a new descriptor or -1.
    let fd = unsafe { libc::open(STAGE.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor, this process's alone.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Take off the mount on top at `STAGE`, the one `cover_file` put there.
fn unstage() -> io::Result<()> {
    // SAFETY: an absolute, NUL-terminated path.
    if unsafe { libc::umount2(STAGE.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Hide the file `file` has open behind an empty, read-only file of a file
/// system of its own, so it can be neither read, written, renamed over nor
/// removed from the session by that name. The cover holds the file's
/// entry, not its place, which `closed::hold` keeps. Gives what became of
/// the cover and of the stage.
///
/// The cover is a clone of that empty file's mount (`open_tree`). Before
/// Linux 6.15 the kernel clones only a mount in the caller's own mount
/// namespace (`__do_loopback`, its `check_mnt`), and `fsmount` gives a
/// mount in an anonymous namespace of its own, so the clone of a file
/// system still detached is refused, as Ubuntu 24.04's 6.8 kernel refused
/// it; 6.15 and later also clone a mount of an anonymous namespace made from
/// the caller's (`may_copy_tree`, `check_anonymous_mnt`). So the file system is
/// first made read-only and put on `/tmp` in the session's namespace, the clone
/// made from it there, and the file system taken off again before anything else
/// runs, on every way out (`closed::staged`): one way on every kernel, so a run
/// on either runs the code the other runs. If it cannot be taken off, the
/// command is not run at all, whatever `--allow-missing` says (`linux.rs`), so
/// nothing of it is left where the session can reach it. `/tmp` must therefore
/// be a folder wherever a file is closed, on every kernel, though from 6.15 the
/// cover could be made without it; where it is not, the file is a measure
/// missing, said as such. No other process is in the namespace meanwhile: the
/// account's helper (`as_account.rs`) has been reaped, the command is not
/// started yet, and only root may enter another's mount namespace. If this
/// process ends in between, the namespace ends with it and the mount with that,
/// unless a process outside holds the namespace by its mount table
/// (`/proc/PID/mountinfo`, which any account may open), which lists the mounts
/// and reaches nothing in them; as no folder is made for it, nothing is left in
/// any file system. Unmounting `/tmp` takes off the mount put there, as nothing
/// is put on it: the clone goes onto the file.
///
/// Read in Linux 6.8's and 7.0's `fs/namespace.c` (`do_move_mount`,
/// `__do_loopback`, `do_mount_setattr`, `can_umount`), and shown on both in
/// the Ubuntu VM, where taking the stage off was also made a no-op once to
/// see the checks that hold it fail.
pub fn cover_file(file: &OwnedFd) -> Covered {
    let ready = || -> Result<(OwnedFd, OwnedFd), Fault> {
        let tmpfs = detached_tmpfs().map_err(at("fsopen, fsconfig or fsmount"))?;
        // Mode 666, so that a write is refused for what holds it, the mount
        // being read-only, rather than for its mode, which the umask may
        // change.
        drop(open_below(&tmpfs, c"empty", libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY, 0o666).map_err(at("openat of its empty file"))?);
        // SAFETY: sets the mode of a file this process just made, by name
        // below a descriptor it holds, past the umask.
        if unsafe { libc::fchmodat(tmpfs.as_raw_fd(), c"empty".as_ptr(), 0o666, 0) } != 0 {
            return Err(at("fchmodat of its empty file")(io::Error::last_os_error()));
        }
        // Read-only before it is put anywhere, so that nothing can change
        // the empty file through it, even on the stage.
        read_only(&tmpfs).map_err(at("mount_setattr of its file system"))?;
        let stage = open_stage().map_err(Fault::NoStage)?;
        Ok((tmpfs, stage))
    };
    let (tmpfs, stage) = match ready() {
        Ok(r) => r,
        Err(f) => return Covered { cover: Err(f), stage: Ok(()) },
    };
    let (cover, stage) = closed::staged(
        || attach(&tmpfs, &stage).map_err(at("move_mount onto /tmp")),
        || {
            let empty = clone_of(&tmpfs, c"empty").map_err(at("open_tree"))?;
            read_only(&empty).map_err(at("mount_setattr of its clone"))?;
            attach(&empty, file).map_err(at("move_mount onto the file"))
        },
        unstage,
    );
    Covered { cover, stage }
}
