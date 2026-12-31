//! A file's identity as the programs read it in the kernel: its
//! superblock's device, `inode->i_sb->s_dev`, and `inode->i_ino`. `stat`
//! does not always give these: btrfs reports each subvolume's own device
//! (`btrfs_getattr` sets `stat->dev` to the subvolume root's `anon_dev`),
//! and overlayfs may map an inode's number. So the daemon opens the file
//! and reads what the kernel holds: `/proc/self/fdinfo/FD` prints
//! `file_inode(file)->i_ino` and the mount's identifier, and
//! `/proc/self/mountinfo` prints that mount's `sb->s_dev` as major and
//! minor (`seq_show` in `fs/proc/fd.c`, `show_mountinfo` in
//! `fs/proc_namespace.c`, 6.8 and 7.0 alike).

use std::collections::HashMap;

/// A file's identity: its superblock's device in the kernel's own form,
/// `MKDEV(major, minor)`, its inode's number, and its mount.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ident {
    pub dev: u32,
    pub ino: u64,
    pub mnt: u32,
}

/// The mount's identifier and the inode's number from an fdinfo's text.
pub fn fdinfo(text: &str) -> Option<(u32, u64)> {
    let field = |name: &str| text.lines().find_map(|l| l.strip_prefix(name)).map(str::trim);
    Some((field("mnt_id:")?.parse().ok()?, field("ino:")?.parse().ok()?))
}

/// Each mount's identifier and its superblock's device, `MKDEV`, from
/// `/proc/self/mountinfo`'s text: its first field, and its third, major
/// and minor (`proc_pid_mountinfo(5)`).
pub fn mounts(text: &str) -> HashMap<u32, u32> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.split(' ');
            let id: u32 = f.next()?.parse().ok()?;
            let (major, minor) = f.nth(1)?.split_once(':')?;
            let (major, minor): (u32, u32) = (major.parse().ok()?, minor.parse().ok()?);
            Some((id, (major << 20) | (minor & 0x000f_ffff)))
        })
        .collect()
}

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::HashMap;
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    use super::{Ident, fdinfo, mounts};

    /// The mount table as last read, for [`exe_of`], read again whenever it
    /// names no mount asked for.
    static MOUNTS: std::sync::Mutex<Option<HashMap<u32, u32>>> = std::sync::Mutex::new(None);

    /// The identity of the file a magic link names, `/proc/PID/exe` for a
    /// process's program, opened with `O_PATH`, which follows the link to
    /// the file the kernel holds and asks nothing of its file system, unlike
    /// a `stat` of it, which a server behind the file could hold (the exposed
    /// kind's own code). None where it
    /// cannot be read, or its mount is not in this daemon's mount table, as
    /// for a process in another mount namespace.
    pub fn exe_of(link: &str) -> Option<Ident> {
        let c = CString::new(link).ok()?;
        // SAFETY: opens a path given as a C string; the descriptor is owned below.
        let raw = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if raw < 0 {
            return None;
        }
        // SAFETY: the descriptor the kernel has just given.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).ok()?;
        let (mnt, ino) = fdinfo(&text)?;
        let mut table = MOUNTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if table.as_ref().is_none_or(|t| !t.contains_key(&mnt)) {
            *table = Some(mounts(&crate::procfs::read_mountinfo().unwrap_or_default()));
        }
        let dev = *table.as_ref()?.get(&mnt)?;
        Some(Ident { dev, ino, mnt })
    }

    /// A file's identity and what kind of file it is.
    #[derive(Clone, Copy, Debug)]
    pub struct Found {
        pub id: Ident,
        pub dir: bool,
        pub sock: bool,
    }

    /// The mount table, read once for many files.
    pub struct Table(HashMap<u32, u32>);

    impl Table {
        pub fn read() -> Table {
            Table(mounts(&crate::procfs::read_mountinfo().unwrap_or_default()))
        }

        /// The identity of the file at `path`, opened with `O_PATH`, its
        /// last name's link followed only if `follow`.
        pub fn of_path(&self, path: &[u8], follow: bool) -> Option<Found> {
            let c = CString::new(std::ffi::OsStr::from_bytes(path).as_bytes()).ok()?;
            let flags = libc::O_PATH | libc::O_CLOEXEC | if follow { 0 } else { libc::O_NOFOLLOW };
            // SAFETY: opens a path given as a C string; the descriptor is owned below.
            let raw = unsafe { libc::open(c.as_ptr(), flags) };
            if raw < 0 {
                return None;
            }
            // SAFETY: the descriptor the kernel has just given.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            self.of_fd(&fd)
        }

        /// [`Table::of_path`], with the file's generation where its handle
        /// holds one the daemon reads, ext4's (`name_to_handle_at(2)` on the
        /// same descriptor, which opens nothing).
        pub fn of_path_gen(&self, path: &[u8], follow: bool) -> Option<(Found, Option<u32>)> {
            let c = CString::new(std::ffi::OsStr::from_bytes(path).as_bytes()).ok()?;
            let flags = libc::O_PATH | libc::O_CLOEXEC | if follow { 0 } else { libc::O_NOFOLLOW };
            // SAFETY: opens a path given as a C string; the descriptor is owned below.
            let raw = unsafe { libc::open(c.as_ptr(), flags) };
            if raw < 0 {
                return None;
            }
            // SAFETY: the descriptor the kernel has just given.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            let found = self.of_fd(&fd)?;
            // `struct file_handle`: its bytes' room, its type, then the bytes.
            let mut h = [0u8; 8 + 128];
            h[..4].copy_from_slice(&128u32.to_le_bytes());
            let mut mount: libc::c_int = 0;
            // SAFETY: fills a handle buffer of 128 bytes' room this function owns, for a descriptor it owns.
            let r = unsafe { libc::syscall(libc::SYS_name_to_handle_at, fd.as_raw_fd(), c"".as_ptr(), h.as_mut_ptr(), &mut mount, libc::AT_EMPTY_PATH) };
            let generation = (r == 0)
                .then(|| {
                    let n = (u32::from_le_bytes(h[..4].try_into().ok()?) as usize).min(128);
                    crate::outside::bulk::ino32_generation(i32::from_le_bytes(h[4..8].try_into().ok()?), &h[8..8 + n])
                })
                .flatten();
            Some((found, generation))
        }

        /// The identity of the open file `fd`.
        pub fn of_fd(&self, fd: &OwnedFd) -> Option<Found> {
            let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).ok()?;
            let (mnt, ino) = fdinfo(&text)?;
            let dev = *self.0.get(&mnt)?;
            // SAFETY: fills a stat buffer for a descriptor this process owns.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
                return None;
            }
            let kind = st.st_mode & libc::S_IFMT;
            Some(Found { id: Ident { dev, ino, mnt }, dir: kind == libc::S_IFDIR, sock: kind == libc::S_IFSOCK })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fdinfo_gives_the_mount_and_the_kernels_inode_number() {
        assert_eq!(fdinfo("pos:\t0\nflags:\t02100000\nmnt_id:\t29\nino:\t4294967401\n"), Some((29, 4_294_967_401)));
        assert_eq!(fdinfo("pos:\t0\nflags:\t02100000\nmnt_id:\t29\n"), None, "a kernel that prints no inode");
        assert_eq!(fdinfo("mnt_id:\tx\nino:\t5\n"), None);
    }

    /// The device is the superblock's, as the kernel encodes it: a btrfs
    /// root's anonymous device, not a subvolume's.
    #[test]
    fn mountinfo_gives_each_mounts_superblock_device() {
        let text = "29 1 0:31 / / rw,relatime shared:1 - btrfs /dev/vda2 rw,subvol=/@\n\
                    36 29 259:3 / /boot rw,relatime shared:2 - ext4 /dev/vda1 rw\n\
                    bad line\n";
        let m = mounts(text);
        assert_eq!(m.get(&29), Some(&31));
        assert_eq!(m.get(&36), Some(&((259 << 20) | 3)));
        assert_eq!(m.len(), 2, "a line it cannot read is passed over");
    }
}
