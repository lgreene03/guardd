//! Which volumes are local, so that `guardd` makes no filesystem call at all
//! on one that is not: a network share, WebDAV or an automounted folder,
//! whose server a session may control and which can hold a call for as long
//! as it likes. The table is the kernel's mount table, read once at start
//! (`getfsstat` with `MNT_NOWAIT`, which asks no filesystem for fresh
//! figures), and kept in step with Endpoint Security's NOTIFY_MOUNT and
//! NOTIFY_UNMOUNT. A file Endpoint Security reports is classed by the volume
//! its own stat names; a path the worker makes up, by the mount points.
//!
//! Unverified on a running kernel: that a file's `st_dev` is its volume's
//! `f_fsid.val[0]` for every kind of filesystem (shown on a Mac for its
//! local APFS volumes), and that the statfs a NOTIFY_MOUNT carries has
//! `MNT_LOCAL` set as the mount table later shows it. A volume whose mount
//! was not seen is taken as not local, which only makes checks on it
//! strict.

use std::collections::HashSet;

/// A mount: where it is, its volume's device as a file's `st_dev` gives it,
/// and whether the kernel counts it local.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Mount {
    pub point: String,
    pub dev: u64,
    pub local: bool,
}

/// `fsid_t` is two `i32`s; the libc crate keeps its field private.
const _: () = assert!(size_of::<libc::fsid_t>() == size_of::<[i32; 2]>());

/// The mount a statfs describes.
pub(super) fn mount_of(s: &libc::statfs) -> Mount {
    // SAFETY: `fsid_t` is a repr(C) struct of one `[i32; 2]`, as the
    // assertion above checks, so reading its bytes as that reads its value.
    let fsid: [i32; 2] = unsafe { std::ptr::read((&raw const s.f_fsid).cast::<[i32; 2]>()) };
    let name: Vec<u8> = s.f_mntonname.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    Mount {
        point: String::from_utf8_lossy(&name).into_owned(),
        // As `es::file_id` widens a file's `st_dev`.
        dev: fsid[0] as u64,
        local: s.f_flags & libc::MNT_LOCAL as u32 != 0,
    }
}

/// What a statfs says its volume is mounted from: `f_mntfromname`, its
/// filesystem's type and its flags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Source {
    pub from: String,
    pub fstype: String,
    pub flags: u32,
}

impl Source {
    /// As `policy::mount` judges it.
    pub fn judged(&self) -> policy::mount::Source<'_> {
        policy::mount::Source { from: &self.from, fstype: &self.fstype, flagged: self.flags & libc::MNT_SNAPSHOT as u32 != 0 }
    }

    /// As a mount's record keeps it, in its arguments: the type, the flags
    /// in hexadecimal, and for an APFS volume its source. Another
    /// filesystem's source may name an account and a server, so it is left
    /// out.
    pub fn recorded(&self) -> Vec<String> {
        let mut kept = vec![self.fstype.clone(), format!("{:#x}", self.flags)];
        if self.fstype.eq_ignore_ascii_case("apfs") {
            kept.push(self.from.clone());
        }
        kept
    }
}

/// The source a statfs names.
pub(super) fn source_of(s: &libc::statfs) -> Source {
    let text = |chars: &[libc::c_char]| {
        let bytes: Vec<u8> = chars.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
        String::from_utf8_lossy(&bytes).into_owned()
    };
    Source { from: text(&s.f_mntfromname), fstype: text(&s.f_fstypename), flags: s.f_flags }
}

/// What a mount event says a mount is, as `policy::volume` has it.
pub(super) fn disposition(d: endpoint_sec::sys::es_mount_disposition_t) -> policy::volume::Disposition {
    use endpoint_sec::sys::es_mount_disposition_t as D;
    use policy::volume::Disposition;
    match d {
        D::ES_MOUNT_DISPOSITION_EXTERNAL => Disposition::External,
        D::ES_MOUNT_DISPOSITION_INTERNAL => Disposition::Internal,
        D::ES_MOUNT_DISPOSITION_NETWORK => Disposition::Network,
        D::ES_MOUNT_DISPOSITION_VIRTUAL => Disposition::Virtual,
        D::ES_MOUNT_DISPOSITION_NULLFS => Disposition::Nullfs,
        _ => Disposition::Unknown,
    }
}

/// The kernel's mount table, each mount with its source, without asking any
/// filesystem for fresh figures; None if it cannot be read.
pub(super) fn read() -> Option<Vec<(Mount, Source)>> {
    // SAFETY: a null buffer of no size asks only how many mounts there are.
    let n = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    let mut room = usize::try_from(n).ok()? + 8;
    for _ in 0..4 {
        // SAFETY: a plain C struct of integers and byte arrays, for which
        // all zeroes is a valid value.
        let mut buf: Vec<libc::statfs> = vec![unsafe { std::mem::zeroed() }; room];
        let bytes = libc::c_int::try_from(room * size_of::<libc::statfs>()).ok()?;
        // SAFETY: `buf` holds `room` statfs structs, writable for `bytes`.
        let got = unsafe { libc::getfsstat(buf.as_mut_ptr(), bytes, libc::MNT_NOWAIT) };
        let got = usize::try_from(got).ok()?;
        // A full buffer may have left some out: try again with more room.
        if got < room {
            buf.truncate(got);
            return Some(buf.iter().map(|s| (mount_of(s), source_of(s))).collect());
        }
        room *= 2;
    }
    None
}

/// The mounts of a table [`read`] gives, without their sources.
pub(super) fn mounts(table: &[(Mount, Source)]) -> Vec<Mount> {
    table.iter().map(|(m, _)| m.clone()).collect()
}

/// The local volumes, and where the others are mounted.
#[derive(Clone, Debug, Default)]
pub(super) struct Volumes {
    local: HashSet<u64>,
    /// Each volume that is not local, by its mount point and device.
    elsewhere: Vec<(String, u64)>,
    /// Whether the table could be read at all. Without it every volume is
    /// taken as local, and only the helpers' deadlines bound a call.
    read: bool,
}

impl Volumes {
    /// The table from the mounts read at start, or none.
    pub fn from_mounts(mounts: Option<Vec<Mount>>) -> Volumes {
        let mut v = Volumes::default();
        if let Some(mounts) = mounts {
            v.read = true;
            for m in mounts {
                v.mounted(m);
            }
        }
        v
    }

    /// A volume was mounted.
    pub fn mounted(&mut self, m: Mount) {
        self.unmounted(&m);
        if m.local {
            self.local.insert(m.dev);
        } else {
            self.elsewhere.push((m.point, m.dev));
        }
    }

    /// A volume was unmounted.
    pub fn unmounted(&mut self, m: &Mount) {
        self.local.remove(&m.dev);
        self.elsewhere.retain(|(p, d)| *d != m.dev && p != &m.point);
    }

    /// Whether the file whose `st_dev` is `dev` lies on a local volume. A
    /// device the table does not hold is not.
    pub fn local(&self, dev: u64) -> bool {
        !self.read || (self.local.contains(&dev) && !self.elsewhere.iter().any(|(_, d)| *d == dev))
    }

    /// Whether `path` is, or lies under, the mount point of a volume that is
    /// not local, by its name alone.
    pub fn elsewhere(&self, path: &str) -> bool {
        self.elsewhere.iter().any(|(p, _)| policy::same_path(p, path) || policy::is_within(p, path))
    }

    /// The mount points of the volumes that are not local, for a scan run
    /// on another thread.
    pub fn points_elsewhere(&self) -> Vec<String> {
        self.elsewhere.iter().map(|(p, _)| p.clone()).collect()
    }

    /// How many volumes are local, and how many not; None if the table
    /// could not be read.
    pub fn counts(&self) -> Option<(usize, usize)> {
        self.read.then_some((self.local.len(), self.elsewhere.len()))
    }
}

/// Whether `path` is, or lies under, one of `points`.
pub(super) fn under(points: &[String], path: &str) -> bool {
    points.iter().any(|p| policy::same_path(p, path) || policy::is_within(p, path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    /// The host's own mount table: the volumes holding `/` and the temporary
    /// folder are local, and a file's `st_dev` is its volume's in the table.
    #[test]
    fn this_macs_own_volumes_are_local_by_their_files_devices() {
        let mounts = mounts(&read().expect("the mount table"));
        assert!(mounts.iter().any(|m| m.point == "/" && m.local), "{mounts:?}");
        let v = Volumes::from_mounts(Some(mounts));
        for path in [std::path::PathBuf::from("/"), std::env::temp_dir()] {
            let dev = std::fs::metadata(&path).unwrap().dev();
            assert!(v.local(dev), "{} on {dev:#x}", path.display());
            assert!(!v.elsewhere(&path.to_string_lossy()), "{}", path.display());
        }
        assert!(v.counts().is_some_and(|(local, _)| local > 0));
    }

    /// A volume that is not local is known by its device and by every path
    /// at or under its mount point; one unmounted is forgotten; a device
    /// never seen is not local; and without a table every volume is.
    #[test]
    fn a_volume_that_is_not_local_is_known_by_device_and_by_path() {
        let disk = Mount { point: "/".into(), dev: 1, local: true };
        let share = Mount { point: "/Users/e2/mnt".into(), dev: 0x2d00_0005, local: false };
        let mut v = Volumes::from_mounts(Some(vec![disk, share.clone()]));
        assert!(v.local(1) && !v.local(0x2d00_0005) && !v.local(99));
        for p in ["/Users/e2/mnt", "/Users/e2/MNT/x/target", "/Users/e2/mnt/../mnt/y"] {
            assert!(v.elsewhere(p), "{p}");
        }
        for p in ["/Users/e2/mnt2", "/Users/e2", "/Users/e2/work/mnt"] {
            assert!(!v.elsewhere(p), "{p}");
        }
        assert!(under(&v.points_elsewhere(), "/Users/e2/mnt/a"));
        v.unmounted(&share);
        assert!(!v.elsewhere("/Users/e2/mnt/x") && !v.local(0x2d00_0005));
        // The same mount point mounted again as a local disk image.
        v.mounted(Mount { local: true, dev: 7, ..share });
        assert!(v.local(7) && !v.elsewhere("/Users/e2/mnt/x"));
        let unread = Volumes::from_mounts(None);
        assert!(unread.local(99) && !unread.elsewhere("/Users/e2/mnt") && unread.counts().is_none());
    }

    /// Each disposition a mount event gives is the volume kind's own.
    #[test]
    fn a_dispositions_words_are_the_volume_kinds() {
        use endpoint_sec::sys::es_mount_disposition_t as D;
        use policy::volume::Disposition as P;
        for (d, want) in [
            (D::ES_MOUNT_DISPOSITION_EXTERNAL, P::External),
            (D::ES_MOUNT_DISPOSITION_INTERNAL, P::Internal),
            (D::ES_MOUNT_DISPOSITION_NETWORK, P::Network),
            (D::ES_MOUNT_DISPOSITION_VIRTUAL, P::Virtual),
            (D::ES_MOUNT_DISPOSITION_NULLFS, P::Nullfs),
            (D::ES_MOUNT_DISPOSITION_UNKNOWN, P::Unknown),
        ] {
            assert_eq!(disposition(d), want, "{d:?}");
        }
    }

    /// A statfs is read as the kernel lays it out: its mount point, device
    /// and local flag.
    #[test]
    fn a_statfs_gives_its_mount() {
        // SAFETY: all zeroes is a valid statfs.
        let mut s: libc::statfs = unsafe { std::mem::zeroed() };
        for (i, b) in b"/Volumes/share".iter().enumerate() {
            s.f_mntonname[i] = *b as libc::c_char;
        }
        // SAFETY: as in `mount_of`.
        unsafe { std::ptr::write((&raw mut s.f_fsid).cast::<[i32; 2]>(), [0x1234, 5]) };
        assert_eq!(mount_of(&s), Mount { point: "/Volumes/share".into(), dev: 0x1234, local: false });
        s.f_flags = libc::MNT_LOCAL as u32;
        assert!(mount_of(&s).local);
    }

    /// A statfs gives its source, type and flags; an APFS snapshot's is
    /// judged one, by its name or its flag, and its record keeps its
    /// source, while a share's keeps its type and flags alone.
    #[test]
    fn a_statfs_gives_its_source() {
        let fill = |field: &mut [libc::c_char], text: &str| {
            for (i, b) in text.bytes().enumerate() {
                field[i] = b as libc::c_char;
            }
        };
        // SAFETY: all zeroes is a valid statfs.
        let mut s: libc::statfs = unsafe { std::mem::zeroed() };
        assert_eq!(source_of(&s), Source { from: String::new(), fstype: String::new(), flags: 0 });
        assert!(!source_of(&s).judged().snapshot(), "a source that could not be read is no snapshot");
        fill(&mut s.f_mntfromname, "snap@/dev/disk3s5");
        fill(&mut s.f_fstypename, "apfs");
        s.f_flags = libc::MNT_RDONLY as u32;
        let snap = source_of(&s);
        assert_eq!(snap, Source { from: "snap@/dev/disk3s5".into(), fstype: "apfs".into(), flags: 1 });
        assert!(snap.judged().snapshot());
        assert_eq!(snap.recorded(), ["apfs", "0x1", "snap@/dev/disk3s5"]);
        let flagged = Source { from: "/dev/disk5s1".into(), flags: libc::MNT_SNAPSHOT as u32, ..snap.clone() };
        assert!(flagged.judged().snapshot() && flagged.judged().flagged);
        let share = Source { from: "//e2@host/share".into(), fstype: "smbfs".into(), flags: 0 };
        assert!(!share.judged().snapshot());
        assert_eq!(share.recorded(), ["smbfs", "0x0"]);
    }
}
