//! Mounted copies of files: an APFS snapshot mounted anywhere, a Time
//! Machine backup, a disk image or another disk holding a copied home. A
//! file read through one is judged as the live file it copies
//! ([`Copies::live`]) as well as by its own path.
//!
//! A snapshot of the data volume is an exact copy: its mount point stands
//! for `/System/Volumes/Data`. Every other volume but `/`, those under
//! `/System/Volumes` and one mounted at an account's home is an anchored
//! copy: its live paths begin at the first folder below its mount point
//! named `Users`, `Library` or `private`, at any depth, which fits a
//! backup's tree whatever its layout. The mapping alone can lose a rule
//! where a copy's own paths are protected, so the caller judges the real
//! path too and keeps the stricter.
//!
//! Shown on macOS 27 for a snapshot mounted with `mount_apfs -s`: Endpoint
//! Security reports its files' paths under its mount point, and a file's
//! `st_dev` is the mount's `f_fsid.val[0]`.

use std::collections::{HashMap, HashSet};

use model::Verdict;

use crate::Decision;
use crate::mount::{self, Source};

/// The data volume's place on the live system.
const DATA: &str = "/System/Volumes/Data";

/// Where the system's own volumes are mounted.
const SYSTEM_VOLUMES: &str = "/System/Volumes";

/// The folders an anchored copy's live paths begin at, folded.
const ANCHORS: [&str; 3] = ["users", "library", "private"];

/// How a copy's paths map to live ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A snapshot of the data volume, whose mount point stands for
    /// `/System/Volumes/Data`.
    Exact,
    /// Any other volume, mapped from its first anchor ([`anchor`]).
    Anchored,
}

/// A mounted copy: its mount point, its device as a file's `st_dev` gives
/// it once known, and how its paths map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Copy {
    pub point: String,
    pub dev: Option<u64>,
    pub kind: Kind,
}

/// The mounted copies: by device, and by mount point while a device is not
/// yet known.
#[derive(Clone, Debug, Default)]
pub struct Copies {
    by_dev: HashMap<u64, Copy>,
    pending: Vec<Copy>,
}

impl Copy {
    fn live(&self, path: &str) -> Option<String> {
        let rest = below(&self.point, path)?;
        match self.kind {
            Kind::Exact => Some(format!("{DATA}{rest}")),
            Kind::Anchored => {
                let parts: Vec<&str> = rest.split('/').filter(|p| !p.is_empty()).collect();
                let at = anchor(&parts)?;
                let mut live = DATA.to_owned();
                for p in &parts[at..] {
                    live.push('/');
                    live.push_str(p);
                }
                Some(live)
            }
        }
    }
}

impl Copies {
    /// A copy mounted: by its device, beside any other mounted at its point,
    /// in place of the one registered there; or, with no device yet, by its
    /// point.
    pub fn insert(&mut self, copy: Copy) {
        self.forget(&copy.point);
        match copy.dev {
            Some(dev) => {
                self.by_dev.insert(dev, copy);
            }
            None => self.pending.push(copy),
        }
    }

    /// The copy on the device `dev` unmounted.
    pub fn remove(&mut self, dev: u64) {
        self.by_dev.remove(&dev);
    }

    /// The copy registered at `point`, whose device is not yet known, dropped.
    pub fn forget(&mut self, point: &str) {
        self.pending.retain(|c| !same(&c.point, point));
    }

    /// How many copies are mounted, their devices known or not.
    pub fn len(&self) -> usize {
        self.by_dev.len() + self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The live path that `path`, a file on the device `dev`, stands for:
    /// found by the device, or, for a copy whose device is not yet known, by
    /// the deepest mount point above `path`. None for a file of no copy, or
    /// of an anchored copy with no anchor.
    pub fn live(&self, dev: u64, path: &str) -> Option<String> {
        let copy = match self.by_dev.get(&dev) {
            Some(c) => c,
            None => self
                .pending
                .iter()
                .filter(|c| below(&c.point, path).is_some())
                .max_by_key(|c| c.point.trim_end_matches('/').len())?,
        };
        copy.live(path)
    }

    /// Whether `path`, a file on the device `dev` of a known copy, lies
    /// elsewhere than below that copy's mount point: the point, or a folder
    /// above it, renamed, which the kernel does with no mount event.
    pub fn moved(&self, dev: u64, path: &str) -> bool {
        self.by_dev.get(&dev).is_some_and(|c| below(&c.point, path).is_none())
    }

    /// Whether `folder` is a copy's mount point or a folder above one.
    pub fn holds_point(&self, folder: &str) -> bool {
        self.by_dev.values().chain(&self.pending).any(|c| below(folder, &c.point).is_some())
    }

    /// The deepest copy's mount point at or above `path`, if any.
    pub fn point_of(&self, path: &str) -> Option<&str> {
        self.by_dev
            .values()
            .chain(&self.pending)
            .filter(|c| below(&c.point, path).is_some())
            .map(|c| c.point.as_str())
            .max_by_key(|p| p.trim_end_matches('/').len())
    }

    /// Whether a copy is known on the device `dev`.
    pub fn knows(&self, dev: u64) -> bool {
        self.by_dev.contains_key(&dev)
    }
}

/// The most anchors a path is judged from while its copy's place is not
/// known ([`strict`]).
pub const MOST_ANCHORS: usize = 4;

/// A session's read of a file on a mounted volume whose place is not
/// known, with more anchors in its path than are judged: refused under the
/// rule for a folder that holds protected files, worded for any volume, a
/// project's disk among them.
pub const UNTOLD: Decision = Decision {
    would: Verdict::Deny,
    rule: Some(crate::FOLDER.rule),
    reason: "a file read on a mounted volume whose place was not yet known, by a path with more Users, Library or private folders than are judged, from an agent session",
};

/// The live paths that `path` could stand for in a copy whose mount point
/// is not known: from each of the deepest [`MOST_ANCHORS`] folders in it
/// named `Users`, `Library` or `private`, in time linear in its length; and
/// whether it holds more such folders than that.
pub fn strict(path: &str) -> (Vec<String>, bool) {
    let mut starts = Vec::new();
    let mut at = 0;
    for part in path.split('/') {
        if !part.is_empty() && anchor(&[part]).is_some() {
            starts.push(at);
        }
        at += part.len() + 1;
    }
    let more = starts.len() > MOST_ANCHORS;
    let deepest = &starts[starts.len().saturating_sub(MOST_ANCHORS)..];
    (deepest.iter().map(|&i| format!("{DATA}/{}", &path[i..])).collect(), more)
}

/// Whether the volume mounted at `point` from `source` is a copy, and of
/// which kind, given the data volume's `f_mntfromname`, `data_from`. A
/// snapshot of the data volume is an exact copy wherever it is mounted; `/`
/// and the system's other volumes under `/System/Volumes` are not copies,
/// nor, unless it is a snapshot, is a volume mounted as a live home: at an
/// account's home in `/Users`, one of `homes`, or at `/Users` while it holds
/// one. Its real paths are live.
pub fn classify(point: &str, source: &Source<'_>, data_from: &str, homes: &Homes) -> Option<Kind> {
    let snapshot = source.flagged || mount::names_snapshot(source.from);
    let of_data = !data_from.is_empty() && volume_of(source.from).eq_ignore_ascii_case(data_from);
    if snapshot && of_data {
        return Some(Kind::Exact);
    }
    (!point.trim_end_matches('/').is_empty() && below(SYSTEM_VOLUMES, point).is_none() && (snapshot || !homes.holds(point))).then_some(Kind::Anchored)
}

/// The accounts' homes directly under `/Users`, by folded name, so a mount
/// point is looked up in constant time.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Homes(HashSet<String>);

impl Homes {
    /// Of the folders `dirs`, those directly under `/Users`.
    pub fn of<S: AsRef<str>>(dirs: impl IntoIterator<Item = S>) -> Homes {
        Homes(dirs.into_iter().filter_map(|d| home_name(d.as_ref())).collect())
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether a volume at `point` is mounted at one of these homes, or at
    /// `/Users` while it holds one.
    pub fn holds(&self, point: &str) -> bool {
        match home_name(point) {
            Some(name) => self.0.contains(&name),
            None => same(point, "/Users") && !self.0.is_empty(),
        }
    }
}

/// The folded name of the folder `path` names directly under `/Users`.
fn home_name(path: &str) -> Option<String> {
    let name = below("/Users", path)?.trim_matches('/');
    (!name.is_empty() && !name.contains('/')).then(|| model::name::fold(name))
}

/// The volume a snapshot's source names: `name@/dev/diskCsV`, either way
/// round, and `/dev/diskCsVsS` are each `/dev/diskCsV`. Any other source is
/// itself.
pub fn volume_of(from: &str) -> &str {
    let dev = match from.rsplit_once('@') {
        Some((_, after)) if after.get(..5).is_some_and(|d| d.eq_ignore_ascii_case("/dev/")) => after,
        _ => from.split_once('@').map_or(from, |(before, _)| before),
    };
    match dev.rfind(['s', 'S']) {
        Some(i) if mount::snapshot_device(dev) => &dev[..i],
        _ => dev,
    }
}

/// Where in `parts`, the names below an anchored copy's mount point, its
/// live path begins: the first named `Users`, `Library` or `private`, in
/// any case.
pub fn anchor(parts: &[&str]) -> Option<usize> {
    parts
        .iter()
        .position(|p| ANCHORS.iter().any(|a| p.eq_ignore_ascii_case(a) || (!p.is_ascii() && model::name::fold(p) == *a)))
}

/// What of `path` lies below the folder `point`: empty for the point
/// itself, None for a path elsewhere. Case is folded.
fn below<'a>(point: &str, path: &'a str) -> Option<&'a str> {
    let point = point.trim_end_matches('/');
    let rest = path.get(point.len()..)?;
    let head = path.get(..point.len())?;
    (head.eq_ignore_ascii_case(point) && (rest.is_empty() || rest.starts_with('/'))).then_some(rest)
}

/// Whether two mount points are the same.
fn same(a: &str, b: &str) -> bool {
    a.trim_end_matches('/').eq_ignore_ascii_case(b.trim_end_matches('/'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tamper::{self, Act};

    const DATA_FROM: &str = "/dev/disk3s5";

    /// `MNT_SNAPSHOT`, from macOS's `sys/mount.h`.
    const MNT_SNAPSHOT: u32 = 0x4000_0000;

    fn source<'a>(from: &'a str, fstype: &'a str, flags: u32) -> Source<'a> {
        Source { from, fstype, flagged: flags & MNT_SNAPSHOT != 0 }
    }

    fn copy(point: &str, dev: Option<u64>, kind: Kind) -> Copy {
        Copy { point: point.into(), dev, kind }
    }

    /// The accounts' homes: `e2`'s, and root's outside `/Users`.
    fn homes() -> Homes {
        Homes::of(["/Users/e2", "/var/root"])
    }

    /// Only homes directly under `/Users` are kept, by folded name, so a
    /// point is found in any case; `/Users` holds one while any is kept.
    #[test]
    fn the_homes_are_the_folders_directly_under_users_by_folded_name() {
        let h = Homes::of(["/Users/e2", "/var/root", "/var/empty", "/Users/Shared/x", "/Users/\u{c9}mile/", "/Users"]);
        assert_eq!(h.len(), 2, "{h:?}");
        for point in ["/Users/e2", "/USERS/E2/", "/Users/\u{e9}mile", "/Users"] {
            assert!(h.holds(point), "{point}");
        }
        for point in ["/var/root", "/Users/Shared", "/Users/Shared/x", "/Users/e2/x", "/Users/e3"] {
            assert!(!h.holds(point), "{point}");
        }
        assert!(!Homes::default().holds("/Users"));
    }

    /// `/`, the sealed system snapshot, and every volume under
    /// `/System/Volumes`, as this Mac's mount table has them, are no copies,
    /// in any case.
    #[test]
    fn the_system_and_its_volumes_are_not_copies() {
        for (point, from, fstype, flags) in [
            ("/", "/dev/disk3s1s1", "apfs", MNT_SNAPSHOT | 1),
            ("/System/Volumes/VM", "/dev/disk3s6", "apfs", 0),
            ("/System/Volumes/Preboot", "/dev/disk3s2", "apfs", 0),
            ("/System/Volumes/Update", "/dev/disk3s4", "apfs", 0),
            ("/System/Volumes/xarts", "/dev/disk1s2", "apfs", 0),
            ("/System/Volumes/iSCPreboot", "/dev/disk1s1", "apfs", 0),
            ("/System/Volumes/Hardware", "/dev/disk1s3", "apfs", 0),
            ("/System/Volumes/Data", "/dev/disk3s5", "apfs", 0),
            ("/System/Volumes/Data/home", "map auto_home", "autofs", 0),
            ("/System/Volumes/Update/SFR/mnt1", "/dev/disk2s1", "apfs", 0),
            ("/System/Volumes/Update/mnt1", "com.apple.os.update-ABC@/dev/disk3s1", "apfs", MNT_SNAPSHOT),
            ("/system/VOLUMES/Data/", "/dev/disk3s5", "apfs", 0),
        ] {
            assert_eq!(classify(point, &source(from, fstype, flags), DATA_FROM, &homes()), None, "{point}");
        }
    }

    /// A snapshot of the data volume is an exact copy wherever it is
    /// mounted: as the VM's `mount_apfs -s` mount gave its source and flags,
    /// named either way round, by its own three-part node, or flagged alone,
    /// in any case.
    #[test]
    fn a_snapshot_of_the_data_volume_is_an_exact_copy() {
        let point = "/private/tmp/copies-probe/snap";
        for (from, fstype, flags) in [
            ("com.apple.TimeMachine.2026-12-17-081137.local@/dev/disk3s5", "apfs", 0x4490_9001),
            ("com.apple.TimeMachine.2026-12-17-081137.local@/dev/disk3s5", "apfs", 0),
            ("/dev/disk3s5@com.apple.TimeMachine.2026-12-17-081137.local", "apfs", 0),
            ("/dev/disk3s5s2", "apfs", 0),
            ("/DEV/DISK3S5S2", "APFS", 0),
            ("/dev/disk3s5", "apfs", MNT_SNAPSHOT),
        ] {
            assert_eq!(classify(point, &source(from, fstype, flags), DATA_FROM, &homes()), Some(Kind::Exact), "{from}");
            assert!(volume_of(from).eq_ignore_ascii_case(DATA_FROM), "{from}");
        }
        assert_eq!(classify("/Volumes/Snap", &source("/dev/disk3s5s2", "apfs", 0), "/DEV/DISK3S5", &homes()), Some(Kind::Exact));
        let snap = source("com.apple.TimeMachine.2026-12-17-081137.local@/dev/disk3s5", "apfs", MNT_SNAPSHOT);
        for point in ["/System/Volumes/Update/mnt1", "/System/Volumes/Data/snapdir", "/", "/Users/e2"] {
            assert_eq!(classify(point, &snap, DATA_FROM, &homes()), Some(Kind::Exact), "{point}");
        }
    }

    /// Every other volume is an anchored copy: another volume's snapshot, by
    /// name, node or flag, a plain disk or image, a share named with `@`,
    /// and a data volume snapshot while the data volume is not known.
    #[test]
    fn every_other_volume_is_an_anchored_copy() {
        for (point, from, fstype, flags, data) in [
            ("/Volumes/Backup", "/dev/disk7s1", "apfs", 0, DATA_FROM),
            ("/Volumes/Backup", "snap@/dev/disk7s1", "apfs", 0, DATA_FROM),
            ("/Volumes/Backup", "/dev/disk7s1@snap", "apfs", 0, DATA_FROM),
            ("/Volumes/Backup", "/dev/disk7s1s2", "apfs", 0, DATA_FROM),
            ("/Volumes/Backup", "/dev/disk7s1", "apfs", MNT_SNAPSHOT, DATA_FROM),
            ("/private/tmp/snap", "snap@/dev/disk3s50", "apfs", 0, DATA_FROM),
            ("/private/tmp/snap", "snap@/dev/disk3s5", "apfs", 0, ""),
            ("/private/tmp/snap", "", "apfs", MNT_SNAPSHOT, ""),
            ("/Volumes/Old", "/dev/disk8s2", "hfs", 0, DATA_FROM),
            ("/Users/e2/mnt", "//e2@host/share", "smbfs", 0, DATA_FROM),
            ("/Volumes/System/Volumes/Data", "/dev/disk7s1", "apfs", 0, DATA_FROM),
            ("/Users/e2", "snap@/dev/disk7s1", "apfs", 0, DATA_FROM),
            ("/Users", "/dev/disk7s1", "apfs", MNT_SNAPSHOT, DATA_FROM),
        ] {
            assert_eq!(classify(point, &source(from, fstype, flags), data, &homes()), Some(Kind::Anchored), "{point} {from}");
        }
        // A volume mounted as an account's home, or as `/Users` while it
        // holds one, is live unless it is a snapshot; one at a folder of
        // homes that is no account's, or at a home outside `/Users`, is not.
        let plain = source("/dev/disk8s1", "apfs", 0);
        for point in ["/Users", "/Users/e2", "/USERS/e2/", "/System/Volumes/Data/Users/e2"] {
            assert_eq!(classify(point, &plain, DATA_FROM, &homes()), None, "{point}");
        }
        for point in ["/Users/Shared", "/Users/Guest", "/Users/old", "/var/root"] {
            assert_eq!(classify(point, &plain, DATA_FROM, &homes()), Some(Kind::Anchored), "{point}");
        }
        assert_eq!(classify("/Users", &plain, DATA_FROM, &Homes::default()), Some(Kind::Anchored), "no account's home in it");
        assert_eq!(classify("/Users/Guest", &plain, DATA_FROM, &Homes::of(["/Users/Guest"])), None, "a real account's");
        for (from, volume) in [
            ("snap@/dev/disk7s1", "/dev/disk7s1"),
            ("a@b@/dev/disk7s1", "/dev/disk7s1"),
            ("/dev/disk7s1@a@b", "/dev/disk7s1"),
            ("/dev/rdisk7s1s2", "/dev/rdisk7s1"),
            ("disk7s1s2", "disk7s1"),
            ("/dev/disk7s1", "/dev/disk7s1"),
            ("map auto_home", "map auto_home"),
        ] {
            assert_eq!(volume_of(from), volume, "{from}");
        }
    }

    /// A file of an exact copy, found by its device, stands for the file at
    /// the same place below `/System/Volumes/Data`, and the copy's root for the
    /// data volume's. A file on the copy's device whose path is not below its
    /// mount point, and one below its mount point on another device, map to
    /// nothing.
    #[test]
    fn an_exact_copy_maps_below_the_data_volume() {
        let mut copies = Copies::default();
        copies.insert(copy("/private/tmp/copies-probe/snap", Some(838_860_810), Kind::Exact));
        for (path, want) in [
            ("/private/tmp/copies-probe/snap/Users/admin/.aws/credentials", "/System/Volumes/Data/Users/admin/.aws/credentials"),
            ("/private/tmp/copies-probe/snap/private/var/db/guard/broker-key", "/System/Volumes/Data/private/var/db/guard/broker-key"),
            ("/private/tmp/copies-probe/snap/Applications/X.app", "/System/Volumes/Data/Applications/X.app"),
            ("/private/tmp/Copies-Probe/SNAP/Users/admin/.aws/credentials", "/System/Volumes/Data/Users/admin/.aws/credentials"),
            ("/private/tmp/copies-probe/snap", "/System/Volumes/Data"),
        ] {
            assert_eq!(copies.live(838_860_810, path).as_deref(), Some(want), "{path}");
        }
        assert_eq!(copies.live(838_860_810, "/private/tmp/copies-probe/snapshot/Users/admin/.aws/credentials"), None);
        assert_eq!(copies.live(16_777_229, "/private/tmp/copies-probe/snap/Users/admin/.aws/credentials"), None);
        assert_eq!(copies.live(16_777_229, "/Users/admin/.aws/credentials"), None);
    }

    /// An anchored copy's live path begins at the first folder below its
    /// mount point named `Users`, `Library` or `private`, at any depth and in
    /// any case, as the default volume folds it; a path with none, and the
    /// mount point itself, map to nothing.
    #[test]
    fn an_anchored_copy_maps_from_its_first_anchor() {
        let mut copies = Copies::default();
        copies.insert(copy("/Volumes/Backup", Some(7), Kind::Anchored));
        let tree = "/Volumes/Backup/old-mac/2026-12-17-081137/Macintosh HD - Data";
        for (path, want) in [
            ("/Volumes/Backup/Users/e2/.aws/credentials".to_owned(), "/System/Volumes/Data/Users/e2/.aws/credentials"),
            ("/Volumes/Backup/old-mac/Users/e2/.ssh/id_ed25519".to_owned(), "/System/Volumes/Data/Users/e2/.ssh/id_ed25519"),
            (format!("{tree}/Users/e2/Library/Keychains/login.keychain-db"), "/System/Volumes/Data/Users/e2/Library/Keychains/login.keychain-db"),
            (format!("{tree}/Library/Application Support/Guard/canaries.json"), "/System/Volumes/Data/Library/Application Support/Guard/canaries.json"),
            (format!("{tree}/private/var/db/guard/broker-key"), "/System/Volumes/Data/private/var/db/guard/broker-key"),
            ("/Volumes/Backup/x/USERS/e2/.AWS/credentials".to_owned(), "/System/Volumes/Data/USERS/e2/.AWS/credentials"),
            ("/Volumes/Backup/x/LIBRARY/Keychains/System.keychain".to_owned(), "/System/Volumes/Data/LIBRARY/Keychains/System.keychain"),
            ("/VOLUMES/backup/x/Private/var/db/guard/broker-key".to_owned(), "/System/Volumes/Data/Private/var/db/guard/broker-key"),
            ("/Volumes/Backup/x/U\u{17F}ers/e2/.aws/credentials".to_owned(), "/System/Volumes/Data/U\u{17F}ers/e2/.aws/credentials"),
            ("/Volumes/Backup/work/Users".to_owned(), "/System/Volumes/Data/Users"),
        ] {
            assert_eq!(copies.live(7, &path).as_deref(), Some(want), "{path}");
        }
        for path in [
            "/Volumes/Backup",
            "/Volumes/Backup/",
            "/Volumes/Backup/work/app/.env",
            "/Volumes/Backup/userss/e2/.aws/credentials",
            "/Volumes/Backup/my-library/x",
            "/Volumes/Backupx/Users/e2/.aws/credentials",
        ] {
            assert_eq!(copies.live(7, path), None, "{path}");
        }
        assert_eq!(anchor(&["Library", "Users", "e2"]), Some(0));
        assert_eq!(anchor(&["a", "b", "c", "private"]), Some(3));
        assert_eq!(anchor(&[]), None);
    }

    /// A copy whose device is not yet known is found by its mount point, the
    /// deepest first; one whose device is known, only by that. A copy
    /// mounted with its device takes the place of the one registered at its
    /// point, and keeps any mounted there before; one unmounted is forgotten
    /// by its device alone.
    #[test]
    fn a_copy_is_found_by_device_or_while_pending_by_its_point() {
        let mut copies = Copies::default();
        copies.insert(copy("/Volumes/Backup", None, Kind::Anchored));
        copies.insert(copy("/Volumes/Backup/snap", None, Kind::Exact));
        let app = "/Volumes/Backup/snap/Applications/X.app";
        assert_eq!(copies.live(5, app).as_deref(), Some("/System/Volumes/Data/Applications/X.app"));
        assert_eq!(copies.live(5, "/Volumes/Backup/x/Users/e2/.netrc").as_deref(), Some("/System/Volumes/Data/Users/e2/.netrc"));
        assert_eq!(copies.live(5, "/Volumes/Backupx/Users/e2/.netrc"), None);
        copies.insert(copy("/Volumes/Backup/snap", Some(9), Kind::Exact));
        assert_eq!(copies.len(), 2);
        assert_eq!(copies.live(9, app).as_deref(), Some("/System/Volumes/Data/Applications/X.app"));
        assert_eq!(copies.live(5, app), None, "the anchored copy above, which has no anchor there");
        copies.remove(9);
        assert_eq!(copies.len(), 1);
        assert_eq!(copies.live(9, app), None);
        copies.insert(copy("/Volumes/Backup", Some(10), Kind::Anchored));
        assert_eq!(copies.live(5, "/Volumes/Backup/Users/e2/.netrc"), None);
        assert_eq!(copies.live(10, "/Volumes/Backup/Users/e2/.netrc").as_deref(), Some("/System/Volumes/Data/Users/e2/.netrc"));
        copies.insert(copy("/Volumes/Backup", None, Kind::Anchored));
        copies.insert(copy("/VOLUMES/backup/", Some(11), Kind::Anchored));
        assert_eq!(copies.len(), 2, "stacked");
        assert_eq!(copies.live(10, "/Volumes/Backup/Users/e2/.netrc").as_deref(), Some("/System/Volumes/Data/Users/e2/.netrc"));
        copies.remove(11);
        assert_eq!(copies.live(10, "/Volumes/Backup/Users/e2/.netrc").as_deref(), Some("/System/Volumes/Data/Users/e2/.netrc"));
        copies.insert(copy("/Volumes/Gone", None, Kind::Anchored));
        copies.forget("/volumes/gone");
        assert_eq!(copies.len(), 1);
    }

    /// A file on a known copy's device at a path not below its mount point
    /// has moved with a renamed point or folder above it; `holds_point` names
    /// the folders whose rename moves a point; and with the point not known,
    /// a file may stand for the live path from any anchor in it.
    #[test]
    fn a_moved_copy_is_told_and_judged_from_every_anchor() {
        let mut copies = Copies::default();
        copies.insert(copy("/Users/e2/mnt/snap", Some(9), Kind::Exact));
        copies.insert(copy("/Volumes/Image", None, Kind::Anchored));
        assert!(copies.moved(9, "/Users/e2/moved/snap/Users/e2/.aws/credentials"));
        assert!(!copies.moved(9, "/Users/e2/mnt/snap/Users/e2/.aws/credentials"));
        assert!(!copies.moved(8, "/Users/e2/moved/snap/x"), "no copy's device");
        for folder in ["/Users/e2/mnt/snap", "/Users/e2/MNT", "/Users/e2/", "/Users", "/Volumes/Image", "/Volumes"] {
            assert!(copies.holds_point(folder), "{folder}");
        }
        for folder in ["/Users/e2/mn", "/Users/e2/mnt/snap/Users", "/Volumes/Images", "/private"] {
            assert!(!copies.holds_point(folder), "{folder}");
        }
        copies.insert(copy("/Users/e2/mnt/snap/inner", Some(10), Kind::Anchored));
        assert_eq!(copies.point_of("/Users/e2/mnt/snap/a"), Some("/Users/e2/mnt/snap"));
        assert_eq!(copies.point_of("/Users/e2/MNT/snap/inner/a"), Some("/Users/e2/mnt/snap/inner"), "the deepest");
        assert_eq!(copies.point_of("/Volumes/Image/a"), Some("/Volumes/Image"), "a registration's");
        assert_eq!(copies.point_of("/Users/e2/mnt/s"), None);
        assert!(copies.knows(9) && copies.knows(10) && !copies.knows(11));
        let moved = ["/System/Volumes/Data/Users/e2/moved/snap/Users/e2/.aws/credentials", "/System/Volumes/Data/Users/e2/.aws/credentials"];
        assert_eq!(strict("/Users/e2/moved/snap/Users/e2/.aws/credentials"), (moved.map(String::from).to_vec(), false));
        let key = ["/System/Volumes/Data/LIBRARY/a/private/var/db/guard/broker-key", "/System/Volumes/Data/private/var/db/guard/broker-key"];
        assert_eq!(strict("/Volumes/x/LIBRARY/a/private/var/db/guard/broker-key"), (key.map(String::from).to_vec(), false));
        assert_eq!(strict("/Volumes/x/work/app/.env"), (Vec::new(), false));
    }

    /// A path a session can fill with anchors, such as 165 `Users` folders, is
    /// judged from its deepest few alone, in time linear in its
    /// length, and said to have more, which refuses it to a session.
    #[test]
    fn a_path_full_of_anchors_is_judged_from_a_few() {
        let deep = format!("/Volumes/x{}/.aws/credentials", "/Users".repeat(165));
        assert!(deep.len() > 1_000);
        let (paths, more) = strict(&deep);
        assert!(more);
        assert_eq!(paths.len(), MOST_ANCHORS);
        assert!(paths.iter().all(|p| p.len() <= DATA.len() + deep.len()));
        assert_eq!(paths.last().map(String::as_str), Some("/System/Volumes/Data/Users/.aws/credentials"));
        let four = format!("/Volumes/x{}/.aws/credentials", "/Users".repeat(MOST_ANCHORS));
        assert_eq!(strict(&four).0.len(), MOST_ANCHORS);
        assert!(!strict(&four).1);
        assert_eq!(UNTOLD.rule, Some("R-006"));
        assert!(!UNTOLD.reason.contains("snapshot") && !UNTOLD.reason.contains("copy"), "{}", UNTOLD.reason);
    }

    /// The files and folders of R-001 to R-007, R-009 to R-011, R-019,
    /// R-020, R-022 and R-031's hand-back folder, as the live system spells
    /// them.
    const RULE_PATHS: &[&str] = &[
        "/Users/e2/.aws/credentials",
        "/Users/e2/.aws/config",
        "/Users/e2/.aws/sso/cache/0a1b2c.json",
        "/Users/e2/.aws/cli/cache/0a1b2c.json",
        "/Users/e2/.ssh/id_ed25519",
        "/Users/e2/.ssh/id_rsa",
        "/Users/e2/.npmrc",
        "/Users/e2/.config/gh/hosts.yml",
        "/Users/e2/.git-credentials",
        "/Users/e2/Library/Application Support/Google/Chrome/Default/Cookies",
        "/Users/e2/Library/Application Support/Google/Chrome/Profile 2/Login Data",
        "/Users/e2/Library/Application Support/BraveSoftware/Brave-Browser/Default/Web Data",
        "/Users/e2/Library/Application Support/Firefox/Profiles/x.default-release/logins.json",
        "/Users/e2/Library/Application Support/Firefox/Profiles/x.default-release/key4.db",
        "/Users/e2/Library/Cookies/Cookies.binarycookies",
        "/Users/e2/Library/Keychains/login.keychain-db",
        "/Users/e2/Library/Keychains/Work.keychain-db",
        "/Users/e2/Library/Keychains/0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9/keychain-2.db",
        "/Users/e2/Library/Keychains/0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9/keychain-2.db-wal",
        "/Users/e2/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies",
        "/Users",
        "/Users/e2",
        "/Users/e2/.config",
        "/Users/e2/.aws",
        "/Users/e2/.ssh",
        "/Users/e2/Documents",
        "/Users/e2/Library",
        "/Users/e2/Library/Application Support",
        "/Users/e2/Library/Application Support/Google/Chrome",
        "/private/var/run/com.apple.launchd.AbCd1234/Listeners",
        "/var/run/com.apple.launchd.AbCd1234/Listeners",
        "/private/tmp/com.apple.launchd.AbCd1234/Listeners",
        "/private/tmp/com.apple.launchd.AbCd1234",
        "/Users/e2/.ssh/agent/s.AbCd1234.agent.XyZ",
        "/private/tmp/ssh-AbCd1234/agent.501",
        "/tmp/ssh-AbCd1234/agent.501",
        "/private/var/folders/xy/abcd1234/T/ssh-AbCd1234/agent.501",
        "/Users/e2/.1password/agent.sock",
        "/Users/e2/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock",
        "/Users/e2/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh",
        "/Users/e2/.netrc",
        "/Users/e2/.cargo/credentials.toml",
        "/Users/e2/.cargo/credentials",
        "/Users/e2/.pypirc",
        "/Users/e2/.gem/credentials",
        "/Users/e2/.codex/auth.json",
        "/Users/e2/.claude/.credentials.json",
        "/Users/e2/.gemini/oauth_creds.json",
        "/Users/e2/.gemini/gemini-credentials.json",
        "/Users/e2/.gemini/mcp-oauth-tokens.json",
        "/Users/e2/.gemini/a2a-oauth-tokens.json",
        "/Users/e2/.copilot/config.json",
        "/Users/e2/.copilot/providers.json",
        "/Users/e2/.copilot/mcp-oauth-config/x.json",
        "/Users/e2/.copilot/mcp-secrets/x",
        "/Users/e2/.local/share/opencode/auth.json",
        "/Users/e2/.local/share/opencode/mcp-auth.json",
        "/Users/e2/.aider/oauth-keys.env",
        "/Users/e2/.config/github-copilot/hosts.json",
        "/Users/e2/.config/github-copilot/apps.json",
        "/Users/e2/.electrum/wallets/default_wallet",
        "/Users/e2/Library/Application Support/Bitcoin/wallets/main/wallet.dat",
        "/Users/e2/.walletwasabi/client/Wallets/Wallet1.json",
        "/Users/e2/Library/Application Support/Exodus/exodus.wallet/seed.seco",
        "/Users/e2/Library/Application Support/Ledger Live/app.json",
        "/Users/e2/Library/Application Support/Google/Chrome/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/000003.log",
        "/Users/e2/Library/Application Support/Bitwarden/data.json",
        "/Users/e2/Library/Group Containers/2BUA8C4S2C.com.1password/Library/Application Support/1Password/Data/1password.sqlite",
        "/Users/e2/Documents/Passwords.kdbx",
        "/Users/e2/Library/Application Support/KeePassXC/keepassxc.ini",
        "/Users/e2/Documents/Enpass/Vaults/primary/vault.enpassdb",
        "/Users/e2/work/app/.env",
        "/Users/e2/work/app/.envrc",
        "/Users/e2/work/app/.npmrc",
        "/Users/e2/work/app/.mcp.json",
        "/Users/e2/work/app/.cursor/mcp.json",
        "/Users/e2/work/app/.gemini/settings.json",
        "/Users/e2/.zsh_history",
        "/Users/e2/.bash_history",
        "/Users/e2/.zsh_sessions/0A1B.history",
        "/Users/e2/.bash_sessions/0A1B.history",
        "/Users/e2/.local/share/fish/fish_history",
        "/Users/e2/.python_history",
        "/Users/e2/.psql_history",
        "/Users/e2/.vault-token",
        "/Users/e2/.pgpass",
        "/Users/e2/.my.cnf",
        "/Users/e2/.claude.json",
        "/Users/e2/.codex/config.toml",
        "/Users/e2/Library/Application Support/Claude/claude_desktop_config.json",
        "/Users/e2/guard-broker-credentials-1797457583-50980-0123456789abcdef0123456789abcdef",
        "/Users/e2/guard-broker-credentials-1797457583-50980-0123456789abcdef0123456789abcdef/credentials.json",
    ];

    /// Guard's own secrets (R-008): the decoy register, the self-test's
    /// sentinel, the phrase file, the broker's store and key, the register's and store's
    /// names while root writes them, and a log that names decoys.
    const GUARD_PATHS: &[&str] = &[
        tamper::REGISTER,
        tamper::SELFTEST_SENTINEL,
        tamper::BROKER_STORE,
        tamper::BROKER_KEY,
        tamper::PHRASES,
        "/Library/Application Support/Guard/.phrases.4242.0",
        "/Library/Application Support/Guard/.canaries.json.Xy12",
        "/Library/Application Support/Guard/.broker-store.json.Xy12",
        "/Library/Logs/Guard/decisions.jsonl",
    ];

    /// What each predicate a read or a move is judged by says of a path.
    #[derive(Debug, PartialEq)]
    struct Judged {
        protected: Option<crate::Protected>,
        guarded: Option<crate::Protected>,
        holds: Option<crate::Protected>,
        script_read: crate::Decision,
        secret: bool,
        gated: [bool; 4],
    }

    impl Judged {
        fn of(path: &str) -> Judged {
            let script = model::AgentTag {
                kind: model::AgentKind::InstallScript,
                session: "800.2".into(),
                root_token: model::ProcessToken::for_test(800, 2),
                outer: None,
            };
            Judged {
                protected: crate::protected(path),
                guarded: crate::guarded(path),
                holds: crate::holds_protected(path),
                script_read: crate::reads::decide_open(path, 0x0001, Some(&script)),
                secret: tamper::secret(path),
                gated: [Act::Read, Act::Write, Act::Change, Act::Move].map(|a| tamper::store_gated(a, &[path])),
            }
        }

        fn hit(&self) -> bool {
            self.protected.is_some()
                || self.guarded.is_some()
                || self.holds.is_some()
                || self.script_read.would == model::Verdict::Deny
                || self.secret
                || self.gated.contains(&true)
        }
    }

    /// Where `live` lies on the data volume: `/var`, `/tmp` and `/etc` are
    /// links to their `/private` originals.
    fn on_data(live: &str) -> String {
        if ["/var/", "/tmp/", "/etc/"].iter().any(|l| live.starts_with(l)) { format!("/private{live}") } else { live.to_owned() }
    }

    /// Every predicate judges a file through a copy as the live file: in a
    /// snapshot of the data volume, in an anchored copy directly below its
    /// mount point and deep in a backup's tree, and spelt under
    /// `/System/Volumes/Data`.
    #[test]
    fn a_copy_of_a_protected_file_is_judged_as_the_file() {
        let mut copies = Copies::default();
        copies.insert(copy("/private/tmp/snap", Some(838_860_810), Kind::Exact));
        copies.insert(copy("/Volumes/Backup", Some(7), Kind::Anchored));
        for live in RULE_PATHS.iter().chain(GUARD_PATHS) {
            let want = Judged::of(live);
            assert!(want.hit(), "{live} is judged by no predicate");
            let data = on_data(live);
            for (dev, copied) in [
                (838_860_810, format!("/private/tmp/snap{data}")),
                (7, format!("/Volumes/Backup{data}")),
                (7, format!("/Volumes/Backup/old-mac/2026-12-17-081137/Macintosh HD - Data{data}")),
            ] {
                let mapped = copies.live(dev, &copied).unwrap_or_else(|| panic!("{copied} maps to nothing"));
                assert_eq!(Judged::of(&mapped), want, "{copied} as {mapped}");
            }
            assert_eq!(Judged::of(&format!("/System/Volumes/Data{live}")), want, "{live}");
            assert_eq!(Judged::of(&format!("/System/Volumes/Data{data}")), want, "{data}");
        }
    }
}
