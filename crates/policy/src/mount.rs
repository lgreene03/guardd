//! Volumes mounted from a session, under R-013 (`persist`) or the rule of
//! the protected thing a volume would cover. A volume mounted over a folder
//! puts other files in its place, as a folder renamed there would, so from
//! any session a mount at or above a protected or startup place is refused,
//! and an install or build script may mount nothing. Outside any session
//! nothing here applies.
//!
//! Endpoint Security asks about a mount (AUTH_MOUNT) of the process that
//! makes it, judged by [`decide_at`]. A disk image attached with hdiutil was
//! not seen as the session's on macOS 26, most likely because
//! a system helper outside any session made the mount; which one is
//! unverified. So a session's request is judged where the session makes it
//! too: at the exec of hdiutil, diskutil, mount or a filesystem's `mount_`
//! program, from its arguments ([`decide_run`]). The late path applies the
//! part that turns on the arguments alone ([`refused_late`]).
//!
//! A snapshot of a volume holds every file the volume held when it was
//! made, so mounted anywhere it shows every protected file at another path.
//! From any session a mount of an APFS snapshot is refused, wherever it
//! goes, under R-006, as a rename of a folder holding protected files is;
//! so is any run of tmutil but one that only reads Time Machine's state,
//! since its other verbs make, mount or restore from a snapshot or backup,
//! or choose where Time Machine copies every file.

use model::{AgentTag, Verdict};

use crate::{Decision, Protected};

/// A snapshot of a volume, worded as R-006's folder holding protected
/// files and, like it, never open to an exception.
pub const SNAPSHOT: Protected = Protected {
    what: "snapshot of a volume",
    ..crate::FOLDER
};

const SNAPSHOT_MOUNTED: Decision = Decision {
    would: Verdict::Deny,
    rule: Some(SNAPSHOT.rule),
    reason: "an APFS snapshot mounted from an agent session, which would show every protected file at another path",
};

const TMUTIL_REFUSED: Decision = Decision {
    would: Verdict::Deny,
    rule: Some(SNAPSHOT.rule),
    reason: "tmutil asked for more than reading Time Machine's state from an agent session, which could make, mount or restore from a snapshot or backup, or have every protected file copied elsewhere",
};

/// What a volume is mounted from, as the statfs AUTH_MOUNT and
/// AUTH_REMOUNT carry names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source<'a> {
    /// `f_mntfromname`.
    pub from: &'a str,
    /// `f_fstypename`.
    pub fstype: &'a str,
    /// `f_flags` holds `MNT_SNAPSHOT`.
    pub flagged: bool,
}

impl Source<'_> {
    /// Whether the volume is an APFS snapshot: flagged as one, or an APFS
    /// volume named as a snapshot is, by its name and its volume's device
    /// joined by `@`, either way round, or by a mounted snapshot's own
    /// three-part disk identifier.
    pub fn snapshot(&self) -> bool {
        self.flagged || (self.fstype.eq_ignore_ascii_case("apfs") && names_snapshot(self.from))
    }
}

/// Whether `arg` is a three-part disk identifier, `diskCsVsS`, or its
/// device, `/dev/diskCsVsS` or `/dev/rdiskCsVsS`, in any case: a mounted
/// APFS snapshot's, or an optical disc's session and partition, which no
/// APFS volume is.
pub(crate) fn snapshot_device(arg: &str) -> bool {
    let arg = arg.to_ascii_lowercase();
    let id = match arg.strip_prefix("/dev/") {
        Some(dev) => dev.strip_prefix('r').unwrap_or(dev),
        None => &arg,
    };
    let parts: Vec<&str> = id.strip_prefix("disk").map(|n| n.split('s').collect()).unwrap_or_default();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether an APFS volume's source names a snapshot: by its name and its
/// volume's device joined by `@`, or by its own disk identifier.
pub(crate) fn names_snapshot(from: &str) -> bool {
    from.contains('@') || snapshot_device(from)
}

/// What a mount at `point` would cover: a protected file or agent socket
/// there (`guarded`), a folder that holds protected files at or above them
/// (`holds_protected`), or a file that runs code later or a folder that
/// would hold some (`persist::places`, which asks `holds_planted`), worded
/// as R-013's.
pub fn covers(point: &str) -> Option<Protected> {
    crate::guarded(point)
        .or_else(|| crate::holds_protected(point))
        .or_else(|| crate::persist::places(point, true).then(|| crate::persist::protected_for(point)))
}

/// A mount over what `p` protects, refused under its rule.
fn over(p: Protected) -> Decision {
    Decision {
        would: Verdict::Deny,
        rule: Some(p.rule),
        reason: "a volume mounted over protected or startup files from an agent session",
    }
}

/// A mount over a folder that holds a socket's place R-018 keeps, refused
/// under R-018: it would put the volume's folder, and so a
/// socket of the session's, where the developer's programs look for the
/// socket, as a rename of the folder would.
const OVER_PLACE: Decision = Decision {
    would: Verdict::Deny,
    rule: Some(crate::outside::OTHER_APP_RULE),
    reason: "a volume mounted over a folder holding a socket a program outside every session made, from an agent session",
};

const FROM_SCRIPT: Decision = Decision {
    would: Verdict::Deny,
    rule: Some(crate::persist::RULE),
    reason: "a volume mounted from an install or build script's session",
};

/// The decision on a mount at `point` of the volume `source` names, from
/// `agent`'s session, as AUTH_MOUNT and AUTH_REMOUNT ask it. From any
/// session a mount that covers a protected file or folder, or a place a
/// file that runs code later is read from, at or below `point` ([`covers`]),
/// is refused under that thing's rule; one of an APFS snapshot
/// ([`Source::snapshot`]), anywhere, under R-006; one at a folder that holds
/// a socket's place (`kept`, asked of the point: R-018's `Places::holds`),
/// under R-018; from an install or build script's session any
/// mount is refused, under R-013. With no source, the mount is judged by its
/// point alone.
///
/// Unverified on a running kernel: that a user may mount a disk image, a
/// share or WebDAV on a folder they own on macOS 26, and which process
/// Endpoint Security then names. `mount_smbfs` and `mount_webdav` call
/// mount(2) themselves.
pub fn decide_at(point: &str, source: Option<&Source<'_>>, kept: &dyn Fn(&str) -> bool, agent: Option<&AgentTag>) -> Decision {
    let Some(tag) = agent else {
        return Decision::ALLOW;
    };
    match covers(point) {
        Some(p) => over(p),
        None if source.is_some_and(|s| s.snapshot()) => SNAPSHOT_MOUNTED,
        None if kept(point) => OVER_PLACE,
        None if tag.profile().mounts_refused => FROM_SCRIPT,
        None => Decision::ALLOW,
    }
}

/// A program that mounts a volume when it is asked to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mounter {
    /// hdiutil, which attaches and mounts disk images.
    Hdiutil,
    /// diskutil, which mounts volumes and, since macOS 13, attaches disk
    /// images.
    Diskutil,
    /// mount, or a filesystem's own `mount_` program other than APFS's.
    Mount,
    /// APFS's own, `mount_apfs`, which mounts a snapshot when given one.
    MountApfs,
    /// tmutil, which makes snapshots and backups, mounts backups, restores
    /// from them and sets where Time Machine backs up to.
    Tmutil,
}

/// hdiutil, diskutil and tmutil, by path and by their Apple signing
/// identifiers, as `codesign -dv` reports them on macOS 26.
const HDIUTIL: (&str, &str) = ("/usr/bin/hdiutil", "com.apple.hdiutil");
const DISKUTIL: (&str, &str) = ("/usr/sbin/diskutil", "com.apple.diskutil");
const TMUTIL: (&str, &str) = ("/usr/bin/tmutil", "com.apple.tmutil");
/// APFS's `mount_` program's name.
const MOUNT_APFS: &str = "mount_apfs";
/// mount's Apple signing identifier, which the `mount_` programs extend
/// with their filesystem's name (`com.apple.mount_hfs`,
/// `com.apple.mount_smbfs`), as `codesign -dv` reports them on macOS 26.
const MOUNT_ID: &str = "com.apple.mount";

/// Which mounting program an exec runs, if any: by its path (`/sbin/mount`,
/// a `mount_` program in `/sbin` or in a filesystem's bundle under
/// `/System/Library/Filesystems`), or by its Apple signing identifier on a
/// platform binary, so a copy elsewhere is still known.
pub fn mounter(path: &str, signing_id: Option<&str>, platform: bool) -> Option<Mounter> {
    let signed = |id: &str| platform && signing_id == Some(id);
    if crate::same_path(path, HDIUTIL.0) || signed(HDIUTIL.1) {
        return Some(Mounter::Hdiutil);
    }
    if crate::same_path(path, DISKUTIL.0) || signed(DISKUTIL.1) {
        return Some(Mounter::Diskutil);
    }
    if crate::same_path(path, TMUTIL.0) || signed(TMUTIL.1) {
        return Some(Mounter::Tmutil);
    }
    let parts = crate::normalise(path).unwrap_or_default();
    let by_path = match parts.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["sbin", name] if *name == "mount" || name.starts_with("mount_") => Some(name.to_string()),
        ["system", "library", "filesystems", _, .., name] if name.starts_with("mount_") => Some(name.to_string()),
        _ => None,
    };
    let by_id = signing_id
        .and_then(|id| id.strip_prefix(MOUNT_ID))
        .filter(|rest| platform && (rest.is_empty() || rest.starts_with('_')));
    let apfs = by_path.as_deref() == Some(MOUNT_APFS) || by_id == Some("_apfs");
    match (by_path.is_some() || by_id.is_some(), apfs) {
        (true, true) => Some(Mounter::MountApfs),
        (true, false) => Some(Mounter::Mount),
        (false, _) => None,
    }
}

/// The options that name where a volume is mounted: hdiutil's `-mountpoint`,
/// `-mountroot` and `-mountrandom`, under whose folder a volume is mounted,
/// and diskutil's `-mountPoint`, its apfs verbs' `-mountpoint` and its image
/// verb's `--mountPoint` (`man hdiutil`, `man diskutil`, macOS 26).
const PLACE_OPTIONS: [&str; 3] = ["mountpoint", "mountroot", "mountrandom"];

/// The shortest beginning of a place option taken for it. hdiutil takes its
/// options only whole, in any case (shown on macOS 26 with its `info`
/// verb). How diskutil's image verb reads its long options could not be
/// shown without attaching an image, so any beginning getopt_long could take
/// for `--mountPoint` counts: the shortest that `--mountPolicy` leaves
/// unique. Taking more spellings for a place option only refuses more.
const SHORTEST_PLACE_OPTION: usize = 8;

/// The place a volume is mounted by default, for a run that names none.
const VOLUMES: &str = "/Volumes";

/// Whether `arg` is a place option, with one or two dashes and in any case,
/// and the place joined on after `=`, if one is.
fn place_option(arg: &str) -> Option<Option<&str>> {
    let flag = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'))?;
    let (name, joined) = match flag.split_once('=') {
        Some((name, place)) => (name, Some(place)),
        None => (flag, None),
    };
    let name = name.to_ascii_lowercase();
    let named = name.len() >= SHORTEST_PLACE_OPTION && PLACE_OPTIONS.iter().any(|o| o.starts_with(name.as_str()));
    named.then_some(joined)
}

/// Whether hdiutil's arguments, argv[0] first, mount a volume, and whether a
/// cut in them could hide a place: its verb is its first argument, taken
/// whole and in any case, and no option may come before it (shown on macOS
/// 26). attach, its other name mount, and mountvol mount; create does when
/// given `-attach`.
fn hdiutil_mounts(args: &[String]) -> (bool, bool) {
    let attaches = || args.iter().skip(2).any(|a| a.eq_ignore_ascii_case("-attach"));
    match args.get(1).map(|v| v.to_ascii_lowercase()).as_deref() {
        Some("attach" | "mount" | "mountvol") => (true, true),
        Some("create") => (attaches(), true),
        _ => (false, false),
    }
}

/// Whether diskutil's arguments, argv[0] first, mount a volume, and whether
/// a cut in them could hide a place. Its verb, after an optional `quiet`,
/// is taken whole and in any case (shown on macOS 26). mount and mountDisk
/// mount; so do apfs's unlockVolume, unlock and addVolume, coreStorage's
/// unlockVolume and unlockLV, and the image verb's attach, after the image
/// verb's own options (`man diskutil`).
fn diskutil_mounts(args: &[String]) -> (bool, bool) {
    let mut words = args.iter().skip(1).map(|a| a.to_ascii_lowercase());
    let mut verb = words.next();
    if verb.as_deref() == Some("quiet") {
        verb = words.next();
    }
    match verb.as_deref() {
        Some("mount" | "mountdisk") => (true, true),
        Some("apfs" | "ap") => (matches!(words.next().as_deref(), Some("unlockvolume" | "unlock" | "addvolume")), true),
        Some("corestorage" | "cs") => (matches!(words.next().as_deref(), Some("unlockvolume" | "unlocklv")), true),
        Some("image") => (words.find(|w| !w.starts_with('-')).as_deref() == Some("attach"), true),
        _ => (false, false),
    }
}

/// What a run of a mounting program asks for, from its arguments.
struct Asked {
    /// Each place it names for a volume, made absolute against its working
    /// folder; None for a relative one whose working folder is not known.
    places: Vec<Option<String>>,
    /// Where a volume would then stand: each of those places, or below it, by
    /// a name that is not known, for an option that puts one there.
    over: Vec<String>,
    /// It mounts a volume, wherever.
    mounts: bool,
    /// Its arguments were not read whole where what was left out could name
    /// a place, or a snapshot.
    cut: bool,
    /// It mounts a snapshot, or asks tmutil for more than reading Time
    /// Machine's state: the refusal that says which.
    snapshot: Option<Decision>,
}

/// Read a run of `m` with `args`, argv[0] first, `whole` if they were read
/// uncut, from `cwd`. hdiutil's and diskutil's places are the values of
/// their place options, wherever these stand; mount's and a `mount_`
/// program's is their last argument, the mount point, unless it is an
/// option. mount with no arguments at all only lists what is mounted.
/// tmutil names no place.
fn asked(m: Mounter, args: &[String], whole: bool, cwd: Option<&str>) -> Asked {
    let at = |p: &str| match p.starts_with('/') {
        true => Some(p.to_owned()),
        false => cwd.filter(|c| c.starts_with('/')).map(|c| format!("{c}/{p}")),
    };
    match m {
        Mounter::Hdiutil | Mounter::Diskutil => {
            let (mut places, mut over) = (Vec::new(), Vec::new());
            let mut it = args.iter().skip(1);
            while let Some(a) = it.next() {
                let place = match place_option(a) {
                    Some(Some(joined)) => at(joined),
                    Some(None) => match it.next() {
                        Some(p) => at(p),
                        None => continue,
                    },
                    None => continue,
                };
                // A volume below a temporary folder, as `hdiutil attach
                // -mountrandom /tmp` puts one, covers nothing in it.
                let below = a.trim_start_matches('-').to_ascii_lowercase().starts_with("mountr");
                over.extend(place.as_ref().map(|p| if below { format!("{p}/?") } else { p.clone() }));
                if !(below && place.as_deref().and_then(covers) == Some(crate::system::TICKET_CACHE)) {
                    places.push(place);
                }
            }
            let (mounts, could) = match m {
                Mounter::Hdiutil => hdiutil_mounts(args),
                _ => diskutil_mounts(args),
            };
            let snapshot = (mounts && snapshot_asked(m, args)).then_some(SNAPSHOT_MOUNTED);
            Asked { places, over, mounts, cut: !whole && could, snapshot }
        }
        Mounter::Mount | Mounter::MountApfs => {
            let last = args.split_first().and_then(|(_, rest)| rest.last()).filter(|a| !a.starts_with('-'));
            let places = last.map(|p| vec![at(p)]).unwrap_or_default();
            Asked {
                over: places.iter().flatten().cloned().collect(),
                places,
                mounts: args.len() > 1 || !whole,
                cut: !whole,
                snapshot: snapshot_asked(m, args).then_some(SNAPSHOT_MOUNTED),
            }
        }
        Mounter::Tmutil => {
            let refused = tmutil_refused(args, whole);
            Asked { places: Vec::new(), over: Vec::new(), mounts: refused, cut: false, snapshot: refused.then_some(TMUTIL_REFUSED) }
        }
    }
}

/// `args` read as getopt reads options, `takes` the letters that take an
/// argument: each letter given, with its argument if it takes one, and the
/// operands. Every argument is read, after the operands and after `--` too,
/// and a long option is passed over, so that more is taken for an option
/// than getopt might take.
fn options<'a>(args: &'a [String], takes: &str) -> (Vec<(char, Option<&'a str>)>, Vec<&'a str>) {
    let (mut given, mut operands) = (Vec::new(), Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a.starts_with("--") {
            continue;
        }
        let Some(letters) = a.strip_prefix('-').filter(|l| !l.is_empty()) else {
            operands.push(a.as_str());
            continue;
        };
        for (i, c) in letters.char_indices() {
            if takes.contains(c) {
                let joined = &letters[i + c.len_utf8()..];
                given.push((c, if joined.is_empty() { it.next().map(String::as_str) } else { Some(joined) }));
                break;
            }
            given.push((c, None));
        }
    }
    (given, operands)
}

/// mount_apfs's option letters that take an argument: `-o`, `-u`, `-g` and
/// `-s`, the snapshot's name (`man mount_apfs`), and `-M`, `-P`, `-E` and
/// `-T`, which its getopt string on macOS 26 adds
/// (`:cCg:M:o:P:rRnSs:u:E:T:`).
const APFS_TAKES: &str = "ougsMPET";
/// mount's option letters that take an argument: `-o` and `-t` (`man
/// mount`), and `-P`, which its getopt string on macOS 26 adds
/// (`headfFko:rwt:uvP:`).
const MOUNT_TAKES: &str = "otP";

/// Whether a comma-separated list of mount options passes on a snapshot to
/// mount_apfs: mount passes an entry with a leading dash on as an option of
/// its own, `-NAME=VALUE` as `-NAME VALUE`, so one whose letters, read as
/// getopt reads them, give `-s`. Read so in every list given to mount_apfs
/// too.
fn passes_snapshot(list: &str) -> bool {
    list.split(',').filter_map(|o| o.trim().strip_prefix('-')).any(|o| {
        let letters = o.split('=').next().unwrap_or_default();
        letters.chars().find(|c| APFS_TAKES.contains(*c)) == Some('s')
    })
}

/// Whether diskutil's `arg` is its `-mountOptions`, or its image verb's
/// `--mountOptions`, with one or two dashes, in any case and by any
/// beginning getopt_long could take for it, and the options joined on after
/// `=`, if they are. diskutil passes these on to the filesystem's mount
/// program's `-o` as they are.
fn options_option(arg: &str) -> Option<Option<&str>> {
    let flag = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'))?;
    let (name, joined) = match flag.split_once('=') {
        Some((name, options)) => (name, Some(options)),
        None => (flag, None),
    };
    let name = name.to_ascii_lowercase();
    (name.len() >= "mounto".len() && "mountoptions".starts_with(name.as_str())).then_some(joined)
}

/// Whether a run of `m` with `args`, argv[0] first, mounts a snapshot.
/// mount_apfs: given `-s`, a snapshot passed on in `-o`, or a source that
/// names one. mount: with a type list naming APFS, a snapshot passed on in
/// `-o` or a source that names one. diskutil and hdiutil, once asked to
/// mount: a snapshot's own disk identifier, or for diskutil a snapshot
/// passed on in its mount options. An optical disc's `diskUsQsP` has a
/// snapshot's shape (`man diskutil`), and neither tool's mount verbs name
/// a filesystem, so it is refused too.
fn snapshot_asked(m: Mounter, args: &[String]) -> bool {
    let rest = args.get(1..).unwrap_or_default();
    let passed = |given: &[(char, Option<&str>)]| given.iter().any(|&(c, v)| c == 'o' && v.is_some_and(passes_snapshot));
    match m {
        Mounter::MountApfs => {
            let (given, operands) = options(rest, APFS_TAKES);
            given.iter().any(|&(c, _)| c == 's') || passed(&given) || operands.first().is_some_and(|s| names_snapshot(s))
        }
        Mounter::Mount => {
            let (given, operands) = options(rest, MOUNT_TAKES);
            let apfs = given.iter().filter(|&&(c, _)| c == 't').filter_map(|&(_, v)| v).flat_map(|v| v.split(',')).any(|t| {
                let t = t.trim().to_ascii_lowercase();
                t.strip_prefix("no").unwrap_or(&t) == "apfs"
            });
            apfs && (passed(&given) || operands.first().is_some_and(|s| names_snapshot(s)))
        }
        Mounter::Diskutil => {
            let mut it = rest.iter();
            let mut passes = false;
            while let Some(a) = it.next() {
                passes |= match options_option(a) {
                    Some(Some(joined)) => passes_snapshot(joined),
                    Some(None) => it.next().is_some_and(|o| passes_snapshot(o)),
                    None => snapshot_device(a),
                };
            }
            passes
        }
        Mounter::Hdiutil => rest.iter().any(|a| snapshot_device(a)),
        Mounter::Tmutil => false,
    }
}

/// tmutil's verbs that only read Time Machine's state (`man tmutil`, and
/// its usage and verb table on macOS 26 for `version` and `status`).
/// `compare` and `calculatedrift` are left out: tmutil holds messages for
/// mounting the latest backup and its destination, and starting a browsing
/// session, beside theirs.
const TMUTIL_READS: [&str; 8] = [
    "listlocalsnapshots",
    "listlocalsnapshotdates",
    "isexcluded",
    "destinationinfo",
    "machinedirectory",
    "uniquesize",
    "version",
    "status",
];
/// tmutil's verbs that list backups and, given `-m`, mount them.
const TMUTIL_LISTS: [&str; 2] = ["latestbackup", "listbackups"];

/// Whether a run of tmutil, its arguments argv[0] first, `whole` if they
/// were read uncut, asks for more than reading Time Machine's state: a verb
/// not among those that only read it, a listing given `-m`, or arguments
/// not read whole. Its verb is its first argument, taken whole and in any
/// case (shown on macOS 26); with none, it prints its usage.
fn tmutil_refused(args: &[String], whole: bool) -> bool {
    let verb = args.get(1).map(|v| v.to_ascii_lowercase());
    let mounts = || options(args.get(2..).unwrap_or_default(), "d").0.iter().any(|&(c, _)| c == 'm');
    match verb.as_deref() {
        _ if !whole => true,
        None => false,
        Some(v) if TMUTIL_LISTS.contains(&v) => mounts(),
        Some(v) => !TMUTIL_READS.contains(&v),
    }
}

/// Where a run of `m` that names no place mounts a volume, if it mounts one
/// by default.
fn default_place(m: Mounter) -> Option<String> {
    matches!(m, Mounter::Hdiutil | Mounter::Diskutil).then(|| VOLUMES.to_owned())
}

/// The refusal of what a run of `m` asks for (`asked`) that turns on the
/// arguments alone, whoever runs it, with the place a refused mount would
/// have gone: a place that covers something protected, under its rule; a
/// relative place whose working folder is not known; a snapshot mounted,
/// or tmutil asked for more than reading Time Machine's state, under R-006;
/// and
/// arguments not read whole where what was left out could name a place or
/// a snapshot.
fn refused_whoever(m: Mounter, asked: &Asked) -> Option<(Decision, Option<String>)> {
    for place in &asked.places {
        match place {
            Some(p) => {
                if let Some(covered) = covers(p) {
                    return Some((over(covered), Some(p.clone())));
                }
            }
            None => {
                let d = Decision { reason: "a volume mounted at a relative place whose folder is not known", ..FROM_SCRIPT };
                return Some((d, None));
            }
        }
    }
    if let Some(d) = asked.snapshot {
        return Some((d, asked.places.first().cloned().flatten().or_else(|| default_place(m))));
    }
    let d = Decision { reason: "a mounting program with arguments too long to read whole", ..FROM_SCRIPT };
    asked.cut.then_some((d, None))
}

/// The decision for a session's run of `m`, with its arguments, argv[0]
/// first, `whole` if they were read uncut, from `cwd`, and where a refused
/// mount would have gone, for its block: refused from any session when a
/// place it names would cover a protected or startup place (as [`decide_at`]
/// refuses the mount itself), when that place cannot be made absolute, when
/// it mounts a snapshot or asks tmutil for more than reading Time Machine's
/// state, or when its arguments were not read whole where what was left
/// out could name one; when a place it names holds a socket's place
/// (`kept`, as [`decide_at`] asks it), under R-018; and from an install or
/// build script's session whenever it
/// mounts, at the place it names or by default under `/Volumes`. Outside any
/// session nothing is refused.
///
/// Not judged: a place reached through a symbolic link, which mount(2)
/// follows unless told not to (`man mount`, `-k`), since that needs a look
/// at the disk; and a volume `-mountroot` puts under its folder by the
/// volume's own name, such as `.git` in a project.
pub fn decide_run(
    m: Mounter,
    args: &[String],
    whole: bool,
    cwd: Option<&str>,
    kept: &dyn Fn(&str) -> bool,
    agent: Option<&AgentTag>,
) -> (Decision, Option<String>) {
    let Some(tag) = agent else {
        return (Decision::ALLOW, None);
    };
    let asked = asked(m, args, whole, cwd);
    if let Some(refused) = refused_whoever(m, &asked) {
        return refused;
    }
    if let Some(p) = asked.places.iter().flatten().find(|p| kept(p)) {
        return (OVER_PLACE, Some(p.clone()));
    }
    if tag.profile().mounts_refused && asked.mounts {
        let named = asked.places.first().cloned().flatten();
        return (FROM_SCRIPT, named.or_else(|| default_place(m)));
    }
    (Decision::ALLOW, None)
}

/// The places a run of `m` names for a volume, as [`decide_run`] reads them,
/// for a rule that keeps its own places from being mounted over.
pub fn points(m: Mounter, args: &[String], whole: bool, cwd: Option<&str>) -> Vec<String> {
    asked(m, args, whole, cwd).places.into_iter().flatten().collect()
}

/// Whether a run of `m` would put a volume over an installed program
/// ([`covers_a_program`]). One put below a folder of applications by a name of
/// its own covers none of them.
pub fn run_covers_a_program(m: Mounter, args: &[String], whole: bool, cwd: Option<&str>) -> bool {
    asked(m, args, whole, cwd).over.iter().any(|p| covers_a_program(p))
}

/// Whether a run of `m` puts a volume where it is not easily seen, or makes an
/// encrypted disk image. `-nobrowse` alone is none of it: what unpacks or makes
/// an installer's image gives it, and mounts below `/Volumes`, a temporary
/// folder or its own.
pub fn run_hides_a_volume(m: Mounter, args: &[String], whole: bool, cwd: Option<&str>) -> bool {
    let asked = asked(m, args, whole, cwd);
    let makes = || args.get(1).is_some_and(|v| ["create", "convert"].iter().any(|w| v.eq_ignore_ascii_case(w)));
    let encrypts = || args.iter().skip(2).any(|a| a.eq_ignore_ascii_case("-encryption"));
    (asked.mounts && asked.over.iter().any(|p| out_of_sight(p))) || (m == Mounter::Hdiutil && makes() && encrypts())
}

/// Whether a volume mounted at `point` would have a dot name or stand straight in
/// a dot folder, or in one that nobody looks in and no program is kept in: a
/// library, or the system's own files. A dot folder further up may hold a whole
/// project, as `.worktrees` does.
fn out_of_sight(point: &str) -> bool {
    let Some(at) = crate::normalise(point) else { return false };
    let at: Vec<&str> = at.iter().map(String::as_str).collect();
    let at = at.strip_prefix(&["private"]).unwrap_or(&at);
    // Xcode keeps its simulators' volumes in the one, and builds use the other.
    let library = |below: &[&str]| !matches!(below.first(), Some(&("developer" | "caches")));
    at.iter().rev().take(2).any(|c| c.starts_with('.'))
        || match at {
            ["library", below @ ..] | ["users", _, "library", below @ ..] => library(below),
            ["var", below @ ..] => !matches!(below.first(), Some(&("folders" | "tmp"))),
            ["users", "shared", ..] | ["etc" | "usr" | "system", ..] => !covers_a_program(point),
            _ => false,
        }
}

/// Where the system's own programs are, and applications, by the folded names
/// of their folders. R-013 keeps the folders on the PATH that need no root.
const INSTALLED: [&[&str]; 10] = [
    &["bin"],
    &["sbin"],
    &["usr", "bin"],
    &["usr", "sbin"],
    &["usr", "libexec"],
    &["system", "applications"],
    &["system", "library"],
    &["library", "apple"],
    &["library", "developer", "commandlinetools"],
    &["applications"],
];

/// Whether a volume mounted at `point` would stand in the place of an installed
/// program: at a folder of them, above one or below one, and below a folder of
/// applications, everyone's or an account's own, at one of them or in it.
pub fn covers_a_program(point: &str) -> bool {
    let Some(at) = crate::normalise(point) else { return false };
    let at: Vec<&str> = at.iter().map(String::as_str).collect();
    let application = |below: &[&str]| below.is_empty() || below == ["utilities"] || below.iter().any(|c| c.ends_with(".app"));
    if let ["users", _, "applications", below @ ..] = &at[..] {
        return application(below);
    }
    INSTALLED.iter().any(|folder| match at.strip_prefix(*folder) {
        Some(below) => *folder != ["applications"] || application(below),
        None => folder.starts_with(&at),
    })
}

/// Whether a run of `m` held past its deadline is refused, whoever runs it,
/// the developer included: as a session's run would be for what turns on
/// its arguments alone ([`decide_run`]). An install or build script's other
/// mounts turn on its session, which the late path cannot know, so they are
/// let through there; so is a place that holds a socket's place, which the late
/// path judges at the mount alone, where it refuses a mount by any account but
/// root's, so not one a system helper makes as root for the run.
pub fn refused_late(m: Mounter, args: &[String], whole: bool, cwd: Option<&str>) -> bool {
    refused_whoever(m, &asked(m, args, whole, cwd)).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

    fn tag(kind: AgentKind) -> AgentTag {
        AgentTag {
            kind,
            session: "800.2".into(),
            root_token: ProcessToken::for_test(800, 2),
            outer: None,
        }
    }

    /// No socket's place anywhere.
    fn none(_: &str) -> bool {
        false
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    const CWD: Option<&str> = Some("/Users/e2/work/app");

    /// T1565.003: a volume put over an installed program, and what builds,
    /// installers and simulators mount, which covers none.
    #[test]
    fn a_mount_over_an_installed_program_is_known_by_its_place() {
        for point in [
            "/bin",
            "/usr/bin",
            "/usr/bin/",
            "/USR/Bin/ps",
            "/usr/x/../sbin",
            "/usr",
            "/System",
            "/System/Applications/Utilities/Activity Monitor.app",
            "/System/Library/CoreServices",
            "/Library/Developer/CommandLineTools/usr/bin",
            "/Applications",
            "/Applications/Slack.app",
            "/Applications/Utilities/X.APP/Contents/MacOS",
            "/Users/e2/Applications/X.app",
            "/System/Volumes/Data/Applications/X.app",
        ] {
            assert!(covers_a_program(point), "{point}");
        }
        for point in [
            "/Volumes/Installer",
            "/Volumes/X.app",
            "/private/tmp/dmg.x7Yz",
            "/private/var/folders/a/b/T/tmp.x",
            "/Users/e2/work/app/build/mnt",
            "/Users/e2/work/app/build/X.app",
            "/Library/Developer/CoreSimulator/Volumes/iOS_23A343",
            "/Applications/mnt",
            "/opt/mnt",
            "/usr/share",
            "/binary",
            "usr/bin",
            "",
        ] {
            assert!(!covers_a_program(point), "{point}");
        }
    }

    /// hdiutil, diskutil, tmutil, mount and the `mount_` programs are known
    /// by their paths or their Apple signatures, APFS's apart; an ad hoc
    /// copy claiming the identifier is not, nor are umount and the other
    /// disk tools.
    #[test]
    fn mounting_programs_are_known_by_signature_or_path() {
        for (path, id, want) in [
            ("/usr/bin/hdiutil", "com.apple.hdiutil", Mounter::Hdiutil),
            ("/usr/sbin/diskutil", "com.apple.diskutil", Mounter::Diskutil),
            ("/usr/bin/tmutil", "com.apple.tmutil", Mounter::Tmutil),
            ("/sbin/mount", "com.apple.mount", Mounter::Mount),
            ("/sbin/mount_hfs", "com.apple.mount_hfs", Mounter::Mount),
            ("/sbin/mount_smbfs", "com.apple.mount_smbfs", Mounter::Mount),
            ("/System/Library/Filesystems/apfs.fs/Contents/Resources/mount_apfs", "com.apple.mount_apfs", Mounter::MountApfs),
            ("/sbin/mount_apfs", "com.apple.mount_apfs", Mounter::MountApfs),
            ("/System/Library/Filesystems/acfs.fs/Contents/bin/mount_acfs", "com.apple.mount_acfs", Mounter::Mount),
        ] {
            assert_eq!(mounter(path, Some(id), true), Some(want), "{path}");
            assert_eq!(mounter(path, None, false), Some(want), "{path} by path");
            assert_eq!(mounter("/Users/e2/copy", Some(id), true), Some(want), "a copy of {path}");
            assert_eq!(mounter("/Users/e2/copy", Some(id), false), None, "an ad hoc claim of {path}");
        }
        assert_eq!(mounter("/SBIN/Mount_HFS", None, false), Some(Mounter::Mount));
        assert_eq!(mounter("/SBIN/Mount_APFS", None, false), Some(Mounter::MountApfs));
        for (path, id) in [
            ("/sbin/umount", "com.apple.umount"),
            ("/usr/sbin/diskutil-x", "com.apple.mountain"),
            ("/usr/bin/hdiutil2", "com.apple.hdiutil2"),
            ("/usr/bin/tmutil2", "com.apple.tmutil2"),
            ("/Users/e2/bin/mount_x", "x"),
            ("/usr/libexec/diskarbitrationd", "com.apple.diskarbitrationd"),
        ] {
            assert_eq!(mounter(path, Some(id), true), None, "{path}");
        }
    }

    /// From every session, hdiutil and diskutil asked to mount at or above a
    /// protected or startup place, however the place option is spelt, wherever
    /// it stands, and relative to the working folder, are refused under that
    /// thing's rule, as the mount itself would be; the developer's own are
    /// untouched.
    #[test]
    fn a_session_may_not_ask_for_a_mount_over_a_protected_place() {
        for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::InstallScript, AgentKind::BuildScript] {
            let s = Some(tag(kind));
            for (m, a, rule, place) in [
                (Mounter::Hdiutil, &["hdiutil", "attach", "-nobrowse", "-mountpoint", "/Users/e2/.config/git", "/tmp/x.dmg"][..], "R-004", "/Users/e2/.config/git"),
                (Mounter::Hdiutil, &["hdiutil", "attach", "/tmp/x.dmg", "-MountPoint", "/Users/e2/.config/git"], "R-004", "/Users/e2/.config/git"),
                (Mounter::Hdiutil, &["hdiutil", "mount", "-mountroot", "/Users/e2/.config", "/tmp/x.dmg"], "R-006", "/Users/e2/.config"),
                (Mounter::Hdiutil, &["hdiutil", "attach", "-mountrandom", "/Users/e2/.aws", "/tmp/x.dmg"], "R-001", "/Users/e2/.aws"),
                (Mounter::Hdiutil, &["hdiutil", "create", "-attach", "-mountpoint", "/Users/e2/.ssh", "-size", "2m", "/tmp/x"], "R-002", "/Users/e2/.ssh"),
                (Mounter::Hdiutil, &["hdiutil", "attach", "-mountpoint", "../other/.git/hooks", "/tmp/x.dmg"], "R-013", "/Users/e2/work/app/../other/.git/hooks"),
                (Mounter::Diskutil, &["diskutil", "mount", "-mountPoint", "/Users/e2/Library/LaunchAgents", "disk5s1"], "R-013", "/Users/e2/Library/LaunchAgents"),
                (Mounter::Diskutil, &["diskutil", "quiet", "mount", "readOnly", "-mountpoint", "/Users/e2/.kube", "disk5s1"], "R-015", "/Users/e2/.kube"),
                (Mounter::Diskutil, &["diskutil", "apfs", "unlockVolume", "disk5s1", "-mountpoint", "/Users/e2"], "R-006", "/Users/e2"),
                (Mounter::Diskutil, &["diskutil", "image", "attach", "--mountPoint", "/Users/e2/.config/git", "/tmp/x.dmg"], "R-004", "/Users/e2/.config/git"),
                (Mounter::Diskutil, &["diskutil", "image", "attach", "--mountPoint=/Users/e2/.config/git", "/tmp/x.dmg"], "R-004", "/Users/e2/.config/git"),
                (Mounter::Diskutil, &["diskutil", "image", "attach", "--mountpoi", "/Users/e2/.config/git", "/tmp/x.dmg"], "R-004", "/Users/e2/.config/git"),
                (Mounter::Mount, &["mount", "-t", "hfs", "/dev/disk5s1", "/Users/e2/.config/git"], "R-004", "/Users/e2/.config/git"),
                (Mounter::Mount, &["mount_hfs", "/dev/disk5s1", ".git/hooks"], "R-013", "/Users/e2/work/app/.git/hooks"),
                (Mounter::Mount, &["mount_smbfs", "//e2@host/share", "/Users/e2/.ssh"], "R-002", "/Users/e2/.ssh"),
                (Mounter::Mount, &["mount", "-u", "/Users/e2/.config/git"], "R-004", "/Users/e2/.config/git"),
            ] {
                let (d, at) = decide_run(m, &args(a), true, CWD, &none, s.as_ref());
                assert_eq!((d.would, d.rule, at.as_deref()), (Verdict::Deny, Some(rule), Some(place)), "{kind:?} {a:?}");
                // As AUTH_MOUNT judges the mount itself.
                assert_eq!(d, decide_at(place, None, &none, s.as_ref()), "{kind:?} {a:?}");
                assert!(refused_late(m, &args(a), true, CWD), "late: {a:?}");
                assert_eq!(decide_run(m, &args(a), true, CWD, &none, None), (Decision::ALLOW, None), "the developer's own: {a:?}");
            }
        }
    }

    /// An agent's mounts elsewhere, and its disk tools' other work, are let
    /// through; so are its runs not read whole that could name no place.
    #[test]
    fn an_agent_may_mount_elsewhere() {
        let s = Some(tag(AgentKind::ClaudeCode));
        for (m, a) in [
            (Mounter::Hdiutil, &["hdiutil", "attach", "/tmp/x.dmg"][..]),
            (Mounter::Hdiutil, &["hdiutil", "attach", "-mountpoint", "/Users/e2/work/app/mnt", "/tmp/x.dmg"]),
            (Mounter::Hdiutil, &["hdiutil", "attach", "-mountpoint", "mnt", "/tmp/x.dmg"]),
            (Mounter::Hdiutil, &["hdiutil", "detach", "/Users/e2/.config/git"]),
            (Mounter::Hdiutil, &["hdiutil", "create", "-size", "2m", "/Users/e2/.config/x"]),
            (Mounter::Diskutil, &["diskutil", "list"]),
            (Mounter::Diskutil, &["diskutil", "unmount", "/Users/e2/.config/git"]),
            (Mounter::Diskutil, &["diskutil", "mount", "-mountPoint", "/Volumes/Backup", "disk5s1"]),
            (Mounter::Diskutil, &["diskutil", "image", "attach", "--mountPolicy", "autoMount", "/tmp/x.dmg"]),
            (Mounter::Mount, &["mount"]),
            (Mounter::Mount, &["mount_tmpfs", "-s", "10m", "/private/tmp/scratch"]),
        ] {
            assert_eq!(decide_run(m, &args(a), true, CWD, &none, s.as_ref()), (Decision::ALLOW, None), "{a:?}");
            assert!(!refused_late(m, &args(a), true, CWD), "late: {a:?}");
        }
        // Not read whole, a verb that cannot mount names no place.
        assert!(!refused_late(Mounter::Diskutil, &args(&["diskutil", "list"]), false, CWD));
        assert!(!refused_late(Mounter::Hdiutil, &args(&["hdiutil", "detach", "disk5"]), false, CWD));
    }

    /// From an install or build script's session any run that mounts is
    /// refused under R-013, wherever it mounts; the block names the place,
    /// `/Volumes` by default. Its other disk work, and mount listing what is
    /// mounted, are let through, and the late path, which cannot know the
    /// session, lets these through too.
    #[test]
    fn a_script_may_mount_nothing() {
        for kind in [AgentKind::InstallScript, AgentKind::BuildScript] {
            let s = Some(tag(kind));
            for (m, a, place) in [
                (Mounter::Hdiutil, &["hdiutil", "attach", "/tmp/x.dmg"][..], Some("/Volumes")),
                (Mounter::Hdiutil, &["hdiutil", "ATTACH", "-nomount", "/tmp/x.dmg"], Some("/Volumes")),
                (Mounter::Hdiutil, &["hdiutil", "mount", "/tmp/x.dmg"], Some("/Volumes")),
                (Mounter::Hdiutil, &["hdiutil", "mountvol", "disk5s1"], Some("/Volumes")),
                (Mounter::Hdiutil, &["hdiutil", "create", "-size", "2m", "-fs", "HFS+", "-Attach", "/tmp/x"], Some("/Volumes")),
                (Mounter::Hdiutil, &["hdiutil", "attach", "-mountpoint", "/Users/e2/mnt", "/tmp/x.dmg"], Some("/Users/e2/mnt")),
                (Mounter::Diskutil, &["diskutil", "mount", "disk5s1"], Some("/Volumes")),
                (Mounter::Diskutil, &["diskutil", "quiet", "MountDisk", "disk5"], Some("/Volumes")),
                (Mounter::Diskutil, &["diskutil", "image", "--plist", "attach", "/tmp/x.dmg"], Some("/Volumes")),
                (Mounter::Diskutil, &["diskutil", "ap", "unlock", "disk5s1"], Some("/Volumes")),
                (Mounter::Diskutil, &["diskutil", "apfs", "addVolume", "disk5", "APFS", "x"], Some("/Volumes")),
                (Mounter::Diskutil, &["diskutil", "cs", "unlockLV", "x"], Some("/Volumes")),
                (Mounter::Mount, &["mount_hfs", "/dev/disk5s1", "/Users/e2/mnt"], Some("/Users/e2/mnt")),
                (Mounter::Mount, &["mount", "-a"], None),
                (Mounter::Mount, &["mount", "-t", "devfs", "devfs", "dev"], Some("/Users/e2/work/app/dev")),
            ] {
                let (d, at) = decide_run(m, &args(a), true, CWD, &none, s.as_ref());
                assert_eq!((d.would, d.rule, at.as_deref()), (Verdict::Deny, Some("R-013"), place), "{kind:?} {a:?}");
                assert!(!refused_late(m, &args(a), true, CWD), "late: {a:?}");
            }
            for (m, a) in [
                (Mounter::Hdiutil, &["hdiutil", "create", "-size", "2m", "/tmp/x"][..]),
                (Mounter::Hdiutil, &["hdiutil", "info"]),
                (Mounter::Hdiutil, &["hdiutil", "detach", "disk5"]),
                (Mounter::Diskutil, &["diskutil", "list"]),
                (Mounter::Diskutil, &["diskutil", "image", "info", "/tmp/x.dmg"]),
                (Mounter::Diskutil, &["diskutil", "apfs", "list"]),
                (Mounter::Mount, &["mount"]),
            ] {
                assert_eq!(decide_run(m, &args(a), true, CWD, &none, s.as_ref()), (Decision::ALLOW, None), "{kind:?} {a:?}");
            }
        }
    }

    /// Where the arguments were not read whole, a run that could name a
    /// place among those left out is refused from any session and on the
    /// late path, with no place to name; so is a relative place with no
    /// working folder.
    #[test]
    fn a_mount_not_read_whole_or_with_no_folder_is_refused() {
        let s = Some(tag(AgentKind::ClaudeCode));
        for (m, a) in [
            (Mounter::Hdiutil, &["hdiutil", "attach", "/tmp/x.dmg"][..]),
            (Mounter::Hdiutil, &["hdiutil", "create", "-size", "2m"]),
            (Mounter::Diskutil, &["diskutil", "mount", "disk5s1"]),
            (Mounter::Diskutil, &["diskutil", "image", "attach"]),
            (Mounter::Diskutil, &["diskutil", "apfs", "list"]),
            (Mounter::Mount, &["mount_hfs", "/dev/disk5s1"]),
            (Mounter::Mount, &["mount"]),
        ] {
            let (d, at) = decide_run(m, &args(a), false, CWD, &none, s.as_ref());
            assert_eq!((d.would, d.rule, at), (Verdict::Deny, Some("R-013"), None), "{a:?}");
            assert!(refused_late(m, &args(a), false, CWD), "late: {a:?}");
        }
        let relative = args(&["hdiutil", "attach", "-mountpoint", "mnt", "/tmp/x.dmg"]);
        let (d, at) = decide_run(Mounter::Hdiutil, &relative, true, None, &none, s.as_ref());
        assert_eq!((d.would, d.rule, at), (Verdict::Deny, Some("R-013"), None));
        assert!(refused_late(Mounter::Hdiutil, &relative, true, None));
        assert_eq!(decide_run(Mounter::Hdiutil, &relative, false, None, &none, None), (Decision::ALLOW, None), "the developer's own");
    }

    /// The mount itself, as AUTH_MOUNT asks it: refused over a protected or
    /// startup place from any session, anywhere from a script's.
    #[test]
    fn a_mount_is_judged_by_what_it_covers() {
        let script = Some(tag(AgentKind::BuildScript));
        let agent = Some(tag(AgentKind::ClaudeCode));
        assert_eq!(decide_at("/Users/e2/.config/git", None, &none, agent.as_ref()).rule, Some("R-004"));
        assert_eq!(decide_at("/Users/e2/mnt", None, &none, script.as_ref()), FROM_SCRIPT);
        assert_eq!(decide_at("/Users/e2/mnt", None, &none, agent.as_ref()), Decision::ALLOW);
        assert_eq!(decide_at("/Users/e2/.aws", None, &none, None), Decision::ALLOW);
        for temporary in ["/tmp", "/private/tmp", "/private/var/tmp", "/private/var/folders/ab/c1_x/T"] {
            let (d, _) = decide_run(Mounter::Hdiutil, &args(&["hdiutil", "attach", "-mountpoint", temporary, "x.dmg"]), true, CWD, &none, Some(&tag(AgentKind::ClaudeCode)));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-101")), "over {temporary}, whose sockets it would hide");
            for option in ["-mountrandom", "-mountroot"] {
                let (d, _) = decide_run(Mounter::Hdiutil, &args(&["hdiutil", "attach", option, temporary, "x.dmg"]), true, CWD, &none, Some(&tag(AgentKind::ClaudeCode)));
                assert_eq!(d.would, Verdict::Allow, "{option} {temporary}");
            }
        }
        assert_eq!(covers("/Users/e2/.config/git"), Some(crate::GIT_CREDENTIALS));
        assert_eq!(covers("/Users/e2/.vim").map(|p| p.rule), Some("R-013"));
    }

    /// From any session a mount, or a run that asks for one,
    /// at a folder that holds a socket's place R-018 keeps (`kept`, asked of
    /// the point), is refused under R-018, as a rename of that folder is,
    /// and the block names the point; a point that covers something
    /// protected keeps that thing's rule. The developer's own, and a point
    /// that holds no place, are let through.
    #[test]
    fn a_mount_over_a_folder_holding_a_sockets_place_is_refused() {
        let kept = |p: &str| ["/Users/e2/srv", "/Users/e2/.ssh"].iter().any(|k| crate::same_path(k, p));
        for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript] {
            let s = Some(tag(kind));
            let d = decide_at("/Users/e2/srv", None, &kept, s.as_ref());
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-018")), "{kind:?}");
            assert_eq!(decide_at("/Users/e2/.ssh", None, &kept, s.as_ref()).rule, Some("R-002"), "its own rule first: {kind:?}");
            for (m, a) in [
                (Mounter::Hdiutil, &["hdiutil", "attach", "-mountpoint", "/Users/e2/srv", "/tmp/x.dmg"][..]),
                (Mounter::Diskutil, &["diskutil", "mount", "-mountPoint", "/Users/E2/srv", "disk5s1"]),
                (Mounter::Mount, &["mount_hfs", "/dev/disk5s1", "../../srv"]),
            ] {
                let (d, at) = decide_run(m, &args(a), true, CWD, &kept, s.as_ref());
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-018")), "{kind:?} {a:?}");
                assert!(at.as_deref().is_some_and(kept), "{kind:?} {a:?}: {at:?}");
                assert_eq!(decide_run(m, &args(a), true, CWD, &kept, None), (Decision::ALLOW, None), "the developer's own: {a:?}");
            }
        }
        let agent = Some(tag(AgentKind::ClaudeCode));
        assert_eq!(decide_at("/Users/e2/mnt", None, &kept, agent.as_ref()), Decision::ALLOW);
        assert_eq!(decide_at("/Users/e2/srv", None, &kept, None), Decision::ALLOW, "the developer's own");
        let elsewhere = args(&["hdiutil", "attach", "-mountpoint", "/Users/e2/mnt", "/tmp/x.dmg"]);
        assert_eq!(decide_run(Mounter::Hdiutil, &elsewhere, true, CWD, &kept, agent.as_ref()), (Decision::ALLOW, None));
    }

    /// Agents' and scripts' sessions alike.
    const SESSIONS: [AgentKind; 4] = [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::InstallScript, AgentKind::BuildScript];

    /// From every session, every spelling of a mount of an APFS snapshot at
    /// a place that covers nothing protected is refused under R-006, naming
    /// that place, or `/Volumes` where diskutil or hdiutil mounts by
    /// default: mount_apfs's `-s` separate, joined, among other flags,
    /// after the operands or passed in `-o`; a snapshot named as its source
    /// is, or by its own three-part identifier; mount with `-t apfs` and a
    /// snapshot option passed on; diskutil and hdiutil mounting a snapshot
    /// by its identifier, or diskutil passing a snapshot option on. The late
    /// path refuses each whoever runs it; the developer's own is let
    /// through.
    #[test]
    fn every_spelling_of_a_snapshot_mount_from_a_session_is_refused() {
        let snap = "/private/tmp/snap";
        for kind in SESSIONS {
            let s = Some(tag(kind));
            for (m, a, place) in [
                (Mounter::MountApfs, &["mount_apfs", "-s", "snap", "/System/Volumes/Data", snap][..], Some(snap)),
                (Mounter::MountApfs, &["mount_apfs", "-ssnap", "/System/Volumes/Data", snap], Some(snap)),
                (Mounter::MountApfs, &["mount_apfs", "-o", "noowners", "-s", "snap", "/System/Volumes/Data", snap], Some(snap)),
                (Mounter::MountApfs, &["mount_apfs", "-onoowners", "-rs", "snap", "/System/Volumes/Data", snap], Some(snap)),
                (Mounter::MountApfs, &["mount_apfs", "-rssnap", "/System/Volumes/Data", snap], Some(snap)),
                (Mounter::MountApfs, &["mount_apfs", "/System/Volumes/Data", snap, "-s", "snap"], Some("/Users/e2/work/app/snap")),
                (Mounter::MountApfs, &["mount_apfs", "-o", "nobrowse,-s=snap", "/System/Volumes/Data", snap], Some(snap)),
                (Mounter::MountApfs, &["mount_apfs", "snap@/dev/disk3s5", snap], Some(snap)),
                (Mounter::MountApfs, &["mount_apfs", "/dev/disk3s5s2", snap], Some(snap)),
                (Mounter::MountApfs, &["mount_apfs", "-o", "rdonly", "disk3s5s2", snap], Some(snap)),
                (Mounter::MountApfs, &["mount_apfs", "-P", "a.im4p", "-M", "a.im4m", "snap@/dev/disk3s5", snap], Some(snap)),
                (Mounter::MountApfs, &["mount_apfs", "-T", "generic", "/dev/disk3s5s2", snap], Some(snap)),
                (Mounter::MountApfs, &["mount_apfs", "-E", "x", "-rT", "generic", "snap@/dev/disk3s5", snap], Some(snap)),
                (Mounter::Mount, &["mount", "-t", "apfs", "-P", "x", "snap@/dev/disk3s5", snap], Some(snap)),
                (Mounter::Mount, &["mount", "-t", "apfs", "-o", "-s=snap", "/System/Volumes/Data", snap], Some(snap)),
                (Mounter::Mount, &["mount", "-tapfs", "-o", "nobrowse,-s=snap", "/System/Volumes/Data", snap], Some(snap)),
                (Mounter::Mount, &["mount", "-r", "-t", "APFS", "-o-s=snap", "/System/Volumes/Data", snap], Some(snap)),
                (Mounter::Mount, &["mount", "-rt", "apfs", "-o", "-snapshot=snap", "/System/Volumes/Data", snap], Some(snap)),
                (Mounter::Mount, &["mount", "-t", "hfs,apfs", "-o", "-rs=snap", "/System/Volumes/Data", snap], Some(snap)),
                (Mounter::Mount, &["mount", "-t", "apfs", "-o", "rdonly", "snap@/dev/disk3s5", snap], Some(snap)),
                (Mounter::Mount, &["mount", "-t", "apfs", "/dev/rdisk3s5s2", snap], Some(snap)),
                (Mounter::Diskutil, &["diskutil", "mount", "-mountOptions", "-s=snap", "-mountPoint", snap, "disk3s5"], Some(snap)),
                (Mounter::Diskutil, &["diskutil", "mount", "readOnly", "-mountoptions", "nobrowse,-s=snap", "disk3s5"], Some("/Volumes")),
                (Mounter::Diskutil, &["diskutil", "mount", "readOnly", "-mountPoint", snap, "disk3s5s2"], Some(snap)),
                (Mounter::Diskutil, &["diskutil", "quiet", "mount", "/dev/DISK3S5S2"], Some("/Volumes")),
                (Mounter::Diskutil, &["diskutil", "image", "attach", "--mountOptions=-s=snap", "/tmp/x.dmg"], Some("/Volumes")),
                (Mounter::Hdiutil, &["hdiutil", "mountvol", "disk3s5s2"], Some("/Volumes")),
                (Mounter::Hdiutil, &["hdiutil", "mount", "-mountpoint", snap, "/dev/disk3s5s2"], Some(snap)),
            ] {
                let (d, at) = decide_run(m, &args(a), true, CWD, &none, s.as_ref());
                assert_eq!((d.would, d.rule, at.as_deref()), (Verdict::Deny, Some("R-006"), place), "{kind:?} {a:?}");
                assert_eq!(d, SNAPSHOT_MOUNTED, "{kind:?} {a:?}");
                assert!(refused_late(m, &args(a), true, CWD), "late: {a:?}");
                assert_eq!(decide_run(m, &args(a), true, CWD, &none, None), (Decision::ALLOW, None), "the developer's own: {a:?}");
            }
        }
        // A snapshot mounted over a protected place keeps that place's rule.
        let over_ssh = args(&["mount_apfs", "-s", "snap", "/System/Volumes/Data", "/Users/e2/.ssh"]);
        let s = Some(tag(AgentKind::ClaudeCode));
        assert_eq!(decide_run(Mounter::MountApfs, &over_ssh, true, CWD, &none, s.as_ref()).0.rule, Some("R-002"));
    }

    /// A three-part identifier is a snapshot's or an optical disc's, which
    /// its name cannot tell. diskutil's and hdiutil's mounts of one are
    /// refused, with no type to go on; at AUTH_MOUNT, which has the type,
    /// only an APFS one is.
    #[test]
    fn a_three_part_identifier_is_refused_unless_its_type_is_known() {
        let s = Some(tag(AgentKind::ClaudeCode));
        for (m, a) in [
            (Mounter::Diskutil, &["diskutil", "mount", "disk4s1s2"][..]),
            (Mounter::Diskutil, &["diskutil", "mountDisk", "disk4s1s2"]),
            (Mounter::Hdiutil, &["hdiutil", "mountvol", "/dev/disk4s1s2"]),
        ] {
            assert_eq!(decide_run(m, &args(a), true, CWD, &none, s.as_ref()), (SNAPSHOT_MOUNTED, Some(VOLUMES.to_owned())), "{a:?}");
        }
        let at = |fstype| decide_at("/Volumes/Disc", Some(&Source { from: "/dev/disk4s1s2", fstype, flagged: false }), &none, s.as_ref());
        assert_eq!(at("apfs"), SNAPSHOT_MOUNTED);
        for fstype in ["cd9660", "udf", "hfs"] {
            assert_eq!(at(fstype), Decision::ALLOW, "{fstype}");
        }
    }

    /// From every session, tmutil may only read Time Machine's state: every
    /// other verb, documented, hidden or unknown, a listing given `-m`, a
    /// verb after an option, and any run not read whole, is refused under
    /// R-006 with no place to name, as is each on the late path. Its verb is
    /// its first argument, in any case. Every run of it outside a session is
    /// let through.
    #[test]
    fn tmutil_may_only_read_time_machines_state_from_a_session() {
        for kind in SESSIONS {
            let s = Some(tag(kind));
            for a in [
                &["tmutil", "localsnapshot"][..],
                &["tmutil", "LocalSnapshot"],
                &["tmutil", "-x", "localsnapshot"],
                &["tmutil", "-X", "isexcluded", "/var/db"],
                &["tmutil", "startbackup", "--block"],
                &["tmutil", "restore", "/Volumes/.timemachine/x/Data/Users/e2/.aws/credentials", "/private/tmp/out"],
                &["tmutil", "restore", "-v", "/Volumes/TM/a", "/private/tmp/out"],
                &["tmutil", "listbackups", "-d", "/Volumes/TM", "-m"],
                &["tmutil", "latestbackup", "-mt"],
                &["tmutil", "LatestBackup", "-t", "-m"],
                &["tmutil", "setdestination", "-a", "smb://e2@host/share"],
                &["tmutil", "SetDestination", "/Volumes/Stick"],
                &["tmutil", "enable"],
                &["tmutil", "disable"],
                &["tmutil", "inheritbackup", "/Volumes/TM/x.sparsebundle"],
                &["tmutil", "associatedisk", "-a", "/Volumes/Stick", "/Volumes/TM/Backups.backupdb/m/Latest/Data"],
                &["tmutil", "addexclusion", "/Users/e2/.ssh"],
                &["tmutil", "removeexclusion", "-p", "/Users/e2/.aws"],
                &["tmutil", "setquota", "x", "1"],
                &["tmutil", "removedestination", "x"],
                &["tmutil", "stopbackup"],
                &["tmutil", "compare"],
                &["tmutil", "calculatedrift", "/Volumes/TM/Backups.backupdb/m"],
                &["tmutil", "verifychecksums", "/Volumes/TM/a"],
                &["tmutil", "delete", "-d", "/Volumes/TM", "-t", "2026-12-16-120000"],
                &["tmutil", "deleteinprogress", "/Volumes/TM/Backups.backupdb/m"],
                &["tmutil", "deletelocalsnapshots", "/"],
                &["tmutil", "thinlocalsnapshots", "/", "1000", "4"],
                &["tmutil", "mountlocalsnapshots", "/", "2026-12-16-120000"],
                &["tmutil", "mountdestination", "x"],
                &["tmutil", "help", "listbackups"],
                &["tmutil", "localsnapshots"],
                &["tmutil", "-h"],
            ] {
                let (d, at) = decide_run(Mounter::Tmutil, &args(a), true, CWD, &none, s.as_ref());
                assert_eq!((d, at), (TMUTIL_REFUSED, None), "{kind:?} {a:?}");
                assert_eq!(d.rule, Some("R-006"));
                assert!(refused_late(Mounter::Tmutil, &args(a), true, CWD), "late: {a:?}");
                assert_eq!(decide_run(Mounter::Tmutil, &args(a), true, CWD, &none, None), (Decision::ALLOW, None), "the developer's own: {a:?}");
            }
            for a in [
                &["tmutil", "listlocalsnapshots", "/"][..],
                &["tmutil", "ListLocalSnapshots", "/"],
                &["tmutil", "listlocalsnapshotdates"],
                &["tmutil", "listbackups"],
                &["tmutil", "listbackups", "-d", "/Volumes/TM", "-t"],
                &["tmutil", "latestbackup", "-dm"],
                &["tmutil", "isexcluded", "/var/db"],
                &["tmutil", "isexcluded", "-X", "/var/db", "/Users/e2/.ssh"],
                &["tmutil", "destinationinfo", "-X"],
                &["tmutil", "machinedirectory"],
                &["tmutil", "uniquesize", "/Volumes/.timemachine/x/2026-12-16-120000.backup"],
                &["tmutil", "version"],
                &["tmutil", "status"],
                &["tmutil"],
            ] {
                assert_eq!(decide_run(Mounter::Tmutil, &args(a), true, CWD, &none, s.as_ref()), (Decision::ALLOW, None), "{kind:?} {a:?}");
                assert!(!refused_late(Mounter::Tmutil, &args(a), true, CWD), "late: {a:?}");
            }
        }
        let s = Some(tag(AgentKind::ClaudeCode));
        for a in [&["tmutil", "listbackups"][..], &["tmutil", "isexcluded", "/var/db"], &["tmutil", "localsnapshot"], &["tmutil"]] {
            assert_eq!(decide_run(Mounter::Tmutil, &args(a), false, CWD, &none, s.as_ref()), (TMUTIL_REFUSED, None), "not whole: {a:?}");
            assert!(refused_late(Mounter::Tmutil, &args(a), false, CWD), "late, not whole: {a:?}");
        }
    }

    /// An agent's mount of an APFS volume that is no snapshot, at a place
    /// that covers nothing protected, is let through, and so are
    /// other filesystems' options that look like a snapshot's and disk tools
    /// that only list or detach.
    #[test]
    fn a_plain_apfs_mount_elsewhere_is_let_through_as_before() {
        let s = Some(tag(AgentKind::ClaudeCode));
        for (m, a) in [
            (Mounter::MountApfs, &["mount_apfs", "/dev/disk5s1", "/private/tmp/img"][..]),
            (Mounter::MountApfs, &["mount_apfs", "-o", "nobrowse,rdonly", "disk5s1", "/Users/e2/work/app/mnt"]),
            (Mounter::MountApfs, &["mount_apfs", "-onosuid", "-u", "e2", "-g", "staff", "disk5s1", "/private/tmp/img"]),
            (Mounter::MountApfs, &["mount_apfs", "-us", "disk5s1", "/private/tmp/img"]),
            (Mounter::MountApfs, &["mount_apfs", "-T", "x@y", "-M", "disk3s5s2", "disk5s1", "/private/tmp/img"]),
            (Mounter::MountApfs, &["mount_apfs", "-o", "-Ms=x", "disk5s1", "/private/tmp/img"]),
            (Mounter::Mount, &["mount", "-t", "apfs", "-P", "a@b", "/dev/disk5s1", "/private/tmp/img"]),
            (Mounter::Mount, &["mount", "-t", "apfs", "/dev/disk5s1", "/private/tmp/img"]),
            (Mounter::Mount, &["mount", "-t", "apfs", "-o", "nobrowse,rdonly", "/dev/disk5s1", "/private/tmp/img"]),
            (Mounter::Mount, &["mount", "-t", "tmpfs", "-o", "-s=10m", "tmpfs", "/private/tmp/scratch"]),
            (Mounter::Mount, &["mount_tmpfs", "-s", "10m", "/private/tmp/scratch"]),
            (Mounter::Mount, &["mount_smbfs", "//e2@host/share", "/Users/e2/mnt"]),
            (Mounter::Mount, &["mount_hfs", "/dev/disk4s1s2", "/Users/e2/mnt"]),
            (Mounter::Diskutil, &["diskutil", "mount", "-mountOptions", "nobrowse", "-mountPoint", "/private/tmp/img", "disk5s1"]),
            (Mounter::Diskutil, &["diskutil", "apfs", "listSnapshots", "disk3s5"]),
            (Mounter::Diskutil, &["diskutil", "unmount", "disk3s5s2"]),
            (Mounter::Hdiutil, &["hdiutil", "attach", "-mountpoint", "/private/tmp/img", "/tmp/x.dmg"]),
            (Mounter::Hdiutil, &["hdiutil", "detach", "disk3s5s2"]),
        ] {
            assert_eq!(decide_run(m, &args(a), true, CWD, &none, s.as_ref()), (Decision::ALLOW, None), "{a:?}");
            assert!(!refused_late(m, &args(a), true, CWD), "late: {a:?}");
        }
    }

    /// At AUTH_MOUNT, from every session, a volume whose source is an APFS
    /// snapshot is refused under R-006 wherever it is mounted: named as a
    /// snapshot is, either way round, by a snapshot's own three-part
    /// identifier, or flagged as one, whatever its type. A plain disk, a
    /// share named with `@`, another filesystem's three-part device and a
    /// source that could not be read are judged as any other mount; a snapshot
    /// over a protected place keeps that place's rule; outside every session
    /// each is let through.
    #[test]
    fn a_snapshot_is_refused_at_auth_mount_from_a_session() {
        let source = |from, fstype, flagged| Source { from, fstype, flagged };
        let point = "/private/tmp/snap";
        for kind in SESSIONS {
            let s = Some(tag(kind));
            for src in [
                source("com.apple.TimeMachine.2026-12-16-120000.local@/dev/disk3s5", "apfs", false),
                source("/dev/disk3s5@com.apple.TimeMachine.2026-12-16-120000.local", "apfs", false),
                source("/dev/disk3s5s2", "APFS", false),
                source("/dev/disk5s1", "apfs", true),
                source("/dev/disk5s1", "hfs", true),
            ] {
                assert_eq!(decide_at(point, Some(&src), &none, s.as_ref()), SNAPSHOT_MOUNTED, "{kind:?} {src:?}");
                assert_eq!(decide_at("/Users/e2/.ssh", Some(&src), &none, s.as_ref()).rule, Some("R-002"), "{kind:?} {src:?}");
                assert_eq!(decide_at(point, Some(&src), &none, None), Decision::ALLOW, "the developer's own: {src:?}");
            }
            let before = decide_at(point, None, &none, s.as_ref());
            for src in [
                source("/dev/disk5s1", "apfs", false),
                source("//e2@host/share", "smbfs", false),
                source("/dev/disk4s1s2", "cd9660", false),
                source("", "", false),
            ] {
                assert_eq!(decide_at(point, Some(&src), &none, s.as_ref()), before, "{kind:?} {src:?}");
            }
        }
    }

    /// `-mountroot` and `-mountrandom` put each volume below the folder named,
    /// and the refusals judge that folder all the same.
    #[test]
    fn a_volume_put_below_a_folder_covers_no_program_there() {
        let run = |line: &[&str]| {
            let args: Vec<String> = line.iter().map(|a| (*a).to_owned()).collect();
            let m = mounter("/usr/bin/hdiutil", None, true).expect("it mounts");
            (run_covers_a_program(m, &args, true, None), points(m, &args, true, None))
        };
        for (option, dir, covers) in [("-mountpoint", "/Applications", true), ("-mountroot", "/Applications", false), ("-mountrandom", "/Applications", false), ("-mountroot", "/usr/bin", true), ("-mountpoint", "/private/tmp/x", false)] {
            assert_eq!(run(&["hdiutil", "attach", option, dir, "x.dmg"]).0, covers, "{option} {dir}");
        }
        assert_eq!(run(&["hdiutil", "attach", "-mountroot", "/Applications", "x.dmg"]).1, ["/Applications"]);
    }
}
