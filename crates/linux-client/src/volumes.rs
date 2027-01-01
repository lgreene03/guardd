//! Which mounted file systems are volumes of another kind than the
//! machine's own: a removable disk, or a share another machine or the host
//! serves, and what a session's use of one is told as (R-036). Each is
//! worked out from what the machine's own files say, `/proc/self/mountinfo`
//! and a disk's `removable` attribute, and from the two lists the
//! configuration gives, so these functions take what they are given and the
//! daemon reads the files and makes the marks.
//!
//! What marks a volume, in the order it is looked at: a mount point
//! `--volume-own` names is the developer's own and never judged; one
//! `--volume` names is removable, whatever the disk says, since many USB
//! disks report `removable` 0; a file system type that is another machine's
//! or the host's share is shared; a block device whose `removable` is 1, or
//! whose disk's is, is removable. A disk image mounted through a loop device
//! reports 0, so it is judged only where `--volume` names it. The kernel's
//! own file systems and memory's are never judged.

use std::collections::{HashSet, VecDeque};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, PoisonError};

use model::{AgentTag, Verdict};
use policy::Decision;

/// How a mounted file system is judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// A disk that can be carried away.
    Removable,
    /// A folder another machine or the host serves.
    Shared,
}

impl Class {
    /// The words a line says it in, after "a" or "to a".
    pub fn words(self) -> &'static str {
        match self {
            Class::Removable => "removable volume",
            Class::Shared => "shared folder",
        }
    }
}

/// Why a volume is judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// `--volume` names its mount point.
    Listed,
    /// Its file system's type is a share's.
    Type,
    /// Its disk says it is removable.
    Disk,
}

/// What the configuration says of volumes: whether they are told, which
/// mount points are removable whatever the disk says, and which are the
/// developer's own, never judged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub setting: Setting,
    pub listed: Vec<String>,
    pub own: Vec<String>,
}

impl Default for Config {
    fn default() -> Config {
        Config { setting: Setting::Told, listed: Vec::new(), own: Vec::new() }
    }
}

/// `--volumes`: off judges none, told tells a session's use of one. A
/// refusal is no setting here: a write is seen by fanotify's notification
/// group only after it is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Setting {
    Off,
    Told,
}

impl Setting {
    /// A setting as the configuration names it; none for any other word.
    pub fn parse(s: &str) -> Option<Setting> {
        match s {
            "off" => Some(Setting::Off),
            "told" => Some(Setting::Told),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Setting::Off => "off",
            Setting::Told => "told",
        }
    }

    pub fn on(self) -> bool {
        self == Setting::Told
    }
}

/// The most mount points each list may name.
pub const LIST_MAX: usize = 64;

/// The longest mount point a list may name: the kernel's longest path,
/// `PATH_MAX` less its NUL.
pub const MOUNT_MAX: usize = 4095;

/// One mount, as `/proc/self/mountinfo` gives it (`proc_pid_mountinfo(5)`),
/// by the fields the classing reads. Each name is read lossily for words, and
/// the point's own bytes are kept, which an open of it needs: a mount point
/// is any bytes but NUL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    pub id: u64,
    pub major: u32,
    pub minor: u32,
    /// The part of the file system this mount shows: `/` for all of it.
    pub root: String,
    pub point: String,
    /// The point's bytes, the table's escapes undone.
    pub raw: Vec<u8>,
    pub fstype: String,
    /// What the mount is of: a device, a share's address, a name.
    pub source: String,
}

impl Mount {
    /// Whether `other` is this mount as it was read before: the same ID,
    /// device, part, type and source. A mount ID the kernel gave again to
    /// another mount differs in at least one, or is no other in any way the
    /// table shows, which the follower's open also checks. The point is left
    /// out: a mount may be moved.
    pub fn same_as(&self, other: &Mount) -> bool {
        self.id == other.id && self.major == other.major && self.minor == other.minor && self.root == other.root && self.fstype == other.fstype && self.source == other.source
    }
}

/// A volume worth judging: a device and the mount that stands for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Volume {
    pub class: Class,
    pub why: Why,
    /// The mount to mark it by: one that shows the whole file system where
    /// there is one, else the first.
    pub mount: Mount,
    /// Every mount of the device, the one marked by among them.
    pub ids: Vec<u64>,
}

impl Volume {
    /// What names the volume across mounts, a bind mount of it among them.
    pub fn key(&self) -> (u32, u32) {
        (self.mount.major, self.mount.minor)
    }
}

/// File system types that are a share: another machine's, or the host's
/// (a virtual machine's shared folder).
pub const SHARED_FS: [&str; 17] = [
    "nfs",
    "nfs4",
    "cifs",
    "smb3",
    "smbfs",
    "ncpfs",
    "afs",
    "ceph",
    "glusterfs",
    "lustre",
    "9p",
    "virtiofs",
    "vboxsf",
    "fuse.sshfs",
    "fuse.rclone",
    "fuse.davfs2",
    "davfs",
];

/// File system types never judged, however they are mounted: the kernel's
/// own, memory's, and images read-only as snaps and containers use them.
pub const NEVER_FS: [&str; 24] = [
    "proc",
    "sysfs",
    "tmpfs",
    "devtmpfs",
    "devpts",
    "ramfs",
    "cgroup",
    "cgroup2",
    "securityfs",
    "debugfs",
    "tracefs",
    "configfs",
    "fusectl",
    "mqueue",
    "hugetlbfs",
    "pstore",
    "bpf",
    "autofs",
    "binfmt_misc",
    "overlay",
    "squashfs",
    "rpc_pipefs",
    "nsfs",
    "efivarfs",
];

/// The most lines of the mount table looked at, the kernel's own default for
/// the most mounts (`fs.mount-max`); the rest are not read and are said.
pub const LINES_MAX: usize = 100_000;

/// The longest line of the mount table read whole: four paths of the longest
/// a name may be, escaped. A longer one is skipped and counted.
pub const LINE_MAX: usize = 32 * 1024;

/// The mounts a table gives, and what could not be read of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Table {
    pub mounts: Vec<Mount>,
    /// Lines that could not be read whole and were passed over.
    pub skipped: usize,
    /// Whether lines past [`LINES_MAX`] were left unread.
    pub truncated: bool,
    /// The bytes read where the table was longer, and cut there: its last
    /// line, a part of one, is not among the mounts.
    pub cut_bytes: Option<u64>,
}

impl Table {
    /// Whether a mount may be missing from the mounts for want of reading.
    pub fn is_cut(&self) -> bool {
        self.truncated || self.cut_bytes.is_some()
    }

    /// Where it was cut, in words.
    pub fn cut_words(&self) -> Option<String> {
        match self.cut_bytes {
            Some(n) => Some(format!("{} MiB", n / (1024 * 1024))),
            None => self.truncated.then(|| format!("{LINES_MAX} lines")),
        }
    }
}

/// The table in `r`, at most `max` bytes of it: a longer one is cut there,
/// at its last whole line, and says so ([`Table::cut_bytes`]); one that is
/// exactly `max` bytes is whole.
pub fn read_table_from(r: &mut impl std::io::Read, max: u64) -> std::io::Result<Table> {
    use std::io::Read;
    let mut bytes = Vec::new();
    r.by_ref().take(max.saturating_add(1)).read_to_end(&mut bytes)?;
    let cut = u64::try_from(bytes.len()).is_ok_and(|n| n > max);
    if cut {
        bytes.truncate(usize::try_from(max).unwrap_or(usize::MAX));
        let whole = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        bytes.truncate(whole);
    }
    let mut t = parse_table(&bytes);
    if cut {
        t.cut_bytes = Some(max);
    }
    Ok(t)
}

/// The mounts in `mountinfo`'s bytes, whatever they are: a line that is cut
/// short, has no separator, holds a NUL, is longer than [`LINE_MAX`] or is
/// not text a mount point could be is passed over alone and counted, and the
/// rest are read; no more than [`LINES_MAX`] lines are looked at. Each name
/// is read lossily, so one byte that is not UTF-8 in a mount point or a
/// source loses nothing but that byte's likeness, and the point's bytes are
/// kept as they are.
pub fn parse_table(bytes: &[u8]) -> Table {
    let mut t = Table::default();
    let mut lines = 0usize;
    for line in bytes.split(|b| *b == b'\n') {
        if line.is_empty() {
            continue;
        }
        lines += 1;
        if lines > LINES_MAX {
            t.truncated = true;
            break;
        }
        match line_mount(line) {
            Some(m) => t.mounts.push(m),
            None => t.skipped += 1,
        }
    }
    t
}

/// One line's mount, none for a line that is not one.
fn line_mount(line: &[u8]) -> Option<Mount> {
    if line.len() > LINE_MAX || line.contains(&0) {
        return None;
    }
    let f: Vec<&[u8]> = line.split(|b| *b == b' ').collect();
    fn text(b: &[u8]) -> Option<&str> {
        std::str::from_utf8(b).ok()
    }
    let id = text(f.first()?)?.parse().ok()?;
    let (major, minor) = text(f.get(2)?)?.split_once(':')?;
    let dash = f.iter().position(|x| *x == b"-")?;
    let raw = unescape(f.get(4)?);
    Some(Mount {
        id,
        major: major.parse().ok()?,
        minor: minor.parse().ok()?,
        root: String::from_utf8_lossy(&unescape(f.get(3)?)).into_owned(),
        point: String::from_utf8_lossy(&raw).into_owned(),
        raw,
        fstype: String::from_utf8_lossy(f.get(dash + 1)?).into_owned(),
        source: f.get(dash + 2).map(|s| String::from_utf8_lossy(&unescape(s)).into_owned()).unwrap_or_default(),
    })
}

/// Each mount `mountinfo`'s text gives, as [`parse_table`] reads it.
#[cfg(test)]
pub fn parse(mountinfo: &str) -> Vec<Mount> {
    parse_table(mountinfo.as_bytes()).mounts
}

/// A path as the kernel writes it, a space, tab, newline or backslash in it
/// as an octal escape, undone, to its bytes.
fn unescape(b: &[u8]) -> Vec<u8> {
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
    out
}

/// What a disk's `removable` attribute says, as `sysfs` keeps it for the
/// device `major:minor`: a whole disk's own file, or for a partition the
/// disk's, one folder up; `read` gives a file's text. None where neither is
/// there or says 0 or 1.
pub fn removable_of(read: &dyn Fn(&str) -> Option<String>, major: u32, minor: u32) -> Option<bool> {
    let dir = format!("/sys/dev/block/{major}:{minor}");
    [format!("{dir}/removable"), format!("{dir}/../removable")].iter().find_map(|p| match read(p)?.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    })
}

/// Whether a device hangs from a USB bus, by its real folder in `sysfs`:
/// many USB disks say they are fixed.
pub fn on_usb(device: &str) -> bool {
    device.split('/').any(|part| part.strip_prefix("usb").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())))
}

/// The volumes among `mountinfo`'s mounts: each device once, by the order
/// of its first mount, a bind mount of one judged as the device is. A mount
/// `config.own` names is nobody's volume, and a device any of whose mounts
/// it names is not one, nor is the one the system runs from unless
/// `config.listed` names it; `removable` says what a device's disk is.
#[cfg(test)]
pub fn classify(mountinfo: &str, config: &Config, removable: &dyn Fn(u32, u32) -> Option<bool>) -> Vec<Volume> {
    classify_mounts(&parse(mountinfo), config, removable)
}

/// [`classify`] over mounts already read, in the time of one look at each:
/// the mounts of a device are found by an index, not by looking at all of
/// them for each.
pub fn classify_mounts(mounts: &[Mount], config: &Config, removable: &dyn Fn(u32, u32) -> Option<bool>) -> Vec<Volume> {
    let mut by_device: std::collections::HashMap<(u32, u32), Vec<usize>> = std::collections::HashMap::new();
    let mut order: Vec<(u32, u32)> = Vec::new();
    for (i, m) in mounts.iter().enumerate() {
        let same = by_device.entry((m.major, m.minor)).or_default();
        if same.is_empty() {
            order.push((m.major, m.minor));
        }
        same.push(i);
    }
    let mut out: Vec<Volume> = Vec::new();
    for key in order {
        let same: Vec<&Mount> = by_device[&key].iter().map(|i| &mounts[*i]).collect();
        let m = same[0];
        if same.iter().any(|o| config.own.contains(&o.point)) || NEVER_FS.contains(&m.fstype.as_str()) {
            continue;
        }
        let (class, why) = if same.iter().any(|o| config.listed.contains(&o.point)) {
            (Class::Removable, Why::Listed)
        } else if same.iter().any(|o| o.point == "/") {
            continue;
        } else if SHARED_FS.contains(&m.fstype.as_str()) {
            (Class::Shared, Why::Type)
        } else if m.major != 0 && removable(m.major, m.minor) == Some(true) {
            (Class::Removable, Why::Disk)
        } else {
            continue;
        };
        let mount = same.iter().find(|o| o.root == "/").copied().unwrap_or(m).clone();
        out.push(Volume { class, why, mount, ids: same.iter().map(|o| o.id).collect() });
    }
    out
}

impl Why {
    fn words(self) -> &'static str {
        match self {
            Why::Listed => "named by --volume",
            Why::Type => "by its file system's type",
            Why::Disk => "by its disk",
        }
    }
}

/// The daemon's start line on volumes: what is judged under R-036 and why,
/// or that none is, or that the setting is off.
pub fn start_line(setting: Setting, volumes: &[Volume]) -> String {
    if !setting.on() {
        return "volumes: not judged (R-036), as --volumes off says".to_owned();
    }
    if volumes.is_empty() {
        return "volumes: none is mounted that is removable or a share, so none is judged now (R-036)".to_owned();
    }
    let each: Vec<String> = volumes
        .iter()
        .map(|v| {
            let class = match v.class {
                Class::Removable => "removable",
                Class::Shared => "shared",
            };
            format!("{} ({class}, {})", crate::telling::visible(v.mount.point.as_bytes()), v.why.words())
        })
        .collect();
    format!("volumes judged under R-036, a session's use of one told: {}", each.join(", "))
}

/// What a session did on a volume, as the notification group's masks say
/// it: wrote, or opened, which a write also does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Act {
    Open,
    Write,
}

impl Act {
    /// The word a record keeps it as.
    pub fn word(self) -> &'static str {
        match self {
            Act::Open => "open",
            Act::Write => "write",
        }
    }
}

/// What the start says where no group sees a use of a volume.
pub const NOT_WATCHED: &str = "volumes: no notification group is held, as under --marks inodes or where it could not be made, so a session's use of a volume is NOT told (R-036)";

/// The acts a notification's mask says, a write first; an event that merged
/// two says both.
pub fn acts_of(mask: u64) -> Vec<Act> {
    let mut out = Vec::new();
    if mask & crate::notes::VOLUME_WRITE != 0 {
        out.push(Act::Write);
    }
    if mask & crate::notes::FAN_OPEN != 0 {
        out.push(Act::Open);
    }
    out
}

/// A volume the follower has marked: by the mount it was marked through,
/// and the file system's identifier, which a notification carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Marked {
    pub key: (u32, u32),
    pub mount_id: u64,
    pub point: String,
    pub class: Class,
    pub fsid: [u8; 8],
}

/// What the follower hands the worker: the volumes marked, and the mount
/// table they were found in, so that the worker places a session's project
/// on a volume from the table alone, with no call that could wait on a share.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub marked: Vec<Marked>,
    pub mounts: Vec<Mount>,
}

impl Snapshot {
    /// The volume a notification's file system identifier names, if marked.
    pub fn by_fsid(&self, fsid: &[u8; 8]) -> Option<&Marked> {
        self.marked.iter().find(|m| &m.fsid == fsid)
    }
}

/// The snapshot, shared between the follower that makes it and the worker
/// that reads it: replaced whole, so a reader holds one that never changes.
#[derive(Default)]
pub struct Shared(Mutex<Arc<Snapshot>>);

impl Shared {
    pub fn get(&self) -> Arc<Snapshot> {
        Arc::clone(&self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub fn set(&self, snapshot: Snapshot) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Arc::new(snapshot);
    }
}

/// A use of a marked volume the reader found, for the worker to judge: the
/// process, as it was when read (its start, to tell it from a process given
/// its number since), the file system and what was done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub pid: u32,
    pub start: Option<u64>,
    pub fsid: [u8; 8],
    pub mask: u64,
}

/// The mask that says exactly `acts`.
pub fn mask_of(acts: &[Act]) -> u64 {
    acts.iter().fold(0, |m, a| m | if *a == Act::Write { crate::notes::FAN_MODIFY } else { crate::notes::FAN_OPEN })
}

/// Whether a process read twice is the same one: it is, unless both reads
/// gave a start and the starts differ, which is a number given to another
/// process since.
pub fn same_process(then: Option<u64>, now: Option<u64>) -> bool {
    !matches!((then, now), (Some(a), Some(b)) if a != b)
}

/// Whether `project` lies on the volume `vol`, by the mount table alone: the
/// mount with the longest mount point that holds it, the later of two at one
/// point, is the volume's device or not. No call is made that a share could
/// make wait.
pub fn holds_project(mounts: &[Mount], vol: &Marked, project: &str) -> bool {
    let under = |point: &str| point == "/" || project == point || project.strip_prefix(point).is_some_and(|rest| rest.starts_with('/'));
    mounts.iter().filter(|m| under(&m.point)).fold(None::<&Mount>, |best, m| if best.is_none_or(|b| m.point.len() >= b.point.len()) { Some(m) } else { best }).is_some_and(|m| (m.major, m.minor) == vol.key)
}

/// The sessions told for each act on each volume, the most remembered at
/// once bounded: past it the oldest is forgotten and told again.
pub const TOLD_MAX: usize = 4096;

#[derive(Debug)]
pub struct Told {
    seen: HashSet<(String, [u8; 8], Act)>,
    order: VecDeque<(String, [u8; 8], Act)>,
    limit: usize,
}

impl Default for Told {
    fn default() -> Told {
        Told::with_limit(TOLD_MAX)
    }
}

impl Told {
    pub fn with_limit(limit: usize) -> Told {
        Told { seen: HashSet::new(), order: VecDeque::new(), limit }
    }

    /// Whether this is the first time `session` is told of `act` on the
    /// volume `fsid`, which it then is not.
    pub fn first(&mut self, session: &str, fsid: [u8; 8], act: Act) -> bool {
        let key = (session.to_owned(), fsid, act);
        if self.seen.contains(&key) {
            return false;
        }
        if self.order.len() >= self.limit
            && let Some(old) = self.order.pop_front()
        {
            self.seen.remove(&old);
        }
        self.seen.insert(key.clone());
        self.order.push_back(key);
        true
    }
}

/// The session a writer is in, if it is in one. A writer in none, and one
/// lineage knows nothing of, has none to tell: R-036 only tells, so a
/// process that cannot be named a session's is not told of.
pub fn session_of(writer: crate::procs::Writer) -> Option<AgentTag> {
    match writer {
        crate::procs::Writer::Session(t) => Some(t),
        crate::procs::Writer::NoSession | crate::procs::Writer::Unknown => None,
    }
}

/// Why a use is told, by the kind of volume and what was done.
pub fn reason(class: Class, act: Act) -> &'static str {
    match (class, act) {
        (Class::Removable, Act::Write) => "a write to a removable disk, outside the project, which can be carried away",
        (Class::Removable, Act::Open) => "an open of a file on a removable disk, outside the project, which a read or a write makes",
        (Class::Shared, Act::Write) => "a write to a shared folder, outside the project, which another machine can reach",
        (Class::Shared, Act::Open) => "an open of a file in a shared folder, outside the project, which a read or a write makes",
    }
}

/// Whether R-036 tells a session's use of a volume, and how. None where it
/// does not: the setting is off, nobody is in a session, the session was
/// told of this act on this volume before, or the volume holds the session's
/// own project, which makes it that session's own volume. `own` says that
/// last, and is asked only for a use not yet told. A told use is let
/// through, never refused, and never charged to the probing tripwire.
pub fn decide(setting: Setting, tag: Option<&AgentTag>, vol: &Marked, act: Act, own: impl FnOnce() -> bool, told: &mut Told) -> Option<Decision> {
    let tag = tag.filter(|_| setting.on())?;
    if !told.first(&tag.session, vol.fsid, act) || own() {
        return None;
    }
    Some(Decision { would: Verdict::Log, rule: Some(control::protocol::VOLUME_RULE), reason: reason(vol.class, act) })
}

/// One use of a volume that is told: what was done, on which volume, by
/// which session, and the decision.
#[derive(Debug)]
pub struct Use {
    pub act: Act,
    pub class: Class,
    pub point: String,
    pub tag: AgentTag,
    pub decision: Decision,
}

/// What a notification of a use is told as: the volume its file system
/// identifier names, if marked; the session its writer is in, if any; and
/// for each act its mask says, the decision, if there is one. `writer` is
/// asked, and `own` says whether the volume holds the session's project,
/// only once the file system is a volume marked, and `own` only of an act
/// not told before, so that a use of any other file system costs no lookup.
/// A notification whose writer is in no session, or lineage does not know,
/// or that names no volume marked, is told as nothing. `cx` is what the two
/// ask of, lent to each in turn.
#[allow(clippy::too_many_arguments)]
pub fn judged<C>(
    snapshot: &Snapshot,
    told: &mut Told,
    setting: Setting,
    fsid: Option<[u8; 8]>,
    mask: u64,
    cx: &mut C,
    writer: &mut dyn FnMut(&mut C) -> crate::procs::Writer,
    own: &mut dyn FnMut(&mut C, &AgentTag, &Marked) -> bool,
) -> Vec<Use> {
    if !setting.on() {
        return Vec::new();
    }
    let Some(vol) = fsid.and_then(|f| snapshot.by_fsid(&f)) else { return Vec::new() };
    let Some(tag) = session_of(writer(cx)) else { return Vec::new() };
    let mut out = Vec::new();
    for act in acts_of(mask) {
        if let Some(decision) = decide(setting, Some(&tag), vol, act, || own(cx, &tag, vol), told) {
            out.push(Use { act, class: vol.class, point: vol.point.clone(), tag: tag.clone(), decision });
        }
    }
    out
}

/// The most candidates the worker judges in one drain, so that a flood of
/// uses of a volume costs it no more than this.
pub const JUDGED_PER_DRAIN: usize = 64;

/// What the worker keeps of the volumes: the setting, what each session was
/// told, the follower's snapshot, and the candidates the reader sent.
pub struct Judge {
    pub setting: Setting,
    pub told: Told,
    pub snapshot: Arc<Shared>,
    inbox: Receiver<Candidate>,
}

impl Judge {
    pub fn new(setting: Setting, snapshot: Arc<Shared>, inbox: Receiver<Candidate>) -> Judge {
        Judge { setting, told: Told::default(), snapshot, inbox }
    }

    /// At most `most` candidates waiting, oldest first, none if none is.
    pub fn take(&mut self, most: usize) -> Vec<Candidate> {
        self.inbox.try_iter().take(most).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A mount table as `/proc/self/mountinfo` writes it: the root, a
    /// loopback ext4 image, a USB disk's partition, an NFS share, an SMB
    /// share, an sshfs mount, a virtio share, a bind mount of a folder on the
    /// USB disk, the kernel's own, and a mount point with a space in it.
    const TABLE: &str = "\
24 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw,errors=remount-ro
25 24 0:5 / /dev rw,nosuid shared:2 - devtmpfs udev rw,size=8113808k
26 24 0:23 / /proc rw,nosuid shared:3 - proc proc rw
27 24 7:0 / /mnt/image rw,relatime shared:20 - ext4 /dev/loop0 rw
28 24 8:17 / /media/dev/usb rw,nosuid,nodev,relatime shared:21 - vfat /dev/sdb1 rw,fmask=0022
29 24 0:40 / /mnt/nas rw,relatime shared:22 - nfs4 nas:/export rw,vers=4.2
30 24 0:41 / /mnt/win rw,relatime shared:23 - cifs //win/share rw,vers=3.1.1
31 24 0:42 / /mnt/ssh rw,nosuid,nodev,relatime shared:24 - fuse.sshfs dev@box:/srv rw,user_id=1000
32 24 0:43 / /mnt/host rw,relatime shared:25 - virtiofs share rw
33 24 8:17 /photos /home/dev/photos rw,nosuid,nodev,relatime shared:21 - vfat /dev/sdb1 rw,fmask=0022
34 24 8:18 / /media/dev/My\\040Disk rw,relatime shared:26 - exfat /dev/sdb2 rw
35 24 0:44 / /run/snapd/ns rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw
36 24 7:1 / /snap/core/1 ro,nodev,relatime shared:27 - squashfs /dev/loop1 ro
";

    /// The disks' `removable` attributes: sdb, a USB disk, says 1; sda says 0;
    /// the loop device none.
    fn sysfs(path: &str) -> Option<String> {
        match path {
            "/sys/dev/block/8:2/../removable" | "/sys/dev/block/8:0/removable" => Some("0\n".into()),
            "/sys/dev/block/8:17/../removable" | "/sys/dev/block/8:18/../removable" => Some("1\n".into()),
            "/sys/dev/block/7:0/removable" => Some("0\n".into()),
            _ => None,
        }
    }

    fn removable(major: u32, minor: u32) -> Option<bool> {
        removable_of(&sysfs, major, minor)
    }

    fn judged_now(snap: &Snapshot, told: &mut Told, setting: Setting, fsid: Option<[u8; 8]>, mask: u64, writer: crate::procs::Writer, own: &mut dyn FnMut(&AgentTag, &Marked) -> bool) -> Vec<Use> {
        judged(snap, told, setting, fsid, mask, &mut (), &mut |_| writer.clone(), &mut |_, tag, vol| own(tag, vol))
    }

    fn found(config: &Config) -> Vec<(String, Class, Why)> {
        classify(TABLE, config, &removable).into_iter().map(|v| (v.mount.point, v.class, v.why)).collect()
    }

    /// Each mount's fields are read as `mountinfo(5)` writes them, optional
    /// fields among them, and an octal escape undone; a short line, a bad
    /// device and a line with no separator are passed over alone.
    #[test]
    fn mountinfo_gives_each_mounts_device_root_point_and_type() {
        let m = parse(TABLE);
        assert_eq!(m.len(), 13);
        assert_eq!(m[4], Mount { id: 28, major: 8, minor: 17, root: "/".into(), point: "/media/dev/usb".into(), raw: b"/media/dev/usb".to_vec(), fstype: "vfat".into(), source: "/dev/sdb1".into() });
        assert_eq!((m[9].root.as_str(), m[9].point.as_str()), ("/photos", "/home/dev/photos"), "a bind mount of a folder");
        assert_eq!(m[10].point, "/media/dev/My Disk", "an escape undone");
        let odd = "short line\n40 24 x:y / /a rw - ext4 /dev/x rw\n41 24 8:1 / /b rw ext4 /dev/x rw\n42 24 8:3 / /c rw - ext4 /dev/sdc3 rw\n";
        assert_eq!(parse(odd).iter().map(|m| m.point.as_str()).collect::<Vec<_>>(), ["/c"]);
        assert!(parse("").is_empty());
    }

    /// A disk's `removable` is its own file, or for a partition the disk's one
    /// folder up; a value that is neither 0 nor 1, or no file, says nothing.
    #[test]
    fn a_disks_removable_attribute_is_read_from_the_partitions_disk() {
        assert_eq!(removable_of(&sysfs, 8, 17), Some(true), "a partition: its disk's");
        assert_eq!(removable_of(&sysfs, 8, 2), Some(false));
        assert_eq!(removable_of(&sysfs, 8, 0), Some(false), "a whole disk: its own file");
        assert_eq!(removable_of(&sysfs, 7, 0), Some(false));
        assert_eq!(removable_of(&sysfs, 9, 9), None, "no file");
        let own_first = |p: &str| (p == "/sys/dev/block/8:1/removable").then(|| "1".to_owned());
        assert_eq!(removable_of(&own_first, 8, 1), Some(true), "the device's own file is read first");
        let odd = |_: &str| Some("2\n".to_owned());
        assert_eq!(removable_of(&odd, 8, 1), None);
        let first_odd = |p: &str| if p.ends_with("1:1/removable") { Some("x".to_owned()) } else if p.ends_with("1:1/../removable") { Some("1".to_owned()) } else { None };
        assert_eq!(removable_of(&first_odd, 1, 1), Some(true), "a value that says nothing falls through to the disk's");
    }

    #[test]
    fn a_usb_disk_is_known_by_its_bus_whatever_it_says() {
        assert!(on_usb("/sys/devices/pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0/host6/target6:0:0/6:0:0:0/block/sdb/sdb1"));
        for not in ["/sys/devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sda", "/sys/devices/virtual/block/usb", "/sys/devices/x/usbmisc/y", ""] {
            assert!(!on_usb(not), "{not}");
        }
    }

    /// A machine that runs from a USB disk or a share is not told of its own.
    #[test]
    fn the_file_system_the_system_runs_from_is_no_volume_unless_named() {
        for root in ["24 1 8:17 / / rw - ext4 /dev/sdb1 rw\n", "24 1 0:40 / / rw - nfs4 nas:/root rw\n"] {
            assert!(classify(root, &Config::default(), &removable).is_empty(), "{root}");
            let named = Config { listed: vec!["/".to_owned()], ..Config::default() };
            assert_eq!(classify(root, &named, &removable).len(), 1, "{root}");
        }
    }

    /// With no list: the USB disk's partition is removable by its disk, the
    /// shares by their file system's type, and nothing the kernel or memory
    /// makes, a snap's image, a loop device or the system's own disk is.
    #[test]
    fn volumes_are_classed_by_type_and_disk_and_the_machines_own_are_not() {
        assert_eq!(
            found(&Config::default()),
            [
                ("/media/dev/usb".to_owned(), Class::Removable, Why::Disk),
                ("/mnt/nas".to_owned(), Class::Shared, Why::Type),
                ("/mnt/win".to_owned(), Class::Shared, Why::Type),
                ("/mnt/ssh".to_owned(), Class::Shared, Why::Type),
                ("/mnt/host".to_owned(), Class::Shared, Why::Type),
                ("/media/dev/My Disk".to_owned(), Class::Removable, Why::Disk),
            ]
        );
        // The type of each share named.
        for fs in ["nfs", "nfs4", "cifs", "smb3", "fuse.sshfs", "virtiofs", "9p", "vboxsf"] {
            assert!(SHARED_FS.contains(&fs), "{fs}");
        }
        // The root's own disk, a loop device and the kernel's file systems.
        let all: Vec<String> = found(&Config::default()).into_iter().map(|f| f.0).collect();
        for not in ["/", "/dev", "/proc", "/mnt/image", "/run/snapd/ns", "/snap/core/1"] {
            assert!(!all.contains(&not.to_owned()), "{not}");
        }
        // A disk that cannot be read says nothing, so it is not judged.
        assert!(classify(TABLE, &Config::default(), &|_, _| None).iter().all(|v| v.why == Why::Type), "no disk read, no disk judged");
    }

    /// A bind mount of a folder on a removable disk is the disk's volume,
    /// once, marked by the mount that shows the whole file system, and
    /// judged as the device is whichever mount names it.
    #[test]
    fn a_bind_mount_is_its_devices_volume_once_marked_by_the_whole_mount() {
        let vols = classify(TABLE, &Config::default(), &removable);
        let key = |v: &Volume| (v.mount.major, v.mount.minor);
        let usb: Vec<&Volume> = vols.iter().filter(|v| key(v) == (8, 17)).collect();
        assert_eq!(usb.len(), 1, "the disk and its bind mount are one volume");
        assert_eq!((usb[0].mount.point.as_str(), usb[0].mount.root.as_str()), ("/media/dev/usb", "/"));
        // Only the bind mount is listed: the device is, and is marked by the whole mount.
        let listed = Config { listed: vec!["/home/dev/photos".into()], ..Config::default() };
        let v = classify(TABLE, &listed, &removable).into_iter().find(|v| (v.mount.major, v.mount.minor) == (8, 17)).expect("the volume");
        assert_eq!((v.why, v.mount.point.as_str()), (Why::Listed, "/media/dev/usb"));
        // A bind mount whose device is the system's own is not a volume.
        let bind = "24 1 8:2 / / rw - ext4 /dev/sda2 rw\n50 24 8:2 /srv /mnt/srv rw - ext4 /dev/sda2 rw\n";
        assert!(classify(bind, &Config::default(), &removable).is_empty());
        // A bind mount seen first: the whole mount is still the one to mark by.
        let reversed = "33 24 8:17 /photos /home/dev/photos rw - vfat /dev/sdb1 rw\n28 24 8:17 / /media/dev/usb rw - vfat /dev/sdb1 rw\n";
        let v = classify(reversed, &Config::default(), &removable);
        assert_eq!((v.len(), v[0].mount.point.as_str()), (1, "/media/dev/usb"));
        let only_bind = "33 24 8:17 /photos /home/dev/photos rw - vfat /dev/sdb1 rw\n";
        assert_eq!(classify(only_bind, &Config::default(), &removable)[0].mount.point, "/home/dev/photos", "no whole mount: the bind mount itself");
    }

    /// The configured list wins over what the disk says: a loopback image
    /// the disk calls fixed is removable where `--volume` names it; the
    /// developer's own list wins over both the disk and the type, so the USB
    /// disk and a share it names are never judged, and a bind mount's naming
    /// frees the whole device.
    #[test]
    fn the_configured_lists_win_over_the_disk_and_the_type() {
        let listed = Config { listed: vec!["/mnt/image".into()], ..Config::default() };
        let got = found(&listed);
        assert!(got.contains(&("/mnt/image".to_owned(), Class::Removable, Why::Listed)), "{got:?}");
        assert_eq!(got.len(), found(&Config::default()).len() + 1, "and nothing else changed");
        // A share a list calls removable is still told, as a removable volume.
        let share = Config { listed: vec!["/mnt/nas".into()], ..Config::default() };
        assert!(found(&share).contains(&("/mnt/nas".to_owned(), Class::Removable, Why::Listed)));
        // The developer's own volumes are never judged.
        let own = Config { own: vec!["/media/dev/usb".into(), "/mnt/win".into()], ..Config::default() };
        let got: Vec<String> = found(&own).into_iter().map(|f| f.0).collect();
        assert!(!got.contains(&"/media/dev/usb".to_owned()) && !got.contains(&"/mnt/win".to_owned()), "{got:?}");
        assert!(got.contains(&"/mnt/nas".to_owned()) && got.contains(&"/media/dev/My Disk".to_owned()), "the others still are");
        let by_bind = Config { own: vec!["/home/dev/photos".into()], ..Config::default() };
        assert!(found(&by_bind).iter().all(|f| f.0 != "/media/dev/usb"), "the bind mount's naming is the device's");
        // Own beats listed, where a device is in both by different mounts.
        let both = Config { own: vec!["/home/dev/photos".into()], listed: vec!["/media/dev/usb".into()], ..Config::default() };
        assert!(found(&both).iter().all(|f| f.0 != "/media/dev/usb"));
        // A mount point named that is not a mount names nothing.
        let none = Config { listed: vec!["/mnt/nothing".into()], own: vec!["/mnt/none".into()], ..Config::default() };
        assert_eq!(found(&none), found(&Config::default()));
        // The kernel's own file systems are never judged, listed or not.
        let proc = Config { listed: vec!["/proc".into(), "/dev".into(), "/snap/core/1".into()], ..Config::default() };
        assert_eq!(found(&proc), found(&Config::default()));
    }

    /// The start line names each volume judged, how it is known, and says so
    /// where none is or the setting is off, so a daemon that judges nothing
    /// does not read as one that judges everything.
    #[test]
    fn the_start_line_names_each_volume_and_how_it_is_known_or_that_none_is() {
        let vols = classify(TABLE, &Config { listed: vec!["/mnt/image".into()], ..Config::default() }, &removable);
        let line = start_line(Setting::Told, &vols);
        assert!(line.starts_with("volumes judged under R-036, a session's use of one told: "), "{line}");
        for part in ["/media/dev/usb (removable, by its disk)", "/mnt/nas (shared, by its file system's type)", "/mnt/image (removable, named by --volume)", "/media/dev/My Disk (removable, by its disk)"] {
            assert!(line.contains(part), "{part}: {line}");
        }
        assert!(!line.contains("/mnt/scratch") && !line.contains("(removable, by its file system's type)"), "{line}");
        assert_eq!(start_line(Setting::Told, &[]), "volumes: none is mounted that is removable or a share, so none is judged now (R-036)");
        assert_eq!(start_line(Setting::Off, &vols), "volumes: not judged (R-036), as --volumes off says");
    }

    #[test]
    fn the_setting_is_off_or_told_and_never_refused() {
        assert_eq!((Setting::parse("off"), Setting::parse("told")), (Some(Setting::Off), Some(Setting::Told)));
        for bad in ["refused", "on", "Told", "", "told "] {
            assert_eq!(Setting::parse(bad), None, "{bad:?}");
        }
        assert!(Setting::Told.on() && !Setting::Off.on());
        assert_eq!(Config::default().setting, Setting::Told, "told unless given");
    }

    fn tag(session: &str) -> AgentTag {
        use model::{AgentKind, ProcessKey, ProcessToken, Users};
        AgentTag { kind: AgentKind::ClaudeCode, session: session.into(), root_token: ProcessToken { key: ProcessKey { pid: 200, generation: 0 }, users: Users::default() }, outer: None }
    }

    fn volumes() -> Vec<Volume> {
        classify(TABLE, &Config::default(), &removable)
    }

    fn at(v: &[Volume], point: &str) -> Volume {
        v.iter().find(|v| v.mount.point == point).cloned().unwrap_or_else(|| panic!("no volume at {point}"))
    }

    fn marked_of(v: &Volume, fsid: u8) -> Marked {
        Marked { key: v.key(), mount_id: v.mount.id, point: v.mount.point.clone(), class: v.class, fsid: [fsid; 8] }
    }

    /// A notification's mask says a write, an open, or both of an event that
    /// merged them, and a create or a move says neither.
    #[test]
    fn a_masks_acts_are_a_write_and_an_open() {
        use crate::notes::{FAN_CLOSE_WRITE, FAN_CREATE, FAN_MODIFY, FAN_MOVED_TO, FAN_ONDIR, FAN_OPEN};
        assert_eq!(acts_of(FAN_MODIFY), [Act::Write]);
        assert_eq!(acts_of(FAN_CLOSE_WRITE), [Act::Write]);
        assert_eq!(acts_of(FAN_OPEN), [Act::Open]);
        assert_eq!(acts_of(FAN_MODIFY | FAN_CLOSE_WRITE), [Act::Write], "a write is one act, however it is seen");
        assert_eq!(acts_of(FAN_MODIFY | FAN_OPEN), [Act::Write, Act::Open]);
        assert!(acts_of(FAN_CREATE).is_empty() && acts_of(FAN_MOVED_TO | FAN_ONDIR).is_empty() && acts_of(0).is_empty());
        assert_eq!(crate::notes::VOLUME_MASK, FAN_MODIFY | FAN_CLOSE_WRITE | FAN_OPEN, "what the group is asked for is what is judged");
    }

    /// The decision for every case: told once for each session, volume and
    /// act, nothing with no session, with the setting off, on the volume that
    /// holds the session's project, or again; and the question of the
    /// project asked only of a use not yet told, and once.
    #[test]
    fn a_use_is_told_once_for_each_session_volume_and_act_and_never_on_the_sessions_own_volume() {
        let all = volumes();
        let usb = marked_of(&at(&all, "/media/dev/usb"), 17);
        let nas = marked_of(&at(&all, "/mnt/nas"), 40);
        let a = tag("claude_code.200.5");
        let b = tag("claude_code.300.7");
        let mut told = Told::default();
        let asked = std::cell::Cell::new(0);
        let own = |yes: bool| {
            let asked = &asked;
            move || {
                asked.set(asked.get() + 1);
                yes
            }
        };
        let d = decide(Setting::Told, Some(&a), &usb, Act::Write, own(false), &mut told).expect("told");
        assert_eq!((d.would, d.rule, d.reason), (Verdict::Log, Some("R-036"), reason(Class::Removable, Act::Write)));
        assert_eq!(asked.get(), 1);
        assert!(decide(Setting::Told, Some(&a), &usb, Act::Write, own(false), &mut told).is_none(), "once");
        assert_eq!(asked.get(), 1, "a use told already asks nothing of the project");
        let open = decide(Setting::Told, Some(&a), &usb, Act::Open, own(false), &mut told).expect("an open is its own act");
        assert_eq!(open.reason, reason(Class::Removable, Act::Open));
        assert!(decide(Setting::Told, Some(&b), &usb, Act::Write, own(false), &mut told).is_some(), "another session is told");
        let share = decide(Setting::Told, Some(&a), &nas, Act::Write, own(false), &mut told).expect("another volume is told");
        assert_eq!(share.reason, reason(Class::Shared, Act::Write));
        // The project's own volume: never, whatever is asked again.
        let mut told = Told::default();
        assert!(decide(Setting::Told, Some(&a), &usb, Act::Write, own(true), &mut told).is_none(), "the volume that holds the project is the session's own");
        assert!(decide(Setting::Told, Some(&a), &usb, Act::Write, own(false), &mut told).is_none(), "and stays so, the question not asked again");
        assert!(decide(Setting::Told, Some(&b), &usb, Act::Write, own(false), &mut told).is_some(), "while it is not another session's own");
        // No session, and the setting off.
        let mut told = Told::default();
        assert!(decide(Setting::Told, None, &usb, Act::Write, own(false), &mut told).is_none(), "no session: not ours");
        assert!(decide(Setting::Off, Some(&a), &usb, Act::Write, own(false), &mut told).is_none(), "off: not judged");
        assert!(told.seen.is_empty(), "neither remembers what it did not tell");
        // The strictness property: over every case the decision is none or a
        // told one, never a refusal, never less than not ours; and none with
        // no session whatever else is said.
        for setting in [Setting::Off, Setting::Told] {
            for session in [None, Some(&a)] {
                for vol in [&usb, &nas] {
                    for act in [Act::Open, Act::Write] {
                        for yes in [false, true] {
                            let d = decide(setting, session, vol, act, own(yes), &mut Told::default());
                            if let Some(d) = d {
                                assert_eq!((d.would, d.rule), (Verdict::Log, Some("R-036")), "never a refusal");
                                assert!(setting.on() && session.is_some() && !yes, "told only where a session is judged and the volume is not its own");
                            } else {
                                assert!(!setting.on() || session.is_none() || yes);
                            }
                        }
                    }
                }
            }
        }
    }

    /// What is remembered is bounded: past the limit the oldest is forgotten
    /// and told again, and the rest are not.
    #[test]
    fn what_is_told_is_remembered_to_a_bound() {
        let mut told = Told::with_limit(2);
        assert!(told.first("a", [1; 8], Act::Write) && told.first("b", [1; 8], Act::Write));
        assert!(!told.first("a", [1; 8], Act::Write) && !told.first("b", [1; 8], Act::Write));
        assert!(told.first("c", [1; 8], Act::Write), "a third pushes the oldest out");
        assert_eq!(told.seen.len(), 2);
        assert!(told.first("a", [1; 8], Act::Write), "the oldest is told again");
        assert!(!told.first("c", [1; 8], Act::Write), "the newer are still remembered");
    }

    /// Only a writer in a session has a session to tell: one in none, and one
    /// lineage knows nothing of, have none; one that has ended answers as its
    /// session's.
    #[test]
    fn only_a_writer_in_a_session_has_one() {
        use crate::procs::Writer;
        assert_eq!(session_of(Writer::Session(tag("claude_code.200.5"))).map(|t| t.session), Some("claude_code.200.5".to_owned()));
        assert!(session_of(Writer::NoSession).is_none());
        assert!(session_of(Writer::Unknown).is_none(), "a process no session can be named for is not told of");
    }

    fn snapshot_of(volumes: &[Volume], fsids: &[u8]) -> Snapshot {
        Snapshot { marked: volumes.iter().zip(fsids).map(|(v, f)| marked_of(v, *f)).collect(), mounts: parse(TABLE) }
    }

    /// A notification is told as a session's use of a marked volume and as
    /// nothing else: its writer must be in a session, its file system one
    /// marked, and its act not told before; and the volume that holds the
    /// session's project is that session's own.
    #[test]
    fn a_notification_is_told_as_a_sessions_use_of_a_marked_volume_and_as_nothing_else() {
        use crate::notes::{FAN_CREATE, FAN_MODIFY, FAN_OPEN};
        use crate::procs::Writer;
        let all = volumes();
        let snap = snapshot_of(&[at(&all, "/media/dev/usb"), at(&all, "/mnt/nas")], &[17, 40]);
        let a = tag("claude_code.200.5");
        let mut never = |_: &AgentTag, _: &Marked| false;
        let mut told = Told::default();
        let on = Setting::Told;
        let u = judged_now(&snap, &mut told, on, Some([17; 8]), FAN_MODIFY, Writer::Session(a.clone()), &mut never);
        assert_eq!(u.len(), 1);
        assert_eq!((u[0].act, u[0].class, u[0].point.as_str(), u[0].tag.session.as_str()), (Act::Write, Class::Removable, "/media/dev/usb", "claude_code.200.5"));
        assert_eq!((u[0].decision.would, u[0].decision.rule), (Verdict::Log, Some("R-036")));
        assert!(judged_now(&snap, &mut told, on, Some([17; 8]), FAN_MODIFY, Writer::Session(a.clone()), &mut never).is_empty(), "the same act on the same volume by the same session: once");
        let u = judged_now(&snap, &mut told, on, Some([17; 8]), FAN_MODIFY | FAN_OPEN, Writer::Session(a.clone()), &mut never);
        assert_eq!(u.iter().map(|u| u.act).collect::<Vec<_>>(), [Act::Open], "a merged event told only of the act not told before");
        let u = judged_now(&snap, &mut told, on, Some([40; 8]), FAN_OPEN, Writer::Session(a.clone()), &mut never);
        assert_eq!((u.len(), u[0].class), (1, Class::Shared), "another volume, told for itself");
        assert!(judged_now(&snap, &mut told, on, Some([9; 8]), FAN_MODIFY, Writer::Session(a.clone()), &mut never).is_empty(), "a file system no volume was marked on");
        assert!(judged_now(&snap, &mut told, on, None, FAN_MODIFY, Writer::Session(a.clone()), &mut never).is_empty(), "a notification that names no file system");
        assert!(judged_now(&snap, &mut told, on, Some([17; 8]), FAN_CREATE, Writer::Session(tag("claude_code.300.7")), &mut never).is_empty(), "a rule R-013's own note is no use of a volume");
        // Nobody in a session, and nobody lineage knows: nothing, whatever the volume.
        let mut fresh = Told::default();
        assert!(judged_now(&snap, &mut fresh, on, Some([17; 8]), FAN_MODIFY, Writer::NoSession, &mut never).is_empty(), "the developer's own: not ours");
        assert!(judged_now(&snap, &mut fresh, on, Some([17; 8]), FAN_MODIFY, Writer::Unknown, &mut never).is_empty());
        assert!(fresh.seen.is_empty(), "and neither is remembered");
        // The session's project is on the volume: its own, never told, and
        // another session is.
        let mut own_usb = |_: &AgentTag, vol: &Marked| vol.point == "/media/dev/usb";
        assert!(judged_now(&snap, &mut fresh, on, Some([17; 8]), FAN_MODIFY | FAN_OPEN, Writer::Session(a.clone()), &mut own_usb).is_empty(), "the volume that holds the project");
        assert_eq!(judged_now(&snap, &mut fresh, on, Some([40; 8]), FAN_MODIFY, Writer::Session(a.clone()), &mut own_usb).len(), 1, "another volume is told");
        let mut other = |tag: &AgentTag, vol: &Marked| tag.session == "claude_code.200.5" && vol.point == "/media/dev/usb";
        assert_eq!(judged_now(&snap, &mut fresh, on, Some([17; 8]), FAN_MODIFY, Writer::Session(tag("claude_code.300.7")), &mut other).len(), 1, "a session whose project is elsewhere is told");
        // Off: nothing.
        assert!(judged_now(&snap, &mut Told::default(), Setting::Off, Some([17; 8]), FAN_MODIFY, Writer::Session(a), &mut never).is_empty(), "off judges none");
    }

    /// A session's project is on a volume by the mount table alone: the
    /// mount with the longest point that holds it, a folder that merely begins
    /// as a mount point does not, a later mount at one point hides an earlier,
    /// and a bind mount of the device counts as the device.
    #[test]
    fn a_project_is_placed_on_a_volume_by_the_mount_table_with_no_call_to_the_volume() {
        let all = volumes();
        let usb = marked_of(&at(&all, "/media/dev/usb"), 17);
        let nas = marked_of(&at(&all, "/mnt/nas"), 40);
        let mounts = parse(TABLE);
        assert!(holds_project(&mounts, &usb, "/media/dev/usb"), "the mount point itself");
        assert!(holds_project(&mounts, &usb, "/media/dev/usb/work/app"), "a folder under it");
        assert!(holds_project(&mounts, &usb, "/home/dev/photos/2024"), "a bind mount of the device, which is the device");
        assert!(!holds_project(&mounts, &usb, "/media/dev/usb2/app"), "a name that only begins as the mount point");
        assert!(!holds_project(&mounts, &usb, "/media/dev"), "the folder above");
        assert!(!holds_project(&mounts, &usb, "/home/dev/app"), "the root file system's");
        assert!(!holds_project(&mounts, &nas, "/media/dev/usb/work"), "another volume's");
        assert!(holds_project(&mounts, &nas, "/mnt/nas/app"));
        // A mount inside the volume's own folder takes its folders back.
        let nested = format!("{TABLE}60 28 0:50 / /media/dev/usb/cache rw - ext4 /dev/x rw\n");
        let mounts = parse(&nested);
        assert!(!holds_project(&mounts, &usb, "/media/dev/usb/cache/a"), "the deeper mount holds it");
        assert!(holds_project(&mounts, &usb, "/media/dev/usb/work"));
        // Two mounts at one point: the later one is what the path reaches.
        let hidden = "24 1 8:2 / / rw - ext4 /dev/sda2 rw\n28 24 8:17 / /mnt/x rw - vfat /dev/sdb1 rw\n29 24 8:2 / /mnt/x rw - ext4 /dev/sda2 rw\n";
        let mounts = parse(hidden);
        assert!(!holds_project(&mounts, &usb, "/mnt/x/app"), "the later mount hides the earlier");
        assert!(!holds_project(&[], &usb, "/mnt/x/app"), "no table, no volume");
        // A volume named at the root is the root file system: a project on it
        // is its own, and one on another mount is not.
        let table = parse(TABLE);
        let root = marked_of(&Volume { class: Class::Removable, why: Why::Listed, mount: table[0].clone(), ids: vec![table[0].id] }, 2);
        assert!(holds_project(&table, &root, "/home/dev/app"), "the root file system holds what no other mount does");
        assert!(!holds_project(&table, &root, "/media/dev/usb/work"), "and not what another mount holds");
    }

    /// A process read twice is one process unless both reads gave a start and
    /// the starts differ; a read that gave none says nothing against it.
    #[test]
    fn a_number_given_to_another_process_is_not_the_one_that_was_read() {
        assert!(same_process(Some(100), Some(100)));
        assert!(!same_process(Some(100), Some(250)), "the same number, another process");
        assert!(same_process(None, Some(100)), "no start then: not held against it");
        assert!(same_process(Some(100), None), "gone now, as a short-lived writer is: lineage's record speaks");
        assert!(same_process(None, None));
    }

    /// What the follower publishes is read whole by the worker, and what the
    /// reader sends the worker takes a bounded number at a time.
    #[test]
    fn the_snapshot_is_replaced_whole_and_the_candidates_are_taken_a_few_at_a_time() {
        let shared = Shared::default();
        let before = shared.get();
        assert!(before.marked.is_empty() && before.mounts.is_empty());
        let all = volumes();
        shared.set(snapshot_of(&[at(&all, "/mnt/nas")], &[40]));
        assert!(before.marked.is_empty(), "a snapshot held does not change under its reader");
        assert_eq!(shared.get().by_fsid(&[40; 8]).map(|m| m.point.as_str()), Some("/mnt/nas"));
        assert!(shared.get().by_fsid(&[1; 8]).is_none());
        let (tx, rx) = std::sync::mpsc::channel();
        let mut judge = Judge::new(Setting::Told, Arc::new(Shared::default()), rx);
        for pid in 0..JUDGED_PER_DRAIN as u32 + 6 {
            tx.send(Candidate { pid, start: None, fsid: [1; 8], mask: crate::notes::FAN_OPEN }).expect("sent");
        }
        let first = judge.take(JUDGED_PER_DRAIN);
        assert_eq!((first.len(), first[0].pid), (JUDGED_PER_DRAIN, 0), "no more than the bound, oldest first");
        assert_eq!(judge.take(JUDGED_PER_DRAIN).len(), 6, "the rest at the next");
        assert!(judge.take(JUDGED_PER_DRAIN).is_empty());
        assert_eq!(mask_of(&[Act::Write]), crate::notes::FAN_MODIFY);
        assert_eq!(acts_of(mask_of(&[Act::Write, Act::Open])), [Act::Write, Act::Open], "a mask says what its acts say");
    }

    /// The daemon judges a use through the functions held here, on what the
    /// follower's thread and the reader's gave, and itself makes no call to
    /// a volume: no statfs, no mark, no read of the mount table for them,
    /// before the marks that answer opens or while one waits. No host build
    /// compiles the daemon, so its source is held.
    #[test]
    fn the_daemon_judges_a_use_from_what_the_follower_and_reader_gave_and_calls_no_volume() {
        let daemon = include_str!("daemon.rs");
        let once = |text: &str| assert_eq!(daemon.matches(text).count(), 1, "{text}");
        once("crate::volumes::judged(");
        once("crate::volumes::holds_project(&snap.mounts, vol, &p)");
        once("crate::volumes::same_process(c.start, crate::procfs::start_of(pid))");
        once("crate::outside::tell::volume_lines(u.act, u.class, &u.point, pid, &exe, &u.tag)");
        once("    drain_volumes(n, &mut j);\n");
        // The worker reaches no volume: none of the calls that can wait on a
        // share is made by a function the worker runs.
        for text in ["refresh_volumes", "mark_volume", "unmark_volume", "fsid_of"] {
            assert!(!daemon.contains(text), "daemon.rs has {text}: a call that could wait on a share, on the worker or in the start");
        }
        let body = |name: &str| daemon.split(name).nth(1).unwrap_or("").split("\nfn ").next().unwrap_or("").to_owned();
        let on_volume = body("fn on_volume(");
        assert!(!on_volume.contains("statfs") && !on_volume.contains("charge("), "a told use costs no call and is never charged to the tripwire");
        // R-013's note is not a volume's: its handler keeps to its own masks.
        let on_note = body("fn on_note(");
        assert!(!on_note.contains("VOLUME_MASK") && !on_note.contains("on_volume"), "a use of a volume is no note of R-013's group");
        // The lineage lookup is asked for only once the file system is a
        // volume marked: it is the writer closure's, which `judged` calls
        // after it has found the volume.
        let at = |text: &str| on_volume.find(text).expect(text);
        assert!(at("procs.writer(pid)") > at("&mut cx,"), "the writer is looked up inside `judged`, not before it");
        assert!(!on_volume.split("&mut cx,").next().unwrap_or("").contains("writer("), "no lineage lookup before `judged`");
        once("crate::volfollow::spawn(");
    }

    /// A table longer than the most read is cut there, at its last whole line:
    /// the part of a line that is left is no mount, a table that is exactly
    /// the most is whole, and where it was cut is said in words.
    #[test]
    fn a_table_longer_than_the_most_read_is_cut_at_a_whole_line_and_says_where() {
        let a = b"24 1 8:2 / / rw - ext4 /dev/sda2 rw\n";
        let b = b"28 24 8:17 / /media/dev/usb rw - vfat /dev/sdb1 rw\n";
        let c = b"29 24 0:40 / /mnt/nas rw - nfs4 nas:/export rw\n";
        let all: Vec<u8> = [&a[..], &b[..], &c[..]].concat();
        let whole = read_table_from(&mut std::io::Cursor::new(all.clone()), all.len() as u64).expect("read");
        assert_eq!((whole.mounts.len(), whole.cut_bytes, whole.is_cut(), whole.cut_words()), (3, None, false, None), "exactly the most is whole");
        let cut = read_table_from(&mut std::io::Cursor::new(all.clone()), (a.len() + b.len() + 10) as u64).expect("read");
        assert_eq!(cut.mounts.iter().map(|m| m.id).collect::<Vec<_>>(), [24, 28], "the part of the third line is no mount");
        assert!(cut.is_cut() && cut.cut_bytes.is_some() && cut.skipped == 0, "{cut:?}");
        let exact_line = read_table_from(&mut std::io::Cursor::new(all.clone()), (a.len() + b.len()) as u64).expect("read");
        assert_eq!(exact_line.mounts.len(), 2, "cut at a line's end: both lines are whole");
        assert!(exact_line.is_cut(), "and the table is still said cut, since more follows");
        let none = read_table_from(&mut std::io::Cursor::new(all), 5).expect("read");
        assert!(none.mounts.is_empty() && none.is_cut(), "a first line longer than the most is no mount");
        let big = Table { cut_bytes: Some(32 * 1024 * 1024), ..Table::default() };
        assert_eq!(big.cut_words().as_deref(), Some("32 MiB"));
        assert_eq!(Table { truncated: true, ..Table::default() }.cut_words(), Some(format!("{LINES_MAX} lines")));
        // Over a source that gives its bytes a few at a time.
        struct Slow(Vec<u8>);
        impl std::io::Read for Slow {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.0.len().min(7).min(buf.len());
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0.drain(..n);
                Ok(n)
            }
        }
        let slow = read_table_from(&mut Slow([&a[..], &b[..]].concat()), 1 << 20).expect("read");
        assert_eq!(slow.mounts.len(), 2);
    }

    /// A `fuseblk` mount is a disk: judged by its disk's attribute, not taken
    /// for a share, while a FUSE file system of a share's kind is a share.
    #[test]
    fn a_fuseblk_mount_is_a_disk_and_a_fuse_share_is_a_share() {
        let text = "24 1 8:2 / / rw - ext4 /dev/sda2 rw\n30 24 8:17 / /media/dev/ntfs rw - fuseblk /dev/sdb1 rw\n31 24 0:42 / /mnt/ssh rw - fuse.sshfs d@b:/ rw\n";
        let found: Vec<(String, Class, Why)> = classify(text, &Config::default(), &removable).into_iter().map(|v| (v.mount.point, v.class, v.why)).collect();
        assert_eq!(found, [("/media/dev/ntfs".to_owned(), Class::Removable, Why::Disk), ("/mnt/ssh".to_owned(), Class::Shared, Why::Type)]);
    }

    /// What the table gives for the one good line among the bytes, the
    /// others gone or lost, is the one mount it names.
    const GOOD: &[u8] = b"28 24 8:17 / /media/dev/usb rw,nosuid shared:21 - vfat /dev/sdb1 rw\n";

    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    /// A table with a byte in a mount point or a source that is not UTF-8
    /// loses no mount: every other line is read, the bad one read lossily
    /// with the point's own bytes kept for an open, and a line that cannot
    /// be read at all is skipped and counted, never ending the reading.
    #[test]
    fn a_table_with_bytes_that_are_not_text_loses_no_other_mount() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"24 1 8:2 / / rw - ext4 /dev/sda2 rw\n");
        bytes.extend_from_slice(b"40 24 0:50 / /mnt/caf\xe9\\040x rw - fuse.sshfs dev\xffbox:/srv rw\n");
        bytes.extend_from_slice(b"41 24 0:51 / /mnt/nul\0here rw - nfs4 nas:/e rw\n");
        bytes.extend_from_slice(b"\xff\xfe\xfd\n");
        bytes.extend_from_slice(b"42 24 0:52 / /mnt/ok rw - nfs4 nas:/e rw\n");
        bytes.extend_from_slice(b"43 24 x:y / /mnt/bad rw - nfs4 nas:/e rw\n");
        bytes.extend_from_slice(b"44 24 0:53 / /mnt/last rw - cifs //w/s rw");
        let t = parse_table(&bytes);
        assert_eq!(t.mounts.iter().map(|m| m.id).collect::<Vec<_>>(), [24, 40, 42, 44]);
        assert_eq!(t.skipped, 3, "the NUL, the bytes with no fields and the bad device, each counted once");
        assert!(!t.truncated);
        let odd = &t.mounts[1];
        assert_eq!(odd.raw, b"/mnt/caf\xe9 x", "the point's bytes, the escape undone");
        assert_eq!(odd.point, "/mnt/caf\u{FFFD} x");
        assert_eq!(odd.source, "dev\u{FFFD}box:/srv");
        assert_eq!(odd.fstype, "fuse.sshfs");
        let vols = classify_mounts(&t.mounts, &Config::default(), &|_, _| None);
        assert_eq!(vols.iter().map(|v| v.mount.id).collect::<Vec<_>>(), [40, 42, 44], "classed as the others are");
        assert_eq!(parse_table(b"").mounts.len() + parse_table(b"\n\n").mounts.len(), 0);
    }

    /// Whatever the bytes of the mount table are, reading them never panics,
    /// never takes long and returns no more than a bounded result, and a good
    /// line among bad ones is never lost: random bytes, a million short lines,
    /// a line of ten megabytes, escapes in every place, and lines made of the
    /// fields' own pieces put wrong.
    #[test]
    fn reading_any_bytes_of_the_mount_table_is_bounded_and_loses_no_good_line() {
        let began = std::time::Instant::now();
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        for round in 0..200 {
            let n = (xorshift(&mut seed) % 600) as usize;
            let mut bytes: Vec<u8> = (0..n).map(|_| (xorshift(&mut seed) % 256) as u8).collect();
            if round % 3 == 0 {
                bytes.extend_from_slice(b"\n");
                bytes.extend_from_slice(GOOD);
                bytes.extend_from_slice(b"\x00\xff\n");
            }
            let t = parse_table(&bytes);
            assert!(t.mounts.len() <= LINES_MAX && t.skipped <= LINES_MAX + 1);
            if round % 3 == 0 {
                assert!(t.mounts.iter().any(|m| m.id == 28 && m.point == "/media/dev/usb"), "round {round}: the good line is lost");
            }
        }
        let pieces: [&[u8]; 14] = [b"28", b"24", b"8:17", b"/", b"/mnt/x", b"rw", b"-", b"ext4", b"/dev/x", b"\\040", b"\\", b"\xff", b":", b"shared:1"];
        for _ in 0..2000 {
            let mut line = Vec::new();
            for _ in 0..(xorshift(&mut seed) % 14) {
                line.extend_from_slice(pieces[(xorshift(&mut seed) % 14) as usize]);
                line.push(b' ');
            }
            line.push(b'\n');
            line.extend_from_slice(GOOD);
            let t = parse_table(&line);
            assert!(t.mounts.iter().any(|m| m.id == 28), "{line:?}");
        }
        // A million short lines: no more than the bound is read, the rest said.
        let short = b"x\n".repeat(1_000_000);
        let one = std::time::Instant::now();
        let t = parse_table(&short);
        assert!(one.elapsed() < std::time::Duration::from_secs(1), "a million short lines took {:?}", one.elapsed());
        assert!(t.truncated && t.mounts.is_empty() && t.skipped <= LINES_MAX, "{} {}", t.skipped, t.truncated);
        let mut flood = b"x\n".repeat(LINES_MAX - 1);
        flood.extend_from_slice(GOOD);
        assert_eq!(parse_table(&flood).mounts.len(), 1, "a good line within the bound is read");
        // A line of ten megabytes is one line skipped, and the lines either side are read.
        let mut huge = GOOD[..GOOD.len() - 1].to_vec();
        huge.extend_from_slice(&vec![b'a'; 10 * 1024 * 1024]);
        huge.push(b'\n');
        huge.extend_from_slice(b"29 24 0:40 / /mnt/nas rw - nfs4 nas:/e rw\n");
        let one = std::time::Instant::now();
        let t = parse_table(&huge);
        assert!(one.elapsed() < std::time::Duration::from_secs(1), "a line of ten megabytes took {:?}", one.elapsed());
        assert_eq!(t.mounts.len(), 1, "the line the huge one stands in is the one lost");
        assert_eq!((t.mounts[0].id, t.skipped), (29, 1));
        let mut huge2 = GOOD[..GOOD.len() - 1].to_vec();
        huge2.extend_from_slice(&vec![b'a'; 10 * 1024 * 1024]);
        let t = parse_table(&huge2);
        assert_eq!(t.mounts.len(), 0, "a good line with a huge tail is one line: not read");
        let escapes = b"50 24 0:60 /a\\040b /mnt/a\\040b\\011c\\134d rw - nfs4 nas:/a\\040b rw\n";
        let t = parse_table(escapes);
        assert_eq!((t.mounts[0].raw.as_slice(), t.mounts[0].root.as_str(), t.mounts[0].source.as_str()), (&b"/mnt/a b\tc\\d"[..], "/a b", "nas:/a b"));
        // What is kept is bounded by what was given, bytes that are not text
        // included: a megabyte of lines of such bytes holds no more than four
        // times that of strings.
        let odd: Vec<u8> = b"52 24 0:62 / /mnt/\xff\xfe\xfd rw - fuse.x \xff:/\xfe rw\n".repeat(20_000);
        let one = std::time::Instant::now();
        let t = parse_table(&odd);
        assert!(one.elapsed() < std::time::Duration::from_secs(1), "a megabyte of such lines took {:?}", one.elapsed());
        let kept: usize = t.mounts.iter().map(|m| m.raw.len() + m.point.len() + m.root.len() + m.fstype.len() + m.source.len()).sum();
        assert_eq!(t.mounts.len(), 20_000);
        assert!(kept <= 4 * odd.len(), "{kept} bytes kept of {}", odd.len());
        let literal = parse_table(b"51 24 0:61 / /mnt/a\\12x\\9zz\\ rw - nfs4 nas:/e rw\n");
        assert_eq!(literal.mounts[0].raw, b"/mnt/a\\12x\\9zz\\", "a backslash that is no octal escape stays as it is");
        assert!(began.elapsed() < std::time::Duration::from_secs(5), "{:?}", began.elapsed());
    }

    /// One read of ten megabytes and of a million lines comes in well under
    /// a second, and the classing of a thousand mounts is linear: one table
    /// of ten times the mounts takes little longer than ten tables. All ten
    /// are held at once, so that both sides use as much memory.
    #[test]
    fn classing_is_linear_in_the_number_of_mounts() {
        let table = |n: usize| -> String { (0..n).map(|i| format!("{} 24 0:{} / /mnt/m{i} rw - nfs4 nas:/e{i} rw\n", 100 + i, 100 + i)).collect() };
        let timed = |tables: usize, n: usize| {
            let parsed: Vec<_> = (0..tables).map(|_| parse_table(table(n).as_bytes())).collect();
            let began = crate::cputime::thread_time();
            let vols: Vec<_> = parsed.iter().map(|t| classify_mounts(&t.mounts, &Config::default(), &|_, _| None)).collect();
            let took = crate::cputime::thread_time() - began;
            assert!(vols.iter().all(|v| v.len() == n));
            took
        };
        let best = |tables: usize, n: usize| (0..3).map(|_| timed(tables, n)).min().unwrap_or_default();
        let small = best(10, 2000).max(std::time::Duration::from_millis(2));
        let big = best(1, 20000);
        assert!(big < small * 4, "{small:?} for ten tables of 2,000 mounts, {big:?} for one of 20,000: more than linear");
        let began = crate::cputime::thread_time();
        let long: Vec<u8> = b"x\n".repeat(1_000_000);
        let _ = parse_table(&long);
        let took = crate::cputime::thread_time() - began;
        assert!(took < std::time::Duration::from_secs(1), "{took:?}");
    }

    /// A use of a file system no volume was marked on, or while the setting
    /// is off, asks nothing of lineage: the writer is looked up, and the
    /// project placed, only for a volume that is marked.
    #[test]
    fn a_use_of_a_file_system_that_is_no_marked_volume_asks_for_no_writer() {
        use crate::notes::FAN_MODIFY;
        use crate::procs::Writer;
        let all = volumes();
        let snap = snapshot_of(&[at(&all, "/media/dev/usb")], &[17]);
        let asked = std::cell::Cell::new(0u32);
        let mut told = Told::default();
        let mut ask = |_: &mut ()| {
            asked.set(asked.get() + 1);
            Writer::Session(tag("claude_code.200.5"))
        };
        let mut none = |_: &mut (), _: &AgentTag, _: &Marked| false;
        assert!(judged(&snap, &mut told, Setting::Told, Some([9; 8]), FAN_MODIFY, &mut (), &mut ask, &mut none).is_empty());
        assert!(judged(&snap, &mut told, Setting::Told, None, FAN_MODIFY, &mut (), &mut ask, &mut none).is_empty());
        assert!(judged(&snap, &mut told, Setting::Off, Some([17; 8]), FAN_MODIFY, &mut (), &mut ask, &mut none).is_empty());
        assert_eq!(asked.get(), 0, "no lineage lookup for what is not ours");
        assert_eq!(judged(&snap, &mut told, Setting::Told, Some([17; 8]), FAN_MODIFY, &mut (), &mut ask, &mut none).len(), 1);
        assert_eq!(asked.get(), 1, "one for a volume marked");
    }

    /// The two rows of the coverage map R-036 stands on, each by the mount
    /// table lines that make the volume: T1025, a removable disk, by its
    /// disk's `removable` attribute of 1, a bind mount of a folder on it
    /// beside; T1039, a share, by its file system's type, an nfs4 line and a
    /// cifs line each. A volume is judged as what it is and by what makes it
    /// so; a session's first open of it is told once, and a write is another
    /// act; another session is told; the session's own volume, the
    /// developer's use and the setting off are not.
    #[test]
    fn the_rows_t1025_and_t1039_are_a_sessions_first_open_of_a_removable_disk_or_a_share_told_once() {
        use crate::notes::{FAN_MODIFY, FAN_OPEN};
        use crate::procs::Writer;
        struct Row {
            id: &'static str,
            lines: &'static str,
            point: &'static str,
            class: Class,
            why: Why,
            /// The same table with the one thing that makes the volume changed.
            unmade: &'static [(&'static str, &'static str)],
        }
        const ROWS: [Row; 3] = [
            Row {
                id: "T1025",
                lines: "28 24 8:17 / /media/dev/usb rw,nosuid,nodev,relatime shared:21 - vfat /dev/sdb1 rw\n33 24 8:17 /photos /home/dev/photos rw,nosuid,nodev,relatime shared:21 - vfat /dev/sdb1 rw\n",
                point: "/media/dev/usb",
                class: Class::Removable,
                why: Why::Disk,
                unmade: &[("8:17", "8:2")],
            },
            Row { id: "T1039", lines: "29 24 0:40 / /mnt/nas rw,relatime shared:22 - nfs4 nas:/export rw,vers=4.2\n", point: "/mnt/nas", class: Class::Shared, why: Why::Type, unmade: &[("nfs4", "ext4")] },
            Row { id: "T1039", lines: "30 24 0:41 / /mnt/win rw,relatime shared:23 - cifs //win/share rw,vers=3.1.1\n", point: "/mnt/win", class: Class::Shared, why: Why::Type, unmade: &[("cifs", "ext4")] },
        ];
        let root = "24 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n";
        for row in &ROWS {
            let what = format!("{} {}", row.id, row.point);
            let table = format!("{root}{}", row.lines);
            let vols = classify(&table, &Config::default(), &removable);
            assert_eq!(vols.len(), 1, "{what}: the bind mount of a disk is not another volume");
            assert_eq!((vols[0].mount.point.as_str(), vols[0].class, vols[0].why), (row.point, row.class, row.why), "{what}");
            for (from, to) in row.unmade {
                let other = table.replacen(from, to, 2);
                assert!(classify(&other, &Config::default(), &removable).is_empty(), "{what}: with {from} as {to} it is no volume");
            }
            assert!(classify(&table, &Config::default(), &|_, _| Some(false)).iter().all(|v| v.why == Why::Type), "{what}: a disk that says it is fixed is not removable");
            assert!(classify(&table, &Config { own: vec![row.point.into()], ..Config::default() }, &removable).is_empty(), "{what}: the developer's own is never judged");
            let snap = Snapshot { marked: vec![marked_of(&vols[0], 17)], mounts: parse(&table) };
            let a = tag("claude_code.200.5");
            let mut never = |_: &AgentTag, _: &Marked| false;
            let mut told = Told::default();
            let on = Setting::Told;
            let opened = judged_now(&snap, &mut told, on, Some([17; 8]), FAN_OPEN, Writer::Session(a.clone()), &mut never);
            assert_eq!(opened.len(), 1, "{what}: the first open is told");
            assert_eq!((opened[0].act, opened[0].class, opened[0].point.as_str()), (Act::Open, row.class, row.point), "{what}");
            assert_eq!((opened[0].decision.would, opened[0].decision.rule, opened[0].decision.reason), (Verdict::Log, Some("R-036"), reason(row.class, Act::Open)), "{what}");
            assert!(judged_now(&snap, &mut told, on, Some([17; 8]), FAN_OPEN, Writer::Session(a.clone()), &mut never).is_empty(), "{what}: once for the session and the volume");
            let wrote = judged_now(&snap, &mut told, on, Some([17; 8]), FAN_MODIFY, Writer::Session(a.clone()), &mut never);
            assert_eq!(wrote.iter().map(|u| u.act).collect::<Vec<_>>(), [Act::Write], "{what}: a write is its own act");
            let other = judged_now(&snap, &mut told, on, Some([17; 8]), FAN_OPEN, Writer::Session(tag("claude_code.300.7")), &mut never);
            assert_eq!(other.len(), 1, "{what}: another session is told");
            let mut own = |_: &AgentTag, _: &Marked| true;
            assert!(judged_now(&snap, &mut Told::default(), on, Some([17; 8]), FAN_OPEN, Writer::Session(a.clone()), &mut own).is_empty(), "{what}: the volume that holds the session's project");
            assert!(judged_now(&snap, &mut Told::default(), on, Some([17; 8]), FAN_OPEN, Writer::NoSession, &mut never).is_empty(), "{what}: the developer's own use");
            assert!(judged_now(&snap, &mut Told::default(), Setting::Off, Some([17; 8]), FAN_OPEN, Writer::Session(a.clone()), &mut never).is_empty(), "{what}: off");
            assert!(decide(Setting::Off, Some(&a), &snap.marked[0], Act::Open, || false, &mut Told::default()).is_none(), "{what}: off, as the decision itself says");
            assert!(decide(Setting::Told, Some(&a), &snap.marked[0], Act::Open, || false, &mut Told::default()).is_some(), "{what}: told, the same decision");
        }
        assert_eq!(Class::Removable.words(), "removable volume");
        assert_eq!(Class::Shared.words(), "shared folder");
        assert_ne!(reason(Class::Removable, Act::Open), reason(Class::Shared, Act::Open));
    }
}
