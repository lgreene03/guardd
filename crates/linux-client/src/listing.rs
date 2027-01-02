//! The exposure inventory on Linux: every TCP socket listening and every
//! UDP socket that waits, from
//! `sock_diag` (`inet.rs`), each joined by its inode to every process that
//! holds it, and each such listener classified by `policy::listen`. It
//! tells only: nothing here refuses or allows anything.
//!
//! `guardd-linux` lists as root, so it reads every account's processes, on
//! a helper thread of its own, never on the worker. A listing has one
//! deadline, [`BUDGET`] from its start, which its steps check as they go:
//! the sockets, the walk, the program checks, the holders, the search of
//! threads, the worker's answer and the classification. Past it, the
//! listing keeps what it made and says it ran out of its time; the few
//! steps that run on past it are each bounded, a few parents' and starts'
//! reads and the reply's fitting among them. One listing runs at a time; one
//! that ended in the last [`AGAIN`] is given again; an asker waits at most
//! [`WAIT`] and is then given the last listing, said to be late and not whole;
//! and the status's summary never waits on a listing being made, as on macOS
//! (`crates/es-client/src/listing.rs`). The worker is asked once per
//! listing, for the generation and session of the holders it keeps.
//!
//! A listener's arguments are read to classify it and then dropped, one
//! holder's at a time: they can carry a token, so no listing holds them.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use control::listening::in_one_reply;
pub use control::listening::{MAX_LISTED, in_turn};
use control::protocol::{Listening, Listing};
use model::AgentKind;
use policy::listen::{LinuxClass, LinuxListener, Origin};

use crate::inet::{Inet, Proto};

/// How long a listing may take, from its start.
pub const BUDGET: Duration = Duration::from_millis(1500);
/// A listing made this recently is given again rather than made anew.
pub const AGAIN: Duration = Duration::from_secs(5);
/// The most bytes of a path a listing keeps.
const MAX_PATH: usize = 1024;

/// Of a holder's arguments, those in the first [`MAX_CMDLINE`] bytes of
/// `/proc/PID/cmdline` are judged, however many, each cut to [`MAX_ARG`]
/// bytes: the risky patterns look at a program's options and script.
/// They are held for one holder at a time, and dropped once its sockets
/// are classified. A holder whose arguments run on past MAX_CMDLINE is said,
/// and the listing is then not whole.
pub const MAX_ARG: usize = 1024;
pub const MAX_CMDLINE: usize = 64 * 1024;
/// The most pairs of a socket and a process holding it one listing reads,
/// past which only a socket's first holder is read. A plan, bounding what
/// a session's many sharers of its sockets cost.
pub const MAX_PAIRS: usize = 1 << 16;
/// The most processes a listing reads as holders of one socket, the rest
/// counted: systemd and the service it hands a socket to are two, and a
/// session's many forks of one server add nothing the first of them does
/// not show.
pub const MAX_PER_SOCKET: usize = 16;
/// The most holders one listing reads, in turn from each account's
/// sockets, the rest counted. With MAX_PATH, it bounds what the holders kept
/// for their listeners hold, each its path, cgroup and script, all cut.
pub const MAX_HOLDERS: usize = 4096;
/// The most listeners one listing keeps for its views, in turn from each
/// account's and each place's, the rest counted.
pub const MAX_KEPT: usize = 4 * MAX_LISTED;
/// The most processes the worker is asked about for one listing: the
/// holders of the listeners kept alone, so that one listing costs the
/// worker a bounded pass.
pub const MAX_ASKED: usize = MAX_KEPT;

/// A process's arguments from the first bytes of `/proc/PID/cmdline`,
/// within the bounds above, and whether the area ran on past them: `area`
/// is read to one byte more than MAX_CMDLINE to tell.
pub fn bounded_args(area: &[u8]) -> (Vec<String>, bool) {
    let cut = area.len() > MAX_CMDLINE;
    let area = &area[..area.len().min(MAX_CMDLINE)];
    let area = area.strip_suffix(&[0]).unwrap_or(area);
    if area.is_empty() {
        return (Vec::new(), cut);
    }
    (area.split(|b| *b == 0).map(|a| String::from_utf8_lossy(&a[..a.len().min(MAX_ARG)]).into_owned()).collect(), cut)
}

/// Whether `uid` is one of the system's own accounts, root among them,
/// whose listeners any account may see: below 1000, the first person's
/// account on Ubuntu (`UID_MIN` in its `/etc/login.defs`), or `nobody`.
pub fn system_account(uid: u32) -> bool {
    uid < 1000 || uid == 65534
}

/// A process that holds a socket, as `/proc` gives it now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Holder {
    pub pid: u32,
    pub ppid: u32,
    /// Its effective user ID.
    pub uid: u32,
    /// Its start, in clock ticks after boot, to tell it from a later
    /// process given its number.
    pub start: u64,
    /// Its program, as `/proc/PID/exe` names it.
    pub path: String,
    /// Its arguments, argv[0] first.
    pub args: Vec<String>,
    /// Its arguments ran on past those read.
    pub args_cut: bool,
    /// Its cgroup in the unified hierarchy, the `0::` line of
    /// `/proc/PID/cgroup`.
    pub cgroup: Option<String>,
    /// Its network namespace's inode.
    pub net_ns: Option<u64>,
}

/// What the walk of every process's descriptors found: each process's
/// socket inodes, how many processes it read, and whether every one was
/// read whole, in time.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Walk {
    pub held: Vec<(u32, Vec<u32>)>,
    pub processes: usize,
    pub whole: bool,
    /// Processes in network namespaces other than the daemon's, whose
    /// sockets the listing does not read.
    pub other_net: usize,
    /// Container engines found running, by their program's name.
    pub engines: Vec<String>,
    /// A few of the programs in other network namespaces, by name.
    pub other_net_names: Vec<String>,
    /// Holders past their socket's share, counted, not kept.
    pub beyond_share: usize,
    /// Those holders, by process and socket inode, for the exposed kind's
    /// marking alone, which reads nothing more of them: a prefork server's
    /// workers past the first sixteen. At most [`MAX_BEYOND`], past which
    /// `beyond_cut`.
    pub beyond: Vec<(u32, u32)>,
    pub beyond_cut: bool,
    /// Why the walk is not whole, each in words.
    pub notes: Vec<String>,
}

/// What stopped a walk short, counted as it went.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stops {
    /// `/proc` itself could not be read.
    pub unreadable: bool,
    /// The walk ran out of its time, after reading so many processes.
    pub out_of_time: Option<usize>,
    /// Processes holding more descriptors than a listing reads of each.
    pub fds_cut: usize,
    /// Holders not kept past MAX_PAIRS.
    pub pairs_cut: usize,
}

/// The most holders past their socket's share the walk keeps for the
/// marking, by process and inode alone: what a session sharing one socket
/// among many forks can make it hold.
pub const MAX_BEYOND: usize = 1 << 16;

/// The most descriptors read of one process or thread. A plan, a bound on
/// what one process can make the walk read.
pub const MAX_FDS: usize = 1 << 16;

/// Why a walk is not whole, each in words, with what it means for a
/// socket said to be held by no process.
pub fn walk_notes(s: &Stops) -> Vec<String> {
    let mut out = Vec::new();
    if s.unreadable {
        out.push("/proc could not be read, so no process was found holding any socket.".to_owned());
    }
    if let Some(n) = s.out_of_time {
        out.push(format!(
            "The walk of processes ran out of its time after {}, so a socket held by one it did not reach is said to be held by no process.",
            plural(n, "process", "processes")
        ));
    }
    if s.fds_cut > 0 {
        out.push(format!(
            "{} more descriptors than the {MAX_FDS} a listing reads of each, so a socket past them is said to be held by no process.",
            plural(s.fds_cut, "process holds", "processes hold")
        ));
    }
    if s.pairs_cut > 0 {
        out.push(format!("More processes hold these sockets than the walk keeps, {MAX_PAIRS} pairs, so past them only a socket's first holder is kept."));
    }
    out
}

/// A few names, as words: `a`, `a and b`, `a, b and c`.
fn named(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// Generation and session, as lineage holds them, of each process asked.
pub type Lineage = HashMap<u32, (u32, Option<(String, AgentKind)>)>;

/// How the threads of every process are read for sockets no first thread
/// holds: each process and the inodes of those sockets it holds, and
/// whether every thread was read.
pub type Threads<'a> = dyn Fn(&BTreeSet<u32>, Instant) -> (Vec<(u32, Vec<u32>)>, bool) + 'a;

/// What a holder's program is, judged by its file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Judged {
    /// Its file and every folder above it are root's alone.
    pub root_alone: bool,
    /// A package owns it.
    pub packaged: bool,
    /// The package check stopped before it could say.
    pub unchecked: bool,
    /// Its file has been replaced or removed since it started.
    pub replaced: bool,
}

/// Where a listing reads what it does not find in the sockets themselves.
pub struct Sources<'a> {
    /// A holder, read now; None if it has ended or cannot be read.
    pub holder: &'a dyn Fn(u32) -> Option<Holder>,
    /// A holder's program judged by its file, by the deadline given.
    pub judge: &'a dyn Fn(&Holder, Instant) -> Judged,
    /// A process's program, for a holder's parent.
    pub parent: &'a dyn Fn(u32) -> Option<String>,
    /// Each process's generation and session, from the worker, once, by
    /// the deadline given; None where it did not answer.
    pub lineage: &'a dyn Fn(&[u32], Instant) -> Option<Lineage>,
    /// A process's start now, to tell that a holder is still the one read.
    pub start_of: &'a dyn Fn(u32) -> Option<u64>,
    /// The holders of these inodes among every process's threads, for the
    /// sockets no process's first thread holds, by the deadline given.
    pub threads: &'a Threads<'a>,
    /// The SSH server's ports from its settings: `sshd_config` and
    /// `ssh.socket` (`outside::tables::ssh_ports`).
    pub ssh_ports: &'a BTreeSet<u16>,
}

fn cut(mut s: String) -> String {
    let mut end = s.len().min(MAX_PATH);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s
}

/// Each waiting socket's holders as a listing gathers them: at most
/// [`MAX_PER_SOCKET`] of one socket, and [`MAX_PAIRS`] in all, past which
/// only a socket's first holder is added, so that no socket is said to be
/// held by no process because others' are widely shared.
#[derive(Default)]
struct Pairs {
    by_inode: BTreeMap<u32, Vec<u32>>,
    n: usize,
    /// Holders past their socket's share, counted.
    beyond: usize,
    /// Holders past MAX_PAIRS, counted.
    cut: usize,
}

impl Pairs {
    /// Adds `pid` as a holder of `ino`; false where it is not added.
    fn add(&mut self, ino: u32, pid: u32) -> bool {
        let pids = self.by_inode.entry(ino).or_default();
        if pids.contains(&pid) {
            return false;
        }
        if pids.len() >= MAX_PER_SOCKET {
            self.beyond += 1;
            return false;
        }
        if self.n >= MAX_PAIRS && !pids.is_empty() {
            self.cut += 1;
            return false;
        }
        pids.push(pid);
        self.n += 1;
        true
    }
}

/// A holder to read: its socket's place and account, the socket by port,
/// protocol and inode, and the holder's number.
type ToRead = ((u8, u32), (u16, u8, u32), u32);

/// The order holders are read in: each account's sockets in turn, so that
/// one account's many holders use up no other's share of the reads. Each
/// process once.
fn read_order(waiting: &[&Inet], by_inode: &BTreeMap<u32, Vec<u32>>) -> Vec<u32> {
    let mut pairs: Vec<ToRead> = Vec::new();
    for s in waiting {
        for pid in by_inode.get(&s.inode).into_iter().flatten() {
            pairs.push(((u8::from(policy::listen::beyond_loopback(s.local.ip())), s.uid), (s.local.port(), proto_rank(s.proto), s.inode), *pid));
        }
    }
    let mut seen = std::collections::HashSet::new();
    in_turn(pairs, usize::MAX, |p| p.0, |p| (p.1, p.2)).into_iter().filter_map(|(_, _, pid)| seen.insert(pid).then_some(pid)).collect()
}

fn proto_rank(p: Proto) -> u8 {
    match p {
        Proto::Tcp => 0,
        Proto::Udp => 1,
    }
}

/// A pair of a socket and its holder, classified.
struct Entry {
    socket: Inet,
    pid: u32,
    class: LinuxClass,
}

/// A holder once read: kept, its arguments dropped, where any of its
/// sockets is listed; else only that it was read, or could not be.
enum Got {
    Kept(Box<Holder>, Option<String>),
    Nothing,
    Failed,
}

/// One listing's reading of its holders: each read once, its sockets
/// classified as it is read, then its arguments dropped, at most
/// [`MAX_HOLDERS`], by the deadline.
struct Pass<'s, 'a> {
    src: &'s Sources<'a>,
    waiting: &'s [&'s Inet],
    sockets_of: &'s BTreeMap<u32, Vec<usize>>,
    stop: Instant,
    ssh_ports: BTreeSet<u16>,
    got: HashMap<u32, Got>,
    entries: Vec<Entry>,
    /// systemd's reads, classified once every SSH port is known.
    systemd: Vec<(Holder, Judged, Option<String>, Vec<usize>)>,
    reads: usize,
    capped: BTreeSet<u32>,
    late: bool,
    args_cut: BTreeSet<u32>,
    unchecked: bool,
}

impl Pass<'_, '_> {
    fn classify(&mut self, h: &Holder, j: Judged, script: Option<&str>, at: &[usize]) -> bool {
        let mut listed = false;
        let patterns = policy::listen::Patterns::read(&h.path, &h.args, script);
        for &i in at {
            let s = self.waiting[i];
            let mut class = policy::listen::classify_linux(&LinuxListener {
                pid: h.pid,
                path: &h.path,
                patterns,
                tcp: s.proto == Proto::Tcp,
                local: s.local,
                root_alone: j.root_alone,
                packaged: j.packaged,
                ssh_port: self.ssh_ports.contains(&s.local.port()),
            });
            // A program replaced since it started is not known: neither
            // writable nor a package's.
            if j.replaced && h.pid != 1 {
                class.origin = Origin::Replaced;
                class.service = None;
            }
            if class.listed() || class.listed_on_loopback() {
                self.entries.push(Entry { socket: *s, pid: h.pid, class });
                listed = true;
            }
        }
        listed
    }

    /// Reads `pid` and classifies its sockets among `inodes`.
    fn read(&mut self, pid: u32, inodes: &[u32]) {
        if self.reads >= MAX_HOLDERS {
            if !self.got.contains_key(&pid) {
                self.capped.insert(pid);
            }
            return;
        }
        if Instant::now() >= self.stop {
            self.late = true;
            return;
        }
        self.reads += 1;
        let Some(h) = (self.src.holder)(pid) else {
            self.got.entry(pid).or_insert(Got::Failed);
            return;
        };
        let j = (self.src.judge)(&h, self.stop);
        self.unchecked |= j.unchecked;
        if h.args_cut {
            self.args_cut.insert(pid);
        }
        let script = lineage::script_argument(&h.path, &h.args).filter(|s| !s.is_empty()).map(|s| cut(s.to_owned()));
        let at: Vec<usize> = inodes.iter().flat_map(|i| self.sockets_of.get(i).into_iter().flatten().copied()).collect();
        // The SSH server's own ports, so that systemd's socket for it is
        // known when sshd holds it too.
        if j.root_alone && j.packaged && matches!(h.path.rsplit('/').next(), Some("sshd" | "sshd-session")) {
            for &i in &at {
                if self.waiting[i].proto == Proto::Tcp {
                    self.ssh_ports.insert(self.waiting[i].local.port());
                }
            }
        }
        if pid == 1 {
            self.systemd.push((h, j, script, at));
            return;
        }
        let listed = self.classify(&h, j, script.as_deref(), &at);
        self.keep(h, script, listed);
    }

    /// systemd's sockets, classified now that every SSH port is known.
    fn finish(&mut self) {
        for (h, j, script, at) in std::mem::take(&mut self.systemd) {
            let listed = self.classify(&h, j, script.as_deref(), &at);
            self.keep(h, script, listed);
        }
    }

    /// A holder read: its arguments dropped, since they can carry a token
    /// and many holders' together are what a session could make root's
    /// daemon hold; kept only where it is listed.
    fn keep(&mut self, mut h: Holder, script: Option<String>, listed: bool) {
        h.args = Vec::new();
        if listed {
            if !matches!(self.got.get(&h.pid), Some(Got::Kept(..))) {
                h.path = cut(h.path);
                h.cgroup = h.cgroup.map(cut);
                self.got.insert(h.pid, Got::Kept(Box::new(h), script));
            }
        } else {
            self.got.entry(h.pid).or_insert(Got::Nothing);
        }
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 { format!("1 {one}") } else { format!("{n} {many}") }
}

/// The listing of `sockets`, each that waits joined to the processes the
/// walk found holding it, by `stop`. It never drops a socket beyond
/// loopback for a holder it did not read: such a socket is listed as held
/// by a process the listing could not read. What it holds is bounded whatever
/// sessions hold: at most [`MAX_PER_SOCKET`] holders of one socket and
/// [`MAX_PAIRS`] pairs in all; at most [`MAX_HOLDERS`] holders read, in turn
/// from each account's sockets, each read once and its arguments dropped once
/// its sockets are classified; and at most [`MAX_KEPT`] listeners kept, in turn
/// from each account's and each place's. The search of threads for sockets no
/// first thread holds comes after, with the time left. Each bound reached, the
/// walk's and the search's among them, and the deadline, is said in the
/// listing's notes, and the listing is then not whole. Whether the program at
/// `path` is in a snap, a package's to Ubuntu: below a squashfs mount in
/// `/snap`, as `mountinfo`, this machine's own mount namespace's
/// `/proc/self/mountinfo`, gives them, which only root can make there, as snapd
/// does.
pub fn snap_mounted(path: &str, mountinfo: &str) -> bool {
    path.starts_with("/snap/")
        && mountinfo.lines().any(|line| {
            let mut fields = line.split(' ');
            let point = fields.nth(4).unwrap_or_default();
            let fstype = line.split_once(" - ").and_then(|(_, rest)| rest.split(' ').next());
            point.starts_with("/snap/") && fstype == Some("squashfs") && path.strip_prefix(point).is_some_and(|rest| rest.starts_with('/'))
        })
}

/// A holder of a socket that waits beyond loopback, and the socket's
/// account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    pub pid: u32,
    pub uid: u32,
}

/// What the exposed kind marks from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Marking {
    pub held: Vec<Held>,
    pub whole: bool,
}

/// The listing alone ([`build_marking`]), as the tests read it.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn build(sockets: &[Inet], sockets_whole: bool, walk: &Walk, src: &Sources<'_>, stop: Instant, listed_unix: u64, took: Duration) -> Listing {
    build_marking(sockets, sockets_whole, walk, src, stop, listed_unix, took).0
}

/// The listing, and what the exposed kind marks from: every holder of a
/// socket that waits beyond loopback, as the walk and the search of
/// threads found them, each once, taken before the holders' reads and the
/// kept entries' cap and order, which a session in the developer's own
/// account can fill. Whole where the sockets and the walk were read whole, no
/// holder was cut past the pairs' bound and the search of threads ended in
/// time.
#[allow(clippy::too_many_arguments)]
pub fn build_marking(sockets: &[Inet], sockets_whole: bool, walk: &Walk, src: &Sources<'_>, stop: Instant, listed_unix: u64, took: Duration) -> (Listing, Marking) {
    let mut whole = sockets_whole && walk.whole;
    let mut notes: Vec<String> = walk.notes.clone();
    let waiting: Vec<&Inet> = sockets.iter().filter(|s| s.waits()).collect();
    let mut sockets_of: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for (i, s) in waiting.iter().enumerate() {
        sockets_of.entry(s.inode).or_default().push(i);
    }
    let mut pairs = Pairs::default();
    for (pid, inodes) in &walk.held {
        for ino in inodes.iter().filter(|i| sockets_of.contains_key(i)) {
            pairs.add(*ino, *pid);
        }
    }
    let mut by_pid: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (ino, pids) in &pairs.by_inode {
        for pid in pids {
            by_pid.entry(*pid).or_default().push(*ino);
        }
    }
    let mut pass = Pass {
        src,
        waiting: &waiting,
        sockets_of: &sockets_of,
        stop,
        ssh_ports: src.ssh_ports.clone(),
        got: HashMap::new(),
        entries: Vec::new(),
        systemd: Vec::new(),
        reads: 0,
        capped: BTreeSet::new(),
        late: false,
        args_cut: BTreeSet::new(),
        unchecked: false,
    };
    for pid in read_order(&waiting, &pairs.by_inode) {
        pass.read(pid, by_pid.get(&pid).map_or(&[][..], Vec::as_slice));
    }
    drop(by_pid);
    // A socket no process's first thread holds is looked for among every
    // process's threads before it is called unheld, with the time the holders
    // left.
    let unheld: BTreeSet<u32> = sockets_of.keys().filter(|i| !pairs.by_inode.contains_key(i)).copied().collect();
    let mut threads_whole = true;
    if !unheld.is_empty() {
        if Instant::now() < stop {
            let (found, all) = (src.threads)(&unheld, stop);
            threads_whole = all;
            if !all {
                notes.push("The search of threads for sockets no process's first thread holds ran out of its time, so some may be said to be held by no process.".to_owned());
            }
            for (pid, inodes) in found {
                let added: Vec<u32> = inodes.into_iter().filter(|i| unheld.contains(i) && pairs.add(*i, pid)).collect();
                if !added.is_empty() {
                    pass.read(pid, &added);
                }
            }
        } else {
            pass.late = true;
            threads_whole = false;
        }
    }
    // What the exposed kind marks from, before any read or cap.
    let mut marking = Marking { held: Vec::new(), whole: sockets_whole && walk.whole && pairs.cut == 0 && threads_whole && !walk.beyond_cut };
    let mut marked_from = BTreeSet::new();
    let exposed_of = |ino: &u32| sockets_of.get(ino).into_iter().flatten().map(|&i| waiting[i]).find(|s| policy::listen::beyond_loopback(s.local.ip()));
    for (ino, pids) in &pairs.by_inode {
        let Some(s) = exposed_of(ino) else { continue };
        for pid in pids {
            if marked_from.insert(*pid) {
                marking.held.push(Held { pid: *pid, uid: s.uid });
            }
        }
    }
    // A socket's holders past the walk's share, a prefork server's later
    // workers, too.
    for (pid, ino) in &walk.beyond {
        if let Some(s) = exposed_of(ino)
            && marked_from.insert(*pid)
        {
            marking.held.push(Held { pid: *pid, uid: s.uid });
        }
    }
    drop(marked_from);
    pass.finish();
    let Pass { got, mut entries, capped, late, args_cut, unchecked, .. } = pass;
    // Each socket of a holder not read, or that could not be, listed
    // beyond loopback as held by a process this listing could not read,
    // and counted on loopback.
    let unread_class = |exposed| LinuxClass { origin: Origin::Unread, service: None, risk: None, exposed };
    // Each such holder by why: it could not be read, it was past the
    // listing's reads, or past its time; and its sockets on loopback.
    let mut unread: [(BTreeSet<u32>, usize); 3] = Default::default();
    for (ino, pids) in &pairs.by_inode {
        for pid in pids {
            let why = match got.get(pid) {
                Some(Got::Kept(..) | Got::Nothing) => continue,
                Some(Got::Failed) => 0,
                None if capped.contains(pid) => 1,
                None => 2,
            };
            unread[why].0.insert(*pid);
            for &i in sockets_of.get(ino).into_iter().flatten() {
                let s = waiting[i];
                if policy::listen::beyond_loopback(s.local.ip()) {
                    entries.push(Entry { socket: *s, pid: *pid, class: unread_class(true) });
                } else {
                    unread[why].1 += 1;
                }
            }
        }
    }
    let [(mut failed, failed_looped), (capped, capped_looped), (missed, missed_looped)] = unread;
    let mut unheld_count = 0usize;
    for (ino, at) in &sockets_of {
        if pairs.by_inode.contains_key(ino) {
            continue;
        }
        for &i in at {
            let s = waiting[i];
            unheld_count += 1;
            let exposed = policy::listen::beyond_loopback(s.local.ip());
            if exposed {
                entries.push(Entry { socket: *s, pid: 0, class: LinuxClass { origin: Origin::Unheld, service: None, risk: None, exposed } });
            }
        }
    }
    // The listeners kept, in turn from each account's and each place's,
    // the loopback ones first since they are few; then in
    // the listing's order.
    let kept_holder = |e: &Entry| match got.get(&e.pid) {
        Some(Got::Kept(h, _)) if e.class.origin != Origin::Unread && e.class.origin != Origin::Unheld => Some(h),
        _ => None,
    };
    let all = entries.len();
    let key = |e: &Entry| order_key(e.class.exposed, e.class.risk.is_some(), e.class.origin.name(), e.socket.local.port(), proto_rank(e.socket.proto), e.pid);
    let mut entries = in_turn(entries, MAX_KEPT, |e| (u8::from(e.class.exposed), kept_holder(e).map_or(e.socket.uid, |h| h.uid)), key);
    entries.sort_by_key(key);
    // Lineage asked once, for the holders kept alone; then each holder
    // looked at again, so that a number given to another process meanwhile
    // names none of what was read.
    let mut pids: Vec<u32> = entries.iter().filter(|e| kept_holder(e).is_some()).map(|e| e.pid).collect();
    pids.sort_unstable();
    pids.dedup();
    pids.truncate(MAX_ASKED);
    let mut said_lineage = None;
    let lineage = if pids.is_empty() {
        Lineage::new()
    } else {
        match (src.lineage)(&pids, stop) {
            Some(l) => l,
            None => {
                said_lineage = Some("guardd-linux's worker did not answer in time, so no listener is said to be in a session.".to_owned());
                Lineage::new()
            }
        }
    };
    let mut started: BTreeMap<u32, bool> = BTreeMap::new();
    for e in entries.iter_mut() {
        let Some(h) = kept_holder(e) else { continue };
        let same = *started.entry(e.pid).or_insert_with(|| (src.start_of)(e.pid) == Some(h.start));
        if !same {
            failed.insert(e.pid);
            e.class = unread_class(e.class.exposed);
        }
    }
    if pairs.beyond + walk.beyond_share > 0 {
        let n = pairs.beyond + walk.beyond_share;
        notes.push(format!(
            "{} than the {MAX_PER_SOCKET} a listing reads of each, so they are counted here, not listed.",
            plural(n, "more process holds one socket", "more processes hold one socket")
        ));
    }
    if pairs.cut > 0 {
        notes.push(format!("More processes hold these sockets than the listing reads, {MAX_PAIRS} pairs, so some holders are not listed."));
    }
    let looped = |n: usize| if n == 0 { String::new() } else { format!("; {} on loopback {} not listed", n, if n == 1 { "is" } else { "are" }) };
    if !failed.is_empty() {
        notes.push(match failed.len() {
            1 => format!("1 process holding sockets could not be read, or ended while it was read: its sockets beyond loopback are listed as held by a process this listing could not read{}.", looped(failed_looped)),
            n => format!("{n} processes holding sockets could not be read, or ended while they were read: their sockets beyond loopback are listed as held by a process this listing could not read{}.", looped(failed_looped)),
        });
    }
    if !capped.is_empty() {
        notes.push(format!(
            "{} than a listing reads, {MAX_HOLDERS}: their sockets beyond loopback are listed as held by a process this listing could not read{}.",
            plural(capped.len(), "more process holds sockets", "more processes hold sockets"),
            looped(capped_looped)
        ));
    }
    if late || !missed.is_empty() {
        notes.push(if missed.is_empty() {
            "The listing ran out of its time, so it is short.".to_owned()
        } else {
            format!(
                "The listing ran out of its time, so it is short: {} not read, whose sockets beyond loopback are listed as held by a process this listing could not read{}.",
                plural(missed.len(), "process holding sockets was", "processes holding sockets were"),
                looped(missed_looped)
            )
        });
    }
    if !args_cut.is_empty() {
        notes.push(format!(
            "{} run on past the {} KiB a listing reads, so a risky option after them is not seen.",
            plural(args_cut.len(), "process's arguments", "processes' arguments"),
            MAX_CMDLINE / 1024
        ));
    }
    if unchecked {
        notes.push("The package check ran out of its time, so some programs are judged as no package's.".to_owned());
    }
    if unheld_count > 0 {
        notes.push(match unheld_count {
            1 => "1 socket that waits is held by no process this listing read.".to_owned(),
            n => format!("{n} sockets that wait are held by no process this listing read."),
        });
    }
    if entries.len() < all {
        notes.push(format!("{} more listeners are not kept: a listing keeps at most {MAX_KEPT}, in turn from each account's.", all - entries.len()));
    }
    notes.extend(said_lineage);
    whole = whole && notes.is_empty();
    // What the listing does not read, which leaves it whole. A few of their
    // programs named, so that a browser's sandbox is told from a container.
    let among = |names: &[String]| if names.is_empty() { String::new() } else { format!(", among them {}", named(&names.iter().map(|n| cut(n.clone())).collect::<Vec<_>>())) };
    match walk.other_net {
        0 => {}
        1 => notes.push(format!("1 process runs in another network namespace, as a container's or a sandbox's does{}, whose sockets this listing does not read.", among(&walk.other_net_names))),
        n => notes.push(format!("{n} processes run in other network namespaces, as containers' and sandboxes' do{}, whose sockets this listing does not read.", among(&walk.other_net_names))),
    }
    for e in &walk.engines {
        notes.push(match e.as_str() {
            "dockerd" => "dockerd runs: ports Docker publishes by NAT may have no socket here, and pass ufw's rules by.".to_owned(),
            other => format!("{} runs: ports it publishes may have no socket here.", cut(other.to_owned())),
        });
    }
    let mut parents: BTreeMap<u32, Option<String>> = BTreeMap::new();
    let listeners: Vec<Listening> = entries
        .into_iter()
        .map(|e| {
            let kept = match got.get(&e.pid) {
                Some(Got::Kept(h, script)) if e.class.origin != Origin::Unread && e.class.origin != Origin::Unheld => Some((h, script)),
                _ => None,
            };
            let read = kept.map(|(h, _)| h);
            let (generation, session) = read.and_then(|h| lineage.get(&h.pid).cloned()).unwrap_or((0, None));
            let unit = read.and_then(|h| h.cgroup.as_deref()).and_then(policy::listen::unit_of);
            let parent = read.and_then(|h| parents.entry(h.ppid).or_insert_with(|| (src.parent)(h.ppid).map(cut)).clone());
            Listening {
                pid: e.pid,
                pidversion: generation,
                uid: read.map_or(e.socket.uid, |h| h.uid),
                ppid: read.map_or(0, |h| h.ppid),
                parent,
                path: read.map_or_else(String::new, |h| h.path.clone()),
                script: kept.and_then(|(_, s)| s.clone()),
                signing_id: None,
                team_id: None,
                platform: false,
                proto: match e.socket.proto {
                    Proto::Tcp => "tcp",
                    Proto::Udp => "udp",
                }
                .to_owned(),
                address: e.socket.local.ip().to_string(),
                port: e.socket.local.port(),
                exposed: e.class.exposed,
                origin: e.class.origin.name().to_owned(),
                origin_says: policy::listen::linux_origin_says(&e.class),
                service: e.class.service.map(|s| s.name().to_owned()),
                risk: e.class.risk.map(|r| r.name().to_owned()),
                says: e.class.risk.map(|r| policy::listen::says_on_linux(r, e.class.exposed)),
                session: session.as_ref().map(|(s, _)| s.clone()),
                kind: session.map(|(_, k)| k),
                unit_kind: unit.as_ref().map(|(k, _)| k.name().to_owned()),
                unit: unit.map(|(_, n)| cut(n)),
                inode: Some(u64::from(e.socket.inode)),
                net_ns: read.and_then(|h| h.net_ns),
            }
        })
        .collect();
    (Listing { listed_unix, took_ms: u64::try_from(took.as_millis()).unwrap_or(u64::MAX), whose: "all".to_owned(), whole, processes: walk.processes, listeners, hidden: 0, notes }, marking)
}

/// Where an entry goes: risky ones beyond loopback first, then the rest
/// beyond loopback, programs nothing vouches for before packages' and
/// systemd's, then the risky ones on loopback.
fn order_key(exposed: bool, risky: bool, origin: &str, port: u16, proto: u8, pid: u32) -> (u8, u8, u16, u8, u32) {
    let place = match (exposed, risky) {
        (true, true) => 0,
        (true, false) => 1,
        (false, _) => 2,
    };
    let origin = match origin {
        "writable" => 0,
        "root_installed" => 1,
        "unread" | "replaced" => 2,
        "unheld" => 3,
        "package" => 4,
        _ => 5,
    };
    (place, origin, port, proto, pid)
}

fn listening_key(l: &Listening) -> (u8, u8, u16, u8, u32) {
    order_key(l.exposed, l.risk.is_some(), &l.origin, l.port, u8::from(l.proto != "tcp"), l.pid)
}

/// Whether the account `uid` may see a listener of `of`'s: root sees every
/// one; any other account its own and the system's accounts'.
fn sees(uid: u32, of: u32) -> bool {
    uid == 0 || of == uid || system_account(of)
}

/// The listing as the account `uid` may see it: root sees every listener;
/// any other account its own and the system's accounts', and is told how
/// many others there were.
#[cfg(test)]
pub fn visible_to(listing: &Listing, uid: u32) -> Listing {
    let (shown, hidden): (Vec<Listening>, Vec<Listening>) = listing.listeners.iter().cloned().partition(|l| sees(uid, l.uid));
    Listing { listeners: shown, hidden: listing.hidden + hidden.len(), ..listing.clone() }
}

/// The listing in brief as the account `uid` may see it, counted without
/// copying it.
pub fn summary_for(listing: &Listing, uid: u32) -> control::protocol::ListingSummary {
    let mine = || listing.listeners.iter().filter(|l| sees(uid, l.uid));
    control::protocol::ListingSummary {
        listed_unix: listing.listed_unix,
        exposed: mine().filter(|l| l.exposed).count(),
        loopback_risky: mine().filter(|l| !l.exposed).count(),
        whole: listing.whole,
    }
}

/// The listing as the account `uid` is shown it: what it may see, at most
/// [`MAX_LISTED`] in turn from each account's and each place's, so that no
/// account's many leave the system's or another's few out, then cut to fit its
/// reply, each cut said.
pub fn shown(listing: &Listing, uid: u32) -> Listing {
    let visible: Vec<&Listening> = listing.listeners.iter().filter(|l| sees(uid, l.uid)).collect();
    in_one_reply(listing, visible, listening_key)
}

/// How a listing is made, on a helper thread of its own.
pub type Make = std::sync::Arc<dyn Fn() -> Listing + Send + Sync>;

/// How long an asker waits for a listing being made before it is given the
/// last one, said to be late: the listing's own budget, the worker's
/// answer within it and the few steps after it. The report socket first
/// looks the asker's session up, for up to three seconds (`report.rs`,
/// `WHO_WAIT`), so the two together stay inside the client's six.
pub const WAIT: Duration = Duration::from_millis(2500);

/// How long a listing may run before it is taken as stuck, as one waiting
/// on a process's memory that its file's server never answers would be:
/// it is then let be, said, and another started beside it.
pub const STUCK: Duration = Duration::from_secs(3);

/// One listing at a time, made on a helper thread with a deadline, and the
/// last given again while it is fresh, counted from its end. The status's
/// summary reads the last listing alone and never waits on one being made,
/// as the Mac's lister keeps its locks apart. A listing that runs past its
/// stuck time is let be, said once, and another started beside it, at most one
/// let be at a time, so that one read that never returns does not freeze the
/// inventory.
pub struct Lister {
    state: Mutex<Made>,
    done: Condvar,
    again: Duration,
    wait: Duration,
    stuck: Duration,
    say: Option<Box<dyn Fn(String) + Send + Sync>>,
}

#[derive(Default)]
struct Made {
    /// The listing being made, by its number, and its start.
    making: Option<(u64, Instant)>,
    /// One let be as stuck, by its number, while it runs on.
    stuck: Option<u64>,
    /// The number the last listing started was given.
    started: u64,
    /// The last listing, when it ended and its number, shared with its
    /// askers rather than copied for each.
    last: Option<(Instant, u64, std::sync::Arc<Listing>)>,
    /// How many listings have ended, so that a waiter knows its own.
    ended: u64,
}

impl Default for Lister {
    fn default() -> Lister {
        Lister::new(AGAIN, WAIT)
    }
}

impl Lister {
    pub fn new(again: Duration, wait: Duration) -> Lister {
        Lister { state: Mutex::new(Made::default()), done: Condvar::new(), again, wait, stuck: STUCK, say: None }
    }

    /// The lister, taking a listing as stuck after `after`.
    #[cfg(test)]
    pub fn stuck_after(mut self, after: Duration) -> Lister {
        self.stuck = after;
        self
    }

    /// The lister, saying a stuck listing to `say`.
    pub fn saying(mut self, say: impl Fn(String) + Send + Sync + 'static) -> Lister {
        self.say = Some(Box::new(say));
        self
    }

    fn state(&self) -> MutexGuard<'_, Made> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The last listing if it ended within the lister's time, else a new
    /// one from `make`, on a thread of its own, the asker waiting for it at
    /// most the lister's wait; past that, the last listing, said to be
    /// late, or None where there is none.
    pub fn get(self: &std::sync::Arc<Self>, make: &Make) -> Option<std::sync::Arc<Listing>> {
        let mut s = self.state();
        if let Some((at, _, l)) = s.last.as_ref()
            && at.elapsed() < self.again
        {
            return Some(std::sync::Arc::clone(l));
        }
        let before = s.ended;
        if let Some((n, at)) = s.making
            && at.elapsed() >= self.stuck
            && s.stuck.is_none()
        {
            s.stuck = Some(n);
            s.making = None;
            if let Some(say) = &self.say {
                say(format!(
                    "a listing of what listens has run {} s without ending, likely waiting on a process's memory; it is let be, another is started beside it, and the process it was reading is listed as one that could not be read",
                    at.elapsed().as_secs()
                ));
            }
        }
        if s.making.is_none() {
            s.started += 1;
            let n = s.started;
            s.making = Some((n, Instant::now()));
            let (me, make) = (std::sync::Arc::clone(self), std::sync::Arc::clone(make));
            let spawned = std::thread::Builder::new().name("listing".into()).spawn(move || {
                let l = std::sync::Arc::new(make());
                let mut s = me.state();
                if s.stuck == Some(n) {
                    s.stuck = None;
                }
                if s.making.is_some_and(|(m, _)| m == n) {
                    s.making = None;
                }
                // One let be as stuck that ends after a later one is not
                // given in its place.
                if s.last.as_ref().is_none_or(|(_, m, _)| *m < n) {
                    s.last = Some((Instant::now(), n, l));
                    s.ended += 1;
                    me.done.notify_all();
                }
            });
            if spawned.is_err() {
                s.making = None;
                return s.last.as_ref().map(|(_, _, l)| late(l));
            }
        }
        let until = Instant::now() + self.wait;
        while s.ended == before {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return s.last.as_ref().map(|(_, _, l)| late(l));
            }
            s = self.done.wait_timeout(s, left).unwrap_or_else(PoisonError::into_inner).0;
        }
        s.last.as_ref().map(|(_, _, l)| std::sync::Arc::clone(l))
    }

    /// The last listing made, however old, without waiting on one being
    /// made.
    pub fn last(&self) -> Option<std::sync::Arc<Listing>> {
        self.state().last.as_ref().map(|(_, _, l)| std::sync::Arc::clone(l))
    }
}

/// The holders being read now, by any listing. One whose read never
/// returns, as a read of a process's memory that its file's server never
/// answers can, stays here, and a later listing takes it as one it could
/// not read rather than wait on it too.
static READING: Mutex<BTreeSet<u32>> = Mutex::new(BTreeSet::new());

/// A holder read by `read`, unless another listing is reading it now.
pub fn read_once(pid: u32, read: impl FnOnce() -> Option<Holder>) -> Option<Holder> {
    struct Reading(u32);
    impl Drop for Reading {
        fn drop(&mut self) {
            READING.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.0);
        }
    }
    if !READING.lock().unwrap_or_else(PoisonError::into_inner).insert(pid) {
        return None;
    }
    let _reading = Reading(pid);
    read()
}

/// A listing of none, for one whose making failed, saying why, made now.
pub fn failed(why: &str) -> Listing {
    Listing {
        listed_unix: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()),
        took_ms: 0,
        whose: "all".to_owned(),
        whole: false,
        processes: 0,
        listeners: Vec::new(),
        hidden: 0,
        notes: vec![format!("The listing failed: {}.", cut(why.to_owned()))],
    }
}

/// A listing given while the next is still being made: from before, so
/// never said to be whole.
fn late(l: &Listing) -> std::sync::Arc<Listing> {
    let mut l = l.clone();
    l.whole = false;
    l.notes.insert(0, "This listing is from before: the one being made did not finish in time.".to_owned());
    std::sync::Arc::new(l)
}

/// The paths a package's list of files could give for `path`: itself, and,
/// below `/usr`, the same under `/`, since Ubuntu's merged `/usr` makes
/// `/bin`, `/sbin` and `/lib` links into `/usr` and `/proc/PID/exe` names a
/// file by `/usr`, while a package may list it by either.
pub fn package_paths(path: &str) -> Vec<String> {
    let mut out = vec![path.to_owned()];
    for top in ["bin/", "sbin/", "lib/", "lib64/"] {
        if let Some(rest) = path.strip_prefix("/usr/").and_then(|r| r.strip_prefix(top)) {
            out.push(format!("/{top}{rest}"));
        }
    }
    out
}

/// Which of `wanted`, each a program's path by any of its
/// [`package_paths`], a package's list of files names, one path a line, as
/// dpkg keeps it in `/var/lib/dpkg/info/PACKAGE.list`.
pub fn listed_in<'a>(text: &str, wanted: &'a BTreeMap<String, String>) -> Vec<&'a str> {
    text.lines().filter_map(|l| wanted.get(l).map(String::as_str)).collect()
}

/// The unified hierarchy's line of `/proc/PID/cgroup`, `0::PATH`.
pub fn unified_cgroup(text: &str) -> Option<&str> {
    text.lines().find_map(|l| l.strip_prefix("0::"))
}

/// A namespace's inode, from its `/proc/PID/ns/` link, `net:[N]`.
pub fn ns_inode(link: &str) -> Option<u64> {
    link.split_once(":[")?.1.strip_suffix(']')?.parse().ok()
}

/// The effective user ID, `Uid`'s second number in `/proc/PID/status`.
pub fn effective_uid(status: &[u8]) -> Option<u32> {
    crate::procfs::status_field(status, "Uid")?.split_ascii_whitespace().nth(1)?.parse().ok()
}

#[cfg(target_os = "linux")]
pub use linux::list_marking;

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::Read;
    use std::sync::{Mutex, PoisonError};
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    use control::protocol::Listing;

    use super::{
        BUDGET, Holder, Judged, Lineage, MAX_BEYOND, MAX_CMDLINE, MAX_FDS, MAX_HOLDERS, MAX_PAIRS, MAX_PER_SOCKET, Marking, Sources, Stops, Walk, bounded_args, build_marking, effective_uid, listed_in, ns_inode,
        package_paths, read_once, unified_cgroup, walk_notes,
    };
    use crate::binding::{ProcFiles, Reader};
    use crate::inet;

    /// The container engines the listing names when they run.
    const ENGINES: [&str; 2] = ["dockerd", "podman"];

    /// A path as text, whatever its bytes, so that a program at a path
    /// that is not valid UTF-8 is still read.
    fn link_text(path: &str) -> Option<String> {
        std::fs::read_link(path).ok().map(|l| l.as_os_str().to_string_lossy().into_owned())
    }

    fn exe(pid: u32) -> Option<String> {
        link_text(&format!("/proc/{pid}/exe"))
    }

    /// The socket inodes among `wanted` in a descriptor folder, at most
    /// MAX_FDS read; false when the folder held more.
    fn sockets_in(folder: &str, wanted: &BTreeSet<u32>, out: &mut Vec<u32>) -> Option<bool> {
        let fds = std::fs::read_dir(folder).ok()?;
        for (n, fd) in fds.flatten().enumerate() {
            if n == MAX_FDS {
                return Some(false);
            }
            if let Some(ino) = std::fs::read_link(fd.path()).ok().and_then(|l| inet::socket_inode(l.as_os_str().as_encoded_bytes()))
                && wanted.contains(&ino)
                && !out.contains(&ino)
            {
                out.push(ino);
            }
        }
        Some(true)
    }

    /// Each process's inodes of the sockets that wait, from its first
    /// thread's `/proc/PID/fd` links, until `stop`: at most MAX_PER_SOCKET
    /// holders of one socket and MAX_PAIRS in all, past which only a
    /// socket's first holder is kept, the rest counted, so that the walk reads
    /// every process however widely a session shares its sockets; and the
    /// processes in other network namespaces, a few of their programs named,
    /// and the container engines running. Each of its limits reached is said.
    fn walk(wanted: &BTreeSet<u32>, stop: Instant) -> Walk {
        let mut w = Walk { whole: true, ..Walk::default() };
        let mut stops = Stops::default();
        let Ok(dir) = std::fs::read_dir("/proc") else {
            stops.unreadable = true;
            w.whole = false;
            w.notes = walk_notes(&stops);
            return w;
        };
        let own_net = link_text("/proc/self/ns/net");
        let mut pairs = 0usize;
        let mut held: std::collections::HashMap<u32, usize> = std::collections::HashMap::new();
        for e in dir.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|p| p.parse::<u32>().ok()) else { continue };
            if Instant::now() >= stop {
                stops.out_of_time = Some(w.processes);
                break;
            }
            w.processes += 1;
            let program = exe(pid);
            let name = program.as_deref().and_then(|p| p.rsplit('/').next()).map(str::to_owned);
            if own_net.is_some() && link_text(&format!("/proc/{pid}/ns/net")).is_some_and(|n| Some(&n) != own_net.as_ref()) {
                w.other_net += 1;
                if let Some(n) = &name
                    && w.other_net_names.len() < 3
                    && !w.other_net_names.contains(n)
                {
                    w.other_net_names.push(n.clone());
                }
            }
            if let Some(name) = name
                && ENGINES.contains(&name.as_str())
                && !w.engines.contains(&name)
            {
                w.engines.push(name);
            }
            let mut inodes = Vec::new();
            // Ended since it was listed, or a kernel thread's: nothing.
            if sockets_in(&format!("/proc/{pid}/fd"), wanted, &mut inodes) == Some(false) {
                stops.fds_cut += 1;
            }
            inodes.retain(|ino| {
                let n = held.entry(*ino).or_default();
                if *n >= MAX_PER_SOCKET {
                    w.beyond_share += 1;
                    if w.beyond.len() < MAX_BEYOND {
                        w.beyond.push((pid, *ino));
                    } else {
                        w.beyond_cut = true;
                    }
                    false
                } else if pairs >= MAX_PAIRS && *n > 0 {
                    stops.pairs_cut += 1;
                    false
                } else {
                    *n += 1;
                    pairs += 1;
                    true
                }
            });
            if !inodes.is_empty() {
                w.held.push((pid, inodes));
            }
        }
        w.notes = walk_notes(&stops);
        w.whole = w.notes.is_empty();
        w
    }

    /// Whether two threads share one table of descriptors, by `kcmp(2)`'s
    /// `KCMP_FILES`; false where it cannot say, as where the kernel has no
    /// `kcmp`, so that the thread is then read.
    fn same_files(a: u32, b: u32) -> bool {
        const KCMP_FILES: libc::c_long = 2;
        let (Ok(a), Ok(b)) = (libc::pid_t::try_from(a), libc::pid_t::try_from(b)) else { return false };
        // SAFETY: compares two tasks' tables by their numbers, reading
        // nothing of either; no pointer is passed.
        unsafe { libc::syscall(libc::SYS_kcmp, a, b, KCMP_FILES, 0 as libc::c_ulong, 0 as libc::c_ulong) == 0 }
    }

    /// The holders of `inodes` among every process's threads, for sockets
    /// no first thread holds, until `stop`, and whether every thread was read:
    /// a thread whose table of descriptors is one already read is passed over,
    /// and the search ends once every socket sought is found.
    fn threads(inodes: &BTreeSet<u32>, stop: Instant) -> (Vec<(u32, Vec<u32>)>, bool) {
        let mut out = Vec::new();
        let mut left = inodes.clone();
        let Ok(dir) = std::fs::read_dir("/proc") else { return (out, false) };
        for e in dir.flatten() {
            if left.is_empty() {
                return (out, true);
            }
            let Some(pid) = e.file_name().to_str().and_then(|p| p.parse::<u32>().ok()) else { continue };
            let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else { continue };
            let mut found = Vec::new();
            // The tables read: the first thread's, which the walk read.
            let mut read = vec![pid];
            let mut whole = true;
            for t in tasks.flatten() {
                if Instant::now() >= stop {
                    whole = false;
                    break;
                }
                let Some(tid) = t.file_name().to_str().and_then(|p| p.parse::<u32>().ok()) else { continue };
                if tid == pid || read.iter().any(|r| same_files(*r, tid)) {
                    continue;
                }
                let _ = sockets_in(&format!("/proc/{pid}/task/{tid}/fd"), &left, &mut found);
                if read.len() < 8 {
                    read.push(tid);
                }
            }
            if !found.is_empty() {
                for i in &found {
                    left.remove(i);
                }
                out.push((pid, found));
            }
            if !whole {
                return (out, false);
            }
        }
        (out, true)
    }

    /// Whether `path` and every folder above it are root's alone.
    fn root_alone(path: &str) -> bool {
        crate::consumers::not_roots_alone(path, |p| ProcFiles.lstat(p)).is_none()
    }

    /// Whether the program a process runs is root's alone, judged by the
    /// file itself through `/proc/PID/exe` and by every folder above the
    /// path it was started from, read as bytes, so that a path that is not
    /// valid UTF-8 is judged as any other; and whether that file has been
    /// replaced or removed since, its last link gone, as a package's
    /// upgrade leaves it. None where it cannot be read.
    fn program_file(pid: u32) -> Option<(bool, bool)> {
        use std::os::unix::ffi::OsStringExt;
        use std::os::unix::fs::MetadataExt;
        let base = crate::procfs::image_base(pid);
        let file = std::fs::metadata(format!("{base}/exe")).ok()?;
        let mut path = std::fs::read_link(format!("{base}/exe")).ok()?.into_os_string().into_vec();
        let replaced = file.nlink() == 0;
        if replaced && let Some(p) = path.strip_suffix(b" (deleted)") {
            path.truncate(p.len());
        }
        let path = std::path::PathBuf::from(std::ffi::OsString::from_vec(path));
        let alone = |m: &std::fs::Metadata| m.uid() == 0 && m.mode() & 0o022 == 0;
        let folders = path.is_absolute() && path.ancestors().skip(1).all(|f| std::fs::symlink_metadata(f).is_ok_and(|m| m.is_dir() && alone(&m)));
        Some((file.is_file() && alone(&file) && folders, replaced))
    }

    /// dpkg's lists' folder's time of change, and what they said of each
    /// program by then.
    type Packaged = (Option<SystemTime>, BTreeMap<String, bool>);

    /// What dpkg's lists said of each program, kept while their folder is
    /// unchanged, so that the scan is rarely on a listing's time.
    static PACKAGED: Mutex<Option<Packaged>> = Mutex::new(None);

    /// Which of `paths` a package owns, by dpkg's lists of files, read until
    /// every one is found or `stop`; and whether the scan stopped before it
    /// could say of every one.
    fn packaged(paths: &BTreeSet<String>, stop: Instant) -> (BTreeSet<String>, bool) {
        let stamp = std::fs::metadata("/var/lib/dpkg/info").and_then(|m| m.modified()).ok();
        let mut cache = PACKAGED.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.as_ref().is_none_or(|c| c.0 != stamp) {
            *cache = Some((stamp, BTreeMap::new()));
        }
        let known = &mut cache.as_mut().expect("set above").1;
        let todo: BTreeSet<&String> = paths.iter().filter(|p| !known.contains_key(*p)).collect();
        let mut stopped = false;
        if !todo.is_empty() {
            let mut wanted: BTreeMap<String, String> = BTreeMap::new();
            for p in &todo {
                for alias in package_paths(p) {
                    wanted.insert(alias, (*p).clone());
                }
            }
            let mut found: BTreeSet<String> = BTreeSet::new();
            match std::fs::read_dir("/var/lib/dpkg/info") {
                Ok(dir) => {
                    for e in dir.flatten() {
                        if found.len() == todo.len() {
                            break;
                        }
                        if Instant::now() >= stop {
                            stopped = true;
                            break;
                        }
                        if e.path().extension().is_none_or(|x| x != "list") {
                            continue;
                        }
                        if let Ok(text) = std::fs::read_to_string(e.path()) {
                            found.extend(listed_in(&text, &wanted).into_iter().map(str::to_owned));
                        }
                    }
                }
                Err(_) => stopped = true,
            }
            for p in todo {
                if found.contains(p) {
                    known.insert(p.clone(), true);
                } else if !stopped {
                    known.insert(p.clone(), false);
                }
            }
        }
        (paths.iter().filter(|p| known.get(*p).copied().unwrap_or(false)).cloned().collect(), stopped)
    }

    /// A process's start, its first thread's ended or not, since a process
    /// whose first thread has ended runs on in its others.
    fn start_of(pid: u32) -> Option<u64> {
        crate::procfs::parse_stat_any(&std::fs::read(format!("/proc/{pid}/stat")).ok()?).map(|a| a.start)
    }

    /// The first bytes of a holder's `cmdline` in `base`, at most one more
    /// than MAX_CMDLINE, so that one that runs on past it is told.
    fn cmdline(base: &str) -> Vec<u8> {
        let mut out = Vec::new();
        if let Ok(f) = std::fs::File::open(format!("{base}/cmdline")) {
            let _ = f.take(MAX_CMDLINE as u64 + 1).read_to_end(&mut out);
        }
        out
    }

    /// What `/proc` says of a holder now, unless another listing is
    /// reading it.
    fn holder(pid: u32) -> Option<Holder> {
        read_once(pid, || read_holder(pid))
    }

    /// What `/proc` says of a holder now: through a running thread's folder
    /// where its first thread has ended, since that thread's `exe` and
    /// `cmdline` can no longer be read; none for a process ended whole.
    fn read_holder(pid: u32) -> Option<Holder> {
        let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
        let alive = crate::procfs::parse_stat_any(&stat)?;
        let own = format!("/proc/{pid}");
        let base = crate::procfs::image_base(pid);
        if base == own && crate::procfs::first_thread_ended(&stat) {
            return None;
        }
        let path = link_text(&format!("{base}/exe"))?;
        let status = std::fs::read(format!("{base}/status")).ok()?;
        let (args, args_cut) = bounded_args(&cmdline(&base));
        let cgroup = std::fs::read(format!("{base}/cgroup")).ok().map(|b| String::from_utf8_lossy(&b).into_owned());
        let net = link_text(&format!("{base}/ns/net"));
        Some(Holder {
            pid,
            ppid: alive.ppid,
            uid: effective_uid(&status)?,
            start: alive.start,
            args,
            args_cut,
            cgroup: cgroup.as_deref().and_then(unified_cgroup).map(str::to_owned),
            net_ns: net.as_deref().and_then(ns_inode),
            path,
        })
    }

    /// The SSH server's ports by its settings, as R-028's tables read them
    /// (`outside/keep.rs`): `sshd_config` and its folder, and `ssh.socket`
    /// with its drop-ins and the generator's.
    fn ssh_ports() -> BTreeSet<u16> {
        let text = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
        let confs = |dir: &str| -> Vec<String> {
            let mut paths: Vec<std::path::PathBuf> =
                std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "conf")).collect();
            paths.sort();
            paths.iter().filter_map(|p| std::fs::read_to_string(p).ok()).collect()
        };
        let mut configs = vec![text("/etc/ssh/sshd_config")];
        configs.extend(confs("/etc/ssh/sshd_config.d"));
        let mut units: Vec<String> =
            ["/usr/lib/systemd/system/ssh.socket", "/lib/systemd/system/ssh.socket", "/etc/systemd/system/ssh.socket", "/run/systemd/system/ssh.socket"].into_iter().map(text).collect();
        for d in ["/usr/lib/systemd/system/ssh.socket.d", "/etc/systemd/system/ssh.socket.d", "/run/systemd/system/ssh.socket.d", "/run/systemd/generator/ssh.socket.d"] {
            units.extend(confs(d));
        }
        crate::outside::tables::ssh_ports(&configs, &units, &[])
    }

    /// A listing now, as root, all of it by one deadline, [`BUDGET`] from
    /// its start, with each holder's generation and session from `lineage` by
    /// the same deadline; and what the exposed kind marks from
    /// ([`super::build_marking`]).
    pub fn list_marking(lineage: &dyn Fn(&[u32], Instant) -> Option<Lineage>) -> (Listing, Marking) {
        let started = Instant::now();
        let stop = started + BUDGET;
        // What was read is kept however the dump ends, and why it is not
        // whole is said.
        let dumped = match inet::dump(stop) {
            Ok(d) => d,
            Err(e) => {
                let mut d = inet::dump_from_proc(None, stop);
                d.notes.insert(0, format!("sock_diag: {e}."));
                d
            }
        };
        let sockets = dumped.sockets;
        let waiting: BTreeSet<u32> = sockets.iter().filter(|s| s.waits()).map(|s| s.inode).collect();
        let w = walk(&waiting, stop);
        // The programs the walk found holding a socket that waits, by their
        // paths, so that dpkg's lists are read once for all of them that
        // are root's alone, by the deadline.
        let mut alone: BTreeMap<String, bool> = BTreeMap::new();
        for (pid, _) in w.held.iter().take(MAX_HOLDERS) {
            if Instant::now() >= stop {
                break;
            }
            if let Some(p) = exe(*pid)
                && !alone.contains_key(&p)
            {
                let a = root_alone(&p);
                alone.insert(p, a);
            }
        }
        let wanted: BTreeSet<String> = alone.iter().filter(|(_, a)| **a).map(|(p, _)| p.clone()).collect();
        let (packaged_now, unchecked) = packaged(&wanted, stop);
        // Every holder read is judged by its own file, through
        // /proc/PID/exe, one found among the threads too, whose program that
        // pass did not see; dpkg's lists read again only for a program the pass
        // did not see. A snap's program is a package's, by this
        // machine's mounts, read once.
        let mounts = crate::procfs::read_mountinfo().unwrap_or_default();
        let judge = |h: &Holder, until: Instant| -> Judged {
            let Some((a, replaced)) = program_file(h.pid) else { return Judged::default() };
            if replaced {
                return Judged { replaced, ..Judged::default() };
            }
            if !a {
                return Judged::default();
            }
            if super::snap_mounted(&h.path, &mounts) {
                return Judged { root_alone: true, packaged: true, ..Judged::default() };
            }
            if packaged_now.contains(&h.path) {
                return Judged { root_alone: true, packaged: true, ..Judged::default() };
            }
            if wanted.contains(&h.path) {
                return Judged { root_alone: true, unchecked, ..Judged::default() };
            }
            let (found, stopped) = packaged(&BTreeSet::from([h.path.clone()]), until);
            Judged { root_alone: true, packaged: found.contains(&h.path), unchecked: stopped, ..Judged::default() }
        };
        let ports = ssh_ports();
        let parent = |ppid: u32| exe(ppid);
        let src = Sources { holder: &holder, judge: &judge, parent: &parent, lineage, start_of: &start_of, threads: &threads, ssh_ports: &ports };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let (mut l, marking) = build_marking(&sockets, dumped.notes.is_empty(), &w, &src, stop, now, started.elapsed());
        l.notes.splice(0..0, dumped.notes);
        l.took_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        (l, marking)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use control::{listening::fit, protocol::REPLY_ROOM};
    use crate::inet::{MAX_SOCKETS, TCP, UDP, parse};

    /// A program is found in a package's list by its own path or, below
    /// `/usr`, by the path the merged `/usr` links to it from.
    #[test]
    fn a_package_lists_a_program_by_either_path() {
        assert_eq!(package_paths("/usr/sbin/sshd"), ["/usr/sbin/sshd", "/sbin/sshd"]);
        assert_eq!(package_paths("/usr/bin/python3.12"), ["/usr/bin/python3.12", "/bin/python3.12"]);
        assert_eq!(package_paths("/usr/lib/systemd/systemd"), ["/usr/lib/systemd/systemd", "/lib/systemd/systemd"]);
        assert_eq!(package_paths("/opt/x/y"), ["/opt/x/y"]);
        let mut wanted = BTreeMap::new();
        for p in ["/usr/sbin/sshd", "/usr/lib/systemd/systemd"] {
            for a in package_paths(p) {
                wanted.insert(a, p.to_owned());
            }
        }
        let list = "/.\n/usr\n/usr/sbin\n/usr/sbin/sshd\n/usr/share/doc/openssh-server\n";
        assert_eq!(listed_in(list, &wanted), ["/usr/sbin/sshd"]);
        assert_eq!(listed_in("/lib/systemd/systemd\n", &wanted), ["/usr/lib/systemd/systemd"], "by the merged /usr's link");
        assert!(listed_in("/usr/sbin/sshd-keygen\n/usr/sbin/sshd \n", &wanted).is_empty(), "a line is one whole path");
    }

    /// The facts of a holder read from `/proc`, as a test VM gave them.
    #[test]
    fn a_holders_facts_are_read_as_proc_gives_them() {
        assert_eq!(unified_cgroup("0::/system.slice/ssh.service\n"), Some("/system.slice/ssh.service"));
        assert_eq!(unified_cgroup("12:name=guard-lineage:/\n0::/init.scope\n"), Some("/init.scope"));
        assert_eq!(unified_cgroup("1:cpu:/\n"), None);
        assert_eq!(ns_inode("net:[4026531833]"), Some(4026531833));
        assert_eq!(ns_inode("net:4026531833"), None);
        assert_eq!(effective_uid(b"Name:\tx\nUid:\t1000\t0\t0\t0\nGid:\t1\n"), Some(0));
        assert_eq!(effective_uid(b"Uid:\t991\t991\t991\t991\n"), Some(991));
        assert_eq!(effective_uid(b"Gid:\t0\n"), None);
    }

    const RECORDED: &str = include_str!("inet-recorded.txt");

    fn recorded(name: &str) -> Vec<u8> {
        let hex = RECORDED.lines().find_map(|l| l.strip_prefix(&format!("{name} "))).expect("a recorded reply");
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    /// Every socket recorded in a test VM, from its sock_diag replies.
    fn sockets() -> Vec<Inet> {
        let mut out = Vec::new();
        for (name, protocol) in [("tcp4", TCP), ("tcp6", TCP), ("udp4", UDP), ("udp6", UDP)] {
            out.extend(parse(&recorded(name), 7, protocol, MAX_SOCKETS).unwrap().0);
        }
        out
    }

    /// The process table recorded with them: each process's program,
    /// arguments, cgroup, account, parent and socket inodes. systemd and
    /// sshd, systemd-resolved, systemd-networkd and the stand-ins, Python's
    /// own `http.server` and UDP sockets, as the admin account, 1000.
    fn table() -> (Vec<Holder>, Walk) {
        let mut holders = Vec::new();
        let mut held = Vec::new();
        let section = RECORDED.lines().skip_while(|l| *l != "== proc").skip(1).take_while(|l| !l.starts_with("== "));
        let mut h = Holder::default();
        for line in section {
            let (key, value) = line.split_once(' ').unwrap_or((line, ""));
            match key {
                "pid" => h = Holder { pid: value.parse().unwrap(), start: 100, ..Holder::default() },
                "exe" => h.path = value.to_owned(),
                "cmdline" => h.args = value.split_whitespace().map(str::to_owned).collect(),
                "cgroup" => h.cgroup = value.strip_prefix("0::").map(str::to_owned),
                "status" => {
                    let f: Vec<&str> = value.split_whitespace().collect();
                    h.ppid = f[1].parse().unwrap();
                    h.uid = f[4].parse().unwrap();
                }
                "netns" => h.net_ns = value.strip_prefix("net:[").and_then(|v| v.strip_suffix(']')).and_then(|v| v.parse().ok()),
                "sockets" => {
                    let inodes: Vec<u32> = value.split_whitespace().filter_map(|s| crate::inet::socket_inode(s.as_bytes())).collect();
                    held.push((h.pid, inodes));
                    holders.push(h.clone());
                }
                _ => {}
            }
        }
        let n = holders.len();
        (holders, Walk { held, processes: n, whole: true, ..Walk::default() })
    }

    struct Fixture {
        holders: Vec<Holder>,
        ssh: BTreeSet<u16>,
    }

    fn no_threads(_: &BTreeSet<u32>, _: Instant) -> (Vec<(u32, Vec<u32>)>, bool) {
        (Vec::new(), true)
    }

    /// The fixture's judgement of a program by its path: one in an
    /// account's own folders can be changed by it; one in `/usr/local` is
    /// root's alone but no package's; any other a package's.
    fn by_path(h: &Holder, _: Instant) -> Judged {
        let mine = h.path.starts_with("/home/") || h.path.starts_with("/tmp/");
        Judged { root_alone: !mine, packaged: !mine && !h.path.starts_with("/usr/local/"), ..Judged::default() }
    }

    /// A holder whose program was replaced since it started is listed as such,
    /// not as one an account can change, and names no service.
    #[test]
    fn a_replaced_program_is_listed_as_not_known() {
        let f = Fixture::new();
        let (_, walk) = table();
        let judge = |h: &Holder, at: Instant| if h.pid == 37665 { Judged { replaced: true, ..Judged::default() } } else { by_path(h, at) };
        let holder = |pid: u32| f.holders.iter().find(|h| h.pid == pid).cloned();
        let start_of = |pid: u32| f.holders.iter().find(|h| h.pid == pid).map(|h| h.start);
        let src = Sources { holder: &holder, judge: &judge, parent: &|_| None, lineage: &no_lineage, start_of: &start_of, threads: &no_threads, ssh_ports: &f.ssh };
        let l = build(&sockets(), true, &walk, &src, far(), 1, Duration::ZERO);
        let sshd: Vec<&Listening> = l.listeners.iter().filter(|x| x.pid == 37665).collect();
        assert!(!sshd.is_empty() && sshd.iter().all(|x| x.origin == "replaced" && x.service.is_none() && x.path == "/usr/sbin/sshd"), "{sshd:?}");
    }

    impl Fixture {
        fn new() -> Fixture {
            let (holders, _) = table();
            Fixture { holders, ssh: [22].into_iter().collect() }
        }

        fn list(&self, walk: &Walk, lineage: &dyn Fn(&[u32], Instant) -> Option<Lineage>) -> Listing {
            let holder = |pid: u32| self.holders.iter().find(|h| h.pid == pid).cloned();
            let parent = |_: u32| Some("/usr/lib/systemd/systemd".to_owned());
            let start_of = |pid: u32| self.holders.iter().find(|h| h.pid == pid).map(|h| h.start);
            let src = Sources { holder: &holder, judge: &by_path, parent: &parent, lineage, start_of: &start_of, threads: &no_threads, ssh_ports: &self.ssh };
            build(&sockets(), true, walk, &src, Instant::now() + Duration::from_secs(60), 1_000, Duration::from_millis(9))
        }
    }

    fn no_lineage(pids: &[u32], _: Instant) -> Option<Lineage> {
        Some(pids.iter().map(|p| (*p, (3, None))).collect())
    }

    fn rows(l: &Listing) -> Vec<(u32, String, String, u16, bool)> {
        l.listeners.iter().map(|x| (x.pid, x.proto.clone(), x.address.clone(), x.port, x.exposed)).collect()
    }

    /// Of the recorded table, only what listens beyond loopback is listed, each
    /// holder of each socket a line, port 22 systemd's and sshd's, each
    /// OpenSSH's server; the loopback stand-ins and systemd-resolved are not.
    #[test]
    fn only_listeners_beyond_loopback_are_listed_each_holder_once() {
        let f = Fixture::new();
        let (_, walk) = table();
        let l = f.list(&walk, &no_lineage);
        let mut got = rows(&l);
        got.sort();
        assert_eq!(
            got,
            [
                (1, "tcp".to_owned(), "0.0.0.0".to_owned(), 22, true),
                (1, "tcp".to_owned(), "::".to_owned(), 22, true),
                (614, "udp".to_owned(), "172.27.224.10".to_owned(), 68, true),
                (37665, "tcp".to_owned(), "0.0.0.0".to_owned(), 22, true),
                (37665, "tcp".to_owned(), "::".to_owned(), 22, true),
                (130706, "tcp".to_owned(), "0.0.0.0".to_owned(), 18401, true),
                (130707, "tcp".to_owned(), "::".to_owned(), 18402, true),
                (130710, "udp".to_owned(), "0.0.0.0".to_owned(), 50351, true),
                (130710, "udp".to_owned(), "::".to_owned(), 50716, true),
            ]
        );
        assert!(l.listeners.iter().all(|x| x.exposed), "no loopback listener is risky here");
        let ssh: Vec<&Listening> = l.listeners.iter().filter(|x| x.port == 22).collect();
        assert!(ssh.iter().all(|x| x.service.as_deref() == Some("OpenSSH's server")), "{ssh:?}");
        let systemd = ssh.iter().find(|x| x.pid == 1).unwrap();
        assert_eq!((systemd.origin.as_str(), systemd.origin_says.as_str()), ("systemd", "systemd, listening for OpenSSH's server"));
        assert_eq!((systemd.unit.as_deref(), systemd.unit_kind.as_deref()), (Some("init.scope"), Some("init")));
        let sshd = ssh.iter().find(|x| x.pid == 37665).unwrap();
        assert_eq!((sshd.origin.as_str(), sshd.path.as_str()), ("package", "/usr/sbin/sshd"));
        assert_eq!((sshd.unit.as_deref(), sshd.unit_kind.as_deref()), (Some("ssh.service"), Some("system")));
        // systemd and sshd hold the same socket, by its inode.
        let v4: Vec<Option<u64>> = ssh.iter().filter(|x| x.address == "0.0.0.0").map(|x| x.inode).collect();
        assert_eq!(v4, [Some(7631), Some(7631)]);
        let http = l.listeners.iter().find(|x| x.port == 18401).unwrap();
        assert_eq!((http.risk.as_deref(), http.uid, http.pidversion), (Some("python_http_server"), 1000, 3));
        assert!(http.says.as_deref().is_some_and(|s| s.contains("--bind 127.0.0.1 keeps it local")), "{http:?}");
        assert_eq!(http.net_ns, Some(4026531833));
        assert_eq!(http.parent.as_deref(), Some("/usr/lib/systemd/systemd"));
        // Risky ones first, then the rest beyond loopback.
        assert_eq!(l.listeners[0].risk.as_deref(), Some("python_http_server"));
        assert!(l.whole && l.whose == "all" && l.took_ms == 9 && l.processes == walk.processes && l.listed_unix == 1_000);
        assert!(l.notes.is_empty(), "{:?}", l.notes);
        // No argument is kept: they can carry a token.
        let json = serde_json::to_string(&l).unwrap();
        assert!(!json.contains("\"-m\"") && !json.contains("\"18401\"") && !json.contains("[listener]"), "{json}");
        // An interpreter's script is kept, as on the Mac.
        assert_eq!(l.listeners.iter().find(|x| x.port == 50351).and_then(|x| x.script.as_deref()), Some("udp.py"));
    }

    /// A socket no process was found holding is listed beyond loopback all
    /// the same, and makes the listing not whole, saying so; a walk not whole,
    /// or sockets not read whole, are said too.
    #[test]
    fn a_socket_held_by_no_process_read_is_listed_and_said() {
        let f = Fixture::new();
        let (_, mut walk) = table();
        // sshd's descriptors not found: systemd alone holds port 22.
        walk.held.retain(|(pid, _)| *pid != 37665);
        // The stand-in on every IPv4 address found holding nothing.
        walk.held.retain(|(pid, _)| *pid != 130706);
        let l = f.list(&walk, &no_lineage);
        let unheld: Vec<&Listening> = l.listeners.iter().filter(|x| x.origin == "unheld").collect();
        assert_eq!(unheld.len(), 1, "{:?}", rows(&l));
        assert_eq!((unheld[0].pid, unheld[0].port, unheld[0].uid, unheld[0].path.as_str()), (0, 18401, 1000, ""));
        assert!(l.listeners.iter().any(|x| x.pid == 1 && x.port == 22 && x.service.as_deref() == Some("OpenSSH's server")), "by its port alone");
        assert!(!l.whole && l.notes.iter().any(|n| n.contains("1 socket that waits is held by no process this listing read")), "{:?}", l.notes);
        // A walk not whole.
        let (_, mut walk) = table();
        walk.whole = false;
        assert!(!f.list(&walk, &no_lineage).whole);
    }

    /// A socket held only by a thread with a file table of its own, or by the
    /// threads of a process whose first thread has ended, is found among the
    /// threads before it is called unheld.
    #[test]
    fn a_socket_held_by_a_thread_alone_is_found_among_the_threads() {
        let f = Fixture::new();
        let (_, mut walk) = table();
        walk.held.retain(|(pid, _)| *pid != 130706);
        let asked = std::cell::RefCell::new(BTreeSet::new());
        let threads = |inodes: &BTreeSet<u32>, _: Instant| -> (Vec<(u32, Vec<u32>)>, bool) {
            asked.borrow_mut().extend(inodes.iter().copied());
            (vec![(130706, vec![5726959])], true)
        };
        // A holder found among the threads is judged by its file as any other
        // is, the reader saying nothing of it.
        let judged = std::cell::RefCell::new(BTreeSet::new());
        let judge = |h: &Holder, at: Instant| {
            judged.borrow_mut().insert(h.pid);
            by_path(h, at)
        };
        let holder = |pid: u32| f.holders.iter().find(|h| h.pid == pid).cloned();
        let start_of = |pid: u32| f.holders.iter().find(|h| h.pid == pid).map(|h| h.start);
        let src = Sources { holder: &holder, judge: &judge, parent: &|_| None, lineage: &no_lineage, start_of: &start_of, threads: &threads, ssh_ports: &f.ssh };
        let l = build(&sockets(), true, &walk, &src, Instant::now() + Duration::from_secs(60), 1, Duration::ZERO);
        assert!(asked.borrow().contains(&5726959), "the unheld socket was looked for among the threads");
        let found = l.listeners.iter().find(|x| x.port == 18401).unwrap();
        assert_eq!((found.pid, found.origin.as_str()), (130706, "package"));
        assert!(judged.borrow().contains(&130706), "judged by its file");
        assert!(l.whole, "{:?}", l.notes);
    }

    /// A socket whose holder cannot be read is listed, never dropped, its
    /// holder said as one the listing could not read; so is one whose number
    /// names another process by the time lineage answers.
    #[test]
    fn a_socket_whose_holder_cannot_be_read_is_listed_as_such() {
        let mut short = Fixture::new();
        short.holders.retain(|h| h.pid != 614);
        let (_, walk) = table();
        let l = short.list(&walk, &no_lineage);
        let dhcp = l.listeners.iter().find(|x| x.port == 68).expect("listed, not dropped");
        assert_eq!((dhcp.pid, dhcp.origin.as_str(), dhcp.uid, dhcp.path.as_str()), (614, "unread", 998, ""));
        assert_eq!(dhcp.origin_says, "held by a process this listing could not read");
        assert!(!l.whole && l.notes.iter().any(|n| n.contains("1 process holding sockets could not be read")), "{:?}", l.notes);
        // One whose sockets are on loopback alone is said as such, its sockets
        // not listed.
        let mut looped = Fixture::new();
        looped.holders.retain(|h| h.pid != 130708);
        let l = looped.list(&walk, &no_lineage);
        assert!(!l.listeners.iter().any(|x| x.pid == 130708), "{:?}", rows(&l));
        assert!(l.notes.iter().any(|n| n.contains("1 process holding sockets could not be read") && n.contains("1 on loopback is not listed")), "{:?}", l.notes);
        // A holder whose number names another process by the time lineage
        // answers.
        let moved = Fixture::new();
        let holder = |pid: u32| moved.holders.iter().find(|h| h.pid == pid).cloned();
        let start_of = |pid: u32| if pid == 130707 { Some(999) } else { Some(100) };
        let src = Sources { holder: &holder, judge: &by_path, parent: &|_| None, lineage: &no_lineage, start_of: &start_of, threads: &no_threads, ssh_ports: &moved.ssh };
        let l = build(&sockets(), true, &walk, &src, Instant::now() + Duration::from_secs(60), 1, Duration::ZERO);
        let changed = l.listeners.iter().find(|x| x.port == 18402).expect("listed, not dropped");
        assert_eq!((changed.pid, changed.origin.as_str(), changed.risk.as_deref()), (130707, "unread", None));
        assert!(!l.whole);
    }

    /// A process holding many sockets is read once, whatever it holds, its
    /// arguments copied for none of them; the listing keeps at most MAX_LISTED,
    /// saying how many more there were, and its reply fits the client's limit.
    #[test]
    fn a_holder_of_many_sockets_is_read_once_and_the_listing_is_bounded() {
        let n = 3_000u32;
        let sockets: Vec<Inet> = (0..n)
            .map(|i| Inet {
                proto: Proto::Tcp,
                local: format!("0.0.0.0:{}", 20_000 + i).parse().unwrap(),
                foreign: "0.0.0.0:0".parse().unwrap(),
                state: crate::inet::LISTEN,
                uid: 1000,
                inode: 100_000 + i,
            })
            .collect();
        let walk = Walk { held: vec![(900, (0..n).map(|i| 100_000 + i).collect())], processes: 1, whole: true, ..Walk::default() };
        let reads = std::cell::Cell::new(0);
        let long = "x".repeat(MAX_ARG);
        let holder = |pid: u32| {
            reads.set(reads.get() + 1);
            Some(Holder {
                pid,
                ppid: 1,
                uid: 1000,
                start: 7,
                path: format!("/home/dev/{}", "p".repeat(2000)),
                args: vec![long.clone(); 64],
                cgroup: Some(format!("/user.slice/{}", "u".repeat(2000))),
                ..Holder::default()
            })
        };
        let ssh = BTreeSet::new();
        let src = Sources { holder: &holder, judge: &by_path, parent: &|_| Some("q".repeat(2000)), lineage: &no_lineage, start_of: &|_| Some(7), threads: &no_threads, ssh_ports: &ssh };
        let l = build(&sockets, true, &walk, &src, Instant::now() + Duration::from_secs(60), 1, Duration::ZERO);
        assert_eq!(reads.get(), 1, "one read of the holder");
        assert!(l.listeners.len() <= MAX_KEPT, "{}", l.listeners.len());
        assert!(!l.whole && l.notes.iter().any(|n| n.contains("more listeners are not kept")), "{:?}", l.notes);
        // Each account is shown at most MAX_LISTED, in a reply that fits.
        let l = shown(&l, 1000);
        assert!(l.listeners.len() <= MAX_LISTED, "{}", l.listeners.len());
        assert!(!l.whole && l.notes.iter().any(|n| n.contains("more listeners are not shown")), "{:?}", l.notes);
        let size = serde_json::to_string(&control::protocol::Reply::Exposure(l.clone())).unwrap().len();
        assert!(size <= REPLY_ROOM, "{size} bytes");
        // The pairs a listing reads are bounded too: two processes sharing
        // more sockets than MAX_PAIRS allows between them.
        let many: Vec<Inet> = (0..40_000u32)
            .map(|i| Inet { inode: 200_000 + i, local: format!("127.0.0.1:{}", 1 + i % 60_000).parse().unwrap(), ..sockets[0] })
            .collect();
        let shared: Vec<u32> = (0..40_000u32).map(|i| 200_000 + i).collect();
        let walk = Walk { held: vec![(901, shared.clone()), (902, shared)], processes: 2, whole: true, ..Walk::default() };
        let l = build(&many, true, &walk, &src, Instant::now() + Duration::from_secs(60), 1, Duration::ZERO);
        assert!(!l.whole && l.notes.iter().any(|n| n.contains("More processes hold these sockets than the listing reads")), "{:?}", l.notes);
    }

    /// A program with many arguments and many sockets does not use up the
    /// listing's time, in which the others are still to be read.
    #[test]
    fn a_holders_arguments_are_read_once_for_all_its_sockets() {
        let inet = |i: u32| Inet {
            proto: Proto::Tcp,
            local: format!("0.0.0.0:{}", 20_000 + i).parse().unwrap(),
            foreign: "0.0.0.0:0".parse().unwrap(),
            state: crate::inet::LISTEN,
            uid: 1000,
            inode: 100_000 + i,
        };
        let sockets: Vec<Inet> = (0..2_000).map(inet).collect();
        let walk = Walk { held: vec![(900, (0..2_000).map(|i| 100_000 + i).collect())], processes: 1, whole: true, ..Walk::default() };
        let holder = |pid: u32| Some(Holder { pid, ppid: 1, uid: 1000, start: 7, path: "/home/dev/srv".into(), args: vec!["x".into(); 20_000], ..Holder::default() });
        let ssh = BTreeSet::new();
        let src = Sources { holder: &holder, judge: &by_path, parent: &|_| None, lineage: &no_lineage, start_of: &|_| Some(7), threads: &no_threads, ssh_ports: &ssh };
        let start = Instant::now();
        let l = build(&sockets, true, &walk, &src, start + Duration::from_secs(60), 1, Duration::ZERO);
        assert_eq!(l.listeners.len(), MAX_KEPT.min(2_000), "{:?}", l.notes);
        assert!(start.elapsed() < Duration::from_secs(3), "{:?}", start.elapsed());
    }

    /// A process's arguments are read to a bounded prefix, each cut, however
    /// many it was started with; every argument in that prefix is judged, the
    /// 65th and later among them, and an area that ran on past it is said to.
    #[test]
    fn a_holders_arguments_are_bounded() {
        let mut area = Vec::new();
        for _ in 0..200_000 {
            area.extend_from_slice(b"xy\0");
        }
        let (args, cut) = bounded_args(&area[..MAX_CMDLINE + 1]);
        assert!(cut && args.len() == MAX_CMDLINE.div_ceil(3), "{}", args.len());
        let mut one = vec![b'z'; 5 * MAX_ARG];
        one.push(0);
        assert_eq!(bounded_args(&one).0[0].len(), MAX_ARG);
        assert_eq!(bounded_args(b"python3\0-m\0http.server\0"), (vec!["python3".to_owned(), "-m".to_owned(), "http.server".to_owned()], false));
        // A browser's debugging switch after a hundred others is judged.
        let mut chrome = b"/opt/google/chrome/chrome\0".to_vec();
        for i in 0..100 {
            chrome.extend_from_slice(format!("--flag-{i}\0").as_bytes());
        }
        chrome.extend_from_slice(b"--remote-debugging-port=9222\0");
        let (args, cut) = bounded_args(&chrome);
        assert!(!cut && args.last().map(String::as_str) == Some("--remote-debugging-port=9222"), "{} arguments", args.len());
        const { assert!(MAX_CMDLINE <= 64 * 1024) };
    }

    /// A holder whose arguments ran on past those read is said, and the listing
    /// is then not whole.
    #[test]
    fn arguments_past_those_read_are_said() {
        let mut f = Fixture::new();
        for h in f.holders.iter_mut().filter(|h| h.pid == 130706) {
            h.args_cut = true;
        }
        let (_, walk) = table();
        let l = f.list(&walk, &no_lineage);
        assert!(!l.whole && l.notes.iter().any(|n| n.contains("1 process's arguments run on past the 64 KiB a listing reads")), "{:?}", l.notes);
    }

    /// Past its deadline the listing stops, keeps what it made and says it ran
    /// out of its time.
    #[test]
    fn a_listing_past_its_time_stops_and_says_so() {
        let f = Fixture::new();
        let (_, walk) = table();
        let holder = |pid: u32| f.holders.iter().find(|h| h.pid == pid).cloned();
        let src = Sources { holder: &holder, judge: &by_path, parent: &|_| None, lineage: &no_lineage, start_of: &|_| Some(100), threads: &no_threads, ssh_ports: &f.ssh };
        let late = build(&sockets(), true, &walk, &src, Instant::now(), 1, Duration::ZERO);
        assert!(!late.whole && late.notes.iter().any(|n| n.contains("ran out of its time")), "{:?}", late.notes);
        // Sockets not read whole.
        let src = Sources { holder: &holder, judge: &by_path, parent: &|_| None, lineage: &no_lineage, start_of: &|_| Some(100), threads: &no_threads, ssh_ports: &f.ssh };
        assert!(!build(&sockets(), false, &walk, &src, Instant::now() + Duration::from_secs(60), 1, Duration::ZERO).whole);
    }

    /// A listing whose reply would pass the client's limit is cut to fit,
    /// saying how many it left out.
    #[test]
    fn a_listing_is_cut_to_fit_its_reply() {
        let f = Fixture::new();
        let (_, walk) = table();
        let mut l = f.list(&walk, &no_lineage);
        let one = l.listeners[0].clone();
        l.listeners = vec![one; 400];
        for (i, x) in l.listeners.iter_mut().enumerate() {
            x.path = format!("/{i}/{}", "p".repeat(MAX_PATH - 10));
        }
        let fitted = fit(l, 100 * 1024);
        assert!(serde_json::to_string(&control::protocol::Reply::Exposure(fitted.clone())).unwrap().len() <= 100 * 1024);
        assert!(!fitted.whole && fitted.notes.iter().any(|n| n.contains("to keep the reply within its size")), "{:?}", fitted.notes);
    }

    /// Sessions not known, because the worker did not answer in time, are said,
    /// and the listing is not whole; the worker is asked about the listed
    /// holders alone, so never more than it answers.
    #[test]
    fn sessions_not_known_are_said() {
        let f = Fixture::new();
        let (_, walk) = table();
        let late = |_: &[u32], _: Instant| -> Option<Lineage> { None };
        let l = f.list(&walk, &late);
        assert!(l.listeners.iter().all(|x| x.session.is_none()));
        assert!(!l.whole && l.notes.iter().any(|n| n.contains("did not answer in time")), "{:?}", l.notes);
        // More holders than the worker is asked about.
        let n = MAX_ASKED as u32 + 4;
        let sockets: Vec<Inet> = (0..n)
            .map(|i| Inet {
                proto: Proto::Tcp,
                local: format!("0.0.0.0:{}", 1 + i).parse().unwrap(),
                foreign: "0.0.0.0:0".parse().unwrap(),
                state: crate::inet::LISTEN,
                uid: 1000,
                inode: 1_000 + i,
            })
            .collect();
        let walk = Walk { held: (0..n).map(|i| (10_000 + i, vec![1_000 + i])).collect(), processes: n as usize, whole: true, ..Walk::default() };
        let holder = |pid: u32| Some(Holder { pid, ppid: 1, uid: 1000, start: 1, path: "/home/dev/srv".into(), args: vec!["srv".into()], ..Holder::default() });
        let asked = std::cell::Cell::new(0usize);
        let lineage = |pids: &[u32], _: Instant| -> Option<Lineage> {
            asked.set(pids.len());
            Some(pids.iter().map(|p| (*p, (1, None))).collect())
        };
        let ssh = BTreeSet::new();
        let src = Sources { holder: &holder, judge: &by_path, parent: &|_| None, lineage: &lineage, start_of: &|_| Some(1), threads: &no_threads, ssh_ports: &ssh };
        let l = build(&sockets, true, &walk, &src, Instant::now() + Duration::from_secs(60), 1, Duration::ZERO);
        // The worker is asked only about the holders kept, at most
        // MAX_ASKED, and each of them is answered.
        assert!(asked.get() <= MAX_KEPT && asked.get() <= MAX_ASKED, "{}", asked.get());
        assert!(l.listeners.iter().all(|x| x.pidversion == 1), "every listed holder's generation known");
    }

    /// Processes in other network namespaces, and a container engine running,
    /// are said, as what the listing does not read; they leave it whole. A few
    /// of their programs are named, so that a browser's sandbox is told from a
    /// container.
    #[test]
    fn other_namespaces_and_container_engines_are_said() {
        let f = Fixture::new();
        let (_, mut walk) = table();
        walk.other_net = 3;
        walk.other_net_names = vec!["chrome".into(), "podman".into()];
        walk.engines = vec!["dockerd".into()];
        let l = f.list(&walk, &no_lineage);
        assert!(l.whole, "{:?}", l.notes);
        assert!(l.notes.iter().any(|n| n.contains("3 processes run in other network namespaces") && n.contains("among them chrome and podman")), "{:?}", l.notes);
        assert!(l.notes.iter().any(|n| n.starts_with("dockerd runs")), "{:?}", l.notes);
    }

    /// The walk's own limits are said, each with what it means for a socket
    /// said to be held by no process, and leave the listing not whole.
    #[test]
    fn the_walks_limits_are_said() {
        let notes = walk_notes(&Stops { out_of_time: Some(120), fds_cut: 1, ..Stops::default() });
        assert!(notes.iter().any(|n| n.contains("ran out of its time after 120 processes")), "{notes:?}");
        assert!(notes.iter().any(|n| n.contains("1 process holds more descriptors than the 65536 a listing reads of each")), "{notes:?}");
        assert!(walk_notes(&Stops { unreadable: true, ..Stops::default() }).iter().any(|n| n.contains("/proc could not be read")));
        assert!(walk_notes(&Stops { pairs_cut: 9, ..Stops::default() }).iter().any(|n| n.contains("only a socket's first holder is kept")));
        assert!(walk_notes(&Stops::default()).is_empty());
        let f = Fixture::new();
        let (_, mut walk) = table();
        walk.whole = false;
        walk.notes = notes;
        let l = f.list(&walk, &no_lineage);
        assert!(!l.whole && l.notes.iter().any(|n| n.contains("ran out of its time after 120 processes")), "{:?}", l.notes);
    }

    /// A program is judged by its file: one the account could change, a
    /// risky loopback listener, a session's server, each as the table says.
    #[test]
    fn each_holder_is_classified_by_its_file_and_its_session() {
        let mut f = Fixture::new();
        for h in f.holders.iter_mut().filter(|h| h.uid == 1000) {
            h.path = "/home/admin/.local/bin/python3".to_owned();
        }
        let (_, walk) = table();
        let lineage = |pids: &[u32], _: Instant| -> Option<Lineage> {
            Some(pids.iter().map(|p| (*p, (5, (*p == 130707).then(|| ("130707.5".to_owned(), AgentKind::ClaudeCode))))).collect())
        };
        let l = f.list(&walk, &lineage);
        let wide = l.listeners.iter().find(|x| x.port == 18402).unwrap();
        assert_eq!((wide.origin.as_str(), wide.session.as_deref(), wide.kind), ("writable", Some("130707.5"), Some(AgentKind::ClaudeCode)));
        let udp = l.listeners.iter().find(|x| x.port == 50351).unwrap();
        assert_eq!((udp.origin.as_str(), udp.risk.as_deref()), ("writable", None));
        let dhcp = l.listeners.iter().find(|x| x.port == 68).unwrap();
        assert_eq!((dhcp.origin.as_str(), dhcp.uid, dhcp.unit.as_deref()), ("package", 998, Some("systemd-networkd.service")));
        // Ordered: risky beyond loopback, then programs no package vouches
        // for, then packages', then systemd's.
        let order: Vec<&str> = l.listeners.iter().map(|x| x.origin.as_str()).collect();
        let first_package = order.iter().position(|o| *o == "package").unwrap();
        assert!(order[..first_package].iter().all(|o| *o == "writable"), "{order:?}");
        assert_eq!(*order.last().unwrap(), "systemd", "{order:?}");
        // A risky one on loopback is in the second list.
        let mut inspector = Fixture::new();
        for h in inspector.holders.iter_mut().filter(|h| h.pid == 130708) {
            h.path = "/usr/bin/node".to_owned();
            h.args = vec!["node".into(), "--inspect=18403".into(), "app.js".into()];
        }
        let l = inspector.list(&walk, &no_lineage);
        let local = l.listeners.iter().find(|x| x.port == 18403).expect("the inspector on loopback");
        assert!(!local.exposed && local.risk.as_deref() == Some("node_inspector"));
        assert!(local.says.as_deref().is_some_and(|s| s.contains("this machine")), "{local:?}");
        assert_eq!(l.summary().loopback_risky, 1);
    }

    /// Each account sees its own and the system's accounts' listeners; root
    /// sees every one.
    #[test]
    fn each_account_sees_its_own_and_the_systems() {
        let f = Fixture::new();
        let (_, walk) = table();
        let mut all = f.list(&walk, &no_lineage);
        // Another account's listener.
        let mut other = all.listeners[0].clone();
        other.uid = 1001;
        other.pid = 4242;
        all.listeners.push(other);
        assert_eq!(visible_to(&all, 0), all);
        let mine = visible_to(&all, 1000);
        assert!(mine.listeners.iter().all(|l| l.uid == 1000 || system_account(l.uid)));
        assert!(mine.listeners.iter().any(|l| l.pid == 1) && mine.listeners.iter().any(|l| l.uid == 998));
        assert_eq!(mine.hidden, 1);
        let theirs = visible_to(&all, 1001);
        assert_eq!(theirs.listeners.iter().filter(|l| l.uid == 1000).count(), 0);
        assert_eq!(theirs.hidden, 4, "the four stand-in lines are the admin account's");
        assert!(system_account(0) && system_account(991) && system_account(65534) && !system_account(1000) && !system_account(1001));
    }

    fn numbered(n: u64) -> Listing {
        Listing { listed_unix: n, took_ms: 0, whose: "all".into(), whole: true, processes: 0, listeners: Vec::new(), hidden: 0, notes: Vec::new() }
    }

    /// One listing at a time; one made within the lister's time of its end
    /// is given again (counted from its end, not from its asker's arrival).
    #[test]
    fn a_fresh_listing_is_given_again() {
        let lister = std::sync::Arc::new(Lister::new(Duration::from_millis(400), Duration::from_secs(5)));
        let made = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let counter = made.clone();
        let make: Make = std::sync::Arc::new(move || {
            let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            // A listing that takes longer than the lister's freshness.
            std::thread::sleep(Duration::from_millis(500));
            numbered(n)
        });
        assert_eq!(lister.get(&make).map(|l| l.listed_unix), Some(1));
        assert_eq!(lister.get(&make).map(|l| l.listed_unix), Some(1), "fresh from its end");
        std::thread::sleep(Duration::from_millis(450));
        assert_eq!(lister.get(&make).map(|l| l.listed_unix), Some(2), "stale");
        assert_eq!(made.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(lister.last().map(|l| l.listed_unix), Some(2));
    }

    /// A listing whose making failed is one of none, not whole, saying why, and
    /// made now, not at the epoch.
    #[test]
    fn a_failed_listing_says_why() {
        let l = failed("a thread panicked at listing.rs");
        assert!(!l.whole && l.listeners.is_empty() && l.notes == ["The listing failed: a thread panicked at listing.rs."]);
        assert!(l.listed_unix > 1_700_000_000, "{}", l.listed_unix);
    }

    /// A listing that runs past its stuck time is let be, said once, and
    /// another is started beside it, so the inventory is not frozen; at most
    /// one is let be at a time.
    #[test]
    fn a_stuck_listing_does_not_freeze_the_next() {
        use std::sync::{Arc, Mutex, mpsc};
        let said = Arc::new(Mutex::new(Vec::<String>::new()));
        let heard = Arc::clone(&said);
        let lister = Arc::new(Lister::new(Duration::ZERO, Duration::from_millis(100)).stuck_after(Duration::from_millis(300)).saying(move |l| heard.lock().unwrap().push(l)));
        let (_keep, never) = mpsc::channel::<()>();
        let never = Arc::new(Mutex::new(never));
        let made = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let counter = Arc::clone(&made);
        let make: Make = Arc::new(move || {
            let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            if n == 1 {
                // The first never ends while the test runs.
                let _ = never.lock().unwrap().recv_timeout(Duration::from_secs(30));
            }
            numbered(n)
        });
        assert!(lister.get(&make).is_none(), "nothing made yet");
        std::thread::sleep(Duration::from_millis(350));
        let next = lister.get(&make).expect("a listing beside the stuck one");
        assert_eq!(next.listed_unix, 2);
        assert_eq!(said.lock().unwrap().len(), 1, "{:?}", said.lock().unwrap());
        assert!(said.lock().unwrap()[0].contains("another is started beside it"), "{:?}", said.lock().unwrap());
        // Later listings go on being made while the first is let be.
        assert_eq!(lister.get(&make).map(|l| l.listed_unix), Some(3));
        assert_eq!(said.lock().unwrap().len(), 1);
    }

    /// A holder being read by one listing is not read by another meanwhile, so
    /// a read that never returns holds up one listing at most; once it returns,
    /// the holder is read again.
    #[test]
    fn a_holder_being_read_is_not_read_again_meanwhile() {
        use std::sync::mpsc;
        let (inside, entered) = mpsc::channel::<()>();
        let (release, held) = mpsc::channel::<()>();
        let first = std::thread::spawn(move || {
            read_once(4_000_077, || {
                inside.send(()).unwrap();
                held.recv().unwrap();
                Some(Holder { pid: 4_000_077, ..Holder::default() })
            })
        });
        entered.recv().unwrap();
        assert!(read_once(4_000_077, || panic!("read again while being read")).is_none());
        assert_eq!(read_once(4_000_078, || Some(Holder { pid: 4_000_078, ..Holder::default() })).map(|h| h.pid), Some(4_000_078));
        release.send(()).unwrap();
        assert_eq!(first.join().unwrap().map(|h| h.pid), Some(4_000_077));
        assert_eq!(read_once(4_000_077, || Some(Holder { pid: 4_000_077, ..Holder::default() })).map(|h| h.pid), Some(4_000_077));
    }

    /// The status's summary never waits on a listing being made; an asker waits
    /// at most the lister's wait, then is given the last listing, said to be
    /// late, or none; and one listing is made at a time however many ask.
    #[test]
    fn status_never_waits_on_a_listing_being_made() {
        use std::sync::{Arc, Mutex, mpsc};
        let lister = Arc::new(Lister::new(Duration::ZERO, Duration::from_millis(300)));
        let (release, held) = mpsc::channel::<()>();
        let held = Arc::new(Mutex::new(held));
        let made = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (counter, gate) = (made.clone(), held.clone());
        let make: Make = Arc::new(move || {
            let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            if n > 1 {
                // The second listing waits until it is let go.
                let _ = gate.lock().unwrap().recv();
            }
            numbered(n)
        });
        assert_eq!(lister.get(&make).map(|l| l.listed_unix), Some(1));
        let asked = Instant::now();
        let late = lister.get(&make).expect("the last listing, while the next is made");
        assert!(asked.elapsed() < Duration::from_secs(2), "{:?}", asked.elapsed());
        assert_eq!(late.listed_unix, 1);
        assert!(late.notes.iter().any(|n| n.contains("did not finish in time")), "{:?}", late.notes);
        // A listing from before is never said to be whole, whatever it said
        // when it was made.
        assert!(!late.whole);
        // While it is being made, the status's summary does not wait.
        let read = Instant::now();
        assert_eq!(lister.last().map(|l| l.listed_unix), Some(1));
        assert!(read.elapsed() < Duration::from_millis(100), "{:?}", read.elapsed());
        // Another asker meanwhile starts no second listing.
        let _ = lister.get(&make);
        assert_eq!(made.load(std::sync::atomic::Ordering::SeqCst), 2);
        release.send(()).unwrap();
        let mut got = None;
        for _ in 0..50 {
            got = lister.last().map(|l| l.listed_unix);
            if got == Some(2) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(got, Some(2));
        // With nothing made before, a late asker is given none.
        let empty = Arc::new(Lister::new(Duration::ZERO, Duration::from_millis(50)));
        let (_keep, never) = mpsc::channel::<()>();
        let never = Arc::new(Mutex::new(never));
        let stuck: Make = Arc::new(move || {
            let _ = never.lock().unwrap().recv_timeout(Duration::from_secs(2));
            numbered(9)
        });
        assert!(empty.get(&stuck).is_none());
    }

    // Bytes one thread holds at once, counted by the test binary's
    // allocator, the fuzz helper's, while that thread is measured.
    use crate::fuzz::counting;

    fn listener(uid: u32, local: &str, inode: u32) -> Inet {
        Inet { proto: Proto::Tcp, local: local.parse().unwrap(), foreign: "0.0.0.0:0".parse().unwrap(), state: crate::inet::LISTEN, uid, inode }
    }

    fn far() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    /// Many processes holding one socket are read as at most MAX_PER_SOCKET
    /// holders, and many holders as at most MAX_HOLDERS, the rest counted and
    /// said; each holder's arguments are dropped once its sockets are
    /// classified, so what a listing holds at once does not grow with its
    /// holders' arguments.
    #[test]
    fn many_holders_are_read_within_bounds_and_their_arguments_not_held() {
        let long = "x".repeat(MAX_ARG);
        let reads = std::cell::Cell::new(0usize);
        let holder = |pid: u32| {
            reads.set(reads.get() + 1);
            Some(Holder { pid, ppid: 1, uid: 1000, start: 7, path: "/home/dev/srv".into(), args: vec![long.clone(); 64], ..Holder::default() })
        };
        let ssh = BTreeSet::new();
        let src = Sources { holder: &holder, judge: &by_path, parent: &|_| None, lineage: &no_lineage, start_of: &|_| Some(7), threads: &no_threads, ssh_ports: &ssh };
        // 3,000 sockets, each its own holder's, each holder with 64 KiB of
        // arguments: what the listing holds at once stays far below what
        // their arguments come to together.
        let many: Vec<Inet> = (0..3_000u32).map(|i| listener(1000, &format!("0.0.0.0:{}", 10_000 + i), 60_000 + i)).collect();
        let walk = Walk { held: (0..3_000u32).map(|i| (20_000 + i, vec![60_000 + i])).collect(), processes: 3_000, whole: true, ..Walk::default() };
        let (l, peak) = counting::peak_during(|| build(&many, true, &walk, &src, far(), 1, Duration::ZERO));
        assert_eq!(reads.get(), 3_000);
        assert!(peak < 32 << 20, "{peak} bytes held at once; the arguments together are {} bytes", 3_000 * 64 * MAX_ARG);
        assert!(!l.listeners.is_empty());
        reads.set(0);
        // One socket beyond loopback, shared by 20,000 forks of one server.
        let one = vec![listener(1000, "0.0.0.0:7000", 50_000)];
        let walk = Walk { held: (0..20_000u32).map(|i| (10_000 + i, vec![50_000])).collect(), processes: 20_000, whole: true, ..Walk::default() };
        let l = build(&one, true, &walk, &src, far(), 1, Duration::ZERO);
        assert!(reads.get() <= MAX_PER_SOCKET, "{} read", reads.get());
        assert!(!l.listeners.is_empty() && l.listeners.len() <= MAX_PER_SOCKET, "{}", l.listeners.len());
        assert!(!l.whole && l.notes.iter().any(|n| n.contains("more processes hold one socket than the")), "{:?}", l.notes);
        // More holders than a listing reads, each said.
        reads.set(0);
        let short = |pid: u32| {
            reads.set(reads.get() + 1);
            Some(Holder { pid, ppid: 1, uid: 1000, start: 7, path: "/home/dev/srv".into(), args: vec!["srv".into()], ..Holder::default() })
        };
        let src = Sources { holder: &short, judge: &by_path, parent: &|_| None, lineage: &no_lineage, start_of: &|_| Some(7), threads: &no_threads, ssh_ports: &ssh };
        let n = MAX_HOLDERS as u32 + 500;
        let more: Vec<Inet> = (0..n).map(|i| listener(1000, &format!("0.0.0.0:{}", 1 + i), 100_000 + i)).collect();
        let walk = Walk { held: (0..n).map(|i| (30_000 + i, vec![100_000 + i])).collect(), processes: n as usize, whole: true, ..Walk::default() };
        let l = build(&more, true, &walk, &src, far(), 1, Duration::ZERO);
        assert!(reads.get() <= MAX_HOLDERS, "{} read", reads.get());
        assert!(!l.whole && l.notes.iter().any(|n| n.contains("500 more processes hold sockets than a listing reads")), "{:?}", l.notes);
    }

    /// A program in a snap is a package's, by its path below a squashfs mount
    /// in `/snap`, which only root can make in this machine's own mount
    /// namespace, as snapd does; a program at such a path with no such mount,
    /// or below another file system's mount, is not.
    #[test]
    fn a_snaps_program_is_a_packages() {
        let mounts = "24 1 8:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n\
                      97 24 7:3 / /snap/k8s/123 ro,nodev,relatime shared:50 - squashfs /dev/loop3 ro,errors=continue\n\
                      98 24 7:4 / /snap/core22/1564 ro,nodev,relatime shared:51 - squashfs /dev/loop4 ro\n\
                      99 24 0:44 / /snap/fake rw,relatime shared:52 - tmpfs tmpfs rw\n";
        assert!(snap_mounted("/snap/k8s/123/bin/k8sd", mounts));
        assert!(snap_mounted("/snap/core22/1564/usr/bin/python3", mounts));
        assert!(!snap_mounted("/snap/k8s/1234/bin/k8sd", mounts), "another revision's path, not mounted");
        assert!(!snap_mounted("/snap/fake/bin/x", mounts), "a tmpfs is no snap");
        assert!(!snap_mounted("/usr/local/bin/k3s", mounts));
        assert!(!snap_mounted("/home/dev/snap/k8s/123/x", mounts));
    }

    /// What the exposed kind marks from is every holder of a socket that waits
    /// beyond loopback, taken before the inventory's caps and order, so a
    /// session's many sockets in the developer's own account, which put the
    /// developer's server out of the inventory's kept entries, leave it among
    /// what is marked from.
    #[test]
    fn what_the_exposed_kind_marks_from_is_every_holder_beyond_loopback() {
        let holder = |pid: u32| {
            let path = if pid == 4000 { "/usr/bin/node" } else { "/home/dev/.cache/x/srv" };
            Some(Holder { pid, ppid: 1, uid: 1000, start: 7, path: path.into(), args: vec!["srv".into()], ..Holder::default() })
        };
        let ssh = BTreeSet::new();
        let src = Sources { holder: &holder, judge: &by_path, parent: &|_| None, lineage: &no_lineage, start_of: &|_| Some(7), threads: &no_threads, ssh_ports: &ssh };
        let mut sockets = vec![listener(0, "0.0.0.0:22", 1), listener(1000, "0.0.0.0:3000", 2), listener(1000, "127.0.0.1:5000", 3)];
        let n = 2_100u32;
        let udp = |i: u32| Inet { proto: Proto::Udp, local: format!("0.0.0.0:{}", 1024 + i).parse().unwrap(), foreign: "0.0.0.0:0".parse().unwrap(), state: 7, uid: 1000, inode: 10_000 + i };
        sockets.extend((0..n).map(udp));
        let held = vec![(900, vec![1]), (4000, vec![2]), (4001, vec![3]), (5000, (0..n).map(|i| 10_000 + i).collect())];
        let walk = Walk { held, processes: 4, whole: true, ..Walk::default() };
        let (l, m) = build_marking(&sockets, true, &walk, &src, far(), 1, Duration::ZERO);
        assert!(!l.listeners.iter().any(|x| x.pid == 4000), "the inventory's cap leaves the server out");
        let pids: BTreeSet<u32> = m.held.iter().map(|h| h.pid).collect();
        assert_eq!(pids, BTreeSet::from([900, 4000, 5000]), "every holder beyond loopback, each once; the one on loopback alone not");
        assert_eq!(m.held.iter().find(|h| h.pid == 4000).map(|h| h.uid), Some(1000));
        assert!(m.whole, "the walk and the sockets read whole");
        let (_, m) = build_marking(&sockets, true, &Walk { whole: false, ..walk.clone() }, &src, far(), 1, Duration::ZERO);
        assert!(!m.whole, "a walk not whole: what is marked from is not either");
        // A socket's holders past the walk's share of 16, a prefork server's
        // later workers, are marked from too; past the walk's bound on them,
        // the marking is not whole.
        let one = vec![listener(1000, "0.0.0.0:7000", 50)];
        let walk = Walk {
            held: (0..16u32).map(|i| (100 + i, vec![50])).collect(),
            beyond: (16..40u32).map(|i| (100 + i, 50)).collect(),
            beyond_share: 24,
            processes: 40,
            whole: true,
            ..Walk::default()
        };
        let (_, m) = build_marking(&one, true, &walk, &src, far(), 1, Duration::ZERO);
        let pids: BTreeSet<u32> = m.held.iter().map(|h| h.pid).collect();
        assert_eq!(pids, (100..140u32).collect::<BTreeSet<u32>>(), "every holder of the socket");
        assert!(m.whole);
        let (_, m) = build_marking(&one, true, &Walk { beyond_cut: true, ..walk }, &src, far(), 1, Duration::ZERO);
        assert!(!m.whole, "holders past the walk's bound on them: not whole");
    }

    /// The search of threads runs once the first threads' holders are read,
    /// with the time left, so a search that takes all of it still leaves them
    /// listed; that it stopped is said.
    #[test]
    fn a_slow_search_of_threads_leaves_the_holders_listed() {
        let f = Fixture::new();
        let (_, mut walk) = table();
        walk.held.retain(|(pid, _)| *pid != 130706);
        let slow = |_: &BTreeSet<u32>, until: Instant| -> (Vec<(u32, Vec<u32>)>, bool) {
            while Instant::now() < until {
                std::thread::sleep(Duration::from_millis(5));
            }
            (Vec::new(), false)
        };
        let holder = |pid: u32| f.holders.iter().find(|h| h.pid == pid).cloned();
        let start_of = |pid: u32| f.holders.iter().find(|h| h.pid == pid).map(|h| h.start);
        let src = Sources { holder: &holder, judge: &by_path, parent: &|_| None, lineage: &no_lineage, start_of: &start_of, threads: &slow, ssh_ports: &f.ssh };
        let l = build(&sockets(), true, &walk, &src, Instant::now() + Duration::from_millis(300), 1, Duration::ZERO);
        assert!(l.listeners.iter().any(|x| x.pid == 37665 && x.port == 22), "{:?}", rows(&l));
        assert!(l.notes.iter().any(|n| n.contains("search of threads") && n.contains("ran out of its time")), "{:?}", l.notes);
    }

    /// One account's many listeners beyond loopback do not push out the
    /// system's, nor another account's risky one on loopback, in any account's
    /// view; a view cut is said as cut.
    #[test]
    fn one_accounts_many_listeners_push_out_no_one_elses() {
        let mut f = Fixture::new();
        // Another account's inspector on loopback.
        for h in f.holders.iter_mut().filter(|h| h.pid == 130708) {
            h.uid = 1001;
            h.path = "/usr/bin/node".to_owned();
            h.args = vec!["node".into(), "--inspect=18403".into(), "app.js".into()];
        }
        f.holders.push(Holder { pid: 900, ppid: 1, uid: 1000, start: 100, path: "/home/dev/srv".into(), args: vec!["srv".into()], ..Holder::default() });
        let mut all = sockets();
        all.extend((0..3_000u32).map(|i| listener(1000, &format!("0.0.0.0:{}", 30_000 + i), 900_000 + i)));
        let (_, mut walk) = table();
        walk.held.push((900, (0..3_000u32).map(|i| 900_000 + i).collect()));
        let holder = |pid: u32| f.holders.iter().find(|h| h.pid == pid).cloned();
        let start_of = |pid: u32| f.holders.iter().find(|h| h.pid == pid).map(|h| h.start);
        let src = Sources { holder: &holder, judge: &by_path, parent: &|_| None, lineage: &no_lineage, start_of: &start_of, threads: &no_threads, ssh_ports: &f.ssh };
        let l = build(&all, true, &walk, &src, far(), 1, Duration::ZERO);
        assert!(l.listeners.len() <= MAX_KEPT, "{}", l.listeners.len());
        for uid in [0, 1000, 1001] {
            let v = shown(&l, uid);
            assert!(v.listeners.len() <= MAX_LISTED, "{uid}: {}", v.listeners.len());
            let ssh: Vec<&Listening> = v.listeners.iter().filter(|x| x.pid == 1 && x.port == 22).collect();
            assert_eq!(ssh.len(), 2, "{uid}: systemd's port 22 kept");
            if uid != 1000 {
                assert!(v.listeners.iter().any(|x| x.port == 18403 && x.risk.as_deref() == Some("node_inspector")), "{uid}: the loopback inspector kept");
            }
            if uid != 1001 {
                assert!(!v.whole && v.notes.iter().any(|n| n.contains("more listeners are not shown")), "{uid}: {:?}", v.notes);
            }
        }
    }
}
