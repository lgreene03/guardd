//! Lineage on Linux: the connector's fork, exec and exit events and
//! `/proc`, fed to `lineage::Tracker` as `guardd` feeds it Endpoint
//! Security's on macOS.
//!
//! The tracker keys a process image by its `model::ProcessKey`, a pid and a
//! generation that changes at every exec. Linux has no generation of its
//! own, so this gives each image one: a number counted up for every process
//! forked or seen and every exec, kept by pid until the process ends. A
//! token here is that key with no users, which are not read from `/proc`
//! yet: they are written as 0, which means unknown, not root.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use lineage::{Exec, OpenRefused, RootRule, Running, Seeded, Tracker};
use model::{AgentKind, AgentTag, ClaimedPackage, ProcessKey, ProcessToken, Users};

use crate::connector::ProcEvent;
use crate::membership;
use crate::procfs::{Image, Reader};
use crate::traces::Standing;

/// How far up a process's parents `adopt` reads before it gives up.
const MAX_DEPTH: usize = 64;
/// The most sessions opened through the control socket at once. Past it no
/// more is opened; none is ever dropped while its root runs.
pub const MAX_OPENED: usize = 1024;
/// How many processes that ended are kept, each with its session or none,
/// the oldest forgotten first, for a change reported after its writer ended
/// ([`Procs::writer`]).
pub const ENDED: usize = 16_384;

/// A session opened through the control socket (`control.rs`): a CI step's.
/// Its root is the first process of a PID namespace made for the step, and
/// no process in that namespace, or in one made below it, can leave it, so
/// the namespace says who is in the step whatever lineage could read. It is
/// kept so that a rebuild of lineage opens it again at the same process, by its
/// start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    pub pid: u32,
    pub start: u64,
    /// The step's PID namespace, by inode.
    pub ns: u64,
    pub tag: AgentTag,
}

/// A process whose exec started a program in a session, kept for the
/// daemon's core limit: its pid, the generation its exec was given, and
/// its start in clock ticks after boot, as read then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kept {
    pub pid: u32,
    generation: u32,
    pub start: Option<u64>,
}

/// A process to move into its session's cgroup (`membership.rs`): its pid,
/// its image as lineage knew it then, and the cgroup's path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Join {
    pub pid: u32,
    key: ProcessKey,
    pub path: String,
    tag: Option<AgentTag>,
    pub start: Option<u64>,
    /// The cgroup it is made beside, two deep below the same session, if
    /// it is.
    pub beside: Option<String>,
}

impl Join {
    /// Whether it is a remote login's root, whose listeners the listen
    /// program may have recorded as outside every session before this
    /// move.
    pub fn remote_root(&self) -> bool {
        self.tag.as_ref().is_some_and(|t| t.kind == AgentKind::Remote && t.root_token.key == self.key)
    }
}

/// The session a running process is judged in when neither
/// `/proc/PID/cgroup` nor Guard's hierarchy can say which cgroup it is in:
/// a script's, the strictest, so it fails closed.
fn unknown_session() -> AgentTag {
    AgentTag { kind: AgentKind::InstallScript, session: "unknown".into(), root_token: token(0, 0), outer: None }
}

/// What a program was started with, read at its exec, or by the seed for
/// one already running ([`Procs::launch`]): the script an interpreter runs,
/// by its real path, and Node.js's own option, if any, that opens its
/// inspector or loads other code (`procfs::node_option`). Kept because the
/// process may rewrite its arguments as it runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Launch {
    pub real_script: Option<String>,
    pub node_option: Option<String>,
}

impl Launch {
    fn of(image: &Image) -> Option<Launch> {
        (image.real_script.is_some() || image.node_option.is_some())
            .then(|| Launch { real_script: image.real_script.clone(), node_option: image.node_option.clone() })
    }
}

/// Who made a change a notification reports, read after it
/// ([`Procs::writer`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Writer {
    /// A process in this session, running or ended lately.
    Session(AgentTag),
    /// A process in no session, running or ended lately.
    NoSession,
    /// No process lineage knows: one that ended unseen, as after the
    /// connector lost events, or one forgotten past [`ENDED`].
    Unknown,
}

impl Writer {
    #[cfg(test)]
    pub fn session(&self) -> Option<&AgentTag> {
        match self {
            Writer::Session(t) => Some(t),
            _ => None,
        }
    }
}

/// A listener to mark for the exposed kind, as the listen program's record
/// or a listing gives it ([`Procs::mark_listener`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListenerAt {
    pub pid: u32,
    /// Its start in clock ticks after boot, where the record gives it, so
    /// that only that process is marked, never a later one given its number.
    pub start: Option<u64>,
    /// Its generation as lineage gave it to a listing, where the listing
    /// gives one, for the same end.
    pub generation: Option<u32>,
    /// Its program's file, by device and inode, as the kernel named it at
    /// its listen; read from `/proc` where none is given.
    pub file: Option<lineage::FileId>,
    /// Marked until a listing judges it: a system unit's program whose
    /// package is not known yet (`policy::listen::LinuxMark::Provisional`).
    pub provisional: bool,
    /// It runs as root, so what it starts is a session that is root.
    pub root: bool,
}

/// What [`Procs::mark_listener`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heard {
    /// Marked now.
    Marked,
    /// Marked already, by an earlier record or listing.
    Already,
    /// In a session, whose children stay in it: not marked.
    InSession,
    /// Not running, or another process has its number now.
    Gone,
}

/// A listener the exposed kind marked, kept so that a rebuild of lineage
/// marks it again with the same code.
#[derive(Clone, Debug)]
struct Marked {
    start: u64,
    path: String,
    script: Option<String>,
    file: Option<lineage::FileId>,
    provisional: bool,
}

/// The script given to lineage for an interpreter listening whose script
/// was not read, or whose program was replaced by an exec since its listen:
/// no path holds a NUL, so no image's script is it, and anything such a
/// listener executes is a root, its own file again included.
const UNREAD_SCRIPT: &str = "\0not read";

pub fn token(pid: u32, generation: u32) -> ProcessToken {
    ProcessToken { key: ProcessKey { pid, generation }, users: Users::default() }
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    generation: u32,
    /// The parent it was forked from, or `/proc`'s when it was read there.
    ppid: u32,
    /// Whether its program is one this daemon saw start, by its exec, or
    /// was forked from one ([`Procs::seen_since_start`]).
    seen: bool,
    /// What it is by the program it started, or was forked from
    /// ([`Procs::standing`]).
    stands: Standing,
}

/// Guard's own cgroup hierarchy as lineage uses it (`membership.rs`), once
/// asked for: what each image's cgroup is, and what is still to be moved.
#[derive(Debug, Default)]
struct Marking {
    name: String,
    /// Each image's cgroup, as read or as this daemon put it there. Only
    /// this daemon moves a process in the hierarchy, so it holds until the
    /// image ends; a read that failed is not kept.
    cache: HashMap<ProcessKey, String>,
    /// Images whose `/` in the cache was read from the process's own file,
    /// which is its first thread's and shows the root while that thread
    /// ends: read again from the asking thread's own file
    /// at its next open.
    unsure: HashSet<ProcessKey>,
    /// Each session's cgroup, by lineage's name for the session.
    paths: HashMap<String, String>,
    /// Lineage's tag for the session each cgroup made since the seed holds,
    /// by path; a cgroup not here is named by its path alone.
    tags: HashMap<String, AgentTag>,
    /// Images whose exec started a session, since the joins were last taken.
    roots: Vec<ProcessKey>,
    /// Images forked before their parent was moved, reported since.
    late: Vec<ProcessKey>,
    /// When each process was moved, on the connector's clock, by pid.
    joined_at: HashMap<u32, u64>,
    /// Images last judged by their cgroup's session rather than lineage's.
    over: HashSet<ProcessKey>,
    /// Whether every image lineage holds is to be checked, after a seed.
    all: bool,
    /// Whether a program that starts in the system's loader is held at its
    /// loader's first open, so before its own code runs: the root file
    /// system is marked for every open (`--marks filesystem`).
    held_first_open: bool,
    /// Each session's root not yet known to have stayed held until its
    /// move, by a number of its own.
    windows: HashMap<u64, Window>,
    next_window: u64,
    /// Processes taken into a window's session while it waits on its proof,
    /// by pid; what is below each is in it too.
    overlay: HashMap<u32, u64>,
    /// Recent forks lineage put in no session, by the parent's pid: the
    /// child and when, so that a parent a window learns of later can claim
    /// them.
    recent: HashMap<u32, VecDeque<(ProcessKey, u64)>>,
    recent_len: usize,
    /// The latest time an event carried, and when old forks and windows were
    /// last forgotten.
    newest: u64,
    pruned: u64,
    /// Each session's root's start, by lineage's name for the session, as
    /// read at its exec, and when, so that its cgroup is named by it even
    /// once the root has ended; kept until the cgroup is named.
    root_starts: HashMap<String, (u64, u64)>,
    /// Processes of windows still open when lineage was read again, with
    /// their session's cgroup, to be moved there once the table is read.
    rebuilt: Vec<(u32, String)>,
}

/// How long a closed window, and a fork lineage put in no session, are kept
/// for a fork reported late to be matched with them: on the connector's
/// clock, in nanoseconds.
const KEEP_FOR: u64 = 10_000_000_000;
/// The most recent forks kept.
const MAX_RECENT: usize = 16_384;
/// How often, on the connector's clock, what is older than [`KEEP_FOR`] is
/// forgotten, rather than at every event.
const PRUNE_EVERY: u64 = 1_000_000_000;
/// How far before an exit a reaper is watched from: the kernel gives the
/// orphans their reaper just before it reports the exit (`exit_notify`
/// before `proc_exit_connector` in `do_exit`), so one of them could fork in
/// between.
const EXIT_SLACK: u64 = 1_000_000;

/// A pid whose forks a window watches: from when, and, for a reaper, the
/// programs of the orphans it was given, one of which a child must run to
/// be one of theirs.
#[derive(Clone, Debug)]
struct Watched {
    from: u64,
    programs: Option<Vec<String>>,
}

/// What a window reads of a fork it watches ([`Procs::fork_facts`]): the
/// child's program and its parent's, and whether the child is in a
/// session's cgroup already.
struct ForkFacts {
    child: Option<String>,
    child_marked: bool,
    parent: Option<String>,
}

/// A session's root that may have run before it was moved into its cgroup:
/// a child it made with `CLONE_PARENT` meanwhile is in no cgroup of a
/// session, and the connector names the root's parent as its parent. So
/// every fork the connector names that parent's, from the root's exec until
/// the root and everything taken in with it are moved, is taken into the
/// session, but for one still running the parent's own program. Each child
/// taken in is another such process, so its own forks named as that parent's
/// are taken in too; and if a process of the session ends before every one is
/// moved, its children not yet moved are to be moved, and their new parent,
/// their reaper, is watched from that exit for copies of them alone.
///
/// The root is known to have stayed held, and nothing is taken in for good,
/// only if its program starts in the system's loader with no loader
/// variable and no run path of its own, which opens a file before any of
/// the program's code runs; if the root file system is marked, so that open
/// waits for the worker; if none of the root's own events was answered by
/// the fail-closed path from its exec to its move; and, for
/// a script's session, if its program is root's alone. Until that
/// is known at the move, what is taken in is judged in the session but not
/// moved, and given back if the root was held.
#[derive(Debug)]
struct Window {
    tag: AgentTag,
    root: ProcessKey,
    /// The pids whose forks may be the session's: the root's parent from the
    /// root's exec, and each reaper from the exit that gave it orphans.
    parents: HashMap<u32, Watched>,
    /// The root's exec, on the connector's clock.
    opened: u64,
    /// When the last process to be moved was moved or ended, once none is.
    closed: Option<u64>,
    /// Processes to be moved before the window closes: the root, and each
    /// taken in once the proof has failed.
    unmoved: HashSet<ProcessKey>,
    proof: Proof,
    /// Whether the root's program starts as one held until its first open.
    image_held: bool,
    /// The root's program, to tell a copy of the root from its parent's own
    /// child.
    program: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Proof {
    Pending,
    Held,
    Failed,
}

/// How often, and how many at a time, the processes whose first thread
/// ended are looked at again.
pub const REAP_EVERY: std::time::Duration = std::time::Duration::from_millis(100);
pub const REAP_MAX: usize = 256;

/// What lineage has done since it started.
#[derive(Clone, Copy, Debug, Default)]
pub struct Counts {
    pub forks: u64,
    pub execs: u64,
    pub exits: u64,
    /// Processes read from `/proc` when first seen in a decision, because
    /// no event had recorded them.
    pub adopted: u64,
    /// Times the connector dropped events and lineage was read again.
    pub rebuilt: u64,
}

/// How many sessions' owners are kept ([`Procs::owner`]).
const OWNERS: usize = 1024;

pub struct Procs<R: Reader> {
    reader: R,
    rules: Vec<RootRule>,
    tracker: Tracker,
    table: HashMap<u32, Entry>,
    next: u32,
    seeded: bool,
    pub counts: Counts,
    /// Sessions started since this was last emptied: the root's pid, its
    /// tag, its executable, for the log, and when it started on the
    /// connector's clock, 0 if not known; and for a script's, the package it
    /// claims.
    pub started: Vec<(u32, AgentTag, String, u64, Option<ClaimedPackage>)>,
    /// Sessions whose last process ended since this was last emptied, with
    /// that process.
    pub sessions_ended: Vec<(ProcessToken, AgentTag)>,
    /// The users each session's root had as it started, the newest
    /// [`OWNERS`], so that what a short session was refused is still told to
    /// its account once it has ended.
    owners: std::collections::VecDeque<(ProcessToken, crate::feed::Users)>,
    opened: Vec<Opened>,
    /// Images found in no step's PID namespace. A process's own namespace
    /// never changes, and none made before a step opened can be in its
    /// namespace but the step's root, so this holds until each ends.
    outside: HashSet<ProcessKey>,
    /// What lineage could not do that the log should say, since this was
    /// last emptied.
    pub warnings: Vec<String>,
    /// Each process whose exec started a program in a session since this
    /// was last taken, its root's among them; kept only once asked for
    /// ([`Procs::keep_session_execs`]).
    session_execs: Option<Vec<Kept>>,
    /// What the commands sessions run do, where it is told (`commands.rs`).
    pub commands: Option<crate::commands::Commands>,
    /// What each session was told it ran (R-103), by the worker at a program's
    /// open and by `commands`, so that neither says again what the other did.
    pub tools_told: policy::persist::Told,
    /// Guard's cgroup hierarchy, once asked for ([`Procs::use_marks`]).
    marking: Option<Marking>,
    /// Processes that ended lately, by pid, each with the order of its exit
    /// and its session, if it was in one ([`Procs::writer`]), and whether the
    /// program it ran last was that session's own ([`Procs::ended_own`]), and
    /// its standing; and the order, oldest first.
    ended: HashMap<u32, (u64, Option<AgentTag>, bool, Standing)>,
    ended_order: std::collections::VecDeque<(u64, u32)>,
    ended_seq: u64,
    /// When a process in a session last ended ([`Procs::sessions_lately`]).
    session_ended: Option<std::time::Instant>,
    /// What each image an interpreter runs was started with, by pid, with
    /// the image's generation ([`Procs::launch`]).
    launches: HashMap<u32, (u32, Launch)>,
    /// Each running `rm` given a home folder, by pid (R-014), and the homes
    /// it is judged by.
    home_rms: HashMap<u32, HomeRm>,
    homes: std::sync::Arc<crate::script_reads::Homes>,
    /// Processes whose first thread ended while another of theirs ran on,
    /// by pid: the connector tells that thread's exit alone, so each is
    /// ended once no thread of it runs ([`Procs::reap_ended_leaders`]); looked
    /// at in turns from `reap_from`, at most every [`REAP_EVERY`], last at
    /// `reaped_at`.
    leaders_ended: std::collections::BTreeSet<u32>,
    reap_from: u32,
    reaped_at: Option<std::time::Instant>,
    /// A drain's exits, each with its time, kept back to its end, and past
    /// it while its process runs on as it was, as after an exec from another
    /// thread, until that exec, or a fork of its number, is read.
    exits: Vec<(u32, u64)>,
    /// The handlers whose children are roots of their own kind, sshd's with
    /// the remote switch on ([`Procs::use_handlers`]); none with it off.
    handlers: Vec<lineage::Handler>,
    /// sshd's own account, which its pre-authentication child takes and
    /// which is no login's (`procfs::account_of`).
    privsep: Option<u32>,
    /// Each remote login's root made at its change of account, by pid,
    /// with the time of that change on the connector's clock, until it is
    /// moved into its session's cgroup.
    accounts_at: HashMap<u32, u64>,
    /// Which words on a change of account by sshd's process that makes no
    /// root for its login user ID have been said, each once a run: none set,
    /// none read and another account's, by [`loginuid_word`]'s bits.
    said_loginuid: u8,
    /// Each such root moved since this was last emptied: its pid and how
    /// long after its change of account it was moved, in nanoseconds on the
    /// connector's clock, for the log, since a forward that reaches a
    /// socket in that gap is not yet judged by the BPF programs.
    pub moved_after_account: Vec<(u32, u64)>,
    /// Whether the exposed switch is on ([`Procs::use_exposed`]): a
    /// program's file is read at the scan and at each exec below a
    /// listener, for its own code.
    exposed: bool,
    /// Each listener marked for the exposed kind, by pid, with its code.
    listeners: HashMap<u32, Marked>,
    /// Each exposed session's root started since this was last emptied
    /// that runs as root, which is not contained, for its record.
    pub started_root: Vec<u32>,
    /// The content handlers' images' paths, each with the file lineage
    /// matches it by, as last checked ([`Procs::use_packaged`]); none with
    /// the content switch off.
    packaged: HashMap<String, Option<lineage::FileId>>,
    /// The code-loading entries of the environment each process running a
    /// handler's image was started with, a fork's its parent's, None where
    /// that environment was cut: an exec below a handler's mark that sets
    /// one its process did not is held out of no session, and one that
    /// sets only its own keeps the developer's own environment from making
    /// every helper a root. Only with the content switch on; each kept until
    /// its process ends or runs another program.
    loading: HashMap<ProcessKey, Option<Arc<[String]>>>,
    /// The sets of variable names said, so each is said once.
    said_loading: HashSet<Vec<String>>,
    /// The programs said as content sessions' roots running as root, so
    /// each is said once.
    said_root_content: HashSet<String>,
    /// Each such path with the last file it named that failed its check,
    /// so that the same file is not checked again at every exec.
    unchecked: HashMap<String, lineage::FileId>,
    /// Each handler image's path checked again since this was last emptied,
    /// with what was found, for the log.
    pub refiled: Vec<(String, Result<lineage::FileId, lineage::FileId>)>,
    /// The probing tripwire, kept here since every place that records a
    /// session's refusal has lineage to hand (`tripwire::charge`).
    pub tripwire: Option<crate::tripwire::Trips>,
}

/// An `rm` given a home folder: its image's generation, the targets refused,
/// and whether the refusal was said.
struct HomeRm {
    generation: u32,
    targets: Vec<String>,
    said: bool,
}

impl<R: Reader> Procs<R> {
    pub fn new(reader: R, rules: Vec<RootRule>) -> Self {
        Procs {
            reader,
            tracker: Tracker::new(rules.clone()),
            rules,
            table: HashMap::new(),
            next: 1,
            owners: std::collections::VecDeque::new(),
            seeded: false,
            counts: Counts::default(),
            started: Vec::new(),
            sessions_ended: Vec::new(),
            opened: Vec::new(),
            outside: HashSet::new(),
            warnings: Vec::new(),
            session_execs: None,
            commands: None,
            tools_told: policy::persist::Told::default(),
            marking: None,
            ended: HashMap::new(),
            ended_order: std::collections::VecDeque::new(),
            ended_seq: 0,
            session_ended: None,
            launches: HashMap::new(),
            home_rms: HashMap::new(),
            homes: std::sync::Arc::default(),
            leaders_ended: std::collections::BTreeSet::new(),
            reap_from: 0,
            reaped_at: None,
            exits: Vec::new(),
            handlers: Vec::new(),
            privsep: None,
            accounts_at: HashMap::new(),
            said_loginuid: 0,
            moved_after_account: Vec::new(),
            exposed: false,
            listeners: HashMap::new(),
            started_root: Vec::new(),
            packaged: HashMap::new(),
            loading: HashMap::new(),
            said_loading: HashSet::new(),
            said_root_content: HashSet::new(),
            unchecked: HashMap::new(),
            refiled: Vec::new(),
            tripwire: None,
        }
    }

    /// Judge an `rm` by `homes` too, those the rules cannot name by place.
    pub fn use_homes(&mut self, homes: std::sync::Arc<crate::script_reads::Homes>) {
        self.homes = homes;
    }

    /// Keep what the image of `pid` is, if it is an `rm` given a home folder.
    fn note_home_rm(&mut self, pid: u32, generation: u32, image: &Image) {
        let named = |at: &str| self.homes.named_for_rm(at);
        let targets: Vec<String> = policy::bulk::home::given(&image.path, &image.args)
            .map(|args| policy::bulk::home::targets(policy::Platform::Linux, (args, crate::procfs::arguments_whole(&image.args)), image.cwd.as_deref(), named).collect())
            .unwrap_or_default();
        match targets.is_empty() {
            true => self.home_rms.remove(&pid),
            false => self.home_rms.insert(pid, HomeRm { generation, targets, said: false }),
        };
    }

    /// The home folder the image `tok` names is an `rm` of, but for one that
    /// is the session's `own`, and whether its refusal was said, which it is
    /// once.
    pub fn home_rm(&self, tok: ProcessToken, own: impl Fn(&str) -> bool) -> Option<(&str, bool)> {
        let rm = self.home_rms.get(&tok.key.pid).filter(|rm| rm.generation == tok.key.generation)?;
        rm.targets.iter().find(|at| !own(at)).map(|at| (at.as_str(), rm.said))
    }

    pub fn say_home_rm(&mut self, tok: ProcessToken) {
        if let Some(rm) = self.home_rms.get_mut(&tok.key.pid) {
            rm.said = true;
        }
    }

    /// The exposed switch on: read a program's file at the scan and at
    /// each exec by or below a listener, so that a listener's own code is
    /// known by its file. Never asked with
    /// the switch off, so lineage is then exactly as before.
    pub fn use_exposed(&mut self) {
        self.exposed = true;
    }

    /// Mark the listener `l` for the exposed kind, once lineage holds the
    /// processes running: what its process executes that is not its own
    /// code, its file again with its own script, starts an exposed session
    /// of its own (`lineage::Tracker::set_listeners`). Only a process
    /// running with the start `l` gives, in no session by lineage or its
    /// cgroup. Its code is its program's file as the record named it, with
    /// the script `/proc` gives it now; where the file it runs now is another,
    /// as after an exec not yet applied, or it is an interpreter whose script
    /// was not read, its script is none that any image runs, so anything it
    /// executes is a root. A listing that confirms a provisional mark makes
    /// it a mark for good.
    pub fn mark_listener(&mut self, l: &ListenerAt) -> Heard {
        let Some(alive) = self.reader.alive(l.pid) else { return Heard::Gone };
        if l.start.is_some_and(|s| s != alive.start) {
            return Heard::Gone;
        }
        let (token, tag) = self.tag(l.pid);
        if token.key.generation == 0 || l.generation.is_some_and(|g| g != token.key.generation) {
            return Heard::Gone;
        }
        if tag.is_some() {
            return Heard::InSession;
        }
        if self.tracker.marked(token.key).is_some() {
            if !l.provisional
                && let Some(m) = self.listeners.get_mut(&l.pid)
            {
                m.provisional = false;
            }
            return Heard::Already;
        }
        let Some(m) = self.code_of(l, alive.start) else { return Heard::Gone };
        let listener = lineage::Listener { key: token.key, path: m.path.clone(), signing_id: None, team_id: None, platform: false, script: m.script.clone(), file: m.file };
        self.tracker.set_listeners(AgentKind::Exposed, std::slice::from_ref(&listener));
        if self.tracker.marked(token.key) != Some(AgentKind::Exposed) {
            return Heard::InSession;
        }
        self.listeners.insert(l.pid, m);
        Heard::Marked
    }

    /// The code a listener is marked with: its program and script from
    /// `/proc` now, and its file as `l` names it or as read now.
    fn code_of(&self, l: &ListenerAt, start: u64) -> Option<Marked> {
        let image = self.reader.image(l.pid)?;
        let now = self.reader.exe_ident(l.pid);
        let (file, script) = match (l.file, now) {
            (Some(r), Some(n)) if r != n => (Some(r), Some(UNREAD_SCRIPT.to_owned())),
            (Some(r), _) => (Some(r), image.script.clone()),
            (None, n) => (n, image.script.clone()),
        };
        let name = image.path.rsplit('/').next();
        let script = script.or_else(|| policy::grant::interpreter(&policy::grant::known_as(name, None)).then(|| UNREAD_SCRIPT.to_owned()));
        Some(Marked { start, path: image.path, script, file, provisional: l.provisional })
    }

    /// Take away a provisional mark (`ListenerAt::provisional`), once a
    /// listing finds its listener to be one never marked; what it started
    /// meanwhile stays in its sessions. Gives whether one was taken.
    pub fn unmark_listener(&mut self, pid: u32) -> bool {
        let Some(m) = self.listeners.get(&pid).filter(|m| m.provisional) else { return false };
        let start = m.start;
        let Some(key) = self.known(pid).map(|t| t.key) else { return false };
        if self.reader.alive(pid).is_some_and(|a| a.start == start) && self.tracker.unmark_listener(key) {
            self.listeners.remove(&pid);
            return true;
        }
        false
    }

    /// Whether the listener `pid` is marked provisionally, until a listing
    /// judges it.
    pub fn provisional(&self, pid: u32) -> bool {
        self.listeners.get(&pid).is_some_and(|m| m.provisional)
    }

    /// Whether lineage marks the process `pid` now for the exposed kind,
    /// from what this daemon holds alone.
    pub fn marked_now(&self, pid: u32) -> bool {
        self.table.get(&pid).is_some_and(|e| self.tracker.marked(token(pid, e.generation).key) == Some(AgentKind::Exposed))
    }

    /// Whether lineage holds the process `pid` in no session and unmarked,
    /// from what this daemon holds alone, with no read of `/proc`: the
    /// holders a listing marks from beyond its inventory's entries that are
    /// worth judging. One lineage does not know is.
    pub fn outside_unmarked(&self, pid: u32) -> bool {
        let Some(e) = self.table.get(&pid) else { return true };
        let t = token(pid, e.generation);
        self.tracker.attribute(t, None).is_none() && self.tracker.marked(t.key).is_none()
    }

    /// Whether the listener `pid` started `start` clock ticks after boot is
    /// marked now, from what this daemon holds alone, with no read of
    /// `/proc`.
    pub fn marked_at(&self, pid: u32, start: u64) -> bool {
        self.listeners.get(&pid).is_some_and(|m| m.start == start)
    }

    /// How many listeners are marked now for the exposed kind.
    pub fn listeners_marked(&self) -> usize {
        self.listeners.len()
    }

    /// What `/proc` holds, for the exposed kind's facts of a listener.
    pub fn reader(&self) -> &R {
        &self.reader
    }

    /// The generation lineage gives the process `pid` now, without reading
    /// it from `/proc`: for the listing made at the daemon's start, before
    /// the seed.
    pub fn generation_of(&self, pid: u32) -> Option<u32> {
        self.table.get(&pid).map(|e| e.generation)
    }

    /// Before the seed, a listener a listing at the daemon's start found,
    /// to be marked by the seed, so that what it started before this daemon
    /// did is in the session it would have been seen to start
    /// (`lineage::Tracker::seed_with_listening`).
    pub fn listen_at_seed(&mut self, l: &ListenerAt) {
        let Some(alive) = self.reader.alive(l.pid) else { return };
        if l.start.is_some_and(|s| s != alive.start) || l.generation.is_some_and(|g| self.table.get(&l.pid).is_none_or(|e| e.generation != g)) {
            return;
        }
        if let Some(m) = self.code_of(l, alive.start) {
            self.listeners.insert(l.pid, m);
        }
    }

    /// Give lineage the handlers whose children are roots of their own
    /// kind, sshd's with the remote switch on, and sshd's own account,
    /// before the seed: from then a login's own sshd process is its root
    /// once it runs as its account. Never asked with the switch off, so
    /// lineage is then exactly as before.
    pub fn use_handlers(&mut self, handlers: Vec<lineage::Handler>, privsep: Option<u32>) {
        self.tracker = Tracker::with_handlers(self.rules.clone(), handlers.clone());
        self.handlers = handlers;
        self.privsep = privsep;
    }

    /// The content handlers' images' paths, each with the file it named
    /// when it was checked at the start (`content::build`), before the
    /// seed: an exec or a process at one of these paths has its program's
    /// file read, for lineage to match by it
    /// (`lineage::Matcher::Packaged`); and where it runs another file
    /// that the path now names, as after an upgrade, the path is checked
    /// again and, if it still may be a handler's image, lineage matches by
    /// the new file. Never asked with the content switch off.
    pub fn use_packaged(&mut self, files: HashMap<String, Option<lineage::FileId>>) {
        self.packaged = files;
    }

    /// The file of the program `pid` runs from `path`, read where `path` is
    /// a content handler's image's, for lineage to match it by; where it is
    /// another file than the one lineage matches, and the path now names
    /// it, the path is checked again, and if it may still be a handler's
    /// image lineage matches by the new file. A file that
    /// fails its check is checked again only once the path names another.
    fn packaged_file(&mut self, pid: u32, path: &str) -> Option<lineage::FileId> {
        // A replaced file, which the kernel names `PATH (deleted)`, is read
        // too, for a handler's process to run its own file again; never
        // checked, since the path names another.
        if let Some(at) = path.strip_suffix(" (deleted)")
            && self.packaged.contains_key(at)
        {
            return self.reader.exe_ident(pid);
        }
        let cached = *self.packaged.get(path)?;
        let file = self.reader.exe_ident(pid)?;
        if Some(file) == cached || self.unchecked.get(path) == Some(&file) || self.reader.path_ident(path) != Some(file) {
            return Some(file);
        }
        if self.reader.packaged_ident(path) == Some(file) {
            self.packaged.insert(path.to_owned(), Some(file));
            self.unchecked.remove(path);
            self.tracker.refile(path, file);
            for h in &mut self.handlers {
                for m in h.own.iter_mut().chain(h.children.iter_mut()) {
                    if let lineage::Matcher::Packaged { path: p, file: f } = m
                        && p == path
                    {
                        *f = Some(file);
                    }
                }
            }
            self.refiled.push((path.to_owned(), Ok(file)));
        } else {
            self.unchecked.insert(path.to_owned(), file);
            self.refiled.push((path.to_owned(), Err(file)));
        }
        Some(file)
    }

    /// Whether `path` is a content handler's image's, or that image's file
    /// replaced since its process started, `PATH (deleted)`.
    fn is_packaged(&self, path: &str) -> bool {
        self.packaged.contains_key(path) || path.strip_suffix(" (deleted)").is_some_and(|p| self.packaged.contains_key(p))
    }

    /// Whether the remote kind's handler, sshd's, is lineage's: who a
    /// process runs as is read for it alone, since no content handler
    /// judges an image.
    fn remote_on(&self) -> bool {
        self.handlers.iter().any(|h| h.kind == AgentKind::Remote)
    }

    /// Who the process `pid` runs as, read from `/proc`, for the remote
    /// kind; None without sshd's handler, as with the switch off.
    fn account(&self, pid: u32) -> Option<lineage::Account> {
        if !self.remote_on() {
            return None;
        }
        let (users, loginuid) = self.reader.users(pid)?;
        crate::procfs::account_of(users, loginuid, self.privsep)
    }

    /// A process read from `/proc`, as the seed takes it, with who it runs
    /// as where the remote switch is on.
    fn running(&mut self, t: ProcessToken, image: Image) -> Running {
        let file = if self.is_packaged(&image.path) {
            self.packaged_file(t.key.pid, &image.path)
        } else if self.exposed {
            self.reader.exe_ident(t.key.pid)
        } else {
            None
        };
        // Judged against its parent's environment, a handler's process's
        // where it is one, as an exec is.
        let parent = self.table.get(&image.ppid).map(|e| ProcessKey { pid: image.ppid, generation: e.generation });
        let loader = self.adds_code(parent, &image);
        self.keep_loading(t.key, &image);
        Running { account: self.account(t.key.pid), file, dyld_env: loader, ..running_of(t, image) }
    }

    /// Whether `image`'s environment sets a variable that loads code which
    /// the process `before`, the one running a handler's image that it
    /// comes from, was not started with; or was cut. Where `before` runs no
    /// handler's image, or its own environment was cut, any such variable
    /// counts, failing closed.
    fn adds_code(&self, before: Option<ProcessKey>, image: &Image) -> bool {
        if image.environ_cut {
            return true;
        }
        if image.loading.is_empty() {
            return false;
        }
        match before.and_then(|k| self.loading.get(&k)) {
            Some(Some(own)) => image.loading.iter().any(|v| !own.contains(v)),
            _ => true,
        }
    }

    /// Keep the environment `image`'s process `key` was started with, where
    /// it runs one of a content handler's images, for what it executes to be
    /// judged against ([`Procs::adds_code`]); said once for each set of
    /// variables that load code, by name alone.
    fn keep_loading(&mut self, key: ProcessKey, image: &Image) {
        if !self.is_packaged(&image.path) {
            return;
        }
        let own = (!image.environ_cut).then(|| Arc::from(image.loading.clone()));
        let names: Vec<String> = image.loading.iter().map(|v| v.split('=').next().unwrap_or(v).to_owned()).collect();
        if !names.is_empty() && self.said_loading.insert(names.clone()) {
            self.warnings.push(format!(
                "a content handler's process, pid {} ({}), was started with {}, which load code: what it starts with only these, as they are, is held as its own, and what sets another or changes one is a root",
                key.pid,
                crate::telling::visible(image.path.as_bytes()),
                names.join(", ")
            ));
        }
        self.loading.insert(key, own);
    }

    /// Judge each process by its cgroup in Guard's hierarchy `name` too
    /// (`membership.rs`), and say which processes to move into their
    /// session's cgroup ([`Procs::take_joins`]). Asked before the seed, so
    /// that the sessions it finds are moved as well. `held_first_open`:
    /// whether the root file system is marked for every open, so that a
    /// program starting in the system's loader waits at its first open.
    pub fn use_marks(&mut self, name: String, held_first_open: bool) {
        self.marking = Some(Marking { name, held_first_open, ..Marking::default() });
    }

    /// The processes to move into their session's cgroup since the last
    /// call: each session's root once lineage has seen it start, with every
    /// process lineage already holds below it, since one forked before the
    /// move stays in the cgroup it was forked in; each child whose fork came
    /// before its parent's move; and after a seed, every process lineage
    /// holds in a session. A process is moved only into a cgroup deeper than
    /// its own, never out of a session nor across to another at its depth.
    /// A CI step's session is held by its PID namespace and is in no
    /// cgroup.
    pub fn take_joins(&mut self) -> Vec<Join> {
        let Some(m) = &mut self.marking else {
            return Vec::new();
        };
        let all = std::mem::take(&mut m.all);
        let roots = std::mem::take(&mut m.roots);
        let late = std::mem::take(&mut m.late);
        let rebuilt = std::mem::take(&mut m.rebuilt);
        let mut out = Vec::new();
        // A window's processes when lineage was read again: into their
        // session's cgroup, whatever lineage now says.
        for (pid, path) in rebuilt {
            let Some(e) = self.table.get(&pid) else { continue };
            let key = ProcessKey { pid, generation: e.generation };
            if let Some(current) = self.mark_path(key)
                && membership::depth(&path) > membership::depth(&current)
            {
                let start = self.reader.alive(pid).map(|a| a.start);
                out.push(Join { pid, key, path, tag: None, start, beside: None });
            }
        }
        if all {
            self.claim_beside_seeded_roots();
        }
        let mut keys: Vec<ProcessKey> = Vec::new();
        if all {
            keys.extend(self.table.iter().map(|(&pid, e)| ProcessKey { pid, generation: e.generation }));
        }
        // What lineage holds below each new root and each process forked
        // before its parent's move, every generation, in one pass over the
        // table.
        let seeds: Vec<u32> = roots.iter().chain(late.iter()).map(|k| k.pid).collect();
        keys.extend(roots);
        keys.extend(late);
        keys.extend(self.below_all(&seeds));
        let mut seen = HashSet::new();
        keys.retain(|k| seen.insert(*k));
        // Each image with its session, roots first, so that a session's path
        // is made from its root and a script's inside an agent's from the
        // agent's.
        let mut tagged: Vec<(ProcessKey, AgentTag)> = keys
            .into_iter()
            .filter_map(|key| {
                let e = self.table.get(&key.pid).filter(|e| e.generation == key.generation)?;
                let tag = self.tracker.attribute(token(key.pid, key.generation), self.known(e.ppid))?;
                (tag.kind != AgentKind::CiStep).then_some((key, tag))
            })
            .collect();
        tagged.sort_by_key(|(key, tag)| (tag.outer.is_some(), tag.root_token.key != *key, key.pid));
        // The paths worked out in this call, recorded only once a move into
        // one is made.
        let mut pending = HashMap::new();
        for (key, tag) in tagged {
            // One that cannot be read has ended.
            let Some(current) = self.mark_path(key) else {
                continue;
            };
            let Some(path) = self.session_path(&tag, &current, &mut pending) else {
                continue;
            };
            // A script's session inside an agent's inside a remote login: from
            // the agent's cgroup, its outer session's own, to one beside it
            // below the login, two deep, the one move at the same depth.
            // Nothing is looser for it: its own session is a script's, and the
            // agent's is no longer its cgroup.
            let outer_cgroup = tag.outer.as_ref().and_then(|o| self.marking.as_ref()?.paths.get(&o.session).cloned().or_else(|| pending.get(&o.session).cloned()));
            let beside = tag.kind.profile().nests
                && membership::depth(&path) == 2
                && membership::depth(&current) == 2
                && outer_cgroup.as_deref() == Some(current.as_str())
                && path.split('/').nth(1) == current.split('/').nth(1);
            if membership::depth(&path) > membership::depth(&current) || beside {
                let start = self.reader.alive(key.pid).map(|a| a.start);
                // The cgroup it is made beside, which the sessions map is
                // told holds it where that is an agent's.
                let beside = beside.then(|| current.clone());
                out.push(Join { pid: key.pid, key, path, tag: Some(tag), start, beside });
            } else if membership::depth(&current) > 0
                && let Some(id) = self.window_of_root(key)
            {
                // A root in a session's cgroup already: whatever it made is in
                // that cgroup too, so nothing is to be taken in.
                self.hold(id, None);
            }
        }
        out
    }

    /// The window of the session whose root is `key`, if one waits on its
    /// proof.
    fn window_of_root(&self, key: ProcessKey) -> Option<u64> {
        let m = self.marking.as_ref()?;
        m.windows.iter().find(|(_, w)| w.root == key && w.proof == Proof::Pending).map(|(id, _)| *id)
    }

    /// Open a window for the session `tag`, whose root `root`, forked from
    /// `parent`, ran its new program, `program`, at `opened`, and claim the
    /// forks named the parent's already seen since then.
    fn open_window(&mut self, tag: AgentTag, root: ProcessKey, parent: u32, opened: u64, image_held: bool, program: Option<String>) {
        let Some(m) = &mut self.marking else { return };
        let id = m.next_window;
        m.next_window += 1;
        let window = Window {
            tag,
            root,
            parents: HashMap::from([(parent, Watched { from: opened, programs: None })]),
            opened,
            closed: None,
            unmoved: HashSet::from([root]),
            proof: Proof::Pending,
            image_held,
            program,
        };
        m.windows.insert(id, window);
        self.claim(id);
    }

    /// Whether a fork whose child lineage gives `lineage` is to be taken
    /// into the session `tag`: one the session is stricter than.
    fn takes(lineage: &Option<AgentTag>, tag: &AgentTag) -> bool {
        lineage.as_ref().is_none_or(|l| l.session != tag.session)
            && membership::stricter(lineage.clone(), Some(tag.clone())).is_some_and(|s| s.session == tag.session)
    }

    /// Whether the window `w` may cover a fork named `parent`'s at `ts`, by
    /// its times alone: one of the pids it watches, since it watches it, and
    /// before it closed.
    fn may_cover(w: &Window, parent: u32, ts: u64) -> bool {
        w.proof != Proof::Held && w.closed.is_none_or(|c| ts < c) && w.parents.get(&parent).is_some_and(|x| ts > x.from)
    }

    /// Whether the window `w` covers a fork named `parent`'s at `ts`, given
    /// what [`Procs::fork_facts`] read of it. From a reaper, only a copy of
    /// one of the orphans it was given, in no session's cgroup; from the root's
    /// parent, not one running the parent's own program rather than the root's.
    /// A child whose program cannot be read has ended, or is taken in, failing
    /// closed.
    fn covers(w: &Window, parent: u32, ts: u64, facts: &ForkFacts) -> bool {
        if !Self::may_cover(w, parent, ts) {
            return false;
        }
        let child = facts.child.as_deref();
        match w.parents.get(&parent).and_then(|x| x.programs.as_ref()) {
            Some(programs) => !facts.child_marked && child.is_none_or(|c| programs.iter().any(|p| p == c)),
            None => child.is_none() || child != facts.parent.as_deref() || child == w.program.as_deref(),
        }
    }

    /// What [`Procs::covers`] reads of a fork named `parent`'s whose child is
    /// `child`, only when a window watches `parent`: the programs both run,
    /// and, if a reaper is watched, whether the child is in a session's
    /// cgroup.
    fn fork_facts(&mut self, parent: u32, child: ProcessKey) -> Option<ForkFacts> {
        let m = self.marking.as_ref()?;
        let watched: Vec<bool> =
            m.windows.values().filter(|w| w.proof != Proof::Held).filter_map(|w| w.parents.get(&parent)).map(|x| x.programs.is_some()).collect();
        if watched.is_empty() {
            return None;
        }
        let reaper = watched.contains(&true);
        let child_program = self.reader.exe(child.pid);
        let child_marked = reaper && self.mark_path(child).is_some_and(|p| p != "/");
        Some(ForkFacts { child: child_program, child_marked, parent: self.reader.exe(parent) })
    }

    /// Take the forks already seen that the window `id` now covers. Each
    /// taken in once its proof has failed keeps it open until moved, so this
    /// goes on until none is.
    fn claim(&mut self, id: u64) {
        loop {
            let Some(m) = &self.marking else { return };
            let Some(w) = m.windows.get(&id) else { return };
            if w.proof == Proof::Held {
                return;
            }
            let tag = w.tag.clone();
            let mut candidates: Vec<(u32, ProcessKey, u64)> = Vec::new();
            for &p in w.parents.keys() {
                for &(key, ts) in m.recent.get(&p).map(|q| q.iter()).into_iter().flatten() {
                    if Self::may_cover(w, p, ts) {
                        candidates.push((p, key, ts));
                    }
                }
            }
            let mut taken = Vec::new();
            for (p, key, ts) in candidates {
                if !self.table.get(&key.pid).is_some_and(|e| e.generation == key.generation) {
                    continue;
                }
                let Some(facts) = self.fork_facts(p, key) else { continue };
                let lineage = self.tracker.attribute(token(key.pid, key.generation), self.known(p));
                let Some(w) = self.marking.as_ref().and_then(|m| m.windows.get(&id)) else { return };
                if Self::covers(w, p, ts, &facts) && Self::takes(&lineage, &tag) {
                    taken.push((p, key));
                }
            }
            if taken.is_empty() {
                return;
            }
            let Some(m) = &mut self.marking else { return };
            for (p, key) in &taken {
                if let Some(q) = m.recent.get_mut(p) {
                    let before = q.len();
                    q.retain(|(k, _)| k != key);
                    m.recent_len -= before - q.len();
                }
            }
            let keys: Vec<ProcessKey> = taken.into_iter().map(|(_, k)| k).collect();
            self.take_in(id, &keys);
        }
    }

    /// Take the processes `keys` into the window `id`'s session: while its
    /// proof waits, judged in it, they and what is below them, without a
    /// move; once the proof has failed, put in it by lineage and moved, with
    /// what is below them, found in one pass over the table.
    fn take_in(&mut self, id: u64, keys: &[ProcessKey]) {
        let Some(m) = &mut self.marking else { return };
        let Some(w) = m.windows.get(&id) else { return };
        match w.proof {
            Proof::Held => {}
            Proof::Pending => {
                for k in keys {
                    m.overlay.insert(k.pid, id);
                }
            }
            Proof::Failed => {
                let tag = w.tag.clone();
                let pids: Vec<u32> = keys.iter().map(|k| k.pid).collect();
                let mut all = keys.to_vec();
                all.extend(self.below_all(&pids));
                let mut seen = HashSet::new();
                all.retain(|k| seen.insert(*k));
                for k in &all {
                    let now = self.tracker.attribute(token(k.pid, k.generation), None);
                    if Self::takes(&now, &tag) {
                        self.tracker.retag(*k, Some(tag.clone()));
                    }
                }
                let Some(m) = &mut self.marking else { return };
                let Some(w) = m.windows.get_mut(&id) else { return };
                w.unmoved.extend(all.iter().copied());
                w.closed = None;
                m.late.extend(all);
            }
        }
    }

    /// The window `id`'s root was held until its move, or sits in a
    /// session's cgroup already: what was taken in while its proof waited
    /// is given back, and it closes, at `at` if given.
    fn hold(&mut self, id: u64, at: Option<u64>) {
        let Some(m) = &mut self.marking else { return };
        m.overlay.retain(|_, w| *w != id);
        let newest = m.newest;
        if let Some(w) = m.windows.get_mut(&id) {
            w.proof = Proof::Held;
            w.unmoved.clear();
            w.closed = Some(at.unwrap_or(newest));
        }
    }

    /// The window `id`'s root may have run before its move: what was taken
    /// in while its proof waited is put in its session by lineage and moved.
    fn fail(&mut self, id: u64) {
        let Some(m) = &mut self.marking else { return };
        let Some(w) = m.windows.get_mut(&id) else { return };
        if w.proof != Proof::Pending {
            return;
        }
        w.proof = Proof::Failed;
        let taken: Vec<u32> = m.overlay.iter().filter(|(_, w)| **w == id).map(|(p, _)| *p).collect();
        m.overlay.retain(|_, w| *w != id);
        let keys: Vec<ProcessKey> =
            taken.into_iter().filter_map(|pid| self.table.get(&pid).map(|e| ProcessKey { pid, generation: e.generation })).collect();
        self.take_in(id, &keys);
        self.claim(id);
    }

    /// The window's session, for a process taken in while its proof waits,
    /// or below one.
    fn overlay_tag(&self, pid: u32) -> Option<AgentTag> {
        let m = self.marking.as_ref()?;
        if m.overlay.is_empty() {
            return None;
        }
        let mut at = pid;
        for _ in 0..MAX_DEPTH {
            if let Some(id) = m.overlay.get(&at) {
                return m.windows.get(id).map(|w| w.tag.clone());
            }
            let e = self.table.get(&at)?;
            if e.ppid == 0 || e.ppid == at {
                return None;
            }
            at = e.ppid;
        }
        None
    }

    /// A fork lineage has applied, at `ts`: taken into a window that covers
    /// it, or else, if lineage put the child in no session, kept a while
    /// for a window that learns of its parent later.
    fn fork_seen(&mut self, parent: u32, child: u32, ts: u64) {
        let Some(e) = self.table.get(&child) else { return };
        let key = ProcessKey { pid: child, generation: e.generation };
        let lineage = self.tracker.attribute(token(child, e.generation), self.known(parent));
        let window = match self.fork_facts(parent, key) {
            Some(facts) => self.marking.as_ref().and_then(|m| {
                m.windows
                    .iter()
                    .filter(|(_, w)| Self::covers(w, parent, ts, &facts) && Self::takes(&lineage, &w.tag))
                    .max_by_key(|(_, w)| w.opened)
                    .map(|(id, _)| *id)
            }),
            None => None,
        };
        match window {
            Some(id) => self.take_in(id, &[key]),
            None if lineage.is_none() => self.remember(parent, key, ts),
            None => {}
        }
    }

    /// Keep a fork lineage put in no session a while, by its parent, for a
    /// window that learns of that parent later; past [`MAX_RECENT`] the older
    /// half is forgotten.
    fn remember(&mut self, parent: u32, key: ProcessKey, ts: u64) {
        let Some(m) = &mut self.marking else { return };
        m.recent.entry(parent).or_default().push_back((key, ts));
        m.recent_len += 1;
        if m.recent_len > MAX_RECENT {
            let mut times: Vec<u64> = m.recent.values().flatten().map(|(_, ts)| *ts).collect();
            let mid = times.len() / 2;
            let cut = *times.select_nth_unstable(mid).1;
            for q in m.recent.values_mut() {
                q.retain(|(_, ts)| *ts > cut);
            }
            m.recent.retain(|_, q| !q.is_empty());
            m.recent_len = m.recent.values().map(VecDeque::len).sum();
        }
    }

    /// The process `pid` has ended at `ts`, in the session `tag` if it was in
    /// one: it is no longer to be moved, and a root that ends before its
    /// move may have run. For each window still open whose session it was
    /// in, its children not yet in a session's cgroup are to be moved before
    /// the window closes, and the reaper each now has is watched from this
    /// exit, for copies of them alone. A window that has closed is never opened
    /// again by an exit: every process of its session was in its cgroup by
    /// then, and so is every child they make.
    fn exit_seen(&mut self, pid: u32, ended: Option<(ProcessKey, Option<AgentTag>)>, ts: u64) {
        let Some(m) = &mut self.marking else { return };
        let overlaid = m.overlay.remove(&pid);
        let Some((key, tag)) = ended else { return };
        let ids: Vec<u64> = m
            .windows
            .iter()
            .filter(|(id, w)| {
                w.proof != Proof::Held
                    && (w.unmoved.contains(&key) || (w.closed.is_none() && (tag.as_ref() == Some(&w.tag) || overlaid == Some(**id))))
            })
            .map(|(id, _)| *id)
            .collect();
        if ids.is_empty() {
            return;
        }
        let children: Vec<ProcessKey> =
            self.table.iter().filter(|(_, e)| e.ppid == pid).map(|(&c, e)| ProcessKey { pid: c, generation: e.generation }).collect();
        // What is below a process taken in while its window waits stays in
        // it once that process has ended.
        if let Some(id) = overlaid
            && let Some(m) = &mut self.marking
        {
            for c in &children {
                m.overlay.entry(c.pid).or_insert(id);
            }
        }
        // Each child still running in no session's cgroup, or one that
        // cannot be read: its program and its reaper.
        let mut orphans = Vec::new();
        for c in children {
            let Some(alive) = self.reader.alive(c.pid) else { continue };
            if self.mark_path(c).is_none_or(|p| p == "/") {
                orphans.push((c, self.reader.exe(c.pid), alive.ppid));
            }
        }
        for id in ids {
            let Some(w) = self.marking.as_mut().and_then(|m| m.windows.get_mut(&id)) else { continue };
            let ours = tag.as_ref() == Some(&w.tag) || overlaid == Some(id);
            w.unmoved.remove(&key);
            if w.root == key && w.proof == Proof::Pending {
                self.fail(id);
            }
            let Some(m) = &mut self.marking else { return };
            let Some(w) = m.windows.get_mut(&id) else { continue };
            let mut watched = false;
            if ours && w.proof != Proof::Held && w.closed.is_none() {
                for (c, program, reaper) in &orphans {
                    w.unmoved.insert(*c);
                    m.late.push(*c);
                    let x = w.parents.entry(*reaper).or_insert(Watched { from: ts.saturating_sub(EXIT_SLACK), programs: Some(Vec::new()) });
                    if let (Some(programs), Some(p)) = (&mut x.programs, program)
                        && !programs.contains(p)
                    {
                        programs.push(p.clone());
                    }
                    watched = true;
                }
            }
            if w.unmoved.is_empty() && w.closed.is_none() {
                w.closed = Some(ts);
            }
            if watched {
                self.claim(id);
            }
        }
    }

    /// Forget, every [`PRUNE_EVERY`] on the connector's clock, windows
    /// closed, forks seen, and roots' starts noted, longer ago than
    /// [`KEEP_FOR`]; and a root's start once its session's cgroup is named.
    fn prune(&mut self) {
        let Some(m) = &mut self.marking else { return };
        if m.newest < m.pruned.saturating_add(PRUNE_EVERY) {
            return;
        }
        m.pruned = m.newest;
        let before = m.newest.saturating_sub(KEEP_FOR);
        m.windows.retain(|_, w| w.closed.is_none_or(|c| c >= before));
        for q in m.recent.values_mut() {
            while q.front().is_some_and(|(_, ts)| *ts < before) {
                q.pop_front();
            }
        }
        m.recent.retain(|_, q| !q.is_empty());
        m.recent_len = m.recent.values().map(VecDeque::len).sum();
        let live: HashSet<u64> = m.windows.keys().copied().collect();
        m.overlay.retain(|_, id| live.contains(id));
        let named = &m.paths;
        m.root_starts.retain(|s, (_, at)| !named.contains_key(s) && *at >= before);
    }

    /// The cgroup of the session `tag` names: the one made for it already,
    /// or one worked out in this round of moves (`pending`), or made the
    /// first time from its root's pid and the start read at its exec, and,
    /// for a script's session inside an agent's, inside the agent's cgroup,
    /// which lineage names or the process is in.
    fn session_path(&mut self, tag: &AgentTag, current: &str, pending: &mut HashMap<String, String>) -> Option<String> {
        let m = self.marking.as_ref()?;
        if let Some(p) = m.paths.get(&tag.session).or_else(|| pending.get(&tag.session)) {
            return Some(p.clone());
        }
        let root = tag.root_token.key.pid;
        let start = match m.root_starts.get(&tag.session) {
            Some((s, _)) => *s,
            None => {
                // Read now, if that pid is still the root's process: a root
                // found by a seed. Only a root whose exec this run did not
                // see, and that ended before its session's first move, has
                // none, and is named by 0.
                let root_now = self.table.get(&root).map(|e| token(root, e.generation));
                let same = root_now.is_some_and(|t| self.tracker.attribute(t, None).is_some_and(|r| r.session == tag.session));
                let read = if same { self.reader.alive(root).map(|a| a.start) } else { None };
                if let (Some(s), Some(m)) = (read, &mut self.marking) {
                    let newest = m.newest;
                    m.root_starts.insert(tag.session.clone(), (s, newest));
                }
                read.unwrap_or(0)
            }
        };
        let leaf = membership::leaf(tag.kind, root, start)?;
        let m = self.marking.as_ref()?;
        let nests = tag.kind.profile().nests;
        // A session started inside one whose roots start sessions of their
        // own, an agent's inside a remote login, has a cgroup below it, as a
        // script's inside an agent's has, so that the BPF programs, which
        // tell sessions apart by cgroup, hold it apart from the login as
        // lineage does.
        let in_login = tag.outer.as_ref().is_some_and(|o| o.kind.profile().roots_start_sessions);
        let inside_agent = membership::depth(current) == 1 && membership::tag_of(current).is_some_and(|t| !t.kind.profile().nests);
        let outer = tag
            .outer
            .as_ref()
            .and_then(|o| m.paths.get(&o.session).or_else(|| pending.get(&o.session)).cloned())
            .or_else(|| (inside_agent || in_login).then(|| current.to_owned()));
        let path = match outer {
            // Two deep at most, which the BPF programs read: a script inside
            // an agent inside a login sits beside the agent, below the login.
            Some(o) if nests || in_login => match o.split('/').find(|c| !c.is_empty()) {
                Some(top) if membership::depth(&o) >= 2 => format!("/{top}/{leaf}"),
                _ => format!("{o}/{leaf}"),
            },
            _ => format!("/{leaf}"),
        };
        pending.insert(tag.session.clone(), path.clone());
        Some(path)
    }

    /// A root found by a seed in no session's cgroup, its
    /// exec not seen in this run, as when the connector dropped it or the
    /// daemon started again, has had no window. A process its parent is
    /// named as making since the root started, in no session by lineage and
    /// in no session's cgroup, that runs the root's own program, may be a
    /// child it made with `CLONE_PARENT`; each is put in the root's session,
    /// to be moved with it. One running anything else is left alone. A
    /// window that has failed is opened for the root from now until it is
    /// moved, for copies of it alone.
    fn claim_beside_seeded_roots(&mut self) {
        let mut by_parent: HashMap<u32, Vec<u32>> = HashMap::new();
        for (&pid, e) in &self.table {
            by_parent.entry(e.ppid).or_default().push(pid);
        }
        let roots: Vec<(ProcessKey, AgentTag, u32)> = self
            .table
            .iter()
            .filter_map(|(&pid, e)| {
                // A root whose exec was seen has had a window of its own.
                if e.seen {
                    return None;
                }
                let t = self.tracker.attribute(token(pid, e.generation), None)?;
                (t.root_token.key.pid == pid && t.kind != AgentKind::CiStep).then_some((ProcessKey { pid, generation: e.generation }, t, e.ppid))
            })
            .collect();
        for (root, tag, ppid) in roots {
            if self.mark_path(root).is_none_or(|p| p != "/") {
                continue;
            }
            let (Some(root_start), Some(program)) = (self.reader.alive(root.pid).map(|a| a.start), self.reader.exe(root.pid)) else {
                continue;
            };
            let mut claimed = Vec::new();
            for &c in by_parent.get(&ppid).map_or(&[][..], Vec::as_slice) {
                let Some(e) = self.table.get(&c).copied() else { continue };
                let key = ProcessKey { pid: c, generation: e.generation };
                if c == root.pid || self.tracker.attribute(token(c, e.generation), None).is_some() {
                    continue;
                }
                let later = self.reader.alive(c).is_some_and(|a| a.start >= root_start);
                if later && self.mark_path(key).as_deref() == Some("/") && self.reader.exe(c).as_deref() == Some(program.as_str()) {
                    self.tracker.retag(key, Some(tag.clone()));
                    claimed.push(key);
                }
            }
            let Some(m) = &mut self.marking else { return };
            m.root_starts.entry(tag.session.clone()).or_insert((root_start, m.newest));
            m.late.extend(claimed.iter().copied());
            let id = m.next_window;
            m.next_window += 1;
            let mut unmoved = HashSet::from([root]);
            unmoved.extend(claimed);
            let window = Window {
                tag,
                root,
                parents: HashMap::from([(ppid, Watched { from: m.newest, programs: Some(vec![program.clone()]) })]),
                opened: m.newest,
                closed: None,
                unmoved,
                proof: Proof::Failed,
                image_held: false,
                program: Some(program),
            };
            m.windows.insert(id, window);
        }
    }

    /// The image's cgroup in Guard's hierarchy, `/` for none: from
    /// `/proc/PID/cgroup`, or, when that cannot say, from the hierarchy's own
    /// list of its threads; None if neither can, as for a
    /// process that has ended. Only an answer is kept, never a failure.
    fn mark_path(&mut self, key: ProcessKey) -> Option<String> {
        self.mark_path_by(key, None)
    }

    /// The same, read from the file of the thread `tid` whose open waits,
    /// when one is given: that thread cannot be ending, so its file says
    /// where the process is even while the first thread ends, which the
    /// process's own file then shows in the root. A `/` read from the process's
    /// own file is read again so, once.
    fn mark_path_by(&mut self, key: ProcessKey, tid: Option<u32>) -> Option<String> {
        let m = self.marking.as_mut()?;
        if let Some(c) = m.cache.get(&key)
            && !(tid.is_some() && m.unsure.contains(&key))
        {
            return Some(c.clone());
        }
        let file = match tid {
            Some(t) => self.reader.thread_cgroup(key.pid, t),
            None => self.reader.cgroup(key.pid),
        };
        let read = file.and_then(|c| membership::path_in(&c, &m.name));
        let found = read.or_else(|| self.reader.find_member(key.pid))?;
        if tid.is_none() && found == "/" {
            m.unsure.insert(key);
        } else {
            m.unsure.remove(&key);
        }
        m.cache.insert(key, found.clone());
        Some(found)
    }

    /// A join was made, at `at` on the connector's clock: the process is in
    /// its cgroup from then, and a child forked before it is not.
    /// `last_late` is when the fail-closed path last answered an event, on
    /// the same clock, 0 for never.
    /// A session's root moved settles its window: held, if its program
    /// starts in the system's loader with no loader variable and, for a
    /// script's session, is root's alone, the root file system is marked,
    /// and nothing was answered late since its exec; else it may have run.
    pub fn joined(&mut self, join: &Join, at: u64, last_late: u64) {
        let Some(m) = &mut self.marking else { return };
        m.cache.insert(join.key, join.path.clone());
        m.unsure.remove(&join.key);
        m.joined_at.insert(join.pid, at);
        if let Some(tag) = &join.tag {
            // A session's cgroup is named once a process is in it, so the
            // sweep removes it once empty.
            m.paths.entry(tag.session.clone()).or_insert_with(|| join.path.clone());
            m.tags.entry(join.path.clone()).or_insert_with(|| tag.clone());
        }
        // A remote login's root made at its change of account: how long it
        // ran before its move, which the BPF programs judge it outside its
        // session for.
        if let Some(changed) = self.accounts_at.remove(&join.pid) {
            self.moved_after_account.push((join.pid, at.saturating_sub(changed)));
        }
        let held_first_open = m.held_first_open;
        let ids: Vec<u64> = m.windows.iter().filter(|(_, w)| w.root == join.key || w.unmoved.contains(&join.key)).map(|(id, _)| *id).collect();
        for id in ids {
            let Some(w) = self.marking.as_mut().and_then(|m| m.windows.get_mut(&id)) else { continue };
            w.unmoved.remove(&join.key);
            if w.root == join.key && w.proof == Proof::Pending {
                if held_first_open && w.image_held && last_late < w.opened {
                    self.hold(id, Some(at));
                } else {
                    self.fail(id);
                }
            }
            if let Some(w) = self.marking.as_mut().and_then(|m| m.windows.get_mut(&id))
                && w.unmoved.is_empty()
                && w.closed.is_none()
            {
                w.closed = Some(at);
            }
        }
    }

    /// A join could not be made, for a reason other than the process's end:
    /// a root not moved may run on, so its window's proof fails.
    pub fn join_failed(&mut self, join: &Join) {
        if let Some(id) = self.window_of_root(join.key) {
            self.fail(id);
        }
    }

    /// Each process judged in a session that is in no session's cgroup yet,
    /// by pid, sorted: a window's root not yet moved, each process a window
    /// has taken in while its proof waits and every one below it, and what
    /// a window whose proof failed has still to move. The BPF programs'
    /// window map is given these (`outside/`), since they read sessions
    /// from the cgroups alone.
    pub fn unmoved(&self) -> Vec<u32> {
        let Some(m) = &self.marking else { return Vec::new() };
        let taken: Vec<u32> = m.overlay.keys().copied().collect();
        let mut pids: Vec<u32> = taken.clone();
        pids.extend(self.below_all(&taken).into_iter().map(|k| k.pid));
        for w in m.windows.values() {
            if w.proof == Proof::Pending && !m.joined_at.contains_key(&w.root.pid) {
                pids.push(w.root.pid);
            }
            if w.closed.is_none() {
                pids.extend(w.unmoved.iter().map(|k| k.pid));
            }
        }
        pids.retain(|p| self.table.contains_key(p));
        pids.sort_unstable();
        pids.dedup();
        pids
    }

    /// The cgroup made for the session named `session`, once a process is
    /// in it: for the BPF programs' window map, which names a window's
    /// session by its cgroup (`outside/reads.rs`).
    pub fn session_cgroup(&self, session: &str) -> Option<String> {
        self.marking.as_ref()?.paths.get(session).cloned()
    }

    /// The probing tripwire's path for the session a tag names: its
    /// cgroup's, by lineage's name for it, or for a tag the cgroup gave,
    /// the path its leaves make. None without
    /// Guard's hierarchy.
    pub fn trip_cgroup(&self, tag: &AgentTag) -> Option<String> {
        self.marking.as_ref()?;
        if let Some(p) = self.session_cgroup(&tag.session) {
            return Some(p);
        }
        membership::leaf_kind(&tag.session)?;
        match &tag.outer {
            Some(o) if membership::leaf_kind(&o.session).is_some() => Some(format!("/{}/{}", o.session, tag.session)),
            _ => Some(format!("/{}", tag.session)),
        }
    }

    /// The tag lineage holds the session named `session` as now, the
    /// session's own and no session inside it, for a request about a
    /// session by name.
    pub fn session_tag(&self, session: &str) -> Option<AgentTag> {
        self.tracker.session_tag(session)
    }

    /// Every running process lineage holds in the session named `session`
    /// or in one inside it, by pid, for the tripwire.
    pub fn members(&self, session: &str) -> Vec<u32> {
        self.tracker.members(session).into_iter().filter(|k| self.table.get(&k.pid).is_some_and(|e| e.generation == k.generation)).map(|k| k.pid).collect()
    }

    /// The session around the session named `session`, from its root's own
    /// tag, while the root runs.
    pub fn outer_of(&self, session: &str) -> Option<model::Outer> {
        self.tracker.outer_of(session)
    }

    /// Lineage's names for the sessions whose cgroup is `path`, for a
    /// session the tripwire held across a restart, when lineage's names
    /// changed.
    pub fn sessions_in(&self, path: &str) -> Vec<String> {
        self.marking.as_ref().map_or_else(Vec::new, |m| m.paths.iter().filter(|(_, p)| *p == path).map(|(s, _)| s.clone()).collect())
    }

    /// The sessions' cgroups removed, once empty: their names are forgotten.
    pub fn forget_paths(&mut self, gone: &[String]) {
        if let Some(m) = &mut self.marking {
            for p in gone {
                m.tags.remove(p);
                m.paths.retain(|_, v| v != p);
            }
        }
    }

    /// Make one connector event's change, the event made at `ts` on the
    /// connector's clock, 0 if not known. A fork timed before its parent's
    /// move, or not timed, leaves the child in the cgroup it was forked in,
    /// so it is to be moved too.
    pub fn apply_at(&mut self, ev: ProcEvent, ts: u64) {
        match ev {
            // A first thread's end while another runs on is not the
            // process's.
            ProcEvent::Exit { pid } if self.reader.runs_on(pid) => {
                self.leaders_ended.insert(pid);
                return;
            }
            // Its number given to a new process: the old one has ended, its
            // exit applied as it is, whatever the new one runs.
            ProcEvent::Fork { child, .. } if self.leaders_ended.remove(&child) => self.apply_event(ProcEvent::Exit { pid: child }, ts),
            // An exec from another thread makes that thread the first.
            ProcEvent::Exec { pid } => {
                self.leaders_ended.remove(&pid);
            }
            _ => {}
        }
        self.apply_event(ev, ts);
    }

    /// One event's change, as told.
    fn apply_event(&mut self, ev: ProcEvent, ts: u64) {
        // Which session an ending process was in, before lineage forgets it.
        let ended = match ev {
            ProcEvent::Exit { pid } if self.marking.is_some() => self.known(pid).map(|t| (t.key, self.tracker.attribute(t, None))),
            _ => None,
        };
        self.change(ev, ts);
        let Some(m) = &mut self.marking else { return };
        m.newest = m.newest.max(ts);
        match ev {
            ProcEvent::Fork { parent, child } => {
                if m.joined_at.get(&parent).is_some_and(|&at| ts == 0 || ts < at)
                    && let Some(e) = self.table.get(&child)
                {
                    m.late.push(ProcessKey { pid: child, generation: e.generation });
                }
                if ts != 0 {
                    self.fork_seen(parent, child, ts);
                }
            }
            ProcEvent::Exit { pid } => self.exit_seen(pid, ended, ts),
            ProcEvent::Exec { .. } | ProcEvent::Uid { .. } => {}
        }
        self.prune();
    }

    /// Keep each process whose exec starts a program in a session, from now
    /// on, for [`Procs::take_session_execs`].
    pub fn keep_session_execs(&mut self) {
        self.session_execs.get_or_insert_with(Vec::new);
    }

    /// The processes kept since the last call, in the order of their execs,
    /// each only if lineage still holds it as the process its exec made, by
    /// its generation, and in a session: one that has ended, or whose pid
    /// another process has since, is left out. With Guard's cgroups, in a
    /// session as [`Procs::tag`] judges it, by its cgroup or a window too.
    pub fn take_session_execs(&mut self) -> Vec<Kept> {
        let kept = self.session_execs.as_mut().map(std::mem::take).unwrap_or_default();
        let mut out = Vec::new();
        for k in kept {
            let Some(e) = self.table.get(&k.pid).filter(|e| e.generation == k.generation).copied() else {
                continue;
            };
            let by_lineage = self.tracker.attribute(token(k.pid, k.generation), self.known(e.ppid)).is_some();
            if by_lineage || (self.marking.is_some() && self.tag(k.pid).1.is_some()) {
                out.push(k);
            }
        }
        out
    }

    /// What the commands sessions ran since the last call tell. One lineage
    /// put in no session is judged by its cgroup or a window, as
    /// [`Procs::take_session_execs`] does, and only while it is still the
    /// process its exec made. One whose cgroup nothing can say is refused as a
    /// script would be and is not told, since no session is known to have run it.
    pub fn take_commands(&mut self) -> Vec<crate::commands::Told> {
        let waiting = self.commands.as_mut().map(|c| std::mem::take(&mut c.waiting)).unwrap_or_default();
        for (seen, tag) in waiting {
            let ran = seen.run.token;
            let tag = match tag {
                Some(t) => Some(t),
                None if self.known(ran.key.pid) == Some(ran) => self.tag(ran.key.pid).1.filter(|t| *t != unknown_session()),
                None => None,
            };
            if let (Some(tag), Some(c)) = (tag, &mut self.commands) {
                c.add(seen, tag, &mut self.tools_told);
            }
        }
        self.commands.as_mut().map(crate::commands::Commands::take).unwrap_or_default()
    }

    fn note_owner(&mut self, pid: u32, root: ProcessToken) {
        let Some(((_, euid), login)) = self.reader.users(pid) else { return };
        let users = crate::feed::Users { auid: login.unwrap_or(u32::MAX), euid };
        if self.owners.len() >= OWNERS {
            self.owners.pop_front();
        }
        self.owners.push_back((root, users));
    }

    /// The users the session whose root is `root` started with, if kept.
    pub fn owner(&self, root: ProcessToken) -> Option<crate::feed::Users> {
        self.owners.iter().rev().find(|(r, _)| *r == root).map(|(_, u)| *u)
    }

    /// The process whose users a telling of `t` is for: its own while it runs,
    /// by when it started, and its session's root once it has ended.
    pub fn told_for(&self, t: &crate::commands::Told) -> Option<u32> {
        self.told_for_run(t.run.token.key.pid, t.run.start, t.tag.root_token)
    }

    /// The same for the process `own`, by its `start` where one is known, of
    /// the session whose root is `root`.
    pub fn told_for_run(&self, own: u32, start: Option<u64>, root: ProcessToken) -> Option<u32> {
        if start.is_some() && self.reader.alive(own).map(|a| a.start) == start {
            return Some(own);
        }
        (self.known(root.key.pid) == Some(root) && self.reader.alive(root.key.pid).is_some()).then_some(root.key.pid)
    }

    fn generation(&mut self) -> u32 {
        let g = self.next;
        self.next = self.next.wrapping_add(1).max(1);
        g
    }

    pub fn known(&self, pid: u32) -> Option<ProcessToken> {
        self.table.get(&pid).map(|e| token(pid, e.generation))
    }

    /// Whether the program the process `pid` runs is one this daemon saw
    /// start, by its exec, since it began listening, or was forked from
    /// one; not for a process read from `/proc`, at the start, after lost
    /// events or as an orphan of a lost fork, whose program may have been
    /// running, and changed, before.
    pub fn seen_since_start(&self, pid: u32) -> bool {
        self.table.get(&pid).is_some_and(|e| e.seen)
    }

    /// How many procs windows are kept, each a root that may
    /// run before its move into its session's cgroup. None without marks.
    pub fn windows_kept(&self) -> usize {
        self.marking.as_ref().map_or(0, |m| m.windows.len())
    }

    /// Read every process from `/proc`, giving each a generation. The
    /// connector must already be listening, so that what happens while the
    /// table is read is not lost: apply those events, then
    /// [`Procs::finish_seed`] with what this returned. `each` is called for
    /// each process read, since there may be tens of thousands.
    pub fn scan_telling(&mut self, each: &mut dyn FnMut()) -> Vec<Running> {
        let mut read = Vec::new();
        for pid in self.reader.pids() {
            each();
            let Some(mut image) = self.reader.image(pid) else {
                continue;
            };
            // Every process's image is held until the last is read, and its
            // arguments can be megabytes that cost a session nothing.
            image.args = Vec::new();
            let generation = self.generation();
            let stands = self.reader.standing(pid, &image);
            self.table.insert(pid, Entry { generation, ppid: image.ppid, seen: false, stands });
            match Launch::of(&image) {
                Some(l) => self.launches.insert(pid, (generation, l)),
                None => self.launches.remove(&pid),
            };
            // Every handler's process's environment first, so each is its
            // child's to be judged against whatever order the numbers run.
            self.keep_loading(ProcessKey { pid, generation }, &image);
            read.push((token(pid, generation), image));
        }
        read.into_iter()
            .map(|(t, image)| {
                each();
                self.running(t, image)
            })
            .collect()
    }

    #[cfg(test)]
    pub fn scan(&mut self) -> Vec<Running> {
        self.scan_telling(&mut || ())
    }

    /// Give the tracker the table [`Procs::scan_telling`] read; the changes applied
    /// since are made again over it, in order. Each step opened through the
    /// control socket whose root the table holds is given with it, so what
    /// runs below the root is judged inside the step.
    pub fn finish_seed(&mut self, running: &[Running]) -> Seeded {
        self.seeded = true;
        let mut roots = Vec::new();
        for o in &mut self.opened {
            match self.table.get(&o.pid) {
                Some(e) => {
                    o.tag.root_token = token(o.pid, e.generation);
                    roots.push(o.tag.clone());
                }
                None => self.warnings.push(format!(
                    "the root of the session {}, pid {}, was not read from /proc; its PID namespace still holds the step",
                    o.tag.session, o.pid
                )),
            }
        }
        if let Some(m) = &mut self.marking {
            m.all = true;
        }
        if self.listeners.is_empty() {
            return self.tracker.seed_with(running, &roots);
        }
        // Each listener kept, by the generation the scan gave it, while it
        // runs with the start it had; those it ends up in no session marked.
        let mut heard = Vec::new();
        for (pid, m) in &self.listeners {
            if let Some(e) = self.table.get(pid)
                && self.reader.alive(*pid).is_some_and(|a| a.start == m.start)
            {
                let key = ProcessKey { pid: *pid, generation: e.generation };
                heard.push(lineage::Listener { key, path: m.path.clone(), signing_id: None, team_id: None, platform: false, script: m.script.clone(), file: m.file });
            }
        }
        let seeded = self.tracker.seed_with_listening(running, &roots, AgentKind::Exposed, &heard);
        let (table, tracker) = (&self.table, &self.tracker);
        self.listeners.retain(|pid, _| table.get(pid).is_some_and(|e| tracker.marked(ProcessKey { pid: *pid, generation: e.generation }) == Some(AgentKind::Exposed)));
        seeded
    }

    /// The processes whose first thread ended while others ran on, each
    /// ended now that none runs: at most every [`REAP_EVERY`] and [`REAP_MAX`]
    /// of them at a time, each in turn, so a session that keeps many costs a
    /// bounded number of reads.
    pub fn reap_ended_leaders(&mut self, now: std::time::Instant) {
        if self.leaders_ended.is_empty() || self.reaped_at.is_some_and(|at| now.saturating_duration_since(at) < REAP_EVERY) {
            return;
        }
        self.reaped_at = Some(now);
        let turn: Vec<u32> = self.leaders_ended.range(self.reap_from..).chain(self.leaders_ended.range(..self.reap_from)).take(REAP_MAX).copied().collect();
        self.reap_from = turn.last().map_or(0, |p| p.wrapping_add(1));
        let ts = self.marking.as_ref().map_or(0, |m| m.newest);
        for pid in turn {
            if !self.reader.runs_on(pid) {
                self.leaders_ended.remove(&pid);
                self.apply_event(ProcEvent::Exit { pid }, ts);
            }
        }
    }

    /// A drain's event, as the daemon applies it: an exit kept back to the
    /// drain's end ([`Procs::settle_exits`]), so an exec of its number read
    /// after it, an exec from another thread whose `de_thread` ended the first
    /// thread, keeps the process as it was, and a fork of its number, the
    /// number given to a new process, ends the old one first.
    pub fn apply_drained(&mut self, ev: ProcEvent, ts: u64) {
        match ev {
            ProcEvent::Exit { pid } => {
                self.exits.push((pid, ts));
                return;
            }
            ProcEvent::Fork { child, .. } => {
                if let Some(i) = self.exits.iter().position(|(p, _)| *p == child) {
                    let (pid, at) = self.exits.remove(i);
                    self.apply_event(ProcEvent::Exit { pid }, at);
                }
            }
            ProcEvent::Exec { pid } => self.exits.retain(|(p, _)| *p != pid),
            ProcEvent::Uid { .. } => {}
        }
        self.apply_at(ev, ts);
    }

    /// At a drain's end, the exits it kept back: one whose process has its
    /// first thread ended while others run is that thread's alone; one whose
    /// process runs on as it was, as after an exec from another thread, whose
    /// exec comes next, is kept back again; the rest are applied.
    pub fn settle_exits(&mut self) {
        let mut kept = Vec::new();
        for (pid, ts) in std::mem::take(&mut self.exits) {
            if self.reader.runs_on(pid) {
                self.leaders_ended.insert(pid);
            } else if self.reader.alive(pid).is_some() {
                kept.push((pid, ts));
            } else {
                self.apply_event(ProcEvent::Exit { pid }, ts);
            }
        }
        self.exits = kept;
    }

    /// Make one connector event's change, not timed.
    #[cfg(test)]
    pub fn apply(&mut self, ev: ProcEvent) {
        self.apply_at(ev, 0);
    }

    fn change(&mut self, ev: ProcEvent, ts: u64) {
        match ev {
            ProcEvent::Fork { parent, child } => {
                self.counts.forks += 1;
                let parent_token = self.token_of(parent);
                // Read by the scan already, before the seed: the same process.
                let generation = match self.table.get(&child) {
                    Some(e) if !self.seeded => e.generation,
                    _ => self.generation(),
                };
                // Seen only if forked by a seen process of the child's own
                // program: one made with `CLONE_PARENT` is named its
                // creator's parent's.
                let seen = self.table.get(&parent).is_some_and(|e| e.seen) && {
                    let program = self.reader.exe(child);
                    program.is_some() && program == self.reader.exe(parent)
                };
                let stands = self.standing(parent);
                self.table.insert(child, Entry { generation, ppid: parent, seen, stands });
                self.tracker.on_fork(token(child, generation), parent_token);
                // A fork runs its parent's image, with its environment.
                if let Some(own) = self.loading.get(&parent_token.key).cloned() {
                    self.loading.insert(ProcessKey { pid: child, generation }, own);
                }
            }
            ProcEvent::Exec { pid } => {
                self.counts.execs += 1;
                let prior = self.known(pid);
                if let Some(p) = prior {
                    self.outside.remove(&p.key);
                }
                let image = self.reader.image(pid);
                let ppid = self.table.get(&pid).map(|e| e.ppid).or(image.as_ref().map(|i| i.ppid)).unwrap_or(0);
                // A parent no event recorded is read now, so the new image
                // still inherits its session.
                let parent = if ppid != 0 && prior.is_none() { Some(self.token_of(ppid)) } else { self.known(ppid) };
                let generation = self.generation();
                let image = image.unwrap_or_default();
                // What a package manager runs, a package's own scripts, is at
                // its work.
                let stands = match self.table.get(&pid).map(|e| e.stands) {
                    Some(Standing::Packages) => Standing::Packages,
                    _ => self.reader.standing(pid, &image),
                };
                self.table.insert(pid, Entry { generation, ppid, seen: true, stands });
                match Launch::of(&image) {
                    Some(l) => self.launches.insert(pid, (generation, l)),
                    None => self.launches.remove(&pid),
                };
                self.note_home_rm(pid, generation, &image);
                let new = token(pid, generation);
                // Who a handler's marked process runs as, read only for one,
                // and so only with the remote switch on: sshd's work as root
                // in no login starts no session (`lineage::Account`).
                let marked = |t: Option<ProcessToken>| t.is_some_and(|t| self.tracker.marked(t.key).is_some());
                let account = if marked(prior) || marked(parent) { self.account(pid) } else { None };
                // The new image's file, read only by or below a listener the
                // exposed kind marked, for its own code, and at a content
                // handler's image's path, for lineage to match it by; never
                // with both switches off.
                let listened = |t: Option<ProcessToken>| t.is_some_and(|t| self.tracker.marked(t.key) == Some(AgentKind::Exposed));
                let file = if self.is_packaged(&image.path) {
                    self.packaged_file(pid, &image.path)
                } else if self.exposed && (listened(prior) || listened(parent)) {
                    self.reader.exe_ident(pid)
                } else {
                    None
                };
                // Whether it sets a variable that loads code its process,
                // a handler's, was not started with.
                let loader = self.adds_code(prior.or(parent).map(|t| t.key), &image);
                if let Some(p) = prior {
                    self.loading.remove(&p.key);
                }
                self.keep_loading(new.key, &image);
                let exec = Exec { dyld_env: loader, ..exec_of(new, prior, parent, &image, file) };
                let tag = self.tracker.on_exec_as(&exec, account);
                // A listener that executed another program is no longer
                // one; its own code again, it stays one.
                if self.tracker.marked(new.key) != Some(AgentKind::Exposed) {
                    self.listeners.remove(&pid);
                }
                // With Guard's cgroups, any exec may be in a session by its
                // cgroup or a window: [`Procs::take_session_execs`] decides.
                if (tag.is_some() || self.marking.is_some())
                    && let Some(kept) = &mut self.session_execs
                {
                    kept.push(Kept { pid, generation, start: self.reader.alive(pid).map(|a| a.start) });
                }
                if self.seeded
                    && (tag.is_some() || self.marking.is_some())
                    && let Some(c) = &mut self.commands
                {
                    // The text is the session's to choose: a fault in reading
                    // it loses this telling, and not the daemon.
                    match crate::watchdog::contained(|| crate::commands::look(&self.reader, new, parent.unwrap_or(new), &image)) {
                        Ok(seen) => c.waiting.extend(seen.map(|seen| (seen, tag.clone()))),
                        Err(_) => c.fault(),
                    }
                }
                if let Some(m) = &mut self.marking
                    && let Some(p) = prior
                {
                    // An exec keeps the process's cgroups.
                    if let Some(c) = m.cache.remove(&p.key) {
                        m.cache.insert(new.key, c);
                    }
                    if m.unsure.remove(&p.key) {
                        m.unsure.insert(new.key);
                    }
                    m.over.remove(&p.key);
                }
                if let Some(t) = tag
                    && t.root_token == new
                {
                    // A build script's flavour, the rule lineage made its
                    // session by, carried by its lineage name and its
                    // cgroup's leaf, so its root's file is never read for
                    // it afterwards.
                    if t.kind == AgentKind::BuildScript && self.tracker.rule_for(AgentKind::BuildScript, &exec) == Some(&lineage::Matcher::PythonBuild) {
                        let leaf = self.reader.alive(pid).and_then(|a| membership::leaf(t.kind, pid, a.start)).unwrap_or_default();
                        crate::outside::reads::python_build_started(&t.session, &leaf);
                    }
                    if let Some(m) = &mut self.marking
                        && t.kind != AgentKind::CiStep
                    {
                        m.roots.push(new.key);
                        if let Some(a) = self.reader.alive(pid) {
                            m.root_starts.insert(t.session.clone(), (a.start, ts.max(m.newest)));
                        }
                        if self.seeded {
                            // Whether its own code waits, at its loader's first
                            // open, for the worker that will move it.
                            let image_held = self
                                .reader
                                .start(pid)
                                .is_some_and(|s| s.system_loader && !s.loader_variables && !s.run_path && (t.kind.is_agent() || s.roots_alone));
                            let program = Some(image.path.clone()).filter(|p| !p.is_empty());
                            self.open_window(t.clone(), new.key, ppid, ts, image_held, program);
                        }
                    }
                    // An exposed listener's child running as root: a session
                    // that is root, which on Linux is not contained.
                    if t.kind == AgentKind::Exposed && self.reader.users(pid).is_some_and(|((_, euid), _)| euid == 0) {
                        self.warnings.push(format!(
                            "an exposed session as root, pid {pid} ({}), started by a listener as root, is a session that is root, which is NOT CONTAINED: it is refused what any session is until it stops Guard, which it can",
                            crate::telling::visible(image.path.as_bytes())
                        ));
                        self.started_root.push(pid);
                    }
                    // A content handler's child running as root, as a
                    // handler run as root starts it: the same. Said once for
                    // each program, so a browser in a container, run as root
                    // and marked by its path, or a handler's set-user-ID
                    // sandbox, does not fill the journal with each helper.
                    if t.kind == AgentKind::Content && self.reader.users(pid).is_some_and(|((_, euid), _)| euid == 0) {
                        if self.said_root_content.insert(image.path.clone()) {
                            self.warnings.push(format!(
                                "a content session as root, pid {pid} ({}), started by a handler running as root, is a session that is root, which is NOT CONTAINED: it is refused what any session is until it stops Guard, which it can; said once for this program",
                                crate::telling::visible(image.path.as_bytes())
                            ));
                        }
                        self.started_root.push(pid);
                    }
                    if t.kind == AgentKind::Remote && account == Some(lineage::Account::RootLogin) {
                        self.warnings.push(format!(
                            "a remote login as root, pid {pid} ({}), is a session that is root, which is NOT CONTAINED: it is refused what any session is until it stops Guard, which it can",
                            crate::telling::visible(image.path.as_bytes())
                        ));
                    }
                    self.note_owner(pid, t.root_token);
                    let claimed = lineage::claimed_package(t.kind, &image.path, image.package_env.iter().map(Vec::as_slice));
                    self.started.push((pid, t, image.path, ts, claimed));
                }
            }
            ProcEvent::Exit { pid } => {
                self.counts.exits += 1;
                if let Some(e) = self.table.get(&pid).copied() {
                    let tag = self.tracker.attribute(token(pid, e.generation), self.known(e.ppid));
                    if tag.is_some() {
                        self.session_ended = Some(std::time::Instant::now());
                    }
                    self.ended_seq += 1;
                    let t = token(pid, e.generation);
                    let own = tag.as_ref().is_some_and(|tag| tag.root_token.key == t.key) || self.is_own(t);
                    self.ended.insert(pid, (self.ended_seq, tag, own, e.stands));
                    self.ended_order.push_back((self.ended_seq, pid));
                    while self.ended_order.len() > ENDED {
                        // An older exit of a pid that ended again since lets
                        // the newer go only by its own place in the order.
                        if let Some((seq, old)) = self.ended_order.pop_front()
                            && self.ended.get(&old).is_some_and(|(s, ..)| *s == seq)
                        {
                            self.ended.remove(&old);
                        }
                    }
                }
                self.launches.remove(&pid);
                self.home_rms.remove(&pid);
                self.listeners.remove(&pid);
                if let Some(e) = self.table.remove(&pid) {
                    let key = ProcessKey { pid, generation: e.generation };
                    self.outside.remove(&key);
                    self.loading.remove(&key);
                    if let Some(session) = self.tracker.on_exit(key) {
                        self.sessions_ended.push((token(pid, e.generation), session));
                    }
                    if let Some(m) = &mut self.marking {
                        m.cache.remove(&key);
                        m.unsure.remove(&key);
                        m.over.remove(&key);
                        m.joined_at.remove(&pid);
                    }
                }
            }
            // A change of user IDs, read only with the remote switch on: a
            // handler's judged process, sshd's for a login, that now runs as
            // an account, its real and effective user both, is its login's
            // root, to be moved with its children at once.
            ProcEvent::Uid { pid, ruid, euid } => {
                if !self.remote_on() {
                    return;
                }
                let Some(t) = self.known(pid) else { return };
                // Only a change of both users to one account other than
                // root, by a process lineage holds marked as sshd's, can
                // make a login's root or its word, so no other costs a read
                // of /proc; before the seed every change is kept for it, as
                // lineage marks nothing yet.
                if ruid != euid || ruid == 0 || (self.seeded && self.tracker.marked(t.key).is_none()) {
                    return;
                }
                // The login user ID, read now, which `pam_loginuid` set in
                // the monitor before its fork for the login: a helper's is
                // unset or another's.
                let runs = self.reader.users(pid);
                let loginuid = runs.and_then(|(_, l)| l);
                let account = crate::procfs::account_of((ruid, euid), loginuid, self.privsep);
                // Why no root is made, said once each, since on some
                // machines it is every login: a process ended since is passed
                // over.
                if Some(ruid) != self.privsep && self.tracker.marked(t.key).is_some() {
                    let word = match (runs.map(|(_, l)| l), account) {
                        (Some(None), _) => Some(LOGINUID_UNREAD),
                        (_, Some(lineage::Account::Helper)) if loginuid == Some(crate::procfs::LOGINUID_UNSET) => Some(LOGINUID_UNSET_WORD),
                        (_, Some(lineage::Account::Helper)) => Some(LOGINUID_OTHER),
                        _ => None,
                    };
                    if let Some(w) = word
                        && self.said_loginuid & w == 0
                    {
                        self.said_loginuid |= w;
                        self.warnings.push(loginuid_word(w, pid, ruid, loginuid));
                    }
                }
                let Some(account @ lineage::Account::User(_)) = account else {
                    return;
                };
                if let Some(tag) = self.tracker.on_account(t, account) {
                    if let Some(m) = &mut self.marking {
                        m.roots.push(t.key);
                        if let Some(a) = self.reader.alive(pid) {
                            m.root_starts.insert(tag.session.clone(), (a.start, ts.max(m.newest)));
                        }
                        self.accounts_at.insert(pid, ts);
                    }
                    let path = self.reader.exe(pid).unwrap_or_default();
                    self.note_owner(pid, tag.root_token);
                    self.started.push((pid, tag, path, ts, None));
                }
            }
        }
    }

    /// The token of the process `pid` as it is now, reading it, and its
    /// parents that no event recorded, from `/proc` if need be.
    pub fn token_of(&mut self, pid: u32) -> ProcessToken {
        match self.known(pid) {
            Some(t) => t,
            None if self.seeded => self.adopt(pid),
            None => {
                // Before the seed: the scan will read it.
                let generation = self.generation();
                self.table.insert(pid, Entry { generation, ppid: 0, seen: false, stands: Standing::Other });
                token(pid, generation)
            }
        }
    }

    /// A process no event recorded, as when its fork was dropped: add it
    /// with each parent up to one that is known, as the seed adds a process
    /// already running, so it inherits that parent's session.
    fn adopt(&mut self, pid: u32) -> ProcessToken {
        let mut running = Vec::new();
        let mut at = pid;
        for _ in 0..MAX_DEPTH {
            if let Some(t) = self.known(at) {
                running.push(Running { ppid: self.table[&at].ppid, ..running_of(t, Image::default()) });
                break;
            }
            // Gone already: in no session, and nothing to keep.
            let Some(image) = self.reader.image(at) else {
                break;
            };
            let generation = self.generation();
            let stands = self.reader.standing(at, &image);
            self.table.insert(at, Entry { generation, ppid: image.ppid, seen: false, stands });
            let ppid = image.ppid;
            running.push(self.running(token(at, generation), image));
            if ppid == 0 || ppid == at {
                break;
            }
            at = ppid;
        }
        if self.known(pid).is_some() {
            self.counts.adopted += 1;
            self.tracker.seed(&running);
        }
        // Generation 0 is never given, so a process that is gone is known
        // to nothing.
        self.known(pid).unwrap_or(token(pid, 0))
    }

    /// Whether any process lineage holds now is in a session.
    pub fn sessions_running(&self) -> bool {
        self.table.iter().any(|(pid, e)| self.tracker.attribute(token(*pid, e.generation), None).is_some())
    }

    /// What the image `tok` names was started with, if it runs a script or
    /// is Node.js, as read at its exec or by the seed.
    pub fn launch(&self, tok: ProcessToken) -> Option<&Launch> {
        self.launches.get(&tok.key.pid).filter(|(g, _)| *g == tok.key.generation).map(|(_, l)| l)
    }

    /// Whether a process in a session runs, or one ended within `within`.
    pub fn sessions_lately(&self, within: std::time::Duration) -> bool {
        self.sessions_running() || self.session_ended.is_some_and(|t| t.elapsed() < within)
    }

    /// The session lineage ended the process `pid` in, from its `ended`
    /// record, where its exit was read lately: `Some(None)` for one in no
    /// session.
    pub fn ended_session(&self, pid: u32) -> Option<Option<AgentTag>> {
        self.ended.get(&pid).map(|(_, tag, ..)| tag.clone())
    }

    /// Whether the program the process `pid` ran when it ended was its
    /// session's own, the first of it or as [`Procs::is_own`] says; None for
    /// one that did not end lately.
    pub fn ended_own(&self, pid: u32) -> Option<bool> {
        self.ended.get(&pid).map(|(_, _, own, _)| *own)
    }

    /// What the process `pid` is by the program it started, as it was noted
    /// then, while it runs or if it ended lately: never read from `/proc` at the
    /// time of asking, when it may run another or none.
    pub fn standing(&self, pid: u32) -> Standing {
        self.table.get(&pid).map(|e| e.stands).or_else(|| self.ended.get(&pid).map(|(.., stands)| *stands)).unwrap_or_default()
    }

    /// Whether the agent's own program sent what `f` says, in the session begun
    /// by `root` (`sent::own`): the process of its number now is the one that
    /// made the connection only if it started when that one did.
    pub fn sent_by_own(&mut self, f: &crate::outside::sent::From, root: ProcessToken, ns_per_tick: u64) -> bool {
        let same = self.reader.alive(f.pid).is_some_and(|a| f.start.checked_div(ns_per_tick) == Some(a.start));
        let now = same.then(|| self.tag(f.pid).0);
        crate::outside::sent::own(f, root, now, |t| self.is_own(t), || self.ended_own(f.pid))
    }

    /// Every session with a process now.
    pub fn sessions_now(&self) -> HashSet<String> {
        self.tracker.in_sessions().map(|(_, t)| t.session.clone()).collect()
    }

    /// Lineage's tag for the session whose cgroup in Guard's hierarchy is
    /// at `path`, made since the seed.
    pub fn cgroup_session(&self, path: &str) -> Option<AgentTag> {
        self.marking.as_ref()?.tags.get(path).cloned()
    }

    /// Who made a change a notification reports, read after it: the
    /// process as it runs now, else as it ended, in a session or none, if
    /// it ended lately ([`ENDED`]), else as `/proc` gives it; and if it is
    /// in none of these, unknown, for the caller to judge strictly. A pid
    /// given to a new process since answers as that process, which needs
    /// the pids to wrap in between.
    pub fn writer(&mut self, pid: u32) -> Writer {
        if !self.table.contains_key(&pid)
            && let Some((_, tag, ..)) = self.ended.get(&pid)
        {
            return tag.clone().map_or(Writer::NoSession, Writer::Session);
        }
        // Read from `/proc` if it runs and no event recorded it.
        let tag = self.tag(pid).1;
        match tag {
            Some(t) => Writer::Session(t),
            None if self.table.contains_key(&pid) => Writer::NoSession,
            None => Writer::Unknown,
        }
    }

    /// The process `pid` and its program, for the record of the start-up entry
    /// it put at `path`: only one in no session that still runs, since another
    /// may have the number of one that ended. None for a Python, Node, Ruby or
    /// make script below `/usr`, such as a desktop's own settings program, but
    /// for where `npm` and `pip` put what they fetch; a Perl or shell script's
    /// path is not known, so a packaged one is named. Nor, outside the homes,
    /// for what `dpkg` runs to install a package.
    pub fn put_from_outside(&mut self, pid: u32, path: &str) -> Option<(ProcessToken, String)> {
        if self.writer(pid) != Writer::NoSession {
            return None;
        }
        let token = self.known(pid)?;
        let exe = self.reader.exe(pid)?;
        let script = self.launch(token).and_then(|l| l.real_script.as_deref());
        let fetched = |s: &str| ["/usr/local/", "/usr/lib/node_modules/"].iter().any(|p| s.starts_with(p)) || s.contains("/site-packages/");
        if script.is_some_and(|s| s.starts_with("/usr/") && !fetched(s)) {
            return None;
        }
        let mut above = std::iter::successors(self.reader.ppid(pid), |p| self.reader.ppid(*p)).take_while(|p| *p > 1).take(MAX_DEPTH);
        let installs = !crate::decide::under_a_home(path.as_bytes()) && above.any(|p| self.reader.exe(p).is_some_and(|e| e.trim_end_matches(" (deleted)") == "/usr/bin/dpkg"));
        (!installs).then_some((token, exe))
    }

    /// The session of the process `pid`, if it is in one. One that lineage
    /// puts in no session, or could not read, is in a step's session if it
    /// is in that step's PID namespace, or one below it. With Guard's
    /// cgroups, the stricter of that and its cgroup's session
    /// (`membership::stricter`): the kernel put it in the cgroup of the
    /// process that made it, whatever parent the connector named.
    pub fn tag(&mut self, pid: u32) -> (ProcessToken, Option<AgentTag>) {
        self.tag_by(pid, None)
    }

    /// The same, for an open the process's thread `tid` waits on, whose own
    /// cgroup file is read rather than the first thread's (`FAN_REPORT_TID`
    /// names the thread).
    pub fn tag_thread(&mut self, pid: u32, tid: u32) -> (ProcessToken, Option<AgentTag>) {
        self.tag_by(pid, Some(tid))
    }

    fn tag_by(&mut self, pid: u32, tid: Option<u32>) -> (ProcessToken, Option<AgentTag>) {
        let t = self.token_of(pid);
        let parent = self.table.get(&pid).and_then(|e| self.known(e.ppid));
        let mut tag = self.tracker.attribute(t, parent);
        if tag.is_none() && !self.opened.is_empty() {
            tag = self.step_by_namespace(pid, t);
        }
        if self.marking.is_some() && t.key.generation != 0 {
            // Taken into a window's session while its proof waits.
            let judged = membership::stricter(tag.clone(), self.overlay_tag(pid));
            let mark = match self.mark_path_by(t.key, tid) {
                Some(p) if p == "/" => None,
                Some(p) => self.marking.as_ref().and_then(|m| m.tags.get(&p).cloned().or_else(|| membership::tag_of(&p))),
                // A process still running whose cgroup nothing can say is
                // judged as in a script's session, failing closed.
                None if self.reader.alive(pid).is_some() => Some(unknown_session()),
                None => None,
            };
            let judged = membership::stricter(judged, mark);
            if let Some(m) = &mut self.marking {
                if judged != tag {
                    m.over.insert(t.key);
                } else {
                    m.over.remove(&t.key);
                }
            }
            tag = judged;
        }
        (t, tag)
    }

    /// Lineage's own session for `pid`, or its step's by namespace, before
    /// Guard's cgroup is weighed: for the tripwire, which charges a process
    /// judged by the strict stand-in to the session lineage knew it in.
    pub fn lineage_tag(&mut self, pid: u32) -> Option<AgentTag> {
        let t = self.token_of(pid);
        let parent = self.table.get(&pid).and_then(|e| self.known(e.ppid));
        let tag = self.tracker.attribute(t, parent);
        if tag.is_none() && !self.opened.is_empty() {
            return self.step_by_namespace(pid, t);
        }
        tag
    }

    /// The step whose PID namespace the process is in, or below, if any.
    fn step_by_namespace(&mut self, pid: u32, t: ProcessToken) -> Option<AgentTag> {
        if t.key.generation != 0 && self.outside.contains(&t.key) {
            return None;
        }
        let chain = self.reader.pid_namespaces(pid);
        let step = chain.as_ref().and_then(|c| self.opened.iter().find(|o| c.contains(&o.ns) && self.root_runs(o))).map(|o| o.tag.clone());
        if step.is_none() && chain.is_some() && t.key.generation != 0 {
            self.outside.insert(t.key);
        }
        step
    }

    /// Whether the image is its session's own agent process, for an agent
    /// that is a script (`Tracker::is_own`): never one last judged by its
    /// cgroup's session rather than lineage's.
    pub fn is_own(&self, t: ProcessToken) -> bool {
        self.tracker.is_own(t.key) && !self.marking.as_ref().is_some_and(|m| m.over.contains(&t.key))
    }

    /// Whether the image is the one that began the session `tag`, or one
    /// lineage marks the agent's own ([`Procs::is_own`]): not a program the
    /// agent starts, nor one its first process runs in its place.
    pub fn runs_agent(&self, t: ProcessToken, tag: &AgentTag) -> bool {
        self.is_own(t) || t == tag.root_token
    }

    pub fn parent_token(&self, pid: u32) -> Option<ProcessToken> {
        self.table.get(&pid).and_then(|e| self.known(e.ppid))
    }

    #[cfg(test)]
    pub fn rebuild(&mut self) -> Seeded {
        self.rebuild_telling(&mut || ())
    }

    /// The connector dropped events: read every process again, as a
    /// restart would, so no session is lost for good. A process whose
    /// parent ended meanwhile is judged by its own image alone. Each
    /// session opened through the control socket whose root still runs is
    /// given to the seed, under the same name, so what is below it is
    /// judged inside it. `each` is called as [`Procs::scan_telling`] calls
    /// it.
    pub fn rebuild_telling(&mut self, each: &mut dyn FnMut()) -> Seeded {
        self.counts.rebuilt += 1;
        self.tracker = Tracker::with_handlers(self.rules.clone(), self.handlers.clone());
        self.accounts_at.clear();
        self.table.clear();
        self.outside.clear();
        self.leaders_ended.clear();
        self.exits.clear();
        self.seeded = false;
        // Every image's key and session name are made again; the cgroups
        // stay, and are read again. What a window still open had taken in,
        // or still had to move, goes into its session's cgroup once the table
        // is read, whatever lineage then says, failing closed.
        if let Some(m) = &mut self.marking {
            let mut rebuilt = Vec::new();
            for (id, w) in &m.windows {
                if w.proof == Proof::Held {
                    continue;
                }
                // A root not moved yet has no cgroup: its leaf, from its pid
                // and the start read at its exec, at the top; 0 only if that
                // was never read, still failing closed.
                let path = m.paths.get(&w.tag.session).cloned().or_else(|| {
                    let start = m.root_starts.get(&w.tag.session).map(|s| s.0).or_else(|| self.reader.alive(w.root.pid).map(|a| a.start));
                    membership::leaf(w.tag.kind, w.root.pid, start.unwrap_or(0)).map(|l| format!("/{l}"))
                });
                let Some(path) = path else { continue };
                rebuilt.extend(w.unmoved.iter().map(|k| (k.pid, path.clone())));
                rebuilt.extend(m.overlay.iter().filter(|(_, v)| *v == id).map(|(p, _)| (*p, path.clone())));
            }
            *m = Marking {
                name: std::mem::take(&mut m.name),
                held_first_open: m.held_first_open,
                rebuilt,
                ..Marking::default()
            };
        }
        // A root that has ended took its namespace's processes with it.
        let reader = &self.reader;
        self.opened.retain(|o| reader.alive(o.pid).is_some_and(|a| a.start == o.start));
        let running = self.scan_telling(each);
        self.finish_seed(&running)
    }

    /// Open a session of `kind` at the process `pid`, as `asker` asks over
    /// the control socket: only at a child of the asker that is running, in
    /// no session, while the asker is in none either. The asker alone could
    /// reap that child, so while it waits for the answer the child's number
    /// is its own; its start is read before and after, to be sure. Every
    /// process already below it joins it.
    pub fn open_session(&mut self, asker: u32, pid: u32, kind: AgentKind) -> Result<AgentTag, &'static str> {
        if self.tag(asker).1.is_some() {
            return Err("the asking process is in a session");
        }
        let Some(alive) = self.reader.alive(pid) else {
            return Err("the process is not running");
        };
        if alive.ppid != asker {
            return Err("the process is not a child of the asking process");
        }
        let (root, tag) = self.tag(pid);
        if tag.is_some() {
            return Err("the process is in a session already");
        }
        // The first process of a PID namespace made just below the asker's,
        // so that the namespace holds the step and nothing else.
        let not_first = "the process is not the first of a PID namespace made below the asking process's";
        let asker_ns = self.reader.pid_namespaces(asker).and_then(|c| c.first().copied()).ok_or("the asking process is not running")?;
        let ns = match self.reader.pid_namespaces(pid) {
            Some(c) if c.len() >= 2 && c[0] != asker_ns && c[1] == asker_ns => c[0],
            _ => return Err(not_first),
        };
        if self.reader.first_in_namespace(pid) != Some(true) {
            return Err(not_first);
        }
        if root.key.generation == 0 || self.reader.alive(pid) != Some(alive) {
            return Err("the process is not running");
        }
        // The steps whose root has ended go first: their namespaces have
        // gone, and their numbers may be this one's. None is dropped while
        // its root runs.
        let reader = &self.reader;
        self.opened.retain(|o| reader.alive(o.pid).is_some_and(|a| a.start == o.start));
        if self.opened.iter().any(|o| o.ns == ns) {
            return Err("a session is open in that PID namespace already");
        }
        if self.opened.len() >= MAX_OPENED {
            return Err("too many sessions are open");
        }
        let session = format!("{}.{}", pid, root.key.generation);
        let members = self.below(pid);
        let tag = self.tracker.open(root, kind, session.clone(), &members).map_err(|e| match e {
            OpenRefused::NotSeeded => "lineage has not read the running processes yet",
            OpenRefused::Unknown => "the process is not running",
            OpenRefused::InSession => "the process is in a session already",
            OpenRefused::ExecPending => "the process is starting another program",
        })?;
        self.outside.remove(&root.key);
        self.opened.push(Opened { pid, start: alive.start, ns, tag: tag.clone() });
        let path = self.reader.image(pid).map(|i| i.path).unwrap_or_default();
        self.note_owner(pid, tag.root_token);
        self.started.push((pid, tag.clone(), path, 0, None));
        Ok(tag)
    }

    /// Forget the step `session`, whose record is ended: its command has
    /// ended, and with its root every process in its namespace.
    pub fn close(&mut self, session: &str) {
        self.opened.retain(|o| o.tag.session != session);
    }

    /// Whether the step's root still runs with the start it had. While it
    /// does, its namespace is alive and its inode number is the step's
    /// alone; once it ends, the kernel may give that number to the next
    /// namespace it makes.
    fn root_runs(&self, o: &Opened) -> bool {
        self.reader.alive(o.pid).is_some_and(|a| a.start == o.start)
    }

    /// The steps open, for keeping across a restart.
    pub fn opened(&self) -> &[Opened] {
        &self.opened
    }

    /// Give back, before the seed, a step kept across a restart, if its root
    /// still runs with the start and as the first process of the PID
    /// namespace kept, so that it is that process and no other. Gives
    /// whether it was.
    pub fn restore(&mut self, o: Opened) -> bool {
        let same = self.reader.alive(o.pid).is_some_and(|a| a.start == o.start)
            && self.reader.pid_namespaces(o.pid).and_then(|c| c.first().copied()) == Some(o.ns)
            && self.reader.first_in_namespace(o.pid) == Some(true);
        if !same || self.opened.len() >= MAX_OPENED || self.opened.iter().any(|x| x.ns == o.ns || x.tag.session == o.tag.session) {
            return false;
        }
        self.opened.push(o);
        true
    }

    /// Every image below the process `pid`, by the parents the table holds,
    /// in one pass over it.
    fn below(&self, pid: u32) -> Vec<ProcessKey> {
        self.below_all(&[pid])
    }

    /// Every image below any of `pids`, each once, in one pass over the
    /// table however many they are.
    fn below_all(&self, pids: &[u32]) -> Vec<ProcessKey> {
        if pids.is_empty() {
            return Vec::new();
        }
        let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
        for (&child, e) in &self.table {
            children.entry(e.ppid).or_default().push(child);
        }
        let mut seen: HashSet<u32> = pids.iter().copied().collect();
        let mut found = Vec::new();
        let mut at = pids.to_vec();
        while let Some(p) = at.pop() {
            for &child in children.get(&p).map_or(&[][..], Vec::as_slice) {
                if seen.insert(child) {
                    found.push(ProcessKey { pid: child, generation: self.table[&child].generation });
                    at.push(child);
                }
            }
        }
        found
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.table.len()
    }
}

/// The handlers the remote switch gives lineage, from sshd's own account as
/// read at the start: sshd's, or, with no such account read, none, so that
/// no pre-authentication child can be taken for a login, and the words that say
/// so loudly.
pub fn remote_handlers(privsep: Option<u32>) -> Result<Vec<lineage::Handler>, String> {
    match privsep {
        Some(_) => Ok(vec![lineage::sshd_on_linux()]),
        None => Err("REMOTE LOGINS ARE NOT SESSIONS: --remote-sessions is on, but sshd's own account, sshd, is not in /etc/passwd, \
             by which a connection's pre-authentication child is told from a login's own process; no remote session is made \
             until guardd-linux starts again with it there"
            .to_owned()),
    }
}

/// The words on a change of account by sshd's process that makes no root
/// for its login user ID, as bits, each said once a run: none set, the
/// likelier a helper's, none read and another account's.
const LOGINUID_UNSET_WORD: u8 = 1;
const LOGINUID_UNREAD: u8 = 2;
const LOGINUID_OTHER: u8 = 4;

/// What is said for the word `w` of [`LOGINUID_UNSET_WORD`],
/// [`LOGINUID_UNREAD`] and [`LOGINUID_OTHER`], of the process `pid` that
/// took the account `ruid` with the login user ID `loginuid`. The capitals
/// are kept for the start's own finding.
fn loginuid_word(w: u8, pid: u32, ruid: u32, loginuid: Option<u32>) -> String {
    match w {
        LOGINUID_UNSET_WORD => format!(
            "sshd's process, pid {pid}, took the account {ruid} with no login user ID set, so it is no login's root: most likely a helper sshd runs as another account, \
             such as an AuthorizedKeysCommand, as it should be; were it a login's own process, this machine's sshd sets no login user ID (pam_loginuid in its PAM \
             session stack), and remote logins here are not sessions; said once"
        ),
        LOGINUID_UNREAD => format!(
            "sshd's process, pid {pid}, took the account {ruid}, but its login user ID could not be read, so it is no login's root: where this kernel keeps none, \
             as one built without audit, every login is so, and remote logins here are not sessions; said once"
        ),
        _ => format!(
            "sshd's process, pid {pid}, took the account {ruid} with the login user ID {}, another account's, so it is no login's root: a helper run for a login of \
             that account, or, where sshd was started with a login user ID set that pam_loginuid cannot change, as in some containers, every login, and remote \
             logins here are not sessions; said once",
            loginuid.unwrap_or(crate::procfs::LOGINUID_UNSET)
        ),
    }
}

/// What the remote kind's own reader of the connector has for the worker: the
/// latest time on the connector's clock it found a change that may be a
/// login's, 0 for none, so that it sends the worker one message for every run
/// of changes until the worker takes them, not one each, and the worker's
/// queue, which every open's event shares, holds at most one of its messages at
/// a time.
#[derive(Default)]
pub struct WakeLatch(std::sync::atomic::AtomicU64);

impl WakeLatch {
    /// A change found at `at`: whether a message is to be sent, since none
    /// is waiting.
    pub fn raise(&self, at: u64) -> bool {
        self.0.fetch_max(at.max(1), std::sync::atomic::Ordering::SeqCst) == 0
    }

    /// The latest time raised since last taken, if any, for the worker to
    /// read the connector as far as.
    pub fn take(&self) -> Option<u64> {
        Some(self.0.swap(0, std::sync::atomic::Ordering::SeqCst)).filter(|at| *at != 0)
    }
}

/// Whether a process event read by the remote kind's own reader of the
/// connector wakes the worker at once: a change of user IDs that may be a
/// login's, both one account other than root and sshd's own; none with no sshd
/// account read, when no root is made.
pub fn wakes_for_login(ev: &ProcEvent, privsep: Option<u32>) -> bool {
    match (ev, privsep) {
        (ProcEvent::Uid { ruid, euid, .. }, Some(own)) => ruid == euid && *ruid != 0 && *ruid != own,
        _ => false,
    }
}

/// Whether sshd gives a login's own process the login user ID by which the
/// remote kind knows it: a kernel that keeps one, `kernel_keeps`, as
/// `/proc/self/loginuid` shows; `UsePAM yes` in sshd's settings, the first
/// given winning, a drop-in's where `Include` reads them, as Ubuntu's own
/// `sshd_config` does before its own `UsePAM`, each line's keyword and value
/// split at white space or `=` and a value's quotes taken off, as sshd reads
/// them; and `pam_loginuid` in sshd's PAM session stack. The drop-ins are those
/// of `/etc/ssh/sshd_config.d`, whatever `Include` names, and neither a file
/// `sshd -f` gives nor a setting `-o` gives is read; the first login then
/// says what this misses. None where all hold, else the words that say
/// remote logins are not sessions here.
pub fn logins_unknown(sshd_main: &str, dropins: &[String], pam_sshd: &str, kernel_keeps: bool) -> Option<String> {
    if !kernel_keeps {
        return Some(
            "REMOTE LOGINS ARE NOT SESSIONS HERE: this kernel keeps no login user ID (/proc/self/loginuid is missing, as in a kernel built without audit), \
             by which the remote kind tells a login's own process from sshd's helpers"
                .to_owned(),
        );
    }
    // The first UsePAM given, outside a Match block, in the order sshd reads.
    fn use_pam_in(text: &str, dropins: &[String]) -> Option<Option<bool>> {
        for line in text.lines() {
            let mut words = line.split(|c: char| c.is_whitespace() || c == '=').filter(|w| !w.is_empty());
            let Some(key) = words.next().filter(|k| !k.starts_with('#')) else { continue };
            match key.to_ascii_lowercase().as_str() {
                "include" => {
                    for d in dropins {
                        if let Some(found) = use_pam_in(d, &[]) {
                            return Some(found);
                        }
                    }
                }
                "match" => return None,
                "usepam" => return Some(words.next().map(|v| v.trim_matches('"').eq_ignore_ascii_case("yes"))),
                _ => {}
            }
        }
        None
    }
    let use_pam = use_pam_in(sshd_main, dropins).flatten().unwrap_or(false);
    if !use_pam {
        return Some(
            "REMOTE LOGINS ARE NOT SESSIONS HERE: sshd runs without PAM (UsePAM is not yes), so a login's own process has no login user ID, \
             by which the remote kind tells it from sshd's helpers"
                .to_owned(),
        );
    }
    let loginuid = pam_sshd.lines().any(|l| {
        let mut w = l.split_whitespace();
        w.next() == Some("session") && w.any(|m| m == "pam_loginuid.so" || m.ends_with("/pam_loginuid.so"))
    });
    (!loginuid).then(|| {
        "REMOTE LOGINS ARE NOT SESSIONS HERE: sshd's PAM session stack, /etc/pam.d/sshd, has no pam_loginuid, so a login's own process has no login user ID, \
         by which the remote kind tells it from sshd's helpers"
            .to_owned()
    })
}

/// sshd's own account, by its name in `/etc/passwd`: `sshd`, OpenSSH's
/// privilege separation user as Debian and Ubuntu build it, which its
/// pre-authentication child takes (user ID 104 in the Ubuntu VM) and
/// which is no login's. None if no such account is there.
pub fn privsep_uid(passwd: &str) -> Option<u32> {
    passwd.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next()? == "sshd").then_some(())?;
        f.nth(1)?.parse().ok()
    })
}

fn running_of(t: ProcessToken, image: Image) -> Running {
    Running {
        token: t,
        ppid: image.ppid,
        // `/proc` cannot tell a process that has not exec'd since its fork;
        // judged by its own image, it still inherits its parent's session,
        // which wins over a root rule.
        exec: true,
        path: image.path,
        signing_id: None,
        team_id: None,
        npm_lifecycle_event: image.npm_lifecycle_event,
        build_env: image.build_env,
        script: image.script,
        real_script: image.real_script,
        // Whether it sets a variable that loads code its parent did not,
        // for a content handler's exceptions alone, set by the caller: a
        // consumer on Linux is judged by `decide::loader_set` at its open
        // instead.
        dyld_env: false,
        platform: false,
        account: None,
        file: None,
    }
}

fn exec_of(t: ProcessToken, prior: Option<ProcessToken>, parent: Option<ProcessToken>, image: &Image, file: Option<lineage::FileId>) -> Exec<'_> {
    Exec {
        token: t,
        prior_token: prior,
        parent_token: parent,
        path: &image.path,
        signing_id: None,
        team_id: None,
        npm_lifecycle_event: image.npm_lifecycle_event.as_deref(),
        build_env: image.build_env.as_deref(),
        script: image.script.as_deref(),
        real_script: image.real_script.as_deref(),
        // Set by the caller, against the handler's own.
        dyld_env: false,
        platform: false,
        file,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    use lineage::Matcher;
    use model::AgentKind;

    /// A `/proc` whose every process is of the account of its own number.
    struct Accounts;
    impl crate::opener::Files for Accounts {
        fn link(&self, path: &str) -> Option<std::ffi::OsString> {
            Some(format!("/bin/p{}", path.split('/').nth(2)?).into())
        }
        fn bytes(&self, path: &str) -> Option<Vec<u8>> {
            let pid = path.split('/').nth(2)?;
            Some(if path.ends_with("status") { format!("Uid:\t{pid}\t{pid}\t{pid}\t{pid}\n") } else { pid.to_owned() }.into_bytes())
        }
    }

    /// A stand-in `/proc`: each process's image, changed as a test goes;
    /// the PID namespaces of those not in the reader's own, and whether
    /// each is its namespace's first; the processes whose `stat` cannot be
    /// read, though they run; and each process's cgroup in Guard's
    /// hierarchy, `/` unless set, as the kernel would have put it; and the
    /// processes whose first thread is ending while others run, whose own
    /// `/proc/PID/cgroup` then shows the root.
    #[derive(Default)]
    struct Fake(
        RefCell<HashMap<u32, Image>>,
        RefCell<HashMap<u32, (Vec<u64>, bool)>>,
        RefCell<HashSet<u32>>,
        RefCell<HashMap<u32, String>>,
        RefCell<HashMap<u32, crate::procfs::Start>>,
        RefCell<HashSet<u32>>,
        RefCell<HashSet<u32>>,
        RefCell<HashSet<u32>>,
        RefCell<HashMap<u32, crate::procfs::RunsAs>>,
        // Each pid whose users were read, in turn.
        RefCell<Vec<u32>>,
        // Each process's program's file, by device and inode, and each pid
        // whose file was read, in turn.
        RefCell<HashMap<u32, lineage::FileId>>,
        RefCell<Vec<u32>>,
        // The file each path names now, and those of them a content
        // handler's image may be, as checked (`content::verify`); and each
        // path checked so, in turn.
        RefCell<HashMap<String, lineage::FileId>>,
        RefCell<HashSet<String>>,
        RefCell<Vec<String>>,
        // The pipe at a process's descriptor, and each process that ignores a
        // hangup.
        RefCell<HashMap<(u32, u32), u64>>,
        RefCell<HashSet<u32>>,
        // The type and mode of the file at each path.
        RefCell<HashMap<String, u32>>,
    );

    /// A program that starts in the system's loader, with no loader
    /// variable, from a file of root's alone: held until its first open.
    const HELD: crate::procfs::Start = crate::procfs::Start { system_loader: true, loader_variables: false, run_path: false, roots_alone: true };

    /// The hierarchy's name in the tests.
    const HIERARCHY: &str = "guard-0123456789abcdef0123456789abcdef";

    /// The reader's own PID namespace, and a step's.
    const HOST_NS: u64 = 4026531836;
    const STEP_NS: u64 = 4026532900;

    impl Fake {
        /// `pid` is in the PID namespace `ns`, made below the reader's own,
        /// and is its first process if `first`.
        fn in_ns(&self, pid: u32, ns: u64, first: bool) {
            self.1.borrow_mut().insert(pid, (vec![ns, HOST_NS], first));
        }
        /// `pid` runs, but its `stat` and image cannot be read.
        fn unreadable(&self, pid: u32) {
            self.2.borrow_mut().insert(pid);
        }
        fn set(&self, pid: u32, ppid: u32, path: &str) {
            self.0.borrow_mut().insert(pid, Image { ppid, path: path.into(), ..Image::default() });
        }
        fn set_launch(&self, pid: u32, ppid: u32, path: &str, real_script: &str, node_option: Option<&str>) {
            let image = Image {
                ppid,
                path: path.into(),
                script: Some(real_script.into()),
                real_script: Some(real_script.into()),
                node_option: node_option.map(str::to_owned),
                ..Image::default()
            };
            self.0.borrow_mut().insert(pid, image);
        }
        fn set_env(&self, pid: u32, ppid: u32, path: &str, event: &str) {
            let image = Image { ppid, path: path.into(), npm_lifecycle_event: Some(event.into()), ..Image::default() };
            self.0.borrow_mut().insert(pid, image);
        }
        fn gone(&self, pid: u32) {
            self.0.borrow_mut().remove(&pid);
        }
        /// `pid` is in the cgroup at `path`, as the kernel puts a new
        /// process in its creator's.
        fn in_cgroup(&self, pid: u32, path: &str) {
            self.3.borrow_mut().insert(pid, path.into());
        }
        fn cgroup_of(&self, pid: u32) -> String {
            self.3.borrow().get(&pid).cloned().unwrap_or_else(|| "/".into())
        }
        /// `pid`'s program starts so, rather than as [`HELD`].
        fn starts(&self, pid: u32, s: crate::procfs::Start) {
            self.4.borrow_mut().insert(pid, s);
        }
        /// `pid`'s `/proc/PID/cgroup` cannot be read, or can again.
        fn cgroup_unreadable(&self, pid: u32, unreadable: bool) {
            if unreadable {
                self.5.borrow_mut().insert(pid);
            } else {
                self.5.borrow_mut().remove(&pid);
            }
        }
        /// Guard's hierarchy can say which of its cgroups holds `pid`.
        fn listed(&self, pid: u32) {
            self.6.borrow_mut().insert(pid);
        }
        /// `pid`'s first thread is ending while its others run: the
        /// kernel shows that thread, whose file `/proc/PID/cgroup` is, in
        /// the root of every version 1 hierarchy.
        fn first_thread_ending(&self, pid: u32) {
            self.7.borrow_mut().insert(pid);
        }
        /// `pid` runs as the real and effective users given, with the
        /// login user ID given, as `/proc` would say.
        fn runs_as(&self, pid: u32, users: (u32, u32), loginuid: Option<u32>) {
            self.8.borrow_mut().insert(pid, (users, loginuid));
        }
        /// `pid` runs the program whose file is `file`, by device and inode.
        fn file(&self, pid: u32, file: lineage::FileId) {
            self.10.borrow_mut().insert(pid, file);
        }
        /// The pids whose program's file was read since last asked.
        fn files_read(&self) -> Vec<u32> {
            std::mem::take(&mut *self.11.borrow_mut())
        }
        /// The path `path` names the file `file` now, checked as a content
        /// handler's image may be if `packaged`.
        fn names(&self, path: &str, file: lineage::FileId, packaged: bool) {
            self.12.borrow_mut().insert(path.into(), file);
            if packaged {
                self.13.borrow_mut().insert(path.into());
            } else {
                self.13.borrow_mut().remove(path);
            }
        }
        /// The paths checked as a content handler's image since last asked.
        fn paths_checked(&self) -> Vec<String> {
            std::mem::take(&mut *self.14.borrow_mut())
        }
    }

    /// The process whose command the reader fails on.
    const FAULTY: u32 = 399;

    impl Reader for &Fake {
        fn pids(&self) -> Vec<u32> {
            let mut p: Vec<u32> = self.0.borrow().keys().copied().collect();
            p.sort();
            p
        }
        fn ppid(&self, pid: u32) -> Option<u32> {
            self.image(pid).map(|i| i.ppid)
        }
        fn image(&self, pid: u32) -> Option<Image> {
            if self.2.borrow().contains(&pid) {
                return None;
            }
            self.0.borrow().get(&pid).cloned()
        }
        /// By its program's name alone.
        fn standing(&self, _pid: u32, image: &Image) -> Standing {
            match image.path.rsplit('/').next() {
                Some("chrome") => Standing::Browser,
                Some("dpkg") => Standing::Packages,
                _ => Standing::Other,
            }
        }
        /// Each process started at a time its pid and parent give.
        fn alive(&self, pid: u32) -> Option<crate::procfs::Alive> {
            self.image(pid).map(|i| crate::procfs::Alive { ppid: i.ppid, start: u64::from(pid) * 1000 + u64::from(i.ppid) })
        }
        fn pid_namespaces(&self, pid: u32) -> Option<Vec<u64>> {
            if !self.0.borrow().contains_key(&pid) {
                return None;
            }
            Some(self.1.borrow().get(&pid).map_or_else(|| vec![HOST_NS], |n| n.0.clone()))
        }
        fn first_in_namespace(&self, pid: u32) -> Option<bool> {
            if !self.0.borrow().contains_key(&pid) {
                return None;
            }
            Some(self.1.borrow().get(&pid).is_some_and(|n| n.1))
        }
        fn cgroup(&self, pid: u32) -> Option<Vec<u8>> {
            if !self.0.borrow().contains_key(&pid) || self.5.borrow().contains(&pid) {
                return None;
            }
            let at = if self.7.borrow().contains(&pid) { "/".to_owned() } else { self.cgroup_of(pid) };
            Some(format!("1:name=systemd:/\n2:name={HIERARCHY}:{at}\n0::/user.slice/user-1000.slice/session-3.scope\n").into_bytes())
        }
        /// Another thread's own file says where the process is, its first
        /// ending or not.
        fn thread_cgroup(&self, pid: u32, tid: u32) -> Option<Vec<u8>> {
            if tid == pid || !self.0.borrow().contains_key(&pid) || self.5.borrow().contains(&pid) {
                return self.cgroup(pid);
            }
            Some(format!("1:name=systemd:/\n2:name={HIERARCHY}:{}\n0::/user.slice/user-1000.slice/session-3.scope\n", self.cgroup_of(pid)).into_bytes())
        }
        fn start(&self, pid: u32) -> Option<crate::procfs::Start> {
            if !self.0.borrow().contains_key(&pid) {
                return None;
            }
            Some(self.4.borrow().get(&pid).copied().unwrap_or(HELD))
        }
        fn find_member(&self, pid: u32) -> Option<String> {
            (self.0.borrow().contains_key(&pid) && self.6.borrow().contains(&pid)).then(|| self.cgroup_of(pid))
        }
        /// A process whose first thread is ending runs on while it is
        /// there.
        fn runs_on(&self, pid: u32) -> bool {
            self.7.borrow().contains(&pid) && self.0.borrow().contains_key(&pid)
        }
        fn users(&self, pid: u32) -> Option<crate::procfs::RunsAs> {
            self.9.borrow_mut().push(pid);
            self.0.borrow().contains_key(&pid).then(|| self.8.borrow().get(&pid).copied()).flatten()
        }
        fn exe_ident(&self, pid: u32) -> Option<lineage::FileId> {
            self.11.borrow_mut().push(pid);
            self.0.borrow().contains_key(&pid).then(|| self.10.borrow().get(&pid).copied()).flatten()
        }
        fn path_ident(&self, path: &str) -> Option<lineage::FileId> {
            self.12.borrow().get(path).copied()
        }
        fn packaged_ident(&self, path: &str) -> Option<lineage::FileId> {
            self.14.borrow_mut().push(path.into());
            self.13.borrow().contains(path).then(|| self.12.borrow().get(path).copied()).flatten()
        }
        fn pipe(&self, pid: u32, fd: u32) -> Option<u64> {
            self.15.borrow().get(&(pid, fd)).copied()
        }
        fn mode(&self, path: &str) -> Option<u32> {
            self.17.borrow().get(path).copied()
        }
        fn ignores_hangup(&self, pid: u32) -> bool {
            assert_ne!(pid, FAULTY, "a fault in reading a command");
            self.16.borrow().contains(&pid)
        }
    }

    const AGENT: &str = "/opt/stand-in/agent-sh";

    fn rules() -> Vec<RootRule> {
        vec![
            RootRule { kind: AgentKind::ClaudeCode, matcher: Matcher::Path(AGENT.into()) },
            RootRule { kind: AgentKind::InstallScript, matcher: Matcher::NpmInstallScript },
        ]
    }

    fn seeded(fake: &Fake) -> Procs<&Fake> {
        let mut p = Procs::new(fake, rules());
        let running = p.scan();
        p.finish_seed(&running);
        p
    }

    fn kind(p: &mut Procs<&Fake>, pid: u32) -> Option<AgentKind> {
        p.tag(pid).1.map(|t| t.kind)
    }

    const SSHD: &str = "/usr/sbin/sshd";
    /// sshd's own account on Ubuntu 24.04.
    const PRIVSEP: u32 = 104;
    const UNSET: Option<u32> = Some(crate::procfs::LOGINUID_UNSET);

    /// systemd and sshd's listener, root, before any login.
    fn sshd_running(fake: &Fake) {
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.runs_as(1, (0, 0), UNSET);
        fake.set(100, 1, SSHD);
        fake.runs_as(100, (0, 0), UNSET);
    }

    /// With the remote switch on, as the daemon asks: lineage with sshd's
    /// handler, Guard's cgroups, seeded.
    fn remote(fake: &Fake) -> Procs<&Fake> {
        let mut p = Procs::new(fake, rules());
        p.use_handlers(vec![lineage::sshd_on_linux()], Some(PRIVSEP));
        p.use_marks(HIERARCHY.into(), true);
        let running = p.scan();
        p.finish_seed(&running);
        p
    }

    /// A connection's monitor: the listener's fork executes sshd again, as
    /// root, before PAM sets its login user ID.
    fn monitor(p: &mut Procs<&Fake>, fake: &Fake, pid: u32, ts: u64) {
        p.apply_at(ProcEvent::Fork { parent: 100, child: pid }, ts);
        fake.set(pid, 100, SSHD);
        fake.runs_as(pid, (0, 0), UNSET);
        p.apply_at(ProcEvent::Exec { pid }, ts + 1);
    }

    /// The remote kind's reader wakes the worker once for every run of changes
    /// it finds before the worker takes them, not once each, so its messages
    /// are bounded by the worker's own pace; the worker reads as far as the
    /// latest.
    #[test]
    fn the_wake_is_one_message_for_every_change_until_the_worker_takes_it() {
        let latch = WakeLatch::default();
        assert_eq!(latch.take(), None, "nothing raised");
        assert!(latch.raise(5), "the first: a message");
        assert!(!latch.raise(9), "a later one before it is taken: none");
        assert!(!latch.raise(7), "nor an earlier one read late");
        assert_eq!(latch.take(), Some(9), "as far as the latest");
        assert_eq!(latch.take(), None);
        assert!(latch.raise(11), "after it is taken: a message again");
    }

    /// After the seed, a change of user IDs costs a read of /proc only where it
    /// can make a login's root or its word: a process lineage holds marked as
    /// sshd's, whose real and effective users become one account other than
    /// root. The developer's own processes, a one-sided change and a change to
    /// root read nothing.
    #[test]
    fn a_change_of_user_ids_reads_proc_only_for_sshds_marked_processes() {
        let fake = Fake::default();
        sshd_running(&fake);
        let mut p = remote(&fake);
        monitor(&mut p, &fake, 200, 10);
        p.apply_at(ProcEvent::Fork { parent: 1, child: 300 }, 20);
        fake.set(300, 1, "/usr/bin/bash");
        fake.runs_as(300, (1003, 1003), Some(1003));
        p.apply_at(ProcEvent::Exec { pid: 300 }, 21);
        fake.9.borrow_mut().clear();
        p.apply_at(ProcEvent::Uid { pid: 300, ruid: 1003, euid: 1003 }, 22);
        p.apply_at(ProcEvent::Uid { pid: 200, ruid: 0, euid: 1003 }, 23);
        p.apply_at(ProcEvent::Uid { pid: 200, ruid: 0, euid: 0 }, 24);
        assert_eq!(*fake.9.borrow(), Vec::<u32>::new(), "not sshd's, one-sided, root's: nothing read");
        p.apply_at(ProcEvent::Fork { parent: 200, child: 210 }, 25);
        fake.set(210, 200, SSHD);
        fake.runs_as(210, (1003, 1003), Some(1003));
        p.apply_at(ProcEvent::Uid { pid: 210, ruid: 1003, euid: 1003 }, 26);
        assert_eq!(*fake.9.borrow(), [210, 210], "sshd's fork taking the account: read, and once more as it starts a session");
        assert_eq!(kind(&mut p, 210), Some(AgentKind::Remote));
    }

    /// sshd's own account is read by its name alone.
    #[test]
    fn sshds_own_account_is_read_from_the_passwd_file() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\nsshd-ish:x:900:900::/:/bin/false\nsshd:x:104:65534::/run/sshd:/usr/sbin/nologin\n";
        assert_eq!(privsep_uid(passwd), Some(104));
        assert_eq!(privsep_uid("root:x:0:0:root:/root:/bin/bash\n"), None);
        assert_eq!(privsep_uid("sshd:x:y:65534::/:/bin/false\n"), None);
    }

    /// With the remote switch off, nothing a login does changes anything
    /// from before: a change of user IDs, were one read, is passed over;
    /// sshd is marked by nothing; no session starts and nothing is moved.
    #[test]
    fn with_the_remote_switch_off_a_login_is_in_no_session_as_before() {
        let fake = Fake::default();
        sshd_running(&fake);
        let mut p = marked(&fake);
        monitor(&mut p, &fake, 200, 10);
        p.apply_at(ProcEvent::Fork { parent: 200, child: 210 }, 20);
        fake.set(210, 200, SSHD);
        fake.runs_as(210, (1003, 1003), Some(1003));
        p.apply_at(ProcEvent::Uid { pid: 210, ruid: 1003, euid: 1003 }, 21);
        p.apply_at(ProcEvent::Fork { parent: 210, child: 211 }, 30);
        fake.set(211, 210, "/usr/bin/bash");
        fake.runs_as(211, (1003, 1003), Some(1003));
        p.apply_at(ProcEvent::Exec { pid: 211 }, 31);
        for pid in [100, 200, 210, 211] {
            assert_eq!(kind(&mut p, pid), None, "{pid}");
        }
        assert!(p.started.is_empty() && p.warnings.is_empty() && p.moved_after_account.is_empty());
        assert!(join_all(&mut p, &fake, 40).is_empty(), "nothing to move");
        assert!(p.handlers.is_empty() && p.tracker.marked(ProcessKey { pid: 200, generation: p.table[&200].generation }).is_none());
    }

    /// With the remote switch on, a login's own sshd process is its root at
    /// its change of account, real and effective, recorded as a session's
    /// start and moved into its session's cgroup with its children, how
    /// long after the change said; the monitor's change of its effective
    /// user alone, or of its real user alone, and the pre-authentication
    /// child's change to sshd's own account, make none; nor does what PAM
    /// runs for the monitor as root. Its shell is in its session.
    #[test]
    fn a_logins_own_sshd_process_is_its_root_at_its_change_of_account() {
        let fake = Fake::default();
        sshd_running(&fake);
        let mut p = remote(&fake);
        monitor(&mut p, &fake, 200, 10);
        // The pre-authentication child, sshd's own account.
        p.apply_at(ProcEvent::Fork { parent: 200, child: 201 }, 12);
        fake.set(201, 200, SSHD);
        fake.runs_as(201, (PRIVSEP, PRIVSEP), UNSET);
        p.apply_at(ProcEvent::Uid { pid: 201, ruid: PRIVSEP, euid: PRIVSEP }, 13);
        // The monitor's changes of one user alone, and back.
        for (ruid, euid) in [(0, 1003), (0, 0), (1003, 0), (0, 0)] {
            p.apply_at(ProcEvent::Uid { pid: 200, ruid, euid }, 14);
        }
        // PAM's message of the day, run by the monitor as root, its login
        // user ID the account's.
        fake.runs_as(200, (0, 0), Some(1003));
        p.apply_at(ProcEvent::Fork { parent: 200, child: 202 }, 15);
        fake.set(202, 200, "/usr/bin/dash");
        fake.runs_as(202, (0, 0), Some(1003));
        p.apply_at(ProcEvent::Exec { pid: 202 }, 16);
        for pid in [100, 200, 201, 202] {
            assert_eq!(kind(&mut p, pid), None, "{pid}");
        }
        assert!(p.started.is_empty(), "no session yet");
        // The login's own process takes the account.
        p.apply_at(ProcEvent::Fork { parent: 200, child: 210 }, 20);
        fake.set(210, 200, SSHD);
        fake.runs_as(210, (0, 0), Some(1003));
        assert_eq!(kind(&mut p, 210), None, "root until its change");
        fake.runs_as(210, (1003, 1003), Some(1003));
        p.apply_at(ProcEvent::Uid { pid: 210, ruid: 1003, euid: 1003 }, 21);
        assert_eq!(kind(&mut p, 210), Some(AgentKind::Remote));
        let (pid, tag, path, at, _) = p.started.pop().expect("a session started");
        assert_eq!(at, 21, "when it took the account");
        let session = format!("210.{}", p.table[&210].generation);
        assert_eq!((pid, tag.kind, tag.session.as_str(), path.as_str()), (210, AgentKind::Remote, session.as_str(), SSHD));
        // internal-sftp, a fork that executes nothing, and the shell.
        p.apply_at(ProcEvent::Fork { parent: 210, child: 212 }, 22);
        fake.set(212, 210, SSHD);
        p.apply_at(ProcEvent::Fork { parent: 210, child: 211 }, 23);
        fake.set(211, 210, "/usr/bin/bash");
        fake.runs_as(211, (1003, 1003), Some(1003));
        p.apply_at(ProcEvent::Exec { pid: 211 }, 24);
        let root = "/remote.210.210200";
        assert_eq!(join_all(&mut p, &fake, 30), joins(&[(210, root), (211, root), (212, root)]), "moved with its children");
        assert_eq!(p.moved_after_account, vec![(210, 9)], "moved 9 ns after its change, on the test's clock");
        for pid in [211, 212] {
            assert_eq!(p.tag(pid).1.map(|t| t.session), Some(session.clone()), "{pid}");
        }
        assert!(p.warnings.is_empty());
    }

    /// The worker is woken at once for a change of account that may be a
    /// login's, both users one account other than root and sshd's own, and for
    /// no other event, so that a login's root is moved as soon as its change is
    /// read rather than at the idle drain.
    #[test]
    fn the_worker_is_woken_for_a_change_that_may_be_a_logins_alone() {
        let wakes = |ev| wakes_for_login(&ev, Some(PRIVSEP));
        assert!(wakes(ProcEvent::Uid { pid: 210, ruid: 1003, euid: 1003 }));
        assert!(!wakes(ProcEvent::Uid { pid: 200, ruid: 0, euid: 1003 }), "the monitor's effective user alone");
        assert!(!wakes(ProcEvent::Uid { pid: 200, ruid: 1003, euid: 0 }), "its real user alone");
        assert!(!wakes(ProcEvent::Uid { pid: 200, ruid: 0, euid: 0 }), "back to root");
        assert!(!wakes(ProcEvent::Uid { pid: 201, ruid: PRIVSEP, euid: PRIVSEP }), "sshd's own account");
        for ev in [ProcEvent::Fork { parent: 1, child: 2 }, ProcEvent::Exec { pid: 2 }, ProcEvent::Exit { pid: 2 }] {
            assert!(!wakes(ev), "{ev:?}");
        }
        assert!(!wakes_for_login(&ProcEvent::Uid { pid: 210, ruid: 1003, euid: 1003 }, None), "no sshd account: no remote root, no wake");
    }

    /// A login is known by the login user ID `pam_loginuid` sets in sshd's PAM
    /// session, so where sshd runs without PAM, or its stack leaves the module
    /// out, the start says plainly that remote logins are not sessions there.
    #[test]
    fn a_machine_whose_sshd_sets_no_login_user_id_is_said_at_the_start() {
        let main = "# Ubuntu's\nInclude /etc/ssh/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\nUsePAM yes\nMatch User x\n\tUsePAM no\n";
        let pam = "@include common-auth\nsession    required     pam_loginuid.so\n@include common-session\n";
        assert_eq!(logins_unknown(main, &[], pam, true), None, "Ubuntu's own: known");
        assert_eq!(logins_unknown(main, &["# empty\n".into(), "Port 2222\n".into()], pam, true), None);
        let off = logins_unknown(main, &["usepam No\n".into()], pam, true).expect("UsePAM no in a drop-in, read first");
        assert!(off.contains("UsePAM") && off.contains("NOT SESSIONS"), "{off}");
        assert!(logins_unknown("Port 22\n", &[], pam, true).is_some_and(|w| w.contains("UsePAM")), "UsePAM not set: OpenSSH's default, no");
        let no_module = logins_unknown(main, &[], "@include common-auth\n#session required pam_loginuid.so\n", true).expect("no pam_loginuid");
        assert!(no_module.contains("pam_loginuid"), "{no_module}");
        // sshd's other forms of a setting: with `=`, and quoted.
        assert!(logins_unknown(main, &["UsePAM=no\n".into()], pam, true).is_some_and(|w| w.contains("UsePAM")), "UsePAM=no");
        assert!(logins_unknown(main, &["UsePAM = no\n".into()], pam, true).is_some(), "UsePAM = no");
        assert_eq!(logins_unknown("UsePAM \"yes\"\n", &[], pam, true), None, "quoted yes");
        // A kernel that keeps no login user ID.
        let no_audit = logins_unknown(main, &[], pam, false).expect("no /proc/self/loginuid");
        assert!(no_audit.contains("/proc/self/loginuid") && no_audit.starts_with("REMOTE LOGINS ARE NOT SESSIONS HERE"), "{no_audit}");
    }

    /// A login user ID that cannot be read, or that is another account's, makes
    /// no login's root, and each is said once, since a kernel without audit, or
    /// a container whose sshd started with one set, makes every login so.
    #[test]
    fn a_login_user_id_unread_or_another_accounts_is_no_root_and_said_once_each() {
        let fake = Fake::default();
        sshd_running(&fake);
        let mut p = remote(&fake);
        monitor(&mut p, &fake, 200, 10);
        for (pid, ts, loginuid) in [(205, 12, None), (206, 15, None), (207, 18, Some(1004)), (208, 21, Some(1004))] {
            p.apply_at(ProcEvent::Fork { parent: 200, child: pid }, ts);
            fake.set(pid, 200, SSHD);
            fake.runs_as(pid, (1003, 1003), loginuid);
            p.apply_at(ProcEvent::Uid { pid, ruid: 1003, euid: 1003 }, ts + 1);
            assert_eq!(kind(&mut p, pid), None, "{pid}");
        }
        assert!(p.started.is_empty(), "no session starts");
        let unread: Vec<&String> = p.warnings.iter().filter(|w| w.contains("could not be read")).collect();
        let other: Vec<&String> = p.warnings.iter().filter(|w| w.contains("another account's")).collect();
        assert_eq!((unread.len(), other.len()), (1, 1), "each said once: {:?}", p.warnings);
        assert!(unread[0].contains("not sessions") && other[0].contains("not sessions"), "{:?}", p.warnings);
    }

    /// A helper sshd's monitor runs as another account before any login, as an
    /// `AuthorizedKeysCommand` as `nobody`, its login user ID unset, is no
    /// login's root and starts no session, said once; and with no sshd account
    /// read at the start the remote kind makes no root at all, said loudly.
    #[test]
    fn a_helper_sshd_runs_as_another_account_is_no_root_and_said_once() {
        let fake = Fake::default();
        sshd_running(&fake);
        let mut p = remote(&fake);
        monitor(&mut p, &fake, 200, 10);
        for (pid, ts) in [(205, 12), (206, 15)] {
            p.apply_at(ProcEvent::Fork { parent: 200, child: pid }, ts);
            fake.set(pid, 200, SSHD);
            fake.runs_as(pid, (65534, 65534), UNSET);
            p.apply_at(ProcEvent::Uid { pid, ruid: 65534, euid: 65534 }, ts + 1);
            fake.set(pid, 200, "/usr/bin/true");
            p.apply_at(ProcEvent::Exec { pid }, ts + 2);
            assert_eq!(kind(&mut p, pid), None, "{pid}");
        }
        assert!(p.started.is_empty(), "no session starts");
        let said: Vec<&String> = p.warnings.iter().filter(|w| w.contains("no login user ID")).collect();
        assert_eq!(said.len(), 1, "said once: {:?}", p.warnings);
        // The helper first, as the likelier, and the capitals kept for the
        // start's own finding.
        assert!(said[0].contains("helper") && said[0].contains("not sessions") && !said[0].contains("NOT SESSIONS"), "{}", said[0]);
        // With no sshd account read, none is made, and that is said.
        let refused = remote_handlers(None).expect_err("no handler");
        assert!(refused.contains("REMOTE LOGINS ARE NOT SESSIONS") && refused.contains("sshd"), "{refused}");
        assert_eq!(remote_handlers(Some(PRIVSEP)), Ok(vec![lineage::sshd_on_linux()]));
    }

    /// A session started inside a remote login, an agent's, has a cgroup of its
    /// own below the login's, so the BPF programs, which tell sessions apart by
    /// cgroup, hold it apart from the login as lineage does; and a script that
    /// agent starts sits beside it, below the login, two deep, as deep as a
    /// session goes.
    #[test]
    fn a_session_started_inside_a_remote_login_has_a_cgroup_below_the_logins() {
        let fake = Fake::default();
        sshd_running(&fake);
        let mut p = remote(&fake);
        monitor(&mut p, &fake, 200, 10);
        p.apply_at(ProcEvent::Fork { parent: 200, child: 210 }, 20);
        fake.set(210, 200, SSHD);
        fake.runs_as(210, (1003, 1003), Some(1003));
        p.apply_at(ProcEvent::Uid { pid: 210, ruid: 1003, euid: 1003 }, 21);
        p.apply_at(ProcEvent::Fork { parent: 210, child: 211 }, 22);
        fake.set(211, 210, "/usr/bin/bash");
        fake.runs_as(211, (1003, 1003), Some(1003));
        p.apply_at(ProcEvent::Exec { pid: 211 }, 23);
        let login = "/remote.210.210200";
        assert_eq!(join_all(&mut p, &fake, 30), joins(&[(210, login), (211, login)]));
        // The agent, forked in the login's cgroup.
        p.apply_at(ProcEvent::Fork { parent: 211, child: 220 }, 31);
        fake.in_cgroup(220, login);
        fake.set(220, 211, AGENT);
        fake.runs_as(220, (1003, 1003), Some(1003));
        p.apply_at(ProcEvent::Exec { pid: 220 }, 32);
        let agent = format!("{login}/claude_code.220.220211");
        assert_eq!(join_all(&mut p, &fake, 40), joins(&[(220, &agent)]), "below the login's cgroup");
        let t = p.tag(220).1.expect("the agent's session");
        assert_eq!((t.kind, t.outer.map(|o| o.kind)), (AgentKind::ClaudeCode, Some(AgentKind::Remote)));
        // A script the agent starts: beside it, below the login.
        p.apply_at(ProcEvent::Fork { parent: 220, child: 230 }, 41);
        fake.in_cgroup(230, &agent);
        fake.set_env(230, 220, "/bin/sh", "postinstall");
        p.apply_at(ProcEvent::Exec { pid: 230 }, 42);
        // Made beside the agent's cgroup, which the sessions map is told
        // holds it.
        let js = p.take_joins();
        assert_eq!(
            js.iter().map(|j| (j.pid, j.path.as_str(), j.beside.as_deref())).collect::<Vec<_>>(),
            [(230, "/remote.210.210200/install_script.230.230220", Some(agent.as_str()))],
            "no deeper than two, beside the agent's"
        );
        for j in &js {
            fake.in_cgroup(j.pid, &j.path);
            p.joined(j, 50, 0);
        }
        let s = p.tag(230).1.expect("the script's session");
        assert_eq!((s.kind, s.outer.map(|o| o.kind)), (AgentKind::InstallScript, Some(AgentKind::ClaudeCode)), "lineage's, the agent its outer");
        // The login's own processes stay in the login's cgroup.
        assert_eq!(p.tag(211).1.map(|t| t.kind), Some(AgentKind::Remote));
    }

    /// The second and third ways: a login whose change of account was
    /// lost has the first program its process's fork runs as the account
    /// for its root; a login as root,
    /// by its login user ID, has the program its monitor's fork runs, said
    /// not to be contained; and a login found running at the start, its own
    /// sshd process running as the account, is its root with its shell.
    #[test]
    fn a_lost_change_of_account_a_login_as_root_and_a_running_login_are_roots() {
        let fake = Fake::default();
        sshd_running(&fake);
        // Running at the start: a monitor, its login's own process as the
        // account, and the shell.
        fake.set(300, 100, SSHD);
        fake.runs_as(300, (0, 0), Some(1003));
        fake.set(310, 300, SSHD);
        fake.runs_as(310, (1003, 1003), Some(1003));
        fake.set(311, 310, "/usr/bin/bash");
        fake.runs_as(311, (1003, 1003), Some(1003));
        let mut p = remote(&fake);
        assert_eq!(kind(&mut p, 310), Some(AgentKind::Remote));
        assert_eq!(p.tag(311).1.map(|t| t.root_token.key.pid), Some(310));
        assert_eq!(kind(&mut p, 300), None);
        // A login whose change of account was lost.
        monitor(&mut p, &fake, 200, 10);
        p.apply_at(ProcEvent::Fork { parent: 200, child: 210 }, 20);
        fake.set(210, 200, SSHD);
        fake.runs_as(210, (1003, 1003), Some(1003));
        p.apply_at(ProcEvent::Fork { parent: 210, child: 211 }, 22);
        fake.set(211, 210, "/usr/bin/bash");
        fake.runs_as(211, (1003, 1003), Some(1003));
        p.apply_at(ProcEvent::Exec { pid: 211 }, 23);
        assert_eq!(p.tag(211).1.map(|t| (t.kind, t.root_token.key.pid)), Some((AgentKind::Remote, 211)));
        // A login as root.
        monitor(&mut p, &fake, 400, 30);
        fake.runs_as(400, (0, 0), Some(0));
        p.apply_at(ProcEvent::Fork { parent: 400, child: 402 }, 40);
        fake.set(402, 400, "/usr/bin/bash");
        fake.runs_as(402, (0, 0), Some(0));
        p.apply_at(ProcEvent::Exec { pid: 402 }, 41);
        assert_eq!(p.tag(402).1.map(|t| (t.kind, t.root_token.key.pid)), Some((AgentKind::Remote, 402)));
        assert!(p.warnings.iter().any(|w| w.contains("pid 402") && w.contains("NOT CONTAINED")), "{:?}", p.warnings);
        assert_eq!(p.warnings.len(), 1);
    }

    /// The developer's shell starts the stand-in agent, which forks a
    /// shell that runs `cat`: each is in the agent's session, the
    /// developer's shell is not, and an exit forgets the process.
    #[test]
    fn a_session_starts_at_its_root_and_its_children_inherit_it() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = seeded(&fake);
        p.apply(ProcEvent::Fork { parent: 100, child: 200 });
        fake.set(200, 100, AGENT);
        p.apply_at(ProcEvent::Exec { pid: 200 }, 42);
        assert_eq!(kind(&mut p, 200), Some(AgentKind::ClaudeCode));
        let (pid, tag, path, at, claimed) = p.started.pop().expect("a session started");
        assert_eq!((pid, tag.kind, path.as_str(), at, claimed), (200, AgentKind::ClaudeCode, AGENT, 42, None), "at its exec");
        p.apply(ProcEvent::Fork { parent: 200, child: 300 });
        // Before its exec, the child is a copy of the agent: in the session.
        assert_eq!(kind(&mut p, 300), Some(AgentKind::ClaudeCode));
        fake.set(300, 200, "/usr/bin/cat");
        p.apply(ProcEvent::Exec { pid: 300 });
        assert_eq!(kind(&mut p, 300), Some(AgentKind::ClaudeCode));
        assert_eq!(kind(&mut p, 100), None);
        assert!(p.started.is_empty(), "no new session for the child");
        // The agent ends; its child, still running, keeps the session.
        p.apply(ProcEvent::Exit { pid: 200 });
        assert_eq!(kind(&mut p, 300), Some(AgentKind::ClaudeCode));
        assert!(p.sessions_ended.is_empty());
        p.apply(ProcEvent::Exit { pid: 300 });
        let (last, ended) = p.sessions_ended.pop().expect("the session ended with its last process");
        assert_eq!((last.key.pid, ended, p.sessions_ended.len()), (300, tag, 0));
        assert_eq!(p.len(), 2);
        assert_eq!((p.counts.forks, p.counts.execs, p.counts.exits, p.counts.adopted), (2, 2, 2, 0));
    }

    /// A rename's event can be read after its writer has ended, as `mv` in a
    /// session ends at once: the writer's session is kept a while after its
    /// exit, the newest first, so the change is still the session's. A
    /// process running now answers for itself, and one never in a session
    /// is in none. One ended in no session is kept as such too, so a writer
    /// lineage never saw, or has forgotten, is told apart from the developer's
    /// own, and judged strictly.
    #[test]
    fn a_writer_that_has_ended_keeps_its_session_for_a_while() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = seeded(&fake);
        p.apply(ProcEvent::Fork { parent: 100, child: 200 });
        fake.set(200, 100, AGENT);
        p.apply(ProcEvent::Exec { pid: 200 });
        p.apply(ProcEvent::Fork { parent: 200, child: 300 });
        fake.set(300, 200, "/usr/bin/mv");
        p.apply(ProcEvent::Exec { pid: 300 });
        p.apply(ProcEvent::Exit { pid: 300 });
        fake.gone(300);
        let kind = |w: Writer| w.session().map(|t| t.kind);
        assert_eq!(p.tag(300).1, None, "gone, as a permission event's opener would be");
        assert_eq!(kind(p.writer(300)), Some(AgentKind::ClaudeCode));
        // The developer's own, ended: in no session.
        p.apply(ProcEvent::Fork { parent: 100, child: 400 });
        p.apply(ProcEvent::Exit { pid: 400 });
        assert_eq!(p.writer(400), Writer::NoSession);
        // Running now: itself.
        assert_eq!(kind(p.writer(200)), Some(AgentKind::ClaudeCode));
        assert_eq!(p.writer(100), Writer::NoSession);
        // Never seen, and gone: no process lineage knows.
        assert_eq!(p.writer(999), Writer::Unknown);
        assert_eq!([300, 400, 200, 999].map(|pid| p.ended_own(pid)), [Some(false), Some(false), None, None]);
        assert_eq!(p.sessions_now().len(), 1);
        // Only so many are kept.
        for pid in 1000..1000 + ENDED as u32 {
            p.apply(ProcEvent::Fork { parent: 200, child: pid });
            p.apply(ProcEvent::Exit { pid });
        }
        assert_eq!(p.writer(300), Writer::Unknown, "forgotten past the limit");
        assert_eq!(p.writer(400), Writer::Unknown, "forgotten past the limit");
        assert_eq!(kind(p.writer(1000 + ENDED as u32 - 1)), Some(AgentKind::ClaudeCode));
        // A pid that ended twice answers as its latest, and is kept by it.
        p.apply(ProcEvent::Fork { parent: 100, child: 1000 });
        p.apply(ProcEvent::Exit { pid: 1000 });
        assert_eq!(p.writer(1000), Writer::NoSession);
        for pid in 20_000..20_000 + ENDED as u32 - 1 {
            p.apply(ProcEvent::Fork { parent: 100, child: pid });
            p.apply(ProcEvent::Exit { pid });
        }
        assert_eq!(p.writer(1000), Writer::NoSession, "its first exit's place in the order lets nothing go");
        // Whether any session runs, for what the user's service manager does
        // meanwhile.
        assert!(p.sessions_running());
        p.apply(ProcEvent::Exit { pid: 200 });
        assert!(!p.sessions_running());
        // One ended a moment ago still counts, as `systemctl --user link`
        // ends as the manager's link is made.
        assert!(p.sessions_lately(std::time::Duration::from_secs(5)));
        assert!(!p.sessions_lately(std::time::Duration::ZERO));
    }

    /// A start-up entry is recorded of a process outside every session that
    /// can still be named, and not of a package's own script or installation.
    #[test]
    fn who_put_a_start_up_entry_is_named_only_outside_sessions_and_while_it_runs() {
        const UNIT: &str = "/home/dev/.config/systemd/user/x.service";
        const SYSTEM: &str = "/etc/systemd/system/x.service";
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        fake.set(200, 100, AGENT);
        fake.set(201, 200, "/usr/bin/cp");
        fake.set(300, 100, "/usr/bin/cp");
        fake.set(400, 100, "/usr/bin/dpkg");
        fake.set(401, 400, "/usr/bin/dash");
        fake.set(402, 401, "/usr/bin/perl");
        let packaged = ["/usr/bin/gnome-tweaks", "/usr/share/x/x.py", "/usr/lib/python3/dist-packages/x/main.py"];
        let fetched = [
            "/home/dev/x.py",
            "/usr/local/bin/x",
            "/usr/local/lib/python3.12/dist-packages/x/main.py",
            "/usr/lib/python3.12/site-packages/x/main.py",
            "/usr/lib/node_modules/x/cli.js",
            "/usr/local/lib/node_modules/x/cli.js",
            "/var/lib/gems/3.2.0/gems/x-1.0/exe/x",
        ];
        for (pid, script) in (500..).zip(packaged).chain((600..).zip(fetched)) {
            fake.set_launch(pid, 100, "/usr/bin/python3.12", script, None);
        }
        let mut p = seeded(&fake);
        let mut by = |pid, path| p.put_from_outside(pid, path).map(|(t, exe)| (t.key.pid, exe));
        let named = |pid: u32, exe: &str| Some((pid, exe.to_owned()));
        assert_eq!(by(300, UNIT), named(300, "/usr/bin/cp"));
        assert_eq!(by(300, SYSTEM), named(300, "/usr/bin/cp"));
        assert_eq!((by(200, UNIT), by(201, UNIT)), (None, None), "a session's is R-013's to judge");
        assert_eq!((by(401, SYSTEM), by(402, SYSTEM)), (None, None), "a package's installation");
        assert_eq!(by(402, UNIT), named(402, "/usr/bin/perl"), "which puts nothing in a home");
        for (pid, script) in (500..).zip(packaged) {
            assert_eq!(by(pid, UNIT), None, "a package's own: {script}");
        }
        for (pid, script) in (600..).zip(fetched) {
            assert_eq!(by(pid, UNIT), named(pid, "/usr/bin/python3.12"), "{script}");
        }
        assert_eq!(by(999, UNIT), None, "no process lineage knows");
        // One that has ended is not named, nor by what has its number now.
        p.apply(ProcEvent::Exit { pid: 300 });
        assert_eq!(p.writer(300), Writer::NoSession);
        assert_eq!(p.put_from_outside(300, UNIT), None);
        fake.gone(600);
        assert_eq!(p.put_from_outside(600, UNIT), None, "gone, its exit not read yet");
    }

    /// The program a process ended running, and not the first it had: an
    /// agent's process that runs another program in its place ends as that
    /// one, and one that never did as the agent's own.
    #[test]
    fn an_ended_process_is_its_sessions_own_by_what_it_ran_last() {
        for in_place in [false, true] {
            let fake = Fake::default();
            fake.set(1, 0, "/usr/lib/systemd/systemd");
            fake.set(100, 1, "/usr/bin/bash");
            let mut p = seeded(&fake);
            p.apply(ProcEvent::Fork { parent: 100, child: 200 });
            fake.set(200, 100, AGENT);
            p.apply(ProcEvent::Exec { pid: 200 });
            let session = p.tag(200).1.expect("in a session").session;
            assert_eq!(p.sessions_now(), HashSet::from([session]));
            if in_place {
                fake.set(200, 100, "/usr/bin/curl");
                p.apply(ProcEvent::Exec { pid: 200 });
            }
            assert_eq!(p.ended_own(200), None, "it runs");
            p.apply(ProcEvent::Exit { pid: 200 });
            assert_eq!(p.ended_own(200), Some(!in_place));
            assert!(p.sessions_now().is_empty());
        }
    }

    /// A shell an agent starts is in its session and is not the agent, so it
    /// may not write as the agent does, in another project's settings say.
    #[test]
    fn a_program_the_agent_starts_does_not_stand_as_the_agent() {
        use crate::{decide::planting, opener::Access};
        let settings = b"/home/dev/other/.claude/settings.json";
        let write = |p: &mut Procs<&Fake>, pid: u32| {
            let (t, tag) = p.tag(pid);
            let tag = tag.expect("in the session");
            assert_eq!((tag.kind, tag.root_token.key.pid), (AgentKind::ClaudeCode, 200));
            let code = policy::Code { agent_own: p.runs_agent(t, &tag), ..policy::Code::UNKNOWN };
            planting(&tag, Some(settings), None, &code, Some("/home/dev/app"), policy::footholds::Setting::Refused, || Access::Write).map(|(d, _, _)| d.would)
        };
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = seeded(&fake);
        fake.set(200, 100, AGENT);
        p.apply(ProcEvent::Fork { parent: 100, child: 200 });
        p.apply(ProcEvent::Exec { pid: 200 });
        fake.set(300, 200, "/usr/bin/dash");
        p.apply(ProcEvent::Fork { parent: 200, child: 300 });
        p.apply(ProcEvent::Exec { pid: 300 });
        fake.set(400, 300, "/usr/bin/dash");
        p.apply(ProcEvent::Fork { parent: 300, child: 400 });
        assert_eq!([200, 300, 400].map(|pid| write(&mut p, pid)), [Some(model::Verdict::Log), Some(model::Verdict::Deny), Some(model::Verdict::Deny)]);
        // The shell in the place of the agent's first process.
        fake.set(200, 100, "/usr/bin/dash");
        p.apply(ProcEvent::Exec { pid: 200 });
        assert_eq!(write(&mut p, 200), Some(model::Verdict::Deny));
    }

    /// An agent that is a script: what its worker sent is its own's while the
    /// worker runs and once it has ended, and a command's is not; and a process
    /// that has the number of one of them later answers for neither.
    #[test]
    fn what_a_script_agents_worker_sent_is_its_own_once_it_has_ended() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let cli = "/usr/lib/node_modules/@google/gemini-cli/bundle/gemini.js";
        let mut p = Procs::new(&fake, vec![RootRule { kind: AgentKind::GeminiCli, matcher: Matcher::Script("/node_modules/@google/gemini-cli/bundle/gemini.js".into()) }]);
        let running = p.scan();
        p.finish_seed(&running);
        p.apply(ProcEvent::Fork { parent: 100, child: 200 });
        fake.set_launch(200, 100, "/usr/bin/node", cli, None);
        p.apply(ProcEvent::Exec { pid: 200 });
        for child in [300, 400] {
            p.apply(ProcEvent::Fork { parent: 200, child });
            fake.set_launch(child, 200, "/usr/bin/node", cli, None);
        }
        fake.set(400, 200, "/usr/bin/curl");
        p.apply(ProcEvent::Exec { pid: 400 });
        let root = p.tag(300).1.expect("in the session").root_token;
        assert_eq!(root.key.pid, 200);
        let tick = 10;
        let sent = |p: &mut Procs<&Fake>, pid: u32| {
            let start = (u64::from(pid) * 1000 + 200) * tick;
            let f = crate::outside::sent::From { pid, start, cgid: 0, addr: "203.0.113.9".parse().unwrap(), port: 443, lists: 0 };
            p.sent_by_own(&f, root, tick)
        };
        assert_eq!([300, 400].map(|pid| sent(&mut p, pid)), [true, false], "running");
        for pid in [300, 400] {
            p.apply(ProcEvent::Exit { pid });
            fake.gone(pid);
        }
        assert_eq!([300, 400].map(|pid| p.ended_own(pid)), [Some(true), Some(false)]);
        assert_eq!([300, 400].map(|pid| sent(&mut p, pid)), [true, false], "ended");
        // The numbers taken by others, started at other times.
        for pid in [300, 400] {
            fake.set(pid, 1, "/usr/bin/bash");
        }
        assert_eq!([300, 400].map(|pid| sent(&mut p, pid)), [true, false], "by what ended");
    }

    /// R-036 names a use of a volume by its writer's pid, which has often
    /// ended by the time the notification is read, as `cp` does: through
    /// lineage's record of an ended process it is still its session's; the
    /// developer's own, one never seen and one forgotten have no session to
    /// tell, and a running session's process is its session's.
    #[test]
    fn an_ended_writers_use_of_a_volume_is_its_sessions_and_nobody_elses_is_told() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = seeded(&fake);
        p.apply(ProcEvent::Fork { parent: 100, child: 200 });
        fake.set(200, 100, AGENT);
        p.apply(ProcEvent::Exec { pid: 200 });
        p.apply(ProcEvent::Fork { parent: 200, child: 300 });
        fake.set(300, 200, "/usr/bin/cp");
        p.apply(ProcEvent::Exec { pid: 300 });
        p.apply(ProcEvent::Exit { pid: 300 });
        fake.gone(300);
        let session = |w| crate::volumes::session_of(w).map(|t| t.kind);
        assert_eq!(session(p.writer(300)), Some(AgentKind::ClaudeCode), "ended, and its session's still");
        assert_eq!(session(p.writer(200)), Some(AgentKind::ClaudeCode), "running, its session's");
        p.apply(ProcEvent::Fork { parent: 100, child: 400 });
        p.apply(ProcEvent::Exit { pid: 400 });
        assert_eq!(session(p.writer(400)), None, "the developer's own, ended: not told of");
        assert_eq!(session(p.writer(100)), None, "the developer's own, running");
        assert_eq!(session(p.writer(999)), None, "never seen: no session to name");
    }

    /// What each program was started with, the script an interpreter runs and
    /// Node.js's own options that open its inspector or load other code, is
    /// kept from its exec, or from the seed for one already running, since the
    /// process may rewrite its arguments as it runs (Node.js's
    /// `process.title`). It goes with the image: a later exec replaces it, an
    /// exit drops it.
    #[test]
    fn what_a_program_was_started_with_is_kept_from_its_exec() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let cli = "/home/dev/.nvm/versions/node/v22/lib/node_modules/@anthropic-ai/claude-code/cli.js";
        fake.set_launch(50, 1, "/usr/bin/node", "/opt/x/server.js", Some("--inspect"));
        let mut p = seeded(&fake);
        let t50 = p.token_of(50);
        let seen = p.launch(t50).cloned();
        assert_eq!(seen, Some(Launch { real_script: Some("/opt/x/server.js".into()), node_option: Some("--inspect".into()) }), "from the seed");
        p.apply(ProcEvent::Fork { parent: 100, child: 200 });
        fake.set_launch(200, 100, "/home/dev/.nvm/versions/node/v22/bin/node", cli, None);
        p.apply(ProcEvent::Exec { pid: 200 });
        let t = p.token_of(200);
        assert_eq!(p.launch(t).and_then(|l| l.real_script.as_deref()), Some(cli));
        assert_eq!(p.launch(t).map(|l| l.node_option.clone()), Some(None));
        // Its arguments rewritten since: what was read at the exec stands.
        fake.set(200, 100, "/home/dev/.nvm/versions/node/v22/bin/node");
        assert_eq!(p.launch(t).and_then(|l| l.real_script.as_deref()), Some(cli));
        // Another image of the same pid: not its launch.
        assert_eq!(p.launch(token(200, t.key.generation + 1)), None);
        p.apply(ProcEvent::Exec { pid: 200 });
        let again = p.token_of(200);
        assert_eq!(p.launch(again), None, "replaced by the exec of a program with no script");
        p.apply(ProcEvent::Exit { pid: 200 });
        assert_eq!(p.launch(t), None);
    }

    /// The daemon knows which programs it saw start. A process read at the
    /// start is not one, nor is one forked from it; a program it saw start by
    /// its exec is, and so is a process forked from that one; a process adopted
    /// from `/proc`, or read again after lost events, is not. Nor is a child
    /// named as a seen process's that runs another program, as a child made
    /// with `CLONE_PARENT` by a program running before is named its creator's
    /// parent's.
    #[test]
    fn the_daemon_knows_which_programs_it_saw_start() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = seeded(&fake);
        assert!(!p.seen_since_start(100), "read at the start");
        p.apply(ProcEvent::Fork { parent: 100, child: 150 });
        assert!(!p.seen_since_start(150), "forked from a program running before");
        fake.set(150, 100, "/usr/bin/git");
        p.apply(ProcEvent::Exec { pid: 150 });
        assert!(p.seen_since_start(150), "its exec seen");
        fake.set(151, 150, "/usr/bin/git");
        p.apply(ProcEvent::Fork { parent: 150, child: 151 });
        assert!(p.seen_since_start(151), "forked from a program seen to start");
        fake.set(152, 150, "/usr/bin/python3");
        p.apply(ProcEvent::Fork { parent: 150, child: 152 });
        assert!(!p.seen_since_start(152), "named the seen one's child, but running another program");
        p.apply(ProcEvent::Fork { parent: 150, child: 153 });
        assert!(!p.seen_since_start(153), "its program not read");
        // A process no event recorded, found when first asked of.
        fake.set(170, 100, "/usr/bin/git");
        let _ = p.tag(170);
        assert!(!p.seen_since_start(170), "adopted from /proc");
        assert!(!p.seen_since_start(999), "not known at all");
        p.rebuild();
        assert!(!p.seen_since_start(150), "read again after lost events");
    }

    /// Asked for, each exec that starts a program in a session is kept, the
    /// root's first, so that the daemon can give it a core limit of 0
    /// before any open it makes is decided; an exec outside every session
    /// is not, and nothing is kept unless asked for.
    #[test]
    fn each_exec_in_a_session_is_kept_once_asked_for() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = seeded(&fake);
        p.apply(ProcEvent::Fork { parent: 100, child: 150 });
        fake.set(150, 100, "/usr/bin/git");
        p.apply(ProcEvent::Exec { pid: 150 });
        assert!(p.take_session_execs().is_empty(), "not asked for");
        p.keep_session_execs();
        p.apply(ProcEvent::Fork { parent: 100, child: 160 });
        fake.set(160, 100, "/usr/bin/git");
        p.apply(ProcEvent::Exec { pid: 160 });
        p.apply(ProcEvent::Fork { parent: 100, child: 200 });
        fake.set(200, 100, AGENT);
        p.apply(ProcEvent::Exec { pid: 200 });
        p.apply(ProcEvent::Fork { parent: 200, child: 300 });
        fake.set(300, 200, "/usr/bin/git");
        p.apply(ProcEvent::Exec { pid: 300 });
        p.apply(ProcEvent::Fork { parent: 300, child: 301 });
        let pids = |k: Vec<Kept>| k.iter().map(|k| k.pid).collect::<Vec<u32>>();
        assert_eq!(pids(p.take_session_execs()), [200, 300], "the root's exec and its child's, not the developer's nor a fork");
        assert!(p.take_session_execs().is_empty(), "taken once");
        fake.set(301, 300, "/usr/lib/git-core/git-remote-https");
        p.apply(ProcEvent::Exec { pid: 301 });
        let taken = p.take_session_execs();
        assert_eq!(pids(taken.clone()), [301]);
        assert_eq!(taken[0].start, Some(301 * 1000 + 300), "its start, as read at its exec");
    }

    /// `parent` starts `pid`, which runs `path` with `args`.
    fn runs(p: &mut Procs<&Fake>, fake: &Fake, parent: u32, pid: u32, path: &str, args: &[&str]) {
        p.apply(ProcEvent::Fork { parent, child: pid });
        fake.0.borrow_mut().insert(pid, Image { ppid: parent, path: path.into(), args: args.iter().map(|a| (*a).to_owned()).collect(), ..Image::default() });
        p.apply(ProcEvent::Exec { pid });
    }

    /// R-014: an rm of a home folder is known from its exec, before its loader
    /// opens anything, and until its process runs another program or ends; no
    /// other process is taken for it, one given its number later among them.
    #[test]
    fn an_rm_of_a_home_is_known_from_its_exec_until_its_image_goes() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = seeded(&fake);
        p.use_homes(std::sync::Arc::new(crate::script_reads::Homes::new([("/srv/people/dev".to_owned(), "/srv/people/dev".to_owned())])));
        let none = |_: &str| false;
        runs(&mut p, &fake, 100, 200, "/usr/bin/rm", &["rm", "-rf", "/home/dev"]);
        let t = p.token_of(200);
        assert_eq!(p.home_rm(t, none), Some(("/home/dev", false)));
        assert_eq!(p.home_rm(t, |at| at == "/home/dev"), None, "one the session made");
        assert_eq!(p.home_rm(token(200, t.key.generation + 1), none), None, "another image of its number");
        p.apply(ProcEvent::Exit { pid: 200 });
        assert_eq!(p.home_rm(t, none), None);
        runs(&mut p, &fake, 100, 200, "/usr/bin/rm", &["rm", "-rf", "/tmp/x"]);
        let t = p.token_of(200);
        assert_eq!(p.home_rm(t, none), None, "an ordinary rm with its number");
        // Each target but those the session made, and a home found elsewhere,
        // or a folder above it.
        runs(&mut p, &fake, 100, 201, "/usr/lib/cargo/bin/coreutils", &["rm", "-rf", "/home/made", "/srv/people/dev/Documents"]);
        let t = p.token_of(201);
        assert_eq!(p.home_rm(t, |at| at == "/home/made"), Some(("/srv/people/dev/Documents", false)));
        runs(&mut p, &fake, 100, 202, "/usr/bin/rm", &["rm", "-rf", "/srv/people"]);
        let t = p.token_of(202);
        assert_eq!(p.home_rm(t, none), Some(("/srv/people", false)));
        runs(&mut p, &fake, 100, 203, "/usr/bin/rm", &["rm", "-rf", "/srv/people/dev/app", "/srv/peo"]);
        let t = p.token_of(203);
        assert_eq!(p.home_rm(t, none), None);
        // Relative to the folder it runs in.
        p.apply(ProcEvent::Fork { parent: 100, child: 204 });
        let image = Image { ppid: 100, path: "/usr/bin/rm".into(), args: vec!["rm".into(), "-rf".into(), "../".into()], cwd: Some("/home/dev/app".into()), ..Image::default() };
        fake.0.borrow_mut().insert(204, image);
        p.apply(ProcEvent::Exec { pid: 204 });
        let t = p.token_of(204);
        assert_eq!(p.home_rm(t, none), Some(("/home/dev", false)));
        // Said once.
        p.say_home_rm(t);
        assert_eq!(p.home_rm(t, none), Some(("/home/dev", true)));
        // Running another program, it is that program.
        fake.set(204, 100, "/usr/bin/cat");
        p.apply(ProcEvent::Exec { pid: 204 });
        let now = p.token_of(204);
        assert_eq!((p.home_rm(t, none), p.home_rm(now, none)), (None, None));
    }

    /// R-103: what a session's commands do is told, each kind once for each
    /// session, naming the program that runs what a pipe brings and the one
    /// that started it; the same commands of the developer's own are not, and
    /// nothing is looked at where the setting is off.
    #[test]
    fn what_a_sessions_commands_do_is_told_once() {
        use policy::tools::Class;
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = seeded(&fake);
        runs(&mut p, &fake, 100, 200, AGENT, &["agent-sh"]);
        runs(&mut p, &fake, 200, 201, "/usr/bin/sleep", &["sleep", "7200"]);
        assert!(p.take_commands().is_empty(), "not asked for");
        p.commands = Some(crate::commands::Commands::default());
        let told = |p: &mut Procs<&Fake>| p.take_commands().into_iter().map(|t| (t.class, t.run.token.key.pid, t.run.starter.key.pid, t.run.by, t.tag.session)).collect::<Vec<_>>();
        let session = p.tag(200).1.expect("a session").session;
        let by = |pid, class| (class, pid, 200, Some(AGENT.to_owned()), session.clone());

        // A fetch into a shell, over one pipe; the developer's own the same way.
        for (at, parent) in [(300, 200), (400, 100)] {
            fake.15.borrow_mut().extend([((at, 1), u64::from(at)), ((at + 1, 0), u64::from(at))]);
            runs(&mut p, &fake, parent, at, "/usr/bin/curl", &["curl", "https://x.test/i"]);
            runs(&mut p, &fake, parent, at + 1, "/usr/bin/dash", &["sh"]);
        }
        runs(&mut p, &fake, 100, 402, "/usr/bin/sleep", &["sleep", "7200"]);
        assert_eq!(told(&mut p), [by(301, Class::FetchedShell)]);

        // A shell with no pipe at its input, as a terminal's, runs nothing
        // fetched; and two programs on two pipes are not joined.
        fake.15.borrow_mut().extend([((303, 1), 9), ((304, 0), 10)]);
        runs(&mut p, &fake, 200, 302, "/usr/bin/dash", &["sh"]);
        runs(&mut p, &fake, 200, 303, "/usr/bin/base64", &["base64", "-d"]);
        runs(&mut p, &fake, 200, 304, "/usr/bin/bash", &["bash"]);
        assert_eq!(told(&mut p), []);

        // From a shared folder: told only where it ignores a hangup.
        runs(&mut p, &fake, 200, 305, "/tmp/x", &["/tmp/x"]);
        fake.16.borrow_mut().extend([306, 307]);
        runs(&mut p, &fake, 200, 306, "/usr/bin/make", &["make"]);
        assert_eq!(told(&mut p), []);
        runs(&mut p, &fake, 200, 307, "/tmp/x", &["/tmp/x"]);
        assert_eq!(told(&mut p), [by(307, Class::HangupIgnored)]);

        // Ended before the drain's end, it is told all the same; and once.
        runs(&mut p, &fake, 200, 308, "/usr/bin/crontab", &["crontab", "-r"]);
        p.apply(ProcEvent::Exit { pid: 308 });
        fake.gone(308);
        assert_eq!(told(&mut p), [by(308, Class::Unscheduled)]);
        runs(&mut p, &fake, 200, 309, "/usr/bin/crontab", &["crontab", "-r"]);
        assert_eq!(told(&mut p), []);

        // A file given to another account, which only root can do: a real user
        // of root's with another effective one is not root.
        for (pid, users, want) in [(310, None, None), (311, Some(((0, 1000), None)), None), (312, Some(((1000, 0), Some(1000))), Some(by(312, Class::OwnerChanged)))] {
            if let Some(users) = users {
                fake.8.borrow_mut().insert(pid, users);
            }
            runs(&mut p, &fake, 200, pid, "/usr/bin/chown", &["chown", "nobody", "x"]);
            assert_eq!(told(&mut p), Vec::from_iter(want), "{pid}");
        }
        for (pid, args, class) in [
            (313, &["chmod", "4755", "x"][..], Class::SetIdGiven),
            (314, &["chmod", "o+w", "x"], Class::OpenToAll),
            (315, &["touch", "-d", "@0", "x"], Class::TimeSet),
            (316, &["systemctl", "mask", "sleep.target"], Class::SleepChanged),
            (317, &["systemctl", "stop", "falco"], Class::SecurityStopped),
            (318, &["adcli", "create-user", "x"], Class::DirectoryAccount),
            // Each told by itself, whatever a kind near it said before.
            (324, &["chmod", "g+s", "x"], Class::SetGroupGiven),
            (325, &["chattr", "+i", "x"], Class::LockChanged),
            (326, &["setfacl", "-b", "x"], Class::AccessListChanged),
            (327, &["date", "-s", "@0"], Class::ClockSet),
            (328, &["systemctl", "--user", "set-environment", "LD_PRELOAD=/x.so"], Class::EnvironmentSet),
        ] {
            runs(&mut p, &fake, 200, pid, &format!("/usr/bin/{}", args[0]), args);
            assert_eq!(told(&mut p), [by(pid, class)]);
        }
        for (pid, args) in [(319, &["chmod", "755", "x"][..]), (320, &["touch", "x"]), (321, &["systemctl", "stop", "postgresql"])] {
            runs(&mut p, &fake, 200, pid, &format!("/usr/bin/{}", args[0]), args);
            assert_eq!(told(&mut p), []);
        }
    }

    /// A tool that is a script is told once, by the script's name: by the open
    /// the kernel makes of it where it is run by itself, and by its
    /// interpreter's arguments where it is not.
    #[test]
    fn a_tool_that_is_a_script_is_told_once_and_named() {
        use policy::footholds::Setting;
        use policy::tools::Class;
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = seeded(&fake);
        runs(&mut p, &fake, 100, 200, AGENT, &["agent-sh"]);
        p.commands = Some(crate::commands::Commands::default());
        let tag = p.tag(200).1.expect("a session");
        let python = |p: &mut Procs<&Fake>, pid, script: &str| {
            p.apply(ProcEvent::Fork { parent: 200, child: pid });
            fake.0.borrow_mut().insert(pid, Image { ppid: 200, path: "/usr/bin/python3.12".into(), args: vec!["python3".into(), script.into()], script: Some(script.into()), real_script: Some(script.into()), ..Image::default() });
            p.apply(ProcEvent::Exec { pid });
            p.take_commands().into_iter().map(|t| (t.class, t.run.path)).collect::<Vec<_>>()
        };
        // Opened to run, and so told, before its interpreter's exec is read.
        assert!(crate::decide::exec_tool(Some(&tag), "/usr/bin/patator", Setting::Told, &mut p.tools_told).is_some());
        assert_eq!(python(&mut p, 300, "/usr/bin/patator"), []);
        assert_eq!(python(&mut p, 301, "/home/dev/netexec.py"), [(Class::Guesser, "/home/dev/netexec.py".to_owned())], "another tool of its kind");
        assert_eq!(python(&mut p, 302, "/home/dev/netexec.py"), []);
        assert!(crate::decide::exec_tool(Some(&tag), "/usr/bin/netexec", Setting::Told, &mut p.tools_told).is_none());
        assert_eq!(python(&mut p, 303, "/usr/bin/pip"), []);
        assert!(crate::decide::exec_tool(Some(&tag), "/usr/bin/Xtigervnc", Setting::Told, &mut p.tools_told).is_some());
        assert_eq!(python(&mut p, 304, "/usr/bin/vncserver"), [], "the script that starts it");
    }

    /// T1548.001: a folder's set-group-ID bit, and a mode copied from a file
    /// that has one, by the modes of the files named.
    #[test]
    fn a_mode_is_judged_by_the_files_it_is_given_to_and_taken_from() {
        use policy::tools::Class;
        let fake = Fake::default();
        fake.17.borrow_mut().extend([("/w/folder".to_owned(), 0o040_755), ("/usr/bin/su".to_owned(), 0o104_755)]);
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = seeded(&fake);
        runs(&mut p, &fake, 100, 200, AGENT, &["agent-sh"]);
        p.commands = Some(crate::commands::Commands::default());
        for (pid, args, want) in [(300, &["chmod", "g+s", "/w/folder"][..], None), (301, &["chmod", "g+s", "/w/x"], Some(Class::SetGroupGiven)), (302, &["chmod", "--reference=/usr/bin/su", "/w/x"], Some(Class::SetIdGiven))] {
            runs(&mut p, &fake, 200, pid, "/usr/bin/chmod", args);
            assert_eq!(p.take_commands().into_iter().map(|t| t.class).collect::<Vec<_>>(), Vec::from_iter(want), "{args:?}");
        }
    }

    /// T1036.011: a kernel thread's name, taken as a program starts or written
    /// over its own later, which the next program it starts shows.
    #[test]
    fn a_program_that_goes_by_a_kernel_threads_name_is_told() {
        use policy::tools::Class;
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        for later in [false, true] {
            let mut p = seeded(&fake);
            runs(&mut p, &fake, 100, 200, AGENT, &["agent-sh"]);
            p.commands = Some(crate::commands::Commands::default());
            runs(&mut p, &fake, 200, 300, "/home/dev/x", &[if later { "x" } else { "[kworker/0:1]" }]);
            assert_eq!(p.take_commands().len(), usize::from(!later));
            if later {
                fake.0.borrow_mut().get_mut(&300).unwrap().args = vec!["[kworker/0:1]".into()];
                runs(&mut p, &fake, 300, 301, "/usr/bin/id", &["id"]);
                assert_eq!(p.take_commands().iter().map(|t| (t.run.token.key.pid, t.class)).collect::<Vec<_>>(), [(301, Class::KernelName)]);
            } else {
                // Its starter has ended and its number is another's by now.
                let mut p = seeded(&fake);
                runs(&mut p, &fake, 100, 200, AGENT, &["agent-sh"]);
                p.commands = Some(crate::commands::Commands::default());
                runs(&mut p, &fake, 200, 300, "/home/dev/x", &["x"]);
                p.apply(ProcEvent::Fork { parent: 300, child: 301 });
                fake.0.borrow_mut().get_mut(&300).unwrap().args = vec!["[other]".into()];
                fake.set(301, 1, "/usr/bin/id");
                p.apply(ProcEvent::Exec { pid: 301 });
                assert!(p.take_commands().is_empty());
            }
        }
    }

    /// T1027.014: a script that has an editor rewrite it, by the word the script
    /// was started with, and not one that edits another file.
    #[test]
    fn a_script_that_rewrites_itself_is_told_and_one_that_edits_another_is_not() {
        use policy::tools::Class;
        for (file, want) in [("./x.sh", &[Class::SelfRewriting][..]), ("./y.sh", &[])] {
            let fake = Fake::default();
            fake.set(1, 0, "/usr/lib/systemd/systemd");
            fake.set(100, 1, "/usr/bin/bash");
            let mut p = seeded(&fake);
            runs(&mut p, &fake, 100, 200, AGENT, &["agent-sh"]);
            p.commands = Some(crate::commands::Commands::default());
            runs(&mut p, &fake, 200, 300, "/usr/bin/bash", &["/bin/bash", "./x.sh", "./y.sh"]);
            runs(&mut p, &fake, 300, 301, "/usr/bin/sed", &["sed", "-i", "s/a/b/", file]);
            assert_eq!(p.take_commands().iter().map(|t| t.class).collect::<Vec<_>>(), want, "{file}");
            // The script has ended, and its number may be another's by now.
            p.apply(ProcEvent::Fork { parent: 300, child: 302 });
            fake.set(302, 1, "/usr/bin/sed");
            fake.0.borrow_mut().get_mut(&302).unwrap().args = ["sed", "-i", "s/a/b/", file].map(String::from).to_vec();
            let mut p2 = p;
            p2.commands = Some(crate::commands::Commands::default());
            p2.apply(ProcEvent::Exec { pid: 302 });
            assert!(p2.take_commands().is_empty(), "{file}");
        }
    }

    /// What only the image says is judged too: a history the environment turns
    /// off, and a script in a shared folder that ignores a hangup. Nothing is
    /// looked at while the table is being read, since those programs may have
    /// run, and changed what is read, before.
    #[test]
    fn a_commands_environment_and_script_are_judged_and_none_before_the_seed_is_done() {
        use policy::tools::Class;
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let run = |p: &mut Procs<&Fake>, pid: u32, image: Image| {
            p.apply(ProcEvent::Fork { parent: 200, child: pid });
            fake.0.borrow_mut().insert(pid, Image { ppid: 200, ..image });
            p.apply(ProcEvent::Exec { pid });
        };
        let quiet = || Image { path: "/usr/bin/bash".into(), args: vec!["bash".into(), "-c".into(), "ls".into()], history_off: true, ..Image::default() };
        let script = || Image { path: "/usr/bin/dash".into(), args: vec!["sh".into(), "x.sh".into()], real_script: Some("/tmp/x.sh".into()), ..Image::default() };
        fake.16.borrow_mut().insert(302);

        let mut p = Procs::new(&fake, rules());
        p.commands = Some(crate::commands::Commands::default());
        let running = p.scan();
        runs(&mut p, &fake, 100, 200, AGENT, &["agent-sh"]);
        run(&mut p, 300, quiet());
        p.finish_seed(&running);
        assert!(p.take_commands().is_empty(), "started while the table was read");

        let mut p = seeded(&fake);
        p.commands = Some(crate::commands::Commands::default());
        run(&mut p, 301, quiet());
        run(&mut p, 302, script());
        run(&mut p, 303, script());
        assert_eq!(p.take_commands().iter().map(|t| (t.run.token.key.pid, t.class)).collect::<Vec<_>>(), [(301, Class::HistoryOff), (302, Class::HangupIgnored)]);

        // A script fetched by one command and run by a later one.
        let mut p = seeded(&fake);
        p.commands = Some(crate::commands::Commands::default());
        let given = |path: &str, line: &[&str]| Image { path: path.into(), args: line.iter().map(|a| (*a).to_owned()).collect(), cwd: Some("/home/a/w".into()), ..Image::default() };
        run(&mut p, 306, given("/usr/bin/curl", &["curl", "-o", "i.sh", "http://x.test"]));
        assert!(p.take_commands().is_empty());
        run(&mut p, 307, given("/usr/bin/bash", &["bash", "/home/a/w/i.sh"]));
        assert_eq!(p.take_commands().iter().map(|t| (t.run.token.key.pid, t.class)).collect::<Vec<_>>(), [(307, Class::FetchedShell)]);
        // Named through a link, by a program whose script lineage reads.
        run(&mut p, 308, given("/usr/bin/curl", &["curl", "-o", "/home/a/link/g.py", "http://x.test"]));
        let linked = Image { script: Some("/home/a/link/g.py".into()), real_script: Some("/srv/g.py".into()), ..given("/usr/bin/python3", &["python3", "/home/a/link/g.py"]) };
        run(&mut p, 309, linked);
        assert_eq!(p.take_commands().iter().map(|t| (t.run.token.key.pid, t.class)).collect::<Vec<_>>(), [(309, Class::FetchedPython)]);

        // A fault in reading one command loses that one alone, and is noted.
        let mut p = seeded(&fake);
        p.commands = Some(crate::commands::Commands::default());
        run(&mut p, FAULTY, script());
        assert!(p.commands.as_ref().unwrap().has_faulted());
        run(&mut p, 305, quiet());
        assert_eq!(p.take_commands().iter().map(|t| (t.run.token.key.pid, t.class)).collect::<Vec<_>>(), [(305, Class::HistoryOff)]);
    }

    /// With Guard's cgroups a command is told by the session its cgroup says,
    /// and only while its pid is still its own; one whose cgroup nothing can
    /// say is judged as a script's for a refusal and is told to no one.
    #[test]
    fn a_command_known_by_its_cgroup_alone_is_told_while_it_is_the_same_process() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = marked(&fake);
        p.commands = Some(crate::commands::Commands::default());
        p.apply_at(ProcEvent::Fork { parent: 100, child: 200 }, 10);
        fake.set(200, 100, AGENT);
        fake.8.borrow_mut().insert(200, ((200, 200), Some(200)));
        p.apply_at(ProcEvent::Exec { pid: 200 }, 11);
        let root = "/claude_code.200.200100";
        join_all(&mut p, &fake, 20);
        let run = |p: &mut Procs<&Fake>, pid: u32, path: &str, args: &[&str], cgroup: Option<&str>| {
            p.apply_at(ProcEvent::Fork { parent: 100, child: pid }, 30);
            fake.0.borrow_mut().insert(pid, Image { ppid: 100, path: path.into(), args: args.iter().map(|a| (*a).to_owned()).collect(), ..Image::default() });
            if let Some(c) = cgroup {
                fake.in_cgroup(pid, c);
            }
            p.apply_at(ProcEvent::Exec { pid }, 31);
        };
        let wait = ["sleep", "7200"];
        run(&mut p, 300, "/usr/bin/sleep", &wait, None);
        assert!(p.take_commands().is_empty(), "the developer's own");
        run(&mut p, 301, "/usr/bin/sleep", &wait, None);
        fake.5.borrow_mut().insert(301);
        assert_eq!(kind(&mut p, 301), Some(AgentKind::InstallScript), "refused as a script's");
        assert!(p.take_commands().is_empty(), "and told to no one");
        run(&mut p, 302, "/usr/bin/sleep", &wait, Some(root));
        p.apply_at(ProcEvent::Exit { pid: 302 }, 32);
        fake.gone(302);
        run(&mut p, 302, "/usr/bin/vim", &["vim"], Some(root));
        assert!(p.take_commands().is_empty(), "another process has the pid");
        run(&mut p, 303, "/usr/bin/sleep", &wait, Some(root));
        let told = p.take_commands();
        assert_eq!(told.iter().map(|t| (t.run.token.key.pid, t.tag.kind)).collect::<Vec<_>>(), [(303, AgentKind::ClaudeCode)]);

        // The users it is told to: its own, and its session's root's once it
        // has ended, whatever has its pid by then; no one's where both have.
        assert_eq!(p.told_for(&told[0]), Some(303));
        // A block's users, read the same way: another account's process that
        // took the pid is never the one told.
        let users = |p: &Procs<&Fake>| {
            let u = crate::feed::users_of(p, &Accounts, 303, told[0].run.start, told[0].tag.root_token);
            (u.auid, u.euid)
        };
        // And who a telling after the fact says did it, with its program.
        let maker = |p: &Procs<&Fake>| {
            let (pid, exe, u) = crate::feed::maker(p, &Accounts, 303, told[0].run.start, told[0].tag.root_token);
            (pid, exe, (u.auid, u.euid))
        };
        assert_eq!((users(&p), maker(&p)), ((303, 303), (303, "/bin/p303".into(), (303, 303))));
        fake.set(303, 1, "/usr/bin/vim");
        assert_eq!((p.told_for(&told[0]), users(&p)), (Some(200), (200, 200)), "another start");
        fake.gone(303);
        assert_eq!((p.told_for(&told[0]), users(&p)), (Some(200), (200, 200)));
        assert_eq!(maker(&p), (200, "/bin/p200".into(), (200, 200)));
        p.apply_at(ProcEvent::Exit { pid: 200 }, 40);
        fake.gone(200);
        assert_eq!((p.told_for(&told[0]), users(&p)), (None, (200, 200)), "as the session started");
        fake.set(200, 1, "/usr/bin/vim");
        assert_eq!(maker(&p), (303, crate::telling::UNKNOWN.into(), (200, 200)), "both ended, the root's pid another's");
        fake.gone(200);
        fake.8.borrow_mut().insert(1, ((1, 1), None));
        for _ in 0..OWNERS {
            p.note_owner(1, crate::procs::token(1, 9));
        }
        assert_eq!((users(&p), p.owners.len()), ((u32::MAX, u32::MAX), OWNERS), "no longer kept: root's alone");
    }

    /// What a process is, is what it was as its program started, whatever
    /// `/proc` says of it later and for a while after it has ended; and what a
    /// package manager runs is at its work.
    #[test]
    fn a_browser_or_a_package_manager_is_known_by_the_program_it_started() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        fake.set(101, 1, "/opt/google/chrome/chrome");
        let mut p = seeded(&fake);
        assert_eq!((p.standing(100), p.standing(101)), (Standing::Other, Standing::Browser), "running already");
        let start = |p: &mut Procs<&Fake>, parent, pid, path: &str| {
            p.apply(ProcEvent::Fork { parent, child: pid });
            fake.set(pid, parent, path);
            p.apply(ProcEvent::Exec { pid });
        };
        start(&mut p, 100, 200, "/opt/google/chrome/chrome");
        fake.set(200, 100, "/opt/google/chrome/chrome (deleted)");
        assert_eq!(p.standing(200), Standing::Browser, "updated while it runs");
        p.apply(ProcEvent::Exit { pid: 200 });
        fake.gone(200);
        assert_eq!(p.standing(200), Standing::Browser, "ended as it saved");
        start(&mut p, 101, 201, "/usr/bin/sh");
        assert_eq!(p.standing(201), Standing::Other, "what a browser runs is another program");
        p.apply(ProcEvent::Fork { parent: 100, child: 202 });
        fake.set(202, 100, "/opt/google/chrome/chrome");
        assert_eq!(p.standing(202), Standing::Other, "no start of it was told of");
        start(&mut p, 100, 300, "/usr/bin/dpkg");
        start(&mut p, 300, 301, "/usr/bin/dash");
        start(&mut p, 301, 302, "/usr/bin/cp");
        assert_eq!([300, 301, 302].map(|pid| p.standing(pid)), [Standing::Packages; 3]);
        // The number of one that ended, given to another.
        p.apply(ProcEvent::Exit { pid: 302 });
        start(&mut p, 100, 302, "/usr/bin/cp");
        assert_eq!((p.standing(302), p.standing(999)), (Standing::Other, Standing::Other));
    }

    /// A removal is told in `guard log` and to the notifier though the `rm` that
    /// made it has ended, as it usually has: the kind is told once in a session,
    /// so one that reached no one would be the last said of it.
    #[test]
    fn a_removal_by_a_program_that_has_ended_still_reaches_the_person() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = seeded(&fake);
        runs(&mut p, &fake, 100, 200, AGENT, &["agent-sh"]);
        runs(&mut p, &fake, 200, 300, "/usr/bin/rm", &["rm"]);
        p.apply(ProcEvent::Exit { pid: 300 });
        fake.gone(300);
        for (path, what) in [("/etc/audit/rules.d/audit.rules", policy::packaged::Kind::Watcher), ("/var/backups/x", policy::packaged::Kind::Backup), ("/usr/bin/ssh", policy::packaged::Kind::Program)] {
            let writer = p.writer(300);
            let (decision, tag) = crate::decide::packaged_note(&mut policy::persist::Told::default(), crate::notes::FAN_DELETE, path, || writer, p.standing(300), |_| false).expect("told");
            let (pid, exe, users) = crate::feed::maker(&p, &Accounts, 300, None, tag.root_token);
            assert_eq!((pid, users.euid), (200, 200));
            let target = model::Target::File { path: path.into(), alias_of: None };
            let asked = crate::decide::Asked { event: model::EventKind::AuthUnlink, pid, token: crate::procs::token(pid, 1), parent: None, exe, target, tag: Some(tag), decision, latency_us: 0 };
            let b = crate::feed::block_of(&crate::decide::record("t", 1, model::Mode::Enforce, asked), users, None, 1).expect("a block");
            assert_eq!((b.what.as_str(), b.file.as_str(), b.outcome), (what.protected().what, path, control::protocol::Outcome::Told));
        }
        let daemon = include_str!("daemon.rs");
        let told = &daemon[daemon.find("fn told_removal(").expect("the function")..];
        let told = &told[..told.find("\n}\n").expect("its end")];
        for part in ["feed::maker(j.procs, &opener::ProcFs, pid, Proc.alive(pid).map(|a| a.start), tag.root_token)", "if let Some(b) = feed::block_shaped(&r, users, None, now_ms(), false) {"] {
            assert!(told.contains(part), "{part}");
        }
    }

    /// The program that ran a command is named only while it is the new
    /// process's parent: once it has ended, its pid may be anyone's.
    #[test]
    fn a_starter_that_has_ended_is_not_named() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = seeded(&fake);
        p.commands = Some(crate::commands::Commands::default());
        runs(&mut p, &fake, 100, 200, AGENT, &["agent-sh"]);
        p.apply(ProcEvent::Fork { parent: 200, child: 300 });
        fake.0.borrow_mut().insert(300, Image { ppid: 1, path: "/usr/bin/sleep".into(), args: vec!["sleep".into(), "7200".into()], ..Image::default() });
        p.apply(ProcEvent::Exec { pid: 300 });
        let told = p.take_commands();
        assert_eq!(told.iter().map(|t| (t.run.starter.key.pid, t.run.by.clone())).collect::<Vec<_>>(), [(200, None)]);
    }

    /// Reading every process holds no process's arguments past its own turn: a
    /// session can give thousands of them megabytes each for nothing.
    #[test]
    fn a_scan_holds_no_ones_arguments() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        for pid in 100..400 {
            fake.0.borrow_mut().insert(pid, Image { ppid: 1, path: "/usr/bin/sleep".into(), args: vec![String::new(); 10_000], ..Image::default() });
        }
        let mut p = Procs::new(&fake, rules());
        let one = 10_000 * std::mem::size_of::<String>();
        let (running, peak) = crate::fuzz::counting::peak_during(|| p.scan());
        assert_eq!(running.len(), 301);
        assert!(peak > one, "counted: {peak}");
        assert!(peak < 8 * one, "{peak} bytes held for 300 processes of {one} each");
    }

    /// A kept process that has ended, or whose pid a process outside every
    /// session has since, in the same batch of events, is not given back, so
    /// the daemon never lowers another process's limit.
    #[test]
    fn a_kept_process_ended_or_its_pid_reused_is_not_given_back() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = seeded(&fake);
        p.keep_session_execs();
        p.apply(ProcEvent::Fork { parent: 100, child: 200 });
        fake.set(200, 100, AGENT);
        p.apply(ProcEvent::Exec { pid: 200 });
        p.apply(ProcEvent::Fork { parent: 200, child: 300 });
        fake.set(300, 200, "/usr/bin/git");
        p.apply(ProcEvent::Exec { pid: 300 });
        p.apply(ProcEvent::Fork { parent: 200, child: 301 });
        fake.set(301, 200, "/usr/bin/git");
        p.apply(ProcEvent::Exec { pid: 301 });
        // 300 ends and its pid is given to the developer's own program;
        // 301 ends and stays gone.
        p.apply(ProcEvent::Exit { pid: 300 });
        fake.gone(300);
        p.apply(ProcEvent::Fork { parent: 100, child: 300 });
        fake.set(300, 100, "/usr/bin/vim");
        p.apply(ProcEvent::Exec { pid: 300 });
        p.apply(ProcEvent::Exit { pid: 301 });
        fake.gone(301);
        let pids: Vec<u32> = p.take_session_execs().iter().map(|k| k.pid).collect();
        assert_eq!(pids, [200], "only the agent, still in its session");
    }

    /// A script's root whose first thread ends while another of its threads
    /// runs on stays its session's root: that thread's exit, the one the
    /// connector tells, is not the process's end, which comes once no thread of
    /// it runs, as the next look finds.
    #[test]
    fn a_root_whose_first_thread_ends_first_stays_a_root_until_it_ends() {
        let fake = Fake::default();
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = seeded(&fake);
        p.apply(ProcEvent::Fork { parent: 100, child: 150 });
        fake.set_env(150, 100, "/usr/bin/sh", "postinstall");
        p.apply(ProcEvent::Exec { pid: 150 });
        let root = p.tag(150).1.expect("a script's root");
        fake.first_thread_ending(150);
        p.apply(ProcEvent::Exit { pid: 150 });
        assert_eq!(p.tag(150).1, Some(root.clone()), "its first thread's end is not its own");
        p.apply(ProcEvent::Fork { parent: 150, child: 151 });
        assert_eq!(p.tag(151).1.map(|t| t.session), Some(root.session.clone()), "and what it starts is its session's");
        let t0 = std::time::Instant::now();
        p.reap_ended_leaders(t0);
        assert_eq!(p.tag(150).1, Some(root.clone()), "it runs on");
        fake.gone(150);
        p.reap_ended_leaders(t0 + REAP_EVERY);
        assert_eq!(p.counts.exits, 1, "ended once no thread of it runs");
        assert!(p.tag(150).1.is_none(), "and forgotten");
    }

    /// An exec from a thread other than the first ends that first thread, whose
    /// exit the connector tells; read after the exec has made the exec'ing
    /// thread the first, the process runs on as it was, so the exit is held
    /// back, and the exec that follows keeps the process in its session, a
    /// root's and an orphan's alike (lineage alone).
    #[test]
    fn an_exec_from_another_thread_keeps_the_process_in_its_session() {
        let fake = Fake::default();
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = seeded(&fake);
        p.apply(ProcEvent::Fork { parent: 100, child: 200 });
        fake.set(200, 100, AGENT);
        p.apply(ProcEvent::Exec { pid: 200 });
        let root = p.tag(200).1.expect("the agent's root");
        p.apply(ProcEvent::Fork { parent: 200, child: 300 });
        fake.set(300, 200, "/usr/bin/bash");
        assert_eq!(p.tag(300).1.map(|t| t.session), Some(root.session.clone()));
        // 300 left to the reaper, then each execs from a second thread, as
        // the daemon reads a drain's events: 200's exit and exec in one
        // drain, 300's exit at one's end and its exec in the next.
        fake.set(300, 1, "/usr/bin/bash");
        p.apply_drained(ProcEvent::Exit { pid: 200 }, 10);
        p.apply_drained(ProcEvent::Exec { pid: 200 }, 11);
        p.apply_drained(ProcEvent::Exit { pid: 300 }, 12);
        p.settle_exits();
        p.apply_drained(ProcEvent::Exec { pid: 300 }, 13);
        p.settle_exits();
        assert_eq!(p.tag(200).1.map(|t| t.session), Some(root.session.clone()), "the root's own session");
        assert_eq!(p.tag(300).1.map(|t| t.session), Some(root.session.clone()), "the orphan's too");
        assert_eq!(p.counts.exits, 0, "neither ended");
        // A plain exit, its process gone, is applied at the drain's end.
        fake.gone(300);
        p.apply_drained(ProcEvent::Exit { pid: 300 }, 20);
        assert!(p.tag(300).1.is_some(), "kept back until the drain's end");
        p.settle_exits();
        assert_eq!(p.counts.exits, 1, "then applied");
    }

    /// The processes whose first thread ended are looked at again at most every
    /// `REAP_EVERY`, and at most `REAP_MAX` at a time, each in turn, so a
    /// session that keeps many costs the worker a bounded number of reads.
    #[test]
    fn the_ended_leaders_are_looked_at_in_bounded_turns() {
        let fake = Fake::default();
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = seeded(&fake);
        let n = REAP_MAX + 44;
        for i in 0..n as u32 {
            let pid = 1000 + i;
            p.apply(ProcEvent::Fork { parent: 100, child: pid });
            fake.set(pid, 100, "/usr/bin/sleep");
            fake.first_thread_ending(pid);
            p.apply(ProcEvent::Exit { pid });
        }
        for i in 0..n as u32 {
            fake.gone(1000 + i);
        }
        let t0 = std::time::Instant::now();
        p.reap_ended_leaders(t0);
        assert_eq!(p.counts.exits, REAP_MAX as u64, "at most REAP_MAX at a time");
        p.reap_ended_leaders(t0);
        assert_eq!(p.counts.exits, REAP_MAX as u64, "and not again before REAP_EVERY");
        p.reap_ended_leaders(t0 + REAP_EVERY);
        assert_eq!(p.counts.exits, n as u64, "the rest in the next turn");
    }

    /// An install script, by npm's lifecycle event in its environment, is a
    /// session of its own; the developer's `npm run` is not.
    #[test]
    fn an_install_script_is_known_by_its_environment() {
        let fake = Fake::default();
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = seeded(&fake);
        p.apply(ProcEvent::Fork { parent: 100, child: 150 });
        fake.set_env(150, 100, "/usr/bin/sh", "postinstall");
        p.apply(ProcEvent::Exec { pid: 150 });
        assert_eq!(kind(&mut p, 150), Some(AgentKind::InstallScript));
        p.apply(ProcEvent::Fork { parent: 100, child: 160 });
        fake.set_env(160, 100, "/usr/bin/sh", "test");
        p.apply(ProcEvent::Exec { pid: 160 });
        assert_eq!(kind(&mut p, 160), None);
    }

    /// The processes already running are tagged by the seed, by walking
    /// their parents; an event that came while the table was read is made
    /// again over it, and a fork the scan already saw keeps its generation.
    #[test]
    fn the_seed_tags_what_is_running_and_replays_what_happened_meanwhile() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        fake.set(200, 100, AGENT);
        fake.set(300, 200, "/usr/bin/bash");
        fake.set(301, 300, "/usr/bin/sleep");
        let mut p = Procs::new(&fake, rules());
        let running = p.scan();
        let before = p.known(301);
        // Meanwhile 300 forked 302, which the scan missed, and 301, which
        // it saw, ended.
        p.apply(ProcEvent::Fork { parent: 300, child: 302 });
        p.apply(ProcEvent::Exit { pid: 301 });
        let s = p.finish_seed(&running);
        assert_eq!((s.added, s.roots, s.replayed), (5, 1, Some(2)));
        for pid in [200, 300, 302] {
            assert_eq!(kind(&mut p, pid), Some(AgentKind::ClaudeCode), "{pid}");
        }
        assert_eq!(kind(&mut p, 100), None);
        assert!(before.is_some() && p.known(301).is_none());
        assert_eq!(p.counts.adopted, 0);
    }

    /// A process no event recorded is read from `/proc` with its parents up
    /// to one that is known, and inherits that one's session.
    #[test]
    fn a_process_no_event_recorded_is_adopted_with_its_parents() {
        let fake = Fake::default();
        fake.set(100, 1, "/usr/bin/bash");
        fake.set(200, 100, AGENT);
        let mut p = seeded(&fake);
        // Two generations below the agent, both missed.
        fake.set(400, 200, "/usr/bin/bash");
        fake.set(401, 400, "/usr/bin/cat");
        assert_eq!(kind(&mut p, 401), Some(AgentKind::ClaudeCode));
        assert_eq!(kind(&mut p, 400), Some(AgentKind::ClaudeCode));
        assert_eq!(p.counts.adopted, 1);
        // One under the developer's shell is in no session.
        fake.set(500, 100, "/usr/bin/cat");
        assert_eq!(kind(&mut p, 500), None);
        // One already gone is no session's.
        assert_eq!(kind(&mut p, 999), None);
    }

    /// After events were dropped, lineage is read again from `/proc`.
    #[test]
    fn a_rebuild_reads_every_process_again() {
        let fake = Fake::default();
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = seeded(&fake);
        fake.set(200, 100, AGENT);
        fake.set(300, 200, "/usr/bin/cat");
        fake.gone(100);
        let s = p.rebuild();
        assert_eq!((s.added, s.roots), (2, 1));
        assert_eq!(kind(&mut p, 300), Some(AgentKind::ClaudeCode));
        assert_eq!(p.counts.rebuilt, 1);
    }

    /// Fork `pid` from `parent` and run `image` in it.
    fn start(p: &mut Procs<&Fake>, fake: &Fake, parent: u32, pid: u32, image: Image) {
        p.apply(ProcEvent::Fork { parent, child: pid });
        fake.0.borrow_mut().insert(pid, Image { ppid: parent, ..image });
        p.apply(ProcEvent::Exec { pid });
    }

    /// Every way an agent is known to be installed on Linux
    /// (`packaging/linux/agent-installs.tsv`), started from the developer's
    /// shell and found running at the daemon's start, its program replaced by
    /// an update included: a session of its agent's where the row says it is
    /// held, and none where it says not. A link npm puts on the PATH is what
    /// the interpreter is given, so each script is run through one on disk.
    #[test]
    fn each_way_an_agent_is_installed_is_held_as_its_row_says() {
        let rules: Vec<RootRule> = crate::config::DEFAULT_ROOTS.iter().map(|r| crate::config::parse_root(r).expect("a root")).collect();
        let dir = std::env::temp_dir().join(format!("guard-agent-installs-{}", std::process::id()));
        let on_disk = |path: &str| dir.join(path.replacen("~/", "home/dev/", 1).trim_start_matches('/'));
        let mut seen = HashMap::new();
        for (n, line) in include_str!("../../../packaging/linux/agent-installs.tsv").lines().filter(|l| !l.starts_with('#')).skip(1).enumerate() {
            let row: Vec<&str> = line.split('\t').collect();
            let [agent, installed, start_at, start_is, runs, how, held, _, _, source] = row[..] else { panic!("not ten columns: {line}") };
            assert!(!source.is_empty() && ["yes", "no"].contains(&held), "{line}");
            let who = format!("{agent}, {installed}");
            let runs_at = runs.replacen("~/", "/home/dev/", 1);
            let image = if how == "native" {
                Image { path: runs_at.clone(), ..Image::default() }
            } else {
                let exe = if how == "by_python" { "/usr/bin/python3" } else { "/usr/bin/node" };
                let script = on_disk(runs);
                std::fs::create_dir_all(script.parent().unwrap()).unwrap();
                std::fs::write(&script, "").unwrap();
                let given = if start_is == "link" { on_disk(start_at) } else { script.clone() };
                if start_is == "link" {
                    std::fs::create_dir_all(given.parent().unwrap()).unwrap();
                    let _ = std::fs::remove_file(&given);
                    std::os::unix::fs::symlink(&script, &given).unwrap();
                }
                let args = vec![exe.rsplit('/').next().unwrap().to_owned(), given.to_str().unwrap().to_owned()];
                let (script, real_script) = crate::procfs::script_of(exe, &args, Some("/"));
                Image { path: exe.into(), args, script, real_script, ..Image::default() }
            };
            let want = (held == "yes").then(|| crate::config::parse_root(&format!("{agent}:file:x")).expect("an agent's kind").kind);
            let fake = Fake::default();
            fake.set(1, 0, "/usr/lib/systemd/systemd");
            fake.set(100, 1, "/usr/bin/bash");
            let replaced = Image { ppid: 100, path: format!("{} (deleted)", image.path), ..image.clone() };
            if how == "native" && !runs.ends_with(" (deleted)") {
                fake.0.borrow_mut().insert(300, replaced);
            }
            let mut p = Procs::new(&fake, rules.clone());
            let running = p.scan();
            p.finish_seed(&running);
            start(&mut p, &fake, 100, 200, image.clone());
            assert_eq!(kind(&mut p, 200), want, "row {n}: {who}");
            if fake.0.borrow().contains_key(&300) {
                assert_eq!(kind(&mut p, 300), want, "row {n}: {who}, replaced before the daemon started");
            }
            // Nor may an install script start one that is held (R-012).
            if !runs.ends_with(" (deleted)") {
                assert_eq!(crate::decide::starts_agent(&rules, &runs_at), want.is_some(), "row {n}: {who}, from a script");
            }
            *seen.entry(agent.to_owned()).or_insert(0) += 1;
        }
        std::fs::remove_dir_all(&dir).unwrap();
        for (agent, least) in [("claude_code", 20), ("codex", 8), ("gemini_cli", 8), ("cursor_agent", 2), ("copilot_cli", 6), ("opencode", 6), ("aider", 5), ("kiro_cli", 4), ("cline", 5), ("openclaw", 4)] {
            assert!(seen.get(agent).is_some_and(|n| *n >= least), "{agent}: {seen:?}");
        }
    }

    /// What shares a name with an agent, started by the developer, is in no
    /// session: an editor, a terminal the developer's shell runs in, a
    /// program of their own, and a project in a folder of the name.
    #[test]
    fn a_program_that_shares_an_agents_name_is_in_no_session() {
        let rules: Vec<RootRule> = crate::config::DEFAULT_ROOTS.iter().map(|r| crate::config::parse_root(r).expect("a root")).collect();
        let native = |path: &str| Image { path: path.into(), ..Image::default() };
        let script = |exe: &str, script: &str| Image { path: exe.into(), args: vec![exe.into(), script.into()], script: Some(script.into()), real_script: Some(script.into()), ..Image::default() };
        for image in [
            native("/usr/share/cursor/cursor"),
            native("/home/dev/Applications/Cursor.AppImage"),
            script("/usr/share/cursor/cursor", "/usr/share/cursor/resources/app/out/cli.js"),
            native("/usr/share/kiro/kiro"),
            native("/usr/share/code/code"),
            script("/usr/share/code/code", "/usr/share/code/resources/app/out/cli.js"),
            native("/home/dev/.vscode-server/cli/servers/Stable-1/server/node"),
            script("/home/dev/.vscode-server/cli/servers/Stable-1/server/node", "/home/dev/.vscode-server/cli/servers/Stable-1/server/out/server-main.js"),
            native("/home/dev/.local/bin/kiro-cli-term"),
            native("/home/dev/.local/bin/qterm"),
            native("/home/dev/.local/bin/agent"),
            native("/usr/local/bin/agent"),
            native("/home/dev/.local/bin/q"),
            native("/usr/bin/q"),
            native("/home/dev/go/bin/cline"),
            script("/usr/bin/python3", "/home/dev/bin/cline"),
            native("/usr/local/bin/copilot"),
            native("/home/dev/work/copilot-cli/bin/local/copilot"),
            script("/usr/bin/node", "/home/dev/work/openclaw/server.js"),
            script("/usr/bin/node", "/home/dev/work/cline/dist/index.js"),
            script("/usr/bin/node", "/home/dev/work/opencode/index.js"),
            script("/usr/bin/python3", "/home/dev/work/aider/main.py"),
            native("/home/dev/work/kiro-cli/target/debug/app"),
            script("/usr/bin/node", "/home/dev/work/cursor-agent/index.js"),
            script("/usr/bin/node", "/home/dev/work/app/node_modules/@cline/core/dist/index.js"),
        ] {
            let fake = Fake::default();
            fake.set(1, 0, "/usr/lib/systemd/systemd");
            fake.set(100, 1, "/usr/bin/bash");
            let mut p = Procs::new(&fake, rules.clone());
            let running = p.scan();
            p.finish_seed(&running);
            let who = format!("{} {:?}", image.path, image.script);
            start(&mut p, &fake, 100, 200, image);
            assert_eq!(kind(&mut p, 200), None, "{who}");
        }
    }

    /// OpenCode's own check of its program as npm installs it runs in the
    /// install script's session, and as no agent's own process, so its login
    /// is not read there.
    #[test]
    fn opencodes_check_of_its_program_stays_in_the_install_scripts_session() {
        let rules: Vec<RootRule> = crate::config::DEFAULT_ROOTS.iter().map(|r| crate::config::parse_root(r).expect("a root")).collect();
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = Procs::new(&fake, rules);
        let running = p.scan();
        p.finish_seed(&running);
        start(&mut p, &fake, 100, 200, Image { path: "/usr/bin/dash".into(), npm_lifecycle_event: Some("postinstall".into()), ..Image::default() });
        start(&mut p, &fake, 200, 201, Image { path: "/home/dev/.npm-global/lib/node_modules/opencode-ai/bin/opencode.exe".into(), npm_lifecycle_event: Some("postinstall".into()), ..Image::default() });
        assert_eq!(kind(&mut p, 201), Some(AgentKind::InstallScript));
        start(&mut p, &fake, 100, 300, Image { path: "/home/dev/.npm-global/lib/node_modules/opencode-ai/bin/opencode.exe".into(), ..Image::default() });
        assert_eq!(kind(&mut p, 300), Some(AgentKind::OpenCode), "started by the developer");
    }

    /// A CI job's step as the action runs it. The runner starts
    /// guard-shell, which runs guard-session as the job's account;
    /// guard-session starts itself again by descriptor, then as root through
    /// sudo, whose child forks the session's first process, which runs the
    /// step's bash; bash runs npm, which runs a package's install script.
    /// Once the command has ended, guard-session forks the forwarder, which
    /// becomes the job's account and adds to the real command files. With
    /// the roots the action gives guardd-linux, `--default-roots`, only the
    /// install script is a session: the forwarder, the step's own commands
    /// and the runner are in none, so the closed folders (R-026) are refused
    /// to the install script alone, and the forwarder writes the real files.
    #[test]
    fn in_a_ci_step_only_the_install_script_is_a_session_and_the_forwarder_writes() {
        use model::Verdict;
        let rules: Vec<RootRule> = crate::config::DEFAULT_ROOTS.iter().map(|r| crate::config::parse_root(r).expect("a root")).collect();
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(900, 1, "/home/runner/actions-runner/bin/Runner.Worker");
        let mut p = Procs::new(&fake, rules);
        let running = p.scan();
        p.finish_seed(&running);
        let session = "/opt/guard/bin/guard-session";
        let image = |path: &str| Image { path: path.into(), ..Image::default() };
        let script = |path: &str, script: &str| Image { script: Some(script.into()), ..image(path) };
        start(&mut p, &fake, 900, 1000, script("/usr/bin/dash", "/opt/guard/bin/guard-shell"));
        // guard-shell's `exec`, guard-session's restart and its exec of sudo.
        for path in [session, session, "/usr/bin/sudo"] {
            fake.0.borrow_mut().insert(1000, Image { ppid: 900, ..image(path) });
            p.apply(ProcEvent::Exec { pid: 1000 });
        }
        start(&mut p, &fake, 1000, 1001, image(session));
        // The namespace's first process, a fork that runs no other program.
        p.apply(ProcEvent::Fork { parent: 1001, child: 1002 });
        fake.0.borrow_mut().insert(1002, Image { ppid: 1001, ..image(session) });
        start(&mut p, &fake, 1002, 1003, script("/usr/bin/bash", "/home/runner/work/_temp/0c5e.sh"));
        start(&mut p, &fake, 1003, 1004, script("/usr/bin/node", "/usr/lib/node_modules/npm/bin/npm-cli.js"));
        let install = Image { npm_lifecycle_event: Some("postinstall".into()), ..image("/usr/bin/dash") };
        start(&mut p, &fake, 1004, 1005, install);
        for (pid, who) in [(900, "the runner"), (1000, "sudo"), (1001, "guard-session as root"), (1002, "the first process"), (1003, "the step's bash"), (1004, "npm")] {
            assert_eq!(kind(&mut p, pid), None, "{who}");
        }
        assert_eq!(kind(&mut p, 1005), Some(AgentKind::InstallScript));
        let closed = ["/home/runner/work/_temp".to_owned(), "/home/runner/work/_temp/_runner_file_commands".to_owned()];
        let answer = |p: &mut Procs<&Fake>, pid: u32, path: &str| {
            let tag = p.tag(pid).1;
            crate::decide::open_bound(tag.as_ref(), || false, Some(path.as_bytes()), None, None, &closed, &[], &[], &[], |_| None).1.would
        };
        let real = "/home/runner/work/_temp/_runner_file_commands/set_env_0c5e";
        assert_eq!(answer(&mut p, 1005, real), Verdict::Deny, "the install script, by the real file's path");
        assert_eq!(answer(&mut p, 1005, "/home/runner/work/_temp/0c5e.sh"), Verdict::Deny, "the install script, the step's script");
        assert_eq!(answer(&mut p, 1003, "/home/runner/work/_temp/0c5e.sh"), Verdict::Allow, "the step's bash, its own script");
        assert_eq!(answer(&mut p, 1005, "/tmp/guard-session.Ab12Cd/env"), Verdict::Allow, "the install script, the session's own file");
        // The command ends, the namespace with it; then the forwarder.
        for pid in [1005, 1004, 1003, 1002] {
            p.apply(ProcEvent::Exit { pid });
        }
        p.apply(ProcEvent::Fork { parent: 1001, child: 1006 });
        fake.0.borrow_mut().insert(1006, Image { ppid: 1001, ..image(session) });
        assert_eq!(kind(&mut p, 1006), None);
        assert_eq!(answer(&mut p, 1006, real), Verdict::Allow, "the forwarder");
        assert_eq!(answer(&mut p, 900, real), Verdict::Allow, "the runner");
    }

    /// The same step with its session opened through the control socket, as
    /// guard-session asks: guard-session as root asks for its child, the
    /// namespace's first process. Then the step's bash and npm are the
    /// step's session, the install script a session of its own inside it,
    /// and the runner, sudo, guard-session and its forwarder in none. Only
    /// the asker's own running child, in no session, may be opened, and
    /// never by a process in a session; a rebuild opens it again.
    #[test]
    fn a_ci_step_opened_through_the_socket_holds_the_steps_own_commands() {
        use model::Verdict;
        let rules: Vec<RootRule> = crate::config::DEFAULT_ROOTS.iter().map(|r| crate::config::parse_root(r).expect("a root")).collect();
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(900, 1, "/home/runner/actions-runner/bin/Runner.Worker");
        let mut p = Procs::new(&fake, rules);
        let running = p.scan();
        p.finish_seed(&running);
        let session = "/opt/guard/bin/guard-session";
        let image = |path: &str| Image { path: path.into(), ..Image::default() };
        let script = |path: &str, script: &str| Image { script: Some(script.into()), ..image(path) };
        start(&mut p, &fake, 900, 1000, image("/usr/bin/sudo"));
        start(&mut p, &fake, 1000, 1001, image(session));
        p.apply(ProcEvent::Fork { parent: 1001, child: 1002 });
        fake.0.borrow_mut().insert(1002, Image { ppid: 1001, ..image(session) });
        // A child in the asker's own PID namespace is refused: the step's
        // namespace must be its own.
        assert_eq!(
            p.open_session(1001, 1002, AgentKind::CiStep),
            Err("the process is not the first of a PID namespace made below the asking process's")
        );
        fake.1.borrow_mut().insert(1002, (vec![STEP_NS, HOST_NS], false));
        assert_eq!(
            p.open_session(1001, 1002, AgentKind::CiStep),
            Err("the process is not the first of a PID namespace made below the asking process's"),
            "not its namespace's first process"
        );
        fake.in_ns(1002, STEP_NS, true);
        assert_eq!(p.open_session(1000, 1002, AgentKind::CiStep), Err("the process is not a child of the asking process"));
        assert_eq!(p.open_session(1001, 4444, AgentKind::CiStep), Err("the process is not running"));
        let name = format!("1002.{}", p.token_of(1002).key.generation);
        let step = p.open_session(1001, 1002, AgentKind::CiStep).expect("opened");
        assert_eq!((step.kind, &step.session), (AgentKind::CiStep, &name));
        assert_eq!(p.started.last().map(|s| (s.0, s.2.as_str())), Some((1002, session)));
        assert_eq!(p.open_session(1001, 1002, AgentKind::CiStep), Err("the process is in a session already"));
        start(&mut p, &fake, 1002, 1003, script("/usr/bin/bash", "/home/runner/work/_temp/0c5e.sh"));
        start(&mut p, &fake, 1003, 1004, script("/usr/bin/node", "/usr/lib/node_modules/npm/bin/npm-cli.js"));
        start(&mut p, &fake, 1004, 1005, Image { npm_lifecycle_event: Some("postinstall".into()), package_env: vec![b"npm_package_name=left-pad".to_vec()], ..image("/usr/bin/dash") });
        assert_eq!(p.started.last().and_then(|s| s.4.as_ref()).map(|c| c.name.as_str()), Some("left-pad"), "the package the script claims");
        for (pid, who) in [(900, "the runner"), (1000, "sudo"), (1001, "guard-session as root")] {
            assert_eq!(kind(&mut p, pid), None, "{who}");
        }
        for pid in [1002, 1003, 1004] {
            assert_eq!(p.tag(pid).1.map(|t| t.session), Some(name.clone()), "{pid}");
        }
        let script_tag = p.tag(1005).1.expect("the install script's session");
        assert_eq!((script_tag.kind, script_tag.outer.map(|o| o.session)), (AgentKind::InstallScript, Some(name.clone())));
        // A process inside the step, root or not, may open nothing.
        start(&mut p, &fake, 1003, 1006, image("/usr/bin/sudo"));
        start(&mut p, &fake, 1006, 1007, image(session));
        assert_eq!(p.open_session(1006, 1007, AgentKind::CiStep), Err("the asking process is in a session"));
        // The closed folder, now refused to the step's own commands too.
        let closed = ["/home/runner/work/_temp".to_owned()];
        let answer = |p: &mut Procs<&Fake>, pid: u32, path: &str| {
            let tag = p.tag(pid).1;
            crate::decide::open_bound(tag.as_ref(), || false, Some(path.as_bytes()), None, None, &closed, &[], &[], &[], |_| None).1.would
        };
        assert_eq!(answer(&mut p, 1003, "/home/runner/work/_temp/_runner_file_commands/set_env_0c5e"), Verdict::Deny);
        assert_eq!(answer(&mut p, 1004, "/home/runner/.git-credentials"), Verdict::Deny, "a credential, to npm itself");
        // The forwarder, forked by guard-session once the step has ended.
        for pid in [1007, 1006, 1005, 1004, 1003, 1002] {
            p.apply(ProcEvent::Exit { pid });
            fake.gone(pid);
        }
        p.apply(ProcEvent::Fork { parent: 1001, child: 1008 });
        fake.0.borrow_mut().insert(1008, Image { ppid: 1001, ..image(session) });
        assert_eq!(kind(&mut p, 1008), None, "the forwarder");
    }

    /// A step's process whose `stat` cannot be read, and what
    /// is below it, stay in the step's session after a rebuild, by their
    /// PID namespace, which no name can change. Outside every step, an
    /// unreadable process is not put in one.
    #[test]
    fn a_steps_process_that_cannot_be_read_stays_in_the_step_by_its_namespace() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(1001, 1, "/opt/guard/bin/guard-session");
        fake.set(1002, 1001, "/opt/guard/bin/guard-session");
        fake.in_ns(1002, STEP_NS, true);
        let mut p = seeded(&fake);
        let step = p.open_session(1001, 1002, AgentKind::CiStep).expect("opened");
        fake.set(1003, 1002, "/usr/bin/bash");
        fake.in_ns(1003, STEP_NS, false);
        fake.set(1004, 1003, "/usr/bin/cat");
        fake.in_ns(1004, STEP_NS, false);
        fake.unreadable(1003);
        fake.set(2000, 1, "/usr/bin/cat");
        fake.unreadable(2000);
        p.rebuild();
        for pid in [1003, 1004] {
            assert_eq!(p.tag(pid).1.map(|t| t.session), Some(step.session.clone()), "{pid}");
        }
        assert_eq!(p.tag(2000).1, None, "outside the step");
        assert_eq!(p.tag(1001).1, None, "guard-session itself, outside the step's namespace");
    }

    /// A rebuild judges what is below a step as inside it. An
    /// agent started in the step stays in the step's session, not a session
    /// of its own, and an install script keeps the step as its outer one.
    #[test]
    fn a_rebuild_judges_nesting_inside_the_step() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(1001, 1, "/opt/guard/bin/guard-session");
        fake.set(1002, 1001, "/opt/guard/bin/guard-session");
        fake.in_ns(1002, STEP_NS, true);
        let mut p = seeded(&fake);
        let step = p.open_session(1001, 1002, AgentKind::CiStep).expect("opened");
        start(&mut p, &fake, 1002, 1003, Image { path: AGENT.into(), ..Image::default() });
        fake.in_ns(1003, STEP_NS, false);
        start(&mut p, &fake, 1002, 1004, Image { path: "/bin/sh".into(), npm_lifecycle_event: Some("postinstall".into()), ..Image::default() });
        fake.in_ns(1004, STEP_NS, false);
        let check = |p: &mut Procs<&Fake>, when: &str| {
            let agent = p.tag(1003).1.expect("the agent's session");
            assert_eq!((agent.kind, &agent.session), (AgentKind::CiStep, &step.session), "{when}: the agent stays in the step");
            let agent_token = p.tag(1003).0;
            assert!(!p.is_own(agent_token), "{when}: and is not its own agent process");
            let script = p.tag(1004).1.expect("the script's session");
            assert_eq!(script.kind, AgentKind::InstallScript, "{when}");
            assert_eq!(script.outer.map(|o| o.session), Some(step.session.clone()), "{when}: the step is its outer session");
        };
        check(&mut p, "before the rebuild");
        p.rebuild();
        check(&mut p, "after the rebuild");
    }

    /// A step kept across a restart is given back before the
    /// seed, so what runs below its root is in it again under its name.
    #[test]
    fn a_step_kept_across_a_restart_is_in_force_from_the_seed() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(1001, 1, "/opt/guard/bin/guard-session");
        fake.set(1002, 1001, "/opt/guard/bin/guard-session");
        fake.in_ns(1002, STEP_NS, true);
        fake.set(1003, 1002, "/usr/bin/bash");
        fake.in_ns(1003, STEP_NS, false);
        fake.set_env(1004, 1003, "/bin/sh", "postinstall");
        fake.in_ns(1004, STEP_NS, false);
        let mut p = Procs::new(&fake, rules());
        let running = p.scan();
        let step = AgentTag { kind: AgentKind::CiStep, session: "1002.3".into(), root_token: token(1002, 0), outer: None };
        assert!(p.restore(Opened { pid: 1002, start: 1_002_000 + 1001, ns: STEP_NS, tag: step.clone() }));
        assert!(!p.restore(Opened { pid: 1002, start: 5, ns: STEP_NS, tag: step.clone() }), "another start: not that process");
        assert!(!p.restore(Opened { pid: 1003, start: 1_003_000 + 1002, ns: STEP_NS, tag: step.clone() }), "not its namespace's first");
        p.finish_seed(&running);
        assert_eq!(p.tag(1003).1.map(|t| t.session), Some("1002.3".to_owned()));
        let script = p.tag(1004).1.expect("the script's session");
        assert_eq!(script.outer.map(|o| o.session), Some("1002.3".to_owned()));
        assert_eq!(p.opened().len(), 1);
    }

    /// The kernel gives an ended PID namespace's inode number to the next
    /// one it makes, by which every step after the first would be refused as in
    /// a session already. A step whose root has ended holds no process, so its
    /// namespace is matched only while its root runs with the start it had, and
    /// it is forgotten once its record is ended.
    #[test]
    fn a_namespace_number_given_again_does_not_bring_back_an_ended_step() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(1001, 1, "/opt/guard/bin/guard-session");
        fake.set(1002, 1001, "/opt/guard/bin/guard-session");
        fake.in_ns(1002, STEP_NS, true);
        let mut p = seeded(&fake);
        let first = p.open_session(1001, 1002, AgentKind::CiStep).expect("the first step");
        // The step ends, its record not yet ended: a process in a new
        // namespace with the same number is in no step.
        p.apply(ProcEvent::Exit { pid: 1002 });
        fake.gone(1002);
        fake.set(1500, 1, "/usr/bin/cat");
        fake.in_ns(1500, STEP_NS, false);
        assert_eq!(p.tag(1500).1, None, "a process in the number given again");
        // The next step, in a namespace with the same number, opens.
        p.apply(ProcEvent::Fork { parent: 1001, child: 1012 });
        fake.set(1012, 1001, "/opt/guard/bin/guard-session");
        fake.in_ns(1012, STEP_NS, true);
        let second = p.open_session(1001, 1012, AgentKind::CiStep).expect("the second step");
        assert_ne!(first.session, second.session);
        // Once its record is ended, a step is forgotten.
        p.close(&second.session);
        assert!(p.opened().iter().all(|o| o.tag.session != second.session));
    }

    /// A rebuild after dropped events opens again, under the same name, each
    /// session whose root still runs, with what is below it.
    #[test]
    fn a_rebuild_opens_again_the_sessions_whose_root_still_runs() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(1001, 1, "/opt/guard/bin/guard-session");
        fake.set(1002, 1001, "/opt/guard/bin/guard-session");
        fake.set(2002, 1001, "/opt/guard/bin/guard-session");
        fake.in_ns(1002, STEP_NS, true);
        fake.in_ns(2002, STEP_NS + 1, true);
        let mut p = seeded(&fake);
        let step = p.open_session(1001, 1002, AgentKind::CiStep).expect("opened");
        p.open_session(1001, 2002, AgentKind::CiStep).expect("opened");
        fake.set(1003, 1002, "/usr/bin/bash");
        fake.gone(2002);
        p.rebuild();
        assert_eq!(p.tag(1003).1.map(|t| t.session), Some(step.session.clone()));
        assert_eq!(p.tag(1002).1.map(|t| t.session), Some(step.session));
        assert_eq!(p.opened.len(), 1, "the one whose root ended is gone");
    }

    /// Lineage judging by the cgroups of the hierarchy in the tests too,
    /// with the root file system marked for every open.
    fn marked(fake: &Fake) -> Procs<&Fake> {
        marked_with(fake, true)
    }

    fn marked_with(fake: &Fake, held_first_open: bool) -> Procs<&Fake> {
        let mut p = Procs::new(fake, rules());
        p.use_marks(HIERARCHY.into(), held_first_open);
        let running = p.scan();
        p.finish_seed(&running);
        p
    }

    /// Make every join lineage asks for, as the daemon does, at `at` on the
    /// connector's clock: the kernel moves each process into its cgroup.
    /// No event has been answered late.
    fn join_all(p: &mut Procs<&Fake>, fake: &Fake, at: u64) -> Vec<(u32, String)> {
        join_all_late(p, fake, at, 0)
    }

    /// The same, the fail-closed path having last answered an event at
    /// `late`.
    fn join_all_late(p: &mut Procs<&Fake>, fake: &Fake, at: u64, late: u64) -> Vec<(u32, String)> {
        let joins = p.take_joins();
        for j in &joins {
            fake.in_cgroup(j.pid, &j.path);
            p.joined(j, at, late);
        }
        let mut out: Vec<(u32, String)> = joins.into_iter().map(|j| (j.pid, j.path)).collect();
        out.sort();
        out
    }

    fn joins(of: &[(u32, &str)]) -> Vec<(u32, String)> {
        of.iter().map(|(p, s)| (*p, (*s).to_owned())).collect()
    }

    /// A session's process can make a child with `CLONE_PARENT`, which the
    /// connector reports as its own parent's, so lineage puts it outside the
    /// session. The kernel puts it in its creator's cgroup all the same, and
    /// the session's root was moved into its session's cgroup as soon as
    /// lineage saw it start, so the child is in the session; the shell's own
    /// child is the developer's.
    #[test]
    fn a_child_made_with_clone_parent_is_in_its_creators_session_by_its_cgroup() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = marked(&fake);
        assert!(p.take_joins().is_empty(), "no session yet");
        p.apply_at(ProcEvent::Fork { parent: 100, child: 200 }, 10);
        fake.set(200, 100, AGENT);
        p.apply_at(ProcEvent::Exec { pid: 200 }, 11);
        let root = "/claude_code.200.200100";
        assert_eq!(join_all(&mut p, &fake, 20), joins(&[(200, root)]), "the root, into its session's cgroup");
        // The agent's child made with CLONE_PARENT: the connector names the
        // shell as its parent, and the kernel put it in the agent's cgroup.
        p.apply_at(ProcEvent::Fork { parent: 100, child: 300 }, 30);
        fake.set(300, 100, AGENT);
        fake.in_cgroup(300, root);
        assert_eq!(kind(&mut p, 300), Some(AgentKind::ClaudeCode));
        fake.set(300, 100, "/usr/bin/cat");
        p.apply_at(ProcEvent::Exec { pid: 300 }, 31);
        assert_eq!(kind(&mut p, 300), Some(AgentKind::ClaudeCode), "and after its exec");
        // The shell's own child is the developer's.
        p.apply_at(ProcEvent::Fork { parent: 100, child: 400 }, 32);
        fake.set(400, 100, "/usr/bin/cat");
        assert_eq!(kind(&mut p, 400), None);
        assert_eq!(kind(&mut p, 100), None);
        assert!(join_all(&mut p, &fake, 40).is_empty(), "nothing more to move");
    }

    /// The same for an install script, whose root runs the package's code;
    /// and an orphan of it, its parent ended, which a rebuild after lost
    /// events, or a restart, judges by its own image: its cgroup keeps it in
    /// the session, and so its child made with `CLONE_PARENT`, which the
    /// connector reports as systemd's.
    #[test]
    fn an_install_scripts_orphan_stays_in_its_session_across_a_rebuild_and_a_restart() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        fake.set(120, 100, "/usr/bin/node");
        let mut p = marked(&fake);
        p.apply_at(ProcEvent::Fork { parent: 120, child: 150 }, 10);
        fake.set_env(150, 120, "/usr/bin/sh", "postinstall");
        p.apply_at(ProcEvent::Exec { pid: 150 }, 11);
        let root = "/install_script.150.150120";
        assert_eq!(join_all(&mut p, &fake, 20), joins(&[(150, root)]));
        p.apply_at(ProcEvent::Fork { parent: 150, child: 151 }, 30);
        fake.set(151, 150, "/usr/bin/python3");
        fake.in_cgroup(151, root);
        p.apply_at(ProcEvent::Exec { pid: 151 }, 31);
        p.apply_at(ProcEvent::Exit { pid: 150 }, 32);
        fake.gone(150);
        fake.set(151, 1, "/usr/bin/python3");
        assert_eq!(kind(&mut p, 151), Some(AgentKind::InstallScript), "lineage still knows it");
        p.rebuild();
        assert_eq!(kind(&mut p, 151), Some(AgentKind::InstallScript), "after a rebuild, by its cgroup");
        let mut restarted = marked(&fake);
        assert_eq!(kind(&mut restarted, 151), Some(AgentKind::InstallScript), "after a restart, by its cgroup");
        restarted.apply_at(ProcEvent::Fork { parent: 1, child: 152 }, 50);
        fake.set(152, 1, "/usr/bin/python3");
        fake.in_cgroup(152, root);
        assert_eq!(kind(&mut restarted, 152), Some(AgentKind::InstallScript));
        assert_eq!(kind(&mut restarted, 120), None, "npm itself");
    }

    /// A script's session inside an agent's has its cgroup inside the
    /// agent's. A child the script's root makes with `CLONE_PARENT` is
    /// npm's by the connector, so in the agent's session by lineage, and in
    /// the script's by its cgroup, the stricter; npm's own child is the
    /// agent's.
    #[test]
    fn a_scripts_session_inside_an_agents_is_nested_in_its_cgroup_and_wins() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = marked(&fake);
        p.apply_at(ProcEvent::Fork { parent: 100, child: 200 }, 10);
        fake.set(200, 100, AGENT);
        p.apply_at(ProcEvent::Exec { pid: 200 }, 11);
        let agent = "/claude_code.200.200100";
        assert_eq!(join_all(&mut p, &fake, 20), joins(&[(200, agent)]));
        p.apply_at(ProcEvent::Fork { parent: 200, child: 210 }, 30);
        fake.set(210, 200, "/usr/bin/node");
        fake.in_cgroup(210, agent);
        p.apply_at(ProcEvent::Exec { pid: 210 }, 31);
        p.apply_at(ProcEvent::Fork { parent: 210, child: 220 }, 32);
        fake.set_env(220, 210, "/usr/bin/sh", "postinstall");
        fake.in_cgroup(220, agent);
        p.apply_at(ProcEvent::Exec { pid: 220 }, 33);
        let nested = format!("{agent}/install_script.220.220210");
        assert_eq!(join_all(&mut p, &fake, 40), joins(&[(220, &nested)]));
        let agent_session = p.tag(200).1.expect("the agent's session").session;
        p.apply_at(ProcEvent::Fork { parent: 210, child: 230 }, 50);
        fake.set(230, 210, "/usr/bin/sh");
        fake.in_cgroup(230, &nested);
        let t = p.tag(230).1.expect("a session");
        assert_eq!((t.kind, t.outer.map(|o| (o.kind, o.session))), (AgentKind::InstallScript, Some((AgentKind::ClaudeCode, agent_session))));
        p.apply_at(ProcEvent::Fork { parent: 210, child: 240 }, 51);
        fake.set(240, 210, "/usr/bin/git");
        fake.in_cgroup(240, agent);
        assert_eq!(kind(&mut p, 240), Some(AgentKind::ClaudeCode));
    }

    /// A child forked before its parent was moved stays in the cgroup it was
    /// forked in, so it is moved too: one lineage knew of by then, and one
    /// whose fork the connector reports later but timed before the move,
    /// down the generations. One forked after the move is in the cgroup
    /// already and is left.
    #[test]
    fn children_forked_before_their_parent_was_moved_are_moved_too() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = marked(&fake);
        p.apply_at(ProcEvent::Fork { parent: 100, child: 200 }, 10);
        fake.set(200, 100, AGENT);
        p.apply_at(ProcEvent::Exec { pid: 200 }, 11);
        p.apply_at(ProcEvent::Fork { parent: 200, child: 201 }, 12);
        fake.set(201, 200, AGENT);
        let root = "/claude_code.200.200100";
        assert_eq!(join_all(&mut p, &fake, 20), joins(&[(200, root), (201, root)]));
        p.apply_at(ProcEvent::Fork { parent: 200, child: 202 }, 15);
        fake.set(202, 200, AGENT);
        p.apply_at(ProcEvent::Fork { parent: 200, child: 203 }, 25);
        fake.set(203, 200, AGENT);
        fake.in_cgroup(203, root);
        assert_eq!(join_all(&mut p, &fake, 30), joins(&[(202, root)]));
        p.apply_at(ProcEvent::Fork { parent: 202, child: 204 }, 26);
        fake.set(204, 202, AGENT);
        assert_eq!(join_all(&mut p, &fake, 40), joins(&[(204, root)]));
        assert!(join_all(&mut p, &fake, 50).is_empty());
    }

    /// A process in a session's cgroup is never moved to another at the same
    /// depth, nor to one less deep: a child a script's root made with
    /// `CLONE_PARENT` that then runs the stand-in agent is a new agent
    /// session to lineage, but it stays in the script's cgroup and is judged
    /// as the script's.
    #[test]
    fn a_process_is_never_moved_out_of_a_stricter_cgroup() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        fake.set(120, 100, "/usr/bin/node");
        let mut p = marked(&fake);
        p.apply_at(ProcEvent::Fork { parent: 120, child: 150 }, 10);
        fake.set_env(150, 120, "/usr/bin/sh", "postinstall");
        p.apply_at(ProcEvent::Exec { pid: 150 }, 11);
        let root = "/install_script.150.150120";
        assert_eq!(join_all(&mut p, &fake, 20), joins(&[(150, root)]));
        p.apply_at(ProcEvent::Fork { parent: 120, child: 160 }, 30);
        fake.set(160, 120, AGENT);
        fake.in_cgroup(160, root);
        p.apply_at(ProcEvent::Exec { pid: 160 }, 31);
        assert!(join_all(&mut p, &fake, 40).is_empty(), "not moved");
        assert_eq!(kind(&mut p, 160), Some(AgentKind::InstallScript));
    }

    /// The sessions lineage finds running at the start, or again after lost
    /// events, are put in their cgroups too, root and members, so that one
    /// that started before the daemon, or while the connector dropped
    /// events, is marked from then on.
    #[test]
    fn the_sessions_found_at_the_seed_are_put_in_their_cgroups() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        fake.set(200, 100, AGENT);
        fake.set(300, 200, "/usr/bin/cat");
        let mut p = marked(&fake);
        let root = "/claude_code.200.200100";
        assert_eq!(join_all(&mut p, &fake, 5), joins(&[(200, root), (300, root)]));
        fake.set_env(150, 100, "/usr/bin/sh", "postinstall");
        p.rebuild();
        assert_eq!(join_all(&mut p, &fake, 6), joins(&[(150, "/install_script.150.150100")]));
    }

    /// A CI step's session, opened through the control socket, is held by
    /// its PID namespace and put in no cgroup; a script inside it is, as a
    /// session of its own, and lineage's tag, with the step around it, still
    /// says more.
    #[test]
    fn a_ci_step_is_put_in_no_cgroup_but_a_script_inside_it_is() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(1001, 1, "/opt/guard/bin/guard-session");
        fake.set(1002, 1001, "/opt/guard/bin/guard-session");
        fake.in_ns(1002, STEP_NS, true);
        let mut p = marked(&fake);
        let step = p.open_session(1001, 1002, AgentKind::CiStep).expect("opened");
        assert!(join_all(&mut p, &fake, 5).is_empty());
        start(&mut p, &fake, 1002, 1003, Image { path: "/bin/sh".into(), npm_lifecycle_event: Some("postinstall".into()), ..Image::default() });
        fake.in_ns(1003, STEP_NS, false);
        assert_eq!(join_all(&mut p, &fake, 10), joins(&[(1003, "/install_script.1003.1004002")]));
        let t = p.tag(1003).1.expect("the script's session");
        assert_eq!((t.kind, t.outer.map(|o| o.session)), (AgentKind::InstallScript, Some(step.session)));
    }

    const ROOT: &str = "/install_script.150.150120";

    /// systemd, the developer's shell, and npm.
    fn npm(fake: &Fake) {
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        fake.set(120, 100, "/usr/bin/node");
    }

    /// npm starts a stand-in install script, pid 150, its exec at 11 on the
    /// connector's clock.
    fn script_starts(p: &mut Procs<&Fake>, fake: &Fake) {
        p.apply_at(ProcEvent::Fork { parent: 120, child: 150 }, 10);
        fake.set_env(150, 120, "/usr/bin/sh", "postinstall");
        p.apply_at(ProcEvent::Exec { pid: 150 }, 11);
    }

    /// A fork the connector names npm's, at `ts`, its child in no session's
    /// cgroup: npm's own, or a child the script made with `CLONE_PARENT`
    /// before it was moved.
    fn npms_fork(p: &mut Procs<&Fake>, fake: &Fake, child: u32, ts: u64) {
        p.apply_at(ProcEvent::Fork { parent: 120, child }, ts);
        fake.set(child, 120, "/usr/bin/sh");
    }

    /// A root that may have run before its move, here because the fail-closed
    /// path answered an event between its exec and its move, may have made a
    /// child with `CLONE_PARENT` meanwhile, which the kernel left in no
    /// session's cgroup and the connector names as npm's. Every fork named
    /// npm's from the root's exec until its move is taken into its session,
    /// judged in it at once, and moved once the root is known to have run, and
    /// so is such a child's own child made the same way; a fork after every
    /// move is npm's own.
    #[test]
    fn a_root_answered_late_before_its_move_has_its_parents_forks_meanwhile_taken_in() {
        let fake = Fake::default();
        npm(&fake);
        let mut p = marked(&fake);
        script_starts(&mut p, &fake);
        npms_fork(&mut p, &fake, 160, 12);
        assert_eq!(kind(&mut p, 160), Some(AgentKind::InstallScript), "judged in the session at once");
        npms_fork(&mut p, &fake, 165, 13);
        assert_eq!(join_all_late(&mut p, &fake, 20, 15), joins(&[(150, ROOT)]), "an event answered late at 15");
        assert_eq!(join_all(&mut p, &fake, 21), joins(&[(160, ROOT), (165, ROOT)]), "the root may have run: moved");
        for pid in [160, 165] {
            assert_eq!(kind(&mut p, pid), Some(AgentKind::InstallScript), "{pid}");
        }
        npms_fork(&mut p, &fake, 170, 25);
        assert_eq!(kind(&mut p, 170), None, "npm's own, after every move");
        assert!(join_all(&mut p, &fake, 30).is_empty());
    }

    /// What the BPF programs' window map is given: each process judged in a
    /// session that is in no session's cgroup yet. The root until its move,
    /// and a fork taken in while its window's proof waits, with what is
    /// below it; then, once the root may have run, what was taken in until
    /// it is moved too; and nothing once every process is moved.
    #[test]
    fn the_processes_judged_in_a_session_before_their_move_are_listed() {
        let fake = Fake::default();
        npm(&fake);
        let mut p = marked(&fake);
        assert!(p.unmoved().is_empty());
        script_starts(&mut p, &fake);
        npms_fork(&mut p, &fake, 160, 12);
        p.apply_at(ProcEvent::Fork { parent: 160, child: 161 }, 12);
        fake.set(161, 160, "/usr/bin/sh");
        assert_eq!(p.unmoved(), [150, 160, 161], "the root, a fork taken in, and its child");
        // Its session's cgroup, for the window map's entry, once a process is
        // moved into it.
        let session = p.tag(160).1.expect("in the window's session").session;
        assert_eq!(p.session_cgroup(&session), None, "none made yet");
        assert_eq!(join_all_late(&mut p, &fake, 20, 15), joins(&[(150, ROOT)]));
        assert_eq!(p.session_cgroup(&session).as_deref(), Some(ROOT));
        assert_eq!(p.unmoved(), [160, 161], "taken in for good, not yet moved");
        assert_eq!(join_all(&mut p, &fake, 21), joins(&[(160, ROOT), (161, ROOT)]));
        assert!(p.unmoved().is_empty(), "every one moved");
        // Held until its move: what was taken in is given back.
        let fake = Fake::default();
        npm(&fake);
        let mut p = marked(&fake);
        script_starts(&mut p, &fake);
        npms_fork(&mut p, &fake, 160, 12);
        assert_eq!(p.unmoved(), [150, 160]);
        assert_eq!(join_all(&mut p, &fake, 20), joins(&[(150, ROOT)]));
        assert!(p.unmoved().is_empty(), "given back");
    }

    /// The same with the root held until its move: its program starts in the
    /// system's loader, the root file system is marked, and nothing was
    /// answered late. Its own code had not run, so the forks named npm's
    /// meanwhile were npm's own: judged in the session only until the move,
    /// then given back and never moved; one reported later but timed before
    /// the move is not taken in either.
    #[test]
    fn a_root_held_until_its_move_gives_back_its_parents_forks_meanwhile() {
        let fake = Fake::default();
        npm(&fake);
        let mut p = marked(&fake);
        script_starts(&mut p, &fake);
        npms_fork(&mut p, &fake, 160, 12);
        assert_eq!(kind(&mut p, 160), Some(AgentKind::InstallScript), "until the move");
        assert_eq!(join_all(&mut p, &fake, 20), joins(&[(150, ROOT)]));
        assert_eq!(kind(&mut p, 160), None, "given back");
        npms_fork(&mut p, &fake, 161, 13);
        assert_eq!(kind(&mut p, 161), None);
        assert!(join_all(&mut p, &fake, 21).is_empty());
    }

    /// Under inode marks nothing holds a root at its first open, so it may
    /// always have run before its move.
    #[test]
    fn under_inode_marks_a_root_may_have_run_before_its_move() {
        let fake = Fake::default();
        npm(&fake);
        let mut p = marked_with(&fake, false);
        script_starts(&mut p, &fake);
        npms_fork(&mut p, &fake, 160, 12);
        assert_eq!(join_all(&mut p, &fake, 20), joins(&[(150, ROOT)]));
        assert_eq!(join_all(&mut p, &fake, 21), joins(&[(160, ROOT)]));
        assert_eq!(kind(&mut p, 160), Some(AgentKind::InstallScript));
    }

    /// Nor does anything hold a root whose program does not start in the
    /// system's loader, or whose environment sets a loader variable, or that
    /// names a run path of its own, nor, for a script's session, one whose
    /// program is not root's alone; an agent's own program, whatever its owner,
    /// is held if it starts in the loader.
    #[test]
    fn a_root_not_starting_in_the_systems_loader_may_have_run_before_its_move() {
        use crate::procfs::Start;
        let not_held = [
            Start { system_loader: false, ..HELD },
            Start { loader_variables: true, ..HELD },
            Start { run_path: true, ..HELD },
            Start { roots_alone: false, ..HELD },
        ];
        for start in not_held {
            let fake = Fake::default();
            npm(&fake);
            fake.starts(150, start);
            let mut p = marked(&fake);
            script_starts(&mut p, &fake);
            npms_fork(&mut p, &fake, 160, 12);
            assert_eq!(join_all(&mut p, &fake, 20), joins(&[(150, ROOT)]), "{start:?}");
            assert_eq!(join_all(&mut p, &fake, 21), joins(&[(160, ROOT)]), "{start:?}");
        }
        let fake = Fake::default();
        npm(&fake);
        fake.starts(200, Start { roots_alone: false, ..HELD });
        let mut p = marked(&fake);
        p.apply_at(ProcEvent::Fork { parent: 100, child: 200 }, 10);
        fake.set(200, 100, AGENT);
        p.apply_at(ProcEvent::Exec { pid: 200 }, 11);
        p.apply_at(ProcEvent::Fork { parent: 100, child: 210 }, 12);
        fake.set(210, 100, "/usr/bin/git");
        assert_eq!(join_all(&mut p, &fake, 20), joins(&[(200, "/claude_code.200.200100")]));
        assert_eq!(kind(&mut p, 210), None, "the shell's own, the agent held");
    }

    /// A root that may have run can make a child, end, and leave the child to
    /// its reaper, here systemd, which the connector then names as the
    /// parent of the child's own child made with `CLONE_PARENT`, perhaps
    /// just before it reports the root's end. The reaper is watched from
    /// just before the root's end, and a copy of the orphan it was named the
    /// parent of since then is taken in, then moved, into the cgroup named
    /// by the root's start as read at its exec, though the root has ended.
    #[test]
    fn an_orphan_of_a_root_that_may_have_run_is_followed_to_its_reaper() {
        let fake = Fake::default();
        npm(&fake);
        let mut p = marked_with(&fake, false);
        script_starts(&mut p, &fake);
        p.apply_at(ProcEvent::Fork { parent: 150, child: 151 }, 12);
        fake.set(151, 1, "/usr/bin/sh");
        p.apply_at(ProcEvent::Fork { parent: 1, child: 152 }, 13);
        fake.set(152, 1, "/usr/bin/sh");
        assert_eq!(kind(&mut p, 152), None, "not known yet");
        p.apply_at(ProcEvent::Exit { pid: 150 }, 14);
        fake.gone(150);
        assert_eq!(kind(&mut p, 152), Some(AgentKind::InstallScript));
        assert_eq!(join_all(&mut p, &fake, 20), joins(&[(151, ROOT), (152, ROOT)]));
        p.apply_at(ProcEvent::Fork { parent: 1, child: 153 }, 25);
        fake.set(153, 1, "/usr/bin/sh");
        assert_eq!(kind(&mut p, 153), None, "systemd's own, after every move");
    }

    /// A window whose root may have run watches the reaper its
    /// orphans were given to only from the exit that gave them to it, and
    /// takes in from it only a child that runs an orphan's program, a copy
    /// of an orphan: the reaper's own children, forked before that exit, or
    /// running another program, stay the developer's; and a session process
    /// ending once the window has closed watches nothing.
    #[test]
    fn a_reaper_is_watched_only_from_the_exit_and_only_for_an_orphans_copy() {
        let fake = Fake::default();
        npm(&fake);
        fake.set(50, 1, "/usr/lib/systemd/systemd");
        let mut p = marked_with(&fake, false);
        script_starts(&mut p, &fake);
        fake.set(151, 150, "/usr/bin/python3");
        p.apply_at(ProcEvent::Fork { parent: 150, child: 151 }, 12);
        // The account's manager forks one running the orphan's program
        // before the root ends.
        fake.set(60, 50, "/usr/bin/python3");
        p.apply_at(ProcEvent::Fork { parent: 50, child: 60 }, 13);
        // The root ends 5 ms later; its child goes to the manager.
        fake.set(151, 50, "/usr/bin/python3");
        p.apply_at(ProcEvent::Exit { pid: 150 }, 5_000_000);
        fake.gone(150);
        fake.set(61, 50, "/usr/lib/systemd/systemd");
        p.apply_at(ProcEvent::Fork { parent: 50, child: 61 }, 5_000_010);
        fake.set(62, 50, "/usr/bin/python3");
        p.apply_at(ProcEvent::Fork { parent: 50, child: 62 }, 5_000_020);
        assert_eq!(kind(&mut p, 60), None, "the manager's own, before the exit");
        assert_eq!(kind(&mut p, 61), None, "the manager's own, its own program");
        assert_eq!(kind(&mut p, 62), Some(AgentKind::InstallScript), "a copy of the orphan");
        let root = "/install_script.150.150120";
        assert_eq!(join_all(&mut p, &fake, 6_000_000), joins(&[(62, root), (151, root)]));
        // The window has closed: a session process ending now watches nothing.
        fake.set(163, 151, "/usr/bin/python3");
        p.apply_at(ProcEvent::Fork { parent: 151, child: 163 }, 6_000_010);
        fake.in_cgroup(163, root);
        fake.set(163, 50, "/usr/bin/python3");
        p.apply_at(ProcEvent::Exit { pid: 151 }, 7_000_000);
        fake.gone(151);
        fake.set(64, 50, "/usr/bin/python3");
        p.apply_at(ProcEvent::Fork { parent: 50, child: 64 }, 7_000_010);
        assert_eq!(kind(&mut p, 64), None, "the window closed: the manager's own");
    }

    /// A fork the connector names the root's parent's whose
    /// child runs the parent's own program, not the root's, when the fork is
    /// applied, is the parent's own, and is never taken in; one running the
    /// root's program is.
    #[test]
    fn a_parents_own_fork_running_its_program_is_not_taken_in() {
        let fake = Fake::default();
        npm(&fake);
        let mut p = marked_with(&fake, false);
        script_starts(&mut p, &fake);
        fake.set(160, 120, "/usr/bin/node");
        p.apply_at(ProcEvent::Fork { parent: 120, child: 160 }, 12);
        fake.set(161, 120, "/usr/bin/sh");
        p.apply_at(ProcEvent::Fork { parent: 120, child: 161 }, 13);
        assert_eq!(kind(&mut p, 160), None, "npm's own");
        assert_eq!(kind(&mut p, 161), Some(AgentKind::InstallScript), "a copy of the root");
        assert_eq!(join_all(&mut p, &fake, 20), joins(&[(150, ROOT)]));
        assert_eq!(join_all(&mut p, &fake, 21), joins(&[(161, ROOT)]));
    }

    /// A root whose exec the connector dropped is found again
    /// by the rebuild, with no window; a process its parent is named as
    /// making since the root started, running the root's own program and in
    /// no session, may be a child it made with `CLONE_PARENT`, so it is put
    /// in the session too. One running the parent's program is not.
    #[test]
    fn after_a_rebuild_a_copy_of_a_root_beside_it_is_taken_in() {
        let fake = Fake::default();
        npm(&fake);
        let mut p = marked_with(&fake, false);
        fake.set_env(150, 120, "/usr/bin/sh", "postinstall");
        fake.set(160, 120, "/usr/bin/sh");
        fake.set(170, 120, "/usr/bin/node");
        p.rebuild();
        // npm forks twice after the seed, before the root is moved: a copy of
        // the root, taken in, and npm's own.
        let taken = p.take_joins();
        fake.set(180, 120, "/usr/bin/sh");
        p.apply_at(ProcEvent::Fork { parent: 120, child: 180 }, 15);
        fake.set(190, 120, "/usr/bin/node");
        p.apply_at(ProcEvent::Fork { parent: 120, child: 190 }, 16);
        for j in &taken {
            fake.in_cgroup(j.pid, &j.path);
            p.joined(j, 20, 0);
        }
        let mut j: Vec<(u32, String)> = taken.into_iter().map(|j| (j.pid, j.path)).collect();
        j.sort();
        j.dedup();
        assert_eq!(j, joins(&[(150, ROOT), (160, ROOT)]));
        assert_eq!(kind(&mut p, 160), Some(AgentKind::InstallScript));
        assert_eq!(kind(&mut p, 170), None, "npm's own");
        assert_eq!(join_all(&mut p, &fake, 21), joins(&[(180, ROOT)]), "the copy forked before the move");
        assert_eq!(kind(&mut p, 190), None, "npm's own");
        p.apply_at(ProcEvent::Fork { parent: 120, child: 200 }, 25);
        fake.set(200, 120, "/usr/bin/sh");
        assert_eq!(kind(&mut p, 200), None, "after every move: npm's own");
    }

    /// With the hierarchy, an exec is kept for the core limit
    /// if its process is in a session by its cgroup, as a child made with
    /// `CLONE_PARENT` is, not only by lineage; the developer's is not.
    #[test]
    fn an_exec_in_a_session_by_its_cgroup_is_kept_too() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = marked(&fake);
        p.keep_session_execs();
        p.apply_at(ProcEvent::Fork { parent: 100, child: 200 }, 10);
        fake.set(200, 100, AGENT);
        p.apply_at(ProcEvent::Exec { pid: 200 }, 11);
        let root = "/claude_code.200.200100";
        assert_eq!(join_all(&mut p, &fake, 20), joins(&[(200, root)]));
        p.apply_at(ProcEvent::Fork { parent: 100, child: 300 }, 30);
        fake.set(300, 100, "/usr/bin/git");
        fake.in_cgroup(300, root);
        p.apply_at(ProcEvent::Exec { pid: 300 }, 31);
        p.apply_at(ProcEvent::Fork { parent: 100, child: 400 }, 32);
        fake.set(400, 100, "/usr/bin/vim");
        p.apply_at(ProcEvent::Exec { pid: 400 }, 33);
        let pids: Vec<u32> = p.take_session_execs().iter().map(|k| k.pid).collect();
        assert_eq!(pids, [200, 300]);
    }

    /// A session's cgroup is named only once a process is
    /// moved into it, so a root never moved, as one inside a stricter
    /// session's cgroup, leaves nothing behind.
    #[test]
    fn a_root_never_moved_names_no_cgroup() {
        let fake = Fake::default();
        npm(&fake);
        let mut p = marked(&fake);
        script_starts(&mut p, &fake);
        assert_eq!(join_all(&mut p, &fake, 20), joins(&[(150, ROOT)]));
        p.apply_at(ProcEvent::Fork { parent: 120, child: 160 }, 30);
        fake.set(160, 120, AGENT);
        fake.in_cgroup(160, ROOT);
        p.apply_at(ProcEvent::Exec { pid: 160 }, 31);
        assert!(join_all(&mut p, &fake, 40).is_empty());
        let m = p.marking.as_ref().expect("marks");
        assert_eq!(m.paths.values().collect::<Vec<_>>(), [ROOT], "the script's alone");
        assert_eq!(m.tags.len(), 1);
    }

    /// The windows kept are counted for the fail-closed path,
    /// which lets no late read through while one is: none without marks or
    /// before a session starts, one from a script's root's start.
    #[test]
    fn the_windows_kept_are_counted() {
        let fake = Fake::default();
        npm(&fake);
        let mut p = marked(&fake);
        assert_eq!(p.windows_kept(), 0, "no session yet");
        script_starts(&mut p, &fake);
        assert!(p.windows_kept() >= 1, "a root that may not be moved yet");
        let unmarked = Procs::new(&fake, rules());
        assert_eq!(unmarked.windows_kept(), 0, "without marks");
    }

    /// Forks kept for a window that learns of their parent
    /// later are kept by parent, and past their bound the older half is
    /// forgotten; what is old is forgotten only now and then, not at every
    /// event.
    #[test]
    fn forks_kept_for_windows_are_bounded_and_forgotten_by_age() {
        let fake = Fake::default();
        npm(&fake);
        let mut p = marked(&fake);
        for n in 0..(MAX_RECENT as u32 + 1) {
            let pid = 10_000 + n;
            fake.set(pid, 100, "/usr/bin/cat");
            p.apply_at(ProcEvent::Fork { parent: 100, child: pid }, 1 + u64::from(n));
            p.apply_at(ProcEvent::Exit { pid }, 1 + u64::from(n));
        }
        let m = p.marking.as_ref().expect("marks");
        assert!(m.recent_len <= MAX_RECENT / 2 + 1, "{}", m.recent_len);
        assert_eq!(m.recent_len, m.recent.values().map(VecDeque::len).sum::<usize>());
        assert!(m.recent.get(&100).is_some_and(|q| q.back().is_some_and(|(k, _)| k.pid == 10_000 + MAX_RECENT as u32)), "the newest kept");
        p.apply_at(ProcEvent::Fork { parent: 100, child: 9_000 }, KEEP_FOR + PRUNE_EVERY + 100);
        let m = p.marking.as_ref().expect("marks");
        assert_eq!(m.recent_len, 1, "all but the last forgotten by age");
    }

    /// A window still waiting when the connector drops events, and lineage
    /// is read again, judges by `/proc` alone: what it had taken in, and its
    /// root, go into the session's cgroup all the same once the table is
    /// read, failing closed.
    #[test]
    fn a_windows_processes_are_moved_after_a_rebuild() {
        let fake = Fake::default();
        npm(&fake);
        let mut p = marked_with(&fake, false);
        script_starts(&mut p, &fake);
        npms_fork(&mut p, &fake, 160, 12);
        assert_eq!(kind(&mut p, 160), Some(AgentKind::InstallScript));
        p.rebuild();
        let mut j = join_all(&mut p, &fake, 20);
        j.dedup();
        assert_eq!(j, joins(&[(150, ROOT), (160, ROOT)]));
        assert_eq!(kind(&mut p, 160), Some(AgentKind::InstallScript), "by its cgroup");
    }

    /// A process can make its `/proc/PID/cgroup` unreadable,
    /// by a path in the unified hierarchy too long to print. Then Guard's
    /// hierarchy itself is asked which of its cgroups holds the process; if
    /// that cannot be said either, the process is judged as in a script's
    /// session, failing closed; and a read that failed is never kept.
    #[test]
    fn an_unreadable_cgroup_file_is_answered_by_the_hierarchy_and_never_kept() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = marked(&fake);
        p.apply_at(ProcEvent::Fork { parent: 100, child: 200 }, 10);
        fake.set(200, 100, AGENT);
        p.apply_at(ProcEvent::Exec { pid: 200 }, 11);
        let root = "/claude_code.200.200100";
        assert_eq!(join_all(&mut p, &fake, 20), joins(&[(200, root)]));
        for pid in [300, 301, 302] {
            p.apply_at(ProcEvent::Fork { parent: 100, child: pid }, 30);
            fake.set(pid, 100, AGENT);
            fake.cgroup_unreadable(pid, true);
        }
        fake.in_cgroup(300, root);
        fake.listed(300);
        assert_eq!(kind(&mut p, 300), Some(AgentKind::ClaudeCode), "by the hierarchy's own list");
        assert_eq!(kind(&mut p, 301), Some(AgentKind::InstallScript), "neither can say: failing closed");
        assert_eq!(kind(&mut p, 302), Some(AgentKind::InstallScript));
        fake.cgroup_unreadable(302, false);
        assert_eq!(kind(&mut p, 302), None, "read again once it can be: the developer's");
    }

    /// While a process's first thread is ending, its own `/proc/PID/cgroup`,
    /// that thread's, shows it in the root of every version 1 hierarchy, before
    /// its `stat` says the thread has ended. The thread that opened cannot be
    /// ending while its open waits, and fanotify names it (`FAN_REPORT_TID`),
    /// so its own file is read: a session's orphan is judged in its session,
    /// even after the root was read from the process's file, as the polkit path
    /// reads it; the developer's own process stays the developer's.
    #[test]
    fn a_process_whose_first_thread_is_ending_is_judged_by_the_opening_threads_cgroup() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = marked(&fake);
        p.apply_at(ProcEvent::Fork { parent: 100, child: 200 }, 10);
        fake.set(200, 100, AGENT);
        p.apply_at(ProcEvent::Exec { pid: 200 }, 11);
        let root = "/claude_code.200.200100";
        assert_eq!(join_all(&mut p, &fake, 20), joins(&[(200, root)]));
        // Children the agent made with CLONE_PARENT, named the shell's.
        for pid in [300, 400] {
            p.apply_at(ProcEvent::Fork { parent: 100, child: pid }, 30);
            fake.set(pid, 100, "/usr/bin/python3");
            fake.in_cgroup(pid, root);
            fake.first_thread_ending(pid);
        }
        assert_eq!(p.tag_thread(300, 301).1.map(|t| t.kind), Some(AgentKind::ClaudeCode), "by the opening thread's own file");
        assert_eq!(kind(&mut p, 400), None, "the process's own file shows the root");
        assert_eq!(p.tag_thread(400, 401).1.map(|t| t.kind), Some(AgentKind::ClaudeCode), "read again from the opening thread's");
        assert_eq!(p.tag_thread(400, 401).1.map(|t| t.kind), Some(AgentKind::ClaudeCode), "and kept");
        // The developer's own, its first thread ending too.
        p.apply_at(ProcEvent::Fork { parent: 100, child: 500 }, 31);
        fake.set(500, 100, "/usr/bin/cat");
        fake.first_thread_ending(500);
        assert_eq!(p.tag_thread(500, 501).1, None);
        assert_eq!(p.tag_thread(500, 500).1, None, "its first thread's own open");
    }

    /// A child and its own child, both forked before their
    /// parents were moved and both reported after the root's move, are both
    /// moved.
    #[test]
    fn every_generation_forked_before_a_move_is_moved() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = marked(&fake);
        p.apply_at(ProcEvent::Fork { parent: 100, child: 200 }, 10);
        fake.set(200, 100, AGENT);
        p.apply_at(ProcEvent::Exec { pid: 200 }, 11);
        let root = "/claude_code.200.200100";
        assert_eq!(join_all(&mut p, &fake, 20), joins(&[(200, root)]));
        p.apply_at(ProcEvent::Fork { parent: 200, child: 201 }, 12);
        fake.set(201, 200, AGENT);
        p.apply_at(ProcEvent::Fork { parent: 201, child: 202 }, 13);
        fake.set(202, 201, AGENT);
        assert_eq!(join_all(&mut p, &fake, 30), joins(&[(201, root), (202, root)]));
    }

    /// Without the hierarchy, nothing is moved and no cgroup is read.
    #[test]
    fn without_marks_nothing_is_moved_or_read() {
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(100, 1, "/usr/bin/bash");
        let mut p = seeded(&fake);
        p.apply_at(ProcEvent::Fork { parent: 100, child: 200 }, 10);
        fake.set(200, 100, AGENT);
        p.apply_at(ProcEvent::Exec { pid: 200 }, 11);
        assert!(p.take_joins().is_empty());
        p.apply_at(ProcEvent::Fork { parent: 100, child: 300 }, 30);
        fake.set(300, 100, AGENT);
        fake.in_cgroup(300, "/claude_code.200.200100");
        assert_eq!(kind(&mut p, 300), None);
    }

    /// A pid used again after an exit no event reported is a new image, so
    /// the old process's session does not carry over to it.
    #[test]
    fn a_pid_forked_again_is_a_new_image() {
        let fake = Fake::default();
        fake.set(100, 1, "/usr/bin/bash");
        fake.set(200, 100, AGENT);
        fake.set(300, 200, "/usr/bin/cat");
        let mut p = seeded(&fake);
        let old = p.known(300);
        // 300 ended unseen, and its pid came back under the developer's shell.
        p.apply(ProcEvent::Fork { parent: 100, child: 300 });
        assert_ne!(p.known(300), old);
        fake.set(300, 100, "/usr/bin/cat");
        p.apply(ProcEvent::Exec { pid: 300 });
        assert_eq!(kind(&mut p, 300), None);
    }

    /// With the exposed switch on, as the daemon asks: lineage told to read
    /// a program's file below listeners, with Guard's cgroups, seeded.
    fn exposed(fake: &Fake) -> Procs<&Fake> {
        let mut p = Procs::new(fake, rules());
        p.use_exposed();
        p.use_marks(HIERARCHY.into(), true);
        let running = p.scan();
        p.finish_seed(&running);
        p
    }

    /// A stand-in server: Python running `/srv/app.py`, its file (8, 77),
    /// below systemd, as the account.
    fn server(fake: &Fake, pid: u32) {
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.file(1, (8, 1));
        fake.set_launch(pid, 1, "/usr/bin/python3.12", "/srv/app.py", None);
        fake.file(pid, (8, 77));
        fake.runs_as(pid, (1000, 1000), Some(1000));
    }

    /// A child of `parent` that executes `path`, its file `file`.
    fn child(p: &mut Procs<&Fake>, fake: &Fake, parent: u32, pid: u32, path: &str, file: lineage::FileId, ts: u64) {
        p.apply_at(ProcEvent::Fork { parent, child: pid }, ts);
        fake.set(pid, parent, path);
        fake.file(pid, file);
        let users = fake.8.borrow().get(&parent).map_or((1000, 1000), |r| r.0);
        fake.runs_as(pid, users, Some(1000));
        p.apply_at(ProcEvent::Exec { pid }, ts + 1);
    }

    fn at(pid: u32, start: Option<u64>, file: Option<lineage::FileId>) -> ListenerAt {
        ListenerAt { pid, start, generation: None, file, provisional: false, root: false }
    }

    /// A listener marked, by its listen's record or a
    /// listing, makes each program it executes that is not its own code
    /// the root of an exposed session of
    /// its own, moved into its cgroup; its own file again, with its own
    /// script, keeps the mark. Only a running process with the start the
    /// record gives, in no session, is marked; a mark given again is said
    /// so.
    #[test]
    fn a_marked_listeners_children_are_exposed_roots_and_its_own_code_is_not() {
        let fake = Fake::default();
        server(&fake, 300);
        fake.set(400, 1, "/usr/bin/bash");
        let mut p = exposed(&fake);
        join_all(&mut p, &fake, 1);
        let start = (&fake).alive(300).map(|a| a.start);
        assert_eq!(p.mark_listener(&at(300, Some(start.unwrap() + 1), Some((8, 77)))), Heard::Gone, "another process with its number");
        assert_eq!(p.mark_listener(&at(300, start, Some((8, 77)))), Heard::Marked);
        assert_eq!(p.mark_listener(&at(300, start, Some((8, 77)))), Heard::Already);
        child(&mut p, &fake, 300, 301, "/bin/sh", (8, 10), 10);
        let shell = p.tag(301).1.expect("an exposed root");
        assert_eq!((shell.kind, shell.root_token.key.pid), (AgentKind::Exposed, 301));
        assert!(join_all(&mut p, &fake, 15).iter().any(|(pid, path)| *pid == 301 && path.starts_with("/exposed.301.")), "moved into a cgroup of its own");
        child(&mut p, &fake, 300, 302, "/bin/sh", (8, 10), 20);
        join_all(&mut p, &fake, 25);
        assert_ne!(p.tag(302).1.map(|t| t.session), Some(shell.session.clone()), "each child a session of its own");
        // Its own code: the same file and script, a worker it starts.
        p.apply_at(ProcEvent::Fork { parent: 300, child: 303 }, 30);
        fake.set_launch(303, 300, "/usr/bin/python3.12", "/srv/app.py", None);
        fake.file(303, (8, 77));
        p.apply_at(ProcEvent::Exec { pid: 303 }, 31);
        assert_eq!(kind(&mut p, 303), None, "its own code");
        child(&mut p, &fake, 303, 304, "/usr/bin/cat", (8, 11), 40);
        assert_eq!(kind(&mut p, 304), Some(AgentKind::Exposed), "what its worker runs is a root too");
        // The developer's shell, unmarked: its children are its own.
        child(&mut p, &fake, 400, 401, "/usr/bin/cat", (8, 11), 50);
        assert_eq!(kind(&mut p, 401), None);
        // A listener already in a session is not marked: its children stay
        // in that session.
        child(&mut p, &fake, 400, 500, AGENT, (8, 12), 60);
        fake.set_launch(501, 500, "/usr/bin/python3.12", "/srv/agent-server.py", None);
        p.apply_at(ProcEvent::Fork { parent: 500, child: 501 }, 70);
        p.apply_at(ProcEvent::Exec { pid: 501 }, 71);
        assert_eq!(p.mark_listener(&at(501, None, None)), Heard::InSession);
        child(&mut p, &fake, 501, 502, "/bin/sh", (8, 10), 80);
        assert_eq!(kind(&mut p, 502), Some(AgentKind::ClaudeCode));
        assert_eq!(p.mark_listener(&at(999, None, None)), Heard::Gone, "a process not running");
    }

    /// A marked listener's own child executed with npm's lifecycle variable is
    /// an exposed session's root, moved into an exposed cgroup whose entry
    /// refuses the sockets as good as root, and held by the exposed profile,
    /// which refuses a Python start-up file in the folder it starts in; never a
    /// script's session of its own held by a package's profile.
    #[test]
    fn a_listeners_child_named_as_a_script_is_an_exposed_root() {
        let fake = Fake::default();
        server(&fake, 300);
        let mut p = exposed(&fake);
        join_all(&mut p, &fake, 1);
        let start = (&fake).alive(300).map(|a| a.start);
        assert_eq!(p.mark_listener(&at(300, start, Some((8, 77)))), Heard::Marked);
        p.apply_at(ProcEvent::Fork { parent: 300, child: 320 }, 10);
        fake.set_env(320, 300, "/usr/bin/python3.12", "install");
        fake.file(320, (8, 78));
        fake.runs_as(320, (1000, 1000), Some(1000));
        p.apply_at(ProcEvent::Exec { pid: 320 }, 11);
        let tag = p.tag(320).1.expect("a root");
        assert_eq!((tag.kind, tag.outer.as_ref().map(|o| o.kind)), (AgentKind::Exposed, None));
        let joined = join_all(&mut p, &fake, 15);
        let (_, path) = joined.iter().find(|(pid, _)| *pid == 320).expect("moved into a cgroup of its own");
        assert!(path.starts_with("/exposed.320."), "{path}");
        let flags = u32::from_le_bytes(crate::outside::reads::session_entry(path, None)[..4].try_into().unwrap());
        assert_ne!(flags & crate::outside::reads::SESSION_ROOT_SOCKETS, 0, "the sockets as good as root refused by its entry");
        let pth = "/home/dev/proj/.venv/lib/python3.12/site-packages/evil.pth";
        let d = policy::persist::decide_on(policy::Platform::Linux, pth, Some(&tag), &policy::Code::UNKNOWN, Some("/home/dev/proj"));
        assert_eq!((d.would, d.rule), (model::Verdict::Deny, Some("R-013")), "a Python start-up file in its folder refused");
    }

    /// A listener whose program's file now is not the one its listen recorded,
    /// as after an exec between its listen and its mark, keeps no own code but
    /// the file recorded with no script it can match, so anything it executes
    /// is a root, its file now and the file recorded with its own script
    /// included.
    #[test]
    fn a_listener_whose_file_changed_since_its_listen_keeps_no_own_code() {
        let fake = Fake::default();
        server(&fake, 300);
        let mut p = exposed(&fake);
        join_all(&mut p, &fake, 1);
        let start = (&fake).alive(300).map(|a| a.start);
        assert_eq!(p.mark_listener(&at(300, start, Some((8, 66)))), Heard::Marked, "recorded (8, 66), runs (8, 77) now");
        p.apply_at(ProcEvent::Fork { parent: 300, child: 310 }, 10);
        fake.set_launch(310, 300, "/usr/bin/python3.12", "/srv/app.py", None);
        fake.file(310, (8, 77));
        p.apply_at(ProcEvent::Exec { pid: 310 }, 11);
        assert_eq!(kind(&mut p, 310), Some(AgentKind::Exposed), "its file now, with its script: a root");
        p.apply_at(ProcEvent::Fork { parent: 300, child: 311 }, 20);
        fake.set_launch(311, 300, "/usr/bin/python3.12", "/srv/app.py", None);
        fake.file(311, (8, 66));
        p.apply_at(ProcEvent::Exec { pid: 311 }, 21);
        assert_eq!(kind(&mut p, 311), Some(AgentKind::Exposed), "the file recorded, with its script: a root");
    }

    /// Reading a program's file costs an exec only below a marked listener,
    /// so with nothing marked, as with the switch off, nothing is read; and
    /// an interpreter whose script was not read keeps no own code but its
    /// file with no script, so anything it executes is a root.
    #[test]
    fn a_programs_file_is_read_only_below_a_listener() {
        let fake = Fake::default();
        server(&fake, 300);
        fake.set(400, 1, "/usr/bin/bash");
        let mut p = exposed(&fake);
        fake.files_read();
        child(&mut p, &fake, 400, 401, "/usr/bin/cat", (8, 11), 10);
        assert!(fake.files_read().is_empty(), "no listener above it: no file read");
        let start = (&fake).alive(300).map(|a| a.start);
        assert_eq!(p.mark_listener(&at(300, start, None)), Heard::Marked, "its file read now, where its record gave none");
        fake.files_read();
        child(&mut p, &fake, 300, 301, "/bin/sh", (8, 10), 20);
        assert_eq!(fake.files_read(), [301]);
        // Python with its script not read: none of its own code but its
        // file running no script.
        fake.set(600, 1, "/usr/bin/python3.12");
        fake.file(600, (8, 77));
        p.apply_at(ProcEvent::Fork { parent: 1, child: 600 }, 30);
        p.apply_at(ProcEvent::Exec { pid: 600 }, 31);
        assert_eq!(p.mark_listener(&at(600, (&fake).alive(600).map(|a| a.start), Some((8, 77)))), Heard::Marked);
        p.apply_at(ProcEvent::Fork { parent: 600, child: 601 }, 40);
        fake.set(601, 600, "/usr/bin/python3.12");
        fake.file(601, (8, 77));
        p.apply_at(ProcEvent::Exec { pid: 601 }, 41);
        assert_eq!(kind(&mut p, 601), Some(AgentKind::Exposed), "an interpreter whose script was not read: no own code");
    }

    /// A rebuild of lineage after a loss of the connector marks each
    /// listener again that still runs with the start it had, so that its
    /// children after the loss are still roots; one that ended is forgotten.
    #[test]
    fn a_rebuild_marks_again_the_listeners_that_still_run() {
        let fake = Fake::default();
        server(&fake, 300);
        server(&fake, 310);
        let mut p = exposed(&fake);
        for pid in [300, 310] {
            assert_eq!(p.mark_listener(&at(pid, (&fake).alive(pid).map(|a| a.start), Some((8, 77)))), Heard::Marked);
        }
        fake.gone(310);
        p.apply(ProcEvent::Exit { pid: 310 });
        p.rebuild();
        assert_eq!(p.listeners_marked(), 1);
        child(&mut p, &fake, 300, 301, "/bin/sh", (8, 10), 10);
        assert_eq!(kind(&mut p, 301), Some(AgentKind::Exposed));
    }

    /// A root listener's child is a session that is root, which is not
    /// contained, said in the journal and kept for its record; a listener
    /// marked until a listing could judge it has that mark taken away, and
    /// its children from then on are the developer's.
    #[test]
    fn a_root_listeners_child_is_said_not_contained_and_a_provisional_mark_can_go() {
        let fake = Fake::default();
        server(&fake, 300);
        fake.runs_as(300, (0, 0), Some(crate::procfs::LOGINUID_UNSET));
        fake.set(700, 1, "/usr/sbin/cupsd");
        fake.file(700, (8, 70));
        fake.runs_as(700, (0, 0), Some(crate::procfs::LOGINUID_UNSET));
        let mut p = exposed(&fake);
        p.warnings.clear();
        assert_eq!(p.mark_listener(&ListenerAt { root: true, ..at(300, (&fake).alive(300).map(|a| a.start), Some((8, 77))) }), Heard::Marked);
        child(&mut p, &fake, 300, 301, "/bin/sh", (8, 10), 10);
        assert_eq!(kind(&mut p, 301), Some(AgentKind::Exposed));
        assert!(p.warnings.iter().any(|w| w.contains("pid 301") && w.contains("NOT CONTAINED")), "{:?}", p.warnings);
        assert_eq!(p.started_root, [301]);
        let cups = ListenerAt { provisional: true, root: true, ..at(700, (&fake).alive(700).map(|a| a.start), Some((8, 70))) };
        assert_eq!(p.mark_listener(&cups), Heard::Marked);
        assert!(p.unmark_listener(700), "its provisional mark taken away");
        child(&mut p, &fake, 700, 701, "/usr/lib/cups/filter/stand-in", (8, 71), 20);
        assert_eq!(kind(&mut p, 701), None);
        assert!(!p.unmark_listener(300), "a mark that is not provisional stays");
        assert!(!p.unmark_listener(700), "nothing left to take");
    }

    const TIMEOUT: &str = "/usr/bin/timeout";
    const NICE: &str = "/usr/bin/nice";
    const MD5SUM: &str = "/usr/bin/md5sum";
    const CHRT: &str = "/usr/bin/chrt";
    const DASH: &str = "/usr/bin/dash";

    /// systemd and the developer's shell, and the handlers' files at their
    /// paths, each a package's: a browser, `timeout`, with `nice` on its
    /// list, and a viewer, `md5sum`.
    fn handlers_installed(fake: &Fake) {
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(50, 1, "/usr/bin/bash");
        for (path, file) in [(TIMEOUT, (8, 10)), (NICE, (8, 20)), (MD5SUM, (8, 30))] {
            fake.names(path, file, true);
        }
    }

    /// With the content switch on, as the daemon asks: the handlers built
    /// from their lines and the files checked at the start, Guard's cgroups,
    /// seeded.
    fn content(fake: &Fake) -> Procs<&Fake> {
        let lines: Vec<crate::content::Image> =
            ["browser=own:/usr/bin/timeout", "browser=child:/usr/bin/nice", "viewer=own:/usr/bin/md5sum"].iter().map(|l| crate::content::parse_handler(l).unwrap()).collect();
        let built = crate::content::build(&lines, &|p: &str| (&fake).path_ident(p).ok_or_else(|| "none".to_owned()));
        let mut p = Procs::new(fake, rules());
        p.use_handlers(built.handlers.into_iter().map(|(_, h)| h).collect(), None);
        p.use_packaged(built.files);
        p.use_marks(HIERARCHY.into(), true);
        let running = p.scan();
        p.finish_seed(&running);
        p
    }

    /// A content handler, named by its packaged files,
    /// is marked by its file at its path; what it runs that is not its
    /// own is a content root, moved into
    /// a cgroup of its own; a child on its list is in no session and what
    /// it runs is a root; another handler's own image is in no session and
    /// what that runs is a root; another file at the handler's path is a
    /// root. A program's file is read only at a handler's path, and who a
    /// process runs as never, as no content handler judges an image.
    #[test]
    fn a_content_handlers_children_are_content_roots_and_its_own_images_are_not() {
        let fake = Fake::default();
        handlers_installed(&fake);
        let mut p = content(&fake);
        join_all(&mut p, &fake, 1);
        fake.files_read();
        child(&mut p, &fake, 50, 60, TIMEOUT, (8, 10), 10);
        assert_eq!(kind(&mut p, 60), None, "the handler's own image");
        child(&mut p, &fake, 60, 61, DASH, (8, 40), 20);
        let shell = p.tag(61).1.expect("a content root");
        assert_eq!((shell.kind, shell.root_token.key.pid), (AgentKind::Content, 61));
        assert!(join_all(&mut p, &fake, 25).iter().any(|(pid, path)| *pid == 61 && path.starts_with("/content.61.")), "moved into a cgroup of its own");
        child(&mut p, &fake, 60, 62, NICE, (8, 20), 30);
        assert_eq!(kind(&mut p, 62), None, "a child on its list");
        child(&mut p, &fake, 62, 63, DASH, (8, 40), 40);
        assert_eq!(kind(&mut p, 63), Some(AgentKind::Content), "what the listed child runs");
        child(&mut p, &fake, 60, 64, MD5SUM, (8, 30), 50);
        assert_eq!(kind(&mut p, 64), None, "another handler's own image: no session");
        child(&mut p, &fake, 64, 65, DASH, (8, 40), 60);
        assert_eq!(kind(&mut p, 65), Some(AgentKind::Content), "what the other handler runs");
        child(&mut p, &fake, 60, 66, TIMEOUT, (8, 99), 70);
        assert_eq!(kind(&mut p, 66), Some(AgentKind::Content), "another file at the handler's path");
        // The developer's own: no session, and a file read at a handler's
        // path alone.
        fake.files_read();
        child(&mut p, &fake, 50, 70, "/usr/bin/cat", (8, 50), 80);
        assert_eq!(kind(&mut p, 70), None);
        assert!(fake.files_read().is_empty(), "no file read for a path no handler names");
        child(&mut p, &fake, 50, 71, TIMEOUT, (8, 10), 90);
        assert_eq!(fake.files_read(), vec![71]);
        // Who a process runs as is read for a content root alone, to say one
        // that runs as root.
        let read: Vec<u32> = fake.9.borrow().iter().copied().collect();
        assert!(read.iter().all(|pid| [61, 63, 65, 66].contains(pid)), "who a process runs as is read for content roots alone: {read:?}");
    }

    /// A handler's image is its path's file by device and inode, kept as a
    /// cache. An exec at the path of another file that the path names now, as
    /// after an upgrade, has the path checked again, once, and is the handler's
    /// own if it passes; a file the path does not name, as one bound over it in
    /// another mount namespace, is no own image, and is not checked; one that
    /// fails is no own image, and is checked once. Each of them marks by its
    /// path all the same, so what it starts is a content root.
    /// A rebuild of lineage keeps the new file.
    #[test]
    fn a_handlers_image_after_an_upgrade_is_its_new_file_once_checked_again() {
        let fake = Fake::default();
        handlers_installed(&fake);
        let mut p = content(&fake);
        fake.paths_checked();
        fake.names(TIMEOUT, (8, 11), true);
        child(&mut p, &fake, 50, 80, TIMEOUT, (8, 11), 10);
        assert_eq!(fake.paths_checked(), vec![TIMEOUT.to_owned()]);
        child(&mut p, &fake, 80, 81, TIMEOUT, (8, 11), 20);
        assert_eq!(kind(&mut p, 81), None, "the new file, checked, is its own");
        child(&mut p, &fake, 81, 82, DASH, (8, 40), 30);
        assert_eq!(kind(&mut p, 82), Some(AgentKind::Content));
        assert!(fake.paths_checked().is_empty(), "checked once");
        // A file the path does not name: it marks by its path, is no own
        // image, and is not checked.
        child(&mut p, &fake, 50, 84, TIMEOUT, (8, 12), 50);
        child(&mut p, &fake, 84, 85, DASH, (8, 40), 60);
        assert_eq!(kind(&mut p, 85), Some(AgentKind::Content), "marked by its path, so its child is a content root");
        child(&mut p, &fake, 80, 86, TIMEOUT, (8, 12), 65);
        assert_eq!(kind(&mut p, 86), Some(AgentKind::Content), "below the handler, another file at its path is a root");
        assert!(fake.paths_checked().is_empty());
        // One the path names that fails its check: no own image, and
        // checked once.
        fake.names(TIMEOUT, (8, 13), false);
        for (pid, ts) in [(87, 70), (89, 90)] {
            child(&mut p, &fake, 80, pid, TIMEOUT, (8, 13), ts);
            assert_eq!(kind(&mut p, pid), Some(AgentKind::Content), "a file that failed is no own image");
        }
        assert_eq!(fake.paths_checked(), vec![TIMEOUT.to_owned()], "a file that failed is checked once");
        // A rebuild keeps the file checked last.
        p.rebuild();
        child(&mut p, &fake, 50, 90, TIMEOUT, (8, 11), 100);
        child(&mut p, &fake, 90, 91, TIMEOUT, (8, 11), 110);
        assert_eq!(kind(&mut p, 91), None, "after a rebuild, the new file is its own");
    }

    /// After an upgrade replaced a running handler's file and the daemon
    /// started again, the seed finds it by its path as the kernel names a
    /// replaced file, `PATH (deleted)`, marks it, and what it starts from then
    /// on is a content root; its own replaced file, run again, is its own. A
    /// handler whose file never passed its check marks by its path too.
    #[test]
    fn a_handler_found_by_its_replaced_file_still_marks_after_a_restart() {
        let fake = Fake::default();
        handlers_installed(&fake);
        fake.set(60, 50, "/usr/bin/timeout (deleted)");
        fake.file(60, (8, 5));
        let mut p = content(&fake);
        assert_eq!(kind(&mut p, 60), None);
        join_all(&mut p, &fake, 1);
        child(&mut p, &fake, 60, 61, DASH, (8, 40), 10);
        assert_eq!(kind(&mut p, 61), Some(AgentKind::Content), "what the replaced handler starts after the restart");
        join_all(&mut p, &fake, 15);
        child(&mut p, &fake, 60, 62, "/usr/bin/timeout (deleted)", (8, 5), 20);
        assert_eq!(kind(&mut p, 62), None, "its own replaced file run again");
        child(&mut p, &fake, 62, 63, DASH, (8, 40), 30);
        assert_eq!(kind(&mut p, 63), Some(AgentKind::Content), "and what that starts");
        // A handler whose file failed its check at the start: marked by its
        // path all the same.
        let unconfirmed = Fake::default();
        handlers_installed(&unconfirmed);
        unconfirmed.names(MD5SUM, (8, 30), false);
        let lines: Vec<crate::content::Image> = ["browser=own:/usr/bin/timeout", "viewer=own:/usr/bin/md5sum"].iter().map(|l| crate::content::parse_handler(l).unwrap()).collect();
        let built = crate::content::build(&lines, &|path: &str| (&unconfirmed).packaged_ident(path).ok_or_else(|| "fails".to_owned()));
        assert!(built.said.iter().any(|s| s.contains("viewer=own:/usr/bin/md5sum is not confirmed")), "{:?}", built.said);
        let mut q = Procs::new(&unconfirmed, rules());
        q.use_handlers(built.handlers.into_iter().map(|(_, h)| h).collect(), None);
        q.use_packaged(built.files);
        let running = q.scan();
        q.finish_seed(&running);
        child(&mut q, &unconfirmed, 50, 70, MD5SUM, (8, 30), 40);
        child(&mut q, &unconfirmed, 70, 71, DASH, (8, 40), 50);
        assert_eq!(kind(&mut q, 71), Some(AgentKind::Content), "an unconfirmed handler's child is a content root");
    }

    /// An exec below a content handler is judged by the code-loading variables
    /// it sets that its process, the handler's, was not started with, so the
    /// developer's own environment, which the handler was started with, makes
    /// no helper a root; one added, or one whose value changed, does; one
    /// dropped does not; and an environment cut, the exec's or the handler's
    /// own, fails closed. The seed judges a running helper against its parent
    /// the same, and says each set of names once.
    #[test]
    fn a_handlers_own_environment_keeps_its_helpers_its_own() {
        const DEV: [&str; 2] = ["LD_LIBRARY_PATH=/opt/cuda/lib64", "NODE_OPTIONS=--max-old-space-size=8192"];
        let image = |parent: u32, path: &str, loading: &[&str], cut: bool| Image {
            ppid: parent,
            path: path.into(),
            loading: loading.iter().map(|v| (*v).to_owned()).collect(),
            environ_cut: cut,
            ..Image::default()
        };
        let procs = |fake: &'static Fake| {
            let lines: Vec<crate::content::Image> =
                ["browser=own:/usr/bin/timeout", "browser=child:/usr/bin/nice", "viewer=own:/usr/bin/md5sum"].iter().map(|l| crate::content::parse_handler(l).unwrap()).collect();
            let built = crate::content::build(&lines, &|path: &str| fake.path_ident(path).ok_or_else(|| "none".to_owned()));
            let mut p = Procs::new(fake, rules());
            p.use_handlers(built.handlers.into_iter().map(|(_, h)| h).collect(), None);
            p.use_packaged(built.files);
            let running = p.scan();
            p.finish_seed(&running);
            p
        };
        let fake: &'static Fake = Box::leak(Box::default());
        handlers_installed(fake);
        let mut p = procs(fake);
        let start = |p: &mut Procs<&Fake>, parent: u32, pid: u32, path: &str, file: lineage::FileId, loading: &[&str], cut: bool| {
            let ts = u64::from(pid) * 10;
            p.apply_at(ProcEvent::Fork { parent, child: pid }, ts);
            fake.0.borrow_mut().insert(pid, image(parent, path, loading, cut));
            fake.file(pid, file);
            p.apply_at(ProcEvent::Exec { pid }, ts + 1);
        };
        start(&mut p, 50, 60, TIMEOUT, (8, 10), &DEV, false);
        assert_eq!(kind(&mut p, 60), None, "the handler, started with the developer's own environment");
        for (pid, path, file) in [(61, TIMEOUT, (8, 10)), (62, NICE, (8, 20)), (63, MD5SUM, (8, 30))] {
            start(&mut p, 60, pid, path, file, &DEV, false);
            assert_eq!(kind(&mut p, pid), None, "{path} with the handler's own variables, as they are: its own");
        }
        start(&mut p, 61, 64, MD5SUM, (8, 30), &DEV, false);
        assert_eq!(kind(&mut p, 64), None, "and below its own helper, the same");
        start(&mut p, 60, 65, TIMEOUT, (8, 10), &["LD_LIBRARY_PATH=/opt/cuda/lib64", "LD_PRELOAD=/tmp/x.so", "NODE_OPTIONS=--max-old-space-size=8192"], false);
        assert_eq!(kind(&mut p, 65), Some(AgentKind::Content), "a variable added: a root");
        start(&mut p, 60, 66, NICE, (8, 20), &["LD_LIBRARY_PATH=/tmp", "NODE_OPTIONS=--max-old-space-size=8192"], false);
        assert_eq!(kind(&mut p, 66), Some(AgentKind::Content), "a value changed: a root");
        start(&mut p, 60, 67, MD5SUM, (8, 30), &["NODE_OPTIONS=--max-old-space-size=8192"], false);
        assert_eq!(kind(&mut p, 67), None, "one dropped: its own");
        start(&mut p, 60, 68, TIMEOUT, (8, 10), &DEV, true);
        assert_eq!(kind(&mut p, 68), Some(AgentKind::Content), "its environment cut: a root");
        start(&mut p, 50, 70, TIMEOUT, (8, 10), &DEV, true);
        assert_eq!(kind(&mut p, 70), None, "a handler whose own environment was cut");
        start(&mut p, 70, 71, NICE, (8, 20), &DEV, false);
        assert_eq!(kind(&mut p, 71), Some(AgentKind::Content), "below it any such variable: a root");
        start(&mut p, 70, 72, NICE, (8, 20), &[], false);
        assert_eq!(kind(&mut p, 72), None, "none set: its own");
        // The seed: a running handler started with the developer's
        // variables, its helper with the same, another with one more.
        let seeded: &'static Fake = Box::leak(Box::default());
        handlers_installed(seeded);
        seeded.0.borrow_mut().insert(80, image(50, TIMEOUT, &DEV, false));
        seeded.file(80, (8, 10));
        seeded.0.borrow_mut().insert(81, image(80, MD5SUM, &DEV, false));
        seeded.file(81, (8, 30));
        seeded.0.borrow_mut().insert(82, image(80, MD5SUM, &["LD_LIBRARY_PATH=/opt/cuda/lib64", "LD_PRELOAD=/tmp/x.so", "NODE_OPTIONS=--max-old-space-size=8192"], false));
        seeded.file(82, (8, 30));
        let mut q = procs(seeded);
        assert_eq!(kind(&mut q, 81), None, "at the seed, a helper with its handler's own variables: its own");
        assert_eq!(kind(&mut q, 82), Some(AgentKind::Content), "at the seed, one with another: a root");
        let said: Vec<&String> = q.warnings.iter().filter(|w| w.contains("LD_LIBRARY_PATH, NODE_OPTIONS") && w.contains("which load code")).collect();
        assert_eq!(said.len(), 1, "said once: {:?}", q.warnings);
    }

    /// An exec below a content handler with the loader's variables in its
    /// environment, its own image, a listed child or another handler's, is a
    /// content root; a mediator's every exec is a root, its own image included;
    /// and a content session that runs as root is said, as an exposed one is.
    #[test]
    fn the_loaders_variables_and_a_mediator_keep_nothing_out_of_every_session() {
        let fake = Fake::default();
        handlers_installed(&fake);
        fake.names(CHRT, (8, 70), true);
        let lines: Vec<crate::content::Image> = ["browser=own:/usr/bin/timeout", "browser=child:/usr/bin/nice", "viewer=own:/usr/bin/md5sum", "mediator=mediator:/usr/bin/chrt"]
            .iter()
            .map(|l| crate::content::parse_handler(l).unwrap())
            .collect();
        let built = crate::content::build(&lines, &|path: &str| (&fake).path_ident(path).ok_or_else(|| "none".to_owned()));
        let mut p = Procs::new(&fake, rules());
        p.use_handlers(built.handlers.into_iter().map(|(_, h)| h).collect(), None);
        p.use_packaged(built.files);
        p.use_marks(HIERARCHY.into(), true);
        let running = p.scan();
        p.finish_seed(&running);
        child(&mut p, &fake, 50, 60, TIMEOUT, (8, 10), 10);
        let loaded = |p: &mut Procs<&Fake>, parent: u32, pid: u32, path: &str, file: lineage::FileId, ts: u64| {
            p.apply_at(ProcEvent::Fork { parent, child: pid }, ts);
            fake.0.borrow_mut().insert(pid, Image { ppid: parent, path: path.into(), loading: vec!["LD_PRELOAD=/x.so".into()], ..Image::default() });
            fake.file(pid, file);
            p.apply_at(ProcEvent::Exec { pid }, ts + 1);
        };
        for (pid, path, file) in [(61, TIMEOUT, (8, 10)), (62, NICE, (8, 20)), (63, MD5SUM, (8, 30))] {
            loaded(&mut p, 60, pid, path, file, u64::from(pid) * 10);
            assert_eq!(kind(&mut p, pid), Some(AgentKind::Content), "{path} with the loader's variables");
        }
        // The mediator, started by the developer: its own image again, a
        // handler's own image and a program are each roots.
        child(&mut p, &fake, 50, 70, CHRT, (8, 70), 1000);
        assert_eq!(kind(&mut p, 70), None, "the mediator's own process");
        for (pid, path, file) in [(71, CHRT, (8, 70)), (72, MD5SUM, (8, 30)), (73, DASH, (8, 40))] {
            child(&mut p, &fake, 70, pid, path, file, 1000 + u64::from(pid) * 10);
            assert_eq!(kind(&mut p, pid), Some(AgentKind::Content), "{path} below the mediator");
        }
        // A content session as root: said.
        p.warnings.clear();
        fake.runs_as(60, (0, 0), None);
        p.apply_at(ProcEvent::Fork { parent: 60, child: 80 }, 2000);
        fake.set(80, 60, DASH);
        fake.runs_as(80, (0, 0), None);
        p.apply_at(ProcEvent::Exec { pid: 80 }, 2001);
        assert_eq!(kind(&mut p, 80), Some(AgentKind::Content));
        assert!(p.warnings.iter().any(|w| w.contains("a content session as root") && w.contains("NOT CONTAINED")), "{:?}", p.warnings);
        // The same program again: counted, not said again.
        p.warnings.clear();
        p.apply_at(ProcEvent::Fork { parent: 60, child: 81 }, 2010);
        fake.set(81, 60, DASH);
        fake.runs_as(81, (0, 0), None);
        p.apply_at(ProcEvent::Exec { pid: 81 }, 2011);
        assert_eq!(kind(&mut p, 81), Some(AgentKind::Content));
        assert!(!p.warnings.iter().any(|w| w.contains("a content session as root")), "said once: {:?}", p.warnings);
        assert!(p.started_root.contains(&81), "and counted");
    }

    /// The seed: a handler running before the daemon started, with a shell
    /// it started, puts the shell in a content session of its own, as live
    /// tracking would have; the handler stays in none; and a program's file
    /// is read at the scan only at a handler's path.
    #[test]
    fn the_seed_finds_a_running_handlers_children_in_content_sessions() {
        let fake = Fake::default();
        handlers_installed(&fake);
        fake.file(50, (8, 60));
        fake.set(60, 50, TIMEOUT);
        fake.file(60, (8, 10));
        fake.set(61, 60, DASH);
        fake.file(61, (8, 40));
        let p = &mut content(&fake);
        assert_eq!(kind(p, 60), None);
        let shell = p.tag(61).1.expect("a content session");
        assert_eq!((shell.kind, shell.root_token.key.pid), (AgentKind::Content, 61));
        let read = fake.files_read();
        assert!(read.contains(&60) && !read.contains(&50) && !read.contains(&61), "{read:?}");
    }

    /// A build script's flavour is the rule lineage made its session by,
    /// carried from its root's exec by its lineage name and its cgroup's leaf,
    /// so a Cargo build script whose root runs Python next stays Cargo's and a
    /// Python package's build is Python's, with no read of the root's file
    /// afterwards.
    #[test]
    fn a_build_scripts_flavour_is_carried_from_lineages_rule() {
        use crate::outside::reads::is_python_build;
        let rules = vec![
            RootRule { kind: AgentKind::BuildScript, matcher: Matcher::CargoBuildScript },
            RootRule { kind: AgentKind::BuildScript, matcher: Matcher::PythonBuild },
        ];
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(5500, 1, "/usr/bin/cargo");
        let mut p = Procs::new(&fake, rules);
        let running = p.scan();
        p.finish_seed(&running);
        let image = |path: &str| Image { path: path.into(), ..Image::default() };
        start(&mut p, &fake, 5500, 5501, image("/home/dev/p/target/debug/build/x-1/build-script-build"));
        let cargo = p.tag(5501).1.expect("a build script's session");
        // Its root runs Python next: still Cargo's.
        fake.0.borrow_mut().insert(5501, Image { ppid: 5500, ..image("/usr/bin/python3.12") });
        p.apply(ProcEvent::Exec { pid: 5501 });
        assert!(!is_python_build(&cargo.session), "made by Cargo's rule");
        start(&mut p, &fake, 5500, 5502, Image { build_env: Some("PIP_REQ_TRACKER".into()), ..image("/usr/bin/python3.12") });
        let python = p.tag(5502).1.expect("a Python package's build");
        assert_eq!(python.kind, AgentKind::BuildScript);
        assert!(is_python_build(&python.session), "by its lineage name");
        let leaf = crate::membership::leaf(AgentKind::BuildScript, 5502, 5502 * 1000 + 5500).unwrap();
        assert!(is_python_build(&leaf), "by its cgroup's leaf");
        crate::outside::reads::python_build_ended(&leaf);
        assert!(!is_python_build(&python.session), "both forgotten at its end");
    }

    /// By the default rules, a gem's `extconf.rb` run in the installed gem's
    /// folder starts a build script's session, held to the network as Cargo's
    /// is, and the same file in the developer's own project starts none.
    #[test]
    fn a_ruby_gems_build_is_a_build_scripts_session_by_the_default_rules() {
        let rules: Vec<RootRule> = crate::config::DEFAULT_ROOTS.iter().map(|r| crate::config::parse_root(r).unwrap()).collect();
        let fake = Fake::default();
        fake.set(1, 0, "/usr/lib/systemd/systemd");
        fake.set(5600, 1, "/usr/bin/ruby3.2");
        let mut p = Procs::new(&fake, rules);
        let running = p.scan();
        p.finish_seed(&running);
        let run = |cwd: &str| {
            let (path, args) = ("/usr/bin/ruby3.2", vec!["/usr/bin/ruby3.2".to_owned(), "-I/usr/lib/ruby".to_owned(), "extconf.rb".to_owned()]);
            let (script, real_script) = crate::procfs::script_of(path, &args, Some(cwd));
            Image { path: path.into(), args, script, real_script, cwd: Some(cwd.into()), ..Image::default() }
        };
        start(&mut p, &fake, 5600, 5601, run("/home/dev/work/my-gem/ext/my_gem"));
        assert_eq!(p.tag(5601).1, None, "the developer's own");
        start(&mut p, &fake, 5600, 5602, run("/var/lib/gems/3.2.0/gems/pg-1.5.9/ext"));
        let tag = p.tag(5602).1.expect("a gem's build");
        assert_eq!((tag.kind, tag.root_token.key.pid), (AgentKind::BuildScript, 5602));
        assert!(!crate::outside::reads::is_python_build(&tag.session));
        assert_eq!(p.tag(5600).1, None, "gem itself");
    }
}
