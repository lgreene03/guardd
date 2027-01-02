//! The daemon's side, on Linux: the programs loaded at the start, the
//! threads that keep their tables and read their ring buffer, and the
//! worker's telling of each record, under its rule, in the decision log
//! and in words (`tell.rs`).

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use model::{EventKind, Mode, Target};

use std::os::fd::AsFd;

use super::bulk;
use super::keep::{Keeper, WindowMap};
use super::load;
use super::places;
use super::progs;
use super::reads;
use super::queue::{self, Last, Offered, Owed, Queue, give_back, offer};
use super::record::{self, Event, Verdict};
use super::tell::{self, Limiter};
use crate::config::Config;
use crate::control::{Msg, Sessions};
use crate::decide::{self, Asked};
use crate::logging::Log;
use crate::procfs::Proc;
use crate::procs::{Procs, Writer};

/// What the log says when the programs are not loaded, with why after it;
/// `guard-setup.sh status` looks for these words.
pub const NOT_REFUSED: &str = "STARTS OUTSIDE THE SESSION ARE NOT REFUSED: a session can have the account's service manager, \
     a terminal multiplexer's server, gpg-agent or this machine's SSH server start a program outside itself, where nothing judges it";

/// What the log says when the place programs are not loaded, with why
/// after it; `guard-setup.sh status` looks for these words.
pub const PLACES_NOT_KEPT: &str = "A SESSION CAN TAKE THE PLACE OF A SOCKET MADE OUTSIDE IT: its removal and renaming of the account's socket files, \
     the session bus's, gpg-agent's and a terminal multiplexer's among them, are not refused";

/// What the log says when a socket file made outside every session could
/// not be kept, the place maps full; `guard-setup.sh status` looks for
/// these words.
pub const PLACES_FULL: &str = "A SOCKET'S PLACE COULD NOT BE KEPT: the place maps are full, so a socket file made outside every session is not kept from a session's removal";

/// What the log says when the pending map had no room for a stamp.
pub const PENDING_FULL: &str = "THE STAMPS OF GUARD'S BPF PROGRAMS HAD NO ROOM: until the daemon's lineage is applied past that moment, every process with no stamp \
     is judged a script's by the place and R-022's programs, so a process of yours may be refused a rename of a file R-022 names or a socket's place";

/// What the log says when the always-made counts map had no room to mark
/// a received Unix socket for its own later re-check, `unixrecvd` full.
pub const UNIXRECVD_FULL: &str = "A RECEIVED SOCKET'S MARK FOR ITS OWN LATER RE-CHECK COULD NOT BE MADE: such a Unix socket's own later send is not checked again against the names map, as if it had never been received";

/// What the log says when the start's survey cannot be had.
pub const SURVEY_FAILED: &str = "SOCKET FILES MADE BEFORE THE START ARE NOT KEPT: a session can remove or rename those bound before guardd-linux started";

/// What the log says when the sign-in program is not loaded.
pub const SIGN_IN_NOT_REFUSED: &str = "A SESSION CAN SIGN IN TO THIS MACHINE: its connections to this machine's SSH server are not refused (R-028)";

/// What the log says when the way to the bus proxy is not in place.
pub const PROXY_NOT_IN_PLACE: &str = "THE WAY TO GUARD'S BUS PROXY IS NOT IN PLACE: a session's connections to its bus are not sent to the proxy";

/// What the log says when the received-socket group is not loaded, with
/// why after it.
pub const RECEIVED_NOT_CAUGHT: &str = "A SESSION'S RECEIPT OF A SOCKET ALREADY CONNECTED OR BOUND TO ANYTHING THE NAMES MAP NAMES IS NOT CAUGHT: the account's user manager's own private socket \
     under R-017, a forwarded agent's under R-007 and the Docker socket among them are refused or told to a session that connects to them directly, never to one that only receives a socket \
     already connected to one";

/// What the log says when R-022's rename and link programs are not loaded,
/// with why after it; `guard-setup.sh status` looks for these words.
pub const READS_NOT_REFUSED: &str = "A SCRIPT CAN RENAME OR LINK THE FILES IT MAY NOT READ: an install or build script's renames, links and exchanges of the files R-022 names \
     are not refused, so a file given another name so is known by what the daemon has learnt alone, and a script's opens wait for notes left unread (R-022)";

/// What the log says when they are: `guard-setup.sh status` looks for these
/// words too.
pub const READS_REFUSED: &str = "a script's renames, links and exchanges of the files R-022 names refused by Guard's BPF programs (readsmove, readslink), \
     so a script's opens wait for no notes for R-022";

/// What the log says when the folders above the paths closed to sessions
/// are held (R-026), with how many after it: every one wanted, in enforce
/// mode. Not from a CI step's own commands, which a PID namespace holds and no
/// cgroup, so the programs see them in no session: the self-hosted runner's
/// install and started hook warn whatever this says.
pub const CLOSED_HELD: &str = "the folders above the paths closed to sessions are held from the renaming of the scripts and agents a session starts \
     by Guard's BPF place programs, though not from a CI step's own commands, which no cgroup holds (R-026)";

/// What the log says when they are not, with why after it.
pub const CLOSED_NOT_HELD: &str = "THE FOLDERS ABOVE THE PATHS CLOSED TO SESSIONS ARE NOT HELD: a session may rename one and put a folder of its own in its place, \
     which a program outside every session, as a self-hosted runner, would then read by its path (R-026)";

/// What the log says when the BPF layer's start panicked, with what after
/// it: the daemon runs without the programs.
pub const START_PANICKED: &str = "Guard's BPF layer panicked at its start, so none of its programs is loaded and guardd-linux runs without them";

/// What the log says when a thread of the BPF layer panicked, with what
/// after it; the daemon and its fanotify groups go on.
pub const TABLES_STOPPED: &str = "THE TABLES OF GUARD'S BPF PROGRAMS ARE NO LONGER KEPT: their thread panicked, so the programs judge by the tables as they last were, \
     and the folders above the paths closed to sessions stay held as they last were, each until its own end, none brought up to date";
pub const RING_STOPPED: &str = "THE RECORDS OF GUARD'S BPF PROGRAMS ARE NO LONGER READ: their thread panicked, so their refusals go on and are told no more";
pub const TELLING_STOPPED: &str = "THE RECORDS OF GUARD'S BPF PROGRAMS ARE NO LONGER TOLD: telling one panicked, so their refusals go on and are told no more";
pub const WINDOW_STOPPED: &str = "THE WINDOW MAP OF GUARD'S BPF PROGRAMS IS NO LONGER KEPT: writing it panicked, so a process a window holds before its move is seen in no session \
     by the programs but by its stamp";
/// The stamps not running.
pub const STAMPS_OFF: &str = "THE FORK AND EXEC STAMPS OF GUARD'S BPF PROGRAMS DO NOT RUN: a script's root the daemon has not yet moved into its session is judged by the place \
     and R-022's programs by the session it was started in, as before the stamps, until its move";
pub const LINEAGE_STOPPED: &str = "THE LINEAGE MAP OF GUARD'S BPF PROGRAMS IS NO LONGER WRITTEN: writing it panicked, so its word is withdrawn and from now on no process \
     is judged by its stamp, a script's root not yet moved judged by the session it was started in until its move";

/// What the log says when R-029's program is not loaded, with why after it.
pub const PROC_NOT_REFUSED: &str = "A SESSION CAN READ THE ENVIRONMENT OF YOUR PROCESSES OUTSIDE IT: its reads of the environment and auxiliary vector \
     of a process outside it through /proc are not refused, so what you exported in a shell, or a server was started with, is a session's to read (R-029)";

/// What the log says when R-014's programs are not loaded, with why after
/// it.
pub const BULK_NOT_COUNTED: &str = crate::outside::bulk::NOT_COUNTED;

/// The words for a group of programs that does not run.
pub fn not_running(g: load::Group) -> &'static str {
    match g {
        load::Group::Received => RECEIVED_NOT_CAUGHT,
        load::Group::Places => PLACES_NOT_KEPT,
        load::Group::SignIn => SIGN_IN_NOT_REFUSED,
        load::Group::Reads => READS_NOT_REFUSED,
        load::Group::Stamps => STAMPS_OFF,
        load::Group::Proc => PROC_NOT_REFUSED,
        load::Group::Bulk => BULK_NOT_COUNTED,
        load::Group::Exposed => crate::exposed::LISTING_ALONE,
        load::Group::Net => super::netrun::NET_NOT_JUDGED,
        load::Group::NetNames => super::netrun::NAMES_UNKNOWN,
        load::Group::NetSent => super::netrun::SENT_NOT_COUNTED,
        load::Group::Hold => HOLD_NOT_REFUSED,
        load::Group::Signals => SIGNALS_NOT_JUDGED,
        load::Group::Attach => ATTACH_NOT_JUDGED,
        load::Group::Guard => GUARD_FILES_NOT_KEPT,
        load::Group::GuardSignals => GUARD_SIGNALS_NOT_JUDGED,
        load::Group::Evade => EVADE_NOT_JUDGED,
        load::Group::Devices => DEVICES_NOT_JUDGED,
        load::Group::Modules => MODULES_NOT_JUDGED,
        load::Group::Proxy | load::Group::Core => PROXY_NOT_IN_PLACE,
    }
}

/// What the log says when R-033's dumping signal program is not loaded
/// although it was asked for, with why after it: the dump, which can hold
/// what a process has open and its environment, is not stopped from being
/// made to order.
pub const SIGNALS_NOT_JUDGED: &str = "A SESSION'S SIGNAL THAT MAKES A PROCESS OF YOURS DUMP ITS MEMORY IS NOT JUDGED: it is neither told nor refused, so what the dump \
     holds, a process's open files' contents and its environment among them, can be had by a session (R-033)";

/// The same for R-033's attach program, which only loads when asked for.
pub const ATTACH_NOT_JUDGED: &str = "A SESSION'S ATTACH TO A PROCESS OF YOURS IS NOT JUDGED BY GUARD: ptrace, /proc/PID/mem, process_vm_readv and pidfd_getfd are Yama's to refuse \
     alone, and Yama lets a session reach a process that named any tracer, or one in a user namespace your account made (R-033)";

/// What the log says when Guard's own places could not all be held for the
/// programs that keep a session from changing them, with each one that could
/// not and why: those that could not are not judged until the next survey,
/// five seconds on, finds them.
pub const GUARD_NOT_HELD: &str = "SOME OF GUARD'S OWN FILES OR FOLDERS ARE NOT KEPT FROM A SESSION'S RENAMING, REMOVAL OR CHANGE (R-008)";

/// The start's line on how many of Guard's own places are held.
pub const GUARD_HELD: &str = "R-008: Guard's own files, the folders that are its own and the folders above them held for the programs that keep a session from renaming, removing \
     or changing them";

/// What the log says when R-008's programs for Guard's own files are not
/// loaded although they were asked for, with why after it: a session's
/// rename, removal and change of mode, owner or size of them is not judged,
/// and only the open that writes them is refused.
pub const GUARD_FILES_NOT_KEPT: &str = "A SESSION'S RENAMING, REMOVAL AND CHANGE OF MODE, OWNER OR SIZE OF GUARD'S OWN FILES IS NOT JUDGED: it is neither told nor refused, so a session that is root \
     can change what guardd-linux and its installer keep, and only an open that writes one is refused (R-008)";

/// The same for R-008's program for a signal to one of Guard's own programs.
pub const GUARD_SIGNALS_NOT_JUDGED: &str = "A SESSION'S SIGNAL TO ONE OF GUARD'S OWN PROGRAMS IS NOT JUDGED: it is neither told nor refused, so a session that is root can stop or \
     pause guardd-linux or another of Guard's programs by a signal (R-008)";

/// What the log says when R-046's program for a run from an open file is not
/// loaded although it was asked for, with why after it.
pub const EVADE_NOT_JUDGED: &str = "A SESSION'S RUN OF A PROGRAM FROM AN OPEN FILE AND ITS SET OF A LARGE FILE ATTRIBUTE ARE NOT JUDGED, WHERE ASKED FOR: they are neither told nor refused, so a \
     program held only in memory can be run by a session, and a payload kept in an attribute, with nothing to say which it was (R-046)";

/// What the log says when the Guard programs are not loaded although
/// `--trace-programs` asked for them, with why after it.
pub const TRACE_NOT_JUDGED: &str = "A SESSION'S CHANGE TO A RECORD OF WHAT HAPPENED, ITS TIMES NAMED AND ITS MODE, OWNER AND SIZE, IS NOT JUDGED: it is neither told nor refused, so a session \
     can make a history or a log of the system's look older or newer than it is (R-044)";

/// What the log says when R-102's program for a session's open of a device
/// node is not loaded although a setting asked for it, with why after it: no
/// input, video, sound or framebuffer device and no block device or kernel
/// memory is judged.
pub const DEVICES_NOT_JUDGED: &str = "A SESSION'S OPEN OF A DEVICE NODE IS NOT JUDGED: it is neither told nor refused, so a session can open an input, video, sound or framebuffer device, \
     or write a disk or the machine's memory, and only the developer's own care stops it (R-102)";

/// What the log says when R-047's program is not loaded although
/// `--module-loads` asked for it, with why after it.
pub const MODULES_NOT_JUDGED: &str = "A REQUEST BY CODE FROM OUTSIDE THAT THE KERNEL LOAD A MODULE IS NOT JUDGED: it is neither told nor refused, so a remote login, a listener's or \
     content handler's child or a package script can have the kernel load a module the machine was not using (R-047)";

/// What the log says when the tripwire's hold program is not loaded, with
/// why after it.
pub const HOLD_NOT_REFUSED: &str = "a SIGCONT to a session the tripwire holds paused is not refused, so one sent from outside it lasts until the next second's stop";

/// How often the tables are made again from the machine's files.
const TABLES_EVERY: Duration = Duration::from_secs(5);

/// What the log says when the listen program's records cannot be kept for
/// the remote kind: a login's own shell may then be refused what its own
/// sshd process listened on before its move, its forwarded agent among it.
pub const LISTENERS_NOT_KEPT: &str = "the listen program's records of a remote login's listeners cannot be taken away at its move, so its own processes may be refused what it listened on before it";

/// Why each name is judged, by its bytes.
pub type Reasons = Arc<Mutex<HashMap<Vec<u8>, &'static str>>>;

/// The programs, running.
pub struct Running {
    pub window: WindowMap,
    /// The listen program's records, for a remote login's root moved into
    /// its session (`keep::ListenersMap`): kept only with the remote switch
    /// on, and with none the BPF programs run all the same.
    pub listeners: Option<super::keep::ListenersMap>,
    /// How far lineage is applied, for the stamps' judgement, written by the
    /// worker after each read of the connector.
    pub lineage: super::keep::LineageMap,
    pub reasons: Reasons,
    pub attached: Vec<&'static str>,
    pub reused: Vec<&'static str>,
    /// Each group of programs that does not run, and why.
    pub failed: Vec<(load::Group, String)>,
    /// Whether the socket files made before the start are kept, or why not.
    pub survey: Result<(), String>,
    /// The records waiting for the worker.
    pub queue: Arc<Queue>,
    /// Nanoseconds in a clock tick, for the records' starts.
    pub ns_per_tick: u64,
    /// The sessions map, for the hierarchy to tell each session's cgroup
    /// made and removed (`reads.rs`).
    pub sessions: reads::SessionsMap,
    /// Whether R-022's rename and link programs run, so that a script's
    /// opens wait for no notes for R-022 (`script_reads::waits_for_notes`).
    pub reads_on: bool,
    /// Why those programs do not refuse a session's move of a folder that
    /// holds credentials (`kept.rs`), where they do not.
    pub no_kept: Option<String>,
    /// The start's line on how the programs run, and each group the kernel
    /// would not take as BPF LSM programs, with why.
    pub forms: String,
    pub not_lsm: Vec<(load::Group, String)>,
    /// Which programs that refuse run as tracing programs on a model that
    /// may preempt them, and their groups, for the status.
    pub skippable: String,
    pub skippable_groups: Vec<&'static str>,
    /// With paths closed to sessions, how many folders above them are held
    /// from a session's renaming, or why none is; and each held, named, for
    /// the telling.
    pub closed: Option<Result<usize, String>>,
    pub closed_known: ClosedKnown,
    /// With R-008's programs for Guard's own files or programs asked for,
    /// how many of Guard's own places are held, or why not all are; and each
    /// named, for the telling.
    pub guard_held: Option<Result<usize, String>>,
    pub guard_known: GuardKnown,
    /// R-014's keeper: each outermost session's slot and project, and the
    /// counters mapped, which the daemon counts opens for writing in, none
    /// where its maps could not be had; whether a file's birth is read in
    /// the kernel (`bulk.rs`); and the judge of build folders, off the
    /// worker.
    pub bulk: Option<Bulk>,
    pub bulk_birth: bool,
    pub judges: Option<Judges>,
    /// With the exposed switch on, the exposed program's records, for the
    /// worker to read itself after each read of the connector, or why there
    /// are none; None with the switch off.
    pub listens: Option<Result<Listens, String>>,
    /// With the network layer's judges running, the names sessions' own
    /// lookups gave each address, for its told lines (`netrun.rs`).
    pub naming: Option<Arc<Mutex<super::netrun::Naming>>>,
    /// With them running, their tables, for who holds a port, for a
    /// refusal's line.
    pub net: Option<Arc<super::netrun::NetTables>>,
}

/// The network layer's start line, where its judges run.
pub const NET_JUDGED: &str = "R-023: a session's connections and sends judged by Guard's BPF programs (netconn, netsend) by where they go, \
     this machine's listeners by who holds them, and its lookups sent to Guard's forwarder of names";

/// The exposed program's ring buffer, mapped for the worker, and its count
/// of listens lost.
pub struct Listens {
    ring: super::ring::Ring,
    lost: std::os::fd::OwnedFd,
    /// The exposed program itself, where it runs as a tracing program,
    /// whose skipped runs are listens not recorded.
    skips: Option<std::os::fd::OwnedFd>,
    sys: Arc<crate::outside::sys::Sys>,
    cpus: usize,
    /// Nanoseconds in a clock tick, as `/proc/PID/stat` counts a start.
    pub ns_per_tick: u64,
    /// Records that could not be read, since the start.
    pub unread: u64,
}

impl Listens {
    /// Every listen recorded since the last call, in the order written.
    pub fn take(&mut self) -> Vec<super::listens::Listen> {
        let mut out = Vec::new();
        for r in self.ring.drain() {
            match super::listens::parse(&r) {
                Ok(l) => out.push(l),
                Err(_) => self.unread += 1,
            }
        }
        out
    }

    /// The listens the ring had no room for since the program was loaded,
    /// summed over every CPU, and, where it runs as a tracing program, its
    /// runs the kernel skipped, each a listen not recorded; 0 for a count that
    /// cannot be read.
    pub fn lost(&self) -> u64 {
        let full = match self.sys.lookup(self.lost.as_fd(), &0u32.to_le_bytes(), 8 * self.cpus) {
            Ok(Some(v)) => load::per_cpu_sum(&v),
            _ => 0,
        };
        let skipped = self.skips.as_ref().and_then(|fd| self.sys.prog_misses(fd.as_fd()).ok()).unwrap_or(0);
        full.saturating_add(skipped)
    }
}

/// R-014's keeper, shared by the sessions map's sink, the worker's opens
/// and the telling, all on the worker's thread.
pub type Bulk = Rc<RefCell<bulk::Keeper<bulk::LinuxMaps>>>;

/// A build folder for the judge to look beside for a project marker: by
/// the handles a program's ask gave, or by the path an open for writing
/// met it at.
pub enum Judge {
    Handle { dev: u32, ino: u64, generation: u32, parent_ino: u64, parent_generation: u32, ext4: bool },
    Path(Vec<u8>),
}

/// The judge's queue, bounded: an ask it has no room for is dropped, and
/// the programs ask again at the next change below the folder.
pub type Judges = std::sync::mpsc::SyncSender<Judge>;
pub const JUDGES: usize = 256;

/// What the log says of each judgement, for the journal.
pub const JUDGED_MARKER: &str = "R-014: a build folder judged with a project marker beside it, so what is below it is not counted";
pub const JUDGED_NONE: &str = "R-014: a build folder judged with no project marker beside it, so what is below it counts";

/// The folders held for the paths closed to sessions, by device and inode,
/// named (`keep::ClosedHolds`).
pub type ClosedKnown = Arc<Mutex<HashMap<(u32, u64), places::Known>>>;

/// The paths of Guard's own places, by device and inode, as the last survey
/// found them (`keep::GuardHolds`), for the telling.
pub type GuardKnown = Arc<Mutex<HashMap<(u32, u64), Vec<u8>>>>;

/// Load the programs, for Guard's hierarchy named `hierarchy`, whose
/// session cgroups now are `cgroups`, each a path, identifier and outer
/// one's, and start the threads that keep their tables and read their
/// records, which are sent to the worker through `tx`; the runs the kernel
/// skips of those that refuse attached as tracing programs are counted in
/// `skipped`, the folders R-014's moved map holds in `moved_marks`, and how
/// many times the received group's own mark could not be made for want of
/// room in `unixrecvd_marks`.
#[allow(clippy::too_many_arguments)]
pub fn start(
    config: &Config,
    hierarchy: Option<&str>,
    cgroups: &[(String, u64, Option<u64>)],
    log: &Log,
    tx: mpsc::Sender<Msg>,
    skipped: Arc<load::Skips>,
    stopped: Arc<load::Stopped>,
    moved_marks: Arc<std::sync::atomic::AtomicU64>,
    unixrecvd_marks: Arc<std::sync::atomic::AtomicU64>,
) -> Result<Running, String> {
    if !config.outside {
        return Err("--outside off was given".into());
    }
    let name = hierarchy.ok_or("no cgroup hierarchy of Guard's could be had, and the programs tell a session by it")?;
    let cgroup = std::fs::read_to_string("/proc/self/cgroup").map_err(|e| format!("cannot read /proc/self/cgroup: {e}"))?;
    let hid = load::hierarchy_id(&cgroup, name).ok_or_else(|| format!("/proc/self/cgroup names no hierarchy {name}"))?;
    let root_sockets = crate::exposed::root_sockets(config);
    // The network layer's, with its switch on alone, built for this
    // daemon's namespace and its forwarder's ports.
    let net_conf = if config.network.on() {
        match super::netrun::net_inode() {
            Some(netns) => Some(super::net::NetConf { netns, fwd_base: config.network.dns_port, fwd_count: super::net::forwarder_ports(&config.network.switches).len() as u16 }),
            None => {
                log.warning(format!("{}: this daemon's network namespace cannot be read", super::netrun::NET_NOT_JUDGED));
                None
            }
        }
    } else {
        None
    };
    let mut prepared = load::prepare(hid, config.mode == Mode::Observe, config.session_bus, config.test_pending_max.unwrap_or(progs::PENDING_MAX as u32), config.exposed.on(), root_sockets, net_conf)?;
    // R-033's two programs, each by its own setting; one that is off is not
    // loaded.
    let reach = load::reach_plan(config.signals, config.attach, config.mode == Mode::Observe);
    reach.apply(&mut prepared.kernel);
    // R-008's programs for Guard's own files and programs, each by its own
    // setting, off unless asked for.
    let guard = load::guard_plan(config.guard_files, config.guard_signals, config.mode == Mode::Observe);
    guard.apply(&mut prepared.kernel);
    // R-046's program for a run from an open file, by its setting.
    let evade = load::evade_plan(config.exec_by_fd, config.hidden_attributes, config.mode == Mode::Observe);
    evade.apply(&mut prepared.kernel);
    // What a session's change to a record of what happened is stamped with.
    let trace = load::trace_plan(config.trace_programs, config.mode == Mode::Observe);
    trace.apply(&mut prepared.kernel);
    // R-102's program, by its two settings: loaded where either class of
    // node is judged.
    let devices = load::device_plan(config.device_capture, config.device_raw, config.mode == Mode::Observe);
    devices.apply(&mut prepared.kernel);
    prepared.kernel.dev_raw_majors = load::raw_majors_now();
    // R-047's program, by its setting.
    let modules = load::reach_verdict(config.module_loads, config.mode == Mode::Observe);
    prepared.kernel.module_loads = modules.unwrap_or(Verdict::Told);
    // `--root-sockets all`: the sockets as good as root refused to every
    // session, read from no entry.
    prepared.kernel.root_all = crate::exposed::root_all(config);
    let settings = super::tables::settings_of(config, root_sockets);
    let mut keeper = Keeper::new(Arc::clone(&prepared.sys), &prepared.maps, settings, config.bus_proxy.clone(), hid).map_err(|e| format!("cannot keep the tables: {e}"))?;
    // No process outside every session judged by its stamp until the worker's
    // first read of the connector says how far lineage is applied: never
    // strict with the developer on what a run before left.
    let mut lineage = super::keep::LineageMap::new(Arc::clone(&prepared.sys), &prepared.maps).map_err(|e| format!("cannot keep the lineage map: {e}"))?;
    if let Some(e) = lineage.off() {
        log.warning(e);
    }
    // And withdrawn again at the daemon's end, a stop, a stall or a panic,
    // so the pinned programs judge none of the developer's processes by its
    // stamp while it is gone.
    if let Err(e) = super::keep::withdraw_at_end(Arc::clone(&prepared.sys), &prepared.maps) {
        log.warning(format!("the lineage map cannot be kept for the daemon's end, so for {} s after it a process made then may be judged a script's: {e}", progs::LIVE_NS / 1_000_000_000));
    }
    // The tables first, so that the programs' first call finds them.
    for e in keeper.sync() {
        log.warning(format!("a table of the BPF programs could not be put in place: {e}"));
    }
    // The socket files made before, kept before the place programs attach,
    // so that no refusal starts with the maps empty, and again once they keep
    // what is made, for those made in between.
    let before = survey_places(&prepared, hid, log);
    // The folders above the paths closed to sessions, each at its real path
    // too, held as a socket's are, before the place programs attach. A closed
    // path on a share is not looked at here, nor the folders above it opened:
    // the file system of it is marked by a thread of its own once the share
    // answers (`shares.rs`).
    let table = crate::shares::Table::read();
    let place = |p: &str| crate::shares::place(&table, &crate::shares::RealFs, p);
    let on_this_machine: Vec<String> = config.closed.iter().filter(|p| !matches!(place(p), crate::shares::Placed::Share(_))).cloned().collect();
    let closed = crate::config::with_real_paths(&on_this_machine, |p| match place(p) {
        crate::shares::Placed::Local { real, .. } => Some(real),
        _ => None,
    });
    let mut holds = if closed.is_empty() { None } else { Some(super::keep::ClosedHolds::new(Arc::clone(&prepared.sys), &prepared.maps, closed).map_err(|e| format!("cannot hold the closed paths' folders: {e}"))?) };
    if let Some(h) = &mut holds {
        for e in h.sync() {
            log.warning(format!("{CLOSED_NOT_HELD}: {e}"));
        }
    }
    // Guard's own places, in the guard map before its programs attach, so
    // that no refusal starts with the map empty; each held open, which raises
    // no permission event.
    let mut guard_holds = if guard.files.is_some() || guard.signals.is_some() || trace.trace.is_some() {
        let holds = super::keep::GuardHolds::new(Arc::clone(&prepared.sys), &prepared.maps, &config.test_guard_places).map_err(|e| format!("cannot hold Guard's own places: {e}"))?;
        Some(holds.with_trace(guard.files.is_some() || guard.signals.is_some(), trace.trace.map(|_| config.test_trace_places.clone())))
    } else {
        None
    };
    if let Some(h) = &mut guard_holds {
        for e in h.sync() {
            log.warning(format!("{GUARD_NOT_HELD}: {e}"));
        }
    }
    // R-022's names and the session cgroups now, before its programs
    // attach, so that their first call finds both: a session the sessions
    // map does not hold is judged the strict way, an agent's as a script's.
    let names = reads::fill_names(&prepared.sys, prepared.maps["readnames"].as_fd()).map(|_| ());
    // R-014's keeper first, which reads what a run before left in each
    // running session's entry, its start, before anything rewrites it; its
    // maps' failure fails its group alone.
    let bulk_keeper = prepared
        .bulk_maps
        .clone()
        .and_then(|()| bulk::LinuxMaps::new(Arc::clone(&prepared.sys), &prepared.maps))
        .map(|m| Rc::new(RefCell::new(bulk::Keeper::new(m))));
    if let Ok(k) = &bulk_keeper {
        k.borrow_mut().remember(cgroups);
    }
    // What no session may move, as a walk has given it by now, or as a run
    // before left it.
    let mut kept_map = super::keep::KeptMap::new(Arc::clone(&prepared.sys), &prepared.maps).map_err(|e| format!("cannot keep the map of folders no session may move: {e}"))?;
    for e in kept_map.sync() {
        log.warning(e);
    }
    let mut sessions = reads::SessionsMap::new(Arc::clone(&prepared.sys), load::dup(&prepared.maps["sessions"]).map_err(|e| format!("the sessions map's descriptor: {e}"))?);
    for e in sessions.fill(cgroups) {
        log.warning(e);
    }
    // R-014's: the generated folders' names, and each outermost session's
    // slot, before its programs attach; the counters mapped, so that the
    // daemon counts opens for writing in the same slots whether or not the
    // programs attach.
    let bulk_ready = match &bulk_keeper {
        Ok(k) => {
            for e in k.borrow_mut().fill(cgroups) {
                log.warning(e);
            }
            bulk::fill_generated(&prepared.sys, prepared.maps["genames"].as_fd()).map(|_| ())
        }
        Err(e) => Err(e.clone()),
    };
    let bulk_birth = prepared.kernel.bulk.as_ref().is_ok_and(|b| b.birth.is_ok());
    let judges = match prepared.maps.get("builds").map(load::dup) {
        Some(Ok(fd)) => Some(judge(Arc::clone(&prepared.sys), fd, log.clone())?),
        _ => None,
    };
    if let Some(Ok(fd)) = prepared.maps.get("moved").map(load::dup) {
        sweep(Arc::clone(&prepared.sys), fd, moved_marks, log.clone())?;
    }
    // The network layer's tables before its programs attach: every profile,
    // the lists' ranges, and this machine's listeners now; tables that
    // cannot be written fail its groups, which are then not tried.
    let net_tables = match prepared.net_maps.clone() {
        Some(Ok(())) => {
            let t = super::netrun::NetTables::new(Arc::clone(&prepared.sys), &prepared.maps, config.network.clone(), config.mode == Mode::Observe, hid, Arc::clone(&sessions.known))
                .map_err(|e| format!("the network layer's maps' descriptors: {e}"))
                .and_then(|t| t.write_profiles().map(|()| t))
                .and_then(|t| t.fill_ranges().map(|_| t))
                // A check's own admissions, for a day.
                .and_then(|t| {
                    for (l, a) in &config.network.test_admit {
                        t.admit(*l, policy::net::TTL_CAP_SECS, &[*a])?;
                    }
                    Ok(t)
                });
            match t {
                Ok(t) => {
                    let cleared = t.clear_marks();
                    if cleared > 0 {
                        log.info(format!("R-023: {cleared} query marks a run before left taken away, each live socket marked again at its next query"));
                    }
                    match t.seed_listeners(cgroups) {
                        Ok(n) => log.info(format!("R-023: the listeners table seeded with this machine's {n} listening TCP and bound UDP sockets")),
                        Err(e) => log.warning(format!("THE NETWORK LAYER'S LISTENERS TABLE IS NOT SEEDED: a listener of this machine from before the start is judged as if no socket held its port, let through: {e}")),
                    }
                    Some(Arc::new(t))
                }
                Err(e) => {
                    prepared.net_maps = Some(Err(e));
                    None
                }
            }
        }
        _ => None,
    };
    // What sessions' connections sent: read from before the programs that say
    // it attach, so that nothing is said to be counted that nobody reads.
    let mut sent = match net_tables.as_ref().filter(|_| prepared.sent_maps.is_ok()).map(|t| (prepared.sent_ring(), Arc::clone(t))) {
        Some((Ok(ring), tables)) => Some((ring, tables)),
        Some((Err(e), _)) => {
            prepared.sent_maps = Err(e);
            None
        }
        None => None,
    };
    let hold = config.tripwire.setting == policy::tripwire::Setting::Paused;
    let switched = devices.switched(trace.switched(evade.switched(guard.switched(reach.switched(hold))))).with_modules(modules);
    let attached = prepared.attach(config.bus_proxy.is_some(), names, bulk_ready, config.test_tracing, switched)?;
    // The tripwire's hold, where its program runs: the paused map, for the
    // worker to write as it stops and continues a session's processes.
    if hold && attached.done.contains(&load::HOLD_PROG.name) {
        match prepared.maps.get("paused").map(load::dup) {
            Some(Ok(fd)) => crate::tripwire::set_paused(crate::tripwire::Paused::new(Arc::clone(&prepared.sys), fd)),
            _ => log.warning(format!("{HOLD_NOT_REFUSED}: the paused map's descriptor could not be had")),
        }
    }
    if attached.failed.iter().any(|(g, _)| *g == load::Group::NetSent) {
        sent = None;
    }
    // The network layer's judges running: the way to the forwarder said in
    // its profiles, and the socket the forwarder asks on opened.
    let naming = Arc::new(Mutex::new(super::netrun::Naming::default()));
    let net_on = net_tables.is_some() && !attached.failed.iter().any(|(g, _)| *g == load::Group::Net);
    if let Some(t) = net_tables.as_ref().filter(|_| net_on) {
        if let Err(e) = t.rewrite(!attached.failed.iter().any(|(g, _)| *g == load::Group::NetNames)) {
            log.warning(e);
        }
        // R-028's port left to R-028 only while its programs run.
        if let Err(e) = t.set_flag(super::net::FLAG_SIGNIN, !attached.failed.iter().any(|(g, _)| *g == load::Group::SignIn)) {
            log.warning(e);
        }
        if let Err(e) = super::netrun::keep(Arc::clone(t), log.clone()) {
            log.warning(e);
        }
        match super::netrun::serve(Arc::clone(t), Arc::clone(&naming), log.clone()) {
            Ok(()) => log.info(format!("{NET_JUDGED}; the forwarder asks on {}", config.network.dns_socket)),
            Err(e) => log.warning(format!("{}: {e}", t.down())),
        }
    }
    // Read at the start, on debugfs, which is never marked.
    let preempt = std::fs::read_to_string(load::PREEMPT_FILE).ok();
    let tracing_names: Vec<&str> = attached.as_tracing.iter().map(|(n, _)| *n).collect();
    let forms = load::forms_line(&prepared.lsm, config.test_tracing, &attached.as_lsm, &tracing_names, preempt.as_deref().and_then(load::preempt_mode));
    let (skippable, skippable_groups) = load::skippable(&tracing_names, preempt.as_deref().and_then(load::preempt_mode));
    let not_lsm = attached.not_lsm.clone();
    let watched = attached.as_tracing;
    let reads_on = !attached.failed.iter().any(|(g, _)| *g == load::Group::Reads);
    let places_on = !attached.failed.iter().any(|(g, _)| *g == load::Group::Places);
    let survey = if places_on { before.and_then(|()| survey_places(&prepared, hid, log)) } else { Ok(()) };
    // Held only where the place programs run; else let go, and said.
    let closed_known = holds.as_ref().map_or_else(ClosedKnown::default, |h| Arc::clone(&h.known));
    let closed_held = match (&holds, attached.failed.iter().find(|(g, _)| *g == load::Group::Places)) {
        (None, _) => None,
        (Some(h), None) => {
            let (wanted, not_held) = h.state();
            Some(super::keep::closed_held(wanted, not_held, config.mode == Mode::Observe))
        }
        (Some(_), Some((_, e))) => Some(Err(format!("the place programs do not run: {e}"))),
    };
    if !places_on {
        holds = None;
    }
    // Held only where a group of the two runs; else let go, and said.
    let ran = |group| !attached.failed.iter().any(|(g, _)| *g == group);
    let guard_on = ((guard.files.is_some() || trace.trace.is_some()) && ran(load::Group::Guard)) || (guard.signals.is_some() && ran(load::Group::GuardSignals));
    // The programs on attach and on signals, which read a css_set's links.
    let lockless_on = (reach.signals.is_some() && ran(load::Group::Signals)) || (reach.attach.is_some() && ran(load::Group::Attach)) || (guard.signals.is_some() && ran(load::Group::GuardSignals));
    if let Some(line) = tell::hierarchies_started(&cgroup).filter(|_| lockless_on) {
        log.warning(line);
    }
    let guard_known = guard_holds.as_ref().map_or_else(GuardKnown::default, |h| Arc::clone(&h.known));
    let guard_held = match (&guard_holds, guard_on) {
        (Some(h), true) => {
            let (wanted, not_held, cut) = h.state();
            Some(super::keep::guard_held(wanted, not_held, cut))
        }
        (Some(_), false) => Some(Err("neither program for them runs".to_owned())),
        (None, _) => None,
    };
    if !guard_on {
        guard_holds = None;
    }
    if let Err(e) = &survey {
        log.warning(format!("{SURVEY_FAILED}: {e}"));
    }
    let window = WindowMap::new(Arc::clone(&prepared.sys), &prepared.maps).map_err(|e| format!("cannot keep the window map: {e}"))?;
    let listeners = if config.remote.on() {
        match super::keep::ListenersMap::new(Arc::clone(&prepared.sys), &prepared.maps) {
            Ok(l) => Some(l),
            Err(e) => {
                log.warning(format!("{LISTENERS_NOT_KEPT}: {e}"));
                None
            }
        }
    } else {
        None
    };
    let mut ring = prepared.ring()?;
    let reasons = Arc::clone(&keeper.reasons);
    let counts = Counts::new(&prepared)?;
    // The exposed program's records, where it runs; else why not, which the
    // start says beside the listing that then marks alone.
    let listens = prepared.listens().map(|made| match attached.failed.iter().find(|(g, _)| *g == load::Group::Exposed) {
        Some((_, e)) => Err(format!("the exposed program does not run: {e}")),
        None => made.map(|(ring, lost)| Listens {
            ring,
            lost,
            skips: watched.iter().find(|(n, _)| *n == load::EXPOSED_PROG.name).and_then(|(_, fd)| load::dup(fd).ok()),
            sys: Arc::clone(&prepared.sys),
            cpus: counts.cpus,
            ns_per_tick: u64::try_from(prepared.kernel.ns_per_tick).unwrap_or(0),
            unread: 0,
        }),
    });
    {
        let log = log.clone();
        let counts = counts.clone();
        let sys = Arc::clone(&prepared.sys);
        let tables_stopped = Arc::clone(&stopped);
        let noted = sent.as_ref().map(|(_, t)| Arc::clone(t));
        let ns_per_tick = u64::try_from(prepared.kernel.ns_per_tick).unwrap_or(0);
        // The place maps, for the survey made again when `made` is skipped.
        let files = load::dup(&prepared.maps["files"]).map_err(|e| format!("the files map's descriptor: {e}"))?;
        let folders = load::dup(&prepared.maps["folders"]).map_err(|e| format!("the folders map's descriptor: {e}"))?;
        std::thread::Builder::new()
            .name("outside-tables".into())
            .spawn(move || {
                // The BPF layer's: a panic here ends this thread alone,
                // said loudly.
                let said = log.clone();
                let ended = crate::watchdog::contained(move || {
                let (mut full, mut said) = (0, None::<std::time::Instant>);
                let (mut pending_full, mut pending_said) = (0, None::<std::time::Instant>);
                let (mut unixrecvd_full, mut unixrecvd_said) = (0, None::<std::time::Instant>);
                let mut unfound = [(progs::CALLER_UNFOUND, tell::CALLER_UNFOUND), (progs::TARGET_UNFOUND, tell::TARGET_UNFOUND)].map(|(index, line)| (index, line, 0, None::<std::time::Instant>));
                // Each tracing program's skipped runs as last read and as
                // last told, when each kind was last told, and each whose
                // facts could not be read, said once.
                let mut seen: Vec<(&str, u64)> = Vec::new();
                let mut told: Vec<(&str, u64)> = Vec::new();
                let (mut through_said, mut made_said, mut stricter_said, mut unstamped_said, mut leaked_said) =
                    (None::<std::time::Instant>, None::<std::time::Instant>, None::<std::time::Instant>, None::<std::time::Instant>, None::<std::time::Instant>);
                let mut uncounted_said = None::<std::time::Instant>;
                let mut leftovers = super::sent::Leftovers::default();
                let mut unread: Vec<&str> = Vec::new();
                let minute = |t: Option<std::time::Instant>| t.is_none_or(|t| t.elapsed() >= Duration::from_secs(60));
                loop {
                    std::thread::sleep(TABLES_EVERY);
                    for e in keeper.sync() {
                        log.warning(format!("a table of the BPF programs could not be put in place: {e}"));
                    }
                    for e in kept_map.sync() {
                        log.warning(e);
                    }
                    if let Some(h) = &mut holds {
                        for e in h.sync() {
                            log.warning(format!("{CLOSED_NOT_HELD}: {e}"));
                        }
                    }
                    if let Some(h) = &mut guard_holds {
                        for e in h.sync() {
                            log.warning(format!("{GUARD_NOT_HELD}: {e}"));
                        }
                    }
                    // A socket file the made program could not keep, said
                    // loudly, once a minute at most.
                    let now_full = counts.get(progs::KEPT_FULL);
                    if now_full > full && said.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                        log.warning(format!("{PLACES_FULL}: {now_full} files or folders since the start"));
                        (full, said) = (now_full, Some(std::time::Instant::now()));
                    }
                    // A stamp the pending map had no room for, said loudly,
                    // once a minute at most.
                    let now_pending = counts.get(progs::PENDING_FULL);
                    if now_pending > pending_full && minute(pending_said) {
                        log.warning(format!("{PENDING_FULL}: {now_pending} stamps since the start"));
                        (pending_full, pending_said) = (now_pending, Some(std::time::Instant::now()));
                    }
                    // A received Unix socket's own mark the always-made
                    // counts map had no room for, said loudly, once a
                    // minute at most, the same way the other full-map
                    // counts are.
                    let now_unixrecvd = counts.get(progs::UNIXRECVD_FULL);
                    // Put where the status reads it live, the same way the
                    // moved map's own sweep does.
                    unixrecvd_marks.store(now_unixrecvd, std::sync::atomic::Ordering::Relaxed);
                    if now_unixrecvd > unixrecvd_full && minute(unixrecvd_said) {
                        log.warning(format!("{UNIXRECVD_FULL}: {now_unixrecvd} marks since the start"));
                        (unixrecvd_full, unixrecvd_said) = (now_unixrecvd, Some(std::time::Instant::now()));
                    }
                    // A caller's or a target's cgroup the programs on attach
                    // and on signals did not find, once a minute at most.
                    for (index, line, said_of, when) in &mut unfound {
                        let now = counts.get(*index);
                        if now > *said_of && minute(*when) {
                            log.warning(format!("{line}: {now} since Guard's programs were first loaded"));
                            (*said_of, *when) = (now, Some(std::time::Instant::now()));
                        }
                    }
                    // The runs the kernel skipped of each tracing program,
                    // counted for the stats line. A program's facts touch no
                    // file. One whose facts cannot be read is said once and
                    // kept at its last count, not taken for none.
                    let mut now: Vec<(&str, u64)> = Vec::new();
                    for (n, fd) in &watched {
                        match sys.prog_misses(fd.as_fd()) {
                            Ok(m) => now.push((*n, m)),
                            Err(e) => {
                                if !unread.contains(n) {
                                    unread.push(*n);
                                    log.warning(format!("the runs the kernel skipped of Guard's BPF program {n} could not be read, so they are not counted: {e}"));
                                }
                                if let Some(&(_, m)) = seen.iter().find(|(s, _)| s == n) {
                                    now.push((*n, m));
                                }
                            }
                        }
                    }
                    // Counted for the stats line and the status, with their
                    // groups: the skips of programs that refuse alone.
                    // `made`'s are answered by the survey below and said in
                    // their own line; those that refuse more, quietly.
                    skipped.set(&now);
                    // `made` skipped since the last pass: the sockets bound
                    // now surveyed again, so each one held outside every
                    // session is kept.
                    let made_now = load::rises(&seen, &now).unkept;
                    seen.clone_from(&now);
                    let survey_said = if made_now > 0 && places_on {
                        match places::take(hid, &[]) {
                            Ok(s) => places::fill(&sys, files.as_fd(), folders.as_fd(), &s).first().map(|e| format!("; the place maps could not take them all, the first {e}")),
                            Err(e) => Some(format!("; the survey could not be had: {e}")),
                        }
                    } else {
                        None
                    };
                    if let Some(t) = &noted {
                        use crate::procfs::Reader;
                        let runs = |pid, start: u64| Proc.alive(pid).is_some_and(|a| start.checked_div(ns_per_tick) == Some(a.start));
                        for cookie in leftovers.pass(std::time::Instant::now(), load::rises(&[], &now).uncounted, || t.notes(), runs) {
                            t.forget(cookie);
                        }
                    }
                    // Each kind said apart, by what its skips expose, once a
                    // minute at most, with each program's rise since it was
                    // last said.
                    let r = load::rises(&told, &now);
                    let mut said_now: Vec<load::Skip> = Vec::new();
                    if !r.through.is_empty() && minute(through_said) {
                        log.warning(format!("{}: {} since last said", load::SKIPPED, r.through));
                        through_said = Some(std::time::Instant::now());
                        said_now.push(load::Skip::Through);
                    }
                    if r.unkept > 0 && (minute(made_said) || survey_said.is_some()) {
                        log.warning(format!("{}: made {} since last said{}", load::SKIPPED_MADE, r.unkept, survey_said.unwrap_or_default()));
                        made_said = Some(std::time::Instant::now());
                        said_now.push(load::Skip::Unkept);
                    }
                    if !r.stricter.is_empty() && minute(stricter_said) {
                        log.info(format!("{}: {} since last said", load::SKIPPED_STRICTER, r.stricter));
                        stricter_said = Some(std::time::Instant::now());
                        said_now.push(load::Skip::Stricter);
                    }
                    if !r.leaked.is_empty() && minute(leaked_said) {
                        log.warning(format!("{}: {} since last said", load::SKIPPED_LEAKED, r.leaked));
                        leaked_said = Some(std::time::Instant::now());
                        said_now.push(load::Skip::Leaked);
                    }
                    if r.uncounted > 0 && minute(uncounted_said) {
                        log.warning(format!("{}: {} since last said", load::SKIPPED_UNCOUNTED, r.uncounted));
                        uncounted_said = Some(std::time::Instant::now());
                        said_now.push(load::Skip::Uncounted);
                    }
                    if !r.listeners.is_empty() {
                        log.warning(format!("{}: {} since last said", load::SKIPPED_LISTENERS, r.listeners));
                        said_now.push(load::Skip::ListenerUnkept);
                    }
                    if !r.unstamped.is_empty() && minute(unstamped_said) {
                        log.warning(format!("{}: {} since last said", load::SKIPPED_UNSTAMPED, r.unstamped));
                        unstamped_said = Some(std::time::Instant::now());
                        said_now.push(load::Skip::Unstamped);
                    }
                    for (n, m) in &now {
                        if said_now.contains(&load::skip_of(n)) {
                            match told.iter_mut().find(|(t, _)| t == n) {
                                Some(t) => t.1 = *m,
                                None => told.push((*n, *m)),
                            }
                        }
                    }
                }
                });
                // The loop never ends but by a panic.
                let Err(e) = ended;
                tables_stopped.add(::control::protocol::OUTSIDE_STOPPED_TABLES);
                said.warning(format!("{TABLES_STOPPED}: {e}"));
            })
            .map_err(|e| format!("cannot start the tables' thread: {e}"))?;
    }
    let queue = Arc::new(Queue::new(queue::CAPACITY));
    let mut unrecorded = Unrecorded::new(&prepared)?;
    let place_key = prepared.place_key;
    {
        let log = log.clone();
        let queue = Arc::clone(&queue);
        let counts = counts.clone();
        let mut ring_full = queue::Rise::default();
        queue.set_ring_full(ring_full.since(counts.read(progs::RING_FULL)));
        std::thread::Builder::new()
            .name("outside-ring".into())
            .spawn(move || {
                let said = log.clone();
                // The places the last read gave, put in after the records the
                // next drain finds.
                let mut pending: Vec<(u64, u64, u64, u64)> = Vec::new();
                let ended = crate::watchdog::contained(move || loop {
                    ring.wait(sent.as_ref().map(|(r, _)| r), 1000);
                    // What the programs held back or the ring had no room
                    // for, with the queue's own, for the stats line.
                    let held = counts.get(progs::HELD);
                    let full = counts.read(progs::RING_FULL);
                    queue.set_kernel(held + full.unwrap_or(0));
                    queue.set_ring_full(ring_full.since(full));
                    for r in ring.drain() {
                        match record::parse(&r) {
                            // The fanotify decisions' channel carries one
                            // wake at a time, never the records.
                            Ok(mut e) => {
                                // Its place, as the programs fold one past
                                // the budget.
                                e.place = progs::place_fold(&r, place_key);
                                if queue.push(e) && tx.send(Msg::Outside).is_err() {
                                    return;
                                }
                            }
                            Err(e) => log.warning(format!("a record of the BPF programs could not be read: {e}")),
                        }
                    }
                    if let Some((ring, tables)) = &mut sent {
                        for r in ring.drain() {
                            match super::sent::parse(&r).map(|s| queue.push_sent(s)) {
                                Ok(Offered::Wake) => {
                                    if tx.send(Msg::Outside).is_err() {
                                        return;
                                    }
                                }
                                Ok(Offered::Waiting) => {}
                                Ok(Offered::Full) => tables.lose_sent(),
                                Err(e) => log.warning(format!("a record of the BPF programs could not be read: {e}")),
                            }
                        }
                    }
                    // The refusals past a session's budget, counted for the
                    // tripwire, read only when the programs held more back,
                    // and put in a read later, after the records drained
                    // since, so the records that name each key's session,
                    // those written between the last drain and that read among
                    // them, go first; a place the queue has no room for is
                    // given back, offered again at the next read, never lost.
                    for (id, rule, place, n) in pending.drain(..) {
                        match queue.push_unrecorded(id, rule, place, n) {
                            Offered::Wake => {
                                if tx.send(Msg::Outside).is_err() {
                                    return;
                                }
                            }
                            Offered::Waiting => {}
                            Offered::Full => unrecorded.give_back(id, rule, place, n),
                        }
                    }
                    queue.count_dropped(unrecorded.take_lost());
                    pending = unrecorded.read(held);
                });
                if let Err(e) = ended {
                    stopped.add(::control::protocol::OUTSIDE_STOPPED_RECORDS);
                    said.warning(format!("{RING_STOPPED}: {e}"));
                }
            })
            .map_err(|e| format!("cannot start the ring buffer's thread: {e}"))?;
    }
    Ok(Running {
        window,
        listeners,
        lineage,
        reasons,
        attached: attached.done,
        reused: prepared.reused,
        failed: attached.failed,
        survey,
        queue,
        ns_per_tick: u64::try_from(prepared.kernel.ns_per_tick).unwrap_or(0),
        sessions,
        reads_on,
        no_kept: attached.no_kept,
        forms,
        not_lsm,
        skippable,
        skippable_groups,
        closed: closed_held,
        closed_known,
        guard_held,
        guard_known,
        bulk: bulk_keeper.ok(),
        bulk_birth,
        judges,
        listens,
        naming: net_on.then_some(naming),
        net: net_tables.filter(|_| net_on),
    })
}

/// What the log says when R-014's moved map is three quarters full or more,
/// with how many it holds.
pub const MOVED_FILLING: &str = "R-014'S MOVED MAP IS FILLING: each folder a session renames is marked while the folder is there, and once the map is full a \
     session's rename of a folder is refused";

/// The moved folders' sweep, a thread of its own, off the worker that
/// answers every open: once a minute it looks at `bulk::MOVED_CHECK` marks in
/// turn, the mount table read once, takes away one whose folder is gone, and
/// puts how many the map holds where the status reads it, said loudly once an
/// hour while the map is three quarters full.
fn sweep(sys: Arc<crate::outside::sys::Sys>, moved: std::os::fd::OwnedFd, marks: Arc<std::sync::atomic::AtomicU64>, log: Log) -> Result<(), String> {
    std::thread::Builder::new()
        .name("outside-moved".into())
        .spawn(move || {
            let said = log.clone();
            let ended = crate::watchdog::contained(move || {
                let mut m = bulk::LinuxMoved { sys, moved };
                let (mut cursor, mut warned) = (None, None::<std::time::Instant>);
                loop {
                    std::thread::sleep(bulk::MOVED_SWEEP);
                    let n = bulk::sweep_moved(&mut m, &mut cursor);
                    marks.store(n as u64, std::sync::atomic::Ordering::Relaxed);
                    if n >= bulk::MOVED_MAX / 4 * 3 && warned.is_none_or(|t| t.elapsed() >= Duration::from_secs(3600)) {
                        log.warning(format!("{MOVED_FILLING}: {n} of {}", bulk::MOVED_MAX));
                        warned = Some(std::time::Instant::now());
                    }
                }
            });
            // The loop never ends but by a panic.
            let Err(e) = ended;
            said.warning(format!("R-014'S SWEEP OF MOVED FOLDERS HAS STOPPED, so the marks of folders now gone are not taken away: {e}"));
        })
        .map_err(|e| format!("cannot start the sweep of moved folders: {e}"))?;
    Ok(())
}

/// The judge of build folders, a thread of its own, off the worker that
/// answers every open: each folder judged by its parent's entries, the first
/// `bulk::MARKER_LIST` of them, and put in the builds map for the programs,
/// said in the log; a folder on a file system other than ext4 judged to have
/// no marker, the safe way round.
fn judge(sys: Arc<crate::outside::sys::Sys>, builds: std::os::fd::OwnedFd, log: Log) -> Result<Judges, String> {
    let (tx, rx) = std::sync::mpsc::sync_channel::<Judge>(JUDGES);
    std::thread::Builder::new()
        .name("outside-judge".into())
        .spawn(move || {
            let said = log.clone();
            let ended = crate::watchdog::contained(move || {
                while let Ok(j) = rx.recv() {
                    let judged = match j {
                        Judge::Handle { dev, ino, generation, parent_ino, parent_generation, ext4 } => {
                            let marker = ext4 && bulk::marker_beside(dev, parent_ino, parent_generation).unwrap_or(false);
                            Some((dev, ino, generation, marker))
                        }
                        Judge::Path(p) => bulk::judge_path(&p),
                    };
                    let Some((dev, ino, generation, marker)) = judged else { continue };
                    let (key, value) = bulk::build_entry(dev, ino, generation, marker);
                    match sys.update(builds.as_fd(), &key, &value) {
                        Ok(()) => log.info(format!("{}: device {dev}, inode {ino}", if marker { JUDGED_MARKER } else { JUDGED_NONE })),
                        Err(e) => log.warning(format!("R-014's judgement of a build folder could not be put in the builds map, so a change below it is asked again: {e}")),
                    }
                }
            });
            if let Err(e) = ended {
                said.warning(format!("R-014'S JUDGE OF BUILD FOLDERS HAS STOPPED, so a change below one not judged yet is counted as if no project marker were beside it: {e}"));
            }
        })
        .map_err(|e| format!("cannot start the judge of build folders: {e}"))?;
    Ok(tx)
}

/// The socket files made before, from the kernel's list of bound sockets,
/// put in the place maps; a map too full to take one said loudly.
fn survey_places(prepared: &load::Prepared, hid: i32, log: &Log) -> Result<(), String> {
    let s = places::take(hid, &[])?;
    let left = places::fill(&prepared.sys, prepared.maps["files"].as_fd(), prepared.maps["folders"].as_fd(), &s);
    if let Some(e) = left.first() {
        log.warning(format!("{PLACES_FULL}: {} of the socket files made before the start could not be kept, the first {e}", left.len()));
    }
    Ok(())
}

/// The programs' per-CPU counts, read.
#[derive(Clone)]
pub struct Counts {
    sys: Arc<crate::outside::sys::Sys>,
    fd: Arc<std::os::fd::OwnedFd>,
    cpus: usize,
}

impl Counts {
    fn new(prepared: &load::Prepared) -> Result<Counts, String> {
        let cpus = std::fs::read_to_string("/sys/devices/system/cpu/possible").ok().and_then(|t| load::possible_cpus(&t)).ok_or("cannot read how many CPUs this machine may have")?;
        let fd = load::dup(&prepared.maps["counts"]).map_err(|e| format!("the counts map's descriptor: {e}"))?;
        Ok(Counts { sys: Arc::clone(&prepared.sys), fd: Arc::new(fd), cpus })
    }

    /// The count `index`, summed over every CPU; 0 where it cannot be read.
    pub fn get(&self, index: u32) -> u64 {
        self.read(index).unwrap_or(0)
    }

    /// The same; None where it cannot be read.
    pub fn read(&self, index: u32) -> Option<u64> {
        self.sys.lookup(self.fd.as_fd(), &index.to_le_bytes(), 8 * self.cpus).ok().flatten().map(|v| load::per_cpu_sum(&v))
    }
}

/// The held map, read for the probing tripwire: each key's count as last read,
/// and the programs' count of records held back when it was last read, so it
/// is read again only once that rises. The first read after a start charges
/// nothing, since the map, pinned, holds what was charged before it.
pub struct Unrecorded {
    sys: Arc<crate::outside::sys::Sys>,
    fd: std::os::fd::OwnedFd,
    last: Last,
    /// Counts the queue had no room for, owed to the next read.
    owed: Owed,
    gate: u64,
    primed: bool,
    /// Whether a count was given back, so the map is read again whatever
    /// the programs' count.
    again: bool,
}

/// The most keys of the held map one read takes: its size.
const HELD_KEYS: usize = 4096;

impl Unrecorded {
    fn new(prepared: &load::Prepared) -> Result<Unrecorded, String> {
        let fd = load::dup(&prepared.maps["held"]).map_err(|e| format!("the held map's descriptor: {e}"))?;
        Ok(Unrecorded { sys: Arc::clone(&prepared.sys), fd, last: HashMap::new(), owed: Owed::new(), gate: 0, primed: false, again: false })
    }

    /// `n` refusals a read gave for a key, which the queue had no room for,
    /// given back, so the next read gives them again.
    pub fn give_back(&mut self, id: u64, rule: u64, place: u64, n: u64) {
        give_back(&mut self.owed, id, rule, place, n);
        self.again = true;
    }

    /// Refusals given back that could not be kept, past [`Owed`]'s bound,
    /// since this was last asked, for the stats line's count of what was not
    /// told.
    pub fn take_lost(&mut self) -> u64 {
        self.owed.take_lost()
    }

    /// Each key's refusals since the last read, once `held`, the programs'
    /// count of records held back, has risen, or a count was given back:
    /// `(id, rule, place, n)`.
    pub fn read(&mut self, held: u64) -> Vec<(u64, u64, u64, u64)> {
        if held == self.gate && self.primed && !self.again {
            return Vec::new();
        }
        self.again = false;
        self.gate = held;
        // A read of the map that fails is tried again at the next wake,
        // what is owed offered meanwhile.
        let Ok(keys) = self.sys.keys(self.fd.as_fd(), 24, HELD_KEYS) else {
            self.again = true;
            return self.owed.take();
        };
        let now: Vec<([u8; 24], u64)> = keys
            .iter()
            .filter_map(|k| {
                let key: [u8; 24] = k.as_slice().try_into().ok()?;
                let v = self.sys.lookup(self.fd.as_fd(), &key, 8).ok().flatten()?;
                Some((key, u64::from_le_bytes(v.as_slice().try_into().ok()?)))
            })
            .collect();
        let rose = offer(&mut self.last, &mut self.owed, &now);
        if !self.primed {
            self.primed = true;
            return Vec::new();
        }
        rose
    }
}


/// What the worker keeps for telling: the reasons and the told lines'
/// limit.
pub struct Telling {
    pub reasons: Reasons,
    pub limiter: Limiter,
    /// What each account was told of R-023's.
    told: policy::often::Told,
    /// The places named, for a place's record.
    pub places: places::Cache,
    /// The records waiting to be told.
    pub queue: Arc<Queue>,
    /// Nanoseconds in a clock tick, as `/proc/PID/stat` counts a start.
    ns_per_tick: u64,
    /// The folders held for the paths closed to sessions, named.
    closed: ClosedKnown,
    /// Guard's own files and folders, named.
    guard: GuardKnown,
    /// R-014's judge of the build folders a program asks of it.
    judges: Option<Judges>,
    /// The names sessions' own lookups gave each address (R-023).
    naming: Option<Arc<Mutex<super::netrun::Naming>>>,
    /// The network layer's tables, for who holds a port.
    net: Option<Arc<super::netrun::NetTables>>,
    /// The session each record budget's key was last told for, as the
    /// record had it, so refusals past that budget are charged to the
    /// session they were made in, whatever has ended or been swept by the
    /// time they are read.
    keys: KeyTags,
    /// How much each session has sent (R-023).
    amounts: super::sent::Counts,
}

/// A program that ended before it could be named.
const ENDED: &str = "(ended)";

/// The most budget keys whose session is kept: the budget map's size.
const KEY_TAGS: usize = 4096;

/// Each record budget's key's session, the newest [`KEY_TAGS`].
#[derive(Default)]
struct KeyTags {
    /// Each key's session and the stamp of its last use.
    tags: HashMap<u64, (model::AgentTag, u64)>,
    /// Keys by stamp, oldest first; a stamp a key no longer has is passed
    /// over, so a key in use is never let go first.
    order: std::collections::VecDeque<(u64, u64)>,
    stamp: u64,
}

impl KeyTags {
    fn keep(&mut self, key: u64, tag: model::AgentTag) {
        self.stamp += 1;
        self.tags.insert(key, (tag, self.stamp));
        self.order.push_back((key, self.stamp));
        while self.tags.len() > KEY_TAGS || self.order.len() > 4 * KEY_TAGS {
            let Some((old, at)) = self.order.pop_front() else { break };
            if self.tags.get(&old).is_some_and(|(_, s)| *s == at) {
                self.tags.remove(&old);
            }
        }
    }

    fn get(&self, key: u64) -> Option<&model::AgentTag> {
        self.tags.get(&key).map(|(t, _)| t)
    }
}

/// A record's budget key, as the programs make it: its session's cgroup, or
/// with none its process, its top bit set (`progs::tell`).
fn budget_key(e: &Event) -> u64 {
    if e.cgid != 0 { e.cgid } else { u64::from(e.pid) | (1 << 63) }
}

/// What the daemon knows of who made a connection, for the count of what it
/// sent.
struct Asking<'a> {
    telling: &'a Telling,
    procs: &'a mut Procs<Proc>,
    cgroup: &'a dyn Fn(u64) -> Option<String>,
    from: super::sent::From,
}

impl Asking<'_> {
    fn caller(&mut self) -> (model::ProcessToken, Option<model::AgentTag>, String) {
        let f = self.from;
        self.telling.caller_of((f.pid, f.start, f.cgid), self.procs, self.cgroup)
    }
}

impl super::sent::Ask for Asking<'_> {
    /// By its cgroup first, which asks nothing of `/proc`.
    fn session(&mut self) -> Option<model::AgentTag> {
        let cgid = self.from.cgid;
        let known = (cgid != 0).then(|| self.telling.keys.get(cgid).cloned().or_else(|| (self.cgroup)(cgid).and_then(|p| self.procs.cgroup_session(&p)))).flatten();
        known.or_else(|| self.caller().1)
    }

    fn held(&mut self, tag: &model::AgentTag) -> policy::net::Held {
        super::reads::net_held(tag, &super::reads::is_python_build, &super::reads::root_vouched)
    }

    fn own(&mut self, tag: &model::AgentTag) -> bool {
        self.procs.sent_by_own(&self.from, tag.root_token, self.telling.ns_per_tick)
    }

    fn names(&mut self) -> Option<String> {
        let naming = self.telling.naming.as_ref()?.lock().unwrap_or_else(PoisonError::into_inner);
        let names = naming.get(&self.from.addr);
        (!names.is_empty()).then(|| names.join(", "))
    }

    fn running(&mut self) -> std::collections::HashSet<String> {
        self.procs.sessions_now()
    }

    fn who(&mut self, tag: model::AgentTag) -> super::sent::Who {
        let (token, _, exe) = self.caller();
        super::sent::Who { pid: self.from.pid, token, parent: self.procs.parent_token(self.from.pid), exe, tag }
    }
}

impl Telling {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        reasons: Reasons,
        queue: Arc<Queue>,
        ns_per_tick: u64,
        closed: ClosedKnown,
        judges: Option<Judges>,
        naming: Option<Arc<Mutex<super::netrun::Naming>>>,
        net: Option<Arc<super::netrun::NetTables>>,
    ) -> Telling {
        Telling { reasons, limiter: Limiter::default(), told: policy::often::Told::default(), places: places::Cache::default(), queue, ns_per_tick, closed, guard: GuardKnown::default(), judges, naming, net, keys: KeyTags::default(), amounts: super::sent::Counts::default() }
    }

    /// With Guard's own places named for the telling.
    pub fn with_guard(mut self, guard: GuardKnown) -> Telling {
        self.guard = guard;
        self
    }

    /// [`Telling::caller_of`], and the session kept for the record's budget
    /// key: lineage's own where the record's is the strict stand-in.
    fn caller(&mut self, e: &Event, procs: &mut Procs<Proc>, cgroup: &dyn Fn(u64) -> Option<String>) -> (model::ProcessToken, Option<model::AgentTag>, String) {
        let (token, tag, exe) = self.caller_of((e.pid, e.start, e.cgid), procs, cgroup);
        let kept = match &tag {
            Some(t) if t.session == ::control::tripwire::UNKNOWN_SESSION => procs.lineage_tag(e.pid),
            other => other.clone(),
        };
        if let Some(t) = kept {
            self.keys.keep(budget_key(e), t);
        }
        (token, tag, exe)
    }

    /// Tell R-023's record, a session's connection or send refused or told
    /// by where it goes: the destination by the name the session's own
    /// lookup gave it, where one did; its lines, a told one once a minute
    /// for each session and destination, or as seldom as `policy::often`
    /// says; its step's record and its decision log record.
    #[allow(clippy::too_many_arguments)]
    fn tell_net(&mut self, e: &Event, procs: &mut Procs<Proc>, cgroup: &dyn Fn(u64) -> Option<String>, sessions: &mut Sessions, seq: &mut u64, run: &str, mode: Mode, log: &Log, now: Instant) -> Verdict {
        let (token, tag, exe) = self.caller(e, procs, cgroup);
        let started = self.started(e);
        let record::Target::Net { addr, class, port, kind, .. } = &e.target else { return e.verdict };
        let names = match (addr, &self.naming) {
            (Some(a), Some(n)) => n.lock().unwrap_or_else(PoisonError::into_inner).get(a).to_vec(),
            _ => Vec::new(),
        };
        // Its own server, on a port used a moment before: recorded as that,
        // and neither said nor offered as a block.
        let own = e.verdict == Verdict::Told
            && *class == policy::net::Class::OwnPending
            && i32::from(*kind) == libc::SOCK_STREAM
            && addr.is_some_and(|a| self.net.as_ref().is_some_and(|t| t.alone_at(e.cgid, a, *port)));
        let reason = tell::net_reason(e, &names, own);
        let d = tell::decision(e, reason);
        let target = if names.is_empty() { tell::target_text(e) } else { format!("{} ({})", tell::target_text(e), names.join(", ")) };
        // An unspecified destination judged by every holder of its port on
        // this machine: who they are, so a session's bind made to have
        // another's sends refused is seen.
        let unspecified = addr.is_some_and(|a| a.is_unspecified() || matches!(a, std::net::IpAddr::V6(v) if v.to_ipv4_mapped().is_some_and(|m| m.is_unspecified())));
        let target = match (&self.net, *class == policy::net::Class::Listener && unspecified) {
            (Some(t), true) => {
                let proto = if i32::from(*kind) == libc::SOCK_STREAM { 6 } else { 17 };
                let held = t.port_holders(proto, *port);
                if held.is_empty() { target } else { format!("{target}, its port held on this machine by {}", held.join(", ")) }
            }
            _ => target,
        };
        let session = tag.as_ref().map_or("(ended)", |t| t.session.as_str()).to_owned();
        if tell::net_counts_as_refusal(e.verdict, mode)
            && let (Some(t), Some(rule)) = (&tag, d.rule)
        {
            sessions.refused(t, rule, &exe, target.as_bytes());
        }
        // The probing tripwire's own charge: by `e.place`, the same fold
        // Guard's BPF programs give a refusal past their record budget
        // (`progs::place_fold`), so a retried connection to the same
        // destination is one place to the tripwire whether its own record
        // reached the ring or not, never by `target`'s own text, which a
        // name admitted since or a port's holder can change between tries.
        let tripped = trip(procs, tag.as_ref(), d.rule, &exe, target.as_bytes(), e.pid, e.place, e.verdict != Verdict::Told);
        // Within each session's limit for the rule, and the limit in all;
        // a trip's record whatever the limit.
        if tripped.is_empty() && !self.limiter.record(&session, d.rule.unwrap_or("an unknown rule"), now) {
            return e.verdict;
        }
        let how = tell::net_often(e, &names, tag.as_ref(), mode);
        let whose = || tag.as_ref().and_then(|t| {
            let u = crate::feed::users_of(procs, &crate::opener::ProcFs, e.pid, started, t.root_token);
            policy::often::account(u.auid, u.euid)
        });
        let told = !own && tell::net_told(&how, whose, &mut self.told, unix_ms());
        if told && (e.verdict != Verdict::Told || self.limiter.allow(&session, &target, now)) {
            let (full, plain) = tell::net_lines(e, reason, &target, tag.as_ref(), &exe);
            log.session_line(full, plain);
        }
        *seq += 1;
        let asked = Asked {
            event: EventKind::AuthUipcConnect,
            pid: e.pid,
            token,
            parent: procs.parent_token(e.pid),
            exe,
            target: Target::Socket { path: target, alias_of: None },
            tag,
            decision: d,
            latency_us: 0,
        };
        let mut r = decide::record(run, *seq, tell::net_record_mode(e.verdict, mode), asked);
        // So `guard log` can name the class of destination beside the rule
        // (`timeline::Recorded::args` on the `guard` side), as R-016's
        // record carries the server it judged in the same field.
        r.args = vec![reason.to_owned()];
        r.tripwire = tripped;
        // Offered to the live feed too, through the same handle the
        // tripwire's own trips reach, so `guard log`'s plain view and the
        // notifier see this rule's blocks as every other rule's are meant
        // to: read here, on this thread, from the record's own pid and thread,
        // never the forwarder's, which has no such handle.
        if told {
            to_feed(e.pid, started, &r, procs);
        }
        log.record(r);
        e.verdict
    }

    /// The record's process, its session and its program, named only while
    /// its number is still that process's, by the start the record holds; one
    /// ended since is `(ended)` in no session.
    fn caller_of(&self, (pid, start, cgid): (u32, u64, u64), procs: &mut Procs<Proc>, cgroup: &dyn Fn(u64) -> Option<String>) -> (model::ProcessToken, Option<model::AgentTag>, String) {
        use crate::procfs::Reader;
        let alive = Proc.alive(pid);
        let same = alive.is_some_and(|a| start.checked_div(self.ns_per_tick) == Some(a.start));
        if !same {
            // Ended before its record was told, as a short-lived `mv`'s
            // often is: so a step's count and its on-block still have its
            // refusal, the session of the cgroup the record names, else the
            // one lineage ended it in, else by its number while no other
            // process has it.
            let by_cgroup = if cgid == 0 { None } else { cgroup(cgid).and_then(|p| procs.cgroup_session(&p)) };
            let ended = procs.ended_session(pid);
            let tag = tell::ended_caller(by_cgroup, ended, alive.is_some(), || match procs.writer(pid) {
                Writer::Session(t) => Some(t),
                _ => None,
            });
            return (procs.tag(pid).0, tag, ENDED.to_owned());
        }
        let (token, running) = procs.tag(pid);
        let tag = running.or_else(|| match procs.writer(pid) {
            Writer::Session(t) => Some(t),
            _ => None,
        });
        // Through a running thread, where the first has ended.
        let exe = Proc.exe(pid).unwrap_or_else(|| ENDED.to_owned());
        (token, tag, exe)
    }

    /// Add what a session's connection sent to its session's counts, and tell
    /// of the count it takes past its limit (R-023): its line, its record and
    /// its block. Told, never refused, and no charge of the tripwire's, being a
    /// matter of how much and not of trying one place after another.
    #[allow(clippy::too_many_arguments)]
    pub fn sent(&mut self, s: &super::sent::Sent, procs: &mut Procs<Proc>, cgroup: &dyn Fn(u64) -> Option<String>, seq: &mut u64, run: &str, mode: Mode, log: &Log, now: Instant) {
        let Some(net) = self.net.clone() else { return };
        let mut amounts = std::mem::take(&mut self.amounts);
        let (told, lost) = amounts.sent(s, &net.network.switches, now, &mut Asking { telling: self, procs: &mut *procs, cgroup, from: s.from });
        self.amounts = amounts;
        if lost {
            net.lose_sent();
        }
        let Some(super::sent::Telling { amount, who, place }) = told else { return };
        let (full, plain) = super::sent::lines(amount, &place, who.pid, &who.exe, &who.tag);
        log.session_line(full, plain);
        *seq += 1;
        let r = super::sent::record(run, *seq, mode, who, place, amount);
        to_feed(s.from.pid, s.from.start.checked_div(self.ns_per_tick), &r, procs);
        log.record(r);
    }

    /// Let go the counts of what ended sessions sent.
    pub fn keep_amounts(&mut self, procs: &Procs<Proc>, now: Instant) {
        self.amounts.keep(now, |s| procs.session_tag(s).is_some());
    }

    /// When the process of `e` started, in the ticks `/proc` gives.
    fn started(&self, e: &Event) -> Option<u64> {
        (self.ns_per_tick > 0).then(|| e.start / self.ns_per_tick)
    }

    /// Once a minute is over in which records were held back, the line
    /// that says how many.
    pub fn summary(&mut self, log: &Log, now: Instant) {
        if let Some((full, plain)) = self.limiter.summary(now) {
            log.session_line(full, plain);
        }
    }

    /// Tell a place's record: the path of its kept end and its rule, as the
    /// machine names them now, or by its own name; then its lines, its
    /// step's record, and its decision log record.
    #[allow(clippy::too_many_arguments)]
    fn tell_place(&mut self, e: &Event, dev: u32, ino: u64, procs: &mut Procs<Proc>, cgroup: &dyn Fn(u64) -> Option<String>, sessions: &mut Sessions, seq: &mut u64, run: &str, mode: Mode, log: &Log, now: Instant) -> Verdict {
        let (token, tag, exe) = self.caller(e, procs, cgroup);
        let vacant = matches!(e.target, record::Target::Place { vacant: true, .. });
        // A folder held for a closed path first, under R-026, then a
        // socket's place.
        let held = if vacant { None } else { self.closed.lock().unwrap_or_else(PoisonError::into_inner).get(&(dev, ino)).cloned() };
        // One of Guard's own is named by its survey, never by the sockets'.
        let ours = e.rule == progs::R_GUARD;
        let held = held.or_else(|| ours.then(|| self.guard.lock().unwrap_or_else(PoisonError::into_inner).get(&(dev, ino)).map(|p| places::Known { path: p.clone(), rule: progs::R_GUARD, folder: false})).flatten());
        let known = held.or_else(|| if ours { None } else { self.places.get(dev, ino, now) });
        // A vacated place's device and inode are its folder's: its path is
        // the folder's and the name made there.
        let path = match (&known, vacant) {
            (Some(k), true) => [k.path.as_slice(), b"/", tell::kept_end(e)].concat(),
            (Some(k), false) => k.path.clone(),
            (None, _) => tell::kept_end(e).to_vec(),
        };
        let mut e = e.clone();
        e.rule = match known {
            Some(k) if !vacant => k.rule,
            _ if ours => progs::R_GUARD,
            _ => places::rule_of(&path),
        };
        let reason = tell::place_reason(e.rule);
        let d = tell::decision(&e, reason);
        if let (Some(t), Some(rule)) = (&tag, d.rule) {
            sessions.refused(t, rule, &exe, &path);
        }
        let tripped = trip(procs, tag.as_ref(), d.rule, &exe, &path, e.pid, e.place, e.verdict != Verdict::Told);
        // Within each session's limit for the rule, and the limit in all;
        // a trip's record whatever the limit.
        let session = tag.as_ref().map_or("(ended)", |t| t.session.as_str()).to_owned();
        if tripped.is_empty() && !self.limiter.record(&session, d.rule.unwrap_or("an unknown rule"), now) {
            return e.verdict;
        }
        // A told line once a minute for each session and place, as R-033's.
        if e.verdict != Verdict::Told || self.limiter.allow(&session, &String::from_utf8_lossy(&path), now) {
            let (full, plain) = tell::place_lines(&e, &path, reason, tag.as_ref(), &exe);
            log.session_line(full, plain);
        }
        *seq += 1;
        let (event, target) = tell::place_record(&e, &path);
        let asked = Asked { event, pid: e.pid, token, parent: procs.parent_token(e.pid), exe, target, tag, decision: d, latency_us: 0 };
        let mut r = decide::record(run, *seq, mode, asked);
        r.tripwire = tripped;
        log.record(r);
        e.verdict
    }

    /// Tell a move no session may make (`kept.rs`): under the rule of what
    /// it would have moved, its refused end at the path the last walk of the
    /// homes gives; its lines, its step's record, its decision log record,
    /// and the block the feed offers `guard log` and the notifier, but for
    /// git's own renewal of its store (`tell::git_renews`).
    #[allow(clippy::too_many_arguments)]
    fn tell_kept(&mut self, e: &Event, procs: &mut Procs<Proc>, cgroup: &dyn Fn(u64) -> Option<String>, sessions: &mut Sessions, seq: &mut u64, run: &str, mode: Mode, log: &Log, now: Instant) -> Verdict {
        let record::Target::Place { dev, ino, up, .. } = e.target else { return e.verdict };
        let (token, tag, exe) = self.caller(e, procs, cgroup);
        let path = super::kept::told_path(dev, ino, up, tell::kept_end(e));
        let d = tell::decision(e, policy::MOVED);
        if let (Some(t), Some(rule)) = (&tag, d.rule) {
            sessions.refused(t, rule, &exe, &path);
        }
        let tripped = trip(procs, tag.as_ref(), d.rule, &exe, &path, e.pid, e.place, e.verdict != Verdict::Told);
        let session = tag.as_ref().map_or("(ended)", |t| t.session.as_str()).to_owned();
        if tripped.is_empty() && !self.limiter.record(&session, tell::kept_budget(e, tag.as_ref()), now) {
            return e.verdict;
        }
        let (full, plain) = tell::kept_lines(e, &path, tag.as_ref(), &exe);
        log.session_line(full, plain);
        *seq += 1;
        let (event, target) = tell::kept_record(e, &path);
        let asked = Asked { event, pid: e.pid, token, parent: procs.parent_token(e.pid), exe, target, tag, decision: d, latency_us: 0 };
        let mut r = decide::record(run, *seq, mode, asked);
        r.tripwire = tripped;
        if !tell::git_renews(e, r.agent.as_ref()) || !r.tripwire.is_empty() {
            to_feed(e.pid, self.started(e), &r, procs);
        }
        log.record(r);
        e.verdict
    }

    /// Tell R-022's record, a script's rename or link refused: under R-022,
    /// as its other refusals are told, its lines, its step's record and its
    /// decision log record, each end by its own name.
    #[allow(clippy::too_many_arguments)]
    fn tell_reads(&mut self, e: &Event, procs: &mut Procs<Proc>, cgroup: &dyn Fn(u64) -> Option<String>, sessions: &mut Sessions, seq: &mut u64, run: &str, mode: Mode, log: &Log, now: Instant) -> Verdict {
        let (token, tag, exe) = self.caller(e, procs, cgroup);
        let d = tell::decision(e, tell::READS_REASON);
        let (event, target) = tell::reads_record(e);
        if let (Some(t), Some(rule), Target::Move { source, .. }) = (&tag, d.rule, &target) {
            sessions.refused(t, rule, &exe, source.as_bytes());
        }
        let source = match &target {
            Target::Move { source, .. } => source.clone(),
            _ => String::new(),
        };
        let tripped = trip(procs, tag.as_ref(), d.rule, &exe, source.as_bytes(), e.pid, e.place, e.verdict != Verdict::Told);
        let session = tag.as_ref().map_or("(ended)", |t| t.session.as_str()).to_owned();
        if tripped.is_empty() && !self.limiter.record(&session, d.rule.unwrap_or("an unknown rule"), now) {
            return e.verdict;
        }
        let (full, plain) = tell::reads_lines(e, tag.as_ref(), &exe);
        log.session_line(full, plain);
        *seq += 1;
        let asked = Asked { event, pid: e.pid, token, parent: procs.parent_token(e.pid), exe, target, tag, decision: d, latency_us: 0 };
        let mut r = decide::record(run, *seq, mode, asked);
        r.tripwire = tripped;
        log.record(r);
        e.verdict
    }

    /// Tell R-029's record, a session's read of another process's entry
    /// refused: the process read named by its program only while its number
    /// is still that process's, by the start the record holds, as the
    /// caller is; then its lines, its step's record and its decision log
    /// record, an open of the entry's path.
    #[allow(clippy::too_many_arguments)]
    fn tell_proc(&mut self, e: &Event, pid: u32, start: u64, procs: &mut Procs<Proc>, cgroup: &dyn Fn(u64) -> Option<String>, sessions: &mut Sessions, seq: &mut u64, run: &str, mode: Mode, log: &Log, now: Instant) -> Verdict {
        use crate::procfs::Reader;
        let (token, tag, exe) = self.caller(e, procs, cgroup);
        let same = self.ns_per_tick > 0 && Proc.alive(pid).is_some_and(|a| a.start == start / self.ns_per_tick);
        let read = if same { Proc.exe(pid).unwrap_or_else(|| "(ended)".to_owned()) } else { "(ended)".to_owned() };
        let d = tell::decision(e, tell::PROC_REASON);
        let (event, target) = tell::proc_record(e);
        let path = tell::target_text(e);
        if let (Some(t), Some(rule)) = (&tag, d.rule) {
            sessions.refused(t, rule, &exe, path.as_bytes());
        }
        let tripped = trip(procs, tag.as_ref(), d.rule, &exe, path.as_bytes(), e.pid, e.place, e.verdict != Verdict::Told);
        let session = tag.as_ref().map_or("(ended)", |t| t.session.as_str()).to_owned();
        if tripped.is_empty() && !self.limiter.record(&session, d.rule.unwrap_or("an unknown rule"), now) {
            return e.verdict;
        }
        let (full, plain) = tell::proc_lines(e, &read, tag.as_ref(), &exe);
        log.session_line(full, plain);
        *seq += 1;
        let asked = Asked { event, pid: e.pid, token, parent: procs.parent_token(e.pid), exe, target, tag, decision: d, latency_us: 0 };
        let mut r = decide::record(run, *seq, mode, asked);
        r.tripwire = tripped;
        log.record(r);
        e.verdict
    }

    /// Tell R-033's record, a session's attach to a process outside it or
    /// its dumping signal to one, refused, or told: the process reached
    /// named by its program only while its number is still that process's,
    /// by the start the record holds, as the caller is; then its lines, its
    /// step's record and its decision log record, of the process reached.
    #[allow(clippy::too_many_arguments)]
    fn tell_reach(&mut self, e: &Event, pid: u32, start: u64, procs: &mut Procs<Proc>, cgroup: &dyn Fn(u64) -> Option<String>, sessions: &mut Sessions, seq: &mut u64, run: &str, mode: Mode, log: &Log, now: Instant) -> Verdict {
        use crate::procfs::Reader;
        let (token, tag, exe) = self.caller(e, procs, cgroup);
        let same = self.ns_per_tick > 0 && Proc.alive(pid).is_some_and(|a| a.start == start / self.ns_per_tick);
        let read = if same { Proc.exe(pid).unwrap_or_else(|| "(ended)".to_owned()) } else { "(ended)".to_owned() };
        let d = tell::decision(e, tell::reach_reason(e));
        let reached = model::ProcessInfo { pid, token: crate::procs::token(pid, 0), path: read.clone(), signing_id: None, team_id: None, code: None };
        let (event, target) = tell::reach_record(e, reached);
        let path = tell::target_text(e);
        if let (Some(t), Some(rule)) = (&tag, d.rule)
            && e.verdict != Verdict::Told
        {
            sessions.refused(t, rule, &exe, path.as_bytes());
        }
        let tripped = trip(procs, tag.as_ref(), d.rule, &exe, path.as_bytes(), e.pid, e.place, e.verdict != Verdict::Told);
        let session = tag.as_ref().map_or("(ended)", |t| t.session.as_str()).to_owned();
        if tripped.is_empty() && !self.limiter.record(&session, d.rule.unwrap_or("an unknown rule"), now) {
            return e.verdict;
        }
        if e.verdict != Verdict::Told || self.limiter.allow(&session, &path, now) {
            let (full, plain) = tell::reach_lines(e, &read, tag.as_ref(), &exe);
            log.session_line(full, plain);
        }
        *seq += 1;
        let asked = Asked { event, pid: e.pid, token, parent: procs.parent_token(e.pid), exe, target, tag, decision: d, latency_us: 0 };
        let mut r = decide::record(run, *seq, mode, asked);
        if let record::Target::Reach { route, .. } = &e.target {
            r.args = vec![route.name().to_owned()];
        }
        r.tripwire = tripped;
        log.record(r);
        e.verdict
    }

    /// Tell R-008's record, a session's change of mode, owner or size of one
    /// of Guard's own files, or its signal to one of Guard's own programs:
    /// the file by its path as the survey named it, or the program signalled
    /// by its executable while its number is still that process's; its
    /// lines, its step's record and its decision log record.
    #[allow(clippy::too_many_arguments)]
    fn tell_guard(&mut self, e: &Event, dev: u32, ino: u64, procs: &mut Procs<Proc>, cgroup: &dyn Fn(u64) -> Option<String>, sessions: &mut Sessions, seq: &mut u64, run: &str, mode: Mode, log: &Log, now: Instant) -> Verdict {
        use crate::procfs::Reader;
        let (token, tag, exe) = self.caller(e, procs, cgroup);
        let path = self.guard.lock().unwrap_or_else(PoisonError::into_inner).get(&(dev, ino)).cloned().unwrap_or_else(|| tell::target_text(e).into_bytes());
        let pid = match &e.target {
            record::Target::Guard { pid, .. } => *pid,
            _ => 0,
        };
        let read = if pid != 0 { Proc.exe(pid).unwrap_or_else(|| "(ended)".to_owned()) } else { String::new() };
        let d = tell::decision(e, tell::guard_reason(e));
        let reached = model::ProcessInfo { pid, token: crate::procs::token(pid, 0), path: read.clone(), signing_id: None, team_id: None, code: None };
        let (event, target) = tell::guard_record(e, &path, reached);
        if let (Some(t), Some(rule)) = (&tag, d.rule)
            && e.verdict != Verdict::Told
        {
            sessions.refused(t, rule, &exe, &path);
        }
        let tripped = trip(procs, tag.as_ref(), d.rule, &exe, &path, e.pid, e.place, e.verdict != Verdict::Told);
        let session = tag.as_ref().map_or("(ended)", |t| t.session.as_str()).to_owned();
        if tripped.is_empty() && !self.limiter.record(&session, d.rule.unwrap_or("an unknown rule"), now) {
            return e.verdict;
        }
        if e.verdict != Verdict::Told || self.limiter.allow(&session, &String::from_utf8_lossy(&path), now) {
            let (full, plain) = tell::guard_lines(e, &path, &read, tag.as_ref(), &exe);
            log.session_line(full, plain);
        }
        *seq += 1;
        let asked = Asked { event, pid: e.pid, token, parent: procs.parent_token(e.pid), exe, target, tag, decision: d, latency_us: 0 };
        let mut r = decide::record(run, *seq, mode, asked);
        r.tripwire = tripped;
        log.record(r);
        e.verdict
    }

    /// Tell R-046's record, a session's run of a program from an open file
    /// refused or told: the name the kernel gave the program, by what the
    /// program read of it; its lines, its step's record and its decision log
    /// record, an exec of that name. And R-047's, a request for a kernel module,
    /// by the module's name.
    #[allow(clippy::too_many_arguments)]
    fn tell_evade(&mut self, e: &Event, procs: &mut Procs<Proc>, cgroup: &dyn Fn(u64) -> Option<String>, sessions: &mut Sessions, seq: &mut u64, run: &str, mode: Mode, log: &Log, now: Instant) -> Verdict {
        let (token, tag, exe) = self.caller(e, procs, cgroup);
        let module = matches!(e.target, record::Target::Module { .. });
        let d = tell::decision(e, if module { policy::modules::REASON } else { tell::evade_reason(e) });
        let text = tell::target_text(e);
        let program = model::ProcessInfo { pid: e.pid, token: crate::procs::token(e.pid, 0), path: text.clone(), signing_id: None, team_id: None, code: None };
        let (event, target) = if module { tell::module_record(e) } else { tell::evade_record(e, program) };
        if let (Some(t), Some(rule)) = (&tag, d.rule)
            && e.verdict != Verdict::Told
        {
            sessions.refused(t, rule, &exe, text.as_bytes());
        }
        let tripped = trip(procs, tag.as_ref(), d.rule, &exe, text.as_bytes(), e.pid, e.place, e.verdict != Verdict::Told);
        let session = tag.as_ref().map_or("(ended)", |t| t.session.as_str()).to_owned();
        if tripped.is_empty() && !self.limiter.record(&session, d.rule.unwrap_or("an unknown rule"), now) {
            return e.verdict;
        }
        if e.verdict != Verdict::Told || self.limiter.allow(&session, &text, now) {
            let (full, plain) = if module { tell::module_lines(e, tag.as_ref(), &exe) } else { tell::evade_lines(e, tag.as_ref(), &exe) };
            log.session_line(full, plain);
        }
        *seq += 1;
        let asked = Asked { event, pid: e.pid, token, parent: procs.parent_token(e.pid), exe, target, tag, decision: d, latency_us: 0 };
        let mut r = decide::record(run, *seq, mode, asked);
        if let record::Target::Evade { act, size, .. } = &e.target {
            r.args = if *act == policy::evade::Act::SetXattr { vec![act.name().to_owned(), size.to_string()] } else { vec![act.name().to_owned()] };
        }
        r.tripwire = tripped;
        // Offered to the live feed too, so `guard log` and the notifier tell
        // it, as the network layer's are.
        to_feed(e.pid, self.started(e), &r, procs);
        log.record(r);
        e.verdict
    }

    /// Tell R-102's record, a session's open of a device node told or
    /// refused: its lines, told once a minute for each session and node, and
    /// its decision log record, an open of the node by its numbers.
    #[allow(clippy::too_many_arguments)]
    fn tell_device(&mut self, e: &Event, procs: &mut Procs<Proc>, cgroup: &dyn Fn(u64) -> Option<String>, sessions: &mut Sessions, seq: &mut u64, run: &str, mode: Mode, log: &Log, now: Instant) -> Verdict {
        let (token, tag, exe) = self.caller(e, procs, cgroup);
        let d = tell::decision(e, tell::device_reason(e));
        let (event, target) = tell::device_record(e);
        let path = tell::target_text(e);
        let args = match &e.target {
            record::Target::Device { raw: true, write, .. } => vec!["raw".to_owned(), (if *write { "write" } else { "read" }).to_owned()],
            _ => vec!["capture".to_owned()],
        };
        if let (Some(t), Some(rule)) = (&tag, d.rule)
            && e.verdict != Verdict::Told
        {
            sessions.refused(t, rule, &exe, path.as_bytes());
        }
        let tripped = trip(procs, tag.as_ref(), d.rule, &exe, path.as_bytes(), e.pid, e.place, e.verdict != Verdict::Told);
        let session = tag.as_ref().map_or("(ended)", |t| t.session.as_str()).to_owned();
        if tripped.is_empty() && !self.limiter.record(&session, d.rule.unwrap_or("an unknown rule"), now) {
            return e.verdict;
        }
        if e.verdict != Verdict::Told || self.limiter.allow(&session, &path, now) {
            let (full, plain) = tell::device_lines(e, tag.as_ref(), &exe);
            log.session_line(full, plain);
        }
        *seq += 1;
        let asked = Asked { event, pid: e.pid, token, parent: procs.parent_token(e.pid), exe, target, tag, decision: d, latency_us: 0 };
        let mut r = decide::record(run, *seq, mode, asked);
        r.args = args;
        r.tripwire = tripped;
        log.record(r);
        e.verdict
    }

    /// Tell R-014's record, a counted change refused: its lines, the one
    /// that tripped the limit always, the rest within the session's limit
    /// for the rule; its step's record and its decision log record, each end
    /// by its own name.
    #[allow(clippy::too_many_arguments)]
    fn tell_bulk(&mut self, e: &Event, procs: &mut Procs<Proc>, cgroup: &dyn Fn(u64) -> Option<String>, sessions: &mut Sessions, seq: &mut u64, run: &str, mode: Mode, log: &Log, now: Instant) -> Verdict {
        let (token, tag, exe) = self.caller(e, procs, cgroup);
        let d = tell::decision(e, tell::bulk_reason(e));
        let (event, target) = tell::bulk_record(e);
        let named = tell::target_text(e);
        if let (Some(t), Some(rule)) = (&tag, d.rule) {
            sessions.refused(t, rule, &exe, named.as_bytes());
        }
        let session = tag.as_ref().map_or("(ended)", |t| t.session.as_str()).to_owned();
        let tripped = tell::bulk_tripped(e);
        // The probing tripwire counts the change that started the cool-down,
        // once, and none it refuses during it, which the session did not
        // ask anything new by.
        let trips = trip(procs, tag.as_ref(), d.rule, &exe, named.as_bytes(), e.pid, e.place, tripped);
        if !tripped && trips.is_empty() && !self.limiter.record(&session, d.rule.unwrap_or("an unknown rule"), now) {
            return e.verdict;
        }
        let (full, plain) = tell::bulk_lines(e, tag.as_ref(), &exe);
        log.session_line(full, plain);
        *seq += 1;
        let asked = Asked { event, pid: e.pid, token, parent: procs.parent_token(e.pid), exe, target, tag, decision: d, latency_us: 0 };
        let mut r = decide::record(run, *seq, mode, asked);
        r.tripwire = trips;
        tell::give_bulk(e, r, |r| to_feed(e.pid, self.started(e), r, procs), |r| log.record(r));
        e.verdict
    }

    /// A build folder a program asked of the daemon (R-014), handed to the
    /// judge, off the worker: the change was counted already, as if no marker
    /// were beside the folder, so the judge counts nothing; it only puts its
    /// judgement in the builds map. An ask the judge has no room for is
    /// dropped, asked again at the next change.
    fn tell_ask(&mut self, e: &Event) -> Verdict {
        let record::Target::Ask { dev, ino, generation, parent_ino, parent_generation, ext4 } = e.target else { return Verdict::Told };
        if let Some(j) = &self.judges {
            let _ = j.try_send(Judge::Handle { dev, ino, generation, parent_ino, parent_generation, ext4 });
        }
        Verdict::Told
    }

    /// Tell one record: its decision log record under its rule, its line,
    /// a told one at most once a minute for its session and listener, and,
    /// for a refusal in a CI step's session, its step's record. Gives the
    /// record's verdict, for the stats line.
    #[allow(clippy::too_many_arguments)]
    /// `cgroup` gives the path of a session's cgroup in Guard's hierarchy by
    /// its identifier.
    pub fn tell(&mut self, e: &Event, procs: &mut Procs<Proc>, cgroup: &dyn Fn(u64) -> Option<String>, sessions: &mut Sessions, seq: &mut u64, run: &str, mode: Mode, log: &Log, now: Instant) -> Verdict {
        if matches!(e.kind, record::Kind::ReadsMove | record::Kind::ReadsLink) && e.rule != progs::R_READS {
            return self.tell_kept(e, procs, cgroup, sessions, seq, run, mode, log, now);
        }
        if matches!(e.kind, record::Kind::ReadsMove | record::Kind::ReadsLink) {
            return self.tell_reads(e, procs, cgroup, sessions, seq, run, mode, log, now);
        }
        if e.kind == record::Kind::BulkAsk {
            return self.tell_ask(e);
        }
        if e.kind == record::Kind::Net {
            return self.tell_net(e, procs, cgroup, sessions, seq, run, mode, log, now);
        }
        if matches!(e.kind, record::Kind::BulkUnlink | record::Kind::BulkRename | record::Kind::BulkTrunc | record::Kind::BulkLink) {
            return self.tell_bulk(e, procs, cgroup, sessions, seq, run, mode, log, now);
        }
        if let record::Target::Place { dev, ino, .. } = e.target {
            return self.tell_place(e, dev, ino, procs, cgroup, sessions, seq, run, mode, log, now);
        }
        if let record::Target::Proc { pid, start, .. } = e.target {
            return self.tell_proc(e, pid, start, procs, cgroup, sessions, seq, run, mode, log, now);
        }
        if let record::Target::Reach { pid, start, .. } = e.target {
            return self.tell_reach(e, pid, start, procs, cgroup, sessions, seq, run, mode, log, now);
        }
        if let record::Target::Guard { dev, ino, .. } = e.target {
            return self.tell_guard(e, dev, ino, procs, cgroup, sessions, seq, run, mode, log, now);
        }
        if let record::Target::Module { .. } | record::Target::Evade { .. } = e.target {
            return self.tell_evade(e, procs, cgroup, sessions, seq, run, mode, log, now);
        }
        if let record::Target::Device { .. } = e.target {
            return self.tell_device(e, procs, cgroup, sessions, seq, run, mode, log, now);
        }
        let (token, tag, exe) = self.caller(e, procs, cgroup);
        let name = match &e.target {
            record::Target::Unix(n) => Some(n.clone()),
            record::Target::Tcp(..)
            | record::Target::Place { .. }
            | record::Target::Proc { .. }
            | record::Target::Reach { .. }
            | record::Target::Guard { .. }
            | record::Target::Evade { .. }
            | record::Target::Device { .. }
            | record::Target::Module { .. }
            | record::Target::Bulk { .. }
            | record::Target::Ask { .. }
            | record::Target::Net { .. } => None,
        };
        let by_name = name.as_ref().and_then(|n| self.reasons.lock().unwrap_or_else(PoisonError::into_inner).get(n).copied());
        let reason = tell::reason(e, by_name);
        let d = tell::decision(e, reason);
        let target = tell::target_text(e);
        // R-023's own told switch needs `net_lines`'s own wording, "(observe
        // or --network told: allowed)" and `NET_WHY`, not the generic
        // `lines`'s "(observe: allowed)" and `OUTSIDE`, which name the wrong
        // mode and the wrong reason for a bus or Varlink refusal.
        let (full, plain) = if e.rule == progs::R_NET { tell::net_lines(e, reason, &target, tag.as_ref(), &exe) } else { tell::lines(e, reason, tag.as_ref(), &exe) };
        let session = tag.as_ref().map_or("(ended)", |t| t.session.as_str()).to_owned();
        // R-023's own records reach here too (`names_bus`, `Kind::Stream`,
        // never `tell_net`'s own `Kind::Net` path), so they need the same
        // told-switch handling `tell_net` gives its own: a would-be
        // refusal `--network told` let through while the daemon enforces
        // is no more a real refusal to the session's own count than
        // observe mode's own is. Every other rule here has no told switch of
        // its own, so a would-be refusal of theirs only ever comes from the
        // whole daemon observing, where `mode` already is, and this changes
        // nothing for them.
        let counts = if e.rule == progs::R_NET { tell::net_counts_as_refusal(e.verdict, mode) } else { e.verdict != Verdict::Told };
        if counts
            && let (Some(t), Some(rule)) = (&tag, d.rule)
        {
            sessions.refused(t, rule, &exe, target.as_bytes());
        }
        let tripped = trip(procs, tag.as_ref(), d.rule, &exe, target.as_bytes(), e.pid, e.place, e.verdict != Verdict::Told);
        // Within each session's limit for the rule, and the limit in all;
        // a told line once a minute for each session and listener besides;
        // a trip's record whatever the limit.
        if tripped.is_empty() && !self.limiter.record(&session, d.rule.unwrap_or("an unknown rule"), now) {
            return e.verdict;
        }
        if e.verdict != Verdict::Told || self.limiter.allow(&session, &target, now) {
            log.session_line(full, plain);
        }
        *seq += 1;
        let asked = Asked {
            event: EventKind::AuthUipcConnect,
            pid: e.pid,
            token,
            parent: procs.parent_token(e.pid),
            exe,
            target: Target::Socket { path: target, alias_of: None },
            tag,
            decision: d,
            latency_us: 0,
        };
        // Observe mode's own shape for a would-be refusal, as `tell_net` gives
        // its own, for the same reason as above.
        let record_mode = if e.rule == progs::R_NET { tell::net_record_mode(e.verdict, mode) } else { mode };
        let mut r = decide::record(run, *seq, record_mode, asked);
        r.tripwire = tripped;
        // R-016's server, by the name a block reads (`Server::named`).
        if e.rule == progs::R_MULTIPLEXER {
            r.args = tell::server(e.program).and_then(policy::outside::Server::named).map(|n| vec![n.to_owned()]).unwrap_or_default();
        }
        // Every name a session looks up may ask a bus judged by R-023, so
        // those stay in the log alone.
        if e.rule != progs::R_NET {
            to_feed(e.pid, self.started(e), &r, procs);
        }
        log.record(r);
        e.verdict
    }
}

fn unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)).unwrap_or(0)
}

/// Offer the block a program's record makes, if any, to the feed, for the
/// process `pid` started at `start`.
fn to_feed(pid: u32, start: Option<u64>, r: &model::Record, procs: &Procs<Proc>) {
    let Some(tag) = &r.agent else { return };
    let users = crate::feed::users_of(procs, &crate::opener::ProcFs, pid, start, tag.root_token);
    if let Some(b) = crate::feed::block_shaped(r, users, None, unix_ms(), false) {
        crate::tripwire::worker::offer(procs, b);
    }
}

impl Telling {
    /// The probing tripwire's charge of `n` refusals the programs made past
    /// a session's record budget under `rule`, for the session the budget's
    /// key `id` names: its cgroup's, or with its top bit set its process's.
    /// Refusals of a process no session holds, nor held when it ended, are no
    /// session's to count.
    pub fn unrecorded(&mut self, id: u64, rule: u64, place: u64, n: u64, procs: &mut Procs<Proc>, cgroup: &dyn Fn(u64) -> Option<String>) -> Vec<model::Tripped> {
        let Ok(code) = u32::try_from(rule & 0xff) else { return Vec::new() };
        let Some(rule) = tell::rule_name(code) else { return Vec::new() };
        // The session the key's records were made in, else as the key
        // names one now, else, for a process that has ended, the session
        // lineage ended it in.
        let pid = if id & (1 << 63) == 0 { 0 } else { u32::try_from(id & 0xffff_ffff).unwrap_or(0) };
        let tag = self.keys.get(id).cloned().or_else(|| if pid == 0 { cgroup(id).and_then(|p| procs.cgroup_session(&p)) } else { procs.tag(pid).1.or_else(|| procs.ended_session(pid).flatten()) });
        match tag {
            Some(t) => crate::tripwire::worker::charge_unrecorded(procs, &t, rule, place, n, pid),
            None => Vec::new(),
        }
    }
}

/// The probing tripwire's charge of a record the programs made, for a
/// session it names under a rule: a refusal counted, by the place the
/// programs fold it as, so it is one with the same place refused past the
/// budget, or a rule that trips at once.
#[allow(clippy::too_many_arguments)]
fn trip(procs: &mut Procs<Proc>, tag: Option<&model::AgentTag>, rule: Option<&str>, exe: &str, target: &[u8], pid: u32, place: Option<u64>, refused: bool) -> Vec<model::Tripped> {
    match (tag, rule) {
        (Some(t), Some(rule)) => crate::tripwire::worker::charge(procs, &crate::tripwire::Charge { tag: t, rule, program: exe, target, pid, refused, place, canary: false, own_block: true, dyld_env: false, root_actor: false, root_live: false, root_cli: false }),
        _ => Vec::new(),
    }
}

/// Every pin taken away, for a start that loads nothing, and what could
/// not be removed said.
pub fn unpin(log: &Log) {
    for left in load::remove_pins() {
        log.warning(format!("a pin of Guard's BPF programs could not be taken away: {left}"));
    }
}
