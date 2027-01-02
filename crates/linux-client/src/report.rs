//! The report socket: `control::protocol`, version 1, as `guardd` serves it
//! on macOS (`crates/es-client/src/serve.rs`), so that the same `guard` and
//! its notifier read `guardd-linux`: `status`, `blocks` and `watch`. It
//! reports, but for one request: `resume`, the probing tripwire's, served
//! to root outside every session alone, continues a session the tripwire
//! holds paused. Nothing else sent on it changes what is enforced: exceptions
//! and the pause are changed in the guards file, by root. A request does change
//! lineage's own state, as every decision does: naming the asker's session may
//! read its process from `/proc` and keep it as outside every step.
//!
//! The socket is open to every local account, mode 666 in a folder of
//! root's that no one else may write (`control::socket::listen_open`). Who
//! a caller is comes from the connection, never from what it asks: its user
//! and pid from `SO_PEERCRED`, as the kernel recorded them at the connect,
//! and its session from lineage, which the worker looks up for that pid
//! with lineage brought up to date first. A caller whose session cannot be
//! told, or whose process has ended by then, is answered nothing
//! (`daemon::who`). So a process in a session sees its own session's blocks
//! and its scripts'; any other process the blocks of processes its user
//! logged in to start or runs as; root every block (`feed::Viewer`).
//!
//! It is a bulkhead, as `guardd`'s is: its own threads, a bounded share of
//! them for each account's own programs, for each session and for callers
//! that cannot be placed (`control::places`), one time limit on each request
//! and one on each reply, and only short
//! locks on what the worker uses. Each connection asks the worker
//! one lookup between two decisions, which costs less than one open does,
//! and every open on the marked file systems, any account's, already comes
//! to the worker; so a flood of requests slows the worker no more than a
//! flood of opens could. `exposure` is the exception: a listing, made at
//! most once in five seconds however many ask, asks the worker for a drain
//! and up to `listing::MAX_ASKED` lookups, of the holders it keeps.

#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use control::protocol::{
    Caller, HEARTBEAT, LinuxOutside, LinuxSelfProtection, LinuxStatus, MAX_LIMIT, MAX_REQUEST, Op, Reply,
    Request, Status, ToolBinding,
    CALLERS_WAITING, UNKNOWN_CALLER, reply_line,
};
use control::places::{Key, Places};
use control::write::write_within;
use model::AgentTag;

use crate::feed::{Feed, Item, Viewer};
use crate::outside::load::Group;
use crate::outside::record::Verdict as BusVerdict;

mod placing;
use placing::{Placing, Process, Turn};

/// Each reply must be written whole within this, however slowly it is read.
pub const REPLY_TIME: Duration = Duration::from_secs(2);
/// A client has this long, in all, to send its request.
pub const REQUEST_TIME: Duration = Duration::from_secs(3);
/// `blocks` with no limit returns this many.
pub const DEFAULT_LIMIT: usize = 50;

/// What `guard exposure` asks, which `guardd-linux` does not serve.
pub const NO_EXPOSURE: &str = "guardd-linux makes no listing of what listens to the network";
/// Which services' files are used, by which macOS chooses decoys to plant, is
/// not kept here.
pub const NO_CANARIES: &str = "guardd-linux does not note which services are used, so it has none to plant decoys for";

/// What `status` reports that does not change while `guardd-linux` runs.
#[derive(Clone, Debug)]
pub struct Fixed {
    pub pid: u32,
    pub started_unix: u64,
    pub run: String,
    pub mode: String,
    pub roots: Vec<String>,
    pub consumers_file: Option<String>,
    pub session_cores_zero: bool,
    /// Self-protection's parts known at the start: R-027 and R-008, which
    /// file system marks give; the polkit parts are read at each status.
    pub self_protection: LinuxSelfProtection,
    /// The marks placed, which say whether R-013 sees a write at all.
    pub marks: crate::config::Marks,
    /// How R-038 is set (`--path-lookalike`), as its word.
    pub path_lookalike: &'static str,
    /// Which events of a session the decision log records beside its decisions.
    pub log_level: crate::config::LogLevel,
    /// R-044's setting, which the status says as a word.
    pub traces: policy::footholds::Setting,
    /// How R-045 is set.
    pub disguise: policy::disguise::Setting,
    /// Whether a session's write to a history file is told (R-100).
    pub history: policy::records::History,
}

/// What the worker last found of the tools bound by their file: their
/// names, each file as checked, and whether Yama's scope has been seen
/// below 2 since the start.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Binding {
    pub consumers: Vec<String>,
    pub tools: Vec<ToolBinding>,
    pub scope_seen_low: bool,
}

/// What the report socket shares with the worker.
pub struct Shared {
    pub fixed: Fixed,
    /// The developer's exceptions and pause, kept in step with the guards
    /// file by its own thread (`control::guards::spawn`).
    pub guards: std::sync::Arc<Mutex<::control::guards::GuardState>>,
    pub feed: Mutex<Feed>,
    pub binding: Mutex<Binding>,
    /// Protected files known by inode, as the daemon's index counts them.
    pub protected_known: Box<dyn Fn() -> usize + Send + Sync>,
    /// The keys `IdentityFile` lines name (R-002), as `guard status` shows
    /// them.
    pub identity_keys: Box<dyn Fn(u32) -> ::control::protocol::IdentityKeysStatus + Send + Sync>,
    /// A machine setting's first line, read now: `/proc/sys/...`.
    pub setting: Box<Setting>,
    /// Whether the polkit socket is served, once it is.
    pub polkit_served: std::sync::atomic::AtomicBool,
    /// Whether the notification group of renames and links is held, once
    /// it is made.
    pub notifications: std::sync::atomic::AtomicBool,
    /// Whether the installer's polkit rule is in place, read now.
    pub polkit_rule: Box<dyn Fn() -> bool + Send + Sync>,
    /// What Guard's BPF programs hold, once the start has tried them, which
    /// is before the report socket serves.
    pub outside: std::sync::OnceLock<LinuxOutside>,
    /// The runs the kernel has skipped of those programs that refuse, and
    /// their groups, read at each status.
    pub outside_skipped: std::sync::Arc<crate::outside::load::Skips>,
    /// The parts of those programs' layer stopped since the start.
    pub outside_stopped: std::sync::Arc<crate::outside::load::Stopped>,
    /// How many folders R-014's moved map holds, as its sweep last counted
    /// them.
    pub outside_moved: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// How many times the received group's own mark of a received socket
    /// could not be made because its map was already full, as the tables
    /// thread counts it.
    pub outside_unixrecvd_full: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// The listing of what listens to the network, made when `guard
    /// exposure` asks (`listing.rs`), once the report socket serves; unset
    /// where none is made.
    pub exposure: std::sync::OnceLock<Exposure>,
    /// The roots for code from outside as this daemon runs them, set once
    /// at its start, and how many listeners the exposed kind has marked now
    /// and how many listens its program had no room for, kept current by
    /// the worker.
    pub footholds: std::sync::OnceLock<control::protocol::LinuxFootholds>,
    pub exposed_marked: std::sync::atomic::AtomicU64,
    pub exposed_lost: std::sync::atomic::AtomicU64,
    /// Whether the last listing that marks was whole, and how many holders
    /// beyond loopback it left unjudged.
    pub exposed_marking_whole: std::sync::atomic::AtomicBool,
    pub exposed_unjudged: std::sync::atomic::AtomicU64,
    /// What the worker says of the volumes judged under R-036: kept current
    /// as the mount table changes, and none until the start has set it.
    pub volumes: Arc<Mutex<Option<control::protocol::LinuxVolumes>>>,
    /// The agents' own programs the notes know by their files, and whether
    /// the start's look for them was cut short: unset with inode marks.
    pub agent_programs: std::sync::OnceLock<(crate::notes::Programs, bool)>,
    /// The paths the start left to a thread of their own, being on a share,
    /// and how each stands (`shares.rs`).
    pub unmarked: Arc<crate::shares::Registry>,
    /// The worker's answer to the probing tripwire's requests, `tripwire`
    /// and `resume`, once it runs.
    pub tripwire: std::sync::OnceLock<Arc<Trip>>,
    /// The canaries (R-030), kept in step with the register by
    /// `crate::canaries::spawn`, off by default if none is named.
    pub canaries: Arc<Mutex<crate::canaries::State>>,
    /// Whether the network layer's forwarder of names currently answers,
    /// read now, not cached; a closure rather than the tables themselves,
    /// since this module is cross-platform and the tables are not.
    /// Unset where the layer is not loaded at all.
    pub forwarder_up: std::sync::OnceLock<Box<dyn Fn() -> bool + Send + Sync>>,
    /// What became of the decision log's records, read now; unset until the
    /// watchdog, which counts the late answers, is made.
    pub log_counts: std::sync::OnceLock<Box<dyn Fn() -> Option<::control::protocol::DecisionLogStatus> + Send + Sync>>,
    /// Where each account's phrase is kept, for `phrase`.
    pub phrases: Arc<dyn ::control::phrase::Source>,
    /// The analyser's requests, for `analyser`: the cap on alerts offered
    /// and what became of them, for `guard status`.
    pub analyser: control::intake::Intake,
}

/// A request of the probing tripwire's, for the worker: who asks, as the
/// report socket found them, and the session to resume, for `resume`.
pub use control::tripwire::TripAsk;

/// How the report socket asks the worker about the tripwire.
pub type Trip = dyn Fn(TripAsk) -> Reply + Send + Sync;

/// Said to a `tripwire` or `resume` asker before the worker answers them.
pub const NO_TRIPWIRE: &str = "guardd-linux's tripwire is not answering yet";

/// The exposure inventory's listing as the report socket serves it: made
/// on a helper thread of the lister's, one at a time, a fresh one given
/// again, and each asker shown its own view of it.
pub struct Exposure {
    pub lister: Arc<crate::listing::Lister>,
    pub make: crate::listing::Make,
}

/// Said to an `exposure` asker when no listing finished in time and none
/// was made before.
pub const LISTING_LATE: &str = "guardd-linux's listing of what listens did not finish in time; ask again in a moment";

/// What the status says of Guard's BPF programs once the start has tried
/// them: `loaded`, Ok with each group that failed and whether the start's
/// survey kept the socket files bound before it, or Err with why none is
/// loaded; what they do with a session's connection to its bus; Guard's
/// bus proxy's socket, where one is given; and whether the network layer
/// was asked for at all, its switch read before the start tries it
/// (the groups actually asked for, the way to the proxy only with a proxy and
/// the network layer's two groups only with `network`, `load::wanted` plus
/// `load::net_wanted`).
pub fn outside_status(loaded: Result<(&[Group], bool), &str>, bus: BusVerdict, proxy: Option<&str>, network: bool) -> LinuxOutside {
    use control::protocol::{BUS_REFUSED, BUS_TOLD};
    let session_bus = if bus == BusVerdict::Refused { BUS_REFUSED } else { BUS_TOLD }.to_owned();
    let bus_proxy = proxy.map(str::to_owned);
    match loaded {
        Err(why) => LinuxOutside { groups: Vec::new(), not_loaded: why.to_owned(), kept_before: false, session_bus, bus_proxy, ..LinuxOutside::default() },
        Ok((failed, surveyed)) => {
            let mut wanted = crate::outside::load::wanted(proxy.is_some());
            if network {
                wanted.extend(crate::outside::load::net_wanted());
            }
            let groups: Vec<Group> = crate::outside::load::GROUPS.into_iter().filter(|g| !failed.contains(g) && wanted.iter().any(|p| p.group == *g)).collect();
            LinuxOutside {
                kept_before: surveyed && groups.contains(&Group::Places),
                groups: groups.into_iter().map(|g| g.name().to_owned()).collect(),
                not_loaded: String::new(),
                session_bus,
                bus_proxy,
                ..LinuxOutside::default()
            }
        }
    }
}

/// Whether R-022's programs refuse a session's move of a folder that holds
/// credentials too, named beside the groups where they do.
pub fn kept_status(status: &mut LinuxOutside, refused: bool) {
    if refused {
        status.groups.push(control::protocol::OUTSIDE_KEPT.to_owned());
    }
}

/// R-033's two programs as the status says them: each setting by its name,
/// and each program's group named beside the others' where it was asked for
/// and did not fail. Every choice is made here, so that a host test holds
/// which setting each field reads; the daemon's start only calls it.
pub fn reach_status(status: &mut LinuxOutside, signals: policy::footholds::Setting, attach: policy::footholds::Setting, failed: &[Group]) {
    status.signals = signals.name().to_owned();
    status.attach = attach.name().to_owned();
    for (setting, group) in [(signals, Group::Signals), (attach, Group::Attach)] {
        if setting.on() && !failed.contains(&group) {
            status.groups.push(group.name().to_owned());
        }
    }
}

/// R-035's setting as the status says it: by its name, whether or not the
/// core group's program, which reads the names map, is loaded; the guard
/// command reads it with that group.
pub fn input_status(status: &mut LinuxOutside, input: policy::footholds::Setting) {
    status.input = input.name().to_owned();
}

/// How R-023 is set, as the status says it: the switch's word, whether or
/// not its groups loaded, so a layer that tells and refuses nothing is not
/// shown as one that refuses.
pub fn network_status(status: &mut LinuxOutside, network: policy::net::Switch) {
    use control::protocol::{NETWORK_OFF, NETWORK_ON, NETWORK_TOLD};
    status.network = match network {
        policy::net::Switch::Off => NETWORK_OFF,
        policy::net::Switch::Told => NETWORK_TOLD,
        policy::net::Switch::On => NETWORK_ON,
    }
    .to_owned();
}

/// R-008's two programs for Guard's own files and programs as the status says
/// them: each setting by its name, and each program's group named beside the
/// others' where it was asked for and did not fail, as R-033's are.
pub fn guard_status(status: &mut LinuxOutside, files: policy::footholds::Setting, signals: policy::footholds::Setting, failed: &[Group]) {
    status.guard_files = files.name().to_owned();
    status.guard_signals = signals.name().to_owned();
    for (setting, group) in [(files, Group::Guard), (signals, Group::GuardSignals)] {
        if setting.on() && !failed.contains(&group) {
            status.groups.push(group.name().to_owned());
        }
    }
}

/// R-046's two programs as the status says them: each setting by its name,
/// and their one group named beside the others' where either was asked for
/// and it did not fail, as R-033's are.
pub fn evade_status(status: &mut LinuxOutside, exec_by_fd: policy::footholds::Setting, hidden_attributes: policy::footholds::Setting, failed: &[Group]) {
    status.exec_by_fd = exec_by_fd.name().to_owned();
    status.hidden_attributes = hidden_attributes.name().to_owned();
    if (exec_by_fd.on() || hidden_attributes.on()) && !failed.contains(&Group::Evade) {
        status.groups.push(Group::Evade.name().to_owned());
    }
}

/// `--trace-programs` as the status says it: by its name, and the files'
/// group named where it was asked for and did not fail, which the setting
/// of the files' programs does not name by itself.
pub fn trace_status(status: &mut LinuxOutside, trace: policy::footholds::Setting, files_group_named: bool, failed: &[Group]) {
    status.trace_programs = trace.name().to_owned();
    if trace.on() && !files_group_named && !failed.contains(&Group::Guard) {
        status.groups.push(Group::Guard.name().to_owned());
    }
}

/// `--root-sockets` as the status says it, by its name, for the stream
/// program and the two that judge a socket handed over, whether or not they
/// loaded: the status's reading of the core group says that.
pub fn root_sockets_status(status: &mut LinuxOutside, setting: crate::config::RootSockets) {
    status.root_sockets = setting.name().to_owned();
}

/// R-103's setting as the status says it, by its name: the exec worker judges
/// it, so it holds whether or not any BPF group loaded.
pub fn tools_status(status: &mut LinuxOutside, setting: policy::footholds::Setting) {
    status.session_tools = setting.name().to_owned();
}

/// R-102's two settings as the status says them, by their names, and the
/// program's group named beside the others' where either is on and it did not
/// fail.
pub fn devices_status(status: &mut LinuxOutside, capture: policy::footholds::Setting, raw: policy::footholds::Setting, failed: &[Group]) {
    status.device_capture = capture.name().to_owned();
    status.device_raw = raw.name().to_owned();
    if (capture.on() || raw.on()) && !failed.contains(&Group::Devices) {
        status.groups.push(Group::Devices.name().to_owned());
    }
}

/// R-047's setting as the status says it, by its name, and its group named
/// beside the others' where it is on and did not fail.
pub fn module_status(status: &mut LinuxOutside, setting: policy::footholds::Setting, failed: &[Group]) {
    status.module_loads = setting.name().to_owned();
    if setting.on() && !failed.contains(&Group::Modules) {
        status.groups.push(Group::Modules.name().to_owned());
    }
}

/// The word for the marks placed, as the status gives it.
pub fn marks_word(marks: crate::config::Marks) -> &'static str {
    match marks {
        crate::config::Marks::Filesystem => control::protocol::MARKS_FILESYSTEM,
        crate::config::Marks::Inodes => control::protocol::MARKS_INODES,
    }
}

/// How a machine setting is read: its file's first line.
pub type Setting = dyn Fn(&str) -> Option<String> + Send + Sync;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How the server learns who is on the other end of a connection: its pid
/// and user, as the kernel recorded them at the connect.
pub type Peer = fn(&UnixStream) -> io::Result<(u32, u32)>;

/// The asker as it was when its connection was accepted, before anything
/// it sent was read: its start, in clock ticks after boot, and a pidfd for
/// it where the kernel gives one (`SO_PEERPIDFD`), so the process its pid
/// names later can be told to be the one that connected. None for a start that
/// could not be read.
pub struct Pinned {
    pub start: Option<u64>,
    pub pidfd: Option<std::os::fd::OwnedFd>,
}

/// How the asker with this pid is pinned at accept.
pub type Pin = fn(&UnixStream, u32) -> Pinned;

/// The session of the process with this pid, pinned at accept, if it is in
/// one, from the worker; an error when that cannot be told, or when the
/// process is no longer the one pinned.
pub type Who = dyn Fn(u32, &Pinned) -> Result<Option<AgentTag>, String> + Send + Sync;

/// Why self-protection on Linux is not wholly on, part by part; empty
/// when it is.
pub fn self_protection_note(sp: &LinuxSelfProtection, mode: &str) -> String {
    let mut off: Vec<&str> = Vec::new();
    if !sp.privilege {
        off.push("R-027 judges no program's run, as under --marks inodes");
    }
    if !sp.guard_files {
        off.push("R-008 refuses no write to Guard's files, as under --marks inodes");
    }
    if !sp.polkit_socket {
        off.push("no polkit socket is served, so polkit's rule leaves every request to polkit");
    } else if !sp.polkit_rule {
        off.push("no polkit rule of Guard's is in place, so polkit asks guardd-linux nothing");
    }
    if mode != "enforce" {
        off.push("observe mode refuses nothing");
    }
    off.join("; ")
}

/// R-044's setting as the status says it.
pub fn traces_word(setting: policy::footholds::Setting) -> ::control::protocol::Traces {
    use ::control::protocol::Traces;
    match setting {
        policy::footholds::Setting::Off => Traces::Off,
        policy::footholds::Setting::Told => Traces::Told,
        policy::footholds::Setting::Refused => Traces::Refused,
    }
}

/// The status, as `caller` is shown it.
pub fn status(shared: &Shared, caller: Caller) -> Status {
    let f = &shared.fixed;
    let binding = lock(&shared.binding).clone();
    let (seen, since_start, watched_since_unix) = {
        let mut feed = lock(&shared.feed);
        let (seen, since_start) = feed.counts(&Viewer { uid: caller.uid, session: caller.session.clone() });
        (seen, since_start, feed.watched_since(caller.uid))
    };
    let setting = |p: &str| (shared.setting)(p).map(|v| v.trim().to_owned());
    let sp = LinuxSelfProtection {
        polkit_socket: shared.polkit_served.load(std::sync::atomic::Ordering::Relaxed),
        polkit_rule: (shared.polkit_rule)(),
        ..f.self_protection.clone()
    };
    let sp_note = self_protection_note(&sp, &f.mode);
    let listing = shared.exposure.get().and_then(|e| e.lister.last()).map(|l| crate::listing::summary_for(&l, caller.uid));
    let identity_keys = caller.session.is_none().then(|| (shared.identity_keys)(caller.uid));
    let path_lookalike = caller.session.is_none().then(|| Box::new(::control::protocol::PathLookalikeStatus { setting: f.path_lookalike.to_owned() }));
    let analyser = caller.session.is_none().then(|| Box::new(shared.analyser.status()));
    let guards = ::control::guards::view(&lock(&shared.guards), Some(std::path::Path::new(::control::paths::GUARDS)), std::time::SystemTime::now(), &caller);
    // Which rules are off or told is what a session is kept from, as the
    // Mac's status keeps its own (`network`, `session_root`, `analyser`).
    let in_session = caller.session.is_some();
    let hooks = lock(&shared.feed).asked.shown_to(&caller);
    Status {
        canaries: lock(&shared.canaries).status(caller.uid, caller.session.is_some()).map(Box::new),
        pid: f.pid,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        started_unix: f.started_unix,
        run: f.run.clone(),
        mode: f.mode.clone(),
        roots: f.roots.clone(),
        consumers: binding.consumers.clone(),
        protected_known: caller.session.is_none().then(|| (shared.protected_known)()),
        guards,
        // The caller's own, of those kept; root's, every account's,
        // numbered on across restarts.
        blocks_seen: seen,
        blocks_since_start: since_start,
        caller,
        // On only with every part on, in enforce mode; else why not.
        self_protection: sp_note.is_empty(),
        self_protection_note: sp_note,
        listing,
        // The Mac's filter alone.
        network: None,
        identity_keys,
        other_process: None,
        session_root: None,
        path_lookalike,
        session_tools: None,
        disguise: None,
        // The Mac's R-044; Linux's is `linux.traces`.
        records: None,
        analyser,
        handover: None,
        decision_log: shared.log_counts.get().filter(|_| !in_session).and_then(|f| f()).map(Box::new),
        hooks,
        linux: Some(LinuxStatus {
            ptrace_scope: setting(crate::binding::PTRACE_SCOPE),
            scope_seen_low: binding.scope_seen_low,
            core_pattern: setting(crate::binding::CORE_PATTERN),
            suid_dumpable: setting(crate::binding::SUID_DUMPABLE),
            session_cores_zero: f.session_cores_zero,
            consumers_file: f.consumers_file.clone(),
            tools: binding.tools,
            watched_since_unix,
            self_protection: sp,
            notifications: shared.notifications.load(std::sync::atomic::Ordering::Relaxed),
            outside: shared.outside.get().cloned().map(|mut o| {
                (o.skipped, o.skipped_groups) = (shared.outside_skipped.total(), shared.outside_skipped.groups());
                // A part stopped since the start, said; the lineage map's
                // takes the stamps out.
                o.stopped = shared.outside_stopped.names();
                o.moved_marks = shared.outside_moved.load(std::sync::atomic::Ordering::Relaxed);
                o.unixrecvd_full = shared.outside_unixrecvd_full.load(std::sync::atomic::Ordering::Relaxed);
                if o.stopped.iter().any(|s| s == ::control::protocol::OUTSIDE_STOPPED_LINEAGE) {
                    o.groups.retain(|g| g != ::control::protocol::OUTSIDE_STAMPS);
                }
                o.forwarder_up = shared.forwarder_up.get().map(|f| f());
                Box::new(o)
            }),
            marks: Some(marks_word(f.marks).to_owned()),
            volumes: lock(&shared.volumes).clone().map(Box::new),
            agent_programs: shared.agent_programs.get().map(|(programs, short)| {
                let (files, whole) = programs.files(::control::protocol::PROGRAMS_SHOWN);
                Box::new(::control::protocol::AgentPrograms { files, whole, cut_short: *short })
            }),
            unmarked: Some(shared.unmarked.lines()).filter(|l| !l.is_empty()).map(|l| Box::new(l.into_iter().take(control::protocol::UNMARKED_SHOWN).collect())),
            log_level: Some(f.log_level.name().to_owned()),
            traces: Some(traces_word(f.traces)),
            history_told: Some(f.history.on()),
            footholds: shared.footholds.get().cloned().map(|mut h| {
                h.marked = shared.exposed_marked.load(std::sync::atomic::Ordering::Relaxed);
                h.lost = shared.exposed_lost.load(std::sync::atomic::Ordering::Relaxed);
                h.marking_not_whole = !shared.exposed_marking_whole.load(std::sync::atomic::Ordering::Relaxed);
                h.unjudged = shared.exposed_unjudged.load(std::sync::atomic::Ordering::Relaxed);
                Box::new(h)
            }),
            disguise: Some(Box::new(::control::protocol::LinuxDisguise { setting: f.disguise.name().to_owned() })),
            system: Some(Box::new(crate::system_secrets::status())),
        }
        .shown_to(in_session)),
    }
}

/// Milliseconds since the epoch, as a block's `unix_ms` is stamped.
fn unix_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The one reply to every request but `watch`.
pub fn answer(shared: &Shared, viewer: &Viewer, caller: Caller, req: &Request) -> Reply {
    if matches!(req.op, Op::Begin | Op::Why) {
        lock(&shared.feed).asked.asked(&caller, req.agent, unix_ms() / 1000);
    }
    match req.op {
        Op::Status => Reply::Status(status(shared, caller)),
        Op::Blocks => {
            let limit = req.limit.unwrap_or(DEFAULT_LIMIT).min(MAX_LIMIT);
            let (blocks, total) = {
                let feed = lock(&shared.feed);
                (feed.recent(viewer, limit, req.after.unwrap_or(0)), feed.total_for(viewer))
            };
            Reply::blocks(blocks, total)
        }
        Op::Begin => match req.call.as_deref() {
            Some(call) if lock(&shared.feed).begin(viewer, call) => Reply::Begun,
            Some(_) => Reply::Error { error: ::control::protocol::BEGIN_OUTSIDE.into() },
            None => Reply::Error { error: "begin needs a call".into() },
        },
        Op::Why => match lock(&shared.feed).why(viewer, req.call.as_deref(), unix_ms()) {
            Some(blocks) => Reply::Why { blocks },
            None => Reply::Error { error: ::control::protocol::WHY_OUTSIDE.into() },
        },
        Op::Exposure => match shared.exposure.get() {
            Some(e) => match e.lister.get(&e.make) {
                Some(l) => Reply::Exposure(crate::listing::shown(&l, caller.uid)),
                None => Reply::Error { error: LISTING_LATE.into() },
            },
            None => Reply::Error { error: NO_EXPOSURE.into() },
        },
        Op::Watch => Reply::Error { error: "watch is served on its own connection".into() },
        // The worker's, which keeps the tripwire.
        Op::Tripwire | Op::Resume => match shared.tripwire.get() {
            Some(trip) => trip(TripAsk { uid: caller.uid, session: caller.session.clone(), resume: req.session.clone(), hold: None }),
            None => Reply::Error { error: NO_TRIPWIRE.into() },
        },
        Op::Noticed => Reply::Error { error: NO_CANARIES.into() },
        // The account the connection shows, outside every session alone; a
        // caller the worker cannot place never reaches here (`client`).
        Op::Phrase => ::control::phrase::answer(&*shared.phrases, &caller),
        // Root's alone, and outside every session (`Intake::request`); a
        // request to pause a session is the worker's, which checks it eight
        // ways before it acts (`tripwire::worker::hold_request`).
        Op::Analyser if req.hold.is_some() => match shared.tripwire.get() {
            Some(trip) => {
                let reply = trip(TripAsk { uid: caller.uid, session: caller.session.clone(), resume: None, hold: req.hold.clone() });
                shared.analyser.count_hold(&reply);
                reply
            }
            None => {
                shared.analyser.refuse();
                Reply::Error { error: NO_TRIPWIRE.into() }
            }
        },
        Op::Analyser => match shared.analyser.request(caller.session.is_none() && caller.uid == 0, req, &model::rfc3339_utc(std::time::SystemTime::now()), unix_ms()) {
            Ok(block) => {
                lock(&shared.feed).offer(block);
                Reply::Analysed { heard: ::control::protocol::Heard::Offered }
            }
            Err(reply) => *reply,
        },
    }
}

/// What a client sent as its request.
#[derive(Debug, PartialEq, Eq)]
enum Line {
    Text(String),
    TooLong,
}

/// Read one request line, all of it within `within` however slowly it
/// trickles in, so a client cannot hold its place by sending a byte at a
/// time. A connection closed early gives what came.
fn read_request(stream: &UnixStream, within: Duration) -> io::Result<Line> {
    let late = || io::Error::new(io::ErrorKind::TimedOut, "the request took too long to arrive");
    let deadline = Instant::now() + within;
    let mut line = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(late());
        }
        stream.set_read_timeout(Some(left))?;
        let n = match (&mut &*stream).read(&mut buf) {
            Ok(n) => n,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => return Err(late()),
            Err(e) => return Err(e),
        };
        if n == 0 {
            break;
        }
        line.extend_from_slice(&buf[..n]);
        if let Some(end) = line.iter().position(|&b| b == b'\n') {
            line.truncate(end);
            break;
        }
        if line.len() > MAX_REQUEST {
            break;
        }
    }
    if line.len() > MAX_REQUEST {
        return Ok(Line::TooLong);
    }
    Ok(Line::Text(String::from_utf8_lossy(&line).into_owned()))
}

/// Each reply whole within [`REPLY_TIME`].
fn send(stream: &mut UnixStream, reply: Reply) -> io::Result<()> {
    write_within(stream, reply_line(reply).as_bytes(), REPLY_TIME)
}

/// The answer when a request is longer than [`MAX_REQUEST`].
fn too_long() -> Reply {
    Reply::Error { error: format!("a request is at most {MAX_REQUEST} bytes") }
}

/// A caller, once asked for: its user and its session, or why it is told
/// nothing.
type Placed = Result<(u32, Option<AgentTag>), String>;

/// The caller at the other end of a connection, asked for once.
fn place(ids: io::Result<(u32, u32)>, pinned: Option<Pinned>, who: &Who) -> Placed {
    match (ids, pinned) {
        (Ok((pid, uid)), Some(pinned)) if pid != 0 => who(pid, &pinned).map(|session| (uid, session)),
        _ => Err(UNKNOWN_CALLER.into()),
    }
}

/// The share of the places a caller of `uid` counts against: one that could
/// not be placed counts with its account's sessions, never as the developer.
fn key_of(uid: u32, placed: &Placed) -> Key {
    match placed {
        Ok((_, None)) => Key::Outside(uid),
        Ok((_, Some(tag))) => Key::of_session(uid, tag),
        Err(_) => Key::Unplaced(uid),
    }
}

fn client(shared: &Shared, mut stream: UnixStream, placed: Placed) -> io::Result<()> {
    // The request is read before any answer, the refusal of a caller who
    // cannot be told included, so that its client reads the answer rather
    // than a broken pipe.
    let line = read_request(&stream, REQUEST_TIME)?;
    if placed.as_ref().is_err_and(|e| e == UNKNOWN_CALLER) {
        return send(&mut stream, Reply::Error { error: UNKNOWN_CALLER.into() });
    }
    let line = match line {
        Line::Text(t) => t,
        Line::TooLong => return send(&mut stream, too_long()),
    };
    let req = match Request::parse(&line) {
        Ok(r) => r,
        Err(e) => return send(&mut stream, Reply::Error { error: e }),
    };
    let (uid, session) = match placed {
        Ok(p) => p,
        Err(e) => return send(&mut stream, Reply::Error { error: e }),
    };
    let caller = Caller { uid, session: session.as_ref().map(|t| t.session.clone()), kind: session.map(|t| t.kind) };
    let viewer = Viewer { uid, session: caller.session.clone() };
    if req.op != Op::Watch {
        return send(&mut stream, answer(shared, &viewer, caller, &req));
    }
    let rx = match lock(&shared.feed).watch(viewer) {
        Ok(rx) => rx,
        Err(e) => return send(&mut stream, Reply::Error { error: e }),
    };
    send(&mut stream, Reply::Watching)?;
    loop {
        match rx.recv_timeout(HEARTBEAT) {
            // seq 0 is the feed's probe for watchers that have gone.
            Ok(Item::Block(b)) if b.seq == 0 => {}
            Ok(Item::Block(b)) => send(&mut stream, Reply::Block(b))?,
            Ok(Item::Touch(t)) => send(&mut stream, Reply::Touch(Box::new(t)))?,
            Ok(Item::Login(l)) => send(&mut stream, Reply::Login(l))?,
            Err(RecvTimeoutError::Timeout) => send(&mut stream, Reply::Heartbeat)?,
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        }
    }
}

/// Refuse a connection at once: a reply this short fits a new socket's
/// buffer, so this never waits on the client.
fn turn_away(mut stream: UnixStream, error: String) {
    let _ = stream.set_nonblocking(true);
    let _ = stream.write_all(reply_line(Reply::Error { error }).as_bytes());
}

/// A connection accepted, and who is at its other end as the kernel gave
/// them then.
struct Arrival {
    stream: UnixStream,
    ids: io::Result<(u32, u32)>,
    pinned: Option<Pinned>,
}

impl Arrival {
    /// `stream`, looked at now, before its request is read: what is read waits
    /// on nothing the caller does.
    fn new(stream: UnixStream, peer: Peer, pin: Pin) -> Arrival {
        let ids = peer(&stream);
        let pinned = match &ids {
            Ok((pid, _)) if *pid != 0 => Some(pin(&stream, *pid)),
            _ => None,
        };
        Arrival { stream, ids, pinned }
    }

    /// The account it counts against, `u32::MAX` for one that cannot be told.
    fn uid(&self) -> u32 {
        match self.ids {
            Ok((pid, uid)) if pid != 0 => uid,
            _ => u32::MAX,
        }
    }

    fn process(&self) -> Option<Process> {
        Some((self.ids.as_ref().ok()?.0, self.pinned.as_ref()?.start?))
    }
}

/// Serve `shared` on `listener` for as long as it lasts, each client on a
/// thread of its own. Each connection's user is read as it is accepted,
/// from the kernel, its session is asked of the worker in its turn
/// ([`Placing`]), and it is then given a place of its share, or turned away
/// ([`Places`]).
pub fn serve(listener: UnixListener, shared: Arc<Shared>, peer: Peer, pin: Pin, who: Arc<Who>, failed: impl Fn(String) + Sync) {
    let placing: Arc<Placing<Arrival>> = Arc::default();
    std::thread::scope(|scope| {
        let started = std::thread::Builder::new().name("report-turns".into()).spawn_scoped(scope, || {
            let places = Arc::new(Places::default());
            loop {
                let (arrival, turn) = placing.next();
                let (shared, who, places) = (Arc::clone(&shared), Arc::clone(&who), Arc::clone(&places));
                let spawned = std::thread::Builder::new().name("report-client".into()).spawn(move || arrived(&shared, arrival, turn, &*who, &places));
                if spawned.is_err() {
                    failed("cannot start a report client thread".into());
                }
            }
        });
        match started {
            Ok(_) => accept(&listener, &placing, peer, pin, &failed),
            Err(e) => failed(format!("the report socket is not served, as its thread cannot start: {e}")),
        }
    });
}

fn accept(listener: &UnixListener, placing: &Placing<Arrival>, peer: Peer, pin: Pin, failed: &impl Fn(String)) {
    let mut failing = 0u32;
    for s in listener.incoming() {
        match s {
            Ok(s) => {
                failing = 0;
                let arrival = Arrival::new(s, peer, pin);
                if let Some(over) = placing.arrive(arrival.uid(), arrival.process(), arrival) {
                    turn_away(over.stream, CALLERS_WAITING.into());
                }
            }
            Err(e) => {
                // The first failure of a run said, then the 2nd, 4th, 8th...
                failing = failing.saturating_add(1);
                if failing.is_power_of_two() {
                    failed(format!("the report socket could not accept, {failing} times in a row: {e}"));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// Place `arrival`, whose turn it is, and serve it.
fn arrived(shared: &Shared, arrival: Arrival, turn: Turn<Arrival>, who: &Who, places: &Arc<Places>) -> io::Result<()> {
    let (uid, process) = (arrival.uid(), arrival.process());
    // Before its request is read, so that how long it is placing is the
    // worker's to say and never the caller's.
    let placed = place(arrival.ids, arrival.pinned, who);
    if let (Ok((_, Some(_))), Some(process)) = (&placed, process) {
        turn.in_session(process);
    }
    drop(turn);
    match places.take(key_of(uid, &placed)) {
        Ok(_place) => client(shared, arrival.stream, placed),
        Err(why) => {
            turn_away(arrival.stream, why);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed::{Users, block_of};
    use control::places::{MAX_CLIENTS, PER_ACCOUNT, PER_SESSION, SESSIONS_PER_ACCOUNT};
    use control::protocol::{Block, CallError, Connection, Outcome, parse_reply};
    use model::{AgentKind, Answer, EventKind, Mode, ProcessInfo, Record, Target, Verdict};
    use super::placing::{PLACING, WAITING};
    use control::places::ARRIVING;
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader};
    use std::sync::Condvar;

    fn me() -> u32 {
        // SAFETY: reads this process's effective user.
        unsafe { libc::geteuid() }
    }

    fn tag(session: &str) -> AgentTag {
        AgentTag { kind: AgentKind::ClaudeCode, session: session.into(), root_token: crate::procs::token(800, 1), outer: None }
    }

    fn denied(session: &str, uid: u32) -> Block {
        let rec = Record {
            late: false,
            mach_time: None,
            project: None,
            claimed_package: None,
            wrote: false,
            trunc: false,
            schema: model::SCHEMA,
            ts: "2026-11-26T10:00:00.000001Z".into(),
            run: "r".into(),
            seq: 1,
            mode: Mode::Enforce,
            event: EventKind::AuthOpen,
            msg_version: 0,
            actor: ProcessInfo { pid: 812, token: crate::procs::token(812, 3), path: "/usr/bin/cat".into(), signing_id: None, team_id: None, code: None },
            target: Target::File { path: "/home/dev/.aws/credentials".into(), alias_of: None },
            parent_token: None,
            responsible_token: None,
            agent: Some(tag(session)),
            marker: None,
            would: Verdict::Deny,
            sent: Answer::Deny,
            cache: false,
            rule: Some("R-001".into()),
            latency_us: 1,
            case: None,
            canary: None,
            guard: None,
            credential_env: Vec::new(),
            tripwire: Vec::new(),
            npm_lifecycle_event: None,
            build_env: None,
            args: Vec::new(),
        };
        block_of(&rec, Users { auid: uid, euid: uid }, Some((1, 2)), 9).expect("a block")
    }

    fn shared() -> Arc<Shared> {
        let mut feed = Feed::default();
        feed.offer(denied("800.1", 1000));
        feed.offer(denied("801.1", 1001));
        feed.offer(denied("802.1", 1000));
        Arc::new(Shared {
            guards: Arc::default(),
            fixed: Fixed {
                pid: 77,
                started_unix: 1_790_000_000,
                run: "linux-2026-11-26T09:59:00".into(),
                mode: "enforce".into(),
                roots: vec!["claude_code:path:/home/*/.local/share/claude/versions/*".into()],
                consumers_file: Some("/etc/guard-linux/consumers".into()),
                session_cores_zero: true,
                self_protection: LinuxSelfProtection { privilege: true, guard_files: true, ..LinuxSelfProtection::default() },
                marks: crate::config::Marks::Filesystem,
                path_lookalike: "refused",
                log_level: crate::config::LogLevel::Decisions,
                traces: policy::footholds::Setting::Refused,
                disguise: policy::disguise::Setting::Told,
                history: policy::records::History::Told,
            },
            feed: Mutex::new(feed),
            binding: Mutex::new(Binding {
                consumers: vec!["git".into()],
                tools: vec![ToolBinding { name: "git".into(), path: "/usr/bin/git".into(), file: "recorded".into() }],
                scope_seen_low: false,
            }),
            protected_known: Box::new(|| 12),
            identity_keys: Box::new(|_| Default::default()),
            setting: Box::new(|p| match p {
                crate::binding::PTRACE_SCOPE => Some("2".into()),
                crate::binding::CORE_PATTERN => Some("core".into()),
                crate::binding::SUID_DUMPABLE => Some("0".into()),
                _ => None,
            }),
            polkit_served: std::sync::atomic::AtomicBool::new(true),
            notifications: std::sync::atomic::AtomicBool::new(true),
            polkit_rule: Box::new(|| true),
            outside: std::sync::OnceLock::new(),
            outside_skipped: std::sync::Arc::default(),
            outside_stopped: std::sync::Arc::default(),
            outside_moved: std::sync::Arc::default(),
            outside_unixrecvd_full: std::sync::Arc::default(),
            exposure: std::sync::OnceLock::new(),
            footholds: std::sync::OnceLock::new(),
            exposed_marked: std::sync::atomic::AtomicU64::new(0),
            exposed_lost: std::sync::atomic::AtomicU64::new(0),
            exposed_marking_whole: std::sync::atomic::AtomicBool::new(true),
            exposed_unjudged: std::sync::atomic::AtomicU64::new(0),
            volumes: Arc::default(),
            agent_programs: std::sync::OnceLock::new(),
            unmarked: Arc::default(),
            tripwire: std::sync::OnceLock::new(),
            canaries: Arc::new(Mutex::new(crate::canaries::State::default())),
            forwarder_up: std::sync::OnceLock::new(),
            log_counts: std::sync::OnceLock::new(),
            phrases: Arc::new(StandIn::default()),
            analyser: ::control::intake::Intake::new(),
        })
    }

    /// Where each account's phrase is kept, stood in for: its own words, and
    /// a record of whose were read.
    #[derive(Default)]
    struct StandIn {
        read: Mutex<Vec<u32>>,
    }

    impl ::control::phrase::Source for StandIn {
        fn phrase_of(&self, uid: u32) -> Result<::control::phrase::Words, String> {
            lock(&self.read).push(uid);
            Ok(::control::phrase::Words::new(format!("amber ladder quiet river{uid}")))
        }
    }

    fn words_of(uid: u32) -> Reply {
        Reply::Phrase { phrase: ::control::phrase::Words::new(format!("amber ladder quiet river{uid}")) }
    }

    /// Self-protection is on only with every part on, in enforce mode; the
    /// note says each part that is off, and why.
    #[test]
    fn self_protection_is_said_part_by_part() {
        let note = |sp: LinuxSelfProtection, mode: &str| self_protection_note(&sp, mode);
        let all = LinuxSelfProtection { privilege: true, guard_files: true, polkit_socket: true, polkit_rule: true };
        assert_eq!(note(all.clone(), "enforce"), "");
        assert!(note(all.clone(), "observe").contains("observe mode refuses nothing"));
        let inodes = note(LinuxSelfProtection { privilege: false, guard_files: false, ..all.clone() }, "enforce");
        assert!(inodes.contains("R-027") && inodes.contains("R-008") && inodes.contains("--marks inodes"), "{inodes}");
        assert!(note(LinuxSelfProtection { polkit_socket: false, ..all.clone() }, "enforce").contains("no polkit socket"));
        assert!(note(LinuxSelfProtection { polkit_rule: false, ..all.clone() }, "enforce").contains("no polkit rule of Guard's"));
        let s = shared();
        s.polkit_served.store(false, std::sync::atomic::Ordering::Relaxed);
        let st = status(&s, caller(1000, None));
        assert!(!st.self_protection && st.self_protection_note.contains("no polkit socket"), "{}", st.self_protection_note);
        assert_eq!(st.linux.map(|l| (l.self_protection.privilege, l.self_protection.polkit_socket)), Some((true, false)));
    }

    /// The status says whether the notification group of renames and links is
    /// held, as the daemon stores it once made.
    #[test]
    fn status_says_whether_the_notification_group_is_held() {
        let s = shared();
        assert_eq!(status(&s, caller(1000, None)).linux.map(|l| l.notifications), Some(true));
        s.notifications.store(false, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(status(&s, caller(1000, None)).linux.map(|l| l.notifications), Some(false));
    }

    /// The status says which events of a session the decision log records,
    /// by the word the daemon was started with.
    #[test]
    fn status_says_the_decision_logs_level() {
        for level in [crate::config::LogLevel::Decisions, crate::config::LogLevel::Sessions, crate::config::LogLevel::All] {
            let mut s = shared();
            std::sync::Arc::get_mut(&mut s).expect("one owner").fixed.log_level = level;
            assert_eq!(status(&s, caller(1000, None)).linux.and_then(|l| l.log_level), Some(level.name().to_owned()));
        }
    }

    /// The status says the roots for code from outside as the start set them,
    /// with how many listeners are marked now and how many listens were
    /// lost, as the worker keeps them; nothing before the start has set
    /// them.
    #[test]
    fn status_says_each_foothold_switch_and_the_listeners_marked() {
        use std::sync::atomic::Ordering::Relaxed;
        let s = shared();
        assert_eq!(status(&s, caller(1000, None)).linux.and_then(|l| l.footholds), None);
        let set = ::control::protocol::LinuxFootholds { remote: "off".into(), exposed: "told".into(), listing_interval_s: 60, at_listen: true, ..Default::default() };
        let _ = s.footholds.set(set.clone());
        s.exposed_marked.store(3, Relaxed);
        s.exposed_lost.store(1, Relaxed);
        let got = status(&s, caller(1000, None)).linux.and_then(|l| l.footholds);
        assert_eq!(got, Some(Box::new(::control::protocol::LinuxFootholds { marked: 3, lost: 1, ..set.clone() })));
        // The last listing that marks not whole, and how many holders it
        // left unjudged.
        s.exposed_marking_whole.store(false, Relaxed);
        s.exposed_unjudged.store(7, Relaxed);
        let got = status(&s, caller(1000, None)).linux.and_then(|l| l.footholds);
        assert_eq!(got, Some(Box::new(::control::protocol::LinuxFootholds { marked: 3, lost: 1, marking_not_whole: true, unjudged: 7, ..set })));
    }

    /// The status says how R-044 is set, as the daemon was given it, for
    /// each setting; the report socket's default is refused.
    #[test]
    fn status_says_how_the_traces_rule_is_set() {
        use ::control::protocol::Traces;
        let (mut s, setting) = (shared(), policy::footholds::Setting::default());
        assert_eq!(status(&s, caller(1000, None)).linux.expect("the Linux part").traces, Some(Traces::Refused));
        for (set, word) in [(setting, Traces::Off), (policy::footholds::Setting::Told, Traces::Told), (policy::footholds::Setting::Refused, Traces::Refused)] {
            Arc::get_mut(&mut s).expect("the one holder").fixed.traces = set;
            assert_eq!(status(&s, caller(1000, None)).linux.expect("the Linux part").traces, Some(word));
        }
    }

    /// The status says which groups of Guard's BPF programs the start
    /// loaded, what they do with a session's bus, the bus proxy given, and
    /// which marks are placed, so that guard can say what is in force; and
    /// nothing of the programs before the start has tried them.
    #[test]
    fn status_says_which_bpf_groups_are_in_force_and_which_marks() {
        use ::control::protocol::{BUS_REFUSED, BUS_TOLD, MARKS_FILESYSTEM, MARKS_INODES, OUTSIDE_BULK, OUTSIDE_BUS_PROXY, OUTSIDE_CORE, OUTSIDE_PLACES, OUTSIDE_PROC, OUTSIDE_READS, OUTSIDE_RECEIVED, OUTSIDE_SIGN_IN, OUTSIDE_STAMPS};
        let s = shared();
        let l = status(&s, caller(1000, None)).linux.expect("the Linux part");
        assert_eq!((l.outside, l.marks.as_deref()), (None, Some(MARKS_FILESYSTEM)));
        assert_eq!(marks_word(crate::config::Marks::Inodes), MARKS_INODES);
        // Every group, the way to the proxy among them, with a proxy, in the
        // groups' own order, R-014's last.
        let proxy = Some("/run/user/%U/guard-bus");
        let all = outside_status(Ok((&[], true)), BusVerdict::Refused, proxy, false);
        let names = |n: &[&str]| n.iter().map(|g| (*g).to_owned()).collect::<Vec<_>>();
        for refused in [true, false] {
            let mut s = all.clone();
            kept_status(&mut s, refused);
            assert_eq!(s.loaded(::control::protocol::OUTSIDE_KEPT), refused);
        }
        let no_bulk = outside_status(Ok((&[Group::Bulk], true)), BusVerdict::Told, None, false);
        assert!(!no_bulk.loaded(OUTSIDE_BULK) && no_bulk.loaded(OUTSIDE_PLACES) && no_bulk.loaded(OUTSIDE_READS), "R-014's group alone gone: {no_bulk:?}");
        assert_eq!(
            all,
            LinuxOutside {
                groups: names(&[OUTSIDE_CORE, OUTSIDE_RECEIVED, OUTSIDE_SIGN_IN, OUTSIDE_BUS_PROXY, OUTSIDE_PLACES, OUTSIDE_READS, OUTSIDE_STAMPS, OUTSIDE_PROC, OUTSIDE_BULK]),
                not_loaded: String::new(),
                kept_before: true,
                session_bus: BUS_REFUSED.into(),
                bus_proxy: proxy.map(str::to_owned),
                ..LinuxOutside::default()
            }
        );
        s.outside.set(all.clone()).expect("set once");
        assert_eq!(status(&s, caller(1000, None)).linux.and_then(|l| l.outside), Some(Box::new(all.clone())));
        // The skips of programs that refuse counted so far, with their
        // groups, read at each status; `made`'s are not among them. The moved
        // map's fill, as its sweep last counted it.
        s.outside_moved.store(12_000, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(status(&s, caller(1000, None)).linux.and_then(|l| l.outside).map(|o| o.moved_marks), Some(12_000));
        s.outside_moved.store(0, std::sync::atomic::Ordering::Relaxed);
        // How many times the received group's own mark could not be made
        // for want of room, read live the same way.
        s.outside_unixrecvd_full.store(9, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(status(&s, caller(1000, None)).linux.and_then(|l| l.outside).map(|o| o.unixrecvd_full), Some(9));
        s.outside_unixrecvd_full.store(0, std::sync::atomic::Ordering::Relaxed);
        s.outside_skipped.set(&[("readsmove", 3), ("made", 5)]);
        let counted = status(&s, caller(1000, None)).linux.and_then(|l| l.outside).map(|o| (o.skipped, o.skipped_groups));
        assert_eq!(counted, Some((3, names(&[OUTSIDE_READS]))));
        // Each part stopped since, named once; the lineage map's stop takes the
        // stamps out of the groups in force.
        s.outside_stopped.add(::control::protocol::OUTSIDE_STOPPED_TABLES);
        s.outside_stopped.add(::control::protocol::OUTSIDE_STOPPED_LINEAGE);
        s.outside_stopped.add(::control::protocol::OUTSIDE_STOPPED_LINEAGE);
        let stopped = status(&s, caller(1000, None)).linux.and_then(|l| l.outside).expect("the programs' part");
        assert_eq!(stopped.stopped, names(&[::control::protocol::OUTSIDE_STOPPED_TABLES, ::control::protocol::OUTSIDE_STOPPED_LINEAGE]));
        assert!(!stopped.loaded(OUTSIDE_STAMPS) && stopped.loaded(OUTSIDE_READS), "{stopped:?}");
        // With no proxy its way is not asked for, so not named; the bus told.
        let told = outside_status(Ok((&[], true)), BusVerdict::Told, None, false);
        assert_eq!(
            (told.groups, told.session_bus.as_str(), told.bus_proxy),
            (names(&[OUTSIDE_CORE, OUTSIDE_RECEIVED, OUTSIDE_SIGN_IN, OUTSIDE_PLACES, OUTSIDE_READS, OUTSIDE_STAMPS, OUTSIDE_PROC, OUTSIDE_BULK]), BUS_TOLD, None)
        );
        // A group the kernel would not take is left out; with the place
        // programs gone, nothing made before is kept either.
        let part = outside_status(Ok((&[Group::Places, Group::SignIn], true)), BusVerdict::Told, None, false);
        assert_eq!((part.groups, part.kept_before), (names(&[OUTSIDE_CORE, OUTSIDE_RECEIVED, OUTSIDE_READS, OUTSIDE_STAMPS, OUTSIDE_PROC, OUTSIDE_BULK]), false));
        let no_reads = outside_status(Ok((&[Group::Reads], true)), BusVerdict::Told, None, false);
        assert!(!no_reads.loaded(OUTSIDE_READS) && no_reads.loaded(OUTSIDE_PLACES) && no_reads.loaded(OUTSIDE_STAMPS), "R-022's group alone gone: {no_reads:?}");
        let no_stamps = outside_status(Ok((&[Group::Stamps], true)), BusVerdict::Told, None, false);
        assert!(!no_stamps.loaded(OUTSIDE_STAMPS) && no_stamps.loaded(OUTSIDE_READS), "the stamps alone gone: {no_stamps:?}");
        let no_proc = outside_status(Ok((&[Group::Proc], true)), BusVerdict::Told, None, false);
        assert!(!no_proc.loaded(OUTSIDE_PROC) && no_proc.loaded(OUTSIDE_READS) && no_proc.loaded(OUTSIDE_STAMPS), "R-029's group alone gone: {no_proc:?}");
        let no_way = outside_status(Ok((&[Group::Proxy], true)), BusVerdict::Refused, proxy, false);
        assert_eq!((no_way.groups, no_way.bus_proxy.as_deref()), (names(&[OUTSIDE_CORE, OUTSIDE_RECEIVED, OUTSIDE_SIGN_IN, OUTSIDE_PLACES, OUTSIDE_READS, OUTSIDE_STAMPS, OUTSIDE_PROC, OUTSIDE_BULK]), proxy));
        // The start's survey failed: the places kept from now on, not those
        // bound before.
        let unsurveyed = outside_status(Ok((&[], false)), BusVerdict::Told, None, false);
        assert!(unsurveyed.loaded(OUTSIDE_PLACES) && !unsurveyed.kept_before, "{unsurveyed:?}");
        // None loaded, and why.
        let off = outside_status(Err("--outside off was given"), BusVerdict::Told, None, false);
        assert_eq!((off.groups.is_empty(), off.not_loaded.as_str(), off.kept_before, off.session_bus.as_str()), (true, "--outside off was given", false, BUS_TOLD));
    }

    /// `network` says whether the start asked for the network layer's three
    /// groups at all, same as `proxy` for the way to the bus proxy; without it
    /// set, none ever shows loaded, whatever the real start tried, since its
    /// programs are not in the base list `wanted` gives.
    #[test]
    fn network_says_whether_the_layers_groups_were_asked_for() {
        use ::control::protocol::{OUTSIDE_CORE, OUTSIDE_NET, OUTSIDE_NET_NAMES, OUTSIDE_NET_SENT};
        // Asked for, none failed: every group loaded.
        let on = outside_status(Ok((&[], true)), BusVerdict::Told, None, true);
        assert!(on.loaded(OUTSIDE_NET) && on.loaded(OUTSIDE_NET_NAMES) && on.loaded(OUTSIDE_NET_SENT) && on.loaded(OUTSIDE_CORE), "{on:?}");
        // Asked for, the judges' own group failed: the other still shows.
        let part = outside_status(Ok((&[Group::Net], true)), BusVerdict::Told, None, true);
        assert!(!part.loaded(OUTSIDE_NET) && part.loaded(OUTSIDE_NET_NAMES), "{part:?}");
        let uncounted = outside_status(Ok((&[Group::NetSent], true)), BusVerdict::Told, None, true);
        assert!(!uncounted.loaded(OUTSIDE_NET_SENT) && uncounted.loaded(OUTSIDE_NET) && uncounted.loaded(OUTSIDE_NET_NAMES), "{uncounted:?}");
        // The count and the refusal of moves of credentials, each its own.
        for (counted, moves) in [(true, false), (false, true), (false, false)] {
            let failed: &[Group] = if counted { &[] } else { &[Group::NetSent] };
            let mut s = outside_status(Ok((failed, true)), BusVerdict::Told, None, true);
            kept_status(&mut s, moves);
            assert_eq!((s.loaded(OUTSIDE_NET_SENT), s.loaded(::control::protocol::OUTSIDE_KEPT), s.loaded(OUTSIDE_NET)), (counted, moves, true), "{s:?}");
        }
        // Not asked for: none shows, even where nothing is in `failed`
        // (the switch was off, so the real start never tried them).
        let off = outside_status(Ok((&[], true)), BusVerdict::Told, None, false);
        assert!(!off.loaded(OUTSIDE_NET) && !off.loaded(OUTSIDE_NET_NAMES) && !off.loaded(OUTSIDE_NET_SENT) && off.loaded(OUTSIDE_CORE), "{off:?}");
    }

    /// R-008's two settings in the status, each its own: the files' field and
    /// group from its setting, the signals' from its, the two set apart so
    /// that a swap is seen; a group is named only where its setting is on and
    /// its group did not fail, and with no flags neither is.
    #[test]
    fn the_status_says_each_guard_program_by_its_own_setting() {
        use ::control::protocol::{OUTSIDE_CORE, OUTSIDE_GUARD, OUTSIDE_GUARD_SIGNALS};
        use policy::footholds::Setting::{Off, Refused, Told};
        let base = || outside_status(Ok((&[], true)), BusVerdict::Told, None, false);
        let said = |files, signals, failed: &[Group]| {
            let mut s = base();
            guard_status(&mut s, files, signals, failed);
            s
        };
        let s = said(Off, Off, &[]);
        assert_eq!((s.guard_files.as_str(), s.guard_signals.as_str(), s.loaded(OUTSIDE_GUARD), s.loaded(OUTSIDE_GUARD_SIGNALS)), ("off", "off", false, false), "{s:?}");
        assert_eq!(s.groups, base().groups, "no group added");
        let s = said(Told, Refused, &[]);
        assert_eq!((s.guard_files.as_str(), s.guard_signals.as_str(), s.loaded(OUTSIDE_GUARD), s.loaded(OUTSIDE_GUARD_SIGNALS)), ("told", "refused", true, true), "{s:?}");
        let s = said(Refused, Told, &[]);
        assert_eq!((s.guard_files.as_str(), s.guard_signals.as_str()), ("refused", "told"), "{s:?}");
        let s = said(Told, Off, &[]);
        assert_eq!((s.guard_files.as_str(), s.guard_signals.as_str(), s.loaded(OUTSIDE_GUARD), s.loaded(OUTSIDE_GUARD_SIGNALS)), ("told", "off", true, false), "{s:?}");
        let s = said(Off, Refused, &[]);
        assert_eq!((s.guard_files.as_str(), s.guard_signals.as_str(), s.loaded(OUTSIDE_GUARD), s.loaded(OUTSIDE_GUARD_SIGNALS)), ("off", "refused", false, true), "{s:?}");
        let s = said(Told, Refused, &[Group::Guard]);
        assert_eq!((s.guard_files.as_str(), s.loaded(OUTSIDE_GUARD), s.loaded(OUTSIDE_GUARD_SIGNALS)), ("told", false, true), "asked for and failed: said, not named: {s:?}");
        let s = said(Told, Refused, &[Group::GuardSignals]);
        assert_eq!((s.loaded(OUTSIDE_GUARD), s.loaded(OUTSIDE_GUARD_SIGNALS)), (true, false), "{s:?}");
        let s = said(Told, Told, &[Group::Places]);
        assert!(s.loaded(OUTSIDE_GUARD) && s.loaded(OUTSIDE_GUARD_SIGNALS) && s.loaded(OUTSIDE_CORE), "another group's failure is no concern: {s:?}");
        // The fields of an older daemon's status are empty and left so, and
        // R-033's are not touched.
        assert_eq!((base().guard_files.as_str(), base().guard_signals.as_str()), ("", ""));
        let mut s = base();
        reach_status(&mut s, Told, Told, &[]);
        assert_eq!((s.guard_files.as_str(), s.loaded(OUTSIDE_GUARD)), ("", false));
        // The start says it, once, beside R-033's, after the groups loaded.
        let daemon = include_str!("daemon.rs");
        assert_eq!(daemon.matches("report::guard_status(&mut status, config.guard_files, config.guard_signals, &failed);").count(), 1, "said where the groups loaded");
        assert!(!daemon.contains("status.guard_files =") && !daemon.contains("status.guard_signals ="), "the one function sets them");
    }

    /// R-033's two settings in the status, each its own: the signal
    /// program's field and group from its setting, the attach program's from
    /// its, the two set apart so that a swap is seen; a group is named only
    /// where its setting is on and its group did not fail, and with no flags
    /// neither is.
    #[test]
    fn the_status_says_each_reach_program_by_its_own_setting() {
        use ::control::protocol::{OUTSIDE_ATTACH, OUTSIDE_CORE, OUTSIDE_SIGNALS};
        use policy::footholds::Setting::{Off, Refused, Told};
        let base = || outside_status(Ok((&[], true)), BusVerdict::Told, None, false);
        let said = |signals, attach, failed: &[Group]| {
            let mut s = base();
            reach_status(&mut s, signals, attach, failed);
            s
        };
        // With no flags, the defaults of the configuration: off, off, and
        // neither group named.
        let s = said(Off, Off, &[]);
        assert_eq!((s.signals.as_str(), s.attach.as_str(), s.loaded(OUTSIDE_SIGNALS), s.loaded(OUTSIDE_ATTACH)), ("off", "off", false, false), "{s:?}");
        assert_eq!(s.groups, base().groups, "no group added");
        // Told for the signals and refused for the attach, and the reverse.
        let s = said(Told, Refused, &[]);
        assert_eq!((s.signals.as_str(), s.attach.as_str(), s.loaded(OUTSIDE_SIGNALS), s.loaded(OUTSIDE_ATTACH)), ("told", "refused", true, true), "{s:?}");
        let s = said(Refused, Told, &[]);
        assert_eq!((s.signals.as_str(), s.attach.as_str()), ("refused", "told"), "{s:?}");
        // One on and one off: its group alone.
        let s = said(Told, Off, &[]);
        assert_eq!((s.signals.as_str(), s.attach.as_str(), s.loaded(OUTSIDE_SIGNALS), s.loaded(OUTSIDE_ATTACH)), ("told", "off", true, false), "{s:?}");
        let s = said(Off, Refused, &[]);
        assert_eq!((s.signals.as_str(), s.attach.as_str(), s.loaded(OUTSIDE_SIGNALS), s.loaded(OUTSIDE_ATTACH)), ("off", "refused", false, true), "{s:?}");
        // Asked for and failed: the setting said, the group not named.
        let s = said(Told, Refused, &[Group::Signals]);
        assert_eq!((s.signals.as_str(), s.attach.as_str(), s.loaded(OUTSIDE_SIGNALS), s.loaded(OUTSIDE_ATTACH)), ("told", "refused", false, true), "{s:?}");
        let s = said(Told, Refused, &[Group::Attach]);
        assert_eq!((s.loaded(OUTSIDE_SIGNALS), s.loaded(OUTSIDE_ATTACH)), (true, false), "{s:?}");
        // Another group's failure is no concern of these.
        let s = said(Told, Told, &[Group::Places]);
        assert!(s.loaded(OUTSIDE_SIGNALS) && s.loaded(OUTSIDE_ATTACH) && s.loaded(OUTSIDE_CORE), "{s:?}");
    }

    /// The paths the start left to threads, being on a share: none said
    /// while there are none, each said with why while it is not marked, and
    /// none again once it is.
    #[test]
    fn the_status_says_the_paths_on_a_share_that_are_not_marked_yet() {
        let s = shared();
        assert_eq!(status(&s, caller(1000, None)).linux.and_then(|l| l.unmarked), None, "none left to a thread: none said");
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let g = Arc::clone(&gate);
        crate::shares::defer(&s.unmarked, "/home/dev", "nfs4", move |r| {
            let (m, c) = &*g;
            let mut open = lock(m);
            while !*open {
                open = c.wait(open).unwrap_or_else(PoisonError::into_inner);
            }
            drop(open);
            r.marked();
        })
        .expect("a thread");
        let said = status(&s, caller(1000, None)).linux.and_then(|l| l.unmarked).expect("said");
        assert_eq!(*said, ["/home/dev: not marked yet, since it is on a nfs4 file system, which has not answered"]);
        *lock(&gate.0) = true;
        gate.1.notify_all();
        for _ in 0..200 {
            if status(&s, caller(1000, None)).linux.and_then(|l| l.unmarked).is_none() {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("still said after it was marked");
    }

    /// R-036's part of the status: none until the worker sets it, and what
    /// the worker last said after, which the status gives as it is.
    #[test]
    fn the_status_gives_what_the_worker_last_said_of_the_volumes() {
        let s = shared();
        assert_eq!(status(&s, caller(1000, None)).linux.and_then(|l| l.volumes), None, "none until said");
        assert_eq!(status(&s, caller(1000, None)).linux.and_then(|l| l.agent_programs), None, "and no agent's program");
        let mut known = crate::notes::Known::default();
        assert!(s.agent_programs.set((known.programs(), true)).is_ok());
        known.pin((1, 2), crate::notes::Ident::UNKNOWN, "/home/dev/.local/share/claude/versions/2.1.0", true);
        known.pin((1, 3), crate::notes::Ident::UNKNOWN, "/home/dev/.bashrc", true);
        assert_eq!(
            status(&s, caller(1000, None)).linux.and_then(|l| l.agent_programs).as_deref(),
            Some(&control::protocol::AgentPrograms { files: vec![(1, 2)], whole: true, cut_short: true }),
            "as the notes know them now"
        );
        assert_eq!(status(&s, caller(1000, Some("800.1"))).linux.and_then(|l| l.agent_programs), None, "a session is not told which files stand");
        let said = control::protocol::LinuxVolumes { setting: "told".into(), watched: true, marked: vec!["/media/dev/usb".into()], marked_more: 0, failed: vec!["/mnt/nas: refused".into()], ..Default::default() };
        *lock(&s.volumes) = Some(said.clone());
        assert_eq!(status(&s, caller(1000, None)).linux.and_then(|l| l.volumes).as_deref(), Some(&said));
        let mut seen = said;
        seen.marked.push("/mnt/b".into());
        *lock(&s.volumes) = Some(seen.clone());
        assert_eq!(status(&s, caller(1000, Some("800.1"))).linux.and_then(|l| l.volumes), None, "a session is not told which volumes are judged");
        assert_eq!(status(&s, caller(0, None)).linux.and_then(|l| l.volumes).as_deref(), Some(&seen), "the current one, for any asker outside every session");
    }

    /// Which rules are off, told or refused, which groups of Guard's programs
    /// are loaded and which places are not judged yet are given outside every
    /// session and never inside one, as the Mac's status keeps its own
    /// settings from a session; what is the machine's own and whether its
    /// account's notifier watches are still told.
    #[test]
    fn a_session_is_told_none_of_which_rules_are_off_told_or_refused() {
        let s = shared();
        s.outside.set(outside_status(Ok((&[], true)), BusVerdict::Told, None, false)).expect("set once");
        *lock(&s.volumes) = Some(control::protocol::LinuxVolumes { setting: "told".into(), ..Default::default() });
        let _ = s.footholds.set(::control::protocol::LinuxFootholds { remote: "off".into(), exposed: "told".into(), listing_interval_s: 60, at_listen: true, ..Default::default() });
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let g = Arc::clone(&gate);
        crate::shares::defer(&s.unmarked, "/home/dev", "nfs4", move |r| {
            let (m, c) = &*g;
            let mut open = lock(m);
            while !*open {
                open = c.wait(open).unwrap_or_else(PoisonError::into_inner);
            }
            drop(open);
            r.marked();
        })
        .expect("a thread");
        let rx = lock(&s.feed).watch(Viewer { uid: 1000, session: None }).expect("a watch");
        let outside = status(&s, caller(1000, None)).linux.expect("the Linux part");
        assert!(outside.outside.is_some() && outside.marks.is_some() && outside.volumes.is_some() && outside.log_level.is_some());
        assert!(outside.footholds.is_some() && outside.unmarked.is_some());
        assert!(outside.traces.is_some() && outside.disguise.is_some() && outside.history_told.is_some() && outside.system.is_some());
        for in_session in [caller(1000, Some("800.1")), caller(0, Some("800.1"))] {
            let notified = in_session.uid == 1000;
            let inside = status(&s, in_session).linux.expect("the Linux part");
            let posture = [
                ("outside", inside.outside.is_none()),
                ("marks", inside.marks.is_none()),
                ("footholds", inside.footholds.is_none()),
                ("volumes", inside.volumes.is_none()),
                ("unmarked", inside.unmarked.is_none()),
                ("log_level", inside.log_level.is_none()),
                ("traces", inside.traces.is_none()),
                ("disguise", inside.disguise.is_none()),
                ("history_told", inside.history_told.is_none()),
                ("system", inside.system.is_none()),
            ];
            for (field, kept_back) in posture {
                assert!(kept_back, "{field} is told to a session");
            }
            assert_eq!((inside.tools.clone(), inside.watched_since_unix.is_some()), (outside.tools.clone(), notified), "what is the machine's own and the notifier's stays");
            assert_eq!(inside.self_protection, outside.self_protection);
        }
        *lock(&gate.0) = true;
        gate.1.notify_all();
        drop(rx);
    }

    /// R-035's setting in the status: each setting by its word, set apart
    /// from the other fields, and the core group, which carries it, left as
    /// it was.
    #[test]
    fn the_status_says_the_input_setting_by_its_word() {
        use policy::footholds::Setting::{Off, Refused, Told};
        let base = || outside_status(Ok((&[], true)), BusVerdict::Told, None, false);
        assert_eq!(base().input, "", "not said until the start says it");
        for (setting, word) in [(Off, "off"), (Told, "told"), (Refused, "refused")] {
            let mut s = base();
            input_status(&mut s, setting);
            assert_eq!((s.input.as_str(), s.signals.as_str(), s.attach.as_str()), (word, "", ""), "{s:?}");
            assert_eq!(s.groups, base().groups, "no group of its own");
        }
        let daemon = include_str!("daemon.rs");
        assert_eq!(daemon.matches("report::input_status(&mut status, config.input);").count(), 2, "said after the load and where none loaded");
        assert!(!daemon.contains("status.input ="), "the one function sets it");
    }

    /// R-023's switch reaches the status in its word, each of the three,
    /// whether or not the judges loaded and where no program loaded at all,
    /// and the daemon says it at both of its starts: an older daemon's status
    /// says nothing, which `guard` reads as not known.
    #[test]
    fn the_status_says_how_the_network_layer_is_set() {
        use ::control::protocol::{NETWORK_OFF, NETWORK_ON, NETWORK_TOLD};
        use policy::net::Switch;
        for (switch, word) in [(Switch::Off, NETWORK_OFF), (Switch::Told, NETWORK_TOLD), (Switch::On, NETWORK_ON)] {
            let asked = switch != Switch::Off;
            let mut loaded = outside_status(Ok((&[], true)), BusVerdict::Told, None, asked);
            assert_eq!(loaded.network, "", "not said until it is set");
            network_status(&mut loaded, switch);
            assert_eq!(loaded.network, word, "{switch:?} with the programs loaded");
            let mut none = outside_status(Err("no BPF"), BusVerdict::Told, None, asked);
            network_status(&mut none, switch);
            assert_eq!((none.network.as_str(), none.groups.is_empty()), (word, true), "{switch:?} with none loaded");
        }
        let daemon = include_str!("daemon.rs");
        assert_eq!(daemon.matches("report::network_status(&mut status, config.network.switches.network);").count(), 2, "set after the load and where none loaded");
        assert!(!daemon.contains("status.network ="), "the one function sets it");
    }

    /// `--root-sockets` in the status, each word by its name, and none from a
    /// daemon that says nothing: the field is empty until the daemon's start
    /// sets it, and is carried through the status's JSON.
    #[test]
    fn the_status_says_which_sessions_are_refused_the_sockets_as_good_as_root() {
        use crate::config::RootSockets::{All, Scripts, Told};
        let base = || outside_status(Ok((&[], true)), BusVerdict::Told, None, false);
        assert_eq!(base().root_sockets, "", "an older daemon, or one that has not said");
        for (setting, word) in [(Told, ::control::protocol::ROOT_SOCKETS_TOLD), (Scripts, ::control::protocol::ROOT_SOCKETS_SCRIPTS), (All, ::control::protocol::ROOT_SOCKETS_ALL)] {
            let mut s = base();
            root_sockets_status(&mut s, setting);
            assert_eq!(s.root_sockets, word);
            assert_eq!(s.root_sockets, setting.name());
            let json = serde_json::to_string(&s).unwrap();
            assert!(json.contains(&format!("\"root_sockets\":\"{word}\"")), "{json}");
            let back: LinuxOutside = serde_json::from_str(&json).unwrap();
            assert_eq!(back.root_sockets, word);
        }
        let json = serde_json::to_string(&base()).unwrap();
        assert!(!json.contains("root_sockets"), "nothing said, nothing written: {json}");
        let old: LinuxOutside = serde_json::from_str(&json).unwrap();
        assert_eq!(old.root_sockets, "");
        let daemon = include_str!("daemon.rs");
        assert_eq!(daemon.matches("report::root_sockets_status(&mut status, config.root_sockets);").count(), 1, "said at the start");
        assert!(!daemon.contains("status.root_sockets ="), "the one function sets it");
    }

    fn alert_request(session: &str, uid: u32) -> Request {
        let a = ::control::alert::Alert {
            id: 1_795_037_600_000_000,
            ts: "2026-11-18T21:33:20.000000Z".into(),
            run: "20261118T210000Z".into(),
            session: session.into(),
            kind: AgentKind::ClaudeCode,
            outer: None,
            uid,
            detector: "discovery_burst".into(),
            rule: ::control::alert::ALERT_RULE.into(),
            state: ::control::alert::AlertState::Told,
            techniques: vec!["T1033".into()],
            reason: "In about a minute this session started 6 different kinds of program.".into(),
            count: 6,
            threshold: 6,
            evidence: vec![::control::alert::Evidence { seq: 21, ts: "2026-11-18T21:33:11.000000Z".into(), event: EventKind::AuthExec, what: "/usr/bin/whoami".into() }],
        };
        Request { alert: Some(a), ..Request::new(Op::Analyser) }
    }

    fn analysed(r: &Reply) -> bool {
        matches!(r, Reply::Analysed { heard: ::control::protocol::Heard::Offered })
    }

    fn asked_as(s: &Shared, uid: u32, session: Option<&str>, req: &Request) -> Reply {
        let viewer = Viewer { uid, session: session.map(str::to_owned) };
        answer(s, &viewer, caller(uid, session), req)
    }

    /// An alert is taken from root outside every session alone: not from root
    /// inside one, a session, nor any other account; each refusal is counted
    /// and nothing is offered for it.
    #[test]
    fn an_alert_is_taken_from_root_outside_every_session_alone() {
        let s = shared();
        let before = lock(&s.feed).total();
        let req = alert_request("800.1", 1000);
        for (uid, session) in [(0, Some("800.1")), (1000, Some("800.1")), (1000, None), (1001, None)] {
            assert!(matches!(asked_as(&s, uid, session, &req), Reply::Error { .. }), "{uid} {session:?}");
        }
        assert_eq!(lock(&s.feed).total(), before, "nothing was offered");
        assert!(analysed(&asked_as(&s, 0, None, &req)));
        assert_eq!(lock(&s.feed).total(), before + 1);
        let a = status(&s, caller(0, None)).analyser.expect("root is told");
        assert_eq!((a.offered, a.refused, a.capped), (1, 4, 0));
        assert!(status(&s, caller(1000, None)).analyser.is_some(), "the developer is, as of every count outside a session");
        assert!(status(&s, caller(1000, Some("800.1"))).analyser.is_none(), "a session is not");
    }

    /// A session is never shown an analyser block, by `blocks` or by any
    /// count in its `status`; the account it runs as, and root, are shown it,
    /// and another account is not.
    #[test]
    fn a_session_is_never_shown_an_alert_about_it_and_its_account_and_root_are() {
        let s = shared();
        let (seen_before, since_before) = {
            let st = status(&s, caller(1000, Some("800.1")));
            (st.blocks_seen, st.blocks_since_start)
        };
        assert!(analysed(&asked_as(&s, 0, None, &alert_request("800.1", 1000))));
        let blocks = |uid: u32, session: Option<&str>| match asked_as(&s, uid, session, &Request::new(Op::Blocks)) {
            Reply::Blocks { blocks, .. } => blocks,
            other => panic!("{other:?}"),
        };
        assert!(blocks(1000, Some("800.1")).iter().all(|b| b.event != "analyser"), "its session");
        let st = status(&s, caller(1000, Some("800.1")));
        assert_eq!((st.blocks_seen, st.blocks_since_start), (seen_before, since_before), "no count moved for it");
        let own = blocks(1000, None);
        let b = own.iter().find(|b| b.event == "analyser").expect("its own account");
        assert_eq!((b.rule.as_str(), b.auid, b.euid), ("R-040", 1000, 1000));
        assert!(blocks(1001, None).iter().all(|b| b.event != "analyser"), "another account");
        assert!(blocks(0, None).iter().any(|b| b.event == "analyser"), "root");
        assert!(status(&s, caller(1000, None)).blocks_seen > seen_before, "its account's count moved");
        let rx = lock(&s.feed).watch(Viewer { uid: 1000, session: Some("800.1".into()) }).unwrap();
        assert!(rx.try_iter().all(|i| !matches!(i, crate::feed::Item::Block(b) if b.event == "analyser")), "a session's watch is sent none");
    }

    /// A request to pause a session is handed to the worker with who asked,
    /// as the socket found them, and what the worker said is counted; with no
    /// worker yet it is refused, counted.
    #[test]
    fn a_request_to_pause_goes_to_the_worker_with_its_caller_and_its_answer_is_counted() {
        use ::control::protocol::Heard;
        let s = shared();
        let hold = ::control::alert::HoldAsk { alert_id: 42, run: "r1".into(), session: "800.1".into(), detector: "staging".into(), evidence_seqs: vec![1] };
        let req = Request { hold: Some(hold.clone()), ..Request::new(Op::Analyser) };
        assert!(matches!(asked_as(&s, 0, None, &req), Reply::Error { .. }), "no worker yet");
        assert_eq!(status(&s, caller(0, None)).analyser.expect("root").refused, 1);
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let into = std::sync::Arc::clone(&seen);
        let answers = std::sync::Arc::new(std::sync::Mutex::new(vec![Reply::Analysed { heard: Heard::Paused { processes: 2 } }, Reply::Analysed { heard: Heard::WouldPause }, Reply::Analysed { heard: Heard::BudgetSpent }, Reply::Error { error: "no".into() }]));
        let trip: Box<Trip> = Box::new(move |ask| {
            into.lock().unwrap().push((ask.uid, ask.session.clone(), ask.resume.clone(), ask.hold.clone()));
            answers.lock().unwrap().remove(0)
        });
        assert!(s.tripwire.set(Arc::new(trip)).is_ok());
        for (uid, session) in [(0, None), (1000, None), (0, Some("800.1")), (1000, Some("800.1"))] {
            asked_as(&s, uid, session, &req);
        }
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.iter().map(|(u, s, r, h)| (*u, s.as_deref().map(str::to_owned), r.clone(), h.clone())).collect::<Vec<_>>(), vec![(0, None, None, Some(hold.clone())), (1000, None, None, Some(hold.clone())), (0, Some("800.1".to_owned()), None, Some(hold.clone())), (1000, Some("800.1".to_owned()), None, Some(hold))]);
        let a = status(&s, caller(0, None)).analyser.expect("root");
        assert_eq!((a.held, a.would_hold, a.spent, a.refused), (1, 1, 1, 2));
    }

    /// A flood of valid alerts is held at the cap, the rest counted.
    #[test]
    fn a_flood_of_alerts_is_held_at_the_cap_and_the_rest_counted() {
        let s = shared();
        let mut taken = 0;
        for n in 0..200 {
            if analysed(&asked_as(&s, 0, None, &alert_request(&format!("s{}", n % 50), 1000))) {
                taken += 1;
            }
        }
        assert!(taken <= ::control::intake::PER_HOUR, "{taken}");
        assert_eq!(status(&s, caller(0, None)).analyser.expect("root").capped, 200 - taken as u64);
    }

    /// R-103's setting is said by its name, empty from an older daemon, and
    /// carried through the status's JSON.
    #[test]
    fn the_status_says_whether_a_sessions_run_of_a_named_program_is_told() {
        use policy::footholds::Setting::{Off, Told};
        let base = || outside_status(Ok((&[], true)), BusVerdict::Told, None, false);
        assert_eq!(base().session_tools, "", "an older daemon, or one that has not said");
        for (setting, word) in [(Told, ::control::protocol::REACH_TOLD), (Off, ::control::protocol::REACH_OFF)] {
            let mut s = base();
            tools_status(&mut s, setting);
            assert_eq!(s.session_tools, word);
            let json = serde_json::to_string(&s).unwrap();
            assert!(json.contains(&format!("\"session_tools\":\"{word}\"")), "{json}");
            let back: LinuxOutside = serde_json::from_str(&json).unwrap();
            assert_eq!(back.session_tools, word);
        }
        let json = serde_json::to_string(&base()).unwrap();
        assert!(!json.contains("session_tools"), "nothing said, nothing written: {json}");
        let old: LinuxOutside = serde_json::from_str(&json).unwrap();
        assert_eq!(old.session_tools, "");
    }

    /// R-102's two settings are said by their names, the program's group named
    /// where either is on and it did not fail, empty from an older daemon.
    #[test]
    fn the_status_says_how_the_device_program_is_set_and_whether_it_loaded() {
        use policy::footholds::Setting::{Off, Refused, Told};
        let base = || outside_status(Ok((&[], true)), BusVerdict::Told, None, false);
        assert_eq!((base().device_capture.as_str(), base().device_raw.as_str()), ("", ""), "an older daemon, or one that has not said");
        for (capture, raw, loaded) in [(Told, Refused, true), (Off, Off, false), (Refused, Off, true), (Off, Told, true)] {
            let mut s = base();
            devices_status(&mut s, capture, raw, &[]);
            assert_eq!((s.device_capture.as_str(), s.device_raw.as_str()), (capture.name(), raw.name()));
            assert_eq!(s.loaded(::control::protocol::OUTSIDE_DEVICES), loaded, "{capture:?} {raw:?}");
            let json = serde_json::to_string(&s).unwrap();
            assert!(json.contains(&format!("\"device_capture\":\"{}\"", capture.name())), "{json}");
            let back: LinuxOutside = serde_json::from_str(&json).unwrap();
            assert_eq!((back.device_capture, back.device_raw), (capture.name().to_owned(), raw.name().to_owned()));
        }
        let mut failed = base();
        devices_status(&mut failed, Told, Refused, &[Group::Devices]);
        assert!(!failed.loaded(::control::protocol::OUTSIDE_DEVICES), "set, but the kernel took no program");
        let json = serde_json::to_string(&base()).unwrap();
        assert!(!json.contains("device_"), "nothing said, nothing written: {json}");
    }

    /// The keys `IdentityFile` lines name are counted outside every session
    /// and hidden from one; the Mac's R-033 setting is never reported here.
    #[test]
    fn status_shows_the_identity_keys_outside_every_session_and_no_mac_other_process_setting() {
        let s = shared();
        assert!(status(&s, caller(1000, None)).identity_keys.is_some());
        assert!(status(&s, caller(0, None)).identity_keys.is_some());
        assert!(status(&s, caller(1000, Some("800.1"))).identity_keys.is_none());
        for c in [caller(1000, None), caller(1000, Some("800.1"))] {
            assert_eq!(status(&s, c).other_process, None);
        }
    }

    /// How R-038 is set is shown outside every session, to any account, and
    /// hidden from a session, as it is on the Mac.
    #[test]
    fn how_r038_is_set_is_shown_outside_every_session_and_hidden_from_a_session() {
        let s = shared();
        for c in [caller(1000, None), caller(0, None)] {
            assert_eq!(status(&s, c).path_lookalike.as_deref(), Some(&::control::protocol::PathLookalikeStatus { setting: "refused".into() }));
        }
        assert_eq!(status(&s, caller(1000, Some("800.1"))).path_lookalike, None);
        let mut told = Arc::into_inner(shared()).expect("one holder");
        told.fixed.path_lookalike = "told";
        assert_eq!(status(&told, caller(1000, None)).path_lookalike.map(|p| p.setting), Some("told".to_owned()));
        assert!(include_str!("daemon.rs").contains("path_lookalike: config.path_lookalike.name(),"), "the daemon reports the setting it runs with");
    }

    /// What the decision log is missing is shown outside every session and
    /// hidden from one, which could otherwise see a flood of its own work; not
    /// known until the daemon can count it. The daemon's own counting needs
    /// Linux, so its source is read: the counts are of the log it writes, the
    /// watchdog that answers and the queue the programs' records come by.
    #[test]
    fn what_the_log_is_missing_is_shown_outside_every_session_and_hidden_from_a_session() {
        let s = shared();
        assert_eq!(status(&s, caller(1000, None)).decision_log, None);
        let counts = ::control::protocol::DecisionLogStatus { written: Some(5), dropped: Some(1), lost: Some(0), kernel: Some(4), late: Some(2), late_refused: Some(2), held_back: Some(6) };
        let given = counts.clone();
        assert!(s.log_counts.set(Box::new(move || Some(given.clone()))).is_ok());
        for c in [caller(1000, None), caller(0, None)] {
            assert_eq!(status(&s, c).decision_log.as_deref(), Some(&counts));
        }
        assert_eq!(status(&s, caller(1000, Some("800.1"))).decision_log, None);
        let daemon = include_str!("daemon.rs");
        for (what, held) in [
            ("the counts the status reads", "let (log, watchdog, counters) = (log.clone(), Arc::clone(&watchdog), Arc::clone(&counters));\n        let _ = shared.log_counts.set(Box::new(move || log.records_status(counters.kernel_lost(), counters.held_back(), counters.refused_unrecorded(&watchdog))));"),
            ("the queue", "let _ = counters.outside_queue.set(Arc::clone(&r.queue));"),
            ("what the daemon's limits held back", "counters.outside_limited.store(t.limiter.held_records, Ordering::Relaxed);"),
            ("with the programs' own limit", "self.outside_limited.load(Ordering::Relaxed).saturating_add(self.outside_queue.get().map_or(0, |q| q.held_back()))"),
            ("what was lost, apart", "self.outside_queue.get().map_or(Some(0), |q| q.lost())"),
            ("a refusal of a process not read", "let _ = group.respond(fd, allow);\n                // Not one the watchdog answered, which counts its own.\n                counters.unplaced_refused.fetch_add(u64::from(refuse), Ordering::Relaxed);\n"),
            ("both kinds of refusal", "watchdog.refused.load(Ordering::Relaxed).saturating_add(self.unplaced_refused.load(Ordering::Relaxed))"),
        ] {
            assert_eq!(daemon.matches(held).count(), 1, "{what}");
        }
        let run = include_str!("outside/run.rs");
        for held in ["queue.set_ring_full(ring_full.since(counts.read(progs::RING_FULL)));", "let full = counts.read(progs::RING_FULL);", "queue.set_ring_full(ring_full.since(full));"] {
            assert_eq!(run.matches(held).count(), 1, "{held}");
        }
    }

    fn caller(uid: u32, session: Option<&str>) -> Caller {
        Caller { uid, session: session.map(str::to_owned), kind: session.map(|_| AgentKind::ClaudeCode) }
    }

    fn viewer(c: &Caller) -> Viewer {
        Viewer { uid: c.uid, session: c.session.clone() }
    }

    #[test]
    fn status_names_the_caller_and_says_what_linux_has() {
        let s = shared();
        let st = status(&s, caller(1000, None));
        assert_eq!((st.pid, st.mode.as_str(), st.run.as_str(), st.started_unix), (77, "enforce", "linux-2026-11-26T09:59:00", 1_790_000_000));
        assert_eq!((st.caller.uid, st.consumers.clone(), st.protected_known), (1000, vec!["git".to_owned()], Some(12)));
        // Its own blocks alone, not every account's; root's are every
        // account's.
        assert_eq!((st.blocks_seen, st.blocks_since_start), (2, 2));
        let other = status(&s, caller(1001, None));
        assert_eq!((other.blocks_seen, other.blocks_since_start), (1, 1));
        let root = status(&s, caller(0, None));
        assert_eq!((root.blocks_seen, root.blocks_since_start), (3, 3));
        let in_session = status(&s, caller(1000, Some("802.1")));
        assert_eq!((in_session.blocks_seen, in_session.blocks_since_start), (1, 1));
        // Hidden from a session, as `canaries` already is, since a decoy is
        // noted on its first open where a real protected file is noted at
        // start, and a session comparing this count before and after a
        // candidate's own first touch could otherwise tell the two apart.
        assert_eq!(in_session.protected_known, None);
        assert_eq!((st.guards.source, st.guards.note.as_str()), (::control::protocol::GuardsSource::None, "no guards file is configured"));
        assert!(st.guards.exceptions.is_empty() && st.guards.pause_until_unix.is_none());
        // Self-protection, each part as guardd-linux holds it: all on here.
        assert_eq!((st.self_protection, st.self_protection_note.as_str()), (true, ""));
        let all = LinuxSelfProtection { privilege: true, guard_files: true, polkit_socket: true, polkit_rule: true };
        assert_eq!(st.linux.as_ref().map(|l| l.self_protection.clone()), Some(all));
        let l = st.linux.expect("the Linux part");
        assert_eq!((l.ptrace_scope.as_deref(), l.core_pattern.as_deref(), l.suid_dumpable.as_deref()), (Some("2"), Some("core"), Some("0")));
        assert_eq!((l.scope_seen_low, l.session_cores_zero, l.consumers_file.as_deref()), (false, true, Some("/etc/guard-linux/consumers")));
        assert_eq!(l.history_told, Some(true), "R-100's setting, as the daemon holds it");
        assert_eq!(l.tools, [ToolBinding { name: "git".into(), path: "/usr/bin/git".into(), file: "recorded".into() }]);
        assert!(st.listing.is_none());
        // Blocks kept from before a restart are numbered on from, and not
        // counted as made since the start.
        let mut kept = Feed::default();
        kept.resume(lock(&s.feed).recent(&Viewer { uid: 0, session: None }, 10, 0));
        kept.offer(denied("803.1", 1000));
        *lock(&s.feed) = kept;
        let st = status(&s, caller(1000, None));
        assert_eq!((st.blocks_seen, st.blocks_since_start), (3, 1));
        let root = status(&s, caller(0, None));
        assert_eq!((root.blocks_seen, root.blocks_since_start), (4, 1));
    }

    /// Status tells the caller whether a program of its account outside any
    /// session, as its notifier, is watching, from the daemon's own watchers.
    #[test]
    fn status_says_whether_the_callers_account_is_watched() {
        let s = shared();
        let watched = |uid| status(&s, caller(uid, None)).linux.expect("the Linux part").watched_since_unix;
        assert_eq!(watched(1000), None);
        let rx = lock(&s.feed).watch(Viewer { uid: 1000, session: None }).expect("a watch");
        assert!(watched(1000).is_some());
        assert_eq!(watched(1001), None, "another account's notifier is not this one's");
        let st = status(&s, caller(1000, Some("800.1")));
        assert!(st.linux.expect("the Linux part").watched_since_unix.is_some(), "a session is told of its account's notifier");
        drop(rx);
        assert_eq!(watched(1000), None);
    }

    #[test]
    fn each_caller_is_given_the_blocks_it_may_see() {
        let s = shared();
        let ask = |c: Caller, limit: Option<usize>| {
            let mut req = Request::new(Op::Blocks);
            req.limit = limit;
            match answer(&s, &viewer(&c), c, &req) {
                Reply::Blocks { blocks, total, .. } => (blocks.iter().map(|b| b.session.clone()).collect::<Vec<_>>(), total),
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(ask(caller(1000, None), None), (vec!["800.1".to_owned(), "802.1".to_owned()], 3));
        assert_eq!(ask(caller(1001, None), None), (vec!["801.1".to_owned()], 3));
        assert_eq!(ask(caller(0, None), Some(2)), (vec!["801.1".to_owned(), "802.1".to_owned()], 3));
        assert_eq!(ask(caller(1000, Some("802.1")), None), (vec!["802.1".to_owned()], 3));
        assert_eq!(ask(caller(1000, Some("900.1")), None), (vec![], 3));
        assert!(matches!(answer(&s, &viewer(&caller(0, None)), caller(0, None), &Request::new(Op::Status)), Reply::Status(_)));
    }

    /// The total a session is told does not move for an alert of the
    /// analyser's or a decoy's block, which it is never shown; the total
    /// outside every session does, and a block it may see moves both.
    #[test]
    fn the_total_a_session_is_told_does_not_move_for_a_block_it_is_never_shown() {
        let s = shared();
        let total = |c: Caller| match answer(&s, &viewer(&c), c, &Request::new(Op::Blocks)) {
            Reply::Blocks { total, .. } => total,
            other => panic!("{other:?}"),
        };
        let (session, developer) = (caller(1000, Some("802.1")), caller(1000, None));
        assert_eq!((total(session.clone()), total(developer.clone())), (3, 3));
        let mut hidden = crate::feed::probe();
        (hidden.session, hidden.auid, hidden.euid, hidden.outcome) = ("802.1".into(), 1000, 1000, Outcome::Told);
        lock(&s.feed).offer(Block { event: control::alert::EVENT.into(), rule: control::alert::ALERT_RULE.into(), ..hidden.clone() });
        lock(&s.feed).offer(Block { rule: policy::canary::RULE.into(), ..hidden });
        assert_eq!((total(session.clone()), total(developer.clone())), (3, 5), "the session's total did not move for either, the developer's did for both");
        lock(&s.feed).offer(denied("802.1", 1000));
        assert_eq!((total(session), total(developer)), (4, 6));
    }

    /// The daemon's intake counts the alerts the analyser did not write from
    /// the findings log it reads for a pause, as only root's own file is read.
    #[test]
    fn the_daemons_intake_counts_dropped_alerts_from_the_findings_log_it_trusts() {
        let daemon = include_str!("daemon.rs");
        assert!(daemon.contains("Intake::with_setting(config.analyser.action.name(), config.analyser.detectors.clone()).counting_dropped_in(::control::paths::FINDINGS, ::control::trust::read_trusted_tail).logging_at(config.log_level.name()).reading_detectors_in(::control::paths::ANALYSE_CONFIG, ::control::trust::read_trusted)"));
    }

    #[test]
    fn what_linux_does_not_serve_is_refused_in_plain_words() {
        let s = shared();
        let c = caller(1000, Some("800.1"));
        assert_eq!(answer(&s, &viewer(&c), c.clone(), &Request::new(Op::Exposure)), Reply::Error { error: NO_EXPOSURE.into() });
    }

    #[test]
    fn a_hook_is_answered_inside_a_session_alone() {
        let s = shared();
        let ask = |session: Option<&str>, req: &Request| {
            let c = caller(1000, session);
            answer(&s, &viewer(&c), c, req)
        };
        let (begin, why) = (Request::for_call(Op::Begin, "toolu_1"), Request::for_call(Op::Why, "toolu_1"));
        for req in [&begin, &why, &Request::new(Op::Why)] {
            assert!(matches!(ask(None, req), Reply::Error { error } if error.contains("only inside an agent session")), "{req:?}");
        }
        assert_eq!(ask(Some("950.1"), &begin), Reply::Begun);
        lock(&s.feed).offer(denied("950.1", 1000));
        lock(&s.feed).offer(denied("951.1", 1000));
        assert!(matches!(ask(Some("950.1"), &why), Reply::Why { blocks } if blocks.len() == 1 && blocks[0].session == "950.1"));
        let hooks = |session| status(&s, caller(1000, session)).hooks;
        assert!(matches!(hooks(None).as_deref(), Some([h]) if h.last_unix.is_some() && h.in_last_session), "the hook's asking is kept");
        assert_eq!(hooks(Some("950.1")), None);
        ask(Some("950.1"), &Request { agent: Some(AgentKind::Codex), ..begin });
        assert!(hooks(None).unwrap().iter().any(|h| h.kind == AgentKind::Codex), "by the agent it names");
    }

    /// With a listing to make, `exposure` gives it as each caller may see it,
    /// made once while fresh, and the status gives the last one's summary, none
    /// before any is asked for.
    #[test]
    fn exposure_gives_the_listing_as_each_caller_may_see_it() {
        let one = |pid: u32, uid: u32, address: &str| control::protocol::Listening {
            pid,
            pidversion: 1,
            uid,
            ppid: 1,
            parent: None,
            path: "/x".into(),
            script: None,
            signing_id: None,
            team_id: None,
            platform: false,
            proto: "tcp".into(),
            address: address.into(),
            port: 8000,
            exposed: address != "127.0.0.1",
            origin: "writable".into(),
            origin_says: String::new(),
            service: None,
            risk: None,
            says: None,
            session: None,
            kind: None,
            unit: None,
            unit_kind: None,
            inode: Some(5),
            net_ns: None,
        };
        let made = Arc::new(AtomicUsize::new(0));
        let counted = made.clone();
        let s = shared();
        let _ = s.exposure.set(Exposure {
            lister: Arc::new(crate::listing::Lister::default()),
            make: Arc::new(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                control::protocol::Listing {
                    listed_unix: 1_790_000_100,
                    took_ms: 4,
                    whose: "all".into(),
                    whole: true,
                    processes: 3,
                    listeners: vec![one(1, 0, "0.0.0.0"), one(700, 1000, "::"), one(701, 1001, "0.0.0.0")],
                    hidden: 0,
                    notes: Vec::new(),
                }
            }),
        });
        let dev = caller(1000, None);
        assert_eq!(status(&s, dev.clone()).listing, None, "none before one is asked for");
        let Reply::Exposure(l) = answer(&s, &viewer(&dev), dev.clone(), &Request::new(Op::Exposure)) else { panic!("no listing") };
        assert_eq!(l.listeners.iter().map(|x| x.pid).collect::<Vec<_>>(), [1, 700]);
        assert_eq!(l.hidden, 1);
        let other = caller(1001, None);
        let Reply::Exposure(l) = answer(&s, &viewer(&other), other.clone(), &Request::new(Op::Exposure)) else { panic!("no listing") };
        assert_eq!(l.listeners.iter().map(|x| x.pid).collect::<Vec<_>>(), [1, 701]);
        let root = caller(0, None);
        let Reply::Exposure(l) = answer(&s, &viewer(&root), root.clone(), &Request::new(Op::Exposure)) else { panic!("no listing") };
        assert_eq!((l.listeners.len(), l.hidden), (3, 0));
        assert_eq!(made.load(Ordering::SeqCst), 1, "made once while fresh");
        let sum = status(&s, dev).listing.expect("the last listing's summary");
        assert_eq!((sum.listed_unix, sum.exposed, sum.whole), (1_790_000_100, 2, true));
        assert_eq!(status(&s, root).listing.map(|x| x.exposed), Some(3));
    }

    /// Serve `shared` at a socket of its own, with the peer and its session
    /// stood in for.
    fn start(name: &str, shared: Arc<Shared>, peer: Peer, who: Arc<Who>) -> std::path::PathBuf {
        start_pinned(name, shared, peer, by_pid, who)
    }

    /// A stand-in pin: the start, from the pid alone.
    fn by_pid(_: &UnixStream, pid: u32) -> Pinned {
        Pinned { start: Some(u64::from(pid) * 10), pidfd: None }
    }

    fn start_pinned(name: &str, shared: Arc<Shared>, peer: Peer, pin: Pin, who: Arc<Who>) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("guard-report-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("guardd.sock");
        let listener = crate::control::socket::listen_open(path.to_str().unwrap(), me()).expect("listens");
        std::thread::spawn(move || serve(listener, shared, peer, pin, who, |_| ()));
        path
    }

    fn ask(path: &std::path::Path, req: &Request) -> Reply {
        let mut c = Connection::open(path, req, Duration::from_secs(5)).expect("connects");
        c.recv().expect("a reply")
    }

    fn as_developer(_: &UnixStream) -> io::Result<(u32, u32)> {
        Ok((4242, 1000))
    }

    fn as_nobody(_: &UnixStream) -> io::Result<(u32, u32)> {
        Err(io::Error::other("no credentials"))
    }

    #[test]
    fn over_the_socket_a_caller_is_known_by_its_connection_and_its_session_by_the_worker() {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&asked);
        let who: Arc<Who> = Arc::new(move |pid, _: &Pinned| {
            seen.lock().unwrap().push(pid);
            Ok(Some(tag("800.1")))
        });
        let path = start("session", shared(), as_developer, who);
        let Reply::Status(st) = ask(&path, &Request::new(Op::Status)) else { panic!("no status") };
        assert_eq!(st.caller, caller(1000, Some("800.1")));
        let Reply::Blocks { blocks, .. } = ask(&path, &Request::new(Op::Blocks)) else { panic!("no blocks") };
        assert_eq!(blocks.iter().map(|b| b.session.as_str()).collect::<Vec<_>>(), ["800.1"]);
        assert_eq!(*asked.lock().unwrap(), [4242, 4242], "the pid the kernel gave, each time");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    static PINS: AtomicUsize = AtomicUsize::new(0);

    fn counting_pin(s: &UnixStream, pid: u32) -> Pinned {
        PINS.fetch_add(1, Ordering::SeqCst);
        by_pid(s, pid)
    }

    /// The asker is pinned as its connection is accepted, before anything it
    /// sends is read, and the worker's answer is judged against that pin, so
    /// a process that ends while its request trickles in cannot have another
    /// given its pid named.
    #[test]
    fn the_asker_is_pinned_at_accept_before_its_request_is_read() {
        let judged = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&judged);
        let who: Arc<Who> = Arc::new(move |pid, pinned: &Pinned| {
            seen.lock().unwrap().push((pid, pinned.start));
            Ok(None)
        });
        let path = start_pinned("pinned", shared(), as_developer, counting_pin, who);
        let mut raw = UnixStream::connect(&path).expect("connects");
        let waited = Instant::now();
        while PINS.load(Ordering::SeqCst) == 0 && waited.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(PINS.load(Ordering::SeqCst), 1, "pinned before a byte of the request was sent");
        raw.write_all(b"{\"v\":1,\"op\":\"status\"}\n").unwrap();
        let mut line = String::new();
        BufReader::new(raw).read_line(&mut line).unwrap();
        assert!(matches!(parse_reply(&line), Ok(Reply::Status(_))), "{line}");
        assert_eq!(*judged.lock().unwrap(), [(4242, Some(42_420))], "judged against the pin taken at accept");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn a_caller_that_cannot_be_told_and_a_bad_request_are_refused() {
        let nobody: Arc<Who> = Arc::new(|_, _: &Pinned| Ok(None));
        let path = start("nobody", shared(), as_nobody, nobody);
        assert_eq!(ask(&path, &Request::new(Op::Status)), Reply::Error { error: UNKNOWN_CALLER.into() });
        let unsure: Arc<Who> = Arc::new(|_, _: &Pinned| Err("the asking process has ended".into()));
        let path2 = start("unsure", shared(), as_developer, unsure);
        assert_eq!(ask(&path2, &Request::new(Op::Blocks)), Reply::Error { error: "the asking process has ended".into() });
        let mut raw = UnixStream::connect(&path2).expect("connects");
        raw.write_all(b"{\"v\":1,\"op\":\"allow\"}\n").unwrap();
        let mut line = String::new();
        BufReader::new(raw).read_line(&mut line).unwrap();
        assert!(matches!(parse_reply(&line), Ok(Reply::Error { error }) if error.starts_with("not a request")), "{line}");
        let mut long = UnixStream::connect(&path2).expect("connects");
        long.write_all(&vec![b'x'; MAX_REQUEST + 10]).unwrap();
        let mut line = String::new();
        BufReader::new(long).read_line(&mut line).unwrap();
        assert!(line.contains("at most"), "{line}");
        for p in [path, path2] {
            let _ = std::fs::remove_dir_all(p.parent().unwrap());
        }
    }

    /// The daemon serves each account's phrase from the installed file, not
    /// a stand-in. Read from its source, since it needs root to run.
    #[test]
    fn the_daemon_serves_phrases_from_the_installed_file() {
        assert!(include_str!("daemon.rs").contains("phrases: Arc::new(::control::phrase::Store::installed()),"));
    }

    fn as_root(_: &UnixStream) -> io::Result<(u32, u32)> {
        Ok((4243, 0))
    }

    fn as_other_account(_: &UnixStream) -> io::Result<(u32, u32)> {
        Ok((4244, 1001))
    }

    fn as_service(_: &UnixStream) -> io::Result<(u32, u32)> {
        Ok((4245, 33))
    }

    /// The phrase is answered to a caller outside every session whose user
    /// is root or an account people log in to, and for that account alone: a
    /// session (root's too), a caller whose session cannot be told, one the
    /// kernel gave no process for and a service's account are each refused,
    /// no words are read for any of them, and nothing is recorded.
    #[test]
    fn the_phrase_is_answered_only_outside_every_session_and_for_the_asking_account() {
        use ::control::phrase::{IN_SESSION, NOT_AN_ACCOUNT};
        let stand_in = Arc::new(StandIn::default());
        let s = shared();
        let s = Arc::new(Shared { phrases: Arc::clone(&stand_in) as Arc<dyn ::control::phrase::Source>, ..Arc::try_unwrap(s).ok().expect("one owner") });
        let before = lock(&s.feed).total();
        let outside: Arc<Who> = Arc::new(|_, _: &Pinned| Ok(None));
        let in_session: Arc<Who> = Arc::new(|_, _: &Pinned| Ok(Some(tag("800.1"))));
        let unsure: Arc<Who> = Arc::new(|_, _: &Pinned| Err("the asking process has ended".into()));
        let ask_as = |name: &str, peer: Peer, who: &Arc<Who>| {
            let path = start(name, Arc::clone(&s), peer, Arc::clone(who));
            let reply = ask(&path, &Request::new(Op::Phrase));
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
            reply
        };
        assert_eq!(ask_as("phrase-dev", as_developer, &outside), words_of(1000));
        assert_eq!(ask_as("phrase-other", as_other_account, &outside), words_of(1001), "its own, never the developer's");
        assert_eq!(ask_as("phrase-root", as_root, &outside), words_of(0));
        let refused = |error: &str| Reply::Error { error: error.into() };
        assert_eq!(ask_as("phrase-session", as_developer, &in_session), refused(IN_SESSION));
        assert_eq!(ask_as("phrase-root-session", as_root, &in_session), refused(IN_SESSION), "root inside a session too");
        assert_eq!(ask_as("phrase-service", as_service, &outside), refused(NOT_AN_ACCOUNT));
        assert_eq!(ask_as("phrase-unsure", as_developer, &unsure), refused("the asking process has ended"));
        assert_eq!(ask_as("phrase-nobody", as_nobody, &outside), refused(UNKNOWN_CALLER));
        assert_eq!(*lock(&stand_in.read), [1000, 1001, 0], "no words were read for a caller refused");
        assert_eq!(lock(&s.feed).total(), before, "nothing was recorded");
        // Nor can a request name another account's.
        let path = start("phrase-named", Arc::clone(&s), as_developer, Arc::clone(&outside));
        for named in [Request { limit: Some(1), ..Request::new(Op::Phrase) }, Request { after: Some(0), ..Request::new(Op::Phrase) }, Request { session: Some("800.1".into()), ..Request::new(Op::Phrase) }, Request::for_call(Op::Phrase, "toolu_a")] {
            assert!(matches!(ask(&path, &named), Reply::Error { .. }), "{named:?}");
        }
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
        assert_eq!(*lock(&stand_in.read), [1000, 1001, 0]);
    }

    /// The uids the stand-in peer gives, in the order connections are
    /// accepted: `flooded`'s alone.
    static FLOOD_UIDS: Mutex<std::collections::VecDeque<u32>> = Mutex::new(std::collections::VecDeque::new());

    fn flood_peer(_: &UnixStream) -> io::Result<(u32, u32)> {
        Ok((4242, FLOOD_UIDS.lock().unwrap().pop_front().unwrap_or(1000)))
    }

    /// One account holding every connection it can, sending nothing,
    /// keeps no other account from its answer.
    #[test]
    fn one_accounts_idle_connections_keep_no_other_from_its_answer() {
        FLOOD_UIDS.lock().unwrap().extend(std::iter::repeat_n(2000, MAX_CLIENTS));
        let who: Arc<Who> = Arc::new(|_, _: &Pinned| Ok(None));
        let path = start("flood", shared(), flood_peer, who);
        let idle: Vec<UnixStream> = (0..MAX_CLIENTS).map(|_| UnixStream::connect(&path).expect("connects")).collect();
        let waited = Instant::now();
        while !FLOOD_UIDS.lock().unwrap().is_empty() && waited.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let Reply::Status(st) = ask(&path, &Request::new(Op::Status)) else { panic!("the developer was not answered") };
        assert_eq!(st.caller.uid, 1000);
        drop(idle);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// The pids the stand-in peer gives, all of the developer's account, by
    /// the test's own number; its own 4242 once none is left.
    const TESTS: usize = 6;
    static PIDS: Mutex<[std::collections::VecDeque<u32>; TESTS]> = Mutex::new([const { std::collections::VecDeque::new() }; TESTS]);

    fn queued<const TEST: usize>(_: &UnixStream) -> io::Result<(u32, u32)> {
        Ok((PIDS.lock().unwrap()[TEST].pop_front().unwrap_or(4242), 1000))
    }

    /// 7xx is in an agent's session, ten pids to each; 6xx is in a script's
    /// session of its own, inside the agent's session 70.1; 9xx cannot be
    /// placed; any other is outside.
    fn by_number(pid: u32) -> Result<Option<AgentTag>, String> {
        match pid {
            600..=699 => Ok(Some(AgentTag {
                kind: AgentKind::InstallScript,
                outer: Some(model::Outer { kind: AgentKind::ClaudeCode, session: "70.1".into(), outside: None }),
                ..tag(&format!("{pid}.1"))
            })),
            700..=799 => Ok(Some(tag(&format!("{}.1", pid / 10)))),
            900..=999 => Err("the asking process has ended".into()),
            _ => Ok(None),
        }
    }

    /// Connect once for each of `pids`, and wait until each is accepted.
    fn idle<const TEST: usize>(path: &std::path::Path, pids: impl IntoIterator<Item = u32>) -> Vec<UnixStream> {
        PIDS.lock().unwrap()[TEST].extend(pids);
        let n = PIDS.lock().unwrap()[TEST].len();
        let held = (0..n).map(|_| UnixStream::connect(path).expect("connects")).collect();
        let waited = Instant::now();
        while !PIDS.lock().unwrap()[TEST].is_empty() && waited.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        // Each is placed on a thread of its own.
        std::thread::sleep(Duration::from_millis(200));
        held
    }

    fn turned_away(stream: &UnixStream) -> Option<String> {
        stream.set_nonblocking(true).unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).ok()?;
        match parse_reply(&line).ok()? {
            Reply::Error { error } => Some(error),
            _ => None,
        }
    }

    /// Every place the developer's sessions, and callers of its account that
    /// cannot be placed, can hold keeps its own `guard` from no answer, and
    /// one session's from no other session's.
    #[test]
    fn a_session_cannot_keep_the_developer_from_an_answer() {
        let path = start("session-flood", shared(), queued::<0>, Arc::new(|pid, _: &Pinned| by_number(pid)));
        let one = idle::<0>(&path, std::iter::repeat_n(701, PER_SESSION + 1));
        let refused: Vec<String> = one.iter().filter_map(turned_away).collect();
        assert_eq!(refused, [format!("too many clients of this session ({PER_SESSION})")], "a session's share is its own");
        let unplaced = idle::<0>(&path, std::iter::repeat_n(901, PER_ACCOUNT + 1));
        assert_eq!(unplaced.iter().filter_map(turned_away).count(), 1, "nor does a caller that cannot be placed take the developer's");
        let other = idle::<0>(&path, [711]);
        assert_eq!(other.iter().find_map(turned_away), None, "another session's hook has its place");
        let rest = idle::<0>(&path, (0..SESSIONS_PER_ACCOUNT as u32).map(|i| 720 + i * 3));
        assert!(rest.iter().filter_map(turned_away).any(|e| e == format!("too many clients of this account's sessions ({SESSIONS_PER_ACCOUNT})")));
        let Reply::Status(st) = ask(&path, &Request::new(Op::Status)) else { panic!("the developer was not answered") };
        assert_eq!((st.caller.uid, st.caller.session), (1000, None));
        let mut watch = Connection::open(&path, &Request::new(Op::Watch), Duration::from_secs(5)).expect("connects");
        assert_eq!(watch.recv().expect("the notifier's watch"), Reply::Watching);
        drop((one, unplaced, other, rest));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// Scripts an agent runs, each a session of its own, count with that
    /// agent, so however many it starts, another agent's hook has its place.
    #[test]
    fn an_agents_scripts_count_with_it_and_leave_other_agents_their_places() {
        let path = start("script-flood", shared(), queued::<2>, Arc::new(|pid, _: &Pinned| by_number(pid)));
        let scripts = idle::<2>(&path, 600..600 + SESSIONS_PER_ACCOUNT as u32);
        let refused: Vec<String> = scripts.iter().filter_map(turned_away).collect();
        assert_eq!(refused, vec![format!("too many clients of this session ({PER_SESSION})"); SESSIONS_PER_ACCOUNT - PER_SESSION]);
        PIDS.lock().unwrap()[2].push_back(711);
        let Reply::Status(st) = ask(&path, &Request::new(Op::Status)) else { panic!("another agent's hook was refused") };
        assert_eq!(st.caller.session.as_deref(), Some("71.1"));
        PIDS.lock().unwrap()[2].push_back(601);
        assert!(matches!(ask(&path, &Request::new(Op::Status)), Reply::Error { .. }), "one more of the first agent's is refused");
        drop(scripts);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// While the worker is slow to say whose they are, more connections than
    /// are placed at once make the developer wait for its turn, and refuse
    /// it nothing.
    #[test]
    fn callers_still_being_placed_never_have_the_developer_turned_away() {
        let who: Arc<Who> = Arc::new(|pid, _: &Pinned| {
            std::thread::sleep(Duration::from_millis(300));
            by_number(pid)
        });
        let path = start("slow-worker", shared(), queued::<1>, who);
        // All of them and the developer fit in the queue, however late the first
        // is taken from it.
        PIDS.lock().unwrap()[1].extend(std::iter::repeat_n(701, WAITING - 1));
        let flood: Vec<UnixStream> = (0..WAITING - 1).map(|_| UnixStream::connect(&path).expect("connects")).collect();
        let Reply::Status(st) = ask(&path, &Request::new(Op::Status)) else { panic!("the developer was turned away") };
        assert_eq!(st.caller.session, None);
        drop(flood);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// An account of its own for each ten pids.
    fn by_tens<const TEST: usize>(_: &UnixStream) -> io::Result<(u32, u32)> {
        let pid = PIDS.lock().unwrap()[TEST].pop_front().unwrap_or(4242);
        Ok((pid, 1000 + pid / 10))
    }

    /// The worker is asked for so many callers at once and no more, of one
    /// account and of all.
    #[test]
    fn the_worker_is_asked_for_so_many_callers_at_once() {
        // Asked for now, by account; and whether each may be answered.
        type Asked = (Mutex<(HashMap<u32, usize>, bool)>, Condvar);
        let asked: Arc<Asked> = Arc::default();
        let gate = Arc::clone(&asked);
        let who: Arc<Who> = Arc::new(move |pid, _: &Pinned| {
            let mut a = gate.0.lock().unwrap();
            *a.0.entry(pid / 10).or_default() += 1;
            gate.1.notify_all();
            drop(gate.1.wait_while(a, |a| !a.1).unwrap());
            Ok(None)
        });
        let path = start("placing", shared(), by_tens::<3>, who);
        let connect = |pids: Vec<u32>| -> Vec<UnixStream> {
            PIDS.lock().unwrap()[3].extend(&pids);
            pids.iter().map(|_| UnixStream::connect(&path).expect("connects")).collect()
        };
        // The most asked for at once, after `n` are and a while for one more.
        let most = |n: usize| {
            let a = asked.0.lock().unwrap();
            let (a, late) = asked.1.wait_timeout_while(a, Duration::from_secs(10), |a| a.0.values().sum::<usize>() < n).unwrap();
            assert!(!late.timed_out(), "only {:?} asked for", a.0);
            drop(a);
            std::thread::sleep(Duration::from_millis(300));
            asked.0.lock().unwrap().0.clone()
        };
        let one = connect(vec![100; ARRIVING * 2]);
        assert_eq!(most(ARRIVING), HashMap::from([(10, ARRIVING)]), "one account's");
        *asked.0.lock().unwrap() = (HashMap::new(), true);
        asked.1.notify_all();
        most(ARRIVING);
        *asked.0.lock().unwrap() = (HashMap::new(), false);
        let accounts = PLACING / ARRIVING + 1;
        let all = connect((0..ARRIVING * accounts).map(|i| 200 + (i % accounts) as u32 * 10).collect());
        assert_eq!(most(PLACING).values().sum::<usize>(), PLACING, "every account's");
        asked.0.lock().unwrap().1 = true;
        asked.1.notify_all();
        drop((one, all));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// A gate the worker's answer waits at while it is shut, and how many
    /// have come to it since it last was.
    #[derive(Default)]
    struct Gate(Mutex<(bool, usize)>, Condvar);

    impl Gate {
        fn set(&self, open: bool) {
            *self.0.lock().unwrap() = (open, 0);
            self.1.notify_all();
        }

        fn pass(&self) {
            let mut g = self.0.lock().unwrap();
            g.1 += 1;
            self.1.notify_all();
            drop(self.1.wait_while(g, |g| !g.0).unwrap());
        }

        fn wait_for(&self, n: usize) {
            let (g, late) = self.1.wait_timeout_while(self.0.lock().unwrap(), Duration::from_secs(20), |g| g.1 < n).unwrap();
            assert!(!late.timed_out(), "{} of {n} came", g.1);
        }
    }

    /// The worker telling nothing of one account's callers, of which there
    /// are more than wait, leaves another account's answered.
    #[test]
    fn one_accounts_callers_keep_no_other_account_waiting() {
        let gate: Arc<Gate> = Arc::default();
        let shut = Arc::clone(&gate);
        let who: Arc<Who> = Arc::new(move |pid, _: &Pinned| {
            if pid == 100 {
                shut.pass();
            }
            Ok(None)
        });
        let path = start("two-accounts", shared(), by_tens::<4>, who);
        for more in [ARRIVING + 1, WAITING + ARRIVING] {
            let held = idle::<4>(&path, std::iter::repeat_n(100, more));
            let Reply::Status(st) = ask(&path, &Request::new(Op::Status)) else { panic!("the other account was refused") };
            assert_eq!(st.caller.uid, 1000 + 4242 / 10);
            drop(held);
        }
        gate.set(true);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// A session that fills its account's queue: with connections of processes
    /// it has asked from before, they make room for the developer's, whose
    /// turn comes; with new ones, `guard` asks again until there is room, and
    /// is told why if there never is.
    #[test]
    fn a_session_that_fills_its_accounts_queue_never_shuts_the_developer_out() {
        let gate: Arc<Gate> = Arc::default();
        let shut = Arc::clone(&gate);
        let who: Arc<Who> = Arc::new(move |pid, _: &Pinned| {
            shut.pass();
            by_number(pid)
        });
        gate.set(true);
        let path = start("full-queue", shared(), queued::<5>, who);
        let status = Request::new(Op::Status);
        PIDS.lock().unwrap()[5].push_back(701);
        assert!(matches!(ask(&path, &status), Reply::Status(_)));
        gate.set(false);
        // Those being placed first, so that the rest fill the queue.
        let fill = |pids: [u32; 2]| {
            let placing = idle::<5>(&path, std::iter::repeat_n(pids[0], ARRIVING));
            gate.wait_for(ARRIVING);
            (placing, idle::<5>(&path, (0..WAITING).map(|i| pids[i % 2])))
        };
        let known = fill([701, 701]);
        let mut dev = Connection::open(&path, &status, Duration::from_secs(20)).expect("connects");
        assert!(dev.set_timeout(Some(Duration::from_millis(200))).is_ok() && matches!(dev.recv(), Err(CallError::NoAnswer(_))), "it waits, and is not refused");
        gate.set(true);
        dev.set_timeout(Some(Duration::from_secs(20))).unwrap();
        assert!(matches!(dev.recv(), Ok(Reply::Status(st)) if st.caller.session.is_none()));
        drop(known);

        gate.set(false);
        let new = fill([710, 720]);
        assert_eq!(ask(&path, &status), Reply::Error { error: CALLERS_WAITING.into() });
        let refused = control::protocol::call_at(&path, &status, Duration::from_millis(300));
        assert!(matches!(refused, Err(CallError::Refused(e)) if e == CALLERS_WAITING));
        let (opener, late) = (Arc::clone(&gate), Duration::from_millis(300));
        let opened = std::thread::spawn(move || {
            std::thread::sleep(late);
            opener.set(true);
        });
        let got = control::protocol::call_at(&path, &status, Duration::from_secs(20));
        assert!(matches!(&got, Ok(Reply::Status(st)) if st.caller.session.is_none()), "{:?}", got.map(|_| "another reply"));
        opened.join().unwrap();
        drop(new);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    fn by_watchers(_: &UnixStream) -> io::Result<(u32, u32)> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        Ok((4242, 2000 + (NEXT.fetch_add(1, Ordering::SeqCst) / crate::feed::WATCHERS_PER_USER) as u32))
    }

    /// Being placed is over once it is known who asks: more clients than are
    /// placed at once, each held open for good, keep nobody waiting.
    #[test]
    fn a_client_being_served_is_not_one_being_placed() {
        let path = start("held", shared(), by_watchers, Arc::new(|_, _: &Pinned| Ok(None)));
        let held: Vec<Connection> = (0..PLACING + 1)
            .map(|i| {
                let mut c = Connection::open(&path, &Request::new(Op::Watch), Duration::from_secs(5)).expect("connects");
                assert_eq!(c.recv().unwrap_or_else(|e| panic!("client {i}: {e}")), Reply::Watching);
                c
            })
            .collect();
        assert!(matches!(ask(&path, &Request::new(Op::Status)), Reply::Status(_)));
        drop(held);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// A caller that could not be placed is never counted as the developer.
    #[test]
    fn a_caller_is_counted_by_what_the_worker_said_of_it() {
        assert_eq!(key_of(1000, &by_number(4242).map(|s| (1000, s))), Key::Outside(1000));
        assert_eq!(key_of(1000, &by_number(701).map(|s| (1000, s))), Key::Session(1000, "70.1".into()));
        assert_eq!(key_of(1000, &by_number(901).map(|s| (1000, s))), Key::Unplaced(1000));
        assert_eq!(key_of(u32::MAX, &place(Err(io::Error::other("no credentials")), None, &|_, _: &Pinned| Ok(None))), Key::Unplaced(u32::MAX));
    }

    /// Every block kept, each with the longest path, in characters JSON
    /// writes as six bytes: the reply is read whole by the reader `guard`
    /// uses, holds the newest, and says how many it left out.
    #[test]
    fn a_full_feed_of_the_longest_blocks_is_still_one_readable_reply() {
        let s = shared();
        for i in 0..MAX_LIMIT {
            lock(&s.feed).offer(Block { file: format!("/home/dev/{i}/{}", "\u{1}".repeat(1000)), ..denied("803.1", 1000) });
        }
        let path = start("longest-blocks", s, as_developer, Arc::new(|_, _: &Pinned| Ok(None)));
        match ask(&path, &Request { limit: Some(MAX_LIMIT), ..Request::new(Op::Blocks) }) {
            Reply::Blocks { blocks, total, left_out } => {
                assert!(left_out > 0 && blocks.len() as u64 + left_out == MAX_LIMIT as u64, "{} and {left_out}", blocks.len());
                assert_eq!(blocks.last().map(|b| b.seq), Some(total), "the newest are kept");
                assert!(blocks.is_sorted_by_key(|b| b.seq));
            }
            other => panic!("{other:?}"),
        }
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn a_watcher_hears_each_new_block_it_may_see() {
        let who: Arc<Who> = Arc::new(|_, _: &Pinned| Ok(None));
        let s = shared();
        let path = start("watch", Arc::clone(&s), as_developer, who);
        let mut c = Connection::open(&path, &Request::new(Op::Watch), Duration::from_secs(5)).expect("connects");
        assert_eq!(c.recv().expect("watching"), Reply::Watching);
        lock(&s.feed).offer(denied("801.1", 1001));
        lock(&s.feed).offer(denied("803.1", 1000));
        match c.recv().expect("a block") {
            Reply::Block(b) => assert_eq!((b.session.as_str(), b.seq, b.outcome), ("803.1", 5, Outcome::Denied)),
            other => panic!("{other:?}"),
        }
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// Any bytes a local account sends the report socket: one reply line,
    /// which the protocol's own reader reads, and the one its first line
    /// asks for, or the refusal its length, its asker or its form calls
    /// for. `watch`, which streams, has tests of its own.
    #[test]
    fn any_request_is_answered_with_one_reply_line() {
        use crate::fuzz::{self, Target};
        use control::protocol::{parse_reply, request_line};
        let s = shared();
        let mut requests: Vec<Request> = [Op::Status, Op::Blocks, Op::Why, Op::Exposure, Op::Tripwire, Op::Noticed, Op::Watch, Op::Phrase].map(Request::new).to_vec();
        requests.extend([Request { limit: Some(2), after: Some(1), ..Request::new(Op::Blocks) }, Request::resume("800.1"), Request::for_call(Op::Begin, "toolu_01")]);
        let mut corpus: Vec<Vec<u8>> = requests.iter().map(|r| request_line(r).into_bytes()).collect();
        corpus.push(request_line(&Request::new(Op::Status)).trim_end().as_bytes().to_vec());
        let pinned = || Pinned { start: Some(1), pidfd: None };
        fuzz::run(Target::new("linux-report-request", corpus), move |bytes| {
            let first = &bytes[..bytes.iter().position(|&b| b == b'\n').unwrap_or(bytes.len())];
            let req = (first.len() <= MAX_REQUEST).then(|| Request::parse(&String::from_utf8_lossy(first)));
            if matches!(&req, Some(Ok(r)) if r.op == Op::Watch) {
                return;
            }
            let pick = bytes.len() % 4;
            let ids = || -> io::Result<(u32, u32)> {
                match pick {
                    0 => Err(io::Error::other("no credentials")),
                    1 => Ok((0, 1000)),
                    _ => Ok((812, 1000)),
                }
            };
            let who = move |_: u32, _: &Pinned| -> Result<Option<AgentTag>, String> { if pick == 2 { Ok(None) } else { Ok(Some(tag("800.1"))) } };
            let expected = match (ids(), &req) {
                (Err(_) | Ok((0, _)), _) => Reply::Error { error: UNKNOWN_CALLER.into() },
                (_, None) => too_long(),
                (_, Some(Err(e))) => Reply::Error { error: e.clone() },
                (Ok((pid, uid)), Some(Ok(r))) => match who(pid, &pinned()) {
                    Err(e) => Reply::Error { error: e },
                    Ok(session) => {
                        let caller = Caller { uid, session: session.as_ref().map(|t| t.session.clone()), kind: session.map(|t| t.kind) };
                        let viewer = Viewer { uid, session: caller.session.clone() };
                        answer(&s, &viewer, caller, r)
                    }
                },
            };
            let ((), sent) = fuzz::over_a_pair(bytes, |server| {
                let _ = client(&s, server, place(ids(), Some(pinned()), &who));
            });
            let text = String::from_utf8(sent).expect("a reply line is text");
            assert!(text.ends_with('\n') && text.matches('\n').count() == 1, "{text:?}");
            let got = parse_reply(text.trim_end()).expect("the protocol's reader reads it");
            match (&got, &expected) {
                (Reply::Status(_), Reply::Status(_)) => {}
                // Asked twice here, and told once.
                (Reply::Why { blocks }, Reply::Why { .. }) => assert!(blocks.iter().all(|b| b.session == "800.1")),
                _ => assert_eq!(Ok(got), parse_reply(reply_line(expected).trim_end())),
            }
        });
    }

    /// R-047's setting in the status, its group named only where it is on and
    /// did not fail; an older daemon's field is empty.
    #[test]
    fn the_status_says_the_module_program_by_its_setting() {
        use ::control::protocol::OUTSIDE_MODULES;
        use policy::footholds::Setting::{Off, Refused, Told};
        let base = || outside_status(Ok((&[], true)), BusVerdict::Told, None, false);
        assert_eq!(base().module_loads, "");
        for (setting, failed, loaded) in [(Off, &[][..], false), (Told, &[], true), (Refused, &[Group::Evade], true), (Refused, &[Group::Modules], false)] {
            let mut s = base();
            module_status(&mut s, setting, failed);
            assert_eq!((s.module_loads.as_str(), s.loaded(OUTSIDE_MODULES)), (setting.name(), loaded), "{failed:?}");
        }
    }

    /// R-046's settings in the status: each program's field from its setting,
    /// the group named only where either is on and the group did not fail, and
    /// with no flag neither; no other field or group is touched.
    #[test]
    fn the_status_says_the_two_evade_programs_by_their_own_settings() {
        use ::control::protocol::{OUTSIDE_CORE, OUTSIDE_EVADE};
        use policy::footholds::Setting::{Off, Refused, Told};
        let base = || outside_status(Ok((&[], true)), BusVerdict::Told, None, false);
        let said = |exec, attr, failed: &[Group]| {
            let mut s = base();
            evade_status(&mut s, exec, attr, failed);
            s
        };
        let s = said(Off, Off, &[]);
        assert_eq!((s.exec_by_fd.as_str(), s.hidden_attributes.as_str(), s.loaded(OUTSIDE_EVADE)), ("off", "off", false), "{s:?}");
        assert_eq!(s.groups, base().groups, "no group added");
        for (exec, attr, e, h) in [(Told, Off, "told", "off"), (Refused, Off, "refused", "off"), (Off, Told, "off", "told"), (Refused, Told, "refused", "told")] {
            let s = said(exec, attr, &[]);
            assert_eq!((s.exec_by_fd.as_str(), s.hidden_attributes.as_str(), s.loaded(OUTSIDE_EVADE), s.loaded(OUTSIDE_CORE)), (e, h, true, true), "{s:?}");
            assert_eq!(s.groups.iter().filter(|g| *g == OUTSIDE_EVADE).count(), 1, "one group for both programs: {s:?}");
            let s = said(exec, attr, &[Group::Evade]);
            assert_eq!((s.exec_by_fd.as_str(), s.hidden_attributes.as_str(), s.loaded(OUTSIDE_EVADE)), (e, h, false), "asked for and failed: said, not named: {s:?}");
            let s = said(exec, attr, &[Group::Guard, Group::Places]);
            assert!(s.loaded(OUTSIDE_EVADE), "another group's failure is no concern: {s:?}");
        }
        assert_eq!((base().exec_by_fd.as_str(), base().hidden_attributes.as_str()), ("", ""), "an older daemon's fields are empty");
        let mut s = base();
        guard_status(&mut s, Told, Told, &[]);
        reach_status(&mut s, Told, Told, &[]);
        assert_eq!((s.exec_by_fd.as_str(), s.hidden_attributes.as_str(), s.loaded(OUTSIDE_EVADE)), ("", "", false), "the other programs' settings are not its");
    }

    /// `--trace-programs` in the status: its field from its setting, the files'
    /// group named for it only where it is on, did not fail and is not named
    /// already by `--guard-files`, never twice; no other field touched.
    #[test]
    fn the_status_says_the_trace_programs_by_their_own_setting_and_names_the_files_group_once() {
        use ::control::protocol::{OUTSIDE_CORE, OUTSIDE_GUARD};
        use policy::footholds::Setting::{Off, Refused, Told};
        let base = || outside_status(Ok((&[], true)), BusVerdict::Told, None, false);
        let said = |trace, named: bool, failed: &[Group]| {
            let mut s = base();
            trace_status(&mut s, trace, named, failed);
            s
        };
        let s = said(Off, false, &[]);
        assert_eq!((s.trace_programs.as_str(), s.loaded(OUTSIDE_GUARD)), ("off", false), "{s:?}");
        assert_eq!(s.groups, base().groups, "no group added");
        for (trace, word) in [(Told, "told"), (Refused, "refused")] {
            let s = said(trace, false, &[]);
            assert_eq!((s.trace_programs.as_str(), s.loaded(OUTSIDE_GUARD), s.loaded(OUTSIDE_CORE)), (word, true, true), "{s:?}");
            let s = said(trace, true, &[]);
            assert_eq!(s.groups, base().groups, "named already by the files' setting, not twice: {s:?}");
            let s = said(trace, false, &[Group::Guard]);
            assert_eq!((s.trace_programs.as_str(), s.loaded(OUTSIDE_GUARD)), (word, false), "asked for and failed: said, not named: {s:?}");
        }
        assert_eq!(base().trace_programs, "", "an older daemon's field is empty");
        let mut s = base();
        guard_status(&mut s, Off, Off, &[]);
        assert_eq!(s.trace_programs, "", "the files' settings are not its");
    }
}
