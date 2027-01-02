//! Everything that touches Endpoint Security: the main client, which
//! tracks lineage and enforces the credential boundary, and the
//! self-protection client (`tamper`). macOS only, run as root.
//!
//! The tests at the bottom never create a client, so they are safe on any
//! Mac.

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, OsStr, OsString};
use std::fs;
use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::os::unix::fs::MetadataExt;
use std::cell::Cell;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle, ScopedJoinHandle};
use std::time::{Duration, Instant, SystemTime};

use endpoint_sec::sys::{
    NewClientError, es_action_type_t, es_auth_result_t, es_event_type_t, es_mute_path_type_t,
};
use endpoint_sec::{
    AuditToken, Client, Event, EventClone, EventCreate, EventCreateDestinationFile, EventExec, EventFork, EventOpen,
    EventRenameDestinationFile, EventUipcConnect, File, Message, Process,
};
use lineage::{Exec, Tracker};
use model::{AgentTag, Answer, EventKind, Mode, ProcessInfo, Verdict};
use policy::grant::{self, FileKey};

use crate::cli::{self, Config, ExecEvents};
use crate::edges;
use crate::feed::Feed;
use crate::forward;
use control::guards::{self, GuardState};
use crate::helper::{self, Helper};
use crate::history;
use crate::layers;
use crate::mutes;
use crate::watchdog::{self, Ticket, Watch, Watchdog};
use crate::worker::{self, Intake, Turned};
// `serve` below is the Endpoint Security client's own loop; the control
// socket's module goes by another name here.
use crate::serve as socket;
use crate::shadow;

// The self-protection client: a child of this module, so it shares the
// context and helpers below.
#[path = "tamper.rs"]
mod tamper;
// Another process's memory or control taken from a session (R-033).
#[path = "reach.rs"]
mod reach;
// The processes already running at start, read into the tracker.
#[path = "seed.rs"]
mod seed;
// Which volumes are local, so no filesystem call is made on one that is not.
#[path = "volumes.rs"]
mod volumes;
// The mounted copies of files, whose reads are judged as the live files'.
#[path = "copies.rs"]
mod copies;
// R-036: a session's access to a removable or shared volume.
#[path = "volume.rs"]
mod others;
// R-013's installed applications.
#[path = "bundles.rs"]
mod bundles;
use crate::record::{self, LogLevel, Outcome, Seen, SeenConnect, SeenMove, SeenOpen, Stamp};

/// Queueing-delay buckets for AUTH messages: under 100 µs, 1 ms, 10 ms,
/// 100 ms, 1 s, and 1 s or more.
const QUEUE_BUCKETS_US: [u64; 5] = [100, 1_000, 10_000, 100_000, 1_000_000];

/// How a message's time is spent, and what the fail-closed path did. The
/// main client's worker takes one message at a time; atomics only because
/// it is shared.
struct Timing {
    auth: AtomicU64,
    max_queue_us: AtomicU64,
    min_slack_us: AtomicU64,
    min_window_us: AtomicU64,
    max_window_us: AtomicU64,
    queue_buckets: [AtomicU64; 6],
    /// AUTH messages answered by the fail-closed path, and how many of
    /// those were denials.
    fast: AtomicU64,
    fast_denied: AtomicU64,
    /// Late writes let through, by the fail-closed path or the watchdog,
    /// only because their requester was shown to be outside every session, at
    /// a place refused late to all but such a one.
    fast_let: AtomicU64,
    /// AUTH messages whose deadline had passed when the worker took them.
    late: AtomicU64,
    /// Messages Endpoint Security never delivered, from gaps in the
    /// per-client global sequence number.
    last_global: AtomicU64,
    missed: AtomicU64,
    /// Deadline windows, least and most, for AUTH_OPEN, AUTH_EXEC and the
    /// rest, in µs.
    windows: [(AtomicU64, AtomicU64); 3],
    /// Never take the fail-closed path (a test-only flag).
    off: bool,
    /// Binds read and noted for places, the µs that took the worker in all, and
    /// the most one took.
    binds: AtomicU64,
    bind_us: AtomicU64,
    max_bind_us: AtomicU64,
    /// Listings for the keys' agent at a session's connect, the µs they took
    /// the worker in all, and the most one took.
    keys_lists: AtomicU64,
    keys_list_us: AtomicU64,
    max_keys_list_us: AtomicU64,
    /// setattrlist calls the main client answered in the handler, setting no
    /// creation date, and those that set one, judged by the worker.
    at_intake: AtomicU64,
    dated: AtomicU64,
}

impl Timing {
    fn new() -> Timing {
        Timing {
            windows: std::array::from_fn(|_| (AtomicU64::new(u64::MAX), AtomicU64::new(0))),
            off: false,
            auth: AtomicU64::new(0),
            max_queue_us: AtomicU64::new(0),
            min_slack_us: AtomicU64::new(u64::MAX),
            min_window_us: AtomicU64::new(u64::MAX),
            max_window_us: AtomicU64::new(0),
            queue_buckets: Default::default(),
            fast: AtomicU64::new(0),
            fast_denied: AtomicU64::new(0),
            fast_let: AtomicU64::new(0),
            late: AtomicU64::new(0),
            last_global: AtomicU64::new(0),
            missed: AtomicU64::new(0),
            binds: AtomicU64::new(0),
            bind_us: AtomicU64::new(0),
            max_bind_us: AtomicU64::new(0),
            keys_lists: AtomicU64::new(0),
            keys_list_us: AtomicU64::new(0),
            max_keys_list_us: AtomicU64::new(0),
            at_intake: AtomicU64::new(0),
            dated: AtomicU64::new(0),
        }
    }

    /// A bind read and noted for places took `us`.
    fn bound(&self, us: u64) {
        self.binds.fetch_add(1, Ordering::Relaxed);
        self.bind_us.fetch_add(us, Ordering::Relaxed);
        self.max_bind_us.fetch_max(us, Ordering::Relaxed);
    }

    /// A listing for the keys' agent took `us`.
    fn keys_listed(&self, us: u64) {
        self.keys_lists.fetch_add(1, Ordering::Relaxed);
        self.keys_list_us.fetch_add(us, Ordering::Relaxed);
        self.max_keys_list_us.fetch_max(us, Ordering::Relaxed);
    }

    fn summary(&self) -> String {
        let r = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let b: Vec<String> = self.queue_buckets.iter().map(|x| r(x).to_string()).collect();
        let min_slack = r(&self.min_slack_us);
        let w: Vec<String> = ["open", "exec", "other"]
            .iter()
            .zip(&self.windows)
            .filter(|(_, (lo, _))| r(lo) != u64::MAX)
            .map(|(name, (lo, hi))| format!("{name} {} to {} ms", r(lo) / 1000, r(hi) / 1000))
            .collect();
        let keys = match r(&self.keys_lists) {
            0 => "; 0 listings for the keys' agent".to_owned(),
            n => format!("; {n} listings for the keys' agent, {} µs in all, at most {} µs", r(&self.keys_list_us), r(&self.max_keys_list_us)),
        };
        format!(
            "{} AUTH messages; queueing delay max {} µs, by bucket (<100 µs, <1 ms, <10 ms, <100 ms, <1 s, more) {}; \
             least slack left {}; deadline window {} to {} ms ({}); {} arrived past their deadline; \
             fail-closed answers {} ({} denied){}; {} late writes let through outside a known session; messages missed by sequence {}; \
             {} setattrlist calls answered in the handler, \
             {} with a creation date judged; {} binds read for places, {} µs in all, at most {} µs{}",
            r(&self.auth),
            r(&self.max_queue_us),
            b.join("/"),
            if min_slack == u64::MAX { "n/a".to_owned() } else { format!("{} ms", min_slack / 1000) },
            r(&self.min_window_us).min(r(&self.max_window_us)) / 1000,
            r(&self.max_window_us) / 1000,
            w.join(", "),
            r(&self.late),
            r(&self.fast),
            r(&self.fast_denied),
            if self.off { ", the fail-closed path switched off by a test-only flag" } else { "" },
            r(&self.fast_let),
            r(&self.missed),
            r(&self.at_intake),
            r(&self.dated),
            r(&self.binds),
            r(&self.bind_us),
            r(&self.max_bind_us),
            keys,
        )
    }
}

/// The bucket a queueing delay falls in.
fn queue_bucket(queue_us: u64) -> usize {
    QUEUE_BUCKETS_US.iter().position(|&limit| queue_us < limit).unwrap_or(QUEUE_BUCKETS_US.len())
}

/// How long a message may have queued before `guardd` counts itself behind.
/// Measured floods queued for under half a second, and the shortest
/// deadline window seen was 3.5 s.
const BEHIND: Duration = Duration::from_secs(1);

/// Whether a message is late enough for the fail-closed path: it queued for
/// longer than `BEHIND`, or has less than a quarter of its own window left.
/// The first test matters because windows differ by event: a message with a
/// long window must not be decided slowly while one with a short window
/// waits behind it. A late message is answered from its path and inode
/// alone, without lineage, logging or anything that could make it later.
fn is_late(queued: Duration, slack: Duration, window: Duration) -> bool {
    queued >= BEHIND || slack < window / 4
}

/// How many of an interpreter's arguments are read for the script it runs:
/// as many as a record keeps, more than the options seen before a script in
/// practice, and within a record's total size ([`script_args_of`]).
const SCRIPT_ARGS: usize = record::MAX_ARGS;

/// How many entries a folder scan may visit, so a rename of a large folder
/// cannot hold an answer up for long.
const SCAN_BUDGET: usize = 5_000;
/// How many entries the start-up scan of every home may visit.
const START_SCAN_BUDGET: usize = 20_000;
/// How long the start-up scan of every home may take, as the seed may
/// (`seed::BUDGET`). It runs on a thread of its own, so one read a stalled
/// volume holds holds only that thread, and `guardd` goes on to create its
/// clients and enforce once this has passed, however far the scan got. A
/// scan of the test VMs' homes takes well under a second.
const START_SCAN_TIME: Duration = Duration::from_secs(5);
/// The share of [`START_SCAN_TIME`] the listing of SSH agents takes first,
/// before any folder a session can fill is looked at, so that nothing a
/// session leaves in a temporary folder can use up the time before the
/// agents are listed, and no listing of many agents can use up the homes'.
const START_AGENTS_TIME: Duration = Duration::from_secs(1);
/// How many SSH agents' sockets the start-up listing may note, all owners
/// together: each is kept for as long as `guardd` runs. Each takes one
/// of the scan's entries too.
const START_AGENT_SOCKETS: usize = policy::MAX_AGENT_SOCKETS;
/// How many sockets one SSH agent's process may have noted at start. An SSH
/// agent listens on one; anything taken for one may listen on many.
const AGENT_SOCKETS_PER_PROCESS: usize = 4;
/// How many `ssh-*` and `com.apple.launchd.*` folders in each temporary
/// folder the start-up scan takes as places, and how many of its entries it
/// looks through for them. A session may make any number there; the
/// sockets in them are known by their paths anyway.
const START_TEMP_FOLDERS: usize = 64;
const START_TEMP_ENTRIES: usize = 4096;
/// How many of the start-up scan's entries those folders may take, all
/// together, so that a session's files in one cannot spend the entries the
/// homes need. Each holds one socket, so a real Mac's take a few each.
const START_TEMP_SCAN_ENTRIES: usize = 1024;
/// How long a folder scan may run inside a handler, however slow the disk.
const SCAN_TIME: Duration = Duration::from_secs(1);
/// How long before a message's deadline a scan inside its handler stops.
const SCAN_MARGIN: Duration = Duration::from_millis(500);

/// What a folder scan may still do: visit a number of entries and, inside a
/// handler, run until a time, so that the reply is never late. A scan that
/// runs out is `cut_short`: protected files it did not reach are not known
/// by inode, so under a folder's new name an agent's read of one is not
/// recognised.
struct Scan {
    entries: usize,
    stop_at: Option<Instant>,
    cut_short: bool,
    /// The start-up scan of a home sets its owner, so that a symbolic link
    /// there to a regular file of the owner's is noted by its target too
    /// ([`link_target`]). Every other scan leaves links unfollowed.
    links_of: Option<u32>,
    /// The mount points of volumes that are not local (`volumes`): the scan
    /// never steps onto one, and is cut short where it would have.
    elsewhere: Vec<String>,
    /// The start-up scan's own share for listing SSH agents: until when,
    /// within `stop_at` ([`START_AGENTS_TIME`]), and how many of their
    /// sockets it may still note ([`START_AGENT_SOCKETS`]).
    agents_until: Option<Instant>,
    agent_sockets: usize,
    /// How many of `entries` the temporary folders' places may still take
    /// ([`START_TEMP_SCAN_ENTRIES`]).
    temp_entries: usize,
}

impl Scan {
    fn new(entries: usize, stop_at: Option<Instant>) -> Scan {
        Scan {
            entries,
            stop_at,
            cut_short: false,
            links_of: None,
            elsewhere: Vec::new(),
            agents_until: None,
            agent_sockets: START_AGENT_SOCKETS,
            temp_entries: START_TEMP_SCAN_ENTRIES,
        }
    }

    /// Whether `path` is on a volume that is not local, by its name: not
    /// looked at, and the scan is cut short.
    fn skips(&mut self, path: &Path) -> bool {
        let skip = !self.elsewhere.is_empty() && volumes::under(&self.elsewhere, &path.to_string_lossy());
        self.cut_short |= skip;
        skip
    }

    /// Take one entry; false, and cut short, once the budget is spent.
    fn take(&mut self) -> bool {
        if self.entries == 0 || self.stop_at.is_some_and(|t| Instant::now() >= t) {
            self.cut_short = true;
            return false;
        }
        self.entries -= 1;
        true
    }
}

/// When a scan inside an AUTH handler must stop: `SCAN_TIME` after the
/// handler began, and never later than `SCAN_MARGIN` before the message's
/// deadline.
fn scan_stop(msg: &Message, entry: Instant) -> Instant {
    let cap = entry + SCAN_TIME;
    match msg.deadline() {
        Ok(deadline) => cap.min(deadline.checked_sub(SCAN_MARGIN).unwrap_or(entry)),
        Err(_) => cap,
    }
}

/// The flags answer to an AUTH_OPEN: every requested flag, or none. A
/// partial answer could let a read through while refusing a write, and the
/// boundary is about reads.
const OPEN_ALLOW: u32 = u32::MAX;
const OPEN_DENY: u32 = 0;

/// Human lines queued for stdout before new ones are dropped. A separate
/// thread prints them, so a slow terminal never holds up the worker.
const LINE_QUEUE: usize = 4096;

/// The most signals that wait for the main client's worker at once. A session
/// sends them in a loop at little cost, and the queue they wait in carries
/// every fork, exec and open too.
const SIGNALS_WAITING: usize = 256;

/// What the handlers, the workers and the watchdog share.
struct Ctx {
    /// The programs sessions ran, where their connections are read.
    ran: Option<Arc<Mutex<crate::connections::Ran>>>,
    mode: Mode,
    run: String,
    /// Shared with the control socket, which reads a caller's session here.
    tracker: Arc<Mutex<Tracker>>,
    writer: crate::shadow::LogWriter,
    /// What the decision log keeps (`record::LogLevel`).
    log_level: LogLevel,
    /// The next written record's number: only records written are numbered.
    seq: AtomicU64,
    /// Records the log level did not keep.
    not_logged: AtomicU64,
    /// Which sessions the records written belong to, for a request that a
    /// session be paused to cite (`control::hold::Seen`).
    seen: Arc<Mutex<control::hold::Seen>>,
    lines: SyncSender<String>,
    lines_dropped: AtomicU64,
    respond_errors: AtomicU64,
    /// guardd's own pid, which both clients mute, so no handler ever waits
    /// on guardd's own file access.
    own_pid: u32,
    /// Consumers allowed their own credential from agent sessions.
    consumers: Vec<policy::Consumer>,
    /// Protected files known by inode, so another name for one is still
    /// recognised.
    index: Arc<Mutex<policy::Index>>,
    /// The blocks made, for the control socket. Fed after each reply, from
    /// the record logged.
    feed: Arc<Mutex<Feed>>,
    /// Where each account was signed in to from.
    login_places: Mutex<policy::remote::Places>,
    /// The developer's exceptions and pause, kept in step with the guards
    /// file by its own thread (`guards::spawn`). Empty without `--guards`,
    /// and whenever the file is missing or refused.
    guards: Arc<Mutex<GuardState>>,
    /// Each that came into force or stopped being in force, not recorded yet.
    guard_changes: guards::Changes,
    /// AUTH timing and the fail-closed path.
    timing: Timing,
    /// Test only: opens under this prefix wait this long before their
    /// decision, to make guardd fall behind on purpose.
    slow_open: Option<(String, Duration)>,
    /// A daemon prints no line per event (`Config::quiet`).
    quiet: bool,
    /// Which exec event is decided and logged. With AUTH_EXEC, NOTIFY_EXEC
    /// is subscribed too, only to commit each exec to lineage.
    exec_events: ExecEvents,
    /// Whether self-protection runs, and if not why; the control socket
    /// reports it.
    self_protection: Arc<Mutex<(bool, String)>>,
    /// The boundary's layers beyond credentials (`Layers`).
    layers: Layers,
    /// The main client's worker's helpers, which make every filesystem call
    /// it makes on a path a session can choose or influence, so that none
    /// can hold the worker (`helper`).
    helper: Helper,
    /// The helpers of applications that run as root, by name.
    root_helpers: Arc<crate::root_helpers::Installed>,
    /// Which volumes are local, kept in step with mounts (`volumes`).
    volumes: Mutex<volumes::Volumes>,
    /// The mounted copies of files, kept in step with mounts (`copies`).
    copies: copies::Copies,
    /// The files dotfile links lead to, by path, as the start-up scan found
    /// them (`Targets`). Never changed after start, so the watchdog reads
    /// it with no lock.
    targets: Targets,
    /// R-016's look at sockets not shaped like a multiplexer's (`Sockets`).
    sockets: Mutex<Sockets>,
    /// A session's own noticing. Root-only; nothing a session can see
    /// reads it.
    noticed: Arc<Mutex<policy::canary::Noticed>>,
    /// What was read of the environments of images lineage never recorded, by
    /// pid and pidversion: true if started with a loading `DYLD_` variable.
    unrecorded: Mutex<HashMap<(u32, u32), bool>>,
    /// Answers any AUTH message its worker holds past its share of the
    /// deadline (`watchdog`); one lane per client.
    watchdog: Watchdog<Pending>,
    /// Each client's queue from its handler to its worker, by lane.
    intakes: [Intake<Job>; 2],
    /// The main client's signals waiting, and those let go past
    /// [`SIGNALS_WAITING`].
    signals: worker::Share,
    /// Messages a handler answered or let go itself because its queue was
    /// full (`turn_away`): AUTH messages answered from the fail-closed path,
    /// of those refused, and NOTIFY messages not processed.
    turned_auth: AtomicU64,
    turned_refused: AtomicU64,
    turned_notify: AtomicU64,
    /// Why a client is gone, once a reply says Endpoint Security no longer
    /// answers it; `serve` then stops, so launchd starts guardd again.
    gone: Mutex<Option<String>>,
    /// The foothold switches (`cli::Footholds`): how a decision in a
    /// session of a kind they turn on is shaped, told or refused
    /// (`policy::footholds`). Each off where the configuration leaves it
    /// out; with every one off no such session exists and no decision
    /// changes.
    footholds: policy::footholds::Switches,
    /// Guard's SSH agent proxy on macOS (`agent_answer`): the accounts
    /// behind it, each one's proxy socket once its proxy has named it, and
    /// the peers answered bound, for their refusals' records. The answer
    /// socket's threads end once `agent_stop` is set, and so does the
    /// network layer's telling thread (`net_tell_serve`).
    agent_proxies: Mutex<crate::agent_answer::Proxies>,
    agent_asked: Mutex<crate::agent_answer::Asked>,
    /// The host keys sessions have signed in to (R-039).
    agent_hosts: Mutex<control::signed_hosts::Store>,
    agent_stop: AtomicBool,
    /// How far the daemon has got: whether the clients are subscribed and the
    /// tracker seeded, which a handover waits for, and whether it has begun to
    /// stop, after which it takes no order and no answer to a handover.
    progress: Arc<crate::shadow::Progress>,
    /// The clients that mute the other slot's daemon at a handover.
    peer_mutes: crate::shadow::PeerMutes<RawClient>,
    /// `guard-broker`'s own answer socket (`broker_answer`): unlike the SSH
    /// agent proxy's, this question holds no state across connections at all,
    /// so only its own stop flag is needed here, set at the same point
    /// `agent_stop` is.
    broker_stop: AtomicBool,
    /// `guard-broker`'s own configured expected cdhash
    /// (`cli::Config::broker_cdhash`), read once at start-up; `None`
    /// leaves `BrokerFacts::expected_cdhash` at its all-zero
    /// placeholder, refusing every asker.
    broker_cdhash: Option<[u8; 20]>,
    /// Guard's own `guard`'s configured cdhash (`cli::Config::guard_cdhash`),
    /// which with `broker_cdhash` names who may read and move the broker
    /// store (`tamper::keepers`).
    guard_cdhash: Option<[u8; 20]>,
    /// Where the keys' agent's sockets are kept across a restart, beside the
    /// decision log; None without Guard's SSH agent.
    keys_record: Option<std::path::PathBuf>,
    /// The decoys' known readers and notification limits (R-030,
    /// `canaries`); the decoys themselves are in `index`.
    canaries: Arc<Mutex<crate::canaries::State>>,
    /// The main client, once made, so that self-protection can mute on it a
    /// process let suspend `guardd` (`tamper::quiet`). Used only by the
    /// workers, which stop before the client is deleted.
    main_client: std::sync::OnceLock<RawClient>,
    /// The probing tripwire, charged by each session's record as it is
    /// told (`trip`).
    tripwire: Arc<Mutex<control::tripwire::Trips>>,
    /// The processes of the sessions it holds paused, whose `SIGCONT` the
    /// signals client refuses.
    held_procs: Arc<crate::tripwire::HeldProcs>,
    /// How far the main client's worker has got, for the network service's
    /// catch-up ([`Applied`]).
    applied: Arc<Applied>,
    /// When the main client last lost a message ([`Losses`]).
    losses: Arc<Losses>,
    /// The main lane's messages in the order its handler took them
    /// ([`MainOrder`]).
    order: MainOrder,
    /// The forks and execs the main client's handler has queued, by the
    /// process each made, which the late judge reads for a caller lineage has
    /// not yet recorded (`edges`). Made once, with the context.
    edges: edges::Edges,
    /// R-033's settings and what it let through unjudged (`reach`).
    reach: reach::State,
}

/// The main lane's messages numbered as its handler takes them, and how
/// many from the first its worker has finished in order, so that the late
/// path knows when lineage holds every message before one.
#[derive(Default)]
struct MainOrder {
    queued: AtomicU64,
    finished: AtomicU64,
}

impl MainOrder {
    /// The next message's number.
    fn take(&self) -> u64 {
        self.queued.fetch_add(1, Ordering::Relaxed)
    }

    /// The worker has finished the message numbered `seq`.
    fn done(&self, seq: u64) {
        self.finished.fetch_max(seq + 1, Ordering::Release);
    }

    /// Whether lineage holds every message taken before the one numbered
    /// `seq`, the worker having finished them all in order: true for the
    /// message the worker is on, false for one the watchdog answers while
    /// those before it wait, and for each one after a message turned away
    /// until the worker passes it.
    fn current(&self, seq: u64) -> bool {
        self.finished.load(Ordering::Acquire) >= seq
    }

    /// How many messages from the first the worker has finished, in order:
    /// every message numbered below it has changed lineage, and the one it
    /// is on may have too.
    fn floor(&self) -> u64 {
        self.finished.load(Ordering::Acquire)
    }
}

/// The time Endpoint Security made the latest message the main client's
/// worker has finished, so every message made before it is finished too,
/// since the worker takes them in the order they came.
#[derive(Default)]
struct Applied(Mutex<Option<Instant>>);

impl Applied {
    fn note(&self, made: Instant) {
        let mut at = lock(&self.0);
        if at.is_none_or(|a| made > a) {
            *at = Some(made);
        }
    }

    /// Whether a message made after `t` has been finished.
    fn past(&self, t: Instant) -> bool {
        lock(&self.0).is_some_and(|a| a > t)
    }
}

/// The record of the keys' agent's sockets, by its name beside the decision
/// log (`crate::keys_record`).
const KEYS_RECORD: &str = "ssh-keys-sockets.jsonl";

impl Ctx {
    /// The queued forks and execs, with how many messages the worker has
    /// finished, read now. A count read before lineage is held may be behind
    /// what lineage holds, never ahead: an entry is then read again for a
    /// process lineage already has, which is asked of lineage first.
    fn edge_view(&self) -> edges::View<'_> {
        edges::View::new(&self.edges, self.order.floor())
    }

    /// A decision for a process in `agent`'s session, as the foothold
    /// switches have it (`policy::footholds::Switches::shape`), and whether
    /// it refused before: [`judged`], by this run's switches.
    fn judged(&self, d: policy::Decision, agent: Option<&AgentTag>) -> (policy::Decision, bool) {
        judged(&self.footholds, d, agent)
    }
}

/// A decision for a process in `agent`'s session as the foothold switches
/// shape it, and whether it refused before any switch let it through, which
/// is what the probing tripwire counts at every place that charges a record
/// (`trip`), so a told switch's would-be refusal is counted.
fn judged(switches: &policy::footholds::Switches, d: policy::Decision, agent: Option<&AgentTag>) -> (policy::Decision, bool) {
    let refused = d.would == Verdict::Deny;
    (switches.shape(d, agent), refused)
}

/// The lanes of the watchdog and the queues: the main client's, and
/// self-protection's.
const MAIN: usize = 0;
const SELF_PROTECTION: usize = 1;

/// A message the watchdog holds while its worker decides it: retained, so
/// it stays valid on the watchdog's thread, with the client to answer it on.
struct Pending {
    msg: Message,
    client: RawClient,
    lane: usize,
    /// Its number on the main lane ([`Ctx::queued`]).
    seq: u64,
}

/// A message on its way from its client's handler to its worker.
struct Job {
    msg: Message,
    client: RawClient,
    /// When the handler took it.
    entry: Instant,
    /// For an AUTH message, its watch.
    watch: Option<Armed>,
    /// Its number on the main lane ([`Ctx::queued`]).
    seq: u64,
    /// How many times the main client had lost a message when it came.
    misses: u64,
    /// A signal's place among those waiting ([`Ctx::signals`]).
    place: Option<worker::Place>,
}

/// An AUTH message's ticket, and where the watchdog holds it; the key's
/// time is when the watchdog answers it.
struct Armed {
    ticket: Arc<Ticket>,
    key: watchdog::Key,
}

/// A client's handle as Endpoint Security knows it. Endpoint Security lets
/// a retained message be answered from any thread, so the worker and the
/// watchdog may answer on it; the client is deleted only after both have
/// stopped (`serve`, `stop_threads`).
#[derive(Clone, Copy)]
struct RawClient(std::ptr::NonNull<endpoint_sec::sys::es_client_t>);

// SAFETY: the pointer is only ever passed to Endpoint Security's respond
// functions, which may be called from any thread, and never read here.
unsafe impl Send for RawClient {}
// SAFETY: as above; nothing is reached through a shared reference to it.
unsafe impl Sync for RawClient {}

/// `Client` holds its `es_client_t` pointer and a zero-sized lifetime
/// marker, and nothing else, which this checks: being exactly a pointer's
/// size, its bytes are the pointer's.
const _: () = assert!(size_of::<Client<'static>>() == size_of::<std::ptr::NonNull<endpoint_sec::sys::es_client_t>>());
/// `Message` is a transparent wrapper of its `es_message_t` pointer.
const _: () = assert!(size_of::<Message>() == size_of::<std::ptr::NonNull<endpoint_sec::sys::es_message_t>>());

fn raw_client(client: &Client<'_>) -> RawClient {
    // SAFETY: by the assertion above, a `Client` is its pointer's bytes and
    // no more, so reading a pointer from its address reads that pointer.
    RawClient(unsafe { std::ptr::read((client as *const Client<'_>).cast::<std::ptr::NonNull<endpoint_sec::sys::es_client_t>>()) })
}

fn raw_message(msg: &Message) -> *const endpoint_sec::sys::es_message_t {
    // SAFETY: `Message` is `repr(transparent)` over a non-null pointer to a
    // live, retained `es_message_t`, as the assertion above checks.
    unsafe { std::ptr::read((msg as *const Message).cast::<std::ptr::NonNull<endpoint_sec::sys::es_message_t>>()) }.as_ptr()
}

/// Who may answer the message a worker thread is on.
enum Answering {
    /// Anyone: a NOTIFY message, which takes no answer.
    Free,
    /// Whoever claims its ticket first, the worker or the watchdog.
    Ticket(Arc<Ticket>),
    /// The watchdog alone: the worker took it after its due time.
    Watchdog(Arc<Ticket>),
}

thread_local! {
    /// Who may answer the message this worker thread is on. Every answer
    /// claims it first, so a message the watchdog has answered is never
    /// answered again.
    static TICKET: std::cell::RefCell<Answering> = const { std::cell::RefCell::new(Answering::Free) };
    /// When the filesystem calls of the message this worker thread is on
    /// must all have answered by: `helper::MESSAGE_WAIT` after it took it.
    /// None between messages.
    static FS_UNTIL: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// The deadline for one filesystem call the worker makes now through its
/// helpers: `helper::CALL_WAIT` from now, and never past its message's
/// share ([`FS_UNTIL`]).
fn call_until() -> Instant {
    within_message(Instant::now() + helper::CALL_WAIT)
}

/// `until`, or the message's share if that comes first.
fn within_message(until: Instant) -> Instant {
    FS_UNTIL.with(|u| u.get().map_or(until, |share| until.min(share)))
}

/// Whether this worker may answer its message: unless the watchdog has
/// answered it, or is to.
fn claim() -> bool {
    TICKET.with(|t| match &*t.borrow() {
        Answering::Free => true,
        Answering::Ticket(t) => t.claim(),
        Answering::Watchdog(_) => false,
    })
}

/// The handler, for either client: for an AUTH message, a ticket and the
/// watchdog armed to answer it by its share of the deadline; then the
/// message, retained, handed to the client's worker in the order it came.
/// Nothing here decides, looks anything up or touches a file, and the only
/// lock is the watchdog lane's, which no one holds for longer than a map
/// insert or removal, so Endpoint Security never holds a message back
/// behind one being decided. A message the queue will not take is answered
/// or let go here (`turn_away`). A main-lane fork or exec the queue took is
/// published in the table of queued edges (`edges`), which takes atomics
/// alone, after the queue has it, so the table never holds an edge the worker
/// will not apply.
fn take(ctx: &Ctx, lane: usize, client: &Client<'_>, msg: Message) {
    let entry = Instant::now();
    if lane == MAIN
        && let Some(g) = msg.global_seq_num()
    {
        let prev = ctx.timing.last_global.swap(g, Ordering::Relaxed);
        if prev != 0 && g > prev + 1 {
            ctx.timing.missed.fetch_add(g - prev - 1, Ordering::Relaxed);
            ctx.losses.note(entry);
            ctx.copies.missed();
        }
    }
    let client = raw_client(client);
    // The main client's setattrlist that sets no creation date needs no lookup,
    // no order and no state, so it is answered here and never queued.
    // Self-protection's are its own.
    if lane == MAIN && msg.event_type() == es_event_type_t::ES_EVENT_TYPE_AUTH_SETATTRLIST {
        let commonattr = match msg.event() {
            Some(Event::AuthSetAttrlist(s)) => Some(s.attrlist().commonattr),
            _ => None,
        };
        if answered_at_intake(msg.event_type(), commonattr) {
            if let Err(e) = respond(client, &msg, false, Answer::Allow) {
                reply_failed(ctx, e, "a reply could not reach Endpoint Security");
            }
            ctx.timing.at_intake.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
    if lane == MAIN && passed_over(&msg, &ctx.root_helpers) {
        return;
    }
    // A signal let go changes nothing lineage keeps, so it is no loss.
    let place = if lane == MAIN && msg.event_type() == es_event_type_t::ES_EVENT_TYPE_NOTIFY_SIGNAL {
        let Some(place) = ctx.signals.take() else { return };
        Some(place)
    } else {
        None
    };
    let seq = if lane == MAIN { ctx.order.take() } else { 0 };
    let edge = if lane == MAIN { edge_of(&msg) } else { None };
    let watch = (msg.action_type() == es_action_type_t::ES_ACTION_TYPE_AUTH).then(|| {
        let ticket = Arc::new(Ticket::default());
        let due = watchdog::answer_by(entry, msg.deadline().ok());
        let key = ctx.watchdog.arm(lane, Watch { ticket: Arc::clone(&ticket), due, item: Pending { msg: msg.clone(), client, lane, seq } });
        Armed { ticket, key }
    });
    match ctx.intakes[lane].offer(Job { msg, client, entry, watch, seq, misses: ctx.copies.misses(), place }) {
        Ok(()) => {
            if let Some(edge) = edge {
                ctx.edges.publish(seq, ctx.order.floor(), edge);
            }
        }
        Err(turned) => turn_away(ctx, lane, turned),
    }
}

/// Whether `msg` is a connection to a service, a driver opened, an extended
/// attribute removed or a signal that no rule tells: every one on the Mac
/// comes, so these are never queued.
fn passed_over(msg: &Message, helpers: &crate::root_helpers::Installed) -> bool {
    if !matches!(
        msg.event_type(),
        es_event_type_t::ES_EVENT_TYPE_NOTIFY_XPC_CONNECT | es_event_type_t::ES_EVENT_TYPE_NOTIFY_IOKIT_OPEN | es_event_type_t::ES_EVENT_TYPE_NOTIFY_DELETEEXTATTR | es_event_type_t::ES_EVENT_TYPE_NOTIFY_SIGNAL
    ) {
        return false;
    }
    match msg.event() {
        Some(Event::NotifyXpcConnect(c)) => policy::outside::service(c.service_name().as_encoded_bytes(), |n| helpers.holds(n)).is_none(),
        Some(Event::NotifyIoKitOpen(o)) => policy::input::device(o.user_client_class().as_encoded_bytes()).is_none(),
        Some(Event::NotifyDeleteExtAttr(d)) => d.extattr() != policy::settings::DOWNLOAD_MARK,
        // One inside the sender's process group is a job ending itself.
        Some(Event::NotifySignal(s)) => !policy::reach::stops(s.sig()) || msg.process().group_id() == s.target().group_id(),
        _ => true,
    }
}

/// The fork or exec `msg` makes, as the table of queued edges keeps it, read
/// from the message alone: its tokens, with no lookup, no allocation and no
/// system call. An exec's is read for the request and for the notice alike,
/// since the worker treats a pending exec as known as it does a made one.
fn edge_of(msg: &Message) -> Option<edges::Edge> {
    if !matches!(msg.event_type(), es_event_type_t::ES_EVENT_TYPE_NOTIFY_FORK | es_event_type_t::ES_EVENT_TYPE_AUTH_EXEC | es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXEC) {
        return None;
    }
    let key = |t: &endpoint_sec::AuditToken| model_token(t).key;
    match msg.event()? {
        Event::NotifyFork(fork) => Some(edges::Edge::Fork { child: key(&fork.child().audit_token()), forker: key(&msg.process().audit_token()) }),
        Event::AuthExec(exec) | Event::NotifyExec(exec) => {
            let target = exec.target();
            Some(edges::Edge::Exec { image: key(&target.audit_token()), prior: key(&msg.process().audit_token()), parent: target.parent_audit_token().map(|t| key(&t)) })
        }
        _ => None,
    }
}

/// A message the queue would not take, because it is full or closed for
/// shutdown. An AUTH message is answered here and now from the fail-closed
/// path, waiting for no lock (`answer_late`), but for a read let through as
/// the daemon ends ([`read_let_at_end`]), and its retention dropped. A
/// NOTIFY message is let go and counted as missed, not queued: Endpoint
/// Security itself drops messages for a client that cannot keep up, as the
/// gaps in their sequence numbers show, so lineage already lives with
/// missed ones; NOTIFY messages hold no process waiting, so nothing slows
/// their coming, and a bound they could pass would be none; and the queue
/// is full only when the worker is stuck or far behind, when the stuck
/// limit soon restarts guardd and its seed rebuilds lineage from the
/// process table.
fn turn_away(ctx: &Ctx, lane: usize, turned: Turned<Job>) {
    let full = matches!(turned, Turned::Full(_));
    if full && lane == MAIN {
        ctx.losses.note(Instant::now());
        ctx.copies.missed();
    }
    let job = turned.into_inner();
    match job.watch {
        Some(w) => {
            if w.ticket.claim() {
                if let Some(Event::AuthOpen(o)) = job.msg.event()
                    && read_let_at_end(!full, lane, o.fflag(), &|| requester_in_session(ctx, &job.msg, Instant::now(), false))
                {
                    if let Err(e) = respond(job.client, &job.msg, true, Answer::Allow) {
                        reply_failed(ctx, e, "a reply could not reach Endpoint Security");
                    }
                    // The worker records such a read of a credential.
                    if late_kept(policy::protected(&record::lossy(o.file().path())), &|| false) {
                        ctx.writer.counts().let_through_late();
                    }
                    ctx.watchdog.withdraw(lane, w.key);
                    return;
                }
                let (refused, _) = answer_late(ctx, lane, job.client, &job.msg, Instant::now(), "a reply could not reach Endpoint Security", false);
                if full {
                    ctx.turned_auth.fetch_add(1, Ordering::Relaxed);
                    ctx.turned_refused.fetch_add(u64::from(refused), Ordering::Relaxed);
                }
            }
            ctx.watchdog.withdraw(lane, w.key);
        }
        None if full => {
            ctx.turned_notify.fetch_add(1, Ordering::Relaxed);
        }
        None => {}
    }
}

/// Whether an open turned away is let through whatever it opens: a read, once
/// the main client's queue is `closed` as the daemon ends, by a requester
/// shown to be outside every session, whom this client's worker refuses no
/// read; the broker's store is the self-protection client's to refuse.
/// `placed` is [`requester_in_session`]'s answer.
fn read_let_at_end(closed: bool, lane: usize, fflag: i32, placed: &dyn Fn() -> Option<Option<bool>>) -> bool {
    closed && lane == MAIN && !policy::open_writes(fflag) && placed() == Some(Some(false))
}

/// A worker's hold on one message. While it lasts the watchdog knows the
/// worker is on it, and the worker's answers claim its ticket. Dropped,
/// panic or not, it withdraws the watch, but only once someone has
/// answered: a message no one has answered stays with the watchdog, which
/// answers it at its time.
struct Turn<'a> {
    ctx: &'a Ctx,
    lane: usize,
    watch: Option<Armed>,
}

impl<'a> Turn<'a> {
    /// The worker on `lane` took a message at `taken`. One taken after its
    /// due time is the watchdog's to answer: the worker only applies what it
    /// changes.
    fn begin(ctx: &'a Ctx, lane: usize, watch: Option<Armed>, taken: Instant) -> Turn<'a> {
        ctx.watchdog.begin(lane, taken);
        let answering = match &watch {
            None => Answering::Free,
            Some(w) if taken >= w.key.0 => Answering::Watchdog(Arc::clone(&w.ticket)),
            Some(w) => Answering::Ticket(Arc::clone(&w.ticket)),
        };
        TICKET.with(|t| *t.borrow_mut() = answering);
        FS_UNTIL.with(|u| u.set(Some(taken + helper::MESSAGE_WAIT)));
        Turn { ctx, lane, watch }
    }

    /// Whether the worker may answer this message at all.
    fn answerable(&self) -> bool {
        TICKET.with(|t| !matches!(&*t.borrow(), Answering::Watchdog(_)))
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        TICKET.with(|t| *t.borrow_mut() = Answering::Free);
        FS_UNTIL.with(|u| u.set(None));
        if let Some(w) = &self.watch
            && w.ticket.claimed()
        {
            self.ctx.watchdog.withdraw(self.lane, w.key);
        }
        self.ctx.watchdog.end(self.lane);
    }
}

/// Note that a reply failed because Endpoint Security no longer answers the
/// client.
fn note_gone(ctx: &Ctx, why: &str) {
    lock(&ctx.gone).get_or_insert_with(|| why.to_owned());
}

/// What the layers beyond the credential boundary need: which programs are
/// agents, so a script may not start one (R-012); whether execs that stop
/// Guard or the Mac are refused (R-008); each session's project, inside
/// which an agent may write its project's settings (R-013) and outside which
/// its changes are counted; those counts (R-014); the terminal
/// multiplexers sessions started themselves (R-016); and the sockets made
/// outside every session that no other rule names, whose place a session
/// may not take (R-018). Only processes in a session ever reach the first
/// four. What each session has been told of once, which the credential
/// boundary shares (`open_told`).
struct Layers {
    agent_roots: Vec<lineage::RootRule>,
    self_protects: bool,
    projects: Mutex<policy::persist::Projects>,
    /// The folders sessions made themselves, in which one may write what
    /// R-013 refuses it elsewhere.
    trees: Mutex<policy::persist::Trees>,
    bulk: Mutex<policy::bulk::Counter>,
    /// The different files each session changed there, at any pace (R-014).
    slow: Mutex<policy::bulk::Slow>,
    /// The changes of agents started in a home folder or above, told and
    /// never refused (R-014).
    wide: Mutex<policy::bulk::Wide>,
    /// Which folders were projects before those agents started, which a
    /// helper's look reads and adds to ([`own_project`]).
    own_projects: Arc<Mutex<policy::bulk::Verdicts>>,
    /// The project markers each counted session took away (R-014).
    markers_removed: Mutex<policy::bulk::Removed>,
    /// The files each session gave one new ending, its project's among them,
    /// told and never refused (R-014).
    renames: Mutex<policy::bulk::Renames>,
    servers: Mutex<policy::outside::Servers>,
    places: Mutex<policy::outside::Places>,
    /// The accounts sessions have run as, by effective user, so each is a
    /// person's whatever its number.
    accounts: Mutex<HashSet<u32>>,
    /// The places each agent session has been told of a write in: folders
    /// on the PATH and of installed code, and the owning agent's own
    /// skill, command, subagent and plugin places; and the SSH keys Apple's
    /// ssh has been refused in it.
    told: Mutex<policy::persist::Told>,
    /// What each account was told of, of what it is told once a week.
    told_weekly: Arc<Mutex<policy::often::Told>>,
    /// R-036's setting and the developer's own volumes.
    volumes: others::State,
    /// How R-042, a session becoming root, is set (`policy::elevate`).
    session_root: policy::footholds::Setting,
    /// How a session's putting a file named like Guard's command in a
    /// folder on the PATH is judged (R-038).
    path_lookalike: policy::footholds::Setting,
    /// What sessions run, where it is told (R-103).
    commands: Option<Mutex<crate::commands::State>>,
    /// Disguised names and programs, where they are told (R-045).
    disguise: Option<Mutex<crate::disguise::State>>,
    /// How a session's change to a record of what happened is judged (R-044).
    traces: policy::footholds::Setting,
    /// What sessions' programs were told to reach of the screen, the
    /// clipboard and the input devices (R-035), and the packet devices
    /// (R-102).
    reached: Mutex<crate::input::State>,
    /// What sessions were told to have asked for of saved passwords (R-020).
    saved: Mutex<crate::saved::State>,
    /// Where sessions were told to have removed a downloaded file's mark
    /// (R-037).
    unmarked: Mutex<crate::told_once::ToldOnce>,
}

impl Layers {
    fn new(config: &Config) -> Layers {
        Layers {
            agent_roots: config.roots.clone(),
            self_protects: config.self_protection,
            projects: Mutex::new(policy::persist::Projects::default()),
            trees: Mutex::default(),
            bulk: Mutex::default(),
            slow: Mutex::default(),
            wide: Mutex::default(),
            own_projects: Arc::default(),
            markers_removed: Mutex::new(policy::bulk::Removed::default()),
            renames: Mutex::default(),
            servers: Mutex::new(policy::outside::Servers::default()),
            places: Mutex::new(policy::outside::Places::default()),
            accounts: Mutex::new(HashSet::new()),
            told: Mutex::new(policy::persist::Told::default()),
            told_weekly: Arc::default(),
            volumes: others::State::new(config.volumes.clone()),
            session_root: config.session_root,
            path_lookalike: config.path_lookalike,
            commands: config.session_tools.then(Mutex::default),
            disguise: config.disguise.then(|| Mutex::new(crate::disguise::State::with_system_programs())),
            traces: config.traces,
            reached: Mutex::default(),
            saved: Mutex::default(),
            unmarked: Mutex::default(),
        }
    }
}

// The handler runs on an Endpoint Security queue thread, not the one that
// built Ctx, yet `Client::new` does not demand Sync. Check it here instead.
const _: fn() = || {
    fn sync<T: Sync>() {}
    sync::<Ctx>();
};

pub fn run(config: Config) -> ExitCode {
    // A shadow is not the one that enforces and tells, so its decisions go
    // beside the log until it takes over. active-slot, not only its flag,
    // says which a daemon in a slot is, so that two jobs started together
    // never both write the decision log, and a shadow launchd starts again
    // after it took over is the one that enforces. SIGUSR1 is the shadow's
    // order to promote, and is nothing to any other daemon in a slot, which
    // it would end. Without a launchd job for the other slot no daemon of it
    // can be the one that enforces, so a daemon that active-slot sends there
    // is the primary.
    let other_has_job = config.slot.is_some_and(|s| Path::new(&control::slot::plist(s.other())).exists());
    let (role, said) = crate::shadow::role(config.slot, config.shadow, config.primary, control::slot::active(), other_has_job);
    let shadow = role == crate::shadow::Role::Shadow;
    if let Some(words) = crate::shadow::set_order_signal(config.slot.is_some(), shadow, &crate::shadow::take_orders, &crate::shadow::ignore_orders) {
        model::stderr_line!("guardd: {words}");
    }
    if let Some(words) = said {
        model::stderr_line!("guardd: {words}.");
    }
    // The crate assumes macOS 10.15.0 until told otherwise, which changes
    // how it retains messages, so this precedes every other crate call.
    let (major, minor, patch) = match runtime_version() {
        Ok(v) => v,
        Err(e) => {
            model::stderr_line!("guardd: {e}");
            return ExitCode::from(1);
        }
    };
    endpoint_sec::version::set_runtime_version(major, minor, patch);

    // Block the shutdown signals before any thread exists, so every thread
    // created from here inherits the mask and only sigwait sees them.
    let signals = match block_shutdown_signals() {
        Ok(s) => s,
        Err(e) => {
            model::stderr_line!("guardd: cannot block SIGINT and SIGTERM: {e}");
            return ExitCode::from(1);
        }
    };

    let run_id = config
        .run
        .clone()
        .unwrap_or_else(|| cli::default_run_id(SystemTime::now()));
    let log_path = if shadow { crate::shadow::pending_log(&config.log, &run_id, config.slot.unwrap_or(model::Slot::A)) } else { config.log.clone() };
    let writer = match crate::shadow::open_log(&log_path, config.rotation) {
        Ok(w) => w,
        Err(e) => {
            model::stderr_line!("guardd: cannot open {}: {e}", log_path.display());
            return ExitCode::from(1);
        }
    };
    let writer = crate::shadow::LogWriter::new(writer);
    let log_counts = Arc::clone(writer.counts());
    if shadow {
        model::stderr_line!("guardd: a shadow in slot {}: no public socket is bound, and decisions go to the log beside the real one, until it takes over.", config.slot.map_or("?", |s| s.name()));
    }
    model::stderr_line!(
        "guardd: decision log {}, keeping {}.",
        log_path.display(),
        match config.log_level {
            LogLevel::Decisions => "decisions and each session's start",
            LogLevel::Sessions => "decisions and the programs agent sessions start",
            LogLevel::All => "every event",
        }
    );
    if let Some(slot) = config.slot {
        model::stderr_line!("guardd: running in slot {slot}.");
    }
    let (lines, printer) = match spawn_printer() {
        Ok(p) => p,
        Err(e) => {
            model::stderr_line!("guardd: cannot start the stdout thread: {e}");
            let _ = writer.finish();
            return ExitCode::from(1);
        }
    };
    let table = volumes::read();
    let volumes = volumes::Volumes::from_mounts(table.as_deref().map(volumes::mounts));
    let copies = copies::Copies::of(table.as_deref(), Default::default());
    copies.learn_live(copies::stat_live());
    copies::walk_homes(copies.homes_in());
    model::stderr_line!("{}", volumes_line(&volumes, &copies));
    model::stderr_line!("{}", others::line(&config.volumes, copies.count_others()));
    // Before any client exists, unless the scan runs past its time; guardd
    // mutes itself, so none of its reads raises an event either way.
    let mut index = policy::Index::default();
    let mut targets = Targets::default();
    if config.credential_boundary {
        let started = start_scan(START_SCAN_TIME, volumes.points_elsewhere(), home_places, scan_place);
        let line = started.apply(&mut index, &mut targets);
        index.pin_noted();
        model::stderr_line!("{line}");
    }
    let (fs_helper, helper_errors) = Helper::spawn(helper::HELPERS, "guardd-fs");
    for e in helper_errors {
        model::stderr_line!("guardd: cannot start a filesystem helper thread: {e}; with none, every check on a path a session chose takes its strict form.");
    }
    let index = Arc::new(Mutex::new(index));
    // The guards file is read on its own thread, never on the AUTH path. An
    // exception for a file noted at start as one no exception uncovers, an
    // SSH key above all, is held back from the guards in force
    // (`guards::hold_back`).
    let guard_state = Arc::new(Mutex::new(GuardState::default()));
    let noted = {
        let index = Arc::clone(&index);
        move |dev: u64, ino: u64| lock(&index).lookup(dev, ino).map(|(p, _)| p)
    };
    let reloader = match &config.guards {
        Some(path) => match guards::spawn(path.clone(), policy::Platform::MacOs, guards::current_boot(), Arc::clone(&guard_state), noted) {
            Ok(r) => Some(r),
            Err(e) => {
                model::stderr_line!("guardd: cannot start the guards thread: {e}");
                let _ = writer.finish();
                return ExitCode::from(1);
            }
        },
        None => None,
    };
    // The decoys Guard planted (R-030), from the register beside the guards
    // file, read on a thread of their own and joined to the index; a run
    // with no guards file, as a run by hand, watches none.
    let canary_state = Arc::new(Mutex::new(crate::canaries::State::default()));
    let canary_reloader = match &config.guards {
        Some(path) => match crate::canaries::spawn(crate::canaries::register_path(path), Arc::clone(&canary_state), Arc::clone(&index)) {
            Ok(r) => Some(r),
            Err(e) => {
                model::stderr_line!("guardd: cannot start the canaries thread: {e}; no decoy is watched");
                None
            }
        },
        None => None,
    };
    // The keys `IdentityFile` lines name outside `~/.ssh` (R-002), read on
    // a thread of their own and added to the index.
    let identity_state = Arc::new(Mutex::new(crate::identity_keys::State::default()));
    let identity_reloader = if config.credential_boundary {
        match crate::identity_keys::spawn(Arc::clone(&index), Arc::clone(&identity_state)) {
            Ok(r) => Some(r),
            Err(e) => {
                model::stderr_line!("guardd: cannot start the identity keys thread: {e}; keys IdentityFile lines name outside ~/.ssh are not known");
                None
            }
        }
    } else {
        None
    };
    // Decides only when to run `guard canaries reconcile`, never what it does.
    // The same gate as the canaries thread itself: a run with no guards file,
    // as a run by hand, starts none.
    if let Some(s) = config.test_reconcile_interval_s {
        model::stderr_line!("guardd: WARNING, test-only flag: the canaries reconcile thread's own interval is {s}s, never the shipped default.");
    }
    let reconcile_interval = config.test_reconcile_interval_s.map_or(crate::reconcile::INTERVAL, std::time::Duration::from_secs);
    let reconcile_bin = config.guards.as_ref().and(std::env::current_exe().ok()).and_then(|exe| crate::reconcile::guard_path(&exe));
    // With every foothold switch off, lineage is given no handler, and its
    // tracker is the one `Tracker::new` makes. `with_cli_path` names
    // Guard's own CLI image, `guard` as installed, so the probing
    // tripwire's own exemption can tell a session root genuinely exec'd by
    // it from one laundered through a shell or a restart's own seed.
    let tracker = Arc::new(Mutex::new(Tracker::with_handlers(config.roots.clone(), config.footholds.handlers()).with_cli_path(control::paths::GUARD)));
    if config.footholds.switches.any() {
        model::stderr_line!("guardd: footholds as configured: {}.", config.footholds.describe());
    }
    let feed = Arc::new(Mutex::new(Feed::default()));
    let noticed = Arc::new(Mutex::new(policy::canary::Noticed::default()));
    // The probing tripwire: its blocks to the feed and its lines to the
    // error stream launchd keeps. It acts on nothing until the daemon that
    // enforces and tells begins it (`Holding`): it then keeps the sessions it
    // holds beside the decision log, holds again those held before, and holds
    // them each second on a thread that reads their resumes.
    let trip_record = crate::tripwire::kept_path(&config.log);
    let trips = {
        let into = Arc::clone(&feed);
        let offer: control::tripwire::Offer = Box::new(move |b| lock(&into).offer_block(b));
        let say: control::tripwire::Say = Box::new(|full, _plain, _canary| model::stderr_line!("guardd: {full}"));
        let inert = policy::tripwire::Limits { setting: policy::tripwire::Setting::Off, ..config.tripwire };
        let mut t = control::tripwire::Trips::new(inert, say, Some(offer), None);
        t.set_boot(crate::tripwire::boot_id());
        Arc::new(Mutex::new(t))
    };
    let held_procs = Arc::new(crate::tripwire::HeldProcs::default());
    // What the analyser may ask of guardd: the records it has written, which
    // a request must cite, and the pause its setting allows, off unless the
    // configuration says otherwise.
    let seen = Arc::new(Mutex::new(control::hold::Seen::default()));
    let analyser_intake = Arc::new(control::intake::Intake::with_setting(config.analyser.action.name(), config.analyser.detectors.clone()).counting_dropped_in(control::paths::FINDINGS, control::trust::read_trusted_tail).logging_at(config.log_level.name()).reading_detectors_in(control::paths::ANALYSE_CONFIG, control::trust::read_trusted));
    let analyser_hold = Arc::new(crate::analyser::Hold::new(
        config.analyser.clone(),
        run_id.clone(),
        config.mode == Mode::Observe,
        PathBuf::from(control::paths::FINDINGS),
        Arc::clone(&seen),
        Arc::clone(&tracker),
        Arc::clone(&held_procs),
        Arc::clone(&trips),
    ));
    if config.analyser.action != control::hold::Action::Off {
        model::stderr_line!("guardd: analyser: a request that a session be paused is {}, for {}, at most {} a day", config.analyser.action.name(), config.analyser.detectors.join(", "), config.analyser.per_day);
    }
    model::stderr_line!("guardd: tripwire: {}", config.tripwire.describe());
    let holding = Arc::new(crate::tripwire::Holding::new(
        Arc::clone(&trips),
        Arc::clone(&tracker),
        Arc::clone(&guard_state),
        Arc::clone(&held_procs),
        config.tripwire,
        trip_record.map(|p| (p, 0)),
    ));
    let self_protection = Arc::new(Mutex::new((false, "not started yet".to_owned())));
    // One inventory of what listens, for the control socket and, with the
    // exposed switch on, for the listing at an interval that marks the
    // listeners.
    let exposed = config.footholds.switches.exposed.on();
    let inventory = Arc::new(crate::listing::Inventory::new(lister(Arc::clone(&tracker), exposed)));
    // With the exposed switch on, what listens is listed before any client
    // subscribes, so that the seed marks those listeners as it rebuilds the
    // tree, and the listing does not lengthen the time in which the sessions
    // already running are unknown. No session is known yet, so the listing
    // names none; lineage marks only what it finds in no session, and a
    // listener that has executed or ended since is not found in the table.
    let first_listeners: Option<Vec<lineage::Listener>> = exposed.then(|| {
        let listing = control::listening::list(sockets::Whose::All, &|_: &sockets::Holder| None);
        if listing.is_none() {
            model::stderr_line!("guardd: the listing before the seed could not be made; listeners are marked from the next listing");
        }
        listing.as_ref().map(exposed_listeners).unwrap_or_default()
    });
    // What the network service tells and `guard coverage` reads of it.
    let net_counters = Arc::new(crate::net_tell::Counters::default());
    let ran: Arc<Mutex<crate::connections::Ran>> = Arc::default();
    // When the main client lost a message, which `guard status` says too.
    let losses = Arc::new(Losses::new());
    let (net_tell, net_told) = std::sync::mpsc::sync_channel(crate::net_tell::QUEUE);
    // How far the main client's worker has got: read by the control socket
    // and service and by guard-filter's channel, with `losses`, to place a
    // caller or a flow.
    let applied = Arc::new(Applied::default());
    // What only the daemon that enforces and tells does, begun in this order
    // and ended in the reverse: the canaries reconcile thread, the block
    // history and its forwarder, the tripwire's holding of sessions and its
    // record, and the network service. A shadow begins none, one that takes
    // over begins each, and one that gives up ends each.
    let reconcile = {
        let running: Arc<Mutex<Option<crate::reconcile::Reconciler>>> = Arc::default();
        let kept = Arc::clone(&running);
        crate::duties::Duty::new(
            "canaries reconcile",
            move || match reconcile_bin.clone() {
                Some(bin) => match crate::reconcile::spawn(reconcile_interval, bin) {
                    Ok(r) => {
                        *lock(&kept) = Some(r);
                        true
                    }
                    Err(e) => {
                        model::stderr_line!("guardd: cannot start the canaries reconcile thread: {e}; reconciling only when run by hand");
                        false
                    }
                },
                None => true,
            },
            move || {
                if let Some(r) = lock(&running).take() {
                    r.finish();
                }
            },
        )
    };
    let history = {
        let (path, forwarding, run) = (config.history.clone(), config.forward_blocks, run_id.clone());
        let (started, finished) = (Arc::clone(&feed), Arc::clone(&feed));
        let forwarder: Arc<Mutex<Option<forward::Forwarder>>> = Arc::default();
        let kept = Arc::clone(&forwarder);
        crate::duties::Duty::new(
            "block history",
            move || {
                if let Some(p) = &path {
                    *lock(&kept) = start_history(p, &mut lock(&started), forwarding, &run);
                }
                true
            },
            move || finish_history(&finished, lock(&forwarder).take()),
        )
    };
    let tripwire = {
        let (on, off) = (Arc::clone(&holding), holding);
        crate::duties::Duty::new(
            "tripwire",
            move || {
                on.start();
                true
            },
            move || {
                off.stop();
            },
        )
    };
    let mut only_one = vec![reconcile, history, tripwire];
    // guard-filter's own channel, independent of the control service and its
    // shared state: judging a flow needs only the tracker, shared with it
    // rather than a second one.
    if let Some(name) = config.network_service_name() {
        let (tracker, applied, losses, counters) = (Arc::clone(&tracker), Arc::clone(&applied), Arc::clone(&losses), Arc::clone(&net_counters));
        let (guards, trips, held, tell) = (Arc::clone(&guard_state), Arc::clone(&trips), Arc::clone(&held_procs), net_tell.clone());
        let (mode, run, switches, filter_cdhash) = (config.mode, run_id.clone(), network_switches(&config), config.network_filter_cdhash);
        let running: Arc<Mutex<Option<xpc::Listener>>> = Arc::default();
        let kept = Arc::clone(&running);
        let served = Arc::clone(&counters);
        only_one.push(crate::duties::Duty::new(
            "network service",
            move || {
                let net = NetShared { guards: Arc::clone(&guards), mode, run: run.clone(), trips: Arc::clone(&trips), held: Arc::clone(&held), tell: tell.clone(), counters: Arc::clone(&counters), switches, filter_cdhash, ran: Arc::default() };
                match start_network_service(&name, Arc::clone(&tracker), Arc::clone(&applied), Arc::clone(&losses), net) {
                    Some(l) => {
                        *lock(&kept) = Some(l);
                        true
                    }
                    None => false,
                }
            },
            move || {
                drop(lock(&running).take());
                served.service.store(false, Ordering::Relaxed);
            },
        ));
    }
    // The sessions' own sockets, read while no filter answers.
    if config.network.network != policy::net::Switch::Off {
        let running: Arc<Mutex<Option<Watching>>> = Arc::default();
        let kept = Arc::clone(&running);
        let ran = Arc::clone(&ran);
        let (tracker, counters, over) = (Arc::clone(&tracker), Arc::clone(&net_counters), Arc::clone(&net_counters));
        let (guards, trips, held, tell) = (Arc::clone(&guard_state), Arc::clone(&trips), Arc::clone(&held_procs), net_tell.clone());
        let (mode, run, switches) = (config.mode, run_id.clone(), network_switches(&config));
        only_one.push(crate::duties::Duty::new(
            "connection watch",
            move || {
                let shared = NetShared { guards: Arc::clone(&guards), mode, run: run.clone(), trips: Arc::clone(&trips), held: Arc::clone(&held), tell: tell.clone(), counters: Arc::clone(&counters), switches, filter_cdhash: None, ran: Arc::clone(&ran) };
                let (stop, names) = (Arc::new(AtomicBool::new(false)), Arc::new(crate::connections::Names::default()));
                // Never waited for: a look-up can outlast the resolver's own limit.
                let (over, looked) = (Arc::clone(&stop), Arc::clone(&names));
                let looker = thread::Builder::new().name("guardd-names".into()).spawn(move || {
                    while !over.load(Ordering::Relaxed) {
                        looked.look_up(Instant::now(), &crate::connections::resolve);
                        thread::sleep(crate::connections::EVERY);
                    }
                });
                if let Err(e) = looker {
                    model::stderr_line!("guardd: cannot start the thread that looks up the registries' addresses: {e}; connections to them are told");
                }
                let (over, tracker) = (Arc::clone(&stop), Arc::clone(&tracker));
                counters.watched.store(true, Ordering::Relaxed);
                let reading = WatchedNow(Arc::clone(&counters), Arc::clone(&stop));
                match thread::Builder::new().name("guardd-connections".into()).spawn(move || {
                    let _reading = reading;
                    watch_connections(&over, &tracker, &names, &shared, &|pid, turn, read| sockets::internet_of(pid, crate::connections::MOST_SOCKETS, turn, read), &mut KernelFeed::default());
                }) {
                    Ok(t) => {
                        *lock(&kept) = Some((stop, t));
                        true
                    }
                    Err(e) => {
                        stop.store(true, Ordering::Relaxed);
                        model::stderr_line!("guardd: cannot start the thread that reads sessions' connections: {e}; none is told");
                        false
                    }
                }
            },
            move || {
                over.watched.store(false, Ordering::Relaxed);
                if let Some((stop, t)) = lock(&running).take() {
                    stop.store(true, Ordering::Relaxed);
                    crate::tripwire::join_within(t, Duration::from_secs(2));
                }
            },
        ));
    }
    let duties = crate::duties::Duties::new(only_one);
    if !shadow {
        duties.start();
    }
    // The control socket, for `guard`, its notifier and the agent hooks, and
    // the control service, the same answers over XPC. Only a configuration
    // file names either, but for the test flag that serves the socket, so a
    // run by hand never takes the installed daemon's place unasked.
    // What R-033 lets through unjudged, kept for the status and shutdown.
    let let_through = Arc::new(socket::LetThrough::default());
    // How far the daemon has got and what part it plays in a handover, which
    // `guard status` reads.
    let progress = Arc::new(crate::shadow::Progress::default());
    let late = Late::default();
    let stance = Arc::new(crate::shadow::Stance::new(role, Arc::clone(&progress), Arc::clone(&late.retired), Arc::clone(&late.took_over), &crate::shadow::ORDERS));
    let shared = (config.control_socket.is_some() || config.control_service.is_some()).then(|| {
        Arc::new(socket::Shared {
            fixed: socket::Fixed {
                pid: std::process::id(),
                started_unix: SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
                run: run_id.clone(),
                mode: mode_name(config.mode).to_owned(),
                roots: config.roots.iter().map(cli::describe_root).collect(),
                consumers: config.consumers.iter().map(cli::describe_consumer).collect(),
                guards_path: config.guards.clone(),
                other_process: config.other_process.reported(config.credential_boundary),
                network: crate::net_tell::switches_reported(&config.network),
                session_root: config.session_root_reported(),
                path_lookalike: cli::path_lookalike_reported(config.path_lookalike, config.credential_boundary).to_owned(),
                session_tools: if config.session_tools { "told" } else { "off" }.to_owned(),
                disguise: if config.disguise { "told" } else { "off" }.to_owned(),
                traces: cli::path_lookalike_reported(config.traces, config.credential_boundary).to_owned(),
            },
            feed: Arc::clone(&feed),
            guards: Arc::clone(&guard_state),
            index: Arc::clone(&index),
            self_protection: Arc::clone(&self_protection),
            inventory: Arc::clone(&inventory),
            canaries: Arc::clone(&canary_state),
            identity: Arc::clone(&identity_state),
            tripwire: Arc::clone(&trips),
            noticed: Arc::clone(&noticed),
            network: Arc::clone(&net_counters),
            losses: Arc::clone(&losses),
            locate: control_locate(Arc::clone(&tracker), Arc::clone(&applied), Arc::clone(&losses)),
            let_through: Arc::clone(&let_through),
            log_counts: Arc::clone(&log_counts),
            phrases: Arc::new(control::phrase::Store::installed()),
            analyser: Arc::clone(&analyser_intake),
            hold: Some(Arc::clone(&analyser_hold)),
            stance: Arc::clone(&stance),
        })
    });
    if exposed {
        spawn_listing(Arc::clone(&inventory), config.footholds.listing_interval);
    }
    // Every socket's wait for its slot's lock ends by one deadline, before
    // either client subscribes.
    let slot_wait = Instant::now() + socket::SLOT_WAIT;
    let server = match (config.control_socket.as_ref().filter(|_| !shadow), &shared) {
        (Some(path), Some(shared)) => {
            match socket::listen_until(path, config.socket_slot(), socket::Reach::Anyone, slot_wait)
                .and_then(|l| socket::spawn(l, path.clone(), Arc::clone(shared), peer_token))
            {
                Ok(s) => {
                    model::stderr_line!("guardd: control socket {}", path.display());
                    Some(s)
                }
                // Enforcement does not depend on the socket, so guardd runs
                // on without it and says so.
                Err(e) => {
                    model::stderr_line!("guardd: no control socket at {}: {e}", path.display());
                    None
                }
            }
        }
        _ => None,
    };
    let service = match (config.service_name(), &shared) {
        (Some(name), Some(shared)) => start_service(&name, Arc::clone(shared), Arc::clone(&late.retired)),
        _ => None,
    };
    // The answer socket for Guard's SSH agent proxy, beside the control
    // socket, only where the configuration names accounts behind it.
    // Enforcement does not depend on it: a proxy that cannot reach guardd
    // judges every connection as a session's.
    let agent_accounts: Vec<(u32, Option<String>)> =
        config.ssh_agent.iter().flat_map(|a| a.accounts.iter().map(|b| (b.uid, b.upstream.clone()))).collect();
    let agent_listener = config.ssh_agent.as_ref().filter(|_| !shadow).and_then(|a| match socket::listen_until(&a.socket, config.socket_slot(), socket::Reach::Anyone, slot_wait) {
        Ok((l, id)) => {
            model::stderr_line!(
                "guardd: SSH agent answer socket {}, for uid {}: from their sessions R-007 refuses every SSH agent socket launchd made but the proxy's{}",
                a.socket.display(),
                a.accounts.iter().map(|b| b.uid.to_string()).collect::<Vec<_>>().join(", "),
                a.accounts.iter().filter_map(|b| b.upstream.as_deref()).map(|u| format!(", and {u}")).collect::<String>()
            );
            Some((l, a.socket.clone(), id))
        }
        Err(e) => {
            model::stderr_line!("guardd: no SSH agent answer socket at {}: {e}; each proxy judges every connection as a session's", a.socket.display());
            None
        }
    });
    // `guard-broker`'s own answer socket: gated on `config.broker` exactly as
    // the control socket and the SSH agent proxy's own socket are gated, above,
    // so a run by hand can never take the installed daemon's own socket; root's
    // alone, mode 0600, before it is at its path, since only `guard-broker`
    // itself may ever legitimately ask it anything. A bind failure here leaves
    // `guard-broker` nothing to ask, so it refuses every request; guardd's own
    // enforcement never depends on it.
    let broker_listener = if config.broker && !shadow {
        match socket::listen_until(Path::new(control::broker::SOCKET), config.socket_slot(), socket::Reach::Owner, slot_wait) {
            Ok((l, id)) => {
                model::stderr_line!(
                    "guardd: broker answer socket {}, {}",
                    control::broker::SOCKET,
                    if config.broker_cdhash.is_some() { "a cdhash configured" } else { "no cdhash configured" }
                );
                Some((l, id))
            }
            Err(e) => {
                model::stderr_line!("guardd: no broker answer socket at {}: {e}; guard-broker has nothing to ask, so it refuses every request", control::broker::SOCKET);
                None
            }
        }
    } else {
        None
    };
    let (main_intake, main_queue) = Intake::new(worker::BOUND);
    let (self_intake, self_queue) = Intake::new(worker::BOUND);
    let (agent_hosts, agent_hosts_note) = if config.ssh_agent.is_some() {
        control::signed_hosts::Store::load_background(Box::new(control::signed_hosts::Root::new(control::paths::SIGNED_HOSTS)), control::signed_hosts::WRITE_INTERVAL)
    } else {
        (control::signed_hosts::Store::unused(), None)
    };
    let ctx = Ctx {
        ran: (config.network.network != policy::net::Switch::Off).then_some(ran),
        mode: config.mode,
        run: run_id,
        tracker,
        writer,
        log_level: config.log_level,
        seq: AtomicU64::new(0),
        not_logged: AtomicU64::new(0),
        seen: Arc::clone(&seen),
        lines,
        lines_dropped: AtomicU64::new(0),
        respond_errors: AtomicU64::new(0),
        own_pid: std::process::id(),
        consumers: config.consumers.clone(),
        index,
        feed,
        login_places: Mutex::default(),
        guards: guard_state,
        guard_changes: reloader.as_ref().map(guards::Reloader::changes).unwrap_or_default(),
        timing: Timing {
            off: config.no_fail_closed,
            ..Timing::new()
        },
        slow_open: config.slow_open.clone(),
        quiet: config.quiet,
        exec_events: config.exec_events,
        self_protection,
        layers: Layers::new(&config),
        root_helpers: crate::root_helpers::start(policy::outside::HELPERS.into(), crate::root_helpers::EVERY),
        helper: fs_helper,
        volumes: Mutex::new(volumes),
        copies,
        targets,
        sockets: Mutex::new(Sockets::default()),
        noticed: Arc::clone(&noticed),
        unrecorded: Mutex::new(HashMap::new()),
        watchdog: Watchdog::new(2),
        intakes: [main_intake, self_intake],
        signals: worker::Share::new(SIGNALS_WAITING),
        turned_auth: AtomicU64::new(0),
        turned_refused: AtomicU64::new(0),
        turned_notify: AtomicU64::new(0),
        gone: Mutex::new(None),
        footholds: config.footholds.switches,
        agent_proxies: Mutex::new(crate::agent_answer::Proxies::new(&agent_accounts)),
        agent_asked: Mutex::new(crate::agent_answer::Asked::default()),
        agent_hosts: Mutex::new(agent_hosts),
        agent_stop: AtomicBool::new(false),
        progress: Arc::clone(&progress),
        peer_mutes: crate::shadow::PeerMutes::default(),
        broker_stop: AtomicBool::new(false),
        broker_cdhash: config.broker_cdhash,
        guard_cdhash: config.guard_cdhash,
        keys_record: config.ssh_agent.as_ref().and_then(|_| config.log.parent()).map(|d| d.join(KEYS_RECORD)),
        canaries: canary_state,
        main_client: std::sync::OnceLock::new(),
        tripwire: trips,
        held_procs,
        applied,
        losses,
        order: MainOrder::default(),
        edges: edges::Edges::new(),
        reach: reach::State::new(config.other_process, Arc::clone(&let_through)),
    };
    if let Some(note) = agent_hosts_note {
        model::stderr_line!("guardd: {note}");
    }
    // The keys' agent's sockets kept from before this start, those whose agent
    // still listens, read before any client exists.
    if let Some(path) = &ctx.keys_record {
        let alive = |k: &crate::keys_record::Kept| kept_listens(k, i32::try_from(k.pid).ok().and_then(sockets::holder));
        let kept = crate::keys_record::live(crate::keys_record::load(path, 0), alive);
        let noted = load_keys(&ctx.index, &ctx.agent_proxies, kept);
        if noted > 0 {
            model::stderr_line!("guardd: {noted} of the keys' agent's sockets kept from before this start, by inode, behind Guard's SSH agent");
        }
    }

    // The watchdog and the workers run before the first client exists, and
    // stop before the last is deleted, since they may answer on either: a
    // thread for each client's lane of the watchdog, so that one's answer
    // never waits on the other's, and a worker for each client's queue.
    let served = thread::scope(|s| {
        let ctx = &ctx;
        let mut threads = Threads { dogs: Vec::new(), workers: Vec::new() };
        for (lane, name) in [(MAIN, "guardd-watchdog"), (SELF_PROTECTION, "guardd-watchdog-self")] {
            let dog = thread::Builder::new()
                .name(name.into())
                .spawn_scoped(s, move || ctx.watchdog.run(lane, &watchdog::Monotonic, &LateAnswers::new(ctx)));
            match dog {
                Ok(h) => threads.dogs.push(h),
                Err(e) => {
                    model::stderr_line!("guardd: cannot start the watchdog thread: {e}");
                    stop_threads(ctx, &mut threads);
                    return false;
                }
            }
        }
        for (lane, queue, name) in [(MAIN, main_queue, "guardd-worker"), (SELF_PROTECTION, self_queue, "guardd-worker-self")] {
            let worker = thread::Builder::new()
                .name(name.into())
                .spawn_scoped(s, move || ctx.intakes[lane].work(queue, |job| work(ctx, lane, job)));
            match worker {
                Ok(h) => threads.workers.push(h),
                Err(e) => {
                    model::stderr_line!("guardd: cannot start the worker thread: {e}");
                    stop_threads(ctx, &mut threads);
                    return false;
                }
            }
        }
        // The SSH agent proxy's answer socket, on threads of its own, from
        // before the first client until `serve` returns.
        let agent_server = agent_listener.as_ref().map(|(l, _, _)| thread::Builder::new().name("guardd-agent".into()).spawn_scoped(s, move || agent_serve(ctx, l)));
        if let Some(Err(e)) = &agent_server {
            model::stderr_line!("guardd: cannot start the SSH agent answer socket's thread: {e}; each proxy judges every connection as a session's");
        }
        // `guard-broker`'s own answer socket, on a thread of its own, from
        // before the first client until `serve` returns: the same
        // lifecycle the SSH agent proxy's own answer socket already has.
        let broker_server = broker_listener.as_ref().map(|(l, _)| thread::Builder::new().name("guardd-broker".into()).spawn_scoped(s, move || broker_serve(ctx, l)));
        if let Some(Err(e)) = &broker_server {
            model::stderr_line!("guardd: cannot start guard-broker's answer socket's thread: {e}; guard-broker has nothing to ask, so it refuses every request");
        }
        // The network layer's telling (R-023), on a thread of its own, so
        // the filter's answers never wait for the decision log.
        let net_teller = thread::Builder::new().name("guardd-net-tell".into()).spawn_scoped(s, move || {
            let sinks = NetSinks { feed: &ctx.feed, write: &|rec| write(ctx, rec), say: &|line| say(ctx, line) };
            net_tell_serve(&ctx.agent_stop, &net_told, &sinks, crate::net_tell::Offered::new(Arc::clone(&ctx.layers.told_weekly)));
        });
        if let Err(e) = &net_teller {
            model::stderr_line!("guardd: cannot start the network layer's telling thread: {e}; its refusals are made but not told");
        }
        // Writes each burst of told requests once its window is over, and the
        // rest when stopped, after the workers have.
        let reach_flusher = thread::Builder::new().name("guardd-reach".into()).spawn_scoped(s, move || reach::flush_loop(ctx));
        match &reach_flusher {
            Ok(_) => ctx.reach.start_batching(),
            Err(e) => model::stderr_line!("guardd: cannot start the thread that writes told requests for other processes: {e}; each is told on a record of its own"),
        }
        // A daemon in a slot takes part in a handover: the active slot's
        // meets a shadow on the handover socket, and a shadow looks for it.
        let handover = config.slot.map(|slot| {
            let part = Part { ctx, config: &config, slot, role, scope: s, late: &late, shared: shared.as_ref(), duties: &duties };
            thread::Builder::new().name("guardd-handover".into()).spawn_scoped(s, move || handover_run(&part))
        });
        if let Some(Err(e)) = &handover {
            model::stderr_line!("guardd: cannot start the handover thread: {e}; this daemon takes no part in a handover");
        }
        let served = serve(ctx, &config, first_listeners.as_deref(), &signals, &mut || stop_threads(ctx, &mut threads));
        ctx.agent_stop.store(true, Ordering::Relaxed);
        ctx.broker_stop.store(true, Ordering::Relaxed);
        if let Some(Ok(h)) = handover {
            let _ = h.join();
        }
        if let Some(Ok(h)) = agent_server {
            let _ = h.join();
        }
        if let Some(Ok(h)) = broker_server {
            let _ = h.join();
        }
        if let Ok(h) = net_teller {
            let _ = h.join();
        }
        stop_threads(ctx, &mut threads);
        ctx.reach.stop();
        // A thread that ended badly leaves bursts open: written here, since
        // it is stopped already and this only writes what is left.
        if reach_flusher.map_or(true, |h| h.join().is_err()) {
            reach::flush_loop(ctx);
        }
        served
    });
    // Dropped, the listener is cancelled.
    drop(service);
    // Each duty this daemon still has, the network service among them, ends:
    // the history is finished and nothing held is resumed.
    duties.stop();
    late.finish();
    if let Some(s) = server {
        s.finish();
    }
    if let Some(r) = reloader {
        r.finish();
    }
    record_guard_changes(&ctx);
    if let Some(r) = canary_reloader {
        r.finish();
    }
    if let Some(r) = identity_reloader {
        r.finish();
    }
    // The answer socket, removed only while it is still this run's.
    if let Some((_, path, id)) = &agent_listener
        && fs::symlink_metadata(path).is_ok_and(|m| (m.dev(), m.ino()) == *id)
    {
        let _ = fs::remove_file(path);
    }
    // `guard-broker`'s own answer socket, removed only while it is still
    // this run's, the same rule the SSH agent proxy's own socket follows.
    if let Some((_, id)) = &broker_listener
        && fs::symlink_metadata(control::broker::SOCKET).is_ok_and(|m| (m.dev(), m.ino()) == *id)
    {
        let _ = fs::remove_file(control::broker::SOCKET);
    }
    shutdown(ctx, printer, served)
}

/// The threads that may answer on a client: the watchdog's lanes and the
/// workers.
struct Threads<'scope> {
    dogs: Vec<ScopedJoinHandle<'scope, ()>>,
    workers: Vec<ScopedJoinHandle<'scope, ()>>,
}

/// Stop every thread that may answer on a client, so that the clients can
/// be deleted. In this order:
/// 1. each client's queue closes: from then on its handler answers an AUTH
///    message itself from the fail-closed path, and lets a NOTIFY go;
/// 2. each worker goes through what was queued, and ends, while the
///    watchdog still answers whatever a worker holds too long; a worker
///    stuck for good ends guardd here, as it would have while serving;
/// 3. the watchdog answers whatever no one has, and stops;
/// 4. only then does `serve` delete the clients.
///
/// Safe to call again.
fn stop_threads(ctx: &Ctx, threads: &mut Threads<'_>) {
    for intake in &ctx.intakes {
        intake.close();
    }
    while threads.workers.iter().any(|h| !h.is_finished()) {
        exit_if_stuck(ctx);
        thread::sleep(Duration::from_millis(5));
    }
    for h in threads.workers.drain(..) {
        let _ = h.join();
    }
    ctx.watchdog.stop();
    for h in threads.dogs.drain(..) {
        let _ = h.join();
    }
    ctx.watchdog.release();
}

/// Exit at once with an error if a client's worker has been on one message
/// past `watchdog::STUCK`. The watchdog has answered every message behind it
/// from the fail-closed path meanwhile; launchd starts guardd again, and the
/// seed rebuilds its sessions. Not a clean stop: the stuck worker cannot be
/// waited for, nor its client deleted under it, so records not yet written
/// are lost with the process.
fn exit_if_stuck(ctx: &Ctx) {
    let now = Instant::now();
    for (lane, whose) in [(MAIN, "the main client's"), (SELF_PROTECTION, "self-protection's")] {
        let since = ctx.watchdog.busy_since(lane);
        if watchdog::stuck(since, now) {
            model::stderr_line!(
                "guardd: {whose} worker has been on one message for {} s, past its limit of {} s; stopping with an error so launchd starts guardd again ({} messages queued).",
                since.map_or(0, |t| now.saturating_duration_since(t).as_secs()),
                watchdog::STUCK.as_secs(),
                ctx.intakes[lane].queued()
            );
            std::process::exit(1);
        }
    }
}

/// A client's worker, for one message. Each client's messages come here in
/// the order its handler took them, AUTH and NOTIFY alike, so lineage sees
/// forks, execs and exits in the order Endpoint Security sent them. An AUTH
/// message is decided and answered through its ticket. One the watchdog has
/// answered already still has every change it makes applied, to lineage,
/// the index, the bulk counts and the multiplexers' sockets, with no answer
/// sent and no record written but a decoy's touch (R-030), marked late.
fn work(ctx: &Ctx, lane: usize, job: Job) {
    let made = if lane == MAIN { job.msg.mach_time().ok() } else { None };
    let seq = job.seq;
    work_message(ctx, lane, job);
    if let Some(made) = made {
        ctx.applied.note(made);
    }
    if lane == MAIN {
        ctx.order.done(seq);
    }
}

fn work_message(ctx: &Ctx, lane: usize, job: Job) {
    let taken = Instant::now();
    let Job { msg, client, entry, watch, seq, misses, place: _place } = job;
    let auth = watch.is_some();
    let turn = Turn::begin(ctx, lane, watch, taken);
    if lane == SELF_PROTECTION {
        tamper::handle(ctx, client, &msg, entry);
        return;
    }
    lock(&ctx.layers.trees).unseen(ctx.copies.misses(), misses);
    // Late by the worker's own measure (`is_late`), and still the worker's
    // to answer: answered from its paths alone, as a late message always was.
    // One that reaches a decoy is then handled as the watchdog's are, its
    // answer already sent, so that its touch is recorded.
    if auth && note_timing(&ctx.timing, &msg, taken) && turn.answerable() && !ctx.timing.off && fail_closed(ctx, client, &msg, ctx.order.current(seq)) {
        // Not handled, so a rename that moves a copy's point is not seen.
        ctx.copies.missed();
        if decoy_in(ctx, &msg) {
            handle(ctx, client, &msg, entry);
        }
        return;
    }
    handle(ctx, client, &msg, entry);
}

/// Take back the blocks kept from before this start, then keep each new
/// one, or say why not. History is the developer's record, but enforcement
/// never waits on it: without it guardd runs as before, its History empty
/// after each start. A history it cannot read is not written either, so new
/// blocks are never numbered below the ones already there. With
/// `forwarding`, the history's writer also hands each block to a forwarder,
/// which writes it to the system log on a thread of its own (`forward`), so
/// with no history nothing is forwarded either. The forwarder, once its
/// start line is queued, is returned, to be finished after the history.
fn start_history(path: &Path, feed: &mut Feed, forwarding: bool, run: &str) -> Option<forward::Forwarder> {
    start_history_with(path, feed, forwarding, run, &history::load)
}

/// [`start_history`], the history read by `load`.
fn start_history_with(path: &Path, feed: &mut Feed, forwarding: bool, run: &str, load: &dyn Fn(&Path, usize) -> io::Result<history::Loaded>) -> Option<forward::Forwarder> {
    let nor = if forwarding { "; no block is forwarded to the system log either" } else { "" };
    // What this feed numbered itself, as a shadow does while it waits, is
    // forgotten: the blocks are the history's, numbered on from the highest
    // the daemon that wrote it left.
    feed.start_over();
    match load(path, crate::feed::CAPACITY) {
        Ok(loaded) => {
            let skipped = match loaded.skipped {
                0 => String::new(),
                n => format!("; {n} line(s) that did not read were skipped"),
            };
            model::stderr_line!(
                "guardd: {} block(s) kept from before this start, from {}{skipped}.",
                loaded.blocks.len(),
                path.display()
            );
            feed.resume(loaded.blocks);
        }
        Err(e) => {
            model::stderr_line!("guardd: no block history this run: cannot read {}: {e}{nor}", path.display());
            return None;
        }
    }
    let forwarder = match forward::chosen(forwarding, forward::unified_log) {
        Some(Ok(f)) => Some(f),
        Some(Err(e)) => {
            model::stderr_line!("guardd: cannot start the thread that forwards blocks to the system log: {e}; no block is forwarded this run.");
            None
        }
        None => None,
    };
    match history::writer(path, forwarder.as_ref().map(forward::Forwarder::tap)) {
        Ok(w) => {
            if let Some(f) = &forwarder {
                f.started(run, env!("CARGO_PKG_VERSION"));
                let limit = forward::Limit::DEFAULT;
                model::stderr_line!(
                    "guardd: each block and told change is forwarded to the system log, subsystem {} and category {}, at most {} a second after a burst of {}; \
                     a collector takes only the lines whose sender is {}.",
                    forward::SUBSYSTEM,
                    forward::CATEGORY,
                    limit.per_second,
                    limit.burst,
                    forward::sender_path(std::env::current_exe())
                );
            }
            feed.keep_history(w);
            forwarder
        }
        Err(e) => {
            model::stderr_line!("guardd: no block history this run: cannot open {}: {e}{nor}", path.display());
            None
        }
    }
}

/// End the block history: the writer is finished, so that every block it holds
/// is written whole before the next daemon reads the file, and then the
/// forwarder, whose queue the writer's tap holds the other end of, waited for
/// at most `forward::FINISH_WAIT`, so that a stalled unified log never holds
/// the handover or the exit. What each lost is said.
fn finish_history(feed: &Mutex<Feed>, forwarder: Option<forward::Forwarder>) {
    let history = lock(feed).take_history();
    if let Some(h) = history {
        match h.finish() {
            Ok(s) => model::stderr_line!("guardd: block history: {} written, {} dropped, {} lost to write errors.", s.written, s.dropped, s.failed),
            Err(e) => model::stderr_line!("guardd: the block history writer failed: {e}"),
        }
    }
    if let Some(f) = forwarder {
        let s = f.finish(forward::FINISH_WAIT);
        let left = if s.finished {
            String::new()
        } else {
            format!(
                "; the system log took no more within {} s, so {} line(s) still queued were left",
                forward::FINISH_WAIT.as_secs(),
                s.left
            )
        };
        model::stderr_line!(
            "guardd: forwarded to the system log: {} written, {} held back by the rate limit, {} dropped by a full queue{left}.",
            s.written, s.suppressed, s.dropped
        );
    }
}

/// Create the client, subscribe, wait for SIGINT or SIGTERM or for a client
/// to be lost, stop the workers and the watchdog (`stop_threads`), then
/// delete the clients. All on this thread: a client must be released on the
/// thread that created it.
fn serve(ctx: &Ctx, config: &Config, first_listeners: Option<&[lineage::Listener]>, signals: &libc::sigset_t, stop_threads: &mut dyn FnMut()) -> bool {
    // The crate catches a panic in the handler, and the worker one in a
    // decision (`worker::Intake::work`). All one can leave behind is a
    // poisoned mutex, which `lock` recovers, plus atomics and channel
    // senders that stay sound, so asserting unwind safety is honest.
    let shared = AssertUnwindSafe(ctx);
    let client = Client::new(move |client, msg| {
        let ctx: &Ctx = &shared;
        take(ctx, MAIN, client, msg);
    });
    let mut client = match client {
        Ok(c) => c,
        Err(e) => {
            model::stderr_line!("guardd: cannot create the Endpoint Security client: {e}{}", hint(e));
            return false;
        }
    };
    // What Endpoint Security mutes for a new client before guardd mutes
    // anything, said once at the start, since a process muted there would read
    // a decoy unseen.
    model::stderr_line!("{}", default_mutes(&mut client));
    let _ = ctx.main_client.set(raw_client(&client));
    // Mute guardd itself. A folder scan on the worker opens folders; if
    // those opens came back as events, they would queue behind the scan for
    // the same worker, and could never be decided in time.
    match i32::try_from(ctx.own_pid).map(AuditToken::from_pid) {
        Ok(Ok(me)) => {
            if let Err(e) = client.mute_process(&me) {
                model::stderr_line!("guardd: cannot mute itself: {e}");
                delete(client);
                return false;
            }
        }
        _ => {
            model::stderr_line!("guardd: cannot read its own audit token");
            delete(client);
            return false;
        }
    }
    // The tools in Endpoint Security's default mute set, sample and spindump
    // among them, judged like any other program.
    let main_undone = undo_default_mutes(&mut client, "the main client", config.keep_default_mutes, &[]);
    if let Err(e) = client.subscribe(&subscriptions(config.exec_events, config.credential_boundary, config.other_process)) {
        model::stderr_line!("guardd: subscribe failed: {e}");
        delete(client);
        return false;
    }

    sockets::stderr::follow();
    // The events named from the list subscribed.
    let (mode, events) = (mode_name(config.mode), subscribed_names(&subscriptions(config.exec_events, config.credential_boundary, config.other_process)));
    model::stderr_line!(
        "guardd: run {}, {mode}, events {events}, {} root rules, log {}. Ctrl-C or SIGTERM stops it.",
        ctx.run,
        config.roots.len(),
        config.log.display()
    );
    // The layers after the main list, each subscribed on its own.
    let later = layers::subscribe_each(&layers::LATER, |e| client.subscribe(&[e]).map_err(|e| e.to_string()));
    if let Some(line) = layers::line(&later, event_name) {
        model::stderr_line!("{line}");
    }
    for line in exec_rule_lines(config.mode, config.exec_events) {
        model::stderr_line!("{line}");
    }
    if config.credential_boundary {
        model::stderr_line!("{}", ctx.reach.start_line());
    }
    if config.mode == Mode::Enforce && config.credential_boundary {
        model::stderr_line!(
            "guardd: --enforce denies agent-session opens of protected credential files, connects to SSH agent sockets \
             and to terminal multiplexers the session did not start, changes to startup and settings files, and bulk \
             changes outside a session's project."
        );
    }
    for c in &config.consumers {
        model::stderr_line!(
            "guardd: consumer {} may open its own credential (for ssh, connect to an agent socket too) from agent sessions: {:?}",
            c.name, c.identity
        );
    }
    if let Some((prefix, wait)) = &config.slow_open {
        model::stderr_line!("guardd: WARNING, test-only flag: opens under {prefix} wait {wait:?} before their decision.");
    }
    if config.no_fail_closed {
        model::stderr_line!("guardd: WARNING, test-only flag: the fail-closed path is switched off.");
    }
    if config.roots.is_empty() {
        model::stderr_line!("guardd: no --root rules, so no process will be tagged.");
    }

    // Self-protection, in a client of its own. If it cannot start, the
    // boundary above still enforces, and `guard status` says why.
    // Self-protection is on exactly when its own client runs with its own
    // default mute set undone, and a fault of either client's set is carried in
    // the note (`mutes::status`), until the status has a field of its own.
    let (protector, state) = if config.self_protection {
        match tamper::start(ctx, config.keep_default_mutes) {
            Ok((c, own_undone)) => {
                model::stderr_line!("{}", self_protection_line(config.exec_events));
                (Some(c), mutes::status(&main_undone, Ok(&own_undone)))
            }
            Err(e) => {
                model::stderr_line!("guardd: self-protection is off: {e}");
                (None, mutes::status(&main_undone, Err(&e)))
            }
        }
    } else {
        (None, mutes::status(&main_undone, Err("not configured")))
    };
    if !state.1.is_empty() {
        model::stderr_line!("guardd: guard status shows self-protection {}: {}.", if state.0 { "on, with a note" } else { "off" }, state.1);
    }
    *lock(&ctx.self_protection) = state;

    // With the tripwire set to pause, a client of its own for signals, which
    // refuses a SIGCONT to a paused session's processes from anyone but guardd.
    // Without it a paused session's continue lasts until the next second's
    // stop, as before, and its start line says so.
    let signaller = if config.tripwire.setting == policy::tripwire::Setting::Paused {
        match signals_client(ctx) {
            Ok(c) => {
                model::stderr_line!("guardd: tripwire: a SIGCONT to a paused session's processes is refused, from anyone but guardd");
                Some(c)
            }
            Err(e) => {
                model::stderr_line!("guardd: tripwire: {e}; a SIGCONT to a paused session's processes lasts until the next second's stop");
                None
            }
        }
    } else {
        None
    };

    // The processes already running, read only now that the clients are
    // subscribed: the tracker has kept every change events made meanwhile,
    // and the seed makes them again over what it reads, so none is lost.
    // The main client's worker alone applies events to the tracker, one at
    // a time in the order Endpoint Security sent them, so the changes kept
    // are in that order; those still queued for it are applied after the
    // seed, over it, as those still in Endpoint Security's queue always were.
    //
    // With the exposed switch on, the seed marks the listeners the listing
    // made before any client subscribed found, so a listener's children
    // already running are judged as they would have been seen to start.
    match first_listeners {
        Some(found) => seed::seed_listening(&ctx.tracker, found),
        None => seed::seed(&ctx.tracker),
    }
    ctx.peer_mutes.add("the main client", raw_client(&client));
    if let Some(c) = &protector {
        ctx.peer_mutes.add("the self-protection client", raw_client(c));
    }
    if let Some(c) = &signaller {
        ctx.peer_mutes.add("the signals client", raw_client(c));
    }
    ctx.progress.mark_seeded();

    let mut protector = protector;
    let waited = match wait(ctx, &mut client, protector.as_mut(), signals) {
        Ok(sig) => {
            model::stderr_line!("guardd: {} received, stopping.", signal_name(sig));
            true
        }
        // Running on would leave nothing refused, so stop with an error,
        // which launchd answers by starting guardd again at once.
        Err(why) => {
            model::stderr_line!("guardd: {why}; stopping with an error, so launchd starts guardd again.");
            false
        }
    };
    // From here no handover order or answer is taken up: a daemon that took
    // over during the teardown would publish sockets removed again at its end.
    ctx.progress.mark_leaving();
    ctx.peer_mutes.close();
    stop_threads();
    let protector_deleted = protector.is_none_or(delete);
    let signaller_deleted = signaller.is_none_or(delete);
    delete(client) && waited && protector_deleted && signaller_deleted
}

/// The tripwire's signals client: every signal on the Mac, and every request
/// for a process's task port, answered in its handler with no queue, no file
/// and no lineage, from the set of processes held alone, so that no answer
/// waits: a `SIGCONT` to a paused session's process refused, and its task port,
/// by which a debugger would continue it without one; everything else let
/// through. `guardd` is muted, so its own resume is never seen. Created only
/// with the tripwire set to pause.
fn signals_client(ctx: &Ctx) -> Result<Client<'_>, String> {
    let held = Arc::clone(&ctx.held_procs);
    let id = |target: &endpoint_sec::Process<'_>| {
        let pid = u32::try_from(target.audit_token().pid()).unwrap_or(0);
        let start = target.start_time().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).and_then(|d| u64::try_from(d.as_micros()).ok());
        (pid, start)
    };
    let mut client = Client::new(move |client, msg| {
        let refused = match msg.event() {
            Some(Event::AuthSignal(s)) => {
                let (pid, start) = id(&s.target());
                held.refuses(s.sig(), pid, start)
            }
            Some(Event::AuthGetTask(g)) => {
                let (pid, start) = id(&g.target());
                held.refuses_task(pid, start)
            }
            _ => false,
        };
        let answer = if refused { Answer::Deny } else { Answer::Allow };
        let _ = respond(raw_client(client), &msg, false, answer);
    })
    .map_err(|e| format!("cannot create the signals client: {e}"))?;
    let set_up = (|| -> Result<(), String> {
        let me = i32::try_from(ctx.own_pid).ok().and_then(|p| AuditToken::from_pid(p).ok()).ok_or("cannot read guardd's own audit token")?;
        client.mute_process(&me).map_err(|e| format!("cannot mute guardd in the signals client: {e}"))?;
        client
            .subscribe(&[es_event_type_t::ES_EVENT_TYPE_AUTH_SIGNAL, es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK])
            .map_err(|e| format!("the signals client cannot subscribe: {e}"))?;
        Ok(())
    })();
    match set_up {
        Ok(()) => Ok(client),
        Err(e) => {
            let _ = client.delete();
            Err(e)
        }
    }
}

/// What start-up says of the rules decided at exec. With `exec_events:
/// notify` no exec is decided, so those rules are off, and it says which.
fn exec_rule_lines(mode: Mode, exec: ExecEvents) -> Vec<String> {
    match (exec, mode) {
        (ExecEvents::Notify, _) => vec![format!(
            "guardd: WARNING, exec_events is notify, so no program run is decided and these rules are off: {}'s refusal of \
             launchctl and shutdown, R-012 (a script starting a coding agent), {} (launchd, cron and at jobs), {} (another \
             application asked to act), {} (the login password checked, and a script's AppleScript) and {}'s refusal of an rm of a \
             home folder before it starts. A session cannot make a \
             disk image either: its format is not known from any other write to a disk ({}).",
            policy::tamper::RULE,
            policy::outside::LAUNCHD_RULE,
            policy::outside::OTHER_APP_RULE,
            policy::prompt::RULE,
            policy::bulk::RULE,
            policy::devices::RULE
        )],
        (ExecEvents::Auth, Mode::Enforce) => vec![
            "guardd: --enforce refuses a script's start of a coding agent, and an agent session's launchd, cron and at jobs \
             and password checks."
                .to_owned(),
        ],
        (ExecEvents::Auth, Mode::Observe) => Vec::new(),
    }
}

/// What start-up says self-protection refuses: with `exec_events: notify`,
/// not the launchctl and shutdown runs that unload Guard or restart the Mac.
fn self_protection_line(exec: ExecEvents) -> String {
    match exec {
        ExecEvents::Auth => format!(
            "guardd: self-protection: agent sessions may not stop, unload or change Guard, or restart the Mac (rule {}).",
            policy::tamper::RULE
        ),
        ExecEvents::Notify => format!(
            "guardd: self-protection: agent sessions may not signal or change Guard (rule {}); with exec_events notify, \
             their launchctl and shutdown are not decided, so they may stop or unload Guard through launchd, or restart \
             the Mac.",
            policy::tamper::RULE
        ),
    }
}

/// How often guardd checks that Endpoint Security still serves its clients.
const LIVENESS: Duration = Duration::from_secs(2);

/// Wait for SIGINT or SIGTERM, checking every [`LIVENESS`] that both
/// clients are still served, and that neither worker is stuck for good
/// (`exit_if_stuck`). A client macOS ends for a missed deadline usually
/// takes guardd with it, and launchd starts it again; one ended without
/// that shows here, as a reply Endpoint Security could not take or a client
/// that no longer answers for its subscriptions. The signal with which the
/// wait ended, or why it ended otherwise.
fn wait(ctx: &Ctx, client: &mut Client<'_>, mut protector: Option<&mut Client<'_>>, signals: &libc::sigset_t) -> Result<libc::c_int, String> {
    let (tx, rx) = mpsc::channel();
    let set = *signals;
    // Not joined: it waits until a signal comes, which may be never.
    thread::Builder::new()
        .name("guardd-signals".into())
        .spawn(move || {
            let _ = tx.send(wait_for(&set));
        })
        .map_err(|e| format!("cannot start the signal thread: {e}"))?;
    loop {
        match rx.recv_timeout(LIVENESS) {
            Ok(Ok(sig)) => return Ok(sig),
            Ok(Err(e)) => return Err(format!("sigwait failed: {e}")),
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err("the signal thread ended".to_owned()),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        record_guard_changes(ctx);
        exit_if_stuck(ctx);
        if let Some(why) = lock(&ctx.gone).clone() {
            return Err(format!("the Endpoint Security client is gone: {why}"));
        }
        if let Err(e) = client.subscriptions() {
            return Err(format!("the Endpoint Security client is gone: it no longer answers for its subscriptions ({e})"));
        }
        if let Some(p) = protector.as_deref_mut()
            && let Err(e) = p.subscriptions()
        {
            return Err(format!("the self-protection client is gone: it no longer answers for its subscriptions ({e})"));
        }
    }
}

/// Close the stdout thread and the decision log, and report what each lost.
/// The block history and the forwarder are ended with the other duties
/// (`finish_history`).
fn shutdown(ctx: Ctx, printer: JoinHandle<()>, served: bool) -> ExitCode {
    let Ctx {
        writer,
        log_level,
        not_logged,
        lines,
        lines_dropped,
        respond_errors,
        timing,
        feed,
        watchdog: ctx_watchdog,
        turned_auth,
        turned_refused,
        turned_notify,
        helper: fs_helper,
        reach,
        signals,
        ..
    } = ctx;
    model::stderr_line!("guardd: timing: {}.", timing.summary());
    if let Some(line) = reach.summary() {
        model::stderr_line!("{line}");
    }
    let signals_over = signals.over.into_inner();
    if signals_over > 0 {
        model::stderr_line!("guardd: {signals_over} signal(s) were let go unread, {SIGNALS_WAITING} others waiting; a program a session stopped by one was not told.");
    }
    let (timed_out, turned_away) = (fs_helper.timed_out.into_inner(), fs_helper.turned_away.into_inner());
    if timed_out + turned_away > 0 {
        model::stderr_line!(
            "guardd: {timed_out} filesystem call(s) on a session's paths ran past their deadline, and {turned_away} were not made as \
             every helper was still on an earlier one; each such check took its strict form."
        );
    }
    let held = ctx_watchdog.answered.load(Ordering::Relaxed);
    if held > 0 {
        model::stderr_line!(
            "guardd: {held} decision(s) ran past their share of the deadline and were answered by the watchdog, {} of them refused.",
            ctx_watchdog.refused.load(Ordering::Relaxed)
        );
    }
    let fast = timing.fast.load(Ordering::Relaxed);
    if fast > 0 {
        model::stderr_line!(
            "guardd: {fast} late message(s) answered by the fail-closed path, {} of them refused.",
            timing.fast_denied.load(Ordering::Relaxed)
        );
    }
    let let_through = timing.fast_let.load(Ordering::Relaxed);
    if let_through > 0 {
        model::stderr_line!("guardd: {let_through} late write(s) let through at places refused late only to a session, their requester not known to be in one.");
    }
    let (turned_auth, turned_notify) = (turned_auth.into_inner(), turned_notify.into_inner());
    if turned_auth + turned_notify > 0 {
        model::stderr_line!(
            "guardd: {} message(s) came while a worker's queue was full: {turned_auth} AUTH answered at once by the fail-closed path, \
             {} of them refused; {turned_notify} NOTIFY not processed, counted as missed.",
            turned_auth + turned_notify,
            turned_refused.into_inner()
        );
    }
    // Closing the channel lets the printer drain what is queued, then end.
    drop(lines);
    let _ = printer.join();

    let logged = match writer.finish() {
        Ok(stats) => {
            model::stderr_line!(
                "guardd: decision log: {} written, {} dropped, {} lost to write errors, {} not kept at log level {}.",
                stats.written,
                stats.dropped,
                stats.failed,
                not_logged.into_inner(),
                log_level.name()
            );
            true
        }
        Err(e) => {
            model::stderr_line!("guardd: the decision log writer failed: {e}");
            false
        }
    };
    let watch_dropped = lock(&feed).dropped;
    if watch_dropped > 0 {
        model::stderr_line!("guardd: {watch_dropped} block(s) not sent to a watcher whose queue was full.");
    }
    let lines_dropped = lines_dropped.into_inner();
    if lines_dropped > 0 {
        model::stderr_line!("guardd: {lines_dropped} stdout lines dropped.");
    }
    let respond_errors = respond_errors.into_inner();
    if respond_errors > 0 {
        model::stderr_line!("guardd: {respond_errors} AUTH replies failed.");
    }
    if served && logged {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// What makes `guardd`'s listing of what listens to the network: every
/// account's processes' sockets, read as root, each listener named with the
/// session it is in, if any, as lineage keeps it. It runs on the asking
/// control client's thread, never on a worker, and takes the tracker's lock
/// only to look each listener up (`crate::listing`). With the exposed
/// switch on (`marks`), each listing also gives lineage its set of exposed
/// listeners ([`exposed_listeners`], `Tracker::set_listeners`), under the
/// lock once more.
fn lister(tracker: Arc<Mutex<Tracker>>, marks: bool) -> crate::listing::Lister {
    Box::new(move || {
        let session = |h: &sockets::Holder| lock(&tracker).attribute(h.token, None).map(|t| (t.session, t.kind));
        let listing = control::listening::list(sockets::Whose::All, &session)?;
        if marks {
            lock(&tracker).set_listeners(model::AgentKind::Exposed, &exposed_listeners(&listing));
        }
        Some(listing)
    })
}

/// The processes a listing found listening beyond loopback that mark for
/// the exposed kind (`policy::listen::marks`), each once, in no session as
/// the listing found them, with their code, which lineage takes as each
/// listener's own; lineage checks the session again under its lock.
fn exposed_listeners(listing: &control::protocol::Listing) -> Vec<lineage::Listener> {
    let mut found: Vec<lineage::Listener> = Vec::new();
    for l in &listing.listeners {
        let origin = policy::listen::Origin::named(&l.origin);
        let key = model::ProcessKey { pid: l.pid, generation: l.pidversion };
        if l.session.is_none()
            && origin.is_some_and(|o| policy::listen::marks(o, l.service.is_some(), l.exposed, &l.path, l.signing_id.as_deref()))
            && !found.iter().any(|f| f.key == key)
        {
            found.push(lineage::Listener {
                key,
                path: l.path.clone(),
                signing_id: l.signing_id.clone(),
                team_id: l.team_id.clone(),
                platform: l.platform,
                script: l.script.clone(),
                file: None,
            });
        }
    }
    found
}

/// How long after start the first listing waits, for the seed.
const LISTING_FIRST: Duration = Duration::from_secs(10);

/// While the exposed switch is on, list what listens at `interval`, on a
/// thread of its own, never a worker, so lineage's set of exposed listeners
/// is never older than that; a listing asked for over the control socket
/// marks too (`lister`). The thread ends with `guardd`.
fn spawn_listing(inventory: Arc<crate::listing::Inventory>, interval: Duration) {
    let started = thread::Builder::new().name("guardd-listing".into()).spawn(move || {
        // Lineage marks nothing until the processes running at start are
        // known, which takes a few seconds; then at the interval.
        thread::sleep(LISTING_FIRST.min(interval));
        loop {
            if inventory.get().is_none() {
                model::stderr_line!("guardd: the listing of what listens could not be made; it is tried again in {} s", interval.as_secs());
            }
            thread::sleep(interval);
        }
    });
    if let Err(e) = started {
        model::stderr_line!("guardd: cannot start the listing thread: {e}; listeners are marked only when a listing is asked for");
    }
}

fn delete(client: Client<'_>) -> bool {
    match client.delete() {
        Ok(()) => true,
        Err(e) => {
            model::stderr_line!("guardd: deleting the client failed: {e}");
            false
        }
    }
}

/// The main client's decision on one message, on its worker: look up,
/// decide, reply, and only then log, print and feed the control socket, so
/// none of that costs an AUTH deadline. `entry` is when the handler took
/// it.
fn handle(ctx: &Ctx, client: RawClient, msg: &Message, entry: Instant) {
    match msg.event() {
        Some(Event::AuthExec(exec)) => on_exec(ctx, client, msg, &exec, EventKind::AuthExec, entry),
        Some(Event::NotifyExec(exec)) => {
            on_exec(ctx, client, msg, &exec, EventKind::NotifyExec, entry)
        }
        Some(Event::NotifyFork(fork)) => on_fork(ctx, msg, &fork, entry),
        Some(Event::AuthOpen(open)) => on_open(ctx, client, msg, &open, entry),
        Some(Event::AuthLink(l)) => {
            let to = join(&l.target_dir(), l.target_filename());
            on_move(ctx, client, msg, EventKind::AuthLink, &l.source(), (to, None, None, None, false), entry);
        }
        Some(Event::AuthRename(r)) => {
            let (to, existing) = rename_destination(&r);
            ctx.copies.renamed(&record::lossy(r.source().path()), &to);
            let far = (to, existing, rename_replaces(&r), rename_replaces_socket(&r), rename_replaces_link(&r));
            on_move(ctx, client, msg, EventKind::AuthRename, &r.source(), far, entry);
        }
        Some(Event::AuthClone(c)) => {
            let to = join(&c.target_dir(), c.target_name());
            on_move(ctx, client, msg, EventKind::AuthClone, &c.source(), (to, None, None, None, false), entry);
        }
        Some(Event::AuthExchangeData(x)) => {
            let other = x.file2();
            let to = record::lossy(other.path());
            // The other end, which the exchange puts at the first's name.
            let there = There { born: born(&other), folder: is_folder(&other), itself: false, moves: true };
            let far = (to, Some(file_id(&other)), Some(there), socket_owner(&other), is_symlink(&other));
            on_move(ctx, client, msg, EventKind::AuthExchangedata, &x.file1(), far, entry);
        }
        Some(Event::AuthMount(m)) => on_mount(ctx, client, msg, EventKind::AuthMount, m.statfs(), entry),
        Some(Event::AuthRemount(m)) => on_mount(ctx, client, msg, EventKind::AuthRemount, m.statfs(), entry),
        Some(Event::NotifyMount(m)) => {
            let mount = volumes::mount_of(m.statfs());
            ctx.copies.mounted_as(&mount, &volumes::source_of(m.statfs()), m.disposition().map(volumes::disposition));
            lock(&ctx.layers.trees).mounted(&mount.point);
            lock(&ctx.volumes).mounted(mount);
        }
        Some(Event::NotifyUnmount(u)) => {
            let mount = volumes::mount_of(u.statfs());
            ctx.copies.unmounted(&mount);
            lock(&ctx.volumes).unmounted(&mount);
        }
        Some(Event::NotifyClone(c)) => on_clone_done(ctx, &c),
        Some(Event::AuthUipcBind(b)) => on_bind_decided(ctx, client, msg, &b, entry),
        Some(Event::NotifyUipcBind(b)) => on_bind(ctx, msg, &b),
        Some(Event::AuthUipcConnect(c)) => on_connect(ctx, client, msg, &c, entry),
        Some(Event::AuthCreate(c)) => {
            let (path, symlink, volume) = create_target(&c);
            on_change(ctx, client, msg, EventKind::AuthCreate, path, (None, None, volume), (symlink, makes_folder(&c)), entry);
        }
        Some(Event::AuthTruncate(t)) => {
            let f = t.target();
            let volume = file_id(&f).0;
            on_change(ctx, client, msg, EventKind::AuthTruncate, Some(record::lossy(f.path())), (Some(&f), None, volume), (false, false), entry);
        }
        Some(Event::AuthCopyFile(c)) => {
            let to = copy_destination(&c);
            // A destination that exists is judged by its inode too, and the
            // source as a read of it.
            let (over, from, volume) = (c.target_file(), c.source(), file_id(&c.target_dir()).0);
            on_change(ctx, client, msg, EventKind::AuthCopyfile, Some(to), (over.as_ref(), Some(&from), volume), (false, false), entry);
        }
        Some(Event::AuthUnlink(u)) => {
            let f = u.target();
            let volume = file_id(&f).0;
            on_change(ctx, client, msg, EventKind::AuthUnlink, Some(record::lossy(f.path())), (Some(&f), None, volume), (false, is_folder(&f)), entry);
        }
        // A creation date set, by setattrlist(2), which alone can move one
        // forward; any other attribute is no business of the main client's.
        Some(Event::AuthSetAttrlist(s)) if sets_creation_date(s.attrlist().commonattr) => {
            ctx.timing.dated.fetch_add(1, Ordering::Relaxed);
            let f = s.target();
            let volume = file_id(&f).0;
            on_change(ctx, client, msg, EventKind::AuthSetattrlist, Some(record::lossy(f.path())), (Some(&f), None, volume), (false, false), entry);
        }
        Some(Event::AuthSetAttrlist(_)) => {
            reply_auth(ctx, client, msg, Answer::Allow);
        }
        Some(
            Event::AuthGetTask(_)
            | Event::AuthGetTaskRead(_)
            | Event::AuthProcSuspendResume(_)
            | Event::NotifyTrace(_)
            | Event::NotifyRemoteThreadCreate(_)
            | Event::NotifySignal(_),
        ) => reach::handle(ctx, client, msg, entry),
        Some(Event::NotifyOpensshLogin(l)) => {
            let seen = (l.success(), Some(l.result_type().0), l.source_address_type().0, l.source_address(), l.username(), l.uid());
            on_login(ctx, msg, EventKind::NotifyOpensshLogin, seen, entry);
        }
        Some(Event::NotifyOpensshLogout(l)) => {
            let seen = (true, None, l.source_address_type().0, l.source_address(), l.username(), Some(l.uid()));
            on_login(ctx, msg, EventKind::NotifyOpensshLogout, seen, entry);
        }
        Some(Event::NotifyXpcConnect(c)) => {
            let name = c.service_name();
            let (said, domain) = (record::lossy(name), xpc_domain(c.service_domain_type()));
            match policy::outside::service(name.as_encoded_bytes(), |n| ctx.root_helpers.holds(n)) {
                Some(policy::outside::Service::Reached(what)) => on_reached(ctx, msg, EventKind::NotifyXpcConnect, (Some(what), said, domain), entry),
                Some(policy::outside::Service::Helper) => on_helper(ctx, msg, (said, domain), entry),
                None => {}
            }
        }
        Some(Event::NotifyIoKitOpen(o)) => {
            let class = o.user_client_class();
            let to = (policy::input::device(class.as_encoded_bytes()), record::lossy(class), "iokit");
            on_reached(ctx, msg, EventKind::NotifyIokitOpen, to, entry);
        }
        Some(Event::NotifyDeleteExtAttr(d)) => {
            if d.extattr() == policy::settings::DOWNLOAD_MARK {
                on_unmarked(ctx, msg, &d.target(), entry);
            }
        }
        Some(Event::NotifyExit(_)) => {
            let token = model_token(&msg.process().audit_token());
            let ended = lock(&ctx.tracker).on_exit(token.key);
            if let Some(session) = ended {
                let stamp = stamp_of(ctx, msg, model::rfc3339_utc(SystemTime::now()));
                write(ctx, record::build_session_end(stamp, msg.version(), process_info(&msg.process()), session, record::micros(entry.elapsed())));
            }
            if let Some(ran) = &ctx.ran {
                lock(ran).ended(token.key, sockets::flows::continuous(msg.raw_mach_time()));
            }
            // A session is named for its root's image, as lineage names it.
            lock(&ctx.layers.projects).end(&format!("{}.{}", token.key.pid, token.key.generation));
            lock(&ctx.layers.servers).ended((token.key.pid, token.key.generation));
            if let Some(c) = &ctx.layers.commands {
                lock(c).ended(token.key.pid, msg.time());
            }
        }
        _ => allow_unexpected(ctx, client, msg),
    }
}

/// Record an AUTH message's queueing delay, until the worker took it, its
/// window and slack. True if it is late enough for the fail-closed path.
fn note_timing(t: &Timing, msg: &Message, taken: Instant) -> bool {
    t.auth.fetch_add(1, Ordering::Relaxed);
    let (Ok(made), Ok(deadline)) = (msg.mach_time(), msg.deadline()) else {
        return false;
    };
    let queued = taken.saturating_duration_since(made);
    let queue_us = record::micros(queued);
    t.max_queue_us.fetch_max(queue_us, Ordering::Relaxed);
    t.queue_buckets[queue_bucket(queue_us)].fetch_add(1, Ordering::Relaxed);
    let window = deadline.saturating_duration_since(made);
    let window_us = record::micros(window);
    t.min_window_us.fetch_min(window_us, Ordering::Relaxed);
    t.max_window_us.fetch_max(window_us, Ordering::Relaxed);
    let kind = match msg.event_type() {
        es_event_type_t::ES_EVENT_TYPE_AUTH_OPEN => 0,
        es_event_type_t::ES_EVENT_TYPE_AUTH_EXEC => 1,
        _ => 2,
    };
    t.windows[kind].0.fetch_min(window_us, Ordering::Relaxed);
    t.windows[kind].1.fetch_max(window_us, Ordering::Relaxed);
    match deadline.checked_duration_since(taken) {
        Some(slack) => {
            t.min_slack_us.fetch_min(record::micros(slack), Ordering::Relaxed);
            is_late(queued, slack, window)
        }
        None => {
            t.late.fetch_add(1, Ordering::Relaxed);
            t.min_slack_us.store(0, Ordering::Relaxed);
            true
        }
    }
}

/// The fail-closed path. A late open, link, rename, clone, exchange,
/// connect, create, truncate or copy is answered from its paths and inodes
/// alone: denied whenever the normal path could deny it, whoever asks, the
/// developer included, and so for a connect to a terminal multiplexer;
/// allowed otherwise. A late unlink is denied only for a protected
/// credential, and a late write-open or truncate only for what is refused
/// whatever the count: the bulk-change count needs lineage. No lineage
/// lookup and no decision record. Execs always go the normal way, because
/// lineage must see every one. True if it answered; false too if the
/// watchdog had, and then the normal path applies what the message changes.
fn fail_closed(ctx: &Ctx, client: RawClient, msg: &Message, current: bool) -> bool {
    let servers = |(dev, ino): (u64, u64)| lock(&ctx.layers.servers).maker(dev, ino).is_some();
    let person = |uid: u32| person_account(uid, &lock(&ctx.layers.accounts), console_uid());
    // Lineage only if it can be had at once: the worker is behind, and one
    // not had is no answer, never "outside".
    let session = SessionAsk::new(|| requester_in_session(ctx, msg, Instant::now(), current).flatten());
    let image = || lock(&ctx.layers.reached).makes_image(&disk_writer(&msg.process()));
    let verdict = {
        let mut ix = lock(&ctx.index);
        let places = lock(&ctx.layers.places);
        late_verdict(Some(&mut ix), &servers, (Some(&places), &person), &ctx.targets, msg, [&|| session.in_session(), &|| session.shown_in_session(), &image])
    };
    let Some((refused, open)) = verdict else {
        return false;
    };
    let refused = refused || bundles::late(ctx, msg, Instant::now(), current);
    if !refused && session.outside.get() {
        ctx.timing.fast_let.fetch_add(1, Ordering::Relaxed);
    }
    let would = if refused { model::Verdict::Deny } else { model::Verdict::Allow };
    let sent = would.answer(ctx.mode);
    let answered = if open {
        reply_open(ctx, client, msg, sent)
    } else {
        reply_auth(ctx, client, msg, sent)
    };
    if !answered {
        return false;
    }
    // After the reply. The first answer says so on stderr; the totals are
    // printed at shutdown.
    if ctx.timing.fast.fetch_add(1, Ordering::Relaxed) == 0 {
        model::stderr_line!("guardd: fell behind; late messages are answered from their paths alone (fail-closed)");
    }
    if sent == Answer::Deny {
        ctx.timing.fast_denied.fetch_add(1, Ordering::Relaxed);
    }
    ctx.writer.counts().answered_late(refused);
    true
}

/// The fail-closed path's verdict on a message, from its paths and inodes
/// alone: whether it is refused, and whether it is an open, which takes a
/// flags answer. None for an event the path does not answer, an exec among
/// them. Without the index (`ix`), files known only by inode are not
/// recognised; `known_socket` says a socket, by volume and inode, is a
/// terminal multiplexer's, as R-016 knows them; `places` are the sockets
/// made outside every session that R-018 keeps, which without them are not
/// recognised; `targets` are the files dotfile links lead to.
///
/// What the normal path decides only with lineage or a look at the disk is
/// decided here so: a mount or a remount is refused whenever it covers a
/// protected or startup place, and whenever a process not running as root
/// makes it, as a session's process does; a connect to a socket not shaped like
/// a multiplexer's is refused only when R-016 already knows it as one, as no
/// process is listed late, and so for an SSH agent's socket only when
/// it is known; a bind where an SSH agent's socket belongs is refused to all
/// but launchd ([`late_bind_refused`]); and a socket's place is kept only for a
/// socket R-016 or R-018 already knows, or one at a multiplexer's path, refused
/// to a person's account alone, as `person` tells an effective user
/// ([`late_socket_removed`], [`late_moves_place`]). A write of a place refused
/// late only to a session is refused unless the requester is shown to be
/// outside every session ([`late_planted`]). No mounted copy is consulted: a
/// read through one is judged by its own path alone, since refusing it here
/// would refuse every process's, `backupd`'s among them.
fn late_verdict(
    mut ix: Option<&mut policy::Index>,
    known_socket: &dyn Fn((u64, u64)) -> bool,
    (places, person): (Option<&policy::outside::Places>, &dyn Fn(u32) -> bool),
    targets: &Targets,
    msg: &Message,
    [in_session, shown, makes_image]: [&dyn Fn() -> bool; 3],
) -> Option<(bool, bool)> {
    let asker = msg.process().audit_token();
    let (pid, euid) = (asker.pid(), asker.euid());
    let ix = &mut ix;
    let reached = |ix: &Option<&mut policy::Index>, event: EventKind, from: &str, from_id: (u64, u64), to: &str, to_id: Option<(u64, u64)>| {
        let planted_at = |id: (u64, u64)| ix.as_deref().and_then(|ix| ix.planted_at(id.0, id.1)).map(str::to_owned);
        !targets_reached(targets, &planted_at, event, (from, from_id), (to, to_id)).is_empty()
    };
    Some(match msg.event()? {
        Event::AuthOpen(o) => {
            let f = o.file();
            let path = record::lossy(f.path());
            let planting = policy::open_writes(o.fflag()) && (late_planted(&path, in_session) || late_planted_alias(ix, file_id(&f), in_session));
            let secret = policy::reads::reads_secret(&path, o.fflag());
            let asker = msg.process();
            let sshd = !policy::open_writes(o.fflag())
                && sign_in_read(&path, (asker.signing_id().to_str(), asker.is_platform_binary(), asker.original_ppid()), shown);
            let s = f.stat();
            let disk = crate::input::disk_late(policy::open_writes(o.fflag()), (&path, s.st_mode.into(), s.st_rdev as u32), shown, makes_image);
            (planting || secret || disk || late_file_refused(ix, &path, file_id(&f), policy::protected, &|| !sshd && in_session()), true)
        }
        Event::AuthUipcConnect(c) => {
            let f = c.file();
            let path = record::lossy(f.path());
            let terminal = policy::outside::multiplexer(&path).is_some() || known_socket(file_id(&f));
            (terminal || late_file_refused(ix, &path, file_id(&f), policy::guarded, in_session), false)
        }
        Event::AuthUipcBind(b) => {
            let path = join(&b.dir(), b.filename());
            (late_bind_refused(ix, &path, pid) || late_takes_place(places, EventKind::AuthUipcBind, &path, false, person(euid)), false)
        }
        Event::AuthLink(l) => {
            let s = l.source();
            let (from, to) = (record::lossy(s.path()), join(&l.target_dir(), l.target_filename()));
            let moved = late_move_refused(ix, (&from, file_id(&s)), (&to, None), is_folder(&s), in_session);
            let terminal = late_moves_terminal(known_socket, EventKind::AuthLink, (&from, file_id(&s), is_socket(&s), is_folder(&s)), (&to, None, None));
            let onto = reached(ix, EventKind::AuthLink, &from, file_id(&s), &to, None);
            let taken = late_takes_place(places, EventKind::AuthLink, &to, false, person(euid));
            (moved || terminal || onto || taken || late_ends_refused(&Ends::of(EventKind::AuthLink, &from, &to, &s), in_session), false)
        }
        Event::AuthRename(r) => {
            let s = r.source();
            let from = record::lossy(s.path());
            let (to, existing) = rename_destination(&r);
            let moved = late_move_refused(ix, (&from, file_id(&s)), (&to, existing), is_folder(&s), in_session);
            let far = (to.as_str(), existing, rename_replaces_socket(&r));
            let terminal = late_moves_terminal(known_socket, EventKind::AuthRename, (&from, file_id(&s), is_socket(&s), is_folder(&s)), far);
            let near = (from.as_str(), file_id(&s), is_socket(&s), is_folder(&s));
            let place = late_moves_place(places, EventKind::AuthRename, near, (&to, existing, far.2.is_some()), person(euid));
            let onto = reached(ix, EventKind::AuthRename, &from, file_id(&s), &to, existing);
            let taken = late_takes_place(places, EventKind::AuthRename, &to, false, person(euid));
            (moved || terminal || place || onto || taken || late_ends_refused(&Ends::of(EventKind::AuthRename, &from, &to, &s), in_session), false)
        }
        Event::AuthClone(c) => {
            let s = c.source();
            let (from, to) = (record::lossy(s.path()), join(&c.target_dir(), c.target_name()));
            let moved = late_move_refused(ix, (&from, file_id(&s)), (&to, None), is_folder(&s), in_session);
            let onto = reached(ix, EventKind::AuthClone, &from, file_id(&s), &to, None);
            let taken = late_takes_place(places, EventKind::AuthClone, &to, false, person(euid));
            (moved || onto || taken || late_ends_refused(&Ends::of(EventKind::AuthClone, &from, &to, &s), in_session), false)
        }
        Event::AuthExchangeData(x) => {
            let (s, other) = (x.file1(), x.file2());
            let (from, to) = (record::lossy(s.path()), record::lossy(other.path()));
            let moved = late_move_refused(ix, (&from, file_id(&s)), (&to, Some(file_id(&other))), is_folder(&s), in_session);
            let far = (to.as_str(), Some(file_id(&other)), socket_owner(&other));
            let terminal = late_moves_terminal(known_socket, EventKind::AuthExchangedata, (&from, file_id(&s), is_socket(&s), is_folder(&s)), far);
            let near = (from.as_str(), file_id(&s), is_socket(&s), is_folder(&s));
            let place = late_moves_place(places, EventKind::AuthExchangedata, near, (&to, far.1, far.2.is_some()), person(euid));
            let onto = reached(ix, EventKind::AuthExchangedata, &from, file_id(&s), &to, Some(file_id(&other)));
            (moved || terminal || place || onto || late_ends_refused(&Ends::of(EventKind::AuthExchangedata, &from, &to, &s), in_session), false)
        }
        Event::AuthCreate(c) => match create_target(&c) {
            (Some(p), symlink, _) => {
                let link = symlink && late_link_in(&p, in_session);
                let taken = late_takes_place(places, EventKind::AuthCreate, &p, symlink, person(euid));
                (late_put(&p, symlink, in_session) || link || taken || targets.at(&p).is_some(), false)
            }
            (None, _, _) => (false, false),
        },
        Event::AuthTruncate(t) => {
            let f = t.target();
            let path = record::lossy(f.path());
            let removed = late_removal_refused(ix, &path, file_id(&f), in_session) || targets.at(&path).is_some();
            (late_planted(&path, in_session) || late_planted_alias(ix, file_id(&f), in_session) || removed, false)
        }
        Event::AuthCopyFile(c) => {
            let to = copy_destination(&c);
            let over_file = c.target_file();
            let over = over_file.as_ref().map(file_id);
            let reached = over.is_some_and(|id| late_planted_alias(ix, id, in_session) || late_removal_refused(ix, &to, id, in_session));
            // A socket a copy is put over, as its deletion.
            let socket = over_file.as_ref().is_some_and(|f| late_socket_removed(known_socket, places, &to, (file_id(f), is_socket(f)), person(euid)));
            // The source, as a read of it would be refused late.
            let from = c.source();
            let source = record::lossy(from.path());
            let read = late_file_refused(ix, &source, file_id(&from), policy::protected, in_session) || policy::reads::reads_secret(&source, FREAD);
            let taken = late_takes_place(places, EventKind::AuthCopyfile, &to, false, person(euid));
            (late_planted(&to, in_session) || reached || read || taken || socket || targets.at(&to).is_some(), false)
        }
        Event::AuthUnlink(u) => {
            let f = u.target();
            let path = record::lossy(f.path());
            let socket = late_socket_removed(known_socket, places, &path, (file_id(&f), is_socket(&f)), person(euid));
            (late_removal_refused(ix, &path, file_id(&f), in_session) || targets.at(&path).is_some() || socket, false)
        }
        Event::AuthMount(m) => {
            let point = volumes::mount_of(m.statfs()).point;
            (policy::mount::covers(&point).is_some() || msg.process().audit_token().euid() != 0, false)
        }
        Event::AuthRemount(m) => {
            let point = volumes::mount_of(m.statfs()).point;
            (policy::mount::covers(&point).is_some() || msg.process().audit_token().euid() != 0, false)
        }
        _ => return None,
    })
}

/// Whether `(dev, ino)` at `path` is a file the index knows, by inode or as
/// an expected clone, and one refused late ([`late_kept`]); with no index,
/// none is.
fn known(ix: &mut Option<&mut policy::Index>, (dev, ino): (u64, u64), path: &str, in_session: &dyn Fn() -> bool) -> bool {
    late_kept(ix.as_deref_mut().and_then(|ix| ix.recognise(dev, ino, path)).map(|(p, _)| p), in_session)
}

/// Whether a late read of `path` is `sshd`'s of what it takes a sign-in with:
/// refusing it would keep an administrator out of a machine that is behind. By
/// Apple's own, started by launchd, which lineage may not have placed, and never
/// one shown to be in a session, whose `sshd -t -f FILE` prints a file's lines.
/// `asker` is its signing identifier, whether it is a platform binary, and the
/// process that first started it.
fn sign_in_read(path: &str, asker: (Option<&str>, bool, i32), shown: &dyn Fn() -> bool) -> bool {
    let (id, platform, first_parent) = asker;
    first_parent == 1 && policy::apple_sshd(id, platform) && policy::system::sign_in_key(path) && !shown()
}

/// Whether a file of `p`'s kind is refused late: to anyone, but for what the
/// system and the developer's own mail and messages apps open all the time
/// (`policy::opened_all_day`), which is let through to a requester shown to be
/// outside every session; an `sshd` taking a sign-in is let through
/// ([`sign_in_read`]).
fn late_kept(p: Option<policy::Protected>, in_session: &dyn Fn() -> bool) -> bool {
    p.is_some_and(|p| !policy::opened_all_day(p) || in_session())
}

/// [`policy::guarded`] for a file whose inode is to be noted: not a mail
/// store's or a message's, which would push the credentials out of the index
/// (`policy::records::one_of_many`) and keep an attachment the developer saves
/// from being read under its new name.
fn known_by_inode(path: &str) -> Option<policy::Protected> {
    policy::guarded(path).filter(|p| p.rule != policy::records::RULE || !policy::records::one_of_many(path))
}

/// Whether the files in the folder at `path` are noted by inode when it moves
/// or is cloned: in any folder but one of a mail store or of messages, whether
/// the folder is itself protected by its path, as a password store is, or not.
fn notes_files_in(path: &str) -> bool {
    policy::guarded(path).is_none() || known_by_inode(path).is_some()
}

/// Whether a late open or connect must be refused: its path is protected
/// (`protected_path` is `policy::protected` for an open, `policy::guarded`
/// for a connect), or the file is known by inode or as an expected clone.
fn late_file_refused(
    ix: &mut Option<&mut policy::Index>,
    path: &str,
    id: (u64, u64),
    protected_path: fn(&str) -> Option<policy::Protected>,
    in_session: &dyn Fn() -> bool,
) -> bool {
    late_kept(protected_path(path), in_session) || known(ix, id, path, in_session)
}

/// Whether a late link, rename, clone or exchange must be refused: either
/// end is protected, or holds protected files when a folder moves, by its
/// path or as a file already known, or holds an SSH agent's socket the
/// index knows. This covers everything the normal path's `policy::decide_move`
/// and its agent-socket folders can deny. `destination` carries the inode of a
/// file a rename replaces, or of an exchange's other file.
fn late_move_refused(
    ix: &mut Option<&mut policy::Index>,
    (source, source_id): (&str, (u64, u64)),
    destination: (&str, Option<(u64, u64)>),
    is_dir: bool,
    in_session: &dyn Fn() -> bool,
) -> bool {
    [(source, Some(source_id)), destination].into_iter().any(|(path, id)| {
        late_kept(policy::guarded(path), in_session)
            || (is_dir && late_kept(policy::holds_protected(path), in_session))
            || (is_dir && ix.as_deref().is_some_and(|ix| ix.holds_agent_socket(path)))
            // A folder above a key an `IdentityFile` line names, unless the
            // requester is shown outside every session.
            || (is_dir && ix.as_deref().is_some_and(|ix| ix.holds_identity_key(path)) && in_session())
            || id.is_some_and(|id| known(ix, id, path, in_session))
    })
}

/// Whether a late write to `path` must be refused: it is a file that runs
/// code later, one of `policy::persist`'s places or a preference file
/// `deputy` names, as the worker judges both, and not one of Guard's own,
/// which self-protection decides. Every late arm that writes asks this,
/// through [`late_put`] where a folder may be put.
/// A place refused late only to a session (`late_session_only`), and every
/// such preference file, is refused unless the requester is shown to be
/// outside every session: `in_session` counts one it cannot place as in one
/// ([`SessionAsk`]).
fn late_planted(path: &str, in_session: &dyn Fn() -> bool) -> bool {
    if policy::tamper::is_guard(path) {
        return false;
    }
    // R-043: the privacy database, refused late unless the requester is
    // shown to be outside every session.
    if policy::privacy::is_database(path) {
        return in_session();
    }
    // An account's record, which says what its next login runs. The directory
    // service that writes it for the developer is kept muted.
    if crate::accounts::record_place(path, false) {
        return in_session();
    }
    match policy::persist::planted(path) {
        Some(p) => !p.late_session_only || in_session(),
        None => crate::deputy::runs_later_file(path) && in_session(),
    }
}

/// Whether `(dev, ino)` is a file that runs code later that the start-up
/// scan noted, reached under any name, which a late write must not reach
/// either. Without the index, none is known.
fn late_planted_alias(ix: &Option<&mut policy::Index>, (dev, ino): (u64, u64), in_session: &dyn Fn() -> bool) -> bool {
    ix.as_deref().and_then(|ix| ix.planted_at(dev, ino)).is_some_and(|p| late_planted(p, in_session))
}

/// Whether a late write to `path`, or with `folder` a folder or symbolic
/// link put there, must be refused: it puts a file that runs code later in
/// place (`policy::persist::decide_put`), as [`late_planted`] judges a
/// requester. Guard's own files and the folders above them are
/// self-protection's.
fn late_put(path: &str, folder: bool, in_session: &dyn Fn() -> bool) -> bool {
    let holds = || policy::persist::holds_planted(path).is_some_and(|p| !p.late_session_only || in_session());
    late_planted(path, in_session)
        || (folder && !policy::tamper::holds_guard(path) && holds())
        || (folder && crate::deputy::runs_later_folder(path) && in_session())
        || (folder && policy::privacy::holds_database(path) && in_session())
        || (folder && crate::accounts::record_place(path, true) && in_session())
}

/// Whether a late link, rename, clone or exchange must be refused for what
/// it puts in place or takes away beyond a protected file (`move_layers`):
/// a file that runs code later at either end it judges, a link made in or
/// at a folder that holds credentials, or another name for a file a script
/// may not read.
fn late_ends_refused(e: &Ends<'_>, in_session: &dyn Fn() -> bool) -> bool {
    late_put(e.destination, e.puts_folder(), in_session)
        || e.source_written().is_some_and(|folder| late_put(e.source, folder, in_session))
        || (e.aliases() && late_link_in(e.destination, in_session))
        || policy::reads::moves_secret(e.source, e.destination, e.folder)
}

/// Whether a late link made at `path` is refused for the credential folder
/// it lies in; in a mail store, where a delivery links each message into
/// place, unless the requester is shown to be outside every session.
fn late_link_in(path: &str, in_session: &dyn Fn() -> bool) -> bool {
    policy::in_credential_folder(path).is_some_and(|p| p.rule != policy::records::RULE || in_session())
}

/// The late path's question whether the requester is in a session, asked
/// only at a place refused late only to one: `ask`
/// answers, Some(false) only for a requester shown to be outside every
/// session, which is noted, so that a write let through for that alone is
/// counted; one it cannot tell is taken as in a session.
struct SessionAsk<F: Fn() -> Option<bool>> {
    ask: F,
    outside: Cell<bool>,
}

impl<F: Fn() -> Option<bool>> SessionAsk<F> {
    fn new(ask: F) -> Self {
        SessionAsk { ask, outside: Cell::new(false) }
    }

    fn in_session(&self) -> bool {
        let outside = (self.ask)() == Some(false);
        if outside {
            self.outside.set(true);
        }
        !outside
    }

    /// Whether the requester is shown to be in a session: one it cannot tell
    /// is not, for what launchd's own children do, which are never placed.
    fn shown_in_session(&self) -> bool {
        (self.ask)() == Some(true)
    }
}

/// Whether a late unlink or truncate, or copy over, must be refused: the
/// file is a protected credential or an SSH agent's socket, by its
/// path or as a file already known by inode or expected.
fn late_removal_refused(ix: &mut Option<&mut policy::Index>, path: &str, (dev, ino): (u64, u64), in_session: &dyn Fn() -> bool) -> bool {
    late_kept(policy::guarded(path), in_session)
        || ix.as_deref_mut().is_some_and(|ix| {
            ix.recognise(dev, ino, path)
                .is_some_and(|(p, at)| p == policy::AGENT_SOCKET || late_kept(policy::protected_file(&at), in_session))
        })
}

/// On the late path: whether a late bind at `path`, by the process `pid`,
/// must be refused: where an SSH agent's socket belongs, at a path
/// `policy::agent_socket` knows or where one known outside any session was
/// bound or is expected, whoever asks, since who asks cannot be told
/// without lineage. Not launchd's, pid 1, which is never in a session and
/// binds the socket of the developer's own agent's job at each login.
fn late_bind_refused(ix: &Option<&mut policy::Index>, path: &str, pid: i32) -> bool {
    pid != 1 && at_agent_path(ix.as_deref(), path)
}

/// Whether `path` is where an SSH agent's socket belongs: a path
/// `policy::agent_socket` knows, or where the index has one known outside
/// any session bound or expected; without the index, by path alone.
fn at_agent_path(ix: Option<&policy::Index>, path: &str) -> bool {
    policy::agent_socket(path).is_some() || ix.is_some_and(|ix| ix.agent_bound_at(path))
}

/// On the late path: whether a link, rename or exchange moves a terminal
/// multiplexer's socket, known by a multiplexer's path or as one R-016 knows,
/// at either end it moves (`from`, with whether it is a socket and whether a
/// folder; `to`, with the owner of a socket a rename replaces or an exchange
/// swaps with), or renames a folder that holds such sockets. Refused whoever
/// asks; what only a listing of processes could find is not looked for here.
fn late_moves_terminal(
    known_socket: &dyn Fn((u64, u64)) -> bool,
    event: EventKind,
    (from, from_id, socket, folder): (&str, (u64, u64), bool, bool),
    (to, to_id, to_socket): (&str, Option<(u64, u64)>, Option<u32>),
) -> bool {
    let terminal = |path: &str, id: (u64, u64)| policy::outside::multiplexer(path).is_some() || known_socket(id);
    let swaps = matches!(event, EventKind::AuthRename | EventKind::AuthExchangedata);
    (socket && event != EventKind::AuthClone && terminal(from, from_id))
        || (swaps && to_socket.is_some() && to_id.is_some_and(|id| terminal(to, id)))
        || (swaps && folder && multiplexer_folder(from))
}

/// A socket's place on the late path: whether a deletion of the file at
/// `path`, `id`, which is a socket (`socket`), by a process of a person's
/// account or not (`person`, [`person_account`]), must be refused: it is a
/// multiplexer's socket, by a multiplexer's path or as one R-016 knows
/// (`known_socket`), or one R-018 keeps as a place (`places`). Who asks
/// cannot be told without lineage, so it is refused to every process of a
/// person's account, the accounts sessions run as, the developer's
/// included; never to root's or another of macOS's own accounts, launchd's
/// and the system's daemons among them, which remove the sockets of what
/// they end. What only a listing of processes could find is not looked for
/// here.
fn late_socket_removed(
    known_socket: &dyn Fn((u64, u64)) -> bool,
    places: Option<&policy::outside::Places>,
    path: &str,
    (id, socket): ((u64, u64), bool),
    person: bool,
) -> bool {
    let terminal = policy::outside::multiplexer(path).is_some() || known_socket(id);
    person && socket && (terminal || places.is_some_and(|p| p.known_at(id.0, id.1, path)))
}

/// R-018 on the late path: whether a rename or exchange (`event`) by a
/// process of a person's account or not (`person`) must be refused because
/// it moves a socket R-018 keeps as a place, at either end (`from`, with
/// whether it is a socket and whether a folder; `to`, with the inode of what
/// is there and whether that is a socket), or a folder that holds one, as
/// [`moves_place`] refuses a session; refused to a person's account alone,
/// as [`late_socket_removed`].
fn late_moves_place(
    places: Option<&policy::outside::Places>,
    event: EventKind,
    from: (&str, (u64, u64), bool, bool),
    to: (&str, Option<(u64, u64)>, bool),
    person: bool,
) -> bool {
    person
        && places.is_some_and(|p| {
            let (kept, held) = place_moved(p, event, from, to);
            kept || held
        })
}

/// Whether the folder `path` is one a terminal multiplexer keeps its server
/// sockets in: a `tmux-UID` folder, a GNU screen `S-USER` folder, or
/// `~/.screen` (`policy::outside::multiplexer`).
fn multiplexer_folder(path: &str) -> bool {
    policy::outside::multiplexer(&format!("{}/_", path.trim_end_matches('/'))).is_some()
}

/// `FREAD` from `sys/fcntl.h`: the flags of an open that reads, which a
/// copy's source is judged as.
const FREAD: i32 = 0x0001;

/// The path a create makes or replaces, and whether it makes a symbolic
/// link.
fn create_target(c: &EventCreate<'_>) -> (Option<String>, bool, u64) {
    match c.destination() {
        Some(EventCreateDestinationFile::ExistingFile { file, .. }) => (Some(record::lossy(file.path())), false, file_id(&file).0),
        // Unverified on a running kernel: that symlink(2) reaches AUTH_CREATE
        // as a new path whose mode carries the file type, S_IFLNK, as
        // mkdir's carries S_IFDIR. Without the type, a symbolic link is
        // judged as a plain file is.
        Some(EventCreateDestinationFile::NewPath { directory, filename, mode, .. }) => {
            (Some(join(&directory, filename)), mode & libc::S_IFMT == libc::S_IFLNK, file_id(&directory).0)
        }
        _ => (None, false, 0),
    }
}

/// Whether a create makes a folder, by the type its mode carries.
fn makes_folder(c: &EventCreate<'_>) -> bool {
    matches!(c.destination(), Some(EventCreateDestinationFile::NewPath { mode, .. }) if mode & libc::S_IFMT == libc::S_IFDIR)
}

/// The two ends of a link, rename, clone or exchange, and what is moved,
/// as Endpoint Security reports them.
struct Ends<'a> {
    event: EventKind,
    source: &'a str,
    destination: &'a str,
    /// The source is a folder.
    folder: bool,
    /// The source is a symbolic link.
    symlink: bool,
    /// The source has another name besides this one: a hard link.
    other_names: bool,
}

impl<'a> Ends<'a> {
    /// Unverified on a running kernel: that the source's stat describes the
    /// thing moved itself, a symbolic link as a link (S_IFLNK) rather than
    /// what it points to, and a folder as a folder. A folder's destination is
    /// judged by the source's type, so whether the destination is reported as
    /// a folder does not matter.
    fn of(event: EventKind, source: &'a str, destination: &'a str, f: &File<'_>) -> Ends<'a> {
        Ends {
            event,
            source,
            destination,
            folder: is_folder(f),
            symlink: is_symlink(f),
            other_names: f.stat().st_nlink > 1,
        }
    }

    /// What lands at the destination is another name for a file or a
    /// symbolic link, which a credential written there would be written
    /// through: a hard link, but for the old `known_hosts`, a hard-linked file
    /// or a symbolic link renamed there, or a symbolic link cloned there.
    fn aliases(&self) -> bool {
        match self.event {
            EventKind::AuthLink => !self.keeps_known_hosts(),
            EventKind::AuthRename => !self.folder && (self.symlink || self.other_names),
            EventKind::AuthClone => self.symlink,
            _ => false,
        }
    }

    /// The link OpenSSH keeps the old `known_hosts` by, of a plain file with no
    /// other name.
    fn keeps_known_hosts(&self) -> bool {
        self.event == EventKind::AuthLink && !self.folder && !self.symlink && !self.other_names && policy::keeps_known_hosts(self.source, self.destination)
    }

    /// Whether the destination is judged as a folder put there: a folder or
    /// a symbolic link is.
    fn puts_folder(&self) -> bool {
        self.folder || self.symlink
    }

    /// Whether the source is judged as written, and if so whether as a
    /// folder: a hard link gives it a name to be written by, a rename takes
    /// it, or a folder of them, away, and an exchange puts the other end in
    /// its place. A clone leaves it as it was.
    ///
    /// A swap by renamex_np(2) with RENAME_SWAP was reported, in the macOS 26
    /// and 27 VMs, as two renames, each onto what is there, one each way.
    /// Nothing in either says it is a swap, so what the destination held is
    /// judged at the source's path by [`tree_moved`], as if one were all that
    /// is told. exchangedata(2) takes two files, and APFS is not known to
    /// support it.
    fn source_written(&self) -> Option<bool> {
        match self.event {
            EventKind::AuthLink => Some(false),
            EventKind::AuthRename | EventKind::AuthExchangedata => Some(self.folder),
            _ => None,
        }
    }
}

/// What a move finds at its destination, for whose each folder is from then
/// on: a folder or a symbolic link there may be put at the source's name.
#[derive(Clone, Copy, Debug)]
struct Far {
    there: policy::persist::There,
    folder: bool,
    link: bool,
}

impl Far {
    /// `there` is the file there, with whether it is a folder and whether a
    /// symbolic link. One that is the source itself, by a name spelt
    /// otherwise, is nothing more there.
    fn of(there: Option<(u64, u64)>, source: (u64, u64), folder: bool, link: bool) -> Far {
        match there.filter(|id| *id != source) {
            Some(_) => Far { there: policy::persist::There::Something, folder, link },
            None => Far { there: policy::persist::There::Nothing, folder: false, link: false },
        }
    }
}

/// The path a copy writes.
fn copy_destination(c: &endpoint_sec::EventCopyFile<'_>) -> String {
    match c.target_file() {
        Some(f) => record::lossy(f.path()),
        None => join(&c.target_dir(), c.target_name()),
    }
}

/// A rename's destination path, and its inode if it already exists.
fn rename_destination(r: &endpoint_sec::EventRename<'_>) -> (String, Option<(u64, u64)>) {
    match r.destination() {
        Some(EventRenameDestinationFile::ExistingFile { file, .. }) => (record::lossy(file.path()), Some(file_id(&file))),
        Some(EventRenameDestinationFile::NewPath { directory, filename, .. }) => (join(&directory, filename), None),
        _ => (String::new(), None),
    }
}

/// The owner of the file a rename replaces, if it replaces a socket.
fn rename_replaces_socket(r: &endpoint_sec::EventRename<'_>) -> Option<u32> {
    match r.destination() {
        Some(EventRenameDestinationFile::ExistingFile { file, .. }) => socket_owner(&file),
        _ => None,
    }
}

/// Whether the file a rename replaces is a symbolic link.
fn rename_replaces_link(r: &endpoint_sec::EventRename<'_>) -> bool {
    match r.destination() {
        Some(EventRenameDestinationFile::ExistingFile { file, .. }) => is_symlink(&file),
        _ => false,
    }
}

/// The file a rename finds at its destination, if one is there: when it was
/// made and whether it is a folder. Whether it is the source itself is
/// settled by `on_move`, which knows both ends' inodes.
fn rename_replaces(r: &endpoint_sec::EventRename<'_>) -> Option<There> {
    match r.destination() {
        Some(EventRenameDestinationFile::ExistingFile { file, .. }) => Some(There { born: born(&file), folder: is_folder(&file), itself: false, moves: false }),
        _ => None,
    }
}

fn on_exec(
    ctx: &Ctx,
    client: RawClient,
    msg: &Message,
    exec: &EventExec<'_>,
    kind: EventKind,
    entry: Instant,
) {
    // Look up. The new image is the exec's target. The message's process is
    // the image that called exec (often xpcproxy), so it gives only the
    // prior token that links the two images of one process.
    let target = exec.target();
    let actor = msg.process();
    let token = model_token(&target.audit_token());
    let parent_token = target.parent_audit_token().map(|t| model_token(&t));
    let path = target.executable().path().to_string_lossy();
    let signing_id = target.signing_id().to_string_lossy();
    let team_id = target.team_id().to_string_lossy();
    // Read before the reply, so a script whose environment starts a session
    // is under the boundary from its first open.
    let npm_event = record::npm_lifecycle_event(exec.envs());
    let build_env = record::build_env(exec.envs());
    let dyld_env = record::dyld_env(exec.envs());
    // The script it runs, for the agents that are scripts: the one its
    // first line names, or an interpreter's script argument among the
    // arguments read whole (`script_args_of`).
    let script_file = exec.script().map(|f| record::lossy(f.path()));
    let first_args: Vec<String> = match script_file {
        None if lineage::is_interpreter(&path) => script_args(exec),
        _ => Vec::new(),
    };
    let arg = lineage::script_argument(&path, &first_args);
    // A relative script argument names a file from the working directory.
    let script_path = arg.and_then(|a| lineage::script_path(a, exec.cwd().map(|f| record::lossy(f.path())).as_deref()));
    let script = script_file.as_deref().or(script_path.as_deref());
    let prior_token = model_token(&actor.audit_token());
    // Whether the new image is a script agent's own process turns on its
    // script's real path. Endpoint Security's script file is one already.
    // An interpreter's script argument is resolved here, which reads the
    // disk, only at the commit, once the exec has happened, so never
    // against its own AUTH deadline; and only for an absolute path, when
    // the image it replaces is the agent's own, so no tool in the session
    // can ask for it. A helper resolves it, never on a volume that is
    // not local, within `helper::CALL_WAIT`; one not resolved in time
    // leaves the new image not the agent's own, the strict form. The lookup
    // runs outside the tracker's lock, which self-protection's handler also
    // takes, and raises no message guardd must answer, since both clients
    // mute guardd itself (`serve`, `tamper::start`).
    let resolved = match (kind, &script_file, arg) {
        (EventKind::AuthExec, _, _) | (_, Some(_), _) | (_, None, None) => None,
        (_, None, Some(arg)) => {
            let own = arg.starts_with('/') && lock(&ctx.tracker).is_own(prior_token.key);
            own.then(|| ctx.fs().real_script(arg)).flatten()
        }
    };
    let platform = target.is_platform_binary();
    let e = Exec {
        token,
        prior_token: Some(prior_token),
        parent_token,
        path: &path,
        signing_id: (!signing_id.is_empty()).then_some(&*signing_id),
        team_id: (!team_id.is_empty()).then_some(&*team_id),
        npm_lifecycle_event: npm_event.as_deref(),
        build_env: build_env.as_deref(),
        script,
        real_script: script_file.as_deref().or(resolved.as_deref()),
        dyld_env,
        platform,
        file: None,
    };
    // Before lineage hears of the exec, so that the login's program inherits
    // the session. Its notice, where AUTH_EXEC came first, has nothing to add.
    if (kind == EventKind::AuthExec || ctx.exec_events == ExecEvents::Notify)
        && crate::back_in::login_runs((&actor.signing_id().to_string_lossy(), actor.is_platform_binary()), (&signing_id, platform))
    {
        crate::back_in::keep(&ctx.tracker, prior_token, parent_token);
    }
    // AUTH_EXEC only notes the exec, beside committing an earlier one whose
    // notice was lost: it may yet be refused, here or by another client.
    // NOTIFY_EXEC, once it has happened, commits it; where AUTH_EXEC is
    // subscribed too, that is all NOTIFY_EXEC is for.
    let agent = match kind {
        EventKind::AuthExec => lock(&ctx.tracker).on_auth_exec(&e),
        _ => lock(&ctx.tracker).on_exec(&e),
    };
    // Once it has happened, whoever answered it and whatever was answered.
    if let Some((ran, tag)) = ctx.ran.as_ref().zip(agent.as_ref()).filter(|_| kind == EventKind::NotifyExec) {
        lock(ran).note(tag, &process_info(&target), sockets::flows::continuous(msg.raw_mach_time()), Instant::now());
    }
    notice_exec(&ctx.noticed, agent.as_ref(), exec.envs());
    // The account a session's program runs as is a person's.
    if agent.is_some() {
        let mut accounts = lock(&ctx.layers.accounts);
        if accounts.len() < ACCOUNTS {
            accounts.insert(token.users.euid);
        }
    }
    if kind == EventKind::NotifyExec && ctx.exec_events == ExecEvents::Auth {
        return;
    }

    // Only an AUTH_EXEC inside a session is judged; any other exec is
    // answered at once. Arguments are read only where that decision or the
    // record needs them: a session's launchctl, shutdown, osascript, open,
    // crontab, at, dscl, sudo, security, hdiutil, diskutil, tmutil, mount or rm,
    // and a run of the marker, whose nonce the record keeps.
    let program = policy::tamper::program(e.path, e.signing_id, platform);
    let run = policy::outside::run(e.path, e.signing_id, platform);
    let mounter = policy::mount::mounter(e.path, e.signing_id, platform);
    // The account tools, defaults and sysdiagnose, judged by their arguments
    // too.
    let account = crate::accounts::tool(e.path, e.signing_id, platform);
    let defaults = crate::prefs::runs_defaults(e.path, e.signing_id, platform);
    let sysdiagnose = crate::deputy::runs_sysdiagnose(e.path, e.signing_id, platform);
    let settings = crate::settings::tool(e.path, e.signing_id, platform);
    let judged = kind == EventKind::AuthExec && agent.is_some();
    // R-042: the program's mode and owner, as its file has them, read only
    // for a session's exec; the caller's own user is where it stands before
    // a set-user-ID bit changes it.
    let elevate = judged.then(|| {
        let file = target.executable();
        let st = file.stat();
        crate::elevate::Facts { path: e.path, signing_id: e.signing_id, platform, mode: u32::from(st.st_mode), owner: st.st_uid, caller: prior_token.users.euid }
    });
    let by_arguments = program.is_some()
        || run.is_some()
        || mounter.is_some()
        || account.is_some()
        || defaults
        || sysdiagnose
        || settings.is_some()
        || elevate.as_ref().is_some_and(|f| f.tool().is_some());
    let rm = judged && policy::bulk::home::given(e.path, &record::read_args(exec.args().take(2)).kept).is_some();
    let args = match (judged && (by_arguments || rm)) || e.path.rsplit('/').next() == Some("marker") {
        true => record::read_args_for(exec.args(), rm || crate::settings::wide(settings, run)),
        false => record::Args::default(),
    };
    // With a refused run of a mounting program, where the mount would have
    // gone, for its block (`feed::mount_run`).
    let (decision, mount_place) = match (&agent, kind) {
        (Some(tag), EventKind::AuthExec) => {
            let cwd = exec.cwd().map(|f| record::lossy(f.path()));
            let by_image_maker = policy::settings::image_maker(actor.signing_id().to_str(), actor.is_platform_binary());
            let ran = crate::settings::Ran { cwd: cwd.as_deref(), root: token.users.euid == 0, by_image_maker };
            let d = exec_decision(ctx, tag, &args, &e, (program, run), (account, defaults, sysdiagnose, settings), (ran, elevate.as_ref()));
            if d.would != Verdict::Deny && crate::settings::makes_image(settings, &args, ran) {
                lock(&ctx.layers.reached).formats(token.key);
            }
            match mounter {
                Some(m) if d.would != Verdict::Deny => {
                    let kept = |p: &str| lock(&ctx.layers.places).holds(p);
                    match policy::mount::decide_run(m, &args.kept, args.whole, cwd.as_deref(), &kept, Some(tag)) {
                        (refused, place) if refused.rule.is_some() => (refused, place),
                        _ => record_mounted_over(&ctx.layers, &policy::mount::points(m, &args.kept, args.whole, cwd.as_deref()), tag).unwrap_or((d, None)),
                    }
                }
                _ => (d, None),
            }
        }
        _ => (policy::decide(kind, agent.as_ref()), None),
    };
    // R-014: an rm of a home folder, and which, before it can start.
    let home = agent.as_ref().filter(|_| rm && decision.would != Verdict::Deny).and_then(|tag| {
        let cwd = exec.cwd().map(|f| record::lossy(f.path()));
        let given = policy::bulk::home::given(e.path, &args.kept)?;
        policy::bulk::home::targets(policy::Platform::MacOs, (given, args.whole), cwd.as_deref(), str::to_owned).find(|at| !lock(&ctx.layers.trees).made_by(tag, at))
    });
    let decision = if home.is_some() { policy::bulk::home::REFUSED } else { decision };
    let asked = match agent.as_ref().filter(|_| judged && run == Some(policy::outside::Run::Security)) {
        Some(tag) => saved_password(ctx, &actor, &args, tag),
        None => policy::Decision::ALLOW,
    };
    let asked_with = (asked.would == Verdict::Log).then(|| args.clone());
    let (decision, one_password) = crate::saved::on_top(decision, asked);
    let (decision, refused) = ctx.judged(decision, agent.as_ref());
    // R-042's record keeps what `policy::elevate` writes, and none of the
    // arguments' values, which `record::build` leaves out for any such rule.
    let rooted = elevate.as_ref().filter(|_| decision.rule == Some(policy::elevate::RULE)).map(|f| crate::elevate::record_args(f, &args));
    let sent = if kind.is_auth() { decision.would.answer(ctx.mode) } else { Answer::Allow };
    // Answered by the watchdog instead: lineage has it, the record would not
    // say what was sent, and the watchdog counted it.
    if kind.is_auth() && !reply_auth(ctx, client, msg, sent) {
        return;
    }
    // The "use" signal: whether this exec passed a watched decoy's own secret
    // whole, read only now, after the reply, since the answer must never wait
    // on it (scanning before the reply would let a session stall every
    // process's own answers behind one hostile exec on the single serial
    // worker). No kind restriction here: the early return above already
    // drops NotifyExec's own, separate delivery of the same exec
    // whenever AuthExec was also subscribed (`ctx.exec_events ==
    // ExecEvents::Auth`), so by this point there is never a duplicate to
    // avoid; restricting to AuthExec here as well would switch the whole check
    // off in `ExecEvents::Notify` mode, where AuthExec never arrives at all.
    let secret_match = secret_exec(&ctx.canaries, agent.as_ref(), exec.args(), exec.envs());
    let ran = agent.as_ref().filter(|_| decision.would != Verdict::Deny).and_then(|tag| look_at_exec(ctx, tag, exec, &path, script, &actor.executable().path().to_string_lossy()));
    let odd = match agent.as_ref().filter(|_| decision.would != Verdict::Deny) {
        Some(tag) if ctx.layers.disguise.is_some() => {
            let given = script.is_none().then(|| given_script(exec, &path)).flatten();
            let script = script.or(given.as_deref());
            let signature = policy::disguise::mac::Signature {
                id: e.signing_id.unwrap_or_default(),
                team: &target.team_id().to_string_lossy(),
                platform,
                adhoc: target.codesigning_flags() & sockets::CS_ADHOC != 0,
            };
            odd_run(ctx, tag, &crate::disguise::Ran { token, path: &path, script, signed: e.signing_id.filter(|_| platform), signature: signature.tell(&path) }, &target.executable())
        }
        _ => None,
    };
    let latency_us = record::micros(entry.elapsed());
    if let Some(tag) = agent.as_ref().filter(|t| t.root_token == token) {
        lock(&ctx.feed).asked.started(target.audit_token().euid(), tag.kind, &tag.session);
    }
    // The exec that starts a session: its project is where it started, or,
    // for a kind that has none, none, so all its changes count (R-014).
    let mut project = None;
    if let Some(tag) = agent.as_ref().filter(|t| t.root_token == token) {
        lock(&ctx.layers.trees).started(tag, parent_token.map(|t| t.key));
        if tag.profile().counted_without_project {
            lock(&ctx.layers.projects).note_without_project(&tag.session, msg.time());
        } else if let Some(cwd) = exec.cwd() {
            let start = record::lossy(cwd.path());
            {
                let mut projects = lock(&ctx.layers.projects);
                projects.note(&tag.session, &start, msg.time());
                project = projects.of(&tag.session).map(record::project_text);
            }
            if let Some(top) = policy::persist::is_agent(tag).then(|| ctx.fs().repository_top(file_id(&cwd).0, &start)).flatten().filter(|top| !lock(&ctx.layers.trees).is_seeded(top)) {
                lock(&ctx.layers.projects).note_top(&tag.session, top);
            }
        }
    }
    let ts = model::rfc3339_utc(SystemTime::now());

    say(ctx, record::human_line(token.key.pid, &path, agent.as_ref()));
    // The exec that starts an agent session: the names of the credential
    // variables that reached it. `guard-launch` removes them, so a session
    // started through it shows none.
    let credential_env = if agent.as_ref().is_some_and(|t| t.root_token == token) {
        record::credential_names(exec.envs())
    } else {
        Vec::new()
    };
    let claimed_package = agent
        .as_ref()
        .filter(|t| t.root_token == token)
        .and_then(|t| lineage::claimed_package(t.kind, &path, exec.envs().map(std::ffi::OsStr::as_encoded_bytes)));
    if !credential_env.is_empty() {
        say(
            ctx,
            format!(
                "{} started an agent session with credential variables in its environment: {}",
                token.key.pid,
                credential_env.join(", ")
            ),
        );
    }
    let seen = Seen {
        event: kind,
        msg_version: msg.version(),
        actor: process_info(&actor),
        target: with_code(
            record::process_info(
                token,
                path.into_owned(),
                record::optional(target.signing_id()),
                record::optional(target.team_id()),
            ),
            &target,
        ),
        parent_token,
        responsible_token: target.responsible_audit_token().map(|t| model_token(&t)),
        args: record::exec_args(args.kept),
        credential_env,
        npm_lifecycle_event: npm_event,
        build_env,
    };
    let outcome = Outcome {
        agent,
        would: decision.would,
        sent,
        rule: decision.rule,
        guard: None,
        latency_us,
    };
    let mut rec = record::build(stamp_of(ctx, msg, ts), seen, outcome);
    if let Some(kept) = rooted {
        rec.args = kept;
    }
    if one_password {
        rec.args = crate::saved::kept();
    }
    if let Some(at) = &home {
        rec.args = vec![policy::bulk::home::HOME.to_owned(), at.clone()];
    }
    rec.project = project;
    rec.claimed_package = claimed_package;
    let mut told = match (&ctx.layers.commands, ran) {
        (Some(c), Some(seen)) => lock(c).tells(&rec, seen),
        _ => Vec::new(),
    };
    told.extend(odd.map(|(tell, file)| crate::disguise::run_record(&rec, tell, &file)));
    if let Some(a) = asked_with.filter(|_| decision.would != Verdict::Deny) {
        told.extend(lock(&ctx.layers.saved).tells(&rec, &asked, &a));
    }
    // The "use" signal, beyond the touch: a decoy's own secret found whole in
    // this exec, marked on the record here (`crate::canaries::used`). An exec
    // another rule already decided falls straight through to the exact same
    // tail below every other exec already reaches (an early return here would
    // skip that tail outright, so `mount_run`'s own block for a refused
    // mounting program, R-001's or R-002's, would never be offered and
    // `blocks_seen` never move for a decoy's value, where the same refusal
    // without one does both). Found with nothing else judging the exec, `used`
    // marks the record R-030's own for the decision log alone and gives a touch
    // to tell instead of a mark that would reach the tail below: a real
    // credential's own identical exec never calls `trip` or `Feed::offer`, so a
    // decoy's doing so, even unseen by a session, would still move the one
    // counter `guard status` answers for every caller, `blocks_seen`, which the
    // tail's own `rec.rule.is_some()` check cannot tell apart from an
    // exec a real rule decided (it would move for a decoy's value in a plain,
    // otherwise unjudged exec, and not for an ordinary value of the same
    // shape). The `say` line is additional, developer-only stderr either way,
    // never reaching any session.
    let mut native_use = None;
    if let Some(decoy) = &secret_match {
        native_use = crate::canaries::used(&mut lock(&ctx.canaries), &mut rec, decoy, crate::feed::now_ms());
        say(
            ctx,
            record::decision_line("used", rec.actor.pid, &rec.actor.path, rec.agent.as_ref(), rec.sent, Some(policy::canary::RULE), &format!("decoy {}", decoy.id)),
        );
    }
    // A refused or told run is a block, for the developer and the agent; a
    // refused run of a mounting program, or an rm of a home folder, is told
    // as what it asked for.
    // A native use, with nothing else deciding the exec, still trips the
    // probing tripwire exactly as a native decoy's own touch does (`trip_use`;
    // without the charge a native use would never trip at all), every time,
    // whatever `used.tell` says; the feed's own touch reply, never a block, is
    // sent only when it does (a flood of this session's own matches
    // must never queue more than one telling at `guardd`'s own end,
    // which `Feed::tell_touch` otherwise reaches once per match, faster
    // than a watcher's bounded queue could ever be drained).
    match native_use {
        Some(used) => {
            trip_use(ctx, &mut rec);
            if used.tell {
                lock(&ctx.feed).tell_touch(&used.touch);
            }
        }
        None if rec.rule.is_some() => {
            trip(ctx, &mut rec, refused);
            let as_asked = mount_place.as_deref().map(|place| crate::feed::mount_run(&rec, place)).or_else(|| home.as_deref().map(|at| crate::feed::home_rm(&rec, at)));
            lock(&ctx.feed).offer(as_asked.as_ref().unwrap_or(&rec), None);
        }
        None => {}
    }
    write(ctx, rec);
    // R-103's, R-045's and R-020's, after the exec's own, never charged to the tripwire.
    for t in told {
        lock(&ctx.feed).offer(&t, None);
        write(ctx, t);
    }
}

/// R-020 for a session's run of security that would print one saved password,
/// by the program that runs it, which is still the image of `actor`.
fn saved_password(ctx: &Ctx, actor: &Process<'_>, args: &record::Args, tag: &AgentTag) -> policy::Decision {
    let (_, own, dyld_env) = lineage_of(ctx, model_token(&actor.audit_token()), actor.parent_audit_token().map(|t| model_token(&t)));
    let (signing_id, team_id) = (actor.signing_id().to_string_lossy(), actor.team_id().to_string_lossy());
    let code = policy::Code { agent_own: own, dyld_env, ..code_of(actor, &signing_id, &team_id) };
    policy::prompt::decide_saved_password(&args.kept, args.whole, Some(tag), &actor.executable().path().to_string_lossy(), &code)
}

/// What a name a session made or moved a file to is told for (R-045), where
/// nothing else decided it.
fn odd_name(ctx: &Ctx, tag: Option<&AgentTag>, decided: &policy::Decision, path: &str) -> Option<policy::disguise::Tell> {
    let state = ctx.layers.disguise.as_ref().filter(|_| decided.rule.is_none())?;
    lock(state).made(tag?, path)
}

/// The script a shell, perl, ruby or osascript is given, as a path from `/`,
/// which lineage does not read since none is an agent's.
fn given_script(exec: &EventExec<'_>, path: &str) -> Option<String> {
    let runner = policy::disguise::mac::Runner::of(path)?;
    let args = script_args(exec);
    lineage::script_path(runner.script(args.get(1..)?)?, exec.cwd().map(|f| record::lossy(f.path())).as_deref())
}

/// R-045's own record of a decoy given such a name, beside the decoy's: a
/// file that is no decoy leaves one, so a session that watches its count of
/// blocks cannot tell the two apart by its absence. `at` is the path the
/// change was asked of, where the decoy's record names the decoy.
fn odd_decoy(ctx: &Ctx, rec: &model::Record, tell: policy::disguise::Tell, at: Option<&str>, (file_id, destination_id): FileIds) {
    let told = crate::disguise::name_record(rec, tell, at);
    match file_id.filter(|_| told.event.is_move()) {
        Some(source) => lock(&ctx.feed).offer_move(&told, source, destination_id),
        None => lock(&ctx.feed).offer(&told, file_id),
    };
    write(ctx, told);
}

/// What a session's run is told for (R-045), with the file it is told of.
fn odd_run(ctx: &Ctx, tag: &AgentTag, ran: &crate::disguise::Ran<'_>, file: &File<'_>) -> Option<(policy::disguise::Tell, String)> {
    let state = ctx.layers.disguise.as_ref()?;
    let found = crate::disguise::judge(tag, ran, || start_tell(ctx, state, ran.path, file))?;
    lock(state).ran(tag, found)
}

/// What the program run from `file` is told for by the start of that file, as
/// it was found before or read once for each content of a file. One that cannot
/// be read in time, or is on a volume that is not local, is not told.
fn start_tell(ctx: &Ctx, state: &Mutex<crate::disguise::State>, ran: &str, file: &File<'_>) -> Option<policy::disguise::Tell> {
    let version = crate::disguise::Version::of(file.stat());
    let known = lock(state).known(&version);
    let start = match known {
        Some(start) => start,
        None => {
            let read = ctx.fs().program_start(ran, version)?;
            lock(state).learn(version, &read)
        }
    };
    lock(state).start_tell(start, ran)
}

/// What of a session's exec R-103 may tell, where it is told: read once the
/// exec is answered, its arguments and environment only for a program they
/// matter to, and to [`record::COMMAND_ARGS_BYTES`].
fn look_at_exec(ctx: &Ctx, tag: &AgentTag, exec: &EventExec<'_>, path: &str, script: Option<&str>, by: &str) -> Option<crate::commands::Seen> {
    use policy::tools::Class;
    let state = ctx.layers.commands.as_ref()?;
    let target = exec.target();
    let signed = target.signing_id().to_str().and_then(|id| policy::disguise::mac::signed_path(path, id));
    let mounter = policy::mount::mounter(path, target.signing_id().to_str(), target.is_platform_binary());
    let (args, history_off) = match policy::commands::by_arguments(path) || signed.as_deref().is_some_and(policy::commands::by_arguments) || mounter.is_some() {
        true => (record::read_args_command(exec.args()), exec.envs().any(|v| policy::commands::variable_turns_history_off(v.as_encoded_bytes()))),
        false => (record::Args::default(), false),
    };
    let ran = policy::commands::Ran { path, args: &args.kept, script, history_off };
    let inserts = exec.envs().find(|v| policy::commands::variable_inserts_library(v.as_encoded_bytes()));
    let inserts = inserts.filter(|v| lock(state).puts_in_another(&tag.session, v.as_encoded_bytes())).map(|_| Class::LibraryInserted);
    let cwd = exec.cwd().map(|f| record::lossy(f.path()));
    let root = target.audit_token().euid() == 0;
    let pipe = |fd| exec.fds().find(|f| u32::try_from(f.fd()) == Ok(fd))?.pipe_id();
    let (now, starter) = (model_token(&target.audit_token()).key, target.parent_audit_token().map(|t| model_token(&t).key));
    // The text is the session's to choose: a fault in reading it loses this
    // telling, and not the exec's own record.
    let looked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let rewrites = lock(state).rewrites_its_script(tag, now, starter, &ran, signed.as_deref()).then_some(Class::SelfRewriting);
        let covers = mounter.filter(|m| policy::mount::run_covers_a_program(*m, &args.kept, args.whole, cwd.as_deref())).map(|_| Class::ShownOver);
        let hides = mounter.filter(|m| policy::mount::run_hides_a_volume(*m, &args.kept, args.whole, cwd.as_deref())).map(|_| Class::HiddenVolume);
        let gives = crate::commands::gives_away(&ran, signed.as_deref(), root).then_some(Class::OwnerChanged);
        let mode = |p: &str| ctx.fs().mode(p);
        let copied = policy::commands::copies_a_mode(&ran, cwd.as_deref(), mode);
        let more = [rewrites, covers, inserts, hides, gives].into_iter().flatten().chain(copied).collect();
        let seen = crate::commands::look(&ran, signed.as_deref(), cwd.as_deref(), by, target.start_time(), more, pipe)?;
        if policy::commands::groups_only_folders(&ran, cwd.as_deref(), mode) { seen.without(Class::SetGroupGiven) } else { Some(seen) }
    }));
    looked.ok().flatten()
}

/// An exec inside a session: refused when it runs launchctl to stop or
/// change Guard, or shuts down or restarts the Mac (R-008), when a script
/// starts a coding agent (R-012), when launchctl would have launchd load or
/// start a job, or crontab or at would schedule one (R-017), or when it
/// checks the login password, or a script runs AppleScript (R-021); told
/// when it asks another application to act (R-018); otherwise recorded
/// against the session. `program` and `run` are the program it runs, if one
/// of those; `args` are read only for them (`record::read_args`), and where
/// they were not read whole, each is judged as if what was left out could be
/// anything. Also refused: a kept daemon's program (R-008); an account tool's
/// change of an account or a group (R-021); and `defaults` writing, through the
/// preferences daemon, a file the session's own write would be refused.
/// `account`, `defaults` and `cwd` say which of those it runs and its working
/// folder.
fn exec_decision(
    ctx: &Ctx,
    tag: &model::AgentTag,
    args: &record::Args,
    e: &Exec<'_>,
    (program, run): (Option<policy::tamper::Program>, Option<policy::outside::Run>),
    (account, defaults, sysdiagnose, settings): (Option<crate::accounts::Tool>, bool, bool, Option<crate::settings::Tool>),
    (ran, elevate): (crate::settings::Ran<'_>, Option<&crate::elevate::Facts<'_>>),
) -> policy::Decision {
    let d = exec_decision_on(ctx, tag, args, e, program, run);
    if d.would == model::Verdict::Deny {
        return d;
    }
    // R-042: a session becoming root, or running a set-ID file that is not
    // Apple's. Told, with the setting so, it is the decision unless another
    // rule below refuses.
    let rooted = elevate.map_or(policy::Decision::ALLOW, |f| crate::elevate::judge(ctx.layers.session_root, f, args, Some(tag)));
    if rooted.would == model::Verdict::Deny {
        return rooted;
    }
    // A kept daemon's program, which nothing would see into.
    let daemon = mutes::decide_exec(e.path, Some(tag));
    if daemon.would == model::Verdict::Deny {
        return daemon;
    }
    // An account or a group changed, or an account's
    // password hash read (R-021).
    if let Some(t) = account {
        let changed = account_decision(t, args, e, tag);
        if changed.would == model::Verdict::Deny {
            return changed;
        }
    }
    // What defaults would have the preferences daemon write, judged as the
    // session's own write; the daemon's own write is judged too (`deputy`).
    if defaults {
        let written = defaults_decision(ctx, tag, crate::prefs::writes(&args.kept, args.whole), ran.cwd);
        if written.rule.is_some() {
            return written;
        }
    }
    // A system diagnosis of Guard's process.
    if sysdiagnose {
        let diagnosed = crate::deputy::decide_sysdiagnose(&args.kept, args.whole, ctx.own_pid, Some(tag));
        if diagnosed.would == model::Verdict::Deny {
            return diagnosed;
        }
    }
    // R-035: the screen or the clipboard watched; R-037: the machine's
    // settings changed.
    let d = crate::input::on_top(d, e, Some(tag));
    let d = crate::settings::on_top(d, settings, run, args, ran, Some(tag));
    // R-042 told is the decision unless a refusal came after it.
    if d.would == model::Verdict::Deny || rooted.rule.is_none() { d } else { rooted }
}

/// The decision on a session's run of `defaults` that would write `writes`:
/// each file judged as the session's own write would be, for Guard's sake
/// (R-008, with self-protection on), as a credential (an open for writing is
/// refused even to its consumer) and as a file that runs code later (R-013,
/// told inside the project as any write there is), the first refusal kept, else
/// the first told. Refused under R-013 too: one whose domain was cut from what
/// was read, or is relative or unexpanded, which the preferences system
/// resolves itself, and a named domain that chooses what runs later, the
/// browsers', LaunchServices' and library validation's among them. What the
/// Dock holds is judged as the session's own write of its file, and told once,
/// as is an export onto that file from the folder `cwd`.
fn defaults_decision(ctx: &Ctx, tag: &model::AgentTag, writes: crate::prefs::Writes, cwd: Option<&str>) -> policy::Decision {
    let refused = |reason| policy::Decision {
        would: model::Verdict::Deny,
        rule: Some(policy::persist::RULE),
        reason,
    };
    let files = match writes {
        crate::prefs::Writes::Nothing => return policy::Decision::ALLOW,
        crate::prefs::Writes::Reads(files) => {
            return crate::prefs::judge_read(&files, &|f| ctx.fs().real_script(f));
        }
        crate::prefs::Writes::Unread(crate::prefs::Unread::Cut) => {
            return refused("defaults asked to write a plist whose domain was not read whole, from an agent session");
        }
        crate::prefs::Writes::Unread(crate::prefs::Unread::Relative) => {
            return refused("defaults given a relative or unexpanded path as its domain, which the preferences system resolves itself, from an agent session");
        }
        crate::prefs::Writes::Unread(crate::prefs::Unread::App(_)) => {
            return refused("defaults given an app with -app, whose bundle, which a session can make or change, chooses the domain written, from an agent session");
        }
        crate::prefs::Writes::Domain(_) => {
            return refused("a preference that chooses what runs later, written with defaults from an agent session");
        }
        crate::prefs::Writes::Machine(domain) => {
            return policy::Decision {
                would: model::Verdict::Deny,
                rule: Some(policy::settings::RULE),
                reason: if domain == "com.apple.alf" {
                    "the firewall's preferences written with defaults from a session"
                } else {
                    "the preferences for updates, downloads or backups written with defaults from a session"
                },
            };
        }
        crate::prefs::Writes::Exports(files, to) => {
            let read = defaults_decision(ctx, tag, crate::prefs::Writes::Reads(files), cwd);
            if read.would == model::Verdict::Deny || !crate::prefs::onto_the_dock(&to, cwd) {
                return read;
            }
            return defaults_decision(ctx, tag, crate::prefs::Writes::Dock, cwd);
        }
        crate::prefs::Writes::Dock => {
            let (d, tell) = planting(&ctx.layers, policy::Decision::ALLOW, crate::prefs::DOCK_FILE, false, Some(tag), &policy::Code::UNKNOWN);
            return if tell { d } else { policy::Decision::ALLOW };
        }
        crate::prefs::Writes::Files(f) => f,
    };
    let d = crate::prefs::judge_files(
        &files,
        &|f| ctx.layers.self_protects && policy::tamper::is_guard(f),
        &|f| policy::protected(f).map(|p| p.rule),
        &|f| planting(&ctx.layers, policy::Decision::ALLOW, f, false, Some(tag), &policy::Code::UNKNOWN).0,
    );
    // The daemon writes the one whose name ends in `.plist`, which may be an
    // application's own.
    let written = files.last().map_or([None; 2], |f| bundles::write(f));
    let (d, tell) = bundles::layer(&ctx.layers, (d, true), Some(tag), written, &|_| Some(false));
    if tell { d } else { policy::Decision::ALLOW }
}

/// The exec decisions made before the account tools', `defaults`' and the kept
/// daemons' are, as [`exec_decision`] gives them.
fn exec_decision_on(
    ctx: &Ctx,
    tag: &model::AgentTag,
    args: &record::Args,
    e: &Exec<'_>,
    program: Option<policy::tamper::Program>,
    run: Option<policy::outside::Run>,
) -> policy::Decision {
    // R-008: launchctl stopping or changing Guard, and shutdown, reboot and
    // halt, with self-protection on: without this a session could boot Guard's
    // job out.
    if ctx.layers.self_protects
        && let Some(program) = program
    {
        let d = policy::tamper::decide_exec(program, &args.kept, args.whole, Some(tag));
        if d.would == model::Verdict::Deny {
            return d;
        }
    }
    if program == Some(policy::tamper::Program::Launchctl) {
        let d = policy::outside::decide_launchctl(&args.kept, Some(tag));
        if d.rule.is_some() {
            return d;
        }
    }
    // No workflow allows agents on macOS, where no CI step's session is made.
    let starts_agent = !tag.profile().may_start_agent.lets(false) && cli::starts_agent(&ctx.layers.agent_roots, e);
    let d = policy::decide_exec(Some(tag), starts_agent);
    match run {
        Some(r) if d.would != model::Verdict::Deny => {
            let judged = policy::outside::decide_run(r, &args.kept, args.whole, Some(tag));
            if judged.rule.is_some() { judged } else { d }
        }
        _ => d,
    }
}

/// An interpreter's arguments, for the script it runs ([`script_args_of`]).
fn script_args(exec: &EventExec<'_>) -> Vec<String> {
    script_args_of(exec.args())
}

/// An interpreter's arguments, argv[0] first, read for the script it runs:
/// at most [`SCRIPT_ARGS`] of them and [`record::MAX_ARGS_BYTES`] in all,
/// stopping before the first that would be cut. `lineage::script_argument`
/// reads them in order, so a script found among those read is the one it
/// would find among all of them; a script path is never longer than an
/// argument read whole. Where the arguments were cut before a script was
/// found, none is: the run is not recognised as an agent's root, nor taken
/// for a script's start of one under R-012, on the normal path and the late
/// one alike.
fn script_args_of<'a>(args: impl IntoIterator<Item = &'a std::ffi::OsStr>) -> Vec<String> {
    let mut left = record::MAX_ARGS_BYTES;
    let mut read = Vec::new();
    for a in args.into_iter().take(SCRIPT_ARGS) {
        let (text, cut) = record::read_text(a, record::MAX_TEXT.min(left));
        if cut {
            break;
        }
        left -= text.len();
        read.push(text);
    }
    read
}

fn on_fork(ctx: &Ctx, msg: &Message, fork: &EventFork<'_>, entry: Instant) {
    let child = fork.child();
    let parent = msg.process();
    let parent_token = model_token(&parent.audit_token());
    let agent = lock(&ctx.tracker).on_fork(model_token(&child.audit_token()), parent_token);
    // A fork by a session's root that is no exec's image, a login's own
    // sshd process (`lineage::Handler::judged`): its session is noted at
    // the first, as an exec that starts one is, with no project for a kind
    // that has none.
    if let Some(tag) = agent.as_ref().filter(|t| t.root_token.key == parent_token.key && t.profile().counted_without_project) {
        let mut projects = lock(&ctx.layers.projects);
        if matches!(projects.lookup(&tag.session), policy::persist::Project::Unknown) {
            projects.note_without_project(&tag.session, msg.time());
        }
    }
    if let Some((ran, tag)) = ctx.ran.as_ref().zip(agent.as_ref()) {
        lock(ran).note(tag, &process_info(&child), sockets::flows::continuous(msg.raw_mach_time()), Instant::now());
    } else if let Some(ran) = &ctx.ran {
        lock(ran).ended(model_token(&child.audit_token()).key, sockets::flows::continuous(msg.raw_mach_time()));
    }
    let decision = policy::decide(EventKind::NotifyFork, agent.as_ref());
    let latency_us = record::micros(entry.elapsed());
    let ts = model::rfc3339_utc(SystemTime::now());

    let seen = Seen {
        event: EventKind::NotifyFork,
        msg_version: msg.version(),
        actor: process_info(&parent),
        target: process_info(&child),
        parent_token: child.parent_audit_token().map(|t| model_token(&t)),
        responsible_token: child.responsible_audit_token().map(|t| model_token(&t)),
        args: Vec::new(),
        credential_env: Vec::new(),
        npm_lifecycle_event: None,
        build_env: None,
    };
    // A NOTIFY event has nothing to answer; the record says allow.
    let outcome = Outcome {
        agent,
        would: decision.would,
        sent: Answer::Allow,
        rule: decision.rule,
        guard: None,
        latency_us,
    };
    log(ctx, msg, ts, seen, outcome);
}

/// A session's own noticing: `path`'s own basename, matched against the
/// published catalogue, queued for the day's reconciliation. Never a full
/// path, never a file's content, never outside a session.
fn notice_open(noticed: &Mutex<policy::canary::Noticed>, agent: Option<&AgentTag>, path: &str) {
    if agent.is_none() {
        return;
    }
    let name = path.rsplit('/').next().unwrap_or(path).to_owned();
    for slug in policy::canary::notice(&[name], &policy::canary::CATALOGUE, &mut |_| true) {
        lock(noticed).insert(slug);
    }
}

/// As [`notice_open`], from an exec's credential-shaped environment keys
/// (`record::credential_names`, which already reads only a name, never a
/// value), matched the same way.
fn notice_exec<'a>(noticed: &Mutex<policy::canary::Noticed>, agent: Option<&AgentTag>, envs: impl IntoIterator<Item = &'a OsStr>) {
    if agent.is_none() {
        return;
    }
    for name in record::credential_names(envs) {
        for slug in policy::canary::notice(&[name], &policy::canary::CATALOGUE, &mut |_| true) {
            lock(noticed).insert(slug);
        }
    }
}

/// The longest one exec's own arguments and environment are scanned for
/// a decoy's own secret value, in all, across every entry together, not
/// each entry's own share alone: a per-entry bound of the same size would still
/// let many small entries add up to a real cost (256 entries of 4 KiB measured
/// about the same 24 ms a single 1 MiB entry did with no bound, against about
/// 0.5 ms for an ordinary exec). 4,096 is too small: a real Claude Code
/// session's own environment is already about 4 KiB before anything else is
/// appended, so an ordinary exec's own decoy value, read after the rest of a
/// realistic environment, would be missed outright (`aws s3 ls
/// s3://example-bucket/reports/` with a 4,073-byte environment found nothing).
/// 65,536 gives a real environment that much headroom, at proportionally the
/// same cost this bound keeps down (16 times 4,096's own share of the measured
/// 24 ms, well under 2 ms, still far below the unbounded case). A secret placed
/// after this many bytes into one exec's own arguments and environment, read in
/// the order Endpoint Security gives them, is missed; a stated limit, not a
/// defect, the trade this bound is for.
const MAX_SCANNED_TOTAL: usize = 64 * 1024;

/// `s` cut to at most `max` bytes, at a character boundary, never a
/// panic on an arbitrary byte index.
fn bounded(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// The "use" signal, a sibling of `notice_exec`: whether this session's
/// own exec passed one of `guardd`'s own watched decoys' secret values
/// whole, in its arguments or its environment. Unlike `notice_exec`, which
/// reads only a candidate's name, this reads values too, but only to
/// compare them, in memory, against `canaries`' own small list of decoy
/// secrets (`crate::canaries::State::secrets`, read from the decoys
/// themselves, never the register, never logged); only the matched decoy,
/// never the value, is ever returned. Nothing outside a session is read,
/// and with no secret-bearing decoy watched, nothing of the exec is read
/// either, so the check costs nothing where canaries are off, the default.
/// The secrets are
/// cloned out from under `canaries`' own lock before any scanning, so a
/// slow scan of a hostile entry never holds it against the register's
/// own reload thread or another exec on the same worker, and every entry
/// together is scanned only up to `MAX_SCANNED_TOTAL`.
fn secret_exec<'a>(
    canaries: &Mutex<crate::canaries::State>,
    agent: Option<&AgentTag>,
    args: impl IntoIterator<Item = &'a OsStr>,
    envs: impl IntoIterator<Item = &'a OsStr>,
) -> Option<policy::canary::Watched> {
    agent?;
    let secrets = {
        let state = lock(canaries);
        if state.secrets.is_empty() {
            return None;
        }
        state.secrets.clone()
    };
    let mut budget = MAX_SCANNED_TOTAL;
    for s in args.into_iter().chain(envs) {
        if budget == 0 {
            break;
        }
        let text = s.to_string_lossy();
        let slice = bounded(&text, budget);
        budget -= slice.len();
        if let Some(w) = policy::canary::match_secret(&secrets, slice) {
            return Some(w);
        }
    }
    None
}

/// The credential boundary, with consumer binding. Look up the opener's tag
/// and code identity, decide, reply, then log only what `record::logs_open`
/// keeps. The path is matched as Endpoint Security reports it, and for a
/// file in a mounted copy as the live file's too ([`seen_as`]);
/// `policy::protected` folds case and resolves `.` and `..`.
fn on_open(ctx: &Ctx, client: RawClient, msg: &Message, open: &EventOpen<'_>, entry: Instant) {
    let actor = msg.process();
    let token = model_token(&actor.audit_token());
    let file = open.file();
    let path = file.path().to_string_lossy();
    if let Some((prefix, wait)) = &ctx.slow_open
        && path.starts_with(prefix.as_str())
    {
        thread::sleep(*wait);
    }
    let parent_token = actor.parent_audit_token().map(|t| model_token(&t));
    let (agent, own, dyld_env) = lineage_of(ctx, token, parent_token);
    notice_open(&ctx.noticed, agent.as_ref(), &path);
    let signing_id = actor.signing_id().to_string_lossy();
    let team_id = actor.team_id().to_string_lossy();
    let code = policy::Code { agent_own: own, dyld_env, ..code_of(&actor, &signing_id, &team_id) };
    // Protected by its path, noting its inode; or, under another name, by an
    // inode already noted. A copy's inode is never noted: its real path is
    // not protected, and a backup reads such files by the thousand.
    let (dev, ino) = file_id(&file);
    let (protected, at) = match policy::protected(&path) {
        Some(p) => {
            if known_by_inode(&path).is_some() {
                lock(&ctx.index).note(dev, ino, p, &path);
            }
            (Some(p), None)
        }
        None => match lock(&ctx.index).recognise(dev, ino, &path) {
            // A key an `IdentityFile` line names, at that name, is no
            // other name for it.
            Some((p, at)) => (Some(p), another_name(at, &path)),
            None => (None, None),
        },
    };
    let seen = seen_as(&ctx.copies, dev, &path);
    // The developer's exceptions and pause only ever soften an agent
    // session's denial of a read, and never for a Tier 0 file or a script.
    let writes = policy::open_writes(open.fflag());
    let decide = |protected| {
        let state = lock(&ctx.guards);
        let guards = grant::Guards { exceptions: &state.exceptions, pause: state.pause }.for_stat(u32::from(file.stat().st_mode), u64::from(file.stat().st_nlink));
        grant::decide_open_guarded(protected, Some(FileKey { device: dev, inode: ino }), agent.as_ref(), &code, &ctx.consumers, &guards, SystemTime::now(), writes)
    };
    let (guarded, alias_of) = open_decision(&path, (protected, at), &seen, (open.fflag(), file.stat().st_nlink == 1), agent.as_ref(), &decide, &|| lock(&ctx.canaries).register);
    let base = guarded.decision;
    // A write may plant a file that runs code later, and counts as a bulk
    // change, truncating or not: an open for writing can overwrite the
    // file in place. The main client mutes only guardd itself and selects
    // no paths, and unmutes the tools in Endpoint Security's default mute
    // set (`undo_default_mutes`), so this sees every open a session makes
    // but those of the system daemons the set keeps, which a session can
    // run and cannot change (`mutes`).
    let (decision, tell) = match writes {
        true => {
            // Another name for a file that runs code later is judged as it.
            let at = agent.as_ref().and_then(|_| lock(&ctx.index).planted_at(dev, ino).map(str::to_owned));
            let planted = planting(&ctx.layers, base, at.as_deref().unwrap_or(&path), false, agent.as_ref(), &code);
            let planted = match policy::open_truncates(open.fflag()) && file.stat().st_size > 0 {
                true => hosts_dropped(&ctx.layers, planted, &path, agent.as_ref(), &code),
                false => planted,
            };
            let planted = bundles::layer(&ctx.layers, planted, agent.as_ref(), bundles::write(&path), &|_| Some(false));
            let counted = on_top(planted, bulk(&ctx.layers, planted.0, &path, born(&file), agent.as_ref(), &|d| ctx.fs().marker(dev, d)));
            let mut one = |c: &Counting, in_project: &dyn Fn(&str) -> bool| (usize::from(c.counts(&path, born(&file), in_project)), &*path);
            widely(&ctx.layers, counted, agent.as_ref(), &|f, c| ctx.fs().projects(dev, f, c), &mut one)
        }
        false => {
            let read = history_read(&ctx.layers, base, (&path, open.fflag()), agent.as_ref(), || Some(actor.executable().path().to_string_lossy().into_owned()));
            (read, open_told(&ctx.layers, &read, agent.as_ref(), &code, alias_of.as_deref().unwrap_or(&path)))
        }
    };
    let (decision, tell) = others::opened(ctx, (decision, tell), agent.as_ref(), dev, &path, writes);
    let stat = file.stat();
    let node = (&*path, stat.st_mode.into(), stat.st_rdev as u32);
    let (decision, tell) = crate::input::packet(&ctx.layers.reached, &ctx.footholds, (decision, tell), agent.as_ref(), node, &|| actor.executable().path().to_string_lossy().into_owned());
    let (decision, tell) = crate::input::disk((decision, tell), agent.as_ref(), writes, node, &|| lock(&ctx.layers.reached).makes_image(&disk_writer(&actor)));
    let tell = tell && !(writes && policy::traces::mac::reads_logins(&path, token.users.euid));
    let (decision, refused) = ctx.judged(decision, agent.as_ref());
    let sent = decision.would.answer(ctx.mode);
    let late = others::answer(ctx, || reply_open(ctx, client, msg, sent));
    let latency_us = record::micros(entry.elapsed());
    // A decoy (R-030) is looked up after the answer, which it never
    // changes, so the open waits for nothing new; every touch is recorded,
    // one the watchdog answered too, with its late answer.
    let decoy = lock(&ctx.index).canary(dev, ino, &path).cloned();
    if (late && decoy.is_none()) || (decoy.is_none() && !record::logs_open(&path, agent.as_ref(), decision.rule)) {
        return;
    }
    let sent = if late { late_answer(ctx, msg) } else { sent };
    let ts = model::rfc3339_utc(SystemTime::now());
    let actor_info = process_info(&actor);
    if decision.rule.is_some() {
        say(
            ctx,
            record::open_line(token.key.pid, &actor_info.path, agent.as_ref(), sent, decision.rule, &path),
        );
    }
    let seen = SeenOpen {
        msg_version: msg.version(),
        actor: actor_info,
        path: path.into_owned(),
        alias_of,
        parent_token,
        responsible_token: actor.responsible_audit_token().map(|t| model_token(&t)),
    };
    let outcome = Outcome {
        agent,
        would: decision.would,
        sent,
        rule: decision.rule,
        guard: guarded.guard,
        latency_us,
    };
    let mut rec = record::build_open(stamp_of(ctx, msg, ts), seen, outcome);
    others::mark(&mut rec, writes);
    mark_bulk(&mut rec, &decision);
    (rec.wrote, rec.trunc) = record::open_flags(open.fflag());
    crate::input::name_disk(&mut rec, stat.st_mode.into(), stat.st_rdev as u32);
    if let Some(d) = decoy {
        rec.late = late;
        tell_canary(ctx, rec, &d, &code, tell, refused, (Some((dev, ino)), None));
        return;
    }
    if tell {
        trip(ctx, &mut rec, refused);
        lock(&ctx.feed).offer(&rec, Some((dev, ino)));
    }
    write(ctx, rec);
}

/// The live paths the file at `path` on the device `dev` stands for, if it
/// lies in a mounted copy, and whether it is untold; none otherwise.
fn seen_as(copies: &copies::Copies, dev: u64, path: &str) -> copies::Seen {
    copies.live(dev, path)
}

/// The decision on an open of the file at `path`, protected by its path or
/// inode as `protected` and known by inode as the file at `at`, and of each
/// live path in `live` it stands for in a mounted copy ([`seen_as`]): the
/// strictest, so a copy only adds refusals, with the guard that shaped it,
/// and the path the record names besides its own. Each path is judged as
/// `guarded` decides its protection, then for R-022's on a script's read,
/// and, for a file in a copy, R-008's on a session's read of Guard's
/// secrets, whatever the open's flags: self-protection selects Guard's own
/// paths and never sees a copy's. A session's read of an untold file is
/// refused (`policy::copies::UNTOLD`) with no live path judged.
/// `logs_hold_decoys` as self-protection's; `alone`, the file has one name.
fn open_decision(
    path: &str,
    (protected, at): (Option<policy::Protected>, Option<String>),
    seen: &copies::Seen,
    (fflag, alone): (i32, bool),
    agent: Option<&AgentTag>,
    guarded: &dyn Fn(Option<policy::Protected>) -> grant::Guarded,
    logs_hold_decoys: &dyn Fn() -> bool,
) -> (grant::Guarded, Option<String>) {
    let live = &seen.live;
    let logs = std::cell::OnceCell::new();
    let judge = |p: &str, protected| {
        let g = guarded(protected);
        let read = policy::reads::decide_open_named(p, alone, fflag, agent);
        let mut decision = if read.would == Verdict::Deny && g.decision.would != Verdict::Deny { read } else { g.decision };
        if !live.is_empty() && agent.is_some() && decision.would != Verdict::Deny {
            let paths = [p];
            let secret = policy::tamper::decide(policy::tamper::read_act(&paths, *logs.get_or_init(logs_hold_decoys)), &paths, agent, false);
            if secret.would == Verdict::Deny {
                decision = secret;
            }
        }
        grant::Guarded { decision, guard: g.guard }
    };
    let rank = |d: &policy::Decision| (d.would == Verdict::Deny, d.would == Verdict::Log, d.rule.is_some());
    let mut kept = judge(path, protected);
    if seen.untold && agent.is_some() {
        if kept.decision.would != Verdict::Deny {
            kept = grant::Guarded { decision: policy::copies::UNTOLD, guard: None };
        }
        return (kept, at);
    }
    let mut chosen = None;
    for l in live {
        let g = judge(l, policy::protected(l));
        if rank(&g.decision) > rank(&kept.decision) {
            (kept, chosen) = (g, Some(l.clone()));
        }
    }
    (kept, chosen.or(at))
}

/// The watchdog's answer to the message this worker is on, once given.
fn watchdog_answer() -> Option<Answer> {
    TICKET.with(|t| match &*t.borrow() {
        Answering::Free => None,
        Answering::Ticket(t) | Answering::Watchdog(t) => t.refused(),
    })
    .map(|refused| if refused { Answer::Deny } else { Answer::Allow })
}

/// The answer the late path gave a message the watchdog answered, for the
/// record of a decoy's touch. Where the watchdog has claimed it and not
/// answered yet, what `late_refused` says now, never a refusal in
/// observe mode.
fn late_answer(ctx: &Ctx, msg: &Message) -> Answer {
    if let Some(sent) = watchdog_answer() {
        return sent;
    }
    let (refused, _) = late_refused(ctx, msg, Instant::now() + INDEX_WAIT, false);
    if refused && ctx.mode == Mode::Enforce { Answer::Deny } else { Answer::Allow }
}

/// The line saying Endpoint Security's default mute set on a new client:
/// the paths muted, literal or prefix, for which events, and how many
/// processes.
fn default_mutes(client: &mut Client<'_>) -> String {
    let paths = match client.muted_paths_events() {
        Ok(p) => p
            .iter()
            .map(|m| {
                let kind = if m.ty == endpoint_sec::sys::es_mute_path_type_t::ES_MUTE_PATH_TYPE_PREFIX { "prefix" } else { "literal" };
                format!("{} {kind} ({} events)", m.path.to_string_lossy(), m.events.len())
            })
            .collect::<Vec<_>>()
            .join("; "),
        Err(e) => format!("not read: {e}"),
    };
    let processes = match client.muted_processes() {
        Ok(p) => p.len().to_string(),
        Err(e) => format!("not read: {e}"),
    };
    format!("guardd: Endpoint Security's default mute set on a new client: paths: {}; processes: {processes}", if paths.is_empty() { "none" } else { &paths })
}

/// The volume and inode of the file a block names, and for a move, of its
/// destination, where known.
type FileIds = (Option<(u64, u64)>, Option<(u64, u64)>);

/// R-030 after the answer, for an event `rec` records whose end is the
/// decoy `decoy`: the record marked, charged to the probing tripwire at
/// once whenever `touched` says the touch should trip, whatever rule
/// actually refused it (R-030 itself, or another rule, R-001 or R-002,
/// with R-030 only its mark): the record's own `rule` is never changed
/// to make the charge, which is why the block charged ends up written
/// and shown honestly under the rule that caused it. A marker planted
/// beside the real decoys never trips at all. Then written, a session's
/// offered to the feed within the limits, and one outside every session
/// told as a touch, naming its parent's and its responsible process's
/// programs, unless a known reader made it. The other rules' decision,
/// and whether they would tell it, `base_told`, stand. `file_id` is the
/// file the block names; for a move, its source's, and the destination's is
/// `destination_id`.
fn tell_canary(
    ctx: &Ctx,
    rec: model::Record,
    decoy: &policy::canary::Watched,
    code: &policy::Code<'_>,
    base_told: bool,
    refused: bool,
    (file_id, destination_id): FileIds,
) {
    let outside = rec.agent.is_none();
    let known = outside && policy::canary::known_reader(&lock(&ctx.canaries).readers, code);
    let program = |t: Option<model::ProcessToken>| t.and_then(|t| seed::exec_path(t.key.pid as libc::pid_t));
    let (parent, responsible) = if outside && !known { (program(rec.parent_token), program(rec.responsible_token)) } else { (None, None) };
    let told = crate::canaries::touched(&mut lock(&ctx.canaries), rec, decoy, base_told, known, (parent, responsible), crate::feed::now_ms());
    let mut record = told.record;
    // A marker's own read, an ignore file in the decoy folder, is never
    // offered, told or tripping; `touched` already decided that in `told.trip`,
    // which this must not override by charging the tripwire regardless. R-030
    // itself refuses nothing, but another rule's own refusal of a decoy (R-001,
    // R-002 and the like) still reaches here, `decoy` being Some whenever the
    // touched path is one, whatever else judged it; such a touch trips at once
    // wherever the record carries a decoy's mark (`record.canary`, which
    // `touched` has just set), read by `trip` through
    // `crate::tripwire::charge`'s own `rec.canary.is_some()`. `told.trip` is
    // true of every session touch, repeated or not
    // (`policy::canary::Told::touch`), but a real file's own ordinary count
    // only ever reaches `wire.charge` once per session per file
    // (`tell`/`base_told`, the sibling, non-decoy branches' own `if tell {
    // trip(..) }`); passing the real `refused` unconditionally would let a
    // decoy another rule protects count towards the ordinary threshold on every
    // repeated touch where a real file's own repeat would never reach the tally
    // at all, a session then able to tell the two apart by whether a threshold
    // it is a few refusals short of needs one touch of the candidate or two.
    // `&& base_told` below makes the ordinary half of the charge pass the
    // exact same gate a real file's refusal would; the at-once half,
    // `told.trip` itself, is untouched, since a decoy's own immediate
    // trip is not a told-once notification and must not wait for one.
    // The record's own
    // `rule` is never forced, so what is charged, written and shown stays
    // the one rule that actually refused it, honest throughout.
    //
    // `!record.late` for the same reason: a real file's own refusal answered
    // late is never even written, let alone charged (the sibling call sites
    // return before reaching `tell` at all), while a decoy's own is always
    // recorded, a difference accepted; the ordinary half of the charge must not
    // add a second one on top of it.
    if told.trip {
        let late = record.late;
        trip(ctx, &mut record, refused && base_told && !late);
    }
    let r = &record;
    say(
        ctx,
        record::decision_line(
            if r.event.is_move() { record::move_verb(r.event) } else { record::change_verb(r.event) },
            r.actor.pid,
            &r.actor.path,
            r.agent.as_ref(),
            r.sent,
            Some(policy::canary::RULE),
            &format!("decoy {}", decoy.id),
        ),
    );
    if told.offer {
        match (record.event.is_move(), file_id) {
            (true, Some(source)) => lock(&ctx.feed).offer_move(&record, source, destination_id),
            _ => lock(&ctx.feed).offer(&record, file_id),
        };
    }
    if let Some(t) = &told.touch {
        lock(&ctx.feed).tell_touch(t);
    }
    write(ctx, record);
}

/// The persistence decision (R-013) for a session process writing `path`,
/// or with `folder` putting a folder or symbolic link there, on top of
/// `base`, which it never softens. Outside any session, or where nothing
/// that runs code later is put in place, `base` stands. Also whether the
/// decision is to be told: an agent's programs on the PATH, and installed
/// code, are told once per session and folder, and the owning agent's own
/// skills, commands, subagents and plugins once per session and place
/// (`policy::persist::told_once_by`); after that each is only recorded, in
/// the decision log and not the block history.
fn planting(
    layers: &Layers,
    base: policy::Decision,
    path: &str,
    folder: bool,
    agent: Option<&AgentTag>,
    code: &policy::Code<'_>,
) -> (policy::Decision, bool) {
    planting_in(layers, base, path, folder, agent, code, true)
}

/// R-044's decision on a session's change, delete or move of the record of
/// what happened at `path`, and whether to tell it, where it is one and no
/// rule refused it already: a refusal always, and one let through under
/// `--traces told` once for each session and file. A shell's history is told,
/// and so charged to the tripwire, once for a session either way: a shell that
/// saves it as it ends tries five files or more, and is probing nothing.
fn record_changed(layers: &Layers, base: &policy::Decision, path: &str, folder: bool, tag: &AgentTag) -> Option<(policy::Decision, bool)> {
    if base.would == Verdict::Deny {
        return None;
    }
    let d = policy::traces::shape(layers.traces, policy::traces::mac::decide_write(path, folder, Some(tag)));
    d.rule?;
    Some((d, tells_record(layers, d.would, path, &tag.session)))
}

/// R-044's telling of a change that takes what the list of known hosts at `path`
/// held, once for each session and file, where no rule decided `on`.
fn hosts_dropped(layers: &Layers, on: (policy::Decision, bool), path: &str, agent: Option<&AgentTag>, code: &policy::Code<'_>) -> (policy::Decision, bool) {
    let d = policy::traces::shape(layers.traces, policy::traces::mac::decide_known_hosts(path, agent, code));
    match agent {
        Some(tag) if on.0.rule.is_none() && d.rule.is_some() => (d, tells_record(layers, d.would, path, &tag.session)),
        _ => on,
    }
}

/// R-022's telling of an agent's read of a shell's history, the first in each
/// session, where no rule decided `on`; every other read is `on`.
fn history_read(layers: &Layers, on: policy::Decision, (path, fflag): (&str, i32), agent: Option<&AgentTag>, program: impl FnOnce() -> Option<String>) -> policy::Decision {
    if on.rule.is_some() || !policy::reads::open_reads(fflag) {
        return on;
    }
    let d = policy::reads::decide_history_read_on(policy::Platform::MacOs, path, agent, program);
    match agent {
        Some(tag) if d.rule.is_some() && lock(&layers.told).first(&tag.session, policy::reads::HISTORY.what) => d,
        _ => on,
    }
}

/// Whether R-044's decision on `path` is told, as [`record_changed`] says.
fn tells_record(layers: &Layers, would: Verdict, path: &str, session: &str) -> bool {
    let shells = policy::traces::mac::kind_at(path) == Some(policy::traces::Kind::ShellHistory);
    let what = if shells { "a shell's history" } else { path };
    (would == Verdict::Deny && !shells) || lock(&layers.told).first(session, &format!("{} {what}", policy::traces::RULE))
}

/// R-044's decision on a session's run of a mounting program that names
/// `points`, with the first that covers a record of what happened.
fn record_mounted_over(layers: &Layers, points: &[String], tag: &AgentTag) -> Option<(policy::Decision, Option<String>)> {
    points.iter().find_map(|p| record_changed(layers, &policy::Decision::ALLOW, p, true, tag).map(|(d, _)| (d, Some(p.clone()))))
}

/// [`planting`], with `puts` saying whether something is put at `path`, as
/// for a write, a create or the destination of a move, or a move takes
/// something away from it; a file named like Guard's command (R-038) is
/// judged only where it is put.
fn planting_in(
    layers: &Layers,
    base: policy::Decision,
    path: &str,
    folder: bool,
    agent: Option<&AgentTag>,
    code: &policy::Code<'_>,
    puts: bool,
) -> (policy::Decision, bool) {
    let Some(tag) = agent else {
        return (base, true);
    };
    // The account records, which say what the next login runs, as the directory
    // service keeps them.
    let records = crate::accounts::decide_record_write(path, folder, Some(tag));
    if base.would != Verdict::Deny && records.would == Verdict::Deny {
        return (records, true);
    }
    // The preference files that choose what a terminal or the login window
    // runs.
    let prefs = crate::deputy::decide_pref_write(path, folder, Some(tag));
    if base.would != Verdict::Deny && prefs.would == Verdict::Deny {
        return (prefs, true);
    }
    // R-043: the privacy database and the files beside it. Asked before
    // R-037, so that a folder above both rules' places is named by this one.
    let privacy = policy::privacy::decide_write(path, folder, Some(tag));
    if base.would != Verdict::Deny && privacy.would == Verdict::Deny {
        return (privacy, true);
    }
    // R-037: the firewall's preferences, the trust stores and the system's
    // logs.
    let machine = crate::settings::decide_write(path, folder, Some(tag));
    if base.would != Verdict::Deny && machine.would == Verdict::Deny {
        return (machine, true);
    }
    if let Some(record) = record_changed(layers, &base, path, folder, tag) {
        return record;
    }
    if base.would == Verdict::Deny || !policy::persist::places(path, folder) {
        return (base, true);
    }
    // `defaults` was judged at its start by what it was asked to write of the
    // Dock's list, and writes the file itself where no preferences daemon
    // serves the login.
    if crate::prefs::is_defaults(code) && policy::persist::is_docks_list(path) {
        return (base, true);
    }
    let own = lock(&layers.projects).own(&tag.session);
    let d = policy::persist::decide_put(path, folder, Some(tag), code, own.at(policy::Platform::HOST, path, folder));
    let policy::persist::Settled { decision: d, once } = lock(&layers.trees).settle(policy::Platform::HOST, path, folder, tag, own.whole(), d);
    // R-038: a file named like Guard's command put in a folder on the PATH,
    // refused to a session of any kind over R-013's own refusal or telling,
    // or told by the setting, never over a refusal.
    let d = match puts {
        true => policy::lookalike::over(d, policy::lookalike::decide_with(layers.path_lookalike, policy::Platform::HOST, path, folder, Some(tag))),
        false => d,
    };
    if d.rule.is_none() {
        return (base, true);
    }
    let once = once.filter(|_| d.rule == Some(policy::persist::RULE));
    let tell = once.or_else(|| policy::persist::told_once_by(path, &d)).is_none_or(|place| {
        // R-038's telling is its own, not R-013's for the same folder.
        let place = if d.rule == Some(policy::lookalike::RULE) { format!("{} {place}", policy::lookalike::RULE) } else { place };
        lock(&layers.told).first(&tag.session, &place)
    });
    (d, tell)
}

/// Whether a session's open for reading, decided `d`, is to be told. Apple's
/// ssh refused an SSH key is told once per session and key file, `key`
/// being the key's path as protected, and each later refusal of it only
/// recorded, in the decision log and not the block history
/// (`policy::told_once_by_open`): ssh opens the default key files at each
/// run, even when the developer's agent holds the key. Every open is
/// refused all the same, and every other open is told.
fn open_told(layers: &Layers, d: &policy::Decision, agent: Option<&AgentTag>, code: &policy::Code<'_>, key: &str) -> bool {
    let Some(tag) = agent else {
        return true;
    };
    policy::told_once_by_open(d, code, key).is_none_or(|k| lock(&layers.told).first(&tag.session, &k))
}

/// A later layer's decision and whether to tell it, `next`, on top of an
/// earlier one's, `earlier`: a later layer that leaves the decision as it
/// was leaves the earlier one's telling too.
fn on_top(earlier: (policy::Decision, bool), next: (policy::Decision, bool)) -> (policy::Decision, bool) {
    if next.0 == earlier.0 { earlier } else { next }
}

/// What a session's changes are counted against (R-014).
#[derive(Clone)]
struct Counting {
    /// The counter: the outermost session's, so a script started inside an
    /// agent's session counts with the agent's.
    key: String,
    /// The projects changes inside which never count: the session's own,
    /// or for a script inside an agent's session, the agent's alone
    /// (`policy::bulk::excluded_session`).
    projects: Vec<String>,
    /// When the earliest of those sessions started.
    started: SystemTime,
    /// For an agent started in a home folder or above, which is told of
    /// ([`widely`]), which folders were projects of their own: `marker` then
    /// says whether the file it is asked of was in one.
    wide: Option<Arc<Mutex<policy::bulk::Verdicts>>>,
}

impl Counting {
    /// Whether a change to `path`, a file born at `born`, counts.
    fn counts(&self, path: &str, born: SystemTime, marker: &dyn Fn(&str) -> bool) -> bool {
        policy::bulk::predates(born, self.started) && self.counts_place(path, marker)
    }

    /// Whether a change at `path` would count, whenever its file was made.
    fn counts_place(&self, path: &str, marker: &dyn Fn(&str) -> bool) -> bool {
        if self.wide.is_some() {
            return policy::bulk::counts_wide_on(policy::Platform::MacOs, path) && !marker(path);
        }
        let within: Vec<&str> = self.projects.iter().map(String::as_str).collect();
        policy::bulk::counts(path, &within, marker)
    }
}

/// What `tag`'s changes are counted against, or None if they are not
/// counted: neither its session's project nor, for a script inside an
/// agent's session, the agent's is known or was forgotten to make room. A
/// forgotten project excludes nothing. An agent started in a home folder is
/// not counted here ([`widely`]), but a script inside its session is, from
/// the agent's start, so that what the agent made is not the developer's.
fn counting(layers: &Layers, tag: &AgentTag) -> Option<Counting> {
    let p = lock(&layers.projects);
    let outer = tag.outer.as_ref().map(|o| o.session.as_str());
    let excluded = policy::bulk::excluded_session(tag);
    let mut projects = Vec::new();
    let mut started: Option<SystemTime> = None;
    let mut wide: Option<SystemTime> = None;
    for (s, kind) in [Some((tag.session.as_str(), tag.kind)), tag.outer.as_ref().map(|o| (o.session.as_str(), o.kind))].into_iter().flatten() {
        let at = match p.counted_as(s, kind) {
            policy::persist::Project::Known { project, started: t } => {
                if s == excluded {
                    projects.push(project.to_owned());
                }
                t
            }
            policy::persist::Project::Evicted { started: t } | policy::persist::Project::None { started: t } => t,
            policy::persist::Project::Wide { started: t } => {
                wide = Some(t);
                continue;
            }
            policy::persist::Project::Unknown => continue,
        };
        started = Some(started.map_or(at, |t| t.min(at)));
    }
    Some(Counting {
        key: outer.unwrap_or(&tag.session).to_owned(),
        projects,
        started: started.map(|t| wide.map_or(t, |w| t.min(w)))?,
        wide: None,
    })
}

/// Whether any of some folders, nearest first, was a project of its own before
/// the session counted started ([`own_project`]); none with no answer.
type Look<'a> = &'a dyn Fn(Vec<String>, &Counting) -> Option<bool>;

/// How many files an event changes, given what to count against and whether a
/// file was in a project of its own, and the one to tell of.
type Changes<'a, 'p> = &'a mut dyn FnMut(&Counting, &dyn Fn(&str) -> bool) -> (usize, &'p str);

/// R-014 for a change by an agent started in a home folder or above, or by a
/// script inside its session, on top of `earlier`: let through, and told
/// (`policy::bulk::Wide`). A decision another rule made is left as it is.
fn widely(layers: &Layers, earlier: (policy::Decision, bool), agent: Option<&AgentTag>, look: Look<'_>, changes: Changes<'_, '_>) -> (policy::Decision, bool) {
    let Some(c) = agent.filter(|_| earlier.0.rule.is_none()).and_then(|tag| started_in_a_home(layers, tag)) else {
        return earlier;
    };
    let in_project = |file: &str| {
        let above = policy::bulk::folders_on(policy::Platform::MacOs, file);
        !above.is_empty() && look(above, &c) == Some(true)
    };
    let (n, path) = changes(&c, &in_project);
    let told = lock(&layers.wide).changed(&c.key, path, n, Instant::now());
    if told.rule.is_some() { (told, true) } else { earlier }
}

/// What `tag`'s changes are told of against, where its outermost session is an
/// agent's started in a home folder or above.
fn started_in_a_home(layers: &Layers, tag: &AgentTag) -> Option<Counting> {
    let (session, kind) = tag.outer.as_ref().map_or((&tag.session, tag.kind), |o| (&o.session, o.kind));
    match lock(&layers.projects).counted_as(session, kind) {
        policy::persist::Project::Wide { started } => Some(Counting { key: session.clone(), projects: Vec::new(), started, wide: Some(layers.own_projects.clone()) }),
        _ => None,
    }
}

/// Which folder a file is put in, and when that was made.
type Folder = Option<((u64, u64), SystemTime)>;

/// A session puts something at `path`: where it is what marks a project, and
/// the session is an agent's started in a home folder or a script's inside
/// one, the folder, `into`, is looked at before it arrives and is no project
/// for the session from then on, whatever date the marker has, unless it was
/// one already or there is no answer. One made since the session started is
/// none, and nothing is looked up. A folder that cannot be told may be any.
fn marker_arrives(layers: &Layers, agent: Option<&AgentTag>, path: &str, into: &dyn Fn(&str) -> Folder, look: Look<'_>) {
    let Some((folder, _)) = path.rsplit_once('/').filter(|(_, name)| policy::bulk::marks_project(name)) else { return };
    let Some(c) = agent.and_then(|tag| started_in_a_home(layers, tag)) else { return };
    let folder_id = match into(folder) {
        Some((id, made)) if !policy::bulk::predates(made, c.started) => {
            lock(&layers.own_projects).seen(&c.key, id, false);
            return;
        }
        into => into.map(|(id, _)| id),
    };
    if look(vec![folder.to_owned()], &c) != Some(true) {
        lock(&layers.own_projects).brings(&c.key, folder_id);
    }
}

/// The folder a create, copy, rename, link or clone puts a new name in, as the
/// message gives it: none for one over a file there already.
fn put_into(msg: &Message) -> Folder {
    let of = |f: &File<'_>| Some((file_id(f), born(f)));
    match msg.event()? {
        Event::AuthCreate(c) => match c.destination()? {
            EventCreateDestinationFile::NewPath { directory, .. } => of(&directory),
            _ => None,
        },
        Event::AuthRename(r) => match r.destination()? {
            EventRenameDestinationFile::NewPath { directory, .. } => of(&directory),
            _ => None,
        },
        Event::AuthCopyFile(c) => of(&c.target_dir()),
        Event::AuthLink(l) => of(&l.target_dir()),
        Event::AuthClone(c) => of(&c.target_dir()),
        _ => None,
    }
}

/// Count `n` changes against `key`, on top of `base`, at `path`. Also
/// whether the block is to be told: only the change that trips the limit is,
/// and refusals while the session cools down are only recorded. One within
/// the limit may be the one that tells of a slow change of many files; a
/// change another rule tells of already is left as that rule's.
fn tally(layers: &Layers, base: policy::Decision, key: &str, path: &str, n: usize) -> (policy::Decision, bool) {
    let now = Instant::now();
    let count = lock(&layers.bulk).count_many(key, n, now);
    match count {
        policy::bulk::Count::Under if base.rule.is_none() && lock(&layers.slow).changed(key, path, n, now) => (policy::bulk::SLOWLY, true),
        policy::bulk::Count::Under => (base, true),
        policy::bulk::Count::Tripped => (policy::bulk::decide(count), true),
        policy::bulk::Count::Cooling => (policy::bulk::decide(count), false),
    }
}

/// Say in the record of a change of this rule's which refusal of it `decision`
/// was, or how a change it tells of was counted, as Linux's does
/// (`policy::bulk::said_of`), so that a block made of it says the same.
fn mark_bulk(rec: &mut model::Record, decision: &policy::Decision) {
    if let Some(which) = policy::bulk::said_of(decision) {
        rec.args = vec![which.to_owned()];
    }
}

/// The bulk-change decision (R-014) for a session process deleting,
/// writing or truncating `path`, a file born at `born`, on top of `base`,
/// which it never softens: a change is counted only if nothing else refuses
/// it. `marker` says whether a folder holds a project marker. Also whether
/// the block is to be told ([`tally`]).
fn bulk(
    layers: &Layers,
    base: policy::Decision,
    path: &str,
    born: SystemTime,
    agent: Option<&AgentTag>,
    marker: &dyn Fn(&str) -> bool,
) -> (policy::Decision, bool) {
    let Some(tag) = agent else {
        return (base, true);
    };
    // Most of a session's changes are in temporary folders, caches and
    // generated folders, which never count, so those are let go before
    // anything is looked up.
    if base.would == Verdict::Deny || !policy::bulk::counts(path, &[], &policy::bulk::no_marker) {
        return (base, true);
    }
    let Some(c) = counting(layers, tag) else {
        return (base, true);
    };
    tally(layers, base, &c.key, path, usize::from(c.counts(path, born, marker)))
}

/// One end of a rename, for the bulk-change count.
#[derive(Clone, Copy)]
struct RenameEnd<'a> {
    path: &'a str,
    born: SystemTime,
}

/// The file a rename or an exchange finds at its far end, for the
/// bulk-change count: when it was made, whether it is a folder, whether it
/// is the source itself, as in a rename that changes only the case of its
/// name, and whether the call moves it to the source's name, as an exchange
/// does. A rename's far end is replaced; in a swap the other of its two
/// renames moves it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct There {
    born: SystemTime,
    folder: bool,
    itself: bool,
    moves: bool,
}

/// The bulk-change decision (R-014) for a session's rename, on top of
/// `base`. The source taken from its name is one change; a folder renamed
/// out of the counted area, or below a name under which its files would
/// stop counting, now or once a marker is put beside it
/// (`policy::bulk::renamed_to_skipped`), is instead as many as `held` finds
/// it holds files from before the session, and at least one if it predates
/// the session itself, unless its files never count, as a dependency
/// folder's do not. A file the rename replaces (`replaced`) is one more. Also
/// whether the decision is this rule's and counted the file replaced,
/// which its block then names, as the one whose content would be lost.
fn rename_bulk(
    layers: &Layers,
    base: policy::Decision,
    agent: Option<&AgentTag>,
    (source, folder): (RenameEnd<'_>, bool),
    (destination, replaced): (&str, Option<There>),
    marker: &dyn Fn(&str) -> bool,
    held: &mut dyn FnMut(&str, &Counting) -> usize,
) -> ((policy::Decision, bool), bool) {
    let Some(tag) = agent else {
        return ((base, true), false);
    };
    let first = |p: &str| policy::bulk::counts(p, &[], &policy::bulk::no_marker);
    if base.would == Verdict::Deny || !(first(source.path) || (replaced.is_some() && first(destination))) {
        return ((base, true), false);
    }
    let Some(c) = counting(layers, tag) else {
        return ((base, true), false);
    };
    let (n, onto) = renamed(&c, (source, folder), (destination, replaced), marker, held);
    // A file saved by a rename over it is one file, whatever the new one was
    // called.
    let counted = tally(layers, base, &c.key, if onto { destination } else { source.path }, n);
    let named = onto && counted.0.rule == Some(policy::bulk::RULE);
    (counted, named)
}

/// R-014 for a session's rename of the file `source` to `destination`, on top of
/// `earlier`, where it gives one more file the same new ending
/// (`policy::bulk::Renames`): let through, and told once in the session, with
/// what to say of it. What another rule decided is left as it is, and not
/// counted.
fn one_ending(layers: &Layers, earlier: (policy::Decision, bool), agent: Option<&AgentTag>, source: RenameEnd<'_>, destination: &str) -> ((policy::Decision, bool), Option<policy::bulk::Renamed>) {
    let longer = destination.strip_prefix(source.path).is_some_and(|more| more.starts_with('.'));
    let Some(tag) = agent.filter(|_| longer && earlier.0.rule.is_none()) else {
        return (earlier, None);
    };
    let ending = policy::bulk::ending_given(policy::Platform::MacOs, &lock(&layers.projects), tag, source.path, destination, || Some(source.born));
    let told = ending.and_then(|e| lock(&layers.renames).renamed(policy::bulk::excluded_session(tag), source.path, e, Instant::now()));
    (if told.is_some() { (policy::bulk::ONE_ENDING, true) } else { earlier }, told)
}

/// How many changes a rename is against `c`, and whether the file it replaces
/// is one of them ([`rename_bulk`]).
fn renamed(
    c: &Counting,
    (source, folder): (RenameEnd<'_>, bool),
    (destination, replaced): (&str, Option<There>),
    marker: &dyn Fn(&str) -> bool,
    held: &mut dyn FnMut(&str, &Counting) -> usize,
) -> (usize, bool) {
    let mut n = 0;
    if c.counts_place(source.path, marker) {
        let itself = usize::from(policy::bulk::predates(source.born, c.started));
        // A folder renamed to node_modules, or to a build folder's name, takes
        // its files out of the count while they stay in the area, so it counts
        // them as one renamed out of it does. A rename onto the folder itself
        // changes only the case of its name, so its last name is judged as new;
        // and so is one onto any existing destination, whose spelling after the
        // rename the event cannot give, folded. A rename to a new path is
        // judged by its exact names.
        let in_place = replaced.is_some() && destination.rsplit('/').next().is_some_and(policy::bulk::skipping_name);
        // The names first: they ask nothing of the file system, and when
        // they settle it no marker is asked of the destination.
        let leaves = || policy::bulk::renamed_to_skipped(source.path, destination) || in_place || !c.counts_place(destination, marker);
        let files_count = || c.counts_place(&format!("{}/_", source.path), marker);
        n += match folder && leaves() && files_count() {
            true => held(source.path, c).max(itself),
            false => itself,
        };
    }
    // The file there is replaced, unless it is the source itself.
    let onto = replaced.is_some_and(|t| !t.itself && c.counts(destination, t.born, marker));
    n += usize::from(onto);
    // An exchange moves a folder at the far end to the source's name, so its
    // files that would stop counting there count, as the source's do. A
    // rename's far end is replaced, not moved: a swap arrives as two renames,
    // one each way, the far end's files counted on the leg that moves them, so
    // counting them here too would count them twice, and scan a full folder a
    // failing rename would never have taken.
    if replaced.is_some_and(|t| t.folder && t.moves && !t.itself) {
        let arrives = || !c.counts_place(source.path, marker) || policy::bulk::renamed_to_skipped(destination, source.path);
        if arrives() && c.counts_place(&format!("{destination}/_"), marker) {
            n += held(destination, c);
        }
    }
    (n, onto)
}

/// Note a session's taking away of a project marker at `path`, by a
/// deletion or a rename of it away, so that putting it back counts nothing: the
/// folder held a marker before, so its build folders were skipped all along.
fn marker_removed(layers: &Layers, agent: Option<&AgentTag>, path: &str) {
    let (Some(tag), Some((_, name))) = (agent, path.rsplit_once('/')) else {
        return;
    };
    if !policy::bulk::marker_name(name) {
        return;
    }
    if let Some(c) = counting(layers, tag) {
        lock(&layers.markers_removed).took(&c.key, path, Instant::now());
    }
}

/// Whether an AUTH message of `event`'s kind, asking for the common
/// attributes `commonattr` where it is a setattrlist, is answered in the
/// handler, before any queue.
fn answered_at_intake(event: es_event_type_t, commonattr: Option<u32>) -> bool {
    event == es_event_type_t::ES_EVENT_TYPE_AUTH_SETATTRLIST && commonattr.is_some_and(|c| !sets_creation_date(c))
}

/// Whether a move of `event`'s kind is counted under R-014 as a rename is:
/// a rename, and an exchange. A swap by renamex_np(2) with RENAME_SWAP comes as
/// two renames, one each way, on macOS 26 and 27; XNU's
/// `mac_vnode_check_rename_swap` could also ask a policy's swap hook with the
/// two files, so an exchange is counted at both ends too.
fn counts_moves(event: EventKind) -> bool {
    matches!(event, EventKind::AuthRename | EventKind::AuthExchangedata)
}

/// Whether a change of `event`'s kind to a file is one of R-014's changes: a
/// deletion, a truncation, a copy over a file there already (`existing`),
/// which replaces its content, and a creation date set.
fn bulk_counted(event: EventKind, existing: bool) -> bool {
    match event {
        EventKind::AuthUnlink | EventKind::AuthTruncate | EventKind::AuthSetattrlist => true,
        EventKind::AuthCopyfile => existing,
        _ => false,
    }
}

/// The creation date's bit in an attribute list's common attributes
/// (`ATTR_CMN_CRTIME`, sys/attr.h).
const ATTR_CMN_CRTIME: u32 = 0x0000_0200;

/// Whether a setattrlist(2) asking for `commonattr` sets a file's creation
/// date. R-014 counts only files born before the session, and a file's owner
/// may set its creation date. In XNU only `setattrlist_internal`, which
/// setattrlist, fsetattrlist and setattrlistat share, sets an existing file's
/// (`bsd/vfs/vfs_attrlist.c`, main branch), after
/// `mac_vnode_check_setattrlist`; utimes(2) can move it back, never
/// forward. So a session's setting of one on a counted file is a change: it
/// costs what deleting the file would.
fn sets_creation_date(commonattr: u32) -> bool {
    commonattr & ATTR_CMN_CRTIME != 0
}

/// The bulk-change decision (R-014) for a session's hard link of `source`
/// to `destination`, on top of `base`. A second name where the file would
/// not count lets a write through that name go uncounted, so such a link of one
/// of the developer's files is one change, as a rename of it away is: below a
/// folder named as a generated or build folder that its own folder is not, or
/// where it would not count at all. A link where the file still counts is not a
/// change.
fn link_bulk(
    layers: &Layers,
    base: policy::Decision,
    agent: Option<&AgentTag>,
    source: RenameEnd<'_>,
    destination: &str,
    marker: &dyn Fn(&str) -> bool,
) -> (policy::Decision, bool) {
    let Some(tag) = agent else {
        return (base, true);
    };
    if base.would == Verdict::Deny || !policy::bulk::counts(source.path, &[], &policy::bulk::no_marker) {
        return (base, true);
    }
    let Some(c) = counting(layers, tag) else {
        return (base, true);
    };
    tally(layers, base, &c.key, source.path, linked(&c, source, destination, marker))
}

/// How many changes a hard link of `source` to `destination` is against `c`
/// ([`link_bulk`]).
fn linked(c: &Counting, source: RenameEnd<'_>, destination: &str, marker: &dyn Fn(&str) -> bool) -> usize {
    let folder = |p: &str| p.rsplit_once('/').map_or("", |(f, _)| f).to_owned();
    let leaves = policy::bulk::renamed_to_skipped(&folder(source.path), &folder(destination)) || !c.counts_place(destination, marker);
    usize::from(leaves && c.counts(source.path, source.born, marker))
}

/// The bulk-change decision (R-014) for a session putting a file or folder
/// at `path`, by a creation, copy, rename, link or clone, on top of `base`.
/// A project marker put beside one of the developer's folders named as a
/// build folder, where no marker was (`marker`, asked before it arrives),
/// takes that folder's files out of the count, so its arrival counts them, as a
/// rename to such a name does: each such folder (`builds` lists them) whose
/// files count now, by `held`. Anything else put in place is no change.
/// `existing` says the call lands on a file there already, as a rename or copy
/// over one does.
#[allow(clippy::too_many_arguments)]
fn marker_bulk(
    layers: &Layers,
    base: policy::Decision,
    agent: Option<&AgentTag>,
    path: &str,
    existing: bool,
    marker: &dyn Fn(&str) -> bool,
    builds: &dyn Fn(&str) -> Vec<String>,
    held: &mut dyn FnMut(&str, &Counting) -> usize,
) -> (policy::Decision, bool) {
    let Some(tag) = agent else {
        return (base, true);
    };
    let Some((folder, name)) = path.rsplit_once('/') else {
        return (base, true);
    };
    // The name first, then whether files beside it could count at all,
    // before anything is looked up.
    let first = || policy::bulk::counts(&format!("{folder}/build/_"), &[], &policy::bulk::no_marker);
    // The name as the marker check finds it. One put over a file there already
    // finds a marker there by that name, so nothing is asked of the file
    // system, on a volume that is not local either.
    if base.would == Verdict::Deny || !policy::bulk::marker_name(name) || existing || !first() {
        return (base, true);
    }
    let Some(c) = counting(layers, tag) else {
        return (base, true);
    };
    // One the session took away a moment ago, as a checkout does with a changed
    // marker, is put back free.
    if lock(&layers.markers_removed).puts_back(&c.key, path, Instant::now()) || marker(folder) {
        return (base, true);
    }
    let mut n = 0;
    for b in builds(folder) {
        if c.counts_place(&format!("{b}/_"), marker) {
            n += held(&b, &c);
        }
    }
    tally(layers, base, &c.key, folder, n)
}

/// How many files from before the session (`c.started`) are under the
/// folder `dir`, counted until past the limit, not inside a folder whose
/// files never count, nor inside the session's projects. A scan cut short,
/// by its entries, its time, its depth or a folder it cannot list, counts as
/// past the limit: what it did not reach could be the developer's. A folder
/// gone meanwhile holds nothing.
fn files_held(dir: &Path, c: &Counting, scan: &mut Scan) -> usize {
    let want = policy::bulk::LIMIT + 1;
    let mut found = 0;
    count_held(dir, c, want, scan, 0, &mut found);
    if scan.cut_short { want } else { found.min(want) }
}

fn count_held(dir: &Path, c: &Counting, want: usize, scan: &mut Scan, depth: usize, found: &mut usize) {
    if depth > 8 {
        scan.cut_short = true;
        return;
    }
    // A folder that cannot be listed, or a listing that fails part way, is a
    // part the scan did not reach. One gone, or replaced by a file, meanwhile
    // holds nothing.
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => return,
        Err(_) => {
            scan.cut_short = true;
            return;
        }
    };
    // The folder's entries first, to know whether a project marker sits
    // beside its build folders.
    let mut children = Vec::new();
    for e in entries {
        if !scan.take() {
            return;
        }
        match e {
            Ok(e) => children.push(e.path()),
            Err(_) => {
                scan.cut_short = true;
                return;
            }
        }
    }
    if own_project(dir, Some(&children), c) {
        return;
    }
    let marker = children.iter().any(|p| p.file_name().and_then(OsStr::to_str).is_some_and(policy::bulk::is_marker));
    for path in children {
        if *found >= want || scan.cut_short {
            return;
        }
        // An entry gone meanwhile holds nothing; one that cannot be read is a
        // part the scan did not reach.
        let m = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                scan.cut_short = true;
                return;
            }
        };
        if !m.is_dir() {
            // A file whose birth is not reported is taken as the developer's.
            *found += usize::from(m.created().map_or(true, |b| policy::bulk::predates(b, c.started)));
            continue;
        }
        let name = path.file_name().and_then(OsStr::to_str).unwrap_or("");
        let project = path.to_str().is_some_and(|p| c.projects.iter().any(|q| policy::same_path(q, p)));
        // A folder on a volume that is not local is not looked into: the
        // scan is cut short, so the count is past the limit.
        if !policy::bulk::skipped_folder(name, marker) && !project && !scan.skips(&path) {
            count_held(&path, c, want, scan, depth + 1, found);
        }
    }
}

/// Whether the folder `dir` holds a project marker (`policy::bulk::MARKERS`
/// by name, which the volume matches as it matches names, in any case on
/// one that ignores case, or an `*.xcodeproj` among its first entries). Its
/// listing is read by `policy::bulk::marker_name`, the test a marker's
/// arrival is judged by, so whatever this finds was judged when it came.
fn has_marker(dir: &str) -> bool {
    let d = Path::new(dir);
    policy::bulk::MARKERS.iter().any(|m| fs::symlink_metadata(d.join(m)).is_ok())
        || fs::read_dir(d)
            .is_ok_and(|entries| entries.flatten().take(MARKER_SCAN).any(|e| e.file_name().to_str().is_some_and(policy::bulk::marker_name)))
}

/// Whether something was at `path` before `started`, by its creation date. One
/// not reported was not. A session can set back the date of a file it owns.
fn was_there(path: &Path, started: SystemTime) -> bool {
    fs::symlink_metadata(path).and_then(|m| m.created()).is_ok_and(|b| policy::bulk::predates(b, started))
}

/// Whether the folder `dir` was a project of its own before the session `c`
/// counts started, for one with no project (`policy::bulk::was_project_on`),
/// from its entries, `listed` where all of them were read already.
fn own_project(dir: &Path, listed: Option<&[PathBuf]>, c: &Counting) -> bool {
    let (Some(verdicts), Some(at)) = (&c.wide, dir.to_str()) else { return false };
    let which = || {
        let m = fs::symlink_metadata(dir).ok()?;
        Some(((m.dev(), m.ino()), m.created().is_ok_and(|b| policy::bulk::predates(b, c.started))))
    };
    let marked = || {
        let names: Vec<String> = match listed {
            Some(all) => all.iter().filter_map(|p| p.file_name()?.to_str().map(str::to_owned)).collect(),
            None => fs::read_dir(dir).map(|es| es.flatten().take(MARKER_SCAN).filter_map(|e| e.file_name().into_string().ok()).collect()).unwrap_or_default(),
        };
        policy::bulk::marked(&names, listed.is_some(), &|n| was_there(&dir.join(n), c.started))
    };
    policy::bulk::was_project_on(policy::Platform::MacOs, verdicts, &c.key, at, &which, &marked)
}

/// Every build folder's name in the folder `dir`, whether there or not: the
/// strict form of [`exact_builds`].
fn every_build(dir: &str) -> Vec<String> {
    policy::bulk::BUILD_OUTPUTS.iter().map(|b| format!("{dir}/{b}")).collect()
}

/// The folders in `dir` whose listed names are exact build folders' names,
/// in `policy::bulk::BUILD_OUTPUTS`' order. A folder gone holds none; a
/// listing that fails, or runs past [`BUILDS_SCAN`] entries, gives every
/// name ([`every_build`]), each of which the scan then finds, or finds gone.
fn exact_builds(dir: &str) -> Vec<String> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(_) => return every_build(dir),
    };
    let mut found = Vec::new();
    for (n, e) in entries.enumerate() {
        let Ok(e) = e else {
            return every_build(dir);
        };
        if n >= BUILDS_SCAN {
            return every_build(dir);
        }
        if let Some(name) = e.file_name().to_str()
            && policy::bulk::BUILD_OUTPUTS.contains(&name)
            && e.file_type().is_ok_and(|t| t.is_dir())
        {
            found.push(name.to_owned());
        }
    }
    policy::bulk::BUILD_OUTPUTS.iter().filter(|b| found.iter().any(|f| f == *b)).map(|b| format!("{dir}/{b}")).collect()
}

/// How many of a folder's entries are read for its build folders before it
/// is taken as holding every one.
const BUILDS_SCAN: usize = 4096;

/// How many of a folder's entries are looked at for an `*.xcodeproj`
/// marker; past that it is taken as having none, so its build folders
/// count.
const MARKER_SCAN: usize = 256;

/// The worker's filesystem calls on paths a session can choose or influence:
/// each made by a helper, which the worker waits for only until a deadline, and
/// none at all on a volume that is not local. With no answer, each takes its
/// check's strict form.
struct FsCalls<'a> {
    helper: &'a Helper,
    volumes: &'a Mutex<volumes::Volumes>,
}

impl Ctx {
    fn fs(&self) -> FsCalls<'_> {
        FsCalls { helper: &self.helper, volumes: &self.volumes }
    }
}

impl FsCalls<'_> {
    /// The mount points of volumes that are not local, for a scan on a
    /// helper; None if `path`, on the volume `dev`, is on one itself.
    fn local(&self, dev: u64, path: &str) -> Option<Vec<String>> {
        let v = lock(self.volumes);
        (v.local(dev) && !v.elsewhere(path)).then(|| v.points_elsewhere())
    }

    /// R-014's marker check ([`has_marker`]) of the folder `dir`, above a
    /// file on the volume `dev`. With no answer, the folder holds no marker:
    /// the strict form, under which its build folders' files count.
    fn marker(&self, dev: u64, dir: &str) -> bool {
        if self.local(dev, dir).is_none() {
            return false;
        }
        let dir = dir.to_owned();
        self.helper.call(call_until(), move || has_marker(&dir)).unwrap_or(false)
    }

    /// The top folder of the repository the folder `start`, on the volume
    /// `dev`, is in (`policy::persist::repository_top`). With no answer,
    /// none: the session's project is where it started.
    fn repository_top(&self, dev: u64, start: &str) -> Option<String> {
        self.local(dev, start)?;
        let (start, until) = (start.to_owned(), call_until());
        // Past its time, as if a file were there, which ends the search.
        let look = move |p: &str| if Instant::now() < until { fs::symlink_metadata(p).ok().map(|m| m.is_dir()) } else { Some(false) };
        self.helper.call(until, move || policy::persist::repository_top(policy::Platform::HOST, &start, &look)).flatten()
    }

    /// R-014's look at the folders above a file on the volume `dev`
    /// ([`own_project`]), in one call. None with no answer, or where one of
    /// them is on a volume that is not local: none is then known to be a
    /// project, so the change counts.
    fn projects(&self, dev: u64, folders: Vec<String>, c: &Counting) -> Option<bool> {
        if folders.iter().any(|f| self.local(dev, f).is_none()) {
            return None;
        }
        let c = c.clone();
        self.helper.call(call_until(), move || folders.iter().any(|f| own_project(Path::new(f), None, &c)))
    }

    /// Which folder is at `dir`, on the volume `dev`, and when it was made.
    fn folder_at(&self, dev: u64, dir: &str) -> Folder {
        self.local(dev, dir)?;
        let dir = dir.to_owned();
        self.helper.call(call_until(), move || fs::symlink_metadata(dir).ok().and_then(|m| Some(((m.dev(), m.ino()), m.created().ok()?)))).flatten()
    }

    /// The folders in the folder `dir`, on the volume `dev`, whose names as
    /// the folder lists them are exact build folders' names
    /// (`policy::bulk::BUILD_OUTPUTS`): only those are skipped where files are
    /// counted, so a `Build` is not among them. With no answer, the strict
    /// form: every such name, as if each were a folder.
    fn builds_beside(&self, dev: u64, dir: &str) -> Vec<String> {
        if self.local(dev, dir).is_none() {
            return every_build(dir);
        }
        let d = dir.to_owned();
        self.helper.call(call_until(), move || exact_builds(&d)).unwrap_or_else(|| every_build(dir))
    }

    /// Whether the folder `dir`, on the volume `dev`, holds an application
    /// ([`bundles::has_application`]); None with no answer.
    fn holds_application(&self, dev: u64, dir: &str) -> Option<bool> {
        let remote = self.local(dev, dir)?;
        let (dir, elsewhere) = (PathBuf::from(dir), !policy::bundles::holds(dir));
        self.helper.call(call_until(), move || bundles::has_application(&dir, elsewhere, &remote)).flatten()
    }

    /// R-014's count of the files a folder on the volume `dev` holds from
    /// before the session ([`files_held`]), by a scan that stops by `stop`
    /// and within the message's share. With no answer, the strict form:
    /// past the limit.
    fn folder_count(&self, dev: u64, dir: &str, c: &Counting, stop: Instant) -> usize {
        let past = policy::bulk::LIMIT + 1;
        let Some(elsewhere) = self.local(dev, dir) else {
            return past;
        };
        let until = within_message(stop);
        let (dir, c) = (PathBuf::from(dir), c.clone());
        self.helper
            .call(until, move || files_held(&dir, &c, &mut Scan { elsewhere, ..Scan::new(SCAN_BUDGET, Some(until)) }))
            .unwrap_or(past)
    }

    /// A scan of the folder `dir` on the volume `dev` that notes protected
    /// files (`job`), until `stop` and within the message's share: what it
    /// found, and whether it was cut short, as it is with no answer.
    fn scan(&self, dev: u64, dir: &str, stop: Instant, job: impl FnOnce(&mut Found, &mut Scan) + Send + 'static) -> (Found, bool) {
        let Some(elsewhere) = self.local(dev, dir) else {
            return (Found::default(), true);
        };
        let until = within_message(stop);
        let run = move || {
            let (mut found, mut scan) = (Found::default(), Scan { elsewhere, ..Scan::new(SCAN_BUDGET, Some(until)) });
            job(&mut found, &mut scan);
            (found, scan.cut_short)
        };
        self.helper.call(until, run).unwrap_or_else(|| (Found::default(), true))
    }

    /// Which of a full part's `entries` are dead ([`dead_places_by`]), each
    /// read by its own lstat and its owner's listeners listed, all on a helper,
    /// within one call's wait and never on a volume that is not local; what is
    /// not read in time is taken as live. None with no answer.
    fn dead_places(&self, entries: Vec<((u64, u64), String)>, own: u32) -> Option<HashSet<(u64, u64)>> {
        let elsewhere = lock(self.volumes).points_elsewhere();
        let until = call_until();
        self.helper.call(until, move || {
            use std::os::unix::fs::FileTypeExt;
            // Not read, in time or on a volume that is not local: live.
            let stat = |path: &str| {
                if Instant::now() >= until || volumes::under(&elsewhere, path) {
                    return None;
                }
                Some(fs::symlink_metadata(path).ok().filter(|m| m.file_type().is_socket()).map(|m| (m.dev(), m.ino(), m.uid())))
            };
            let read: Vec<((u64, u64), String)> = entries;
            let listened = |uid: u32| {
                let found = listening(uid, own, until, Keep::Every, &elsewhere)?;
                Some(found.iter().filter_map(|b| b.at).collect())
            };
            dead_places_by(&read, stat, listened)
        })
    }

    /// What the symbolic link at `path`, on the volume `dev`, leads to
    /// ([`reach_of`]), read on a helper within one call's wait; None with no
    /// answer. A link on a volume that is not local is not read, and leads to
    /// nothing kept.
    fn reach(&self, dev: u64, path: &str) -> Option<Reach> {
        let Some(elsewhere) = self.local(dev, path) else {
            return Some(Reach::Other);
        };
        let (path, until) = (path.to_owned(), call_until());
        self.helper.call(until, move || reach_of(&path, &elsewhere, until)).flatten()
    }

    /// The volume and inode, owner and birth of the file at `path`, in a folder
    /// on the volume `dev`, by its own lstat; None with no answer.
    fn stat_bound(&self, dev: u64, path: &str) -> Option<((u64, u64), u32, SystemTime)> {
        self.local(dev, path)?;
        let path = path.to_owned();
        let read = move || {
            let m = fs::symlink_metadata(&path).ok()?;
            Some(((m.dev(), m.ino()), m.uid(), m.created().ok()?))
        };
        self.helper.call(call_until(), read).flatten()
    }

    /// The volume and inode of the file at `path`, in a folder on the volume
    /// `dev`, by its own lstat; None with no answer.
    fn stat_id(&self, dev: u64, path: &str) -> Option<(u64, u64)> {
        self.local(dev, path)?;
        let path = path.to_owned();
        self.helper.call(call_until(), move || fs::symlink_metadata(&path).ok().map(|m| (m.dev(), m.ino()))).flatten()
    }

    /// What the start of the program at `path` says, whose file was `file` as it
    /// was run (R-045); None with no answer.
    fn program_start(&self, path: &str, file: crate::disguise::Version) -> Option<crate::disguise::Read> {
        self.local(file.dev, path)?;
        let path = path.to_owned();
        self.helper.call(call_until(), move || crate::disguise::read_start(&path, &file)).flatten()
    }

    /// The type and mode of the file at `path`, by its own lstat; None with no
    /// answer.
    fn mode(&self, path: &str) -> Option<u32> {
        if lock(self.volumes).elsewhere(path) {
            return None;
        }
        let path = path.to_owned();
        self.helper.call(call_until(), move || fs::symlink_metadata(&path).ok().map(|m| m.mode())).flatten()
    }

    /// An interpreter's absolute script argument as its real path
    /// (`lineage::real_path`); None with no answer, so the new image is not
    /// the agent's own.
    fn real_script(&self, arg: &str) -> Option<String> {
        if lock(self.volumes).elsewhere(arg) {
            return None;
        }
        let arg = arg.to_owned();
        self.helper.call(call_until(), move || lineage::real_path(&arg)).flatten()
    }
}

/// A process image's session, whether it is its session's own agent
/// process, and whether it is taken as started with a loading `DYLD_`
/// variable, so that it stands as no credential's consumer or owner
/// (`policy::Code`): as lineage recorded it; or, for an image lineage never
/// recorded that is in a session through its parent, as its argument
/// area says, read by a helper, and with no standing if that cannot be read
/// in time ([`dyld_standing`]).
fn lineage_of(ctx: &Ctx, token: model::ProcessToken, parent: Option<model::ProcessToken>) -> (Option<AgentTag>, bool, bool) {
    let (agent, own, dyld, recorded) = {
        let tracker = lock(&ctx.tracker);
        (tracker.attribute(token, parent), tracker.is_own(token.key), tracker.started_with_dyld(token.key), tracker.recorded(token.key))
    };
    let dyld = dyld_standing(agent.is_some() && !recorded, dyld, || unrecorded_dyld(ctx, token));
    (agent, own, dyld)
}

/// Whether an image is taken as started with a loading `DYLD_` variable. As
/// lineage says (`recorded_dyld`), unless it is `unrecorded` and in a session,
/// when its environment, as `read` gives it, says; with no answer, it is, so it
/// has no standing.
fn dyld_standing(unrecorded: bool, recorded_dyld: bool, read: impl FnOnce() -> Option<bool>) -> bool {
    recorded_dyld || (unrecorded && read().unwrap_or(true))
}

/// How many unrecorded images' environments are kept, before all are
/// forgotten and read again as needed.
const UNRECORDED_KEPT: usize = 4096;

/// Whether the unrecorded image `token` was started with a loading
/// `DYLD_` variable, read once by a helper and then kept by image; None if
/// it could not be read in time, which is not kept, so a later message
/// tries again.
fn unrecorded_dyld(ctx: &Ctx, token: model::ProcessToken) -> Option<bool> {
    let image = (token.key.pid, token.key.generation);
    if let Some(&d) = lock(&ctx.unrecorded).get(&image) {
        return Some(d);
    }
    let d = ctx.helper.call(call_until(), move || seed::dyld_env_of(token)).flatten()?;
    let mut kept = lock(&ctx.unrecorded);
    if kept.len() >= UNRECORDED_KEPT {
        kept.clear();
    }
    kept.insert(image, d);
    Some(d)
}

/// The decisions on a create, truncate, copy over or unlink from a session,
/// before the bulk-change count: a credential deleted, emptied or copied
/// over (`policy::decide_remove`, `protected` being the file's protection,
/// by its path or inode), a symbolic link made in a folder that holds
/// credentials (`policy::decide_link_in`), and a file that runs code later
/// written or, by a symbolic link, put in place (R-013). Each only ever
/// makes the decision stricter. Also whether to tell it.
#[allow(clippy::too_many_arguments)]
fn change_layers(
    layers: &Layers,
    event: EventKind,
    path: &str,
    symlink: bool,
    protected: Option<policy::Protected>,
    agent: Option<&AgentTag>,
    code: &policy::Code<'_>,
    consumers: &[policy::Consumer],
) -> (policy::Decision, bool) {
    let mut base = match event {
        EventKind::AuthUnlink | EventKind::AuthTruncate => policy::decide_remove(protected, agent, code),
        // A copy over a credential rewrites it, as a truncate does.
        EventKind::AuthCopyfile => match policy::decide_remove(protected, agent, code) {
            d if d.would == Verdict::Deny => policy::Decision { reason: "protected credential file copied over from an agent session", ..d },
            d => d,
        },
        _ => policy::Decision::ALLOW,
    };
    if symlink && base.would != Verdict::Deny {
        let linked = policy::decide_link_in(path, agent, code, consumers);
        if linked.would == Verdict::Deny {
            base = linked;
        }
    }
    // An unlink plants nothing, but may take one of the machine's settings or a
    // record of what happened; a truncate both rewrites and removes.
    let dropped = |on| if event == EventKind::AuthCreate { on } else { hosts_dropped(layers, on, path, agent, code) };
    dropped(match event {
        EventKind::AuthUnlink => {
            let machine = crate::settings::decide_write(path, false, agent);
            match base.would != Verdict::Deny && machine.would == Verdict::Deny {
                true => (machine, true),
                false => agent.and_then(|tag| record_changed(layers, &base, path, false, tag)).unwrap_or((base, true)),
            }
        }
        _ => {
            let planted = planting(layers, base, path, symlink, agent, code);
            let linked = agent.filter(|_| symlink && planted.0.would != Verdict::Deny).and_then(|tag| {
                let own = lock(&layers.projects).own(&tag.session);
                lock(&layers.trees).link(policy::Platform::HOST, path, None, tag, own.whole())
            });
            linked.map_or(planted, |d| (d, true))
        }
    })
}

/// The refusal of a move of `ends`, with `far` at its destination, that takes
/// what a session wrote in a folder it made itself where it may not write it
/// (R-013), or may bring what it is exchanged with there; or the telling of a
/// link moved that may lead to what it wrote.
fn tree_moved(layers: &Layers, ends: &Ends<'_>, far: Far, tag: &AgentTag, code: &policy::Code<'_>) -> Option<policy::Decision> {
    let own = lock(&layers.projects).own(&tag.session);
    let project = own.whole();
    let mut trees = lock(&layers.trees);
    let mut told = None;
    for at in [(ends.symlink, ends.destination), (far.link, ends.source)].into_iter().filter_map(|(link, at)| link.then_some(at)) {
        match trees.link(policy::Platform::HOST, at, None, tag, project) {
            Some(d) if d.would == Verdict::Deny => return Some(d),
            d => told = told.or(d),
        }
    }
    if !ends.folder && !far.folder {
        return told;
    }
    let put = policy::persist::Put { from: ends.source, to: ends.destination, there: far.there };
    trees.moves(policy::Platform::HOST, put, tag, project, &|p, folder| policy::persist::decide_put(p, folder, Some(tag), code, own.at(policy::Platform::HOST, p, folder))).or(told)
}

/// A folder made, or asked to be removed, at `from`, or moved, cloned or
/// exchanged from there to `to`, with what was `there`, in the session `agent`
/// or outside every session: whose each folder is from then on. A change that
/// was not let through (`sent`) alters nothing.
fn folder_changed(layers: &Layers, sent: Answer, event: EventKind, agent: Option<&AgentTag>, (from, to): (&str, &str), there: policy::persist::There) {
    if sent != Answer::Allow {
        return;
    }
    let put = policy::persist::Put { from, to, there };
    let own = agent.map(|t| lock(&layers.projects).own(&t.session)).unwrap_or_default();
    let project = own.whole();
    let mut trees = lock(&layers.trees);
    match event {
        EventKind::AuthCreate => trees.made(agent, from, project),
        EventKind::AuthUnlink => trees.removed(agent, from, project),
        EventKind::AuthRename | EventKind::AuthExchangedata => trees.put(agent, put, false, project),
        EventKind::AuthClone => trees.put(agent, put, true, project),
        _ => {}
    }
}

/// What an unlink, truncate or copy over of the existing file `(dev, ino)`
/// at `path` reaches. First, the credential it removes or rewrites: by its
/// path, or under another name by an inode already noted, with the
/// credential's own path; for an unlink, an SSH agent's socket too, by its
/// path or as one known by inode or expected, with where it was bound if
/// that is another name. Second, for a truncate or a copy over, the
/// place of the file that runs code later that it rewrites under any name,
/// as the start-up scan noted it; an unlink plants nothing.
fn reached(ix: &mut policy::Index, event: EventKind, path: &str, (dev, ino): (u64, u64)) -> (Option<policy::Protected>, Option<String>, Option<String>) {
    use EventKind::{AuthCopyfile, AuthTruncate, AuthUnlink};
    if !matches!(event, AuthUnlink | AuthTruncate | AuthCopyfile) {
        return (None, None, None);
    }
    let socket = |p: policy::Protected| event == AuthUnlink && p == policy::AGENT_SOCKET;
    let by_path = policy::protected(path).or_else(|| policy::agent_socket(path).filter(|p| socket(*p)));
    let (protected, alias_of) = match by_path {
        Some(p) => (Some(p), None),
        None => match ix.recognise(dev, ino, path) {
            Some((p, at)) if policy::protected_file(&at).is_some() => (Some(p), Some(at)),
            Some((p, at)) if ix.identity_key(&at) => (Some(p), another_name(at, path)),
            Some((p, at)) if socket(p) => (Some(p), another_name(at, path)),
            _ => (None, None),
        },
    };
    let planted = match event {
        AuthTruncate | AuthCopyfile => ix.planted_at(dev, ino).map(str::to_owned),
        _ => None,
    };
    (protected, alias_of, planted)
}

/// A copy's source refused: the decision, and the source's path, the
/// protected path it stands for when known by inode, and its volume and
/// inode, for the record and the block.
struct CopySource {
    decision: policy::Decision,
    path: String,
    alias_of: Option<String>,
    id: (u64, u64),
}

/// A session's copy of the file `from`, judged as a read of it would
/// be: a protected credential, by its path or as a file already known by
/// inode, as an open for reading is decided, consumers, exceptions and the
/// pause included; and for an install or build script's session, a file
/// R-022 protects. Some only when the copy is refused.
fn copy_source(ctx: &Ctx, from: &File<'_>, tag: &AgentTag, code: &policy::Code<'_>) -> Option<CopySource> {
    let path = record::lossy(from.path());
    let (dev, ino) = file_id(from);
    let (protected, alias_of) = copy_source_known(&mut lock(&ctx.index), &path, (dev, ino));
    let decision = {
        let state = lock(&ctx.guards);
        let guards = grant::Guards { exceptions: &state.exceptions, pause: state.pause }.for_stat(u32::from(from.stat().st_mode), u64::from(from.stat().st_nlink));
        copy_source_decision(&path, protected, FileKey { device: dev, inode: ino }, tag, code, &ctx.consumers, &guards)?
    };
    Some(CopySource { decision, path, alias_of, id: (dev, ino) })
}

/// The decision on a copy from `path`, protected as `protected`, by `tag`'s
/// session ([`copy_source`]); None if a read of it is not a protected
/// file's and would not be refused as a secret either.
/// A copy's source at `path`, `(dev, ino)`, as protected: by its path, or
/// by its file as a protected path's or a key an `IdentityFile` line names,
/// under any name; with the protected path it stands for, when it is
/// another name for one.
fn copy_source_known(ix: &mut policy::Index, path: &str, (dev, ino): (u64, u64)) -> (Option<policy::Protected>, Option<String>) {
    match policy::protected(path) {
        Some(p) => (Some(p), None),
        None => match ix.recognise(dev, ino, path) {
            Some((p, at)) if policy::protected_file(&at).is_some() => (Some(p), Some(at)),
            Some((p, at)) if ix.identity_key(&at) => (Some(p), another_name(at, path)),
            _ => (None, None),
        },
    }
}

fn copy_source_decision(
    path: &str,
    protected: Option<policy::Protected>,
    file: FileKey,
    tag: &AgentTag,
    code: &policy::Code<'_>,
    consumers: &[policy::Consumer],
    guards: &grant::Guards<'_>,
) -> Option<policy::Decision> {
    let read = grant::decide_open_guarded(protected, Some(file), Some(tag), code, consumers, guards, SystemTime::now(), false).decision;
    // `read.rule`, not `read.would == Deny`: a protected file read under a
    // scoped exception or a developer's pause is let through with its rule
    // still named (`grant::decide_open_guarded`), and losing that rule here
    // would let a decoy copied the same way fall into the native branch below:
    // `decoy_changed` would still find it, but with no rule of its own to
    // carry, `touched` cannot tell it from a decoy nothing protects. Keeping
    // the rule here also records a real protected file's own copy this way
    // honestly, Log or Allow, exactly as the open path already would.
    if read.rule.is_some() {
        return Some(policy::Decision { reason: "protected credential file copied from an agent session", ..read });
    }
    let secret = policy::reads::decide_open(path, FREAD, Some(tag));
    (secret.would == Verdict::Deny)
        .then_some(policy::Decision { reason: "a .env file, shell history or agent configuration copied from a script's session", ..secret })
}

/// A create, truncate, copy over or unlink of one file. Outside any session
/// it is allowed at once, with nothing more looked up. Inside one, decide,
/// reply, then log and tell only decisions with a rule, and at log level
/// `all` log what `record::logs_change` keeps besides, a folder apart. `path` is None for
/// a create whose destination is not reported, which no rule can judge;
/// `file` is the file there, if one is, `from` a copy's source, judged as a
/// read of it, and `volume` the volume of the folder the change is in;
/// `symlink` says a create makes a symbolic link. A creation date set
/// (`AuthSetattrlist`) is judged by the bulk-change rule alone.
#[allow(clippy::too_many_arguments)]
fn on_change(
    ctx: &Ctx,
    client: RawClient,
    msg: &Message,
    event: EventKind,
    path: Option<String>,
    (file, from, volume): (Option<&File<'_>>, Option<&File<'_>>, u64),
    (symlink, folder): (bool, bool),
    entry: Instant,
) {
    let actor = msg.process();
    let token = model_token(&actor.audit_token());
    let parent_token = actor.parent_audit_token().map(|t| model_token(&t));
    let (agent, own, dyld_env) = lineage_of(ctx, token, parent_token);
    let Some(tag) = agent.as_ref() else {
        let late = !reply_auth(ctx, client, msg, Answer::Allow);
        if let Some(p) = path.as_deref().filter(|_| folder) {
            folder_changed(&ctx.layers, Answer::Allow, event, None, (p, p), policy::persist::There::Nothing);
        }
        // A kept socket a process outside every session removes is forgotten.
        if event == EventKind::AuthUnlink
            && let (Some(f), Some(p)) = (file.filter(|f| is_socket(f)), path.as_deref())
        {
            let others = f.stat().st_nlink > 1;
            outside_changed(&mut lock(&ctx.layers.places), event, (p, file_id(f), true, others), ("", None, false));
            // And R-016's entry, once its last name goes.
            servers_changed(&mut lock(&ctx.layers.servers), event, (file_id(f), true, others), (None, false));
        }
        // R-030: a decoy changed, removed or copied outside every session,
        // after the answer, which it never changes.
        if let Some((decoy, at, id)) = decoy_changed(ctx, file, from, path.as_deref()) {
            let signing_id = actor.signing_id().to_string_lossy();
            let team_id = actor.team_id().to_string_lossy();
            let code = policy::Code { dyld_env, ..code_of(&actor, &signing_id, &team_id) };
            let seen = SeenOpen {
                msg_version: msg.version(),
                actor: process_info(&actor),
                path: at,
                alias_of: None,
                parent_token,
                responsible_token: actor.responsible_audit_token().map(|t| model_token(&t)),
            };
            let sent = if late { late_answer(ctx, msg) } else { Answer::Allow };
            let outcome = Outcome { agent: None, would: Verdict::Allow, sent, rule: None, guard: None, latency_us: record::micros(entry.elapsed()) };
            let mut rec = record::build_file(stamp_of(ctx, msg, model::rfc3339_utc(SystemTime::now())), event, seen, outcome);
            rec.late = late;
            tell_canary(ctx, rec, &decoy, &code, false, false, (Some(id), None));
        }
        return;
    };
    // The path as reported, for R-030's look after the answer.
    let reported = path.clone();
    let Some(path) = path else {
        reply_auth(ctx, client, msg, Answer::Allow);
        return;
    };
    // A file whose birth is not reported is taken as the developer's.
    let (id, made) = (file.map(file_id), file.map_or(SystemTime::UNIX_EPOCH, born));
    let signing_id = actor.signing_id().to_string_lossy();
    let team_id = actor.team_id().to_string_lossy();
    let code = policy::Code { agent_own: own, dyld_env, ..code_of(&actor, &signing_id, &team_id) };
    let (protected, alias_of, at) = match id {
        Some(id) => reached(&mut lock(&ctx.index), event, &path, id),
        None => (None, None, None),
    };
    let dated = event == EventKind::AuthSetattrlist;
    let mut layered = match dated {
        true => (policy::Decision::ALLOW, true),
        false => change_layers(&ctx.layers, event, at.as_deref().unwrap_or(&path), symlink, protected, Some(tag), &code, &ctx.consumers),
    };
    // A change at the path a dotfile link leads to, as a write to what
    // the link protects.
    if !dated && let Some(r) = ctx.targets.at(&path) {
        layered = on_top(layered, target_layer(&ctx.layers, layered.0, r, Some(tag), &code));
    }
    layered = bundles::layer(&ctx.layers, layered, Some(tag), bundles::change(event, &path, file.is_some() || bundles::exists(msg), folder), &|_| Some(false));
    // A socket's place: a session may not delete a socket a program outside
    // every session made (R-018) while one listens on it, a multiplexer's it
    // did not start (R-016), nor one an SSH agent is found listening on
    // (R-007). A kept one nobody listens on may go, its place reserved. A copy
    // over a socket removes it as a deletion does: copyfile(2) refuses a folder
    // at its destination, not a socket (XNU's `vfs_syscalls.c`).
    let mut vacates = None;
    if matches!(event, EventKind::AuthUnlink | EventKind::AuthCopyfile)
        && layered.0.would != Verdict::Deny
        && let (Some(f), Some((dev, ino))) = (file.filter(|f| is_socket(f)), id)
    {
        let kept = lock(&ctx.layers.places).recognise(dev, ino, &path);
        // A place R-016 knows the server of is told as R-016's.
        let server = lock(&ctx.layers.servers).maker(dev, ino).is_some();
        let stop = scan_stop(msg, entry);
        let owner = f.stat().st_uid;
        let maker = || socket_maker(ctx, &path, (dev, ino), (owner, made), &tag.session, stop);
        let listened = || listeners_of(ctx, owner, stop, Keep::Every).map(|found| found.iter().any(|l| l.on(&path, (dev, ino))));
        let (d, vacated) = socket_removed((kept, server), tag, maker, listened);
        if let Some(d) = d {
            layered = (d, true);
        }
        vacates = vacated.then(|| (dev, ino, path.clone()));
    }
    // A symbolic link deleted, or a copy put over it, judged as what it leads
    // to.
    if matches!(event, EventKind::AuthUnlink | EventKind::AuthCopyfile)
        && layered.0.would != Verdict::Deny
        && let (Some(_), Some((dev, _))) = (file.filter(|f| is_symlink(f)), id)
        && let Some(d) = link_refused(ctx, dev, &path, tag)
    {
        layered = (d, true);
    }
    // A place a socket left, taken by a creation or copy there, or a symbolic
    // link put where a folder above a place belongs.
    if matches!(event, EventKind::AuthCreate | EventKind::AuthCopyfile)
        && layered.0.would != Verdict::Deny
        && takes_place(&lock(&ctx.layers.places), event, &path, symlink)
    {
        layered = (policy::outside::decide_vacated(true, Some(tag)), true);
    }
    // A copy's source, as a read of it would be decided.
    let source = from.and_then(|f| copy_source(ctx, f, tag, &code)).filter(|_| layered.0.would != Verdict::Deny);
    if let Some(s) = &source {
        layered = (s.decision, true);
    }
    let beside = |d: &str| ctx.fs().marker(volume, d);
    let mut counted = layered;
    if bulk_counted(event, file.is_some()) {
        counted = on_top(counted, bulk(&ctx.layers, counted.0, &path, made, Some(tag), &beside));
        let mut one = |c: &Counting, in_project: &dyn Fn(&str) -> bool| (usize::from(c.counts(&path, made, in_project)), &*path);
        counted = widely(&ctx.layers, counted, Some(tag), &|f, c| ctx.fs().projects(volume, f, c), &mut one);
    }
    // A project marker made or copied in place.
    if matches!(event, EventKind::AuthCreate | EventKind::AuthCopyfile) {
        marker_arrives(&ctx.layers, Some(tag), &path, &|f| put_into(msg).or_else(|| ctx.fs().folder_at(volume, f)), &|f, c| ctx.fs().projects(volume, f, c));
        let builds = |d: &str| ctx.fs().builds_beside(volume, d);
        let stop = scan_stop(msg, entry);
        let mut held = |dir: &str, c: &Counting| ctx.fs().folder_count(volume, dir, c, stop);
        counted = on_top(counted, marker_bulk(&ctx.layers, counted.0, Some(tag), &path, file.is_some(), &beside, &builds, &mut held));
    }
    let (decision, tell) = others::changed(ctx, counted, Some(tag), event, volume, &path);
    // A refusal for the copy's source names the source.
    let (path, alias_of, id) = match source {
        Some(s) => (s.path, s.alias_of, Some(s.id)),
        None => (path, alias_of.filter(|_| decision.rule == protected.map(|p| p.rule)), id),
    };
    let (decision, refused) = ctx.judged(decision, Some(tag));
    let sent = decision.would.answer(ctx.mode);
    let late = others::answer(ctx, || reply_auth(ctx, client, msg, sent));
    if folder {
        let sent = if late { late_answer(ctx, msg) } else { sent };
        folder_changed(&ctx.layers, sent, event, Some(tag), (&path, &path), policy::persist::There::Nothing);
    }
    // R-030's look, after the answer, and for an answer the watchdog gave too,
    // which is recorded with its late answer.
    let decoy = decoy_changed(ctx, file, from, reported.as_deref());
    if late && decoy.is_none() {
        return;
    }
    let sent = if late { late_answer(ctx, msg) } else { sent };
    if !late {
        // A project marker taken away, which putting back then costs nothing.
        if event == EventKind::AuthUnlink && sent == Answer::Allow {
            marker_removed(&ctx.layers, Some(tag), &path);
        }
        // A kept socket nobody listened on, let go: its place is reserved.
        if let Some((dev, ino, left)) = vacates.filter(|_| sent == Answer::Allow) {
            let mut places = lock(&ctx.layers.places);
            places.removed(dev, ino);
            places.vacate(&left);
        }
        // A socket's last name let go, as the kernel removes it whatever
        // observe mode records, takes R-016's entry with it.
        if event == EventKind::AuthUnlink
            && sent == Answer::Allow
            && let Some(f) = file.filter(|f| is_socket(f))
        {
            servers_changed(&mut lock(&ctx.layers.servers), event, (file_id(f), true, f.stat().st_nlink > 1), (None, false));
        }
    }
    let latency_us = record::micros(entry.elapsed());
    // A creation date set is judged by the bulk-change rule alone (the
    // comment above): no other rule, R-002 included, ever gets a chance to
    // judge it. A real SSH key's own setattrlist reaches here with no rule
    // and so returns, nothing recorded; a protected decoy's must do the
    // same, not fall into the native branch below (`decision.rule.is_none()`
    // looking the same as a genuinely unprotected decoy's), or a session
    // could tell a protected decoy apart from the real key it imitates by
    // this one event alone: the decoy would record, offer a block on its
    // first touch and trip at once every window, where the real key, under
    // the identical event, makes no sound at all.
    let makes = !late && matches!(event, EventKind::AuthCreate | EventKind::AuthCopyfile);
    let odd = if makes { odd_name(ctx, agent.as_ref(), &decision, &path) } else { None };
    // A decoy's own record keeps its decision; `odd_decoy` tells beside it.
    let decision = odd.filter(|_| decoy.is_none()).map_or(decision, policy::disguise::told);
    let asked = (path.clone(), id);
    if decision.rule.is_none() && (dated || (decoy.is_none() && (folder || !record::logs_change(&path, ctx.log_level)))) {
        return;
    }
    let ts = model::rfc3339_utc(SystemTime::now());
    let actor_info = process_info(&actor);
    if decision.rule.is_some() {
        say(
            ctx,
            record::decision_line(record::change_verb(event), token.key.pid, &actor_info.path, agent.as_ref(), sent, decision.rule, &path),
        );
    }
    // A touch no other rule decided names the decoy's own path.
    let (path, id) = match &decoy {
        Some((_, at, did)) if decision.rule.is_none() => (at.clone(), Some(*did)),
        _ => (path, id),
    };
    let seen = SeenOpen {
        msg_version: msg.version(),
        actor: actor_info,
        path,
        alias_of,
        parent_token,
        responsible_token: actor.responsible_audit_token().map(|t| model_token(&t)),
    };
    let outcome = Outcome {
        agent,
        would: decision.would,
        sent,
        rule: decision.rule,
        guard: None,
        latency_us,
    };
    let mut rec = record::build_file(stamp_of(ctx, msg, ts), event, seen, outcome);
    name_server(&mut rec, &ctx.layers.servers, id.as_slice());
    mark_bulk(&mut rec, &decision);
    if let Some((d, _, _)) = decoy {
        if let Some(t) = odd {
            odd_decoy(ctx, &rec, t, Some(&asked.0), (asked.1, None));
        }
        rec.late = late;
        tell_canary(ctx, rec, &d, &code, tell, refused, (id, None));
        return;
    }
    // A change no rule decided is recorded and is no one's news.
    if let Some(t) = odd {
        rec.args = vec![t.name().to_owned()];
        lock(&ctx.feed).offer(&rec, id);
    } else if tell && rec.rule.is_some() {
        trip(ctx, &mut rec, refused);
        lock(&ctx.feed).offer(&rec, id);
    }
    write(ctx, rec);
}

/// The decoy (R-030) a change of one file reaches, if any, with the path
/// it is named by and its file: the file changed, by its file or its path,
/// or a copy's source.
fn decoy_changed(ctx: &Ctx, file: Option<&File<'_>>, from: Option<&File<'_>>, path: Option<&str>) -> Option<(policy::canary::Watched, String, (u64, u64))> {
    let ix = lock(&ctx.index);
    if ix.canaries() == 0 {
        return None;
    }
    let at = |f: &File<'_>, p: &str| ix.canary(file_id(f).0, file_id(f).1, p).map(|w| (w.clone(), p.to_owned(), file_id(f)));
    let changed = match (file, path) {
        (Some(f), Some(p)) => at(f, p),
        (Some(f), None) => at(f, &file_path_of(f)),
        (None, _) => None,
    };
    changed.or_else(|| from.and_then(|f| at(f, &file_path_of(f))))
}

/// One end of a message, as [`decoy_reached`] looks a decoy up by it: its
/// volume and inode, its path, and whether it is a folder.
type End = ((u64, u64), String, bool);

/// Whether any of `ends` is a decoy (R-030), by its file or its path, or is
/// a folder holding one.
fn decoy_reached(ix: &policy::Index, ends: &[End]) -> bool {
    ix.canaries() > 0 && ends.iter().any(|((dev, ino), path, folder)| ix.canary(*dev, *ino, path).is_some() || (*folder && ix.canary_under(path).is_some()))
}

/// Whether an AUTH message the fail-closed path answered reaches a decoy
/// (R-030): an open's file; a link's, rename's, clone's or copy's source, a
/// rename's or copy's file replaced, either file of an exchange, a file
/// truncated, removed or given a creation date; any of them a folder that
/// holds one. Such a message is then handled as one the watchdog answered,
/// so its touch is recorded, marked late. With nothing watched it looks nothing
/// up past one lock.
fn decoy_in(ctx: &Ctx, msg: &Message) -> bool {
    if lock(&ctx.index).canaries() == 0 {
        return false;
    }
    let end = |f: &File<'_>| (file_id(f), file_path_of(f), is_folder(f));
    let ends: Vec<End> = match msg.event() {
        Some(Event::AuthOpen(o)) => vec![end(&o.file())],
        Some(Event::AuthLink(l)) => vec![end(&l.source())],
        Some(Event::AuthRename(r)) => match rename_destination(&r) {
            (to, Some(id)) => vec![end(&r.source()), (id, to, false)],
            (_, None) => vec![end(&r.source())],
        },
        Some(Event::AuthClone(c)) => vec![end(&c.source())],
        Some(Event::AuthExchangeData(x)) => vec![end(&x.file1()), end(&x.file2())],
        Some(Event::AuthTruncate(t)) => vec![end(&t.target())],
        Some(Event::AuthCopyFile(c)) => {
            let mut v = vec![end(&c.source())];
            v.extend(c.target_file().as_ref().map(end));
            v
        }
        Some(Event::AuthUnlink(u)) => vec![end(&u.target())],
        Some(Event::AuthSetAttrlist(s)) if sets_creation_date(s.attrlist().commonattr) => vec![end(&s.target())],
        _ => return false,
    };
    decoy_reached(&lock(&ctx.index), &ends)
}

/// A file's path as Endpoint Security reports it.
fn file_path_of(f: &File<'_>) -> String {
    f.path().to_string_lossy().into_owned()
}

/// A mount, or a remount (`event`), judged by its mount point and the
/// source, type and flags its statfs names ([`mount_decision`]). Outside
/// any session it is allowed at once. Inside one, decide, reply, then log
/// and tell a decision with a rule; the record keeps what the volume is
/// mounted from (`volumes::Source::recorded`). At log level `all` every
/// mount is recorded, a rule or none. A mount made for a session by a
/// process outside it is judged at the session's run of the mounting
/// program instead (`on_exec`). A mount let through is registered before
/// the answer, if it is a copy (`copies`).
///
/// A remount is judged as a mount at its volume's mount point: from a
/// session, refused whenever that volume covers a protected or startup
/// place, and from a script's session refused anywhere, whether or not it
/// would make the volume writable. The remount's own flags, which say that,
/// come only with message version 8 and endpoint-sec's `macos_15_0_0`
/// feature, which this build does not enable. Unverified on a running
/// kernel: that `mount -u` from a session raises AUTH_REMOUNT with the
/// volume's own mount point, and which process Endpoint Security names;
/// and what source and flags the statfs of a snapshot's mount carries.
fn on_mount(ctx: &Ctx, client: RawClient, msg: &Message, event: EventKind, statfs: &libc::statfs, entry: Instant) {
    let actor = msg.process();
    let token = model_token(&actor.audit_token());
    let parent_token = actor.parent_audit_token().map(|t| model_token(&t));
    let agent = lock(&ctx.tracker).attribute(token, parent_token);
    // A folder that holds a socket's place, as R-018 keeps it.
    let kept = |p: &str| lock(&ctx.layers.places).holds(p);
    let (point, source, decision) = mount_decision(statfs, &kept, agent.as_ref());
    let over = agent.as_ref().and_then(|tag| record_changed(&ctx.layers, &decision, &point, true, tag));
    let decision = over.map_or(decision, |(d, _)| d);
    let (decision, refused) = ctx.judged(decision, agent.as_ref());
    let sent = decision.would.answer(ctx.mode);
    if event == EventKind::AuthMount && sent != Answer::Deny {
        ctx.copies.register(&point, &source, Instant::now());
    }
    let told = decision.rule.is_some();
    if !reply_auth(ctx, client, msg, sent) || (!told && ctx.log_level != LogLevel::All) {
        return;
    }
    let latency_us = record::micros(entry.elapsed());
    let ts = model::rfc3339_utc(SystemTime::now());
    let actor_info = process_info(&actor);
    if told {
        say(ctx, record::decision_line(record::change_verb(event), token.key.pid, &actor_info.path, agent.as_ref(), sent, decision.rule, &point));
    }
    let seen = SeenOpen {
        msg_version: msg.version(),
        actor: actor_info,
        path: point,
        alias_of: None,
        parent_token,
        responsible_token: actor.responsible_audit_token().map(|t| model_token(&t)),
    };
    let outcome = Outcome {
        agent,
        would: decision.would,
        sent,
        rule: decision.rule,
        guard: None,
        latency_us,
    };
    let mut rec = mount_record(stamp_of(ctx, msg, ts), event, seen, outcome, &source);
    if told {
        trip(ctx, &mut rec, refused);
        lock(&ctx.feed).offer(&rec, None);
    }
    write(ctx, rec);
}

/// A mount's record, with what its volume is mounted from in its arguments.
fn mount_record(stamp: Stamp<'_>, event: EventKind, seen: SeenOpen, outcome: Outcome, source: &volumes::Source) -> model::Record {
    let mut rec = record::build_file(stamp, event, seen, outcome);
    rec.args = source.recorded();
    rec
}

/// A mount's point, what its statfs says it is mounted from, and the
/// decision on it from `agent`'s session (`policy::mount::decide_at`).
fn mount_decision(statfs: &libc::statfs, kept: &dyn Fn(&str) -> bool, agent: Option<&AgentTag>) -> (String, volumes::Source, policy::Decision) {
    let point = volumes::mount_of(statfs).point;
    let source = volumes::source_of(statfs);
    let decision = policy::mount::decide_at(&point, Some(&source.judged()), kept, agent);
    (point, source, decision)
}

/// What a login or logout message carries: whether it succeeded, its result
/// code (None for a logout), the source address's kind and the address, the
/// account name, and its user ID where known.
type LoginFields<'a> = (bool, Option<u32>, u32, &'a OsStr, &'a OsStr, Option<u32>);

/// An OpenSSH login or logout (NOTIFY_OPENSSH_LOGIN, NOTIFY_OPENSSH_LOGOUT):
/// told under R-025 with its source address and account, a refused login
/// included, and the developer notified of the first that succeeds from a
/// place; and with the process the message names, which is
/// unverified. Nothing is decided and no session starts:
/// Guard cannot tell the developer's own login from one made with a
/// stolen key or password.
fn on_login(ctx: &Ctx, msg: &Message, event: EventKind, (success, result, kind, source, user, uid): LoginFields<'_>, entry: Instant) {
    let actor = msg.process();
    let actor_info = process_info(&actor);
    let source = record::lossy(source);
    let user = record::lossy(user);
    say(
        ctx,
        record::login_line(
            actor_info.pid,
            &actor_info.path,
            success,
            result.map_or("logout", policy::remote::result_name),
            &user,
            &source,
        ),
    );
    if success && event == EventKind::NotifyOpensshLogin && lock(&ctx.login_places).first(&user, &source) {
        lock(&ctx.feed).tell_login(&control::protocol::Login { unix_ms: crate::feed::now_ms(), user: user.clone(), uid, source: source.clone() });
    }
    let seen = record::SeenLogin {
        event,
        msg_version: msg.version(),
        actor: actor_info,
        parent_token: actor.parent_audit_token().map(|t| model_token(&t)),
        responsible_token: actor.responsible_audit_token().map(|t| model_token(&t)),
        success,
        result,
        address_kind: kind,
        source,
        user,
        uid,
    };
    let ts = model::rfc3339_utc(SystemTime::now());
    write(ctx, record::build_login(stamp_of(ctx, msg, ts), seen, record::micros(entry.elapsed())));
}

/// The kind of domain an XPC service was looked up in, as the header names it.
fn xpc_domain(t: endpoint_sec::sys::es_xpc_domain_type_t) -> &'static str {
    use endpoint_sec::sys::es_xpc_domain_type_t as D;
    match t {
        D::ES_XPC_DOMAIN_TYPE_SYSTEM => "system",
        D::ES_XPC_DOMAIN_TYPE_USER => "user",
        D::ES_XPC_DOMAIN_TYPE_USER_LOGIN => "login",
        D::ES_XPC_DOMAIN_TYPE_SESSION => "session",
        D::ES_XPC_DOMAIN_TYPE_PID => "pid",
        D::ES_XPC_DOMAIN_TYPE_MANAGER => "manager",
        D::ES_XPC_DOMAIN_TYPE_PORT => "port",
        D::ES_XPC_DOMAIN_TYPE_GUI => "gui",
        _ => "unknown",
    }
}

/// A session's program that reached the screen's or the clipboard's service,
/// or an input device: told (R-035), once for each session and program.
fn on_reached(ctx: &Ctx, msg: &Message, event: EventKind, (what, name, domain): (Option<policy::input::Reached>, String, &str), entry: Instant) {
    let Some(what) = what else { return };
    let actor = msg.process();
    let parent_token = actor.parent_audit_token().map(|t| model_token(&t));
    let Some(agent) = lock(&ctx.tracker).attribute(model_token(&actor.audit_token()), parent_token) else { return };
    let info = process_info(&actor);
    if what.expected_of(&info.path, info.signing_id.as_deref(), actor.is_platform_binary()) || !lock(&ctx.layers.reached).first(&agent, what, &info.path) {
        return;
    }
    tell_service(ctx, msg, event, agent, (info, parent_token), (name, domain), what.told(), entry);
}

/// A connection to the helper of another application, which macOS runs as root.
fn on_helper(ctx: &Ctx, msg: &Message, (name, domain): (String, &str), entry: Instant) {
    let actor = msg.process();
    let parent_token = actor.parent_audit_token().map(|t| model_token(&t));
    let agent = lock(&ctx.tracker).attribute(model_token(&actor.audit_token()), parent_token);
    if let Some((agent, d)) = helper_told(&ctx.layers.told, agent, &name) {
        tell_service(ctx, msg, EventKind::NotifyXpcConnect, agent, (process_info(&actor), parent_token), (name, domain), d, entry);
    }
}

/// What a connection from `agent`'s session to the helper `name` is told as
/// (R-018), once for each session, with all it starts, and helper; nothing from
/// outside every session.
fn helper_told(told: &Mutex<policy::persist::Told>, agent: Option<AgentTag>, name: &str) -> Option<(AgentTag, policy::Decision)> {
    let agent = agent?;
    let d = policy::outside::decide_helper(Some(&agent));
    lock(told).first(root_session(&agent), &format!("{} {name}", policy::outside::OTHER_APP_RULE)).then_some((agent, d))
}

/// Records and tells `d`, on what a session's program reached.
#[allow(clippy::too_many_arguments)]
fn tell_service(ctx: &Ctx, msg: &Message, event: EventKind, agent: AgentTag, (info, parent_token): (model::ProcessInfo, Option<model::ProcessToken>), (name, domain): (String, &str), d: policy::Decision, entry: Instant) {
    let actor = msg.process();
    say(ctx, record::decision_line("reach", info.pid, &info.path, Some(&agent), Answer::Allow, d.rule, &name));
    let seen = record::SeenTamper {
        event,
        msg_version: msg.version(),
        actor: info,
        target: model::Target::Service { name, domain: domain.to_owned() },
        parent_token,
        responsible_token: actor.responsible_audit_token().map(|t| model_token(&t)),
    };
    let outcome = record::Outcome { agent: Some(agent), would: d.would, sent: Answer::Allow, rule: d.rule, guard: None, latency_us: record::micros(entry.elapsed()) };
    let rec = record::build_tamper(stamp_of(ctx, msg, model::rfc3339_utc(SystemTime::now())), seen, outcome);
    lock(&ctx.feed).offer(&rec, None);
    write(ctx, rec);
}

/// The mark macOS puts on a downloaded file, removed from `file`: told
/// (R-037) where a session did it outside its project, once for each session
/// and folder.
fn on_unmarked(ctx: &Ctx, msg: &Message, file: &File<'_>, entry: Instant) {
    let actor = msg.process();
    let parent_token = actor.parent_audit_token().map(|t| model_token(&t));
    let Some(agent) = lock(&ctx.tracker).attribute(model_token(&actor.audit_token()), parent_token) else { return };
    let (path, folder) = (record::lossy(file.path()), is_folder(file));
    let Some(d) = crate::settings::unmarked(&ctx.layers.unmarked, &ctx.layers.projects, &agent, &path, folder) else { return };
    let info = process_info(&actor);
    say(ctx, record::decision_line("unmark", info.pid, &info.path, Some(&agent), Answer::Allow, d.rule, &path));
    let seen = record::SeenTamper {
        event: EventKind::NotifyDeleteextattr,
        msg_version: msg.version(),
        actor: info,
        target: model::Target::File { path, alias_of: None },
        parent_token,
        responsible_token: actor.responsible_audit_token().map(|t| model_token(&t)),
    };
    let outcome = record::Outcome { agent: Some(agent), would: d.would, sent: Answer::Allow, rule: d.rule, guard: None, latency_us: record::micros(entry.elapsed()) };
    let rec = record::build_tamper(stamp_of(ctx, msg, model::rfc3339_utc(SystemTime::now())), seen, outcome);
    lock(&ctx.feed).offer(&rec, Some(file_id(file)));
    write(ctx, rec);
}

/// A session's root session: its own, or for a script started inside an
/// agent's session, the agent's, and for an agent started inside a remote
/// login, the login's. A session may start script sessions of its own at
/// will, so what is kept for each session is bounded by this.
fn root_session(tag: &AgentTag) -> &str {
    tag.outer.as_ref().map_or(tag.session.as_str(), |o| o.session.as_str())
}

/// A Unix-domain socket about to be bound, decided (AUTH_UIPC_BIND).
/// Every bind on the Mac comes here, so one outside any session is allowed
/// at once, with nothing looked up past its session. From a session, a bind
/// where an SSH agent's socket belongs is refused under R-007
/// (`policy::decide_bind`): at a path `policy::agent_socket` knows, or
/// where an agent socket known outside any session was bound or is
/// expected ([`at_agent_path`]). Reply, then log and tell a refusal. The
/// socket does not exist yet, so nothing is noted here: its making is noted
/// from NOTIFY_UIPC_BIND once it does ([`on_bind`]), which also carries the
/// folder and name, as this does.
fn on_bind_decided(ctx: &Ctx, client: RawClient, msg: &Message, b: &endpoint_sec::EventUipcBind<'_>, entry: Instant) {
    let actor = msg.process();
    let token = model_token(&actor.audit_token());
    let parent_token = actor.parent_audit_token().map(|t| model_token(&t));
    let agent = lock(&ctx.tracker).attribute(token, parent_token);
    if agent.is_none() {
        reply_auth(ctx, client, msg, Answer::Allow);
        return;
    }
    let path = join(&b.dir(), b.filename());
    let at_agent = at_agent_path(Some(&lock(&ctx.index)), &path);
    let mut decision = policy::decide_bind(at_agent, agent.as_ref());
    // Nor where a socket made outside every session left its place, while it is
    // reserved.
    if decision.would != Verdict::Deny && takes_place(&lock(&ctx.layers.places), EventKind::AuthUipcBind, &path, false) {
        decision = policy::outside::decide_vacated(true, agent.as_ref());
    }
    let (decision, refused) = ctx.judged(decision, agent.as_ref());
    let sent = decision.would.answer(ctx.mode);
    if !reply_auth(ctx, client, msg, sent) || decision.rule.is_none() {
        return;
    }
    let latency_us = record::micros(entry.elapsed());
    let ts = model::rfc3339_utc(SystemTime::now());
    let actor_info = process_info(&actor);
    say(ctx, record::decision_line("bind", token.key.pid, &actor_info.path, agent.as_ref(), sent, decision.rule, &path));
    let seen = SeenConnect {
        msg_version: msg.version(),
        actor: actor_info,
        path,
        alias_of: None,
        parent_token,
        responsible_token: actor.responsible_audit_token().map(|t| model_token(&t)),
    };
    let outcome = Outcome {
        agent,
        would: decision.would,
        sent,
        rule: decision.rule,
        guard: None,
        latency_us,
    };
    let mut rec = record::build_socket(stamp_of(ctx, msg, ts), EventKind::AuthUipcBind, seen, outcome);
    trip(ctx, &mut rec, refused);
    lock(&ctx.feed).offer(&rec, None);
    write(ctx, rec);
}

/// A Unix-domain socket was made. A server's that R-016 keeps: at a
/// multiplexer's path, or anywhere by a tmux or screen server, as `tmux -S`
/// makes one, or by `ssh`, Neovim or Emacs, whose sockets are where they
/// are told or choose (`policy::outside::server_program`). Note which
/// session's server made it, or that none did, and what it is, so a
/// session reaches only its own (R-016); an `ssh` master's is noted at its
/// link too ([`note_linked`]). Or an SSH agent's: at a path
/// `policy::agent_socket` knows, or anywhere by an SSH agent
/// (`policy::ssh_agent_program`), as `ssh-agent -a` makes one. Note it as
/// an agent socket, so only `ssh` reaches it from a session, under any name
/// (R-007), with its maker's root session, by which each session's are
/// bounded apart. Or any other socket, made outside every session: kept as
/// a place a session may not take (R-018, [`note_place`]). Each is known by
/// inode, so a later socket at the same path is not taken for it, and
/// another name for it is still known.
fn on_bind(ctx: &Ctx, msg: &Message, b: &endpoint_sec::EventUipcBind<'_>) {
    let dir = b.dir();
    let path = join(&dir, b.filename());
    let actor = msg.process();
    let signing_id = actor.signing_id().to_string_lossy();
    let signing_id = (!signing_id.is_empty()).then_some(&*signing_id);
    let program = actor.executable().path().to_string_lossy();
    let kind = bound_kind(&path, &program, signing_id, actor.is_platform_binary());
    let token = model_token(&actor.audit_token());
    let tag = lock(&ctx.tracker).attribute(token, actor.parent_audit_token().map(|t| model_token(&t)));
    // A session's own socket that no rule names is its own, and not looked
    // at further.
    if kind == SocketKind::default() && tag.is_some() {
        return;
    }
    // What the read and the noting cost the worker.
    let started = Instant::now();
    // The socket's inode, read by a helper, and never on a volume that is not
    // local; checked against the bind.
    let read = bound_at(ctx.fs().stat_bound(file_id(&dir).0, &path), token.users.euid, msg.time());
    let binder = Binder {
        session: tag.as_ref().map(|t| t.session.as_str()),
        root: tag.as_ref().map(root_session),
        process: (token.key.pid, token.key.generation),
        euid: token.users.euid,
    };
    let person = person_account(binder.euid, &lock(&ctx.layers.accounts), console_uid());
    let noted = Noted { index: &ctx.index, servers: &ctx.layers.servers, places: &ctx.layers.places };
    if note_bind(noted, &path, read, kind, (binder, person), |entries| ctx.fs().dead_places(entries, ctx.own_pid)) {
        model::stderr_line!("guardd: WARNING: the socket bound at {path:?} could not be told from a file put in its place since; it is kept by its path");
    }
    // The keys' agent's own sockets, by its signature first, so that only
    // Apple's agent of an account behind the proxy is read.
    if kind.agent && signing_id == Some(policy::SSH_AGENT_ID) && lock(&ctx.agent_proxies).fronted(token.users.euid) {
        // Read on a helper, as the bind's own read is; none in time notes
        // nothing here, and a listing at a session's connect finds it then.
        let pid = token.key.pid;
        let holder = ctx.helper.call(call_until(), move || i32::try_from(pid).ok().and_then(sockets::holder)).flatten();
        if keys_bound(&ctx.agent_proxies, (&path, read), kind, (token.key, token.users.euid), holder) {
            save_keys(ctx);
        }
    }
    ctx.timing.bound(record::micros(started.elapsed()));
}

/// A socket just bound, read as `read`, of `kind`, by the process `key` running
/// as `euid`, which the kernel reads as `holder`: if it is an SSH agent's
/// socket and the binder is the keys' agent of an account behind the proxy
/// (`sockets::Holder::launchd_ssh_agent`), it is behind the proxy from its
/// making by its inode, so that a rename or link of it later is held too.
fn keys_bound(
    proxies: &Mutex<crate::agent_answer::Proxies>,
    (path, read): (&str, BoundAt),
    kind: SocketKind,
    (key, euid): (model::ProcessKey, u32),
    holder: Option<sockets::Holder>,
) -> bool {
    let BoundAt::Read(id) = read else { return false };
    if !kind.agent || !holder.is_some_and(|h| h.token.key == key && h.launchd_ssh_agent(euid)) {
        return false;
    }
    lock(proxies).note_keys(euid, id, path, (key.pid, key.generation))
}

/// The record's keys' sockets, `kept`, noted at `guardd`'s start, each of an
/// account behind the proxy: in R-007's index as an SSH agent's socket, outside
/// every session, and behind the proxy, so one the developer renamed or linked
/// before the restart is held by its inode still, where a listing could not
/// find it. Gives how many were noted.
fn load_keys(index: &Mutex<policy::Index>, proxies: &Mutex<crate::agent_answer::Proxies>, kept: Vec<crate::keys_record::Kept>) -> usize {
    let mut noted = 0;
    for k in kept {
        if !lock(proxies).note_keys(k.uid, (k.dev, k.ino), &k.path, (k.pid, k.generation)) {
            continue;
        }
        lock(index).note_agent_socket(k.dev, k.ino, &k.path, None);
        noted += 1;
    }
    noted
}

/// Whether the record's `kept` socket stands at a start: its listener, as the
/// kernel reads the process at its pid (`holder`), is the one kept, by
/// pidversion, and the keys' agent of its account.
fn kept_listens(kept: &crate::keys_record::Kept, holder: Option<sockets::Holder>) -> bool {
    holder.is_some_and(|h| h.token.key.pid == kept.pid && h.token.key.generation == kept.generation && h.launchd_ssh_agent(kept.uid))
}

/// Write the record of every account's keys' sockets, if `guardd` keeps one;
/// said once on its error stream if it cannot.
fn save_keys(ctx: &Ctx) {
    let Some(path) = &ctx.keys_record else { return };
    let kept = lock(&ctx.agent_proxies).kept();
    if let Err(e) = crate::keys_record::save(path, &kept) {
        model::stderr_line!("guardd: the record of the keys' agent's sockets could not be written at {}: {e}; they are held until guardd starts again", path.display());
    }
}

/// Where a socket just bound is noted: R-007's and R-016's index and
/// servers, and R-018's places.
#[derive(Clone, Copy)]
struct Noted<'a> {
    index: &'a Mutex<policy::Index>,
    servers: &'a Mutex<policy::outside::Servers>,
    places: &'a Mutex<policy::outside::Places>,
}

/// Note a socket just bound at `path` by `by`, from what a helper's read
/// of it found (`read`, [`bound_at`]): as R-007, R-016 and R-018 each keep
/// it ([`note_bound`], [`note_place`]). Only a read of the socket bound
/// keeps it by that inode. One that came too late, or found a file the bind
/// may not have made, keeps it by its path, the strict answer, settled to
/// the inode first seen there: so a socket whose identity is uncertain, as
/// a loaded Mac can make it, is never left unkept for a session to take. True
/// if the read was uncertain so, for the caller to say.
fn note_bind(
    at: Noted<'_>,
    path: &str,
    read: BoundAt,
    kind: SocketKind,
    (by, person): (Binder<'_>, bool),
    sweep: impl FnOnce(Vec<((u64, u64), String)>) -> Option<HashSet<(u64, u64)>>,
) -> bool {
    let id = match read {
        BoundAt::Read(id) => Some(id),
        BoundAt::Unread | BoundAt::Replaced => None,
    };
    note_bound(at.index, at.servers, path, id, kind, by);
    note_place(at.places, path, id, kind, (by, person), sweep);
    read == BoundAt::Replaced
}

/// What a helper's read of a socket just bound found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BoundAt {
    /// The socket bound, by volume and inode.
    Read((u64, u64)),
    /// Nothing read in time, or on a volume that is not local.
    Unread,
    /// A file that may be another: made well after the bind message, or by
    /// another account.
    Replaced,
}

/// The account a volume that ignores ownership gives every file, as
/// `stat` reports it: `_unknown`.
const UNKNOWN_OWNER: u32 = 99;

/// How much later than its bind message's time a socket's birth may be and
/// still be the one bound. The message is made before the file: in the
/// macOS 26 VM each of 50 binds' files was born 3 to 23 µs after its
/// NOTIFY_UIPC_BIND message's time, as eslogger gave it, and on a loaded
/// host the gap passed the first margin, a millisecond, in the macOS 27
/// release check. The birth is set by `vnode_authattr_new` (`nanotime`,
/// XNU's `vfs_subr.c`). A file born later is taken as one put in its place
/// since, which only keeps the socket by its path ([`note_bind`]), so the
/// margin is generous rather than tight.
const BIRTH_MARGIN: Duration = Duration::from_millis(100);

/// Whether the file a helper read at a socket's path just bound (`read`: inode,
/// owner and birth) is the one bound by the binder with the effective user
/// `euid`, whose bind message was made at `at`: made within [`BIRTH_MARGIN`] of
/// the message, and the binder's own. The kernel makes a new file its maker's
/// effective user's (`vnode_authattr_new`), so another owner means another
/// maker, but for root's bind, which may give its socket to the user it serves,
/// and a volume that ignores ownership. Not the one bound, the socket may have
/// been replaced in the time before the read, as a session that removed it and
/// bound its own would leave it.
fn bound_at(read: Option<((u64, u64), u32, SystemTime)>, euid: u32, at: SystemTime) -> BoundAt {
    let Some((id, owner, born)) = read else {
        return BoundAt::Unread;
    };
    let owned = owner == euid || euid == 0 || owner == UNKNOWN_OWNER;
    match owned && born <= at + BIRTH_MARGIN {
        true => BoundAt::Read(id),
        false => BoundAt::Replaced,
    }
}

/// Who bound a socket: its process's session and root session
/// ([`root_session`]), None outside any, its pid and pidversion, and its
/// effective user, whose the socket file is.
#[derive(Clone, Copy, Debug)]
struct Binder<'a> {
    session: Option<&'a str>,
    root: Option<&'a str>,
    process: (u32, u32),
    euid: u32,
}

/// What a socket just bound is to the boundary: neither, by default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SocketKind {
    /// A server's that R-016 keeps, and what it is: made anywhere by a
    /// program that is one (`policy::outside::server_program`), tmux, screen,
    /// `ssh`, Neovim or Emacs, or by any program at a multiplexer's path.
    terminal: Option<policy::outside::Server>,
    /// An SSH agent's (R-007): at a path `policy::agent_socket` knows, or
    /// made by an SSH agent anywhere.
    agent: bool,
}

/// What a socket bound at `path` by `program`, with its signing identifier
/// and platform status as Endpoint Security reports them, is.
fn bound_kind(path: &str, program: &str, signing_id: Option<&str>, platform: bool) -> SocketKind {
    let at_multiplexers = policy::outside::multiplexer(path).map(|_| policy::outside::Server::Multiplexer);
    SocketKind {
        terminal: policy::outside::server_program(program, signing_id).or(at_multiplexers),
        agent: policy::agent_socket(path).is_some() || policy::ssh_agent_program(program, signing_id, platform),
    }
}

/// Note a socket bound at `path`, by the inode `id` read there, as what
/// `kind` says it is, made by `by`. With no inode read in time, a
/// multiplexer's socket stays unknown, and a session's connect to it is
/// judged as one to a socket whose making was not seen ([`terminal`]),
/// refused when that cannot be told; an agent's is expected by its path
/// instead, the strict answer, kept with its maker's as one known by inode
/// is, until it is first reached at that place and seen by inode.
fn note_bound(
    index: &Mutex<policy::Index>,
    servers: &Mutex<policy::outside::Servers>,
    path: &str,
    id: Option<(u64, u64)>,
    kind: SocketKind,
    by: Binder<'_>,
) {
    let Some((dev, ino)) = id else {
        if kind.agent {
            lock(index).expect_agent_socket(path, by.root);
        }
        return;
    };
    if kind.agent {
        lock(index).note_agent_socket(dev, ino, path, by.root);
    }
    if let Some(server) = kind.terminal {
        lock(servers).bound_as(dev, ino, by.session, by.process, server);
    }
}

/// A socket the program of a server R-016 keeps (`kind`) has just linked
/// to another name, by the socket's volume and inode, which the link's
/// message carries (`id`, with whether it is a socket), by the process
/// `process` of `session`, or outside any. Noted as that server's, if
/// R-016 does not know it yet. `ssh` binds its control socket at a first
/// name and links it to its `ControlPath` at once, then removes the first
/// name (`muxserver_listen` in OpenSSH 10.2p1's `mux.c`), so a helper's
/// read of the bound path can come after the name is gone, and a listing
/// reads only that first name: the link is where the master's socket can
/// always be known, by the message alone. True if it was noted.
fn note_linked(
    servers: &Mutex<policy::outside::Servers>,
    kind: Option<policy::outside::Server>,
    ((dev, ino), socket): ((u64, u64), bool),
    (session, process): (Option<&str>, (u32, u32)),
    listens: impl FnOnce() -> Option<bool>,
) -> bool {
    let Some(kind) = kind.filter(|_| socket) else {
        return false;
    };
    if lock(servers).maker(dev, ino).is_some() {
        return false;
    }
    // A session's link makes a socket its own only where its linker listens on
    // the socket at the link's source, as an ssh master listens on the first
    // name it bound; read with no lock held.
    if session.is_some() && listens() != Some(true) {
        return false;
    }
    let mut servers = lock(servers);
    if servers.maker(dev, ino).is_some() {
        return false;
    }
    servers.bound_as(dev, ino, session, process, kind);
    true
}

/// What a process outside every session, or a session let through, did to a
/// socket R-016 knows (`event`, at `from`'s inode, a socket or not, with other
/// names or not; `to`'s inode and whether a socket is there): its last name
/// removed, or a file renamed over it, and it is forgotten.
fn servers_changed(
    servers: &mut policy::outside::Servers,
    event: EventKind,
    (from_id, socket, others): ((u64, u64), bool, bool),
    (to_id, to_socket): (Option<(u64, u64)>, bool),
) {
    match event {
        EventKind::AuthUnlink if socket && !others => servers.removed(from_id.0, from_id.1),
        EventKind::AuthRename => {
            if let (true, Some((d, i))) = (to_socket, to_id) {
                servers.removed(d, i);
            }
        }
        _ => {}
    }
}

/// A link a process outside every session made of the socket at `from`, `id`,
/// to `to`: one kept, or expected at its source, is kept at the link's name,
/// its place there released (`Places::linked`); one not kept that the program
/// of a server R-016 keeps linked, as `ssh` links its control socket from its
/// first name to its `ControlPath`, is kept there as a person's account's or
/// not (`server`, Some with whether the linker's account is a person's).
fn outside_linked(places: &mut policy::outside::Places, (from, id, socket): (&str, (u64, u64), bool), to: &str, server: Option<bool>) {
    if !socket {
        return;
    }
    if places.recognise(id.0, id.1, from) {
        places.linked(id.0, id.1, to);
    } else if let Some(person) = server {
        places.bound(id.0, id.1, to, person);
    }
}

/// Whether a socket of `kind` made outside every session is kept as a place:
/// any but an SSH agent's, which R-007's index keeps, and a multiplexer's,
/// which R-016 keeps for its server alone, so that a session's own tmux may
/// start at a path the developer's has left. An `ssh` master's, Neovim's and
/// Emacs's are kept as places as well as R-016's, so that a folder above one, a
/// mount over one and the path one leaves are kept too; R-016 is told first
/// where both refuse ([`socket_removed`], [`told_as_server`]).
fn kept_as_place(kind: SocketKind) -> bool {
    !kind.agent && kind.terminal != Some(policy::outside::Server::Multiplexer)
}

/// R-018: note a socket bound at `path`, by the inode `id` read there, made
/// by `by`, as a place a session may not take, when it is made outside every
/// session and is neither a multiplexer's nor an SSH agent's, which R-016
/// and R-007 keep (`kind`). Every such socket is kept, root's and macOS's
/// own accounts' too, since a session's process may run as root; a person's
/// account's (`person`) apart from the rest. With no inode read in time it is
/// expected at its place instead, the strict answer. When its part is full, the
/// sockets whose file is gone or that no process listens on are found by
/// `sweep`, given the part's entries, and forgotten first; a part still full of
/// live sockets is said once, loudly, before its least recently made is pushed
/// out.
fn note_place(
    places: &Mutex<policy::outside::Places>,
    path: &str,
    id: Option<(u64, u64)>,
    kind: SocketKind,
    (by, person): (Binder<'_>, bool),
    sweep: impl FnOnce(Vec<((u64, u64), String)>) -> Option<HashSet<(u64, u64)>>,
) {
    if !kept_as_place(kind) || by.session.is_some() {
        return;
    }
    let Some((dev, ino)) = id else {
        lock(places).expect(path, person);
        return;
    };
    // The lock is not held while the helper sweeps.
    let full = {
        let p = lock(places);
        (p.full(person) && !p.kept(dev, ino)).then(|| p.entries(person))
    };
    if let Some(entries) = full {
        let dead = sweep(entries);
        let mut p = lock(places);
        if let Some(dead) = &dead {
            p.sweep(dead);
        }
        if p.say_full(person) {
            let whose = if person { "people's accounts" } else { "root and macOS's own accounts" };
            model::stderr_line!(
                "guardd: WARNING, the {} sockets' places kept for {whose} are all still listened on, so the least recently made is \
                 forgotten and a session may take its place (R-018); said again only once there has been room",
                policy::outside::PLACES
            );
        }
    }
    lock(places).bound(dev, ino, path, person);
}

/// Which of a part's `entries` are dead: the file at the path each is kept at
/// is gone or another (`stat` gives a socket's volume, inode and owner there,
/// `Some(None)` for anything else, and None where it could not be read, which
/// leaves it live), or, where its owner's listeners could be listed whole
/// (`listened`, the sockets they listen on), no process listens on it. Where
/// they could not be, it is taken as live.
fn dead_places_by(
    entries: &[((u64, u64), String)],
    stat: impl Fn(&str) -> Option<Option<(u64, u64, u32)>>,
    mut listened: impl FnMut(u32) -> Option<HashSet<(u64, u64)>>,
) -> HashSet<(u64, u64)> {
    let mut dead = HashSet::new();
    let mut owners: HashMap<u32, Vec<(u64, u64)>> = HashMap::new();
    for (id, path) in entries {
        match stat(path) {
            None => {}
            Some(Some((dev, ino, uid))) if (dev, ino) == *id => owners.entry(uid).or_default().push(*id),
            Some(_) => {
                dead.insert(*id);
            }
        }
    }
    for (uid, ids) in owners {
        if let Some(on) = listened(uid) {
            dead.extend(ids.into_iter().filter(|id| !on.contains(id)));
        }
    }
    dead
}

/// What a process outside every session does to a kept socket, by an unlink,
/// rename, exchange, link or clone (`event`) of the file at `from`, which is
/// a socket or not and has other names or not, to `to`, where a socket may
/// be already: a socket removed, or renamed over, is forgotten; one renamed
/// or exchanged is followed to its new place.
fn outside_changed(
    places: &mut policy::outside::Places,
    event: EventKind,
    (from, from_id, socket, others): (&str, (u64, u64), bool, bool),
    (to, to_id, to_socket): (&str, Option<(u64, u64)>, bool),
) {
    // One expected at its place is settled first.
    let kept = socket && places.recognise(from_id.0, from_id.1, from);
    match event {
        // The place it leaves is reserved, but for one name of a socket
        // that keeps others.
        EventKind::AuthUnlink if kept && !others => {
            places.removed(from_id.0, from_id.1);
            places.vacate(from);
        }
        EventKind::AuthRename => {
            if to_socket && let Some((d, i)) = to_id {
                places.removed(d, i);
            }
            if kept {
                places.moved(from_id.0, from_id.1, to);
                places.vacate(from);
            }
        }
        EventKind::AuthExchangedata => {
            if kept {
                places.moved(from_id.0, from_id.1, to);
            }
            if to_socket && let Some((d, i)) = to_id {
                places.moved(d, i, from);
            }
        }
        _ => {}
    }
}

/// Whether `uid` is a person's account, the kind sessions run as: one a session
/// has run as (`accounts`), the console's (`console`), or any that is not one
/// of macOS's own by its number (`control::listening::system_account`); never
/// root, which the system's daemons run as.
fn person_account(uid: u32, accounts: &HashSet<u32>, console: Option<u32>) -> bool {
    uid != 0 && (!control::listening::system_account(uid) || accounts.contains(&uid) || console == Some(uid))
}

/// The account at the console, the owner of `/dev/console`, as login makes
/// it; None if it cannot be read.
fn console_uid() -> Option<u32> {
    fs::metadata("/dev/console").ok().map(|m| m.uid())
}

/// The most accounts [`Layers::accounts`] holds; a Mac has a handful.
const ACCOUNTS: usize = 1024;

/// A Unix-domain socket connect. An agent socket, known by its path or by an
/// inode already noted, whether by that path, by another, or as an SSH
/// agent's own wherever it bound it (`on_bind`), or found with an SSH agent
/// listening on it when its binding was not seen ([`terminal`]), may not be
/// connected to from an agent session except by `ssh`, its consumer; nor may a
/// terminal multiplexer's server the session did not start. Where the socket's
/// owner's agent is behind Guard's SSH agent proxy, every socket behind it is
/// refused to `ssh` too, and only the proxy's own is `ssh`'s
/// (`policy::decide_connect_fronted`). Decide, reply, then log what
/// `record::logs_connect` keeps.
fn on_connect(ctx: &Ctx, client: RawClient, msg: &Message, c: &EventUipcConnect<'_>, entry: Instant) {
    let actor = msg.process();
    let token = model_token(&actor.audit_token());
    let file = c.file();
    let path = file.path().to_string_lossy();
    let parent_token = actor.parent_audit_token().map(|t| model_token(&t));
    let (agent, _, dyld_env) = lineage_of(ctx, token, parent_token);
    let signing_id = actor.signing_id().to_string_lossy();
    let team_id = actor.team_id().to_string_lossy();
    let code = policy::Code { dyld_env, ..code_of(&actor, &signing_id, &team_id) };
    let (dev, ino) = file_id(&file);
    let (guarded, alias_of) = match policy::guarded(&path) {
        Some(p) => {
            lock(&ctx.index).note(dev, ino, p, &path);
            (Some(p), None)
        }
        None => match lock(&ctx.index).recognise(dev, ino, &path) {
            Some((p, at)) => (Some(p), another_name(at, &path)),
            None => (None, None),
        },
    };
    let mine = (file.stat().st_uid, born(&file));
    // Behind Guard's SSH agent proxy, by the socket's owner: a session's
    // ssh reaches that account's keys through the proxy alone.
    let fronted = lock(&ctx.agent_proxies).fronted_as(&path, (dev, ino), mine.0);
    // A session's connect to an agent socket of a fronted account that is not
    // the proxy's, nor launchd's, is behind the proxy too where the keys' agent
    // listens on it, whatever its path. Listed for only where the answer can
    // change, for ssh; an unsure answer kept, for the record to say so.
    let unsure = std::cell::Cell::new(false);
    let keys = |fronted| {
        let seen = match keys_listing_matters(agent.as_ref(), &code, &ctx.consumers) {
            true => keys_fronted(ctx, fronted, &path, (dev, ino), mine, scan_stop(msg, entry)),
            false => fronted,
        };
        unsure.set(seen == policy::Fronted::Unsure);
        seen
    };
    let (decision, alias_of) = match (guarded, &agent) {
        // A terminal multiplexer's server, or an SSH agent, found listening
        // on a socket whose making was not seen, reached from a session.
        (None, Some(tag)) => match terminal(ctx, &path, (dev, ino), mine, tag, scan_stop(msg, entry)) {
            Some(Listened::Decided(d)) => (d, alias_of),
            Some(Listened::Agent(at)) => {
                let d = policy::decide_connect_fronted(Some(policy::AGENT_SOCKET), keys(fronted), agent.as_ref(), &code, &ctx.consumers);
                (d, another_name(at, &path))
            }
            None => (policy::decide_connect_fronted(guarded, fronted, agent.as_ref(), &code, &ctx.consumers), alias_of),
        },
        (Some(p), Some(_)) if p == policy::AGENT_SOCKET => (policy::decide_connect_fronted(guarded, keys(fronted), agent.as_ref(), &code, &ctx.consumers), alias_of),
        _ => (policy::decide_connect_fronted(guarded, fronted, agent.as_ref(), &code, &ctx.consumers), alias_of),
    };
    // Nor may a process outside every session reach an ssh master a session
    // made.
    let decision = match decision.would {
        Verdict::Deny => decision,
        _ => master_reach(&lock(&ctx.layers.servers), (dev, ino), agent.as_ref()).unwrap_or(decision),
    };
    let (decision, refused) = ctx.judged(decision, agent.as_ref());
    let sent = decision.would.answer(ctx.mode);
    if !reply_auth(ctx, client, msg, sent) {
        return;
    }
    let latency_us = record::micros(entry.elapsed());
    // Only once this has answered, or a session would be noted as told of
    // what no record says. The answer is Allow either way.
    let who = policy::often::account(token.users.auid, token.users.euid);
    let engine = decision.rule.is_none().then(|| engine_told(&ctx.layers, agent.as_ref(), &path, who, crate::net_tell::now_ms())).flatten();
    let (decision, alerts) = engine.unwrap_or((decision, true));
    if !record::logs_connect(agent.as_ref(), decision.rule) {
        return;
    }
    let ts = model::rfc3339_utc(SystemTime::now());
    let actor_info = process_info(&actor);
    if decision.rule.is_some() {
        say(
            ctx,
            record::connect_line(token.key.pid, &actor_info.path, agent.as_ref(), sent, decision.rule, &path),
        );
    }
    let seen = SeenConnect {
        msg_version: msg.version(),
        actor: actor_info,
        path: path.into_owned(),
        alias_of,
        parent_token,
        responsible_token: actor.responsible_audit_token().map(|t| model_token(&t)),
    };
    let outcome = Outcome {
        agent,
        would: decision.would,
        sent,
        rule: decision.rule,
        guard: None,
        latency_us,
    };
    let mut rec = record::build_connect(stamp_of(ctx, msg, ts), seen, outcome);
    // Refused because who listens could not be told in time, which the block
    // and guard log say as such.
    if unsure.get() && rec.would == Verdict::Deny {
        rec.args = vec![UNSURE_ARG.into()];
    }
    name_server(&mut rec, &ctx.layers.servers, &[(dev, ino)]);
    trip(ctx, &mut rec, refused);
    if alerts {
        lock(&ctx.feed).offer(&rec, Some((dev, ino)));
    }
    write(ctx, rec);
}

/// What a connection from `agent`'s session to the socket at `path` is
/// recorded as where it is a container engine's (R-018): once for each
/// session, with all it starts, and engine, and once more for the packages'
/// scripts in it, which the agent's own use must not hide; nothing from
/// outside every session. And whether the developer, the account `who`, is alerted: for an
/// agent once a week (`policy::often`), for any other session each time.
fn engine_told(layers: &Layers, agent: Option<&AgentTag>, path: &str, who: Option<u32>, now_ms: u64) -> Option<(policy::Decision, bool)> {
    use policy::often::Often;
    let tag = agent?;
    let engine = policy::outside::engine(path)?;
    let by = if tag.kind.is_script() { "script" } else { "agent" };
    if !lock(&layers.told).first(root_session(tag), &format!("{} {engine} {by}", policy::outside::OTHER_APP_RULE)) {
        return None;
    }
    let alerts = match (policy::often::engine(tag, engine), who) {
        (Often::Account(places), Some(who)) => lock(&layers.told_weekly).first(who, &places, now_ms),
        (Often::Session, _) | (_, None) => true,
    };
    Some((policy::outside::ENGINE, alerts))
}

/// The refusal of a connect from `agent`, None outside every session, to the
/// socket `(dev, ino)` as R-016 knows it, where it is an `ssh` master a session
/// made (`policy::outside::decide_master_reach`).
fn master_reach(servers: &policy::outside::Servers, (dev, ino): (u64, u64), agent: Option<&AgentTag>) -> Option<policy::Decision> {
    let d = policy::outside::decide_master_reach(servers.maker(dev, ino), servers.kind(dev, ino), agent);
    (d.would == Verdict::Deny).then_some(d)
}

/// The place a file known by inode was first seen at, for its record, if it
/// is another name than `path`: an SSH agent's socket known by its maker is
/// known by the path it was bound at, which is often the one reached.
fn another_name(at: String, path: &str) -> Option<String> {
    (!policy::same_path(&at, path)).then_some(at)
}

/// The arguments a record of `rule` carries for the sockets `ids` it
/// judged: under R-016, the name of the server the first of them R-016
/// knows is, when it is no multiplexer's (`policy::outside::Server::named`),
/// so that its block names it; else none, as before.
fn server_named(servers: &policy::outside::Servers, rule: Option<&str>, ids: &[(u64, u64)]) -> Vec<String> {
    if rule != Some(policy::outside::TERMINAL_RULE) {
        return Vec::new();
    }
    let named = ids.iter().find_map(|(dev, ino)| servers.kind(*dev, *ino)).and_then(policy::outside::Server::named);
    named.map(|n| vec![n.to_owned()]).unwrap_or_default()
}

/// Name in `rec`'s arguments the server of R-016's it judged, at the
/// sockets `ids` ([`server_named`]), unless it carries arguments already.
fn name_server(rec: &mut model::Record, servers: &Mutex<policy::outside::Servers>, ids: &[(u64, u64)]) {
    if rec.args.is_empty() {
        rec.args = server_named(&lock(servers), rec.rule.as_deref(), ids);
    }
}

/// R-016 for a connect from `tag`'s session to the socket at `path`, by its
/// volume and inode, owned by `owner`, if it is a terminal multiplexer's:
/// one whose making was seen, under any name, which costs a map lookup; or
/// one at a multiplexer's path whose making was not seen, such as a socket
/// left behind by a server that has ended or a server running since before
/// `guardd` started, judged by who listens on it, found by a scan that
/// stops by `stop` ([`judge_unseen`]); or, at any other path, one a
/// server R-016 keeps, tmux, screen, `ssh`, Neovim or Emacs, is found
/// listening on ([`judge_elsewhere`]), as a server's socket renamed or
/// linked to another name before `guardd` saw its making would be, an `ssh`
/// master's read at the `ControlPath` its first name leads to
/// ([`kept_listeners`]). Or an SSH agent's, at any path but a multiplexer's,
/// when the same listing finds an SSH agent listening on it: its binding
/// was not seen, as when a flood had its NOTIFY_UIPC_BIND turned away, the
/// agent bound it between the start-up listing and the subscription, or the
/// start-up scan ran out of time. None for any other socket, which is kept as
/// such by inode ([`Sockets`]). `(owner, born)` are the socket's owner, whose
/// processes are listed, and when it was made.
///
/// Shown in the macOS 26.6.2 and 27.2 VMs: a connect through a hard link
/// to a socket is reported under the socket's first name, in `~/.ssh/agent`
/// there, not the link's. Unverified on a running kernel: that a connect
/// through a symbolic link reports the socket the link leads to, by its own
/// path and inode. The inode is what is judged, so either way a known socket is
/// recognised.
fn terminal(ctx: &Ctx, path: &str, (dev, ino): (u64, u64), (owner, born): SocketMade, tag: &AgentTag, stop: Instant) -> Option<Listened> {
    let maker = socket_maker(ctx, path, (dev, ino), (owner, born), &tag.session, stop)?;
    Some(match maker {
        Maker::Known(server) => Listened::Decided(policy::outside::decide_connect(true, Some(tag), server.as_deref())),
        Maker::Heard(heard) => Listened::Decided(policy::outside::decide_heard(&heard, Some(tag))),
        Maker::Agent(at) => Listened::Agent(at),
    })
}

/// What a session's connect to a socket not known otherwise reaches
/// ([`terminal`]).
#[derive(Debug)]
enum Listened {
    /// A terminal multiplexer's server, or one that cannot be told, as R-016
    /// decides it.
    Decided(policy::Decision),
    /// An SSH agent's socket, bound at this path, judged as any agent
    /// socket is (R-007).
    Agent(String),
}

/// Who made a socket not known otherwise, as R-016 and R-007 tell it.
#[derive(Debug)]
enum Maker {
    /// A terminal multiplexer's whose making was seen, by a server in this
    /// session or outside any.
    Known(Option<String>),
    /// A terminal multiplexer's whose making was not seen, or one that
    /// cannot be told; who listens on it.
    Heard(policy::outside::Heard),
    /// An SSH agent listens on it, bound at this path.
    Agent(String),
}

/// Whether the socket at `path`, `(dev, ino)`, owned by `owner` and made at
/// `born`, is a terminal multiplexer's or an SSH agent's, and who made it,
/// as `session` sees it ([`terminal`]); None if it is neither. A listing of
/// processes stops by `stop`; one that cannot be finished leaves the answer
/// unsure, which a session is refused ([`judge_listed`]).
fn socket_maker(ctx: &Ctx, path: &str, (dev, ino): (u64, u64), (owner, born): SocketMade, session: &str, stop: Instant) -> Option<Maker> {
    let known = lock(&ctx.layers.servers).maker(dev, ino).map(|m| m.map(str::to_owned));
    if let Some(server) = known {
        return Some(Maker::Known(server));
    }
    if policy::outside::multiplexer(path).is_some() {
        let heard = judge_unseen(&ctx.layers.servers, path, (dev, ino), session, || listeners_of(ctx, owner, stop, Keep::Every));
        return Some(Maker::Heard(heard));
    }
    if lock(&ctx.sockets).plain.contains(&(dev, ino)) {
        return None;
    }
    let kept = Kept { index: &ctx.index, servers: &ctx.layers.servers, sockets: &ctx.sockets };
    // A listing that began after the socket was made.
    let listing = listing_since(born, servers_cached(ctx, owner), || servers_listed(ctx, owner, stop));
    judge_listed(kept, path, (dev, ino), born, listing)
}

/// The listing, with when it began, that stands for a socket made at `born`:
/// the one `cached` if it began after the socket was made, else one made now by
/// `fresh`, if that began after it; else None, which is unsure. A socket made
/// since the cached listing is so never judged by a listing that could not have
/// seen it, as for the keys' agent ([`listing_after`]).
fn listing_since(
    born: SystemTime,
    cached: Option<(Vec<policy::outside::Listener>, SystemTime)>,
    fresh: impl FnOnce() -> Option<(Vec<policy::outside::Listener>, SystemTime)>,
) -> Option<(Vec<policy::outside::Listener>, SystemTime)> {
    if let Some((found, began)) = cached
        && born < began
    {
        return Some((found, began));
    }
    fresh().filter(|(_, began)| born < *began)
}

/// A socket's owner, whose processes are listed for it, and when it was
/// made.
type SocketMade = (u32, SystemTime);

/// What R-007 and R-016 keep of sockets, for [`judge_listed`].
#[derive(Clone, Copy)]
struct Kept<'a> {
    index: &'a Mutex<policy::Index>,
    servers: &'a Mutex<policy::outside::Servers>,
    sockets: &'a Mutex<Sockets>,
}

/// Who listens on the socket at `path`, `(dev, ino)`, made at `born` and not
/// known otherwise, from a listing of its owner's multiplexers and SSH agents
/// with when it began (None if it could not be finished). An SSH agent
/// listening on it: its socket is noted as an agent socket by inode, with the
/// agent's root session, so the next reach of it is a lookup. Else a
/// multiplexer's, or unsure, as [`judge_elsewhere`] tells. None if neither
/// listens: the socket is then kept as plain, unless it was made after the
/// listing began, which then does not stand for it beyond [`LISTED_FOR`]. Pure
/// but for the listing, which is handed in.
fn judge_listed(
    kept: Kept<'_>,
    path: &str,
    (dev, ino): (u64, u64),
    born: SystemTime,
    listing: Option<(Vec<policy::outside::Listener>, SystemTime)>,
) -> Option<Maker> {
    if let Some((found, _)) = &listing
        && let Some(agent) = agent_listening(found, path, (dev, ino))
    {
        lock(kept.index).note_agent_socket(dev, ino, &agent.bound, agent.root.as_deref());
        return Some(Maker::Agent(agent.bound.clone()));
    }
    let began = listing.as_ref().map(|(_, at)| *at);
    match judge_elsewhere(kept.servers, path, (dev, ino), || listing.map(|(found, _)| found)) {
        policy::outside::Heard::Nobody => {
            if began.is_some_and(|at| born < at) {
                lock(kept.sockets).note_plain((dev, ino));
            }
            None
        }
        heard => Some(Maker::Heard(heard)),
    }
}

/// How R-007 sees an agent socket at `path`, `(dev, ino)`, owned by `owner`,
/// for a session's connect: as `fronted` says, from `Proxies::fronted_as`; and
/// where that says it is not behind the proxy but its owner's agent is, behind
/// it if the owner's keys' agent listens on it, by a listing of the owner's SSH
/// agents that stops by `stop`, which notes it by inode so the next connect is
/// a lookup, or if the listing cannot be finished, failing closed.
fn keys_fronted(ctx: &Ctx, fronted: policy::Fronted, path: &str, id: (u64, u64), (owner, born): SocketMade, stop: Instant) -> policy::Fronted {
    if fronted != policy::Fronted::Not || !lock(&ctx.agent_proxies).fronted(owner) {
        return fronted;
    }
    // A cached listing only for a socket made before it began.
    let began = Instant::now();
    let listing = listing_after(born, servers_cached(ctx, owner), || servers_listed(ctx, owner, stop));
    ctx.timing.keys_listed(record::micros(began.elapsed()));
    let holder = |pid: u32| i32::try_from(pid).ok().and_then(sockets::holder);
    let alive = |pid: u32, generation: u32| i32::try_from(pid).ok().and_then(pid_token).is_some_and(|t| t.key.generation == generation);
    let heard = keys_listening(listing.as_deref(), path, id, owner, holder, alive);
    // Kept across a restart too, once new.
    if let KeysHeard::Keys(process) = heard
        && lock(&ctx.agent_proxies).note_keys(owner, id, path, process)
    {
        save_keys(ctx);
    }
    fronted_for(heard)
}

/// The name a connect's record carries when it was refused as unsure, so
/// that the feed and `guard log` tell it apart.
const UNSURE_ARG: &str = "unsure";

/// How R-007 sees an agent socket by what a listing says of it: the keys'
/// agent's, behind the proxy; unsure, refused as if it were, told as what
/// it is; else not behind it.
fn fronted_for(heard: KeysHeard) -> policy::Fronted {
    match heard {
        KeysHeard::Keys(_) => policy::Fronted::Behind,
        KeysHeard::Unsure => policy::Fronted::Unsure,
        KeysHeard::Not => policy::Fronted::Not,
    }
}

/// The listing that stands for a socket made at `born`: the one `cached` if it
/// began after the socket was made, as [`judge_listed`] asks of its own; else
/// one made now by `fresh`, if that began after it; else None, which is unsure.
/// A keys' socket made since the cached listing, whose bind went unnoted, is so
/// never judged by a listing that could not have seen it.
fn listing_after(
    born: SystemTime,
    cached: Option<(Vec<policy::outside::Listener>, SystemTime)>,
    fresh: impl FnOnce() -> Option<(Vec<policy::outside::Listener>, SystemTime)>,
) -> Option<Vec<policy::outside::Listener>> {
    if let Some((found, began)) = cached
        && born < began
    {
        return Some(found);
    }
    fresh().and_then(|(found, began)| (born < began).then_some(found))
}

/// What a listing says of an agent socket of a fronted account
/// ([`keys_listening`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeysHeard {
    /// The keys' agent listens on it, the process by pid and pidversion:
    /// behind the proxy.
    Keys((u32, u32)),
    /// No keys' agent does.
    Not,
    /// The listing could not be finished.
    Unsure,
}

/// Whether the keys' agent of the account `owner` listens on the socket at
/// `path`, `(dev, ino)`, among `found`, a listing of the owner's SSH agents
/// (None if it could not be finished): an agent that bound that path, or one
/// that leads to that socket, whose process, read by `holder` as the image the
/// listing named, is Apple's `ssh-agent` as launchd runs it for `owner`
/// (`sockets::Holder::launchd_ssh_agent`). Judged by the listener's process,
/// not by the socket's path, so a socket linked elsewhere is the keys' too.
/// Unsure, which refuses, where the listing could not be finished, or found an
/// agent on the socket that `alive` says is still the image it named but that
/// `holder` could not read, or whose arguments read empty. Pure but for
/// `holder` and `alive`.
fn keys_listening(
    found: Option<&[policy::outside::Listener]>,
    path: &str,
    id: (u64, u64),
    owner: u32,
    holder: impl Fn(u32) -> Option<sockets::Holder>,
    alive: impl Fn(u32, u32) -> bool,
) -> KeysHeard {
    let Some(found) = found else {
        return KeysHeard::Unsure;
    };
    let mut unsure = false;
    for (pid, generation) in found.iter().filter(|l| l.agent && l.on(path, id)).filter_map(|l| l.process) {
        match holder(pid) {
            Some(h) if h.token.key.pid == pid && h.token.key.generation == generation => {
                if h.launchd_ssh_agent(owner) {
                    return KeysHeard::Keys((pid, generation));
                }
                // Arguments that read empty cannot be told from the keys'
                // agent's.
                unsure |= h.args.is_empty();
            }
            // Still the image the listing named, but not read.
            _ => unsure |= alive(pid, generation),
        }
    }
    if unsure { KeysHeard::Unsure } else { KeysHeard::Not }
}

/// The SSH agent among `found` listening on the socket at `path`,
/// `(dev, ino)`: one that bound that path, or one that leads to that socket.
fn agent_listening<'a>(found: &'a [policy::outside::Listener], path: &str, id: (u64, u64)) -> Option<&'a policy::outside::Listener> {
    found.iter().find(|l| l.agent && l.on(path, id))
}

/// Who listens on a socket not shaped like a multiplexer's whose making
/// was not seen, among the listeners of the servers R-016 keeps that `scan`
/// finds (None if it could not be finished): a server that bound that
/// path, or one that leads to that socket; nobody, so it is no server's; or
/// unsure, with no listing. A server found is noted in `servers`, with what
/// it is, as [`judge_unseen`] notes one. Pure but for the scan, which is
/// handed in.
fn judge_elsewhere(
    servers: &Mutex<policy::outside::Servers>,
    path: &str,
    (dev, ino): (u64, u64),
    scan: impl FnOnce() -> Option<Vec<policy::outside::Listener>>,
) -> policy::outside::Heard {
    use policy::outside::Heard;
    let Some(found) = scan() else {
        return Heard::Unsure;
    };
    let on: Vec<&policy::outside::Listener> = found.iter().filter(|l| l.server.is_some() && l.on(path, (dev, ino))).collect();
    // Noted only as the listeners show it.
    let heard = policy::outside::heard_on(&on);
    if let Heard::Server(session) = &heard {
        let mut servers = lock(servers);
        for (process, kind) in on.iter().filter_map(|l| Some((l.process?, l.server?))) {
            servers.bound_as(dev, ino, session.as_deref(), process, kind);
        }
    }
    heard
}

/// How many sockets are kept as no multiplexer's nor SSH agent's,
/// before all are forgotten and judged afresh.
const PLAIN_SOCKETS: usize = 4096;

/// How long a user's multiplexer and SSH agent listeners, once listed,
/// stand for every socket of theirs connected to. A server or agent started
/// since is one whose making `guardd` saw, so known without a listing; only one
/// from before `guardd` started, or whose binding was not seen, needs it.
const LISTED_FOR: Duration = Duration::from_secs(1);

/// What R-016 and R-007 keep of sockets not known otherwise, so that the
/// listing that tells them apart is bounded: at most one for each
/// user every [`LISTED_FOR`], each within its message's share of the
/// helpers' time, and none again for a socket found to be neither.
#[derive(Debug, Default)]
struct Sockets {
    /// Sockets found to be neither a multiplexer's nor an SSH agent's, by
    /// volume and inode.
    plain: HashSet<(u64, u64)>,
    /// Each user's multiplexer and SSH agent listeners as last listed: when,
    /// by the clock that times [`LISTED_FOR`], and by the wall clock a
    /// socket's making is told by, both taken before the listing began.
    listed: HashMap<u32, (Instant, SystemTime, Vec<policy::outside::Listener>)>,
    /// When each user's last listing could not be finished.
    failed: HashMap<u32, Instant>,
}

impl Sockets {
    fn note_plain(&mut self, id: (u64, u64)) {
        if self.plain.len() >= PLAIN_SOCKETS {
            self.plain.clear();
        }
        self.plain.insert(id);
    }

    /// A listing of `uid`'s could not be finished at `now`.
    fn listing_failed(&mut self, uid: u32, now: Instant) {
        if self.failed.len() >= PLAIN_SOCKETS {
            self.failed.clear();
        }
        self.failed.insert(uid, now);
    }

    /// Whether a listing of `uid`'s failed within [`FAILED_FOR`] of `now`, so
    /// that none is tried again meanwhile.
    fn failed_lately(&self, uid: u32, now: Instant) -> bool {
        self.failed.get(&uid).is_some_and(|at| now.saturating_duration_since(*at) < FAILED_FOR)
    }
}

/// How long a listing that could not be finished stands, as unsure, for every
/// socket of its user, so that a session connecting again and again cannot make
/// each connect pay for another.
const FAILED_FOR: Duration = Duration::from_secs(1);

/// Whether a session's connect to an agent socket could be decided otherwise by
/// a listing for the keys' agent: only where the connector is R-007's consumer,
/// which reaches an agent's socket that is not behind the proxy; any other is
/// refused it either way.
fn keys_listing_matters(agent: Option<&AgentTag>, code: &policy::Code<'_>, consumers: &[policy::Consumer]) -> bool {
    policy::decide_connect(Some(policy::AGENT_SOCKET), agent, code, consumers).would != Verdict::Deny
}

/// `uid`'s processes listening on a Unix-domain socket that run a server R-016
/// keeps or an SSH agent, as last listed, if within [`LISTED_FOR`]
/// ([`listing_since`] asks that it began after the socket judged was made),
/// with when that listing began.
fn servers_cached(ctx: &Ctx, uid: u32) -> Option<(Vec<policy::outside::Listener>, SystemTime)> {
    let sockets = lock(&ctx.sockets);
    let (at, wall, found) = sockets.listed.get(&uid)?;
    (at.elapsed() < LISTED_FOR).then(|| (found.clone(), *wall))
}

/// `uid`'s listing made now, and cached, with when it began. None if it
/// could not be finished.
fn servers_listed(ctx: &Ctx, uid: u32, stop: Instant) -> Option<(Vec<policy::outside::Listener>, SystemTime)> {
    let (at, wall) = (Instant::now(), SystemTime::now());
    // One that could not be finished stands, as unsure, for a moment, so that
    // connecting again and again costs no more listings.
    if lock(&ctx.sockets).failed_lately(uid, at) {
        return None;
    }
    let Some(found) = listeners_of(ctx, uid, stop, Keep::Servers) else {
        lock(&ctx.sockets).listing_failed(uid, Instant::now());
        return None;
    };
    let mut sockets = lock(&ctx.sockets);
    if sockets.listed.len() >= PLAIN_SOCKETS {
        sockets.listed.clear();
    }
    sockets.listed.insert(uid, (at, wall, found.clone()));
    Some((found, wall))
}

/// R-016 for a link, rename or exchange from `tag`'s session that moves
/// a terminal multiplexer's socket, at either end it moves (`from`, with the
/// owner of a socket there and when it was made; `to`, with the owner of a
/// socket a rename replaces or an exchange swaps with), so that it could be
/// reached under a name not shaped like a multiplexer's, or renames the
/// folder that holds such sockets. Refused unless the server is the
/// session's own; a socket whose maker cannot be told is refused too. And
/// R-007 for one an SSH agent is found listening on, whose binding was not
/// seen, refused as a move of any agent socket is. None if no such
/// socket or folder moves.
fn moves_terminal(
    ctx: &Ctx,
    event: EventKind,
    (from, from_id, from_socket, folder): (&str, (u64, u64), Option<SocketMade>, bool),
    (to, to_id, to_socket): (&str, Option<(u64, u64)>, Option<u32>),
    tag: &AgentTag,
    stop: Instant,
) -> Option<policy::Decision> {
    let swaps = matches!(event, EventKind::AuthRename | EventKind::AuthExchangedata);
    if swaps && folder && multiplexer_folder(from) {
        return Some(terminal_refused(event));
    }
    let mut ends = Vec::new();
    if let Some(mine) = from_socket.filter(|_| event != EventKind::AuthClone) {
        ends.push((from, from_id, mine));
    }
    // A socket a rename replaces was made before the listing that judges it,
    // or not: taken as made now, so that it is never kept as plain on an
    // older listing.
    if swaps && let (Some(owner), Some(id)) = (to_socket, to_id) {
        ends.push((to, id, (owner, SystemTime::now())));
    }
    ends.into_iter().find_map(|(path, id, mine)| maker_refused(event, &socket_maker(ctx, path, id, mine, &tag.session, stop)?, tag))
}

/// R-018's refusal `d` of a move (`event`) of a socket kept as a place, told
/// instead as R-016's when R-016 knows the socket's server at either end it
/// moves (`from`, with whether it is a socket; `to`, the inode there and
/// whether it is a socket), so that the words name the server, but only where
/// that server is not `tag`'s session's own: the session's own master's socket
/// linked onto a reserved place, as its `ssh` does at a `ControlPath` the
/// developer's master left, is refused for the place, under R-018. A folder's
/// refusal stays R-018's.
fn told_as_server(
    d: policy::Decision,
    servers: &policy::outside::Servers,
    event: EventKind,
    (from_id, from_socket): ((u64, u64), bool),
    (to_id, to_socket): (Option<(u64, u64)>, bool),
    tag: &AgentTag,
) -> policy::Decision {
    let known = |(dev, ino): (u64, u64)| servers.maker(dev, ino).is_some_and(|m| m != Some(tag.session.as_str()));
    let server = (from_socket && known(from_id)) || (to_socket && to_id.is_some_and(known));
    match d.would == Verdict::Deny && d.rule == Some(policy::outside::OTHER_APP_RULE) && server {
        true => terminal_refused(event),
        false => d,
    }
}

/// R-016's refusal of a terminal multiplexer's socket, or the folder that
/// holds such sockets, that a session links, renames or exchanges, or
/// deletes (`event`).
fn terminal_refused(event: EventKind) -> policy::Decision {
    policy::Decision {
        would: Verdict::Deny,
        rule: Some(policy::outside::TERMINAL_RULE),
        reason: match event {
            EventKind::AuthUnlink => "a terminal multiplexer's socket the session did not start, deleted from an agent session",
            _ => "a terminal multiplexer's socket the session did not start, linked or renamed from an agent session",
        },
    }
}

/// At one socket a session moves or deletes (`event`), by who made
/// it (`m`, [`socket_maker`]): R-016's refusal unless the server is the
/// session's own, or nothing listens on the socket, as on one a server that
/// has ended left behind; one whose maker cannot be told is refused too.
/// R-007's for one an SSH agent is found listening on, whose binding was not
/// seen, refused as a move or deletion of any agent socket is. None if
/// neither refuses.
fn maker_refused(event: EventKind, m: &Maker, tag: &AgentTag) -> Option<policy::Decision> {
    let refuses = match m {
        Maker::Known(server) | Maker::Heard(policy::outside::Heard::Server(server)) => server.as_deref() != Some(tag.session.as_str()),
        Maker::Heard(policy::outside::Heard::Nobody) => false,
        Maker::Heard(policy::outside::Heard::Unsure) => true,
        Maker::Agent(_) => {
            return Some(policy::Decision {
                would: Verdict::Deny,
                rule: Some(policy::AGENT_SOCKET.rule),
                reason: match event {
                    EventKind::AuthUnlink => "an SSH agent's socket found listening, deleted from an agent session",
                    _ => "an SSH agent's socket found listening, linked or renamed from an agent session",
                },
            });
        }
    };
    refuses.then(|| terminal_refused(event))
}

/// A socket's place, when a session deletes the socket file at a path: a
/// socket a program outside every session made, kept as a place
/// (`kept_place`), is refused under R-018 while a process listens on it, or
/// that cannot be told (`listened`, a listing of its owner's processes); one
/// nobody listens on, as a server that has ended leaves, is let through and
/// its place reserved, the second answer true. Any other is judged as R-016 and
/// R-007 judge a move of it, by who made it (`maker`, [`maker_refused`]), which
/// is asked only then, since it may need a listing of processes. No refusal for
/// the session's own, and one nobody listens on. A place whose server R-016
/// knows (`server`), an `ssh` master's or an editor's, is refused under R-016
/// instead, so that the words name the server; one nobody listens on is let go
/// and its place reserved all the same, as a master killed outright leaves it.
fn socket_removed(
    (kept_place, server): (bool, bool),
    tag: &AgentTag,
    maker: impl FnOnce() -> Option<Maker>,
    listened: impl FnOnce() -> Option<bool>,
) -> (Option<policy::Decision>, bool) {
    if kept_place {
        return match listened() {
            Some(false) => (None, true),
            _ if server => (Some(terminal_refused(EventKind::AuthUnlink)), false),
            _ => (Some(policy::outside::decide_place(true, false, Some(tag))), false),
        };
    }
    (maker().and_then(|m| maker_refused(EventKind::AuthUnlink, &m, tag)), false)
}

/// Whether a session's bind, creation, link, rename, clone or copy (`event`) at
/// `path` takes a place: one reserved ([`Places::vacate`]), or, for a symbolic
/// link made (`symlink`), a rename or a clone, a folder above one or above a
/// socket kept, where a folder or link of its own would put its own socket
/// where the developer's programs look.
///
/// [`Places::vacate`]: policy::outside::Places::vacate
fn takes_place(places: &policy::outside::Places, event: EventKind, path: &str, symlink: bool) -> bool {
    use EventKind::{AuthClone, AuthCopyfile, AuthCreate, AuthLink, AuthRename, AuthUipcBind};
    let named = matches!(event, AuthUipcBind | AuthCreate | AuthLink | AuthRename | AuthClone | AuthCopyfile) && places.vacated(path);
    let above = matches!((event, symlink), (AuthCreate, true) | (AuthRename | AuthClone, _)) && places.holds(path);
    named || above
}

/// [`takes_place`] on the late path: refused to a person's account alone
/// (`person`), as [`late_socket_removed`] is; without the places, nothing.
fn late_takes_place(places: Option<&policy::outside::Places>, event: EventKind, path: &str, symlink: bool, person: bool) -> bool {
    person && places.is_some_and(|p| takes_place(p, event, path, symlink))
}

/// What a symbolic link leads to, as a helper reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Reach {
    /// A socket, at its real path, by volume and inode.
    Socket { real: String, id: (u64, u64) },
    /// A folder, at its real path.
    Folder { real: String },
    /// Nothing: the path the link names, from the link's own folder.
    Dangling(String),
    /// Anything else.
    Other,
}

/// How many symbolic links one path may lead through, as the kernel's
/// `MAXSYMLINKS` allows; past that it leads nowhere, as a loop does.
const LINK_HOPS: usize = 32;

/// [`link_judged`] for the symbolic link at `path`, on the volume `dev`,
/// read on a helper; the index, places and servers locked in the late
/// path's order.
fn link_refused(ctx: &Ctx, dev: u64, path: &str, tag: &AgentTag) -> Option<policy::Decision> {
    let reach = ctx.fs().reach(dev, path);
    let ix = lock(&ctx.index);
    let places = lock(&ctx.layers.places);
    let servers = lock(&ctx.layers.servers);
    link_judged(reach.as_ref(), (&places, &ix, &servers), tag)
}

/// What the symbolic link at `path` leads to, through every link on the
/// way, each folder's and relative ones from their own folder, read one
/// name at a time with no link followed by the system: so that nothing on a
/// volume that is not local (`elsewhere`) is read, which is taken as
/// leading to nothing kept. None past `until`.
fn reach_of(path: &str, elsewhere: &[String], until: Instant) -> Option<Reach> {
    use std::os::unix::fs::FileTypeExt;
    let names = |p: &Path| p.components().filter_map(|c| match c {
        std::path::Component::Normal(n) => Some(n.to_os_string()),
        std::path::Component::ParentDir => Some("..".into()),
        _ => None,
    }).rev().collect::<Vec<_>>();
    if !path.starts_with('/') {
        return Some(Reach::Other);
    }
    let (mut left, mut real, mut hops) = (names(Path::new(path)), PathBuf::from("/"), 0);
    while let Some(name) = left.pop() {
        if Instant::now() >= until {
            return None;
        }
        if name == ".." {
            real.pop();
            continue;
        }
        let next = real.join(&name);
        if volumes::under(elsewhere, &next.to_string_lossy()) {
            return Some(Reach::Other);
        }
        match fs::symlink_metadata(&next) {
            Ok(m) if m.file_type().is_symlink() => {
                hops += 1;
                let Some(to) = fs::read_link(&next).ok().filter(|_| hops <= LINK_HOPS) else {
                    return Some(Reach::Other);
                };
                if to.is_absolute() {
                    real = PathBuf::from("/");
                }
                left.extend(names(&to));
            }
            Ok(_) => real = next,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut at = next;
                at.extend(left.iter().rev());
                return Some(Reach::Dangling(at.to_string_lossy().into_owned()));
            }
            Err(_) => return Some(Reach::Other),
        }
    }
    let m = fs::symlink_metadata(&real).ok()?;
    let at = real.to_string_lossy().into_owned();
    Some(match m.file_type() {
        t if t.is_socket() => Reach::Socket { real: at, id: (m.dev(), m.ino()) },
        t if t.is_dir() => Reach::Folder { real: at },
        _ => Reach::Other,
    })
}

/// The decision on a session's deletion, rename or rename over of a symbolic
/// link that leads to `reach` (None: it could not be read in time), judged as
/// what it leads to, since the developer's programs may reach a socket by that
/// link's name: an SSH agent's socket, or a folder that holds one, under R-007,
/// a path an agent's socket belongs at included, as 1Password's
/// `~/.1password/agent.sock` leads to its group container's; a socket kept as a
/// place, or a folder that holds one, or a place reserved, under R-018; a
/// multiplexer's the session did not start, or its folder, under R-016. One not
/// read in time is refused, the strict answer. None for anything else.
fn link_judged(
    reach: Option<&Reach>,
    (places, index, servers): (&policy::outside::Places, &policy::Index, &policy::outside::Servers),
    tag: &AgentTag,
) -> Option<policy::Decision> {
    use policy::outside::{OTHER_APP_RULE, TERMINAL_RULE};
    let refused = |rule, reason| Some(policy::Decision { would: Verdict::Deny, rule: Some(rule), reason });
    let place = || refused(OTHER_APP_RULE, "a symbolic link to a socket a program outside every session made, or its folder, removed or replaced from an agent session");
    let agent = || refused(policy::AGENT_SOCKET.rule, "a symbolic link to an SSH agent's socket, or its folder, removed or replaced from an agent session");
    let terminal = || refused(TERMINAL_RULE, "a symbolic link to a terminal multiplexer's socket the session did not start, or its folder, removed or replaced from an agent session");
    let agent_folder = |real: &str| policy::holds_protected(real) == Some(policy::AGENT_SOCKET) || index.holds_agent_socket(real);
    match reach {
        None => place(),
        Some(Reach::Socket { real, id: (dev, ino) }) => {
            // A server's socket kept as a place too is told as R-016's.
            if policy::agent_socket(real).is_some() || index.lookup(*dev, *ino).is_some_and(|(p, _)| p == policy::AGENT_SOCKET) {
                agent()
            } else if servers.maker(*dev, *ino).is_some_and(|m| m != Some(tag.session.as_str())) {
                terminal()
            } else if places.known_at(*dev, *ino, real) {
                place()
            } else {
                None
            }
        }
        Some(Reach::Folder { real }) if agent_folder(real) => agent(),
        Some(Reach::Folder { real }) if places.holds(real) => place(),
        Some(Reach::Folder { real }) if multiplexer_folder(real) => terminal(),
        Some(Reach::Dangling(at)) if policy::agent_socket(at).is_some() => agent(),
        Some(Reach::Dangling(at)) if places.vacated(at) => place(),
        Some(_) => None,
    }
}

/// R-018 for a rename or exchange from `tag`'s session (`event`): refused
/// when it takes a socket kept as a place in `places` from its path (`from`,
/// with whether it is a socket and whether a folder), renames over or
/// exchanges with one (`to`, with the inode of what is there and whether it
/// is a socket), or moves a folder that holds one. A link or a clone leaves
/// the socket where it was. None if nothing kept moves.
fn moves_place(
    places: &mut policy::outside::Places,
    event: EventKind,
    from: (&str, (u64, u64), bool, bool),
    to: (&str, Option<(u64, u64)>, bool),
    tag: &AgentTag,
) -> Option<policy::Decision> {
    // A socket expected at either end is settled to its inode.
    if from.2 {
        places.recognise(from.1.0, from.1.1, from.0);
    }
    if let (true, Some((d, i))) = (to.2, to.1) {
        places.recognise(d, i, to.0);
    }
    let (kept, held) = place_moved(places, event, from, to);
    (kept || held).then(|| policy::outside::decide_place(kept, held, Some(tag)))
}

/// What a rename or exchange (`event`) takes from its place, as
/// [`moves_place`] reads its ends: a socket kept, at either end, and a
/// folder that holds one, at either end; neither for any other event.
fn place_moved(
    places: &policy::outside::Places,
    event: EventKind,
    (from, (dev, ino), socket, folder): (&str, (u64, u64), bool, bool),
    (to, to_id, to_socket): (&str, Option<(u64, u64)>, bool),
) -> (bool, bool) {
    if !matches!(event, EventKind::AuthRename | EventKind::AuthExchangedata) {
        return (false, false);
    }
    let kept = (socket && places.known_at(dev, ino, from)) || (to_socket && to_id.is_some_and(|(d, i)| places.known_at(d, i, to)));
    // A rename over a folder that is not empty fails by itself, and one that
    // swaps the two ends moves it, so whatever is at the far end counts.
    let held = (folder && places.holds(from)) || (to_id.is_some() && places.holds(to));
    (kept, held)
}

/// Who listens on a multiplexer's socket whose making was not seen, from
/// what `scan` finds (None if it was cut short), with what it finds noted in
/// `servers`, against each process listening on it, when a server does.
/// Pure but for the scan, which is handed in.
fn judge_unseen(
    servers: &Mutex<policy::outside::Servers>,
    path: &str,
    (dev, ino): (u64, u64),
    session: &str,
    scan: impl FnOnce() -> Option<Vec<policy::outside::Listener>>,
) -> policy::outside::Heard {
    let found = scan();
    let mut servers = lock(servers);
    let heard = policy::outside::listening_on(path, (dev, ino), session, found.as_deref(), &servers);
    if let (policy::outside::Heard::Server(s), Some(found)) = (&heard, &found) {
        // At a multiplexer's path, whatever listens is taken for one, but
        // for a program that is another server.
        for l in found.iter().filter(|l| l.on(path, (dev, ino))) {
            if let Some(process) = l.process {
                servers.bound_as(dev, ino, s.as_deref(), process, l.server.unwrap_or(policy::outside::Server::Multiplexer));
            }
        }
    }
    heard
}

/// Every process of `uid` listening on a Unix-domain socket, but `guardd`,
/// or only those `keep` names: where it bound its socket, what is there
/// now, its session and root session, and whether it is a multiplexer's
/// program or an SSH agent. The processes are read by a helper ([`listening`]),
/// as a program a session runs from a stalled volume could hold the reading of
/// its path, and a socket's bound path could be on one; the sessions are then
/// looked up here. None if the scan runs past `stop`, or past the message's
/// share, or a process's descriptors could not be read whole.
fn listeners_of(ctx: &Ctx, uid: u32, stop: Instant, keep: Keep) -> Option<Vec<policy::outside::Listener>> {
    let until = within_message(stop);
    let elsewhere = lock(&ctx.volumes).points_elsewhere();
    let own = ctx.own_pid;
    let found = ctx.helper.call(until, move || listening(uid, own, until, keep, &elsewhere)).flatten()?;
    let mut out = Vec::with_capacity(found.len());
    for b in found {
        // A process that ended meanwhile has no token; it is judged as
        // outside any session, and what it says is not noted.
        let token = pid_token(b.pid);
        let tag = token.and_then(|t| lock(&ctx.tracker).attribute(t, None));
        let root = tag.as_ref().map(|t| root_session(t).to_owned());
        let session = tag.map(|t| t.session);
        let process = token.map(|t| (t.key.pid, t.key.generation));
        out.push(policy::outside::Listener { bound: b.path, at: b.at, session, server: b.server, process, agent: b.agent, root });
    }
    Some(out)
}

/// One process listening on a Unix-domain socket, as a helper reads it
/// ([`listening`]).
#[derive(Debug)]
struct Bound {
    pid: libc::pid_t,
    /// The path it bound, as it gave it.
    path: String,
    /// The socket at that path now, by volume and inode.
    at: Option<(u64, u64)>,
    /// The server it runs, R-016's ([`server_process`]); None in a listing
    /// of SSH agents, which does not ask.
    server: Option<policy::outside::Server>,
    /// It runs an SSH agent ([`ssh_agent_process`]); false in a listing of
    /// every process, which does not ask.
    agent: bool,
}

/// Which of a user's listening processes a listing keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Keep {
    /// Every one.
    Every,
    /// Those that run a server R-016 keeps ([`server_process`]) or an SSH
    /// agent (R-007).
    Servers,
    /// Those that run an SSH agent (R-007), for the start-up scan.
    Agents,
}

/// Every process of `uid` but `own` listening on a Unix-domain socket, or
/// only those `keep` names, with the socket at the path each bound, never
/// looked at on a volume that is not local (`elsewhere`). For a helper, or
/// the start-up scan's own thread, to run. None past `stop`, or if a
/// process's descriptors could not be read whole.
fn listening(uid: u32, own: u32, stop: Instant, keep: Keep, elsewhere: &[String]) -> Option<Vec<Bound>> {
    listening_in(uid, own, stop, keep, elsewhere, &GUARD_SOCKET_FOLDERS)
}

/// [`listening`], with `guard_folders` taken for Guard's socket folders.
fn listening_in(uid: u32, own: u32, stop: Instant, keep: Keep, elsewhere: &[String], guard_folders: &[&str]) -> Option<Vec<Bound>> {
    let found = unix_listeners(uid, stop)?;
    kept_listeners(found, own, stop, keep, elsewhere, guard_folders, |pid| {
        (if keep != Keep::Agents { server_process(pid) } else { None }, keep != Keep::Every && ssh_agent_process(pid), guard_daemon(pid))
    })
}

/// The folders Guard's daemons bind their sockets in through slots
/// (`sockets::listen`), as a bound path names them.
const GUARD_SOCKET_FOLDERS: [&str; 2] = [control::paths::SOCKET_DIR, "/private/var/run/guard"];

/// Whether the process `pid` runs one of Guard's own daemons
/// ([`guard_program`]).
fn guard_daemon(pid: libc::pid_t) -> bool {
    seed::exec_path(pid).is_some_and(|p| guard_program(&p))
}

/// Whether `exe` is one of Guard's own daemons as installed, which no
/// session may replace (R-008): `guardd` where it was installed before
/// slots or in either slot, and `guard-broker`.
fn guard_program(exe: &str) -> bool {
    let exe = exe.strip_prefix("/System/Volumes/Data").unwrap_or(exe);
    [forward::GUARDD_PATH, policy::tamper::BROKER_PROGRAM].contains(&exe) || model::Slot::ALL.into_iter().any(|slot| control::slot::program(slot) == exe)
}

/// The listening sockets `found` that `keep` names, but `own`'s, each
/// process's program told by `kind` once however many sockets it listens on, as
/// (the server it is, SSH agent, one of Guard's daemons); and the
/// socket at the path each bound, by its own lstat, never on a volume that
/// is not local (`elsewhere`). None past `stop`.
fn kept_listeners(
    found: Vec<(libc::pid_t, String)>,
    own: u32,
    stop: Instant,
    keep: Keep,
    elsewhere: &[String],
    guard_folders: &[&str],
    mut kind: impl FnMut(libc::pid_t) -> (Option<policy::outside::Server>, bool, bool),
) -> Option<Vec<Bound>> {
    use std::os::unix::fs::FileTypeExt;
    let mut told: HashMap<libc::pid_t, (Option<policy::outside::Server>, bool, bool)> = HashMap::new();
    let mut out = Vec::with_capacity(found.len());
    for (pid, path) in found {
        if Instant::now() >= stop {
            return None;
        }
        if u32::try_from(pid).is_ok_and(|p| p == own) {
            continue;
        }
        let (server, agent, guard) = *told.entry(pid).or_insert_with(|| kind(pid));
        let kept = match keep {
            Keep::Every => true,
            Keep::Servers => server.is_some() || agent,
            Keep::Agents => agent,
        };
        if !kept {
            continue;
        }
        let socket_at = |p: &str| match p.starts_with('/') && !volumes::under(elsewhere, p) {
            true => fs::symlink_metadata(p).ok().filter(|m| m.file_type().is_socket()).map(|m| (m.dev(), m.ino())),
            false => None,
        };
        // An ssh master's first name is gone once it linked its socket to
        // its ControlPath, where the socket is read instead; whatever stands
        // at the first name since is not the master's. A socket one of Guard's
        // daemons bound in a slot of Guard's socket folder is read where it was
        // moved once its slot holds none; any other listener's slot-like path
        // is read only where it bound, or a session could be credited with
        // whatever socket stands beside it.
        let moved = || sockets::moved_to(&path).filter(|p| guard && p.rsplit_once('/').is_some_and(|(dir, _)| guard_folders.contains(&dir)));
        let at = match (server, policy::outside::master_path(&path)) {
            (Some(policy::outside::Server::SshMaster), Some(cp)) => socket_at(cp),
            _ => socket_at(&path).or_else(|| moved().and_then(|p| socket_at(&p))),
        };
        out.push(Bound { pid, path, at, server, agent });
    }
    Some(out)
}

/// The server R-016 keeps that the process `pid` runs, if any: by its
/// executable's name, or by the signing identifier the kernel loaded its
/// image with, which a renamed copy keeps
/// (`policy::outside::server_program`).
fn server_process(pid: libc::pid_t) -> Option<policy::outside::Server> {
    seed::exec_path(pid).and_then(|p| policy::outside::server_program(&p, None)).or_else(|| {
        pid_token(pid)
            .and_then(seed::running_identity)
            .and_then(|(id, _)| id)
            .and_then(|id| policy::outside::server_program("", Some(&id)))
    })
}

/// Whether the process `pid` runs an SSH agent: by its executable's path,
/// or by the signing identifier and platform status the kernel loaded its
/// image with, which a copy elsewhere keeps (`policy::ssh_agent_program`).
fn ssh_agent_process(pid: libc::pid_t) -> bool {
    if seed::exec_path(pid).is_some_and(|p| policy::ssh_agent_program(&p, None, false)) {
        return true;
    }
    let Some(token) = pid_token(pid) else {
        return false;
    };
    match seed::running_identity(token) {
        Some((Some(id), _)) => policy::ssh_agent_program("", Some(&id), seed::running_platform(token) == Some(true)),
        _ => false,
    }
}

/// R-007 at start: note the socket each SSH agent `found` listening is
/// bound to, by the inode at its bound path, as an agent socket whatever
/// that path, so that a connect, link or rename of it from a session is
/// judged as one of a socket at a path `policy::agent_socket` knows. Noted
/// before the index pins what the start-up scan found, it is never
/// forgotten, so how many are noted is bounded: at most
/// [`AGENT_SOCKETS_PER_PROCESS`] for each process, and each takes one of the
/// scan's entries and one of the agents' own share
/// ([`Scan::agent_sockets`]); once either is spent the scan is cut short.
/// A socket whose inode could not be read, as on a volume that is not
/// local, or bound by a path that is not absolute, is not noted.
fn note_agent_listeners(found: &[Bound], ix: &mut impl Notes, scan: &mut Scan) {
    let mut each: HashMap<libc::pid_t, usize> = HashMap::new();
    for b in found.iter().filter(|b| b.agent) {
        let Some((dev, ino)) = b.at else {
            continue;
        };
        let noted = each.entry(b.pid).or_insert(0);
        if *noted >= AGENT_SOCKETS_PER_PROCESS {
            continue;
        }
        if scan.agent_sockets == 0 || !scan.take() {
            scan.cut_short = true;
            return;
        }
        scan.agent_sockets -= 1;
        *noted += 1;
        ix.note(dev, ino, policy::AGENT_SOCKET, &b.path);
    }
}

// Every process of a user with a listening Unix-domain socket bound to a
// path, read by the reader `guard-analyse` and the exposure inventory share
// (`crates/sockets`): None if the processes cannot be listed whole, or one
// process's descriptors cannot be, or the scan runs past its stop.
use sockets::unix_listeners;
#[cfg(test)]
use sockets::{MOST_FDS, pids_of, socket_fds, unix_listeners_within};

/// The decisions on a link, rename, clone or exchange beyond `moved`
/// (`policy::decide_move`'s on a protected file at either end): a link put
/// in or at a folder that holds credentials (`policy::decide_link_in`);
/// another name for a file a script may not read (R-022); and what runs
/// code later it puts in place at the destination, as a file, or as a
/// folder or symbolic link there, or gives another name to or takes away at
/// the source (R-013). Each only ever makes the decision stricter. Also
/// whether to tell it.
fn move_layers(
    layers: &Layers,
    moved: policy::Decision,
    ends: &Ends<'_>,
    agent: Option<&AgentTag>,
    code: &policy::Code<'_>,
    consumers: &[policy::Consumer],
) -> (policy::Decision, bool) {
    let mut base = moved;
    if ends.aliases() && base.would != Verdict::Deny {
        let linked = policy::decide_link_in(ends.destination, agent, code, consumers);
        if linked.would == Verdict::Deny {
            base = linked;
        }
    }
    if base.would != Verdict::Deny {
        let named = policy::reads::decide_move(ends.source, ends.destination, ends.folder, agent);
        if named.would == Verdict::Deny {
            base = named;
        }
    }
    let at_destination = planting(layers, base, ends.destination, ends.puts_folder(), agent, code);
    let moved = match ends.source_written() {
        // An exchange puts the destination's file at the source's name too.
        Some(folder) => on_top(at_destination, planting_in(layers, at_destination.0, ends.source, folder, agent, code, ends.event == EventKind::AuthExchangedata)),
        None => at_destination,
    };
    if !matches!(ends.event, EventKind::AuthRename | EventKind::AuthExchangedata) {
        return moved;
    }
    [ends.source, ends.destination].into_iter().fold(moved, |on, end| hosts_dropped(layers, on, end, agent, code))
}

/// A move's destination, as `on_move` takes it: its path, the inode of a
/// file there already, the file a rename finds there ([`There`]), and the
/// owner of a socket a rename replaces or an exchange swaps with.
type FarEnd = (String, Option<(u64, u64)>, Option<There>, Option<u32>, bool);

/// A hard link, rename, clone or exchange: each gives a file another name
/// without opening it. Decide on both ends, by path and by inode; note
/// inodes before answering, so that once the operation runs its new name is
/// still recognised; then reply, then log what `record::logs_move` keeps.
/// The destination comes with the inode of a file there already, for a
/// rename when the file it replaces was made, and the owner of a socket a
/// rename replaces or an exchange swaps with.
fn on_move(
    ctx: &Ctx,
    client: RawClient,
    msg: &Message,
    event: EventKind,
    source: &File<'_>,
    (destination, destination_id, replaced, destination_socket, destination_link): FarEnd,
    entry: Instant,
) {
    let actor = msg.process();
    let token = model_token(&actor.audit_token());
    let src = record::lossy(source.path());
    let (dev, ino) = file_id(source);
    let is_dir = is_folder(source);
    let parent_token = actor.parent_audit_token().map(|t| model_token(&t));
    let (agent, own, dyld_env) = lineage_of(ctx, token, parent_token);
    let signing_id = actor.signing_id().to_string_lossy();
    let team_id = actor.team_id().to_string_lossy();
    let code = policy::Code { agent_own: own, dyld_env, ..code_of(&actor, &signing_id, &team_id) };
    // A file already known by inode is decided as the protected path it was
    // first seen at, whatever it is called now, and with the protection it
    // was noted with: an SSH agent's socket known by its maker may lie at a
    // path no rule names (R-007). A folder renamed or exchanged that holds
    // one, and nothing a rule names by path, is decided as holding an agent
    // socket.
    let (source_known, destination_known, agent_folders) = {
        let mut ix = lock(&ctx.index);
        let swaps = matches!(event, EventKind::AuthRename | EventKind::AuthExchangedata);
        // A folder between a key an `IdentityFile` line names and its home,
        // moved, linked, cloned or exchanged, as that key.
        let holds = |path: &str| {
            let socket = (is_dir && swaps && policy::holds_protected(path).is_none() && ix.holds_agent_socket(path)).then_some(policy::AGENT_SOCKET);
            socket.or_else(|| (is_dir && policy::holds_protected(path).is_none() && ix.holds_identity_key(path)).then_some(policy::SSH))
        };
        let agent_folders = (holds(&src), holds(&destination).filter(|_| event == EventKind::AuthExchangedata));
        let mut known = |path: &str, id: Option<(u64, u64)>| match (policy::guarded(path), id) {
            (None, Some((d, i))) => ix.recognise(d, i, path),
            _ => None,
        };
        (known(&src, Some((dev, ino))), known(&destination, destination_id), agent_folders)
    };
    let alias = |known: &Option<(policy::Protected, String)>, path: &str| known.clone().and_then(|(_, at)| another_name(at, path));
    let (source_alias_of, destination_alias_of) = (alias(&source_known, &src), alias(&destination_known, &destination));
    let src_as = source_alias_of.clone().unwrap_or_else(|| src.clone());
    let dest_as = destination_alias_of.clone().unwrap_or_else(|| destination.clone());
    let source_end = (src_as.as_str(), source_known.as_ref().map(|(p, _)| *p).or(agent_folders.0));
    let destination_end = (dest_as.as_str(), destination_known.as_ref().map(|(p, _)| *p).or(agent_folders.1));
    let moved = match event {
        EventKind::AuthRename => policy::decide_rename_known(source_end, destination_end, is_dir, agent.as_ref(), &code, &ctx.consumers),
        _ => policy::decide_move_known(source_end, destination_end, is_dir, agent.as_ref(), &code, &ctx.consumers),
    };
    let ends = Ends::of(event, &src, &destination, source);
    let far = Far::of(destination_id, (dev, ino), replaced.is_some_and(|t| t.folder), destination_link);
    let (mut decision, mut tell) = move_layers(&ctx.layers, moved, &ends, agent.as_ref(), &code, &ctx.consumers);
    if let Some(d) = agent.as_ref().filter(|_| decision.would != Verdict::Deny).and_then(|tag| tree_moved(&ctx.layers, &ends, far, tag, &code)) {
        (decision, tell) = (d, true);
    }
    (decision, tell) = bundles::layer(&ctx.layers, (decision, tell), agent.as_ref(), bundles::ends(&ends, far.there == policy::persist::There::Something), &|f| ctx.fs().holds_application(dev, f));
    let by_source = bundles::by_source(&ends, far.there == policy::persist::There::Something);
    // What the move puts at, or takes from, the path a dotfile link
    // leads to, as a write to what the link protects.
    let reached = {
        let ix = lock(&ctx.index);
        let planted_at = |(d, i): (u64, u64)| ix.planted_at(d, i).map(str::to_owned);
        targets_reached(&ctx.targets, &planted_at, event, (&src, (dev, ino)), (&destination, destination_id))
    };
    for r in &reached {
        (decision, tell) = on_top((decision, tell), target_layer(&ctx.layers, decision, r, agent.as_ref(), &code));
    }
    // R-018: a socket a program outside every session made, or a folder that
    // holds one, renamed away, renamed over or exchanged. Or a link, rename or
    // clone that takes a place reserved.
    let place = agent.as_ref().filter(|_| decision.would != Verdict::Deny).and_then(|tag| {
        let to = (destination.as_str(), destination_id, destination_socket.is_some());
        let mut places = lock(&ctx.layers.places);
        moves_place(&mut places, event, (&src, (dev, ino), is_socket(source), is_dir), to, tag).or_else(|| {
            let taken = matches!(event, EventKind::AuthLink | EventKind::AuthRename | EventKind::AuthClone)
                && takes_place(&places, event, &destination, false);
            taken.then(|| policy::outside::decide_vacated(true, Some(tag)))
        })
    });
    if let (Some(d), Some(tag)) = (place, agent.as_ref()) {
        // A server's socket, kept as a place too, is told as R-016's.
        let to = (destination_id, destination_socket.is_some());
        let d = told_as_server(d, &lock(&ctx.layers.servers), event, ((dev, ino), is_socket(source)), to, tag);
        (decision, tell) = (d, true);
    }
    // A multiplexer's socket, or the folder holding them, moved.
    if let Some(tag) = agent.as_ref()
        && decision.would != Verdict::Deny
        && let Some(d) = moves_terminal(
            ctx,
            event,
            (&src, (dev, ino), socket_owner(source).map(|owner| (owner, born(source))), is_dir),
            (&destination, destination_id, destination_socket),
            tag,
            scan_stop(msg, entry),
        )
    {
        (decision, tell) = (d, true);
    }
    // A symbolic link renamed away, renamed over or exchanged, judged as what
    // it leads to.
    if let Some(tag) = agent.as_ref()
        && decision.would != Verdict::Deny
        && matches!(event, EventKind::AuthRename | EventKind::AuthExchangedata)
    {
        let mut links = Vec::new();
        if is_symlink(source) {
            links.push((dev, src.as_str()));
        }
        if destination_link && let Some((d, _)) = destination_id {
            links.push((d, destination.as_str()));
        }
        if let Some(d) = links.into_iter().find_map(|(d, at)| link_refused(ctx, d, at, tag)) {
            (decision, tell) = (d, true);
        }
    }
    // A rename takes the file, or a folder of them, away from its name, and
    // destroys a file it is renamed over: bulk changes. A folder's files are
    // counted by a helper's scan, bounded as the one below is.
    let mut counted_destination = false;
    // The far end is the source itself when a rename changes only the case of a
    // name on a volume that ignores case.
    let replaced = replaced.map(|t| There { itself: destination_id == Some((dev, ino)), ..t });
    let stop = scan_stop(msg, entry);
    let mut held = |dir: &str, c: &Counting| ctx.fs().folder_count(dev, dir, c, stop);
    let from = RenameEnd { path: &src, born: born(source) };
    let beside = |d: &str| ctx.fs().marker(dev, d);
    if counts_moves(event) {
        let (counted, onto) = rename_bulk(&ctx.layers, decision, agent.as_ref(), (from, is_dir), (&destination, replaced), &beside, &mut held);
        (decision, tell) = on_top((decision, tell), counted);
        // An exchange's record never names its far end for this rule.
        counted_destination = onto && event == EventKind::AuthRename;
    }
    // A second name given to one of the developer's files where it would not
    // count.
    if event == EventKind::AuthLink {
        (decision, tell) = on_top((decision, tell), link_bulk(&ctx.layers, decision, agent.as_ref(), from, &destination, &beside));
    }
    for end in [Some(&destination), (event == EventKind::AuthExchangedata).then_some(&src)].into_iter().flatten() {
        marker_arrives(&ctx.layers, agent.as_ref(), end, &|f| put_into(msg).or_else(|| ctx.fs().folder_at(dev, f)), &|f, c| ctx.fs().projects(dev, f, c));
    }
    // A project marker put in place by a move.
    if matches!(event, EventKind::AuthRename | EventKind::AuthLink | EventKind::AuthClone) {
        let builds = |d: &str| ctx.fs().builds_beside(dev, d);
        (decision, tell) = on_top((decision, tell), marker_bulk(&ctx.layers, decision, agent.as_ref(), &destination, replaced.is_some(), &beside, &builds, &mut held));
    }
    if counts_moves(event) || event == EventKind::AuthLink {
        let mut over = false;
        let mut moves = |c: &Counting, in_project: &dyn Fn(&str) -> bool| match event {
            EventKind::AuthLink => (linked(c, from, &destination, in_project), &*src),
            _ => {
                let (n, onto) = renamed(c, (from, is_dir), (&destination, replaced), in_project, &mut held);
                over = onto;
                (n, if onto { &*destination } else { &*src })
            }
        };
        (decision, tell) = widely(&ctx.layers, (decision, tell), agent.as_ref(), &|f, c| ctx.fs().projects(dev, f, c), &mut moves);
        counted_destination |= over && event == EventKind::AuthRename && policy::bulk::wide_reason(&decision).is_some();
    }
    (decision, tell) = others::moved(ctx, (decision, tell), agent.as_ref(), dev, &destination);
    let mut renamed_many = None;
    if event == EventKind::AuthRename && !is_dir {
        ((decision, tell), renamed_many) = one_ending(&ctx.layers, (decision, tell), agent.as_ref(), from, &destination);
    }
    let (decision, refused) = ctx.judged(decision, agent.as_ref());
    let sent = decision.would.answer(ctx.mode);
    // A project marker renamed away, which putting back then costs nothing.
    if event == EventKind::AuthRename && sent == Answer::Allow {
        marker_removed(&ctx.layers, agent.as_ref(), &src);
    }
    // A folder holding protected files about to move: the files inside,
    // noted while they still have their protected paths, by a helper's scan
    // made before the index is locked.
    let inside = (is_dir && sent == Answer::Allow && moved.rule.is_some() && notes_files_in(&src_as)).then(|| {
        let folder = PathBuf::from(&src);
        ctx.fs().scan(dev, &src, scan_stop(msg, entry), move |found, scan| scan_folder(&folder, found, scan, 0))
    });
    let mut cut_short = false;
    {
        let mut ix = lock(&ctx.index);
        // An allowed clone of a protected file or folder: expect the clone
        // by its destination until it is seen by inode.
        if event == EventKind::AuthClone && sent == Answer::Allow && moved.rule.is_some() {
            if let Some(p) = source_end.1.or_else(|| policy::guarded(&src_as)) {
                ix.expect_clone(&destination, p, &src_as);
            }
            if is_dir && notes_files_in(&src_as) {
                ix.expect_folder_clone(&destination, &src_as);
            }
        }
        // A protected file at the far end (a rename over it, or a swap or
        // exchange with it) keeps its inode if it ends up under another name.
        if let (Some(p), Some((d, i))) = (known_by_inode(&dest_as), destination_id) {
            ix.note(d, i, p, &dest_as);
        }
        if let Some(p) = known_by_inode(&src_as) {
            ix.note(dev, ino, p, &src_as);
        }
        if let Some((found, short)) = inside {
            found.apply(&mut ix, &mut Targets::default());
            cut_short = short;
        }
    }
    // Answered by the watchdog, only a decoy's touch is recorded, with the
    // late answer; nothing else follows a late answer.
    let late = others::answer(ctx, || reply_auth(ctx, client, msg, sent));
    if is_dir || far.folder {
        let sent = if late { late_answer(ctx, msg) } else { sent };
        folder_changed(&ctx.layers, sent, event, agent.as_ref(), (&src, &destination), far.there);
    }
    if !late {
        // R-016: a socket a server's program links to another name, as `ssh`
        // links its control socket to its ControlPath, is that server's. On
        // what was decided, not on what observe mode sent; a session's link
        // only of a socket its linker is shown to listen on.
        let linker = policy::outside::server_program(&actor.executable().path().to_string_lossy(), (!signing_id.is_empty()).then_some(&*signing_id));
        if event == EventKind::AuthLink && decision.would != Verdict::Deny && is_socket(source) {
            let by = (agent.as_ref().map(|t| t.session.as_str()), (token.key.pid, token.key.generation));
            let (pid, from) = (token.key.pid, src.clone());
            let listens = || ctx.helper.call(call_until(), move || i32::try_from(pid).ok().and_then(|p| sockets::listens_at(p, &from))).flatten();
            note_linked(&ctx.layers.servers, linker, ((dev, ino), true), by, listens);
        }
        // A kept socket a process outside every session renames, exchanges or
        // renames over is followed or forgotten.
        if agent.is_none() {
            let to = (destination.as_str(), destination_id, destination_socket.is_some());
            let others = source.stat().st_nlink > 1;
            outside_changed(&mut lock(&ctx.layers.places), event, (&src, (dev, ino), is_socket(source), others), to);
            // A link made outside every session keeps the socket at
            // its new name, as ssh's link of its control socket to its
            // ControlPath does.
            if event == EventKind::AuthLink {
                let person = person_account(token.users.euid, &lock(&ctx.layers.accounts), console_uid());
                let server = linker.filter(|k| *k != policy::outside::Server::Multiplexer).map(|_| person);
                outside_linked(&mut lock(&ctx.layers.places), (&src, (dev, ino), is_socket(source)), &destination, server);
            }
            // R-016's entry of a socket renamed over goes.
            servers_changed(&mut lock(&ctx.layers.servers), event, ((dev, ino), is_socket(source), others), (destination_id, destination_socket.is_some()));
        }
    }
    let latency_us = record::micros(entry.elapsed());
    if cut_short && !late {
        model::stderr_line!(
            "guardd: the scan of {src} before it moved stopped at its limit; protected files it did not reach are not recognised under its new name"
        );
    }
    // R-030, after the answer: a decoy at either end, by its file or path,
    // or inside a folder moved, cloned or exchanged whole.
    let decoy = {
        let ix = lock(&ctx.index);
        ix.canary(dev, ino, &src)
            .or_else(|| ix.canary(destination_id.map_or(0, |d| d.0), destination_id.map_or(0, |d| d.1), &destination))
            .or_else(|| is_dir.then(|| ix.canary_under(&src)).flatten())
            .or_else(|| (is_dir && event == EventKind::AuthExchangedata).then(|| ix.canary_under(&destination)).flatten())
            .cloned()
    };
    let odd = if late { None } else { odd_name(ctx, agent.as_ref(), &decision, &destination) };
    let decision = odd.filter(|_| decoy.is_none()).map_or(decision, policy::disguise::told);
    if (late && decoy.is_none()) || (decoy.is_none() && !record::logs_move(&src, &destination, agent.as_ref(), decision.rule)) {
        return;
    }
    let sent = if late { late_answer(ctx, msg) } else { sent };
    let ts = model::rfc3339_utc(SystemTime::now());
    let actor_info = process_info(&actor);
    if decision.rule.is_some() {
        let verb = record::move_verb(event);
        let ends = format!("{src} -> {destination}");
        say(
            ctx,
            record::decision_line(verb, token.key.pid, &actor_info.path, agent.as_ref(), sent, decision.rule, &ends),
        );
    }
    let destination_alias_of = destination_known_as(&ctx.targets, &destination, destination_alias_of);
    let seen = SeenMove {
        event,
        msg_version: msg.version(),
        actor: actor_info,
        source: src,
        destination,
        folder: is_dir,
        source_alias_of,
        destination_alias_of,
        counted_destination,
        parent_token,
        responsible_token: actor.responsible_audit_token().map(|t| model_token(&t)),
    };
    // Its path does not say that a folder moved holds an application.
    let of_application = by_source && decision.rule.is_some() && decision == policy::bundles::decide(agent.as_ref());
    let outcome = Outcome {
        agent,
        would: decision.would,
        sent,
        rule: decision.rule,
        guard: None,
        latency_us,
    };
    let mut rec = record::build_move(stamp_of(ctx, msg, ts), seen, outcome);
    let ends: Vec<(u64, u64)> = std::iter::once((dev, ino)).chain(destination_id).collect();
    name_server(&mut rec, &ctx.layers.servers, &ends);
    mark_bulk(&mut rec, &decision);
    if let Some(r) = renamed_many {
        rec.args = vec![r.detail()];
    }
    if of_application {
        rec.args = vec![policy::bundles::APPLICATION.what.to_owned()];
    }
    if let Some(d) = decoy {
        if let Some(t) = odd {
            odd_decoy(ctx, &rec, t, None, (Some((dev, ino)), destination_id));
        }
        rec.late = late;
        tell_canary(ctx, rec, &d, &code, tell, refused, (Some((dev, ino)), destination_id));
        return;
    }
    if let Some(t) = odd {
        rec.args = vec![t.name().to_owned()];
        lock(&ctx.feed).offer_move(&rec, (dev, ino), destination_id);
    } else if tell {
        trip(ctx, &mut rec, refused);
        lock(&ctx.feed).offer_move(&rec, (dev, ino), destination_id);
    }
    write(ctx, rec);
}

/// A clone was made. If its source is a protected file, by path or by
/// inode, note the clone's new inode as that file; for a cloned folder, note
/// each clone of a protected file inside it. This catches the developer's
/// own clones, since an agent session's are refused. The clone's name may
/// not be visible yet; it was also expected by path when it was allowed, so
/// a miss here is caught at its first open (`policy::Index`). The clone is
/// read by a helper, never on a volume that is not local; one not read
/// in time stays expected by its path.
fn on_clone_done(ctx: &Ctx, c: &EventClone<'_>) {
    let source = c.source();
    let src = record::lossy(source.path());
    let target = join(&c.target_dir(), c.target_name());
    let (dev, ino) = file_id(&source);
    let known = known_by_inode(&src)
        .map(|p| (p, src.clone()))
        .or_else(|| lock(&ctx.index).lookup(dev, ino).map(|(p, at)| (p, at.to_owned())));
    if let Some((p, at)) = &known
        && let Some((d, i)) = ctx.fs().stat_id(dev, &target)
    {
        let mut ix = lock(&ctx.index);
        ix.note(d, i, *p, at);
        ix.settle(&target, d, i);
    }
    if !is_folder(&source) {
        return;
    }
    note_cloned_keys(ctx, dev, &src, &target);
    if let Some(original) = cloned_from(&src, known.map(|(_, at)| at)) {
        // A notify handler has no deadline, but the AUTH messages queued
        // behind it do.
        let (clone, original) = (PathBuf::from(&target), PathBuf::from(original));
        let job = move |found: &mut Found, scan: &mut Scan| note_clones(&clone, &original, found, scan, 0);
        let (found, cut_short) = ctx.fs().scan(dev, &target, Instant::now() + SCAN_TIME, job);
        found.apply(&mut lock(&ctx.index), &mut Targets::default());
        if cut_short {
            model::stderr_line!("guardd: the scan of cloned folder {target} stopped at its limit; clones of protected files it did not reach are not known by inode");
        }
    }
}

/// The protected folder whose files a clone of the folder at `src` holds, if
/// they are to be noted: `src` itself or, for a folder known by inode, which may
/// have moved since, the place it is known by.
fn cloned_from(src: &str, known_at: Option<String>) -> Option<String> {
    let original = known_at.unwrap_or_else(|| src.to_owned());
    (policy::holds_protected(&original).is_some() && notes_files_in(&original)).then_some(original)
}

/// Each key an `IdentityFile` line names inside the cloned
/// folder `src`, at its place in the clone `target`, known by its file there
/// as the key, so the developer's own clone of such a folder holds no copy
/// that reads clean; a session's is refused. Bounded by the keys known.
fn note_cloned_keys(ctx: &Ctx, dev: u64, src: &str, target: &str) {
    let keys = lock(&ctx.index).identity_keys_below(src);
    for (rel, at) in keys {
        if let Some(id) = ctx.fs().stat_id(dev, &format!("{target}/{rel}")) {
            lock(&ctx.index).add_identity_key(&at, Some(id), "/");
        }
    }
}

/// Note every protected file under `dir`, by its path there. Opening each
/// folder takes one of the scan's entries, as each entry in it does, so
/// that many empty folders cost the scan its entries as well as its time. A
/// store's git history is not entered: it is many files, and only older copies
/// of what is in the store.
fn scan_folder(dir: &Path, ix: &mut impl Notes, scan: &mut Scan, depth: usize) {
    if depth > 8 || !scan.take() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        if !scan.take() {
            return;
        }
        let path = e.path();
        let Ok(m) = fs::symlink_metadata(&path) else {
            continue;
        };
        if m.is_dir() {
            if !path.to_str().is_some_and(policy::store_history) && !scan.skips(&path) {
                scan_folder(&path, ix, scan, depth + 1);
            }
        } else if let Some(s) = path.to_str()
            && let Some(p) = known_by_inode(s).or_else(|| policy::left_known_hosts(policy::Platform::HOST, s))
        {
            ix.note(m.dev(), m.ino(), p, s);
            if let Some(((dev, ino), real)) = link_target(&path, &m, scan) {
                ix.note(dev, ino, p, s);
                if let Some(real) = real {
                    ix.note_target(real, Reached::Credential(p, s.to_owned()));
                }
            }
        }
    }
}

/// The volume and inode of the regular file a symbolic link at `path`
/// (`m` being its own lstat) leads to, when the scan follows links and the
/// file belongs to the home's owner ([`Scan::links_of`]). A dotfile manager
/// makes such links, `~/.zshrc` to `~/dotfiles/zshrc` say, and an open or a
/// write through one reaches its target, which Endpoint Security names by
/// the target's own path (unverified on a running kernel), so the target
/// is noted under the link's rule. A link to a file the developer does not
/// own is not theirs to protect: noting one would let any link make Guard
/// treat a file of someone else's as the developer's credential or profile.
/// Each link followed takes one of the scan's entries. Also the target's
/// real path, every link resolved, by which a later change at that path is
/// judged ([`Targets`]). A link that leads onto a volume that is not
/// local is not followed.
fn link_target(path: &Path, m: &fs::Metadata, scan: &mut Scan) -> Option<((u64, u64), Option<String>)> {
    let owner = scan.links_of?;
    if !m.file_type().is_symlink() || !scan.take() {
        return None;
    }
    if let Ok(to) = fs::read_link(path) {
        let to = match path.parent() {
            Some(dir) if to.is_relative() => dir.join(to),
            _ => to,
        };
        if scan.skips(&to) {
            return None;
        }
    }
    let target = fs::metadata(path).ok()?;
    if !(target.is_file() && target.uid() == owner) {
        return None;
    }
    let real = fs::canonicalize(path).ok().and_then(|p| p.into_os_string().into_string().ok());
    Some(((target.dev(), target.ino()), real))
}

/// Note the file at `path` as the protected file `place`, by its own inode
/// and, for a link the scan follows, by its target's, and its target's path
/// ([`link_target`]).
fn note_file(ix: &mut impl Notes, path: &Path, place: &str, p: policy::Protected, scan: &mut Scan) {
    if scan.skips(path) {
        return;
    }
    let Ok(m) = fs::symlink_metadata(path) else {
        return;
    };
    ix.note(m.dev(), m.ino(), p, place);
    if let Some(((dev, ino), real)) = link_target(path, &m, scan) {
        ix.note(dev, ino, p, place);
        if let Some(real) = real {
            ix.note_target(real, Reached::Credential(p, place.to_owned()));
        }
    }
}

/// Note the file at `path` as the file that runs code later at `place`, by
/// its own inode when it is a regular file, and by its target's, and its
/// target's path, for a link the scan follows ([`link_target`]).
fn note_planted_file(ix: &mut impl Notes, path: &Path, place: &str, scan: &mut Scan) {
    if scan.skips(path) {
        return;
    }
    let Ok(m) = fs::symlink_metadata(path) else {
        return;
    };
    if m.is_file() {
        ix.note_planted(m.dev(), m.ino(), place);
    }
    if let Some(((dev, ino), real)) = link_target(path, &m, scan) {
        ix.note_planted(dev, ino, place);
        if let Some(real) = real {
            ix.note_target(real, Reached::Planted(place.to_owned()));
        }
    }
}

/// Under a cloned folder, note each file whose original, at the same place
/// under the source folder, is protected. Opening each folder takes one of
/// the scan's entries, as in [`scan_folder`].
fn note_clones(clone: &Path, original: &Path, ix: &mut impl Notes, scan: &mut Scan, depth: usize) {
    if depth > 8 || !scan.take() {
        return;
    }
    let Ok(entries) = fs::read_dir(clone) else {
        return;
    };
    for e in entries.flatten() {
        if !scan.take() {
            return;
        }
        let (path, was) = (e.path(), original.join(e.file_name()));
        let Ok(m) = fs::symlink_metadata(&path) else {
            continue;
        };
        if m.is_dir() {
            if !was.to_str().is_some_and(policy::store_history) && !scan.skips(&path) {
                note_clones(&path, &was, ix, scan, depth + 1);
            }
        } else if let Some(s) = was.to_str()
            && let Some(p) = known_by_inode(s)
        {
            ix.note(m.dev(), m.ino(), p, s);
        }
    }
}

/// Where a scan notes what it finds: the index itself, or a list
/// ([`Found`]) noted in the index later, from a scan run on another thread
/// that holds no lock while it reads the disk.
trait Notes {
    fn note(&mut self, dev: u64, ino: u64, p: policy::Protected, place: &str);
    fn note_planted(&mut self, dev: u64, ino: u64, place: &str);
    /// The file a dotfile link leads to, by its real path. The index
    /// keeps none; [`Targets`] does.
    fn note_target(&mut self, _target: String, _reached: Reached) {}
}

impl Notes for policy::Index {
    fn note(&mut self, dev: u64, ino: u64, p: policy::Protected, place: &str) {
        policy::Index::note(self, dev, ino, p, place);
    }

    fn note_planted(&mut self, dev: u64, ino: u64, place: &str) {
        policy::Index::note_planted(self, dev, ino, place);
    }
}

/// What a scan found, to note in the index.
#[derive(Debug, Default)]
struct Found {
    files: Vec<(u64, u64, policy::Protected, String)>,
    planted: Vec<(u64, u64, String)>,
    targets: Vec<(String, Reached)>,
}

impl Notes for Found {
    fn note(&mut self, dev: u64, ino: u64, p: policy::Protected, place: &str) {
        self.files.push((dev, ino, p, place.to_owned()));
    }

    fn note_planted(&mut self, dev: u64, ino: u64, place: &str) {
        self.planted.push((dev, ino, place.to_owned()));
    }

    fn note_target(&mut self, target: String, reached: Reached) {
        self.targets.push((target, reached));
    }
}

impl Found {
    /// Note what was found in `ix`, and the link targets in `targets`.
    fn apply(self, ix: &mut policy::Index, targets: &mut Targets) {
        for (dev, ino, p, place) in self.files {
            ix.note(dev, ino, p, &place);
        }
        for (dev, ino, place) in self.planted {
            ix.note_planted(dev, ino, &place);
        }
        targets.0.extend(self.targets);
    }
}

/// What a dotfile link the start-up scan followed protects at the file it
/// leads to.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Reached {
    /// A file that runs code later, at this place.
    Planted(String),
    /// A credential, at this place.
    Credential(policy::Protected, String),
}

/// The files dotfile links lead to, by their real paths, as the start-up
/// scan found them. Their inodes are in the index, so a write that
/// reaches one is judged as a write to what the link protects; by its path,
/// so is putting another file there, by a rename or exchange onto it, a
/// create or copy at it once it is gone, or removing it, which a session
/// could otherwise do to replace the profile or credential the link leads
/// to.
#[derive(Debug, Default)]
struct Targets(Vec<(String, Reached)>);

impl Targets {
    /// What the file at `path` is the target of, if it is one.
    fn at(&self, path: &str) -> Option<&Reached> {
        self.0.iter().find(|(t, _)| policy::same_path(t, path)).map(|(_, r)| r)
    }
}

/// What a link, rename, clone or exchange between `source` and `destination`
/// reaches of the files dotfile links lead to: one put in place at such a path,
/// by any of them; one taken from such a path, by a rename or exchange; and for
/// an exchange, which swaps two files' data, either file known by inode
/// (`planted_at`) as one that runs code later. A credential known by inode is
/// the index's, as for any other name.
fn targets_reached(
    targets: &Targets,
    planted_at: &dyn Fn((u64, u64)) -> Option<String>,
    event: EventKind,
    (source, source_id): (&str, (u64, u64)),
    (destination, destination_id): (&str, Option<(u64, u64)>),
) -> Vec<Reached> {
    let swaps = matches!(event, EventKind::AuthRename | EventKind::AuthExchangedata);
    let mut out: Vec<Reached> = targets.at(destination).into_iter().cloned().collect();
    if swaps {
        out.extend(targets.at(source).cloned());
    }
    if event == EventKind::AuthExchangedata {
        out.extend([Some(source_id), destination_id].into_iter().flatten().filter_map(planted_at).map(Reached::Planted));
    }
    out
}

/// What a move's record names its destination as: the protected path
/// its inode was first seen at (`by_inode`), or else, when it is the file a
/// dotfile link to a file that runs code later leads to, the link's own
/// place, so that the block names that file, not the move's source.
fn destination_known_as(targets: &Targets, destination: &str, by_inode: Option<String>) -> Option<String> {
    by_inode.or_else(|| match targets.at(destination) {
        Some(Reached::Planted(place)) => Some(place.clone()),
        _ => None,
    })
}

/// A session's change that reaches the file a dotfile link leads to
/// (`reached`), on top of `base`, which it never softens, judged as a write
/// to what the link protects: R-013 for a file that runs code later; for a
/// credential, its own rule, as its removal is (`policy::decide_remove`),
/// so only an agent's own login is left to the agent.
fn target_layer(
    layers: &Layers,
    base: policy::Decision,
    reached: &Reached,
    agent: Option<&AgentTag>,
    code: &policy::Code<'_>,
) -> (policy::Decision, bool) {
    match reached {
        Reached::Planted(place) => planting(layers, base, place, false, agent, code),
        Reached::Credential(p, _) => match policy::decide_remove(Some(*p), agent, code) {
            d if d.would == Verdict::Deny && base.would != Verdict::Deny => (
                policy::Decision { reason: "the file a credential's link leads to replaced or removed from an agent session", ..d },
                true,
            ),
            _ => (base, true),
        },
    }
}

/// One place the start-up scan looks at.
#[derive(Clone, Debug)]
struct Place {
    path: PathBuf,
    /// The home's owner, whose links the scan follows there
    /// ([`Scan::links_of`]); none in a temporary folder.
    owner: Option<u32>,
    what: PlaceKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlaceKind {
    /// Every protected file under a folder.
    Folder,
    /// The protected files directly in a folder: `~/.kube`, whose caches
    /// can hold thousands.
    Kube,
    /// The files that run code later at fixed places in a home
    /// ([`note_planted`]).
    Planted,
    /// One protected file.
    File,
    /// The sockets the SSH agents of the place's owner listen on, wherever
    /// they are ([`note_agent_listeners`]).
    Agents,
    /// Every protected file under an agent sockets' folder in a temporary
    /// folder, which a session may fill: as `Folder`, within the temporary
    /// folders' own share of the entries ([`Scan::temp_entries`]).
    Temp,
}

/// The folders in each home whose protected files the start-up scan notes:
/// the AWS, SSH and GitHub CLI folders, Copilot CLI's token folders, Kiro
/// CLI's and OpenClaw's own,
/// Safari's cookies, the Keychain's files, gcloud's older credentials,
/// minikube's profiles, and the desktop wallets' own small folders.
const HOME_FOLDERS: [&str; 22] = [
    ".aws",
    ".ssh",
    ".config/gh",
    ".copilot/mcp-oauth-config",
    ".copilot/mcp-secrets",
    "Library/Application Support/kiro-cli",
    "Library/Application Support/amazon-q",
    ".openclaw/credentials",
    ".openclaw/state",
    "Library/Cookies",
    "Library/Keychains",
    ".electrum/wallets",
    ".walletwasabi/client/Wallets",
    "Library/Application Support/Bitcoin/wallets",
    "Library/Application Support/Exodus/exodus.wallet",
    ".config/gcloud/legacy_credentials",
    ".minikube/profiles",
    ".sparrow",
    "Monero/wallets",
    ".lpass",
    ".local/share/lpass",
    ".config/gopass/age",
];

/// The credential files in each home the start-up scan notes: the
/// registries', the agents' login tokens, the cloud, cluster and container
/// tools', the password managers' tools', and the mail tools' settings, which
/// a dotfile manager may link in from elsewhere.
const HOME_FILES: [&str; 59] = [
    ".npmrc",
    ".git-credentials",
    ".config/git/credentials",
    ".netrc",
    ".pypirc",
    ".cargo/credentials.toml",
    ".cargo/credentials",
    ".gem/credentials",
    ".codex/auth.json",
    ".claude/.credentials.json",
    ".gemini/oauth_creds.json",
    ".gemini/gemini-credentials.json",
    ".gemini/mcp-oauth-tokens.json",
    ".gemini/a2a-oauth-tokens.json",
    ".copilot/config.json",
    ".copilot/providers.json",
    ".local/share/opencode/auth.json",
    ".local/share/opencode/mcp-auth.json",
    ".aider/oauth-keys.env",
    ".kiro/secrets.json",
    ".cline/data/secrets.json",
    ".cline/data/settings/providers.json",
    ".cline/data/settings/cline_mcp_settings.json",
    ".openclaw/secrets.json",
    ".openclaw/.env",
    ".config/github-copilot/hosts.json",
    ".config/github-copilot/apps.json",
    ".kube/config",
    ".minikube/client.key",
    ".minikube/ca.key",
    ".docker/config.json",
    ".docker/key.pem",
    ".docker/machine/certs/key.pem",
    ".docker/machine/certs/ca-key.pem",
    ".terraform.d/credentials.tfrc.json",
    ".config/gcloud/credentials.db",
    ".config/gcloud/access_tokens.db",
    ".config/gcloud/application_default_credentials.json",
    ".azure/msal_token_cache.json",
    ".azure/msal_token_cache.bin",
    ".azure/service_principal_entries.json",
    ".azure/service_principal_entries.bin",
    ".azure/accessTokens.json",
    "Library/Application Support/Bitcoin/wallet.dat",
    "Library/Application Support/Bitwarden CLI/data.json",
    ".passage/identities",
    ".msmtprc",
    ".config/msmtp/config",
    ".mbsyncrc",
    ".config/isyncrc",
    ".offlineimaprc",
    ".config/offlineimap/config",
    ".fetchmailrc",
    ".muttrc",
    ".mutt/muttrc",
    ".config/mutt/muttrc",
    ".neomuttrc",
    ".neomutt/neomuttrc",
    ".config/neomutt/neomuttrc",
];

/// Root's home, a home to the rules as each in `/Users` is.
const ROOT_HOME: &str = "/private/var/root";

/// The places the start-up scan looks at, in this order: first of all the
/// sockets each home's owner's SSH agents listen on, wherever they are
/// (R-007), listed from the process table on a share of the time of their
/// own ([`START_AGENTS_TIME`]); then the agent sockets' folders in launchd's
/// and OpenSSH's temporary folders ([`temp_places`]); then in every home,
/// root's among them, the credentials' folders and files ([`HOME_FOLDERS`],
/// [`HOME_FILES`]) and
/// the files that run code later at fixed places; and last the stores that
/// may be large ([`policy::LARGE_STORES`]). Listing them reads only
/// those three system folders, a bounded part of the two temporary ones,
/// and each home's owner. The agents come before anything a session can
/// fill, such as `/private/tmp`, so no folders it leaves there can use up
/// the scan's time or entries before the agents are listed.
fn home_places() -> Vec<Place> {
    let mut out = Vec::new();
    let homes: Vec<(PathBuf, Option<u32>)> = fs::read_dir("/Users")
        .into_iter()
        .flatten()
        .flatten()
        .map(|home| home.path())
        .chain([PathBuf::from(ROOT_HOME)])
        .map(|home| {
            let owner = fs::metadata(&home).ok().map(|m| m.uid());
            (home, owner)
        })
        .collect();
    let mut owners = HashSet::new();
    for (home, owner) in &homes {
        if let Some(uid) = owner.filter(|uid| owners.insert(*uid)) {
            out.push(Place { path: home.clone(), owner: Some(uid), what: PlaceKind::Agents });
        }
    }
    out.extend(temp_places(&["/private/var/run", "/private/tmp"]));
    let stores: Vec<Place> = homes
        .iter()
        .flat_map(|(home, owner)| policy::LARGE_STORES.iter().map(|f| Place { path: home.join(f), owner: *owner, what: PlaceKind::Folder }))
        .collect();
    for (home, owner) in homes {
        let at = |rel: &str, what| Place { path: home.join(rel), owner, what };
        out.extend(HOME_FOLDERS.iter().map(|f| at(f, PlaceKind::Folder)));
        out.push(at(".kube", PlaceKind::Kube));
        out.push(Place { path: home.clone(), owner, what: PlaceKind::Planted });
        out.extend(HOME_FILES.iter().map(|f| at(f, PlaceKind::File)));
    }
    out.extend(stores);
    out
}

/// The agent sockets' folders in the temporary folders `dirs`, launchd's
/// `com.apple.launchd.*` and OpenSSH's `ssh-*`: at most
/// [`START_TEMP_FOLDERS`] in each, from among its first
/// [`START_TEMP_ENTRIES`] entries. A session may make any number of
/// folders there, and the sockets in them are known by their paths anyway;
/// these are scanned only so that another name given to one before `guardd`
/// started is known too.
fn temp_places(dirs: &[&str]) -> Vec<Place> {
    let mut out = Vec::new();
    for tmp in dirs {
        let found = fs::read_dir(tmp)
            .into_iter()
            .flatten()
            .take(START_TEMP_ENTRIES)
            .flatten()
            .filter(|e| {
                let name = e.file_name();
                let name = name.to_string_lossy();
                name.starts_with("com.apple.launchd.") || name.starts_with("ssh-")
            })
            .take(START_TEMP_FOLDERS);
        out.extend(found.map(|e| Place { path: e.path(), owner: None, what: PlaceKind::Temp }));
    }
    out
}

/// Note what one place holds in `ix`. A place on a volume that is not
/// local is not looked at, and the scan is cut short. The SSH agents'
/// sockets are found from the process table, not the place's folder, within
/// the agents' own share of the time ([`Scan::agents_until`]) and of the
/// sockets noted, and one on a volume that is not local is passed over by
/// itself.
fn scan_place(place: &Place, ix: &mut Found, scan: &mut Scan) {
    scan.links_of = place.owner;
    if let (PlaceKind::Agents, Some(uid)) = (place.what, place.owner) {
        let stop = scan.stop_at.unwrap_or_else(|| Instant::now() + SCAN_TIME);
        let stop = scan.agents_until.map_or(stop, |until| until.min(stop));
        match listening(uid, std::process::id(), stop, Keep::Agents, &scan.elsewhere) {
            Some(found) => note_agent_listeners(&found, ix, scan),
            None => scan.cut_short = true,
        }
        return;
    }
    if scan.skips(&place.path) {
        return;
    }
    match place.what {
        PlaceKind::Folder => scan_folder(&place.path, ix, scan, 0),
        PlaceKind::Temp => {
            let (whole, share) = (scan.entries, scan.entries.min(scan.temp_entries));
            scan.entries = share;
            scan_folder(&place.path, ix, scan, 0);
            let used = share - scan.entries;
            scan.temp_entries -= used;
            scan.entries = whole - used;
        }
        PlaceKind::Kube => {
            for e in fs::read_dir(&place.path).into_iter().flatten().flatten() {
                if !scan.take() {
                    break;
                }
                let path = e.path();
                if let Some(s) = path.to_str()
                    && e.file_type().is_ok_and(|t| !t.is_dir())
                    && let Some(p) = policy::protected(s)
                {
                    note_file(ix, &path, s, p, scan);
                }
            }
        }
        PlaceKind::Planted => note_planted(&place.path, ix, scan),
        PlaceKind::File => {
            if let Some(s) = place.path.to_str()
                && let Some(p) = policy::protected(s)
            {
                note_file(ix, &place.path, s, p, scan);
            }
        }
        // A home with no owner known has no processes to list.
        PlaceKind::Agents => {}
    }
}

/// What the start-up scan found in its time.
#[derive(Debug, Default)]
struct Started {
    found: Vec<Found>,
    /// How many places it had to look at, once it had listed them.
    places: Option<usize>,
    /// It stopped at its entries, or at a volume that is not local.
    cut_short: bool,
    budget: Duration,
}

/// One step of the start-up scan, from its thread.
enum Progress {
    Places(usize),
    Done(Found),
    End { cut_short: bool },
}

/// The start-up scan of the places `places` lists, each scanned by `each`,
/// on a thread of its own, for at most `budget`. A read a stalled
/// volume holds holds only that thread, which is left to finish or block
/// alone; whatever it found of the places it finished in time is kept, and
/// the places it did not reach are counted. No place on a volume that is
/// not local (`elsewhere`) is looked at. The SSH agents' listing, which
/// comes first, has the first [`START_AGENTS_TIME`] of the budget to itself
/// at most.
fn start_scan(
    budget: Duration,
    elsewhere: Vec<String>,
    places: impl FnOnce() -> Vec<Place> + Send + 'static,
    each: fn(&Place, &mut Found, &mut Scan),
) -> Started {
    let begun = Instant::now();
    let deadline = begun + budget;
    let mut started = Started { budget, ..Started::default() };
    let scan_all = move |send: &mut dyn FnMut(Progress) -> bool| {
        let list = places();
        if !send(Progress::Places(list.len())) {
            return;
        }
        let agents_until = Some((begun + START_AGENTS_TIME).min(deadline));
        let mut scan = Scan { elsewhere, agents_until, ..Scan::new(START_SCAN_BUDGET, Some(deadline)) };
        for place in &list {
            let mut found = Found::default();
            each(place, &mut found, &mut scan);
            if Instant::now() >= deadline || !send(Progress::Done(found)) {
                return;
            }
        }
        send(Progress::End { cut_short: scan.cut_short });
    };
    let mut take = |p: Progress| match p {
        Progress::Places(n) => started.places = Some(n),
        Progress::Done(found) => started.found.push(found),
        Progress::End { cut_short } => started.cut_short = cut_short,
    };
    // Shared, so that the scan can still be run here if no thread can be
    // had for it.
    let job = Arc::new(Mutex::new(Some(scan_all)));
    let theirs = Arc::clone(&job);
    let (tx, rx) = mpsc::channel();
    let spawned = thread::Builder::new().name("guardd-start-scan".to_owned()).spawn(move || {
        let scan_all = lock(&theirs).take();
        if let Some(scan_all) = scan_all {
            scan_all(&mut |p| tx.send(p).is_ok());
        }
    });
    match spawned {
        Ok(_) => {
            while let Ok(p) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                take(p);
            }
            rx.try_iter().for_each(&mut take);
        }
        // With no thread to be had, scan here, stopping between entries.
        Err(_) => {
            let scan_all = lock(&job).take();
            if let Some(scan_all) = scan_all {
                scan_all(&mut |p| {
                    take(p);
                    true
                });
            }
        }
    }
    started
}

impl Started {
    /// Note what was found in `ix` and `targets`, and give the start-up
    /// line that says so.
    fn apply(self, ix: &mut policy::Index, targets: &mut Targets) -> String {
        let reached = self.found.len();
        for found in self.found {
            found.apply(ix, targets);
        }
        let (known, linked) = (ix.len(), targets.0.len());
        let mut line = format!(
            "guardd: {known} protected files and agent sockets known by inode at start, and {linked} files dotfile links lead to by path"
        );
        match self.places {
            Some(n) if reached < n => line.push_str(&format!(
                "; WARNING, {} of {n} places were not scanned within the {:?} budget, so the files there are known by their paths alone",
                n - reached,
                self.budget
            )),
            Some(_) => {}
            None => line.push_str(&format!(
                "; WARNING, the places to scan were not listed within the {:?} budget, so every file is known by its path alone",
                self.budget
            )),
        }
        if self.cut_short {
            line.push_str(&format!(
                "; the scan stopped at its limit of {START_SCAN_BUDGET} entries, at a volume that is not local, or before it had listed every SSH agent, so protected files it did not reach are known by inode only once opened, and an agent's socket it did not list at a path no rule names is not known"
            ));
        }
        line.push('.');
        line
    }
}

/// The start-up line on the volume table.
fn volumes_line(v: &volumes::Volumes, copies: &copies::Copies) -> String {
    match v.counts() {
        Some((local, elsewhere)) => format!(
            "guardd: {local} local volumes, {elsewhere} not local; no filesystem call is made on a session's path on one that is not. \
             Mounted copies of files: {}.",
            copies.count().unwrap_or(0)
        ),
        None => "guardd: WARNING, the mount table could not be read, so every volume is taken as local; only the helpers' deadlines \
                 bound a call on one that is not. Mounted copies of files are known as they are mounted and once the table can be read."
            .to_owned(),
    }
}

/// The files that run code later at fixed places in a home (R-013), with
/// every file in `~/Library/LaunchAgents`, which [`note_planted`] notes by
/// inode at start. Project-relative ones, such as git hooks and project
/// settings, may be in any folder and cannot be listed at start, so they
/// are known by their paths alone.
const PLANTED_AT_START: [&str; 44] = [
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".bash_login",
    ".bash_logout",
    ".zlogout",
    ".zshenv.zwc",
    ".zprofile.zwc",
    ".zshrc.zwc",
    ".zlogin.zwc",
    ".zlogout.zwc",
    ".config/fish/config.fish",
    ".ssh/authorized_keys",
    ".ssh/authorized_keys2",
    ".ssh/rc",
    ".gitconfig",
    ".config/git/config",
    ".ssh/config",
    ".cargo/config.toml",
    ".cargo/config",
    ".yarnrc.yml",
    ".yarnrc",
    ".vimrc",
    ".config/nvim/init.vim",
    ".config/nvim/init.lua",
    ".tmux.conf",
    ".config/tmux/tmux.conf",
    ".gnupg/gpg-agent.conf",
    "Library/Application Support/Code/User/tasks.json",
    "Library/Application Support/Code/User/settings.json",
    "Library/Application Support/Code/User/keybindings.json",
    "Library/Application Support/Cursor/User/tasks.json",
    "Library/Application Support/Cursor/User/settings.json",
    "Library/Application Support/Cursor/User/keybindings.json",
    ".lldbinit",
    ".gdbinit",
    ".irbrc",
    ".pryrc",
    ".Rprofile",
    ".psqlrc",
];

/// Note by inode the files that run code later in `home`, so that a write
/// reaching one under another name, such as a hard link made before
/// `guardd` started or by the developer, or the file a dotfile manager's
/// link leads to, is judged as a write to it. A file made after the start
/// is known by its path alone.
fn note_planted(home: &Path, ix: &mut impl Notes, scan: &mut Scan) {
    let agents = fs::read_dir(home.join("Library/LaunchAgents")).into_iter().flatten().flatten();
    let starts = policy::persist::in_every_home(policy::Platform::MacOs).map(|f| home.join(f));
    let found: Vec<std::path::PathBuf> =
        PLANTED_AT_START.iter().map(|f| home.join(f)).chain(starts).chain(agents.take_while(|_| scan.take()).map(|e| e.path())).collect();
    for path in found {
        if let Some(s) = path.to_str() {
            note_planted_file(ix, &path, s, scan);
        }
    }
}

/// When a file was made, as Endpoint Security reports it.
fn born(f: &File<'_>) -> SystemTime {
    let st = f.stat();
    let secs = u64::try_from(st.st_birthtime).unwrap_or(0);
    let nanos = u32::try_from(st.st_birthtime_nsec).unwrap_or(0).min(999_999_999);
    SystemTime::UNIX_EPOCH + Duration::new(secs, nanos)
}

/// A file's device and inode, as `std` reports them for the same file.
fn file_id(f: &File<'_>) -> (u64, u64) {
    let st = f.stat();
    (st.st_dev as u64, st.st_ino)
}

/// Whether Endpoint Security reports the file as a folder.
fn is_folder(f: &File<'_>) -> bool {
    f.stat().st_mode & libc::S_IFMT == libc::S_IFDIR
}

/// Whether Endpoint Security reports the file as a symbolic link.
fn is_symlink(f: &File<'_>) -> bool {
    f.stat().st_mode & libc::S_IFMT == libc::S_IFLNK
}

/// Whether Endpoint Security reports the file as a Unix-domain socket.
fn is_socket(f: &File<'_>) -> bool {
    f.stat().st_mode & libc::S_IFMT == libc::S_IFSOCK
}

/// The owner of the file, if Endpoint Security reports it as a socket.
fn socket_owner(f: &File<'_>) -> Option<u32> {
    is_socket(f).then(|| f.stat().st_uid)
}

fn join(dir: &File<'_>, name: &OsStr) -> String {
    format!("{}/{}", dir.path().to_string_lossy().trim_end_matches('/'), name.to_string_lossy())
}

/// What R-102 asks of a process that opens a disk for writing.
fn disk_writer(p: &Process<'_>) -> crate::input::DiskWriter {
    let token = model_token(&p.audit_token());
    crate::input::DiskWriter { process: token.key, root: token.users.euid == 0, writes_images: policy::settings::writes_images(&p.executable().path().to_string_lossy(), p.signing_id().to_str(), p.is_platform_binary()) }
}

/// The process's code identity for policy; the strings are its signing and
/// team IDs, read by the caller. Whether it is a script agent's own process,
/// and whether it was started with a `DYLD_` variable, are the tracker's to
/// say, and the caller sets them where a consumer or an agent's login is
/// decided: at an open, connect, link, rename, clone, exchange, unlink or
/// truncate.
fn code_of<'a>(p: &Process<'_>, signing_id: &'a str, team_id: &'a str) -> policy::Code<'a> {
    policy::Code {
        signing_id: (!signing_id.is_empty()).then_some(signing_id),
        team_id: (!team_id.is_empty()).then_some(team_id),
        platform: p.is_platform_binary(),
        cdhash: p.cdhash(),
        cs_flags: p.codesigning_flags(),
        agent_own: false,
        dyld_env: false,
        // A file's facts are the Linux daemon's; macOS names code by its
        // signature.
        file: None,
    }
}

/// Answer an AUTH message, unless the watchdog has. True if this answered
/// it, so the caller records the decision only then.
fn reply_auth(ctx: &Ctx, client: RawClient, msg: &Message, sent: Answer) -> bool {
    if !claim() {
        return false;
    }
    if let Err(e) = respond(client, msg, false, sent) {
        reply_failed(ctx, e, "a reply could not reach Endpoint Security");
    }
    true
}

/// Answer an AUTH_OPEN, unless the watchdog has. True if this answered it.
fn reply_open(ctx: &Ctx, client: RawClient, msg: &Message, sent: Answer) -> bool {
    if !claim() {
        return false;
    }
    if let Err(e) = respond(client, msg, true, sent) {
        reply_failed(ctx, e, "a reply could not reach Endpoint Security");
    }
    true
}

/// Send `sent` as the answer to `msg` on `client`: with `open`, a flags
/// answer, otherwise an allow or deny. Only for a message whose answer the
/// caller has claimed.
fn respond(client: RawClient, msg: &Message, open: bool, sent: Answer) -> Result<(), endpoint_sec::sys::RespondError> {
    // SAFETY: the client is live: `serve` deletes it only once its worker
    // and the watchdog have stopped (`stop_threads`), and its handler runs
    // only while it lives. `msg` is retained for the call. Endpoint Security
    // accepts the answer to a retained message from any thread, and the
    // claimed ticket makes this its only one.
    let r = unsafe {
        if open {
            endpoint_sec::sys::es_respond_flags_result(client.0.as_ptr(), raw_message(msg), open_flags(sent), record::CACHE)
        } else {
            endpoint_sec::sys::es_respond_auth_result(client.0.as_ptr(), raw_message(msg), auth_result(sent), record::CACHE)
        }
    };
    r.ok()
}

fn open_flags(sent: Answer) -> u32 {
    match sent {
        Answer::Allow => OPEN_ALLOW,
        Answer::Deny => OPEN_DENY,
    }
}

/// Count a failed reply. One Endpoint Security could not take at all means
/// it no longer answers the client, and `why` says so.
fn reply_failed(ctx: &Ctx, e: endpoint_sec::sys::RespondError, why: &str) {
    ctx.respond_errors.fetch_add(1, Ordering::Relaxed);
    if e == endpoint_sec::sys::RespondError::Internal {
        note_gone(ctx, why);
    }
}

/// Allow an AUTH message neither client has a handler for. Every event
/// subscribed has one (`subscriptions`, `tamper::EVENTS`), so this should
/// never run; it is here so that a missed deadline can never get a client
/// ended.
fn allow_unexpected(ctx: &Ctx, client: RawClient, msg: &Message) {
    if msg.action_type() != es_action_type_t::ES_ACTION_TYPE_AUTH {
        return;
    }
    if msg.event_type() == es_event_type_t::ES_EVENT_TYPE_AUTH_OPEN {
        reply_open(ctx, client, msg, Answer::Allow);
    } else {
        reply_auth(ctx, client, msg, Answer::Allow);
    }
}

/// The watchdog's answer to a message whose decision ran past its share of
/// the deadline, or waits behind one overdue: the fail-closed path's
/// (`answer_late`). One for each lane's thread.
struct LateAnswers<'a> {
    ctx: &'a Ctx,
    /// Whether to wait for the index and the multiplexers' sockets: not
    /// since a wait for them ran out, until they are had again.
    waits: AtomicBool,
}

impl<'a> LateAnswers<'a> {
    fn new(ctx: &'a Ctx) -> LateAnswers<'a> {
        LateAnswers { ctx, waits: AtomicBool::new(true) }
    }
}

/// How long before a message's deadline the watchdog stops waiting for the
/// index of protected files, and answers from paths alone.
const INDEX_MARGIN: Duration = Duration::from_millis(250);

/// The longest the watchdog waits for the index or the multiplexers'
/// sockets for one message. Their holders keep them for microseconds, a
/// folder scan for up to `SCAN_TIME`. A lane's thread answers one message
/// after another, so once a wait runs out, as when a scan or a stuck worker
/// holds them, it waits no more until they are had again: a long hold
/// delays the lane's answers by this much once, not once for each message.
const INDEX_WAIT: Duration = Duration::from_millis(100);

impl watchdog::Responder<Pending> for LateAnswers<'_> {
    fn answer(&self, p: &Pending) -> bool {
        let now = Instant::now();
        let until = match self.waits.load(Ordering::Relaxed) {
            true => p.msg.deadline().ok().and_then(|d| d.checked_sub(INDEX_MARGIN)).unwrap_or(now).min(now + INDEX_WAIT),
            false => now,
        };
        let current = p.lane == MAIN && self.ctx.order.current(p.seq);
        let (refused, had) = answer_late(self.ctx, p.lane, p.client, &p.msg, until, "the watchdog's reply could not reach Endpoint Security", current);
        self.waits.store(had, Ordering::Relaxed);
        refused
    }
}

/// Answer `msg`, whose answer the caller has claimed, on `client`, from the
/// fail-closed path: from paths, inodes and signatures alone, refused
/// whenever the decision could refuse it, whoever asked. It waits for the
/// index and the multiplexers' sockets no later than `until`; `gone` says
/// why, should Endpoint Security not take the answer; `current`, whether
/// lineage holds every message before it ([`MainOrder::current`]). Whether the
/// answer was a refusal, and whether what it waited for was had.
fn answer_late(ctx: &Ctx, lane: usize, client: RawClient, msg: &Message, until: Instant, gone: &str, current: bool) -> (bool, bool) {
    let (refused, had) = match lane {
        SELF_PROTECTION => tamper::late_refused(ctx, msg, until),
        _ => late_refused(ctx, msg, until, current),
    };
    let sent = if refused { Verdict::Deny } else { Verdict::Allow }.answer(ctx.mode);
    let open = msg.event_type() == es_event_type_t::ES_EVENT_TYPE_AUTH_OPEN;
    if let Err(e) = respond(client, msg, open, sent) {
        reply_failed(ctx, e, gone);
    }
    ctx.writer.counts().answered_late(refused);
    (sent == Answer::Deny, had)
}

/// Whether the main client's late message must be refused: as the late path
/// decides (`late_verdict`), with the index and the multiplexers' sockets
/// if they can be had by `until`; an exec as [`late_exec_refused`] judges
/// it, whoever runs it; nothing else. Also whether those could be had.
fn late_refused(ctx: &Ctx, msg: &Message, until: Instant, current: bool) -> (bool, bool) {
    // R-033 is judged as the worker would where lineage is current and sound,
    // and otherwise let through, counted.
    if reach::decides(msg.event_type()) {
        return reach::late(ctx, msg, until, current);
    }
    let mut ix = lock_until(&ctx.index, until);
    let places = lock_until(&ctx.layers.places, until);
    let had = Cell::new(ix.is_some() && places.is_some());
    let servers = |(dev, ino): (u64, u64)| match lock_until(&ctx.layers.servers, until) {
        Some(s) => s.maker(dev, ino).is_some(),
        None => {
            had.set(false);
            false
        }
    };
    // The accounts sessions ran as, or, not had in time, any account but
    // root taken as a person's, the strict answer.
    let person = |uid: u32| match lock_until(&ctx.layers.accounts, until) {
        Some(accounts) => person_account(uid, &accounts, console_uid()),
        None => {
            had.set(false);
            uid != 0
        }
    };
    let session = SessionAsk::new(|| {
        let known = requester_in_session(ctx, msg, until, current);
        if known.is_none() {
            had.set(false);
        }
        known.flatten()
    });
    let in_session = || session.in_session();
    let image = || lock_until(&ctx.layers.reached, until).is_some_and(|r| r.makes_image(&disk_writer(&msg.process())));
    if let Some((refused, _)) = late_verdict(ix.as_deref_mut(), &servers, (places.as_deref(), &person), &ctx.targets, msg, [&in_session, &|| session.shown_in_session(), &image]) {
        let refused = refused || bundles::late(ctx, msg, until, current);
        if !refused && session.outside.get() {
            ctx.timing.fast_let.fetch_add(1, Ordering::Relaxed);
        }
        return (refused, had.get());
    }
    drop(places);
    drop(ix);
    let refused = match msg.event() {
        Some(Event::AuthExec(e)) => {
            let t = e.target();
            let path = t.executable().path().to_string_lossy();
            let id = t.signing_id().to_string_lossy();
            let team = t.team_id().to_string_lossy();
            let script_file = e.script().map(|f| record::lossy(f.path()));
            let args = match script_file {
                None if lineage::is_interpreter(&path) => script_args(&e),
                _ => Vec::new(),
            };
            let cwd = e.cwd().map(|f| record::lossy(f.path()));
            let script_path = lineage::script_argument(&path, &args).and_then(|a| lineage::script_path(a, cwd.as_deref()));
            let script = script_file.as_deref().or(script_path.as_deref());
            let signed = ((!id.is_empty()).then_some(&*id), (!team.is_empty()).then_some(&*team));
            let platform = t.is_platform_binary();
            // R-042's facts of the program, read as the normal path reads
            // them: its mode and owner from the message's own stat, and the
            // user that asks.
            let st = t.executable().stat();
            let rooted = crate::elevate::Facts { path: &path, signing_id: signed.0, platform, mode: u32::from(st.st_mode), owner: st.st_uid, caller: msg.process().audit_token().euid() };
            // Read only for the programs judged by their arguments, as the
            // normal path reads them.
            let by_arguments = policy::outside::run(&path, signed.0, platform).is_some()
                || policy::mount::mounter(&path, signed.0, platform).is_some()
                || crate::accounts::tool(&path, signed.0, platform).is_some()
                || crate::prefs::runs_defaults(&path, signed.0, platform)
                || crate::deputy::runs_sysdiagnose(&path, signed.0, platform)
                || policy::bulk::home::given(&path, &record::read_args(e.args().take(2)).kept).is_some()
                || rooted.tool().is_some();
            let run_args = match by_arguments {
                true => record::read_args(e.args()),
                false => record::Args::default(),
            };
            let root = model_token(&msg.process().audit_token()).users.euid == 0;
            // R-042: held for whoever lineage does not show outside every
            // session, a remote login's told apart (`crate::elevate::refused_late`).
            let in_one = Cell::new(false);
            let asker = || match requester_asker(ctx, msg, until, current) {
                Some(a) => {
                    in_one.set(matches!(a, crate::elevate::Asker::Session(_)));
                    a
                }
                None => {
                    had.set(false);
                    crate::elevate::Asker::Unplaced
                }
            };
            let refused = late_exec_refused(&ctx.layers.agent_roots, &path, signed, platform, script, &run_args, cwd.as_deref(), root, &in_session)
                || crate::elevate::refused_late(ctx.layers.session_root, &ctx.footholds, &rooted, &run_args, &asker)
                // One saved password (R-020), refused only to a requester
                // shown to be in a script's session or one from outside.
                || (policy::outside::run(&path, signed.0, platform) == Some(policy::outside::Run::Security)
                    && crate::saved::refused_late(&run_args, &msg.process().executable().path().to_string_lossy(), &asker))
                // A package's install, which R-018 refuses to some sessions.
                || (policy::outside::run(&path, signed.0, platform) == Some(policy::outside::Run::Ask(policy::outside::Asker::Installer))
                    && matches!(asker(), crate::elevate::Asker::Session(tag) if policy::outside::decide_ask(policy::outside::Asker::Installer, &run_args.kept, run_args.whole, Some(&tag)).would == Verdict::Deny))
                // An rm of a home folder (R-014), refused only to a requester
                // shown to be in a session.
                || (policy::bulk::home::given(&path, &run_args.kept)
                    .is_some_and(|given| policy::bulk::home::targets(policy::Platform::MacOs, (given, run_args.whole), cwd.as_deref(), str::to_owned).next().is_some())
                    && session.shown_in_session())
                // A daemon Endpoint Security keeps unseen, refused only to a
                // requester shown to be in a session: launchd's own start of
                // one is never placed, and must never be refused.
                || (mutes::decide_exec(&path, Some(&late_anyone())).would == Verdict::Deny && session.shown_in_session());
            if !refused && session.outside.get() {
                ctx.timing.fast_let.fetch_add(1, Ordering::Relaxed);
            }
            if !refused && run_due(in_one.get(), ctx.log_level) {
                ctx.writer.counts().let_through_late();
            }
            refused
        }
        _ => false,
    };
    (refused, had.get())
}

/// Whether a run let through late was due a record: every program a session
/// runs is, but at the level `decisions`, which keeps only the run that starts
/// a session. The late path cannot tell that one, so there it is not counted.
/// `in_session` is only what the late path learned of the requester for its
/// answer.
fn run_due(in_session: bool, level: LogLevel) -> bool {
    in_session && level != LogLevel::Decisions
}

/// Whether the process that asked is in a session, from lineage if the
/// tracker can be had by `until`, None if it cannot; within, None where
/// that cannot be told ([`session_of`]).
fn requester_in_session(ctx: &Ctx, msg: &Message, until: Instant, current: bool) -> Option<Option<bool>> {
    let actor = msg.process();
    let token = model_token(&actor.audit_token());
    let parent = actor.parent_audit_token().map(|t| model_token(&t));
    let made = msg.mach_time().ok();
    let tracker = lock_until(&ctx.tracker, until)?;
    let sound = sound_for(current, made, &ctx.losses, tracker.seeded_at());
    Some(session_of(&tracker, token, parent, sound, Instant::now()))
}

/// Where the late path places the process that asked, by lineage if the tracker
/// can be had by `until`, None if it cannot: as [`requester_in_session`] does,
/// with the session it is in ([`asker_of`]).
fn requester_asker(ctx: &Ctx, msg: &Message, until: Instant, current: bool) -> Option<crate::elevate::Asker> {
    let actor = msg.process();
    let token = model_token(&actor.audit_token());
    let parent = actor.parent_audit_token().map(|t| model_token(&t));
    let made = msg.mach_time().ok();
    let tracker = lock_until(&ctx.tracker, until)?;
    let sound = sound_for(current, made, &ctx.losses, tracker.seeded_at());
    Some(asker_of(&tracker, token, parent, sound, Instant::now()))
}

/// Whether lineage can clear a requester it never recorded by its parent:
/// it is `current` for the message, made at `made`, the seed came before
/// the message, and no message has been lost since `guardd` started: after
/// a loss, a parent recorded in no session may be a lost fork's child's own
/// child, recorded so for good, which must not clear its children. A requester with such a record of its own is
/// still answered by it, which this does not guard.
fn sound_for(current: bool, made: Option<Instant>, losses: &Losses, seeded: Option<Instant>) -> bool {
    current && !losses.any() && made_after_seed(made, seeded)
}

/// Whether a message was made after the seed was given: before it, a record
/// the seed made of a process may be ahead of forks and execs still queued.
fn made_after_seed(made: Option<Instant>, seeded: Option<Instant>) -> bool {
    made.is_some_and(|m| seeded.is_some_and(|s| m > s))
}

/// [`requester_in_session`]'s answer from `tracker`: `token`'s own image, recorded in a session or outside one,
/// answers; one not recorded is in its parent's session, the parent as the
/// message names it, as the worker's `attribute` places it, and outside
/// only where that parent is recorded outside, is not launchd, and lineage
/// is `sound` ([`sound_for`]). Anything else is None, untold.
fn session_of(tracker: &Tracker, token: model::ProcessToken, parent: Option<model::ProcessToken>, sound: bool, now: Instant) -> Option<bool> {
    use crate::elevate::Asker;
    match asker_of(tracker, token, parent, sound, now) {
        Asker::Session(_) => Some(true),
        Asker::Outside => Some(false),
        Asker::Unplaced => None,
    }
}

/// [`session_of`]'s placement, with the session where it puts the requester in
/// one, which is the innermost.
fn asker_of(tracker: &Tracker, token: model::ProcessToken, parent: Option<model::ProcessToken>, sound: bool, now: Instant) -> crate::elevate::Asker {
    use crate::elevate::Asker;
    use lineage::Recent;
    match tracker.attribute_recent(token, None, now) {
        Recent::Session(tag) => return Asker::Session(tag),
        Recent::Outside => return Asker::Outside,
        Recent::Unknown | Recent::Doubt => {}
    }
    match parent.map(|p| (p, tracker.attribute_recent(p, None, now))) {
        Some((_, Recent::Session(tag))) => Asker::Session(tag),
        Some((p, Recent::Outside)) if sound && p.key.pid > 1 => Asker::Outside,
        _ => Asker::Unplaced,
    }
}

/// Whether a held exec is refused, whoever runs it, from what the message
/// itself says, with nothing looked up: launchctl or a shutdown (R-008,
/// which with every launchctl takes in R-017's job verbs); crontab, at,
/// dscl, sudo, security, hdiutil, diskutil, tmutil or mount (R-006, R-013,
/// R-017, R-020, R-021) in the forms of their arguments `run_args` (read
/// from `cwd`) a session's run of them is refused in, or where those were
/// not read whole,
/// by the same judgement as the normal path's
/// (`policy::outside::refused_late`, `policy::mount::refused_late`); any
/// osascript, whose refusal turns on the session; or a coding agent's root,
/// by the root rules matched against its executable, its signing identifier
/// and team, and its script (R-012). Without lineage the session is not
/// known, so these are refused to the developer too, as their launchctl
/// and their start of an agent are. `root` says the exec runs as root, for
/// dscl's reads of an account's record; `in_session`, asked only for a
/// `defaults` write refused late only to a session, is false only for a
/// requester shown to be outside every one ([`defaults_refused_late`]).
#[allow(clippy::too_many_arguments)]
fn late_exec_refused(
    roots: &[lineage::RootRule],
    path: &str,
    (signing_id, team_id): (Option<&str>, Option<&str>),
    platform: bool,
    script: Option<&str>,
    run_args: &record::Args,
    cwd: Option<&str>,
    root: bool,
    in_session: &dyn Fn() -> bool,
) -> bool {
    let (kept, whole) = (&run_args.kept, run_args.whole);
    if policy::tamper::program(path, signing_id, platform).is_some()
        || policy::outside::run(path, signing_id, platform).is_some_and(|r| policy::outside::refused_late(r, kept, whole))
        || policy::mount::mounter(path, signing_id, platform).is_some_and(|m| policy::mount::refused_late(m, kept, whole, cwd))
        || crate::accounts::tool(path, signing_id, platform).is_some_and(|t| crate::accounts::decide(t, kept, whole, root, Some(&late_anyone())).would == Verdict::Deny)
        || (crate::prefs::runs_defaults(path, signing_id, platform) && defaults_refused_late(kept, whole, cwd, in_session))
        // A diagnosis naming Guard, by name alone, since the late path does not
        // read guardd's pid.
        || (crate::deputy::runs_sysdiagnose(path, signing_id, platform)
            && crate::deputy::decide_sysdiagnose(kept, whole, 0, Some(&late_anyone())).would == Verdict::Deny)
    {
        return true;
    }
    let e = Exec {
        token: model::ProcessToken::default(),
        prior_token: None,
        parent_token: None,
        path,
        signing_id,
        team_id,
        npm_lifecycle_event: None,
        build_env: None,
        script,
        real_script: None,
        dyld_env: false,
        platform,
        file: None,
    };
    cli::starts_agent(roots, &e)
}

/// A session standing for whoever runs a held exec, which the late path
/// cannot tell.
fn late_anyone() -> model::AgentTag {
    model::AgentTag {
        kind: model::AgentKind::ClaudeCode,
        session: String::new(),
        root_token: model::ProcessToken::default(),
        outer: None,
    }
}

/// A session's run of an account tool `t`, judged with whether its process
/// runs as root, by its own token, for `dscl`'s reads of a whole record.
fn account_decision(t: crate::accounts::Tool, args: &record::Args, e: &Exec<'_>, tag: &model::AgentTag) -> policy::Decision {
    crate::accounts::decide(t, &args.kept, args.whole, e.token.users.euid == 0, Some(tag))
}

/// On the late path, which knows no session: whether a held run of `defaults`
/// would have the preferences daemon write one of Guard's files, a credential
/// or a file that runs code later, or a path it could not read or that the
/// preferences system resolves itself, or a preference that chooses what runs
/// later, by its domain or its file; refused then whoever runs it, as a held
/// write there is, but for the domains and files added since, let through to a
/// requester shown to be outside every session.
fn defaults_refused_late(kept: &[String], whole: bool, cwd: Option<&str>, in_session: &dyn Fn() -> bool) -> bool {
    match crate::prefs::writes(kept, whole) {
        crate::prefs::Writes::Nothing => false,
        crate::prefs::Writes::Reads(files) => files.iter().any(|f| crate::prefs::read_kept(f).is_some()) && in_session(),
        crate::prefs::Writes::Exports(files, to) => (crate::prefs::onto_the_dock(&to, cwd) || files.iter().any(|f| crate::prefs::read_kept(f).is_some())) && in_session(),
        crate::prefs::Writes::Machine(_) => false,
        // `-app`: Terminal's and iTerm2's whoever asks, as their named
        // domains are; any other to all but a requester shown outside every
        // session.
        crate::prefs::Writes::Unread(crate::prefs::Unread::App(domain)) => domain.is_some() || in_session(),
        crate::prefs::Writes::Unread(_) => true,
        crate::prefs::Writes::Domain(d) => crate::deputy::refused_late_whoever(d) || in_session(),
        crate::prefs::Writes::Dock => in_session(),
        crate::prefs::Writes::Files(files) => files.iter().any(|f| policy::tamper::is_guard(f) || policy::protected(f).is_some() || late_planted(f, in_session) || ((policy::bundles::of(f).is_some() || policy::bundles::elsewhere(f).is_some()) && in_session())),
    }
}

/// `m` locked, if no one holds it past `until`: the index of protected
/// files, or the multiplexers' sockets. Their holders keep them briefly, a
/// folder scan at most a second, but the watchdog must never wait on a
/// worker that is itself stuck. With `until` already past, one try.
fn lock_until<T>(m: &Mutex<T>, until: Instant) -> Option<MutexGuard<'_, T>> {
    loop {
        match m.try_lock() {
            Ok(g) => return Some(g),
            Err(std::sync::TryLockError::Poisoned(p)) => return Some(p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) if Instant::now() >= until => return None,
            Err(std::sync::TryLockError::WouldBlock) => thread::sleep(Duration::from_millis(1)),
        }
    }
}

fn log(ctx: &Ctx, msg: &Message, ts: String, seen: Seen, outcome: Outcome) {
    write(ctx, record::build(stamp_of(ctx, msg, ts), seen, outcome));
}

/// A record's stamp; `write` numbers it.
fn stamp(ctx: &Ctx, ts: String) -> Stamp<'_> {
    Stamp {
        run: &ctx.run,
        mode: ctx.mode,
        seq: 0,
        ts,
        mach_time: None,
    }
}

/// The stamp of a record of `msg`, with its Mach time at level `all`.
fn stamp_of<'a>(ctx: &'a Ctx, msg: &Message, ts: String) -> Stamp<'a> {
    Stamp { mach_time: record::mach_time_at(ctx.log_level, msg.raw_mach_time()), ..stamp(ctx, ts) }
}

/// Number `rec` and queue it for the decision log, if the log level keeps
/// it; otherwise count it. Only records written are numbered, and the
/// number is taken before the queue, so a record the queue drops still
/// leaves a gap that `corpus check-log` reports.
fn write(ctx: &Ctx, mut rec: model::Record) {
    if !ctx.log_level.keeps(&rec) {
        ctx.not_logged.fetch_add(1, Ordering::Relaxed);
        return;
    }
    rec.seq = ctx.seq.fetch_add(1, Ordering::Relaxed);
    if let Some(tag) = &rec.agent {
        lock(&ctx.seen).note(rec.seq, &tag.session);
    }
    ctx.writer.log(rec);
}

/// Record each pause and exception given, ended or run out since the last
/// call, with the time it was found.
fn record_guard_changes(ctx: &Ctx) {
    for (at, change) in guards::take(&ctx.guard_changes) {
        let token = i32::try_from(ctx.own_pid).ok().and_then(|p| AuditToken::from_pid(p).ok()).map(|t| model_token(&t)).unwrap_or_default();
        let path = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default();
        let guardd = model::ProcessInfo { pid: ctx.own_pid, token, path, signing_id: None, team_id: None, code: None };
        write(ctx, record::build_guard_change(stamp(ctx, model::rfc3339_utc(at)), guardd, change));
    }
}

/// Queue a line for stdout without blocking; drop it if the queue is full.
/// A line per event on standard output, unless running quietly as a daemon,
/// when the decision log alone holds them.
fn say(ctx: &Ctx, line: String) {
    if ctx.quiet {
        return;
    }
    if ctx.lines.try_send(line).is_err() {
        ctx.lines_dropped.fetch_add(1, Ordering::Relaxed);
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic in an earlier call poisons the mutex. Keep tracking rather
    // than stop answering.
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn spawn_printer() -> io::Result<(SyncSender<String>, JoinHandle<()>)> {
    let (tx, rx) = mpsc::sync_channel(LINE_QUEUE);
    let handle = thread::Builder::new()
        .name("guardd-stdout".into())
        .spawn(move || print_lines(rx))?;
    Ok((tx, handle))
}

fn print_lines(rx: Receiver<String>) {
    let stdout = io::stdout();
    for line in rx {
        // A closed stdout must not stop guardd; the decision log is the record.
        let _ = writeln!(stdout.lock(), "{line}");
    }
}

/// A process as the shared types name it, from its audit token through
/// libbsm's accessors: its key, the pid and pidversion, and its users, the
/// rest. Apple calls the raw layout opaque, so it is read through the
/// accessors rather than copied.
fn model_token(t: &endpoint_sec::AuditToken) -> model::ProcessToken {
    model::ProcessToken {
        key: model::ProcessKey { pid: t.pid() as u32, generation: t.pidversion() as u32 },
        users: model::Users { auid: t.auid(), euid: t.euid(), egid: t.egid(), ruid: t.ruid(), rgid: t.rgid(), asid: t.asid() as u32 },
    }
}

/// Who is on the other end of a control socket connection: its audit token,
/// from `LOCAL_PEERTOKEN`, read through the same accessors as Endpoint
/// Security's. The token names the exact process image, so the session
/// `guardd` finds for it is the one that process is in.
fn peer_token(s: &std::os::unix::net::UnixStream) -> Option<model::ProcessToken> {
    peer_audit_token(s).map(|t| model_token(&t))
}

/// The raw audit token of the process at the other end of `s`, which a mute
/// takes.
fn peer_audit_token(s: &std::os::unix::net::UnixStream) -> Option<AuditToken> {
    use std::os::fd::AsRawFd;
    type Raw = endpoint_sec::sys::audit_token_t;
    let mut raw = Raw::default();
    let mut len = std::mem::size_of::<Raw>() as libc::socklen_t;
    // SAFETY: `raw` is a writable audit_token_t and `len` holds its size, as
    // getsockopt(2) requires for LOCAL_PEERTOKEN.
    let r = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERTOKEN,
            (&mut raw as *mut Raw).cast(),
            &mut len,
        )
    };
    if r != 0 || len as usize != std::mem::size_of::<Raw>() {
        return None;
    }
    Some(AuditToken(raw))
}

/// Mute or unmute the process `token` names on `client`.
fn mute_on(client: RawClient, token: &AuditToken, mute: bool) -> bool {
    // SAFETY: the client is live while `Ctx::peer_mutes` holds it, which it
    // does until `serve` closes it before the clients are deleted, and the
    // token is a valid audit token borrowed for the call.
    let r = unsafe {
        if mute {
            endpoint_sec::sys::es_mute_process(client.0.as_ptr(), token.raw_token())
        } else {
            endpoint_sec::sys::es_unmute_process(client.0.as_ptr(), token.raw_token())
        }
    };
    r == endpoint_sec::sys::es_return_t::ES_RETURN_SUCCESS
}

/// What a shadow publishes when it takes over, which a daemon that was the
/// one that enforces from its start made before its clients subscribed: the
/// control socket's server, and the listeners of the SSH agent proxy's answer
/// socket and `guard-broker`'s, each served on a thread of the run's scope.
#[derive(Default)]
struct Late {
    /// Set when this daemon gives up being the one that enforces and tells,
    /// after which its control service sends `guard` to the socket.
    retired: Arc<AtomicBool>,
    /// Set when this daemon, a shadow, has published its sockets and taken
    /// the decision log.
    took_over: Arc<AtomicBool>,
    control: Mutex<Option<socket::Server>>,
    agent: std::sync::OnceLock<(std::os::unix::net::UnixListener, PathBuf, (u64, u64))>,
    broker: std::sync::OnceLock<(std::os::unix::net::UnixListener, (u64, u64))>,
}

impl Late {
    /// At the run's end: the server stopped, and each socket removed while it
    /// is still this run's, as the ones made at its start are.
    fn finish(&self) {
        if let Some(s) = lock(&self.control).take() {
            s.finish();
        }
        if let Some((_, path, id)) = self.agent.get()
            && fs::symlink_metadata(path).is_ok_and(|m| (m.dev(), m.ino()) == *id)
        {
            let _ = fs::remove_file(path);
        }
        if let Some((_, id)) = self.broker.get()
            && fs::symlink_metadata(control::broker::SOCKET).is_ok_and(|m| (m.dev(), m.ino()) == *id)
        {
            let _ = fs::remove_file(control::broker::SOCKET);
        }
    }
}

/// What the handover thread of a daemon in a slot has to work with.
struct Part<'a: 'scope, 'scope, 'env: 'scope> {
    ctx: &'a Ctx,
    config: &'a Config,
    slot: model::Slot,
    role: crate::shadow::Role,
    scope: &'scope thread::Scope<'scope, 'env>,
    late: &'a Late,
    shared: Option<&'a Arc<socket::Shared>>,
    /// What only the daemon that enforces and tells does.
    duties: &'a crate::duties::Duties,
}

impl<'a: 'scope, 'scope, 'env: 'scope> shadow::Hooks for Part<'a, 'scope, 'env> {
    fn now_ms(&self) -> u64 {
        static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        u64::try_from(START.get_or_init(Instant::now).elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn watermark(&self) -> u64 {
        self.ctx.seq.load(Ordering::Relaxed)
    }

    fn own_ready(&self) -> bool {
        self.ctx.progress.ready()
    }

    fn orders(&self) -> &shadow::Orders {
        &shadow::ORDERS
    }

    fn stopping(&self) -> bool {
        self.ctx.progress.stopping(&self.ctx.agent_stop)
    }

    /// The other slot's daemon muted by its audit token on each of this
    /// daemon's clients, as `tamper::quiet` mutes another asker.
    fn mute_peer(&self, conn: &std::os::unix::net::UnixStream) -> Result<(), String> {
        let raw = peer_audit_token(conn);
        shadow::mute_peer_with(
            self.ctx.own_pid,
            raw.map(|t| (model_token(&t), t)),
            &|pid| sockets::pid_token(pid),
            &self.ctx.peer_mutes,
            &|c, t| mute_on(c, t, true),
            &|c, t| mute_on(c, t, false),
        )
    }

    /// The active side stops being the one that writes the decision log, its
    /// decisions going beside it, and the one `guard` asks: its control
    /// service sends `guard` to the socket, which the shadow takes. It ends
    /// what only one daemon may do (the block history and its forwarder, the
    /// tripwire's holding of sessions, the canaries reconcile thread, the
    /// network service), and keeps enforcing and telling until the installer
    /// ends it.
    fn give_up(&self) {
        // First, so that the history is finished, and each session held let go
        // with none resumed, before the shadow is told it may take over.
        let ended = self.duties.running();
        self.duties.stop();
        model::stderr_line!("guardd: it no longer does what only one daemon does: {}.", ended.join(", "));
        self.late.retired.store(true, Ordering::Release);
        model::stderr_line!("guardd: its control service now sends guard to the control socket.");
        self.switch_log(&shadow::pending_log(&self.config.log, &self.ctx.run, self.slot), "it gave up being the one that enforces and tells");
    }

    /// The shadow becomes the one that enforces and tells: it publishes the
    /// sockets the active side serves, and writes the decision log.
    fn take_over(&self) {
        // Before any socket is bound, so that what `guard` is first asked finds
        // the history read and the sessions held again.
        self.duties.start();
        model::stderr_line!("guardd: it now does what only one daemon does: {}.", self.duties.running().join(", "));
        let until = Instant::now() + socket::SLOT_WAIT;
        let slot = self.config.socket_slot();
        let (ctx, late): (&'a Ctx, &'a Late) = (self.ctx, self.late);
        if let (Some(path), Some(shared)) = (&self.config.control_socket, self.shared) {
            match socket::listen_until(path, slot, socket::Reach::Anyone, until).and_then(|l| socket::spawn(l, path.clone(), Arc::clone(shared), peer_token)) {
                Ok(s) => {
                    model::stderr_line!("guardd: control socket {}", path.display());
                    *lock(&late.control) = Some(s);
                }
                Err(e) => model::stderr_line!("guardd: no control socket at {}: {e}", path.display()),
            }
        }
        if let Some(a) = &self.config.ssh_agent {
            match socket::listen_until(&a.socket, slot, socket::Reach::Anyone, until) {
                Ok((l, id)) => {
                    model::stderr_line!("guardd: SSH agent answer socket {}", a.socket.display());
                    if late.agent.set((l, a.socket.clone(), id)).is_ok()
                        && let Some((l, _, _)) = late.agent.get()
                        && let Err(e) = thread::Builder::new().name("guardd-agent".into()).spawn_scoped(self.scope, move || agent_serve(ctx, l))
                    {
                        model::stderr_line!("guardd: cannot start the SSH agent answer socket's thread: {e}; each proxy judges every connection as a session's");
                    }
                }
                Err(e) => model::stderr_line!("guardd: no SSH agent answer socket at {}: {e}; each proxy judges every connection as a session's", a.socket.display()),
            }
        }
        if self.config.broker {
            match socket::listen_until(Path::new(control::broker::SOCKET), slot, socket::Reach::Owner, until) {
                Ok((l, id)) => {
                    model::stderr_line!("guardd: broker answer socket {}", control::broker::SOCKET);
                    if late.broker.set((l, id)).is_ok()
                        && let Some((l, _)) = late.broker.get()
                        && let Err(e) = thread::Builder::new().name("guardd-broker".into()).spawn_scoped(self.scope, move || broker_serve(ctx, l))
                    {
                        model::stderr_line!("guardd: cannot start guard-broker's answer socket's thread: {e}; guard-broker has nothing to ask, so it refuses every request");
                    }
                }
                Err(e) => model::stderr_line!("guardd: no broker answer socket at {}: {e}; guard-broker has nothing to ask, so it refuses every request", control::broker::SOCKET),
            }
        }
        self.switch_log(&self.config.log, "it took over");
        late.took_over.store(true, Ordering::Release);
    }

    /// A line of the handover thread's, written so that a stderr that cannot
    /// be written ends no thread: `eprintln!` panics then.
    fn say(&self, line: &str) {
        let _ = writeln!(io::stderr(), "guardd: {line}");
    }
}

impl<'a: 'scope, 'scope, 'env: 'scope> Part<'a, 'scope, 'env> {
    /// The decision log's writer, changed to one on `to`; the one it was is
    /// finished, so that what it holds is written.
    fn switch_log(&self, to: &Path, why: &str) {
        match self.ctx.writer.switch(to, self.config.rotation) {
            Ok(old) => {
                match old {
                    Some(Ok(s)) => model::stderr_line!("guardd: decision log before this: {} written, {} dropped, {} lost to write errors.", s.written, s.dropped, s.failed),
                    Some(Err(e)) => model::stderr_line!("guardd: the decision log writer failed: {e}"),
                    None => {}
                }
                model::stderr_line!("guardd: decisions go to {} from now on: {why}.", to.display());
            }
            Err(e) => model::stderr_line!("guardd: cannot open {} for the decision log: {e}; records keep going where they were", to.display()),
        }
    }

    /// Whether the process at the other end of `conn` is the other slot's
    /// daemon: its audit token and live state read as for `guard-broker`'s
    /// asker, and judged against the program and the identity the installer
    /// recorded for the other slot.
    fn check(&self, conn: &std::os::unix::net::UnixStream) -> Result<(), handover::PeerRefusal> {
        let (Some(token), Some(socket_pid)) = (peer_token(conn), peer_pid(conn)) else {
            return Err(handover::PeerRefusal::WrongProcess);
        };
        let facts = BrokerFacts { tracker: &self.ctx.tracker, broker_cdhash: None };
        let expected = shadow::expected_peer(self.slot, i32::try_from(std::process::id()).unwrap_or(-1), &control::slot::recorded_cdhash);
        handover::peer::check(&shadow::peer_facts(token, socket_pid, &facts), &expected)
    }
}

/// The pid of the process at the other end of a connection, as the socket
/// names it.
fn peer_pid(s: &std::os::unix::net::UnixStream) -> Option<i32> {
    use std::os::fd::AsRawFd;
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: `pid` is a writable pid_t and `len` holds its size, as
    // getsockopt(2) requires for LOCAL_PEERPID.
    let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_LOCAL, libc::LOCAL_PEERPID, (&mut pid as *mut libc::pid_t).cast(), &mut len) };
    (r == 0 && len as usize == std::mem::size_of::<libc::pid_t>()).then_some(pid)
}

/// The handover thread of a daemon in a slot. The shadow looks for the active
/// slot's handover socket and hands over through it; the one that enforces,
/// or a shadow once it has taken over, serves that socket for the next. Each
/// ends when the daemon stops.
fn handover_run(part: &Part<'_, '_, '_>) {
    let run = handover::Run::new(&format!("{}.{}", part.ctx.run, part.slot)).or_else(|| handover::Run::new(&format!("pid{}", std::process::id()))).expect("a plain name");
    let check = |conn: &std::os::unix::net::UnixStream| part.check(conn);
    // Not before the clients are subscribed and the tracker is seeded, which
    // the thread waits for: until then this daemon knows no process, so it
    // could not tell the other slot's daemon from any other, and does not yet
    // enforce as the one it replaces does.
    shadow::handover_thread(
        part,
        part.role,
        &part.ctx.agent_stop,
        &|| {
            let end = shadow::connect_shadow(Path::new(control::paths::HANDOVER_SOCKET), &|| handover::Machine::shadow(part.slot, run.clone()), part, &check, &part.ctx.agent_stop);
            model::stderr_line!("guardd: the handover of this shadow ended: {end:?}");
        },
        &|| shadow::serves(part.role, part.slot, control::slot::active(), part.late.took_over.load(Ordering::Acquire)),
        &|| {
            let until = Instant::now() + socket::SLOT_WAIT;
            match socket::listen_until(Path::new(control::paths::HANDOVER_SOCKET), part.config.socket_slot(), socket::Reach::Owner, until) {
                Ok((listener, id)) => {
                    let mut machine = handover::Machine::active(part.slot, run.clone());
                    shadow::serve_active(&listener, &mut machine, part, &check, &part.ctx.agent_stop);
                    drop(listener);
                    shadow::remove_if_ours(Path::new(control::paths::HANDOVER_SOCKET), id);
                }
                Err(e) => model::stderr_line!("guardd: no handover socket at {}: {e}; no shadow can hand over to this daemon", control::paths::HANDOVER_SOCKET),
            }
        },
    );
}

/// Serve the SSH agent proxy's answer socket until `ctx.agent_stop`.
fn agent_serve(ctx: &Ctx, l: &std::os::unix::net::UnixListener) {
    let facts = AgentFacts { tracker: &ctx.tracker };
    let record = |r: crate::agent_answer::Report| agent_refusal(ctx, r);
    let told = |t: crate::agent_answer::SignedIn| agent_signin(ctx, t);
    let said = |line: &str| model::stderr_line!("guardd: {line}");
    let now = || SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let recording = crate::agent_answer::Recording { hosts: &ctx.agent_hosts, now: &now, told: &told, said: &said };
    let a = crate::agent_answer::Answerer { proxies: &ctx.agent_proxies, asked: &ctx.agent_asked, mode: ctx.mode, record: &record, signin: Some(&recording) };
    crate::agent_answer::server::run(l, &a, &facts, &ctx.agent_stop);
}

/// A sign-in Guard's SSH agent proxy reported, told under R-039
/// ([`agent_signin_record`]): offered to the feed and written, never charged
/// to the tripwire, which counts refusals and told destinations, and never a
/// refusal.
fn agent_signin(ctx: &Ctx, t: crate::agent_answer::SignedIn) {
    let (line, rec) = agent_signin_record(stamp(ctx, model::rfc3339_utc(SystemTime::now())), t);
    say(ctx, line);
    lock(&ctx.feed).offer(&rec, None);
    write(ctx, rec);
}

/// A sign-in as the decision log keeps it: a connect by the session's
/// process, let through, to the host key it signed in to, named by its
/// fingerprint, whose arguments say what the record is of and, where one is
/// known, what `ssh` was asked to reach, so that the block, the notifier,
/// `guard log` and the agent's hook tell it as every other told record; and
/// the line for the daemon's own output.
fn agent_signin_record(stamp: Stamp<'_>, t: crate::agent_answer::SignedIn) -> (String, model::Record) {
    let (words, args, target) = match &t.what {
        crate::agent_answer::Said::Tell(tell) => (tell.words(), tell.args(), tell.target()),
        crate::agent_answer::Said::Summary(s) => (s.words(), s.args(), s.target().to_owned()),
    };
    let line = format!("{} {words}", t.info.pid);
    let seen = SeenConnect { msg_version: 0, actor: t.info, path: target, alias_of: None, parent_token: None, responsible_token: None };
    let outcome = Outcome { agent: Some(t.tag), would: Verdict::Log, sent: Verdict::Log.answer(stamp.mode), rule: Some(policy::hosts::RULE), guard: None, latency_us: 0 };
    let mut rec = record::build_connect(stamp, seen, outcome);
    rec.args = args;
    (line, rec)
}

/// What the answer socket reads of processes and files: the kernel's, and
/// lineage's, each lock held only for its own read.
struct AgentFacts<'a> {
    tracker: &'a Mutex<Tracker>,
}

impl crate::agent_answer::Facts for AgentFacts<'_> {
    fn not_proxy(&self, asker: model::ProcessToken) -> Option<String> {
        if asker.users.euid == 0 {
            return Some("it runs as root".into());
        }
        let Some(h) = sockets::holder(asker.key.pid as i32) else {
            return Some("it could not be read".into());
        };
        if h.token.key != asker.key {
            return Some("it has ended or runs another program".into());
        }
        // The data volume's own name for Guard's folder is taken too.
        let path = h.path.strip_prefix("/System/Volumes/Data").unwrap_or(&h.path);
        if path != crate::agent_answer::PROXY {
            return Some(format!("it runs {}", h.path));
        }
        if !h.valid() {
            return Some("its signature is not valid".into());
        }
        let tracker = lock(self.tracker);
        if !tracker.recorded(asker.key) {
            return Some("guardd has not seen how it started".into());
        }
        if tracker.attribute(asker, None).is_some() {
            return Some("it is in a session".into());
        }
        if tracker.started_with_dyld(asker.key) {
            return Some("it was started with a variable that loads other code".into());
        }
        None
    }

    fn alive(&self, token: model::ProcessToken) -> bool {
        sockets::pid_token(token.key.pid as i32).is_some_and(|now| now.key == token.key && now.users.euid == token.users.euid)
    }

    fn holds(&self, pid: u32, handle: u64) -> Option<bool> {
        sockets::holds(pid as i32, handle)
    }

    fn standing(&self, token: model::ProcessToken) -> Option<Option<AgentTag>> {
        let tracker = lock(self.tracker);
        tracker.recorded(token.key).then(|| tracker.attribute(token, None))
    }

    fn info(&self, token: model::ProcessToken) -> ProcessInfo {
        let h = sockets::holder(token.key.pid as i32).filter(|h| h.token.key == token.key);
        ProcessInfo {
            pid: token.key.pid,
            token,
            path: h.as_ref().map(|h| h.path.clone()).unwrap_or_default(),
            signing_id: h.as_ref().and_then(|h| h.signing_id.clone()),
            team_id: h.as_ref().and_then(|h| h.team_id.clone()),
            code: None,
        }
    }

    fn socket(&self, path: &str) -> Option<(u64, u64, u32)> {
        use std::os::unix::fs::FileTypeExt;
        let m = fs::symlink_metadata(path).ok()?;
        m.file_type().is_socket().then(|| (m.dev(), m.ino(), m.uid()))
    }

    fn listens(&self, pid: u32, path: &str) -> Option<bool> {
        sockets::listens_at(pid as i32, path)
    }

    fn resolve(&self, path: &str) -> Option<(u64, u64)> {
        use std::os::unix::fs::FileTypeExt;
        let m = fs::metadata(path).ok()?;
        m.file_type().is_socket().then(|| (m.dev(), m.ino()))
    }

    fn hint(&self, token: model::ProcessToken) -> Option<String> {
        let h = sockets::holder(token.key.pid as i32).filter(|h| h.token.key == token.key)?;
        policy::hosts::ssh_target(&h.args).map(str::to_owned)
    }
}

/// A refusal Guard's SSH agent proxy reported, recorded under R-007 as a
/// refused connect to the proxy's socket by the session's process, with
/// what it was refused as the record's one argument, so that the block,
/// the notifier, `guard log` and the agent's hook tell it as every other.
fn agent_refusal(ctx: &Ctx, r: crate::agent_answer::Report) {
    let ts = model::rfc3339_utc(SystemTime::now());
    let pid = r.info.pid;
    let path = r.info.path.clone();
    let sent = Verdict::Deny.answer(ctx.mode);
    say(ctx, record::connect_line(pid, &path, Some(&r.tag), sent, Some(policy::AGENT_SOCKET.rule), &r.socket));
    let seen = SeenConnect { msg_version: 0, actor: r.info, path: r.socket, alias_of: None, parent_token: None, responsible_token: None };
    let outcome = Outcome { agent: Some(r.tag), would: Verdict::Deny, sent, rule: Some(policy::AGENT_SOCKET.rule), guard: None, latency_us: 0 };
    let mut rec = record::build_connect(stamp(ctx, ts), seen, outcome);
    rec.args = vec![r.what.name().to_owned()];
    trip(ctx, &mut rec, true);
    lock(&ctx.feed).offer(&rec, None);
    write(ctx, rec);
}

/// Serve `guard-broker`'s own answer socket until `ctx.broker_stop`.
fn broker_serve(ctx: &Ctx, l: &std::os::unix::net::UnixListener) {
    let facts = BrokerFacts { tracker: &ctx.tracker, broker_cdhash: ctx.broker_cdhash };
    let asked = Mutex::new(crate::broker_answer::Asked::default());
    let record = |r: crate::broker_answer::Report| broker_refusal(ctx, r);
    let a = crate::broker_answer::Answerer { asked: &asked, record: &record };
    crate::broker_answer::server::run(l, &a, &facts, &ctx.broker_stop);
}

/// A refusal `guard-broker` reported, recorded under R-031 as the SSH
/// agent proxy's are under R-007: told, charged to the tripwire, offered
/// to the feed and written.
fn broker_refusal(ctx: &Ctx, r: crate::broker_answer::Report) {
    let mut rec = broker_refusal_record(stamp(ctx, model::rfc3339_utc(SystemTime::now())), r);
    say(ctx, record::connect_line(rec.actor.pid, &rec.actor.path, rec.agent.as_ref(), rec.sent, Some(policy::broker::RULE), broker_wire::socket::SOCKET));
    trip(ctx, &mut rec, true);
    lock(&ctx.feed).offer(&rec, None);
    write(ctx, rec);
}

/// A refused connect to the helper's socket by the helper, in its
/// session, with the refusal's name as the record's one argument.
fn broker_refusal_record(stamp: Stamp<'_>, r: crate::broker_answer::Report) -> model::Record {
    let sent = Verdict::Deny.answer(stamp.mode);
    let seen = SeenConnect { msg_version: 0, actor: r.info, path: broker_wire::socket::SOCKET.to_owned(), alias_of: None, parent_token: None, responsible_token: None };
    let outcome = Outcome { agent: Some(r.tag), would: Verdict::Deny, sent, rule: Some(policy::broker::RULE), guard: None, latency_us: 0 };
    let mut rec = record::build_connect(stamp, seen, outcome);
    rec.args = vec![r.reason.name().to_owned()];
    rec
}

/// What `guard-broker`'s answer socket reads of a token's session and
/// code identity, each live, right now: lineage's tracker for the
/// session, the kernel's own live state, through `sockets::holder`, for
/// the rest, the same source `AgentFacts` already reads its own asker and
/// peers from, never anything lineage retains (`crate::broker_answer`'s
/// own doc comment explains why); and `guardd`'s own configured expected
/// cdhash, read once at start-up (`cli::Config::broker_cdhash`).
struct BrokerFacts<'a> {
    tracker: &'a Mutex<Tracker>,
    broker_cdhash: Option<[u8; 20]>,
}

impl crate::broker_answer::Facts for BrokerFacts<'_> {
    /// Mirrors `AgentFacts::alive` exactly: the pid's live token must
    /// match both the key and the effective user id asked about, since
    /// `token` may hold a `Users` read earlier than this call, not only
    /// a key that pid reuse could make stale.
    fn alive(&self, token: model::ProcessToken) -> bool {
        sockets::pid_token(token.key.pid as i32).is_some_and(|now| now.key == token.key && now.users.euid == token.users.euid)
    }

    fn session(&self, token: model::ProcessToken) -> control::broker::Membership {
        use control::broker::Membership;
        let tracker = lock(self.tracker);
        if !tracker.recorded(token.key) {
            return Membership::Unknown;
        }
        tracker.attribute(token, None).map_or(Membership::Outside, Membership::In)
    }

    /// Read from `sockets::holder` alone, honestly reporting whichever key
    /// the kernel actually read for (`CodeFacts::read_for`): `not_broker`
    /// and `decide_identity` already re-check this against the token
    /// actually asked about, so this method must not pre-judge that
    /// match itself, only report it truthfully.
    fn code(&self, token: model::ProcessToken) -> Option<crate::broker_answer::CodeFacts> {
        let h = sockets::holder(token.key.pid as i32)?;
        let (platform, cs_flags, read_for) = (h.platform(), h.cs_flags.unwrap_or(0), h.token.key);
        Some(crate::broker_answer::CodeFacts { path: h.path, signing_id: h.signing_id, team_id: h.team_id, platform, cdhash: h.cdhash, cs_flags, read_for })
    }

    /// Read live, right now, never from `token.users.euid`'s own cached field:
    /// `guard-broker` is a root launchd daemon, so its asker is held to this
    /// read afresh, not to whatever its connection's own token carried when it
    /// first arrived. The key is re-checked too, the same defence `alive`,
    /// above, already holds a pid-based read to.
    fn euid(&self, token: model::ProcessToken) -> Option<u32> {
        sockets::pid_token(token.key.pid as i32).filter(|now| now.key == token.key).map(|now| now.users.euid)
    }

    /// Read alongside `euid`: a root launchd daemon's real user id is root's
    /// too.
    fn ruid(&self, token: model::ProcessToken) -> Option<u32> {
        sockets::pid_token(token.key.pid as i32).filter(|now| now.key == token.key).map(|now| now.users.ruid)
    }

    fn started_with_dyld(&self, key: model::ProcessKey) -> bool {
        lock(self.tracker).started_with_dyld(key)
    }

    /// `guardd`'s own configured cdhash (`cli::Config::broker_cdhash`),
    /// which `guard-setup.sh install --broker` reads from the `guard-broker`
    /// it places, or `--broker-cdhash HEX` gives for a test. Absent,
    /// this falls back to the all-zero placeholder, which `not_broker`'s
    /// own `cdhash == [0; 20]` check already refuses outright before it is even
    /// compared here, so an unconfigured install refuses every real asker,
    /// rather than risk a reused default happening to match.
    fn expected_cdhash(&self) -> [u8; 20] {
        self.broker_cdhash.unwrap_or([0; 20])
    }
}

/// A session's flow charged, with its record, handed to be told.
type NetTelling = (crate::net_tell::Told, model::Record);

/// Where a session's flow is told: the feed, the decision log and the
/// line, kept apart from `Ctx` so the real path can be driven in a test.
struct NetSinks<'a> {
    feed: &'a Mutex<Feed>,
    write: &'a dyn Fn(model::Record),
    say: &'a dyn Fn(String),
}

/// Tell each of a session's flows the network service hands over (R-023)
/// until `stop`, or until no service is left to hand any.
fn net_tell_serve(stop: &AtomicBool, told: &std::sync::mpsc::Receiver<NetTelling>, sinks: &NetSinks<'_>, mut offered: crate::net_tell::Offered) {
    while !stop.load(Ordering::Relaxed) {
        match told.recv_timeout(Duration::from_millis(200)) {
            Ok((t, rec)) => tell_net(sinks, &t, rec, &mut offered),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// A session's refused, told or guarded flow, already charged to the
/// tripwire ([`net_charge`]), told as every other rule's decision is: a
/// block of the feed, so the notifier, History, `guard log` and the agent's
/// hook explain it, a line, and its record in the decision log. A refusal
/// reaches the feed every time, as a file's does; a told or guarded flow
/// once for its session, destination and guard, or less often
/// (`policy::often`); an amount as often as it is told.
fn tell_net(sinks: &NetSinks<'_>, t: &crate::net_tell::Told, rec: model::Record, offered: &mut crate::net_tell::Offered) {
    let line = match t.amount {
        Some(a) => record::decision_line(policy::net::SENT, rec.actor.pid, &rec.actor.path, Some(&t.tag), rec.sent, Some(policy::net::RULE), &format!("{}: {}", t.target(), a.words())),
        None => record::connect_line(rec.actor.pid, &rec.actor.path, Some(&t.tag), rec.sent, Some(policy::net::RULE), &t.target()),
    };
    (sinks.say)(line);
    if offered.first(t) {
        lock(sinks.feed).offer(&rec, None);
    }
    (sinks.write)(rec);
}

/// What the network service charges a session's flow to: the probing
/// tripwire, and lineage for the sessions around it.
struct NetTrip<'a> {
    trips: &'a Mutex<control::tripwire::Trips>,
    tracker: &'a Mutex<Tracker>,
    held: &'a crate::tripwire::HeldProcs,
    run: &'a str,
}

/// A session's flow made a record under R-023 (`net_tell::record`) and
/// charged to the probing tripwire, on the answering path itself, so that
/// no charge ever depends on the telling queue's room: a refusal as one, by its
/// destination's host and port, whether the pause told it instead; a told
/// destination among the session's told ones.
fn net_charge(trip: &NetTrip<'_>, mode: Mode, t: &crate::net_tell::Told, answered: control::network::Verdict) -> model::Record {
    let stamp = record::Stamp { run: trip.run, mode, seq: 0, ts: model::rfc3339_utc(SystemTime::now()), mach_time: None };
    let mut rec = crate::net_tell::record(stamp, net_actor(t.actor), t, answered);
    let key = t.key();
    if t.counts_as_refusal() {
        rec.tripwire = crate::tripwire::charge_as(trip.trips, trip.tracker, trip.held, &rec, &key, true, true);
    } else if t.told_destination() {
        crate::tripwire::told(trip.trips, trip.tracker, &t.tag, &key);
    }
    rec
}

/// The process a flow's token names, with its path and code identity, as
/// `Facts::info` reads one: only while its pid still names that process.
fn net_actor(token: model::ProcessToken) -> ProcessInfo {
    let h = sockets::holder(token.key.pid as i32).filter(|h| h.token.key == token.key);
    ProcessInfo {
        pid: token.key.pid,
        token,
        path: h.as_ref().map(|h| h.path.clone()).unwrap_or_default(),
        signing_id: h.as_ref().and_then(|h| h.signing_id.clone()),
        team_id: h.as_ref().and_then(|h| h.team_id.clone()),
        code: None,
    }
}

/// The probing tripwire's charge of a session's record about to be told
/// (`crate::tripwire`): a refusal, `refused` as its decision was before any
/// foothold switch let it through, counted, and a record of a rule that
/// trips at once; any trip it makes written with it. A native decoy's own
/// touch offers a block of its own; every caller here is one of those or
/// an ordinary refusal, so `own_block` is always true.
fn trip(ctx: &Ctx, rec: &mut model::Record, refused: bool) {
    rec.tripwire = crate::tripwire::charge(&ctx.tripwire, &ctx.tracker, &ctx.held_procs, rec, refused, true);
}

/// [`trip`] for a native decoy's own use (the exec check): trips at once
/// exactly as a native decoy's own touch does, so `guard tripwire` and a pause
/// or stop under those settings see it, but offers no block of its own
/// (`own_block` false), since an otherwise-ordinary exec reaching this point at
/// all, not what its own block would say, is the one thing a real credential's
/// identical exec never does (without this charge a native use would never trip
/// the tripwire where a touch of the same decoy does).
fn trip_use(ctx: &Ctx, rec: &mut model::Record) {
    rec.tripwire = crate::tripwire::charge(&ctx.tripwire, &ctx.tracker, &ctx.held_procs, rec, false, false);
}

/// The control service over XPC, beside the socket: the same answers, on
/// the channel a system extension will have. Enforcement does not depend on
/// it, so guardd runs on without it and says so.
fn start_service(name: &str, shared: Arc<socket::Shared>, retired: Arc<AtomicBool>) -> Option<xpc::Listener> {
    let handler = socket::service_handler(shared, retired, service_token);
    let label = name.to_owned();
    let on_error: Arc<xpc::OnError> = Arc::new(move |e: String| model::stderr_line!("guardd: control service {label}: {e}"));
    // The socket's own bounds: its longest request, and its clients at once.
    let limits = xpc::Limits {
        request: control::protocol::MAX_REQUEST,
        peers: socket::MAX_CLIENTS,
    };
    match xpc::Listener::mach_service(name, limits, None, handler, on_error) {
        Ok(l) => {
            model::stderr_line!("guardd: control service {name}");
            Some(l)
        }
        Err(e) => {
            model::stderr_line!("guardd: no control service {name}: {e}");
            None
        }
    }
}

/// A wire token, decoded word for word as libbsm's own accessors read an
/// audit token: `model::ProcessToken::from_fields` already carries this
/// order, proved against the real `audit_token_to_pid` and
/// `audit_token_to_pidversion` functions Endpoint Security's own typed
/// token calls through (`tokens_convert_in_libbsm_order`, below). Apple's
/// SDK headers keep that order out of sight on purpose: `usr/include/bsm/
/// libbsm.h` documents the accessors alone, never the eight words'
/// layout, and `usr/include/mach/message.h` calls the token's own
/// representation subject to change, which is why no offset is written
/// fresh here (`libbsm.h`). The ask's two tokens are the same opaque `audit_token_t`
/// XPC hands any caller, so this is the one decode both read.
fn ask_token(words: control::network::AuditToken) -> model::ProcessToken {
    model::ProcessToken::from_fields(words)
}

/// Whose a flow is, as its ask's two tokens name it.
#[derive(Debug, PartialEq)]
enum FlowOwner {
    /// The profile the flow is judged by, and the session and process its
    /// record names: the token's whose own profile that is, the process
    /// token's where both are.
    Session(policy::net::Profile, AgentTag, model::ProcessToken),
    Outside,
    /// A token may name a departed session image lineage forgot for room
    /// (`lineage::Recent::Doubt`): dropped, never guessed outside.
    Doubt,
}

/// Whose a flow is, from whichever of its two tokens names a session
/// (`sourceAppAuditToken`; `sourceProcessAuditToken`): where only one does,
/// that one's; where both do, and they name different sessions, the
/// stricter of the two (`Profile::stricter`), never simply the
/// application's own because it was read first. A looser outer session's
/// token must never let through what a stricter inner one's own would
/// refuse, as an install script nested inside an agent's own session
/// would be read if the agent's token happened to win by nothing more
/// than the order the two were checked in. Either token in doubt makes the
/// flow's owner doubt too, for the same reason.
///
/// Each token is looked up by [`token_owner`].
fn ask_profile(net: &Net<'_>, ask: &control::network::Ask, arrived: Instant) -> FlowOwner {
    let catch_until = Instant::now() + net.catch_up;
    let lineage = net.lineage();
    let mut owner: Option<(policy::net::Profile, AgentTag, model::ProcessToken)> = None;
    for words in std::iter::once(ask.app_token).chain(ask.process_token) {
        let token = ask_token(words);
        match token_owner(&lineage, token, arrived, catch_until) {
            lineage::Recent::Session(tag) => {
                let p = session_profile(&tag, &net.switches);
                owner = Some(match owner {
                    None => (p, tag, token),
                    // The record names whichever session's own profile is
                    // the stricter, the later token's where they are equal.
                    Some((q, named, by)) => {
                        let both = q.stricter(p);
                        if both == p { (both, tag, token) } else { (both, named, by) }
                    }
                });
            }
            lineage::Recent::Doubt => return FlowOwner::Doubt,
            lineage::Recent::Outside | lineage::Recent::Unknown => {}
        }
    }
    owner.map_or(FlowOwner::Outside, |(p, tag, token)| FlowOwner::Session(p, tag, token))
}

/// How long an ask waits for the main client's worker to catch up with the
/// moment it arrived. Four times the worst queueing delay measured under
/// realistic floods, 0.49 s (`worker::BOUND`'s own reckoning); a worker
/// further behind than this gets the flow dropped, not allowed.
const CATCH_UP: Duration = Duration::from_secs(2);

/// What the network path reads to answer an ask.
struct Net<'a> {
    tracker: &'a Mutex<Tracker>,
    applied: &'a Applied,
    /// Past this with no seed, an ask is dropped.
    seed_until: Instant,
    /// [`CATCH_UP`].
    catch_up: Duration,
    /// For how long after the seed a token found nowhere is in doubt:
    /// `lineage::DEPARTED_GRACE`.
    after_seed: Duration,
    losses: &'a Losses,
    parent_of: &'a dyn Fn(model::ProcessToken) -> Option<model::ProcessToken>,
    /// The developer's host exceptions and pause (`guards::GuardState`).
    guards: &'a Mutex<GuardState>,
    mode: Mode,
    /// The network layer's switches (`cli::Config::network`), read once at
    /// start-up: off, letting every connection through untold, unless the
    /// configuration turns it on.
    switches: policy::net::Switches,
}

impl Net<'_> {
    fn rules(&self) -> NetRules<'_> {
        NetRules { guards: self.guards, mode: self.mode, switches: self.switches }
    }
}

/// What a session's flow is judged by beside its profile.
struct NetRules<'a> {
    guards: &'a Mutex<GuardState>,
    mode: Mode,
    switches: policy::net::Switches,
}

/// When the main client first lost a message: one its queue, full, turned
/// away, or one Endpoint Security never delivered, as a gap in its global
/// sequence numbers shows. A lost fork leaves its child unknown however
/// long the worker is waited for. Kept apart from the tracker, in atomics,
/// since it is noted in the client's handler, which takes no lock.
pub(crate) struct Losses {
    base: Instant,
    /// Nanoseconds after `base` at the first loss; `u64::MAX` for none.
    first: AtomicU64,
    /// The wall clock, in Unix seconds, when `note` was first called, not
    /// taken from the `at` it was given: a loss noted out of order may show
    /// a moment after the earliest one. Zero for none.
    first_unix: AtomicU64,
}

impl Losses {
    pub(crate) fn new() -> Losses {
        Losses { base: Instant::now(), first: AtomicU64::new(u64::MAX), first_unix: AtomicU64::new(0) }
    }

    pub(crate) fn note(&self, at: Instant) {
        let ns = u64::try_from(at.saturating_duration_since(self.base).as_nanos()).unwrap_or(u64::MAX - 1);
        self.first.fetch_min(ns, Ordering::Relaxed);
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(1, |d| d.as_secs().max(1));
        let _ = self.first_unix.compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed);
    }

    /// When the first loss was, as `cleared_by_parent` reads it: a parent
    /// clears a caller's doubt only if it started before this. A loss of any
    /// age holds a caller in doubt (`any`), so a later one moves nothing. A
    /// parent that clears is already placed outside by its own record, so
    /// this holds back only a caller lineage never recorded, run from a
    /// shell that started after the first loss.
    fn began(&self) -> Option<Instant> {
        match self.first.load(Ordering::Relaxed) {
            u64::MAX => None,
            n => Some(self.base + Duration::from_nanos(n)),
        }
    }

    /// When the first message was lost, Unix seconds, for `guard status`;
    /// zero for none.
    pub(crate) fn since_unix(&self) -> u64 {
        self.first_unix.load(Ordering::Relaxed)
    }

    /// Whether any message has been lost since `guardd` started: a lost
    /// fork leaves its child unknown for its whole life, so a loss of any age
    /// counts.
    fn any(&self) -> bool {
        self.first.load(Ordering::Relaxed) != u64::MAX
    }
}

/// What [`token_owner`] reads: lineage, how far the main client's worker
/// has got, the kernel's parent of an image, and when a process started.
struct Lineage<'a> {
    tracker: &'a Mutex<Tracker>,
    applied: &'a Applied,
    after_seed: Duration,
    losses: &'a Losses,
    parent_of: &'a dyn Fn(model::ProcessToken) -> Option<model::ProcessToken>,
    started: &'a dyn Fn(model::ProcessToken) -> Option<SystemTime>,
}

impl<'a> Net<'a> {
    fn lineage(&self) -> Lineage<'a> {
        Lineage {
            tracker: self.tracker,
            applied: self.applied,
            after_seed: self.after_seed,
            losses: self.losses,
            parent_of: self.parent_of,
            started: &kernel_started,
        }
    }
}

/// What one of an ask's tokens names, looked up in this order.
///
/// 1. `Tracker::attribute_recent`, which finds an image that executed or
///    ended after making the flow still in its session.
/// 2. For a token found nowhere, or in doubt, the worker given until
///    `catch_until` to finish a message made after the ask `arrived`, then
///    the token looked up again. A fork the worker had not yet applied is
///    applied by then, since the worker takes messages in the order they
///    came and the fork came before the child could connect; an exec or
///    exit applied while waiting is still found among the departed images,
///    so the wait can only find more. A worker not caught up by then leaves
///    the flow in doubt.
/// 3. Found by its own key now, in a session or recorded in none: that is
///    the answer, since it names this very image.
/// 4. Otherwise in doubt if either lookup was, or if any message has been
///    lost since `guardd` started (`losses`), however long ago, or if the
///    seed was given within `after_seed` of it, since an image that
///    executed or ended before the tracker knew of it left no departed record.
/// 5. Its parent as the kernel names it now, read with the tracker unlocked.
///    Only a session found by the parent is taken over a doubt: a parent
///    outside any session never clears one, since an orphan's parent is launchd
///    whichever session it came from.
/// 6. Still found nowhere and in no doubt: outside any session, as one the
///    seed missed is.
fn token_owner(net: &Lineage<'_>, token: model::ProcessToken, arrived: Instant, catch_until: Instant) -> lineage::Recent {
    owner_and_mark(net, token, arrived, catch_until).0
}

/// [`token_owner`]'s answer, and whether the image it is placed by, `token`'s
/// own or, where lineage has not recorded that, its parent's, is unproven
/// (`Tracker::unproven`). Both are read under one lock: an image that ended
/// or ran another program between two would have lost its mark.
fn owner_and_mark(net: &Lineage<'_>, token: model::ProcessToken, arrived: Instant, catch_until: Instant) -> (lineage::Recent, bool) {
    use lineage::Recent;
    let recent = |parent: Option<model::ProcessToken>| {
        let t = lock(net.tracker);
        let by = parent.filter(|_| !t.recorded(token.key)).unwrap_or(token);
        (t.attribute_recent(token, parent, Instant::now()), t.unproven(by.key))
    };
    let (mut found, mut unproven) = recent(None);
    let mut doubt = found == Recent::Doubt;
    if matches!(found, Recent::Unknown | Recent::Doubt) {
        if !wait_until(catch_until, || net.applied.past(arrived)) {
            return (Recent::Doubt, false);
        }
        (found, unproven) = recent(None);
    }
    match found {
        Recent::Session(_) | Recent::Outside => return (found, unproven),
        Recent::Doubt => doubt = true,
        Recent::Unknown => {}
    }
    doubt = doubt
        || net.losses.any()
        || lock(net.tracker).seeded_at().is_none_or(|s| arrived < s + net.after_seed);
    if let Some(parent) = (net.parent_of)(token) {
        let by_parent = recent(Some(parent));
        if matches!(by_parent.0, Recent::Session(_)) || !doubt {
            return by_parent;
        }
    }
    (if doubt { Recent::Doubt } else { Recent::Unknown }, false)
}

/// Where the control socket and service place a caller that `arrived`:
/// [`token_owner`], given up to `wait` for the worker to apply what came
/// before, the socket's `socket::CATCH_UP` and none on the service's one
/// queue. One found nowhere, its parent included, or in doubt is not yet
/// placed, never taken for a process outside every session, since a
/// session's child whose fork is still queued looks just so. One outside
/// every session that lineage cannot show is, an orphan the seed found or
/// what ran or runs below it (`Tracker::unproven`), as a process a session
/// left running before a restart is, is unproven, and stays so.
fn control_place(l: &Lineage<'_>, token: model::ProcessToken, arrived: Instant, wait: Duration) -> socket::Placed {
    let (owner, unproven) = owner_and_mark(l, token, arrived, arrived + wait);
    match owner {
        lineage::Recent::Session(tag) => socket::Placed::Session(tag),
        lineage::Recent::Outside if unproven => socket::Placed::Unproven,
        lineage::Recent::Outside => socket::Placed::Outside,
        lineage::Recent::Doubt if cleared_by_parent(l, token, arrived) => socket::Placed::Outside,
        lineage::Recent::Unknown | lineage::Recent::Doubt => socket::Placed::Unplaced,
    }
}

/// Whether a caller in doubt only for a lost message, never recorded, is
/// outside every session by its parent: one the kernel names now, not
/// launchd, recorded outside every session by its own key, not unproven,
/// and started before the first loss. A session's child whose fork was lost
/// has the session's process for its parent, found in the session, so it is
/// placed there and never reaches this. A process left in doubt is not only
/// an orphan of launchd: an agent whose AUTH_EXEC and NOTIFY_EXEC were both
/// turned away is unknown to lineage as an agent, so under a parent outside
/// every session it is cleared here, and what it forks is recorded outside
/// every session, since lineage records the fork of a parent it does not
/// know so. It is not contained, cleared here or not.
fn cleared_by_parent(l: &Lineage<'_>, token: model::ProcessToken, arrived: Instant) -> bool {
    use lineage::Recent;
    let Some(began) = l.losses.began() else { return false };
    if !l.applied.past(arrived) {
        return false;
    }
    {
        let t = lock(l.tracker);
        if t.seeded_at().is_none_or(|s| arrived < s + l.after_seed) || t.attribute_recent(token, None, Instant::now()) != Recent::Unknown {
            return false;
        }
    }
    let Some(parent) = (l.parent_of)(token).filter(|p| p.key.pid != 1) else { return false };
    {
        let t = lock(l.tracker);
        if t.unproven(parent.key) || t.attribute_recent(parent, None, Instant::now()) != Recent::Outside {
            return false;
        }
    }
    let began = SystemTime::now().checked_sub(Instant::now().saturating_duration_since(began));
    matches!(((l.started)(parent), began), (Some(started), Some(began)) if started < began)
}

/// The control socket's and service's [`control_place`], over this run's
/// lineage, worker and losses, a token found nowhere in doubt for
/// `lineage::DEPARTED_GRACE` after the seed, and the kernel's parents.
fn control_locate(tracker: Arc<Mutex<Tracker>>, applied: Arc<Applied>, losses: Arc<Losses>) -> Arc<socket::Locate> {
    Arc::new(move |token: model::ProcessToken, arrived: Instant, wait: Duration| {
        let l = Lineage {
            tracker: &tracker,
            applied: &applied,
            after_seed: lineage::DEPARTED_GRACE,
            losses: &losses,
            parent_of: &kernel_parent,
            started: &kernel_started,
        };
        control_place(&l, token, arrived, wait)
    })
}

/// Whether `done` comes true by `until`, polling it meanwhile.
fn wait_until(until: Instant, done: impl Fn() -> bool) -> bool {
    loop {
        if done() {
            return true;
        }
        let now = Instant::now();
        if now >= until {
            return false;
        }
        thread::sleep((until - now).min(Duration::from_millis(5)));
    }
}

/// The parent of the image `token` names, as the kernel names it now, or
/// None where that image is no longer the process's current one. The
/// image's token is read before and after its parent, and must name the
/// same image both times: an exec changes the pidversion, and so does a
/// new process given the same pid, so a pid reused for another process
/// never answers for this one. The parent's pid is read twice, around the
/// read of the parent's own token: a parent that exits has its child given
/// to launchd before its pid can be reused, so the same parent pid both
/// times means the token read between was that parent's.
fn kernel_parent(token: model::ProcessToken) -> Option<model::ProcessToken> {
    let pid = libc::pid_t::try_from(token.key.pid).ok()?;
    let current = || pid_token(pid).is_some_and(|now| now.key == token.key);
    if !current() {
        return None;
    }
    let ppid = seed::bsd_info(pid)?.pbi_ppid;
    let parent = pid_token(libc::pid_t::try_from(ppid).ok()?)?;
    (seed::bsd_info(pid)?.pbi_ppid == ppid && current()).then_some(parent)
}

/// When the process the image `token` names started, as the kernel
/// records it, or None where that image is no longer its current one: read
/// between two reads of its token, as [`kernel_parent`] reads its parent.
fn kernel_started(token: model::ProcessToken) -> Option<SystemTime> {
    let pid = libc::pid_t::try_from(token.key.pid).ok()?;
    started_by(token.key, || pid_token(pid).map(|t| t.key), || seed::bsd_info(pid).map(|i| (i.pbi_start_tvsec, i.pbi_start_tvusec)))
}

/// [`kernel_started`] over what reads the kernel: `now` the image the pid
/// names, `start` its start as seconds and microseconds. The start counts only
/// where the image `key` names is the pid's both before it is read and after.
fn started_by(key: model::ProcessKey, now: impl Fn() -> Option<model::ProcessKey>, start: impl FnOnce() -> Option<(u64, u64)>) -> Option<SystemTime> {
    let current = || now() == Some(key);
    if !current() {
        return None;
    }
    let (secs, micros) = start()?;
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(secs) + Duration::from_micros(micros);
    current().then_some(at)
}

/// `tag`'s profile under this layer's switches:
/// `Held::of` already carries every kind's own
/// nesting, built to serve this reuse on both platforms. A Mac build script is
/// not yet told apart as Python's or Cargo's own: that needs a session-named
/// record of which root rule matched it, which Linux keeps (`linux-client`'s
/// `net_index`) and is not built for the Mac, so an undistinguished one is
/// judged as Cargo's, the stricter of the two and the default for one not told
/// apart (`policy::net::kind_of`). `switches` comes from guardd's own
/// configuration (`cli::Config::network`), read once at start-up, never the
/// shared struct's own default.
fn session_profile(tag: &AgentTag, switches: &policy::net::Switches) -> policy::net::Profile {
    session_profile_with(tag, switches, root_vouched(tag))
}

/// As [`session_profile`], whether the program that started the session is
/// vouched for being given: a kind that has a provider's list keeps it only
/// for a program of root's own (`policy::net::Held::of_rooted`).
fn session_profile_with(tag: &AgentTag, switches: &policy::net::Switches, vouched: bool) -> policy::net::Profile {
    policy::net::Held::of_rooted(tag, false, vouched).profile(switches)
}

/// What the session `tag` is held as, by which its bytes are counted
/// (`policy::net::pot`).
fn session_held(tag: &AgentTag) -> policy::net::Held {
    policy::net::Held::of_rooted(tag, false, root_vouched(tag))
}

/// The roots whose program was found to be root's own or not, by pid and
/// generation, so that it is read once for each.
static VOUCHED: std::sync::OnceLock<Mutex<HashMap<(u32, u32), bool>>> = std::sync::OnceLock::new();

/// The most roots remembered.
const MAX_VOUCHED: usize = 1024;

/// Whether the program that started the session `tag` is root's own, in
/// root's folders (`control::trust::root_owned_program`); asked only of a
/// kind that has a provider's list, and false where the root's program
/// cannot be read now, since the kind is a claim only a program of root's
/// makes good.
fn root_vouched(tag: &AgentTag) -> bool {
    if !policy::net::kind_of(tag.kind, false).has_provider_list() {
        return true;
    }
    let key = (tag.root_token.key.pid, tag.root_token.key.generation);
    let cache = VOUCHED.get_or_init(Default::default);
    if let Some(known) = lock(cache).get(&key) {
        return *known;
    }
    let vouched = i32::try_from(key.0).ok().and_then(sockets::holder).filter(|h| h.token.key == tag.root_token.key).is_some_and(|h| control::trust::root_owned_program(std::path::Path::new(&h.path)));
    let mut cache = lock(cache);
    if cache.len() >= MAX_VOUCHED {
        cache.clear();
    }
    cache.insert(key, vouched);
    vouched
}

/// What `profile` gives `destination`:
/// `judge`'s `Told` and `Untold` both reach the network the same way,
/// allowed, since telling the developer which of the two it was is the
/// notifier's and the decision log's own job, not this one's; only `Refused`
/// drops. Read by `remoteHostname` where the ask carries one, else the address
/// alone: a further fallback, a peek at a flow's first bytes for the
/// TLS server name or HTTP host, is not built here. A destination whose address
/// this cannot even parse is judged as every other decision guardd cannot make
/// is, closed. A flow with no destination yet, which the filter asks about
/// by its tokens alone, is judged as `Class::Other`, a destination the
/// programs cannot read: whatever it reaches later is never judged, so a
/// session refused anything unlisted, a script's or a content session's,
/// has it dropped, and one only told of it, an agent's, has it allowed.
/// The running path is [`judge_session`], which lays the developer's
/// guards on this same judgement; this, without them, is the tests'.
#[cfg(test)]
fn verdict_for(profile: &policy::net::Profile, destination: Option<&control::network::Destination>) -> control::network::Verdict {
    match net_judged(profile, destination) {
        Some((_, policy::net::Verdict::Refused)) | None => control::network::Verdict::Drop,
        Some((_, policy::net::Verdict::Told | policy::net::Verdict::Untold)) => control::network::Verdict::Allow,
    }
}

/// The class `profile` gives `destination` and `judge`'s verdict on it, or
/// None for an address this cannot parse ([`verdict_for`]).
fn net_judged(profile: &policy::net::Profile, destination: Option<&control::network::Destination>) -> Option<(policy::net::Class, policy::net::Verdict)> {
    let class = match destination {
        Some(d) => policy::net::classify_mac(d.hostname.as_deref(), d.address.parse().ok()?, profile.lists),
        None => policy::net::Class::Other,
    };
    Some((class, policy::net::judge(profile, class, false)))
}

/// A session's flow judged as [`verdict_for`] judges it, with the
/// developer's host exceptions and pause laid on it
/// (`policy::net::guarded`), and what of it is to be told: a refusal, a
/// told destination, or a flow a guard let through. The host an exception
/// names is matched against the flow's name where it carried one, else its
/// address, and against each of `also`, what else the place is known by. A
/// refusal is dropped while Guard enforces it and let through,
/// recorded as one it would have been, while it observes or `--network
/// told` asks only to be told (`policy::net::would_refuse`): either way
/// it is still told, still charged to the tripwire, as the one dropped is.
fn judge_session(net: &NetRules<'_>, profile: &policy::net::Profile, tag: AgentTag, actor: model::ProcessToken, destination: Option<&control::network::Destination>, also: &[String]) -> (control::network::Verdict, Option<crate::net_tell::Told>) {
    let Some((class, verdict)) = net_judged(profile, destination) else { return (control::network::Verdict::Drop, None) };
    let host = destination.and_then(|d| d.address.parse().ok().map(|a| policy::net::mac_host(d.hostname.as_deref(), a)));
    let g = {
        let (guards, now) = (lock(net.guards), SystemTime::now());
        let by = |host: Option<&str>| policy::net::guarded(&tag, host, verdict, &guards.hosts, guards.pause, now);
        host.iter().chain(also).map(|h| by(Some(h))).find(|g| g.guard == Some(model::Guard::Exception)).unwrap_or_else(|| by(None))
    };
    let answer = crate::net_tell::answer(g, net.mode, &net.switches);
    let told = crate::net_tell::tells(verdict, g).then(|| crate::net_tell::Told { tag, actor, destination: destination.cloned(), class, judged: verdict, guarded: g, often: policy::often::Often::Session, amount: None });
    (answer, told)
}

/// `guard-filter`'s own channel over XPC:
/// a new flow's two tokens and its destination, judged for
/// real by the profile either token's session carries ([`ask_profile`])
/// and the policy for it ([`verdict_for`]). Outside any session
/// nothing here is read of the policy and nothing is written anywhere:
/// this function holds no handle to the decision log, the feed or the
/// tripwire, and gives a flow to tell only for a session's flow, so a flow
/// outside every session is never recorded, not even as a count.
/// The listener keeps one bit, that it has
/// answered the filter at all, never a count, for `guard coverage` to say
/// the filter is answered. An ask this version cannot read, too long, missing or the
/// wrong shape, is dropped rather than guessed at, as every other
/// decision guardd cannot make is.
///
/// Its own Mach service, apart from the control service's: the requirement
/// below admits only the filter's own signing identity, where the control
/// service's today admits any local caller at all, having none.
/// Tying the two together would force this
/// same requirement onto every one of the control service's own callers,
/// none of which is the filter.
///
/// Until the tracker is seeded every running session is unknown, so an
/// ask is held, unanswered, until the seed is done or `seed_until` passes,
/// and dropped in the second case. The seed is checked when an ask is answered,
/// as `Tracker::open` refuses until it is given, rather than by starting the
/// service late: the bound and the closed answer are then guardd's own, not
/// whatever launchd does with a message to a service not yet checked in.
///
/// What the handler answers, kept apart from the listener so it can be
/// tested with no XPC call at all, and the session's flow to tell, if any
/// (`net_tell`). A flow outside any session, or one in doubt, is told
/// nowhere.
fn network_answer(net: &Net<'_>, req: xpc::Request<'_>) -> (control::network::Verdict, Option<crate::net_tell::Told>) {
    let arrived = Instant::now();
    let xpc::Request::Text(t) = req else { return (control::network::Verdict::Drop, None) };
    let Ok(ask) = control::network::Ask::parse(t) else { return (control::network::Verdict::Drop, None) };
    if !wait_until(net.seed_until, || lock(net.tracker).is_seeded()) {
        return (control::network::Verdict::Drop, None);
    }
    match ask_profile(net, &ask, arrived) {
        FlowOwner::Session(profile, tag, actor) => judge_session(&net.rules(), &profile, tag, actor, ask.destination.as_ref(), &[]),
        FlowOwner::Outside => (control::network::Verdict::Allow, None),
        FlowOwner::Doubt => (control::network::Verdict::Drop, None),
    }
}

/// What the network service shares with the rest of `guardd`: the
/// developer's guards, read; the queue a session's flow is told through;
/// and the counters `guard coverage` reads.
struct NetShared {
    guards: Arc<Mutex<GuardState>>,
    mode: Mode,
    run: String,
    trips: Arc<Mutex<control::tripwire::Trips>>,
    held: Arc<crate::tripwire::HeldProcs>,
    tell: SyncSender<NetTelling>,
    counters: Arc<crate::net_tell::Counters>,
    /// `cli::Config::network`, read once at start-up.
    switches: policy::net::Switches,
    /// `cli::Config::network_filter_cdhash`: the installed filter's code
    /// directory hash, which its channel admits beside its identifier.
    filter_cdhash: Option<[u8; 20]>,
    /// The programs sessions ran, for a connection told after its end.
    ran: Arc<Mutex<crate::connections::Ran>>,
}

/// `NetShared`'s own switches: this run's real configuration
/// (`cli::Config::network`), read once at start-up and given on
/// unchanged, never a default of its own.
fn network_switches(config: &Config) -> policy::net::Switches {
    config.network
}

/// One ask answered, as the listener answers it: judged
/// ([`network_answer`]), the answer noted for `guard coverage`, a session's
/// flow charged to the tripwire there and then ([`net_charge`]), and only
/// then handed to the telling queue, which may be full: a full queue drops
/// the telling, counted, never the charge and never the answer.
fn network_handle(net: &Net<'_>, shared: &NetShared, req: xpc::Request<'_>) -> control::network::Verdict {
    let (verdict, told) = network_answer(net, req);
    shared.counters.answered(Instant::now());
    if let Some(t) = told {
        let trip = NetTrip { trips: &shared.trips, tracker: net.tracker, held: &shared.held, run: &shared.run };
        let rec = net_charge(&trip, shared.mode, &t, verdict);
        if shared.tell.try_send((t, rec)).is_err() {
            shared.counters.not_recorded();
        }
    }
    verdict
}

/// Tell the connections the processes of sessions make (R-023), read from
/// their sockets, until `stop`; none while a filter answers, which judges
/// each before it is made. `names` holds the hosts a session may reach untold,
/// `holding` reads what a process holds, and `feed` the kernel's flows, by which
/// the bytes each session sends are counted too.
fn watch_connections(stop: &AtomicBool, tracker: &Mutex<Tracker>, names: &crate::connections::Names, shared: &NetShared, holding: &Holdings<'_>, feed: &mut dyn Flows) {
    use crate::connections::{BUDGET, COUNT_EVERY, EVERY, FILTER_THERE, Id, MOST_PROCESSES, MOST_WAITING, Open, Watch, asked, from_where_it_stopped, listeners};
    let mut watch = Watch::default();
    let (mut flows, mut channeled) = (Vec::new(), false);
    let mut waiting: Vec<(Connection, Instant)> = Vec::new();
    let mut sending = Sending::default();
    // When the open flows were last asked for, to count what they send, and
    // whether any session had a process at the last look.
    let (mut counted, mut any) = (Instant::now(), false);
    let (mut last, mut lost) = (None, 0);
    // How many readings each process that holds more than one takes has had.
    let mut turns: HashMap<model::ProcessKey, usize> = HashMap::new();
    while !stop.load(Ordering::Relaxed) {
        let count = any && counted.elapsed() >= COUNT_EVERY;
        if count {
            counted = Instant::now();
            watch.counting();
        }
        let given = feed.until(Instant::now() + EVERY, channeled || count);
        let fed = given.is_some();
        shared.counters.fed.store(fed, Ordering::Relaxed);
        let now = Instant::now();
        let given = given.unwrap_or_default();
        watch.lost += given.lost;
        // A framework's is kept by `hold`, and counted with those closed.
        let open_flows: Vec<sockets::flows::Flow> = given.flows.iter().filter(|f| any && !f.closed && !f.framework).copied().collect();
        watch.hold(&mut flows, given.flows);
        let held: Vec<(model::ProcessKey, AgentTag)> = lock(tracker).in_sessions().take(MOST_PROCESSES).map(|(k, t)| (k, t.clone())).collect();
        any = !held.is_empty();
        if count {
            sending.keep(now, &held);
        }
        let mut whole = held.len() < MOST_PROCESSES;
        let held = from_where_it_stopped(held, last.take());
        let (mut open, mut channels, mut read) = (Vec::new(), Vec::new(), HashSet::new());
        for (key, _) in &held {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            if now.elapsed() >= BUDGET {
                whole = false;
                break;
            }
            last = Some(key.pid);
            let Ok(pid) = i32::try_from(key.pid) else { continue };
            let held = holding(pid, turns.get(key).copied().unwrap_or(0), &mut read);
            whole &= held.whole;
            if held.whole {
                turns.remove(key);
            } else {
                if turns.len() >= MOST_PROCESSES {
                    turns.clear();
                }
                *turns.entry(*key).or_default() += 1;
            }
            open.extend(held.sockets.into_iter().map(|(handle, socket)| Open { key: *key, handle, socket }));
            if held.channel {
                channels.push(*key);
            }
        }
        if !whole {
            shared.counters.cut_short();
        }
        channeled = !channels.is_empty();
        channels.iter().for_each(|k| watch.still(Id::Channel(*k), now));
        let new: Vec<(Id, model::ProcessKey, Open)> = watch.new_in(&open, now, &listeners).into_iter().map(|o| (o.id(), o.key, o)).collect();
        for _ in lost..watch.lost {
            shared.counters.not_recorded();
        }
        lost = watch.lost;
        if shared.counters.answered_within(now, FILTER_THERE) {
            new.iter().for_each(|(id, ..)| watch.done(*id));
            waiting.clear();
            flows.clear();
            continue;
        }
        let tags: HashMap<model::ProcessKey, &AgentTag> = held.iter().map(|(k, t)| (*k, t)).collect();
        let mut actors: HashMap<model::ProcessKey, ProcessInfo> = HashMap::new();
        for (id, key, o) in new {
            let Some(tag) = tags.get(&key) else { continue };
            // Before it takes a waiting place, so that none is filled by these.
            if listed(names, &session_profile(tag, &shared.switches), o.socket.foreign, now).is_some() {
                watch.forget(id);
                watch.deal(&o, now);
                continue;
            }
            // The rest are given again at the next look.
            if waiting.len() >= MOST_WAITING {
                break;
            }
            let Some(actor) = running(&mut actors, key) else { continue };
            waiting.push((Connection { tag: (*tag).clone(), actor, to: Some(o.socket.foreign) }, now));
            watch.done(id);
            watch.deal(&o, now);
        }
        // After the sockets, so that one a look found is not told again.
        if !flows.is_empty() || !open_flows.is_empty() {
            let live = lock(tracker).by_pid(&asked(&flows, &open_flows), now);
            let (whose, of_open): (Vec<_>, Vec<_>) = {
                let ran = lock(&shared.ran);
                let of = |pid, start| if pid == 0 { crate::connections::Whom::Out } else { ran.whose(pid, start, &live, now) };
                let both = |f: &sockets::flows::Flow| [of(f.pid, f.start), of(f.for_pid, f.start)];
                (flows.iter().map(|h| both(&h.flow)).collect(), open_flows.iter().map(both).collect())
            };
            watch.count_open(&open_flows, &of_open, now, &listeners);
            for f in watch.judged(&mut flows, &whose, now, &listeners) {
                if f.to.is_some_and(|to| listed(names, &session_profile(&f.tag, &shared.switches), to, now).is_some()) {
                    continue;
                }
                // It is not given again.
                let actor = f.image.map(|i| i.program.clone()).or_else(|| running(&mut actors, f.key));
                match actor.filter(|_| waiting.len() < MOST_WAITING) {
                    Some(actor) => waiting.push((Connection { tag: f.tag, actor, to: f.to }, now)),
                    None => shared.counters.not_recorded(),
                }
            }
        }
        for key in channels {
            let id = Id::Channel(key);
            // Where it leads is told in its place, if the feed says.
            if !watch.is_new(id, now) || (fed && !watch.waited(key)) {
                continue;
            }
            let Some(tag) = tags.get(&key) else { continue };
            if waiting.len() >= MOST_WAITING {
                break;
            }
            let Some(actor) = running(&mut actors, key) else { continue };
            waiting.push((Connection { tag: (*tag).clone(), actor, to: None }, now));
            watch.done(id);
        }
        waiting.retain(|(c, since)| !connection_told(c, names, *since, now, tracker, shared));
        sending.add(watch.sent(), names, now, tracker, shared);
    }
}

/// The bytes sessions have sent, and those that wait for the lists' hosts to be
/// looked up, as a connection does, so that none sent to one is taken for sent
/// elsewhere.
#[derive(Default)]
struct Sending {
    amounts: policy::net::Amounts,
    waiting: Vec<crate::connections::Sent>,
}

impl Sending {
    /// Let go the counts of sessions that ended some time ago, `held` being
    /// every process in one now.
    fn keep(&mut self, now: Instant, held: &[(model::ProcessKey, AgentTag)]) {
        self.amounts.keep(now, |s| held.iter().any(|(_, t)| t.session == s));
    }

    /// Add `sent` to its sessions' counts, and tell each that came past its
    /// limit (R-023).
    fn add(&mut self, sent: Vec<crate::connections::Sent>, names: &crate::connections::Names, now: Instant, tracker: &Mutex<Tracker>, shared: &NetShared) {
        for s in sent {
            match self.waiting.iter().position(|w| w.key == s.key && w.to == s.to) {
                Some(i) => self.waiting[i].bytes = self.waiting[i].bytes.saturating_add(s.bytes),
                None if self.waiting.len() < crate::connections::MOST_WAITING => self.waiting.push(s),
                None => shared.counters.not_recorded(),
            }
        }
        let let_go = self.amounts.let_go;
        let amounts = &mut self.amounts;
        self.waiting.retain(|s| !sent_counted(s, amounts, names, now, tracker, shared));
        for _ in let_go..self.amounts.let_go {
            shared.counters.not_recorded();
        }
    }
}

/// Add `s` to its session's count and tell what that came to, if it is to be
/// told: false if `s` is still to wait for the lists' hosts to be looked up.
/// What goes to a host the developer let the session reach is not counted, nor
/// is a session's the layer tells nothing of. The tripwire is not charged: an
/// amount is a matter of how much, not of trying one place after another.
fn sent_counted(s: &crate::connections::Sent, amounts: &mut policy::net::Amounts, names: &crate::connections::Names, now: Instant, tracker: &Mutex<Tracker>, shared: &NetShared) -> bool {
    use policy::net::{Class, Pot, Verdict};
    let held = session_held(&s.tag);
    let profile = held.profile(&shared.switches);
    if policy::net::judge(&profile, Class::Other, false) == Verdict::Untold {
        return true;
    }
    let address = s.to.map(|to| to.ip().to_canonical());
    let on = s.to.and_then(|to| names.found(to, profile.lists, now));
    let published = s.to.filter(|_| on.is_none()).and_then(|to| names.published_to(to, now));
    let list = on.or(published).map(|(l, _)| l).or_else(|| address.and_then(|a| policy::net::list_ranging(a, profile.lists)));
    let host = on.or(published).map(|(_, h)| h);
    let own = s.key == s.tag.root_token.key || lock(tracker).is_own(s.key);
    let Some(pot) = policy::net::pot(held, own, list, address) else { return true };
    if s.to.is_some() && list.is_none() && matches!(pot, Pot::Place | Pot::Own) && !names.settled(s.since, now) {
        return false;
    }
    let excepted = {
        let guards = lock(&shared.guards);
        // As its connections are judged, which know no host packages are sent to.
        let at = address.map(|a| policy::net::mac_host(on.map(|(_, h)| h), a));
        policy::net::guarded(&s.tag, at.as_deref(), Verdict::Told, &guards.hosts, guards.pause, SystemTime::now()).guard.is_some()
    };
    if excepted {
        return true;
    }
    amounts.make_room(&s.tag.session, || lock(tracker).in_sessions().map(|(_, t)| t.session.clone()).collect());
    if let Some(amount) = amounts.add(&s.tag.session, pot, address, s.bytes, now) {
        let actor = s.image.as_ref().map_or_else(|| net_actor(model::ProcessToken { key: s.key, ..s.tag.root_token }), |i| i.program.clone());
        let to = s.to.map(|to| control::network::Destination { hostname: host.map(str::to_owned), address: to.ip().to_canonical().to_string(), port: Some(to.port()) });
        let t = crate::net_tell::Told::amount(s.tag.clone(), actor.token, to, amount);
        let stamp = record::Stamp { run: &shared.run, mode: shared.mode, seq: 0, ts: model::rfc3339_utc(SystemTime::now()), mach_time: None };
        let rec = crate::net_tell::record(stamp, actor, &t, control::network::Verdict::Allow);
        if shared.tell.try_send((t, rec)).is_err() {
            shared.counters.not_recorded();
        }
    }
    true
}

/// The process `key` as it is now, read once a look; None if it has ended, or
/// has run another program since, when it is looked at again once lineage has
/// it by its new key.
fn running(actors: &mut HashMap<model::ProcessKey, ProcessInfo>, key: model::ProcessKey) -> Option<ProcessInfo> {
    if let Some(a) = actors.get(&key) {
        return Some(a.clone());
    }
    let actor = net_actor(sockets::pid_token(key.pid as i32).filter(|t| t.key == key)?);
    actors.insert(key, actor.clone());
    Some(actor)
}

/// Where the watch takes the kernel's flows from.
trait Flows {
    /// The flows given until `until`, waiting until then, the open ones too if
    /// `open`; None if there is no feed.
    fn until(&mut self, until: Instant, open: bool) -> Option<sockets::flows::Reading>;
}

/// The kernel's own feed, opened again [`FEED_RETRY`] after it failed.
#[derive(Default)]
struct KernelFeed {
    feed: Option<sockets::flows::Feed>,
    failed: Option<Instant>,
    /// Flows given since it was opened that were understood, and that were not.
    read: (u64, u64),
}

const FEED_RETRY: Duration = Duration::from_secs(60);
/// The most messages not understood before they are weighed against the rest.
const UNREAD: u64 = 16;

fn outgrown((read, unread): (u64, u64)) -> bool {
    unread > UNREAD.max(read)
}

impl Flows for KernelFeed {
    fn until(&mut self, until: Instant, open: bool) -> Option<sockets::flows::Reading> {
        let read = |feed: &mut sockets::flows::Feed| {
            if feed.slept() {
                feed.prove()?;
            }
            if open {
                feed.ask_open()?;
            }
            feed.read_until(until)
        };
        let tried = match &mut self.feed {
            Some(f) => read(f),
            None if self.failed.is_some_and(|at| at.elapsed() < FEED_RETRY) => {
                thread::sleep(until.saturating_duration_since(Instant::now()));
                return None;
            }
            None => sockets::flows::Feed::open().and_then(|f| read(self.feed.insert(f))),
        };
        // A layout this build does not know fits none of what is given.
        let tried = tried.and_then(|r| {
            self.read = (self.read.0 + r.flows.len() as u64, self.read.1 + r.unread);
            if outgrown(self.read) { Err(std::io::Error::other("its messages are laid out in a way this build does not know"))
            } else {
                Ok(r)
            }
        });
        match tried {
            Ok(r) => {
                self.failed = None;
                Some(r)
            }
            Err(e) => {
                if self.failed.replace(Instant::now()).is_none() {
                    model::stderr_line!("guardd: cannot read the kernel's feed of network flows: {e}; a connection opened and closed between two looks is missed");
                }
                (self.feed, self.read) = (None, (0, 0));
                thread::sleep(until.saturating_duration_since(Instant::now()));
                None
            }
        }
    }
}

/// Reads what process `pid` holds of the network at its reading `turn`, less
/// the sockets already read, as `sockets::internet_of` does.
type Holdings<'a> = dyn Fn(i32, usize, &mut HashSet<u64>) -> sockets::Holding + 'a;

/// The running watch's stop flag and its thread.
type Watching = (Arc<AtomicBool>, thread::JoinHandle<()>);

/// Says sessions' connections are read for as long as the thread that reads
/// them runs. One that was stopped says nothing as it ends: whoever stopped it
/// did, and another may have started since.
struct WatchedNow(Arc<crate::net_tell::Counters>, Arc<AtomicBool>);

impl Drop for WatchedNow {
    fn drop(&mut self) {
        if !self.1.load(Ordering::Relaxed) {
            self.0.watched.store(false, Ordering::Relaxed);
        }
    }
}

/// A connection a session's process made, and that process as it was then;
/// `to` is None for a network channel, which names no destination.
struct Connection {
    tag: AgentTag,
    actor: ProcessInfo,
    to: Option<std::net::SocketAddr>,
}

/// The host `to` is, if `profile`'s lists name it, by its address: `Some(None)`
/// where only a published range holds it.
fn listed(names: &crate::connections::Names, profile: &policy::net::Profile, to: std::net::SocketAddr, now: Instant) -> Option<Option<&'static str>> {
    let host = names.host(to, profile.lists, now);
    let ranged = || policy::net::classify_mac(None, to.ip().to_canonical(), profile.lists) == policy::net::Class::Listed;
    (host.is_some() || ranged()).then_some(host)
}

/// Judge `c`, first seen at `since`, and tell it if its session is told of
/// such a place: false if it is still to wait for the lists' hosts to be
/// looked up. It is let through whatever the rule says, being made already,
/// so the tripwire counts it among the told destinations and never as a
/// refusal, which could pause or stop a session for what was not refused.
fn connection_told(c: &Connection, names: &crate::connections::Names, since: Instant, now: Instant, tracker: &Mutex<Tracker>, shared: &NetShared) -> bool {
    let profile = session_profile(&c.tag, &shared.switches);
    let host = c.to.and_then(|to| listed(names, &profile, to, now));
    if c.to.is_some() && host.is_none() && !names.settled(since, now) {
        return false;
    }
    let packages = c.to.filter(|_| host.is_none()).map_or(Vec::new(), |to| names.packages(to, now));
    let named = host.flatten().or(packages.first().copied());
    let to = c.to.map(|to| control::network::Destination { hostname: named.map(str::to_owned), address: to.ip().to_canonical().to_string(), port: Some(to.port()) });
    let rules = NetRules { guards: &shared.guards, mode: shared.mode, switches: shared.switches };
    // The names are Guard's own look-ups', and none a program chose, so an
    // exception for the address or any name it is known by is for this place.
    let also: Vec<String> = to.iter().map(|d| d.address.clone()).chain(packages.iter().map(|h| (*h).to_owned())).collect();
    let (_, told) = judge_session(&rules, &profile, c.tag.clone(), c.actor.token, to.as_ref(), &also);
    if let Some(mut t) = told {
        let through = t.guarded.guard.is_none()
            && match t.guarded.verdict {
                policy::net::Verdict::Told => true,
                policy::net::Verdict::Refused => shared.mode == Mode::Enforce && shared.switches.network == policy::net::Switch::Told,
                policy::net::Verdict::Untold => false,
            };
        t.often = policy::often::often(&t.tag, through, t.class, &packages, c.to.map_or(0, |to| to.port()), true);
        let stamp = record::Stamp { run: &shared.run, mode: shared.mode, seq: 0, ts: model::rfc3339_utc(SystemTime::now()), mach_time: None };
        let rec = crate::net_tell::record(stamp, c.actor.clone(), &t, control::network::Verdict::Allow);
        if t.told_destination() || t.counts_as_refusal() {
            crate::tripwire::told(&shared.trips, tracker, &t.tag, &t.key());
        }
        if shared.tell.try_send((t, rec)).is_err() {
            shared.counters.not_recorded();
        }
    }
    true
}

/// The per-ask [`Net`] the network service reads, from its own
/// long-lived facts (`tracker`, `applied`, `losses`) and the daemon's
/// shared ones (`shared`): `shared.switches` and `shared.mode` are this
/// run's real configuration, given on unchanged, never a default of its
/// own ([`start_network_service`]).
fn net_from_shared<'a>(tracker: &'a Mutex<Tracker>, applied: &'a Applied, seed_until: Instant, losses: &'a Losses, shared: &'a NetShared) -> Net<'a> {
    Net {
        tracker,
        applied,
        seed_until,
        catch_up: CATCH_UP,
        after_seed: lineage::DEPARTED_GRACE,
        losses,
        parent_of: &kernel_parent,
        guards: &shared.guards,
        mode: shared.mode,
        switches: shared.switches,
    }
}

/// The code-signing requirement the network service admits its caller by.
/// An ad hoc build, the filter's included, has no certificate chain to anchor
/// on, so it names the filter's signing identifier alone, which any ad hoc
/// program can be given; with the code directory hash of the installed
/// filter's own build, only that build is admitted.
fn network_requirement(cdhash: Option<&[u8; 20]>) -> String {
    let identifier = format!("identifier \"{}\"", control::paths::FILTER_IDENTIFIER);
    match cdhash {
        None => identifier,
        Some(h) => format!("{identifier} and cdhash H\"{}\"", policy::cdhash_hex(h)),
    }
}

/// What an ask is answered from, shared by the service's workers: the
/// tracker, `applied` and `losses` it reads, the daemon's `NetShared`, the
/// moment the seed is waited for until, and how long an unknown token waits
/// for the main client's worker.
struct NetCtx {
    tracker: Arc<Mutex<Tracker>>,
    applied: Arc<Applied>,
    losses: Arc<Losses>,
    shared: NetShared,
    seed_until: Instant,
    catch_up: Duration,
}

/// One ask for a worker: its text, copied from the message, and the reply to
/// send once it is judged.
struct NetAsk {
    text: String,
    reply: xpc::Reply,
}

/// The reply line for `req`: the ask judged, noted, charged and handed to the
/// telling queue ([`network_handle`]).
fn network_reply(ctx: &NetCtx, req: xpc::Request<'_>) -> String {
    let mut net = net_from_shared(&ctx.tracker, &ctx.applied, ctx.seed_until, &ctx.losses, &ctx.shared);
    net.catch_up = ctx.catch_up;
    control::network::reply_line(&control::network::Reply::new(network_handle(&net, &ctx.shared, req)))
}

/// The handler of the network service: the XPC queue only hands an ask on,
/// to one of a bounded number of workers (`ask_pool`), and returns at once, so
/// that asks waiting for the main client's worker wait together, not one after
/// another. An ask that cannot be read is answered at once, a drop; one that
/// fits neither a worker nor the queue is left unanswered, for the filter's
/// own hold to decide, as when `guardd` is not there.
fn network_late_handler(ctx: Arc<NetCtx>, workers: usize, queue: usize) -> Arc<xpc::LateHandler> {
    let judge = Arc::clone(&ctx);
    let pool = crate::ask_pool::Pool::start(
        workers,
        queue,
        Arc::new(move |ask: NetAsk| {
            let line = network_reply(&judge, xpc::Request::Text(&ask.text));
            ask.reply.send(&line);
        }),
    );
    if pool.started() < workers {
        model::stderr_line!("guardd: network service: {} of {workers} worker threads could be made; asks past them are left unanswered", pool.started());
    }
    Arc::new(move |_: xpc::Peer, req: xpc::Request<'_>, reply: xpc::Reply| match req {
        xpc::Request::Text(t) => {
            if let Err(ask) = pool.submit(NetAsk { text: t.to_owned(), reply }) {
                ask.reply.abandon();
            }
        }
        other => reply.send(&network_reply(&ctx, other)),
    })
}

fn start_network_service(name: &str, tracker: Arc<Mutex<Tracker>>, applied: Arc<Applied>, losses: Arc<Losses>, shared: NetShared) -> Option<xpc::Listener> {
    let seed_until = Instant::now() + control::network::HOLD;
    let counters = Arc::clone(&shared.counters);
    let filter_cdhash = shared.filter_cdhash;
    let ctx = Arc::new(NetCtx { tracker, applied, losses, shared, seed_until, catch_up: CATCH_UP });
    let handler = network_late_handler(ctx, crate::ask_pool::WORKERS, crate::ask_pool::QUEUE);
    let label = name.to_owned();
    let on_error: Arc<xpc::OnError> = Arc::new(move |e: String| model::stderr_line!("guardd: network service {label}: {e}"));
    let limits = xpc::Limits {
        request: control::network::MAX_REQUEST,
        peers: socket::MAX_CLIENTS,
    };
    let requirement = network_requirement(filter_cdhash.as_ref());
    match xpc::Listener::mach_service_late(name, limits, Some(&requirement), handler, on_error) {
        Ok(l) => {
            model::stderr_line!("guardd: network service {name}, for guard-filter alone");
            counters.service.store(true, Ordering::Relaxed);
            Some(l)
        }
        Err(e) => {
            model::stderr_line!("guardd: no network service {name}: {e}");
            None
        }
    }
}

/// Who sent a control service request. XPC's public interface gives the
/// peer's pid and user, not its audit token, so the token is read now from
/// the pid and kept only if its user is the peer's. A pid can be reused once
/// its process exits, so this can name another process of the same user.
/// That is why the service only reports, and leaves the phrase and whatever
/// acts on a session to the socket (`protocol::socket_only`): the most a
/// wrong identity gains is a wider view of the same user's blocks.
fn service_token(peer: xpc::Peer) -> Option<model::ProcessToken> {
    let token = pid_token(peer.pid)?;
    (token.users.euid == peer.euid && token.key.pid == peer.pid as u32).then_some(token)
}

/// A process's audit token from its pid: its task name port, which root may
/// have for any process, asked for `TASK_AUDIT_TOKEN`. The port is given
/// back each time, unlike endpoint-sec's `AuditToken::from_pid`, which keeps
/// it: that is called once at start, but this is called for every request.
fn pid_token(pid: i32) -> Option<model::ProcessToken> {
    use mach2::kern_return::KERN_SUCCESS;
    type Raw = endpoint_sec::sys::audit_token_t;
    // SAFETY: reads the task's own port name, which never changes.
    let me = unsafe { mach2::traps::mach_task_self() };
    let mut name = 0;
    // SAFETY: `name` is a writable port name.
    if unsafe { mach2::traps::task_name_for_pid(me, pid, &mut name) } != KERN_SUCCESS {
        return None;
    }
    let mut raw = Raw::default();
    let mut count = (std::mem::size_of::<Raw>() / std::mem::size_of::<u32>()) as u32;
    // SAFETY: `raw` is an audit_token_t, `count` its size in natural_t, as
    // TASK_AUDIT_TOKEN requires; the port is ours and given back after.
    let r = unsafe {
        let r = mach2::task::task_info(name, mach2::task_info::TASK_AUDIT_TOKEN, (&mut raw as *mut Raw).cast(), &mut count);
        mach2::mach_port::mach_port_deallocate(me, name);
        r
    };
    (r == KERN_SUCCESS).then(|| model_token(&AuditToken(raw)))
}

fn process_info(p: &Process<'_>) -> ProcessInfo {
    with_code(
        record::process_info(
            model_token(&p.audit_token()),
            record::lossy(p.executable().path()),
            record::optional(p.signing_id()),
            record::optional(p.team_id()),
        ),
        p,
    )
}

/// Add the code directory hash, platform flag and signing flags.
fn with_code(mut info: ProcessInfo, p: &Process<'_>) -> ProcessInfo {
    info.code = Some(record::code_info(&p.cdhash(), p.is_platform_binary(), p.codesigning_flags()));
    info
}

fn auth_result(a: Answer) -> es_auth_result_t {
    match a {
        Answer::Allow => es_auth_result_t::ES_AUTH_RESULT_ALLOW,
        Answer::Deny => es_auth_result_t::ES_AUTH_RESULT_DENY,
    }
}

fn subscriptions(exec: ExecEvents, credential_boundary: bool, other_process: cli::OtherProcess) -> Vec<es_event_type_t> {
    let mut events = match exec {
        ExecEvents::Auth => vec![
            es_event_type_t::ES_EVENT_TYPE_AUTH_EXEC,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXEC,
        ],
        ExecEvents::Notify => vec![es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXEC],
    };
    events.extend([
        es_event_type_t::ES_EVENT_TYPE_NOTIFY_FORK,
        es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXIT,
    ]);
    if credential_boundary {
        events.extend([
            es_event_type_t::ES_EVENT_TYPE_AUTH_OPEN,
            // Other names for a protected file.
            es_event_type_t::ES_EVENT_TYPE_AUTH_LINK,
            es_event_type_t::ES_EVENT_TYPE_AUTH_RENAME,
            es_event_type_t::ES_EVENT_TYPE_AUTH_CLONE,
            es_event_type_t::ES_EVENT_TYPE_AUTH_EXCHANGEDATA,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_CLONE,
            // Agent sockets, and terminal multiplexers' sockets, whose
            // making is followed: decided before the socket exists (AUTH), then
            // noted by inode once it does (NOTIFY). The AUTH event carries the
            // NOTIFY one's folder, name and mode, but no inode can be read
            // before the bind, so both are needed.
            es_event_type_t::ES_EVENT_TYPE_AUTH_UIPC_CONNECT,
            es_event_type_t::ES_EVENT_TYPE_AUTH_UIPC_BIND,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_UIPC_BIND,
            // Files that run code later, written another way than by an
            // open or a move.
            es_event_type_t::ES_EVENT_TYPE_AUTH_CREATE,
            es_event_type_t::ES_EVENT_TYPE_AUTH_TRUNCATE,
            es_event_type_t::ES_EVENT_TYPE_AUTH_COPYFILE,
            // Bulk changes, with truncates and renames, and a creation date
            // set, which could make a file look the session's own.
            es_event_type_t::ES_EVENT_TYPE_AUTH_UNLINK,
            es_event_type_t::ES_EVENT_TYPE_AUTH_SETATTRLIST,
            // A folder put in place by a mount, or by a remount, and
            // the volumes that are local, so no call is made on one that is
            // not.
            es_event_type_t::ES_EVENT_TYPE_AUTH_MOUNT,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_MOUNT,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_UNMOUNT,
            es_event_type_t::ES_EVENT_TYPE_AUTH_REMOUNT,
            // Remote logins, told only (R-025): an OpenSSH login, refused
            // ones included, and its logout, from macOS 13 (ESTypes.h).
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGIN,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGOUT,
        ]);
        // Another process's memory or control, judged on this client for the
        // lineage its worker has (R-033).
        events.extend(reach::subscribed(other_process));
    }
    events
}

fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Observe => "observe",
        Mode::Enforce => "enforce",
    }
}

/// The names of the events `events` holds, for the start-up line, each as
/// Endpoint Security's header names it without its `ES_EVENT_TYPE_` prefix.
fn subscribed_names(events: &[es_event_type_t]) -> String {
    events.iter().map(event_name).collect::<Vec<_>>().join(", ")
}

/// An event's name as Endpoint Security's header gives it, without its
/// `ES_EVENT_TYPE_` prefix; a value the crate does not know, as it shows it.
fn event_name(e: &es_event_type_t) -> String {
    let debug = format!("{e:?}");
    match debug.split_once("ES_EVENT_TYPE_") {
        Some((_, rest)) => rest.split('(').next().unwrap_or(rest).to_owned(),
        None => debug,
    }
}

/// The kind `mutes` judges a muted path by. A kind this build does not
/// know is judged as a prefix, which covers the most and so is unmuted the
/// most readily.
fn mute_kind(ty: es_mute_path_type_t) -> mutes::Kind {
    match ty {
        es_mute_path_type_t::ES_MUTE_PATH_TYPE_LITERAL => mutes::Kind::Literal,
        es_mute_path_type_t::ES_MUTE_PATH_TYPE_TARGET_PREFIX => mutes::Kind::TargetPrefix,
        es_mute_path_type_t::ES_MUTE_PATH_TYPE_TARGET_LITERAL => mutes::Kind::TargetLiteral,
        _ => mutes::Kind::Prefix,
    }
}

/// A client's mute set, each entry for `mutes` beside the path and kind as
/// Endpoint Security gave them, which an unmute must name exactly.
fn mute_set(client: &mut Client<'_>) -> Result<Vec<(mutes::Entry<es_event_type_t>, OsString, es_mute_path_type_t)>, String> {
    let set = client.muted_paths_events().map_err(|e| e.to_string())?;
    Ok(set
        .into_iter()
        .map(|m| {
            let entry = mutes::Entry { kind: mute_kind(m.ty), path: m.path.to_string_lossy().into_owned(), events: m.events };
            (entry, m.path, m.ty)
        })
        .collect())
}

/// Say Endpoint Security's default mute set on the new client `whose`, then
/// unmute every entry `mutes` judges a session could use to go unjudged, the
/// tools `sample` and `spindump` among them, each for exactly the events it was
/// muted for, and read the set again to say anything still muted that should
/// not be. `deputies` are daemons this client unmutes too (`mutes::DEPUTIES`,
/// self-protection's). Called before the client subscribes. With the test-only
/// flag it only says the set. It never stops the client: a set it cannot read
/// or change is said loudly, and returned, for `guard status`, and the client
/// runs with the set as it is.
fn undo_default_mutes(client: &mut Client<'_>, whose: &str, keep: bool, deputies: &[&str]) -> mutes::Undone {
    let set = match mute_set(client) {
        Ok(s) => s,
        Err(e) => {
            model::stderr_line!(
                "guardd: {whose}: cannot read Endpoint Security's default mute set ({e}), so the tools in it, sample and spindump among them, may go unjudged."
            );
            return mutes::Undone::Unread(e);
        }
    };
    let entries: Vec<_> = set.iter().map(|(e, _, _)| e.clone()).collect();
    let decided = mutes::decide_for(&entries, deputies);
    model::stderr_line!("{}", mutes::line(whose, &decided, &event_name));
    if keep {
        model::stderr_line!("guardd: WARNING, test-only flag: {whose} keeps Endpoint Security's default mute set, so the tools in it go unjudged.");
        return mutes::Undone::Kept;
    }
    for ((entry, why), (_, path, ty)) in decided.iter().zip(&set) {
        if !why.unmutes() {
            continue;
        }
        let done = if entry.events.is_empty() {
            client.unmute_path(path, *ty)
        } else {
            client.unmute_path_events(path, *ty, &entry.events)
        };
        if let Err(e) = done {
            model::stderr_line!("guardd: {whose}: cannot unmute {}: {e}", entry.path);
        }
    }
    match mute_set(client) {
        Ok(after) => {
            let after: Vec<_> = after.into_iter().map(|(e, _, _)| e).collect();
            let left: Vec<String> = mutes::left_for(&after, deputies).iter().map(|e| e.path.clone()).collect();
            if left.is_empty() {
                model::stderr_line!("guardd: {whose}: after unmuting, its mute set holds {} entries, each kept on purpose.", after.len());
            } else {
                model::stderr_line!("guardd: {whose}: still muted after unmuting, so unjudged: {}.", left.join(", "));
            }
            mutes::Undone::Left(left)
        }
        Err(e) => {
            model::stderr_line!("guardd: {whose}: cannot read its mute set again ({e}), so what is still muted is not known.");
            mutes::Undone::Unread(e)
        }
    }
}

/// What to try next for each refusal, from the meanings Apple gives the
/// result codes (endpoint-sec-sys, es_new_client_result_t).
fn hint(e: NewClientError) -> &'static str {
    match e {
        NewClientError::NotEntitled => {
            " (not entitled: guardd needs the Endpoint Security entitlement, or a test machine with System Integrity Protection disabled)"
        }
        NewClientError::NotPermitted => {
            " (no TCC approval: grant Full Disk Access to the app that launched guardd)"
        }
        NewClientError::NotPrivileged => " (not root: run it with sudo)",
        NewClientError::TooManyClients => " (too many Endpoint Security clients connected)",
        _ => "",
    }
}

fn runtime_version() -> Result<(u64, u64, u64), String> {
    let raw = sysctl_string(c"kern.osproductversion")
        .map_err(|e| format!("cannot read kern.osproductversion: {e}"))?;
    let v = parse_product_version(&raw)
        .ok_or_else(|| format!("kern.osproductversion {raw:?} is not a version"))?;
    // Below 11 Endpoint Security reports no parent or responsible tokens,
    // which lineage needs.
    if v.0 < 11 {
        return Err(format!("macOS {raw} is older than 11, which guardd needs"));
    }
    Ok(v)
}

fn sysctl_string(name: &CStr) -> io::Result<String> {
    let mut buf = [0u8; 256];
    let mut len = buf.len();
    // SAFETY: name is NUL-terminated, buf and len describe a writable
    // buffer, and no new value is set.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let s = CStr::from_bytes_until_nul(&buf[..len.min(buf.len())]).map_err(io::Error::other)?;
    Ok(s.to_string_lossy().into_owned())
}

/// `26.1` or `15.4.1` to (major, minor, patch).
fn parse_product_version(s: &str) -> Option<(u64, u64, u64)> {
    let mut parts = s.trim().split('.').map(|p| p.parse::<u64>().ok());
    let major = parts.next()??;
    let minor = parts.next().unwrap_or(Some(0))?;
    let patch = parts.next().unwrap_or(Some(0))?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn block_shutdown_signals() -> io::Result<libc::sigset_t> {
    let mut set = MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: sigemptyset initialises the set before anything reads it, and
    // every call gets a valid pointer.
    unsafe {
        // A launcher may hand us these signals already ignored, as a
        // non-interactive shell does SIGINT for a background job, and an
        // ignored signal is discarded before sigwait can see it. Reset both
        // to the default first; they are blocked next, so it never fires.
        libc::signal(libc::SIGINT, libc::SIG_DFL);
        libc::signal(libc::SIGTERM, libc::SIG_DFL);
        libc::sigemptyset(set.as_mut_ptr());
        libc::sigaddset(set.as_mut_ptr(), libc::SIGINT);
        libc::sigaddset(set.as_mut_ptr(), libc::SIGTERM);
        let set = set.assume_init();
        let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        Ok(set)
    }
}

fn wait_for(set: &libc::sigset_t) -> io::Result<libc::c_int> {
    loop {
        let mut sig: libc::c_int = 0;
        // SAFETY: both pointers are valid for the call.
        let rc = unsafe { libc::sigwait(set, &mut sig) };
        match rc {
            0 => return Ok(sig),
            libc::EINTR => continue,
            _ => return Err(io::Error::from_raw_os_error(rc)),
        }
    }
}

fn signal_name(sig: libc::c_int) -> &'static str {
    match sig {
        libc::SIGINT => "SIGINT",
        libc::SIGTERM => "SIGTERM",
        _ => "a signal",
    }
}

#[cfg(test)]
mod tests;
