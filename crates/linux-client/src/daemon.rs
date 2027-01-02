//! The daemon: a reader that only reads fanotify's events and arms the
//! watchdog, a worker that decides each in order with lineage up to date
//! and answers the control socket's requests between them, the watchdog's
//! thread, a logger, a rescan of the homes, and the control socket's
//! thread, which only reads requests and writes the worker's replies.
//!
//! Nothing here opens a file on a marked file system once the marks are
//! placed: an open would wait for this daemon's own answer. The homes are
//! read from `/etc/passwd` before; `/proc` is never marked; folders are
//! only read; every line in words goes out on standard output, which
//! systemd opened; and the decision log is opened before the marks
//! (`logging.rs`). An event from this process's own threads, as the
//! decision log's writer makes a new file after a rotation, is answered
//! allow at once by the reader all the same.

use std::ffi::OsStr;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lineage::{Matcher, RootRule};
use model::{AgentKind, AgentTag, EventKind, Mode, ProcessInfo, Target, Verdict};
use policy::{Consumer, Index};

use crate::account::{self, Jobs};
use crate::binding::{Binder, ProcFiles};
use crate::canaries;
use crate::config::{Config, LogLevel, Marks, homes_in_passwd, missing_closed, root_spec, with_real_paths};
use crate::connector::{Connector, drain_until};
use crate::consumers;
use crate::control::{self, Kept, Msg, Sessions, socket};
use crate::decide::{self, Asked};
use crate::fanotify::{FAN_EVENT_ON_CHILD, FAN_OPEN_EXEC_PERM, FAN_OPEN_PERM, Group, Unopened, dev_ino, path_of, unlinked};
use crate::feed::{self, Feed};
use crate::logging::{self, Log, Records};
use crate::marks;
use crate::membership::Hierarchy;
use crate::notes::{self, Act, Held, HeldFile, NotifyGroup};
use crate::opener;
use crate::procfs::{Proc, Reader};
use crate::procs::{Opened, Procs, Writer, token};
use crate::report;
use crate::script_reads;
use crate::selfprotect;
use policy::persist::Projects;
use crate::stats::Latency;
use crate::step::{Behind, DRAIN_FOR, Drain, Moves, OneBatch, Part, Steps, Turns};
use crate::watchdog::{Ending, LateAnswers, Responder, Watch, Watchdog};
use crate::wire::{self, Request};

mod stand_in;

/// How often the homes are walked again for credentials made since.
const RESCAN_EVERY: Duration = Duration::from_secs(5);
/// How long the worker waits for an event before it reads the connector
/// anyway, so its socket never fills while nothing is opened.
const IDLE_DRAIN: Duration = Duration::from_millis(50);
/// The folder of root's alone that holds the name of Guard's cgroup
/// hierarchy since this boot, and where it is mounted for a moment at the
/// start (`membership.rs`).
const LINEAGE_DIR: &str = "/run/guard-linux-lineage";
/// How often the sessions' empty cgroups are removed.
const SWEEP_EVERY: Duration = Duration::from_secs(10);

/// What the log says when Guard's cgroup hierarchy cannot be had, with why
/// after it; `guard-setup.sh status` looks for these words.
const LINEAGE_ALONE: &str = "SESSIONS ARE HELD BY LINEAGE ALONE: no cgroup hierarchy of Guard's could be had, \
     so a child a session makes with CLONE_PARENT, or an orphan read again from /proc, can leave its session";

/// Guard's cgroup hierarchy, if it could be opened, and when its empty
/// cgroups were last removed.
struct Membership {
    hierarchy: Option<Hierarchy>,
    swept: Instant,
    /// When the fail-closed path last answered each process's events, on
    /// the connector's clock.
    late: Arc<LateAnswers>,
    /// The BPF programs' window map, while they run (`outside/`).
    window: Option<crate::outside::keep::WindowMap>,
    /// And the listen program's records, for a remote login's root once
    /// it is moved (`keep::ListenersMap`).
    listeners: Option<crate::outside::keep::ListenersMap>,
    /// And their lineage map, which says how far lineage is applied, so
    /// that a process whose fork or exec is not yet applied is judged
    /// strict by the place and R-022's programs.
    lineage: Option<crate::outside::keep::LineageMap>,
    /// The parts of the BPF layer stopped, for the status.
    stopped: Arc<crate::outside::load::Stopped>,
    /// R-014's keeper of each outermost session's slot and project, while
    /// Guard's BPF maps are there (`outside/bulk.rs`); the sessions map's
    /// sink holds it too. And the judge of build folders, which an open
    /// for writing below one not judged yet asks.
    bulk: Option<crate::outside::run::Bulk>,
    judges: Option<crate::outside::run::Judges>,
    /// The count of changes by agents started in a home folder or above,
    /// which are told of and never refused (`wide.rs`).
    wide: Option<crate::wide::Watch>,
    /// The exposed kind, with its switch on (`exposed.rs`): its part of the
    /// worker; the exposed program's records, where it runs; and the way to
    /// ask its listing thread for a listing at once.
    exposed: Option<crate::exposed::Worker>,
    listens: Option<crate::outside::run::Listens>,
    list_now: Option<mpsc::SyncSender<()>>,
    /// The report's counts of listeners marked and listens lost.
    shared: Option<Arc<report::Shared>>,
    /// The moves the last drain asked for that are not made yet, and what
    /// else it left, with how far lineage has reached.
    moves: Moves,
    drain: Drain<Got>,
    /// Process events were lost, or a read of them failed, since the folders
    /// sessions made were last told so (`Folders::lost`).
    missed: bool,
}

/// What a read of the connector keeps for the worker (`step::Drain`).
#[derive(Default)]
struct Got {
    /// When its read began, in ticks since the boot.
    from: Option<u64>,
    /// With the exposed switch on, what it read that is not applied yet, and
    /// what the listens applied came to.
    steps: std::collections::VecDeque<crate::exposed::Step>,
    heard: Vec<(crate::outside::listens::Listen, crate::exposed::Outcome)>,
}

/// The worker's part in a drain of the connector (`step::Drain::go_on`).
struct Working<'a> {
    connector: &'a Connector,
    procs: &'a mut Procs<Proc>,
    membership: &'a mut Membership,
    counters: &'a Counters,
    log: &'a Log,
}

impl Membership {
    /// Say to the BPF programs that lineage is applied before `applied`, its
    /// moves made and its window map written, so that they judge by its stamp
    /// no process applied since. The overseer says it again each second, since
    /// the programs take no word older than `progs::LIVE_NS`.
    fn say_lineage(&mut self, applied: u64, counters: &Counters, log: &Log) {
        let Some(l) = &mut self.lineage else { return };
        let applied = applied.max(l.applied());
        match crate::watchdog::contained(|| l.say(applied, monotonic_ns())) {
            Ok(Some(e)) => log.warning(e),
            Ok(None) => {}
            Err(e) => {
                // The word withdrawn, so no process is judged by a stamp
                // the daemon no longer applies; said in the status too.
                crate::outside::keep::give_up();
                counters.outside_stopped.add(::control::protocol::OUTSIDE_STOPPED_LINEAGE);
                log.warning(format!("{}: {e}", crate::outside::run::LINEAGE_STOPPED));
                self.lineage = None;
            }
        }
    }

    /// Move each process lineage asks for into its session's cgroup, timing
    /// each move on the connector's clock; now and then, remove the empty
    /// ones. Gives whether every move is made: once `more_time`, asked after
    /// each, says no, the rest are left to the next call, and nothing else is
    /// done. `each` is called as each write to a cgroup returns.
    fn reconcile(&mut self, procs: &mut Procs<Proc>, log: &Log, each: &mut dyn FnMut(), more_time: &mut dyn FnMut() -> bool) -> bool {
        let Membership { hierarchy: Some(h), moves, listeners, late, .. } = self else { return true };
        let done = moves.go_on(
            procs,
            |procs, j| {
                // Still the process lineage meant, by its start: a pid given
                // to another since is passed over.
                if Proc.alive(j.pid).map(|a| a.start) != j.start {
                    return;
                }
                match h.join(&j.path, j.pid, j.beside.as_deref(), each) {
                    Ok(said) => {
                        // What the BPF programs' sessions map could not take,
                        // said loudly: such a session is judged the strict way.
                        for w in said {
                            log.warning(w);
                        }
                        if Proc.alive(j.pid).map(|a| a.start) != j.start {
                            log.warning(format!("pid {} was given to another process while it was moved into {}", j.pid, j.path));
                        }
                        procs.joined(&j, monotonic_ns(), late.last_for(j.pid));
                        // A remote login's root, sshd's process for the login,
                        // may have listened before this move, as for an agent
                        // forwarded in, and been recorded as outside every
                        // session: those records go, so that its own
                        // processes reach what it listens on and other
                        // sessions are judged by its session.
                        if j.remote_root()
                            && let Some(l) = &*listeners
                        {
                            match crate::watchdog::contained(|| l.forget_held_by(j.pid)) {
                                Ok(Ok(0)) => {}
                                Ok(Ok(n)) => log.info(format!("remote login {}, pid {}: {n} of its listeners recorded outside every session before its move are judged by its session now", j.path, j.pid)),
                                Ok(Err(e)) => log.warning(format!("remote login {}, pid {}: {e}, so its own processes may be refused what it listens on", j.path, j.pid)),
                                Err(e) => log.warning(format!("remote login {}, pid {}: {e}", j.path, j.pid)),
                            }
                        }
                    }
                    // Ended meanwhile.
                    Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {}
                    Err(e) => {
                        procs.join_failed(&j);
                        log.warning(format!(
                            "could not move pid {} into its session's cgroup {}, so it is held by lineage alone: {e}",
                            j.pid, j.path
                        ));
                    }
                }
            },
            &mut *more_time,
        );
        if !done {
            return false;
        }
        // How long each remote login's root ran outside its cgroup after its
        // change of account.
        for (pid, ns) in procs.moved_after_account.drain(..) {
            log.info(format!("remote login's root, pid {pid}, moved into its session {} us after its change of account", ns / 1000));
        }
        // The cgroups a join removed at a session's bound, forgotten by
        // lineage as the sweep's are.
        let gone = h.take_gone();
        if !gone.is_empty() {
            procs.forget_paths(&gone);
        }
        // The BPF programs read sessions from the cgroups: each process
        // judged in a session before its move is in their window map, with
        // its start, and its session's cgroup, depth and flags, so that the
        // window's session is taken over its cgroup's when deeper, until
        // it is moved.
        if let Some(w) = &mut self.window {
            let mut entries = Vec::new();
            for pid in procs.unmoved() {
                let Some(start) = Proc.alive(pid).map(|a| a.start) else { continue };
                let tag = procs.tag(pid).1;
                let session = tag.as_ref().and_then(|t| procs.session_cgroup(&t.session)).and_then(|p| h.id_of(&p));
                entries.push((pid, crate::outside::reads::window_entry(start, session, tag.as_ref())));
            }
            // The BPF layer's: a panic in it ends the window map's keeping
            // alone.
            match crate::watchdog::contained(|| w.sync(&entries)) {
                Ok(errors) => {
                    for e in errors {
                        log.warning(format!("the BPF programs' window map could not be kept: {e}"));
                    }
                }
                Err(e) => {
                    self.stopped.add(::control::protocol::OUTSIDE_STOPPED_WINDOW);
                    log.warning(format!("{}: {e}", crate::outside::run::WINDOW_STOPPED));
                    self.window = None;
                }
            }
        }
        let due = self.swept.elapsed() >= SWEEP_EVERY;
        if due || h.sweeping() {
            procs.forget_paths(&h.sweep(more_time));
        }
        if due {
            self.swept = Instant::now();
            // Far older than any window still open.
            self.late.prune(monotonic_ns().saturating_sub(60_000_000_000));
        }
        true
    }
}

/// What the log says when the remote kind's own reader of the connector
/// stops or cannot start: a login's root is then moved at the worker's next
/// read, up to the idle drain later.
const REMOTE_WAKE_STOPPED: &str = "a remote login's root is moved only at the worker's next read of the connector, up to 50 ms after its change of account, since its own reader stopped";

/// The remote kind's own reader of the connector: a second subscription, which
/// sees every event the worker's does, wakes the worker for each change of
/// account that may be a login's, its time put in `latch`, one message for
/// every run of them until the worker takes them. What it drops is no loss: the
/// worker's own subscription is the record.
fn remote_wake(tx: &mpsc::Sender<Msg>, latch: &crate::procs::WakeLatch, privsep: Option<u32>, log: &Log) {
    let c = match Connector::open_beside(1 << 20) {
        Ok(c) => c,
        Err(e) => {
            log.warning(format!("{REMOTE_WAKE_STOPPED}: {e}"));
            return;
        }
    };
    loop {
        if let Err(e) = c.wait() {
            log.warning(format!("{REMOTE_WAKE_STOPPED}: {e}"));
            return;
        }
        let mut at = None;
        c.drain(|ev, ts| {
            if crate::procs::wakes_for_login(&ev, privsep) {
                at = Some(ts);
            }
        });
        if let Some(ts) = at
            && latch.raise(ts)
            && tx.send(Msg::Wake).is_err()
        {
            return;
        }
    }
}

/// The time on the clock the connector's events carry, `CLOCK_MONOTONIC`,
/// in nanoseconds.
pub fn monotonic_ns() -> u64 {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: fills a timespec this function owns.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
    u64::try_from(t.tv_sec).unwrap_or(0).saturating_mul(1_000_000_000).saturating_add(u64::try_from(t.tv_nsec).unwrap_or(0))
}

/// The notification group for R-013's renames and links, the files it
/// holds, the places it knows by inode, and a buffer to read into
/// (`notes.rs`). Kept by the worker alone.
struct Notes {
    group: NotifyGroup,
    held: Held,
    known: notes::Known,
    /// The files scripts may not read (R-022) known by their files, so
    /// that one given another name stays refused (`script_reads.rs`), and
    /// the real homes their names are judged in.
    secrets: notes::Known,
    homes: Arc<script_reads::Homes>,
    dirs: notes::DirPaths,
    /// The folders sessions made themselves (R-013).
    folders: crate::folders::Folders,
    buf: Vec<u8>,
    /// The record's writer, on a thread of its own, and whether it is still
    /// writing the last holds given it.
    saver: mpsc::SyncSender<Vec<HeldFile>>,
    saving: Arc<std::sync::atomic::AtomicBool>,
    /// Notes in a place whose writer was not yet known while the connector
    /// was behind, each with its file's device and inode and its path: an
    /// open of one waits refused until it is judged. And notes of folders, and
    /// what is judged by them (`folders.rs`).
    deferred: crate::folders::Kept<Waiting>,
    /// What the fail-closed path refuses, as last given, and the holds'
    /// version it was given at.
    view: Arc<Mutex<notes::HeldView>>,
    view_version: u64,
    /// Whether the last drain stopped at its bound with notes still unread.
    left: bool,
    /// File systems a note named that this group did not mark, said once.
    unmatched: std::collections::HashSet<[u8; 8]>,
    /// This daemon's own mounts, by identifier, and when last read.
    mounts: std::collections::HashSet<u64>,
    mounts_read: Instant,
    /// The uses of the volumes judged under R-036 that the reader found,
    /// and what each session was told of them (`volfollow.rs`).
    volumes: crate::volumes::Judge,
    /// How a rename or link of a name like Guard's command into a folder on
    /// the PATH is judged (R-038).
    lookalike: policy::footholds::Setting,
    /// The decision log's level, and how many creates of each session it
    /// may record in a second, which only level `all` keeps.
    level: LogLevel,
    creates: decide::CreateBudget,
    /// R-044: its setting, the records it has told and counts, shared with
    /// the worker's opens, and the report's blocks, a removal told being one.
    trace_setting: policy::footholds::Setting,
    traces: Arc<Mutex<crate::traces::State>>,
    /// Which sessions have been told of a file that installing a package
    /// changes too (`policy::packaged`), shared with the worker's opens.
    packaged: Arc<Mutex<policy::persist::Told>>,
    /// The files each session gave one new ending (R-014).
    renames: crate::renames::Renames,
    shared: Arc<report::Shared>,
}

/// A note kept for a writer lineage did not know yet, with its file's
/// handle as an opened file's is read, so an open of a file given its
/// inode's number later is not refused for it. Its writer is looked up by
/// process number again when it is judged.
struct Waiting {
    note: notes::Note,
    key: Option<(u64, u64)>,
    fid: Option<notes::Fid>,
    path: Option<String>,
    /// Its writer was not known when it was kept.
    unplaced: bool,
}

impl Notes {
    /// Whether whose each folder is now is known: no note is unread, and none
    /// of a folder kept.
    fn all_read(&self) -> bool {
        !self.left && !self.deferred.holds_folders()
    }
}

/// The most notes read in one drain, so that a session making names fast
/// cannot keep the worker from the opens waiting.
const NOTES_PER_DRAIN: usize = 4_096;

/// The most entries of a folder put in place looked at; past it, the
/// folder is moved aside.
const WALK: usize = 131_072;

/// The most entries the start's walk of the places looks at.
const START_WALK: usize = 262_144;
/// The most entries looked at in a folder put, outside every session, where
/// an agent's own program is kept.
const PROGRAM_WALK: usize = 16_384;
/// The most entries looked at in the homes, at the start, for those programs.
const PROGRAMS_WALK: usize = 65_536;

/// The session names given to a change no session's process is known to
/// have made, judged as an install script's: a writer lineage cannot name, and
/// the user's service manager making a link while a session runs.
const UNKNOWN_WRITER: &str = "unknown-writer";
const SERVICE_MANAGER: &str = "user-service-manager";

/// A session that stands for a writer no session's process is known to be.
fn strict_tag(session: &str) -> AgentTag {
    AgentTag { kind: AgentKind::InstallScript, session: session.to_owned(), root_token: token(0, 0), outer: None }
}

#[derive(Default)]
struct Counters {
    events: AtomicU64,
    opens: AtomicU64,
    execs: AtomicU64,
    in_session: AtomicU64,
    refused: AtomicU64,
    own: AtomicU64,
    lost: AtomicU64,
    /// What the BPF programs refused, would have refused in observe mode,
    /// and told, and the lines and records held back by their limits.
    outside_refused: AtomicU64,
    outside_told: AtomicU64,
    outside_held: AtomicU64,
    /// Their records not told: dropped by the programs' own limit, by a
    /// full ring buffer or by a full queue.
    outside_dropped: AtomicU64,
    /// Records the daemon's own limits held back, and the queue that counts
    /// the rest of what the programs left no record of, for the status.
    outside_limited: AtomicU64,
    outside_queue: std::sync::OnceLock<Arc<crate::outside::queue::Queue>>,
    /// Opens and runs of a process that could not be read, refused, or in
    /// observe mode to be, from paths alone: no record is made of one.
    unplaced_refused: AtomicU64,
    /// The runs the kernel skipped of the programs that refuse attached as
    /// tracing programs, since the start, and their groups.
    outside_skipped: Arc<crate::outside::load::Skips>,
    /// The parts of the BPF layer stopped, for the status.
    outside_stopped: Arc<crate::outside::load::Stopped>,
    /// Scripts' opens that waited for notes left unread for R-022 alone,
    /// the microseconds they waited in all, and those decided with notes
    /// still left.
    reads_catch_ups: AtomicU64,
    reads_catch_up_us: AtomicU64,
    reads_catch_up_left: AtomicU64,
    /// For the fail-closed path: the procs windows the worker
    /// kept at its last drain, and the time, in clock ticks after boot,
    /// before which every process event was applied, set only by a drain
    /// that read the connector to its end and lost none. 0 until one has.
    windows_kept: AtomicUsize,
    lineage_to: AtomicU64,
}

impl Counters {
    /// The records of the programs in the kernel that were lost: none where
    /// there are no programs, None where it is not known.
    fn kernel_lost(&self) -> Option<u64> {
        self.outside_queue.get().map_or(Some(0), |q| q.lost())
    }

    /// The records the programs' limit and the daemon's left out.
    fn held_back(&self) -> u64 {
        self.outside_limited.load(Ordering::Relaxed).saturating_add(self.outside_queue.get().map_or(0, |q| q.held_back()))
    }

    /// The refusals from paths alone, observe mode's too, which leave none:
    /// the watchdog's, and those of a process that could not be read.
    fn refused_unrecorded(&self, watchdog: &Watchdog) -> u64 {
        watchdog.refused.load(Ordering::Relaxed).saturating_add(self.unplaced_refused.load(Ordering::Relaxed))
    }
}

/// What the watchdog's overseer does, on its own thread.
struct Overseer {
    watchdog: Arc<Watchdog>,
    log: Log,
    ending: Arc<crate::watchdog::Ending>,
    /// Whether a stand-in could stand in for this daemon (`stand_in::run`).
    standable: bool,
    stand_in_pid: Arc<std::sync::atomic::AtomicU32>,
    behind: Behind,
    /// When it last said lineage's word again.
    again: Instant,
}

impl crate::watchdog::Oversees for Overseer {
    fn each(&mut self) {
        let now = Instant::now();
        if now.saturating_duration_since(self.again) < Duration::from_secs(1) {
            return;
        }
        self.again = now;
        let ns = monotonic_ns();
        let programs = crate::outside::keep::say_again(ns);
        let (waiting, work) = (self.watchdog.waiting.load(Ordering::Relaxed), self.watchdog.work.load(Ordering::Relaxed));
        if let Some(line) = self.behind.look(now, self.watchdog.lineage_behind(ns), waiting, work, programs) {
            self.log.warning(line);
        }
    }

    fn before(&mut self, stall: crate::watchdog::Stall) {
        if crate::cover::covers(stall, self.standable) {
            let stands = stand_in::ahead(&self.ending, &self.stand_in_pid);
            self.log.info(format!(
                "{}: {}",
                self.watchdog.said(stall),
                if stands {
                    "a stand-in refuses the sessions it knows their files until the next start"
                } else {
                    "no stand-in stands yet, so until one does or the next start nothing is refused but by Guard's BPF programs, where they run"
                }
            ));
        }
    }

    fn end(&mut self, stall: crate::watchdog::Stall) {
        crate::watchdog::end_daemon(
            &self.ending,
            || {
                crate::outside::keep::withdraw();
                self.log.info(format!("{}; exiting so systemd starts guardd-linux again", self.watchdog.said(stall)));
            },
            || {
                std::thread::sleep(Duration::from_millis(100));
                std::process::exit(1);
            },
        );
    }

    fn went_on(&mut self, stall: crate::watchdog::Stall) {
        crate::cover::end(Path::new(LINEAGE_DIR));
        // Nothing of the stand-in's is let through once it is told to end.
        self.stand_in_pid.store(0, Ordering::Release);
        self.log.info(format!("{}, but went on before the exit, so guardd-linux goes on", self.watchdog.said(stall)));
    }

    fn turned(&mut self, from: crate::watchdog::Stall, to: crate::watchdog::Stall) {
        self.log.info(format!("{}, and is no longer, but guardd-linux is stuck still: {}", self.watchdog.said(from), self.watchdog.said(to)));
    }
}

/// The fail-closed path on the watchdog's thread.
struct FailClosed {
    group: Arc<Group>,
    index: Arc<Mutex<Index>>,
    /// Guard's own files by inode and identity (R-008's Linux form).
    guard_inodes: Arc<Mutex<Vec<selfprotect::GuardFile>>>,
    idents: Arc<Idents>,
    roots: Vec<RootRule>,
    /// The paths closed to sessions (R-026), refused here to anyone once
    /// the longer hold has passed.
    closed: Vec<String>,
    /// Every file an environment variable has ever located as a
    /// credential (R-032) in any session this daemon has opened, refused
    /// here to anyone, published by the worker.
    located: Arc<Mutex<Vec<wire::LocatedFile>>>,
    /// The groups a set-group-ID program is judged by, for R-027.
    gids: policy::privilege::Gids,
    /// R-101's setting, which decides whether a late open of one of the
    /// machine's keys is refused to a requester not shown outside.
    system_secrets: policy::footholds::Setting,
    /// What the worker holds, if it holds any.
    held: Option<Arc<Mutex<notes::HeldView>>>,
    /// The files scripts may not read the worker knows by their files, its own
    /// map, if it knows any.
    secrets: Option<notes::KnownView>,
    /// The real homes R-022's names are judged in.
    homes: Arc<script_reads::Homes>,
    /// The worker's counters, for its kept windows and how far lineage is
    /// current, and the name of Guard's cgroup hierarchy if it has one,
    /// which show a late reader outside every session.
    counters: Arc<Counters>,
    hierarchy: Option<String>,
    mode: Mode,
    log: Log,
    /// When this path last answered each process's events, on the
    /// connector's clock: a session's root whose own event it answered may
    /// have run before its move (`procs.rs`).
    late: Arc<LateAnswers>,
    /// The hierarchy's lists, walked for a thread whose cgroup file cannot
    /// be read, kept and bounded.
    members: Mutex<script_reads::MemberCache>,
}

impl FailClosed {
    /// The fail-closed path's answer to a late open, from the event alone.
    fn open(&self, w: &Watch, path: Option<&OsStr>) -> decide::Late {
        let key = dev_ino(w.fd);
        let alias = key
            .and_then(|k| credential_at(&self.index, &self.idents, w.fd, k))
            .or_else(|| identity_named(&self.index, path.map(OsStrExt::as_bytes)))
            .map(|a| a.0);
        let located = self.located.lock().unwrap_or_else(PoisonError::into_inner);
        decide::late_open(path.map(OsStrExt::as_bytes), key, alias, &self.closed, &located)
    }

    /// Whether a late open writes one of Guard's files, by its name or its
    /// inode, which R-008's Linux form refuses a session, as the opening
    /// thread's own system call says: one file read.
    fn guard_write(&self, w: &Watch, path: Option<&OsStr>) -> bool {
        let by_inode = || dev_ino(w.fd).is_some_and(|k| is_guard_file(&self.guard_inodes, w.fd, k));
        (path.is_some_and(|p| policy::tamper::is_guard_linux(p.as_bytes())) || by_inode()) && selfprotect::open_writes(w.fd, w.tid, self.once(w))
    }

    /// Whether the opener of a late open is read once and never again: as the
    /// daemon ends, or where the watchdog's thread has spent its share and the
    /// opener is in a session. The developer's own is read again whatever
    /// sessions' took, and so is every one where no hierarchy tells them apart.
    fn once(&self, w: &Watch) -> bool {
        w.last || (w.brief && self.hierarchy.is_some() && self.in_session(selfprotect::tgid_of(w.tid).unwrap_or(w.tid), w.tid))
    }

    /// Whether the opened file is one scripts may not read that the worker
    /// knows by its file, whatever name the event's mount gives it: its device
    /// and inode and its handle, read from the event's descriptor, which opens
    /// nothing.
    fn secret_known(&self, w: &Watch) -> bool {
        self.secrets.as_ref().is_some_and(|v| v.knows(dev_ino(w.fd), || notes::handle_of(w.fd)))
    }

    /// Whether the thread that asked counts as in a session, at a place the
    /// late path refuses only to one: by its line in
    /// Guard's hierarchy, which a session's every process inherits, or where
    /// that cannot be read by the hierarchy's own lists, each walk kept a
    /// moment and bounded ([`script_reads::MemberCache`]); outside only on
    /// the root with lineage current for it, and in one wherever it cannot
    /// be told ([`script_reads::late_in_session`]).
    fn in_session(&self, pid: u32, tid: u32) -> bool {
        let Some(name) = self.hierarchy.as_deref() else { return true };
        let cgroup = std::fs::read(format!("/proc/{pid}/task/{tid}/cgroup")).ok();
        let started = std::fs::read(format!("/proc/{pid}/stat")).ok().and_then(|s| crate::procfs::parse_stat_alive(&s)).map(|a| a.start);
        let at = cgroup
            .as_deref()
            .and_then(|c| crate::membership::path_in(c, name))
            .or_else(|| {
                let mut members = self.members.lock().unwrap_or_else(PoisonError::into_inner);
                members.find((pid, started), Instant::now(), || crate::membership::find_member(&crate::procfs::task_ids(pid)))
            });
        let windows = self.counters.windows_kept.load(Ordering::Acquire);
        let to = self.counters.lineage_to.load(Ordering::Acquire);
        script_reads::late_in_session(at.as_deref(), windows, started, (to != 0).then_some(to))
    }

    /// Whether the thread that asked is shown to be outside every session,
    /// so that its late read of a file scripts may not read is let through: its
    /// line in Guard's hierarchy is the root, the worker kept no window at its
    /// last drain, and its process started before every process event was
    /// applied (`script_reads::shown_outside`). Read cheaply: two small files
    /// of `/proc` and two counters, and only for a late read R-022 names. Its
    /// cgroup is read first, so a root the worker moves meanwhile is seen moved
    /// or its window counted.
    fn shown_outside(&self, pid: u32, tid: u32) -> bool {
        let Some(name) = self.hierarchy.as_deref() else { return false };
        let cgroup = std::fs::read(format!("/proc/{pid}/task/{tid}/cgroup")).ok();
        let windows = self.counters.windows_kept.load(Ordering::Acquire);
        let to = self.counters.lineage_to.load(Ordering::Acquire);
        let started = std::fs::read(format!("/proc/{pid}/stat")).ok().and_then(|s| crate::procfs::parse_stat_alive(&s)).map(|a| a.start);
        script_reads::shown_outside(cgroup.as_deref(), Some(name), windows, started, (to != 0).then_some(to))
    }
}

impl Responder for FailClosed {
    /// An open refused here only for a closed path waits for the worker
    /// until `watchdog::HOLD`, so the runner's own and the forwarder's are
    /// not refused for a slow worker alone; and so do a run of a program
    /// that could raise privilege (R-027), an open that writes one of
    /// Guard's files (R-008), an open of a file scripts may not read
    /// (R-022) and of one of the machine's keys (R-101), the last two unless
    /// the asker is shown outside every session, so the developer's own
    /// `sudo`, installer and shell history are not either.
    fn hold(&self, w: &Watch) -> bool {
        if w.mask & FAN_OPEN_EXEC_PERM != 0 {
            return selfprotect::exec_run(w.fd, None, self.gids).raises();
        }
        let path = path_of(w.fd);
        let pid = selfprotect::tgid_of(w.tid).unwrap_or(w.tid);
        // And a read of a file scripts may not read (R-022), by its name, or
        // a key of the machine's own (R-101), unless its process is shown
        // outside every session, whose read is let through at once.
        decide::late_waits(
            self.open(w, path.as_deref()),
            self.system_secrets,
            || self.shown_outside(pid, w.tid),
            || self.guard_write(w, path.as_deref()),
            || decide::secret_late_in(&self.homes, path.as_deref().map(OsStrExt::as_bytes), || self.secret_known(w)),
        )
    }

    /// An open of a credential, or a run of an agent.
    fn hold_at_start(&self, w: &Watch) -> bool {
        let path = path_of(w.fd);
        if w.mask & FAN_OPEN_EXEC_PERM != 0 {
            return decide::late_exec(&self.roots, path.as_deref().and_then(OsStr::to_str), &selfprotect::exec_run(w.fd, None, self.gids));
        }
        self.open(w, path.as_deref()) == decide::Late::Refuse
    }

    fn late(&self, w: &Watch) -> bool {
        let path = path_of(w.fd);
        // The process of the thread that asked (`FAN_REPORT_TID`), whose
        // threads say whether a place is opened to write, which the late
        // answers are kept by and the line names.
        let pid = selfprotect::tgid_of(w.tid).unwrap_or(w.tid);
        let exec = w.mask & FAN_OPEN_EXEC_PERM != 0;
        // A held file, to anyone, as the worker would answer.
        let held = self.held.as_ref().is_some_and(|v| {
            v.lock().unwrap_or_else(PoisonError::into_inner).refuses_path(dev_ino(w.fd), || notes::handle_of(w.fd), path.as_deref(), || {
                exec || opener::access_late(w.fd, pid, Some(w.tid), self.once(w)).writes()
            })
        });
        // Asked only at a place refused late only to a session; a write let
        // through for its requester being shown outside every one is said.
        let outside = std::cell::Cell::new(false);
        let in_session = || {
            let known = self.in_session(pid, w.tid);
            outside.set(!known);
            known
        };
        let deny = held || if exec {
            let run = selfprotect::exec_run(w.fd, None, self.gids);
            decide::late_exec(&self.roots, path.as_deref().and_then(OsStr::to_str), &run)
        } else {
            self.open(w, path.as_deref()).refused(self.system_secrets, || self.shown_outside(pid, w.tid))
                || self.guard_write(w, path.as_deref())
                || decide::late_planting(path.as_deref().map(OsStrExt::as_bytes), || opener::access_late(w.fd, pid, Some(w.tid), self.once(w)), in_session)
                || (decide::late_secret_in(&self.homes, path.as_deref().map(OsStrExt::as_bytes), || self.secret_known(w), || opener::reads_late(w.fd, pid, Some(w.tid), self.once(w)))
                    && !self.shown_outside(pid, w.tid))
        };
        let enforce = deny && self.mode == Mode::Enforce;
        // The process of the thread that asked (`FAN_REPORT_TID`), which
        // the late answers are kept by and the line names.
        let pid = selfprotect::tgid_of(w.tid).unwrap_or(w.tid);
        // Before the answer, so no process it lets go can run unseen by it.
        self.late.note(pid, monotonic_ns());
        let _ = self.group.respond(w.fd, !enforce);
        // Each refusal is said; the rest are counted in the stats line. What
        // was opened, and whose, only where the records go to the journal
        // too (`Log::late`).
        if deny {
            // A path a session chose, made visible; the line names the process,
            // which the CI action reads (`parseLate`).
            let path = path.as_deref().map_or_else(|| "(unknown)".to_owned(), |p| crate::telling::visible(p.as_bytes()));
            self.log.late(w.mask & FAN_OPEN_EXEC_PERM != 0, pid, &path, w.read_at.elapsed().as_millis(), enforce);
        } else if outside.get() {
            let path = path.as_deref().map_or_else(|| "(unknown)".to_owned(), |p| crate::telling::visible(p.as_bytes()));
            self.log.session_line(
                format!("late: pid {pid} {path} written, let through from the fail-closed path, its process not known to be in a session"),
                "late: a write of a place refused late only to a session let through from the fail-closed path",
            );
        }
        deny
    }

    fn release(&self, fd: i32) {
        // SAFETY: an event's descriptor, closed once, by its one owner.
        unsafe { libc::close(fd) };
    }

    fn first_late(&self) {
        self.log.first_late();
    }
}

/// The consumers: those `--consumer` gives, and those the consumers file
/// holds, when one is named and can be taken; each line it left out, or why
/// none was taken, is said.
fn all_consumers(config: &Config, log: &Log) -> Vec<Consumer> {
    let mut all = config.consumers.clone();
    let Some(path) = &config.consumers_file else {
        return all;
    };
    match consumers::load_from_disk(path) {
        Ok(loaded) => {
            for note in loaded.notes {
                log.warning(format!("consumers file {path}: {note}"));
            }
            log.info(format!("consumers file {path}: {} taken", loaded.consumers.len()));
            for c in loaded.consumers {
                if !all.contains(&c) {
                    all.push(c);
                }
            }
        }
        Err(why) => log.warning(format!("consumers file not taken, so no consumer binds from it: {why}")),
    }
    all
}

/// The SSH agent's clients, `ssh` by its file (`agent_ask.rs`): those
/// `--agent-client` gives, and those the agent clients file holds, as the
/// consumers file is taken.
fn all_agent_clients(config: &Config, log: &Log) -> Vec<Consumer> {
    let mut all = config.agent_clients.clone();
    let Some(path) = &config.agent_clients_file else {
        return all;
    };
    match consumers::load_agent_clients_from_disk(path) {
        Ok(loaded) => {
            for note in loaded.notes {
                log.warning(format!("agent clients file {path}: {note}"));
            }
            log.info(format!("agent clients file {path}: {} taken", loaded.consumers.len()));
            for c in loaded.consumers {
                if !all.contains(&c) {
                    all.push(c);
                }
            }
        }
        Err(why) => log.warning(format!("agent clients file not taken, so no session's ssh uses the SSH agent from it: {why}")),
    }
    all
}

/// The Secret Service items each consumer owns, from the file
/// `--secret-items-file` names, taken as the consumers file is; none, and
/// so every session refused the Secret Service, when it names none or the
/// file cannot be taken, which is said.
fn all_secret_items(config: &Config, log: &Log) -> Vec<crate::secret_items::Mapped> {
    let Some(path) = &config.secret_items_file else {
        return Vec::new();
    };
    match crate::secret_items::load_from_disk(path) {
        Ok(loaded) => {
            for note in loaded.notes {
                log.warning(format!("secret items file {path}: {note}"));
            }
            loaded.mapped
        }
        Err(why) => {
            log.warning(format!("secret items file not taken, so every session is refused the Secret Service: {why}"));
            Vec::new()
        }
    }
}

/// What the mapping lets through, in words, for the log.
fn secret_items_words(mapped: &[crate::secret_items::Mapped]) -> String {
    if mapped.is_empty() {
        return "no Secret Service item is mapped to a credential's own tool, so every session is refused the Secret Service".to_owned();
    }
    let mut names: Vec<&str> = mapped.iter().map(|m| m.consumer.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    format!("{} Secret Service mappings, for {}: a session reaches their items only through each one's own tool, bound by its file", mapped.len(), names.join(", "))
}

/// Say which programs may use the SSH agent from a session, and whether
/// each file is the one recorded, hashing each once here, as for the
/// consumers.
fn tell_agent_clients(binder: &mut Binder<ProcFiles>, clients: &[Consumer], log: &Log) {
    if clients.is_empty() {
        return;
    }
    let names: Vec<String> = clients.iter().map(|c| c.name.clone()).collect();
    log.info(format!("SSH agent clients bound by their file, for the agent alone: {}", names.join(", ")));
    for (_, line) in binder.tool_states(clients) {
        log.info(format!("agent client {}", line.strip_prefix("consumer ").unwrap_or(&line)));
    }
    for note in binder.take_notes() {
        log.info(note);
    }
}

/// The homes to guard: those given, and those in `/etc/passwd`, placed by the
/// mount table before any is looked at: those on local file systems, which
/// the start marks and walks, and those on a share, or reached through a
/// link to one, each with its file system's type, which it does not look at
/// (`shares.rs`).
fn homes_placed(config: &Config, table: &crate::shares::Table) -> (Vec<String>, Vec<(String, String)>) {
    let mut h = config.homes.clone();
    h.extend(homes_in_passwd(&std::fs::read_to_string("/etc/passwd").unwrap_or_default()));
    h.sort();
    h.dedup();
    let (mut local, mut shared) = (Vec::new(), Vec::new());
    for p in h {
        match crate::shares::place(table, &crate::shares::RealFs, &p) {
            crate::shares::Placed::Local { dir: true, .. } => local.push(p),
            crate::shares::Placed::Share(at) => shared.push((p, table.type_of(&at))),
            _ => {}
        }
    }
    (local, shared)
}

/// The real homes for what scripts read (R-022), placed as the homes are:
/// those on local file systems, which the start walks, and each with its
/// real path; and each with its real path for the names a script's read is
/// judged by, those on a share by their names alone.
fn reads_homes_placed(config: &Config, table: &crate::shares::Table) -> (Vec<String>, Vec<(String, String)>) {
    let (mut local, mut pairs) = (Vec::new(), Vec::new());
    for h in script_reads::walk_homes(&std::fs::read_to_string("/etc/passwd").unwrap_or_default(), &config.homes) {
        match crate::shares::place(table, &crate::shares::RealFs, &h) {
            crate::shares::Placed::Local { real, dir: true } => {
                pairs.push((h.clone(), real));
                local.push(h);
            }
            crate::shares::Placed::Share(_) => pairs.push((h.clone(), h)),
            _ => {}
        }
    }
    (local, pairs)
}

/// What a path on a share is left to: a thread of its own that may wait for
/// ever, which marks it once the share answers.
type Later = (String, String, Box<dyn FnOnce(&crate::shares::Reporter) + Send>);

/// The permission mark of the file system of `path`, on a share, made by the
/// thread that was left it.
fn mark_later(group: &Group, path: &str, mask: u64, log: &Log, r: &crate::shares::Reporter) {
    match group.mark_filesystem(path, mask) {
        Ok(()) => {
            log.info(format!("marked the file system of {path}, which is on a share, now that it answered"));
            r.marked();
        }
        Err(e) => {
            log.warning(format!("could not mark the file system of {path}, which is on a share: {e}"));
            r.failed(&e.to_string());
        }
    }
}

/// The inode mark of `path`, on a share, made by the thread that was left it.
fn mark_inode_later(group: &Group, path: &str, mask: u64, log: &Log, r: &crate::shares::Reporter) {
    match group.mark_inode(path, mask) {
        Ok(()) => {
            log.info(format!("marked {path}, which is on a share, now that it answered"));
            r.marked();
        }
        Err(e) => {
            log.warning(format!("could not mark {path}, which is on a share: {e}"));
            r.failed(&e.to_string());
        }
    }
}

/// How long one pass of the rescan is waited for, and how many may be left
/// behind at once, one for each kind of pass and home.
const RESCAN_WITHIN: Duration = Duration::from_secs(20);
const RESCAN_CALLS: usize = 16;

/// One pass of the rescan, `key` naming it, made so that a path that does not
/// answer holds nothing but this pass ([`crate::shares::Passes`]); the journal
/// is told once when it falls behind and once when it answers again.
fn rescan_pass(passes: &mut crate::shares::Passes, log: &Log, key: &str, f: impl FnOnce() + Send + 'static) {
    if let (_, Some(line)) = passes.run(&crate::telling::visible(key.as_bytes()), RESCAN_WITHIN, f) {
        log.warning(format!("the rescan of {line}"));
    }
}

/// A home on a share, made by the thread that was left it: its credentials
/// noted and marked as the start does for any home, then kept up as the
/// rescan keeps the others. It looks at the share, so it may wait for ever,
/// and nothing else waits for it.
#[allow(clippy::too_many_arguments)]
fn home_later(home: &str, index: &Arc<Mutex<Index>>, idents: &Arc<Idents>, group: &Arc<Group>, marks: Marks, mask: u64, log: &Log, r: &crate::shares::Reporter) {
    let homes = [home.to_owned()];
    let found = scan_homes(&homes, index, idents, group, marks, &crate::shares::Guard::none());
    match marks::home_standing(marks, || group.mark_filesystem(home, mask).map_err(|e| e.to_string()), found) {
        Ok(()) => {
            log.info(format!("the home {home}, which is on a share, is marked now that it answered"));
            r.marked();
        }
        Err(why) => {
            log.warning(format!("could not mark the home {home}, which is on a share: {why}"));
            r.failed(&why);
        }
    }
    loop {
        std::thread::sleep(RESCAN_EVERY);
        scan_homes(&homes, index, idents, group, marks, &crate::shares::Guard::none());
    }
}

/// Root rules by exact path name programs whose runs can be marked alone.
fn exact_root_paths(roots: &[RootRule]) -> Vec<String> {
    roots
        .iter()
        .filter_map(|r| match &r.matcher {
            Matcher::Path(p) if !p.contains('*') && r.kind.is_agent() => Some(p.clone()),
            _ => None,
        })
        .collect()
}

/// One pass of the marks for program runs alone (R-027), over the mount
/// table `info`: every file system mounted without `nosuid`, on every pass,
/// since adding a mark already there changes nothing and one mounted again
/// is a new superblock with none, each through the first of its mounts
/// whose point still leads to it, so a point that now leads elsewhere marks
/// nothing. Each mount marked is told once, and each device
/// that could not be marked is told once and tried again at the next pass.
///
/// A mount on a share may not answer, so each device is marked by a call of
/// its own on a thread that is left behind when it has not answered in
/// [`SUID_MARK_WITHIN`], at most [`SUID_ATTEMPTS_MAX`] at once and one for
/// each device at a time: the other devices are marked, and the one that
/// waits is asked again when its call has ended.
fn mark_suid_mounts(group: &Arc<Group>, attempts: &crate::shares::Attempts, told: &mut selfprotect::Told, info: &str, since: bool, log: &Log) {
    let mounts = selfprotect::suid_mounts(info);
    told.keep_only(&mounts);
    let mut marked = Vec::new();
    for (dev, ms) in selfprotect::by_device(&mounts) {
        let owned: Vec<selfprotect::SuidMount> = ms.iter().map(|m| (*m).clone()).collect();
        let (g, sent) = (Arc::clone(group), owned.clone());
        match attempts.call(dev, SUID_MARK_WITHIN, move || mark_device(&g, &sent)) {
            crate::shares::Outcome::Done((Some((i, unique)), _)) => {
                if told.marked(&owned[i], unique) {
                    marked.push(owned[i].point.clone());
                }
            }
            crate::shares::Outcome::Done((None, why)) => {
                if told.failed(ms[0]) {
                    log.warning(format!("could not mark for program runs {}, so a set-ID program there is not judged until a later pass marks it", why.join("; ")));
                }
            }
            other => {
                if told.failed(ms[0]) {
                    log.warning(format!("could not mark for program runs {}: {}, so a set-ID program there is not judged until a later pass marks it", ms[0].point, crate::shares::words(&other, SUID_MARK_WITHIN)));
                }
            }
        }
    }
    if !marked.is_empty() {
        let since = if since { ", mounted since" } else { "" };
        log.info(format!("program runs also marked on {marked:?}{since}, where set-ID bits are honoured (R-027)"));
    }
}

/// How long a device's mark for program runs is waited for before it is left
/// to finish alone, and how many such calls may be out at once.
const SUID_MARK_WITHIN: Duration = Duration::from_secs(2);
const SUID_ATTEMPTS_MAX: usize = 8;

/// The mark for program runs of one device, through the first of its mounts
/// that takes it: which, with its unique ID where the kernel gives one, and
/// why each that did not could not. It asks the file systems, so it is made
/// on a thread that may be left behind.
fn mark_device(group: &Group, mounts: &[selfprotect::SuidMount]) -> (Option<(usize, Option<u64>)>, Vec<String>) {
    let mut why = Vec::new();
    for (i, m) in mounts.iter().enumerate() {
        let tried = selfprotect::open_mount(m).and_then(|(fd, unique)| group.mark_filesystem_fd(fd.as_raw_fd(), FAN_OPEN_EXEC_PERM).map(|()| unique).map_err(|e| e.to_string()));
        match tried {
            Ok(unique) => return (Some((i, unique)), why),
            Err(e) => why.push(format!("{}: {e}", m.point)),
        }
    }
    (None, why)
}

/// The whole of a `/proc` file kept open, read again from its start, as
/// `mountinfo` is between its polls.
fn read_from_start(f: &mut std::fs::File) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    f.seek(SeekFrom::Start(0)).ok()?;
    // As bytes, made text with bytes not UTF-8 replaced, so one mount point
    // so named does not hide every mount from R-027's marking.
    let mut b = Vec::new();
    f.read_to_end(&mut b).ok()?;
    Some(String::from_utf8_lossy(&b).into_owned())
}

/// Each credential's identity, by device and inode, as the scans found it,
/// kept beside the shared `policy::Index`, which keeps none, so that on
/// Linux a file given a removed credential's number is not taken for it
/// (`credential_at`). Only keys the index still knows are kept.
type Idents = Mutex<std::collections::HashMap<(u64, u64), notes::Ident>>;

/// The index's match for the file `fd` opened, at `key`, if that file may
/// be the credential the scans found there (`decide::credential_still`).
/// The two locks are never held together.
fn credential_at(index: &Mutex<Index>, idents: &Idents, fd: i32, key: (u64, u64)) -> Option<(policy::Protected, String)> {
    let hit = index.lock().unwrap_or_else(PoisonError::into_inner).lookup(key.0, key.1).map(|(p, at)| (p, at.to_owned()));
    let known = hit.as_ref().and_then(|_| idents.lock().unwrap_or_else(PoisonError::into_inner).get(&key).cloned());
    let at = hit.as_ref().map(|h| h.1.clone()).unwrap_or_default();
    decide::credential_still(hit, known.as_ref(), || notes::ident_of(fd), || notes::names(&at, true, key))
}

/// Mark the file or folder at `path` through a descriptor opened by that
/// path, as `O_PATH`, which raises no permission event, and checked: a file
/// must be the `key` found, by device and inode, a folder a folder. The
/// mark is made through the descriptor's own name in `/proc/self/fd`, so
/// what is marked is what was checked, never a file swapped in at the path
/// meanwhile.
fn mark_checked(group: &Group, path: &str, key: Option<(u64, u64)>, mask: u64) -> bool {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let folder = if key.is_none() { libc::O_DIRECTORY } else { 0 };
    let Ok(f) = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | folder).open(path) else {
        return false;
    };
    let Ok(m) = f.metadata() else { return false };
    let checked = key.map_or(m.is_dir(), |k| m.is_file() && (m.dev(), m.ino()) == k);
    checked && group.mark_inode(&format!("/proc/self/fd/{}", f.as_raw_fd()), mask).is_ok()
}

/// A key an `IdentityFile` line names, by the path the kernel gives an
/// open: one not made when its configuration was last read is known by its
/// path alone until the next reading.
fn identity_named(index: &Mutex<Index>, path: Option<&[u8]>) -> Option<(policy::Protected, String)> {
    let path = std::str::from_utf8(path?).ok()?;
    index.lock().unwrap_or_else(PoisonError::into_inner).identity_key(path).then(|| (policy::SSH, path.to_owned()))
}

/// Walk every home, note each credential by inode, with its identity, and
/// with inode marks mark what was found. Returns how many files and
/// folders were found.
fn scan_homes(homes: &[String], index: &Mutex<Index>, idents: &Idents, group: &Group, marks: Marks, guard: &crate::shares::Guard) -> (usize, usize, usize) {
    let (mut files, mut folders, mut failed) = (0, 0, 0);
    crate::outside::kept::homes(homes);
    for home in homes {
        let found = marks::walk(home, home, guard, &crate::outside::kept::known(home));
        crate::system_secrets::note_walk(home, &found);
        crate::outside::kept::note_walk(home, &found);
        {
            let mut ix = index.lock().unwrap_or_else(PoisonError::into_inner);
            for (path, p, dev, ino) in &found.files {
                ix.note(*dev, *ino, *p, path);
            }
        }
        // Each one's identity as it is now, by an O_PATH open, which raises
        // no permission event; one whose path no longer names that inode
        // is not to be told.
        let now: Vec<((u64, u64), notes::Ident)> = found.files.iter().map(|(path, _, dev, ino)| ((*dev, *ino), notes::ident_at_key(path, (*dev, *ino)))).collect();
        idents.lock().unwrap_or_else(PoisonError::into_inner).extend(now);
        if marks == Marks::Inodes {
            for folder in found.folders.iter().filter(|f| !policy::system::busy(f)) {
                failed += usize::from(group.mark_inode(folder, FAN_OPEN_PERM | FAN_EVENT_ON_CHILD).is_err());
            }
            for (path, ..) in &found.files {
                failed += usize::from(group.mark_inode(path, FAN_OPEN_PERM).is_err());
            }
        }
        files += found.files.len();
        folders += found.folders.len();
    }
    // Only what the index still knows: it forgets the least recent, so
    // this keeps no more than it does.
    let mut ids = std::mem::take(&mut *idents.lock().unwrap_or_else(PoisonError::into_inner));
    {
        let ix = index.lock().unwrap_or_else(PoisonError::into_inner);
        ids.retain(|k, _| ix.lookup(k.0, k.1).is_some());
    }
    let mut kept = idents.lock().unwrap_or_else(PoisonError::into_inner);
    for (k, v) in ids {
        kept.entry(k).or_insert(v);
    }
    (files, folders, failed)
}

/// The system's own secrets (R-101), noted by inode as the homes' credentials
/// are, so that a hard link to a key is refused as the key is: each folder of
/// `policy::system::ROOTS` that is here and not on a share is walked with the
/// homes' bounds, then each test place a check named is noted as a key. Roots
/// are read at every pass, so a node's folders made later are walked from
/// the next. Returns the roots walked and what `scan_homes` returns.
fn scan_system(on: bool, index: &Mutex<Index>, idents: &Idents, group: &Group, marks: Marks, guard: &crate::shares::Guard, test_places: &[String]) -> (usize, (usize, usize, usize)) {
    if !on {
        return (0, (0, 0, 0));
    }
    let roots = crate::system_secrets::roots_here(guard);
    crate::system_secrets::present(&roots);
    let counts = scan_homes(&roots, index, idents, group, marks, guard);
    for path in crate::system_secrets::note_decoys(test_places, index, idents, notes::ident_at_key) {
        if marks == Marks::Inodes {
            let _ = group.mark_inode(&path, FAN_OPEN_PERM);
        }
    }
    (roots.len(), counts)
}

pub fn run(config: Config) -> i32 {
    if config.stand_in {
        return stand_in::run(&config);
    }
    // SIGHUP asks for the consumers to be read again. It is blocked in
    // `main`, and here again for the set, before any thread starts, so that
    // every thread inherits the mask and one thread alone waits for it:
    // nothing runs in a signal handler. SIGTERM and SIGINT with it, so that
    // a stop withdraws the lineage map's word before the process ends as
    // the signal would end it. A program this daemon starts is given an
    // empty mask by std's Command.
    let hup = block_signals();
    // Where the decision records go, settled first, so that none is lost
    // and none reaches the journal when a decision log is named.
    let (records, said) = match config.decision_log.as_deref() {
        None => (
            Records::Journal,
            Ok("no --decision-log, so each decision record is a line of standard output, in the journal, as the CI action reads them".to_owned()),
        ),
        Some(p) => match logging::open_decision_log(Path::new(p), &logging::root_folders) {
            Ok(w) => (Records::File(w), Ok(format!("decision log at {p}: each record is written there, root's alone, and none to the journal"))),
            Err(e) => (Records::Lost, Err(format!("no decision log at {p}, so each record is counted and lost, and none goes to the journal: {e}"))),
        },
    };
    // The records written, by session, which the analyser's request that a
    // session be paused must cite (`control::hold::Seen`).
    let seen = Arc::new(Mutex::new(::control::hold::Seen::default()));
    let log = Log::start(records).noting(Arc::clone(&seen));
    match said {
        Ok(line) => log.info(line),
        Err(line) => log.warning(line),
    }
    // The test-only flags that change how the BPF layer runs, said loudly.
    for line in crate::config::test_flags_said(&config) {
        log.warning(line);
    }
    // SIGHUP, SIGTERM and SIGINT, waited for by one thread from here, so a
    // stop during the start ends it at once; a burst of SIGHUP asks for one
    // reload, kept until the worker runs. Should the thread end, the signals
    // stay blocked and no reload would come, so the daemon exits and systemd
    // starts it again, reading the consumers at its start.
    let signals = Arc::new(Signals::default());
    {
        let (signals, log) = (Arc::clone(&signals), log.clone());
        std::thread::Builder::new()
            .name("signals".into())
            .spawn(move || {
                let why = loop {
                    let mut sig: libc::c_int = 0;
                    // SAFETY: waits for a signal of the set, which every
                    // thread blocks; writes only `sig`.
                    let waited = unsafe { libc::sigwait(&hup, &mut sig) };
                    if waited != 0 {
                        break format!("waiting for SIGHUP failed: {}", std::io::Error::from_raw_os_error(waited));
                    }
                    match crate::watchdog::on_signal(sig, signals.reload.get().is_some()) {
                        // A stop: the lineage map's word withdrawn, every
                        // group let go, then the end the signal would have made.
                        crate::watchdog::OnSignal::Stop => {
                            log.info(format!("{}: ending, Guard's BPF programs judging by its stamp only what a session starts until guardd-linux starts again", if sig == libc::SIGTERM { "SIGTERM" } else { "SIGINT" }));
                            // The log's moment is spent here, with every
                            // group still refusing: what comes after they
                            // are let go is the gap the next start closes.
                            std::thread::sleep(Duration::from_millis(100));
                            match signals.ending.get() {
                                Some(ending) => crate::watchdog::end_daemon(ending, crate::outside::keep::withdraw_any, || end_by(sig)),
                                None => {
                                    crate::outside::keep::withdraw_any();
                                    end_by(sig);
                                }
                            }
                        }
                        crate::watchdog::OnSignal::Reload => {
                            if signals.pending.ask() && signals.reload.get().is_some_and(|tx| tx.send(Msg::Reload).is_err()) {
                                break "the worker no longer takes requests".to_owned();
                            }
                        }
                        crate::watchdog::OnSignal::ReloadLater => signals.early.store(true, Ordering::Release),
                        crate::watchdog::OnSignal::Ignore => {}
                    }
                };
                log.info(format!("{why}; exiting so systemd starts guardd-linux again"));
                std::thread::sleep(Duration::from_millis(100));
                std::process::exit(1);
            })
            .expect("the signals' thread starts");
    }
    let run_id = config.run.clone().unwrap_or_else(|| {
        let ts = model::rfc3339_utc(SystemTime::now());
        format!("linux-{}", &ts[..19])
    });
    raise_open_file_limit();
    // What a request of the analyser's that a session be paused is checked
    // against: off unless the setting says otherwise.
    crate::tripwire::set_analyser(crate::tripwire::AnalyserHold {
        setting: config.analyser.clone(),
        run: run_id.clone(),
        observe: config.mode == Mode::Observe,
        findings: std::path::PathBuf::from(::control::paths::FINDINGS),
        seen: Arc::clone(&seen),
        budget: Mutex::new(::control::hold::Budget::new(config.analyser.per_day)),
    });
    if config.analyser.action != ::control::hold::Action::Off {
        log.info(format!("analyser: a request that a session be paused is {}, for {}, at most {} a day", config.analyser.action.name(), config.analyser.detectors.join(", "), config.analyser.per_day));
    }
    // A word an earlier daemon left in the pinned lineage map withdrawn
    // first, as one killed leaves it: else this daemon's own process, made
    // after it, is judged a script's by the pinned programs until its start
    // says otherwise, and its removal of its own sockets' stale files is
    // refused.
    if let Some(e) = crate::outside::keep::withdraw_left() {
        log.warning(format!("the word an earlier guardd-linux left for Guard's BPF programs could not be withdrawn, so until this start's programs run a process made since it may be judged a script's: {e}"));
    }
    // Read before any mark is placed, as the homes are.
    let mut consumers = all_consumers(&config, &log);
    // Consumers bound by their file, whose facts the worker reads only for
    // a protected file opened from a session by a program one names. Made
    // first, before the process events connector is heard and before any
    // process is read, so that Yama's scope and the clock it vouches from
    // are read at this daemon's start.
    let mut binder = Binder::new(ProcFiles, &consumers).with_helper(config.git_helper.as_deref());
    // The SSH agent's clients, `ssh` by its file, judged by a binder of
    // their own made at the same moment, so that `ssh` binds to the agent
    // alone and never to a key file.
    let mut agent_clients = all_agent_clients(&config, &log);
    let mut agent_binder = Binder::new(ProcFiles, &agent_clients).with_agent_setgid(config.agent_client_setgid);
    // The host keys sessions have signed in to (R-039), kept only where an
    // SSH agent proxy is named, in a file of root's beside the decision log.
    let mut agent_tags = crate::agent_ask::SessionTags::default();
    let (mut signed_hosts, signed_hosts_note) = if config.agent_proxies.is_empty() {
        (::control::signed_hosts::Store::unused(), None)
    } else {
        ::control::signed_hosts::Store::load_background(Box::new(::control::signed_hosts::Root::new(::control::paths::LINUX_SIGNED_HOSTS)), ::control::signed_hosts::WRITE_INTERVAL)
    };
    if let Some(note) = signed_hosts_note {
        log.info(note);
    }
    // The Secret Service items each consumer owns, for the bus proxy's
    // answer socket, read as the consumers are.
    let mut secret_items = all_secret_items(&config, &log);
    // Where each path the start is given lies, from the mount table alone:
    // nothing the start does looks at a path on a share, or at one reached
    // through a link to one (`shares.rs`). Those are marked by threads of
    // their own after the start, and said not marked until then.
    let table = crate::shares::Table::read();
    let unmarked = Arc::new(crate::shares::Registry::default());
    let (homes, shared_homes) = homes_placed(&config, &table);
    // The real homes for what scripts read (R-022): root's and each of an
    // account of uid 1000 or more, by its home field, each by its real path
    // too, so that a home outside /home holds the rule's files as one in it
    // does. Read before any mark, as the homes are.
    let (reads_real, reads_pairs) = reads_homes_placed(&config, &table);
    let reads_homes = Arc::new(script_reads::Homes::new(reads_pairs));
    // The record of held files, read before any mark is placed, as the
    // consumers are; with inode marks no hold is made or kept.
    let mut held_record = (config.marks == Marks::Filesystem).then(|| read_held(&config.held_file));
    // The paths closed to sessions (R-026), each at its real path too, as
    // fanotify names an opened file; resolved before any mark is placed.
    let closed = with_real_paths(&config.closed, |p| match crate::shares::place(&table, &crate::shares::RealFs, p) {
        crate::shares::Placed::Local { real, .. } | crate::shares::Placed::Share(real) => Some(real),
        crate::shares::Placed::Gone => None,
    });
    for w in missing_closed(&config.closed, config.marks, |p| !matches!(crate::shares::place(&table, &crate::shares::RealFs, p), crate::shares::Placed::Gone)) {
        log.warning(w);
    }
    let self_pid = std::process::id() as i32;
    // The groups R-027 judges a set-group-ID program by.
    let (gids, unread) = selfprotect::gids();
    if let Some(e) = unread {
        log.warning(format!("/etc/group could not be read ({e}): a set-group-ID program of a group as good as root, such as disk, is not judged (R-027)"));
    }

    // The control socket, made before any mark is placed; served once the
    // worker runs. Without it no CI step's session can be opened, which
    // guard-session then says.
    let listener = config.control.as_deref().and_then(|path| match socket::listen(path, 0) {
        Ok(l) => Some((l, path.to_owned())),
        Err(e) => {
            log.warning(format!("no control socket at {path}, so guard-session can open no session: {e}"));
            None
        }
    });

    // The report socket, which `guard` and its notifier read, offered only
    // when asked for, made before any mark is placed and served once the
    // worker runs (`report.rs`).
    let report_listener = config.report_socket.as_deref().and_then(|path| match socket::listen_open(path, 0) {
        Ok(l) => Some((l, path.to_owned())),
        Err(e) => {
            log.warning(format!("no report socket at {path}, so guard shows nothing of this daemon and its notifier tells nothing: {e}"));
            None
        }
    });

    // The account socket, offered only when asked for, and only with the
    // guard-session beside this program root's alone (`account.rs`).
    let account_listener = config.account_socket.as_deref().and_then(|path| {
        let program = match account::SessionProgram::beside_this_program() {
            Ok(p) => p,
            Err(e) => {
                log.warning(format!("no account socket at {path}, since guard-session cannot be started safely: {e}"));
                return None;
            }
        };
        match socket::listen_open(path, 0) {
            Ok(l) => Some((l, path.to_owned(), program)),
            Err(e) => {
                log.warning(format!("no account socket at {path}, so an account without sudo can have no session made: {e}"));
                None
            }
        }
    });

    // Guard's cgroup hierarchy, which holds each session's processes
    // whatever parent the connector names. Opened on cgroupfs and in /run,
    // neither of them marked. Without it, said at the start, in every stats
    // line, and to `guard-setup.sh status`, which reads this line.
    let mut lineage_alone = None;
    let mut membership = Membership {
        hierarchy: match Hierarchy::open(Path::new(LINEAGE_DIR)) {
            Ok(h) => Some(h),
            Err(e) => {
                log.warning(format!("{LINEAGE_ALONE}: {e}"));
                lineage_alone = Some(e);
                None
            }
        },
        swept: Instant::now(),
        late: Arc::new(LateAnswers::default()),
        window: None,
        listeners: None,
        lineage: None,
        stopped: Arc::default(),
        bulk: None,
        judges: None,
        wide: crate::wide::start(&log),
        exposed: None,
        listens: None,
        list_now: None,
        shared: None,
        moves: Moves::default(),
        drain: Drain::default(),
        missed: false,
    };
    // The SSH agent's answer socket, offered only when asked for.
    let agent_listener = config.agent_socket.as_deref().and_then(|path| match socket::listen_open(path, 0) {
        Ok(l) => Some((l, path.to_owned())),
        Err(e) => {
            log.warning(format!("no SSH agent answer socket at {path}, so guard-ssh-agent lets no one use the agent: {e}"));
            None
        }
    });
    // The bus proxy's answer socket, offered only when the proxy is
    // installed, which its being given says.
    let bus_listener = config.bus_socket.as_deref().and_then(|path| match socket::listen_open(path, 0) {
        Ok(l) => Some((l, path.to_owned())),
        Err(e) => {
            log.warning(format!(
                "no bus proxy answer socket at {path}, so guard-bus-proxy refuses sessions the Secret Service and tells its refusals in its own journal alone: {e}"
            ));
            None
        }
    });

    // Lineage first, so nothing that happens from here on is missed.
    let connector = match Connector::open(config.test_connector_buffer.unwrap_or(crate::connector::RECEIVE_BUFFER), config.remote.on()) {
        Ok(c) => c,
        Err(e) => {
            crate::starts::because(&format!("it cannot listen to the process events connector: {e}"));
            model::stderr_line!("guardd-linux: cannot listen to the process events connector: {e}");
            return 1;
        }
    };
    let group = match Group::new() {
        Ok(g) => Arc::new(g),
        Err(e) => {
            crate::starts::because(&format!("fanotify_init for permission events failed: {e}"));
            model::stderr_line!("guardd-linux: fanotify_init for permission events failed: {e} (root and CONFIG_FANOTIFY_ACCESS_PERMISSIONS are needed)");
            return 1;
        }
    };
    // What the daemon's end lets go first, so that it frees every waiting
    // open whatever another thread is stuck in.
    let ending = Arc::new(Ending::new());
    let _ = signals.ending.set(Arc::clone(&ending));
    ending.keep(group.raw_fd());
    // A panic on any thread ends the daemon too.
    {
        let say = log.clone();
        crate::watchdog::end_on_panic(
            Arc::clone(&ending),
            move |line| {
                crate::outside::keep::withdraw();
                say.info(format!("{line}; exiting so systemd starts guardd-linux again"));
            },
            || {
                std::thread::sleep(Duration::from_millis(100));
                std::process::exit(1);
            },
        );
    }
    let index = Arc::new(Mutex::new(Index::default()));
    // Guard's own files by inode, for R-008's Linux form, looked for again
    // at each rescan.
    let guard_inodes = Arc::new(Mutex::new(guard_snapshot()));
    // Every file an environment variable has ever located as a credential
    // (R-032) in any session this daemon has opened, kept after the
    // session itself ends, so the watchdog's fail-closed path, which
    // cannot place a late event in one session rather than another, can
    // still refuse any of them to anyone there, and a later step's own session
    // is refused the same file: a credential a step moved out of its own
    // session keeps its identity. Published by the worker each time a session
    // opens or ends, and once more after restoring kept steps on a restart: the
    // step's first process waits for the control socket's own reply, so this is
    // never stale for the session it is about to run.
    let located_union: Arc<Mutex<Vec<wire::LocatedFile>>> = Arc::new(Mutex::new(Vec::new()));
    // Decoy credentials (R-030): off until a register is named, kept in
    // step with it on a thread of its own once one is; that thread ends
    // with the process, as every other background thread here does
    // (`std::process::exit` on SIGTERM and SIGINT joins none of them).
    let canary_state = Arc::new(Mutex::new(canaries::State::default()));
    if let Some(p) = &config.canaries_register
        && let Err(e) = canaries::spawn(PathBuf::from(p), Arc::clone(&canary_state), Arc::clone(&index))
    {
        log.warning(format!("canaries: could not start the register's reloading thread: {e}; canaries are off"));
    }
    crate::disguise::start(config.disguise);
    crate::disguise::read_ids(&log);
    let identity_state = Arc::new(Mutex::new(crate::identity_keys::State::default()));
    // What the report socket shares with the worker: the blocks, and what
    // binding each tool depends on.
    let started_unix = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    // The guards file is read on its own thread, never while an event waits.
    // Not started, no guard applies, and status says why.
    let guard_state = Arc::new(Mutex::new(::control::guards::strict(::control::guards::READ_FAULT)));
    let life = ::control::guards::current_boot().map(|b| ::control::guards::linux_life(&b, &run_id, self_pid as u32, started_unix));
    let noted = {
        let index = Arc::clone(&index);
        move |dev, ino| index.lock().unwrap_or_else(PoisonError::into_inner).lookup(dev, ino).map(|(p, _)| p)
    };
    let guards_reloader = ::control::guards::spawn(::control::paths::GUARDS.into(), policy::Platform::Linux, life, Arc::clone(&guard_state), noted)
        .map_err(|e| log.warning(format!("cannot start the guards thread, so no exception and no pause applies: {e}")));
    let guard_changes = guards_reloader.as_ref().map(::control::guards::Reloader::changes).unwrap_or_default();
    let shared = Arc::new(report::Shared {
        guards: Arc::clone(&guard_state),
        fixed: report::Fixed {
            pid: self_pid as u32,
            started_unix,
            run: run_id.clone(),
            mode: mode_name(config.mode).to_owned(),
            roots: config.roots.iter().map(root_spec).collect(),
            consumers_file: config.consumers_file.clone(),
            session_cores_zero: config.no_session_cores,
            // R-027 judges runs, and R-008 writes, only through file
            // system marks: inode marks see neither.
            self_protection: ::control::protocol::LinuxSelfProtection {
                privilege: config.marks == Marks::Filesystem,
                guard_files: config.marks == Marks::Filesystem,
                ..Default::default()
            },
            marks: config.marks,
            path_lookalike: config.path_lookalike.name(),
            log_level: config.log_level,
            traces: config.traces,
            disguise: config.disguise,
            history: config.history,
        },
        feed: Mutex::new(Feed::default()),
        binding: Mutex::new(report::Binding::default()),
        protected_known: {
            let index = Arc::clone(&index);
            Box::new(move || index.lock().unwrap_or_else(PoisonError::into_inner).len())
        },
        identity_keys: {
            let (index, state) = (Arc::clone(&index), Arc::clone(&identity_state));
            Box::new(move |viewer| {
                let index = index.lock().unwrap_or_else(PoisonError::into_inner);
                state.lock().unwrap_or_else(PoisonError::into_inner).status(&index, viewer)
            })
        },
        setting: Box::new(first_line),
        polkit_served: AtomicBool::new(false),
        // Until the notification group is made, below.
        notifications: AtomicBool::new(false),
        // Looked at, never opened: a stat raises no event.
        polkit_rule: Box::new(|| Path::new(crate::polkit::RULE_FILE).is_file()),
        // Once the BPF programs are tried, below, before the report socket
        // serves.
        outside: std::sync::OnceLock::new(),
        outside_skipped: Arc::default(),
        outside_moved: Arc::default(),
        outside_unixrecvd_full: Arc::default(),
        outside_stopped: Arc::clone(&membership.stopped),
        // Once the report socket serves, below.
        exposure: std::sync::OnceLock::new(),
        footholds: std::sync::OnceLock::new(),
        exposed_marked: std::sync::atomic::AtomicU64::new(0),
        exposed_lost: std::sync::atomic::AtomicU64::new(0),
        exposed_marking_whole: std::sync::atomic::AtomicBool::new(true),
        exposed_unjudged: std::sync::atomic::AtomicU64::new(0),
        volumes: Arc::default(),
        agent_programs: std::sync::OnceLock::new(),
        unmarked: Arc::clone(&unmarked),
        tripwire: std::sync::OnceLock::new(),
        canaries: Arc::clone(&canary_state),
        forwarder_up: std::sync::OnceLock::new(),
        log_counts: std::sync::OnceLock::new(),
        phrases: Arc::new(::control::phrase::Store::installed()),
        analyser: ::control::intake::Intake::with_setting(config.analyser.action.name(), config.analyser.detectors.clone()).counting_dropped_in(::control::paths::FINDINGS, ::control::trust::read_trusted_tail).logging_at(config.log_level.name()).reading_detectors_in(::control::paths::ANALYSE_CONFIG, ::control::trust::read_trusted),
    });
    // The blocks kept for the next start, beside the report socket in /run,
    // which no mark covers: those kept read back, only if root alone can
    // have written them, and each new one kept, mode 600 (`feed.rs`). They
    // outlive a restart, not a reboot.
    if let Some(dir) = report_listener.as_ref().and_then(|(_, p)| Path::new(p).parent().map(Path::to_path_buf)) {
        let path = dir.join(feed::HISTORY_FILE);
        let trusted = |f: &Path| ::control::trust::open_trusted(f).map_err(|e| std::io::Error::other(format!("{}: {e}", f.display())));
        match feed::load_history(&path, &trusted) {
            Ok(kept) => {
                if !kept.blocks.is_empty() || kept.skipped > 0 {
                    log.info(format!("kept {} blocks from before this start, {} lines skipped", kept.blocks.len(), kept.skipped));
                }
                lock(&shared.feed).resume(kept.blocks);
            }
            Err(e) => log.warning(format!("the blocks kept from before were not read, so guard log starts afresh: {e}")),
        }
        match feed::history_writer(&path) {
            Ok(w) => lock(&shared.feed).keep_history(w),
            Err(e) => log.warning(format!("blocks are not kept for the next start: {}: {e}", path.display())),
        }
    }
    let idents: Arc<Idents> = Arc::new(Mutex::new(std::collections::HashMap::new()));
    let started = Instant::now();
    let (files, folders, failed) = scan_homes(&homes, &index, &idents, &group, config.marks, &crate::shares::Guard::of(table.clone()));
    crate::system_secrets::begin(config.system_secrets);
    let (system_roots, (system_files, ..)) = scan_system(config.system_secrets.on(), &index, &idents, &group, config.marks, &crate::shares::Guard::of(table.clone()), &config.test_system_places);
    log.info(crate::system_secrets::started_line(config.system_secrets, system_roots, system_files));
    index.lock().unwrap_or_else(PoisonError::into_inner).pin_noted();

    // Renames and links into places that run code later, which no
    // permission event shows, told and undone or held (R-013), on the file
    // systems the permission marks below cover; with inode marks no write of
    // such a file is seen at all. Made before those marks, since each file
    // system's folder is opened here to open handles by.
    // Every local file system, wherever it is mounted, as well as the homes',
    // the root's and the closed paths': a separate `/var`, `/usr/local` or
    // `/opt` holds places too. Read now, before any mark; a file system mounted
    // later is not marked.
    let local = notes::local_mount_points(&crate::procfs::read_mountinfo().unwrap_or_default());
    // What the thread that follows the volumes hands the worker: the volumes
    // marked and the mount table, and the uses it read (`volfollow.rs`).
    let volume_snapshot = Arc::new(crate::volumes::Shared::default());
    let (volume_tx, volume_rx) = mpsc::sync_channel::<crate::volumes::Candidate>(crate::volfollow::INBOX);
    // R-044's records told and counts, which the worker's opens and the
    // notes' removals share.
    let trace_counts = Arc::new(crate::traces::Counts::default());
    let packaged_told = Arc::new(Mutex::new(policy::persist::Told::default()));
    let trace_state = Arc::new(Mutex::new(crate::traces::State::new(Arc::clone(&trace_counts))));
    let mut notes = match config.marks {
        Marks::Filesystem => {
            // The places' files by inode, from a walk of the places before
            // anything is marked, so that a write of one through another
            // name, or a mount elsewhere, is judged as the place's. Before the
            // notification group, so no change made during the walk is later
            // taken for one made after it.
            let walked_at = Instant::now();
            let mut known = notes::Known::default();
            let mut roots = homes.clone();
            roots.push("/".into());
            let is_place = |p: &str| policy::persist::planted_on(policy::Platform::Linux, p).is_some();
            let descend = |p: &str| policy::persist::holds_planted_on(policy::Platform::Linux, p).is_some();
            let walk_guard = crate::shares::Guard::of(table.clone());
            let walked = notes::walk_places(&roots, START_WALK, &is_place, &descend, &notes::ident_at, &mut known, &walk_guard);
            // An agent's program must be known to be the agent's own, and
            // npm's prefix may be any folder, which the walk above does not
            // look for.
            let elsewhere = crate::agent_walk::other_homes(&std::fs::read_to_string("/etc/passwd").unwrap_or_default(), &homes);
            let short = crate::agent_walk::walk(&homes, &elsewhere, &table, PROGRAMS_WALK, &policy::persist::leads_to_agent_program_on_linux, &notes::ident_at, &mut known);
            if !short.is_empty() {
                log.warning(format!("the look for agents' programs was cut short in {}: an agent it did not reach is refused its login, and a link a session puts over its folders may stay; its own installer puts it where Guard looks", short.join(" and in ")));
            }
            let _ = shared.agent_programs.set((known.programs(), !short.is_empty()));
            log.info(format!(
                "walked the places in {} ms: {} entries, {} places' files known by inode{}",
                walked_at.elapsed().as_millis(),
                walked.visited,
                known.len(),
                if walked.complete { String::new() } else { format!(", stopping at {START_WALK}: the rest are known by their path alone until a note or a write names them") },
            ));
            // The files scripts may not read (R-022) that the homes keep at
            // fixed places, by their files, from a walk of the real homes
            // alone, each with a budget of its own.
            let mut secrets = notes::Known::with_limits(script_reads::PINNED, script_reads::LEARNT);
            let short = reads_real
                .iter()
                .filter(|h| {
                    !script_reads::walk_home(h, script_reads::PER_HOME_WALK, &|p| reads_homes.is_secret(p), &|p| reads_homes.walk_enters(p), &notes::ident_at, &mut secrets, &walk_guard).complete
                })
                .count();
            log.info(format!("walked {} homes for the files scripts may not read (R-022): {} known by their files", reads_real.len(), secrets.len()));
            if short > 0 {
                log.info(format!(
                    "the walk for the files scripts may not read listed no more than {} entries in each of {short} homes: their files at fixed names are known, the rest by their names until an open or a note names them",
                    script_reads::PER_HOME_WALK
                ));
            }
            match NotifyGroup::new() {
                Ok(mut notify) => {
                    ending.keep(notify.raw_fd());
                    notify.report_deletes(config.traces.on());
                    let mut on: Vec<&str> = homes.iter().map(String::as_str).collect();
                    on.push("/");
                    on.extend(closed.iter().map(String::as_str));
                    on.extend(local.iter().map(String::as_str));
                    if config.traces.on() {
                        for place in policy::traces::mark_places() {
                            on.push(place);
                        }
                    }
                    for p in on.into_iter().filter(|p| crate::shares::is_local_dir(&table, p)) {
                        if let Err(e) = notify.mark_filesystem(p) {
                            log.warning(format!("no notifications of renames and links on the file system of {p}: {e}"));
                        }
                    }
                    for p in notify.no_deletes() {
                        log.warning(format!(
                            "{}: no notice of removals on the file system of {p}: fanotify refused them, so a session's removal of a record of what happened there is not told",
                            policy::traces::RULE
                        ));
                    }
                    // The holds kept across a restart, read before any mark and
                    // found now, before any open is answered: the worker that
                    // answers starts below. A held file is no place's own.
                    let held = held_from(held_record.take().unwrap_or(HeldRecord::Absent), &config.held_file, &notify, &log);
                    for key in held.keys() {
                        known.forget(key);
                    }
                    let (saver, saving) = start_saver(config.held_file.clone(), log.clone(), Arc::clone(&guard_inodes));
                    let view = Arc::new(Mutex::new(held.view()));
                    let view_version = held.version;
                    let mounts = notes::mounts(&crate::procfs::read_mountinfo().unwrap_or_default()).into_iter().map(|m| m.0).collect();
                    let removals = config.traces.on() && notify.no_deletes().is_empty();
                    Some(Notes {
                        folders: crate::folders::Folders::new(removals),
                        group: notify,
                        held,
                        known,
                        secrets,
                        homes: Arc::clone(&reads_homes),
                        dirs: notes::DirPaths::default(),
                        buf: vec![0u8; 64 * 1024],
                        saver,
                        saving,
                        deferred: crate::folders::Kept::new(),
                        view,
                        view_version,
                        left: false,
                        unmatched: Default::default(),
                        mounts,
                        mounts_read: Instant::now(),
                        volumes: crate::volumes::Judge::new(config.volumes.setting, Arc::clone(&volume_snapshot), volume_rx),
                        lookalike: config.path_lookalike,
                        level: config.log_level,
                        creates: decide::CreateBudget::default(),
                        trace_setting: config.traces,
                        traces: Arc::clone(&trace_state),
                        packaged: Arc::clone(&packaged_told),
                        renames: Default::default(),
                        shared: Arc::clone(&shared),
                    })
                }
                Err(e) => {
                    log.warning(format!(
                        "no notifications of renames and links, so R-013 cannot tell, undo or hold what a session puts in place by one, \
                         and R-022 knows the files scripts may not read by their names alone: {e}"
                    ));
                    None
                }
            }
        }
        Marks::Inodes => {
            log.info("with --marks inodes R-013 sees no write of a file that runs code later, and no rename or link");
            if config.traces.on() {
                log.info(format!("with --marks inodes {} sees no open of a record of what happened, and no removal of one", policy::traces::RULE));
            }
            None
        }
    };
    // So guard coverage says whether R-022 knows its files by more than
    // their names.
    shared.notifications.store(notes.is_some(), Ordering::Relaxed);

    // What answers an open, before the first mark: the reader, the watchdog
    // that answers at once what the worker has not taken once the start has
    // taken half its deadline, and the overseer that ends the daemon, so that
    // the kernel lets the waiting opens through, if the start stalls for
    // longer. A call on a file system that does not answer after a mark is
    // placed holds up the start, and these are what answer meanwhile.
    // From here to the worker's loop the start is the worker's stretch,
    // watched as an event is.
    let watchdog = Arc::new(Watchdog::starting(config.deadline));
    // The skips the stats line counts are the status's too.
    let counters = Arc::new(Counters { outside_skipped: Arc::clone(&shared.outside_skipped), outside_stopped: Arc::clone(&shared.outside_stopped), ..Counters::default() });
    {
        let (log, watchdog, counters) = (log.clone(), Arc::clone(&watchdog), Arc::clone(&counters));
        let _ = shared.log_counts.set(Box::new(move || log.records_status(counters.kernel_lost(), counters.held_back(), counters.refused_unrecorded(&watchdog))));
    }
    let (tx, rx) = mpsc::channel::<Msg>();
    let control_tx = tx.clone();
    let account_tx = tx.clone();
    let agent_tx = tx.clone();
    let bus_tx = tx.clone();
    let reload_tx = tx.clone();
    let polkit_tx = tx.clone();
    let report_tx = tx.clone();
    let login_tx = tx.clone();
    let outside_tx = tx.clone();
    let outside_wake = tx.clone();
    let remote_tx = tx.clone();
    let exposed_tx = tx.clone();
    // What the remote kind's own reader has for the worker.
    let wake_latch = Arc::new(crate::procs::WakeLatch::default());

    // The process of a stand-in this daemon has started, if any: the reader
    // lets its opens through, since it may be the worker it stands in for.
    let stand_in_pid = Arc::new(std::sync::atomic::AtomicU32::new(0));

    // The reader: reads, arms, hands on. It decides nothing.
    {
        let stand_in_pid = Arc::clone(&stand_in_pid);
        let (group, watchdog, counters, log, ending) = (Arc::clone(&group), Arc::clone(&watchdog), Arc::clone(&counters), log.clone(), Arc::clone(&ending));
        std::thread::Builder::new()
            .name("reader".into())
            .spawn(move || {
                let mut buf = vec![0u8; 64 * 1024];
                let mut unopened = Unopened::default();
                loop {
                    let events = match group.read(&mut buf, &mut |e| {
                        if let Some(n) = unopened.one(Instant::now()) {
                            log.info(format!("refused an open of a file the kernel would not open for Guard to look at, as when another program holds a lease on it: {e} (at least {n} so far)"));
                        }
                    }) {
                        Ok(e) => e,
                        Err(e) => {
                            crate::watchdog::end_daemon(
                                &ending,
                                || log.info(format!("reading fanotify failed: {e}; exiting so systemd starts guardd-linux again")),
                                || {
                                    std::thread::sleep(Duration::from_millis(100));
                                    std::process::exit(1);
                                },
                            );
                            return;
                        }
                    };
                    let now = Instant::now();
                    // After every event in this read was made, so each
                    // process event that explains one was made before it.
                    let read_ns = monotonic_ns();
                    for ev in events {
                        counters.events.fetch_add(1, Ordering::Relaxed);
                        if ev.fd < 0 {
                            continue;
                        }
                        // An event names a thread: one of this daemon's own
                        // threads, or of its stand-in's, is answered here, at
                        // once.
                        let tid = u32::try_from(ev.tid).unwrap_or(0);
                        let stand_in = stand_in_pid.load(Ordering::Acquire);
                        if ev.tid == self_pid || selfprotect::in_group(self_pid as u32, tid) || (stand_in != 0 && selfprotect::in_group(stand_in, tid)) {
                            counters.own.fetch_add(1, Ordering::Relaxed);
                            let _ = group.respond(ev.fd, true);
                            // SAFETY: the event's descriptor, closed once.
                            unsafe { libc::close(ev.fd) };
                            continue;
                        }
                        let key = watchdog.arm(Watch::new(ev.fd, tid, ev.mask, now));
                        if tx.send(Msg::Event(key, tid, ev.mask, read_ns)).is_err() {
                            std::process::exit(1);
                        }
                    }
                }
            })
            .expect("the reader starts");
    }

    // The opens put aside until their threads wait in them.
    let asides = std::cell::RefCell::new(crate::aside::Asides::new(config.deadline));
    // The events of threads whose processes could not be read, those refused
    // and those not.
    let mut unreadable = [crate::aside::Counted::default(), crate::aside::Counted::default()];
    // What the daemon's end left unanswered or unsaid.
    {
        let (watchdog, log) = (Arc::clone(&watchdog), log.clone());
        let counts = [unreadable[1].pending(), unreadable[0].pending(), asides.borrow().untold.pending()];
        ending.say_last(move || {
            let lines = logging::last_lines(watchdog.unswept(), counts.each_ref().map(|n| n.swap(0, Ordering::Relaxed)));
            lines.iter().for_each(|l| log.info(l));
            !lines.is_empty()
        });
    }

    // The watchdog.
    {
        let watchdog = Arc::clone(&watchdog);
        let responder = FailClosed {
            group: Arc::clone(&group),
            index: Arc::clone(&index),
            guard_inodes: Arc::clone(&guard_inodes),
            idents: Arc::clone(&idents),
            roots: config.roots.clone(),
            closed: closed.clone(),
            located: Arc::clone(&located_union),
            gids,
            system_secrets: config.system_secrets,
            held: notes.as_ref().map(|n| Arc::clone(&n.view)),
            secrets: notes.as_ref().map(|n| n.secrets.view()),
            homes: Arc::clone(&reads_homes),
            counters: Arc::clone(&counters),
            hierarchy: membership.hierarchy.as_ref().map(|h| h.name().to_owned()),
            mode: config.mode,
            log: log.clone(),
            late: Arc::clone(&membership.late),
            members: Mutex::new(script_reads::MemberCache::default()),
        };
        let responder = Arc::new(responder);
        {
            let (watchdog, responder) = (Arc::clone(&watchdog), Arc::clone(&responder));
            ending.answer_first(move |until| watchdog.answer_held(&*responder, until));
        }
        std::thread::Builder::new().name("watchdog".into()).spawn(move || watchdog.run(&*responder)).expect("the watchdog starts");
    }
    // Its overseer, on a thread of its own, which no stall of the
    // watchdog's can hold: the worker with nothing done for 30 s, or on one
    // event for 120, lineage applied no further for 120, or 300 while moves
    // are made, or the watchdog on one step for 30, ends the daemon, and
    // systemd starts it again.
    {
        let watchdog = Arc::clone(&watchdog);
        let overseer = Overseer {
            watchdog: Arc::clone(&watchdog),
            log: log.clone(),
            ending: Arc::clone(&ending),
            standable: config.mode == Mode::Enforce && config.marks == Marks::Filesystem && membership.hierarchy.is_some(),
            stand_in_pid: Arc::clone(&stand_in_pid),
            behind: Behind::default(),
            again: Instant::now(),
        };
        std::thread::Builder::new().name("overseer".into()).spawn(move || watchdog.oversee(overseer)).expect("the overseer starts");
    }

    // The marks. From here every open they cover waits for an answer.
    let mask = FAN_OPEN_PERM | FAN_OPEN_EXEC_PERM;
    let mut placed = Vec::new();
    let mut later: Vec<Later> = Vec::new();
    match config.marks {
        Marks::Filesystem => {
            let mut on: Vec<String> = homes.clone();
            on.push("/".into());
            on.extend(exact_root_paths(&config.roots));
            on.extend(closed.iter().cloned());
            // The file system of each of Guard's places, or of the folder
            // above where it is not made yet (R-008's Linux form).
            for place in policy::tamper::linux_places() {
                let p = selfprotect::nearest_existing(place, |q| !matches!(crate::shares::place(&table, &crate::shares::RealFs, q), crate::shares::Placed::Gone));
                if !on.contains(&p) {
                    on.push(p);
                }
            }
            // The file systems of the logs and the login records, where
            // they are not the root's, while R-044 is on.
            if config.traces.on() {
                for place in policy::traces::mark_places() {
                    let p = selfprotect::nearest_existing(place, |q| !matches!(crate::shares::place(&table, &crate::shares::RealFs, q), crate::shares::Placed::Gone));
                    if !on.contains(&p) {
                        on.push(p);
                    }
                }
            }
            on.extend(local.iter().filter(|p| !on.contains(p)).cloned().collect::<Vec<_>>());
            for p in on {
                if let crate::shares::Placed::Share(at) = crate::shares::place(&table, &crate::shares::RealFs, &p) {
                    let (g, l, q) = (Arc::clone(&group), log.clone(), p.clone());
                    later.push((p, table.type_of(&at), Box::new(move |r| mark_later(&g, &q, mask, &l, r))));
                    continue;
                }
                match group.mark_filesystem(&p, mask) {
                    Ok(()) => placed.push(p),
                    Err(e) if closed.contains(&p) => log.warning(format!("could not mark the file system of the closed path {p}: {e}")),
                    Err(e) => log.info(format!("could not mark the file system of {p}: {e}")),
                }
            }
        }
        Marks::Inodes => {
            // Inode marks see no other program's run, so R-027 judges none.
            for p in exact_root_paths(&config.roots) {
                if let crate::shares::Placed::Share(at) = crate::shares::place(&table, &crate::shares::RealFs, &p) {
                    let (g, l, q) = (Arc::clone(&group), log.clone(), p.clone());
                    later.push((p, table.type_of(&at), Box::new(move |r| mark_inode_later(&g, &q, FAN_OPEN_EXEC_PERM, &l, r))));
                    continue;
                }
                match group.mark_inode(&p, FAN_OPEN_EXEC_PERM) {
                    Ok(()) => placed.push(p),
                    Err(e) => log.info(format!("could not mark the agent root {p}: {e}")),
                }
            }
            // Each closed folder, for the files directly in it.
            for p in &closed {
                if let crate::shares::Placed::Share(at) = crate::shares::place(&table, &crate::shares::RealFs, p) {
                    let (g, l, q) = (Arc::clone(&group), log.clone(), p.clone());
                    later.push((p.clone(), table.type_of(&at), Box::new(move |r| mark_inode_later(&g, &q, FAN_OPEN_PERM | FAN_EVENT_ON_CHILD, &l, r))));
                    continue;
                }
                match group.mark_inode(p, FAN_OPEN_PERM | FAN_EVENT_ON_CHILD) {
                    Ok(()) => placed.push(p.clone()),
                    Err(e) => log.warning(format!("could not mark the closed path {p}, so nothing in it is seen: {e}")),
                }
            }
        }
    }

    if !placed.is_empty() {
        crate::starts::guards();
    }

    // The homes on a share, noted and marked by a thread each, which looks at
    // the share and may wait for ever; then every path left to a thread, each
    // said not marked until its thread answers.
    for (home, fstype) in shared_homes {
        let (idx, ids, g, l, marks) = (Arc::clone(&index), Arc::clone(&idents), Arc::clone(&group), log.clone(), config.marks);
        let h = home.clone();
        later.push((home, fstype, Box::new(move |r| home_later(&h, &idx, &ids, &g, marks, mask, &l, r))));
    }
    for (path, fstype, steps) in later {
        match crate::shares::defer(&unmarked, &path, &fstype, steps) {
            Ok(()) => log.info(format!("{path} lies on a {fstype} file system, which the start does not look at: a thread of its own marks it once the file system answers, and until then it is not marked")),
            Err(e) => log.warning(format!("{path} lies on a {fstype} file system and is NOT marked: its thread could not be made: {e}")),
        }
    }

    // R-045: what runs from a shared temporary folder or memory-backed
    // storage tells by its place, which wants program runs seen there:
    // marked for runs alone, whatever the mount's flags, and only while the
    // rule is on. A folder that lies on a share is not looked at: the
    // nearest local folder above it is marked instead. A file system that
    // takes no mark is said, and the rest go on.
    if config.marks == Marks::Filesystem {
        let mut marked = Vec::new();
        for p in crate::disguise::marks(config.disguise, |q| matches!(crate::shares::place(&table, &crate::shares::RealFs, q), crate::shares::Placed::Local { .. })) {
            match group.mark_filesystem(&p, crate::disguise::MARK) {
                Ok(()) => marked.push(p),
                Err(e) => log.info(format!("could not mark the file system of {p} for program runs, so what runs from a shared temporary folder is not judged by its place ({}): {e}", policy::disguise::RULE)),
            }
        }
        if !marked.is_empty() {
            log.info(format!("program runs also marked on {marked:?}, for a program run from a shared temporary folder or memory-backed storage ({})", policy::disguise::RULE));
        }
    }

    // Every other file system where the kernel honours set-ID bits, for
    // program runs alone, so that a session's run of a set-ID program is
    // judged wherever it lies (R-027): now, then on every change to the
    // mount table, which `mountinfo` reports by polling as a priority
    // event (`proc_pid_mounts(5)`), and at least every RESCAN_EVERY.
    if config.marks == Marks::Filesystem {
        let mut told = selfprotect::Told::default();
        match std::fs::File::open("/proc/self/mountinfo") {
            Ok(mut mountinfo) => {
                let (group, log) = (Arc::clone(&group), log.clone());
                // The first pass is this thread's first turn, never the
                // start's: a mount that does not answer holds up this thread
                // alone, and the calls it waits on are left behind.
                std::thread::Builder::new()
                    .name("mounts".into())
                    .spawn(move || {
                        let attempts = crate::shares::Attempts::new(SUID_ATTEMPTS_MAX);
                        let mut since = false;
                        loop {
                            if let Some(info) = read_from_start(&mut mountinfo) {
                                mark_suid_mounts(&group, &attempts, &mut told, &info, since, &log);
                            }
                            since = true;
                            let mut wait = libc::pollfd { fd: mountinfo.as_raw_fd(), events: libc::POLLPRI, revents: 0 };
                            let every = i32::try_from(RESCAN_EVERY.as_millis()).unwrap_or(i32::MAX);
                            // SAFETY: waits on one descriptor this thread owns.
                            if unsafe { libc::poll(&mut wait, 1, every) } > 0 {
                                // A burst of mounts is taken as one change.
                                std::thread::sleep(Duration::from_millis(20));
                            }
                        }
                    })
                    .expect("the mounts thread starts");
            }
            Err(e) => log.warning(format!("cannot read the mount table, so no file system but those marked above is marked for program runs (R-027): {e}")),
        }
    }

    // The volumes judged under R-036, followed on a thread of their own once
    // every mark that answers an open is placed: the start waits for none of
    // it, and a share whose server does not answer holds up no open. Where no
    // group sees a use, it is said.
    {
        let volumes = |watched: bool| ::control::protocol::LinuxVolumes { setting: config.volumes.setting.name().to_owned(), watched, ..Default::default() };
        let group = (config.volumes.setting.on() && notes.is_some()).then(crate::notes::VolumeGroup::new);
        match group {
            Some(Ok(group)) => {
                let group = Arc::new(group);
                ending.keep(group.raw_fd());
                *shared.volumes.lock().unwrap_or_else(PoisonError::into_inner) = Some(volumes(true));
                let setup = crate::volfollow::Setup {
                    config: config.volumes.clone(),
                    group,
                    snapshot: Arc::clone(&volume_snapshot),
                    status: Arc::clone(&shared.volumes),
                    inbox: volume_tx,
                    dropped: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                    log: log.clone(),
                };
                if let Err(e) = crate::volfollow::spawn(setup) {
                    log.warning(format!("volumes: the thread that follows them could not be made, so a session's use of a volume is NOT told (R-036): {e}"));
                    *shared.volumes.lock().unwrap_or_else(PoisonError::into_inner) = Some(volumes(false));
                }
            }
            Some(Err(e)) => {
                log.warning(format!("volumes: no notification group could be made for them, so a session's use of a volume is NOT told (R-036): {e}"));
                *shared.volumes.lock().unwrap_or_else(PoisonError::into_inner) = Some(volumes(false));
            }
            None => {
                *shared.volumes.lock().unwrap_or_else(PoisonError::into_inner) = Some(volumes(notes.is_some()));
                if config.volumes.setting.on() {
                    log.warning(crate::volumes::NOT_WATCHED);
                } else {
                    log.info(crate::volumes::start_line(config.volumes.setting, &[]));
                }
            }
        }
    }
    // The keys `IdentityFile` lines name (R-002), on a thread of their own,
    // off the start and the rescan, each key's file, or the folder of one
    // not made yet, marked whatever the marks, with its identity kept.
    {
        let (group_f, group_d, idents, say) = (Arc::clone(&group), Arc::clone(&group), Arc::clone(&idents), log.clone());
        let hooks = crate::identity_keys::Hooks {
            mark_file: Box::new(move |path, key| mark_checked(&group_f, path, Some(key), FAN_OPEN_PERM)),
            mark_folder: Box::new(move |dir| mark_checked(&group_d, dir, None, FAN_OPEN_PERM | FAN_EVENT_ON_CHILD)),
            ident: Box::new(move |path, key| {
                let ident = notes::ident_at_key(path, key);
                idents.lock().unwrap_or_else(PoisonError::into_inner).insert(key, ident);
            }),
            say: Box::new(move |line| say.info(line)),
        };
        if let Err(e) = crate::identity_keys::spawn(Arc::clone(&index), Arc::clone(&identity_state), hooks) {
            log.warning(format!("cannot start the identity keys thread: {e}; keys IdentityFile lines name outside ~/.ssh are not known"));
        }
    }

    // The rescan, for credentials made after the start.
    {
        let (homes, index, idents, group, marks, guard_inodes) = (homes.clone(), Arc::clone(&index), Arc::clone(&idents), Arc::clone(&group), config.marks, Arc::clone(&guard_inodes));
        let (system_on, test_places, traces_on) = (config.system_secrets.on(), config.test_system_places.clone(), config.traces.on());
        let log = log.clone();
        std::thread::Builder::new()
            .name("rescan".into())
            .spawn(move || {
                // Each pass is made on a thread of its own and waited for no
                // longer than RESCAN_WITHIN, by its own key: the walks look at
                // paths by their text after the mount table was read, so a
                // path swapped for a mount that does not answer holds that
                // pass alone, and not this thread, which also keeps Guard's
                // own files known.
                let mut passes = crate::shares::Passes::new(RESCAN_CALLS);
                let homes: Arc<[String]> = homes.into();
                let test_places: Arc<[String]> = test_places.into();
                let (records_homes, records_log) = (Arc::clone(&homes), log.clone());
                let records = move |passes: &mut crate::shares::Passes| {
                    if traces_on {
                        let homes = Arc::clone(&records_homes);
                        rescan_pass(passes, &records_log, "the records of what happened", move || {
                            crate::traces::scan_records(&homes, &crate::shares::Guard::read());
                        });
                    }
                };
                // The records of what happened are known by their file from
                // here, not from the first pass, which is five seconds on.
                records(&mut passes);
                loop {
                    std::thread::sleep(RESCAN_EVERY);
                    for home in homes.iter() {
                        let (one, index, idents, group) = (vec![home.clone()], Arc::clone(&index), Arc::clone(&idents), Arc::clone(&group));
                        rescan_pass(&mut passes, &log, home, move || {
                            scan_homes(&one, &index, &idents, &group, marks, &crate::shares::Guard::read());
                        });
                    }
                    let (index, idents, group, places) = (Arc::clone(&index), Arc::clone(&idents), Arc::clone(&group), Arc::clone(&test_places));
                    rescan_pass(&mut passes, &log, "the system's folders", move || {
                        scan_system(system_on, &index, &idents, &group, marks, &crate::shares::Guard::read(), &places);
                    });
                    // A walk of the system's folders or a home cut by a limit, said when it
                    // begins: the start's pass is said by the first of these.
                    for line in crate::system_secrets::take_lines().into_iter().chain(crate::outside::kept::take_lines()) {
                        log.warning(line);
                    }
                    records(&mut passes);
                    let guard_inodes = Arc::clone(&guard_inodes);
                    rescan_pass(&mut passes, &log, "Guard's own files", move || {
                        let found = guard_snapshot();
                        *guard_inodes.lock().unwrap_or_else(PoisonError::into_inner) = found;
                    });
                }
            })
            .expect("the rescan starts");
    }

    // Guard's own BPF programs, which refuse a session's starts outside
    // itself that write no file (`outside/`): loaded now, with the reader
    // answering this daemon's own opens, and before lineage's seed, so that
    // the window map holds every process the seed's moves leave. Where they
    // cannot be had, every pin is taken away and the log, every stats line
    // and `guard-setup.sh status` say so.
    let mut outside_not = None;
    let mut groups_not = Vec::new();
    let mut telling = None;
    // Whether the exposed program records each listen, or why not, so that
    // listeners are then marked by the listing alone.
    let exposed_at_listen: Result<(), String>;
    // Whether R-022's rename and link programs run, so that a script's
    // opens wait for no notes for R-022.
    let mut reads_on = false;
    // The session cgroups there now, for the programs' sessions map, filled
    // before they attach.
    let cgroups = membership.hierarchy.as_mut().map(Hierarchy::cgroups).unwrap_or_default();
    // The program that tells how each open is made, which stands alone: with
    // it or without, every open is judged by the same rules.
    if config.open_flags {
        match crate::watchdog::contained(|| crate::outside::flags::start(config.test_tracing)).unwrap_or_else(|e| Err(format!("its start panicked: {e}"))) {
            Ok(form) => log.info(format!("{}, {form} on security_file_open", crate::outside::flags::RUNS)),
            Err(e) => log.warning(format!("{}: {e}", crate::outside::flags::RUNS_NOT)),
        }
    }
    // A panic in it, as a name its start asks the kernel's BTF for and has
    // not read, is the BPF layer's alone: the daemon runs without it, as for
    // any start that fails.
    let outside_started = crate::watchdog::contained(|| {
        crate::outside::run::start(
            &config,
            membership.hierarchy.as_ref().map(Hierarchy::name),
            &cgroups,
            &log,
            outside_tx,
            Arc::clone(&counters.outside_skipped),
            Arc::clone(&counters.outside_stopped),
            Arc::clone(&shared.outside_moved),
            Arc::clone(&shared.outside_unixrecvd_full),
        )
    })
        .unwrap_or_else(|e| Err(format!("{}: {e}", crate::outside::run::START_PANICKED)));
    match outside_started {
        Ok(r) => {
            log.info(format!(
                "starts outside the session refused by Guard's BPF programs ({}), pinned under {}{}; the session bus {} to sessions; the bus proxy {}; \
                 a session's removal and renaming of a socket made outside it {}",
                r.attached.join(", "),
                crate::outside::load::PIN_DIR,
                if r.reused.is_empty() { String::new() } else { format!(", the maps {} kept from before", r.reused.join(", ")) },
                if config.session_bus == crate::outside::record::Verdict::Refused { "refused" } else { "told" },
                config.bus_proxy.as_deref().map_or_else(|| "off".to_owned(), |p| format!("at {p}")),
                match (r.failed.iter().any(|(g, _)| *g == crate::outside::load::Group::Places), &r.survey) {
                    (true, _) => "NOT refused",
                    (false, Err(_)) => "refused, but NOT for those made before the start",
                    (false, Ok(())) => "refused",
                },
            ));
            if let Err(e) = &r.survey {
                groups_not.push(format!("{}: {e}", crate::outside::run::SURVEY_FAILED));
            }
            for (g, e) in &r.failed {
                let line = format!("{}: {e}", crate::outside::run::not_running(*g));
                log.warning(line.clone());
                groups_not.push(line);
            }
            // The folders above the paths closed to sessions, held or not;
            // install.sh reads which.
            match &r.closed {
                Some(Ok(n)) => log.info(format!("{}: {n} folders", crate::outside::run::CLOSED_HELD)),
                Some(Err(e)) => {
                    let line = format!("{}: {e}", crate::outside::run::CLOSED_NOT_HELD);
                    log.warning(line.clone());
                    groups_not.push(line);
                }
                None => {}
            }
            // Guard's own places, held or not, where R-008's programs for
            // them were asked for.
            match &r.guard_held {
                Some(Ok(n)) => log.info(format!("{}: {n} places", crate::outside::run::GUARD_HELD)),
                Some(Err(e)) => {
                    let line = format!("{}: {e}", crate::outside::run::GUARD_NOT_HELD);
                    log.warning(line.clone());
                    groups_not.push(line);
                }
                None => {}
            }
            // How the programs on security functions run, and each group the
            // kernel would not take as BPF LSM programs.
            log.info(r.forms.clone());
            for (g, e) in &r.not_lsm {
                log.warning(format!("{} ({}): {e}", crate::outside::load::NOT_LSM, g.name()));
            }
            // So guard status and guard coverage say which groups are in
            // force, and which are not.
            let failed: Vec<crate::outside::load::Group> = r.failed.iter().map(|(g, _)| *g).collect();
            let mut status = report::outside_status(Ok((&failed, r.survey.is_ok())), config.session_bus, config.bus_proxy.as_deref(), config.network.on());
            status.skippable = r.skippable.clone();
            status.skippable_groups = r.skippable_groups.iter().map(|g| (*g).to_owned()).collect();
            status.bulk_birth = r.bulk_birth && !failed.contains(&crate::outside::load::Group::Bulk);
            // R-033's two programs, each by its setting, and each a group of
            // its own where it loaded.
            report::reach_status(&mut status, config.signals, config.attach, &failed);
            report::input_status(&mut status, config.input);
            report::network_status(&mut status, config.network.switches.network);
            report::root_sockets_status(&mut status, config.root_sockets);
            report::guard_status(&mut status, config.guard_files, config.guard_signals, &failed);
            report::evade_status(&mut status, config.exec_by_fd, config.hidden_attributes, &failed);
            let files_named = status.loaded(::control::protocol::OUTSIDE_GUARD);
            report::trace_status(&mut status, config.trace_programs, files_named, &failed);
            report::tools_status(&mut status, config.session_tools);
            report::devices_status(&mut status, config.device_capture, config.device_raw, &failed);
            report::module_status(&mut status, config.module_loads, &failed);
            for line in crate::outside::tell::reach_started(config.signals, config.attach, &failed, config.mode == Mode::Observe) {
                log.info(line);
            }
            for line in crate::outside::tell::guard_started(config.guard_files, config.guard_signals, &failed, config.mode == Mode::Observe) {
                log.info(line);
            }
            for line in crate::outside::tell::evade_started(config.exec_by_fd, config.hidden_attributes, &failed, config.mode == Mode::Observe) {
                log.info(line);
            }
            if let Some(line) = crate::outside::tell::module_loads_started(config.module_loads, &failed, config.mode == Mode::Observe) {
                log.info(line);
            }
            if !failed.contains(&crate::outside::load::Group::Guard) {
                log.info(crate::outside::tell::trace_started(config.trace_programs, config.mode == Mode::Observe));
            }
            report::kept_status(&mut status, r.no_kept.is_none());
            let _ = shared.outside.set(status);
            match &r.no_kept {
                None => log.info(crate::outside::kept::started(config.mode == Mode::Observe)),
                Some(e) => {
                    let line = format!("{}: {e}", crate::outside::kept::NOT_REFUSED);
                    log.warning(line.clone());
                    groups_not.push(line);
                }
            }
            reads_on = r.reads_on;
            if reads_on {
                log.info(crate::outside::run::READS_REFUSED);
            }
            if !failed.contains(&crate::outside::load::Group::Proc) {
                log.info(crate::outside::tell::proc_started(config.mode == Mode::Observe));
            }
            // R-014's, counted where its programs run, and how a file from
            // before a session is told; where they do not, the line above
            // says so, and the daemon counts opens for writing alone.
            if !failed.contains(&crate::outside::load::Group::Bulk) {
                let birth = if r.bulk_birth { crate::outside::bulk::BIRTH_READ } else { crate::outside::bulk::BIRTH_UNREAD };
                log.info(format!("{}; {birth}", crate::outside::bulk::COUNTED));
            }
            // Each session cgroup made and removed from now on told to the
            // sessions map, made before any process is moved in, and to
            // R-014's keeper, which gives each outermost one its slot.
            if let Some(h) = &mut membership.hierarchy {
                h.set_sink(Box::new(crate::outside::bulk::Sink { reads: r.sessions, keeper: r.bulk.clone() }));
            }
            membership.window = Some(r.window);
            membership.listeners = r.listeners;
            membership.lineage = Some(r.lineage);
            membership.bulk = r.bulk;
            membership.judges = r.judges.clone();
            exposed_at_listen = match r.listens {
                Some(Ok(l)) => {
                    membership.listens = Some(l);
                    Ok(())
                }
                Some(Err(e)) => Err(e),
                None => Err("the exposed switch is off".to_owned()),
            };
            // guard status and guard coverage read the forwarder's own
            // live state, not just its BPF groups'.
            if let Some(net) = &r.net {
                let net = Arc::clone(net);
                let _ = shared.forwarder_up.set(Box::new(move || net.forwarder_up()));
            }
            let _ = counters.outside_queue.set(Arc::clone(&r.queue));
            telling = Some(crate::outside::run::Telling::new(r.reasons, r.queue, r.ns_per_tick, r.closed_known, r.judges, r.naming, r.net).with_guard(r.guard_known));
        }
        Err(e) => {
            crate::outside::run::unpin(&log);
            log.warning(format!("{}: {e}", crate::outside::run::NOT_REFUSED));
            // R-022's renames not refused either, said in their own words,
            // for guard-setup.sh status.
            let line = format!("{}: no BPF program of Guard's is loaded", crate::outside::run::READS_NOT_REFUSED);
            log.warning(line.clone());
            groups_not.push(line);
            let line = format!("{}: no BPF program of Guard's is loaded", crate::outside::kept::NOT_REFUSED);
            log.warning(line.clone());
            groups_not.push(line);
            // Nor R-029's reads.
            let line = format!("{}: no BPF program of Guard's is loaded", crate::outside::run::PROC_NOT_REFUSED);
            log.warning(line.clone());
            groups_not.push(line);
            // Nor R-014's removals, renames and truncations, the daemon
            // counting opens for writing alone.
            let line = format!("{}: no BPF program of Guard's is loaded", crate::outside::run::BULK_NOT_COUNTED);
            log.warning(line.clone());
            groups_not.push(line);
            if !config.closed.is_empty() {
                let line = format!("{}: no BPF program of Guard's is loaded", crate::outside::run::CLOSED_NOT_HELD);
                log.warning(line.clone());
                groups_not.push(line);
            }
            // Nor R-008's, R-044's, R-046's, R-047's or R-102's, where they were asked for.
            for (asked, words) in [
                (config.guard_files.on(), crate::outside::run::GUARD_FILES_NOT_KEPT),
                (config.guard_signals.on(), crate::outside::run::GUARD_SIGNALS_NOT_JUDGED),
                (config.exec_by_fd.on() || config.hidden_attributes.on(), crate::outside::run::EVADE_NOT_JUDGED),
                (config.module_loads.on(), crate::outside::run::MODULES_NOT_JUDGED),
                (config.trace_programs.on(), crate::outside::run::TRACE_NOT_JUDGED),
                (config.device_capture.on() || config.device_raw.on(), crate::outside::run::DEVICES_NOT_JUDGED),
            ] {
                if asked {
                    let line = format!("{words}: no BPF program of Guard's is loaded");
                    log.warning(line.clone());
                    groups_not.push(line);
                }
            }
            let mut status = report::outside_status(Err(&e), config.session_bus, config.bus_proxy.as_deref(), config.network.on());
            report::input_status(&mut status, config.input);
            report::network_status(&mut status, config.network.switches.network);
            report::tools_status(&mut status, config.session_tools);
            report::devices_status(&mut status, config.device_capture, config.device_raw, &[crate::outside::load::Group::Devices]);
            report::module_status(&mut status, config.module_loads, &[crate::outside::load::Group::Modules]);
            let _ = shared.outside.set(status);
            exposed_at_listen = Err(format!("Guard's BPF programs are not loaded: {e}"));
            outside_not = Some(e);
        }
    }
    let outside_word = if telling.is_some() { "refusing" } else { "NOT-REFUSED" };

    // Lineage: the processes already running, with what happened meanwhile,
    // and the CI steps open before a restart, given back before the seed so
    // that what runs in them is in them again.
    let mut procs = Procs::new(Proc, config.roots.clone());
    procs.use_homes(Arc::clone(&reads_homes));
    // The handlers lineage marks by, for the switches that are on: sshd's
    // and the content handlers'. With every switch off, none, and lineage is
    // as before.
    let mut handlers: Vec<lineage::Handler> = Vec::new();
    let mut privsep = None;
    // The remote kind, with its switch on: sshd's files mark its
    // processes, and a login's own is its root. With it off, lineage is
    // as before.
    if config.remote.on() {
        let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        privsep = crate::procs::privsep_uid(&passwd);
        // With no sshd account read, no handler, so no root at all, said
        // loudly.
        match crate::procs::remote_handlers(privsep) {
            Ok(remote) => {
                handlers.extend(remote);
                // A reader of its own wakes the worker at a change of account
                // that may be a login's, so the login's root is moved at once
                // rather than at the idle drain.
                let wake = remote_tx.clone();
                let latch = Arc::clone(&wake_latch);
                let said = log.clone();
                let spawned = std::thread::Builder::new().name("remote-wake".into()).spawn(move || {
                    if let Err(e) = crate::watchdog::contained(|| remote_wake(&wake, &latch, privsep, &said)) {
                        said.warning(format!("{REMOTE_WAKE_STOPPED}: {e}"));
                    }
                });
                if let Err(e) = spawned {
                    log.warning(format!("{REMOTE_WAKE_STOPPED}: {e}"));
                }
            }
            Err(e) => log.warning(e),
        }
        // Whether sshd gives a login's own process the login user ID it is
        // known by.
        let mut dropins: Vec<PathBuf> = std::fs::read_dir("/etc/ssh/sshd_config.d")
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "conf"))
            .collect();
        dropins.sort();
        let dropins: Vec<String> = dropins.iter().filter_map(|p| std::fs::read_to_string(p).ok()).collect();
        let main = std::fs::read_to_string("/etc/ssh/sshd_config").unwrap_or_default();
        let pam = std::fs::read_to_string("/etc/pam.d/sshd").unwrap_or_default();
        if let Some(w) = crate::procs::logins_unknown(&main, &dropins, &pam, std::path::Path::new("/proc/self/loginuid").exists()) {
            log.warning(w);
        }
    }
    // The content kind, with its switch on (`content.rs`): each handler's
    // images by their packaged files, each checked now, one that fails kept
    // unconfirmed, marking by its path alone, and said loudly, and their files
    // kept for lineage to match each exec at their paths by. With it off,
    // lineage is as before.
    let mut content_named: Vec<String> = Vec::new();
    let mut content_not: Vec<String> = Vec::new();
    if config.content.on() {
        let paths: Vec<String> = config.handlers.iter().map(|i| i.path.clone()).collect();
        let real = crate::content::Real::for_paths(&paths);
        let built = crate::content::build(&config.handlers, &|p| crate::content::verify(p, &real).map(|(file, _)| file));
        for said in &built.said {
            log.warning(said.clone());
        }
        content_not.extend(built.said.iter().cloned());
        content_named = built.handlers.iter().map(|(n, _)| n.clone()).collect();
        handlers.extend(built.handlers.into_iter().map(|(_, h)| h));
        procs.use_packaged(built.files);
    }
    if !handlers.is_empty() {
        procs.use_handlers(handlers, privsep);
    }
    if config.no_session_cores {
        procs.keep_session_execs();
    }
    if config.session_tools == policy::footholds::Setting::Told {
        let into = Arc::clone(&shared);
        procs.commands = Some(crate::commands::Commands::offering(Box::new(move |b| lock(&into.feed).offer(b))));
    }
    // The exposed kind, with its switch on (`exposed.rs`): a program's file
    // read below listeners, for their own code. With it off, lineage is as
    // before.
    if config.exposed.on() {
        procs.use_exposed();
    }
    // Set once the exposed kind's listing thread has started, or not, so
    // that what of the kind does not run is said with it.
    if config.content.on() && telling.is_none() {
        content_not.push(format!("{}, since Guard's BPF programs do not run", crate::content::ROOT_SOCKETS_NOT_REFUSED));
    }
    let mut footholds = ::control::protocol::LinuxFootholds {
        remote: config.remote.name().to_owned(),
        content: config.content.name().to_owned(),
        handlers: content_named.clone(),
        content_not,
        exposed: config.exposed.name().to_owned(),
        listing_interval_s: if config.exposed.on() { config.listing_interval.as_secs() } else { 0 },
        at_listen: config.exposed.on() && exposed_at_listen.is_ok(),
        at_listen_not: match (&exposed_at_listen, config.exposed.on()) {
            (Err(e), true) => e.clone(),
            _ => String::new(),
        },
        ..Default::default()
    };
    if config.exposed.on() && telling.is_none() {
        footholds.not_running.push(format!("{}, since Guard's BPF programs do not run", crate::exposed::ROOT_SOCKETS_NOT_REFUSED));
    }
    if let Some(h) = &membership.hierarchy {
        // With the root file system marked for every open, a program that
        // starts in the system's loader waits at its loader's first open.
        let held_first_open = config.marks == Marks::Filesystem && placed.iter().any(|p| p == "/");
        procs.use_marks(h.name().to_owned(), held_first_open);
    }
    let mut sessions = Sessions::default();
    let mut jobs = Jobs::default();
    let kept_in: Option<PathBuf> = listener.as_ref().and_then(|(_, path)| Path::new(path).parent().map(Path::to_path_buf));
    let mut got_on = || watchdog.got_on(Instant::now());
    watchdog.doing(Part::Reread);
    let running = procs.scan_telling(&mut got_on);
    let drained = connector.drain(|ev, ts| {
        procs.apply_drained(ev, ts);
        got_on();
    });
    procs.settle_exits();
    if let Some(dir) = &kept_in {
        // Loaded before any step is restored, but marked only after: a
        // step whose session had already ended by the time of this
        // restart is in no `Kept` record, so its own file would
        // otherwise lose the identity that catches it once something
        // moves it, which the load alone covers; a step still open and
        // kept across the restart needs its own located files back in
        // `ever_located` first, or marking before restoring them would
        // miss exactly the files such a step most needs covered. One
        // pass over the whole, restored set covers every step's own
        // files this way, so no per-step mark is needed for any of
        // them below.
        let kept = sessions.seed_restart(
            control::load_ever_located(dir, 0),
            control::load_refreshed(dir, 0),
            control::load_kept(dir, 0),
            |located| mark_located(&group, config.marks, located, &log),
            |k| {
                let tag = AgentTag { kind: AgentKind::CiStep, session: k.session.clone(), root_token: token(k.root, 0), outer: None };
                procs.restore(Opened { pid: k.root, start: k.root_start, ns: k.ns, tag })
            },
        );
        if kept > 0 {
            log.info(format!("kept {kept} CI steps' sessions across a restart"));
        }
        sync_ever_located(&sessions, &located_union, Some(dir), true, true, &log);
    }
    // The exposed kind's listing at the start, before the seed and anything
    // else, so that listeners already running are marked after a restart and
    // what they started before this daemon did is in the sessions it would
    // have been seen to start; each holder's generation from the scan.
    let mut seed_given = Vec::new();
    if config.exposed.on() {
        let net = std::fs::read_link("/proc/self/ns/net").ok().and_then(|l| crate::listing::ns_inode(&l.to_string_lossy()));
        let mut w = crate::exposed::Worker::new(crate::exposed::Host::read(&Proc, net));
        let began = Instant::now();
        let (listing, marking) = {
            let p = &procs;
            let lineage = |pids: &[u32], _: Instant| Some(pids.iter().filter_map(|pid| p.generation_of(*pid).map(|g| (*pid, (g, None)))).collect());
            crate::watchdog::contained(|| crate::listing::list_marking(&lineage)).unwrap_or_else(|e| (crate::listing::failed(&e), crate::listing::Marking::default()))
        };
        seed_given = w.at_seed(&mut procs, &listing, &marking);
        log.info(format!(
            "exposed: the listing at the start, before the seed, found {} listeners beyond loopback in {} ms, {} of them given to the seed to mark{}",
            marking.held.len(),
            began.elapsed().as_millis(),
            seed_given.len(),
            if listing.whole { String::new() } else { format!(", though it was not whole: {}", listing.notes.join(" ")) }
        ));
        if let Some(said) = crate::exposed::marking_not_whole(&w.marking) {
            log.warning(said);
        }
        // For guard status from the start, not only from the first listing
        // after it.
        shared.exposed_marking_whole.store(w.marking.whole, Ordering::Relaxed);
        shared.exposed_unjudged.store(w.marking.unjudged as u64, Ordering::Relaxed);
        membership.exposed = Some(w);
        membership.shared = Some(Arc::clone(&shared));
    }
    let seeded = procs.finish_seed(&running);
    // Each listener the start's listing gave the seed that lineage marked,
    // one in no session, said as a listing's are.
    for (pid, out) in &seed_given {
        if let crate::exposed::Outcome::Marked { root, provisional } = out
            && procs.marked_now(*pid)
        {
            let path = Proc.exe(*pid).unwrap_or_else(|| "(ended)".to_owned());
            log.info(crate::exposed::marked_line(*pid, &path, "by the listing at the start", *root, *provisional));
        }
    }
    keep_steps(kept_in.as_deref(), &procs, &sessions, &log);
    if drained.lost {
        procs.rebuild_telling(&mut got_on);
    }
    // The sessions found running, into their cgroups.
    watchdog.doing(Part::Moves);
    membership.reconcile(&mut procs, &log, &mut got_on, &mut || true);
    watchdog.doing(Part::Rest);
    no_cores(&mut procs, &log);
    procs.started.clear();
    procs.sessions_ended.clear();
    // The probing tripwire: its blocks to the report socket's feed, the
    // sessions it holds kept beside the decision log, and those held
    // before this start held again.
    {
        let kept_at = config.decision_log.as_deref().and_then(|p| Path::new(p).parent()).map(|d| d.join(::control::tripwire::KEPT_FILE).to_string_lossy().into_owned());
        let into = Arc::clone(&shared);
        let offer: crate::tripwire::Offer = Box::new(move |b| lock(&into.feed).offer(b));
        let saver = kept_at.clone().map(|p| crate::tripwire::start_saver(p, log.clone()));
        let mut trips = crate::tripwire::Trips::new(config.tripwire, crate::tripwire::say(log.clone()), Some(offer), saver);
        trips.set_boot(crate::tripwire::boot_id());
        procs.tripwire = Some(trips);
        log.info(format!("tripwire: {}", config.tripwire.describe()));
        if let Some(p) = &kept_at {
            crate::tripwire::worker::restore(&mut procs, crate::tripwire::read_kept(p, &log));
        }
    }
    log.info(format!(
        "started in {} ms: mode {:?}, marks {:?} on {placed:?}, {} homes, {files} credential files in {folders} folders{}, \
         {} processes ({} in sessions, {} sessions), deadline {} ms, run {run_id}",
        started.elapsed().as_millis(),
        config.mode,
        config.marks,
        homes.len(),
        if failed > 0 { format!(" ({failed} marks failed)") } else { String::new() },
        seeded.added,
        seeded.tagged,
        seeded.roots,
        config.deadline.as_millis(),
    ));
    crate::starts::started();
    match (&membership.hierarchy, &lineage_alone) {
        (Some(h), _) => log.info(format!(
            "each session's processes are held in Guard's cgroup hierarchy {}, whatever parent the process events connector names; \
             it has no controller, so how they run and are counted is unchanged",
            h.name()
        )),
        (None, Some(e)) => log.warning(format!("{LINEAGE_ALONE}: {e}")),
        (None, None) => {}
    }
    if let Some(e) = &outside_not {
        log.warning(format!("{}: {e}", crate::outside::run::NOT_REFUSED));
    }
    for line in &groups_not {
        log.warning(line.clone());
    }
    let held_by =if membership.hierarchy.is_some() { "cgroup" } else { "LINEAGE-ALONE" };
    // Said only with a switch on, so with both off the log is as before.
    let footholds_word = crate::exposed::word(&config);
    if let Some(line) = crate::exposed::start_line(&config, &exposed_at_listen, telling.is_some()) {
        if exposed_at_listen.is_ok() {
            log.info(line);
        } else {
            log.warning(line);
        }
    }
    if let Some(line) = crate::content::start_line(&config, &content_named, telling.is_some()) {
        if content_named.is_empty() || telling.is_none() {
            log.warning(line);
        } else {
            log.info(line);
        }
    }
    if let Some(line) = crate::exposed::root_sockets_line(&config, telling.is_some()) {
        if telling.is_some() {
            log.info(line);
        } else {
            log.warning(line);
        }
    }
    if config.remote.on() {
        log.info(format!(
            "footholds=remote:{}: every SSH login is a session of its own, its root sshd's process for the login once it runs as the account; {}",
            config.remote.name(),
            match config.remote {
                policy::footholds::Setting::Told => "told: a refusal there is let through and told, but R-008's, R-013's, R-016's, R-017's, R-018's, R-027's and R-028's",
                _ => "refused: every rule refuses there as in any session",
            }
        ));
    }
    if !closed.is_empty() {
        log.info(format!("closed to every session under {}: {}", policy::CLOSED.rule, closed.join(", ")));
    }
    if config.no_session_cores {
        log.info("every program a session starts is given a core limit of 0 at its exec, so no dump of it is written to a file (--no-session-cores)");
    }
    if let Some((listener, path)) = listener {
        let warn = log.clone();
        std::thread::Builder::new()
            .name("control".into())
            .spawn(move || socket::serve(listener, control_tx, socket::peer, 0, |e| warn.warning(e)))
            .expect("the control thread starts");
        log.info(format!("control socket at {path}: CI steps' sessions are opened through it"));
    }
    if let Some((listener, path, program)) = account_listener {
        // The accounts it answers, each looked up once, now;
        // one not found, or root's, is left out and said.
        let mut found = Vec::new();
        for a in &config.account_allow {
            match crate::session_account::lookup(a) {
                Ok(acct) if acct.uid == 0 => log.warning(format!("--account-allow {a} is root's user, which the account socket never answers; left out")),
                Ok(acct) => found.push((acct.uid, a.clone())),
                Err(e) => log.warning(format!("--account-allow {a}: {e}; left out, so the account socket does not answer it")),
            }
        }
        let allowed = account::Allowed::new(found);
        let answers = if allowed.is_empty() {
            "it answers no account: none is named with --account-allow".to_owned()
        } else {
            format!("an account without sudo may have its CI steps' sessions made through it; it answers {} alone", allowed.describe())
        };
        let say = log.clone();
        std::thread::Builder::new()
            .name("account-socket".into())
            .spawn(move || account::serve(listener, account_tx, program, allowed, move |line| say.info(line)))
            .expect("the account socket's thread starts");
        log.info(format!("account socket at {path}: {answers}"));
    }
    // The polkit socket: polkit's rule asks it whether the
    // process asking polkit for something is in a session, and refuses one
    // that is, or one it gets no answer for in time; with no daemon
    // listening, it leaves every request to polkit (`polkit::Answer`),
    // since with the daemon down no other rule of Guard's holds either,
    // so refusing here too would only break the developer's own prompts
    // for no gain. It answers root and polkit's
    // own account alone; its folder and socket are open to every account,
    // since polkit's daemon is not root, and the peer is judged as it
    // connects, before anything it sent is read.
    if let Some(path) = config.polkit_socket.as_deref() {
        match socket::listen_open(path, 0) {
            Ok(listener) => {
                let mut allowed = vec![0];
                match crate::session_account::lookup(crate::polkit::POLKIT_ACCOUNT) {
                    Ok(a) => allowed.push(a.uid),
                    Err(e) => log.warning(format!(
                        "no account {} for polkit's daemon, so the polkit socket answers root alone, and polkit's rule, finding no answer, refuses every request: {e}",
                        crate::polkit::POLKIT_ACCOUNT
                    )),
                }
                let warn = log.clone();
                std::thread::Builder::new()
                    .name("polkit-socket".into())
                    .spawn(move || crate::polkit::serve(listener, polkit_tx, socket::peer, allowed, Msg::Polkit, |e| warn.warning(e)))
                    .expect("the polkit socket's thread starts");
                shared.polkit_served.store(true, Ordering::Relaxed);
                log.info(format!("polkit socket at {path}: polkit's rule asks it whether a process is in a session, and refuses one that is"));
            }
            Err(e) => log.warning(format!(
                "no polkit socket at {path}, so polkit's rule finds no daemon there and leaves every request to polkit's other rules, a session's among them: {e}"
            )),
        }
    }
    // Each remote login recorded from logind under R-025, on a thread of its
    // own; the worker writes each record.
    {
        let said = log.clone();
        // The logins told kept for the boot beside the report socket, as
        // the blocks are, so that a restart records none of them again.
        let told_at = report_listener.as_ref().and_then(|(_, p)| Path::new(p).parent().map(|d| d.join(crate::logind::TOLD_FILE)));
        let started = crate::logind::follow(
            move |seen| {
                let _ = login_tx.send(Msg::Login(seen));
            },
            move |line| match line {
                Ok(l) => said.info(l),
                Err(e) => said.warning(e),
            },
            told_at,
        );
        if let Err(e) = started {
            log.warning(format!("remote logins are not recorded: the thread that follows logind did not start: {e}"));
        }
    }
    // The exposed kind's listing: on a thread of its own, every
    // --listing-interval-s
    // seconds and at once when the worker asks, after listens were lost, a
    // rebuild, or a provisional mark; each listing sent to the worker, which
    // marks its listeners.
    if config.exposed.on() {
        let (now_tx, now_rx) = mpsc::sync_channel::<()>(1);
        membership.list_now = Some(now_tx);
        let (tx, said, every) = (exposed_tx.clone(), log.clone(), config.listing_interval);
        let spawned = std::thread::Builder::new().name("exposed-listing".into()).spawn(move || {
            // The first at once, the seed done, so that what the start's
            // listing judged before lineage held any session is judged again
            // with its sessions.
            let mut first = true;
            loop {
                if !std::mem::take(&mut first) {
                    match now_rx.recv_timeout(every) {
                        Ok(()) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => return,
                    }
                }
                let (listing, marking) = crate::watchdog::contained(|| crate::listing::list_marking(&listed_lineage(&tx))).unwrap_or_else(|p| {
                    said.warning(format!("the exposed kind's listing of what listens failed: {p}"));
                    (crate::listing::failed(&p), crate::listing::Marking::default())
                });
                if tx.send(Msg::Exposed(Arc::new(listing), Arc::new(marking))).is_err() {
                    return;
                }
            }
        });
        if let Err(e) = spawned {
            let said = format!("{}: {e}", crate::exposed::LISTING_NOT_RUNNING);
            log.warning(said.clone());
            footholds.not_running.push(said);
        }
    }
    let _ = shared.footholds.set(footholds);
    if let Some((listener, path)) = report_listener {
        // The listing of what listens to the network, made on a helper
        // thread of its own, one at a time, by its own deadline; the worker
        // asked only for its holders' lineage. With the exposed switch on, a
        // listing asked for marks too.
        let listed_tx = report_tx.clone();
        let marks_tx = config.exposed.on().then(|| exposed_tx.clone());
        let (stuck, failed) = (log.clone(), log.clone());
        let _ = shared.exposure.set(report::Exposure {
            // A listing stuck past its time is said, and another started
            // beside it.
            lister: Arc::new(crate::listing::Lister::default().saying(move |l| stuck.warning(l))),
            // A panic in it is contained, as the BPF layer's are, and said
            // in a listing of none and in the journal, rather than ending
            // the daemon.
            make: Arc::new(move || {
                let (l, marking) = crate::watchdog::contained(|| crate::listing::list_marking(&listed_lineage(&listed_tx))).unwrap_or_else(|p| {
                    failed.warning(format!("the listing of what listens failed: {p}"));
                    (crate::listing::failed(&p), crate::listing::Marking::default())
                });
                if let Some(tx) = &marks_tx {
                    let _ = tx.send(Msg::Exposed(Arc::new(l.clone()), Arc::new(marking)));
                }
                l
            }),
        });
        // The tripwire's requests, which the worker answers.
        let trip_tx = Mutex::new(report_tx.clone());
        let _ = shared.tripwire.set(Arc::new(move |ask: report::TripAsk| {
            let (reply, answer) = mpsc::sync_channel(1);
            if lock(&trip_tx).send(Msg::Trip(ask, reply)).is_err() {
                return ::control::protocol::Reply::Error { error: "guardd-linux is stopping".into() };
            }
            answer.recv_timeout(WHO_WAIT).unwrap_or_else(|_| ::control::protocol::Reply::Error { error: "guardd-linux did not answer in time".into() })
        }));
        let (shared, warn) = (Arc::clone(&shared), log.clone());
        let who = who_asker(report_tx);
        std::thread::Builder::new()
            .name("report".into())
            .spawn(move || report::serve(listener, shared, socket::peer, pin_asker, who, |e| warn.warning(e)))
            .expect("the report socket's thread starts");
        log.info(format!("report socket at {path}: guard and its notifier are shown what was refused, each account its own"));
    }
    if let Some((listener, path)) = agent_listener {
        // The proxies it answers, each with its developer, looked up once,
        // now; one not found is left out and said.
        let mut found = Vec::new();
        for (proxy, developer) in &config.agent_proxies {
            match (crate::session_account::lookup(proxy), crate::session_account::lookup(developer)) {
                (Ok(p), Ok(d)) if p.uid != 0 && d.uid != 0 && p.uid != d.uid => found.push(crate::agent_ask::Proxy {
                    uid: p.uid,
                    name: proxy.clone(),
                    developer: d.uid,
                    developer_name: developer.clone(),
                }),
                (Ok(_), Ok(_)) => log.warning(format!("--agent-proxy {proxy}:{developer} names root's user, or one account twice; left out")),
                (Err(e), _) | (_, Err(e)) => log.warning(format!("--agent-proxy {proxy}:{developer}: {e}; left out")),
            }
        }
        let proxies = crate::agent_ask::Proxies::new(found);
        let answers = if proxies.is_empty() {
            "it answers no proxy: none is named with --agent-proxy".to_owned()
        } else {
            format!("it answers {}", proxies.describe())
        };
        let say = log.clone();
        let hold = config.test_agent_hold;
        std::thread::Builder::new()
            .name("agent-socket".into())
            .spawn(move || crate::agent_ask::serve(listener, agent_tx, proxies, hold, move |line| say.info(line)))
            .expect("the agent socket's thread starts");
        log.info(format!("SSH agent answer socket at {path}: {answers}"));
    }
    if let Some((listener, path)) = bus_listener {
        // The accounts whose proxy it hears, each looked up once now; one
        // not found, or root's, is left out and said.
        let mut uids: Vec<u32> = Vec::new();
        for a in &config.bus_accounts {
            match crate::session_account::lookup(a) {
                Ok(u) if u.uid != 0 => uids.push(u.uid),
                Ok(_) => log.warning(format!("--bus-account {a} names root's user; left out")),
                Err(e) => log.warning(format!("--bus-account {a}: {e}; left out")),
            }
        }
        let accounts = if uids.is_empty() {
            "it hears no account's proxy, since none is named with --bus-account, so no session reaches the Secret Service and the proxies' refusals are told in their own journals alone".to_owned()
        } else {
            format!("it hears the proxy of {} alone", uids.iter().map(|uid| format!("uid {uid}")).collect::<Vec<_>>().join(", "))
        };
        let say = log.clone();
        let hierarchy = membership.hierarchy.as_ref().map(|h| h.name().to_owned());
        std::thread::Builder::new()
            .name("bus-socket".into())
            .spawn(move || crate::bus_ask::serve(listener, bus_tx, uids, hierarchy, move |line| say.info(line)))
            .expect("the bus socket's thread starts");
        log.info(format!(
            "bus proxy answer socket at {path}: guard-bus-proxy is installed, each account's listening at {}, and is heard from no process in a session; {accounts}; {}",
            crate::bus_wire::proxy_socket(0).replace("/0/", "/UID/"),
            secret_items_words(&secret_items)
        ));
    }

    // The worker's time on each event, on those of sessions alone, and
    // each event's wait from its read to its answer.
    let answers = Arc::new(Latency::default());
    let session_answers = Arc::new(Latency::default());
    let waits = Arc::new(Latency::default());
    // How long opens were put aside for their threads to wait in them.
    let put_aside = Arc::new(Latency::default());
    let creates_dropped = notes.as_ref().map(|n| n.creates.counter());
    if let Some(every) = config.stats_every {
        let (counters, watchdog, answers, session_answers, waits, put_aside, trace_counts, log) = (
            Arc::clone(&counters),
            Arc::clone(&watchdog),
            Arc::clone(&answers),
            Arc::clone(&session_answers),
            Arc::clone(&waits),
            Arc::clone(&put_aside),
            Arc::clone(&trace_counts),
            log.clone(),
        );
        std::thread::Builder::new()
            .name("stats".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(every);
                    let c = |a: &AtomicU64| a.load(Ordering::Relaxed);
                    log.info(format!(
                        "stats held_by={held_by} outside={outside_word}{footholds_word} events={} opens={} execs={} in_session={} refused={} own={} lost={} late={} late_refused={} \
                         outside_refused={} outside_told={} outside_held={} outside_dropped={} outside_skipped={} log_dropped={} records_lost={} | decision {} | session decision {} | wait {} | put aside {} | told by the program at the open {} {} | longest look at an opener {}us \
                         | late before their own time {}, longest wait of one {}us \
                         | scripts' catch-up {} in {} us, {} with notes left | creates dropped {} | {} | {}",
                        c(&counters.events),
                        c(&counters.opens),
                        c(&counters.execs),
                        c(&counters.in_session),
                        c(&counters.refused),
                        c(&counters.own),
                        c(&counters.lost),
                        c(&watchdog.answered),
                        c(&watchdog.refused),
                        c(&counters.outside_refused),
                        c(&counters.outside_told),
                        c(&counters.outside_held),
                        c(&counters.outside_dropped),
                        counters.outside_skipped.total(),
                        log.dropped(),
                        log.records_lost(),
                        answers.summary(),
                        session_answers.summary(),
                        waits.summary(),
                        put_aside.summary(),
                        crate::outside::flags::uses(),
                        crate::outside::flags::untold(),
                        opener::longest_look(),
                        c(&watchdog.answered_early),
                        c(&watchdog.longest_wait),
                        c(&counters.reads_catch_ups),
                        c(&counters.reads_catch_up_us),
                        c(&counters.reads_catch_up_left),
                        creates_dropped.as_ref().map_or(0, |c| c.load(Ordering::Relaxed)),
                        trace_counts.line(),
                        crate::disguise::stats_words(),
                    ));
                }
            })
            .expect("the stats thread starts");
    }

    tell_consumers(&mut binder, &consumers, &log, &shared);
    // Whether the report socket was last told that Yama's scope has been
    // seen below 2, which the binder finds at a decision too.
    let mut scope_told = binder.attachable();
    tell_agent_clients(&mut agent_binder, &agent_clients, &log);

    // The worker takes reloads from here; one asked during the start is
    // asked now.
    let pending = Arc::clone(&signals.pending);
    let _ = signals.reload.set(reload_tx.clone());
    if signals.early.swap(false, Ordering::AcqRel) && pending.ask() {
        let _ = reload_tx.send(Msg::Reload);
    }

    // Each session's project, for R-013, as the macOS daemon keeps them.
    let mut projects = Projects::default();
    // R-014's count of opens for writing where Guard's BPF maps are not
    // there to share, the daemon's alone, as macOS counts.
    let mut bulk_alone = (policy::bulk::Counter::default(), policy::bulk::Slow::default());
    let mut history_told = policy::persist::Told::default();
    let mut once_told = policy::persist::Told::default();
    // How many of the bus proxy's refusals were told, for each session and
    // name, in its minute.
    let mut bus_told = crate::bus_ask::Told::default();
    // The worker.
    let mut seq = 0u64;
    let mut programs = decide::ProgramBudget::default();
    // Whether the last turn was one of an open put aside.
    let mut aside_last = false;
    // Whether the last drain stopped with more waiting, so the next comes at
    // once rather than after the idle wait.
    let mut behind = false;
    // Each remote login recorded, by logind's session, with its leader as
    // the login's record named it, for the record of its end.
    let mut logins = crate::logind::Logins::default();
    let mut login_places = policy::remote::Places::default();
    crate::calls::keep(&watchdog.worker_calls);
    let mut steps = Steps::new(Arc::clone(&watchdog), Instant::now);
    // The requests waiting for lineage to reach them, one answered in every
    // other turn, so that neither they nor the opens wait for the other; and
    // the batch of the BPF programs' records that waits among them.
    let mut turns: Turns<Msg> = Turns::default();
    let mut outside_batch = OneBatch::default();
    // One bounded drain, for the open it is given or for none.
    macro_rules! drain_once {
        ($open:expr) => {
            drain(&connector, &mut procs, &mut membership, &mut projects, &mut notes, &counters, &log, &run_id, &mut seq, config.mode, &mut steps, $open, &shared, &mut programs)
        };
    }
    macro_rules! step_over {
        () => {
            if let Some(line) = steps.end() {
                log.warning(line);
            }
        };
    }
    // The start is over.
    watchdog.end();
    watchdog.lineage_at(monotonic_ns(), Instant::now());
    crate::cover::end(Path::new(LINEAGE_DIR));
    loop {
        // A session the tripwire holds paused, stopped again, and a stopped
        // one's processes ended again, at most once a second, watched as an
        // event is.
        if procs.tripwire.as_ref().is_some_and(crate::tripwire::Trips::holding) {
            steps.begin("the tripwire's holds");
            crate::tripwire::worker::sweep(&mut procs);
            step_over!();
        } else if procs.tripwire.is_some() && crate::tripwire::paused_dirty() {
            // Nothing held: the paused map emptied, once.
            crate::tripwire::worker::sweep(&mut procs);
        }
        for change in ::control::guards::take(&guard_changes) {
            seq += 1;
            let (own, exe) = (procs.token_of(self_pid as u32), opener::program(std::fs::read_link("/proc/self/exe").ok().map(Into::into)));
            log.record(decide::guard_change(&run_id, seq, config.mode, change, own, exe));
        }
        if let Some(n) = asides.borrow_mut().untold.said(Instant::now()) {
            log.info(logging::not_told_line(n));
        }
        for (refused, counted) in unreadable.iter_mut().enumerate() {
            if let Some(n) = counted.said(Instant::now()) {
                log.info(logging::unreadable_thread_line(n, refused == 1));
            }
        }
        // An open put aside whose thread waits by now, or whose time is over,
        // by turns with the requests and with what the channel holds.
        let ready = if aside_last || asides.borrow().is_empty() {
            None
        } else {
            steps.begin("a look at the opens put aside");
            let ready = asides.borrow_mut().next(steps.now(), opener::look);
            step_over!();
            ready
        };
        aside_last = ready.is_some();
        // A request whose moment lineage has reached, its moves made, as an
        // open waits for its own, or what comes next.
        let asked = if ready.is_some() { None } else { turns.next(membership.drain.reached()) };
        let idle = asides.borrow().wait(steps.now(), IDLE_DRAIN);
        let next = match (&ready, asked) {
            (Some(r), _) => Ok(Msg::Event(r.put.key, r.put.tid, r.put.mask, r.put.read_ns)),
            (None, Some(asked)) => Ok(asked),
            (None, None) => match rx.recv_timeout(turns.wait(behind, membership.drain.failed(), idle)) {
                Ok(asked) => {
                    if let Msg::Outside = asked {
                        let Some(t) = telling.as_mut() else { continue };
                        let taken = outside_batch.wake(|| {
                            let (events, more) = t.queue.take(crate::outside::queue::BATCH);
                            ((events, t.queue.take_sent()), more)
                        });
                        if !taken {
                            continue;
                        }
                    }
                    let waits = asked.waits_for_lineage();
                    match turns.came(monotonic_ns(), asked, waits) {
                        Some(asked) => Ok(asked),
                        None => continue,
                    }
                }
                Err(e) => Err(e),
            },
        };
        // Every stretch of the worker's own, a drain and a request from the
        // control socket too, is watched as an event is.
        let (key, tid, mask, read_ns) = match next {
            Ok(Msg::Event(key, tid, mask, read_ns)) => (key, tid, mask, read_ns),
            Ok(Msg::Control(asked)) => {
                steps.begin("a request on the control socket");
                let reply = answer(&asked, &mut procs, &mut sessions, &group, config.marks, config.mode, &log);
                keep_steps(kept_in.as_deref(), &procs, &sessions, &log);
                // Published before the reply, which the asker waits for, so the
                // watchdog's fail-closed path never sees a session as open with
                // a stale list of its own. Both files saved unconditionally: a
                // request here is a session opening or ending, not the per-open
                // decision path a flood of decoys can reach thousands of times
                // over, so saving both regardless of what changed costs little.
                sync_ever_located(&sessions, &located_union, kept_in.as_deref(), true, true, &log);
                step_over!();
                let _ = asked.reply.try_send(reply);
                continue;
            }
            Ok(Msg::Reload) => {
                // The consumers read again, on the worker, between two
                // decisions: every open waits until this is done, and one
                // still waiting at the deadline is answered from the
                // fail-closed path, so no open is decided with them half
                // read. A file that cannot be taken now binds nothing.
                let began = steps.begin("reading the consumers again");
                pending.begun();
                behind = drain_once!(None).0 || notes_left(&notes);
                consumers = all_consumers(&config, &log);
                binder.reload(&consumers);
                tell_consumers(&mut binder, &consumers, &log, &shared);
                scope_told = binder.attachable();
                agent_clients = all_agent_clients(&config, &log);
                agent_binder.reload(&agent_clients);
                tell_agent_clients(&mut agent_binder, &agent_clients, &log);
                crate::disguise::read_ids(&log);
                if config.bus_socket.is_some() {
                    secret_items = all_secret_items(&config, &log);
                    log.info(secret_items_words(&secret_items));
                }
                log.info(format!("read the consumers again on SIGHUP in {} ms: {} in all", began.elapsed().as_millis(), consumers.len()));
                step_over!();
                continue;
            }
            Ok(Msg::Polkit(asked)) => {
                // Whether the process asking polkit is in a session.
                steps.begin("polkit's question");
                let in_session = procs.tag(asked.pid).1.is_some();
                step_over!();
                if in_session {
                    log.session_line(
                        format!("pid {}, in a session, asked polkit for something: polkit's rule is told to refuse it", asked.pid),
                        logging::POLKIT_IN_SESSION,
                    );
                }
                let _ = asked.reply.try_send(in_session);
                continue;
            }
            Ok(Msg::Who(pid, reply)) => {
                // The report socket's caller, by the pid the kernel gave its
                // connection.
                steps.begin("the report socket's caller");
                let session = procs.tag(pid).1;
                step_over!();
                let _ = reply.try_send(session);
                continue;
            }
            Ok(Msg::Trip(ask, reply)) => {
                // The tripwire's listing or a resume.
                steps.begin("a request about the tripwire");
                let answer = crate::tripwire::worker::answer(&mut procs, &ask);
                step_over!();
                let _ = reply.try_send(answer);
                continue;
            }
            Ok(Msg::Listed(pids, reply)) => {
                // The listing's holders, as for the report socket's caller,
                // each process's generation and session read once.
                steps.begin("the holders of a listing");
                let lineage: crate::listing::Lineage = pids
                    .into_iter()
                    .take(crate::listing::MAX_ASKED)
                    .map(|pid| {
                        let (token, tag) = procs.tag(pid);
                        (pid, (token.key.generation, tag.map(|t| (t.session, t.kind))))
                    })
                    .collect();
                step_over!();
                let _ = reply.try_send(lineage);
                continue;
            }
            Ok(Msg::Login(seen)) => {
                // A remote login from logind, recorded under R-025 with its
                // leader, the monitor in sshd, as lineage holds it now, but
                // only while its number still names the process the
                // follower read, else with no actor; its end with the
                // leader its login named, which may have ended.
                steps.begin("a remote login's record");
                if let crate::logind::Seen::Login(f) = &seen
                    && login_places.first(&f.name, &f.remote_host)
                {
                    lock(&shared.feed).tell_login(&::control::protocol::Login { unix_ms: now_ms(), user: f.name.clone(), uid: f.uid, source: f.remote_host.clone() });
                }
                let no_actor = || (crate::procs::token(0, 0), String::new());
                let (token, path) = match &seen {
                    crate::logind::Seen::Login(f) => {
                        let now = Proc.alive(f.leader).map(|a| a.start);
                        let leader = if crate::logind::leader_is(f, now) { (procs.token_of(f.leader), f.leader_path.clone()) } else { no_actor() };
                        logins.insert(f.id.clone(), leader.clone());
                        leader
                    }
                    crate::logind::Seen::Logout(f) => logins.remove(&f.id).unwrap_or_else(no_actor),
                };
                seq += 1;
                log.record(crate::logind::record(&run_id, seq, config.mode, &seen, token, &path));
                step_over!();
                continue;
            }
            Ok(Msg::Agent(asked)) => {
                steps.begin("a question from the SSH agent");
                let reply = match asked.signin {
                    None => answer_agent(&asked, &mut procs, &mut sessions, &mut agent_binder, &agent_clients, config.mode, &log, &run_id, &mut seq, &mut agent_tags),
                    Some(ref ask) => answer_signin(&asked, ask, &mut procs, &mut agent_binder, &agent_clients, config.mode, &log, &run_id, &mut seq, &mut signed_hosts, &shared.feed, &agent_tags),
                };
                step_over!();
                let _ = asked.reply.try_send(reply);
                continue;
            }
            Ok(Msg::Outside) => {
                // What the BPF programs refused or told, a batch from their
                // own queue, each told under its rule, taken when it was
                // parked, so that lineage knows a process started just
                // before; while more wait, a wake goes to the back of the
                // channel, so opens are answered between.
                let Some(((events, sent), more)) = outside_batch.due() else { continue };
                if more {
                    let _ = outside_wake.send(Msg::Outside);
                }
                steps.begin("the BPF programs' records");
                if let Some(t) = telling.as_mut() {
                    // The BPF layer's, which the daemon can do without: a
                    // panic in it ends the telling alone.
                    let told = crate::watchdog::contained(|| {
                        let now = Instant::now();
                        for e in &events {
                            let cgroup = |id: u64| membership.hierarchy.as_ref().and_then(|h| h.path_of(id));
                            let counter = match t.tell(e, &mut procs, &cgroup, &mut sessions, &mut seq, &run_id, config.mode, &log, now) {
                                crate::outside::record::Verdict::Told => &counters.outside_told,
                                _ => &counters.outside_refused,
                            };
                            counter.fetch_add(1, Ordering::Relaxed);
                        }
                        // The refusals past a session's record budget,
                        // counted for the tripwire.
                        let cgroup = |id: u64| membership.hierarchy.as_ref().and_then(|h| h.path_of(id));
                        // At every wake, each whose records put in before it
                        // are told, so each key's session is known from its
                        // records, and no flood of records starves them.
                        for ((id, rule, place), n) in t.queue.take_unrecorded() {
                            t.unrecorded(id, rule, place, n, &mut procs, &cgroup);
                        }
                        for s in &sent {
                            t.sent(s, &mut procs, &cgroup, &mut seq, &run_id, config.mode, &log, now);
                        }
                        t.keep_amounts(&procs, now);
                        t.summary(&log, now);
                        counters.outside_limited.store(t.limiter.held_records, Ordering::Relaxed);
                        counters.outside_held.store(t.limiter.held + t.limiter.held_records, Ordering::Relaxed);
                        counters.outside_dropped.store(t.queue.dropped(), Ordering::Relaxed);
                    });
                    if let Err(e) = told {
                        counters.outside_stopped.add(::control::protocol::OUTSIDE_STOPPED_TELLING);
                        log.warning(format!("{}: {e}", crate::outside::run::TELLING_STOPPED));
                        telling = None;
                    }
                }
                step_over!();
                continue;
            }
            Ok(Msg::Exposed(listing, marking)) => {
                // A listing's listeners marked for the exposed kind; a
                // provisional mark the listing finds never marks taken away.
                steps.begin("a listing to mark by");
                if let Some(w) = membership.exposed.as_mut() {
                    let was = w.marking;
                    for (pid, out) in w.on_listing(&mut procs, &listing, &marking) {
                        match out {
                            crate::exposed::Outcome::Marked { root, provisional } => {
                                let path = Proc.exe(pid).unwrap_or_else(|| "(ended)".to_owned());
                                log.info(crate::exposed::marked_line(pid, &path, "by a listing", root, provisional));
                            }
                            crate::exposed::Outcome::Unmarked => log.info(format!(
                                "exposed: pid {pid}'s mark, given at its listen until a listing could judge it, taken away: {}",
                                policy::listen::NEVER_SYSTEM_UNIT
                            )),
                            _ => {}
                        }
                    }
                    // A marking not whole said as it starts to be, and
                    // again once it is whole.
                    if w.marking.whole != was.whole {
                        match crate::exposed::marking_not_whole(&w.marking) {
                            Some(said) => log.warning(said),
                            None => log.info("exposed: the listing that marks is whole again"),
                        }
                    }
                    shared.exposed_marked.store(procs.listeners_marked() as u64, Ordering::Relaxed);
                    shared.exposed_marking_whole.store(w.marking.whole, Ordering::Relaxed);
                    shared.exposed_unjudged.store(w.marking.unjudged as u64, Ordering::Relaxed);
                }
                step_over!();
                continue;
            }
            Ok(Msg::Bus(asked)) => {
                steps.begin("a question from the bus proxy");
                let mut bus = BusState { binder: &mut binder, consumers: &consumers, mapped: &secret_items, told: &mut bus_told };
                let reply = answer_bus(&asked, &mut procs, &mut sessions, &mut bus, config.mode, &log, &run_id, &mut seq);
                step_over!();
                let _ = asked.reply.try_send(reply);
                continue;
            }
            Ok(Msg::Account(asked)) => {
                steps.begin("a request on the account socket");
                let reply = answer_account(&asked, &mut procs, &mut jobs, &mut sessions, config.mode, &log);
                // A job boundary may just have cleared `ever_located`
                // and `refreshed` alike (`answer_account`'s own
                // `end_job`, which clears both): persisted at once, so
                // a restart right after does not read an ended job's
                // files back in.
                keep_steps(kept_in.as_deref(), &procs, &sessions, &log);
                sync_ever_located(&sessions, &located_union, kept_in.as_deref(), true, true, &log);
                step_over!();
                let _ = asked.reply.try_send(reply);
                continue;
            }
            Ok(Msg::Wake) => {
                // A change of account that may be a login's: read now, and
                // on at once while more waits, so its root is moved now; none
                // left, when an earlier message took it.
                if wake_latch.take().is_none() {
                    continue;
                }
                steps.begin("a change of account");
                behind = drain_once!(None).0 || notes_left(&notes);
                step_over!();
                continue;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // What is left to do has the worker back at once, so it is done.
                if !asides.borrow_mut().idle_drain(steps.now(), turns.left(behind, membership.drain.failed()), IDLE_DRAIN) {
                    continue;
                }
                steps.begin("process events alone");
                behind = drain_once!(None).0 || notes_left(&notes);
                step_over!();
                continue;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                crate::watchdog::end_daemon(
                    &ending,
                    || log.info("nothing reads fanotify any longer; exiting so systemd starts guardd-linux again"),
                    || std::thread::sleep(Duration::from_millis(100)),
                );
                return 1;
            }
        };
        let took = steps.begin("an open");
        let taken = if ready.is_some() { watchdog.take_back(key) } else { watchdog.take(key) };
        let Some(fd) = taken else {
            if let Some(r) = &ready {
                // SAFETY: the event's descriptor, which the worker took when
                // it put the open aside, and alone closes, the watchdog's
                // answer done.
                unsafe { libc::close(r.put.fd) };
            }
            // Answered from the fail-closed path already: lineage, and the
            // moves into sessions' cgroups, still catch up by one drain.
            behind = drain_once!(None).0 || notes_left(&notes);
            step_over!();
            continue;
        };
        // Every process event made before this one first, so that the
        // session of the process that raised it, and the cgroup of a root
        // that has just started, are in place before its thread's process
        // is read and it is answered; and no later one, so that a stream of
        // them cannot hold the worker; past its deadline the watchdog has
        // answered it already. Notifications are read with them, each drain to
        // its own bound (`Notes::left`).
        behind = drain_until(|| drain_once!(Some(key)), || watchdog.still_waiting(key), read_ns) || notes_left(&notes);
        let exec = mask & FAN_OPEN_EXEC_PERM != 0;
        // The process the asking thread is in, which lineage knows: an
        // event names the thread (`FAN_REPORT_TID`). One whose process
        // cannot be read, which a thread waiting for its answer does not
        // leave, is answered as the fail-closed path answers, whoever asks,
        // and an open of Guard's files then counts as a write. One put aside
        // was made by a process known then, though it is killed since.
        let here = selfprotect::tgid_of(tid);
        let Some(pid) = ready.as_ref().map_or(here, |r| Some(r.put.pid)) else {
            let path = path_of(fd);
            // A held file, to anyone; and a place that runs code later, its
            // access read from the thread, which cannot be told if it cannot
            // be read, and so counts as a write.
            let held = notes.as_ref().is_some_and(|n| {
                n.view.lock().unwrap_or_else(PoisonError::into_inner).refuses_path(dev_ino(fd), || notes::handle_of(fd), path.as_deref(), || exec || opener::access_late(fd, tid, Some(tid), false).writes())
            });
            let refuse = held || if exec {
                decide::late_exec(&config.roots, path.as_deref().and_then(OsStr::to_str), &selfprotect::exec_run(fd, None, gids))
            } else {
                let key = dev_ino(fd);
                let alias = key
                    .and_then(|k| credential_at(&index, &idents, fd, k))
                    .or_else(|| identity_named(&index, path.as_deref().map(OsStrExt::as_bytes)))
                    .map(|a| a.0);
                let located = located_union.lock().unwrap_or_else(PoisonError::into_inner);
                decide::late_open(path.as_deref().map(OsStrExt::as_bytes), key, alias, &closed, &located).refused_unplaced(config.system_secrets)
                    || path.as_deref().is_some_and(|p| policy::tamper::is_guard_linux(p.as_bytes()))
                    // Its process not read, it cannot be told outside
                    // every session.
                    || decide::late_planting(path.as_deref().map(OsStrExt::as_bytes), || opener::access_late(fd, tid, Some(tid), false), || true)
                    || decide::late_secret_in(
                        &reads_homes,
                        path.as_deref().map(OsStrExt::as_bytes),
                        || notes.as_ref().is_some_and(|n| n.secrets.view().knows(dev_ino(fd), || notes::handle_of(fd))),
                        || opener::reads_late(fd, tid, Some(tid), false),
                    )
            };
            let allow = !(refuse && config.mode == Mode::Enforce);
            watchdog.finish(key, || {
                let _ = group.respond(fd, allow);
                // Not one the watchdog answered, which counts its own.
                counters.unplaced_refused.fetch_add(u64::from(refuse), Ordering::Relaxed);
            });
            // SAFETY: the event's descriptor, which the worker took and alone closes.
            unsafe { libc::close(fd) };
            step_over!();
            unreadable[usize::from(refuse)].add();
            continue;
        };
        // By the asking thread's own cgroup file, which cannot be ending
        // while its open waits. One killed while its open was
        // put aside is judged as it was then, its call as one that cannot be
        // told, so what it tried is recorded and counted all the same.
        let was = ready.as_ref().and_then(|r| r.gone(here, || procs.known(pid)).cloned());
        let (tok, tag) = was.as_ref().map_or_else(|| procs.tag_thread(pid, tid), |w| (w.token, w.tag.clone()));
        // An open put aside was counted when it was first judged.
        if ready.is_none() {
            if exec {
                counters.execs.fetch_add(1, Ordering::Relaxed);
            } else {
                counters.opens.fetch_add(1, Ordering::Relaxed);
            }
            if tag.is_some() {
                counters.in_session.fetch_add(1, Ordering::Relaxed);
            }
        }
        if let Some(r) = &ready {
            put_aside.add(r.waited);
        }
        // Its opener's call, read where a rule asks, or as it was last read
        // while the open was put aside.
        let outer = tag.as_ref().map(policy::bulk::excluded_session);
        let turns = ready.as_ref().and_then(|r| r.put.turns);
        let (last_look, kept_facts) = ready.map(|r| ((r.look, r.moved), r.put.asker.facts)).unzip();
        let last_look = std::cell::Cell::new(last_look);
        let opener = opener::Asked::new(|| {
            let (look, crowded) = match last_look.take() {
                Some(last) => last,
                None => {
                    let began = Instant::now();
                    // Nothing more is put aside once the daemon is ending, as
                    // for one whose time is over.
                    let due = if watchdog.ending() { began } else { key.0 };
                    asides.borrow_mut().first_look(outer, due, began, || opener::first(fd, pid, tid), || began.elapsed(), || std::thread::sleep(opener::REREAD_PAUSE))?
                }
            };
            Some(opener::Seen::of(pid, tid, look, crowded))
        });
        // R-014: an rm of a home folder, which cannot start without the
        // libraries its loader opens; the events read above gave its
        // arguments. An open of anything else comes once it has started.
        let home_rm = tag
            .as_ref()
            .filter(|_| !exec)
            .and_then(|t| procs.home_rm(tok, |at| notes.as_ref().is_some_and(|n| n.folders.made_by(t, at)) || policy::bulk::home::a_steps_keys(t, at)))
            .filter(|_| decide::opens_a_library(path_of(fd).as_deref().map(OsStrExt::as_bytes)))
            .map(|(at, said)| (at.to_owned(), said));
        // What to answer, and what to record: a refusal, or any decision on
        // a protected file.
        let mut record: Option<(EventKind, Target, policy::Decision)> = None;
        // R-013's decision of a write on the session's own ground, told once.
        let mut own_ground: Option<policy::persist::Settled> = None;
        // R-045's of a name that tells, and the name, a hidden folder told once.
        let mut named: Option<(decide::Disguised, Vec<u8>)> = None;
        // The developer's exception or pause that let this open through.
        let mut guard_used: Option<model::Guard> = None;
        // A session's opened file, by device and inode, for its block.
        let mut file_id = None;
        // Notes left unread at the drain's bound, and this is an open of a
        // place or of a file known as one: read them all first, for at most
        // half the deadline, so that a hold they make is known to it. The
        // opened file's identity, read only for a key known as a place.
        let fd_ident = std::cell::OnceCell::new();
        let ident = || fd_ident.get_or_init(|| notes::ident_of(fd)).clone();
        // And any open from a script's session, which a rename not yet read
        // may have given a file scripts may not read (R-022), for a small
        // budget of its own, a few hundred notes at a time.
        let budget = notes.as_mut().and_then(|n| {
            if !n.left {
                return None;
            }
            let place = dev_ino(fd).is_some_and(|k| n.known.place_of(k, ident).is_some() || n.held.has(k))
                || path_of(fd).and_then(|p| p.into_string().ok()).is_some_and(|p| policy::persist::planted_on(policy::Platform::Linux, &p).is_some());
            let script = script_reads::waits_for_notes(tag.as_ref(), exec, reads_on);
            script_reads::catch_up_budget(place, script, config.deadline, NOTES_PER_DRAIN).map(|b| (b, !place))
        });
        if let Some(((wait, bound), for_script)) = budget
            && let Some(n) = notes.as_mut()
        {
            // Notifications alone, the process events having been read to
            // this open's time above.
            let began = Instant::now();
            steps.on(Part::Notes);
            let left = notes::catch_up(n.left, || read_notes(n, &mut procs, &mut projects, &log, &run_id, &mut seq, config.mode, (true, membership.drain.reached()), bound, &mut || steps.did_one_for(key)), || took.elapsed() < wait);
            steps.on(Part::Rest);
            if for_script {
                counters.reads_catch_ups.fetch_add(1, Ordering::Relaxed);
                counters.reads_catch_up_us.fetch_add(u64::try_from(began.elapsed().as_micros()).unwrap_or(u64::MAX), Ordering::Relaxed);
                counters.reads_catch_up_left.fetch_add(u64::from(left), Ordering::Relaxed);
            }
            behind = behind || left;
        }
        // A file a session put in place by a rename, which Guard holds: no
        // process may open or run it, the developer's own neither. The
        // notifications were read just now, after the connector, so a
        // rename made before this open is known (`notes.rs`); one whose
        // writer lineage does not know yet waits, and so does its file.
        // While the record of holds cannot be read, which were put in place
        // is not known, so every file in a place is held but those spared.
        // What a session's own decision would be at any other time, for a
        // write or a run refused only because the record cannot be read:
        // the probing tripwire counts that refusal only if it refuses too.
        let mut held_anyway: Option<policy::Decision> = None;
        let held = notes.as_mut().and_then(|n| {
            if n.held.failed.is_some()
                && let Some(path) = path_of(fd).map(|p| p.to_string_lossy().into_owned())
                && let Some(d) = notes::held_place(&n.held, &path, || exec || opener.access().writes())
            {
                if let Some(t) = tag.as_ref()
                    && d.reason == notes::HELD_UNKNOWN_WRITE
                {
                    held_anyway = Some(if exec {
                        decide::exec(Some(t), &config.roots, &path, sessions.agents_allowed(&t.session), &selfprotect::exec_run(fd, Some(tid), gids))
                    } else {
                        let known = dev_ino(fd).and_then(|k| n.known.place_of(k, ident)).map(|p| p.path.clone());
                        let project = project_for(&mut projects, &mut procs, t);
                        let code = owner_code(&procs, Some(&*n), pid, tok, t);
                        decide::planting(t, Some(path.as_bytes()), known.as_deref(), &code, project.as_deref(), config.path_lookalike, || opener.access()).map_or(policy::Decision::ALLOW, |(pd, _, _)| pd)
                    });
                }
                return Some((d, path, None, "the record of held files could not be read; root's guard-setup.sh repair-holds puts it right".to_owned()));
            }
            let key = dev_ino(fd)?;
            // The opened file's own handle, read only for a key held: a
            // file given a held inode's number later is not the held one.
            let mine = std::cell::OnceCell::new();
            let handle = || mine.get_or_init(|| notes::handle_of(fd)).clone();
            if let Some(w) = n.deferred.iter().find(|w| w.key == Some(key) && w.fid.as_ref().is_none_or(|f| notes::same_file(f, handle().as_ref()))) {
                let path = path_of(fd).map(|p| p.to_string_lossy().into_owned()).or_else(|| w.path.clone()).unwrap_or_default();
                return Some((notes::held_open(), path, w.path.clone(), "a process lineage does not know yet put it in place".to_owned()));
            }
            if n.held.has(key)
                && let Some((path, place, why)) = notes::brief_refusal(&n.held, key, handle().as_ref(), || path_of(fd).map(|p| p.to_string_lossy().into_owned()), || unlinked(fd))
            {
                return Some((notes::held_open(), path, Some(place), why.to_owned()));
            }
            if n.held.is_empty() {
                return None;
            }
            let Notes { group, held, .. } = n;
            let h = held.check(key, |fid| group.find(fid))?;
            let path = path_of(fd).map_or_else(|| h.path.clone(), |p| p.to_string_lossy().into_owned());
            Some((notes::held_open(), path, Some(h.path), format!("session {} put it in place", h.session)))
        });
        let decision = 'decide: {
            if opener.pending() {
                break 'decide policy::Decision::ALLOW;
            }
            if let Some((d, path, held_at, why)) = held {
            log.planting(&logging::Planting::HeldRefused { pid, exec, path: &path, why: &why });
            let alias_of = held_at.filter(|at| !policy::same_path(&path, at));
            record = Some((if exec { EventKind::AuthExec } else { EventKind::AuthOpen }, Target::File { path, alias_of }, d));
            d
        } else {
            match (&tag, exec) {
            // Outside any session: allowed, with nothing looked up but the
            // inode, so the developer's own read of a credential is logged.
            (None, false) => {
                file_id = dev_ino(fd);
                let hit = file_id.and_then(|k| credential_at(&index, &idents, fd, k));
                if let Some((p, at)) = hit
                    && decide::records_outside(p)
                {
                    let d = policy::decide_protected_open(Some(p), None, &policy::Code::UNKNOWN, &[]);
                    let path = path_of(fd).and_then(|p| p.into_string().ok()).unwrap_or(at.clone());
                    let alias = (!policy::same_path(&path, &at)).then_some(at);
                    record = Some((EventKind::AuthOpen, Target::File { path, alias_of: alias }, d));
                }
                policy::Decision::ALLOW
            }
            (None, true) => policy::Decision::ALLOW,
            (Some(t), true) => {
                let raw = path_of(fd);
                let path = raw.clone().and_then(|p| p.into_string().ok()).unwrap_or_default();
                let run = selfprotect::exec_run(fd, Some(tid), gids);
                let d = decide::exec_told(Some(t), &config.roots, &path, sessions.agents_allowed(&t.session), &run, config.session_tools, &mut procs.tools_told);
                // R-045: a program a session runs that tells by its name or
                // place, where nothing else decided; let through and told.
                let d = match crate::disguise::exec(d, t, raw.as_deref().map_or(&[][..], OsStrExt::as_bytes), || crate::disguise::head_at(fd)) {
                    Some(x) => {
                        if x.last {
                            log.info(crate::disguise::capped_line(&x.tag.session));
                        }
                        x.decision
                    }
                    None => d,
                };
                if decide::exec_record(&d) {
                    let target = ProcessInfo { pid, token: token(pid, 0), path, signing_id: None, team_id: None, code: None };
                    record = Some((EventKind::AuthExec, Target::Process(target), d));
                }
                d
            }
            (Some(_), false) if let Some((at, said)) = &home_rm => {
                if !said {
                    record = Some((EventKind::AuthUnlink, Target::File { path: at.clone(), alias_of: None }, policy::bulk::home::REFUSED));
                }
                policy::bulk::home::REFUSED
            }
            (Some(t), false) => {
                // Through a mount this daemon does not have, as a session's
                // bind of a home elsewhere in a namespace of its own, the
                // file is named where it is, by its handle; and since a file
                // with more than one name may be given any of them so, by the
                // name it was opened by too, the strictest kept, and the other
                // kept for R-022, which judges either.
                let opened = path_of(fd);
                let (path, other) = match (notes.as_mut().and_then(|n| foreign_path(n, fd)), opened) {
                    (Some(real), Some(o)) if real != o => {
                        let pick = decide::strictest_name(&[real.as_bytes(), o.as_bytes()], &closed).map(|n| std::ffi::OsStr::from_bytes(n).to_os_string());
                        let other = if pick.as_deref() == Some(real.as_os_str()) { o } else { real };
                        (pick, Some(other))
                    }
                    (Some(real), _) => (Some(real), None),
                    (None, o) => (o, None),
                };
                let name = path.as_deref().map(OsStrExt::as_bytes);
                file_id = dev_ino(fd);
                let alias = file_id.and_then(|k| credential_at(&index, &idents, fd, k)).or_else(|| identity_named(&index, name));
                if let (Some((prefix, hold)), Some(p)) = (&config.test_hold, name)
                    && p.starts_with(prefix.as_bytes())
                {
                    std::thread::sleep(*hold);
                }
                // Whether this daemon saw the opener's program start: one it
                // did not may have been changed before it could see.
                let seen = procs.seen_since_start(pid);
                // Whether the opener is its session's own agent process, for
                // an agent's own login (R-011), asked only for a credential.
                let (own_procs, own_notes) = (&procs, notes.as_ref());
                let not_own = std::cell::RefCell::new(None);
                // A session's own open decision reads only its own job's
                // own slice of `ever_located`, never another job's,
                // active or ended, structurally, not merely because
                // `end_job` happened to be called at the right moment.
                let job = sessions.job_of(t);
                let own_job_located = sessions.ever_located_for(&job);
                let (p, d, facts) = decide::open_bound(
                    Some(t),
                    || match ownership(own_procs, own_notes, pid, tok, t) {
                        Ok(()) => true,
                        Err(why) => {
                            *not_own.borrow_mut() = why;
                            false
                        }
                    },
                    name,
                    file_id,
                    alias.as_ref().map(|a| a.0),
                    &closed,
                    &own_job_located,
                    sessions.located(t),
                    &consumers,
                    |credential| binder.facts_seen(pid, credential, seen),
                );
                // A file the session keeps readable below a closed path, its
                // step's own script: let through, and nothing recorded.
                let mut own_mail = |at: &str| {
                    let _ = project_for(&mut projects, &mut procs, t);
                    is_ground(&projects, notes.as_ref(), t, at)
                };
                let (p, d) = if decide::readable_open(p, name, alias.as_ref().map(|a| a.0), sessions.readable(&t.session))
                    || decide::mail_not_read(p, name, alias.as_ref().map(|a| a.0), &mut own_mail, || decide::holds_something(fd), || opener.reads())
                {
                    (None, policy::Decision::ALLOW)
                } else {
                    (p, d)
                };
                // A bound consumer's own open for writing.
                let bound = facts.is_some() && d.would == Verdict::Allow;
                let (d, untold) = decide::bound_write(
                    p,
                    d,
                    facts.as_ref(),
                    name,
                    || decide::links_of(fd),
                    || opener.access_and_why(),
                    || crate::binding::calls_hidden(std::fs::read_to_string(crate::binding::PTRACE_SCOPE).ok().as_deref()),
                );
                // R-101's setting: the password files told, every secret
                // told or none judged.
                let (p, d) = decide::system_shape(p, d, config.system_secrets);
                // The developer's exceptions and pause, which only ever let
                // a refused read through.
                let d = if d.would == Verdict::Deny && p.is_some() {
                    let known: Vec<&str> = name.and_then(|n| std::str::from_utf8(n).ok()).into_iter().chain(alias.as_ref().map(|a| a.1.as_str())).collect();
                    let g = decide::guarded(d, p, alias.as_ref().map(|a| a.0), t, file_id, &known, decide::links_of(fd), &lock(&shared.guards), SystemTime::now(), || opener.access());
                    guard_used = g.guard;
                    g.decision
                } else {
                    d
                };
                if opener.pending() {
                    break 'decide policy::Decision::ALLOW;
                }
                // The identity of a located file (R-032) kept by its path
                // may be stale once the path matched, not its identity: a
                // credential replaced whole at the same place, by a temp
                // file renamed over it, is still refused there by path
                // alone, but a hard link of what is there now, made under a
                // new name, needs the current identity to be caught too.
                // Refreshed only once R-032 is what protects this open,
                // never for any other rule's own match.
                if p == Some(policy::CI_LOCATED)
                    && let (Some(name), Some(ident)) = (name, file_id)
                {
                    let remembered = sessions.remember_identity(&job, name, ident);
                    if remembered == control::Remembered::BucketFull {
                        log.warning(format!(
                            "R-032: a path's own bucket of refreshed identities in {}.{} reached its cap; no further identity is tracked for it until the bucket is pruned and starts again",
                            job.runner, job.job
                        ));
                    }
                    if remembered.added() {
                        // Visible wherever the list is visible in the same
                        // turn this adds to it, not only at the next,
                        // unrelated control-socket request that happens to
                        // call `keep_steps`: the watchdog's fail-closed path
                        // gets the fresh union at once, and the addition is
                        // on disk before this event is answered, so a
                        // restart right after never loses it. Only
                        // `refreshed`'s own file is saved here, never
                        // `ever_located`'s, which this never changes: a
                        // flood of refused opens of fresh decoys at an
                        // already-tracked path appends to `refreshed` until
                        // its own bucket fills, so saving `ever_located`'s
                        // own, unchanged file on every one of them would write
                        // it to disk for no reason.
                        sync_ever_located(&sessions, &located_union, kept_in.as_deref(), false, true, &log);
                    }
                }
                if let Some(f) = &facts
                    && d.would == Verdict::Deny
                {
                    let rule = d.rule.unwrap_or("its credential");
                    log.info(if bound { logging::bound_write_line(&f.path, rule, untold.map(|why| opener::untold_words(why, turns, crate::procfs::turns_of(pid, tid))).as_deref()) } else { logging::unbound_line(&f.path, rule, &f.faults()) });
                }
                // Its session's own agent process, refused its agent's login:
                // why it does not stand as the agent's own.
                if d.would == Verdict::Deny
                    && let Some(why) = not_own.take()
                {
                    log.planting(&logging::Planting::NotOwn { pid, agent: t.kind.describe(), why: &why });
                }
                for note in binder.take_notes() {
                    log.info(note);
                }
                if binder.attachable() != scope_told {
                    scope_told = binder.attachable();
                    lock(&shared.binding).scope_seen_low = scope_told;
                }
                if path.is_none() && p == Some(policy::CLOSED) {
                    log.info(logging::NO_PATH);
                }
                if p.is_some() {
                    let path = path.as_deref().map_or_else(|| "(unknown)".to_owned(), |p| p.to_string_lossy().into_owned());
                    let alias_of = alias.map(|a| a.1).filter(|at| !policy::same_path(&path, at));
                    record = Some((EventKind::AuthOpen, Target::File { path, alias_of }, d));
                    d
                } else {
                    // One of Guard's own files (R-008's Linux form), by its
                    // name or its inode: refused to a session that opens it
                    // to write, as the opening thread's own system call
                    // says, since fanotify does not. Before R-013, which
                    // names some of the same files, such as its unit.
                    let by_inode = file_id.is_some_and(|k| is_guard_file(&guard_inodes, fd, k));
                    let n = name.unwrap_or_default();
                    let guard = (by_inode || policy::tamper::is_guard_linux(n))
                        .then(|| policy::tamper::decide_linux_open(n, by_inode, opener.writes_guards(tid), Some(t)));
                    // A file scripts may not read, known by its file under
                    // any other name too (R-022, `script_reads.rs`).
                    let secret_at = notes.as_mut().and_then(|ns| script_reads::seen_in(&reads_homes, &mut ns.secrets, t, name, file_id, ident));
                    if let Some(g) = guard
                        && g.would == Verdict::Deny
                    {
                        let path = String::from_utf8_lossy(n).into_owned();
                        record = Some((EventKind::AuthOpen, Target::File { path, alias_of: None }, g));
                        g
                    } else if let Some((sd, at)) = decide::script_read_in(&reads_homes, t, name, other.as_deref().map(OsStrExt::as_bytes), secret_at.as_deref(), &|| decide::one_name(fd), || opener.reads()) {
                        // What install and build scripts read (R-022): a
                        // script's read refused, before R-013, which names
                        // some of the same files and lets a read through.
                        let shown = name.map_or_else(|| "(unknown)".to_owned(), |n| String::from_utf8_lossy(n).into_owned());
                        let alias_of = (shown != at && !policy::same_path(&shown, &at)).then_some(at);
                        record = Some((EventKind::AuthOpen, Target::File { path: shown, alias_of }, sd));
                        sd
                    } else if let Some(o) = (!name.is_some_and(|n| config.traces.on() && crate::traces::notes_a_terminal(n, pid)))
                        .then(|| lock(&trace_state).open_aliased(Some(t), name, || crate::traces::known_record(file_id, ident), || opener.access(), config.traces, Instant::now()))
                        .flatten()
                    {
                        // A record of what happened (R-044): an open for
                        // writing refused, or told, before R-013, which
                        // names none of these files, by its name or as the
                        // file known by another. A told record is kept for a
                        // session at most so many times.
                        if o.record {
                            record = Some((EventKind::AuthOpen, Target::File { path: o.path, alias_of: o.alias_of }, o.decision));
                        }
                        if let Some(line) = o.said {
                            log.info(line);
                        }
                        o.decision
                    } else {
                        // No credential: R-013, for a file that runs code
                        // later, by its name or, if the name is no place, by
                        // its inode as a place known by another name. The
                        // opener's threads are read only for such a file.
                        let key = dev_ino(fd);
                        let known = notes.as_mut().and_then(|n| n.known.place_of(key?, ident)).map(|p| p.path.clone());
                        let own = notes.as_ref().map(|n| own_for(&mut projects, &mut procs, &n.folders, n.all_read(), t));
                        let own = own.unwrap_or_else(|| policy::persist::Own { start: project_for(&mut projects, &mut procs, t), top: None });
                        let code = owner_code(&procs, notes.as_ref(), pid, tok, t);
                        // Let through only at the file's own path, not one a
                        // mount in the session's namespace gives it.
                        let mut settle = |at: &str, d| match notes.as_mut() {
                            Some(n) if n.group.real_path(fd).is_some_and(|p| p.as_bytes() == at.as_bytes()) => {
                                let all_read = n.all_read();
                                let s = n.folders.settle(at, false, t, own.whole(), d, all_read);
                                let d = s.decision;
                                own_ground = Some(s);
                                d
                            }
                            _ => d,
                        };
                        let planted = decide::planting_settled(t, name, known.as_deref(), &code, &own, config.path_lookalike, || opener.access(), &mut settle);
                        // A write let through of a place: its file is known as
                        // the place's, and the open that may have made it is
                        // remembered, so its creation is not held.
                        if let (Some((pd, access, at)), Some(k), Some(n)) = (&planted, key, notes.as_mut())
                            && pd.would != Verdict::Deny
                            && access.writes()
                        {
                            n.known.opened(k, ident());
                            n.known.place(k, ident(), at);
                        }
                        let shown = name.map_or_else(|| "(unknown)".to_owned(), |n| String::from_utf8_lossy(n).into_owned());
                        let decided = match planted {
                            Some((pd, access, at)) if pd.rule.is_some() => {
                                if pd.would == Verdict::Deny {
                                    log.planting(&logging::Planting::Refused {
                                        pid,
                                        session: &t.session,
                                        access: access.describe(),
                                        path: &shown,
                                        rule: pd.rule.unwrap_or_default(),
                                    });
                                }
                                let alias_of = (!policy::same_path(&shown, &at)).then_some(at);
                                record = Some((EventKind::AuthOpen, Target::File { path: shown.clone(), alias_of }, pd));
                                pd
                            }
                            Some((pd, _, _)) => pd,
                            // A session's write to the history a shell or a
                            // command keeps (R-100): told once for each file,
                            // never refused. Asked after R-013 found no place.
                            None => match decide::history_write(&reads_homes, &mut history_told, t, name, || opener.access(), config.history) {
                                Some((hd, _, at)) => {
                                    record = Some((EventKind::AuthOpen, Target::File { path: at, alias_of: None }, hd));
                                    hd
                                }
                                // One that installing a package writes too,
                                // told once for each kind.
                                None => match decide::packaged_write(&mut lock(&packaged_told), t, name, procs.standing(pid), || decide::kept_from(fd, pid), || opener.access(), |at| is_its_own(&projects, notes.as_ref(), t, at)) {
                                    Some((pd, at)) => {
                                        record = Some((EventKind::AuthOpen, Target::File { path: at, alias_of: None }, pd));
                                        pd
                                    }
                                    None => match decide::known_hosts_emptied(&mut once_told, t, name, || opener.empties() && decide::holds_something(fd), config.traces) {
                                        Some((hd, at)) => {
                                            record = Some((EventKind::AuthOpen, Target::File { path: at, alias_of: None }, hd));
                                            hd
                                        }
                                        None => match decide::history_read(&reads_homes, &mut once_told, t, name, || opener.reads(), || Proc.exe(pid)) {
                                            Some((hd, at)) => {
                                                record = Some((EventKind::AuthOpen, Target::File { path: at, alias_of: None }, hd));
                                                hd
                                            }
                                            None => guard.unwrap_or(d),
                                        },
                                    },
                                },
                            },
                        };
                        // R-045: a name a session writes that tells, where nothing
                        // else decided; let through and told.
                        let decided = match (!opener.pending()).then(|| crate::disguise::open(decided, t, name, || opener.access())).flatten() {
                            Some(x) => {
                                record = Some((EventKind::AuthOpen, Target::File { path: shown.clone(), alias_of: None }, x.decision));
                                let d = x.decision;
                                named = name.map(|n| (x, n.to_owned()));
                                d
                            }
                            None => decided,
                        };
                        // R-014: an open for writing of your file from before
                        // the session, outside its project, counted with the
                        // programs' removals, renames and truncations in one
                        // slot, and refused past the limit (`outside/bulk.rs`).
                        let top_known = notes.as_ref().is_none_or(|n| n.folders.knows_top(&mut projects, policy::bulk::excluded_session(t), n.all_read()));
                        match (decided.would != Verdict::Deny).then(|| bulk_open(t, name, fd, || opener.access(), &membership, &projects, top_known, &procs, &mut bulk_alone, decided.rule.is_none(), &log)).flatten() {
                            Some(bd) => {
                                record = Some((EventKind::AuthOpen, Target::File { path: shown, alias_of: None }, bd));
                                bd
                            }
                            None => decided,
                        }
                    }
                }
            }
            }
            }
        };
        // Its thread runs yet, so nothing decided above stands.
        if opener.pending() {
            if watchdog.put_aside(key) {
                let session = outer.unwrap_or_default().to_owned();
                let facts = opener::Facts::read(&opener::ProcFs, pid, tid, true);
                let asker = crate::aside::Asker { token: tok, parent: procs.parent_token(pid), tag: tag.clone(), facts };
                asides.borrow_mut().put(crate::aside::Put { key, fd, pid, tid, mask, read_ns, session, asker, turns: crate::procfs::turns_of(pid, tid) }, steps.now());
            } else {
                // SAFETY: the event's descriptor, which the worker took and
                // alone closes, the watchdog's answer done.
                unsafe { libc::close(fd) };
            }
            step_over!();
            continue;
        }
        if let (Some(s), Some(t), Some(n)) = (&own_ground, tag.as_ref(), notes.as_mut()) {
            n.folders.tell(t, s, decision);
        }
        if let Some((x, name)) = named.filter(|(x, _)| x.decision == decision)
            && crate::disguise::told_open(&x, &name)
        {
            log.info(crate::disguise::capped_line(&x.tag.session));
        }
        // Decoy credentials (R-030): a canary joins a lookup of its own,
        // apart from the index's ordinary credentials by inode, so its
        // touch is found here whether or not another rule already
        // claimed the same file; that rule's own decision always stands
        // (`canaries::touched`, below). Only an open ever reaches a decoy
        // on Linux, and a file
        // no rule above gave a record of its own still needs one, so a
        // native decoy's own let-through touch is not silently unrecorded.
        // No decoy is ever watched until a register is named and on, so
        // this short-circuits on the index's own, already-locked count
        // before reading anything of the file at all when canaries are
        // off. With canaries on, every open still reaching this point reads its
        // path below, needed for the path fallback the lookup itself keeps
        // (`policy::Index::canary`, `canaries_by_path`); only the
        // inode lookup it tries first needs no path at all.
        let canary_decoy = if exec || lock(&index).canaries() == 0 {
            None
        } else {
            file_id.and_then(|(d, i)| {
                let path = match &record {
                    Some((_, Target::File { path, .. }, _)) => Some(path.clone()),
                    _ => path_of(fd).and_then(|p| p.into_string().ok()),
                }?;
                lock(&index).canary(d, i, &path).cloned()
            })
        };
        if canary_decoy.is_some() && record.is_none() {
            let path = path_of(fd).map_or_else(|| "(unknown)".to_owned(), |p| p.to_string_lossy().into_owned());
            record = Some((EventKind::AuthOpen, Target::File { path, alias_of: None }, decision));
        }
        // The remote and exposed kinds set to told: a refusal in such a
        // session let through and told under
        // its rule, but those no setting tells
        // (`policy::footholds::ALWAYS_REFUSED_ON_LINUX`). Off, nothing changes.
        let switches = crate::exposed::switches(&config);
        let decision = switches.shape_on(policy::Platform::Linux, decision, tag.as_ref());
        // Whether the switch turned the record's refusal into a notice, a
        // block told. Whether it refused before any told switch let it
        // through is also kept: what the probing tripwire counts. A notice the
        // rule gave of its own is judged by `feed::told_of` below.
        let mut shaped = false;
        let mut refused_before = false;
        if let Some((_, _, d)) = &mut record {
            let before = d.would;
            let (shaped_decision, refused) = crate::tripwire::judged(&switches, *d, tag.as_ref(), held_anyway);
            *d = shaped_decision;
            shaped = feed::told_block(tag.as_ref(), before, d.would);
            refused_before = refused;
        }
        let allow = decision.would.answer(config.mode) == model::Answer::Allow;
        // A refusal to a session, which its record keeps, and a CI job's.
        let refusal = match (&tag, &record) {
            (Some(t), Some((_, target, d))) if d.would == Verdict::Deny => d.rule.map(|rule| opener::Refusal { tag: t, rule, path: opener::refused_path(target) }),
            _ => None,
        };
        // The opener's program and users are read while it still waits for
        // this answer, since once answered it may end at once, and its
        // records are made from them (`opener::answer_and_note`).
        // A session's event no rule decided, kept at the level chosen
        // (`decide::level_target`): its file's path read now, while the
        // file is open, and its record made after the answer. At the default
        // level nothing is read or made.
        let kept = match (&record, config.log_level) {
            (None, LogLevel::Sessions | LogLevel::All) => decide::level_target(config.log_level, tag.as_ref(), exec, path_of(fd).as_deref().map(OsStrExt::as_bytes), pid, tok).filter(|_| home_rm.is_none()),
            _ => None,
        };
        let answer = || {
            watchdog.finish(key, || {
                let _ = group.respond(fd, allow);
            })
        };
        // A refusal a foothold switch set to told let through is a block too,
        // and so is a notice a rule gives of its own, whose opener's users are
        // read for it (`feed::told_block`, `feed::told_of`).
        let told = shaped || guard_used.is_some() || (tag.is_some() && matches!(&record, Some((event, target, d)) if d.would == Verdict::Log && d.rule.is_some_and(|r| feed::told_of(r, *event, target))));
        let read = |who| match &kept_facts {
            Some(f) => opener::Facts::since(f, was.is_some(), &opener::ProcFs, pid, tid, who),
            None => opener::Facts::read(&opener::ProcFs, pid, tid, who),
        };
        let (ours, facts) = opener::answer_and_note(read, record.is_some(), refusal, told, answer, &mut sessions, &mut jobs);
        if ours && home_rm.is_some() {
            procs.say_home_rm(tok);
        }
        // SAFETY: the event's descriptor, which the worker took and alone closes.
        unsafe { libc::close(fd) };
        step_over!();
        let spent = took.elapsed();
        answers.add(spent);
        // From the read to the answer: what the opener waited, but for the
        // kernel's hand-over to the reader.
        let read_at = key.0.checked_sub(config.deadline).unwrap_or(took);
        waits.add(read_at.elapsed());
        if tag.is_some() {
            session_answers.add(spent);
        }
        if ours && !allow && !home_rm.is_some_and(|(_, said)| said) {
            counters.refused.fetch_add(1, Ordering::Relaxed);
        }
        let kept = kept.filter(|(_, target)| match (target, &tag) {
            (Target::Process(p), Some(t)) => programs.admit(t, &p.path, Instant::now()),
            _ => true,
        });
        if let Some((count, session)) = programs.say_drops(Instant::now()) {
            log.info(decide::programs_dropped_line(count, &session));
        }
        let parent = was.map_or_else(|| procs.parent_token(pid), |w| w.parent);
        if ours && let Some((event, target)) = kept {
            seq += 1;
            let exe = match &target {
                Target::Process(p) => p.path.clone(),
                _ => String::new(),
            };
            let asked = Asked {
                event,
                pid,
                token: tok,
                parent,
                exe,
                target,
                tag: tag.clone(),
                decision: decide::KEPT,
                latency_us: u64::try_from(spent.as_micros()).unwrap_or(u64::MAX),
            };
            log.record(decide::record(&run_id, seq, config.mode, asked));
        }
        // The facts are given only where the worker's answer was sent.
        if let (Some((event, target, d)), Some(facts)) = (record, facts) {
            seq += 1;
            // Becoming root, or writing Guard's files, told in words too: in
            // full where the records go to the journal, by rule and reason
            // alone beside a decision log.
            if let Some(t) = &tag
                && let (Some(full), Some(plain)) = (decide::told(&d, config.mode, pid, &facts.exe, &String::from_utf8_lossy(opener::refused_path(&target)), t), decide::told_plain(&d, config.mode))
            {
                log.session_line(full, plain);
            }
            let users = facts.users;
            let asked = Asked {
                event,
                pid,
                token: tok,
                parent,
                exe: facts.exe,
                target,
                tag: tag.clone(),
                decision: d,
                latency_us: u64::try_from(spent.as_micros()).unwrap_or(u64::MAX),
            };
            let mut r = decide::record(&run_id, seq, config.mode, asked);
            r.guard = guard_used;
            // Decoy credentials (R-030): the touch decided after the
            // answer, never before it, as the Mac's own watch decides it
            // (`canaries::touched`, which this mirrors). `base_told` is
            // whether the rule that already judged this event, if one
            // did, would tell it: on Linux simply whether one did, since
            // no rule here holds a repeat back the way macOS's own
            // once-per-session latch does. Known readers are not matched
            // on Linux yet (module doc): `policy::Code::UNKNOWN` never
            // matches one, so every outside-session touch is told rather
            // than silently recorded for a known reader.
            let base_told = r.rule.is_some();
            // Whether `canaries::touched` says this exact touch should
            // trip the probing tripwire: true for every session touch of
            // a real decoy, never for a marker (an ignore file) and
            // never outside a session (`policy::canary::Told::touch`/
            // `marker`). `canary_decoy.is_some()` alone would trip a
            // plain read of a decoy folder's own ignore file too: that is a
            // marker's own, inert touch, not one `touched` ever marks to trip.
            let mut trips_tripwire = false;
            if let Some(decoy) = &canary_decoy {
                let known = tag.is_none() && policy::canary::known_reader(&lock(&shared.canaries).readers, &policy::Code::UNKNOWN);
                let (parent, responsible) =
                    if tag.is_none() && !known { (program_of(r.parent_token), program_of(r.responsible_token)) } else { (None, None) };
                let told = canaries::touched(&mut lock(&shared.canaries), r, decoy, base_told, known, (parent, responsible), now_ms());
                trips_tripwire = told.trip;
                // A touch outside every session, told: a watcher outside
                // every session hears it, as `guard status`'s count
                // does.
                if let Some(t) = &told.touch {
                    lock(&shared.feed).tell_touch(t);
                }
                r = told.record;
            }
            // The probing tripwire: a session's refusal counted, and any
            // trip it makes written with it; a decoy's touch trips at
            // once whatever its count, whatever rule actually judged it
            // (`canary`, `control::tripwire::Trips::charge`), but only
            // where `touched` itself says so. The charge itself must not
            // run at all for a marker's own touch: `policy::tripwire::AT_ONCE`
            // lists R-030 by name, so `charge` would trip at once from
            // `r.rule` alone, whatever `canary` says, exactly as a
            // marker's own `rule: Some("R-030")` would read; macOS never
            // reaches `trip()`/`charge()` at all for such a touch
            // (`if told.trip { trip(...) }`), which this mirrors by
            // skipping the call outright rather than by the `canary`
            // flag alone.
            if let (Some(t), Some(rule)) = (&tag, r.rule.clone())
                && (canary_decoy.is_none() || trips_tripwire)
            {
                let target = opener::refused_path(&r.target).to_vec();
                let exe = r.actor.path.clone();
                r.tripwire = crate::tripwire::worker::charge(
                    &mut procs,
                    // `own_block` is always true here: it is false only for
                    // a native decoy's own secret-value-in-exec "use", which
                    // Linux does not build at all yet: reading a new image's
                    // arguments after the exec is judged is racy. So
                    // every charge here is either a native touch or an
                    // ordinary refusal, both of which want their own block.
                    &crate::tripwire::Charge { tag: t, rule: &rule, program: &exe, target: &target, pid, refused: refused_before, place: None, canary: trips_tripwire, own_block: true, dyld_env: false, root_actor: false, root_live: false, root_cli: false },
                );
            }
            // A refusal in a session is a block too, for `guard` and its
            // notifier (`feed.rs`); a native decoy's own session block
            // comes through the tripwire charge above instead, into the
            // same feed, as the Mac's own split already does.
            if let Some(users) = users
                && let Some(b) = feed::block_shaped(&r, users, file_id, now_ms(), shaped)
            {
                lock(&shared.feed).offer(b);
            }
            log.record(r);
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Milliseconds since the epoch, as each block's `unix_ms` is stamped.
fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)).unwrap_or(0)
}

/// The program at `token`'s pid, read now, for a decoy's touch outside
/// every session (`canaries::touched`): best-effort, since the process
/// may already be gone, and None where there is no token at all.
fn program_of(token: Option<model::ProcessToken>) -> Option<String> {
    Proc.exe(token?.key.pid)
}

/// The first line of a file of `/proc`, which is never marked, such as a
/// machine setting of `/proc/sys`; None if it could not be read.
fn first_line(path: &str) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    Some(text.lines().next().unwrap_or("").to_owned())
}

/// How long the report socket waits for the worker to name a caller's
/// session.
const WHO_WAIT: Duration = Duration::from_secs(3);

/// Said to a report socket caller whose process ended, or changed, while
/// its session was looked up.
const ASKER_ENDED: &str = "the asking process has ended";

/// `SO_PEERPIDFD`, a pidfd for the peer as it connected
/// (`asm-generic/socket.h`), as the account socket takes it (`account.rs`).
const SO_PEERPIDFD: libc::c_int = 77;

/// The peer's pidfd, from the kernel, where it gives one: Linux 6.5 and
/// later.
fn peer_pidfd(s: &std::os::unix::net::UnixStream) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let mut fd: libc::c_int = -1;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: fills an int this function owns, of the length given.
    let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, SO_PEERPIDFD, (&mut fd as *mut libc::c_int).cast(), &mut len) };
    // SAFETY: a new descriptor the kernel gave this process.
    (r == 0 && fd >= 0).then(|| unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

/// Whether the process a pidfd names has not ended.
fn pidfd_runs(pidfd: &std::os::fd::OwnedFd) -> bool {
    use std::os::fd::AsRawFd;
    // SAFETY: signal 0 through a pidfd this process holds checks only that
    // its process has not ended.
    unsafe { libc::syscall(libc::SYS_pidfd_send_signal, pidfd.as_raw_fd(), 0, std::ptr::null::<libc::siginfo_t>(), 0) == 0 }
}

/// The report socket's caller pinned as its connection is accepted, before
/// its request is read: a pidfd for it where the kernel gives one, and its
/// start, read by its pid and kept only while that pidfd's process still
/// runs, so the start is the connecting process's and not that of another
/// given its pid.
fn pin_asker(s: &std::os::unix::net::UnixStream, pid: u32) -> report::Pinned {
    let pidfd = peer_pidfd(s);
    let start = Proc.alive(pid).map(|a| a.start).filter(|_| pidfd.as_ref().is_none_or(pidfd_runs));
    report::Pinned { start, pidfd }
}

/// The listing's question to the worker: each holder's generation and
/// session, once, by the listing's own deadline; None where the worker
/// does not answer by it, which the listing then says.
fn listed_lineage(tx: &mpsc::Sender<Msg>) -> impl Fn(&[u32], Instant) -> Option<crate::listing::Lineage> + '_ {
    move |pids: &[u32], stop: Instant| {
        let (reply, answer) = mpsc::sync_channel(1);
        tx.send(Msg::Listed(pids.to_vec(), reply)).ok()?;
        answer.recv_timeout(stop.saturating_duration_since(Instant::now())).ok()
    }
}

/// The report socket's question to the worker: the session of the process
/// with this pid, pinned at accept. After the worker looks, the process at
/// that pid must still have the start pinned and, where the kernel gave a
/// pidfd, the pidfd's process must not have ended, so the session named is
/// the asking process's own and not that of another given its pid since;
/// one that has ended by then is answered nothing, so a session cannot
/// hand its connection to a child and end to be shown more.
fn who_asker(tx: mpsc::Sender<Msg>) -> Arc<report::Who> {
    Arc::new(move |pid, pinned: &report::Pinned| {
        let before = pinned.start.ok_or_else(|| ASKER_ENDED.to_owned())?;
        let (reply, answer) = mpsc::sync_channel(1);
        tx.send(Msg::Who(pid, reply)).map_err(|_| "guardd-linux is stopping".to_owned())?;
        let session = answer.recv_timeout(WHO_WAIT).map_err(|_| "guardd-linux did not answer in time".to_owned())?;
        let same = Proc.alive(pid).map(|a| a.start) == Some(before) && pinned.pidfd.as_ref().is_none_or(pidfd_runs);
        if !same {
            return Err(ASKER_ENDED.to_owned());
        }
        Ok(session)
    })
}

/// Say which consumers are bound by their file, where core dumps go, whether
/// Yama's scope keeps any from binding, and whether each file is the one
/// recorded, hashing each once here so that the tool's first open waits on
/// no hash. Opens arriving meanwhile wait, as behind any decision, and the
/// watchdog answers any still waiting at its deadline from the fail-closed
/// path.
fn tell_consumers(binder: &mut Binder<ProcFiles>, consumers: &[Consumer], log: &Log, shared: &report::Shared) {
    let names: Vec<String> = consumers.iter().map(|c| c.name.clone()).collect();
    if !consumers.is_empty() {
        log.info(format!("consumers bound by their file: {}", names.join(", ")));
        log.info(binder.core_dump_line());
    }
    if binder.attachable() && !consumers.is_empty() {
        let but = binder.helper().map_or_else(String::new, |h| format!(" but Guard's git helper, {h},"));
        log.info(format!(
            "no consumer{but} binds until guardd-linux starts again: Yama's ptrace_scope ({}) is below 2, or could not be read",
            crate::binding::PTRACE_SCOPE
        ));
    } else if !consumers.is_empty() {
        log.info(
            "a consumer binds only as a program guardd-linux saw start, in a process started after it read Yama's ptrace_scope at 2 or 3: \
             tools already running when it started, and copies forked from them, bind nothing",
        );
    }
    let mut tools = Vec::new();
    for (tool, line) in binder.tool_states(consumers) {
        log.info(line);
        tools.push(tool);
    }
    if let Some(line) = binder.helper_line(consumers) {
        log.info(line);
    }
    for note in binder.take_notes() {
        log.info(note);
    }
    // What `guard status` is shown of them (`report.rs`).
    *lock(&shared.binding) = report::Binding { consumers: names, tools, scope_seen_low: binder.attachable() };
}

/// Block SIGHUP, SIGTERM and SIGINT in this thread, and so in every thread
/// started from it, before any is. Gives the set, for the thread that waits
/// for them.
fn block_signals() -> libc::sigset_t {
    // SAFETY: an empty set made in place, the three added to it, and this
    // thread's mask changed to block them; nothing else is touched.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in [libc::SIGHUP, libc::SIGTERM, libc::SIGINT] {
            libc::sigaddset(&mut set, s);
        }
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        set
    }
}

/// What the signals' thread shares with the start: the groups to let go at a
/// stop, once made; the way to the worker, once it runs; whether a reload was
/// asked before; and the reload's own flag.
#[derive(Default)]
struct Signals {
    ending: std::sync::OnceLock<Arc<Ending>>,
    reload: std::sync::OnceLock<mpsc::Sender<Msg>>,
    early: std::sync::atomic::AtomicBool,
    pending: Arc<consumers::Pending>,
}

/// End this process as `sig` would have ended it, its own action restored
/// and the signal let through on this thread, after a moment for the last
/// decisions' records.
fn end_by(sig: libc::c_int) {
    std::thread::sleep(Duration::from_millis(10));
    // SAFETY: the signal's default action restored, it unblocked on this
    // thread alone, and raised on it, which ends the process.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, sig);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        libc::raise(sig);
    }
    std::process::exit(128 + sig);
}

/// Block SIGHUP in this thread, and so in every thread started from it.
/// Gives the set, for the thread that waits for it.
pub fn block_sighup() -> libc::sigset_t {
    // SAFETY: an empty set made in place, SIGHUP added to it, and this
    // thread's mask changed to block it; nothing else is touched.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGHUP);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        set
    }
}

/// Keep the steps open, each with its record, in the socket's folder, so a
/// restart gives them back. `Sessions::ever_located` is kept beside them,
/// in its own file: a step already ended by the time of a restart is in
/// neither `procs.opened()` nor a `Kept` record, so its own identity
/// would otherwise be lost.
fn keep_steps(dir: Option<&Path>, procs: &Procs<Proc>, sessions: &Sessions, log: &Log) {
    let Some(dir) = dir else { return };
    let steps: Vec<Kept> = procs
        .opened()
        .iter()
        .filter_map(|o| {
            let (asker, asker_start, job, readable, located, agents) = sessions.kept_of(&o.tag.session)?;
            Some(Kept { session: o.tag.session.clone(), root: o.pid, root_start: o.start, ns: o.ns, asker, asker_start, job, readable, located, agents })
        })
        .collect();
    if let Err(e) = control::save_kept(dir, &steps) {
        log.warning(format!("could not keep the open CI steps for a restart in {}: {e}", dir.display()));
    }
}

/// Republish `ever_located`'s current, full, cross-job union (genuinely
/// located entries and every refreshed identity together), unioned with
/// every currently open record's own located files too
/// (`Sessions::protected_union`), to the watchdog's fail-closed path at
/// once, since any of those changes what that union holds; persist each
/// of `ever_located` and `refreshed` to its own file only where the
/// caller says that one actually changed. Joining in every open
/// record's own files matters here, not only at a restart's own final
/// mark, which already did (`mark_paths_after_restart`): without it, a
/// flood of other, unrelated locating elsewhere could age a still-open
/// step's own entry out of the shared, capped `ever_located` before
/// this publishes again, and the fail-closed path, reading nothing but
/// what was published, would then wrongly allow a late open the live
/// decision path still correctly refuses.
///
/// An addition made from the main event loop's own per-open decision,
/// not a control-socket request, would not otherwise be visible anywhere else,
/// nor on disk, until some later, unrelated request happened to publish it.
/// Gating each file's own save on whether that file's own data changed, not on
/// whether anything changed anywhere, matters once a flood of refused opens of
/// fresh decoys at an already-tracked path changes `refreshed` on every one of
/// them but never `ever_located`: saving `ever_located`'s own, unchanged file
/// on every one of them would write it to disk once for every refused decoy for
/// no reason.
fn sync_ever_located(sessions: &Sessions, located_union: &Arc<Mutex<Vec<wire::LocatedFile>>>, kept_in: Option<&Path>, ever_located_changed: bool, refreshed_changed: bool, log: &Log) {
    *located_union.lock().unwrap_or_else(PoisonError::into_inner) = sessions.protected_union();
    let Some(dir) = kept_in else { return };
    if ever_located_changed
        && let Err(e) = control::save_ever_located(dir, sessions.ever_located_entries())
    {
        log.warning(format!("could not keep every file ever located as a credential (R-032) for a restart in {}: {e}", dir.display()));
    }
    if refreshed_changed
        && let Err(e) = control::save_refreshed(dir, &sessions.refreshed_entries())
    {
        log.warning(format!("could not keep every refreshed identity of a file located as a credential (R-032) for a restart in {}: {e}", dir.display()));
    }
}

fn mode_name(mode: Mode) -> &'static str {
    if mode == Mode::Enforce { "enforce" } else { "observe" }
}

/// Mark each located file's own file system (with `--marks filesystem`) or
/// inode (with `--marks inodes`) for fanotify's permission events, so an
/// open there reaches a decision even where the walk at start did not
/// already cover it, such as a file on a file system type that walk does
/// not sweep by default (`notes::LOCAL_FS`), `/dev/shm` say.
/// `FAN_MARK_ADD` only adds to a mark already there, so marking the same
/// place again, as a later session's own file might, is harmless.
///
/// Where the file is not there yet (`environment::located`'s own
/// containing-folder fallback resolves such a path too, so it still
/// reaches here), marking it by that exact path fails with `ENOENT`: with that
/// only logged, nothing at all would be watching for it to appear, on any file
/// system, under either kind of marks (on `/dev/shm` under filesystem marks,
/// say, and on plain ext4 under inode marks, where no file system-wide sweep
/// ever covers a file by its own inode). Under `--marks filesystem` the
/// containing folder's own file system is marked on that failure, which already
/// covers every file made on it afterwards, the located file included once it
/// exists, and needs no other case: the mark does not depend on which
/// inode is there.
///
/// Under `--marks inodes`, the containing folder's own inode is marked
/// with `FAN_EVENT_ON_CHILD` unconditionally, not only on that failure,
/// the same way a closed folder's own mark already does (R-026): marking
/// it only when the file's own mark failed would leave a gap: a target replaced
/// mid-session by a temp file renamed over it, whose new inode nothing had
/// marked, would read clean until some later session's own open happened to
/// re-mark it. Marking the folder unconditionally closes that, a natural fit
/// with `control::Sessions`'s own identities being append-only: the event
/// side sees an open of either the original file or anything later put
/// at the same place, and the decision side still recognises either
/// identity, never erasing one for the other. Marking the folder does
/// not make the decision any less specific: `decide::protected` still
/// matches the located file by its own exact path or identity, never by
/// merely being in the folder.
///
/// A path that is not UTF-8, or that the kernel refuses to mark by
/// either name under inode marks, or by its own name at all under
/// filesystem marks with the folder's own file system also refused, is
/// named on one line: R-032 may then not see an open there.
///
/// Known, deliberately deferred limit under `--marks inodes`: this is
/// called with `located`, the files a session's own environment
/// variable resolved, never with a `control::Sessions::remember_identity`
/// own rotation, a hard link of today's content made under a new
/// name elsewhere. Where that other folder is not already covered by
/// the daemon's own wider sweep or marks for some other reason, the
/// rotation's own inode is never itself marked, so an open of it there
/// may not even reach a decision at all, let alone a correct one: this
/// is narrower than, and separate from, the general walk's own
/// coverage of a located file's containing folder, which only ever
/// covers that one folder, not a hard link's elsewhere. Filesystem
/// marks are unaffected, since they already cover every file on the
/// marked file system regardless of which folder it is opened from.
/// Closing this fully needs the rotation's own inode marked explicitly
/// when it is first recorded, with a file handle kept open against it
/// so the mark, and the inode itself, survive even if every name
/// pointing at it is later removed, and re-marked the same way after a
/// restart; left unbuilt as invasive, and because fanotify's own behaviour
/// marking an inode this way, by whatever path first reaches it, is unverified
/// on a running kernel here.
fn mark_located(group: &Group, marks: Marks, located: &[wire::LocatedFile], log: &Log) {
    for l in located {
        let Ok(path) = std::str::from_utf8(&l.path) else {
            log.warning("a file an environment variable located as a credential is not UTF-8, so its own place cannot be marked for R-032: it may not be seen");
            continue;
        };
        let file_marked = match marks {
            Marks::Filesystem => group.mark_filesystem(path, FAN_OPEN_PERM),
            Marks::Inodes => group.mark_inode(path, FAN_OPEN_PERM),
        };
        if marks == Marks::Filesystem {
            // The file's own mark failing is only ever ENOENT here
            // (`environment::located` never gives a path whose own
            // folder does not resolve); the folder's file system still
            // covers every file made on it afterwards, so that is
            // marked instead, unconditionally once the file's own
            // failed, never needed when it succeeded.
            if let Err(e) = file_marked {
                let folder = Path::new(path).parent().and_then(Path::to_str);
                let folder_marked = folder.map(|f| group.mark_filesystem(f, FAN_OPEN_PERM));
                if !matches!(folder_marked, Some(Ok(()))) {
                    log.warning(format!("could not mark {path} for R-032, so an open there may not be seen: {e}"));
                }
            }
            continue;
        }
        // Inode marks: the containing folder is marked unconditionally,
        // not only when the file's own mark failed, since a target
        // replaced mid-session by a temp file renamed over it gets a new
        // inode nothing has marked yet otherwise.
        let folder_marked = Path::new(path).parent().and_then(Path::to_str).map(|folder| group.mark_inode(folder, FAN_OPEN_PERM | FAN_EVENT_ON_CHILD));
        if let Err(e) = file_marked
            && !matches!(folder_marked, Some(Ok(())))
        {
            log.warning(format!("could not mark {path} for R-032, nor the folder holding it either, so an open there may not be seen: {e}"));
        }
    }
}

/// The worker's reply to a request from the control socket (`control.rs`).
/// No process in a session may ask anything.
fn answer(a: &socket::Asked, procs: &mut Procs<Proc>, sessions: &mut Sessions, group: &Group, marks: Marks, mode: Mode, log: &Log) -> Vec<u8> {
    if procs.tag(a.pid).1.is_some() {
        log.info(logging::CONTROL_IN_SESSION);
        return wire::error_reply("the asking process is in a session");
    }
    match &a.request {
        Request::Open { job, pid, readable, located, agents } => {
            let Some(asker) = Proc.alive(a.pid) else {
                return wire::error_reply("the asking process has ended");
            };
            if !sessions.make_room(|p, start| Proc.alive(p).is_some_and(|x| x.start == start)) {
                return wire::error_reply("too many sessions are open");
            }
            match procs.open_session(a.pid, *pid, AgentKind::CiStep) {
                Ok(tag) => {
                    mark_located(group, marks, located, log);
                    sessions.add(&tag.session, a.pid, asker.start, job.clone(), readable.clone(), located.clone(), *agents);
                    log.info(format!(
                        "control: opened {} {} at pid {pid}, asked by pid {}, {} files kept readable, {} located as a credential{}",
                        AgentKind::CiStep.describe(),
                        tag.session,
                        a.pid,
                        readable.len(),
                        located.len(),
                        if *agents { ", allowing agents, as its workflow does" } else { "" }
                    ));
                    wire::opened_reply(&tag.session, mode_name(mode))
                }
                Err(why) => {
                    log.info(format!("control: refused to open a session at pid {pid}, asked by pid {}: {why}", a.pid));
                    wire::error_reply(why)
                }
            }
        }
        Request::Refusals { session } | Request::End { session }
            if !Proc.alive(a.pid).is_some_and(|asker| sessions.asked_by(session, a.pid, asker.start)) =>
        {
            // Another process's record, or none.
            wire::error_reply("no such session of the asking process's")
        }
        Request::Refusals { session } => match sessions.summary(session, mode_name(mode)) {
            Some(s) => wire::encode_summary(&s),
            None => wire::error_reply("no such session"),
        },
        Request::End { session } => match sessions.end(session, mode_name(mode)) {
            Some(s) => {
                procs.close(session);
                log.info(format!("control: ended the record of session {session}, {} refused", s.total));
                wire::encode_summary(&s)
            }
            None => wire::error_reply("no such session"),
        },
    }
}

/// The worker's reply to the account socket (`account.rs`): whether the
/// asking process is in no session, or its account's job record opened or
/// ended. No process in a session may ask anything. `sessions` is given
/// only to clear `ever_located` at the job's own boundary: on a self-hosted
/// runner this same daemon runs job after job, and a file one job located as a
/// credential must not protect, or wrongly refuse by a reused inode, a
/// same-named file of one that never located it.
fn answer_account(a: &socket::AccountAsked, procs: &mut Procs<Proc>, jobs: &mut Jobs, sessions: &mut Sessions, mode: Mode, log: &Log) -> Vec<u8> {
    if procs.tag(a.pid).1.is_some() {
        log.info(logging::account_in_session(a.uid));
        return wire::error_reply("the asking process is in a session");
    }
    match &a.ask {
        socket::Ask::InNoSession => b"ok\n".to_vec(),
        socket::Ask::JobStart { runner, job } => match jobs.start(a.uid, runner, job) {
            Ok(j) => {
                let how = match j {
                    wire::JobStarted::Opened => String::new(),
                    wire::JobStarted::Reopened => ", which was open already or had been ended: marked reopened".into(),
                    wire::JobStarted::EndedEarlier(n) => format!(", ending an earlier job's record still open, {n} refused"),
                };
                // `EndedEarlier` names an earlier job of this runner's,
                // not the one now starting: `jobs.start` gives only its
                // count, not its own job string, so there is no job key
                // here to clear by. Its own entries stay tagged with
                // that now-gone job and are never read again by anyone,
                // since nothing can ever ask for that exact job again;
                // they age out with the cap in time, a cleanup matter,
                // never a cross-job correctness one, not a reason to invent a
                // second way to carry a job string through just for this one
                // case.
                log.info(format!("account: opened the record of job {job} of runner {runner}, uid {}{how}", a.uid));
                wire::job_started_reply(j)
            }
            Err(why) => wire::error_reply(why),
        },
        socket::Ask::JobEnd { runner, job } => match jobs.end(a.uid, runner, job, mode_name(mode)) {
            Some(s) => {
                sessions.end_job(&wire::Job { runner: runner.clone(), job: job.clone() });
                log.info(format!("account: ended the record of job {job} of runner {runner}, uid {}, {} refused{}", a.uid, s.total, if s.reopened { ", reopened during it" } else { "" }));
                wire::encode_summary(&s)
            }
            None => wire::error_reply("no record of this job: none was opened, or guardd-linux restarted since"),
        },
    }
}

/// The worker's answer to the SSH agent's answer socket (`agent_ask.rs`):
/// whether the process that connected to the developer's proxy may use the
/// agent, whole, judged, or not at all. Every decision is recorded, as the
/// developer's own reads of a credential are, and each refusal also said
/// in words, and kept in a CI step's record if it has one.
#[allow(clippy::too_many_arguments)]
fn answer_agent(
    a: &crate::agent_ask::AgentAsked,
    procs: &mut Procs<Proc>,
    sessions: &mut Sessions,
    binder: &mut Binder<ProcFiles>,
    clients: &[Consumer],
    mode: Mode,
    log: &Log,
    run: &str,
    seq: &mut u64,
    session_tags: &mut crate::agent_ask::SessionTags,
) -> Vec<u8> {
    let started = Instant::now();
    let pid = a.pid;
    let (tok, tag) = procs.tag(pid);
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok().and_then(|p| p.into_os_string().into_string().ok()).unwrap_or_default();
    // The facts of a program an agent client names, read only from a
    // session, by its file alone (`Binder::agent_facts`).
    let facts = if tag.is_some() { binder.agent_facts(pid, policy::Credential::SshKey) } else { None };
    let peer = crate::agent_ask::Peer { pid, exe: &exe };
    let (d, answer) = crate::agent_ask::decide(&peer, tag.as_ref(), procs.is_own(tok), facts.as_ref(), clients, || {
        crate::agent_ask::read_holding(pid, a.peer_ino)
    }, mode);
    for note in binder.take_notes() {
        log.info(note);
    }
    if let (crate::agent_wire::Answer::Bound { .. }, Some(t)) = (&answer, &tag) {
        session_tags.note(t);
    }
    let socket_path = crate::agent_wire::proxy_socket(a.developer);
    // Told in words: in full, the program a session chose made visible,
    // only where the records go to the journal; by rule alone beside a
    // decision log.
    if let crate::agent_wire::Answer::Refused { why } = &answer {
        log.session_line(format!("agent: {}", crate::telling::visible(why.as_bytes())), crate::agent_ask::told_plain(true));
    } else if d.would == Verdict::Deny {
        log.session_line(
            format!("agent: pid {pid}, {}, would be refused the SSH agent under R-007 (observe: allowed)", crate::telling::visible(exe.as_bytes())),
            crate::agent_ask::told_plain(false),
        );
    }
    if d.would == Verdict::Deny
        && let (Some(t), Some(rule)) = (&tag, d.rule)
    {
        sessions.refused(t, rule, &exe, socket_path.as_bytes());
    }
    // The probing tripwire, its client charged by the pidfd the proxy
    // asked with.
    let tripped = match (&tag, d.rule) {
        (Some(t), Some(rule)) => crate::tripwire::worker::charge(
            procs,
            &crate::tripwire::Charge { tag: t, rule, program: &exe, target: socket_path.as_bytes(), pid, refused: d.would == Verdict::Deny, place: None, canary: false, own_block: true, dyld_env: false, root_actor: false, root_live: false, root_cli: false },
        ),
        _ => Vec::new(),
    };
    *seq += 1;
    let asked = Asked {
        event: EventKind::AuthUipcConnect,
        pid,
        token: tok,
        parent: procs.parent_token(pid),
        exe,
        target: Target::Socket { path: socket_path, alias_of: None },
        tag,
        decision: d,
        latency_us: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
    };
    let mut r = decide::record(run, *seq, mode, asked);
    r.tripwire = tripped;
    offer(procs, pid, &r);
    // To the decision log where one is kept, else to the journal.
    log.record(r);
    crate::agent_wire::encode_answer(&answer)
}

/// The worker's answer to a sign-in the SSH agent's proxy tells
/// (`agent_ask::signin_asked`): the process is judged again as `answer_agent`
/// judged its connection. If it is a session's `ssh` on its own connection,
/// the host key it signed in to is decided and, if new to the developer,
/// told under R-039 in its session; if the signature went through and the
/// second judging doubts it, or the process has ended, it is told unchecked
/// in the session the first ask named, never silenced; outside every session
/// it is told nothing. A record of the decision log, a block of the feed and
/// a line, never a charge to the tripwire and never a refusal.
#[allow(clippy::too_many_arguments)]
fn answer_signin(
    a: &crate::agent_ask::AgentAsked,
    ask: &crate::agent_ask::SignInAsk,
    procs: &mut Procs<Proc>,
    binder: &mut Binder<ProcFiles>,
    clients: &[Consumer],
    mode: Mode,
    log: &Log,
    run: &str,
    seq: &mut u64,
    hosts: &mut ::control::signed_hosts::Store,
    feed: &Mutex<Feed>,
    session_tags: &crate::agent_ask::SessionTags,
) -> Vec<u8> {
    let started = Instant::now();
    let pid = a.pid;
    let (tok, tag, exe, judged) = if a.ended {
        (crate::procs::token(0, 0), None, "ssh".to_owned(), crate::agent_wire::Answer::Outside)
    } else {
        let (tok, tag) = procs.tag(pid);
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok().and_then(|p| p.into_os_string().into_string().ok()).unwrap_or_default();
        let facts = if tag.is_some() { binder.agent_facts(pid, policy::Credential::SshKey) } else { None };
        let peer = crate::agent_ask::Peer { pid, exe: &exe };
        let (_, judged) = crate::agent_ask::decide(&peer, tag.as_ref(), procs.is_own(tok), facts.as_ref(), clients, || crate::agent_ask::read_holding(pid, a.peer_ino), mode);
        for note in binder.take_notes() {
            log.info(note);
        }
        (tok, tag, exe, judged)
    };
    let remembered = ask.session.as_deref().and_then(|n| session_tags.get(n));
    let hint = if a.ended { None } else { crate::agent_ask::hint_of(pid) };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (reply, said) = crate::agent_ask::signin_asked(&judged, tag.as_ref(), remembered, a.ended, a.developer, pid, ask.fingerprint, hint.as_deref(), hosts, now, &|line| log.info(line));
    if let Some((said, tag)) = said {
        log.session_line(format!("sign-in: {}", said.words()), "sign-in: a session signed in over SSH, told under R-039");
        let parent = if a.ended { None } else { procs.parent_token(pid) };
        let who = crate::agent_ask::Who { pid, token: tok, parent, exe: &exe, tag, latency_us: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX) };
        crate::agent_ask::publish(&said, who, a.developer, (run, mode, seq), now_ms(), feed, &|r| log.record(r));
    }
    crate::agent_wire::encode_answer(&reply)
}

/// What the worker keeps for the bus proxy's answer socket.
struct BusState<'a> {
    binder: &'a mut Binder<ProcFiles>,
    consumers: &'a [Consumer],
    mapped: &'a [crate::secret_items::Mapped],
    told: &'a mut crate::bus_ask::Told,
}

/// The worker's answer to the bus proxy's answer socket (`bus_ask.rs`): an
/// ask from a process in a session is never heard; a Secret Service call
/// is judged by the consumers' binding rules and recorded; a refusal the
/// proxy told is recorded under its rule and said in words, at most so
/// many a minute for each session, and kept in a CI step's record
/// if it has one.
#[allow(clippy::too_many_arguments)]
fn answer_bus(a: &crate::bus_ask::BusAsked, procs: &mut Procs<Proc>, sessions: &mut Sessions, bus: &mut BusState<'_>, mode: Mode, log: &Log, run: &str, seq: &mut u64) -> Vec<u8> {
    use crate::bus_wire::{Answer, Ask};
    if let Some(t) = procs.tag(a.asker).1 {
        // Said so many a minute for the session, as its refusals are.
        if bus.told.allow(&t.session, Instant::now()).is_some() {
            log.session_line(format!("bus: refused an ask from pid {}, which is in a session", a.asker), "bus: refused an ask from a process in a session");
        }
        return crate::bus_wire::error_answer("the asking process is in a session, which the bus proxy's answer socket never hears");
    }
    let started = Instant::now();
    let pid = a.pid;
    let (tok, tag) = procs.tag(pid);
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok().and_then(|p| p.into_os_string().into_string().ok()).unwrap_or_default();
    let peer = crate::bus_ask::Peer { pid, exe: &exe };
    let session = tag.as_ref().map_or_else(String::new, |t| t.session.clone());
    // The probing tripwire's charge of a refusal the proxy told, before
    // the limit on its lines, so a trip is recorded past it.
    let mut tripped: Option<Vec<model::Tripped>> = None;
    let (name, decision, answer, sent) = match &a.ask {
        Ask::Told { refusal, .. } => {
            // In observe mode the proxy lets the call through, as this
            // daemon's mode says, whether or not it is recorded.
            let (answer, sent) = crate::bus_ask::told_answer(mode);
            let d = crate::bus_ask::told_decision(refusal);
            if let (Some(t), Some(rule)) = (&tag, d.rule) {
                tripped = Some(crate::tripwire::worker::charge(
                    procs,
                    &crate::tripwire::Charge { tag: t, rule, program: &exe, target: refusal.name.as_bytes(), pid, refused: d.would == Verdict::Deny, place: None, canary: false, own_block: true, dyld_env: false, root_actor: false, root_live: false, root_cli: false },
                ));
            }
            let left = bus.told.allow(&session, Instant::now());
            if left.is_none() && tripped.as_ref().is_none_or(Vec::is_empty) {
                return crate::bus_wire::encode_answer(&answer);
            }
            if let Some(left) = left {
                log.session_line(crate::bus_ask::told_line(&peer, tag.as_ref(), refusal, left), crate::bus_ask::told_plain(refusal, left));
            }
            (refusal.name.clone(), d, answer, Some(sent))
        }
        Ask::SecretAny { peer_ino } | Ask::Secret { peer_ino, .. } => {
            let sets = match &a.ask {
                Ask::Secret { sets, .. } => Some(sets.as_slice()),
                _ => None,
            };
            let seen = procs.seen_since_start(pid);
            let binder = &mut *bus.binder;
            let (d, answer) = crate::bus_ask::decide_secret(
                &peer,
                tag.as_ref(),
                sets,
                bus.mapped,
                bus.consumers,
                |credential| binder.facts_seen(pid, credential, seen),
                || crate::agent_ask::read_holding(pid, *peer_ino),
                mode,
            );
            for note in binder.take_notes() {
                log.info(note);
            }
            if d.would == Verdict::Deny && bus.told.allow(&session, Instant::now()).is_some() {
                match &answer {
                    Answer::Refused { why } => log.session_line(format!("bus: {}", crate::telling::visible(why.as_bytes())), crate::bus_ask::secret_plain(true)),
                    _ => log.session_line(
                        format!("bus: pid {pid}, {}, would be refused the Secret Service under R-018 (observe: allowed)", crate::telling::visible(exe.as_bytes())),
                        crate::bus_ask::secret_plain(false),
                    ),
                }
            }
            ("org.freedesktop.secrets".to_owned(), d, answer, None)
        }
    };
    if decision.would == Verdict::Deny
        && let (Some(t), Some(rule)) = (&tag, decision.rule)
    {
        sessions.refused(t, rule, &exe, crate::bus_wire::proxy_socket(a.uid).as_bytes());
    }
    // A Secret Service call's, charged here.
    let tripped = match (tripped, &tag, decision.rule) {
        (Some(t), _, _) => t,
        (None, Some(t), Some(rule)) => crate::tripwire::worker::charge(
            procs,
            &crate::tripwire::Charge { tag: t, rule, program: &exe, target: name.as_bytes(), pid, refused: decision.would == Verdict::Deny, place: None, canary: false, own_block: true, dyld_env: false, root_actor: false, root_live: false, root_cli: false },
        ),
        _ => Vec::new(),
    };
    *seq += 1;
    let asked = Asked {
        event: EventKind::AuthUipcConnect,
        pid,
        token: tok,
        parent: procs.parent_token(pid),
        exe,
        target: crate::bus_ask::target(a.uid, &name),
        tag,
        decision,
        latency_us: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
    };
    let mut record = decide::record(run, *seq, mode, asked);
    if let Some(s) = sent {
        record.sent = s;
    }
    record.tripwire = tripped;
    offer(procs, pid, &record);
    log.record(record);
    crate::bus_wire::encode_answer(&answer)
}

/// Offer the block a proxy's record makes, if any, to the feed.
fn offer(procs: &Procs<Proc>, pid: u32, r: &model::Record) {
    use crate::procfs::Reader;
    let Some(tag) = &r.agent else { return };
    let users = feed::users_of(procs, &opener::ProcFs, pid, Proc.alive(pid).map(|a| a.start), tag.root_token);
    if let Some(b) = feed::block_shaped(r, users, None, now_ms(), false) {
        crate::tripwire::worker::offer(procs, b);
    }
}

/// Read the connector, apply its events, move each session's new processes
/// into its cgroup, log each session started, and read the notifications
/// of renames and links (`notes.rs`). Gives whether more process events may
/// be waiting (`connector::MAX_DATAGRAMS`), and the latest time an event it
/// applied carried; notifications left unread at their own bound are
/// [`notes_left`]'s, so a wait for the connector to reach a time is not
/// held by them.
///
/// Its time is bounded too, and what it leaves goes on in the next
/// (`step::Drain`). The notes an open waits for, `open`, are read for as long
/// as it does.
#[allow(clippy::too_many_arguments)]
fn drain(
    connector: &Connector,
    procs: &mut Procs<Proc>,
    membership: &mut Membership,
    projects: &mut Projects,
    notes: &mut Option<Notes>,
    counters: &Counters,
    log: &Log,
    run: &str,
    seq: &mut u64,
    mode: Mode,
    steps: &mut Steps,
    open: Option<crate::watchdog::Key>,
    shared: &crate::report::Shared,
    programs: &mut decide::ProgramBudget,
) -> (bool, u64) {
    let mut going = std::mem::take(&mut membership.drain);
    let crate::step::Went { done, more, last } = going.go_on(&mut Working { connector, procs: &mut *procs, membership: &mut *membership, counters, log }, steps);
    membership.drain = going;
    if !done {
        // The notes an open answered already goes on to read are judged by it.
        if let Some(n) = notes.as_mut().filter(|_| membership.missed) {
            n.folders.lost();
        }
        return (more, last);
    }
    no_cores(procs, log);
    for told in procs.take_commands() {
        *seq += 1;
        let r = decide::command_record(run, *seq, mode, &told);
        if let Some(pid) = procs.told_for(&told)
            && let Some(users) = opener::Facts::read(&opener::ProcFs, pid, pid, true).users
            && let Some(offer) = procs.commands.as_ref().and_then(|c| c.offer.as_ref())
            && let Some(b) = feed::block_shaped(&r, users, None, now_ms(), false)
        {
            offer(b);
        }
        log.record(r);
    }
    // An exposed session that is root is said in the journal as it starts
    // (`Procs::started_root`), the decision log keeping no reason.
    procs.started_root.clear();
    let started = std::mem::take(&mut procs.started);
    for (pid, tag, path, at, claimed) in started {
        note_project(projects, pid, &tag, at);
        if let Some(users) = Some(tag.kind).filter(|k| ::control::hooks::has_hook(*k)).and_then(|_| opener::Facts::read(&opener::ProcFs, pid, pid, true).users) {
            lock(&shared.feed).asked.started(users.euid, tag.kind, &tag.session);
        }
        if let Some(n) = notes {
            n.folders.started(&tag, procs.parent_token(pid).map(|t| t.key));
            note_top(projects, n, &tag);
        }
        if !programs.admit_session(&tag, Instant::now()) {
            continue;
        }
        let project = projects.of(&tag.session).map(str::to_owned);
        *seq += 1;
        let asked = Asked {
            event: EventKind::NotifyExec,
            pid,
            token: tag.root_token,
            parent: None,
            exe: path.clone(),
            target: Target::Process(ProcessInfo { pid, token: tag.root_token, path, signing_id: None, team_id: None, code: None }),
            tag: Some(tag),
            decision: policy::Decision { would: Verdict::Log, rule: None, reason: "a session starts" },
            latency_us: 0,
        };
        log.record(decide::started(run, *seq, mode, asked, project.as_deref(), claimed));
    }
    for (last, session) in std::mem::take(&mut procs.sessions_ended) {
        if programs.admit_session(&session, Instant::now()) {
            *seq += 1;
            log.record(decide::ended(run, *seq, mode, last, session));
        }
    }
    // Again, for the sessions noted above, which may have started before it.
    if std::mem::take(&mut membership.missed)
        && let Some(n) = notes
    {
        n.folders.lost();
    }
    // After the connector, so that a short-lived writer such as `mv` is
    // known: its fork and exec came before its rename. One that has ended
    // since is judged by the session it ended in (`Procs::writer`); one
    // still unknown while the connector has more waiting is kept for the
    // next drain.
    if let Some(n) = notes {
        let was = steps.on(Part::Notes);
        let until = steps.now() + DRAIN_FOR;
        read_notes(n, procs, projects, log, run, seq, mode, (more, membership.drain.reached()), NOTES_PER_DRAIN, &mut || match open {
            Some(key) => steps.did_one_for(key),
            None => steps.did_one(until),
        });
        steps.on(was);
    }
    // R-014's: each outermost session made since, counted once its project
    // is known, by the projects and the notes above (`outside/bulk.rs`).
    if let Some(b) = membership.bulk.clone() {
        let mut table = None;
        let said = b.borrow_mut().settle(monotonic_ns(), &mut |path: &str, last| bulk_settled(path, last, procs, projects, notes.as_ref(), &mut table));
        for s in said {
            log.warning(s);
        }
        let slowly = b.borrow_mut().slowly(monotonic_ns());
        for path in slowly {
            if let Some(tag) = procs.cgroup_session(&path) {
                told_slowly(tag, policy::bulk::SLOWLY, membership, log, run, seq, mode);
            }
        }
    }
    for (tag, d) in membership.wide.as_ref().map(crate::wide::Watch::told).unwrap_or_default() {
        told_slowly(tag, d, membership, log, run, seq, mode);
    }
    (more, last)
}

impl crate::step::Work for Working<'_> {
    type Got = Got;

    /// With the exposed switch on, the connector is read first and then the
    /// exposed program's records, so that every listen made before an event
    /// read is among them; both are kept in the order of their times
    /// (`exposed::merge`).
    fn read(&mut self, more_time: &mut dyn FnMut() -> bool) -> (crate::step::Took, Got) {
        let Working { connector, procs, membership, .. } = self;
        // Before the read, so every process that started before it has had its
        // event applied once the connector is read to its end.
        let from = crate::binding::boot_ticks();
        // On the connector's clock, for the lineage map.
        let read_start = monotonic_ns();
        let (d, steps) = match (&mut membership.exposed, &mut membership.listens) {
            (Some(w), Some(l)) => {
                let mut events = Vec::new();
                let d = connector.drain(|ev, ts| events.push((ev, ts)));
                let read = l.take();
                let upto = crate::outside::keep::applied_to(0, read_start, d.last, d.more || d.failed, None);
                w.begin_drain();
                (d, crate::exposed::merge(events, read, &mut w.pending, upto).into())
            }
            _ => (connector.drain_while(|ev, ts| procs.apply_drained(ev, ts), more_time), Default::default()),
        };
        self.membership.missed |= d.lost || d.failed;
        (crate::step::Took { read_start, last: d.last, more: d.more, lost: d.lost, failed: d.failed }, Got { from, steps, heard: Vec::new() })
    }

    fn apply_one(&mut self, got: &mut Got) -> bool {
        let Some(step) = got.steps.pop_front() else { return false };
        match step {
            crate::exposed::Step::Event(ev, ts) => self.procs.apply_drained(ev, ts),
            crate::exposed::Step::Listen(rec) => {
                if let (Some(w), Some(l)) = (&mut self.membership.exposed, &self.membership.listens) {
                    let out = w.on_listen(self.procs, &rec, l.ns_per_tick);
                    got.heard.push((rec, out));
                }
            }
        }
        true
    }

    fn in_part(&mut self) {
        self.counters.windows_kept.store(self.procs.windows_kept(), Ordering::Release);
    }

    fn reread(&mut self, each: &mut dyn FnMut()) -> u64 {
        let at = monotonic_ns();
        self.counters.lost.fetch_add(1, Ordering::Relaxed);
        let s = self.procs.rebuild_telling(each);
        // Said loudly at each loss: the read of /proc cannot place a child a
        // session made and left in the stretch lost, and no hold is made for
        // one, since it would not reach the opens, which lineage judges
        // throughout.
        self.log.warning(format!("{}: {} processes, {} in sessions", crate::outside::LOST, s.added, s.tagged));
        // The exposed kind's marks were given again by the rebuild; a
        // listener whose listen fell in the stretch lost is found by a
        // listing made now.
        if let Some(now) = &self.membership.list_now {
            let _ = now.try_send(());
        }
        at
    }

    fn moves(&mut self, each: &mut dyn FnMut(), more_time: &mut dyn FnMut() -> bool) -> bool {
        events_applied(self.procs, self.counters, self.log);
        self.membership.reconcile(self.procs, self.log, each, more_time)
    }

    fn reached(&mut self, took: &crate::step::Took, got: &Got, to: u64) {
        // For the fail-closed path, once its moves are made too, so that no
        // process at the hierarchy's root is shown outside every session by a
        // lineage that still has it to move.
        if let Some(from) = got.from.filter(|_| !took.more && !took.lost && !took.failed) {
            self.counters.lineage_to.store(from, Ordering::Release);
        }
        self.membership.say_lineage(to, self.counters, self.log);
    }

    fn settle(&mut self, _took: &crate::step::Took, got: &mut Got) {
        self.procs.settle_exits();
        exposed_heard(self.membership, self.procs, std::mem::take(&mut got.heard), self.log);
    }
}

/// What follows once every event a drain read is applied, before the moves
/// it asks for.
fn events_applied(procs: &mut Procs<Proc>, counters: &Counters, log: &Log) {
    // A process whose first thread ended while others ran on, ended once
    // none runs.
    procs.reap_ended_leaders(Instant::now());
    // For the fail-closed path, before any root is moved: a root it reads
    // at the hierarchy's root has its window counted by then.
    counters.windows_kept.store(procs.windows_kept(), Ordering::Release);
    for w in procs.warnings.drain(..) {
        log.warning(w);
    }
    // A content handler's image whose path names another file now, checked
    // again (`Procs::use_packaged`).
    for (path, found) in procs.refiled.drain(..) {
        let path = crate::telling::visible(path.as_bytes());
        match found {
            Ok((dev, ino)) => log.info(format!(
                "content: {path} names another file now, device {dev} inode {ino}, as after an upgrade; checked again, a package's program of root's alone, it is the handler's image from now on"
            )),
            Err((dev, ino)) => log.warning(format!(
                "content: an exec at {path} ran the file the path names now, device {dev} inode {ino}, which is not a package's program of root's alone down every folder, so it is not the handler's image and what it starts is judged as any program's; said once for that file"
            )),
        }
    }
}

/// A session told of for the files it changed (R-014), under `decision`: its
/// line, its record and its block, all under the session's first process,
/// since no one change is known.
fn told_slowly(tag: AgentTag, decision: policy::Decision, membership: &Membership, log: &Log, run: &str, seq: &mut u64, mode: Mode) {
    let pid = tag.root_token.key.pid;
    let facts = opener::Facts::read(&opener::ProcFs, pid, pid, true);
    let v = |s: &str| crate::telling::visible(s.as_bytes());
    log.session_line(
        format!("told under {}: {}, by a session started by {} ({})", policy::bulk::RULE, decision.reason, tag.kind.describe(), v(&tag.session)),
        format!("told under {}: {}", policy::bulk::RULE, decision.reason),
    );
    *seq += 1;
    let asked = Asked {
        event: EventKind::NotifyBulkChange,
        pid,
        token: tag.root_token,
        parent: None,
        exe: facts.exe.clone(),
        target: Target::Process(ProcessInfo { pid, token: tag.root_token, path: facts.exe.clone(), signing_id: None, team_id: None, code: None }),
        tag: Some(tag),
        decision,
        latency_us: 0,
    };
    let r = decide::record(run, *seq, mode, asked);
    if let (Some(users), Some(shared)) = (facts.users, &membership.shared)
        && let Some(b) = feed::block_shaped(&r, users, None, now_ms(), false)
    {
        lock(&shared.feed).offer(b);
    }
    log.record(r);
}

/// What the exposed kind's listens came to, said in the journal: each
/// listener marked, a provisional one asking for a listing at once, a listen
/// in another network namespace said at most once a minute; then the
/// program's count of listens lost, read at most every [`LOST_EVERY`], a
/// rise said loudly and a listing asked for at once; and the report's
/// counts kept current.
fn exposed_heard(membership: &mut Membership, procs: &Procs<Proc>, heard: Vec<(crate::outside::listens::Listen, crate::exposed::Outcome)>, log: &Log) {
    use crate::exposed::Outcome;
    let Some(w) = membership.exposed.as_mut() else { return };
    let mut list = false;
    for (rec, out) in heard {
        match out {
            Outcome::Marked { root, provisional } => {
                let path = Proc.exe(rec.pid).unwrap_or_else(|| "(ended)".to_owned());
                log.info(crate::exposed::marked_line(rec.pid, &path, &format!("at its listen on {}", rec.local), root, provisional));
                list |= provisional;
            }
            Outcome::OtherNet if w.say_other_net(Instant::now()) => log.info(format!(
                "exposed: pid {} listened on {} in another network namespace, which is listed, never marked; said at most once a minute",
                rec.pid, rec.local
            )),
            _ => {}
        }
    }
    // Read at most once a second, a rise a listing at once, and said at most
    // once a minute.
    let now = Instant::now();
    if let Some(l) = &membership.listens
        && w.lost_due(now)
    {
        let lost = l.lost();
        list |= lost > w.lost;
        if let Some(since) = w.lost_rise(lost, now) {
            log.warning(format!("{}: {since} since last said, which is at most once a minute; listing at once, at most once a second", crate::exposed::LISTENS_LOST));
        }
    }
    if list && let Some(now) = &membership.list_now {
        let _ = now.try_send(());
    }
    if let Some(shared) = &membership.shared {
        shared.exposed_marked.store(procs.listeners_marked() as u64, Ordering::Relaxed);
        shared.exposed_lost.store(w.lost, Ordering::Relaxed);
    }
}

/// Read one batch of notifications, at most `bound`, while `more_time`,
/// asked after each read of the group, says so, and act on them, keep
/// the holds, and give the fail-closed path its view of them anew on a
/// change; `lineage` says whether a writer not known yet may be, so its note is
/// kept for later, and the time lineage has reached. Gives whether
/// notifications are still left unread.
#[allow(clippy::too_many_arguments)]
fn read_notes(n: &mut Notes, procs: &mut Procs<Proc>, projects: &mut Projects, log: &Log, run: &str, seq: &mut u64, mode: Mode, lineage: (bool, u64), bound: usize, more_time: &mut dyn FnMut() -> bool) -> bool {
    drain_notes(n, procs, projects, log, run, seq, mode, lineage, bound, more_time);
    save_held(n, log);
    if n.held.version != n.view_version {
        *n.view.lock().unwrap_or_else(PoisonError::into_inner) = n.held.view();
        n.view_version = n.held.version;
    }
    n.left
}

/// Whether notifications were left unread at a drain's bound, so the
/// worker comes back at once rather than after the idle wait.
fn notes_left(notes: &Option<Notes>) -> bool {
    notes.as_ref().is_some_and(|n| n.left)
}

/// The path of the file `fd` opened through a mount this daemon does not
/// have, as its own mount of that file system names it; None for a file on one
/// of its own mounts, whose path `/proc` gives. Its mounts are read again, at
/// most once a second, when one is not known.
fn foreign_path(n: &mut Notes, fd: i32) -> Option<std::ffi::OsString> {
    let id = notes::mount_id(fd)?;
    if n.mounts.contains(&id) {
        return None;
    }
    if n.mounts_read.elapsed() >= Duration::from_secs(1) {
        n.mounts = notes::mounts(&crate::procfs::read_mountinfo().unwrap_or_default()).into_iter().map(|m| m.0).collect();
        n.mounts_read = Instant::now();
        if n.mounts.contains(&id) {
            return None;
        }
    }
    n.group.real_path(fd)
}

/// The most bytes of the record of holds read: room for every hold at its
/// longest (`notes::MAX_LINE`), so no session can make it too long.
const HELD_MAX_BYTES: u64 = notes::RECORD_MAX;

/// The record's writer, on a thread of its own, so no open waits on a sync: it
/// takes the holds to write, the latest only, and says a failure once until a
/// writing works.
fn start_saver(record: String, log: Log, guard_files: Arc<Mutex<Vec<selfprotect::GuardFile>>>) -> (mpsc::SyncSender<Vec<HeldFile>>, Arc<std::sync::atomic::AtomicBool>) {
    let (tx, rx) = mpsc::sync_channel::<Vec<HeldFile>>(1);
    let saving = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let busy = Arc::clone(&saving);
    std::thread::Builder::new()
        .name("held-record".into())
        .spawn(move || {
            let mut unsaved = false;
            for all in rx {
                match write_record(&record, &notes::encode_records(&all)) {
                    Ok(()) => {
                        unsaved = false;
                        // The record is a new file at a new number now: the
                        // number it had is free for the next new file, which
                        // is not Guard's.
                        if let Ok(m) = std::fs::symlink_metadata(&record) {
                            use std::os::unix::fs::MetadataExt;
                            let key = (m.dev(), m.ino());
                            let ident = notes::ident_at_key(&record, key);
                            selfprotect::refresh_guard_file(&mut guard_files.lock().unwrap_or_else(PoisonError::into_inner), Path::new(&record), key, ident);
                        }
                    }
                    Err(e) if !unsaved => {
                        unsaved = true;
                        log.warning(format!("could not write the record of held files {record}, so a restart would release what is held since: {e}"));
                    }
                    Err(_) => {}
                }
                busy.store(false, Ordering::Release);
            }
        })
        .expect("the record's writer starts");
    (tx, saving)
}

/// Guard's own files now, each with its identity (`selfprotect::guard_files`).
fn guard_snapshot() -> Vec<selfprotect::GuardFile> {
    selfprotect::guard_files(Path::new("/"))
        .into_iter()
        .map(|(key, path)| selfprotect::GuardFile { ident: notes::ident_at_key(&path.to_string_lossy(), key), key, path })
        .collect()
}

/// Whether the file `fd` opened, at `key`, is one of Guard's own files: at
/// its number and the same file by identity (`selfprotect::guard_file_at`),
/// its path deciding where identities cannot tell. The lock is let go
/// before anything of the file is read.
fn is_guard_file(files: &Mutex<Vec<selfprotect::GuardFile>>, fd: i32, key: (u64, u64)) -> bool {
    let found: Vec<selfprotect::GuardFile> = files.lock().unwrap_or_else(PoisonError::into_inner).iter().filter(|f| f.key == key).cloned().collect();
    selfprotect::guard_file_at(&found, key, || notes::ident_of(fd), |f| notes::names(&f.path.to_string_lossy(), false, key))
}

/// Write the record: a new file beside it, made only by root, synced, then
/// renamed over it, and the folder synced, so a crash leaves the old
/// record or the new one. The daemon's own opens are answered by the
/// reader at once, and its own renames passed over.
pub(crate) fn write_record(record: &str, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let new = format!("{record}.new");
    let dir = Path::new(record).parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("/"));
    let _ = std::fs::remove_file(&new);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&new)
        .and_then(|mut f| f.write_all(text.as_bytes()).and_then(|()| f.sync_all()))
        .and_then(|()| std::fs::rename(&new, record))
        .and_then(|()| std::fs::File::open(&dir)?.sync_all())
}

/// The marker beside the record that says it cannot be read, for
/// `guard-setup.sh status` to say loudly, and why.
fn failed_marker(record: &str) -> String {
    format!("{record}.failed")
}

/// Why the folders above `path` may not hold Guard's record, or None when
/// each is root's alone, none a link (`consumers::not_roots_alone`'s rule).
fn folders_not_roots_alone(path: &str) -> Option<String> {
    use crate::binding::Reader;
    let folders = std::iter::once("/").chain(path.match_indices('/').skip(1).map(|(i, _)| &path[..i]));
    for folder in folders {
        match crate::binding::ProcFiles.lstat(folder) {
            Some(m) if m.is_dir() && m.roots_alone() => {}
            Some(m) => return Some(format!("{folder}, above {path}, is not a folder of root's alone: owner {}, mode {:o}", m.uid, m.mode & 0o7777)),
            None => return Some(format!("{folder}, above {path}, cannot be read")),
        }
    }
    None
}

/// What the record of holds gave, read before any mark is placed, since a
/// later open of it would wait for this daemon's own answer.
enum HeldRecord {
    /// Not there, as at the first start; its folder made root's alone.
    Absent,
    Holds(Vec<HeldFile>),
    /// There, but it cannot be read, is not root's alone down its path, or
    /// holds a line that is no hold.
    Failed(String),
}

/// Read the record of holds at `path` (`HeldRecord`).
fn read_held(path: &str) -> HeldRecord {
    use std::os::unix::fs::DirBuilderExt;
    let dir = Path::new(path).parent().and_then(Path::to_str).unwrap_or("/");
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Err(e) = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir) {
                return HeldRecord::Failed(format!("its folder {dir} could not be made: {e}"));
            }
            return folders_not_roots_alone(path).map_or(HeldRecord::Absent, HeldRecord::Failed);
        }
        Err(e) => return HeldRecord::Failed(format!("{path}: {e}")),
        Ok(_) => {}
    }
    if let Some(why) = crate::consumers::not_roots_alone(path, |p| {
        use crate::binding::Reader;
        crate::binding::ProcFiles.lstat(p)
    }) {
        return HeldRecord::Failed(why);
    }
    let mut bytes = Vec::new();
    let read = std::fs::File::open(path).and_then(|f| {
        use std::io::Read;
        f.take(HELD_MAX_BYTES + 1).read_to_end(&mut bytes)
    });
    if let Err(e) = read {
        return HeldRecord::Failed(format!("{path}: {e}"));
    }
    if bytes.len() as u64 > HELD_MAX_BYTES {
        return HeldRecord::Failed(format!("{path} is longer than {HELD_MAX_BYTES} bytes"));
    }
    match std::str::from_utf8(&bytes).map_err(|_| "not UTF-8".to_owned()).and_then(notes::decode) {
        Ok(records) => HeldRecord::Holds(records),
        Err(why) => HeldRecord::Failed(format!("{path}: {why}")),
    }
}

/// The holds the record gave, each found where it is now through the
/// notification group's file systems: let go if gone, kept pending if not
/// found. A record that could not be read leaves none known, so every file
/// in a place is held (`notes::held_place`), and it is left as it is.
fn held_from(record: HeldRecord, path: &str, group: &NotifyGroup, log: &Log) -> Held {
    let marker = failed_marker(path);
    match record {
        HeldRecord::Absent => {
            let _ = std::fs::remove_file(&marker);
            log.info(format!("no record of held files at {path}, so none is held"));
            Held::default()
        }
        HeldRecord::Holds(records) => {
            let _ = std::fs::remove_file(&marker);
            let count = records.len();
            let held = Held::restore(records, |f| group.find(f));
            log.info(format!("{} files held, from {count} holds in {path}; the rest are gone or not found yet", held.len()));
            held
        }
        HeldRecord::Failed(why) => {
            log.warning(format!(
                "THE RECORD OF HELD FILES CANNOT BE READ, so every file in a place that runs code later is held from a read as from a write and a run, \
                 to every process, but Guard's own and those root needs to become root, until root runs `guard-setup.sh repair-holds`; \
                 meanwhile key login over SSH fails for every account that keeps its keys in ~/.ssh/authorized_keys or authorized_keys2, sshd's default, \
                 so repair then needs a console; git's configuration, systemd's units, \
                 cron's tables, udev's rules and modprobe's settings are held too: {why}"
            ));
            // The marker, for `guard-setup.sh status`, only in a folder of
            // root's alone, and never through a link.
            if folders_not_roots_alone(&marker).is_none() {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let _ = std::fs::remove_file(&marker);
                let wrote = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&marker)
                    .and_then(|mut f| writeln!(f, "{why}"));
                if let Err(e) = wrote {
                    log.warning(format!("could not write {marker}, which tells guard-setup.sh status the record cannot be read: {e}"));
                }
            }
            Held::failed(why)
        }
    }
}

/// Give the record's writer the holds if they changed and it is not still
/// writing the last ones; never while the record could not be read, which
/// is left for root.
fn save_held(n: &mut Notes, log: &Log) {
    if !n.held.dirty || n.saving.load(Ordering::Acquire) {
        return;
    }
    let Some(all) = n.held.records() else { return };
    n.saving.store(true, Ordering::Release);
    match n.saver.try_send(all) {
        Ok(()) => n.held.dirty = false,
        Err(mpsc::TrySendError::Full(_)) => n.saving.store(false, Ordering::Release),
        Err(mpsc::TrySendError::Disconnected(_)) => {
            n.saving.store(false, Ordering::Release);
            log.warning("the record's writer has ended, so a restart would release what is held since");
            n.held.dirty = false;
        }
    }
}

/// What the worker needs to judge a note, beside the notes' own state.
struct Judging<'a> {
    procs: &'a mut Procs<Proc>,
    projects: &'a mut Projects,
    log: &'a Log,
    run: &'a str,
    seq: &'a mut u64,
    mode: Mode,
    /// The connector has more waiting, so a writer not known yet may be.
    behind: bool,
    /// The time, on the connector's clock, up to which lineage is applied.
    reached: u64,
    /// Whose the folders are is not known for the note judged, one of a folder
    /// before it being kept.
    unread: bool,
}

/// Read the notifications waiting, at most `bound`, [`NOTES_PER_DRAIN`] but
/// in a script's catch-up, and act on each that R-013 judges: a rename into, or
/// a link made in, a place that runs code later, by a process in a session, or
/// by one lineage does not know, judged as an install script's. What macOS
/// refuses is undone where that loses nothing, a link's name removed, or else
/// held; what it tells is told; and each is recorded as told, since it was made
/// (`notes.rs`). A note in a place whose writer lineage does not know yet,
/// while the connector has more waiting, is kept for a later drain, and an open
/// of its file waits refused meanwhile; so is a folder's note, wherever it is,
/// until lineage has reached the time it was read, and from it on each that is
/// judged by whose the folders are (`folders::Kept`). Outside a place, a hold
/// the developer renames to a name that is no place is let go, and a second
/// name a session makes for a place's file is removed.
#[allow(clippy::too_many_arguments)]
fn drain_notes(n: &mut Notes, procs: &mut Procs<Proc>, projects: &mut Projects, log: &Log, run: &str, seq: &mut u64, mode: Mode, (behind, reached): (bool, u64), bound: usize, more_time: &mut dyn FnMut() -> bool) {
    let self_pid = std::process::id() as i32;
    n.held.expire(Instant::now());
    let mut j = Judging { procs, projects, log, run, seq, mode, behind, reached, unread: false };
    drain_volumes(n, &mut j);
    n.left = false;
    if !judge_kept(n, &mut j, bound, more_time) {
        n.left = true;
        return;
    }
    let mut read = 0;
    loop {
        // Checked between reads, so a read's whole buffer is acted on.
        if read >= bound {
            n.left = true;
            return;
        }
        let batch = match n.group.read(&mut n.buf) {
            Ok(b) if b.is_empty() => return,
            Ok(b) => b,
            Err(e) => {
                log.warning(format!("reading fanotify's notifications failed: {e}"));
                n.folders.lost();
                return;
            }
        };
        for note in batch {
            read += 1;
            if note.pid != self_pid {
                on_note(n, &mut j, note, None);
            }
        }
        if !more_time() {
            n.left = true;
            return;
        }
    }
}

/// Judge the notes kept, in their order, up to a folder's whose writer may be
/// known yet, at most `bound` and while `more_time`, one at least. Gives
/// whether it got through them.
fn judge_kept(n: &mut Notes, j: &mut Judging<'_>, bound: usize, more_time: &mut dyn FnMut() -> bool) -> bool {
    for done in 1..=n.deferred.len() {
        match n.deferred.next(j.reached, |w| j.procs.writer(w.note.pid as u32) == Writer::Unknown) {
            crate::folders::Turn::Judge(w) => on_note(n, j, w.note, Some((w.path, w.unplaced))),
            crate::folders::Turn::Later => {}
            crate::folders::Turn::Wait => return true,
        }
        if !more_time() || done >= bound {
            return n.deferred.len() == 0;
        }
    }
    true
}

/// Judge one of those kept as it is, for want of room.
fn judge_oldest(n: &mut Notes, j: &mut Judging<'_>) {
    if let Some(w) = n.deferred.oldest() {
        on_note(n, j, w.note, Some((w.path, w.unplaced)));
    }
}

/// Whether `d` lets a folder or link at `path` through where that is a place,
/// whose own rule then still judges it.
fn is_place_told(d: &policy::Decision, path: &str) -> bool {
    d.would != Verdict::Deny && policy::persist::places_on(policy::Platform::Linux, path, true)
}

/// Whether `note`, at `path`, is kept for a later drain (`folders::Kept`): of
/// those of no folder, one of a symbolic link or of a file in a place may be,
/// but not of a link in a place or above an agent's own program, which an open
/// goes through until it is removed.
/// With no room for one more, one of those kept is judged as it is.
fn waits_its_turn(n: &mut Notes, j: &mut Judging<'_>, note: &notes::Note, path: Option<&str>) -> bool {
    let folder = note.mask & notes::FAN_ONDIR != 0;
    let mut key = None;
    let Notes { deferred, group, known, .. } = &*n;
    let rests = || {
        if note.mask & (notes::FAN_CREATE | notes::FAN_MOVED_TO) == 0 {
            return false;
        }
        let (object, k) = note.child.as_ref().map_or((notes::Object::Gone, None), |c| group.object(c));
        key = k;
        let link = object == notes::Object::Link;
        link != path.is_some_and(|p| policy::persist::places_on(policy::Platform::Linux, p, true) || link && known.programs().any_below(p))
    };
    let Some(unplaced) = deferred.waits(folder, || j.procs.writer(note.pid as u32), rests) else { return false };
    if !n.deferred.has_room() {
        judge_oldest(n, j);
        return waits_its_turn(n, j, note, path);
    }
    let fid = note.child.as_ref().filter(|_| key.is_some()).and_then(|c| n.group.handle(c));
    n.deferred.keep(true, monotonic_ns(), Waiting { note: note.clone(), key, fid, path: path.map(str::to_owned), unplaced });
    true
}

/// One note: its path from its folder's handle, kept while no folder is
/// renamed, or, for one `kept`, the path it had then, and whether its writer
/// was not known.
fn on_note(n: &mut Notes, j: &mut Judging<'_>, note: notes::Note, kept: Option<(Option<String>, bool)>) {
    let (create, moved) = (note.mask & notes::FAN_CREATE != 0, note.mask & notes::FAN_MOVED_TO != 0);
    if !create && !moved && note.mask & (notes::FAN_MOVED_FROM | notes::FAN_DELETE) == 0 {
        return;
    }
    if moved && note.mask & notes::FAN_ONDIR != 0 {
        n.dirs.clear();
    }
    // A removal of a record of what happened (R-044), told after it, and a
    // rename away from one or over one; a removal is judged by this alone.
    if note.mask & notes::REMOVALS != 0 && n.trace_setting.on() && kept.as_ref().is_none_or(|(_, unplaced)| *unplaced) {
        traced(n, j, &note);
    }
    if kept.as_ref().is_none_or(|(_, unplaced)| *unplaced) {
        packaged_noted(n, j, &note);
    }
    if kept.is_none() {
        renamed_noted(n, j, &note);
    }
    let (deleted, folder) = (note.mask & notes::FAN_DELETE != 0, note.mask & notes::FAN_ONDIR != 0);
    let idle = n.folders.is_idle() && !n.deferred.holds_folders();
    if deleted && (!folder || (idle && j.procs.writer(note.pid as u32) == Writer::NoSession)) {
        return;
    }
    let (Some(dir), Some(name)) = (note.dir.clone(), note.name.clone()) else { return };
    let fresh = kept.is_none();
    let path = match kept {
        Some((path, _)) => {
            j.unread = false;
            path
        }
        None => {
            let Notes { dirs, group, .. } = &mut *n;
            let at = dirs.get(&dir, &mut |f| group.path(f).map(|p| p.to_string_lossy().into_owned()));
            let path = at.map(|at| format!("{}/{}", at.trim_end_matches('/'), String::from_utf8_lossy(&name)));
            if waits_its_turn(n, j, &note, path.as_deref()) {
                return;
            }
            j.unread = n.deferred.holds_folders();
            path
        }
    };
    if folder && whose_folder(n, j, &note, &dir, &name, path.as_deref()) {
        return;
    }
    if deleted {
        return;
    }
    // What scripts read (R-022): a file given one of its names, or renamed
    // from one, by a process outside every session, known by its file
    // wherever it goes.
    if let Some(p) = &path {
        let writer = note.pid as u32;
        if !script_reads::learn_from_note(&n.group, &mut n.secrets, &n.homes, &note, p, || j.procs.writer(writer) == Writer::NoSession) {
            // A folder's look past its budget, said.
            j.log.warning(script_reads::folder_short_line());
        }
    }
    if !create && !moved {
        return;
    }
    let pid = note.pid as u32;
    let Some(path) = path else {
        // The folder's path could not be read: its file system is not one
        // this group marked, or the folder is gone. Said once for a file
        // system; a session's change, or an unknown writer's, is judged as one
        // in a place, failing closed.
        if !n.group.marked(&dir.fsid) && n.unmatched.insert(dir.fsid) {
            j.log.warning(format!("a note named a file system whose identifier matches none marked ({:02x?}), so its paths cannot be read; changes there from a session are held", dir.fsid));
        }
        let tag = match j.procs.writer(pid) {
            Writer::NoSession => return,
            Writer::Session(t) => t,
            Writer::Unknown => strict_tag(UNKNOWN_WRITER),
        };
        let (object, key) = note.child.as_ref().map_or((notes::Object::Gone, None), |c| n.group.object(c));
        let d = policy::Decision { would: Verdict::Deny, rule: Some(policy::persist::RULE), reason: "a change from a session in a folder whose path could not be read" };
        judge(n, j, &note, &dir, &name, "(unknown)", object, key, &tag, Some(d));
        return;
    };
    let npms_library = notes::is_npms_library(note.mask, &path, || {
        let Some(c) = note.child.as_ref() else { return Some(false) };
        let mut found = false;
        let is_agents = |p: &str| policy::persist::agent_package_on_linux(p).is_some();
        let whole = n.group.walk_put(c, &path, PROGRAM_WALK, &policy::persist::holds_agent_program_on_linux, &is_agents, &mut |_| found = true);
        whole.then_some(found)
    });
    let place = npms_library || policy::persist::places_on(policy::Platform::Linux, &path, true);
    // Asked of a place too: what a rule only tells of there, a link in place of
    // npm's library in its usual folder among it, is refused above a program.
    let over_program = !npms_library && {
        let programs = n.known.programs();
        let Notes { group, known, .. } = &mut *n;
        notes::puts_over_a_program(
            note.mask,
            &path,
            &programs,
            || j.procs.writer(pid) == Writer::NoSession,
            || note.child.as_ref().map_or(notes::Object::Gone, |c| group.object(c).0),
            || {
                let Some(c) = note.child.as_ref() else { return Some(false) };
                let mut found = false;
                let descend = |p: &str| programs.any_below(p) || policy::persist::holds_agent_program_on_linux(p);
                let is_program = |p: &str| programs.any_below(p) || policy::persist::marks_agent_install_on_linux(p);
                let whole = group.walk_put(c, &path, PROGRAM_WALK, &descend, &is_program, &mut |e: notes::PutEntry<'_>| {
                    found |= notes::another_program(e.link, known.place_of(e.key, || e.ident.clone()), &e.path);
                });
                whole.then_some(found)
            },
        )
    };
    // After what is refused above a program, which a milder word on the link
    // must not answer first.
    if !folder && !npms_library && !over_program && links_elsewhere(n, j, &note, &dir, &name, &path) {
        return;
    }
    if !place && !over_program {
        disguise_note(n, j, &note, &name, &path);
        elsewhere(n, j, &note, &dir, &name, &path);
        return;
    }
    let (object, key) = note.child.as_ref().map_or((notes::Object::Gone, None), |c| n.group.object(c));
    let tag = match j.procs.writer(pid) {
        Writer::Session(t) => t,
        Writer::NoSession => {
            // The user's service manager making a unit's link while a
            // session runs, or within five seconds of one's process ending,
            // to something not the developer's own: the session's, by
            // `systemctl --user link` or `enable`.
            if object == notes::Object::Link && notes::unit_place(&path) && j.procs.sessions_lately(Duration::from_secs(5)) && service_manager(pid) {
                let target = n.group.link_target(&dir, &name);
                let own = target.as_ref().is_some_and(|t| {
                    let held = n.held.has(t.key);
                    let known = n.known.place_of(t.key, || t.ident.clone());
                    notes::managers_link_is_own(t.uid, t.path.as_deref(), known, held)
                });
                if !own {
                    let tag = strict_tag(SERVICE_MANAGER);
                    judge(n, j, &note, &dir, &name, &path, object, key, &tag, None);
                    return;
                }
            }
            record_entry(j, &note, object, &path);
            // The developer's own: its file known as the place's.
            if let Some(k) = key
                && object != notes::Object::Folder
                && object != notes::Object::Gone
                && !n.held.has(k)
            {
                let ident = note.child.as_ref().map_or(notes::Ident::UNKNOWN, |c| n.group.ident(c));
                n.known.named_outside(k, ident, &path);
            }
            if let Some(c) = note.child.as_ref()
                && notes::brings_programs(note.mask, object, &path, npms_library)
            {
                let complete = {
                    let Notes { group, known, held, .. } = &mut *n;
                    group.walk_put(c, &path, PROGRAM_WALK, &policy::persist::holds_agent_program_on_linux, &policy::persist::marks_agent_install_on_linux, &mut |e: notes::PutEntry<'_>| {
                        if !e.link && !held.has(e.key) {
                            known.place(e.key, e.ident, &e.path);
                        }
                    })
                };
                if !complete {
                    j.log.warning(format!("a folder put where an agent's own program is kept holds more than {PROGRAM_WALK} files, so an agent in it may be refused its login, and a link a session puts over its folders may stay, until guardd-linux starts again"));
                }
            }
            return;
        }
        Writer::Unknown => {
            if j.behind && !folder && fresh {
                if !n.deferred.has_room() {
                    judge_oldest(n, j);
                }
                let fid = note.child.as_ref().and_then(|c| n.group.handle(c));
                n.deferred.keep(false, monotonic_ns(), Waiting { note, key, fid, path: Some(path), unplaced: true });
                return;
            }
            strict_tag(UNKNOWN_WRITER)
        }
    };
    let refused = |reason| policy::Decision { would: Verdict::Deny, rule: Some(policy::persist::RULE), reason };
    let d = if npms_library {
        Some(refused("a folder put where npm keeps a coding agent's own package, from a session"))
    } else {
        over_program.then(|| refused("a link, or a folder with another program in it, put over the folders that hold a coding agent's own program, from a session"))
    };
    judge(n, j, &note, &dir, &name, &path, object, key, &tag, d);
}

/// Record a start-up entry put at `path` from outside every session, for the
/// analyser. Nothing is refused, and no one is told.
fn record_entry(j: &mut Judging<'_>, note: &notes::Note, object: notes::Object, path: &str) {
    let pid = note.pid as u32;
    let Some(event) = notes::entry_put(note.mask, object, path) else { return };
    let Some((token, exe)) = j.procs.put_from_outside(pid, path) else { return };
    *j.seq += 1;
    let target = Target::File { path: path.to_owned(), alias_of: None };
    let asked = Asked { event, pid, token, parent: j.procs.parent_token(pid), exe, target, tag: None, decision: notes::ENTRY, latency_us: 0 };
    j.log.record(decide::record(j.run, *j.seq, j.mode, asked));
}

/// Whose the folder of `note` is from now on, at `path` if that can be read.
/// One a session moved, or a process no one knows, where what was written in it
/// may not be is moved aside whole, or its files held if it cannot be: then
/// true, and nothing more is to be decided of it. One only told of goes on.
fn whose_folder(n: &mut Notes, j: &mut Judging<'_>, note: &notes::Note, dir: &notes::Fid, name: &[u8], path: Option<&str>) -> bool {
    let writer = j.procs.writer(note.pid as u32);
    if writer == Writer::NoSession && n.folders.is_idle() {
        return false;
    }
    let unknown = strict_tag(UNKNOWN_WRITER);
    let tag = match &writer {
        Writer::Session(t) => Some(t),
        Writer::Unknown => Some(&unknown),
        Writer::NoSession => None,
    };
    let own = match &writer {
        Writer::Session(t) => own_for(j.projects, j.procs, &n.folders, true, t),
        _ => policy::persist::Own::default(),
    };
    let judge = |p: &str, folder: bool| policy::persist::decide_put_on(policy::Platform::Linux, p, folder, tag, &policy::Code::UNKNOWN, own.at(policy::Platform::Linux, p, folder));
    let Some(r) = n.folders.note(note.mask, note.child.as_ref(), path, &writer, own.whole(), &judge) else { return false };
    let (Some(tag), Some(path)) = (tag, path) else { return false };
    if is_place_told(&r.decision, path) {
        return false;
    }
    // The first of two exchanged, given this name just before.
    let first = r.child.map(|c| notes::Note { mask: notes::FAN_MOVED_TO | notes::FAN_ONDIR, child: Some(c), ..note.clone() });
    let note = first.as_ref().unwrap_or(note);
    let (object, key) = note.child.as_ref().map_or((notes::Object::Gone, None), |c| n.group.object(c));
    judge_as(n, j, note, dir, name, path, object, key, tag, Some(r.decision), true);
    r.decision.would == Verdict::Deny
}

/// Whether the note is of a symbolic link a session put where it may lead to
/// what the session wrote in a folder it made: judged, and removed.
fn links_elsewhere(n: &mut Notes, j: &mut Judging<'_>, note: &notes::Note, dir: &notes::Fid, name: &[u8], path: &str) -> bool {
    let Writer::Session(tag) = j.procs.writer(note.pid as u32) else { return false };
    if tag.kind.class() != model::OriginClass::Package && !policy::persist::is_agent(&tag) {
        return false;
    }
    let (object, key) = note.child.as_ref().map_or((notes::Object::Gone, None), |c| n.group.object(c));
    if object != notes::Object::Link {
        return false;
    }
    let own = own_for(j.projects, j.procs, &n.folders, true, &tag);
    let to = n.group.leads(dir, name);
    let Some(d) = n.folders.link(path, to.as_deref(), &tag, own.whole()) else { return false };
    if is_place_told(&d, path) {
        return false;
    }
    judge(n, j, note, dir, name, path, object, key, &tag, Some(d));
    true
}

/// The uses of volumes the reader found, at most [`JUDGED_PER_DRAIN`] in a
/// drain, each told once for each session, volume and act, unless the volume
/// holds the session's project. A use of a file system that is no volume
/// marked costs the worker the look at the snapshot and no more; one of a
/// volume costs a read of the process's start and the lineage lookup. The
/// writer is lineage's, as R-013's is, so one that has ended since is its
/// session's still; one in no session, or that lineage knows nothing of, or a
/// process given the number since, is not told of. No call is made to a
/// volume: where a project lies is read from the mount table the follower
/// gave.
fn drain_volumes(n: &mut Notes, j: &mut Judging<'_>) {
    for c in n.volumes.take(crate::volumes::JUDGED_PER_DRAIN) {
        on_volume(n, j, &c);
    }
}

fn on_volume(n: &mut Notes, j: &mut Judging<'_>, c: &crate::volumes::Candidate) {
    let pid = c.pid;
    let snap = n.volumes.snapshot.get();
    let setting = n.volumes.setting;
    let mut cx = (&mut *j.projects, &mut *j.procs);
    let uses = crate::volumes::judged(
        &snap,
        &mut n.volumes.told,
        setting,
        Some(c.fsid),
        c.mask,
        &mut cx,
        &mut |(_, procs)| if crate::volumes::same_process(c.start, crate::procfs::start_of(pid)) { procs.writer(pid) } else { Writer::Unknown },
        &mut |(projects, procs), tag, vol| project_for(projects, procs, tag).is_some_and(|p| crate::volumes::holds_project(&snap.mounts, vol, &p)),
    );
    for u in uses {
        let (tok, _) = j.procs.tag(pid);
        let exe = opener::program(std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(PathBuf::into_os_string));
        let (full, plain) = crate::outside::tell::volume_lines(u.act, u.class, &u.point, pid, &exe, &u.tag);
        j.log.session_line(full, plain);
        *j.seq += 1;
        let asked = Asked {
            event: EventKind::AuthOpen,
            pid,
            token: tok,
            parent: j.procs.parent_token(pid),
            exe,
            target: Target::File { path: u.point.clone(), alias_of: None },
            tag: Some(u.tag),
            decision: u.decision,
            latency_us: 0,
        };
        let mut r = decide::record(j.run, *j.seq, j.mode, asked);
        r.args = vec![u.act.word().to_owned(), u.class.words().to_owned()];
        j.log.record(r);
    }
}

/// R-044 on a note: a removal of a record of what happened, or its rename
/// away or over, by a process in a session, is told after it was made and
/// never undone; by none, nothing is recorded; by a writer lineage cannot
/// place, it is counted and not told. The folder's path is the one kept for
/// R-013, read from its handle once.
fn traced(n: &mut Notes, j: &mut Judging<'_>, note: &notes::Note) {
    let dir = note.dir.as_ref().and_then(|dir| {
        let Notes { dirs, group, .. } = &mut *n;
        dirs.get(dir, &mut |f| group.path(f).map(|p| p.to_string_lossy().into_owned()))
    });
    let pid = note.pid as u32;
    let ssh = || note.name.as_deref().is_some_and(|name| crate::traces::hosts_kept_by_ssh(note.mask, name, pid));
    let writer = || if ssh() { crate::procs::Writer::NoSession } else { j.procs.writer(pid) };
    let noted = lock(&n.traces).removal(n.trace_setting, note.mask, dir.as_deref(), note.name.as_deref(), writer, Instant::now());
    if let crate::traces::Noted::Told { decision, tag, path, record, said } = noted {
        if let Some(line) = said {
            j.log.info(line);
        }
        if record {
            told_removal(n, j, note, tag, path, decision);
        }
    }
}

/// R-013 on a note of a file that installing a package or a browser changes
/// too, made, removed or renamed: told once for each session and kind, never undone.
fn packaged_noted(n: &mut Notes, j: &mut Judging<'_>, note: &notes::Note) {
    let (Some(dir), Some(name)) = (&note.dir, &note.name) else { return };
    let at = {
        let Notes { dirs, group, .. } = &mut *n;
        dirs.get(dir, &mut |f| group.path(f).map(|p| p.to_string_lossy().into_owned()))
    };
    let Some(at) = at else { return };
    let path = format!("{}/{}", at.trim_end_matches('/'), String::from_utf8_lossy(name));
    let pid = note.pid as u32;
    let stands = j.procs.standing(pid);
    let told = decide::packaged_note(&mut lock(&n.packaged), note.mask, &path, || j.procs.writer(pid), stands, |tag| is_its_own(j.projects, Some(&*n), tag, &path));
    if let Some((decision, tag)) = told {
        told_removal(n, j, note, tag, path, decision);
    }
}

/// R-014 on the notes of a rename that gives a file one more ending: a session
/// that gives many the same one is told of once (`renames.rs`), by its line, its
/// record and its block. Where the process that made the rename has ended, as
/// `mv` has, they are under the session's first process ([`feed::maker`]).
fn renamed_noted(n: &mut Notes, j: &mut Judging<'_>, note: &notes::Note) {
    use crate::procfs::Reader;
    let Some(old) = n.renames.old_name(note) else { return };
    let (Some(dir), Some(name)) = (&note.dir, note.name.as_deref().and_then(|name| std::str::from_utf8(name).ok())) else { return };
    let pid = note.pid as u32;
    let Writer::Session(tag) = j.procs.writer(pid) else { return };
    let Notes { dirs, group, renames, .. } = &mut *n;
    let Some(at) = dirs.get(dir, &mut |f| group.path(f).map(|p| p.to_string_lossy().into_owned())) else { return };
    let at = at.trim_end_matches('/');
    let (from, to) = (format!("{at}/{old}"), format!("{at}/{name}"));
    let Some(given) = renames.renamed(j.projects, &tag, &from, &to, || note.child.as_ref().and_then(|c| group.born(c))) else { return };
    let decision = policy::bulk::ONE_ENDING;
    let (pid, exe, users) = feed::maker(j.procs, &opener::ProcFs, pid, Proc.alive(pid).map(|a| a.start), tag.root_token);
    let token = j.procs.tag(pid).0;
    *j.seq += 1;
    let (session, said) = (crate::telling::visible(tag.session.as_bytes()), crate::telling::visible(given.detail().as_bytes()));
    j.log.session_line(
        format!("told under {}: {}, {said}, by pid {pid} in a session started by {} ({session})", policy::bulk::RULE, decision.reason, tag.kind.describe()),
        format!("told under {}: {}", policy::bulk::RULE, decision.reason),
    );
    let asked = Asked {
        event: EventKind::AuthRename,
        pid,
        token,
        parent: j.procs.parent_token(pid),
        exe,
        target: Target::Move { source: from, destination: to, folder: false, source_alias_of: None, destination_alias_of: None, counted_destination: false },
        tag: Some(tag),
        decision,
        latency_us: 0,
    };
    let mut r = decide::record(j.run, *j.seq, j.mode, asked);
    r.args = vec![given.detail()];
    if let Some(b) = feed::block_shaped(&r, users, None, now_ms(), false) {
        lock(&n.shared.feed).offer(b);
    }
    j.log.record(r);
}

/// A removal, or another change known once it is made, told: its line in the
/// journal, its record in the decision log, and its block for `guard log` and
/// the notifier. Where the process that made it has ended, as `rm` has, they are
/// under the session's first process ([`feed::maker`]).
fn told_removal(n: &mut Notes, j: &mut Judging<'_>, note: &notes::Note, tag: AgentTag, path: String, decision: policy::Decision) {
    use crate::procfs::Reader;
    let pid = note.pid as u32;
    let (pid, exe, users) = feed::maker(j.procs, &opener::ProcFs, pid, Proc.alive(pid).map(|a| a.start), tag.root_token);
    *j.seq += 1;
    let (tok, _) = j.procs.tag(pid);
    let event = match note.mask {
        m if m & notes::FAN_DELETE != 0 => EventKind::AuthUnlink,
        m if m & notes::FAN_CREATE != 0 => EventKind::AuthCreate,
        _ => EventKind::AuthRename,
    };
    let asked = Asked {
        event,
        pid,
        token: tok,
        parent: j.procs.parent_token(pid),
        exe: exe.clone(),
        target: Target::File { path: path.clone(), alias_of: None },
        tag: Some(tag.clone()),
        decision,
        latency_us: 0,
    };
    let mut r = decide::record(j.run, *j.seq, j.mode, asked);
    r.tripwire = crate::tripwire::worker::charge(
        j.procs,
        &crate::tripwire::Charge { tag: &tag, rule: decision.rule.unwrap_or(policy::traces::RULE), program: &exe, target: path.as_bytes(), pid, refused: false, place: None, canary: false, own_block: true, dyld_env: false, root_actor: false, root_live: false, root_cli: false },
    );
    let (full, plain) = crate::traces::removal_lines(&decision, note.mask, pid, &exe, &path, &tag);
    j.log.session_line(full, plain);
    if let Some(b) = feed::block_shaped(&r, users, None, now_ms(), false) {
        lock(&n.shared.feed).offer(b);
    }
    j.log.record(r);
}

/// R-045 for a note of a name no place holds: a folder, a link or a special
/// file a session made, or any name it moved into place, that tells, let
/// through and recorded and told as an open's is. A writer lineage does not
/// know is counted, never told. A name that is not UTF-8 is not judged, as at
/// an open.
fn disguise_note(n: &Notes, j: &mut Judging<'_>, note: &notes::Note, name: &[u8], path: &str) {
    if std::str::from_utf8(name).is_err() {
        return;
    }
    let pid = note.pid as u32;
    let moved = note.mask & notes::FAN_MOVED_TO != 0;
    let (x, event) = match crate::disguise::note(path.as_bytes(), moved, || j.procs.writer(pid), || note.child.as_ref().map_or(notes::Object::Gone, |c| n.group.object(c).0)) {
        decide::NoteTell::Told(x, event) => (x, event),
        decide::NoteTell::No | decide::NoteTell::Unknown => return,
    };
    if x.last {
        j.log.info(crate::disguise::capped_line(&x.tag.session));
    }
    *j.seq += 1;
    let (tok, _) = j.procs.tag(pid);
    let exe = opener::program(std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(PathBuf::into_os_string));
    let line = decide::told(&x.decision, j.mode, pid, &exe, path, &x.tag).zip(decide::told_plain(&x.decision, j.mode));
    let asked = Asked {
        event,
        pid,
        token: tok,
        parent: j.procs.parent_token(pid),
        exe,
        target: Target::File { path: path.to_owned(), alias_of: None },
        tag: Some(x.tag),
        decision: x.decision,
        latency_us: 0,
    };
    if let Some((full, plain)) = line {
        j.log.session_line(full, plain);
    }
    j.log.record(decide::record(j.run, *j.seq, j.mode, asked));
}

/// A note whose path is no place: a held file the developer renames, outside
/// every session, to a name that is no place is let go, keeping its data; and a
/// second name a session makes for a place's file is removed, while the notes
/// keep up (a write through it is refused by its inode in any case). A file a
/// session creates is recorded at log level `all` first, whatever else is left
/// undone (`record_create`).
fn elsewhere(n: &mut Notes, j: &mut Judging<'_>, note: &notes::Note, dir: &notes::Fid, name: &[u8], path: &str) {
    let pid = note.pid as u32;
    if note.mask & notes::FAN_MOVED_TO != 0
        && !n.held.is_empty()
        && let Some(c) = &note.child
        && let (_, Some(k)) = n.group.object(c)
        && n.held.has(k)
        && j.procs.writer(pid) == Writer::NoSession
        && let Some(h) = n.held.release_key(k)
    {
        j.log.planting(&logging::Planting::LetGo { pid, from: &h.path, to: path });
        return;
    }
    if note.mask & notes::FAN_CREATE != 0 && note.mask & notes::FAN_ONDIR == 0 {
        record_create(n, j, pid, path);
    }
    if note.mask & notes::FAN_CREATE == 0 || j.behind || n.left || n.known.len() == 0 {
        return;
    }
    let tag = match j.procs.writer(pid) {
        Writer::NoSession => return,
        Writer::Session(t) => t,
        Writer::Unknown => strict_tag(UNKNOWN_WRITER),
    };
    let (object, key) = note.child.as_ref().map_or((notes::Object::Gone, None), |c| n.group.object(c));
    if object == notes::Object::LinkedFile
        && let Some(k) = key
        && n.known.place_of(k, || note.child.as_ref().map_or(notes::Ident::UNKNOWN, |c| n.group.ident(c))).is_some()
    {
        judge(n, j, note, dir, name, path, object, key, &tag, None);
    }
}

/// Judge a session's change at `path` and act on it (`notes::act`), then
/// record it as told. `d`, if given, is the decision, else R-013's.
#[allow(clippy::too_many_arguments)]
fn judge(
    n: &mut Notes,
    j: &mut Judging<'_>,
    note: &notes::Note,
    dir: &notes::Fid,
    name: &[u8],
    path: &str,
    object: notes::Object,
    key: Option<(u64, u64)>,
    tag: &AgentTag,
    d: Option<policy::Decision>,
) {
    judge_as(n, j, note, dir, name, path, object, key, tag, d, false);
}

/// [`judge`], with `aside` for a folder to be moved aside whole.
#[allow(clippy::too_many_arguments)]
fn judge_as(
    n: &mut Notes,
    j: &mut Judging<'_>,
    note: &notes::Note,
    dir: &notes::Fid,
    name: &[u8],
    path: &str,
    object: notes::Object,
    key: Option<(u64, u64)>,
    tag: &AgentTag,
    d: Option<policy::Decision>,
    aside: bool,
) {
    let pid = note.pid as u32;
    let stands_in = tag.session == UNKNOWN_WRITER || tag.session == SERVICE_MANAGER;
    let folder = note.mask & notes::FAN_ONDIR != 0 || matches!(object, notes::Object::Folder | notes::Object::Link);
    let own = if stands_in { policy::persist::Own::default() } else { own_for(j.projects, j.procs, &n.folders, true, tag) };
    // The writer's own process may own the place, if it still runs.
    let (tok, live) = j.procs.tag(pid);
    let code = if !stands_in && live.as_ref() == Some(tag) { owner_code(j.procs, Some(&*n), pid, tok, tag) } else { policy::Code::UNKNOWN };
    let lookalike = n.lookalike;
    let d = d.unwrap_or_else(|| {
        let put = policy::persist::decide_put_on(policy::Platform::Linux, path, folder, Some(tag), &code, own.at(policy::Platform::Linux, path, folder));
        // An empty folder made in place is let through as it is.
        let made = object == notes::Object::Folder && note.mask & notes::FAN_CREATE != 0;
        let look = |put| policy::lookalike::over(put, policy::lookalike::decide_with(lookalike, policy::Platform::Linux, path, folder, Some(tag)));
        if made {
            return look(put);
        }
        let settled = n.folders.settle(path, folder, tag, own.whole(), put, !n.left && !j.unread);
        let d = look(settled.decision);
        n.folders.tell(tag, &settled, d);
        d
    });
    // The changed file's identity, read only for a key known: a file given
    // a removed place's inode number is not that place's own put back.
    let child_ident = std::cell::OnceCell::new();
    let ident = || child_ident.get_or_init(|| note.child.as_ref().map_or(notes::Ident::UNKNOWN, |c| n.group.ident(c))).clone();
    let seen = key.map_or_else(notes::Seen::default, |k| {
        let held = n.held.has(k);
        let (known, own) = n.known.place_of(k, ident).filter(|_| !held).map_or((false, false), |p| (true, p.owns(path)));
        notes::Seen { opened: n.known.was_opened(k, ident), known, own }
    });
    if seen.own && matches!(object, notes::Object::File | notes::Object::LinkedFile) && key.and_then(|k| n.known.place_of(k, ident)).is_some_and(|p| policy::persist::same_agent_program_on_linux(&p.path, path)) {
        return;
    }
    let session = &tag.session;
    let rule = d.rule.unwrap_or(policy::persist::RULE);
    let told = match notes::act(note.mask, object, d, seen) {
        Act::Nothing => {
            // Let through, as its own agent's: its file known as the place's.
            if let Some(k) = key
                && matches!(object, notes::Object::File | notes::Object::Empty | notes::Object::LinkedFile)
                && d.would != Verdict::Deny
            {
                n.known.place(k, ident(), path);
            }
            return;
        }
        Act::Tell(t) => {
            if let Some(k) = key
                && matches!(object, notes::Object::File | notes::Object::Empty | notes::Object::LinkedFile)
            {
                // The place's own put back, or an agent's temporary copy given
                // its name: known by that name from now.
                if d.would == Verdict::Deny { n.known.named_outside(k, ident(), path) } else { n.known.place(k, ident(), path) }
            }
            t
        }
        Act::Unlink(t) => {
            // What the link names, read before the link goes, is held a
            // short while, unless it is a place's own or root's, so that an
            // open already made through the link is refused. So is a file a
            // session made in a place, empty, or a FIFO, socket or device: the
            // open that made it may be decided only after its removal, when its
            // name is no longer the place's. Each is held by its handle, so a
            // file given its inode's number later is not.
            let why = match t.reason {
                notes::UNLINKED => Some(notes::BRIEF_LINKED),
                notes::EMPTY_REMOVED | notes::SPECIAL_REMOVED => Some(notes::BRIEF_REMOVED),
                _ => None,
            };
            let target = match object {
                notes::Object::Link => n.group.link_target(dir, name).map(|t| (t.key, t.uid, t.fid, t.ident)),
                _ => key.map(|k| {
                    let c = note.child.as_ref();
                    (k, u32::MAX, c.and_then(|c| n.group.handle(c)), c.map_or(notes::Ident::UNKNOWN, |c| n.group.ident(c)))
                }),
            };
            match key.map(|k| n.group.unlink(dir, name, k)) {
                Some(Ok(())) => j.log.planting(&logging::Planting::Removed { session, pid, path, rule, reason: t.reason }),
                Some(Err(e)) => j.log.planting(&logging::Planting::NotRemoved { session, pid, path, error: &e.to_string() }),
                None => {}
            }
            if let Some(why) = why
                && let Some((k, uid, Some(fid), ident)) = target
                && uid != 0
                && n.known.place_of(k, || ident).is_none()
            {
                n.held.hold_briefly(k, fid, why, path, Instant::now());
            }
            t
        }
        Act::Hold(t) => {
            if aside && tree_aside(n, j.log, tag, pid, dir, name, path, key, own.whole()) {
                policy::Decision { reason: notes::TREE_ASIDE, ..t }
            } else if hold_put(n, j.log, tag, pid, note, dir, name, path, object, key, rule) {
                policy::Decision { reason: notes::MOVED_ASIDE, ..t }
            } else {
                t
            }
        }
    };
    let told = notes::under_rule(told, d);
    *j.seq += 1;
    // A notification, made after the change: its writer may have ended, so
    // its program may not be read (`opener::program`).
    let exe = opener::program(std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(PathBuf::into_os_string));
    let event = if note.mask & notes::FAN_MOVED_TO != 0 { EventKind::AuthRename } else { EventKind::AuthLink };
    let asked = Asked {
        event,
        pid,
        token: tok,
        parent: j.procs.parent_token(pid),
        exe,
        target: Target::File { path: path.to_owned(), alias_of: None },
        tag: Some(tag.clone()),
        decision: told,
        latency_us: 0,
    };
    let mut r = decide::record(j.run, *j.seq, j.mode, asked);
    // A put the rule refused, undone after the fact, counted by the
    // probing tripwire as any refusal; a stand-in for a writer no session
    // can be named for is none.
    if !stands_in && let Some(rule) = r.rule.clone() {
        let exe = r.actor.path.clone();
        r.tripwire = crate::tripwire::worker::charge(
            j.procs,
            &crate::tripwire::Charge { tag, rule: &rule, program: &exe, target: path.as_bytes(), pid, refused: d.would == Verdict::Deny, place: None, canary: false, own_block: true, dyld_env: false, root_actor: false, root_live: false, root_cli: false },
        );
    }
    // To the decision log where one is kept, else to the journal.
    j.log.record(r);
}

/// Move aside the folder a session put at `path`, with files in it that it
/// may not write there. False if it could not be moved.
#[allow(clippy::too_many_arguments)]
fn tree_aside(n: &mut Notes, log: &Log, tag: &AgentTag, pid: u32, dir: &notes::Fid, name: &[u8], path: &str, key: Option<(u64, u64)>, project: Option<&str>) -> bool {
    let Some(k) = key else { return false };
    let session = &tag.session;
    match n.group.move_aside(dir, name, k) {
        Ok(to) => {
            let to = String::from_utf8_lossy(&to);
            let parent = path.rsplit_once('/').map_or("", |(p, _)| p);
            n.folders.moved_aside(tag, path, &format!("{parent}/{to}"), project);
            n.dirs.clear();
            log.planting(&logging::Planting::TreeMovedAside { session, pid, path, to: &to, rule: policy::persist::RULE });
            true
        }
        Err(e) => {
            log.planting(&logging::Planting::TreeNotMoved { session, path, error: &e.to_string() });
            false
        }
    }
}

/// Hold what a session put in place, as `notes::act` asks: a file by its
/// handle; a folder by each file in it that is a place by its path and not
/// a place's own, and each such symbolic link in it removed, the whole of it
/// walked by what holds places. Past the session's share of the holds, a file
/// is moved aside in its folder; and a folder too large to walk is moved aside
/// whole. True if what was put is moved aside.
#[allow(clippy::too_many_arguments)]
fn hold_put(n: &mut Notes, log: &Log, tag: &AgentTag, pid: u32, note: &notes::Note, dir: &notes::Fid, name: &[u8], path: &str, object: notes::Object, key: Option<(u64, u64)>, rule: &'static str) -> bool {
    let session = &tag.session;
    let was_over = n.held.over.contains(session) || n.held.full;
    let mut moved = false;
    match (object, &note.child, key) {
        (notes::Object::Folder, Some(c), Some(k)) => {
            let (mut held, mut removed, mut aside) = (0usize, 0usize, 0usize);
            // A link above a known program's place puts another there.
            let programs = n.known.programs();
            let is_place = |p: &str| policy::persist::planted_on(policy::Platform::Linux, p).is_some() || programs.any_below(p);
            let descend = |p: &str| policy::persist::hold_descends_on(policy::Platform::Linux, p) || programs.any_below(p);
            let complete = {
                let Notes { group, held: h, known, .. } = &mut *n;
                group.walk_put(c, path, WALK, &descend, &is_place, &mut |e: notes::PutEntry<'_>| {
                    if known.place_of(e.key, || e.ident.clone()).is_some_and(|p| p.owns(&e.path)) && !h.has(e.key) {
                        return;
                    }
                    if e.link {
                        removed += usize::from(NotifyGroup::unlink_in(e.dir, e.name, e.key).is_ok());
                        return;
                    }
                    let Some(fid) = e.fid else { return };
                    if h.hold(e.key, HeldFile::new(fid, &e.path, session)) {
                        known.forget(e.key);
                        held += 1;
                    } else {
                        aside += usize::from(notes::move_aside_in(e.dir, e.name.as_bytes(), e.key).is_ok());
                    }
                })
            };
            if complete {
                log.planting(&logging::Planting::FolderHeld { session, pid, path, held, removed, aside, rule });
            } else {
                match n.group.move_aside(dir, name, k) {
                    Ok(to) => {
                        moved = true;
                        let to = String::from_utf8_lossy(&to);
                        log.planting(&logging::Planting::FolderMovedAside { session, pid, path, to: &to, limit: WALK, held, rule });
                    }
                    Err(e) => log.planting(&logging::Planting::FolderNotMoved { session, path, error: &e.to_string(), limit: WALK, held }),
                }
            }
        }
        (_, Some(c), Some(k)) => {
            if n.held.hold(k, HeldFile::new(c.clone(), path, session)) {
                n.known.forget(k);
                log.planting(&logging::Planting::PutHeld { session, pid, path, rule });
            } else {
                match n.group.move_aside(dir, name, k) {
                    Ok(to) => {
                        moved = true;
                        let to = String::from_utf8_lossy(&to);
                        log.planting(&logging::Planting::PastHoldsMoved { session, pid, path, to: &to, rule });
                    }
                    Err(e) => log.planting(&logging::Planting::PastHoldsNotMoved { session, path, error: &e.to_string() }),
                }
            }
        }
        _ => {}
    }
    if !was_over && (n.held.over.contains(session) || n.held.full) {
        log.warning(format!(
            "session {session} has the {} holds a session may have, or all {} are taken: what it puts in place from now is moved aside ({rule})",
            notes::PER_SESSION,
            notes::HOLD
        ));
    }
    moved
}

/// Whether the process `pid` is a user's service manager: `systemd --user`,
/// by its program, root's, running as someone other than root.
fn service_manager(pid: u32) -> bool {
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok();
    let systemd = exe.as_deref().is_some_and(|p| p == Path::new("/usr/lib/systemd/systemd") || p == Path::new("/lib/systemd/systemd"));
    systemd && std::fs::read(format!("/proc/{pid}/status")).ok().and_then(|st| crate::procfs::parse_status_uid(&st)).is_some_and(|uid| uid != 0)
}

/// Note the session's project, the folder its root runs in, as the macOS
/// daemon notes the folder a session's root started in
/// (`policy::persist::project_of`): read from `/proc`, which is never
/// marked, just after lineage saw the root start, through a running thread
/// where its first has ended. A home folder or above is no project, and an
/// agent started there is told of and not refused (`wide.rs`); one whose folder cannot be read at all,
/// as a root that ran and ended before it was read, is noted as having
/// none, so that each of its changes counts (R-014). It started at `at` on the connector's clock,
/// and may have made files since.
fn note_project(projects: &mut Projects, root: u32, tag: &AgentTag, at: u64) {
    let started = crate::outside::bulk::started_at(at, monotonic_ns(), SystemTime::now());
    match cwd_of(root) {
        Some(cwd) => projects.note_on(policy::Platform::Linux, &tag.session, &cwd, started),
        None => projects.note_without_project(&tag.session, started),
    }
}

/// The session's project, if known: noted at its start, or, for a session
/// already running when this daemon started or one started in a home folder,
/// which may have moved to a project since, read now while its root still runs
/// as the image that started it.
fn project_for(projects: &mut Projects, procs: &mut Procs<Proc>, tag: &AgentTag) -> Option<String> {
    use policy::persist::Project;
    let unknown = projects.lookup(&tag.session) == Project::Unknown;
    if unknown || matches!(projects.lookup(&tag.session), Project::Wide { .. }) {
        let root = tag.root_token.key.pid;
        if procs.tag(root).0 == tag.root_token {
            match cwd_of(root) {
                Some(cwd) => projects.found_on(policy::Platform::Linux, &tag.session, &cwd, SystemTime::now()),
                None if unknown => projects.note_without_project(&tag.session, SystemTime::now()),
                None => {}
            }
        }
    }
    projects.of(&tag.session).map(str::to_owned)
}

/// The folder the process `root` runs in, from `/proc`
/// (`outside::bulk::root_cwd`).
fn cwd_of(root: u32) -> Option<String> {
    let read_link = |p: &str| std::fs::read_link(p).ok();
    let threads = |p: &str| std::fs::read_dir(p).map(|es| es.flatten().filter_map(|e| e.file_name().into_string().ok()).collect()).unwrap_or_default();
    crate::outside::bulk::root_cwd(root, &read_link, &threads)
}

/// What is the session's own, the top of its repository with its project.
/// `all_read` says whose the folders are is known.
fn own_for(projects: &mut Projects, procs: &mut Procs<Proc>, folders: &crate::folders::Folders, all_read: bool, tag: &AgentTag) -> policy::persist::Own {
    let _ = project_for(projects, procs, tag);
    folders.own(projects.own(&tag.session), all_read)
}

/// [`decide::is_ground`], by the folders the notes have told of.
fn is_ground(projects: &Projects, notes: Option<&Notes>, tag: &AgentTag, path: &str) -> bool {
    let known = |own: policy::persist::Own| match notes {
        Some(n) => n.folders.own(own, n.all_read()),
        None => policy::persist::Own { top: None, ..own },
    };
    decide::is_ground(projects, known, tag, path)
}

/// [`is_ground`], or an application in `/opt` whose folder the session made.
fn is_its_own(projects: &Projects, notes: Option<&Notes>, tag: &AgentTag, path: &str) -> bool {
    is_ground(projects, notes, tag, path) || notes.zip(decide::opt_folder(path)).is_some_and(|(n, app)| n.folders.made_by(tag, app))
}

/// Note the top folder of the repository an agent's session starts in, by
/// lstat alone, below a folder that is on no share.
fn note_top(projects: &mut Projects, n: &Notes, tag: &AgentTag) {
    use crate::shares::{Fs as _, Kind, RealFs, Table};
    let Some(start) = projects.of(&tag.session).filter(|_| policy::persist::is_agent(tag)).map(str::to_owned) else { return };
    let table = Table::read();
    if !matches!(crate::shares::place(&table, &RealFs, &start), crate::shares::Placed::Local { real, dir: true } if real == start) {
        return;
    }
    let look = |p: &str| if table.on_share(p) { Some(false) } else { RealFs.kind(p).ok().map(|k| matches!(k, Kind::Dir)) };
    if let Some(top) = policy::persist::repository_top(policy::Platform::Linux, &start, &look).filter(|top| !n.folders.is_seeded(top)) {
        projects.note_top(&tag.session, top);
    }
}

/// R-014 for a session's open, judged before it is answered
/// (`outside/bulk.rs`): the cheap tests first, its outermost session's
/// project known and the path in a home's area or any folder moved; the
/// file from before the session, by one `statx` of the open file; then the
/// opener's own call, `access` where the open path read it already, so that
/// an open for reading goes no further and reads it no more than once; then the
/// policy's walk of its folders by the path's own bytes, at most the programs'
/// 32 folders, a folder a session moved counting wherever it is and whatever it
/// is named, inside the session's project only where its mark reaches, a build
/// folder by the builds map's judgement alone, of the folder's generation, one
/// not judged yet counted and handed to the judge, so no folder is listed here;
/// then counted, in the slot the programs count in where Guard's BPF maps are
/// there and the session's cgroup is, else in the daemon's own count, as for a
/// CI step's commands, which no cgroup holds. One by an agent started in a home
/// folder is handed to a thread that counts and tells, and refuses nothing
/// (`wide.rs`). Gives the refusal where the count is past the limit or cooling
/// down; and, in the daemon's own count, the telling of a slow change of many
/// files, where no other rule tells of this open (`untold`).
#[allow(clippy::too_many_arguments)]
fn bulk_open(
    t: &AgentTag,
    name: Option<&[u8]>,
    fd: i32,
    access: impl Fn() -> opener::Access,
    membership: &Membership,
    projects: &Projects,
    top_known: bool,
    procs: &Procs<Proc>,
    (alone, slow): &mut (policy::bulk::Counter, policy::bulk::Slow),
    untold: bool,
    log: &Log,
) -> Option<policy::Decision> {
    use crate::outside::bulk::CountIn;
    let name = name?;
    let outer = policy::bulk::excluded_session(t);
    let kind = t.outer.as_ref().map_or(t.kind, |o| o.kind);
    let mut project = if top_known { projects.counted_as(outer, kind) } else { projects.counted_by_start(outer, kind) };
    let mut inside = false;
    if let policy::persist::Project::Wide { started } = project {
        let path = String::from_utf8_lossy(name);
        if let Some(w) = membership.wide.as_ref().filter(|_| untold)
            && crate::wide::may_count(&path, || crate::outside::bulk::born(fd), started)
            && access().writes()
            && let Some(full) = w.changed(crate::wide::Change { tag: t.clone(), path: path.into_owned(), started })
        {
            log.warning(full);
        }
        // An install or build script inside its session is held to the limit
        // as one started in a home by itself is.
        inside = t.outer.is_some() && t.kind.profile().wide_refused;
        if !inside {
            return None;
        }
        project = policy::persist::Project::None { started };
    }
    if project == policy::persist::Project::Unknown {
        return None;
    }
    // A path in no home's area counts only below a folder a session moved,
    // and with none moved it does not.
    let any_moved = membership.bulk.as_ref().is_some_and(|b| b.borrow().maps.any_moved());
    if !any_moved && !policy::bulk::in_area_on(policy::Platform::Linux, &String::from_utf8_lossy(name)) {
        return None;
    }
    let born = crate::outside::bulk::born(fd);
    if born.is_some_and(|b| match project {
        policy::persist::Project::Known { started, .. } | policy::persist::Project::Evicted { started } | policy::persist::Project::None { started } => !policy::bulk::predates(b, started),
        policy::persist::Project::Wide { .. } | policy::persist::Project::Unknown => true,
    }) {
        return None;
    }
    if !access().writes() {
        return None;
    }
    let cgroup = membership.hierarchy.as_ref().and_then(|h| procs.session_cgroup(outer).and_then(|p| h.id_of(&p)));
    let made = cgroup.and_then(|id| membership.bulk.as_ref().and_then(|b| b.borrow().made_at(id))).unwrap_or(0);
    let moved = |dir: &[u8]| {
        if !any_moved {
            return None;
        }
        let (by, at) = membership.bulk.as_ref()?.borrow().maps.moved_mark(dir)?;
        Some(cgroup.is_none_or(|id| crate::outside::bulk::mark_applies(by, at, id, made)))
    };
    let judged = |build: &[u8]| match membership.bulk.as_ref().and_then(|b| b.borrow().maps.build_judged(build)) {
        Some(marker) => marker,
        None => {
            if let Some(j) = &membership.judges {
                let _ = j.try_send(crate::outside::run::Judge::Path(build.to_vec()));
            }
            false
        }
    };
    if !crate::outside::bulk::open_counts(name, project, born, &moved, &judged) {
        return None;
    }
    let count = match (crate::outside::bulk::count_in(membership.bulk.is_some() && !inside, cgroup), &membership.bulk) {
        (CountIn::Slot(id), Some(b)) => {
            let now = monotonic_ns();
            let count = b.borrow().count(id, now);
            if count == Ok(policy::bulk::Count::Under) {
                b.borrow_mut().opened(id, name, now);
            }
            count
        }
        _ => {
            let now = Instant::now();
            let count = alone.count(outer, now);
            if count == policy::bulk::Count::Under && untold && !inside && slow.changed(outer, &String::from_utf8_lossy(name), 1, now) {
                return Some(policy::bulk::SLOWLY);
            }
            Ok(count)
        }
    };
    let d = crate::outside::bulk::decision(count);
    (d.would == Verdict::Deny).then_some(d)
}

/// What R-014's keeper is to know of the outermost session whose cgroup is
/// at `path`, once lineage names it: its project, noted at its start or read
/// now, by the identity the kernel holds for it; none for one not named
/// yet, or whose repository may be one a session began, for which, asked for
/// the `last` time, it is the folder it started in; and not counted for one
/// whose project is not known, nor for an agent started in a home folder,
/// which the programs would refuse.
fn bulk_settled(path: &str, last: bool, procs: &mut Procs<Proc>, projects: &mut Projects, notes: Option<&Notes>, table: &mut Option<crate::outside::ident::Table>) -> Option<Option<crate::outside::bulk::Settled>> {
    use crate::outside::bulk::Settled;
    use policy::persist::Project;
    let tag = procs.cgroup_session(path)?;
    let _ = project_for(projects, procs, &tag);
    let top_known = notes.is_none_or(|n| n.folders.knows_top(projects, &tag.session, n.all_read()));
    if !top_known && !last {
        return None;
    }
    let ns = |t: SystemTime| t.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    let project = if top_known { projects.counted_as(&tag.session, tag.kind) } else { projects.counted_by_start(&tag.session, tag.kind) };
    Some(match project {
        Project::Known { project, started } => {
            let id = table.get_or_insert_with(crate::outside::ident::Table::read).of_path(project.as_bytes(), true).map(|f| (f.id.dev, f.id.ino));
            Some(Settled { start_ns: ns(started), every: id.is_none(), project: id })
        }
        Project::Evicted { started } | Project::None { started } => Some(Settled { start_ns: ns(started), every: true, project: None }),
        Project::Wide { .. } | Project::Unknown => None,
    })
}

/// The opener's code as R-013 and R-011 judge an agent's own files on
/// Linux, where no program carries a signature ([`ownership`]).
fn owner_code(procs: &Procs<Proc>, notes: Option<&Notes>, pid: u32, tok: model::ProcessToken, tag: &AgentTag) -> policy::Code<'static> {
    policy::Code { agent_own: ownership(procs, notes, pid, tok, tag).is_ok(), ..policy::Code::UNKNOWN }
}

/// What the notes know of the file the process `pid` runs from
/// (`decide::why_not_kept`). With no notes, as with inode marks, Guard sees
/// no file change.
fn program_file(notes: Option<&Notes>, pid: u32) -> decide::ProgramFile<'_> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let opened = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_CLOEXEC).open(format!("/proc/{pid}/exe")).ok();
    let (Some(n), Some((file, meta))) = (notes, opened.and_then(|f| f.metadata().ok().map(|m| (f, m)))) else {
        return decide::ProgramFile { known: None, held: false, watched: notes.is_some() };
    };
    let (key, handle) = ((meta.dev(), meta.ino()), notes::handle_of(file.as_raw_fd()));
    notes::program_file(&n.known, &n.held, key, handle, |fsid| n.group.marked(fsid))
}

/// Whether the opener stands as its agent's own process: its session's
/// root's image, one lineage marks its own, or one running a program of the
/// agent's that R-013 keeps for it (`decide::native_agent_program`), with
/// no loader variable set in its environment as it is now
/// (`decide::loader_set`), running a program that may own the agent's
/// files, by what it was started with and whether it catches SIGUSR1
/// (`decide::why_not_own`). Err with why not, for the log, when it
/// would be the agent's own and does not stand; Err(None) when it is not
/// the agent's own process at all.
fn ownership(procs: &Procs<Proc>, notes: Option<&Notes>, pid: u32, tok: model::ProcessToken, tag: &AgentTag) -> Result<(), Option<String>> {
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok().and_then(|p| p.into_os_string().into_string().ok());
    let exe = exe.as_deref().map(|e| e.strip_suffix(" (deleted)").unwrap_or(e));
    let native = exe.is_some_and(|e| decide::native_agent_program(tag.kind, e));
    if !(procs.runs_agent(tok, tag) || native) {
        return Err(None);
    }
    let roots_alone = |p: &str| {
        crate::consumers::not_roots_alone(p, |q| {
            use crate::binding::Reader;
            ProcFiles.lstat(q)
        })
        .is_none()
    };
    if let Some(v) = decide::loader_set(std::fs::read(format!("/proc/{pid}/environ")).ok().as_deref(), roots_alone) {
        return Err(Some(format!("{v} set in its environment, which can load other code into it")));
    }
    let Some(exe) = exe else {
        return Err(Some("its program could not be read".to_owned()));
    };
    let launch = procs.launch(tok);
    // Whether it catches SIGUSR1 now, as Node.js does to open its inspector,
    // read only for a script an interpreter runs.
    let caught = launch.map_or(Some(true), |_| std::fs::read(format!("/proc/{pid}/status")).ok().and_then(|st| crate::procfs::sigusr1_caught(&st)));
    if let Some(why) = decide::why_not_own(tag.kind, exe, roots_alone(exe), launch, caught) {
        return Err(Some(why));
    }
    if !lineage::is_interpreter(exe)
        && !roots_alone(exe)
        && let Some(why) = decide::why_not_kept(exe, program_file(notes, pid))
    {
        return Err(Some(why.to_owned()));
    }
    Ok(())
}

/// Give each program a session started since the last call a limit of 0 on
/// core files, soft and hard, as root (`--no-session-cores`), before any
/// open it makes is decided: the worker drains the connector before each
/// decision, and the kernel sends a program's exec before the program runs.
/// No process of its user can raise a hard limit (`getrlimit(2)`), and its
/// children inherit it. One ended since is passed over; any other failure
/// is said, and the process keeps whatever limit it had, binding only if
/// its hard limit is 0 whoever set it, as any tool does
/// (`binding::dump_kept`). The limit is set only on a process lineage still
/// holds in a session as the one its exec made, and whose start is the one read
/// at that exec, so a pid given to another process since is passed over; one
/// given to another between that last reading and the `prlimit` itself, a few
/// microseconds, is not seen.
fn no_cores(procs: &mut Procs<Proc>, log: &Log) {
    for kept in procs.take_session_execs() {
        let pid = kept.pid;
        // Still the process whose exec was kept, by its start: a pid given
        // to another process since, whose events are not yet read, is
        // passed over.
        if kept.start.is_none() || Proc.alive(pid).map(|a| a.start) != kept.start {
            continue;
        }
        let zero = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: sets one limit of another process; nothing is read back.
        let set = unsafe { libc::prlimit(pid as libc::pid_t, libc::RLIMIT_CORE, &zero, std::ptr::null_mut()) };
        if set != 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::ESRCH) {
                log.warning(logging::no_core_limit_line(&e));
            }
        }
    }
}

/// Each waiting event holds a descriptor until it is answered, so allow
/// many: as many as the hard limit lets.
fn raise_open_file_limit() {
    // SAFETY: reads and sets this process's own limit.
    unsafe {
        let mut l: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) == 0 && l.rlim_cur < l.rlim_max {
            l.rlim_cur = l.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &l);
        }
    }
}

/// A file a session created, at `path`, no place R-013 judges: recorded at
/// log level `all` alone (`decide::created`), by a writer lineage puts in a
/// session and never by one it cannot name, within the session's budget for a
/// second. Nothing is read from the file system, and at the other levels
/// nothing is done.
fn record_create(n: &mut Notes, j: &mut Judging<'_>, pid: u32, path: &str) {
    if n.level != LogLevel::All {
        return;
    }
    let now = Instant::now();
    let made = decide::created(n.level, path.as_bytes(), || j.procs.writer(pid), &mut n.creates, now);
    if let Some(count) = n.creates.say_drops(now) {
        j.log.info(decide::creates_dropped_line(count));
    }
    let Some((tag, event, target)) = made else { return };
    *j.seq += 1;
    let asked = Asked { event, pid, token: j.procs.token_of(pid), parent: j.procs.parent_token(pid), exe: String::new(), target, tag: Some(tag), decision: decide::KEPT, latency_us: 0 };
    j.log.record(decide::record(j.run, *j.seq, j.mode, asked));
}
