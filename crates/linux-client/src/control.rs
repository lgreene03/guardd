//! `guardd-linux`'s control socket: `guard-session` asks it to open a CI
//! step's session, and to say what was refused to one. The wire format
//! is `wire.rs`'s.
//!
//! Who may ask: a process that is root, by the credentials the kernel gives
//! for the connection, and that is in no session. The socket sits in a
//! folder only root may enter, so no other account reaches it at all. A
//! session's processes run as the job's account with no_new_privs, so none
//! is root; and a root process inside a session, such as an install script
//! that ran `sudo` in a step that names its own shell, is refused, so no
//! session can open, end or read a session. A session is opened only at a
//! child of the process that asks, still running, which only that process
//! can reap, so its number cannot have been given to another process while
//! it asks; lineage checks too that it is in no session yet
//! (`procs::Procs::open_session`).
//!
//! The records here are the daemon's alone, kept by the worker, which also
//! answers each request, so a request sees every decision made before it.
//! Each is capped: at most `MAX_SESSIONS` records, `wire::MAX_READABLE`
//! readable files each, and `wire::MAX_SHOWN` refusals named one by one,
//! the rest counted.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use model::AgentTag;

use crate::watchdog::Key;
use crate::wire::{self, LocatedFile, Shown, Summary};

/// What reaches the daemon's worker: an event to decide, or a request from
/// the control socket to answer.
pub enum Msg {
    /// An event: its watch, the thread that asked, its mask, and when it
    /// was read, on the clock the process events connector's events carry.
    Event(Key, u32, u64, u64),
    Control(socket::Asked),
    /// From the account socket (`account.rs`).
    Account(socket::AccountAsked),
    /// From the polkit socket: whether a process is in a session
    /// (`polkit.rs`).
    Polkit(crate::polkit::Asked),
    /// SIGHUP: read the consumers again (`consumers.rs`).
    Reload,
    /// From the report socket (`report.rs`): the session of the process with
    /// this pid, if any, as lineage holds it once brought up to date.
    Who(u32, std::sync::mpsc::SyncSender<Option<model::AgentTag>>),
    /// From the report socket: the probing tripwire's `tripwire` or
    /// `resume`, from a caller it has named (`tripwire.rs`).
    Trip(crate::report::TripAsk, std::sync::mpsc::SyncSender<::control::protocol::Reply>),
    /// From the SSH agent's answer socket (`agent_ask.rs`).
    Agent(crate::agent_ask::AgentAsked),
    /// Records of what Guard's BPF programs refused or told wait in their
    /// own queue (`outside/queue.rs`): one wake at a time.
    Outside,
    /// From the bus proxy's answer socket (`bus_ask.rs`).
    Bus(crate::bus_ask::BusAsked),
    /// From the report socket's listing of what listens (`listing.rs`):
    /// each process's generation and session, as lineage holds them once
    /// brought up to date.
    Listed(Vec<u32>, std::sync::mpsc::SyncSender<crate::listing::Lineage>),
    /// From logind's follower (`logind.rs`): a remote login or its end, to
    /// record under R-025.
    Login(crate::logind::Seen),
    /// From the remote kind's own reader of the connector: a change of
    /// account that may be a login's, its time in the reader's latch
    /// (`procs::WakeLatch`), so that the worker reads the connector at once
    /// and moves the login's root; one for every run of such changes until the
    /// worker takes them.
    Wake,
    /// A listing of what listens, made at the exposed kind's interval, at
    /// once after listens were lost, or when asked, for the worker to mark
    /// its listeners (`exposed.rs`), with what it marks from beyond the
    /// inventory's caps.
    Exposed(std::sync::Arc<::control::protocol::Listing>, std::sync::Arc<crate::listing::Marking>),
}

impl Msg {
    /// Whether the answer rests on who a process is, so that it waits until
    /// lineage is applied as far as the request ([`crate::step::Parked`]). An
    /// event waits for that itself, for as long as its open may; the rest
    /// ask lineage nothing that a later event could change.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn waits_for_lineage(&self) -> bool {
        match self {
            Msg::Control(_) | Msg::Account(_) | Msg::Polkit(_) | Msg::Who(..) | Msg::Trip(..) | Msg::Agent(_) | Msg::Outside | Msg::Bus(_) | Msg::Listed(..) | Msg::Exposed(..) => true,
            Msg::Event(..) | Msg::Reload | Msg::Login(_) | Msg::Wake => false,
        }
    }
}

/// The most bytes of a refused program or path a record keeps, so that a
/// record holds at most `wire::MAX_SHOWN` times twice this.
const SHOWN_FIELD: usize = 1024;

/// The most sessions with a record at once. Past it, the records of
/// sessions whose asker has ended are forgotten; if none has, no session is
/// opened.
pub const MAX_SESSIONS: usize = 1024;

/// One session's record.
#[derive(Clone, Debug)]
struct Record {
    /// The process that asked for it, and its start, to tell when it has
    /// ended.
    asker: u32,
    asker_start: u64,
    /// The runner and job this session's own process ran for
    /// (`wire::Job`), read from its own environment and sent with the
    /// open request, always present whether or not the account socket's
    /// own hooks ever ran for this job at all. Every file this session
    /// located is kept apart from every other job's by this alone.
    job: wire::Job,
    readable: Vec<Vec<u8>>,
    /// The files an environment variable in its own session located as a
    /// credential (R-032), refused to it and to a script's session inside
    /// it alike, by their exact path and, where known, the device and
    /// inode they led to when the session opened.
    located: Vec<LocatedFile>,
    /// Its workflow allows it to start a coding agent.
    agents: bool,
    total: u64,
    by_rule: BTreeMap<String, u64>,
    shown: Vec<Shown>,
    /// Kept across a restart of `guardd-linux`.
    restarted: bool,
}

/// The most distinct `(job, file)` pairs `Sessions` remembers across
/// every session it has ever opened, every job's together: generous for
/// any real job, bounded so a daemon that runs job after job on a
/// self-hosted runner does not grow without end. The oldest, of any
/// job, is dropped first once it is reached.
const MAX_EVER_LOCATED: usize = 4096;

/// The most identities `remember_identity` keeps for one `(job, path)`
/// pair: generous for the legitimate case, a handful of hard links of a
/// credential made under new names in the same job, but far short of
/// `MAX_EVER_LOCATED`, so that a path's own bound cannot be reached by
/// anything outside that one path. Past it, nothing new is ever added:
/// every identity already in the bucket, however it got there, stays
/// for good, so no one who controls the order or the volume of refused
/// opens at the path ever gets to choose which identity is the one
/// that survives (`insert_refreshed`'s own doc comment).
const MAX_REFRESHED_PER_PATH: usize = 64;

/// What `remember_identity` (or `insert_refreshed`, which it shares with
/// `seed_refreshed`) did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remembered {
    /// Nothing new: the path is not tracked at all, this identity is
    /// already known for it (the one `ever_located` first resolved the
    /// path to, or one already in its own `refreshed` bucket), or the
    /// bucket for this path is already full and this is not the first
    /// identity to find it so.
    Nothing,
    /// Added, the bucket still short of its own cap.
    Added,
    /// The bucket's own cap was reached for the first time by this
    /// call: this identity itself was not added, and nothing is ever
    /// added for this path again from here, a genuine rotation and a
    /// decoy alike, but every identity already in the bucket stays for
    /// good, never displaced to make room for this one or any later
    /// one (`insert_refreshed`'s own doc comment).
    BucketFull,
}

impl Remembered {
    /// Whether an identity was actually added.
    pub fn added(self) -> bool {
        self == Remembered::Added
    }
}

#[derive(Debug, Default)]
pub struct Sessions {
    records: HashMap<String, Record>,
    /// Every file an environment variable has ever located as a
    /// credential (R-032), in any session this daemon has opened, each
    /// tagged with the job it belongs to (`wire::Job`), kept after the
    /// session itself ends. A step that moves the file out of its own
    /// session, by a rename say, is still refused it by the same
    /// identity for the rest of the job: the per-session record alone
    /// cannot give that, since it is gone once the session that located
    /// the file ends, which would let a later step's own session read the file
    /// at a new name, or a fresh one made at the original name, with nothing
    /// refusing it.
    ///
    /// Append-only, by `(job, path, ident)`: every identity a path has
    /// ever legitimately had in a job stays here, never replaced, never
    /// removed except by `end_job` or the cap. Keeping one entry a path, its
    /// identity overwritten on every later open that matched it, would let an
    /// earlier step rename the real credential aside, put a decoy in its place,
    /// and open the decoy once: the refusal itself would replace the real
    /// credential's own identity with the decoy's, so the real credential would
    /// read clean under its new name for the rest of the job.
    /// Keeping every identity instead of the last one closes it: the
    /// decoy's own identity is added alongside the real credential's, not
    /// instead of it.
    ///
    /// Read only through `ever_located_for`, a job's own slice of this,
    /// never unfiltered by a session's own open decision: tagging, not only
    /// `end_job`, is what keeps one job's files out of another's, so a missed
    /// or misfired `JobStart`/`JobEnd` is a cleanup question, never a cross-job
    /// correctness one. `ever_located_all` gives every job's together,
    /// for the watchdog's fail-closed path alone, which cannot place a
    /// late event in one job rather than another any more than it could
    /// one session (`decide::late_open`'s own doc comment): refusing it
    /// there to anyone is still the conservative direction, as a closed
    /// path already is.
    ///
    /// Kept, not only held in memory, across a restart of guardd-linux
    /// too, by the file `EVER_LOCATED_FILE` keeps it in, job tag and all:
    /// a session's own record already does, but a session that has
    /// already ended by the time of an unplanned restart would otherwise
    /// lose the identity it located, which a rename since could have
    /// moved under another name entirely; and the job tag must itself survive
    /// the same restart, the same way a kept step's own does, or the boundary
    /// persistence was meant to survive is lost at the very point it is needed.
    ///
    /// Only an identity genuinely located, at `add`, `seed_ever_located`
    /// or `restore` time, is ever added here: `remember_identity`'s own
    /// appends go to `refreshed` instead, never here, so this list's own
    /// cap can never be reached by anything other than genuinely locating
    /// a file (see `refreshed`'s own doc comment for why sharing one cap
    /// between the two would let a flood of refused opens evict a real
    /// credential's own entry).
    ever_located: Vec<(wire::Job, LocatedFile)>,
    /// An identity `remember_identity` has added for a path already
    /// tracked in `ever_located`, never the identity genuinely located
    /// there, kept apart in its own bucket a path at a time, each capped
    /// at `MAX_REFRESHED_PER_PATH`: past the cap, nothing more is ever
    /// added, whatever arrives after, so nothing already in the bucket
    /// is ever displaced to make room for anything else
    /// (`insert_refreshed`'s own doc comment).
    ///
    /// Were `ever_located` itself to take these appends too, sharing one cap,
    /// oldest of any job or path dropped first, across every path and every job
    /// together, a step could push the real credential out of it: a step's own
    /// refused open of a fresh decoy, at a path `ever_located` already tracks,
    /// is still an append (that is the point of append-only, never replacing
    /// what is there already, as `insert_refreshed`'s own doc comment
    /// explains); doing this about `MAX_EVER_LOCATED` times at the same path,
    /// after moving the real credential aside first, would evict the real
    /// credential's own original entry entirely, oldest first, however
    /// important it was, so a later step reading the moved file under its new
    /// name would find it clean. Bounding what one path's own flood can evict
    /// to that path's own bucket, never the shared list the real entry lives
    /// in, closes most of it: a flood of decoys at a path pushes out only that
    /// path's own bucket, never the real credential's own entry kept,
    /// untouched, in `ever_located`. Protecting only the bucket's own earliest
    /// entries from eviction once full would still be defeated by a flood that
    /// opens enough decoys before the genuine rotation ever happens, filling
    /// the protected slots with decoys first: whoever controls the order or the
    /// volume of the appends feeding a bounded store can always arrange to be
    /// among whichever entries a scheme like that chooses to keep. Never
    /// evicting anything already in the bucket, rather than guessing which
    /// identity is the genuine one, closes that: past the cap, an identity
    /// simply stops being added, so nothing already there is ever at risk
    /// again. A path whose bucket fills entirely with decoys before its
    /// job's own genuine rotation, if it ever happens, is a narrower,
    /// separate limit: that rotation's own new identity is then never
    /// tracked individually by this bucket, though the credential's
    /// original path and identity, kept in `ever_located` outside this
    /// cap altogether, are still refused regardless.
    ///
    /// Kept across a restart the same way `ever_located` itself is, in
    /// its own file (`REFRESHED_FILE`), seeded past the same path-known
    /// gate `remember_identity` itself answers to decide whether a path
    /// is tracked at all (`seed_refreshed`'s own doc comment on why a
    /// restart's own, previously-valid entries skip that gate). A
    /// path's own bucket here is pruned wherever `still_needed` turns
    /// false for it: once the evicted entry in `ever_located` was the
    /// last one left for that `(job, path)` pair and no still-open
    /// record names it either (an eviction outside `seed_restart`'s own
    /// seeding and restoring, which defers pruning to its own, final
    /// `prune_orphaned_refreshed` instead), once the record that
    /// located it ends and nothing else still needs it (`end`), at a
    /// job's own boundary (`end_job`), or at a restart
    /// (`prune_orphaned_refreshed`), so it does not outlive the path it
    /// is keyed to for longer than one of those moments takes to
    /// arrive.
    #[allow(clippy::type_complexity)]
    refreshed: HashMap<(wire::Job, Vec<u8>), Vec<(u64, u64)>>,
    /// Every `(job, path)` whose own bucket in `refreshed` has already
    /// been logged once as full (`insert_refreshed`), so a flood at one
    /// path says so once, not on every single identity past the cap.
    /// Pruned wherever `refreshed`'s own buckets are.
    refreshed_bucket_full_logged: HashSet<(wire::Job, Vec<u8>)>,
}

impl Sessions {
    /// Forget the records whose asker has ended (`alive` says whether a pid
    /// still runs with that start), at every open rather than only when the
    /// table is full, and give whether a record can be added.
    /// Each one forgotten this way is dropped through `drop_record`, the
    /// same as `end` drops one: a cancelled job whose own asker dies
    /// without ever sending a proper `End` must prune its own now-orphaned
    /// `refreshed` bucket too, the same as a record `end` removes does,
    /// never left behind for nothing to ever prune again.
    pub fn make_room(&mut self, alive: impl Fn(u32, u64) -> bool) -> bool {
        let dead: Vec<String> = self.records.iter().filter(|(_, r)| !alive(r.asker, r.asker_start)).map(|(session, _)| session.clone()).collect();
        for session in dead {
            self.drop_record(&session);
        }
        self.records.len() < MAX_SESSIONS
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add(&mut self, session: &str, asker: u32, asker_start: u64, job: wire::Job, readable: Vec<Vec<u8>>, located: Vec<LocatedFile>, agents: bool) {
        self.add_evicting(session, asker, asker_start, job, readable, located, agents, true);
    }

    /// `add`, with `prune_on_evict` passed on to every `remember` call
    /// this makes (`remember`'s own doc comment on why `seed_restart`
    /// needs `false`). The record is inserted into `self.records`
    /// before any of its own located files are given to `remember`, so
    /// `located_still_open` already sees this record's own paths as
    /// open by the time an eviction `remember` makes for one of them is
    /// judged, rather than only once this whole call has returned.
    #[allow(clippy::too_many_arguments)]
    fn add_evicting(
        &mut self,
        session: &str,
        asker: u32,
        asker_start: u64,
        job: wire::Job,
        readable: Vec<Vec<u8>>,
        located: Vec<LocatedFile>,
        agents: bool,
        prune_on_evict: bool,
    ) {
        let mut readable = readable;
        readable.truncate(wire::MAX_READABLE);
        let mut located = located;
        located.truncate(wire::MAX_LOCATED);
        self.records.insert(
            session.to_owned(),
            Record { asker, asker_start, job: job.clone(), readable, located: located.clone(), agents, total: 0, by_rule: BTreeMap::new(), shown: Vec::new(), restarted: false },
        );
        for l in &located {
            self.remember(&job, l, prune_on_evict);
        }
    }

    /// Add `(job, l)` to `ever_located` if it is not there already, the
    /// oldest of any job dropped first past `MAX_EVER_LOCATED`. Never
    /// replaces an existing entry's identity: a second, different
    /// identity at the same path in the same job is a new entry beside
    /// the first, not instead of it.
    ///
    /// Where the eviction leaves no entry of the evicted `(job, path)`
    /// pair behind at all, and no still-open session's own record
    /// names that path in that job either (`located_still_open`,
    /// `still_needed`), that pair's own bucket in `refreshed`, and its
    /// own entry in `refreshed_bucket_full_logged`, are dropped with
    /// it: a bucket for a path nothing open still needs, and
    /// `ever_located` no longer tracks at all, otherwise outlives it,
    /// growing without the bound `ever_located`'s own cap is meant to
    /// give the whole structure. Checking a still-open record too, not
    /// `ever_located` alone, matters because `ever_located` is shared
    /// and capped: a flood of other, unrelated locating elsewhere can
    /// age a path out of it while a step that names that very path in
    /// its own record is still open, and must not silently lose the
    /// rotation `refreshed` is protecting that step with.
    /// `prune_on_evict` decides whether an eviction also prunes the
    /// evicted pair's own `refreshed` bucket. `seed_restart` passes
    /// `false` for every call this makes while it is still seeding
    /// `ever_located` and restoring kept steps one at a time: at that
    /// point a kept step not yet reached by the restore loop has no
    /// record in `self.records` yet, so `still_needed` cannot see it as
    /// open, and an eviction forced by seeding or restoring an EARLIER
    /// entry could otherwise prune a `refreshed` bucket that a step
    /// still waiting to be restored, or even the very step whose own
    /// other located file is restored straight after, genuinely still
    /// needs. `prune_orphaned_refreshed`, run once every kept step is
    /// back, prunes correctly in its place, against the complete, final
    /// picture rather than a partial one. Every other caller passes
    /// `true`.
    fn remember(&mut self, job: &wire::Job, l: &LocatedFile, prune_on_evict: bool) {
        let entry = (job.clone(), l.clone());
        if self.ever_located.contains(&entry) {
            return;
        }
        if self.ever_located.len() >= MAX_EVER_LOCATED {
            let (evicted_job, evicted_l) = self.ever_located.remove(0);
            if prune_on_evict && !self.still_needed(&evicted_job, &evicted_l.path) {
                self.prune_refreshed_bucket(&evicted_job, &evicted_l.path);
            }
        }
        self.ever_located.push(entry);
    }

    /// Whether a still-open session's own record (`Record::located`),
    /// for `job`, still names `path` among what it located: checked
    /// alongside `ever_located` wherever a `(job, path)` pair's own
    /// tracking is decided, so a flood that ages a path out of the
    /// shared, capped `ever_located` list can never, by itself, make
    /// this look like a path nothing needs any more while a step that
    /// opened it is still running and still names it in its own record.
    fn located_still_open(&self, job: &wire::Job, path: &[u8]) -> bool {
        self.records.values().any(|r| &r.job == job && r.located.iter().any(|l| l.path == path))
    }

    /// Whether `(job, path)` is still needed by anything that outlives
    /// a single eviction or a single record's own end: a surviving
    /// `ever_located` entry, or a still-open record naming it
    /// (`located_still_open`). Shared by every place that decides
    /// whether a `refreshed` bucket may be pruned.
    fn still_needed(&self, job: &wire::Job, path: &[u8]) -> bool {
        self.ever_located.iter().any(|(j, l)| j == job && l.path == path) || self.located_still_open(job, path)
    }

    /// Drop `(job, path)`'s own bucket in `refreshed`, and its own
    /// entry in `refreshed_bucket_full_logged`, unconditionally: every
    /// caller checks `still_needed` first.
    fn prune_refreshed_bucket(&mut self, job: &wire::Job, path: &[u8]) {
        let key = (job.clone(), path.to_vec());
        self.refreshed.remove(&key);
        self.refreshed_bucket_full_logged.remove(&key);
    }

    /// Seed `ever_located` from what a restart's own file kept
    /// (`load_ever_located`), before any session of the job now running
    /// is restored: the same dedup and cap `remember` already gives a
    /// session's own locating, so loading twice, or loading then
    /// restoring a kept step whose own files are already in the loaded
    /// set, never double-counts. `prune_on_evict` is passed on to every
    /// `remember` call this makes (`remember`'s own doc comment):
    /// `false` only from `seed_restart`.
    fn seed_ever_located(&mut self, items: Vec<(wire::Job, LocatedFile)>, prune_on_evict: bool) {
        for (job, l) in items {
            self.remember(&job, &l, prune_on_evict);
        }
    }

    /// Seed `refreshed` from what a restart's own file kept
    /// (`load_refreshed`). Calls `insert_refreshed` directly, never
    /// `remember_identity`, so it skips that function's own gate that a
    /// fresh, live refresh needs (`path` already tracked in `job`,
    /// answered from `ever_located`): a restart's own file holds only
    /// identities that were genuinely valid when they were saved, which
    /// is a different question from whether a live, unverified refresh
    /// should be accepted, and `ever_located` may not yet hold every
    /// path a still-open step is about to be restored for by the time
    /// this runs, kept-step restoration coming after this in the
    /// daemon's own restart sequence (`seed_restart`). Gating this the
    /// same way `remember_identity` gates a live refresh would silently
    /// drop a rotation that was correctly protecting an open step right
    /// up to the restart, and the restart's own save straight after
    /// would then make that loss permanent on disk too.
    pub fn seed_refreshed(&mut self, items: Vec<(wire::Job, Vec<u8>, u64, u64)>) {
        for (job, path, dev, ino) in items {
            self.insert_refreshed(&job, &path, (dev, ino));
        }
    }

    /// Remember that `path`, in `job`, has `ident` too, where `path` is
    /// already tracked in `job`, by some identity in `ever_located` or
    /// by a still-open session's own record still naming it
    /// (`located_still_open`), never where it is neither: a file at a
    /// located path may be replaced whole since it was first resolved,
    /// by a temp file renamed over it, which is still refused there by
    /// the path alone, but a hard link of what is there now, made
    /// under a new name, is caught only once the identity it is at now
    /// is one this knows for that path, which this appends rather than
    /// replacing (see `ever_located`'s own doc comment for why
    /// it never replaces). The caller (`daemon.rs`'s own event loop) only ever
    /// calls this once a path has already matched as protected, so this check
    /// is belt and suspenders, not load-bearing there, but it keeps the
    /// function itself from being a way to start tracking a path nothing has
    /// located, which would be a bug of its own. A restart's own file is seeded
    /// through `insert_refreshed` directly instead, past this gate
    /// (`seed_refreshed`'s own doc comment). Checking a still-open
    /// session's own record too, not `ever_located` alone, matters
    /// because `ever_located` is shared and capped: a flood of other,
    /// unrelated opens elsewhere can age a path out of it while a step
    /// naming that same path in its own record is still open, which
    /// must not silently stop this gate from accepting a genuine
    /// rotation that is still protecting that step.
    ///
    /// Never touches a session's own record of what it located
    /// (`Record::located`): that stays what it was resolved to when the
    /// session opened, which is not a gap, since `decide::protected`
    /// checks `ever_located_for` too, and this keeps that one current
    /// for every session's own account in `job`.
    pub fn remember_identity(&mut self, job: &wire::Job, path: &[u8], ident: (u64, u64)) -> Remembered {
        if !self.still_needed(job, path) {
            return Remembered::Nothing;
        }
        self.insert_refreshed(job, path, ident)
    }

    /// `remember_identity` and `seed_refreshed` both add to `refreshed`
    /// through this, past `remember_identity`'s own gate: the one place
    /// that keeps the bucket's own invariants, whichever caller reaches
    /// it. Goes to `refreshed`, not `ever_located`: this is always a
    /// later append at a path already tracked, never the identity
    /// genuinely located there, and keeping the two apart, each with
    /// its own bound, is what stops a flood of these from being able to
    /// reach far enough to evict the real one (`refreshed`'s own doc
    /// comment).
    ///
    /// Never appends an identity already known for `path`, whether that
    /// is one already in this bucket or the one `ever_located` itself
    /// first resolved `path` to: a refused open of the real,
    /// unmodified file would otherwise still cost a slot here, and a
    /// save, for genuinely no new information, every time it happened.
    ///
    /// Past `MAX_REFRESHED_PER_PATH`, nothing is ever displaced to make
    /// room: the bucket simply stops growing, `Remembered::BucketFull`
    /// given the first time that happens for this path, logged once
    /// through `refreshed_bucket_full_logged`, `Remembered::Nothing`
    /// every time after. Protecting only the bucket's own earliest entries from
    /// eviction would still be defeated by a flood that opens enough decoys
    /// before the genuine rotation ever happens, filling the protected slots
    /// with decoys first: any scheme that still has to choose which identity
    /// among several to keep is open to whoever controls the order or the
    /// volume of the appends feeding it. Keeping everything that
    /// arrives under the cap, and nothing past it, needs no such
    /// choice.
    ///
    /// Gives whether it actually added something, and whether the
    /// bucket reached its own cap for the first time doing it, so the
    /// caller (`daemon.rs`'s own event loop) can skip persisting the
    /// whole list again where nothing in it changed, such as a repeated
    /// refusal of an identity already known, or one offered past a
    /// full bucket: saving it whole takes a few milliseconds at the
    /// list's own full size, which a session looping refused opens at
    /// one path would otherwise pay on every single one of them.
    fn insert_refreshed(&mut self, job: &wire::Job, path: &[u8], ident: (u64, u64)) -> Remembered {
        if self.ever_located.iter().any(|(j, l)| j == job && l.path == path && l.ident == Some(ident)) {
            return Remembered::Nothing;
        }
        let key = (job.clone(), path.to_vec());
        let full = {
            let entry = self.refreshed.entry(key.clone()).or_default();
            if entry.contains(&ident) {
                return Remembered::Nothing;
            }
            if entry.len() >= MAX_REFRESHED_PER_PATH {
                true
            } else {
                entry.push(ident);
                false
            }
        };
        if full {
            if self.refreshed_bucket_full_logged.insert(key) { Remembered::BucketFull } else { Remembered::Nothing }
        } else {
            Remembered::Added
        }
    }

    /// Forget every file `ever_located` keeps for `job` alone, no other
    /// job's: called at that job's own boundary, not the daemon's, which
    /// may run another job next, another account's or the same one's, on
    /// the same self-hosted runner (clearing every job's at once would let one
    /// runner's own job ending wipe a different, still-running job's protection
    /// on a shared host). The caller must also persist the clearing with
    /// `save_ever_located`, so a restart right after does not read the
    /// ended job's files back in.
    ///
    /// Known, deliberately deferred limit: `job` itself, and every
    /// `ever_located`/`refreshed` entry tagged with one, carries no uid at all,
    /// only the self-reported runner and job strings `this_job` reads from the
    /// asking process's own environment, unlike `account::Jobs`, which is
    /// already correctly keyed by `(uid, runner)`. Two routes follow from that,
    /// both denial of service only, never a credential crossing to an account
    /// that never saw it: an account that calls this through the account
    /// socket's own `JobEnd`, ending its own, legitimately started job, can
    /// clear a different account's entries if the two happen to share a
    /// `(runner, job)` string pair; and an account whose own `Request::Open`
    /// names the same pair at the control socket (forged `GITHUB_*`/`RUNNER_*`
    /// words, through which no route is known to reach a session's decision,
    /// but which this partition key reads all the same) can have its own
    /// refused opens recorded into a different account's job partition, denying
    /// that account rather than granting itself anything. Closing either needs
    /// a uid in `job` itself, matching how `Jobs` is already keyed, which needs
    /// a new, trustworthy uid field on `wire::Job`, sourced from the job's own
    /// resolved account in `session::account::choose` (uid 0 a safe sentinel,
    /// since `choose` already guarantees a real job's account is never root), a
    /// wider wire change, deliberately not made here.
    pub fn end_job(&mut self, job: &wire::Job) {
        self.ever_located.retain(|(j, _)| j != job);
        self.refreshed.retain(|(j, _), _| j != job);
        self.refreshed_bucket_full_logged.retain(|(j, _)| j != job);
    }

    /// The record of a step kept across a restart, its counts from now,
    /// its own job restored with it: a restart mid-job must not lose the
    /// boundary the persistence exists to survive. `prune_on_evict` is passed
    /// on to `add_evicting` (`remember`'s own doc comment): `false` only from
    /// `seed_restart`'s own restore loop.
    fn restore(&mut self, k: &Kept, prune_on_evict: bool) {
        self.add_evicting(&k.session, k.asker, k.asker_start, k.job.clone(), k.readable.clone(), k.located.clone(), k.agents, prune_on_evict);
        if let Some(r) = self.records.get_mut(&k.session) {
            r.restarted = true;
        }
    }

    /// The daemon's own restart sequence for seeding `self` from what a
    /// prior run's own files kept: seed `ever_located`, then
    /// `refreshed` (`seed_refreshed`'s own doc comment on why that is
    /// never gated by `ever_located` the way a fresh, live refresh
    /// is), then restore each of `kept`'s own steps that `restore_if`
    /// still accepts, drop any `refreshed` bucket nothing now tracks at
    /// all (`prune_orphaned_refreshed`), and only then mark what all of
    /// that leaves tracked for fanotify. Marking last, not first,
    /// matters: a restored step's own located files must already be
    /// back in `ever_located` by the time marking runs, or marking
    /// first would miss exactly the files a restored step most needs
    /// covered, such as one whose own entry had aged out of the
    /// persisted file before the restart, or one the persisted file
    /// never got to hold at all because the daemon stopped between
    /// saving the step's own record and saving that file.
    ///
    /// Built once here, called from both the daemon's own restart and a
    /// test, so a test exercises the real sequence rather than a hand
    /// copy of it, which a mutant to the real one, deleting a seeding
    /// call, swapping the two loads' own order, or marking before
    /// restoring again, would not be caught by. `mark` and `restore_if`
    /// stand for `daemon.rs`'s own `mark_located`, which needs a real
    /// fanotify group, and `procs::Procs::restore`'s own check that a
    /// kept step's root process is still the one it was, which needs
    /// the real process table: both real, Linux-only side effects a
    /// host test cannot make, the same seam `make_room`'s own `alive`
    /// callback already uses for the same reason. Gives how many of
    /// `kept` were actually restored.
    ///
    /// Seeding `ever_located` and restoring `kept`'s own steps both go
    /// through `remember`, which evicts the oldest entry once
    /// `ever_located` is at its cap: while this sequence is still under
    /// way, a kept step not yet reached by the restore loop has no
    /// record in `self.records` yet, so an eviction forced by seeding
    /// or by restoring an earlier step cannot tell that step's own
    /// path is still needed, and would wrongly prune a `refreshed`
    /// bucket a later-restored step, or that very step's own other
    /// located file restored straight after it, still relies on.
    /// Passing `false` for `prune_on_evict` through every `remember`
    /// call this sequence makes avoids that: nothing is pruned on
    /// eviction here at all, and `prune_orphaned_refreshed`, run once
    /// every kept step is back, prunes instead, against the complete,
    /// final picture rather than a partial one.
    pub fn seed_restart(
        &mut self,
        ever_located: Vec<(wire::Job, LocatedFile)>,
        refreshed: Vec<(wire::Job, Vec<u8>, u64, u64)>,
        kept: Vec<Kept>,
        mut mark: impl FnMut(&[LocatedFile]),
        mut restore_if: impl FnMut(&Kept) -> bool,
    ) -> usize {
        self.seed_ever_located(ever_located, false);
        self.seed_refreshed(refreshed);
        let mut restored = 0;
        for k in kept {
            if restore_if(&k) {
                self.restore(&k, false);
                restored += 1;
            }
        }
        self.prune_orphaned_refreshed();
        mark(&self.mark_paths_after_restart());
        restored
    }

    /// Drop every `refreshed` bucket, and its own entry in
    /// `refreshed_bucket_full_logged`, that neither `ever_located` nor
    /// a still-open session's own record (`still_needed`) holds any
    /// longer: called once, at the end of `seed_restart`, after every
    /// kept step's own entries are back, so a bucket seeded from a
    /// restart's own file that came to belong to nothing at all,
    /// through a failed restore, a crash between saves, or an upgrade,
    /// never lingers to be marked, or persisted, once this restart's
    /// own full picture is in.
    fn prune_orphaned_refreshed(&mut self) {
        let orphaned: Vec<_> = self.refreshed.keys().filter(|(job, path)| !self.still_needed(job, path)).cloned().collect();
        for key in orphaned {
            self.refreshed.remove(&key);
            self.refreshed_bucket_full_logged.remove(&key);
        }
    }

    /// `ever_located_all`, together with every currently open record's
    /// own located files: the one computation both of this structure's
    /// consumers that must never miss a still-open record's own file
    /// need, built once here rather than twice over, so the two can
    /// never drift apart into two different answers. Used by
    /// `mark_paths_after_restart`, deduped there
    /// to one entry a path for fanotify's own mark, which needs no
    /// identity, only a path; and by `sync_ever_located`'s own publish
    /// to the watchdog's fail-closed path, undeduped, since that
    /// consumer matches by identity too (`decide::protected`'s own
    /// inode check), so collapsing a path's several identities down to
    /// one there, the way marking's own dedup safely does, would drop
    /// exactly the identity a later hard link or rename needs matched.
    ///
    /// Restoring more kept steps' own located files in one restart than
    /// `ever_located`'s own cap can hold at once (more than
    /// `MAX_EVER_LOCATED` of them, across as many as `MAX_SESSIONS` kept
    /// steps at `wire::MAX_LOCATED` files each) can evict an
    /// earlier-restored step's own entry from that shared list before
    /// the restore loop even finishes, just as a flood of unrelated,
    /// live locating can evict a still-open step's own entry at any
    /// other time: either way the step stays open, and its own
    /// protection, read straight from its own record wherever
    /// `decide::protected` checks it, is unaffected, but `ever_located`
    /// alone would then give neither consumer that step's own file at
    /// all, though the step is still open throughout. Joining in every
    /// open record's own located files here closes that for both: a
    /// step's own file is marked, and refused on the fail-closed path
    /// too, regardless of whether its own entry in the shared, capped
    /// list happened to survive that long (`decide::late_open`'s own
    /// doc comment, which calls this exact union by name).
    pub fn protected_union(&self) -> Vec<LocatedFile> {
        self.ever_located_all().into_iter().chain(self.records.values().flat_map(|r| r.located.iter().cloned())).collect()
    }

    /// `protected_union`, deduped to one entry a path: for
    /// `seed_restart`'s own final mark alone, which only ever marks a
    /// path, never an identity, so keeping every identity a path has is
    /// needless there, unlike at `protected_union`'s other consumer
    /// (its own doc comment).
    fn mark_paths_after_restart(&self) -> Vec<LocatedFile> {
        let mut seen = HashSet::new();
        self.protected_union().into_iter().filter(|l| seen.insert(l.path.clone())).collect()
    }

    /// Whether the process `pid`, started at `start`, asked for the session:
    /// only it may read the record or end it.
    pub fn asked_by(&self, session: &str, pid: u32, start: u64) -> bool {
        self.records.get(session).is_some_and(|r| r.asker == pid && r.asker_start == start)
    }

    /// What a record keeps for a restart: its asker, the asker's start,
    /// its own job, the files kept readable, the files located as a
    /// credential and whether agents are allowed.
    #[allow(clippy::type_complexity)]
    pub fn kept_of(&self, session: &str) -> Option<(u32, u64, wire::Job, Vec<Vec<u8>>, Vec<LocatedFile>, bool)> {
        self.records.get(session).map(|r| (r.asker, r.asker_start, r.job.clone(), r.readable.clone(), r.located.clone(), r.agents))
    }

    /// Whether the session's workflow allows it to start a coding agent: a
    /// CI step's own session, opened saying so. No other session, and no
    /// session without a record, ever is.
    pub fn agents_allowed(&self, session: &str) -> bool {
        self.records.get(session).is_some_and(|r| r.agents)
    }

    /// The files kept readable to the session's own processes, those whose
    /// tag is the session itself, not a script's inside it.
    pub fn readable(&self, session: &str) -> &[Vec<u8>] {
        self.records.get(session).map_or(&[], |r| r.readable.as_slice())
    }

    /// `tag`'s own record, or, where it has none, the record of the step
    /// it is inside (`tag.outer`): the same fallback `refused` already
    /// makes, since a script's or an agent's own session, inside a CI
    /// step, has no record of its own at all under its own name.
    fn record_for(&self, tag: &AgentTag) -> Option<&Record> {
        self.records.get(&tag.session).or_else(|| self.records.get(&tag.outer.as_ref()?.session))
    }

    /// `record_for`, mutably.
    fn record_for_mut(&mut self, tag: &AgentTag) -> Option<&mut Record> {
        if self.records.contains_key(&tag.session) {
            return self.records.get_mut(&tag.session);
        }
        self.records.get_mut(&tag.outer.as_ref()?.session)
    }

    /// The runner and job the session's own process ran for
    /// (`wire::Job`), the default (`unknown`/`unknown.unknown.unknown`)
    /// for a session with no record at all, `tag.outer`'s record read
    /// where `tag`'s own session has none (a script's or an agent's own
    /// session, started inside a CI step, is never the step's own session by
    /// name, so without this it would always fall through to the empty
    /// `unknown` job's own slice of `ever_located`, no protection at all,
    /// exactly the case R-032 exists for, a credential-exporting action's own
    /// postinstall script among them).
    pub fn job_of(&self, tag: &AgentTag) -> wire::Job {
        self.record_for(tag).map_or_else(wire::Job::default, |r| r.job.clone())
    }

    /// The files the session's own environment located as a credential
    /// (R-032) when it opened, uncapped and kept for as long as the
    /// session itself is open: checked alongside `ever_located`, the
    /// shared, job-wide, capped list, which a flood of distinct values
    /// from outside the session can age this session's own file out of
    /// while it is still running. `ever_located` already holds a copy of
    /// everything here too, for after the session ends; this is read only so a
    /// session's own protection can never depend on whether that copy has aged
    /// out. `tag.outer`'s own record is read where `tag`'s own session has
    /// none, the same fallback `job_of` needs for the same reason.
    pub fn located(&self, tag: &AgentTag) -> &[LocatedFile] {
        self.record_for(tag).map_or(&[], |r| r.located.as_slice())
    }

    /// Every refreshed identity `remember_identity` has added for `job`,
    /// as `LocatedFile`s, one a path for every identity it has kept for
    /// that path: joined to `ever_located`'s own slice by `ever_located_for`
    /// and `ever_located_all`, so a caller of either sees everything
    /// this job has ever been refused at a path it located, genuinely
    /// located and later refreshed alike, without needing to know the
    /// two are kept apart at all.
    fn refreshed_for(&self, job: &wire::Job) -> impl Iterator<Item = LocatedFile> + '_ {
        let job = job.clone();
        self.refreshed.iter().filter(move |((j, _), _)| *j == job).flat_map(|((_, path), idents)| {
            idents.iter().map(move |ident| LocatedFile { path: path.clone(), ident: Some(*ident) })
        })
    }

    /// Every file any session of `job` has ever located as a credential
    /// (R-032), kept after the session itself ends, for the rest of that
    /// job alone: checked for every session's own opens in `job`, not
    /// only the session that located it, but never a different job's,
    /// active or ended. Every identity `remember_identity` has refreshed for
    /// `job` since is in this too (`refreshed_for`), alongside what was
    /// genuinely located.
    pub fn ever_located_for(&self, job: &wire::Job) -> Vec<LocatedFile> {
        self.ever_located.iter().filter(|(j, _)| j == job).map(|(_, l)| l.clone()).chain(self.refreshed_for(job)).collect()
    }

    /// Every file any job has ever located, every job's together: the
    /// base `protected_union` builds its own, fuller union from, for
    /// the watchdog's fail-closed path, which cannot place a late event
    /// in one job rather than another any more than it could one session
    /// (`decide::late_open`'s own doc comment), so it refuses any of
    /// them to anyone, as a closed path already is refused to anyone
    /// there: the conservative direction, not a cross-job hole in a session's
    /// own, attributed open. Every job's own refreshed identities are in this
    /// too, the same as `ever_located_for` gives one job's.
    pub fn ever_located_all(&self) -> Vec<LocatedFile> {
        self.ever_located
            .iter()
            .map(|(_, l)| l.clone())
            .chain(self.refreshed.iter().flat_map(|((_, path), idents)| idents.iter().map(move |ident| LocatedFile { path: path.clone(), ident: Some(*ident) })))
            .collect()
    }

    /// Every `(job, file)` pair genuinely located that this daemon
    /// remembers, for persisting whole (`save_ever_located`); never a
    /// refreshed identity `remember_identity` has added, which
    /// `refreshed_entries` gives, kept in its own, separate file.
    pub fn ever_located_entries(&self) -> &[(wire::Job, LocatedFile)] {
        &self.ever_located
    }

    /// Every `(job, path, dev, ino)` tuple `refreshed` holds, flattened
    /// one a line, for persisting whole (`save_refreshed`): never a
    /// genuinely located entry, which `ever_located_entries` gives, kept
    /// in its own, separate file.
    pub fn refreshed_entries(&self) -> Vec<(wire::Job, Vec<u8>, u64, u64)> {
        self.refreshed
            .iter()
            .flat_map(|((job, path), idents)| idents.iter().map(move |(dev, ino)| (job.clone(), path.clone(), *dev, *ino)))
            .collect()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Note a refusal, or in observe mode one that would have been made, to
    /// a process of `tag`'s session: in the record of that session, or of
    /// the session it is inside.
    pub fn refused(&mut self, tag: &AgentTag, rule: &str, program: &str, path: &[u8]) {
        let Some(r) = self.record_for_mut(tag) else { return };
        r.total += 1;
        *r.by_rule.entry(rule.to_owned()).or_default() += 1;
        if r.shown.len() < wire::MAX_SHOWN {
            let cap = |b: &[u8]| b[..b.len().min(SHOWN_FIELD)].to_vec();
            r.shown.push(Shown { rule: rule.to_owned(), program: cap(program.as_bytes()), path: cap(path) });
        }
    }

    pub fn summary(&self, session: &str, mode: &str) -> Option<Summary> {
        self.records.get(session).map(|r| Summary {
            mode: mode.to_owned(),
            total: r.total,
            by_rule: r.by_rule.iter().map(|(k, v)| (k.clone(), *v)).collect(),
            shown: r.shown.clone(),
            restarted: r.restarted,
            reopened: false,
        })
    }

    /// End `session`'s own record and give its summary, dropping the
    /// record itself through `drop_record`.
    pub fn end(&mut self, session: &str, mode: &str) -> Option<Summary> {
        let s = self.summary(session, mode);
        self.drop_record(session);
        s
    }

    /// Remove `session`'s own record, for whichever reason a caller has
    /// one gone (the session closing normally, through `end`, or its own
    /// asker found dead, through `make_room`): for each file it itself
    /// located, prunes that path's own `refreshed` bucket too, where
    /// nothing else still needs it (`still_needed`). Shared by both
    /// routes so neither can drop a record without also pruning what it
    /// leaves orphaned the same way the other does: a bucket kept alive
    /// only by one record, whichever of the two routes removes it,
    /// must not outlive the record indefinitely, waiting on some
    /// unrelated later eviction, the job's own boundary or a restart to
    /// prune it instead, however long the daemon then keeps running
    /// with nothing using it.
    fn drop_record(&mut self, session: &str) {
        let Some(r) = self.records.remove(session) else { return };
        for l in &r.located {
            if !self.still_needed(&r.job, &l.path) {
                self.prune_refreshed_bucket(&r.job, &l.path);
            }
        }
    }
}

/// The file, in the socket's folder, that keeps the steps open across a
/// restart of `guardd-linux`.
pub const KEPT_FILE: &str = "steps";
/// The most of it read: `MAX_SESSIONS` lines, each at most two
/// `MAX_READABLE`/`MAX_LOCATED`-sized words of `MAX_READABLE_PATH` bytes
/// hex-encoded, plus the fixed fields and the job word: about 33 KB a
/// line at the worst, near 34 MiB for `MAX_SESSIONS` of them. 4 MiB would be
/// too little: past about 120 maximum-size steps kept open at once, the newest
/// would be silently dropped, not the oldest. Comfortably past the worst
/// case, the same way `EVER_LOCATED_MAX` is.
const KEPT_MAX: u64 = 64 << 20;

/// A step open, as kept for a restart: its session's name, its root and
/// the root's start and PID namespace, which together name that process
/// and no other, the asker and its start, its own job, the files kept
/// readable, the files located as a credential, and whether its workflow
/// allows agents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    pub session: String,
    pub root: u32,
    pub root_start: u64,
    pub ns: u64,
    pub asker: u32,
    pub asker_start: u64,
    pub job: wire::Job,
    pub readable: Vec<Vec<u8>>,
    pub located: Vec<LocatedFile>,
    pub agents: bool,
}

/// One line a step: `step SESSION ROOT START NS ASKER START [job
/// RUNNER:JOB] [agents] [HEX | LHEX | LHEX:DEV:INO]...`: a plain HEX is a
/// file kept readable, one with `L` before it a file located as a
/// credential (R-032), with its device and inode after a second `:`
/// where one was known. The `job` word and the one after it are there because a
/// kept step's own job must survive a restart the same way its located files
/// do; a daemon older than that word, reading a line a newer one wrote, takes
/// `job` for a readable file's hex and fails to decode it as one, so
/// `parse_kept` drops that step's whole line (as it already does for any line
/// it cannot parse), rather than restoring it without the job it belongs to: a
/// downgrade loses the steps a newer daemon had open, never half of one, the
/// same as an `L`-led word already does. `encode_kept` always writes `job`;
/// `parse_kept` reads a line without it too, the job then `wire::Job::default`,
/// so that an upgrade, a file a daemon older than that word wrote, loses
/// nothing: `job` cannot be mistaken for `agents` or a hex-encoded word either
/// way, since hex holds no `j`.
pub fn encode_kept(steps: &[Kept]) -> Vec<u8> {
    let mut out = String::new();
    for k in steps {
        out.push_str(&format!("step {} {} {} {} {} {} job {}:{}", k.session, k.root, k.root_start, k.ns, k.asker, k.asker_start, k.job.runner, k.job.job));
        if k.agents {
            out.push_str(" agents");
        }
        for r in &k.readable {
            out.push(' ');
            out.push_str(&wire::hex(r));
        }
        for l in &k.located {
            out.push_str(" L");
            out.push_str(&wire::hex(&l.path));
            if let Some((dev, ino)) = l.ident {
                out.push_str(&format!(":{dev}:{ino}"));
            }
        }
        out.push('\n');
    }
    out.into_bytes()
}

/// The steps in the file's text; a line that is not one is passed by.
pub fn parse_kept(bytes: &[u8]) -> Vec<Kept> {
    let line = |l: &str| -> Option<Kept> {
        let mut w = l.split(' ');
        if w.next()? != "step" {
            return None;
        }
        let session = w.next().filter(|s| wire::session_ok(s))?.to_owned();
        let mut num = || w.next()?.parse::<u64>().ok();
        let (root, root_start, ns, asker, asker_start) = (num()?, num()?, num()?, num()?, num()?);
        let mut w = w.peekable();
        let job = if w.next_if_eq(&"job").is_some() {
            let (runner, jobstr) = w.next()?.split_once(':')?;
            if !wire::job_word_ok(runner) || !wire::job_word_ok(jobstr) {
                return None;
            }
            wire::Job { runner: runner.to_owned(), job: jobstr.to_owned() }
        } else {
            wire::Job::default()
        };
        let agents = w.next_if_eq(&"agents").is_some();
        let (mut readable, mut located) = (Vec::new(), Vec::new());
        for word in w {
            if let Some(rest) = word.strip_prefix('L') {
                let (hexed, ident) = match rest.split_once(':') {
                    Some((h, idents)) => {
                        let (dev, ino) = idents.split_once(':')?;
                        (h, Some((dev.parse().ok()?, ino.parse().ok()?)))
                    }
                    None => (rest, None),
                };
                let path = wire::unhex(hexed).filter(|p| wire::readable_ok(p))?;
                located.push(LocatedFile { path, ident });
            } else {
                readable.push(wire::unhex(word).filter(|p| wire::readable_ok(p))?);
            }
        }
        if readable.len() > wire::MAX_READABLE || located.len() > wire::MAX_LOCATED {
            return None;
        }
        Some(Kept {
            session,
            root: u32::try_from(root).ok()?,
            root_start,
            ns,
            asker: u32::try_from(asker).ok()?,
            asker_start,
            job,
            readable,
            located,
            agents,
        })
    };
    bytes
        .split(|b| *b == b'\n')
        .filter_map(|l| std::str::from_utf8(l).ok().and_then(line))
        .take(MAX_SESSIONS)
        .collect()
}

/// Write the steps to `dir`'s file whole: to a new file, the folder
/// owner's alone, opened without following a link, then renamed over the
/// old one, so a reader finds the old list or the new, never a part.
pub fn save_kept(dir: &Path, steps: &[Kept]) -> io::Result<()> {
    let new = dir.join(format!("{KEPT_FILE}.new"));
    match std::fs::remove_file(&new) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&new)?;
    f.write_all(&encode_kept(steps))?;
    drop(f);
    std::fs::rename(&new, dir.join(KEPT_FILE))
}

/// The steps kept in `dir`'s file, if it is a regular file of `owner`'s
/// that no one else may read or write; otherwise none.
pub fn load_kept(dir: &Path, owner: u32) -> Vec<Kept> {
    let Ok(f) = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(dir.join(KEPT_FILE)) else {
        return Vec::new();
    };
    match f.metadata() {
        Ok(m) if m.is_file() && m.uid() == owner && m.mode() & 0o077 == 0 => {}
        _ => return Vec::new(),
    }
    let mut bytes = Vec::new();
    if f.take(KEPT_MAX).read_to_end(&mut bytes).is_err() {
        return Vec::new();
    }
    parse_kept(&bytes)
}

/// The file, in the socket's folder, that keeps `Sessions::ever_located`
/// across a restart of guardd-linux: every step's own `Kept::located` is a part
/// of what this already held when the step was kept, but a step whose session
/// had already ended by the time of an unplanned restart is in no `Kept` record
/// at all, so a file it located, moved under another name since, would
/// otherwise lose the identity that catches it.
pub const EVER_LOCATED_FILE: &str = "located";
/// The most of it read: `MAX_EVER_LOCATED` lines, each at most `"job "`,
/// two 128-byte words and a `:`, `" L"`, a path of `MAX_READABLE_PATH`
/// bytes hex-encoded (twice as many characters), `:` and two 20-digit
/// numbers, and the newline: about 4,400 bytes a line at the worst, near
/// 18 MiB for `MAX_EVER_LOCATED` of them. 1 MiB is nowhere near enough once
/// paths are realistically long: the file is written oldest first, so a byte
/// cap that truncates the read loses exactly the entries newest, not oldest,
/// named. Comfortably past the worst case, with room to spare, rather than
/// exact, since `job_word_ok`'s own limits on a word's length are not this
/// constant's to track.
const EVER_LOCATED_MAX: u64 = 32 << 20;

/// One line a file: `job RUNNER:JOB LHEX [DEV:INO]`, the job the entry
/// belongs to (a restart must not lose which job an already-ended step's own
/// entry was in, any more than a kept, still open step's own job), then the
/// same `L`-led word `encode_kept` gives a step's own located file, without the
/// step around it. `parse_ever_located` reads a line with no `job` word too,
/// from a daemon older than that word, the job then `wire::Job::default`, so
/// that an upgrade loses nothing. Such a line loads into the default, `unknown`
/// job's own partition, which no real job's own session ever reads (`job_of`'s
/// own doc comment): harmless, since nothing real is denied or granted by it,
/// only ever read back into a partition nothing real consults.
pub fn encode_ever_located(items: &[(wire::Job, LocatedFile)]) -> Vec<u8> {
    let mut out = String::new();
    for (job, l) in items {
        out.push_str(&format!("job {}:{} L", job.runner, job.job));
        out.push_str(&wire::hex(&l.path));
        if let Some((dev, ino)) = l.ident {
            out.push_str(&format!(":{dev}:{ino}"));
        }
        out.push('\n');
    }
    out.into_bytes()
}

/// The files the text gives, a line that is not one passed by, as
/// `parse_kept` already does for a step's own line.
pub fn parse_ever_located(bytes: &[u8]) -> Vec<(wire::Job, LocatedFile)> {
    let line = |l: &str| -> Option<(wire::Job, LocatedFile)> {
        let (job, rest) = match l.strip_prefix("job ") {
            Some(rest) => {
                let (jobpart, rest) = rest.split_once(' ')?;
                let (runner, jobstr) = jobpart.split_once(':')?;
                if !wire::job_word_ok(runner) || !wire::job_word_ok(jobstr) {
                    return None;
                }
                (wire::Job { runner: runner.to_owned(), job: jobstr.to_owned() }, rest)
            }
            None => (wire::Job::default(), l),
        };
        let rest = rest.strip_prefix('L')?;
        let (hexed, ident) = match rest.split_once(':') {
            Some((h, idents)) => {
                let (dev, ino) = idents.split_once(':')?;
                (h, Some((dev.parse().ok()?, ino.parse().ok()?)))
            }
            None => (rest, None),
        };
        let path = wire::unhex(hexed).filter(|p| wire::readable_ok(p))?;
        Some((job, LocatedFile { path, ident }))
    };
    bytes
        .split(|b| *b == b'\n')
        .filter_map(|l| std::str::from_utf8(l).ok().and_then(line))
        .take(MAX_EVER_LOCATED)
        .collect()
}

/// Write `ever_located` to `dir`'s file whole, the same safe way
/// `save_kept` writes its own.
pub fn save_ever_located(dir: &Path, items: &[(wire::Job, LocatedFile)]) -> io::Result<()> {
    let new = dir.join(format!("{EVER_LOCATED_FILE}.new"));
    match std::fs::remove_file(&new) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&new)?;
    f.write_all(&encode_ever_located(items))?;
    drop(f);
    std::fs::rename(&new, dir.join(EVER_LOCATED_FILE))
}

/// The files kept in `dir`'s file, if it is a regular file of `owner`'s
/// that no one else may read or write; otherwise none, the same checks
/// `load_kept` makes of its own file.
pub fn load_ever_located(dir: &Path, owner: u32) -> Vec<(wire::Job, LocatedFile)> {
    let Ok(f) = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(dir.join(EVER_LOCATED_FILE)) else {
        return Vec::new();
    };
    match f.metadata() {
        Ok(m) if m.is_file() && m.uid() == owner && m.mode() & 0o077 == 0 => {}
        _ => return Vec::new(),
    }
    let mut bytes = Vec::new();
    if f.take(EVER_LOCATED_MAX).read_to_end(&mut bytes).is_err() {
        return Vec::new();
    }
    parse_ever_located(&bytes)
}

/// The file, in the socket's folder, that keeps `Sessions::refreshed`
/// across a restart of guardd-linux, the same way `EVER_LOCATED_FILE`
/// keeps `ever_located`: without this, a rotation `remember_identity`
/// caught (a hard link of today's content made under a new name) would be lost
/// across a restart, and the restored step's credential would read clean under
/// that name.
pub const REFRESHED_FILE: &str = "refreshed";
/// The most distinct `(job, path, ident)` tuples `parse_refreshed` ever
/// builds from a file, whatever its own size: `MAX_EVER_LOCATED` distinct
/// paths, each at its own `MAX_REFRESHED_PER_PATH` cap, is the structure's
/// own full worst case, independent of `REFRESHED_MAX`'s byte cap below.
const MAX_REFRESHED_TOTAL: usize = MAX_EVER_LOCATED * MAX_REFRESHED_PER_PATH;
/// The most of the file read: a realistic, not the full combinatorial,
/// worst case. `MAX_REFRESHED_TOTAL`'s own full worst case, at the same
/// per-line size `EVER_LOCATED_MAX` computes from, is past half a
/// gigabyte, only ever reachable by first driving `ever_located` itself
/// to its own, separately capped and separately read 4096 entries across
/// hundreds of distinct genuinely-located paths, not by a flood at a single
/// path; a real job locates a handful of paths, each refreshed at most a
/// handful of times. Reading less than the full worst case here never touches
/// `ever_located`'s own file or its own real entries, only narrows
/// `refreshed`'s own, already narrower limit (see `refreshed`'s own doc
/// comment).
const REFRESHED_MAX: u64 = 64 << 20;

/// One line's own bytes for one `refreshed` entry: `job RUNNER:JOB
/// HEX:DEV:INO`, the job and path a refreshed identity belongs to,
/// then its device and inode: always both, since `remember_identity`
/// never keeps one without an identity. Used, one line at a time, by
/// `encode_refreshed_up_to`, the only writer of them, so a line is
/// always whole: this is never handed a byte budget of its own to cut
/// itself short against.
fn refreshed_line(job: &wire::Job, path: &[u8], dev: u64, ino: u64) -> Vec<u8> {
    let mut line = format!("job {}:{} ", job.runner, job.job).into_bytes();
    line.extend_from_slice(wire::hex(path).as_bytes());
    line.extend_from_slice(format!(":{dev}:{ino}\n").as_bytes());
    line
}

/// The tuples the text gives, a line that is not one passed by, as
/// `parse_ever_located` already does for its own line.
pub fn parse_refreshed(bytes: &[u8]) -> Vec<(wire::Job, Vec<u8>, u64, u64)> {
    let line = |l: &str| -> Option<(wire::Job, Vec<u8>, u64, u64)> {
        let rest = l.strip_prefix("job ")?;
        let (jobpart, rest) = rest.split_once(' ')?;
        let (runner, jobstr) = jobpart.split_once(':')?;
        if !wire::job_word_ok(runner) || !wire::job_word_ok(jobstr) {
            return None;
        }
        let job = wire::Job { runner: runner.to_owned(), job: jobstr.to_owned() };
        let (hexed, rest) = rest.split_once(':')?;
        let (dev, ino) = rest.split_once(':')?;
        let path = wire::unhex(hexed).filter(|p| wire::readable_ok(p))?;
        Some((job, path, dev.parse().ok()?, ino.parse().ok()?))
    };
    bytes
        .split(|b| *b == b'\n')
        .filter_map(|l| std::str::from_utf8(l).ok().and_then(line))
        .take(MAX_REFRESHED_TOTAL)
        .collect()
}

/// Write `refreshed` to `dir`'s file, the same safe way
/// `save_ever_located` writes its own, up to `REFRESHED_MAX`: a line
/// that would push the file past that budget is dropped whole, never
/// written in part. Were every line written with no cap here,
/// `load_refreshed`'s own byte-length read would cut an oversized file back
/// down, and that cut could land mid-number, reading a cut-off inode back as a
/// wrong one that still parses, not as no entry at all. Enforcing the budget
/// here instead, by whole lines, means the file this writes is never too large
/// for `load_refreshed` to read back whole in the first place.
pub fn save_refreshed(dir: &Path, items: &[(wire::Job, Vec<u8>, u64, u64)]) -> io::Result<()> {
    let new = dir.join(format!("{REFRESHED_FILE}.new"));
    match std::fs::remove_file(&new) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&new)?;
    f.write_all(&encode_refreshed_up_to(items, REFRESHED_MAX))?;
    drop(f);
    std::fs::rename(&new, dir.join(REFRESHED_FILE))
}

/// `items`, encoded one line at a time (`refreshed_line`) until the
/// next line would push the total past `max`: that line, and every one
/// after it, is dropped whole, never written in part, so the bytes
/// this gives always end in a whole line's own newline, never mid-way
/// through one. `save_refreshed` calls this with `REFRESHED_MAX`; a
/// test calls it with a small `max` of its own, so the behaviour at the
/// boundary can be checked without writing `REFRESHED_MAX` itself worth
/// of bytes.
fn encode_refreshed_up_to(items: &[(wire::Job, Vec<u8>, u64, u64)], max: u64) -> Vec<u8> {
    let mut out = Vec::new();
    for (job, path, dev, ino) in items {
        let line = refreshed_line(job, path, *dev, *ino);
        if out.len() as u64 + line.len() as u64 > max {
            break;
        }
        out.extend_from_slice(&line);
    }
    out
}

/// The tuples kept in `dir`'s file, if it is a regular file of `owner`'s
/// that no one else may read or write; otherwise none, the same checks
/// `load_ever_located` makes of its own file.
pub fn load_refreshed(dir: &Path, owner: u32) -> Vec<(wire::Job, Vec<u8>, u64, u64)> {
    let Ok(f) = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(dir.join(REFRESHED_FILE)) else {
        return Vec::new();
    };
    match f.metadata() {
        Ok(m) if m.is_file() && m.uid() == owner && m.mode() & 0o077 == 0 => {}
        _ => return Vec::new(),
    }
    let mut bytes = Vec::new();
    if f.take(REFRESHED_MAX).read_to_end(&mut bytes).is_err() {
        return Vec::new();
    }
    parse_refreshed(&bytes)
}

/// The socket itself. Only the daemon on Linux serves it; the rest is
/// built and tested on every system, with the asker's credentials given by
/// the caller there.
pub mod socket {
    use std::io::{self, Read, Write};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::sync::mpsc;
    use std::time::Duration;

    use super::Msg;
    use crate::wire::{self, Request};

    /// How long a connection may take to send its request.
    const READ_WAIT: Duration = Duration::from_secs(2);
    /// How long what a peer sent past its request, or all an unauthorised
    /// peer sent, is waited for before the connection is closed.
    const DRAIN_WAIT: Duration = Duration::from_millis(200);
    /// How long `serve` waits after `accept` fails, so an error that
    /// persists neither spins a core nor floods the log.
    const ACCEPT_PAUSE: Duration = Duration::from_millis(100);
    /// How long the worker may take to answer.
    const ANSWER_WAIT: Duration = Duration::from_secs(5);

    /// What the account socket asks the worker: whether the asking process
    /// is in no session, or to open or end its account's job record.
    pub enum Ask {
        InNoSession,
        JobStart { runner: String, job: String },
        JobEnd { runner: String, job: String },
    }

    /// A request for the worker from the account socket, with where its
    /// reply goes: `ok`, or a reply to send as it is.
    pub struct AccountAsked {
        pub pid: u32,
        pub uid: u32,
        pub ask: Ask,
        pub reply: mpsc::SyncSender<Vec<u8>>,
    }

    /// A request for the worker, with where its reply goes.
    pub struct Asked {
        /// The asking process, as the kernel gave it for the connection.
        pub pid: u32,
        pub request: Request,
        pub reply: mpsc::SyncSender<Vec<u8>>,
    }

    /// Whether each folder from `/` down to `folder`, every link resolved,
    /// is root's or `owner`'s, and none may be written by another account
    /// but a sticky one, such as `/tmp`, where another account may add
    /// names but not rename or remove what it does not own, so nothing could
    /// put another folder or socket in the path.
    pub(crate) fn chain_is_owners(folder: &Path, owner: u32) -> io::Result<()> {
        const STICKY: u32 = 0o1000;
        let real = std::fs::canonicalize(folder)?;
        for at in real.ancestors() {
            let m = std::fs::symlink_metadata(at)?;
            if !m.is_dir() || (m.uid() != 0 && m.uid() != owner) || (m.mode() & 0o022 != 0 && m.mode() & STICKY == 0) {
                return Err(io::Error::other(format!("{} may be written by others, so a socket below it is not safe", at.display())));
            }
        }
        Ok(())
    }

    /// Listen at `path`, in a folder made `owner`'s alone, or found so:
    /// root's, for the daemon, reached through folders only root or the
    /// owner may write. A socket already there that answers is another
    /// daemon's, which is left as it is; one that does not is removed first.
    pub fn listen(path: &str, owner: u32) -> io::Result<UnixListener> {
        let path = Path::new(path);
        let folder = path.parent().filter(|p| p.is_absolute()).ok_or_else(|| io::Error::other("the socket's path is not absolute"))?;
        chain_is_owners(folder.parent().ok_or_else(|| io::Error::other("the socket's folder has no parent"))?, owner)?;
        match std::fs::symlink_metadata(folder) {
            Ok(m) => {
                if !m.is_dir() || m.uid() != owner || m.mode() & 0o077 != 0 {
                    return Err(io::Error::other(format!("{} is not a folder its owner's alone", folder.display())));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => std::fs::DirBuilder::new().mode(0o700).create(folder)?,
            Err(e) => return Err(e),
        }
        if std::fs::symlink_metadata(path).is_ok() {
            if UnixStream::connect(path).is_ok() {
                return Err(io::Error::other(format!("another guardd-linux answers at {}", path.display())));
            }
            std::fs::remove_file(path)?;
        }
        let l = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(l)
    }

    /// Listen at `path` for any account (`account.rs`): in a folder made
    /// `owner`'s, root's for the daemon, mode 755, or found so and writable
    /// by no one else, reached through folders only root or `owner` may
    /// write, the socket mode 666,
    /// since connecting needs write permission on it (`unix(7)`). A socket
    /// already there that answers is another daemon's, left as it is.
    pub fn listen_open(path: &str, owner: u32) -> io::Result<UnixListener> {
        let path = Path::new(path);
        let folder = path.parent().filter(|p| p.is_absolute()).ok_or_else(|| io::Error::other("the socket's path is not absolute"))?;
        chain_is_owners(folder.parent().ok_or_else(|| io::Error::other("the socket's folder has no parent"))?, owner)?;
        match std::fs::symlink_metadata(folder) {
            Ok(m) => {
                if !m.is_dir() || m.uid() != owner || m.mode() & 0o022 != 0 {
                    return Err(io::Error::other(format!("{} is not a folder of its owner's that no one else may write", folder.display())));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new().mode(0o755).create(folder)?;
                std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o755))?;
            }
            Err(e) => return Err(e),
        }
        if std::fs::symlink_metadata(path).is_ok() {
            if UnixStream::connect(path).is_ok() {
                return Err(io::Error::other(format!("another guardd-linux answers at {}", path.display())));
            }
            std::fs::remove_file(path)?;
        }
        let l = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
        Ok(l)
    }

    /// The process at the other end, and its user, as the kernel recorded
    /// them when it connected.
    #[cfg(target_os = "linux")]
    pub fn peer(s: &UnixStream) -> io::Result<(u32, u32)> {
        use std::os::fd::AsRawFd;
        let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: fills a ucred this function owns, of the length given.
        let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut cred as *mut libc::ucred).cast(), &mut len) };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((u32::try_from(cred.pid).unwrap_or(0), cred.uid))
    }

    /// The process at the other end, its user and its group, as the kernel
    /// recorded them when it connected.
    #[cfg(target_os = "linux")]
    pub fn peer_full(s: &UnixStream) -> io::Result<(u32, u32, u32)> {
        use std::os::fd::AsRawFd;
        let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: fills a ucred this function owns, of the length given.
        let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut cred as *mut libc::ucred).cast(), &mut len) };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((u32::try_from(cred.pid).unwrap_or(0), cred.uid, cred.gid))
    }

    /// Write the reply, then end the connection cleanly: shut the write
    /// side, so the peer reads the reply and then the end of the file, and
    /// read and throw away, never parse, what the peer sent and was not
    /// read, at most `wire::MAX_REQUEST` bytes and for at most
    /// `DRAIN_WAIT` in all, one deadline for the whole drain, so a peer that
    /// trickles a byte at a time cannot stretch it. Closed with it unread, the
    /// peer's read of the reply would end in a reset on Linux.
    pub(crate) fn finish(mut s: UnixStream, reply: &[u8]) -> io::Result<()> {
        s.set_write_timeout(Some(READ_WAIT))?;
        s.write_all(reply)?;
        s.shutdown(std::net::Shutdown::Write)?;
        let deadline = std::time::Instant::now() + DRAIN_WAIT;
        let mut sink = [0u8; 4096];
        let mut left = wire::MAX_REQUEST;
        while left > 0 {
            let wait = deadline.saturating_duration_since(std::time::Instant::now());
            if wait.is_zero() || s.set_read_timeout(Some(wait)).is_err() {
                break;
            }
            match s.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(n) => left = left.saturating_sub(n),
            }
        }
        Ok(())
    }

    /// Answer a peer refused before anything it sent is read, without
    /// waiting: the reply written if the socket takes it at once, then
    /// closed, with no drain. For the account socket's accept loop, which
    /// must never wait on a peer.
    pub(crate) fn refuse_now(s: UnixStream, reply: &[u8]) {
        let _ = s.set_nonblocking(true);
        let _ = (&s).write(reply);
        let _ = s.shutdown(std::net::Shutdown::Both);
    }

    /// Serve one connection: read its request, at most `wire::MAX_REQUEST`
    /// bytes and for at most `READ_WAIT`, hand it to the worker, and write
    /// the worker's reply. Only `owner`, root for the daemon, may ask: from
    /// any other, nothing is parsed or reaches the worker.
    fn serve_one(mut s: UnixStream, worker: &mpsc::Sender<Msg>, peer: &dyn Fn(&UnixStream) -> io::Result<(u32, u32)>, owner: u32) -> io::Result<()> {
        let (pid, uid) = peer(&s)?;
        if uid != owner {
            return finish(s, &wire::error_reply("only root may ask"));
        }
        s.set_read_timeout(Some(READ_WAIT))?;
        let mut buf = Vec::new();
        (&mut s).take(wire::MAX_REQUEST as u64 + 1).read_to_end(&mut buf)?;
        let request = match wire::parse_request(&buf) {
            Ok(r) => r,
            Err(why) => return finish(s, &wire::error_reply(why)),
        };
        let (tx, rx) = mpsc::sync_channel(1);
        if worker.send(Msg::Control(Asked { pid, request, reply: tx })).is_err() {
            return finish(s, &wire::error_reply("guardd-linux is stopping"));
        }
        let reply = rx.recv_timeout(ANSWER_WAIT).unwrap_or_else(|_| wire::error_reply("guardd-linux did not answer in time"));
        finish(s, &reply)
    }

    /// Serve connections one at a time, for as long as the listener lasts.
    /// Only root reaches the socket, so one slow asker holds up only root's
    /// own requests, each for at most `READ_WAIT`.
    pub fn serve(
        listener: UnixListener,
        worker: mpsc::Sender<Msg>,
        peer: impl Fn(&UnixStream) -> io::Result<(u32, u32)>,
        owner: u32,
        failed: impl Fn(String),
    ) {
        let mut failing = 0u32;
        for s in listener.incoming() {
            match s {
                Ok(s) => {
                    failing = 0;
                    if let Err(e) = serve_one(s, &worker, &peer, owner) {
                        failed(format!("a request on the control socket failed: {e}"));
                    }
                }
                Err(e) => {
                    // The first failure of a run said, then the 2nd, 4th, 8th...
                    failing = failing.saturating_add(1);
                    if failing.is_power_of_two() {
                        failed(format!("the control socket could not accept, {failing} times in a row: {e}"));
                    }
                    std::thread::sleep(ACCEPT_PAUSE);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decide;
    use model::{AgentKind, Outer, ProcessToken};

    fn located_file(path: &[u8], ident: Option<(u64, u64)>) -> LocatedFile {
        LocatedFile { path: path.to_vec(), ident }
    }

    fn tag(session: &str, outer: Option<&str>) -> AgentTag {
        AgentTag {
            kind: if outer.is_some() { AgentKind::InstallScript } else { AgentKind::CiStep },
            session: session.into(),
            root_token: ProcessToken::default(),
            outer: outer.map(|o| Outer { kind: AgentKind::CiStep, session: o.into(), outside: None }),
        }
    }

    #[test]
    fn refusals_are_kept_by_session_and_a_scripts_inside_by_the_step() {
        let mut s = Sessions::default();
        s.add("200.3", 100, 7, wire::Job::default(), vec![b"/w/_temp/step.sh".to_vec()], Vec::new(), false);
        assert_eq!(s.readable("200.3"), [b"/w/_temp/step.sh".to_vec()]);
        assert!(s.readable("500.1").is_empty(), "a script's session inside it keeps nothing readable");
        s.refused(&tag("200.3", None), "R-026", "/usr/bin/cat", b"/w/_temp/x");
        s.refused(&tag("500.1", Some("200.3")), "R-026", "/usr/bin/sh", b"/w/_temp/step.sh");
        s.refused(&tag("500.1", Some("200.3")), "R-001", "/usr/bin/sh", b"/home/runner/.ssh/id");
        s.refused(&tag("900.1", None), "R-026", "/usr/bin/cat", b"/w/_temp/x");
        let sum = s.summary("200.3", "enforce").expect("a record");
        assert_eq!((sum.total, sum.by_rule.clone()), (3, vec![("R-001".to_owned(), 1), ("R-026".to_owned(), 2)]));
        assert_eq!(sum.shown.len(), 3);
        assert_eq!(s.end("200.3", "enforce"), Some(sum));
        assert_eq!(s.summary("200.3", "enforce"), None);
        assert_eq!(s.len(), 0);
    }

    /// A file an environment variable located in one session is remembered for
    /// the rest of the job, not just that session's own record, so a later,
    /// unrelated session's open of it, by the same path or a rename to a
    /// new one with the same identity, is refused too, as the step that
    /// located it is still refused the same file after its own session
    /// has ended.
    #[test]
    fn ever_located_outlives_the_session_that_located_it_and_reaches_every_other() {
        let mut s = Sessions::default();
        let job = wire::Job::default();
        let aws = located_file(b"/home/runner/.aws/ci-credentials", Some((64, 9001)));
        s.add("200.3", 100, 7, job.clone(), Vec::new(), vec![aws.clone()], false);
        assert_eq!(s.ever_located_for(&job), std::slice::from_ref(&aws));
        s.end("200.3", "enforce");
        assert_eq!(s.ever_located_for(&job), std::slice::from_ref(&aws), "still remembered once the session that located it has ended");
        // A later, wholly unrelated session's own open, of the same job,
        // is judged against it too: `ever_located` does not scope by
        // session at all, only by job.
        s.add("900.1", 9, 1, job.clone(), Vec::new(), Vec::new(), false);
        assert_eq!(s.ever_located_for(&job), std::slice::from_ref(&aws));
    }

    /// Each distinct `(job, file)` pair is remembered once, however many
    /// sessions locate the same one, and the oldest, of any job, is
    /// dropped past the cap so a long-lived daemon does not grow without
    /// end.
    #[test]
    fn ever_located_is_deduped_and_capped() {
        let mut s = Sessions::default();
        let job = wire::Job::default();
        let a = located_file(b"/home/runner/.aws/ci-credentials", Some((64, 1)));
        s.add("1.1", 1, 1, job.clone(), Vec::new(), vec![a.clone()], false);
        s.add("2.1", 2, 1, job.clone(), Vec::new(), vec![a.clone()], false);
        assert_eq!(s.ever_located_all(), std::slice::from_ref(&a));
        for i in 0..MAX_EVER_LOCATED {
            s.add(&format!("{}.1", i + 3), i as u32 + 3, 1, job.clone(), Vec::new(), vec![located_file(format!("/l/{i}").as_bytes(), None)], false);
        }
        assert_eq!(s.ever_located_all().len(), MAX_EVER_LOCATED);
        assert!(!s.ever_located_all().contains(&a), "the oldest, named first, is the one dropped");
    }

    /// Once a path's own entry in `ever_located` ages out past the cap,
    /// with no other entry left for that same `(job, path)` pair, and
    /// no still-open session's own record naming that path either, its
    /// own bucket in `refreshed` is pruned too, rather than outliving
    /// the path it is keyed to. The step that located it must have
    /// ended first: while it is still open, its own record alone keeps
    /// the bucket alive regardless of `ever_located`
    /// (`a_still_open_steps_rotation_survives_a_flood_that_ages_its_path_out_of_ever_located`).
    #[test]
    fn a_paths_refreshed_bucket_is_pruned_once_ever_located_ages_it_out_and_the_step_has_ended() {
        let mut s = Sessions::default();
        let job = wire::Job::default();
        let a = located_file(b"/home/runner/.aws/ci-credentials", Some((64, 1)));
        s.add("1.1", 1, 1, job.clone(), Vec::new(), vec![a.clone()], false);
        s.remember_identity(&job, b"/home/runner/.aws/ci-credentials", (64, 2));
        assert_eq!(s.refreshed_entries().len(), 1, "the rotation's own entry, before the eviction");
        s.end("1.1", "enforce");
        for i in 0..MAX_EVER_LOCATED {
            s.add(&format!("{}.1", i + 3), i as u32 + 3, 1, job.clone(), Vec::new(), vec![located_file(format!("/l/{i}").as_bytes(), None)], false);
        }
        assert!(!s.ever_located_all().contains(&a), "the original entry aged out of ever_located");
        // The rotation's own bucket is gone too, not left to outlive
        // the path it belonged to.
        assert!(s.refreshed_entries().is_empty(), "the bucket keyed to the now-evicted path does not outlive it");
        // A fresh remember_identity for the same path, now untracked,
        // adds nothing either.
        assert_eq!(s.remember_identity(&job, b"/home/runner/.aws/ci-credentials", (64, 2)), Remembered::Nothing);
    }

    /// A session's own record of what it located is read on its own account,
    /// not only through `ever_located`, so a flood of other sessions' distinct
    /// files, which ages entries out of the shared, capped list oldest first,
    /// can never evict a still-open session's own protection, only ever
    /// the shared copy of it kept for after the session ends.
    #[test]
    fn a_sessions_own_located_outlives_a_flood_that_evicts_the_shared_copy() {
        let mut s = Sessions::default();
        let job = wire::Job::default();
        let aws = located_file(b"/home/runner/.aws/ci-credentials", Some((64, 9001)));
        s.add("200.3", 100, 7, job.clone(), Vec::new(), vec![aws.clone()], false);
        assert_eq!(s.located(&tag("200.3", None)), std::slice::from_ref(&aws));
        for i in 0..MAX_EVER_LOCATED {
            s.add(&format!("{}.1", i + 3), i as u32 + 3, 1, job.clone(), Vec::new(), vec![located_file(format!("/l/{i}").as_bytes(), None)], false);
        }
        assert!(!s.ever_located_all().contains(&aws), "the flood evicted the shared, capped copy");
        assert_eq!(s.located(&tag("200.3", None)), std::slice::from_ref(&aws), "the session's own record never ages at all");
        assert!(s.located(&tag("nope.1", None)).is_empty(), "no record of this session at all");
    }

    /// Publishing `ever_located_all` alone to the watchdog's fail-closed
    /// path, with no still-open record joined in, lets the same flood
    /// that the previous test shows cannot touch a still-open session's
    /// own live protection still silently strip it of the fail-closed
    /// path's own protection, which reads nothing but what was
    /// published: a late open answered from that bare union alone would
    /// wrongly allow exactly what the live decision path, reading the
    /// session's own record too, still correctly refuses. `protected_union`
    /// closes that by joining every open record's own located files in
    /// before publishing, proven here by judging a late open of a
    /// still-open step's own file against each of the two candidate
    /// unions in turn, before and after a flood large enough to evict
    /// its entry from the shared, capped list.
    #[test]
    fn protected_union_keeps_a_still_open_steps_file_refused_on_the_late_path_through_a_flood() {
        let mut s = Sessions::default();
        let job = wire::Job::default();
        // A bare path under no other rule's own place (never `.aws`,
        // which R-001 already protects regardless of R-032's own
        // lists), so a refusal here can only be R-032's own.
        let real = located_file(b"/home/runner/creds", Some((64, 9001)));
        s.add("200.3", 100, 7, job.clone(), Vec::new(), vec![real.clone()], false);
        let path: &[u8] = b"/home/runner/creds";
        let late = |located: &[LocatedFile]| decide::late_open(Some(path), Some((64, 9001)), None, &[], located);
        assert_eq!(late(&s.protected_union()), decide::Late::Refuse, "refused on the late path before the flood");
        for i in 0..MAX_EVER_LOCATED {
            s.add(&format!("{}.1", i + 3), i as u32 + 3, 1, job.clone(), Vec::new(), vec![located_file(format!("/l/{i}").as_bytes(), None)], false);
        }
        assert!(!s.ever_located_all().contains(&real), "the flood evicted the shared, capped copy");
        assert_eq!(
            late(&s.ever_located_all()),
            decide::Late::Allow,
            "the bare union, with no open record joined in: the flood alone turns a late refusal into a wrong allow"
        );
        assert_eq!(
            late(&s.protected_union()),
            decide::Late::Refuse,
            "protected_union still refuses: the still-open session's own record keeps it in the published union too"
        );
    }

    /// `protected_union` keeps every distinct identity a path has ever
    /// had, never collapsing several down to one entry a path the way
    /// `mark_paths_after_restart` safely does for marking alone
    /// (`protected_union`'s own doc comment): a hard link made under a
    /// new name to a file carrying a rotation's own identity is matched
    /// by that identity, never by its own, different path, so deduping
    /// the union by path, rather than keeping every identity, would
    /// drop exactly the identity such a link needs matched, even though
    /// the path it shares with the genuine credential is still covered.
    #[test]
    fn protected_union_keeps_a_hard_links_identity_distinct_from_its_paths_genuine_one() {
        let mut s = Sessions::default();
        let job = wire::Job::default();
        // A bare path under no other rule's own place, as above, so a
        // refusal here can only be R-032's own.
        let path: &[u8] = b"/home/runner/creds";
        let real = located_file(path, Some((64, 9001)));
        s.add("300.1", 100, 7, job.clone(), Vec::new(), vec![real.clone()], false);
        assert_eq!(s.remember_identity(&job, path, (64, 9002)), Remembered::Added, "a later rotation at the same path is tracked too, beside the genuine identity");
        // The rotated file's content, carrying the identity just
        // remembered, is given a different name: a hard link, never the
        // credential's own path.
        let link: &[u8] = b"/home/runner/creds.link";
        let late = decide::late_open(Some(link), Some((64, 9002)), None, &[], &s.protected_union());
        assert_eq!(late, decide::Late::Refuse, "the hard link is refused by the rotation's own identity, not by its own, different path");
    }

    /// A path's own `refreshed` bucket, the rotation it holds included, is not
    /// pruned the moment `ever_located` no longer holds any entry for that
    /// path, while an open step still relies on the path through its own
    /// record: else a flood of other, unrelated locating elsewhere, large
    /// enough to age the path out of `ever_located`, could silently strip an
    /// open step of a rotation genuinely protecting it, with nothing wrong done
    /// by that step at all. The live gate `remember_identity` answers the same
    /// question, so a fresh rotation recorded after such a flood is still
    /// accepted too, not refused as untracked.
    #[test]
    fn a_still_open_steps_rotation_survives_a_flood_that_ages_its_path_out_of_ever_located() {
        let mut s = Sessions::default();
        let job = wire::Job::default();
        let real = located_file(b"/home/runner/creds", Some((64, 1)));
        s.add("1.1", 1, 1, job.clone(), Vec::new(), vec![real.clone()], false);
        assert_eq!(s.remember_identity(&job, b"/home/runner/creds", (64, 2)), Remembered::Added, "the rotation, recorded while the step is open");
        // A flood of other, unrelated opens, enough to push the step's
        // own path out of the shared, capped list: never by the
        // flood's own path.
        for i in 0..MAX_EVER_LOCATED {
            s.add(&format!("{}.1", i + 3), i as u32 + 3, 1, job.clone(), Vec::new(), vec![located_file(format!("/l/{i}").as_bytes(), None)], false);
        }
        assert!(!s.ever_located_all().contains(&real), "the flood evicted the shared, capped copy of the step's own original entry");
        // The step is still open: its own record still names the path,
        // so the rotation protecting it must still stand.
        assert!(
            s.ever_located_for(&job).contains(&located_file(b"/home/runner/creds", Some((64, 2)))),
            "the rotation is not silently stripped while the step it protects is still open"
        );
        assert_eq!(
            s.remember_identity(&job, b"/home/runner/creds", (64, 3)),
            Remembered::Added,
            "the live gate still accepts a fresh rotation for a step that is still open"
        );
    }

    /// `add_evicting` inserts its own `Record` into `self.records`
    /// before looping over its own located files, so
    /// `located_still_open` sees a path this very call locates as open
    /// from the start of the call, not only once it returns. Proven
    /// live, not merely defensive: an ended step's
    /// own rotation at a path that is also `ever_located`'s own oldest
    /// entry survives an eviction this very call makes for one of ITS
    /// OWN located files, because its own record already names the
    /// evicted path by the time the eviction is judged. Reverting just
    /// the reorder (inserting the record after the loop instead) makes
    /// this fail: the live step's own record is not there yet when the
    /// eviction happens, `ever_located` holds nothing else for the
    /// path either (the entry being evicted is the only one), so
    /// `still_needed` wrongly reads false and the rotation is pruned.
    #[test]
    fn a_live_opens_own_eviction_of_its_own_paths_oldest_entry_does_not_prune_its_own_rotation() {
        let mut s = Sessions::default();
        let job = wire::Job::default();
        let p2 = b"/home/runner/creds".to_vec();
        // Step X locates P2 first, so (job, P2) becomes `ever_located`'s
        // own oldest entry, and records a rotation for it, then ends:
        // `ever_located`'s own entry, not X's record, is what keeps the
        // bucket needed from here on.
        s.add("1.1", 1, 1, job.clone(), Vec::new(), vec![located_file(&p2, Some((64, 1)))], false);
        assert_eq!(s.remember_identity(&job, &p2, (64, 2)), Remembered::Added, "the rotation, recorded while X is open");
        s.end("1.1", "enforce");
        // Fill the rest of `ever_located` with unrelated entries, so
        // (job, P2) stays the oldest, about to be evicted by the very
        // next new entry, without being evicted yet itself.
        for i in 0..(MAX_EVER_LOCATED - 1) {
            s.add(&format!("{}.1", i + 3), i as u32 + 3, 1, job.clone(), Vec::new(), vec![located_file(format!("/l/{i}").as_bytes(), None)], false);
        }
        assert!(
            s.ever_located_all().contains(&located_file(&p2, Some((64, 1)))),
            "P2's own original entry has not been evicted yet: the shared list is exactly at its own cap, P2 still its oldest"
        );
        assert_eq!(s.refreshed_entries().len(), 1, "the rotation's own bucket still stands, before Y's own open");
        // A live step Y locates a fresh path (P1) and, at the same
        // open, a decoy at P2 itself (the real file's own path,
        // replaced since X ended, so a different identity): remembering
        // P1 evicts (job, P2)'s own original entry, since the list is
        // at its cap and P2 is the oldest, in the very same `add` call
        // that also names P2 among what Y itself located.
        let p1 = b"/home/runner/fresh".to_vec();
        let decoy = located_file(&p2, Some((64, 99)));
        s.add("y.1", 9000, 1, job.clone(), Vec::new(), vec![located_file(&p1, None), decoy], false);
        assert!(!s.ever_located_all().contains(&located_file(&p2, Some((64, 1)))), "P2's own original entry was evicted to make room for P1");
        assert_eq!(s.refreshed_entries().len(), 1, "the rotation survives: Y's own record already named P2 when the eviction was judged");
        assert!(s.ever_located_for(&job).contains(&located_file(&p2, Some((64, 2)))), "the rotation is still refused");
    }

    /// Were the identity kept for a path replaced in place, a step could move
    /// the real credential aside, put a decoy in its place, and open the decoy
    /// once: the refusal itself would replace the real credential's own
    /// identity with the decoy's, reading the real one clean under its new name
    /// for the rest of the job. Remembering a second identity at the same path
    /// adds it beside the first, never instead of it: both
    /// the real credential's original inode and the decoy's are still
    /// matched after the "refresh".
    #[test]
    fn remembering_a_second_identity_at_a_path_never_erases_the_first() {
        let mut s = Sessions::default();
        let job = wire::Job::default();
        let real = located_file(b"/home/runner/creds", Some((64, 1)));
        s.add("1.1", 1, 1, job.clone(), Vec::new(), vec![real.clone()], false);
        // The decoy's own open, at the same path, with its own, different
        // identity.
        s.remember_identity(&job, b"/home/runner/creds", (64, 2));
        let both = s.ever_located_for(&job);
        assert!(both.contains(&real), "the real credential's original identity is still there");
        assert!(both.contains(&located_file(b"/home/runner/creds", Some((64, 2)))), "the decoy's own identity is there too");
        assert_eq!(both.len(), 2, "added beside the first, not instead of it");
        // A session's own record keeps what it resolved when it opened;
        // `protected` still catches the real credential's own identity
        // through `ever_located_for` too, so this is not a gap
        // (`decide::protected`'s own doc comment on `own_located`).
        assert_eq!(s.located(&tag("1.1", None)), [real]);
        // A path never located at all is never added by remembering.
        s.remember_identity(&job, b"/home/runner/never-located", (64, 3));
        assert_eq!(s.ever_located_for(&job).len(), 2);
    }

    /// Moving the real credential aside, then opening a fresh decoy at its
    /// original path about `MAX_EVER_LOCATED` times over, each refused, would
    /// evict the real credential's own original identity from one list both
    /// kinds of entry shared, oldest dropped first regardless of which path or
    /// job it belonged to, so a later step reading the moved file under its new
    /// name would find it clean. Keeping `remember_identity`'s own appends in
    /// their own bucket a path at a time (`refreshed`) means a flood at one
    /// path, however large, never reaches the real entry at all: it lives in
    /// `ever_located`, untouched by anything `remember_identity` does.
    #[test]
    fn flooding_one_path_with_refreshed_identities_never_evicts_the_real_one_there() {
        let mut s = Sessions::default();
        let job = wire::Job::default();
        let real = located_file(b"/home/runner/creds", Some((64, 1)));
        s.add("1.1", 1, 1, job.clone(), Vec::new(), vec![real.clone()], false);
        // Far more refused decoys at the same path than `MAX_EVER_LOCATED`
        // itself, which is how many would evict the real entry from one shared
        // list.
        for i in 0..(MAX_EVER_LOCATED + 500) {
            s.remember_identity(&job, b"/home/runner/creds", (64, 100 + i as u64));
        }
        let all = s.ever_located_for(&job);
        assert!(all.contains(&real), "the real credential's own original identity, untouched by the flood");
        assert_eq!(all.len(), 1 + MAX_REFRESHED_PER_PATH, "the path's own bucket of refreshed identities is capped");
        assert!(
            all.contains(&located_file(b"/home/runner/creds", Some((64, 100)))),
            "the earliest identity recorded in the bucket, the likeliest to be a genuine rotation, survives the flood too"
        );
        // A different path, in the same job, is unaffected: its own
        // bucket is entirely separate.
        let other = located_file(b"/home/runner/other-creds", Some((9, 1)));
        s.add("2.1", 2, 1, job.clone(), Vec::new(), vec![other.clone()], false);
        assert!(s.ever_located_for(&job).contains(&other));
    }

    /// Protecting only a path's own earliest entries from eviction, and
    /// dropping the oldest of the rest once the bucket is full, would not do: a
    /// flood of decoys opened before a genuine rotation ever happened at the
    /// path would fill those earliest, protected slots with decoys instead, so
    /// the genuine rotation, arriving after them, would itself be among "the
    /// rest" and still be evicted by a large enough flood afterwards.
    /// Never evicting anything already in the bucket, whichever side of
    /// it a flood comes from, closes that: the genuine rotation
    /// survives decoys before it, decoys after it, or both together.
    #[test]
    fn a_genuine_rotation_survives_decoys_both_before_and_after_it_in_the_same_bucket() {
        let mut s = Sessions::default();
        let job = wire::Job::default();
        let real = located_file(b"/home/runner/creds", Some((64, 1)));
        s.add("1.1", 1, 1, job.clone(), Vec::new(), vec![real.clone()], false);
        // Decoys first, standing in for an attacker who knows an
        // earlier defence protected only a bucket's own earliest
        // entries, and floods ahead of the genuine rotation so it
        // never lands in one of those.
        for i in 0..8u64 {
            assert_eq!(s.remember_identity(&job, b"/home/runner/creds", (64, 1000 + i)), Remembered::Added);
        }
        let rotation = (64, 2);
        assert_eq!(s.remember_identity(&job, b"/home/runner/creds", rotation), Remembered::Added, "the genuine rotation, recorded after the decoys");
        // Decoys after it too, far past the bucket's own cap.
        for i in 0..(MAX_REFRESHED_PER_PATH as u64 * 10) {
            s.remember_identity(&job, b"/home/runner/creds", (64, 2000 + i));
        }
        assert!(
            s.ever_located_for(&job).contains(&located_file(b"/home/runner/creds", Some(rotation))),
            "the genuine rotation is never evicted, whichever side of it in the sequence the flood comes from"
        );
    }

    /// Once a bucket first reaches its own cap, it is said once, not on
    /// every single identity past it; and past the cap nothing more is
    /// ever added, the identity that reaches the cap included.
    #[test]
    fn a_bucket_reaching_its_cap_is_signalled_once_and_never_grows_past_it() {
        let mut s = Sessions::default();
        let job = wire::Job::default();
        let real = located_file(b"/home/runner/creds", Some((64, 1)));
        s.add("1.1", 1, 1, job.clone(), Vec::new(), vec![real], false);
        for i in 0..MAX_REFRESHED_PER_PATH {
            let remembered = s.remember_identity(&job, b"/home/runner/creds", (64, 100 + i as u64));
            assert_eq!(remembered, Remembered::Added, "short of the cap at identity {i}");
        }
        assert_eq!(
            s.remember_identity(&job, b"/home/runner/creds", (64, 9000)),
            Remembered::BucketFull,
            "the cap is reached for the first time here, this identity itself not added"
        );
        assert_eq!(s.remember_identity(&job, b"/home/runner/creds", (64, 9001)), Remembered::Nothing, "said once, not again, and still nothing is added");
        assert_eq!(s.ever_located_for(&job).len(), 1 + MAX_REFRESHED_PER_PATH, "the two identities offered past the cap never grew the bucket");
    }

    /// A refused open of the real, unmodified file, whose identity is the one
    /// `ever_located` already resolved it to, must not append a
    /// redundant copy of that same identity into `refreshed`: there is
    /// nothing new in it, and appending would cost a slot in the
    /// bucket, and a save, for no reason.
    #[test]
    fn refusing_the_real_files_own_unchanged_identity_again_adds_nothing() {
        let mut s = Sessions::default();
        let job = wire::Job::default();
        let real = located_file(b"/home/runner/creds", Some((64, 1)));
        s.add("1.1", 1, 1, job.clone(), Vec::new(), vec![real.clone()], false);
        assert_eq!(s.remember_identity(&job, b"/home/runner/creds", (64, 1)), Remembered::Nothing, "the same identity ever_located already holds");
        assert_eq!(s.ever_located_for(&job), [real], "nothing was added to the refreshed bucket");
    }

    /// A script's or an agent's own session, started inside a CI step, has no
    /// record of its own under its own session name, so `job_of` and `located`
    /// must read the step's own record (`tag.outer`) in that case, the same
    /// fallback `refused` already makes. The tests above give an install script
    /// the same session name as its own outer step, which masks this: here the
    /// two names genuinely differ, as they always do for a real script or agent
    /// session.
    #[test]
    fn job_of_and_located_fall_through_to_the_outer_step_when_the_inner_session_has_no_record_of_its_own() {
        let mut s = Sessions::default();
        let job = wire::Job { runner: "runner-1".into(), job: "7.1.build".into() };
        let aws = located_file(b"/home/runner/.aws/ci-credentials", Some((64, 9001)));
        s.add("200.3", 100, 7, job.clone(), Vec::new(), vec![aws.clone()], false);
        // An install script's own session, inside the step, under its
        // own, different name: no record of "500.1" itself exists.
        let inner = tag("500.1", Some("200.3"));
        assert_eq!(s.job_of(&inner), job, "the step's own job, not the default unknown job");
        assert_eq!(s.located(&inner), std::slice::from_ref(&aws), "the step's own located files, not none at all");
        // A tag with no outer at all, and no record of its own, still
        // gets the default job and no located files, never a crash.
        let orphan = tag("900.1", None);
        assert_eq!(s.job_of(&orphan), wire::Job::default());
        assert!(s.located(&orphan).is_empty());
    }

    /// A session's own open decision only ever reads its own job's own
    /// entries. The same path, the same identity even, located by two
    /// different jobs, never crosses from one to the other.
    #[test]
    fn ever_located_for_never_crosses_jobs() {
        let mut s = Sessions::default();
        let (job_a, job_b) = (wire::Job { runner: "runner-a".into(), job: "1.1.build".into() }, wire::Job { runner: "runner-b".into(), job: "2.1.build".into() });
        let f = located_file(b"/home/runner/creds", Some((64, 9001)));
        s.add("1.1", 1, 1, job_a.clone(), Vec::new(), vec![f.clone()], false);
        assert_eq!(s.ever_located_for(&job_a), std::slice::from_ref(&f));
        assert!(s.ever_located_for(&job_b).is_empty(), "job B never locates this file; job A's own entry must not reach it");
        s.add("2.1", 2, 1, job_b.clone(), Vec::new(), vec![f.clone()], false);
        assert_eq!(s.ever_located_for(&job_b), std::slice::from_ref(&f));
        assert_eq!(s.ever_located_for(&job_a), std::slice::from_ref(&f), "job A's own entry is unaffected by job B's own, separate one");
        assert_eq!(s.ever_located_all().len(), 2, "both jobs' entries together, for the fail-closed path alone");
    }

    /// `end_job` clears only the job named, never another job's,
    /// active or ended, on the same daemon.
    #[test]
    fn end_job_clears_only_the_job_named() {
        let mut s = Sessions::default();
        let (job_a, job_b) = (wire::Job { runner: "runner-a".into(), job: "1.1.build".into() }, wire::Job { runner: "runner-b".into(), job: "2.1.build".into() });
        let aws = located_file(b"/home/runner/.aws/ci-credentials", Some((64, 9001)));
        s.add("200.3", 100, 7, job_a.clone(), Vec::new(), vec![aws.clone()], false);
        s.add("300.1", 9, 1, job_b.clone(), Vec::new(), vec![located_file(b"/home/runner/other-creds", Some((64, 9002)))], false);
        s.end_job(&job_a);
        assert!(s.ever_located_for(&job_a).is_empty(), "job A's own entries are gone");
        assert_eq!(s.ever_located_for(&job_b).len(), 1, "job B's own, still-running job's entries are untouched");
        assert_eq!(s.located(&tag("200.3", None)), std::slice::from_ref(&aws), "a session already open keeps its own record regardless");
    }

    /// `ever_located` is seeded from what a restart's own file kept, the same
    /// dedup and cap a session's own locating already gives, so loading it
    /// twice over, or loading it and then restoring a kept step whose files
    /// are already a part of what was loaded, never doubles an entry nor
    /// breaks the cap.
    #[test]
    fn seed_ever_located_dedups_and_caps_the_same_way_locating_does() {
        let mut s = Sessions::default();
        let job = wire::Job::default();
        let aws = located_file(b"/home/runner/.aws/ci-credentials", Some((64, 9001)));
        s.seed_ever_located(vec![(job.clone(), aws.clone()), (job.clone(), aws.clone())], true);
        assert_eq!(s.ever_located_for(&job), std::slice::from_ref(&aws));
        s.add("200.3", 100, 7, job.clone(), Vec::new(), vec![aws.clone()], false);
        assert_eq!(s.ever_located_for(&job), std::slice::from_ref(&aws), "already seeded, not doubled by the step that also located it");
    }

    /// `ever_located` round trips through the file a restart reads it back
    /// from, job tag and all, the same safe write and the same ownership and
    /// mode checks `save_kept` and `load_kept` already give their own file.
    #[test]
    fn ever_located_round_trips_through_its_own_file() {
        let dir = std::env::temp_dir().join(format!("guard-ever-located-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch folder");
        let (job_a, job_b) = (wire::Job { runner: "runner-a".into(), job: "1.1.build".into() }, wire::Job { runner: "runner-b".into(), job: "2.1.build".into() });
        let items = vec![(job_a, located_file(b"/home/runner/.aws/ci-credentials", Some((64, 9001)))), (job_b, located_file(b"/dev/shm/creds", None))];
        save_ever_located(&dir, &items).expect("saved");
        let me = unsafe { libc::getuid() };
        assert_eq!(load_ever_located(&dir, me), items);
        assert!(load_ever_located(&dir, me + 1).is_empty(), "not this owner's");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `refreshed` round trips through its own file, the same safe write and
    /// the same ownership and mode checks `save_ever_located` and
    /// `load_ever_located` already give theirs.
    #[test]
    fn refreshed_round_trips_through_its_own_file() {
        let dir = std::env::temp_dir().join(format!("guard-refreshed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch folder");
        let (job_a, job_b) = (wire::Job { runner: "runner-a".into(), job: "1.1.build".into() }, wire::Job { runner: "runner-b".into(), job: "2.1.build".into() });
        let items = vec![(job_a, b"/home/runner/creds".to_vec(), 64, 2), (job_b, b"/dev/shm/creds".to_vec(), 9, 1)];
        save_refreshed(&dir, &items).expect("saved");
        let me = unsafe { libc::getuid() };
        assert_eq!(load_refreshed(&dir, me), items);
        assert!(load_refreshed(&dir, me + 1).is_empty(), "not this owner's");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A line that would push the file past its own budget is dropped whole,
    /// never written in part, so the bytes written always end on a whole line's
    /// own newline. A byte-length cutoff on read could land mid-number instead,
    /// and parse a cut-off inode into a wrong one that still looked valid.
    #[test]
    fn encoding_up_to_a_budget_never_writes_a_partial_line() {
        let job = wire::Job { runner: "runner-a".into(), job: "1.1.build".into() };
        let items = vec![(job.clone(), b"/home/runner/creds".to_vec(), 64, 123_456), (job.clone(), b"/home/runner/other".to_vec(), 9, 7)];
        let one_line = encode_refreshed_up_to(&items[..1], u64::MAX);
        // A budget that holds the first line whole but not the second
        // at all: a plain byte-length cutoff at this point would have
        // landed inside the second line somewhere, possibly mid-number,
        // reading its own identity back wrong rather than dropping it
        // whole. Dropping the line whole instead gives back only the
        // first entry, correct and complete.
        let budget = one_line.len() as u64 + 5;
        let out = encode_refreshed_up_to(&items, budget);
        assert!(out.len() as u64 <= budget);
        assert!(out.ends_with(b"\n"), "never a partial final line");
        assert_eq!(parse_refreshed(&out), items[..1], "the second entry is dropped whole, not read back wrong");
        // A budget that holds both lines whole writes both.
        let out = encode_refreshed_up_to(&items, u64::MAX);
        assert_eq!(parse_refreshed(&out), items);
        // A budget too small for even the first line gives nothing,
        // never a partial one either.
        assert!(encode_refreshed_up_to(&items, 1).is_empty());
    }

    /// A restart that seeds `ever_located` from its own file, then `refreshed`
    /// from its own, still catches a hard link made under a new name before the
    /// restart, the same way it does without one: were `refreshed` kept only in
    /// memory, a rotation's own identity would be lost across a restart, and
    /// the restored step's credential would read clean under the new name.
    ///
    /// Calls the real `seed_restart`, the daemon's own restart
    /// sequence, rather than its own two seed calls by hand: a mutant
    /// that deleted the real seeding call, or swapped the two loads'
    /// own order, in `seed_restart` itself would not be caught by a
    /// test that only copied that order, not called it.
    #[test]
    fn refreshed_identities_survive_a_restart_seeded_in_the_right_order() {
        let mut before = Sessions::default();
        let job = wire::Job { runner: "runner-a".into(), job: "1.1.build".into() };
        let real = located_file(b"/home/runner/creds", Some((64, 1)));
        before.add("1.1", 1, 1, job.clone(), Vec::new(), vec![real.clone()], false);
        before.remember_identity(&job, b"/home/runner/creds", (64, 2));
        let saved_located = before.ever_located_entries().to_vec();
        let saved_refreshed = before.refreshed_entries();
        assert_eq!(saved_refreshed.len(), 1, "the rotation's own identity, ready to persist");
        let mut after = Sessions::default();
        let mut marked = Vec::new();
        let kept = after.seed_restart(saved_located, saved_refreshed, Vec::new(), |located| marked = located.to_vec(), |_k| true);
        assert_eq!(kept, 0, "nothing to restore in this case");
        let both = after.ever_located_for(&job);
        assert!(both.contains(&real), "the real credential's own identity, restored");
        assert!(both.contains(&located_file(b"/home/runner/creds", Some((64, 2)))), "the rotation's own identity, restored too, not lost across the restart");
        assert!(marked.iter().any(|l| l.path == real.path), "the path is in what the seeded state marks for fanotify");
    }

    /// A path that aged out of `ever_located`'s own persisted file, by
    /// an unrelated flood elsewhere, before an unplanned restart, but
    /// whose step is still open and is kept across that restart, must
    /// not lose a rotation `refreshed`'s own persisted file still held
    /// for it. This exact on-disk combination, an empty `ever_located`
    /// file beside a `refreshed` file that still holds the rotation, is
    /// what the live code now produces by itself in that sequence
    /// (`a_still_open_steps_rotation_survives_a_flood_that_ages_its_path_out_of_ever_located`),
    /// since pruning `refreshed` checks a still-open step's own record
    /// too, not `ever_located` alone; built here by hand only to pin
    /// `seed_restart`'s own seeding order directly, without paying for
    /// a `MAX_EVER_LOCATED`-sized flood in every run of this test.
    #[test]
    fn a_kept_steps_rotation_survives_a_restart_even_if_its_path_had_aged_out_of_ever_located() {
        let job = wire::Job { runner: "runner-a".into(), job: "1.1.build".into() };
        let real = located_file(b"/home/runner/creds", Some((64, 1)));
        // `ever_located`'s own persisted file no longer has this path at
        // all, standing in for it having aged out past the cap from an
        // unrelated flood elsewhere, while the rotation was still saved
        // in `refreshed`'s own, separate file.
        let saved_located = Vec::new();
        let saved_refreshed = vec![(job.clone(), b"/home/runner/creds".to_vec(), 64, 2)];
        let kept_step = Kept {
            session: "1.1".into(),
            root: 1,
            root_start: 1,
            ns: 1,
            asker: 1,
            asker_start: 1,
            job: job.clone(),
            readable: Vec::new(),
            located: vec![real.clone()],
            agents: false,
        };
        let mut after = Sessions::default();
        let mut marked = Vec::new();
        let kept = after.seed_restart(saved_located, saved_refreshed, vec![kept_step], |located| marked = located.to_vec(), |_k| true);
        assert_eq!(kept, 1);
        let both = after.ever_located_for(&job);
        assert!(both.contains(&real), "the kept step's own original identity, restored");
        assert!(
            both.contains(&located_file(b"/home/runner/creds", Some((64, 2)))),
            "the rotation, still protecting the open step across the restart, is not silently dropped"
        );
        assert!(marked.iter().any(|l| l.path == real.path), "the restored step's own path is in what gets marked, not only what the persisted file already held");
    }

    /// `seed_restart` marks only after every kept step has been
    /// restored, not before: a path only a kept step's own record
    /// carries, not yet back in `ever_located` by the time of the
    /// mark, such as one the persisted file never got to hold because
    /// the daemon stopped between saving the step's own record and
    /// saving that file, must still be in the set fanotify is told to
    /// mark. Calling `mark` before the restore loop, over a snapshot that never
    /// sees a restored step's own files at all, would be caught by this test
    /// even if `mark` were given nothing, or the whole call dropped, since
    /// `marked` would then stay empty.
    #[test]
    fn seed_restart_marks_a_restored_steps_own_files_not_just_what_was_already_loaded() {
        let job = wire::Job::default();
        let real = located_file(b"/home/runner/creds", Some((64, 1)));
        let kept_step = Kept {
            session: "1.1".into(),
            root: 1,
            root_start: 1,
            ns: 1,
            asker: 1,
            asker_start: 1,
            job: job.clone(),
            readable: Vec::new(),
            located: vec![real.clone()],
            agents: false,
        };
        let mut s = Sessions::default();
        let mut marked = Vec::new();
        let kept = s.seed_restart(Vec::new(), Vec::new(), vec![kept_step], |located| marked = located.to_vec(), |_k| true);
        assert_eq!(kept, 1);
        assert!(marked.contains(&real), "the restored step's own located file must be in the set marked");
    }

    /// A `refreshed` bucket seeded from a restart's own file for a path
    /// `ever_located`'s own file no longer holds at all, with no kept
    /// step's own record naming it either, belongs to nothing: pruned
    /// once the restore loop has finished, rather than left to outlive
    /// the path it was keyed to for the rest of the daemon's life.
    #[test]
    fn seed_restart_prunes_a_refreshed_bucket_that_belongs_to_nothing_restored() {
        let job = wire::Job::default();
        let saved_refreshed = vec![(job, b"/home/runner/orphan".to_vec(), 64, 2)];
        let mut s = Sessions::default();
        let kept = s.seed_restart(Vec::new(), saved_refreshed, Vec::new(), |_located| {}, |_k| true);
        assert_eq!(kept, 0);
        assert!(s.refreshed_entries().is_empty(), "nothing restored names this path, so its own bucket is pruned, not left to outlive it");
    }

    /// A step with two located files, the second one rotated while the
    /// step is live, surviving a flood just large enough to age the
    /// step's own first file out of the shared, capped list
    /// (`a_still_open_steps_rotation_survives_a_flood_that_ages_its_path_out_of_ever_located`'s
    /// own setup, for one path), is restarted. Restoring the step's own
    /// kept record goes through its two located files in order: the
    /// first forces an eviction, since the shared list is already at
    /// its cap once seeded, and the entry that eviction removes is now
    /// the step's own second file, the only one left of the two still
    /// in that shared list at the moment of the restart. Pruning on
    /// that eviction, as if the removed entry belonged to nothing
    /// still open, must not treat the step as not needing it merely
    /// because its own record, mid-restore, has not reached the second
    /// file yet: the rotation recorded for it must survive being
    /// restored, whichever of its own two files happens to come first
    /// in the restore.
    #[test]
    fn a_kept_steps_own_rotation_for_its_second_file_survives_restoring_its_first() {
        let job = wire::Job { runner: "runner-a".into(), job: "1.1.build".into() };
        let first = located_file(b"/home/runner/first", Some((64, 1)));
        let second = located_file(b"/home/runner/second", Some((64, 2)));
        let mut s = Sessions::default();
        s.add("1.1", 1, 1, job.clone(), Vec::new(), vec![first.clone(), second.clone()], false);
        let rotation = (64, 3);
        assert_eq!(s.remember_identity(&job, &second.path, rotation), Remembered::Added, "the rotation, recorded while the step is open");
        // A flood of other, unrelated locating, sized to evict exactly
        // the step's own first entry from the shared list and no
        // further, leaving its second as the oldest entry left in it.
        for i in 0..(MAX_EVER_LOCATED - 1) {
            s.add(&format!("{}.1", i + 3), i as u32 + 3, 1, job.clone(), Vec::new(), vec![located_file(format!("/l/{i}").as_bytes(), None)], false);
        }
        assert!(!s.ever_located_for(&job).contains(&first), "the flood aged the step's own first entry out of the shared list");
        assert!(s.ever_located_for(&job).contains(&second), "but not yet its second, the oldest entry left");

        // The restart: a fresh daemon, seeded from exactly what the live
        // one above now holds and would have persisted.
        let ever_located = s.ever_located_entries().to_vec();
        let refreshed = s.refreshed_entries();
        let (asker, asker_start, kept_job, readable, located, agents) = s.kept_of("1.1").expect("the step's own record");
        let kept_step = Kept { session: "1.1".into(), root: 1, root_start: 1, ns: 1, asker, asker_start, job: kept_job, readable, located, agents };

        let mut after = Sessions::default();
        let mut marked = Vec::new();
        let restored = after.seed_restart(ever_located, refreshed, vec![kept_step], |l| marked = l.to_vec(), |_k| true);
        assert_eq!(restored, 1);
        assert!(
            after.ever_located_for(&job).contains(&located_file(&second.path, Some(rotation))),
            "the rotation survives being restored, though restoring the step's own first file, earlier in the same call, forces the eviction that removes its second"
        );
        assert!(marked.iter().any(|l| l.path == first.path) && marked.iter().any(|l| l.path == second.path), "both of the step's own files are marked");
    }

    /// The same hazard as `a_kept_steps_own_rotation_for_its_second_file_survives_restoring_its_first`,
    /// through a different door: two separate kept steps, not one
    /// step's own two files. Restoring the first of them, which never
    /// itself held the rotated path at all, is what forces the
    /// eviction that removes the second step's own entry, while that
    /// second step has not been reached by the restore loop yet and so
    /// has no record of its own to answer for it.
    #[test]
    fn a_kept_steps_own_rotation_survives_a_different_kept_step_being_restored_first() {
        let job = wire::Job { runner: "runner-b".into(), job: "2.1.build".into() };
        let alpha = located_file(b"/home/runner/alpha", Some((64, 1)));
        let beta = located_file(b"/home/runner/beta", Some((64, 2)));
        let mut s = Sessions::default();
        s.add("10.1", 10, 1, job.clone(), Vec::new(), vec![alpha.clone()], false);
        s.add("20.1", 20, 1, job.clone(), Vec::new(), vec![beta.clone()], false);
        let rotation = (64, 3);
        assert_eq!(s.remember_identity(&job, &beta.path, rotation), Remembered::Added, "the rotation, recorded for the second step while it is open");
        for i in 0..(MAX_EVER_LOCATED - 1) {
            s.add(&format!("{}.1", i + 30), i as u32 + 30, 1, job.clone(), Vec::new(), vec![located_file(format!("/l/{i}").as_bytes(), None)], false);
        }
        assert!(!s.ever_located_for(&job).contains(&alpha), "the flood aged the first step's own entry out of the shared list");
        assert!(s.ever_located_for(&job).contains(&beta), "but not yet the second step's, the oldest entry left");

        let ever_located = s.ever_located_entries().to_vec();
        let refreshed = s.refreshed_entries();
        let (asker_a, start_a, job_a, readable_a, located_a, agents_a) = s.kept_of("10.1").expect("the first step's own record");
        let (asker_b, start_b, job_b, readable_b, located_b, agents_b) = s.kept_of("20.1").expect("the second step's own record");
        let kept = vec![
            Kept { session: "10.1".into(), root: 10, root_start: 1, ns: 1, asker: asker_a, asker_start: start_a, job: job_a, readable: readable_a, located: located_a, agents: agents_a },
            Kept { session: "20.1".into(), root: 20, root_start: 1, ns: 1, asker: asker_b, asker_start: start_b, job: job_b, readable: readable_b, located: located_b, agents: agents_b },
        ];

        let mut after = Sessions::default();
        let mut marked = Vec::new();
        let restored = after.seed_restart(ever_located, refreshed, kept, |l| marked = l.to_vec(), |_k| true);
        assert_eq!(restored, 2);
        assert!(
            after.ever_located_for(&job).contains(&located_file(&beta.path, Some(rotation))),
            "the second step's own rotation survives, though restoring the unrelated first step, earlier in the same loop, forces the eviction that removes it"
        );
        assert!(marked.iter().any(|l| l.path == alpha.path) && marked.iter().any(|l| l.path == beta.path));
    }

    /// `ever_located`'s own cap is shared across every kept step
    /// together, so restoring enough of them in one restart, each with
    /// a distinct file, can cycle a step's own, already-restored entry
    /// back out of that shared list before the restore loop even
    /// finishes. The step restoring it stays open regardless, so what
    /// `seed_restart` tells fanotify to mark must still cover its own
    /// file, not only whatever the shared list happens to still hold
    /// by the time the whole loop ends.
    #[test]
    fn seed_restart_marks_a_restored_steps_own_file_even_once_a_later_restored_step_evicts_it() {
        let job = wire::Job::default();
        let first = located_file(b"/home/runner/first", Some((64, 1)));
        let seed: Vec<_> = (0..(MAX_EVER_LOCATED - 1)).map(|i| (job.clone(), located_file(format!("/seed/{i}").as_bytes(), None))).collect();
        let mut kept = vec![Kept {
            session: "1.1".into(),
            root: 1,
            root_start: 1,
            ns: 1,
            asker: 1,
            asker_start: 1,
            job: job.clone(),
            readable: Vec::new(),
            located: vec![first.clone()],
            agents: false,
        }];
        for i in 0..MAX_EVER_LOCATED {
            kept.push(Kept {
                session: format!("{}.1", i + 2),
                root: i as u32 + 2,
                root_start: 1,
                ns: 1,
                asker: i as u32 + 2,
                asker_start: 1,
                job: job.clone(),
                readable: Vec::new(),
                located: vec![located_file(format!("/filler/{i}").as_bytes(), None)],
                agents: false,
            });
        }
        let mut s = Sessions::default();
        let mut marked = Vec::new();
        let restored = s.seed_restart(seed, Vec::new(), kept, |l| marked = l.to_vec(), |_k| true);
        assert_eq!(restored, 1 + MAX_EVER_LOCATED);
        assert!(!s.ever_located_for(&job).contains(&first), "the step's own entry was genuinely cycled out of the shared list by the fillers restored after it");
        assert!(marked.iter().any(|l| l.path == first.path), "the step restoring it stays open, so marking must still cover its own file");
    }

    /// A step's own entry ages out of the shared, capped list while the
    /// step stays open, which must not prune its rotation's own bucket
    /// there and then
    /// (`a_still_open_steps_rotation_survives_a_flood_that_ages_its_path_out_of_ever_located`):
    /// the step's own record is the only thing left keeping that
    /// bucket alive once the shared list itself no longer tracks the
    /// path at all. Once that step then ends normally, with no further
    /// eviction at its own path, no `JobEnd` and no restart, the bucket
    /// has nothing left keeping it alive and must not wait for one of
    /// those other events to ever prune it.
    #[test]
    fn a_refreshed_bucket_is_pruned_the_moment_the_step_that_was_the_last_thing_needing_it_ends() {
        let mut s = Sessions::default();
        let job = wire::Job::default();
        let real = located_file(b"/home/runner/creds", Some((64, 1)));
        s.add("1.1", 1, 1, job.clone(), Vec::new(), vec![real.clone()], false);
        assert_eq!(s.remember_identity(&job, &real.path, (64, 2)), Remembered::Added);
        for i in 0..MAX_EVER_LOCATED {
            s.add(&format!("{}.1", i + 3), i as u32 + 3, 1, job.clone(), Vec::new(), vec![located_file(format!("/l/{i}").as_bytes(), None)], false);
        }
        assert!(!s.ever_located_for(&job).contains(&real), "the flood aged the step's own genuine entry out of the shared list");
        assert_eq!(s.refreshed_entries().len(), 1, "the bucket survives while the step stays open, with nothing else left tracking the path");
        s.end("1.1", "enforce");
        assert!(s.refreshed_entries().is_empty(), "pruned once the step that was the last thing needing it ends, not left for a later eviction, JobEnd or restart to find");
    }

    /// The same path, aged out of the shared list, open in two steps of
    /// the same job at once: ending one must not prune a bucket the
    /// other still needs, only ending the last one may.
    #[test]
    fn a_refreshed_bucket_survives_one_of_two_steps_sharing_its_path_ending() {
        let mut s = Sessions::default();
        let job = wire::Job::default();
        let real = located_file(b"/home/runner/creds", Some((64, 1)));
        s.add("1.1", 1, 1, job.clone(), Vec::new(), vec![real.clone()], false);
        s.add("2.1", 2, 1, job.clone(), Vec::new(), vec![real.clone()], false);
        assert_eq!(s.remember_identity(&job, &real.path, (64, 2)), Remembered::Added);
        for i in 0..MAX_EVER_LOCATED {
            s.add(&format!("{}.1", i + 3), i as u32 + 3, 1, job.clone(), Vec::new(), vec![located_file(format!("/l/{i}").as_bytes(), None)], false);
        }
        assert!(!s.ever_located_for(&job).contains(&real), "the flood aged the genuine entry out of the shared list");
        s.end("1.1", "enforce");
        assert_eq!(s.refreshed_entries().len(), 1, "the other step still open at this path keeps the bucket alive");
        s.end("2.1", "enforce");
        assert!(s.refreshed_entries().is_empty(), "pruned once the last step naming this path has also ended");
    }

    /// `mark_paths_after_restart`, used to mark at a restart, lists a
    /// path once however many identities its own `refreshed` bucket
    /// holds: `mark_located` only ever reads a `LocatedFile`'s own
    /// path, never its identity, so marking the same path once for
    /// every one of those identities would be pure, repeated, wasted
    /// work.
    #[test]
    fn mark_paths_after_restart_dedupes_by_path_for_marking() {
        let mut s = Sessions::default();
        let job = wire::Job::default();
        let real = located_file(b"/home/runner/creds", Some((64, 1)));
        s.add("1.1", 1, 1, job.clone(), Vec::new(), vec![real.clone()], false);
        for i in 2..10u64 {
            s.remember_identity(&job, b"/home/runner/creds", (64, i));
        }
        let paths = s.mark_paths_after_restart();
        assert_eq!(paths.iter().filter(|l| l.path == real.path).count(), 1, "one entry a path, however many identities its own bucket holds");
    }

    /// A file a daemon older than the `job` word wrote, a plain `LHEX` line
    /// with no `job` prefix at all, still gives the entry back, its job the
    /// default, rather than reading the whole file back as no entries.
    #[test]
    fn an_entry_with_no_job_prefix_at_all_reads_back_with_the_default_job() {
        let aws = located_file(b"/home/runner/.aws/ci-credentials", Some((64, 9001)));
        let old_format = format!("L{}:64:9001\n", wire::hex(&aws.path));
        assert_eq!(parse_ever_located(old_format.as_bytes()), vec![(wire::Job::default(), aws)]);
    }

    #[test]
    fn each_record_is_capped() {
        let mut s = Sessions::default();
        let job = wire::Job::default();
        let located: Vec<LocatedFile> = (0..20).map(|i| located_file(format!("/l/{i}").as_bytes(), None)).collect();
        s.add("1.1", 1, 1, job.clone(), (0..20).map(|i| format!("/r/{i}").into_bytes()).collect(), located, false);
        assert_eq!(s.readable("1.1").len(), wire::MAX_READABLE);
        assert_eq!(s.ever_located_for(&job).len(), wire::MAX_LOCATED, "a record's own located files are capped before ever_located ever sees them");
        for _ in 0..(wire::MAX_SHOWN + 10) {
            s.refused(&tag("1.1", None), "R-026", "/p", &[b'/'; 5000]);
        }
        let sum = s.summary("1.1", "observe").unwrap();
        assert_eq!((sum.total, sum.shown.len()), (wire::MAX_SHOWN as u64 + 10, wire::MAX_SHOWN));
        assert_eq!(sum.shown[0].path.len(), SHOWN_FIELD);
        let reply = wire::encode_summary(&sum);
        assert!(reply.len() <= wire::MAX_REPLY);
        let back = wire::parse_summary(&reply).expect("a reply");
        assert_eq!(back.total, sum.total);
        assert_eq!(back.shown.len(), sum.shown.len(), "every refusal a record keeps fits in a reply");
    }

    /// The socket end to end, with the asker's credentials stood in for: a
    /// request reaches the worker with the asker's pid, its reply comes
    /// back, another user is refused before anything is read, a request
    /// that is not one is refused with why, and a second listener at the
    /// same path while the first answers is refused.
    #[test]
    fn the_socket_hands_each_request_to_the_worker_and_its_reply_back() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        use std::sync::mpsc;

        // SAFETY: reads this process's effective user.
        let me = unsafe { libc::geteuid() };
        let dir = std::env::temp_dir().join(format!("guard-control-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("control.sock");
        let path = path.to_str().unwrap().to_owned();
        let listener = socket::listen(&path, me).expect("listens");
        assert!(socket::listen(&path, me).unwrap_err().to_string().contains("another guardd-linux answers"));
        let (tx, rx) = mpsc::channel::<Msg>();
        std::thread::spawn(move || socket::serve(listener, tx, |_| Ok((4242, me)), me, |_| ()));
        std::thread::spawn(move || {
            for m in rx {
                if let Msg::Control(a) = m {
                    let reply = match a.request {
                        wire::Request::Open { pid, .. } => wire::opened_reply(&format!("{pid}.{}", a.pid), "enforce"),
                        _ => wire::error_reply("no such session"),
                    };
                    let _ = a.reply.try_send(reply);
                }
            }
        });
        let ask = |bytes: &[u8]| {
            let mut s = UnixStream::connect(&path).expect("connects");
            s.write_all(bytes).unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).unwrap();
            out
        };
        let open = wire::encode_request(&wire::Request::Open { job: wire::Job::default(), pid: 77, readable: vec![], located: vec![], agents: false }).expect("a request");
        assert_eq!(wire::parse_opened(&ask(&open)), Ok(("77.4242".to_owned(), "enforce".to_owned())));
        assert_eq!(wire::parse_summary(&ask(b"end 1.1\n")), Err("guardd-linux refused: no such session".to_owned()));
        assert_eq!(ask(b"bogus\n"), wire::error_reply("the request names no argument"));
        let _ = std::fs::remove_dir_all(&dir);

        // A folder others may enter is refused.
        let open_dir = std::env::temp_dir().join(format!("guard-control-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&open_dir);
        std::fs::create_dir(&open_dir).unwrap();
        std::fs::set_permissions(&open_dir, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let e = socket::listen(open_dir.join("c.sock").to_str().unwrap(), me).unwrap_err();
        assert!(e.to_string().contains("not a folder its owner's alone"), "{e}");
        let _ = std::fs::remove_dir_all(&open_dir);
    }

    /// Another user is answered that only root may ask, and nothing it
    /// sent reaches the worker.
    #[test]
    fn another_user_is_refused_before_anything_reaches_the_worker() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        use std::sync::mpsc;

        // SAFETY: reads this process's effective user.
        let me = unsafe { libc::geteuid() };
        let dir = std::env::temp_dir().join(format!("guard-control-other-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("control.sock").to_str().unwrap().to_owned();
        let listener = socket::listen(&path, me).expect("listens");
        let (tx, rx) = mpsc::channel::<Msg>();
        std::thread::spawn(move || socket::serve(listener, tx, |_| Ok((4242, 12345)), me, |_| ()));
        let mut s = UnixStream::connect(&path).unwrap();
        // More than one read, left unread by the server, whose close would
        // otherwise end the reply with a reset on Linux.
        let mut body = b"open 77\n".to_vec();
        body.resize(20_000, b'x');
        let _ = s.write_all(&body);
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut out = Vec::new();
        s.read_to_end(&mut out).expect("the reply whole, then a clean end of file");
        assert_eq!(out, wire::error_reply("only root may ask"));
        assert!(rx.recv_timeout(std::time::Duration::from_millis(200)).is_err(), "nothing reached the worker");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn kept(session: &str, root: u32) -> Kept {
        Kept {
            session: session.into(),
            root,
            root_start: 99,
            ns: 4026532900,
            asker: root - 1,
            asker_start: 98,
            job: wire::Job { runner: "runner-1".into(), job: "7.1.build".into() },
            readable: vec![b"/home/runner/work/_temp/0c5e.sh".to_vec(), b"/a\nb\xff".to_vec()],
            located: vec![located_file(b"/home/runner/.aws/ci-credentials", Some((64, 9001))), located_file(b"/l/no-ident", None)],
            agents: false,
        }
    }

    /// The steps open are kept in a file for a restart, one a
    /// line; a line that is not one is passed by, never guessed at. Whether
    /// a step's workflow allows agents is kept too, and so is what an
    /// environment variable located as a credential (R-032).
    #[test]
    fn kept_steps_round_trip_and_a_line_that_is_not_one_is_passed_by() {
        let steps = vec![
            kept("1002.3", 1002),
            Kept { readable: vec![], ..kept("2002.5", 2002) },
            Kept { agents: true, ..kept("3002.5", 3002) },
            Kept { agents: true, readable: vec![], located: vec![], ..kept("4002.5", 4002) },
        ];
        let mut restored = Sessions::default();
        restored.restore(&steps[2], true);
        assert!(restored.agents_allowed("3002.5") && !restored.agents_allowed("1002.3"));
        let bytes = encode_kept(&steps);
        assert_eq!(parse_kept(&bytes), steps);
        let mut bad = bytes.clone();
        bad.extend_from_slice(b"step ../x 1 2 3 4 5\nstep 7.7 x 2 3 4 5\nother\nstep 7.7 7 2 3 4 5 zz\nstep 8.8 8 2 3 4 5 L2f61:1\nstep 9.9 9 2 3 4 5 L2f61:x:1\n");
        assert_eq!(parse_kept(&bad), steps);
    }

    /// A file a daemon older than the `job` word wrote (an upgrade, not the
    /// downgrade `encode_kept`'s own doc comment already covers) still
    /// gives every step back, its job the default, rather than losing
    /// the step's whole line for want of a word that file never held.
    #[test]
    fn a_step_with_no_job_word_at_all_reads_back_with_the_default_job() {
        let k = kept("1002.3", 1002);
        let encoded = encode_kept(std::slice::from_ref(&k));
        let text = std::str::from_utf8(&encoded).unwrap();
        let old_format = text.replacen(&format!(" job {}:{}", k.job.runner, k.job.job), "", 1);
        assert_ne!(old_format, text, "the replacement actually removed the job word");
        let old_k = Kept { job: wire::Job::default(), ..k };
        assert_eq!(parse_kept(old_format.as_bytes()), vec![old_k]);
    }

    /// The file is written whole or not at all, mode 600, and read back only
    /// if it is a regular file of the folder's owner that no one else may
    /// read or write; a link in its place is not followed.
    #[test]
    fn kept_steps_are_saved_and_loaded_only_as_the_owners_own_file() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: reads this process's effective user.
        let me = unsafe { libc::geteuid() };
        let dir = std::env::temp_dir().join(format!("guard-kept-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let steps = vec![kept("1002.3", 1002)];
        save_kept(&dir, &steps).expect("saved");
        let file = dir.join(KEPT_FILE);
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(load_kept(&dir, me), steps);
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_kept(&dir, me).is_empty(), "readable by others");
        std::fs::remove_file(&file).unwrap();
        std::fs::write(dir.join("elsewhere"), encode_kept(&steps)).unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere"), &file).unwrap();
        assert!(load_kept(&dir, me).is_empty(), "a link");
        save_kept(&dir, &[]).expect("saved over the link, not through it");
        assert!(load_kept(&dir, me).is_empty());
        assert_eq!(std::fs::read(dir.join("elsewhere")).unwrap(), encode_kept(&steps), "the link's target untouched");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A record kept across a restart says so in its summary, keeps what
    /// the step may read and what it is refused as a located credential,
    /// and its own job too: a restart mid-job must not lose the boundary the
    /// persistence is meant to survive.
    #[test]
    fn a_record_restored_after_a_restart_says_so() {
        let mut s = Sessions::default();
        let k = kept("1002.3", 1002);
        s.restore(&k, true);
        assert_eq!(s.readable("1002.3").len(), 2);
        assert_eq!(s.ever_located_for(&k.job).len(), 2, "restoring a kept step also remembers what it located, under its own job");
        let sum = s.summary("1002.3", "enforce").unwrap();
        assert!(sum.restarted);
        assert_eq!(s.kept_of("1002.3").map(|k| (k.0, k.1, k.2)), Some((1001, 98, k.job)));
    }

    /// The records of askers that have ended are forgotten at
    /// every open, not only when the table is full, and each record keeps a
    /// bounded number of bytes.
    #[test]
    fn ended_askers_are_forgotten_at_every_open_and_a_record_is_small() {
        let mut s = Sessions::default();
        s.add("2.1", 2, 1, wire::Job::default(), Vec::new(), Vec::new(), false);
        s.add("3.1", 3, 1, wire::Job::default(), Vec::new(), Vec::new(), false);
        assert!(s.make_room(|pid, _| pid != 2));
        assert_eq!(s.len(), 1, "the ended asker's record is gone though the table was not full");
        for _ in 0..1000 {
            s.refused(&tag("3.1", None), "R-026", &"p".repeat(5000), &[b'/'; 5000]);
        }
        let sum = s.summary("3.1", "enforce").unwrap();
        assert_eq!(sum.total, 1000);
        let kept: usize = sum.shown.iter().map(|r| r.program.len() + r.path.len()).sum();
        assert!(kept <= 64 * 1024, "{kept} bytes kept");
    }

    /// The socket's folder must be reached through folders
    /// that only root, or the folder's owner, may write.
    #[test]
    fn a_socket_below_a_folder_others_may_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: reads this process's effective user.
        let me = unsafe { libc::geteuid() };
        let top = std::env::temp_dir().join(format!("guard-control-chain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&top);
        std::fs::create_dir(&top).unwrap();
        std::fs::set_permissions(&top, std::fs::Permissions::from_mode(0o777)).unwrap();
        let path = top.join("guard").join("c.sock");
        let e = socket::listen(path.to_str().unwrap(), me).unwrap_err();
        assert!(e.to_string().contains("may be written by others"), "{e}");
        // Sticky, as /tmp is on Linux: others may add names there but not
        // rename or remove another's, so it is safe above the folder.
        std::fs::set_permissions(&top, std::fs::Permissions::from_mode(0o1777)).unwrap();
        socket::listen(path.to_str().unwrap(), me).expect("listens below a sticky folder");
        std::fs::remove_dir_all(top.join("guard")).unwrap();
        std::fs::set_permissions(&top, std::fs::Permissions::from_mode(0o755)).unwrap();
        socket::listen(path.to_str().unwrap(), me).expect("listens below folders only its owner writes");
        let _ = std::fs::remove_dir_all(&top);
    }

    /// The account socket's own: a folder its owner's, mode 755, the
    /// socket mode 666, so that any account may connect; a folder others
    /// may write is refused, and a socket that answers is left alone.
    #[test]
    fn the_account_socket_is_any_accounts_to_reach_in_a_folder_its_owners() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: reads this process's effective user.
        let me = unsafe { libc::geteuid() };
        let top = std::env::temp_dir().join(format!("guard-account-sock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&top);
        std::fs::create_dir(&top).unwrap();
        let path = top.join("account").join("account.sock");
        let p = path.to_str().unwrap();
        let _l = socket::listen_open(p, me).expect("listens");
        let mode = |q: &Path| std::fs::metadata(q).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(path.parent().unwrap()), mode(&path)), (0o755, 0o666));
        assert!(socket::listen_open(p, me).unwrap_err().to_string().contains("another guardd-linux answers"));
        drop(_l);
        std::fs::set_permissions(path.parent().unwrap(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(socket::listen_open(p, me).unwrap_err().to_string().contains("no one else may write"));
        let _ = std::fs::remove_dir_all(&top);
    }

    /// A peer that sends a byte just inside each read's wait cannot stretch the
    /// drain past DRAIN_WAIT in all.
    #[test]
    fn a_trickling_peer_cannot_stretch_the_drain() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        let (server, client) = UnixStream::pair().unwrap();
        let trickle = std::thread::spawn(move || {
            let mut c = client;
            for _ in 0..30 {
                if c.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            let mut reply = Vec::new();
            let _ = c.read_to_end(&mut reply);
            reply
        });
        let started = std::time::Instant::now();
        socket::finish(server, b"error no\n").unwrap();
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_millis(500), "the drain took {took:?}");
        assert!(trickle.join().unwrap().starts_with(b"error no\n"));
    }

    /// A record's refusals are read, and the record ended, only
    /// by the process that asked for the session, by its pid and start.
    #[test]
    fn a_record_is_its_askers_alone() {
        let mut s = Sessions::default();
        s.add("1002.3", 1001, 77, wire::Job::default(), Vec::new(), Vec::new(), false);
        assert!(s.asked_by("1002.3", 1001, 77));
        assert!(!s.asked_by("1002.3", 1001, 78), "the same pid, another process");
        assert!(!s.asked_by("1002.3", 4000, 77));
        assert!(!s.asked_by("9.9", 1001, 77), "no such session");
    }

    #[test]
    fn when_full_only_the_records_of_ended_askers_make_room() {
        let mut s = Sessions::default();
        for i in 0..MAX_SESSIONS as u32 {
            s.add(&format!("{}.1", i + 2), i + 2, 1, wire::Job::default(), Vec::new(), Vec::new(), false);
        }
        assert!(!s.make_room(|_, _| true), "every asker still runs");
        assert!(s.make_room(|pid, _| pid != 2), "one has ended");
        assert_eq!(s.len(), MAX_SESSIONS - 1);
    }

    /// A dead asker's own record, dropped through `make_room`'s own
    /// route rather than through `end`, must prune its own now-orphaned
    /// `refreshed` bucket too, the same as `end` does, or that bucket
    /// is left orphaned, surviving indefinitely until some unrelated
    /// later eviction, the job's own boundary or a restart happens to
    /// prune it. A rotated path's own entry is flooded out of
    /// `ever_located` first, so only the still-open record itself keeps
    /// the bucket needed; that record is then dropped through `make_room`'s
    /// own dead-asker route, never through `end`.
    #[test]
    fn make_room_prunes_an_orphaned_refreshed_bucket_for_a_record_whose_asker_has_died() {
        let mut s = Sessions::default();
        let job = wire::Job::default();
        let p = b"/home/runner/creds".to_vec();
        s.add("1.1", 111, 1, job.clone(), Vec::new(), vec![located_file(&p, Some((64, 1)))], false);
        assert_eq!(s.remember_identity(&job, &p, (64, 2)), Remembered::Added, "the rotation, recorded while the step is open");
        for i in 0..MAX_EVER_LOCATED {
            s.add(&format!("{}.1", i + 3), i as u32 + 3, 1, job.clone(), Vec::new(), vec![located_file(format!("/l/{i}").as_bytes(), None)], false);
        }
        assert!(!s.ever_located_all().contains(&located_file(&p, Some((64, 1)))), "the flood evicted the shared, capped copy");
        assert_eq!(s.refreshed_entries().len(), 1, "the rotation still stands: the step's own record alone keeps it needed");
        // The asker has died (a cancelled job that never sends a proper
        // `End`): `make_room`'s own dead-asker route drops the record.
        assert!(s.make_room(|_, _| false));
        assert_eq!(s.refreshed_entries().len(), 0, "the bucket is pruned too, not left orphaned once nothing needs it any more");
    }

    /// What asks who a process is waits for lineage; an event, which waits for
    /// itself, and what asks nothing of it do not.
    #[test]
    fn a_question_about_a_process_waits_for_lineage() {
        let (tx, _rx) = std::sync::mpsc::sync_channel(1);
        assert!(Msg::Who(7, tx).waits_for_lineage());
        let (tx, _rx) = std::sync::mpsc::sync_channel(1);
        assert!(Msg::Listed(vec![7], tx).waits_for_lineage());
        assert!(Msg::Outside.waits_for_lineage());
        assert!(!Msg::Event((std::time::Instant::now(), 1), 1, 0, 0).waits_for_lineage());
        assert!(!Msg::Reload.waits_for_lineage() && !Msg::Wake.waits_for_lineage());
    }
}
