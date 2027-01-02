//! What both daemons share of the probing tripwire beyond its count
//! (`policy::tripwire`): the block a trip is told as, for the notifier,
//! `guard log` and the hooks; the record of the sessions
//! still held paused, kept across a restart in a file of root's alone; and
//! [`Trips`], each session's count with what is done when one trips, which
//! each daemon drives with its own way to find and signal a session's
//! processes ([`Hold`]).

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::sync::mpsc::SyncSender;
use std::time::{Duration, Instant};

use model::{AgentKind, AgentTag, Outer, TripAction, Tripped};
use policy::tripwire::{Act, Limits, Refusal, Setting, Tripwire};
use serde::{Deserialize, Serialize};

use crate::protocol::{Block, Outcome, Reply, TripView};

/// A trip block's event, and its rule: no rule refused it, so none is named
/// where a rule's words would follow.
pub const EVENT: &str = "tripwire";
/// The record of held sessions, by its name beside the decision log.
pub const KEPT_FILE: &str = "tripwire.jsonl";
/// The answer to `resume` on macOS, where a change goes through `sudo` and
/// the guards file instead.
pub const RESUME_ON_MACOS: &str = "on macOS a session is resumed from a terminal of your own, with your password: guard tripwire resume SESSION";
/// The answer to `resume` from inside a session.
pub const RESUME_IN_SESSION: &str = "a session cannot be resumed from inside a session";
/// The answer to `resume` from anyone but root: a resume is root's on Linux
/// too, as on macOS, so that no process of the session's account outside
/// every session can undo a pause.
pub const RESUME_NOT_ROOT: &str = "only root may resume a session, and from outside every session: sudo /usr/local/bin/guard tripwire resume SESSION";
/// The answer to `resume` of a session not held.
pub const RESUME_NOT_HELD: &str = "no session of that name is held paused";
/// The most trips the daemon keeps to show, the newest.
pub const MAX_SHOWN: usize = 64;
/// The most sessions the record keeps.
pub const MAX_KEPT: usize = 1024;
/// The longest record read.
pub const MAX_KEPT_BYTES: usize = 1 << 20;

/// The refusal that tripped a session, and who made it.
#[derive(Clone, Debug)]
pub struct Facts<'a> {
    pub tripped: &'a Tripped,
    /// The tripped session's own outer session, if it is inside one.
    pub outer: Option<Outer>,
    /// The refusal's rule, program and target.
    pub rule: &'a str,
    pub program: &'a str,
    pub target: &'a str,
    pub pid: u32,
    pub auid: u32,
    pub euid: u32,
    pub ts: &'a str,
    pub unix_ms: u64,
}

/// The block a trip is told as: event and rule `tripwire`, told, in the
/// tripped session, naming the refusal that tripped it, its rule in
/// `detail`.
pub fn block(f: &Facts<'_>) -> Block {
    Block {
        seq: 0,
        ts: f.ts.to_owned(),
        unix_ms: f.unix_ms,
        event: EVENT.to_owned(),
        outcome: Outcome::Told,
        rule: EVENT.to_owned(),
        what: "a session refused again and again".to_owned(),
        credential: EVENT.to_owned(),
        tier: 0,
        file: f.target.to_owned(),
        alias_of: None,
        device: None,
        inode: None,
        process: f.program.to_owned(),
        pid: f.pid,
        auid: f.auid,
        euid: f.euid,
        signing_id: None,
        team_id: None,
        platform: false,
        cdhash: None,
        cs_flags: None,
        session: f.tripped.session.clone(),
        kind: f.tripped.kind,
        // Not meaningful for the trip's own block, which names the tripped
        // session as a whole, never one particular actor.
        root_actor: false,
        detail: Some(f.rule.to_owned()),
        outer: f.outer.clone(),
        canary: None,
        tripwire: Some(f.tripped.clone()),
        analyser: None,
    }
}

/// A session held paused, as the record keeps it across a restart.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kept {
    /// The session, as the daemon counts it.
    pub session: String,
    pub kind: AgentKind,
    /// The account it runs as, which may resume it.
    pub uid: u32,
    pub count: u32,
    pub unix_ms: u64,
    pub processes: u32,
    /// On Linux, its cgroup in Guard's hierarchy, by which its processes
    /// are found again after a restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    /// Its root process: its pid, and its start (Linux, in clock ticks
    /// after boot; macOS, in microseconds since 1970), so a later process
    /// given the pid is not taken for it.
    pub root: (u32, u64),
    /// The boot it was held in, so that a record read after a reboot holds
    /// nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot: Option<String>,
    /// Whether a decoy's touch, R-030, charged the trip that held it, kept
    /// across a restart so a session restored still never sees its own
    /// (`TripView::from_canary`). Absent from older records, read as
    /// `false`, which a session held before this field existed cannot be made
    /// safe by alone; only a new hold is.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub from_canary: bool,
    /// The detector that asked, where the analyser had the session paused,
    /// kept across a restart so `guard tripwire` still says so. Absent for
    /// a trip by refusals and from older records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

impl Kept {
    /// As `tripwire` shows it: still held.
    pub fn view(&self) -> TripView {
        TripView {
            session: self.session.clone(),
            kind: self.kind,
            action: TripAction::Paused,
            count: self.count,
            unix_ms: self.unix_ms,
            uid: self.uid,
            processes: self.processes,
            held: true,
            from_canary: self.from_canary,
            by: self.by.clone(),
        }
    }
}

/// The record's bytes: a line of JSON for each session, at most
/// [`MAX_KEPT`].
pub fn encode(kept: &[Kept]) -> Vec<u8> {
    let mut out = Vec::new();
    for k in kept.iter().take(MAX_KEPT) {
        if let Ok(line) = serde_json::to_vec(k) {
            out.extend_from_slice(&line);
            out.push(b'\n');
        }
    }
    out
}

/// The sessions a record holds: each line that reads as one, at most
/// [`MAX_KEPT`]; a line that does not is left out, so a record cut short
/// loses one session, not all.
pub fn parse(bytes: &[u8]) -> Vec<Kept> {
    parse_counting(bytes).0
}

/// [`parse`], with how many lines were left out: the sessions they named are
/// held no more, though their processes are stopped still.
pub fn parse_counting(bytes: &[u8]) -> (Vec<Kept>, usize) {
    let lines = bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty());
    let (mut kept, mut left_out) = (Vec::new(), 0);
    for l in lines {
        match serde_json::from_slice::<Kept>(l) {
            Ok(k) if kept.len() < MAX_KEPT => kept.push(k),
            _ => left_out += 1,
        }
    }
    (kept, left_out)
}

/// What a daemon says of the lines it left out of the record at `path`.
pub fn left_out_line(path: &str, n: usize) -> Option<String> {
    let lines = if n == 1 { "1 line" } else { &format!("{n} lines") };
    (n > 0).then(|| format!("tripwire: {lines} of the record of sessions held, {path}, could not be read, so a session paused before this start may stay stopped with nothing holding it"))
}

/// How long a stopped session's processes are looked for and ended.
pub const ENDING: Duration = Duration::from_secs(60);
/// How often a held session is stopped again.
pub const SWEEP: Duration = Duration::from_secs(1);
/// The session lineage gives a process whose session cannot be read, judged
/// strictly: no session to count.
pub const UNKNOWN_SESSION: &str = "unknown";

/// A request of the probing tripwire's, `tripwire` or `resume`, for the
/// daemon: who asks, as its socket found them, and the session to resume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TripAsk {
    pub uid: u32,
    /// The asker's session, if it is in one.
    pub session: Option<String>,
    pub resume: Option<String>,
    /// For a daemon whose tripwire's own worker answers it: the analyser's
    /// request that a session be paused, which the worker checks and makes
    /// (`crate::hold`).
    pub hold: Option<crate::alert::HoldAsk>,
}

/// One session of a refusal's chain, as the tripwire counts and tells it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    /// The tripwire's name for it: on Linux its cgroup's path where it has
    /// one, else lineage's name.
    pub key: String,
    /// As its processes' tags name it, for the block and the log.
    pub shown: String,
    pub kind: AgentKind,
    /// The session around it, as its tags name that.
    pub outer: Option<Outer>,
    /// Its cgroup's path in Guard's hierarchy, on Linux, if it has one.
    pub cgroup: Option<String>,
}

/// Whether a session of `kind` is a remote login's, the developer's own or
/// someone's who signed in as them: never charged for any session inside
/// it, since it holds the developer's shell, editors and `sudo`, and never
/// paused or stopped; its own refusals are counted and its trips told.
pub fn login(kind: AgentKind) -> bool {
    kind == AgentKind::Remote
}

/// Whether a session of `kind` is one the self-test's own probe could run
/// as, by its kind alone: read only where no actor program is at hand to
/// check further ([`Trips::charge_unrecorded`], a Linux-only path past the
/// kernel's own record budget), so it must never stand in, on its own, for
/// everywhere else the probe's own exemption is read; [`is_probe`] is that
/// fuller check, needed everywhere an actor is at hand, and the one that
/// matters for [`Trips::charge`] itself (this kind-only check there would
/// exempt the self-test's own FIRST, agent-flavoured probe run by its
/// `SelfTest` kind alone, with none of [`is_probe`]'s own facts checked, so an
/// orphaned, restart-reseeded probe held open on a FIFO, or a remote login's
/// own session nesting the probe as `SelfTest`-kind
/// (`model::Profile::roots_start_sessions`), would launder through it; both
/// runs are read by the one check, [`is_probe`], below).
pub fn self_test(kind: AgentKind) -> bool {
    kind == AgentKind::SelfTest
}

/// Whether `link`, the refused process's own session (`chain.first()`),
/// is the self-test's own probe run, either of its two session-root kinds
/// (`guard::selftest`): `SelfTest`, its first, agent-flavoured run, or
/// `InstallScript`, its second, npm-flavoured one, which presents itself
/// as an install script. Both are started the identical way, directly by
/// the installer's own `guard self-test`, with nothing yet below them, so
/// both need the identical fact set (trusting the first's kind alone, as
/// [`self_test`] does, would let a restart-reseeded orphan or a remote login's
/// own nested session satisfy it with nothing else true at all; one check for
/// both, so neither can drift from the other's facts).
///
/// Narrower than checking `program` alone (which would let ANY session's
/// refusals launder through by running `guard-probe` itself, by hand or with
/// `DYLD_INSERT_LIBRARIES`): `link`'s own session must itself be rooted as one
/// of the probe's own two kinds, with no outer session at all, since the
/// genuine run is started directly by the installer, never inside another
/// session. An ordinary agent session that merely runs `guard-probe` as a
/// child, whether by hand or with an injected library, keeps its OWN existing
/// kind and session throughout (`lineage::Tracker::start`: the probe's own
/// profile never nests, and an ordinary agent's profile never starts a root of
/// its own inside itself), so `link.kind` is never one of the probe's own two
/// kinds for it, whatever program the charge itself names; this is false for it
/// on that alone, before `program` or `dyld_env` are even read. `program` must
/// still be the probe's own one fixed, installed path, since an ordinary
/// install script session, genuinely rooted that way, is not this either.
/// `dyld_env` is [`Charge::dyld_env`]: evidence of injection into the
/// probe's own process even with its hardened runtime in place, read here
/// as defence in depth, never in its stead.
///
/// None of that alone is enough: an ordinary postinstall script's own session
/// is itself, structurally, an outer-less `InstallScript`-kind session too, so
/// a hostile script that runs `guard-probe` directly, as its own child, keeps
/// exactly that `link.kind` and `link.outer`, whatever program its own root
/// was; on that alone, a postinstall-shaped session running `guard-probe`
/// against real credential paths and decoys alike would go unrecorded by the
/// tripwire throughout. [`Charge::root_actor`] closes this: it holds only where
/// the refused process is itself the session's own root, which the genuine run
/// always is, started directly by the installer with nothing yet below it, and
/// a postinstall script's own child, `guard-probe` run from `sh` or `node`,
/// never is, whatever its session's `kind` and `outer` say.
///
/// `root_actor` still is not enough on its own: a `guard-probe` exec'd directly
/// as its own fresh session's root, with no shell wrapper at all, satisfies it
/// too, as does the probe's own session, orphaned and reparented to launchd by
/// a backgrounding postinstall script that then exits, once a `guardd`
/// restart's own seed re-roots it from the process table alone.
/// [`Charge::root_live`] and [`Charge::root_cli`] close both: the genuine,
/// installer-launched run is always watched live, by an exec whose own parent
/// is Guard's own CLI image, `guard`, never rebuilt from a restart's seed and
/// never called by anything else, so both must hold.
///
/// Requiring all this of the `SelfTest`-kind run too closes a remote
/// login's own session nesting the probe as `SelfTest`-kind, which a kind-only
/// check would exempt outright with no restart, no orphan and no FIFO needed at
/// all: such a run's own `link.outer` names the login, never `None`, so it
/// fails here on that alone, exactly as a laundered `InstallScript`-kind run
/// nested the same way does.
pub fn is_probe(link: &Link, program: &str, dyld_env: bool, root_actor: bool, root_live: bool, root_cli: bool) -> bool {
    root_actor
        && root_live
        && root_cli
        && !dyld_env
        && matches!(link.kind, AgentKind::SelfTest | AgentKind::InstallScript)
        && link.outer.is_none()
        && program == crate::paths::PROBE
}

/// The sessions of `chain` a refusal is charged to: each up to, and not
/// including, the first that is a login ([`login`]); a login's own refusal,
/// the login alone.
pub fn charged(chain: &[Link]) -> &[Link] {
    if chain.first().is_some_and(|l| login(l.kind)) {
        return &chain[..1];
    }
    let end = chain.iter().position(|l| login(l.kind)).unwrap_or(chain.len());
    &chain[..end]
}

/// The sessions a refusal of a process tagged `tag` is charged to by
/// lineage's names: its own, the outer session its tag names, then each
/// further out that `outer_of` finds from that session's root, up to and
/// not including the developer's own login ([`login`]), none twice, cut to
/// `policy::tripwire::DEPTH` (`policy::tripwire::cut`). None for the strict
/// stand-in tag, or for a login's own process.
pub fn lineage_links(tag: &AgentTag, outer_of: impl Fn(&str) -> Option<Outer>) -> Vec<Link> {
    if tag.session == UNKNOWN_SESSION {
        return Vec::new();
    }
    let mut out = vec![Link { key: tag.session.clone(), shown: tag.session.clone(), kind: tag.kind, outer: tag.outer.clone(), cgroup: None }];
    if login(tag.kind) {
        return out;
    }
    let mut next = tag.outer.clone();
    while let Some(o) = next {
        if login(o.kind) || out.len() >= policy::tripwire::WALK || out.iter().any(|l| l.key == o.session) {
            break;
        }
        next = outer_of(&o.session);
        out.push(Link { key: o.session.clone(), shown: o.session.clone(), kind: o.kind, outer: next.clone(), cgroup: None });
    }
    policy::tripwire::cut(out)
}

/// A refusal, or a record that trips at once, as a place that records one
/// tells it.
#[derive(Clone, Copy, Debug)]
pub struct Charge<'a> {
    pub tag: &'a AgentTag,
    pub rule: &'a str,
    pub program: &'a str,
    pub target: &'a [u8],
    /// The process refused.
    pub pid: u32,
    /// Whether the decision, before any told switch, refused it.
    pub refused: bool,
    /// The place refused, as Guard's BPF programs fold it, where their
    /// record names it, so it counts as one with the same place refused past
    /// the record budget.
    pub place: Option<u64>,
    /// Whether a decoy, R-030, charged this (`policy::tripwire::AT_ONCE`'s
    /// own rule, read here rather than forced onto `rule`, which stays
    /// whatever rule actually refused it): trips at once whatever `rule` or
    /// `refused` say, and marks every trip it makes never to be shown to the
    /// session itself.
    pub canary: bool,
    /// Whether a native decoy's own at-once trip (`rule` is R-030 itself,
    /// not another rule's) should also offer a block of its own, as a
    /// native decoy's own touch already does (accepted, since the path is only
    /// ever reached for one of the small, planted set, so the path being
    /// reached at all already says what was touched). A native decoy's own use
    /// (the exec check) reaches this same path from an exec that is, by itself,
    /// ordinary, so its own block would be the one observable difference a real
    /// credential's identical exec never makes; `false` there charges and trips
    /// exactly as a touch does, but offers none. Read only when `canary`
    /// is true and `rule` is R-030's; a decoy another rule protects
    /// already offers none either way, whatever this says.
    pub own_block: bool,
    /// Whether the actor refused, `program`'s own process, was itself
    /// started with a `DYLD_` variable that can load other code
    /// (`lineage::Tracker::started_with_dyld`): evidence the probe may
    /// have been laundering another session's code even where it is
    /// otherwise [`is_probe`], read here as defence alongside its own
    /// hardened runtime, not instead of it.
    pub dyld_env: bool,
    /// Whether the process refused is itself the session's own root, the
    /// one whose exec started it (`model::AgentTag::root_token`), read by
    /// the caller, which alone holds both the actor's own process key and
    /// the session's in full, with its generation: [`is_probe`] must not
    /// be fooled by a reused pid, so it never compares them itself from
    /// `pid` alone. The genuine self-test's own second probe run is
    /// started directly by the installer, with nothing yet below it, so
    /// the probe IS that session's root; an ordinary install script
    /// session that merely runs `guard-probe` as a child of its own root
    /// program, `sh` or `node`, keeps that root's own token throughout,
    /// never the probe's, even though every process in it shares the
    /// same `link.kind` and `link.outer` (neither of those alone tells the two
    /// apart).
    pub root_actor: bool,
    /// Whether the actor's own session root was observed live, by an exec
    /// this tracker watched happen, rather than rebuilt by `guardd`'s own
    /// restart-time seed from the process table already running
    /// (`lineage::Tracker::root_seeded`, the negation, which the caller
    /// reads): a probe backgrounded by a postinstall script, orphaned to
    /// launchd once that script exits, and re-rooted only once `guardd`
    /// restarts, is seeded, never live. Meaningless unless `root_actor` also
    /// holds.
    pub root_live: bool,
    /// Whether the actor's own session root was made by an exec whose own
    /// parent, at that exact moment, was itself running Guard's own CLI
    /// image, `guard` as installed (`lineage::Tracker::root_called_by_cli`):
    /// the genuine self-test's own probe run is always exec'd by `guard
    /// self-test`'s own process, never by a shell or any other program.
    /// Meaningless unless `root_actor` also holds.
    pub root_cli: bool,
}

/// A request that the analyser's alert `alert_id` be acted on by pausing
/// the session `link` names, once every check of `crate::hold` has passed:
/// who asked and why, for the block, the line and the record kept.
#[derive(Clone, Copy, Debug)]
pub struct OnRequest<'a> {
    pub link: &'a Link,
    /// The account the session runs as, who may resume it, from the alert.
    pub uid: u32,
    /// The detector's reason id, and the alert's own number.
    pub detector: &'a str,
    pub alert_id: u64,
    /// Guard's own words for what the analyser saw, from the alert's line in
    /// the findings log, and its counts.
    pub reason: &'a str,
    pub count: u64,
    pub threshold: u64,
    pub ts: &'a str,
    pub unix_ms: u64,
}

/// A tripped session, as a daemon's hold finds its processes.
#[derive(Clone, Copy, Debug)]
pub struct At<'a> {
    /// Its cgroup's path in Guard's hierarchy, on Linux.
    pub cgroup: Option<&'a str>,
    /// Lineage's names for it.
    pub names: &'a [String],
    /// Its root's pid and start, as [`Hold::owner`] gave them, 0 where not
    /// known: by which a daemon may find a session its lineage lost.
    pub root: (u32, u64),
}

/// What a daemon does to a tripped session's processes.
pub trait Hold {
    /// Send `act` to every process of the session `at` names and of every
    /// session inside it: for a stop, listed again until none is left
    /// running (`policy::tripwire::stop_all`), for an end every one stopped
    /// first. Gives how many were signalled.
    fn act(&mut self, at: &At<'_>, act: Act) -> u32;
    /// The account the session runs as, and its root's pid and start, from
    /// the process refused, `pid`, and the session's link: read before
    /// anything is signalled.
    fn owner(&mut self, link: &Link, pid: u32) -> (u32, (u32, u64));
    /// Whether none of the session's processes is left, for a sweep, which
    /// then lets a paused session go.
    fn empty(&mut self, _at: &At<'_>) -> bool {
        false
    }
    /// The session `at` names has left the held list, by any route: let go
    /// as empty, ended, resumed. Whatever the hold keeps for it is given back.
    fn release(&mut self, _at: &At<'_>) {}
}

/// What a stop does to one process of a held session, its start checked:
/// it is put in the hold first, `taken` whether the hold took it (None
/// without one), then ended if the hold would not take it or a tracer holds
/// it, since a traced process cannot be held, passed over if it is stopped
/// already, else stopped. A process stopped already is held all the same, as
/// every held process is after a restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopPlan {
    Skip,
    Stop,
    End,
}

pub fn stop_plan(stopped: bool, traced: bool, taken: Option<bool>) -> StopPlan {
    match (taken, traced, stopped) {
        (Some(false), ..) | (_, true, _) => StopPlan::End,
        (_, _, true) => StopPlan::Skip,
        _ => StopPlan::Stop,
    }
}

/// How a trip's block reaches the feed.
pub type Offer = Box<dyn Fn(Block) + Send>;
/// How a daemon says a line: in full, naming what a session chose, and
/// plainly, naming none of it, for where only the plain one may go; and
/// whether it names a decoy's touch (R-030), which a reader of the line
/// must not be told even that much, since the decoy's own decision record
/// already stays out of wherever this is not root's alone.
pub type Say = Box<dyn Fn(&str, &str, bool) + Send>;

/// A value a session chose, made visible: no control, format or separator
/// character of it reaches a log line.
pub fn visible(value: &[u8]) -> String {
    let mut out = String::new();
    for chunk in value.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c == '\\' {
                out.push_str("\\\\");
            } else if c == ' ' || c.is_ascii_graphic() || (!c.is_ascii() && c.is_alphanumeric()) {
                out.push(c);
            } else {
                let _ = write!(out, "\\u{{{:X}}}", u32::from(c));
            }
        }
        for b in chunk.invalid() {
            let _ = write!(out, "\\x{{{b:X}}}");
        }
    }
    out
}

/// Whether a caller may resume a held session: root, from outside every
/// session, as from the console.
pub fn may_resume(uid: u32, session: Option<&str>) -> Result<(), &'static str> {
    if session.is_some() {
        return Err(RESUME_IN_SESSION);
    }
    if uid != 0 {
        return Err(RESUME_NOT_ROOT);
    }
    Ok(())
}

/// Whether a caller sees a trip: root every one; a caller in a session its
/// own session's, of its own account, and never one a decoy's touch
/// charged, which the session must never be able to tell from anything it
/// can ask for (`TripView::from_canary`); any other its own account's.
pub fn sees(uid: u32, session: Option<&str>, view: &TripView, shown: &str) -> bool {
    match session {
        // Nor one the analyser asked for: a session told which detector had
        // it paused could keep under what the detector counts.
        Some(s) => s == shown && view.uid == uid && !view.from_canary && view.by.is_none(),
        None => uid == 0 || view.uid == uid,
    }
}

/// Words for a trip's log line, naming what the session's processes were
/// sent.
fn done_words(session: &str, action: TripAction, processes: u32) -> String {
    match action {
        TripAction::Told => "told".to_owned(),
        TripAction::Paused => format!("paused, {processes} processes stopped until root resumes it, from outside every session: sudo guard tripwire resume {session}"),
        TripAction::Stopped => format!("stopped, {processes} processes ended"),
    }
}

/// A session held: paused, until resumed, or being ended, for a while.
#[derive(Clone, Debug)]
struct Held {
    kept: Kept,
    /// Lineage's names for it, which on Linux change at a restart.
    names: Vec<String>,
    action: TripAction,
    /// For an end, when to stop looking for its processes.
    until: Option<Instant>,
}

/// A held session as a sweep acts on it (`Trips::sweep_list`).
#[derive(Clone, Debug)]
pub struct Sweep {
    pub key: String,
    pub cgroup: Option<String>,
    pub names: Vec<String>,
    pub root: (u32, u64),
    pub action: TripAction,
    pub until: Option<Instant>,
}

/// The program a trip by refusals never recorded names.
pub const UNRECORDED: &str = "(not recorded)";

/// What made a trip: the refusal's rule, program, target and process.
struct Cause<'a> {
    rule: &'a str,
    program: &'a str,
    target: &'a [u8],
    pid: u32,
    /// Whether a decoy charged this, whatever `rule`: `rule` stays the one that
    /// actually refused it, honest in `detail` and the written record, while
    /// this alone says the trip was a decoy's and must never be shown to the
    /// session, nor worded as one where another rule's camouflage of a
    /// protected decoy would otherwise be undone.
    canary: bool,
    /// [`Charge::own_block`], carried through for `act_on`'s own offer
    /// decision.
    own_block: bool,
}

/// Each session's count, the sessions held, and what tripped since the
/// start, for `guard tripwire`.
pub struct Trips {
    wire: Tripwire,
    held: BTreeMap<String, Held>,
    /// Each ordinary trip told since the start, newest last, with its
    /// session as its tags name it, for who may see it.
    shown: VecDeque<(TripView, String)>,
    /// Each decoy-caused trip told since the start, kept apart from `shown`: a
    /// flood of hidden trips, which only the developer ever sees, must never
    /// push a session's own visible one out of the capped list its own `guard
    /// tripwire` reads from.
    shown_canary: VecDeque<(TripView, String)>,
    say: Say,
    offer: Option<Offer>,
    saver: Option<SyncSender<Vec<Kept>>>,
    swept: Option<Instant>,
    /// This boot's identity, kept with each session held.
    boot: Option<String>,
}

impl Trips {
    pub fn new(limits: Limits, say: Say, offer: Option<Offer>, saver: Option<SyncSender<Vec<Kept>>>) -> Trips {
        Trips { wire: Tripwire::new(limits), held: BTreeMap::new(), shown: VecDeque::new(), shown_canary: VecDeque::new(), say, offer, saver, swept: None, boot: None }
    }

    /// Keep a trip told, in its own list, `from_canary` or not, pruned to
    /// [`MAX_SHOWN`] each, apart.
    fn push_shown(&mut self, view: TripView, shown: String) {
        let q = if view.from_canary { &mut self.shown_canary } else { &mut self.shown };
        q.push_back((view, shown));
        while q.len() > MAX_SHOWN {
            q.pop_front();
        }
    }

    /// This boot's identity, as the daemon reads it, kept with each session
    /// held so that a record read after a reboot holds nothing.
    pub fn set_boot(&mut self, boot: Option<String>) {
        self.boot = boot;
    }

    /// Whether the session `key`, as the tripwire names it, is held now.
    pub fn is_held(&self, key: &str) -> bool {
        self.held.contains_key(key)
    }

    /// Whether any session is held, for the daemon's sweep.
    pub fn holding(&self) -> bool {
        !self.held.is_empty()
    }

    /// Act on `limits` from now, with the record written through `saver`:
    /// every count starts again, and no session is held yet, which
    /// [`Trips::restore`] gives back from the record. For the daemon that is
    /// the one that enforces and tells, at its start or when it takes over.
    pub fn activate(&mut self, limits: Limits, saver: Option<SyncSender<Vec<Kept>>>) {
        self.wire = Tripwire::new(limits);
        self.saver = saver;
        self.swept = None;
    }

    /// Act no more: nothing is counted, tripped or held, the record is
    /// written no more, and each session held is let go with no signal sent,
    /// since it is the next holder's to read from the record and none is
    /// resumed by a daemon giving up. For the daemon that has handed over,
    /// and at its end.
    pub fn let_go(&mut self) {
        self.held.clear();
        self.saver = None;
        self.swept = None;
        self.wire = Tripwire::new(Limits { setting: Setting::Off, ..self.wire.limits() });
    }

    /// Offer `b` to the feed the daemon's own `Offer` reaches, where one
    /// was given: not a charge, so no trip and no count against the
    /// tripwire's own threshold, for a block whose own rule decides it is
    /// one at all, not the tripwire's.
    pub fn offer_block(&self, b: Block) {
        if let Some(offer) = &self.offer {
            offer(b);
        }
    }

    /// Say a line of the daemon's hold, as the tripwire's own are said.
    pub fn tell_line(&self, line: &str) {
        (self.say)(line, line, false);
    }

    /// The sessions a restart found held: each of this boot whose processes
    /// `live` still finds, held again and still paused; each of another
    /// boot, or with no process left, let go and said.
    pub fn restore(&mut self, now: Instant, kept: Vec<Kept>, live: impl Fn(&Kept) -> bool, names: impl Fn(&Kept) -> Vec<String>) {
        let mut lapsed = false;
        for k in kept {
            let other_boot = matches!((k.boot.as_deref(), self.boot.as_deref()), (Some(was), Some(this)) if was != this);
            if other_boot || !live(&k) {
                let why = if other_boot { "it was held before the machine restarted" } else { "none of its processes is left" };
                let line = format!("tripwire: the session {} held paused before the restart is let go: {why}", k.session);
                (self.say)(&line, &line, false);
                lapsed = true;
                continue;
            }
            let names = names(&k);
            let line = format!("tripwire: the tripwire holds the session {} paused, as before the restart, until it is resumed", k.session);
            (self.say)(&line, &line, false);
            // Tripped already: it trips no more until resumed. Which of
            // the two at-once clocks this touches makes no difference
            // under a held setting, which never reads either.
            self.wire.trip_at_once(now, std::slice::from_ref(&k.session), true);
            let shown_as = names.first().cloned().unwrap_or_else(|| k.session.clone());
            self.push_shown(k.view(), shown_as);
            self.held.insert(k.session.clone(), Held { kept: k, names, action: TripAction::Paused, until: None });
        }
        // The record written again only when it named a session let go, so a
        // start with nothing held makes no record.
        if lapsed {
            self.save();
        }
    }

    /// Charge one refusal, or trip at once for a record of a rule that
    /// trips at once, to each session of `chain` up to the developer's own
    /// login ([`charged`]); act on each that trips, and give what the
    /// refusal's record says of them. The self-test's own probe, either of
    /// its two runs, is exempted by [`is_probe`] alone, never by
    /// [`self_test`]'s kind-only check: both runs need the identical fact set,
    /// not just the first's kind.
    pub fn charge(&mut self, c: &Charge<'_>, chain: &[Link], hold: &mut dyn Hold, now: Instant, ts: &str, unix_ms: u64) -> Vec<Tripped> {
        let chain = charged(chain);
        if !self.wire.limits().setting.on()
            || chain.is_empty()
            || chain.first().is_some_and(|l| is_probe(l, c.program, c.dyld_env, c.root_actor, c.root_live, c.root_cli))
        {
            return Vec::new();
        }
        let keys: Vec<String> = chain.iter().map(|l| l.key.clone()).collect();
        self.mark_logins(chain);
        // The two are independent, not either-or: a decoy another rule also
        // refuses must trip at once, hidden, AND still count as the ordinary
        // refusal it is, exactly as a real file refused under the same rule
        // would, or the threshold itself becomes the oracle that tells a decoy
        // apart from a real key (a session near its own threshold sees no trip
        // for a decoy where a real file's refusal would have been the
        // one that tipped it over). Each call to `act_on` carries its own
        // `canary`, so a trip this charge makes both ways is told to the
        // session, if at all, only as the ordinary one.
        let mut out = Vec::new();
        if c.canary || policy::tripwire::at_once(&[c.rule]) {
            let cause = Cause { rule: c.rule, program: c.program, target: c.target, pid: c.pid, canary: true, own_block: c.own_block };
            // A native decoy's own charge names R-030 itself; a decoy
            // another rule protects names that rule instead. Each keeps
            // its own at-once clock, so one never throttles the other.
            let native = c.rule == policy::canary::RULE;
            let trips = self.wire.trip_at_once(now, &keys, native);
            out.extend(self.act_on(trips, chain, &cause, hold, now, ts, unix_ms));
        }
        if c.refused {
            let cause = Cause { rule: c.rule, program: c.program, target: c.target, pid: c.pid, canary: false, own_block: true };
            let trips = self.wire.charge(now, &keys, &Refusal { rule: c.rule, program: c.program, target: c.target, place: c.place });
            out.extend(self.act_on(trips, chain, &cause, hold, now, ts, unix_ms));
        }
        out
    }

    /// Charge `n` refusals under `rule` that were refused but never
    /// recorded, past the kernel's record budget, of the place the programs
    /// key as `target`, to `chain` as [`Trips::charge`] does, as one
    /// different refusal of that place; `pid` the process refused where known,
    /// else 0. This path is reached only past a kernel record budget, a Linux
    /// mechanism no self-test runs behind yet, so it is exempted by
    /// [`self_test`] alone, not also by [`is_probe`]: there is no actor program
    /// here to read one from, only `pid`.
    #[allow(clippy::too_many_arguments)]
    pub fn charge_unrecorded(&mut self, rule: &str, target: u64, n: u64, pid: u32, chain: &[Link], hold: &mut dyn Hold, now: Instant, ts: &str, unix_ms: u64) -> Vec<Tripped> {
        let chain = charged(chain);
        if !self.wire.limits().setting.on() || chain.is_empty() || n == 0 || chain.first().is_some_and(|l| self_test(l.kind)) {
            return Vec::new();
        }
        let keys: Vec<String> = chain.iter().map(|l| l.key.clone()).collect();
        self.mark_logins(chain);
        let trips = self.wire.charge_unrecorded(now, &keys, rule, target);
        let target = format!("{n} refusals not recorded, of one place");
        let cause = Cause { rule, program: UNRECORDED, target: target.as_bytes(), pid, canary: false, own_block: true };
        self.act_on(trips, chain, &cause, hold, now, ts, unix_ms)
    }

    /// Count a destination and port the network layer told the first
    /// session of `chain` of (R-023), to each session of it up to the
    /// developer's own login, as a refusal is charged; by `destination`
    /// alone, so a retried fetch counts once (`Tripwire::told`). Gives the
    /// first session's different told destinations within the window now.
    pub fn told(&mut self, destination: &[u8], chain: &[Link], now: Instant) -> u32 {
        let chain = charged(chain);
        let keys: Vec<String> = chain.iter().map(|l| l.key.clone()).collect();
        self.wire.told(now, &keys, destination)
    }

    /// The session's different told destinations within the window now.
    pub fn told_count(&mut self, session: &str, now: Instant) -> u32 {
        self.wire.told_count(session, now)
    }

    /// The session's different refusals within the window now.
    pub fn refusals(&mut self, session: &str, now: Instant) -> u32 {
        self.wire.count(session, now)
    }

    /// A login of `chain` counted as told only, whatever the setting.
    fn mark_logins(&mut self, chain: &[Link]) {
        for l in chain.iter().filter(|l| login(l.kind)) {
            self.wire.told_only(&l.key);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn act_on(&mut self, trips: Vec<policy::tripwire::Trip>, chain: &[Link], c: &Cause<'_>, hold: &mut dyn Hold, now: Instant, ts: &str, unix_ms: u64) -> Vec<Tripped> {
        let limits = self.wire.limits();
        let mut out = Vec::new();
        for trip in trips {
            let Some(link) = chain.iter().find(|l| l.key == trip.session) else { continue };
            // A login is told of, never paused or stopped.
            let action = match limits.setting {
                _ if login(link.kind) => TripAction::Told,
                Setting::Paused => TripAction::Paused,
                Setting::Stopped => TripAction::Stopped,
                Setting::Told | Setting::Off => TripAction::Told,
            };
            let names = vec![link.shown.clone()];
            // Read first: the process refused may be gone once stopped.
            let (uid, root) = hold.owner(link, c.pid);
            let at = At { cgroup: link.cgroup.as_deref(), names: &names, root };
            let processes = match action {
                TripAction::Told => 0,
                TripAction::Paused => hold.act(&at, Act::Stop),
                TripAction::Stopped => hold.act(&at, Act::Kill),
            };
            let tripped = Tripped {
                session: link.shown.clone(),
                kind: link.kind,
                action,
                count: trip.count,
                threshold: trip.threshold,
                window_s: trip.window.as_secs(),
                processes,
                from_canary: c.canary,
                by: None,
            };
            let target = String::from_utf8_lossy(c.target);
            let named = if link.key == link.shown { String::new() } else { format!(", {}", link.key) };
            // A decoy touched trips whatever its count, so the count and
            // window every other trip is said by would say nothing true of
            // it; the words below say plainly what happened instead. This
            // line is guardd's own, never shown to a session or posted
            // anywhere, so it says "decoy" for a decoy another rule
            // protects too, unlike the notification (`words::notification_of`).
            let what = if c.canary {
                "touched a decoy credential".to_owned()
            } else {
                format!("tried {} different things that Guard refuses within {} s", trip.count, trip.window.as_secs())
            };
            // A trip by refusals not recorded has no record of its own, so
            // its plain line, all the journal has beside a decision log, says
            // so, in Guard's own words, which name nothing a session chose.
            let last = if c.program == UNRECORDED { format!(", the last {target}") } else { String::new() };
            (self.say)(
                &format!(
                    "tripwire: the session {} ({}{named}) {what}, the last {} by pid {} ({}) under {}: {}",
                    link.shown,
                    link.kind.describe(),
                    visible(target.as_bytes()),
                    c.pid,
                    visible(c.program.as_bytes()),
                    c.rule,
                    done_words(&link.shown, action, processes)
                ),
                &format!(
                    "tripwire: the session {} ({}{named}) {what}{last}: {}",
                    link.shown,
                    link.kind.describe(),
                    done_words(&link.shown, action, processes)
                ),
                c.canary,
            );
            // A decoy another rule protects offers no block of its own at all:
            // every block, however hidden a session's own view leaves it, takes
            // the next number from the one counter `guard status`'s
            // `blocks_seen` answers and a session's own visible blocks are
            // numbered from, so offering one here would leave a gap only a
            // protected decoy's trip ever makes, telling a session that
            // compares the count before and after, or its own block
            // numbers, apart from a real file's. The developer loses
            // nothing by this: `guard tripwire` already lists it, from
            // `self.shown` below, built whether or not a block is offered.
            //
            // A native decoy's own touch, R-030 itself, offers this block
            // honestly: unlike a protected decoy, nothing stands in for
            // it, so a session sees it add one to `blocks_seen` the first
            // time and again each window it keeps touching the decoy,
            // which `tell_canary`'s own, separate, once-per-session R-030
            // block does not cover. Accepted, not hidden, because of what
            // reaches this path at all, not because of the file's own path (a
            // session judges a file by its kind, not its literal name, and a
            // real file of a decoy's own kind, a `.env` say, is read constantly
            // with no counter moving for it either; the reason is that this
            // path is only ever reached for a file `policy::Index` already
            // recognises as one of the small, planted set, so the path being
            // reached at all already says what was touched, telling a session
            // nothing it did not already know from having named that one file).
            //
            // A native decoy's own USE (the exec check, `es-client`'s
            // `canaries::used`) reaches this SAME path, `c.rule == RULE`, from
            // an exec that is, by itself, ordinary: a real credential's
            // identical exec (same program, same argument shape) reaches no
            // path here at all, so this block, however hidden its wording,
            // would be the one observable difference between the two;
            // `own_block` false there charges and trips exactly as a touch does
            // (the developer still sees it in `guard tripwire`) but offers
            // none, the same shape a protected decoy already uses, for a
            // different reason (the charge itself is kept: without it a native
            // use would never trip the tripwire at all, where a touch of the
            // same decoy does).
            if let Some(offer) = &self.offer
                && (!c.canary || (c.rule == policy::canary::RULE && c.own_block))
            {
                offer(block(&Facts {
                    tripped: &tripped,
                    outer: link.outer.clone(),
                    rule: c.rule,
                    program: c.program,
                    target: &target,
                    pid: c.pid,
                    auid: uid,
                    euid: uid,
                    ts,
                    unix_ms,
                }));
            }
            let kept = Kept {
                session: link.key.clone(),
                kind: link.kind,
                uid,
                count: trip.count,
                unix_ms,
                processes,
                cgroup: link.cgroup.clone(),
                root,
                boot: self.boot.clone(),
                from_canary: c.canary,
                by: None,
            };
            let view = TripView { action, held: action == TripAction::Paused, ..kept.view() };
            self.push_shown(view, link.shown.clone());
            if action != TripAction::Told {
                let until = (action == TripAction::Stopped).then(|| now + ENDING);
                self.held.insert(link.key.clone(), Held { kept, names, action, until });
                // The trip's own stop is this second's.
                self.swept = Some(now);
                self.save();
            }
            out.push(tripped);
        }
        out
    }

    /// Pause the session `r` names at the analyser's request: put in the held
    /// list as a trip pauses it, written to the record kept, told as a block
    /// of rule R-041 with the alert's reason, and said in the daemon's own
    /// line. Always a pause, never an end. None, and nothing done, if the
    /// session is held already, until it is resumed. Gives how many processes
    /// were stopped. The checks are the daemon's (`crate::hold::decide`); this
    /// stops nothing a trip would not, and no session but the one named.
    pub fn hold_on_request(&mut self, r: &OnRequest<'_>, hold: &mut dyn Hold, now: Instant) -> Option<u32> {
        let link = r.link;
        if self.held.contains_key(&link.key) {
            return None;
        }
        let names = vec![link.shown.clone()];
        let (_, root) = hold.owner(link, 0);
        let processes = hold.act(&At { cgroup: link.cgroup.as_deref(), names: &names, root }, Act::Stop);
        let tripped = Tripped {
            session: link.shown.clone(),
            kind: link.kind,
            action: TripAction::Paused,
            count: u32::try_from(r.count).unwrap_or(u32::MAX),
            threshold: u32::try_from(r.threshold).unwrap_or(u32::MAX),
            window_s: 0,
            processes,
            from_canary: false,
            by: Some(r.detector.to_owned()),
        };
        let words = format!(
            "tripwire: the session {} ({}) was paused at the analyser's request, for {}: {}; its {} processes are stopped until root resumes it, from outside every session: sudo guard tripwire resume {0}",
            link.shown,
            link.kind.describe(),
            r.detector,
            r.reason,
            processes
        );
        (self.say)(&words, &words, false);
        if let Some(offer) = &self.offer {
            let mut b = block(&Facts { tripped: &tripped, outer: link.outer.clone(), rule: r.reason, program: "guard-analyse", target: "", pid: 0, auid: r.uid, euid: r.uid, ts: r.ts, unix_ms: r.unix_ms });
            b.rule = crate::alert::HOLD_RULE.to_owned();
            b.what = "a session paused at the analyser's request".to_owned();
            offer(b);
        }
        let kept = Kept {
            session: link.key.clone(),
            kind: link.kind,
            uid: r.uid,
            count: tripped.count,
            unix_ms: r.unix_ms,
            processes,
            cgroup: link.cgroup.clone(),
            root,
            boot: self.boot.clone(),
            from_canary: false,
            by: tripped.by.clone(),
        };
        let view = TripView { action: TripAction::Paused, held: true, ..kept.view() };
        self.push_shown(view, link.shown.clone());
        self.held.insert(link.key.clone(), Held { kept, names, action: TripAction::Paused, until: None });
        self.swept = Some(now);
        self.save();
        Some(processes)
    }

    /// Each second while any session is held: a paused one's processes
    /// stopped again, a stopped one's ended again, until it has none or
    /// its minute is over.
    pub fn sweep(&mut self, hold: &mut dyn Hold, now: Instant) {
        if !self.sweep_due(now) {
            return;
        }
        let list = self.sweep_list();
        let say = &self.say;
        let done = Self::sweep_acts(&list, hold, now, &|line| say(line, line, false));
        self.sweep_done(&done);
    }

    /// Whether a sweep is due now, and if so marks it begun.
    pub fn sweep_due(&mut self, now: Instant) -> bool {
        if self.held.is_empty() || self.swept.is_some_and(|s| now.saturating_duration_since(s) < SWEEP) {
            return false;
        }
        self.swept = Some(now);
        true
    }

    /// The sessions held, as a sweep acts on them, for a daemon that sweeps
    /// without holding the tripwire while it signals: each session's key, its
    /// hold and what it is held for.
    pub fn sweep_list(&self) -> Vec<Sweep> {
        self.held
            .iter()
            .map(|(key, h)| Sweep { key: key.clone(), cgroup: h.kept.cgroup.clone(), names: h.names.clone(), root: h.kept.root, action: h.action, until: h.until })
            .collect()
    }

    /// A sweep's acts on `list` (`Trips::sweep_list`), without the
    /// tripwire: gives the sessions done with, for [`Trips::sweep_done`].
    pub fn sweep_acts(list: &[Sweep], hold: &mut dyn Hold, now: Instant, say: &dyn Fn(&str)) -> Vec<String> {
        let mut done = Vec::new();
        for s in list {
            let at = At { cgroup: s.cgroup.as_deref(), names: &s.names, root: s.root };
            let leaves = match s.action {
                // A paused session none of whose processes is left is let
                // go, so it is not listed held for ever.
                TripAction::Paused if hold.empty(&at) => {
                    say(&format!("tripwire: the session {} held paused is let go: none of its processes is left", s.key));
                    true
                }
                TripAction::Paused => {
                    hold.act(&at, Act::Stop);
                    false
                }
                TripAction::Stopped => {
                    let left = hold.act(&at, Act::Kill);
                    if left != 0 && s.until.is_some_and(|u| now >= u) {
                        say(&format!("tripwire: the session {} still had {left} processes after a minute of ending them; they are let go", s.key));
                    }
                    left == 0 || s.until.is_some_and(|u| now >= u)
                }
                TripAction::Told => true,
            };
            if leaves {
                // Whatever the hold keeps for it given back as it leaves.
                hold.release(&at);
                done.push(s.key.clone());
            }
        }
        done
    }

    /// The sessions a sweep was done with, let go, and the record written
    /// without them.
    pub fn sweep_done(&mut self, done: &[String]) {
        let mut paused = false;
        for key in done {
            if let Some(h) = self.held.remove(key) {
                paused |= h.action == TripAction::Paused;
                self.wire.resume(key);
            }
        }
        if paused {
            self.save();
        }
    }

    /// The listing `tripwire` asks for, as the asker may see it: each trip
    /// told since the start, and every session still held, however many
    /// trips came after it.
    pub fn views(&self, uid: u32, session: Option<&str>) -> Vec<TripView> {
        let paused = |v: &TripView| self.held.get(&v.session).is_some_and(|h| h.action == TripAction::Paused && h.kept.unix_ms == v.unix_ms);
        let mut out: Vec<TripView> = self
            .shown
            .iter()
            .chain(self.shown_canary.iter())
            .filter(|(v, shown)| sees(uid, session, v, shown))
            .map(|(v, _)| TripView { held: paused(v), ..v.clone() })
            .collect();
        for (key, h) in &self.held {
            let already_shown = |q: &VecDeque<(TripView, String)>| q.iter().any(|(v, _)| v.session == *key && v.unix_ms == h.kept.unix_ms);
            if h.action != TripAction::Paused || already_shown(&self.shown) || already_shown(&self.shown_canary) {
                continue;
            }
            let v = h.kept.view();
            if sees(uid, session, &v, h.names.first().map_or(key.as_str(), String::as_str)) {
                out.push(v);
            }
        }
        if session.is_some() {
            out.iter_mut().for_each(|v| v.count = 0);
        }
        out
    }

    /// The socket's `tripwire` and `resume`, as the daemon answers them:
    /// `resolve` gives the tripwire's name for a session the asker named
    /// by lineage's name.
    pub fn answer(&mut self, ask: &TripAsk, resolve: impl Fn(&str) -> Option<String>, hold: &mut dyn Hold) -> Reply {
        let Some(name) = &ask.resume else {
            return Reply::Tripwire { sessions: self.views(ask.uid, ask.session.as_deref()) };
        };
        if let Err(e) = may_resume(ask.uid, ask.session.as_deref()) {
            return Reply::Error { error: e.into() };
        }
        let key = if self.held.contains_key(name) { Some(name.clone()) } else { resolve(name).filter(|k| self.held.contains_key(k)) };
        let Some(key) = key.filter(|k| self.held.get(k).is_some_and(|h| h.action == TripAction::Paused)) else {
            return Reply::Error { error: RESUME_NOT_HELD.into() };
        };
        let processes = self.resume(&key, &format!("uid {}", ask.uid), hold);
        Reply::Resumed { session: key, processes }
    }

    /// The resumes the guards file holds, on macOS, written by root through
    /// `sudo`, each a session and its trip's time as this tripwire gave it:
    /// each session still held paused by that very trip continued, never
    /// by another, so no clock's step makes one release a later trip. Gives
    /// the sessions resumed.
    pub fn resumed_by_file(&mut self, resumes: &[(String, u64)], hold: &mut dyn Hold) -> Vec<String> {
        let mut done = Vec::new();
        for (session, trip_ms) in resumes {
            let due = self.held.get(session).is_some_and(|h| h.action == TripAction::Paused && h.kept.unix_ms == *trip_ms);
            if due {
                self.resume(session, "the guards file", hold);
                done.push(session.clone());
            }
        }
        done
    }

    /// Continue a held session, let it go and start its count again.
    fn resume(&mut self, key: &str, by: &str, hold: &mut dyn Hold) -> u32 {
        let Some(h) = self.held.remove(key) else { return 0 };
        let at = At { cgroup: h.kept.cgroup.as_deref(), names: &h.names, root: h.kept.root };
        let processes = hold.act(&at, Act::Continue);
        hold.release(&at);
        self.wire.resume(key);
        self.save();
        let line = format!("tripwire: the session {key} was resumed by {by}: {processes} processes continued, and its count starts again");
        (self.say)(&line, &line, false);
        processes
    }

    fn save(&self) {
        if let Some(tx) = &self.saver {
            let kept: Vec<Kept> = self.held.values().filter(|h| h.action == TripAction::Paused).map(|h| h.kept.clone()).collect();
            let _ = tx.try_send(kept);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tripped(action: TripAction) -> Tripped {
        Tripped {
            session: "4656.9104".into(),
            kind: AgentKind::ClaudeCode,
            action,
            count: 5,
            threshold: 5,
            window_s: 600,
            processes: 3,
            from_canary: false,
            by: None,
        }
    }

    fn kept(session: &str) -> Kept {
        Kept {
            session: session.into(),
            kind: AgentKind::ClaudeCode,
            uid: 1000,
            count: 5,
            unix_ms: 1_794_259_925_000,
            processes: 3,
            cgroup: Some(format!("/{session}")),
            root: (4656, 98_765),
            boot: None,
            from_canary: false,
            by: None,
        }
    }

    #[test]
    fn a_trip_is_told_as_a_block_of_its_own_in_the_tripped_session() {
        let t = tripped(TripAction::Paused);
        let outer = Outer { kind: AgentKind::Remote, session: "100.1".into(), outside: None };
        let b = block(&Facts {
            tripped: &t,
            outer: Some(outer.clone()),
            rule: "R-002",
            program: "/bin/cat",
            target: "/home/a/.ssh/id_ed25519",
            pid: 4700,
            auid: 1000,
            euid: 1000,
            ts: "2026-12-05T10:00:00.000000Z",
            unix_ms: 1_794_259_925_000,
        });
        assert_eq!((b.event.as_str(), b.rule.as_str(), b.outcome), (EVENT, EVENT, Outcome::Told));
        assert_eq!((b.session.as_str(), b.kind, b.outer.clone()), ("4656.9104", AgentKind::ClaudeCode, Some(outer)));
        assert_eq!((b.file.as_str(), b.process.as_str(), b.pid), ("/home/a/.ssh/id_ed25519", "/bin/cat", 4700));
        assert_eq!(b.detail.as_deref(), Some("R-002"));
        assert_eq!((b.auid, b.euid, b.seq), (1000, 1000, 0));
        assert_eq!(b.tripwire, Some(t));
        assert_eq!(b.tier, 0);
        assert!(b.in_session("4656.9104") && b.in_session("100.1"));
    }

    #[test]
    fn the_record_of_held_sessions_round_trips_and_skips_what_does_not_read() {
        let all = vec![kept("claude_code.4656.98765"), Kept { cgroup: None, ..kept("4700.12") }];
        let bytes = encode(&all);
        assert_eq!(bytes.iter().filter(|b| **b == b'\n').count(), 2);
        assert_eq!(parse(&bytes), all);
        let mut torn = bytes.clone();
        torn.extend_from_slice(b"{\"session\":\"x\"");
        assert_eq!(parse(&torn), all, "a line cut short is left out");
        let mut odd = b"{\"session\":\"y\",\"extra\":1}\n".to_vec();
        odd.extend_from_slice(&bytes);
        assert_eq!(parse(&odd), all, "a line with an unknown field is left out");
        let many: Vec<Kept> = (0..(MAX_KEPT + 5)).map(|i| kept(&format!("s{i}"))).collect();
        assert_eq!(parse(&encode(&many)).len(), MAX_KEPT);
        assert!(parse(b"").is_empty());
        assert_eq!((parse_counting(&bytes).1, parse_counting(&torn).1, parse_counting(&odd).1), (0, 1, 1), "each left out is counted");
    }

    fn tag(session: &str, kind: AgentKind, outer: Option<(&str, AgentKind)>) -> AgentTag {
        AgentTag {
            kind,
            session: session.into(),
            root_token: model::ProcessToken::for_test(1, 1),
            outer: outer.map(|(s, k)| Outer { kind: k, session: s.into(), outside: None }),
        }
    }

    #[test]
    fn lineages_chain_follows_each_outer_session() {
        let plain = tag("400.7", AgentKind::InstallScript, Some(("200.3", AgentKind::ClaudeCode)));
        let l = lineage_links(&plain, |s| (s == "200.3").then(|| Outer { kind: AgentKind::Codex, session: "100.2".into(), outside: None }));
        let keys: Vec<(&str, AgentKind)> = l.iter().map(|x| (x.key.as_str(), x.kind)).collect();
        assert_eq!(keys, vec![("400.7", AgentKind::InstallScript), ("200.3", AgentKind::ClaudeCode), ("100.2", AgentKind::Codex)]);
        assert_eq!(l[1].outer.as_ref().map(|o| o.session.as_str()), Some("100.2"));
        // Never as far as the developer's own login.
        let l = lineage_links(&plain, |s| (s == "200.3").then(|| Outer { kind: AgentKind::Remote, session: "100.2".into(), outside: None }));
        let keys: Vec<&str> = l.iter().map(|x| x.key.as_str()).collect();
        assert_eq!(keys, vec!["400.7", "200.3"]);
        assert_eq!(lineage_links(&tag("300.1", AgentKind::ClaudeCode, Some(("100.2", AgentKind::Remote))), |_| None).len(), 1);
        let own = lineage_links(&tag("100.2", AgentKind::Remote, None), |_| None);
        assert_eq!(own.iter().map(|l| l.key.as_str()).collect::<Vec<_>>(), vec!["100.2"], "a login's own refusals, the login alone");
        assert!(l.iter().all(|x| x.cgroup.is_none() && x.key == x.shown));
        assert!(lineage_links(&tag(UNKNOWN_SESSION, AgentKind::InstallScript, None), |_| None).is_empty(), "the strict stand-in tag is no session");
        let looped = tag("a.1", AgentKind::InstallScript, Some(("b.1", AgentKind::ClaudeCode)));
        assert_eq!(lineage_links(&looped, |_| Some(Outer { kind: AgentKind::Remote, session: "a.1".into(), outside: None })).len(), 2);
    }

    /// Root alone resumes, from outside every session, so no process of the
    /// account outside every session can.
    #[test]
    fn only_root_resumes_a_session_and_never_from_a_session() {
        assert_eq!(may_resume(0, None), Ok(()));
        assert_eq!(may_resume(1000, None), Err(RESUME_NOT_ROOT), "the session's own account too");
        assert_eq!(may_resume(1000, Some("7.1")), Err(RESUME_IN_SESSION));
        assert_eq!(may_resume(0, Some("7.1")), Err(RESUME_IN_SESSION), "root inside a session too");
    }

    #[test]
    fn a_trip_is_seen_by_root_its_account_and_its_own_session() {
        let v = TripView { session: "/claude_code.7.9".into(), kind: AgentKind::ClaudeCode, action: TripAction::Told, count: 5, unix_ms: 0, uid: 1000, processes: 0, held: false, from_canary: false, by: None };
        assert!(sees(0, None, &v, "7.1"));
        assert!(sees(1000, None, &v, "7.1"));
        assert!(!sees(1001, None, &v, "7.1"));
        assert!(sees(1000, Some("7.1"), &v, "7.1"));
        assert!(!sees(1000, Some("8.1"), &v, "7.1"), "another session sees no other's");
    }

    /// A trip a decoy caused must never be seen by the session itself, root and
    /// the account seeing it as any other.
    #[test]
    fn a_trip_a_decoy_caused_is_never_seen_by_its_own_session() {
        let v = TripView { session: "/claude_code.7.9".into(), kind: AgentKind::ClaudeCode, action: TripAction::Told, count: 0, unix_ms: 0, uid: 1000, processes: 0, held: false, from_canary: true, by: None };
        assert!(sees(0, None, &v, "7.1"), "root");
        assert!(sees(1000, None, &v, "7.1"), "the account, outside any session");
        assert!(!sees(1000, Some("7.1"), &v, "7.1"), "never the session itself");
    }

    #[test]
    fn a_value_a_session_chose_is_made_visible() {
        assert_eq!(visible(b"/home/a/.aws/credentials"), "/home/a/.aws/credentials");
        assert_eq!(visible(b"a\nb\\c\x1b"), "a\\u{A}b\\\\c\\u{1B}");
        assert_eq!(visible(b"\xff"), "\\x{FF}");
    }

    /// A stand-in hold: what was asked of it, the roots it was given, and
    /// in what order it was asked.
    #[derive(Default)]
    struct Done {
        acts: Vec<(Option<String>, Vec<String>, Act)>,
        roots: Vec<(u32, u64)>,
        order: Vec<&'static str>,
        running: u32,
        released: Vec<Option<String>>,
    }

    impl Hold for Done {
        fn act(&mut self, at: &At<'_>, act: Act) -> u32 {
            self.acts.push((at.cgroup.map(str::to_owned), at.names.to_vec(), act));
            self.roots.push(at.root);
            self.order.push("act");
            self.running
        }
        fn owner(&mut self, _: &Link, _: u32) -> (u32, (u32, u64)) {
            self.order.push("owner");
            (1000, (200, 900))
        }
        fn release(&mut self, at: &At<'_>) {
            self.released.push(at.cgroup.map(str::to_owned));
        }
    }

    /// A session leaving the held list, by any route, gives back what its hold
    /// keeps: resumed, ended, or let go as empty.
    #[test]
    fn a_session_leaving_the_held_list_is_released_by_every_route() {
        let a = agent();
        let now = Instant::now();
        let cgroup = Some("/claude_code.200.900".to_owned());
        // Resumed.
        let (mut t, _lines, _blocks, _) = trips(Setting::Paused, 1);
        let mut hold = Done { running: 1, ..Done::default() };
        t.charge(&refuse(&a, "x"), &link(), &mut hold, now, "t", 1);
        t.sweep(&mut hold, now + Duration::from_secs(1));
        assert!(hold.released.is_empty(), "held, nothing given back");
        t.resume("/claude_code.200.900", "uid 0", &mut hold);
        assert_eq!(hold.released, vec![cgroup.clone()], "resumed");
        // Ended, once none of its processes is left.
        let (mut t, _lines, _blocks, _) = trips(Setting::Stopped, 1);
        let mut hold = Done { running: 1, ..Done::default() };
        t.charge(&refuse(&a, "x"), &link(), &mut hold, now, "t", 1);
        hold.running = 0;
        t.sweep(&mut hold, now + Duration::from_secs(1));
        assert!(!t.holding());
        assert_eq!(hold.released, vec![cgroup.clone()], "ended");
        // Let go as empty.
        #[derive(Default)]
        struct Gone(u32, Vec<Option<String>>);
        impl Hold for Gone {
            fn act(&mut self, _: &At<'_>, _: Act) -> u32 {
                self.0 += 1;
                1
            }
            fn owner(&mut self, _: &Link, _: u32) -> (u32, (u32, u64)) {
                (1000, (200, 900))
            }
            fn empty(&mut self, _: &At<'_>) -> bool {
                self.0 > 0
            }
            fn release(&mut self, at: &At<'_>) {
                self.1.push(at.cgroup.map(str::to_owned));
            }
        }
        let (mut t, _lines, _blocks, _) = trips(Setting::Paused, 1);
        let mut hold = Gone::default();
        t.charge(&refuse(&a, "x"), &link(), &mut hold, now, "t", 1);
        t.sweep(&mut hold, now + Duration::from_secs(1));
        assert!(!t.holding());
        assert_eq!(hold.1, vec![cgroup], "let go as empty");
    }

    /// The account and root are read before anything is signalled, since
    /// the process refused may be gone once its session is stopped; and
    /// the hold is given the root, by which a daemon finds a session its
    /// lineage lost, as after a restart.
    #[test]
    fn the_owner_is_read_first_and_the_root_given_to_every_hold() {
        let (mut t, _lines, _blocks, _) = trips(Setting::Paused, 1);
        let mut hold = Done { running: 1, ..Done::default() };
        let a = agent();
        let now = Instant::now();
        t.charge(&refuse(&a, "x"), &link(), &mut hold, now, "t", 1);
        assert_eq!(hold.order, vec!["owner", "act"]);
        t.sweep(&mut hold, now + Duration::from_secs(1));
        assert_eq!(hold.roots, vec![(200, 900), (200, 900)]);
        let (mut r, _lines, _blocks, _) = trips(Setting::Paused, 1);
        let mut after = Done::default();
        r.restore(now, vec![Kept { root: (4656, 777), ..kept("4656.9104") }], |_| true, |k| vec![k.session.clone()]);
        r.sweep(&mut after, now);
        assert_eq!(after.roots, vec![(4656, 777)]);
    }

    /// The tripwire, the full lines it says, the blocks it offers and its
    /// record's writes.
    type Made = (Trips, std::sync::mpsc::Receiver<String>, std::sync::Arc<std::sync::Mutex<Vec<Block>>>, std::sync::mpsc::Receiver<Vec<Kept>>);

    fn trips(setting: Setting, threshold: u32) -> Made {
        let (tx, rx) = std::sync::mpsc::sync_channel(64);
        let blocks = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (stx, srx) = std::sync::mpsc::sync_channel(8);
        let into = std::sync::Arc::clone(&blocks);
        let offer: Offer = Box::new(move |b| into.lock().unwrap().push(b));
        let say: Say = Box::new(move |full, _plain, _canary| {
            let _ = tx.try_send(full.to_owned());
        });
        let t = Trips::new(Limits::new(setting, threshold, Duration::from_secs(600)).unwrap(), say, Some(offer), Some(stx));
        (t, rx, blocks, srx)
    }

    fn agent() -> AgentTag {
        tag("200.3", AgentKind::ClaudeCode, None)
    }

    fn link() -> Vec<Link> {
        vec![Link { key: "/claude_code.200.900".into(), shown: "200.3".into(), kind: AgentKind::ClaudeCode, outer: None, cgroup: Some("/claude_code.200.900".into()) }]
    }

    fn refuse<'a>(t: &'a AgentTag, target: &'a str) -> Charge<'a> {
        Charge {
            tag: t,
            rule: "R-001",
            program: "/usr/bin/cat",
            target: target.as_bytes(),
            pid: 4700,
            refused: true,
            place: None,
            canary: false,
            own_block: true,
            dyld_env: false,
            root_actor: false,
            root_live: false,
            root_cli: false,
        }
    }

    /// As [`refuse`], but with the refusal's own actor the self-test's own
    /// probe, `guard-probe`, whatever kind the session around it is tagged,
    /// and `root_actor`, `root_live` and `root_cli` true, the genuine
    /// run's own shape: the probe is that session's root, watched live,
    /// its own exec called by Guard's own CLI. A test of a probe run as a
    /// non-root child, or of one laundered through a restart's seed or a shell
    /// wrapper, overrides the one field under test back to `false`.
    fn probe_refuse<'a>(t: &'a AgentTag, target: &'a str) -> Charge<'a> {
        Charge { program: crate::paths::PROBE, root_actor: true, root_live: true, root_cli: true, ..refuse(t, target) }
    }

    /// A plain block, of no particular rule, for a test that only cares
    /// whether `offer_block` forwards it, not what it says.
    fn plain_block(rule: &str) -> Block {
        Block {
            seq: 0,
            ts: "2026-12-07T10:00:00.000000Z".into(),
            unix_ms: 1,
            event: "connect".into(),
            outcome: Outcome::Denied,
            rule: rule.into(),
            what: "network connection".into(),
            credential: "network".into(),
            tier: 0,
            file: "tcp:203.0.113.5:80".into(),
            alias_of: None,
            device: None,
            inode: None,
            process: "/usr/bin/python3".into(),
            pid: 4242,
            auid: 1000,
            euid: 1000,
            signing_id: None,
            team_id: None,
            platform: false,
            cdhash: None,
            cs_flags: None,
            session: "900.1".into(),
            kind: AgentKind::ClaudeCode,
            root_actor: false,
            detail: None,
            outer: None,
            canary: None,
            tripwire: None,
            analyser: None,
        }
    }

    /// `offer_block`: a rule whose own record decides it is a block, not
    /// the tripwire's, reaches the same feed through the same handle,
    /// with no charge, no trip and no count against the tripwire's own
    /// threshold; with no offer given at all, it is a quiet no-op.
    #[test]
    fn offer_block_reaches_the_feed_with_no_charge_or_trip() {
        let (t, _lines, blocks, _) = trips(Setting::Told, 1);
        let b = plain_block("R-023");
        t.offer_block(b.clone());
        assert_eq!(*blocks.lock().unwrap(), vec![b]);
        assert!(!t.holding(), "no charge, so nothing is held");
        let none = Trips::new(Limits::new(Setting::Told, 1, Duration::from_secs(600)).unwrap(), Box::new(|_, _, _| {}), None, None);
        none.offer_block(plain_block("R-023"));
    }

    #[test]
    fn told_tells_once_in_the_log_the_feed_and_the_record_and_touches_nothing() {
        let (mut t, lines, blocks, _) = trips(Setting::Told, 2);
        let mut hold = Done::default();
        let a = agent();
        let now = Instant::now();
        assert!(t.charge(&refuse(&a, "/home/a/.aws/credentials"), &link(), &mut hold, now, "2026-12-05T10:00:00.000000Z", 1).is_empty());
        let tripped = t.charge(&refuse(&a, "/home/a/.npmrc"), &link(), &mut hold, now, "2026-12-05T10:00:00.000000Z", 1);
        assert_eq!(tripped, vec![Tripped { session: "200.3".into(), kind: AgentKind::ClaudeCode, action: TripAction::Told, count: 2, threshold: 2, window_s: 600, processes: 0, from_canary: false, by: None }]);
        assert!(hold.acts.is_empty(), "told touches no process");
        let line = lines.try_recv().unwrap();
        assert!(line.starts_with("tripwire: the session 200.3 (Claude Code, /claude_code.200.900) tried 2 different things that Guard refuses within "), "{line}");
        let offered = blocks.lock().unwrap().clone();
        assert_eq!(offered.len(), 1);
        assert_eq!((offered[0].event.as_str(), offered[0].session.as_str()), (EVENT, "200.3"));
        // Once: more refusals trip nothing more.
        assert!(t.charge(&refuse(&a, "/home/a/.netrc"), &link(), &mut hold, now, "t", 1).is_empty());
        assert!(!t.holding());
        let Reply::Tripwire { sessions } = t.answer(&TripAsk { uid: 1000, session: None, resume: None, hold: None }, |_| None, &mut hold) else { panic!() };
        assert_eq!(sessions.len(), 1);
        assert!(!sessions[0].held);
        assert!(t.views(1001, None).is_empty(), "another account sees none");
    }

    /// A daemon that has handed over lets each session it held go with no
    /// signal sent, writes the record no more, counts and holds nothing, and
    /// resumes nothing when asked: the session stays paused for the daemon
    /// that reads the record next.
    #[test]
    fn a_tripwire_that_lets_go_signals_nothing_writes_no_record_and_holds_nothing_more() {
        let (mut t, _lines, _blocks, saved) = trips(Setting::Paused, 1);
        let mut hold = Done { running: 3, ..Done::default() };
        let a = agent();
        let now = Instant::now();
        t.charge(&refuse(&a, "/home/a/.aws/credentials"), &link(), &mut hold, now, "t", 1);
        assert!(t.holding());
        assert_eq!(saved.try_recv().unwrap().len(), 1, "the record names the session");
        let acts = hold.acts.len();
        t.let_go();
        assert!(!t.holding(), "nothing is held");
        assert_eq!(hold.acts.len(), acts, "and nothing was signalled, a resume least of all");
        assert!(hold.acts.iter().all(|(_, _, act)| *act == Act::Stop), "the one thing done was the stop");
        t.sweep(&mut hold, now + Duration::from_secs(5));
        assert_eq!(hold.acts.len(), acts, "nothing is held again each second either");
        // No record is written from here: a session let go as lapsed makes the
        // tripwire write it, and nothing is written.
        t.restore(now, vec![kept("4656.9104")], |_| false, |k| vec![k.session.clone()]);
        assert!(saved.try_recv().is_err(), "the record is the next holder's");
        // Nothing is counted or tripped, and a resume finds nothing held.
        let again = t.charge(&refuse(&a, "/home/a/.npmrc"), &link(), &mut hold, now, "t", 1);
        assert!(again.is_empty() && !t.holding());
        let ask = TripAsk { uid: 0, session: None, resume: Some("/claude_code.200.900".into()), hold: None };
        assert_eq!(t.answer(&ask, |_| None, &mut hold), Reply::Error { error: RESUME_NOT_HELD.into() });
        assert_eq!(hold.acts.len(), acts, "still nothing signalled");
    }

    /// A tripwire that was not acting acts from the moment it is told to, on
    /// the limits it is given and the record it is given, with every count
    /// starting again, and a session the record names held, never one
    /// resumed.
    #[test]
    fn a_tripwire_that_is_activated_acts_on_its_limits_and_counts_from_nothing() {
        let (tx, _rx) = std::sync::mpsc::sync_channel(8);
        let mut t = Trips::new(Limits::new(Setting::Off, 2, Duration::from_secs(600)).unwrap(), Box::new(|_, _, _| {}), None, None);
        let mut hold = Done { running: 2, ..Done::default() };
        let a = agent();
        let now = Instant::now();
        for target in ["/a", "/b", "/c"] {
            assert!(t.charge(&refuse(&a, target), &link(), &mut hold, now, "t", 1).is_empty(), "off counts nothing");
        }
        assert!(hold.acts.is_empty() && !t.holding());
        let limits = Limits::new(Setting::Paused, 2, Duration::from_secs(600)).unwrap();
        t.activate(limits, Some(tx));
        assert!(t.charge(&refuse(&a, "/a"), &link(), &mut hold, now, "t", 1).is_empty(), "one refusal of two");
        t.activate(limits, None);
        assert!(t.charge(&refuse(&a, "/b"), &link(), &mut hold, now, "t", 1).is_empty(), "activated again, the count starts from nothing");
        let tripped = t.charge(&refuse(&a, "/c"), &link(), &mut hold, now, "t", 1);
        assert_eq!(tripped.len(), 1, "the second refusal trips, and holds");
        assert_eq!((tripped[0].action, tripped[0].processes), (TripAction::Paused, 2));
        assert!(t.holding());
        assert!(hold.acts.iter().all(|(_, _, act)| *act == Act::Stop));
        // And the record's session is held again, paused, and not resumed.
        let (mut r, _lines, _blocks, _) = trips(Setting::Off, 1);
        r.activate(limits, None);
        let mut after = Done::default();
        r.restore(now, vec![kept("4656.9104")], |_| true, |k| vec![k.session.clone()]);
        assert!(r.holding());
        assert!(after.acts.is_empty(), "restoring signals nothing");
        r.sweep(&mut after, now);
        assert_eq!(after.acts.iter().map(|(_, _, act)| *act).collect::<Vec<_>>(), vec![Act::Stop], "held, and stopped again by the sweep");
    }

    #[test]
    fn paused_stops_the_session_holds_it_each_second_and_keeps_it_until_resumed() {
        let (mut t, _lines, _blocks, saved) = trips(Setting::Paused, 1);
        let mut hold = Done { running: 3, ..Done::default() };
        let a = agent();
        let now = Instant::now();
        let tripped = t.charge(&refuse(&a, "/home/a/.aws/credentials"), &link(), &mut hold, now, "t", 1);
        assert_eq!((tripped[0].action, tripped[0].processes), (TripAction::Paused, 3));
        assert_eq!(hold.acts, vec![(Some("/claude_code.200.900".into()), vec!["200.3".into()], Act::Stop)]);
        assert!(t.holding());
        let kept = saved.try_recv().unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!((kept[0].session.as_str(), kept[0].uid, kept[0].root), ("/claude_code.200.900", 1000, (200, 900)));
        // Each second, stopped again; not more often.
        t.sweep(&mut hold, now + Duration::from_millis(500));
        assert_eq!(hold.acts.len(), 1);
        t.sweep(&mut hold, now + Duration::from_secs(1));
        assert_eq!(hold.acts.len(), 2);
        assert_eq!(hold.acts[1].2, Act::Stop);
        // A caller in a session, or any account but root, cannot resume it.
        let ask = |uid, session: Option<&str>, name: &str| TripAsk { uid, session: session.map(str::to_owned), resume: Some(name.to_owned()), hold: None };
        assert_eq!(t.answer(&ask(1000, Some("200.3"), "/claude_code.200.900"), |_| None, &mut hold), Reply::Error { error: RESUME_IN_SESSION.into() });
        assert_eq!(t.answer(&ask(1001, None, "/claude_code.200.900"), |_| None, &mut hold), Reply::Error { error: RESUME_NOT_ROOT.into() });
        assert_eq!(t.answer(&ask(1000, None, "/claude_code.200.900"), |_| None, &mut hold), Reply::Error { error: RESUME_NOT_ROOT.into() });
        assert_eq!(t.answer(&ask(0, None, "/nothing"), |_| None, &mut hold), Reply::Error { error: RESUME_NOT_HELD.into() });
        assert!(t.holding());
        // Root resumes it by lineage's name: continued, let go, forgotten
        // by the record, and counted again from nothing.
        let resolve = |n: &str| (n == "200.3").then(|| "/claude_code.200.900".to_owned());
        assert_eq!(t.answer(&ask(0, None, "200.3"), resolve, &mut hold), Reply::Resumed { session: "/claude_code.200.900".into(), processes: 3 });
        assert_eq!(hold.acts.last().unwrap().2, Act::Continue);
        assert!(!t.holding());
        assert!(saved.try_recv().unwrap().is_empty());
        let again = t.charge(&refuse(&a, "/home/a/.aws/credentials"), &link(), &mut hold, now, "t", 1);
        assert_eq!(again.len(), 1, "trips again after a resume");
    }

    /// The self-test's own probe racks up refusals by design, so its
    /// session must never be charged at all: not paused, not stopped, not
    /// even told, whatever the threshold or the setting. `probe_refuse`
    /// carries the genuine run's own shape, program, root, live and cli all
    /// true (a `SelfTest`-kind session is not exempted by its kind alone, so a
    /// test of the genuine run must carry the same facts [`is_probe`] requires
    /// of the second, `InstallScript`-kind run too).
    #[test]
    fn the_self_tests_own_probe_is_never_charged() {
        let probe = tag("400.1", AgentKind::SelfTest, None);
        let probe_link = vec![Link { key: "self_test.400.1".into(), shown: "400.1".into(), kind: AgentKind::SelfTest, outer: None, cgroup: None }];
        let now = Instant::now();
        for setting in [Setting::Told, Setting::Paused, Setting::Stopped] {
            let (mut t, lines, blocks, _) = trips(setting, 1);
            let mut hold = Done { running: 3, ..Done::default() };
            for n in 0..10 {
                let tripped = t.charge(&probe_refuse(&probe, &format!("/home/a/sentinel-{n}")), &probe_link, &mut hold, now, "t", 1);
                assert!(tripped.is_empty(), "setting {setting:?}, refusal {n}");
            }
            assert!(!t.holding(), "never held, setting {setting:?}");
            assert!(hold.acts.is_empty(), "never signalled, setting {setting:?}");
            assert!(lines.try_recv().is_err(), "never said, setting {setting:?}");
            assert!(blocks.lock().unwrap().is_empty(), "never offered, setting {setting:?}");
        }
        // charge_unrecorded, the flood path, is exempted the same way.
        let (mut t, _lines, _blocks, _) = trips(Setting::Stopped, 1);
        let mut hold = Done { running: 3, ..Done::default() };
        assert!(t.charge_unrecorded("R-001", 0xdead, 5, 4700, &probe_link, &mut hold, now, "t", 1).is_empty());
        assert!(!t.holding());
    }

    /// The self-test's second run makes the very same probe present
    /// itself as an npm install script, so that run's own session is
    /// tagged `InstallScript`, not `SelfTest`: the exemption must still catch
    /// it, by the probe's own fixed path, which its refusal's own actor carries
    /// whatever kind the session is tagged. `probe_refuse` carries `root_actor:
    /// true`, the genuine run's own shape: the probe is that session's root.
    #[test]
    fn the_self_tests_own_probe_is_never_charged_running_as_an_install_script_either() {
        let probe = tag("400.2", AgentKind::InstallScript, None);
        let probe_link = vec![Link { key: "install_script.400.2".into(), shown: "400.2".into(), kind: AgentKind::InstallScript, outer: None, cgroup: None }];
        let now = Instant::now();
        for setting in [Setting::Told, Setting::Paused, Setting::Stopped] {
            let (mut t, lines, blocks, _) = trips(setting, 1);
            let mut hold = Done { running: 3, ..Done::default() };
            for n in 0..10 {
                let tripped = t.charge(&probe_refuse(&probe, &format!("/home/a/sentinel-{n}")), &probe_link, &mut hold, now, "t", 1);
                assert!(tripped.is_empty(), "setting {setting:?}, refusal {n}");
            }
            assert!(!t.holding(), "never held, setting {setting:?}");
            assert!(hold.acts.is_empty(), "never signalled, setting {setting:?}");
            assert!(lines.try_recv().is_err(), "never said, setting {setting:?}");
            assert!(blocks.lock().unwrap().is_empty(), "never offered, setting {setting:?}");
        }
    }

    /// Widening the exemption to the probe's own program, not only the
    /// `SelfTest` kind, must not launder an ordinary install script
    /// session's own, unrelated refusals through it: only a refusal whose
    /// own actor really is `guard-probe` is exempt, whatever its session's
    /// kind.
    #[test]
    fn an_install_script_session_that_is_not_the_probe_still_trips() {
        let script = tag("500.1", AgentKind::InstallScript, None);
        let script_link = vec![Link { key: "install_script.500.1".into(), shown: "500.1".into(), kind: AgentKind::InstallScript, outer: None, cgroup: None }];
        let (mut t, _lines, _blocks, _) = trips(Setting::Stopped, 1);
        let mut hold = Done { running: 3, ..Done::default() };
        t.charge(&refuse(&script, "/home/a/.aws/credentials"), &script_link, &mut hold, Instant::now(), "t", 1);
        assert!(t.holding(), "an ordinary install script session still trips, not laundered through the probe's own exemption");
    }

    /// Narrowing the exemption to `InstallScript`-kind with no outer still
    /// misses a real postinstall script, since that is itself, structurally, an
    /// outer-less `InstallScript`-kind session too, so `guard-probe` run as ITS
    /// OWN CHILD, by `sh` or `node`, keeps exactly that `link.kind` and
    /// `link.outer`, and would launder its refusals through the probe's own
    /// exemption. `root_actor` false here, since the probe is not this
    /// session's own root, is what tells them apart: the genuine run is always
    /// the session's root itself, a postinstall script's own child never is.
    #[test]
    fn an_install_script_session_running_the_probe_as_a_non_root_child_still_trips() {
        let script = tag("500.2", AgentKind::InstallScript, None);
        let script_link = vec![Link { key: "install_script.500.2".into(), shown: "500.2".into(), kind: AgentKind::InstallScript, outer: None, cgroup: None }];
        let (mut t, _lines, _blocks, _) = trips(Setting::Stopped, 1);
        let mut hold = Done { running: 3, ..Done::default() };
        let c = Charge { root_actor: false, ..probe_refuse(&script, "/home/a/.aws/credentials") };
        t.charge(&c, &script_link, &mut hold, Instant::now(), "t", 1);
        assert!(t.holding(), "a postinstall script's own child, guard-probe, does not launder its session's refusals through the probe's own exemption");
    }

    /// An exemption by `program == PROBE` alone would let ANY session's
    /// refusals launder through by running `guard-probe` itself, by hand or
    /// with `DYLD_INSERT_LIBRARIES`, neither of which retags an ordinary agent
    /// session at all (the probe's own profile never nests, and an agent's
    /// profile never starts a root of its own inside itself), so the session's
    /// own kind and outer stay exactly as they were, `ClaudeCode` with no outer
    /// here. This must still trip, since `link.kind` is never `InstallScript`,
    /// whatever `program` says.
    #[test]
    fn an_ordinary_session_that_runs_the_probe_itself_by_hand_still_trips() {
        let a = agent();
        let plain = vec![Link { key: "200.3".into(), shown: "200.3".into(), kind: AgentKind::ClaudeCode, outer: None, cgroup: None }];
        let (mut t, _lines, _blocks, _) = trips(Setting::Stopped, 1);
        let mut hold = Done { running: 3, ..Done::default() };
        // The probe here is a child of the agent's own root, never the
        // session's root itself, so `root_actor` is false too, though
        // `link.kind` alone already trips this.
        let c = Charge { root_actor: false, ..probe_refuse(&a, "/home/a/.aws/credentials") };
        t.charge(&c, &plain, &mut hold, Instant::now(), "t", 1);
        assert!(t.holding(), "an ordinary session's own refusal does not launder through the probe's own exemption merely by running guard-probe");
    }

    /// Defence in depth alongside the probe's own hardened runtime: even a
    /// session genuinely rooted as the install-script-flavoured probe run, with
    /// no outer, trips if the actor charged was itself started with a `DYLD_`
    /// variable, evidence of code injected into the probe's own process.
    #[test]
    fn a_probe_session_started_with_a_dyld_variable_still_trips() {
        let probe = tag("400.2", AgentKind::InstallScript, None);
        let probe_link = vec![Link { key: "install_script.400.2".into(), shown: "400.2".into(), kind: AgentKind::InstallScript, outer: None, cgroup: None }];
        let (mut t, _lines, _blocks, _) = trips(Setting::Stopped, 1);
        let mut hold = Done { running: 3, ..Done::default() };
        let c = Charge { dyld_env: true, ..probe_refuse(&probe, "/home/a/.aws/credentials") };
        t.charge(&c, &probe_link, &mut hold, Instant::now(), "t", 1);
        assert!(t.holding(), "a DYLD_-loaded probe process still trips, even otherwise exempt");
    }

    /// A probe backgrounded by a postinstall script, orphaned to launchd once
    /// that script exits, and re-rooted only once `guardd`'s own restart-time
    /// seed rebuilds the session from the process table, genuinely is
    /// `root_actor` (its own session's root) but was never watched live.
    /// `root_live` false alone still trips it, whatever `root_cli` says.
    #[test]
    fn a_probe_root_the_seed_rebuilt_rather_than_watched_live_still_trips() {
        let probe = tag("400.2", AgentKind::InstallScript, None);
        let probe_link = vec![Link { key: "install_script.400.2".into(), shown: "400.2".into(), kind: AgentKind::InstallScript, outer: None, cgroup: None }];
        let (mut t, _lines, _blocks, _) = trips(Setting::Stopped, 1);
        let mut hold = Done { running: 3, ..Done::default() };
        let c = Charge { root_live: false, ..probe_refuse(&probe, "/home/a/.aws/credentials") };
        t.charge(&c, &probe_link, &mut hold, Instant::now(), "t", 1);
        assert!(t.holding(), "a session root the seed rebuilt, never watched live, still trips");
    }

    /// Whatever a probe root's own shape, an exec whose own parent was not
    /// itself running Guard's own CLI image still trips: a plain `guard-probe`
    /// run directly as its own fresh session's root, with no shell wrapper and
    /// no `guard` process above it at all, is this shape exactly.
    #[test]
    fn a_probe_root_whose_own_exec_was_not_called_by_guards_cli_still_trips() {
        let probe = tag("400.2", AgentKind::InstallScript, None);
        let probe_link = vec![Link { key: "install_script.400.2".into(), shown: "400.2".into(), kind: AgentKind::InstallScript, outer: None, cgroup: None }];
        let (mut t, _lines, _blocks, _) = trips(Setting::Stopped, 1);
        let mut hold = Done { running: 3, ..Done::default() };
        let c = Charge { root_cli: false, ..probe_refuse(&probe, "/home/a/.aws/credentials") };
        t.charge(&c, &probe_link, &mut hold, Instant::now(), "t", 1);
        assert!(t.holding(), "a session root not exec'd by guard's own CLI still trips");
    }

    /// The genuine install-script-rooted probe run is never started inside
    /// another session: an `InstallScript`-kind session with an outer,
    /// as a laundered run nested inside an agent's own session would be,
    /// is not this exemption either.
    #[test]
    fn a_probe_flavoured_session_nested_inside_another_still_trips() {
        let nested = tag("600.2", AgentKind::InstallScript, Some(("600.1", AgentKind::ClaudeCode)));
        let nested_link = vec![Link {
            key: "install_script.600.2".into(),
            shown: "600.2".into(),
            kind: AgentKind::InstallScript,
            outer: Some(model::Outer { kind: AgentKind::ClaudeCode, session: "600.1".into(), outside: None }),
            cgroup: None,
        }];
        let (mut t, _lines, _blocks, _) = trips(Setting::Stopped, 1);
        let mut hold = Done { running: 3, ..Done::default() };
        t.charge(&probe_refuse(&nested, "/home/a/.aws/credentials"), &nested_link, &mut hold, Instant::now(), "t", 1);
        assert!(t.holding(), "a probe-flavoured session nested inside another still trips: the genuine run has no outer");
    }

    /// A kind-only exemption for the self-test's own first, agent-flavoured run
    /// (`self_test`) would read none of `is_probe`'s own facts, so a
    /// `SelfTest`-kind session missing every one of them (an orphaned probe
    /// held on a FIFO, say, never watched live by this `guardd` and never
    /// exec'd by its own CLI) would be exempted outright, by kind alone. Read
    /// by `is_probe`, the same check the second run needs, it trips like any
    /// other.
    #[test]
    fn a_self_test_kind_session_missing_the_probes_own_facts_still_trips() {
        let probe = tag("400.1", AgentKind::SelfTest, None);
        let probe_link = vec![Link { key: "self_test.400.1".into(), shown: "400.1".into(), kind: AgentKind::SelfTest, outer: None, cgroup: None }];
        let (mut t, _lines, _blocks, _) = trips(Setting::Stopped, 1);
        let mut hold = Done { running: 3, ..Done::default() };
        let c = Charge { root_live: false, ..probe_refuse(&probe, "/home/a/.aws/credentials") };
        t.charge(&c, &probe_link, &mut hold, Instant::now(), "t", 1);
        assert!(t.holding(), "a self-test-kind session the seed rebuilt, never watched live, still trips");
    }

    /// A remote login's own session may start a coding agent of its own
    /// (`model::Profile::roots_start_sessions`); run inside one, `guard-probe`
    /// roots a fresh `SelfTest`-kind session with the login as its outer one,
    /// never `None`. A kind-only exemption would miss this with no restart, no
    /// orphan and no FIFO needed at all, since kind alone never looks at
    /// `outer`; `is_probe` does.
    #[test]
    fn a_self_test_kind_session_nested_inside_a_remote_login_still_trips() {
        let nested = tag("700.2", AgentKind::SelfTest, Some(("700.1", AgentKind::Remote)));
        let nested_link = vec![Link {
            key: "self_test.700.2".into(),
            shown: "700.2".into(),
            kind: AgentKind::SelfTest,
            outer: Some(model::Outer { kind: AgentKind::Remote, session: "700.1".into(), outside: None }),
            cgroup: None,
        }];
        let (mut t, _lines, _blocks, _) = trips(Setting::Stopped, 1);
        let mut hold = Done { running: 3, ..Done::default() };
        t.charge(&probe_refuse(&nested, "/home/a/.aws/credentials"), &nested_link, &mut hold, Instant::now(), "t", 1);
        assert!(t.holding(), "a self-test-kind session nested inside a remote login still trips: the genuine run has no outer");
    }

    /// On macOS a resume is root's, through the guards file: it continues
    /// the very trip it names, by its time, once, and never another.
    #[test]
    fn a_resume_from_the_guards_file_continues_the_trip_it_names() {
        let (mut t, _lines, _blocks, _) = trips(Setting::Paused, 1);
        let mut hold = Done { running: 2, ..Done::default() };
        let a = agent();
        let plain = vec![Link { key: "200.3".into(), shown: "200.3".into(), kind: AgentKind::ClaudeCode, outer: None, cgroup: None }];
        t.charge(&refuse(&a, "x"), &plain, &mut hold, Instant::now(), "t", 5_000_200);
        assert!(t.resumed_by_file(&[("200.3".into(), 5_000_199)], &mut hold).is_empty(), "another trip");
        assert!(t.resumed_by_file(&[("other.1".into(), 5_000_200)], &mut hold).is_empty());
        assert!(t.holding());
        assert_eq!(t.resumed_by_file(&[("200.3".into(), 5_000_200)], &mut hold), vec!["200.3".to_owned()]);
        assert_eq!(hold.acts.last().map(|a| a.2), Some(Act::Continue));
        assert!(!t.holding());
        assert!(t.resumed_by_file(&[("200.3".into(), 5_000_200)], &mut hold).is_empty(), "once");
        // Tripped again within the same second as the resume, after it: the
        // resume is not spent again on the new trip.
        t.charge(&refuse(&a, "y"), &plain, &mut hold, Instant::now(), "t", 5_000_700);
        assert!(t.holding());
        assert!(t.resumed_by_file(&[("200.3".into(), 5_000_200)], &mut hold).is_empty(), "the new trip is held");
        assert!(t.holding());
    }

    /// A resume spent while the clock was ahead stays in the file; once the
    /// clock is put right and the session trips again, it still names its
    /// own trip alone, so the new trip stays held however time passes.
    #[test]
    fn a_resume_spent_never_releases_a_later_trip_whatever_the_clock() {
        let (mut t, _lines, _blocks, _) = trips(Setting::Paused, 1);
        let mut hold = Done { running: 2, ..Done::default() };
        let plain = vec![Link { key: "200.3".into(), shown: "200.3".into(), kind: AgentKind::ClaudeCode, outer: None, cgroup: None }];
        let ahead = 7_200_000;
        t.charge(&refuse(&agent(), "x"), &plain, &mut hold, Instant::now(), "t", 5_000_200 + ahead);
        assert_eq!(t.resumed_by_file(&[("200.3".into(), 5_000_200 + ahead)], &mut hold), vec!["200.3".to_owned()]);
        t.charge(&refuse(&agent(), "y"), &plain, &mut hold, Instant::now(), "t", 5_000_200 + 1_800_000);
        assert!(t.holding());
        assert!(t.resumed_by_file(&[("200.3".into(), 5_000_200 + ahead)], &mut hold).is_empty(), "never this trip");
        assert!(t.holding());
    }

    #[test]
    fn stopped_ends_the_session_and_looks_for_its_processes_for_a_minute() {
        let (mut t, _lines, _blocks, saved) = trips(Setting::Stopped, 1);
        let mut hold = Done { running: 2, ..Done::default() };
        let a = agent();
        let now = Instant::now();
        let tripped = t.charge(&refuse(&a, "x"), &link(), &mut hold, now, "t", 1);
        assert_eq!((tripped[0].action, tripped[0].processes), (TripAction::Stopped, 2));
        assert_eq!(hold.acts[0].2, Act::Kill);
        assert!(saved.try_iter().all(|k| k.is_empty()), "an ended session is not kept");
        t.sweep(&mut hold, now + Duration::from_secs(1));
        assert_eq!(hold.acts.last().unwrap().2, Act::Kill);
        hold.running = 0;
        t.sweep(&mut hold, now + Duration::from_secs(2));
        assert!(!t.holding());
        assert_eq!(
            t.answer(&TripAsk { uid: 0, session: None, resume: Some("/claude_code.200.900".into()), hold: None }, |_| None, &mut hold),
            Reply::Error { error: RESUME_NOT_HELD.into() }
        );
    }

    #[test]
    fn a_stopped_session_that_will_not_end_is_let_go_after_its_minute() {
        let (mut t, lines, _blocks, _) = trips(Setting::Stopped, 1);
        let mut hold = Done { running: 1, ..Done::default() };
        let a = agent();
        let now = Instant::now();
        t.charge(&refuse(&a, "x"), &link(), &mut hold, now, "t", 1);
        t.sweep(&mut hold, now + ENDING + Duration::from_secs(1));
        assert!(!t.holding());
        assert!(lines.try_iter().any(|l| l.contains("still")), "said");
    }

    #[test]
    fn a_session_held_before_a_restart_is_held_again_and_trips_no_more() {
        let (mut t, _lines, _blocks, _) = trips(Setting::Paused, 1);
        let mut hold = Done::default();
        let k = Kept { cgroup: Some("/claude_code.200.900".into()), ..kept("/claude_code.200.900") };
        t.restore(Instant::now(), vec![k], |_| true, |_| vec!["200.44".into()]);
        assert!(t.holding());
        t.sweep(&mut hold, Instant::now());
        assert_eq!(hold.acts, vec![(Some("/claude_code.200.900".into()), vec!["200.44".into()], Act::Stop)]);
        assert!(t.views(1000, None)[0].held);
        let a = tag("200.44", AgentKind::ClaudeCode, None);
        assert!(t.charge(&refuse(&a, "y"), &link(), &mut hold, Instant::now(), "t", 1).is_empty(), "tripped already");
    }

    #[test]
    fn a_rule_that_trips_at_once_trips_without_a_refusal() {
        let (mut t, lines, blocks, _) = trips(Setting::Told, 5);
        let mut hold = Done::default();
        let a = agent();
        let c = Charge { tag: &a, rule: "R-030", program: "/usr/bin/cat", target: b"/home/a/.config/x", pid: 1, refused: false, place: None, canary: true, own_block: true, dyld_env: false, root_actor: false, root_live: false, root_cli: false };
        assert_eq!(t.charge(&c, &link(), &mut hold, Instant::now(), "t", 1).len(), 1);
        // The line says a decoy was touched, never a count or a window,
        // which a rule that trips at once has nothing true to say with.
        let line = lines.try_recv().unwrap();
        assert!(line.contains("touched a decoy credential") && !line.contains("refused") && !line.contains(" s,"), "{line}");
        assert_eq!(blocks.lock().unwrap().last().unwrap().detail.as_deref(), Some("R-030"), "detail is the real rule, R-030, not forced to anything else");
        let told = Charge { rule: "R-018", canary: false, ..c };
        let (mut t, _lines, _blocks, _) = trips(Setting::Told, 1);
        assert!(t.charge(&told, &link(), &mut hold, Instant::now(), "t", 1).is_empty(), "a told record that refused nothing counts nothing");
    }

    /// A decoy another rule protects trips at once by the `canary` flag alone,
    /// `rule` never forced. Such a trip offers no block of its own at all,
    /// since every block, hidden or not, takes the next number from the one
    /// counter a session's own view is numbered from too, a gap a protected
    /// decoy's trip alone would make.
    #[test]
    fn a_decoy_another_rule_refuses_trips_at_once_and_offers_no_block_of_its_own() {
        let (mut t, _lines, blocks, _) = trips(Setting::Told, 5);
        let mut hold = Done::default();
        let a = agent();
        let c = Charge { tag: &a, rule: "R-002", program: "/usr/bin/cat", target: b"/home/a/.ssh/id_decoy", pid: 1, refused: true, place: None, canary: true, own_block: true, dyld_env: false, root_actor: false, root_live: false, root_cli: false };
        let trips_made = t.charge(&c, &link(), &mut hold, Instant::now(), "t", 1);
        assert_eq!(trips_made.len(), 1, "trips at once, not held to the threshold of 5");
        assert_eq!(trips_made[0].count, 0, "the AT_ONCE signature: no count, since it never waited for one");
        assert!(trips_made[0].from_canary);
        assert!(blocks.lock().unwrap().is_empty(), "no block offered at all, no gap in the one shared sequence");
    }

    /// The same trip, but a decoy's own touch (R-030 itself, nothing else
    /// protecting it, `own_block` true): its block still offers, `detail`
    /// honestly R-030. Accepted that this adds to `blocks_seen` beyond the
    /// separate, once-per-session block `tell_canary` already makes for it, not
    /// because no real file shares a decoy's own path (a session judges by a
    /// file's kind, not its literal name, and a real file of the same kind is
    /// read constantly with no counter moving for it either), but because this
    /// path is only ever reached for a file already recognised as one of
    /// the small, planted set, so the path being reached at all already
    /// says what was touched.
    #[test]
    fn a_decoys_own_touch_still_offers_its_trip_block_honestly() {
        let (mut t, _lines, blocks, _) = trips(Setting::Told, 5);
        let mut hold = Done::default();
        let a = agent();
        let c = Charge { tag: &a, rule: "R-030", program: "/usr/bin/cat", target: b"/home/a/.config/x", pid: 1, refused: false, place: None, canary: true, own_block: true, dyld_env: false, root_actor: false, root_live: false, root_cli: false };
        let trips_made = t.charge(&c, &link(), &mut hold, Instant::now(), "t", 1);
        assert_eq!(trips_made.len(), 1);
        let b = blocks.lock().unwrap();
        let b = b.last().unwrap();
        assert_eq!(b.rule, "tripwire");
        assert_eq!(b.detail.as_deref(), Some("R-030"));
        assert!(b.tripwire.as_ref().unwrap().from_canary);
    }

    /// A native decoy's "use": the same native decoy's charge as above, but
    /// `own_block` false, the shape a decoy another rule protects already uses
    /// (`a_decoy_another_rule_refuses_
    /// trips_at_once_and_offers_no_block_of_its_own`, above), reused for a
    /// different reason: an exec that reaches this path at all, not what
    /// its own block would say, is the one thing a real credential's
    /// identical exec never does, so the block itself, not only its
    /// wording, must never be offered (the charge is kept, or a native use
    /// would never trip the tripwire at all, where a touch of the same decoy
    /// does).
    #[test]
    fn a_decoys_own_use_trips_the_same_way_but_offers_no_block_of_its_own() {
        let (mut t, _lines, blocks, _) = trips(Setting::Told, 5);
        let mut hold = Done::default();
        let a = agent();
        let c = Charge { tag: &a, rule: "R-030", program: "/usr/local/bin/aws", target: b"aws s3 ls", pid: 1, refused: false, place: None, canary: true, own_block: false, dyld_env: false, root_actor: false, root_live: false, root_cli: false };
        let trips_made = t.charge(&c, &link(), &mut hold, Instant::now(), "t", 1);
        assert_eq!(trips_made.len(), 1, "trips at once, the same as a touch of the same decoy");
        assert!(trips_made[0].from_canary);
        assert!(blocks.lock().unwrap().is_empty(), "no block offered at all, unlike a touch of the same decoy");
    }

    /// A decoy another rule protects must still count as the ordinary refusal
    /// it is, not only trip at once, hidden, or a session near its own
    /// threshold could tell a decoy apart from a real file by whether reaching
    /// the threshold with it produces a visible trip at all.
    #[test]
    fn a_decoy_another_rule_refuses_is_also_counted_towards_the_ordinary_threshold() {
        let (mut t, _lines, _blocks, _) = trips(Setting::Told, 5);
        let mut hold = Done::default();
        let a = agent();
        for i in 0..4 {
            assert!(t.charge(&refuse(&a, &format!("real{i}")), &link(), &mut hold, Instant::now(), "t", 1).is_empty(), "under the threshold so far");
        }
        let c = Charge { tag: &a, rule: "R-002", program: "/usr/bin/cat", target: b"/home/a/.ssh/id_decoy", pid: 1, refused: true, place: None, canary: true, own_block: true, dyld_env: false, root_actor: false, root_live: false, root_cli: false };
        let trips_made = t.charge(&c, &link(), &mut hold, Instant::now(), "t", 1);
        // Two trips from this one charge: the hidden AT_ONCE one
        // (from_canary true, never shown to the session; its own count
        // reads whatever the window already held, 4 here, since AT_ONCE
        // trips whatever that count is rather than waiting for it), and
        // the ordinary one the fifth distinct refusal makes, exactly as a
        // real file would, visible, unmarked and counted properly.
        assert_eq!(trips_made.len(), 2, "{trips_made:?}");
        assert!(trips_made.iter().any(|t| t.from_canary), "the hidden, at-once trip");
        assert!(trips_made.iter().any(|t| !t.from_canary && t.count == 5), "the ordinary trip, the fifth distinct refusal, exactly as a real file's fifth would be");
    }

    fn login_chain(agent: &str) -> Vec<Link> {
        vec![
            Link { key: format!("/remote.100.10/claude_code.{agent}.20"), shown: format!("{agent}.1"), kind: AgentKind::ClaudeCode, outer: None, cgroup: Some(format!("/remote.100.10/claude_code.{agent}.20")) },
            Link { key: "/remote.100.10".into(), shown: "remote.100.10".into(), kind: AgentKind::Remote, outer: None, cgroup: Some("/remote.100.10".into()) },
        ]
    }

    /// An agent inside the developer's SSH login trips alone, and only it is
    /// stopped; five agents in one login, each refused one thing, trip nothing;
    /// the login's own commands count nothing.
    #[test]
    fn a_login_is_never_charged_nor_held_for_the_sessions_inside_it() {
        let (mut t, _lines, _blocks, _) = trips(Setting::Paused, 5);
        let mut hold = Done { running: 1, ..Done::default() };
        let a = tag("300.1", AgentKind::ClaudeCode, Some(("100.1", AgentKind::Remote)));
        let now = Instant::now();
        let mut all = Vec::new();
        for i in 0..5 {
            let target = format!("/home/a/x{i}");
            all.extend(t.charge(&refuse(&a, &target), &login_chain("300"), &mut hold, now, "t", 1));
        }
        let tripped: Vec<&str> = all.iter().map(|x| x.session.as_str()).collect();
        assert_eq!(tripped, vec!["300.1"], "the agent alone");
        assert_eq!(hold.acts, vec![(Some("/remote.100.10/claude_code.300.20".into()), vec!["300.1".into()], Act::Stop)]);
        let (mut t, _lines, _blocks, _) = trips(Setting::Stopped, 5);
        let mut hold = Done::default();
        for i in 0..5 {
            let s = format!("{}", 400 + i);
            let a = tag(&format!("{s}.1"), AgentKind::ClaudeCode, Some(("100.1", AgentKind::Remote)));
            let target = format!("/home/a/cred{i}");
            assert!(t.charge(&refuse(&a, &target), &login_chain(&s), &mut hold, now, "t", 1).is_empty());
        }
        assert!(hold.acts.is_empty(), "no login ended");
        assert!(!t.holding());
    }

    /// Under a held setting a login past its threshold is told again in a later
    /// window, as a told session is, not held to one trip until a resume that
    /// never comes, so taking `mark_logins` away fails this.
    #[test]
    fn a_login_under_a_held_setting_is_told_again_in_a_later_window() {
        let (mut t, _lines, _blocks, _) = trips(Setting::Paused, 2);
        let mut hold = Done::default();
        let own = tag("100.1", AgentKind::Remote, None);
        let login_only = vec![login_chain("1").remove(1)];
        let now = Instant::now();
        let mut told = 0;
        for (i, at) in [0u64, 1, 2, 700, 701].into_iter().enumerate() {
            let target = format!("/home/a/own{i}");
            told += t.charge(&refuse(&own, &target), &login_only, &mut hold, now + Duration::from_secs(at), "t", 1).len();
        }
        assert_eq!(told, 2, "told in its first window and again in a later one");
        assert!(hold.acts.is_empty() && !t.holding(), "never held");
    }

    /// A login's own refusals are counted towards the login and its trip told,
    /// but a login is never paused or stopped, whatever the setting; a canary
    /// touched from it is told at once.
    #[test]
    fn a_logins_own_refusals_trip_it_told_and_never_held() {
        let (mut t, lines, blocks, _) = trips(Setting::Stopped, 5);
        let mut hold = Done { running: 3, ..Done::default() };
        let now = Instant::now();
        let own = tag("100.1", AgentKind::Remote, None);
        let login_only = vec![login_chain("1").remove(1)];
        let mut tripped = Vec::new();
        for i in 0..5 {
            let target = format!("/home/a/own{i}");
            tripped.extend(t.charge(&refuse(&own, &target), &login_only, &mut hold, now, "t", 1));
        }
        assert_eq!(tripped.iter().map(|x| (x.session.as_str(), x.action)).collect::<Vec<_>>(), vec![("remote.100.10", TripAction::Told)]);
        assert!(hold.acts.is_empty(), "never ended");
        assert!(!t.holding());
        assert!(lines.try_iter().any(|l| l.contains("tried 5 different things that Guard refuses") && l.ends_with(": told")));
        assert_eq!(blocks.lock().unwrap().len(), 1);
        let (mut t, _lines, _blocks, _) = trips(Setting::Paused, 5);
        let c = Charge { tag: &own, rule: "R-030", program: "/bin/cat", target: b"x", pid: 1, refused: false, place: None, canary: true, own_block: true, dyld_env: false, root_actor: false, root_live: false, root_cli: false };
        let at_once = t.charge(&c, &login_only, &mut hold, now, "t", 1);
        assert_eq!(at_once.iter().map(|x| x.action).collect::<Vec<_>>(), vec![TripAction::Told], "a canary told, not paused");
        assert!(hold.acts.is_empty() && !t.holding());
    }

    /// A paused session none of whose processes is left is let go at the sweep,
    /// said, and forgotten by the record.
    #[test]
    fn a_paused_session_with_no_process_left_is_let_go() {
        struct Gone(u32);
        impl Hold for Gone {
            fn act(&mut self, _: &At<'_>, _: Act) -> u32 {
                self.0 += 1;
                1
            }
            fn owner(&mut self, _: &Link, _: u32) -> (u32, (u32, u64)) {
                (1000, (200, 900))
            }
            fn empty(&mut self, _: &At<'_>) -> bool {
                self.0 > 0
            }
        }
        let (mut t, lines, _blocks, saved) = trips(Setting::Paused, 1);
        let mut hold = Gone(0);
        let a = agent();
        let now = Instant::now();
        t.charge(&refuse(&a, "x"), &link(), &mut hold, now, "t", 1);
        assert!(t.holding());
        t.sweep(&mut hold, now + Duration::from_secs(1));
        assert!(!t.holding(), "let go");
        assert!(lines.try_iter().any(|l| l.contains("none of its processes is left")));
        assert!(saved.try_iter().last().is_some_and(|k| k.is_empty()), "forgotten by the record");
        assert_eq!(t.charge(&refuse(&a, "y"), &link(), &mut hold, now, "t", 1).len(), 1, "and counted again from nothing");
    }

    /// Refusals the kernel did not record count once for each place past the
    /// budget, so an honest loop on one place does not trip and a search of
    /// places does, and act and are told as any trip is.
    #[test]
    fn refusals_not_recorded_count_by_place_and_act_as_a_refusal_does() {
        let (mut t, lines, blocks, _) = trips(Setting::Paused, 5);
        let mut hold = Done { running: 2, ..Done::default() };
        let a = agent();
        let now = Instant::now();
        t.charge(&refuse(&a, "/run/docker.sock"), &link(), &mut hold, now, "t", 1);
        for _ in 0..10 {
            assert!(t.charge_unrecorded("R-016", 0x51, 300, 0, &link(), &mut hold, now, "t", 1).is_empty(), "an honest loop on one place");
        }
        assert!(t.charge_unrecorded("R-016", 0x52, 40, 0, &link(), &mut hold, now, "t", 1).is_empty());
        assert!(t.charge_unrecorded("R-016", 0x53, 40, 0, &link(), &mut hold, now, "t", 1).is_empty());
        let tripped = t.charge_unrecorded("R-016", 0x54, 40, 0, &link(), &mut hold, now, "t", 1);
        assert_eq!((tripped.len(), tripped[0].action, tripped[0].count), (1, TripAction::Paused, 5));
        assert_eq!(hold.acts.len(), 1);
        let line = lines.try_iter().last().unwrap();
        assert!(line.contains("40 refusals not recorded") && line.contains(UNRECORDED), "{line}");
        assert_eq!(blocks.lock().unwrap()[0].process, UNRECORDED);
        assert!(t.charge_unrecorded("R-016", 0x55, 0, 0, &link(), &mut hold, now, "t", 1).is_empty());
    }

    /// Beside a decision log the journal has the plain line alone, so a trip by
    /// refusals not recorded, which has no record of its own, says so in its
    /// plain line too, in Guard's own words and naming nothing a session chose;
    /// a trip by a recorded refusal names no target there.
    #[test]
    fn the_plain_line_says_a_trip_was_by_refusals_not_recorded() {
        let (tx, plain) = std::sync::mpsc::sync_channel(8);
        let say: Say = Box::new(move |_full, plain, _canary| {
            let _ = tx.try_send(plain.to_owned());
        });
        let mut t = Trips::new(Limits::new(Setting::Told, 2, Duration::from_secs(600)).unwrap(), say, None, None);
        let mut hold = Done::default();
        let a = agent();
        let now = Instant::now();
        t.charge(&refuse(&a, "/home/a/.ssh/id_ed25519"), &link(), &mut hold, now, "t", 1);
        t.charge_unrecorded("R-029", 0x52, 11, 0, &link(), &mut hold, now, "t", 1);
        let line = plain.try_iter().last().expect("a trip's plain line");
        assert!(line.contains("refusals not recorded") && !line.contains("id_ed25519"), "{line}");
        let (tx, plain) = std::sync::mpsc::sync_channel(8);
        let say: Say = Box::new(move |_full, plain, _canary| {
            let _ = tx.try_send(plain.to_owned());
        });
        let mut t = Trips::new(Limits::new(Setting::Told, 2, Duration::from_secs(600)).unwrap(), say, None, None);
        t.charge_unrecorded("R-029", 0x52, 11, 0, &link(), &mut hold, now, "t", 1);
        t.charge(&refuse(&a, "/home/a/.ssh/id_ed25519"), &link(), &mut hold, now, "t", 1);
        let line = plain.try_iter().last().expect("a trip's plain line");
        assert!(!line.contains("not recorded") && !line.contains("id_ed25519"), "{line}");
    }

    /// A held session is listed however many trips follow it.
    #[test]
    fn a_held_session_is_listed_however_many_trips_follow_it() {
        let (mut t, _lines, _blocks, _) = trips(Setting::Paused, 1);
        let mut hold = Done::default();
        let now = Instant::now();
        let a = agent();
        t.charge(&refuse(&a, "x"), &link(), &mut hold, now, "t", 1);
        for n in 0..MAX_SHOWN {
            let s = format!("{}.1", 1000 + n);
            let b = tag(&s, AgentKind::ClaudeCode, None);
            let l = vec![Link { key: format!("/claude_code.{}.1", 1000 + n), shown: s.clone(), kind: AgentKind::ClaudeCode, outer: None, cgroup: None }];
            t.charge(&refuse(&b, "y"), &l, &mut hold, now, "t", 2);
        }
        let v = t.views(0, None);
        assert!(v.iter().any(|x| x.session == "/claude_code.200.900" && x.held), "still listed, held");
        assert_eq!(v.len(), MAX_SHOWN + 1);
        let own = t.views(1000, Some("200.3"));
        assert!(own.iter().any(|x| x.session == "/claude_code.200.900") && own.iter().all(|x| x.count == 0), "and to its own session, with no count");
    }

    /// A flood of decoy-caused trips, which only the developer ever sees, must
    /// not push a session's own visible, ordinary trip out of the capped list
    /// `guard tripwire` reads from.
    #[test]
    fn a_flood_of_decoy_trips_never_pushes_an_ordinary_one_out_of_the_list() {
        // Threshold 5, not 1: a decoy session's own single refusal, also
        // counted ordinarily, must not by itself also reach the ordinary
        // threshold, or it would flood `shown` too and the test would prove
        // nothing.
        let (mut t, _lines, _blocks, _) = trips(Setting::Told, 5);
        let mut hold = Done::default();
        let now = Instant::now();
        let own = agent();
        for i in 0..5 {
            t.charge(&refuse(&own, &format!("x{i}")), &link(), &mut hold, now, "t", 1);
        }
        for n in 0..(MAX_SHOWN + 10) {
            let s = format!("{}.1", 2000 + n);
            let b = tag(&s, AgentKind::ClaudeCode, None);
            let l = vec![Link { key: format!("/claude_code.{}.1", 2000 + n), shown: s.clone(), kind: AgentKind::ClaudeCode, outer: None, cgroup: None }];
            let c = Charge { tag: &b, rule: "R-002", program: "/bin/cat", target: b"y", pid: 1, refused: true, place: None, canary: true, own_block: true, dyld_env: false, root_actor: false, root_live: false, root_cli: false };
            t.charge(&c, &l, &mut hold, now, "t", 2);
        }
        assert!(t.views(1000, Some("200.3")).iter().any(|x| x.session == "/claude_code.200.900"), "the session's own ordinary trip still lists, past MAX_SHOWN decoy trips of other sessions");
        assert!(t.views(0, None).iter().all(|x| x.session != "/claude_code.2000.1"), "the oldest decoy trip, past its own cap, is gone");
    }

    /// A record read after a reboot, or naming a session with no process left,
    /// holds nothing, said.
    #[test]
    fn a_restore_lets_go_a_session_of_another_boot_or_with_no_process_left() {
        let (mut t, lines, _blocks, saved) = trips(Setting::Paused, 1);
        t.set_boot(Some("boot-b".into()));
        let kept = vec![
            Kept { boot: Some("boot-a".into()), ..kept("/a") },
            Kept { boot: Some("boot-b".into()), ..kept("/b") },
            Kept { boot: Some("boot-b".into()), ..kept("/gone") },
            Kept { boot: None, ..kept("/older") },
        ];
        t.restore(Instant::now(), kept, |k| k.session != "/gone", |k| vec![k.session.clone()]);
        let held: Vec<String> = t.views(0, None).into_iter().filter(|v| v.held).map(|v| v.session).collect();
        assert_eq!(held, vec!["/b".to_owned(), "/older".to_owned()]);
        let said: Vec<String> = lines.try_iter().filter(|l| l.contains("let go")).collect();
        assert_eq!(said.len(), 2, "{said:?}");
        assert_eq!(saved.try_iter().last().map(|k| k.len()), Some(2), "the record forgets the two let go");
        // A trip keeps this boot's identity.
        let mut hold = Done::default();
        let a = agent();
        t.charge(&refuse(&a, "x"), &link(), &mut hold, Instant::now(), "t", 1);
        assert_eq!(saved.try_iter().last().unwrap().iter().find(|k| k.session == "/claude_code.200.900").and_then(|k| k.boot.clone()), Some("boot-b".into()));
    }

    /// A process stopped already is held before it is passed over; one the hold
    /// will not take, or one a tracer holds, is ended, stopped or not.
    #[test]
    fn a_stop_holds_a_process_stopped_already_and_ends_one_not_held_or_traced() {
        assert_eq!(stop_plan(true, false, Some(true)), StopPlan::Skip, "held, and spared a signal");
        assert_eq!(stop_plan(false, false, Some(true)), StopPlan::Stop);
        assert_eq!(stop_plan(true, false, Some(false)), StopPlan::End, "not held: ended");
        assert_eq!(stop_plan(false, false, Some(false)), StopPlan::End);
        assert_eq!(stop_plan(false, true, Some(true)), StopPlan::End, "traced: ended");
        assert_eq!(stop_plan(true, true, None), StopPlan::End);
        assert_eq!(stop_plan(true, false, None), StopPlan::Skip, "no hold");
        assert_eq!(stop_plan(false, false, None), StopPlan::Stop);
    }

    #[test]
    fn a_held_session_is_shown_held_and_paused() {
        let v = kept("s").view();
        assert!(v.held);
        assert_eq!((v.action, v.uid, v.count, v.processes), (TripAction::Paused, 1000, 5, 3));
    }

    fn on_request<'a>(link: &'a Link, ts: &'a str) -> OnRequest<'a> {
        OnRequest { link, uid: 1000, detector: "discovery_burst", alert_id: 42, reason: "In about a minute this session started 6 kinds of program.", count: 6, threshold: 6, ts, unix_ms: 1_794_259_925_000 }
    }

    /// A pause at the analyser's request stops exactly the session named,
    /// never ends anything, is held and kept as a trip's is, is told as a
    /// block of R-041 with the alert's reason, and is said in a line.
    #[test]
    fn a_pause_at_the_analysers_request_is_the_tripwires_own_hold_and_never_a_kill() {
        let (mut t, lines, blocks, saved) = trips(Setting::Told, 5);
        let mut hold = Done { running: 3, ..Done::default() };
        let l = link().remove(0);
        let now = Instant::now();
        assert_eq!(t.hold_on_request(&on_request(&l, "2026-12-18T10:00:00.000000Z"), &mut hold, now), Some(3));
        assert_eq!(hold.acts, vec![(Some("/claude_code.200.900".into()), vec!["200.3".to_owned()], Act::Stop)], "the one session, stopped, not ended");
        assert!(t.holding());
        let line = lines.try_recv().expect("said");
        assert!(line.contains("was paused at the analyser's request, for discovery_burst") && line.contains("3 processes are stopped"), "{line}");
        let offered = blocks.lock().unwrap().clone();
        assert_eq!(offered.len(), 1);
        let b = &offered[0];
        assert_eq!((b.rule.as_str(), b.event.as_str(), b.session.as_str(), b.auid, b.euid), ("R-041", EVENT, "200.3", 1000, 1000));
        assert_eq!(b.detail.as_deref(), Some("In about a minute this session started 6 kinds of program."));
        assert!(b.hidden_from_sessions());
        let tripped = b.tripwire.as_ref().expect("a trip's block");
        assert_eq!((tripped.action, tripped.by.as_deref(), tripped.processes), (TripAction::Paused, Some("discovery_burst"), 3));
        let kept = saved.try_recv().expect("kept for a restart");
        assert_eq!((kept[0].by.as_deref(), kept[0].uid, kept[0].session.as_str()), (Some("discovery_burst"), 1000, "/claude_code.200.900"));
        // Listed to its account and to root, with the detector; never to its own session.
        let views = t.views(1000, None);
        assert_eq!((views.len(), views[0].held, views[0].by.as_deref()), (1, true, Some("discovery_burst")));
        assert!(t.views(0, None).len() == 1 && t.views(1001, None).is_empty());
        assert!(t.views(1000, Some("200.3")).is_empty(), "the session is shown nothing of it");
        // Held already: nothing more is done.
        let before = hold.acts.len();
        assert_eq!(t.hold_on_request(&on_request(&l, "t"), &mut hold, now), None);
        assert_eq!(hold.acts.len(), before);
        // Resumed by root, as a trip's is.
        let Reply::Resumed { processes, .. } = t.answer(&TripAsk { uid: 0, session: None, resume: Some("/claude_code.200.900".into()), hold: None }, |_| None, &mut hold) else { panic!("resumed") };
        assert!(!t.holding(), "{processes}");
    }

    /// What is kept of a pause at the analyser's request reads back, and an
    /// older record without the detector reads as a trip by refusals.
    #[test]
    fn the_detector_that_asked_is_kept_and_an_older_record_has_none() {
        let k = Kept { by: Some("staging".into()), ..kept("s") };
        let back = parse(&encode(std::slice::from_ref(&k)));
        assert_eq!(back, vec![k.clone()]);
        assert_eq!(back[0].view().by.as_deref(), Some("staging"));
        let plain = String::from_utf8(encode(&[kept("s")])).unwrap();
        assert!(!plain.contains("\"by\""), "{plain}");
        assert_eq!(parse(plain.as_bytes())[0].by, None);
        let v = k.view();
        assert!(sees(0, None, &v, "s") && sees(1000, None, &v, "s") && !sees(1000, Some("s"), &v, "s"), "never its own session");
    }
}
