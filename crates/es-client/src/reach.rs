//! Another process's memory or control taken from a session, rule R-033, on
//! the main client. A task control port, a task read port and a suspend,
//! resume or socket shutdown are authorisation events, so a session's request
//! for one aimed at a process outside it is refused (`policy::reach`); the
//! main client, not self-protection's, takes them because the decision needs
//! lineage in the order forks and execs arrive, and a request from a process
//! outside every session is answered before anything about its target is read.
//!
//! The decision is [`verdict`], a pure function of lineage, the settings and
//! what the message names, which the host tests; [`handle`] only reads the
//! message, replies and records. A request from a process lineage has no
//! record of is let through and counted, so the developer's own debugger,
//! started a moment ago, is never refused for lineage being behind. A
//! target one of Guard's programs that no session is in is R-008's, which
//! refuses it and records it alone. Nothing here is cached: the reply's cache
//! key names executables, not sessions.
//!
//! A request the watchdog answers while the worker is behind is judged by
//! [`late_verdict`], as the worker would, where lineage holds a record of the
//! caller and of the target of their own, whatever is queued before it; a
//! caller with none yet whose own fork or exec is queued is placed from the
//! forks and execs the handler published (`edges`); a caller placed in a
//! session is judged whatever the target's record, a target with none of its
//! own and none through its parent being outside, as the worker takes it;
//! where the caller is known only by the absence of a record it is judged only
//! if lineage is current for it and sound, which holds of the head of the
//! queue alone, and otherwise it is let through, counted.
//!
//! A request the setting lets through, told, is never a refusal: it is not
//! charged to the probing tripwire. A program of Apple's that asks about many
//! processes at once, as `ps` asks for the read port of each process it lists
//! has what it asks of
//! programs of Apple's told as one record for the session, the program, the
//! route and that process, saying how many were asked about and naming the
//! first three ([`Bursts`]). Every other request, a program of the session's
//! own asking about anything or any program asking about one that is not
//! Apple's, is told on a record of its own, so a run of `ps aux` is one record
//! and one for each of the account's processes that is not Apple's.
//!
//! An attach by `ptrace` and a thread made in another process's task are
//! notify only (`es_event_trace_t`, `es_event_remote_thread_create_t`), so
//! they cannot be refused, only told, each once for a session and a target:
//! the header says one attach can fire several times.
//!
//! A signal that ends or pauses a program shown to be outside the session is
//! told too, and not refused, since a developer asks an agent to stop a program
//! as ordinary work ([`stopped`]): once in a session for each program, and so
//! many in all.

use std::collections::{HashMap, HashSet, VecDeque};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use endpoint_sec::sys::es_event_type_t;
use endpoint_sec::{Event, EventSignal, Message, Process};
use lineage::Tracker;
use model::{AgentTag, Answer, EventKind, Mode, ProcessToken, Record, Target, Verdict};
use policy::footholds::{Setting, Switches};
use policy::reach::Route;
use policy::Decision;

use super::{Ctx, Losses, RawClient, allow_unexpected, kernel_started, lock, lock_until, made_after_seed, model_token, process_info, record, reply_auth, say, sound_for, stamp_of, trip, write};
use crate::cli::OtherProcess;
use crate::edges;
use crate::record::{Outcome, SeenTamper};
use crate::serve::LetThrough;

// Never cached: the cache key of a task port request is the two executables,
// so a refusal or an allow reused for another session's run would be wrong.
const _: () = assert!(!record::CACHE);

/// The events the rule subscribes to for `settings`: the task control port
/// and suspension while the rule is on, the task read port while its own
/// setting is, then, with the rule, the three notices. None for an event whose
/// setting is off, so it costs nothing.
pub(super) fn subscribed(settings: OtherProcess) -> Vec<es_event_type_t> {
    let mut events = Vec::new();
    if settings.setting.on() {
        events.extend([es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK, es_event_type_t::ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME]);
    }
    if settings.read_port.on() {
        events.push(es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK_READ);
    }
    if settings.setting.on() {
        events.extend([es_event_type_t::ES_EVENT_TYPE_NOTIFY_TRACE, es_event_type_t::ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE, es_event_type_t::ES_EVENT_TYPE_NOTIFY_SIGNAL]);
    }
    events
}

/// Whether `event` is one this module decides.
pub(super) fn decides(event: es_event_type_t) -> bool {
    matches!(
        event,
        es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK | es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK_READ | es_event_type_t::ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME
    )
}

/// The rule's settings, what it has let through without judging, the
/// notices and bursts told, and the flag that stops the thread that finishes
/// the bursts.
pub(super) struct State {
    settings: OtherProcess,
    /// What it let through unjudged, shown by `guard status` and at shutdown.
    counts: Arc<LetThrough>,
    /// The notices already told.
    told: Mutex<Once>,
    /// The programs each session was told to have stopped.
    stopped: Mutex<crate::told_once::ToldOnce>,
    /// The told requests already told on a record of their own.
    told_each: Mutex<Once>,
    /// The told requests of a burst, not yet written.
    bursts: Mutex<Bursts>,
    /// Whether the thread that writes the bursts runs; told requests are
    /// written one by one while it does not.
    batching: AtomicBool,
    stop: AtomicBool,
}

/// The most notices kept as told, each for a session and a target. Past it
/// the oldest is let go, so that what is kept is bounded however many
/// targets a session tries, and one told long ago may be told again.
const MAX_TOLD: usize = 4096;

/// A told request, as [`State::place`] puts it.
struct Told<'a> {
    session: &'a str,
    program: &'a str,
    route: Route,
    target: (u32, u32),
    foldable: bool,
}

/// What [`State::place`] made of a told request.
#[derive(Debug)]
enum Place {
    /// A record of its own, for the first of its session, route and target.
    Own,
    /// Told on a record of its own before.
    Again,
    /// In its burst, and the records of any burst that finished.
    Gathered(Vec<Record>),
}

/// The (session, route, target) triples told so far, the newest `cap` of
/// them.
struct Once {
    cap: usize,
    seen: HashSet<(String, u32, (u32, u32))>,
    order: VecDeque<(String, u32, (u32, u32))>,
}

impl Once {
    fn new(cap: usize) -> Once {
        Once { cap, seen: HashSet::new(), order: VecDeque::new() }
    }

    /// Whether this is the first time for `session`, `route` and `target`, a
    /// pid and its pidversion, which it is then noted for.
    fn first(&mut self, session: &str, route: Route, target: (u32, u32)) -> bool {
        let key = (session.to_owned(), route as u32, target);
        if !self.seen.insert(key.clone()) {
            return false;
        }
        self.order.push_back(key);
        while self.order.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }
}

impl State {
    pub(super) fn new(settings: OtherProcess, counts: Arc<LetThrough>) -> State {
        State {
            settings,
            counts,
            told: Mutex::new(Once::new(MAX_TOLD)),
            stopped: Mutex::default(),
            told_each: Mutex::new(Once::new(MAX_TOLD)),
            bursts: Mutex::new(Bursts::new(BURST, MAX_BURSTS, policy::reach::MANY as usize)),
            batching: AtomicBool::new(false),
            stop: AtomicBool::new(false),
        }
    }

    /// The thread that writes the bursts runs, so told requests of many
    /// programs may be gathered.
    pub(super) fn start_batching(&self) {
        self.batching.store(true, Ordering::Relaxed);
    }

    fn batching(&self) -> bool {
        self.batching.load(Ordering::Relaxed)
    }

    /// Where a told request goes: for `session`, `route` and `target` (a pid
    /// and its pidversion), asked by `program`. A target that is not a
    /// program of Apple's (`foldable`), or any while the thread that writes
    /// the bursts does not run, is told on a record of its own, the first
    /// time for the session, route and target; a foldable one is gathered in
    /// the burst of the session, program and route, whose first makes the
    /// record (`make`) and the next few are named (`name`).
    fn place(&self, now: Instant, t: Told<'_>, name: impl FnOnce() -> String, make: impl FnOnce() -> Record) -> Place {
        if !self.batching() || !t.foldable {
            return match lock(&self.told_each).first(t.session, t.route, t.target) {
                true => Place::Own,
                false => Place::Again,
            };
        }
        let key = (t.session.to_owned(), t.program.to_owned(), t.route as u32);
        Place::Gathered(lock(&self.bursts).add(now, key, t.target, name, make))
    }

    /// A request answered late that lineage could not judge, which the rule
    /// let through.
    pub(super) fn answered_late(&self) {
        self.counts.late.fetch_add(1, Ordering::Relaxed);
    }

    /// A request answered late that was judged and let through where the
    /// worker would have recorded it, which a late answer cannot.
    pub(super) fn answered_late_told(&self) {
        self.counts.late_told.fetch_add(1, Ordering::Relaxed);
    }

    /// Ends the thread that finishes the bursts, once it has written the rest.
    pub(super) fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }

    /// What start-up says of the rule: the settings, and by them how a tool
    /// that asks about many processes is treated.
    pub(super) fn start_line(&self) -> String {
        let s = self.settings;
        let mut line = format!(
            "guardd: other processes: a session's request for the task control port of a process outside it, or to suspend it, is {} (rule {}); \
             for the task read port, {}.",
            s.setting.name(),
            policy::reach::RULE,
            s.read_port.name()
        );
        for t in policy::reach::treatment(s.setting, s.read_port) {
            line.push(' ');
            line.push_str(t);
        }
        line
    }

    /// What shutdown says, if there is anything to say.
    pub(super) fn summary(&self) -> Option<String> {
        let c = &self.counts;
        let (unrecorded, late, after_loss, told) = (c.unrecorded.load(Ordering::Relaxed), c.late.load(Ordering::Relaxed), c.after_loss.load(Ordering::Relaxed), c.late_told.load(Ordering::Relaxed));
        (unrecorded + late + after_loss + told > 0).then(|| {
            format!(
                "guardd: rule {}: {unrecorded} request(s) let through because lineage had no record of the process asking, {late} answered \
                 late that lineage could not judge, which lets them through, {after_loss} from a process in no session since a message was lost, and {told} \
                 answered late, judged and let through where the worker would have recorded them.",
                policy::reach::RULE
            )
        })
    }
}

/// A process as the rule reads it: its token and its parent's.
#[derive(Clone, Copy, Debug)]
pub(super) struct Proc {
    pub token: ProcessToken,
    pub parent: Option<ProcessToken>,
    /// Whether the parent named is the process that forked it: not one a trace
    /// attach has since made its parent, which a session can do to a
    /// developer's process. Only the late path reads it, and sets it
    /// ([`late_caller`]); [`proc_of`] leaves it false.
    pub forked: bool,
}

fn proc_of(p: &Process<'_>) -> Proc {
    let parent = p.parent_audit_token().map(|t| model_token(&t));
    Proc { token: model_token(&p.audit_token()), parent, forked: false }
}

/// The caller of a request the watchdog answers, with whether its parent is the
/// process that forked it, which the kernel's start times are read for.
fn late_caller(p: &Process<'_>) -> Proc {
    let caller = proc_of(p);
    Proc { forked: forked_by(caller.parent, p.original_ppid(), kernel_started, p.start_time()), ..caller }
}

/// Whether `parent`, the process a message names as another's parent, is the
/// process that forked it. Its original parent's pid says it is not one a
/// trace attach has since made its parent. The pid alone can be another
/// process's, one that took the forker's pid after it ended and then attached
/// to the child, so the parent must also have started no later than the
/// child: a forker starts before its child, and a process given the forker's
/// pid starts after it ended. Where either start cannot be read, it is not
/// known to be the forker.
fn forked_by(parent: Option<ProcessToken>, original_ppid: i32, parent_started: impl FnOnce(ProcessToken) -> Option<SystemTime>, started: Option<SystemTime>) -> bool {
    let Some(parent) = parent.filter(|t| i64::from(t.key.pid) == i64::from(original_ppid)) else {
        return false;
    };
    matches!((parent_started(parent), started), (Some(before), Some(after)) if before <= after)
}

/// What lineage vouches for about a message made at `made`, for the late path:
/// the tracker if it was had in time, whether it is sound for the message
/// ([`sound_for`]), whether the message was made after the seed, and the forks
/// and execs the handler has queued, as far as the worker has finished them
/// (`edges`, read once lineage is held).
pub(super) fn lineage_for<'a>(tracker: Option<&'a Tracker>, current: bool, made: Option<Instant>, losses: &Losses, edges: edges::View<'a>) -> Lineage<'a> {
    let seeded = tracker.and_then(Tracker::seeded_at);
    Lineage {
        tracker,
        sound: tracker.is_some() && sound_for(current, made, losses, seeded),
        after_seed: tracker.is_some() && made_after_seed(made, seeded),
        edges: (tracker.is_some() && made_after_seed(made, seeded)).then_some(edges),
    }
}

/// What the daemon knows that bears on a request: whether self-protection
/// runs, so that R-008 judges Guard's own programs, and whether a message has
/// been lost since it started, so that a process in no session may be a
/// session's: a lost fork leaves its children unknown to lineage for as long
/// as they run, which may then take them for the developer's.
#[derive(Clone, Copy, Debug)]
pub(super) struct Facts {
    pub self_protection: bool,
    pub after_loss: bool,
}

/// What the rule made of one request.
#[derive(Debug)]
pub(super) struct Reached {
    /// The caller's session, if lineage puts it in one.
    pub agent: Option<AgentTag>,
    /// The decision, once the setting and the foothold switches have shaped
    /// it; it has a rule only where a record is made.
    pub decision: Decision,
    /// Whether the rule's setting refuses it, which the probing tripwire
    /// counts: a request let through, told, is never one, whatever it would
    /// have been.
    pub denied: bool,
    /// What goes to Endpoint Security.
    pub sent: Answer,
    /// Lineage had no record of the caller, so nothing was judged.
    pub unrecorded: bool,
    /// The caller is in no session, a message has been lost since Endpoint
    /// Security's client started, and so it may be a session's descendant
    /// lineage lost track of.
    pub after_loss: bool,
}

impl Reached {
    fn passed(agent: Option<AgentTag>, unrecorded: bool) -> Reached {
        Reached { agent, decision: Decision::ALLOW, denied: false, sent: Answer::Allow, unrecorded, after_loss: false }
    }
}

/// How a route is held for one request.
#[derive(Clone, Copy)]
struct How {
    setting: Setting,
    /// Whether a target of Guard's in no session is left to R-008.
    r008: bool,
    after_loss: bool,
}

/// The decision on a request `route` from `caller` for `target`, whose
/// program `exe` names only if it is read, by lineage `tracker` and the rule's
/// `settings`, as the foothold `switches` and the `mode` shape it, and what
/// the daemon knows (`facts`).
///
/// A caller outside every session is let through before the target is looked
/// at; so is one lineage has no record of, itself or its parent, and said so.
/// A target lineage has no record of is outside every session, which refuses
/// a session's request. A target that is one of Guard's programs and in no
/// session is R-008's, which judges it, so it is let through here and only
/// R-008 records it, while self-protection runs; with it not running
/// R-033 judges it.
pub(super) fn verdict(
    tracker: &Tracker,
    (settings, facts): (OtherProcess, Facts),
    switches: &Switches,
    mode: Mode,
    route: Route,
    caller: Proc,
    target: (Proc, impl FnOnce() -> String),
) -> Reached {
    verdict_placing(tracker, (settings, facts), switches, mode, route, (caller, None), target)
}

/// [`verdict`] for a caller the late path has placed from the forks and
/// execs queued before it: `caller` with the session `placed` puts it in,
/// where it has one, which stands for what lineage's own record of the caller
/// and its parent would say.
fn verdict_placing(
    tracker: &Tracker,
    (settings, facts): (OtherProcess, Facts),
    switches: &Switches,
    mode: Mode,
    route: Route,
    caller: (Proc, Option<AgentTag>),
    target: (Proc, impl FnOnce() -> String),
) -> Reached {
    let how = How { setting: settings.of(route), r008: facts.self_protection, after_loss: facts.after_loss };
    judge(tracker, how, switches, mode, route, caller, target)
}

/// [`verdict`] for a notice, which cannot refuse: always told, never counted
/// as a refusal, and Guard's own programs are told too, since R-008 judges
/// none of these.
pub(super) fn notice(tracker: &Tracker, switches: &Switches, mode: Mode, route: Route, caller: Proc, target: (Proc, impl FnOnce() -> String)) -> Reached {
    judge(tracker, How { setting: Setting::Told, r008: false, after_loss: false }, switches, mode, route, (caller, None), target)
}

fn judge(
    tracker: &Tracker,
    How { setting, r008, after_loss }: How,
    switches: &Switches,
    mode: Mode,
    route: Route,
    (caller, placed): (Proc, Option<AgentTag>),
    (target, exe): (Proc, impl FnOnce() -> String),
) -> Reached {
    if setting == Setting::Off {
        return Reached::passed(None, false);
    }
    let Some(agent) = placed.or_else(|| tracker.attribute(caller.token, caller.parent)) else {
        let known = tracker.recorded(caller.token.key) || caller.parent.is_some_and(|p| tracker.recorded(p.key));
        return Reached { after_loss: known && after_loss, ..Reached::passed(None, !known) };
    };
    // A process asking about itself is in its own session, placed or recorded.
    let in_session = if target.token.key == caller.token.key { Some(agent.clone()) } else { tracker.attribute(target.token, target.parent) };
    if r008 && in_session.is_none() && policy::tamper::is_guard(&exe()) {
        return Reached::passed(Some(agent), false);
    }
    let d = policy::reach::decide(Some(&agent), in_session.as_ref(), route);
    let told = match setting {
        Setting::Told if d.would == Verdict::Deny => Decision { would: Verdict::Log, ..d },
        _ => d,
    };
    let decision = switches.shape(told, Some(&agent));
    let denied = d.would == Verdict::Deny && setting == Setting::Refused;
    let sent = decision.would.answer(mode);
    Reached { agent: Some(agent), decision, denied, sent, unrecorded: false, after_loss: false }
}

/// What the watchdog made of a request it answers while the worker is behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Late {
    /// Judged as the worker would judge it, and refused.
    Refused,
    /// Judged, and let through with nothing for the worker to have recorded.
    Passed,
    /// Judged, and let through, where the worker would have recorded it (told
    /// by the setting), which a late answer leaves no record of: counted.
    LetThrough,
    /// The same, and refused but for observe mode: counted among those too.
    WouldRefuse,
    /// Not judged: the caller is placed in no session and is known to lineage
    /// only by the absence of a record, or through its parent, which only
    /// lineage that is sound for the message can vouch for, and it is not; or
    /// the message was made before the seed. Also what an event the rule does
    /// not decide is given, which `decides` keeps from here.
    Unjudged,
    /// Lineage could not be had in time.
    NoLineage,
}

/// What lineage can vouch for about the message the watchdog answers.
#[derive(Clone, Copy)]
pub(super) struct Lineage<'a> {
    /// The tracker, or none if it could not be had in time.
    pub tracker: Option<&'a Tracker>,
    /// Current for the message, with the seed before it and no message ever
    /// lost (`sound_for`), which holds of the head of the queue alone.
    pub sound: bool,
    /// The message was made after the seed. A record the seed made of a
    /// process may be ahead of forks and execs still queued, which override
    /// it, so before the seed none is taken as the process's own.
    pub after_seed: bool,
    /// The forks and execs the handler has queued and the worker has not yet
    /// finished, as far as the table holds them, where lineage was had.
    pub edges: Option<edges::View<'a>>,
}

/// Whether the watchdog refuses a request it answers while the worker is
/// behind. A record lineage holds of a process itself is stable whatever is
/// still queued or has been lost since, once the seed is before the message:
/// where the caller and the target each have one, or the caller's own record
/// puts it in no session, the request is judged as [`verdict`] judges it,
/// `sound` or not. So is one whose caller has none yet but whose own fork or
/// exec, queued before the message, the handler published: the session its
/// forker, or the image it replaced, or its parent is recorded in is the
/// caller's, as the worker places it once it applies the fork or exec, and a
/// chain of such forks is placed through the first process in it lineage has
/// recorded. Failing that, one whose forker is recorded in a session is a
/// session's child as the worker places it and as `session_of` does, which
/// holds only where the parent named is its forker, not where a trace attach
/// has since made another process its parent, which a session can do to the
/// developer's. A caller placed in a session so is judged whatever the
/// target's record, strict on doubt for a session alone: a target with no
/// record of its own, and none through its parent, is outside, as the worker
/// takes it, so the session is refused it. Where the caller is known by no
/// record of its own, only by the absence of one or by its parent's outside
/// every session, the answer is an inference, which holds only where lineage is
/// `sound` for the message (`sound_for`: current, so that every message before
/// it is applied, with the seed before it and no message ever lost, which holds
/// of the head of the queue alone); otherwise the request is let through,
/// counted. What is judged is [`verdict`]'s, so a request from outside every
/// session is never refused, here or there.
pub(super) fn late_verdict(
    lineage: Lineage<'_>,
    (settings, facts): (OtherProcess, Facts),
    switches: &Switches,
    mode: Mode,
    route: Route,
    caller: Proc,
    target: (Proc, impl FnOnce() -> String),
) -> Late {
    let Some(tracker) = lineage.tracker else {
        return Late::NoLineage;
    };
    let unrecorded = !tracker.recorded(caller.token.key);
    // A caller whose own fork or exec is still queued, placed by the process
    // the table names as its forker or its predecessor, which lineage records.
    let queued = (unrecorded && lineage.after_seed).then(|| lineage.edges.and_then(|e| e.place(caller.token.key, |k| tracker.placed(k)))).flatten();
    let session_child = unrecorded && caller.forked && caller.parent.is_some_and(|p| tracker.attribute(p, None).is_some());
    // A caller lineage has a record of its own for, in a session or outside
    // every one, or puts in a session by its recorded forker or the queued
    // forks and execs, is judged whatever the target's record: a target with
    // no record of its own, and none through its parent, is outside, as the
    // worker takes it, so a session is refused it. One it cannot place is
    // judged only where lineage is sound.
    let placed = lineage.after_seed && (!unrecorded || session_child || queued.is_some());
    if !placed && !lineage.sound {
        return Late::Unjudged;
    }
    let reached = verdict_placing(tracker, (settings, facts), switches, mode, route, (caller, queued), target);
    match (reached.sent, reached.decision.rule) {
        (Answer::Deny, _) => Late::Refused,
        _ if reached.decision.would == Verdict::Deny => Late::WouldRefuse,
        (_, Some(_)) => Late::LetThrough,
        _ => Late::Passed,
    }
}

/// The route a request the watchdog answers is judged by, for its event.
fn late_route(event: es_event_type_t) -> Option<Route> {
    match event {
        es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK => Some(Route::TaskPort),
        es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK_READ => Some(Route::ReadPort),
        es_event_type_t::ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME => Some(Route::Suspend),
        _ => None,
    }
}

/// What the watchdog is told of a request: whether it is refused, and whether
/// lineage could be had. A request let through that lineage could not judge is
/// counted, and one that was judged and the worker would have recorded is
/// counted apart.
pub(super) fn late_reply(state: &State, late: Late) -> (bool, bool) {
    match late {
        Late::Refused => (true, true),
        Late::Passed => (false, true),
        Late::LetThrough => {
            state.answered_late_told();
            (false, true)
        }
        Late::WouldRefuse => {
            state.answered_late_told();
            state.counts.late_would_refuse.fetch_add(1, Ordering::Relaxed);
            (false, true)
        }
        Late::Unjudged => {
            state.answered_late();
            (false, true)
        }
        Late::NoLineage => {
            state.answered_late();
            (false, false)
        }
    }
}

/// What a suspend that names no target is answered, as the worker answers it:
/// let through, with lineage not asked.
pub(super) fn late_without_target() -> (bool, bool) {
    (false, true)
}

/// Whether self-protection runs, given what could be read of it by the
/// deadline: not read is taken as running, which leaves a request for one of
/// Guard's own programs to R-008.
pub(super) fn self_protection_running(read: Option<bool>) -> bool {
    read.is_none_or(|running| running)
}

/// What the watchdog answers `msg`, one of the events this module decides, and
/// whether lineage could be had by `until`. `current` is lineage's currency
/// for the message ([`MainOrder::current`]), true of the head of the queue
/// alone. Self-protection's state, a flag held only for a store, not had in
/// time is taken as running, which leaves a request for one of Guard's own
/// programs to R-008.
pub(super) fn late(ctx: &Ctx, msg: &Message, until: Instant, current: bool) -> (bool, bool) {
    let Some(route) = late_route(msg.event_type()) else {
        return late_reply(&ctx.reach, Late::Unjudged);
    };
    let target = match msg.event() {
        Some(Event::AuthGetTask(g)) => Some(g.target()),
        Some(Event::AuthGetTaskRead(g)) => Some(g.target()),
        Some(Event::AuthProcSuspendResume(s)) => s.target(),
        _ => None,
    };
    // A suspend with no target named is let through, as the worker lets it.
    let Some(target) = target else {
        return late_without_target();
    };
    let self_protection = self_protection_running(lock_until(&ctx.self_protection, until).map(|g| g.0));
    let tracker = lock_until(&ctx.tracker, until);
    let lineage = lineage_for(tracker.as_deref(), current, msg.mach_time().ok(), &ctx.losses, ctx.edge_view());
    let facts = Facts { self_protection, after_loss: false };
    let exe = || record::lossy(target.executable().path());
    let caller = late_caller(&msg.process());
    let judged = late_verdict(lineage, (settings_for(ctx, &msg.process()), facts), &ctx.footholds, ctx.mode, route, caller, (proc_of(&target), exe));
    late_reply(&ctx.reach, judged)
}

/// The rule's settings for what `actor` asks.
fn settings_for(ctx: &Ctx, actor: &Process<'_>) -> OtherProcess {
    ctx.reach.settings.asked_by(actor.is_platform_binary(), actor.signing_id().to_str())
}

/// The main client's decision on one task control port, task read port or
/// suspend request, on its worker.
pub(super) fn handle(ctx: &Ctx, client: RawClient, msg: &Message, entry: Instant) {
    match msg.event() {
        Some(Event::AuthGetTask(g)) => on_request(ctx, client, msg, entry, (Route::TaskPort, EventKind::AuthGetTask), Some(g.target())),
        Some(Event::AuthGetTaskRead(g)) => on_request(ctx, client, msg, entry, (Route::ReadPort, EventKind::AuthGetTask), Some(g.target())),
        Some(Event::AuthProcSuspendResume(s)) => on_request(ctx, client, msg, entry, (Route::Suspend, EventKind::AuthProcSuspendResume), s.target()),
        Some(Event::NotifyTrace(t)) => on_notice(ctx, msg, entry, (Route::Attach, EventKind::NotifyTrace), &t.target()),
        Some(Event::NotifyRemoteThreadCreate(t)) => on_notice(ctx, msg, entry, (Route::TaskPort, EventKind::NotifyRemoteThreadCreate), &t.target()),
        Some(Event::NotifySignal(s)) => on_signal(ctx, msg, entry, &s),
        _ => allow_unexpected(ctx, client, msg),
    }
}

/// One request, replied to, then recorded and told if the rule applied. A
/// suspend with no target named is let through.
fn on_request(ctx: &Ctx, client: RawClient, msg: &Message, entry: Instant, (route, event): (Route, EventKind), target: Option<Process<'_>>) {
    let actor = msg.process();
    let caller = proc_of(&actor);
    let Some(target) = target else {
        reply_auth(ctx, client, msg, Answer::Allow);
        return;
    };
    let facts = Facts { self_protection: lock(&ctx.self_protection).0, after_loss: ctx.losses.any() };
    let reached = {
        let tracker = lock(&ctx.tracker);
        let exe = || record::lossy(target.executable().path());
        verdict(&tracker, (settings_for(ctx, &actor), facts), &ctx.footholds, ctx.mode, route, caller, (proc_of(&target), exe))
    };
    if reached.unrecorded {
        ctx.reach.counts.unrecorded.fetch_add(1, Ordering::Relaxed);
    }
    if reached.after_loss {
        ctx.reach.counts.after_loss.fetch_add(1, Ordering::Relaxed);
    }
    if !reply_auth(ctx, client, msg, reached.sent) || reached.decision.rule.is_none() {
        return;
    }
    // Told, never refused: counted apart, never towards the tripwire, and
    // gathered or told on its own record.
    if reached.decision.would == Verdict::Log {
        let told = if route == Route::ReadPort { &ctx.reach.counts.told_read } else { &ctx.reach.counts.told_control };
        told.fetch_add(1, Ordering::Relaxed);
        gather(ctx, msg, entry, (route, event), (&actor, &target), reached);
        return;
    }
    tell(ctx, msg, entry, (route, event), (&actor, &target), reached);
}

/// What the rule reads of a process to decide whether a told request is
/// folded: the kernel's own view of the running program, its platform flag,
/// its signing flags, its path and its signing identifier, which an empty
/// one leaves out. A session cannot give a program a platform flag by
/// naming it or copying it for one it built: the flag is the system's, and a
/// program the session signs itself has none.
#[derive(Clone, Debug)]
struct Fields {
    platform: bool,
    flags: u32,
    path: String,
    signing_id: Option<String>,
}

impl Fields {
    fn of(p: &Process<'_>) -> Fields {
        let id = p.signing_id().to_string_lossy().into_owned();
        Fields { platform: p.is_platform_binary(), flags: p.codesigning_flags(), path: record::lossy(p.executable().path()), signing_id: (!id.is_empty()).then_some(id) }
    }
}

/// Whether a told request of `caller` for `target` is folded into a burst
/// with the others of a tool that asks about many processes at once: both a
/// program of Apple's ([`folds_caller`], [`folds_target`]). A program of the
/// session's own, which chooses what it asks about, never has its requests
/// folded, so it cannot bury a victim behind decoys; every other request has
/// a record of its own.
fn folds(caller: &Fields, target: &Fields) -> bool {
    folds_caller(caller) && folds_target(target)
}

/// Whether `c`, asking, is a tool of Apple's that enumerates (`ps`, `top`,
/// `vmmap`): a program of Apple's that was not made to be debugged and is not
/// a shell, an interpreter or a general tool, which a session can drive to
/// ask about whatever it chooses, osascript, perl and the shells among them.
fn folds_caller(c: &Fields) -> bool {
    let names = policy::grant::known_as(c.path.rsplit('/').next(), c.signing_id.as_deref());
    c.platform && c.flags & policy::CS_GET_TASK_ALLOW == 0 && !policy::grant::interpreter(&names) && !policy::grant::general_tool(&names)
}

/// Whether `t`, asked about, may be folded: a program of Apple's, and not one
/// that holds the developer's secrets (an SSH agent), is a server R-016
/// keeps, is one of Guard's, or was made to be debugged. Every other target
/// has a record of its own.
fn folds_target(t: &Fields) -> bool {
    let id = t.signing_id.as_deref();
    t.platform
        && t.flags & policy::CS_GET_TASK_ALLOW == 0
        && !policy::ssh_agent_program(&t.path, id, t.platform)
        && policy::outside::server_program(&t.path, id).is_none()
        && !policy::tamper::is_guard(&t.path)
}

/// A told request. One of a program of Apple's that enumerates, for a
/// program of Apple's, is put in the burst of its session (its own, not its
/// root's), program and route, where the first of a burst makes the
/// record and names itself, the rest are counted as targets and the first few
/// named, so that one run of `ps` over hundreds of processes is one record
/// for the programs of Apple's among them. Any other request is told on a
/// record of its own, once for the session, the route and the target; so is
/// every request while the thread that writes the bursts does not run.
fn gather(ctx: &Ctx, msg: &Message, entry: Instant, (route, event): (Route, EventKind), (actor, target): (&Process<'_>, &Process<'_>), reached: Reached) {
    let Some(session) = reached.agent.as_ref().map(|a| a.session.clone()) else {
        return;
    };
    let id = proc_of(target).token.key;
    let program = record::lossy(actor.executable().path());
    let told = Told { session: &session, program: &program, route, target: (id.pid, id.generation), foldable: folds(&Fields::of(actor), &Fields::of(target)) };
    let name = || record::lossy(target.executable().path());
    match ctx.reach.place(Instant::now(), told, name, || built(ctx, msg, entry, (route, event), (actor, target), &reached)) {
        Place::Gathered(done) => emit(ctx, done),
        Place::Own => tell(ctx, msg, entry, (route, event), (actor, target), reached),
        Place::Again => {}
    }
}

/// One notice, told if the rule applied and it is the first for the session
/// and the target. Nothing is replied to, and none is a refusal, so none
/// counts towards the probing tripwire.
fn on_notice(ctx: &Ctx, msg: &Message, entry: Instant, (route, event): (Route, EventKind), target: &Process<'_>) {
    if !ctx.reach.settings.setting.on() {
        return;
    }
    let actor = msg.process();
    let caller = proc_of(&actor);
    let reached = {
        let tracker = lock(&ctx.tracker);
        let exe = || record::lossy(target.executable().path());
        notice(&tracker, &ctx.footholds, ctx.mode, route, caller, (proc_of(target), exe))
    };
    if reached.unrecorded {
        ctx.reach.counts.unrecorded.fetch_add(1, Ordering::Relaxed);
    }
    let Some(agent) = reached.agent.as_ref().filter(|_| reached.decision.rule.is_some()) else {
        return;
    };
    let key = proc_of(target).token.key;
    if !lock(&ctx.reach.told).first(super::root_session(agent), route, (key.pid, key.generation)) {
        return;
    }
    tell(ctx, msg, entry, (route, event), (&actor, target), reached);
}

/// The session a signal `sig` came from and what it is told as, where it stops a
/// program shown to be outside that session: in another, or recorded in none.
/// None for one that may be the session's own: never recorded, started by
/// something never recorded, left running before `guardd` started, or, once
/// any message has been `lost`, in no session, since its fork's may be one.
fn stopped(tracker: &Tracker, lost: bool, sig: i32, from: Proc, to: Proc) -> Option<(AgentTag, Decision)> {
    let agent = tracker.attribute(from.token, from.parent)?;
    let key = to.token.key;
    let same = match tracker.attribute(to.token, None) {
        Some(t) => super::root_session(&t) == super::root_session(&agent),
        None if lost || !tracker.recorded(key) || tracker.unproven(key) || tracker.is_unplaced(key) => return None,
        None => false,
    };
    let d = policy::reach::decide_stop(sig, Some(&agent), same);
    d.rule.is_some().then_some((agent, d))
}

/// A signal sent, told where a session stopped a program outside it. One to what
/// self-protection keeps is refused and recorded there. One launchd sends for
/// `launchctl` is launchd's, in no session.
fn on_signal(ctx: &Ctx, msg: &Message, entry: Instant, s: &EventSignal<'_>) {
    let (sender, target) = (msg.process(), s.target());
    let Some((agent, d)) = stopped(&lock(&ctx.tracker), ctx.losses.any(), s.sig(), proc_of(&sender), proc_of(&target)) else { return };
    let (process, kept) = (process_info(&target), lock(&ctx.self_protection).0);
    if kept && super::tamper::keeps(&process) {
        return;
    }
    let program = policy::reach::stopped_program(&process.path);
    if !lock(&ctx.reach.stopped).first(super::root_session(&agent), program, policy::reach::RULE, "programs outside it that it stopped") {
        return;
    }
    let seen = SeenTamper {
        event: EventKind::NotifySignal,
        msg_version: msg.version(),
        actor: process_info(&sender),
        target: Target::Signal { process, signal: s.sig() },
        parent_token: proc_of(&sender).parent,
        responsible_token: sender.responsible_audit_token().map(|t| model_token(&t)),
    };
    let outcome = Outcome { agent: Some(agent), would: d.would, sent: Answer::Allow, rule: d.rule, guard: None, latency_us: record::micros(entry.elapsed()) };
    put(ctx, record::build_tamper(stamp_of(ctx, msg, model::rfc3339_utc(SystemTime::now())), seen, outcome), false);
}

/// The record of a decision the rule made, written, said and offered to the
/// block feed, and charged to the probing tripwire where its setting refused.
fn tell(ctx: &Ctx, msg: &Message, entry: Instant, (route, event): (Route, EventKind), targets: (&Process<'_>, &Process<'_>), reached: Reached) {
    let denied = reached.denied;
    put(ctx, built(ctx, msg, entry, (route, event), targets, &reached), denied);
}

/// The record of a decision, not yet written.
fn built(ctx: &Ctx, msg: &Message, entry: Instant, (route, event): (Route, EventKind), (actor, target): (&Process<'_>, &Process<'_>), reached: &Reached) -> Record {
    let latency_us = record::micros(entry.elapsed());
    let seen = SeenTamper {
        event,
        msg_version: msg.version(),
        actor: process_info(actor),
        target: Target::Signal { process: process_info(target), signal: 0 },
        parent_token: proc_of(actor).parent,
        responsible_token: actor.responsible_audit_token().map(|t| model_token(&t)),
    };
    let outcome = Outcome { agent: reached.agent.clone(), would: reached.decision.would, sent: reached.sent, rule: reached.decision.rule, guard: None, latency_us };
    let mut rec = record::build_tamper(stamp_of(ctx, msg, model::rfc3339_utc(SystemTime::now())), seen, outcome);
    rec.args = vec![route.name().to_owned()];
    rec
}

/// A record said, charged to the probing tripwire only if `denied`, offered to
/// the block feed and written.
fn put(ctx: &Ctx, mut rec: Record, denied: bool) {
    let path = match &rec.target {
        Target::Signal { process, .. } => process.path.as_str(),
        _ => "",
    };
    let verb = rec.args.first().map_or("stop", String::as_str);
    say(ctx, record::decision_line(verb, rec.actor.pid, &rec.actor.path, rec.agent.as_ref(), rec.sent, rec.rule.as_deref(), path));
    if denied {
        trip(ctx, &mut rec, true);
    }
    lock(&ctx.feed).offer(&rec, None);
    write(ctx, rec);
}

/// Writes each finished burst.
fn emit(ctx: &Ctx, done: Vec<Record>) {
    for rec in done {
        put(ctx, rec, false);
    }
}

/// How often the thread that finishes the bursts looks for one that is over.
const FLUSH_EVERY: Duration = Duration::from_millis(250);

/// The thread that writes each burst once its window is over, and the rest
/// when stopped ([`State::stop`]).
pub(super) fn flush_loop(ctx: &Ctx) {
    flush_until(&ctx.reach.bursts, &ctx.reach.stop, FLUSH_EVERY, &mut |rec| put(ctx, rec, false));
}

/// Writes, every `every`, each burst of `bursts` whose window is over, and,
/// once `stop` is set, every one left, by `write`, a record at a time. It is
/// over what holds the bursts and what writes them, so that the interval and
/// the last drain are tested apart from a daemon. A record `write` panics
/// on is lost, and the loop goes on with the next.
fn flush_until(bursts: &Mutex<Bursts>, stop: &AtomicBool, every: Duration, write: &mut dyn FnMut(Record)) {
    let mut each = |recs: Vec<Record>| {
        for rec in recs {
            let _ = std::panic::catch_unwind(AssertUnwindSafe(|| write(rec)));
        }
    };
    while !stop.load(Ordering::Relaxed) {
        thread::sleep(every);
        let done = lock(bursts).due(Instant::now());
        each(done);
    }
    let rest = lock(bursts).all();
    each(rest);
}

/// How long the told requests of one program in one session, for one route,
/// are gathered into one record, from the first of them.
const BURST: Duration = Duration::from_secs(5);

/// The most bursts kept open at once; past it the oldest is written at once.
const MAX_BURSTS: usize = 256;

/// A session, a program and a route: the burst a told request belongs to.
type BurstKey = (String, String, u32);

/// One burst: its first request's record, and the targets asked about, as a
/// pid and its pidversion.
struct Burst {
    first: Instant,
    targets: HashSet<(u32, u32)>,
    /// The programs of the first targets after the first, which the record
    /// names.
    examples: Vec<String>,
    rec: Record,
}

impl Burst {
    /// Its record, saying how many targets were asked about where that was
    /// more than one, and naming a few: the first by its target, the next
    /// by its arguments.
    fn finish(self) -> Record {
        let mut rec = self.rec;
        if let (Some(route), n) = (rec.args.first().cloned(), self.targets.len())
            && n > 1
        {
            rec.args = [route, n.to_string()].into_iter().chain(self.examples).collect();
        }
        rec
    }
}

/// The told requests gathered, each burst for the `window` after its first,
/// at most `keys` bursts at once and `targets` targets in each.
struct Bursts {
    window: Duration,
    keys: usize,
    targets: usize,
    open: HashMap<BurstKey, Burst>,
}

impl Bursts {
    fn new(window: Duration, keys: usize, targets: usize) -> Bursts {
        Bursts { window, keys, targets, open: HashMap::new() }
    }

    /// Gathers `target` into the burst of `key`, which `make` begins with its
    /// record if none is open; a new target after the first, until the
    /// record names [`policy::reach::EXAMPLES`] of them, is named by `name`.
    /// Gives the records of any burst this finished: the one of `key` whose
    /// window had passed, and the oldest where the bursts open are at their
    /// bound.
    fn add(&mut self, now: Instant, key: BurstKey, target: (u32, u32), name: impl FnOnce() -> String, make: impl FnOnce() -> Record) -> Vec<Record> {
        let mut done = Vec::new();
        if self.open.get(&key).is_some_and(|b| now.saturating_duration_since(b.first) >= self.window) {
            done.extend(self.open.remove(&key).map(Burst::finish));
        }
        if let Some(b) = self.open.get_mut(&key) {
            if b.targets.len() < self.targets && b.targets.insert(target) && b.examples.len() < policy::reach::EXAMPLES {
                b.examples.push(name());
            }
            return done;
        }
        if self.open.len() >= self.keys {
            let oldest = self.open.iter().min_by_key(|(_, b)| b.first).map(|(k, _)| k.clone());
            done.extend(oldest.and_then(|k| self.open.remove(&k)).map(Burst::finish));
        }
        self.open.insert(key, Burst { first: now, targets: HashSet::from([target]), examples: Vec::new(), rec: make() });
        done
    }

    /// The records of the bursts whose window is over at `now`.
    fn due(&mut self, now: Instant) -> Vec<Record> {
        let over: Vec<BurstKey> = self.open.iter().filter(|(_, b)| now.saturating_duration_since(b.first) >= self.window).map(|(k, _)| k.clone()).collect();
        over.into_iter().filter_map(|k| self.open.remove(&k)).map(Burst::finish).collect()
    }

    /// Every open burst's record.
    fn all(&mut self) -> Vec<Record> {
        self.open.drain().map(|(_, b)| b.finish()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lineage::{Exec, Matcher, RootRule};
    use model::AgentKind;

    /// A token with its effective user, pid and pidversion.
    fn token(euid: u32, pid: u32, version: u32) -> ProcessToken {
        ProcessToken::from_fields([501, euid, 20, euid, 20, pid, 100_000, version])
    }

    fn exec<'a>(token: ProcessToken, path: &'a str) -> Exec<'a> {
        Exec {
            token,
            prior_token: None,
            parent_token: None,
            path,
            signing_id: None,
            team_id: None,
            npm_lifecycle_event: None,
            build_env: None,
            script: None,
            real_script: None,
            dyld_env: false,
            platform: false,
            file: None,
        }
    }

    const GUARD_HOOK: &str = "/Library/Application Support/Guard/bin/guard";

    /// A Claude Code session rooted at pid 700, with a child 710 and a
    /// script's session rooted at 720 inside it; a second agent's session
    /// rooted at 800; the developer's shell, 650, and its child 651, in none.
    fn tracker() -> Tracker {
        let mut tr = Tracker::new(vec![
            RootRule { kind: AgentKind::ClaudeCode, matcher: Matcher::FileName("claude".into()) },
            RootRule { kind: AgentKind::Codex, matcher: Matcher::FileName("codex".into()) },
            RootRule { kind: AgentKind::InstallScript, matcher: Matcher::FileName("installer".into()) },
        ]);
        tr.on_exec(&exec(token(501, 700, 2), "/usr/local/bin/claude"));
        tr.on_exec(&exec(token(501, 800, 2), "/usr/local/bin/codex"));
        tr.on_fork(token(501, 650, 1), token(501, 1, 1));
        tr.on_fork(token(501, 651, 1), token(501, 650, 1));
        tr.on_fork(token(501, 710, 1), token(501, 700, 2));
        tr.on_fork(token(501, 720, 1), token(501, 700, 2));
        tr.on_exec(&Exec {
            prior_token: Some(token(501, 720, 1)),
            parent_token: Some(token(501, 700, 2)),
            ..exec(token(501, 720, 2), "/usr/local/bin/installer")
        });
        let of = |p: Proc| tr.attribute(p.token, p.parent);
        assert_eq!(of(root()).map(|t| t.session), Some("700.2".to_owned()));
        assert_eq!(of(child()).map(|t| t.session), Some("700.2".to_owned()));
        assert_eq!(of(script()).and_then(|t| t.outer).map(|o| o.session), Some("700.2".to_owned()), "a script's session inside the agent's");
        assert!(of(other_agent()).is_some_and(|t| t.session == "800.2"));
        assert!(of(shell()).is_none() && of(unrecorded()).is_none());
        tr
    }

    fn proc(pid: u32, version: u32, parent: Option<(u32, u32)>) -> Proc {
        Proc { token: token(501, pid, version), parent: parent.map(|(p, v)| token(501, p, v)), forked: parent.is_some() }
    }

    /// `p` with its parent made another process's by a trace attach, which the
    /// message names as its parent still.
    fn reparented(p: Proc) -> Proc {
        Proc { forked: false, ..p }
    }

    fn late_with(lineage: Lineage<'_>, settings: OtherProcess, mode: Mode, route: Route, caller: Proc, target: Proc) -> Late {
        late_verdict(lineage, (settings, FACTS), &Switches::OFF, mode, route, caller, (target, || "/bin/cat".to_owned()))
    }

    /// The session root, a child of it, the script's session inside it, a
    /// second agent's, the developer's shell and a child of it, each as
    /// `verdict` is given them.
    fn root() -> Proc {
        proc(700, 2, None)
    }
    fn child() -> Proc {
        proc(710, 1, Some((700, 2)))
    }
    fn script() -> Proc {
        proc(720, 2, Some((700, 2)))
    }
    fn other_agent() -> Proc {
        proc(800, 2, None)
    }
    fn shell() -> Proc {
        proc(650, 1, Some((1, 1)))
    }
    fn unrecorded() -> Proc {
        proc(912, 1, Some((913, 1)))
    }

    const ROUTES: [Route; 3] = [Route::TaskPort, Route::ReadPort, Route::Suspend];
    const ENFORCE: OtherProcess = OtherProcess { setting: Setting::Refused, read_port: Setting::Refused };
    /// Self-protection running, no message lost since the start.
    const FACTS: Facts = Facts { self_protection: true, after_loss: false };

    fn judged(tr: &Tracker, settings: OtherProcess, mode: Mode, route: Route, caller: Proc, target: Proc, exe: &str) -> Reached {
        verdict(tr, (settings, FACTS), &Switches::OFF, mode, route, caller, (target, || exe.to_owned()))
    }

    fn refused(tr: &Tracker, route: Route, caller: Proc, target: Proc) -> bool {
        let r = judged(tr, ENFORCE, Mode::Enforce, route, caller, target, "/bin/cat");
        assert_eq!(r.denied, r.sent == Answer::Deny);
        r.sent == Answer::Deny
    }

    /// Outside every session nothing is refused, and the target is never
    /// looked at: not for the developer's own shell, whatever it asks of,
    /// and not for a process lineage has no record of, whose request is let
    /// through and said so, but for the one whose parent is recorded outside.
    #[test]
    fn a_request_from_outside_every_session_is_never_refused() {
        let tr = tracker();
        for route in ROUTES {
            for caller in [shell(), proc(651, 1, Some((650, 1))), proc(914, 1, Some((650, 1)))] {
                for mode in [Mode::Enforce, Mode::Observe] {
                    let r = verdict(&tr, (ENFORCE, FACTS), &Switches::OFF, mode, route, caller, (root(), || panic!("the target was read for a process outside every session")));
                    assert_eq!((r.decision, r.sent, r.denied, r.agent.is_some(), r.unrecorded), (Decision::ALLOW, Answer::Allow, false, false, false), "{route:?} {caller:?}");
                }
            }
            let r = verdict(&tr, (ENFORCE, FACTS), &Switches::OFF, Mode::Enforce, route, unrecorded(), (root(), || panic!("the target was read for an unrecorded caller")));
            assert_eq!((r.decision, r.sent, r.agent.is_some(), r.unrecorded), (Decision::ALLOW, Answer::Allow, false, true), "an unrecorded caller is let through, counted");
        }
    }

    /// A session's request for the control port, the read port or a suspend
    /// of a process outside it is refused, whether the developer's, one
    /// lineage has no record of or another session's; of its own process, a
    /// child's, itself, or a script's session inside it, it is not; and the
    /// script is refused the agent's process and the other script's.
    #[test]
    fn a_session_is_refused_a_process_outside_it_and_not_its_own() {
        let tr = tracker();
        for route in ROUTES {
            for caller in [root(), child(), script()] {
                assert!(refused(&tr, route, caller, shell()), "{route:?} {caller:?}: the developer's shell");
                assert!(refused(&tr, route, caller, proc(651, 1, Some((650, 1)))), "{route:?}: the shell's child");
                assert!(refused(&tr, route, caller, other_agent()), "{route:?}: another session's");
                assert!(refused(&tr, route, caller, unrecorded()), "{route:?}: a process lineage has no record of");
            }
            assert!(!refused(&tr, route, root(), root()), "{route:?}: itself");
            assert!(!refused(&tr, route, child(), child()), "{route:?}: itself, a child");
            assert!(!refused(&tr, route, root(), child()), "{route:?}: its child");
            assert!(!refused(&tr, route, child(), root()), "{route:?}: its root, from a child");
            assert!(!refused(&tr, route, root(), script()), "{route:?}: a script's session inside it");
            assert!(!refused(&tr, route, script(), script()), "{route:?}: the script's own");
            assert!(refused(&tr, route, script(), root()), "{route:?}: the agent's, from the script");
            assert!(refused(&tr, route, script(), child()), "{route:?}: the agent's child, from the script");
            // A child lineage has no record of, started by the session.
            assert!(!refused(&tr, route, root(), proc(930, 1, Some((700, 2)))), "{route:?}: an unrecorded child of its own");
        }
    }

    /// A request the watchdog answers while the worker is behind is judged as
    /// the worker would judge it wherever the caller and the target each have
    /// a record of their own, whatever is queued before it and whether or not
    /// lineage is sound: a session's request for a process outside it is
    /// refused, and its own, the developer's, observe mode's and told's are let
    /// through. A caller placed in a session is judged whatever the target's
    /// record, a target with none of its own and none through its parent being
    /// outside. Where the caller is known only by the absence of a record, or
    /// through its parent outside every session, it is judged only where
    /// lineage is sound; where lineage was not had, nothing is.
    #[test]
    fn a_late_request_is_judged_where_the_caller_is_placed_and_otherwise_only_where_lineage_is_sound() {
        let tr = tracker();
        let late = |tracker: Option<&Tracker>, sound: bool, settings: OtherProcess, mode: Mode, route: Route, caller: Proc, target: Proc| {
            late_with(Lineage { tracker, sound, after_seed: true, edges: None }, settings, mode, route, caller, target)
        };
        let (sound, behind) = (true, false);
        let judged_by = |route, caller, target| (late(Some(&tr), behind, ENFORCE, Mode::Enforce, route, caller, target), late(Some(&tr), sound, ENFORCE, Mode::Enforce, route, caller, target));
        let unrecorded_child = proc(930, 1, Some((700, 2)));
        assert!(!tr.recorded(unrecorded().token.key) && !tr.recorded(unrecorded_child.token.key) && tr.recorded(shell().token.key) && tr.recorded(root().token.key));
        for route in ROUTES {
            // Both have records of their own, behind the head of the queue: a
            // session's request for a process outside it is refused, and for
            // its own, or one inside it, is not.
            for target in [shell(), proc(651, 1, Some((650, 1))), other_agent()] {
                for caller in [root(), child(), script()] {
                    assert_eq!(judged_by(route, caller, target), (Late::Refused, Late::Refused), "{route:?} {caller:?} {target:?}: refused, queued behind another or not");
                }
            }
            for (caller, target, want) in [
                (root(), root(), Late::Passed),
                (root(), child(), Late::Passed),
                (root(), script(), Late::Passed),
                (child(), root(), Late::Passed),
                (script(), script(), Late::Passed),
                (script(), root(), Late::Refused),
                (script(), child(), Late::Refused),
            ] {
                assert_eq!(judged_by(route, caller, target), (want, want), "{route:?} {caller:?} {target:?}");
            }
            // A caller its own record puts in no session is let through before
            // the target is looked at, though the target has no record.
            for caller in [shell(), proc(651, 1, Some((650, 1)))] {
                for target in [root(), unrecorded()] {
                    assert_eq!(judged_by(route, caller, target), (Late::Passed, Late::Passed), "{route:?} {caller:?} {target:?}: not a session's");
                }
            }
            // A caller with no record and no parent recorded in a session: an
            // inference, so behind the head of the queue nothing is judged.
            assert_eq!(judged_by(route, unrecorded(), shell()), (Late::Unjudged, Late::Passed), "{route:?}: no record of the caller");
            let fresh = proc(914, 1, Some((650, 1)));
            assert_eq!(judged_by(route, fresh, root()), (Late::Unjudged, Late::Passed), "{route:?}: the developer's fresh fork, its parent outside");
            // A caller with no record yet whose forker is recorded in a session
            // is a session's child, as the worker and the sibling judge place
            // it: refused behind the head of the queue too.
            assert_eq!(judged_by(route, unrecorded_child, shell()), (Late::Refused, Late::Refused), "{route:?}: a session's fresh fork, its target outside");
            assert_eq!(judged_by(route, unrecorded_child, root()), (Late::Passed, Late::Passed), "{route:?}: a session's fresh fork, its own session's process");
            // Its target is judged on what lineage holds of it: with no record
            // of its own and none through its parent, it is outside, as the
            // worker takes it, so a session is refused it behind the head of
            // the queue too.
            assert_eq!(judged_by(route, unrecorded_child, unrecorded()), (Late::Refused, Late::Refused), "{route:?}: a session's fresh fork, a target with no record");
            // Where a trace attach has made another process its parent, the
            // parent named is not its forker, and nothing is judged behind the
            // head of the queue.
            assert_eq!(judged_by(route, reparented(unrecorded_child), shell()), (Late::Unjudged, Late::Refused), "{route:?}: a fresh process a trace attach has reparented");
            // A target with no record, or only its parent's, asked by a session.
            assert_eq!(judged_by(route, root(), unrecorded()), (Late::Refused, Late::Refused), "{route:?}: no record of the target, outside as the worker takes it");
            assert_eq!(judged_by(route, root(), unrecorded_child), (Late::Passed, Late::Passed), "{route:?}: the target found through its parent, in the caller's own session");
            // No lineage in time, whatever the soundness.
            for sound in [sound, behind] {
                assert_eq!(late(None, sound, ENFORCE, Mode::Enforce, route, root(), shell()), Late::NoLineage, "{route:?}");
            }
            // Observe mode answers allow, and told lets it through, each where
            // the worker would have recorded it, which a late answer does not.
            assert_eq!(late(Some(&tr), behind, ENFORCE, Mode::Observe, route, root(), shell()), Late::WouldRefuse, "{route:?}: observe");
            let told = OtherProcess { setting: Setting::Told, read_port: Setting::Told };
            assert_eq!(late(Some(&tr), behind, told, Mode::Enforce, route, root(), shell()), Late::LetThrough, "{route:?}: told");
            assert_eq!(late(Some(&tr), behind, told, Mode::Observe, route, root(), shell()), Late::LetThrough, "{route:?}: told, never to be refused");
            // Nothing for the worker to record: the rule off, or the request its own.
            let off = OtherProcess { setting: Setting::Off, read_port: Setting::Off };
            assert_eq!(late(Some(&tr), behind, off, Mode::Enforce, route, root(), shell()), Late::Passed, "{route:?}: off");
            assert_eq!(late(Some(&tr), behind, told, Mode::Enforce, route, root(), child()), Late::Passed, "{route:?}: told, its own session's");
        }
        // The default: refused by every route, and one of a program that lists
        // every process let through and counted.
        let default = OtherProcess::default();
        assert_eq!(late(Some(&tr), behind, default, Mode::Enforce, Route::ReadPort, root(), shell()), Late::Refused);
        assert_eq!(late(Some(&tr), behind, default.asked_by(true, Some("com.apple.ps")), Mode::Enforce, Route::ReadPort, root(), shell()), Late::LetThrough);
        assert_eq!(late(Some(&tr), behind, default.asked_by(true, Some("com.apple.ps")), Mode::Enforce, Route::TaskPort, root(), shell()), Late::Refused);
        assert_eq!(late(Some(&tr), behind, default, Mode::Enforce, Route::TaskPort, root(), shell()), Late::Refused);
        assert_eq!(late(Some(&tr), behind, default, Mode::Enforce, Route::Suspend, root(), shell()), Late::Refused);
        // One of Guard's own programs outside every session is R-008's, so
        // R-033 lets it through while self-protection runs, and judges it
        // where that does not.
        let hook = |facts: Facts| late_verdict(Lineage { tracker: Some(&tr), sound: behind, after_seed: true, edges: None }, (ENFORCE, facts), &Switches::OFF, Mode::Enforce, Route::TaskPort, root(), (shell(), || GUARD_HOOK.to_owned()));
        assert_eq!(hook(FACTS), Late::Passed);
        assert_eq!(hook(Facts { self_protection: false, after_loss: false }), Late::Refused);
    }

    /// Over every state of the caller lineage can put a request in, and every
    /// state of the target, with the seed before the message or not and lineage
    /// sound or not, a late request is judged by an independent model: a caller
    /// placed in a session is judged whatever the target's record, refused a
    /// target outside the session, as the worker refuses it, including one with
    /// no record of its own and none through its parent; one recorded outside
    /// every session is let through; one known by no record, or by its parent's
    /// alone, is judged only where lineage is sound; and nothing but a caller
    /// placed in a session is ever refused. A process asking about itself is
    /// never refused, whatever lineage holds of it.
    #[test]
    fn a_late_request_follows_the_callers_placement_and_the_targets_record() {
        #[derive(Clone, Copy, PartialEq, Debug)]
        enum Caller {
            /// Its own record puts it in the session rooted at 700.
            SessionRecorded,
            /// No record yet, forked by a process recorded in that session.
            SessionForked,
            /// The same, but a trace attach has named another parent: the
            /// worker places it by that parent where lineage is sound.
            SessionReparented,
            /// Its own record puts it outside every session.
            OutsideRecorded,
            /// No record: its parent outside, unrecorded, or none.
            Unplaced,
        }
        let tr = tracker();
        let callers = [
            (root(), Caller::SessionRecorded),
            (child(), Caller::SessionRecorded),
            (proc(930, 1, Some((700, 2))), Caller::SessionForked),
            (proc(931, 1, Some((710, 1))), Caller::SessionForked),
            (reparented(proc(932, 1, Some((700, 2)))), Caller::SessionReparented),
            (shell(), Caller::OutsideRecorded),
            (proc(651, 1, Some((650, 1))), Caller::OutsideRecorded),
            (proc(914, 1, Some((650, 1))), Caller::Unplaced),
            (unrecorded(), Caller::Unplaced),
            (Proc { parent: None, forked: false, ..proc(917, 1, None) }, Caller::Unplaced),
            (reparented(proc(918, 1, Some((650, 1)))), Caller::Unplaced),
        ];
        // Each target, and whether the session rooted at 700 may ask for it.
        let targets = [
            (root(), true),
            (child(), true),
            (script(), true),
            (proc(935, 1, Some((700, 2))), true),
            (proc(936, 1, Some((710, 1))), true),
            (shell(), false),
            (proc(651, 1, Some((650, 1))), false),
            (other_agent(), false),
            (unrecorded(), false),
            (proc(937, 1, Some((650, 1))), false),
            (proc(938, 1, None), false),
            (proc(939, 1, Some((800, 2))), false),
        ];
        let mut refused = 0;
        for route in ROUTES {
            for (after_seed, sound) in [(true, false), (true, true), (false, false), (false, true)] {
                for (caller, class) in callers {
                    // And itself, which is always its own session's.
                    for (target, allowed) in targets.into_iter().chain([(caller, true)]) {
                        let got = late_with(Lineage { tracker: Some(&tr), sound, after_seed, edges: None }, ENFORCE, Mode::Enforce, route, caller, target);
                        let own_record = after_seed;
                        let judged = sound
                            || match class {
                                Caller::SessionRecorded | Caller::OutsideRecorded => own_record,
                                Caller::SessionForked => after_seed,
                                Caller::SessionReparented | Caller::Unplaced => false,
                            };
                        let in_session = matches!(class, Caller::SessionRecorded | Caller::SessionForked) || (class == Caller::SessionReparented && sound);
                        let want = match (judged, in_session) {
                            (false, _) => Late::Unjudged,
                            (true, false) => Late::Passed,
                            (true, true) if allowed => Late::Passed,
                            (true, true) => Late::Refused,
                        };
                        assert_eq!(got, want, "{route:?} after seed {after_seed}, sound {sound}: {class:?} {caller:?} asking for {target:?}");
                        if got == Late::Refused {
                            refused += 1;
                            assert!(in_session, "{caller:?}: a caller not placed in a session was refused");
                        }
                    }
                }
            }
        }
        assert!(refused > 100, "{refused}: too little was refused to show the rule");
    }

    /// The developer is never refused behind the head of the queue, whoever
    /// they are as lineage has them: recorded, a fresh fork of their shell, one
    /// a session's trace attach has reparented to it, one a process that took
    /// its forker's pid has attached to, an orphan under launchd, one with no
    /// parent named, the child of a child whose fork is queued, and an image
    /// that has exec'd with its exec queued, for any route, mode and setting,
    /// whatever the target, with the seed before the message or not.
    #[test]
    fn the_developer_is_never_refused_by_a_late_answer_behind_the_head_of_the_queue() {
        let tr = tracker();
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let pid_reused = Proc { token: token(501, 918, 1), parent: Some(token(501, 700, 2)), forked: forked_by(Some(token(501, 700, 2)), 700, |_| Some(t0 + Duration::from_secs(90)), Some(t0)) };
        assert!(!pid_reused.forked, "a parent that started after the child is not its forker");
        let developers = [
            shell(),
            proc(651, 1, Some((650, 1))),
            proc(914, 1, Some((650, 1))),
            reparented(proc(915, 1, Some((700, 2)))),
            reparented(proc(916, 1, Some((1, 1)))),
            Proc { parent: None, forked: false, ..proc(917, 1, None) },
            unrecorded(),
            pid_reused,
            proc(961, 1, Some((962, 1))),
            proc(650, 2, Some((1, 1))),
            proc(652, 1, Some((650, 2))),
        ];
        let told = OtherProcess { setting: Setting::Told, read_port: Setting::Told };
        let mut judged = 0;
        for caller in developers {
            for route in ROUTES {
                for mode in [Mode::Enforce, Mode::Observe] {
                    for settings in [ENFORCE, told, OtherProcess::default()] {
                        for target in [root(), child(), shell(), other_agent(), unrecorded()] {
                            for after_seed in [true, false] {
                                let late = late_with(Lineage { tracker: Some(&tr), sound: false, after_seed, edges: None }, settings, mode, route, caller, target);
                                assert_ne!(late, Late::Refused, "{caller:?} {route:?} {mode:?} {target:?}: the developer refused");
                                judged += 1;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(judged, 11 * 3 * 2 * 3 * 5 * 2);
    }

    /// A tracker the seed has read from a process table that is ahead of the
    /// forks still queued: a session's process 930 is under launchd because its
    /// parent has exited, so the seed records it outside, where the worker will
    /// place it in the session once its two forks are applied; 940 is a session's
    /// orphan the seed likewise records outside.
    fn seeded_ahead_of_forks() -> Tracker {
        use lineage::{Matcher, RootRule, Running};
        let running = |pid: u32, ppid: u32, exec: bool, path: &str| Running {
            token: token(501, pid, 2),
            ppid,
            exec,
            path: path.into(),
            signing_id: None,
            team_id: None,
            npm_lifecycle_event: None,
            build_env: None,
            script: None,
            real_script: None,
            dyld_env: false,
            platform: false,
            account: None,
            file: None,
        };
        let mut tr = Tracker::new(vec![RootRule { kind: AgentKind::ClaudeCode, matcher: Matcher::FileName("claude".into()) }]);
        tr.seed(&[running(1, 0, true, "/sbin/launchd"), running(700, 1, true, "/usr/local/bin/claude"), running(930, 1, false, "/bin/zsh"), running(940, 1, false, "/bin/zsh")]);
        tr
    }

    /// A message made before the seed is judged on no record: the seed read
    /// the live process table, which may be ahead of forks still queued, and
    /// those override what it wrote. Here a session's process 930 is under
    /// launchd at the seed because its parent has exited, its two forks still
    /// queued; the seed records it outside, where the worker will place it in
    /// the session. One before the seed is let through and counted, whether
    /// the record would refuse the session its own process or let a session's
    /// orphan through unseen.
    #[test]
    fn a_message_made_before_the_seed_is_judged_on_no_record() {
        let mut tr = seeded_ahead_of_forks();
        let session = Proc { token: token(501, 700, 2), parent: None, forked: false };
        let seeded_outside = Proc { token: token(501, 930, 2), parent: Some(token(501, 1, 2)), forked: false };
        let orphan = Proc { token: token(501, 940, 2), parent: Some(token(501, 1, 2)), forked: false };
        assert!(tr.recorded(seeded_outside.token.key) && tr.attribute(seeded_outside.token, None).is_none(), "the seed placed it outside");
        let late = |after_seed: bool, caller: Proc, target: Proc| late_with(Lineage { tracker: Some(&tr), sound: false, after_seed, edges: None }, ENFORCE, Mode::Enforce, Route::TaskPort, caller, target);
        // The session root asks about its own process, as the seed has it.
        assert_eq!(late(false, session, seeded_outside), Late::Unjudged, "made before the seed: let through, counted, not refused");
        // The mirror: its orphan, outside by the seed's record, asks about the developer's shell.
        assert_eq!(late(false, orphan, session), Late::Unjudged, "made before the seed: counted, not let through unseen");
        // A session's fresh fork, forked by its root, is no more judged before the seed.
        let fresh = Proc { token: token(501, 950, 1), parent: Some(token(501, 700, 2)), forked: true };
        assert_eq!(late(false, fresh, seeded_outside), Late::Unjudged, "made before the seed: let through, counted");
        // The forks the queue still held, applied, put it in the session, and the worker allows.
        tr.on_fork(token(501, 710, 1), token(501, 700, 2));
        tr.on_fork(token(501, 930, 2), token(501, 710, 1));
        let r = verdict(&tr, (ENFORCE, FACTS), &Switches::OFF, Mode::Enforce, Route::TaskPort, session, (seeded_outside, || "/bin/zsh".to_owned()));
        assert_eq!(r.sent, Answer::Allow, "as the worker sees it once its queue is applied");
    }

    /// A request is counted as let through where lineage could not judge it,
    /// or where the worker would have recorded it and the late answer cannot,
    /// and the watchdog is told whether lineage could be had; a refusal and a
    /// request with nothing to record are not counted.
    #[test]
    fn a_late_request_is_counted_where_lineage_could_not_judge_it_or_the_worker_would_have_recorded_it() {
        let counts = Arc::new(LetThrough::default());
        let state = State::new(OtherProcess::default(), Arc::clone(&counts));
        // The two counts, apart: unjudged, then judged and told.
        let late = || (counts.late.load(Ordering::Relaxed), counts.late_told.load(Ordering::Relaxed));
        assert_eq!((late_reply(&state, Late::Refused), late()), ((true, true), (0, 0)));
        assert_eq!((late_reply(&state, Late::Passed), late()), ((false, true), (0, 0)));
        assert_eq!((late_reply(&state, Late::LetThrough), late()), ((false, true), (0, 1)));
        assert_eq!((late_reply(&state, Late::Unjudged), late()), ((false, true), (1, 1)));
        assert_eq!((late_reply(&state, Late::NoLineage), late()), ((false, false), (2, 1)));
        let would = || counts.late_would_refuse.load(Ordering::Relaxed);
        assert_eq!(would(), 0);
        assert_eq!((late_reply(&state, Late::WouldRefuse), late(), would()), ((false, true), (2, 2), 1), "let through as the told are, and counted among those to be refused");
    }

    /// A message made after the seed can still meet a record the seed made
    /// ahead of forks made before the seed and still queued, which override it
    /// once applied: the seed's cut-off holds the messages made before it, not
    /// the records it wrote. A plain limit, pinned as it is. Here the session
    /// root asks about its own process 930, which the seed placed outside, and is
    /// refused it where the worker, once the two forks are applied, allows it; a
    /// session's orphan the seed placed outside asks about the developer's shell
    /// and is let through unseen and not counted. Neither refuses the
    /// developer.
    #[test]
    fn a_message_made_after_the_seed_can_still_meet_a_seeded_record_ahead_of_forks_made_before_it() {
        let mut tr = seeded_ahead_of_forks();
        let session = Proc { token: token(501, 700, 2), parent: None, forked: false };
        let seeded_outside = Proc { token: token(501, 930, 2), parent: Some(token(501, 1, 2)), forked: false };
        let orphan = Proc { token: token(501, 940, 2), parent: Some(token(501, 1, 2)), forked: false };
        let late = |caller: Proc, target: Proc| late_with(Lineage { tracker: Some(&tr), sound: false, after_seed: true, edges: None }, ENFORCE, Mode::Enforce, Route::TaskPort, caller, target);
        assert_eq!(late(session, seeded_outside), Late::Refused, "judged on the seed's record, which the queued forks would change");
        assert_eq!(late(orphan, session), Late::Passed, "judged on the seed's record, not counted");
        tr.on_fork(token(501, 710, 1), token(501, 700, 2));
        tr.on_fork(token(501, 930, 2), token(501, 710, 1));
        let allowed = verdict(&tr, (ENFORCE, FACTS), &Switches::OFF, Mode::Enforce, Route::TaskPort, session, (seeded_outside, || "/bin/zsh".to_owned()));
        assert_eq!(allowed.sent, Answer::Allow, "the worker, once the forks are applied, allows the session its own process");
    }

    /// A fork the handler has queued, as the table of queued edges is given it.
    fn fork_of(child: (u32, u32), forker: (u32, u32)) -> edges::Edge {
        edges::Edge::Fork { child: token(501, child.0, child.1).key, forker: token(501, forker.0, forker.1).key }
    }

    /// An exec the handler has queued: the new image, the image it replaced and the parent it names.
    fn exec_of(image: (u32, u32), prior: (u32, u32), parent: Option<(u32, u32)>) -> edges::Edge {
        edges::Edge::Exec { image: token(501, image.0, image.1).key, prior: token(501, prior.0, prior.1).key, parent: parent.map(|(p, v)| token(501, p, v).key) }
    }

    /// The late judge's answer for `caller` asking for the control port of the
    /// developer's shell, behind the head of the queue, with `table` as the
    /// handler left it and the worker `floor` messages in.
    fn late_queued(tr: &Tracker, table: &edges::Edges, floor: u64, caller: Proc) -> Late {
        late_with(Lineage { tracker: Some(tr), sound: false, after_seed: true, edges: Some(edges::View::new(table, floor)) }, ENFORCE, Mode::Enforce, Route::TaskPort, caller, shell())
    }

    /// The answer without the table, for what lineage alone holds.
    fn late_unqueued(tr: &Tracker, caller: Proc) -> Late {
        late_with(Lineage { tracker: Some(tr), sound: false, after_seed: true, edges: None }, ENFORCE, Mode::Enforce, Route::TaskPort, caller, shell())
    }

    /// What the worker answers the same request once it has applied what was queued.
    fn worker_asked(tr: &Tracker, caller: Proc) -> Answer {
        judged(tr, ENFORCE, Mode::Enforce, Route::TaskPort, caller, shell(), "/bin/zsh").sent
    }

    /// A session the table places is never refused what it asks of itself,
    /// whatever lineage holds of it: its own fork or exec is queued, so it has
    /// no record, and it is in its own session all the same.
    #[test]
    fn a_session_placed_by_the_table_is_never_refused_what_it_asks_of_itself() {
        let floor = 10;
        let (tr, table) = (tracker(), edges::Edges::new());
        let grandchild = Proc { token: token(501, 931, 1), parent: Some(token(501, 930, 1)), forked: true };
        table.publish(10, floor, fork_of((930, 1), (700, 2)));
        table.publish(11, floor, fork_of((931, 1), (930, 1)));
        let ask = |target: Proc| late_with(Lineage { tracker: Some(&tr), sound: false, after_seed: true, edges: Some(edges::View::new(&table, floor)) }, ENFORCE, Mode::Enforce, Route::TaskPort, grandchild, target);
        assert_eq!(late_queued(&tr, &table, floor, grandchild), Late::Refused, "placed: refused what it asks of the developer's shell");
        assert_eq!(ask(grandchild), Late::Passed, "and not what it asks of itself");
        assert_eq!(ask(Proc { token: token(501, 931, 2), ..grandchild }), Late::Refused, "another image at its process id is another process");
    }

    /// A session that fills the queue is refused late in the shapes the worker
    /// refuses once the forks and execs queued before the message are
    /// applied, where the handler has published them: a grandchild whose both
    /// forks are queued, a child whose forker has exited (the message names
    /// launchd), a session root that has exec'd (its new image has no record
    /// and its parent is the developer's shell), a child of a session child
    /// that forked and then exec'd (the parent named is the new image), and a
    /// chain of any length through an image that exec'd. Without the table
    /// each is let through and counted, as before; each has the worker's
    /// refusal beside it.
    #[test]
    fn a_session_that_forks_twice_or_loses_its_forker_or_execs_is_refused_late_as_the_worker_refuses() {
        let floor = 10;
        // Root 700 forks 930, 930 forks 931, 931 asks; neither fork applied.
        let (mut tr, table) = (tracker(), edges::Edges::new());
        let grandchild = Proc { token: token(501, 931, 1), parent: Some(token(501, 930, 1)), forked: true };
        assert_eq!(late_queued(&tr, &table, floor, grandchild), Late::Unjudged, "no edge published: as lineage alone has it");
        table.publish(10, floor, fork_of((930, 1), (700, 2)));
        table.publish(11, floor, fork_of((931, 1), (930, 1)));
        assert_eq!(late_unqueued(&tr, grandchild), Late::Unjudged, "a grandchild, both forks queued, without the table");
        assert_eq!(late_queued(&tr, &table, floor, grandchild), Late::Refused, "a grandchild, both forks queued");
        tr.on_fork(token(501, 930, 1), token(501, 700, 2));
        tr.on_fork(token(501, 931, 1), token(501, 930, 1));
        assert_eq!(worker_asked(&tr, grandchild), Answer::Deny);
        assert_eq!(late_queued(&tr, &table, floor + 2, grandchild), Late::Refused, "once the worker has applied them, by lineage's own record");
        // Root 700 forks 940, 940 forks 941 and ends; 941 names launchd.
        let (mut tr, table) = (tracker(), edges::Edges::new());
        let orphan = Proc { token: token(501, 941, 1), parent: Some(token(501, 1, 1)), forked: false };
        table.publish(10, floor, fork_of((940, 1), (700, 2)));
        table.publish(11, floor, fork_of((941, 1), (940, 1)));
        assert_eq!(late_unqueued(&tr, orphan), Late::Unjudged, "a child whose forker has exited, without the table");
        assert_eq!(late_queued(&tr, &table, floor, orphan), Late::Refused, "a child whose forker has exited");
        tr.on_fork(token(501, 940, 1), token(501, 700, 2));
        tr.on_fork(token(501, 941, 1), token(501, 940, 1));
        assert_eq!(worker_asked(&tr, orphan), Answer::Deny);
        // The session root execs and asks as its new image, started by the developer's shell.
        let (mut tr, table) = (tracker(), edges::Edges::new());
        let reexec = Proc { token: token(501, 700, 3), parent: Some(token(501, 650, 1)), forked: true };
        table.publish(10, floor, exec_of((700, 3), (700, 2), Some((650, 1))));
        assert_eq!(late_unqueued(&tr, reexec), Late::Unjudged, "a session root that has exec'd, without the table");
        assert_eq!(late_queued(&tr, &table, floor, reexec), Late::Refused, "a session root that has exec'd");
        tr.on_exec(&Exec { prior_token: Some(token(501, 700, 2)), parent_token: Some(token(501, 650, 1)), ..exec(token(501, 700, 3), "/bin/sh") });
        assert_eq!(worker_asked(&tr, reexec), Answer::Deny);
        // Session child 710 forks 950 and then execs; 950 names the new image.
        let (mut tr, table) = (tracker(), edges::Edges::new());
        let after_exec = Proc { token: token(501, 950, 1), parent: Some(token(501, 710, 2)), forked: true };
        table.publish(10, floor, fork_of((950, 1), (710, 1)));
        table.publish(11, floor, exec_of((710, 2), (710, 1), Some((700, 2))));
        assert_eq!(late_unqueued(&tr, after_exec), Late::Unjudged, "a child of a session child that forked and then exec'd, without the table");
        assert_eq!(late_queued(&tr, &table, floor, after_exec), Late::Refused, "a child of a session child that forked and then exec'd");
        tr.on_fork(token(501, 950, 1), token(501, 710, 1));
        tr.on_exec(&Exec { prior_token: Some(token(501, 710, 1)), parent_token: Some(token(501, 700, 2)), ..exec(token(501, 710, 2), "/bin/sh") });
        assert_eq!(worker_asked(&tr, after_exec), Answer::Deny);
        // Root 700 forks 960, 960 execs /bin/sh, the new image forks 961, which forks 962 and asks.
        let (mut tr, table) = (tracker(), edges::Edges::new());
        let chain = Proc { token: token(501, 962, 1), parent: Some(token(501, 961, 1)), forked: true };
        table.publish(10, floor, fork_of((960, 1), (700, 2)));
        table.publish(11, floor, exec_of((960, 2), (960, 1), Some((700, 2))));
        table.publish(12, floor, fork_of((961, 1), (960, 2)));
        table.publish(13, floor, fork_of((962, 1), (961, 1)));
        assert_eq!(late_unqueued(&tr, chain), Late::Unjudged, "a chain through an exec, without the table");
        assert_eq!(late_queued(&tr, &table, floor, chain), Late::Refused, "a chain through an exec");
        tr.on_fork(token(501, 960, 1), token(501, 700, 2));
        tr.on_exec(&Exec { prior_token: Some(token(501, 960, 1)), parent_token: Some(token(501, 700, 2)), ..exec(token(501, 960, 2), "/bin/sh") });
        tr.on_fork(token(501, 961, 1), token(501, 960, 2));
        tr.on_fork(token(501, 962, 1), token(501, 961, 1));
        assert_eq!(worker_asked(&tr, chain), Answer::Deny);
        // One link of a chain is known without the table: a session's child forked by a recorded session process.
        let tr = tracker();
        let one = Proc { token: token(501, 930, 1), parent: Some(token(501, 700, 2)), forked: true };
        assert_eq!(late_unqueued(&tr, one), Late::Refused, "one fork is refused");
        let table = edges::Edges::new();
        table.publish(10, floor, fork_of((930, 1), (700, 2)));
        assert_eq!(late_queued(&tr, &table, floor, one), Late::Refused, "one fork, published, is refused");
    }

    /// A session's child whose forker has ended, or has a new image, before the
    /// watchdog answers is refused where the handler published its fork: the
    /// table names the process that made it, whatever the forker has become by
    /// then, and its start is not read. Without the table the child is let
    /// through and counted, as it is where the forker's start cannot be read.
    #[test]
    fn a_session_that_forks_once_is_refused_late_if_its_forker_has_ended_or_exec_d_before_the_answer() {
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let tr = tracker();
        let forker = token(501, 700, 2);
        let child = |forker_started: Option<SystemTime>| Proc { token: token(501, 930, 1), parent: Some(forker), forked: forked_by(Some(forker), 700, |_| forker_started, Some(t0)) };
        let table = edges::Edges::new();
        table.publish(10, 10, fork_of((930, 1), (700, 2)));
        let queued = |caller: Proc| late_queued(&tr, &table, 10, caller);
        assert_eq!(queued(child(Some(t0 - Duration::from_secs(30)))), Late::Refused, "the forker is the process it was: refused");
        assert_eq!(late_unqueued(&tr, child(None)), Late::Unjudged, "the forker has ended or has a new image, without the table: let through, counted");
        assert_eq!(queued(child(None)), Late::Refused, "the forker has ended or has a new image: refused");
        // The forker now names launchd as the parent, or a new image of the forker.
        let orphaned = Proc { parent: Some(token(501, 1, 1)), forked: false, ..child(None) };
        let exec_d = Proc { parent: Some(token(501, 700, 3)), forked: false, ..child(None) };
        assert_eq!((queued(orphaned), queued(exec_d)), (Late::Refused, Late::Refused));
    }

    /// The table is read only for a message made after the seed, as every
    /// record is: before it, a process the seed recorded may be ahead of forks
    /// still queued, and nothing is judged on the table either.
    #[test]
    fn a_message_made_before_the_seed_is_not_placed_by_the_queued_forks() {
        let tr = tracker();
        let table = edges::Edges::new();
        table.publish(10, 10, fork_of((930, 1), (700, 2)));
        let caller = Proc { token: token(501, 930, 1), parent: None, forked: false };
        let late = |after_seed: bool| {
            late_with(Lineage { tracker: Some(&tr), sound: false, after_seed, edges: Some(edges::View::new(&table, 10)) }, ENFORCE, Mode::Enforce, Route::TaskPort, caller, shell())
        };
        assert_eq!(late(true), Late::Refused);
        assert_eq!(late(false), Late::Unjudged, "made before the seed");
    }

    /// A caller is placed by the process the handler saw fork it, not by the
    /// parent its message names: a trace attach by another session's process,
    /// or by the developer's, changes the parent and not the forker.
    #[test]
    fn a_caller_is_placed_by_the_forker_the_table_names_and_not_by_the_parent_its_message_names() {
        let tr = tracker();
        let table = edges::Edges::new();
        let caller = |parent: ProcessToken| Proc { token: token(501, 930, 1), parent: Some(parent), forked: false };
        let ask = |caller: Proc, target: Proc| late_with(Lineage { tracker: Some(&tr), sound: false, after_seed: true, edges: Some(edges::View::new(&table, 10)) }, ENFORCE, Mode::Enforce, Route::TaskPort, caller, target);
        // Forked by the session root and attached to by the other agent: its own session's process is its own.
        table.publish(10, 10, fork_of((930, 1), (700, 2)));
        assert_eq!(ask(caller(token(501, 800, 2)), root()), Late::Passed, "the forker's session, not the tracer's");
        assert_eq!(ask(caller(token(501, 800, 2)), other_agent()), Late::Refused, "and not the tracer's own");
        // Forked by the developer's shell and attached to by the session root: not a session's.
        table.publish(11, 10, fork_of((931, 1), (650, 1)));
        let developer = Proc { token: token(501, 931, 1), parent: Some(token(501, 700, 2)), forked: false };
        assert_eq!(ask(developer, root()), Late::Unjudged, "the tracer's session does not take the developer's process");
    }

    /// An edge the worker has applied, and counted or not, changes nothing: a
    /// caller lineage records is judged by its own record, and one whose
    /// forker has since been recorded by the forker's.
    #[test]
    fn an_edge_the_worker_has_applied_is_read_again_to_the_same_answer() {
        let table = edges::Edges::new();
        table.publish(10, 10, fork_of((930, 1), (700, 2)));
        table.publish(11, 10, fork_of((931, 1), (930, 1)));
        let grandchild = Proc { token: token(501, 931, 1), parent: Some(token(501, 930, 1)), forked: true };
        let mut tr = tracker();
        let at = |tr: &Tracker, floor: u64| late_queued(tr, &table, floor, grandchild);
        assert_eq!(at(&tr, 10), Late::Refused);
        tr.on_fork(token(501, 930, 1), token(501, 700, 2));
        // The first fork applied and not yet counted: the count is a message behind.
        assert_eq!((at(&tr, 10), at(&tr, 11)), (Late::Refused, Late::Refused));
        tr.on_fork(token(501, 931, 1), token(501, 930, 1));
        assert_eq!((at(&tr, 10), at(&tr, 11), at(&tr, 12)), (Late::Refused, Late::Refused, Late::Refused));
    }

    /// A process is its parent's own fork where the parent named has the pid
    /// its original parent had and started no later than it did; a trace
    /// attach, an orphaning, a pid given to another process after the forker
    /// ended, no parent named at all, or a start not read, is not.
    #[test]
    fn a_process_is_forked_by_the_parent_it_names_only_where_its_original_parent_is_that_process() {
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let earlier = |_: ProcessToken| Some(t0 - Duration::from_secs(5));
        let forked = |parent: Option<ProcessToken>, original: i32| forked_by(parent, original, earlier, Some(t0));
        assert!(forked(Some(token(501, 700, 2)), 700));
        assert!(!forked(Some(token(501, 700, 2)), 650), "a trace attach by 700 of a process 650 forked");
        assert!(!forked(Some(token(501, 1, 1)), 700), "an orphan under launchd");
        assert!(!forked(None, 700) && !forked(None, 0));
        assert!(!forked(Some(token(501, 700, 2)), -1) && !forked(Some(token(501, 700, 2)), 0));
        // A parent that started with the child, or before, is its forker; one that
        // started after it took the forker's pid, and is not, though the pid is
        // its original parent's.
        let parent = Some(token(501, 960, 7));
        assert!(forked_by(parent, 960, |_| Some(t0), Some(t0)), "started in the same instant");
        assert!(!forked_by(parent, 960, |_| Some(t0 + Duration::from_micros(1)), Some(t0)), "started after the child");
        assert!(!forked_by(parent, 960, |_| Some(t0 + Duration::from_secs(90)), Some(t0)), "a pid given to a process started later");
        assert!(!forked_by(parent, 960, |_| None, Some(t0)), "the parent's start not read");
        assert!(!forked_by(parent, 960, earlier, None), "the child's start not read");
        // The parent's start is not read where its pid says it is not the forker.
        assert!(!forked_by(parent, 650, |_| panic!("the parent's start was read"), Some(t0)));
        assert!(!forked_by(None, 960, |_| panic!("the parent's start was read"), Some(t0)));
        // The parent asked about is the one the message names.
        let named = token(501, 960, 7);
        assert!(forked_by(Some(named), 960, |t| (t == named).then_some(t0), Some(t0)));
        // A message is read for it, so its calls are read from the code.
        let src = include_str!("reach.rs");
        let of = &src[src.find("fn proc_of(").expect("proc_of")..];
        let of = &of[..of.find("\n}\n").expect("its end")];
        assert!(of.contains("forked: false") && of.contains("let parent = p.parent_audit_token().map(|t| model_token(&t));"), "{of}");
        let caller = &src[src.find("fn late_caller(").expect("late_caller")..];
        let caller = &caller[..caller.find("\n}\n").expect("its end")];
        let lines: Vec<&str> = caller.lines().map(str::trim).collect();
        assert_eq!(
            lines,
            ["fn late_caller(p: &Process<'_>) -> Proc {", "let caller = proc_of(p);", "Proc { forked: forked_by(caller.parent, p.original_ppid(), kernel_started, p.start_time()), ..caller }"],
            "the late caller is the message's caller and whether its parent forked it, and nothing else"
        );
    }

    /// A trace attach by a process that took the pid of a developer's process's
    /// forker, after the forker ended, names that pid as the parent, which is
    /// the original parent's too; the tracer started after the developer's
    /// process did, so it is not its forker, and the late path does not take the
    /// developer's process for a session's child, whatever is queued.
    #[test]
    fn a_trace_attach_by_a_process_that_took_its_forkers_pid_does_not_make_the_developer_a_session_child() {
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let mut tr = tracker();
        tr.on_fork(token(501, 960, 7), token(501, 700, 2));
        let tracer = token(501, 960, 7);
        let developer = |parent_started: SystemTime| {
            let forked = forked_by(Some(tracer), 960, |_| Some(parent_started), Some(t0));
            Proc { token: token(501, 940, 1), parent: Some(tracer), forked }
        };
        let late = |caller: Proc| late_with(Lineage { tracker: Some(&tr), sound: false, after_seed: true, edges: None }, ENFORCE, Mode::Enforce, Route::TaskPort, caller, shell());
        assert_eq!(late(developer(t0 + Duration::from_secs(30))), Late::Unjudged, "the tracer started after the developer's process: let through, counted");
        assert_eq!(late(developer(t0 - Duration::from_secs(30))), Late::Refused, "a session's own child, forked by a parent that started first");
    }

    /// What lineage vouches for in a message made at some time: nothing where
    /// the tracker was not had; the tracker's seed before the message for the
    /// records of processes themselves; and, for the inference from a parent or
    /// from the absence of a record, lineage current for the message with no
    /// message lost since the start.
    #[test]
    fn lineage_vouches_for_a_message_only_as_the_seed_the_queue_and_the_losses_allow() {
        let before = Instant::now();
        let mut tr = tracker();
        tr.seed(&[]);
        let after = Instant::now() + Duration::from_millis(1);
        let losses = Losses::new();
        let table = edges::Edges::new();
        let shown = |tracker: Option<&Tracker>, current: bool, made: Option<Instant>, losses: &Losses| {
            let l = lineage_for(tracker, current, made, losses, edges::View::new(&table, 0));
            assert_eq!(l.edges.is_some(), l.tracker.is_some() && l.after_seed, "the queued edges go with the tracker for a message made after the seed, and nothing is read of them without");
            (l.tracker.is_some(), l.sound, l.after_seed)
        };
        assert_eq!(shown(Some(&tr), true, Some(after), &losses), (true, true, true), "current, after the seed, nothing lost");
        assert_eq!(shown(Some(&tr), false, Some(after), &losses), (true, false, true), "behind another message: the seed is before it, lineage not current");
        assert_eq!(shown(Some(&tr), true, Some(before), &losses), (true, false, false), "made before the seed");
        assert_eq!(shown(Some(&tr), false, Some(before), &losses), (true, false, false));
        assert_eq!(shown(Some(&tr), true, None, &losses), (true, false, false), "made at no time read");
        assert_eq!(shown(None, true, Some(after), &losses), (false, false, false), "no tracker in time");
        let untouched = tracker();
        assert_eq!(shown(Some(&untouched), true, Some(after), &losses), (true, false, false), "no seed given yet");
        losses.note(Instant::now());
        assert_eq!(shown(Some(&tr), true, Some(after), &losses), (true, false, true), "a message lost: the records of processes stay, inference goes");
    }

    /// A suspend that names no target is let through with lineage not asked,
    /// as the worker lets it through, and the state of self-protection read too
    /// late to be had is taken as running, so that a request for one of Guard's
    /// own programs is left to R-008; read, it is what it says.
    #[test]
    fn a_late_answer_without_a_target_or_without_the_state_of_self_protection_is_let_through() {
        assert_eq!(late_without_target(), (false, true));
        assert!(self_protection_running(None) && self_protection_running(Some(true)) && !self_protection_running(Some(false)));
    }

    /// Each event the watchdog may answer is judged by its own route, and
    /// none other is judged: the read port is not the task port, whose
    /// refusal under the default setting would turn a session's `ps` away.
    #[test]
    fn a_late_request_is_judged_by_the_route_of_its_event() {
        assert_eq!(late_route(es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK), Some(Route::TaskPort));
        assert_eq!(late_route(es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK_READ), Some(Route::ReadPort));
        assert_eq!(late_route(es_event_type_t::ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME), Some(Route::Suspend));
        for event in [
            es_event_type_t::ES_EVENT_TYPE_AUTH_OPEN,
            es_event_type_t::ES_EVENT_TYPE_AUTH_EXEC,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_TRACE,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE,
        ] {
            assert_eq!(late_route(event), None, "{event:?}");
        }
        for event in [
            es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK,
            es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK_READ,
            es_event_type_t::ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME,
            es_event_type_t::ES_EVENT_TYPE_AUTH_OPEN,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_TRACE,
        ] {
            assert_eq!(late_route(event).is_some(), decides(event), "{event:?}: the events decided are the events judged late");
        }
    }

    /// The watchdog's answer takes lineage's currency and soundness from the
    /// message and the daemon word for word, hands them to [`late_verdict`],
    /// lets through a suspend that names no target as the worker does, and
    /// counts through [`late_reply`] alone. It reads a message, so this reads
    /// the code.
    #[test]
    fn the_late_answer_asks_lineage_as_the_other_late_paths_do() {
        let src = include_str!("reach.rs");
        let late = &src[src.find("pub(super) fn late(").expect("late")..];
        let late = &late[..late.find("\n}\n").expect("its end")];
        for want in [
            "let Some(route) = late_route(msg.event_type()) else {\n        return late_reply(&ctx.reach, Late::Unjudged);\n    };",
            "Some(Event::AuthProcSuspendResume(s)) => s.target(),",
            "let Some(target) = target else {\n        return late_without_target();\n    };",
            "let lineage = lineage_for(tracker.as_deref(), current, msg.mach_time().ok(), &ctx.losses, ctx.edge_view());",
            "late_verdict(lineage, (settings_for(ctx, &msg.process()), facts), &ctx.footholds, ctx.mode, route, caller, (proc_of(&target), exe))",
            "let caller = late_caller(&msg.process());",
            "late_reply(&ctx.reach, judged)",
            "self_protection_running(lock_until(&ctx.self_protection, until).map(|g| g.0))",
            "lock_until(&ctx.tracker, until)",
            "let facts = Facts { self_protection, after_loss: false };",
        ] {
            assert!(late.contains(want), "the late answer no longer has {want}");
        }
        // It counts nothing itself: each count is `late_reply`'s.
        assert!(!late.contains("answered_late"), "the late answer counts on its own");
        // It makes no caller, no lineage and no start of its own: what the judge is
        // given is `late_caller`'s and `lineage_for`'s, each tested on plain values.
        for own in ["Proc {", "forked", "Lineage {", "sound_for", "made_after_seed", "after_seed", "sound"] {
            assert!(!late.contains(own), "the late answer reads {own} itself");
        }
        assert_eq!(late.matches("late_caller(").count(), 1);
        assert_eq!(late.matches("lineage_for(").count(), 1);
        assert_eq!(late.matches("proc_of(").count(), 1, "the target alone");
        // What those two take from the daemon is read from their code.
        let for_lineage = &src[src.find("pub(super) fn lineage_for<").expect("lineage_for")..];
        let for_lineage = &for_lineage[..for_lineage.find("\n}\n").expect("its end")];
        assert!(for_lineage.contains("sound_for(current, made, losses, seeded)") && for_lineage.contains("made_after_seed(made, seeded)"), "{for_lineage}");
        // A currency of its own would do what no lineage can vouch for.
        for own in ["let current", "let mut current", "current ="] {
            assert!(!late.contains(own), "the late answer makes its own currency: {own}");
        }
        // The self-protection fact is read before lineage is locked, never inside.
        assert!(late.find("lock_until(&ctx.self_protection").expect("self-protection read") < late.find("lock_until(&ctx.tracker").expect("lineage locked"));
        // The count of messages the worker has finished is read once lineage is
        // held, so it is never ahead of what lineage holds, and only there.
        assert_eq!(late.matches("ctx.edge_view()").count(), 1);
        assert!(late.find("lock_until(&ctx.tracker").expect("lineage locked") < late.find("ctx.edge_view()").expect("the floor read"));
    }

    /// Never refused in observe mode, and `told` lets it through and tells
    /// it: the record says what the rule would have done and the answer is
    /// allow. What the setting refuses is charged to the tripwire, even where
    /// observe mode only records it; what it lets through, told, never is.
    #[test]
    fn observe_and_told_let_a_refusal_through_and_tell_it() {
        let tr = tracker();
        let told = OtherProcess { setting: Setting::Told, read_port: Setting::Told };
        for route in ROUTES {
            let r = judged(&tr, ENFORCE, Mode::Observe, route, root(), shell(), "/bin/cat");
            assert_eq!((r.decision.would, r.decision.rule, r.sent, r.denied), (Verdict::Deny, Some("R-033"), Answer::Allow, true), "observe {route:?}");
            let r = judged(&tr, told, Mode::Enforce, route, root(), shell(), "/bin/cat");
            assert_eq!((r.decision.would, r.decision.rule, r.sent, r.denied), (Verdict::Log, Some("R-033"), Answer::Allow, false), "told {route:?}");
            let r = judged(&tr, told, Mode::Observe, route, root(), shell(), "/bin/cat");
            assert_eq!((r.decision.would, r.sent, r.denied), (Verdict::Log, Answer::Allow, false), "told, observed {route:?}");
        }
    }

    /// Each choice works for each route: refused refuses, told tells, off
    /// judges nothing and says nothing; and the read port has its own, so it
    /// can be told while the rest is refused, and the other way.
    #[test]
    fn each_setting_works_for_each_route_alone() {
        let tr = tracker();
        let sent = |settings, route| judged(&tr, settings, Mode::Enforce, route, root(), shell(), "/bin/cat");
        for (setting, read_port) in [(Setting::Refused, Setting::Told), (Setting::Refused, Setting::Off), (Setting::Told, Setting::Off), (Setting::Refused, Setting::Refused), (Setting::Off, Setting::Off)] {
            let s = OtherProcess { setting, read_port };
            for route in ROUTES {
                let want = if route == Route::ReadPort { read_port } else { setting };
                let r = sent(s, route);
                match want {
                    Setting::Refused => assert_eq!((r.sent, r.decision.would, r.decision.rule), (Answer::Deny, Verdict::Deny, Some("R-033")), "{s:?} {route:?}"),
                    Setting::Told => assert_eq!((r.sent, r.decision.would, r.decision.rule), (Answer::Allow, Verdict::Log, Some("R-033")), "{s:?} {route:?}"),
                    Setting::Off => assert_eq!((r.sent, r.decision, r.denied), (Answer::Allow, Decision::ALLOW, false), "{s:?} {route:?}"),
                }
            }
        }
    }

    /// The foothold switches never let R-033 through: a session of a kind
    /// set to told is still refused, where `told` for the rule itself, which
    /// is the rule's own setting, tells it.
    #[test]
    fn a_told_foothold_switch_does_not_tell_the_rule() {
        let mut tr = Tracker::new(vec![RootRule { kind: AgentKind::Exposed, matcher: Matcher::FileName("claude".into()) }]);
        tr.on_exec(&exec(token(501, 700, 2), "/usr/local/bin/claude"));
        tr.on_fork(token(501, 650, 1), token(501, 1, 1));
        let switches = Switches { exposed: Setting::Told, ..Switches::OFF };
        let r = verdict(&tr, (ENFORCE, FACTS), &switches, Mode::Enforce, Route::TaskPort, root(), (shell(), || "/bin/cat".to_owned()));
        assert_eq!((r.agent.map(|a| a.kind), r.sent, r.decision.rule), (Some(AgentKind::Exposed), Answer::Deny, Some("R-033")));
    }

    /// One of Guard's programs that no session is in is R-008's: let
    /// through here, so it is recorded once; one a session is in, as Claude
    /// Code's own run of Guard's hook is, is its session's, and another
    /// session's request for it is refused here, as R-008 lets that through.
    #[test]
    fn guards_own_programs_are_r008s_unless_a_session_holds_them() {
        let tr = tracker();
        for route in ROUTES {
            let r = judged(&tr, ENFORCE, Mode::Enforce, route, root(), shell(), GUARD_HOOK);
            assert_eq!((r.decision, r.sent, r.denied, r.agent.is_some()), (Decision::ALLOW, Answer::Allow, false, true), "{route:?}: Guard's, in no session");
            let r = judged(&tr, ENFORCE, Mode::Enforce, route, root(), other_agent(), GUARD_HOOK);
            assert_eq!((r.sent, r.decision.rule), (Answer::Deny, Some("R-033")), "{route:?}: Guard's hook in another session");
            let r = judged(&tr, ENFORCE, Mode::Enforce, route, root(), child(), GUARD_HOOK);
            assert_eq!((r.decision, r.sent), (Decision::ALLOW, Answer::Allow), "{route:?}: Guard's hook in its own");
        }
    }

    /// A record as `built` leaves one for a decision, for `agent`'s session
    /// reaching `target_pid` by `route`.
    fn record_of(agent: Option<AgentTag>, target_pid: u32, route: Route, r: &Reached) -> Record {
        let info = |pid: u32, path: &str| record::process_info(token(501, pid, 1), path.to_owned(), None, None);
        let stamp = record::Stamp { run: "r", mode: Mode::Enforce, seq: 0, ts: "2026-12-18T10:00:00.000000Z".into(), mach_time: None };
        let seen = SeenTamper {
            event: EventKind::AuthGetTask,
            msg_version: 8,
            actor: info(710, "/bin/ps"),
            target: Target::Signal { process: info(target_pid, "/usr/libexec/other"), signal: 0 },
            parent_token: None,
            responsible_token: None,
        };
        let outcome = Outcome { agent, would: r.decision.would, sent: r.sent, rule: r.decision.rule, guard: None, latency_us: 1 };
        let mut rec = record::build_tamper(stamp, seen, outcome);
        rec.args = vec![route.name().to_owned()];
        rec
    }

    /// A session's `ps` asks for the read port of each of hundreds of
    /// processes outside it, all programs of Apple's. Under the default
    /// settings `ps` is told of: every request is answered allow, none
    /// is a refusal, and all of them are one record that says how many were
    /// asked about and names three, written once their window is over.
    #[test]
    fn a_sessions_ps_under_the_default_settings_is_one_record_and_trips_nothing() {
        let tr = tracker();
        let agent = tr.attribute(child().token, child().parent);
        let state = State::new(OtherProcess::default(), Arc::default());
        state.start_batching();
        let (t0, mut made, mut places) = (Instant::now(), 0, Vec::new());
        for i in 0..500u32 {
            let target = proc(2000 + i, 1, Some((1, 1)));
            let r = judged(&tr, OtherProcess::default().asked_by(true, Some("com.apple.ps")), Mode::Enforce, Route::ReadPort, child(), target, "/usr/libexec/other");
            assert_eq!((r.decision.would, r.decision.rule, r.sent, r.denied), (Verdict::Log, Some("R-033"), Answer::Allow, false), "request {i}: told, answered allow, no refusal");
            let told = Told { session: "710.1", program: "/bin/ps", route: Route::ReadPort, target: (2000 + i, 1), foldable: true };
            places.push(state.place(t0, told, || format!("/usr/libexec/other{i}"), || {
                made += 1;
                record_of(agent.clone(), 2000 + i, Route::ReadPort, &r)
            }));
        }
        assert!(places.iter().all(|p| matches!(p, Place::Gathered(done) if done.is_empty())), "gathered, none written before its window is over");
        assert_eq!(made, 1, "one record begun");
        let mut bursts = lock(&state.bursts);
        assert!(bursts.due(t0 + BURST / 2).is_empty());
        let done = bursts.due(t0 + BURST);
        assert_eq!(done.len(), 1, "500 requests, one record");
        assert_eq!(done[0].args, ["read_port", "500", "/usr/libexec/other1", "/usr/libexec/other2"], "which says how many were asked about and names the first three");
        assert_eq!((done[0].would, done[0].sent, done[0].rule.as_deref()), (Verdict::Log, Answer::Allow, Some("R-033")));
        assert!(bursts.all().is_empty() && bursts.due(t0 + BURST * 2).is_empty(), "and nothing is left");
        assert_eq!(policy::reach::detail_of(&done[0].args).as_deref(), Some("read_port 500\u{1f}/usr/libexec/other1\u{1f}/usr/libexec/other2"), "a block carries it");
    }

    /// A session cannot choose what a told record
    /// says it read by asking about a decoy first. Only a program of Apple's
    /// is folded into a burst; every other target, a decoy, the developer's
    /// debug build, a server or an SSH agent among them, is told on a record
    /// of its own, once for the session, the route and the target, so the
    /// victim asked about 100 ms after the decoy is named; and a script's
    /// session is its own, not its agent's.
    #[test]
    fn a_decoy_asked_about_first_cannot_hide_the_victim() {
        let tr = tracker();
        let agent = tr.attribute(child().token, child().parent);
        let r = judged(&tr, OtherProcess::default(), Mode::Enforce, Route::ReadPort, child(), shell(), "/bin/cat");
        let state = State::new(OtherProcess::default(), Arc::default());
        state.start_batching();
        let t0 = Instant::now();
        let ask = |at: Duration, session: &'static str, pid: u32, foldable: bool| {
            let told = Told { session, program: "/bin/reader", route: Route::ReadPort, target: (pid, 1), foldable };
            state.place(t0 + at, told, || format!("/p/{pid}"), || record_of(agent.clone(), pid, Route::ReadPort, &r))
        };
        // The decoy, a program of Apple's, then a victim that is not.
        assert!(matches!(ask(Duration::ZERO, "710.1", 650, true), Place::Gathered(d) if d.is_empty()), "the decoy begins a burst");
        assert!(matches!(ask(Duration::from_millis(100), "710.1", 4242, false), Place::Own), "the victim has a record of its own, naming it");
        assert!(matches!(ask(Duration::from_millis(150), "710.1", 4242, false), Place::Again), "once for the session, the route and the target");
        assert!(matches!(ask(Duration::from_millis(200), "710.1", 4243, false), Place::Own), "another victim, another record");
        // The same target for another route, or asked by another session, is
        // told again; a script's session is not its agent's.
        let other = |route: Route, session: &'static str| {
            let told = Told { session, program: "/bin/reader", route, target: (4242, 1), foldable: false };
            state.place(t0, told, String::new, || record_of(agent.clone(), 4242, route, &r))
        };
        assert!(matches!(other(Route::TaskPort, "710.1"), Place::Own), "the control port of the same target is another thing told");
        assert!(matches!(other(Route::ReadPort, "720.2"), Place::Own), "a script's session, not its agent's");
        assert!(!lock(&state.told_each).first("720.2", Route::ReadPort, (4242, 1)), "and that is now told for it");
        // The decoy's burst names the decoy and not the victim.
        let done = lock(&state.bursts).all();
        assert_eq!(done.len(), 1);
        assert_eq!((done[0].args.as_slice(), pid_of(&done[0])), (&["read_port".to_owned()][..], 650));
        // While the thread that writes the bursts does not run, none is held.
        let idle = State::new(OtherProcess::default(), Arc::default());
        let told = Told { session: "710.1", program: "/bin/ps", route: Route::ReadPort, target: (650, 1), foldable: true };
        assert!(matches!(idle.place(t0, told, String::new, || record_of(agent.clone(), 650, Route::ReadPort, &r)), Place::Own), "one by one");
        assert!(lock(&idle.bursts).all().is_empty());
    }

    /// The pid of the process a record's target names.
    fn pid_of(rec: &Record) -> u32 {
        match &rec.target {
            Target::Signal { process, .. } => process.pid,
            other => panic!("{other:?}"),
        }
    }

    fn apple(path: &str, id: Option<&str>) -> Fields {
        Fields { platform: true, flags: 0, path: path.to_owned(), signing_id: id.map(str::to_owned) }
    }

    fn other(path: &str) -> Fields {
        Fields { platform: false, flags: 0, path: path.to_owned(), signing_id: None }
    }

    /// What is folded as a target: a program of Apple's, and none made to be
    /// debugged, none that holds the developer's secrets (an SSH agent), none
    /// a server R-016 keeps, none of Guard's; nothing else, whatever its path
    /// says.
    #[test]
    fn only_a_program_of_apples_that_holds_nothing_of_the_developers_is_folded() {
        let gta = policy::CS_GET_TASK_ALLOW;
        let ps = apple("/bin/ps", Some("com.apple.ps"));
        assert!(folds_target(&ps));
        assert!(folds_target(&Fields { flags: 0x0000_0001, ..apple("/usr/libexec/launchservicesd", None) }), "a valid signature alone");
        assert!(!folds_target(&Fields { platform: false, ..ps.clone() }), "not of Apple's");
        assert!(!folds_target(&Fields { flags: gta, ..ps.clone() }), "made to be debugged");
        assert!(!folds_target(&Fields { flags: 0x0000_0001 | gta, ..apple("/usr/bin/anything", None) }), "made to be debugged, validly signed");
        assert!(!folds_target(&apple("/usr/bin/ssh-agent", Some("com.apple.security.ssh-agent"))), "the developer's SSH agent");
        for (path, id) in [("/usr/bin/ssh", Some("com.apple.ssh")), ("/opt/homebrew/bin/tmux", None)] {
            assert!(policy::outside::server_program(path, id).is_some(), "{path} is a server R-016 keeps");
            assert!(!folds_target(&apple(path, id)), "a server R-016 keeps: {path}");
        }
        assert!(!folds_target(&apple(GUARD_HOOK, None)), "one of Guard's");
        assert!(!folds_target(&other("/Users/e2/work/target/debug/app")), "the session's own build");
    }

    /// Who may ask and be folded: a program of Apple's that enumerates, not
    /// made to be debugged, and not a shell, an interpreter or a general tool
    /// a session drives to ask about what it chooses. A session's own program
    /// is never folded, however it asks, so it cannot choose what a record
    /// names by asking about decoys first.
    #[test]
    fn only_an_apple_enumerator_asks_in_a_burst() {
        let gta = policy::CS_GET_TASK_ALLOW;
        let victim = apple("/bin/zsh", Some("com.apple.zsh"));
        assert!(folds(&apple("/bin/ps", Some("com.apple.ps")), &victim), "ps over a program of Apple's");
        assert!(folds(&apple("/usr/bin/top", Some("com.apple.top")), &victim));
        assert!(!folds(&other("/Users/e2/work/target/debug/reader"), &victim), "a session's own build asking about a program of Apple's");
        assert!(!folds(&other("/opt/homebrew/bin/git"), &victim), "a program that is not Apple's");
        assert!(!folds(&Fields { flags: gta, ..apple("/bin/ps", Some("com.apple.ps")) }, &victim), "an enumerator made to be debugged");
        for (path, id) in [
            ("/bin/zsh", Some("com.apple.zsh")),
            ("/bin/bash", Some("com.apple.bash")),
            ("/usr/bin/osascript", Some("com.apple.osascript")),
            ("/usr/bin/perl", Some("com.apple.perl")),
            ("/usr/bin/python3", Some("com.apple.python3")),
            ("/usr/bin/awk", Some("com.apple.awk")),
            ("/bin/cat", Some("com.apple.cat")),
            ("/usr/bin/curl", Some("com.apple.curl")),
            ("/bin/bash", None),
            ("/bin/cat", None),
        ] {
            assert!(!folds(&apple(path, id), &victim), "an interpreter or general tool of Apple's drives what it asks about: {path}");
        }
        assert!(!folds(&apple("/tmp/mine", Some("com.apple.zsh")), &victim), "a renamed copy keeps its identifier, so it is still an interpreter");
        assert!(!folds(&apple("/tmp/zsh", Some("com.apple.mine")), &victim), "and a copy renamed after one keeps its name");
        assert!(!folds(&apple("/bin/ps", Some("com.apple.ps")), &other("/usr/local/bin/app")), "a target that is not Apple's has a record of its own");
    }

    /// Through the decision on who may fold: three
    /// programs of Apple's asked about as decoys, then an Apple program that
    /// is the victim. A session's own reader has each told on a record of its
    /// own, so the victim is named; `ps` over the same four is one record.
    #[test]
    fn decoys_then_an_apple_victim_are_named_for_a_session_reader_and_folded_for_ps() {
        let tr = tracker();
        let agent = tr.attribute(child().token, child().parent);
        let r = judged(&tr, OtherProcess::default(), Mode::Enforce, Route::ReadPort, child(), shell(), "/bin/cat");
        let asked = [
            ("/System/Library/CoreServices/Dock.app/Contents/MacOS/Dock", "com.apple.dock"),
            ("/usr/libexec/cfprefsd", "com.apple.cfprefsd"),
            ("/usr/libexec/trustd", "com.apple.trustd"),
            ("/bin/zsh", "com.apple.zsh"),
        ];
        let run = |caller: &Fields, program: &'static str| {
            let state = State::new(OtherProcess::default(), Arc::default());
            state.start_batching();
            let t0 = Instant::now();
            let places: Vec<Place> = asked
                .iter()
                .enumerate()
                .map(|(i, (path, id))| {
                    let pid = 4240 + i as u32;
                    let told = Told { session: "710.1", program, route: Route::ReadPort, target: (pid, 1), foldable: folds(caller, &apple(path, Some(id))) };
                    state.place(t0 + Duration::from_millis(50 * i as u64), told, || (*path).to_owned(), || record_of(agent.clone(), pid, Route::ReadPort, &r))
                })
                .collect();
            (places, lock(&state.bursts).all())
        };
        let (places, held) = run(&other("/Users/e2/work/target/debug/reader"), "/Users/e2/work/target/debug/reader");
        assert!(places.iter().all(|p| matches!(p, Place::Own)), "each, the victim last, has a record of its own");
        assert!(held.is_empty(), "none is held in a burst");
        let (places, held) = run(&apple("/bin/ps", Some("com.apple.ps")), "/bin/ps");
        assert!(matches!(places[0], Place::Gathered(ref d) if d.is_empty()) && places[1..].iter().all(|p| matches!(p, Place::Gathered(d) if d.is_empty())), "ps over the four is gathered");
        assert_eq!(held.len(), 1, "one record");
        assert_eq!(held[0].args[..2], ["read_port".to_owned(), "4".to_owned()], "which says how many were asked about");
    }

    /// End to end through the probing tripwire: what the setting lets
    /// through, told, is never charged however many targets are asked about,
    /// where the control port, refused, is, and trips at the fifth.
    #[test]
    fn what_is_told_never_trips_the_tripwire_and_what_is_refused_still_does() {
        use crate::tripwire::{HeldProcs, charge};
        use control::tripwire::Trips;
        let limits = policy::tripwire::Limits::new(policy::tripwire::Setting::Told, 5, Duration::from_secs(600)).unwrap();
        let tracker = Mutex::new(tracker());
        let held = HeldProcs::default();
        let agent = lock_for_test(&tracker).attribute(child().token, child().parent);
        for (route, setting, trips_at_five) in [(Route::ReadPort, OtherProcess::default().asked_by(true, Some("com.apple.ps")), false), (Route::TaskPort, OtherProcess::default(), true), (Route::ReadPort, ENFORCE, true), (Route::Suspend, OtherProcess::default(), true)] {
            let trips = Mutex::new(Trips::new(limits, Box::new(|_, _, _| ()), None, None));
            let mut tripped = Vec::new();
            for i in 0..30u32 {
                let r = verdict(&lock_for_test(&tracker), (setting, FACTS), &Switches::OFF, Mode::Enforce, route, child(), (proc(2000 + i, 1, Some((1, 1))), || "/usr/libexec/other".to_owned()));
                assert!(r.decision.rule.is_some(), "{route:?} {i}: judged");
                let rec = record_of(agent.clone(), 2000 + i, route, &r);
                tripped.push(!charge(&trips, &tracker, &held, &rec, r.denied, true).is_empty());
            }
            assert_eq!(tripped.iter().any(|t| *t), trips_at_five, "{route:?} under {setting:?}: {tripped:?}");
            if trips_at_five {
                assert_eq!(tripped.iter().position(|t| *t), Some(4), "{route:?}: the fifth different refusal trips it");
            }
        }
    }

    fn lock_for_test(t: &Mutex<Tracker>) -> std::sync::MutexGuard<'_, Tracker> {
        t.lock().unwrap()
    }

    /// Told requests are gathered for one session, one program and one route
    /// for a window from the first: another session, program or route is
    /// another record; one at the edge of the window begins another; what is
    /// open is bounded, the oldest written at once when it is full, and so is
    /// the number of targets counted; and the record names the first three.
    #[test]
    fn told_requests_are_gathered_by_session_program_and_route_within_a_bound() {
        let tr = tracker();
        let agent = tr.attribute(child().token, child().parent);
        let r = judged(&tr, OtherProcess::default(), Mode::Enforce, Route::ReadPort, child(), shell(), "/bin/cat");
        let mk = |route, pid| record_of(agent.clone(), pid, route, &r);
        let key = |session: &str, exe: &str, route: Route| (session.to_owned(), exe.to_owned(), route as u32);
        let nm = |n: u32| move || format!("/p/{n}");
        let t0 = Instant::now();
        let mut b = Bursts::new(Duration::from_secs(5), 3, 4);
        let mut written = Vec::new();
        written.extend(b.add(t0, key("700.2", "/bin/ps", Route::ReadPort), (1, 1), nm(1), || mk(Route::ReadPort, 1)));
        written.extend(b.add(t0, key("700.2", "/bin/ps", Route::ReadPort), (2, 1), nm(2), || panic!("a second record for one burst")));
        written.extend(b.add(t0, key("700.2", "/bin/ps", Route::ReadPort), (2, 1), || panic!("a target named twice"), || panic!("a target counted twice is no new burst")));
        written.extend(b.add(t0 + Duration::from_millis(1), key("700.2", "/bin/top", Route::ReadPort), (1, 1), nm(1), || mk(Route::ReadPort, 11)));
        written.extend(b.add(t0 + Duration::from_millis(2), key("800.2", "/bin/ps", Route::ReadPort), (1, 1), nm(1), || mk(Route::ReadPort, 21)));
        assert!(written.is_empty(), "three bursts are open");
        written.extend(b.add(t0 + Duration::from_millis(3), key("700.2", "/bin/ps", Route::TaskPort), (1, 1), nm(1), || mk(Route::TaskPort, 31)));
        assert_eq!(written.len(), 1, "the fourth, over the bound of three, writes the oldest at once");
        assert_eq!((pid_of(&written[0]), written[0].args.as_slice()), (1, &["read_port".to_owned(), "2".to_owned(), "/p/2".to_owned()][..]), "the oldest, not the newest");
        assert!(b.open.len() == 3, "and stays within it");
        // Targets are counted to a bound, and no further; three are named.
        let mut b = Bursts::new(Duration::from_secs(5), 3, 4);
        for pid in 0..50 {
            b.add(t0, key("700.2", "/bin/ps", Route::ReadPort), (pid, 1), nm(pid), || mk(Route::ReadPort, 0));
        }
        assert_eq!(b.all()[0].args, ["read_port", "4", "/p/1", "/p/2"], "four targets counted, however many more were asked about, and the first three named");
        // A request after the window ends its burst and begins another.
        let mut b = Bursts::new(Duration::from_secs(5), 3, 4);
        b.add(t0, key("700.2", "/bin/ps", Route::ReadPort), (1, 1), nm(1), || mk(Route::ReadPort, 1));
        b.add(t0, key("700.2", "/bin/ps", Route::ReadPort), (2, 1), nm(2), || panic!("one burst"));
        assert!(b.add(t0 + Duration::from_millis(4999), key("700.2", "/bin/ps", Route::ReadPort), (9, 1), nm(9), || panic!("still one burst")).is_empty(), "just inside the window");
        let done = b.add(t0 + Duration::from_secs(5), key("700.2", "/bin/ps", Route::ReadPort), (3, 1), nm(3), || mk(Route::ReadPort, 3));
        assert_eq!((done.len(), done[0].args.clone()), (1, vec!["read_port".to_owned(), "3".to_owned(), "/p/2".to_owned(), "/p/9".to_owned()]), "the first window's record, from the edge of it");
        assert_eq!(b.all()[0].args, ["read_port"], "the second begins with one target, and says none");
        assert_eq!(b.open.len(), 0);
        assert_eq!((BURST.as_secs(), MAX_BURSTS, policy::reach::MANY), (5, 256, 4096), "the window and the bounds the daemon runs with");
        let state = State::new(OtherProcess::default(), Arc::default());
        let d = lock(&state.bursts);
        assert_eq!((d.window, d.keys, d.targets), (BURST, MAX_BURSTS, policy::reach::MANY as usize), "and the daemon builds its bursts with them");
        assert_eq!(MAX_TOLD, 4096);
    }

    /// The thread that writes the bursts: every interval it writes those whose
    /// window is over, and, once stopped, every one left, and a record it
    /// cannot write loses that record and not the thread.
    #[test]
    fn the_flush_writes_each_burst_when_over_and_the_rest_when_stopped() {
        use std::sync::mpsc;
        let tr = tracker();
        let agent = tr.attribute(child().token, child().parent);
        let r = judged(&tr, OtherProcess::default(), Mode::Enforce, Route::ReadPort, child(), shell(), "/bin/cat");
        let key = |session: &str| (session.to_owned(), "/bin/ps".to_owned(), Route::ReadPort as u32);
        let bursts = Mutex::new(Bursts::new(Duration::from_millis(30), 8, 8));
        let stop = AtomicBool::new(false);
        let (tx, rx) = mpsc::channel();
        thread::scope(|s| {
            let worker = s.spawn(|| {
                flush_until(&bursts, &stop, Duration::from_millis(5), &mut |rec| {
                    // One record cannot be written, and the loop goes on.
                    if pid_of(&rec) == 1 {
                        panic!("the writer failed");
                    }
                    tx.send(rec).unwrap();
                });
            });
            let begin = |session: &str, pid: u32| {
                lock(&bursts).add(Instant::now(), key(session), (pid, 1), String::new, || record_of(agent.clone(), pid, Route::ReadPort, &r));
            };
            begin("700.2", 1);
            begin("800.2", 2);
            // The window passes and the thread writes the second, the first
            // having been lost to a writer that failed.
            let rec = rx.recv_timeout(Duration::from_secs(5)).expect("a burst written when its window was over, with the thread still running");
            assert_eq!(pid_of(&rec), 2);
            // A burst begun long after, with a window not yet over, is
            // written when the thread is stopped.
            *lock(&bursts) = Bursts::new(Duration::from_secs(3600), 8, 8);
            begin("900.2", 3);
            assert!(rx.recv_timeout(Duration::from_millis(100)).is_err(), "not before its window is over");
            stop.store(true, Ordering::Relaxed);
            worker.join().unwrap();
        });
        assert_eq!(pid_of(&rx.try_recv().expect("the rest, written when stopped")), 3);
        assert!(lock(&bursts).all().is_empty());
        assert!(FLUSH_EVERY <= Duration::from_secs(1) && FLUSH_EVERY >= Duration::from_millis(50), "records wait about a window and a tick");
    }

    /// A session's child whose fork lineage lost is refused through its
    /// parent, as a caller too; and a request from a process in no session,
    /// once a message has been lost, is counted, where one from a session or
    /// with no loss is not.
    #[test]
    fn a_caller_lineage_lost_is_found_through_its_parent_and_a_loss_is_counted() {
        let mut tr = tracker();
        // The grandchild's own fork was seen, from a parent whose was not.
        tr.on_fork(token(501, 931, 1), token(501, 930, 1));
        let lost = proc(930, 1, Some((700, 2)));
        for route in ROUTES {
            assert!(refused(&tr, route, lost, shell()), "{route:?}: a session's child whose fork was lost");
            assert!(!refused(&tr, route, lost, root()), "{route:?}: and its own session's");
        }
        let after = Facts { after_loss: true, ..FACTS };
        let counted = |facts, caller| verdict(&tr, (ENFORCE, facts), &Switches::OFF, Mode::Enforce, Route::TaskPort, caller, (root(), || "/bin/cat".to_owned()));
        let r = counted(after, shell());
        assert_eq!((r.after_loss, r.unrecorded, r.sent), (true, false, Answer::Allow), "the developer's, after a loss");
        let r = counted(FACTS, shell());
        assert!(!r.after_loss && !r.unrecorded, "no loss, no count");
        let r = counted(after, unrecorded());
        assert_eq!((r.after_loss, r.unrecorded), (false, true), "one lineage has no record of is counted as that");
        let r = counted(after, child());
        assert!(!r.after_loss, "a session's own request is judged, not let through");
        let grandchild = proc(931, 1, Some((930, 1)));
        assert!(tr.attribute(grandchild.token, grandchild.parent).is_none() && tr.recorded(grandchild.token.key), "recorded in no session by lineage");
        let r = counted(after, grandchild);
        assert_eq!((r.after_loss, r.unrecorded, r.sent), (true, false, Answer::Allow), "a grandchild of the lost process is let through and counted");
    }

    /// R-008 judges Guard's own programs only while self-protection
    /// runs; without it a session's request for one is R-033's.
    #[test]
    fn guards_programs_are_left_to_r008_only_while_self_protection_runs() {
        let tr = tracker();
        for route in ROUTES {
            let with = |self_protection| verdict(&tr, (ENFORCE, Facts { self_protection, after_loss: false }), &Switches::OFF, Mode::Enforce, route, root(), (shell(), || GUARD_HOOK.to_owned()));
            assert_eq!((with(true).decision, with(true).sent), (Decision::ALLOW, Answer::Allow), "{route:?}: R-008's while it runs");
            let r = with(false);
            assert_eq!((r.sent, r.decision.rule), (Answer::Deny, Some("R-033")), "{route:?}: R-033's without it");
        }
    }

    /// The events decided, and the settings that subscribe to them: the
    /// three requests and the three notices by default, none when off, the read
    /// port by its own; the notices are never answered, so never decided.
    #[test]
    fn the_events_follow_the_settings() {
        let (task, suspend, read) = (es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK, es_event_type_t::ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME, es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK_READ);
        let (trace, thread, signal) = (es_event_type_t::ES_EVENT_TYPE_NOTIFY_TRACE, es_event_type_t::ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE, es_event_type_t::ES_EVENT_TYPE_NOTIFY_SIGNAL);
        assert_eq!(subscribed(OtherProcess::default()), [task, suspend, read, trace, thread, signal]);
        assert_eq!(subscribed(OtherProcess { setting: Setting::Refused, read_port: Setting::Off }), [task, suspend, trace, thread, signal]);
        assert_eq!(subscribed(OtherProcess { setting: Setting::Told, read_port: Setting::Told }), [task, suspend, read, trace, thread, signal]);
        assert_eq!(subscribed(OtherProcess { setting: Setting::Off, read_port: Setting::Off }), []);
        assert!([task, suspend, read].into_iter().all(decides));
        assert!(![trace, thread, signal, es_event_type_t::ES_EVENT_TYPE_AUTH_OPEN, es_event_type_t::ES_EVENT_TYPE_AUTH_SIGNAL].into_iter().any(decides));
    }

    /// A notice is told for a session's attach to a process outside it, or a
    /// thread made in one, and for nothing else: not a process outside every
    /// session, not one lineage has no record of, not a session's own, a
    /// child's or a script's inside it; Guard's own programs are told too,
    /// since R-008 judges no attach. Never a refusal, in any mode, and never
    /// counted as one.
    #[test]
    fn a_notice_is_told_for_a_process_outside_the_session_and_never_refused() {
        let tr = tracker();
        for route in [Route::Attach, Route::TaskPort] {
            for mode in [Mode::Enforce, Mode::Observe] {
                let told = |caller, target, exe: &str| notice(&tr, &Switches::OFF, mode, route, caller, (target, || exe.to_owned()));
                for target in [shell(), other_agent(), unrecorded()] {
                    let r = told(root(), target, "/bin/cat");
                    assert_eq!((r.decision.would, r.decision.rule, r.sent, r.denied), (Verdict::Log, Some("R-033"), Answer::Allow, false), "{route:?} {mode:?} {target:?}");
                }
                let r = told(root(), shell(), GUARD_HOOK);
                assert_eq!((r.decision.would, r.decision.rule), (Verdict::Log, Some("R-033")), "{route:?}: Guard's, in no session, told as R-008 judges none");
                for target in [root(), child(), script()] {
                    assert_eq!(told(root(), target, "/bin/cat").decision, Decision::ALLOW, "{route:?}: its own {target:?}");
                }
                assert!(told(script(), root(), "/bin/cat").decision.rule.is_some(), "{route:?}: the agent's, from the script");
                let r = notice(&tr, &Switches::OFF, mode, route, shell(), (root(), || panic!("the target was read for a process outside every session")));
                assert_eq!((r.decision, r.agent.is_some(), r.unrecorded), (Decision::ALLOW, false, false));
                let r = notice(&tr, &Switches::OFF, mode, route, unrecorded(), (root(), || panic!("the target was read for an unrecorded caller")));
                assert_eq!((r.decision, r.unrecorded), (Decision::ALLOW, true));
            }
        }
    }

    /// A running program, as the seed reads it.
    fn running(pid: u32, version: u32, ppid: u32, path: &str) -> lineage::Running {
        lineage::Running {
            token: token(501, pid, version),
            ppid,
            exec: true,
            path: path.to_owned(),
            signing_id: None,
            team_id: None,
            npm_lifecycle_event: None,
            build_env: None,
            script: None,
            real_script: None,
            dyld_env: false,
            platform: false,
            account: None,
            file: None,
        }
    }

    /// A signal that stops a program is told where the program is shown to be
    /// outside the session: the developer's, or another session's. Not its own, a
    /// child's or a script's inside it, however the child's parent ended; nor the
    /// agent's from the script; nor any signal the developer sends, nor one that
    /// stops nothing.
    #[test]
    fn a_signal_is_told_where_it_stops_a_program_outside_the_session() {
        let mut tr = tracker();
        tr.seed(&[running(1, 1, 0, "/sbin/launchd")]);
        // A child whose parent has ended.
        tr.on_fork(token(501, 711, 1), token(501, 710, 1));
        tr.on_fork(token(501, 712, 1), token(501, 711, 1));
        tr.on_exit(token(501, 711, 1).key);
        let orphan = proc(712, 1, Some((1, 1)));
        let told = |sig, from, to| stopped(&tr, false, sig, from, to).map(|(a, d)| (a.session, d.would, d.rule));
        for sig in [libc::SIGINT, libc::SIGABRT, libc::SIGKILL, libc::SIGTERM, libc::SIGSTOP] {
            for to in [shell(), proc(651, 1, Some((650, 1))), other_agent()] {
                assert_eq!(told(sig, child(), to), Some(("700.2".to_owned(), Verdict::Log, Some("R-033"))), "{sig} {to:?}");
                assert_eq!(told(sig, script(), to).map(|t| t.2), Some(Some("R-033")), "{sig}: from the script, {to:?}");
            }
            for to in [root(), child(), script(), orphan] {
                assert_eq!(told(sig, child(), to), None, "{sig}: its own, {to:?}");
                assert_eq!(told(sig, script(), to), None, "{sig}: the agent's, from the script, {to:?}");
                assert_eq!(told(sig, shell(), to), None, "{sig}: the developer's");
                assert_eq!(told(sig, unrecorded(), to), None, "{sig}: an unrecorded sender's");
            }
        }
        for sig in [0, libc::SIGHUP, libc::SIGQUIT, libc::SIGCONT, libc::SIGTSTP, libc::SIGUSR1, libc::SIGWINCH, libc::SIGCHLD, libc::SIGPIPE, libc::SIGALRM] {
            assert_eq!(told(sig, child(), shell()), None, "{sig} stops nothing, or is ordinary work");
        }
        assert_eq!(policy::reach::STOP_SIGNALS, [libc::SIGINT, libc::SIGABRT, libc::SIGKILL, libc::SIGTERM, libc::SIGSTOP]);
    }

    /// A program that may be the session's own is not told: one never recorded,
    /// launchd its parent or not; one started by something never recorded; one
    /// the seed found left running with its parent gone, and what that started;
    /// and, once a message has been lost, any in no session. One in another
    /// session is told all the same.
    #[test]
    fn a_program_that_may_be_the_sessions_own_is_not_told() {
        let mut tr = tracker();
        tr.note_orphans([token(501, 960, 2).key]);
        let node = "/opt/homebrew/bin/node";
        tr.seed(&[running(1, 1, 0, "/sbin/launchd"), running(960, 2, 1, node), running(961, 2, 1, node)]);
        tr.on_fork(token(501, 962, 1), token(501, 960, 2));
        tr.on_fork(token(501, 971, 1), token(501, 970, 1));
        let told = |lost, to| stopped(&tr, lost, libc::SIGTERM, child(), to).is_some();
        assert!(told(false, shell()) && told(false, proc(961, 2, Some((1, 1)))), "shown to be outside");
        for (to, why) in [
            (unrecorded(), "never recorded"),
            (proc(980, 1, Some((1, 1))), "never recorded, launchd its parent"),
            (proc(981, 1, Some((650, 1))), "never recorded, the developer's shell its parent"),
            (proc(971, 1, Some((970, 1))), "started by something never recorded"),
            (proc(960, 2, Some((1, 1))), "left running, its parent gone"),
            (proc(962, 1, Some((960, 2))), "started by one left running"),
        ] {
            assert!(!told(false, to), "{why}");
        }
        assert!(!told(true, shell()), "a message was lost");
        assert!(told(true, other_agent()), "another session's, a message lost or not");
    }

    /// A session is told once of each program it stopped, whatever its process,
    /// an application with its helpers, and of so many in all.
    #[test]
    fn a_session_is_told_once_of_each_program_it_stopped_and_of_so_many() {
        let mut told = crate::told_once::ToldOnce::default();
        let mut stop = |session: &str, path: &str| told.first(session, policy::reach::stopped_program(path), policy::reach::RULE, "programs");
        assert!(stop("700.2", "/opt/homebrew/bin/node"));
        assert!(!stop("700.2", "/opt/homebrew/bin/node"), "another process of the same program");
        assert!(stop("800.2", "/opt/homebrew/bin/node"), "another session");
        assert!(stop("700.2", "/Applications/Slack.app/Contents/MacOS/Slack"));
        assert!(!stop("700.2", "/Applications/Slack.app/Contents/Frameworks/Slack Helper.app/Contents/MacOS/Slack Helper"));
        let more = (0..400).filter(|n| stop("700.2", &format!("/Users/dev/bin/{n}"))).count();
        assert_eq!(more + 2, policy::disguise::MAX_TOLD as usize);
    }

    /// One notice for a session, a route and a target, however often
    /// Endpoint Security fires it; another target, route or session, or the
    /// same pid as a new process, is another; what is kept stays within its
    /// bound however many targets are tried, and the oldest is the one let go.
    #[test]
    fn a_notice_is_told_once_for_a_session_and_a_target_within_a_bound() {
        let mut once = Once::new(3);
        assert!(once.first("700.2", Route::Attach, (910, 1)));
        assert!(!once.first("700.2", Route::Attach, (910, 1)), "the same attempt, fired again");
        assert!(once.first("700.2", Route::TaskPort, (910, 1)), "another route to the same target");
        assert!(once.first("700.2", Route::Attach, (911, 1)), "another target");
        assert!(once.first("800.2", Route::Attach, (910, 1)), "another session");
        assert_eq!((once.seen.len(), once.order.len()), (3, 3), "bounded");
        assert!(once.first("700.2", Route::Attach, (910, 1)), "the oldest was let go, so it is told again");
        assert!(once.first("700.2", Route::Attach, (910, 2)), "the pid again, as another process");
        for pid in 0..1000 {
            once.first("700.2", Route::Attach, (2000 + pid, 1));
            assert!(once.seen.len() <= 3 && once.order.len() <= 3, "a flood of targets grows nothing past the bound");
        }
        let state = State::new(OtherProcess::default(), Arc::default());
        assert_eq!((state.told.lock().unwrap().cap, state.told_each.lock().unwrap().cap), (MAX_TOLD, MAX_TOLD));
    }

    /// The words at start-up and shutdown name the settings and the counts,
    /// and say nothing when nothing was let through; how a tool that asks
    /// about many processes is treated follows the read port's setting,
    /// saying one told record only while it is told, a refusal for each
    /// process while it is refused, and nothing while it is not judged.
    #[test]
    fn start_up_names_the_settings_and_shutdown_the_requests_let_through() {
        let counts = Arc::new(LetThrough::default());
        let state = State::new(OtherProcess::default(), Arc::clone(&counts));
        let line = state.start_line();
        assert!(line.contains("is refused (rule R-033)") && line.contains("for the task read port, refused."), "{line}");
        let says = |setting, read_port| State::new(OtherProcess { setting, read_port }, Arc::default()).start_line();
        let refused = says(Setting::Refused, Setting::Refused);
        assert!(refused.contains("for the task read port, refused.") && refused.contains("ps and top") && refused.contains("counted towards the probing tripwire"), "{refused}");
        assert!(!refused.contains("one record"), "{refused}");
        let off = says(Setting::Refused, Setting::Off);
        assert!(off.contains("for the task read port, off.") && !off.contains("ps") && !off.contains("one record"), "{off}");
        let told = says(Setting::Told, Setting::Told);
        assert!(told.contains("told as one record") && told.contains("counted apart and never towards the probing tripwire"), "{told}");
        assert_eq!(state.summary(), None);
        state.answered_late();
        counts.unrecorded.fetch_add(2, Ordering::Relaxed);
        counts.after_loss.fetch_add(4, Ordering::Relaxed);
        state.answered_late_told();
        state.answered_late_told();
        state.answered_late_told();
        let line = state.summary().unwrap();
        assert!(
            line.contains("2 request(s) let through because lineage") && line.contains("1 answered late that lineage could not judge, which") && line.contains("4 from a process in no session since a message was lost, and 3 answered late, judged and let through"),
            "{line}"
        );
        let shown = counts.status(&control::protocol::OtherProcessStatus { setting: "refused".into(), read_port: "told".into(), ..Default::default() });
        assert_eq!((shown.late, shown.late_told, shown.unrecorded, shown.after_loss), (1, 3, 2, 4), "the status reads the same counts");
        let quiet = State::new(OtherProcess::default(), Arc::default());
        quiet.counts.after_loss.fetch_add(1, Ordering::Relaxed);
        assert!(quiet.summary().is_some_and(|l| l.contains("1 from a process in no session since a message was lost")), "a request let through after a loss is said alone");
        let told = State::new(OtherProcess::default(), Arc::default());
        told.answered_late_told();
        assert!(told.summary().is_some_and(|l| l.contains("0 answered late that lineage could not judge, which") && l.contains("and 1 answered late, judged and let through")), "a judged let-through is said alone");
    }

    /// The code that reads a message needs Endpoint Security, so this reads
    /// its source: the events reach `handle`, each its route, a signal is passed
    /// over where self-protection keeps its target, and the reply is claimed through `reply_auth` after the decision.
    #[test]
    fn each_event_is_decided_by_its_own_route() {
        let src = include_str!("reach.rs");
        let body = |head: &str| -> &str {
            let start = src.find(head).unwrap_or_else(|| panic!("no {head}"));
            &src[start..start + src[start..].find("\n}\n").expect("its end")]
        };
        let handle = body("pub(super) fn handle(");
        for arm in [
            "Event::AuthGetTask(g)) => on_request(ctx, client, msg, entry, (Route::TaskPort, EventKind::AuthGetTask)",
            "Event::AuthGetTaskRead(g)) => on_request(ctx, client, msg, entry, (Route::ReadPort, EventKind::AuthGetTask)",
            "Event::AuthProcSuspendResume(s)) => on_request(ctx, client, msg, entry, (Route::Suspend, EventKind::AuthProcSuspendResume)",
        ] {
            assert!(handle.contains(arm), "handle no longer has {arm}");
        }
        assert!(handle.contains("Event::NotifySignal(s)) => on_signal(ctx, msg, entry, &s)"), "{handle}");
        let signal = body("fn on_signal(");
        for part in [
            "let (sender, target) = (msg.process(), s.target());",
            "stopped(&lock(&ctx.tracker), ctx.losses.any(), s.sig(), proc_of(&sender), proc_of(&target)) else { return }",
            "if kept && super::tamper::keeps(&process) {\n        return;",
            ".first(super::root_session(&agent), program, policy::reach::RULE,",
            "sent: Answer::Allow, rule: d.rule",
        ] {
            assert!(signal.contains(part), "on_signal no longer has {part}");
        }
        let request = body("fn on_request(");
        // The facts are the daemon's own, whole, so that neither can be made
        // always so without this failing.
        assert!(request.contains("let facts = Facts { self_protection: lock(&ctx.self_protection).0, after_loss: ctx.losses.any() };"), "{request}");
        for call in [
            "verdict(&tracker, (settings_for(ctx, &actor), facts)",
            "ctx.reach.counts.unrecorded.fetch_add(1, Ordering::Relaxed)",
            "ctx.reach.counts.after_loss.fetch_add(1, Ordering::Relaxed)",
            "reply_auth(ctx, client, msg, reached.sent)",
            "if reached.decision.would == Verdict::Log {\n        let told = if route == Route::ReadPort { &ctx.reach.counts.told_read } else { &ctx.reach.counts.told_control };\n        told.fetch_add(1, Ordering::Relaxed);\n        gather(ctx, msg, entry, (route, event), (&actor, &target), reached);\n        return;\n    }",
            "tell(ctx, msg, entry, (route, event)",
        ] {
            assert!(request.contains(call), "on_request no longer calls {call}");
        }
        assert!(request.find("gather(").unwrap() < request.find("tell(ctx").unwrap(), "told requests are gathered, the rest told one by one");
        assert!(request.find("verdict(").unwrap() < request.find("reply_auth(ctx, client, msg, reached.sent)").unwrap(), "decided before it is answered");
        assert!(request.find("reply_auth(ctx, client, msg, reached.sent)").unwrap() < request.find("tell(").unwrap(), "recorded after it is answered");
        let told = body("fn tell(");
        assert!(told.contains("let denied = reached.denied;") && told.contains("put(ctx, built(ctx, msg, entry, (route, event), targets, &reached), denied)"), "{told}");
        assert!(body("fn built(").contains("rec.args = vec![route.name().to_owned()]"));
        let put = body("fn put(");
        for call in ["if denied {\n        trip(ctx, &mut rec, true);\n    }", "lock(&ctx.feed).offer(&rec, None)", "write(ctx, rec)"] {
            assert!(put.contains(call), "put no longer calls {call}");
        }
        assert_eq!(put.matches("trip(").count(), 1, "only a refusal is charged");
        assert!(body("fn emit(").contains("put(ctx, rec, false)"), "a burst, told, is never charged");
        let gathered = body("fn gather(");
        for call in [
            "let Some(session) = reached.agent.as_ref().map(|a| a.session.clone()) else {",
            "let told = Told { session: &session, program: &program, route, target: (id.pid, id.generation), foldable: folds(&Fields::of(actor), &Fields::of(target)) };",
            "Place::Gathered(done) => emit(ctx, done),",
            "Place::Own => tell(ctx, msg, entry, (route, event), (actor, target), reached),",
        ] {
            assert!(gathered.contains(call), "gather no longer has {call}: {gathered}");
        }
        let place = body("fn place(");
        for call in [
            "if !self.batching() || !t.foldable {",
            "lock(&self.told_each).first(t.session, t.route, t.target)",
            "let key = (t.session.to_owned(), t.program.to_owned(), t.route as u32);",
        ] {
            assert!(place.contains(call), "place no longer has {call}: {place}");
        }
        let fields = body("fn of(p: &Process<'_>)");
        for call in [
            "let id = p.signing_id().to_string_lossy().into_owned();",
            "Fields { platform: p.is_platform_binary(), flags: p.codesigning_flags(), path: record::lossy(p.executable().path()), signing_id: (!id.is_empty()).then_some(id) }",
        ] {
            assert!(fields.contains(call), "Fields::of no longer has {call}: {fields}");
        }
        assert!(body("fn folds(").contains("folds_caller(caller) && folds_target(target)"), "both the asker and the asked about must be Apple's");
        let flush = body("pub(super) fn flush_loop(");
        assert!(flush.contains("flush_until(&ctx.reach.bursts, &ctx.reach.stop, FLUSH_EVERY, &mut |rec| put(ctx, rec, false));"), "{flush}");
        let until = body("fn flush_until(");
        for call in ["thread::sleep(every);", "lock(bursts).due(Instant::now())", "let rest = lock(bursts).all();\n    each(rest);", "std::panic::catch_unwind(AssertUnwindSafe(|| write(rec)))"] {
            assert!(until.contains(call), "flush_until no longer has {call}: {until}");
        }
        let notice = body("fn on_notice(");
        for call in [
            "if !ctx.reach.settings.setting.on() {\n        return;\n    }",
            "notice(&tracker,",
            "ctx.reach.counts.unrecorded.fetch_add(1, Ordering::Relaxed)",
            "if !lock(&ctx.reach.told).first(super::root_session(agent), route, (key.pid, key.generation)) {\n        return;\n    }",
            "tell(ctx, msg, entry, (route, event)",
        ] {
            assert!(notice.contains(call), "on_notice no longer calls {call}");
        }
        assert!(!notice.contains("reply_auth("), "a notice takes no answer");
        for arm in [
            "Event::NotifyTrace(t)) => on_notice(ctx, msg, entry, (Route::Attach, EventKind::NotifyTrace)",
            "Event::NotifyRemoteThreadCreate(t)) => on_notice(ctx, msg, entry, (Route::TaskPort, EventKind::NotifyRemoteThreadCreate)",
        ] {
            assert!(handle.contains(arm), "handle no longer has {arm}");
        }
    }
}

#[cfg(test)]
#[path = "reach_queued.rs"]
mod queued;
