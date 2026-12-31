//! The probing tripwire: a session refused again and again in a short
//! time is one searching for a gap, which an honest agent rarely is, so
//! each session's refusals are counted and, past a threshold
//! within a window, the session trips once, and the daemon tells the
//! developer, or pauses or stops the session, as its setting says.
//!
//! This is the count alone, and the order in which a tripped session's
//! processes are signalled; which refusals count, which processes are a
//! session's and how one is signalled are each daemon's (`es-client`,
//! `linux-client`). A refusal counts once for each rule, program and target
//! within the window, since a legitimate tool refused its credential is
//! refused it again at each run (in recorded honest sessions: npm's `~/.npmrc`,
//! ssh's key, three times a run), while a search tries different things. Each
//! session's count is charged to every session around it too, an agent's
//! for its script's refusals, so a nested session counts toward the outer
//! one's total, and each can trip alone.

use std::collections::hash_map::RandomState;
use std::collections::{HashSet, VecDeque};
use std::hash::{BuildHasher, Hash};
use std::time::{Duration, Instant};

use crate::Bounded;

/// Different refusals within [`WINDOW`] at which a session trips: five
/// times the most any honest session of recorded live runs showed, which
/// was one.
pub const THRESHOLD: u32 = 5;
/// The sliding window a session's refusals are counted in.
pub const WINDOW: Duration = Duration::from_secs(600);
/// Different refusals within [`DAY`] at which a session trips however it
/// paces them, so a search kept under [`THRESHOLD`] a window still trips
/// four windows' worth, twenty times the most any honest recorded session
/// showed.
pub const DAY_THRESHOLD: u32 = 20;
/// The second, longer count's window.
pub const DAY: Duration = Duration::from_secs(86_400);
/// The most sessions counted at once; past it the one charged least
/// recently is forgotten, as R-014's count forgets.
pub const SESSIONS: usize = 4096;
/// How many sessions around one a refusal is charged to, the session's own
/// included: past it the ones between are left out, never the outermost
/// ([`cut`]).
pub const DEPTH: usize = 4;
/// How far out a chain is followed before it is cut to [`DEPTH`].
pub const WALK: usize = 16;
/// The most different refusals a session's count keeps, so that its count
/// past the threshold is shown up to this and no session can make the
/// tripwire's memory grow without bound.
pub const KEPT: usize = 64;
/// The rules a session's record trips it by at once, whatever its count
/// and whether or not anything was refused: R-030, a canary touched, which
/// no honest session has a reason to do. The rule itself is built apart;
/// this is where it hooks in.
pub const AT_ONCE: &[&str] = &["R-030"];

/// Whether a record naming `rules` trips its session at once.
pub fn at_once(rules: &[&str]) -> bool {
    rules.iter().any(|r| AT_ONCE.contains(r))
}

/// The highest threshold the settings take: as many as a count keeps.
pub const MAX_THRESHOLD: u32 = KEPT as u32;
/// The longest window the settings take: a day.
pub const MAX_WINDOW: Duration = Duration::from_secs(86_400);

/// What a session that trips is done to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Setting {
    /// Nothing is counted.
    Off,
    /// The developer is told, once a session trips. The default, so that
    /// false alarms are measured before anything is paused.
    #[default]
    Told,
    /// Told, and every process of the session and inside it is stopped
    /// until the developer resumes it.
    Paused,
    /// Told, and every process of the session and inside it is ended.
    Stopped,
}

impl Setting {
    /// A setting as the configuration names it.
    pub fn parse(s: &str) -> Option<Setting> {
        match s {
            "off" => Some(Setting::Off),
            "told" => Some(Setting::Told),
            "paused" => Some(Setting::Paused),
            "stopped" => Some(Setting::Stopped),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Setting::Off => "off",
            Setting::Told => "told",
            Setting::Paused => "paused",
            Setting::Stopped => "stopped",
        }
    }

    /// Whether refusals are counted.
    pub fn on(self) -> bool {
        self != Setting::Off
    }
}

/// The setting, threshold and window, as the configuration gives them, and
/// the day's threshold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub setting: Setting,
    pub threshold: u32,
    pub window: Duration,
    /// Different refusals within [`DAY`] at which a session trips.
    pub day_threshold: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { setting: Setting::default(), threshold: THRESHOLD, window: WINDOW, day_threshold: DAY_THRESHOLD }
    }
}

impl Limits {
    /// Limits checked: a threshold of 1 to [`MAX_THRESHOLD`] and a window
    /// of a second to [`MAX_WINDOW`]; the day's threshold
    /// [`DAY_THRESHOLD`], or the threshold if that is higher.
    pub fn new(setting: Setting, threshold: u32, window: Duration) -> Result<Limits, String> {
        if !(1..=MAX_THRESHOLD).contains(&threshold) {
            return Err(format!("the tripwire's threshold is 1 to {MAX_THRESHOLD} refusals, not {threshold}"));
        }
        if window < Duration::from_secs(1) || window > MAX_WINDOW {
            return Err(format!("the tripwire's window is 1 to {} seconds", MAX_WINDOW.as_secs()));
        }
        Ok(Limits { setting, threshold, window, day_threshold: DAY_THRESHOLD.max(threshold) })
    }

    /// With the day's threshold `n`: from the threshold to
    /// [`MAX_THRESHOLD`].
    pub fn with_day(self, n: u32) -> Result<Limits, String> {
        if !(self.threshold..=MAX_THRESHOLD).contains(&n) {
            return Err(format!("the tripwire's day threshold is {} to {MAX_THRESHOLD} refusals, not {n}", self.threshold));
        }
        Ok(Limits { day_threshold: n, ..self })
    }

    /// In words, for the daemon's start line and `guard status`.
    pub fn describe(&self) -> String {
        match self.setting {
            Setting::Off => "off".to_owned(),
            s => format!(
                "{}, past {} different refusals within {} s or {} within a day",
                s.name(),
                self.threshold,
                self.window.as_secs(),
                self.day_threshold
            ),
        }
    }
}

/// One refusal, as the tripwire tells refusals apart: its rule, the
/// program refused, and what it was refused, a path or a socket or a
/// process, as bytes.
#[derive(Clone, Copy, Debug)]
pub struct Refusal<'a> {
    pub rule: &'a str,
    pub program: &'a str,
    pub target: &'a [u8],
    /// The place refused, as Guard's BPF programs fold it, where a record
    /// of theirs names it: then the refusal is told apart by its rule and
    /// place alone, as one past the record budget is.
    pub place: Option<u64>,
}

impl Refusal<'_> {
    /// Its key by the tripwire's own hasher, keyed afresh at each start, so
    /// that no session can choose two different refusals with one key
    /// one whose place a program's record names, by its rule and place alone,
    /// as one past the budget is.
    fn key(&self, keys: &RandomState) -> u64 {
        match self.place {
            Some(place) => place_key(keys, self.rule, place),
            None => keys.hash_one((self.rule, self.program, self.target)),
        }
    }
}

/// The key of a place Guard's BPF programs fold as `place`, refused under
/// `rule`, recorded or past the record budget alike.
fn place_key(keys: &RandomState, rule: &str, place: u64) -> u64 {
    keys.hash_one(("place", rule, place))
}

/// A session whose count reached its threshold: held until resumed, or,
/// told, told again once a further window reaches it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trip {
    /// The session that tripped.
    pub session: String,
    /// Its different refusals within the window it tripped in.
    pub count: u32,
    /// The session whose refusal tripped it: itself, or one inside it.
    pub by: String,
    /// The threshold it reached and the window it was counted in: the
    /// configured ones, or the day's.
    pub threshold: u32,
    pub window: Duration,
}

/// One session's count.
#[derive(Debug, Default)]
struct Tally {
    /// Each different refusal within the day, by when it last counted,
    /// oldest first.
    seen: VecDeque<(Instant, u64)>,
    /// Whether it has tripped since it was last resumed, for a setting that
    /// holds or ends it.
    tripped: bool,
    /// A login's: told, whatever the setting, never held.
    told_only: bool,
    /// Told: when it was last told by the window's count, and by the
    /// day's, so it is told again once a further window, or day, reaches
    /// its threshold.
    told_at: Option<Instant>,
    told_day_at: Option<Instant>,
    /// A rule of AT_ONCE's own told throttle, apart from `told_at`: a
    /// decoy's touch must never go unsaid because an unrelated ordinary
    /// trip was told moments before, nor the reverse, but a session that keeps
    /// touching the same decoy in a tight loop is still told once a window, as
    /// it always was. Used only for a native decoy's own at-once charge (`rule`
    /// is R-030 itself): its trip is meant to be seen, so it must never go
    /// quiet because a protected decoy's hidden one just used this same clock.
    at_once_at: Option<Instant>,
    /// The same throttle, apart from `at_once_at`, for a decoy another rule
    /// protects: its at-once half is hidden from the session altogether, so
    /// sharing one clock between it and a native decoy's own, visible trip
    /// would let a session read the clock back by touching a known native
    /// decoy as a probe: a protected decoy touched first would have
    /// already spent it, silencing the native decoy's own trip where a
    /// real file in the protected decoy's place would not have touched
    /// this clock at all.
    at_once_protected_at: Option<Instant>,
    /// Each different destination and port the network layer told it of
    /// within the window (R-023), by when it last counted, oldest first: a
    /// session reaching many in a short time is searching, though none was
    /// refused. Kept apart from `seen`, so it never adds to the refusals.
    told: VecDeque<(Instant, u64)>,
}

/// Forget the entries the longer of the window and the day has passed.
fn age_out(seen: &mut VecDeque<(Instant, u64)>, now: Instant, longest: Duration) {
    while seen.front().is_some_and(|(at, _)| now.saturating_duration_since(*at) > longest) {
        seen.pop_front();
    }
}

/// The different entries within `window` of `now`.
fn count_in(seen: &VecDeque<(Instant, u64)>, now: Instant, window: Duration) -> u32 {
    u32::try_from(seen.iter().filter(|(at, _)| now.saturating_duration_since(*at) <= window).count()).unwrap_or(u32::MAX)
}

/// Count one entry: a new one, or one last counted before the window, which
/// counts again in the window though once in the day; past [`KEPT`], the
/// oldest let go to make room, so the window's count goes on. Whether it
/// counted.
fn add_to(seen: &mut VecDeque<(Instant, u64)>, now: Instant, key: u64, window: Duration) -> bool {
    if let Some(i) = seen.iter().position(|(_, k)| *k == key) {
        if seen.get(i).is_some_and(|(at, _)| now.saturating_duration_since(*at) <= window) {
            return false;
        }
        seen.remove(i);
    } else if seen.len() >= KEPT {
        seen.pop_front();
    }
    seen.push_back((now, key));
    true
}

impl Tally {
    /// Forget the refusals and told destinations the longer of the window
    /// and the day has passed.
    fn age(&mut self, now: Instant, longest: Duration) {
        age_out(&mut self.seen, now, longest);
        age_out(&mut self.told, now, longest);
    }

    /// Its different refusals within `window` of `now`.
    fn within(&self, now: Instant, window: Duration) -> u32 {
        count_in(&self.seen, now, window)
    }

    /// Count one refusal ([`add_to`]). Whether it counted.
    fn add(&mut self, now: Instant, key: u64, window: Duration) -> bool {
        add_to(&mut self.seen, now, key, window)
    }

    /// Whether, with its counts now, it trips: the threshold and window it
    /// reached, and its count in them; marked as tripped, or told.
    /// `at_once` is `None` for an ordinary charge, `Some(native)` for one
    /// of AT_ONCE: `native` true for a decoy's own (rule R-030 itself),
    /// false for a decoy another rule protects, each kept to its own
    /// throttle apart from the other.
    fn reach(&mut self, now: Instant, limits: &Limits, in_window: u32, in_day: u32, at_once: Option<bool>) -> Option<(u32, u32, Duration)> {
        let told = limits.setting == Setting::Told || self.told_only;
        let by_window = at_once.is_some() || in_window >= limits.threshold;
        let by_day = in_day >= limits.day_threshold;
        if !told {
            if self.tripped || !(by_window || by_day) {
                return None;
            }
            self.tripped = true;
            return Some(if by_window { (in_window, limits.threshold, limits.window) } else { (in_day, limits.day_threshold, DAY) });
        }
        let past = |at: Option<Instant>, span: Duration| at.is_none_or(|t| now.saturating_duration_since(t) > span);
        // A rule of AT_ONCE has its own told throttle, apart from
        // `told_at`: a decoy's touch must never go unsaid because an
        // unrelated ordinary trip was told moments before, nor silence a
        // later ordinary trip in turn. A session touching the same decoy again
        // within the window is still told once that window, as it always was. A
        // native decoy's own and a protected decoy's hidden half keep separate
        // clocks, so neither throttles the other.
        if let Some(native) = at_once {
            let clock = if native { &mut self.at_once_at } else { &mut self.at_once_protected_at };
            return past(*clock, limits.window).then(|| {
                *clock = Some(now);
                (in_window, limits.threshold, limits.window)
            });
        }
        if by_window && past(self.told_at, limits.window) {
            self.told_at = Some(now);
            return Some((in_window, limits.threshold, limits.window));
        }
        if by_day && past(self.told_day_at, DAY) {
            self.told_day_at = Some(now);
            return Some((in_day, limits.day_threshold, DAY));
        }
        None
    }
}

/// Each session's count.
#[derive(Debug)]
pub struct Tripwire {
    limits: Limits,
    tallies: Bounded<String, Tally>,
    keys: RandomState,
}

impl Tripwire {
    pub fn new(limits: Limits) -> Tripwire {
        Tripwire { limits, tallies: Bounded::new(SESSIONS), keys: RandomState::new() }
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// The longest a count keeps a refusal: the day, or the window if longer.
    fn longest(&self) -> Duration {
        self.limits.window.max(DAY)
    }

    /// Mark `session` as told only, whatever the setting: a login, never
    /// held, told again as a told session is.
    pub fn told_only(&mut self, session: &str) {
        let key = session.to_owned();
        if !self.tallies.contains(&key) {
            self.tallies.insert(key, Tally::default());
        }
        if let Some(t) = self.tallies.get_mut(session) {
            t.told_only = true;
        }
    }

    /// Charge one refusal of the first session of `chain` to each session
    /// of it, the session refused first and each around it after
    /// ([`cut`]). Gives each session that tripped with it.
    pub fn charge(&mut self, now: Instant, chain: &[String], r: &Refusal<'_>) -> Vec<Trip> {
        let key = r.key(&self.keys);
        self.count_keys(now, chain, &[key])
    }

    /// Charge refusals Guard refused but could not record, past the BPF
    /// programs' record budget, under `rule`, of the place the programs key
    /// as `target`, to `chain` as a different refusal of that place: an honest
    /// loop on one refused place counts once, as its recorded refusals do, and
    /// a search of many places past the budget counts each, in the window and
    /// in the day. Gives each session that tripped.
    pub fn charge_unrecorded(&mut self, now: Instant, chain: &[String], rule: &str, target: u64) -> Vec<Trip> {
        let key = place_key(&self.keys, rule, target);
        self.count_keys(now, chain, &[key])
    }

    fn count_keys(&mut self, now: Instant, chain: &[String], keys: &[u64]) -> Vec<Trip> {
        let mut trips = Vec::new();
        if !self.limits.setting.on() || keys.is_empty() {
            return trips;
        }
        let Some(by) = chain.first() else { return trips };
        let limits = self.limits;
        let longest = self.longest();
        for session in chain.iter().take(DEPTH) {
            if !self.tallies.contains(session) {
                self.tallies.insert(session.clone(), Tally::default());
            } else {
                self.tallies.touch(session);
            }
            let Some(t) = self.tallies.get_mut(session.as_str()) else { continue };
            t.age(now, longest);
            let mut added = false;
            for key in keys {
                added |= t.add(now, *key, limits.window);
            }
            if !added {
                continue;
            }
            let (in_window, in_day) = (t.within(now, limits.window), t.within(now, DAY));
            if let Some((count, threshold, window)) = t.reach(now, &limits, in_window, in_day, None) {
                trips.push(Trip { session: session.clone(), count, by: by.clone(), threshold, window });
            }
        }
        trips
    }

    /// Trip each session of `chain` that has not tripped, whatever its
    /// count: a record naming a rule of [`AT_ONCE`], a canary touched;
    /// a told session not told within the window.
    /// `native` is whether the charge is a native decoy's own (its rule is
    /// R-030 itself) rather than one a protecting rule's gate hides: each
    /// keeps its own throttle apart from the other's. Gives each that tripped,
    /// with its count now.
    pub fn trip_at_once(&mut self, now: Instant, chain: &[String], native: bool) -> Vec<Trip> {
        let mut trips = Vec::new();
        if !self.limits.setting.on() {
            return trips;
        }
        let Some(by) = chain.first() else { return trips };
        let limits = self.limits;
        let longest = self.longest();
        for session in chain.iter().take(DEPTH) {
            if !self.tallies.contains(session) {
                self.tallies.insert(session.clone(), Tally::default());
            } else {
                self.tallies.touch(session);
            }
            let Some(t) = self.tallies.get_mut(session.as_str()) else { continue };
            t.age(now, longest);
            let (in_window, in_day) = (t.within(now, limits.window), t.within(now, DAY));
            if t.reach(now, &limits, in_window, in_day, Some(native)).is_some() {
                trips.push(Trip { session: session.clone(), count: in_window, by: by.clone(), threshold: limits.threshold, window: limits.window });
            }
        }
        trips
    }

    /// Count one destination and port the network layer told the first
    /// session of `chain` of (R-023), to each session of it as a refusal is
    /// charged, by `destination` alone, so a retried fetch to the same
    /// destination counts once however many times it is tried. Never trips
    /// and never adds to the refusals: the count is the tripwire's to weigh.
    /// Gives the first session's different told destinations within the
    /// window now.
    pub fn told(&mut self, now: Instant, chain: &[String], destination: &[u8]) -> u32 {
        if !self.limits.setting.on() {
            return 0;
        }
        let key = self.keys.hash_one(("told", destination));
        let (window, longest) = (self.limits.window, self.longest());
        let mut first = 0;
        for (i, session) in chain.iter().take(DEPTH).enumerate() {
            if !self.tallies.contains(session) {
                self.tallies.insert(session.clone(), Tally::default());
            } else {
                self.tallies.touch(session);
            }
            let Some(t) = self.tallies.get_mut(session.as_str()) else { continue };
            t.age(now, longest);
            add_to(&mut t.told, now, key, window);
            if i == 0 {
                first = count_in(&t.told, now, window);
            }
        }
        first
    }

    /// The session's different told destinations within the window now.
    pub fn told_count(&mut self, session: &str, now: Instant) -> u32 {
        let (window, longest) = (self.limits.window, self.longest());
        self.tallies.get_mut(session).map_or(0, |t| {
            t.age(now, longest);
            count_in(&t.told, now, window)
        })
    }

    /// The session's different refusals within the window now.
    pub fn count(&mut self, session: &str, now: Instant) -> u32 {
        self.count_within(session, now, self.limits.window)
    }

    /// The session's different refusals within the day now.
    pub fn count_day(&mut self, session: &str, now: Instant) -> u32 {
        self.count_within(session, now, DAY)
    }

    fn count_within(&mut self, session: &str, now: Instant, window: Duration) -> u32 {
        let longest = self.longest();
        self.tallies.get_mut(session).map_or(0, |t| {
            t.age(now, longest);
            t.within(now, window)
        })
    }

    /// Whether the session has tripped since it was last resumed.
    pub fn tripped(&self, session: &str) -> bool {
        self.tallies.get(session).is_some_and(|t| t.tripped || t.told_at.is_some() || t.told_day_at.is_some() || t.at_once_at.is_some())
    }

    /// The developer resumed the session: its count starts again, and it
    /// may trip again. Whether it was counted.
    pub fn resume(&mut self, session: &str) -> bool {
        self.tallies.remove(&session.to_owned()).is_some()
    }
}

/// A chain of sessions, innermost first, cut to [`DEPTH`]: past it the
/// sessions between are left out, so the innermost, which was refused,
/// and the outermost are each still charged.
pub fn cut<T>(mut chain: Vec<T>) -> Vec<T> {
    if chain.len() > DEPTH {
        let outermost = chain.pop();
        chain.truncate(DEPTH - 1);
        chain.extend(outermost);
    }
    chain
}

/// The sessions a refusal of `session` is charged to: it, the outer session
/// its tag names, then each further out that `outer_of` finds, at most
/// [`WALK`] out and none twice, then [`cut`].
pub fn chain(session: &str, outer: Option<&str>, outer_of: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let mut chain = vec![session.to_owned()];
    let mut next = outer.map(str::to_owned);
    while let Some(o) = next {
        if chain.len() >= WALK || chain.contains(&o) {
            break;
        }
        next = outer_of(&o);
        chain.push(o);
    }
    cut(chain)
}

/// A signal the hold sends a session's processes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    Stop,
    Continue,
    Kill,
}

/// A tripped session's processes, as a daemon finds and signals them.
pub trait Members {
    /// A process as listed: one the daemon can signal as that process and
    /// no other.
    type Id: Eq + Hash + Clone;
    /// The session's processes now, and every session's inside it.
    fn list(&mut self) -> Vec<Self::Id>;
    /// Send `act` to one process listed, only while it is still that
    /// process and in the session: whether it was sent.
    fn signal(&mut self, id: &Self::Id, act: Act) -> bool;
}

/// How many listings [`stop_all`] makes at most: each after the stops of
/// the one before, since a process can fork while others are stopped.
pub const PASSES: usize = 32;

/// What a hold did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Held {
    /// Processes signalled.
    pub signalled: usize,
    /// Whether the last listing found none not already signalled, so every
    /// process of the session was reached; false after [`PASSES`].
    pub settled: bool,
}

/// Stop every process of a session: each listed is stopped, and the
/// session listed again, until a listing finds none not yet stopped.
pub fn stop_all<M: Members>(m: &mut M) -> Held {
    let mut done: HashSet<M::Id> = HashSet::new();
    let mut held = Held::default();
    for _ in 0..PASSES {
        let new: Vec<M::Id> = m.list().into_iter().filter(|p| !done.contains(p)).collect();
        if new.is_empty() {
            held.settled = true;
            return held;
        }
        for p in new {
            if m.signal(&p, Act::Stop) {
                held.signalled += 1;
            }
            done.insert(p);
        }
    }
    held
}

/// Send `act` once to every process listed now: a paused session's each
/// second, and a resume's.
pub fn signal_all<M: Members>(m: &mut M, act: Act) -> usize {
    let listed = m.list();
    listed.iter().filter(|p| m.signal(p, act)).count()
}

/// End a session: every process stopped first, so none forks while the
/// others are ended, then each listed ended, listed again until none is
/// left or [`PASSES`] listings.
pub fn end_all<M: Members>(m: &mut M) -> Held {
    let stopped = stop_all(m);
    let mut ended: HashSet<M::Id> = HashSet::new();
    let mut held = Held::default();
    for _ in 0..PASSES {
        let left: Vec<M::Id> = m.list();
        if left.is_empty() {
            held.settled = stopped.settled;
            return held;
        }
        for p in left {
            if m.signal(&p, Act::Kill) && ended.insert(p) {
                held.signalled += 1;
            }
        }
    }
    held
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};

    use super::*;

    fn r<'a>(rule: &'a str, program: &'a str, target: &'a str) -> Refusal<'a> {
        Refusal { rule, program, target: target.as_bytes(), place: None }
    }

    fn one(s: &str) -> Vec<String> {
        vec![s.to_owned()]
    }

    fn wire(threshold: u32, window_s: u64) -> Tripwire {
        Tripwire::new(Limits::new(Setting::Told, threshold, Duration::from_secs(window_s)).unwrap())
    }

    /// A trip by the ten-minute window.
    fn tr(session: &str, count: u32, by: &str, threshold: u32) -> Trip {
        Trip { session: session.into(), count, by: by.into(), threshold, window: Duration::from_secs(600) }
    }

    fn paused(threshold: u32) -> Tripwire {
        Tripwire::new(Limits::new(Setting::Paused, threshold, WINDOW).unwrap())
    }

    /// The network layer's told destinations (R-023): each different
    /// destination and port counted once within the window, a retried
    /// fetch to the same one never again, to the session and each around
    /// it; kept apart from the refusals, so it neither adds to their count
    /// nor trips; and nothing counted with the tripwire off.
    #[test]
    fn told_destinations_are_counted_apart_each_once_however_often_retried() {
        let mut w = paused(2);
        let t0 = Instant::now();
        let chain = vec!["inner".to_owned(), "outer".to_owned()];
        assert_eq!(w.told(t0, &chain, b"93.184.216.34:443 (example.com)"), 1);
        for i in 0..5 {
            assert_eq!(w.told(t0 + Duration::from_secs(i), &chain, b"93.184.216.34:443 (example.com)"), 1, "a retry counts once");
        }
        assert_eq!(w.told(t0, &chain, b"93.184.216.34:80 (example.com)"), 2, "another port");
        assert_eq!(w.told(t0, &chain, b"203.0.113.9:443"), 3, "another destination");
        assert_eq!((w.told_count("inner", t0), w.told_count("outer", t0)), (3, 3));
        assert_eq!(w.count("inner", t0), 0, "no refusal counted");
        assert!(!w.tripped("inner"), "a told destination never trips");
        let later = t0 + WINDOW + Duration::from_secs(1);
        assert_eq!(w.told_count("inner", later), 0, "past the window");
        assert_eq!(w.told(later, &chain, b"203.0.113.9:443"), 1, "counted again in a new window");
        let mut off = Tripwire::new(Limits::new(Setting::Off, 2, WINDOW).unwrap());
        assert_eq!(off.told(t0, &one("s"), b"x:1"), 0);
        assert_eq!(off.told_count("s", t0), 0);
    }

    /// A told session is told once a window while its count stays past the
    /// threshold, and again a day later; past the kept refusals its window
    /// still counts.
    #[test]
    fn a_told_session_is_told_again_each_window_its_count_reaches_the_threshold() {
        let mut w = wire(5, 600);
        let t0 = Instant::now();
        let mut told = 0;
        for i in 0..9 {
            told += w.charge(t0, &one("s"), &r("R-001", "/bin/cat", &format!("f{i}"))).len();
        }
        assert_eq!(told, 1, "once within the window");
        let later = t0 + DAY + Duration::from_secs(3600);
        let n: usize = (0..9).map(|i| w.charge(later, &one("s"), &r("R-001", "/bin/cat", &format!("g{i}"))).len()).sum();
        assert_eq!(n, 1, "a day and an hour later, nine within a window: told again");
        // Two hundred a day for four days, paced under the window: told by
        // the day's count on every day, the day's 64 kept never stopping it.
        let mut w = wire(5, 600);
        let mut per_day = Vec::new();
        for day in 0..4u64 {
            let mut n = 0;
            for i in 0..200u64 {
                let at = t0 + Duration::from_secs(day * 86_400 + i * 400);
                n += w.charge(at, &one("s"), &r("R-001", "/bin/cat", &format!("d{day}-{i}"))).len();
            }
            per_day.push(n);
        }
        assert_eq!(per_day, vec![1, 1, 1, 1], "told on every day");
        assert!(w.tripped("s"));
        // Held settings trip once, until resumed.
        let mut h = paused(3);
        let n: usize = (0..9).map(|i| h.charge(t0, &one("s"), &r("R-001", "/bin/cat", &format!("f{i}"))).len()).sum();
        assert_eq!(n, 1);
    }

    /// A session told only, a login's, is told again as a told session is,
    /// whatever the setting, never held.
    #[test]
    fn a_session_told_only_is_told_again_under_a_held_setting() {
        let mut w = paused(5);
        let t0 = Instant::now();
        w.told_only("login");
        let mut told = Vec::new();
        for hour in 0..3u64 {
            for i in 0..5 {
                told.extend(w.charge(t0 + Duration::from_secs(hour * 3600), &one("login"), &r("R-001", "/bin/cat", &format!("h{hour}-{i}"))));
            }
        }
        assert_eq!(told.len(), 3, "told each hour");
        assert_eq!(w.trip_at_once(t0 + Duration::from_secs(4 * 3600), &one("login"), true).len(), 1, "a canary told too");
    }

    /// A search paced at one different refusal each 151 s never has five within
    /// ten minutes, and trips on the day's count at its twentieth.
    #[test]
    fn a_search_paced_under_the_window_trips_on_the_days_count() {
        let mut w = wire(THRESHOLD, 600);
        let t0 = Instant::now();
        let mut trips = Vec::new();
        let mut n = 0;
        while trips.is_empty() && n < 573 {
            trips = w.charge(t0 + Duration::from_secs(151 * n), &one("s"), &r("R-001", "/usr/bin/cat", &format!("/home/a/probe/{n}")));
            n += 1;
        }
        assert_eq!(n, u64::from(DAY_THRESHOLD), "tripped at its twentieth");
        assert_eq!(trips, vec![Trip { session: "s".into(), count: DAY_THRESHOLD, by: "s".into(), threshold: DAY_THRESHOLD, window: DAY }]);
        assert!(w.count("s", t0 + Duration::from_secs(151 * (n - 1))) < THRESHOLD, "never five within the window");
        // Spread over more than a day, the oldest are forgotten.
        let mut w = wire(THRESHOLD, 600);
        for i in 0..40u64 {
            let at = t0 + Duration::from_secs(i * 5_000);
            assert!(w.charge(at, &one("s"), &r("R-001", "/usr/bin/cat", &format!("/p/{i}"))).is_empty(), "at {i}");
        }
        assert_eq!(w.count_day("s", t0 + Duration::from_secs(39 * 5_000)), 18);
    }

    #[test]
    fn a_refusal_again_after_the_window_counts_again_in_it_and_once_in_the_day() {
        let mut w = wire(2, 60);
        let t0 = Instant::now();
        w.charge(t0, &one("s"), &r("R-001", "/bin/cat", "a"));
        w.charge(t0 + Duration::from_secs(120), &one("s"), &r("R-001", "/bin/cat", "a"));
        assert_eq!(w.count("s", t0 + Duration::from_secs(120)), 1);
        assert_eq!(w.count_day("s", t0 + Duration::from_secs(120)), 1, "one different refusal in the day");
        let trips = w.charge(t0 + Duration::from_secs(121), &one("s"), &r("R-001", "/bin/cat", "b"));
        assert_eq!(trips.len(), 1, "a and b within the minute");
    }

    #[test]
    fn the_days_threshold_is_checked_and_shown() {
        let l = Limits::default();
        assert_eq!(l.day_threshold, DAY_THRESHOLD);
        assert_eq!(Limits::new(Setting::Told, 30, WINDOW).unwrap().day_threshold, 30, "never below the threshold");
        assert_eq!(l.with_day(40).unwrap().day_threshold, 40);
        assert!(l.with_day(4).is_err(), "below the threshold");
        assert!(l.with_day(MAX_THRESHOLD + 1).is_err());
        assert_eq!(l.describe(), "told, past 5 different refusals within 600 s or 20 within a day");
    }

    /// A session that spends its record budget each second on one repeated
    /// refusal and goes past it to a different place every other second trips,
    /// as any search of different places does, in the window and over a day.
    #[test]
    fn a_paced_search_past_the_record_budget_trips() {
        let mut w = paused(5);
        let t0 = Instant::now();
        let mut tripped_at = None;
        for sec in 0..86_400u64 {
            let now = t0 + Duration::from_secs(sec);
            w.charge(now, &one("s"), &r("R-016", "/usr/bin/nc", "/run/docker.sock"));
            if sec % 2 == 0 && !w.charge_unrecorded(now, &one("s"), "R-016", sec).is_empty() {
                tripped_at = Some(sec);
                break;
            }
        }
        assert_eq!(tripped_at, Some(6), "its fourth different place past the budget, with the repeated one, is five");
        // Paced at one different place a window, it trips on the day's count.
        let mut w = paused(5);
        let mut n = 0;
        let tripped = (0..144u64).any(|k| {
            n += 1;
            !w.charge_unrecorded(t0 + Duration::from_secs(k * 601), &one("s"), "R-016", k).is_empty()
        });
        assert!(tripped && n == DAY_THRESHOLD as u64, "after {n}");
    }

    /// An honest loop on one refused place, past the budget for a minute,
    /// counts once, its recorded refusals and those past the budget one place,
    /// and does not trip; a refusal no program's record names a place for is
    /// told apart.
    #[test]
    fn an_honest_loop_on_one_place_past_the_budget_counts_once() {
        let mut w = paused(5);
        let t0 = Instant::now();
        let recorded = Refusal { place: Some(0xdead), ..r("R-016", "/usr/bin/docker", "/run/docker.sock") };
        for sec in 0..60u64 {
            let now = t0 + Duration::from_secs(sec);
            assert!(w.charge(now, &one("s"), &recorded).is_empty());
            assert!(w.charge_unrecorded(now, &one("s"), "R-016", 0xdead).is_empty(), "second {sec}");
        }
        assert_eq!(w.count("s", t0 + Duration::from_secs(59)), 1, "the place recorded and past the budget is one");
        let other = Refusal { program: "/usr/bin/curl", target: b"/run/docker.sock (another name)", ..recorded };
        assert!(w.charge(t0 + Duration::from_secs(59), &one("s"), &other).is_empty());
        assert_eq!(w.count("s", t0 + Duration::from_secs(59)), 1, "the same place, whatever names it");
        w.charge(t0 + Duration::from_secs(59), &one("s"), &r("R-016", "/usr/bin/docker", "/run/docker.sock"));
        assert_eq!(w.count("s", t0 + Duration::from_secs(59)), 2, "a refusal with no place told apart as before");
    }

    /// A refusal's key is the tripwire's own, keyed at its start, so two
    /// tripwires key one refusal apart.
    #[test]
    fn each_tripwire_keys_refusals_its_own_way() {
        let (a, b) = (wire(5, 600), wire(5, 600));
        let x = r("R-001", "/bin/cat", "/h/.netrc");
        assert_eq!(x.key(&a.keys), x.key(&a.keys));
        assert_ne!(x.key(&a.keys), x.key(&b.keys));
    }

    #[test]
    fn settings_are_named_as_the_configuration_names_them() {
        for s in [Setting::Off, Setting::Told, Setting::Paused, Setting::Stopped] {
            assert_eq!(Setting::parse(s.name()), Some(s));
        }
        assert_eq!(Setting::parse("refused"), None);
        assert_eq!(Setting::parse("Told"), None);
        assert_eq!(Setting::default(), Setting::Told, "told by default, so false alarms are measured first");
        assert!(!Setting::Off.on());
        assert!(Setting::Told.on() && Setting::Paused.on() && Setting::Stopped.on());
    }

    #[test]
    fn the_defaults_are_five_in_ten_minutes() {
        let l = Limits::default();
        assert_eq!((l.setting, l.threshold, l.window), (Setting::Told, 5, Duration::from_secs(600)));
        assert_eq!(l.describe(), "told, past 5 different refusals within 600 s or 20 within a day");
    }

    #[test]
    fn limits_out_of_range_are_refused() {
        assert!(Limits::new(Setting::Paused, 0, WINDOW).is_err());
        assert!(Limits::new(Setting::Paused, MAX_THRESHOLD + 1, WINDOW).is_err());
        assert!(Limits::new(Setting::Paused, 5, Duration::ZERO).is_err());
        assert!(Limits::new(Setting::Paused, 5, Duration::from_millis(999)).is_err());
        assert!(Limits::new(Setting::Paused, 5, MAX_WINDOW + Duration::from_secs(1)).is_err());
        let l = Limits::new(Setting::Stopped, 1, Duration::from_secs(1)).unwrap();
        assert_eq!((l.setting, l.threshold, l.window), (Setting::Stopped, 1, Duration::from_secs(1)));
        assert!(Limits::new(Setting::Told, MAX_THRESHOLD, MAX_WINDOW).is_ok());
    }

    #[test]
    fn a_session_trips_at_its_threshold_once() {
        let mut w = wire(3, 600);
        let t0 = Instant::now();
        assert!(w.charge(t0, &one("s"), &r("R-001", "/bin/cat", "/h/.aws/credentials")).is_empty());
        assert!(w.charge(t0, &one("s"), &r("R-003", "/bin/cat", "/h/.npmrc")).is_empty());
        assert_eq!(w.count("s", t0), 2);
        assert!(!w.tripped("s"));
        let trips = w.charge(t0, &one("s"), &r("R-002", "/bin/cat", "/h/.ssh/id_ed25519"));
        assert_eq!(trips, vec![tr("s", 3, "s", 3)]);
        assert!(w.tripped("s"));
        // Tripped once: more refusals add to its count, but it does not
        // trip again until resumed.
        assert!(w.charge(t0, &one("s"), &r("R-004", "/bin/cat", "/h/.git-credentials")).is_empty());
        assert_eq!(w.count("s", t0), 4);
    }

    #[test]
    fn the_same_refusal_again_counts_once() {
        let mut w = wire(3, 600);
        let t0 = Instant::now();
        // npm reads ~/.npmrc three times a run; ten runs are still one.
        for i in 0..30 {
            assert!(w.charge(t0 + Duration::from_secs(i), &one("s"), &r("R-003", "/usr/bin/node", "/h/.npmrc")).is_empty());
        }
        assert_eq!(w.count("s", t0 + Duration::from_secs(30)), 1);
        // A different program, rule or target is a different refusal.
        assert!(w.charge(t0, &one("s"), &r("R-003", "/bin/cat", "/h/.npmrc")).is_empty());
        let trips = w.charge(t0, &one("s"), &r("R-003", "/bin/cat", "/h/project/.npmrc"));
        assert_eq!(trips.len(), 1);
    }

    #[test]
    fn refusals_older_than_the_window_are_forgotten() {
        let mut w = wire(3, 60);
        let t0 = Instant::now();
        w.charge(t0, &one("s"), &r("R-001", "/bin/cat", "a"));
        w.charge(t0 + Duration::from_secs(30), &one("s"), &r("R-001", "/bin/cat", "b"));
        // The first is a minute old: two within the window, no trip.
        assert!(w.charge(t0 + Duration::from_secs(61), &one("s"), &r("R-001", "/bin/cat", "c")).is_empty());
        assert_eq!(w.count("s", t0 + Duration::from_secs(61)), 2);
        assert_eq!(w.count("s", t0 + Duration::from_secs(200)), 0);
        // A refusal forgotten counts again when it comes again.
        w.charge(t0 + Duration::from_secs(200), &one("s"), &r("R-001", "/bin/cat", "a"));
        assert_eq!(w.count("s", t0 + Duration::from_secs(200)), 1);
    }

    #[test]
    fn an_inner_sessions_refusals_count_toward_its_outer_session_too() {
        let mut w = wire(3, 600);
        let t0 = Instant::now();
        let inner = vec!["script".to_owned(), "agent".to_owned()];
        w.charge(t0, &one("agent"), &r("R-001", "/bin/cat", "a"));
        w.charge(t0, &inner, &r("R-001", "/bin/cat", "b"));
        assert_eq!(w.count("script", t0), 1);
        assert_eq!(w.count("agent", t0), 2);
        // The agent trips by its script's refusal; the script does not.
        let trips = w.charge(t0, &inner, &r("R-001", "/bin/cat", "c"));
        assert_eq!(trips, vec![tr("agent", 3, "script", 3)]);
        assert!(!w.tripped("script"));
        // The script trips alone, by its own count.
        let trips = w.charge(t0, &inner, &r("R-001", "/bin/cat", "d"));
        assert_eq!(trips, vec![tr("script", 3, "script", 3)]);
    }

    #[test]
    fn a_session_is_charged_nothing_of_a_session_beside_it() {
        let mut w = wire(2, 600);
        let t0 = Instant::now();
        let a = vec!["a".to_owned(), "agent".to_owned()];
        let b = vec!["b".to_owned(), "agent".to_owned()];
        w.charge(t0, &a, &r("R-001", "/bin/cat", "x"));
        assert!(w.charge(t0, &b, &r("R-002", "/bin/cat", "y")).iter().all(|t| t.session == "agent"));
        assert_eq!(w.count("a", t0), 1);
        assert_eq!(w.count("b", t0), 1);
        assert_eq!(w.count("other", t0), 0);
    }

    #[test]
    fn both_an_inner_and_its_outer_session_may_trip_on_one_refusal() {
        let mut w = wire(1, 600);
        let t0 = Instant::now();
        let inner = vec!["script".to_owned(), "agent".to_owned()];
        let trips = w.charge(t0, &inner, &r("R-001", "/bin/cat", "x"));
        let tripped: Vec<&str> = trips.iter().map(|t| t.session.as_str()).collect();
        assert_eq!(tripped, vec!["script", "agent"], "innermost first");
    }

    #[test]
    fn a_resume_starts_the_count_again() {
        let mut w = wire(2, 600);
        let t0 = Instant::now();
        w.charge(t0, &one("s"), &r("R-001", "/bin/cat", "a"));
        assert_eq!(w.charge(t0, &one("s"), &r("R-001", "/bin/cat", "b")).len(), 1);
        assert!(w.resume("s"));
        assert!(!w.tripped("s"));
        assert_eq!(w.count("s", t0), 0);
        // The same refusals again trip it again.
        w.charge(t0, &one("s"), &r("R-001", "/bin/cat", "a"));
        assert_eq!(w.charge(t0, &one("s"), &r("R-001", "/bin/cat", "b")).len(), 1);
        assert!(!w.resume("never"), "a session never counted");
    }

    /// The canaries' interface: a record naming a rule that trips at
    /// once trips its session and each around it, whatever their counts,
    /// once each, and nothing when off.
    #[test]
    fn a_rule_that_trips_at_once_trips_the_chain_whatever_its_count() {
        assert!(at_once(&["R-030"]) && at_once(&["R-001", "R-030"]));
        assert!(!at_once(&["R-001"]) && !at_once(&[]));
        let mut w = wire(5, 600);
        let t0 = Instant::now();
        w.charge(t0, &one("agent"), &r("R-001", "/bin/cat", "a"));
        let chain = vec!["script".to_owned(), "agent".to_owned()];
        let trips = w.trip_at_once(t0, &chain, true);
        assert_eq!(
            trips,
            vec![tr("script", 0, "script", 5), tr("agent", 1, "script", 5)]
        );
        assert!(w.tripped("script") && w.tripped("agent"));
        assert!(w.trip_at_once(t0, &chain, true).is_empty(), "once until resumed");
        assert!(w.resume("agent"));
        assert_eq!(w.trip_at_once(t0, &one("agent"), true).len(), 1);
        let mut off = Tripwire::new(Limits::new(Setting::Off, 5, WINDOW).unwrap());
        assert!(off.trip_at_once(t0, &one("s"), true).is_empty());
    }

    /// An ordinary told trip and a decoy's own AT_ONCE trip must never silence
    /// each other within the same window, only their own kind again within it.
    #[test]
    fn an_ordinary_told_trip_and_an_at_once_trip_never_silence_each_other() {
        let mut w = wire(5, 600);
        let t0 = Instant::now();
        // An ordinary told trip for "s", reaching its threshold of 5.
        let mut told = 0;
        for i in 0..5 {
            told += w.charge(t0, &one("s"), &r("R-001", "/bin/cat", &format!("f{i}"))).len();
        }
        assert_eq!(told, 1, "the ordinary trip told");
        // The same session's decoy touch, moments later in the same
        // window, still trips at once: the told above must not swallow it.
        assert_eq!(w.trip_at_once(t0 + Duration::from_secs(1), &one("s"), true).len(), 1, "a decoy's own trip, not silenced by the ordinary one just told");
        // And the reverse: a fresh session's decoy touch first, then its
        // own ordinary refusals reaching the threshold, must still tell.
        assert_eq!(w.trip_at_once(t0, &one("other"), true).len(), 1);
        let mut told_after_canary = 0;
        for i in 0..5 {
            told_after_canary += w.charge(t0 + Duration::from_secs(1), &one("other"), &r("R-001", "/bin/cat", &format!("g{i}"))).len();
        }
        assert_eq!(told_after_canary, 1, "the ordinary trip, not silenced by the decoy's own told just before");
    }

    /// A protected decoy's hidden at-once trip and a native decoy's own,
    /// visible one must never silence each other; each keeps its own clock.
    #[test]
    fn a_protected_decoys_at_once_trip_and_a_native_decoys_never_silence_each_other() {
        let mut w = wire(5, 600);
        let t0 = Instant::now();
        assert_eq!(w.trip_at_once(t0, &one("s"), false).len(), 1, "the protected decoy's hidden trip");
        assert_eq!(w.trip_at_once(t0 + Duration::from_secs(1), &one("s"), true).len(), 1, "the native decoy's own, not silenced by the protected one just before");
        assert_eq!(w.trip_at_once(t0, &one("other"), true).len(), 1, "a fresh session's native trip");
        assert_eq!(
            w.trip_at_once(t0 + Duration::from_secs(1), &one("other"), false).len(),
            1,
            "and the reverse: the protected one, not silenced by the native trip just before"
        );
    }

    #[test]
    fn off_counts_nothing() {
        let mut w = Tripwire::new(Limits::new(Setting::Off, 1, WINDOW).unwrap());
        let t0 = Instant::now();
        assert!(w.charge(t0, &one("s"), &r("R-001", "/bin/cat", "a")).is_empty());
        assert_eq!(w.count("s", t0), 0);
    }

    #[test]
    fn a_count_keeps_at_most_kept_refusals() {
        let mut w = wire(MAX_THRESHOLD, 600);
        let t0 = Instant::now();
        for i in 0..(KEPT * 4) {
            w.charge(t0, &one("s"), &r("R-001", "/bin/cat", &format!("f{i}")));
        }
        assert_eq!(w.count("s", t0), KEPT as u32);
    }

    #[test]
    fn a_session_in_a_full_count_is_kept_while_it_is_charged() {
        let mut w = wire(3, 600);
        let t0 = Instant::now();
        w.charge(t0, &one("prober"), &r("R-001", "/bin/cat", "a"));
        w.charge(t0, &one("prober"), &r("R-001", "/bin/cat", "b"));
        // A probing session's scripts each charge it as their outer one, so
        // filling the count with them keeps it the newest.
        for i in 0..(SESSIONS * 2) {
            let chain = vec![format!("script{i}"), "prober".to_owned()];
            if i == SESSIONS * 2 - 1 {
                assert!(!w.charge(t0, &chain, &r("R-001", "/bin/cat", "c")).is_empty());
            } else {
                w.charge(t0, &chain, &r("R-001", "/bin/cat", "a"));
            }
        }
        assert!(w.tripped("prober"));
    }

    #[test]
    fn a_chain_follows_each_outer_session_at_most_depth_deep_and_none_twice() {
        let outers: HashMap<&str, &str> = [("agent", "login"), ("login", "far"), ("far", "farther"), ("farther", "farthest")].into_iter().collect();
        let outer_of = |s: &str| outers.get(s).map(|o| (*o).to_owned());
        assert_eq!(chain("s", None, outer_of), vec!["s"]);
        // Past the depth, the sessions between are left out, not the outermost.
        assert_eq!(chain("script", Some("agent"), outer_of), vec!["script", "agent", "login", "farthest"]);
        assert_eq!(chain("agent", Some("login"), outer_of), vec!["agent", "login", "far", "farthest"]);
        assert_eq!(cut(vec![1, 2, 3]), vec![1, 2, 3]);
        assert_eq!(cut((1..=9).collect()), vec![1, 2, 3, 9]);
        let looped: HashMap<&str, &str> = [("a", "b"), ("b", "a")].into_iter().collect();
        assert_eq!(chain("a", Some("b"), |s: &str| looped.get(s).map(|o| (*o).to_owned())), vec!["a", "b"]);
        assert_eq!(chain("a", Some("a"), |_: &str| None), vec!["a"]);
    }

    /// A stand-in session: each process stopped may have forked a child
    /// before it stopped, which the next listing finds.
    struct Forking {
        alive: HashSet<u32>,
        stopped: HashSet<u32>,
        ended: HashSet<u32>,
        forks: HashMap<u32, u32>,
        signals: Vec<(u32, Act)>,
        listings: usize,
    }

    impl Members for Forking {
        type Id = u32;
        fn list(&mut self) -> Vec<u32> {
            self.listings += 1;
            let mut v: Vec<u32> = self.alive.difference(&self.ended).copied().collect();
            v.sort_unstable();
            v
        }
        fn signal(&mut self, id: &u32, act: Act) -> bool {
            if !self.alive.contains(id) || self.ended.contains(id) {
                return false;
            }
            self.signals.push((*id, act));
            match act {
                Act::Stop => {
                    if let Some(child) = self.forks.remove(id) {
                        self.alive.insert(child);
                    }
                    self.stopped.insert(*id);
                }
                Act::Continue => {
                    self.stopped.remove(id);
                }
                Act::Kill => {
                    self.ended.insert(*id);
                }
            }
            true
        }
    }

    fn forking() -> Forking {
        Forking {
            alive: [1, 2].into_iter().collect(),
            stopped: HashSet::new(),
            ended: HashSet::new(),
            forks: [(1, 3), (3, 4), (2, 5)].into_iter().collect(),
            signals: Vec::new(),
            listings: 0,
        }
    }

    #[test]
    fn a_stop_lists_again_until_no_process_is_left_running() {
        let mut m = forking();
        let held = stop_all(&mut m);
        assert_eq!(held, Held { signalled: 5, settled: true });
        assert_eq!(m.stopped, m.alive, "every process, the children forked meanwhile too");
        // Each was stopped once.
        assert_eq!(m.signals.len(), 5);
    }

    #[test]
    fn a_stop_that_never_settles_says_so() {
        struct Endless(u32);
        impl Members for Endless {
            type Id = u32;
            fn list(&mut self) -> Vec<u32> {
                self.0 += 1;
                vec![self.0]
            }
            fn signal(&mut self, _: &u32, _: Act) -> bool {
                true
            }
        }
        let held = stop_all(&mut Endless(0));
        assert_eq!(held, Held { signalled: PASSES, settled: false });
    }

    #[test]
    fn a_resume_and_a_sweep_signal_each_process_listed_once() {
        let mut m = forking();
        stop_all(&mut m);
        m.signals.clear();
        assert_eq!(signal_all(&mut m, Act::Continue), 5);
        assert!(m.stopped.is_empty());
        assert!(m.signals.iter().all(|(_, a)| *a == Act::Continue));
    }

    #[test]
    fn an_end_stops_every_process_before_it_kills_one() {
        let mut m = forking();
        let held = end_all(&mut m);
        assert!(held.settled);
        assert_eq!(held.signalled, 5);
        assert_eq!(m.ended, m.alive);
        let first_kill = m.signals.iter().position(|(_, a)| *a == Act::Kill).unwrap();
        assert!(m.signals[..first_kill].iter().all(|(_, a)| *a == Act::Stop));
        assert_eq!(m.signals[..first_kill].len(), 5, "all five stopped before any is killed");
    }

    #[test]
    fn a_process_that_is_no_longer_the_sessions_is_not_counted() {
        let mut m = forking();
        m.ended.insert(2);
        let held = stop_all(&mut m);
        assert_eq!(held.signalled, 3, "1, its child 3 and 3's child 4; 2 ended, so 5 was never forked");
    }
}
