//! The pause the analyser may ask for: what both daemons check before
//! they stop a session at its request, and what they keep to check it.
//!
//! The analyser only asks. Every check below fails closed: a doubt is no
//! pause, said in plain words and counted, never a pause and never an error
//! to the developer. The setting is `off` unless the owner writes otherwise,
//! the detectors that may pause a session are the owner's own list, and no
//! word of a model reaches any of it: a request names a detector by its
//! reason id and cites the records its alert showed.
//!
//! The checks run in this order, the cheap and the caller's first:
//! 1. the caller is root, outside every session ([`Refusal::NotRoot`]);
//! 2. the setting is not `off` ([`Refusal::Off`]);
//! 3. the detector is on the owner's list ([`Refusal::Detector`]);
//! 4. the run is this daemon's own ([`Refusal::Run`]);
//! 5. the session is one lineage knows now and may pause: not a login, not
//!    the self-test's probe, not the developer's own chain ([`Refusal::Session`]);
//! 6. the findings log holds an alert with this id, session, detector and run,
//!    in the state `hold`, of the kind lineage holds ([`Refusal::NoAlert`]);
//! 7. at least one cited record is one this daemon wrote for that session
//!    ([`Refusal::NoRecord`]);
//! 8. the session is not held already ([`Refusal::Held`]), and the budget has
//!    room: at most `per_day` pauses in a day and [`PER_HOUR`] in an hour.
//!
//! With the setting `told`, or in observe mode, a request that passes 1 to 7
//! is answered as one that would have paused, and nothing is stopped.

use std::collections::VecDeque;
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use model::AgentKind;
use serde::Deserialize;

use crate::alert::{self, HoldAsk};

/// The most sessions held at the analyser's request in a day by default.
pub const PER_DAY: u32 = 3;
/// The most a setting may allow in a day.
pub const PER_DAY_MAX: u32 = 24;
/// The most held in any hour, whatever the day's number.
pub const PER_HOUR: usize = 2;
/// How many of the records `guardd` wrote are remembered as written, by
/// place in its run: the slots are a ring, so the newest of any set of
/// [`SEEN_SLOTS`] consecutive records are all there is.
pub const SEEN_SLOTS: usize = 65_536;
/// The most of the findings log read for a request, from its end: more than
/// the log is ever, since it rotates at 2 MiB.
pub const FINDINGS_BYTES: u64 = 4 << 20;
/// The longest line of it taken for an alert's.
pub const FINDINGS_LINE: usize = 16 << 10;

const DAY_MS: u64 = 86_400_000;
const HOUR_MS: u64 = 3_600_000;

/// What a daemon does with a request to pause a session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Action {
    /// Nothing: every request is refused. The default.
    #[default]
    Off,
    /// The request is checked and answered as one that would pause, a line
    /// said, and nothing is stopped.
    Told,
    /// The session is paused, as the probing tripwire pauses one.
    Paused,
}

impl Action {
    pub fn parse(s: &str) -> Option<Action> {
        match s {
            "off" => Some(Action::Off),
            "told" => Some(Action::Told),
            "paused" => Some(Action::Paused),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Action::Off => "off",
            Action::Told => "told",
            Action::Paused => "paused",
        }
    }
}

/// The owner's setting: what is done, for which detectors, and how many a day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setting {
    pub action: Action,
    pub detectors: Vec<String>,
    pub per_day: u32,
}

impl Default for Setting {
    fn default() -> Setting {
        Setting { action: Action::Off, detectors: Vec::new(), per_day: PER_DAY }
    }
}

impl Setting {
    /// A setting as an installer or a configuration gives one: every
    /// detector a reason id Guard has and named once; at least one where
    /// something is done and none where nothing is; and 1 to
    /// [`PER_DAY_MAX`] pauses a day.
    pub fn new(action: Action, detectors: Vec<String>, per_day: u32) -> Result<Setting, String> {
        if per_day == 0 || per_day > PER_DAY_MAX {
            return Err(format!("analyser.per_day is 1 to {PER_DAY_MAX}, not {per_day}"));
        }
        for (i, d) in detectors.iter().enumerate() {
            if !alert::is_detector(d) {
                return Err(format!("{d:?} is not a detector Guard has; they are {}", alert::DETECTORS.join(", ")));
            }
            if detectors[..i].contains(d) {
                return Err(format!("the detector {d} is listed twice"));
            }
        }
        match (action, detectors.is_empty()) {
            (Action::Off, false) => Err("analyser.detectors lists the detectors that may have a session paused; with the action off none is".into()),
            (Action::Told | Action::Paused, true) => Err(format!("with the analyser's action {}, name at least one detector that may have a session paused", action.name())),
            _ => Ok(Setting { action, detectors, per_day }),
        }
    }

    /// Whether `detector` is on the list.
    pub fn lists(&self, detector: &str) -> bool {
        self.detectors.iter().any(|d| d == detector)
    }
}

/// Why a request was not acted on, as a plain sentence for its reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    NotRoot,
    Off,
    Detector,
    Run,
    Session,
    NoAlert,
    NoRecord,
    /// The session is paused already, until it is resumed.
    Held,
}

impl Refusal {
    pub fn words(self) -> &'static str {
        match self {
            Refusal::NotRoot => "analyser is answered only to root, outside every session",
            Refusal::Off => "Guard is not set to pause a session at the analyser's request",
            Refusal::Detector => "that detector is not one Guard is set to pause a session for",
            Refusal::Run => "that request is of another run of Guard",
            Refusal::Session => "that is not a session Guard may pause: none is known by that name, or it is a login or Guard's own probe",
            Refusal::NoAlert => "the findings log has no such alert for that session",
            Refusal::NoRecord => "no record the alert cites is one Guard wrote for that session",
            Refusal::Held => "that session is paused already",
        }
    }
}

/// What the findings log says of an alert: the facts a pause is made from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Explained {
    pub kind: AgentKind,
    pub uid: u32,
    pub reason: String,
    pub count: u64,
    pub threshold: u64,
}

#[derive(Deserialize)]
struct Line {
    #[serde(default)]
    schema: u32,
    #[serde(default)]
    id: u64,
    #[serde(default)]
    run: String,
    #[serde(default)]
    session: String,
    #[serde(default)]
    detector: String,
    #[serde(default)]
    state: String,
    kind: Option<AgentKind>,
    #[serde(default)]
    uid: u32,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    facts: Facts,
}

#[derive(Default, Deserialize)]
struct Facts {
    #[serde(default)]
    count: u64,
    #[serde(default)]
    threshold: u64,
}

/// What `text`, as much of the findings log as is read, says of the alert
/// `ask` names: the one line of schema 2 whose id, run, session and
/// detector are the request's and whose state is `hold`. None for no such
/// line, for two lines with that id, and for a line that does not read: a
/// doubt is no alert. Lines past [`FINDINGS_LINE`] bytes are passed over.
pub fn explained_in(text: &[u8], ask: &HoldAsk) -> Option<Explained> {
    let needle = format!("\"id\":{}", ask.alert_id);
    let mut found: Option<Explained> = None;
    for raw in text.split(|b| *b == b'\n') {
        if raw.len() > FINDINGS_LINE || !contains(raw, needle.as_bytes()) {
            continue;
        }
        let Ok(line) = serde_json::from_slice::<Line>(raw) else { continue };
        if line.schema != 2 || line.id != ask.alert_id {
            continue;
        }
        if found.is_some() {
            return None;
        }
        let whole = line.run == ask.run && line.session == ask.session && line.detector == ask.detector && line.state == "hold";
        let kind = line.kind.filter(|_| whole)?;
        found = Some(Explained { kind, uid: line.uid, reason: line.reason, count: line.facts.count, threshold: line.facts.threshold });
    }
    found
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// [`explained_in`] the findings log at `path`, opened as only root's own
/// file is (`trust::open_trusted`), and read from its end, at most
/// [`FINDINGS_BYTES`] of it.
pub fn explained(path: &Path, ask: &HoldAsk) -> Option<Explained> {
    let mut f = crate::trust::open_trusted(path).ok()?;
    let len = f.metadata().ok()?.len();
    let start = len.saturating_sub(FINDINGS_BYTES);
    f.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::new();
    f.take(FINDINGS_BYTES).read_to_end(&mut buf).ok()?;
    // Past the first newline when the read began mid-line.
    let whole = if start > 0 { buf.iter().position(|b| *b == b'\n').map_or(&[][..], |at| &buf[at + 1..]) } else { &buf[..] };
    explained_in(whole, ask)
}

/// The records `guardd` wrote for a session, by their place in its run, as
/// a ring of [`SEEN_SLOTS`]: a record's slot holds its number and a keyed
/// hash of its session, so a request that cites a number is checked to cite
/// a record of the session it names, in about a megabyte however long the
/// run.
pub struct Seen {
    slots: Vec<(u64, u64)>,
    key: std::collections::hash_map::RandomState,
}

impl Default for Seen {
    fn default() -> Seen {
        Seen { slots: vec![(u64::MAX, 0); SEEN_SLOTS], key: std::collections::hash_map::RandomState::new() }
    }
}

impl Seen {
    fn hash(&self, session: &str) -> u64 {
        let mut h = self.key.build_hasher();
        h.write(session.as_bytes());
        h.finish()
    }

    /// The record `seq` was written for `session`.
    pub fn note(&mut self, seq: u64, session: &str) {
        let h = self.hash(session);
        self.slots[(seq % SEEN_SLOTS as u64) as usize] = (seq, h);
    }

    /// Whether any of `seqs` is a record written for `session` and still
    /// remembered.
    pub fn cites(&self, session: &str, seqs: &[u64]) -> bool {
        let h = self.hash(session);
        seqs.iter().any(|s| self.slots[(s % SEEN_SLOTS as u64) as usize] == (*s, h))
    }
}

/// How many sessions may be held at the analyser's request: `per_day` in a
/// day and [`PER_HOUR`] in an hour.
#[derive(Debug)]
pub struct Budget {
    per_day: usize,
    taken: VecDeque<u64>,
}

impl Budget {
    pub fn new(per_day: u32) -> Budget {
        Budget { per_day: per_day as usize, taken: VecDeque::new() }
    }

    /// Take one for a pause at `now_ms`, if both allow.
    pub fn spend(&mut self, now_ms: u64) -> bool {
        while self.taken.front().is_some_and(|t| now_ms.saturating_sub(*t) >= DAY_MS) {
            self.taken.pop_front();
        }
        let in_hour = self.taken.iter().filter(|t| now_ms.saturating_sub(**t) < HOUR_MS).count();
        if self.taken.len() >= self.per_day || in_hour >= PER_HOUR {
            return false;
        }
        self.taken.push_back(now_ms);
        true
    }
}

/// What the checks came to, for a request that was not refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Pause the session: every check passed and the budget had room.
    Pause(Explained),
    /// Every check passed and nothing is to be stopped: the setting tells,
    /// or the daemon observes.
    WouldPause(Explained),
    /// Every check passed and the budget is spent.
    Spent(Explained),
}

/// What a daemon knows that the checks need, apart from what they read.
pub struct Request<'a> {
    pub ask: &'a HoldAsk,
    /// Whether the caller is root, outside every session.
    pub caller_root_outside: bool,
    /// This run of the daemon.
    pub run: &'a str,
    /// Whether the daemon observes: it never denies, and a pause is the
    /// nearest thing to a denial.
    pub observe: bool,
    pub now_ms: u64,
}

/// The eight checks, in order, each later one run only when the earlier
/// have passed. `known` gives the kind lineage holds the session as, or none
/// where lineage does not know it or it may not be paused; `explained` reads
/// the findings log; `cited` is whether a cited record is in the daemon's
/// own index; `held` whether the session is held already, which is never
/// held again until it is resumed, and costs no budget. The budget is spent
/// only for a pause.
pub fn decide(
    setting: &Setting,
    budget: &mut Budget,
    r: &Request<'_>,
    known: impl FnOnce() -> Option<AgentKind>,
    explained: impl FnOnce() -> Option<Explained>,
    cited: impl FnOnce() -> bool,
    held: impl FnOnce() -> bool,
) -> Result<Outcome, Refusal> {
    if !r.caller_root_outside {
        return Err(Refusal::NotRoot);
    }
    if setting.action == Action::Off {
        return Err(Refusal::Off);
    }
    if !setting.lists(&r.ask.detector) {
        return Err(Refusal::Detector);
    }
    if r.ask.run != r.run {
        return Err(Refusal::Run);
    }
    let kind = known().ok_or(Refusal::Session)?;
    let found = explained().filter(|e| e.kind == kind).ok_or(Refusal::NoAlert)?;
    if !cited() {
        return Err(Refusal::NoRecord);
    }
    if held() {
        return Err(Refusal::Held);
    }
    if setting.action == Action::Told || r.observe {
        return Ok(Outcome::WouldPause(found));
    }
    if budget.spend(r.now_ms) { Ok(Outcome::Pause(found)) } else { Ok(Outcome::Spent(found)) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert::sample;

    fn setting(action: Action) -> Setting {
        Setting::new(action, vec!["discovery_burst".into(), "staging".into()], 3).unwrap()
    }

    fn found() -> Explained {
        Explained { kind: AgentKind::ClaudeCode, uid: 501, reason: "r".into(), count: 6, threshold: 6 }
    }

    fn ask() -> HoldAsk {
        sample::hold()
    }

    fn req<'a>(ask: &'a HoldAsk) -> Request<'a> {
        Request { ask, caller_root_outside: true, run: "20261118T210000Z", observe: false, now_ms: 1_000_000 }
    }

    /// The checks with everything in order, each closure counted.
    fn run(s: &Setting, b: &mut Budget, r: &Request<'_>) -> (Result<Outcome, Refusal>, [u8; 3]) {
        let calls = std::cell::Cell::new([0u8; 3]);
        let out = decide(
            s,
            b,
            r,
            || {
                calls.set([calls.get()[0] + 1, calls.get()[1], calls.get()[2]]);
                Some(AgentKind::ClaudeCode)
            },
            || {
                calls.set([calls.get()[0], calls.get()[1] + 1, calls.get()[2]]);
                Some(found())
            },
            || {
                calls.set([calls.get()[0], calls.get()[1], calls.get()[2] + 1]);
                true
            },
            || false,
        );
        (out, calls.get())
    }

    #[test]
    fn a_request_that_passes_every_check_pauses_once_and_reads_all_three() {
        let (a, mut b) = (ask(), Budget::new(3));
        let (out, calls) = run(&setting(Action::Paused), &mut b, &req(&a));
        assert_eq!(out, Ok(Outcome::Pause(found())));
        assert_eq!(calls, [1, 1, 1]);
    }

    #[test]
    fn each_check_refuses_and_the_later_ones_are_not_reached() {
        let a = ask();
        let s = setting(Action::Paused);
        // 1: not root outside every session; nothing else is read.
        let mut r = req(&a);
        r.caller_root_outside = false;
        assert_eq!(run(&s, &mut Budget::new(3), &r), (Err(Refusal::NotRoot), [0, 0, 0]));
        // 2: the setting off.
        assert_eq!(run(&Setting::default(), &mut Budget::new(3), &req(&a)), (Err(Refusal::Off), [0, 0, 0]));
        // 3: a detector not on the list, though the analyser may say it is ready.
        let mut other = ask();
        other.detector = "masquerade".into();
        assert_eq!(run(&s, &mut Budget::new(3), &req(&other)), (Err(Refusal::Detector), [0, 0, 0]));
        // 4: another run.
        let mut stale = ask();
        stale.run = "20250101T000000Z".into();
        assert_eq!(run(&s, &mut Budget::new(3), &req(&stale)), (Err(Refusal::Run), [0, 0, 0]));
        // 5: lineage does not know the session, or it may not be paused.
        let out = decide(&s, &mut Budget::new(3), &req(&a), || None, || panic!("read the findings of a session lineage does not know"), || panic!("looked up a record"), || panic!("asked if held"));
        assert_eq!(out, Err(Refusal::Session));
        // 6: no alert; or one of another kind than lineage holds.
        let out = decide(&s, &mut Budget::new(3), &req(&a), || Some(AgentKind::ClaudeCode), || None, || panic!("looked up a record"), || panic!("asked if held"));
        assert_eq!(out, Err(Refusal::NoAlert));
        let out = decide(&s, &mut Budget::new(3), &req(&a), || Some(AgentKind::Codex), || Some(found()), || panic!("looked up a record"), || panic!("asked if held"));
        assert_eq!(out, Err(Refusal::NoAlert), "an alert of another kind than the session is");
        // 7: no cited record is the daemon's.
        let out = decide(&s, &mut Budget::new(3), &req(&a), || Some(AgentKind::ClaudeCode), || Some(found()), || false, || panic!("asked if held"));
        assert_eq!(out, Err(Refusal::NoRecord));
        // 8: held already, whatever the setting, and the budget is not spent.
        let mut b = Budget::new(1);
        let out = decide(&s, &mut b, &req(&a), || Some(AgentKind::ClaudeCode), || Some(found()), || true, || true);
        assert_eq!(out, Err(Refusal::Held));
        assert!(b.spend(1), "a request for a session held costs nothing");
    }

    #[test]
    fn a_setting_that_tells_or_a_daemon_that_observes_stops_nothing_and_spends_nothing() {
        let a = ask();
        let mut b = Budget::new(1);
        let (out, calls) = run(&setting(Action::Told), &mut b, &req(&a));
        assert_eq!((out, calls), (Ok(Outcome::WouldPause(found())), [1, 1, 1]));
        let mut r = req(&a);
        r.observe = true;
        for _ in 0..5 {
            assert_eq!(run(&setting(Action::Paused), &mut b, &r).0, Ok(Outcome::WouldPause(found())), "observe mode");
        }
        assert!(b.spend(1), "the budget was never spent");
        // But a request that fails a check is refused in either.
        let mut stale = ask();
        stale.run = "x".into();
        assert_eq!(run(&setting(Action::Told), &mut Budget::new(3), &req(&stale)).0, Err(Refusal::Run));
    }

    #[test]
    fn the_budget_is_per_day_and_two_an_hour_and_what_is_over_it_is_told_not_paused() {
        let a = ask();
        let s = Setting { per_day: 3, ..setting(Action::Paused) };
        let mut b = Budget::new(3);
        let mut at = |ms| {
            let mut r = req(&a);
            r.now_ms = ms;
            run(&s, &mut b, &r).0
        };
        assert_eq!(at(10), Ok(Outcome::Pause(found())));
        assert_eq!(at(20), Ok(Outcome::Pause(found())));
        assert_eq!(at(30), Ok(Outcome::Spent(found())), "the third within an hour");
        assert_eq!(at(HOUR_MS + 10), Ok(Outcome::Pause(found())), "an hour later the first has left it");
        assert_eq!(at(HOUR_MS + 11), Ok(Outcome::Spent(found())), "the day's three");
        assert_eq!(at(DAY_MS + 10), Ok(Outcome::Pause(found())), "a day on");
    }

    /// The day's number holds on its own, with the hours between pauses
    /// wide enough that the hour's never does.
    #[test]
    fn the_days_number_holds_on_its_own() {
        let mut b = Budget::new(3);
        let hours = |n: u64| n * HOUR_MS + 1;
        assert!(b.spend(hours(0)) && b.spend(hours(2)) && b.spend(hours(4)));
        assert!(!b.spend(hours(6)), "a fourth within the day");
        assert!(b.spend(hours(0) + DAY_MS), "the first has left the day");
    }

    #[test]
    fn a_setting_is_checked_when_it_is_made() {
        let names = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert!(Setting::new(Action::Off, vec![], 3).is_ok());
        assert!(Setting::new(Action::Paused, names(&["staging"]), 1).is_ok());
        assert!(Setting::new(Action::Told, names(&["staging", "masquerade"]), PER_DAY_MAX).is_ok());
        for (action, detectors, per_day, why) in [
            (Action::Off, names(&["staging"]), 3, "a list with the action off"),
            (Action::Paused, vec![], 3, "paused with no detector"),
            (Action::Told, vec![], 3, "told with no detector"),
            (Action::Paused, names(&["model_verdict"]), 3, "an unknown detector"),
            (Action::Paused, names(&["Staging"]), 3, "a detector in capitals"),
            (Action::Paused, names(&["staging", "staging"]), 3, "a detector twice"),
            (Action::Paused, names(&["staging"]), 0, "no pauses a day"),
            (Action::Paused, names(&["staging"]), PER_DAY_MAX + 1, "more than the most"),
        ] {
            assert!(Setting::new(action, detectors, per_day).is_err(), "{why}");
        }
        assert_eq!(Setting::default().action, Action::Off);
        assert_eq!(Action::parse("paused"), Some(Action::Paused));
        for word in ["", "Paused", "stopped", "on", "kill"] {
            assert_eq!(Action::parse(word), None, "{word}");
        }
    }

    fn findings_line(id: u64, state: &str, session: &str) -> String {
        format!(
            r#"{{"schema":2,"id":{id},"ts":"2026-11-18T21:33:20.000000Z","run":"20261118T210000Z","session":"{session}","kind":"claude_code","uid":501,"detector":"discovery_burst","rule":"R-040","state":"{state}","techniques":[],"reason":"why","facts":{{"scope":"window","window_s":60,"count":6,"threshold":6}},"evidence":[]}}"#
        )
    }

    #[test]
    fn the_alert_is_found_only_by_its_id_run_session_detector_and_the_state_hold() {
        let a = ask();
        let id = a.alert_id;
        let other = findings_line(id + 1, "hold", "950.1");
        let good = findings_line(id, "hold", "950.1");
        let text = format!("{other}\n{good}\nnot json\n");
        assert_eq!(explained_in(text.as_bytes(), &a), Some(Explained { kind: AgentKind::ClaudeCode, uid: 501, reason: "why".into(), count: 6, threshold: 6 }));
        for (what, line) in [
            ("told, not hold", findings_line(id, "told", "950.1")),
            ("shadow", findings_line(id, "shadow", "950.1")),
            ("another session", findings_line(id, "hold", "951.1")),
            ("another id", findings_line(id + 1, "hold", "950.1")),
            ("another detector", good.replace("discovery_burst", "staging")),
            ("another run", good.replace("20261118T210000Z", "20261118T210001Z")),
            ("schema 1", good.replace("\"schema\":2", "\"schema\":1")),
            ("no schema", good.replace("\"schema\":2,", "")),
            ("no kind", good.replace("\"kind\":\"claude_code\",", "")),
            ("an unknown kind", good.replace("claude_code", "somebody_else")),
        ] {
            assert_eq!(explained_in(line.as_bytes(), &a), None, "{what}");
        }
        assert_eq!(explained_in(b"", &a), None, "an empty log");
        assert_eq!(explained_in(format!("{good}\n{good}\n").as_bytes(), &a), None, "two lines with the id: a doubt");
        let long = format!("{good} {}", "x".repeat(FINDINGS_LINE));
        assert_eq!(explained_in(long.as_bytes(), &a), None, "a line past the cap is passed over");
        let mut wrong_state_then_good = findings_line(id, "told", "950.1");
        wrong_state_then_good.push('\n');
        wrong_state_then_good.push_str(&good);
        assert_eq!(explained_in(wrong_state_then_good.as_bytes(), &a), None, "two lines with the id, one of them told: a doubt");
    }

    /// Hostile text is read in bounded time: a findings log of the most it
    /// is read from, every line naming the id, a line of a megabyte, a log of
    /// a million short lines, however it is shaped.
    #[test]
    fn a_hostile_findings_log_is_read_within_the_time_bound() {
        let bound = if cfg!(debug_assertions) { std::time::Duration::from_secs(5) } else { std::time::Duration::from_millis(200) };
        let a = ask();
        let line = findings_line(a.alert_id, "told", "950.1");
        let cut = format!("{{\"schema\":2,\"id\":{},\"session\":\"", a.alert_id);
        let many = format!("{cut}\n").repeat(FINDINGS_BYTES as usize / (cut.len() + 1));
        assert!(explained_in(line.as_bytes(), &a).is_none(), "a told line is no hold's");
        let long = format!("{{\"schema\":2,\"id\":{},\"pad\":\"{}\"}}\n", a.alert_id, "x".repeat(1 << 20));
        let short = "{}\n".repeat(1_000_000);
        let nested = format!("{{\"id\":{},\"x\":{}}}\n", a.alert_id, "[".repeat(200_000));
        for (what, text) in [("every line the id", &many), ("a megabyte line", &long), ("a million short lines", &short), ("deep nesting", &nested)] {
            let start = std::time::Instant::now();
            assert_eq!(explained_in(text.as_bytes(), &a), None, "{what}");
            assert!(start.elapsed() < bound, "{what}: {:?} for {} bytes", start.elapsed(), text.len());
        }
    }

    #[test]
    fn the_findings_log_is_read_only_as_root_owns_it_and_from_its_end() {
        let dir = std::env::temp_dir().join(format!("guard-hold-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("findings.jsonl");
        let a = ask();
        // A file this process owns is not root's: refused as a log, whatever it holds.
        std::fs::write(&path, findings_line(a.alert_id, "hold", "950.1") + "\n").unwrap();
        let root = unsafe { libc::geteuid() } == 0;
        if !root {
            assert_eq!(explained(&path, &a), None, "a file that is not root's is no log");
        }
        assert_eq!(explained(&dir.join("absent.jsonl"), &a), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_record_is_cited_only_for_its_own_session_and_the_ring_forgets_the_oldest() {
        let mut seen = Seen::default();
        seen.note(21, "950.1");
        seen.note(22, "950.2");
        assert!(seen.cites("950.1", &[21]));
        assert!(seen.cites("950.1", &[5, 21, 9]), "any one");
        assert!(!seen.cites("950.1", &[22]), "another session's record");
        assert!(!seen.cites("950.1", &[23]), "a record never written");
        assert!(!seen.cites("950.3", &[21, 22]));
        assert!(!seen.cites("950.1", &[]));
        assert!(!seen.cites("950.1", &[0]), "no record 0 was noted");
        seen.note(21 + SEEN_SLOTS as u64, "950.1");
        assert!(!seen.cites("950.1", &[21]), "its slot is the newer record's");
        assert!(seen.cites("950.1", &[21 + SEEN_SLOTS as u64]));
        assert_eq!(seen.slots.len(), SEEN_SLOTS);
    }

    #[test]
    fn the_refusals_say_plain_words_that_name_no_attacker_technique() {
        for r in [Refusal::NotRoot, Refusal::Off, Refusal::Detector, Refusal::Run, Refusal::Session, Refusal::NoAlert, Refusal::NoRecord, Refusal::Held] {
            let w = r.words();
            assert!(w.is_ascii() && !w.contains("  ") && !w.contains('\n') && w.len() < 140, "{w}");
        }
    }
}
