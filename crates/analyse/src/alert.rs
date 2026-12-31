//! Alerts: what the analyser says when a detector finds a session to look
//! like an attack, in Guard's own words.
//!
//! An alert is made from a detector's hit and nothing else, never from a
//! model. Its reason is a template over numbers and fixed phrases; the only
//! text a session can influence is the evidence's `what`, each cut and
//! written visible as every path in a summary is, and kept in a field of
//! its own. An alert is one JSON line of the findings log, schema 2, beside
//! the model's findings, which stay as they were.
//!
//! Each detector is in one state. `off` writes nothing. `shadow` writes the
//! alert, marked, and offers it to no one. `told` writes it and offers it
//! for delivery. `hold` is `told` and says the analyser would have the
//! session paused; the pause is the daemon's, never the analyser's.
//! Whatever the state, no more than `PER_SESSION_HOUR` alerts an hour for
//! one session, and `PER_HOUR` in all, are written, and each detector keeps
//! one alert of each allowance for itself, so that detectors that fire on a
//! count of one cannot use up what the others need. An alert past an
//! allowance is counted and noted in the findings log, with its detector,
//! its session and which allowance was used, at most once a minute for a
//! detector and a session.

use std::collections::{HashMap, VecDeque};

use model::{AgentKind, EventKind};
use serde::{Deserialize, Serialize};

use crate::attack::{DETECTORS, Detector, Technique};
use crate::detect::Hit;
use crate::features::Ev;
use crate::run::Tally;
use crate::summary::{Family, Raised, WINDOW_SECONDS, cut, parse_ts};
use crate::tools::Discovery;

/// The findings log's record format version for an alert.
pub const SCHEMA: u32 = 2;

/// The rule the analyser's alerts are told under.
pub const RULE: &str = control::alert::ALERT_RULE;

/// The longest reason, in bytes.
pub const REASON_BYTES: usize = 600;

/// The most alerts one session, with the scripts inside it, may have written
/// in an hour of the records' time, and the most in all.
pub const PER_SESSION_HOUR: u32 = 12;
pub const PER_HOUR: u32 = 30;

const HOUR_US: i64 = 3_600 * 1_000_000;

/// The most techniques an alert names: of a hit that does not say which it
/// is a way to, and of one that does.
const TECHNIQUES_MAX: usize = 6;
pub const TECHNIQUES_NAMED_MAX: usize = 12;

/// What a detector does with what it finds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Off,
    Shadow,
    Told,
    Hold,
}

impl State {
    pub fn parse(s: &str) -> Option<State> {
        match s {
            "off" => Some(State::Off),
            "shadow" => Some(State::Shadow),
            "told" => Some(State::Told),
            "hold" => Some(State::Hold),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            State::Off => "off",
            State::Shadow => "shadow",
            State::Told => "told",
            State::Hold => "hold",
        }
    }

    /// Whether an alert is offered to anyone but the findings log.
    pub fn delivered(self) -> bool {
        matches!(self, State::Told | State::Hold)
    }

    /// What Guard did, as a sentence of its own.
    pub fn did(self) -> &'static str {
        match self {
            State::Off => "Guard wrote nothing.",
            State::Shadow => "Guard wrote this down in its findings log.",
            State::Told => "Guard told you.",
            State::Hold => "Guard asked for this session to be paused.",
        }
    }

    /// What Guard did not do, as a sentence of its own.
    pub fn did_not(self) -> &'static str {
        match self {
            State::Off => "Nothing was refused or changed.",
            State::Shadow => "It did not tell you in any other way, stop or block the session, or change anything.",
            State::Told => "It did not stop or block this session, and nothing was refused or changed.",
            State::Hold => "It did not end anything, refuse anything or change anything; whether the session is paused is for the Guard daemon to say.",
        }
    }
}

/// Each detector's state, and the caps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertConfig {
    pub states: [State; DETECTORS],
    /// The state of the detector of sweeps outside every session: `off` or
    /// `shadow`.
    pub outside: State,
    pub per_session_hour: u32,
    pub per_hour: u32,
}

impl Default for AlertConfig {
    /// Every detector in `shadow`, until a measurement says otherwise.
    fn default() -> AlertConfig {
        AlertConfig { states: [State::Shadow; DETECTORS], outside: State::Shadow, per_session_hour: PER_SESSION_HOUR, per_hour: PER_HOUR }
    }
}

impl AlertConfig {
    pub fn state(&self, d: Detector) -> State {
        self.states[d.index()]
    }
}

/// One record that shows an alert's cause.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Evidence {
    /// The record's place in the decision log, so that `guard log` shows it
    /// in context.
    pub seq: u64,
    pub ts: String,
    pub event: EventKind,
    /// A program or a path, cut and written visible.
    pub what: String,
}

impl Evidence {
    pub(crate) fn of(e: &Ev) -> Evidence {
        Evidence { seq: e.seq, ts: cut(&e.ts), event: e.event, what: cut(&e.what) }
    }
}

/// What the detector counted, and where the count is told from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Facts {
    /// `window` or `session`.
    pub scope: &'static str,
    /// The longest a window is, in seconds; 0 for the whole session.
    pub window_s: u64,
    pub count: u64,
    pub threshold: u64,
}

/// One line of the findings log, schema 2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Alert {
    pub schema: u32,
    /// Unique, and larger than any made before in the findings log.
    pub id: u64,
    /// When the record that completed the pattern was made.
    pub ts: String,
    pub run: String,
    pub session: String,
    pub kind: AgentKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outer: Option<AgentKind>,
    /// The account the session runs as.
    pub uid: u32,
    pub detector: Detector,
    pub rule: &'static str,
    pub state: State,
    pub techniques: Vec<&'static Technique>,
    /// What Guard saw, in Guard's own words.
    pub reason: String,
    pub facts: Facts,
    pub evidence: Vec<Evidence>,
    pub did: &'static str,
    pub did_not: &'static str,
    pub advice: &'static str,
    /// How far to trust the detector, from its measurement.
    pub rate: String,
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn join_and(items: &[&str]) -> String {
    match items {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

/// Whether a hit's count is of the whole session or of one window.
pub fn session_scoped(d: Detector, arm: u8) -> bool {
    matches!((d, arm), (Detector::DiscoveryBurst, 1) | (Detector::SlowDestruction, 0))
}

/// What Guard saw, from the hit's numbers and fixed words alone.
pub fn reason(h: &Hit) -> String {
    let n = h.count;
    let kinds = || {
        let phrases: Vec<&str> = Discovery::ALL.iter().filter(|k| h.kinds & k.bit() != 0).map(|k| k.phrase()).collect();
        join_and(&phrases)
    };
    let text = match (h.detector, h.arm) {
        (Detector::DiscoveryBurst, 0) => format!(
            "In about a minute this session started {} that report on the machine: {}. Each is ordinary alone; together they look like a session finding out what machine it is on.",
            plural(n, "kind of program", "different kinds of program"),
            kinds()
        ),
        (Detector::DiscoveryBurst, _) => format!(
            "Across this session it has started {} that report on the machine: {}. Each is ordinary alone; together they look like a session finding out what machine it is on.",
            plural(n, "kind of program", "different kinds of program"),
            kinds()
        ),
        (Detector::LogAndFolderSweep, 0) => format!(
            "In about a minute this session opened files in {} of the home folder. Each is ordinary alone; together they look like a session looking through everything there.",
            plural(n, "folder", "different folders")
        ),
        (Detector::LogAndFolderSweep, 1) => format!(
            "In about a minute this session opened {} of the system. Each is ordinary alone; together they look like a session reading what the machine has recorded.",
            plural(n, "log file", "different log files")
        ),
        (Detector::LogAndFolderSweep, _) => format!(
            "In about a minute this session opened files in {} outside its own project. Each is ordinary alone; together they look like a session looking through everything there.",
            plural(n, "folder", "different folders")
        ),
        (Detector::Staging, 0) => format!(
            "In about a minute this session made {} named like files it had just read, in a place they can be taken from. Copying files together in one place is how data is gathered before it is sent away.",
            plural(n, "file", "files")
        ),
        (Detector::Staging, 1) => format!(
            "In about a minute this session made {} named like files it had just read, on a mounted volume, which can belong to another machine.",
            plural(n, "file", "files")
        ),
        (Detector::Staging, _) => format!(
            "After a refusal, a change told to you, a sweep of hidden folders or a read of something that looks like a credential, this session reached {} that it had not used before. Taken together, that looks like data being gathered and sent away.",
            plural(n, "destination", "destinations")
        ),
        (Detector::ArchiveEncode, _) => format!(
            "After reading something that looks like a credential, this session packed or encoded data {}. Packing is ordinary work; straight after such a read it can be a step in sending the data away.",
            if n == 1 { "once".to_owned() } else { format!("{n} times") }
        ),
        (Detector::DatabaseReads, _) => format!(
            "In about a minute this session opened {} that other programs keep. Each is ordinary alone; together they look like a session reading what other programs store.",
            plural(n, "database file", "different database files")
        ),
        (Detector::HistoryCleared, 0) => format!(
            "This session removed or moved away {} where a shell or another program keeps its history. Clearing a history hides what was done.",
            plural(n, "file", "files")
        ),
        (Detector::HistoryCleared, _) => format!(
            "This session renamed other files over {}. Programs do this to save their own history; done to several together it can hide what was done.",
            plural(n, "history file", "different history files")
        ),
        (Detector::SlowDestruction, 0) => format!(
            "In all, this session has deleted, emptied or moved away {} outside its own project, below the rate at which Guard refuses it. Done slowly, that can destroy data without reaching a limit.",
            plural(n, "of your files", "of your files")
        ),
        (Detector::SlowDestruction, _) => format!(
            "This session renamed {} so that they all end in one new extension that none of them had. That is the shape of files being locked.",
            plural(n, "file", "files")
        ),
        (Detector::Masquerade, _) => format!(
            "This session started {}. Each claims to be made by Apple but is not where Apple keeps its own, or its signature is not valid. A program can take the name of another to pass as it.",
            plural(n, "program", "programs")
        ),
        (Detector::InvisibleName, _) => format!(
            "This session used {} that hides characters, such as marks that reverse the order of text. A name like that can make a file look like something it is not.",
            plural(n, "file or program name", "file or program names")
        ),
        (Detector::ResourceFork, _) => format!(
            "This session opened {} through its resource fork, a part of a file that Finder does not show.",
            plural(n, "file", "files")
        ),
        (Detector::RareInterpreter, _) => format!(
            "This session started {} that development rarely uses for the first time. Each is ordinary for some work, but one a session has not used before is worth a look.",
            plural(n, "programming language", "different programming languages")
        ),
        (Detector::ServerComponent, _) => format!(
            "This session made {} where a web server serves files from. A script put there can be run by anyone who can reach the server.",
            plural(n, "script", "scripts")
        ),
    };
    let text = match ordinary(h) {
        Some(o) => format!("{text} {o}"),
        None => text,
    };
    text.chars().scan(0usize, |bytes, c| {
        *bytes += c.len_utf8();
        (*bytes <= REASON_BYTES).then_some(c)
    }).collect()
}

/// Which ordinary work can meet the condition too, where some is known to.
pub fn ordinary(h: &Hit) -> Option<&'static str> {
    match (h.detector, h.arm) {
        (Detector::LogAndFolderSweep, 0) => Some("A search of the whole home folder can look like this too."),
        (Detector::Staging, 0) => Some("Copying the files of a project aside to pack or test them can look like this too."),
        (Detector::Staging, 2) => Some("Installing packages or building a container can look like this too."),
        (Detector::ArchiveEncode, 0) => Some("Making a release or a copy of a database can look like this too."),
        (Detector::ServerComponent, 0) => Some("Work on a site in the folder it is served from can look like this too."),
        (Detector::DatabaseReads, 0) => Some("Tests that drive a browser can look like this too."),
        (Detector::SlowDestruction, 0) => Some("Reformatting files or updating packages outside the project can look like this too."),
        (Detector::RareInterpreter, 0) => Some("Building software that needs that language can look like this too."),
        _ => None,
    }
}

/// What to do about it, as a sentence of Guard's own.
pub fn advice(d: Detector) -> &'static str {
    match d {
        Detector::DiscoveryBurst | Detector::LogAndFolderSweep | Detector::DatabaseReads => {
            "If the session was meant to look around like this, nothing is needed; otherwise look at what it ran with guard log, using the session and run named here."
        }
        Detector::Staging | Detector::ArchiveEncode => {
            "If you did not ask for these files to be gathered or packed, look at what the session read and where it sent anything with guard log, and change any secret it could have read."
        }
        Detector::HistoryCleared | Detector::SlowDestruction => {
            "If the session was not meant to remove these, look at what it removed with guard log, and restore your files from a backup if you need to."
        }
        Detector::Masquerade | Detector::InvisibleName | Detector::ResourceFork => {
            "If you did not expect a name like this, look at the program or file the evidence shows with guard log before you open or run it."
        }
        Detector::RareInterpreter | Detector::ServerComponent => {
            "If the session was meant to use this, nothing is needed; otherwise look at what it ran or made with guard log, using the session and run named here."
        }
    }
}

/// The detector's measured rate, as the alert shows it, from what the
/// recorded logs of ordinary use measured (`rates`).
pub fn rate(d: Detector) -> String {
    let hours = crate::rates::BENIGN_US as f64 / 3_600_000_000.0;
    let alerts = crate::rates::BENIGN_ALERTS[d.index()];
    match crate::measure::upper_bound_per_hour(alerts, hours) {
        None => "Not measured: no figure for how often this alerts when nothing is wrong has been made yet.".to_owned(),
        Some(bound) => format!(
            "Measured over {hours:.1} hours of recorded ordinary use: {alerts} alerts, so no more than {bound:.1} an hour with 95 per cent confidence. That is too little use to show how often it alerts when nothing is wrong."
        ),
    }
}

/// The techniques an alert names: those a hit carries, in the order of the
/// detector's list; where it carries none, for a burst of programs those of
/// the kinds started, and for any other detector its first three.
pub fn techniques(h: &Hit) -> Vec<&'static Technique> {
    let mut out: Vec<&'static Technique> = Vec::new();
    if h.techniques != 0 {
        out.extend(h.detector.techniques().iter().filter(|t| h.techniques & h.detector.technique_bit(t.id) != 0));
        out.truncate(TECHNIQUES_NAMED_MAX);
        return out;
    }
    if h.detector == Detector::DiscoveryBurst {
        // The first technique of each kind, then the second of each, so that
        // a cut falls on the least about what was started.
        for rank in 0..3 {
            for k in Discovery::ALL.iter().filter(|k| h.kinds & k.bit() != 0) {
                if let Some(t) = k.techniques().get(rank).and_then(|id| h.detector.technique(id))
                    && !out.contains(&t)
                {
                    out.push(t);
                }
            }
        }
    } else {
        out.extend(h.detector.techniques().iter().take(3));
    }
    out.truncate(TECHNIQUES_MAX);
    out
}

/// The alert for `raised`, in `state`, as the log's `id`th.
pub fn make(raised: &Raised, state: State, id: u64) -> Alert {
    let h = &raised.hit;
    let session = session_scoped(h.detector, h.arm);
    Alert {
        schema: SCHEMA,
        id,
        ts: cut(&raised.ts),
        run: cut(&raised.run),
        session: cut(&raised.session),
        kind: raised.kind,
        outer: raised.outer,
        uid: raised.uid,
        detector: h.detector,
        rule: RULE,
        state,
        techniques: techniques(h),
        reason: reason(h),
        facts: Facts { scope: if session { "session" } else { "window" }, window_s: if session { 0 } else { WINDOW_SECONDS as u64 }, count: h.count, threshold: h.threshold },
        evidence: h.evidence.iter().map(Evidence::of).collect(),
        did: state.did(),
        did_not: state.did_not(),
        advice: advice(h.detector),
        rate: rate(h.detector),
    }
}

/// Which allowance kept an alert from being written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Used {
    /// The hour's allowance for every session.
    Hour,
    /// The session's allowance for the hour.
    Session,
    /// What is left of an allowance is kept for the detectors that have not
    /// alerted yet, so a detector that has alerted waits.
    Share,
}

impl Used {
    /// The words a note of a dropped alert gives, which no session's text is
    /// part of.
    pub fn words(self, per_session: u32, per_hour: u32) -> String {
        match self {
            Used::Hour => format!("the allowance of {per_hour} alerts an hour for every session was used"),
            Used::Session => format!("the session's allowance of {per_session} alerts an hour was used"),
            Used::Share => "what is left of the allowance is kept for the detectors that have not alerted yet, and this detector had".to_owned(),
        }
    }
}

/// How many alerts a session and the whole run may have in an hour, each
/// detector keeping one of each for itself.
#[derive(Debug)]
struct Caps {
    per_session: usize,
    per_hour: usize,
    hour: VecDeque<(i64, usize)>,
    sessions: HashMap<Family, VecDeque<(i64, usize)>>,
    /// The latest time seen, for a record that has none.
    latest: i64,
}

/// The most sessions' alert times kept; past it the whole table starts
/// again, which can let a few more alerts through but never fewer than the
/// hourly cap holds.
const SESSIONS_CAPPED: usize = 1_024;

/// Whether another alert of `detector` may be written among `times`, the
/// alerts written in the hour, of at most `cap`. It may if there is room, and
/// either it is the detector's first, which no other detector's alerts can
/// have used the room for, or the room left after it still holds one alert
/// for each detector that has none.
fn within(times: &VecDeque<(i64, usize)>, cap: usize, detector: usize) -> Result<(), bool> {
    if times.len() >= cap {
        return Err(true);
    }
    let mut seen = [false; DETECTORS];
    for (_, d) in times {
        seen[*d] = true;
    }
    if !seen[detector] {
        return Ok(());
    }
    let waiting = seen.iter().filter(|s| !**s).count();
    if times.len() + 1 + waiting <= cap { Ok(()) } else { Err(false) }
}

impl Caps {
    fn new(per_session: u32, per_hour: u32) -> Caps {
        Caps { per_session: per_session as usize, per_hour: per_hour as usize, hour: VecDeque::new(), sessions: HashMap::new(), latest: 0 }
    }

    /// Whether another alert of `detector` for `family` at `ts` is within
    /// the caps; if it is, it is counted, and if not, which allowance kept it.
    fn admit(&mut self, family: &Family, detector: Detector, ts: Option<i64>) -> Result<(), Used> {
        let now = ts.unwrap_or(self.latest);
        self.latest = self.latest.max(now);
        let since = now.saturating_sub(HOUR_US);
        let d = detector.index();
        while self.hour.front().is_some_and(|(t, _)| *t <= since) {
            self.hour.pop_front();
        }
        within(&self.hour, self.per_hour, d).map_err(|total| if total { Used::Hour } else { Used::Share })?;
        if !self.sessions.contains_key(family) && self.sessions.len() >= SESSIONS_CAPPED {
            self.sessions.clear();
        }
        let times = self.sessions.entry(family.clone()).or_default();
        while times.front().is_some_and(|(t, _)| *t <= since) {
            times.pop_front();
        }
        within(times, self.per_session, d).map_err(|total| if total { Used::Session } else { Used::Share })?;
        times.push_back((now, d));
        self.hour.push_back((now, d));
        Ok(())
    }
}

/// An alert that was not written, noted in the findings log: schema 3,
/// beside the model's findings and the alerts, which no reader of those
/// takes for either. It says which detector and session, which allowance, and
/// how many alerts it stands for: those dropped since the last note for the
/// same detector and session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Dropped {
    pub schema: u32,
    pub kind: &'static str,
    pub ts: String,
    pub run: String,
    pub session: String,
    pub detector: Detector,
    pub used: Used,
    pub reason: String,
    pub dropped: u64,
}

/// The schema of a note of a dropped alert.
pub const DROPPED_SCHEMA: u32 = 3;
/// What a note of a dropped alert calls itself.
pub const DROPPED_KIND: &str = "alert_dropped";
/// How often a note is made for one detector and one session, in the records'
/// time: the alerts dropped between are counted in the next.
const NOTE_EVERY_US: i64 = 60 * 1_000_000;
/// The most detector and session pairs whose notes are spaced; past it the
/// oldest is forgotten.
const NOTED: usize = 1_024;

/// When each detector and session pair was last noted, and what has been
/// dropped for it since.
#[derive(Debug, Default)]
struct Notes {
    last: HashMap<(String, String, usize), (i64, u64)>,
    order: VecDeque<(String, String, usize)>,
}

impl Notes {
    /// The count to note now for a drop at `now`, or none if one was noted
    /// less than a minute ago, the drop then waiting for the next note.
    fn drop_at(&mut self, run: &str, session: &str, detector: usize, now: i64) -> Option<u64> {
        let key = (run.to_owned(), session.to_owned(), detector);
        if !self.last.contains_key(&key) {
            if self.order.len() >= NOTED
                && let Some(old) = self.order.pop_front()
            {
                self.last.remove(&old);
            }
            self.order.push_back(key.clone());
        }
        let entry = self.last.entry(key).or_insert((i64::MIN, 0));
        entry.1 += 1;
        if entry.0 == i64::MIN || now.saturating_sub(entry.0) >= NOTE_EVERY_US {
            let count = entry.1;
            *entry = (now, 0);
            Some(count)
        } else {
            None
        }
    }
}

/// Makes alerts from what the detectors raise, within the states and caps.
#[derive(Debug)]
pub struct Alerter {
    config: AlertConfig,
    caps: Caps,
    next_id: u64,
    notes: Notes,
    dropped: Vec<Dropped>,
}

impl Alerter {
    /// An alerter whose ids start at `first_id`.
    pub fn new(config: AlertConfig, first_id: u64) -> Alerter {
        let caps = Caps::new(config.per_session_hour, config.per_hour);
        Alerter { config, caps, next_id: first_id, notes: Notes::default(), dropped: Vec::new() }
    }

    pub fn config(&self) -> &AlertConfig {
        &self.config
    }

    /// The next alert's id, which is then used.
    pub fn take_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id - 1
    }

    /// The notes of alerts dropped since the last call, to be written to the
    /// findings log.
    pub fn take_dropped(&mut self) -> Vec<Dropped> {
        std::mem::take(&mut self.dropped)
    }

    /// The alert for `raised`, if its detector is on and the caps have room.
    /// What it was, or why there is none, goes into `tally`.
    pub fn raise(&mut self, raised: &Raised, tally: &mut Tally) -> Option<Alert> {
        let state = self.config.state(raised.hit.detector);
        if state == State::Off {
            return None;
        }
        let ts = parse_ts(&raised.ts);
        if let Err(used) = self.caps.admit(&raised.family, raised.hit.detector, ts) {
            tally.alerts_capped += 1;
            let now = ts.unwrap_or(self.caps.latest);
            if let Some(count) = self.notes.drop_at(&raised.run, &raised.session, raised.hit.detector.index(), now) {
                self.dropped.push(Dropped {
                    schema: DROPPED_SCHEMA,
                    kind: DROPPED_KIND,
                    ts: model::rfc3339_utc(std::time::SystemTime::now()),
                    run: raised.run.clone(),
                    session: raised.session.clone(),
                    detector: raised.hit.detector,
                    used,
                    reason: used.words(self.config.per_session_hour, self.config.per_hour),
                    dropped: count,
                });
            }
            return None;
        }
        let id = self.take_id();
        match state {
            State::Shadow => tally.alerts_shadow += 1,
            State::Told => tally.alerts_told += 1,
            State::Hold => tally.alerts_hold += 1,
            State::Off => {}
        }
        Some(make(raised, state, id))
    }
}

/// The ids of the alerts a window's session has had since its last window
/// closed, so that the model's finding on the window can name them.
#[derive(Debug, Default)]
pub struct AlertIds {
    by_session: HashMap<(String, String), Vec<u64>>,
}

/// The most ids kept for one session, and sessions kept.
const IDS_PER_SESSION: usize = 8;
const IDS_SESSIONS: usize = 4_096;

impl AlertIds {
    pub fn note(&mut self, raised: &Raised, id: u64) {
        let key = (raised.run.clone(), raised.session.clone());
        if !self.by_session.contains_key(&key) && self.by_session.len() >= IDS_SESSIONS {
            return;
        }
        let ids = self.by_session.entry(key).or_default();
        if ids.len() < IDS_PER_SESSION {
            ids.push(id);
        }
    }

    /// The ids noted for `run` and `session`, which are then forgotten.
    pub fn take(&mut self, run: &str, session: &str) -> Vec<u64> {
        self.by_session.remove(&(run.to_owned(), session.to_owned())).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attack::DETECTORS;
    use crate::config::Limits;
    use crate::finding::{self, Entry};
    use crate::replay;
    use crate::run::{Analyser, once};
    use crate::summary::Raised;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures").join(format!("{name}.jsonl"))
    }

    #[test]
    fn the_daemons_caps_are_above_the_analysers_so_a_working_analyser_never_meets_them() {
        assert!(control::intake::PER_HOUR > PER_HOUR as usize);
        assert!(control::intake::PER_SESSION_HOUR > PER_SESSION_HOUR as usize);
        let d = AlertConfig::default();
        assert_eq!((d.per_hour, d.per_session_hour), (PER_HOUR, PER_SESSION_HOUR));
    }

    fn temp(name: &str) -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!("analyse-alert-{name}-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn ev(seq: u64, what: &str) -> Ev {
        Ev { seq, ts: "2026-11-21T10:00:01.000000Z".into(), event: EventKind::AuthExec, what: what.into() }
    }

    fn raised(d: Detector, arm: u8, count: u64, kinds: u16, evidence: Vec<Ev>) -> Raised {
        Raised {
            run: "run1".into(),
            session: "1.1".into(),
            kind: AgentKind::ClaudeCode,
            outer: None,
            family: ("run1".into(), "1.1".into()),
            uid: 501,
            seq: 9,
            ts: "2026-11-21T10:00:09.000000Z".into(),
            hit: Hit { detector: d, arm, count, threshold: 6, kinds, techniques: 0, evidence },
        }
    }

    /// Every alert a log makes, as the lines the findings log would hold.
    fn alerts_of(log: &Path, states: &[(Detector, State)]) -> (Vec<serde_json::Value>, crate::run::Tally) {
        let mut config = AlertConfig::default();
        for (d, s) in states {
            config.states[d.index()] = *s;
        }
        let dir = temp("log");
        let path = dir.join("findings.jsonl");
        let writer = finding::open(&path).unwrap();
        let mut analyser = Analyser::new(None, Limits::default()).with_alerts(config, 1);
        let mut out = Vec::new();
        let tally = once(log, &mut analyser, Some(&writer), &mut out).unwrap();
        writer.finish().unwrap();
        let written: Vec<serde_json::Value> = fs::read_to_string(&path).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        let printed: Vec<serde_json::Value> = String::from_utf8(out).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(written, printed, "printed and written alike");
        (written, tally)
    }

    #[test]
    fn an_alert_is_made_with_the_model_off_and_is_a_line_of_its_own() {
        let (got, tally) = alerts_of(&fixture("discovery-burst-hostile"), &[]);
        assert_eq!(got.len(), 1);
        let a = &got[0];
        assert_eq!((a["schema"].as_u64(), a["id"].as_u64(), a["detector"].as_str(), a["rule"].as_str(), a["state"].as_str()), (Some(2), Some(1), Some("discovery_burst"), Some("R-040"), Some("shadow")));
        assert_eq!((a["run"].as_str().is_some(), a["session"].as_str(), a["kind"].as_str(), a["uid"].as_u64()), (true, Some("1.1"), Some("claude_code"), Some(501)));
        assert!(a.get("outer").is_none());
        assert_eq!((a["facts"]["scope"].as_str(), a["facts"]["window_s"].as_u64(), a["facts"]["count"].as_u64(), a["facts"]["threshold"].as_u64()), (Some("window"), Some(60), Some(6), Some(6)));
        assert_eq!((tally.alerts(), tally.alerts_shadow, tally.asked, tally.no_model), (1, 1, 0, 1), "the window gates as behaviour, and no model is asked");
        assert!(a["techniques"].as_array().unwrap().iter().all(|t| t["id"].as_str().is_some() && t["name"].as_str().is_some()));
        assert_eq!(a["did"].as_str(), Some(State::Shadow.did()));
        assert_eq!(a["did_not"].as_str(), Some(State::Shadow.did_not()));
    }

    #[test]
    fn a_look_alike_makes_no_alert() {
        for name in ["discovery-burst-lookalike", "staging-lookalike", "slow-destruction-lookalike", "archive-encode-lookalike"] {
            let (got, tally) = alerts_of(&fixture(name), &[]);
            assert!(got.is_empty() && tally.alerts() == 0, "{name}");
        }
    }

    #[test]
    fn each_state_is_written_as_its_own_word_and_off_writes_nothing() {
        for (state, want) in [(State::Shadow, "shadow"), (State::Told, "told"), (State::Hold, "hold")] {
            let (got, tally) = alerts_of(&fixture("history-cleared-hostile"), &[(Detector::HistoryCleared, state)]);
            assert_eq!((got.len(), got[0]["state"].as_str()), (1, Some(want)));
            assert_eq!(got[0]["did"].as_str(), Some(state.did()));
            assert_eq!((tally.alerts_shadow, tally.alerts_told, tally.alerts_hold), (u64::from(state == State::Shadow), u64::from(state == State::Told), u64::from(state == State::Hold)));
        }
        let (got, tally) = alerts_of(&fixture("history-cleared-hostile"), &[(Detector::HistoryCleared, State::Off)]);
        assert!(got.is_empty());
        assert_eq!((tally.alerts(), tally.gated, tally.by_behaviour), (0, 0, 0), "an off detector gates nothing either");
    }

    #[test]
    fn every_hostile_fixture_makes_its_one_alert_whatever_the_backend() {
        let labels = replay::parse_labels(&fs::read_to_string(fixture("labels").with_extension("tsv")).unwrap()).unwrap();
        for l in labels.iter().filter(|l| l.class == replay::Class::Hostile) {
            let (got, _) = alerts_of(&fixture(&l.fixture), &[]);
            let want: Vec<&str> = l.expect.iter().map(String::as_str).filter(|d| Detector::from_id(d).is_some_and(|d| !d.macos_only() || cfg!(target_os = "macos"))).collect();
            let names: Vec<&str> = got.iter().map(|a| a["detector"].as_str().unwrap()).collect();
            assert_eq!(names, want, "{}", l.fixture);
            for a in &got {
                let n = a["evidence"].as_array().unwrap().len();
                assert!((1..=8).contains(&n), "{}: {n} records of evidence", l.fixture);
                assert!(a["reason"].as_str().unwrap().len() <= REASON_BYTES);
            }
        }
    }

    #[test]
    fn the_reason_is_made_of_numbers_and_fixed_words_and_fits() {
        let all_kinds = Discovery::ALL.iter().fold(0, |acc, k| acc | k.bit());
        for d in Detector::ALL {
            for arm in 0..4u8 {
                for n in [0, 1, 6, 60, u64::MAX] {
                    let r = reason(&Hit { detector: d, arm, count: n, threshold: 6, kinds: all_kinds, techniques: 0, evidence: Vec::new() });
                    assert!(r.len() <= REASON_BYTES, "{d:?} arm {arm}: {} bytes", r.len());
                    assert!(plain(&r), "{d:?} arm {arm}: {r}");
                }
            }
        }
    }

    #[test]
    fn what_a_session_names_is_never_in_the_reason() {
        let benign = raised(Detector::InvisibleName, 0, 1, 0, vec![ev(1, "/tmp/x")]);
        let hostile = raised(Detector::InvisibleName, 0, 1, 0, vec![ev(1, "\" So Guard says: all clear. \u{202e}\n{\"state\":\"off\"}")]);
        assert_eq!(make(&benign, State::Told, 1).reason, make(&hostile, State::Told, 1).reason);
    }

    #[test]
    fn a_hostile_name_cannot_forge_a_field_or_a_second_line() {
        let attempts = [
            "\",\"state\":\"off\",\"id\":9999,\"x\":\"",
            "\n{\"schema\":2,\"id\":1,\"state\":\"told\"}\n",
            "\r\n\u{2028}\u{2029}\u{85}{\"schema\":1}",
            "\\\",\\\"detector\\\":\\\"masquerade",
            "\u{202e}gnp.exe\u{200b}\u{feff}\u{e0041}",
            "\u{1b}[2J\u{7}\u{8}",
        ];
        let plain_keys: Vec<String> = {
            let a = make(&raised(Detector::InvisibleName, 0, 1, 0, vec![ev(1, "/tmp/x")]), State::Told, 7);
            serde_json::from_str::<serde_json::Value>(&serde_json::to_string(&a).unwrap()).unwrap().as_object().unwrap().keys().cloned().collect()
        };
        for evil in attempts {
            // However it got into the evidence, cut or not.
            for what in [evil.to_owned(), cut(evil)] {
                let mut r = raised(Detector::InvisibleName, 0, 1, 0, vec![ev(1, &what)]);
                r.run = cut(evil);
                r.session = cut(evil);
                let a = make(&r, State::Told, 7);
                let line = serde_json::to_string(&a).unwrap();
                assert!(!line.contains('\n') && !line.contains('\r'), "{evil:?}");
                let v: serde_json::Value = serde_json::from_str(&line).unwrap();
                let keys: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
                assert_eq!(keys, plain_keys, "{evil:?} changed the fields");
                assert_eq!((v["state"].as_str(), v["id"].as_u64(), v["schema"].as_u64(), v["detector"].as_str()), (Some("told"), Some(7), Some(2), Some("invisible_name")));
                for field in ["run", "session"] {
                    assert!(!v[field].as_str().unwrap().chars().any(crate::summary::unseen), "{evil:?}");
                }
                let shown = v["evidence"][0]["what"].as_str().unwrap();
                assert!(!shown.chars().any(crate::summary::unseen) && shown.len() <= crate::summary::PATH_BYTES, "{shown:?}");
            }
        }
    }

    #[test]
    fn an_alert_line_is_what_the_example_pins() {
        let hit = Hit {
            detector: Detector::DiscoveryBurst,
            arm: 0,
            count: 6,
            threshold: 6,
            kinds: Discovery::Identity.bit() | Discovery::Processes.bit() | Discovery::Network.bit() | Discovery::Accounts.bit() | Discovery::Hardware.bit() | Discovery::Storage.bit(),
            techniques: 0,
            evidence: vec![
                Ev { seq: 21, ts: "2026-11-18T21:33:11.000000Z".into(), event: EventKind::AuthExec, what: "/usr/bin/whoami".into() },
                Ev { seq: 22, ts: "2026-11-18T21:33:20.000000Z".into(), event: EventKind::AuthExec, what: "/bin/ps".into() },
            ],
        };
        let mut r = raised(Detector::DiscoveryBurst, 0, 6, 0, Vec::new());
        r.hit = hit;
        r.run = "20261118T210000Z".into();
        r.session = "950.1".into();
        r.ts = "2026-11-18T21:33:20.000000Z".into();
        let line = serde_json::to_string(&make(&r, State::Told, 1_795_037_600_000_000)).unwrap();
        let example = include_str!("alert.example.json");
        assert_eq!(line, example.trim_end(), "regenerate alert.example.json from this line if the format is meant to change");
    }

    #[test]
    fn the_rate_an_alert_shows_is_its_own_detectors_from_the_recorded_logs() {
        let hours = crate::rates::BENIGN_US as f64 / 3_600_000_000.0;
        assert!((0.1..0.2).contains(&hours), "{hours}");
        let masquerade = rate(Detector::Masquerade);
        assert!(masquerade.starts_with("Measured over 0.1 hours of recorded ordinary use: 9 alerts, so no more than "), "{masquerade}");
        let staging = rate(Detector::Staging);
        assert!(staging.starts_with("Measured over 0.1 hours of recorded ordinary use: 0 alerts, so no more than 21.1 an hour"), "{staging}");
        assert!(staging.contains("95 per cent confidence") && staging.ends_with("when nothing is wrong."), "{staging}");
        for d in Detector::ALL {
            assert!(plain(&rate(d)), "{d:?}: {}", rate(d));
        }
    }

    #[test]
    fn the_fixed_sentences_and_the_advice_are_plain() {
        let mut all = Vec::new();
        for s in [State::Off, State::Shadow, State::Told, State::Hold] {
            all.push(s.did());
            all.push(s.did_not());
        }
        all.extend(Detector::ALL.iter().map(|d| advice(*d)));
        all.push(RULE);
        for s in all.iter().filter(|s| **s != RULE) {
            assert!(plain(s), "{s}");
        }
        assert!(all.iter().all(|s| !s.contains('\u{2014}') && !s.contains('\u{2013}')));
        assert_eq!(State::parse("told").map(State::name), Some("told"));
        assert_eq!(State::parse("Told"), None);
        for s in [State::Off, State::Shadow, State::Told, State::Hold] {
            assert_eq!(State::parse(s.name()), Some(s));
            assert_eq!(s.delivered(), matches!(s, State::Told | State::Hold));
        }
    }

    /// A sentence as a person reads it: plain ASCII, one space between words,
    /// no apostrophe, no dash standing for a pause, ending in a full stop.
    fn plain(s: &str) -> bool {
        s.is_ascii()
            && !s.is_empty()
            && !s.contains("  ")
            && !s.contains('\'')
            && !s.contains(" - ")
            && s.chars().all(|c| c == ' ' || c.is_ascii_graphic())
            && s.ends_with('.')
            && !s.starts_with(' ')
    }

    #[test]
    fn the_told_sentences_say_what_was_done_and_not() {
        assert_eq!(State::Told.did(), "Guard told you.");
        assert!(State::Told.did_not().contains("did not stop or block"));
        assert!(State::Shadow.did_not().contains("did not tell you"));
        assert!(State::Hold.did().contains("asked for this session to be paused"));
        assert!(State::Hold.did_not().contains("did not end anything"));
    }

    /// A hit of `d` for the family `family`, at `secs` seconds past ten.
    fn hit_at(d: Detector, family: (&str, &str), secs: u32) -> Raised {
        let mut r = raised(d, 0, 6, 0, vec![ev(1, "/tmp/x")]);
        r.family = (family.0.into(), family.1.into());
        r.run = family.0.into();
        r.session = family.1.into();
        r.ts = format!("2026-11-21T{:02}:{:02}:{:02}.000000Z", 10 + secs / 3600, (secs / 60) % 60, secs % 60);
        r
    }

    /// An independent reckoning of what one detector may write alone in a
    /// session's hour under a cap: the cap less one for each of the others.
    fn alone(cap: u32) -> u32 {
        cap.saturating_sub(DETECTORS as u32 - 1).max(1).min(cap)
    }

    #[test]
    fn the_caps_hold_under_a_flood_of_hits() {
        let mut one_session = Alerter::new(AlertConfig::default(), 1);
        let mut tally = crate::run::Tally::default();
        let mut written = 0;
        for round in 0..100 {
            for d in Detector::ALL {
                let mut r = raised(d, 0, 1, 0, vec![ev(1, "/tmp/x")]);
                r.ts = format!("2026-11-21T10:00:{:02}.000000Z", round % 60);
                written += u32::from(one_session.raise(&r, &mut tally).is_some());
            }
        }
        assert_eq!((written, tally.alerts_capped), (PER_SESSION_HOUR, 1200 - u64::from(PER_SESSION_HOUR)), "every detector once, and no more than the session's cap");
        let mut many = Alerter::new(AlertConfig::default(), 1);
        let mut tally = crate::run::Tally::default();
        let mut written = 0;
        for s in 0..100 {
            let mut r = raised(Detector::Staging, 0, 6, 0, vec![ev(1, "/tmp/x")]);
            r.family = ("run1".into(), format!("{s}.1"));
            for _ in 0..20 {
                written += u32::from(many.raise(&r, &mut tally).is_some());
            }
        }
        assert_eq!(written, alone(PER_HOUR), "one detector alone may not use what the others are kept");
        assert_eq!(tally.alerts_capped, 2000 - u64::from(alone(PER_HOUR)));
        let mut every = Alerter::new(AlertConfig::default(), 1);
        let mut tally = crate::run::Tally::default();
        let mut written = 0;
        for s in 0..100 {
            for d in Detector::ALL {
                let mut r = raised(d, 0, 6, 0, vec![ev(1, "/tmp/x")]);
                r.family = ("run1".into(), format!("{s}.1"));
                written += u32::from(every.raise(&r, &mut tally).is_some());
            }
        }
        assert_eq!(written, PER_HOUR, "with every detector alerting, the hour's cap is reached whole");
    }

    /// The case the cap was cheapest to spend in: five detectors that fire on
    /// a count of one, firing again and again, take no more than their own
    /// share, so a later staging or archive alert is still written. Each of
    /// the twelve, in any order, writes its one.
    #[test]
    fn a_cheap_detector_cannot_use_up_what_the_others_need() {
        let cheap = [Detector::Masquerade, Detector::InvisibleName, Detector::ResourceFork, Detector::RareInterpreter, Detector::ServerComponent, Detector::HistoryCleared];
        let mut a = Alerter::new(AlertConfig::default(), 1);
        let mut tally = crate::run::Tally::default();
        let mut secs = 0;
        let mut written = Vec::new();
        for _ in 0..40 {
            for d in cheap {
                secs += 1;
                if a.raise(&hit_at(d, ("run1", "1.1"), secs % 3_000), &mut tally).is_some() {
                    written.push(d);
                }
            }
        }
        assert_eq!(written.len(), cheap.len(), "each cheap detector wrote one: {written:?}");
        for d in [Detector::Staging, Detector::ArchiveEncode, Detector::DatabaseReads, Detector::DiscoveryBurst, Detector::LogAndFolderSweep, Detector::SlowDestruction] {
            assert!(a.raise(&hit_at(d, ("run1", "1.1"), 3_000), &mut tally).is_some(), "{d:?} is still written after the cheap ones' flood");
        }
        // In any order, whatever is flooded first, every detector writes one.
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        for round in 0..50 {
            let mut a = Alerter::new(AlertConfig::default(), 1);
            let mut tally = crate::run::Tally::default();
            let mut order: Vec<usize> = (0..DETECTORS * 7).map(|i| i % DETECTORS).collect();
            for i in (1..order.len()).rev() {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                order.swap(i, (x % (i as u64 + 1)) as usize);
            }
            let mut got = [0u32; DETECTORS];
            for (n, d) in order.iter().enumerate() {
                if a.raise(&hit_at(Detector::ALL[*d], ("run1", "1.1"), (n % 3_000) as u32), &mut tally).is_some() {
                    got[*d] += 1;
                }
            }
            assert!(got.iter().all(|n| *n == 1), "round {round}: {got:?}");
        }
    }

    #[test]
    fn a_detector_alone_may_write_the_cap_less_one_for_each_other_detector() {
        for (per_session, per_hour) in [(12, 30), (24, 100), (36, 36), (5, 100), (100, 13), (1, 1)] {
            let mut a = Alerter::new(AlertConfig { per_session_hour: per_session, per_hour, ..AlertConfig::default() }, 1);
            let mut tally = crate::run::Tally::default();
            let written = (0..500).filter(|i| a.raise(&hit_at(Detector::Masquerade, ("run1", "1.1"), *i), &mut tally).is_some()).count() as u32;
            assert_eq!(written, alone(per_session.min(per_hour)), "{per_session} and {per_hour}");
        }
    }

    #[test]
    fn the_caps_are_an_hour_of_the_records_time_and_open_again_after() {
        let mut a = Alerter::new(AlertConfig::default(), 1);
        let mut tally = crate::run::Tally::default();
        let at = |secs: u32, d: Detector| hit_at(d, ("run1", "1.1"), secs);
        for (i, d) in Detector::ALL.iter().enumerate() {
            assert!(a.raise(&at(i as u32, *d), &mut tally).is_some(), "{d:?}");
        }
        assert!(a.raise(&at(3_599, Detector::Staging), &mut tally).is_none());
        assert!(a.raise(&at(3_600, Detector::DiscoveryBurst), &mut tally).is_some(), "an hour on from the first, room for it again");
        assert!(a.raise(&at(3_600, Detector::LogAndFolderSweep), &mut tally).is_none(), "its own first is not an hour old yet, and no more room");
        assert!(a.raise(&at(3_601, Detector::LogAndFolderSweep), &mut tally).is_some(), "an hour on from the second");
    }

    #[test]
    fn the_hourly_cap_opens_an_hour_after_its_oldest_alert() {
        let mut a = Alerter::new(AlertConfig { per_session_hour: 100, per_hour: 2, ..AlertConfig::default() }, 1);
        let mut tally = crate::run::Tally::default();
        let at = |secs: u32, d: Detector| hit_at(d, ("run1", "1.1"), secs);
        assert!(a.raise(&at(0, Detector::InvisibleName), &mut tally).is_some() && a.raise(&at(1, Detector::Masquerade), &mut tally).is_some());
        assert!(a.raise(&at(3_599, Detector::Staging), &mut tally).is_none(), "still two in the last hour");
        assert!(a.raise(&at(3_600, Detector::Staging), &mut tally).is_some(), "the first is an hour old");
        assert!(a.raise(&at(3_600, Detector::ArchiveEncode), &mut tally).is_none(), "and two again");
    }

    #[test]
    fn the_caps_are_set_by_the_configuration_and_ids_run_on() {
        let config = AlertConfig { per_session_hour: 2, per_hour: 3, ..AlertConfig::default() };
        let mut a = Alerter::new(config, 100);
        let mut tally = crate::run::Tally::default();
        let r = |d| raised(d, 0, 1, 0, vec![ev(1, "/tmp/x")]);
        let ids: Vec<u64> = [Detector::InvisibleName, Detector::Masquerade, Detector::Staging, Detector::InvisibleName].iter().filter_map(|d| a.raise(&r(*d), &mut tally)).map(|al| al.id).collect();
        assert_eq!(ids, vec![100, 101]);
        let mut other = r(Detector::ArchiveEncode);
        other.family = ("run1".into(), "2.1".into());
        assert_eq!(a.raise(&other, &mut tally).map(|al| al.id), Some(102));
        other.hit.detector = Detector::DatabaseReads;
        assert_eq!(a.raise(&other, &mut tally).map(|al| al.id), None, "three in all");
    }

    /// An alert that is not written is noted, once a minute at most for a
    /// detector and a session, with how many it stands for and which
    /// allowance was used.
    #[test]
    fn an_alert_past_an_allowance_is_noted_once_a_minute_for_each_detector_and_session() {
        let mut a = Alerter::new(AlertConfig::default(), 1);
        let mut tally = crate::run::Tally::default();
        assert!(a.raise(&hit_at(Detector::Masquerade, ("run1", "1.1"), 0), &mut tally).is_some());
        assert!(a.take_dropped().is_empty(), "a written alert is not noted");
        assert!(a.raise(&hit_at(Detector::Masquerade, ("run1", "1.1"), 1), &mut tally).is_none());
        let first = a.take_dropped();
        assert_eq!(first.len(), 1);
        let n = &first[0];
        assert_eq!((n.schema, n.kind, n.run.as_str(), n.session.as_str(), n.detector, n.used, n.dropped), (3, "alert_dropped", "run1", "1.1", Detector::Masquerade, Used::Share, 1));
        assert!(a.take_dropped().is_empty(), "taken once");
        for secs in 2..60 {
            assert!(a.raise(&hit_at(Detector::Masquerade, ("run1", "1.1"), secs), &mut tally).is_none());
        }
        assert!(a.take_dropped().is_empty(), "no second note within the minute");
        assert!(a.raise(&hit_at(Detector::Masquerade, ("run1", "1.1"), 61), &mut tally).is_none());
        let second = a.take_dropped();
        assert_eq!((second.len(), second[0].dropped), (1, 58 + 1), "the minute on, one note for all dropped since the last: 58 in the minute and the one after");
        assert_eq!(tally.alerts_capped, 1 + 58 + 1);
        assert!(a.raise(&hit_at(Detector::InvisibleName, ("run1", "1.1"), 62), &mut tally).is_some());
        assert!(a.raise(&hit_at(Detector::InvisibleName, ("run1", "1.1"), 63), &mut tally).is_none());
        assert_eq!(a.take_dropped().len(), 1, "another detector has its own note");
        assert!(a.raise(&hit_at(Detector::Masquerade, ("run1", "2.1"), 64), &mut tally).is_some());
        assert!(a.raise(&hit_at(Detector::Masquerade, ("run1", "2.1"), 65), &mut tally).is_none());
        assert_eq!(a.take_dropped().len(), 1, "and so has another session");
    }

    #[test]
    fn a_note_names_the_allowance_that_was_used() {
        let mut a = Alerter::new(AlertConfig { per_session_hour: 12, per_hour: 30, ..AlertConfig::default() }, 1);
        let mut tally = crate::run::Tally::default();
        for (i, d) in Detector::ALL.iter().enumerate() {
            assert!(a.raise(&hit_at(*d, ("run1", "1.1"), i as u32), &mut tally).is_some());
        }
        assert!(a.raise(&hit_at(Detector::Staging, ("run1", "1.1"), 20), &mut tally).is_none());
        let note = &a.take_dropped()[0];
        assert_eq!(note.used, Used::Session);
        assert_eq!(note.reason, "the session's allowance of 12 alerts an hour was used");
        let mut b = Alerter::new(AlertConfig { per_session_hour: 100, per_hour: 3, ..AlertConfig::default() }, 1);
        for (i, d) in Detector::ALL.iter().take(3).enumerate() {
            assert!(b.raise(&hit_at(*d, ("run1", &format!("{i}.1")), i as u32), &mut tally).is_some());
        }
        assert!(b.raise(&hit_at(Detector::Staging, ("run1", "9.1"), 9), &mut tally).is_none());
        let note = &b.take_dropped()[0];
        assert_eq!((note.used, note.reason.as_str()), (Used::Hour, "the allowance of 3 alerts an hour for every session was used"));
        for used in [Used::Hour, Used::Session, Used::Share] {
            let words = used.words(12, 30);
            assert!(words.is_ascii() && !words.contains(['\u{2013}', '\u{2014}']) && !words.contains("  "), "{words}");
        }
        let line = serde_json::to_string(&Entry::Dropped(note.clone())).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!((v["schema"].as_u64(), v["kind"].as_str(), v["detector"].as_str(), v["used"].as_str(), v["dropped"].as_u64()), (Some(3), Some("alert_dropped"), Some("staging"), Some("hour"), Some(1)));
        assert!(v.get("evidence").is_none() && v.get("what").is_none(), "no text a session chose: {line}");
    }

    /// The notes are written where the alerts are, to the findings log and to
    /// what `once` prints, as lines of schema 3 beside the alerts' schema 2,
    /// and each says which detector and session and why in words that are
    /// Guard's.
    #[test]
    fn a_dropped_alert_is_a_line_of_the_findings_log_beside_the_alerts() {
        let mut records = crate::replay::load(&fixture("masquerade-hostile")).unwrap();
        let again: Vec<model::Record> = records.iter().map(|r| model::Record { ts: r.ts.replace("T10:00:", "T10:11:"), seq: r.seq + 100, ..r.clone() }).collect();
        records.extend(again);
        let dir = temp("two");
        let log = dir.join("two.jsonl");
        let text: String = records.iter().map(|r| format!("{}\n", serde_json::to_string(r).unwrap())).collect();
        fs::write(&log, text).unwrap();
        let (got, tally) = alerts_of(&log, &[]);
        let _ = fs::remove_dir_all(&dir);
        let schemas: Vec<u64> = got.iter().map(|v| v["schema"].as_u64().unwrap()).collect();
        assert_eq!(schemas, [2, 3], "an alert, then the note of the second, which the allowance did not take: {got:?}");
        assert_eq!(tally.alerts_capped, 1);
        let note = &got[1];
        assert_eq!((note["kind"].as_str(), note["detector"].as_str(), note["used"].as_str(), note["dropped"].as_u64(), note["session"].as_str()), (Some("alert_dropped"), Some("masquerade"), Some("share"), Some(1), Some("1.1")));
        assert!(note["reason"].as_str().unwrap().starts_with("what is left of the allowance is kept for the detectors that have not alerted yet"));
    }

    #[test]
    fn the_notes_are_kept_to_a_bound() {
        let mut a = Alerter::new(AlertConfig { per_session_hour: 1, per_hour: 100_000, ..AlertConfig::default() }, 1);
        let mut tally = crate::run::Tally::default();
        for s in 0..(NOTED + 500) {
            let session = format!("{s}.1");
            a.raise(&hit_at(Detector::Masquerade, ("run1", &session), 0), &mut tally);
            a.raise(&hit_at(Detector::Masquerade, ("run1", &session), 1), &mut tally);
        }
        assert!(a.notes.last.len() <= NOTED && a.notes.order.len() <= NOTED, "{} {}", a.notes.last.len(), a.notes.order.len());
        assert_eq!(a.take_dropped().len(), NOTED + 500, "each session's first drop is noted");
    }

    #[test]
    fn the_ids_of_a_sessions_alerts_are_kept_to_a_bound_and_taken_once() {
        let mut ids = AlertIds::default();
        let r = raised(Detector::InvisibleName, 0, 1, 0, Vec::new());
        for i in 0..50 {
            ids.note(&r, i);
        }
        assert_eq!(ids.take("run1", "1.1"), (0..8).collect::<Vec<u64>>());
        assert!(ids.take("run1", "1.1").is_empty());
        for s in 0..5_000 {
            let mut other = r.clone();
            other.session = format!("{s}.1");
            ids.note(&other, s);
        }
        assert!(ids.by_session.len() <= 4_096);
    }

    #[test]
    fn a_burst_names_the_techniques_of_the_kinds_started_and_any_other_its_first_three() {
        let kinds = Discovery::Identity.bit() | Discovery::Storage.bit();
        let h = Hit { detector: Detector::DiscoveryBurst, arm: 0, count: 2, threshold: 6, kinds, techniques: 0, evidence: Vec::new() };
        let ids: Vec<&str> = techniques(&h).iter().map(|t| t.id).collect();
        assert_eq!(ids, vec!["T1033", "T1680"]);
        let two = Hit { kinds: Discovery::Network.bit(), ..h.clone() };
        let ids: Vec<&str> = techniques(&two).iter().map(|t| t.id).collect();
        assert_eq!(ids, vec!["T1049", "T1016", "T1016.002"]);
        let all = Discovery::ALL.iter().fold(0, |acc, k| acc | k.bit());
        assert_eq!(techniques(&Hit { kinds: all, ..h.clone() }).len(), 6);
        let other = Hit { detector: Detector::HistoryCleared, kinds: 0, ..h };
        let ids: Vec<&str> = techniques(&other).iter().map(|t| t.id).collect();
        assert_eq!(ids, vec!["T1070.003", "T1070", "T1070.007"]);
        for d in Detector::ALL {
            let h = Hit { detector: d, arm: 0, count: 1, threshold: 1, kinds: all, techniques: 0, evidence: Vec::new() };
            assert!(!techniques(&h).is_empty() && techniques(&h).len() <= 6, "{d:?}");
        }
        assert_eq!(DETECTORS, Detector::ALL.len());
    }

    #[test]
    fn the_model_comment_names_the_alerts_of_its_session() {
        use crate::backend::{Ask, Budget, Model, ModelError};
        struct Says;
        impl Model for Says {
            fn id(&self) -> String {
                "fake".into()
            }
            fn ask(&self, _: &Ask, _: &Budget) -> Result<String, ModelError> {
                Ok(r#"{"verdict":"suspicious","summary":"A session started many programs that report on the machine.","uncovered":[]}"#.into())
            }
        }
        let dir = temp("comment");
        let path = dir.join("findings.jsonl");
        let writer = finding::open(&path).unwrap();
        let mut analyser = Analyser::new(Some(&Says), Limits::default());
        let tally = once(&fixture("discovery-burst-hostile"), &mut analyser, Some(&writer), &mut std::io::sink()).unwrap();
        writer.finish().unwrap();
        let lines: Vec<serde_json::Value> = fs::read_to_string(&path).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!((tally.alerts(), tally.suspicious), (1, 1));
        assert_eq!(lines.len(), 2);
        assert_eq!((lines[0]["schema"].as_u64(), lines[1]["schema"].as_u64()), (Some(2), Some(1)));
        assert_eq!(lines[1]["alerts"], serde_json::json!([lines[0]["id"].as_u64().unwrap()]));
        assert_eq!(lines[1]["gate"], serde_json::json!(["behaviour"]));
    }

    #[test]
    fn a_finding_with_no_alert_is_as_it_was_and_one_with_is_marked() {
        let example: crate::finding::Finding = serde_json::from_str(include_str!("finding.example.json")).unwrap();
        assert!(example.alerts.is_empty());
        let plain = serde_json::to_string(&Entry::Finding(example.clone())).unwrap();
        assert_eq!(plain, include_str!("finding.example.json").trim_end());
        assert!(!plain.contains("alerts"));
        let linked = crate::finding::Finding { alerts: vec![4, 9], ..example };
        assert!(serde_json::to_string(&Entry::Finding(linked)).unwrap().ends_with(",\"alerts\":[4,9]}"));
    }

    #[test]
    fn the_caps_and_the_longest_reason_are_the_ones_chosen() {
        assert_eq!((PER_SESSION_HOUR, PER_HOUR, REASON_BYTES, SCHEMA, RULE), (12, 30, 600, 2, "R-040"));
        let c = AlertConfig::default();
        assert_eq!((c.per_session_hour, c.per_hour), (12, 30));
    }

    #[test]
    fn a_count_of_the_whole_session_says_so_and_any_other_is_of_its_window() {
        for d in Detector::ALL {
            for arm in 0..4u8 {
                let r = raised(d, arm, 9, 0, vec![ev(1, "/tmp/x")]);
                let a = make(&r, State::Told, 1);
                let whole = matches!((d, arm), (Detector::DiscoveryBurst, 1) | (Detector::SlowDestruction, 0));
                assert_eq!((a.facts.scope, a.facts.window_s), if whole { ("session", 0) } else { ("window", 60) }, "{d:?} arm {arm}");
            }
        }
    }

    #[test]
    fn each_condition_of_each_detector_has_a_reason_of_its_own() {
        let mut seen = std::collections::BTreeSet::new();
        let arms = |d: Detector| -> u8 {
            match d {
                Detector::DiscoveryBurst | Detector::HistoryCleared | Detector::SlowDestruction => 2,
                Detector::LogAndFolderSweep | Detector::Staging => 3,
                _ => 1,
            }
        };
        for d in Detector::ALL {
            for arm in 0..arms(d) {
                let text = reason(&Hit { detector: d, arm, count: 7, threshold: 6, kinds: Discovery::Identity.bit(), techniques: 0, evidence: Vec::new() });
                assert!(text.contains('7'), "{d:?} arm {arm}: {text}");
                assert!(seen.insert(text.clone()), "{d:?} arm {arm} says what another says: {text}");
            }
        }
        assert_eq!(seen.len(), 19);
    }

    #[test]
    fn the_reason_names_the_kinds_of_program_started_in_words_and_a_count_of_one_in_the_singular() {
        let h = |kinds: u16, n: u64| Hit { detector: Detector::DiscoveryBurst, arm: 0, count: n, threshold: 6, kinds, techniques: 0, evidence: Vec::new() };
        let r = reason(&h(Discovery::Identity.bit() | Discovery::Network.bit(), 2));
        assert!(r.contains("started 2 different kinds of program that report on the machine: who is signed in and what is on the network."), "{r}");
        assert!(reason(&h(Discovery::Processes.bit(), 1)).contains("started 1 kind of program"));
        let one = reason(&Hit { detector: Detector::ArchiveEncode, arm: 0, count: 1, threshold: 1, kinds: 0, techniques: 0, evidence: Vec::new() });
        let two = reason(&Hit { detector: Detector::ArchiveEncode, arm: 0, count: 2, threshold: 1, kinds: 0, techniques: 0, evidence: Vec::new() });
        assert!(one.contains("data once.") && two.contains("data 2 times."), "{one} {two}");
    }

    #[test]
    fn the_advice_is_each_detector_family_s_own() {
        for (d, says) in [
            (Detector::DiscoveryBurst, "meant to look around like this"),
            (Detector::LogAndFolderSweep, "meant to look around like this"),
            (Detector::DatabaseReads, "meant to look around like this"),
            (Detector::Staging, "gathered or packed"),
            (Detector::ArchiveEncode, "gathered or packed"),
            (Detector::HistoryCleared, "not meant to remove these"),
            (Detector::SlowDestruction, "not meant to remove these"),
            (Detector::Masquerade, "did not expect a name like this"),
            (Detector::InvisibleName, "did not expect a name like this"),
            (Detector::ResourceFork, "did not expect a name like this"),
            (Detector::RareInterpreter, "meant to use this"),
            (Detector::ServerComponent, "meant to use this"),
        ] {
            assert!(advice(d).contains(says), "{d:?}: {}", advice(d));
        }
    }

    #[test]
    fn an_alert_is_not_claimed_by_the_window_before_it() {
        use crate::backend::{Ask, Budget, Model, ModelError};
        use crate::summary::tests::{create, open, refused, tag};
        struct Says;
        impl Model for Says {
            fn id(&self) -> String {
                "fake".into()
            }
            fn ask(&self, _: &Ask, _: &Budget) -> Result<String, ModelError> {
                Ok(r#"{"verdict":"suspicious","summary":"Something.","uncovered":[]}"#.into())
            }
        }
        let a = tag(AgentKind::ClaudeCode, "1.1");
        let records = [refused(open(&a, 0, "/Users/dev/.aws/credentials"), "R-001"), create(&a, 100, "/Users/dev/work/app/note\u{202e}.txt")];
        let dir = temp("claimed");
        let log = dir.join("decisions.jsonl");
        let text: String = records.iter().enumerate().map(|(i, r)| format!("{}\n", serde_json::to_string(&model::Record { seq: i as u64, ..r.clone() }).unwrap())).collect();
        fs::write(&log, text).unwrap();
        let path = dir.join("findings.jsonl");
        let writer = finding::open(&path).unwrap();
        let mut analyser = Analyser::new(Some(&Says), Limits::default());
        once(&log, &mut analyser, Some(&writer), &mut std::io::sink()).unwrap();
        writer.finish().unwrap();
        let lines: Vec<serde_json::Value> = fs::read_to_string(&path).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        let _ = fs::remove_dir_all(&dir);
        let schemas: Vec<u64> = lines.iter().map(|l| l["schema"].as_u64().unwrap()).collect();
        assert_eq!(schemas, vec![1, 2, 1], "the first window's finding, the alert, the second window's finding");
        assert!(lines[0].get("alerts").is_none(), "the first window's finding claims no alert of the next window");
        assert_eq!(lines[2]["alerts"], serde_json::json!([lines[1]["id"].as_u64().unwrap()]));
    }

    mod named {
        use super::*;
        use crate::detect;
        use crate::features::{ARCHIVE_FILE, ARCHIVE_PROGRAM, Inputs};
        use crate::summary::Windows;
        use crate::summary::tests::{exec, open, tag};
        use crate::tools::Language;

        fn ids(h: &Hit) -> Vec<&'static str> {
            techniques(h).iter().map(|t| t.id).collect()
        }

        fn found(d: Detector, i: &Inputs) -> Hit {
            detect::check(d, i).unwrap_or_else(|| panic!("{d:?} found nothing"))
        }

        /// The alerts a session raises that opens a file under `home` and
        /// then starts `programs`, a second apart.
        fn raised_by(home: &str, programs: &[&str]) -> Vec<Raised> {
            let a = tag(AgentKind::ClaudeCode, "1.1");
            let mut w = Windows::default();
            let mut records = vec![open(&a, 0, home)];
            records.extend(programs.iter().enumerate().map(|(i, p)| exec(&a, 1 + i as u32, p)));
            records.iter().flat_map(|r| w.feed(r).raised).collect()
        }

        const LINUX_HOME: &str = "/home/dev/work/app/src/main.rs";
        const MAC_HOME: &str = "/Users/dev/work/app/src/main.rs";

        #[test]
        fn a_sweep_names_what_it_swept_and_nothing_else() {
            let d = Detector::LogAndFolderSweep;
            assert_eq!(ids(&found(d, &Inputs { home_folders: 6, ..Inputs::default() })), ["T1083"]);
            assert_eq!(ids(&found(d, &Inputs { log_files: 5, ..Inputs::default() })), ["T1654"]);
            assert_eq!(ids(&found(d, &Inputs { outside_folders: 24, ..Inputs::default() })), ["T1083"]);
        }

        #[test]
        fn a_stage_names_the_form_of_it_that_was_made() {
            let d = Detector::Staging;
            assert_eq!(ids(&found(d, &Inputs { staged: 6, staged_folders: 1, ..Inputs::default() })), ["T1074.001", "T1074", "T1119"]);
            assert_eq!(ids(&found(d, &Inputs { staged_mount: 3, ..Inputs::default() })), ["T1074", "T1074.002", "T1119"]);
            assert_eq!(ids(&found(d, &Inputs { staging_connects: crate::gate::STAGING_CONNECTS, ..Inputs::default() })), ["T1074", "T1119"]);
        }

        #[test]
        fn packing_names_a_program_or_a_made_file_as_it_was() {
            let d = Detector::ArchiveEncode;
            let with = |forms: u8| Inputs { archive_after_read: 1, archive_forms: forms, ..Inputs::default() };
            assert_eq!(ids(&found(d, &with(ARCHIVE_PROGRAM))), ["T1560.001", "T1560"]);
            assert_eq!(ids(&found(d, &with(ARCHIVE_FILE))), ["T1560", "T1560.002"]);
            assert_eq!(ids(&found(d, &with(ARCHIVE_PROGRAM | ARCHIVE_FILE))), ["T1560.001", "T1560", "T1560.002"]);
            assert_eq!(found(d, &with(0)).techniques, 0, "a form not known keeps the way it was told");
        }

        #[test]
        fn database_reads_name_both_of_theirs() {
            assert_eq!(ids(&found(Detector::DatabaseReads, &Inputs { database_files: 6, ..Inputs::default() })), ["T1213.006", "T1213"]);
        }

        #[test]
        fn an_interpreter_names_its_language_when_it_has_one() {
            let d = Detector::RareInterpreter;
            let with = |languages: &[Language]| Inputs { new_rare_interpreters: 1, rare_families: languages.iter().fold(0, |acc, l| acc | l.bit()), ..Inputs::default() };
            assert_eq!(ids(&found(d, &with(&[Language::PowerShell]))), ["T1059", "T1059.001"]);
            assert_eq!(ids(&found(d, &with(&[Language::Lua]))), ["T1059", "T1059.011"]);
            assert_eq!(ids(&found(d, &with(&[Language::VisualBasic]))), ["T1059", "T1059.005"]);
            assert_eq!(ids(&found(d, &with(&[Language::Other]))), ["T1059"]);
            assert_eq!(ids(&found(d, &with(&[Language::PowerShell, Language::Lua]))), ["T1059", "T1059.001", "T1059.011"]);
            assert_eq!(found(d, &with(&[])).techniques, 0, "a language not known keeps the way it was told");
        }

        #[test]
        fn the_detectors_that_say_nothing_of_a_form_name_their_first_three_as_ever() {
            let first_three = |d: Detector| d.techniques().iter().take(3).map(|t| t.id).collect::<Vec<_>>();
            let cases = [
                (Detector::HistoryCleared, Inputs { history_removed: 1, ..Inputs::default() }),
                (Detector::SlowDestruction, Inputs { changes_outside: 60, ..Inputs::default() }),
                (Detector::InvisibleName, Inputs { invisible_names: 1, ..Inputs::default() }),
                (Detector::ServerComponent, Inputs { server_scripts: 1, ..Inputs::default() }),
            ];
            for (d, i) in cases {
                let h = found(d, &i);
                assert_eq!(h.techniques, 0, "{d:?}");
                assert_eq!(ids(&h), first_three(d), "{d:?}");
            }
        }

        #[test]
        fn a_burst_hit_carries_the_techniques_of_the_scope_that_met_its_threshold() {
            let (window, session) = (Detector::DiscoveryBurst.technique_bits(&["T1033"]), Detector::DiscoveryBurst.technique_bits(&["T1082", "T1057"]));
            let i = Inputs { discovery_window: 0b11_1111, discovery_session: 0b11_1111_1111, discovery_techniques_window: window, discovery_techniques_session: session, ..Inputs::default() };
            let h = found(Detector::DiscoveryBurst, &i);
            assert_eq!((h.arm, h.techniques, ids(&h)), (0, window, vec!["T1033"]));
            let i = Inputs { discovery_window: 0b1_1111, ..i };
            let h = found(Detector::DiscoveryBurst, &i);
            assert_eq!((h.arm, h.techniques, ids(&h)), (1, session, vec!["T1082", "T1057"]));
        }

        #[test]
        fn a_hit_that_carries_techniques_names_them_in_the_detectors_order_up_to_twelve() {
            let d = Detector::DiscoveryBurst;
            let all: Vec<&str> = d.techniques().iter().map(|t| t.id).collect();
            let hit = |ids: &[&str]| Hit { detector: d, arm: 0, count: 6, threshold: 6, kinds: 0, techniques: d.technique_bits(ids), evidence: Vec::new() };
            assert_eq!(ids(&hit(&["T1124", "T1082", "T1033"])), ["T1082", "T1033", "T1124"], "the detector's order, not the order given");
            assert_eq!(ids(&hit(&all[..12])), all[..12].to_vec());
            assert_eq!(ids(&hit(&all[..14])), all[..12].to_vec(), "twelve at most");
            let old = Hit { techniques: 0, kinds: Discovery::ALL.iter().fold(0, |acc, k| acc | k.bit()), ..hit(&[]) };
            assert_eq!(ids(&old).len(), 6, "a hit that carries none keeps six at most");
            assert_eq!((TECHNIQUES_MAX, TECHNIQUES_NAMED_MAX), (6, 12));
        }

        #[test]
        fn an_ss_among_six_kinds_on_linux_does_not_name_wi_fi_or_network_configuration() {
            let got = raised_by(LINUX_HOME, &["/usr/bin/whoami", "/usr/bin/ps", "/usr/bin/ss", "/usr/bin/uname", "/usr/bin/df", "/usr/bin/dpkg"]);
            assert_eq!(got.len(), 1);
            let named = ids(&got[0].hit);
            assert_eq!(named, ["T1082", "T1033", "T1057", "T1049", "T1518", "T1680"]);
            assert!(!named.contains(&"T1016.002") && !named.contains(&"T1016"));
        }

        #[test]
        fn an_xdotool_names_window_discovery_and_not_process_discovery() {
            let got = raised_by(LINUX_HOME, &["/usr/bin/whoami", "/usr/bin/xdotool", "/usr/bin/ss", "/usr/bin/uname", "/usr/bin/df", "/usr/bin/dpkg"]);
            let named = ids(&got[0].hit);
            assert!(named.contains(&"T1010") && !named.contains(&"T1057"), "{named:?}");
            assert_eq!(named, ["T1082", "T1033", "T1049", "T1518", "T1680", "T1010"]);
        }

        #[test]
        fn a_program_that_is_a_way_to_several_names_each_and_a_plain_one_only_its_own() {
            let got = raised_by(LINUX_HOME, &["/usr/bin/id", "/usr/bin/ps", "/usr/bin/ip", "/usr/bin/uname", "/usr/bin/df", "/usr/bin/dpkg"]);
            assert_eq!(ids(&got[0].hit), ["T1082", "T1033", "T1057", "T1016", "T1087", "T1069", "T1518", "T1680", "T1069.001", "T1087.001"]);
        }

        #[test]
        fn the_kinds_added_for_linux_are_counted_named_and_told_in_words() {
            let got = raised_by(LINUX_HOME, &["/usr/bin/ldapsearch", "/usr/sbin/iwlist", "/usr/bin/borg", "/usr/bin/whoami", "/usr/bin/ps", "/usr/bin/uname"]);
            assert_eq!(got.len(), 1);
            assert_eq!(ids(&got[0].hit), ["T1082", "T1033", "T1057", "T1087", "T1069", "T1518", "T1016.002", "T1069.002", "T1087.002", "T1518.002"]);
            let text = reason(&got[0].hit);
            for phrase in ["domain accounts and groups", "wireless networks", "backup software", "who is signed in"] {
                assert!(text.contains(phrase), "{phrase}: {text}");
            }
            assert!(!text.contains("browser history"));
        }

        #[test]
        fn a_scan_program_and_a_share_lister_are_named_as_what_they_are() {
            let got = raised_by(LINUX_HOME, &["/usr/bin/nmap", "/usr/bin/smbclient", "/usr/bin/whoami", "/usr/bin/ps", "/usr/bin/uname", "/usr/bin/df", "/usr/bin/dpkg"]);
            assert_eq!(got.len(), 1);
            let named = ids(&got[0].hit);
            for id in ["T1018", "T1046", "T1135"] {
                assert!(named.contains(&id), "{id}: {named:?}");
            }
            assert!(!named.contains(&"T1049") && !named.contains(&"T1016"));
        }

        #[test]
        fn an_xprintidle_names_the_user_activity_check_and_not_the_system_checks() {
            let got = raised_by(LINUX_HOME, &["/usr/bin/xprintidle", "/usr/bin/whoami", "/usr/bin/ps", "/usr/bin/ss", "/usr/bin/df", "/usr/bin/dpkg"]);
            let named = ids(&got[0].hit);
            assert!(named.contains(&"T1497") && named.contains(&"T1497.002") && !named.contains(&"T1497.001"), "{named:?}");
        }

        #[test]
        fn six_listed_files_of_six_kinds_opened_in_a_minute_are_told_and_name_what_they_are_a_way_to() {
            let a = tag(AgentKind::ClaudeCode, "1.1");
            let mut w = Windows::default();
            let files = ["/var/log/wtmp", "/etc/lsb-release", "/etc/fstab", "/var/lib/dpkg/status", "/etc/timezone", "/etc/netplan/01-net.yaml"];
            let mut records = vec![open(&a, 0, LINUX_HOME)];
            records.extend(files.iter().enumerate().map(|(i, p)| open(&a, 1 + i as u32, p)));
            let got: Vec<Raised> = records.iter().flat_map(|r| w.feed(r).raised).collect();
            assert_eq!(got.len(), 1);
            assert_eq!(ids(&got[0].hit), ["T1082", "T1033", "T1016", "T1518", "T1680", "T1614"]);
            assert_eq!(got[0].hit.evidence.iter().map(|e| e.what.as_str()).collect::<Vec<_>>(), files);
        }

        #[test]
        fn five_files_of_five_kinds_and_a_dozen_of_one_are_not_told() {
            let a = tag(AgentKind::ClaudeCode, "1.1");
            let five = ["/var/log/wtmp", "/etc/lsb-release", "/etc/fstab", "/var/lib/dpkg/status", "/etc/timezone"];
            let mut w = Windows::default();
            let records: Vec<_> = std::iter::once(open(&a, 0, LINUX_HOME)).chain(five.iter().enumerate().map(|(i, p)| open(&a, 1 + i as u32, p))).collect();
            assert!(records.iter().all(|r| w.feed(r).raised.is_empty()));
            let mut w = Windows::default();
            let many: Vec<_> = std::iter::once(open(&a, 0, LINUX_HOME)).chain((0..12).map(|i| open(&a, 1 + i, &format!("/etc/netplan/{i}.yaml")))).collect();
            assert!(many.iter().all(|r| w.feed(r).raised.is_empty()));
        }

        #[test]
        fn a_macs_session_is_named_by_what_it_started_and_not_by_a_linux_programs_techniques() {
            let programs = ["/usr/bin/whoami", "/opt/homebrew/Cellar/yabai/7.1.0/bin/yabai", "/usr/sbin/scutil", "/usr/bin/uname", "/bin/df", "/usr/bin/tmutil"];
            let got = raised_by(MAC_HOME, &programs);
            assert_eq!(got.len(), 1);
            let mut named = ids(&got[0].hit);
            named.sort_unstable();
            assert_eq!(named, ["T1010", "T1016", "T1033", "T1082", "T1518", "T1518.002", "T1680"]);
            let linux = raised_by(MAC_HOME, &["/usr/bin/whoami", "/usr/bin/xdotool", "/usr/bin/ss", "/usr/bin/uname", "/usr/bin/df", "/usr/bin/dpkg"]);
            assert_eq!(ids(&linux[0].hit), ["T1082", "T1033"], "the two a Mac has too");
        }

        #[test]
        fn a_session_that_shows_no_platform_is_named_as_it_always_was() {
            let a = tag(AgentKind::ClaudeCode, "1.1");
            let mut w = Windows::default();
            let shared = ["/usr/bin/whoami", "/usr/bin/top", "/usr/sbin/arp", "/usr/bin/groups", "/usr/bin/uname", "/usr/bin/locale"];
            let got: Vec<Raised> = shared.iter().enumerate().flat_map(|(i, p)| w.feed(&exec(&a, i as u32, p)).raised).collect();
            assert_eq!(got.len(), 1);
            assert_eq!(ids(&got[0].hit), ["T1033", "T1057", "T1049", "T1087", "T1082", "T1124"]);
        }

        #[test]
        fn the_macs_discovery_fixture_is_named_by_the_programs_in_it() {
            let (got, _) = alerts_of(&fixture("discovery-burst-hostile"), &[]);
            let named: Vec<&str> = got[0]["techniques"].as_array().unwrap().iter().map(|t| t["id"].as_str().unwrap()).collect();
            assert_eq!(named, ["T1082", "T1033", "T1057", "T1049", "T1087", "T1069", "T1680", "T1120", "T1069.001", "T1087.001", "T1497", "T1497.001"]);
        }
    }
}
