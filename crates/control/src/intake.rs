//! What both daemons do alike with an analyser's alert once they know its
//! caller is root outside every session: the cap on how many they offer, the
//! block each makes, and the counts `status` gives.
//!
//! The analyser keeps its own caps (30 an hour, 12 for a session); these are
//! the daemon's, higher than those, so that an analyser that works as built
//! never meets them and one that has been taken over, or runs away, cannot
//! fill the feed. An alert past a cap is counted and refused, never queued.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::alert::{self, Alert};
use crate::protocol::{AnalyserStatus, Block, Outcome, Reply, Request};

/// The most alerts offered in an hour, and for one session.
pub const PER_HOUR: usize = 60;
pub const PER_SESSION_HOUR: usize = 24;
/// The most sessions whose alert times are kept; past it the table starts
/// again, which can let a few more through for one session but never more
/// than [`PER_HOUR`] in all.
pub const SESSIONS_CAPPED: usize = 1_024;
/// Said of a request from any other caller.
pub const NOT_ROOT_OUTSIDE: &str = "analyser is answered only to root, outside every session";
/// Said of an alert past a cap.
pub const CAPPED: &str = "too many alerts this hour; this one was counted and not offered";
/// What a block of an alert says it is about, in words.
pub const WHAT: &str = "what a session did, judged by the analyser";

const HOUR_MS: u64 = 3_600_000;

/// The most of the findings log read, from its end, to count the alerts the
/// analyser did not write, and the longest line of it read.
pub const DROPPED_BYTES: u64 = 1 << 20;
const DROPPED_LINE: usize = 16 * 1024;
/// How long a count read from the findings log stands before it is read again.
const DROPPED_EVERY: Duration = Duration::from_secs(30);

/// How the last bytes of the findings log are read: by `trust::read_trusted_tail`
/// in a daemon, which reads only a file that only root can have written.
pub type Tail = fn(&Path, u64) -> Result<Vec<u8>, String>;

/// How the analyser's configuration is read: by `trust::read_trusted` in a
/// daemon, which reads only a file that only root can have written.
pub type Config = fn(&Path, u64) -> Result<String, String>;

/// The most of the analyser's configuration read.
const CONFIG_BYTES: u64 = 64 * 1024;

/// Where the detectors' states are read from, and what was read.
#[derive(Debug)]
struct Settings {
    path: PathBuf,
    read: Config,
    last: Mutex<Option<(Instant, Vec<String>)>>,
}

/// The detectors, in the order of [`alert::DETECTORS`], that `text`, an
/// analyser's configuration, sets to `told` or `hold`. A configuration that
/// is not what it should be names none.
pub fn told_in(text: &str) -> Vec<String> {
    #[derive(serde::Deserialize)]
    struct Configuration {
        detectors: Option<HashMap<String, String>>,
    }
    let Ok(c) = serde_json::from_str::<Configuration>(text) else { return Vec::new() };
    let set = c.detectors.unwrap_or_default();
    alert::DETECTORS.iter().filter(|d| set.get(**d).is_some_and(|s| s == "told" || s == "hold")).map(|d| (*d).to_owned()).collect()
}

/// Where the analyser's findings are read from, and what was counted: the
/// alerts it did not write, and those on programs outside every session.
#[derive(Debug)]
struct Notes {
    path: PathBuf,
    read: Tail,
    last: Mutex<Option<(Instant, [u64; 2])>>,
}

/// The alerts the notes in `text`, the end of a findings log, stand for: the
/// sum of `dropped` of each line of schema 3 and kind `alert_dropped`. A line
/// past [`DROPPED_LINE`] bytes or of another shape counts nothing.
pub fn dropped_in(text: &[u8]) -> u64 {
    #[derive(serde::Deserialize)]
    struct Note {
        schema: u32,
        kind: String,
        dropped: u64,
    }
    let mut total = 0u64;
    for line in text.split(|b| *b == b'\n') {
        if line.len() > DROPPED_LINE || !line.windows(13).any(|w| w == b"alert_dropped") {
            continue;
        }
        if let Ok(n) = serde_json::from_slice::<Note>(line)
            && n.schema == 3
            && n.kind == "alert_dropped"
        {
            total = total.saturating_add(n.dropped);
        }
    }
    total
}

/// The alerts on programs outside every session in `text`, the end of a
/// findings log, by their schema, kind and detector. A line past
/// [`DROPPED_LINE`] bytes or of another shape counts nothing.
pub fn outside_in(text: &[u8]) -> u64 {
    #[derive(serde::Deserialize)]
    struct Found {
        schema: u32,
        kind: String,
        detector: String,
    }
    let found = |line: &[u8]| serde_json::from_slice::<Found>(line).is_ok_and(|f| f.schema == alert::SCHEMA_OUTSIDE && f.kind == alert::KIND_OUTSIDE && alert::is_outside_detector(&f.detector));
    let kind = alert::KIND_OUTSIDE.as_bytes();
    text.split(|b| *b == b'\n').filter(|line| line.len() <= DROPPED_LINE && line.windows(kind.len()).any(|w| w == kind) && found(line)).count() as u64
}

/// What the daemon has done with the analyser's requests since it started.
#[derive(Debug, Default)]
pub struct Counts {
    pub offered: AtomicU64,
    pub capped: AtomicU64,
    pub refused: AtomicU64,
    pub held: AtomicU64,
    pub would_hold: AtomicU64,
    pub spent: AtomicU64,
}

#[derive(Debug, Default)]
struct Rate {
    hour: VecDeque<u64>,
    sessions: HashMap<String, VecDeque<u64>>,
}

impl Rate {
    fn admit(&mut self, session: &str, now: u64) -> bool {
        let since = now.saturating_sub(HOUR_MS);
        while self.hour.front().is_some_and(|t| *t <= since) {
            self.hour.pop_front();
        }
        if self.hour.len() >= PER_HOUR {
            return false;
        }
        if !self.sessions.contains_key(session) && self.sessions.len() >= SESSIONS_CAPPED {
            self.sessions.clear();
        }
        let times = self.sessions.entry(session.to_owned()).or_default();
        while times.front().is_some_and(|t| *t <= since) {
            times.pop_front();
        }
        if times.len() >= PER_SESSION_HOUR {
            return false;
        }
        times.push_back(now);
        self.hour.push_back(now);
        true
    }
}

/// The analyser's alerts as a daemon takes them.
#[derive(Debug, Default)]
pub struct Intake {
    rate: Mutex<Rate>,
    pub counts: Counts,
    /// How a request to pause a session is set to be answered, as `status`
    /// says it: `off`, `told` or `paused`, and the detectors listed.
    action: String,
    detectors: Vec<String>,
    notes: Option<Notes>,
    level: String,
    settings: Option<Settings>,
}

/// The block an alert is offered as: of event `analyser` under R-040, told,
/// of the account the session runs as, never to a session.
pub fn block(a: &Alert, ts: &str, unix_ms: u64) -> Block {
    Block {
        seq: 0,
        ts: ts.to_owned(),
        unix_ms,
        event: alert::EVENT.to_owned(),
        outcome: Outcome::Told,
        rule: alert::ALERT_RULE.to_owned(),
        what: WHAT.to_owned(),
        credential: alert::CREDENTIAL.to_owned(),
        tier: 1,
        file: String::new(),
        alias_of: None,
        device: None,
        inode: None,
        process: "guard-analyse".to_owned(),
        pid: 0,
        auid: a.uid,
        euid: a.uid,
        signing_id: None,
        team_id: None,
        platform: false,
        cdhash: None,
        cs_flags: None,
        session: a.session.clone(),
        kind: a.kind,
        root_actor: false,
        detail: None,
        outer: None,
        canary: None,
        tripwire: None,
        analyser: Some(a.note()),
    }
}

/// Said to a request that a session be paused, until the setting allows it.
pub const HOLD_OFF: &str = "Guard is not set to pause a session at the analyser's request";

impl Intake {
    pub fn new() -> Intake {
        Intake::default()
    }

    /// An intake that says, in `status`, how a request to pause a session is
    /// set to be answered.
    pub fn with_setting(action: &str, detectors: Vec<String>) -> Intake {
        Intake { action: action.to_owned(), detectors, ..Intake::default() }
    }

    /// An intake that also says, in `status`, how many alerts the analyser did
    /// not write, from the notes it makes in the findings log at `path`.
    pub fn counting_dropped_in(mut self, path: impl Into<PathBuf>, read: Tail) -> Intake {
        self.notes = Some(Notes { path: path.into(), read, last: Mutex::new(None) });
        self
    }

    /// An intake that says the decision log's level in `status`.
    pub fn logging_at(mut self, level: &str) -> Intake {
        self.level = level.to_owned();
        self
    }

    /// An intake that also says, in `status`, which detectors the analyser's
    /// configuration at `path` sets to told or hold.
    pub fn reading_detectors_in(mut self, path: impl Into<PathBuf>, read: Config) -> Intake {
        self.settings = Some(Settings { path: path.into(), read, last: Mutex::new(None) });
        self
    }

    /// The detectors set to told or hold, read at most every [`DROPPED_EVERY`].
    fn told(&self) -> Vec<String> {
        let Some(s) = &self.settings else { return Vec::new() };
        let mut last = s.last.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((at, told)) = &*last
            && at.elapsed() < DROPPED_EVERY
        {
            return told.clone();
        }
        let told = (s.read)(&s.path, CONFIG_BYTES).map_or_else(|_| Vec::new(), |text| told_in(&text));
        *last = Some((Instant::now(), told.clone()));
        told
    }

    /// The alerts the findings log's notes say were not written, and its alerts
    /// on programs outside every session, read from its end at most every
    /// [`DROPPED_EVERY`], and none if there is no log to read or it cannot be.
    fn noted(&self) -> [u64; 2] {
        let Some(n) = &self.notes else { return [0; 2] };
        let mut last = n.last.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((at, count)) = *last
            && at.elapsed() < DROPPED_EVERY
        {
            return count;
        }
        let count = (n.read)(&n.path, DROPPED_BYTES).map_or([0; 2], |text| [dropped_in(&text), outside_in(&text)]);
        *last = Some((Instant::now(), count));
        count
    }

    pub fn held(&self) {
        self.counts.held.fetch_add(1, Ordering::Relaxed);
    }

    pub fn would_hold(&self) {
        self.counts.would_hold.fetch_add(1, Ordering::Relaxed);
    }

    pub fn spent(&self) {
        self.counts.spent.fetch_add(1, Ordering::Relaxed);
    }

    /// What a daemon does with an `analyser` request from a caller that is
    /// or is not root outside every session: the block to offer for an alert
    /// it takes, or the reply to give for anything else. Every refusal is
    /// counted. A request to pause a session is refused until the setting
    /// allows one.
    pub fn request(&self, caller_root_outside: bool, req: &Request, ts: &str, unix_ms: u64) -> Result<Block, Box<Reply>> {
        let refused = |why: &str| {
            self.refuse();
            Err(Box::new(Reply::Error { error: why.to_owned() }))
        };
        if !caller_root_outside {
            return refused(NOT_ROOT_OUTSIDE);
        }
        match (&req.alert, &req.hold) {
            (Some(a), None) => self.take(a, ts, unix_ms).ok_or_else(|| Box::new(Reply::Error { error: CAPPED.to_owned() })),
            (None, Some(_)) => refused(HOLD_OFF),
            _ => refused("analyser needs one alert or one hold request"),
        }
    }

    /// An alert from root outside every session, already checked whole:
    /// the block to offer, or none if a cap is reached. Either is counted.
    pub fn take(&self, a: &Alert, ts: &str, unix_ms: u64) -> Option<Block> {
        let admitted = self.rate.lock().unwrap_or_else(std::sync::PoisonError::into_inner).admit(&a.session, unix_ms);
        if admitted {
            self.counts.offered.fetch_add(1, Ordering::Relaxed);
            Some(block(a, ts, unix_ms))
        } else {
            self.counts.capped.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    /// A request refused, for whatever reason.
    pub fn refuse(&self) {
        self.counts.refused.fetch_add(1, Ordering::Relaxed);
    }

    /// Count what a request to pause a session came to, from the reply a
    /// daemon whose worker answers it gives.
    pub fn count_hold(&self, reply: &Reply) {
        match reply {
            Reply::Analysed { heard: crate::protocol::Heard::Paused { .. } } => self.held(),
            Reply::Analysed { heard: crate::protocol::Heard::WouldPause } => self.would_hold(),
            Reply::Analysed { heard: crate::protocol::Heard::BudgetSpent } => self.spent(),
            _ => self.refuse(),
        }
    }

    /// What `status` says of the alerts.
    pub fn status(&self) -> AnalyserStatus {
        let c = &self.counts;
        let [dropped, outside] = self.noted();
        AnalyserStatus {
            action: if self.action.is_empty() { "off".to_owned() } else { self.action.clone() },
            detectors: self.detectors.clone(),
            offered: c.offered.load(Ordering::Relaxed),
            capped: c.capped.load(Ordering::Relaxed),
            refused: c.refused.load(Ordering::Relaxed),
            held: c.held.load(Ordering::Relaxed),
            would_hold: c.would_hold.load(Ordering::Relaxed),
            spent: c.spent.load(Ordering::Relaxed),
            dropped,
            outside,
            log_level: self.level.clone(),
            told: self.told(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert::sample;

    fn alert_of(session: &str) -> Alert {
        Alert { session: session.into(), ..sample::alert() }
    }

    #[test]
    fn an_alert_becomes_a_told_block_of_the_analysers_for_its_account_alone() {
        let a = sample::alert();
        let b = block(&a, "2026-12-18T10:00:00.000000Z", 7);
        assert_eq!((b.event.as_str(), b.rule.as_str(), b.outcome, b.credential.as_str()), ("analyser", "R-040", Outcome::Told, "analyser"));
        assert_eq!((b.auid, b.euid, b.session.as_str(), b.kind), (501, 501, "950.1", a.kind));
        assert_eq!((b.file.as_str(), b.pid, b.seq, b.unix_ms), ("", 0, 0, 7));
        assert_eq!(b.analyser, Some(a.note()));
        assert!(b.hidden_from_sessions());
        assert!(!b.refused(), "told, not refused");
        let line = serde_json::to_string(&b).unwrap();
        assert!(!line.contains("whoami"), "no path of the evidence is in the block: {line}");
    }

    #[test]
    fn an_account_other_than_the_sessions_is_never_named_by_the_block() {
        let mut a = sample::alert();
        a.uid = 502;
        let b = block(&a, "t", 1);
        assert_eq!((b.auid, b.euid), (502, 502));
    }

    #[test]
    fn the_hourly_cap_holds_across_sessions_and_the_hour_slides() {
        let i = Intake::new();
        for n in 0..PER_HOUR {
            assert!(i.take(&alert_of(&format!("s{n}")), "t", 1_000 + n as u64).is_some(), "{n}");
        }
        assert!(i.take(&alert_of("fresh"), "t", 2_000).is_none(), "the 61st");
        assert!(i.take(&alert_of("fresh"), "t", 1_000 + HOUR_MS).is_some(), "the oldest has left the hour");
        let s = i.status();
        assert_eq!((s.offered, s.capped), (PER_HOUR as u64 + 1, 1));
    }

    #[test]
    fn a_sessions_cap_holds_apart_from_the_others() {
        let i = Intake::new();
        for n in 0..PER_SESSION_HOUR {
            assert!(i.take(&alert_of("one"), "t", 10 + n as u64).is_some(), "{n}");
        }
        assert!(i.take(&alert_of("one"), "t", 100).is_none(), "its 25th");
        assert!(i.take(&alert_of("two"), "t", 100).is_some(), "another session's");
        assert!(i.take(&alert_of("one"), "t", 10 + HOUR_MS).is_some(), "after its first has left the hour");
    }

    #[test]
    fn the_sessions_table_is_bounded_and_never_lets_more_than_the_hourly_cap_through() {
        let i = Intake::new();
        let mut taken = 0;
        for n in 0..(SESSIONS_CAPPED * 2) {
            if i.take(&alert_of(&format!("s{n}")), "t", 5).is_some() {
                taken += 1;
            }
        }
        assert_eq!(taken, PER_HOUR);
        assert!(i.rate.lock().unwrap().sessions.len() <= SESSIONS_CAPPED);
    }

    fn note(schema: u32, kind: &str, dropped: u64) -> String {
        format!(r#"{{"schema":{schema},"kind":"{kind}","ts":"2026-12-19T10:00:00.000000Z","run":"r","session":"1.1","detector":"masquerade","used":"share","reason":"x","dropped":{dropped}}}"#)
    }

    fn tail_of(path: &Path, max: u64) -> Result<Vec<u8>, String> {
        let all = std::fs::read(path).map_err(|e| e.to_string())?;
        Ok(all[all.len().saturating_sub(max as usize)..].to_vec())
    }

    /// The analyser's notes of alerts it did not write are counted from the
    /// findings log, by their schema and kind alone, whatever else is there.
    #[test]
    fn the_notes_of_dropped_alerts_in_the_findings_log_are_counted_in_the_status() {
        let text = [
            note(3, "alert_dropped", 4),
            r#"{"schema":2,"rule":"R-040","detector":"staging","state":"told"}"#.to_owned(),
            note(2, "alert_dropped", 100),
            note(3, "something_else", 100),
            note(3, "alert_dropped", 2),
            "not json alert_dropped".to_owned(),
            r#"{"schema":3,"kind":"alert_dropped","dropped":"many"}"#.to_owned(),
            r#"{"schema":3,"kind":"alert_dropped","dropped":-1}"#.to_owned(),
        ]
        .join("\n");
        assert_eq!(dropped_in(text.as_bytes()), 6);
        assert_eq!(dropped_in(b""), 0);
        assert_eq!(dropped_in(format!("{}\n{}", note(3, "alert_dropped", u64::MAX), note(3, "alert_dropped", 9)).as_bytes()), u64::MAX, "added without overflow");
        let dir = std::env::temp_dir().join(format!("intake-dropped-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("findings.jsonl");
        std::fs::write(&path, &text).unwrap();
        let i = Intake::new().counting_dropped_in(&path, tail_of);
        assert_eq!(i.status().dropped, 6);
        std::fs::write(&path, format!("{text}\n{}", note(3, "alert_dropped", 50))).unwrap();
        assert_eq!(i.status().dropped, 6, "read again after half a minute, not at each status");
        let fresh = Intake::new().counting_dropped_in(&path, tail_of);
        assert_eq!(fresh.status().dropped, 56);
        assert_eq!(Intake::new().counting_dropped_in(dir.join("none.jsonl"), tail_of).status().dropped, 0, "no log: none");
        assert_eq!(Intake::new().status().dropped, 0, "no log named: none");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The alerts of what programs did outside every session are counted from
    /// the same log, by their schema, kind and detector alone.
    #[test]
    fn the_alerts_of_what_was_found_outside_every_session_are_counted_in_the_status() {
        let line = |schema: u32, kind: &str, detector: &str| format!(r#"{{"schema":{schema},"kind":"{kind}","id":1,"detector":"{detector}","state":"shadow","later":1}}"#);
        let text = [
            line(4, "outside_alert", "credential_sweep"),
            line(4, "outside_alert", "startup_entry"),
            line(5, "outside_alert", "credential_sweep"),
            line(4, "something_else", "credential_sweep"),
            line(4, "outside_alert", "another"),
            note(3, "alert_dropped", 4),
            "not json outside_alert".to_owned(),
            r#"{"schema":2,"rule":"R-040","evidence":[{"what":"/tmp/outside_alert"}]}"#.to_owned(),
        ]
        .join("\n");
        assert_eq!(outside_in(text.as_bytes()), 2);
        assert_eq!(outside_in(b""), 0);
        // A line is read to a length, as it was counted before it was parsed.
        let of = |length: usize| {
            let one = line(4, "outside_alert", "credential_sweep");
            let short = one.len() + r#","pad":"""#.len();
            format!(r#"{},"pad":"{}"}}"#, &one[..one.len() - 1], "a".repeat(length - short))
        };
        assert_eq!((of(DROPPED_LINE).len(), outside_in(of(DROPPED_LINE).as_bytes()), outside_in(of(DROPPED_LINE + 1).as_bytes())), (DROPPED_LINE, 1, 0));
        let dir = std::env::temp_dir().join(format!("intake-outside-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("findings.jsonl");
        std::fs::write(&path, &text).unwrap();
        let s = Intake::new().counting_dropped_in(&path, tail_of).status();
        assert_eq!((s.outside, s.dropped), (2, 4));
        assert_eq!(Intake::new().status().outside, 0, "no log named: none");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_detectors_set_to_told_or_hold_are_read_from_the_analysers_configuration() {
        let text = r#"{"version": 1, "detectors": {"staging": "told", "masquerade": "hold", "history_cleared": "shadow", "resource_fork": "off", "not_a_detector": "told", "invisible_name": "Told"}, "push": true}"#;
        assert_eq!(told_in(text), ["staging", "masquerade"], "in the daemon's own order, told and hold alone, known detectors alone");
        assert!(told_in(r#"{"version": 1}"#).is_empty() && told_in(r#"{"version": 1, "detectors": {}}"#).is_empty());
        assert!(told_in("not json").is_empty() && told_in(r#"{"detectors": ["staging"]}"#).is_empty() && told_in("").is_empty());
        let dir = std::env::temp_dir().join(format!("intake-told-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("analyse.json");
        std::fs::write(&path, text).unwrap();
        fn read(p: &Path, max: u64) -> Result<String, String> {
            let t = std::fs::read_to_string(p).map_err(|e| e.to_string())?;
            if t.len() as u64 > max { Err("too long".into()) } else { Ok(t) }
        }
        let i = Intake::new().logging_at("sessions").reading_detectors_in(&path, read);
        let s = i.status();
        assert_eq!((s.log_level.as_str(), s.told.as_slice()), ("sessions", &["staging".to_owned(), "masquerade".to_owned()][..]));
        std::fs::write(&path, r#"{"detectors": {"database_reads": "told"}}"#).unwrap();
        assert_eq!(i.status().told, ["staging", "masquerade"], "read again after half a minute, not at each status");
        assert_eq!(Intake::new().reading_detectors_in(&path, read).status().told, ["database_reads"]);
        assert!(Intake::new().reading_detectors_in(dir.join("none.json"), read).status().told.is_empty(), "no file: none");
        assert_eq!(Intake::new().status().log_level, "", "a daemon that did not say");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_findings_log_of_hostile_lines_is_counted_in_bounded_time() {
        let bound = if cfg!(debug_assertions) { Duration::from_secs(5) } else { Duration::from_millis(200) };
        let long = format!(r#"{{"schema":3,"kind":"alert_dropped","dropped":1,"pad":"{}"}}"#, "x".repeat(2 << 20));
        let many = std::iter::repeat_n(note(3, "alert_dropped", 1), 10_000).collect::<Vec<_>>().join("\n");
        let noise = "alert_dropped ".repeat(70_000);
        for (text, want) in [(long, 0), (many, 10_000), (noise, 0)] {
            let start = Instant::now();
            assert_eq!(dropped_in(text.as_bytes()), want);
            assert!(start.elapsed() < bound, "{:?} for {} bytes", start.elapsed(), text.len());
        }
    }

    #[test]
    fn a_refusal_is_counted_and_the_counts_read_back_in_the_status() {
        let i = Intake::new();
        i.refuse();
        i.refuse();
        assert_eq!(i.status().refused, 2);
        assert_eq!(i.status().offered, 0);
    }

    #[test]
    fn the_daemons_caps_are_as_documented() {
        assert_eq!((PER_HOUR, PER_SESSION_HOUR, SESSIONS_CAPPED), (60, 24, 1_024));
    }

    fn request(alert: Option<Alert>, hold: Option<crate::alert::HoldAsk>) -> Request {
        Request { alert, hold, ..Request::new(crate::protocol::Op::Analyser) }
    }

    #[test]
    fn only_root_outside_every_session_is_taken_and_every_refusal_is_counted() {
        let i = Intake::new();
        let alert = request(Some(sample::alert()), None);
        assert!(i.request(true, &alert, "t", 10).is_ok());
        let got = i.request(false, &alert, "t", 11);
        assert_eq!(*got.unwrap_err(), Reply::Error { error: NOT_ROOT_OUTSIDE.into() });
        let s = i.status();
        assert_eq!((s.offered, s.refused, s.capped), (1, 1, 0));
    }

    #[test]
    fn a_request_to_pause_is_refused_and_a_body_less_one_too() {
        let i = Intake::new();
        let hold = request(None, Some(sample::hold()));
        assert_eq!(*i.request(true, &hold, "t", 10).unwrap_err(), Reply::Error { error: HOLD_OFF.into() });
        let neither = request(None, None);
        assert!(matches!(i.request(true, &neither, "t", 10).map_err(|r| *r), Err(Reply::Error { .. })));
        let both = request(Some(sample::alert()), Some(sample::hold()));
        assert!(matches!(i.request(true, &both, "t", 10).map_err(|r| *r), Err(Reply::Error { .. })));
        assert_eq!((i.status().refused, i.status().offered), (3, 0));
    }

    #[test]
    fn an_alert_past_a_cap_is_answered_with_the_words_for_it_and_counted() {
        let i = Intake::new();
        let alert = request(Some(sample::alert()), None);
        for n in 0..PER_SESSION_HOUR {
            assert!(i.request(true, &alert, "t", 10_000 + n as u64).is_ok(), "{n}");
        }
        assert_eq!(*i.request(true, &alert, "t", 10_100).unwrap_err(), Reply::Error { error: CAPPED.into() });
        assert_eq!((i.status().offered, i.status().capped, i.status().refused), (PER_SESSION_HOUR as u64, 1, 0));
    }

    #[test]
    fn what_a_request_to_pause_came_to_is_counted_from_its_reply() {
        use crate::protocol::Heard;
        let i = Intake::with_setting("paused", vec!["staging".into()]);
        for reply in [
            Reply::Analysed { heard: Heard::Paused { processes: 2 } },
            Reply::Analysed { heard: Heard::WouldPause },
            Reply::Analysed { heard: Heard::WouldPause },
            Reply::Analysed { heard: Heard::BudgetSpent },
            Reply::Error { error: "no".into() },
            Reply::Analysed { heard: Heard::Offered },
        ] {
            i.count_hold(&reply);
        }
        let s = i.status();
        assert_eq!((s.held, s.would_hold, s.spent, s.refused), (1, 2, 1, 2), "an offer is no pause, so it is counted as not what was asked");
        assert_eq!((s.action.as_str(), s.detectors), ("paused", vec!["staging".to_owned()]));
        assert_eq!(Intake::new().status().action, "off", "off unless a setting says otherwise");
    }
}
