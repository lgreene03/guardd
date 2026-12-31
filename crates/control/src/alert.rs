//! What the analyser sends `guardd`: an alert to offer the person, and a
//! request that an alert's session be paused.
//!
//! Both ride in the control request's own line, so each field is bounded and
//! each string is checked before the daemon reads any meaning into it. A
//! request that fails any check is refused whole, never trimmed to fit. The
//! alert's text is the analyser's own template and cut paths, never a
//! model's, but it is read as from a program that parses what a session
//! chose, so it is held to the same rules as a path in a decision record:
//! printable, and no character that hides or reorders text.

use model::{AgentKind, EventKind};
use serde::{Deserialize, Serialize};

use crate::protocol::is_session_name;

/// The rule an alert is told under.
pub const ALERT_RULE: &str = "R-040";
/// The rule a session held at the analyser's request is held under.
pub const HOLD_RULE: &str = "R-041";
/// A block's event for an alert.
pub const EVENT: &str = "analyser";
/// The credential a block of the analyser's names.
pub const CREDENTIAL: &str = "analyser";
/// The findings log's version for an alert (`SCHEMA` in the analyser's `alert.rs`).
pub const SCHEMA_ALERT: u32 = 2;
/// The findings log's version for an alert of what programs did outside every
/// session, what its line calls itself, and the detectors that make it, which
/// the first's setting turns on and off. It is in no session, so neither is one
/// of [`DETECTORS`], and no daemon takes it.
pub const SCHEMA_OUTSIDE: u32 = 4;
pub const KIND_OUTSIDE: &str = "outside_alert";
pub const OUTSIDE_DETECTOR: &str = "credential_sweep";
pub const STARTUP_DETECTOR: &str = "startup_entry";

/// Whether `id` is a detector of what programs do outside every session.
pub fn is_outside_detector(id: &str) -> bool {
    [OUTSIDE_DETECTOR, STARTUP_DETECTOR].contains(&id)
}

/// Every detector's reason id: what an alert and a hold request name, and what
/// the owner's list of detectors that may pause a session is made of.
pub const DETECTORS: [&str; 12] = [
    "discovery_burst",
    "log_and_folder_sweep",
    "staging",
    "archive_encode",
    "database_reads",
    "history_cleared",
    "slow_destruction",
    "masquerade",
    "invisible_name",
    "resource_fork",
    "rare_interpreter",
    "server_component",
];

/// Whether `id` is a detector's reason id.
pub fn is_detector(id: &str) -> bool {
    DETECTORS.contains(&id)
}

/// The longest timestamp, run and reason, in bytes.
pub const MAX_TS: usize = 40;
pub const MAX_RUN: usize = 64;
pub const MAX_REASON: usize = 600;
/// The longest program or path in the evidence, in bytes: the analyser's cut.
pub const MAX_WHAT: usize = 160;
/// The most records of evidence, techniques and cited records.
pub const MAX_EVIDENCE: usize = 8;
pub const MAX_TECHNIQUES: usize = 6;
pub const MAX_SEQS: usize = 8;
/// The largest count or threshold: no window or session holds more records.
pub const MAX_COUNT: u64 = 1 << 32;

/// What an alert may be sent in. `shadow` and `off` never leave the findings
/// log, so neither is a state a request can name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertState {
    Told,
    Hold,
}

/// One record that shows an alert's cause.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub seq: u64,
    pub ts: String,
    pub event: EventKind,
    pub what: String,
}

/// An alert, as the analyser sends it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alert {
    /// The findings log's own id for it: unique and increasing.
    pub id: u64,
    pub ts: String,
    /// The `guardd` run the records are of.
    pub run: String,
    pub session: String,
    pub kind: AgentKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer: Option<AgentKind>,
    /// The account the session runs as.
    pub uid: u32,
    pub detector: String,
    pub rule: String,
    pub state: AlertState,
    /// ATT&CK technique ids.
    pub techniques: Vec<String>,
    /// What Guard saw, in Guard's own words.
    pub reason: String,
    pub count: u64,
    pub threshold: u64,
    pub evidence: Vec<Evidence>,
}

/// A request that the session of alert `alert_id` be paused. The daemon
/// decides.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoldAsk {
    pub alert_id: u64,
    pub run: String,
    pub session: String,
    pub detector: String,
    pub evidence_seqs: Vec<u64>,
}

/// What a block of the analyser's carries, beside the block's own fields. A
/// block that has it is never shown to a session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    pub alert_id: u64,
    pub detector: String,
    pub state: AlertState,
    pub techniques: Vec<String>,
    /// Guard's own words for what it saw.
    pub reason: String,
    pub count: u64,
    pub threshold: u64,
}

/// Why a request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Timestamp,
    Run,
    Session,
    Uid,
    Detector,
    Rule,
    Techniques,
    Reason,
    Count,
    Evidence,
    Seqs,
}

impl Refusal {
    /// Plain words, for the refusal's reply.
    pub fn words(self) -> &'static str {
        match self {
            Refusal::Timestamp => "a timestamp is not in the form the log writes",
            Refusal::Run => "the run is not 1 to 64 printable characters, no spaces",
            Refusal::Session => "the session is not a session's name",
            Refusal::Uid => "the account is not one",
            Refusal::Detector => "the detector is not one Guard has",
            Refusal::Rule => "the rule is not the analyser's",
            Refusal::Techniques => "the techniques are not 1 to 6 different ATT&CK ids",
            Refusal::Reason => "the reason is empty, too long or holds a character that does not show",
            Refusal::Count => "a count is out of range",
            Refusal::Evidence => "the evidence is more than 8 records, or one is not a program or path as the log cuts them",
            Refusal::Seqs => "a hold names 1 to 8 different records",
        }
    }
}

/// The decision log's levels, lowest first: what each keeps is
/// `LogLevel::keeps` of the Mac's daemon and the Linux daemon's own list.
pub const LEVELS: [&str; 3] = ["decisions", "sessions", "all"];

/// The lowest level of the decision log at which every record a detector
/// reads is written: `sessions` for the two that read only the programs a
/// session starts, and `all` for those that read an open, a create, a move, a
/// removal or a connect, which are written at `all` alone. `None` for a
/// detector this does not know.
pub fn level_needed(detector: &str) -> Option<&'static str> {
    Some(match detector {
        "masquerade" | "rare_interpreter" => "sessions",
        "discovery_burst" | "log_and_folder_sweep" | "staging" | "archive_encode" | "database_reads" | "history_cleared" | "slow_destruction" | "invisible_name" | "resource_fork" | "server_component" => "all",
        _ => return None,
    })
}

/// Which of `set`, detector ids, the decision log at `level` cannot give all
/// its input to, in the order of [`DETECTORS`]. A level this does not know is
/// taken to feed none, so none is named.
pub fn starved(level: &str, set: &[String]) -> Vec<&'static str> {
    let Some(have) = LEVELS.iter().position(|l| *l == level) else { return Vec::new() };
    DETECTORS
        .iter()
        .copied()
        .filter(|d| set.iter().any(|s| s == d))
        .filter(|d| level_needed(d).and_then(|n| LEVELS.iter().position(|l| *l == n)).is_some_and(|need| need > have))
        .collect()
}

/// Whether a character does not show as itself, draws blank or reorders its
/// neighbours: a format character, a default-ignorable one or the blank
/// braille pattern. The one list every part of Guard that cleans a name holds
/// to (`policy::disguise::hidden`).
pub fn hidden(c: char) -> bool {
    policy::disguise::hidden(c)
}

/// Whether a character shows as itself: not a control character, a line or
/// paragraph separator, or one that is [`hidden`]. The analyser's own check
/// of what it writes is this (`summary::unseen`).
pub fn shows(c: char) -> bool {
    !(c.is_control() || c == '\u{2028}' || c == '\u{2029}' || hidden(c))
}

/// Text of 1 to `max` bytes, every character of which shows as itself.
pub fn is_visible_text(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.chars().all(shows)
}

/// A timestamp as the log writes one: digits and the few marks of ISO 8601.
fn is_timestamp(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_TS && s.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'-' | b':' | b'.' | b'T' | b'Z' | b'+'))
}

fn is_run(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_RUN && s.bytes().all(|b| b.is_ascii_graphic())
}

/// An ATT&CK technique id: `T`, four digits, and optionally `.` and three.
pub fn is_technique(s: &str) -> bool {
    let b = s.as_bytes();
    let digits = |r: &[u8]| r.iter().all(u8::is_ascii_digit);
    match b.len() {
        5 => b[0] == b'T' && digits(&b[1..]),
        9 => b[0] == b'T' && digits(&b[1..5]) && b[5] == b'.' && digits(&b[6..]),
        _ => false,
    }
}

fn check_techniques(t: &[String]) -> Result<(), Refusal> {
    let distinct = t.iter().enumerate().all(|(i, a)| !t[..i].contains(a));
    if t.is_empty() || t.len() > MAX_TECHNIQUES || !distinct || !t.iter().all(|s| is_technique(s)) {
        return Err(Refusal::Techniques);
    }
    Ok(())
}

impl Alert {
    /// Every check, in the order a request meets them; the first to fail is
    /// the refusal.
    pub fn validate(&self) -> Result<(), Refusal> {
        if self.id == 0 {
            return Err(Refusal::Count);
        }
        if !is_timestamp(&self.ts) {
            return Err(Refusal::Timestamp);
        }
        if !is_run(&self.run) {
            return Err(Refusal::Run);
        }
        if !is_session_name(&self.session) {
            return Err(Refusal::Session);
        }
        if self.uid == u32::MAX {
            return Err(Refusal::Uid);
        }
        if !is_detector(&self.detector) {
            return Err(Refusal::Detector);
        }
        if self.rule != ALERT_RULE {
            return Err(Refusal::Rule);
        }
        check_techniques(&self.techniques)?;
        if !is_visible_text(&self.reason, MAX_REASON) {
            return Err(Refusal::Reason);
        }
        if self.count > MAX_COUNT || self.threshold > MAX_COUNT {
            return Err(Refusal::Count);
        }
        if self.evidence.len() > MAX_EVIDENCE || !self.evidence.iter().all(|e| is_timestamp(&e.ts) && is_visible_text(&e.what, MAX_WHAT)) {
            return Err(Refusal::Evidence);
        }
        Ok(())
    }

    /// The seqs of the records the evidence cites.
    pub fn seqs(&self) -> Vec<u64> {
        self.evidence.iter().map(|e| e.seq).collect()
    }

    /// What a block of this alert carries.
    pub fn note(&self) -> Note {
        Note {
            alert_id: self.id,
            detector: self.detector.clone(),
            state: self.state,
            techniques: self.techniques.clone(),
            reason: self.reason.clone(),
            count: self.count,
            threshold: self.threshold,
        }
    }
}

impl HoldAsk {
    pub fn validate(&self) -> Result<(), Refusal> {
        if self.alert_id == 0 {
            return Err(Refusal::Count);
        }
        if !is_run(&self.run) {
            return Err(Refusal::Run);
        }
        if !is_session_name(&self.session) {
            return Err(Refusal::Session);
        }
        if !is_detector(&self.detector) {
            return Err(Refusal::Detector);
        }
        let s = &self.evidence_seqs;
        let distinct = s.iter().enumerate().all(|(i, a)| !s[..i].contains(a));
        if s.is_empty() || s.len() > MAX_SEQS || !distinct {
            return Err(Refusal::Seqs);
        }
        Ok(())
    }
}

/// An alert and a hold request as the analyser sends them, for tests here
/// and in the protocol.
#[cfg(test)]
pub(crate) mod sample {
    use super::*;

    pub fn alert() -> Alert {
        Alert {
            id: 1_795_037_600_000_000,
            ts: "2026-11-18T21:33:20.000000Z".into(),
            run: "20261118T210000Z".into(),
            session: "950.1".into(),
            kind: AgentKind::ClaudeCode,
            outer: None,
            uid: 501,
            detector: "discovery_burst".into(),
            rule: ALERT_RULE.into(),
            state: AlertState::Told,
            techniques: vec!["T1033".into(), "T1057".into()],
            reason: "In about a minute this session started 6 different kinds of program that report on the machine.".into(),
            count: 6,
            threshold: 6,
            evidence: vec![Evidence { seq: 21, ts: "2026-11-18T21:33:11.000000Z".into(), event: EventKind::AuthExec, what: "/usr/bin/whoami".into() }],
        }
    }

    pub fn hold() -> HoldAsk {
        HoldAsk { alert_id: 1_795_037_600_000_000, run: "20261118T210000Z".into(), session: "950.1".into(), detector: "discovery_burst".into(), evidence_seqs: vec![21, 22] }
    }
}

#[cfg(test)]
mod tests {
    use super::sample::{alert, hold};
    use super::*;

    /// Which detectors a level of the decision log cannot feed, over every
    /// level and every set of detectors, against a reckoning written apart:
    /// by the number of the lowest level each detector's inputs are all
    /// written at, 0 decisions, 1 sessions, 2 all.
    #[test]
    fn the_detectors_a_level_cannot_feed_are_those_that_need_a_higher_one() {
        const MODEL: [(&str, usize); 12] = [
            ("discovery_burst", 2),
            ("log_and_folder_sweep", 2),
            ("staging", 2),
            ("archive_encode", 2),
            ("database_reads", 2),
            ("history_cleared", 2),
            ("slow_destruction", 2),
            ("masquerade", 1),
            ("invisible_name", 2),
            ("resource_fork", 2),
            ("rare_interpreter", 1),
            ("server_component", 2),
        ];
        assert_eq!(MODEL.map(|m| m.0), DETECTORS, "every detector, in the daemon's order");
        assert_eq!(MODEL.iter().filter(|m| m.1 == 2).count(), 10, "ten read what only the level all writes");
        for (have, level) in LEVELS.iter().enumerate() {
            for set in 0u32..(1 << DETECTORS.len()) {
                let chosen: Vec<String> = DETECTORS.iter().enumerate().filter(|(i, _)| set >> i & 1 == 1).map(|(_, d)| (*d).to_owned()).collect();
                let want: Vec<&str> = MODEL.iter().filter(|m| chosen.iter().any(|c| c == m.0) && m.1 > have).map(|m| m.0).collect();
                assert_eq!(starved(level, &chosen), want, "{level} {chosen:?}");
            }
        }
        for (i, d) in DETECTORS.iter().enumerate() {
            assert_eq!(level_needed(d), Some(LEVELS[MODEL[i].1]));
        }
        assert_eq!((level_needed("nothing"), starved("verbose", &DETECTORS.map(String::from))), (None, Vec::<&str>::new()), "an unknown detector or level names none");
        assert!(starved("all", &DETECTORS.map(String::from)).is_empty(), "the level all feeds every detector");
        assert_eq!(starved("decisions", &["masquerade".into(), "staging".into(), "nothing".into()]), ["staging", "masquerade"], "in the daemon's order, and an unknown one left out");
    }

    #[test]
    fn a_whole_alert_and_a_whole_hold_request_pass() {
        assert_eq!(alert().validate(), Ok(()));
        assert_eq!(hold().validate(), Ok(()));
        let mut a = alert();
        a.outer = Some(AgentKind::InstallScript);
        a.state = AlertState::Hold;
        a.techniques = (1..=6).map(|i| format!("T10{i}0.00{i}")).collect();
        a.evidence = (0..8).map(|i| Evidence { seq: i, ts: a.ts.clone(), event: EventKind::AuthOpen, what: "/Users/dev/.aws/credentials".into() }).collect();
        a.reason = "r".repeat(MAX_REASON);
        a.evidence[0].what = "w".repeat(MAX_WHAT);
        a.count = MAX_COUNT;
        a.threshold = 0;
        assert_eq!(a.validate(), Ok(()), "every field at its cap");
    }

    #[test]
    fn each_field_past_its_cap_or_out_of_shape_is_refused() {
        type Case = (&'static str, Box<dyn Fn(&mut Alert)>, Refusal);
        let cases: Vec<Case> = vec![
            ("id 0", Box::new(|a| a.id = 0), Refusal::Count),
            ("empty timestamp", Box::new(|a| a.ts.clear()), Refusal::Timestamp),
            ("long timestamp", Box::new(|a| a.ts = "1".repeat(MAX_TS + 1)), Refusal::Timestamp),
            ("letters in a timestamp", Box::new(|a| a.ts = "2026-11-18 21:33".into()), Refusal::Timestamp),
            ("empty run", Box::new(|a| a.run.clear()), Refusal::Run),
            ("long run", Box::new(|a| a.run = "r".repeat(MAX_RUN + 1)), Refusal::Run),
            ("space in a run", Box::new(|a| a.run = "a b".into()), Refusal::Run),
            ("empty session", Box::new(|a| a.session.clear()), Refusal::Session),
            ("long session", Box::new(|a| a.session = "s".repeat(crate::protocol::MAX_SESSION + 1)), Refusal::Session),
            ("space in a session", Box::new(|a| a.session = "a b".into()), Refusal::Session),
            ("newline in a session", Box::new(|a| a.session = "a\nb".into()), Refusal::Session),
            ("unset uid", Box::new(|a| a.uid = u32::MAX), Refusal::Uid),
            ("unknown detector", Box::new(|a| a.detector = "model_verdict".into()), Refusal::Detector),
            ("detector in capitals", Box::new(|a| a.detector = "Staging".into()), Refusal::Detector),
            ("empty detector", Box::new(|a| a.detector.clear()), Refusal::Detector),
            ("another rule", Box::new(|a| a.rule = "R-041".into()), Refusal::Rule),
            ("no rule", Box::new(|a| a.rule.clear()), Refusal::Rule),
            ("no techniques", Box::new(|a| a.techniques.clear()), Refusal::Techniques),
            ("seven techniques", Box::new(|a| a.techniques = (0..7).map(|i| format!("T100{i}")).collect()), Refusal::Techniques),
            ("a repeated technique", Box::new(|a| a.techniques = vec!["T1033".into(), "T1033".into()]), Refusal::Techniques),
            ("a technique's lower case", Box::new(|a| a.techniques = vec!["t1033".into()]), Refusal::Techniques),
            ("a technique's short id", Box::new(|a| a.techniques = vec!["T103".into()]), Refusal::Techniques),
            ("a technique's long id", Box::new(|a| a.techniques = vec!["T10333".into()]), Refusal::Techniques),
            ("a sub-technique's short tail", Box::new(|a| a.techniques = vec!["T1033.01".into()]), Refusal::Techniques),
            ("a sub-technique's letters", Box::new(|a| a.techniques = vec!["T1033.00a".into()]), Refusal::Techniques),
            ("a sub-technique's wrong separator", Box::new(|a| a.techniques = vec!["T1033x001".into()]), Refusal::Techniques),
            ("a technique's letters", Box::new(|a| a.techniques = vec!["T10a3".into()]), Refusal::Techniques),
            ("empty reason", Box::new(|a| a.reason.clear()), Refusal::Reason),
            ("long reason", Box::new(|a| a.reason = "r".repeat(MAX_REASON + 1)), Refusal::Reason),
            ("newline in a reason", Box::new(|a| a.reason = "a\nb".into()), Refusal::Reason),
            ("control in a reason", Box::new(|a| a.reason = "a\u{1b}[2Jb".into()), Refusal::Reason),
            ("reversing mark in a reason", Box::new(|a| a.reason = "a\u{202e}b".into()), Refusal::Reason),
            ("zero width in a reason", Box::new(|a| a.reason = "a\u{200b}b".into()), Refusal::Reason),
            ("separator in a reason", Box::new(|a| a.reason = "a\u{2028}b".into()), Refusal::Reason),
            ("count past the range", Box::new(|a| a.count = MAX_COUNT + 1), Refusal::Count),
            ("threshold past the range", Box::new(|a| a.threshold = MAX_COUNT + 1), Refusal::Count),
            ("nine records of evidence", Box::new(|a| a.evidence = vec![a.evidence[0].clone(); 9]), Refusal::Evidence),
            ("a long evidence path", Box::new(|a| a.evidence[0].what = "w".repeat(MAX_WHAT + 1)), Refusal::Evidence),
            ("an empty evidence path", Box::new(|a| a.evidence[0].what.clear()), Refusal::Evidence),
            ("a reversing mark in evidence", Box::new(|a| a.evidence[0].what = "/tmp/\u{202e}gpj.exe".into()), Refusal::Evidence),
            ("a control character in evidence", Box::new(|a| a.evidence[0].what = "/tmp/a\nb".into()), Refusal::Evidence),
            ("a bad evidence time", Box::new(|a| a.evidence[0].ts = "yesterday".into()), Refusal::Evidence),
        ];
        for (what, change, expect) in cases {
            let mut a = alert();
            change(&mut a);
            assert_eq!(a.validate(), Err(expect), "{what}");
        }
    }

    #[test]
    fn a_hold_request_names_a_session_run_detector_and_one_to_eight_records() {
        type Case = (&'static str, Box<dyn Fn(&mut HoldAsk)>, Refusal);
        let cases: Vec<Case> = vec![
            ("alert 0", Box::new(|h| h.alert_id = 0), Refusal::Count),
            ("empty run", Box::new(|h| h.run.clear()), Refusal::Run),
            ("space in a run", Box::new(|h| h.run = "a b".into()), Refusal::Run),
            ("empty session", Box::new(|h| h.session.clear()), Refusal::Session),
            ("a session with a newline", Box::new(|h| h.session = "a\nb".into()), Refusal::Session),
            ("an unknown detector", Box::new(|h| h.detector = "x".into()), Refusal::Detector),
            ("no records", Box::new(|h| h.evidence_seqs.clear()), Refusal::Seqs),
            ("nine records", Box::new(|h| h.evidence_seqs = (1..=9).collect()), Refusal::Seqs),
            ("a repeated record", Box::new(|h| h.evidence_seqs = vec![4, 4]), Refusal::Seqs),
        ];
        for (what, change, expect) in cases {
            let mut h = hold();
            change(&mut h);
            assert_eq!(h.validate(), Err(expect), "{what}");
        }
        let mut h = hold();
        h.evidence_seqs = (1..=8).collect();
        assert_eq!(h.validate(), Ok(()));
    }

    #[test]
    fn the_detector_list_is_twelve_different_snake_case_ids() {
        assert_eq!(DETECTORS.len(), 12);
        for (i, d) in DETECTORS.iter().enumerate() {
            assert!(d.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'), "{d}");
            assert!(!DETECTORS[..i].contains(d), "{d} twice");
            assert!(is_detector(d));
        }
        assert!(!is_detector("") && !is_detector("discovery") && !is_detector("discovery_burst "));
    }

    #[test]
    fn a_state_other_than_told_or_hold_is_not_one_a_request_can_name() {
        let mut v = serde_json::to_value(alert()).unwrap();
        for ok in ["told", "hold"] {
            v["state"] = ok.into();
            assert!(serde_json::from_value::<Alert>(v.clone()).is_ok(), "{ok}");
        }
        for bad in ["shadow", "off", "Told", "", "paused"] {
            v["state"] = bad.into();
            assert!(serde_json::from_value::<Alert>(v.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_unknown_field_is_refused_in_an_alert_its_evidence_and_a_hold() {
        let mut v = serde_json::to_value(alert()).unwrap();
        v["extra"] = 1.into();
        assert!(serde_json::from_value::<Alert>(v).is_err());
        let mut v = serde_json::to_value(alert()).unwrap();
        v["evidence"][0]["extra"] = 1.into();
        assert!(serde_json::from_value::<Alert>(v).is_err());
        let mut v = serde_json::to_value(hold()).unwrap();
        v["extra"] = 1.into();
        assert!(serde_json::from_value::<HoldAsk>(v).is_err());
        let mut v = serde_json::to_value(alert()).unwrap();
        v.as_object_mut().unwrap().remove("reason");
        assert!(serde_json::from_value::<Alert>(v).is_err(), "a missing field");
    }

    /// The longest alert the analyser makes, its session and run cut as it
    /// cuts them, with eight records of evidence of plain 160-byte paths and a
    /// full reason, is one request line. Paths with quotes or backslashes
    /// grow when written, which the analyser answers by sending fewer
    /// records.
    #[test]
    fn the_longest_alert_the_analyser_makes_fits_one_request_line() {
        let mut a = alert();
        a.outer = Some(AgentKind::InstallScript);
        a.session = "s".repeat(160);
        a.run = "r".repeat(MAX_RUN);
        a.techniques = (1..=6).map(|i| format!("T1{i:03}.00{i}")).collect();
        a.reason = "r".repeat(MAX_REASON);
        a.evidence = (0..MAX_EVIDENCE as u64).map(|i| Evidence { seq: u64::MAX - i, ts: "2026-11-18T21:33:11.000000Z".into(), event: EventKind::AuthCreate, what: "w".repeat(MAX_WHAT) }).collect();
        a.count = MAX_COUNT;
        a.threshold = MAX_COUNT;
        a.uid = u32::MAX - 1;
        a.id = u64::MAX;
        let line = crate::protocol::request_line(&crate::protocol::Request { alert: Some(a), ..crate::protocol::Request::new(crate::protocol::Op::Analyser) });
        assert!(line.len() <= crate::protocol::MAX_REQUEST, "{}", line.len());
    }

    #[test]
    fn the_visible_text_check_is_the_analysers_list_of_what_shows() {
        for c in ['a', ' ', '/', 'é', '日', '…', '\u{1f600}'] {
            assert!(shows(c), "{c:?}");
        }
        for c in ['\n', '\t', '\0', '\u{7f}', '\u{85}', '\u{ad}', '\u{200b}', '\u{202e}', '\u{2028}', '\u{2029}', '\u{2066}', '\u{feff}', '\u{fe0f}', '\u{e0041}'] {
            assert!(!shows(c), "{c:?}");
        }
        assert!(is_visible_text("a", 1) && !is_visible_text("ab", 1) && !is_visible_text("", 5));
    }

    #[test]
    fn a_blocks_note_is_made_from_the_alert_alone() {
        let a = alert();
        let n = a.note();
        assert_eq!((n.alert_id, n.detector.as_str(), n.state, n.count, n.threshold), (a.id, "discovery_burst", AlertState::Told, 6, 6));
        assert_eq!((n.techniques.clone(), n.reason.clone()), (a.techniques.clone(), a.reason.clone()));
        assert_eq!(a.seqs(), vec![21]);
    }
}
