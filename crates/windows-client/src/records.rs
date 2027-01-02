//! The decision log's records for what the observer tells and refuses, and the
//! place they are written.
//!
//! A tell is an observe-mode record that was answered allow: what would have
//! been refused is `would` deny, `sent` allow, the log's one form for it. The one
//! record of a refusal is for what Windows itself refused, in enforce mode.
//! Every record the core makes passes `Record::validate`.

use model::{AgentTag, Answer, EventKind, Mode, ProcessInfo, ProcessToken, Record, SCHEMA, Target, Verdict};

use crate::claim::{Outcome, Told};
use crate::judge::Judged;
use crate::text;

/// The longest text a record holds of what a process chose: a path, a key, a name.
pub const MAX_TEXT: usize = 4_096;

/// `s` cut to what a record holds, at a character boundary.
pub fn clip(s: &str) -> String {
    let mut end = s.len().min(MAX_TEXT);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// A process as a record names it.
pub fn info(pid: u32, token: ProcessToken, path: &str, signing_id: Option<&str>, team_id: Option<&str>) -> ProcessInfo {
    ProcessInfo { pid, token, path: clip(path), signing_id: signing_id.map(clip), team_id: team_id.map(clip), code: None }
}

/// What the act was, apart from what came of it.
pub struct Parts {
    pub event: EventKind,
    pub actor: ProcessInfo,
    pub target: Target,
    pub parent: Option<ProcessToken>,
}

/// The record for an outcome, or none where nothing is said. `ts` is in
/// seconds since 1970.
pub fn make(run: &str, seq: u64, ts: u64, outcome: Outcome, judged: &Judged, tag: &AgentTag, parts: Parts) -> Option<Record> {
    let (event, mode, would, sent, hole) = match outcome {
        Outcome::Nothing => return None,
        Outcome::Refused => (EventKind::AuthWinAccess, Mode::Enforce, Verdict::Deny, Answer::Deny, false),
        Outcome::Told(Told::Log) => (parts.event, Mode::Observe, Verdict::Log, Answer::Allow, false),
        Outcome::Told(Told::WouldRefuse) => (parts.event, Mode::Observe, Verdict::Deny, Answer::Allow, false),
        Outcome::Told(Told::Hole) => (parts.event, Mode::Observe, Verdict::Deny, Answer::Allow, true),
    };
    let mut args = vec![format!("event={}", judged.words_key.event)];
    if let Some(d) = judged.words_key.detail {
        args.push(format!("detail={d}"));
    }
    if hole {
        args.push("hole".to_owned());
    }
    Some(Record {
        schema: SCHEMA,
        ts: model::rfc3339_utc_from_unix_secs(ts.min(model::LATEST_UNIX)),
        run: run.to_owned(),
        seq,
        mode,
        event,
        msg_version: 0,
        actor: parts.actor,
        target: parts.target,
        parent_token: parts.parent,
        responsible_token: None,
        agent: Some(tag.clone()),
        marker: None,
        would,
        sent,
        cache: false,
        rule: judged.decision.rule.map(str::to_owned),
        latency_us: 0,
        case: None,
        guard: None,
        credential_env: Vec::new(),
        npm_lifecycle_event: None,
        build_env: None,
        args,
        canary: None,
        late: false,
        tripwire: Vec::new(),
        mach_time: None,
        project: None,
        claimed_package: None,
        wrote: false,
        trunc: false,
    })
}

/// A record that could not be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogError;

/// Where records go. The real writer, which is the decision log's file on
/// Windows with an access list for administrators alone, is not built here.
pub trait Log {
    fn write(&mut self, r: Record) -> Result<(), LogError>;
}

/// Records kept in memory, up to a count; one past it is refused.
#[derive(Debug, Default)]
pub struct MemoryLog {
    records: Vec<Record>,
    cap: usize,
}

impl MemoryLog {
    pub fn with_cap(cap: usize) -> MemoryLog {
        MemoryLog { records: Vec::new(), cap }
    }

    pub fn records(&self) -> &[Record] {
        &self.records
    }
}

impl Log for MemoryLog {
    fn write(&mut self, r: Record) -> Result<(), LogError> {
        if self.records.len() >= self.cap {
            return Err(LogError);
        }
        self.records.push(r);
        Ok(())
    }
}

/// The text of a field of an event as a record holds it.
pub fn field(s: &str) -> String {
    clip(text::cut(s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::AgentKind;

    fn tag() -> AgentTag {
        AgentTag { kind: AgentKind::ClaudeCode, session: "10.1".into(), root_token: ProcessToken::for_test(10, 1), outer: None }
    }

    fn judged(would: Verdict, rule: Option<&'static str>, detail: Option<&'static str>) -> Judged {
        let mut j = Judged::allow("file");
        j.decision = policy::Decision { would, rule, reason: "x" };
        j.rule = rule;
        j.words_key = crate::judge::WordsKey { event: "mshta", detail };
        j
    }

    fn parts(event: EventKind, target: Target) -> Parts {
        Parts { event, actor: info(10, ProcessToken::for_test(10, 1), r"C:\a.exe", None, None), target, parent: None }
    }

    fn file() -> Target {
        Target::File { path: r"C:\Users\dev\.aws\credentials".into(), alias_of: None }
    }

    fn make_one(outcome: Outcome, j: &Judged) -> Option<Record> {
        make("run", 4, 1_800_000_000, outcome, j, &tag(), parts(EventKind::NotifyWinFile, file()))
    }

    /// Each outcome makes the record the log's forms give it, and each passes
    /// the log's own checks.
    #[test]
    fn each_outcome_makes_a_record_that_passes_validate() {
        let deny = judged(Verdict::Deny, Some("R-001"), Some("local"));
        let log = judged(Verdict::Log, Some("R-050"), None);
        let refused = make_one(Outcome::Refused, &deny).expect("a record");
        assert_eq!((refused.event, refused.mode, refused.would, refused.sent), (EventKind::AuthWinAccess, Mode::Enforce, Verdict::Deny, Answer::Deny));
        let cannot = make_one(Outcome::Told(Told::WouldRefuse), &deny).expect("a record");
        assert_eq!((cannot.event, cannot.mode, cannot.would, cannot.sent), (EventKind::NotifyWinFile, Mode::Observe, Verdict::Deny, Answer::Allow));
        assert!(!cannot.args.iter().any(|a| a == "hole"));
        let hole = make_one(Outcome::Told(Told::Hole), &deny).expect("a record");
        assert_eq!((hole.event, hole.would, hole.sent), (EventKind::NotifyWinFile, Verdict::Deny, Answer::Allow));
        assert!(hole.args.iter().any(|a| a == "hole"));
        let told = make_one(Outcome::Told(Told::Log), &log).expect("a record");
        assert_eq!((told.would, told.sent, told.rule.as_deref()), (Verdict::Log, Answer::Allow, Some("R-050")));
        assert_eq!(told.args, ["event=mshta"]);
        assert_eq!(hole.args, ["event=mshta", "detail=local", "hole"]);
        for r in [&refused, &cannot, &hole, &told] {
            r.validate().unwrap_or_else(|e| panic!("{:?}: {e}", r.event));
            assert_eq!(r.agent.as_ref().map(|t| t.session.as_str()), Some("10.1"));
            assert_eq!((r.run.as_str(), r.seq, r.ts.as_str()), ("run", 4, "2027-01-15T08:00:00.000000Z"));
        }
        assert!(make_one(Outcome::Nothing, &deny).is_none());
    }

    /// A time past what a log can write, and text past what a record holds, are
    /// cut and not refused.
    #[test]
    fn a_time_and_a_text_too_long_are_cut() {
        let j = judged(Verdict::Log, Some("R-050"), None);
        let r = make("run", 0, u64::MAX, Outcome::Told(Told::Log), &j, &tag(), parts(EventKind::NotifyWinFile, file())).expect("a record");
        r.validate().expect("a valid time");
        let long = "\u{20ac}".repeat(MAX_TEXT);
        let c = clip(&long);
        assert!(c.len() <= MAX_TEXT && c.len() > MAX_TEXT - 4 && long.starts_with(&c));
        assert_eq!(field(&"a".repeat(1 << 20)).len(), MAX_TEXT);
        assert_eq!(clip("short"), "short");
    }

    /// The memory log holds up to its count and says it is full.
    #[test]
    fn the_memory_log_holds_up_to_its_count() {
        let j = judged(Verdict::Log, Some("R-050"), None);
        let mut log = MemoryLog::with_cap(2);
        for n in 0..3 {
            let r = make_one(Outcome::Told(Told::Log), &j).expect("a record");
            let wrote = log.write(r);
            assert_eq!(wrote.is_ok(), n < 2);
        }
        assert_eq!(log.records().len(), 2);
        assert_eq!(MemoryLog::default().write(make_one(Outcome::Told(Told::Log), &j).expect("a record")), Err(LogError));
    }
}
