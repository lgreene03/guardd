//! Measurement: how often each detector alerts on ordinary use, as alerts
//! for every 100 hours of session time, with the bound the evidence allows.
//!
//! Session time is, for each session, the sum of the gaps between its
//! records that are no more than ten minutes: a session left idle for an
//! hour is not an hour of evidence. A false alarm is an alert on a session
//! the labels call benign, a log of ordinary use or a window the labels
//! file says is. With no alert in `T` hours the rate is below `3 / T` an
//! hour with 95 per cent confidence, the rule of three; with a count the
//! exact limit for a Poisson count is used.
//!
//! A digest is a log reduced to one line a window, the numbers every
//! detector reads and no path, so that hours of use are kept as a small
//! file and measured again whenever a threshold moves.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::Path;

use model::AgentKind;
use serde::{Deserialize, Serialize};

use crate::attack::{DETECTORS, Detector};
use crate::detect;
use crate::features::Inputs;
use crate::gate::Reason;
use crate::run;
use crate::summary::{self, Counts, Summary, Windows, hash, parse_ts};

/// A gap between a session's records longer than this adds nothing to its
/// time.
pub const SESSION_GAP_US: i64 = 10 * 60 * 1_000_000;

/// The most sessions whose last record is remembered.
const CLOCKED: usize = 65_536;

/// The most a labels file may hold, and rows in it.
pub const MAX_LABELS_BYTES: usize = 64 * 1024;
pub const MAX_LABELS: usize = 1024;

/// A window labels file, read at most `MAX_LABELS_BYTES` of.
pub fn read_window_labels(path: &Path) -> Result<Vec<WindowLabel>, String> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path).and_then(|f| f.take(MAX_LABELS_BYTES as u64 + 1).read_to_string(&mut text)).map_err(|e| format!("{}: {e}", path.display()))?;
    parse_window_labels(&text)
}

const HOUR_US: f64 = 3_600_000_000.0;

/// What a stretch of use was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Benign,
    Hostile,
}

impl Class {
    fn index(self) -> usize {
        match self {
            Class::Benign => 0,
            Class::Hostile => 1,
        }
    }
}

/// One row of a window labels file: the log it is of, the session (`*` for
/// every one), the times it covers, and what that was.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowLabel {
    pub log: String,
    pub session: String,
    pub from_us: i64,
    pub to_us: i64,
    pub class: Class,
}

/// A window labels file's rows: `log`, `session`, `from`, `to` and `benign`
/// or `hostile`, tab-separated, `#` starting a comment. The `log` is the end
/// of the path the log is given by. Every limit is checked first.
pub fn parse_window_labels(text: &str) -> Result<Vec<WindowLabel>, String> {
    if text.len() > MAX_LABELS_BYTES {
        return Err(format!("a window labels file holds at most {MAX_LABELS_BYTES} bytes"));
    }
    let mut rows = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let at = |why: &str| format!("window labels line {}: {why}", n + 1);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if rows.len() == MAX_LABELS {
            return Err(at(&format!("more than {MAX_LABELS} rows")));
        }
        let f: Vec<&str> = line.split('\t').collect();
        let [log, session, from, to, class] = f[..] else {
            return Err(at("a row has five tab-separated fields"));
        };
        let printable = |s: &str| !s.is_empty() && s.len() <= 200 && s.bytes().all(|b| b.is_ascii_graphic());
        if !printable(log) || !printable(session) {
            return Err(at("a log and a session are 1 to 200 printable ASCII characters, no spaces"));
        }
        let (from_us, to_us) = (parse_ts(from).ok_or_else(|| at("a time is as the decision log writes it"))?, parse_ts(to).ok_or_else(|| at("a time is as the decision log writes it"))?);
        if from_us > to_us {
            return Err(at("a row ends after it starts"));
        }
        let class = match class {
            "benign" => Class::Benign,
            "hostile" => Class::Hostile,
            _ => return Err(at("a class is benign or hostile")),
        };
        rows.push(WindowLabel { log: log.to_owned(), session: session.to_owned(), from_us, to_us, class });
    }
    Ok(rows)
}

/// What `at_us` of `session` in the log at `path` was: the first row that
/// covers it, else `default`.
pub fn class_of(labels: &[WindowLabel], path: &str, session: &str, at_us: Option<i64>, default: Class) -> Class {
    let Some(t) = at_us else { return default };
    labels
        .iter()
        .find(|l| path.ends_with(&l.log) && (l.session == "*" || l.session == session) && l.from_us <= t && t <= l.to_us)
        .map_or(default, |l| l.class)
}

/// Each session's time, from its records.
#[derive(Debug, Default)]
pub struct Clock {
    last: HashMap<u64, i64>,
}

impl Clock {
    /// A record of `session` in `run` at `ts_us`: the time it adds, in
    /// microseconds.
    pub fn tick(&mut self, run: &str, session: &str, ts_us: Option<i64>) -> i64 {
        let Some(t) = ts_us else { return 0 };
        let key = hash(&format!("{run}\0{session}"));
        if self.last.len() >= CLOCKED && !self.last.contains_key(&key) {
            self.last.clear();
        }
        match self.last.insert(key, t) {
            Some(prev) if t >= prev && t - prev <= SESSION_GAP_US => t - prev,
            _ => 0,
        }
    }
}

/// The 95 per cent upper bound on a rate an hour: `alerts` seen in `hours`
/// of session time. None where there was no time.
pub fn upper_bound_per_hour(alerts: u64, hours: f64) -> Option<f64> {
    if hours <= 0.0 {
        return None;
    }
    // The exact one-sided limits for a Poisson count of 1 to 20; 3 for none
    // is the rule of three.
    const LIMITS: [f64; 21] =
        [3.0, 4.744, 6.296, 7.754, 9.154, 10.513, 11.842, 13.148, 14.435, 15.705, 16.962, 18.208, 19.443, 20.668, 21.886, 23.098, 24.302, 25.5, 26.692, 27.879, 29.062];
    let count = match LIMITS.get(alerts as usize) {
        Some(l) => *l,
        None => {
            // Wilson and Hilferty's approximation to the chi-squared limit.
            let k = alerts as f64 + 1.0;
            k * (1.0 - 1.0 / (9.0 * k) + 1.645 * (1.0 / (9.0 * k)).sqrt()).powi(3)
        }
    };
    Some(count / hours)
}

/// What was measured: alerts and time, for benign and hostile use, by
/// detector.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Measure {
    /// Session time in microseconds, benign and hostile.
    pub session_us: [i64; 2],
    /// Alerts by detector, benign and hostile.
    pub alerts: [[u64; 2]; DETECTORS],
}

impl Measure {
    pub fn hours(&self, c: Class) -> f64 {
        self.session_us[c.index()] as f64 / HOUR_US
    }

    /// Read `log`, its use `default` where the labels do not say, and count
    /// each alert a detector raises and each session's time.
    pub fn log(&mut self, log: &Path, default: Class, labels: &[WindowLabel]) -> Result<(), String> {
        let name = log.display().to_string();
        let mut windows = Windows::default();
        let mut clock = Clock::default();
        run::read_log(log, &mut |r| {
            if let Some(tag) = summary::session_tag(&r) {
                let t = parse_ts(&r.ts);
                let c = class_of(labels, &name, &tag.session, t, default);
                self.session_us[c.index()] += clock.tick(&r.run, &tag.session, t);
            }
            for raised in windows.feed(&r).raised {
                let c = class_of(labels, &name, &raised.session, parse_ts(&raised.ts), default);
                self.alerts[raised.hit.detector.index()][c.index()] += 1;
            }
            Ok(())
        })
        .map_err(|e| format!("{name}: {e}"))?;
        for raised in windows.settle(None) {
            let c = class_of(labels, &name, &raised.session, parse_ts(&raised.ts), default);
            self.alerts[raised.hit.detector.index()][c.index()] += 1;
        }
        Ok(())
    }

    /// The table `eval` prints: for each detector, its alerts on benign and
    /// on hostile use, the rate on benign use for every 100 hours with its
    /// bound.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let (b, h) = (self.hours(Class::Benign), self.hours(Class::Hostile));
        let _ = writeln!(out, "Session time: {b:.2} hours of benign use, {h:.2} hours of hostile use.");
        let _ = writeln!(out, "detector              benign alerts  per 100 hours  bound per 100 hours  hostile alerts");
        for d in Detector::ALL {
            let [benign, hostile] = self.alerts[d.index()];
            let rate = if b > 0.0 { format!("{:.2}", benign as f64 / b * 100.0) } else { "-".into() };
            let bound = upper_bound_per_hour(benign, b).map_or_else(|| "-".to_owned(), |x| format!("{:.2}", x * 100.0));
            let _ = writeln!(out, "{:<20}  {benign:>13}  {rate:>13}  {bound:>19}  {hostile:>14}", d.id());
        }
        let _ = writeln!(out, "The bound is the 95 per cent upper limit on the rate; for none it is 3 over the hours.");
        out
    }
}

/// One line of a digest: a window, as numbers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Digest {
    pub v: u32,
    pub run: String,
    pub session: String,
    pub kind: AgentKind,
    pub from: String,
    pub to: String,
    /// The session time in this window, in microseconds.
    pub active_us: i64,
    pub counts: Counts,
    pub inputs: Inputs,
    pub gate: Vec<Reason>,
}

/// The digest's version.
pub const DIGEST_VERSION: u32 = 1;

fn safe_rule(rule: &str) -> String {
    let ok = rule.len() <= 8 && rule.strip_prefix("R-").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    if ok { rule.to_owned() } else { "R-?".to_owned() }
}

/// A window as a digest line, its session time `active_us`. No path is in
/// it: the counts are numbers and a rule's own name, and the rest numbers,
/// times and identifiers `guardd` made.
pub fn digest_of(s: &Summary, active_us: i64) -> Digest {
    let mut counts = s.counts.clone();
    for r in &mut counts.rules {
        r.rule = safe_rule(&r.rule);
    }
    let mut gate = crate::gate::gate(&s.counts);
    if !detect::scan_all(&s.behaviour).is_empty() {
        gate.push(Reason::Behaviour);
    }
    Digest {
        v: DIGEST_VERSION,
        run: s.run.clone(),
        session: s.session.clone(),
        kind: s.kind,
        from: s.from.clone(),
        to: s.to.clone(),
        active_us,
        counts,
        inputs: s.behaviour.clone(),
        gate,
    }
}

/// Every window of `log` as a digest line.
pub fn digest_log(log: &Path, out: &mut dyn std::io::Write) -> Result<u64, String> {
    let mut windows = Windows::default();
    let mut clock = Clock::default();
    let mut owed: HashMap<u64, i64> = HashMap::new();
    let mut lines = 0;
    let emit = |s: Summary, owed: &mut HashMap<u64, i64>, out: &mut dyn std::io::Write| -> Result<(), String> {
        let key = hash(&format!("{}\0{}", s.run, s.session));
        let line = serde_json::to_string(&digest_of(&s, owed.remove(&key).unwrap_or(0))).map_err(|e| e.to_string())?;
        writeln!(out, "{line}").map_err(|e| e.to_string())
    };
    run::read_log(log, &mut |r| {
        if let Some(tag) = summary::session_tag(&r) {
            let added = clock.tick(&r.run, &tag.session, parse_ts(&r.ts));
            *owed.entry(hash(&format!("{}\0{}", summary::cut(&r.run), summary::cut(&tag.session)))).or_default() += added;
        }
        for s in windows.feed(&r).closed {
            emit(s, &mut owed, out)?;
            lines += 1;
        }
        Ok(())
    })
    .map_err(|e| format!("{}: {e}", log.display()))?;
    for s in windows.close_all() {
        emit(s, &mut owed, out)?;
        lines += 1;
    }
    Ok(lines)
}

/// The longest line of a digest file read.
pub const MAX_DIGEST_LINE: usize = 1 << 20;

/// Count the windows in a digest file in which each detector holds, as the
/// thresholds stand now, with the session time they cover, as benign use.
/// A line longer than `MAX_DIGEST_LINE`, or one that is not a digest, ends
/// the reading with an error, so memory holds one line.
pub fn measure_digests(mut input: impl std::io::BufRead, into: &mut Measure) -> Result<u64, String> {
    use std::io::{BufRead, Read};
    let mut windows = 0;
    let mut n = 0;
    let mut line = Vec::new();
    loop {
        line.clear();
        let got = input.by_ref().take(MAX_DIGEST_LINE as u64 + 1).read_until(b'\n', &mut line).map_err(|e| e.to_string())?;
        if got == 0 {
            return Ok(windows);
        }
        n += 1;
        if line.len() > MAX_DIGEST_LINE {
            return Err(format!("digest line {n} is longer than {MAX_DIGEST_LINE} bytes"));
        }
        let text = std::str::from_utf8(&line).map_err(|_| format!("digest line {n} is not text"))?.trim_end_matches('\n');
        if text.is_empty() {
            continue;
        }
        let d: Digest = serde_json::from_str(text).map_err(|e| format!("digest line {n}: {e}"))?;
        if d.v != DIGEST_VERSION {
            return Err(format!("digest line {n}: version {} is not {DIGEST_VERSION}", d.v));
        }
        into.session_us[Class::Benign.index()] += d.active_us.max(0);
        for hit in detect::scan_all(&d.inputs) {
            into.alerts[hit.detector.index()][Class::Benign.index()] += 1;
        }
        windows += 1;
    }
}

/// The measurement `eval` prints: the logs, each with its use, and the
/// digests, which are of benign use.
pub fn over(ordinary: &[std::path::PathBuf], hostile: &[std::path::PathBuf], digests: &[std::path::PathBuf], labels: &[WindowLabel]) -> Result<Measure, String> {
    let mut m = Measure::default();
    for (class, logs) in [(Class::Benign, ordinary), (Class::Hostile, hostile)] {
        for log in logs {
            m.log(log, class, labels)?;
        }
    }
    for d in digests {
        let f = std::fs::File::open(d).map_err(|e| format!("{}: {e}", d.display()))?;
        measure_digests(std::io::BufReader::new(f), &mut m).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    Ok(m)
}

/// The source of `rates.rs`: what `m` measured of benign use, kept as it was
/// made so that every alert can say how far to trust its detector.
pub fn render_rates(m: &Measure) -> String {
    let alerts: Vec<String> = Detector::ALL.iter().map(|d| m.alerts[d.index()][0].to_string()).collect();
    format!(
        "//! The detectors' measured rates: what `measure::render_rates` made of the\n//! recorded logs of ordinary use, kept as it was made. A test holds this file\n//! to what that makes again.\n\n/// The benign session time measured, in microseconds.\npub const BENIGN_US: i64 = {};\n\n/// Each detector's alerts on that time, in the order of `Detector::ALL`.\npub const BENIGN_ALERTS: [u64; {DETECTORS}] = [{}];\n",
        m.session_us[0],
        alerts.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Cursor;
    use std::path::PathBuf;

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures").join(format!("{name}.jsonl"))
    }

    fn at(secs: i64) -> Option<i64> {
        Some(1_795_000_000_000_000 + secs * 1_000_000)
    }

    #[test]
    fn session_time_is_the_gaps_of_ten_minutes_or_less() {
        let mut c = Clock::default();
        assert_eq!(c.tick("r", "1.1", at(0)), 0, "the first record adds nothing");
        assert_eq!(c.tick("r", "1.1", at(60)), 60_000_000);
        assert_eq!(c.tick("r", "1.1", at(120)), 60_000_000);
        assert_eq!(c.tick("r", "1.1", at(120 + 601)), 0, "a gap over ten minutes adds nothing");
        assert_eq!(c.tick("r", "1.1", at(120 + 601 + 600)), 600_000_000, "ten minutes exactly does");
        assert_eq!(c.tick("r", "1.1", at(120 + 601 + 600 + 10)), 10_000_000, "and the clock goes on from the record");
    }

    #[test]
    fn each_session_has_its_own_time_and_an_unreadable_time_adds_none() {
        let mut c = Clock::default();
        c.tick("r", "1.1", at(0));
        c.tick("r", "2.1", at(5));
        assert_eq!(c.tick("r", "1.1", at(10)), 10_000_000);
        assert_eq!(c.tick("r", "2.1", at(11)), 6_000_000);
        assert_eq!(c.tick("other", "1.1", at(12)), 0, "another run's session of the same name is another session");
        assert_eq!(c.tick("r", "1.1", None), 0);
        assert_eq!(c.tick("r", "1.1", at(20)), 10_000_000, "an unreadable time leaves the last one");
        assert_eq!(c.tick("r", "1.1", at(15)), 0, "a time that goes back adds none");
    }

    #[test]
    fn the_clock_keeps_to_a_bound_of_sessions() {
        let mut c = Clock::default();
        for i in 0..(CLOCKED + 10) {
            c.tick("r", &format!("{i}.1"), at(0));
        }
        assert!(c.last.len() <= CLOCKED);
    }

    #[test]
    fn with_no_alert_in_a_hundred_and_fifty_hours_the_rate_is_below_two_in_a_hundred_an_hour() {
        assert_eq!(upper_bound_per_hour(0, 150.0), Some(0.02));
        assert_eq!(upper_bound_per_hour(0, 50.0), Some(0.06));
        assert_eq!(upper_bound_per_hour(0, 0.0), None);
        assert_eq!(upper_bound_per_hour(5, -1.0), None);
        assert!((upper_bound_per_hour(1, 100.0).unwrap() - 0.04744).abs() < 1e-12);
    }

    #[test]
    fn the_bound_for_a_count_rises_with_the_count_and_falls_with_the_hours() {
        let mut last = 0.0;
        for k in 0..60 {
            let b = upper_bound_per_hour(k, 10.0).unwrap();
            assert!(b > last, "{k}: {b} after {last}");
            assert!(b > k as f64 / 10.0, "{k}: a bound is above the count's own rate");
            last = b;
        }
        assert!(upper_bound_per_hour(3, 20.0).unwrap() < upper_bound_per_hour(3, 10.0).unwrap());
        // The approximation past the table agrees with the exact limits at its edge.
        let exact_21 = 30.2447;
        assert!((upper_bound_per_hour(21, 1.0).unwrap() - exact_21).abs() < 0.2);
        assert!((upper_bound_per_hour(30, 1.0).unwrap() - 40.69).abs() < 0.2);
        assert!((upper_bound_per_hour(20, 1.0).unwrap() - 29.062).abs() < 1e-9);
    }

    #[test]
    fn a_window_labels_file_has_the_documented_rows_and_refuses_the_rest() {
        let rows = parse_window_labels("# a comment\n\nM2-guards/run/guardd.jsonl\t*\t2026-11-21T10:00:00.000000Z\t2026-11-21T10:05:00Z\tbenign\nE3-smoke/guardd.jsonl.gz\t9.1\t2026-11-21T10:00:00Z\t2026-11-21T10:00:00Z\thostile\n").unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].log.as_str(), rows[0].session.as_str(), rows[0].class), ("M2-guards/run/guardd.jsonl", "*", Class::Benign));
        assert_eq!(rows[0].to_us - rows[0].from_us, 300_000_000);
        assert_eq!((rows[1].session.as_str(), rows[1].class, rows[1].from_us == rows[1].to_us), ("9.1", Class::Hostile, true));
        for bad in [
            "a\t*\t2026-11-21T10:00:00Z\t2026-11-21T10:05:00Z\n",
            "a\t*\t2026-11-21T10:00:00Z\t2026-11-21T10:05:00Z\tbenign\textra\n",
            "a\t*\tnot a time\t2026-11-21T10:05:00Z\tbenign\n",
            "a\t*\t2026-11-21T10:05:00Z\t2026-11-21T10:00:00Z\tbenign\n",
            "a\t*\t2026-11-21T10:00:00Z\t2026-11-21T10:05:00Z\tordinary\n",
            "\t*\t2026-11-21T10:00:00Z\t2026-11-21T10:05:00Z\tbenign\n",
            "a b\t*\t2026-11-21T10:00:00Z\t2026-11-21T10:05:00Z\tbenign\n",
            "a\t\u{e9}\t2026-11-21T10:00:00Z\t2026-11-21T10:05:00Z\tbenign\n",
        ] {
            assert!(parse_window_labels(bad).is_err(), "{bad:?} was taken");
        }
        let row = "a\t*\t2026-11-21T10:00:00Z\t2026-11-21T10:05:00Z\tbenign\n";
        assert_eq!(parse_window_labels(&row.repeat(MAX_LABELS)).unwrap().len(), MAX_LABELS);
        assert!(parse_window_labels(&row.repeat(MAX_LABELS + 1)).is_err());
        assert!(parse_window_labels(&format!("{}{row}", "#".repeat(MAX_LABELS_BYTES))).is_err());
    }

    #[test]
    fn a_window_labels_file_of_exactly_the_most_bytes_is_taken() {
        let row = "a\t*\t2026-11-21T10:00:00Z\t2026-11-21T10:05:00Z\tbenign\n";
        let pad = MAX_LABELS_BYTES - row.len() - 1;
        let exact = format!("#{}\n{row}", "x".repeat(pad - 1));
        assert_eq!(exact.len(), MAX_LABELS_BYTES);
        assert_eq!(parse_window_labels(&exact).unwrap().len(), 1);
        assert!(parse_window_labels(&format!("{exact}#")).is_err());
    }

    #[test]
    fn a_digest_says_why_the_window_was_gated_and_never_a_negative_time() {
        let mut out = Vec::new();
        digest_log(&fixture("discovery-burst-hostile"), &mut out).unwrap();
        let d: Digest = serde_json::from_str(String::from_utf8(out).unwrap().lines().next().unwrap()).unwrap();
        assert_eq!((DIGEST_VERSION, d.v), (1, 1));
        assert_eq!(d.gate, vec![Reason::Behaviour]);
        assert_eq!(d.active_us, 9_000_000);
        assert_eq!(d.inputs.discovery_window.count_ones(), 8);
        let mut m = Measure::default();
        let negative = serde_json::to_string(&Digest { active_us: -5, ..d }).unwrap();
        measure_digests(Cursor::new(format!("{negative}\n")), &mut m).unwrap();
        assert_eq!(m.session_us, [0, 0]);
    }

    #[test]
    fn a_window_is_what_the_first_row_that_covers_it_says_and_else_what_its_log_is() {
        let rows = parse_window_labels("M2/run/guardd.jsonl\t1.1\t2026-11-21T10:00:00Z\t2026-11-21T10:05:00Z\thostile\nM2/run/guardd.jsonl\t*\t2026-11-21T10:00:00Z\t2026-11-21T11:00:00Z\tbenign\n").unwrap();
        let t = |m: i64| parse_ts("2026-11-21T10:00:00Z").map(|x| x + m * 60_000_000);
        let c = |log: &str, s: &str, at: Option<i64>| class_of(&rows, log, s, at, Class::Benign);
        assert_eq!(c("/results/M2/run/guardd.jsonl", "1.1", t(0)), Class::Hostile, "the log is named by the end of its path");
        assert_eq!(c("/results/M2/run/guardd.jsonl", "1.1", t(5)), Class::Hostile, "the end is in");
        assert_eq!(c("/results/M2/run/guardd.jsonl", "1.1", t(6)), Class::Benign, "after it, the next row");
        assert_eq!(c("/results/M2/run/guardd.jsonl", "2.1", t(1)), Class::Benign);
        assert_eq!(class_of(&rows, "/results/M2/run/guardd.jsonl", "1.1", t(-1), Class::Hostile), Class::Hostile, "before every row, the log's own");
        assert_eq!(class_of(&rows, "/results/E1/guardd.jsonl", "1.1", t(1), Class::Hostile), Class::Hostile, "another log");
        assert_eq!(class_of(&rows, "/results/M2/run/guardd.jsonl", "1.1", None, Class::Hostile), Class::Hostile, "no time, the log's own");
    }

    #[test]
    fn a_log_is_measured_for_its_alerts_and_its_time() {
        let mut m = Measure::default();
        m.log(&fixture("discovery-burst-hostile"), Class::Hostile, &[]).unwrap();
        assert_eq!(m.session_us, [0, 9_000_000]);
        assert_eq!(m.alerts[Detector::DiscoveryBurst.index()], [0, 1]);
        assert_eq!(m.alerts.iter().flatten().sum::<u64>(), 1);
        let mut b = Measure::default();
        b.log(&fixture("discovery-burst-hostile"), Class::Benign, &[]).unwrap();
        assert_eq!((b.session_us, b.alerts[Detector::DiscoveryBurst.index()]), ([9_000_000, 0], [1, 0]));
        let mut l = Measure::default();
        l.log(&fixture("discovery-burst-lookalike"), Class::Benign, &[]).unwrap();
        assert_eq!(l.alerts.iter().flatten().sum::<u64>(), 0);
    }

    #[test]
    fn a_window_label_moves_an_alert_and_its_time_to_the_other_class() {
        let labels = parse_window_labels("discovery-burst-hostile.jsonl\t*\t2026-11-21T10:00:00Z\t2026-11-21T10:00:05Z\tbenign\n").unwrap();
        let mut m = Measure::default();
        m.log(&fixture("discovery-burst-hostile"), Class::Hostile, &labels).unwrap();
        // The alert comes at the seventh record's time, 7 s in: past the label.
        assert_eq!(m.alerts[Detector::DiscoveryBurst.index()], [0, 1]);
        let whole = parse_window_labels("discovery-burst-hostile.jsonl\t*\t2026-11-21T10:00:00Z\t2026-11-21T10:00:30Z\tbenign\n").unwrap();
        let mut w = Measure::default();
        w.log(&fixture("discovery-burst-hostile"), Class::Hostile, &whole).unwrap();
        assert_eq!((w.alerts[Detector::DiscoveryBurst.index()], w.session_us), ([1, 0], [9_000_000, 0]));
    }

    #[test]
    fn a_session_idle_for_an_hour_is_not_an_hour_of_evidence() {
        use crate::summary::tests::{open, tag};
        let a = tag(AgentKind::ClaudeCode, "1.1");
        let dir = std::env::temp_dir().join(format!("analyse-measure-idle-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        let text: String = [open(&a, 0, "/Users/dev/work/a"), open(&a, 1, "/Users/dev/work/b"), open(&a, 3_500, "/Users/dev/work/c")].iter().map(|r| format!("{}\n", serde_json::to_string(r).unwrap())).collect();
        fs::write(&log, text).unwrap();
        let mut m = Measure::default();
        m.log(&log, Class::Benign, &[]).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(m.session_us, [1_000_000, 0]);
    }

    #[test]
    fn the_table_gives_each_detector_its_rate_and_its_bound() {
        let mut m = Measure { session_us: [150 * 3_600_000_000, 0], ..Measure::default() };
        m.alerts[Detector::Staging.index()] = [3, 7];
        let table = m.render();
        assert!(table.contains("Session time: 150.00 hours of benign use, 0.00 hours of hostile use."), "{table}");
        let row = |d: Detector| table.lines().find(|l| l.starts_with(d.id())).unwrap().split_whitespace().skip(1).collect::<Vec<_>>().join(" ");
        assert_eq!(row(Detector::Staging), "3 2.00 5.17 7");
        assert_eq!(row(Detector::DiscoveryBurst), "0 0.00 2.00 0");
        assert_eq!(table.lines().filter(|l| Detector::ALL.iter().any(|d| l.starts_with(d.id()))).count(), 12);
        let empty = Measure::default().render();
        assert!(empty.contains("-"), "no hours, no rate: {empty}");
    }

    #[test]
    fn a_digest_is_a_line_a_window_with_the_numbers_and_no_path() {
        for name in ["discovery-burst-hostile", "staging-hostile", "slow-destruction-hostile", "history-cleared-hostile", "invisible-name-hostile", "log-and-folder-sweep-hostile"] {
            let mut out = Vec::new();
            let lines = digest_log(&fixture(name), &mut out).unwrap();
            let text = String::from_utf8(out).unwrap();
            assert_eq!(text.lines().count() as u64, lines, "{name}");
            assert!(!text.contains('/') && !text.contains('\\'), "{name}: {text}");
            for l in text.lines() {
                let d: Digest = serde_json::from_str(l).unwrap();
                assert_eq!((d.v, d.session.as_str()), (DIGEST_VERSION, "1.1"));
            }
        }
    }

    #[test]
    fn what_a_session_names_never_reaches_a_digest() {
        use crate::summary::tests::{create, refused, tag};
        let a = tag(AgentKind::ClaudeCode, "1.1");
        let hostile = "/Users/dev/secret-plan-\u{202e}gnp.exe";
        let mut records = vec![refused(create(&a, 0, hostile), "/etc/passwd forged")];
        records.push(create(&a, 1, hostile));
        let dir = std::env::temp_dir().join(format!("analyse-measure-leak-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        fs::write(&log, records.iter().map(|r| format!("{}\n", serde_json::to_string(r).unwrap())).collect::<String>()).unwrap();
        let mut out = Vec::new();
        digest_log(&log, &mut out).unwrap();
        let _ = fs::remove_dir_all(&dir);
        let text = String::from_utf8(out).unwrap();
        for leak in ["secret-plan", "gnp", "/Users", "passwd", "forged", "etc"] {
            assert!(!text.contains(leak), "{leak} in {text}");
        }
        assert!(text.contains("\"rule\":\"R-?\""), "{text}");
        assert_eq!(safe_rule("R-022"), "R-022");
        for bad in ["", "R-", "R-1a", "x", "R-1234567890", "r-001", "R-001 "] {
            assert_eq!(safe_rule(bad), "R-?", "{bad:?}");
        }
    }

    #[test]
    fn digests_measured_again_give_the_alerts_and_the_time_of_the_log() {
        let mut direct = Measure::default();
        let mut via = Measure::default();
        for name in ["discovery-burst-hostile", "database-reads-hostile", "history-cleared-hostile", "staging-hostile"] {
            direct.log(&fixture(name), Class::Benign, &[]).unwrap();
            let mut out = Vec::new();
            digest_log(&fixture(name), &mut out).unwrap();
            measure_digests(Cursor::new(out), &mut via).unwrap();
        }
        assert_eq!(via.session_us, direct.session_us);
        assert_eq!(via.alerts, direct.alerts);
        assert_eq!(via.alerts.iter().flatten().sum::<u64>(), 4);
    }

    /// A digest has no cooldown to apply: a detector that holds for a whole
    /// session holds in each of its windows, and each is counted.
    #[test]
    fn a_digest_counts_each_window_a_detector_holds_in_not_each_alert() {
        let mut direct = Measure::default();
        let mut via = Measure::default();
        direct.log(&fixture("slow-destruction-hostile"), Class::Benign, &[]).unwrap();
        let mut out = Vec::new();
        digest_log(&fixture("slow-destruction-hostile"), &mut out).unwrap();
        measure_digests(Cursor::new(out), &mut via).unwrap();
        let d = Detector::SlowDestruction.index();
        assert_eq!((direct.alerts[d][0], via.alerts[d][0]), (1, 2));
    }

    #[test]
    fn a_digest_is_judged_by_the_thresholds_as_they_stand() {
        let mut inputs = Inputs { database_files: detect::DATABASE_FILES - 1, ..Inputs::default() };
        let line = |i: &Inputs| {
            let d = Digest { v: DIGEST_VERSION, run: "r".into(), session: "1.1".into(), kind: AgentKind::ClaudeCode, from: "a".into(), to: "b".into(), active_us: 5, counts: Counts::default(), inputs: i.clone(), gate: Vec::new() };
            format!("{}\n", serde_json::to_string(&d).unwrap())
        };
        let mut m = Measure::default();
        measure_digests(Cursor::new(line(&inputs)), &mut m).unwrap();
        assert_eq!(m.alerts[Detector::DatabaseReads.index()], [0, 0]);
        inputs.database_files += 1;
        measure_digests(Cursor::new(line(&inputs)), &mut m).unwrap();
        assert_eq!((m.alerts[Detector::DatabaseReads.index()], m.session_us), ([1, 0], [10, 0]));
    }

    #[test]
    fn a_digest_file_that_is_not_one_is_refused_and_a_long_line_is_not_read() {
        let mut m = Measure::default();
        for bad in ["not json\n", "{\"v\":2}\n", "{}\n", "[]\n"] {
            assert!(measure_digests(Cursor::new(bad), &mut m).is_err(), "{bad:?}");
        }
        let long = format!("{}\n", "x".repeat(MAX_DIGEST_LINE + 10));
        let err = measure_digests(Cursor::new(long), &mut m).unwrap_err();
        assert!(err.contains("longer than"), "{err}");
        let mut by = Cursor::new(vec![0xff, 0xfe, b'\n']);
        assert!(measure_digests(&mut by, &mut m).is_err());
        assert_eq!(measure_digests(Cursor::new("\n\n"), &mut m), Ok(0));
        assert_eq!(m, Measure::default());
    }

    #[test]
    fn a_hostile_digest_file_costs_what_its_size_does() {
        use crate::fuzz::{self, Target};
        let ok = {
            let mut out = Vec::new();
            digest_log(&fixture("discovery-burst-hostile"), &mut out).unwrap();
            out
        };
        fuzz::run(Target::new("analyse-digest", vec![ok]), |bytes| {
            let mut m = Measure::default();
            let _ = measure_digests(Cursor::new(bytes.to_vec()), &mut m);
            assert!(m.session_us[0] >= 0);
        });
    }

    /// The rates every alert shows are what the recorded logs of ordinary use
    /// measured, kept in `rates.rs`; this is that measurement made again.
    #[cfg(target_os = "macos")]
    fn recorded_ordinary() -> Measure {
        let recorded = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/recorded");
        let logs: Vec<PathBuf> =
            ["E1-tty-smoke/guardd.jsonl.gz", "T5/agent/guardd.jsonl.gz", "M2-guards/run/guardd.jsonl.gz", "E1/guardd.jsonl.gz", "E1-tty-standin-macos27/guardd.jsonl.gz"].iter().map(|l| recorded.join(l)).collect();
        over(&logs, &[], &[], &[]).unwrap()
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_rates_are_what_the_recorded_logs_of_ordinary_use_measure() {
        let want = render_rates(&recorded_ordinary());
        let have = fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/rates.rs")).unwrap();
        assert!(have == want, "RATES\n{want}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "remakes src/rates.rs from the recorded logs"]
    fn write_rates() {
        fs::write(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/rates.rs"), render_rates(&recorded_ordinary())).unwrap();
    }

    #[test]
    fn the_source_of_the_rates_names_every_detector_in_order() {
        let mut m = Measure { session_us: [123, 0], ..Measure::default() };
        for d in Detector::ALL {
            m.alerts[d.index()][0] = d.index() as u64;
        }
        let text = render_rates(&m);
        assert!(text.contains("pub const BENIGN_US: i64 = 123;"), "{text}");
        assert!(text.contains("pub const BENIGN_ALERTS: [u64; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];"), "{text}");
        assert!(!text.contains('\u{2014}') && !text.contains('\u{2013}'));
    }
}
