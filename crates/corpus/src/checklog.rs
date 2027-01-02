//! `corpus check-log`: does every line parse and validate, and are there
//! gaps in each run's sequence numbers? A gap means records were dropped
//! under load (see the dlog crate), so it fails the check, as a bad line does.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use dlog::ReadReport;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct RunSummary {
    pub records: usize,
    pub first_seq: u64,
    pub last_seq: u64,
    pub missing: u64,
    pub duplicates: u64,
}

pub fn summarise(report: &ReadReport) -> BTreeMap<String, RunSummary> {
    let mut seqs: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for r in &report.records {
        seqs.entry(r.run.clone()).or_default().push(r.seq);
    }
    seqs.into_iter()
        .map(|(run, mut s)| {
            s.sort_unstable();
            let first = s[0];
            let last = s[s.len() - 1];
            let mut dups = 0u64;
            for w in s.windows(2) {
                if w[0] == w[1] {
                    dups += 1;
                }
            }
            let distinct = s.len() as u64 - dups;
            let summary = RunSummary {
                records: s.len(),
                first_seq: first,
                last_seq: last,
                missing: (last - first + 1) - distinct,
                duplicates: dups,
            };
            (run, summary)
        })
        .collect()
}

/// The report, and whether the log is whole: every line valid and no
/// sequence number missing.
pub fn render(report: &ReadReport) -> (String, bool) {
    let mut s = String::new();
    let runs = summarise(report);
    let ok = report.bad.is_empty() && runs.values().all(|r| r.missing == 0);
    let _ = writeln!(
        s,
        "{} records parsed and valid, {} bad lines",
        report.records.len(),
        report.bad.len()
    );
    for b in report.bad.iter().take(50) {
        let _ = writeln!(s, "  line {}: {}", b.line, b.error);
    }
    if report.bad.len() > 50 {
        let _ = writeln!(s, "  ... and {} more", report.bad.len() - 50);
    }
    for (run, r) in runs {
        let _ = writeln!(
            s,
            "run {run}: {} records, seq {} to {}, {} missing, {} duplicated",
            r.records, r.first_seq, r.last_seq, r.missing, r.duplicates
        );
    }
    (s, ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::*;

    fn rec(run: &str, seq: u64) -> Record {
        let p = ProcessInfo {
            pid: 1,
            token: ProcessToken::for_test(1, 1),
            path: "/bin/sh".into(),
            signing_id: None,
            team_id: None,
            code: None,
        };
        Record {
            late: false,
            mach_time: None,
            project: None,
            claimed_package: None,
            wrote: false,
            trunc: false,
            schema: SCHEMA,
            ts: "2026-11-16T10:00:00.000000Z".into(),
            run: run.into(),
            seq,
            mode: Mode::Observe,
            event: EventKind::AuthExec,
            msg_version: 8,
            actor: p.clone(),
            target: Target::Process(p),
            parent_token: None,
            responsible_token: None,
            agent: None,
            marker: None,
            would: Verdict::Allow,
            sent: Answer::Allow,
            cache: false,
            credential_env: Vec::new(),
            tripwire: Vec::new(),
            npm_lifecycle_event: None,
            build_env: None,
            args: Vec::new(),
            rule: None,
            guard: None,
            latency_us: 1,
            case: None,
            canary: None,
        }
    }

    #[test]
    fn finds_gaps_and_duplicates_per_run() {
        let report = ReadReport {
            records: vec![rec("a", 0), rec("a", 1), rec("a", 4), rec("a", 4), rec("b", 7)],
            bad: vec![],
        };
        let s = summarise(&report);
        assert_eq!(
            s["a"],
            RunSummary { records: 4, first_seq: 0, last_seq: 4, missing: 2, duplicates: 1 }
        );
        assert_eq!(s["b"].missing, 0);
        let (text, ok) = render(&report);
        assert!(!ok, "a gap fails the check");
        assert!(text.contains("run a: 4 records, seq 0 to 4, 2 missing, 1 duplicated"));
        let whole = ReadReport { records: vec![rec("a", 1), rec("a", 2), rec("b", 7)], bad: vec![] };
        assert!(render(&whole).1);
    }
}
