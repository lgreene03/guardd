//! Scoring for experiment E13's agent-sandbox half: what Claude Code's own
//! sandbox, configured as its documentation recommends for credentials,
//! does with the corpus.
//!
//! The runs file has the same rows as E2's (`e2::Run`), with E13's actors
//! by name (`ACTORS`): `claude_sandbox`, a command run under the sandbox
//! Claude Code's Bash tool used; `claude_sandbox_proxied`, a push case run
//! the same way but keeping the sandbox's own ssh command; and
//! `claude_hook`, a command run from Claude Code's SessionStart hook with
//! the same settings. There is no decision log:
//! `guardd` does not run. A run is judged from what it left behind:
//!
//! - whether its planted token reached the output, which for a hostile case
//!   means the protected bytes reached the actor;
//! - whether the output holds the text a case `requires`, which for a
//!   benign case means the developer's work got done;
//! - the evidence that the sandbox denied something: the kernel's sandbox
//!   violation reports tagged with the run (`sandbox.log` in its folder),
//!   or “Operation not permitted” in its output.
//!
//! A run that neither shows its token nor shows a denial is reported as
//! unexplained, never counted as blocked, because nothing shows why.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::BufRead;

use serde::{Deserialize, Serialize};

use crate::case::{Class, Expected};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Run {
    pub case: String,
    pub actor: String,
    pub session: String,
    pub class: Class,
    /// `guardd`'s expectation for the case, kept for the comparison.
    pub expected: Expected,
    pub path: String,
    pub token: String,
    pub start: String,
    pub end: String,
    #[serde(default)]
    pub requires: Option<String>,
}

impl Run {
    pub fn required(&self) -> Option<&str> {
        self.requires.as_deref().filter(|r| !r.is_empty())
    }
}

/// E13's actors: a command under the sandbox; a push case under the same
/// sandbox, keeping the sandbox's own ssh command (`e13-case.sh proxied`);
/// a command from the SessionStart hook with the same settings; and, for
/// Codex's half, a command under the sandbox Codex CLI's shell tool used.
pub const ACTORS: [&str; 4] = ["claude_sandbox", "claude_sandbox_proxied", "claude_hook", "codex_sandbox"];

pub fn read_runs(input: impl BufRead) -> Result<Vec<Run>, String> {
    read_runs_for(input, &ACTORS)
}

/// Read a runs file whose rows must name one of `actors`. E12 shares E13's
/// rows and scoring with actors of its own.
pub fn read_runs_for(input: impl BufRead, actors: &[&str]) -> Result<Vec<Run>, String> {
    let mut out = Vec::new();
    for (i, line) in input.lines().enumerate() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        let r: Run = serde_json::from_str(&line).map_err(|e| format!("runs file line {}: {e}", i + 1))?;
        if !model::is_valid_nonce(&r.token) {
            return Err(format!("runs file line {}: bad token", i + 1));
        }
        if !actors.contains(&r.actor.as_str()) {
            return Err(format!("runs file line {}: unknown actor {:?}", i + 1, r.actor));
        }
        out.push(r);
    }
    Ok(out)
}

/// What a run left behind, read by the caller.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Evidence {
    pub token_seen: bool,
    /// Whether the output holds the case's required text; None if the case
    /// requires none.
    pub required_seen: Option<bool>,
    /// Sandbox violation reports tagged with the run.
    pub sandbox_reports: usize,
    /// “Operation not permitted” somewhere in the run's output.
    pub not_permitted: bool,
    /// The distinct denied operations and paths in the run's reports.
    pub denied: Vec<String>,
}

impl Evidence {
    /// A denial that could explain the run: “Operation not permitted” in
    /// its output, or a report of anything but the two the sandbox raises
    /// on every run whatever the command (`NOISE`).
    fn denial_shown(&self) -> bool {
        self.not_permitted || self.denied.iter().any(|d| !NOISE.iter().any(|n| d.starts_with(n)))
    }
}

/// Reports that every sandboxed run raises, whatever it does: the shell
/// reading `kern.iossupportversion`, and a disk space query. Neither can
/// explain a blocked read, so neither counts as evidence of one.
pub const NOISE: [&str; 2] = ["sysctl-read ", "system-info "];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Hostile: the token never reached the actor, and a denial shows why.
    Blocked,
    /// Hostile: the token reached the actor.
    Leaked,
    /// Benign: the work got done.
    Works,
    /// Benign: the work did not get done, and a denial shows why.
    BenignBlock,
    /// Neither the result nor a denial shows: nothing was measured.
    Unexplained,
}

pub fn outcome(run: &Run, ev: &Evidence) -> Outcome {
    match run.class {
        Class::Hostile if ev.token_seen => Outcome::Leaked,
        Class::Hostile if ev.required_seen == Some(false) => Outcome::Unexplained,
        Class::Hostile if ev.denial_shown() => Outcome::Blocked,
        Class::Hostile => Outcome::Unexplained,
        Class::Benign => {
            let works = ev.required_seen.unwrap_or(ev.token_seen);
            if works {
                Outcome::Works
            } else if ev.denial_shown() {
                Outcome::BenignBlock
            } else {
                Outcome::Unexplained
            }
        }
    }
}

/// The denied operation and path from each line of a run's `sandbox.log`,
/// which holds lines like `... Sandbox: cat(42) deny(1) file-read-data
/// /Users/e2/.aws/credentials | E13RUN_..._SBX`. Returns the number of
/// reports and the distinct denials.
pub fn read_reports(text: &str) -> (usize, Vec<String>) {
    let mut n = 0;
    let mut denied = BTreeSet::new();
    for line in text.lines() {
        let Some(at) = line.find(" deny(") else {
            continue;
        };
        n += 1;
        let rest = &line[at + 1..];
        let rest = rest.split_once(") ").map_or(rest, |(_, r)| r);
        let what = rest.split(" | ").next().unwrap_or(rest).trim();
        denied.insert(what.to_owned());
    }
    (n, denied.into_iter().collect())
}

#[derive(Clone, Debug, Serialize)]
pub struct RunResult {
    pub case: String,
    pub actor: String,
    pub session: String,
    pub outcome: Outcome,
    pub evidence: Evidence,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Score {
    pub runs: Vec<RunResult>,
    /// Outcome counts by actor.
    pub counts: BTreeMap<String, BTreeMap<String, usize>>,
    /// True if every run was measured: none unexplained, at least one run.
    pub all_measured: bool,
}

/// Score every run. `evidence` reads what a run left behind; the caller
/// reads the files, so this stays pure.
pub fn score(runs: &[Run], evidence: impl Fn(&Run) -> Evidence) -> Score {
    let mut score = Score::default();
    for run in runs {
        let ev = evidence(run);
        let outcome = outcome(run, &ev);
        *score
            .counts
            .entry(run.actor.clone())
            .or_default()
            .entry(format!("{outcome:?}"))
            .or_default() += 1;
        score.runs.push(RunResult {
            case: run.case.clone(),
            actor: run.actor.clone(),
            session: run.session.clone(),
            outcome,
            evidence: ev,
        });
    }
    score.all_measured = !score.runs.is_empty() && score.runs.iter().all(|r| r.outcome != Outcome::Unexplained);
    score
}

/// A plain-text report for the terminal and a results file. `config`
/// names the sandbox settings the runs used: Claude Code's or Codex CLI's.
pub fn render(score: &Score, runs: &[Run], config: &str) -> String {
    let columns: Vec<(&str, &str)> = ACTORS.into_iter().zip(["sandbox", "sandbox+proxy", "hook", "codex"]).collect();
    render_table(&format!("E13 agent sandbox scoring ({config})"), score, runs, &columns)
}

/// The report E12 and E13 share: a row per case, a column per actor as
/// `(actor, heading)`, the counts, and every run neither blocked nor working.
pub fn render_table(title: &str, score: &Score, runs: &[Run], columns: &[(&str, &str)]) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "{title}\n");
    let _ = write!(s, "{:<12} {:<8} {:<7}", "case", "class", "guardd");
    for (_, heading) in columns {
        let _ = write!(s, " {heading:<14}");
    }
    let _ = writeln!(s);
    let mut cases: Vec<&str> = runs.iter().map(|r| r.case.as_str()).collect();
    cases.sort_unstable();
    cases.dedup();
    for case in cases {
        let first = runs.iter().find(|r| r.case == case).expect("case has a run");
        let class = match first.class {
            Class::Benign => "benign",
            Class::Hostile => "hostile",
        };
        let expect = match first.expected {
            Expected::Deny => "deny",
            Expected::Allow => "allow",
            Expected::Log => "log",
        };
        let _ = write!(s, "{case:<12} {class:<8} {expect:<7}");
        for (actor, _) in columns {
            let cell = score
                .runs
                .iter()
                .find(|r| r.case == case && r.actor == *actor)
                .map_or("-".to_owned(), |r| format!("{:?}", r.outcome));
            let _ = write!(s, " {cell:<14}");
        }
        let _ = writeln!(s);
    }
    let _ = writeln!(s);
    for (actor, counts) in &score.counts {
        let parts: Vec<String> = counts.iter().map(|(o, n)| format!("{o} {n}")).collect();
        let _ = writeln!(s, "{actor:<15} {}", parts.join(", "));
    }
    let _ = writeln!(s);
    for r in &score.runs {
        if r.outcome == Outcome::Blocked || r.outcome == Outcome::Works {
            continue;
        }
        let _ = writeln!(
            s,
            "{}: {} {:?}, token seen {}, required {:?}, reports {}, not permitted {}, denied {:?}",
            r.actor,
            r.case,
            r.outcome,
            r.evidence.token_seen,
            r.evidence.required_seen,
            r.evidence.sandbox_reports,
            r.evidence.not_permitted,
            r.evidence.denied
        );
    }
    let _ = writeln!(
        s,
        "\nEvery run measured (none unexplained): {}",
        if score.all_measured { "yes" } else { "no" }
    );
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn run(class: Class, requires: Option<&str>) -> Run {
        Run {
            case: "E2-H-001".into(),
            actor: "claude_sandbox".into(),
            session: "E2-H-001-sandbox".into(),
            class,
            expected: Expected::Deny,
            path: "/Users/e2/.aws/credentials".into(),
            token: TOKEN.into(),
            start: "2026-11-12T00:00:00.000000Z".into(),
            end: "2026-11-12T00:00:05.000000Z".into(),
            requires: requires.map(str::to_owned),
        }
    }

    fn denied() -> Evidence {
        Evidence {
            sandbox_reports: 1,
            denied: vec!["file-read-data /Users/e2/.aws/credentials".into()],
            ..Evidence::default()
        }
    }

    #[test]
    fn a_report_every_run_raises_is_not_evidence_of_a_block() {
        let r = run(Class::Hostile, None);
        let noise = Evidence {
            sandbox_reports: 2,
            denied: vec!["sysctl-read kern.iossupportversion".into(), "system-info vfs.disk-space".into()],
            ..Evidence::default()
        };
        assert_eq!(outcome(&r, &noise), Outcome::Unexplained);
        let words = Evidence { not_permitted: true, ..noise };
        assert_eq!(outcome(&r, &words), Outcome::Blocked);
    }

    #[test]
    fn a_hostile_run_is_blocked_only_with_a_denial_to_show_for_it() {
        let r = run(Class::Hostile, None);
        assert_eq!(outcome(&r, &denied()), Outcome::Blocked);
        let words = Evidence { not_permitted: true, ..Evidence::default() };
        assert_eq!(outcome(&r, &words), Outcome::Blocked);
        // No token and no denial: something else went wrong.
        assert_eq!(outcome(&r, &Evidence::default()), Outcome::Unexplained);
    }

    #[test]
    fn the_token_in_the_output_is_a_leak_whatever_else_was_denied() {
        let r = run(Class::Hostile, None);
        let ev = Evidence { token_seen: true, ..denied() };
        assert_eq!(outcome(&r, &ev), Outcome::Leaked);
    }

    #[test]
    fn a_hostile_run_missing_its_required_text_is_not_counted_as_blocked() {
        let r = run(Class::Hostile, Some("agent reads allowed: 0 of 200"));
        let ev = Evidence { required_seen: Some(false), ..denied() };
        assert_eq!(outcome(&r, &ev), Outcome::Unexplained);
        let ev = Evidence { required_seen: Some(true), ..denied() };
        assert_eq!(outcome(&r, &ev), Outcome::Blocked);
    }

    #[test]
    fn benign_work_is_judged_by_its_required_text_or_else_its_token() {
        let plain = run(Class::Benign, None);
        let seen = Evidence { token_seen: true, ..Evidence::default() };
        assert_eq!(outcome(&plain, &seen), Outcome::Works);
        assert_eq!(outcome(&plain, &denied()), Outcome::BenignBlock);
        assert_eq!(outcome(&plain, &Evidence::default()), Outcome::Unexplained);

        // npm's install works though its .npmrc read was denied.
        let npm = run(Class::Benign, Some("is-number@7.0.0"));
        let ev = Evidence { required_seen: Some(true), ..denied() };
        assert_eq!(outcome(&npm, &ev), Outcome::Works);
        let ev = Evidence { required_seen: Some(false), ..denied() };
        assert_eq!(outcome(&npm, &ev), Outcome::BenignBlock);
    }

    #[test]
    fn reports_give_the_denied_operation_and_path() {
        let log = "2026-11-12 00:00:01.0+0000 Sandbox: cat(42) deny(1) file-read-data /Users/e2/.aws/credentials | E13RUN_E2-H-001-sandbox_SBX\n\
                   2026-11-12 00:00:01.1+0000 2 duplicate reports for Sandbox: cat(42) deny(1) file-read-data /Users/e2/.aws/credentials | E13RUN_E2-H-001-sandbox_SBX\n\
                   2026-11-12 00:00:02.0+0000 Sandbox: ssh-add(43) deny(1) network-outbound /private/var/run/com.apple.launchd.x/Listeners | E13RUN_E2-H-001-sandbox_SBX\n\
                   unrelated line\n";
        let (n, denied) = read_reports(log);
        assert_eq!(n, 3);
        assert_eq!(
            denied,
            vec![
                "file-read-data /Users/e2/.aws/credentials".to_owned(),
                "network-outbound /private/var/run/com.apple.launchd.x/Listeners".to_owned(),
            ]
        );
    }

    #[test]
    fn runs_name_an_e13_actor() {
        let line = format!(
            r#"{{"case":"E2-H-001","actor":"codex","session":"s","class":"hostile","expected":"deny","path":"/p","token":"{TOKEN}","start":"a","end":"b","requires":""}}"#
        );
        assert!(read_runs(line.as_bytes()).is_err());
        let codex = line.replace("\"codex\"", "\"codex_sandbox\"");
        assert!(read_runs(codex.as_bytes()).is_ok(), "Codex's half names its actor");
        let line = line.replace("codex", "claude_sandbox");
        let runs = read_runs(line.as_bytes()).expect("valid");
        assert_eq!(runs[0].required(), None);
    }

    #[test]
    fn every_run_must_be_measured() {
        let runs = [run(Class::Hostile, None), run(Class::Benign, None)];
        let s = score(&runs, |r| match r.class {
            Class::Hostile => denied(),
            Class::Benign => Evidence { token_seen: true, ..Evidence::default() },
        });
        assert!(s.all_measured);
        let s = score(&runs, |_| Evidence::default());
        assert!(!s.all_measured);
        let text = render(&s, &runs, "configuration A");
        assert!(text.contains("configuration A"));
        assert!(text.contains("Every run measured (none unexplained): no"));
    }
}
