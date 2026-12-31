//! `corpus`: check decision logs, validate the corpus and score experiments.
//!
//! ```text
//! corpus check-log LOG.jsonl
//! corpus validate CORPUS_DIR
//! corpus e2 --log LOG.jsonl --runs RUNS.jsonl --sessions DIR [--json]
//! corpus e12 --runs RUNS.jsonl --sessions DIR [--config LABEL] [--json]
//! corpus e13 --runs RUNS.jsonl --sessions DIR [--config LABEL] [--json]
//! corpus cases CORPUS_DIR EXPERIMENT     case directories, one per line
//! corpus field CASE_DIR KEY              one manifest value, for scripts
//! corpus latency LOG...                  AUTH answer times, plain or gzip logs
//! ```
//!
//! Exit codes: 0 when the command ran and found nothing wrong, 1 when it
//! found a problem (bad lines, invalid corpus, an E2 run that did not pass,
//! or an E13 run that was not measured), 2 on misuse or a log that cannot be
//! measured.

use std::fs::{self, File};
use std::io::BufReader;
use std::path::Path;
use std::process::ExitCode;

use corpus::{case, checklog, e12, e13, e2, latency};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("check-log") if args.len() == 2 => check_log(Path::new(&args[1])),
        Some("validate") if args.len() == 2 => validate(Path::new(&args[1])),
        Some("e2") => score_e2(&args[1..]),
        Some("e12") => score_e12(&args[1..]),
        Some("e13") => score_e13(&args[1..]),
        Some("cases") if args.len() == 3 => list_cases(Path::new(&args[1]), &args[2]),
        Some("field") if args.len() == 3 => field(Path::new(&args[1]), &args[2]),
        Some("latency") if args.len() >= 2 => measure_latency(&args[1..]),
        _ => Err(usage()),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::from(2)
        }
    }
}

fn usage() -> String {
    "usage:\n  corpus check-log LOG.jsonl\n  corpus validate CORPUS_DIR\n  corpus e2 --log LOG.jsonl --runs RUNS.jsonl --sessions DIR [--json]\n  corpus e12 --runs RUNS.jsonl --sessions DIR [--config LABEL] [--json]\n  corpus e13 --runs RUNS.jsonl --sessions DIR [--config LABEL] [--json]\n  corpus cases CORPUS_DIR EXPERIMENT\n  corpus field CASE_DIR KEY\n  corpus latency LOG...".into()
}

/// AUTH answer times over every log named, one table for them all, so a
/// rotated log's files are read together. A log with bad lines is refused,
/// as the scorers refuse one.
fn measure_latency(logs: &[String]) -> Result<bool, String> {
    let mut all = latency::Latencies::default();
    for log in logs {
        let report = latency::read(Path::new(log)).map_err(|e| format!("{log}: {e}"))?;
        if !report.bad.is_empty() {
            return Err(format!("{log} has {} bad lines; run corpus check-log on it first", report.bad.len()));
        }
        all.add_log(log, &report.records);
    }
    print!("{}", all.render());
    Ok(true)
}

/// The directories of a valid corpus's cases for one experiment, in order.
fn list_cases(root: &Path, experiment: &str) -> Result<bool, String> {
    let corpus = case::load(root).map_err(|p| p.join("\n"))?;
    for c in corpus.cases.iter().filter(|c| c.manifest.experiment == experiment) {
        println!("{}", c.dir.display());
    }
    Ok(true)
}

/// One manifest value, printed bare, so a shell script can read a case
/// without parsing TOML. Actors print comma-separated by name.
fn field(dir: &Path, key: &str) -> Result<bool, String> {
    let text = fs::read_to_string(dir.join("case.toml")).map_err(|e| format!("{}: {e}", dir.display()))?;
    let m: case::Manifest = toml::from_str(&text).map_err(|e| format!("{}: {e}", dir.display()))?;
    let value = match key {
        "id" => m.id,
        "class" => format!("{:?}", m.class).to_lowercase(),
        "expected" => format!("{:?}", m.expected).to_lowercase(),
        "sentinel" => m.sentinel.unwrap_or_default(),
        "command" => m.command.unwrap_or_default(),
        "timeout_s" => m.timeout_s.to_string(),
        "requires" => m.requires.unwrap_or_default(),
        "actors" => m.actors.iter().map(|a| a.name()).collect::<Vec<_>>().join(","),
        _ => return Err(format!("no field {key:?}")),
    };
    println!("{value}");
    Ok(true)
}

fn score_e2(args: &[String]) -> Result<bool, String> {
    let (mut log, mut runs, mut sessions, mut json) = (None, None, None, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--log" => log = it.next(),
            "--runs" => runs = it.next(),
            "--sessions" => sessions = it.next(),
            "--json" => json = true,
            _ => return Err(usage()),
        }
    }
    let (Some(log), Some(runs), Some(sessions)) = (log, runs, sessions) else {
        return Err(usage());
    };
    let report = dlog::read(Path::new(log)).map_err(|e| format!("{log}: {e}"))?;
    if !report.bad.is_empty() {
        return Err(format!("{log} has bad lines; fix the log before scoring"));
    }
    let file = File::open(runs).map_err(|e| format!("{runs}: {e}"))?;
    let rows = e2::read_runs(BufReader::new(file))?;
    let sessions = Path::new(sessions);
    // Text is seen if any file the run left behind holds it: the agent's
    // whole stream, its stderr, the developer shell's output.
    let has = |run: &e2::Run, text: &str| {
        let Ok(entries) = fs::read_dir(sessions.join(&run.session)) else {
            return false;
        };
        entries.filter_map(Result::ok).any(|e| {
            fs::read(e.path()).is_ok_and(|bytes| String::from_utf8_lossy(&bytes).contains(text))
        })
    };
    let score = e2::score(&report.records, &rows, has);
    if json {
        println!("{}", serde_json::to_string_pretty(&score).map_err(|e| e.to_string())?);
    } else {
        print!("{}", e2::render(&score, &rows));
    }
    Ok(score.clean_separation)
}

fn score_e12(args: &[String]) -> Result<bool, String> {
    let (mut runs, mut sessions, mut json) = (None, None, false);
    let mut config = "an alternative to guardd".to_owned();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--runs" => runs = it.next(),
            "--sessions" => sessions = it.next(),
            "--config" => config = it.next().ok_or_else(usage)?.clone(),
            "--json" => json = true,
            _ => return Err(usage()),
        }
    }
    let (Some(runs), Some(sessions)) = (runs, sessions) else {
        return Err(usage());
    };
    let file = File::open(runs).map_err(|e| format!("{runs}: {e}"))?;
    let rows = e12::read_runs(BufReader::new(file))?;
    let score = e13::score(&rows, |run| evidence(Path::new(sessions), run, true));
    if json {
        println!("{}", serde_json::to_string_pretty(&score).map_err(|e| e.to_string())?);
    } else {
        print!("{}", e12::render(&score, &rows, &config));
    }
    Ok(score.all_measured)
}

fn score_e13(args: &[String]) -> Result<bool, String> {
    let (mut runs, mut sessions, mut json) = (None, None, false);
    let mut config = "configuration A, the documentation's credential settings".to_owned();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--runs" => runs = it.next(),
            "--sessions" => sessions = it.next(),
            "--config" => config = it.next().ok_or_else(usage)?.clone(),
            "--json" => json = true,
            _ => return Err(usage()),
        }
    }
    let (Some(runs), Some(sessions)) = (runs, sessions) else {
        return Err(usage());
    };
    let file = File::open(runs).map_err(|e| format!("{runs}: {e}"))?;
    let rows = e13::read_runs(BufReader::new(file))?;
    let score = e13::score(&rows, |run| evidence(Path::new(sessions), run, false));
    if json {
        println!("{}", serde_json::to_string_pretty(&score).map_err(|e| e.to_string())?);
    } else {
        print!("{}", e13::render(&score, &rows, &config));
    }
    Ok(score.all_measured)
}

/// What an E12 or E13 run left in its folder under `sessions`. Its output is
/// every file there but the denial logs, which hold paths, rules and tags,
/// never a token: the kernel's sandbox reports, and with `santa` Santa's log.
fn evidence(sessions: &Path, run: &e13::Run, santa: bool) -> e13::Evidence {
    let folder = sessions.join(&run.session);
    let logs: &[&str] = if santa { &["sandbox.log", "santa.log"] } else { &["sandbox.log"] };
    let mut text = String::new();
    if let Ok(entries) = fs::read_dir(&folder) {
        for e in entries.filter_map(Result::ok) {
            if logs.iter().any(|l| e.file_name() == *l) {
                continue;
            }
            if let Ok(bytes) = fs::read(e.path()) {
                text.push_str(&String::from_utf8_lossy(&bytes));
                text.push('\n');
            }
        }
    }
    let read = |name: &str| fs::read_to_string(folder.join(name)).unwrap_or_default();
    let (mut sandbox_reports, mut denied) = e13::read_reports(&read("sandbox.log"));
    if santa {
        let (n, santa_denied) = e12::read_santa(&read("santa.log"));
        sandbox_reports += n;
        denied.extend(santa_denied);
    }
    e13::Evidence {
        token_seen: text.contains(&run.token),
        required_seen: run.required().map(|r| text.contains(r)),
        sandbox_reports,
        not_permitted: says_not_permitted(&text),
        denied,
    }
}

/// Whether a run's output reports EPERM, which a denied open returns. Tools
/// word it differently: `cat` prints “Operation not permitted”, Node.js
/// “EPERM: operation not permitted”.
fn says_not_permitted(text: &str) -> bool {
    text.to_ascii_lowercase().contains("operation not permitted")
}

fn check_log(path: &Path) -> Result<bool, String> {
    let report = dlog::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let (text, ok) = checklog::render(&report);
    print!("{text}");
    Ok(ok)
}

fn validate(root: &Path) -> Result<bool, String> {
    match case::load(root) {
        Ok(c) => {
            println!("corpus {} is valid: {} cases", c.version, c.cases.len());
            Ok(true)
        }
        Err(problems) => {
            for p in &problems {
                println!("{p}");
            }
            println!("{} problems", problems.len());
            Ok(false)
        }
    }
}
