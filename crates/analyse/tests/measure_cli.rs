//! `guard-analyse`'s measurement commands, run as a person runs them.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

fn fixture(name: &str) -> String {
    format!("{}/fixtures/{name}.jsonl", env!("CARGO_MANIFEST_DIR"))
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_guard-analyse")).args(args).output().expect("guard-analyse runs")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("analyse-cli-{name}-{}", std::process::id()));
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn digest_writes_a_line_a_window_and_says_how_many() {
    let out = run(&["digest", "--log", &fixture("slow-destruction-hostile")]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let lines: Vec<String> = text(&out.stdout).lines().map(str::to_owned).collect();
    assert_eq!(lines.len(), 5);
    assert!(text(&out.stderr).contains("guard-analyse: 5 windows"));
    for l in &lines {
        let v: serde_json::Value = serde_json::from_str(l).unwrap();
        assert_eq!((v["v"].as_u64(), v["session"].as_str()), (Some(1), Some("1.1")));
        assert!(!l.contains('/'), "{l}");
    }
}

#[test]
fn digest_to_a_file_never_replaces_one() {
    let d = temp("digest");
    let file = d.join("hostile.digest.jsonl");
    let path = file.to_str().unwrap();
    let first = run(&["digest", "--log", &fixture("discovery-burst-hostile"), "--out", path]);
    assert!(first.status.success(), "{}", text(&first.stderr));
    let kept = fs::read_to_string(&file).unwrap();
    assert_eq!(kept.lines().count(), 1);
    let again = run(&["digest", "--log", &fixture("staging-hostile"), "--out", path]);
    assert_eq!(again.status.code(), Some(2));
    assert_eq!(fs::read_to_string(&file).unwrap(), kept);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn eval_measures_digests_and_logs_and_labels() {
    let d = temp("eval");
    let file = d.join("a.digest.jsonl");
    let digest = run(&["digest", "--log", &fixture("discovery-burst-hostile"), "--out", file.to_str().unwrap()]);
    assert!(digest.status.success());
    let only = run(&["eval", "--digests", file.to_str().unwrap()]);
    assert!(only.status.success(), "{}", text(&only.stderr));
    let table = text(&only.stdout);
    assert!(table.contains("Session time: 0.00 hours of benign use, 0.00 hours of hostile use."), "{table}");
    let row = table.lines().find(|l| l.starts_with("discovery_burst")).unwrap();
    assert_eq!(row.split_whitespace().nth(1), Some("1"), "{table}");
    assert!(!table.contains("class     windows"), "no log, so no table of logs: {table}");

    let labels = d.join("labels.tsv");
    fs::write(&labels, "discovery-burst-hostile.jsonl\t*\t2026-11-21T10:00:00Z\t2026-11-21T10:00:30Z\tbenign\n").unwrap();
    let both = run(&["eval", "--hostile", &fixture("discovery-burst-hostile"), "--labels", labels.to_str().unwrap()]);
    assert!(both.status.success(), "{}", text(&both.stderr));
    let table = text(&both.stdout);
    assert!(table.contains("class     windows") && table.contains("Alerts written on hostile logs: 1"), "{table}");
    let row = table.lines().find(|l| l.starts_with("discovery_burst")).unwrap();
    assert_eq!(row.split_whitespace().skip(1).collect::<Vec<_>>()[0], "1", "the label moved the alert to benign use: {table}");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn eval_refuses_what_is_not_a_digest_or_a_label() {
    let d = temp("refuse");
    let bad = d.join("bad.jsonl");
    fs::write(&bad, "not a digest\n").unwrap();
    let out = run(&["eval", "--digests", bad.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("digest line 1"), "{}", text(&out.stderr));
    let labels = d.join("labels.tsv");
    fs::write(&labels, "a\tb\n").unwrap();
    let out = run(&["eval", "--hostile", &fixture("discovery-burst-hostile"), "--labels", labels.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("window labels line 1"), "{}", text(&out.stderr));
    for args in [&["eval"][..], &["digest"], &["digest", "--log"], &["eval", "--digests"], &["nothing"], &["eval", "x.jsonl"]] {
        assert_eq!(run(args).status.code(), Some(2), "{args:?}");
    }
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn once_prints_the_alert_for_the_hostile_session_and_none_for_its_look_alike() {
    let out = run(&["once", "--log", &fixture("masquerade-hostile")]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let lines: Vec<String> = text(&out.stdout).lines().map(str::to_owned).collect();
    if cfg!(target_os = "macos") {
        assert_eq!(lines.len(), 1);
        let v: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!((v["schema"].as_u64(), v["detector"].as_str(), v["state"].as_str()), (Some(2), Some("masquerade"), Some("shadow")));
        assert!(text(&out.stderr).contains("alerts 1 (shadow 1, told 0, hold 0) capped 0"), "{}", text(&out.stderr));
    }
    let out = run(&["once", "--log", &fixture("masquerade-lookalike")]);
    assert!(text(&out.stdout).is_empty());
}
