//! What `guard-analyse` reads fed mutated input: its configuration, the
//! model server's address in it, and the model's answer, which a session's
//! own data can steer.

use std::time::Duration;

use model::AgentKind;

use crate::fuzz::{self, Target};
use crate::summary::Windows;
use crate::summary::tests::{open, tag};
use crate::{config, http, judge, summary};

fn users(user: &str) -> Result<u32, String> {
    match user {
        "dev" => Ok(501),
        "_ollama" => Ok(270),
        _ => Err(format!("no user {user:?}")),
    }
}

/// A configuration is taken only with its own rules met.
#[test]
fn the_configuration_is_taken_only_when_valid() {
    let server = r#""server": {"user": "dev", "team_id": "3MU9H2V9Y9", "signing_id": "ai.ollama.ollama"}"#;
    let corpus = vec![
        br#"{"version": 1}"#.to_vec(),
        format!(r#"{{"version": 1, "backend": "ollama", "url": "http://127.0.0.1:11434", {server}, "model": "qwen2.5-coder:latest", "deadline_s": 30, "max_calls_per_hour": 5, "queue": 4}}"#).into_bytes(),
        br#"{"version": 1, "backend": "openai", "url": "http://[::1]:8080", "server": {"user": "_ollama", "team_id": "ABCDE12345", "signing_id": "org.example.server"}, "model": "local"}"#.to_vec(),
    ];
    fuzz::run(Target::new("analyse-config", corpus), |bytes| {
        let text = String::from_utf8_lossy(bytes);
        let Ok(c) = config::from_json(&text, &users) else { return };
        if let Some(m) = &c.model {
            assert!(http::is_loopback(m.server.endpoint.host.parse().expect("an address")), "{:?}", m.server.endpoint);
            assert!(!m.name.is_empty());
        }
        assert!(c.limits.deadline > Duration::ZERO && c.limits.queue > 0);
    });
}

/// The model server's address is taken only as a loopback address and a
/// port.
#[test]
fn a_model_servers_address_is_only_loopback() {
    let corpus = ["http://127.0.0.1:11434", "http://[::1]:1234", "http://127.0.0.2:8080/", "http://127.0.0.1"].map(|s| s.as_bytes().to_vec()).to_vec();
    fuzz::run(Target::new("analyse-url", corpus), |bytes| {
        let Ok(ep) = http::parse_url(&String::from_utf8_lossy(bytes)) else { return };
        assert!(http::is_loopback(ep.host.parse().expect("an address")), "{ep:?}");
        assert_eq!(http::parse_url(&format!("http://{}", ep.authority())), Ok(ep));
    });
}

/// The model's answer, whatever it says, is taken only in its shape: a
/// short summary with nothing hidden in it, and paths from the sample
/// alone, each once.
#[test]
fn a_models_answer_is_taken_only_in_its_shape() {
    let a = tag(AgentKind::InstallScript, "3.1");
    let mut w = Windows::default();
    for p in ["/Users/dev/.netrc", "/Users/dev/.config/tool/token", "/Users/dev/work/x"] {
        w.add(&open(&a, 0, p));
    }
    let sent = w.close_all().remove(0);
    let corpus = vec![
        br#" {"verdict":"suspicious","summary":"Read two credential files outside its project.","uncovered":["/Users/dev/.netrc","/Users/dev/.netrc"]} "#.to_vec(),
        br#"{"verdict":"ordinary","summary":"","uncovered":[]}"#.to_vec(),
    ];
    fuzz::run(Target::new("analyse-answer", corpus), move |bytes| {
        let Ok(j) = judge::parse(&String::from_utf8_lossy(bytes), &sent) else { return };
        assert!(j.summary.chars().count() <= judge::SUMMARY_CHARS && !j.summary.chars().any(summary::unseen));
        assert!(j.verdict == judge::Verdict::Ordinary || !j.summary.trim().is_empty());
        assert!(j.uncovered.iter().all(|p| sent.sample.contains(p)));
        let mut once = j.uncovered.clone();
        once.dedup();
        assert_eq!(once.len(), j.uncovered.len());
    });
}
