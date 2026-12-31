//! What `guard log` and `guard exposure` read fed mutated input: the
//! agents' settings files, the decision log's and the
//! analyser's findings' lines, and the times they carry.

use std::fs::File;
use std::path::Path;

use crate::fuzz::{self, Target};
use crate::time::unix_ms;
use crate::timeline::{self, Finding};

/// Lines `guardd` wrote, from a recorded run.
fn recorded() -> Vec<Vec<u8>> {
    include_str!("../../../testdata/recorded/analyse-2026-11-21-macos27/ordinary.jsonl").lines().map(|l| l.as_bytes().to_vec()).collect()
}

fn finding() -> Vec<u8> {
    let f = Finding {
        schema: timeline::FINDING_SCHEMA,
        ts: "2026-11-21T18:40:00.000000Z".into(),
        run: "20261121T183751Z".into(),
        session: "19863.38243".into(),
        kind: model::AgentKind::ClaudeCode,
        outer: None,
        from: "2026-11-21T18:38:07.586618Z".into(),
        to: "2026-11-21T18:39:07.586618Z".into(),
        model: "ollama qwen2.5-coder:1.5b".into(),
        verdict: "suspicious".into(),
        summary: "read credentials, then connected".into(),
        gate: vec!["staging".into()],
        counts: serde_json::json!({"reads": 3}),
        uncovered: vec!["/Users/e2/.config/x".into()],
    };
    serde_json::to_vec(&f).unwrap()
}

/// A time is read only as a real instant of RFC 3339 in UTC: written again,
/// it gives the same date and clock.
#[test]
fn a_log_time_is_read_only_as_a_real_instant() {
    let corpus = ["2026-11-09T19:30:00.000123Z", "2024-02-29T00:00:00.000000Z", "1970-01-01T00:00:00Z", "2026-11-09T19:30:00.5Z"].map(|s| s.as_bytes().to_vec()).to_vec();
    fuzz::run(Target::new("guard-log-time", corpus).dict(&[b"02-29", b"02-30", b"02-31", b"04-31", b"T23:59:60", b"1900", b"2100"]), |bytes| {
        let ts = String::from_utf8_lossy(bytes);
        let Some(ms) = unix_ms(&ts) else { return };
        assert!(ts.ends_with('Z') && ts.len() >= 20);
        if &ts[17..19] != "60" {
            let again = model::rfc3339_utc_from_unix_secs(ms / 1000);
            assert_eq!(&again[..19], &ts[..19], "{ts:?} read as {ms}");
        }
    });
}

/// A decision log or findings log of any bytes is read to its end, every
/// record given having passed the record's own checks and every finding
/// a real window.
#[test]
fn any_log_is_read_to_its_end() {
    let dir = std::env::temp_dir().join(format!("guard-log-fuzz-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut corpus = recorded();
    corpus.push(recorded().join(&b'\n'));
    corpus.push(finding());
    corpus.push([finding(), b"\r\n\n".to_vec(), recorded().remove(0)].concat());
    let folder = dir.clone();
    fuzz::run(Target::new("guard-log-lines", corpus).cases(1500), move |bytes| {
        let path = folder.join("log.jsonl");
        std::fs::write(&path, bytes).unwrap();
        let open = |p: &Path| File::open(p).map_err(|e| e.to_string());
        // A line past the bound is counted unread, blank or not.
        let lines = bytes.split(|&b| b == b'\n').filter(|l| l.len() >= timeline::MAX_LINE || !l.iter().all(u8::is_ascii_whitespace)).count() as u64;
        let mut given = 0u64;
        let read = timeline::read_decisions(&path, &open, &mut |r, ms| {
            assert!(r.validate().is_ok() && unix_ms(&r.ts) == Some(ms));
            given += 1;
        });
        assert_eq!((read.records, read.files), (given, 1));
        assert!(read.records + read.bad_lines <= lines, "{read:?} of {lines} lines");
        let read = timeline::read_findings(&path, &open, &mut |f, ms| {
            assert_eq!(f.verdict, "suspicious");
            assert!(unix_ms(&f.from).is_some_and(|from| from <= ms) && unix_ms(&f.to) == Some(ms));
        });
        assert!(read.records + read.bad_lines <= lines);
    });
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every string in `v`, at any depth.
fn strings(v: &serde_json::Value, out: &mut Vec<String>) {
    match v {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
        serde_json::Value::Object(o) => o.iter().for_each(|(k, x)| {
            out.push(k.clone());
            strings(x, out)
        }),
        _ => {}
    }
}

/// What `guard exposure` shows of the agents' settings files, which a
/// session may write, whatever they hold: every line plain text of a
/// bounded length, with no character that could forge or hide one.
#[test]
fn the_agents_settings_are_shown_only_as_plain_short_lines() {
    use crate::extensions::{Places, codex_servers, program_path, scan, scheme_and_host, view};
    const PLACES: [&str; 6] = [".claude/settings.json", ".claude.json", ".mcp.json", ".codex/config.toml", ".cursor/mcp.json", ".gemini/settings.json"];
    let dir = std::env::temp_dir().join(format!("guard-exposure-fuzz-{}", std::process::id()));
    let corpus = vec![
        br#"{"mcpServers": {"github": {"command": "npx", "args": ["-y", "server-github"], "env": {"GITHUB_TOKEN": "x"}}, "remote": {"type": "http", "url": "https://u:p@MCP.example.invalid:8443/p?k=v#f"}, "shell": {"command": "API_KEY=v OTHER='two' /usr/local/bin/tool --key a"}}}"#.to_vec(),
        br#"{"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "GITHUB_TOKEN=x /opt/hooks/check --token y"}]}]}}"#.to_vec(),
        b"model = \"o3\"\nexperimental_instructions = \"\"\"\n[mcp_servers.fake]\n\"\"\"\n[mcp_servers.docs]  # the docs server\ncommand = \"/usr/local/bin/docs\"\nargs = [\n  \"--token\",\n  [\"nested\"],\n]\nenv = { DOCS_KEY = \"v\" }\n[mcp_servers.\"remote.api\"]\nurl = \"https://h.invalid/p\"\nbearer_token = 'b'\n".to_vec(),
        br#"{"projects": {"/Users/e2/work": {"mcpServers": {"proj": {"url": "http://u@proj.example.invalid/p"}}}}}"#.to_vec(),
    ];
    let folder = dir.clone();
    fuzz::run(Target::new("guard-exposure-settings", corpus).cases(600), move |bytes| {
        let bytes = &bytes[..bytes.len().min(1 << 20)];
        let home = folder.join("home");
        let _ = std::fs::remove_dir_all(&home);
        let place = home.join(PLACES[usize::from(bytes.last().copied().unwrap_or(0)) % PLACES.len()]);
        std::fs::create_dir_all(place.parent().unwrap()).unwrap();
        std::fs::write(&place, bytes).unwrap();
        let managed = folder.join("managed");
        let inv = scan(&Places { home: &home, project: None, managed_dir: &managed, in_script_session: false });
        let shown = serde_json::to_value(view(&inv, &home, &|_| None)).unwrap();
        let mut all = Vec::new();
        strings(&shown, &mut all);
        for s in all {
            assert!(s.chars().count() <= 2000, "a line of {} characters", s.chars().count());
            assert!(!s.chars().any(|c| c.is_control() || matches!(u32::from(c), 0x200b..=0x200f | 0x202a..=0x202e | 0x2066..=0x2069 | 0xfeff)), "{s:?}");
        }
        let text = String::from_utf8_lossy(bytes);
        if let Ok(names) = codex_servers(&text) {
            let mut sorted = names.clone();
            sorted.sort();
            sorted.dedup();
            assert_eq!(sorted.len(), names.len(), "a server named twice");
        }
        if let Some(p) = program_path(&text) {
            assert!(!p.is_empty() && !p.contains('=') && !p.contains("://"), "{p:?}");
        }
        if let Some(h) = scheme_and_host(&text) {
            let (scheme, host) = h.split_once("://").unwrap();
            assert!(!scheme.is_empty() && !host.is_empty() && !host.contains(['@', '/', '?', '#']) && h == h.to_ascii_lowercase(), "{h:?}");
        }
    });
    let _ = std::fs::remove_dir_all(&dir);
}
