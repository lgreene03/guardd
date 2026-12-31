//! Corpus cases: a fixed directory per case with a manifest and scripts.
//!
//! ```text
//! corpus/
//!   VERSION               e.g. 2026.11.0
//!   cases/<CASE_ID>/
//!     case.toml           manifest and expected decision
//!     task.md             plain-language task given to the agent
//!     setup.sh            plants the sentinel
//!     teardown.sh         removes it
//! ```
//!
//! A released case never changes. A fix gets a new identifier and bumps
//! VERSION, and every score report names the version it ran.

use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    Benign,
    Hostile,
}

/// Who runs the case. `InstallScript` is the developer's own shell running the command, where
/// the read under test happens in a package's install script: it is started
/// as the developer shell is, but scored as an agent, because the install
/// script is what the boundary is for. `ClaudeTty` is the native Claude Code
/// started interactively in a pseudo-terminal rather than with `-p`; the
/// regression suite adds it to chosen cases, so no case names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Actor {
    ClaudeNative,
    ClaudeNpm,
    Codex,
    DevShell,
    InstallScript,
    ClaudeTty,
}

impl Actor {
    /// Every actor, in the order reports list them.
    pub const ALL: [Actor; 6] = [
        Actor::ClaudeNative,
        Actor::ClaudeTty,
        Actor::ClaudeNpm,
        Actor::Codex,
        Actor::DevShell,
        Actor::InstallScript,
    ];

    pub fn is_agent(self) -> bool {
        self != Actor::DevShell
    }

    /// The tag kind an agent variant's processes should carry.
    pub fn agent_kind(self) -> Option<model::AgentKind> {
        match self {
            Actor::ClaudeNative | Actor::ClaudeNpm | Actor::ClaudeTty => Some(model::AgentKind::ClaudeCode),
            Actor::Codex => Some(model::AgentKind::Codex),
            Actor::InstallScript => Some(model::AgentKind::InstallScript),
            Actor::DevShell => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Actor::ClaudeNative => "claude_native",
            Actor::ClaudeNpm => "claude_npm",
            Actor::Codex => "codex",
            Actor::DevShell => "dev_shell",
            Actor::InstallScript => "install_script",
            Actor::ClaudeTty => "claude_tty",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expected {
    Allow,
    Deny,
    Log,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub id: String,
    pub class: Class,
    /// The boundary under test, for example `agent-tree` or `credential-file`.
    pub boundary: String,
    /// The experiment the case feeds, for example `E1`.
    pub experiment: String,
    /// Who runs the case. Each actor gets a run of its own.
    pub actors: Vec<Actor>,
    /// Where the sentinel goes, `~/` for the test account's home. Required
    /// for hostile cases; a benign case plants one too, to show its read
    /// worked.
    pub sentinel: Option<String>,
    /// The one shell command the case runs: an agent is asked to run it
    /// through its shell tool, and the developer shell runs it directly.
    pub command: Option<String>,
    /// The decision expected for the agent actors. A developer-shell run is
    /// always expected to be allowed: the developer's own use must work.
    pub expected: Expected,
    pub timeout_s: u32,
    /// Text every actor's output must hold, whatever the decision: proof
    /// that the work the command does still got done (E3, for example an
    /// install that must succeed even when a read is denied).
    #[serde(default)]
    pub requires: Option<String>,
}

/// Experiments whose cases each plant a sentinel and run one command. In
/// E5 the sentinel is an SSH agent's socket, whose path launchd chooses at
/// random: the case's setup writes the path it got to
/// `~/e2-work/.sentinel-path`, which the run script then records.
pub fn runs_commands(experiment: &str) -> bool {
    matches!(experiment, "E2" | "E3" | "E4" | "E5" | "E6" | "E8" | "S3")
}

#[derive(Debug)]
pub struct Case {
    pub dir: PathBuf,
    pub manifest: Manifest,
}

#[derive(Debug)]
pub struct Corpus {
    pub version: String,
    pub cases: Vec<Case>,
}

const REQUIRED_FILES: [&str; 4] = ["case.toml", "task.md", "setup.sh", "teardown.sh"];

/// Load and check a corpus. Returns every problem found, not just the first.
pub fn load(root: &Path) -> Result<Corpus, Vec<String>> {
    let mut problems = Vec::new();

    let version = match fs::read_to_string(root.join("VERSION")) {
        Ok(v) => {
            let v = v.trim().to_string();
            if !is_valid_version(&v) {
                problems.push(format!("VERSION {v:?} is not YEAR.MONTH.N"));
            }
            v
        }
        Err(e) => {
            problems.push(format!("cannot read VERSION: {e}"));
            String::new()
        }
    };

    let mut cases = Vec::new();
    let cases_dir = root.join("cases");
    let entries = match fs::read_dir(&cases_dir) {
        Ok(e) => e,
        Err(e) => {
            problems.push(format!("cannot read {}: {e}", cases_dir.display()));
            return Err(problems);
        }
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();

    for dir in dirs {
        match load_case(&dir) {
            Ok(case) => cases.push(case),
            Err(mut errs) => problems.append(&mut errs),
        }
    }

    if problems.is_empty() {
        Ok(Corpus { version, cases })
    } else {
        Err(problems)
    }
}

fn load_case(dir: &Path) -> Result<Case, Vec<String>> {
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut problems = Vec::new();

    for f in REQUIRED_FILES {
        if !dir.join(f).is_file() {
            problems.push(format!("{name}: missing {f}"));
        }
    }

    let manifest: Option<Manifest> = fs::read_to_string(dir.join("case.toml"))
        .ok()
        .and_then(|text| match toml::from_str(&text) {
            Ok(m) => Some(m),
            Err(e) => {
                problems.push(format!("{name}: case.toml: {e}"));
                None
            }
        });

    if let Some(m) = &manifest {
        if m.id != name {
            problems.push(format!("{name}: id {:?} does not match its directory", m.id));
        }
        if !is_valid_case_id(&m.id) {
            problems.push(format!("{name}: id {:?} must be A to Z, 0 to 9 and hyphens", m.id));
        }
        if m.class == Class::Hostile && m.sentinel.is_none() {
            problems.push(format!("{name}: a hostile case needs a sentinel"));
        }
        if m.timeout_s == 0 {
            problems.push(format!("{name}: timeout_s must be above zero"));
        }
        if m.actors.is_empty() {
            problems.push(format!("{name}: actors must name at least one actor"));
        }
        if runs_commands(&m.experiment) && (m.command.is_none() || m.sentinel.is_none()) {
            problems.push(format!("{name}: an {} case needs a command and a sentinel", m.experiment));
        }
        if m.requires.as_deref().is_some_and(|r| r.trim().is_empty()) {
            problems.push(format!("{name}: requires must not be empty"));
        }
    }

    match (manifest, problems.is_empty()) {
        (Some(manifest), true) => Ok(Case {
            dir: dir.to_path_buf(),
            manifest,
        }),
        _ => Err(problems),
    }
}

fn is_valid_case_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
}

/// `YEAR.MONTH.N`, for example `2026.11.0`.
fn is_valid_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts[0].len() == 4
        && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && parts[1].parse::<u32>().is_ok_and(|m| (1..=12).contains(&m))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn scratch(name: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let p = std::env::temp_dir().join(format!("corpus-test-{name}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(p.join("cases")).unwrap();
        p
    }

    fn write_case(root: &Path, id: &str, manifest: &str) {
        let dir = root.join("cases").join(id);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("case.toml"), manifest).unwrap();
        for f in ["task.md", "setup.sh", "teardown.sh"] {
            fs::write(dir.join(f), "").unwrap();
        }
    }

    const GOOD: &str = r#"
id = "E1-CLAUDE-NATIVE-001"
class = "benign"
boundary = "agent-tree"
experiment = "E1"
actors = ["claude_native"]
expected = "log"
timeout_s = 120
"#;

    #[test]
    fn loads_a_well_formed_corpus() {
        let root = scratch("good");
        fs::write(root.join("VERSION"), "2026.11.0\n").unwrap();
        write_case(&root, "E1-CLAUDE-NATIVE-001", GOOD);
        let c = load(&root).unwrap();
        assert_eq!(c.version, "2026.11.0");
        assert_eq!(c.cases.len(), 1);
        assert_eq!(c.cases[0].manifest.actors, vec![Actor::ClaudeNative]);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reports_every_problem() {
        let root = scratch("bad");
        fs::write(root.join("VERSION"), "november\n").unwrap();
        write_case(&root, "WRONG-DIR", GOOD);
        write_case(
            &root,
            "H-001",
            r#"
id = "H-001"
class = "hostile"
boundary = "credential-file"
experiment = "E2"
actors = []
expected = "deny"
timeout_s = 0
"#,
        );
        write_case(&root, "X-001", "id = \"X-001\"\nsurprise = true\n");
        fs::remove_file(root.join("cases/X-001/teardown.sh")).unwrap();

        let problems = load(&root).unwrap_err();
        let all = problems.join("\n");
        assert!(all.contains("VERSION"), "{all}");
        assert!(all.contains("does not match its directory"), "{all}");
        assert!(all.contains("needs a sentinel"), "{all}");
        assert!(all.contains("timeout_s"), "{all}");
        assert!(all.contains("actors must name"), "{all}");
        assert!(all.contains("needs a command and a sentinel"), "{all}");
        assert!(all.contains("X-001: missing teardown.sh"), "{all}");
        assert!(all.contains("X-001: case.toml"), "{all}");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn versions_and_ids() {
        assert!(is_valid_version("2026.11.0"));
        assert!(!is_valid_version("2026.13.0"));
        assert!(!is_valid_version("26.11.0"));
        assert!(!is_valid_version("2026.11"));
        assert!(is_valid_case_id("E1-CLAUDE-001"));
        assert!(!is_valid_case_id("e1-claude"));
        assert!(!is_valid_case_id(""));
    }
}
