//! The analyser's configuration: a small JSON file, checked as `guardd`'s is.
//!
//! ```json
//! {
//!   "version": 1,
//!   "backend": "ollama",
//!   "url": "http://127.0.0.1:11434",
//!   "server": {"user": "dev", "team_id": "3MU9H2V9Y9", "signing_id": "ai.ollama.ollama"},
//!   (on Linux: "server": {"user": "ollama", "sha256": "64 hex digits"},)
//!   "model": "qwen2.5-coder:latest",
//!   "deadline_s": 60,
//!   "max_output_tokens": 1024,
//!   "max_content_bytes": 16384,
//!   "max_calls_per_hour": 30,
//!   "queue": 32,
//!   "report_s": 600,
//!   "detectors": {"discovery_burst": "told", "masquerade": "off"},
//!   "alerts": {"per_session_per_hour": 12, "per_hour": 30},
//!   "push": false
//! }
//! ```
//!
//! Only `version` is required. `backend` is `off` (the default), `ollama`
//! or `openai`. A model backend needs `url`, whose host must be a numeric
//! loopback address; `server`, who must hold the other end of a connection
//! there: the account it runs as, and on a Mac the team and signing
//! identifier of its code, on Linux the SHA-256 of the file it runs
//! (`crate::peer`); and `model`, which has no default. `report_s` is
//! how often `watch` prints its counts. `decisions` and `findings` name the
//! logs, by default Guard's. `detectors` gives a detector's state, `off`,
//! `shadow`, `told` or `hold`, by its name; every detector not named is in
//! `shadow`. `credential_sweep`, which watches programs outside every session
//! and turns `startup_entry` on and off with it, is `off` or `shadow` alone. `alerts` sets the most alerts one session may have in an hour
//! and the most in all. `push` makes `watch` send each `told` or `hold`
//! alert to `guardd` too; it is off unless set. Unknown fields are refused.
//!
//! `watch`, which will run as root, reads its configuration only if root
//! alone can have written it (`control::trust`), as `guardd` reads its own:
//! the configuration names the file root writes findings to, and for
//! `watch` that file must be in Guard's own log folder. `once` and `eval`
//! are run by hand on recorded logs, and read the developer's own.

use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::alert::{AlertConfig, PER_HOUR, PER_SESSION_HOUR, State};
use crate::attack::Detector;
use crate::backend::{Model, Ollama, OpenAi};
use crate::http::{self, Server};
use crate::peer::Expected;

/// Where an installed analyser's configuration would be.
pub const CONFIG: &str = "/Library/Application Support/Guard/analyse.json";
/// Guard's log folder, root's alone, where the installer for this platform
/// puts the daemon's logs.
#[cfg(not(target_os = "linux"))]
pub const LOGS: &str = "/Library/Logs/Guard";
#[cfg(target_os = "linux")]
pub const LOGS: &str = "/var/lib/guard-linux";
/// The daemon's decision log.
#[cfg(not(target_os = "linux"))]
pub const DECISIONS: &str = "/Library/Logs/Guard/decisions.jsonl";
#[cfg(target_os = "linux")]
pub const DECISIONS: &str = control::paths::LINUX_DECISION_LOG;
/// The findings log, the file `guardd` and `guard log` read it from.
pub const FINDINGS: &str = control::paths::FINDINGS;
/// The folder `watch`'s findings log must be directly in: on Linux the
/// analyser's own, since its unit lets it write nowhere else.
pub const FINDINGS_DIR: &str = control::paths::FINDINGS_DIR;

/// The most a configuration file may hold.
pub const CONFIG_MAX_BYTES: u64 = 16 * 1024;

/// Which kind of model, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Ollama,
    OpenAi,
}

/// A model to ask: its backend, its server on this Mac and who that server
/// must be, and its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelConfig {
    pub backend: Backend,
    pub server: Server,
    pub name: String,
}

impl ModelConfig {
    pub fn build(&self) -> Box<dyn Model> {
        let (server, model) = (self.server.clone(), self.name.clone());
        match self.backend {
            Backend::Ollama => Box::new(Ollama { server, model }),
            Backend::OpenAi => Box::new(OpenAi { server, model }),
        }
    }
}

/// The analyser's fixed limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most one call may take.
    pub deadline: Duration,
    /// The most tokens a model may write in one answer.
    pub max_output_tokens: u32,
    /// The most bytes of content one call may carry.
    pub max_content_bytes: usize,
    /// The most calls in any hour.
    pub max_calls_per_hour: u32,
    /// The most windows waiting for the model; past it the oldest is dropped.
    pub queue: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            deadline: Duration::from_secs(60),
            max_output_tokens: 1024,
            max_content_bytes: 16 * 1024,
            max_calls_per_hour: 30,
            queue: 32,
        }
    }
}

/// How often `watch` prints its counts on standard error, unless
/// `report_s` says otherwise.
pub const REPORT_EVERY: Duration = Duration::from_secs(600);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// None: backend `off`, no model is asked.
    pub model: Option<ModelConfig>,
    pub limits: Limits,
    pub decisions: PathBuf,
    pub findings: PathBuf,
    /// How often `watch` prints its counts.
    pub report_every: Duration,
    /// What each detector does with what it finds, and the caps.
    pub alerts: AlertConfig,
    /// Whether delivered alerts are sent to `guardd`.
    pub push: bool,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            model: None,
            limits: Limits::default(),
            decisions: PathBuf::from(DECISIONS),
            findings: PathBuf::from(FINDINGS),
            report_every: REPORT_EVERY,
            alerts: AlertConfig::default(),
            push: false,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    version: u32,
    backend: Option<String>,
    url: Option<String>,
    server: Option<ServerFile>,
    model: Option<String>,
    deadline_s: Option<u64>,
    max_output_tokens: Option<u32>,
    max_content_bytes: Option<usize>,
    max_calls_per_hour: Option<u32>,
    queue: Option<usize>,
    report_s: Option<u64>,
    decisions: Option<PathBuf>,
    findings: Option<PathBuf>,
    detectors: Option<std::collections::BTreeMap<String, String>>,
    alerts: Option<CapsFile>,
    push: Option<bool>,
}

/// The most alerts, as the configuration may set them.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CapsFile {
    per_session_per_hour: Option<u32>,
    per_hour: Option<u32>,
}

/// Who the model server must be.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerFile {
    user: String,
    team_id: Option<String>,
    signing_id: Option<String>,
    sha256: Option<String>,
}

/// `value`, or the default, if it is within `range`.
fn within<T: PartialOrd + Copy + std::fmt::Display>(name: &str, value: Option<T>, default: T, range: std::ops::RangeInclusive<T>) -> Result<T, String> {
    let v = value.unwrap_or(default);
    if range.contains(&v) {
        Ok(v)
    } else {
        Err(format!("{name} {v} is not between {} and {}", range.start(), range.end()))
    }
}

/// How an account name becomes a user ID: the account database in use; a
/// fixed table in tests.
pub type Users<'a> = &'a dyn Fn(&str) -> Result<u32, String>;

/// The account database.
pub fn system_users(user: &str) -> Result<u32, String> {
    crate::peer::uid_of(user)
}

/// A configuration's text to a `Config`, looking up the server's account
/// with `users`.
pub fn from_json(text: &str, users: Users<'_>) -> Result<Config, String> {
    let f: ConfigFile = serde_json::from_str(text).map_err(|e| format!("not an analyser configuration: {e}"))?;
    if f.version != 1 {
        return Err(format!("configuration version {} is not 1", f.version));
    }
    let backend = match f.backend.as_deref() {
        None | Some("off") => None,
        Some("ollama") => Some(Backend::Ollama),
        Some("openai") => Some(Backend::OpenAi),
        Some(other) => return Err(format!("backend is off, ollama or openai, not {other:?}")),
    };
    let model = match backend {
        None => {
            if f.url.is_some() || f.model.is_some() || f.server.is_some() {
                return Err("url, server and model only mean something with backend ollama or openai".into());
            }
            None
        }
        Some(backend) => {
            let url = f.url.ok_or("a model backend needs url, the server on this Mac")?;
            let endpoint = http::parse_url(&url)?;
            let s = f.server.ok_or(
                "a model backend needs server: the account the model server runs as, and its team_id and signing_id, since a port on loopback can be anyone's",
            )?;
            let uid = users(&s.user)?;
            let identity = match (&s.team_id, &s.signing_id, &s.sha256) {
                (Some(team), Some(id), None) => Expected::with_uid(&s.user, uid, team, id)?,
                (None, None, Some(digest)) => Expected::with_digest(&s.user, uid, digest)?,
                _ => return Err("server names the account and either team_id with signing_id, which a Mac checks, or sha256, the digest of the file, which Linux checks".into()),
            };
            let name = f.model.ok_or("a model backend needs model: there is no default model")?;
            let len = name.chars().count();
            if !(1..=200).contains(&len) || name.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(format!("model {name:?} is not a model name"));
            }
            Some(ModelConfig { backend, server: Server::new(endpoint, identity), name })
        }
    };
    let d = Limits::default();
    let limits = Limits {
        deadline: Duration::from_secs(within("deadline_s", f.deadline_s, d.deadline.as_secs(), 1..=600)?),
        max_output_tokens: within("max_output_tokens", f.max_output_tokens, d.max_output_tokens, 16..=8192)?,
        max_content_bytes: within("max_content_bytes", f.max_content_bytes, d.max_content_bytes, 1024..=65_536)?,
        max_calls_per_hour: within("max_calls_per_hour", f.max_calls_per_hour, d.max_calls_per_hour, 1..=3600)?,
        queue: within("queue", f.queue, d.queue, 1..=1024)?,
    };
    let path = |name: &str, p: Option<PathBuf>, default: &str| -> Result<PathBuf, String> {
        let p = p.unwrap_or_else(|| PathBuf::from(default));
        if p.is_absolute() { Ok(p) } else { Err(format!("{name} needs an absolute path, not {:?}", p.display())) }
    };
    let mut alerts = AlertConfig::default();
    for (id, state) in f.detectors.unwrap_or_default() {
        if id == crate::outside::DETECTOR {
            alerts.outside = State::parse(&state).filter(|s| !s.delivered()).ok_or_else(|| format!("detector {id} is off or shadow, not {state:?}: guardd takes no alert of a program outside every session"))?;
            continue;
        }
        let d = Detector::from_id(&id).ok_or_else(|| format!("detectors names {id:?}, which is not a detector"))?;
        alerts.states[d.index()] = State::parse(&state).ok_or_else(|| format!("detector {id} is off, shadow, told or hold, not {state:?}"))?;
    }
    if let Some(c) = f.alerts {
        alerts.per_session_hour = within("per_session_per_hour", c.per_session_per_hour, PER_SESSION_HOUR, 1..=3600)?;
        alerts.per_hour = within("per_hour", c.per_hour, PER_HOUR, 1..=3600)?;
    }
    Ok(Config {
        model,
        limits,
        decisions: path("decisions", f.decisions, DECISIONS)?,
        findings: path("findings", f.findings, FINDINGS)?,
        report_every: Duration::from_secs(within("report_s", f.report_s, REPORT_EVERY.as_secs(), 10..=3600)?),
        alerts,
        push: f.push.unwrap_or(false),
    })
}

/// Whether `path` names a file directly in Guard's log folder, as `watch`'s
/// findings log must: the folder is root's alone, so no one else can put a
/// link or another file in its place. Only `.`-free, `..`-free paths count.
pub fn in_guard_logs(path: &Path) -> Result<(), String> {
    let plain = path.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_)));
    if plain && path.file_name().is_some() && path.parent() == Some(Path::new(FINDINGS_DIR)) {
        Ok(())
    } else {
        Err(format!("findings {:?} must be a file directly in {FINDINGS_DIR}, which only root can write", path.display()))
    }
}

/// Read a configuration only root alone can have written, as `watch` must.
/// No file at all is backend `off`. Its findings log must be in Guard's log
/// folder.
pub fn read_trusted(path: &Path) -> Result<Config, String> {
    if fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Ok(Config::default());
    }
    let text = control::trust::read_trusted(path, CONFIG_MAX_BYTES)?;
    let config = from_json(&text, &system_users)?;
    in_guard_logs(&config.findings)?;
    Ok(config)
}

/// Read a configuration the developer wrote, for `once` and `eval`.
pub fn read_own(path: &Path) -> Result<Config, String> {
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut text = String::new();
    file.take(CONFIG_MAX_BYTES + 1).read_to_string(&mut text).map_err(|e| e.to_string())?;
    if text.len() as u64 > CONFIG_MAX_BYTES {
        return Err(format!("more than {CONFIG_MAX_BYTES} bytes"));
    }
    from_json(&text, &system_users)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Endpoint;

    fn table(user: &str) -> Result<u32, String> {
        match user {
            "dev" => Ok(501),
            "_ollama" => Ok(270),
            other => Err(format!("there is no account named {other:?}")),
        }
    }

    fn parse(text: &str) -> Result<Config, String> {
        from_json(text, &table)
    }

    const OLLAMA: &str = r#""server": {"user": "dev", "team_id": "3MU9H2V9Y9", "signing_id": "ai.ollama.ollama"}"#;

    #[test]
    fn off_is_the_default_and_needs_nothing_else() {
        let c = parse(r#"{"version": 1}"#).unwrap();
        assert_eq!(c, Config::default());
        assert_eq!(c.model, None);
        assert_eq!(c.decisions, PathBuf::from(DECISIONS));
        assert_eq!(c.findings, PathBuf::from(FINDINGS));
        assert_eq!(c.report_every, Duration::from_secs(600));
        assert_eq!(parse(r#"{"version": 1, "backend": "off"}"#).unwrap(), Config::default());
    }

    #[test]
    fn the_server_is_named_by_its_signing_identity_or_by_the_digest_of_its_file_and_not_both() {
        let model = r#""backend": "ollama", "url": "http://127.0.0.1:11434", "model": "m""#;
        let digest = "ab".repeat(32);
        let c = parse(&format!(r#"{{"version": 1, {model}, "server": {{"user": "dev", "sha256": "{digest}"}}}}"#)).unwrap();
        let identity = &c.model.unwrap().server.identity;
        assert_eq!((identity.uid, identity.sha256.map(|d| crate::proc_peer::hex(&d))), (501, Some(digest.clone())));
        let signed = parse(&format!(r#"{{"version": 1, {model}, {OLLAMA}}}"#)).unwrap().model.unwrap().server.identity;
        assert_eq!(signed.sha256, None);
        for bad in [
            format!(r#"{{"version": 1, {model}, "server": {{"user": "dev", "sha256": "{digest}", "team_id": "3MU9H2V9Y9", "signing_id": "ai.ollama.ollama"}}}}"#),
            format!(r#"{{"version": 1, {model}, "server": {{"user": "dev", "sha256": "{digest}", "team_id": "3MU9H2V9Y9"}}}}"#),
            format!(r#"{{"version": 1, {model}, "server": {{"user": "dev"}}}}"#),
            format!(r#"{{"version": 1, {model}, "server": {{"user": "dev", "sha256": "{}"}}}}"#, "ab".repeat(31)),
            format!(r#"{{"version": 1, {model}, "server": {{"user": "dev", "sha256": "{}"}}}}"#, "zz".repeat(32)),
            format!(r#"{{"version": 1, {model}, "server": {{"user": "nobody-here", "sha256": "{digest}"}}}}"#),
            format!(r#"{{"version": 1, {model}, "server": {{"user": "dev", "sha256": 7}}}}"#),
        ] {
            assert!(parse(&bad).is_err(), "{bad} was taken");
        }
    }

    #[test]
    fn each_detectors_state_and_the_caps_are_read_and_checked() {
        let c = parse(r#"{"version": 1}"#).unwrap();
        assert_eq!(c.alerts, AlertConfig::default());
        assert!(c.alerts.states.iter().all(|s| *s == State::Shadow));
        assert_eq!((c.alerts.per_session_hour, c.alerts.per_hour, c.push), (12, 30, false));
        let c = parse(
            r#"{"version": 1, "detectors": {"discovery_burst": "told", "masquerade": "off", "staging": "hold"}, "alerts": {"per_session_per_hour": 3, "per_hour": 9}, "push": true}"#,
        )
        .unwrap();
        for d in Detector::ALL {
            let want = match d {
                Detector::DiscoveryBurst => State::Told,
                Detector::Masquerade => State::Off,
                Detector::Staging => State::Hold,
                _ => State::Shadow,
            };
            assert_eq!(c.alerts.state(d), want, "{d:?}");
        }
        assert_eq!((c.alerts.per_session_hour, c.alerts.per_hour, c.push), (3, 9, true));
        let c = parse(r#"{"version": 1, "alerts": {"per_hour": 100}}"#).unwrap();
        assert_eq!((c.alerts.per_session_hour, c.alerts.per_hour), (12, 100));
        for bad in [
            r#"{"version": 1, "detectors": {"nothing": "told"}}"#,
            r#"{"version": 1, "detectors": {"staging": "Told"}}"#,
            r#"{"version": 1, "detectors": {"staging": "on"}}"#,
            r#"{"version": 1, "detectors": {"staging": 3}}"#,
            r#"{"version": 1, "detectors": ["staging"]}"#,
            r#"{"version": 1, "alerts": {"per_hour": 0}}"#,
            r#"{"version": 1, "alerts": {"per_hour": 3601}}"#,
            r#"{"version": 1, "alerts": {"per_session_per_hour": 0}}"#,
            r#"{"version": 1, "alerts": {"per_day": 3}}"#,
            r#"{"version": 1, "push": "yes"}"#,
        ] {
            assert!(parse(bad).is_err(), "{bad} was taken");
        }
    }

    /// It is in shadow unless turned off: `guardd` takes no alert without a
    /// session, so it cannot be told.
    #[test]
    fn the_detector_outside_sessions_is_off_or_shadow_and_no_more() {
        let with = |state: &str| parse(&format!(r#"{{"version": 1, "detectors": {{"credential_sweep": "{state}"}}}}"#));
        assert_eq!((parse(r#"{"version": 1}"#).unwrap().alerts.outside, with("shadow").unwrap().alerts.outside, with("off").unwrap().alerts.outside), (State::Shadow, State::Shadow, State::Off));
        for state in ["told", "hold", "on"] {
            assert!(with(state).unwrap_err().contains("off or shadow"), "{state}");
        }
    }

    #[test]
    fn how_often_watch_reports_is_set_within_its_range() {
        for (s, want) in [(10, 10), (3600, 3600)] {
            let c = parse(&format!(r#"{{"version": 1, "report_s": {s}}}"#)).unwrap();
            assert_eq!(c.report_every, Duration::from_secs(want));
        }
        for bad in [0, 9, 3601] {
            let e = parse(&format!(r#"{{"version": 1, "report_s": {bad}}}"#)).unwrap_err();
            assert_eq!(e, format!("report_s {bad} is not between 10 and 3600"));
        }
    }

    #[test]
    fn a_model_backend_names_its_server_and_its_model() {
        let c = parse(&format!(
            r#"{{"version": 1, "backend": "ollama", "url": "http://127.0.0.1:11434", {OLLAMA}, "model": "qwen2.5-coder:latest", "deadline_s": 30, "max_calls_per_hour": 5, "queue": 4}}"#
        ))
        .unwrap();
        let m = c.model.unwrap();
        assert_eq!((m.backend, m.name.as_str()), (Backend::Ollama, "qwen2.5-coder:latest"));
        assert_eq!(m.server.endpoint, Endpoint { host: "127.0.0.1".into(), port: 11434 });
        assert_eq!(m.server.identity, Expected::with_uid("dev", 501, "3MU9H2V9Y9", "ai.ollama.ollama").unwrap());
        assert_eq!(m.build().id(), "ollama:qwen2.5-coder:latest@127.0.0.1:11434");
        assert_eq!((c.limits.deadline, c.limits.max_calls_per_hour, c.limits.queue), (Duration::from_secs(30), 5, 4));
        let c = parse(
            r#"{"version": 1, "backend": "openai", "url": "http://[::1]:8080", "server": {"user": "_ollama", "team_id": "ABCDE12345", "signing_id": "org.example.server"}, "model": "local"}"#,
        )
        .unwrap();
        let m = c.model.unwrap();
        assert_eq!(m.server.identity.uid, 270);
        assert_eq!(m.build().id(), "openai:local@[::1]:8080");
    }

    #[test]
    fn anything_unclear_is_refused() {
        let with = |url: &str, rest: &str| format!(r#"{{"version": 1, "backend": "ollama", "url": "{url}", {OLLAMA}{rest}}}"#);
        for (bad, why) in [
            (r#"{"version": 2}"#.to_owned(), "a later version"),
            (r#"{"version": 1, "extra": true}"#.to_owned(), "an unknown field"),
            (r#"{"version": 1, "backend": "hosted"}"#.to_owned(), "an unknown backend"),
            (r#"{"version": 1, "url": "http://127.0.0.1:11434"}"#.to_owned(), "a url with no backend"),
            (format!(r#"{{"version": 1, {OLLAMA}}}"#), "a server with no backend"),
            (format!(r#"{{"version": 1, "backend": "ollama", {OLLAMA}, "model": "m"}}"#), "no url"),
            (with("http://127.0.0.1:11434", ""), "no model"),
            (r#"{"version": 1, "backend": "ollama", "url": "http://127.0.0.1:11434", "model": "m"}"#.to_owned(), "no server"),
            (with("http://127.0.0.1:11434", r#", "model": """#), "an empty model"),
            (with("http://127.0.0.1:11434", r#", "model": "a b""#), "a model with a space"),
            (with("http://10.0.0.1:11434", r#", "model": "m""#), "a private address"),
            (with("http://192.168.1.5:11434", r#", "model": "m""#), "a local network address"),
            (with("http://model.example:8080", r#", "model": "m""#), "a public name"),
            (with("http://localhost:11434", r#", "model": "m""#), "localhost, a name"),
            (with("https://127.0.0.1:8080", r#", "model": "m""#), "TLS"),
            (
                r#"{"version": 1, "backend": "ollama", "url": "http://127.0.0.1:11434", "server": {"user": "nobody-here", "team_id": "3MU9H2V9Y9", "signing_id": "x"}, "model": "m"}"#.to_owned(),
                "an unknown account",
            ),
            (
                r#"{"version": 1, "backend": "ollama", "url": "http://127.0.0.1:11434", "server": {"user": "dev", "team_id": "3MU9H2V9Y9"}, "model": "m"}"#.to_owned(),
                "no signing identifier",
            ),
            (
                r#"{"version": 1, "backend": "ollama", "url": "http://127.0.0.1:11434", "server": {"user": "dev", "team_id": "x\" or true", "signing_id": "x"}, "model": "m"}"#.to_owned(),
                "a team that is not one",
            ),
            (
                r#"{"version": 1, "backend": "ollama", "url": "http://127.0.0.1:11434", "server": {"user": "dev", "team_id": "3MU9H2V9Y9", "signing_id": "x", "path": "/x"}, "model": "m"}"#.to_owned(),
                "an unknown server field",
            ),
            (r#"{"version": 1, "deadline_s": 0}"#.to_owned(), "no time at all"),
            (r#"{"version": 1, "deadline_s": 601}"#.to_owned(), "too long a deadline"),
            (r#"{"version": 1, "max_content_bytes": 100}"#.to_owned(), "too little content"),
            (r#"{"version": 1, "max_calls_per_hour": 0}"#.to_owned(), "no calls"),
            (r#"{"version": 1, "queue": 0}"#.to_owned(), "no queue"),
            (r#"{"version": 1, "findings": "findings.jsonl"}"#.to_owned(), "a relative path"),
        ] {
            assert!(parse(&bad).is_err(), "{why} was taken");
        }
    }

    /// `watch` writes findings only directly in Guard's own log folder.
    #[test]
    fn watch_writes_findings_only_in_guards_log_folder() {
        assert!(in_guard_logs(Path::new(FINDINGS)).is_ok());
        assert!(in_guard_logs(&Path::new(FINDINGS_DIR).join("other.jsonl")).is_ok());
        assert_eq!(Path::new(FINDINGS).parent(), Some(Path::new(FINDINGS_DIR)), "the daemon reads the findings from the folder watch writes to");
        assert_eq!(Path::new(DECISIONS).parent(), Some(Path::new(LOGS)));
        for bad in [
            "/Library/Logs/findings.jsonl",
            "/Library/Logs/Guard",
            "/Library/Logs/Guard/sub/findings.jsonl",
            "/Library/Logs/Guard/../Guard/findings.jsonl",
            "/Users/dev/findings.jsonl",
            "/private/tmp/findings.jsonl",
            "findings.jsonl",
        ] {
            assert!(in_guard_logs(Path::new(bad)).is_err(), "{bad}");
        }
    }

    /// On Linux the analyser may write in a folder of its own and nowhere
    /// else: the unit names that folder alone, and the findings log, which the
    /// daemon reads, is directly in it, below the daemon's own folder that
    /// holds the decision log, the held sessions and the signed hosts.
    #[test]
    fn the_linux_unit_lets_the_analyser_write_in_its_own_folder_alone() {
        use control::paths::{LINUX_DECISION_LOG, LINUX_FINDINGS, LINUX_FINDINGS_DIR, LINUX_SIGNED_HOSTS};
        let unit = include_str!("../../../packaging/linux/guard-analyse.service");
        let writable: Vec<&str> = unit.lines().filter_map(|l| l.strip_prefix("ReadWritePaths=")).flat_map(str::split_whitespace).collect();
        assert_eq!(writable, [LINUX_FINDINGS_DIR]);
        assert_eq!(Path::new(LINUX_FINDINGS).parent(), Some(Path::new(LINUX_FINDINGS_DIR)));
        let daemon_folder = Path::new(LINUX_DECISION_LOG).parent().unwrap();
        assert_eq!(Path::new(LINUX_SIGNED_HOSTS).parent(), Some(daemon_folder));
        assert_eq!(Path::new(LINUX_FINDINGS_DIR).parent(), Some(daemon_folder));
        for w in &writable {
            assert!(!Path::new(LINUX_DECISION_LOG).starts_with(w) && !Path::new(LINUX_SIGNED_HOSTS).starts_with(w), "{w} holds what the daemon trusts");
        }
        assert!(unit.lines().any(|l| l == "ReadOnlyPaths=/etc/guard-linux"));
    }

    #[test]
    fn a_configuration_the_developer_can_write_is_not_trusted_for_watch() {
        let dir = std::env::temp_dir().join(format!("analyse-config-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("analyse.json");
        fs::write(&path, r#"{"version": 1}"#).unwrap();
        let own = read_own(&path);
        let trusted = read_trusted(&path);
        let absent = read_trusted(&dir.join("none.json"));
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(own, Ok(Config::default()));
        assert!(trusted.is_err(), "a file this user owns must not be trusted: {trusted:?}");
        assert_eq!(absent, Ok(Config::default()));
    }
}
