//! `guard diagnose`: a folder of facts for a bug report. It never holds a
//! file's content beyond Guard's own: the decision log enters only as counts
//! by rule and outcome, each file is opened by name, never through a link
//! and never at a path Guard protects, and the folder is written only where
//! no other user can write.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Map, Value};

use crate::selftest;
use crate::words::clean;

pub const USAGE: &str = "usage: guard diagnose [--out DIR]";

/// Where the installer puts each file read here.
pub const MANIFEST: &str = "/Library/Application Support/Guard/manifest.txt";
pub const DECISIONS: &str = "/Library/Logs/Guard/decisions.jsonl";
pub const ERRORS: &str = "/Library/Logs/Guard/guardd.err";
const APP_PLIST: &str = "/Applications/Guard.app/Contents/Info.plist";

/// Guard's launchd jobs: the daemon's in the system domain, the others in
/// each login session.
pub const DAEMON_JOB: &str = "local.guard.guardd";
pub const SESSION_JOBS: [&str; 2] = ["local.guard.notify", "local.guard.menu"];

/// The daemon's job: the active slot's, or the one job of a Guard installed
/// before slots, where no slot is active.
pub fn daemon_job(active: Option<control::slot::Slot>) -> String {
    active.map_or_else(|| DAEMON_JOB.to_owned(), control::slot::label)
}

/// Decision-log lines counted, and `guardd.err` lines kept.
pub const DECISION_LINES: usize = 200;
pub const ERROR_LINES: usize = 100;
/// The most read from the end of a log to find them.
const TAIL_BYTES: u64 = 2 << 20;
/// The most read of the configuration or the manifest.
const SMALL_BYTES: u64 = 64 * 1024;
/// The most kept of a command's output.
const OUTPUT_BYTES: usize = 1 << 20;

/// The settings `guardd` reads from its configuration. Any other key's value
/// is left out, so a setting added later is never copied unread.
const SETTINGS: &[&str] = &[
    "version",
    "mode",
    "log",
    "log_max_bytes",
    "log_keep",
    "log_level",
    "credential_boundary",
    "guards",
    "roots",
    "consumers",
    "exec_events",
    "quiet",
    "run",
    "control_socket",
    "control_service",
    "self_protection",
    "history",
    "forward_blocks",
];

/// The `launchctl print` keys that say a job's state. Its environment and
/// every nested section are left out.
const JOB_KEYS: &[&str] = &[
    "path",
    "state",
    "program",
    "runs",
    "pid",
    "last exit code",
    "last terminating signal",
    "immediate reason",
    "properties",
];

/// The files the bundle reads.
pub struct Sources {
    pub config: PathBuf,
    pub manifest: PathBuf,
    pub decisions: PathBuf,
    pub errors: PathBuf,
    /// The home folder whose last self-test result is shown.
    pub home: Option<PathBuf>,
}

impl Sources {
    pub fn installed(home: Option<PathBuf>) -> Sources {
        Sources {
            config: control::paths::CONFIG.into(),
            manifest: MANIFEST.into(),
            decisions: DECISIONS.into(),
            errors: ERRORS.into(),
            home,
        }
    }
}

/// What commands said: `guard status --json`, `guard coverage --json`,
/// `sw_vers`, the app's version, and `launchctl print` for each job target.
pub struct Ran {
    pub status: Result<String, String>,
    pub coverage: Result<String, String>,
    pub macos: Option<String>,
    pub app: Option<String>,
    pub jobs: Vec<(String, Result<String, String>)>,
}

impl Ran {
    fn now(uid: u32) -> Ran {
        let me = std::env::current_exe().map_err(|e| e.to_string());
        let guard = |cmd: &str| me.as_ref().map_err(Clone::clone).and_then(|p| output(p, &[cmd, "--json"]));
        let sw = |flag: &str| output(Path::new("/usr/bin/sw_vers"), &[flag]).ok().map(|v| clean(&v, 32));
        let macos = sw("-productVersion").map(|v| match sw("-buildVersion") {
            Some(b) => format!("{v} ({b})"),
            None => v,
        });
        let app = output(Path::new("/usr/bin/plutil"), &["-extract", "CFBundleShortVersionString", "raw", "-o", "-", APP_PLIST])
            .ok()
            .map(|v| clean(&v, 64));
        let mut targets = vec![format!("system/{}", daemon_job(control::slot::active()))];
        targets.extend(SESSION_JOBS.iter().map(|j| format!("gui/{uid}/{j}")));
        let jobs = targets
            .into_iter()
            .map(|t| {
                let printed = output(Path::new("/bin/launchctl"), &["print", &t]);
                (t, printed)
            })
            .collect();
        Ran { status: guard("status"), coverage: guard("coverage"), macos, app, jobs }
    }
}

/// A command's output, or why there is none.
fn output(program: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program).args(args).output().map_err(|e| format!("cannot run {}: {e}", program.display()))?;
    if !out.status.success() {
        let said = String::from_utf8_lossy(if out.stderr.is_empty() { &out.stdout } else { &out.stderr }).into_owned();
        let first = said.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
        return Err(clean(&format!("{} failed ({}): {first}", program.display(), out.status), 400));
    }
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    if text.len() > OUTPUT_BYTES {
        let mut cut = OUTPUT_BYTES;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
    }
    Ok(text.trim_end().to_owned())
}

/// Why [`open_named`] opened no file.
#[derive(Debug)]
pub enum NotOpened {
    /// Guard protects the path, so it is never opened.
    Protected,
    NoName,
    /// A symbolic link, which is never followed.
    Link,
    NotFile,
    /// It has another name, a hard link, which could be a protected file's.
    OtherName,
    /// What was opened is not what was looked at.
    Changed,
    Io(std::io::Error),
}

impl NotOpened {
    pub fn words(&self) -> String {
        match self {
            NotOpened::Protected => "Guard protects this path, so it is never read".into(),
            NotOpened::NoName => "the path names no file".into(),
            NotOpened::Link => "it is a link, which is never followed".into(),
            NotOpened::NotFile => "it is not a regular file".into(),
            NotOpened::OtherName => "it has another name, which could be a protected file's".into(),
            NotOpened::Changed => "it changed while being opened".into(),
            NotOpened::Io(e) => e.to_string(),
        }
    }
}

/// Open a file to read: one with a single name, found by that name, never
/// through a link, and never at a path Guard protects. All of this is
/// checked before the open, so a protected file is never opened at all.
/// `guard exposure` opens the agents' settings files the same way.
pub fn open_named(path: &Path) -> Result<fs::File, NotOpened> {
    let named_by = |p: &Path| p.to_str().is_none_or(|s| policy::guarded(s).is_some());
    if named_by(path) {
        return Err(NotOpened::Protected);
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(NotOpened::NoName);
    };
    let real = fs::canonicalize(parent).map_err(NotOpened::Io)?.join(name);
    if named_by(&real) {
        return Err(NotOpened::Protected);
    }
    let named = fs::symlink_metadata(&real).map_err(NotOpened::Io)?;
    if named.file_type().is_symlink() {
        return Err(NotOpened::Link);
    }
    if !named.is_file() {
        return Err(NotOpened::NotFile);
    }
    if named.nlink() != 1 {
        return Err(NotOpened::OtherName);
    }
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&real)
        .map_err(NotOpened::Io)?;
    let opened = f.metadata().map_err(NotOpened::Io)?;
    if (opened.dev(), opened.ino()) != (named.dev(), named.ino()) {
        return Err(NotOpened::Changed);
    }
    Ok(f)
}

/// [`open_named`], with a refusal for want of root said as such.
fn open_source(path: &Path) -> Result<fs::File, String> {
    open_named(path).map_err(|e| match e {
        NotOpened::Io(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            "only root can read it: sudo guard diagnose includes it".to_owned()
        }
        e => e.words(),
    })
}

/// Linux's units, asked of systemd.
pub const LINUX_UNITS: [&str; 5] = ["guardd-linux.service", "guard-bus-proxy.service", "guard-dns.service", "guard-analyse.service", "guard-notify.service"];

/// The `systemctl show` properties that say a unit's state, none of which
/// holds its command line or environment.
const UNIT_KEYS: [&str; 8] =
    ["LoadState", "ActiveState", "SubState", "UnitFileState", "NRestarts", "Result", "ExecMainStatus", "ActiveEnterTimestamp"];

/// The words the installer's record gives a setting. A value that is neither
/// one of these nor a small number, such as an account, a host or a path, is
/// left out.
const SETUP_WORDS: [&str; 14] = [
    "", "off", "on", "yes", "no", "told", "refused", "watch", "decisions", "all", "none", "pause", "stop", "shadow",
];

/// Where Linux's installer and daemon keep what the bundle reads.
pub struct LinuxSources {
    pub setup: PathBuf,
    pub decisions: PathBuf,
    pub os_release: PathBuf,
}

impl LinuxSources {
    fn installed() -> LinuxSources {
        LinuxSources {
            setup: crate::linux::SETUP_CONF.into(),
            decisions: control::paths::LINUX_DECISION_LOG.into(),
            os_release: "/usr/lib/os-release".into(),
        }
    }
}

/// What commands said on Linux: `guard status --json`, `guard coverage
/// --json`, `uname -srm`, `systemctl show` for each unit, and the daemon's
/// last journal lines.
pub struct LinuxRan {
    pub status: Result<String, String>,
    pub coverage: Result<String, String>,
    pub kernel: Option<String>,
    pub units: Vec<(String, Result<String, String>)>,
    /// Why `guardd-linux` does not run, where anything knows.
    pub why: Option<String>,
    pub journal: Result<String, String>,
}

impl LinuxRan {
    fn now() -> LinuxRan {
        let me = std::env::current_exe().map_err(|e| e.to_string());
        let guard = |cmd: &str| me.as_ref().map_err(Clone::clone).and_then(|p| output(p, &[cmd, "--json"]));
        let keys = format!("--property={}", UNIT_KEYS.join(","));
        let units = LINUX_UNITS.iter().map(|u| ((*u).to_owned(), output(Path::new("/usr/bin/systemctl"), &["show", &keys, "--", u]))).collect();
        let lines = ERROR_LINES.to_string();
        let journal = if crate::admin::is_root() {
            output(Path::new("/usr/bin/journalctl"), &["--no-pager", "--quiet", "--output=cat", "--lines", &lines, "--unit", LINUX_UNITS[0]])
        } else {
            Err("only root can read it: sudo guard diagnose includes it".into())
        };
        LinuxRan {
            status: guard("status"),
            coverage: guard("coverage"),
            kernel: output(Path::new("/usr/bin/uname"), &["-srm"]).ok(),
            units,
            why: crate::linux::why_not_running(),
            journal,
        }
    }
}

/// The installer's record, each value only where it is a setting's word or a
/// small number.
fn setup_choices(path: &Path) -> String {
    let text = match read_small(path) {
        Ok(t) => t,
        Err(e) => return format!("{}: not read: {e}\n", path.display()),
    };
    let mut out = String::new();
    for (k, v) in text.lines().filter(|l| !l.starts_with('#')).filter_map(|l| l.split_once('=')) {
        if k.is_empty() || k.len() > 40 || !k.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
            continue;
        }
        let number = v.len() <= 6 && v.bytes().all(|b| b.is_ascii_digit());
        // A user ID is a small number too.
        let private = k == "ssh_agent" || k.ends_with("_user") || k.ends_with("_account");
        let shown = if v.is_empty() || (!private && (number || SETUP_WORDS.contains(&v))) { v } else { "(set, left out)" };
        out.push_str(&format!("{k}={shown}\n"));
    }
    out
}

fn linux_units(units: &[(String, Result<String, String>)], why: Option<&str>) -> String {
    let mut out = why.map(|w| format!("guardd-linux does not guard. {}\n", clean(w, 600))).unwrap_or_default();
    for (unit, shown) in units {
        out.push_str(&clean(unit, 120));
        out.push('\n');
        match shown {
            Ok(text) => {
                for (k, v) in text.lines().filter_map(|l| l.split_once('=')).filter(|(k, _)| UNIT_KEYS.contains(k)) {
                    out.push_str(&format!("  {k} = {}\n", clean(v, 200)));
                }
            }
            Err(e) => out.push_str(&format!("  not shown: {e}\n")),
        }
    }
    out
}

/// The daemon's journal lines, but any that speaks of canaries.
fn journal(said: &Result<String, String>) -> String {
    match said {
        Ok(t) if t.is_empty() => "The journal holds no line of guardd-linux's.\n".into(),
        Ok(t) => t
            .lines()
            .filter(|l| {
                let low = l.to_lowercase();
                kept_error_line(l) && !low.contains("canar") && !low.contains("decoy")
            })
            .map(|l| clean(l, 400) + "\n")
            .collect(),
        Err(e) => format!("not read: {e}\n"),
    }
}

/// `guard status --json` for Linux's bundle, without the lines on Guard's SSH
/// agent, which name the developer's keys.
fn linux_status(said: &Result<String, String>) -> String {
    let without = said.as_ref().map_err(Clone::clone).map(|s| match serde_json::from_str::<Value>(s) {
        Ok(Value::Object(mut o)) => {
            o.remove("ssh_agent");
            Value::Object(o).to_string()
        }
        _ => s.clone(),
    });
    json_or_error(&without)
}

/// Linux's bundle, by name.
pub fn linux_bundle(src: &LinuxSources, ran: &LinuxRan) -> Vec<(&'static str, String)> {
    let daemon = ran
        .status
        .as_deref()
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .and_then(|v| v.get("version")?.as_str().map(|s| clean(s, 64)));
    let os = read_small(&src.os_release).ok().and_then(|t| {
        t.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).map(|v| clean(v.trim_matches('"'), 100))
    });
    let versions = format!(
        "guard {}\nguardd-linux {}\nsystem {}\nkernel {}\n",
        env!("CARGO_PKG_VERSION"),
        daemon.as_deref().unwrap_or("not answering"),
        os.as_deref().unwrap_or("unknown"),
        ran.kernel.as_deref().map_or_else(|| "unknown".to_owned(), |k| clean(k, 100)),
    );
    vec![
        ("versions.txt", versions),
        ("status.json", linux_status(&ran.status)),
        ("coverage.json", json_or_error(&ran.coverage)),
        ("setup.txt", setup_choices(&src.setup)),
        ("decisions.txt", decisions(&src.decisions) + &records_missing(&ran.status)),
        ("systemd.txt", linux_units(&ran.units, ran.why.as_deref())),
        ("journal.txt", journal(&ran.journal)),
    ]
}

/// A small file's text, through [`open_source`].
fn read_small(path: &Path) -> Result<String, String> {
    let f = open_source(path)?;
    let len = f.metadata().map_err(|e| e.to_string())?.len();
    if len > SMALL_BYTES {
        return Err(format!("{len} bytes, more than {SMALL_BYTES}"));
    }
    let mut bytes = Vec::new();
    f.take(SMALL_BYTES).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The last `n` lines of a log, through [`open_source`], found in at most
/// its last [`TAIL_BYTES`].
fn tail_lines(path: &Path, n: usize) -> Result<Vec<String>, String> {
    let mut f = open_source(path)?;
    let len = f.metadata().map_err(|e| e.to_string())?.len();
    let start = len.saturating_sub(TAIL_BYTES);
    f.seek(SeekFrom::Start(start)).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    f.take(TAIL_BYTES).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&bytes);
    let mut lines: Vec<&str> = text.lines().collect();
    if start > 0 && !lines.is_empty() {
        // Read from the middle of a line.
        lines.remove(0);
    }
    let skip = lines.len().saturating_sub(n);
    Ok(lines[skip..].iter().map(|l| (*l).to_owned()).collect())
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default() + "\n"
}

fn error_json(e: &str) -> String {
    pretty(&serde_json::json!({ "error": clean(e, 400) }))
}

/// A command's JSON, checked to be JSON.
fn json_or_error(r: &Result<String, String>) -> String {
    match r.as_deref().map(serde_json::from_str::<Value>) {
        Ok(Ok(mut v)) => {
            // The bundle may be read by a session, so it says nothing of the
            // canaries, not even whether they are on: no touch told, each of
            // which names a decoy, no counts, and no coverage row of R-030's.
            if let Some(o) = v.as_object_mut() {
                o.remove("canaries");
            }
            if let Some(Value::Array(rows)) = v.pointer_mut("/rows") {
                rows.retain(|r| r.get("rule").and_then(Value::as_str) != Some(policy::canary::RULE));
            }
            pretty(&v)
        }
        Ok(Err(e)) => error_json(&format!("not JSON: {e}")),
        Err(e) => error_json(e),
    }
}

fn versions(ran: &Ran, manifest: &Path) -> String {
    let guardd = ran
        .status
        .as_deref()
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .and_then(|v| v.get("version")?.as_str().map(|s| clean(s, 64)));
    let installed = match read_small(manifest) {
        Ok(text) => clean(text.lines().next().unwrap_or(""), 200),
        Err(e) => format!("{}: not read: {e}", manifest.display()),
    };
    format!(
        "guard {}\nguardd {}\nGuard.app {}\nmacOS {}\nmanifest {installed}\n",
        env!("CARGO_PKG_VERSION"),
        guardd.as_deref().unwrap_or("not answering"),
        ran.app.as_deref().unwrap_or("not found in /Applications"),
        ran.macos.as_deref().unwrap_or("unknown"),
    )
}

fn self_test(home: Option<&Path>) -> String {
    match home.and_then(selftest::load) {
        Some(r) => pretty(&serde_json::to_value(&r).unwrap_or_default()),
        None => pretty(&serde_json::json!({ "note": "no self-test result is recorded" })),
    }
}

/// The configuration, with the value of any key `guardd` does not read left
/// out.
fn config(path: &Path) -> String {
    let text = match read_small(path) {
        Ok(t) => t,
        Err(e) => return error_json(&format!("{}: not read: {e}", path.display())),
    };
    let Ok(Value::Object(all)) = serde_json::from_str::<Value>(&text) else {
        return error_json(&format!("{} is not a JSON object, so it is left out", path.display()));
    };
    let kept: Map<String, Value> = all
        .into_iter()
        .map(|(k, v)| {
            if SETTINGS.contains(&k.as_str()) {
                (k, v)
            } else {
                (clean(&k, 64), Value::String("left out: not a setting guardd reads".into()))
            }
        })
        .collect();
    pretty(&Value::Object(kept))
}

fn is_rule(s: &str) -> bool {
    s.strip_prefix("R-").is_some_and(|d| (1..=4).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()))
}

/// A decision record's rule and outcome, each only in one of its known
/// forms, so nothing else a record holds can reach the bundle.
fn outcome(r: &Map<String, Value>) -> (String, &'static str, &'static str, &'static str) {
    let pick = |key: &str, known: &[&'static str], absent: &'static str| match r.get(key) {
        None | Some(Value::Null) => absent,
        Some(Value::String(s)) => known.iter().find(|k| **k == s.as_str()).copied().unwrap_or("other"),
        Some(_) => "other",
    };
    let rule = match r.get("rule") {
        None | Some(Value::Null) => "none".to_owned(),
        Some(Value::String(s)) if is_rule(s) => s.clone(),
        Some(_) => "other".to_owned(),
    };
    (
        rule,
        pick("would", &["allow", "deny", "log"], "none"),
        pick("sent", &["allow", "deny"], "none"),
        pick("guard", &["exception", "pause"], "-"),
    )
}

fn decisions(path: &Path) -> String {
    let lines = match tail_lines(path, DECISION_LINES) {
        Ok(l) => l,
        Err(e) => return format!("{}: not read: {e}\n", path.display()),
    };
    let mut counts: BTreeMap<_, usize> = BTreeMap::new();
    let (mut unread, mut counted) = (0, 0);
    for line in &lines {
        match serde_json::from_str::<Value>(line) {
            // A decoy's record, R-030's or another rule's on
            // a decoy, is left out, so the bundle says nothing of canaries.
            Ok(Value::Object(r)) if r.get("rule").and_then(Value::as_str) == Some(policy::canary::RULE) || r.get("canary").is_some_and(|c| !c.is_null()) => {}
            Ok(Value::Object(r)) => {
                *counts.entry(outcome(&r)).or_default() += 1;
                counted += 1;
            }
            _ => {
                unread += 1;
                counted += 1;
            }
        }
    }
    let mut out = format!(
        "The last {counted} lines of {}, counted by rule and outcome. Nothing else from the log is kept.\n\ncount  rule    would  sent   guard\n",
        path.display()
    );
    for ((rule, would, sent, guard), n) in &counts {
        out.push_str(&format!("{n:>5}  {rule:<7} {would:<6} {sent:<6} {guard}\n"));
    }
    out.push_str(&format!("Lines that are not decision records: {unread}\n"));
    out
}

/// How many records a limit left out of the log, and how many it is missing,
/// as the status says: where it counts none missing, that is what is said,
/// never that none is, since what the daemon cannot tell is due a record is in
/// no count.
fn records_missing(status: &Result<String, String>) -> String {
    let status: Value = status.as_deref().ok().and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default();
    let counts = status.get("decision_log").and_then(|l| serde_json::from_value::<control::protocol::DecisionLogStatus>(l.clone()).ok());
    let held = counts.as_ref().and_then(|c| c.held_back).map_or("not known".to_owned(), |n| n.to_string());
    let mode = status.get("mode").and_then(Value::as_str).unwrap_or_default();
    let line = crate::words::log_missing_line(counts.as_ref(), mode).unwrap_or_else(|| match counts {
        Some(control::protocol::DecisionLogStatus { written: Some(n), dropped: Some(_), lost: Some(_), kernel: Some(_), late: Some(_), .. }) => {
            format!("By Guard's own counts, no record was dropped, lost or left out by a late answer since it started, and {n} were written.")
        }
        _ => "How many records Guard's log is missing is not known: the status does not say.".to_owned(),
    });
    format!("Records left out on purpose, past a limit on how many are written: {held}\n{line}\n")
}

/// The lines of `launchctl print` that say a job's state.
fn job_state(printed: &str) -> Vec<String> {
    printed
        .lines()
        .filter_map(|l| {
            let l = l.strip_prefix('\t').filter(|l| !l.starts_with('\t'))?;
            let (k, v) = l.split_once(" = ")?;
            JOB_KEYS.contains(&k).then(|| format!("  {k} = {}", clean(v, 200)))
        })
        .collect()
}

fn launchd(jobs: &[(String, Result<String, String>)]) -> String {
    let mut out = String::new();
    for (target, printed) in jobs {
        out.push_str(&clean(target, 120));
        out.push('\n');
        match printed {
            Ok(p) => {
                for l in job_state(p) {
                    out.push_str(&l);
                    out.push('\n');
                }
            }
            Err(e) => out.push_str(&format!("  not loaded: {e}\n")),
        }
    }
    out
}

/// Whether a line of guardd's error log may go into the bundle: never one
/// of R-030's, nor any line of one decision, a process's number first and
/// its answer within, which names the file it judged and, beside an R-030
/// line, a decoy. guardd as installed writes none of those; a run by hand does.
/// Nor guardd's line saying whether canaries are on.
fn kept_error_line(line: &str) -> bool {
    let decision = line.split_whitespace().next().is_some_and(|w| w.bytes().all(|b| b.is_ascii_digit()))
        && (line.contains(" allow ") || line.contains(" DENY "));
    !(line.contains("R-030") || line.contains(" decoy ") || line.starts_with("guardd: canaries ") || decision)
}

fn errors(path: &Path) -> String {
    match tail_lines(path, ERROR_LINES) {
        Ok(lines) if lines.is_empty() => format!("{} is empty.\n", path.display()),
        Ok(lines) => lines.iter().filter(|l| kept_error_line(l)).map(|l| clean(l, 400) + "\n").collect(),
        Err(e) => format!("{}: not read: {e}\n", path.display()),
    }
}

/// The bundle's files, by name.
pub fn bundle(src: &Sources, ran: &Ran) -> Vec<(&'static str, String)> {
    vec![
        ("versions.txt", versions(ran, &src.manifest)),
        ("status.json", json_or_error(&ran.status)),
        ("coverage.json", json_or_error(&ran.coverage)),
        ("self-test.json", self_test(src.home.as_deref())),
        ("guardd.json", config(&src.config)),
        ("decisions.txt", decisions(&src.decisions) + &records_missing(&ran.status)),
        ("launchd.txt", launchd(&ran.jobs)),
        ("guardd.err.txt", errors(&src.errors)),
    ]
}

/// The first of `folders`, nearest first, as (owner, mode), that a user
/// other than root and `uid` could write into, or whose owner could let
/// one.
fn others_can_write(folders: &[(u32, u32)], uid: u32) -> Option<usize> {
    folders.iter().position(|&(owner, mode)| (owner != 0 && owner != uid) || mode & 0o022 != 0)
}

/// Refuse to write `dir` unless no user but root and `uid` can write the
/// folder it goes in, or any folder above that.
fn safe_parent(dir: &Path, uid: u32) -> Result<(), String> {
    let parent = dir.parent().ok_or("the bundle needs a folder to go in")?;
    let real = fs::canonicalize(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    let folders: Vec<&Path> = real.ancestors().collect();
    let owners = folders
        .iter()
        .map(|d| fs::metadata(d).map(|m| (m.uid(), m.mode())).map_err(|e| format!("{}: {e}", d.display())))
        .collect::<Result<Vec<_>, _>>()?;
    match others_can_write(&owners, uid) {
        Some(i) => Err(format!(
            "another user can write {}, so the bundle is not written there. Name a folder of your own with --out.",
            folders[i].display()
        )),
        None => Ok(()),
    }
}

/// Write the bundle into `dir`, a new folder only its writer can read.
fn write(dir: &Path, files: &[(&str, String)]) -> Result<(), String> {
    fs::DirBuilder::new().mode(0o700).create(dir).map_err(|e| format!("cannot make {}: {e}", dir.display()))?;
    for (name, text) in files {
        let path = dir.join(name);
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .and_then(|mut f| f.write_all(text.as_bytes()))
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    Ok(())
}

/// Who writes the bundle: the caller, or under sudo the developer who ran
/// it, as (uid, gid to take).
fn writer() -> (u32, Option<u32>) {
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    let id = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u32>().ok());
    match (euid, id("SUDO_UID")) {
        (0, Some(uid)) if uid != 0 => (uid, id("SUDO_GID")),
        _ => (euid, None),
    }
}

/// Under sudo, write as the developer, so root never writes into a folder
/// the developer could have prepared.
fn become_writer(uid: u32, gid: Option<u32>) -> Result<(), String> {
    // SAFETY: these take plain ids, and each result is checked.
    unsafe {
        if libc::geteuid() == uid {
            return Ok(());
        }
        if let Some(g) = gid
            && libc::setegid(g) != 0
        {
            return Err(format!("cannot take group {g}: {}", std::io::Error::last_os_error()));
        }
        if libc::seteuid(uid) != 0 {
            return Err(format!("cannot write as uid {uid}: {}", std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

fn out_arg(args: &[String]) -> Result<Option<PathBuf>, String> {
    match args {
        [] => Ok(None),
        [flag, dir] if flag == "--out" && !dir.is_empty() => Ok(Some(PathBuf::from(dir))),
        _ => Err(USAGE.into()),
    }
}

/// Whether `args` are ones `guard diagnose` takes.
pub fn check(args: &[String]) -> Result<(), String> {
    out_arg(args).map(|_| ())
}

/// `guard diagnose [--out DIR]`: write the bundle to DIR, a new folder, by
/// default `guard-diagnose-TIME` in the current folder, and print its path.
pub fn run(args: &[String]) -> Result<(), String> {
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let dir = match out_arg(args)? {
        Some(d) => cwd.join(d),
        None => cwd.join(format!("guard-diagnose-{}", crate::time::now_unix())),
    };
    let root = crate::admin::is_root();
    let (uid, gid) = writer();
    safe_parent(&dir, uid)?;
    let files = if cfg!(target_os = "linux") {
        linux_bundle(&LinuxSources::installed(), &LinuxRan::now())
    } else {
        bundle(&Sources::installed(crate::words::home().map(PathBuf::from)), &Ran::now(uid))
    };
    become_writer(uid, gid)?;
    safe_parent(&dir, uid)?;
    write(&dir, &files)?;
    println!("{}", dir.display());
    if !root {
        let own = if cfg!(target_os = "linux") { "guardd-linux's journal" } else { "guardd's errors" };
        eprintln!("The decision log and {own} are root's alone: sudo guard diagnose includes them.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The bundle, written where a session may read it, never
    /// names a decoy: the status keeps the canaries' counts and none of the
    /// touches told, and guardd's error log loses every line of R-030's.
    #[test]
    fn the_bundle_never_names_a_decoy() {
        let status = json!({"pid": 1, "canaries": {"on": true, "watched": 4, "outside_told": 1, "told": [{"file": "/Users/e2/.config/velmora/.env"}]}});
        let shown = json_or_error(&Ok(status.to_string()));
        assert!(!shown.contains("velmora"), "{shown}");
        // Nor does it say whether canaries are on: no canaries in
        // the status, no R-030 row in the coverage, no line of guardd's
        // saying so, and no R-030 record counted.
        assert!(!shown.contains("canaries") && shown.contains("\"pid\": 1"), "{shown}");
        let coverage = json!({"rows": [{"name": "AWS credentials", "rule": "R-001"}, {"name": "decoy credentials", "rule": "R-030", "read": "Told, not refused (R-030): 4 watched"}]});
        let shown = json_or_error(&Ok(coverage.to_string()));
        assert!(!shown.contains("R-030") && !shown.contains("decoy") && shown.contains("R-001"), "{shown}");
        let lines = ["guardd: run 1, enforce", "4242 /bin/cat - open allow R-030 decoy 0123456789abcdef", "4242 /bin/cat - open allow R-001 /Users/e2/.aws/credentials.bak decoy", "guardd: canaries on: 4 decoys watched for e2", "guardd: canaries off: no register"];
        let kept: Vec<&str> = lines.iter().copied().filter(|l| kept_error_line(l)).collect();
        assert_eq!(kept, vec!["guardd: run 1, enforce"]);
        let dir = fixture("decoys-counted");
        let log = dir.join("decisions.jsonl");
        fs::write(&log, "{\"rule\":\"R-001\",\"would\":\"deny\",\"sent\":\"deny\"}\n{\"rule\":\"R-030\",\"would\":\"log\",\"sent\":\"allow\",\"canary\":\"0123456789abcdef\"}\n{\"rule\":\"R-001\",\"would\":\"deny\",\"sent\":\"deny\",\"canary\":\"0123456789abcdef\"}\n").unwrap();
        let counted = decisions(&log);
        assert!(!counted.contains("R-030") && counted.contains("The last 1 lines") && counted.contains("not decision records: 0"), "{counted}");
        let _ = fs::remove_dir_all(&dir);
    }

    const SECRET: &str = "AKIAFIXTURESECRET0123456789";

    fn fixture(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("guard-diagnose-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    const PRINT: &str = "system/local.guard.guardd = {\n\tactive count = 1\n\tpath = /Library/LaunchDaemons/local.guard.guardd.plist\n\tstate = running\n\n\tprogram = /Library/Application Support/Guard/slots/a/guardd.app/Contents/MacOS/guardd\n\tenvironment = {\n\t\tTOKEN => AKIAFIXTURESECRET0123456789\n\t}\n\n\tresource coalition = {\n\t\tstate = active\n\t}\n\truns = 2\n\tpid = 412\n\tlast exit code = 0\n}";

    fn ran() -> Ran {
        Ran {
            status: Ok(r#"{"pid":412,"version":"0.0.1","mode":"enforce"}"#.into()),
            coverage: Err("guard: Guard is not running: no socket".into()),
            macos: Some("26.1 (25B78)".into()),
            app: Some("0.0.1".into()),
            jobs: vec![
                ("system/local.guard.guardd".into(), Ok(PRINT.into())),
                ("gui/501/local.guard.menu".into(), Err("Could not find service".into())),
            ],
        }
    }

    /// A credential, and logs and settings that name it and carry its
    /// secret wherever a record could: in arguments, a marker, a case, a
    /// forged rule, a line that is not a record, an unknown setting.
    fn world(d: &Path) -> (PathBuf, Sources, Vec<String>) {
        let cred = d.join("home/.aws/credentials");
        fs::create_dir_all(cred.parent().unwrap()).unwrap();
        fs::write(&cred, format!("[default]\naws_secret_access_key = {SECRET}\n")).unwrap();
        let file = cred.display().to_string();
        let rec = |rule: Value, would: &str, sent: &str, extra: Value| {
            let mut r = json!({"schema": 1, "rule": rule, "would": would, "sent": sent, "target": {"type": "file", "path": file}});
            r.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            r.to_string()
        };
        let mut log: Vec<String> = (0..250).map(|_| rec(json!("R-001"), "deny", "deny", json!({"args": [SECRET]}))).collect();
        log.push(rec(json!(SECRET), "deny", "deny", json!({})));
        log.push(rec(Value::Null, "allow", "allow", json!({"marker": SECRET, "case": SECRET, "guard": "exception"})));
        log.push(format!("{SECRET} is not a record"));
        let decisions = d.join("decisions.jsonl");
        fs::write(&decisions, log.join("\n") + "\n").unwrap();
        let errors = d.join("guardd.err");
        let err: Vec<String> = (0..150).map(|i| format!("guardd: line {i}")).chain(["guardd: \u{1b}[31mred\u{7}".to_owned()]).collect();
        fs::write(&errors, err.join("\n") + "\n").unwrap();
        let config = d.join("guardd.json");
        fs::write(&config, json!({"version": 1, "mode": "enforce", "log": "/Library/Logs/Guard/decisions.jsonl", "token": SECRET}).to_string()).unwrap();
        let manifest = d.join("manifest.txt");
        fs::write(&manifest, "Guard 0.0.1 (abc123)\n0123  /bin/guard\n").unwrap();
        let src = Sources { config, manifest, decisions, errors, home: Some(d.join("home")) };
        (cred, src, log)
    }

    fn assert_clean(files: &[(&str, String)], log: &[String]) {
        for (name, text) in files {
            assert!(!text.contains(SECRET), "{name} holds the secret:\n{text}");
            assert!(!text.contains("aws_secret_access_key"), "{name} holds the credential's content");
            for line in text.lines() {
                assert!(!log.iter().any(|l| l == line), "{name} holds a log line: {line}");
            }
        }
    }

    fn file<'a>(files: &'a [(&str, String)], name: &str) -> &'a str {
        &files.iter().find(|(n, _)| *n == name).unwrap().1
    }

    #[test]
    fn the_bundle_holds_counts_and_guards_own_words_but_no_file_content() {
        let d = fixture("content");
        let (_, src, log) = world(&d);
        let files = bundle(&src, &ran());
        assert_clean(&files, &log);

        let counts = file(&files, "decisions.txt");
        assert!(counts.starts_with("The last 200 lines of "), "{counts}");
        assert!(counts.contains("  197  R-001   deny   deny   -\n"), "{counts}");
        assert!(counts.contains("    1  other   deny   deny   -\n"), "{counts}");
        assert!(counts.contains("    1  none    allow  allow  exception\n"), "{counts}");
        assert!(counts.contains("Lines that are not decision records: 1\n"), "{counts}");

        let err = file(&files, "guardd.err.txt");
        assert_eq!(err.lines().count(), ERROR_LINES);
        assert_eq!(err.lines().next(), Some("guardd: line 51"));
        assert_eq!(err.lines().last(), Some("guardd: [31mred"));

        let config: Value = serde_json::from_str(file(&files, "guardd.json")).unwrap();
        assert_eq!(config["mode"], "enforce");
        assert_eq!(config["token"], "left out: not a setting guardd reads");

        let versions = file(&files, "versions.txt");
        assert!(versions.starts_with(&format!("guard {}\nguardd 0.0.1\nGuard.app 0.0.1\nmacOS 26.1 (25B78)\n", env!("CARGO_PKG_VERSION"))));
        assert!(versions.contains("manifest Guard 0.0.1 (abc123)\n"), "{versions}");

        let jobs = file(&files, "launchd.txt");
        assert_eq!(
            jobs,
            "system/local.guard.guardd\n  path = /Library/LaunchDaemons/local.guard.guardd.plist\n  state = running\n  program = /Library/Application Support/Guard/slots/a/guardd.app/Contents/MacOS/guardd\n  runs = 2\n  pid = 412\n  last exit code = 0\ngui/501/local.guard.menu\n  not loaded: Could not find service\n"
        );
        let status: Value = serde_json::from_str(file(&files, "status.json")).unwrap();
        assert_eq!(status["pid"], 412);
        let coverage: Value = serde_json::from_str(file(&files, "coverage.json")).unwrap();
        assert_eq!(coverage["error"], "guard: Guard is not running: no socket");
        assert_eq!(file(&files, "self-test.json"), pretty(&json!({"note": "no self-test result is recorded"})));
        let _ = fs::remove_dir_all(&d);
    }

    /// What the log is missing is said beside its counts, and is not known,
    /// never none, where the status gives no count or not all of them.
    #[test]
    fn the_bundle_says_what_the_log_is_missing_or_that_it_is_not_known() {
        let said = |status: Value| records_missing(&Ok(status.to_string()));
        let missing = said(json!({"mode": "observe", "decision_log": {"written": 7, "dropped": 1, "lost": 0, "kernel": 0, "late": 2, "late_refused": 2, "held_back": 12}}));
        assert!(missing.starts_with("Records left out on purpose, past a limit on how many are written: 12\nGuard's log is missing 3 records since it started: ") && missing.contains("saved login"), "{missing}");
        assert_eq!(said(json!({"mode": "enforce", "decision_log": {"written": 7, "dropped": 0, "lost": 0, "kernel": 0, "late": 0, "held_back": 0}})), "Records left out on purpose, past a limit on how many are written: 0\nBy Guard's own counts, no record was dropped, lost or left out by a late answer since it started, and 7 were written.\n");
        let unknown = "Records left out on purpose, past a limit on how many are written: not known\nHow many records Guard's log is missing is not known: the status does not say.\n";
        for status in [json!({"mode": "enforce"}), json!({"decision_log": null}), json!({"decision_log": {"written": 7, "dropped": 0, "lost": 0, "kernel": 0}}), json!({"decision_log": {"written": 7, "dropped": 0, "lost": 0, "late": 0}})] {
            assert_eq!(said(status), unknown);
        }
        assert_eq!(records_missing(&Err("no socket".into())), unknown);
        let d = fixture("missing");
        let (_, src, _) = world(&d);
        let status = json!({"mode": "enforce", "decision_log": {"written": 7, "dropped": 4, "lost": 0, "late": 0}}).to_string();
        let mac = bundle(&src, &Ran { status: Ok(status.clone()), ..ran() });
        let linux = linux_bundle(
            &LinuxSources { setup: d.join("none"), decisions: src.decisions.clone(), os_release: d.join("none") },
            &LinuxRan { status: Ok(status), coverage: Err("x".into()), kernel: None, units: Vec::new(), why: None, journal: Err("x".into()) },
        );
        for files in [mac, linux] {
            assert!(file(&files, "decisions.txt").ends_with("Guard's log is missing 4 records since it started: 4 that came faster than Guard could write them.\n"));
        }
        let _ = fs::remove_dir_all(&d);
    }

    /// The status names what its reader could see anyway, the accounts and
    /// paths of the roots and exceptions, as the usage text warns.
    #[test]
    fn linuxs_status_keeps_its_paths_and_loses_its_decoys_and_keys() {
        let status = json!({
            "pid": 7, "uid": 1000, "roots": ["claude_code:path:/home/mary/.local/bin/claude"],
            "guards": {"exceptions": [{"path": "/home/mary/.aws/credentials"}]},
            "canaries": {"on": true}, "ssh_agent": {"uid": 1000, "lines": ["key mary@laptop"]},
        });
        let shown = linux_status(&Ok(status.to_string()));
        for kept in ["/home/mary/.local/bin/claude", "/home/mary/.aws/credentials"] {
            assert!(shown.contains(kept), "{shown}");
        }
        for left_out in ["canaries", "mary@laptop"] {
            assert!(!shown.contains(left_out), "{shown}");
        }
    }

    #[test]
    fn linuxs_bundle_holds_no_secret_host_key_or_decoy_of_its_own() {
        let d = fixture("linux");
        let (cred, src, log) = world(&d);
        let setup = d.join("setup.conf");
        fs::write(
            &setup,
            format!("# made by guard-setup.sh\nbind_tools=no\nssh_agent=mary\nanalyse_server_user=1000\nnetwork=told\nnetwork_hosts=git.example.test\ntripwire_threshold=5\nhandlers=\nbus_account=1001\nBad Key={SECRET}\nvolume_own={SECRET}\n"),
        )
        .unwrap();
        let os_release = d.join("os-release");
        fs::write(&os_release, "NAME=Ubuntu\nPRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\n").unwrap();
        let sources = |decisions: PathBuf, setup: PathBuf| LinuxSources { setup, decisions, os_release: os_release.clone() };
        let ran = LinuxRan {
            status: Ok(json!({"pid": 7, "version": "0.0.1", "canaries": {"on": true}, "ssh_agent": {"uid": 1000, "lines": ["key mary@laptop"]}}).to_string()),
            coverage: Ok(json!({"rows": [{"rule": "R-030"}, {"rule": "R-001"}]}).to_string()),
            kernel: Some("Linux 7.0.0 aarch64".into()),
            units: vec![
                (LINUX_UNITS[0].into(), Ok(format!("ActiveState=active\nNRestarts=0\nEnvironment=TOKEN={SECRET}\nExecStart={SECRET}"))),
                (LINUX_UNITS[1].into(), Err("no such unit".into())),
            ],
            why: Some("It ended\u{1b} 7 times in a row.".into()),
            journal: Ok("guardd-linux: serving\nguardd-linux: canaries are on\nguardd-linux: a Decoy was read\nred \u{1b}[31m".into()),
        };
        let files = linux_bundle(&sources(src.decisions, setup), &ran);
        assert_clean(&files, &log);
        for (name, text) in &files {
            // The folder's own name ends in this process's number, which can hold 1000.
            let low = text.replace(&*d.to_string_lossy(), "").to_lowercase();
            for word in ["mary", "example.test", "canar", "decoy", "r-030", "1000", "1001", "execstart"] {
                assert!(!low.contains(word), "{name} holds {word}:\n{text}");
            }
        }
        assert_eq!(
            file(&files, "setup.txt"),
            "bind_tools=no\nssh_agent=(set, left out)\nanalyse_server_user=(set, left out)\nnetwork=told\nnetwork_hosts=(set, left out)\n\
             tripwire_threshold=5\nhandlers=\nbus_account=(set, left out)\nvolume_own=(set, left out)\n"
        );
        assert_eq!(
            file(&files, "versions.txt"),
            format!("guard {}\nguardd-linux 0.0.1\nsystem Ubuntu 24.04.3 LTS\nkernel Linux 7.0.0 aarch64\n", env!("CARGO_PKG_VERSION"))
        );
        assert!(file(&files, "decisions.txt").contains("  197  R-001   deny   deny   -\n"));
        assert_eq!(
            file(&files, "systemd.txt"),
            "guardd-linux does not guard. It ended 7 times in a row.\nguardd-linux.service\n  ActiveState = active\n  NRestarts = 0\nguard-bus-proxy.service\n  not shown: no such unit\n"
        );
        assert_eq!(file(&files, "journal.txt"), "guardd-linux: serving\nred [31m\n");

        assert!(linux_units(&[], None).is_empty(), "one that runs is not said to be stopped");

        let link = d.join("setup-link");
        std::os::unix::fs::symlink(&cred, &link).unwrap();
        let hard = d.join("decisions-hard");
        fs::hard_link(&cred, &hard).unwrap();
        let files = linux_bundle(&sources(hard, link), &ran);
        assert_clean(&files, &log);
        assert!(file(&files, "setup.txt").contains("not read: it is a link"));
        assert!(file(&files, "decisions.txt").contains("not read: it has another name"));
        let _ = fs::remove_dir_all(&d);
    }

    /// Each unit asked about is one the installer names.
    #[test]
    fn linuxs_units_are_the_installers() {
        let setup = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/linux/guard-setup.sh")).unwrap();
        for unit in LINUX_UNITS {
            assert!(setup.contains(&format!("UNIT={unit}\n")), "guard-setup.sh no longer names {unit}");
        }
    }

    #[test]
    fn a_source_that_is_a_link_or_another_name_for_a_credential_is_never_read() {
        let d = fixture("links");
        let (cred, _, log) = world(&d);
        for kind in ["link", "hard"] {
            let at = |name: &str| {
                let p = d.join(format!("{kind}-{name}"));
                match kind {
                    "link" => std::os::unix::fs::symlink(&cred, &p).unwrap(),
                    _ => fs::hard_link(&cred, &p).unwrap(),
                }
                p
            };
            let src = Sources {
                config: at("config"),
                manifest: at("manifest"),
                decisions: at("decisions"),
                errors: at("errors"),
                home: Some(d.join("home")),
            };
            let files = bundle(&src, &ran());
            assert_clean(&files, &log);
            assert!(file(&files, "decisions.txt").contains("not read: it "), "{kind}");
            assert!(file(&files, "guardd.err.txt").contains("not read: it "), "{kind}");
        }
        // A protected path is refused by its name, before anything is opened,
        // in this platform's own homes.
        let home = if cfg!(target_os = "linux") { "/home/nobody" } else { "/Users/nobody" };
        for rel in [".ssh/id_ed25519", ".aws/credentials", ".netrc"] {
            let p = format!("{home}/{rel}");
            assert_eq!(open_source(Path::new(&p)).err().as_deref(), Some("Guard protects this path, so it is never read"), "{p}");
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_bundle_is_a_new_folder_only_its_writer_can_read() {
        let d = fixture("write");
        let out = d.join("bundle");
        write(&out, &[("a.txt", "x\n".into())]).unwrap();
        assert_eq!(fs::metadata(&out).unwrap().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(out.join("a.txt")).unwrap().mode() & 0o777, 0o600);
        assert!(write(&out, &[]).is_err(), "never into a folder that is there");
        std::os::unix::fs::symlink(d.join("elsewhere"), d.join("link")).unwrap();
        assert!(write(&d.join("link"), &[("a.txt", "x\n".into())]).is_err(), "never through a link");
        assert!(!d.join("elsewhere").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_folder_another_user_can_write_is_refused() {
        let (dir, mine, root) = (0o40755, 0o40700, 0);
        assert_eq!(others_can_write(&[(501, mine), (501, dir), (root, dir)], 501), None);
        assert_eq!(others_can_write(&[(root, 0o41777), (root, dir)], 501), Some(0), "/tmp");
        assert_eq!(others_can_write(&[(502, dir), (root, dir)], 501), Some(0), "another user's");
        assert_eq!(others_can_write(&[(501, 0o40775)], 501), Some(0), "group-writable");
        assert_eq!(others_can_write(&[(501, mine), (root, 0o40775)], 501), Some(1), "a folder above");
        assert_eq!(others_can_write(&[(501, mine)], 0), Some(0), "root writes only into root's");
        assert!(safe_parent(Path::new("/tmp/guard-diagnose"), 501).is_err());
    }

    #[test]
    fn it_takes_only_an_out_folder() {
        assert_eq!(out_arg(&[]), Ok(None));
        assert_eq!(out_arg(&["--out".into(), "b".into()]), Ok(Some(PathBuf::from("b"))));
        for bad in [vec!["--out"], vec!["--out", ""], vec!["b"], vec!["--json"]] {
            let args: Vec<String> = bad.iter().map(|s| (*s).to_owned()).collect();
            assert_eq!(out_arg(&args), Err(USAGE.to_owned()), "{bad:?}");
        }
    }

    /// The bundle asks launchd about the job of the slot that enforces, and
    /// about the one job of a Guard installed before slots when no slot is
    /// named.
    #[test]
    fn the_job_asked_about_is_the_active_slots() {
        use control::slot::Slot;
        assert_eq!(daemon_job(Some(Slot::A)), "local.guard.guardd.a");
        assert_eq!(daemon_job(Some(Slot::B)), "local.guard.guardd.b");
        assert_eq!(daemon_job(None), DAEMON_JOB);
    }

    #[test]
    fn the_paths_and_jobs_are_the_installers() {
        let setup = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/guard-setup.sh")).unwrap();
        for line in [
            "logs=/Library/Logs/Guard",
            "\\\"log\\\": \\\"$logs/decisions.jsonl\\\"",
            "<string>$logs/guardd.err</string>",
            "manifest=\"$home/manifest.txt\"",
            "daemon_label=local.guard.guardd",
            "agent_label=local.guard.notify",
            "app_label=local.guard.menu",
        ] {
            assert!(setup.contains(line), "guard-setup.sh no longer has {line}");
        }
        assert_eq!(MANIFEST, format!("{}/manifest.txt", control::paths::HOME));
        assert_eq!(DECISIONS, "/Library/Logs/Guard/decisions.jsonl");
        assert_eq!(ERRORS, "/Library/Logs/Guard/guardd.err");
        assert_eq!([DAEMON_JOB, SESSION_JOBS[0], SESSION_JOBS[1]], ["local.guard.guardd", "local.guard.notify", "local.guard.menu"]);
    }
}
