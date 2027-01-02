//! What Guard holds about agent and script sessions, for `guard log
//! --session` and `guard log --sessions`; and what the analyser
//! made of them, for `guard log --findings`.
//!
//! Each account is shown what it is shown today, and nothing more. The
//! blocks come from `guardd` over the control channel, which decides from
//! the caller's audit token what it may see (`Viewer::sees` in
//! `crates/es-client/src/feed.rs`); [`Scope`] applies the same rule again
//! here, so a block of another account's, or of another session's, is never
//! shown even if one arrived. When a session started and the programs it ran
//! are only in the decision log, which is root's alone (`/Library/Logs/Guard`
//! is root's, mode 750, `packaging/guard-setup.sh`). So the log is read only
//! when the command runs as root, through `control::trust::open_trusted`, and
//! inside an agent session only for that session, as `guardd` limits what a
//! session is shown. No new channel, request or privilege is used: root
//! reads root's own files.
//!
//! The analyser's findings (`crates/analyse/src/finding.rs`) are in a log of
//! their own, root's too. A finding names its session but not the account
//! the session belongs to, so findings are shown to root alone, and inside
//! a session only that session's. A finding's summary is a model's words,
//! never Guard's: it is kept apart from blocks, as [`Entry::ModelFinding`],
//! and every word that shows one says a model wrote it (`words.rs`).
//!
//! A log is read one line at a time, at most [`MAX_LINE`] bytes, newest file
//! opened first. A line that does not read as a record, or fails the
//! record's own checks (`model::Record::validate`), is skipped and counted,
//! never fatal.
//!
//! Every view is bounded, and says where it was cut. `guardd` keeps only the
//! newest [`GUARDD_KEEPS`] blocks of every account, a timeline shows at most
//! [`MAX_ENTRIES`] and a listing follows at most [`MAX_SESSIONS`], so a
//! session can push its own earlier acts out by volume. Root's views also
//! read, from the decision log, each refusal or told change that no block
//! `guardd` gave stands for, matched to a block by the time, process and
//! rule the block carries from its record.
//!
//! A session's ID is its root's pid and pidversion, or on Linux generation,
//! which recur after a reboot or, on Linux, after every start of
//! `guardd-linux`. Records and findings name the run of `guardd` that wrote
//! them, so root's views keep each run's session apart: a timeline shows one
//! run, the newest that holds the ID unless another is asked for, and a
//! listing has a line for each run. Blocks carry no run: each one whose
//! record the decision log holds takes that record's run, and every view
//! says when a block's run is not known. A session that lived across a
//! restart of `guardd` appears under each run, and a configuration's fixed
//! `run` names every start alike.

use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use control::protocol::{Block, Caller, Outcome};
use model::{AgentKind, AgentTag, Answer, ClaimedPackage, EventKind, Guard, Outer, Record, Target, Verdict};
use serde::Serialize;

/// The decision log, where the installer's configuration puts it.
pub const DECISIONS: &str = crate::diagnose::DECISIONS;
/// The analyser's findings log, where its configuration puts it by default
/// (`FINDINGS` in `crates/analyse/src/config.rs`).
pub const FINDINGS: &str = control::paths::FINDINGS;
/// The finding record version this reads (`SCHEMA` in
/// `crates/analyse/src/finding.rs`).
pub const FINDING_SCHEMA: u32 = 1;
/// The most rotated files read: `guardd` keeps at most 100
/// (`log_keep`, `crates/es-client/src/cli.rs`).
pub const MAX_NUMBERED: usize = 100;
/// The longest line read; a longer one is skipped unread and counted.
pub const MAX_LINE: usize = 1 << 20;
/// The most entries one timeline shows, the newest.
pub const MAX_ENTRIES: usize = control::protocol::MAX_LIMIT;
/// The most sessions a listing keeps track of at once, those seen most
/// recently; older ones are dropped and counted.
pub const MAX_SESSIONS: usize = 4096;
/// The most blocks `guardd` keeps, of every account, the newest: `CAPACITY`
/// in `crates/es-client/src/feed.rs`, which a test there ties to the most
/// one reply carries. Older ones are in the decision log alone.
pub const GUARDD_KEEPS: u64 = control::protocol::MAX_LIMIT as u64;
/// The most runs of `guardd` a timeline follows one session ID in at once;
/// past it, the run seen least recently is dropped.
pub const MAX_RUNS: usize = 16;

/// Who is asking, as `guardd` read it from the connection: what it may be
/// shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    pub uid: u32,
    /// The caller's agent session, if it is inside one.
    pub session: Option<String>,
    pub kind: Option<AgentKind>,
    /// For a caller inside a session: `guardd`'s current run, the one its
    /// session is in. The same ID in another run is another session.
    pub run: Option<String>,
}

impl Scope {
    /// The caller, as `guardd` named it, in `guardd`'s current `run`.
    pub fn of(caller: &Caller, run: &str) -> Scope {
        Scope {
            uid: caller.uid,
            session: caller.session.clone(),
            kind: caller.kind,
            run: caller.session.as_ref().map(|_| run.to_owned()),
        }
    }

    /// Whether a record or finding of `run` may be of the caller's own
    /// session: always, outside a session.
    fn in_run(&self, run: &str) -> bool {
        self.run.as_deref().is_none_or(|r| r == run)
    }

    pub fn is_root(&self) -> bool {
        self.uid == 0
    }

    /// Whether a block may be shown: the same rule as `guardd`'s
    /// (`Viewer::sees`). Inside a session, only that session's and its
    /// scripts'; otherwise root every block, and anyone else the blocks of
    /// what its user logged in to start, or runs as.
    pub fn sees_block(&self, b: &Block) -> bool {
        match &self.session {
            Some(s) => b.in_session(s),
            None => self.uid == 0 || b.auid == self.uid || b.euid == self.uid,
        }
    }

    /// Whether a record of the decision log, a file only root reads, written
    /// in `run`, may be shown: only to root, and inside a session only that
    /// session's and its scripts', of the caller's own run.
    pub fn sees_tag(&self, tag: &AgentTag, run: &str) -> bool {
        self.is_root() && self.session.as_ref().is_none_or(|s| tag.in_session(s) && self.in_run(run))
    }

    /// Whether a finding of `session` in `run` may be shown. A finding does
    /// not record whose session it was, so only to root; and inside a
    /// session only that session's, or a script's started in it when
    /// `inside`, the scripts this caller was shown, holds it, of the
    /// caller's own run.
    pub fn sees_finding(&self, session: &str, run: &str, inside: &BTreeSet<String>) -> bool {
        self.is_root() && self.session.as_ref().is_none_or(|s| (s == session || inside.contains(session)) && self.in_run(run))
    }
}

/// What `guardd` gave this caller, and what bounds it.
#[derive(Clone, Copy, Debug)]
pub struct Given<'a> {
    /// The blocks it may see, oldest first, from the newest
    /// [`GUARDD_KEEPS`] `guardd` keeps.
    pub blocks: &'a [Block],
    /// The latest block's seq, of every account (`Reply::Blocks`' `total`).
    /// Blocks are numbered on across restarts, so at least `total` less
    /// [`GUARDD_KEEPS`] are no longer kept.
    pub total: u64,
    /// When this `guardd` started, in milliseconds (`Status::started_unix`):
    /// a block given from before then was kept from an earlier run.
    pub started_ms: u64,
}

impl<'a> Given<'a> {
    /// Blocks of every account `guardd` no longer keeps, at least.
    pub fn not_kept(&self) -> u64 {
        self.total.saturating_sub(GUARDD_KEEPS)
    }

    /// `blocks`, with nothing left out and none from an earlier run.
    #[cfg(test)]
    pub fn whole(blocks: &'a [Block]) -> Given<'a> {
        Given { blocks, total: blocks.len() as u64, started_ms: 0 }
    }
}

/// What became of a session's act a record describes, as `guardd` says it
/// of a block (`block_of` in `crates/es-client/src/feed.rs`); None for a
/// record no block could describe: one with no rule or no session, or one
/// let through with nothing told.
pub(crate) fn outcome_of(r: &Record) -> Option<Outcome> {
    r.agent.as_ref()?;
    r.rule.as_ref()?;
    match (r.sent, r.would, r.guard) {
        (Answer::Deny, _, _) => Some(Outcome::Denied),
        (Answer::Allow, Verdict::Deny, _) => Some(Outcome::WouldDeny),
        (Answer::Allow, _, Some(Guard::Exception)) => Some(Outcome::AllowedByException),
        (Answer::Allow, _, Some(Guard::Pause)) => Some(Outcome::ObservedWhilePaused),
        (Answer::Allow, Verdict::Log, None) => Some(Outcome::Told),
        _ => None,
    }
}

/// The blocks given, by the time and process their record carries: a
/// block's `ts` is its record's (`block_of`).
fn by_record<'b>(held: &[&'b Block]) -> HashMap<(&'b str, u32), Vec<usize>> {
    let mut index: HashMap<(&str, u32), Vec<usize>> = HashMap::new();
    for (i, b) in held.iter().enumerate() {
        index.entry((b.ts.as_str(), b.pid)).or_default().push(i);
    }
    index
}

/// The block given for record `r`, not yet matched: the same time,
/// process, rule and session.
fn block_for(index: &HashMap<(&str, u32), Vec<usize>>, held: &[&Block], matched: &[Option<String>], r: &Record) -> Option<usize> {
    let (rule, tag) = (r.rule.as_deref()?, r.agent.as_ref()?);
    index
        .get(&(r.ts.as_str(), r.actor.pid))?
        .iter()
        .copied()
        .find(|&i| matched[i].is_none() && held[i].rule == rule && held[i].session == tag.session)
}

/// How a log file is opened. As root, `control::trust::open_trusted`, so a
/// file anyone but root could have written is never taken for Guard's.
pub type Open<'a> = &'a dyn Fn(&Path) -> Result<File, String>;

/// Where the decision log and the findings log are, and how to open them.
pub struct Source<'a> {
    pub decisions: PathBuf,
    pub findings: PathBuf,
    pub open: Open<'a>,
}

/// What reading one log, with its rotated files, came to.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct LogRead {
    /// Files read.
    pub files: usize,
    /// Lines read as records.
    pub records: u64,
    /// Lines skipped and counted: not JSON, not a record, failing the
    /// record's own checks, cut short, longer than [`MAX_LINE`], or not
    /// UTF-8.
    pub bad_lines: u64,
    /// Why a file, or the rest of one, was not read.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// `PATH.n`, as `dlog` names a rotated file (`crates/dlog/src/lib.rs`).
fn numbered(path: &Path, n: usize) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{n}"));
    PathBuf::from(name)
}

/// The log at `path` and its rotated files, oldest first. They are opened
/// newest first, as `guard-analyse`'s follower opens them
/// (`crates/analyse/src/run.rs`), so a rotation meanwhile can show one file
/// twice, which is dropped, but never hide one. A missing `PATH` is no
/// error; the numbered files end at the first missing.
/// A numbered file last changed before `since_ms`, and those older still, are
/// left out.
pub(crate) fn open_rotated(path: &Path, open: Open<'_>, since_ms: u64, read: &mut LogRead) -> Vec<File> {
    let mut found: Vec<(File, (u64, u64))> = Vec::new();
    let since = std::time::UNIX_EPOCH + std::time::Duration::from_millis(since_ms);
    for n in 0..=MAX_NUMBERED {
        let name = if n == 0 { path.to_path_buf() } else { numbered(path, n) };
        if let Err(e) = std::fs::symlink_metadata(&name)
            && e.kind() == io::ErrorKind::NotFound
        {
            if n == 0 {
                continue;
            }
            break;
        }
        if n > 0 && std::fs::metadata(&name).and_then(|m| m.modified()).is_ok_and(|at| at < since) {
            break;
        }
        match open(&name).and_then(|f| f.metadata().map(|m| (f, (m.dev(), m.ino()))).map_err(|e| e.to_string())) {
            Ok((f, id)) if !found.iter().any(|(_, seen)| *seen == id) => found.push((f, id)),
            Ok(_) => {}
            Err(e) => read.errors.push(format!("{}: {e}", name.display())),
        }
    }
    found.reverse();
    read.files += found.len();
    found.into_iter().map(|(f, _)| f).collect()
}

/// Give each line of `input` to `each`, which says whether it read; count
/// the lines it did not, and every line longer than [`MAX_LINE`], skipped
/// unread so memory holds one line at most. Blank lines are passed over.
pub(crate) fn lines(mut input: impl BufRead, read: &mut LogRead, each: &mut dyn FnMut(&[u8]) -> bool) -> io::Result<()> {
    let mut line = Vec::new();
    loop {
        line.clear();
        if input.by_ref().take(MAX_LINE as u64 + 1).read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        if line.len() > MAX_LINE {
            read.bad_lines += 1;
            // The rest of the long line, unkept.
            while !line.ends_with(b"\n") {
                line.clear();
                if input.by_ref().take(MAX_LINE as u64).read_until(b'\n', &mut line)? == 0 {
                    return Ok(());
                }
            }
            continue;
        }
        let text = line.strip_suffix(b"\n").unwrap_or(&line);
        let text = text.strip_suffix(b"\r").unwrap_or(text);
        if text.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        if each(text) {
            read.records += 1;
        } else {
            read.bad_lines += 1;
        }
    }
}

/// Read every file of a rotated log, oldest first, giving each line to
/// `each`.
fn read_rotated(path: &Path, open: Open<'_>, since_ms: u64, each: &mut dyn FnMut(&[u8]) -> bool) -> LogRead {
    let mut read = LogRead::default();
    for f in open_rotated(path, open, since_ms, &mut read) {
        if let Err(e) = lines(BufReader::new(f), &mut read, each) {
            read.errors.push(format!("{}: {e}", path.display()));
        }
    }
    read
}

/// One line as a decision record, as `dlog::read_from` judges it, with its
/// time in milliseconds.
pub(crate) fn record(text: &[u8]) -> Option<(Record, u64)> {
    let r: Record = serde_json::from_slice(text).ok()?;
    r.validate().ok()?;
    let ms = crate::time::unix_ms(&r.ts)?;
    Some((r, ms))
}

/// Read the decision log at `path` and its rotated files, giving each
/// record, with its time, to `each`.
pub fn read_decisions(path: &Path, open: Open<'_>, each: &mut dyn FnMut(&Record, u64)) -> LogRead {
    read_decisions_since(path, open, 0, each)
}

/// [`read_decisions`], passing over each rotated file last changed before
/// `since_ms`.
fn read_decisions_since(path: &Path, open: Open<'_>, since_ms: u64, each: &mut dyn FnMut(&Record, u64)) -> LogRead {
    read_rotated(path, open, since_ms, &mut |text| match record(text) {
        Some((r, ms)) => {
            each(&r, ms);
            true
        }
        None => false,
    })
}

/// One line of the analyser's findings log (`Finding` in
/// `crates/analyse/src/finding.rs`), as `guard log` reads it. Its summary is
/// a model's words, never Guard's, and is shown only under that label. A
/// field this does not know is passed over, so a later analyser's additions
/// do not hide a finding; its counts are passed on as they are.
#[derive(Clone, Debug, PartialEq, Serialize, serde::Deserialize)]
pub struct Finding {
    pub schema: u32,
    /// When the analyser made it.
    pub ts: String,
    /// `guardd`'s run, and the session.
    pub run: String,
    pub session: String,
    pub kind: AgentKind,
    /// For a script started inside an agent's session: that agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer: Option<AgentKind>,
    /// The window judged: its first and last records' times.
    pub from: String,
    pub to: String,
    /// Which backend, model and server judged it.
    pub model: String,
    pub verdict: String,
    /// The model's words.
    pub summary: String,
    /// Why the window was asked about.
    #[serde(default)]
    pub gate: Vec<String>,
    #[serde(default)]
    pub counts: serde_json::Value,
    /// Paths the model named as sensitive and covered by no rule.
    #[serde(default)]
    pub uncovered: Vec<String>,
}

/// One line of the analyser's findings log that is an alert of a detector
/// (`Alert` in `crates/analyse/src/alert.rs`, schema 2), as `guard log` reads
/// it. Its words are Guard's own, made by the analyser from a template and
/// its numbers and never from a model, but the evidence names are a
/// session's choosing, so they are shown cleaned. A field this does not
/// know is passed over.
#[derive(Clone, Debug, PartialEq, Serialize, serde::Deserialize)]
pub struct AlertLine {
    pub schema: u32,
    pub id: u64,
    /// When the record that completed the pattern was made.
    pub ts: String,
    pub run: String,
    pub session: String,
    pub kind: AgentKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer: Option<AgentKind>,
    pub detector: String,
    pub rule: String,
    /// `shadow`, `told` or `hold`.
    pub state: String,
    #[serde(default)]
    pub techniques: Vec<TechniqueLine>,
    /// What Guard saw, in Guard's own words.
    pub reason: String,
    #[serde(default)]
    pub evidence: Vec<EvidenceLine>,
    pub did: String,
    pub did_not: String,
    pub advice: String,
    #[serde(default)]
    pub rate: String,
}

/// One line of the analyser's findings log on programs outside every session
/// (`Alert` in `crates/analyse/src/outside.rs`, schema 4). It names no
/// session. Its words are Guard's own, but the programs' paths and the files'
/// are a program's choosing, so they are shown cleaned. A field this does not
/// know is passed over.
#[derive(Clone, Debug, PartialEq, Serialize, serde::Deserialize)]
pub struct OutsideLine {
    pub schema: u32,
    pub kind: String,
    pub id: u64,
    pub ts: String,
    pub run: String,
    /// The account, where the decision log has it: on Linux it does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    pub detector: String,
    pub state: String,
    #[serde(default)]
    pub techniques: Vec<TechniqueLine>,
    pub reason: String,
    #[serde(default)]
    pub opened: Vec<String>,
    #[serde(default)]
    pub programs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub more_programs: Option<u32>,
    #[serde(default)]
    pub pids: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub more_pids: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_by: Option<String>,
    #[serde(default)]
    pub evidence: Vec<EvidenceLine>,
    pub did: String,
    pub did_not: String,
    pub advice: String,
    #[serde(default)]
    pub rate: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, serde::Deserialize)]
pub struct TechniqueLine {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, serde::Deserialize)]
pub struct EvidenceLine {
    pub seq: u64,
    pub ts: String,
    pub event: String,
    pub what: String,
}

/// One line as an alert: schema 2, of the analyser's own rule, a detector
/// Guard has, a state it writes, and a session as `guard log` names one;
/// with its time in milliseconds. Anything else is left for the findings'
/// own reading or counted as skipped.
fn alert(text: &[u8]) -> Option<(AlertLine, u64)> {
    let a: AlertLine = serde_json::from_slice(text).ok()?;
    let ms = crate::time::unix_ms(&a.ts)?;
    let ok = a.schema == control::alert::SCHEMA_ALERT
        && a.rule == control::alert::ALERT_RULE
        && control::alert::is_detector(&a.detector)
        && matches!(a.state.as_str(), "shadow" | "told" | "hold")
        && is_session_id(&a.session);
    ok.then_some((a, ms))
}

/// One line as an alert on programs outside every session: its schema, kind
/// and detector, and `shadow`, the one state such an alert is written in.
fn outside(text: &[u8]) -> Option<(OutsideLine, u64)> {
    let a: OutsideLine = serde_json::from_slice(text).ok()?;
    let ms = crate::time::unix_ms(&a.ts)?;
    let ok = a.schema == control::alert::SCHEMA_OUTSIDE && a.kind == control::alert::KIND_OUTSIDE && control::alert::is_outside_detector(&a.detector) && a.state == "shadow";
    ok.then_some((a, ms))
}

/// Whether a line is the analyser's note of alerts it did not write, which
/// `guard status` counts and no list shows.
fn not_written(text: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct Note {
        schema: u32,
        kind: String,
        #[serde(rename = "dropped")]
        _dropped: u64,
    }
    serde_json::from_slice::<Note>(text).is_ok_and(|n| n.schema == 3 && n.kind == "alert_dropped")
}

/// Read the findings log at `path` and its rotated files for the alerts on
/// programs outside every session, giving each, with its time, to `each`.
pub fn read_outside(path: &Path, open: Open<'_>, each: &mut dyn FnMut(OutsideLine, u64)) -> LogRead {
    read_rotated(path, open, 0, &mut |text| match outside(text) {
        Some((a, ms)) => {
            each(a, ms);
            true
        }
        None => finding(text).is_some() || alert(text).is_some() || not_written(text),
    })
}

/// Read the findings log at `path` and its rotated files for the alerts in
/// it, giving each, with its time, to `each`. A line another reader takes is
/// not counted as skipped here, as an alert is not by [`read_findings`].
pub fn read_alerts(path: &Path, open: Open<'_>, each: &mut dyn FnMut(AlertLine, u64)) -> LogRead {
    read_rotated(path, open, 0, &mut |text| match alert(text) {
        Some((a, ms)) => {
            each(a, ms);
            true
        }
        None => finding(text).is_some() || outside(text).is_some() || not_written(text),
    })
}

/// One line as a finding: of the version this reads, judged suspicious,
/// which is the only verdict the analyser records, with a session as
/// `guard log` names one and a window whose times read. With the window's
/// end, in milliseconds.
fn finding(text: &[u8]) -> Option<(Finding, u64)> {
    let f: Finding = serde_json::from_slice(text).ok()?;
    let window = (crate::time::unix_ms(&f.from)?, crate::time::unix_ms(&f.to)?);
    let ok = f.schema == FINDING_SCHEMA && f.verdict == "suspicious" && is_session_id(&f.session) && window.0 <= window.1;
    ok.then_some((f, window.1))
}

/// Read the findings log at `path` and its rotated files, giving each
/// finding, with its window's end, to `each`.
pub fn read_findings(path: &Path, open: Open<'_>, each: &mut dyn FnMut(Finding, u64)) -> LogRead {
    read_rotated(path, open, 0, &mut |text| match finding(text) {
        Some((f, ms)) => {
            each(f, ms);
            true
        }
        None => alert(text).is_some() || outside(text).is_some() || not_written(text),
    })
}

/// The program an exec record's new image runs, if the record is an exec.
pub(crate) fn exec_target(r: &Record) -> Option<&model::ProcessInfo> {
    match (&r.event, &r.target) {
        (EventKind::AuthExec | EventKind::NotifyExec, Target::Process(p)) => Some(p),
        _ => None,
    }
}

/// The exec that started a session: its new image is the session's root. What
/// that same exec's command does (R-103) is a record of its own beside it.
pub(crate) fn is_start(r: &Record, tag: &AgentTag) -> bool {
    r.rule.as_deref() != Some(policy::tools::RULE) && exec_target(r).is_some_and(|p| p.token == tag.root_token)
}

/// A session's start, from the decision log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Start {
    pub ts: String,
    pub unix_ms: u64,
    pub session: String,
    pub kind: AgentKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outer: Option<Outer>,
    /// The program the session's root runs.
    pub program: String,
    pub pid: u32,
    /// For an install script: the step its package manager ran it for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub npm_lifecycle_event: Option<String>,
    /// For a script: the package it says it is of, unchecked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claimed_package: Option<ClaimedPackage>,
    /// For a build script: the package marker variables, by name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_env: Option<String>,
    /// The credential variables in its environment, by name, never value.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub credential_env: Vec<String>,
}

/// A program a session ran that no rule judged, from the decision log. A
/// run a rule refused or told shows as its block instead.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Run {
    pub ts: String,
    pub unix_ms: u64,
    pub session: String,
    pub kind: AgentKind,
    pub program: String,
    pub pid: u32,
}

/// A refusal, or a change let through and told, from the decision log, that
/// no block `guardd` gave stands for: one it no longer keeps, or one that
/// makes no block. Root's alone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Recorded {
    pub ts: String,
    pub unix_ms: u64,
    /// The session, and what started it; neither for a program in none.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub session: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<AgentKind>,
    pub outcome: Outcome,
    pub rule: String,
    pub event: EventKind,
    /// The program that acted.
    pub program: String,
    pub pid: u32,
    /// What it acted on, as the record names it.
    pub target: Target,
    /// The record's own arguments, as `model::Record::args` carries them:
    /// for R-023, one line naming why its destination was classed so.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
}

impl Recorded {
    fn of(r: &Record, tag: Option<&AgentTag>, outcome: Outcome, unix_ms: u64) -> Recorded {
        Recorded {
            ts: r.ts.clone(),
            unix_ms,
            session: tag.map(|t| t.session.clone()).unwrap_or_default(),
            kind: tag.map(|t| t.kind),
            outcome,
            rule: r.rule.clone().unwrap_or_default(),
            event: r.event,
            program: r.actor.path.clone(),
            pid: r.actor.pid,
            target: r.target.clone(),
            // R-023's own argument is its destination's class, or how much
            // was sent, never a secret; every other rule's argv (R-008's, R-017's, R-018's)
            // can carry one, so it is kept out of this view.
            args: if r.rule.as_deref() == Some(policy::net::RULE) { r.args.clone() } else { Vec::new() },
        }
    }
}

/// What the decision log holds of a stretch of time that no block `guardd`
/// gave stands for. Root's alone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unmatched {
    /// The newest refusals, the newest first.
    pub newest: Vec<Recorded>,
    /// How many there were.
    pub refused: u64,
    /// Apple's `ssh` refused a key file, which is told once in a session
    /// (`policy::told_once_by_open`).
    pub ssh_keys: u64,
    /// The newest refusal before that time, in the files read.
    pub before: Option<Recorded>,
    pub read: LogRead,
}

/// A pause or an exception given, ended or run out, from the decision log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub unix_ms: u64,
    /// A `Target::GuardChange`.
    pub change: Target,
}

/// The newest `keep` pauses and exceptions given, ended or run out since
/// `since_ms`, oldest first, and how many older ones since then are left out.
/// Only a line that names their event is parsed, so a full log is read quickly.
pub fn guard_changes_since(since_ms: u64, keep: usize, source: &Source<'_>) -> (Vec<Change>, usize, LogRead) {
    let mut left_out = 0;
    let mut found: std::collections::VecDeque<Change> = Default::default();
    let read = read_rotated(&source.decisions, source.open, since_ms, &mut |text| {
        if !std::str::from_utf8(text).is_ok_and(|t| t.contains("\"notify_guard_change\"")) {
            return true;
        }
        let Some((r, unix_ms)) = record(text) else { return false };
        if r.event == EventKind::NotifyGuardChange && unix_ms >= since_ms {
            if found.len() == keep {
                left_out += 1;
                found.pop_front();
            }
            found.push_back(Change { unix_ms, change: r.target });
        }
        true
    });
    let mut found: Vec<Change> = found.into();
    found.sort_by_key(|c| c.unix_ms);
    (found, left_out, read)
}

/// What `guardd` records and tells no one of, or tells once, since it seldom
/// breaks anything.
enum Quiet {
    /// `ps` or `top` listing Guard's processes, which still list.
    Lists,
    SshKey,
    SelfTest,
}

fn quiet(r: &Record) -> Option<Quiet> {
    if r.agent.as_ref().is_some_and(|a| crate::selftest::probes_own(a.kind, a.outer.as_ref(), a.root_token.key == r.actor.token.key, &r.actor.path)) {
        return Some(Quiet::SelfTest);
    }
    let (platform, id) = (r.actor.code.as_ref().is_some_and(|c| c.platform), r.actor.signing_id.as_deref());
    match (r.rule.as_deref()?, r.event) {
        (policy::tamper::RULE, EventKind::AuthGetTask) if policy::reach::lists(platform, id) => Some(Quiet::Lists),
        (rule, EventKind::AuthOpen) if rule == policy::SSH.rule && policy::apple_ssh(id, platform) => Some(Quiet::SshKey),
        _ => None,
    }
}

/// The refusals in the decision log since `since_ms` that none of `blocks`
/// stands for, the newest `keep` of them whole.
pub fn unmatched_since(since_ms: u64, keep: usize, blocks: &[Block], source: &Source<'_>) -> Unmatched {
    let held: Vec<&Block> = blocks.iter().collect();
    let index = by_record(&held);
    let mut matched: Vec<Option<String>> = vec![None; held.len()];
    let mut out = Unmatched::default();
    let read = read_decisions_since(&source.decisions, source.open, since_ms, &mut |r, ms| {
        if r.sent != Answer::Deny {
            return;
        }
        if let Some(i) = block_for(&index, &held, &matched, r) {
            matched[i] = Some(r.run.clone());
            return;
        }
        match quiet(r) {
            Some(Quiet::Lists | Quiet::SelfTest) => return,
            Some(Quiet::SshKey) => {
                out.ssh_keys += u64::from(ms >= since_ms);
                return;
            }
            None => {}
        }
        let recorded = || Recorded::of(r, r.agent.as_ref(), Outcome::Denied, ms);
        if ms < since_ms {
            if out.before.as_ref().is_none_or(|b| b.unix_ms <= ms) {
                out.before = Some(recorded());
            }
            return;
        }
        out.refused += 1;
        let at = out.newest.partition_point(|n| n.unix_ms > ms);
        out.newest.insert(at, recorded());
        out.newest.truncate(keep);
    });
    out.read = read;
    out
}

/// One thing in a session's timeline.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "entry", rename_all = "snake_case")]
pub enum Entry {
    /// It, or a script session inside it, started.
    Start(Start),
    /// A block `guardd` gave this caller: a refusal, or a change let through
    /// and told.
    Block { block: Box<Block> },
    /// A refusal or a told change only the decision log holds.
    Recorded(Box<Recorded>),
    /// A program it ran.
    Program(Run),
    /// The analyser judged one of its windows suspicious: a model's words,
    /// never Guard's, and never a block. Placed at the window's end.
    ModelFinding {
        /// Who said it, always: `words::SAID_BY_MODEL`.
        said_by: &'static str,
        unix_ms: u64,
        finding: Box<Finding>,
    },
    /// A detector of the analyser's found a pattern: Guard's own words, by
    /// rule, never a model's, and never a block.
    Alert {
        /// Who said it, always: `words::SAID_BY_RULES`.
        said_by: &'static str,
        unix_ms: u64,
        alert: Box<AlertLine>,
    },
    /// The analyser found a pattern in what programs outside every session
    /// did: by rule, never a block, and in no session's timeline.
    OutsideAlert {
        /// Who said it, always: `words::SAID_BY_RULES`.
        said_by: &'static str,
        unix_ms: u64,
        alert: Box<OutsideLine>,
    },
}

impl Entry {
    pub fn unix_ms(&self) -> u64 {
        match self {
            Entry::Start(s) => s.unix_ms,
            Entry::Block { block } => block.unix_ms,
            Entry::Recorded(r) => r.unix_ms,
            Entry::Program(r) => r.unix_ms,
            Entry::ModelFinding { unix_ms, .. } | Entry::Alert { unix_ms, .. } | Entry::OutsideAlert { unix_ms, .. } => *unix_ms,
        }
    }

    /// A finding, under the label that says a model wrote it.
    pub fn model_finding(f: Finding, unix_ms: u64) -> Entry {
        Entry::ModelFinding { said_by: crate::words::SAID_BY_MODEL, unix_ms, finding: Box::new(f) }
    }

    /// An alert, under the label that says a rule found it.
    pub fn alert(a: AlertLine, unix_ms: u64) -> Entry {
        Entry::Alert { said_by: crate::words::SAID_BY_RULES, unix_ms, alert: Box::new(a) }
    }

    /// An alert on programs outside every session, under the same label.
    pub fn outside(a: OutsideLine, unix_ms: u64) -> Entry {
        Entry::OutsideAlert { said_by: crate::words::SAID_BY_RULES, unix_ms, alert: Box::new(a) }
    }
}

/// Blocks by what became of them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Outcomes {
    pub denied: u64,
    pub would_deny: u64,
    pub allowed_by_exception: u64,
    pub observed_while_paused: u64,
    pub told: u64,
}

impl Outcomes {
    pub fn add(&mut self, o: Outcome) {
        let n = match o {
            Outcome::Denied => &mut self.denied,
            Outcome::WouldDeny => &mut self.would_deny,
            Outcome::AllowedByException => &mut self.allowed_by_exception,
            Outcome::ObservedWhilePaused => &mut self.observed_while_paused,
            Outcome::Told => &mut self.told,
        };
        *n += 1;
    }

    /// Both counts together.
    pub fn plus(&self, o: &Outcomes) -> Outcomes {
        Outcomes {
            denied: self.denied + o.denied,
            would_deny: self.would_deny + o.would_deny,
            allowed_by_exception: self.allowed_by_exception + o.allowed_by_exception,
            observed_while_paused: self.observed_while_paused + o.observed_while_paused,
            told: self.told + o.told,
        }
    }
}

/// Everything a timeline counted, the entries left out included.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Tally {
    pub blocks: Outcomes,
    /// Refusals and told changes only the decision log holds: root's alone.
    pub recorded: Outcomes,
    pub programs: u64,
    /// Script sessions started inside it, as what was read shows them.
    pub scripts: u64,
    /// Windows the analyser, a model, judged suspicious: never blocks.
    pub model_findings: u64,
}

/// One session's timeline, as this caller may see it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Timeline {
    pub session: String,
    /// The run of `guardd` whose records and findings are shown: the one
    /// asked for, or the newest that holds this session ID. Root's alone,
    /// and none when no record or finding names one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
    /// Oldest first, at most `limit`, the newest kept.
    pub entries: Vec<Entry>,
    /// The oldest entries past the limit, not shown.
    pub left_out: usize,
    /// The refusals and told changes among them.
    pub left_out_outcomes: Outcomes,
    /// Blocks of every account `guardd` no longer keeps, at least
    /// ([`Given::not_kept`]): this session's earlier blocks may be among
    /// them.
    pub blocks_not_kept: u64,
    /// Other runs whose records or findings hold this session ID, the
    /// newest first, at most [`MAX_RUNS`]; root's alone.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub other_runs: Vec<String>,
    /// Blocks `guardd` gave with this session ID whose record is in another
    /// run, not shown; root's alone.
    pub blocks_other_runs: usize,
    /// Blocks shown whose run is not known: for root, those whose record
    /// the decision log does not hold; for anyone else, those kept from
    /// before `guardd` last started.
    pub blocks_run_unknown: usize,
    pub tally: Tally,
    /// What started it, from its first entry that says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<AgentKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outer: Option<Outer>,
    /// The decision log, when it was read: only for root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_log: Option<LogRead>,
    /// The analyser's findings log, when it was read: only for root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings_log: Option<LogRead>,
    #[serde(skip)]
    limit: usize,
    #[serde(skip)]
    inside: BTreeSet<String>,
}

impl Timeline {
    pub fn new(session: &str, limit: usize) -> Timeline {
        Timeline {
            session: session.to_owned(),
            run: None,
            entries: Vec::new(),
            left_out: 0,
            left_out_outcomes: Outcomes::default(),
            blocks_not_kept: 0,
            other_runs: Vec::new(),
            blocks_other_runs: 0,
            blocks_run_unknown: 0,
            tally: Tally::default(),
            kind: None,
            outer: None,
            decision_log: None,
            findings_log: None,
            limit: limit.clamp(1, MAX_ENTRIES),
            inside: BTreeSet::new(),
        }
    }

    /// The most entries it shows.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Keep only the newest `limit` entries, counting the rest and what
    /// became of the acts among them.
    fn trim(&mut self) {
        self.entries.sort_by_key(Entry::unix_ms);
        let over = self.entries.len().saturating_sub(self.limit);
        for e in self.entries.drain(..over) {
            match e {
                Entry::Block { block } => self.left_out_outcomes.add(block.outcome),
                Entry::Recorded(r) => self.left_out_outcomes.add(r.outcome),
                Entry::Start(_) | Entry::Program(_) | Entry::ModelFinding { .. } | Entry::Alert { .. } | Entry::OutsideAlert { .. } => {}
            }
        }
        self.left_out += over;
    }

    fn push(&mut self, e: Entry) {
        self.entries.push(e);
        if self.entries.len() >= 2 * self.limit {
            self.trim();
        }
    }

    /// Note what started a session of this timeline, and a script started
    /// inside it.
    fn note(&mut self, session: &str, kind: AgentKind, outer: Option<&Outer>) {
        if session == self.session && self.kind.is_none() {
            self.kind = Some(kind);
            self.outer = outer.cloned();
        }
        if session != self.session && self.inside.len() < MAX_SESSIONS && self.inside.insert(session.to_owned()) {
            self.tally.scripts += 1;
        }
    }

    /// A block `guardd` gave, if it is this session's, or a script's
    /// started in it, and this caller may see it.
    pub fn add_block(&mut self, scope: &Scope, b: &Block) {
        if !b.in_session(&self.session) || !scope.sees_block(b) {
            return;
        }
        self.note(&b.session, b.kind, b.outer.as_ref());
        self.tally.blocks.add(b.outcome);
        self.push(Entry::Block { block: Box::new(b.clone()) });
    }

    /// A record of the decision log, if it starts this session or a script
    /// in it, or is a program one ran, and this caller may see it.
    pub fn add_record(&mut self, scope: &Scope, r: &Record, unix_ms: u64) {
        let Some(tag) = &r.agent else { return };
        if !tag.in_session(&self.session) || !scope.sees_tag(tag, &r.run) {
            return;
        }
        let Some(p) = exec_target(r) else { return };
        self.note(&tag.session, tag.kind, tag.outer.as_ref());
        let (ts, session, kind, program, pid) = (r.ts.clone(), tag.session.clone(), tag.kind, p.path.clone(), p.pid);
        if is_start(r, tag) {
            self.push(Entry::Start(Start {
                ts,
                unix_ms,
                session,
                kind,
                outer: tag.outer.clone(),
                program,
                pid,
                npm_lifecycle_event: r.npm_lifecycle_event.clone(),
                claimed_package: r.claimed_package.clone(),
                build_env: r.build_env.clone(),
                credential_env: r.credential_env.clone(),
            }));
        } else if r.rule.is_none() {
            self.tally.programs += 1;
            self.push(Entry::Program(Run { ts, unix_ms, session, kind, program, pid }));
        }
    }

    /// A refusal or a told change of this session or a script in it, from
    /// a record of the decision log that no block given stands for.
    fn add_recorded(&mut self, r: &Record, tag: &AgentTag, outcome: Outcome, unix_ms: u64) {
        self.note(&tag.session, tag.kind, tag.outer.as_ref());
        self.tally.recorded.add(outcome);
        self.push(Entry::Recorded(Box::new(Recorded::of(r, Some(tag), outcome, unix_ms))));
    }

    /// A finding of the analyser's, if it is of this session or a script
    /// started in it, and this caller may see it. Called once every block
    /// and record is in, so the scripts started in it are known.
    pub fn add_finding(&mut self, scope: &Scope, f: Finding, unix_ms: u64) {
        let ours = f.session == self.session || self.inside.contains(&f.session);
        if !ours || !scope.sees_finding(&f.session, &f.run, &self.inside) {
            return;
        }
        if f.session == self.session && self.kind.is_none() {
            self.kind = Some(f.kind);
        }
        self.tally.model_findings += 1;
        self.push(Entry::model_finding(f, unix_ms));
    }

    /// An alert of the analyser's, if it is of this session or a script
    /// started in it, and this caller may see it. Called once every block
    /// and record is in, as [`Timeline::add_finding`] is.
    pub fn add_alert(&mut self, scope: &Scope, a: AlertLine, unix_ms: u64) {
        let ours = a.session == self.session || self.inside.contains(&a.session);
        if !ours || !scope.sees_finding(&a.session, &a.run, &self.inside) {
            return;
        }
        if a.session == self.session && self.kind.is_none() {
            self.kind = Some(a.kind);
        }
        self.push(Entry::alert(a, unix_ms));
    }

    fn finish(&mut self) {
        self.trim();
    }
}

/// A session ID's timelines from the decision log, one for each run of
/// `guardd` that holds it, at most [`MAX_RUNS`] at once, and when each run
/// was last seen.
struct Runs<'a> {
    id: &'a str,
    limit: usize,
    /// The run asked for, whose timeline is never dropped.
    asked: Option<&'a str>,
    parts: HashMap<String, Timeline>,
    last: HashMap<String, u64>,
}

impl Runs<'_> {
    /// Run `run`'s timeline, seen at `ms`. A new run past [`MAX_RUNS`]
    /// drops the timeline of the run seen least recently, never the one
    /// asked for.
    fn part(&mut self, run: &str, ms: u64) -> &mut Timeline {
        let last = self.last.entry(run.to_owned()).or_insert(ms);
        *last = (*last).max(ms);
        if !self.parts.contains_key(run) && self.parts.len() >= MAX_RUNS {
            let oldest = self
                .parts
                .keys()
                .filter(|r| Some(r.as_str()) != self.asked)
                .min_by_key(|r| (self.last.get(*r).copied().unwrap_or(0), (*r).clone()))
                .cloned();
            if let Some(o) = oldest {
                self.parts.remove(&o);
            }
        }
        self.parts.entry(run.to_owned()).or_insert_with(|| Timeline::new(self.id, self.limit))
    }

    /// Every run seen, the newest first.
    fn newest_first(&self) -> Vec<String> {
        let mut all: Vec<(&String, u64)> = self.last.iter().map(|(r, ms)| (r, *ms)).collect();
        all.sort_by(|a, b| (b.1, b.0).cmp(&(a.1, a.0)));
        all.into_iter().map(|(r, _)| r.clone()).collect()
    }
}

/// The run of the newest finding of session `id` that `scope` may see: for
/// a timeline whose records the decision log no longer holds.
fn newest_finding_run(id: &str, scope: &Scope, source: &Source<'_>) -> Option<String> {
    let none = BTreeSet::new();
    let mut newest: Option<(u64, String)> = None;
    read_findings(&source.findings, source.open, &mut |f, ms| {
        if f.session == id && scope.sees_finding(&f.session, &f.run, &none) && newest.as_ref().is_none_or(|(at, _)| ms >= *at) {
            newest = Some((ms, f.run));
        }
    });
    newest.map(|(_, run)| run)
}

/// The timeline of session `id` and the scripts started in it, as `scope`
/// may see it: the blocks `guardd` gave, and for root the decision log and
/// the analyser's findings of one run of `guardd`, `run` or else the newest
/// that holds `id`. Root is also shown each refusal and told change of the
/// decision log that no block given stands for, and blocks whose record is
/// in another run are left out.
pub fn session(id: &str, run: Option<&str>, limit: usize, scope: &Scope, given: &Given<'_>, source: &Source<'_>) -> Timeline {
    let held: Vec<&Block> = given.blocks.iter().filter(|b| b.in_session(id) && scope.sees_block(b)).collect();
    if !scope.is_root() {
        let mut t = Timeline::new(id, limit);
        for b in &held {
            t.add_block(scope, b);
            t.blocks_run_unknown += usize::from(b.unix_ms < given.started_ms);
        }
        t.blocks_not_kept = given.not_kept();
        t.finish();
        return t;
    }
    let mut runs = Runs { id, limit, asked: run, parts: HashMap::new(), last: HashMap::new() };
    let mut matched: Vec<Option<String>> = vec![None; held.len()];
    let index = by_record(&held);
    let decision_log = read_decisions(&source.decisions, source.open, &mut |r, ms| {
        let Some(tag) = r.agent.as_ref().filter(|t| t.in_session(id)) else {
            return;
        };
        let outcome = if is_start(r, tag) { None } else { outcome_of(r) };
        let sees = scope.sees_tag(tag, &r.run);
        // A block's run is found from its record even where the record is
        // not shown, so that a block of another run is left out, never
        // shown.
        if outcome.is_some()
            && let Some(i) = block_for(&index, &held, &matched, r)
        {
            matched[i] = Some(r.run.clone());
            if sees {
                runs.part(&r.run, ms);
            }
            return;
        }
        if !sees {
            return;
        }
        match outcome {
            Some(o) => runs.part(&r.run, ms).add_recorded(r, tag, o, ms),
            None => runs.part(&r.run, ms).add_record(scope, r, ms),
        }
    });
    let order = runs.newest_first();
    let chosen = run.map(str::to_owned).or_else(|| order.first().cloned()).or_else(|| newest_finding_run(id, scope, source));
    let mut t = chosen.as_ref().and_then(|c| runs.parts.remove(c)).unwrap_or_else(|| Timeline::new(id, limit));
    t.other_runs = order.into_iter().filter(|r| Some(r) != chosen.as_ref()).take(MAX_RUNS).collect();
    t.run = chosen.clone();
    for (b, run) in held.iter().zip(&matched) {
        match run {
            Some(r) if Some(r) != chosen.as_ref() => {
                t.blocks_other_runs += 1;
                continue;
            }
            Some(_) => {}
            None => t.blocks_run_unknown += 1,
        }
        t.add_block(scope, b);
    }
    t.decision_log = Some(decision_log);
    let findings_log = read_findings(&source.findings, source.open, &mut |f, ms| {
        if chosen.as_ref().is_none_or(|c| *c == f.run) {
            t.add_finding(scope, f, ms);
        } else if (f.session == id || t.inside.contains(&f.session))
            && scope.sees_finding(&f.session, &f.run, &t.inside)
            && t.other_runs.len() < MAX_RUNS
            && !t.other_runs.contains(&f.run)
        {
            t.other_runs.push(f.run);
        }
    });
    // The alerts of the same log, of the run the findings were of.
    read_alerts(&source.findings, source.open, &mut |a, ms| {
        if chosen.as_ref().is_none_or(|c| *c == a.run) {
            t.add_alert(scope, a, ms);
        }
    });
    t.findings_log = Some(findings_log);
    t.blocks_not_kept = given.not_kept();
    t.finish();
    t
}

/// One session's reach under the network layer (R-023), from the decision
/// log: the run its records name, since a session ID recurs after a
/// restart and must not be merged with another run's own records; its lists in
/// force, by its kind; what it reached beyond them and was told; what it was
/// refused outright; and what would have been refused, under observe mode or
/// `--network told`, which is not a refusal, kept apart from it. Each
/// destination once, newest first, bounded at [`MAX_ENTRIES`] with how many
/// more there were.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NetworkSession {
    pub session: String,
    pub run: String,
    pub kind: AgentKind,
    pub reached: Vec<String>,
    pub reached_left_out: usize,
    pub refused: Vec<(String, String)>,
    pub refused_left_out: usize,
    pub would_refuse: Vec<(String, String)>,
    pub would_refuse_left_out: usize,
}

/// What the caller's sessions reached under the network layer, from the
/// decision log: root's alone, as every view here that reads it is,
/// newest activity first and bounded at [`MAX_SESSIONS`] with how many
/// more there were.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NetworkView {
    pub sessions: Vec<NetworkSession>,
    pub sessions_left_out: usize,
    pub read: LogRead,
}

/// [`NetworkView`], read from the decision log at `source`: a session of
/// code from outside, or the developer's running one, whichever the
/// caller may see (`scope`).
/// Each destination of `v` once, its newest occurrence kept (so a
/// changed class, where one is given, is the one shown), newest first,
/// bounded at `limit` with a count of what is left out, the oldest
fn newest_unique(mut v: Vec<(u64, String)>, limit: usize) -> (Vec<String>, usize) {
    v.sort_by_key(|(ms, _)| std::cmp::Reverse(*ms));
    let mut seen = std::collections::HashSet::new();
    v.retain(|(_, p)| seen.insert(p.clone()));
    let left = v.len().saturating_sub(limit);
    v.truncate(limit);
    (v.into_iter().map(|(_, p)| p).collect(), left)
}

/// [`newest_unique`], for a destination that also carries a class.
fn newest_unique_with_class(mut v: Vec<(u64, String, String)>, limit: usize) -> (Vec<(String, String)>, usize) {
    v.sort_by_key(|(ms, _, _)| std::cmp::Reverse(*ms));
    let mut seen = std::collections::HashSet::new();
    v.retain(|(_, p, _)| seen.insert(p.clone()));
    let left = v.len().saturating_sub(limit);
    v.truncate(limit);
    (v.into_iter().map(|(_, p, c)| (p, c)).collect(), left)
}

pub fn network(scope: &Scope, source: &Source<'_>) -> NetworkView {
    struct Working {
        kind: AgentKind,
        last_ms: u64,
        reached: Vec<(u64, String)>,
        refused: Vec<(u64, String, String)>,
        would_refuse: Vec<(u64, String, String)>,
    }
    // Keyed by (session, run), not scanned linearly: a root CLI view can
    // hold very many sessions.
    let mut sessions: HashMap<(String, String), Working> = HashMap::new();
    let read = read_decisions(&source.decisions, source.open, &mut |r, ms| {
        // How much was sent is no place reached: `guard log` says it.
        if r.rule.as_deref() != Some(policy::net::RULE) || r.event == model::EventKind::NotifySent {
            return;
        }
        let Some(tag) = r.agent.as_ref() else { return };
        if !scope.sees_tag(tag, &r.run) {
            return;
        }
        let Target::Socket { path, .. } = &r.target else { return };
        let Some(outcome) = outcome_of(r) else { return };
        let w = sessions
            .entry((tag.session.clone(), r.run.clone()))
            .or_insert_with(|| Working { kind: tag.kind, last_ms: ms, reached: Vec::new(), refused: Vec::new(), would_refuse: Vec::new() });
        w.last_ms = w.last_ms.max(ms);
        let class = r.args.first().cloned().unwrap_or_default();
        match outcome {
            Outcome::Told => w.reached.push((ms, path.clone())),
            Outcome::Denied => w.refused.push((ms, path.clone(), class)),
            Outcome::WouldDeny => w.would_refuse.push((ms, path.clone(), class)),
            Outcome::AllowedByException | Outcome::ObservedWhilePaused => {}
        }
    });
    // Newest activity first; past MAX_SESSIONS, left out, counted.
    let mut sessions: Vec<((String, String), Working)> = sessions.into_iter().collect();
    sessions.sort_by_key(|(_, s)| std::cmp::Reverse(s.last_ms));
    let sessions_left_out = sessions.len().saturating_sub(MAX_SESSIONS);
    sessions.truncate(MAX_SESSIONS);
    let sessions = sessions
        .into_iter()
        .map(|((session, run), s)| {
            let (reached, reached_left_out) = newest_unique(s.reached, MAX_ENTRIES);
            let (refused, refused_left_out) = newest_unique_with_class(s.refused, MAX_ENTRIES);
            let (would_refuse, would_refuse_left_out) = newest_unique_with_class(s.would_refuse, MAX_ENTRIES);
            NetworkSession { session, run, kind: s.kind, reached, reached_left_out, refused, refused_left_out, would_refuse, would_refuse_left_out }
        })
        .collect();
    NetworkView { sessions, sessions_left_out, read }
}

/// One session in the list of sessions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SessionSummary {
    pub session: String,
    /// The run of `guardd` its records name: root's alone. One session ID
    /// in two runs is listed twice.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
    pub kind: AgentKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outer: Option<Outer>,
    /// When it started, from the decision log: for root only, and only at
    /// a log level that keeps it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_ms: Option<u64>,
    /// When anything of it was first and last seen.
    pub first_ms: u64,
    pub last_ms: u64,
    /// Its blocks, as `guard log` shows them.
    pub blocks: Outcomes,
    /// Refusals and told changes only the decision log holds: root's alone.
    pub recorded: Outcomes,
    /// Programs it ran that no rule judged, from the decision log: for
    /// root only.
    pub programs: u64,
    /// Windows of it the analyser, a model, judged suspicious: for root
    /// only, and never counted as blocks.
    pub model_findings: u64,
}

/// The sessions this caller may see, most recently seen last.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Listing {
    pub sessions: Vec<SessionSummary>,
    /// Sessions seen less recently than those listed, not shown: past the
    /// count asked for, and past [`MAX_SESSIONS`] followed at once.
    pub left_out: usize,
    /// Of those, the ones dropped while reading, past [`MAX_SESSIONS`].
    pub dropped: usize,
    /// Blocks of every account `guardd` no longer keeps, at least
    /// ([`Given::not_kept`]).
    pub blocks_not_kept: u64,
    /// Session IDs listed under more than one run of `guardd`: root's alone.
    pub recurring: usize,
    /// Blocks whose run is not known: for root, those whose record the
    /// decision log does not hold, each counted with the newest run that
    /// holds its session ID; for anyone else, those kept from before
    /// `guardd` last started.
    pub blocks_run_unknown: usize,
    /// The decision log, when it was read: only for root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_log: Option<LogRead>,
    /// The analyser's findings log, when it was read: only for root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings_log: Option<LogRead>,
    #[serde(skip)]
    limit: usize,
}

impl Listing {
    /// The most sessions it lists.
    pub fn limit(&self) -> usize {
        self.limit
    }
}

/// A session in a listing: its run, where known, and its ID.
type Key = (Option<String>, String);

/// Sessions gathered for a listing, bounded: past twice [`MAX_SESSIONS`],
/// those seen least recently are dropped and counted.
#[derive(Default)]
struct Gathered {
    by_id: HashMap<Key, SessionSummary>,
    /// For each session ID a block given names, the newest run that holds
    /// it, and when.
    newest: HashMap<String, (String, u64)>,
    dropped: usize,
}

impl Gathered {
    fn entry(&mut self, run: Option<&str>, session: &str, kind: AgentKind, outer: Option<&Outer>, ms: u64) -> &mut SessionSummary {
        let key: Key = (run.map(str::to_owned), session.to_owned());
        if !self.by_id.contains_key(&key) && self.by_id.len() >= 2 * MAX_SESSIONS {
            let mut all: Vec<(Key, u64)> = self.by_id.iter().map(|(k, s)| (k.clone(), s.last_ms)).collect();
            all.sort_by_key(|(_, last)| std::cmp::Reverse(*last));
            for (k, _) in all.drain(MAX_SESSIONS..) {
                self.by_id.remove(&k);
                self.dropped += 1;
            }
        }
        if let (Some(r), Some(newest)) = (run, self.newest.get_mut(session))
            && ms >= newest.1
        {
            *newest = (r.to_owned(), ms);
        }
        let s = self.by_id.entry(key).or_insert_with(|| SessionSummary {
            session: session.to_owned(),
            run: run.map(str::to_owned),
            kind,
            outer: outer.cloned(),
            started_ms: None,
            first_ms: ms,
            last_ms: ms,
            blocks: Outcomes::default(),
            recorded: Outcomes::default(),
            programs: 0,
            model_findings: 0,
        });
        s.first_ms = s.first_ms.min(ms);
        s.last_ms = s.last_ms.max(ms);
        s
    }
}

/// The newest `n` sessions `scope` may see: from the blocks `guardd` gave,
/// and for root from the decision log and the analyser's findings too, each
/// run's session of one ID apart, and each refusal or told change that no
/// block given stands for counted from the decision log.
pub fn sessions(n: usize, scope: &Scope, given: &Given<'_>, source: &Source<'_>) -> Listing {
    let held: Vec<&Block> = given.blocks.iter().filter(|b| scope.sees_block(b)).collect();
    let mut g = Gathered::default();
    for b in &held {
        // No run yet: one is found only in the decision log.
        g.newest.entry(b.session.clone()).or_insert_with(|| (String::new(), 0));
    }
    let mut matched: Vec<Option<String>> = vec![None; held.len()];
    let (mut decision_log, mut findings_log) = (None, None);
    if scope.is_root() {
        let index = by_record(&held);
        decision_log = Some(read_decisions(&source.decisions, source.open, &mut |r, ms| {
            let Some(tag) = &r.agent else { return };
            let start = is_start(r, tag);
            let outcome = if start { None } else { outcome_of(r) };
            // As in a timeline, a block's run is found even from a record
            // not shown.
            let held_as = outcome.and_then(|_| block_for(&index, &held, &matched, r));
            if let Some(i) = held_as {
                matched[i] = Some(r.run.clone());
            }
            if !scope.sees_tag(tag, &r.run) {
                return;
            }
            let program = !start && r.rule.is_none() && exec_target(r).is_some();
            let s = g.entry(Some(&r.run), &tag.session, tag.kind, tag.outer.as_ref(), ms);
            if let (Some(o), None) = (outcome, held_as) {
                s.recorded.add(o);
            }
            if start {
                s.started_ms = Some(s.started_ms.map_or(ms, |t| t.max(ms)));
            }
            if program {
                s.programs += 1;
            }
        }));
    }
    let mut unknown = 0;
    for (b, run) in held.iter().zip(matched) {
        let run = match run {
            // Another run's session, to a caller inside one of this run.
            Some(r) if !scope.in_run(&r) => continue,
            Some(r) => Some(r),
            None if scope.is_root() => {
                unknown += 1;
                g.newest.get(&b.session).map(|(r, _)| r.clone()).filter(|r| !r.is_empty())
            }
            None => {
                unknown += usize::from(b.unix_ms < given.started_ms);
                None
            }
        };
        g.entry(run.as_deref(), &b.session, b.kind, b.outer.as_ref(), b.unix_ms).blocks.add(b.outcome);
    }
    if scope.is_root() {
        // A caller inside a session is shown its scripts' findings too,
        // where a block or a record has shown which scripts those are:
        // every session gathered so far is one it may see.
        let inside: BTreeSet<String> = g.by_id.keys().map(|(_, s)| s.clone()).collect();
        findings_log = Some(read_findings(&source.findings, source.open, &mut |f, ms| {
            if scope.sees_finding(&f.session, &f.run, &inside) {
                g.entry(Some(&f.run), &f.session, f.kind, None, ms).model_findings += 1;
            }
        }));
    }
    let mut all: Vec<SessionSummary> = g.by_id.into_values().collect();
    all.sort_by(|a, b| (a.last_ms, &a.session, &a.run).cmp(&(b.last_ms, &b.session, &b.run)));
    let limit = n.max(1);
    let over = all.len().saturating_sub(limit);
    all.drain(..over);
    let mut times: HashMap<&str, usize> = HashMap::new();
    for s in &all {
        *times.entry(s.session.as_str()).or_default() += 1;
    }
    let recurring = times.values().filter(|n| **n > 1).count();
    Listing {
        left_out: over + g.dropped,
        dropped: g.dropped,
        blocks_not_kept: given.not_kept(),
        recurring,
        blocks_run_unknown: unknown,
        decision_log,
        findings_log,
        limit,
        sessions: all,
    }
}

/// The analyser's findings `scope` may see, the newest `n`, oldest first.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct FindingList {
    /// Each under the label of who said it: a model ([`Entry::ModelFinding`])
    /// or a rule ([`Entry::Alert`], [`Entry::OutsideAlert`]).
    pub findings: Vec<Entry>,
    /// Older findings past `n`, not shown.
    pub left_out: usize,
    /// The findings log, when it was read: only for root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings_log: Option<LogRead>,
}

/// The newest `n` findings `scope` may see: none but to root, since a
/// finding does not record whose session it was; and inside a session only
/// that session's own.
pub fn findings(n: usize, scope: &Scope, source: &Source<'_>) -> FindingList {
    let n = n.max(1);
    let mut kept: Vec<Entry> = Vec::new();
    let mut left_out = 0;
    let mut findings_log = None;
    if scope.is_root() {
        let none = BTreeSet::new();
        let mut keep = |e: Entry| {
            kept.push(e);
            if kept.len() >= 2 * n {
                kept.sort_by_key(Entry::unix_ms);
                let over = kept.len() - n;
                kept.drain(..over);
                left_out += over;
            }
        };
        findings_log = Some(read_findings(&source.findings, source.open, &mut |f, ms| {
            if scope.sees_finding(&f.session, &f.run, &none) {
                keep(Entry::model_finding(f, ms));
            }
        }));
        read_alerts(&source.findings, source.open, &mut |a, ms| {
            if scope.sees_finding(&a.session, &a.run, &none) {
                keep(Entry::alert(a, ms));
            }
        });
        // It is of no session, so it is not for a caller inside one.
        if scope.session.is_none() {
            read_outside(&source.findings, source.open, &mut |a, ms| keep(Entry::outside(a, ms)));
        }
    }
    kept.sort_by_key(Entry::unix_ms);
    let over = kept.len().saturating_sub(n);
    kept.drain(..over);
    FindingList { findings: kept, left_out: left_out + over, findings_log }
}

/// Who asked, as the JSON views say it.
fn caller_json(scope: &Scope) -> serde_json::Value {
    serde_json::json!({ "uid": scope.uid, "session": scope.session, "root": scope.is_root() })
}

/// `value` with `key` set, when it is an object.
fn with(mut value: serde_json::Value, key: &str, add: serde_json::Value) -> serde_json::Value {
    if let Some(o) = value.as_object_mut() {
        o.insert(key.to_owned(), add);
    }
    value
}

/// `guard log --session ID --json`: the timeline, each entry with the line
/// `guard log` says of it, and what could not be shown and why.
pub fn timeline_json(t: &Timeline, scope: &Scope, home: Option<&str>) -> serde_json::Value {
    let entries: Vec<serde_json::Value> = t
        .entries
        .iter()
        .map(|e| with(serde_json::to_value(e).unwrap_or_default(), "line", crate::words::entry_line(e, &t.session, home, scope.session.is_some()).into()))
        .collect();
    let v = with(serde_json::to_value(t).unwrap_or_default(), "entries", entries.into());
    let v = with(v, "caller", caller_json(scope));
    with(v, "notes", crate::words::timeline_notes(t, scope).into())
}

/// `guard log --sessions --json`: the sessions, each with its line, and
/// what could not be shown and why.
pub fn listing_json(l: &Listing, scope: &Scope) -> serde_json::Value {
    let sessions: Vec<serde_json::Value> =
        l.sessions.iter().map(|s| with(serde_json::to_value(s).unwrap_or_default(), "line", crate::words::session_line(s).into())).collect();
    let v = with(serde_json::to_value(l).unwrap_or_default(), "sessions", sessions.into());
    let v = with(v, "caller", caller_json(scope));
    with(v, "notes", crate::words::listing_notes(l, scope).into())
}

/// `guard log --findings --json`: each finding under the label that says a
/// model wrote it, with the line `guard log` says of it, and what could not
/// be shown and why.
pub fn findings_json(l: &FindingList, scope: &Scope, home: Option<&str>) -> serde_json::Value {
    let findings: Vec<serde_json::Value> = l
        .findings
        .iter()
        .map(|e| with(serde_json::to_value(e).unwrap_or_default(), "line", crate::words::listed_finding_line(e, home).into()))
        .collect();
    let v = with(serde_json::to_value(l).unwrap_or_default(), "findings", findings.into());
    let v = with(v, "caller", caller_json(scope));
    with(v, "notes", crate::words::findings_notes(l, scope).into())
}

/// A session as `guard log --sessions` names it, so it can be asked for:
/// what lineage makes of a root's pid and pidversion, such as `812.3`. Any
/// short run of printable characters is taken, so a later form still works.
pub fn is_session_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_graphic())
}

/// A run of `guardd` as the views name one, so it can be asked for: by
/// default its start time, such as `20261109T193000Z`. A configuration may
/// set any, so any short run of printable characters is taken.
pub fn is_run_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::words::tests::block;
    use model::{Mode, ProcessInfo, ProcessToken, Verdict};
    use std::io::Write;

    pub(crate) fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("guard-timeline-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    pub(crate) fn plain(p: &Path) -> Result<File, String> {
        File::open(p).map_err(|e| e.to_string())
    }

    pub(crate) fn process(pid: u32, pidversion: u32, path: &str) -> ProcessInfo {
        ProcessInfo { pid, token: ProcessToken::for_test(pid, pidversion), path: path.into(), signing_id: None, team_id: None, code: None }
    }

    /// Claude Code's session 800.2, rooted at pid 800 pidversion 2.
    fn agent() -> AgentTag {
        AgentTag { kind: AgentKind::ClaudeCode, session: "800.2".into(), root_token: ProcessToken::for_test(800, 2), outer: None }
    }

    /// An install script started inside it: session 950.1.
    fn script() -> AgentTag {
        AgentTag {
            kind: AgentKind::InstallScript,
            session: "950.1".into(),
            root_token: ProcessToken::for_test(950, 1),
            outer: Some(Outer { kind: AgentKind::ClaudeCode, session: "800.2".into(), outside: None }),
        }
    }

    /// Another account's agent session.
    fn other() -> AgentTag {
        AgentTag { kind: AgentKind::Codex, session: "700.9".into(), root_token: ProcessToken::for_test(700, 9), outer: None }
    }

    pub(crate) fn exec(seq: u64, secs: u64, tag: Option<AgentTag>, image: ProcessInfo) -> Record {
        let actor = process(1, 1, "/usr/libexec/xpcproxy");
        Record {
            late: false,
            mach_time: None,
            project: None,
            claimed_package: None,
            wrote: false,
            trunc: false,
            schema: model::SCHEMA,
            ts: model::rfc3339_utc(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_794_259_000 + secs)),
            run: "20261118T210000Z".into(),
            seq,
            mode: Mode::Enforce,
            event: EventKind::AuthExec,
            msg_version: 8,
            actor,
            target: Target::Process(image),
            parent_token: None,
            responsible_token: None,
            agent: tag,
            marker: None,
            would: Verdict::Log,
            sent: model::Answer::Allow,
            cache: false,
            rule: None,
            latency_us: 3,
            case: None,
            canary: None,
            guard: None,
            credential_env: Vec::new(),
            tripwire: Vec::new(),
            npm_lifecycle_event: None,
            build_env: None,
            args: Vec::new(),
        }
    }

    /// The decision log's refusals in a stretch of time, each one a block
    /// stands for left out, the newest kept whole and all counted.
    #[test]
    fn the_decision_logs_refusals_with_no_block_are_found_and_counted() {
        let d = dir("unmatched");
        let at = |secs: u64| (1_794_259_000 + secs) * 1000;
        let refused = |seq, secs, tag| {
            let mut r = exec(seq, secs, tag, process(820, 1, "/bin/launchctl"));
            (r.would, r.sent, r.rule) = (Verdict::Deny, model::Answer::Deny, Some("R-017".into()));
            r
        };
        let records = [refused(1, 5, Some(agent())), refused(2, 20, Some(agent())), refused(3, 21, Some(other())), refused(4, 22, None), refused(5, 23, Some(script())), exec(6, 24, Some(agent()), process(810, 4, "/bin/zsh"))];
        let lines: Vec<String> = records.iter().map(|r| serde_json::to_string(r).unwrap()).collect();
        let path = d.join("decisions.jsonl");
        std::fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();
        let source = Source { decisions: path, findings: d.join("none"), open: &plain };
        let mut b = block();
        (b.ts, b.pid, b.rule, b.session) = (records[2].ts.clone(), 1, "R-017".into(), "700.9".into());
        let found = unmatched_since(at(10), 1, &[b], &source);
        assert_eq!((found.refused, found.ssh_keys, found.read.files, found.read.records), (3, 0, 1, 6));
        assert_eq!(found.newest.iter().map(|r| (r.unix_ms, r.session.as_str())).collect::<Vec<_>>(), [(at(23), "950.1")]);
        assert_eq!(found.before.map(|r| r.unix_ms), Some(at(5)));
        let all = unmatched_since(at(10), 9, &[], &source).newest;
        assert_eq!(all.iter().map(|r| (r.session.as_str(), r.kind.is_some())).collect::<Vec<_>>(), [("950.1", true), ("", false), ("700.9", true), ("800.2", true)]);
        let none = unmatched_since(at(10), 3, &[], &no_logs());
        assert_eq!((none.refused, none.read.files), (0, 0));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A pause and an exception given and ended are found by their event,
    /// the newest kept, oldest first; what a session names after the event is
    /// not taken for one.
    #[test]
    fn the_decision_logs_pauses_and_exceptions_are_found() {
        let d = dir("changes");
        let at = |secs: u64| (1_794_259_000 + secs) * 1000;
        let change = |seq, secs, act| {
            let mut r = exec(seq, secs, None, process(1, 1, "/bin/ls"));
            (r.event, r.would) = (EventKind::NotifyGuardChange, Verdict::Allow);
            r.target = Target::GuardChange { act, guard: Guard::Pause, path: None, host: None, to: None, uid: Some(501), until: "2026-11-10T12:00:00.000000Z".into() };
            r
        };
        use model::GuardAct;
        let named = exec(2, 6, Some(agent()), process(810, 4, "/tmp/\"notify_guard_change\""));
        let records = [change(1, 5, GuardAct::InForce), named, change(4, 21, GuardAct::Ended), change(3, 20, GuardAct::Given)];
        let lines: Vec<String> = records.iter().map(|r| serde_json::to_string(r).unwrap()).collect();
        let path = d.join("decisions.jsonl");
        std::fs::write(&path, format!("{}\n{{\"event\":\"notify_guard_change\"}}\n", lines.join("\n"))).unwrap();
        let source = Source { decisions: path, findings: d.join("none"), open: &plain };
        let acts = |since, keep| guard_changes_since(since, keep, &source).0.into_iter().map(|c| (c.unix_ms, c.change)).collect::<Vec<_>>();
        let of = |r: &Record, secs| (at(secs), r.target.clone());
        assert_eq!(acts(0, 9), [of(&records[0], 5), of(&records[3], 20), of(&records[2], 21)]);
        assert_eq!(acts(at(10), 9).len(), 2);
        assert_eq!(acts(0, 2).len(), 2);
        let (_, left_out, read) = guard_changes_since(0, 2, &source);
        assert_eq!((left_out, read.bad_lines), (1, 1));
        // Not of a session, so no session's timeline and no listing holds one.
        assert!(sessions(9, &root(), &Given::whole(&[]), &source).sessions.iter().all(|s| s.session == "800.2"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A session's end is the last that is known of it, and no act of it.
    #[test]
    fn a_sessions_end_is_no_entry_and_no_program() {
        let d = dir("ended");
        let mut end = exec(2, 30, Some(agent()), process(810, 4, "/bin/zsh"));
        end.event = EventKind::NotifySessionEnd;
        let lines: Vec<String> = [exec(1, 5, Some(agent()), process(810, 4, "/bin/zsh")), end].iter().map(|r| serde_json::to_string(r).unwrap()).collect();
        let path = d.join("decisions.jsonl");
        std::fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();
        let source = Source { decisions: path, findings: d.join("none"), open: &plain };
        let listed = sessions(9, &root(), &Given::whole(&[]), &source).sessions;
        assert_eq!(listed.iter().map(|s| (s.programs, s.last_ms)).collect::<Vec<_>>(), [(1, (1_794_259_000 + 30) * 1000)]);
        let t = session("800.2", None, MAX_ENTRIES, &root(), &Given::whole(&[]), &source);
        assert_eq!((kinds(&t).len(), t.decision_log.map(|r| r.bad_lines)), (1, Some(0)));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The self-test's refusals are left out, and not those of a probe a
    /// script or an agent ran, nor of another program.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn the_self_tests_refusals_in_the_decision_log_are_left_out() {
        let d = dir("self-test");
        let probe = || process(950, 1, control::paths::PROBE);
        let tag = |kind| AgentTag { kind, session: "950.1".into(), root_token: probe().token, outer: None };
        let inside = AgentTag { outer: script().outer, ..tag(AgentKind::InstallScript) };
        assert!(inside.outer.is_some());
        let refused = |seq, secs, tag: AgentTag, actor| {
            let mut r = exec(seq, secs, Some(tag), process(1, 1, "/bin/ls"));
            (r.would, r.sent, r.rule, r.event) = (Verdict::Deny, model::Answer::Deny, Some("R-009".into()), EventKind::AuthOpen);
            r.actor = actor;
            r
        };
        let records = [
            refused(1, 5, tag(AgentKind::SelfTest), probe()),
            refused(2, 20, tag(AgentKind::SelfTest), probe()),
            refused(3, 21, tag(AgentKind::InstallScript), probe()),
            refused(4, 22, tag(AgentKind::InstallScript), process(951, 1, control::paths::PROBE)),
            refused(5, 23, inside, probe()),
            refused(6, 24, tag(AgentKind::InstallScript), process(950, 1, "/bin/sh")),
            refused(7, 25, agent(), probe()),
        ];
        let lines: Vec<String> = records.iter().map(|r| serde_json::to_string(r).unwrap()).collect();
        let path = d.join("decisions.jsonl");
        std::fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();
        let at = |secs: u64| (1_794_259_000 + secs) * 1000;
        let found = unmatched_since(at(10), 9, &[], &Source { decisions: path, findings: d.join("none"), open: &plain });
        assert_eq!((found.read.records, found.refused, found.before), (7, 4, None));
        assert_eq!(found.newest.iter().map(|r| r.unix_ms).collect::<Vec<_>>(), [at(25), at(24), at(23), at(22)]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An agent's `ps` is refused Guard's processes each time and still lists
    /// the rest, and `ssh` is refused a key it may not need, so neither stands
    /// among the refusals. Another program of either name does.
    #[test]
    fn what_guard_refuses_and_tells_no_one_of_is_not_among_the_refusals() {
        let d = dir("quiet");
        let refused = |seq, id: &str, platform, event, rule: &str| {
            let mut r = exec(seq, 20, Some(agent()), process(820, 1, "/bin/x"));
            (r.would, r.sent, r.rule, r.event) = (Verdict::Deny, model::Answer::Deny, Some(rule.into()), event);
            r.actor.signing_id = Some(id.into());
            r.actor.code = Some(model::CodeInfo { cdhash: "0".repeat(40), platform, cs_flags: 0 });
            r.target = match event {
                EventKind::AuthOpen => Target::File { path: "/Users/e2/.ssh/id_ed25519".into(), alias_of: None },
                _ => r.target,
            };
            r
        };
        let (task, open) = (EventKind::AuthGetTask, EventKind::AuthOpen);
        let records = [
            refused(1, "com.apple.ps", true, task, policy::tamper::RULE),
            refused(2, "com.apple.top", true, task, policy::tamper::RULE),
            refused(3, "com.apple.ps", false, task, policy::tamper::RULE),
            refused(4, "com.apple.ssh", true, open, policy::SSH.rule),
            refused(5, "com.apple.ssh", false, open, policy::SSH.rule),
        ];
        let lines: Vec<String> = records.iter().map(|r| serde_json::to_string(r).unwrap()).collect();
        let path = d.join("decisions.jsonl");
        std::fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();
        let found = unmatched_since(0, 9, &[], &Source { decisions: path, findings: d.join("none"), open: &plain });
        assert_eq!((found.read.records, found.read.bad_lines, found.refused, found.ssh_keys), (5, 0, 2, 1));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A rotated file last changed before the time asked of holds nothing of
    /// it, so what is wrong with one does not count against the answer.
    #[test]
    fn a_rotated_file_from_before_the_time_asked_of_is_not_read() {
        let d = dir("rotated-old");
        let path = d.join("decisions.jsonl");
        std::fs::write(&path, format!("{}\n", serde_json::to_string(&exec(1, 20, None, process(1, 1, "/bin/ls"))).unwrap())).unwrap();
        for n in [1, 2] {
            std::fs::write(d.join(format!("decisions.jsonl.{n}")), "not a record\n").unwrap();
        }
        let long_ago = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_794_250_000);
        File::options().write(true).open(d.join("decisions.jsonl.2")).unwrap().set_modified(long_ago).unwrap();
        let source = Source { decisions: path, findings: d.join("none"), open: &plain };
        let read = unmatched_since(1_794_259_000_000, 9, &[], &source).read;
        assert_eq!((read.files, read.records, read.bad_lines), (2, 1, 1));
        assert_eq!(unmatched_since(0, 9, &[], &source).read.files, 3);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// What the command of a session's own first program does is a telling of
    /// its own, never a second start of the session.
    #[test]
    fn a_roots_command_told_is_no_second_start() {
        let start = exec(1, 0, Some(script()), process(950, 1, "/bin/sh"));
        let mut told = exec(2, 0, Some(script()), process(950, 1, "/bin/sh"));
        (told.event, told.would, told.rule) = (EventKind::AuthExec, Verdict::Log, Some(policy::tools::RULE.into()));
        assert!(is_start(&start, &script()) && !is_start(&told, &script()));
        assert_eq!(outcome_of(&told), Some(Outcome::Told));
    }

    /// A decision log with the agent's start, a program it ran, its
    /// script's start and a program the script ran, the developer's own run
    /// and another account's session; then garbage of every kind.
    fn log_lines() -> Vec<String> {
        let mut start = exec(1, 0, Some(agent()), process(800, 2, "/Users/e2/.local/bin/claude"));
        start.credential_env = vec!["GITHUB_TOKEN".into()];
        let ran = exec(2, 10, Some(agent()), process(810, 4, "/bin/zsh"));
        let mut script_start = exec(3, 20, Some(script()), process(950, 1, "/opt/homebrew/bin/node"));
        script_start.npm_lifecycle_event = Some("postinstall".into());
        script_start.claimed_package = Some(ClaimedPackage { name: "left-pad".into(), version: Some("1.3.1".into()) });
        let script_ran = exec(4, 21, Some(script()), process(951, 1, "/bin/sh"));
        let developer = exec(5, 22, None, process(990, 1, "/bin/ls"));
        let others = exec(6, 23, Some(other()), process(700, 9, "/opt/codex"));
        let mut refused = exec(7, 24, Some(agent()), process(820, 1, "/bin/launchctl"));
        (refused.would, refused.sent, refused.rule) = (Verdict::Deny, model::Answer::Deny, Some("R-017".into()));
        [start, ran, script_start, script_ran, developer, others, refused].iter().map(|r| serde_json::to_string(r).unwrap()).collect()
    }

    /// The decision log as `dlog` leaves it: `PATH.1` the older half,
    /// `PATH` the newer, with a garbage line, a line cut short, a line that
    /// fails the record's checks, a line not UTF-8 and an overlong line in
    /// among them.
    fn write_log(d: &Path) -> PathBuf {
        let lines = log_lines();
        let path = d.join("decisions.jsonl");
        let mut older = File::create(numbered(&path, 1)).unwrap();
        for l in &lines[..3] {
            writeln!(older, "{l}").unwrap();
        }
        writeln!(older, "not json at all").unwrap();
        let mut newer = File::create(&path).unwrap();
        let mut invalid: Record = serde_json::from_str(&lines[1]).unwrap();
        invalid.mode = Mode::Observe;
        invalid.sent = model::Answer::Deny;
        writeln!(newer, "{}", serde_json::to_string(&invalid).unwrap()).unwrap();
        newer.write_all(b"\xff\xfe{}\n").unwrap();
        newer.write_all(&vec![b'x'; MAX_LINE + 10]).unwrap();
        newer.write_all(b"\n").unwrap();
        for l in &lines[3..] {
            writeln!(newer, "{l}").unwrap();
        }
        // The writer was part way through a line.
        write!(newer, "{}", &lines[0][..40]).unwrap();
        path
    }

    /// The analyser's own example of a finding, which its test pins to what
    /// it writes (`a_finding_has_the_shape_guard_log_reads`).
    const EXAMPLE: &str = include_str!("../../analyse/src/finding.example.json");

    /// A finding as the analyser writes one, of `session`, its window
    /// ending `secs` into the test's minute.
    fn a_finding(session: &str, kind: AgentKind, secs: u64) -> serde_json::Value {
        let at = |s: u64| model::rfc3339_utc(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_794_259_000 + s));
        let mut v: serde_json::Value = serde_json::from_str(EXAMPLE).unwrap();
        v["session"] = session.into();
        v["kind"] = serde_json::to_value(kind).unwrap();
        (v["from"], v["to"], v["ts"]) = (at(secs - 4).into(), at(secs).into(), at(secs + 60).into());
        v
    }

    /// The findings log, `PATH.1` and `PATH`: a finding each of the agent's
    /// session (its window ending at 15 s), its script's (22 s, with a field
    /// this reader does not know) and another account's session (31 s);
    /// and lines that are no finding: garbage, a later schema, an ordinary
    /// verdict, a window whose time does not read, a session no one names
    /// so, and a line cut short.
    fn write_findings(d: &Path) -> PathBuf {
        let path = d.join("findings.jsonl");
        let mut script = a_finding("950.1", AgentKind::InstallScript, 22);
        script["added_later"] = serde_json::json!({ "any": "thing" });
        let bad = |key: &str, value: serde_json::Value| {
            let mut v = a_finding("800.2", AgentKind::ClaudeCode, 16);
            v[key] = value;
            v.to_string()
        };
        let lines = [
            a_finding("800.2", AgentKind::ClaudeCode, 15).to_string(),
            "garbage".to_owned(),
            bad("schema", 2.into()),
            bad("verdict", "ordinary".into()),
            bad("to", "yesterday".into()),
            bad("session", "a b".into()),
            script.to_string(),
            a_finding("700.9", AgentKind::Codex, 31).to_string(),
        ];
        std::fs::write(numbered(&path, 1), format!("{}\n", lines[..4].join("\n"))).unwrap();
        std::fs::write(&path, format!("{}\n{}", lines[4..].join("\n"), &lines[0][..30])).unwrap();
        path
    }

    /// Both logs, written in `d`.
    fn logs(d: &Path) -> Source<'static> {
        Source { decisions: write_log(d), findings: write_findings(d), open: &plain }
    }

    /// No logs at all.
    fn no_logs() -> Source<'static> {
        Source { decisions: "/nonexistent/decisions.jsonl".into(), findings: "/nonexistent/findings.jsonl".into(), open: &plain }
    }

    fn developer() -> Scope {
        Scope { uid: 501, session: None, kind: None, run: None }
    }

    fn root() -> Scope {
        Scope { uid: 0, session: None, kind: None, run: None }
    }

    /// `newest_unique`: the newest of each distinct destination kept,
    /// oldest dropped and counted.
    #[test]
    fn newest_unique_keeps_the_newest_of_each_destination_bounded_and_counted() {
        let v = vec![(1, "a".to_owned()), (3, "b".to_owned()), (2, "a".to_owned()), (4, "c".to_owned())];
        let (kept, left) = newest_unique(v, 2);
        assert_eq!((kept, left), (vec!["c".to_owned(), "b".to_owned()], 1), "newest first, a's older entry dropped as a duplicate, not as the bound");
        let (kept, left) = newest_unique(vec![(1, "a".to_owned())], 5);
        assert_eq!((kept, left), (vec!["a".to_owned()], 0));
    }

    /// [`newest_unique_with_class`]: the same, keeping the newest class
    /// where a destination's class changed between occurrences.
    #[test]
    fn newest_unique_with_class_keeps_the_newest_class() {
        let v = vec![(1, "a".to_owned(), "old class".to_owned()), (2, "a".to_owned(), "new class".to_owned())];
        let (kept, left) = newest_unique_with_class(v, 5);
        assert_eq!((kept, left), (vec![("a".to_owned(), "new class".to_owned())], 0));
    }

    /// A network-layer record (R-023), `secs` into the test's run, in
    /// `run`, told or refused `path` under `class`.
    fn net_record(seq: u64, secs: u64, run: &str, tag: AgentTag, outcome: Outcome, path: &str, class: &str) -> Record {
        // A would-be refusal is only ever recorded as `sent: Allow` with
        // `would: Deny` while the daemon's own mode is observing, never
        // under enforce (`model::Verdict::answer`, `Record::validate`'s
        // own `SentDisagreesWithVerdict`): `--network told`'s own records
        // take that shape too.
        let (would, sent, mode) = match outcome {
            Outcome::Denied => (Verdict::Deny, model::Answer::Deny, Mode::Enforce),
            Outcome::WouldDeny => (Verdict::Deny, model::Answer::Allow, Mode::Observe),
            Outcome::Told => (Verdict::Log, model::Answer::Allow, Mode::Enforce),
            Outcome::AllowedByException | Outcome::ObservedWhilePaused => (Verdict::Allow, model::Answer::Allow, Mode::Enforce),
        };
        Record {
            late: false,
            mach_time: None,
            project: None,
            claimed_package: None,
            wrote: false,
            trunc: false,
            schema: model::SCHEMA,
            ts: model::rfc3339_utc(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_794_259_000 + secs)),
            run: run.into(),
            seq,
            mode,
            event: model::EventKind::AuthUipcConnect,
            msg_version: 8,
            actor: process(4242, 1, "/usr/bin/python3"),
            target: Target::Socket { path: path.into(), alias_of: None },
            parent_token: None,
            responsible_token: None,
            agent: Some(tag),
            marker: None,
            would,
            sent,
            cache: false,
            rule: Some(policy::net::RULE.to_owned()),
            latency_us: 3,
            case: None,
            canary: None,
            guard: None,
            credential_env: Vec::new(),
            tripwire: Vec::new(),
            npm_lifecycle_event: None,
            build_env: None,
            args: vec![class.to_owned()],
        }
    }

    /// A session ID that recurs across a restart of `guardd-linux`
    /// is kept apart by its run, never merged into one heading. A connection
    /// let through under observe mode or `--network told`
    /// (`Outcome::WouldDeny`) is listed as one that would have been
    /// refused, never under "Refused".
    #[test]
    fn network_keeps_runs_apart_and_would_refuse_out_of_refused() {
        let d = dir("network");
        let path = d.join("decisions.jsonl");
        let lines: Vec<String> = [
            net_record(1, 0, "run-a", agent(), Outcome::Told, "tcp:203.0.113.5:80", "a destination beyond this machine"),
            net_record(2, 1, "run-b", agent(), Outcome::Denied, "tcp:203.0.113.6:80", "a destination beyond this machine"),
            net_record(3, 2, "run-a", agent(), Outcome::WouldDeny, "tcp:203.0.113.7:80", "a destination beyond this machine"),
            // How much was sent names a place its own record already did.
            Record { event: model::EventKind::NotifySent, args: vec!["place".into(), "12000000".into()], ..net_record(4, 3, "run-a", agent(), Outcome::Told, "tcp:203.0.113.8:80", "") },
        ]
        .iter()
        .map(|r| serde_json::to_string(r).unwrap())
        .collect();
        std::fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();
        let source = Source { decisions: path, findings: d.join("none.jsonl"), open: &plain };
        let v = network(&root(), &source);
        assert_eq!(v.sessions.len(), 2, "the same session ID, two runs, is two sessions here: {:?}", v.sessions.iter().map(|s| &s.run).collect::<Vec<_>>());
        let run_a = v.sessions.iter().find(|s| s.run == "run-a").expect("run-a");
        assert_eq!(run_a.reached, vec!["tcp:203.0.113.5:80".to_owned()]);
        assert!(run_a.refused.is_empty(), "run-a's own record was WouldDeny, not Denied: {:?}", run_a.refused);
        assert_eq!(run_a.would_refuse, vec![("tcp:203.0.113.7:80".to_owned(), "a destination beyond this machine".to_owned())]);
        let run_b = v.sessions.iter().find(|s| s.run == "run-b").expect("run-b");
        assert_eq!(run_b.refused, vec![("tcp:203.0.113.6:80".to_owned(), "a destination beyond this machine".to_owned())]);
        assert!(run_b.reached.is_empty() && run_b.would_refuse.is_empty());
    }

    fn agent_block(seq: u64, outcome: Outcome) -> Block {
        let mut b = block();
        b.seq = seq;
        b.unix_ms = 1_794_259_005_000 + seq;
        b.outcome = outcome;
        b
    }

    fn script_block() -> Block {
        let mut b = agent_block(9, Outcome::Denied);
        b.session = "950.1".into();
        b.kind = AgentKind::InstallScript;
        b.outer = Some(Outer { kind: AgentKind::ClaudeCode, session: "800.2".into(), outside: None });
        b.unix_ms = 1_794_259_020_500;
        b
    }

    fn others_block() -> Block {
        let mut b = agent_block(10, Outcome::Denied);
        b.session = "700.9".into();
        b.kind = AgentKind::Codex;
        (b.auid, b.euid) = (502, 502);
        b.unix_ms = 1_794_259_030_000;
        b
    }

    fn kinds(t: &Timeline) -> Vec<String> {
        t.entries
            .iter()
            .map(|e| match e {
                Entry::Start(s) => format!("start {}", s.session),
                Entry::Block { block } => format!("block {}", block.session),
                Entry::Recorded(r) => format!("recorded {} {}", r.rule, r.session),
                Entry::Program(r) => format!("ran {}", r.program),
                Entry::ModelFinding { said_by, finding, .. } => {
                    assert_eq!(*said_by, crate::words::SAID_BY_MODEL);
                    format!("finding {}", finding.session)
                }
                Entry::Alert { said_by, alert, .. } => {
                    assert_eq!(*said_by, crate::words::SAID_BY_RULES);
                    format!("alert {}", alert.session)
                }
                Entry::OutsideAlert { alert, .. } => format!("outside {}", alert.detector),
            })
            .collect()
    }

    /// Root sees the whole timeline in time order: both starts, the
    /// programs no rule judged, the blocks, the refused run no block stands
    /// for, from the decision log, and the analyser's findings, each a
    /// finding and never a block; never the developer's own run, another
    /// account's session, or the refused run twice.
    #[test]
    fn root_sees_the_session_and_its_scripts_in_time_order() {
        let d = dir("root");
        let source = logs(&d);
        let blocks = vec![agent_block(1, Outcome::Denied), agent_block(2, Outcome::Told), script_block(), others_block()];
        let t = session("800.2", None, MAX_ENTRIES, &root(), &Given::whole(&blocks), &source);
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(
            kinds(&t),
            [
                "start 800.2",
                "block 800.2",
                "block 800.2",
                "ran /bin/zsh",
                "finding 800.2",
                "start 950.1",
                "block 950.1",
                "ran /bin/sh",
                "finding 950.1",
                "recorded R-017 800.2"
            ],
            "{:#?}",
            t.entries
        );
        assert_eq!((t.kind, t.outer.as_ref()), (Some(AgentKind::ClaudeCode), None));
        assert_eq!(t.tally.programs, 2);
        assert_eq!(t.tally.scripts, 1);
        assert_eq!(t.tally.model_findings, 2);
        assert_eq!(t.tally.blocks, Outcomes { denied: 2, told: 1, ..Outcomes::default() }, "a finding is never a block");
        assert_eq!(t.tally.recorded, Outcomes { denied: 1, ..Outcomes::default() });
        // The fixture's blocks name no record the log holds.
        assert_eq!((t.run.as_deref(), t.blocks_run_unknown, t.blocks_other_runs), (Some("20261118T210000Z"), 3, 0));
        let Entry::Start(s) = &t.entries[0] else { panic!() };
        assert_eq!((s.program.as_str(), s.credential_env.as_slice()), ("/Users/e2/.local/bin/claude", &["GITHUB_TOKEN".to_owned()][..]));
        let Entry::Start(s) = &t.entries[5] else { panic!() };
        assert_eq!(s.npm_lifecycle_event.as_deref(), Some("postinstall"));
        assert_eq!(s.claimed_package.as_ref().map(|c| c.name.as_str()), Some("left-pad"));
        // Garbage, a failing record, a line not UTF-8, an overlong line and
        // a torn last line: each skipped and counted, none fatal.
        let read = t.decision_log.expect("root reads the log");
        assert_eq!((read.files, read.records, read.bad_lines), (2, 7, 5), "{read:?}");
        assert!(read.errors.is_empty(), "{:?}", read.errors);
        // And in the findings log: three findings, six lines that are none.
        let read = t.findings_log.expect("root reads the findings");
        assert_eq!((read.files, read.records, read.bad_lines), (2, 3, 6), "{read:?}");
    }

    /// Anyone but root is shown only the blocks `guardd` gave it: neither
    /// log is ever read, and a block of another account's never shown, even
    /// had `guardd` given one.
    #[test]
    fn the_developer_sees_only_their_blocks_and_never_the_logs() {
        let d = dir("developer");
        let source = logs(&d);
        let blocks = vec![agent_block(1, Outcome::Denied), script_block(), others_block()];
        let given = Given::whole(&blocks);
        let mine = session("800.2", None, MAX_ENTRIES, &developer(), &given, &source);
        let theirs = session("700.9", None, MAX_ENTRIES, &developer(), &given, &source);
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(kinds(&mine), ["block 800.2", "block 950.1"]);
        assert!(mine.decision_log.is_none() && mine.findings_log.is_none());
        assert_eq!((mine.tally.programs, mine.tally.model_findings), (0, 0));
        // Another account's session reads exactly as one that does not exist.
        assert!(theirs.entries.is_empty() && theirs.kind.is_none() && theirs.decision_log.is_none());
        let nowhere = session("123.4", None, MAX_ENTRIES, &developer(), &given, &no_logs());
        assert_eq!(Timeline { session: "123.4".into(), ..theirs }, nowhere);
    }

    /// Inside an agent session, even as root, only that session is shown,
    /// as `guardd` shows a session only its own blocks; its findings too.
    #[test]
    fn inside_a_session_only_that_session_is_shown_even_to_root() {
        let d = dir("in-session");
        let source = logs(&d);
        let blocks = vec![agent_block(1, Outcome::Denied), others_block()];
        let in_other = Scope { uid: 0, session: Some("700.9".into()), kind: Some(AgentKind::Codex), run: None };
        let asked = session("800.2", None, MAX_ENTRIES, &in_other, &Given::whole(&blocks), &source);
        let own = session("700.9", None, MAX_ENTRIES, &in_other, &Given::whole(&blocks), &source);
        let listed = findings(20, &in_other, &source);
        let _ = std::fs::remove_dir_all(&d);
        assert!(asked.entries.is_empty(), "{:#?}", asked.entries);
        assert_eq!(kinds(&own), ["start 700.9", "block 700.9", "finding 700.9"]);
        let sessions: Vec<&str> = listed
            .findings
            .iter()
            .map(|e| match e {
                Entry::ModelFinding { finding, .. } => finding.session.as_str(),
                _ => "not a finding",
            })
            .collect();
        assert_eq!(sessions, ["700.9"]);
    }

    /// A timeline keeps the newest entries and says how many it left out,
    /// and what became of the acts among them.
    #[test]
    fn a_long_timeline_keeps_its_newest_entries() {
        let blocks: Vec<Block> = (1..=25).map(|n| agent_block(n, Outcome::Denied)).collect();
        let t = session("800.2", None, 10, &developer(), &Given::whole(&blocks), &no_logs());
        assert_eq!(t.entries.len(), 10);
        assert_eq!(t.left_out, 15);
        assert_eq!(t.left_out_outcomes, Outcomes { denied: 15, ..Outcomes::default() });
        assert_eq!(t.tally.blocks.denied, 25);
        let Entry::Block { block } = &t.entries[0] else { panic!() };
        assert_eq!(block.seq, 16);
    }

    /// A rotated file seen twice, as a rotation between two opens shows it,
    /// is read once; a missing log is no error.
    #[test]
    fn rotation_meanwhile_never_reads_a_file_twice() {
        let d = dir("rotation");
        let path = d.join("decisions.jsonl");
        let lines = log_lines();
        std::fs::write(&path, format!("{}\n", lines[1])).unwrap();
        std::fs::hard_link(&path, numbered(&path, 1)).unwrap();
        let mut n = 0;
        let read = read_decisions(&path, &plain, &mut |_, _| n += 1);
        let missing = read_decisions(&d.join("none.jsonl"), &plain, &mut |_, _| n += 100);
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!((read.files, read.records, n), (1, 1, 1));
        assert_eq!(missing, LogRead::default());
    }

    /// A file that cannot be opened is said, and the rest are still read.
    #[test]
    fn a_file_refused_is_reported_and_the_rest_read() {
        let d = dir("refused");
        let path = d.join("decisions.jsonl");
        let lines = log_lines();
        std::fs::write(&path, format!("{}\n", lines[1])).unwrap();
        std::fs::write(numbered(&path, 1), format!("{}\n", lines[0])).unwrap();
        let refuse_older = |p: &Path| if p.extension().is_some_and(|e| e == "1") { Err("it is not root's".to_owned()) } else { plain(p) };
        let read = read_decisions(&path, &refuse_older, &mut |_, _| {});
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!((read.files, read.records), (1, 1));
        assert_eq!(read.errors.len(), 1);
        assert!(read.errors[0].ends_with("decisions.jsonl.1: it is not root's"), "{:?}", read.errors);
    }

    /// The list of sessions: one line each, newest last, counts by outcome
    /// from the blocks, and for root its start and programs.
    #[test]
    fn sessions_are_listed_as_each_caller_may_see_them() {
        let d = dir("sessions");
        let source = logs(&d);
        let blocks = vec![agent_block(1, Outcome::Denied), agent_block(2, Outcome::Told), script_block(), others_block()];
        let given = Given::whole(&blocks);
        let as_root = sessions(20, &root(), &given, &source);
        let as_developer = sessions(20, &developer(), &given, &source);
        let newest = sessions(1, &root(), &given, &source);
        let _ = std::fs::remove_dir_all(&d);
        let ids = |l: &Listing| l.sessions.iter().map(|s| s.session.clone()).collect::<Vec<_>>();
        // Last seen: the script's finding's window at 22 s, the agent's
        // refused run at 24 s, the other account's finding's at 31 s.
        assert_eq!(ids(&as_root), ["950.1", "800.2", "700.9"]);
        let agent = &as_root.sessions[1];
        assert_eq!(agent.started_ms, Some(1_794_259_000_000));
        assert_eq!((agent.first_ms, agent.last_ms), (1_794_259_000_000, 1_794_259_024_000));
        assert_eq!((agent.blocks.denied, agent.blocks.told, agent.programs), (1, 1, 1));
        assert!(as_root.sessions.iter().all(|s| s.model_findings == 1), "{:#?}", as_root.sessions);
        assert_eq!(as_root.sessions[0].outer.as_ref().map(|o| o.session.as_str()), Some("800.2"));
        assert_eq!(as_root.decision_log.as_ref().map(|r| r.bad_lines), Some(5));
        assert_eq!(as_root.findings_log.as_ref().map(|r| (r.records, r.bad_lines)), Some((3, 6)));
        // The developer: only their own sessions, from their blocks.
        assert_eq!(ids(&as_developer), ["800.2", "950.1"]);
        assert!(as_developer.sessions.iter().all(|s| s.started_ms.is_none() && s.programs == 0 && s.model_findings == 0));
        assert!(as_developer.decision_log.is_none() && as_developer.findings_log.is_none());
        assert_eq!((ids(&newest), newest.left_out), (vec!["700.9".to_owned()], 2));
    }

    /// A session's read of `path`, refused under `rule`, by process `pid`.
    fn refusal(seq: u64, secs: u64, tag: AgentTag, pid: u32, path: &str, rule: &str) -> Record {
        let mut r = exec(seq, secs, Some(tag), process(pid, 1, "/bin/cat"));
        (r.event, r.actor) = (EventKind::AuthOpen, process(pid, 1, "/bin/cat"));
        r.target = Target::File { path: path.into(), alias_of: None };
        (r.would, r.sent, r.rule) = (Verdict::Deny, model::Answer::Deny, Some(rule.into()));
        r
    }

    /// The block `guardd` makes of refused record `r`, which carries its
    /// time, process, rule and session (`block_of`).
    fn block_from(r: &Record, seq: u64) -> Block {
        let tag = r.agent.clone().unwrap();
        let mut b = block();
        (b.seq, b.ts, b.pid, b.unix_ms) = (seq, r.ts.clone(), r.actor.pid, crate::time::unix_ms(&r.ts).unwrap() + 2);
        (b.rule, b.session, b.kind, b.outer) = (r.rule.clone().unwrap(), tag.session, tag.kind, tag.outer);
        if let Target::File { path, .. } = &r.target {
            b.file = path.clone();
        }
        b
    }

    fn write_lines(path: &Path, lines: &[String]) {
        std::fs::write(path, format!("{}\n", lines.join("\n"))).unwrap();
    }

    /// A session pushes its act out by volume: three refused reads, the
    /// last of which `guardd` still keeps, then 1,100 programs, while
    /// `guardd` has given 1,037 blocks in all. Each view cut by either bound
    /// says so, how many were left out and where the rest may be, in words
    /// and in JSON; root's also takes the refusals `guardd` no longer keeps
    /// from the decision log, each once.
    #[test]
    fn a_view_cut_by_either_bound_says_so_and_root_reads_the_rest() {
        let d = dir("cut");
        let acts: Vec<Record> = (0..3).map(|i| refusal(i + 1, i, agent(), 830 + i as u32, "/Users/e2/.aws/credentials", "R-001")).collect();
        let mut lines: Vec<String> = acts.iter().map(|r| serde_json::to_string(r).unwrap()).collect();
        for i in 0..1100u64 {
            lines.push(serde_json::to_string(&exec(10 + i, 10 + i, Some(agent()), process(2000 + i as u32, 1, "/bin/echo"))).unwrap());
        }
        let decisions = d.join("decisions.jsonl");
        write_lines(&decisions, &lines);
        let source = Source { decisions, findings: d.join("none.jsonl"), open: &plain };
        let kept = vec![block_from(&acts[2], 5000)];
        let given = Given { blocks: &kept, total: 1037, started_ms: 0 };
        let t = session("800.2", None, MAX_ENTRIES, &root(), &given, &source);
        let theirs = session("800.2", None, MAX_ENTRIES, &developer(), &given, &source);
        let listed = sessions(20, &developer(), &given, &source);
        let listed_by_root = sessions(20, &root(), &given, &source);
        let _ = std::fs::remove_dir_all(&d);
        // Root: two refusals from the log, the third as its block, never
        // twice; the oldest 103 entries, the three acts among them, left out.
        assert_eq!((t.tally.recorded.denied, t.tally.blocks.denied, t.tally.programs), (2, 1, 1100));
        assert_eq!((t.entries.len(), t.left_out, t.left_out_outcomes.denied, t.blocks_not_kept), (MAX_ENTRIES, 103, 3, 37));
        let text = crate::words::timeline(&t, &root(), None);
        assert!(text.contains("\nThe 103 earliest entries are left out, among them 3 stopped.\n"), "{text}");
        let notes = crate::words::timeline_notes(&t, &root());
        let cut = "No more than 1000 entries of one session are shown, the newest; the decision log holds the earlier ones, as far back \
                   as it goes.";
        let not_kept = "guardd keeps only the newest 1000 blocks of every account, and at least 37 older ones are no longer kept. \
                        Refusals and told changes it no longer keeps are taken from the decision log, as far back as it goes.";
        assert!(notes.iter().any(|n| n == cut) && notes.iter().any(|n| n == not_kept), "{notes:#?}");
        let json = timeline_json(&t, &root(), None);
        assert_eq!((json["left_out"].as_u64(), json["left_out_outcomes"]["denied"].as_u64()), (Some(103), Some(3)));
        assert_eq!(json["blocks_not_kept"].as_u64(), Some(37));
        assert!(json["notes"].as_array().unwrap().iter().any(|n| n == not_kept), "{}", json["notes"]);
        // Anyone else: the one block guardd keeps, and where the rest are.
        assert_eq!((theirs.entries.len(), theirs.blocks_not_kept), (1, 37));
        let notes = crate::words::timeline_notes(&theirs, &developer());
        let told = "guardd keeps only the newest 1000 blocks of every account, and at least 37 older ones are no longer kept, so earlier \
                    blocks of this session may be missing here. The decision log, which only root can read, holds them: sudo guard log \
                    --session 800.2 reads it.";
        assert!(notes.iter().any(|n| n == told), "{notes:#?}");
        assert_eq!(timeline_json(&theirs, &developer(), None)["blocks_not_kept"].as_u64(), Some(37));
        // A count asked for that cuts it says how to see more.
        let blocks: Vec<Block> = (1..=25).map(|n| agent_block(n, Outcome::Denied)).collect();
        let short = session("800.2", None, 10, &developer(), &Given::whole(&blocks), &no_logs());
        let notes = crate::words::timeline_notes(&short, &developer());
        assert!(notes.contains(&"Only the newest 10 entries are shown; -n COUNT shows up to 1000.".to_owned()), "{notes:#?}");
        // The listings say it too, and root counts the refusals from the log.
        let notes = crate::words::listing_notes(&listed, &developer());
        assert!(notes.iter().any(|n| n.contains("at least 37 older ones are no longer kept, so sessions seen only in them")), "{notes:#?}");
        let s = &listed_by_root.sessions[0];
        assert_eq!((s.blocks.denied, s.recorded.denied, s.programs), (1, 2, 1100));
        // More sessions than any listing shows: no -n reaches them.
        let many: Vec<Block> = (0..1001)
            .map(|i| {
                let mut b = agent_block(i, Outcome::Denied);
                b.session = format!("{}.1", 3000 + i);
                b
            })
            .collect();
        let full = sessions(MAX_ENTRIES, &developer(), &Given::whole(&many), &no_logs());
        assert_eq!(full.left_out, 1);
        let text = crate::words::session_list(&full, &developer());
        assert_eq!(text.lines().next(), Some("1 session seen earlier is not listed."));
        let notes = crate::words::listing_notes(&full, &developer());
        let said = "No more than 1000 sessions are listed, and at most 4096 are followed while reading, those seen most recently. \
                    Earlier ones may still be in the decision log, which only root can read: sudo guard log --sessions.";
        assert!(notes.iter().any(|n| n == said), "{notes:#?}");
    }

    /// The same session ID in two runs of `guardd`, as after a reboot or a
    /// restart of `guardd-linux`. Root's timeline shows one run, the newest
    /// unless another is asked for, and names the other; each block takes
    /// its record's run; the listing has a line for each run; root inside
    /// the session sees only its own run; anyone else is told that blocks
    /// carry no run.
    #[test]
    fn two_runs_sharing_a_session_id_are_kept_apart() {
        const OLD: &str = "20261117T080000Z";
        const NEW: &str = "20261118T210000Z";
        let d = dir("runs");
        let in_run = |mut r: Record| {
            r.run = OLD.into();
            r
        };
        let old_start = in_run(exec(1, 0, Some(agent()), process(800, 2, "/Users/e2/.local/bin/claude")));
        let old_ran = in_run(exec(2, 1, Some(agent()), process(801, 1, "/bin/ls")));
        let old_refused = in_run(refusal(3, 2, agent(), 802, "/Users/e2/.aws/credentials", "R-001"));
        let day = 86_400;
        let new_start = exec(1, day, Some(agent()), process(800, 2, "/Users/e2/.local/bin/claude"));
        let new_ran = exec(2, day + 1, Some(agent()), process(801, 1, "/bin/cat"));
        let new_refused = refusal(3, day + 2, agent(), 803, "/Users/e2/.ssh/id_ed25519", "R-002");
        let decisions = d.join("decisions.jsonl");
        let records = [&old_start, &old_ran, &old_refused, &new_start, &new_ran, &new_refused];
        write_lines(&decisions, &records.iter().map(|r| serde_json::to_string(r).unwrap()).collect::<Vec<_>>());
        let mut old_finding = a_finding("800.2", AgentKind::ClaudeCode, 5);
        old_finding["run"] = OLD.into();
        let findings = d.join("findings.jsonl");
        write_lines(&findings, &[old_finding.to_string(), a_finding("800.2", AgentKind::ClaudeCode, day + 3).to_string()]);
        let source = Source { decisions, findings, open: &plain };
        // A block of each run's refusal, and one whose record the log no
        // longer holds.
        let mut unknown = block();
        unknown.unix_ms = crate::time::unix_ms(&new_refused.ts).unwrap() + 10_000;
        let blocks = vec![block_from(&old_refused, 1), block_from(&new_refused, 2), unknown];
        let given = Given::whole(&blocks);
        let newest = session("800.2", None, MAX_ENTRIES, &root(), &given, &source);
        let older = session("800.2", Some(OLD), MAX_ENTRIES, &root(), &given, &source);
        let listing = sessions(20, &root(), &given, &source);
        let inside = Scope { uid: 0, session: Some("800.2".into()), kind: Some(AgentKind::ClaudeCode), run: Some(NEW.into()) };
        let own = session("800.2", None, MAX_ENTRIES, &inside, &given, &source);
        let own_listing = sessions(20, &inside, &given, &source);
        let since_new = Given { started_ms: crate::time::unix_ms(&new_start.ts).unwrap(), ..given };
        let theirs = session("800.2", None, MAX_ENTRIES, &developer(), &since_new, &source);
        let their_listing = sessions(20, &developer(), &since_new, &source);
        let _ = std::fs::remove_dir_all(&d);

        let newest_kinds = ["start 800.2", "ran /bin/cat", "block 800.2", "finding 800.2", "block 800.2"];
        assert_eq!(kinds(&newest), newest_kinds, "{:#?}", newest.entries);
        assert_eq!((newest.run.as_deref(), newest.other_runs.as_slice()), (Some(NEW), &[OLD.to_owned()][..]));
        assert_eq!((newest.blocks_other_runs, newest.blocks_run_unknown, newest.tally.recorded.denied), (1, 1, 0));
        let notes = crate::words::timeline_notes(&newest, &root());
        for said in [
            "Session 800.2 also appears in 1 other run of guardd: 20261117T080000Z. A session ID can recur after guardd or the Mac \
             restarts, and a session that lived across a restart of guardd appears under each run. Shown: run 20261118T210000Z; --run \
             RUN shows another.",
            "1 block guardd keeps with this session ID belongs to other runs and is not shown.",
            "1 block shown is not in the decision log, so its run is not known: when this session ID recurred, it may belong to another \
             run.",
        ] {
            assert!(notes.iter().any(|n| n == said), "{said}\n{notes:#?}");
        }
        assert!(crate::words::timeline(&newest, &root(), None).starts_with("Session 800.2: Claude Code. Run 20261118T210000Z of guardd.\n"));
        assert_eq!(timeline_json(&newest, &root(), None)["run"].as_str(), Some(NEW));

        assert_eq!(kinds(&older), ["start 800.2", "ran /bin/ls", "block 800.2", "finding 800.2", "block 800.2"], "{:#?}", older.entries);
        assert_eq!((older.run.as_deref(), older.other_runs.as_slice()), (Some(OLD), &[NEW.to_owned()][..]));
        let Entry::Block { block } = &older.entries[2] else { panic!() };
        assert_eq!(block.rule, "R-001");

        // The listing: a line for each run, the unknown block with the
        // newest.
        let lines: Vec<(Option<&str>, u64, u64)> =
            listing.sessions.iter().map(|s| (s.run.as_deref(), s.blocks.denied, s.programs)).collect();
        assert_eq!(lines, [(Some(OLD), 1, 1), (Some(NEW), 2, 1)]);
        assert_eq!((listing.recurring, listing.blocks_run_unknown), (1, 1));
        assert!(crate::words::session_line(&listing.sessions[0]).ends_with("; run 20261117T080000Z."));
        let notes = crate::words::listing_notes(&listing, &root());
        assert!(notes.iter().any(|n| n.starts_with("1 session ID is listed under more than one run of guardd")), "{notes:#?}");

        // Root inside the session of the new run: nothing of the old run.
        assert_eq!(kinds(&own), newest_kinds, "{:#?}", own.entries);
        assert!(own.other_runs.is_empty() && own.blocks_other_runs == 1);
        let lines: Vec<Option<&str>> = own_listing.sessions.iter().map(|s| s.run.as_deref()).collect();
        assert_eq!(lines, [Some(NEW)]);

        // Anyone else: the blocks, and that one was kept from before guardd
        // started, so may be another session's.
        assert_eq!((theirs.entries.len(), theirs.blocks_run_unknown), (3, 1));
        let notes = crate::words::timeline_notes(&theirs, &developer());
        let said = "1 block shown was kept from before guardd last started. Blocks carry no run, so when a session ID recurred after a \
                    restart, it may belong to another session.";
        assert!(notes.iter().any(|n| n == said), "{notes:#?}");
        assert_eq!((their_listing.sessions.len(), their_listing.blocks_run_unknown), (1, 1));
        let notes = crate::words::listing_notes(&their_listing, &developer());
        assert!(notes.iter().any(|n| n.ends_with("one line here may join sessions of more than one run.")), "{notes:#?}");
    }

    /// The analyser's findings: none for anyone but root, the log not even
    /// read; for root each one, oldest first, under the label that says a
    /// model wrote it, and every line that is no finding skipped and counted.
    #[test]
    fn findings_are_roots_alone_and_always_a_models_words() {
        let d = dir("findings");
        let source = logs(&d);
        let as_developer = findings(20, &developer(), &source);
        let as_root = findings(20, &root(), &source);
        let newest = findings(1, &root(), &source);
        let _ = std::fs::remove_dir_all(&d);
        assert!(as_developer.findings.is_empty() && as_developer.findings_log.is_none());
        let sessions: Vec<&str> = as_root
            .findings
            .iter()
            .map(|e| match e {
                Entry::ModelFinding { said_by, finding, .. } if *said_by == crate::words::SAID_BY_MODEL => finding.session.as_str(),
                _ => "not labelled a model's",
            })
            .collect();
        assert_eq!(sessions, ["800.2", "950.1", "700.9"]);
        assert_eq!(as_root.findings_log.as_ref().map(|r| (r.files, r.records, r.bad_lines)), Some((2, 3, 6)));
        assert_eq!((newest.findings.len(), newest.left_out), (1, 2));
        // As JSON too, each says who said it.
        let json = findings_json(&as_root, &root(), None);
        for f in json["findings"].as_array().unwrap() {
            assert_eq!((f["entry"].as_str(), f["said_by"].as_str()), (Some("model_finding"), Some(crate::words::SAID_BY_MODEL)), "{f}");
            assert!(f["line"].as_str().unwrap().contains("  The analyser, a model, judged this window suspicious: “"), "{f}");
        }
    }

    /// The analyser's own example reads; a field added later is passed over,
    /// and a finding of another version or verdict is none.
    #[test]
    fn the_analysers_example_reads_and_others_do_not() {
        let (f, to) = finding(EXAMPLE.trim_end().as_bytes()).expect("the analyser's example");
        assert_eq!((f.session.as_str(), f.kind, f.outer), ("950.1", AgentKind::InstallScript, Some(AgentKind::ClaudeCode)));
        assert_eq!((f.verdict.as_str(), f.gate.as_slice()), ("suspicious", &["hidden_places".to_owned()][..]));
        assert_eq!(f.uncovered, ["/Users/e2/.config/tool/token"]);
        assert_eq!(f.counts["hidden_places"], 11);
        assert_eq!(Some(to), crate::time::unix_ms("2026-11-18T21:33:59.000000Z"));
        let mut v: serde_json::Value = serde_json::from_str(EXAMPLE).unwrap();
        v["added_later"] = 1.into();
        assert!(finding(v.to_string().as_bytes()).is_some());
        for (key, value) in [("schema", serde_json::json!(2)), ("verdict", "ordinary".into()), ("from", "2026-11-18T21:34:00.000000Z".into())] {
            let mut bad = v.clone();
            bad[key] = value;
            assert!(finding(bad.to_string().as_bytes()).is_none(), "{key}");
        }
    }

    #[test]
    fn session_ids_are_short_and_printable() {
        assert!(is_session_id("812.3"));
        for bad in ["", "a b", "x\n", &"9".repeat(65)] {
            assert!(!is_session_id(bad), "{bad:?}");
        }
    }

    const ALERT_EXAMPLE: &str = include_str!("../../analyse/src/alert.example.json");

    /// An alert as the analyser writes one, of `session`, at `secs` into the
    /// test's minute.
    fn an_alert(session: &str, kind: AgentKind, secs: u64) -> serde_json::Value {
        let mut v: serde_json::Value = serde_json::from_str(ALERT_EXAMPLE).unwrap();
        v["session"] = session.into();
        v["kind"] = serde_json::to_value(kind).unwrap();
        v["ts"] = model::rfc3339_utc(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_794_259_000 + secs)).into();
        v
    }

    /// The analyser's own example alert reads, a field added later is passed
    /// over, and a line of another schema, rule, detector, state or session
    /// is none.
    #[test]
    fn the_analysers_alert_example_reads_and_others_do_not() {
        let (a, ms) = alert(ALERT_EXAMPLE.trim_end().as_bytes()).expect("the analyser's example");
        assert_eq!((a.session.as_str(), a.detector.as_str(), a.rule.as_str(), a.state.as_str()), ("950.1", "discovery_burst", "R-040", "told"));
        assert_eq!((a.techniques.len(), a.evidence.len(), Some(ms)), (6, 2, crate::time::unix_ms("2026-11-18T21:33:20.000000Z")));
        assert!(a.did.starts_with("Guard told you.") && a.did_not.contains("did not stop or block"), "{a:?}");
        let mut v: serde_json::Value = serde_json::from_str(ALERT_EXAMPLE).unwrap();
        v["added_later"] = 1.into();
        assert!(alert(v.to_string().as_bytes()).is_some());
        for (key, value) in [
            ("schema", serde_json::json!(1)),
            ("rule", "R-039".into()),
            ("detector", "model_verdict".into()),
            ("state", "off".into()),
            ("state", "paused".into()),
            ("session", "a b".into()),
            ("ts", "yesterday".into()),
        ] {
            let mut v: serde_json::Value = serde_json::from_str(ALERT_EXAMPLE).unwrap();
            v[key] = value;
            assert!(alert(v.to_string().as_bytes()).is_none(), "{key}");
        }
        assert!(alert(EXAMPLE.trim_end().as_bytes()).is_none(), "a model's finding is no alert");
        assert!(finding(ALERT_EXAMPLE.trim_end().as_bytes()).is_none(), "an alert is no finding");
    }

    const OUTSIDE_EXAMPLE: &str = include_str!("../../analyse/src/outside.example.json");
    const STARTUP_EXAMPLE: &str = include_str!("../../analyse/src/startup.example.json");

    /// The analyser's own example of what was found outside every session
    /// reads, with a field added later, and with none that a Linux log
    /// leaves out; another schema, kind, detector or state is none, nor is an
    /// alert of a session.
    #[test]
    fn the_analysers_outside_example_reads_and_others_do_not() {
        let (a, ms) = outside(OUTSIDE_EXAMPLE.trim_end().as_bytes()).expect("the analyser's example");
        assert_eq!((a.detector.as_str(), a.state.as_str(), a.uid, a.started_by.as_deref()), ("credential_sweep", "shadow", Some(501), Some("/bin/zsh")));
        assert_eq!(a.opened, ["SSH keys", "AWS keys", "npm tokens", "container and cloud logins"]);
        assert_eq!((a.programs.as_slice(), a.evidence.len(), Some(ms)), (&["/opt/homebrew/bin/python3".to_owned()][..], 4, crate::time::unix_ms(&a.ts)));
        let (a, _) = outside(STARTUP_EXAMPLE.trim_end().as_bytes()).expect("the analyser's example of a start-up entry");
        assert_eq!((a.detector.as_str(), a.opened.len(), a.evidence[0].what.as_str()), ("startup_entry", 0, "/Users/dev/Library/LaunchAgents/com.x.plist"));
        let example = || serde_json::from_str::<serde_json::Value>(OUTSIDE_EXAMPLE).unwrap();
        let mut v = example();
        v["added_later"] = 1.into();
        v.as_object_mut().unwrap().remove("uid");
        v.as_object_mut().unwrap().remove("started_by");
        assert!(outside(v.to_string().as_bytes()).is_some_and(|(a, _)| a.uid.is_none() && a.started_by.is_none()));
        for (key, value) in [
            ("schema", serde_json::json!(2)),
            ("schema", 5.into()),
            ("kind", "alert_dropped".into()),
            ("detector", "staging".into()),
            ("detector", "write_sweep".into()),
            ("state", "told".into()),
            ("ts", "yesterday".into()),
        ] {
            let mut v = example();
            v[key] = value;
            assert!(outside(v.to_string().as_bytes()).is_none(), "{key}");
        }
        assert!(outside(ALERT_EXAMPLE.trim_end().as_bytes()).is_none() && outside(EXAMPLE.trim_end().as_bytes()).is_none());
        assert!(alert(OUTSIDE_EXAMPLE.trim_end().as_bytes()).is_none() && finding(OUTSIDE_EXAMPLE.trim_end().as_bytes()).is_none());
    }

    /// What was found outside every session is root's alone, in the list and
    /// under a rule's label, and in no session's timeline: a caller inside a
    /// session is not shown it, root or not. The lines a reader does not take
    /// are counted once as read, and one of a later version as skipped.
    #[test]
    fn what_was_found_outside_every_session_is_listed_for_root_and_is_in_no_session() {
        let d = dir("outside");
        let path = d.join("findings.jsonl");
        let mut later: serde_json::Value = serde_json::from_str(OUTSIDE_EXAMPLE).unwrap();
        later["schema"] = 5.into();
        let mut outside: serde_json::Value = serde_json::from_str(OUTSIDE_EXAMPLE).unwrap();
        outside["ts"] = model::rfc3339_utc(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_794_259_018)).into();
        let lines = [an_alert("800.2", AgentKind::ClaudeCode, 20).to_string(), outside.to_string(), later.to_string(), a_finding("800.2", AgentKind::ClaudeCode, 15).to_string()];
        std::fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();
        let source = Source { decisions: write_log(&d), findings: path, open: &plain };
        let as_root = findings(20, &root(), &source);
        let in_session = findings(20, &Scope { session: Some("800.2".into()), ..root() }, &source);
        let t = session("800.2", None, MAX_ENTRIES, &root(), &Given::whole(&[]), &source);
        let as_developer = findings(20, &developer(), &source);
        let _ = std::fs::remove_dir_all(&d);
        let said = |l: &FindingList| l.findings.iter().map(|e| serde_json::to_value(e).unwrap()["entry"].as_str().unwrap().to_owned()).collect::<Vec<_>>();
        assert_eq!(said(&as_root), ["model_finding", "outside_alert", "alert"]);
        assert_eq!(as_root.findings_log.as_ref().map(|r| (r.records, r.bad_lines)), Some((3, 1)));
        assert!(!said(&in_session).contains(&"outside_alert".to_owned()));
        assert!(!kinds(&t).iter().any(|k| k.starts_with("outside")), "{:?}", kinds(&t));
        assert!(as_developer.findings.is_empty());
        let json = findings_json(&as_root, &root(), None);
        assert_eq!(json["findings"][1]["said_by"].as_str(), Some(crate::words::SAID_BY_RULES));
        assert!(json["findings"][1]["line"].as_str().unwrap().contains("outside every agent session"), "{json}");
    }

    /// A findings log with alerts and findings in it: each reader takes its
    /// own and counts the other's as read, never as skipped, and only the
    /// lines that are neither are counted as bad.
    #[test]
    fn each_reader_of_the_findings_log_takes_its_own_lines_and_counts_the_others_as_read() {
        let d = dir("both-logs");
        let path = d.join("findings.jsonl");
        let lines = [
            a_finding("800.2", AgentKind::ClaudeCode, 15).to_string(),
            an_alert("800.2", AgentKind::ClaudeCode, 20).to_string(),
            "garbage".to_owned(),
            an_alert("950.1", AgentKind::InstallScript, 30).to_string(),
            r#"{"schema":3,"kind":"alert_dropped","ts":"2026-12-19T10:00:00.000000Z","run":"r","detector":"credential_sweep","used":"hour","reason":"x","dropped":2}"#.to_owned(),
            OUTSIDE_EXAMPLE.trim_end().to_owned(),
        ];
        std::fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();
        let (mut found, mut alerts) = (0, 0);
        let f = read_findings(&path, &plain, &mut |_, _| found += 1);
        let a = read_alerts(&path, &plain, &mut |_, _| alerts += 1);
        let mut swept = 0;
        let o = read_outside(&path, &plain, &mut |_, _| swept += 1);
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!((found, alerts, swept), (1, 2, 1));
        assert_eq!((f.records, f.bad_lines), (5, 1), "{f:?}");
        assert_eq!((a.records, a.bad_lines), (5, 1), "{a:?}");
        assert_eq!((o.records, o.bad_lines), (5, 1), "{o:?}");
    }

    /// Alerts are root's alone beside the findings, in time order, each said
    /// to be a rule's and never a model's; and a session's own timeline
    /// holds its alerts and its scripts', for the account that may see them.
    #[test]
    fn alerts_are_roots_alone_in_the_list_and_in_a_sessions_timeline_under_a_rules_label() {
        let d = dir("alerts");
        let findings_path = d.join("findings.jsonl");
        let lines = [an_alert("800.2", AgentKind::ClaudeCode, 20).to_string(), a_finding("800.2", AgentKind::ClaudeCode, 15).to_string(), an_alert("950.1", AgentKind::InstallScript, 25).to_string(), an_alert("700.9", AgentKind::Codex, 35).to_string()];
        std::fs::write(&findings_path, format!("{}\n", lines.join("\n"))).unwrap();
        let source = Source { decisions: write_log(&d), findings: findings_path, open: &plain };
        let as_developer = findings(20, &developer(), &source);
        let as_root = findings(20, &root(), &source);
        assert!(as_developer.findings.is_empty());
        let said: Vec<(&str, &str)> = as_root
            .findings
            .iter()
            .map(|e| match e {
                Entry::ModelFinding { said_by, finding, .. } => (*said_by, finding.session.as_str()),
                Entry::Alert { said_by, alert, .. } => (*said_by, alert.session.as_str()),
                _ => ("neither", ""),
            })
            .collect();
        assert_eq!(said, [(crate::words::SAID_BY_MODEL, "800.2"), (crate::words::SAID_BY_RULES, "800.2"), (crate::words::SAID_BY_RULES, "950.1"), (crate::words::SAID_BY_RULES, "700.9")]);
        let json = findings_json(&as_root, &root(), None);
        let alerts: Vec<&serde_json::Value> = json["findings"].as_array().unwrap().iter().filter(|f| f["entry"] == "alert").collect();
        assert_eq!(alerts.len(), 3);
        for a in alerts {
            assert_eq!(a["said_by"].as_str(), Some(crate::words::SAID_BY_RULES), "{a}");
            assert!(a["line"].as_str().unwrap().contains("found this in"), "{a}");
        }
        let blocks = vec![agent_block(1, Outcome::Denied)];
        let t = session("800.2", None, MAX_ENTRIES, &root(), &Given::whole(&blocks), &source);
        let _ = std::fs::remove_dir_all(&d);
        assert!(kinds(&t).contains(&"alert 800.2".to_owned()), "{:?}", kinds(&t));
        assert!(!kinds(&t).contains(&"alert 700.9".to_owned()), "another account's session is none of this one's: {:?}", kinds(&t));
    }
}
