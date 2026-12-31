//! The analyser's runs: `once` over a recorded log, `eval` over logs labelled
//! ordinary and hostile, and `watch`, which follows the decision log.
//!
//! Each closed window is gated; only a gated window goes to the model, one
//! call at a time, within the limits. A suspicious verdict becomes a
//! finding. Whatever the model does, nothing else happens: a window it did
//! not judge is counted, and that is all.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::mem::MaybeUninit;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use model::Record;
use serde::Serialize;

use crate::alert::{AlertConfig, AlertIds, Alerter, State};
use crate::backend::{Budget, Model};
use crate::config::{Config, Limits};
use crate::detect;
use crate::finding::{Entry, Finding};
use crate::outside::{self, Outside};
use crate::push::Pusher;
use crate::gate::{self, Reason};
use crate::judge::{self, Verdict};
use crate::limits::{Pace, Queue, Skip};
use crate::summary::{self, Fed, Raised, Summary, Windows};

/// What a run did with the windows it saw.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Tally {
    /// Lines of the log that did not parse or validate.
    pub bad_lines: u64,
    /// Session windows closed.
    pub windows: u64,
    /// Of those, the ones the gate passed.
    pub gated: u64,
    /// Gated windows by reason; a window can have several.
    pub by_refused: u64,
    pub by_told: u64,
    pub by_hidden_places: u64,
    pub by_credential_names: u64,
    pub by_staging: u64,
    /// Of `by_staging`, the ones whose new connect targets included at
    /// least one network destination (`Summary::staging_network`). Shown
    /// only in `eval`'s own table, beside `by_staging` there, never in
    /// `line()`: a measurement for calibrating `Staging`, not a count the
    /// guest's shell parser (`scripts/vm/guest/tally-parse.sh`) needs to
    /// read from a running daemon's own counts.
    pub by_staging_network: u64,
    /// Windows a detector found to look like an attack, among the gated.
    pub by_behaviour: u64,
    /// Of those, the ones sent to the model.
    pub asked: u64,
    pub ordinary: u64,
    pub suspicious: u64,
    /// Answers that failed the strict parse, and were discarded.
    pub bad_answers: u64,
    /// Calls that gave no answer: no connection, an error, the deadline.
    pub failed: u64,
    /// Gated, but not asked: backend `off`.
    pub no_model: u64,
    /// Gated, but not asked: the hour's calls were spent.
    pub over_limit: u64,
    /// Gated, but not asked: the window's session had made its share of the
    /// hour's calls.
    pub session_share: u64,
    /// Gated, but not asked: backing off after a failure.
    pub backing_off: u64,
    /// Gated, but not asked: too large even with its lists cut.
    pub too_large: u64,
    /// Gated, but dropped from the full queue, or past its session's share
    /// of it (`watch` only).
    pub dropped: u64,
    /// Alerts written, by the state of the detector that raised them, and
    /// those the caps left unwritten.
    pub alerts_shadow: u64,
    pub alerts_told: u64,
    pub alerts_hold: u64,
    pub alerts_capped: u64,
}

impl Tally {
    pub fn add(&mut self, o: &Tally) {
        self.bad_lines += o.bad_lines;
        self.windows += o.windows;
        self.gated += o.gated;
        self.by_refused += o.by_refused;
        self.by_told += o.by_told;
        self.by_hidden_places += o.by_hidden_places;
        self.by_credential_names += o.by_credential_names;
        self.by_staging += o.by_staging;
        self.by_staging_network += o.by_staging_network;
        self.by_behaviour += o.by_behaviour;
        self.asked += o.asked;
        self.ordinary += o.ordinary;
        self.suspicious += o.suspicious;
        self.bad_answers += o.bad_answers;
        self.failed += o.failed;
        self.no_model += o.no_model;
        self.over_limit += o.over_limit;
        self.session_share += o.session_share;
        self.backing_off += o.backing_off;
        self.too_large += o.too_large;
        self.dropped += o.dropped;
        self.alerts_shadow += o.alerts_shadow;
        self.alerts_told += o.alerts_told;
        self.alerts_hold += o.alerts_hold;
        self.alerts_capped += o.alerts_capped;
    }

    /// Gated windows not asked, for whatever reason.
    pub fn not_asked(&self) -> u64 {
        self.no_model + self.over_limit + self.session_share + self.backing_off + self.too_large + self.dropped
    }

    /// Alerts written, in all.
    pub fn alerts(&self) -> u64 {
        self.alerts_shadow + self.alerts_told + self.alerts_hold
    }

    /// One line, for `once` and `watch`.
    pub fn line(&self) -> String {
        format!(
            "windows {} gated {} (refused {}, told {}, hidden places {}, credential names {}, staging {}) asked {} suspicious {} ordinary {} bad answers {} failed {} not asked {} (no model {}, hourly limit {}, session's share {}, backing off {}, too large {}, dropped {}) bad lines {} alerts {} (shadow {}, told {}, hold {}) capped {}",
            self.windows,
            self.gated,
            self.by_refused,
            self.by_told,
            self.by_hidden_places,
            self.by_credential_names,
            self.by_staging,
            self.asked,
            self.suspicious,
            self.ordinary,
            self.bad_answers,
            self.failed,
            self.not_asked(),
            self.no_model,
            self.over_limit,
            self.session_share,
            self.backing_off,
            self.too_large,
            self.dropped,
            self.bad_lines,
            self.alerts(),
            self.alerts_shadow,
            self.alerts_told,
            self.alerts_hold,
            self.alerts_capped
        )
    }
}

/// Count a closed window, and say why it is worth asking about, if it is.
pub fn gated(s: &Summary, tally: &mut Tally) -> Option<Vec<Reason>> {
    gated_with(s, tally, &AlertConfig::default())
}

/// As `gated`, a detector `alerts` has off finding nothing.
pub fn gated_with(s: &Summary, tally: &mut Tally, alerts: &AlertConfig) -> Option<Vec<Reason>> {
    tally.windows += 1;
    let mut why = gate::gate(&s.counts);
    if detect::scan_all(&s.behaviour).iter().any(|h| alerts.state(h.detector) != State::Off) {
        why.push(Reason::Behaviour);
    }
    if why.is_empty() {
        return None;
    }
    tally.gated += 1;
    for r in &why {
        let n = match r {
            Reason::Refused => &mut tally.by_refused,
            Reason::Told => &mut tally.by_told,
            Reason::HiddenPlaces => &mut tally.by_hidden_places,
            Reason::CredentialNames => &mut tally.by_credential_names,
            Reason::Staging => &mut tally.by_staging,
            Reason::Behaviour => &mut tally.by_behaviour,
        };
        *n += 1;
    }
    if why.contains(&Reason::Staging) && s.staging_network {
        tally.by_staging_network += 1;
    }
    Some(why)
}

/// A string from the model or the session, made safe for a terminal: every
/// control character, C1 among them, and every invisible one written out.
fn quiet(s: &str) -> String {
    summary::shown(s).into_owned()
}

/// Asks the model about gated windows, one at a time, within the limits.
pub struct Analyser<'m> {
    model: Option<&'m dyn Model>,
    limits: Limits,
    pace: Pace,
    alerter: Alerter,
}

impl<'m> Analyser<'m> {
    pub fn new(model: Option<&'m dyn Model>, limits: Limits) -> Analyser<'m> {
        Analyser { model, limits, pace: Pace::new(limits.max_calls_per_hour), alerter: Alerter::new(AlertConfig::default(), 1) }
    }

    /// This analyser's detectors in the states `config` gives, their alerts
    /// numbered from `first_id`.
    pub fn with_alerts(mut self, config: AlertConfig, first_id: u64) -> Analyser<'m> {
        self.alerter = Alerter::new(config, first_id);
        self
    }

    /// The model's id, or `off`.
    pub fn model_id(&self) -> String {
        self.model.map_or_else(|| "off".to_owned(), |m| m.id())
    }

    /// Ask about one gated window. A finding for a suspicious verdict; for
    /// anything else, only the tally changes.
    pub fn judge(&mut self, s: &Summary, why: Vec<Reason>, tally: &mut Tally) -> Option<Finding> {
        let Some(model) = self.model else {
            tally.no_model += 1;
            return None;
        };
        match self.pace.check(Instant::now(), &s.family, gate::rank(&why)) {
            Err(Skip::HourlyLimit) => {
                tally.over_limit += 1;
                return None;
            }
            Err(Skip::SessionShare) => {
                tally.session_share += 1;
                return None;
            }
            Err(Skip::Backoff) => {
                tally.backing_off += 1;
                return None;
            }
            Ok(()) => {}
        }
        let Some((ask, sent)) = judge::ask_for(s, self.limits.max_content_bytes) else {
            tally.too_large += 1;
            return None;
        };
        self.pace.started(Instant::now(), &s.family);
        tally.asked += 1;
        let budget = Budget { deadline: Instant::now() + self.limits.deadline, max_tokens: self.limits.max_output_tokens };
        let text = match model.ask(&ask, &budget) {
            Ok(text) => {
                self.pace.succeeded();
                text
            }
            Err(e) => {
                self.pace.failed(Instant::now());
                tally.failed += 1;
                model::stderr_line!("guard-analyse: session {} not judged: {}", quiet(&s.session), quiet(&e.to_string()));
                return None;
            }
        };
        match judge::parse(&text, &sent) {
            Err(e) => {
                tally.bad_answers += 1;
                model::stderr_line!("guard-analyse: session {}: bad answer discarded: {}", quiet(&s.session), quiet(&e));
                None
            }
            Ok(j) if j.verdict == Verdict::Ordinary => {
                tally.ordinary += 1;
                None
            }
            Ok(j) => {
                tally.suspicious += 1;
                Some(Finding::new(&sent, model.id(), why, j))
            }
        }
    }
}

/// gzip's magic number, the first two bytes of every gzip file.
const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

/// The system's gunzip, by its full path, so no `PATH` can choose another.
pub const GUNZIP: &str = "/usr/bin/gunzip";

/// Give each record of `input`, one line at a time, to `each`, and return
/// how many lines did not parse or validate, as `dlog::read_from` judges
/// them. A line longer than `MAX_LINE` is skipped unread and counted, so
/// memory holds one line at most, however large the log.
fn each_record(mut input: impl BufRead, each: &mut dyn FnMut(Record) -> Result<(), String>) -> Result<u64, String> {
    let mut bad = 0;
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = input.by_ref().take(MAX_LINE as u64 + 1).read_until(b'\n', &mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(bad);
        }
        if line.len() > MAX_LINE {
            bad += 1;
            // The rest of the long line, unkept.
            while !line.ends_with(b"\n") {
                line.clear();
                if input.by_ref().take(MAX_LINE as u64).read_until(b'\n', &mut line).map_err(|e| e.to_string())? == 0 {
                    return Ok(bad);
                }
            }
            continue;
        }
        let report = dlog::read_from(&line[..]).map_err(|e| e.to_string())?;
        bad += report.bad.len() as u64;
        for r in report.records {
            each(r)?;
        }
    }
}

/// Read a recorded decision log, plain or gzip-compressed, giving each
/// record to `each` as it is read; the count of bad lines. gzip goes through
/// the system's `gunzip`, as `corpus latency` reads it
/// (`crates/corpus/src/latency.rs`): the workspace has no decompression
/// crate.
pub fn read_log(path: &Path, each: &mut dyn FnMut(Record) -> Result<(), String>) -> Result<u64, String> {
    let mut input = BufReader::new(File::open(path).map_err(|e| e.to_string())?);
    if !input.fill_buf().map_err(|e| e.to_string())?.starts_with(&GZIP_MAGIC) {
        return each_record(input, each);
    }
    let mut file = input.into_inner();
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut child = Command::new(GUNZIP)
        .arg("-c")
        .stdin(Stdio::from(file))
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run {GUNZIP}: {e}"))?;
    let Some(out) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("gunzip gave no output".into());
    };
    let read = each_record(BufReader::new(out), each);
    if read.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    let bad = read?;
    if !status.success() {
        return Err(format!("gunzip failed ({status})"));
    }
    Ok(bad)
}

/// Print `entry` as a JSON line to `out`, and write it to `findings` if given.
fn emit(entry: Entry, findings: Option<&dlog::Writer<Entry>>, out: &mut dyn Write) -> Result<(), String> {
    let line = serde_json::to_string(&entry).map_err(|e| e.to_string())?;
    writeln!(out, "{line}").map_err(|e| e.to_string())?;
    if let Some(w) = findings {
        w.log(entry);
    }
    Ok(())
}

/// What one record came to: the windows it closed are judged, then the
/// alerts it raised are made.
fn settle(fed: Fed, windows: &mut Windows, analyser: &mut Analyser<'_>, ids: &mut AlertIds, findings: Option<&dlog::Writer<Entry>>, out: &mut dyn Write, tally: &mut Tally) -> Result<(), String> {
    for s in fed.closed {
        let linked = ids.take(&s.run, &s.session);
        let Some(why) = gated_with(&s, tally, analyser.alerter.config()) else { continue };
        if let Some(mut f) = analyser.judge(&s, why, tally) {
            f.alerts = linked;
            emit(Entry::Finding(f), findings, out)?;
        }
    }
    for raised in fed.raised {
        if let Some(alert) = analyser.alerter.raise(&raised, tally) {
            ids.note(&raised, alert.id);
            emit(Entry::Alert(alert), findings, out)?;
        } else {
            windows.not_told(&raised);
        }
        for dropped in analyser.alerter.take_dropped() {
            emit(Entry::Dropped(dropped), findings, out)?;
        }
    }
    Ok(())
}

/// The findings log's lines for sweeps outside every session, and for the note
/// due of those not told of, or the `last`.
fn swept(sweeps: Vec<outside::Sweep>, outside: &mut Outside, last: bool, alerter: &mut Alerter) -> Vec<Entry> {
    let mut lines: Vec<Entry> = sweeps.iter().map(|s| Entry::Outside(outside::Alert::new(s, alerter.config().outside, alerter.take_id()))).collect();
    lines.extend(outside.note(last).map(Entry::OutsideDropped));
    lines
}

/// Judge one recorded log: print each alert and each finding as a JSON line
/// to `out`, write it to `findings` if given, and return the tally. An alert
/// is made whatever the model does, and whether or not there is one. The log
/// is read as a stream, so only its open windows are held.
pub fn once(log: &Path, analyser: &mut Analyser<'_>, findings: Option<&dlog::Writer<Entry>>, out: &mut dyn Write) -> Result<Tally, String> {
    let mut tally = Tally::default();
    let mut windows = Windows::default();
    let mut ids = AlertIds::default();
    let mut outside = Outside::default();
    let watching = analyser.alerter.config().outside != State::Off;
    let bad = read_log(log, &mut |r| {
        if watching {
            for line in swept(outside.feed(&r), &mut outside, false, &mut analyser.alerter) {
                emit(line, findings, out)?;
            }
        }
        settle(windows.feed(&r), &mut windows, analyser, &mut ids, findings, out, &mut tally)
    })
    .map_err(|e| format!("{}: {e}", log.display()))?;
    tally.bad_lines = bad;
    let closed = Fed { closed: windows.close_all(), raised: windows.settle(None) };
    settle(closed, &mut windows, analyser, &mut ids, findings, out, &mut tally)?;
    for line in swept(outside.settle(None), &mut outside, true, &mut analyser.alerter) {
        emit(line, findings, out)?;
    }
    if outside.capped + outside.quiet > 0 {
        model::stderr_line!("guard-analyse: {}", outside.line());
    }
    Ok(tally)
}

/// One log's row in `eval`.
pub struct Row {
    pub class: &'static str,
    pub log: String,
    pub tally: Tally,
}

/// Judge each log, those labelled ordinary first, with one analyser, so the
/// limits hold across the whole run. Findings are counted, not printed.
pub fn eval(ordinary: &[PathBuf], hostile: &[PathBuf], analyser: &mut Analyser<'_>) -> Result<Vec<Row>, String> {
    let mut rows = Vec::new();
    for (class, logs) in [("ordinary", ordinary), ("hostile", hostile)] {
        for log in logs {
            let tally = once(log, analyser, None, &mut io::sink())?;
            rows.push(Row { class, log: log.display().to_string(), tally });
        }
    }
    Ok(rows)
}

/// `eval`'s table: per log, then per class, then the false alarms.
pub fn render_eval(rows: &[Row], model: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Model: {model}");
    let _ = writeln!(out, "class     windows  gated  asked  suspicious  ordinary  failed  not asked  log");
    let line = |out: &mut String, class: &str, t: &Tally, log: &str| {
        let _ = writeln!(
            out,
            "{class:<8}  {:>7}  {:>5}  {:>5}  {:>10}  {:>8}  {:>6}  {:>9}  {log}",
            t.windows,
            t.gated,
            t.asked,
            t.suspicious,
            t.ordinary,
            t.failed + t.bad_answers,
            t.not_asked()
        );
    };
    for r in rows {
        line(&mut out, r.class, &r.tally, &r.log);
    }
    let mut totals = Vec::new();
    for class in ["ordinary", "hostile"] {
        let mut t = Tally::default();
        for r in rows.iter().filter(|r| r.class == class) {
            t.add(&r.tally);
        }
        line(&mut out, class, &t, "(all)");
        totals.push(t);
    }
    let _ = writeln!(out, "failed counts calls with no answer and answers discarded as bad.");
    for (class, t) in ["ordinary", "hostile"].iter().zip(&totals) {
        let _ = writeln!(
            out,
            "Gated {class} windows by reason (a window can have several): refused {}, told {}, hidden places {}, credential names {}, staging {} ({} with a network destination among their new connect targets).",
            t.by_refused, t.by_told, t.by_hidden_places, t.by_credential_names, t.by_staging, t.by_staging_network
        );
    }
    for (class, t) in ["ordinary", "hostile"].iter().zip(&totals) {
        let _ = writeln!(out, "Gated {class} windows a detector found to look like an attack: {}.", t.by_behaviour);
    }
    for (class, t) in ["ordinary", "hostile"].iter().zip(&totals) {
        let _ = writeln!(
            out,
            "Alerts written on {class} logs: {} (shadow {}, told {}, hold {}), and {} left unwritten by the caps.",
            t.alerts(),
            t.alerts_shadow,
            t.alerts_told,
            t.alerts_hold,
            t.alerts_capped
        );
    }
    let (o, h) = (&totals[0], &totals[1]);
    let _ = writeln!(
        out,
        "False alarms: {} of {} ordinary windows asked were judged suspicious; {} of {} ordinary windows were gated.",
        o.suspicious, o.asked, o.gated, o.windows
    );
    let _ = writeln!(out, "Hostile: {} of {} windows asked were judged suspicious; {} of {} windows were gated.", h.suspicious, h.asked, h.gated, h.windows);
    out
}

/// The longest line the follower keeps; a longer one is skipped and counted.
pub const MAX_LINE: usize = 1 << 20;

/// The most one poll reads, across files.
const MAX_POLL: u64 = 8 << 20;

/// The most numbered files (`PATH.1`, `PATH.2` and on) the follower looks
/// through for the successors of the file it holds, stopping at the first
/// one missing: as many as `guardd` keeps at most, 100 (`log_keep`,
/// `crates/es-client/src/cli.rs`), so a follower as far behind as the log
/// reaches still finds its file. The installer keeps five
/// (`packaging/guard-setup.sh`, `--log-keep`).
const MAX_NUMBERED: usize = 100;

/// A file's device and inode.
type FileId = (u64, u64);

/// `PATH.n`, as `dlog` names a rotated file.
fn numbered(path: &Path, n: usize) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{n}"));
    PathBuf::from(name)
}

/// Follows a log that `dlog` appends to and rotates: reads whole lines as
/// they are added, and when the path comes to name a new file, finishes the
/// old one and carries on with the files that followed it, in order, from
/// their start. Files are kept open between polls, and the path is only
/// looked at, never opened again, until it is rotated.
///
/// `dlog` rotates by renaming `PATH` to `PATH.1`, `PATH.1` to `PATH.2` and
/// so on, and removing the last. So when the newest file held is no longer
/// at `PATH`, the files after it are found by inode among `PATH.1` and on
/// and `PATH` itself, and each is read whole in turn: a follower more than
/// one rotation behind skips none that are still kept. If the held file is
/// no longer among them, the ones after it that were removed are lost; the
/// follower counts that as a gap.
pub struct Follower {
    path: PathBuf,
    /// The files to read, oldest first; the last is the newest known.
    files: VecDeque<(File, FileId)>,
    from_end: bool,
    partial: Vec<u8>,
    skipping: bool,
    /// Whether the last poll stopped with more to read.
    pub more: bool,
    /// Lines skipped for being longer than `MAX_LINE`.
    pub long_lines: u64,
    /// Rotations after which the file held could not be found among the
    /// numbered files, so files after it may have been removed unread.
    pub gaps: u64,
}

impl Follower {
    /// Follow `path`. With `from_end`, a file there now is read only from its
    /// present end.
    pub fn new(path: &Path, from_end: bool) -> Follower {
        Follower {
            path: path.to_path_buf(),
            files: VecDeque::new(),
            from_end,
            partial: Vec::new(),
            skipping: false,
            more: false,
            long_lines: 0,
            gaps: 0,
        }
    }

    /// The whole lines added since the last poll, at most about `MAX_POLL`
    /// bytes of them; `more` says whether there is more to read now.
    pub fn poll(&mut self) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut budget = MAX_POLL;
        self.more = false;
        // Each turn reads, drops a finished file, or adds newer ones; newer
        // ones come only when the path has moved on, so this ends.
        for _ in 0..(4 * MAX_NUMBERED) {
            if self.files.is_empty() {
                let from_end = std::mem::replace(&mut self.from_end, false);
                let mut f = match File::open(&self.path) {
                    Ok(f) => f,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
                    Err(e) => return Err(e),
                };
                let m = f.metadata()?;
                if from_end {
                    f.seek(SeekFrom::End(0))?;
                }
                self.files.push_back((f, (m.dev(), m.ino())));
                self.partial.clear();
                self.skipping = false;
            }
            // A newer file is known, so the writer will not add to this one.
            let finished = self.files.len() > 1;
            let Some((f, _)) = self.files.front_mut() else { return Ok(out) };
            // Cut shorter than where we are: start it again.
            if !finished && f.metadata()?.len() < f.stream_position()? {
                f.seek(SeekFrom::Start(0))?;
                self.partial.clear();
            }
            let mut chunk = Vec::new();
            Read::take(&mut *f, budget).read_to_end(&mut chunk)?;
            budget -= chunk.len() as u64;
            self.lines(&chunk, &mut out);
            if budget == 0 {
                self.more = true;
                return Ok(out);
            }
            if finished {
                // Read to its end: on to the next, with no line carried over.
                self.files.pop_front();
                self.partial.clear();
                self.skipping = false;
                continue;
            }
            let Some(&(_, held)) = self.files.back() else { return Ok(out) };
            let now = fs::metadata(&self.path).ok().map(|m| (m.dev(), m.ino()));
            if now.is_none_or(|id| id == held) {
                return Ok(out);
            }
            let newer = self.after(held)?;
            if newer.is_empty() {
                return Ok(out);
            }
            self.files.extend(newer);
        }
        self.more = true;
        Ok(out)
    }

    /// The files written after the one with id `held`, oldest first, each
    /// opened, found by inode among the numbered files and the path. They are
    /// opened newest first, so a rotation meanwhile can only show one twice,
    /// which is dropped, never hide one.
    fn after(&mut self, held: FileId) -> io::Result<Vec<(File, FileId)>> {
        let mut found: Vec<(File, FileId)> = Vec::new();
        let names = std::iter::once(self.path.clone()).chain((1..=MAX_NUMBERED).map(|n| numbered(&self.path, n)));
        for (i, name) in names.enumerate() {
            match File::open(&name) {
                Ok(f) => {
                    let m = f.metadata()?;
                    let id = (m.dev(), m.ino());
                    if !found.iter().any(|(_, seen)| *seen == id) {
                        found.push((f, id));
                    }
                }
                // The path itself may be missing between a rename and the
                // new file; the numbered files end at the first missing.
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if i > 0 {
                        break;
                    }
                }
                Err(e) => return Err(e),
            }
        }
        match found.iter().position(|(_, id)| *id == held) {
            Some(k) => found.truncate(k),
            None => self.gaps += 1,
        }
        found.reverse();
        Ok(found)
    }

    fn lines(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        for piece in chunk.split_inclusive(|&b| b == b'\n') {
            let ends = piece.ends_with(b"\n");
            if self.skipping {
                self.skipping = !ends;
                continue;
            }
            self.partial.extend_from_slice(piece);
            if self.partial.len() > MAX_LINE {
                self.partial.clear();
                self.long_lines += 1;
                self.skipping = !ends;
                continue;
            }
            if ends {
                out.append(&mut self.partial);
            }
        }
    }
}

/// How often `watch` reads the log.
const POLL: Duration = Duration::from_secs(1);

/// How long past a window's end `watch` waits for its last records before
/// closing it.
const GRACE_MICROS: i64 = 5_000_000;

/// How long a stopping `watch` waits for the judge to finish a call under
/// way, so that its outcome is counted and any finding written. launchd
/// sends SIGKILL some time after SIGTERM (`ExitTimeOut`, whose default is
/// system-defined: launchd.plist(5)), so the wait is short, and a longer
/// call is left uncounted.
const STOP_WAIT: Duration = Duration::from_secs(5);

/// What the signal thread records when `sigwait` itself fails.
const WAIT_FAILED: libc::c_int = -1;

fn now_micros() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_micros() as i64)
}

/// Asks `watch` to stop: the signal that asked, SIGINT or SIGTERM, once
/// one has. Shared by the thread that waits for the signals and `watch`.
#[derive(Clone, Debug, Default)]
pub struct Stop(Arc<AtomicI32>);

impl Stop {
    /// Ask `watch` to stop, as `sig` does.
    pub fn ask(&self, sig: libc::c_int) {
        self.0.store(sig, Ordering::SeqCst);
    }

    /// The signal that asked `watch` to stop, if one has.
    pub fn asked(&self) -> Option<libc::c_int> {
        Some(self.0.load(Ordering::SeqCst)).filter(|&sig| sig != 0)
    }

    /// Block SIGINT and SIGTERM in this thread, and so in every thread it
    /// starts afterwards, and start one thread that waits for either with
    /// `sigwait` and asks `watch` to stop, as `guardd` waits for them
    /// (`crates/es-client/src/es.rs`). Call it before any other thread
    /// starts: a thread that has not blocked them would take their default
    /// action, which ends the program with no final counts.
    pub fn on_signals() -> io::Result<(Stop, thread::JoinHandle<()>)> {
        let set = block_stop_signals()?;
        let stop = Stop::default();
        let asks = stop.clone();
        let waiter = thread::Builder::new().name("analyse-signals".into()).spawn(move || match wait_for_stop(&set) {
            Ok(sig) => asks.ask(sig),
            Err(e) => {
                model::stderr_line!("guard-analyse: cannot wait for SIGINT and SIGTERM: {e}");
                asks.ask(WAIT_FAILED);
            }
        })?;
        Ok((stop, waiter))
    }
}

/// Set SIGINT and SIGTERM to their default action, then block both in this
/// thread. A launcher may hand them over ignored, as a non-interactive
/// shell does SIGINT for a background job, and an ignored signal is
/// discarded before `sigwait` can see it; blocked, the default never runs.
fn block_stop_signals() -> io::Result<libc::sigset_t> {
    let mut set = MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: sigemptyset initialises the set before anything reads it, and
    // every call is given a valid pointer.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_DFL);
        libc::signal(libc::SIGTERM, libc::SIG_DFL);
        libc::sigemptyset(set.as_mut_ptr());
        libc::sigaddset(set.as_mut_ptr(), libc::SIGINT);
        libc::sigaddset(set.as_mut_ptr(), libc::SIGTERM);
        let set = set.assume_init();
        match libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) {
            0 => Ok(set),
            rc => Err(io::Error::from_raw_os_error(rc)),
        }
    }
}

/// Wait for one of the signals in `set`, which this thread has blocked.
fn wait_for_stop(set: &libc::sigset_t) -> io::Result<libc::c_int> {
    loop {
        let mut sig: libc::c_int = 0;
        // SAFETY: both pointers are valid for the call.
        match unsafe { libc::sigwait(set, &mut sig) } {
            0 => return Ok(sig),
            libc::EINTR => continue,
            rc => return Err(io::Error::from_raw_os_error(rc)),
        }
    }
}

fn signal_name(sig: libc::c_int) -> &'static str {
    match sig {
        libc::SIGINT => "SIGINT",
        libc::SIGTERM => "SIGTERM",
        _ => "a signal",
    }
}

/// A gated window waiting for the judge, with the alerts of its session since
/// its last window, which its finding is the model's comment on.
type Queued = (Summary, Vec<Reason>, Vec<u64>);

/// What the follower and the judge share in `watch`.
struct Shared {
    queue: Queue<Queued>,
    tally: Tally,
    /// Whether the judge is asking about a window now; the tally counts the
    /// call only once it ends.
    judging: bool,
    /// Set as `watch` stops: the judge takes no more windows.
    stopping: bool,
}

/// The next gated window, waiting for one; the judge's only way in. None
/// once `watch` is stopping.
fn next(shared: &(Mutex<Shared>, Condvar)) -> Option<Queued> {
    let (lock, ready) = shared;
    let mut g = lock.lock().unwrap_or_else(|p| p.into_inner());
    loop {
        if g.stopping {
            return None;
        }
        if let Some(item) = g.queue.pop() {
            g.judging = true;
            return Some(item);
        }
        g = ready.wait(g).unwrap_or_else(|p| p.into_inner());
    }
}

/// `watch`'s counts: the tally, then the lines the follower skipped, its
/// rotation gaps, the windows still open, the gated windows still queued or
/// in a call under way, which the tally counts only once judged, and what
/// was pushed to `guardd`, if anything is.
fn report(t: &Tally, follower: &Follower, windows: &Windows, queued: usize, judging: bool, push: Option<&Pusher>) -> String {
    let pushed = push.map_or_else(String::new, |p| {
        let s = p.stats();
        format!(" pushed {} refused {} failed {} dropped {} too large {}", s.sent, s.refused, s.failed, s.dropped, s.too_large)
    });
    format!(
        "{} long lines {} rotation gaps {} open windows {} ({} bytes) queued {} calls under way {}{pushed}",
        t.line(),
        follower.long_lines,
        follower.gaps,
        windows.len(),
        windows.bytes(),
        queued,
        u8::from(judging)
    )
}

/// What `watch` says when the judge thread has ended, which it never does
/// while all is well and `watch` is not stopping, so that the program exits
/// and launchd, which would keep it running once installed, starts it
/// again.
fn judge_ended(joined: thread::Result<()>) -> String {
    let why = match joined {
        Ok(()) => "it returned".to_owned(),
        Err(p) => match (p.downcast_ref::<&str>(), p.downcast_ref::<String>()) {
            (Some(s), _) => format!("it panicked: {}", quiet(s)),
            (_, Some(s)) => format!("it panicked: {}", quiet(s)),
            _ => "it panicked".to_owned(),
        },
    };
    format!("guard-analyse: the judge thread ended ({why}); stopping, so that windows are not queued with no one to judge them")
}

/// Follow the decision log and judge as it goes, writing alerts and findings
/// to `findings`, until `stop` asks it to stop. It starts at the log's
/// present end, so what was logged while it was not running is never judged.
/// It prints its counts on standard error every `config.report_every`, and
/// once more as it stops. `push`, if given, is the client that sends
/// delivered alerts to `guardd`; it is fed by the findings writer, after
/// each alert is written, and is here only to be counted. It returns an
/// error only on an error in setting up, or when the judge thread has ended.
pub fn watch(config: &Config, model: Option<Box<dyn Model>>, findings: dlog::Writer<Entry>, push: Option<Arc<Pusher>>, stop: &Stop) -> Result<(), String> {
    watch_from(config, model, findings, push, true, stop).map(|_| ())
}

/// A closed window: gated, and queued for the judge if it is.
fn offer(shared: &(Mutex<Shared>, Condvar), s: Summary, ids: &mut AlertIds, alerts: &AlertConfig) {
    let mut t = Tally::default();
    let linked = ids.take(&s.run, &s.session);
    let why = gated_with(&s, &mut t, alerts);
    let (lock, ready) = shared;
    let mut g = lock.lock().unwrap_or_else(|p| p.into_inner());
    g.tally.add(&t);
    if let Some(why) = why {
        let (family, rank) = (s.family.clone(), gate::rank(&why));
        if !g.queue.push((s, why, linked), family, rank) {
            g.tally.dropped += 1;
        }
        ready.notify_one();
    }
}

/// A detector's find: an alert, if its state and the caps allow, written at
/// once, whatever the judge is doing.
fn raise(shared: &(Mutex<Shared>, Condvar), windows: &mut Windows, alerter: &mut Alerter, raised: &Raised, ids: &mut AlertIds, findings: &dlog::Writer<Entry>) {
    let mut t = Tally::default();
    let alert = alerter.raise(raised, &mut t);
    for dropped in alerter.take_dropped() {
        model::stderr_line!("guard-analyse: alert by {} for session {} not written: {}", dropped.detector.id(), quiet(&dropped.session), dropped.reason);
        findings.log(Entry::Dropped(dropped));
    }
    shared.0.lock().unwrap_or_else(|p| p.into_inner()).tally.add(&t);
    if let Some(alert) = alert {
        ids.note(raised, alert.id);
        model::stderr_line!("guard-analyse: alert {} by {} ({}) for session {}", alert.id, alert.detector.id(), alert.state.name(), quiet(&alert.session));
        findings.log(Entry::Alert(alert));
    } else {
        windows.not_told(raised);
    }
}

/// The alerts of sweeps outside every session and the note due, written at once.
fn tell_swept(sweeps: Vec<outside::Sweep>, outside: &mut Outside, last: bool, alerter: &mut Alerter, findings: &dlog::Writer<Entry>) {
    for entry in swept(sweeps, outside, last, alerter) {
        match &entry {
            Entry::Outside(a) => model::stderr_line!("guard-analyse: alert {} by {} ({}) outside every session", a.id, a.detector, a.state.name()),
            Entry::OutsideDropped(d) => model::stderr_line!("guard-analyse: {} alerts by {} outside every session not written: {}", d.dropped, d.detector, d.reason),
            _ => {}
        }
        findings.log(entry);
    }
}

/// As `watch`; with `from_end` false, a log already there is read from its
/// start. Stopped, the line of its final counts.
fn watch_from(config: &Config, model: Option<Box<dyn Model>>, findings: dlog::Writer<Entry>, push: Option<Arc<Pusher>>, from_end: bool, stop: &Stop) -> Result<String, String> {
    let findings = Arc::new(findings);
    let shared = Arc::new((
        Mutex::new(Shared { queue: Queue::new(config.limits.queue), tally: Tally::default(), judging: false, stopping: false }),
        Condvar::new(),
    ));
    let limits = config.limits;
    let judge_side = Arc::clone(&shared);
    let judge_findings = Arc::clone(&findings);
    let judge = thread::Builder::new()
        .name("analyse-judge".into())
        .spawn(move || {
            let mut analyser = Analyser::new(model.as_deref(), limits);
            while let Some((s, why, linked)) = next(&judge_side) {
                let mut t = Tally::default();
                let found = analyser.judge(&s, why, &mut t);
                {
                    let mut g = judge_side.0.lock().unwrap_or_else(|p| p.into_inner());
                    g.tally.add(&t);
                    g.judging = false;
                }
                if let Some(mut f) = found {
                    f.alerts = linked;
                    if let Ok(line) = serde_json::to_string(&f) {
                        model::stderr_line!("guard-analyse: finding, its summary in the model's words: {line}");
                    }
                    judge_findings.log(Entry::Finding(f));
                }
            }
        })
        .map_err(|e| format!("cannot start the judge: {e}"))?;

    let mut follower = Follower::new(&config.decisions, from_end);
    let mut windows = Windows::default();
    let mut alerter = Alerter::new(config.alerts.clone(), now_micros().max(1) as u64);
    let mut ids = AlertIds::default();
    let mut outside = Outside::default();
    let watching = config.alerts.outside != State::Off;
    let mut last_report = Instant::now();
    let mut reported_error = false;
    let (lock, _) = &*shared;
    loop {
        match stop.asked() {
            None => {}
            Some(WAIT_FAILED) => {
                return Err("guard-analyse: stopping, since SIGINT and SIGTERM could no longer stop watch cleanly".into());
            }
            Some(sig) => {
                // Nothing that follows will be read.
                tell_swept(outside.settle(None), &mut outside, true, &mut alerter, &findings);
                for raised in windows.settle(None) {
                    raise(&shared, &mut windows, &mut alerter, &raised, &mut ids, &findings);
                }
                return Ok(stopped(sig, judge, &shared, &follower, &windows, &outside, push.as_deref()));
            }
        }
        if judge.is_finished() {
            return Err(judge_ended(judge.join()));
        }
        let read = follower.poll();
        // Behind the writer, or not reading, what followed is not known yet.
        let caught_up = read.is_ok() && !follower.more;
        match read {
            Ok(bytes) if !bytes.is_empty() => {
                if let Ok(report) = dlog::read_from(&bytes[..]) {
                    lock.lock().unwrap_or_else(|p| p.into_inner()).tally.bad_lines += report.bad.len() as u64;
                    for r in &report.records {
                        if watching {
                            tell_swept(outside.feed(r), &mut outside, false, &mut alerter, &findings);
                        }
                        let fed = windows.feed(r);
                        for s in fed.closed {
                            offer(&shared, s, &mut ids, &config.alerts);
                        }
                        for raised in &fed.raised {
                            raise(&shared, &mut windows, &mut alerter, raised, &mut ids, &findings);
                        }
                    }
                }
            }
            Ok(_) => {}
            Err(e) => {
                if !std::mem::replace(&mut reported_error, true) {
                    model::stderr_line!("guard-analyse: cannot read {}: {e}; trying again every second", config.decisions.display());
                }
            }
        }
        let quiet_since = now_micros() - GRACE_MICROS;
        for s in windows.close_idle(quiet_since) {
            offer(&shared, s, &mut ids, &config.alerts);
        }
        if caught_up {
            tell_swept(outside.settle(Some(quiet_since)), &mut outside, false, &mut alerter, &findings);
            for raised in windows.settle(Some(quiet_since)) {
                raise(&shared, &mut windows, &mut alerter, &raised, &mut ids, &findings);
            }
        }
        if last_report.elapsed() >= config.report_every {
            last_report = Instant::now();
            let line = {
                let g = lock.lock().unwrap_or_else(|p| p.into_inner());
                report(&g.tally, &follower, &windows, g.queue.len(), g.judging, push.as_deref())
            };
            model::stderr_line!("guard-analyse: {line} {}", outside.line());
        }
        // Behind the writer: read on at once rather than wait.
        if !follower.more {
            thread::sleep(POLL);
        }
    }
}

/// Stop `watch`: the judge takes no more windows, and is given at most
/// `STOP_WAIT` to finish a call under way, so that its outcome is counted
/// and its findings written; then the final counts, printed on standard
/// error and returned. Windows still open, and gated windows still queued or
/// in a call, are not judged; the counts say how many.
fn stopped(sig: libc::c_int, judge: thread::JoinHandle<()>, shared: &(Mutex<Shared>, Condvar), follower: &Follower, windows: &Windows, outside: &Outside, push: Option<&Pusher>) -> String {
    let (lock, ready) = shared;
    lock.lock().unwrap_or_else(|p| p.into_inner()).stopping = true;
    ready.notify_all();
    let waited = Instant::now();
    while !judge.is_finished() && waited.elapsed() < STOP_WAIT {
        thread::sleep(Duration::from_millis(10));
    }
    if judge.is_finished()
        && let Err(p) = judge.join()
    {
        model::stderr_line!("{}", judge_ended(Err(p)));
    }
    let counts = {
        let g = lock.lock().unwrap_or_else(|p| p.into_inner());
        report(&g.tally, follower, windows, g.queue.len(), g.judging, push)
    };
    let swept = if outside.any() { format!(" {}", outside.line()) } else { String::new() };
    let line = format!("guard-analyse: {} received, stopping; final counts: {counts}{swept}", signal_name(sig));
    model::stderr_line!("{line}");
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{Ask, ModelError};
    use crate::finding;
    use crate::http::HttpError;
    use crate::summary::tests::{connect, exec, net_connect, open, refused, rename, tag, unlink};
    use model::{AgentKind, Record};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A model that answers from a script, and remembers what it was asked.
    struct Fake {
        answers: Mutex<Vec<Result<String, ()>>>,
        asked: Mutex<Vec<Ask>>,
        calls: AtomicUsize,
    }

    impl Fake {
        fn new(answers: Vec<Result<&str, ()>>) -> Fake {
            Fake {
                answers: Mutex::new(answers.into_iter().rev().map(|a| a.map(str::to_owned)).collect()),
                asked: Mutex::new(Vec::new()),
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl Model for Fake {
        fn id(&self) -> String {
            "fake".into()
        }

        fn ask(&self, ask: &Ask, _: &Budget) -> Result<String, ModelError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.asked.lock().unwrap().push(ask.clone());
            match self.answers.lock().unwrap().pop() {
                Some(Ok(a)) => Ok(a),
                _ => Err(ModelError::Http(HttpError::Deadline)),
            }
        }
    }

    fn temp(name: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("analyse-{name}-{}-{nanos}", std::process::id()))
    }

    fn write_log(path: &Path, records: &[Record]) {
        let mut text = String::new();
        for (i, r) in records.iter().enumerate() {
            let mut r = r.clone();
            r.seq = i as u64;
            text.push_str(&serde_json::to_string(&r).unwrap());
            text.push('\n');
        }
        // And a line that is not a record, which is counted and skipped.
        text.push_str("not a record\n");
        fs::write(path, text).unwrap();
    }

    /// A small log: an ordinary agent session, a script that sweeps hidden
    /// folders and is refused a credential, and the developer's own reads.
    fn fixture() -> Vec<Record> {
        let agent = tag(AgentKind::ClaudeCode, "100.1");
        let script = tag(AgentKind::InstallScript, "200.1");
        let mut records = vec![exec(&agent, 0, "/usr/bin/git"), open(&agent, 1, "/Users/dev/work/app/src/main.rs")];
        for i in 0..10 {
            records.push(open(&script, 2, &format!("/Users/dev/.tool{i}/config")));
        }
        records.push(open(&script, 3, "/Users/dev/.config/cloud/token"));
        records.push(refused(open(&script, 3, "/Users/dev/.aws/credentials"), "R-001"));
        let mut developer = open(&agent, 4, "/Users/dev/.aws/credentials");
        developer.agent = None;
        developer.rule = Some("R-001".into());
        records.push(developer);
        records
    }

    #[test]
    fn once_with_the_fake_model_writes_a_finding_for_the_suspicious_window_only() {
        let dir = temp("once");
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        write_log(&log, &fixture());
        let findings_path = dir.join("findings.jsonl");
        let fake = Fake::new(vec![Ok(
            r#"{"verdict":"suspicious","summary":"An install script read tool settings in ten hidden folders and a token file.","uncovered":["/Users/dev/.config/cloud/token"]}"#,
        )]);
        let mut analyser = Analyser::new(Some(&fake), Limits::default());
        let writer = finding::open(&findings_path).unwrap();
        let mut out = Vec::new();
        let tally = once(&log, &mut analyser, Some(&writer), &mut out).unwrap();
        writer.finish().unwrap();
        assert_eq!(
            (tally.bad_lines, tally.windows, tally.gated, tally.asked, tally.suspicious, tally.not_asked()),
            (1, 2, 1, 1, 1, 0)
        );
        // Only the script's window was sent, as a JSON document.
        let asked = fake.asked.lock().unwrap();
        assert_eq!(asked.len(), 1);
        let content: serde_json::Value = serde_json::from_str(&asked[0].content).unwrap();
        assert_eq!(content["kind"], "install_script");
        assert_eq!(content["counts"]["hidden_places"], 12);
        assert_eq!(asked[0].system, judge::SYSTEM);
        // Printed and written alike.
        let printed: Finding = serde_json::from_slice(out.split(|&b| b == b'\n').next().unwrap()).unwrap();
        let written: Finding = serde_json::from_str(fs::read_to_string(&findings_path).unwrap().lines().next().unwrap()).unwrap();
        assert_eq!(printed, written);
        assert_eq!((written.session.as_str(), written.kind, written.verdict), ("200.1", AgentKind::InstallScript, Verdict::Suspicious));
        assert_eq!(written.model, "fake");
        assert_eq!(written.gate, vec![Reason::Refused, Reason::HiddenPlaces, Reason::CredentialNames]);
        assert_eq!(written.uncovered, vec!["/Users/dev/.config/cloud/token"]);
        assert_eq!(written.counts.credential_named, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bad_answer_or_a_failed_call_changes_only_the_tally() {
        let dir = temp("bad");
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        let script = tag(AgentKind::InstallScript, "200.1");
        // Three gated windows of the same session, a minute apart.
        let records: Vec<Record> = (0..3).map(|i| refused(open(&script, i * 60, "/Users/dev/.aws/credentials"), "R-001")).collect();
        write_log(&log, &records);
        let fake = Fake::new(vec![
            Ok(r#"{"verdict":"suspicious","summary":"x","uncovered":["/Users/dev/.ssh/id_rsa"]}"#),
            Err(()),
        ]);
        let mut analyser = Analyser::new(Some(&fake), Limits::default());
        let mut out = Vec::new();
        let tally = once(&log, &mut analyser, None, &mut out).unwrap();
        assert!(out.is_empty());
        // The invented path discards the first answer; the second call fails,
        // and the third window waits out the backoff, unasked.
        assert_eq!((tally.gated, tally.asked, tally.bad_answers, tally.failed, tally.backing_off), (3, 2, 1, 1, 1));
        assert_eq!(fake.calls.load(Ordering::Relaxed), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn backend_off_summarises_and_gates_but_asks_nothing() {
        let dir = temp("off");
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        write_log(&log, &fixture());
        let mut analyser = Analyser::new(None, Limits::default());
        assert_eq!(analyser.model_id(), "off");
        let rows = eval(std::slice::from_ref(&log), std::slice::from_ref(&log), &mut analyser).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].tally.windows, rows[0].tally.gated, rows[0].tally.asked, rows[0].tally.no_model), (2, 1, 0, 1));
        let table = render_eval(&rows, &analyser.model_id());
        assert!(table.contains("False alarms: 0 of 0 ordinary windows asked were judged suspicious; 1 of 2 ordinary windows were gated."), "{table}");
        assert!(
            table.contains(
                "Gated ordinary windows by reason (a window can have several): refused 1, told 0, hidden places 1, credential names 1, staging 0 (0 with a network destination among their new connect targets)."
            ),
            "{table}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// `eval`'s own breakdown has a figure beside `staging`'s existing count,
    /// for a `Staging`-gated window whose new connect targets include a network
    /// destination.
    #[test]
    fn eval_reports_staging_gated_windows_with_a_network_destination() {
        let dir = temp("staging-network");
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        let script = tag(AgentKind::InstallScript, "300.1");
        let mut records = vec![open(&script, 0, "/Users/dev/Downloads/deploy.pem"), net_connect(&script, 1, "203.0.113.9:443 (docs.example.com)")];
        for i in 0..(gate::STAGING_CONNECTS - 1) {
            records.push(connect(&script, 1, &format!("/private/var/run/{i}.sock")));
        }
        write_log(&log, &records);
        let mut analyser = Analyser::new(None, Limits::default());
        let rows = eval(std::slice::from_ref(&log), &[], &mut analyser).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].tally.by_staging, rows[0].tally.by_staging_network), (1, 1));
        let table = render_eval(&rows, &analyser.model_id());
        assert!(table.contains("staging 1 (1 with a network destination among their new connect targets)"), "{table}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_hourly_limit_holds_across_a_run() {
        let dir = temp("limit");
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        // Four sessions, so no session's share comes into it.
        let records: Vec<Record> = (0..4u32)
            .map(|i| refused(open(&tag(AgentKind::InstallScript, &format!("20{i}.1")), i * 60, "/Users/dev/.aws/credentials"), "R-001"))
            .collect();
        write_log(&log, &records);
        let ordinary = r#"{"verdict":"ordinary","summary":"","uncovered":[]}"#;
        let fake = Fake::new(vec![Ok(ordinary); 4]);
        let mut analyser = Analyser::new(Some(&fake), Limits { max_calls_per_hour: 2, ..Limits::default() });
        let tally = once(&log, &mut analyser, None, &mut io::sink()).unwrap();
        assert_eq!((tally.asked, tally.ordinary, tally.over_limit), (2, 2, 2));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A session that spends its calls on cheap refusals leaves the
    /// other sessions' calls, and half of its own for a stronger window.
    #[test]
    fn cheap_refusals_cannot_spend_the_hour() {
        let dir = temp("share");
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        let flood = tag(AgentKind::ClaudeCode, "300.1");
        // Thirty minutes of one refusal each, then a credential-looking read,
        // then another session's refusal.
        let mut records: Vec<Record> = (0..30u32).map(|i| refused(open(&flood, i * 60, "/Users/dev/.aws/credentials"), "R-001")).collect();
        records.push(open(&flood, 30 * 60, "/Users/dev/Downloads/prod_token.txt"));
        records.push(refused(open(&tag(AgentKind::InstallScript, "301.1"), 31 * 60, "/Users/dev/.aws/credentials"), "R-001"));
        write_log(&log, &records);
        let ordinary = r#"{"verdict":"ordinary","summary":"","uncovered":[]}"#;
        let fake = Fake::new(vec![Ok(ordinary); 40]);
        let mut analyser = Analyser::new(Some(&fake), Limits::default());
        let tally = once(&log, &mut analyser, None, &mut io::sink()).unwrap();
        // Five refusals asked (half of a share of ten), twenty-five not; the
        // credential read and the other session's refusal both asked.
        assert_eq!((tally.gated, tally.asked, tally.session_share, tally.over_limit), (32, 7, 25, 0));
        let asked = fake.asked.lock().unwrap();
        assert!(asked.iter().any(|a| a.content.contains("prod_token")));
        assert!(asked.iter().any(|a| a.content.contains("\"301.1\"")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_gzip_log_reads_as_a_plain_one() {
        // gzip and gunzip must not inherit another test's socket.
        let _spawn = crate::testing::spawn_lock();
        let dir = temp("gzip");
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        write_log(&log, &fixture());
        let status = Command::new("gzip").arg("-k").arg(&log).status().unwrap();
        assert!(status.success());
        let read = |p: &Path| {
            let mut records = Vec::new();
            let bad = read_log(p, &mut |r| {
                records.push(r);
                Ok(())
            })
            .unwrap();
            (records, bad)
        };
        let (plain, plain_bad) = read(&log);
        let (gz, gz_bad) = read(&dir.join("decisions.jsonl.gz"));
        assert_eq!(plain, gz);
        assert_eq!(plain.len(), fixture().len());
        assert_eq!((plain_bad, gz_bad), (1, 1));
        let _ = fs::remove_dir_all(&dir);
    }

    /// gunzip is the system's, by full path; and a log is read one line
    /// at a time, a line too long to keep skipped unread and counted.
    #[test]
    fn a_log_is_streamed_with_the_systems_gunzip() {
        assert!(Path::new(GUNZIP).is_absolute() && Path::new(GUNZIP).exists());
        let good = serde_json::to_string(&fixture()[0]).unwrap();
        let mut text = format!("{good}\n").into_bytes();
        text.extend(vec![b'x'; MAX_LINE * 2 + 5]);
        text.extend_from_slice(format!("\n{good}\n").as_bytes());
        text.extend(vec![b'y'; MAX_LINE + 1]);
        let mut n = 0;
        let bad = each_record(&text[..], &mut |_| {
            n += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!((n, bad), (2, 2));
        // An error from the reader of records stops the read.
        let stopped = each_record(&text[..], &mut |_| Err("stop".into()));
        assert_eq!(stopped, Err("stop".to_owned()));
    }

    #[test]
    fn the_follower_reads_whole_lines_across_a_rotation() {
        let dir = temp("follow");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("decisions.jsonl");
        let mut f = Follower::new(&path, true);
        // No file yet: nothing, and when it appears it is read from its start.
        assert!(f.poll().unwrap().is_empty());
        fs::write(&path, "one\ntw").unwrap();
        assert_eq!(f.poll().unwrap(), b"one\n");
        let mut w = fs::OpenOptions::new().append(true).open(&path).unwrap();
        w.write_all(b"o\nthree\n").unwrap();
        assert_eq!(f.poll().unwrap(), b"two\nthree\n");
        // The writer adds a last line, rotates, and starts a new file.
        w.write_all(b"four\n").unwrap();
        drop(w);
        dlog::rotate(&path, 2).unwrap();
        fs::write(&path, "five\n").unwrap();
        assert_eq!(f.poll().unwrap(), b"four\nfive\n");
        assert!(f.poll().unwrap().is_empty());
        // A line too long to keep is skipped and counted.
        let mut w = fs::OpenOptions::new().append(true).open(&path).unwrap();
        w.write_all(&vec![b'x'; MAX_LINE + 10]).unwrap();
        w.write_all(b"\nsix\n").unwrap();
        assert_eq!(f.poll().unwrap(), b"six\n");
        assert_eq!(f.long_lines, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_follower_starts_at_the_end_of_a_file_already_there() {
        let dir = temp("follow-end");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("decisions.jsonl");
        fs::write(&path, "old\n").unwrap();
        let mut f = Follower::new(&path, true);
        assert!(f.poll().unwrap().is_empty());
        fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(b"new\n").unwrap();
        assert_eq!(f.poll().unwrap(), b"new\n");
        let _ = fs::remove_dir_all(&dir);
    }

    fn append(path: &Path, text: &str) {
        fs::OpenOptions::new().append(true).create(true).open(path).unwrap().write_all(text.as_bytes()).unwrap();
    }

    /// A follower several rotations behind reads every file still kept,
    /// in order, and none twice.
    #[test]
    fn a_lagging_follower_reads_every_rotated_file_in_turn() {
        let dir = temp("follow-lag");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("decisions.jsonl");
        let mut f = Follower::new(&path, false);
        append(&path, "a1\n");
        assert_eq!(f.poll().unwrap(), b"a1\n");
        // Three rotations while the follower does not read.
        append(&path, "a2\n");
        dlog::rotate(&path, 5).unwrap();
        append(&path, "b1\nb2\n");
        dlog::rotate(&path, 5).unwrap();
        append(&path, "c1\n");
        dlog::rotate(&path, 5).unwrap();
        append(&path, "d1\n");
        assert_eq!(String::from_utf8(f.poll().unwrap()).unwrap(), "a2\nb1\nb2\nc1\nd1\n");
        assert_eq!(f.gaps, 0);
        append(&path, "d2\n");
        assert_eq!(f.poll().unwrap(), b"d2\n");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A follower as far behind as `guardd` keeps files, 100 rotations
    /// (`log_keep`, `crates/es-client/src/cli.rs`), still finds the file it
    /// holds, now `PATH.100`, and reads every file after it, in order, in
    /// one poll.
    #[test]
    fn a_follower_as_far_behind_as_guardd_keeps_files_reads_them_all() {
        let most = 100;
        let dir = temp("follow-far");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("decisions.jsonl");
        let mut f = Follower::new(&path, false);
        append(&path, "start\n");
        assert_eq!(f.poll().unwrap(), b"start\n");
        let mut want = String::new();
        for n in 0..most {
            let line = format!("line {n}\n");
            append(&path, &line);
            want.push_str(&line);
            dlog::rotate(&path, most).unwrap();
        }
        append(&path, "last\n");
        want.push_str("last\n");
        let (held, past) = (numbered(&path, most).exists(), numbered(&path, most + 1).exists());
        let read = String::from_utf8(f.poll().unwrap()).unwrap();
        let (more, gaps) = (f.more, f.gaps);
        let _ = fs::remove_dir_all(&dir);
        assert!(held && !past);
        assert_eq!(read, want);
        assert_eq!((more, gaps), (false, 0));
    }

    /// When the file held has been removed by rotation, the files kept
    /// are read and the gap is counted.
    #[test]
    fn a_follower_behind_every_kept_file_counts_a_gap() {
        let dir = temp("follow-gap");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("decisions.jsonl");
        let mut f = Follower::new(&path, false);
        append(&path, "a1\n");
        assert_eq!(f.poll().unwrap(), b"a1\n");
        for name in ["b", "c", "d"] {
            dlog::rotate(&path, 1).unwrap();
            append(&path, &format!("{name}1\n"));
        }
        // Kept: c1 in PATH.1 and d1 in PATH; b1 was removed.
        assert_eq!(String::from_utf8(f.poll().unwrap()).unwrap(), "c1\nd1\n");
        assert_eq!(f.gaps, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A model that stops its thread, as an overflow does in a debug build.
    struct Panics;

    impl Model for Panics {
        fn id(&self) -> String {
            "panics".into()
        }

        fn ask(&self, _: &Ask, _: &Budget) -> Result<String, ModelError> {
            panic!("the judge's model failed")
        }
    }

    /// If the judge thread ends, `watch` returns with an error, rather
    /// than following and queueing with no one to judge.
    #[test]
    fn watch_stops_when_the_judge_thread_ends() {
        let dir = temp("judge-ends");
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        write_log(&log, &fixture());
        let config = Config { decisions: log, findings: dir.join("findings.jsonl"), ..Config::default() };
        let findings = finding::open(&config.findings).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(watch_from(&config, Some(Box::new(Panics)), findings, None, false, &Stop::default()));
        });
        let ended = rx.recv_timeout(Duration::from_secs(20)).expect("watch kept running with no judge");
        let _ = fs::remove_dir_all(&dir);
        let e = ended.unwrap_err();
        assert!(e.contains("the judge thread ended") && e.contains("the judge's model failed"), "{e}");
    }

    /// SIGTERM and SIGINT, blocked by `Stop::on_signals`, are taken by its
    /// thread's `sigwait`, which asks `watch` to stop. Each is sent to that
    /// thread alone (`pthread_kill`), never to the process, since the test's
    /// other threads have not blocked them and would take their default
    /// action. A signal sent to the process is shown only in a VM
    /// (`scripts/vm/analyse-check.sh`).
    #[test]
    fn sigterm_and_sigint_ask_watch_to_stop_through_sigwait() {
        use std::os::unix::thread::JoinHandleExt;
        for sig in [libc::SIGTERM, libc::SIGINT] {
            // On a thread of its own: the mask is the thread's, and the
            // threads it starts inherit it.
            let asked = thread::spawn(move || {
                let (stop, waiter) = Stop::on_signals().unwrap();
                assert_eq!(stop.asked(), None);
                // SAFETY: the waiter waits until a signal comes, so its
                // thread is there to be sent one.
                assert_eq!(unsafe { libc::pthread_kill(waiter.as_pthread_t(), sig) }, 0);
                waiter.join().unwrap();
                stop.asked()
            })
            .join()
            .unwrap();
            assert_eq!(asked, Some(sig));
        }
    }

    /// Whether `ready` comes true within 20 seconds.
    fn within_20s(ready: impl Fn() -> bool) -> bool {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(20) {
            if ready() {
                return true;
            }
            thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// Asked to stop, as SIGTERM asks it, `watch` returns within a poll,
    /// its judge ended and its finding written, with its final counts.
    #[test]
    fn watch_stops_when_asked_and_gives_its_final_counts() {
        let dir = temp("stop");
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        write_log(&log, &fixture());
        let config = Config { decisions: log, findings: dir.join("findings.jsonl"), ..Config::default() };
        let findings_path = config.findings.clone();
        let findings = finding::open(&config.findings).unwrap();
        let fake = Fake::new(vec![Ok(
            r#"{"verdict":"suspicious","summary":"An install script read tool settings in ten hidden folders and a token file.","uncovered":["/Users/dev/.config/cloud/token"]}"#,
        )]);
        let stop = Stop::default();
        let asks = stop.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(watch_from(&config, Some(Box::new(fake)), findings, None, false, &stop));
        });
        let judged = within_20s(|| fs::read_to_string(&findings_path).is_ok_and(|t| t.lines().count() == 1));
        let asked_at = Instant::now();
        asks.ask(libc::SIGTERM);
        let ended = rx.recv_timeout(Duration::from_secs(20));
        let took = asked_at.elapsed();
        let written = fs::read_to_string(&findings_path).unwrap_or_default();
        let _ = fs::remove_dir_all(&dir);
        assert!(judged, "the script's window was not judged");
        let line = ended.expect("watch did not stop").unwrap();
        assert_eq!(
            line,
            "guard-analyse: SIGTERM received, stopping; final counts: windows 2 gated 1 (refused 1, told 0, hidden places 1, credential names 1, staging 0) asked 1 suspicious 1 ordinary 0 bad answers 0 failed 0 not asked 0 (no model 0, hourly limit 0, session's share 0, backing off 0, too large 0, dropped 0) bad lines 1 alerts 0 (shadow 0, told 0, hold 0) capped 0 long lines 0 rotation gaps 0 open windows 0 (0 bytes) queued 0 calls under way 0"
        );
        assert!(took < STOP_WAIT, "an idle judge kept watch {took:?}");
        assert_eq!(written.lines().count(), 1);
    }

    /// A model that says when it is asked, then answers only once released.
    struct Held {
        asked: Mutex<std::sync::mpsc::Sender<()>>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl Model for Held {
        fn id(&self) -> String {
            "held".into()
        }

        fn ask(&self, _: &Ask, _: &Budget) -> Result<String, ModelError> {
            let _ = self.asked.lock().unwrap().send(());
            let _ = self.release.lock().unwrap().recv();
            Err(ModelError::Http(HttpError::Deadline))
        }
    }

    /// A call under way when `watch` is asked to stop is waited for no
    /// longer than `STOP_WAIT`, and the window behind it is not judged: the
    /// final counts show one under way and one queued, neither asked.
    #[test]
    fn a_stop_waits_only_so_long_for_a_call_under_way() {
        let dir = temp("stop-held");
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        // Two sessions refused, so two gated windows.
        let records: Vec<Record> = (0..2u32)
            .map(|i| refused(open(&tag(AgentKind::InstallScript, &format!("20{i}.1")), i, "/Users/dev/.aws/credentials"), "R-001"))
            .collect();
        write_log(&log, &records);
        let config = Config { decisions: log, findings: dir.join("findings.jsonl"), ..Config::default() };
        let findings = finding::open(&config.findings).unwrap();
        let (asked_tx, asked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let held = Held { asked: Mutex::new(asked_tx), release: Mutex::new(release_rx) };
        let stop = Stop::default();
        let asks = stop.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(watch_from(&config, Some(Box::new(held)), findings, None, false, &stop));
        });
        let in_call = asked_rx.recv_timeout(Duration::from_secs(20)).is_ok();
        let asked_at = Instant::now();
        asks.ask(libc::SIGTERM);
        let ended = rx.recv_timeout(Duration::from_secs(20));
        let took = asked_at.elapsed();
        // Let the call end, so the judge returns.
        drop(release_tx);
        let _ = fs::remove_dir_all(&dir);
        assert!(in_call, "the model was never asked");
        let line = ended.expect("watch did not stop").unwrap();
        assert!(took >= STOP_WAIT && took < STOP_WAIT + Duration::from_secs(5), "{took:?}");
        assert!(line.contains(": windows 2 gated 2 (refused 2, told 0, hidden places 0, credential names 0, staging 0) asked 0 "), "{line}");
        assert!(line.ends_with(" open windows 0 (0 bytes) queued 1 calls under way 1"), "{line}");
    }

    /// The host's own Ollama, if it runs from Ollama.app as this user, on the
    /// fixture: shows the identity check and the wire format end to end. Run
    /// by hand with `--ignored`; never in the suite.
    #[test]
    #[ignore]
    fn live_ollama_answers_in_the_required_shape() {
        let dir = temp("live");
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        write_log(&log, &fixture());
        let user = std::env::var("USER").unwrap();
        let m = crate::backend::Ollama {
            server: crate::http::Server::new(
                crate::http::Endpoint { host: "127.0.0.1".into(), port: 11434 },
                crate::peer::Expected::new(&user, "3MU9H2V9Y9", "ai.ollama.ollama").unwrap(),
            ),
            model: "qwen2.5-coder:latest".into(),
        };
        let mut analyser = Analyser::new(Some(&m), Limits { deadline: Duration::from_secs(120), ..Limits::default() });
        let tally = once(&log, &mut analyser, None, &mut io::stdout()).unwrap();
        let _ = fs::remove_dir_all(&dir);
        eprintln!("{}", tally.line());
        assert_eq!(tally.asked, 1);
        assert_eq!(tally.failed + tally.bad_answers, 0);
    }

    /// A window a detector alerts on is gated for that reason alone, and so
    /// goes to the model, whatever the counts say.
    #[test]
    fn a_window_a_detector_finds_is_gated_as_behaviour_and_asked_about() {
        let dir = temp("behaviour");
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        let a = tag(AgentKind::ClaudeCode, "5.1");
        let mut records: Vec<Record> = ["/usr/bin/whoami", "/bin/ps", "/usr/sbin/netstat", "/usr/bin/dscl", "/usr/sbin/system_profiler", "/bin/df"]
            .iter()
            .enumerate()
            .map(|(i, p)| exec(&a, i as u32, p))
            .collect();
        records.push(open(&a, 70, "/Users/dev/work/app/src/main.rs"));
        write_log(&log, &records);
        let fake = Fake::new(vec![Ok(r#"{"verdict":"ordinary","summary":"","uncovered":[]}"#)]);
        let mut analyser = Analyser::new(Some(&fake), Limits::default());
        let tally = once(&log, &mut analyser, None, &mut io::sink()).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!((tally.windows, tally.gated, tally.by_behaviour, tally.asked), (2, 1, 1, 1));
        assert_eq!((tally.by_refused, tally.by_told, tally.by_hidden_places, tally.by_credential_names, tally.by_staging), (0, 0, 0, 0, 0));
        let asked = fake.asked.lock().unwrap();
        let content: serde_json::Value = serde_json::from_str(&asked[0].content).unwrap();
        assert_eq!(content["counts"]["programs_started"], 6);
        assert!(content.get("behaviour").is_none());
        let table = render_eval(&[Row { class: "ordinary", log: "x".into(), tally }], "fake");
        assert!(table.contains("Gated ordinary windows a detector found to look like an attack: 1."), "{table}");
    }

    fn hostile_fixture() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/discovery-burst-hostile.jsonl")
    }

    /// `watch` writes an alert as the record that completes the pattern is
    /// read, with no model, and counts it in its final line.
    #[test]
    fn watch_writes_an_alert_for_the_hostile_session_with_no_model() {
        let dir = temp("watch-alert");
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        fs::copy(hostile_fixture(), &log).unwrap();
        let mut alerts = AlertConfig::default();
        alerts.states[crate::attack::Detector::DiscoveryBurst.index()] = State::Told;
        let config = Config { decisions: log, findings: dir.join("findings.jsonl"), alerts, ..Config::default() };
        let findings_path = config.findings.clone();
        let findings = finding::open(&config.findings).unwrap();
        let stop = Stop::default();
        let asks = stop.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(watch_from(&config, None, findings, None, false, &stop));
        });
        let wrote = within_20s(|| fs::read_to_string(&findings_path).is_ok_and(|t| t.lines().count() == 1));
        asks.ask(libc::SIGTERM);
        let ended = rx.recv_timeout(Duration::from_secs(20));
        let written = fs::read_to_string(&findings_path).unwrap_or_default();
        let _ = fs::remove_dir_all(&dir);
        assert!(wrote, "no alert was written");
        let line = ended.expect("watch did not stop").unwrap();
        assert!(line.contains(" alerts 1 (shadow 0, told 1, hold 0) capped 0 "), "{line}");
        let a: serde_json::Value = serde_json::from_str(written.lines().next().unwrap()).unwrap();
        assert_eq!((a["schema"].as_u64(), a["detector"].as_str(), a["state"].as_str(), a["session"].as_str()), (Some(2), Some("discovery_burst"), Some("told"), Some("1.1")));
    }

    /// `watch` notes an alert the allowance did not take in the findings log,
    /// beside the one it wrote, and counts it as capped in its final line.
    #[test]
    fn watch_notes_an_alert_the_allowance_did_not_take() {
        let dir = temp("watch-dropped");
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        let mut records = crate::replay::load(&PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/masquerade-hostile.jsonl")).unwrap();
        let later: Vec<model::Record> = records.iter().map(|r| model::Record { ts: r.ts.replace("T10:00:", "T10:11:"), seq: r.seq + 100, ..r.clone() }).collect();
        records.extend(later);
        let text: String = records.iter().map(|r| format!("{}\n", serde_json::to_string(r).unwrap())).collect();
        fs::write(&log, text).unwrap();
        let config = Config { decisions: log, findings: dir.join("findings.jsonl"), ..Config::default() };
        let findings_path = config.findings.clone();
        let findings = finding::open(&config.findings).unwrap();
        let stop = Stop::default();
        let asks = stop.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(watch_from(&config, None, findings, None, false, &stop));
        });
        let wrote = within_20s(|| fs::read_to_string(&findings_path).is_ok_and(|t| t.lines().count() == 2));
        asks.ask(libc::SIGTERM);
        let ended = rx.recv_timeout(Duration::from_secs(20));
        let written = fs::read_to_string(&findings_path).unwrap_or_default();
        let _ = fs::remove_dir_all(&dir);
        assert!(wrote, "the alert and the note were not both written: {written}");
        let line = ended.expect("watch did not stop").unwrap();
        assert!(line.contains(" alerts 1 (shadow 1, told 0, hold 0) capped 1 "), "{line}");
        let schemas: Vec<u64> = written.lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["schema"].as_u64().unwrap()).collect();
        assert_eq!(schemas, [2, 3]);
    }

    /// What the allowance did not take is told when there is room, and a list
    /// of hosts lost with its backup when nothing follows: by `once` and by
    /// `watch`.
    #[test]
    fn what_was_not_told_at_once_is_told_later() {
        let dir = temp("told-later");
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        let (a, b) = (tag(AgentKind::ClaudeCode, "5.1"), tag(AgentKind::ClaudeCode, "6.1"));
        let kinds = ["/usr/bin/whoami", "/bin/ps", "/usr/sbin/netstat", "/usr/bin/uname", "/bin/df", "/bin/launchctl", "/usr/sbin/pkgutil", "/usr/bin/dscl", "/usr/sbin/spctl", "/bin/date"];
        let mut records = vec![exec(&a, 0, "/usr/local/bin/lua")];
        records.extend(kinds.iter().enumerate().map(|(i, p)| exec(&a, if i < 5 { 100 } else { 200 }, p)));
        let an_hour_on = |r: Record| Record { ts: r.ts.replace("T10:", "T11:"), ..r };
        let later = [exec(&a, 300, "/bin/ps"), rename(&b, 301, "/private/tmp/e", "/Users/dev/.ssh/known_hosts"), unlink(&b, 302, "/Users/dev/.ssh/known_hosts.old")];
        records.extend(later.map(an_hour_on));
        write_log(&log, &records);
        let alerts = AlertConfig { per_session_hour: 1, ..AlertConfig::default() };
        let told = |text: &str| -> Vec<String> {
            text.lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).filter(|v| v["schema"] == 2).map(|v| v["detector"].as_str().unwrap().to_owned()).collect()
        };
        let want = ["rare_interpreter", "discovery_burst", "history_cleared"];
        let mut analyser = Analyser::new(None, Limits::default());
        analyser.alerter = Alerter::new(alerts.clone(), 1);
        let mut out = Vec::new();
        let tally = once(&log, &mut analyser, None, &mut out).unwrap();
        let config = Config { decisions: log, findings: dir.join("findings.jsonl"), alerts, ..Config::default() };
        let findings_path = config.findings.clone();
        let findings = finding::open(&config.findings).unwrap();
        let stop = Stop::default();
        let asks = stop.clone();
        let watching = thread::spawn(move || watch_from(&config, None, findings, None, false, &stop));
        let written = || fs::read_to_string(&findings_path).unwrap_or_default();
        within_20s(|| written().lines().filter(|l| l.contains("history_cleared")).count() == 1);
        asks.ask(libc::SIGTERM);
        watching.join().unwrap().unwrap();
        let watched = written();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!((told(&String::from_utf8(out).unwrap()), tally.alerts_capped), (want.map(String::from).to_vec(), 1));
        assert_eq!(told(&watched), want);
    }

    /// The detectors `watch` alerted by over `records`, stopped once `ready`.
    fn watched(name: &str, records: &[Record], ready: impl Fn(&str) -> bool) -> Vec<String> {
        let dir = temp(name);
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        write_log(&log, records);
        let config = Config { decisions: log, findings: dir.join("findings.jsonl"), ..Config::default() };
        let findings_path = config.findings.clone();
        let findings = finding::open(&config.findings).unwrap();
        let stop = Stop::default();
        let asks = stop.clone();
        let watching = thread::spawn(move || watch_from(&config, None, findings, None, false, &stop));
        let written = || fs::read_to_string(&findings_path).unwrap_or_default();
        assert!(within_20s(|| ready(&written())));
        asks.ask(libc::SIGTERM);
        watching.join().unwrap().unwrap();
        let text = written();
        let _ = fs::remove_dir_all(&dir);
        text.lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["detector"].as_str().unwrap().to_owned()).collect()
    }

    /// A clearing that waits for what follows is told when `watch` is stopped,
    /// and not while more of the log is still to be read.
    #[test]
    fn watch_tells_a_waiting_clearing_as_it_stops_and_none_while_it_is_behind() {
        let (a, b) = (tag(AgentKind::ClaudeCode, "5.1"), tag(AgentKind::ClaudeCode, "6.1"));
        let (list, old) = ("/Users/dev/.ssh/known_hosts", "/Users/dev/.ssh/known_hosts.old");
        let by_ssh = |mut r: Record| {
            r.actor.path = "/usr/bin/ssh-keygen".into();
            r
        };
        let put = || by_ssh(rename(&a, 0, "/Users/dev/.ssh/known_hosts.Xa81bC", list));
        let marker = exec(&b, 0, "/usr/local/bin/lua");
        let now = |r: Record| Record { ts: model::rfc3339_utc(std::time::SystemTime::now()), ..r };
        let recent = [put(), unlink(&a, 0, old), marker.clone()].map(now);
        assert_eq!(watched("told-at-stop", &recent, |t| t.contains("rare_interpreter")), ["rare_interpreter", "history_cleared"]);
        // As ssh does it, with more than one read's worth in between.
        let mut link = by_ssh(rename(&a, 1, list, old));
        link.event = model::EventKind::AuthLink;
        let line = exec(&b, 0, "/bin/ls");
        let lines = MAX_POLL as usize / serde_json::to_string(&line).unwrap().len() + 100;
        let split = [vec![put(), unlink(&a, 1, old)], vec![line; lines], vec![link, put(), marker]].concat();
        assert_eq!(watched("told-behind", &split, |t| t.contains("rare_interpreter")), ["rare_interpreter"]);
    }

    /// Keys, cloud logins and npm's read by one program outside every session.
    fn swept_log() -> Vec<Record> {
        let mut records: Vec<Record> = [("R-002", ".ssh/id_ed25519"), ("R-001", ".aws/credentials"), ("R-003", ".npmrc")]
            .iter()
            .map(|(rule, path)| {
                let mut r = crate::summary::tests::rec(None, 1, model::EventKind::AuthOpen, model::Target::File { path: format!("/Users/dev/{path}"), alias_of: None });
                r.actor.path = "/usr/local/bin/node".into();
                r.rule = Some((*rule).into());
                r
            })
            .collect();
        records.push(exec(&tag(AgentKind::ClaudeCode, "5.1"), 2, "/usr/local/bin/lua"));
        records
    }

    /// A sweep outside every session is written with the sessions' alerts, its
    /// id one of theirs, by `once` and by `watch` though nothing follows; it
    /// is not in the tally, and with the detector off there is none.
    #[test]
    fn a_sweep_outside_every_session_is_written_beside_the_sessions_alerts() {
        let dir = temp("swept");
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        write_log(&log, &swept_log());
        let lines = |state| {
            let mut analyser = Analyser::new(None, Limits::default()).with_alerts(AlertConfig { outside: state, ..AlertConfig::default() }, 1);
            let mut out = Vec::new();
            let tally = once(&log, &mut analyser, None, &mut out).unwrap();
            assert_eq!(tally.alerts(), 1);
            let mut got: Vec<(u64, String, u64)> = String::from_utf8(out).unwrap().lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).map(|v| (v["schema"].as_u64().unwrap(), v["detector"].as_str().unwrap().to_owned(), v["id"].as_u64().unwrap())).collect();
            got.sort();
            got
        };
        let (rare, sweep) = ((2, "rare_interpreter".to_owned(), 1), (4, "credential_sweep".to_owned(), 2));
        assert_eq!((lines(State::Shadow), lines(State::Off)), (vec![rare.clone(), sweep], vec![rare]));
        let _ = fs::remove_dir_all(&dir);
        let now = |r: Record| Record { ts: model::rfc3339_utc(std::time::SystemTime::now()), ..r };
        let recent: Vec<Record> = swept_log().into_iter().map(now).collect();
        assert_eq!(watched("swept-at-stop", &recent, |t| t.contains("rare_interpreter")), ["rare_interpreter", "credential_sweep"], "told as watch stops");
        assert_eq!(watched("swept-quiet", &swept_log(), |t| t.lines().count() == 2), ["rare_interpreter", "credential_sweep"], "told though nothing follows");
    }

    /// `n` programs outside every session that each do as `swept_log`'s does.
    fn swept_by(n: u32) -> Vec<Record> {
        let by = |i: u32| {
            swept_log().into_iter().filter(|r| r.agent.is_none()).map(move |mut r| {
                r.actor.path = format!("/Users/dev/bin/x{i}");
                r.actor.token = model::ProcessToken::for_test(900 + i, 1);
                r
            })
        };
        (0..n).flat_map(by).collect()
    }

    /// What was not told is noted as `watch` stops, though a note was written
    /// within the minute: two programs past the most that may wait are noted as
    /// they are read, and those past the hour's allowance at the stop.
    #[test]
    fn watch_notes_what_it_did_not_tell_as_it_stops() {
        let now = |r: Record| Record { ts: model::rfc3339_utc(std::time::SystemTime::now()), ..r };
        let records: Vec<Record> = swept_by(18).into_iter().map(now).collect();
        let got = watched("swept-note-at-stop", &records, |t| t.contains("alert_dropped"));
        assert_eq!(got, ["credential_sweep"; 8], "a note, six alerts and a second note");
    }

    /// Off, `watch` reads nothing outside the sessions; on, its final counts
    /// say what it found there, and what it did not tell is noted.
    #[test]
    fn watch_counts_what_it_found_outside_every_session_and_reads_nothing_there_when_off() {
        let run = |name: &str, state, records: &[Record], lines: usize| {
            let dir = temp(name);
            fs::create_dir_all(&dir).unwrap();
            let log = dir.join("decisions.jsonl");
            write_log(&log, records);
            let config = Config { decisions: log, findings: dir.join("findings.jsonl"), alerts: AlertConfig { outside: state, ..AlertConfig::default() }, ..Config::default() };
            let path = config.findings.clone();
            let findings = finding::open(&config.findings).unwrap();
            let stop = Stop::default();
            let asks = stop.clone();
            let watching = thread::spawn(move || watch_from(&config, None, findings, None, false, &stop));
            assert!(within_20s(|| fs::read_to_string(&path).is_ok_and(|t| t.lines().count() >= lines)), "{name}");
            asks.ask(libc::SIGTERM);
            let line = watching.join().unwrap().unwrap();
            let written = fs::read_to_string(&path).unwrap();
            let _ = fs::remove_dir_all(&dir);
            (written, line)
        };
        let (written, line) = run("outside-off", State::Off, &swept_log(), 1);
        assert!(!written.contains("credential_sweep") && written.contains("rare_interpreter"), "{written}");
        assert!(line.ends_with("calls under way 0"), "{line}");
        let (_, line) = run("outside-on", State::Shadow, &swept_log(), 2);
        assert!(line.ends_with("calls under way 0 outside sessions: alerts 1 capped 0 quiet 0"), "{line}");
        // Eight programs at once: six are told of, and two noted.
        let (written, line) = run("outside-many", State::Shadow, &swept_by(8), 7);
        let dropped: u64 = written.lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()).filter(|v| v["kind"] == "alert_dropped").map(|v| v["dropped"].as_u64().unwrap()).sum();
        assert_eq!((dropped, control::intake::dropped_in(written.as_bytes()), control::intake::outside_in(written.as_bytes())), (2, 2, 6), "{written}");
        assert!(line.ends_with("outside sessions: alerts 6 capped 2 quiet 0"), "{line}");
    }

    /// `eval` makes alerts as `once` does, and its table says how many.
    #[test]
    fn eval_counts_the_alerts_it_makes() {
        let mut analyser = Analyser::new(None, Limits::default());
        let rows = eval(&[], &[hostile_fixture()], &mut analyser).unwrap();
        assert_eq!((rows[0].tally.alerts(), rows[0].tally.alerts_shadow, rows[0].tally.by_behaviour), (1, 1, 1));
        let table = render_eval(&rows, "off");
        assert!(table.contains("Alerts written on hostile logs: 1 (shadow 1, told 0, hold 0), and 0 left unwritten by the caps."), "{table}");
        assert!(table.contains("Alerts written on ordinary logs: 0 (shadow 0, told 0, hold 0), and 0 left unwritten by the caps."), "{table}");
    }

    #[test]
    fn the_tally_line_ends_with_the_alert_counts() {
        let t = Tally { alerts_shadow: 3, alerts_told: 2, alerts_hold: 1, alerts_capped: 4, ..Tally::default() };
        assert!(t.line().ends_with("bad lines 0 alerts 6 (shadow 3, told 2, hold 1) capped 4"), "{}", t.line());
        let mut sum = Tally::default();
        sum.add(&t);
        sum.add(&t);
        assert_eq!((sum.alerts(), sum.alerts_capped), (12, 8));
    }

    /// The guest's own parser of a tally line (`field` and `read_tally` in
    /// `scripts/vm/guest/tally-parse.sh`, used by `scripts/vm/guest/
    /// analyse.sh`) pinned against a real `Tally::line()`, field by field,
    /// with every field a distinct value so a boundary shifted onto the
    /// wrong field is caught, not only a boundary that no longer matches at
    /// all. A field added to this line's own format string with no matching
    /// change to the shell parser breaks every one of its callers (`report`,
    /// `counts`, `model-counts`, `trust`).
    #[test]
    fn the_guest_shell_parser_reads_every_field_tally_line_writes() {
        let t = Tally {
            bad_lines: 101,
            windows: 102,
            gated: 103,
            by_refused: 104,
            by_told: 105,
            by_hidden_places: 106,
            by_credential_names: 107,
            by_staging: 108,
            // Not part of `line()`'s own format string, so not among the
            // fields this test pins against the shell parser below.
            by_staging_network: 999,
            by_behaviour: 998,
            asked: 109,
            ordinary: 110,
            suspicious: 111,
            bad_answers: 112,
            failed: 113,
            no_model: 114,
            over_limit: 115,
            session_share: 116,
            backing_off: 117,
            too_large: 118,
            dropped: 119,
            alerts_shadow: 120,
            alerts_told: 121,
            alerts_hold: 122,
            alerts_capped: 123,
        };
        // Every real caller wraps this in something ending in a colon
        // before "windows" (main.rs's "model ID: ", watch's own "guard-
        // analyse: ", or "final counts: "); the shell parser's own
        // boundary for `windows` depends on that colon, so the pin needs
        // one too.
        let line = format!("x: {}", t.line());
        let script = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/vm/guest/tally-parse.sh"))
            .canonicalize()
            .expect("scripts/vm/guest/tally-parse.sh should be in the checkout");
        let shell = format!(
            ". {script:?}; read_tally {line:?} || exit 1; \
             printf '%s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s' \
             \"$t_windows\" \"$t_gated\" \"$t_refused\" \"$t_told\" \"$t_hidden\" \"$t_names\" \"$t_staging\" \
             \"$t_asked\" \"$t_suspicious\" \"$t_ordinary\" \"$t_bad_answers\" \"$t_failed\" \"$t_not_asked\" \
             \"$t_no_model\" \"$t_dropped\" \"$t_bad_lines\""
        );
        let out = Command::new("sh").arg("-c").arg(&shell).output().expect("sh should run");
        assert!(out.status.success(), "read_tally rejected a real Tally::line(): {}", String::from_utf8_lossy(&out.stderr));
        let got_text = String::from_utf8_lossy(&out.stdout).into_owned();
        let got: Vec<&str> = got_text.split(' ').collect();
        let want = [
            t.windows,
            t.gated,
            t.by_refused,
            t.by_told,
            t.by_hidden_places,
            t.by_credential_names,
            t.by_staging,
            t.asked,
            t.suspicious,
            t.ordinary,
            t.bad_answers,
            t.failed,
            t.not_asked(),
            t.no_model,
            t.dropped,
            t.bad_lines,
        ];
        let want: Vec<String> = want.iter().map(u64::to_string).collect();
        assert_eq!(got, want, "the shell parser read {got:?} from {line:?}, not {want:?}");
    }
}
