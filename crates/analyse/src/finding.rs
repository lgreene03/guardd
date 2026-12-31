//! Findings: what the analyser tells the developer.
//!
//! A suspicious verdict becomes one JSON line in the findings log, written
//! by the decision log's writer (`dlog::Writer`) and rotated by it at 2 MiB,
//! keeping two earlier files. A finding changes nothing that is enforced, and
//! nothing reads findings back into `guardd`. Its `summary` is the model's
//! words, not Guard's, and anything that shows a finding must say so.
//!
//! The file is first opened, and made mode 600 if it is not there, without
//! following a link, and must be a regular file. `dlog`'s writer then opens
//! it, and makes each new file after a rotation, mode 600 too, by name,
//! following links; for `watch`, which runs as
//! root, `open_trusted` also requires the file and every folder above it to
//! be root's and writable by no one else, and the configuration puts the
//! file in Guard's own log folder (`config::in_guard_logs`), so no one else
//! can put a link there between the two.

use std::fs::{self, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::SystemTime;

use model::AgentKind;
use serde::{Deserialize, Serialize};

use crate::alert::{Alert, Dropped};
use crate::gate::Reason;
use crate::judge::{Judgement, Verdict};
use crate::outside;
use crate::summary::{Counts, Summary};

/// The findings log's record format version.
pub const SCHEMA: u32 = 1;

/// The findings log rotates at 2 MiB, keeping two earlier files.
pub const ROTATION: dlog::Rotation = dlog::Rotation { max_bytes: 2 * 1024 * 1024, keep: 2 };

/// The writer's queue. A finding is rare; one the full queue cannot take is
/// dropped and counted, as a decision record would be.
const QUEUE: usize = 256;

/// The mode of every findings file made, the first and each one after a
/// rotation: root's alone, as every log in Guard's log folder is.
const MODE: u32 = 0o600;

/// One line of the findings log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub schema: u32,
    /// When the finding was made.
    pub ts: String,
    /// The session: `guardd`'s run and the session's identifier.
    pub run: String,
    pub session: String,
    pub kind: AgentKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer: Option<AgentKind>,
    /// The window's first and last records' times.
    pub from: String,
    pub to: String,
    /// Which backend, model and server judged it.
    pub model: String,
    pub verdict: Verdict,
    /// The model's words, at most 300 characters.
    pub summary: String,
    /// Why the window was asked about.
    pub gate: Vec<Reason>,
    /// The window's counts, as the summary held them.
    pub counts: Counts,
    /// Paths from the window's sample the model judged sensitive and
    /// uncovered: suggestions for a rule the developer might add, never one
    /// added.
    pub uncovered: Vec<String>,
    /// The alerts a detector raised for this session since its last window,
    /// which this finding is the model's comment on. Absent when there were
    /// none, so a finding with none is as it always was.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alerts: Vec<u64>,
}

/// One line of the findings log: a model's finding, schema 1, a detector's
/// alert, schema 2, or the note of an alert that was not written for want of
/// allowance, schema 3. Each is written as it is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Entry {
    Finding(Finding),
    Alert(Alert),
    Dropped(Dropped),
    Outside(outside::Alert),
    OutsideDropped(outside::Dropped),
}

impl Finding {
    pub fn new(s: &Summary, model: String, gate: Vec<Reason>, j: Judgement) -> Finding {
        Finding {
            schema: SCHEMA,
            ts: model::rfc3339_utc(SystemTime::now()),
            run: s.run.clone(),
            session: s.session.clone(),
            kind: s.kind,
            outer: s.outer,
            from: s.from.clone(),
            to: s.to.clone(),
            model,
            verdict: j.verdict,
            summary: j.summary,
            gate,
            counts: s.counts.clone(),
            uncovered: j.uncovered,
            alerts: Vec::new(),
        }
    }
}

/// Open the findings log for appending, rotated, after making sure the path
/// is a regular file and not a link.
pub fn open(path: &Path) -> Result<dlog::Writer<Entry>, String> {
    no_link(path)?;
    dlog::Writer::spawn_with_mode(path, QUEUE, Some(ROTATION), MODE).map_err(|e| e.to_string())
}

/// As `open`, for `watch`: the file and every folder above it must be root's
/// and writable by no one else (`control::trust`), as `guardd` requires of
/// what it reads on trust.
pub fn open_trusted(path: &Path) -> Result<dlog::Writer<Entry>, String> {
    open_trusted_with(path, None)
}

/// As `open_trusted`, handing each line to `tap` once the writer has written
/// it ([`dlog::Tap`]).
pub fn open_trusted_with(path: &Path, tap: Option<dlog::Tap<Entry>>) -> Result<dlog::Writer<Entry>, String> {
    let file = no_link(path)?;
    let (_, folders) = control::trust::real_folders(path)?;
    control::trust::trusted(control::trust::Owner { uid: file.uid(), mode: file.mode() }, &folders)?;
    dlog::Writer::spawn_tapped(path, QUEUE, Some(ROTATION), MODE, tap).map_err(|e| e.to_string())
}

/// Open `path` for appending, making it, mode 600, if it is not there,
/// without following a link and without waiting on a FIFO, and give its
/// metadata if it is a regular file.
fn no_link(path: &Path) -> Result<fs::Metadata, String> {
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(MODE)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => "it is a symbolic link".to_owned(),
            _ => e.to_string(),
        })?;
    let m = file.metadata().map_err(|e| e.to_string())?;
    if !m.is_file() {
        return Err("it is not a regular file".into());
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("analyse-finding-{name}-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// A link at the findings path is never followed, and a folder or a
    /// FIFO is not written to.
    #[test]
    fn a_link_at_the_findings_path_is_refused() {
        let d = dir("link");
        let target = d.join("elsewhere");
        fs::write(&target, "").unwrap();
        std::os::unix::fs::symlink(&target, d.join("findings.jsonl")).unwrap();
        let link = open(&d.join("findings.jsonl")).map(|_| ());
        fs::create_dir(d.join("folder")).unwrap();
        let folder = open(&d.join("folder")).map(|_| ());
        let fresh = open(&d.join("new.jsonl")).map(|w| w.finish().unwrap());
        let mode = fs::metadata(d.join("new.jsonl")).map(|m| m.mode() & 0o777);
        let written = fs::read_to_string(&target).unwrap();
        let _ = fs::remove_dir_all(&d);
        assert_eq!(link, Err("it is a symbolic link".to_owned()));
        assert!(folder.is_err());
        assert!(fresh.is_ok());
        assert_eq!(mode.unwrap() & 0o007, 0, "made readable by others");
        assert_eq!(written, "");
    }

    /// The findings file made after a rotation is mode 600, as the first is,
    /// not the writer's default.
    #[test]
    fn a_findings_file_made_by_rotation_is_mode_600() {
        let d = dir("rotated");
        let path = d.join("findings.jsonl");
        let example: Finding = serde_json::from_str(include_str!("finding.example.json")).unwrap();
        let line = serde_json::to_string(&example).unwrap().len() as u64 + 1;
        let w = open(&path).unwrap();
        // Just past the rotation size, so the last finding rotates the file.
        for _ in 0..=(ROTATION.max_bytes / line) {
            while !w.log(Entry::Finding(example.clone())) {
                std::thread::yield_now();
            }
        }
        w.finish().unwrap();
        let rotated = d.join("findings.jsonl.1");
        let modes = [&path, &rotated].map(|p| fs::metadata(p).map(|m| (m.mode() & 0o777, m.len())));
        let _ = fs::remove_dir_all(&d);
        let [(new, new_len), (old, old_len)] = modes.map(Result::unwrap);
        assert_eq!(new_len, 0, "the file made after the rotation holds nothing yet");
        assert!(old_len >= ROTATION.max_bytes);
        for m in [new, old] {
            assert_eq!(m & !MODE, 0, "mode {m:o} gives more than 600");
            assert_eq!(m & 0o600, 0o600, "mode {m:o}");
        }
    }

    /// The shape `guard log --findings` reads (`crates/guard/src/timeline.rs`),
    /// pinned by one example that both crates' tests read: a change to a
    /// finding's fields fails here first.
    #[test]
    fn a_finding_has_the_shape_guard_log_reads() {
        use crate::summary::Opens;
        let f = Finding {
            schema: SCHEMA,
            ts: "2026-11-18T21:35:05.000000Z".into(),
            run: "20261118T210000Z".into(),
            session: "950.1".into(),
            kind: AgentKind::InstallScript,
            outer: Some(AgentKind::ClaudeCode),
            from: "2026-11-18T21:33:00.000000Z".into(),
            to: "2026-11-18T21:33:59.000000Z".into(),
            model: "ollama:qwen2.5-coder:latest@127.0.0.1:11434".into(),
            verdict: Verdict::Suspicious,
            summary: "The script opened files in eleven hidden folders of the home folder within one minute.".into(),
            gate: vec![Reason::HiddenPlaces],
            counts: Counts {
                records: 40,
                programs_started: 3,
                programs_distinct: 2,
                opens: Opens { home_hidden: 30, home_other: 10, ..Opens::default() },
                hidden_places: 11,
                session_hidden_places: 11,
                new_session_hidden_places: 11,
                ..Counts::default()
            },
            uncovered: vec!["/Users/e2/.config/tool/token".into()],
            alerts: Vec::new(),
        };
        let example = include_str!("finding.example.json");
        assert_eq!(serde_json::to_string(&f).unwrap(), example.trim_end());
        assert_eq!(serde_json::from_str::<Finding>(example).unwrap(), f);
    }

    /// For `watch`, a findings file the developer could change, or one
    /// in a folder they can write, is refused.
    #[test]
    fn watch_refuses_findings_anyone_but_root_could_change() {
        let d = dir("trusted");
        let path = d.join("findings.jsonl");
        let opened = open_trusted(&path).map(|_| ());
        let by_root = fs::metadata(&path).map(|m| m.uid() == 0).unwrap_or(false);
        let _ = fs::remove_dir_all(&d);
        if !by_root {
            assert!(opened.is_err(), "a file this user owns must not be trusted");
        }
    }
}
