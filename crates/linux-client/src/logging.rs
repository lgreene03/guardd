//! What `guardd-linux` says, and where. Its lines in words go to standard
//! output, which systemd gives the journal: its start and stop, its faults
//! and its counts, never a path a session opened or ran, nor which process
//! of a session it was. Its decision records go to the decision log, a file
//! of root's alone (`--decision-log`), never to the journal, which every
//! account in `adm`, `systemd-journal` or `wheel` reads whole
//! (`journalctl(1)`). Without `--decision-log` they go to standard output as
//! they always did, since the CI action reads them from the journal of a
//! machine that is the job's alone.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;

use model::Record;

/// Lines waiting for the journal's thread; past this they are counted and
/// dropped, so a slow reader of the journal never holds up a decision.
pub const LINE_QUEUE: usize = 16_384;

/// Where the decision records go.
pub enum Records {
    /// To standard output, among the lines in words: no `--decision-log`.
    Journal,
    /// To the decision log's writer, on a thread of its own.
    File(dlog::Writer<Record>),
    /// Nowhere, each counted: the decision log named could not be opened.
    Lost,
}

/// The daemon's lines and records, each handed to a thread of its own.
#[derive(Clone)]
pub struct Log {
    tx: mpsc::SyncSender<String>,
    dropped: Arc<AtomicU64>,
    records: Arc<Records>,
    lost: Arc<AtomicU64>,
    /// Which sessions the records written belong to, for a request that a
    /// session be paused to cite (`control::hold::Seen`).
    seen: Option<Arc<std::sync::Mutex<control::hold::Seen>>>,
}

impl Log {
    /// Lines to standard output, through a thread of their own.
    pub fn start(records: Records) -> Log {
        use std::io::Write;
        let (tx, rx) = mpsc::sync_channel::<String>(LINE_QUEUE);
        std::thread::Builder::new()
            .name("log".into())
            .spawn(move || {
                let out = std::io::stdout();
                for line in rx {
                    let mut o = out.lock();
                    let _ = writeln!(o, "{line}");
                    let _ = o.flush();
                }
            })
            .expect("the log thread starts");
        Log::to(tx, records)
    }

    /// Lines to `tx`.
    pub fn to(tx: mpsc::SyncSender<String>, records: Records) -> Log {
        Log { tx, dropped: Arc::new(AtomicU64::new(0)), records: Arc::new(records), lost: Arc::new(AtomicU64::new(0)), seen: None }
    }

    /// This log noting, in `seen`, the session of each record it is given.
    pub fn noting(mut self, seen: Arc<std::sync::Mutex<control::hold::Seen>>) -> Log {
        self.seen = Some(seen);
        self
    }

    fn line(&self, s: String) {
        if self.tx.try_send(s).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn info(&self, s: impl AsRef<str>) {
        self.line(format!("guardd-linux: {}", s.as_ref()));
    }

    pub fn warning(&self, s: impl AsRef<str>) {
        self.line(format!("guardd-linux: warning: {}", s.as_ref()));
    }

    /// A decision record, to wherever records go. Never waits.
    pub fn record(&self, r: Record) {
        if let (Some(seen), Some(tag)) = (&self.seen, &r.agent) {
            seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).note(r.seq, &tag.session);
        }
        match &*self.records {
            Records::Journal => {
                if let Ok(line) = serde_json::to_string(&r) {
                    self.line(line);
                }
            }
            // The writer counts what its queue or the file did not take.
            Records::File(w) => {
                w.log(r);
            }
            Records::Lost => {
                self.lost.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// A refusal from the fail-closed path. With no decision log the
    /// journal holds the records, and the CI action reads this line from it
    /// with the process and path (`action/lib/record.js`, `parseLate`), so
    /// they are kept; with one, the journal is given [`late_line`] alone.
    pub fn late(&self, exec: bool, pid: u32, path: &str, waited_ms: u128, enforce: bool) {
        if matches!(*self.records, Records::Journal) {
            let observe = if enforce { "" } else { " (observe: allowed)" };
            self.info(format!("late: pid {pid} {path} refused from the fail-closed path after {waited_ms} ms{observe}"));
        } else {
            self.info(late_line(exec, waited_ms, enforce));
        }
    }

    /// A line that names a session's path, program or process, `full`: said
    /// only where the records go to the journal too; beside a decision log,
    /// `plain`, which names none of them, is said alone, as [`Log::late`] does.
    pub fn session_line(&self, full: impl AsRef<str>, plain: impl AsRef<str>) {
        if matches!(*self.records, Records::Journal) {
            self.info(full);
        } else {
            self.info(plain);
        }
    }

    /// The probing tripwire's own line of a decoy's touch (R-030): said
    /// only where there is no decision log to keep that touch's own
    /// record out of the journal already, since then the journal already
    /// shows everything this line would (`Log::record`'s own `Records::
    /// Journal` branch). With a decision log, root's alone, this line
    /// would be the one place left that still says a touch was a decoy's
    /// to every reader of the journal, `adm`, `systemd-journal` and
    /// `wheel` among them: kept out entirely, as the log writers already keep a
    /// decoy's touch out of every log that is not root's alone, rather than
    /// said with its words softened.
    pub fn canary_trip_line(&self, full: impl AsRef<str>) {
        if matches!(*self.records, Records::Journal) {
            self.info(full);
        }
    }

    /// A line R-013 tells of what a session put in place or opened, in
    /// full only where the records go to the journal, as
    /// [`Log::session_line`] says it.
    pub fn planting(&self, p: &Planting<'_>) {
        let (full, plain) = p.lines();
        let line = if matches!(*self.records, Records::Journal) { full } else { plain };
        if p.warning() {
            self.warning(line);
        } else {
            self.info(line);
        }
    }

    /// The watchdog's line for the first event it answered, said on its own
    /// thread, so through the queue like every other line, never a write
    /// that waits; `daemon-check.sh lineage` looks for
    /// its words.
    pub fn first_late(&self) {
        self.info("an event waited past its deadline; the watchdog answered it from the fail-closed path");
    }

    /// Lines the full queue could not take.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Records not written to the decision log: none was opened, its queue
    /// was full, or the file would not take them.
    pub fn records_lost(&self) -> u64 {
        let writer = match &*self.records {
            Records::File(w) => w.dropped() + w.failed(),
            Records::Journal | Records::Lost => 0,
        };
        self.lost.load(Ordering::Relaxed) + writer
    }

    /// What became of the decision log's records, `kernel` of the programs in
    /// the kernel lost, `held_back` left out by a limit and `late` refusals
    /// having left none; nothing where the records go to the journal, which has
    /// a line for each late refusal and no count of the records it holds.
    pub fn records_status(&self, kernel: Option<u64>, held_back: u64, late: u64) -> Option<control::protocol::DecisionLogStatus> {
        let s = match &*self.records {
            Records::Journal => return None,
            Records::File(w) => w.counts().so_far(),
            Records::Lost => dlog::Stats { written: 0, dropped: 0, failed: 0 },
        };
        let lost = s.failed + self.lost.load(Ordering::Relaxed);
        Some(control::protocol::DecisionLogStatus { written: Some(s.written), dropped: Some(s.dropped), lost: Some(lost), kernel, late: Some(late), late_refused: Some(late), held_back: Some(held_back) })
    }
}

/// The journal's line for an open, or a run, that the fail-closed path
/// refused: how long it waited, never what it opened nor whose it was.
pub fn late_line(exec: bool, waited_ms: u128, enforce: bool) -> String {
    format!(
        "late: {} refused from the fail-closed path after {waited_ms} ms{}",
        if exec { "a run" } else { "an open" },
        if enforce { "" } else { " (observe: allowed)" }
    )
}

/// The journal's line for a consumer refused its credential: the installed
/// program the configuration names, since the binder reads facts only for a
/// process whose executable is one (`Binder::facts_seen`), the rule and
/// why, never which process it was.
pub fn unbound_line(consumer: &str, rule: &str, faults: &str) -> String {
    format!("consumer {consumer} is not bound for {rule}: {faults}")
}

/// `n` sessions' opens judged with their threads still running
/// (`aside::Asides`).
pub fn not_told_line(n: u64) -> String {
    format!(
        "{n} opens of sessions' taken as ones whose access cannot be told, so as writes where that matters: their threads had no processor in the time there is to wait for one, or more than {} of one session's, or {} of all, were waiting for one",
        crate::aside::MOST_SESSION,
        crate::aside::MOST
    )
}

/// The journal's line for a consumer bound to its credential and refused an
/// open of it for writing, or, with why, one whose access could not be told.
pub fn bound_write_line(consumer: &str, rule: &str, untold: Option<&str>) -> String {
    match untold {
        None => format!("consumer {consumer} is bound for {rule} and may only read it: its open for writing from a session is refused, so log in, or change its configuration, outside any session"),
        Some(why) => format!("consumer {consumer} is bound for {rule} and may only read it: whether its open from a session is for writing could not be told, so it is refused: {why}"),
    }
}

/// The journal's line for a session's open the kernel named no path for.
pub const NO_PATH: &str = "the kernel gave no path for an open in a session, so while paths are closed it is taken as below one (R-026)";

/// The journal's line for a program a session started that could not be
/// given a core limit of 0.
pub fn no_core_limit_line(e: &std::io::Error) -> String {
    format!("could not give a program a session started a core limit of 0, so no consumer it runs binds: {e}")
}

/// The journal's lines for a request a process in a session made of the
/// control socket, or of the account socket by an account.
pub const CONTROL_IN_SESSION: &str = "control: refused a request from a process in a session";

pub fn account_in_session(uid: u32) -> String {
    format!("account: refused a request from a process of uid {uid} in a session")
}

/// The journal's line, beside a decision log, for a process in a session
/// that asked polkit for something.
pub const POLKIT_IN_SESSION: &str = "a process in a session asked polkit for something: polkit's rule is told to refuse it";

/// The journal's last lines as the daemon ends: the opens `left` that its
/// last answers were to be given and time ran out for, and the events of
/// threads not read, `refused` and `allowed`, and the opens `untold`
/// ([`not_told_line`]), counted since each was last said.
pub fn last_lines(left: u64, [refused, allowed, untold]: [u64; 3]) -> Vec<String> {
    let mut lines = Vec::new();
    if left > 0 {
        lines.push(format!("{left} opens still waited for a last answer when the time for those was over: one not answered since is let through"));
    }
    lines.extend([(refused, true), (allowed, false)].into_iter().filter(|(n, _)| *n > 0).map(|(n, r)| unreadable_thread_line(n, r)));
    lines.extend((untold > 0).then(|| not_told_line(untold)));
    lines
}

/// The journal's line for `n` events whose threads' processes could not be
/// read, answered as the fail-closed path answers them.
pub fn unreadable_thread_line(n: u64, refused: bool) -> String {
    format!(
        "{n} events of threads whose processes could not be read were answered as the fail-closed path answers them, {}",
        if refused { "refused" } else { "allowed" }
    )
}

/// What R-013 tells of what a session put in place or opened (`notes.rs`):
/// each names a path, a program or a reason a session chose, so its full
/// line makes each visible (`telling::visible`) and is said only where the
/// records go to the journal; beside a decision log its plain line, which names
/// none of them nor the process, is said alone.
pub enum Planting<'a> {
    /// An open or a run of a file Guard holds, refused.
    HeldRefused { pid: u32, exec: bool, path: &'a str, why: &'a str },
    /// A session's own agent process, refused its agent's login, and why
    /// it does not stand as the agent's own.
    NotOwn { pid: u32, agent: &'a str, why: &'a str },
    /// A session's open of a place that runs code later, refused.
    Refused { pid: u32, session: &'a str, access: &'a str, path: &'a str, rule: &'a str },
    /// A held file renamed, outside every session, to where it runs no code.
    LetGo { pid: u32, from: &'a str, to: &'a str },
    /// What a session made in a place, removed.
    Removed { session: &'a str, pid: u32, path: &'a str, rule: &'a str, reason: &'a str },
    /// What a session made in a place, which could not be removed.
    NotRemoved { session: &'a str, pid: u32, path: &'a str, error: &'a str },
    /// A folder a session put in place by a rename, the files in it held.
    FolderHeld { session: &'a str, pid: u32, path: &'a str, held: usize, removed: usize, aside: usize, rule: &'a str },
    /// A folder too large to look through, moved aside whole.
    FolderMovedAside { session: &'a str, pid: u32, path: &'a str, to: &'a str, limit: usize, held: usize, rule: &'a str },
    /// A folder too large to look through, which could not be moved aside.
    FolderNotMoved { session: &'a str, path: &'a str, error: &'a str, limit: usize, held: usize },
    /// A folder an install script made and wrote start-up or settings files
    /// in, put where it may not write them: moved aside, or not.
    TreeMovedAside { session: &'a str, pid: u32, path: &'a str, to: &'a str, rule: &'a str },
    TreeNotMoved { session: &'a str, path: &'a str, error: &'a str },
    /// A file a session put in place by a rename, held.
    PutHeld { session: &'a str, pid: u32, path: &'a str, rule: &'a str },
    /// A file put in place past a session's holds, moved aside.
    PastHoldsMoved { session: &'a str, pid: u32, path: &'a str, to: &'a str, rule: &'a str },
    /// A file put in place past a session's holds, which could not be moved
    /// aside.
    PastHoldsNotMoved { session: &'a str, path: &'a str, error: &'a str },
}

impl Planting<'_> {
    /// Whether it is said as a warning.
    pub fn warning(&self) -> bool {
        matches!(
            self,
            Planting::NotRemoved { .. } | Planting::FolderMovedAside { .. } | Planting::FolderNotMoved { .. } | Planting::TreeMovedAside { .. } | Planting::TreeNotMoved { .. } | Planting::PastHoldsMoved { .. } | Planting::PastHoldsNotMoved { .. }
        )
    }

    /// The full line and the plain one.
    pub fn lines(&self) -> (String, String) {
        let v = |s: &str| crate::telling::visible(s.as_bytes());
        let run = |exec: bool| if exec { "a run" } else { "an open" };
        match *self {
            Planting::HeldRefused { pid, exec, path, why } => (
                format!("pid {pid}: {} of {} refused under R-013: {}, so it is held until it is removed", run(exec), v(path), v(why)),
                format!("{} of a file held under R-013 refused, as it is until it is removed", run(exec)),
            ),
            Planting::NotOwn { pid, agent, why } => (
                format!("pid {pid}, its session's own agent process, does not stand as {agent}'s own: {}", v(why)),
                format!("a session's own agent process does not stand as {agent}'s own, so it is refused the agent's login"),
            ),
            Planting::Refused { pid, session, access, path, rule } => (
                format!("pid {pid} in session {session}: {access} of {} refused under {rule}", v(path)),
                format!("{access} of a file that runs code later refused to a session under {rule}"),
            ),
            Planting::LetGo { pid, from, to } => (
                format!("pid {pid}, outside every session, renamed the held file {} to {}, where it runs no code: let go, as the developer's to read (R-013)", v(from), v(to)),
                "a held file renamed outside every session to where it runs no code: let go, as the developer's to read (R-013)".to_owned(),
            ),
            Planting::Removed { session, pid, path, rule, reason } => (
                format!("session {session}: removed {}, which pid {pid} made ({rule}): {reason}", v(path)),
                format!("removed what a session made in a place that runs code later ({rule}): {reason}"),
            ),
            Planting::NotRemoved { session, pid, path, error } => (
                format!("session {session}: could not remove {}, which pid {pid} made: {error}", v(path)),
                format!("could not remove what a session made in a place that runs code later: {error}"),
            ),
            Planting::FolderHeld { session, pid, path, held, removed, aside, rule } => (
                format!(
                    "session {session}: pid {pid} put the folder {} in place by a rename, which fanotify cannot refuse; \
                     {held} files in it held, {removed} links in it removed, {aside} moved aside ({rule})",
                    v(path)
                ),
                format!(
                    "a session put a folder in place by a rename, which fanotify cannot refuse; {held} files in it held, {removed} links in it removed, {aside} moved aside ({rule})"
                ),
            ),
            Planting::FolderMovedAside { session, pid, path, to, limit, held, rule } => (
                format!(
                    "session {session}: pid {pid} put the folder {} in place, with more than {limit} entries to look at: moved aside whole, to {}, after {held} files in it were held ({rule})",
                    v(path),
                    v(to)
                ),
                format!("a session put a folder in place with more than {limit} entries to look at: moved aside whole, after {held} files in it were held ({rule})"),
            ),
            Planting::TreeMovedAside { session, pid, path, to, rule } => (
                format!(
                    "session {session}: pid {pid} put the folder {} in place, with start-up or settings files it may not write there: moved aside whole, to {} ({rule})",
                    v(path),
                    v(to)
                ),
                format!("a session put a folder in place, with start-up or settings files it may not write there: moved aside whole ({rule})"),
            ),
            Planting::TreeNotMoved { session, path, error } => (
                format!("session {session}: the folder {} holds files it may not write there, and could not be moved aside: {}; its files are held instead", v(path), v(error)),
                "a folder a session put in place could not be moved aside: its files are held instead".to_owned(),
            ),
            Planting::FolderNotMoved { session, path, error, limit, held } => (
                format!(
                    "session {session}: the folder {}, put in place with more than {limit} entries, could not be moved aside: {error}; {held} files in it held",
                    v(path)
                ),
                format!("a folder a session put in place with more than {limit} entries could not be moved aside: {error}; {held} files in it held"),
            ),
            Planting::PutHeld { session, pid, path, rule } => (
                format!("session {session}: pid {pid} put {} in place, which fanotify cannot refuse: held ({rule})", v(path)),
                format!("a session put a file in place by a rename, which fanotify cannot refuse: held ({rule})"),
            ),
            Planting::PastHoldsMoved { session, pid, path, to, rule } => (
                format!(
                    "session {session}: pid {pid} put {} in place past the {} holds a session may have: moved aside, to {} ({rule})",
                    v(path),
                    crate::notes::PER_SESSION,
                    v(to)
                ),
                format!("a session put a file in place past the {} holds a session may have: moved aside ({rule})", crate::notes::PER_SESSION),
            ),
            Planting::PastHoldsNotMoved { session, path, error } => (
                format!("session {session}: {}, put in place past the holds a session may have, could not be moved aside: {error}", v(path)),
                format!("a file a session put in place past the holds a session may have could not be moved aside: {error}"),
            ),
        }
    }
}

/// The decision log's size at which it rotates, and the earlier files kept:
/// `guardd`'s defaults (`DEFAULT_LOG_MAX_BYTES` and `DEFAULT_LOG_KEEP` in
/// `crates/es-client/src/cli.rs`).
pub const ROTATION: dlog::Rotation = dlog::Rotation { max_bytes: 50 * 1024 * 1024, keep: 5 };

/// The writer of the decision log at `path`. Its folder is made, mode 700,
/// if it is not there; `folders` must find it and every folder above it
/// root's and writable by no one else ([`root_folders`]), so no other
/// account can put another file in its place; then the folder is given mode
/// 700 and a file already at `path` mode 600, so only root reads them. A
/// link at `path` is refused. Each file the writer makes is mode 600, and it
/// rotates as `guardd`'s does ([`ROTATION`]).
pub fn open_decision_log(path: &Path, folders: &dyn Fn(&Path) -> Result<(), String>) -> Result<dlog::Writer<Record>, String> {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).ok_or("the path names no folder")?;
    let at = |p: &Path, e: std::io::Error| format!("{}: {e}", p.display());
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(at(dir, e)),
        _ => {}
    }
    if !fs::symlink_metadata(dir).map_err(|e| at(dir, e))?.is_dir() {
        return Err(format!("{} is not a folder", dir.display()));
    }
    folders(path)?;
    fs::set_permissions(dir, Permissions::from_mode(0o700)).map_err(|e| at(dir, e))?;
    match fs::symlink_metadata(path) {
        Ok(m) if !m.is_file() => return Err(format!("{} is not a plain file: a link or another kind", path.display())),
        Ok(m) if m.permissions().mode() & 0o077 != 0 => fs::set_permissions(path, Permissions::from_mode(0o600)).map_err(|e| at(path, e))?,
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(at(path, e)),
    }
    dlog::Writer::spawn_with_mode(path, dlog::DEFAULT_QUEUE, Some(ROTATION), 0o600).map_err(|e| at(path, e))
}

/// Whether the folder holding `path`, and every folder above it, is root's
/// and writable by no one else, by their real paths.
pub fn root_folders(path: &Path) -> Result<(), String> {
    let (_, folders) = control::trust::real_folders(path)?;
    root_alone(&folders)
}

/// [`root_folders`]'s rule, nearest folder first.
fn root_alone(folders: &[control::trust::Owner]) -> Result<(), String> {
    if folders.is_empty() {
        return Err("no folder above the decision log was checked".to_owned());
    }
    match folders.iter().enumerate().find(|(_, o)| o.uid != 0 || o.mode & 0o022 != 0) {
        None => Ok(()),
        Some((0, o)) => Err(format!("its folder is owned by uid {} with mode {:o}; it must be root's and writable by no one else", o.uid, o.mode & 0o7777)),
        Some((i, o)) => Err(format!(
            "folder {i} above it is owned by uid {} with mode {:o}; every one must be root's and writable by no one else",
            o.uid,
            o.mode & 0o7777
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use control::trust::Owner;
    use model::{Answer, EventKind, Mode, ProcessInfo, Target, Verdict};
    use std::os::unix::fs::PermissionsExt;

    fn record(seq: u64) -> Record {
        Record {
            late: false,
            mach_time: None,
            project: None,
            claimed_package: None,
            wrote: false,
            trunc: false,
            schema: model::SCHEMA,
            ts: "2026-11-27T10:00:00.000001Z".into(),
            run: "linux-2026-11-27T09:59:00".into(),
            seq,
            mode: Mode::Enforce,
            event: EventKind::AuthOpen,
            msg_version: 0,
            actor: ProcessInfo { pid: 812, token: crate::procs::token(812, 3), path: "/usr/bin/cat".into(), signing_id: None, team_id: None, code: None },
            target: Target::File { path: "/home/dev/.aws/credentials".into(), alias_of: None },
            parent_token: None,
            responsible_token: None,
            agent: None,
            marker: None,
            would: Verdict::Deny,
            sent: Answer::Deny,
            cache: false,
            rule: Some("R-001".into()),
            latency_us: 30,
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

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("guardd-linux-logging-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn mode(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
    }

    const ANY_FOLDERS: &dyn Fn(&Path) -> Result<(), String> = &|_| Ok(());

    /// The watchdog's first late line is said on its thread,
    /// so it goes through the lines' queue, which never waits, in the words
    /// `daemon-check.sh lineage` looks for; a full queue drops and counts
    /// it rather than holding the watchdog.
    #[test]
    fn the_first_late_line_goes_through_the_queue_and_never_waits() {
        let (tx, rx) = mpsc::sync_channel(1);
        let log = Log::to(tx, Records::Lost);
        log.first_late();
        assert_eq!(rx.try_iter().collect::<Vec<_>>(), ["guardd-linux: an event waited past its deadline; the watchdog answered it from the fail-closed path"]);
        log.info("fills the queue");
        log.first_late();
        assert_eq!(log.dropped(), 1, "dropped, not waited for");
    }

    /// With a decision log, each record goes to its file and never to the
    /// journal, which has the lines in words alone.
    #[test]
    fn records_go_to_the_decision_log_and_never_to_the_journal() {
        let d = scratch("file");
        let path = d.join("guard-linux").join("decisions.jsonl");
        let writer = open_decision_log(&path, ANY_FOLDERS).expect("the decision log opens");
        let (tx, rx) = mpsc::sync_channel(16);
        let log = Log::to(tx, Records::File(writer));
        log.info("started");
        log.record(record(1));
        log.record(record(2));
        assert_eq!(log.records_lost(), 0);
        drop(log);
        let journal: Vec<String> = rx.try_iter().collect();
        assert_eq!(journal, ["guardd-linux: started"]);
        let text = std::fs::read_to_string(&path).unwrap();
        let seqs: Vec<u64> = text.lines().map(|l| serde_json::from_str::<Record>(l).expect("a record").seq).collect();
        assert_eq!(seqs, [1, 2]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A record written for a session is noted for it, one for no session is
    /// not, and what is noted is what a request to pause cites.
    #[test]
    fn a_record_written_for_a_session_is_noted_for_it_alone() {
        let seen = Arc::new(std::sync::Mutex::new(control::hold::Seen::default()));
        let (tx, _rx) = mpsc::sync_channel(4);
        let log = Log::to(tx, Records::Lost).noting(Arc::clone(&seen));
        let mut in_session = record(5);
        in_session.agent = Some(model::AgentTag { kind: model::AgentKind::ClaudeCode, session: "800.1".into(), root_token: crate::procs::token(800, 1), outer: None });
        log.record(in_session);
        log.record(record(6));
        let seen = seen.lock().unwrap();
        assert!(seen.cites("800.1", &[5]));
        assert!(!seen.cites("800.1", &[6]) && !seen.cites("800.2", &[5]), "no session's, and not another's");
    }

    /// A flood of records, as a log level that keeps every open of a session
    /// makes, never holds a decision: handing one over returns at once even
    /// when the writer's queue is full, and what it had no room for is
    /// counted, not waited for.
    #[test]
    fn a_flood_of_records_is_dropped_and_counted_and_never_waited_for() {
        let d = scratch("flood");
        let path = d.join("guard-linux").join("decisions.jsonl");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let writer = dlog::Writer::spawn_with_mode(&path, 4, None, 0o600).expect("a writer with a small queue");
        let (tx, _rx) = mpsc::sync_channel(16);
        let log = Log::to(tx, Records::File(writer));
        let start = std::time::Instant::now();
        for seq in 0..20_000 {
            log.record(record(seq));
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(5), "{:?}", start.elapsed());
        assert!(log.records_lost() > 0, "a full queue is counted");
        let s = log.records_status(Some(0), 0, 3).expect("there is a log");
        assert_eq!((s.dropped, s.lost, s.late), (Some(log.records_lost()), Some(0), Some(3)));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A decoy's own trip line (R-030) reaches the journal only where the
    /// journal already holds the decision record itself, `Records::
    /// Journal` with no decision log named; with one, root's alone, the
    /// line is kept out of the journal entirely, never said in softer
    /// words (else a session in `adm` could read it and tell a decoy's touch
    /// from a real file's, by this line alone).
    #[test]
    fn a_decoys_own_trip_line_is_kept_out_of_the_journal_once_a_decision_log_is_named() {
        let (tx, rx) = mpsc::sync_channel(16);
        let log = Log::to(tx, Records::Journal);
        log.canary_trip_line("tripwire: the session 200.3 (Claude Code) touched a decoy credential, told");
        assert_eq!(rx.try_iter().collect::<Vec<_>>(), ["guardd-linux: tripwire: the session 200.3 (Claude Code) touched a decoy credential, told"], "no decision log: the journal already shows the record itself");
        let d = scratch("canary-trip");
        let path = d.join("guard-linux").join("decisions.jsonl");
        let writer = open_decision_log(&path, ANY_FOLDERS).expect("the decision log opens");
        let (tx2, rx2) = mpsc::sync_channel(16);
        let log2 = Log::to(tx2, Records::File(writer));
        log2.canary_trip_line("tripwire: the session 200.3 (Claude Code) touched a decoy credential, told");
        drop(log2);
        assert_eq!(rx2.try_iter().collect::<Vec<_>>(), Vec::<String>::new(), "a decision log: nothing of a decoy's touch reaches the journal");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The folder is made root's alone for the daemon, mode 700, and the file
    /// mode 600; a folder or a file already there is narrowed to them.
    #[test]
    fn the_decision_log_is_made_for_its_owner_alone() {
        let d = scratch("modes");
        let dir = d.join("guard-linux");
        let path = dir.join("decisions.jsonl");
        drop(open_decision_log(&path, ANY_FOLDERS).expect("the decision log opens"));
        assert_eq!((mode(&dir), mode(&path)), (0o700, 0o600));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        drop(open_decision_log(&path, ANY_FOLDERS).expect("the decision log opens again"));
        assert_eq!((mode(&dir), mode(&path)), (0o700, 0o600));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A link at the path, a folder `folders` refuses, or a folder that is
    /// not one, opens nothing and makes nothing.
    #[test]
    fn a_decision_log_that_could_be_another_file_is_refused() {
        let d = scratch("refused");
        let dir = d.join("guard-linux");
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("decisions.jsonl");
        std::os::unix::fs::symlink(d.join("elsewhere"), &path).unwrap();
        assert!(open_decision_log(&path, ANY_FOLDERS).is_err(), "a link");
        assert!(!d.join("elsewhere").exists(), "nothing made through the link");
        std::fs::remove_file(&path).unwrap();
        let refuse: &dyn Fn(&Path) -> Result<(), String> = &|_| Err("folder 1 above it is not root's".into());
        let e = open_decision_log(&path, refuse).err().expect("refused");
        assert!(e.contains("not root's"), "{e}");
        assert!(!path.exists(), "nothing made in a folder refused");
        std::fs::write(d.join("plain"), "").unwrap();
        assert!(open_decision_log(&d.join("plain").join("decisions.jsonl"), ANY_FOLDERS).is_err(), "a file for a folder");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Without a decision log, records go to the journal as before, for the
    /// CI action; with one that could not be opened, nowhere, each counted.
    #[test]
    fn without_a_decision_log_records_go_where_they_always_did_or_are_counted() {
        let (tx, rx) = mpsc::sync_channel(16);
        let log = Log::to(tx, Records::Journal);
        log.record(record(1));
        let journal: Vec<String> = rx.try_iter().collect();
        assert_eq!(journal.len(), 1);
        assert!(journal[0].starts_with("{\"schema\":1,"), "{journal:?}");
        assert_eq!(log.records_status(Some(1), 8, 3), None, "not known, as no log of its own holds them");

        let (tx, rx) = mpsc::sync_channel(16);
        let log = Log::to(tx, Records::Lost);
        log.record(record(1));
        log.record(record(2));
        assert_eq!(rx.try_iter().count(), 0, "nothing to the journal");
        assert_eq!(log.records_lost(), 2);
        let want = control::protocol::DecisionLogStatus { written: Some(0), dropped: Some(0), lost: Some(2), kernel: Some(1), late: Some(3), late_refused: Some(3), held_back: Some(8) };
        assert_eq!(log.records_status(Some(1), 8, 3), Some(want.clone()));
        assert_eq!(log.records_status(None, 8, 3), Some(control::protocol::DecisionLogStatus { kernel: None, ..want }), "not known, never none");
    }

    /// The journal's lines about one decision name the rule, the reason and
    /// the time it took, and the installed program a consumer is, never a
    /// path a session opened or ran nor which process it was: the builders take
    /// none.
    #[test]
    fn a_decisions_lines_in_the_journal_name_no_path_and_no_process() {
        assert_eq!(late_line(false, 1004, true), "late: an open refused from the fail-closed path after 1004 ms");
        assert_eq!(late_line(true, 1001, false), "late: a run refused from the fail-closed path after 1001 ms (observe: allowed)");
        assert_eq!(
            unbound_line("/usr/bin/git", "R-004", "it has a tracer on one of its threads"),
            "consumer /usr/bin/git is not bound for R-004: it has a tracer on one of its threads"
        );
        assert_eq!(
            NO_PATH,
            "the kernel gave no path for an open in a session, so while paths are closed it is taken as below one (R-026)"
        );
        assert!(NO_PATH.ends_with(&format!("({})", policy::CLOSED.rule)));
        assert_eq!(
            no_core_limit_line(&std::io::Error::from_raw_os_error(libc::EPERM)),
            "could not give a program a session started a core limit of 0, so no consumer it runs binds: Operation not permitted (os error 1)"
        );
        assert_eq!(CONTROL_IN_SESSION, "control: refused a request from a process in a session");
        assert_eq!(account_in_session(1001), "account: refused a request from a process of uid 1001 in a session");
    }

    /// A late refusal is a decision too: with no decision log, its line
    /// keeps the process and path in the form the CI action reads from the
    /// journal (`action/lib/record.js`, `parseLate`); with one, the journal
    /// is given the path-free line alone.
    #[test]
    fn a_late_refusal_is_named_in_full_only_where_records_go_to_the_journal() {
        let said = |records: Records| {
            let (tx, rx) = mpsc::sync_channel(4);
            Log::to(tx, records).late(false, 3005, "/home/runner/.aws/credentials", 1003, true);
            rx.try_iter().collect::<Vec<_>>()
        };
        assert_eq!(
            said(Records::Journal),
            ["guardd-linux: late: pid 3005 /home/runner/.aws/credentials refused from the fail-closed path after 1003 ms"]
        );
        assert_eq!(said(Records::Lost), ["guardd-linux: late: an open refused from the fail-closed path after 1003 ms"]);
        let (tx, rx) = mpsc::sync_channel(4);
        Log::to(tx, Records::Journal).late(true, 7, "/opt/agent", 1001, false);
        assert_eq!(
            rx.try_iter().collect::<Vec<_>>(),
            ["guardd-linux: late: pid 7 /opt/agent refused from the fail-closed path after 1001 ms (observe: allowed)"]
        );
    }

    /// A line that names a session's path, program or process, as
    /// self-protection's told lines do, is said in full only where the
    /// records go to the journal; beside a decision log, the line given for
    /// it alone, which names none of them.
    #[test]
    fn a_line_about_a_session_is_said_in_full_only_where_records_go_to_the_journal() {
        let said = |records: Records| {
            let (tx, rx) = mpsc::sync_channel(4);
            Log::to(tx, records).session_line("refused the write of /etc/guard-linux/consumers by pid 7 (/usr/bin/dash)", "refused a write in a session");
            rx.try_iter().collect::<Vec<_>>()
        };
        assert_eq!(said(Records::Journal), ["guardd-linux: refused the write of /etc/guard-linux/consumers by pid 7 (/usr/bin/dash)"]);
        assert_eq!(said(Records::Lost), ["guardd-linux: refused a write in a session"]);
        // The polkit socket's and the unreadable thread's lines beside a
        // decision log: no pid, no thread.
        assert!(last_lines(0, [0; 3]).is_empty());
        let last = last_lines(3, [1, 2, 4]);
        assert_eq!(last[1..], [unreadable_thread_line(1, true), unreadable_thread_line(2, false), not_told_line(4)]);
        assert!(last[0].starts_with("3 opens ") && last[0].ends_with("is let through"), "{}", last[0]);
        assert_eq!(POLKIT_IN_SESSION, "a process in a session asked polkit for something: polkit's rule is told to refuse it");
        assert_eq!(
            unreadable_thread_line(1, true),
            "1 events of threads whose processes could not be read were answered as the fail-closed path answers them, refused"
        );
        assert_eq!(
            unreadable_thread_line(20, false),
            "20 events of threads whose processes could not be read were answered as the fail-closed path answers them, allowed"
        );
    }

    /// Each folder, nearest first, root's and writable by no one else; read,
    /// enter and the sticky bit do not matter, and the message names which.
    #[test]
    fn every_folder_above_the_decision_log_must_be_roots_alone() {
        let root = |mode| Owner { uid: 0, mode };
        assert_eq!(root_alone(&[root(0o40700), root(0o40755), root(0o40755)]), Ok(()));
        let e = root_alone(&[root(0o40700), Owner { uid: 1000, mode: 0o40755 }, root(0o40755)]).unwrap_err();
        assert!(e.contains("folder 1 above it") && e.contains("uid 1000"), "{e}");
        let e = root_alone(&[root(0o40700), root(0o41777)]).unwrap_err();
        assert!(e.contains("mode 1777"), "{e}");
        assert!(root_alone(&[root(0o40770)]).is_err(), "its own folder, group-writable");
        assert!(root_alone(&[]).is_err(), "no folder at all");
    }

    /// Every line R-013 tells of what a session put in place or opened
    /// names its path, program and reason made visible, a control character
    /// escaped; and its plain line, the one beside a decision log, names none
    /// of them, nor the process.
    #[test]
    fn planting_lines_make_a_sessions_path_visible_and_leave_it_out_of_the_plain_line() {
        let path = "/home/dev/.config/autostart/a\x1b[2J\nb.desktop";
        let to = "/home/dev/.config/autostart/.guard-aside-1-a\x1b[2J\nb.desktop";
        let why = "started with NODE_OPTIONS --require /tmp/x\x07.js";
        let all = [
            Planting::HeldRefused { pid: 4242, exec: false, path, why },
            Planting::HeldRefused { pid: 4242, exec: true, path, why },
            Planting::NotOwn { pid: 4242, agent: "Claude Code", why },
            Planting::Refused { pid: 4242, session: "s-1", access: "an open for writing", path, rule: "R-013" },
            Planting::LetGo { pid: 4242, from: path, to },
            Planting::Removed { session: "s-1", pid: 4242, path, rule: "R-013", reason: "a symbolic link put in place" },
            Planting::NotRemoved { session: "s-1", pid: 4242, path, error: "Permission denied" },
            Planting::FolderHeld { session: "s-1", pid: 4242, path, held: 2, removed: 1, aside: 0, rule: "R-013" },
            Planting::FolderMovedAside { session: "s-1", pid: 4242, path, to, limit: 131_072, held: 3, rule: "R-013" },
            Planting::FolderNotMoved { session: "s-1", path, error: "No space left on device", limit: 131_072, held: 3 },
            Planting::TreeMovedAside { session: "s-1", pid: 4242, path, to, rule: "R-013" },
            Planting::TreeNotMoved { session: "s-1", path, error: "No space left on device" },
            Planting::PutHeld { session: "s-1", pid: 4242, path, rule: "R-013" },
            Planting::PastHoldsMoved { session: "s-1", pid: 4242, path, to, rule: "R-013" },
            Planting::PastHoldsNotMoved { session: "s-1", path, error: "No space left on device" },
        ];
        for p in &all {
            let (full, plain) = p.lines();
            for line in [&full, &plain] {
                assert!(!line.chars().any(char::is_control), "a control character in {line:?}");
            }
            if !matches!(p, Planting::NotOwn { .. }) {
                assert!(full.contains("a\\u{1B}[2J\\u{A}b.desktop"), "the path made visible: {full}");
            }
            assert!(!plain.contains("autostart") && !plain.contains("b.desktop") && !plain.contains("4242"), "{plain}");
            assert!(!plain.contains("NODE_OPTIONS") && !plain.contains("/tmp/x"), "{plain}");
            assert!(!plain.contains("s-1"), "{plain}");
            assert!(!plain.is_empty());
        }
        let (full, _) = Planting::NotOwn { pid: 4242, agent: "Claude Code", why }.lines();
        assert!(full.contains("/tmp/x\\u{7}.js"), "the reason made visible: {full}");
        // Beside a decision log only the plain line reaches the journal; with
        // none, the full one does.
        for (records, want) in [(Records::Lost, false), (Records::Journal, true)] {
            let (tx, rx) = mpsc::sync_channel(8);
            let log = Log::to(tx, records);
            log.planting(&all[0]);
            log.planting(&all[6]);
            let said: Vec<String> = rx.try_iter().collect();
            assert_eq!(said.len(), 2);
            assert_eq!(said.iter().all(|l| l.contains("autostart")), want, "{said:?}");
            assert!(said[1].starts_with("guardd-linux: warning: "), "{said:?}");
        }
    }
}
