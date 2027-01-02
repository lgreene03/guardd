//! Decoy credentials in `guardd` (R-030): the register read at start and
//! again whenever it changes, on a thread of its own and never on the
//! AUTH path; its decoys joined to the index every open already reaches;
//! and, after each answer, what a touch of one comes to: its record
//! marked, and told within the notification limits. Plain Rust, so it
//! builds and tests on any host.

use std::collections::VecDeque;
use std::os::unix::fs::MetadataExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use control::protocol::{CanaryStatus, Touch};
use control::trust;
use model::{AgentTag, Record, Target};
use policy::canary::{self, Register, Who};

/// The register's name, beside the guards file in Guard's configuration.
pub const REGISTER: &str = "canaries.json";
/// The touches outside every session that were told, kept for `guard
/// status`, shared with a native decoy's own use: both are the same R-030
/// signal read from the same place, so one bounded history for either is meant
/// (a use has no per-session throttle of its own to balance against a touch's,
/// and splitting the two lists would only move, not solve, which one a busy
/// session can crowd out).
pub const RECENT: usize = 16;
/// How often the register's file is looked at for a change.
const POLL: Duration = Duration::from_secs(1);

/// Where the register is, given the guards file's path: beside it.
pub fn register_path(guards: &Path) -> PathBuf {
    guards.with_file_name(REGISTER)
}

/// The canaries as `guardd` holds them.
#[derive(Default)]
pub struct State {
    /// Whether a register was read with canaries on, and in words what was
    /// read or why not.
    pub on: bool,
    /// Whether a register is present, on or off: Guard's logs may then
    /// name a decoy, and a session may not read them
    /// (`policy::tamper::read_act`).
    pub register: bool,
    pub note: String,
    pub watched: usize,
    pub readers: Vec<policy::Identity>,
    pub told: canary::Told,
    /// The latest touches outside every session that were told, newest last.
    pub recent: VecDeque<Touch>,
    /// The fingerprint of the register this thread last loaded
    /// (`CanaryStatus::loaded`), taken before the load; empty with no
    /// register read yet.
    pub loaded: Vec<u64>,
    /// The "use" signal: each watched decoy's own secret value or values, read
    /// from the decoy itself, never the register, which never holds them
    /// (`secrets_of`). `Debug` below never shows one.
    pub secrets: Vec<(canary::Watched, String)>,
}

/// Hand-written so a stray `{:?}` of the state, now or later, can never
/// print a decoy's own secret value: every other field as `#[derive]`
/// would show it, `secrets` only as how many there are.
impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State")
            .field("on", &self.on)
            .field("register", &self.register)
            .field("note", &self.note)
            .field("watched", &self.watched)
            .field("readers", &self.readers)
            .field("told", &self.told)
            .field("recent", &self.recent)
            .field("loaded", &self.loaded)
            .field("secrets", &self.secrets.len())
            .finish()
    }
}

impl State {
    /// For `guard status`: counts, and the touches told that `uid` may see,
    /// root every one. None for a caller in a session, which is never told
    /// anything of the decoys.
    pub fn status(&self, uid: u32, in_session: bool) -> Option<CanaryStatus> {
        if in_session {
            return None;
        }
        let c = self.told.counts;
        Some(CanaryStatus {
            on: self.on,
            note: self.note.clone(),
            watched: self.watched,
            known_readers: self.readers.len(),
            sessions: c.sessions,
            sessions_told: c.sessions_told,
            outside: c.outside,
            outside_told: c.outside_told,
            known: c.known,
            markers: c.markers,
            told: self.recent.iter().filter(|t| uid == 0 || t.auid == uid || t.euid == uid).cloned().collect(),
            loaded: if uid == 0 { self.loaded.clone() } else { Vec::new() },
        })
    }
}

/// Read the register at `path` as root alone could have written it
/// (`trust::read_trusted`), checked (`canary::Register::parse`).
pub fn load(path: &Path) -> Result<Register, String> {
    Register::parse(&trust::read_trusted(path, canary::MAX_REGISTER as u64)?)
}

/// What a load of `path` puts in force: the decoys to watch, the known
/// readers, and the state's words. A missing register is canaries off; a
/// refused one is off too, and said so.
pub fn loaded(path: &Path, result: Result<Register, String>) -> (Vec<canary::Watched>, Vec<policy::Identity>, bool, String) {
    match result {
        Ok(r) if r.on => {
            let watched = r.watched();
            let decoys = watched.iter().filter(|w| w.kind.is_decoy()).count();
            let note = format!(
                "canaries on: {decoys} decoys and {} ignore files watched for {}, {} known readers",
                watched.len() - decoys,
                r.user,
                r.known_readers.len()
            );
            (watched, r.readers(), true, note)
        }
        Ok(r) => (Vec::new(), Vec::new(), false, format!("canaries off for {}", r.user)),
        Err(e) => {
            let missing = std::fs::symlink_metadata(path).is_err_and(|m| m.kind() == std::io::ErrorKind::NotFound);
            let note = if missing { "canaries off: no register".to_owned() } else { format!("canaries off: register {} refused: {e}", path.display()) };
            (Vec::new(), Vec::new(), false, note)
        }
    }
}

/// The longest content read for a decoy's own secret value or values
/// (`secret_values_of`): well past the longest any of `policy::canary`'s
/// own content generators make.
const MAX_SECRET_CONTENT: u64 = 16 * 1024;

/// The SHA-256 of `bytes`, hex-encoded (`policy::sha256_hex`), from
/// CommonCrypto, declared here directly as `crates/guard/src/update/
/// crypto.rs` and this crate's own `seed.rs` declare their system calls,
/// so that no crate is added. Sources, from the macOS SDK's
/// `CommonDigest.h`: `CC_SHA256_Init`, `_Update` and `_Final`;
/// CommonCrypto is part of libSystem, which every program links. Gated
/// to macOS alone (clippy alone never catches a missing symbol, and on Linux
/// `CC_SHA256_*` is undefined), the same way `update::crypto`'s own
/// `Sha256` is.
#[cfg(target_os = "macos")]
fn sha256_hex(bytes: &[u8]) -> String {
    const CONTEXT_WORDS: usize = 2 + 8 + 16;
    unsafe extern "C" {
        fn CC_SHA256_Init(c: *mut u32) -> i32;
        fn CC_SHA256_Update(c: *mut u32, data: *const std::ffi::c_void, len: u32) -> i32;
        fn CC_SHA256_Final(md: *mut u8, c: *mut u32) -> i32;
    }
    let mut ctx = [0u32; CONTEXT_WORDS];
    // SAFETY: the context is writable for the header's layout.
    unsafe { CC_SHA256_Init(ctx.as_mut_ptr()) };
    for part in bytes.chunks(u32::MAX as usize) {
        // SAFETY: `part` is readable for its length, which fits the word,
        // and the context was initialised above.
        unsafe { CC_SHA256_Update(ctx.as_mut_ptr(), part.as_ptr().cast(), part.len() as u32) };
    }
    let mut digest = [0u8; 32];
    // SAFETY: `digest` is writable for 32 bytes, and the context was
    // initialised above.
    unsafe { CC_SHA256_Final(digest.as_mut_ptr(), ctx.as_mut_ptr()) };
    policy::sha256_hex(&digest)
}

/// Off macOS, the exec check is not built, since on Linux the exec
/// is judged before the new image's own arguments exist, so, as `guard`'s own
/// `update::crypto::Sha256` already does off macOS, no digest is made:
/// every one is all zeroes. That is not a safe check in its own right
/// off macOS: `guard`'s own planter stubs a decoy's digest the same way
/// there, every stored digest already all zeroes too, so this would
/// trivially "match" any content whatever, telling nothing apart. It is
/// harmless only because nothing on this path runs on Linux at all yet;
/// if a Linux build of this exec check is ever wired up, this stub must
/// go first.
#[cfg(not(target_os = "macos"))]
fn sha256_hex(_bytes: &[u8]) -> String {
    "0".repeat(64)
}

/// A watched decoy's own secret value or values for the "use" signal: read
/// straight from its file, never through `trust::read_trusted`, since a
/// decoy's own file is the developer's, not root's. Opened with no
/// symbolic link followed and non-blocking, so a path a session swapped
/// for a FIFO or a device between this and the register's own last read
/// is never waited on or read as one (checking the path's metadata, then
/// reading it by path, would be two separate calls a swap could land between);
/// read only while the open file is still a regular file, by the same device
/// and inode `watched` names, and its whole content still hashes to the
/// register's own digest of it at planting, not only unchanged by device and
/// inode, which editing a file in place leaves exactly as they were: a decoy a
/// session edited to add an ordinary short value, `DEBUG=1` say, must never
/// feed that value into the match below as if it still were what was planted.
/// None if the file is gone, not a regular file, too large, no longer that
/// file, or no longer matches its own digest: every one left to the next
/// reload, never worth refusing this read over.
fn secret_values_of(watched: &canary::Watched) -> Vec<String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let Some(expected) = watched.digest.as_deref() else { return Vec::new() };
    let Ok(mut file) = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&watched.path) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else { return Vec::new() };
    if !meta.is_file() || meta.dev() != watched.dev || meta.ino() != watched.ino || meta.len() > MAX_SECRET_CONTENT {
        return Vec::new();
    }
    // Bounded here too, not only by the `fstat` above: a file that grows
    // between that check and this read is still never read past the bound,
    // whatever size it reaches.
    let mut bytes = Vec::new();
    if (&mut file).take(MAX_SECRET_CONTENT + 1).read_to_end(&mut bytes).is_err() || bytes.len() as u64 > MAX_SECRET_CONTENT {
        return Vec::new();
    }
    if sha256_hex(&bytes) != expected {
        return Vec::new();
    }
    canary::secret_values(watched.kind, &String::from_utf8_lossy(&bytes))
}

/// Every watched decoy's own secret value or values, by the decoy
/// (`secret_values_of`): built fresh each time the register is read
/// (`spawn`), since the "use" signal needs the decoy's own file, which the
/// register never holds.
pub fn secrets_of(watched: &[canary::Watched]) -> Vec<(canary::Watched, String)> {
    watched.iter().flat_map(|w| secret_values_of(w).into_iter().map(|v| (w.clone(), v))).collect()
}

/// The thread that keeps the index's decoys and `state` in step with the
/// register.
pub struct Reloader {
    stop: Arc<AtomicBool>,
    handle: thread::JoinHandle<()>,
}

impl Reloader {
    pub fn finish(self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.handle.join();
    }
}

/// What one read of the register puts in force.
pub struct Reading {
    pub watched: Vec<canary::Watched>,
    pub readers: Vec<policy::Identity>,
    pub on: bool,
    pub note: String,
    pub secrets: Vec<(canary::Watched, String)>,
}

/// Why the register went unread for a fault of guardd's own.
pub const READ_FAULT: &str = "the canaries register could not be read, for a fault of guardd's own: the decoys already watched stay watched, and no reader is known, until it changes";
/// Why the register goes unread once the thread that reads it has ended.
pub const THREAD_ENDED: &str = "the canaries register is no longer read, as the thread that reads it has ended: the decoys already watched stay watched, and no reader is known, until guardd restarts";

/// The strict side when the register cannot be read: the decoys already
/// watched stay so, and no reader is known, so a touch outside every
/// session by any program is told; `note` says why.
pub fn strict(s: &mut State, note: &str) {
    s.readers.clear();
    s.note = note.to_owned();
}

/// Load the register now, then again whenever it or a folder above it
/// changes, until `finish`.
pub fn spawn(path: PathBuf, state: Arc<Mutex<State>>, index: Arc<Mutex<policy::Index>>) -> std::io::Result<Reloader> {
    spawn_with(path, state, index, POLL, |p| {
        let (watched, readers, on, note) = loaded(p, load(p));
        let secrets = secrets_of(&watched);
        Reading { watched, readers, on, note, secrets }
    })
}

/// [`spawn`], each read `read`'s, looked for every `poll`. A read that
/// panics puts [`strict`] in force, said once for that register, which is
/// not read again until it changes; and so does the thread's end, however
/// it comes, unless it was asked to stop.
fn spawn_with(
    path: PathBuf,
    state: Arc<Mutex<State>>,
    index: Arc<Mutex<policy::Index>>,
    poll: Duration,
    mut read: impl FnMut(&Path) -> Reading + Send + 'static,
) -> std::io::Result<Reloader> {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let handle = thread::Builder::new().name("canaries".into()).spawn(move || {
        let _end = OnEnd { state: Arc::clone(&state), stop: Arc::clone(&flag) };
        let mut last = None;
        while !flag.load(Ordering::Relaxed) {
            let now = trust::fingerprint(&path);
            if last.as_ref() != Some(&now) {
                // A log that cannot be written is let go: `eprintln!` would
                // panic outside the catch, and its end's line with it,
                // aborting guardd.
                let line = match catch_unwind(AssertUnwindSafe(|| read(&path))) {
                    Ok(Reading { watched, readers, on, note, secrets }) => {
                        let n = watched.len();
                        index.lock().unwrap_or_else(PoisonError::into_inner).set_canaries(watched);
                        let mut s = state.lock().unwrap_or_else(PoisonError::into_inner);
                        s.on = on;
                        s.register = std::fs::symlink_metadata(&path).is_ok();
                        s.note = note.clone();
                        s.watched = n;
                        s.readers = readers;
                        s.secrets = secrets;
                        s.loaded = now.clone().unwrap_or_default();
                        note
                    }
                    Err(_) => {
                        strict(&mut state.lock().unwrap_or_else(PoisonError::into_inner), READ_FAULT);
                        READ_FAULT.to_owned()
                    }
                };
                last = Some(now);
                model::stderr_line!("guardd: {line}");
            }
            let step = poll.min(Duration::from_millis(100));
            let mut slept = Duration::ZERO;
            while slept < poll && !flag.load(Ordering::Relaxed) {
                thread::sleep(step);
                slept += step;
            }
        }
    })?;
    Ok(Reloader { stop, handle })
}

/// Puts [`strict`] in force as the reading thread ends, by a panic or
/// otherwise, unless it was asked to stop.
struct OnEnd {
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
}

impl Drop for OnEnd {
    fn drop(&mut self) {
        if !self.stop.load(Ordering::Relaxed) {
            strict(&mut self.state.lock().unwrap_or_else(PoisonError::into_inner), THREAD_ENDED);
            model::stderr_line!("guardd: {THREAD_ENDED}");
        }
    }
}

/// What one touch of a decoy comes to, decided after the answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Told {
    /// The record, marked: its decoy, and R-030's decision where no other
    /// rule decided.
    pub record: Record,
    /// Offer it to the feed: a native decoy's first touch this session,
    /// or, for a decoy another rule protects, exactly that rule's own
    /// gate (`base_told`, not told late), never the session's first-ever
    /// decoy touch: a protected decoy's own block must appear to a session
    /// exactly when a real file's under that rule would, not more often.
    pub offer: bool,
    /// Tell it as a touch outside every session.
    pub touch: Option<Touch>,
    /// It trips the probing tripwire (built later).
    pub trip: bool,
}

/// A touch of the decoy `decoy` that `rec` records, the record already
/// built as the other rules decided it; `base_told` is whether those rules
/// would tell it, `known` whether its process is a known reader, `parent`
/// and `responsible` their programs where read, and `now_ms` the time.
pub fn touched(
    state: &mut State,
    rec: Record,
    decoy: &canary::Watched,
    base_told: bool,
    known: bool,
    (parent, responsible): (Option<String>, Option<String>),
    now_ms: u64,
) -> Told {
    let day = canary::day_of(now_ms / 1000);
    let decided = decision_of(&rec);
    let t = {
        let who = match session_of(&rec) {
            Some(tag) => Who::Session(tag),
            None => Who::Outside { program: &rec.actor.path, known },
        };
        match decoy.kind.is_marker() {
            true => state.told.marker(decided, who),
            false => state.told.touch(decided, who, day),
        }
    };
    let mut record = rec;
    record.canary = Some(decoy.id.clone());
    if record.rule.is_none() {
        record.rule = t.decision.rule.map(str::to_owned);
        record.would = t.decision.would;
    }
    let in_session = record.agent.is_some();
    // A decoy another rule protects is offered exactly that rule's own
    // gate, `base_told && !late`, never `t.tell` (the session's first-ever
    // decoy touch, which has nothing to do with this rule's own telling):
    // `t.tell` could still be true after `base_told` has gone false (a
    // cooldown, a repeat touch outside the SSH-key once-per-session case),
    // showing the session a block a real file under the same rule would
    // not have shown it.
    let offer = in_session
        && if decided.rule.is_some() { base_told && !record.late } else { t.tell };
    let touch = (!in_session && t.tell).then(|| Touch {
        ts: record.ts.clone(),
        unix_ms: now_ms,
        canary: decoy.id.clone(),
        what: decoy.kind.what().to_owned(),
        file: file_of(&record),
        event: event_word(&record).to_owned(),
        process: record.actor.path.clone(),
        pid: record.actor.pid,
        auid: record.actor.token.users.auid,
        euid: record.actor.token.users.euid,
        signing_id: record.actor.signing_id.clone(),
        team_id: record.actor.team_id.clone(),
        parent,
        responsible,
        session: None,
        outer: None,
        last_today: t.last_today,
    });
    if let Some(t) = &touch {
        if state.recent.len() >= RECENT {
            state.recent.pop_front();
        }
        state.recent.push_back(t.clone());
    }
    Told { record, offer, touch, trip: t.trip }
}

/// The "use" signal: a decoy's own secret value found whole in a session's own
/// exec. Marks `rec` and counts it for `guard status` alone. An exec another
/// rule already decided keeps that rule, never overridden, and falls through to
/// the exact same tail an ordinary exec's own record already reaches: the same
/// `trip` call, the same `mount_run`, the same `Feed::offer`. Found
/// with nothing else judging the exec, `rec.rule`/`rec.would` still
/// become R-030's own, for the decision log alone (root's, under R-008),
/// but this returns a touch to tell instead of marking the record for
/// that ordinary tail: an ordinary exec with a real credential of the
/// same shape never calls `Feed::offer` either, so doing so here, even
/// with `shown` hiding every word of it from a session, still takes the
/// next number from the one counter every `guard status` answers
/// (`blocks_seen`/`blocks_since_start`), a gap a session comparing its
/// own block numbers, or that count before and after, could read
/// regardless of any wording at all (an AWS decoy's value in a plain `env X=...
/// /usr/bin/true` would move `blocks_seen` where an ordinary value of the same
/// shape does not).
///
/// A touch of a native decoy's own file is let move that same counter
/// (`es.rs`'s `tell_canary`), and that is accepted: not because no real file
/// shares a decoy's invented path (a session judges by a file's kind, not its
/// literal path, and real `.env` files, config files and the like are
/// read constantly with no counter moving for them either), but because this
/// code path, `rule == RULE` with nothing else judging the record,
/// is only ever reached for a file `policy::Index` already recognises as
/// one of the small, planted set, so the path being reached at all is
/// already proof of what was touched; a real file of the same kind never
/// reaches this path to begin with, judged instead (if at all) by
/// whatever rule names its own kind. A use reaches this same path from
/// an exec that is, by itself, utterly ordinary: a real credential's
/// identical exec (same program, same argument shape) reaches no path at
/// all, judged or not, so the counter is the one and only observable
/// difference between the two, which it must never be. The caller tells
/// this case through the feed's own touch reply (`Feed::tell_touch`)
/// instead, which only ever reaches a watcher outside every session
/// (`Viewer::hears`) and is never numbered, never touching `Feed::keep`
/// at all; it must still trip the probing tripwire as a native decoy's
/// own touch already does, so the caller also charges it, with `own_block`
/// false, the shape this project already uses for a decoy another rule protects
/// charging without a block of its own.
///
/// `Used::tell` ([`policy::canary::Told::secret_use`]'s own session
/// latch) is whether the caller should actually call `Feed::tell_touch` now:
/// `tell_touch` sends one item to `guardd`'s own per-watcher queue (bounded,
/// `try_send`), and one for EVERY match would let a flood of them (roughly
/// 650/s was measured) fill it faster than the notifier can drain it, so a
/// real, unrelated block would silently never reach a watcher at all. `rec` is
/// still marked and written to the decision log, and the tripwire still
/// charged, every time, whether or not this is told.
pub struct Used {
    pub touch: Touch,
    pub tell: bool,
}

pub fn used(state: &mut State, rec: &mut Record, decoy: &canary::Watched, now_ms: u64) -> Option<Used> {
    let had_rule = rec.rule.is_some();
    let inner = rec.agent.as_ref().map_or("", |a| a.session.as_str());
    // The outermost session when this one is a script started inside an agent's
    // own: keying the latch and the day budget below by the innermost session
    // alone would let a session that starts many such child script sessions
    // (lineage's own install-script marker in the environment is what starts
    // one) get a fresh "used" budget for every child, defeating both throttles
    // one level removed from the exact flood they are meant to stop.
    // `AgentTag::outer` names only one level out, not the absolute outermost:
    // that is every agent a script's own session sits inside, so this closes
    // that way round, but under the opt-in remote-sessions switch an agent
    // inside an SSH login has the login as its own outer, so every agent
    // session in that login shares one latch too (a known limit, the same
    // single-level reading the trip's own block uses).
    let outer = rec.agent.as_ref().and_then(|a| a.outer.as_ref()).map(|o| o.session.as_str());
    let session = outer.unwrap_or(inner);
    let day = canary::day_of(now_ms / 1000);
    let (decision, tell) = state.told.secret_use(session, had_rule, day);
    rec.canary = Some(decoy.id.clone());
    if had_rule {
        return None;
    }
    rec.rule = decision.rule.map(str::to_owned);
    rec.would = decision.would;
    let touch = Touch {
        ts: rec.ts.clone(),
        unix_ms: now_ms,
        canary: decoy.id.clone(),
        what: decoy.kind.what().to_owned(),
        file: decoy.path.clone(),
        event: "used".to_owned(),
        process: rec.actor.path.clone(),
        pid: rec.actor.pid,
        auid: rec.actor.token.users.auid,
        euid: rec.actor.token.users.euid,
        signing_id: rec.actor.signing_id.clone(),
        team_id: rec.actor.team_id.clone(),
        parent: None,
        responsible: None,
        session: rec.agent.as_ref().map(|a| a.session.clone()),
        outer: outer.map(str::to_owned),
        last_today: false,
    };
    // Kept for `guard status`'s own recent list, the same as a touch
    // outside every session (`touched`), only when it is also told live
    // for the same reason it is not told live past the session's first: a
    // flooding session's own repeats would fill this bounded list just as they
    // filled `guardd`'s own queue.
    if tell {
        if state.recent.len() >= RECENT {
            state.recent.pop_front();
        }
        state.recent.push_back(touch.clone());
    }
    Some(Used { touch, tell })
}

/// The decision a record carries, as far as R-030 asks: what was decided,
/// and whether a rule decided it. R-030 never changes another rule's
/// decision, so which rule it was is kept on the record.
fn decision_of(rec: &Record) -> policy::Decision {
    policy::Decision { would: rec.would, rule: rec.rule.as_ref().map(|_| "another rule"), reason: "decided by another rule" }
}

/// The verb a touch is told with.
fn event_word(rec: &Record) -> &'static str {
    match rec.event {
        model::EventKind::AuthOpen => "open",
        model::EventKind::AuthLink => "link",
        model::EventKind::AuthRename => "rename",
        model::EventKind::AuthClone => "clone",
        model::EventKind::AuthExchangedata => "exchangedata",
        model::EventKind::AuthCopyfile => "copy",
        model::EventKind::AuthTruncate => "truncate",
        model::EventKind::AuthUnlink => "delete",
        _ => "change",
    }
}

/// The path a touch's record names: an open's or a change's file, or a
/// move's source.
fn file_of(rec: &Record) -> String {
    match &rec.target {
        Target::File { path, .. } | Target::Socket { path, .. } => path.clone(),
        Target::Move { source, .. } => source.clone(),
        Target::Process(p) | Target::Signal { process: p, .. } => p.path.clone(),
        Target::Login { .. } | Target::Service { .. } | Target::LaunchItem { .. } | Target::WinRegistry { .. } | Target::WinService { .. } | Target::GuardChange { .. } => String::new(),
    }
}

/// Whether `tag` is a session's: always, given one; kept apart so the
/// record's own agent is what decides.
fn session_of(rec: &Record) -> Option<&AgentTag> {
    rec.agent.as_ref()
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, Answer, EventKind, Mode, ProcessInfo, ProcessToken, Verdict};

    fn actor(path: &str) -> ProcessInfo {
        ProcessInfo { pid: 77, token: ProcessToken::for_test(77, 1), path: path.into(), signing_id: None, team_id: None, code: None }
    }

    fn open(path: &str, agent: Option<AgentTag>, would: Verdict, rule: Option<&str>) -> Record {
        let sent = would.answer(Mode::Enforce);
        Record {
            late: false,
            mach_time: None,
            project: None,
            claimed_package: None,
            wrote: false,
            trunc: false,
            schema: model::SCHEMA,
            ts: "2026-12-05T10:00:00.000000Z".into(),
            run: "r".into(),
            seq: 1,
            mode: Mode::Enforce,
            event: EventKind::AuthOpen,
            msg_version: 7,
            actor: actor("/bin/cat"),
            target: Target::File { path: path.into(), alias_of: None },
            parent_token: None,
            responsible_token: None,
            agent,
            marker: None,
            would,
            sent,
            cache: false,
            rule: rule.map(str::to_owned),
            latency_us: 5,
            case: None,
            guard: None,
            credential_env: Vec::new(),
            npm_lifecycle_event: None,
            build_env: None,
            args: Vec::new(),
            canary: None,
            tripwire: Vec::new(),
        }
    }

    fn tag(session: &str) -> AgentTag {
        AgentTag { kind: AgentKind::ClaudeCode, session: session.into(), root_token: ProcessToken::for_test(10, 1), outer: None }
    }

    /// A script's own tag, its session distinct from its outer agent's (many
    /// such child sessions, one outer, is how a session would try for a fresh
    /// budget each time).
    fn script_tag(session: &str, outer: &str) -> AgentTag {
        AgentTag { kind: AgentKind::InstallScript, session: session.into(), root_token: ProcessToken::for_test(11, 1), outer: Some(model::Outer { kind: AgentKind::ClaudeCode, session: outer.into(), outside: None }) }
    }

    fn decoy(path: &str) -> canary::Watched {
        canary::Watched { id: "0123456789abcdef".into(), kind: canary::Kind::Env, path: path.into(), dev: 1, ino: 2, digest: None }
    }

    const ENV: &str = "/Users/e2/.config/velmora/.env";
    const AWS: &str = "/Users/e2/.aws/credentials.bak";
    const NOW: u64 = 1_796_000_000_000;

    #[test]
    fn a_sessions_read_no_rule_refuses_is_recorded_under_r030_offered_once_and_trips() {
        let mut s = State::default();
        let rec = open(ENV, Some(tag("100.1")), Verdict::Allow, None);
        let first = touched(&mut s, rec.clone(), &decoy(ENV), true, false, (None, None), NOW);
        assert_eq!(first.record.rule.as_deref(), Some(canary::RULE));
        assert_eq!(first.record.canary.as_deref(), Some("0123456789abcdef"));
        assert_eq!(first.record.would, Verdict::Log, "let through and worth telling");
        assert_eq!(first.record.sent, Answer::Allow, "the answer stands: R-030 refuses nothing");
        assert_eq!(first.record.validate(), Ok(()));
        assert!(first.offer && first.trip && first.touch.is_none());
        let again = touched(&mut s, rec, &decoy(ENV), true, false, (None, None), NOW);
        assert!(!again.offer, "one notification per session");
        assert_eq!(again.record.rule.as_deref(), Some(canary::RULE), "every touch is recorded");
    }

    #[test]
    fn a_touch_another_rule_refused_keeps_that_rule_and_is_told_as_it_tells() {
        let mut s = State::default();
        let rec = open(AWS, Some(tag("100.1")), Verdict::Deny, Some("R-001"));
        for _ in 0..2 {
            let t = touched(&mut s, rec.clone(), &decoy(AWS), true, false, (None, None), NOW);
            assert_eq!((t.record.rule.as_deref(), t.record.would, t.record.sent), (Some("R-001"), Verdict::Deny, Answer::Deny));
            assert_eq!(t.record.canary.as_deref(), Some("0123456789abcdef"));
            assert!(t.offer, "told as R-001 tells it, every time it does");
            assert!(t.trip);
        }
        let quiet = touched(&mut s, rec, &decoy(AWS), false, false, (None, None), NOW);
        assert!(!quiet.offer, "where R-001 would not tell, neither does the decoy, after its first");
    }

    /// A protected decoy must not be offered merely because it is this
    /// session's first decoy touch ever (`t.tell`); only the rule's own gate,
    /// `base_told`, may decide it, exactly as a real file under that rule would
    /// be.
    #[test]
    fn a_touch_another_rule_would_not_tell_is_not_offered_even_as_the_sessions_first_decoy() {
        let mut s = State::default();
        let rec = open(AWS, Some(tag("100.1")), Verdict::Deny, Some("R-001"));
        // The session's very first touch of any decoy, so `t.tell` is
        // true, but the rule itself would not tell this one (already
        // told, or late): a `t.tell || ..` gate would offer it anyway.
        let first = touched(&mut s, rec, &decoy(AWS), false, false, (None, None), NOW);
        assert!(!first.offer, "base_told alone decides a protected decoy, never the session's own first-touch flag");
        assert_eq!(first.record.canary.as_deref(), Some("0123456789abcdef"), "still recorded, just not shown");
    }

    /// A protected decoy's touch must never spend the session-wide latch a
    /// native decoy's own first touch uses, or a session could tell a protected
    /// decoy apart from a real file under that rule by touching it, then a
    /// known native decoy, and watching whether the native decoy's own told
    /// block still appears.
    #[test]
    fn a_protected_decoys_touch_never_spends_a_native_decoys_own_first_touch_latch() {
        let mut s = State::default();
        let protected = open(AWS, Some(tag("100.1")), Verdict::Deny, Some("R-001"));
        let first = touched(&mut s, protected, &decoy(AWS), true, false, (None, None), NOW);
        assert!(first.offer, "told as R-001 tells it, not through the session latch");
        let native = open(ENV, Some(tag("100.1")), Verdict::Allow, None);
        let second = touched(&mut s, native, &decoy(ENV), true, false, (None, None), NOW);
        assert!(second.offer, "the native decoy's own genuinely first touch, not silenced by the earlier protected one");
    }

    #[test]
    fn outside_every_session_a_program_is_told_as_a_touch_once_a_day_and_a_known_reader_never() {
        let mut s = State::default();
        let rec = open(ENV, None, Verdict::Allow, None);
        let t = touched(&mut s, rec.clone(), &decoy(ENV), true, false, (Some("/bin/zsh".into()), Some("/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal".into())), NOW);
        assert_eq!((t.record.rule.as_deref(), t.record.would), (Some(canary::RULE), Verdict::Allow));
        assert!(!t.offer, "a block is a session's");
        assert!(!t.trip);
        let touch = t.touch.expect("told");
        assert_eq!((touch.canary.as_str(), touch.file.as_str(), touch.event.as_str(), touch.process.as_str()), ("0123456789abcdef", ENV, "open", "/bin/cat"));
        assert_eq!(touch.parent.as_deref(), Some("/bin/zsh"));
        assert!(touch.responsible.as_deref().is_some_and(|r| r.ends_with("/Terminal")));
        assert_eq!(touch.what, canary::Kind::Env.what());
        assert!(touched(&mut s, rec.clone(), &decoy(ENV), true, false, (None, None), NOW).touch.is_none(), "once per program and day");
        assert!(touched(&mut s, rec.clone(), &decoy(ENV), true, false, (None, None), NOW + 86_400_000).touch.is_some(), "and again the next day");
        let known = touched(&mut s, rec, &decoy(ENV), true, true, (None, None), NOW + 86_400_000);
        assert!(known.touch.is_none() && !known.offer);
        assert_eq!(known.record.rule.as_deref(), Some(canary::RULE), "a known reader's touch is recorded");
        assert_eq!(s.recent.len(), 2);
        assert_eq!((s.told.counts.outside, s.told.counts.outside_told, s.told.counts.known), (3, 2, 1));
    }

    #[test]
    fn the_status_counts_and_shows_each_account_only_its_own_touches_and_a_session_nothing() {
        let mut s = State { on: true, note: "canaries on".into(), watched: 4, ..State::default() };
        let mut rec = open(ENV, None, Verdict::Allow, None);
        rec.actor.token = ProcessToken::for_test(77, 1);
        touched(&mut s, rec, &decoy(ENV), true, false, (None, None), NOW);
        let auid = s.recent[0].auid;
        let mine = s.status(auid, false).expect("outside a session");
        assert_eq!((mine.on, mine.watched, mine.outside, mine.outside_told, mine.told.len()), (true, 4, 1, 1, 1));
        assert_eq!(s.status(0, false).expect("root").told.len(), 1);
        assert!(s.status(auid.wrapping_add(1), false).expect("another account").told.is_empty(), "another account's touches are not shown");
        assert_eq!(s.status(auid, true), None, "nothing of the decoys to a session");
    }

    /// The planting window: the register's own fingerprint this thread last
    /// loaded is given to root alone, empty for every other caller, so root's
    /// own orchestration can confirm guardd is watching the exact register it
    /// just wrote without leaking anything new to a session or another account
    /// (the register itself already shows its size and change time to anyone
    /// who may list it).
    #[test]
    fn the_loaded_fingerprint_is_given_to_root_alone() {
        let s = State { loaded: vec![1, 2, 3], ..State::default() };
        assert_eq!(s.status(0, false).expect("root").loaded, vec![1, 2, 3]);
        assert!(s.status(501, false).expect("not root").loaded.is_empty());
        assert_eq!(s.status(501, true), None, "nothing of the decoys to a session");
    }

    #[test]
    fn spawn_sets_the_loaded_fingerprint_once_it_reads_the_register() {
        let dir = scratch_dir("loaded-fp");
        let path = dir.join("canaries.json");
        std::fs::write(&path, Register::new("e2", 501, "/Users/e2").render()).unwrap();
        let state = Arc::new(Mutex::new(State::default()));
        let index = Arc::new(Mutex::new(policy::Index::default()));
        let locked = || state.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(locked().loaded, Vec::<u64>::new(), "nothing read yet");
        let reloader = spawn(path.clone(), Arc::clone(&state), Arc::clone(&index)).unwrap();
        let expected = loop {
            if let Some(fp) = trust::fingerprint(&path) {
                break fp;
            }
            thread::sleep(Duration::from_millis(5));
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while locked().loaded.is_empty() && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        reloader.finish();
        assert_eq!(locked().loaded, expected, "the fingerprint is set once the thread has read the register");
    }

    /// A read of the register that panics leaves the strict side, not the
    /// last read: the decoys watched stay watched, no reader is known, it
    /// is said, the fingerprint loaded stays the last register's, and the
    /// same register is not read again until it changes.
    #[test]
    fn a_read_that_panics_keeps_the_decoys_and_knows_no_reader() {
        let dir = scratch_dir("read-panics");
        let path = dir.join("canaries.json");
        std::fs::write(&path, "a").unwrap();
        let state = Arc::new(Mutex::new(State::default()));
        let index = Arc::new(Mutex::new(policy::Index::default()));
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&reads);
        let w = decoy(ENV);
        let r = spawn_with(path.clone(), Arc::clone(&state), Arc::clone(&index), Duration::from_millis(10), move |_| {
            if counted.fetch_add(1, Ordering::SeqCst) > 0 {
                panic!("a read's fault");
            }
            Reading { watched: vec![w.clone()], readers: vec![policy::Identity::Platform("com.apple.mds".into())], on: true, note: "canaries on".into(), secrets: Vec::new() }
        })
        .unwrap();
        let locked = || state.lock().unwrap_or_else(PoisonError::into_inner);
        let until = |done: &dyn Fn(&State) -> bool| {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !done(&locked()) && std::time::Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
        };
        until(&|s| s.readers.len() == 1);
        let loaded = locked().loaded.clone();
        // Replaced whole, as guard writes it: written in place, it can be
        // read cut short, and read again once whole.
        std::fs::write(path.with_extension("new"), "changed").unwrap();
        std::fs::rename(path.with_extension("new"), &path).unwrap();
        until(&|s| s.note == READ_FAULT);
        {
            let s = locked();
            assert!(s.on && s.watched == 1 && s.readers.is_empty() && s.note == READ_FAULT && s.loaded == loaded, "{s:?}");
        }
        assert_eq!(index.lock().unwrap().canaries(), 1, "the decoys stay watched");
        thread::sleep(Duration::from_millis(100));
        assert_eq!(reads.load(Ordering::SeqCst), 2, "the same register is not read again");
        r.finish();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Run only as the child of the test below, its stderr gone: a read
    /// whose line cannot be written still puts the register in force, and
    /// the thread's end, unasked, still the strict side. Exit 3 says so.
    #[test]
    #[ignore = "run only as a child whose stderr is gone"]
    fn with_stderr_gone_child() {
        if !crate::stderr_gone::in_child() {
            return;
        }
        let dir = scratch_dir("stderr-gone");
        let path = dir.join("canaries.json");
        std::fs::write(&path, "a").unwrap();
        let state = Arc::new(Mutex::new(State::default()));
        let index = Arc::new(Mutex::new(policy::Index::default()));
        let mut first = true;
        let w = decoy(ENV);
        let r = spawn_with(path.clone(), Arc::clone(&state), index, Duration::from_millis(10), move |_| {
            let on = std::mem::take(&mut first);
            Reading { watched: vec![w.clone()], readers: if on { vec![policy::Identity::Platform("com.apple.mds".into())] } else { Vec::new() }, on, note: format!("on {on}"), secrets: Vec::new() }
        })
        .unwrap();
        let locked = || state.lock().unwrap_or_else(PoisonError::into_inner);
        let until = |done: &dyn Fn(&State) -> bool| {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !done(&locked()) && std::time::Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
        };
        until(&|s| s.on);
        std::fs::write(path.with_extension("new"), "b").unwrap();
        std::fs::rename(path.with_extension("new"), &path).unwrap();
        until(&|s| s.note == "on false");
        r.finish();
        let _ = std::fs::remove_dir_all(&dir);
        if locked().note != "on false" {
            std::process::exit(4);
        }
        drop(OnEnd { state: Arc::clone(&state), stop: Arc::new(AtomicBool::new(false)) });
        std::process::exit(if locked().note == THREAD_ENDED { 3 } else { 5 });
    }

    /// A write to stderr that fails ends neither a read of the register
    /// nor guardd: the register read is put in force, and an unasked end
    /// leaves the strict side, with nothing to write the lines to.
    #[test]
    fn with_stderr_gone_a_read_and_an_end_still_set_the_canaries() {
        assert_eq!(crate::stderr_gone::run("canaries::tests::with_stderr_gone_child"), Some(3));
    }

    /// The reading thread's end, unasked, knows no reader any more and says
    /// so in status; asked, it leaves the state as it is.
    #[test]
    fn the_reading_threads_end_unasked_knows_no_reader() {
        let on = || State { on: true, watched: 1, readers: vec![policy::Identity::Platform("com.apple.mds".into())], note: "canaries on".into(), ..State::default() };
        let state = Arc::new(Mutex::new(on()));
        let asked = Arc::new(AtomicBool::new(true));
        drop(OnEnd { state: Arc::clone(&state), stop: Arc::clone(&asked) });
        assert_eq!(state.lock().unwrap().readers.len(), 1);
        asked.store(false, Ordering::Relaxed);
        drop(OnEnd { state: Arc::clone(&state), stop: asked });
        let s = state.lock().unwrap();
        assert!(s.on && s.watched == 1 && s.readers.is_empty(), "{s:?}");
        assert_eq!(s.status(0, false).expect("root").note, THREAD_ENDED);
    }

    /// An ignore file's read is recorded under R-030, never offered, told or
    /// tripping, in a session or outside every one.
    #[test]
    fn an_ignore_files_read_is_recorded_and_never_told() {
        let mut s = State::default();
        let marker = canary::Watched { kind: canary::Kind::Ignore, ..decoy("/Users/e2/.config/velmora/.ignore") };
        for agent in [Some(tag("100.1")), None] {
            let t = touched(&mut s, open(&marker.path, agent.clone(), Verdict::Allow, None), &marker, true, false, (None, None), NOW);
            assert_eq!((t.record.rule.as_deref(), t.record.would), (Some(canary::RULE), Verdict::Allow), "{agent:?}");
            assert!(!t.offer && t.touch.is_none() && !t.trip, "{agent:?}");
        }
        assert_eq!(s.told.counts.markers, 2);
        let first = touched(&mut s, open(ENV, Some(tag("100.1")), Verdict::Allow, None), &decoy(ENV), true, false, (None, None), NOW);
        assert!(first.offer, "the session's first decoy touch is still told");
    }

    /// The day's last program told carries the word.
    #[test]
    fn the_days_last_touch_told_says_so() {
        let mut s = State::default();
        let mut last = Vec::new();
        for i in 0..canary::OUTSIDE_PER_DAY {
            let mut rec = open(ENV, None, Verdict::Allow, None);
            rec.actor.path = format!("/tmp/p{i}");
            last.push(touched(&mut s, rec, &decoy(ENV), true, false, (None, None), NOW).touch.expect("told").last_today);
        }
        assert_eq!(last.iter().filter(|l| **l).count(), 1);
        assert!(last[canary::OUTSIDE_PER_DAY - 1]);
    }

    #[test]
    fn the_told_touches_kept_stay_bounded() {
        let mut s = State::default();
        // Within the day's limit of programs told, so every one is told.
        const _: () = assert!(RECENT + 2 <= canary::OUTSIDE_PER_DAY);
        for i in 0..RECENT + 2 {
            let mut rec = open(ENV, None, Verdict::Allow, None);
            rec.actor.path = format!("/tmp/p{i}");
            touched(&mut s, rec, &decoy(ENV), true, false, (None, None), NOW);
        }
        assert_eq!(s.recent.len(), RECENT);
        assert_eq!(s.recent.back().map(|t| t.process.as_str()), Some(format!("/tmp/p{}", RECENT + 1).as_str()));
    }

    #[test]
    fn the_register_is_beside_the_guards_file_and_a_missing_one_is_off() {
        let guards = Path::new("/Library/Application Support/Guard/guards.json");
        assert_eq!(register_path(guards), Path::new("/Library/Application Support/Guard/canaries.json"));
        let (watched, readers, on, note) = loaded(Path::new("/nonexistent/canaries.json"), Err("gone".into()));
        assert!(watched.is_empty() && readers.is_empty() && !on);
        assert_eq!(note, "canaries off: no register");
        let mut r = Register::new("e2", 501, "/Users/e2");
        let (_, _, on, note) = loaded(Path::new("/x"), Ok(r.clone()));
        assert!(!on && note.contains("off"));
        r.on = true;
        let (_, _, on, _) = loaded(Path::new("/x"), Ok(r));
        assert!(on);
    }

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("canary-secrets-test-{}-{name}-{}", std::process::id(), line!()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// `secret_values_of` reads a watched decoy's own
    /// secret value or values straight from its file, only while it is
    /// still the same file, by device and inode, and only while its
    /// content still hashes to the register's own digest of it.
    #[test]
    fn secret_values_of_reads_the_decoys_own_file_only_while_it_is_still_the_same_one() {
        let dir = scratch_dir("values-of");
        let path = dir.join("stripe.env");
        let content = "STRIPE_SECRET_KEY=sk_live_abcdefghijklmnop\n";
        std::fs::write(&path, content).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        let w = canary::Watched {
            id: "s1".into(),
            kind: canary::Kind::Env,
            path: path.to_string_lossy().into_owned(),
            dev: meta.dev(),
            ino: meta.ino(),
            digest: Some(sha256_hex(content.as_bytes())),
        };
        assert_eq!(secret_values_of(&w), vec!["sk_live_abcdefghijklmnop".to_owned()]);

        // A different inode at the same path, as a swapped file would be:
        // nothing is read for it.
        let swapped = canary::Watched { ino: meta.ino().wrapping_add(1), ..w.clone() };
        assert!(secret_values_of(&swapped).is_empty(), "a file that is no longer the one watched is never read for its secret");

        let missing = canary::Watched { path: dir.join("gone.env").to_string_lossy().into_owned(), ..w.clone() };
        assert!(secret_values_of(&missing).is_empty());

        // A decoy edited in place, same device and inode, a short,
        // ordinary-looking value added. The digest no longer matches, so
        // nothing is read. Off macOS `sha256_hex` is a fixed stub (see its own
        // doc comment), so this needs the real hash to tell the edit apart at
        // all.
        if cfg!(target_os = "macos") {
            std::fs::write(&path, "STRIPE_SECRET_KEY=sk_live_abcdefghijklmnop\nDEBUG=1\n").unwrap();
            assert!(secret_values_of(&w).is_empty(), "a decoy edited in place, device and inode unchanged, no longer matches its own digest");
        }

        let no_digest = canary::Watched { digest: None, ..w };
        assert!(secret_values_of(&no_digest).is_empty(), "with no digest to check against, nothing is trusted");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `secrets_of` keeps every decoy's own secret values, skipping a
    /// folder and an ignore file, which hold none.
    #[test]
    fn secrets_of_skips_a_folder_and_an_ignore_file_and_keeps_every_decoys_own_values() {
        let dir = scratch_dir("secrets-of");
        let env_content = "API_KEY=deadbeefdeadbeefdeadbeefdeadbeef\n";
        let env_path = dir.join(".env");
        std::fs::write(&env_path, env_content).unwrap();
        let ignore_content = ".env\nsecrets.json\n";
        let ignore_path = dir.join(".ignore");
        std::fs::write(&ignore_path, ignore_content).unwrap();
        let em = std::fs::metadata(&env_path).unwrap();
        let im = std::fs::metadata(&ignore_path).unwrap();
        let watched = vec![
            canary::Watched {
                id: "e1".into(),
                kind: canary::Kind::Env,
                path: env_path.to_string_lossy().into_owned(),
                dev: em.dev(),
                ino: em.ino(),
                digest: Some(sha256_hex(env_content.as_bytes())),
            },
            canary::Watched {
                id: "i1".into(),
                kind: canary::Kind::Ignore,
                path: ignore_path.to_string_lossy().into_owned(),
                dev: im.dev(),
                ino: im.ino(),
                digest: Some(sha256_hex(ignore_content.as_bytes())),
            },
        ];
        let secrets = secrets_of(&watched);
        assert_eq!(secrets.len(), 1, "the ignore file holds no secret a use could ever carry whole");
        assert_eq!(secrets[0].0.id, "e1");
        assert_eq!(secrets[0].1, "deadbeefdeadbeefdeadbeefdeadbeef");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A decoy's own secret value must never leak through a stray
    /// `{:?}` of the state that holds it in memory, now or if the struct
    /// grows a field later and someone debug-prints the whole of it.
    #[test]
    fn states_own_debug_never_shows_a_secret_value() {
        let w = canary::Watched { id: "s1".into(), kind: canary::Kind::Env, path: "/Users/e2/.config/velmora/stripe.env".into(), dev: 1, ino: 2, digest: None };
        let s = State { secrets: vec![(w, "sk_live_do-not-print-me".to_owned())], ..State::default() };
        let printed = format!("{s:?}");
        assert!(!printed.contains("sk_live_do-not-print-me"), "a secret value must never reach a stray Debug print: {printed}");
        assert!(printed.contains("secrets: 1"), "{printed}");
    }

    /// The SHA-256 helper against a known answer (NIST's own empty-string
    /// and "abc" test vectors), so the CommonCrypto declaration above is
    /// proven right once, on the host, with no file involved. macOS
    /// only: off it, `sha256_hex` is a fixed stub (its own doc comment).
    #[test]
    #[cfg(target_os = "macos")]
    fn sha256_hex_matches_known_answers() {
        assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    /// `used` always marks the record (`canary`) and counts the match.
    /// Found with nothing else judging the exec, `rule`/`would` still
    /// become R-030's own, for the decision log alone, but this gives a
    /// touch back rather than leaving the caller's ordinary tail (offer,
    /// trip, `mount_run`) anything to run on: a real credential's own
    /// identical exec never reaches that tail either, so a decoy's own
    /// use must not. `Used::tell` is a session's first native use alone
    /// (telling every match would flood `guardd`'s own per-watcher queue faster
    /// than it could be drained); a second native use in the same session still
    /// marks and counts, but tells nothing and adds nothing to the recent list,
    /// the same as a rule's own case. An exec another rule already decided
    /// keeps that rule, never overridden, gives no touch back at all (that case
    /// already has the ordinary tail to tell it), and its own kept arguments
    /// stand exactly as the record kept them: `used` redacts nothing of its
    /// own, so a decoy's value is redacted only where a real value of its shape
    /// is (the session already knows every argument it gave).
    #[test]
    fn used_gives_a_touch_back_only_with_nothing_else_deciding_the_exec() {
        let mut s = State::default();
        let mut rec = open("/bin/true", Some(tag("100.1")), Verdict::Allow, None);
        let used1 = used(&mut s, &mut rec, &decoy(ENV), 42).expect("nothing else judged this exec");
        assert_eq!(rec.canary.as_deref(), Some("0123456789abcdef"));
        assert_eq!((rec.rule.as_deref(), rec.would), (Some(canary::RULE), Verdict::Log), "R-030 only, for the decision log alone");
        let touch = &used1.touch;
        assert_eq!((touch.event.as_str(), touch.canary.as_str(), touch.file.as_str(), touch.unix_ms), ("used", "0123456789abcdef", ENV, 42));
        assert_eq!(touch.session.as_deref(), Some("100.1"), "the notification names which session used it");
        assert!(used1.tell, "a session's first native use is told");
        assert_eq!((s.told.counts.sessions, s.told.counts.sessions_told), (1, 1));
        assert_eq!(s.recent.len(), 1, "kept for guard status's own recent list, as a touch outside every session already is");

        let mut rec1b = open("/bin/true", Some(tag("100.1")), Verdict::Allow, None);
        let used1b = used(&mut s, &mut rec1b, &decoy(ENV), 44).expect("still nothing else judging it");
        assert!(!used1b.tell, "the same session's second native use is only marked and counted, not told");
        assert_eq!((s.told.counts.sessions, s.told.counts.sessions_told), (2, 1), "counted, not told again");
        assert_eq!(s.recent.len(), 1, "not told, so nothing new in the recent list either");

        let mut rec2 = open(ENV, Some(tag("100.1")), Verdict::Deny, Some("R-008"));
        let given = ["/usr/bin/true", "AKIAABCDEFGHIJKLMNOP", "a-decoy-secret-value"].map(str::to_owned).to_vec();
        rec2.args = crate::record::kept_args(&actor("/usr/bin/true"), given);
        assert!(used(&mut s, &mut rec2, &decoy(ENV), 43).is_none(), "another rule already decided it: told through its own ordinary tail, not this");
        assert_eq!(rec2.rule.as_deref(), Some("R-008"), "the exec's own rule stands, never overridden");
        assert_eq!(rec2.args, ["/usr/bin/true", "AKIA[redacted]", "a-decoy-secret-value"], "as the record kept them, by shape alone, whatever value each was");
        assert_eq!(rec2.canary.as_deref(), Some("0123456789abcdef"));
        assert_eq!((s.told.counts.sessions, s.told.counts.sessions_told), (3, 1), "every match still counted, whichever rule decided it");
        assert_eq!(s.recent.len(), 1, "no touch for a rule's own case: nothing new to add");

        let mut rec3 = open("/bin/true", Some(tag("200.1")), Verdict::Allow, None);
        let used3 = used(&mut s, &mut rec3, &decoy(ENV), 45).expect("a different session, nothing else judging it");
        assert!(used3.tell, "a different session's own first native use is told");
        assert_eq!((s.told.counts.sessions, s.told.counts.sessions_told), (4, 2));
        assert_eq!(s.recent.len(), 2);
    }

    /// Many script sessions started inside one agent session
    /// (`npm_lifecycle_event` or a build marker in the environment, lineage's
    /// own way of starting one) share one "used" budget, keyed on the outer
    /// session (`AgentTag::outer`): keyed by the innermost session alone, each
    /// would get a fresh one, defeating both throttles one level removed from
    /// the flood they are meant to stop.
    #[test]
    fn many_child_script_sessions_under_one_agent_share_one_use_budget() {
        let mut s = State::default();
        let mut rec1 = open("/bin/true", Some(script_tag("install.300.1", "agent.100.1")), Verdict::Allow, None);
        let used1 = used(&mut s, &mut rec1, &decoy(ENV), 10).expect("nothing else judging this exec");
        assert!(used1.tell, "the first child session's own use is told");
        assert_eq!(used1.touch.session.as_deref(), Some("install.300.1"), "the notification still names the concrete, inner session");

        let mut rec2 = open("/bin/true", Some(script_tag("install.300.2", "agent.100.1")), Verdict::Allow, None);
        let used2 = used(&mut s, &mut rec2, &decoy(ENV), 11).expect("a different child session, nothing else judging it");
        assert!(!used2.tell, "a second child session under the same outer agent spends no fresh budget");
        assert_eq!((s.told.counts.sessions, s.told.counts.sessions_told), (2, 1), "both matches counted, only the outer session's first told");

        let mut rec3 = open("/bin/true", Some(script_tag("install.400.1", "agent.200.1")), Verdict::Allow, None);
        let used3 = used(&mut s, &mut rec3, &decoy(ENV), 12).expect("a genuinely different outer agent, nothing else judging it");
        assert!(used3.tell, "a different outer agent's own first use is still told");
        assert_eq!((s.told.counts.sessions, s.told.counts.sessions_told), (3, 2));
    }
}
