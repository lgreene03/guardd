//! Each block, and each told change, as one line in macOS's unified log,
//! under the subsystem [`SUBSYSTEM`] and the category [`CATEGORY`], so a
//! team's log collector can take them in without reading Guard's root-only
//! files. Off unless the configuration sets `forward_blocks`
//! (`guard-setup install --forward-blocks`).
//!
//! The subsystem is not an identity. Any process on the Mac, one in an
//! agent session among them, can log under the same subsystem and
//! category, and write lines just like these. So a collector must also
//! match the sender: the unified log's `processImagePath` and
//! `senderImagePath`, which macOS fills in from the process that logged,
//! not from the line, must both be the path `guardd` runs from: [`GUARDD_PATH`]
//! where it was installed before slots, and its slot's program
//! (`control::slot::program`) where it runs in one. `guardd` says which at its start.
//! A line from any other sender is not Guard's, whatever it holds.
//!
//! Lines are written on a thread of their own, the forwarder's
//! ([`Forwarder`]). The block history's writer thread makes each block's
//! line after the history's own and hands it on ([`Forwarder::tap`],
//! `dlog::Tap`) through a bounded queue of [`QUEUE`], never waiting: a line
//! the queue has no room for is dropped and counted. So a slow or stalled
//! unified log never holds a decision or the block history, and `guardd`'s
//! exit waits for the forwarder at most [`FINISH_WAIT`]. A block the
//! history's own queue drops is not forwarded either. `guardd` says at its
//! exit how many each step lost.
//!
//! A rate limit ([`Limit`]) holds back block lines past a burst. Each line
//! held back is counted, never waited for, and each run of them is summed
//! up in one line of `guardd`'s own, with the first and last number held
//! back. `guardd` writes one more line of its own when forwarding starts,
//! once a run, so a collector can tell a run that forwards and makes no
//! blocks from one that does not forward.
//!
//! A line is one JSON object, its keys always in the same order ([`line`]).
//! A block's line holds the block's number, time, rule, outcome and event,
//! the session's kind and name, the program's path and the file's path, and
//! never a file's contents, an argument or an environment value. Every
//! value is written out so that no line can be broken or forged, whatever a
//! program named its files: a quotation mark, a backslash, every control
//! character (line breaks among them), every white space but the plain
//! space, every character `guard`'s words drop as invisible (format
//! characters, the bidirectional controls among them, variation selectors
//! and the Mongolian vowel separator), and the lookalike slashes and
//! invisible fillers in [`LOOKALIKE`] become JSON escapes. So a line is one
//! line of text, and reads back to the values it was made from. Strong
//! right-to-left letters, and lookalikes and fillers not on those lists,
//! are left as they are, so a person reading a line can still be misled.
//! Each value is cut to a set length, a path keeping its start and its end,
//! so a line always fits the unified log's limit on one message: "Log
//! messages have a 1024-byte encoded size limit" (os_log(5)). A cut value
//! must not be matched on its end alone: the session chose the file's name.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use control::protocol::{Block, Outcome};

use crate::record::kind_name;

/// The subsystem every line is logged under, as `os_log_create` names one.
/// Not an identity: any process can log under it.
pub const SUBSYSTEM: &str = "local.guard";
/// The category every line is logged under.
pub const CATEGORY: &str = "blocks";
/// Where `guard-setup` installs `guardd` before slots: a path a collector
/// matches the unified log's `processImagePath` and `senderImagePath` to, so
/// that it takes `guardd`'s lines alone. A daemon in a slot runs from its
/// slot's program instead ([`sender_path`]).
pub const GUARDD_PATH: &str = "/Library/Application Support/Guard/bin/guardd";

/// The path the unified log will name as the sender of this daemon's lines:
/// the program it runs, as the kernel names it, or [`GUARDD_PATH`] where that
/// cannot be read.
pub fn sender_path(exe: std::io::Result<std::path::PathBuf>) -> String {
    exe.map_or_else(|_| GUARDD_PATH.to_owned(), |p| p.to_string_lossy().into_owned())
}
/// The line's format, written first in every line. It changes when a key
/// changes meaning.
pub const SCHEMA: u32 = 1;
/// The most bytes of a path a line keeps, escapes included.
pub const PATH_BYTES: usize = 160;
/// The most bytes of any other value a line keeps, escapes included.
pub const TEXT_BYTES: usize = 40;
/// The longest a line can be: room is left under the unified log's 1,024
/// bytes for what the log adds to a message. How much that is was not
/// measured, so the margin is a choice.
pub const MAX_LINE: usize = 900;
/// What stands for the part of a value cut away.
const CUT: &str = "…";
/// Lines queued for the forwarder's thread before one is dropped.
pub const QUEUE: usize = 1024;
/// How long `guardd`'s exit waits for the forwarder to write what is
/// queued, before it leaves the thread behind.
pub const FINISH_WAIT: Duration = Duration::from_secs(2);
/// How long a run of lines held back waits for another line before it is
/// summed up anyway.
const QUIET: Duration = Duration::from_secs(1);

/// The rate limit on block lines: `burst` at once, then `per_second` a
/// second. `guardd`'s own lines are never held back.
#[derive(Clone, Copy, Debug)]
pub struct Limit {
    pub burst: u32,
    pub per_second: u32,
}

impl Limit {
    /// `guardd`'s limit: 100 lines at once, then 10 a second, so 36,000 an
    /// hour. The numbers are a choice, not a measurement.
    pub const DEFAULT: Limit = Limit { burst: 100, per_second: 10 };
}

/// Where forwarded lines go: the unified log in `guardd`, a list in tests,
/// so no test writes to the Mac's own log.
pub trait SystemLog: Send {
    fn write(&mut self, line: &str);
}

/// What the forwarder's queue carries.
enum Item {
    /// A block's number and its line, which the rate limit may hold back.
    Block(u64, String),
    /// One of `guardd`'s own lines, never held back.
    Note(String),
}

/// What the forwarder counts, shared with its thread. Each counts block
/// lines.
#[derive(Default)]
struct Counts {
    /// Taken by the queue.
    queued: AtomicU64,
    /// Written to the system log.
    written: AtomicU64,
    /// Held back by the rate limit.
    suppressed: AtomicU64,
    /// Not taken by the full queue.
    dropped: AtomicU64,
}

/// What the forwarder did with block lines over its life.
#[derive(Debug, PartialEq, Eq)]
pub struct Stats {
    /// Written to the system log.
    pub written: u64,
    /// Held back by the rate limit, each counted in a summary line.
    pub suppressed: u64,
    /// Not taken by the full queue.
    pub dropped: u64,
    /// Queued but neither written nor held back when the wait ended: none
    /// when the thread finished.
    pub left: u64,
    /// Whether the thread finished within the wait.
    pub finished: bool,
}

/// The thread that writes lines to the system log, and its queue. Dropped
/// without [`Forwarder::finish`], it closes its end of the queue and leaves
/// the thread to end on its own.
pub struct Forwarder {
    tx: Option<SyncSender<Item>>,
    counts: Arc<Counts>,
    /// Closed when the thread ends, however it ends.
    done: Receiver<()>,
    handle: Option<JoinHandle<()>>,
}

impl Forwarder {
    /// Start the thread, writing to `log`, block lines held to `limit`.
    pub fn spawn(log: Box<dyn SystemLog>, limit: Limit) -> io::Result<Forwarder> {
        Forwarder::spawn_queued(log, limit, QUEUE)
    }

    /// As `spawn`, with a queue of `queue` lines.
    fn spawn_queued(mut log: Box<dyn SystemLog>, limit: Limit, queue: usize) -> io::Result<Forwarder> {
        let (tx, rx) = mpsc::sync_channel(queue);
        let (ended, done) = mpsc::channel::<()>();
        let counts = Arc::new(Counts::default());
        let theirs = Arc::clone(&counts);
        let handle = thread::Builder::new().name("guardd-forward".into()).spawn(move || {
            // Dropped as the thread ends, a panic included, which closes `done`.
            let _ended = ended;
            forward_loop(log.as_mut(), &rx, limit, &theirs, Instant::now);
        })?;
        Ok(Forwarder {
            tx: Some(tx),
            counts,
            done,
            handle: Some(handle),
        })
    }

    /// Queue `guardd`'s line for the start of run `run` ([`start_line`]),
    /// before any block's.
    pub fn started(&self, run: &str, version: &str) {
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(Item::Note(start_line(run, version)));
        }
    }

    /// The block history writer's tap: each block's [`line`], made on the
    /// history's writer thread and handed to the forwarder's queue without
    /// waiting. A line the queue has no room for is dropped and counted.
    pub fn tap(&self) -> dlog::Tap<Block> {
        let tx = self.tx.clone();
        let counts = Arc::clone(&self.counts);
        Box::new(move |b: &Block| {
            let taken = tx.as_ref().is_some_and(|tx| tx.try_send(Item::Block(b.seq, line(b))).is_ok());
            let count = if taken { &counts.queued } else { &counts.dropped };
            count.fetch_add(1, Ordering::Relaxed);
        })
    }

    /// Close the queue and wait at most `wait` for the thread to write what
    /// is queued. A thread still writing then, held by a stalled unified
    /// log, is left behind, never waited for. Called once the history's
    /// writer has finished, so its tap's end of the queue is closed too.
    pub fn finish(mut self, wait: Duration) -> Stats {
        self.tx.take();
        let finished = !matches!(self.done.recv_timeout(wait), Err(RecvTimeoutError::Timeout));
        let handle = self.handle.take();
        if finished && let Some(h) = handle {
            let _ = h.join();
        }
        let load = |n: &AtomicU64| n.load(Ordering::Relaxed);
        let c = &self.counts;
        let (written, suppressed) = (load(&c.written), load(&c.suppressed));
        Stats {
            written,
            suppressed,
            dropped: load(&c.dropped),
            left: load(&c.queued).saturating_sub(written + suppressed),
            finished,
        }
    }
}

/// The forwarder for a configuration's `forward_blocks`: none when it is
/// off, so nothing is opened and no thread started; when on, one that
/// writes to the log `open` gives, held to [`Limit::DEFAULT`].
pub fn chosen(on: bool, open: impl FnOnce() -> Box<dyn SystemLog>) -> Option<io::Result<Forwarder>> {
    on.then(|| Forwarder::spawn(open(), Limit::DEFAULT))
}

/// The forwarder's thread: each line from `rx` to `log`, in order, block
/// lines held to `limit` by the clock `now`, until the queue closes.
fn forward_loop(log: &mut dyn SystemLog, rx: &Receiver<Item>, limit: Limit, counts: &Counts, mut now: impl FnMut() -> Instant) {
    let mut bucket = Bucket::new(limit, now());
    let mut held = HeldBack::default();
    loop {
        let item = if held.count == 0 {
            rx.recv().ok()
        } else {
            match rx.recv_timeout(QUIET) {
                Ok(item) => Some(item),
                Err(RecvTimeoutError::Timeout) => {
                    log.write(&held.summary());
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => None,
            }
        };
        let Some(item) = item else { break };
        match item {
            Item::Note(text) => log.write(&text),
            Item::Block(seq, text) => {
                if !bucket.take(now()) {
                    held.add(seq);
                    counts.suppressed.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if held.count > 0 {
                    log.write(&held.summary());
                }
                log.write(&text);
                counts.written.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    if held.count > 0 {
        log.write(&held.summary());
    }
}

/// A token bucket: [`Limit::burst`] tokens at most, one more each
/// `1 / per_second` of a second, one taken for each line let through.
/// Counted in billionths of a token, so the sums are exact.
struct Bucket {
    held: u128,
    most: u128,
    per_second: u128,
    last: Instant,
}

const TOKEN: u128 = 1_000_000_000;

impl Bucket {
    fn new(limit: Limit, now: Instant) -> Bucket {
        let most = u128::from(limit.burst) * TOKEN;
        Bucket {
            held: most,
            most,
            per_second: u128::from(limit.per_second),
            last: now,
        }
    }

    /// Whether a line may go at `now`, taking a token if so.
    fn take(&mut self, now: Instant) -> bool {
        let gained = now.saturating_duration_since(self.last).as_nanos().saturating_mul(self.per_second);
        self.held = self.held.saturating_add(gained).min(self.most);
        self.last = self.last.max(now);
        let ok = self.held >= TOKEN;
        if ok {
            self.held -= TOKEN;
        }
        ok
    }
}

/// A run of block lines the rate limit held back, not yet summed up.
#[derive(Default)]
struct HeldBack {
    count: u64,
    first: u64,
    last: u64,
}

impl HeldBack {
    fn add(&mut self, seq: u64) {
        if self.count == 0 {
            self.first = seq;
        }
        self.last = seq;
        self.count += 1;
    }

    /// The line that sums up the run, which ends it:
    /// `{"schema":1,"note":"suppressed","count":N,"first_seq":N,"last_seq":N}`.
    fn summary(&mut self) -> String {
        let HeldBack { count, first, last } = std::mem::take(self);
        format!("{{\"schema\":{SCHEMA},\"note\":\"suppressed\",\"count\":{count},\"first_seq\":{first},\"last_seq\":{last}}}")
    }
}

/// `guardd`'s line when forwarding starts, once a run, before any block's:
/// `{"schema":1,"note":"forwarding_started","run":...,"version":...}`. It
/// has no `seq`, so it is never taken for a block.
fn start_line(run: &str, version: &str) -> String {
    format!(
        "{{\"schema\":{SCHEMA},\"note\":\"forwarding_started\",\"run\":\"{}\",\"version\":\"{}\"}}",
        written(run, PATH_BYTES, Keep::Both),
        written(version, TEXT_BYTES, Keep::Start)
    )
}

/// The outcome as the block history names it.
fn outcome_name(o: Outcome) -> &'static str {
    match o {
        Outcome::Denied => "denied",
        Outcome::WouldDeny => "would_deny",
        Outcome::AllowedByException => "allowed_by_exception",
        Outcome::ObservedWhilePaused => "observed_while_paused",
        Outcome::Told => "told",
    }
}

/// Which part of a value a cut keeps.
#[derive(Clone, Copy)]
enum Keep {
    Start,
    /// A path's start, which names its folder, a protected one among them,
    /// and its end, which names the file: however long a name a session
    /// gives the file, the folder stays in the line.
    Both,
}

/// The block as one line: `{"schema":1,"seq":N,"ts":...,"rule":...,
/// "outcome":...,"event":...,"kind":...,"session":...,"program":...,
/// "file":...}`, with `"alias_of"` last when the file was reached under
/// another name. At most [`MAX_LINE`] bytes.
///
/// A decoy's own block (R-030) is `{"schema":1,"seq":N,"ts":...,
/// "withheld":true}`: the unified log is read by every administrator's
/// session, and a decoy's path, or the rule that names it one, would tell a
/// session what R-030 never tells it. The block stays whole in the block
/// history, which `sudo guard log` reads. Another rule's block on a decoy is
/// that rule's line as on any file, which names no decoy. The tripwire's
/// own block of a trip a decoy caused is withheld the same way, its own
/// `rule` always `tripwire`, the real cause honestly kept in `detail`
/// (R-030 or whichever rule only marks it) and read here from
/// `tripwire.from_canary`, not `detail`, which a decoy another rule
/// protects keeps as that rule's own.
pub fn line(b: &Block) -> String {
    let mut out = format!("{{\"schema\":{SCHEMA},\"seq\":{}", b.seq);
    if b.rule == policy::canary::RULE || b.tripwire.as_ref().is_some_and(|t| t.from_canary) {
        out.push_str(",\"ts\":\"");
        out.push_str(&written(&b.ts, TEXT_BYTES, Keep::Start));
        out.push_str("\",\"withheld\":true}");
        return out;
    }
    let mut field = |key: &str, value: &str, max: usize, keep: Keep| {
        out.push_str(",\"");
        out.push_str(key);
        out.push_str("\":\"");
        out.push_str(&written(value, max, keep));
        out.push('"');
    };
    field("ts", &b.ts, TEXT_BYTES, Keep::Start);
    field("rule", &b.rule, TEXT_BYTES, Keep::Start);
    field("outcome", outcome_name(b.outcome), TEXT_BYTES, Keep::Start);
    field("event", &b.event, TEXT_BYTES, Keep::Start);
    field("kind", kind_name(b.kind), TEXT_BYTES, Keep::Start);
    field("session", &b.session, TEXT_BYTES, Keep::Start);
    field("program", &b.process, PATH_BYTES, Keep::Both);
    field("file", &b.file, PATH_BYTES, Keep::Both);
    if let Some(a) = &b.alias_of {
        field("alias_of", a, PATH_BYTES, Keep::Both);
    }
    out.push('}');
    debug_assert!(out.len() <= MAX_LINE, "{} bytes", out.len());
    out
}

/// `value` written out as the inside of a JSON string, at most `max` bytes.
/// A value longer than that keeps its start, or its start and its end,
/// never part of an escape, with [`CUT`] where the rest was.
fn written(value: &str, max: usize, keep: Keep) -> String {
    let pieces: Vec<String> = value.chars().map(escaped).collect();
    if pieces.iter().map(String::len).sum::<usize>() <= max {
        return pieces.concat();
    }
    let room = max.saturating_sub(CUT.len());
    let start = fitting(pieces.iter(), if matches!(keep, Keep::Both) { room / 2 } else { room });
    let used: usize = pieces[..start].iter().map(String::len).sum();
    let end = match keep {
        Keep::Start => 0,
        Keep::Both => fitting(pieces[start..].iter().rev(), room - used),
    };
    format!("{}{CUT}{}", pieces[..start].concat(), pieces[pieces.len() - end..].concat())
}

/// How many of `pieces`, taken in turn, fit in `room` bytes together.
fn fitting<'a>(pieces: impl Iterator<Item = &'a String>, room: usize) -> usize {
    let mut used = 0;
    pieces
        .take_while(|p| {
            used += p.len();
            used <= room
        })
        .count()
}

/// One character as a line writes it: itself, or a JSON escape for a
/// quotation mark, a backslash, a control character, any white space but
/// the plain space, an invisible character and a lookalike. A character
/// beyond the Basic Multilingual Plane is escaped as JSON escapes one, as
/// two UTF-16 units.
fn escaped(c: char) -> String {
    match c {
        '"' => "\\\"".into(),
        '\\' => "\\\\".into(),
        '\n' => "\\n".into(),
        '\r' => "\\r".into(),
        '\t' => "\\t".into(),
        c if c.is_control() || (c.is_whitespace() && c != ' ') || invisible(c) || lookalike(c) => {
            let mut units = [0u16; 2];
            c.encode_utf16(&mut units).iter().map(|u| format!("\\u{u:04x}")).collect()
        }
        c => c.to_string(),
    }
}

/// The characters `guard`'s words drop because they do not show, draw blank
/// or can reorder, hide or carry text: the one list of
/// `policy::disguise::hidden`.
fn invisible(c: char) -> bool {
    policy::disguise::hidden(c)
}

/// Characters a line also writes as escapes, though `guard`'s words keep
/// them, so a path cannot show a slash it does not hold or a gap that hides
/// a character: the combining short and long solidus overlays, the
/// fraction slash, the division slash, the box drawing light diagonal from
/// upper right to lower left, the mathematical rising diagonal, the big
/// solidus, the Kangxi radical slash, the fullwidth solidus and the very
/// heavy solidus, as Unicode names them.
const LOOKALIKE: &[(char, char)] = &[
    ('\u{337}', '\u{338}'),
    ('\u{2044}', '\u{2044}'),
    ('\u{2215}', '\u{2215}'),
    ('\u{2571}', '\u{2571}'),
    ('\u{27cb}', '\u{27cb}'),
    ('\u{29f8}', '\u{29f8}'),
    ('\u{2f03}', '\u{2f03}'),
    ('\u{ff0f}', '\u{ff0f}'),
    ('\u{1f67c}', '\u{1f67c}'),
];

fn lookalike(c: char) -> bool {
    LOOKALIKE.iter().any(|&(lo, hi)| (lo..=hi).contains(&c))
}

#[cfg(target_os = "macos")]
pub use unified::unified_log;

/// The unified log, through `os_log_create` and `_os_log_impl`, the function
/// the `os_log` macro calls (the SDK's `<os/log.h>`). No C is compiled:
/// what the macro and clang do for `os_log(log, "%{public}s", line)` is done
/// here.
#[cfg(target_os = "macos")]
mod unified {
    use std::ffi::{CStr, CString, c_char, c_void};

    use super::SystemLog;

    /// `os_log_t`: an object the logging runtime keeps for the life of the
    /// process; "These objects are never deallocated" (os_log_create(3)).
    #[repr(C)]
    pub(super) struct OsLog {
        _opaque: [u8; 0],
    }

    /// `OS_LOG_TYPE_DEFAULT` (`<os/log.h>`), the type `os_log` uses: "always
    /// captured in memory and on disk" (os_log(3)).
    const DEFAULT: u8 = 0x00;

    pub(super) const SUBSYSTEM: &CStr = c"local.guard";
    pub(super) const CATEGORY: &CStr = c"blocks";

    unsafe extern "C" {
        fn os_log_create(subsystem: *const c_char, category: *const c_char) -> *mut OsLog;
        fn os_log_type_enabled(log: *mut OsLog, kind: u8) -> bool;
        fn _os_log_impl(dso: *mut c_void, log: *mut OsLog, kind: u8, format: *const c_char, buf: *mut u8, size: u32);
        /// This image's Mach-O header, which the linker defines; `os_log`
        /// passes it so the system can find the format in this image.
        static __dso_handle: u8;
    }

    /// The format, NUL-terminated, in the section where clang puts every
    /// `os_log` format (`OS_LOG_STRING` in the SDK's `<os/trace_base.h>`),
    /// and passed with this image's header, as the macro passes them; how
    /// the system reads a format back from there is unverified. `{public}`,
    /// since the system keeps a dynamic string out of the log, as
    /// `<private>`, unless it is marked public (os_log(3)), and a collector
    /// would read nothing.
    #[unsafe(link_section = "__TEXT,__oslogstring,cstring_literals")]
    static FORMAT: [u8; 11] = *b"%{public}s\0";

    /// The argument buffer clang's `__builtin_os_log_format` writes for
    /// `%{public}s` and one string: a summary byte, 2 (an argument that is
    /// not a number, none private); the number of arguments, 1; the
    /// argument's descriptor, 0x22 (a string, public); its size, 8; then the
    /// string's address. Read from what clang writes for this format on the
    /// development Mac, by a probe that logged nothing.
    #[repr(C, align(16))]
    pub(super) struct Args(pub(super) [u8; 12]);

    const _: () = assert!(size_of::<usize>() == 8);

    pub(super) fn args(text: *const c_char) -> Args {
        let mut b = [0u8; 12];
        b[..4].copy_from_slice(&[0x02, 0x01, 0x22, 0x08]);
        b[4..].copy_from_slice(&(text as usize).to_ne_bytes());
        Args(b)
    }

    struct UnifiedLog {
        log: *mut OsLog,
    }

    // SAFETY: the object is never deallocated (os_log_create(3)), and only
    // the forwarder's thread uses this one once it is made. That an
    // object made on one thread may be logged to from another is
    // unverified from Apple's documentation.
    unsafe impl Send for UnifiedLog {}

    /// The unified log under Guard's subsystem and category.
    pub fn unified_log() -> Box<dyn SystemLog> {
        // SAFETY: two static NUL-terminated strings. "A valid, non-NULL
        // object is always returned" (os_log_create(3)).
        let log = unsafe { os_log_create(SUBSYSTEM.as_ptr(), CATEGORY.as_ptr()) };
        Box::new(UnifiedLog { log })
    }

    impl SystemLog for UnifiedLog {
        fn write(&mut self, line: &str) {
            // A line holds no NUL, which `line` writes as an escape.
            let Ok(text) = CString::new(line) else { return };
            let mut buf = args(text.as_ptr());
            // SAFETY: as the `os_log_with_type` macro calls them: `self.log`
            // came from os_log_create; `__dso_handle` is this image's
            // header and `FORMAT` a static NUL-terminated string in it; the
            // buffer is laid out as clang lays it out for this format, and
            // `text`, which it points at, outlives the call.
            unsafe {
                if !os_log_type_enabled(self.log, DEFAULT) {
                    return;
                }
                _os_log_impl(
                    (&raw const __dso_handle).cast_mut().cast(),
                    self.log,
                    DEFAULT,
                    FORMAT.as_ptr().cast(),
                    buf.0.as_mut_ptr(),
                    buf.0.len() as u32,
                );
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::feed::tests::block_numbered;
    use serde_json::Value;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// A system log that keeps every line, so no test writes to the Mac's.
    #[derive(Clone, Default)]
    pub(crate) struct Kept(Arc<Mutex<Vec<String>>>);

    impl Kept {
        pub(crate) fn lines(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }
    }

    impl SystemLog for Kept {
        fn write(&mut self, line: &str) {
            self.0.lock().unwrap().push(line.to_owned());
        }
    }

    fn temp_path(name: &str) -> PathBuf {
        let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("guard-forward-{name}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("blocks.jsonl")
    }

    fn parsed(line: &str) -> Value {
        serde_json::from_str(line).unwrap_or_else(|e| panic!("{line} is not JSON: {e}"))
    }

    /// `f()` on a thread of its own, failing the test if it takes longer
    /// than `limit`, so a step that waits when it must not fails rather than
    /// hangs.
    fn within<T: Send + 'static>(limit: Duration, f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(limit).unwrap_or_else(|e| panic!("not done within {limit:?}: {e}"))
    }

    #[test]
    fn a_line_holds_the_blocks_fields_in_a_fixed_order() {
        let b = block_numbered(7);
        assert_eq!(
            line(&b),
            r#"{"schema":1,"seq":7,"ts":"2026-11-18T21:32:05.000000Z","rule":"R-001","outcome":"denied","event":"open","kind":"claude_code","session":"800.1","program":"/bin/cat","file":"/Users/e2/.aws/credentials"}"#
        );
        let mut other = b.clone();
        other.alias_of = Some("/Users/e2/.ssh/id_ed25519".into());
        other.outcome = Outcome::Told;
        let v = parsed(&line(&other));
        assert_eq!((v["outcome"].as_str(), v["alias_of"].as_str()), (Some("told"), Some("/Users/e2/.ssh/id_ed25519")));
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert_eq!(keys.len(), 11, "{keys:?}");
        // Never a file's contents, an argument or an environment value: the
        // block's detail, which can hold a run's arguments, is left out.
        other.detail = Some("launchctl submit -l x -- /tmp/run.sh".into());
        assert!(!line(&other).contains("launchctl"));
    }

    /// A decoy's own block (R-030) goes to the unified log, which an
    /// administrator's session reads, by its number and time alone: never
    /// its rule, file, program or session. Another rule's block on a decoy
    /// is forwarded as that rule's block on any file is, so its line does
    /// not mark the file as a decoy.
    #[test]
    fn a_decoys_block_is_forwarded_by_number_alone() {
        let mut b = block_numbered(7);
        b.rule = policy::canary::RULE.into();
        b.outcome = Outcome::Told;
        b.file = "/Users/e2/.config/qorvel/.env".into();
        b.canary = Some("0123456789abcdef".into());
        assert_eq!(line(&b), r#"{"schema":1,"seq":7,"ts":"2026-11-18T21:32:05.000000Z","withheld":true}"#);
        b.canary = None;
        assert!(!line(&b).contains("qorvel"), "an R-030 block is withheld with or without its mark");
        let plain = block_numbered(7);
        let mut marked = plain.clone();
        marked.canary = Some("0123456789abcdef".into());
        assert_eq!(line(&marked), line(&plain));
    }

    /// The tripwire's own block of a trip a decoy caused is withheld too,
    /// whatever rule `detail` honestly names, read from
    /// `tripwire.from_canary`, not `detail` itself.
    #[test]
    fn a_trip_a_decoy_another_rule_caused_is_also_forwarded_by_number_alone() {
        let mut b = block_numbered(9);
        b.event = "tripwire".into();
        b.rule = "tripwire".into();
        b.outcome = Outcome::Told;
        b.detail = Some("R-002".into());
        b.tripwire = Some(model::Tripped { session: "800.1".into(), kind: model::AgentKind::ClaudeCode, action: model::TripAction::Stopped, count: 0, threshold: 5, window_s: 600, processes: 2, from_canary: true, by: None });
        assert_eq!(line(&b), r#"{"schema":1,"seq":9,"ts":"2026-11-18T21:32:05.000000Z","withheld":true}"#);
    }

    #[test]
    fn outcomes_and_kinds_are_named_as_the_block_history_names_them() {
        for o in [Outcome::Denied, Outcome::WouldDeny, Outcome::AllowedByException, Outcome::ObservedWhilePaused, Outcome::Told] {
            assert_eq!(serde_json::to_value(o).unwrap(), outcome_name(o));
        }
        let mut b = block_numbered(1);
        b.kind = model::AgentKind::InstallScript;
        assert_eq!(parsed(&line(&b))["kind"], serde_json::to_value(b.kind).unwrap());
    }

    /// No value can end a line, start a new one or close its string early:
    /// a newline, a carriage return, a control character, a bidirectional
    /// override, a line separator, a tag character, a NUL, a quotation mark
    /// and a backslash are each written as an escape, and the line reads
    /// back to the values it was made of.
    #[test]
    fn no_value_can_break_or_forge_a_line() {
        let mut b = block_numbered(3);
        b.file = "/Users/e2/a\nfake {\"rule\":\"R-000\"}\r\u{7}\u{1b}[2J\u{202e}txt.exe\u{2028}\u{e0041}\0\"\\\t\u{85}\u{a0}é.txt".into();
        b.process = "/tmp/\u{2066}evil\u{2069}/sh\n".into();
        b.session = "800.1\nforged".into();
        let l = line(&b);
        assert_eq!(l.lines().count(), 1, "{l}");
        for c in l.chars() {
            assert!(!c.is_control() && !(c.is_whitespace() && c != ' ') && !invisible(c) && !lookalike(c), "{c:?} written into {l}");
        }
        assert!(l.contains(r#"\n"#), "{l}");
        // Each written as a JSON escape: backslash, u, four hexadecimal digits.
        let escape = |hex: &str| format!("{}u{hex}", '\\');
        for hex in ["202e", "2028", "db40", "dc41", "0000", "0085", "00a0", "2066", "2069"] {
            assert!(l.contains(&escape(hex)), "{hex} in {l}");
        }
        assert!(l.contains("é.txt"), "other characters stay as they are: {l}");
        let v = parsed(&l);
        assert_eq!(v.as_object().unwrap().len(), 10, "no key was added: {l}");
        assert_eq!((v["file"].as_str(), v["program"].as_str(), v["session"].as_str()), (Some(b.file.as_str()), Some(b.process.as_str()), Some("800.1\nforged")));
        assert_eq!(v["rule"], "R-001");
    }

    /// Each lookalike slash and filler listed is written as an escape, so a
    /// path cannot show a slash it does not hold, and the line reads back
    /// as it was. Strong right-to-left letters are left as they are.
    #[test]
    fn lookalike_slashes_and_fillers_are_written_as_escapes() {
        let mut b = block_numbered(4);
        let odd: String = LOOKALIKE.iter().flat_map(|&(lo, hi)| lo..=hi).chain(['\u{34f}', '\u{2800}']).collect();
        assert_eq!(odd.chars().count(), 12, "ten lookalikes, and the two fillers that are hidden characters now");
        assert_eq!(LOOKALIKE.iter().map(|&(lo, hi)| hi as usize - lo as usize + 1).sum::<usize>(), 10);
        b.file = format!("/Users/e2/.ssh{odd}id");
        let l = line(&b);
        for c in odd.chars() {
            assert!(!l.contains(c), "{c:?} written into {l}");
        }
        for hex in ["2215", "034f", "2800", "d83d", "de7c"] {
            assert!(l.contains(&format!("{}u{hex}", '\\')), "{hex} in {l}");
        }
        assert_eq!(parsed(&l)["file"].as_str(), Some(b.file.as_str()));
        b.file = "/Users/e2/\u{5d0}\u{627}.txt".into();
        assert!(line(&b).contains("\u{5d0}\u{627}.txt"));
    }

    /// The characters written out as invisible are the ones `guard`'s words
    /// drop, the one list of `policy::disguise::hidden`, so each is escaped,
    /// the blank-drawing ones among them, and the lines of a name that shows
    /// are not.
    #[test]
    fn the_invisible_characters_are_the_ones_guards_words_drop() {
        let mut escaped_count = 0;
        for cp in 0..=0x10FFFFu32 {
            let Some(c) = char::from_u32(cp) else { continue };
            if policy::disguise::hidden(c) {
                assert!(escaped(c).starts_with("\\u"), "U+{cp:04X}");
                escaped_count += 1;
            }
        }
        assert_eq!(escaped_count, 4207);
        for c in ['\u{3164}', '\u{2800}', '\u{ffa0}', '\u{17b4}', '\u{180b}'] {
            assert!(escaped(c).starts_with("\\u"), "U+{:04X}", c as u32);
        }
        assert_eq!(escaped('a'), "a");
        assert_eq!(escaped('\u{e9}'), "\u{e9}");
    }

    /// A long value is cut, a path keeping its start and its end, never
    /// part of an escape, and every line fits under the unified log's
    /// limit, however long and odd its values.
    #[test]
    fn a_long_value_keeps_its_start_and_end_and_every_line_fits() {
        let mut b = block_numbered(9);
        // However long a name the session gives the file, the protected
        // folder stays in the line, and so does the name's end.
        b.file = format!("/Users/e2/.ssh/{}.pub", "a".repeat(5000));
        b.process = format!("/Users/e2/bin/{}/sh", "b".repeat(5000));
        let v = parsed(&line(&b));
        let file = v["file"].as_str().unwrap();
        assert!(file.starts_with("/Users/e2/.ssh/a") && file.ends_with("a.pub") && file.matches(CUT).count() == 1, "{file}");
        assert!(serde_json::to_string(file).unwrap().len() - 2 <= PATH_BYTES);
        let program = v["program"].as_str().unwrap();
        assert!(program.starts_with("/Users/e2/bin/b") && program.ends_with("b/sh") && program.contains(CUT), "{program}");

        // Every value at its worst: far too long, and all twelve-byte escapes.
        let worst = "\u{e0041}".repeat(2000);
        b.seq = u64::MAX;
        for field in [&mut b.ts, &mut b.rule, &mut b.event, &mut b.session, &mut b.process, &mut b.file] {
            *field = worst.clone();
        }
        b.alias_of = Some(worst.clone());
        let l = line(&b);
        assert!(l.len() <= MAX_LINE, "{} bytes", l.len());
        let v = parsed(&l);
        let file = v["file"].as_str().unwrap();
        let (start, end) = file.split_once(CUT).expect("cut in the middle");
        assert!(!start.is_empty() && !end.is_empty(), "{file}");
        assert!(start.chars().chain(end.chars()).all(|c| c == '\u{e0041}'), "a cut keeps whole characters");
        let ts = v["ts"].as_str().unwrap();
        assert!(ts.ends_with(CUT) && ts.chars().filter(|c| *c != '\u{e0041}').count() == 1);
        const { assert!(MAX_LINE < 1024) };
    }

    /// The start line names the schema, that forwarding started, the run
    /// and `guardd`'s version. It has no `seq`, so it is never taken for a
    /// block, and however odd the run's name, it is escaped and fits.
    #[test]
    fn the_start_line_says_forwarding_started_for_this_run() {
        assert_eq!(
            start_line("20261122T101500Z", "0.0.1"),
            r#"{"schema":1,"note":"forwarding_started","run":"20261122T101500Z","version":"0.0.1"}"#
        );
        let odd = start_line(&"\n\u{202e}\u{e0041}".repeat(500), &"\"".repeat(500));
        assert!(odd.len() <= MAX_LINE && odd.lines().count() == 1, "{odd}");
        let v = parsed(&odd);
        assert!(v.get("seq").is_none() && v["note"] == "forwarding_started", "{odd}");
    }

    /// The forwarder for a configuration that leaves forwarding off is none,
    /// so nothing is opened; on, the start line comes first, then every
    /// block offered to the feed with a history, once and in order, a told
    /// change too, and nothing else.
    #[test]
    fn each_block_is_forwarded_once_when_on_and_nothing_when_off() {
        for on in [false, true] {
            let kept = Kept::default();
            let mut opened = false;
            let chosen = chosen(on, || {
                opened = true;
                Box::new(kept.clone())
            });
            assert_eq!((chosen.is_some(), opened), (on, on));
            let forwarder = chosen.map(Result::unwrap);
            let path = temp_path("feed");
            let mut feed = crate::feed::Feed::default();
            feed.keep_history(crate::history::writer(&path, forwarder.as_ref().map(Forwarder::tap)).unwrap());
            if let Some(f) = &forwarder {
                f.started("20261122T101500Z", "0.0.1");
            }
            let offered = crate::feed::tests::offer_sample(&mut feed);
            feed.take_history().unwrap().finish().unwrap();
            let Some(f) = forwarder else {
                assert!(kept.lines().is_empty(), "{:?}", kept.lines());
                continue;
            };
            assert_eq!(f.finish(FINISH_WAIT), Stats { written: 2, suppressed: 0, dropped: 0, left: 0, finished: true });
            let lines = kept.lines();
            let start = parsed(&lines[0]);
            assert_eq!((start["note"].as_str(), start["run"].as_str(), start["version"].as_str()), (Some("forwarding_started"), Some("20261122T101500Z"), Some("0.0.1")));
            let got: Vec<(u64, String)> = lines[1..]
                .iter()
                .map(|l| {
                    let v = parsed(l);
                    (v["seq"].as_u64().unwrap(), v["outcome"].as_str().unwrap().to_owned())
                })
                .collect();
            assert_eq!(got, offered);
        }
    }

    /// A system log that holds the forwarder's thread until it is let go.
    struct Held {
        entered: SyncSender<()>,
        gate: Receiver<()>,
        kept: Kept,
    }

    impl SystemLog for Held {
        fn write(&mut self, line: &str) {
            let _ = self.entered.send(());
            let _ = self.gate.recv();
            self.kept.write(line);
        }
    }

    /// With the system log held, the block history never waits: it takes
    /// and writes every block and finishes. The forwarder's queue fills, and
    /// each line it has no room for is dropped and counted at once; once
    /// let go, the lines it took are forwarded in order.
    #[test]
    fn a_held_system_log_never_holds_the_history() {
        let path = temp_path("held");
        let (entered_tx, entered) = mpsc::sync_channel(64);
        let (open, gate) = mpsc::sync_channel(64);
        let kept = Kept::default();
        let held = Held { entered: entered_tx, gate, kept: kept.clone() };
        let f = Forwarder::spawn_queued(Box::new(held), Limit::DEFAULT, 2).unwrap();
        let history = crate::history::writer(&path, Some(f.tap())).unwrap();
        assert!(history.log(block_numbered(1)));
        // The forwarder's thread has the first line and is held in the log.
        entered.recv().unwrap();
        for seq in 2..=50 {
            assert!(history.log(block_numbered(seq)), "the history's queue takes block {seq}");
        }
        let stats = within(Duration::from_secs(10), move || history.finish().unwrap());
        assert_eq!((stats.written, stats.dropped), (50, 0));
        assert_eq!(crate::history::load_any(&path, 100).unwrap().blocks.len(), 50);
        for _ in 0..3 {
            open.send(()).unwrap();
        }
        assert_eq!(f.finish(FINISH_WAIT), Stats { written: 3, suppressed: 0, dropped: 47, left: 0, finished: true });
        let seqs: Vec<u64> = kept.lines().iter().map(|l| parsed(l)["seq"].as_u64().unwrap()).collect();
        assert_eq!(seqs, vec![1, 2, 3]);
    }

    /// With the system log held for good, `finish` waits no longer than it
    /// is given, says the thread did not finish and how many lines were
    /// left, and leaves the thread behind.
    #[test]
    fn a_stuck_system_log_never_holds_the_exit() {
        let (entered_tx, entered) = mpsc::sync_channel(64);
        let (open, gate) = mpsc::sync_channel::<()>(64);
        let held = Held { entered: entered_tx, gate, kept: Kept::default() };
        let f = Forwarder::spawn_queued(Box::new(held), Limit::DEFAULT, 8).unwrap();
        let mut tap = f.tap();
        for seq in 1..=4 {
            tap(&block_numbered(seq));
        }
        drop(tap);
        entered.recv().unwrap();
        let stats = within(Duration::from_secs(10), move || f.finish(Duration::from_millis(200)));
        assert_eq!(stats, Stats { written: 0, suppressed: 0, dropped: 0, left: 4, finished: false });
        // Let go, the thread left behind ends on its own.
        drop(open);
    }

    /// The bucket lets a burst through at once, then one line for each
    /// share of a second, and never saves up more than a burst.
    #[test]
    fn the_rate_limit_lets_a_burst_through_then_a_steady_rate() {
        let t0 = Instant::now();
        let mut b = Bucket::new(Limit { burst: 3, per_second: 10 }, t0);
        assert_eq!((0..4).map(|_| b.take(t0)).collect::<Vec<_>>(), vec![true, true, true, false]);
        let t = t0 + Duration::from_millis(100);
        assert_eq!((b.take(t), b.take(t)), (true, false), "one line each tenth of a second");
        let later = t + Duration::from_secs(3600);
        assert_eq!((0..4).map(|_| b.take(later)).collect::<Vec<_>>(), vec![true, true, true, false], "never more than a burst");
    }

    /// What `forward_loop` writes, a block's line as its number and a
    /// summary as `suppressed N FIRST-LAST`.
    fn shown(lines: &[String]) -> Vec<String> {
        lines
            .iter()
            .map(|l| {
                let v = parsed(l);
                match v["note"].as_str() {
                    Some("suppressed") => format!("suppressed {} {}-{}", v["count"], v["first_seq"], v["last_seq"]),
                    Some(note) => note.to_owned(),
                    None => v["seq"].to_string(),
                }
            })
            .collect()
    }

    /// Past the limit, block lines are held back and counted, never waited
    /// for, and each run of them is summed up in one line, with the first
    /// and last number held back, before the next line let through or when
    /// the queue closes. The start line is never held back.
    #[test]
    fn lines_past_the_limit_are_held_back_and_summed_up() {
        let (tx, rx) = mpsc::sync_channel(16);
        tx.send(Item::Note(start_line("r", "0.0.1"))).unwrap();
        for seq in 1..=7 {
            tx.send(Item::Block(seq, line(&block_numbered(seq)))).unwrap();
        }
        drop(tx);
        // A quarter of a second on at each look at the clock.
        let t0 = Instant::now();
        let mut looks = 0;
        let clock = move || {
            looks += 1;
            t0 + Duration::from_millis(250) * (looks - 1)
        };
        let mut kept = Kept::default();
        let counts = Counts::default();
        forward_loop(&mut kept, &rx, Limit { burst: 2, per_second: 1 }, &counts, clock);
        assert_eq!(shown(&kept.lines()), ["forwarding_started", "1", "2", "suppressed 2 3-4", "5", "suppressed 2 6-7"]);
        assert_eq!((counts.written.into_inner(), counts.suppressed.into_inner()), (3, 4));
    }

    /// A run held back is summed up once the queue has been quiet a while,
    /// not only when the next line comes, and the forwarder counts it.
    #[test]
    fn a_run_held_back_is_summed_up_once_the_queue_is_quiet() {
        let kept = Kept::default();
        let f = Forwarder::spawn(Box::new(kept.clone()), Limit { burst: 1, per_second: 0 }).unwrap();
        let mut tap = f.tap();
        for seq in 1..=3 {
            tap(&block_numbered(seq));
        }
        let started = Instant::now();
        while kept.lines().len() < 2 && started.elapsed() < Duration::from_secs(10) {
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(shown(&kept.lines()), ["1", "suppressed 2 2-3"], "summed up while the queue is still open");
        drop(tap);
        assert_eq!(f.finish(FINISH_WAIT), Stats { written: 1, suppressed: 2, dropped: 0, left: 0, finished: true });
        assert_eq!(kept.lines().len(), 2, "and only once");
    }

    /// The collector's predicate matches the sender to the path
    /// `guard-setup` installs `guardd` at, not the subsystem alone.
    #[test]
    fn a_collector_is_told_to_match_the_path_before_slots() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let setup = std::fs::read_to_string(format!("{root}/packaging/guard-setup.sh")).unwrap();
        let home = setup.lines().find_map(|l| l.strip_prefix("home=\"")?.strip_suffix('"')).expect("guard-setup names its home");
        assert!(setup.contains("\nbin=\"$home/bin\"\n"), "guard-setup's bin is $home/bin");
        assert_eq!(format!("{home}/bin/guardd"), GUARDD_PATH);
        let doc = std::fs::read_to_string(format!("{root}/docs/decision-log.md")).unwrap();
        for field in ["processImagePath", "senderImagePath"] {
            assert!(doc.contains(&format!("{field} == \"{GUARDD_PATH}\"")), "the predicate matches {field}");
        }
    }

    /// The daemon says the path it runs from as the sender its collector is to
    /// take, the one in `bin` where it was installed before slots, and its
    /// slot's program where it runs in one.
    #[test]
    fn the_start_line_names_the_program_the_daemon_runs_from() {
        use std::path::PathBuf;
        for path in [GUARDD_PATH.to_owned(), control::slot::program(model::Slot::A), control::slot::program(model::Slot::B)] {
            assert_eq!(sender_path(Ok(PathBuf::from(&path))), path);
        }
        assert_eq!(sender_path(Err(std::io::Error::other("not read"))), GUARDD_PATH, "unread, the one installed before slots");
    }

    /// A daemon runs from its slot's bundle, as `guard-setup.sh` lays it out, so
    /// the collector's predicate names each slot's program beside the one in
    /// `bin`, for both fields.
    #[test]
    fn a_collector_is_told_to_match_each_slots_program_too() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let doc = std::fs::read_to_string(format!("{root}/docs/decision-log.md")).unwrap();
        let setup = std::fs::read_to_string(format!("{root}/packaging/guard-setup.sh")).unwrap();
        let named = |key: &str| setup.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')).expect("guard-setup names it").to_owned();
        for slot in model::Slot::ALL {
            let program = control::slot::program(slot);
            assert!(program.ends_with(&format!("/slots/{slot}/{}/{}", named("daemon_app"), named("daemon_exe"))), "guard-setup's own path");
            for field in ["processImagePath", "senderImagePath"] {
                assert!(doc.contains(&format!("{field} == \"{program}\"")), "the predicate matches {field} for slot {slot}");
            }
        }
    }

    /// The buffer handed to `_os_log_impl` is the one clang writes for
    /// `%{public}s` and one string (read on the development Mac:
    /// `02 01 22 08` then the address, little-endian), and the names are the
    /// subsystem and category documented. Nothing is logged.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_unified_log_call_is_laid_out_as_clang_lays_it_out() {
        let text = c"line";
        let a = unified::args(text.as_ptr());
        let mut want = vec![0x02, 0x01, 0x22, 0x08];
        want.extend_from_slice(&(text.as_ptr() as usize as u64).to_le_bytes());
        assert_eq!(a.0.to_vec(), want);
        assert_eq!(std::mem::align_of::<unified::Args>(), 16);
        assert_eq!((unified::SUBSYSTEM.to_str(), unified::CATEGORY.to_str()), (Ok(SUBSYSTEM), Ok(CATEGORY)));
    }
}
