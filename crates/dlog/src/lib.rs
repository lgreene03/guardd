//! The decision log: one JSON line per decision, written on its own thread.
//!
//! `Writer::log` never blocks the Endpoint Security handler: it hands the
//! record to a bounded queue and a writer thread does the I/O. A record the
//! full queue cannot take is dropped and counted. An I/O error never stops
//! the writer: it is reported, the records it costs are counted, and the
//! file is reopened for the next record, as it is when something else has
//! moved or removed it. `guardd` numbers records before logging them, so
//! either loss shows as a gap that `corpus check-log` reports.
//!
//! The writer takes any serialisable line, so `guardd`'s block history is
//! written the same way. A writer can also hand each line to a [`Tap`] on its
//! own thread, as `guardd` forwards blocks to the system log.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use model::Record;
use serde::Serialize;

/// Default queue depth between the handler and the writer thread.
pub const DEFAULT_QUEUE: usize = 65_536;

/// The mode a writer makes a new file with, less the umask, unless it is
/// given another: `std::fs::OpenOptions`'s own default.
pub const DEFAULT_MODE: u32 = 0o666;

/// When to rotate the log, so a daemon that runs for weeks leaves a log of
/// bounded size. Once the file reaches `max_bytes` it is renamed `PATH.1`,
/// `PATH.1` becomes `PATH.2` and so on, the file beyond `keep` is removed, and
/// a fresh `PATH` is started. Each file ends within one record of
/// `max_bytes`, so the whole log stays near `(keep + 1) * max_bytes`. A run's
/// `seq` carries on across files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rotation {
    pub max_bytes: u64,
    pub keep: usize,
}

/// `PATH.n`.
fn numbered(path: &Path, n: usize) -> PathBuf {
    let mut name = OsString::from(path.as_os_str());
    name.push(format!(".{n}"));
    PathBuf::from(name)
}

/// Move `PATH` to `PATH.1`, each earlier file shifted up by one first as far
/// as the first number free, `PATH.keep` dropped only if none is. So a move of
/// `PATH` that fails, tried again, costs no more files: it left `PATH.1` free.
/// With `keep` 0, `PATH` is simply removed.
pub fn rotate(path: &Path, keep: usize) -> io::Result<()> {
    if keep == 0 {
        return match fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    }
    fs::symlink_metadata(path)?;
    let taken = |n: &usize| fs::symlink_metadata(numbered(path, *n)).is_ok();
    let free = match (1..=keep).find(|n| !taken(n)) {
        Some(n) => n,
        None => {
            fs::remove_file(numbered(path, keep))?;
            keep
        }
    };
    for n in (1..free).rev() {
        fs::rename(numbered(path, n), numbered(path, n + 1))?;
    }
    fs::rename(path, numbered(path, 1))
}

/// Open `path` for appending, making it with `mode`, less the umask, if it
/// is not there, and return it with its length and which file it is. A file that does not end in
/// a newline, as after a crash mid-line, gets one first, so the next record
/// starts a line of its own and only the torn line is lost.
fn open_append(path: &Path, mode: u32, flags: i32) -> io::Result<(File, u64, FileId)> {
    let mut file = OpenOptions::new().create(true).read(true).append(true).mode(mode).custom_flags(flags).open(path)?;
    let m = file.metadata()?;
    if flags != 0 && !m.is_file() {
        return Err(io::Error::other("what is there now is not a file"));
    }
    let mut len = m.len();
    if len > 0 {
        let mut last = [0u8; 1];
        file.seek(SeekFrom::End(-1))?;
        file.read_exact(&mut last)?;
        if last[0] != b'\n' {
            file.write_all(b"\n")?;
            len += 1;
        }
    }
    Ok((file, len, (m.dev(), m.ino())))
}

/// `open(2)`'s flags to follow no link at the path's end, and to wait for
/// nothing, as a pipe with no reader would have it.
#[cfg(target_os = "macos")]
const NO_FOLLOW: i32 = 0x100;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const NO_FOLLOW: i32 = 0o400_000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const NO_FOLLOW: i32 = 0o100_000;
#[cfg(target_os = "macos")]
const NO_WAIT: i32 = 0x4;
#[cfg(target_os = "linux")]
const NO_WAIT: i32 = 0o4_000;

/// A file's device and inode.
type FileId = (u64, u64);

/// What a writer's thread does with each line besides writing it, such as
/// handing it to another log. It runs on the writer thread, after the line
/// has gone to the file, and is given every line the queue took, whether or
/// not the file took it. It never runs on the thread that queued the line,
/// so it cannot slow that thread: a slow tap only fills the queue, which
/// then drops lines and counts them.
pub type Tap<T> = Box<dyn FnMut(&T) + Send>;

/// One JSON line per item, a decision record unless said otherwise.
pub struct Writer<T = Record> {
    tx: Option<SyncSender<T>>,
    counts: Counts,
    handle: Option<JoinHandle<u64>>,
}

/// A writer's counts so far, which can be read while it runs and after it
/// has ended.
#[derive(Clone, Debug, Default)]
pub struct Counts {
    written: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
    failed: Arc<AtomicU64>,
}

impl Counts {
    pub fn so_far(&self) -> Stats {
        let read = |n: &AtomicU64| n.load(Ordering::Relaxed);
        Stats { written: read(&self.written), dropped: read(&self.dropped), failed: read(&self.failed) }
    }
}

/// What a writer did over its life.
#[derive(Debug, PartialEq, Eq)]
pub struct Stats {
    pub written: u64,
    /// Records the full queue could not take.
    pub dropped: u64,
    /// Records lost to an I/O error, or to the writer thread having ended.
    pub failed: u64,
}

impl<T: Serialize + Send + 'static> Writer<T> {
    /// Open `path` for appending and start the writer thread. The log is
    /// never rotated.
    pub fn spawn(path: &Path, queue: usize) -> io::Result<Writer<T>> {
        Writer::spawn_rotating(path, queue, None)
    }

    /// As `spawn`, rotating the log as `rotation` says, if given.
    pub fn spawn_rotating(path: &Path, queue: usize, rotation: Option<Rotation>) -> io::Result<Writer<T>> {
        Writer::spawn_with_mode(path, queue, rotation, DEFAULT_MODE)
    }

    /// As `spawn_rotating`, making every file the writer makes, the log and
    /// each new one after a rotation or an error, with `mode`, less the
    /// umask. A file already there keeps its own mode.
    pub fn spawn_with_mode(path: &Path, queue: usize, rotation: Option<Rotation>, mode: u32) -> io::Result<Writer<T>> {
        Writer::spawn_tapped(path, queue, rotation, mode, None)
    }

    /// As `spawn_with_mode`, handing each line to `tap` as well, if given,
    /// on the writer thread ([`Tap`]).
    pub fn spawn_tapped(path: &Path, queue: usize, rotation: Option<Rotation>, mode: u32, tap: Option<Tap<T>>) -> io::Result<Writer<T>> {
        let counts = Counts::default();
        let mut sink = Sink::open(path, rotation, mode, Arc::clone(&counts.failed))?;
        sink.told = Arc::clone(&counts.written);
        let (tx, rx) = mpsc::sync_channel(queue);
        let handle = thread::Builder::new()
            .name("dlog-writer".into())
            .spawn(move || write_loop(sink, rx, tap))?;
        Ok(Writer {
            tx: Some(tx),
            counts,
            handle: Some(handle),
        })
    }

    /// Queue a record without blocking. Returns false if it was dropped.
    pub fn log(&self, record: T) -> bool {
        let Some(tx) = &self.tx else { return false };
        match tx.try_send(record) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                self.counts.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
            // The writer thread has ended: no wait would have found room.
            Err(TrySendError::Disconnected(_)) => {
                self.counts.failed.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Its counts, to be read as it goes on.
    pub fn counts(&self) -> Counts {
        self.counts.clone()
    }

    pub fn dropped(&self) -> u64 {
        self.counts.dropped.load(Ordering::Relaxed)
    }

    /// Records lost to I/O errors, or to the thread having ended, so far.
    pub fn failed(&self) -> u64 {
        self.counts.failed.load(Ordering::Relaxed)
    }

    /// Close the queue, wait for every queued record to be written, and
    /// report what happened. An error only if the writer thread panicked.
    pub fn finish(mut self) -> io::Result<Stats> {
        self.tx.take();
        let written = match self.handle.take() {
            Some(h) => h.join().map_err(|_| io::Error::other("dlog writer thread panicked"))?,
            None => 0,
        };
        Ok(Stats {
            written,
            dropped: self.dropped(),
            failed: self.failed(),
        })
    }
}

impl<T> Drop for Writer<T> {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// The writer thread's file.
struct Sink {
    path: PathBuf,
    rotation: Option<Rotation>,
    /// The mode of each file the writer makes.
    mode: u32,
    /// None after an I/O error, until the next record reopens the file.
    out: Option<BufWriter<File>>,
    /// The file `out` writes.
    id: FileId,
    /// Whether the path was a link when the writer was given it, and no
    /// rotation has moved that link since: it is then followed again.
    linked: bool,
    size: u64,
    /// The size to reach before a rotation is tried again, after one that
    /// failed; 0 if none has.
    after: u64,
    /// Records buffered since the last flush that succeeded.
    pending: u64,
    written: u64,
    /// `written`, for others to read ([`Counts`]).
    told: Arc<AtomicU64>,
    failed: Arc<AtomicU64>,
    said: Said,
}

/// How often at most the writer says that records are being lost, or that
/// the log cannot be rotated.
const SAY_EVERY: Duration = Duration::from_secs(60);

/// What the writer has said of its errors. A stretch of losses is said as it
/// begins, and with how many it cost once it is over, but no more than one a
/// minute, however often a volume that fills and empties has it fail; what
/// goes unsaid is counted in the next message.
#[derive(Default)]
struct Said {
    /// When a loss was last said.
    loss: Option<Instant>,
    /// When a rotation that failed was.
    rotation: Option<Instant>,
    /// How many records had been lost before the first loss that no message
    /// has counted yet.
    base: Option<u64>,
    /// Whether the loss going on now was said.
    now: bool,
}

impl Said {
    /// Whether to say an error now, `last` being when one was last said.
    fn may(last: &mut Option<Instant>, now: Instant) -> bool {
        let may = last.is_none_or(|t| now.duration_since(t) >= SAY_EVERY);
        if may {
            *last = Some(now);
        }
        may
    }

    /// Whether to say that records are being lost, `before` having been lost
    /// until now.
    fn losing(&mut self, now: Instant, before: u64) -> bool {
        self.base.get_or_insert(before);
        let say = !self.now && Said::may(&mut self.loss, now);
        self.now |= say;
        say
    }

    /// How many records were lost, `failed` in all, once they are written
    /// again: at once after a loss that was said, else when one may be.
    fn over(&mut self, now: Instant, failed: u64) -> Option<u64> {
        if self.base.is_none() || !(self.now || Said::may(&mut self.loss, now)) {
            return None;
        }
        self.end(failed)
    }

    /// How many records were lost that no message has counted.
    fn end(&mut self, failed: u64) -> Option<u64> {
        self.now = false;
        self.base.take().map(|b| failed - b)
    }
}

impl Sink {
    fn open(path: &Path, rotation: Option<Rotation>, mode: u32, failed: Arc<AtomicU64>) -> io::Result<Sink> {
        let (file, size, id) = open_append(path, mode, 0)?;
        Ok(Sink {
            path: path.to_path_buf(),
            rotation,
            mode,
            out: Some(BufWriter::new(file)),
            id,
            linked: fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink()),
            size,
            after: 0,
            pending: 0,
            written: 0,
            told: Arc::default(),
            failed,
            said: Said::default(),
        })
    }

    /// Open `path` again, for the records to come. What is there now may be
    /// anyone's who can write the folder, so nothing but a file is taken, and
    /// no link put there since is followed.
    fn reopen(&mut self) -> io::Result<()> {
        let flags = if self.linked { NO_WAIT } else { NO_WAIT | NO_FOLLOW };
        let (file, size, id) = open_append(&self.path, self.mode, flags)?;
        // A shorter one is another too, though it may have the last one's
        // inode number, which Linux gives out again at once.
        if id != self.id || size < self.size {
            self.after = 0;
        }
        (self.out, self.size, self.id) = (Some(BufWriter::new(file)), size, id);
        Ok(())
    }

    /// Between bursts, with nothing buffered: let the file go if `path` no
    /// longer names it, something else having moved or removed it, so that
    /// the next record makes it again rather than go where no one looks.
    fn follow(&mut self) {
        match fs::metadata(&self.path) {
            Ok(m) if (m.dev(), m.ino()) == self.id => self.size = m.len(),
            Err(e) if !matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => {}
            _ => self.out = None,
        }
    }

    fn record(&mut self, r: &impl Serialize) {
        let mut line = match serde_json::to_vec(r) {
            Ok(l) => l,
            Err(e) => {
                self.lost(1, "cannot serialise a record for", &io::Error::other(e));
                return;
            }
        };
        line.push(b'\n');
        if self.out.is_none()
            && let Err(e) = self.reopen()
        {
            self.lost(1, "cannot reopen", &e);
            return;
        }
        let Some(out) = &mut self.out else { return };
        if let Err(e) = out.write_all(&line) {
            self.pending += 1;
            self.lose("cannot write", &e);
            return;
        }
        self.pending += 1;
        self.size += line.len() as u64;
        if let Some(rot) = self.rotation
            && self.size >= rot.max_bytes.max(self.after)
            && self.flush()
        {
            // Rotation never loses a record: everything is flushed first, and
            // if `path` cannot be opened again, the next record tries.
            self.out = None;
            let rotated = rotate(&self.path, rot.keep);
            self.linked &= rotated.is_err();
            // What cannot be opened now is tried again, and said, at the next
            // record.
            let _ = self.reopen();
            self.after = match rotated {
                Ok(()) => 0,
                Err(e) => {
                    if Said::may(&mut self.said.rotation, Instant::now()) {
                        model::stderr_line!("dlog: cannot rotate {}: {e}; it is written on, past its size", self.path.display());
                    }
                    self.size + rot.max_bytes / 16 + 1
                }
            };
        }
    }

    /// Flush, and count the records it wrote or lost. True if it wrote them.
    fn flush(&mut self) -> bool {
        let Some(out) = &mut self.out else { return true };
        match out.flush() {
            Ok(()) => {
                let wrote = std::mem::take(&mut self.pending);
                self.written += wrote;
                self.told.store(self.written, Ordering::Relaxed);
                if wrote > 0
                    && let Some(lost) = self.said.over(Instant::now(), self.failed.load(Ordering::Relaxed))
                {
                    model::stderr_line!("dlog: {} is written again; {lost} record(s) were lost", self.path.display());
                }
                true
            }
            Err(e) => {
                self.lose("cannot write", &e);
                false
            }
        }
    }

    /// Count every buffered record as lost and close the file unflushed, so
    /// the next record starts afresh.
    fn lose(&mut self, what: &str, e: &io::Error) {
        if let Some(out) = self.out.take() {
            // Drop the buffer: flushing it again could repeat a partial write.
            let _ = out.into_parts();
        }
        let pending = std::mem::take(&mut self.pending);
        self.lost(pending, what, e);
    }

    /// Write what is left, and say what was lost and is not said yet.
    fn end(mut self) -> u64 {
        self.flush();
        if let Some(lost) = self.said.end(self.failed.load(Ordering::Relaxed)) {
            model::stderr_line!("dlog: the writer of {} ends; {lost} record(s) were lost", self.path.display());
        }
        self.written
    }

    /// Count `n` records lost, and say so ([`Said`]). What stderr cannot take
    /// is let go, as when the volume that failed the log holds stderr too:
    /// `eprintln!` would panic and end the writer.
    fn lost(&mut self, n: u64, what: &str, e: &io::Error) {
        let before = self.failed.fetch_add(n, Ordering::Relaxed);
        if self.said.losing(Instant::now(), before) {
            model::stderr_line!("dlog: {what} {}: {e}; the writer carries on, and counts the records lost until it can", self.path.display());
        }
    }
}

/// The most records written before a flush.
const MAX_BURST: usize = 4096;

fn write_loop<T: Serialize>(mut sink: Sink, rx: Receiver<T>, mut tap: Option<Tap<T>>) -> u64 {
    let mut take = |sink: &mut Sink, r: &T| {
        sink.record(r);
        if let Some(t) = tap.as_mut() {
            t(r);
        }
    };
    // Block for the first record, then drain whatever else is queued before
    // flushing, so a burst costs one flush rather than one per line; one
    // that does not end is flushed every so often too.
    while let Ok(first) = rx.recv() {
        sink.follow();
        burst(&rx, first, &mut |r| take(&mut sink, r));
        sink.flush();
    }
    sink.end()
}

/// Take `first` and what is queued behind it, [`MAX_BURST`] at most.
fn burst<T>(rx: &Receiver<T>, first: T, take: &mut dyn FnMut(&T)) {
    take(&first);
    for r in rx.try_iter().take(MAX_BURST) {
        take(&r);
    }
}

/// A line that did not parse or validate.
#[derive(Debug, PartialEq, Eq)]
pub struct BadLine {
    /// One-based line number.
    pub line: usize,
    pub error: String,
}

/// Everything read from one log file.
#[derive(Debug, Default)]
pub struct ReadReport {
    pub records: Vec<Record>,
    pub bad: Vec<BadLine>,
}

/// Read a decision log, keeping good records and reporting bad lines rather
/// than stopping at the first one. Blank lines are ignored.
pub fn read(path: &Path) -> io::Result<ReadReport> {
    read_from(BufReader::new(File::open(path)?))
}

/// As `read`, from any reader. A line that is not UTF-8 is a bad line, not
/// the end of the read.
pub fn read_from(input: impl BufRead) -> io::Result<ReadReport> {
    let mut report = ReadReport::default();
    for (i, line) in input.split(b'\n').enumerate() {
        let line = line?;
        let line = match std::str::from_utf8(&line) {
            Ok(l) => l.strip_suffix('\r').unwrap_or(l),
            Err(e) => {
                report.bad.push(BadLine {
                    line: i + 1,
                    error: format!("not UTF-8: {e}"),
                });
                continue;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let parsed: Result<Record, String> = serde_json::from_str::<Record>(line)
            .map_err(|e| format!("does not parse: {e}"))
            .and_then(|r| r.validate().map(|()| r).map_err(|e| format!("invalid: {e}")));
        match parsed {
            Ok(r) => report.records.push(r),
            Err(error) => report.bad.push(BadLine { line: i + 1, error }),
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn record(seq: u64) -> Record {
        let actor = ProcessInfo {
            pid: 100,
            token: ProcessToken::for_test(100, 1),
            path: "/bin/sh".into(),
            signing_id: None,
            team_id: None,
            code: None,
        };
        Record {
            late: false,
            mach_time: None,
            project: None,
            claimed_package: None,
            wrote: false,
            trunc: false,
            schema: SCHEMA,
            ts: rfc3339_utc(SystemTime::now()),
            run: "test".into(),
            seq,
            mode: Mode::Observe,
            event: EventKind::AuthExec,
            msg_version: 8,
            actor: actor.clone(),
            target: Target::Process(actor),
            parent_token: None,
            responsible_token: None,
            agent: None,
            marker: None,
            would: Verdict::Allow,
            sent: Answer::Allow,
            cache: false,
            credential_env: Vec::new(),
            tripwire: Vec::new(),
            npm_lifecycle_event: None,
            build_env: None,
            args: Vec::new(),
            rule: None,
            guard: None,
            latency_us: 3,
            case: None,
            canary: None,
        }
    }

    fn temp_path(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "dlog-test-{name}-{}-{nanos}.jsonl",
            std::process::id()
        ))
    }

    /// Run only as the child of the test below, its stderr a pipe no one
    /// reads. Exit 3 says the writer outlived the report of its error.
    #[test]
    #[ignore = "run only as a child whose stderr is gone"]
    fn an_error_reported_with_stderr_gone_child() {
        use std::os::unix::fs::PermissionsExt;
        if std::env::var_os("DLOG_TEST_STDERR_GONE").is_none() {
            return;
        }
        let dir = temp_path("stderr-gone");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log.jsonl");
        let mode = |m: u32| fs::set_permissions(&dir, fs::Permissions::from_mode(m)).unwrap();
        let w = Writer::spawn_rotating(&path, DEFAULT_QUEUE, Some(Rotation { max_bytes: 1, keep: 2 })).unwrap();
        // A rotation in a folder it cannot change fails, and is reported.
        mode(0o555);
        let first = w.log(record(0));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while fs::metadata(&path).map_or(0, |m| m.len()) == 0 && std::time::Instant::now() < deadline {
            thread::sleep(std::time::Duration::from_millis(5));
        }
        thread::sleep(std::time::Duration::from_millis(200));
        mode(0o755);
        let later = (1..4).all(|i| w.log(record(i)));
        let stats = w.finish();
        let _ = fs::remove_dir_all(&dir);
        let whole = first && later && matches!(stats, Ok(Stats { written: 4, dropped: 0, failed: 0 }));
        std::process::exit(if whole { 3 } else { 7 });
    }

    /// An I/O error reported to a stderr that cannot be written, as on a
    /// full volume, ends neither the writer nor the records after it.
    #[test]
    fn an_error_reported_with_stderr_gone_ends_nothing() {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "tests::an_error_reported_with_stderr_gone_child", "--nocapture", "--test-threads=1"])
            .env("DLOG_TEST_STDERR_GONE", "1")
            .stdout(std::process::Stdio::null())
            .stderr(writer)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(3));
    }

    #[test]
    fn writes_every_record_and_reads_them_back() {
        let path = temp_path("roundtrip");
        let w = Writer::spawn(&path, DEFAULT_QUEUE).unwrap();
        for i in 0..1000 {
            assert!(w.log(record(i)));
        }
        let stats = w.finish().unwrap();
        assert_eq!(stats, Stats { written: 1000, dropped: 0, failed: 0 });

        let report = read(&path).unwrap();
        assert!(report.bad.is_empty(), "{:?}", report.bad);
        assert_eq!(report.records.len(), 1000);
        assert!(report.records.iter().enumerate().all(|(i, r)| r.seq == i as u64));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_rotating_log_stays_bounded_and_keeps_every_record_it_can() {
        let path = temp_path("rotate");
        let line = (serde_json::to_vec(&record(0)).unwrap().len() + 1) as u64;
        // Room for about ten records a file, two old files kept.
        let rot = Rotation { max_bytes: line * 10, keep: 2 };
        let w = Writer::spawn_rotating(&path, DEFAULT_QUEUE, Some(rot)).unwrap();
        for i in 0..95 {
            assert!(w.log(record(i)));
        }
        assert_eq!(w.finish().unwrap().written, 95);
        // PATH, PATH.1 and PATH.2 exist; nothing older is kept.
        assert!(path.exists() && numbered(&path, 1).exists() && numbered(&path, 2).exists());
        assert!(!numbered(&path, 3).exists());
        let mut seqs = Vec::new();
        for p in [numbered(&path, 2), numbered(&path, 1), path.clone()] {
            let size = std::fs::metadata(&p).unwrap().len();
            // Each file ends within one record of the limit.
            assert!(size <= rot.max_bytes + line, "{} is {size} bytes", p.display());
            let report = read(&p).unwrap();
            assert!(report.bad.is_empty());
            seqs.extend(report.records.iter().map(|r| r.seq));
            std::fs::remove_file(&p).unwrap();
        }
        // The files kept hold the latest records, in order, with no gaps.
        let first = seqs[0];
        assert_eq!(seqs, (first..95).collect::<Vec<_>>());
        assert!(first > 0, "older records were rotated away");
    }

    /// Every file a writer makes has its mode: the first, and each new one
    /// after a rotation, so a log kept private by its mode stays so after it
    /// rotates. With no mode given, a writer makes a file as `OpenOptions`
    /// does, as `guardd`'s logs always were.
    #[test]
    fn every_file_a_rotating_writer_makes_has_its_mode() {
        use std::os::unix::fs::MetadataExt;
        let mode_of = |p: &Path| std::fs::metadata(p).unwrap().mode() & 0o777;
        let line = (serde_json::to_vec(&record(0)).unwrap().len() + 1) as u64;
        // One record a file: three records rotate three times.
        let rot = Rotation { max_bytes: line, keep: 2 };
        let path = temp_path("mode");
        let w = Writer::spawn_with_mode(&path, DEFAULT_QUEUE, Some(rot), 0o640).unwrap();
        for i in 0..3 {
            assert!(w.log(record(i)));
        }
        assert_eq!(w.finish().unwrap().written, 3);
        let files = [path.clone(), numbered(&path, 1), numbered(&path, 2)];
        let modes = files.iter().map(|p| mode_of(p)).collect::<Vec<_>>();
        // PATH was made after the last rotation, and holds nothing yet.
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        for p in &files {
            std::fs::remove_file(p).unwrap();
        }
        for m in modes {
            assert_eq!(m & !0o640, 0, "mode {m:o} gives more than 640");
            assert_eq!(m & 0o600, 0o600, "mode {m:o}");
        }

        let path = temp_path("default-mode");
        let w = Writer::spawn_rotating(&path, DEFAULT_QUEUE, Some(rot)).unwrap();
        assert!(w.log(record(0)));
        w.finish().unwrap();
        let reference = temp_path("default-mode-reference");
        OpenOptions::new().create(true).append(true).open(&reference).unwrap();
        let (new, rotated, plain) = (mode_of(&path), mode_of(&numbered(&path, 1)), mode_of(&reference));
        for p in [path.clone(), numbered(&path, 1), reference] {
            std::fs::remove_file(p).unwrap();
        }
        assert_eq!((new, rotated), (plain, plain));
    }

    #[test]
    fn rotate_shifts_numbered_files_and_drops_the_oldest() {
        let path = temp_path("shift");
        for (p, text) in [(&path, "now"), (&numbered(&path, 1), "one"), (&numbered(&path, 2), "two")] {
            std::fs::write(p, text).unwrap();
        }
        rotate(&path, 2).unwrap();
        assert!(!path.exists());
        assert_eq!(std::fs::read_to_string(numbered(&path, 1)).unwrap(), "now");
        assert_eq!(std::fs::read_to_string(numbered(&path, 2)).unwrap(), "one");
        assert!(!numbered(&path, 3).exists(), "two was dropped, not moved");
        for n in [1, 2] {
            std::fs::remove_file(numbered(&path, n)).unwrap();
        }
    }

    /// A rotation that fails, however often it is tried, costs no earlier
    /// file but the oldest: with nothing at the log's name it changes
    /// nothing, and where the log itself cannot be renamed, as an
    /// append-only one cannot, a second try finds the first one's gap.
    #[test]
    fn a_rotation_that_fails_again_and_again_keeps_the_earlier_files() {
        let dir = temp_path("stuck");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log.jsonl");
        for n in 1..=3 {
            std::fs::write(numbered(&path, n), n.to_string()).unwrap();
        }
        let kept = || (1..=4).map(|n| std::fs::read_to_string(numbered(&path, n)).unwrap_or_default()).collect::<Vec<_>>();
        for _ in 0..3 {
            assert!(rotate(&path, 3).is_err());
        }
        assert_eq!(kept(), ["1", "2", "3", ""]);
        #[cfg(target_os = "macos")]
        {
            let flags = |f: &str| {
                let done = std::process::Command::new("/usr/bin/chflags").arg(f).arg(&path).status();
                assert!(done.is_ok_and(|s| s.success()), "{f}");
            };
            std::fs::write(&path, "now").unwrap();
            flags("uappnd");
            for _ in 0..3 {
                assert!(rotate(&path, 3).is_err());
            }
            assert_eq!(kept(), ["", "1", "2", ""]);
            flags("nouappnd");
            rotate(&path, 3).unwrap();
            assert_eq!(kept(), ["now", "1", "2", ""]);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A tap is given every line the queue took, once and in order, on the
    /// writer thread, never on the thread that queued it.
    #[test]
    fn a_tap_sees_each_line_once_on_the_writer_thread() {
        let path = temp_path("tap");
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let into = Arc::clone(&seen);
        let tap: Tap<Record> = Box::new(move |r: &Record| {
            into.lock().unwrap().push((r.seq, std::thread::current().name().map(str::to_owned)));
        });
        let w = Writer::spawn_tapped(&path, DEFAULT_QUEUE, None, DEFAULT_MODE, Some(tap)).unwrap();
        for i in 0..100 {
            assert!(w.log(record(i)));
        }
        assert_eq!(w.finish().unwrap().written, 100);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.iter().map(|(s, _)| *s).collect::<Vec<_>>(), (0..100).collect::<Vec<_>>());
        assert!(seen.iter().all(|(_, t)| t.as_deref() == Some("dlog-writer")), "{seen:?}");
        assert_eq!(read(&path).unwrap().records.len(), 100);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn appends_rather_than_truncating() {
        let path = temp_path("append");
        for _ in 0..2 {
            let w = Writer::spawn(&path, 8).unwrap();
            w.log(record(0));
            w.finish().unwrap();
        }
        assert_eq!(read(&path).unwrap().records.len(), 2);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn never_blocks_and_counts_drops_when_full() {
        let path = temp_path("full");
        // A queue of one, flooded from this thread: some sends must be
        // dropped rather than waited for, and every record is either written
        // or counted as dropped.
        let w = Writer::spawn(&path, 1).unwrap();
        let mut accepted = 0u64;
        for i in 0..10_000 {
            if w.log(record(i)) {
                accepted += 1;
            }
        }
        let stats = w.finish().unwrap();
        assert_eq!(stats.written, accepted);
        assert_eq!(stats.written + stats.dropped, 10_000);
        std::fs::remove_file(&path).unwrap();
    }

    /// A new file given the removed one's inode number, as Linux does at
    /// once, is a new file: it does not wait to pass the old one's size.
    #[test]
    fn a_new_file_with_the_old_ones_number_has_its_own_size() {
        let path = temp_path("inode");
        let mut sink = Sink::open(&path, Some(Rotation { max_bytes: 100, keep: 1 }), DEFAULT_MODE, Arc::default()).unwrap();
        (sink.out, sink.size, sink.after) = (None, 5_000, 5_007);
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, "").unwrap();
        let m = std::fs::metadata(&path).unwrap();
        sink.id = (m.dev(), m.ino());
        sink.reopen().unwrap();
        assert_eq!((sink.size, sink.after), (0, 0));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn an_io_error_loses_only_its_records_and_the_writer_carries_on() {
        let dir = temp_path("io-error");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log.jsonl");
        let failed = Arc::new(AtomicU64::new(0));
        // Rotate after every record, so each one reopens the file.
        let mut sink = Sink::open(&path, Some(Rotation { max_bytes: 1, keep: 1 }), DEFAULT_MODE, Arc::clone(&failed)).unwrap();
        sink.record(&record(0));
        // The folder goes. The file already open still takes record 1, but
        // after it rotates the file cannot be opened again, so record 2 is
        // lost.
        std::fs::remove_dir_all(&dir).unwrap();
        sink.record(&record(1));
        sink.record(&record(2));
        assert!(sink.said.now, "said, though a rotation that failed was said just before");
        // It comes back: the writer picks up where it was.
        std::fs::create_dir_all(&dir).unwrap();
        sink.record(&record(3));
        sink.flush();
        assert_eq!((sink.written, failed.load(Ordering::Relaxed)), (3, 1));
        let kept = read(&numbered(&path, 1)).unwrap();
        assert_eq!(kept.records.iter().map(|r| r.seq).collect::<Vec<_>>(), vec![3]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn seqs(p: &Path) -> Vec<u64> {
        read(p).map(|r| r.records.iter().map(|r| r.seq).collect()).unwrap_or_default()
    }

    /// Wait for the writer to come to `done`, five seconds at most.
    fn until(done: impl Fn() -> bool) {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !done() && std::time::Instant::now() < end {
            thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    /// A log moved aside or removed by something else, as a log rotator or
    /// a clean-up does, is made again for the next record, which would
    /// otherwise go to a file no one can find; where it cannot be made, the
    /// record is counted as lost, not as written.
    #[test]
    fn a_log_taken_away_is_made_again_for_the_next_record() {
        let dir = temp_path("taken");
        std::fs::create_dir_all(&dir).unwrap();
        let (path, aside) = (dir.join("log.jsonl"), dir.join("aside"));
        let w = Writer::spawn(&path, DEFAULT_QUEUE).unwrap();
        w.log(record(0));
        until(|| seqs(&path) == [0]);
        std::fs::rename(&path, &aside).unwrap();
        w.log(record(1));
        until(|| seqs(&path) == [1]);
        assert_eq!((seqs(&aside), seqs(&path)), (vec![0], vec![1]), "moved aside");
        std::fs::remove_file(&path).unwrap();
        w.log(record(2));
        until(|| seqs(&path) == [2]);
        assert_eq!(seqs(&path), [2], "removed");
        std::fs::remove_dir_all(&dir).unwrap();
        w.log(record(3));
        assert_eq!(w.finish().unwrap(), Stats { written: 3, dropped: 0, failed: 1 }, "its folder gone too");
    }

    /// A record given to a writer whose thread has died is lost, and not one a
    /// full queue dropped.
    #[test]
    fn a_record_for_a_writer_that_has_died_is_lost_and_not_dropped_for_a_full_queue() {
        struct Panics;
        impl Serialize for Panics {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                panic!("the writer thread ends here")
            }
        }
        let dir = temp_path("died");
        std::fs::create_dir_all(&dir).unwrap();
        let w = Writer::spawn(&dir.join("log.jsonl"), 1 << 20).unwrap();
        let until = Instant::now() + Duration::from_secs(20);
        while w.log(Panics) && Instant::now() < until {
            thread::sleep(Duration::from_millis(1));
        }
        assert!(!w.log(Panics));
        assert_eq!((w.dropped(), w.failed()), (0, 2));
        assert!(w.finish().is_err());
        std::fs::remove_file(dir.join("log.jsonl")).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    /// The counts are read while the writer goes on, and stay readable once
    /// it has ended, the same as what it says at its end.
    #[test]
    fn the_counts_can_be_read_while_the_writer_runs_and_after() {
        let dir = temp_path("counts");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log.jsonl");
        let w = Writer::spawn(&path, 16).unwrap();
        let counts = w.counts();
        assert_eq!(counts.so_far(), Stats { written: 0, dropped: 0, failed: 0 });
        assert!(w.log(record(0)));
        let until = Instant::now() + Duration::from_secs(20);
        while counts.so_far().written == 0 && Instant::now() < until {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(counts.so_far().written, 1, "while it runs");
        std::fs::remove_dir_all(&dir).unwrap();
        while counts.so_far().failed == 0 && Instant::now() < until {
            w.log(record(1));
            thread::sleep(Duration::from_millis(5));
        }
        let at_the_end = w.finish().unwrap();
        assert!(at_the_end.failed > 0, "{at_the_end:?}");
        assert_eq!(counts.so_far(), at_the_end);
    }

    /// Where something else is put in the log's place, a link, a pipe or a
    /// folder, the records are counted as lost and the writer goes on, neither
    /// held by it nor writing where it leads. A log that was a link from the
    /// start is still followed.
    #[test]
    fn nothing_but_a_file_is_taken_in_the_logs_place() {
        let dir = temp_path("in-its-place");
        std::fs::create_dir_all(&dir).unwrap();
        let (path, target) = (dir.join("log.jsonl"), dir.join("target"));
        std::fs::write(&target, "").unwrap();
        let put: [&dyn Fn(); 3] = [
            &|| std::os::unix::fs::symlink(&target, &path).unwrap(),
            &|| assert!(std::process::Command::new("mkfifo").arg(&path).status().unwrap().success()),
            &|| std::fs::create_dir(&path).unwrap(),
        ];
        let failed = Arc::new(AtomicU64::new(0));
        for (i, put) in put.iter().enumerate() {
            let mut sink = Sink::open(&path, None, DEFAULT_MODE, Arc::clone(&failed)).unwrap();
            std::fs::remove_file(&path).unwrap();
            put();
            sink.follow();
            sink.record(&record(0));
            sink.flush();
            assert_eq!((sink.written, failed.load(Ordering::Relaxed)), (0, i as u64 + 1), "{i}");
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_dir(&path);
            sink.record(&record(1));
            assert!(sink.flush());
            assert_eq!(seqs(&path), [1]);
            std::fs::remove_file(&path).unwrap();
        }
        assert_eq!(std::fs::read(&target).unwrap(), b"", "nothing where the link led");

        std::os::unix::fs::symlink(&target, &path).unwrap();
        let mut sink = Sink::open(&path, None, DEFAULT_MODE, failed).unwrap();
        sink.out = None;
        sink.record(&record(2));
        assert!(sink.flush());
        assert_eq!(seqs(&target), [2]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A log that cannot be rotated is written on, and the next try waits
    /// until it has grown some more, rather than come at every record.
    #[test]
    fn a_rotation_that_failed_is_not_tried_at_every_record() {
        let dir = temp_path("put-off");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log.jsonl");
        // A folder that is not empty, where the oldest file would be.
        std::fs::create_dir_all(numbered(&path, 1).join("in")).unwrap();
        let line = serde_json::to_vec(&record(0)).unwrap().len() as u64 + 1;
        let mut sink = Sink::open(&path, Some(Rotation { max_bytes: line * 32, keep: 1 }), DEFAULT_MODE, Arc::default()).unwrap();
        let mut opened = 0;
        for i in 0..64 {
            let was = sink.after;
            sink.record(&record(i % 10));
            opened += u32::from(sink.after != was);
        }
        assert!((1..=17).contains(&opened), "tried {opened} times");
        sink.flush();
        assert_eq!((sink.written, seqs(&path).len()), (64, 64), "and nothing lost");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Each stretch of errors is said, and its end with how many it cost,
    /// not the first alone; but no more than one a minute.
    #[test]
    fn records_lost_are_said_each_time_and_how_many() {
        let dir = temp_path("said");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log.jsonl");
        let mut sink = Sink::open(&path, None, DEFAULT_MODE, Arc::default()).unwrap();
        for stretch in 0..2 {
            std::fs::remove_dir_all(&dir).unwrap();
            sink.follow();
            for i in 0..3 {
                sink.record(&record(i));
            }
            assert_eq!((sink.said.now, sink.said.base), (true, Some(stretch * 3)), "said");
            std::fs::create_dir_all(&dir).unwrap();
            sink.record(&record(9));
            assert!(sink.flush());
            assert_eq!((sink.said.now, sink.said.base), (false, None), "and that it is over");
            // As a minute later.
            sink.said.loss = None;
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Every record lost is in some message's count: those of a stretch too
    /// soon after the last to be said, and those a stretch lost before it
    /// was.
    #[test]
    fn a_stretch_not_said_at_once_is_counted_in_what_is_said_next() {
        let t = Instant::now();
        let mut said = Said::default();
        assert!(said.losing(t, 0) && !said.losing(t, 1));
        assert_eq!(said.over(t, 5), Some(5));
        assert_eq!(said.over(t, 5), None, "once");

        // A second stretch inside the minute, over before it is up: said by
        // the first write after that.
        let soon = t + SAY_EVERY / 2;
        assert!(!said.losing(soon, 5) && !said.losing(soon, 6));
        assert_eq!(said.over(soon, 7), None, "too soon");
        assert_eq!(said.over(t + SAY_EVERY, 7), Some(2));

        // One that begins inside the minute and is first said late.
        let t = t + SAY_EVERY;
        assert!(!said.losing(t + SAY_EVERY / 2, 7));
        assert!(said.losing(t + SAY_EVERY, 507) && !said.losing(t + SAY_EVERY * 3, 508));
        assert_eq!(said.over(t + SAY_EVERY * 3, 509), Some(502), "all of it");

        // One not said, then one that is.
        let t = t + SAY_EVERY;
        assert!(!said.losing(t + SAY_EVERY / 2, 509));
        assert_eq!(said.over(t + SAY_EVERY / 2, 510), None);
        assert!(said.losing(t + SAY_EVERY, 510));
        assert_eq!(said.over(t + SAY_EVERY, 512), Some(3), "both");
    }

    /// A log that cannot be rotated says so in a turn of its own, which takes
    /// none from the loss of records after it.
    #[test]
    fn a_rotation_that_failed_does_not_keep_a_loss_from_being_said() {
        let dir = temp_path("rotate-then-lose");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log.jsonl");
        std::fs::create_dir_all(numbered(&path, 1).join("in")).unwrap();
        let mut sink = Sink::open(&path, Some(Rotation { max_bytes: 1, keep: 1 }), DEFAULT_MODE, Arc::default()).unwrap();
        sink.record(&record(0));
        assert!(sink.after > 0 && sink.said.rotation.is_some(), "a rotation failed and was said");
        std::fs::remove_dir_all(&dir).unwrap();
        sink.follow();
        sink.record(&record(1));
        assert!(sink.said.now, "the loss is said");
    }

    /// Nothing is said to be written again until a record has been.
    #[test]
    fn a_flush_of_nothing_does_not_end_a_stretch() {
        let dir = temp_path("nothing-written");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log.jsonl");
        let mut sink = Sink::open(&path, None, DEFAULT_MODE, Arc::default()).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        sink.follow();
        sink.record(&record(0));
        std::fs::create_dir_all(&dir).unwrap();
        sink.reopen().unwrap();
        assert!(sink.flush());
        assert!(sink.said.now, "still losing, as far as is known");
        sink.record(&record(1));
        assert!(sink.flush() && !sink.said.now);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Records that never stop coming are flushed every so many all the same.
    #[test]
    fn a_burst_that_does_not_end_is_cut() {
        let (tx, rx) = mpsc::sync_channel(1);
        // Each record queues the next, up to far more than a burst.
        let mut taken = 0;
        burst(&rx, 0, &mut |n| {
            taken += 1;
            if *n < MAX_BURST * 4 {
                tx.send(n + 1).unwrap();
            }
        });
        assert_eq!(taken, MAX_BURST + 1);
    }

    /// What was lost and not yet said is said when the writer ends.
    #[test]
    fn a_writer_that_ends_says_what_it_has_not_said() {
        let t = Instant::now();
        let mut said = Said::default();
        assert_eq!(said.end(0), None);
        said.losing(t, 0);
        said.over(t, 1);
        said.losing(t, 1);
        assert_eq!(said.end(4), Some(3));
    }

    #[test]
    fn a_torn_last_line_is_ended_before_the_next_record() {
        let path = temp_path("torn");
        let good = serde_json::to_string(&record(0)).unwrap();
        // A crash part way through the second record.
        std::fs::write(&path, format!("{good}\n{}", &good[..20])).unwrap();
        let w = Writer::spawn(&path, 8).unwrap();
        assert!(w.log(record(1)));
        assert_eq!(w.finish().unwrap().written, 1);
        let report = read(&path).unwrap();
        assert_eq!(report.records.iter().map(|r| r.seq).collect::<Vec<_>>(), vec![0, 1]);
        assert_eq!(report.bad.iter().map(|b| b.line).collect::<Vec<_>>(), vec![2]);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_line_that_is_not_utf8_is_a_bad_line_not_the_end() {
        let good = serde_json::to_string(&record(0)).unwrap();
        let mut input = b"\xff\xfe{}\n".to_vec();
        input.extend_from_slice(format!("{good}\r\n{good}\n").as_bytes());
        let report = read_from(&input[..]).unwrap();
        assert_eq!(report.records.len(), 2);
        assert_eq!(report.bad.len(), 1);
        assert!(report.bad[0].error.starts_with("not UTF-8"));
    }

    /// How a reader handles fields it does not expect: an unknown field is
    /// passed over, a missing field that may be empty reads as none, and a
    /// missing required field, or a value no variant names, makes the line
    /// a bad one.
    #[test]
    fn unknown_and_missing_fields_are_read_as_documented() {
        let full = serde_json::to_value(record(7)).unwrap();
        let mut later = full.clone();
        later["added_later"] = serde_json::json!({ "any": 1 });
        let mut sparse = full.clone();
        for key in ["parent_token", "responsible_token", "agent", "marker", "rule", "case"] {
            assert!(sparse.as_object_mut().unwrap().remove(key).is_some(), "{key}");
        }
        let mut no_seq = full.clone();
        no_seq.as_object_mut().unwrap().remove("seq");
        let mut future = full;
        future["event"] = "auth_future".into();
        let input = [&later, &sparse, &no_seq, &future].map(|v| format!("{v}\n")).concat();
        let report = read_from(input.as_bytes()).unwrap();
        assert_eq!(report.records.len(), 2);
        assert!(report.records.iter().all(|r| r.seq == 7 && r.agent.is_none() && r.rule.is_none() && r.case.is_none()));
        assert_eq!(report.bad.iter().map(|b| b.line).collect::<Vec<_>>(), vec![3, 4]);
    }

    #[test]
    fn reports_bad_lines_with_their_numbers() {
        let good = serde_json::to_string(&record(0)).unwrap();
        let mut deny_in_observe = record(1);
        deny_in_observe.sent = Answer::Deny;
        let invalid = serde_json::to_string(&deny_in_observe).unwrap();
        let input = format!("{good}\n\nnot json\n{invalid}\n{good}\n");
        let report = read_from(input.as_bytes()).unwrap();
        assert_eq!(report.records.len(), 2);
        assert_eq!(report.bad.len(), 2);
        assert_eq!(report.bad[0].line, 3);
        assert!(report.bad[0].error.starts_with("does not parse"));
        assert_eq!(report.bad[1].line, 4);
        assert!(report.bad[1].error.contains("observe mode answered deny"));
    }
}
