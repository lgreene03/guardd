//! The record of host keys sessions have signed in to (R-039): the file
//! each daemon keeps it in, which it reads as it reads its guards file and
//! writes whole, the same on both platforms. The decisions and the text are
//! `policy::hosts`'s.
//!
//! The record is the daemon's alone, in its own folder. It is read only while
//! the file and every folder above it are root's and no one else may write
//! them, as a regular file, the file opened being the one whose folders were
//! checked (`control::trust`, the check the guards file is read by); and
//! written only into such folders, to a file of its own beside it, mode 600,
//! synced to the disk, renamed into place and its folder synced. A record that is not read,
//! because it is refused or cannot be read, is no record: every host is told
//! as new until it can be, said once, and nothing is written over what was
//! refused. Whatever of it is read is read a line at a time, so that a line
//! that is not a record is left out and no other.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use policy::hosts::{Decision, Hosts, MAX_INPUT, Signin};

use crate::trust;

/// Where a record lives: read from its end, written whole.
pub trait Place: Send {
    /// The record's last `max` bytes; None if there is none yet; why not if
    /// it is refused or cannot be read.
    fn read(&self, max: u64) -> Result<Option<Vec<u8>>, String>;
    /// The record's whole text, written in place of what is there.
    fn write(&self, text: &[u8]) -> Result<(), String>;
}

/// The record as `guardd` keeps it, in a file of root's.
pub struct Root {
    path: PathBuf,
}

impl Root {
    pub fn new(path: impl Into<PathBuf>) -> Root {
        Root { path: path.into() }
    }
}

impl Place for Root {
    fn read(&self, max: u64) -> Result<Option<Vec<u8>>, String> {
        match trust::read_trusted_tail(&self.path, max) {
            Ok(bytes) => Ok(Some(bytes)),
            // Not `exists()`, which follows a link: a dangling link is
            // refused, not missing.
            Err(_) if std::fs::symlink_metadata(&self.path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) => Ok(None),
            Err(why) => Err(why),
        }
    }

    fn write(&self, text: &[u8]) -> Result<(), String> {
        trust::folders_trusted(&self.path)?;
        write_atomic(&self.path, text).map_err(|e| format!("{}: {e}", self.path.display()))
    }
}

/// `text` written whole to a file of its own beside `path`, mode 600, synced
/// to the disk, and renamed into place: a reader sees the old record or the
/// new, never part of one.
pub fn write_atomic(path: &Path, text: &[u8]) -> std::io::Result<()> {
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".new");
    trust::replace(path, &path.with_file_name(name), text, 0o600)
}

/// The least time between two writes of the record when it is written off
/// the thread that decides: a flood of tells is one write a second.
pub const WRITE_INTERVAL: Duration = Duration::from_secs(1);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a writer thread is given and what it found.
#[derive(Default)]
struct Slot {
    /// The newest text, not yet written: a newer one replaces it.
    text: Option<Vec<u8>>,
    /// Whether a write is under way.
    busy: bool,
    /// How the last write ended, until it is looked at.
    last: Option<Result<(), String>>,
    ended: bool,
    writes: u64,
}

struct Shared {
    slot: Mutex<Slot>,
    wake: Condvar,
}

/// The thread that writes the record, at most once for each interval and
/// always the newest text, so that deciding never waits for the disk.
struct Background {
    shared: Arc<Shared>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Background {
    fn start(place: Arc<Mutex<Box<dyn Place>>>, interval: Duration) -> Background {
        let shared = Arc::new(Shared { slot: Mutex::new(Slot::default()), wake: Condvar::new() });
        let mine = Arc::clone(&shared);
        let handle = std::thread::Builder::new()
            .name("signed-hosts".into())
            .spawn(move || {
                loop {
                    let text = {
                        let mut slot = lock(&mine.slot);
                        while slot.text.is_none() && !slot.ended {
                            slot = mine.wake.wait(slot).unwrap_or_else(PoisonError::into_inner);
                        }
                        let Some(text) = slot.text.take() else { return };
                        slot.busy = true;
                        text
                    };
                    let result = lock(&place).write(&text);
                    let mut slot = lock(&mine.slot);
                    slot.busy = false;
                    slot.writes += 1;
                    slot.last = Some(result);
                    mine.wake.notify_all();
                    // The interval, cut short only by an end.
                    let began = std::time::Instant::now();
                    while !slot.ended && began.elapsed() < interval {
                        let left = interval.saturating_sub(began.elapsed());
                        slot = mine.wake.wait_timeout(slot, left).unwrap_or_else(PoisonError::into_inner).0;
                    }
                }
            })
            .ok();
        Background { shared, handle }
    }

    fn submit(&self, text: Vec<u8>) {
        lock(&self.shared.slot).text = Some(text);
        self.shared.wake.notify_all();
    }

    fn take_last(&self) -> Option<Result<(), String>> {
        lock(&self.shared.slot).last.take()
    }

    fn flush(&self) {
        let mut slot = lock(&self.shared.slot);
        while (slot.text.is_some() || slot.busy) && !slot.ended {
            slot = self.shared.wake.wait_timeout(slot, Duration::from_millis(50)).unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    fn writes(&self) -> u64 {
        lock(&self.shared.slot).writes
    }
}

impl Drop for Background {
    fn drop(&mut self) {
        lock(&self.shared.slot).ended = true;
        self.shared.wake.notify_all();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// The record, in memory and in its place.
pub struct Store {
    place: Arc<Mutex<Box<dyn Place>>>,
    hosts: Hosts,
    /// Whether the place may be written: not while it is refused.
    writable: bool,
    /// Whether a failed write was said, until one succeeds.
    said: bool,
    /// The writer thread, if the record is written off the deciding thread.
    background: Option<Background>,
    interval: Duration,
}

impl Store {
    /// The record at `place`, and what to say of it, once: why it is not
    /// used, or how many of its lines were left out.
    pub fn load(place: Box<dyn Place>) -> (Store, Option<String>) {
        let (hosts, writable, note) = match place.read(MAX_INPUT as u64 + 1) {
            Ok(None) => (Hosts::default(), true, None),
            Ok(Some(bytes)) => {
                let (hosts, skipped) = Hosts::read(&bytes);
                let note = (skipped > 0).then(|| {
                    format!(
                        "{skipped} line{} of the record of host keys signed in to could not be read and {} left out, so a host only {} held is told again when a session signs in to it",
                        if skipped == 1 { "" } else { "s" },
                        if skipped == 1 { "is" } else { "are" },
                        if skipped == 1 { "it" } else { "they" }
                    )
                });
                (hosts, true, note)
            }
            Err(why) => (
                Hosts::default(),
                false,
                Some(format!("the record of host keys signed in to is not used and not written, so every host a session signs in to is told as new until it can be read: {why}")),
            ),
        };
        (Store { place: Arc::new(Mutex::new(place)), hosts, writable, said: false, background: None, interval: WRITE_INTERVAL }, note)
    }

    /// As [`Store::load`], the record written by a thread of its own, at
    /// most once in `interval`, the newest text each time, so that a flood
    /// of tells is a few writes and none is waited for.
    pub fn load_background(place: Box<dyn Place>, interval: Duration) -> (Store, Option<String>) {
        let (mut store, note) = Store::load(place);
        store.interval = interval;
        if store.writable {
            store.background = Some(Background::start(Arc::clone(&store.place), interval));
        }
        (store, note)
    }

    /// Wait for the text given to the writer thread to be written. Nothing
    /// where the record is written where it is decided.
    pub fn flush(&self) {
        if let Some(b) = &self.background {
            b.flush();
        }
    }

    /// How many times the record has been written by the writer thread.
    pub fn background_writes(&self) -> u64 {
        self.background.as_ref().map_or(0, Background::writes)
    }

    /// A record that is none: nothing is read, and nothing is written.
    pub fn unused() -> Store {
        struct Nowhere;
        impl Place for Nowhere {
            fn read(&self, _: u64) -> Result<Option<Vec<u8>>, String> {
                Ok(None)
            }
            fn write(&self, _: &[u8]) -> Result<(), String> {
                Err("there is no place for it".to_owned())
            }
        }
        Store { place: Arc::new(Mutex::new(Box::new(Nowhere))), hosts: Hosts::default(), writable: false, said: false, background: None, interval: WRITE_INTERVAL }
    }

    /// What `signin` is given at `now`, seconds since the epoch; a record
    /// kept is written at once, and a failure to write said once through
    /// `say` and never held against the telling.
    pub fn decide(&mut self, signin: &Signin<'_>, now: u64, say: &dyn Fn(&str)) -> Decision {
        let decision = self.hosts.decide(signin, now);
        if matches!(&decision, Decision::Tell(t) if t.record.is_some()) && self.writable {
            let text = self.hosts.text().into_bytes();
            let result = match &self.background {
                Some(b) => {
                    b.submit(text);
                    b.take_last()
                }
                None => Some(lock(&self.place).write(&text)),
            };
            match result {
                Some(Ok(())) => self.said = false,
                Some(Err(why)) if !self.said => {
                    self.said = true;
                    say(&format!("could not write the record of host keys signed in to ({why}); a host told since is told again after a restart"));
                }
                _ => {}
            }
        }
        decision
    }

    /// The records, as they are kept now.
    pub fn hosts(&self) -> &Hosts {
        &self.hosts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::AgentKind;
    use policy::hosts::{Fingerprint, Seen, Session};
    use std::cell::RefCell;
    use std::os::unix::fs::MetadataExt;

    fn folder(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("guardd-hosts-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        d
    }

    fn fp(n: u8) -> Fingerprint {
        Fingerprint::of_digest(&[n; 32])
    }

    /// A place with no check of owners, for the logic: the real check is
    /// root's, which a test run by a developer's account never is.
    struct Plain(PathBuf);

    impl Place for Plain {
        fn read(&self, max: u64) -> Result<Option<Vec<u8>>, String> {
            match std::fs::read(&self.0) {
                Ok(b) => Ok(Some(b[b.len().saturating_sub(usize::try_from(max).unwrap_or(usize::MAX))..].to_vec())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e.to_string()),
            }
        }

        fn write(&self, text: &[u8]) -> Result<(), String> {
            write_atomic(&self.0, text).map_err(|e| e.to_string())
        }
    }

    /// A place that reads and writes as it is told to.
    struct Told {
        read: Result<Option<Vec<u8>>, String>,
        fail_write: bool,
        wrote: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    }

    impl Place for Told {
        fn read(&self, _: u64) -> Result<Option<Vec<u8>>, String> {
            self.read.clone()
        }

        fn write(&self, text: &[u8]) -> Result<(), String> {
            if self.fail_write {
                return Err("no space".into());
            }
            self.wrote.lock().unwrap().push(text.to_vec());
            Ok(())
        }
    }

    fn signin(uid: u32, session: &str, f: Fingerprint) -> Signin<'_> {
        Signin { uid: Some(uid), pid: 812, session: Some(Session { id: session, kind: Some(AgentKind::ClaudeCode) }), fingerprint: Some(f), hint: None, doubt: None }
    }

    /// A record is written whole to a file of its own beside it, mode 600,
    /// and renamed into place: no file of its own is left, the old record is
    /// replaced whole, and a failure leaves the old one and no file behind.
    #[test]
    fn a_record_is_written_whole_beside_itself_and_renamed_into_place() {
        let d = folder("atomic");
        let path = d.join("signed-hosts");
        write_atomic(&path, b"first\n").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first\n");
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600, "no one else reads it");
        write_atomic(&path, b"second\n").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second\n");
        assert!(!d.join("signed-hosts.new").exists(), "nothing left beside it");
        // A file of its own's name taken by a link is replaced, never followed.
        std::os::unix::fs::symlink(d.join("elsewhere"), d.join("signed-hosts.new")).unwrap();
        write_atomic(&path, b"third\n").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"third\n");
        assert!(!d.join("elsewhere").exists(), "the link was not written through");
        // The place it is renamed onto cannot take it: the old record stays.
        std::fs::create_dir(d.join("taken")).unwrap();
        assert!(write_atomic(&d.join("taken"), b"x").is_err());
        assert!(!d.join("taken.new").exists(), "a failed write leaves no file behind");
        assert!(write_atomic(&d.join("none").join("signed-hosts"), b"x").is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The record as `guardd` keeps it is read by the guards file's own
    /// check and written only below root's folders: a file or folders the
    /// developer's account owns, a link and a folder are never used, and one
    /// missing is none and no fault.
    #[test]
    fn the_record_is_used_only_where_the_guards_file_would_be() {
        let d = folder("root");
        let path = d.join("signed-hosts");
        let place = Root::new(&path);
        assert_eq!(place.read(1000), Ok(None), "none yet");
        std::fs::write(&path, "x\n").unwrap();
        let owned_by_root = std::fs::metadata(&path).unwrap().uid() == 0;
        if !owned_by_root {
            let refused = place.read(1000).unwrap_err();
            assert!(refused.contains("root"), "{refused}");
            assert!(place.write(b"x").is_err(), "nor written below a folder that is not root's");
            assert_eq!(std::fs::read(&path).unwrap(), b"x\n", "what was refused is left alone");
        }
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(d.join("elsewhere"), &path).unwrap();
        assert_eq!(place.read(1000), Err("it is a symbolic link".into()), "a dangling link is refused, not missing");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(place.read(1000).is_err(), "a folder");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// What stands where the record should is judged once it is open, never
    /// waited on: a FIFO is refused without hanging `guardd`, and so is a
    /// link swapped in for the file.
    #[test]
    fn a_fifo_or_a_swapped_in_link_is_refused_and_never_waited_on() {
        let d = folder("fifo");
        let path = d.join("signed-hosts");
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a NUL-terminated path in a folder of this test's own.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let at = path.clone();
        std::thread::spawn(move || {
            let _ = tx.send(Root::new(at).read(1000));
        });
        let read = rx.recv_timeout(std::time::Duration::from_secs(2)).expect("a FIFO is not waited on");
        assert!(read.is_err(), "{read:?}");
        std::fs::remove_file(&path).unwrap();
        std::fs::write(d.join("real"), "501 x\n").unwrap();
        std::os::unix::fs::symlink(d.join("real"), &path).unwrap();
        assert_eq!(Root::new(&path).read(1000), Err("it is a symbolic link".into()));
        let (s, note) = Store::load(Box::new(Root::new(&path)));
        assert!(!s.writable && note.is_some_and(|n| n.contains("not used and not written") && n.ends_with("it is a symbolic link")));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A record missing is empty and said nothing of; a record that is
    /// refused is empty, not written and said, once, with why; lines left out
    /// are said and counted; the rest is read.
    #[test]
    fn a_record_that_cannot_be_used_is_empty_and_said_so() {
        let wrote = std::sync::Arc::default();
        let place = |read| Box::new(Told { read, fail_write: false, wrote: std::sync::Arc::clone(&wrote) });
        let (s, note) = Store::load(place(Ok(None)));
        assert!(s.hosts().is_empty() && note.is_none() && s.writable);
        let a = Seen { uid: 501, fingerprint: fp(1), first_seen: 1, kind: AgentKind::Codex };
        let text = format!("{}junk\n\n{}", a.line(), "\0".repeat(5));
        let (s, note) = Store::load(place(Ok(Some(text.into_bytes()))));
        assert_eq!(s.hosts().len(), 1);
        assert_eq!(note.as_deref(), Some("2 lines of the record of host keys signed in to could not be read and are left out, so a host only they held is told again when a session signs in to it"));
        let (s, note) = Store::load(place(Ok(Some(format!("junk\n{}", a.line()).into_bytes()))));
        assert!(note.unwrap().starts_with("1 line of the record") && s.hosts().len() == 1);
        let (s, note) = Store::load(place(Err("it is a symbolic link".into())));
        assert!(s.hosts().is_empty() && !s.writable);
        let note = note.unwrap();
        assert!(note.contains("not used and not written") && note.ends_with("it is a symbolic link"), "{note}");
    }

    /// A refused record is never written over, and a host in it is told as
    /// new each time it is not remembered: the new host told twice is one
    /// told and then known, in memory alone.
    #[test]
    fn a_record_that_was_refused_is_never_written_over() {
        let wrote: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>> = std::sync::Arc::default();
        let (mut s, _) = Store::load(Box::new(Told { read: Err("not root's".into()), fail_write: false, wrote: std::sync::Arc::clone(&wrote) }));
        let said = RefCell::new(Vec::new());
        let say = |l: &str| said.borrow_mut().push(l.to_owned());
        assert!(matches!(s.decide(&signin(501, "1.1", fp(1)), 10, &say), Decision::Tell(_)), "told as new, though it may be in the refused record");
        assert_eq!(s.decide(&signin(501, "1.1", fp(1)), 11, &say), Decision::Known, "known in memory");
        assert!(wrote.lock().unwrap().is_empty(), "nothing written over what was refused");
        assert!(said.borrow().is_empty());
    }

    /// A host told is written at once, the whole record, never when it is
    /// known, over its limit or unreadable; a write that fails is said once
    /// and held against nothing: the host is told all the same.
    #[test]
    fn a_host_told_is_written_and_a_failure_to_write_is_said_once() {
        let wrote: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>> = std::sync::Arc::default();
        let (mut s, _) = Store::load(Box::new(Told { read: Ok(None), fail_write: false, wrote: std::sync::Arc::clone(&wrote) }));
        let said = RefCell::new(Vec::new());
        let say = |l: &str| said.borrow_mut().push(l.to_owned());
        assert!(matches!(s.decide(&signin(501, "1.1", fp(1)), 10, &say), Decision::Tell(_)));
        assert!(matches!(s.decide(&signin(501, "1.1", fp(2)), 11, &say), Decision::Tell(_)));
        assert_eq!(s.decide(&signin(501, "1.1", fp(1)), 12, &say), Decision::Known);
        let mut unreadable = signin(501, "1.1", fp(3));
        unreadable.fingerprint = None;
        assert!(matches!(s.decide(&unreadable, 13, &say), Decision::Tell(_)), "told");
        assert_eq!(wrote.lock().unwrap().len(), 2, "written for each host kept, and only then");
        let last = String::from_utf8(wrote.lock().unwrap()[1].clone()).unwrap();
        assert_eq!(last.lines().count(), 2, "the whole record each time");
        assert!(last.lines().all(|l| l.starts_with("501 ") && l.ends_with(" claude_code")), "{last}");
        let (mut s, _) = Store::load(Box::new(Told { read: Ok(None), fail_write: true, wrote: std::sync::Arc::default() }));
        for i in 1..=3 {
            assert!(matches!(s.decide(&signin(501, &format!("{i}.1"), fp(i)), 20, &say), Decision::Tell(_)), "told though it could not be written");
        }
        assert_eq!(said.borrow().len(), 1, "said once: {:?}", said.borrow());
        assert!(said.borrow()[0].contains("no space"));
    }

    /// A record written and read back through a file is the same record, and
    /// a restart remembers: the host told is known the next time.
    #[test]
    fn a_host_told_is_known_after_a_restart() {
        let d = folder("restart");
        let path = d.join("signed-hosts");
        let say = |_: &str| {};
        let (mut s, note) = Store::load(Box::new(Plain(path.clone())));
        assert!(note.is_none());
        for n in 1..=3 {
            assert!(matches!(s.decide(&signin(501, "1.1", fp(n)), 100 + u64::from(n), &say), Decision::Tell(_)));
        }
        let (mut again, note) = Store::load(Box::new(Plain(path.clone())));
        assert!(note.is_none());
        assert_eq!(again.hosts().len(), 3);
        assert!(matches!(again.decide(&signin(501, "9.9", fp(2)), 200, &say), Decision::Tell(t) if t.known && t.record.is_none()), "known, and new to this session");
        assert_eq!(again.decide(&signin(501, "9.9", fp(2)), 201, &say), Decision::Known);
        assert!(matches!(again.decide(&signin(502, "9.9", fp(2)), 200, &say), Decision::Tell(_)), "another account's");
        // A record cut in the middle of its last line reads whole but for it.
        let text = std::fs::read(&path).unwrap();
        std::fs::write(&path, &text[..text.len() - 20]).unwrap();
        let (cut, note) = Store::load(Box::new(Plain(path.clone())));
        assert!(note.is_some_and(|n| n.starts_with("1 line")), "the cut line is left out and said");
        assert!(cut.hosts().len() >= 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A record of 10 MB is read to its bound alone, from its end, and a
    /// store loaded from it holds no more than the bound.
    #[test]
    fn a_record_of_ten_megabytes_is_read_to_its_bound_alone() {
        let d = folder("big");
        let path = d.join("signed-hosts");
        let big: String = (0..170_000u32).map(|i| Seen { uid: 501, fingerprint: Fingerprint::of_digest(&[(i % 251) as u8, (i / 251) as u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), first_seen: u64::from(i), kind: AgentKind::Aider }.line()).collect();
        assert!(big.len() > 9_000_000);
        std::fs::write(&path, &big).unwrap();
        let began = std::time::Instant::now();
        let (s, _) = Store::load(Box::new(Plain(path)));
        assert!(began.elapsed() < std::time::Duration::from_secs(1), "{:?}", began.elapsed());
        assert!(s.hosts().len() <= policy::hosts::MAX_RECORDS && s.hosts().len() > 1000);
        let newest = s.hosts().records().last().unwrap();
        assert_eq!(newest.first_seen, 169_999, "the newest end was read");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The record is asked for to its bound and no further: one byte more
    /// than the most that is read back, so that a record past it is known to
    /// be cut.
    #[test]
    fn the_record_is_asked_for_to_its_bound_and_no_further() {
        struct Counting(std::sync::Arc<std::sync::Mutex<Vec<u64>>>);
        impl Place for Counting {
            fn read(&self, max: u64) -> Result<Option<Vec<u8>>, String> {
                self.0.lock().unwrap().push(max);
                Ok(None)
            }
            fn write(&self, _: &[u8]) -> Result<(), String> {
                Ok(())
            }
        }
        let asked = std::sync::Arc::default();
        let _ = Store::load(Box::new(Counting(std::sync::Arc::clone(&asked))));
        assert_eq!(*asked.lock().unwrap(), vec![MAX_INPUT as u64 + 1]);
    }

    /// A write that failed is said once, and a write that then succeeded
    /// puts it right: a failure after that is said again.
    #[test]
    fn a_failure_after_a_recovery_is_said_again() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct Flaky(std::sync::Arc<AtomicBool>);
        impl Place for Flaky {
            fn read(&self, _: u64) -> Result<Option<Vec<u8>>, String> {
                Ok(None)
            }
            fn write(&self, _: &[u8]) -> Result<(), String> {
                if self.0.load(Ordering::Relaxed) { Err("no space".into()) } else { Ok(()) }
            }
        }
        let failing = std::sync::Arc::new(AtomicBool::new(true));
        let (mut store, _) = Store::load(Box::new(Flaky(std::sync::Arc::clone(&failing))));
        let said = RefCell::new(0u32);
        let say = |_: &str| *said.borrow_mut() += 1;
        store.decide(&signin(1, "s", fp(1)), 10, &say);
        store.decide(&signin(1, "s", fp(2)), 11, &say);
        assert_eq!(*said.borrow(), 1, "said once");
        failing.store(false, Ordering::Relaxed);
        store.decide(&signin(1, "s", fp(3)), 12, &say);
        failing.store(true, Ordering::Relaxed);
        store.decide(&signin(1, "s", fp(4)), 13, &say);
        assert_eq!(*said.borrow(), 2, "said again after it had been put right");
    }

    fn fpn(n: u64) -> Fingerprint {
        let mut d = [0u8; 32];
        d[..8].copy_from_slice(&n.to_le_bytes());
        Fingerprint::of_digest(&d)
    }

    type Wrote = std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>;

    fn told_place(fail: bool) -> (Box<dyn Place>, Wrote) {
        let wrote: Wrote = std::sync::Arc::default();
        (Box::new(Told { read: Ok(None), fail_write: fail, wrote: std::sync::Arc::clone(&wrote) }), wrote)
    }

    /// A flood of tells from many accounts is written a few times by a
    /// thread of its own, never one write for each, and what is written last
    /// is every record there is; deciding does not wait for the writes.
    #[test]
    fn a_flood_of_tells_is_a_few_writes_of_the_newest_text() {
        let (place, wrote) = told_place(false);
        let (mut store, _) = Store::load_background(place, Duration::from_millis(150));
        let began = std::time::Instant::now();
        for uid in 1..=20u32 {
            for k in 0..8u64 {
                let id = format!("s{uid}");
                let d = store.decide(&signin(uid, &id, fpn(uid as u64 * 100 + k)), 100, &|_| {});
                assert!(matches!(d, Decision::Tell(_)));
            }
        }
        assert!(began.elapsed() < Duration::from_secs(1), "deciding waited: {:?}", began.elapsed());
        store.flush();
        let writes = wrote.lock().unwrap().len();
        assert!((1..=4).contains(&writes), "{writes} writes for 160 tells");
        let last = wrote.lock().unwrap().last().cloned().unwrap();
        assert_eq!(last, store.hosts().text().into_bytes(), "the newest text is the one written last");
        assert_eq!(store.hosts().len(), 160);
        assert_eq!(store.background_writes() as usize, writes);
    }

    /// A hundred sessions minted in a second tell sixteen hosts and write the
    /// record a few times: neither is multiplied by the sessions.
    #[test]
    fn minted_sessions_multiply_neither_the_tells_nor_the_writes() {
        let (place, wrote) = told_place(false);
        let (mut store, _) = Store::load_background(place, Duration::from_millis(200));
        let mut told_n = 0;
        for i in 0..100u64 {
            let id = format!("minted{i}");
            for k in 0..9u64 {
                if matches!(store.decide(&signin(501, &id, fpn(i * 10 + k)), 50, &|_| {}), Decision::Tell(_)) {
                    told_n += 1;
                }
            }
        }
        store.flush();
        assert_eq!(told_n, policy::hosts::TOLD_PER_ACCOUNT_WINDOW);
        assert!(wrote.lock().unwrap().len() <= 4, "{} writes", wrote.lock().unwrap().len());
        assert_eq!(store.hosts().len(), 16);
    }

    /// The pending text is written when the store is dropped, so that an
    /// orderly end loses none.
    #[test]
    fn the_pending_text_is_written_when_the_store_ends() {
        let (place, wrote) = told_place(false);
        let (mut store, _) = Store::load_background(place, Duration::from_millis(500));
        store.decide(&signin(1, "a", fp(1)), 10, &|_| {});
        store.decide(&signin(1, "a", fp(2)), 11, &|_| {});
        let text = store.hosts().text().into_bytes();
        drop(store);
        assert_eq!(wrote.lock().unwrap().last(), Some(&text));
    }

    /// A write that fails off the thread is said once, as one where it is
    /// decided is, and never held against the telling.
    #[test]
    fn a_background_write_that_fails_is_said_once() {
        let (place, _) = told_place(true);
        let (mut store, _) = Store::load_background(place, Duration::from_millis(20));
        let said = RefCell::new(0u32);
        let say = |_: &str| *said.borrow_mut() += 1;
        for n in 1..=4u64 {
            assert!(matches!(store.decide(&signin(1, "a", fpn(n)), 10 + n, &say), Decision::Tell(_)));
            store.flush();
        }
        store.decide(&signin(1, "a", fp(9)), 20, &say);
        assert_eq!(*said.borrow(), 1);
    }

    /// The folder is synced after the record is renamed into place, which no
    /// read of the files can show: the rename is the last thing that does.
    #[test]
    fn the_record_is_in_place_when_write_atomic_returns() {
        let d = folder("synced");
        let path = d.join("signed-hosts");
        write_atomic(&path, b"one\n").unwrap();
        write_atomic(&path, b"two\n").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"two\n");
        assert!(!d.join("signed-hosts.new").exists());
    }
}
