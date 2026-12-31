//! What the decision core reads, for real: `guardd`'s answer socket, the
//! sealed store, the user database, the grants file and the system clock.

use std::io::{self, Read};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use control::broker::{self as wire, Answer, Ask};
use control::broker_store::Store;
use policy::broker::{Provider, Refusal};

use crate::timed::write_by;
use crate::{Accounts, Clock, GrantsReader, Guardd, Opened, StoreError, StoreReader, Unreachable, Untrusted};

/// How long `guardd` may take to be reached, as launchd starts it again.
pub const REACH_WAIT: Duration = Duration::from_secs(1);
/// How long it may take to take a question and answer it.
pub const ANSWER_WAIT: Duration = Duration::from_secs(2);
/// How long a refusal's report may hold the helper's answer up.
pub const TELL_WAIT: Duration = Duration::from_secs(1);
/// How long before asking again a question `guardd` closed unread, as it
/// closes one it has no place for.
pub const ASK_AGAIN: Duration = Duration::from_millis(100);
/// Questions open at once: fewer than the eight `guardd` answers at once, as
/// it frees a place a moment after its answer is read. The rest wait here
/// rather than be closed there and taken for no `guardd`.
pub const ASKS_AT_ONCE: usize = 6;
/// The most of the grants file read.
pub const MAX_GRANTS_BYTES: u64 = 64 * 1024;

/// A deadline set on a socket. macOS refuses `setsockopt` with `EINVAL`
/// once a Unix-domain socket's peer has closed, which says only that it
/// has gone: the read or write that follows ends or fails as it would.
pub(crate) fn set_deadline(r: io::Result<()>) -> io::Result<()> {
    match r {
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => Ok(()),
        r => r,
    }
}

/// `guardd`'s answer socket, one connection for each question.
pub struct GuarddSocket {
    path: PathBuf,
    asking: Mutex<usize>,
    freed: Condvar,
}

/// One of [`ASKS_AT_ONCE`], given back however the question ends.
struct Turn<'a>(&'a GuarddSocket);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        *self.0.asking.lock().unwrap_or_else(PoisonError::into_inner) -= 1;
        self.0.freed.notify_one();
    }
}

enum NoAnswer {
    /// Taken and closed before an answer.
    Closed,
    Other,
}

/// A connection, tried again for up to [`REACH_WAIT`]. A connect on a
/// Unix-domain socket does not wait on the listener: macOS refuses it at
/// once when the listener's queue is full.
fn reach(path: &Path) -> Result<UnixStream, NoAnswer> {
    let began = Instant::now();
    loop {
        match UnixStream::connect(path) {
            Ok(s) => return Ok(s),
            Err(_) if began.elapsed() >= REACH_WAIT => return Err(NoAnswer::Other),
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// One answer line from `s`, its end of line included, by `until`.
fn read_answer(s: &mut UnixStream, until: Instant) -> Result<String, NoAnswer> {
    let mut line = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(NoAnswer::Other);
        }
        set_deadline(s.set_read_timeout(Some(left))).map_err(|_| NoAnswer::Other)?;
        let n = match s.read(&mut buf) {
            Ok(0) => return Err(NoAnswer::Closed),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe) => return Err(NoAnswer::Closed),
            Err(_) => return Err(NoAnswer::Other),
        };
        line.extend_from_slice(&buf[..n]);
        if let Some(end) = line.iter().position(|&b| b == b'\n') {
            line.truncate(end + 1);
            return String::from_utf8(line).map_err(|_| NoAnswer::Other);
        }
        if line.len() > wire::MAX_LINE {
            return Err(NoAnswer::Other);
        }
    }
}

impl GuarddSocket {
    pub fn new(path: PathBuf) -> GuarddSocket {
        GuarddSocket { path, asking: Mutex::new(0), freed: Condvar::new() }
    }

    /// A turn to ask, waited for up to [`REACH_WAIT`].
    fn turn(&self) -> Result<Turn<'_>, NoAnswer> {
        let asking = self.asking.lock().unwrap_or_else(PoisonError::into_inner);
        let (mut asking, _) = self.freed.wait_timeout_while(asking, REACH_WAIT, |n| *n >= ASKS_AT_ONCE).unwrap_or_else(PoisonError::into_inner);
        if *asking >= ASKS_AT_ONCE {
            return Err(NoAnswer::Other);
        }
        *asking += 1;
        Ok(Turn(self))
    }

    /// One question asked and answered, the write and the read within
    /// `within` together.
    fn exchange(&self, ask: &Ask, within: Duration) -> Result<Answer, NoAnswer> {
        let line = wire::line(ask).map_err(|_| NoAnswer::Other)?;
        let _turn = self.turn()?;
        let mut s = reach(&self.path)?;
        let until = Instant::now() + within;
        write_by(&s, line.as_bytes(), until).map_err(|e| if e.kind() == io::ErrorKind::TimedOut { NoAnswer::Other } else { NoAnswer::Closed })?;
        let answer = read_answer(&mut s, until)?;
        wire::parse_answer(&answer).map_err(|_| NoAnswer::Other)
    }
}

impl Guardd for GuarddSocket {
    fn identity(&self, token: [u32; 8]) -> Result<Answer, Unreachable> {
        let ask = Ask::Identity { token };
        let answer = match self.exchange(&ask, ANSWER_WAIT) {
            Err(NoAnswer::Closed) => {
                std::thread::sleep(ASK_AGAIN);
                self.exchange(&ask, ANSWER_WAIT)
            }
            other => other,
        };
        answer.map_err(|_| Unreachable)
    }

    /// Not asked again: a report closed after `guardd` read it may already
    /// be recorded.
    fn report(&self, token: [u32; 8], reason: Refusal) -> Result<(), Unreachable> {
        match self.exchange(&Ask::Refused { token, reason }, TELL_WAIT) {
            Ok(Answer::Recorded {} | Answer::NotRemembered {}) => Ok(()),
            _ => Err(Unreachable),
        }
    }
}

/// The sealed store and its key, read afresh for each request.
pub struct SealedStore {
    pub store: PathBuf,
    pub key: PathBuf,
}

impl SealedStore {
    /// The one place the store is read: sealed, so a plaintext store is
    /// refused.
    fn read_store(&self) -> Result<Store, String> {
        control::broker_store::read_store_at(&self.store, &self.key)
    }
}

impl StoreReader for SealedStore {
    fn credential_for(&self, provider: Provider) -> Result<Option<Opened>, StoreError> {
        let store = self.read_store().map_err(|_| StoreError)?;
        Ok(Opened::one_for(store, provider))
    }
}

/// The grants file, read only if root alone can have written it.
pub struct GrantsFile {
    pub path: PathBuf,
}

impl GrantsReader for GrantsFile {
    fn read(&self) -> Result<Option<String>, Untrusted> {
        if matches!(std::fs::symlink_metadata(&self.path), Err(e) if e.kind() == io::ErrorKind::NotFound) {
            return Ok(None);
        }
        control::trust::read_trusted(&self.path, MAX_GRANTS_BYTES).map(Some).map_err(|_| Untrusted)
    }
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// The user database, as `mbr_uid_to_uuid` reads it.
pub struct UserDatabase;

impl Accounts for UserDatabase {
    fn generated_uid(&self, uid: u32) -> Option<String> {
        control::broker_store::generated_uid(uid).read()
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::{Arc, Mutex};

    use control::broker::{IdentityRefusal, Membership};

    use super::*;

    const TOKEN: [u32; 8] = [501, 501, 20, 501, 20, 4242, 100_007, 9];

    fn dir(name: &str) -> PathBuf {
        let d = PathBuf::from(format!("/tmp/gbrk-deps-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        d
    }

    fn identity() -> Answer {
        Answer::Identity {
            session: Membership::Outside,
            signing_id: Some("guard-cred".into()),
            team_id: None,
            platform: false,
            cdhash: [7; 20],
            valid_signature: true,
            debugged: false,
            debuggable: false,
        }
    }

    /// A stand-in `guardd` at `path`, answering each question with
    /// `answers`' line, keeping every question it read and counting every
    /// connection; the first is closed unread unless `read_first`.
    fn stand_in(path: &Path, answers: fn(&Ask) -> Answer, read_first: bool) -> (Arc<Mutex<Vec<Ask>>>, Arc<Mutex<usize>>) {
        let l = UnixListener::bind(path).unwrap();
        let asks: Arc<Mutex<Vec<Ask>>> = Arc::default();
        let seen: Arc<Mutex<usize>> = Arc::default();
        let (keep, count) = (Arc::clone(&asks), Arc::clone(&seen));
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                let first = {
                    let mut s = count.lock().unwrap();
                    *s += 1;
                    *s == 1
                };
                if first && !read_first {
                    continue;
                }
                let mut line = String::new();
                if BufReader::new(&c).read_line(&mut line).is_err() {
                    continue;
                }
                let Ok(ask) = wire::parse_ask(&line) else { continue };
                keep.lock().unwrap().push(ask.clone());
                let _ = (&c).write_all(wire::line(&answers(&ask)).unwrap().as_bytes());
            }
        });
        (asks, seen)
    }

    #[test]
    fn guardd_is_asked_by_token_and_its_answer_read() {
        let d = dir("asked");
        let path = d.join("g.sock");
        let (asks, _) = stand_in(
            &path,
            |a| match a {
                Ask::Identity { .. } => identity(),
                Ask::Refused { reason: Refusal::NoGrant, .. } => Answer::Recorded {},
                Ask::Refused { reason: Refusal::NotEligible, .. } => Answer::NotRemembered {},
                Ask::Refused { .. } => Answer::Refused { why: IdentityRefusal::Gone },
            },
            true,
        );
        let g = GuarddSocket::new(path);
        assert_eq!(g.identity(TOKEN), Ok(identity()));
        assert_eq!(g.report(TOKEN, Refusal::NoGrant), Ok(()));
        assert_eq!(g.report(TOKEN, Refusal::NotEligible), Ok(()), "answered, if not recorded");
        assert_eq!(g.report(TOKEN, Refusal::Expired), Err(Unreachable), "not an answer to a report");
        assert_eq!(
            *asks.lock().unwrap(),
            [
                Ask::Identity { token: TOKEN },
                Ask::Refused { token: TOKEN, reason: Refusal::NoGrant },
                Ask::Refused { token: TOKEN, reason: Refusal::NotEligible },
                Ask::Refused { token: TOKEN, reason: Refusal::Expired }
            ]
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `guardd` answers eight at once and closes the rest unread.
    #[test]
    fn a_burst_of_questions_is_never_more_than_guardd_answers_at_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static OPEN: AtomicUsize = AtomicUsize::new(0);
        static MOST: AtomicUsize = AtomicUsize::new(0);
        let d = dir("burst");
        let path = d.join("g.sock");
        let l = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                MOST.fetch_max(OPEN.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                std::thread::spawn(move || {
                    let mut line = String::new();
                    let _ = BufReader::new(&c).read_line(&mut line);
                    std::thread::sleep(Duration::from_millis(20));
                    OPEN.fetch_sub(1, Ordering::SeqCst);
                    let _ = (&c).write_all(wire::line(&identity()).unwrap().as_bytes());
                });
            }
        });
        let g = GuarddSocket::new(path);
        std::thread::scope(|s| {
            let asked: Vec<_> = (0..30).map(|_| s.spawn(|| g.identity(TOKEN))).collect();
            for a in asked {
                assert_eq!(a.join().unwrap(), Ok(identity()));
            }
        });
        assert_eq!(MOST.load(Ordering::SeqCst), ASKS_AT_ONCE);
        assert_eq!(*g.asking.lock().unwrap(), 0, "every turn given back");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A question closed unread, as `guardd` closes one it has no place
    /// for, is asked once more; a report is not, since one closed after
    /// it was read may already be recorded.
    #[test]
    fn an_identity_closed_unread_is_asked_once_more_and_a_report_is_not() {
        let d = dir("again");
        let path = d.join("g.sock");
        let (_, seen) = stand_in(&path, |_| identity(), false);
        assert_eq!(GuarddSocket::new(path.clone()).identity(TOKEN), Ok(identity()));
        assert_eq!(*seen.lock().unwrap(), 2);

        let path = d.join("h.sock");
        let (_, seen) = stand_in(&path, |_| Answer::Recorded {}, false);
        assert_eq!(GuarddSocket::new(path).report(TOKEN, Refusal::NoGrant), Err(Unreachable));
        assert_eq!(*seen.lock().unwrap(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn guardd_absent_or_silent_is_unreachable_within_its_deadlines() {
        let d = dir("absent");
        let began = Instant::now();
        assert_eq!(GuarddSocket::new(d.join("none.sock")).identity(TOKEN), Err(Unreachable));
        assert!(began.elapsed() < REACH_WAIT + Duration::from_millis(500), "{:?}", began.elapsed());

        // Every connection taken and held open, never answered.
        let path = d.join("g.sock");
        let l = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for c in l.incoming().flatten() {
                held.push(c);
            }
        });
        let began = Instant::now();
        assert_eq!(GuarddSocket::new(path.clone()).identity(TOKEN), Err(Unreachable));
        assert!(began.elapsed() < ANSWER_WAIT + Duration::from_millis(500), "{:?}", began.elapsed());
        let began = Instant::now();
        assert_eq!(GuarddSocket::new(path).report(TOKEN, Refusal::NoGrant), Err(Unreachable));
        assert!(began.elapsed() < TELL_WAIT + Duration::from_millis(500), "{:?}", began.elapsed());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Run as this account, never root, every file here is its own, so
    /// none is trusted; absent is no store and no grants.
    #[test]
    fn the_store_and_grants_are_read_only_if_root_alone_wrote_them() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let d = dir("files");
        let store = SealedStore { store: d.join("broker-store.json"), key: d.join("broker-key") };
        assert_eq!(store.credential_for(Provider::GitHub), Ok(None), "no store and no key");
        std::fs::write(&store.store, r#"{"version":1,"credentials":[]}"#).unwrap();
        assert_eq!(store.credential_for(Provider::GitHub), Err(StoreError), "this account's, and not sealed");

        let grants = GrantsFile { path: d.join("broker-grants.json") };
        assert_eq!(grants.read(), Ok(None));
        std::fs::write(&grants.path, r#"{"version":1,"grants":[]}"#).unwrap();
        assert_eq!(grants.read(), Err(Untrusted));
        let _ = std::fs::remove_dir_all(&d);
    }
}
