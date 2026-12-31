//! Asking `guardd`, on its answer socket (`control::agent`): who is on the
//! other end of a connection, telling it what a session's connection
//! was refused and which host key it signed in to, each on a connection of
//! its own; and naming the proxy's own
//! socket, on a connection held open for as long as both run, named again
//! whenever it is new, so that a restart of either is idempotent.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use control::agent::{self as wire, Answer, Ask, Refusal};
use model::ProcessToken;

/// How long `guardd` may take to be reached, as it starts again, which
/// launchd does within about a second.
pub const REACH_WAIT: Duration = Duration::from_secs(1);

/// How long it may take to answer a connection's question.
pub const ANSWER_WAIT: Duration = Duration::from_secs(3);

/// How long a refusal's telling may hold the client's answer up.
pub const TELL_WAIT: Duration = Duration::from_secs(1);

/// How long the naming waits after a failure before it tries again.
pub const NAME_AGAIN: Duration = Duration::from_millis(500);

/// One line from `s`, at most [`wire::MAX_LINE`] bytes, within `within`.
pub fn read_line(s: &mut UnixStream, within: Duration) -> io::Result<String> {
    let until = Instant::now() + within;
    let mut line = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "guardd's answer did not come in time"));
        }
        // guardd closes once it has answered, which can be before the
        // whole answer is read here (`relay::set`).
        crate::relay::set(s.set_read_timeout(Some(left)))?;
        let n = s.read(&mut buf)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "guardd closed the connection unanswered"));
        }
        line.extend_from_slice(&buf[..n]);
        if let Some(end) = line.iter().position(|&b| b == b'\n') {
            line.truncate(end);
            return String::from_utf8(line).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "guardd's answer is not text"));
        }
        if line.len() > wire::MAX_LINE {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "guardd's answer is too long"));
        }
    }
}

/// How long the proxy waits before asking again an ask `guardd` closed
/// unread.
pub const ASK_AGAIN: Duration = Duration::from_millis(100);

/// Why an exchange came to no answer.
#[derive(Debug, PartialEq, Eq)]
pub enum NoAnswer {
    /// No `guardd` listens: it is not running.
    NotThere(String),
    /// `guardd` took the connection and closed it before answering, as it
    /// closes one it has no place for.
    Closed(String),
    /// Anything else: too slow, or an answer not understood.
    Other(String),
}

impl std::fmt::Display for NoAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NoAnswer::NotThere(s) | NoAnswer::Closed(s) | NoAnswer::Other(s) => f.write_str(s),
        }
    }
}

/// A connection to the answer socket, tried again for up to
/// [`REACH_WAIT`].
fn reach(path: &Path) -> Result<UnixStream, NoAnswer> {
    let began = Instant::now();
    loop {
        match UnixStream::connect(path) {
            Ok(s) => return Ok(s),
            Err(e) if began.elapsed() >= REACH_WAIT => return Err(NoAnswer::NotThere(format!("guardd could not be reached at {}: {e}", path.display()))),
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// Ask once, on a connection of its own, and read the answer within
/// `within`; the stream too, for a request whose connection stays open.
pub fn exchange(path: &Path, ask: &Ask, within: Duration) -> Result<(Answer, UnixStream), NoAnswer> {
    let mut s = reach(path)?;
    // A connection guardd closed unread fails at the write or the read,
    // which says so, not here.
    crate::relay::set(s.set_write_timeout(Some(within))).map_err(|e| NoAnswer::Other(e.to_string()))?;
    s.write_all(wire::line(ask).as_bytes()).map_err(|e| NoAnswer::Closed(format!("could not ask guardd: {e}")))?;
    let line = read_line(&mut s, within).map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe => NoAnswer::Closed(e.to_string()),
        _ => NoAnswer::Other(e.to_string()),
    })?;
    Ok((wire::parse_answer(&line).map_err(NoAnswer::Other)?, s))
}

/// `guardd`'s answer for the peer `token` names, at whose end of the
/// connection is the socket `handle`; None if `guardd` does not answer, or
/// answers with an error. An ask closed unread is asked once more, after
/// [`ASK_AGAIN`].
pub fn peer(path: &Path, token: ProcessToken, handle: u64) -> Option<Answer> {
    let ask = Ask::Peer { token: token.fields(), handle };
    let answer = match exchange(path, &ask, ANSWER_WAIT) {
        Err(NoAnswer::Closed(_)) => {
            std::thread::sleep(ASK_AGAIN);
            exchange(path, &ask, ANSWER_WAIT)
        }
        other => other,
    };
    match answer {
        Ok((Answer::Error { .. }, _)) | Err(_) => None,
        Ok((a, _)) => Some(a),
    }
}

/// Tell `guardd` what a session's connection was refused; false if it was
/// not recorded.
pub fn report(path: &Path, token: ProcessToken, what: Refusal) -> bool {
    matches!(exchange(path, &Ask::Refused { token: token.fields(), what }, TELL_WAIT), Ok((Answer::Recorded {}, _)))
}

/// Tell `guardd` that the session's connection signed in to the host key
/// `host_key`, as its fingerprint alone, which is all that is sent; why not,
/// if it was not recorded.
pub fn signed_in(path: &Path, token: ProcessToken, host_key: &[u8], session: Option<&str>) -> Result<(), String> {
    let ask = Ask::host(token.fields(), &wire::fingerprint(host_key), session);
    match exchange(path, &ask, TELL_WAIT) {
        Ok((Answer::Recorded {}, _)) => Ok(()),
        Ok((Answer::Refused { why } | Answer::Error { error: why }, _)) => Err(why),
        Ok((other, _)) => Err(format!("guardd gave an answer that is not one for a sign-in: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

/// What became of one naming, for the proxy's line.
#[derive(Debug, PartialEq, Eq)]
pub enum Naming {
    /// Named, and the connection then ended: `guardd` stopped.
    Ended,
    /// `guardd` would not take the name, and why.
    Refused(String),
    /// `guardd` could not be reached or did not answer.
    Unanswered(String),
}

/// Name `socket` to `guardd` once, and hold the connection until it ends.
/// `named` is called once the name is taken.
pub fn name_once(path: &Path, socket: &str, named: &mut dyn FnMut()) -> Naming {
    let mut s = match exchange(path, &Ask::Name { socket: socket.to_owned() }, ANSWER_WAIT) {
        Ok((Answer::Named {}, s)) => s,
        Ok((Answer::Refused { why } | Answer::Error { error: why }, _)) => return Naming::Refused(why),
        Ok((other, _)) => return Naming::Refused(format!("guardd gave an answer that is not one for a name: {other:?}")),
        Err(e) => return Naming::Unanswered(e.to_string()),
    };
    named();
    let _ = s.set_read_timeout(None);
    let mut buf = [0u8; 64];
    // Nothing more is sent on it: it ends when guardd does.
    while matches!(s.read(&mut buf), Ok(n) if n > 0) {}
    Naming::Ended
}

/// Name `socket` to `guardd` for good: again whenever the connection ends,
/// after [`NAME_AGAIN`]. Each change is said once.
pub fn keep_named(path: &Path, socket: &str, say: &dyn Fn(&str)) -> ! {
    let mut last = String::new();
    loop {
        let mut named = || say(&format!("named its socket {socket} to guardd"));
        let what = match name_once(path, socket, &mut named) {
            Naming::Ended => "guardd ended the naming; naming the socket again once it is back".to_owned(),
            Naming::Refused(why) => format!("guardd would not take the socket's name: {why}"),
            Naming::Unanswered(why) => format!("the socket could not be named: {why}; trying again"),
        };
        if what != last {
            say(&what);
            last = what;
        }
        std::thread::sleep(NAME_AGAIN);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{ProcessKey, Users};
    use std::os::unix::net::UnixListener;
    use std::sync::{Arc, Mutex};

    fn token() -> ProcessToken {
        ProcessToken { key: ProcessKey { pid: 812, generation: 3 }, users: Users { auid: 501, euid: 501, egid: 20, ruid: 501, rgid: 20, asid: 7 } }
    }

    /// A stand-in guardd at a socket of its own: it answers each request
    /// line with `answer`'s line for it, or closes the connection
    /// unanswered, and keeps what it was asked.
    fn stand_in(dir: &Path, answer: fn(&Ask) -> Option<Answer>) -> (std::path::PathBuf, Arc<Mutex<Vec<Ask>>>) {
        let path = dir.join("a");
        let l = UnixListener::bind(&path).unwrap();
        let asked: Arc<Mutex<Vec<Ask>>> = Arc::default();
        let keep = Arc::clone(&asked);
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let Ok(line) = read_line(&mut c, Duration::from_secs(5)) else { continue };
                let Ok(ask) = wire::parse_ask(&line) else { continue };
                keep.lock().unwrap().push(ask.clone());
                if let Some(a) = answer(&ask) {
                    let _ = c.write_all(wire::line(&a).as_bytes());
                }
                // A naming's connection is dropped at once here, as when
                // guardd ends.
            }
        });
        (path, asked)
    }

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::path::PathBuf::from(format!("/tmp/gsa-ask-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        d
    }

    /// A peer is asked about by its token and handle, and the answer read;
    /// an error, no answer or no guardd at all is None.
    #[test]
    fn a_peer_is_asked_about_and_no_answer_is_none() {
        let d = dir("peer");
        let (at, asked) = stand_in(&d, |a| match a {
            Ask::Peer { handle: 1, .. } => Some(Answer::Bound { session: "812.3".into() }),
            Ask::Peer { handle: 2, .. } => Some(Answer::Error { error: "no".into() }),
            _ => None,
        });
        assert_eq!(peer(&at, token(), 1), Some(Answer::Bound { session: "812.3".into() }));
        assert_eq!(*asked.lock().unwrap(), vec![Ask::Peer { token: token().fields(), handle: 1 }]);
        assert_eq!(peer(&at, token(), 2), None, "an error");
        assert_eq!(peer(&at, token(), 3), None, "closed unanswered");
        let began = Instant::now();
        assert_eq!(peer(&d.join("none"), token(), 1), None, "no guardd");
        assert!(began.elapsed() < REACH_WAIT + Duration::from_millis(500));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An answer longer than one read, its connection closed by guardd
    /// before it is read, as guardd closes after any answer but a name
    /// taken, is read whole: macOS refuses setsockopt once the peer has
    /// gone, which hid guardd's refusal of a name in a macOS 26.6.2 guest
    /// behind "Invalid argument".
    #[test]
    fn an_answer_written_as_guardd_closes_is_read_whole() {
        let (mut ours, mut theirs) = UnixStream::pair().unwrap();
        let why = "x".repeat(600);
        theirs.write_all(wire::line(&Answer::Refused { why: why.clone() }).as_bytes()).unwrap();
        drop(theirs);
        let line = read_line(&mut ours, ANSWER_WAIT).unwrap();
        assert_eq!(wire::parse_answer(&line).unwrap(), Answer::Refused { why });
        let e = read_line(&mut ours, ANSWER_WAIT).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof, "{e}");
    }

    /// An ask that guardd closes unread, as it closes one it has no place for,
    /// is asked once more before the proxy takes guardd for not answering.
    #[test]
    fn an_ask_closed_unread_is_asked_once_more() {
        let d = dir("again");
        let path = d.join("a");
        let l = UnixListener::bind(&path).unwrap();
        let seen = Arc::new(Mutex::new(0usize));
        let count = Arc::clone(&seen);
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let n = {
                    let mut s = count.lock().unwrap();
                    *s += 1;
                    *s
                };
                // The first of every two is closed at once, unread.
                if n % 2 == 1 {
                    continue;
                }
                if read_line(&mut c, Duration::from_secs(5)).is_ok() {
                    let _ = c.write_all(wire::line(&Answer::Bound { session: "812.3".into() }).as_bytes());
                }
            }
        });
        assert_eq!(peer(&path, token(), 1), Some(Answer::Bound { session: "812.3".into() }));
        assert_eq!(*seen.lock().unwrap(), 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_refusal_is_told_and_its_record_said() {
        let d = dir("told");
        let (at, asked) = stand_in(&d, |a| matches!(a, Ask::Refused { what: Refusal::Forwarding, .. }).then_some(Answer::Recorded {}));
        assert!(report(&at, token(), Refusal::Forwarding));
        assert!(!report(&at, token(), Refusal::Again), "not recorded");
        assert_eq!(asked.lock().unwrap()[0], Ask::Refused { token: token().fields(), what: Refusal::Forwarding });
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A sign-in is told as the fingerprint of the host key alone, which is
    /// all that is sent, one line on one connection; an answer that is not
    /// that it was recorded says why, as does a guardd that cannot be
    /// reached.
    #[test]
    fn a_sign_in_is_told_as_a_fingerprint_alone_and_why_not_is_said() {
        let d = dir("signin");
        let blob = policy::agent::build::hostkey(1);
        let (at, asked) = stand_in(&d, |a| match a {
            Ask::Host { fingerprint, .. } if fingerprint.starts_with('A') => Some(Answer::Error { error: "no place for it".into() }),
            Ask::Host { .. } => Some(Answer::Recorded {}),
            _ => None,
        });
        assert_eq!(signed_in(&at, token(), &blob, Some("812.3")), Ok(()));
        let sent = asked.lock().unwrap()[0].clone();
        assert_eq!(sent, Ask::host(token().fields(), &wire::fingerprint(&blob), Some("812.3")), "the fingerprint of the key and the session, nothing else of it");
        let Ask::Host { fingerprint, .. } = sent else { panic!() };
        assert!(policy::hosts::Fingerprint::parse(&fingerprint).is_some());
        assert!(!wire::line(&Ask::host(token().fields(), &wire::fingerprint(&blob), None)).contains("hostkey"));
        let blob2 = (0u8..=255).map(|b| [b; 32]).find(|b| wire::fingerprint(b).as_str().starts_with('A')).unwrap();
        assert_eq!(signed_in(&at, token(), &blob2, None), Err("no place for it".into()));
        assert!(signed_in(&d.join("none"), token(), &blob, None).is_err(), "no guardd");
        let (at2, _) = stand_in(&dir("signin-closed"), |_| None);
        assert!(signed_in(&at2, token(), &blob, None).is_err(), "closed unanswered");
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(at2.parent().unwrap());
    }

    /// A name taken holds its connection until guardd ends it; one refused,
    /// or not answered, says why.
    #[test]
    fn a_name_is_held_until_guardd_ends_it() {
        let d = dir("name");
        let (at, asked) = stand_in(&d, |a| match a {
            Ask::Name { socket } if socket == "/p" => Some(Answer::Named {}),
            Ask::Name { .. } => Some(Answer::Refused { why: "not listening there".into() }),
            _ => None,
        });
        let mut named = 0;
        assert_eq!(name_once(&at, "/p", &mut || named += 1), Naming::Ended);
        assert_eq!(named, 1);
        assert_eq!(name_once(&at, "/q", &mut || named += 1), Naming::Refused("not listening there".into()));
        assert_eq!(named, 1);
        assert!(matches!(name_once(&d.join("none"), "/p", &mut || named += 1), Naming::Unanswered(_)));
        assert_eq!(asked.lock().unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&d);
    }
}
