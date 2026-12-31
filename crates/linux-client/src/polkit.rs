//! The answer polkit's rule asks `guardd-linux` for: whether the process that
//! asks polkit for something is in a session. A program that asks systemd, or
//! any other service that asks polkit, over D-Bus, is decided by polkit, which
//! fanotify does not see; so the installer adds a rule,
//! `packaging/linux/guard-linux.rules`, that runs `guardd-linux --polkit-ask
//! PID` for every request and refuses it when the process is in a session, or
//! when a daemon that listens gives no answer in time, failing closed. When no
//! daemon listens, as once it has stopped, the asker prints `not running` and
//! the rule leaves the request to polkit, as decided ([`Answer::NotRunning`]).
//! Polkit's daemon runs the rule as its own account, so the socket is one any
//! account may reach, and the daemon answers only root and that account,
//! refusing every other as it connects, before anything it sent is read.
//! The developer's own requests are left to polkit and its other rules, as
//! before.
//!
//! The request is `pid N` and a line feed; the reply is `session` or
//! `none` and a line feed. The asker shuts its side once it has asked,
//! and the daemon its side once it has answered.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

/// Where the daemon answers, by default.
pub const DEFAULT_SOCKET: &str = "/run/guard-linux-polkit/polkit.sock";

/// Where the installer puts polkit's rule that asks this socket
/// (`packaging/linux/guard-setup.sh`, `POLKIT_RULE`).
pub const RULE_FILE: &str = "/etc/polkit-1/rules.d/00-guard-linux.rules";

/// The account polkit's daemon runs its rules as on Ubuntu 24.04, and so
/// the one, beside root, the socket answers.
pub const POLKIT_ACCOUNT: &str = "polkitd";

/// The most a request or a reply may hold.
const MAX_MESSAGE: usize = 32;

/// How long the daemon waits on the asker and on its worker: well inside
/// polkit's own wait for a program its rule runs.
pub const WAIT: Duration = Duration::from_secs(2);

/// How long the asker waits on the daemon, clearly longer than [`WAIT`],
/// so that a worker that does not answer in time is decided by the
/// daemon's close, "gave no answer", never by a race of two equal waits,
/// the asker's starting first; still well inside polkit's own wait.
pub const ASK_WAIT: Duration = Duration::from_secs(3);

/// A request for `pid`.
pub fn request(pid: u32) -> Vec<u8> {
    format!("pid {pid}\n").into_bytes()
}

/// The process a request names, in decimal digits alone; None for anything
/// else.
pub fn parse_request(bytes: &[u8]) -> Option<u32> {
    let digits = bytes.strip_prefix(b"pid ")?.strip_suffix(b"\n")?;
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// The reply for a process in a session or not.
pub fn reply(in_session: bool) -> &'static [u8] {
    if in_session { b"session\n" } else { b"none\n" }
}

/// What a reply says; None for anything else.
pub fn parse_reply(bytes: &[u8]) -> Option<bool> {
    match bytes {
        b"session\n" => Some(true),
        b"none\n" => Some(false),
        _ => None,
    }
}

/// What the asker learnt, which `--polkit-ask` prints for the rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// The process is in a session: the rule refuses the request.
    Session,
    /// It is in none: the rule leaves the request to polkit's other rules.
    NoSession,
    /// No daemon listens: the socket is absent, or no one listens on it,
    /// as once `guardd-linux` has stopped. The rule leaves the request to
    /// polkit's other rules, since Guard never judges the developer's own
    /// commands, and with the daemon down none of its other rules holds
    /// either. A daemon that
    /// listens but does not answer in time, which a session could cause, is
    /// no answer at all, and the rule refuses.
    NotRunning,
}

impl Answer {
    /// The line `--polkit-ask` prints, which the rule reads.
    pub fn line(self) -> &'static str {
        match self {
            Answer::Session => "session",
            Answer::NoSession => "none",
            Answer::NotRunning => "not running",
        }
    }
}

/// Ask the daemon at `socket` whether `pid` is in a session, within
/// [`ASK_WAIT`] for each step once connected. An error for no answer, or one
/// not understood, from a daemon that listens; [`Answer::NotRunning`] when
/// none does.
pub fn ask(socket: &Path, pid: u32) -> Result<Answer, String> {
    let s = match UnixStream::connect(socket) {
        Ok(s) => s,
        Err(e) if not_running(&e) => return Ok(Answer::NotRunning),
        Err(e) => return Err(format!("cannot reach guardd-linux at {}: {e}", socket.display())),
    };
    ask_on(s, pid)
}

/// [`ask`] on a connection already made. A daemon that closes before the ask
/// is written, as one that refuses the asker's account does, is no answer as
/// much as one that closes after it: under load the asker's write can come
/// after the close.
fn ask_on(mut s: UnixStream, pid: u32) -> Result<Answer, String> {
    write_message(&mut s, &request(pid), ASK_WAIT).map_err(|e| format!("no answer from guardd-linux: the ask could not be sent: {e}"))?;
    let got = read_message(&mut s, ASK_WAIT).map_err(|e| format!("no answer from guardd-linux: {e}"))?;
    match parse_reply(&got) {
        Some(true) => Ok(Answer::Session),
        Some(false) => Ok(Answer::NoSession),
        None => Err("guardd-linux gave no answer".to_owned()),
    }
}

/// Whether a failed connect means that no daemon listens: no socket at the
/// path, or its folder, or a socket no one listens on. Any other failure,
/// the socket refusing this account among them, is not taken for that.
fn not_running(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused)
}

/// A request for the worker, with where its answer goes.
pub struct Asked {
    pub pid: u32,
    pub reply: mpsc::SyncSender<bool>,
}

/// Serve one connection from a peer whose user is `uid`: refused at once
/// unless `allowed` names it; otherwise its request is read, handed to the
/// worker by `hand`, and the worker's answer written.
pub fn serve_one(mut s: UnixStream, uid: u32, allowed: &[u32], mut hand: impl FnMut(Asked) -> bool) -> std::io::Result<()> {
    // Closed with no answer, which the rule takes as a refusal; the peer
    // may have gone already, which changes nothing.
    let close = |s: UnixStream| {
        let _ = s.shutdown(std::net::Shutdown::Both);
        Ok(())
    };
    if !allowed.contains(&uid) {
        return close(s);
    }
    let Some(pid) = parse_request(&read_message(&mut s, WAIT)?) else {
        return close(s);
    };
    let (tx, rx) = mpsc::sync_channel(1);
    if !hand(Asked { pid, reply: tx }) {
        return close(s);
    }
    match rx.recv_timeout(WAIT) {
        Ok(in_session) => write_message(&mut s, reply(in_session), WAIT),
        Err(_) => close(s),
    }
}

/// Serve connections one at a time, for as long as the listener lasts,
/// each peer's user read by `peer` as the kernel recorded it, and each
/// request handed to the worker as a message `wrap` makes. Polkit's
/// daemon asks one at a time, so one slow peer holds up only its own.
pub fn serve<M>(
    listener: std::os::unix::net::UnixListener,
    worker: mpsc::Sender<M>,
    peer: impl Fn(&UnixStream) -> std::io::Result<(u32, u32)>,
    allowed: Vec<u32>,
    wrap: impl Fn(Asked) -> M,
    failed: impl Fn(String),
) {
    for s in listener.incoming() {
        let served = s.and_then(|s| {
            let (_, uid) = peer(&s)?;
            serve_one(s, uid, &allowed, |a| worker.send(wrap(a)).is_ok())
        });
        if let Err(e) = served {
            failed(format!("a request on the polkit socket failed: {e}"));
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// Read at most [`MAX_MESSAGE`] bytes to the end, within `wait`.
fn read_message(s: &mut UnixStream, wait: Duration) -> std::io::Result<Vec<u8>> {
    s.set_read_timeout(Some(wait))?;
    let mut buf = Vec::new();
    s.take(MAX_MESSAGE as u64 + 1).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Write `bytes`, then shut the writing side, within `wait`.
fn write_message(s: &mut UnixStream, bytes: &[u8], wait: Duration) -> std::io::Result<()> {
    s.set_write_timeout(Some(wait))?;
    s.write_all(bytes)?;
    s.shutdown(std::net::Shutdown::Write)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn requests_and_replies_round_trip_and_nothing_else_is_taken() {
        assert_eq!(parse_request(&request(4242)), Some(4242));
        assert_eq!(request(7), b"pid 7\n");
        for bad in [&b""[..], b"pid\n", b"pid -1\n", b"pid 7", b"pid 7\nx", b"pid 0x10\n", b"pid 99999999999\n", b"PID 7\n"] {
            assert_eq!(parse_request(bad), None, "{bad:?}");
        }
        assert_eq!(parse_reply(reply(true)), Some(true));
        assert_eq!(parse_reply(reply(false)), Some(false));
        for bad in [&b""[..], b"session", b"yes\n", b"none\nnone\n"] {
            assert_eq!(parse_reply(bad), None, "{bad:?}");
        }
    }

    fn folder(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("guardd-linux-polkit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    /// The asker and the server, over a real socket: an allowed peer has
    /// its request reach the worker and the worker's answer back; any other
    /// is refused before anything reaches the worker, and its asker fails,
    /// as the rule then refuses.
    #[test]
    fn only_an_allowed_peer_is_answered_and_an_unanswered_asker_fails() {
        let dir = folder("serve");
        let path = dir.join("p.sock");
        let l = UnixListener::bind(&path).unwrap();
        let h = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for (uid, in_session) in [(0, true), (110, false), (1000, true)] {
                let (s, _) = l.accept().unwrap();
                serve_one(s, uid, &[0, 110], |a: Asked| {
                    asked.push(a.pid);
                    a.reply.send(in_session).is_ok()
                })
                .unwrap();
            }
            asked
        });
        assert_eq!(ask(&path, 4242), Ok(Answer::Session));
        assert_eq!(ask(&path, 4343), Ok(Answer::NoSession));
        assert!(ask(&path, 4444).is_err(), "uid 1000 is not answered");
        assert_eq!(h.join().unwrap(), [4242, 4343], "nothing of uid 1000's reached the worker");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// As decided: with no daemon listening, the asker says so, and the
    /// rule leaves the request to polkit; a daemon
    /// that listens but does not answer in time is no answer, which the
    /// rule refuses.
    #[test]
    fn a_daemon_not_running_is_said_so_and_one_that_does_not_answer_is_not() {
        let dir = folder("down");
        assert_eq!(ask(&dir.join("none.sock"), 1), Ok(Answer::NotRunning), "no socket");
        assert_eq!(ask(&dir.join("gone").join("p.sock"), 1), Ok(Answer::NotRunning), "no folder");
        let stale = dir.join("stale.sock");
        drop(UnixListener::bind(&stale).unwrap());
        assert!(stale.exists(), "the socket stays after its listener has gone");
        assert_eq!(ask(&stale, 1), Ok(Answer::NotRunning), "a socket no one listens on");
        let held = dir.join("held.sock");
        let l = UnixListener::bind(&held).unwrap();
        let (tx, rx) = mpsc::channel::<()>();
        let h = std::thread::spawn(move || {
            let (_s, _) = l.accept().unwrap();
            // Accepted, and never answered until the asker has given up.
            let _ = rx.recv();
        });
        assert!(ask(&held, 4242).is_err(), "a daemon that listens and does not answer is no answer");
        tx.send(()).unwrap();
        h.join().unwrap();
        assert_eq!(Answer::Session.line(), "session");
        assert_eq!(Answer::NoSession.line(), "none");
        assert_eq!(Answer::NotRunning.line(), "not running");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A worker that does not answer within the wait leaves the asker with
    /// no answer, which the rule takes as a refusal: the daemon's close
    /// decides it, since the asker waits clearly longer than the daemon
    /// does, rather than a race of two equal waits.
    #[test]
    fn a_worker_that_does_not_answer_gives_no_answer() {
        assert!(ASK_WAIT >= WAIT + Duration::from_millis(500), "the asker waits clearly longer than the daemon");
        let dir = folder("slow");
        let path = dir.join("p.sock");
        let l = UnixListener::bind(&path).unwrap();
        let h = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let kept = std::sync::Mutex::new(Vec::new());
            serve_one(s, 0, &[0], |a: Asked| {
                kept.lock().unwrap().push(a.reply);
                true
            })
            .unwrap();
        });
        assert_eq!(ask(&path, 4242), Err("guardd-linux gave no answer".to_owned()));
        h.join().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A daemon that closes the connection before the ask is written, as one
    /// that refuses the asker's account does, leaves the asker with no answer
    /// in the same words as one closed after: under load the asker's write
    /// can come after the close, and fail.
    #[test]
    fn a_daemon_closed_before_the_ask_is_written_is_no_answer_too() {
        let (s, peer) = UnixStream::pair().unwrap();
        drop(peer);
        let said = ask_on(s, 4242).unwrap_err();
        assert!(said.starts_with("no answer from guardd-linux"), "said: {said}");
    }
}
