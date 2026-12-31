//! The proxy's questions to `guardd-linux`: one line, sent with the pidfd of
//! the process it is about, and one line back. The first is who connected
//! (`serve`); the second, once for a connection, is the host key a session's
//! `ssh` signed in to, told while the signature is held up, so its bounds
//! are short.

use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use crate::agent_wire::{self, Answer};

/// How long the telling of a sign-in may take to reach guardd-linux and to
/// be answered, each: the signature waits for it, so it is short.
pub const SIGNIN_REACH_WAIT: Duration = Duration::from_millis(500);
pub const SIGNIN_WAIT: Duration = Duration::from_millis(1500);

/// A connection to the socket at `path`, made without waiting: a listener
/// whose backlog is full is a try that failed, not a wait without end.
fn try_connect(path: &str) -> std::io::Result<UnixStream> {
    // SAFETY: a socket made here and handed to the stream that closes it.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a socket just made and owned by nothing else.
    let s = unsafe { UnixStream::from_raw_fd(fd) };
    // SAFETY: fcntl on the descriptor the stream owns.
    unsafe {
        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
    }
    s.set_nonblocking(true)?;
    // SAFETY: a sockaddr_un of zeroes is valid.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "the path is not one a socket can have"));
    }
    for (i, b) in bytes.iter().enumerate() {
        addr.sun_path[i] = *b as libc::c_char;
    }
    loop {
        // SAFETY: connects the descriptor the stream owns to the address built above.
        let r = unsafe { libc::connect(s.as_raw_fd(), (&raw const addr).cast(), size_of::<libc::sockaddr_un>() as libc::socklen_t) };
        if r == 0 {
            s.set_nonblocking(false)?;
            return Ok(s);
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// The connection to `path`, tried again for `reach` at most, none of the
/// tries waiting on the listener.
pub fn connect_within(path: &str, reach: Duration) -> std::io::Result<UnixStream> {
    let began = Instant::now();
    loop {
        match try_connect(path) {
            Ok(s) => return Ok(s),
            Err(e) if began.elapsed() >= reach => return Err(e),
            Err(_) => std::thread::sleep(Duration::from_millis(50).min(reach.saturating_sub(began.elapsed()))),
        }
    }
}

/// One ask line, with the process's pidfd, to guardd-linux, and its answer:
/// reached within `reach`, answered within `wait` in all, however the answer
/// is spread over reads.
pub fn ask_line(path: &str, line: &[u8], pidfd: std::os::fd::BorrowedFd<'_>, reach: Duration, wait: Duration) -> Result<Answer, String> {
    let s = connect_within(path, reach).map_err(|e| format!("guardd-linux could not be reached at {path}: {e}"))?;
    let asked = Instant::now();
    s.set_write_timeout(Some(wait)).map_err(|e| e.to_string())?;
    crate::fdpass::send_with_fds(s.as_fd(), line, &[pidfd]).map_err(|e| format!("could not ask guardd-linux: {e}"))?;
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut answer = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        let left = wait.saturating_sub(asked.elapsed());
        if left.is_zero() {
            return Err("guardd-linux's answer did not come in time".to_owned());
        }
        s.set_read_timeout(Some(left)).map_err(|e| e.to_string())?;
        match (&s).read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                answer.extend_from_slice(&chunk[..n]);
                if answer.len() > agent_wire::MAX_ANSWER {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("guardd-linux's answer did not come: {e}")),
        }
    }
    agent_wire::parse_answer(&answer)
}

/// Tell guardd-linux that the process the pidfd names signed in to the host
/// key `host_key`, in the wire form its bind carried, as its fingerprint
/// alone, on the connection whose peer's own end is `peer_ino`; why not, if
/// it was not taken.
pub fn tell_signin(path: &str, peer_ino: u64, pidfd: std::os::fd::BorrowedFd<'_>, host_key: &[u8], session: Option<&str>) -> Result<(), String> {
    let line = agent_wire::encode_signin(peer_ino, &control::agent::fingerprint(host_key), session);
    signin_outcome(ask_line(path, &line, pidfd, SIGNIN_REACH_WAIT, SIGNIN_WAIT)?)
}

/// What an answer to the telling comes to: told only if it is `recorded`, why
/// not if it was refused, and a word of another kind of answer is not one for
/// a sign-in.
fn signin_outcome(answer: Answer) -> Result<(), String> {
    match answer {
        Answer::Recorded => Ok(()),
        Answer::Refused { why } => Err(why),
        other => Err(format!("guardd-linux gave an answer that is not one for a sign-in: {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixListener;

    use super::*;

    /// What a stand-in `guardd-linux` heard: the line, and how many
    /// descriptors came with it.
    type Heard = (Vec<u8>, usize);

    /// How long a stand-in keeps its end of the connection after it has
    /// answered. The telling reads until the other end closes and sets a
    /// time limit on its read each time round; macOS refuses that setting
    /// with `EINVAL` once the other end has closed after this end shut its
    /// writing half, as the telling does, so an answer read just before the
    /// close, on a host that holds the reader off the processor, was an error
    /// there and not the answer. Linux has no such refusal. The stand-in
    /// closes well after the reader has read.
    const LINGER: Duration = Duration::from_secs(2);

    /// A listener at a path of its own that takes one connection, reads the
    /// ask and its descriptors, waits `delay`, answers `reply` and keeps the
    /// connection for [`LINGER`].
    fn guardd(name: &str, reply: &'static [u8], delay: Duration) -> (String, std::thread::JoinHandle<Heard>) {
        let path = std::env::temp_dir().join(format!("gsa-{name}-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let shown = path.to_string_lossy().into_owned();
        let handle = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 256];
            let got = crate::fdpass::recv_with_fds(s.as_fd(), &mut buf, 4).unwrap();
            std::thread::sleep(delay);
            let _ = (&s).write_all(reply);
            let _ = std::fs::remove_file(&path);
            std::thread::sleep(LINGER);
            (buf[..got.len].to_vec(), got.fds.len())
        });
        (shown, handle)
    }

    fn key(n: u8) -> Vec<u8> {
        [vec![0, 0, 0, 11], b"ssh-ed25519".to_vec(), vec![0, 0, 0, 32], vec![n; 32]].concat()
    }

    fn null() -> std::fs::File {
        std::fs::File::open("/dev/null").unwrap()
    }

    /// The telling is one line, `signin INO FINGERPRINT`, of the host key's
    /// own fingerprint, with one descriptor, the process's; `recorded` is
    /// taken as told. The line is the one `tell_signin` makes, asked here
    /// with bounds a loaded host does not reach, since what is judged is the
    /// line and its descriptor, not the time the answer takes; the telling's
    /// own bounds are judged by the tests below and its use of this line by
    /// the pin of the next test.
    #[test]
    fn a_sign_in_is_told_as_one_line_with_the_fingerprint_and_one_descriptor() {
        let (path, heard) = guardd("told", b"recorded\n", Duration::ZERO);
        let line = agent_wire::encode_signin(77, &control::agent::fingerprint(&key(1)), Some("812.3"));
        let told = ask_line(&path, &line, null().as_fd(), Duration::from_secs(30), Duration::from_secs(60)).and_then(signin_outcome);
        assert_eq!(told, Ok(()));
        let (line, fds) = heard.join().unwrap();
        assert_eq!(fds, 1, "the process's descriptor");
        assert_eq!(
            agent_wire::parse_ask(&line),
            Ok(agent_wire::Ask::SignIn { peer_ino: 77, fingerprint: Some(control::agent::fingerprint(&key(1))), session: Some("812.3".into()) })
        );
        assert_ne!(control::agent::fingerprint(&key(1)), control::agent::fingerprint(&key(2)));
        assert!(!String::from_utf8_lossy(&line).contains("ssh-ed25519"), "the key itself is not sent: {line:?}");
    }

    /// What is not `recorded` is not taken as told: a refusal gives its
    /// words, anything else says it was not an answer to a sign-in. This is
    /// the judgement of what guardd-linux said, which no timing has a part in,
    /// so it is made over the answers as they are read, not over a socket whose
    /// reply a loaded host may bring late; that the telling gives what is
    /// read to this judgement is pinned by its source.
    #[test]
    fn an_answer_that_is_not_recorded_is_not_taken_as_told() {
        let judged = |reply: &[u8]| agent_wire::parse_answer(reply).and_then(signin_outcome);
        assert_eq!(judged(b"recorded\n"), Ok(()));
        assert_eq!(judged(b"refused no session\n"), Err("no session".to_owned()));
        for (name, reply) in [("bound", &b"bound 1.2\n"[..]), ("outside", b"outside\n"), ("error", b"error stopping\n"), ("junk", b"what\n"), ("empty", b"")] {
            let got = judged(reply);
            assert!(got.is_err(), "{name}: {got:?}");
        }
        let src = include_str!("tell.rs");
        let tell = &src[src.find("pub fn tell_signin(").expect("tell_signin")..];
        let tell = &tell[..tell.find("\n}\n").expect("its end")];
        assert!(tell.contains("agent_wire::encode_signin(peer_ino, &control::agent::fingerprint(host_key), session)"), "the line is the one the other test asks");
        assert!(tell.contains("signin_outcome(ask_line(path, &line, pidfd, SIGNIN_REACH_WAIT, SIGNIN_WAIT)?)"), "the answer is judged by signin_outcome");
    }

    /// Nothing listening is reached for no more than the telling's own
    /// bound, and says so; the signature that waits for it waits that long
    /// at most.
    #[test]
    fn a_guardd_that_is_not_there_holds_the_signature_up_for_half_a_second_at_most() {
        let began = Instant::now();
        let got = tell_signin("/nonexistent/guard/ask.sock", 1, null().as_fd(), &key(1), None);
        assert!(got.as_ref().is_err_and(|e| e.contains("could not be reached")), "{got:?}");
        assert!(began.elapsed() < Duration::from_millis(1_500), "{:?}", began.elapsed());
    }

    /// A guardd that reads the ask and does not answer holds the signature
    /// up for the answer's bound, not for the six seconds a connection's
    /// own question is given.
    #[test]
    fn a_guardd_that_does_not_answer_holds_the_signature_up_for_the_answers_bound_at_most() {
        let (path, heard) = guardd("slow", b"recorded\n", Duration::from_millis(2_500));
        let began = Instant::now();
        let got = tell_signin(&path, 1, null().as_fd(), &key(1), None);
        let took = began.elapsed();
        assert!(got.as_ref().is_err_and(|e| e.contains("did not come")), "{got:?}");
        assert!(took >= SIGNIN_WAIT - Duration::from_millis(200) && took < Duration::from_millis(2_400), "{took:?}");
        let _ = heard.join();
    }

    /// The two bounds together are what a signature is held up for at most.
    #[test]
    fn the_telling_holds_a_signature_up_two_seconds_at_most() {
        assert!(SIGNIN_REACH_WAIT + SIGNIN_WAIT <= Duration::from_secs(2));
    }

    /// A listener whose backlog is full, which nothing accepts from, holds
    /// the signature up for the reach bound and no longer: the connect never
    /// waits on the listener, whatever the system does with a full queue.
    #[test]
    fn a_listener_with_a_full_backlog_holds_the_signature_up_for_the_reach_bound_at_most() {
        let path = std::env::temp_dir().join(format!("gsa-full-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        // SAFETY: shrinks the backlog of the listening socket this test owns.
        unsafe {
            libc::listen(std::os::fd::AsRawFd::as_raw_fd(&listener), 0);
        }
        let shown = path.to_string_lossy().into_owned();
        let mut held = Vec::new();
        for _ in 0..16 {
            if let Ok(s) = try_connect(&shown) {
                held.push(s);
            }
        }
        let began = Instant::now();
        let got = tell_signin(&shown, 1, null().as_fd(), &key(1), None);
        let took = began.elapsed();
        assert!(got.is_err(), "{got:?}");
        assert!(took < Duration::from_millis(SIGNIN_REACH_WAIT.as_millis() as u64 + 1_700), "{took:?}");
        drop(held);
        drop(listener);
        let _ = std::fs::remove_file(&path);
    }

    /// An answer that comes a byte at a time is cut at the answer's bound in
    /// all, not at each read's: the signature is not held up by a trickle.
    #[test]
    fn an_answer_that_trickles_is_cut_at_the_bound_in_all() {
        let path = std::env::temp_dir().join(format!("gsa-trickle-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let shown = path.to_string_lossy().into_owned();
        let handle = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 256];
            let _ = crate::fdpass::recv_with_fds(s.as_fd(), &mut buf, 4).unwrap();
            for b in b"recorded\n" {
                if (&s).write_all(&[*b]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(400));
            }
        });
        let began = Instant::now();
        let got = tell_signin(&shown, 1, null().as_fd(), &key(1), None);
        let took = began.elapsed();
        assert!(got.is_err(), "{got:?}");
        assert!(took >= SIGNIN_WAIT - Duration::from_millis(200) && took < SIGNIN_WAIT + Duration::from_millis(600), "{took:?}");
        let _ = handle.join();
        let _ = std::fs::remove_file(&path);
    }
}
