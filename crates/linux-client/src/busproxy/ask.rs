//! The proxy's side of `guardd-linux`'s answer socket (`bus_wire.rs`): each
//! ask on a connection of its own, sent with a pidfd for the process that
//! connected to the proxy, as `guard-ssh-agent` asks about its clients, so
//! that `guardd-linux` judges the process itself and not a number another
//! could be given since. A Secret Service question waits for its answer,
//! and so does a refusal told, before the client is answered: a client such
//! as `busctl` ends at once on its error, and once it is reaped its pidfd
//! names no process to judge, so a refusal told afterwards would be in no
//! session's record. The relay bounds how many it tells a second. Built and
//! tested on every system.

use std::io::Read;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::relay::Judge;
use crate::bus_wire::{self, Answer, Ask, Attributes, Refusal};

/// How long guardd-linux may take to be reached, as it restarts, and to
/// answer: as the SSH agent's proxy waits for it.
pub const REACH_WAIT: Duration = Duration::from_secs(2);
pub const ANSWER_WAIT: Duration = Duration::from_secs(6);
/// How long a refusal waits for guardd-linux to be reached, and to say it
/// was told, before it is answered all the same and said here alone: short,
/// since the refusal holds the client's answer meanwhile.
pub const TOLD_REACH: Duration = Duration::from_millis(300);
pub const TOLD_ANSWER: Duration = Duration::from_secs(2);

/// What the relay asks guardd-linux about one client.
pub struct Asker {
    pub path: String,
    /// The client's pidfd, from the kernel, if it gave one.
    pub pidfd: Option<Arc<OwnedFd>>,
    /// The inode of the client's end of its connection, or 0.
    pub peer_ino: u64,
    /// The name of the client's program, from the kernel, or empty.
    pub program: String,
    /// Where a line in words goes.
    pub say: fn(String),
}

// ---- implementation ----

/// Connect to `path` by `until`. A connect that would block, as on Linux
/// while the listener's queue is full, is tried again until then rather
/// than waited on without end, as guard-session's `connect_by` does.
fn connect_by(path: &str, until: Instant) -> std::io::Result<UnixStream> {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd};
    let left = || {
        let d = until.saturating_duration_since(Instant::now());
        if d.is_zero() { Err(io::Error::from(io::ErrorKind::TimedOut)) } else { Ok(d) }
    };
    let bytes = path.as_bytes();
    // SAFETY: a sockaddr_un of zeroes is a valid empty address.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= addr.sun_path.len() {
        return Err(io::Error::other("the socket's path is too long"));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (to, from) in addr.sun_path.iter_mut().zip(bytes) {
        *to = *from as libc::c_char;
    }
    // The address's length: the fields before the path, the path, its NUL.
    let len = (std::mem::size_of::<libc::sockaddr_un>() - addr.sun_path.len() + bytes.len() + 1) as libc::socklen_t;
    #[cfg(target_os = "macos")]
    {
        addr.sun_len = len as u8;
    }
    loop {
        // SAFETY: makes a socket, owned below.
        let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a descriptor just made, owned by nothing else.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: set this descriptor's flags: close-on-exec, non-blocking.
        unsafe {
            libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
            let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        // SAFETY: connects to an address this function owns, of its length.
        let r = unsafe { libc::connect(fd.as_raw_fd(), (&addr as *const libc::sockaddr_un).cast(), len) };
        if r != 0 {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EAGAIN) => {
                    std::thread::sleep(Duration::from_millis(10).min(left()?));
                    continue;
                }
                Some(libc::EINPROGRESS) => {
                    let mut p = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
                    let ms = libc::c_int::try_from(left()?.as_millis()).unwrap_or(libc::c_int::MAX).max(1);
                    // SAFETY: polls one descriptor this function owns.
                    if unsafe { libc::poll(&mut p, 1, ms) } != 1 {
                        return Err(io::Error::from(io::ErrorKind::TimedOut));
                    }
                    let mut err: libc::c_int = 0;
                    let mut n = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                    // SAFETY: reads the socket's pending error into an int this function owns.
                    unsafe { libc::getsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ERROR, (&mut err as *mut libc::c_int).cast(), &mut n) };
                    if err != 0 {
                        return Err(io::Error::from_raw_os_error(err));
                    }
                }
                _ => return Err(e),
            }
        }
        let s = UnixStream::from(fd);
        s.set_nonblocking(false)?;
        return Ok(s);
    }
}

/// Ask guardd-linux at `path`: `bytes`, one ask, with `pidfd`, on a
/// connection of its own, reached within `reach` and answered within
/// `answer`; the answer's bytes, capped.
pub fn ask(path: &str, bytes: &[u8], pidfd: BorrowedFd<'_>, reach: Duration, answer: Duration) -> Result<Vec<u8>, String> {
    let until = Instant::now() + reach;
    let s = loop {
        match connect_by(path, until) {
            Ok(s) => break s,
            Err(e) if Instant::now() >= until || e.kind() == std::io::ErrorKind::TimedOut => return Err(format!("guardd-linux could not be reached at {path}: {e}")),
            Err(_) => std::thread::sleep(Duration::from_millis(100).min(until.saturating_duration_since(Instant::now()))),
        }
    };
    s.set_read_timeout(Some(answer)).map_err(|e| e.to_string())?;
    s.set_write_timeout(Some(answer)).map_err(|e| e.to_string())?;
    crate::fdpass::send_with_fds(s.as_fd(), bytes, &[pidfd]).map_err(|e| format!("could not ask guardd-linux: {e}"))?;
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut out = Vec::new();
    (&s).take(bus_wire::MAX_ANSWER as u64 + 1).read_to_end(&mut out).map_err(|e| format!("guardd-linux's answer did not come: {e}"))?;
    Ok(out)
}

/// The last part of `exe`, the file the kernel names for a process, without
/// the " (deleted)" it adds to the link of a file that has been removed.
pub fn program_name(exe: &std::path::Path) -> String {
    let name = exe.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    name.strip_suffix(" (deleted)").map_or(name.clone(), str::to_owned)
}

impl Judge for Asker {
    fn program(&self) -> String {
        self.program.clone()
    }

    /// guardd-linux's answer to a Secret Service call reaching items with
    /// each of `sets`, or the service at all: the answer, or why there is
    /// none, which the relay takes as a refusal.
    fn secret(&self, sets: Option<Vec<Attributes>>) -> Result<Answer, String> {
        let Some(pidfd) = &self.pidfd else {
            return Err("the kernel gave no pidfd for this connection, so who made it cannot be judged".into());
        };
        let a = match sets {
            None => Ask::SecretAny { peer_ino: self.peer_ino },
            Some(sets) => Ask::Secret { peer_ino: self.peer_ino, sets },
        };
        let bytes = bus_wire::encode_ask(&a).map_err(str::to_owned)?;
        bus_wire::parse_answer(&ask(&self.path, &bytes, pidfd.as_fd(), REACH_WAIT, ANSWER_WAIT)?)
    }

    /// A refusal, told to guardd-linux now, before the client is answered;
    /// with no pidfd, or no answer, said here alone. True if guardd-linux,
    /// in observe mode, has the call let through; with no
    /// answer it is refused.
    fn told(&self, refusal: &Refusal) -> bool {
        let bytes = bus_wire::encode_ask(&Ask::Told { peer_ino: self.peer_ino, refusal: refusal.clone() });
        let why = match (&self.pidfd, bytes) {
            (Some(fd), Ok(bytes)) => match ask(&self.path, &bytes, fd.as_fd(), TOLD_REACH, TOLD_ANSWER).and_then(|a| bus_wire::parse_answer(&a)) {
                Ok(a) => return a == Answer::Observed,
                Err(e) => e,
            },
            (None, _) => "the kernel gave no pidfd for the connection".to_owned(),
            (_, Err(why)) => why.to_owned(),
        };
        (self.say)(format!("refused a call to {} under {}, not told to guardd-linux: {why}", refusal.name, bus_wire::rule_of(refusal.kind, &refusal.name)));
        false
    }
}

// ---- end of implementation ----

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus_wire::Refused;
    use std::io::Write;
    use std::os::unix::net::UnixListener;
    use std::sync::Mutex;

    /// A folder of the test's own in the system's temporary folder, whose
    /// path is short enough for a socket's.
    fn place(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("gbp-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        d
    }

    /// Each ask a stand-in answer socket was given, and how many
    /// descriptors came with it.
    type Asked = Arc<Mutex<Vec<(Vec<u8>, usize)>>>;

    /// A stand-in answer socket: each ask read with its descriptors, kept,
    /// and answered `answer`.
    fn daemon(at: &std::path::Path, answer: &'static [u8]) -> Asked {
        daemon_after(at, answer, Duration::ZERO)
    }

    /// The same, each ask taken only after `wait`, as a busy daemon's.
    fn daemon_after(at: &std::path::Path, answer: &'static [u8], wait: Duration) -> Asked {
        let l = UnixListener::bind(at).unwrap();
        let got = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&got);
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { break };
                std::thread::sleep(wait);
                let mut buf = [0u8; 4096];
                let r = crate::fdpass::recv_with_fds(s.as_fd(), &mut buf, 1).unwrap();
                let mut bytes = buf[..r.len].to_vec();
                let _ = (&s).read_to_end(&mut bytes);
                kept.lock().unwrap().push((bytes, r.fds.len()));
                let _ = s.write_all(answer);
            }
        });
        got
    }

    fn any_fd() -> Arc<OwnedFd> {
        let (a, _b) = UnixStream::pair().unwrap();
        Arc::new(OwnedFd::from(a))
    }

    fn quiet(_: String) {}

    #[test]
    fn an_ask_carries_one_descriptor_and_its_answer_comes_back() {
        let d = place("ask");
        let at = d.join("ask.sock");
        let got = daemon(&at, b"allowed gh\n");
        let fd = any_fd();
        let bytes = bus_wire::encode_ask(&Ask::SecretAny { peer_ino: 9 }).unwrap();
        let answer = ask(at.to_str().unwrap(), &bytes, fd.as_fd(), REACH_WAIT, ANSWER_WAIT).unwrap();
        assert_eq!(answer, b"allowed gh\n");
        assert_eq!(got.lock().unwrap().clone(), vec![(bytes, 1)]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn no_daemon_is_said_within_the_wait() {
        let d = place("none");
        let at = d.join("ask.sock");
        let t = Instant::now();
        let e = ask(at.to_str().unwrap(), b"secret 1 any\n", any_fd().as_fd(), Duration::from_millis(300), ANSWER_WAIT).unwrap_err();
        assert!(e.contains("could not be reached") && t.elapsed() < Duration::from_secs(2), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The judge: the Secret Service asked with the client's sets and the
    /// answer taken; no pidfd, no answer; a refusal told.
    #[test]
    fn the_judge_asks_with_the_clients_sets_and_tells_each_refusal() {
        let d = place("judge");
        let at = d.join("ask.sock");
        let got = daemon(&at, b"refused not bound\n");
        let path = at.to_str().unwrap().to_owned();
        let a = Asker { path: path.clone(), pidfd: Some(any_fd()), peer_ino: 77, program: String::new(), say: quiet };
        let sets = vec![vec![("service".to_owned(), "gh:github.com".to_owned())]];
        assert_eq!(a.secret(Some(sets.clone())), Ok(Answer::Refused { why: "not bound".into() }));
        let r = Refusal { kind: Refused::Call, name: "org.freedesktop.systemd1".into(), interface: "org.freedesktop.systemd1.Manager".into(), member: "StartUnit".into() };
        a.told(&r);
        let t = Instant::now();
        while got.lock().unwrap().len() < 2 && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(10));
        }
        let got = got.lock().unwrap().clone();
        assert_eq!(bus_wire::parse_ask(&got[0].0), Ok(Ask::Secret { peer_ino: 77, sets }));
        assert_eq!(bus_wire::parse_ask(&got[1].0), Ok(Ask::Told { peer_ino: 77, refusal: r }));
        assert!(got.iter().all(|(_, fds)| *fds == 1));
        let none = Asker { path, pidfd: None, peer_ino: 0, program: String::new(), say: quiet };
        assert!(none.secret(None).unwrap_err().contains("pidfd"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_connections_program_is_the_last_part_of_its_file_less_the_marks_of_a_removed_one() {
        let name = |p: &str| program_name(std::path::Path::new(p));
        assert_eq!(name("/usr/bin/notify-send"), "notify-send");
        assert_eq!(name("/home/dev/.cache/tool (deleted)"), "tool");
        assert_eq!(name("/usr/bin/a b (deleted) (deleted)"), "a b (deleted)");
        assert_eq!(name("/"), "");
        assert_eq!(name(""), "");
    }

    /// The program read at the connection is the one the proxy's judge gives
    /// the relay, and the name is read from the process's own file. Read from
    /// the source, since the connection needs a bus and a kernel's `/proc`.
    #[test]
    fn the_judge_is_given_the_connections_program() {
        let serve = include_str!("serve.rs");
        assert!(serve.contains("program: program_of(pid), say"));
        assert!(serve.contains("read_link(format!(\"/proc/{pid}/exe\"))"));
    }

    /// The relay asks its judge for the client's program, to show a
    /// notification under it.
    #[test]
    fn the_judge_gives_the_clients_program() {
        let a = Asker { path: String::new(), pidfd: None, peer_ino: 0, program: "notify-send".into(), say: quiet };
        assert_eq!(a.program(), "notify-send");
    }

    /// A refusal has reached guardd-linux by the time told() returns, so
    /// before the relay answers the client: a client such as busctl ends at
    /// once on its error, and a pidfd of a process reaped names none to
    /// judge, so a refusal told after would be in no session's record.
    #[test]
    fn a_refusal_is_told_before_the_client_is_answered() {
        let d = place("told");
        let at = d.join("ask.sock");
        let got = daemon_after(&at, b"told\n", Duration::from_millis(300));
        let path = at.to_str().unwrap().to_owned();
        let a = Asker { path: path.clone(), pidfd: Some(any_fd()), peer_ino: 77, program: String::new(), say: quiet };
        let r = Refusal { kind: Refused::Own, name: "org.freedesktop.Notifications".into(), interface: "org.freedesktop.DBus".into(), member: "RequestName".into() };
        a.told(&r);
        assert_eq!(got.lock().unwrap().len(), 1, "told before told() returned");
        let _ = std::fs::remove_dir_all(&d);
    }
}
