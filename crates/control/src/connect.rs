//! Connecting to a daemon's socket within a time limit, for a client whose
//! daemon may have a full queue of callers.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

/// How long a refused connection is tried again, and how often. macOS
/// refuses one to a socket whose queue is full in the same words as one to a
/// socket nobody serves; Linux waits for room instead.
const REFUSED_FOR: Duration = Duration::from_millis(250);
const AGAIN: Duration = Duration::from_millis(10);

/// Connect to the socket at `path` within `within`.
pub fn connect_within(path: &Path, within: Duration) -> io::Result<UnixStream> {
    let start = Instant::now();
    loop {
        let left = within.saturating_sub(start.elapsed());
        match connect(path, left) {
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused && worth_trying_again(start.elapsed(), within) => std::thread::sleep(AGAIN),
            Err(e) if e.kind() == io::ErrorKind::Interrupted && !left.is_zero() => {}
            // How Linux says that no room came in the time given.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "too many callers were waiting for it"));
            }
            r => return r,
        }
    }
}

fn worth_trying_again(tried_for: Duration, within: Duration) -> bool {
    cfg!(target_os = "macos") && tried_for + AGAIN < REFUSED_FOR.min(within)
}

fn connect(path: &Path, within: Duration) -> io::Result<UnixStream> {
    // SAFETY: an all-zero sockaddr_un is a valid one, its path empty.
    let mut to: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    to.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() >= to.sun_path.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "the socket's path is too long"));
    }
    for (d, s) in to.sun_path.iter_mut().zip(bytes) {
        *d = libc::c_char::from_ne_bytes([*s]);
    }
    let stream = socket()?;
    // On Linux a connect waits for room no longer than a write may. None at
    // all would mean without limit.
    stream.set_write_timeout(Some(within.max(Duration::from_millis(1))))?;
    let len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
    // SAFETY: `to` is a sockaddr_un of `len` bytes, its path ended by NULs.
    if unsafe { libc::connect(stream.as_raw_fd(), (&raw const to).cast(), len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(stream)
}

/// A socket as the standard library makes one: closed on exec, and with no
/// signal for a write to a closed peer.
fn socket() -> io::Result<UnixStream> {
    #[cfg(target_os = "linux")]
    let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let kind = libc::SOCK_STREAM;
    // SAFETY: socket(2) has no preconditions.
    let fd = unsafe { libc::socket(libc::AF_UNIX, kind, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is open and owned by no one else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    #[cfg(target_os = "macos")]
    {
        let on: libc::c_int = 1;
        let len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: both calls are of this open descriptor, and the option is
        // read from an int of `len` bytes.
        let set = unsafe {
            libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) == 0
                && libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_NOSIGPIPE, (&raw const on).cast(), len) == 0
        };
        if !set {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(UnixStream::from(fd))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;

    /// A socket whose queue holds next to nothing, and connections that fill it.
    fn full(name: &str) -> (PathBuf, UnixListener, Vec<UnixStream>) {
        let path = std::env::temp_dir().join(format!("guard-connect-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        // SAFETY: a listening socket of this test's own.
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 1) }, 0);
        let mut held = Vec::new();
        while let Ok(s) = connect(&path, Duration::from_millis(50)) {
            held.push(s);
            assert!(held.len() < 64, "the queue never filled");
        }
        (path, listener, held)
    }

    /// A daemon that is there and only behind with its callers is reached
    /// once it has caught up.
    #[test]
    fn a_full_queue_is_waited_for() {
        let (path, listener, held) = full("waits");
        let behind = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            listener.accept().unwrap();
            listener
        });
        let got = connect_within(&path, Duration::from_secs(5));
        assert!(got.is_ok(), "{got:?}");
        drop((held, behind.join().unwrap()));
        let _ = std::fs::remove_file(&path);
    }

    /// One that never catches up holds no caller for longer than it said.
    #[test]
    fn a_queue_that_stays_full_is_given_up() {
        let (path, listener, held) = full("stays");
        let want = if cfg!(target_os = "macos") { io::ErrorKind::ConnectionRefused } else { io::ErrorKind::TimedOut };
        let start = Instant::now();
        let got = connect_within(&path, Duration::from_millis(600)).map_err(|e| e.kind());
        assert_eq!(got.err(), Some(want));
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(!worth_trying_again(Duration::from_millis(95), Duration::from_millis(100)), "never past the caller's limit");
        drop((listener, held));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_path_no_socket_can_have_is_an_error() {
        let long = PathBuf::from(format!("/tmp/{}", "x".repeat(200)));
        assert_eq!(connect_within(&long, Duration::from_secs(1)).err().map(|e| e.kind()), Some(io::ErrorKind::InvalidInput));
    }
}
