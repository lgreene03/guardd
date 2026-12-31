//! Writing a reply whole, or giving it up in time, for every daemon that
//! answers on a socket.

use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

/// Write all of `bytes` within `within`, however slowly the client reads,
/// so a slow reader holds its place no longer than one reply's time. The
/// socket is written without blocking, and waited on with `poll(2)` for
/// the time left, since a blocking write's own time limit starts again
/// each time the reader frees some room.
pub fn write_within(stream: &UnixStream, bytes: &[u8], within: Duration) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    let written = write_until(stream, bytes, Instant::now() + within);
    stream.set_nonblocking(false)?;
    written
}

fn write_until(stream: &UnixStream, bytes: &[u8], deadline: Instant) -> io::Result<()> {
    let late = || io::Error::new(io::ErrorKind::TimedOut, "the reply was not read in time");
    let mut rest = bytes;
    while !rest.is_empty() {
        match (&mut &*stream).write(rest) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => rest = &rest[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(late());
                }
                let mut fd = libc::pollfd { fd: stream.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
                let ms = libc::c_int::try_from(left.as_millis().max(1)).unwrap_or(libc::c_int::MAX);
                // SAFETY: one pollfd of this stream's own descriptor, which
                // outlives the call; only its revents is written.
                let ready = unsafe { libc::poll(&mut fd, 1, ms) };
                if ready < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::Interrupted {
                        return Err(e);
                    }
                } else if ready == 0 {
                    return Err(late());
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    /// A reply is written whole within one time limit, however slowly the
    /// client reads it, so a slow reader holds its place no longer.
    #[test]
    fn a_reply_has_one_time_limit_however_slowly_it_is_read() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let reader = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let mut theirs = theirs;
            // A trickle: one small read every 50 ms, never done.
            while theirs.read(&mut buf).is_ok_and(|n| n > 0) {
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let began = Instant::now();
        let wrote = write_within(&ours, &vec![b'x'; 1 << 20], Duration::from_millis(300));
        let took = began.elapsed();
        assert!(wrote.is_err(), "a megabyte at 80 KB a second is not done in 300 ms");
        assert!(took < Duration::from_secs(2), "given up at its limit, not at each write's: {took:?}");
        drop(ours);
        reader.join().unwrap();
    }
}
