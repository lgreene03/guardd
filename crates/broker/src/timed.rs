//! Writing to a socket within one limit for the whole.

use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::Instant;

/// Write all of `bytes` by `until`, however slowly the other end reads. A
/// blocking write's own time limit starts again each time the reader frees
/// some room, so the socket is written without blocking and waited on for
/// the time left.
pub(crate) fn write_by(stream: &UnixStream, bytes: &[u8], until: Instant) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    let written = write_ready(stream, bytes, until);
    stream.set_nonblocking(false)?;
    written
}

fn write_ready(mut stream: &UnixStream, mut rest: &[u8], until: Instant) -> io::Result<()> {
    while !rest.is_empty() {
        match stream.write(rest) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => rest = &rest[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => wait_for_room(stream, until)?,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Until `stream` has room, or an error if `until` comes first. A wait cut
/// short by a signal returns too, for the write to be tried again.
fn wait_for_room(stream: &UnixStream, until: Instant) -> io::Result<()> {
    let left = until.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let mut fd = libc::pollfd { fd: stream.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
    let ms = libc::c_int::try_from(left.as_millis().max(1)).unwrap_or(libc::c_int::MAX);
    // SAFETY: one pollfd of this stream's own descriptor, which outlives the
    // call; only its revents is written.
    if unsafe { libc::poll(&mut fd, 1, ms) } < 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_reader_that_takes_a_little_at_a_time_is_ended_in_time() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let reader = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while theirs.read(&mut buf).is_ok_and(|n| n > 0) {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let began = Instant::now();
        let written = write_by(&ours, &vec![b'x'; 1 << 20], began + Duration::from_millis(300));
        let took = began.elapsed();
        drop(ours);
        assert_eq!(written.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(took >= Duration::from_millis(300) && took < Duration::from_secs(2), "{took:?}");
        reader.join().unwrap();
    }

    #[test]
    fn a_reader_that_keeps_up_gets_every_byte_and_a_blocking_socket_is_left() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let sent: Vec<u8> = (0..1u32 << 18).map(|i| i as u8).collect();
        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            theirs.read_to_end(&mut got).unwrap();
            got
        });
        write_by(&ours, &sent, Instant::now() + Duration::from_secs(20)).unwrap();
        // SAFETY: a flag read of an open descriptor.
        let flags = unsafe { libc::fcntl(ours.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(flags & libc::O_NONBLOCK, 0);
        drop(ours);
        assert_eq!(reader.join().unwrap(), sent);
    }

    #[test]
    fn a_reader_that_has_gone_ends_the_write_at_once() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        drop(theirs);
        let began = Instant::now();
        let e = write_by(&ours, b"x", began + Duration::from_secs(20)).unwrap_err();
        assert_ne!(e.kind(), io::ErrorKind::TimedOut);
        assert!(began.elapsed() < Duration::from_secs(5));
    }
}
