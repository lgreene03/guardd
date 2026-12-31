//! Descriptors passed over a Unix socket with SCM_RIGHTS (`unix(7)`): the
//! account socket's `run` carries a step's standard input, output and error
//! and its working folder (`wire.rs`), and guard-session's helper hands
//! back what it opened as the job's account (`session/as_account.rs`).
//! Shared by guardd-linux and guard-session, and built on every system.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

/// The most descriptors either side ever passes in one message.
pub const MAX_FDS: usize = 8;

/// The space a control message of `n` descriptors takes.
fn space(n: usize) -> usize {
    // SAFETY: a pure computation of a length.
    unsafe { libc::CMSG_SPACE((n * size_of::<RawFd>()) as libc::c_uint) as usize }
}

/// Send `bytes`, at least one, with `fds` on them, in one message. The
/// descriptors stay open here.
pub fn send_with_fds(sock: BorrowedFd<'_>, bytes: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<usize> {
    assert!(!bytes.is_empty() && fds.len() <= MAX_FDS);
    let mut iov = libc::iovec { iov_base: bytes.as_ptr() as *mut libc::c_void, iov_len: bytes.len() };
    // A buffer aligned for a cmsghdr, long enough for MAX_FDS.
    let mut control = [0u64; 16];
    debug_assert!(size_of_val(&control) >= space(MAX_FDS));
    // SAFETY: a msghdr of zeroes is valid; every pointer set below lives
    // until sendmsg returns.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if !fds.is_empty() {
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space(fds.len()) as _;
        // SAFETY: the control buffer holds one header and its data, as
        // CMSG_FIRSTHDR and CMSG_DATA lay them out.
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN((fds.len() * size_of::<RawFd>()) as libc::c_uint) as _;
            let data = libc::CMSG_DATA(c).cast::<RawFd>();
            for (i, fd) in fds.iter().enumerate() {
                data.add(i).write_unaligned(fd.as_raw_fd());
            }
        }
    }
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;
    // SAFETY: sends the message laid out above on a socket this caller holds.
    let n = unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, flags) };
    if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
}

/// What one receive gave.
#[derive(Debug)]
pub struct Received {
    pub len: usize,
    /// Every descriptor that came, close-on-exec.
    pub fds: Vec<OwnedFd>,
    /// More came than `max` allows: the kernel closed those past it, or the
    /// message held more than one control message.
    pub truncated: bool,
}

/// Receive into `buf`, taking at most `max` descriptors, each close-on-exec.
pub fn recv_with_fds(sock: BorrowedFd<'_>, buf: &mut [u8], max: usize) -> io::Result<Received> {
    assert!(max <= MAX_FDS);
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    let mut control = [0u64; 16];
    // SAFETY: a msghdr of zeroes is valid; every pointer set below lives
    // until recvmsg returns.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if max > 0 {
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space(max) as _;
    }
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;
    let n = loop {
        // SAFETY: receives into the buffers laid out above.
        let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, flags) };
        if n >= 0 {
            break n as usize;
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    };
    let mut fds = Vec::new();
    let mut truncated = msg.msg_flags & libc::MSG_CTRUNC != 0;
    if max > 0 {
        // SAFETY: walks the control messages the kernel wrote, within the
        // length it set, and takes each descriptor it passed exactly once.
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            let mut first = true;
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                    let data_len = (*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                    let data = libc::CMSG_DATA(c).cast::<RawFd>();
                    for i in 0..data_len / size_of::<RawFd>() {
                        let fd = OwnedFd::from_raw_fd(data.add(i).read_unaligned());
                        #[cfg(not(target_os = "linux"))]
                        libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
                        fds.push(fd);
                    }
                    truncated |= !first;
                    first = false;
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
        }
    }
    truncated |= fds.len() > max;
    Ok(Received { len: n, fds, truncated })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    /// Descriptors sent arrive open and usable, close-on-exec, on the bytes
    /// they were sent with.
    #[test]
    fn descriptors_arrive_with_their_bytes() {
        let (a, b) = UnixStream::pair().unwrap();
        let (mut p, q) = UnixStream::pair().unwrap();
        send_with_fds(a.as_fd(), b"r", &[q.as_fd()]).unwrap();
        (&a).write_all(b"est").unwrap();
        let mut buf = [0u8; 1];
        let r = recv_with_fds(b.as_fd(), &mut buf, 4).unwrap();
        assert_eq!((r.len, &buf, r.fds.len(), r.truncated), (1, b"r", 1, false));
        // SAFETY: reads a descriptor's flags.
        assert_ne!(unsafe { libc::fcntl(r.fds[0].as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC, 0);
        let mut rest = [0u8; 3];
        (&b).read_exact(&mut rest).unwrap();
        assert_eq!(&rest, b"est");
        // The descriptor received is the other end of p's pair.
        let mut got = UnixStream::from(r.fds.into_iter().next().unwrap());
        p.write_all(b"x").unwrap();
        let mut one = [0u8; 1];
        got.read_exact(&mut one).unwrap();
        assert_eq!(&one, b"x");
    }

    /// More descriptors than the receiver takes: those past it are closed
    /// by the kernel and the receive says so, as `unix(7)` states for Linux;
    /// macOS, where the host's tests run, does not say so.
    #[cfg(target_os = "linux")]
    #[test]
    fn more_descriptors_than_taken_are_said() {
        let (a, b) = UnixStream::pair().unwrap();
        let (_p, q) = UnixStream::pair().unwrap();
        let five: Vec<BorrowedFd<'_>> = (0..5).map(|_| q.as_fd()).collect();
        send_with_fds(a.as_fd(), b"r", &five).unwrap();
        let mut buf = [0u8; 1];
        let r = recv_with_fds(b.as_fd(), &mut buf, 4).unwrap();
        assert!(r.truncated, "{} came", r.fds.len());
        assert!(r.fds.len() <= 4);
    }

    /// A message with no descriptor gives none.
    #[test]
    fn plain_bytes_carry_no_descriptor() {
        let (a, b) = UnixStream::pair().unwrap();
        (&a).write_all(b"job end\n").unwrap();
        let mut buf = [0u8; 16];
        let r = recv_with_fds(b.as_fd(), &mut buf, 4).unwrap();
        assert_eq!((r.len, r.fds.len(), r.truncated), (8, 0, false));
    }
}
