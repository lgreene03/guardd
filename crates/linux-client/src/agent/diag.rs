//! Which socket is at the other end of one the proxy accepted, by inode,
//! from the kernel's socket diagnostics (`sock_diag(7)`): a request for one
//! socket, by its inode, asking for `UDIAG_SHOW_PEER`, answered with the
//! attribute `UNIX_DIAG_PEER`, "the peer's inode number", for a connected
//! socket. `guardd-linux` looks for that inode among the descriptors of the
//! process judged. The numbers are the kernel's own headers'
//! (`include/uapi/linux/sock_diag.h`, `include/uapi/linux/unix_diag.h`);
//! the request and the answer are built and read on every system, and sent
//! on Linux alone.

/// `SOCK_DIAG_BY_FAMILY`, the netlink message type for a request.
pub const SOCK_DIAG_BY_FAMILY: u16 = 20;
/// `UDIAG_SHOW_PEER`.
pub const UDIAG_SHOW_PEER: u32 = 0x0000_0004;
/// `UNIX_DIAG_PEER`, the third of the attributes' enum.
pub const UNIX_DIAG_PEER: u16 = 2;
/// `NLM_F_REQUEST`, `NLMSG_ERROR` and `NLMSG_DONE` from netlink.
const NLM_F_REQUEST: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
/// `AF_UNIX`.
const AF_UNIX: u8 = 1;

/// The length of a netlink header and of `struct unix_diag_req`.
const HEADER: usize = 16;
const REQUEST: usize = 24;
/// The length of `struct unix_diag_msg`.
const MESSAGE: usize = 16;

/// The request for the socket `ino`, numbered `seq`: a netlink header, then
/// `struct unix_diag_req` for AF_UNIX, every state, that inode, showing its
/// peer, and no cookie (each element -1, which `sock_diag(7)` says is
/// ignored).
pub fn request(ino: u32, seq: u32) -> [u8; HEADER + REQUEST] {
    let mut b = [0u8; HEADER + REQUEST];
    b[0..4].copy_from_slice(&((HEADER + REQUEST) as u32).to_ne_bytes());
    b[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    b[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    b[8..12].copy_from_slice(&seq.to_ne_bytes());
    // nlmsg_pid 0: the kernel.
    let r = &mut b[HEADER..];
    r[0] = AF_UNIX;
    // sdiag_protocol 0 and pad.
    r[4..8].copy_from_slice(&u32::MAX.to_ne_bytes());
    r[8..12].copy_from_slice(&ino.to_ne_bytes());
    r[12..16].copy_from_slice(&UDIAG_SHOW_PEER.to_ne_bytes());
    r[16..24].copy_from_slice(&[0xff; 8]);
    b
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// The peer's inode in the kernel's answer about the socket `ino`: Ok(None)
/// when the answer is for that socket but names no peer, as for one not
/// connected; an error for an error answer, or one that is not about that
/// socket or cannot be read.
pub fn peer_of(answer: &[u8], ino: u32) -> Result<Option<u32>, String> {
    let len = u32_at(answer, 0).ok_or("the answer is shorter than a header")? as usize;
    if len < HEADER || len > answer.len() {
        return Err("the answer's length is not its own".into());
    }
    let kind = u16_at(answer, 4).ok_or("no type")?;
    if kind == NLMSG_ERROR {
        // A negative errno follows the header.
        let errno = u32_at(answer, HEADER).map_or(0, |e| (e as i32).unsigned_abs());
        return Err(format!("the kernel answered with an error: {}", std::io::Error::from_raw_os_error(errno as i32)));
    }
    if kind == NLMSG_DONE || kind != SOCK_DIAG_BY_FAMILY {
        return Err(format!("the answer is of type {kind}, not a socket's"));
    }
    let msg = answer.get(HEADER..len).ok_or("no socket in the answer")?;
    if msg.len() < MESSAGE || msg[0] != AF_UNIX || u32_at(msg, 4) != Some(ino) {
        return Err("the answer is not about the socket asked".into());
    }
    let mut at = MESSAGE;
    while at + 4 <= msg.len() {
        let rta_len = u16_at(msg, at).ok_or("an attribute cut short")? as usize;
        let rta_type = u16_at(msg, at + 2).ok_or("an attribute cut short")?;
        if rta_len < 4 || at + rta_len > msg.len() {
            return Err("an attribute's length is not its own".into());
        }
        if rta_type == UNIX_DIAG_PEER {
            return match rta_len - 4 {
                4 => Ok(u32_at(msg, at + 4)),
                _ => Err("the peer attribute is not four bytes".into()),
            };
        }
        // Each attribute is padded to four bytes.
        at += (rta_len + 3) & !3;
    }
    Ok(None)
}

/// The inode of the socket at the other end of `sock`, a connected Unix
/// socket of this process's, from the kernel.
#[cfg(target_os = "linux")]
pub fn peer_inode(sock: std::os::fd::BorrowedFd<'_>) -> std::io::Result<u32> {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fills a stat this function owns, for a descriptor it borrows.
    if unsafe { libc::fstat(sock.as_raw_fd(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let ino = u32::try_from(st.st_ino).map_err(|_| io::Error::other("the socket's inode does not fit the diagnostics' field"))?;
    // SAFETY: a new netlink socket, owned below.
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, libc::NETLINK_SOCK_DIAG) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor just made, owned here alone.
    let nl = unsafe { OwnedFd::from_raw_fd(fd) };
    let tv = libc::timeval { tv_sec: 2, tv_usec: 0 };
    // SAFETY: sets a timeout on the socket owned above.
    unsafe { libc::setsockopt(nl.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&tv as *const libc::timeval).cast(), size_of::<libc::timeval>() as libc::socklen_t) };
    let req = request(ino, 1);
    // SAFETY: sends the request, of the length given, to the kernel.
    let mut to: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    to.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let sent = unsafe {
        libc::sendto(nl.as_raw_fd(), req.as_ptr().cast(), req.len(), 0, (&to as *const libc::sockaddr_nl).cast(), size_of::<libc::sockaddr_nl>() as libc::socklen_t)
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = [0u8; 8192];
    // SAFETY: receives into a buffer of the length given.
    let n = unsafe { libc::recv(nl.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    match peer_of(&buf[..n as usize], ino) {
        Ok(Some(peer)) => Ok(peer),
        Ok(None) => Err(io::Error::other("the kernel names no peer for the connection")),
        Err(why) => Err(io::Error::other(why)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An answer as the kernel lays it out: header, `unix_diag_msg`, and
    /// each attribute padded to four bytes.
    fn answer(kind: u16, ino: u32, attrs: &[(u16, &[u8])]) -> Vec<u8> {
        let mut msg = vec![AF_UNIX, 1, 1, 0];
        msg.extend_from_slice(&ino.to_ne_bytes());
        msg.extend_from_slice(&[0; 8]);
        for (t, payload) in attrs {
            msg.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
            msg.extend_from_slice(&t.to_ne_bytes());
            msg.extend_from_slice(payload);
            while msg.len() % 4 != 0 {
                msg.push(0);
            }
        }
        let mut b = ((HEADER + msg.len()) as u32).to_ne_bytes().to_vec();
        b.extend_from_slice(&kind.to_ne_bytes());
        b.extend_from_slice(&[0; 10]);
        b.extend(msg);
        b
    }

    #[test]
    fn the_request_names_the_socket_and_asks_for_its_peer() {
        let r = request(4242, 7);
        assert_eq!(u32_at(&r, 0), Some(40));
        assert_eq!(u16_at(&r, 4), Some(SOCK_DIAG_BY_FAMILY));
        assert_eq!(u16_at(&r, 6), Some(1));
        assert_eq!(u32_at(&r, 8), Some(7));
        assert_eq!(r[16], AF_UNIX);
        assert_eq!(u32_at(&r, 24), Some(4242));
        assert_eq!(u32_at(&r, 28), Some(UDIAG_SHOW_PEER));
        assert_eq!(&r[32..40], &[0xff; 8]);
    }

    #[test]
    fn the_peer_is_read_from_the_answer_about_that_socket_alone() {
        let name: &[u8] = b"/run/guard-ssh/1000/agent.sock\0";
        let ok = answer(SOCK_DIAG_BY_FAMILY, 4242, &[(0, name), (UNIX_DIAG_PEER, &5151u32.to_ne_bytes())]);
        assert_eq!(peer_of(&ok, 4242), Ok(Some(5151)));
        assert!(peer_of(&ok, 4243).is_err(), "another socket's answer");
        assert_eq!(peer_of(&answer(SOCK_DIAG_BY_FAMILY, 4242, &[(0, name)]), 4242), Ok(None));
        let mut err = answer(NLMSG_ERROR, 0, &[]);
        err.truncate(HEADER);
        err.extend_from_slice(&(-2i32).to_ne_bytes());
        err[0..4].copy_from_slice(&((HEADER + 4) as u32).to_ne_bytes());
        assert!(peer_of(&err, 4242).unwrap_err().contains("error"));
        assert!(peer_of(&answer(NLMSG_DONE, 4242, &[]), 4242).is_err());
        assert!(peer_of(&[0; 3], 4242).is_err());
        let mut bad = ok.clone();
        bad[0..4].copy_from_slice(&(10_000u32).to_ne_bytes());
        assert!(peer_of(&bad, 4242).is_err(), "a length past the answer");
        let short = answer(SOCK_DIAG_BY_FAMILY, 4242, &[(UNIX_DIAG_PEER, &[1, 2])]);
        assert!(peer_of(&short, 4242).is_err(), "a peer attribute of two bytes");
    }
}
