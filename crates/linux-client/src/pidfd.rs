//! A connection's peer named by a pidfd, so that the process judged is the
//! one that connected and not another given its number since: the account
//! socket's (`account.rs`), and the SSH agent's proxy and answer
//! socket's. Linux only; shared by guardd-linux and guard-ssh-agent.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

/// `SO_PEERPIDFD`, a pidfd for the peer as it connected
/// (`asm-generic/socket.h`).
const SO_PEERPIDFD: libc::c_int = 77;

/// The peer's pidfd, from the kernel, for the connection `s`.
pub fn peer_pidfd(s: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    let mut fd: libc::c_int = -1;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: fills an int this function owns, of the length given.
    let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, SO_PEERPIDFD, (&mut fd as *mut libc::c_int).cast(), &mut len) };
    if r != 0 || fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor the kernel gave this process.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The pid of the process a pidfd names, from its `fdinfo`; None once it
/// has ended and been reaped.
pub fn pid_of(pidfd: BorrowedFd<'_>) -> Option<u32> {
    let info = std::fs::read(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd())).ok()?;
    pid_field(&info)
}

/// The `Pid` line of a pidfd's `fdinfo`, a field as `/proc/PID/status`
/// gives one, read here so that guard-ssh-agent needs none of `/proc`'s
/// readers: -1 once its process has been reaped, so None.
fn pid_field(info: &[u8]) -> Option<u32> {
    let value = info.split(|b| *b == b'\n').find_map(|l| l.strip_prefix(b"Pid:"))?;
    std::str::from_utf8(value).ok()?.trim().parse::<i64>().ok().filter(|p| *p > 0).and_then(|p| u32::try_from(p).ok())
}

/// Whether the process a pidfd names has not ended.
pub fn still_runs(pidfd: BorrowedFd<'_>) -> bool {
    // SAFETY: signal 0 through a pidfd this thread holds checks only that
    // its process has not ended.
    unsafe { libc::syscall(libc::SYS_pidfd_send_signal, pidfd.as_raw_fd(), 0, std::ptr::null::<libc::siginfo_t>(), 0) == 0 }
}

/// The credentials the kernel recorded for the peer as it connected: its
/// pid, user and group (`unix(7)`, `SO_PEERCRED`).
pub fn peer_cred(s: BorrowedFd<'_>) -> io::Result<(u32, u32, u32)> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: fills a ucred this function owns, of the length given.
    let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut cred as *mut libc::ucred).cast(), &mut len) };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((u32::try_from(cred.pid).unwrap_or(0), cred.uid, cred.gid))
}

#[cfg(test)]
mod tests {
    use super::pid_field;

    #[test]
    fn a_pidfds_pid_is_read_from_its_fdinfo() {
        assert_eq!(pid_field(b"pos:\t0\nflags:\t02000002\nmnt_id:\t15\nino:\t1066\nPid:\t4242\nNSpid:\t4242\n"), Some(4242));
        assert_eq!(pid_field(b"pos:\t0\nPid:\t-1\n"), None, "reaped");
        assert_eq!(pid_field(b"pos:\t0\nNSpid:\t7\n"), None, "no Pid line");
        assert_eq!(pid_field(b"Pid:\tx\n"), None);
    }
}
