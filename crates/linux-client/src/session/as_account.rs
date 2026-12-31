//! Paths a step names, opened as the job's account, never as root. Root
//! resolving a path the step chose would lend the step root's reach: a
//! file of mode 644
//! in a folder of mode 700, kept readable below a hidden folder, would
//! become readable to the session. So guard-session, as root, opens each
//! folder `--closed` names, each file `--readable` names and each place
//! `--read` names in a child that has become the job's account, with no
//! groups, and takes back each descriptor, opened with `O_PATH`, by
//! SCM_RIGHTS (`fdpass.rs`). Root then acts on the descriptor alone: what
//! the account cannot reach is neither kept nor covered.
//!
//! Linux only.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::time::Duration;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::account::Account;
use crate::fdpass;

/// Open `path` here with `flags` and close-on-exec, or give the error
/// number.
fn open_here(path: &Path, flags: libc::c_int) -> Result<OwnedFd, i32> {
    let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
    // SAFETY: opens a NUL-terminated path, giving a new descriptor or -1.
    let fd = unsafe { libc::open(c.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
    }
    // SAFETY: a descriptor just made, this process's alone.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A pair of connected sockets that keep each message whole.
fn seqpacket_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: makes two connected sockets this process then owns.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both descriptors are new and this process's alone.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// How long the account's child may take to open everything it is asked,
/// so a path on a file system the account serves cannot hold the step.
const HELPER_WAIT: Duration = Duration::from_secs(10);

/// Become `a` for good, with no groups: this process opens as the account.
fn become_it(a: Account) -> io::Result<()> {
    // SAFETY: each call sets this process's own groups or IDs.
    unsafe {
        if libc::setgroups(0, std::ptr::null()) != 0 || libc::setresgid(a.gid, a.gid, a.gid) != 0 || libc::setresuid(a.uid, a.uid, a.uid) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let (mut r, mut e, mut s) = (0, 0, 0);
    // SAFETY: reads this process's user IDs.
    if unsafe { libc::getresuid(&mut r, &mut e, &mut s) } != 0 || [r, e, s] != [a.uid; 3] {
        return Err(io::Error::other("the user IDs did not all change"));
    }
    Ok(())
}

/// Open each of `paths` with its flags as `account`, or here when there is
/// none (guard-session not started as root is the account already). Gives
/// each descriptor, close-on-exec, or its error number; fails as a whole
/// only if the account's child could not be made or did not answer.
pub fn open_as(account: Option<Account>, paths: &[(&Path, libc::c_int)]) -> io::Result<Vec<Result<OwnedFd, i32>>> {
    let Some(a) = account else {
        return Ok(paths.iter().map(|(p, f)| open_here(p, *f)).collect());
    };
    let (mine, theirs) = seqpacket_pair()?;
    // SAFETY: guard-session is single-threaded, so the child may carry on
    // as it is.
    match unsafe { libc::fork() } {
        -1 => Err(io::Error::last_os_error()),
        0 => {
            drop(mine);
            // Nothing of root's but its own socket, as descriptor 3, from here
            // on: no path it opens can name another of root's descriptors.
            // Nothing here is dropped before `_exit`, so no descriptor is
            // closed twice.
            let raw = theirs.as_raw_fd();
            // SAFETY: duplicates the socket to 3, then closes every
            // descriptor past 3, in this child alone.
            let moved = unsafe { (raw == 3 || libc::dup2(raw, 3) == 3) && libc::close_range(4, libc::c_uint::MAX, 0) == 0 };
            std::mem::forget(theirs);
            // SAFETY: descriptor 3 is the socket, open for this child's life.
            let theirs = unsafe { BorrowedFd::borrow_raw(3) };
            let code = match become_it(a) {
                Ok(()) if moved => {
                    let mut failed = false;
                    for (p, flags) in paths {
                        let sent = match open_here(p, *flags) {
                            Ok(fd) => fdpass::send_with_fds(theirs, &[0], &[fd.as_fd()]),
                            Err(errno) => {
                                let mut m = vec![1u8];
                                m.extend_from_slice(&errno.to_le_bytes());
                                fdpass::send_with_fds(theirs, &m, &[])
                            }
                        };
                        failed |= sent.is_err();
                    }
                    i32::from(failed)
                }
                _ => 2,
            };
            // SAFETY: ends this child without the parent's exit handlers.
            unsafe { libc::_exit(code) }
        }
        pid => {
            drop(theirs);
            // SAFETY: sets a receive timeout on a socket this process holds.
            let tv = libc::timeval { tv_sec: HELPER_WAIT.as_secs() as libc::time_t, tv_usec: 0 };
            unsafe {
                libc::setsockopt(mine.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&tv as *const libc::timeval).cast(), size_of::<libc::timeval>() as libc::socklen_t);
            }
            let mut out = Vec::with_capacity(paths.len());
            let mut why = None;
            for _ in paths {
                let mut m = [0u8; 8];
                match fdpass::recv_with_fds(mine.as_fd(), &mut m, 1) {
                    Ok(r) if r.len == 1 && m[0] == 0 && r.fds.len() == 1 && !r.truncated => out.push(Ok(r.fds.into_iter().next().expect("one"))),
                    Ok(r) if r.len == 5 && m[0] == 1 && r.fds.is_empty() => out.push(Err(i32::from_le_bytes([m[1], m[2], m[3], m[4]]))),
                    Ok(r) if r.len == 0 => {
                        why = Some(io::Error::other("the job's account's helper could not become the account"));
                        break;
                    }
                    Ok(_) => {
                        why = Some(io::Error::other("the job's account's helper gave what is not an answer"));
                        break;
                    }
                    Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                        why = Some(io::Error::other(format!("the job's account's helper did not answer within {} s", HELPER_WAIT.as_secs())));
                        // SAFETY: ends this process's own child, not yet reaped.
                        unsafe { libc::kill(pid, libc::SIGKILL) };
                        break;
                    }
                    Err(e) => {
                        why = Some(e);
                        break;
                    }
                }
            }
            let mut st = 0;
            // SAFETY: reaps the child this function made.
            while unsafe { libc::waitpid(pid, &mut st, 0) } < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {}
            match why {
                Some(e) => Err(e),
                None if out.len() == paths.len() => Ok(out),
                None => Err(io::Error::other("the job's account's helper answered too little")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    /// With no account to become, each path is opened here, and its error
    /// number given back for one not there.
    #[test]
    fn with_no_account_each_path_is_opened_here() {
        let got = open_as(None, &[(Path::new("/"), libc::O_PATH | libc::O_DIRECTORY), (Path::new("/no/such/path"), libc::O_PATH)]).unwrap();
        assert!(got[0].is_ok());
        assert_eq!(got[1].as_ref().err(), Some(&libc::ENOENT));
    }

    /// As an account, through the child: run where the test may become
    /// another account only if it is root, so otherwise it becomes itself.
    #[test]
    fn the_childs_descriptors_come_back_in_order() {
        // SAFETY: reads this process's IDs.
        let me = Account { uid: unsafe { libc::geteuid() }, gid: unsafe { libc::getegid() } };
        if me.uid != 0 {
            // setgroups needs root; becoming oneself without it is the
            // case the VM's checks cover.
            return;
        }
        let nobody = Account { uid: 65534, gid: 65534 };
        let dir = std::env::temp_dir().join(format!("guard-as-account-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let private = dir.join("private");
        std::fs::create_dir(&private).unwrap();
        std::fs::write(private.join("f"), "x").unwrap();
        std::fs::set_permissions(&private, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let f = private.join("f");
        let got = open_as(Some(nobody), &[(Path::new("/"), libc::O_PATH), (&f, libc::O_PATH | libc::O_NOFOLLOW)]).unwrap();
        assert!(got[0].as_ref().is_ok_and(|fd| fd.as_raw_fd() > 2));
        assert_eq!(got[1].as_ref().err(), Some(&libc::EACCES), "below a folder the account cannot search");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
