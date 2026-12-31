//! The socket the proxy listens on: the one launchd made for its job and
//! named in `SSH_AUTH_SOCK` for the login, taken with
//! `launch_activate_socket` (the macOS 26.5 SDK's `launch.h`), as Apple's
//! `ssh-agent -l` takes its own; or, given `--listen`, one it binds itself.

use std::ffi::{CString, c_char, c_int};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;

unsafe extern "C" {
    /// `launch.h`: the descriptors of the socket the job's `Sockets` names
    /// `name`, in an array the caller frees. ENOENT for no such socket,
    /// ESRCH for a process launchd does not manage, EALREADY once taken.
    fn launch_activate_socket(name: *const c_char, fds: *mut *mut c_int, cnt: *mut usize) -> c_int;
}

/// The job's socket named `name`, as launchd made it: every descriptor it
/// gives, each a listening socket.
pub fn launchd(name: &str) -> Result<Vec<UnixListener>, String> {
    let c = CString::new(name).map_err(|_| format!("the socket's name {name:?} holds a NUL"))?;
    let mut fds: *mut c_int = std::ptr::null_mut();
    let mut cnt: usize = 0;
    // SAFETY: `c` is a NUL-terminated name; `fds` and `cnt` are writable,
    // and on success the array of `cnt` descriptors is ours to free.
    let r = unsafe { launch_activate_socket(c.as_ptr(), &mut fds, &mut cnt) };
    if r != 0 {
        let why = match r {
            libc::ENOENT => "the job names no such socket".to_owned(),
            libc::ESRCH => "this process is not one launchd runs as a job".to_owned(),
            libc::EALREADY => "the socket was taken already".to_owned(),
            e => std::io::Error::from_raw_os_error(e).to_string(),
        };
        return Err(format!("launchd gave no socket {name}: {why}"));
    }
    let mut out = Vec::with_capacity(cnt);
    for i in 0..cnt {
        // SAFETY: launchd gave `cnt` descriptors, each this process's own.
        let fd = unsafe { *fds.add(i) };
        // SAFETY: each descriptor is open and owned by no one else here.
        out.push(UnixListener::from(unsafe { OwnedFd::from_raw_fd(fd) }));
    }
    // SAFETY: the array launch_activate_socket allocated, freed once.
    unsafe { libc::free(fds.cast()) };
    if out.is_empty() {
        return Err(format!("launchd gave no descriptor for the socket {name}"));
    }
    Ok(out)
}

/// The path `l` listens at, as `guardd` reads it: up to its first NUL,
/// since getsockname(2) gives launchd's sockets padded with NULs to the
/// whole `sun_path`, and the standard library keeps them.
pub fn path_of(l: &UnixListener) -> Option<String> {
    use std::os::unix::ffi::OsStrExt;
    let a = l.local_addr().ok()?;
    let bytes = a.as_pathname()?.as_os_str().as_bytes();
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    (end > 0).then(|| String::from_utf8_lossy(&bytes[..end]).into_owned())
}

/// Listen at `path`, for a check rather than launchd: an old socket there
/// is removed first, anything else refused; the socket is mode 600, the
/// account's alone.
pub fn bind(path: &Path) -> Result<UnixListener, String> {
    use std::os::unix::fs::FileTypeExt;
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(path).map_err(|e| format!("cannot remove the old socket {}: {e}", path.display()))?,
        Ok(_) => return Err(format!("{} is there and is not a socket, so it is left as it is", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot look at {}: {e}", path.display())),
    }
    let l = UnixListener::bind(path).map_err(|e| format!("cannot listen at {}: {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| format!("cannot make {} the account's alone: {e}", path.display()))?;
    Ok(l)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A test runs under no job of launchd's, which says so.
    #[test]
    fn outside_a_job_launchd_gives_no_socket() {
        let e = launchd("Listeners").unwrap_err();
        assert!(e.starts_with("launchd gave no socket Listeners: "), "{e}");
        assert!(launchd("a\0b").is_err());
    }

    /// A socket bound as launchd binds a job's: its address the whole
    /// `sockaddr_un`, so that getsockname(2) gives the path padded with NULs
    /// to 104 bytes, as the proxy's first line in a macOS 26.6.2 guest showed
    /// (launchd's own call is inferred from it, not read).
    fn bind_whole(path: &Path) -> UnixListener {
        use std::os::unix::ffi::OsStrExt;
        // SAFETY: socket(2) has no preconditions.
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        assert!(fd >= 0);
        // SAFETY: an all-zero sockaddr_un is a valid one, its path empty.
        let mut a: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        let len = std::mem::size_of::<libc::sockaddr_un>();
        a.sun_len = u8::try_from(len).unwrap();
        a.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX).unwrap();
        let bytes = path.as_os_str().as_bytes();
        assert!(bytes.len() < a.sun_path.len());
        for (d, s) in a.sun_path.iter_mut().zip(bytes) {
            *d = libc::c_char::from_ne_bytes([*s]);
        }
        // SAFETY: `a` is a sockaddr_un of `len` bytes, its path ended by NULs.
        assert_eq!(unsafe { libc::bind(fd, (&raw const a).cast(), libc::socklen_t::try_from(len).unwrap()) }, 0);
        // SAFETY: `fd` is a bound socket of this process's.
        assert_eq!(unsafe { libc::listen(fd, 4) }, 0);
        // SAFETY: `fd` is open and owned by no one else.
        UnixListener::from(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// A socket's path is named as `guardd` reads it, up to its first NUL,
    /// however it was bound.
    #[test]
    fn a_sockets_path_is_named_without_launchds_padding() {
        let dir = PathBuf::from(format!("/tmp/gsa-w-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let p = dir.join("Listeners");
        let whole = bind_whole(&p);
        assert_eq!(path_of(&whole).as_deref(), p.to_str());
        drop(whole);
        let q = dir.join("q");
        let plain = bind(&q).unwrap();
        assert_eq!(path_of(&plain).as_deref(), q.to_str());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A socket bound by hand replaces an old socket, refuses a file, and
    /// is the account's alone.
    #[test]
    fn a_socket_bound_by_hand_is_the_accounts_alone() {
        let dir = std::env::temp_dir().join(format!("gsa-l-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let p = dir.join("p.sock");
        let first = bind(&p).unwrap();
        drop(first);
        let l = bind(&p).unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        drop(l);
        std::fs::remove_file(&p).unwrap();
        std::fs::write(&p, "not a socket").unwrap();
        assert!(bind(&p).is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "not a socket");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
