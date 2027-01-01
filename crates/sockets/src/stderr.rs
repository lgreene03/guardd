//! A daemon's standard error, moved to the new file when its log is rotated.
//!
//! launchd opens a job's `StandardErrorPath` once, and `newsyslog` rotates by
//! rename, so a daemon that does nothing goes on writing to the old file,
//! which nothing measures again.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

/// `newsyslog` runs every half hour.
const EVERY: Duration = Duration::from_secs(60);

/// Follow the file standard error is on, from a thread of its own. A
/// terminal or a pipe is left alone. Call it once signals are blocked, as
/// the thread takes the caller's mask.
pub fn follow() {
    let Some(path) = file_of(io::stderr().as_fd()) else { return };
    // Without the thread the daemon runs on, and its log grows until it is
    // started again.
    let _ = thread::Builder::new().name("stderr-follow".into()).spawn(move || {
        loop {
            thread::sleep(EVERY);
            // Tried again a minute later: newsyslog may not have made the
            // new file yet.
            let _ = reopen(io::stderr().as_fd(), &path);
        }
    });
}

/// The path of the regular file `fd` is open on.
fn file_of(fd: BorrowedFd<'_>) -> Option<PathBuf> {
    let held = File::from(fd.try_clone_to_owned().ok()?);
    if !held.metadata().ok()?.is_file() {
        return None;
    }
    let mut path = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: F_GETPATH writes at most PATH_MAX bytes, its NUL among them.
    if unsafe { libc::fcntl(held.as_raw_fd(), libc::F_GETPATH, path.as_mut_ptr()) } == -1 {
        return None;
    }
    path.truncate(path.iter().position(|b| *b == 0)?);
    Some(std::ffi::OsString::from_vec(path).into())
}

/// Put `fd` on the file at `path` if it is on another; whether it moved.
fn reopen(fd: BorrowedFd<'_>, path: &Path) -> io::Result<bool> {
    let (there, held) = (fs::symlink_metadata(path)?, File::from(fd.try_clone_to_owned()?).metadata()?);
    if !there.is_file() || (there.dev(), there.ino()) == (held.dev(), held.ino()) {
        return Ok(false);
    }
    let new = OpenOptions::new().append(true).custom_flags(libc::O_NOFOLLOW).open(path)?;
    // SAFETY: both descriptors are open for the length of the call.
    if unsafe { libc::dup2(new.as_raw_fd(), fd.as_raw_fd()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn folder(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("guard-stderr-{name}-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        fs::canonicalize(d).unwrap()
    }

    #[test]
    fn a_rotated_log_is_left_for_the_new_file() {
        let d = folder("rotated");
        let (log, old) = (d.join("daemon.err"), d.join("daemon.err.0"));
        let mut held = OpenOptions::new().create(true).append(true).open(&log).unwrap();
        assert_eq!(file_of(held.as_fd()).as_deref(), Some(log.as_path()));
        writeln!(held, "one").unwrap();
        assert!(!reopen(held.as_fd(), &log).unwrap(), "not rotated");

        fs::rename(&log, &old).unwrap();
        assert!(reopen(held.as_fd(), &log).is_err(), "no new file yet");
        writeln!(held, "two").unwrap();
        File::create(&log).unwrap();
        assert!(reopen(held.as_fd(), &log).unwrap());
        writeln!(held, "three").unwrap();
        assert_eq!(fs::read_to_string(&old).unwrap(), "one\ntwo\n");
        assert_eq!(fs::read_to_string(&log).unwrap(), "three\n");
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_link_or_a_folder_at_the_path_is_not_followed() {
        let d = folder("link");
        let (log, target) = (d.join("daemon.err"), d.join("target"));
        let held = OpenOptions::new().create(true).append(true).open(d.join("daemon.err.0")).unwrap();
        File::create(&target).unwrap();
        std::os::unix::fs::symlink(&target, &log).unwrap();
        assert!(!reopen(held.as_fd(), &log).unwrap());
        assert!(!reopen(held.as_fd(), &d).unwrap());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_pipe_is_no_file() {
        let (_r, w) = io::pipe().unwrap();
        assert_eq!(file_of(w.as_fd()), None);
    }
}
