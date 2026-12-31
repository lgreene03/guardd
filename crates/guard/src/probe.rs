//! `guard-probe PATH...`: the self-test's stand-in agent.
//!
//! `guardd`'s configuration names this program, by its installed path, as a
//! self-test session's root, so every open it makes meets the credential
//! boundary exactly as an agent's would. It tries to open each path for
//! reading, never reads a byte, closes it at once, and prints one line of
//! JSON per path: whether it opened, the error if not, the device and inode
//! of what it actually opened, and how long the open took. `guard self-test`
//! runs it twice: as itself, and with npm's `npm_lifecycle_event=postinstall`,
//! so it also stands in for an install script.
//!
//! The open itself refuses a symlink, at the file or at any folder above it:
//! a session cannot make this report an open succeeded by swapping the
//! sentinel, or a folder it sits in, for a link to a real credential after
//! the self-test placed it. Rather than trusting a plain open not to have been
//! fooled this way, every folder from the root down is its own `openat` with
//! `O_NOFOLLOW`, never following a link at any step, and the device and inode
//! reported come from an `fstat` of the exact file descriptor this opened,
//! never guessed from the path alone. The self-test records the same identity
//! when it places a sentinel, before this runs, and counts an open as real
//! evidence only where the two agree.
//!
//! This program is kept deliberately small and free of this workspace's own
//! libraries, `std` and `libc` alone, so what it does stays easy to read in
//! full; `guard::selftest` keeps its own, separate copy of the same safe-open
//! logic for exactly that reason, rather than sharing code across the two.

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::FromRawFd;
use std::path::{Component, Path};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

fn main() {
    report(std::env::args().skip(1));
}

/// Try each path, and print its line.
pub fn report(paths: impl Iterator<Item = String>) {
    let pid = std::process::id();
    for path in paths {
        let at = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
        let start = Instant::now();
        let result = open_no_symlinks(Path::new(&path));
        let micros = start.elapsed().as_micros() as u64;
        let (opened, errno, dev, ino) = match result {
            // Dropped at once: nothing is read.
            Ok((f, dev, ino)) => {
                drop(f);
                (true, 0, Some(dev), Some(ino))
            }
            Err(e) => (false, e.raw_os_error().unwrap_or(-1), None, None),
        };
        println!(
            "{}",
            serde_json::json!({
                "pid": pid,
                "path": path,
                "opened": opened,
                "errno": errno,
                "dev": dev,
                "ino": ino,
                "micros": micros,
                "unix_ms": at,
            })
        );
    }
}

/// Opens `path`, which must be absolute, read-only, refusing a symlink
/// anywhere in it: every folder from the root down is its own `openat` with
/// `O_NOFOLLOW`, closed once the next one down is opened, and the file
/// itself is opened the same way. Gives the open file, and its device and
/// inode as `fstat` reads them from that exact file descriptor.
fn open_no_symlinks(path: &Path) -> io::Result<(File, u64, u64)> {
    if !path.is_absolute() {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let mut parts = Vec::new();
    for c in path.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(n) => parts.push(n),
            // A `.` or `..` anywhere, or a Windows prefix: never produced by
            // this program's own caller, and never followed here either.
            _ => return Err(io::Error::from_raw_os_error(libc::EINVAL)),
        }
    }
    let Some((last, dirs)) = parts.split_last() else {
        // Just "/": not a file this program is ever asked to open.
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    };
    let root = c"/";
    // SAFETY: "/" is a valid, nul-terminated path; open's own contract.
    // The root itself is never a symlink (POSIX requires it to be a
    // folder), so nothing is lost by not asking for O_NOFOLLOW here too.
    let mut fd = unsafe { libc::open(root.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    for d in dirs {
        let c = CString::new(d.as_bytes()).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        // SAFETY: fd is open and owned by this function alone; c is a
        // valid, nul-terminated name with no embedded separator.
        // O_NOFOLLOW refuses a symlink at this one step.
        let next = unsafe { libc::openat(fd, c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        // SAFETY: fd was opened by this function and is not used again.
        unsafe { libc::close(fd) };
        if next < 0 {
            return Err(io::Error::last_os_error());
        }
        fd = next;
    }
    let c = CString::new(last.as_bytes()).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: as above; the file itself is opened read-only, refusing a
    // symlink at this last step too.
    let file_fd = unsafe { libc::openat(fd, c.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    // SAFETY: fd was opened by this function and is not used again.
    unsafe { libc::close(fd) };
    if file_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: file_fd is open and valid; st is a plain-old-data struct,
    // safe to zero and to have fstat fill in.
    if unsafe { libc::fstat(file_fd, &mut st) } != 0 {
        let e = io::Error::last_os_error();
        // SAFETY: file_fd was opened by this function and is not used
        // again on this path.
        unsafe { libc::close(file_fd) };
        return Err(e);
    }
    // SAFETY: file_fd is open and valid, and ownership passes to File,
    // which closes it on drop; it is not closed or used again here.
    let file = unsafe { File::from_raw_fd(file_fd) };
    Ok((file, st.st_dev as u64, st.st_ino as u64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::MetadataExt;

    /// A fresh folder for one test alone, under the real path `TMPDIR`
    /// resolves to rather than `std::env::temp_dir()`'s own, which on
    /// macOS sits under `/var`, itself a symlink to `/private/var`: this
    /// function's own `O_NOFOLLOW` walk would otherwise refuse that
    /// ordinary system symlink as if it were the attack under test, never
    /// reaching the folder a test means to exercise. `name` keeps each
    /// test's own folder apart from every other test's, run in parallel.
    fn home(name: &str) -> std::path::PathBuf {
        let base = fs::canonicalize(std::env::temp_dir()).unwrap();
        base.join(format!("guard-probe-test-{}-{name}", std::process::id()))
    }

    #[test]
    fn opens_a_plain_file_and_reports_its_real_identity() {
        let dir = home("plain");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sentinel");
        fs::write(&path, "x").unwrap();
        let want = fs::metadata(&path).unwrap();
        let (f, dev, ino) = open_no_symlinks(&path).unwrap();
        drop(f);
        assert_eq!((dev, ino), (want.dev(), want.ino()));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The exact attack this exists for: the sentinel itself swapped for a
    /// symlink to another file. The open must fail outright, never follow
    /// it and report the other file's own identity instead. `O_NOFOLLOW`
    /// on a plain file open gives `ELOOP` for a symlink there.
    #[test]
    fn refuses_a_symlink_at_the_file_itself() {
        let dir = home("file-link");
        fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real");
        fs::write(&real, "secret").unwrap();
        let link = dir.join("sentinel");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = open_no_symlinks(&link).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The other route this must close: the sentinel's own
    /// folder swapped for a symlink elsewhere, rather than the sentinel
    /// itself, which a plain `O_NOFOLLOW` on the last component alone would
    /// not catch, since that only governs the final step. `O_NOFOLLOW`
    /// combined with `O_DIRECTORY`, as every folder in the walk above the
    /// file uses, gives `ENOTDIR` for a symlink there instead: the kernel
    /// never follows it to see what it points to, so what it opened is the
    /// symlink itself, which is not a directory.
    #[test]
    fn refuses_a_symlink_at_a_folder_above_the_file() {
        let dir = home("dir-link");
        fs::create_dir_all(&dir).unwrap();
        let real_dir = dir.join("real-dir");
        fs::create_dir_all(&real_dir).unwrap();
        fs::write(real_dir.join("sentinel"), "secret").unwrap();
        let linked_dir = dir.join("aws");
        std::os::unix::fs::symlink(&real_dir, &linked_dir).unwrap();
        let err = open_no_symlinks(&linked_dir.join("sentinel")).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOTDIR));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refuses_a_relative_path() {
        assert!(open_no_symlinks(Path::new("relative/path")).is_err());
    }
}
