//! Each file a step declares in `GITHUB_ARTIFACTS`, judged against the
//! folders closed to sessions: what the runner
//! does with a declared file beyond recording its digest is unverified, so
//! in enforce mode guard-session does not forward a declaration of a file
//! in a closed folder, and in observe mode it tells one.
//!
//! A declaration is a file's path, absolute or relative to
//! `GITHUB_WORKSPACE`, with or without `file://`, or an OCI reference,
//! `REFERENCE@ALGORITHM:HEX`, with or without `oci://` (as
//! `scripts/ci-harness/lib/command-files.js` reads them). A reference
//! names no file here and passes. A file is judged
//! twice, and refused if either finds it in a closed folder:
//!
//! - by its path alone, `.` and `..` worked out by name, against each
//!   closed folder's path and its real path; so a file that is not there
//!   yet is judged too;
//! - by the file the path leads to, opened as the job's account, which the
//!   forwarder is, with no read: from its declaration's folder, the
//!   workspace for a file in it and otherwise the folder its path names, a
//!   symbolic link is followed only while it stays in that folder, and the
//!   way to the folder follows none, so a link out of it is never followed
//!   (`openat2(2)`, `RESOLVE_BENEATH` and `RESOLVE_NO_SYMLINKS`). Where
//!   the file is, its real path is judged as the first was.
//!
//! What cannot be judged so, a link or `..` leading out of the folder, a
//! link on the way to it, a `%` in a `file://` path, which the runner may
//! decode, or a relative path with no workspace named, is treated as a
//! refusal, with why. A file the account cannot reach, or that is not
//! there, is judged by its path alone: the runner, as the same account,
//! could not read it either. Lines are named by number, never by path.
//!
//! Not covered: a later step may replace a declared file with something
//! else, and a hard link to a closed file made outside every session is a
//! file of its own name (as for `--closed`).

use std::ffi::OsStr;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;

/// How a declaration was judged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Judged {
    /// A reference, or a file in no closed folder.
    Pass,
    /// A file in a closed folder.
    Closed,
    /// What could not be judged, and why, in words that name no path.
    Unjudged(&'static str),
}

/// The folders closed to sessions, the step's workspace, and the mode.
#[derive(Clone, Debug, Default)]
pub struct Judge {
    /// Each closed folder, by its path and, once [`Judge::with_real_paths`]
    /// has run, its real path too.
    closed: Vec<Vec<u8>>,
    workspace: Option<Vec<u8>>,
    /// In enforce mode a declaration that is not [`Judged::Pass`] is not
    /// forwarded; in observe mode it is, and told.
    pub enforce: bool,
    /// A descriptor of the `/proc` guard-session started with, to read an
    /// opened file's real path by: by the time the forwarder runs, the
    /// `/proc` at that path may be the session's own, whose PID namespace
    /// the forwarder is not in.
    proc: Option<i32>,
}

impl Judge {
    pub fn new(closed: &[PathBuf], workspace: Option<&OsStr>, enforce: bool) -> Judge {
        let closed = closed.iter().map(|p| normalise(p.as_os_str().as_bytes())).collect();
        let workspace = workspace.map(OsStr::as_bytes).filter(|w| w.starts_with(b"/")).map(normalise);
        Judge { closed, workspace, enforce, proc: None }
    }

    /// Read real paths through `proc`, a descriptor of a `/proc` this
    /// process's PID namespace sees, which its caller keeps open.
    pub fn with_proc(mut self, proc: Option<i32>) -> Judge {
        self.proc = proc;
        self
    }

    /// Nothing is closed, so every declaration passes.
    pub fn is_idle(&self) -> bool {
        self.closed.is_empty()
    }

    /// Each closed folder's real path besides its path, found as the job's
    /// account, which runs the forwarder; one not there keeps its path.
    pub fn with_real_paths(mut self) -> Judge {
        let real: Vec<Vec<u8>> = self
            .closed
            .iter()
            .filter_map(|c| std::fs::canonicalize(OsStr::from_bytes(c)).ok())
            .map(|p| p.into_os_string().into_vec())
            .filter(|r| !self.closed.contains(r))
            .collect();
        self.closed.extend(real);
        self
    }

    fn in_closed(&self, path: &[u8]) -> bool {
        self.closed.iter().any(|c| below(path, c))
    }

    /// Judge one declaration, a line of `GITHUB_ARTIFACTS` as written.
    pub fn judge(&self, line: &[u8]) -> Judged {
        if self.is_idle() {
            return Judged::Pass;
        }
        let path = match declared_file(line) {
            Ok(Some(p)) => p,
            Ok(None) => return Judged::Pass,
            Err(why) => return Judged::Unjudged(why),
        };
        let full = if path.starts_with(b"/") {
            path.to_vec()
        } else if let Some(w) = &self.workspace {
            [w.as_slice(), b"/", path].concat()
        } else {
            return Judged::Unjudged("it names a file relative to GITHUB_WORKSPACE, which names no absolute folder");
        };
        if self.in_closed(&normalise(&full)) {
            return Judged::Closed;
        }
        // The declaration's folder: the workspace for a file written in it,
        // and otherwise the folder its path names.
        let (folder, rest): (Vec<u8>, Vec<u8>) = match &self.workspace {
            Some(w) if !path.starts_with(b"/") => (w.clone(), path.to_vec()),
            Some(w) if full.len() > w.len() + 1 && full.starts_with(w) && full[w.len()] == b'/' => (w.clone(), full[w.len() + 1..].to_vec()),
            _ => match full.iter().rposition(|b| *b == b'/') {
                Some(0) => (b"/".to_vec(), full[1..].to_vec()),
                Some(i) => (full[..i].to_vec(), full[i + 1..].to_vec()),
                None => return Judged::Unjudged("it is not a path"),
            },
        };
        match real_path_beneath(&folder, &rest, self.proc) {
            Ok(Some(real)) if self.in_closed(&real) => Judged::Closed,
            Ok(_) => Judged::Pass,
            Err(why) => Judged::Unjudged(why),
        }
    }
}

/// The file a declaration names, as written, or `None` for a reference.
pub fn declared_file(line: &[u8]) -> Result<Option<&[u8]>, &'static str> {
    if line.starts_with(b"oci://") {
        return Ok(None);
    }
    if let Some(p) = line.strip_prefix(b"file://") {
        if p.contains(&b'%') {
            return Err("its file:// path holds a %-escape, which the runner may decode and guard-session does not");
        }
        return Ok(Some(p));
    }
    if is_reference(line) {
        return Ok(None);
    }
    Ok(Some(line))
}

/// `REFERENCE@ALGORITHM:HEX`, as the harness reads one.
fn is_reference(line: &[u8]) -> bool {
    let Some(at) = line.iter().position(|b| *b == b'@') else { return false };
    let (reference, digest) = (&line[..at], &line[at + 1..]);
    let Some(colon) = digest.iter().position(|b| *b == b':') else { return false };
    let (algorithm, hex) = (&digest[..colon], &digest[colon + 1..]);
    !reference.is_empty()
        && !reference.iter().any(|b| *b == b'@' || b.is_ascii_whitespace())
        && algorithm.first().is_some_and(u8::is_ascii_alphanumeric)
        && algorithm.iter().all(|b| b.is_ascii_alphanumeric() || b"+._-".contains(b))
        && !hex.is_empty()
        && hex.iter().all(u8::is_ascii_hexdigit)
}

/// An absolute path with `.`, `..` and empty parts worked out by name; a
/// relative one is made absolute from `/`.
pub fn normalise(path: &[u8]) -> Vec<u8> {
    let mut parts: Vec<&[u8]> = Vec::new();
    for part in path.split(|b| *b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    let mut out = Vec::new();
    for p in parts {
        out.push(b'/');
        out.extend_from_slice(p);
    }
    if out.is_empty() {
        out.push(b'/');
    }
    out
}

/// Whether `path` is `folder` or below it, part by part.
pub fn below(path: &[u8], folder: &[u8]) -> bool {
    if folder == b"/" {
        return true;
    }
    path == folder || (path.len() > folder.len() && path.starts_with(folder) && path[folder.len()] == b'/')
}

/// The real path of `rest` opened beneath `folder`, `folder` reached with
/// no symbolic link and `rest` following one only while it stays beneath
/// `folder`; `None` if it is not there or the account cannot reach it.
#[cfg(target_os = "linux")]
fn real_path_beneath(folder: &[u8], rest: &[u8], proc: Option<i32>) -> Result<Option<Vec<u8>>, &'static str> {
    use std::ffi::CString;
    use std::os::fd::{FromRawFd, OwnedFd};

    fn openat2(dir: i32, path: &[u8], flags: u64, resolve: u64) -> Result<OwnedFd, i32> {
        let c = CString::new(path).map_err(|_| libc::EINVAL)?;
        // SAFETY: a zeroed open_how is valid; the fields set are its own.
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = flags;
        how.resolve = resolve;
        // SAFETY: openat2 reads the path and the struct, of the size given.
        let fd = unsafe { libc::syscall(libc::SYS_openat2, dir, c.as_ptr(), &how as *const libc::open_how, size_of::<libc::open_how>()) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
        }
        // SAFETY: openat2 gave this new descriptor, owned from here.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
    }
    let flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
    let dir = match openat2(libc::AT_FDCWD, folder, flags | libc::O_DIRECTORY as u64, libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS) {
        Ok(d) => d,
        Err(libc::ENOENT | libc::EACCES | libc::ENOTDIR) => return Ok(None),
        Err(libc::ELOOP) => return Err("a symbolic link is on the way to its folder, which guard-session does not follow"),
        Err(_) => return Err("its folder could not be opened as the job's account"),
    };
    let rest = if rest.is_empty() { b".".as_slice() } else { rest };
    let file = match openat2(std::os::fd::AsRawFd::as_raw_fd(&dir), rest, flags, libc::RESOLVE_BENEATH | libc::RESOLVE_NO_MAGICLINKS) {
        Ok(f) => f,
        Err(libc::ENOENT | libc::EACCES | libc::ENOTDIR) => return Ok(None),
        Err(libc::EXDEV) => return Err("a symbolic link or .. along its path leads out of its folder, which guard-session does not follow"),
        Err(libc::ELOOP) => return Err("its path holds too many symbolic links to follow"),
        Err(_) => return Err("it could not be opened as the job's account"),
    };
    let link = format!("self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&file));
    let real = match proc {
        Some(p) => readlinkat(p, &link),
        None => std::fs::read_link(format!("/proc/{link}")).map(|r| r.into_os_string().into_vec()),
    }
    .map_err(|_| "its real path could not be read")?;
    if !real.starts_with(b"/") || real.ends_with(b" (deleted)") {
        return Err("its real path could not be read");
    }
    Ok(Some(real))
}

/// The target of the link `path` names below the folder `dir`.
#[cfg(target_os = "linux")]
fn readlinkat(dir: i32, path: &str) -> std::io::Result<Vec<u8>> {
    let c = std::ffi::CString::new(path).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let mut buf = vec![0u8; libc::PATH_MAX as usize + 1];
    // SAFETY: readlinkat writes at most buf.len() bytes into buf.
    let n = unsafe { libc::readlinkat(dir, c.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    buf.truncate(n as usize);
    Ok(buf)
}

/// Elsewhere guard-session runs no session, so nothing reaches here; a
/// file is judged by its path alone.
#[cfg(not(target_os = "linux"))]
fn real_path_beneath(_folder: &[u8], _rest: &[u8], _proc: Option<i32>) -> Result<Option<Vec<u8>>, &'static str> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn judge(closed: &[&str], workspace: Option<&str>) -> Judge {
        let closed: Vec<PathBuf> = closed.iter().map(PathBuf::from).collect();
        Judge::new(&closed, workspace.map(OsStr::new), true)
    }

    #[test]
    fn a_declaration_names_a_file_or_a_reference() {
        assert_eq!(declared_file(b"dist/app.tar"), Ok(Some(&b"dist/app.tar"[..])));
        assert_eq!(declared_file(b"/abs/app.tar"), Ok(Some(&b"/abs/app.tar"[..])));
        assert_eq!(declared_file(b"file:///abs/app.tar"), Ok(Some(&b"/abs/app.tar"[..])));
        assert_eq!(declared_file(b"file://dist/app.tar"), Ok(Some(&b"dist/app.tar"[..])));
        assert!(declared_file(b"file:///w/_te%6Dp/x").is_err(), "a %-escape the runner may decode");
        let digest = format!("ghcr.io/o/app@sha256:{}", "a".repeat(64));
        assert_eq!(declared_file(digest.as_bytes()), Ok(None));
        assert_eq!(declared_file(format!("oci://{digest}").as_bytes()), Ok(None));
        assert_eq!(declared_file(b"oci://anything"), Ok(None));
        assert_eq!(declared_file(b"dist/a@b"), Ok(Some(&b"dist/a@b"[..])), "no digest: a file");
    }

    #[test]
    fn paths_are_worked_out_by_name_and_judged_part_by_part() {
        assert_eq!(normalise(b"/w/ws/../_temp/./x"), b"/w/_temp/x");
        assert_eq!(normalise(b"/../../x"), b"/x");
        assert_eq!(normalise(b"//"), b"/");
        assert!(below(b"/w/_temp/x", b"/w/_temp") && below(b"/w/_temp", b"/w/_temp"));
        assert!(!below(b"/w/_temp-2/x", b"/w/_temp") && !below(b"/w/_te", b"/w/_temp"));
    }

    /// A file in a closed folder, absolute,
    /// relative to the workspace or with file://, is closed by its path
    /// alone; a reference, and a file elsewhere, pass.
    #[test]
    fn a_file_in_a_closed_folder_is_closed_by_its_path() {
        let j = judge(&["/w/_temp"], Some("/w/repo/repo"));
        for line in ["/w/_temp/token", "../../_temp/token", "file:///w/_temp/token", "/w/repo/repo/../../_temp/x", "/w/_temp"] {
            assert_eq!(j.judge(line.as_bytes()), Judged::Closed, "{line}");
        }
        for line in ["/w/_temp-2/x", "/w/repo/repo/dist/app.tar", "ghcr.io/o/app@sha256:abcd"] {
            assert_eq!(j.judge(line.as_bytes()), Judged::Pass, "{line}");
        }
        assert!(matches!(judge(&["/w/_temp"], None).judge(b"dist/app.tar"), Judged::Unjudged(_)), "relative with no workspace");
        assert_eq!(judge(&[], None).judge(b"dist/app.tar"), Judged::Pass, "nothing closed, nothing to judge");
    }

    /// On Linux, the file a path leads to: a link out of the workspace is
    /// not followed, a link within it is, and a link to a closed file found
    /// by a path in no closed folder is refused either way.
    #[cfg(target_os = "linux")]
    #[test]
    fn links_are_followed_only_within_the_declarations_folder() {
        let base = std::env::temp_dir().join(format!("guard-artifacts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("closed")).unwrap();
        std::fs::create_dir_all(base.join("ws/dist")).unwrap();
        std::fs::write(base.join("closed/token"), b"decoy").unwrap();
        std::fs::write(base.join("ws/dist/app.tar"), b"built").unwrap();
        std::os::unix::fs::symlink(base.join("closed/token"), base.join("ws/dist/out")).unwrap();
        std::os::unix::fs::symlink("app.tar", base.join("ws/dist/in")).unwrap();
        std::os::unix::fs::symlink(base.join("ws"), base.join("ws-link")).unwrap();
        let closed = [base.join("closed")];
        let ws = base.join("ws");
        let j = Judge::new(&closed, Some(ws.as_os_str()), true).with_real_paths();
        assert_eq!(j.judge(b"dist/in"), Judged::Pass);
        assert!(matches!(j.judge(b"dist/out"), Judged::Unjudged(w) if w.contains("does not follow")));
        let abs_out = base.join("ws/dist/out");
        assert!(matches!(j.judge(abs_out.as_os_str().as_bytes()), Judged::Unjudged(_)), "absolute, in the workspace");
        let via_link = base.join("ws-link/dist/app.tar");
        assert!(matches!(j.judge(via_link.as_os_str().as_bytes()), Judged::Unjudged(w) if w.contains("on the way")));
        assert_eq!(j.judge(b"dist/not-there"), Judged::Pass);
        let _ = std::fs::remove_dir_all(&base);
    }
}
