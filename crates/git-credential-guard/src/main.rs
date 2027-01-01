//! `git-credential-guard get|store|erase`: git's credential helper for the
//! developer's `~/.git-credentials` and `~/.config/git/credentials`
//! (`src/lib.rs`). git runs it by the full path its `credential.helper`
//! names, the request on standard input.
//!
//! It is installed set-group-ID, so it starts with the helper's group as its
//! effective and saved group, which keeps the developer's other processes
//! out of it. It keeps that group while it runs, since `guardd-linux` binds
//! it only while it holds it, but makes its file system group the
//! developer's own first, so that the store it writes is left in the
//! developer's group, not the helper's. The stores' places come from the
//! account's own record, by the real user ID,
//! not from `HOME`, which its caller chooses. It reads nothing else of its
//! environment and runs no other program.

use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

fn main() {
    if let Err(e) = real_main() {
        let _ = writeln!(std::io::stderr(), "git-credential-guard: {e}");
        std::process::exit(1);
    }
}

fn real_main() -> Result<(), String> {
    // SAFETY: sets this process's own file creation mask, as
    // git-credential-store does, so what it makes is its owner's alone.
    unsafe { libc::umask(0o077) };
    files_in_own_group()?;
    not_dumpable()?;
    let mut args = std::env::args_os().skip(1);
    let op = match (args.next(), args.next()) {
        (Some(op), None) => op.into_string().map_err(|_| "usage: git-credential-guard get|store|erase".to_owned())?,
        _ => return Err("usage: git-credential-guard get|store|erase".to_owned()),
    };
    let stores = git_credential_guard::stores_in(&home()?);
    let input = git_credential_guard::take_request(&mut std::io::stdin().lock()).map_err(|e| format!("cannot read the request: {e}"))?;
    let out = git_credential_guard::run_in(&op, &input, &stores, Duration::from_secs(1))?;
    std::io::stdout().write_all(&out).and_then(|()| std::io::stdout().flush()).map_err(|e| format!("cannot answer: {e}"))
}

/// The file system group made the real group, so that a file this program
/// makes is the developer's group's, as one made by git's own helper would
/// be. Its effective and saved groups are left as the exec set them.
#[cfg(target_os = "linux")]
fn files_in_own_group() -> Result<(), String> {
    // SAFETY: reads this process's real group ID.
    let real = unsafe { libc::getgid() };
    // SAFETY: setfsgid changes only this process's file system group, to
    // its real one, which every process may; it gives the group before the
    // call, so a second call gives the group the first one set.
    let now = unsafe {
        libc::setfsgid(real);
        libc::setfsgid(real)
    };
    if u32::try_from(now).ok() != Some(real) {
        return Err(format!("cannot make the file system group {real}, the real one, so nothing is read or written"));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn files_in_own_group() -> Result<(), String> {
    Ok(())
}

/// Not dumpable, from here on, whatever `fs.suid_dumpable` was at the exec
/// and at the change of file system group above, each of which set the
/// dumpable flag from it; so no core dump is ever made of this process,
/// which holds the store, even if it started while apport's start had the
/// setting at 2. Checked, before anything is read: it stops if the flag is not
/// 0 after.
#[cfg(target_os = "linux")]
fn not_dumpable() -> Result<(), String> {
    // SAFETY: sets and reads this process's own dumpable flag.
    let now = unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0)
    };
    if now != 0 {
        return Err(format!("could not make this process not dumpable (it is {now}), so nothing is read or written"));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn not_dumpable() -> Result<(), String> {
    Ok(())
}

/// The real user's home folder, from its account's record.
fn home() -> Result<PathBuf, String> {
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: reads this process's real user ID.
    let uid = unsafe { libc::getuid() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    // SAFETY: an all-zero `passwd` is a valid value for getpwuid_r to fill.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every pointer is to memory that lives across the call, and
    // `buf`'s length is given with it.
    let rc = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut found) };
    if rc != 0 || found.is_null() || pw.pw_dir.is_null() {
        return Err(format!("no home folder is recorded for user {uid}"));
    }
    // SAFETY: getpwuid_r succeeded, so `pw_dir` points to a NUL-terminated
    // string in `buf`, which still lives.
    let dir = unsafe { std::ffi::CStr::from_ptr(pw.pw_dir) };
    let dir = PathBuf::from(std::ffi::OsStr::from_bytes(dir.to_bytes()));
    if !dir.is_absolute() {
        return Err(format!("user {uid}'s recorded home folder is not an absolute path"));
    }
    Ok(dir)
}
