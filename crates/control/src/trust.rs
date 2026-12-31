//! Reading a file only root can have written.
//!
//! `guardd` takes its configuration, its guards file and its block history
//! on trust, and an agent runs as the developer, so whoever can write them
//! must be root alone. Each is read only while it, and every folder above
//! it, is owned by root and writable by no one else; it must be a regular
//! file, not a link; and the file opened must be the one whose folders were
//! checked.

use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Who owns a path, and its permission bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner {
    pub uid: u32,
    pub mode: u32,
}

fn owner(m: &fs::Metadata) -> Owner {
    Owner {
        uid: m.uid(),
        mode: m.mode(),
    }
}

/// Whether a file and the folders above it, nearest first, can be written
/// only by root: each owned by uid 0, with neither the group nor the other
/// write bit (0o022) set. A folder anyone else can write lets them replace
/// the file, and a root-owned folder an admin group can write lets the
/// developer's own processes do so, agents included.
pub fn trusted(file: Owner, folders: &[Owner]) -> Result<(), String> {
    let ok = |o: &Owner| o.uid == 0 && o.mode & 0o022 == 0;
    if !ok(&file) {
        return Err(format!(
            "the file is owned by uid {} with mode {:o}; it must be root's and writable by no one else",
            file.uid,
            file.mode & 0o7777
        ));
    }
    if folders.is_empty() {
        return Err("no folders above the file were checked".to_owned());
    }
    if let Some((i, bad)) = folders.iter().enumerate().find(|(_, o)| !ok(o)) {
        return Err(format!(
            "folder {i} above it is owned by uid {} with mode {:o}; every one must be root's and writable by no one else",
            bad.uid,
            bad.mode & 0o7777
        ));
    }
    Ok(())
}

/// The file's real path, and the owners of the folders above it, nearest
/// first, ending at `/`.
pub fn real_folders(path: &Path) -> Result<(PathBuf, Vec<Owner>), String> {
    let name = path.file_name().ok_or("the path names no file")?;
    let parent = path.parent().ok_or("the path has no folder")?;
    let real = fs::canonicalize(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    let owners = real
        .ancestors()
        .map(|d| fs::metadata(d).map(|m| owner(&m)).map_err(|e| format!("{}: {e}", d.display())))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((real.join(name), owners))
}

/// Open the file at `path` if, and only if, only root can have written it.
pub fn open_trusted(path: &Path) -> Result<fs::File, String> {
    let (file, folders) = open_regular(path)?;
    trusted(owner(&file.metadata().map_err(|e| e.to_string())?), &folders)?;
    Ok(file)
}

/// The regular file at `path`, never a link or anything else, opened, with
/// the owners of the folders above it, for [`trusted`] to judge.
pub fn open_regular(path: &Path) -> Result<(fs::File, Vec<Owner>), String> {
    let (real_path, folders) = real_folders(path)?;
    // Checked before opening too, so a link or a FIFO is never opened.
    let named = fs::symlink_metadata(&real_path).map_err(|e| format!("{}: {e}", real_path.display()))?;
    if named.file_type().is_symlink() {
        return Err("it is a symbolic link".to_owned());
    }
    if !named.is_file() {
        return Err("it is not a regular file".to_owned());
    }
    let file = open_as_is(&real_path).map_err(|e| format!("{}: {e}", real_path.display()))?;
    let opened = file.metadata().map_err(|e| e.to_string())?;
    // The file opened must be the one whose folders were checked.
    if !opened.is_file() || (opened.dev(), opened.ino()) != (named.dev(), named.ino()) {
        return Err("it changed while being read".to_owned());
    }
    Ok((file, folders))
}

/// Whether the program at `path` is root's own, by the check a guards file
/// is read by: a regular file only root can have written, in folders only
/// root can have written; a folder that is a link is followed, a program that
/// is one is refused. A path any account made is not.
pub fn root_owned_program(path: &Path) -> bool {
    open_trusted(path).is_ok()
}

/// `path` opened for reading as it is now, whatever it was when looked at:
/// a link not followed and a FIFO or device not waited on, so that only
/// root, able to swap one in, could make a reload hang, and what was opened
/// is judged once open.
fn open_as_is(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)
}

/// Read the file at `path` if, and only if, only root can have written it,
/// and it is at most `max_bytes` long.
pub fn read_trusted(path: &Path, max_bytes: u64) -> Result<String, String> {
    let file = open_trusted(path)?;
    let len = file.metadata().map_err(|e| e.to_string())?.len();
    if len > max_bytes {
        return Err(format!("{len} bytes, more than {max_bytes}"));
    }
    read_at_most(file, max_bytes)
}

/// The last `max_bytes` of the file at `path`, or all of it if it is no
/// longer, if, and only if, only root can have written it: for a record
/// that is read from its end and whose lines are read each alone, bytes as
/// they are, so a file longer than its bound or with a line that is not text
/// is not refused whole.
pub fn read_trusted_tail(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    read_tail(open_trusted(path)?, max_bytes)
}

/// The last `max_bytes` of the open file, however it grows while it is read.
fn read_tail(mut file: fs::File, max_bytes: u64) -> Result<Vec<u8>, String> {
    use std::io::{Seek, SeekFrom};
    let len = file.metadata().map_err(|e| e.to_string())?.len();
    if len > max_bytes {
        file.seek(SeekFrom::Start(len - max_bytes)).map_err(|e| e.to_string())?;
    }
    let mut out = Vec::new();
    file.take(max_bytes).read_to_end(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

/// Whether every folder above `path` is root's and writable by no one else,
/// for a file written there to be written where no one else can put a link.
pub fn folders_trusted(path: &Path) -> Result<(), String> {
    let (_, folders) = real_folders(path)?;
    trusted(Owner { uid: 0, mode: 0 }, &folders)
}

/// All of `r` as text, refused past `max_bytes`, so a file that grows after
/// its length was read is refused too.
fn read_at_most(r: impl Read, max_bytes: u64) -> Result<String, String> {
    let mut text = String::new();
    r.take(max_bytes + 1).read_to_string(&mut text).map_err(|e| e.to_string())?;
    if text.len() as u64 > max_bytes {
        return Err(format!("more than {max_bytes} bytes"));
    }
    Ok(text)
}

// In `sockets`, below this crate, so that a daemon's socket lock is judged
// by the same fail-closed read.
pub use sockets::has_acl;

/// Whether the open `f` has an access control list ([`has_acl`]), a list
/// that cannot be read refused with `refused`: the one way the broker's
/// reads of a list are made, so that none takes one it cannot read for
/// none.
#[cfg(target_os = "macos")]
pub fn acl_or_refuse(f: &impl std::os::unix::io::AsRawFd, refused: impl FnOnce(String) -> String) -> Result<bool, String> {
    sockets::acl_of(f.as_raw_fd()).map_err(refused)
}

/// Off macOS no list is read.
#[cfg(not(target_os = "macos"))]
pub fn acl_or_refuse(_f: &impl std::os::unix::io::AsRawFd, _refused: impl FnOnce(String) -> String) -> Result<bool, String> {
    Ok(false)
}

/// Everything about the file and its folders that would change what
/// `read_trusted` returns, for noticing that it changed. None if the file or
/// a folder above it cannot be read.
pub fn fingerprint(path: &Path) -> Option<Vec<u64>> {
    let (real_path, folders) = real_folders(path).ok()?;
    let m = fs::symlink_metadata(&real_path).ok()?;
    let mut fp = vec![
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime() as u64,
        m.mtime_nsec() as u64,
        u64::from(m.uid()),
        u64::from(m.mode()),
    ];
    for o in folders {
        fp.push(u64::from(o.uid));
        fp.push(u64::from(o.mode));
    }
    Some(fp)
}

/// `bytes` put whole at `path`, for its owner alone or as `mode` says: in a
/// new file at `new`, in the same folder, on disk before it is renamed over
/// `path`, so that neither a reader nor a loss of power finds part of it; and
/// the folder's own record asked to disk before this returns, so that a loss
/// of power after finds the new one. On a fault `path` is as it was, but for
/// one of that last step alone, which is not told: the new file is in place
/// and in force, and only a loss of power soon after could bring back the old.
pub fn replace(path: &Path, new: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    replace_then(path, new, bytes, mode, |dir| fs::File::open(dir).and_then(|d| d.sync_all()))
}

fn replace_then(path: &Path, new: &Path, bytes: &[u8], mode: u32, sync: impl FnOnce(&Path) -> std::io::Result<()>) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let _ = fs::remove_file(new);
    let made = (|| {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(mode).custom_flags(libc::O_NOFOLLOW).open(new)?;
        // The mode asked for is cut by the umask, never widened; set it whole.
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(new, path)
    })();
    if made.is_err() {
        let _ = fs::remove_file(new);
        return made;
    }
    if let Some(dir) = path.parent() {
        let _ = sync(dir);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT_DIR: Owner = Owner { uid: 0, mode: 0o40755 };
    const ROOT_FILE: Owner = Owner { uid: 0, mode: 0o100644 };

    #[test]
    fn only_a_root_owned_file_in_root_owned_folders_no_one_else_can_write_is_trusted() {
        assert!(trusted(ROOT_FILE, &[ROOT_DIR, ROOT_DIR]).is_ok());
        // The developer owns the file.
        assert!(trusted(Owner { uid: 501, ..ROOT_FILE }, &[ROOT_DIR]).is_err());
        // Root's file, but group-writable or world-writable.
        assert!(trusted(Owner { mode: 0o100664, ..ROOT_FILE }, &[ROOT_DIR]).is_err());
        assert!(trusted(Owner { mode: 0o100646, ..ROOT_FILE }, &[ROOT_DIR]).is_err());
        // A folder above it the developer owns, such as a home folder.
        assert!(trusted(ROOT_FILE, &[ROOT_DIR, Owner { uid: 501, mode: 0o40755 }]).is_err());
        // Root's folder, but writable by the admin group, as /Applications is.
        assert!(trusted(ROOT_FILE, &[Owner { uid: 0, mode: 0o40775 }]).is_err());
        // World-writable with the sticky bit, as /tmp is.
        assert!(trusted(ROOT_FILE, &[Owner { uid: 0, mode: 0o41777 }]).is_err());
        // No folders checked at all.
        assert!(trusted(ROOT_FILE, &[]).is_err());
    }

    #[test]
    fn a_link_or_a_folder_is_never_opened() {
        let dir = std::env::temp_dir().join(format!("trust-link-test-{}", std::process::id()));
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("f.json"), "{}").unwrap();
        std::os::unix::fs::symlink(dir.join("f.json"), dir.join("link.json")).unwrap();
        let link = open_trusted(&dir.join("link.json")).map(|_| ());
        let folder = open_trusted(&dir.join("sub")).map(|_| ());
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(link, Err("it is a symbolic link".to_owned()));
        assert_eq!(folder, Err("it is not a regular file".to_owned()));
    }

    /// Whatever the path was when it was looked at, what is opened is a
    /// link not followed and a FIFO not waited on, for its type to be
    /// judged once open.
    #[test]
    fn a_link_or_a_fifo_is_opened_as_it_is() {
        let dir = std::env::temp_dir().join(format!("trust-as-is-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("fifo");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a NUL-terminated path in a folder of this test's own.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        fs::write(dir.join("f.json"), "{}").unwrap();
        std::os::unix::fs::symlink(dir.join("f.json"), dir.join("link.json")).unwrap();
        let link = open_as_is(&dir.join("link.json")).map(|_| ());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(open_as_is(&fifo).and_then(|f| f.metadata()).map(|m| m.is_file()));
        });
        let opened = rx.recv_timeout(std::time::Duration::from_secs(2));
        let _ = fs::remove_dir_all(&dir);
        assert!(link.is_err(), "a link is not followed");
        assert!(matches!(opened, Ok(Ok(false))), "a FIFO is opened without waiting, and is no file: {opened:?}");
    }

    /// Found reading the reader for its fuzzing: a file grown after its
    /// length was read gave one byte past the bound.
    #[test]
    fn what_is_read_is_never_past_its_bound() {
        assert_eq!(read_at_most(&b"abcd"[..], 4), Ok("abcd".to_owned()));
        assert!(read_at_most(&b"abcde"[..], 4).is_err());
        assert!(read_at_most(&[0xff][..], 4).is_err(), "not UTF-8");
    }

    /// A list that cannot be read, here of a descriptor that
    /// is not open, is refused through `refused`, never taken for none.
    #[cfg(target_os = "macos")]
    #[test]
    fn acl_or_refuse_refuses_a_list_it_cannot_read() {
        struct NotOpen;
        impl std::os::unix::io::AsRawFd for NotOpen {
            fn as_raw_fd(&self) -> std::os::unix::io::RawFd {
                0x3fff_ffff
            }
        }
        let e = acl_or_refuse(&NotOpen, |e| format!("refused: {e}")).unwrap_err();
        assert!(e.starts_with("refused: its access control list cannot be read: Bad file descriptor"), "{e}");
        let plain = std::env::temp_dir().join(format!("trust-acl-refuse-{}", std::process::id()));
        fs::write(&plain, "x").unwrap();
        let got = acl_or_refuse(&fs::File::open(&plain).unwrap(), |e| e);
        let _ = fs::remove_file(&plain);
        assert_eq!(got, Ok(false));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn has_acl_tells_a_plain_file_or_folder_from_one_given_an_access_control_list() {
        let dir = std::env::temp_dir().join(format!("trust-acl-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("f");
        fs::write(&path, "x").unwrap();
        assert_eq!(has_acl(&fs::File::open(&path).unwrap()), Ok(false), "a plain new file has none");
        assert_eq!(has_acl(&fs::File::open(&dir).unwrap()), Ok(false), "nor a plain new folder");
        let made = std::process::Command::new("/bin/chmod").args(["+a", "everyone allow read"]).arg(&path).status();
        let listed = made.is_ok_and(|s| s.success()).then(|| has_acl(&fs::File::open(&path).unwrap()));
        let _ = fs::remove_dir_all(&dir);
        match listed {
            Some(got) => assert_eq!(got, Ok(true)),
            None => eprintln!("skipped: this host's chmod could not grant an access control list"),
        }
    }

    /// A record is read from its end and its bytes as they are: a file
    /// longer than the bound gives its last bytes, one that is not text is
    /// not refused, one not longer is read whole, and a file that is a link,
    /// a folder or one the developer owns is never read.
    #[test]
    fn a_record_is_read_from_its_end_by_the_same_check_as_the_guards_file() {
        let dir = std::env::temp_dir().join(format!("trust-tail-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        let text: Vec<u8> = (0..1000u32).map(|i| b"abcdefghij"[(i % 10) as usize]).collect();
        fs::write(dir.join("long"), &text).unwrap();
        let mut noise = vec![0xff, 0x00, b'\n'];
        noise.extend_from_slice(b"line\n");
        fs::write(dir.join("noise"), &noise).unwrap();
        std::os::unix::fs::symlink(dir.join("long"), dir.join("link")).unwrap();
        let tail = |name: &str, max: u64| read_tail(fs::File::open(dir.join(name)).unwrap(), max).unwrap();
        assert_eq!(tail("long", 10), text[990..], "the last bytes of a longer file");
        assert_eq!(tail("long", 1000), text, "a file as long as the bound whole");
        assert_eq!(tail("long", 5000), text, "a shorter file whole");
        assert_eq!(tail("long", 0), Vec::<u8>::new());
        assert_eq!(tail("noise", 100), noise, "bytes that are not text as they are");
        let written_by_root = fs::metadata(dir.join("long")).unwrap().uid() == 0;
        let others = [read_trusted_tail(&dir.join("link"), 10), read_trusted_tail(&dir.join("sub"), 10), read_trusted_tail(&dir.join("missing"), 10)];
        let ours = read_trusted_tail(&dir.join("long"), 10);
        let _ = fs::remove_dir_all(&dir);
        assert!(others.iter().all(Result::is_err), "{others:?}");
        if !written_by_root {
            assert!(ours.is_err(), "a file this user owns must not be read: {ours:?}");
        }
    }

    /// A folder chain that is not root's alone is no place to write a file.
    #[test]
    fn a_file_is_written_only_in_folders_that_are_roots_alone() {
        let dir = std::env::temp_dir().join(format!("trust-folders-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let result = folders_trusted(&dir.join("f"));
        let owned_by_root = fs::metadata(&dir).unwrap().uid() == 0;
        let _ = fs::remove_dir_all(&dir);
        if !owned_by_root {
            assert!(result.is_err(), "a folder this user owns: {result:?}");
        }
        assert!(folders_trusted(Path::new("/")).is_err() || fs::metadata("/").unwrap().mode() & 0o022 == 0);
        assert!(folders_trusted(Path::new("/nonexistent-folder/f")).is_err(), "a folder that cannot be read is no place");
    }

    #[test]
    fn a_file_the_developer_can_write_is_refused() {
        // Written by this test, so owned by whoever runs it, never root here;
        // a file in a temporary folder is refused on ownership alone.
        let dir = std::env::temp_dir().join(format!("trust-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("f.json");
        fs::write(&path, "{}").unwrap();
        let written_by_root = fs::metadata(&path).unwrap().uid() == 0;
        let result = read_trusted(&path, 1024);
        let fp = fingerprint(&path);
        let _ = fs::remove_dir_all(&dir);
        if !written_by_root {
            assert!(result.is_err(), "a file this user owns must not be trusted: {result:?}");
        }
        assert!(fp.is_some());
    }

    /// The last bytes of a file are read, and no more than asked for, of a
    /// file longer than that, of one shorter, and of one with no end.
    #[test]
    fn the_tail_of_a_file_is_read_to_its_bound() {
        let path = std::env::temp_dir().join(format!("guardd-trust-tail-{}", std::process::id()));
        std::fs::write(&path, b"0123456789").unwrap();
        let open = || fs::File::open(&path).unwrap();
        assert_eq!(read_tail(open(), 4).unwrap(), b"6789", "the last four, not the first");
        assert_eq!(read_tail(open(), 10).unwrap(), b"0123456789");
        assert_eq!(read_tail(open(), 100).unwrap(), b"0123456789", "all of a shorter file");
        assert_eq!(read_tail(open(), 0).unwrap(), b"");
        let _ = std::fs::remove_file(&path);
        let endless = read_tail(fs::File::open("/dev/zero").unwrap(), 1000).unwrap();
        assert_eq!(endless.len(), 1000, "a file with no end is read to the bound alone");
    }

    /// A program is root's own only where only root can have written it and
    /// the folders to it: a file the account made, a missing one and a
    /// folder are not, however they are named.
    #[test]
    fn a_program_is_roots_own_only_where_only_root_wrote_it() {
        assert!(!root_owned_program(Path::new("/nonexistent/guard/program")));
        assert!(!root_owned_program(Path::new("/")), "a folder");
        let mine = std::env::temp_dir().join(format!("guardd-trust-program-{}", std::process::id()));
        std::fs::write(&mine, b"#!/bin/sh\n").unwrap();
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        assert_eq!(root_owned_program(&mine), root, "a file made here is root's only if root made it");
        let link = std::env::temp_dir().join(format!("guardd-trust-link-{}", std::process::id()));
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&mine, &link).unwrap();
        assert!(!root_owned_program(&link), "a link is refused, whatever it leads to");
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&mine);
        // /bin/sh is itself a link on some distributions, and a link is refused.
        let shell = std::fs::canonicalize("/bin/sh").unwrap();
        assert!(root_owned_program(&shell), "root's own shell, in root's folders");
    }

    /// The folder is synced once the new file is in place, and only then.
    #[test]
    fn a_file_is_replaced_whole_and_its_folder_synced_after() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("guard-replace-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (path, new) = (dir.join("kept"), dir.join(".kept.1"));
        fs::write(&path, "old, and longer").unwrap();
        fs::write(&new, "left by a writer that was killed").unwrap();
        let mut synced = None;
        replace_then(&path, &new, b"new", 0o600, |d| {
            synced = Some((d.to_owned(), fs::read(&path).unwrap()));
            Ok(())
        })
        .unwrap();
        assert_eq!(synced, Some((dir.clone(), b"new".to_vec())));
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(!new.exists());
        fs::create_dir(dir.join("taken")).unwrap();
        fs::write(dir.join("taken/x"), "").unwrap();
        assert!(replace_then(&dir.join("taken"), &new, b"x", 0o600, |_| panic!("nothing was put in place")).is_err());
        assert!(!new.exists(), "nothing is left beside it");
        let _ = fs::remove_dir_all(&dir);
    }

    /// These writers of files of root's, which `guard` or `guardd` reads back
    /// after a restart, go through [`replace`].
    #[test]
    fn these_writers_of_roots_files_sync_the_folder() {
        for (name, source) in [
            ("admin.rs", include_str!("../../guard/src/admin.rs")),
            ("broker.rs", include_str!("../../guard/src/broker.rs")),
            ("canaries.rs", include_str!("../../guard/src/canaries.rs")),
            ("clock.rs", include_str!("../../guard/src/update/clock.rs")),
            ("store.rs", include_str!("phrase/store.rs")),
            ("signed_hosts.rs", include_str!("signed_hosts.rs")),
        ] {
            let code = source.split("#[cfg(test)]\nmod tests").next().unwrap();
            assert!(code.contains("trust::replace(") && !code.contains("fs::rename("), "{name}");
        }
    }
}
