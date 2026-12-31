//! The fourth measure: a Landlock domain, made through raw system calls.
//! Constants and layouts are those of the kernel's UAPI header
//! `linux/landlock.h`, as Ubuntu 24.04 ships it.
//!
//! What the domain does, from the kernel's Landlock documentation: a process in
//! it may inspect another, as by reading `/proc/PID/environ`, only if that
//! process is in the same domain or one nested in it, so the command and all it
//! starts cannot read the environment of any process outside; and a domain
//! cannot be removed.
//!
//! A rule set must handle at least one right, so it handles making block
//! devices, which no build needs, and allows that nowhere. It also handles
//! moving or linking a file into another folder, which every domain refuses
//! unless it is allowed, and allows that everywhere below `/`: without it pip
//! and Cargo fail with "Invalid cross-device link". So by default the domain
//! limits no read or write a build makes.
//!
//! `--read` adds reading files and listing folders to what the domain
//! handles, and allows them only below each path given. No such list is
//! named for a job yet; it is what lets a check show a file outside
//! the domain refused and one inside read.

use std::io;
use std::path::{Path, PathBuf};

/// `LANDLOCK_ACCESS_FS_EXECUTE`.
pub const ACCESS_FS_EXECUTE: u64 = 1 << 0;
/// `LANDLOCK_ACCESS_FS_WRITE_FILE`.
pub const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
/// `LANDLOCK_ACCESS_FS_READ_FILE`: open a file to read it.
pub const ACCESS_FS_READ_FILE: u64 = 1 << 2;
/// `LANDLOCK_ACCESS_FS_READ_DIR`: open a folder or list it.
pub const ACCESS_FS_READ_DIR: u64 = 1 << 3;
/// `LANDLOCK_ACCESS_FS_MAKE_BLOCK`: make a block device.
pub const ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
/// `LANDLOCK_ACCESS_FS_REFER`: move or link a file into another folder.
/// From ABI 2.
pub const ACCESS_FS_REFER: u64 = 1 << 13;
/// `LANDLOCK_ACCESS_FS_TRUNCATE`. From ABI 3.
pub const ACCESS_FS_TRUNCATE: u64 = 1 << 14;

/// The rights a rule may give on a file that is not a folder; the kernel
/// refuses a folder's rights there. ABI 5's right for device ioctls is a
/// file right too, but this header lacks it and no rule here gives it.
const FILE_RIGHTS: u64 = ACCESS_FS_EXECUTE | ACCESS_FS_WRITE_FILE | ACCESS_FS_READ_FILE | ACCESS_FS_TRUNCATE;

/// The first ABI that knows `LANDLOCK_ACCESS_FS_REFER`. Under ABI 1 a
/// domain refuses every move or link into another folder, which breaks
/// builds, so a session needs ABI 2 or later.
pub const MIN_ABI: i64 = 2;

/// What one rule allows below a path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub path: PathBuf,
    pub access: u64,
}

/// A domain's rule set before the kernel makes it: the rights it handles,
/// which are refused wherever no rule allows them, and its rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ruleset {
    pub handled: u64,
    pub rules: Vec<Rule>,
}

impl Ruleset {
    /// A session's domain, with reads limited to `read` if it is not empty.
    pub fn for_session(read: &[PathBuf]) -> Ruleset {
        let mut handled = ACCESS_FS_MAKE_BLOCK | ACCESS_FS_REFER;
        let mut rules = vec![Rule { path: PathBuf::from("/"), access: ACCESS_FS_REFER }];
        if !read.is_empty() {
            let reading = ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR;
            handled |= reading;
            rules.extend(read.iter().map(|p| Rule { path: p.clone(), access: reading }));
        }
        Ruleset { handled, rules }
    }
}

/// What a rule may give at a path that is a folder or not.
pub fn allowed_on(access: u64, is_dir: bool) -> u64 {
    if is_dir { access } else { access & FILE_RIGHTS }
}

/// Whether the kernel's answer to "which ABI" lets a session have its
/// domain: the ABI if so, why not otherwise. `Err` holds the error number.
pub fn judge_abi(abi: Result<i64, i32>) -> Result<i64, String> {
    match abi {
        Ok(v) if v >= MIN_ABI => Ok(v),
        Ok(v) => Err(format!(
            "the kernel offers Landlock ABI {v}, and ABI {MIN_ABI} or later is needed to let files move between folders, as builds do"
        )),
        Err(e) if e == libc::ENOSYS => Err("the kernel has no Landlock".into()),
        Err(e) if e == libc::EOPNOTSUPP => Err("Landlock is built into the kernel but not enabled".into()),
        Err(e) => Err(format!("cannot ask the kernel for its Landlock ABI: {}", io::Error::from_raw_os_error(e))),
    }
}

/// `struct landlock_ruleset_attr` up to `handled_access_fs`. The kernel
/// reads a shorter struct and takes the fields it lacks as zero, so this
/// handles no network right (ABI 4) and no scope (ABI 6).
#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

/// `struct landlock_path_beneath_attr`, packed as the header declares it.
#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// A path's name for an error, as the caller gave it.
fn at(path: &Path, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

#[cfg(all(target_os = "linux", test))]
pub use kernel::create;
#[cfg(target_os = "linux")]
pub use kernel::{abi, create_with, restrict_self};

#[cfg(target_os = "linux")]
mod kernel {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::{PathBeneathAttr, Ruleset, RulesetAttr, allowed_on, at};

    /// `LANDLOCK_CREATE_RULESET_VERSION`.
    const CREATE_RULESET_VERSION: libc::c_uint = 1;
    /// `LANDLOCK_RULE_PATH_BENEATH`.
    const RULE_PATH_BENEATH: libc::c_int = 1;
    /// Every call here takes flags; none is set.
    const NO_FLAGS: libc::c_uint = 0;

    /// The highest Landlock ABI the kernel offers, or the error number.
    pub fn abi() -> Result<i64, i32> {
        // SAFETY: with no attribute, a size of 0 and the version flag, the
        // call reads nothing and returns the ABI or -1.
        let r = unsafe {
            libc::syscall(libc::SYS_landlock_create_ruleset, std::ptr::null::<RulesetAttr>(), 0usize, CREATE_RULESET_VERSION)
        };
        if r < 0 { Err(io::Error::last_os_error().raw_os_error().unwrap_or(0)) } else { Ok(r) }
    }

    /// The rule set made in the kernel, not yet applied: a descriptor that
    /// closes on exec. Each rule's place is opened here; the tests' own.
    #[cfg(test)]
    pub fn create(set: &Ruleset) -> io::Result<OwnedFd> {
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;
        create_with(set, |p| OpenOptions::new().read(true).custom_flags(libc::O_PATH).open(p).map(OwnedFd::from))
    }

    /// `create`, each rule's place opened by `open`, as the job's account
    /// opens it (`as_account.rs`).
    pub fn create_with(set: &Ruleset, mut open: impl FnMut(&std::path::Path) -> io::Result<OwnedFd>) -> io::Result<OwnedFd> {
        let attr = RulesetAttr { handled_access_fs: set.handled };
        // SAFETY: reads `attr`, of the size given, and returns a new
        // descriptor or -1.
        let raw = unsafe {
            libc::syscall(libc::SYS_landlock_create_ruleset, &attr as *const RulesetAttr, size_of::<RulesetAttr>(), NO_FLAGS)
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a new descriptor this process owns alone.
        let ruleset = unsafe { OwnedFd::from_raw_fd(raw as libc::c_int) };
        for rule in &set.rules {
            let place = std::fs::File::from(open(&rule.path).map_err(|e| at(&rule.path, e))?);
            let is_dir = place.metadata().map_err(|e| at(&rule.path, e))?.is_dir();
            let attr = PathBeneathAttr { allowed_access: allowed_on(rule.access, is_dir), parent_fd: place.as_raw_fd() };
            // SAFETY: reads `attr`; both descriptors are open.
            let r = unsafe {
                libc::syscall(
                    libc::SYS_landlock_add_rule,
                    ruleset.as_raw_fd(),
                    RULE_PATH_BENEATH,
                    &attr as *const PathBeneathAttr,
                    NO_FLAGS,
                )
            };
            if r != 0 {
                return Err(at(&rule.path, io::Error::last_os_error()));
            }
        }
        Ok(ruleset)
    }

    /// Put the calling thread, and all it starts from now on, in the
    /// domain. Needs no_new_privs, or root's CAP_SYS_ADMIN. guard-session
    /// is single-threaded, so this is the whole process.
    pub fn restrict_self(ruleset: &OwnedFd) -> io::Result<()> {
        // SAFETY: a system call on a descriptor this process holds.
        let r = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), NO_FLAGS) };
        if r != 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_domain_limits_no_read() {
        let set = Ruleset::for_session(&[]);
        assert_eq!(set.handled, ACCESS_FS_MAKE_BLOCK | ACCESS_FS_REFER);
        assert_eq!(set.rules, vec![Rule { path: PathBuf::from("/"), access: ACCESS_FS_REFER }]);
        assert_eq!(set.handled & (ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR | ACCESS_FS_WRITE_FILE | ACCESS_FS_EXECUTE), 0);
    }

    #[test]
    fn a_read_list_handles_reading_and_allows_it_only_below_each_path() {
        let set = Ruleset::for_session(&[PathBuf::from("/usr"), PathBuf::from("/home/runner/work")]);
        let reading = ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR;
        assert_eq!(set.handled, ACCESS_FS_MAKE_BLOCK | ACCESS_FS_REFER | reading);
        assert_eq!(
            set.rules,
            vec![
                Rule { path: PathBuf::from("/"), access: ACCESS_FS_REFER },
                Rule { path: PathBuf::from("/usr"), access: reading },
                Rule { path: PathBuf::from("/home/runner/work"), access: reading },
            ]
        );
        // No rule allows a right the set does not handle, and none allows
        // making a block device.
        for r in &set.rules {
            assert_eq!(r.access & !set.handled, 0, "{r:?}");
            assert_eq!(r.access & ACCESS_FS_MAKE_BLOCK, 0, "{r:?}");
        }
    }

    #[test]
    fn a_rule_on_a_file_keeps_only_a_files_rights() {
        let reading = ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR;
        assert_eq!(allowed_on(reading, true), reading);
        assert_eq!(allowed_on(reading, false), ACCESS_FS_READ_FILE);
        assert_eq!(allowed_on(ACCESS_FS_REFER, false), 0);
    }

    #[test]
    fn the_abi_must_know_moves_between_folders() {
        assert_eq!(judge_abi(Ok(2)), Ok(2));
        assert_eq!(judge_abi(Ok(7)), Ok(7));
        let why = judge_abi(Ok(1)).expect_err("ABI 1");
        assert!(why.contains("ABI 1") && why.contains("ABI 2 or later"), "{why}");
        assert_eq!(judge_abi(Err(libc::ENOSYS)), Err("the kernel has no Landlock".into()));
        assert!(judge_abi(Err(libc::EOPNOTSUPP)).expect_err("off").contains("not enabled"));
        assert!(judge_abi(Err(libc::EPERM)).expect_err("other").starts_with("cannot ask the kernel"));
    }

    #[test]
    fn the_attributes_have_the_headers_layout() {
        assert_eq!(size_of::<RulesetAttr>(), 8);
        assert_eq!(size_of::<PathBeneathAttr>(), 12);
    }
}

/// On the running kernel. A domain cannot be removed, so each test applies
/// its domain in a child process that makes only system calls on what the
/// parent prepared, then ends.
#[cfg(all(test, target_os = "linux"))]
mod kernel_tests {
    use std::ffi::CString;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;

    use super::*;

    fn in_child(f: impl FnOnce() -> i32) -> i32 {
        // SAFETY: the child makes only system calls, then ends by `_exit`.
        match unsafe { libc::fork() } {
            -1 => panic!("fork: {}", io::Error::last_os_error()),
            0 => {
                let code = f();
                // SAFETY: ends the child without the parent's exit handlers.
                unsafe { libc::_exit(code) }
            }
            pid => {
                let mut st = 0;
                // SAFETY: waits for the child just started.
                assert_eq!(unsafe { libc::waitpid(pid, &mut st, 0) }, pid);
                assert!(libc::WIFEXITED(st), "the child ended with status {st}");
                libc::WEXITSTATUS(st)
            }
        }
    }

    fn c(p: &Path) -> CString {
        CString::new(p.as_os_str().as_bytes()).expect("a path with no NUL")
    }

    /// The error number of opening `p` with `flags`, or 0 if it opened.
    fn open_errno(p: &CString, flags: libc::c_int) -> i32 {
        // SAFETY: opens a NUL-terminated path and closes what it opened.
        let fd = unsafe { libc::open(p.as_ptr(), flags | libc::O_CLOEXEC) };
        if fd < 0 {
            return io::Error::last_os_error().raw_os_error().unwrap_or(-1);
        }
        // SAFETY: closes the descriptor just opened.
        unsafe { libc::close(fd) };
        0
    }

    fn enter(set: &Ruleset) -> std::os::fd::OwnedFd {
        create(set).expect("the rule set")
    }

    /// A folder for one test, holding `inside/file` and `outside/file`.
    fn folders(test: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("guard-session-{}-{test}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        for d in ["inside", "outside"] {
            fs::create_dir_all(base.join(d)).expect("a test folder");
            fs::write(base.join(d).join("file"), "decoy\n").expect("a decoy");
        }
        base
    }

    #[test]
    fn the_kernel_offers_an_abi_a_session_can_use() {
        let abi = judge_abi(abi()).expect("this kernel's Landlock");
        assert!(abi >= MIN_ABI);
    }

    #[test]
    fn a_read_list_lets_the_command_read_below_it_and_refuses_the_rest() {
        let base = folders("read");
        let lone = base.join("lone");
        fs::write(&lone, "decoy\n").expect("a decoy");
        let fd = enter(&Ruleset::for_session(&[base.join("inside"), lone.clone()]));
        let (inside, outside, lone) = (c(&base.join("inside/file")), c(&base.join("outside/file")), c(&lone));
        let (inside_dir, outside_dir) = (c(&base.join("inside")), c(&base.join("outside")));
        let code = in_child(|| {
            if crate::linux::no_new_privs().is_err() || restrict_self(&fd).is_err() {
                return 10;
            }
            let checks = [
                open_errno(&inside, libc::O_RDONLY) == 0,
                open_errno(&lone, libc::O_RDONLY) == 0,
                open_errno(&inside_dir, libc::O_RDONLY | libc::O_DIRECTORY) == 0,
                open_errno(&outside, libc::O_RDONLY) == libc::EACCES,
                open_errno(&outside_dir, libc::O_RDONLY | libc::O_DIRECTORY) == libc::EACCES,
            ];
            checks.iter().position(|ok| !ok).map_or(0, |i| 11 + i as i32)
        });
        let _ = fs::remove_dir_all(&base);
        assert_eq!(code, 0, "check {} failed (10: entering the domain)", code - 11);
    }

    #[test]
    fn the_default_domain_reads_everything_moves_files_and_hides_processes_outside() {
        let base = folders("default");
        let fd = enter(&Ruleset::for_session(&[]));
        let outside = c(&base.join("outside/file"));
        let (from, to) = (c(&base.join("inside/file")), c(&base.join("outside/moved")));
        // This test process is outside the child's domain and runs as the
        // same user, so only the domain stands between them.
        let environ = c(Path::new(&format!("/proc/{}/environ", std::process::id())));
        let code = in_child(|| {
            if open_errno(&environ, libc::O_RDONLY) != 0 {
                return 20;
            }
            if crate::linux::no_new_privs().is_err() || restrict_self(&fd).is_err() {
                return 21;
            }
            if open_errno(&outside, libc::O_RDONLY) != 0 {
                return 22;
            }
            if open_errno(&environ, libc::O_RDONLY) != libc::EACCES {
                return 23;
            }
            // SAFETY: renames a file this test made into another folder.
            if unsafe { libc::rename(from.as_ptr(), to.as_ptr()) } != 0 {
                return 24;
            }
            0
        });
        let _ = fs::remove_dir_all(&base);
        assert_eq!(code, 0, "20: environ unreadable before; 21: entering; 22: a read refused; 23: environ read; 24: move refused");
    }
}
