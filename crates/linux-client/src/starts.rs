//! The daemon's count of its starts that ended before they guarded anything
//! (`control::starts`), kept in a file of root's in `/run`, which a start of
//! the machine empties. A count that cannot be read or written makes no start
//! wait.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use control::starts::{MOST, Starts};

/// The flag that names the file.
pub const FLAG: &str = "--starts-file";

static COUNTED: OnceLock<PathBuf> = OnceLock::new();

/// The file a daemon started with `args` counts in, found before they are
/// parsed, so that a start whose arguments are wrong is counted too. A
/// stand-in is no start of the daemon's.
fn file_of(args: &[OsString]) -> Option<PathBuf> {
    if args.iter().any(|a| a == "--stand-in" || a == crate::cover::FLAG) {
        return None;
    }
    let at = args.iter().position(|a| a == FLAG)?;
    args.get(at + 1).map(PathBuf::from).filter(|p| p.is_absolute())
}

fn read(path: &Path) -> io::Result<Starts> {
    let mut text = String::new();
    match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path) {
        Ok(f) => f.take(MOST).read_to_string(&mut text)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e),
    };
    Ok(Starts::parse(&text))
}

fn write(path: &Path, s: &Starts) -> io::Result<()> {
    if let Some(folder) = path.parent()
        && !folder.exists()
    {
        std::fs::DirBuilder::new().mode(0o755).create(folder)?;
    }
    let new = path.with_extension("new");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o644).custom_flags(libc::O_NOFOLLOW).open(&new)?;
    f.write_all(s.text().as_bytes())?;
    std::fs::rename(&new, path)
}

/// This start counted in the file, with those before it.
fn count(path: &Path) -> io::Result<Starts> {
    let mut s = read(path)?;
    s.begun = s.begun.saturating_add(1);
    write(path, &s)?;
    Ok(s)
}

/// Count this start, and wait first where those before it guarded nothing.
pub fn begin(args: &[OsString]) {
    let Some(path) = file_of(args) else { return };
    let Ok(s) = count(&path) else { return };
    let _ = COUNTED.set(path);
    if let Some(line) = s.first_wait() {
        model::stderr_line!("guardd-linux: warning: {line}");
    }
    std::thread::sleep(s.wait());
}

/// Keep why this start is about to end, for `guard status`.
pub fn because(why: &str) {
    if let Some(path) = COUNTED.get() {
        keep_reason(path, why);
    }
}

fn keep_reason(path: &Path, why: &str) {
    // Every account reads the file, a session's among them, and none is told
    // that there may be canaries.
    let low = why.to_lowercase();
    let why = if low.contains("canar") || low.contains("decoy") { "one of its settings is wrong, and the journal says which" } else { why };
    if let Ok(s) = read(path) {
        let _ = write(path, &Starts { why: Some(why.to_owned()), ..s });
    }
}

/// The daemon's marks are placed, so it guards, and however it ends now it is
/// started again at once.
pub fn guards() {
    if let Some(path) = COUNTED.get() {
        forget(path, None);
    }
}

/// The daemon has started whole. Said only where [`guards`] was.
pub fn started() {
    if let Some(path) = COUNTED.get()
        && read(path).is_ok_and(|s| s.begun == 0)
    {
        forget(path, Some(std::process::id()));
    }
}

fn forget(path: &Path, started: Option<u32>) {
    // One left there would have the next end waited for.
    if write(path, &Starts { started, ..Starts::default() }).is_err() {
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<OsString> {
        a.iter().map(OsString::from).collect()
    }

    fn folder(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("guard-starts-{name}-{}", std::process::id()));
        std::fs::create_dir(&d).unwrap();
        d
    }

    #[test]
    fn only_a_daemon_told_where_counts_its_starts() {
        let at = "/run/guard/starts";
        assert_eq!(file_of(&args(&["--enforce", FLAG, at, "--no-such-flag"])), Some(at.into()));
        for none in [&["--enforce"][..], &["--enforce", FLAG], &[FLAG, "starts"], &[FLAG, at, "--stand-in"], &[FLAG, at, crate::cover::FLAG], &["--polkit-ask", "7"]] {
            assert_eq!(file_of(&args(none)), None, "{none:?}");
        }
    }

    #[test]
    fn starts_are_counted_until_one_guards() {
        let d = folder("count");
        let path = d.join("made/starts");
        for n in 1..=7 {
            assert_eq!(count(&path).unwrap().begun, n);
        }
        keep_reason(&path, "no fanotify");
        assert_eq!(read(&path).unwrap(), Starts { begun: 7, why: Some("no fanotify".into()), started: None });
        assert!(!count(&path).unwrap().wait().is_zero());
        keep_reason(&path, "--canaries-register given twice");
        assert!(!read(&path).unwrap().why.unwrap().contains("canar"));
        forget(&path, None);
        assert_eq!(read(&path).unwrap(), Starts::default());
        assert!(count(&path).unwrap().wait().is_zero(), "an end after it guarded is not waited for");
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(d.join("made")).unwrap();
        std::fs::remove_dir(&d).unwrap();
    }

    /// By the calls the daemon makes, in the one test that may, since they
    /// keep the file's path for the process: the sixth start waits a second.
    #[test]
    fn a_start_waits_after_five_that_failed_and_is_counted_until_it_guards() {
        let d = folder("whole");
        let path = d.join("starts");
        write(&path, &Starts { begun: 5, ..Starts::default() }).unwrap();
        let began = std::time::Instant::now();
        begin(&args(&["--enforce", FLAG, path.to_str().unwrap()]));
        assert!(began.elapsed() >= std::time::Duration::from_secs(1), "{:?}", began.elapsed());
        because("no fanotify");
        started();
        assert_eq!(read(&path).unwrap(), Starts { begun: 6, why: Some("no fanotify".into()), started: None }, "not started before it guards");
        guards();
        assert_eq!(read(&path).unwrap(), Starts::default());
        started();
        assert_eq!(read(&path).unwrap().started, Some(std::process::id()));
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&d).unwrap();
    }

    /// A file that cannot be written again is removed, so that the next end is
    /// not waited for.
    #[test]
    fn a_count_that_cannot_be_written_again_is_removed() {
        let d = folder("removed");
        let path = d.join("starts");
        write(&path, &Starts { begun: 9, ..Starts::default() }).unwrap();
        std::fs::create_dir(d.join("starts.new")).unwrap();
        forget(&path, None);
        assert!(!path.exists());
        std::fs::remove_dir(d.join("starts.new")).unwrap();
        std::fs::remove_dir(&d).unwrap();
    }

    #[test]
    fn a_count_that_cannot_be_kept_makes_nothing_wait() {
        let d = folder("not-kept");
        let link = d.join("starts");
        std::os::unix::fs::symlink(d.join("elsewhere"), &link).unwrap();
        assert!(count(&link).is_err(), "a link is not followed");
        assert!(count(&d.join("no/such/starts")).is_err());
        std::fs::remove_file(&link).unwrap();
        std::fs::remove_dir(&d).unwrap();
    }

    /// The daemon runs on Linux alone, so its order is held here: the count
    /// before its arguments are parsed, let go as soon as its marks are placed
    /// and before anything a session can make slow, and each end before that
    /// giving its reason.
    #[test]
    fn the_daemon_counts_first_and_lets_go_once_it_guards() {
        let main = include_str!("main.rs");
        let at = |s: &str, of: &str| of.find(s).unwrap_or_else(|| panic!("{s}"));
        assert!(at("starts::begin(&args);", main) < at("config::parse_args(args)", main));
        assert!(main.contains("starts::because(&e.to_string());"));
        let daemon = include_str!("daemon.rs");
        let guards = at("crate::starts::guards();", daemon);
        assert_eq!(daemon.matches("crate::starts::guards();").count(), 1);
        assert!(daemon.contains("    if !placed.is_empty() {\n        crate::starts::guards();\n    }\n"), "with no mark placed it guards nothing");
        assert!(at("\"started in {} ms: mode", daemon) < at("crate::starts::started();", daemon) && at("crate::starts::started();", daemon) < at("match (&membership.hierarchy, &lineage_alone)", daemon));
        assert!(at("match group.mark_filesystem(&p, mask)", daemon) < guards && guards < at("// The homes on a share, noted and marked by a thread each", daemon));
        let run = at("pub fn run(config: Config) -> i32", daemon);
        let before = &daemon[run..guards];
        assert_eq!(before.matches("return 1;").count(), before.matches("crate::starts::because(").count(), "each end of the start before then gives its reason");
    }

    #[test]
    fn the_installers_unit_names_the_file_guard_reads() {
        let setup = include_str!("../../../packaging/linux/guard-setup.sh");
        assert!(setup.contains(&format!("\nSTARTS={}\n", control::paths::LINUX_STARTS)) && setup.contains(&format!(" {FLAG} $STARTS")));
        assert!(policy::tamper::is_guard_linux(control::paths::LINUX_STARTS.as_bytes()), "no session's root may change it");
    }
}
