//! The record of the latest time an update was judged at.
//!
//! A release expires, and the system clock says when. Root can set the
//! clock back, which would make an expired release current again, so a check
//! judges by the later of the clock and a record of the latest time any check
//! saw. The record is a small file in Guard's own folder: root's, mode 600,
//! read only through `control::trust`, written whole to a new file and
//! renamed over the old, and never moved to an earlier time.
//!
//! A missing record is made from the clock. One that cannot be read or does
//! not parse is not guessed at: no release is judged until root has put it
//! right. A clock set far forward leaves the record far ahead, so every
//! release whose expiry falls before it stays expired until root removes the
//! file, once the clock is right.

use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use control::trust::{self, Owner};
use serde::Deserialize;

/// The longest record read, in bytes.
pub const MAX_RECORD: u64 = 256;
/// Root's alone.
pub const MODE: u32 = 0o600;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    latest_unix: u64,
}

/// The time a check judges by, and what it was made from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Judged {
    /// The later of `clock` and `recorded`.
    pub now: u64,
    pub clock: u64,
    /// The record as it was read: None if there was none.
    pub recorded: Option<u64>,
}

impl Judged {
    /// Whether the system clock reads earlier than a time already seen.
    pub fn clock_is_behind(&self) -> bool {
        self.recorded.is_some_and(|r| self.clock < r)
    }
}

/// How the record is read: its text, or why it cannot be trusted.
pub type Reader = fn(&Path) -> Result<String, String>;

/// The reader a build uses. Root's own through `control::trust`, except in a
/// build made with a test root key, which only host tests use and no payload
/// may carry: a host test cannot be root, so it takes the user running it
/// where root would be.
pub fn reader() -> Reader {
    if super::TEST_ROOT_KEY.is_some() { read_as_user } else { read_trusted }
}

fn read_trusted(path: &Path) -> Result<String, String> {
    trust::read_trusted(path, MAX_RECORD)
}

fn read_as_user(path: &Path) -> Result<String, String> {
    let (file, folders) = trust::open_regular(path)?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    trusted_as(euid(), Owner { uid: meta.uid(), mode: meta.mode() }, &folders)?;
    read_bounded(file)
}

fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// `trust::trusted` with `me` standing where root does: the same checks of
/// owner and mode, for a file and folders owned by the user running.
fn trusted_as(me: u32, file: Owner, folders: &[Owner]) -> Result<(), String> {
    let as_root = |o: Owner| Owner { uid: if o.uid == me { 0 } else { o.uid }, mode: o.mode };
    let folders: Vec<Owner> = folders.iter().map(|o| as_root(*o)).collect();
    trust::trusted(as_root(file), &folders)
}

fn read_bounded(file: fs::File) -> Result<String, String> {
    let mut text = String::new();
    file.take(MAX_RECORD + 1).read_to_string(&mut text).map_err(|e| e.to_string())?;
    if text.len() as u64 > MAX_RECORD {
        return Err(format!("more than {MAX_RECORD} bytes"));
    }
    Ok(text)
}

fn parse(text: &str) -> Result<u64, String> {
    serde_json::from_str::<Record>(text).map(|r| r.latest_unix).map_err(|e| {
        let what = match e.classify() {
            serde_json::error::Category::Data => "it is JSON, but not exactly one whole number, latest_unix",
            serde_json::error::Category::Eof => "it ends early",
            _ => "it is not JSON, or holds more than one value",
        };
        format!("{what}, at line {} column {}", e.line(), e.column())
    })
}

/// Judge by the later of `clock` and the record at `path`, and record the
/// time judged by if it is later than the record. An error says why the
/// record cannot be used or kept; nothing is judged then, and a record that
/// was there is left as it was.
pub fn advance(path: &Path, clock: u64) -> Result<Judged, String> {
    advance_with(path, clock, reader())
}

pub fn advance_with(path: &Path, clock: u64, read: Reader) -> Result<Judged, String> {
    if clock == 0 {
        return Err("the system clock reads before 1970 or could not be read".to_owned());
    }
    // Only a record that is not there counts as none: a folder, a link, a
    // FIFO or a file that cannot be opened is refused by the read below.
    let recorded = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.to_string()),
        Ok(_) => Some(parse(&read(path)?)?),
    };
    let now = clock.max(recorded.unwrap_or(0));
    if recorded.is_none_or(|r| now > r) {
        write(path, now).map_err(|e| format!("it could not be written: {e}"))?;
    }
    Ok(Judged { now, clock, recorded })
}

/// The record, written to a new file beside the old and renamed over it, so
/// a reader finds the old or the new, never part of either.
fn write(path: &Path, unix: u64) -> io::Result<()> {
    let dir = path.parent().ok_or_else(|| io::Error::other("the record has no folder"))?;
    let name = path.file_name().ok_or_else(|| io::Error::other("the record has no name"))?;
    let tmp = dir.join(format!(".{}.{}", name.to_string_lossy(), std::process::id()));
    trust::replace(path, &tmp, format!("{{\"latest_unix\": {unix}}}\n").as_bytes(), MODE)
}

/// A record read as the file it is, owner and folders unjudged: the host
/// cannot give a test a file that is root's.
#[cfg(test)]
pub(super) fn plain(path: &Path) -> Result<String, String> {
    let (file, _) = trust::open_regular(path)?;
    read_bounded(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("guard-clock-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn held(path: &Path) -> String {
        fs::read_to_string(path).unwrap()
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut all: Vec<String> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        all.sort();
        all
    }

    const CLOCK: u64 = 1_800_000_000;
    const DAY: u64 = 86_400;

    #[test]
    fn a_missing_record_is_made_from_the_clock_at_mode_600() {
        let dir = folder("missing");
        let path = dir.join("update-clock.json");
        let got = advance_with(&path, CLOCK, plain).unwrap();
        assert_eq!(got, Judged { now: CLOCK, clock: CLOCK, recorded: None });
        assert!(!got.clock_is_behind());
        assert_eq!(held(&path), format!("{{\"latest_unix\": {CLOCK}}}\n"));
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o600);
        assert_eq!(names(&dir), ["update-clock.json"], "no temporary file is left");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_record_behind_the_clock_moves_forward_to_it() {
        let dir = folder("forward");
        let path = dir.join("r.json");
        fs::write(&path, format!("{{\"latest_unix\": {}}}", CLOCK - DAY)).unwrap();
        let got = advance_with(&path, CLOCK, plain).unwrap();
        assert_eq!(got, Judged { now: CLOCK, clock: CLOCK, recorded: Some(CLOCK - DAY) });
        assert_eq!(held(&path), format!("{{\"latest_unix\": {CLOCK}}}\n"));
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o600, "a looser record is replaced by one at 600");
        assert_eq!(names(&dir), ["r.json"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_clock_set_back_is_judged_by_the_record_and_leaves_it_alone() {
        let dir = folder("back");
        let path = dir.join("r.json");
        let before = format!("{{\"latest_unix\": {CLOCK}}}\n");
        fs::write(&path, &before).unwrap();
        let got = advance_with(&path, CLOCK - 30 * DAY, plain).unwrap();
        assert_eq!(got.now, CLOCK);
        assert_eq!(got.clock, CLOCK - 30 * DAY);
        assert!(got.clock_is_behind());
        assert_eq!(held(&path), before, "the record never moves to an earlier time");
        let equal = advance_with(&path, CLOCK, plain).unwrap();
        assert_eq!((equal.now, equal.clock_is_behind()), (CLOCK, false));
        assert_eq!(held(&path), before);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The record is the greatest clock any check read, whatever order the
    /// clock took.
    #[test]
    fn the_record_is_the_latest_time_seen_through_any_run_of_clocks() {
        let dir = folder("run");
        let path = dir.join("r.json");
        let mut judged = Vec::new();
        for clock in [100, 50, 200, 10, 150, 200, 201] {
            judged.push(advance_with(&path, clock, plain).unwrap().now);
            let on_disk = parse(&held(&path)).unwrap();
            assert_eq!(on_disk, *judged.iter().max().unwrap());
        }
        assert_eq!(judged, [100, 100, 200, 200, 200, 200, 201]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A clock set a decade forward and back: every later check is judged
    /// by the decade-ahead time, and the record stays there.
    #[test]
    fn a_clock_set_far_forward_leaves_the_record_far_ahead() {
        let dir = folder("ahead");
        let path = dir.join("r.json");
        let ahead = CLOCK + 3650 * DAY;
        advance_with(&path, ahead, plain).unwrap();
        for _ in 0..3 {
            let got = advance_with(&path, CLOCK, plain).unwrap();
            assert_eq!((got.now, got.recorded, got.clock_is_behind()), (ahead, Some(ahead), true));
        }
        assert_eq!(parse(&held(&path)), Ok(ahead));
        // Root's repair: the file removed, then made again from the clock.
        fs::remove_file(&path).unwrap();
        assert_eq!(advance_with(&path, CLOCK, plain).unwrap().now, CLOCK);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_record_that_does_not_parse_is_refused_and_left_as_it_was() {
        let bad: [&[u8]; 14] = [
            b"",
            b"\n",
            b"not json",
            b"{",
            b"{\"latest_unix\":",
            b"{}",
            b"[]",
            b"1800000000",
            b"{\"latest_unix\": \"1800000000\"}",
            b"{\"latest_unix\": -1}",
            b"{\"latest_unix\": 1.5}",
            b"{\"latest_unix\": 1, \"latest_unix\": 2}",
            b"{\"latest_unix\": 1, \"more\": 2}",
            b"{\"latest_unix\": 1} trailing",
        ];
        for (i, text) in bad.iter().enumerate() {
            let dir = folder(&format!("corrupt{i}"));
            let path = dir.join("r.json");
            fs::write(&path, text).unwrap();
            let refused = advance_with(&path, CLOCK, plain).unwrap_err();
            assert!(!refused.is_empty() && !refused.contains('\n'), "{text:?}: {refused}");
            assert_eq!(fs::read(&path).unwrap(), *text, "{text:?}: left as it was");
            assert_eq!(names(&dir), ["r.json"], "{text:?}");
            let _ = fs::remove_dir_all(&dir);
        }
        let dir = folder("toolong");
        let path = dir.join("r.json");
        fs::write(&path, format!("{{\"latest_unix\": 1{}}}", " ".repeat(MAX_RECORD as usize))).unwrap();
        assert!(advance_with(&path, CLOCK, plain).unwrap_err().contains("bytes"));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Only a record that is not there counts as none: a folder, a link, a
    /// dangling link and a FIFO are each refused, and nothing is written
    /// through or over them.
    #[test]
    fn what_is_not_a_plain_file_is_refused_never_read_as_none() {
        let dir = folder("kinds");
        let good = dir.join("good.json");
        fs::write(&good, format!("{{\"latest_unix\": {CLOCK}}}")).unwrap();

        let as_folder = dir.join("folder.json");
        fs::create_dir(&as_folder).unwrap();
        let link = dir.join("link.json");
        symlink(&good, &link).unwrap();
        let dangling = dir.join("dangling.json");
        symlink(dir.join("nowhere"), &dangling).unwrap();
        let fifo = dir.join("fifo.json");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: `c` is a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);

        for path in [&as_folder, &link, &dangling, &fifo] {
            let refused = advance_with(path, CLOCK + DAY, plain).unwrap_err();
            assert!(!refused.is_empty(), "{path:?}");
            assert!(fs::symlink_metadata(path).is_ok(), "{path:?} is still there");
        }
        assert_eq!(held(&good), format!("{{\"latest_unix\": {CLOCK}}}"), "nothing was written through the link");
        assert!(fs::symlink_metadata(dir.join("nowhere")).is_err(), "nothing was made through the dangling link");
        assert!(fs::symlink_metadata(&as_folder).unwrap().is_dir());
        assert!(fs::symlink_metadata(&dangling).unwrap().file_type().is_symlink());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_clock_that_cannot_be_read_judges_nothing() {
        let dir = folder("zero");
        let path = dir.join("r.json");
        assert!(advance_with(&path, 0, plain).unwrap_err().contains("clock"));
        assert!(!path.exists(), "no record is made from it");
        fs::write(&path, format!("{{\"latest_unix\": {CLOCK}}}")).unwrap();
        assert!(advance_with(&path, 0, plain).is_err(), "not even with a record to fall back on");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_record_that_cannot_be_kept_is_an_error_and_the_old_one_stays() {
        let dir = folder("unwritable");
        let nowhere = dir.join("absent").join("r.json");
        let refused = advance_with(&nowhere, CLOCK, plain).unwrap_err();
        assert!(refused.contains("could not be written"), "{refused}");
        assert_eq!(names(&dir), Vec::<String>::new());

        // A folder nobody may write into: the record is there already and
        // the clock is ahead of it, so it cannot be advanced.
        let locked = folder("locked");
        let path = locked.join("r.json");
        let before = format!("{{\"latest_unix\": {}}}", CLOCK - DAY);
        fs::write(&path, &before).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).unwrap();
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        let result = advance_with(&path, CLOCK, plain);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        if !root {
            assert!(result.unwrap_err().contains("could not be written"));
            assert_eq!(held(&path), before);
            assert_eq!(names(&locked), ["r.json"]);
        }
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&locked);
    }

    /// In an ordinary build the record is read through `control::trust`,
    /// which takes only root's: a file the developer can write is refused, so
    /// the clock cannot be pinned back by writing the record.
    #[test]
    fn an_ordinary_build_takes_only_a_record_that_is_roots() {
        if super::super::TEST_ROOT_KEY.is_some() || euid() == 0 {
            return;
        }
        let dir = folder("untrusted");
        let path = dir.join("r.json");
        fs::write(&path, format!("{{\"latest_unix\": {CLOCK}}}")).unwrap();
        let refused = advance(&path, CLOCK + DAY).unwrap_err();
        assert!(refused.contains("owned by uid") && refused.contains("must be root's"), "{refused}");
        assert_eq!(held(&path), format!("{{\"latest_unix\": {CLOCK}}}"), "left as it was");
        let _ = fs::remove_dir_all(&dir);
    }

    /// The test build's reader is `trust::trusted` with the user running
    /// standing where root does, and nothing looser.
    #[test]
    fn a_test_build_trusts_the_user_running_as_it_would_root_and_no_one_else() {
        let file = |uid, mode| Owner { uid, mode };
        let dir = |uid, mode| Owner { uid, mode };
        let (f, d) = (file(501, 0o100600), dir(501, 0o40700));
        let root_d = dir(0, 0o40755);

        assert!(trusted_as(501, f, &[d, root_d]).is_ok());
        assert!(trusted_as(501, f, &[root_d]).is_ok());
        assert!(trusted_as(501, file(0, 0o100600), &[d]).is_ok(), "root's own is still root's");
        assert!(trusted_as(501, file(502, 0o100600), &[d]).is_err(), "another user's file");
        assert!(trusted_as(501, f, &[dir(502, 0o40755)]).is_err(), "another user's folder");
        assert!(trusted_as(501, file(501, 0o100660), &[d]).is_err(), "group-writable");
        assert!(trusted_as(501, file(501, 0o100602), &[d]).is_err(), "world-writable");
        assert!(trusted_as(501, f, &[dir(501, 0o40775)]).is_err(), "a folder the group can write");
        assert!(trusted_as(501, f, &[dir(0, 0o41777)]).is_err(), "a sticky world-writable folder such as /tmp");
        assert!(trusted_as(501, f, &[]).is_err(), "no folders judged");
        // As root, nothing changes: a file of uid 501 is refused.
        assert!(trusted_as(0, f, &[root_d]).is_err());
        assert!(trusted_as(0, file(0, 0o100600), &[root_d]).is_ok());
    }
}
