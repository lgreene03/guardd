//! Where the phrases are kept: a file of root's, mode 600, a line for each
//! account, `UID WORD WORD WORD WORD`.
//!
//! `guardd` makes an account's line on its first ask and reads the file again
//! at every ask, so a rotation made by root's `guard` is in force at the next
//! ask with no signal. The file is used only while it and every folder above
//! it are root's and writable by no one else, as the guards file is
//! (`crate::trust`). A folder that fails is refused outright and nothing in
//! it is read or written. A file that is there but is not what it should be,
//! a link, not a regular file, not root's, any mode but 600, too long or not
//! text, is remade: its words may have been read by whoever could, so none
//! is taken from it. A line that is not a whole account's phrase is dropped,
//! and a file that cannot be opened at all is refused, never taken for bad:
//! its words are still its account's.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::{NOT_AN_ACCOUNT, Random, Source, Words, draw, is_account, is_phrase};
use crate::trust::{self, Owner};

/// The longest the file is read, and so the most it can hold: a line is at
/// most 50 bytes.
pub const MAX_BYTES: u64 = 16 * 1024;
/// The most accounts it holds.
pub const MAX_ACCOUNTS: usize = 256;
/// The most lines looked at, however short, so that a file of nothing but
/// line ends costs no more than a full one.
const MAX_LINES: usize = 2 * MAX_ACCOUNTS;
/// The longest line: a 10 digit user ID, four words of 8 letters, 4 spaces.
const MAX_LINE: usize = 10 + 4 * 8 + 4;
/// How long a change waits for another's hold on the file.
pub const HOLD_WAIT: Duration = Duration::from_secs(2);
/// A new phrase must differ from the one it replaces; a draw that does not
/// is made again this many times at most.
const REDRAWS: usize = 8;
/// What `rotate` says when the draws were all the old phrase: not met but by
/// a random source that has stopped.
const SAME_AGAIN: &str = "the random source gave the same phrase again";

/// What the file holds: each account's phrase, and how many lines were not
/// a whole account's and were left out.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    pub accounts: BTreeMap<u32, String>,
    pub dropped: usize,
}

/// One line as the file holds it: the account and its four words, read only
/// if it is exactly that.
fn parse_line(line: &str) -> Option<(u32, String)> {
    if line.len() > MAX_LINE {
        return None;
    }
    let (id, words) = line.split_once(' ')?;
    let digits = !id.is_empty() && id.len() <= 10 && id.bytes().all(|b| b.is_ascii_digit()) && (id == "0" || !id.starts_with('0'));
    let uid: u32 = if digits { id.parse().ok()? } else { return None };
    (is_account(uid) && is_phrase(words)).then(|| (uid, words.to_owned()))
}

/// The file's text, taken a line at a time. Work is bounded by the lines
/// looked at ([`MAX_LINES`]) and each line's length, whatever the text.
pub fn parse(text: &str) -> Parsed {
    let mut parsed = Parsed::default();
    if text.is_empty() {
        return parsed;
    }
    // The end of the last line is no line of its own.
    let body = text.strip_suffix('\n').unwrap_or(text);
    for (n, line) in body.split('\n').enumerate() {
        if n >= MAX_LINES {
            parsed.dropped += 1;
            break;
        }
        match parse_line(line) {
            Some((uid, words)) if !parsed.accounts.contains_key(&uid) && parsed.accounts.len() < MAX_ACCOUNTS => {
                parsed.accounts.insert(uid, words);
            }
            _ => parsed.dropped += 1,
        }
    }
    parsed
}

/// The text of a file holding `accounts`.
pub fn format(accounts: &BTreeMap<u32, String>) -> String {
    accounts.iter().map(|(uid, words)| format!("{uid} {words}\n")).collect()
}

/// What makes the file and the folders above it trusted.
#[derive(Clone, Copy, Debug)]
pub struct Judge {
    /// The user the file must belong to.
    owner: u32,
    /// Whether the folders above it must be root's and writable by no one
    /// else.
    folders: bool,
}

impl Judge {
    /// What guardd and root's `guard` hold the file to.
    pub const ROOT: Judge = Judge { owner: 0, folders: true };

    /// The file belongs to this process's own user, and the folders above it
    /// are not judged: for host tests, which cannot make a file of root's.
    pub fn this_user() -> Judge {
        // SAFETY: geteuid has no preconditions.
        Judge { owner: unsafe { libc::geteuid() }, folders: false }
    }

    /// The file is the owner's alone and mode 600, whatever else it is.
    fn file(&self, o: Owner) -> Result<(), String> {
        if o.uid != self.owner || o.mode & 0o7777 != 0o600 {
            return Err(format!("the file is owned by uid {} with mode {:o}; it must be uid {}'s, mode 600", o.uid, o.mode & 0o7777, self.owner));
        }
        Ok(())
    }

    /// Every folder above it is root's and no one else can write it.
    fn folders(&self, folders: &[Owner]) -> Result<(), String> {
        if !self.folders {
            return Ok(());
        }
        trust::trusted(Owner { uid: 0, mode: 0o100_600 }, folders)
    }
}

/// What the file is as found.
enum State {
    Absent,
    Kept(Parsed),
    /// There, but not what it should be.
    Bad,
}

/// A hold on the file, released when dropped.
struct Hold {
    _file: fs::File,
}

/// The phrases' file, and the one hold on it.
pub struct Store {
    path: PathBuf,
    judge: Judge,
    wait: Duration,
    /// So that two of this process's threads do not wait on each other's hold
    /// on the file, which only separates processes.
    here: Mutex<()>,
}

impl Store {
    pub fn new(path: impl Into<PathBuf>, judge: Judge) -> Store {
        Store { path: path.into(), judge, wait: HOLD_WAIT, here: Mutex::new(()) }
    }

    /// The same, giving up on another's hold after `wait`.
    pub fn waiting(mut self, wait: Duration) -> Store {
        self.wait = wait;
        self
    }

    /// The file's real path, if the folders above it are trusted; else why
    /// nothing may be read or written there.
    fn place(&self) -> Result<PathBuf, String> {
        let (real, folders) = trust::real_folders(&self.path)?;
        self.judge.folders(&folders)?;
        Ok(real)
    }

    /// The file at `real` as it is, or why it cannot be read at all.
    fn state(&self, real: &Path) -> Result<State, String> {
        let named = match fs::symlink_metadata(real) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(State::Absent),
            Err(e) => return Err(format!("{}: {e}", real.display())),
        };
        // Not a link, nor a folder, nor anything but a file.
        if !named.is_file() {
            return Ok(State::Bad);
        }
        let (file, _) = trust::open_regular(real)?;
        let meta = file.metadata().map_err(|e| e.to_string())?;
        if self.judge.file(Owner { uid: meta.uid(), mode: meta.mode() }).is_err() {
            return Ok(State::Bad);
        }
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        if bytes.len() as u64 > MAX_BYTES {
            return Ok(State::Bad);
        }
        match String::from_utf8(bytes) {
            Ok(text) => Ok(State::Kept(parse(&text))),
            Err(_) => Ok(State::Bad),
        }
    }

    /// The accounts the file holds now, none if it is absent or bad.
    fn accounts(&self, real: &Path) -> Result<BTreeMap<u32, String>, String> {
        Ok(match self.state(real)? {
            State::Kept(kept) => kept.accounts,
            State::Absent | State::Bad => BTreeMap::new(),
        })
    }

    /// The hold that keeps another process's change from being lost under
    /// this one, waited for at most `wait`.
    fn hold(&self, real: &Path) -> Result<Hold, String> {
        let dir = real.parent().ok_or("the phrase file has no folder")?;
        let lock = dir.join(".phrases.lock");
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock)
            .map_err(|e| format!("cannot open {}: {e}", lock.display()))?;
        let until = Instant::now() + self.wait;
        loop {
            // SAFETY: flock on a descriptor `file` owns and keeps open.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(Hold { _file: file });
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::WouldBlock && e.kind() != io::ErrorKind::Interrupted {
                return Err(format!("cannot lock {}: {e}", lock.display()));
            }
            if Instant::now() >= until {
                return Err("another change to the phrases is under way; ask again in a moment".into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// The file written whole, as a new file renamed over the old, so a
    /// reader sees one or the other and a link at the path is replaced,
    /// never followed.
    fn write(&self, real: &Path, accounts: &BTreeMap<u32, String>) -> Result<(), String> {
        static MADE: AtomicU32 = AtomicU32::new(0);
        let dir = real.parent().ok_or("the phrase file has no folder")?;
        let tmp = dir.join(format!(".phrases.{}.{}", std::process::id(), MADE.fetch_add(1, Ordering::Relaxed)));
        trust::replace(real, &tmp, format(accounts).as_bytes(), 0o600).map_err(|e| format!("cannot write {}: {e}", real.display()))
    }

    /// `uid`'s phrase, made from `rng` if it has none.
    pub fn phrase_with(&self, uid: u32, rng: &mut dyn Random) -> Result<Words, String> {
        if !is_account(uid) {
            return Err(NOT_AN_ACCOUNT.into());
        }
        let _here = self.here.lock().unwrap_or_else(PoisonError::into_inner);
        let real = self.place()?;
        if let State::Kept(kept) = self.state(&real)?
            && let Some(words) = kept.accounts.get(&uid)
        {
            return Ok(Words::new(words.clone()));
        }
        let _held = self.hold(&real)?;
        let mut accounts = self.accounts(&real)?;
        if let Some(words) = accounts.get(&uid) {
            return Ok(Words::new(words.clone()));
        }
        if accounts.len() >= MAX_ACCOUNTS {
            return Err(too_many());
        }
        let words = drawn(rng)?;
        accounts.insert(uid, words.clone());
        self.write(&real, &accounts)?;
        Ok(Words::new(words))
    }

    /// `uid`'s phrase replaced by a new one, which differs from the old, and
    /// the new one.
    pub fn rotate_with(&self, uid: u32, rng: &mut dyn Random) -> Result<Words, String> {
        if !is_account(uid) {
            return Err(NOT_AN_ACCOUNT.into());
        }
        let _here = self.here.lock().unwrap_or_else(PoisonError::into_inner);
        let real = self.place()?;
        let _held = self.hold(&real)?;
        let mut accounts = self.accounts(&real)?;
        if accounts.len() >= MAX_ACCOUNTS && !accounts.contains_key(&uid) {
            return Err(too_many());
        }
        let old = accounts.get(&uid).cloned();
        let mut words = drawn(rng)?;
        for _ in 0..REDRAWS {
            if old.as_deref() != Some(words.as_str()) {
                break;
            }
            words = drawn(rng)?;
        }
        if old.as_deref() == Some(words.as_str()) {
            return Err(SAME_AGAIN.into());
        }
        accounts.insert(uid, words.clone());
        self.write(&real, &accounts)?;
        Ok(Words::new(words))
    }
}

fn too_many() -> String {
    format!("guardd keeps phrases for at most {MAX_ACCOUNTS} accounts")
}

fn drawn(rng: &mut dyn Random) -> Result<String, String> {
    draw(rng).map_err(|e| format!("cannot draw a phrase: {e}"))
}

impl Source for Store {
    fn phrase_of(&self, uid: u32) -> Result<Words, String> {
        self.phrase_with(uid, &mut super::OsRandom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use crate::phrase::{FIRST_ACCOUNT, WORDS, is_phrase, tests::Numbers};
    use std::os::unix::fs::symlink;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("guard-phrases-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn store(dir: &Path) -> Store {
        Store::new(dir.join("phrases"), Judge::this_user())
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().mode() & 0o7777
    }

    /// Numbers that make a phrase of their own: the same four words every
    /// time for the same `n`, another's for another.
    fn nth(n: u32) -> Numbers {
        Numbers(vec![n, n + 1, n + 2, n + 3])
    }

    /// A source that gives the same numbers over and over.
    struct Cycle(Vec<u32>, usize);

    impl Random for Cycle {
        fn fill(&mut self, buf: &mut [u8]) -> io::Result<()> {
            buf.copy_from_slice(&self.0[self.1 % self.0.len()].to_le_bytes());
            self.1 += 1;
            Ok(())
        }
    }

    /// How a test makes the file bad.
    type Make<'a> = Box<dyn Fn() + 'a>;

    fn uid(n: u32) -> u32 {
        FIRST_ACCOUNT + n
    }

    fn line(n: u32, phrase_n: usize) -> String {
        let phrase = (phrase_n..phrase_n + 4).map(|i| WORDS[i]).collect::<Vec<_>>().join(" ");
        format!("{} {phrase}\n", uid(n))
    }

    #[test]
    fn a_phrase_is_made_at_the_first_ask_kept_and_the_same_at_every_ask() {
        let d = dir("first");
        let s = store(&d);
        let first = s.phrase_with(uid(0), &mut nth(10)).unwrap();
        assert!(is_phrase(first.as_str()));
        let text = fs::read_to_string(d.join("phrases")).unwrap();
        assert_eq!(text, format!("{} {}\n", uid(0), first.as_str()));
        assert_eq!(mode(&d.join("phrases")), 0o600);
        // Asked again, with other numbers that would make another, it is the same.
        assert_eq!(s.phrase_with(uid(0), &mut nth(500)).unwrap(), first);
        // And by a new store of the same file, as after a restart.
        assert_eq!(store(&d).phrase_with(uid(0), &mut nth(900)).unwrap(), first);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn each_account_has_a_phrase_of_its_own_and_asking_changes_no_other() {
        let d = dir("each");
        let s = store(&d);
        let a = s.phrase_with(uid(0), &mut nth(10)).unwrap();
        let b = s.phrase_with(uid(1), &mut nth(20)).unwrap();
        let root = s.phrase_with(0, &mut nth(30)).unwrap();
        assert!(a != b && b != root && a != root);
        assert_eq!(s.phrase_with(uid(0), &mut nth(0)).unwrap(), a);
        assert_eq!(s.phrase_with(uid(1), &mut nth(0)).unwrap(), b);
        assert_eq!(fs::read_to_string(d.join("phrases")).unwrap().lines().count(), 3);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn nothing_is_made_for_a_user_that_is_no_account() {
        let d = dir("service");
        let s = store(&d);
        for service in [1, 70, FIRST_ACCOUNT - 1, 65534, u32::MAX] {
            assert_eq!(s.phrase_with(service, &mut nth(1)), Err(NOT_AN_ACCOUNT.to_owned()), "{service}");
            assert_eq!(s.rotate_with(service, &mut nth(1)), Err(NOT_AN_ACCOUNT.to_owned()), "{service}");
        }
        assert!(!d.join("phrases").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_rotation_gives_a_different_phrase_that_is_then_kept_and_changes_no_other() {
        let d = dir("rotate");
        let s = store(&d);
        let old = s.phrase_with(uid(0), &mut nth(10)).unwrap();
        let other = s.phrase_with(uid(1), &mut nth(20)).unwrap();
        let new = s.rotate_with(uid(0), &mut nth(40)).unwrap();
        assert_ne!(old, new);
        assert!(is_phrase(new.as_str()));
        assert_eq!(s.phrase_with(uid(0), &mut nth(0)).unwrap(), new);
        assert_eq!(s.phrase_with(uid(1), &mut nth(0)).unwrap(), other);
        assert_eq!(mode(&d.join("phrases")), 0o600);
        // A draw that is the old phrase is drawn again.
        let same_then_new = Numbers(vec![40, 41, 42, 43, 70, 71, 72, 73]);
        let again = s.rotate_with(uid(0), &mut { same_then_new }).unwrap();
        assert!(again != new && is_phrase(again.as_str()));
        // A source that only ever gives the phrase it replaces is an error, with the phrase kept.
        let stuck = s.rotate_with(uid(0), &mut Cycle(vec![70, 71, 72, 73], 0));
        assert_eq!(stuck, Err(SAME_AGAIN.to_owned()));
        assert_eq!(s.phrase_with(uid(0), &mut nth(0)).unwrap(), again);
        // An account with none is given one by a rotation.
        let fresh = s.rotate_with(uid(2), &mut nth(60)).unwrap();
        assert_eq!(s.phrase_with(uid(2), &mut nth(0)).unwrap(), fresh);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_file_is_taken_a_line_at_a_time_and_only_whole_lines_of_accounts_are_kept() {
        let good = line(0, 0);
        let p = parse(&good);
        assert_eq!((p.accounts.len(), p.dropped), (1, 0));
        assert_eq!(p.accounts[&uid(0)], good.trim_end().split_once(' ').unwrap().1);
        let phrase = good.trim_end().split_once(' ').unwrap().1.to_owned();
        let w = |n: usize| WORDS[n];
        let bad = [
            String::new(),
            "501".to_owned(),
            format!("{} {}", uid(0), phrase.rsplit_once(' ').unwrap().0),
            format!("{} {phrase} {}", uid(0), w(9)),
            format!("{}  {phrase}", uid(0)),
            format!(" {} {phrase}", uid(0)),
            format!("0{} {phrase}", uid(0)),
            format!("+{} {phrase}", uid(0)),
            format!("{} {phrase}", u64::from(u32::MAX) + 1),
            format!("-1 {phrase}"),
            format!("{} {phrase}\r", uid(0)),
            format!("{} {}", uid(0), phrase.to_uppercase()),
            format!("{} one two three four", uid(0)),
            // A service's account, which nothing is kept for.
            format!("70 {phrase}"),
            format!("1 {phrase}"),
        ];
        for b in &bad {
            let p = parse(&format!("{b}\n"));
            assert!(p.accounts.is_empty(), "{b:?}");
            assert_eq!(p.dropped, 1, "{b:?}");
        }
        // A bad line among good ones takes only itself; the first line of an account holds.
        let text = format!("{}{}{}{}", line(0, 0), "garbage\n", line(1, 4), line(0, 8));
        let p = parse(&text);
        assert_eq!(p.accounts.keys().copied().collect::<Vec<_>>(), [uid(0), uid(1)]);
        assert_eq!(p.accounts[&uid(0)], phrase);
        assert_eq!(p.dropped, 2);
        // The end of the last line is no line, nor is a missing one a fault.
        assert_eq!(parse(&good).dropped, 0);
        assert_eq!(parse("").accounts.len(), 0);
        assert_eq!(parse("").dropped, 0);
        assert_eq!(parse("\n").dropped, 1);
        // What is written reads back.
        let accounts: BTreeMap<u32, String> = [(uid(3), phrase.clone()), (0, phrase)].into();
        assert_eq!(parse(&format(&accounts)), Parsed { accounts, dropped: 0 });
    }

    #[test]
    fn no_more_lines_or_accounts_are_taken_than_the_bounds_say() {
        let many: String = (0..MAX_ACCOUNTS as u32 + 20).map(|n| format!("{} {}\n", uid(n), WORDS[..4].join(" "))).collect();
        let p = parse(&many);
        assert_eq!(p.accounts.len(), MAX_ACCOUNTS);
        assert_eq!(p.dropped, 20);
        assert!(format(&p.accounts).len() as u64 <= MAX_BYTES, "a full file fits what is read");
        // However many lines, only so many are looked at.
        let lines = "x\n".repeat(100_000);
        let p = parse(&lines);
        assert_eq!(p.dropped, MAX_LINES + 1);
        assert_eq!(parse(&"\n".repeat(100_000)).dropped, MAX_LINES + 1);
    }

    /// A megabyte of any shape is read in no time and never held past the
    /// bound: by the file's reader, which stops at the bound, and by the
    /// parser, which stops at its lines.
    #[test]
    fn hostile_text_is_bounded_in_time_and_memory() {
        let megabyte = [
            "x\n".repeat(1 << 19),
            "\n".repeat(1 << 20),
            "9".repeat(1 << 20),
            format!("{} {}\n", uid(0), "a".repeat(1 << 20)),
            format!("{}\n", "501 ".repeat(1 << 18)),
            line(0, 0).repeat(1 << 15),
        ];
        let started = Instant::now();
        for text in &megabyte {
            let p = parse(text);
            assert!(p.accounts.len() <= MAX_ACCOUNTS && p.dropped <= MAX_LINES + 1);
        }
        assert!(started.elapsed() < Duration::from_millis(200), "{:?}", started.elapsed());
        let d = dir("hostile");
        for text in &megabyte {
            fs::write(d.join("phrases"), text).unwrap();
            fs::set_permissions(d.join("phrases"), fs::Permissions::from_mode(0o600)).unwrap();
            // Taken as bad if past the bound, and made again at an ask.
            let s = store(&d);
            let made = s.phrase_with(uid(0), &mut nth(5));
            assert!(made.is_ok(), "{made:?}");
            assert!(fs::metadata(d.join("phrases")).unwrap().len() <= MAX_BYTES);
        }
        let _ = fs::remove_dir_all(&d);
    }

    /// A file that is there but is not what it should be is made again, and
    /// none of its words is taken.
    #[test]
    fn a_bad_file_is_made_again_and_never_read_as_words() {
        let d = dir("bad");
        let path = d.join("phrases");
        let held = line(0, 0);
        let s = store(&d);
        // Any mode but 600: its words may have been read.
        for bad_mode in [0o644, 0o640, 0o604, 0o700, 0o400, 0o666] {
            fs::write(&path, &held).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(bad_mode)).unwrap();
            let made = s.phrase_with(uid(0), &mut nth(300)).unwrap();
            assert_ne!(format!("{} {}\n", uid(0), made.as_str()), held, "{bad_mode:o}");
            assert_eq!(mode(&path), 0o600, "{bad_mode:o}");
        }
        // Not text, too long, a link, a folder.
        let cases: [(&str, Make); 3] = [
            ("not text", Box::new(|| fs::write(&path, b"\xff\xfe\x00").unwrap())),
            ("too long", Box::new(|| fs::write(&path, format!("{held}{}", "#".repeat(MAX_BYTES as usize))).unwrap())),
            ("a link", Box::new(|| {
                let _ = fs::remove_file(&path);
                fs::write(d.join("target"), &held).unwrap();
                symlink(d.join("target"), &path).unwrap();
            })),
        ];
        for (name, make) in cases {
            let _ = fs::remove_file(&path);
            make();
            if name != "a link" {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            }
            let made = s.phrase_with(uid(0), &mut nth(400)).unwrap();
            assert_ne!(format!("{} {}\n", uid(0), made.as_str()), held, "{name}");
            assert_eq!(mode(&path), 0o600, "{name}");
            assert!(fs::symlink_metadata(&path).unwrap().is_file(), "{name}: a file now, not a link");
            assert_eq!(fs::read_to_string(&path).unwrap(), format!("{} {}\n", uid(0), made.as_str()), "{name}");
        }
        // The file a link pointed at is as it was.
        assert_eq!(fs::read_to_string(d.join("target")).unwrap(), held);
        // A folder where the file should be is not made again: it cannot be replaced.
        let _ = fs::remove_file(&path);
        fs::create_dir(&path).unwrap();
        assert!(s.phrase_with(uid(0), &mut nth(500)).is_err());
        assert!(path.is_dir());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_bad_line_is_left_out_and_the_good_ones_kept() {
        let d = dir("lines");
        let path = d.join("phrases");
        let s = store(&d);
        fs::write(&path, format!("{}garbage\n{}", line(0, 0), line(1, 4))).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        // Asked for what it holds, nothing is rewritten.
        let a = s.phrase_with(uid(0), &mut nth(300)).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 3);
        // Asked for a new account's, it is written clean with the others kept.
        let c = s.phrase_with(uid(2), &mut nth(300)).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 3, "{text}");
        assert!(!text.contains("garbage"));
        assert_eq!(s.phrase_with(uid(0), &mut nth(0)).unwrap(), a);
        assert_ne!(a, c);
        assert_eq!(parse(&text).dropped, 0);
        let _ = fs::remove_dir_all(&d);
    }

    /// A file that cannot be opened is its account's still: refused, never
    /// made again.
    #[test]
    fn a_file_that_cannot_be_opened_is_refused_and_left_as_it_is() {
        // Root opens anything, so nothing is refused to it here.
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let d = dir("unreadable");
        let path = d.join("phrases");
        let s = store(&d);
        let made = s.phrase_with(uid(0), &mut nth(10)).unwrap();
        let before = fs::read_to_string(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        assert!(s.phrase_with(uid(0), &mut nth(900)).is_err());
        assert!(s.phrase_with(uid(1), &mut nth(900)).is_err());
        assert!(s.rotate_with(uid(0), &mut nth(900)).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
        assert_eq!(s.phrase_with(uid(0), &mut nth(0)).unwrap(), made);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn no_more_accounts_are_kept_than_the_bound() {
        let d = dir("full");
        let path = d.join("phrases");
        let s = store(&d);
        let full: String = (0..MAX_ACCOUNTS as u32).map(|n| format!("{} {}\n", uid(n), WORDS[..4].join(" "))).collect();
        fs::write(&path, &full).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let err = s.phrase_with(uid(MAX_ACCOUNTS as u32), &mut nth(5)).unwrap_err();
        assert!(err.contains("at most"), "{err}");
        assert!(s.rotate_with(uid(MAX_ACCOUNTS as u32), &mut nth(5)).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), full);
        // The accounts it holds are still served and rotated.
        assert!(s.phrase_with(uid(7), &mut nth(5)).is_ok());
        assert_ne!(s.rotate_with(uid(7), &mut nth(5)).unwrap().as_str(), WORDS[..4].join(" "));
        let _ = fs::remove_dir_all(&d);
    }

    /// Another process's hold on the file is waited for, a moment at most,
    /// and a change is never made under it.
    #[test]
    fn a_change_waits_for_another_holder_and_gives_up_after_its_wait() {
        let d = dir("hold");
        let s = store(&d).waiting(Duration::from_millis(150));
        fs::write(d.join(".phrases.lock"), "").unwrap();
        let other = fs::File::open(d.join(".phrases.lock")).unwrap();
        // SAFETY: flock on a descriptor `other` owns.
        assert_eq!(unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX) }, 0);
        let began = Instant::now();
        let err = s.phrase_with(uid(0), &mut nth(5)).unwrap_err();
        assert!(err.contains("under way"), "{err}");
        assert!(began.elapsed() >= Duration::from_millis(140) && began.elapsed() < Duration::from_secs(2), "{:?}", began.elapsed());
        assert!(s.rotate_with(uid(0), &mut nth(5)).is_err());
        assert!(!d.join("phrases").exists(), "nothing was written under the other's hold");
        drop(other);
        assert!(s.phrase_with(uid(0), &mut nth(5)).is_ok());
        // A phrase already kept is read with no hold at all.
        let other = fs::File::open(d.join(".phrases.lock")).unwrap();
        // SAFETY: flock on a descriptor `other` owns.
        assert_eq!(unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX) }, 0);
        assert!(s.phrase_with(uid(0), &mut nth(900)).is_ok());
        let _ = fs::remove_dir_all(&d);
    }

    /// Two stores, as two processes are, each making an account's phrase at
    /// once: neither loses the other's.
    #[test]
    fn changes_made_at_once_by_two_holders_are_none_of_them_lost() {
        let d = dir("race");
        let path = d.join("phrases");
        let ours: Vec<std::thread::JoinHandle<()>> = (0..2)
            .map(|who| {
                let (path, d) = (path.clone(), d.clone());
                std::thread::spawn(move || {
                    let s = Store::new(path, Judge::this_user());
                    for n in 0..40 {
                        let mine = uid(who * 100 + n);
                        s.phrase_with(mine, &mut nth(n * 4 + who)).unwrap();
                    }
                    let _ = d;
                })
            })
            .collect();
        for t in ours {
            t.join().unwrap();
        }
        let p = parse(&fs::read_to_string(&path).unwrap());
        assert_eq!((p.accounts.len(), p.dropped), (80, 0));
        let _ = fs::remove_dir_all(&d);
    }

    /// The folders above the file are judged as the guards file's are: a
    /// file made in a folder anyone but root owns is never read or made.
    #[test]
    fn a_folder_that_is_not_root_s_alone_is_refused_whole() {
        let d = dir("folders");
        let s = Store::new(d.join("phrases"), Judge::ROOT);
        let err = s.phrase_with(uid(0), &mut nth(5)).unwrap_err();
        assert!(err.contains("folder") || err.contains("owned by uid"), "{err}");
        assert!(s.rotate_with(uid(0), &mut nth(5)).is_err());
        assert!(!d.join("phrases").exists());
        assert!(fs::read_dir(&d).unwrap().next().is_none(), "no lock or temporary file was left");
        // A file already there is no more read for that.
        fs::write(d.join("phrases"), line(0, 0)).unwrap();
        fs::set_permissions(d.join("phrases"), fs::Permissions::from_mode(0o600)).unwrap();
        assert!(s.phrase_with(uid(0), &mut nth(5)).is_err());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn root_s_judge_wants_a_root_file_with_mode_600_and_folders_root_alone_can_write() {
        let root_file = Owner { uid: 0, mode: 0o100_600 };
        assert!(Judge::ROOT.file(root_file).is_ok());
        for bad in [Owner { uid: 501, mode: 0o100_600 }, Owner { uid: 0, mode: 0o100_644 }, Owner { uid: 0, mode: 0o100_640 }, Owner { uid: 0, mode: 0o100_660 }, Owner { uid: 0, mode: 0o100_700 }, Owner { uid: 0, mode: 0o100_400 }, Owner { uid: 0, mode: 0o104_600 }] {
            assert!(Judge::ROOT.file(bad).is_err(), "{bad:?}");
        }
        let folder = Owner { uid: 0, mode: 0o40_755 };
        assert!(Judge::ROOT.folders(&[folder, folder]).is_ok());
        for bad in [Owner { uid: 501, mode: 0o40_755 }, Owner { uid: 0, mode: 0o40_775 }, Owner { uid: 0, mode: 0o40_757 }, Owner { uid: 0, mode: 0o41_777 }] {
            assert!(Judge::ROOT.folders(&[folder, bad]).is_err(), "{bad:?}");
        }
        assert!(Judge::ROOT.folders(&[]).is_err(), "no folder judged is none trusted");
        // The test judge asks only that the file be the running user's, mode 600.
        let me = Judge::this_user();
        assert!(me.folders(&[Owner { uid: 501, mode: 0o40_777 }]).is_ok());
        assert!(me.file(Owner { uid: me.owner, mode: 0o100_600 }).is_ok());
        assert!(me.file(Owner { uid: me.owner, mode: 0o100_640 }).is_err());
        assert!(me.file(Owner { uid: me.owner + 1, mode: 0o100_600 }).is_err());
    }

    /// The temporary file is named as Guard's own protections know it, and
    /// none is left.
    #[test]
    fn a_change_leaves_only_the_file_and_the_hold_and_names_its_temporary_file_as_guards_rule_does() {
        let d = dir("names");
        let s = store(&d);
        s.phrase_with(uid(0), &mut nth(5)).unwrap();
        s.rotate_with(uid(0), &mut nth(50)).unwrap();
        let mut names: Vec<String> = fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, [".phrases.lock", "phrases"]);
        assert_eq!(mode(&d.join(".phrases.lock")), 0o600);
        // A write that cannot be finished leaves nothing behind.
        fs::remove_file(d.join("phrases")).unwrap();
        fs::create_dir(d.join("phrases")).unwrap();
        assert!(s.phrase_with(uid(0), &mut nth(5)).is_err());
        let left: Vec<String> = fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with(".phrases.") && n != ".phrases.lock").collect();
        assert!(left.is_empty(), "{left:?}");
        let _ = fs::remove_dir_all(&d);
    }

    /// The `Source` a daemon serves from gives the phrase an ask makes, and a
    /// refusal that carries no words.
    #[test]
    fn as_a_source_the_store_gives_the_phrase_or_says_why_not_without_words() {
        let d = dir("source");
        let s = store(&d);
        let given = Source::phrase_of(&s, uid(0)).unwrap();
        assert!(is_phrase(given.as_str()));
        assert_eq!(Source::phrase_of(&s, uid(0)).unwrap(), given);
        assert_eq!(Source::phrase_of(&s, 70), Err(NOT_AN_ACCOUNT.to_owned()));
        let refused = Store::new(d.join("phrases"), Judge::ROOT);
        let err = Source::phrase_of(&refused, uid(0)).unwrap_err();
        assert!(!err.contains(given.as_str()), "{err}");
        let _ = fs::remove_dir_all(&d);
    }
}
