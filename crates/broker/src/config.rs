//! `guard-broker`'s configuration, `control::paths::BROKER_CONFIG`: the
//! installed `guard-cred`'s code directory hash, the one helper it serves.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use serde::Deserialize;

/// The most of the file read.
pub const MAX_BYTES: u64 = 4096;

/// What the configuration file gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Config {
    /// The helper's code directory hash.
    Helper([u8; 20]),
    Absent,
    /// There, but a link, not root's alone, or unreadable.
    Untrusted,
    /// Trusted, but not this file's shape, or an all-zero hash.
    Malformed,
}

impl Config {
    pub fn helper_cdhash(self) -> Option<[u8; 20]> {
        match self {
            Config::Helper(h) => Some(h),
            _ => None,
        }
    }
}

/// The configuration as it stands now: read again when its file or a folder
/// above it changes, and judged each time as at the start.
pub struct Current {
    path: PathBuf,
    read: fn(&Path) -> Config,
    state: Mutex<State>,
}

struct State {
    /// What the file was when last read ([`control::trust::fingerprint`]).
    seen: Option<Vec<u64>>,
    last: Config,
    helper: Option<[u8; 20]>,
}

/// A reading that differs from the last, to be said once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Changed {
    pub to: Config,
    /// Whether the last good configuration stays in use.
    pub kept: bool,
}

impl Current {
    /// Read `path` now.
    pub fn start(path: PathBuf) -> (Current, Config) {
        Current::start_with(path, read)
    }

    fn start_with(path: PathBuf, read: fn(&Path) -> Config) -> (Current, Config) {
        // Taken before the read, so a change during it is read again.
        let seen = control::trust::fingerprint(&path);
        let last = read(&path);
        (Current { path, read, state: Mutex::new(State { seen, last, helper: last.helper_cdhash() }) }, last)
    }

    /// The helper to serve now, and what changed if the file was read again.
    /// A file that is wrong keeps the last good one; a file taken away names
    /// no helper, so nobody is served.
    pub fn helper(&self) -> (Option<[u8; 20]>, Option<Changed>) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let seen = control::trust::fingerprint(&self.path);
        if seen == s.seen {
            return (s.helper, None);
        }
        s.seen = seen;
        let now = (self.read)(&self.path);
        if matches!(now, Config::Helper(_) | Config::Absent) {
            s.helper = now.helper_cdhash();
        }
        let changed = (now != s.last).then(|| Changed { to: now, kept: now.helper_cdhash().is_none() && s.helper.is_some() });
        s.last = now;
        (s.helper, changed)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    version: u32,
    helper_cdhash: String,
}

/// The helper's hash from the file's text: version 1 and exactly 40 hex
/// digits, not all zero.
pub fn parse(text: &str) -> Option<[u8; 20]> {
    let f: File = serde_json::from_str(text).ok()?;
    if f.version != 1 || f.helper_cdhash.len() != 40 {
        return None;
    }
    let digit = |b: u8| char::from(b).to_digit(16);
    let mut hash = [0u8; 20];
    for (byte, pair) in hash.iter_mut().zip(f.helper_cdhash.as_bytes().chunks(2)) {
        *byte = u8::try_from((digit(pair[0])? << 4) | digit(pair[1])?).ok()?;
    }
    (hash != [0; 20]).then_some(hash)
}

/// The configuration at `path`, read only if root alone can have written it.
pub fn read(path: &Path) -> Config {
    if matches!(std::fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
        return Config::Absent;
    }
    match control::trust::read_trusted(path, MAX_BYTES) {
        Ok(text) => parse(&text).map_or(Config::Malformed, Config::Helper),
        Err(_) => Config::Untrusted,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "0123456789abcdef0123456789ABCDEF01234567";

    #[test]
    fn only_version_1_with_a_40_digit_hash_that_is_not_all_zero_is_read() {
        let want = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67];
        assert_eq!(parse(&format!(r#"{{"version":1,"helper_cdhash":"{HASH}"}}"#)), Some(want));
        assert_eq!(parse(&format!("{{ \"helper_cdhash\" : \"{HASH}\", \"version\" : 1 }}\n")), Some(want));
        for bad in [
            format!(r#"{{"version":1,"helper_cdhash":"{}"}}"#, "0".repeat(40)),
            format!(r#"{{"version":2,"helper_cdhash":"{HASH}"}}"#),
            format!(r#"{{"version":1,"helper_cdhash":"{HASH}","extra":true}}"#),
            format!(r#"{{"version":1,"helper_cdhash":"{}"}}"#, &HASH[..39]),
            format!(r#"{{"version":1,"helper_cdhash":"{HASH}0"}}"#),
            format!(r#"{{"version":1,"helper_cdhash":"{}g"}}"#, &HASH[..39]),
            format!(r#"{{"version":1,"helper_cdhash":"{}é"}}"#, &HASH[..38]),
            format!(r#"{{"helper_cdhash":"{HASH}"}}"#),
            r#"{"version":1}"#.to_owned(),
            r#"{"version":1,"helper_cdhash":null}"#.to_owned(),
            String::new(),
            "not json".to_owned(),
        ] {
            assert_eq!(parse(&bad), None, "{bad}");
        }
    }

    /// [`read`], but for who may have written the file, which only root can
    /// satisfy: a file writable by its group stands in for an untrusted one.
    fn read_mine(path: &Path) -> Config {
        use std::os::unix::fs::PermissionsExt;
        let Ok(text) = std::fs::read_to_string(path) else { return Config::Absent };
        if std::fs::metadata(path).unwrap().permissions().mode() & 0o020 != 0 {
            return Config::Untrusted;
        }
        parse(&text).map_or(Config::Malformed, Config::Helper)
    }

    #[test]
    fn a_configuration_changed_while_running_is_read_again_and_a_wrong_one_keeps_the_last_good() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("gbrk-current-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("broker.json");
        let put = |text: &str| {
            let new = dir.join("new");
            std::fs::write(&new, text).unwrap();
            std::fs::rename(&new, &path).unwrap();
        };
        let naming = |digits: &str| format!(r#"{{"version":1,"helper_cdhash":"{}"}}"#, digits.repeat(20));
        let mode = |m: u32| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m)).unwrap();

        let (c, at_start) = Current::start_with(path.clone(), read_mine);
        assert_eq!(at_start, Config::Absent);
        assert_eq!(c.helper(), (None, None), "nothing changed");
        put("not json");
        assert_eq!(c.helper(), (None, Some(Changed { to: Config::Malformed, kept: false })), "no good one to keep");

        put(&naming("01"));
        let (one, two) = ([1; 20], [2; 20]);
        assert_eq!(c.helper(), (Some(one), Some(Changed { to: Config::Helper(one), kept: false })), "put right while running");
        assert_eq!(c.helper(), (Some(one), None));

        put(r#"{"version":1}"#);
        assert_eq!(c.helper(), (Some(one), Some(Changed { to: Config::Malformed, kept: true })));
        assert_eq!(c.helper(), (Some(one), None), "said once");
        put("still not json");
        assert_eq!(c.helper(), (Some(one), None), "and not again for the same fault");

        put(&naming("02"));
        assert_eq!(c.helper(), (Some(two), Some(Changed { to: Config::Helper(two), kept: false })));
        mode(0o664);
        assert_eq!(c.helper(), (Some(two), Some(Changed { to: Config::Untrusted, kept: true })), "a change of mode alone");
        mode(0o644);
        assert_eq!(c.helper(), (Some(two), Some(Changed { to: Config::Helper(two), kept: false })));

        std::fs::remove_file(&path).unwrap();
        assert_eq!(c.helper(), (None, Some(Changed { to: Config::Absent, kept: false })), "taken away, so nobody is served");
        put("not json");
        assert_eq!(c.helper().0, None, "nor by what was good before that");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A change made while the file is read is not taken for what was read.
    #[test]
    fn a_file_changed_during_its_reading_is_read_again() {
        /// Puts `next`, where there is one, in the file's place once read.
        fn changed_during(path: &Path) -> Config {
            let c = read_mine(path);
            let _ = std::fs::rename(path.with_extension("next"), path);
            c
        }
        let dir = std::env::temp_dir().join(format!("gbrk-during-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("broker.json");
        let put = |at: &Path, digits: &str| std::fs::write(at, format!(r#"{{"version":1,"helper_cdhash":"{}"}}"#, digits.repeat(20))).unwrap();

        put(&path, "01");
        put(&path.with_extension("next"), "02");
        let (c, at_start) = Current::start_with(path.clone(), changed_during);
        assert_eq!(at_start, Config::Helper([1; 20]));
        assert_eq!(c.helper().0, Some([2; 20]), "changed during the first reading");

        put(&path.with_extension("next"), "04");
        std::fs::remove_file(&path).unwrap();
        put(&path, "03");
        assert_eq!(c.helper().0, Some([3; 20]));
        assert_eq!(c.helper().0, Some([4; 20]), "changed during a later one");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The real reader judges a file read again as it judges one at the start.
    #[test]
    fn a_file_read_again_is_held_to_the_same_trust() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = std::env::temp_dir().join(format!("gbrk-again-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("broker.json");
        let (c, at_start) = Current::start(path.clone());
        std::fs::write(&path, format!(r#"{{"version":1,"helper_cdhash":"{HASH}"}}"#)).unwrap();
        let again = c.helper();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!((at_start, again), (Config::Absent, (None, Some(Changed { to: Config::Untrusted, kept: false }))));
    }

    #[test]
    fn a_missing_file_is_absent_and_one_this_account_wrote_is_untrusted() {
        let dir = std::env::temp_dir().join(format!("gbrk-config-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("broker.json");
        assert_eq!(read(&path), Config::Absent);
        assert_eq!(read(&dir.join("no-folder").join("broker.json")), Config::Absent);
        std::fs::write(&path, format!(r#"{{"version":1,"helper_cdhash":"{HASH}"}}"#)).unwrap();
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        let read_back = read(&path);
        let _ = std::fs::remove_dir_all(&dir);
        if !root {
            assert_eq!(read_back, Config::Untrusted);
        }
        assert_eq!(Config::Untrusted.helper_cdhash(), None);
        assert_eq!(Config::Absent.helper_cdhash(), None);
        assert_eq!(Config::Malformed.helper_cdhash(), None);
    }
}
