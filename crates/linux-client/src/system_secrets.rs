//! R-101 as the daemon holds it: the system's folders that hold secrets and
//! were there at the last pass, which of them a limit cut, the setting, and
//! the decoy files a check names as keys.
//!
//! What the walk found is kept here, apart from the index, because the walks
//! of the start, the rescan and a home on a share run on three threads that
//! share nothing else but the index, and the status reads the last pass
//! whichever thread made it. The state is behind one lock, held for a copy.

use std::os::unix::fs::MetadataExt;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use control::protocol::LinuxSystem;
use policy::footholds::Setting;

use crate::marks::Found;
use crate::shares::Guard;

#[derive(Debug)]
struct State {
    setting: Setting,
    present: Vec<String>,
    cut: Vec<String>,
    /// The lines about a cut not yet said, at most one for each root.
    lines: Vec<String>,
    /// When a line was last made about each root's cut.
    said: Vec<(String, Instant)>,
}

static STATE: Mutex<State> = Mutex::new(State { setting: Setting::Refused, present: Vec::new(), cut: Vec::new(), lines: Vec::new(), said: Vec::new() });

/// How long after a line about a root's cut another may be made of it, so
/// that a root session that pads a folder and clears it again cannot fill the
/// journal.
pub const CUT_SAID_EVERY: Duration = Duration::from_secs(3600);

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Record the setting the daemon runs with.
pub fn begin(setting: Setting) {
    state().setting = setting;
}

/// Each of the system's folders that holds secrets, that is here and lies on
/// no share: the folders the walk enters. A folder that is not there is not
/// walked, so that no mark is tried on it.
pub fn roots_here(guard: &Guard) -> Vec<String> {
    policy::system::ROOTS
        .iter()
        .filter(|p| guard.allows(p) && !guard.leads_to_share(p) && std::path::Path::new(p).is_dir())
        .map(|p| (*p).to_owned())
        .collect()
}

/// The roots this pass walks: one made since the last is added, one gone is
/// forgotten with its cut.
pub fn present(roots: &[String]) {
    let mut s = state();
    s.present = roots.to_vec();
    s.cut.retain(|c| roots.contains(c));
}

/// Note what the walk of `root` found: a limit ended it early, or did not.
/// Any other path, a home among them, is no business of this rule's. A cut
/// that begins, not one that goes on, makes a line for the journal
/// ([`take_lines`]), at most one for each root in [`CUT_SAID_EVERY`].
pub fn note_walk(root: &str, found: &Found) {
    note_walk_at(root, found, Instant::now());
}

/// [`note_walk`] at `now`.
pub fn note_walk_at(root: &str, found: &Found, now: Instant) {
    if !policy::system::ROOTS.contains(&root) {
        return;
    }
    let mut s = state();
    let was_cut = s.cut.iter().any(|c| c == root);
    s.cut.retain(|c| c != root);
    if !found.cut {
        return;
    }
    s.cut.push(root.to_owned());
    let due = s.said.iter().find(|(r, _)| r == root).is_none_or(|(_, at)| now.saturating_duration_since(*at) >= CUT_SAID_EVERY);
    if !was_cut && due {
        s.said.retain(|(r, _)| r != root);
        s.said.push((root.to_owned(), now));
        s.lines.push(cut_line(root));
    }
}

/// The journal's line when the walk of `root` is first cut: a root session
/// that pads a folder can keep new keys from being known by their inode, and
/// `guard status` alone said so.
pub fn cut_line(root: &str) -> String {
    format!(
        "R-101: the walk of {root} was cut by a limit (at most {} entries, {} folders and {} deep), so a key made past the cut is known by its name alone, not by its inode, until a walk of it is whole; guard status names the roots a limit cut",
        crate::marks::MAX_SYSTEM_ENTRIES,
        crate::marks::MAX_FOLDERS,
        crate::marks::MAX_DEPTH
    )
}

/// The lines about cuts that began since they were last taken, each once.
pub fn take_lines() -> Vec<String> {
    std::mem::take(&mut state().lines)
}

/// The device and inode of the file a check named as a key, if it is there
/// as a file: a folder, a missing file and a link that leads nowhere are
/// none. A link is followed, so the file it leads to is the one known.
pub fn decoy_key(path: &str) -> Option<(u64, u64)> {
    let meta = std::fs::metadata(path).ok().filter(|m| m.is_file())?;
    Some((meta.dev(), meta.ino()))
}

/// What a test place's name gives before its path: `accounts:` makes it one
/// of the password files' class, none makes it a key.
pub const ACCOUNTS_PREFIX: &str = "accounts:";

/// A test place as `--test-system-place` gave it: its path, and the class it
/// stands for.
fn decoy_class(place: &str) -> (&str, policy::Protected) {
    match place.strip_prefix(ACCOUNTS_PREFIX) {
        Some(path) => (path, policy::system::SYSTEM_ACCOUNTS),
        None => (place, policy::system::SYSTEM_KEYS),
    }
}

/// Each test place that is a file, noted as a key, or as a password file where
/// it is given as `accounts:PATH`, by its inode, with the identity it has
/// now; the paths noted are returned, for the marks of `--marks inodes`. A
/// folder, a missing file and a place noted before are left as they are.
pub fn note_decoys(
    places: &[String],
    index: &Mutex<policy::Index>,
    idents: &Mutex<std::collections::HashMap<(u64, u64), crate::notes::Ident>>,
    ident_at: impl Fn(&str, (u64, u64)) -> crate::notes::Ident,
) -> Vec<String> {
    let mut noted = Vec::new();
    for place in places {
        let (path, class) = decoy_class(place);
        let Some(key) = decoy_key(path) else { continue };
        index.lock().unwrap_or_else(PoisonError::into_inner).note(key.0, key.1, class, path);
        idents.lock().unwrap_or_else(PoisonError::into_inner).insert(key, ident_at(path, key));
        noted.push(path.to_owned());
    }
    noted
}

/// The journal's line at the start: the setting and what the walk found.
pub fn started_line(setting: Setting, roots: usize, files: usize) -> String {
    match setting {
        Setting::Off => "R-101 is off: the machine's own secrets are not judged".to_owned(),
        s => format!(
            "R-101 ({}): {roots} of the system's folders that hold the machine's own secrets walked, {files} files known by inode; a file on a tmpfs or in a folder made later is known by its name alone",
            s.name()
        ),
    }
}

/// What `guard status` says of R-101.
pub fn status() -> LinuxSystem {
    let s = state();
    LinuxSystem { setting: s.setting.name().to_owned(), walked: s.present.clone(), cut: s.cut.clone() }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The state is the process's, so one test at a time reads and changes it.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    fn found(cut: bool) -> Found {
        Found { cut, ..Found::default() }
    }

    #[test]
    fn the_status_says_the_setting_the_roots_walked_and_the_cut() {
        let _one = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
        begin(Setting::Told);
        present(&["/etc".to_owned(), "/var/lib/etcd".to_owned()]);
        note_walk("/etc", &found(false));
        note_walk("/var/lib/etcd", &found(true));
        let s = status();
        assert_eq!((s.setting.as_str(), s.walked.as_slice(), s.cut.as_slice()), ("told", ["/etc".to_owned(), "/var/lib/etcd".to_owned()].as_slice(), ["/var/lib/etcd".to_owned()].as_slice()));
        // A later walk that is whole clears the cut; a root gone is forgotten.
        note_walk("/var/lib/etcd", &found(false));
        assert!(status().cut.is_empty());
        note_walk("/var/lib/etcd", &found(true));
        present(&["/etc".to_owned()]);
        let s = status();
        assert_eq!((s.walked, s.cut), (vec!["/etc".to_owned()], Vec::<String>::new()));
        // A home is none of the rule's, however its walk ended.
        note_walk("/home/dev", &found(true));
        assert!(status().cut.is_empty());
        begin(Setting::Refused);
        present(&[]);
        assert_eq!(status().setting, "refused");
    }

    /// A cut that begins is said once, in a line that names the root and the
    /// limits; one that goes on is not said again, nor one that returns within
    /// the hour; a root that is no system folder, or a walk that was whole, is
    /// not said at all; and a line is taken once.
    #[test]
    fn a_cut_is_said_once_when_it_begins_and_at_most_once_in_an_hour() {
        let _one = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
        present(&["/etc".to_owned(), "/var/lib/etcd".to_owned()]);
        {
            let mut s = state();
            s.lines.clear();
            s.said.clear();
        }
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        note_walk_at("/etc", &found(false), at(0));
        note_walk_at("/home/dev", &found(true), at(0));
        assert!(take_lines().is_empty(), "a whole walk, and a home, say nothing");
        note_walk_at("/etc", &found(true), at(1));
        let lines = take_lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("R-101: the walk of /etc was cut by a limit (at most ") && lines[0].contains("a key made past the cut is known by its name alone, not by its inode"), "{}", lines[0]);
        assert!(lines[0].contains(&format!("{} entries, {} folders and {} deep", crate::marks::MAX_SYSTEM_ENTRIES, crate::marks::MAX_FOLDERS, crate::marks::MAX_DEPTH)), "{}", lines[0]);
        assert!(take_lines().is_empty(), "taken once");
        note_walk_at("/etc", &found(true), at(6));
        note_walk_at("/etc", &found(true), at(11));
        assert!(take_lines().is_empty(), "a cut that goes on is not said again");
        // Whole again, then cut again within the hour: not said; after it: said.
        note_walk_at("/etc", &found(false), at(16));
        note_walk_at("/etc", &found(true), at(21));
        assert!(take_lines().is_empty(), "a cut that returns within the hour is not said again");
        note_walk_at("/etc", &found(false), at(300));
        note_walk_at("/etc", &found(true), at(310));
        assert!(take_lines().is_empty(), "nor minutes later, still within the hour");
        note_walk_at("/etc", &found(false), at(1800));
        note_walk_at("/etc", &found(true), at(CUT_SAID_EVERY.as_secs() - 1));
        assert!(take_lines().is_empty(), "nor a second before the hour is out");
        note_walk_at("/etc", &found(false), at(CUT_SAID_EVERY.as_secs() - 1));
        note_walk_at("/etc", &found(true), at(1 + CUT_SAID_EVERY.as_secs()));
        assert_eq!(take_lines().len(), 1, "an hour on, a new cut is said");
        for hours in 2..5 {
            note_walk_at("/etc", &found(true), at(hours * CUT_SAID_EVERY.as_secs()));
        }
        assert!(take_lines().is_empty(), "a cut that goes on is never said again, however long");
        // Each root has its own.
        note_walk_at("/var/lib/etcd", &found(true), at(40));
        let lines = take_lines();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("/var/lib/etcd"), "{}", lines[0]);
        assert_eq!(status().cut, ["/etc".to_owned(), "/var/lib/etcd".to_owned()], "and the status keeps saying it");
        present(&[]);
        state().said.clear();
    }

    #[test]
    fn only_a_file_is_a_decoy_and_a_link_is_the_file_it_leads_to() {
        let base = std::env::temp_dir().join(format!("guardd-linux-decoy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("folder")).unwrap();
        std::fs::write(base.join("key"), "decoy\n").unwrap();
        std::os::unix::fs::symlink(base.join("key"), base.join("link")).unwrap();
        std::os::unix::fs::symlink(base.join("nothing"), base.join("dangling")).unwrap();
        let at = |n: &str| decoy_key(base.join(n).to_str().unwrap());
        let key = std::fs::metadata(base.join("key")).unwrap();
        assert_eq!(at("key"), Some((key.dev(), key.ino())));
        assert_eq!(at("link"), at("key"));
        assert_eq!((at("folder"), at("missing"), at("dangling")), (None, None, None));
        std::fs::remove_dir_all(base).unwrap();
    }

    /// A test place a check names is a key by its inode: a hard link made to
    /// it later is the same key, a folder and a missing file are none, and
    /// what is noted comes back for the inode marks.
    #[test]
    fn a_decoy_is_noted_as_a_key_by_its_inode() {
        let base = std::env::temp_dir().join(format!("guardd-linux-decoys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("folder")).unwrap();
        std::fs::write(base.join("key"), "decoy\n").unwrap();
        std::fs::write(base.join("other"), "not named\n").unwrap();
        std::fs::hard_link(base.join("key"), base.join("linked")).unwrap();
        let path = |n: &str| base.join(n).to_str().unwrap().to_owned();
        let index = Mutex::new(policy::Index::default());
        let idents = Mutex::new(std::collections::HashMap::new());
        let account = format!("{ACCOUNTS_PREFIX}{}", path("account"));
        std::fs::write(base.join("account"), "decoy\n").unwrap();
        let noted = note_decoys(&[path("key"), path("folder"), path("missing"), account], &index, &idents, |_, _| crate::notes::Ident::default());
        assert_eq!(noted, [path("key"), path("account")]);
        let known = |n: &str| {
            let m = std::fs::metadata(base.join(n)).unwrap();
            index.lock().unwrap().lookup(m.dev(), m.ino()).map(|(p, at)| (p, at.to_owned()))
        };
        assert_eq!(known("key"), Some((policy::system::SYSTEM_KEYS, path("key"))));
        assert_eq!(known("account"), Some((policy::system::SYSTEM_ACCOUNTS, path("account"))), "the password files' class");
        assert_eq!(known("linked"), known("key"), "a hard link is the key");
        assert_eq!(known("other"), None);
        assert_eq!(idents.lock().unwrap().len(), 2);
        assert!(note_decoys(&[], &index, &idents, |_, _| crate::notes::Ident::default()).is_empty());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_root_that_is_not_there_is_not_walked_and_one_that_is_on_a_share_is_not_either() {
        let roots = roots_here(&Guard::none());
        assert!(roots.contains(&"/etc".to_owned()), "{roots:?}");
        assert!(roots.iter().all(|r| policy::system::ROOTS.contains(&r.as_str())));
        let table = crate::shares::Table::from_bytes(b"36 35 0:30 / /etc rw - nfs server:/export rw\n");
        let on_a_share = roots_here(&Guard::of(table));
        assert!(!on_a_share.contains(&"/etc".to_owned()), "{on_a_share:?}");
    }
}
