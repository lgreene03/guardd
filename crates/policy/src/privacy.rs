//! The privacy database, rule R-043. macOS keeps what each program may reach
//! of the camera, the microphone, the screen, other programs' files and the
//! rest in a database that the system's own service, `tccd`, reads: one for
//! the system, `/Library/Application Support/com.apple.TCC/TCC.db`, and one in
//! each home, in the same place below `~/Library`, each with the files SQLite
//! keeps beside it while it is open, `-wal`, `-shm` and `-journal`. A session
//! that can write one, as a terminal that has Full Disk Access passes that to
//! its children, can grant itself what the system would have asked the
//! developer for.
//!
//! No session may change them, an agent's included. A change is an open for
//! writing, a create, a truncate, and a rename, link, clone, copy or
//! exchange at either end; the folder they are in, and the folders above it
//! as far as `Library`, are held from a move or a replacement too, since one
//! put in their place would hold a database of its own. A delete alone is
//! not judged, as no delete of a file is: it grants nothing, and the create
//! that must follow it is. Reading is not refused: the database lists what
//! was granted and holds no credential. A grant made through `tccd`, the
//! system's prompt or `tccutil` is not seen here, and a write by a program
//! Full Disk Access does not cover is stopped by the system already. A
//! process outside every session is never judged.
//! No exception or pause uncovers this rule. Names are read as the default
//! volume reads them, case folded. The files' names on the newest macOS are
//! unverified; the places are as `ls` shows them on macOS 26.

use model::{AgentTag, Verdict};

use crate::{Credential, Decision, Platform, Protected, Tier};

pub const RULE: &str = "R-043";

/// What a block of the rule says is kept: the privacy database. Tier 0, so no
/// exception or pause uncovers it.
pub const PROTECTED: Protected = Protected { rule: RULE, what: "the privacy database", credential: Credential::Privacy, tier: Tier::Zero };

/// The folder the databases are in, as a name folded.
const FOLDER: &str = "com.apple.tcc";

/// The database and the files SQLite keeps beside it, as names folded.
const FILES: [&str; 4] = ["tcc.db", "tcc.db-wal", "tcc.db-shm", "tcc.db-journal"];

/// The longest path read. No path on macOS is longer than 1024 bytes, so a
/// longer one is none a session can have, and is taken as the worst.
pub const MAX_PATH: usize = 4096;

/// What a session does to a place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// An open for reading, which no rule here refuses.
    Read,
    /// Any act that changes what the place holds, or where it is, or puts
    /// something in its place.
    Change,
}

/// What of `path` is below a `Library` folder that holds the databases: the
/// system's `/Library`, or one in a home. None for any other path.
fn below_library(parts: &[String]) -> Option<&[String]> {
    let is_library = |p: &[String]| p.first().is_some_and(|c| c == "library");
    let home = crate::below_home(Platform::MacOs, parts);
    match (is_library(parts), home) {
        (true, _) => Some(parts),
        (false, Some(rest)) if is_library(rest) => Some(rest),
        _ => None,
    }
}

/// How `path` stands to the databases' places: a file of theirs, the folder
/// they are in, a folder above that, as far as `Library`, or none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    File,
    Folder,
    Above,
}

/// Where `path` is among the databases' places, if it is one of them.
fn place(path: &str) -> Option<Place> {
    let parts = crate::normalise(path)?;
    let rest = below_library(&parts)?;
    match rest {
        [_library] => Some(Place::Above),
        [_, support] if support == "application support" => Some(Place::Above),
        [_, support, folder] if support == "application support" && folder == FOLDER => Some(Place::Folder),
        [_, support, folder, file] if support == "application support" && folder == FOLDER && FILES.contains(&file.as_str()) => Some(Place::File),
        _ => None,
    }
}

/// Whether `path` is one of the databases or the files beside them.
pub fn is_database(path: &str) -> bool {
    place(path) == Some(Place::File)
}

/// Whether `path` is the folder the databases are in, or one above it as far
/// as `Library`, which a move or a replacement would take them with.
pub fn holds_database(path: &str) -> bool {
    matches!(place(path), Some(Place::Folder | Place::Above))
}

/// Whether `path` is any of the places: a database, its folder, or a folder
/// above it as far as `Library`.
pub fn is_place(path: &str) -> bool {
    place(path).is_some()
}

/// The decision for a session's `act` at `path`, with `folder` where a folder
/// or a link is put there or a folder is moved: refused for a change to a
/// database, to the folder it is in, to a folder above that as far as
/// `Library` where `folder` says one is moved or put, and to a path too long
/// to be read. Reading, and every other path, are let through, and so is
/// everything outside every session.
pub fn decide(path: &str, folder: bool, act: Act, agent: Option<&AgentTag>) -> Decision {
    if agent.is_none() || act == Act::Read {
        return Decision::ALLOW;
    }
    let reason = if path.len() > MAX_PATH {
        "a path too long to be read, from a session that changes files"
    } else {
        match place(path) {
            Some(Place::File) => "the privacy database written from a session, which would grant the session what the system asks the user for",
            Some(Place::Folder) => "the folder of the privacy database changed from a session, which would put another database in its place",
            Some(Place::Above) if folder => "a folder that holds the privacy database moved from a session, which would take the database with it",
            _ => return Decision::ALLOW,
        }
    };
    Decision { would: Verdict::Deny, rule: Some(RULE), reason }
}

/// A session's change at `path`, or with `folder` a folder or link put or
/// moved there: [`decide`] for [`Act::Change`].
pub fn decide_write(path: &str, folder: bool, agent: Option<&AgentTag>) -> Decision {
    decide(path, folder, Act::Change, agent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

    fn tag(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "800.2".into(), root_token: ProcessToken::for_test(800, 2), outer: None }
    }

    const KINDS: [AgentKind; 8] = [
        AgentKind::ClaudeCode,
        AgentKind::Codex,
        AgentKind::InstallScript,
        AgentKind::BuildScript,
        AgentKind::SelfTest,
        AgentKind::GeminiCli,
        AgentKind::CopilotCli,
        AgentKind::OpenCode,
    ];

    fn denied(d: Decision) -> bool {
        (d.would, d.rule) == (Verdict::Deny, Some(RULE))
    }

    const SYSTEM: &str = "/Library/Application Support/com.apple.TCC";
    const HOME: &str = "/Users/e2/Library/Application Support/com.apple.TCC";

    /// The database and each file beside it, in the system's folder and in a
    /// home's, are places, and so are the spellings the volume reads as the
    /// same.
    #[test]
    fn the_databases_are_the_system_s_and_each_homes() {
        for folder in [SYSTEM, HOME, "/Users/Shared/../e2/Library/Application Support/com.apple.TCC", "/var/root/Library/Application Support/com.apple.TCC"] {
            for file in ["TCC.db", "TCC.db-wal", "TCC.db-shm", "TCC.db-journal"] {
                assert!(is_database(&format!("{folder}/{file}")) && is_place(&format!("{folder}/{file}")), "{folder} {file}");
            }
        }
        for p in [
            "/library/application support/com.apple.tcc/tcc.db",
            "/LIBRARY/APPLICATION SUPPORT/COM.APPLE.TCC/TCC.DB-WAL",
            "/System/Volumes/Data/Library/Application Support/com.apple.TCC/TCC.db",
            "/System/Volumes/Data/Users/e2/Library/Application Support/com.apple.TCC/TCC.db",
            "/private/var/root/Library/Application Support/com.apple.TCC/TCC.db-shm",
            "/Library/Application Support/com.apple.TCC//TCC.db",
            "/Library/Application Support/com.apple.TCC/./TCC.db",
            "/Library/Application Support/Other/../com.apple.TCC/TCC.db",
            "/Users/e2/Library/Application Support/com.apple.TCC/TCC.db/",
        ] {
            assert!(is_database(p), "{p}");
        }
    }

    /// A lookalike is not one: another folder, another file, another place
    /// the same names are in.
    #[test]
    fn a_lookalike_is_not_a_database() {
        for p in [
            "/Library/Application Support/com.apple.TCC/TCC.db.bak",
            "/Library/Application Support/com.apple.TCC/TCC.sqlite",
            "/Library/Application Support/com.apple.TCC/TCC.db-wal2",
            "/Library/Application Support/com.apple.TCC/sub/TCC.db",
            "/Library/Application Support/com.apple.TCC2/TCC.db",
            "/Library/Application Support/com.apple.TCC-old/TCC.db",
            "/Library/Application Support/xcom.apple.TCC/TCC.db",
            "/Library/Application Support/TCC.db",
            "/Library/com.apple.TCC/TCC.db",
            "/Library/Preferences/com.apple.TCC/TCC.db",
            "/Users/e2/Library/Application Support/com.apple.TCC.bak/TCC.db",
            "/Users/e2/Library/TCC.db",
            "/Users/e2/Application Support/com.apple.TCC/TCC.db",
            "/Users/e2/Documents/Library/Application Support/com.apple.TCC/TCC.db",
            "/Users/e2/Library/Containers/x/Library/Application Support/com.apple.TCC/TCC.db",
            "/Users/e2/work/Library/Application Support/com.apple.TCC/TCC.db",
            "/tmp/Library/Application Support/com.apple.TCC/TCC.db",
            "/Applications/Library/Application Support/com.apple.TCC/TCC.db",
            "/Users/Library/Application Support/com.apple.TCC/TCC.db",
            "/Users/e2/TCC.db",
            "/TCC.db",
            "TCC.db",
            "Library/Application Support/com.apple.TCC/TCC.db",
            "",
            "/",
        ] {
            assert!(!is_database(p) && !is_place(p), "{p}");
            assert!(!holds_database(p), "{p}");
        }
    }

    /// The folder they are in, and each folder above it as far as `Library`,
    /// are held; the folder `Library` is in, and others, are not.
    #[test]
    fn the_folders_that_hold_them_are_held() {
        for p in [
            SYSTEM,
            "/Library/Application Support",
            "/Library",
            HOME,
            "/Users/e2/Library/Application Support",
            "/Users/e2/Library",
            "/users/e2/library/application support/COM.APPLE.TCC",
            "/System/Volumes/Data/Library/Application Support",
            "/private/var/root/Library",
            "/Library/Application Support/Other/../com.apple.TCC/",
        ] {
            assert!(holds_database(p) && is_place(p), "{p}");
            assert!(!is_database(p), "{p}");
        }
        for p in [
            "/",
            "/Users",
            "/Users/e2",
            "/Library/Preferences",
            "/Library/Application Support/Other",
            "/Library/Preferences/com.apple.TCC",
            "/Users/e2/Library/Preferences/com.apple.TCC",
            "/Users/e2/Library/Caches/com.apple.TCC",
            "/Users/e2/Library/Preferences",
            "/Users/e2/Library/Application Support/Other",
            "/Users/e2/Library/Application Support/com.apple.TCC/sub",
            "/Library/Application Support/com.apple.TCC/TCC.db",
            "/tmp/Library",
            "/Users/e2/Documents/Library",
        ] {
            assert!(!holds_database(p) && (!is_place(p) || p.ends_with("TCC.db")), "{p}");
        }
    }

    /// Each change to a database, in each class of session, is refused; a
    /// read is not; and outside every session nothing is.
    #[test]
    fn a_session_may_not_change_the_privacy_database() {
        for kind in KINDS {
            let s = Some(tag(kind));
            for folder in [SYSTEM, HOME] {
                for file in ["TCC.db", "TCC.db-wal", "TCC.db-shm", "TCC.db-journal"] {
                    let p = format!("{folder}/{file}");
                    for as_folder in [false, true] {
                        let d = decide_write(&p, as_folder, s.as_ref());
                        assert!(denied(d), "{kind:?} {p} {as_folder}");
                        assert_eq!(decide(&p, as_folder, Act::Change, s.as_ref()), d);
                    }
                    assert_eq!(decide(&p, false, Act::Read, s.as_ref()), Decision::ALLOW, "{kind:?} reading {p}");
                    assert_eq!(decide_write(&p, false, None), Decision::ALLOW, "outside a session: {p}");
                    assert_eq!(decide(&p, true, Act::Change, None), Decision::ALLOW, "outside a session: {p}");
                }
                assert!(denied(decide_write(folder, true, s.as_ref())), "{kind:?} {folder} replaced");
                assert!(denied(decide_write(folder, false, s.as_ref())), "{kind:?} {folder} changed");
            }
            assert!(denied(decide_write("/Users/e2/Library/Application Support", true, s.as_ref())), "{kind:?}: a folder above moved");
            assert_eq!(decide_write("/Users/e2/Library/Application Support", false, s.as_ref()), Decision::ALLOW, "{kind:?}: a file by that name is no move of the folder");
            assert_eq!(decide_write("/Users/e2/Library/Application Support/Other/x", true, s.as_ref()), Decision::ALLOW);
            assert_eq!(decide_write("/Users/e2/work/TCC.db", false, s.as_ref()), Decision::ALLOW);
        }
    }

    /// A path no file can have is read as the worst for a session, and as
    /// nothing outside one, at once.
    #[test]
    fn a_path_too_long_is_read_as_the_worst_and_at_once() {
        let s = Some(tag(AgentKind::Codex));
        let lengths = [MAX_PATH - 1, MAX_PATH, MAX_PATH + 1, 1 << 20];
        let longs: Vec<String> = lengths.iter().map(|len| format!("/{}", "a".repeat(*len))).collect();
        let deep = format!("/{}", "a/".repeat(1 << 19));
        let dots = format!("/Library/Application Support/{}com.apple.TCC/TCC.db", "../".repeat(1 << 10));
        let started = std::time::Instant::now();
        for (len, long) in lengths.iter().zip(&longs) {
            assert_eq!(decide_write(long, false, s.as_ref()).would == Verdict::Deny, len + 1 > MAX_PATH, "{len}");
            assert_eq!(decide_write(long, false, None), Decision::ALLOW);
            assert_eq!(decide(long, false, Act::Read, s.as_ref()), Decision::ALLOW);
        }
        assert!(denied(decide_write(&deep, false, s.as_ref())));
        let _ = decide_write(&dots, false, s.as_ref());
        assert!(started.elapsed() < std::time::Duration::from_millis(200), "{:?}", started.elapsed());
    }

    /// Each refusal says what it is, and the protected thing is Tier 0.
    #[test]
    fn the_words_and_the_tier_are_the_rule_s() {
        let s = Some(tag(AgentKind::ClaudeCode));
        let file = decide_write(&format!("{HOME}/TCC.db"), false, s.as_ref());
        let folder = decide_write(HOME, false, s.as_ref());
        let above = decide_write("/Users/e2/Library", true, s.as_ref());
        let long = decide_write(&format!("/{}", "a".repeat(MAX_PATH)), false, s.as_ref());
        let mut reasons = vec![file.reason, folder.reason, above.reason, long.reason];
        reasons.sort_unstable();
        reasons.dedup();
        assert_eq!(reasons.len(), 4, "one reason each");
        assert!(file.reason.contains("privacy database"));
        assert_eq!((PROTECTED.rule, PROTECTED.tier, PROTECTED.credential.name()), (RULE, Tier::Zero, "privacy"));
    }
}
