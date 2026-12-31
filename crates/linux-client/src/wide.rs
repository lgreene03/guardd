//! R-014 for an agent started in a home folder or above, which has no project
//! to tell its work from the developer's (`policy::bulk::Wide`): its opens for
//! writing of files from before it started are counted and told of, and never
//! refused. Guard's BPF programs can only refuse, so its removals, renames and
//! truncations by path, which they alone see, are not counted. Nor are those
//! of a script inside its session, whose opens are counted here with the
//! agent's and, by `daemon.rs`, strictly too, and refused past the limit.
//!
//! The folders above each file are looked at for a project of their own on a
//! thread apart from the worker that answers every open, since a session can
//! choose a folder that is slow to answer. A change that finds the queue full
//! is not counted, and one behind a folder that never answers waits.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime};

use model::AgentTag;
use policy::{Decision, Platform};

use crate::logging::Log;

/// How many changes wait for the thread, and how many tellings for the worker.
const QUEUE: usize = 1024;

/// How many of a folder's entries are read for a marker known only by how its
/// name ends.
const LISTED: usize = 256;

/// How long before a session started a folder and what marks it must have been
/// made to be there before it. Linux dates a new file by its last clock tick,
/// which is longer ago where the processor that keeps the clock is held up, so
/// what a session makes first can have a birth from before it started.
const SETTLED: Duration = Duration::from_secs(1);

pub const STOPPED: &str = "THE COUNT OF CHANGES BY AGENTS STARTED IN A HOME FOLDER HAS STOPPED (R-014), so none is told of until guardd-linux starts again";
pub const FULL: &str = "more changes by agents started in a home folder than could be counted (R-014), so some were not; said once";

/// An open for writing that may count.
pub struct Change {
    pub tag: AgentTag,
    pub path: String,
    /// When its outermost session started.
    pub started: SystemTime,
}

/// The worker's side of the thread.
pub struct Watch {
    changes: mpsc::SyncSender<Change>,
    told: mpsc::Receiver<(AgentTag, Decision)>,
    said: AtomicBool,
}

impl Watch {
    /// Hand a change over without waiting. What to log, the first time one
    /// could not be.
    pub fn changed(&self, c: Change) -> Option<&'static str> {
        (self.changes.try_send(c).is_err() && !self.said.swap(true, Ordering::Relaxed)).then_some(FULL)
    }

    /// The sessions to tell of since last asked.
    pub fn told(&self) -> Vec<(AgentTag, Decision)> {
        self.told.try_iter().take(QUEUE).collect()
    }
}

/// Whether an open of `path` for writing goes to the count at all, by its name
/// and then by the file's birth, asked for only of a name that could count: one
/// not reported may be the developer's.
pub fn may_count(path: &str, born: impl FnOnce() -> Option<SystemTime>, started: SystemTime) -> bool {
    policy::bulk::counts_wide_on(Platform::Linux, path) && born().is_none_or(|b| policy::bulk::predates(b, started))
}

/// Count `c`, asking `look` whether each folder above it that could be a
/// project was one, nearest first: the telling due, if any.
fn count(wide: &mut policy::bulk::Wide, c: &Change, look: &dyn Fn(&str) -> bool, now: Instant) -> Option<Decision> {
    if policy::bulk::folders_on(Platform::Linux, &c.path).iter().any(|f| look(f)) {
        return None;
    }
    let d = wide.changed(policy::bulk::excluded_session(&c.tag), &c.path, 1, now);
    d.rule.is_some().then_some(d)
}

/// Whether something born at `born`, any time its file system gives, was there
/// before a session started at `started` ([`SETTLED`]).
fn was_there(born: SystemTime, started: SystemTime) -> bool {
    born.checked_add(SETTLED).is_some_and(|b| policy::bulk::predates(b, started))
}

/// Whether the folder `dir` was a project of its own before `session` started
/// ([`policy::bulk::was_project_on`]).
fn own_project(verdicts: &Mutex<policy::bulk::Verdicts>, session: &str, dir: &str, started: SystemTime) -> bool {
    use std::os::unix::fs::MetadataExt;
    let old = |m: &std::fs::Metadata| m.created().is_ok_and(|b| was_there(b, started));
    let at = || std::fs::symlink_metadata(dir).ok().map(|m| ((m.dev(), m.ino()), old(&m)));
    let marked = || {
        let names: Vec<String> = std::fs::read_dir(dir).map(|es| es.flatten().take(LISTED).filter_map(|e| e.file_name().into_string().ok()).collect()).unwrap_or_default();
        policy::bulk::marked(&names, false, &|n| std::fs::symlink_metadata(std::path::Path::new(dir).join(n)).is_ok_and(|m| old(&m)))
    };
    policy::bulk::was_project_on(Platform::Linux, verdicts, session, dir, &at, &marked)
}

/// Start the thread; none, said loudly, where it cannot be.
pub fn start(log: &Log) -> Option<Watch> {
    let (changes, inbox) = mpsc::sync_channel::<Change>(QUEUE);
    let (tell, told) = mpsc::sync_channel(QUEUE);
    let said = log.clone();
    let spawned = std::thread::Builder::new().name("home-changes".into()).spawn(move || {
        let ended = crate::watchdog::contained(move || {
            let mut wide = policy::bulk::Wide::default();
            let verdicts = Mutex::default();
            while let Ok(c) = inbox.recv() {
                let look = |dir: &str| own_project(&verdicts, policy::bulk::excluded_session(&c.tag), dir, c.started);
                if let Some(d) = count(&mut wide, &c, &look, Instant::now()) {
                    let _ = tell.try_send((c.tag, d));
                }
            }
        });
        if let Err(e) = ended {
            said.warning(format!("{STOPPED}: {e}"));
        }
    });
    match spawned {
        Ok(_) => Some(Watch { changes, told, said: AtomicBool::new(false) }),
        Err(e) => {
            log.warning(format!("{STOPPED}: {e}"));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, Outer, ProcessToken};

    fn tag(kind: AgentKind, session: &str, outer: Option<&str>) -> AgentTag {
        let outer = outer.map(|s| Outer { kind: AgentKind::ClaudeCode, session: s.into(), outside: None });
        AgentTag { kind, session: session.into(), root_token: ProcessToken::for_test(700, 1), outer }
    }

    fn change(tag: &AgentTag, path: String) -> Change {
        Change { tag: tag.clone(), path, started: SystemTime::now() }
    }

    /// What goes to the count: a file from before the session in a home, not
    /// one it made, nor one in a dot folder or `~/Downloads`.
    #[test]
    fn only_a_file_from_before_the_session_may_count() {
        let started = SystemTime::now();
        let (before, since) = (started - Duration::from_secs(60), started + Duration::from_secs(60));
        let doc = "/home/dev/Documents/a";
        assert!(may_count(doc, || Some(before), started) && may_count(doc, || None, started), "one whose birth is not reported may be yours");
        assert!(!may_count(doc, || Some(since), started));
        for quiet in ["/home/dev/Downloads/a", "/home/dev/.cargo/a", "/tmp/a", "/etc/a"] {
            assert!(!may_count(quiet, || panic!("{quiet} asked for its birth"), started), "{quiet}");
        }
    }

    /// Past the limit it is told once, a script inside its session counted
    /// with it; below a folder that was a project nothing is.
    #[test]
    fn an_agent_started_in_a_home_is_told_of_its_writes_once() {
        let agent = tag(AgentKind::ClaudeCode, "700.1", None);
        let script = tag(AgentKind::InstallScript, "701.1", Some("700.1"));
        let asked = std::cell::RefCell::new(Vec::new());
        let look = |f: &str| {
            asked.borrow_mut().push(f.to_owned());
            f == "/home/dev/work/app"
        };
        let now = Instant::now();
        let mut wide = policy::bulk::Wide::default();
        for n in 0..1_000 {
            assert_eq!(count(&mut wide, &change(&agent, format!("/home/dev/work/app/src/f{n}")), &look, now), None, "{n}");
        }
        assert_eq!(asked.borrow()[..3], ["/home/dev/work/app/src", "/home/dev/work/app", "/home/dev/work/app/src"], "nearest first, up to the project");
        asked.borrow_mut().clear();
        let told: Vec<usize> = (1..=1_000)
            .filter(|n| {
                let by = if n % 2 == 0 { &agent } else { &script };
                match count(&mut wide, &change(by, format!("/home/dev/Documents/f{n}")), &look, now) {
                    Some(d) => {
                        assert_eq!(d, policy::bulk::WIDE_FAST);
                        true
                    }
                    None => false,
                }
            })
            .collect();
        assert_eq!(told, [policy::bulk::LIMIT + 1]);
        assert!(asked.borrow().is_empty(), "a home's own folders are no projects");
    }

    /// The look at real folders: a project by a repository's folder or a
    /// marker in it from before the session, not by one put there since, and
    /// one wherever it is moved, but not another folder put in its place.
    #[test]
    fn a_folder_is_a_project_by_what_was_in_it_before_the_session() {
        let dir = std::env::temp_dir().join(format!("wide-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for sub in ["git/.git", "folded/.Git", "rust", "xcode/App.xcodeproj", "plain/deep"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        std::fs::write(dir.join("rust/Cargo.toml"), "x").unwrap();
        let (later, earlier) = (SystemTime::now() + Duration::from_secs(60), SystemTime::now() - Duration::from_secs(60));
        let (late, early) = (Mutex::default(), Mutex::default());
        let is = |n: &str| own_project(&late, "700.1", &dir.join(n).to_string_lossy(), later);
        for one in ["git", "folded", "rust", "xcode"] {
            assert!(is(one) && !own_project(&early, "700.1", &dir.join(one).to_string_lossy(), earlier), "{one}");
        }
        assert!(!is("plain") && !is("plain/deep") && !is("gone"));
        std::fs::rename(dir.join("rust"), dir.join("moved")).unwrap();
        std::fs::rename(dir.join("plain"), dir.join("rust")).unwrap();
        assert!(is("moved") && !is("rust"));
        // Made since the session started, with the inode of a project it saw.
        let m = std::fs::symlink_metadata(dir.join("moved")).unwrap();
        let reused = Mutex::new(policy::bulk::Verdicts::default());
        reused.lock().unwrap().seen("700.1", (std::os::unix::fs::MetadataExt::dev(&m), std::os::unix::fs::MetadataExt::ino(&m)), true);
        assert!(!own_project(&reused, "700.1", &dir.join("moved").to_string_lossy(), earlier));
        // One from before the session, given a marker since.
        let pause = || std::thread::sleep(Duration::from_millis(50));
        std::fs::create_dir(dir.join("papers")).unwrap();
        std::fs::write(dir.join("old"), "x").unwrap();
        pause();
        let started = SystemTime::now();
        pause();
        std::fs::create_dir(dir.join("papers/.git")).unwrap();
        assert!(!own_project(&Mutex::default(), "700.1", &dir.join("papers").to_string_lossy(), started));
        assert!(own_project(&Mutex::default(), "700.1", &dir.join("papers").to_string_lossy(), later));
        // And one made since, given a marker from before.
        std::fs::create_dir(dir.join("fresh")).unwrap();
        std::fs::rename(dir.join("old"), dir.join("fresh/Cargo.toml")).unwrap();
        assert!(!own_project(&Mutex::default(), "700.1", &dir.join("fresh").to_string_lossy(), started) && own_project(&Mutex::default(), "700.1", &dir.join("fresh").to_string_lossy(), later));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A clone the session makes in a home hides none of the developer's
    /// files, not those put in it either, nor does a repository it begins
    /// round them.
    #[test]
    fn a_clone_a_session_makes_hides_no_change_of_your_files() {
        let dir = std::env::temp_dir().join(format!("wide-clone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for sub in ["papers", "letters"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        std::thread::sleep(SETTLED + Duration::from_millis(200));
        let started = SystemTime::now();
        for made in ["clone/.git", "papers/.git"] {
            std::fs::create_dir_all(dir.join(made)).unwrap();
        }
        std::fs::rename(dir.join("letters"), dir.join("clone/letters")).unwrap();
        let (verdicts, mut wide) = (Mutex::default(), policy::bulk::Wide::default());
        let agent = tag(AgentKind::ClaudeCode, "700.1", None);
        let look = |f: &str| own_project(&verdicts, "700.1", &f.replacen("/home/dev/work", &dir.to_string_lossy(), 1), started);
        let places = ["papers", "clone", "clone/letters"];
        let told: Vec<usize> = (1..=policy::bulk::LIMIT * 2)
            .filter(|n| count(&mut wide, &change(&agent, format!("/home/dev/work/{}/f{n}", places[n % 3])), &look, Instant::now()).is_some())
            .collect();
        assert_eq!(told, [policy::bulk::LIMIT + 1]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What a session makes as it starts, whose birth can be a clock tick from
    /// before it, marks no folder, by any name that marks one: its 51st file
    /// there is told of.
    #[test]
    fn a_marker_made_as_the_session_starts_makes_no_project() {
        let dir = std::env::temp_dir().join(format!("wide-start-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let markers: Vec<&str> = policy::bulk::REPOSITORIES.iter().chain(&policy::bulk::MARKERS).copied().chain(["App.xcodeproj", ".GIT"]).collect();
        for n in 0..markers.len() {
            std::fs::create_dir_all(dir.join(n.to_string())).unwrap();
        }
        std::thread::sleep(SETTLED + Duration::from_millis(200));
        let agent = tag(AgentKind::ClaudeCode, "700.1", None);
        for (n, m) in markers.iter().enumerate() {
            let folder = dir.join(n.to_string());
            if n % 2 == 0 {
                std::fs::create_dir(folder.join(m)).unwrap();
            } else {
                std::fs::write(folder.join(m), "x").unwrap();
            }
            let folder = folder.to_string_lossy().into_owned();
            let born = std::fs::symlink_metadata(dir.join(n.to_string()).join(m)).unwrap().created().unwrap();
            let started = born + Duration::from_millis(5);
            let told = |started| {
                let (verdicts, mut wide) = (Mutex::default(), policy::bulk::Wide::default());
                let look = |f: &str| f == "/home/dev/papers" && own_project(&verdicts, "700.1", &folder, started);
                (1..=60).filter(|i| count(&mut wide, &change(&agent, format!("/home/dev/papers/f{i}")), &look, Instant::now()).is_some()).collect::<Vec<_>>()
            };
            assert_eq!(told(started), [policy::bulk::LIMIT + 1], "{m}");
            assert!(told(born + SETTLED + Duration::from_millis(5)).is_empty(), "{m}, there before it");
        }
        let _ = std::fs::remove_dir_all(&dir);
        let latest = SystemTime::UNIX_EPOCH + Duration::from_secs(i64::MAX as u64);
        assert!(!was_there(latest, SystemTime::now()), "a birth no clock reaches");
    }

    /// The daemon hands such an agent's open for writing to the thread, where
    /// no other rule tells of it, and refuses it nothing; its programs are
    /// told not to count the session; and each telling it hands back is made.
    /// It needs a running daemon, so this reads its source.
    #[test]
    fn the_daemon_counts_such_an_agent_here_and_nowhere_else() {
        let daemon = include_str!("daemon.rs");
        let body = |head: &str| {
            let at = daemon.find(head).unwrap_or_else(|| panic!("{head}"));
            &daemon[at..at + daemon[at..].find("\n}\n").expect("its end")]
        };
        let open = body("fn bulk_open(");
        let at = open.find("if let policy::persist::Project::Wide { started } = project {").expect("the session is told apart");
        let own = &open[at..at + open[at..].find("\n    }\n").expect("its end")];
        // The agent itself is refused nothing; a script inside it is counted
        // strictly from here on, by the daemon and not in the programs' slot.
        assert!(own.ends_with("if !inside {\n            return None;\n        }\n        project = policy::persist::Project::None { started };"), "{own}");
        assert!(own.contains("inside = t.outer.is_some() && t.kind.profile().wide_refused;"));
        assert!(open.contains("count_in(membership.bulk.is_some() && !inside, cgroup)"));
        assert!(open.contains("&& untold && !inside && slow.changed("), "told by the thread alone");
        for part in ["filter(|_| untold)", "crate::wide::may_count(&path, || crate::outside::bulk::born(fd), started)", ".writes()", "w.changed("] {
            assert!(own.contains(part), "{part}");
        }
        assert!(at < open.find("count_in(").expect("the programs' count"));
        let read = open.find("    if !access().writes() {\n        return None;\n    }\n").expect("a read is no change");
        assert!(read < open.find("count_in(").expect("the programs' count") && read < open.find("slow.changed(").expect("the thread's count"));
        assert!(open.contains("let kind = t.outer.as_ref().map_or(t.kind, |o| o.kind);"));
        assert!(!open.contains("folders") && !open.contains(".own("), "what a session made itself is no part of the count");
        let settled = body("fn bulk_settled(");
        assert!(settled.contains("projects.counted_as(&tag.session, tag.kind)") && settled.contains("Project::Wide { .. } | Project::Unknown => None,"));
        let noted = body("fn note_project(");
        assert!(noted.contains("projects.note_on(policy::Platform::Linux, &tag.session, &cwd, started)"), "seen to start");
        assert!(noted.contains("let started = crate::outside::bulk::started_at(at, monotonic_ns(), SystemTime::now());") && noted.matches("SystemTime::now()").count() == 1, "at its exec");
        assert!(body("fn project_for(").contains("projects.found_on("), "met later");
        assert!(daemon.contains("map(crate::wide::Watch::told).unwrap_or_default() {\n        told_slowly(tag, d, "), "the tellings");
    }

    /// The record of a telling says how fast the files were changed, and no
    /// other record of the rule does.
    #[test]
    fn the_record_of_a_telling_says_how_it_was_counted() {
        let recorded = |decision| {
            let token = ProcessToken::for_test(700, 1);
            let asked = crate::decide::Asked {
                event: model::EventKind::NotifyBulkChange,
                pid: 700,
                token,
                parent: None,
                exe: "/usr/bin/claude".into(),
                target: model::Target::Process(model::ProcessInfo { pid: 700, token, path: "/usr/bin/claude".into(), signing_id: None, team_id: None, code: None }),
                tag: Some(tag(AgentKind::ClaudeCode, "700.1", None)),
                decision,
                latency_us: 0,
            };
            crate::decide::record("run", 1, model::Mode::Enforce, asked)
        };
        for d in [policy::bulk::WIDE_FAST, policy::bulk::WIDE_SLOW] {
            let r = recorded(d);
            assert_eq!((r.args.as_slice(), r.sent, r.rule.as_deref()), (&[d.reason.to_owned()][..], model::Answer::Allow, Some("R-014")));
        }
        assert!(recorded(policy::bulk::SLOWLY).args.is_empty());
    }

    /// A queue the thread does not empty loses changes, said once, and never
    /// holds the worker up.
    #[test]
    fn a_full_queue_is_said_once_and_waits_for_nothing() {
        let (changes, _inbox) = mpsc::sync_channel::<Change>(2);
        let (_tell, told) = mpsc::sync_channel(1);
        let w = Watch { changes, told, said: AtomicBool::new(false) };
        let agent = tag(AgentKind::ClaudeCode, "700.1", None);
        let said: Vec<_> = (0..5).filter_map(|n| w.changed(change(&agent, format!("/home/dev/Documents/f{n}")))).collect();
        assert_eq!(said, [FULL]);
        assert!(w.told().is_empty());
    }
}
