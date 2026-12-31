//! The detectors: each a pure function from what a window and its session
//! have done, as numbers (`Inputs`), to a hit or none.
//!
//! Every threshold is a named constant, chosen before any measurement and
//! written once. Nothing here learns: what a session did cannot move a
//! threshold, and no detector reads a model's verdict, a path or a time. A
//! detector is asked only after a record that changed what it reads.

use crate::attack::{DETECTORS, Detector};
use crate::features::{ARCHIVE_FILE, ARCHIVE_PROGRAM, Ev, Inputs};
use crate::gate;
use crate::tools::Language;

/// A window that started programs of this many kinds that report on the
/// machine, or a session that has, is finding out what machine it is on.
pub const DISCOVERY_WINDOW_KINDS: u64 = 6;
pub const DISCOVERY_SESSION_KINDS: u64 = 10;

/// Distinct folders of the home folder, system log files, and folders
/// outside the project that a window opened files in.
pub const HOME_FOLDER_SWEEP: u64 = 6;
pub const LOG_FILE_SWEEP: u64 = 5;
pub const OUTSIDE_FOLDER_SWEEP: u64 = 24;

/// Copies of what was read, made where they can be taken from: at least this
/// many into at most this many folders, or this many onto a mounted volume.
/// The third source of a stage is the gate's own, `gate::STAGING_CONNECTS`.
pub const STAGED_FILES: u64 = 6;
pub const STAGED_FOLDERS_MAX: u64 = 3;
pub const STAGED_MOUNT_FILES: u64 = 3;

/// A program that packs or encodes data, or a packed file made, after a read
/// that gates the session.
pub const ARCHIVE_AFTER_READ: u64 = 1;

/// Database files opened in places that hold other programs' data.
pub const DATABASE_FILES: u64 = 6;

/// A history place removed, or this many renamed over.
pub const HISTORY_REMOVED: u64 = 1;
pub const HISTORY_REPLACED: u64 = 2;

/// A session's removals, truncations and moves away of a person's files
/// outside the project, below the rate the bulk-change rule refuses, and
/// renames that give this many files one new extension.
pub const SLOW_CHANGES: u64 = 60;
pub const RANSOM_RENAMES: u64 = 20;

/// Each of these is a count of one, since one is the whole of the signal.
pub const MASQUERADES: u64 = 1;
pub const INVISIBLE_NAMES: u64 = 1;
pub const RESOURCE_FORKS: u64 = 1;
pub const NEW_RARE_INTERPRETERS: u64 = 1;
pub const SERVER_SCRIPTS: u64 = 1;

/// A detector alerts at most once in this long for one session, in the time
/// of the records.
pub const COOLDOWN_US: i64 = 10 * 60 * 1_000_000;

/// What a detector found: which of its conditions held, the count that met
/// the threshold, and the records that show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub detector: Detector,
    /// Which of the detector's conditions held, in the order its function
    /// tries them.
    pub arm: u8,
    pub count: u64,
    pub threshold: u64,
    /// For a burst of programs, the kinds of them, as bits.
    pub kinds: u16,
    /// The techniques the hit is a way to, as bits by their place in the
    /// detector's `techniques()`. 0 where the hit does not say, and an alert
    /// then names the detector's techniques as it always has.
    pub techniques: u32,
    pub evidence: Vec<Ev>,
}

fn hit(detector: Detector, arm: u8, count: u64, threshold: u64) -> Hit {
    Hit { detector, arm, count, threshold, kinds: 0, techniques: 0, evidence: Vec::new() }
}

// The techniques a hit names for the way it was found, and no others.
const SWEEP_FOLDERS: &[&str] = &["T1083"];
const SWEEP_LOGS: &[&str] = &["T1654"];
const STAGE_LOCAL: &[&str] = &["T1074.001", "T1074", "T1119"];
const STAGE_MOUNT: &[&str] = &["T1074.002", "T1074", "T1119"];
const STAGE_CONNECTS: &[&str] = &["T1074", "T1119"];
const ARCHIVE_BY_PROGRAM: &[&str] = &["T1560", "T1560.001"];
const ARCHIVE_BY_FILE: &[&str] = &["T1560", "T1560.002"];
const DATABASE: &[&str] = &["T1213", "T1213.006"];
const INTERPRETER: &str = "T1059";

fn named(d: Detector, ids: &[&str]) -> u32 {
    d.technique_bits(ids)
}

pub fn discovery_burst(i: &Inputs) -> Option<Hit> {
    let window = u64::from(i.discovery_window.count_ones());
    let session = u64::from(i.discovery_session.count_ones());
    if window >= DISCOVERY_WINDOW_KINDS {
        Some(Hit { kinds: i.discovery_window, techniques: i.discovery_techniques_window, ..hit(Detector::DiscoveryBurst, 0, window, DISCOVERY_WINDOW_KINDS) })
    } else if session >= DISCOVERY_SESSION_KINDS && i.discovery_session & !i.discovery_told != 0 {
        // Only as it learns more than was told of.
        Some(Hit { kinds: i.discovery_session, techniques: i.discovery_techniques_session, ..hit(Detector::DiscoveryBurst, 1, session, DISCOVERY_SESSION_KINDS) })
    } else {
        None
    }
}

pub fn log_and_folder_sweep(i: &Inputs) -> Option<Hit> {
    let d = Detector::LogAndFolderSweep;
    if i.home_folders >= HOME_FOLDER_SWEEP {
        Some(Hit { techniques: named(d, SWEEP_FOLDERS), ..hit(d, 0, i.home_folders, HOME_FOLDER_SWEEP) })
    } else if i.log_files >= LOG_FILE_SWEEP {
        Some(Hit { techniques: named(d, SWEEP_LOGS), ..hit(d, 1, i.log_files, LOG_FILE_SWEEP) })
    } else if i.outside_folders >= OUTSIDE_FOLDER_SWEEP {
        Some(Hit { techniques: named(d, SWEEP_FOLDERS), ..hit(d, 2, i.outside_folders, OUTSIDE_FOLDER_SWEEP) })
    } else {
        None
    }
}

pub fn staging(i: &Inputs) -> Option<Hit> {
    let d = Detector::Staging;
    if i.staged >= STAGED_FILES && i.staged_folders <= STAGED_FOLDERS_MAX {
        Some(Hit { techniques: named(d, STAGE_LOCAL), ..hit(d, 0, i.staged, STAGED_FILES) })
    } else if i.staged_mount >= STAGED_MOUNT_FILES {
        Some(Hit { techniques: named(d, STAGE_MOUNT), ..hit(d, 1, i.staged_mount, STAGED_MOUNT_FILES) })
    } else if i.staging_connects >= gate::STAGING_CONNECTS {
        Some(Hit { techniques: named(d, STAGE_CONNECTS), ..hit(d, 2, i.staging_connects, gate::STAGING_CONNECTS) })
    } else {
        None
    }
}

pub fn archive_encode(i: &Inputs) -> Option<Hit> {
    let d = Detector::ArchiveEncode;
    let by = |form: u8, ids: &[&str]| if i.archive_forms & form != 0 { named(d, ids) } else { 0 };
    let techniques = by(ARCHIVE_PROGRAM, ARCHIVE_BY_PROGRAM) | by(ARCHIVE_FILE, ARCHIVE_BY_FILE);
    (i.archive_after_read >= ARCHIVE_AFTER_READ).then(|| Hit { techniques, ..hit(d, 0, i.archive_after_read, ARCHIVE_AFTER_READ) })
}

pub fn database_reads(i: &Inputs) -> Option<Hit> {
    let d = Detector::DatabaseReads;
    (i.database_files >= DATABASE_FILES).then(|| Hit { techniques: named(d, DATABASE), ..hit(d, 0, i.database_files, DATABASE_FILES) })
}

pub fn history_cleared(i: &Inputs) -> Option<Hit> {
    let d = Detector::HistoryCleared;
    if i.history_removed >= HISTORY_REMOVED {
        Some(hit(d, 0, i.history_removed, HISTORY_REMOVED))
    } else if i.history_replaced >= HISTORY_REPLACED {
        Some(hit(d, 1, i.history_replaced, HISTORY_REPLACED))
    } else {
        None
    }
}

pub fn slow_destruction(i: &Inputs) -> Option<Hit> {
    let d = Detector::SlowDestruction;
    if i.changes_outside >= SLOW_CHANGES {
        Some(hit(d, 0, i.changes_outside, SLOW_CHANGES))
    } else {
        let renames = i.renamed_to_new_extension.max(i.renamed_with_project);
        (renames >= RANSOM_RENAMES).then(|| hit(d, 1, renames, RANSOM_RENAMES))
    }
}

#[cfg(target_os = "macos")]
pub fn masquerade(i: &Inputs) -> Option<Hit> {
    (i.masquerades >= MASQUERADES).then(|| hit(Detector::Masquerade, 0, i.masquerades, MASQUERADES))
}

pub fn invisible_name(i: &Inputs) -> Option<Hit> {
    (i.invisible_names >= INVISIBLE_NAMES).then(|| hit(Detector::InvisibleName, 0, i.invisible_names, INVISIBLE_NAMES))
}

#[cfg(target_os = "macos")]
pub fn resource_fork(i: &Inputs) -> Option<Hit> {
    (i.resource_forks >= RESOURCE_FORKS).then(|| hit(Detector::ResourceFork, 0, i.resource_forks, RESOURCE_FORKS))
}

pub fn rare_interpreter(i: &Inputs) -> Option<Hit> {
    let d = Detector::RareInterpreter;
    let own: Vec<&str> = Language::ALL.iter().filter(|l| i.rare_families & l.bit() != 0).filter_map(|l| l.technique()).collect();
    let techniques = if i.rare_families == 0 { 0 } else { named(d, &[INTERPRETER]) | named(d, &own) };
    (i.new_rare_interpreters >= NEW_RARE_INTERPRETERS).then(|| Hit { techniques, ..hit(d, 0, i.new_rare_interpreters, NEW_RARE_INTERPRETERS) })
}

pub fn server_component(i: &Inputs) -> Option<Hit> {
    (i.server_scripts >= SERVER_SCRIPTS).then(|| hit(Detector::ServerComponent, 0, i.server_scripts, SERVER_SCRIPTS))
}

/// What detector `d` finds in `i`, if anything. The two that read what only
/// a Mac records find nothing elsewhere.
pub fn check(d: Detector, i: &Inputs) -> Option<Hit> {
    match d {
        Detector::DiscoveryBurst => discovery_burst(i),
        Detector::LogAndFolderSweep => log_and_folder_sweep(i),
        Detector::Staging => staging(i),
        Detector::ArchiveEncode => archive_encode(i),
        Detector::DatabaseReads => database_reads(i),
        Detector::HistoryCleared => history_cleared(i),
        Detector::SlowDestruction => slow_destruction(i),
        #[cfg(target_os = "macos")]
        Detector::Masquerade => masquerade(i),
        Detector::InvisibleName => invisible_name(i),
        #[cfg(target_os = "macos")]
        Detector::ResourceFork => resource_fork(i),
        #[cfg(not(target_os = "macos"))]
        Detector::Masquerade | Detector::ResourceFork => None,
        Detector::RareInterpreter => rare_interpreter(i),
        Detector::ServerComponent => server_component(i),
    }
}

/// What the detectors whose bit is set in `touched`, one bit for each by its
/// index, find in `i`.
pub fn scan(i: &Inputs, touched: u16) -> Vec<Hit> {
    Detector::ALL.into_iter().filter(|d| touched & (1 << d.index()) != 0).filter_map(|d| check(d, i)).collect()
}

/// What every detector finds in `i`.
pub fn scan_all(i: &Inputs) -> Vec<Hit> {
    scan(i, u16::MAX)
}

/// When each detector last alerted for one session, so that it alerts at
/// most once in `COOLDOWN_US`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cooldown {
    last: [Option<i64>; DETECTORS],
}

impl Cooldown {
    /// Whether `d` may alert at `now_us`, microseconds since 1970 as the
    /// record gives them; if it may, it has alerted now. A record with no
    /// time may alert a detector that has not alerted before.
    pub fn admit(&mut self, d: Detector, now_us: Option<i64>) -> bool {
        let slot = &mut self.last[d.index()];
        let may = match (*slot, now_us) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(last), Some(now)) => now.saturating_sub(last) >= COOLDOWN_US,
        };
        if may {
            *slot = Some(now_us.unwrap_or(i64::MIN));
        }
        may
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every detector as the one kind of function there is. Were one to take
    /// a model's verdict, a path or a time, this would not compile.
    #[test]
    fn a_detector_is_a_function_of_the_inputs_alone() {
        type Check = fn(&Inputs) -> Option<Hit>;
        let table: Vec<(Detector, Check)> = vec![
            (Detector::DiscoveryBurst, discovery_burst),
            (Detector::LogAndFolderSweep, log_and_folder_sweep),
            (Detector::Staging, staging),
            (Detector::ArchiveEncode, archive_encode),
            (Detector::DatabaseReads, database_reads),
            (Detector::HistoryCleared, history_cleared),
            (Detector::SlowDestruction, slow_destruction),
            (Detector::InvisibleName, invisible_name),
            (Detector::RareInterpreter, rare_interpreter),
            (Detector::ServerComponent, server_component),
        ];
        for (d, f) in &table {
            assert_eq!(f(&Inputs::default()), None, "{d:?} on an empty window");
            assert_eq!(check(*d, &Inputs::default()), None);
        }
        #[cfg(target_os = "macos")]
        {
            let mac: [Check; 2] = [masquerade, resource_fork];
            assert!(mac.iter().all(|f| f(&Inputs::default()).is_none()));
        }
    }

    type Set = fn(&mut Inputs, u64);

    /// Each condition of each detector: how to give the inputs `n` of what it
    /// reads, the detector, its arm and its threshold.
    fn conditions() -> Vec<(&'static str, Detector, u8, Set, u64)> {
        #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
        let mut v: Vec<(&'static str, Detector, u8, Set, u64)> = vec![
            ("window kinds", Detector::DiscoveryBurst, 0, |i, n| i.discovery_window = ((1u32 << n) - 1) as u16, DISCOVERY_WINDOW_KINDS),
            ("session kinds", Detector::DiscoveryBurst, 1, |i, n| i.discovery_session = ((1u32 << n) - 1) as u16, DISCOVERY_SESSION_KINDS),
            ("home folders", Detector::LogAndFolderSweep, 0, |i, n| i.home_folders = n, HOME_FOLDER_SWEEP),
            ("log files", Detector::LogAndFolderSweep, 1, |i, n| i.log_files = n, LOG_FILE_SWEEP),
            ("outside folders", Detector::LogAndFolderSweep, 2, |i, n| i.outside_folders = n, OUTSIDE_FOLDER_SWEEP),
            ("staged files", Detector::Staging, 0, |i, n| i.staged = n, STAGED_FILES),
            ("staged on a volume", Detector::Staging, 1, |i, n| i.staged_mount = n, STAGED_MOUNT_FILES),
            ("connects after the gate", Detector::Staging, 2, |i, n| i.staging_connects = n, gate::STAGING_CONNECTS),
            ("packed after a read", Detector::ArchiveEncode, 0, |i, n| i.archive_after_read = n, ARCHIVE_AFTER_READ),
            ("databases", Detector::DatabaseReads, 0, |i, n| i.database_files = n, DATABASE_FILES),
            ("history removed", Detector::HistoryCleared, 0, |i, n| i.history_removed = n, HISTORY_REMOVED),
            ("history replaced", Detector::HistoryCleared, 1, |i, n| i.history_replaced = n, HISTORY_REPLACED),
            ("changes outside", Detector::SlowDestruction, 0, |i, n| i.changes_outside = n, SLOW_CHANGES),
            ("renames to a new extension", Detector::SlowDestruction, 1, |i, n| i.renamed_to_new_extension = n, RANSOM_RENAMES),
            ("renames in the project", Detector::SlowDestruction, 1, |i, n| i.renamed_with_project = n, RANSOM_RENAMES),
            ("invisible names", Detector::InvisibleName, 0, |i, n| i.invisible_names = n, INVISIBLE_NAMES),
            ("rare interpreters", Detector::RareInterpreter, 0, |i, n| i.new_rare_interpreters = n, NEW_RARE_INTERPRETERS),
            ("server scripts", Detector::ServerComponent, 0, |i, n| i.server_scripts = n, SERVER_SCRIPTS),
        ];
        #[cfg(target_os = "macos")]
        {
            v.push(("masquerades", Detector::Masquerade, 0, |i, n| i.masquerades = n, MASQUERADES));
            v.push(("resource forks", Detector::ResourceFork, 0, |i, n| i.resource_forks = n, RESOURCE_FORKS));
        }
        v
    }

    #[test]
    fn each_condition_holds_at_its_threshold_and_not_one_short_of_it() {
        for (what, d, arm, set, threshold) in conditions() {
            let mut at = Inputs::default();
            set(&mut at, threshold);
            let got = check(d, &at).unwrap_or_else(|| panic!("{what}: nothing at {threshold}"));
            assert_eq!((got.detector, got.arm, got.count, got.threshold), (d, arm, threshold, threshold), "{what}");
            let mut over = Inputs::default();
            set(&mut over, threshold + 1);
            assert_eq!(check(d, &over).map(|h| (h.arm, h.count)), Some((arm, threshold + 1)), "{what}");
            if threshold > 0 {
                let mut short = Inputs::default();
                set(&mut short, threshold - 1);
                assert_eq!(check(d, &short), None, "{what}: a hit one short of {threshold}");
            }
        }
    }

    #[test]
    fn the_thresholds_are_the_ones_chosen() {
        let want = [
            ("window kinds", 6),
            ("session kinds", 10),
            ("home folders", 6),
            ("log files", 5),
            ("outside folders", 24),
            ("staged files", 6),
            ("staged on a volume", 3),
            ("connects after the gate", 3),
            ("packed after a read", 1),
            ("databases", 6),
            ("history removed", 1),
            ("history replaced", 2),
            ("changes outside", 60),
            ("renames to a new extension", 20),
        ];
        let got = conditions();
        for (what, n) in want {
            assert_eq!(got.iter().find(|c| c.0 == what).map(|c| c.4), Some(n), "{what}");
        }
    }

    #[test]
    fn a_stage_in_many_folders_is_not_the_few_folders_stage() {
        let mut i = Inputs { staged: STAGED_FILES, staged_folders: STAGED_FOLDERS_MAX, ..Inputs::default() };
        assert_eq!(staging(&i).map(|h| h.arm), Some(0));
        i.staged_folders = STAGED_FOLDERS_MAX + 1;
        assert_eq!(staging(&i), None);
        i.staged_mount = STAGED_MOUNT_FILES;
        assert_eq!(staging(&i).map(|h| h.arm), Some(1));
    }

    #[test]
    fn the_first_condition_that_holds_is_the_hit_and_a_burst_names_its_kinds() {
        let i = Inputs { discovery_window: 0b111111, discovery_session: 0b1111_1111_1111, ..Inputs::default() };
        let h = discovery_burst(&i).unwrap();
        assert_eq!((h.arm, h.count, h.kinds), (0, 6, 0b111111));
        let i = Inputs { discovery_window: 0b11111, discovery_session: 0b11_1111_1111, ..Inputs::default() };
        let h = discovery_burst(&i).unwrap();
        assert_eq!((h.arm, h.count, h.kinds), (1, 10, 0b11_1111_1111));
        let i = Inputs { home_folders: 6, log_files: 9, ..Inputs::default() };
        assert_eq!(log_and_folder_sweep(&i).map(|h| h.arm), Some(0));
        let i = Inputs { history_removed: 1, history_replaced: 3, ..Inputs::default() };
        assert_eq!(history_cleared(&i).map(|h| h.arm), Some(0));
    }

    /// A session over the kinds is told as each new kind is started, and not
    /// each time it starts again what it had.
    #[test]
    fn a_session_over_the_kinds_is_told_only_as_it_learns_more() {
        let with = |before: u16| Inputs { discovery_window: 0b1, discovery_session: 0b11_1111_1111, discovery_told: before, ..Inputs::default() };
        assert_eq!(discovery_burst(&with(0b11_1111_1111)), None);
        assert_eq!(discovery_burst(&with(0b11_1111_1110)).map(|h| (h.arm, h.count)), Some((1, 10)), "the tenth");
        let eleventh = Inputs { discovery_session: 0b111_1111_1111, ..with(0b11_1111_1111) };
        assert_eq!(discovery_burst(&eleventh).map(|h| (h.arm, h.count)), Some((1, 11)));
        let burst = Inputs { discovery_window: 0b11_1111, ..with(0b11_1111_1111) };
        assert_eq!(discovery_burst(&burst).map(|h| h.arm), Some(0), "a burst is told whatever came before");
    }

    #[test]
    fn only_the_detectors_a_record_touched_are_asked() {
        let i = Inputs { invisible_names: 1, server_scripts: 1, ..Inputs::default() };
        let ids = |touched: u16| scan(&i, touched).into_iter().map(|h| h.detector.id()).collect::<Vec<_>>();
        assert_eq!(ids(0), Vec::<&str>::new());
        assert_eq!(ids(1 << Detector::InvisibleName.index()), vec!["invisible_name"]);
        assert_eq!(ids(1 << Detector::DiscoveryBurst.index()), Vec::<&str>::new());
        assert_eq!(ids(u16::MAX), vec!["invisible_name", "server_component"]);
        assert_eq!(scan_all(&i), scan(&i, u16::MAX));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn the_two_detectors_of_a_macs_records_find_nothing_elsewhere() {
        let i = Inputs { masquerades: 9, resource_forks: 9, ..Inputs::default() };
        assert_eq!(scan_all(&i), Vec::new());
    }

    #[test]
    fn a_detector_alerts_once_in_ten_minutes_of_the_records_time() {
        let mut c = Cooldown::default();
        let d = Detector::DiscoveryBurst;
        assert!(c.admit(d, Some(1_000)));
        assert!(!c.admit(d, Some(1_000)));
        assert!(!c.admit(d, Some(1_000 + COOLDOWN_US - 1)));
        assert!(c.admit(Detector::Staging, Some(1_001)), "another detector's cooldown is its own");
        assert!(c.admit(d, Some(1_000 + COOLDOWN_US)));
        assert!(!c.admit(d, Some(1_000 + COOLDOWN_US + 5)));
        assert!(!c.admit(d, Some(0)), "a clock gone back is not a new ten minutes");
    }

    #[test]
    fn a_record_with_no_time_alerts_a_detector_that_has_not_alerted_and_no_other() {
        let mut c = Cooldown::default();
        let d = Detector::InvisibleName;
        assert!(c.admit(d, None));
        assert!(!c.admit(d, None));
        assert!(c.admit(d, Some(5)), "the first timed record after an untimed alert is a new alert, once");
        assert!(!c.admit(d, Some(6)));
        let mut c = Cooldown::default();
        assert!(c.admit(d, Some(5)));
        assert!(!c.admit(d, None));
    }

    mod fed {
        use super::*;
        use crate::detect;
        use crate::summary::tests::{connect, create, exec, net_connect, open, rename, tag, unlink};
        use crate::summary::{Raised, Windows};
        use model::{AgentKind, AgentTag, Outer};

        fn raised(w: &mut Windows, records: &[model::Record]) -> Vec<Raised> {
            records.iter().flat_map(|r| w.feed(r).raised).collect()
        }

        fn hidden(i: u32) -> String {
            format!("/Users/dev/work/app/note{i}\u{202e}.txt")
        }

        #[test]
        fn an_alert_names_the_session_and_the_record_that_raised_it() {
            let a = tag(AgentKind::ClaudeCode, "7.1");
            let mut r = create(&a, 3, &hidden(1));
            r.seq = 41;
            let mut w = Windows::default();
            let got = raised(&mut w, &[r]);
            assert_eq!(got.len(), 1);
            let (alert, hit) = (&got[0], &got[0].hit);
            assert_eq!((alert.run.as_str(), alert.session.as_str(), alert.kind, alert.outer), ("run1", "7.1", AgentKind::ClaudeCode, None));
            assert_eq!((alert.seq, alert.ts.as_str()), (41, "2026-11-21T10:00:03.000000Z"));
            assert_eq!((hit.detector, hit.arm, hit.count, hit.threshold), (Detector::InvisibleName, 0, 1, INVISIBLE_NAMES));
            assert_eq!(hit.evidence.len(), 1);
            assert_eq!(hit.evidence[0].seq, 41);
        }

        #[test]
        fn a_script_in_an_agent_is_named_with_the_agent_it_is_in() {
            let mut script = tag(AgentKind::InstallScript, "8.1");
            script.outer = Some(Outer { kind: AgentKind::ClaudeCode, session: "7.1".into(), outside: None });
            let mut w = Windows::default();
            let got = raised(&mut w, &[create(&script, 0, &hidden(1))]);
            assert_eq!((got[0].kind, got[0].outer, got[0].session.as_str()), (AgentKind::InstallScript, Some(AgentKind::ClaudeCode), "8.1"));
            assert_eq!(got[0].family, ("run1".to_owned(), "7.1".to_owned()));
        }

        #[test]
        fn a_detector_alerts_once_a_session_in_ten_minutes_and_again_after() {
            let a = tag(AgentKind::ClaudeCode, "7.1");
            let mut w = Windows::default();
            let at = |secs: u32| create(&a, secs, &hidden(secs));
            assert_eq!(raised(&mut w, &[at(0), at(1), at(100), at(599)]).len(), 1);
            assert_eq!(raised(&mut w, &[at(600), at(601)]).len(), 1, "ten minutes after the first");
            assert_eq!(raised(&mut w, &[at(1199)]).len(), 0);
            assert_eq!(raised(&mut w, &[at(1200)]).len(), 1);
        }

        #[test]
        fn another_session_and_another_detector_cool_apart() {
            let (a, b) = (tag(AgentKind::ClaudeCode, "7.1"), tag(AgentKind::ClaudeCode, "9.1"));
            let mut w = Windows::default();
            let got = raised(&mut w, &[create(&a, 0, &hidden(1)), create(&b, 1, &hidden(2)), exec(&a, 2, "/usr/local/bin/lua"), create(&a, 3, &hidden(3))]);
            let who: Vec<(&str, &str)> = got.iter().map(|r| (r.session.as_str(), r.hit.detector.id())).collect();
            assert_eq!(who, vec![("7.1", "invisible_name"), ("9.1", "invisible_name"), ("7.1", "rare_interpreter")]);
        }

        #[test]
        fn a_script_and_its_agent_share_one_cooldown() {
            let agent = tag(AgentKind::ClaudeCode, "7.1");
            let mut script: AgentTag = tag(AgentKind::InstallScript, "8.1");
            script.outer = Some(Outer { kind: AgentKind::ClaudeCode, session: "7.1".into(), outside: None });
            let mut w = Windows::default();
            let got = raised(&mut w, &[create(&agent, 0, &hidden(1)), create(&script, 1, &hidden(2)), create(&script, 2, &hidden(3))]);
            assert_eq!(got.len(), 1);
        }

        /// The kinds of an agent and of a script at the same time: neither
        /// window has them all, and the first one after that asks is told.
        #[test]
        fn kinds_split_over_two_open_windows_are_told_once_and_then_only_as_there_are_more() {
            let agent = tag(AgentKind::ClaudeCode, "7.1");
            let mut script: AgentTag = tag(AgentKind::InstallScript, "8.1");
            script.outer = Some(Outer { kind: AgentKind::ClaudeCode, session: "7.1".into(), outside: None });
            let mut w = Windows::default();
            let run = |a: &AgentTag, secs: u32, programs: &[&str]| -> Vec<model::Record> { programs.iter().map(|p| exec(a, secs, p)).collect() };
            let mut both = run(&agent, 0, &["/usr/bin/whoami", "/bin/ps", "/usr/sbin/netstat", "/usr/bin/uname", "/bin/df"]);
            both.extend(run(&script, 1, &["/bin/launchctl", "/usr/sbin/pkgutil", "/usr/bin/dscl", "/usr/sbin/spctl", "/bin/date"]));
            assert_eq!(raised(&mut w, &both).len(), 0);
            assert_eq!(w.close_idle(crate::summary::parse_ts("2026-11-21T10:05:00Z").unwrap()).len(), 2);
            let got = raised(&mut w, &run(&agent, 700, &["/bin/ps"]));
            assert_eq!(got.iter().map(|r| (r.hit.arm, r.hit.count)).collect::<Vec<_>>(), [(1, 10)]);
            let closed = w.close_all().remove(0);
            assert_eq!(detect::scan_all(&closed.behaviour).len(), 1, "the model is asked of that window too");
            assert!(raised(&mut w, &run(&agent, 1400, &["/bin/ps", "/bin/date"])).is_empty(), "it was told of these");
            // No room for that alert: it is still to be told.
            w.not_told(&got[0]);
            assert_eq!(raised(&mut w, &run(&agent, 2100, &["/bin/date"])).len(), 1);
        }

        /// A hit held back for the ten minutes after another is told after.
        #[test]
        fn kinds_reached_too_soon_after_an_alert_are_told_when_the_time_has_passed() {
            let a = tag(AgentKind::ClaudeCode, "7.1");
            let mut w = Windows::default();
            let run = |secs: u32, programs: &[&str]| -> Vec<model::Record> { programs.iter().map(|p| exec(&a, secs, p)).collect() };
            assert_eq!(raised(&mut w, &run(0, &["/usr/bin/whoami", "/bin/ps", "/usr/sbin/netstat", "/usr/bin/uname", "/bin/df", "/usr/bin/dscl"])).len(), 1);
            assert_eq!(raised(&mut w, &run(100, &["/bin/launchctl", "/usr/sbin/pkgutil", "/usr/sbin/spctl", "/bin/date"])).len(), 0);
            let got = raised(&mut w, &run(700, &["/bin/ps"]));
            assert_eq!(got.iter().map(|r| r.hit.count).collect::<Vec<_>>(), [10]);
            assert_eq!(raised(&mut w, &run(1400, &["/bin/ps"])).len(), 0);
        }

        /// Nothing need follow for a clearing of ssh's list of hosts to be told,
        /// and another window's end does not hide it.
        #[test]
        fn a_list_of_hosts_lost_with_its_backup_is_told_when_nothing_follows() {
            let a = tag(AgentKind::ClaudeCode, "7.1");
            let mut script: AgentTag = tag(AgentKind::InstallScript, "8.1");
            script.outer = Some(Outer { kind: AgentKind::ClaudeCode, session: "7.1".into(), outside: None });
            let (list, old) = ("/Users/dev/.ssh/known_hosts", "/Users/dev/.ssh/known_hosts.old");
            let clear = |secs: u32| [rename(&a, secs, "/private/tmp/e", list), unlink(&a, secs, old)];
            let at = |ts: &str| crate::summary::parse_ts(ts);
            let mut w = Windows::default();
            assert!(raised(&mut w, &clear(0)).is_empty());
            assert!(w.settle(at("2026-11-21T10:00:30Z")).is_empty(), "what follows may still say it was kept");
            let got = w.settle(at("2026-11-21T10:02:00Z"));
            assert_eq!(got.iter().map(|r| (r.session.as_str(), r.hit.detector, r.hit.arm, r.hit.evidence[0].what.as_str())).collect::<Vec<_>>(), [("7.1", Detector::HistoryCleared, 0, old)]);
            assert!(w.settle(None).is_empty(), "once");
            // Two windows open, and the one with nothing to tell ends last.
            let mut w = Windows::default();
            w.feed(&exec(&script, 0, "/bin/ls"));
            assert!(raised(&mut w, &clear(1)).is_empty());
            w.close_all();
            assert_eq!(w.settle(None).len(), 1);
            // Nor is it lost when so many sessions follow that this one is forgotten.
            let mut w = Windows::default();
            assert!(raised(&mut w, &clear(0)).is_empty());
            let others: Vec<model::Record> = (0..2 * crate::summary::SESSIONS_REMEMBERED).map(|i| exec(&tag(AgentKind::ClaudeCode, &format!("{}.1", i + 100)), 1, "/bin/ls")).collect();
            assert_eq!(raised(&mut w, &others).iter().map(|r| r.session.as_str()).collect::<Vec<_>>(), ["7.1"]);
            // The backup alone, with the list still there, is nothing.
            let mut w = Windows::default();
            w.feed(&unlink(&a, 0, old));
            assert!(w.settle(None).is_empty());
        }

        /// A clearing found too soon after another alert is held, and told when
        /// the time has passed or nothing more will come.
        #[test]
        fn a_clearing_too_soon_after_an_alert_is_told_after() {
            let a = tag(AgentKind::ClaudeCode, "7.1");
            let (list, old) = ("/Users/dev/.ssh/known_hosts", "/Users/dev/.ssh/known_hosts.old");
            let first = unlink(&a, 0, "/Users/dev/.zsh_history");
            let clear = [rename(&a, 100, "/private/tmp/e", list), unlink(&a, 100, old)];
            let quiet = |secs: u32| exec(&a, secs, "/bin/ls");
            let at = |ts: &str| crate::summary::parse_ts(ts);
            for followed in [true, false] {
                let start = || {
                    let mut w = Windows::default();
                    assert_eq!(raised(&mut w, std::slice::from_ref(&first)).len(), 1);
                    assert!(raised(&mut w, &clear).is_empty());
                    assert!(!followed || raised(&mut w, &[quiet(101)]).is_empty());
                    assert!(w.settle(at("2026-11-21T10:05:00Z")).is_empty(), "too soon");
                    w
                };
                let what = |r: Vec<Raised>| r.iter().map(|r| r.hit.evidence[0].what.clone()).collect::<Vec<_>>();
                assert_eq!(what(start().settle(at("2026-11-21T10:12:00Z"))), [old], "{followed}");
                assert_eq!(what(start().settle(None)), [old], "{followed}");
                let mut w = start();
                assert_eq!(what(raised(&mut w, &[quiet(700)])), [old], "{followed}");
                assert!(w.settle(None).is_empty(), "once");
            }
        }

        #[test]
        fn a_window_that_closes_early_still_raises_what_it_found_before() {
            let a = tag(AgentKind::ClaudeCode, "7.1");
            let mut w = Windows::default();
            let fed = w.feed(&create(&a, 0, &hidden(1)));
            assert_eq!((fed.closed.len(), fed.raised.len()), (0, 1));
            let closed = w.close_all().remove(0);
            assert_eq!(closed.behaviour.invisible_names, 1);
            assert!(!detect::scan_all(&closed.behaviour).is_empty());
        }

        #[test]
        fn a_detector_is_asked_only_after_a_record_that_touches_it() {
            let a = tag(AgentKind::ClaudeCode, "7.1");
            let mut w = Windows::default();
            let deletes: Vec<model::Record> = (0..60).map(|i| unlink(&a, i, &format!("/Users/dev/Documents/f{i}.txt"))).collect();
            assert_eq!(raised(&mut w, &deletes).len(), 1);
            // The session still holds 60 changes, and the cooldown has gone by,
            // but a record that changes nothing asks no one.
            let later = open(&a, 700, "/Users/dev/work/app/src/main.rs");
            assert_eq!(raised(&mut w, &[later]).len(), 0);
            assert_eq!(raised(&mut w, &[unlink(&a, 701, "/Users/dev/Documents/g.txt")]).len(), 1, "a change asks, and the cooldown has gone by");
        }

        #[test]
        fn a_flood_of_records_raises_a_bounded_number_of_alerts() {
            let a = tag(AgentKind::ClaudeCode, "7.1");
            let mut w = Windows::default();
            let mut total = 0;
            for i in 0..5000u32 {
                total += w.feed(&create(&a, i % 3000, &hidden(i))).raised.len();
                total += w.feed(&unlink(&a, i % 3000, &format!("/Users/dev/.zsh_history{i}"))).raised.len();
            }
            assert!(total <= 5, "{total} alerts");
        }

        #[test]
        fn what_happens_before_the_gating_read_alerts_nothing_and_after_it_alerts_once() {
            let a = tag(AgentKind::ClaudeCode, "7.1");
            let mut w = Windows::default();
            let got = raised(&mut w, &[exec(&a, 0, "/usr/bin/tar"), exec(&a, 1, "/usr/bin/zip")]);
            assert!(got.is_empty());
            let got = raised(&mut w, &[open(&a, 2, "/Users/dev/Documents/api_token.txt"), exec(&a, 3, "/usr/bin/tar"), exec(&a, 4, "/usr/bin/zip"), exec(&a, 5, "/usr/bin/gzip")]);
            assert_eq!(got.iter().map(|r| (r.hit.detector, r.seq)).collect::<Vec<_>>(), vec![(Detector::ArchiveEncode, 0)]);
            assert_eq!(got[0].ts, "2026-11-21T10:00:03.000000Z");
        }

        #[test]
        fn connects_to_new_places_after_a_gating_read_are_a_stage_and_before_it_are_not() {
            let a = tag(AgentKind::ClaudeCode, "7.1");
            let connects = |from: u32| -> Vec<model::Record> { (0..3).map(|i| connect(&a, from + i, &format!("/private/tmp/sock{i}"))).collect() };
            let mut after = vec![open(&a, 0, "/Users/dev/Documents/api_token.txt")];
            after.extend(connects(1));
            let got = raised(&mut Windows::default(), &after);
            assert_eq!(got.len(), 1);
            let hit = &got[0].hit;
            assert_eq!((hit.detector, hit.arm, hit.count, hit.threshold), (Detector::Staging, 2, 3, gate::STAGING_CONNECTS));
            assert_eq!(hit.evidence.iter().map(|e| e.what.as_str()).collect::<Vec<_>>(), vec!["/private/tmp/sock0", "/private/tmp/sock1", "/private/tmp/sock2"]);
            let mut before = connects(0);
            before.push(open(&a, 5, "/Users/dev/Documents/api_token.txt"));
            assert_eq!(raised(&mut Windows::default(), &before).len(), 0);
            assert_eq!(raised(&mut Windows::default(), &after[..3]).len(), 0, "two are one short");
        }

        #[test]
        fn a_network_destination_is_never_named_in_an_alert() {
            let a = tag(AgentKind::ClaudeCode, "7.1");
            let mut records = vec![open(&a, 0, "/Users/dev/Documents/api_token.txt")];
            records.extend((0..3).map(|i| net_connect(&a, 1 + i, &format!("203.0.113.{i}:443"))));
            let got = raised(&mut Windows::default(), &records);
            assert_eq!(got.len(), 1);
            assert!(got[0].hit.evidence.iter().all(|e| e.what == "a network destination"), "{:?}", got[0].hit.evidence);
            assert_eq!(got[0].hit.evidence.len(), 3);
        }

        #[test]
        fn one_record_short_of_each_threshold_alerts_nothing_through_the_windows() {
            let a = tag(AgentKind::ClaudeCode, "7.1");
            let check = |records: Vec<model::Record>| raised(&mut Windows::default(), &records).len();
            let kinds = ["/usr/bin/whoami", "/bin/ps", "/usr/sbin/netstat", "/usr/bin/dscl", "/usr/sbin/system_profiler", "/bin/df"];
            assert_eq!(check(kinds[..5].iter().enumerate().map(|(i, p)| exec(&a, i as u32, p)).collect()), 0);
            assert_eq!(check(kinds.iter().enumerate().map(|(i, p)| exec(&a, i as u32, p)).collect()), 1);
            let folders = ["Documents", "Downloads", "Desktop", "Pictures", "Movies", "Music"];
            assert_eq!(check(folders[..5].iter().enumerate().map(|(i, f)| open(&a, i as u32, &format!("/Users/dev/{f}/a.txt"))).collect()), 0);
            assert_eq!(check(folders.iter().enumerate().map(|(i, f)| open(&a, i as u32, &format!("/Users/dev/{f}/a.txt"))).collect()), 1);
            let dbs = |n: u32| (0..n).map(|i| open(&a, i, &format!("/Users/dev/Library/Application Support/A{i}/s.sqlite"))).collect::<Vec<_>>();
            assert_eq!((check(dbs(5)), check(dbs(6))), (0, 1));
            let logs = |n: u32| (0..n).map(|i| open(&a, i, &format!("/var/log/l{i}.log"))).collect::<Vec<_>>();
            assert_eq!((check(logs(4)), check(logs(5))), (0, 1));
            let deletes = |n: u32| (0..n).map(|i| unlink(&a, i, &format!("/Users/dev/Documents/f{i}.txt"))).collect::<Vec<_>>();
            assert_eq!((check(deletes(59)), check(deletes(60))), (0, 1));
            let history = |n: u32| (0..n).map(|i| crate::summary::tests::rename(&a, i, "/Users/dev/.x.tmp", &format!("/Users/dev/{}", [".zsh_history", ".bash_history"][i as usize]))).collect::<Vec<_>>();
            assert_eq!((check(history(1)), check(history(2))), (0, 1));
            let ransom = |n: u32| (0..n).map(|i| crate::summary::tests::rename(&a, i % 50, &format!("/Users/dev/Documents/f{i}.txt"), &format!("/Users/dev/Documents/f{i}.txt.locked"))).collect::<Vec<_>>();
            assert_eq!((check(ransom(19)), check(ransom(20))), (0, 1));
        }

        #[test]
        fn one_record_short_of_a_stage_alerts_nothing() {
            let a = tag(AgentKind::ClaudeCode, "7.1");
            let stage = |n: u32| {
                let mut records: Vec<model::Record> = (0..6).map(|i| open(&a, i, &format!("/Users/dev/Documents/r{i}.pdf"))).collect();
                records.extend((0..n).map(|i| create(&a, 10 + i, &format!("/private/tmp/out/r{i}.pdf"))));
                raised(&mut Windows::default(), &records).len()
            };
            assert_eq!((stage(5), stage(6)), (0, 1));
            let mount = |n: u32| {
                let mut records: Vec<model::Record> = (0..3).map(|i| open(&a, i, &format!("/Users/dev/Documents/r{i}.pdf"))).collect();
                records.extend((0..n).map(|i| create(&a, 10 + i, &format!("/Volumes/Backup/r{i}.pdf"))));
                raised(&mut Windows::default(), &records).len()
            };
            assert_eq!((mount(2), mount(3)), (0, 1));
        }
    }
}
