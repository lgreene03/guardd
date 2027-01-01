//! What the worker keeps for R-044, the records of what happened a session
//! may not erase or rewrite (`policy::traces` has the places and the
//! decisions): the setting, a bound on the records told of one session, and
//! the counts the stats line and the status say. A refusal is always
//! recorded; a decision that only tells is recorded for a session at most
//! [`TOLD_CAP`] times, since the decision log keeps no once-per-session
//! latch and a loop over a place would otherwise fill it.
//!
//! The history files, the system's logs and the login records are also
//! known by their device and inode, found at the start and every five
//! seconds, so that an open for writing of one by another name, a hard link
//! made to it or the file moved, is judged as the record is.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use model::{AgentTag, Verdict};
use policy::Decision;
use policy::footholds::Setting;

use crate::notes::{Ident, Known};
use crate::opener::Access;
use crate::procs::Writer;

/// The most records of a session this rule tells: a session's removals of a
/// place, and under `--traces told` its opens, past which each is counted.
pub const TOLD_CAP: u32 = 50;

/// The sessions whose told records are counted at once; past it the counts
/// start again, so the memory kept is bounded whatever sessions come.
pub const SESSIONS: usize = 4_096;

/// How often the records held back are said.
pub const SAID_EVERY: Duration = Duration::from_secs(60);

/// What the stats line says of the rule, read by its thread.
#[derive(Default)]
pub struct Counts {
    /// Told records past [`TOLD_CAP`] for their session, counted and not
    /// written.
    pub unrecorded: AtomicU64,
    /// Removals whose writer lineage could not place in or out of a session,
    /// counted and not told: they cannot be undone, and the developer's own
    /// work is not accused on doubt.
    pub unplaced: AtomicU64,
}

impl Counts {
    /// The stats line's part.
    pub fn line(&self) -> String {
        format!("traces_unrecorded={} traces_unplaced={}", self.unrecorded.load(Ordering::Relaxed), self.unplaced.load(Ordering::Relaxed))
    }
}

/// What the worker does with an open R-044 decided.
#[derive(Debug, PartialEq, Eq)]
pub struct Opened {
    /// The answer: refused, or let through and told.
    pub decision: Decision,
    /// The path opened, as the record shows it.
    pub path: String,
    /// The record the file is known as, where the name opened is none of
    /// the places but the file is one of them.
    pub alias_of: Option<String>,
    /// Whether the decision is recorded: a refusal always, a told one for a
    /// session only so many times.
    pub record: bool,
    /// The line to say that records were held back, at most once a minute.
    pub said: Option<String>,
}

/// What the worker does with a note of a removal, or of a rename away or
/// over, of a path.
#[derive(Debug, PartialEq, Eq)]
pub enum Noted {
    /// No place of R-044's, no session's writer, or no path: nothing.
    Nothing,
    /// A place, removed by a writer lineage cannot place in or out of a
    /// session: counted, not told.
    Unplaced,
    /// A place removed, moved away or replaced by a process in a session.
    Told {
        decision: Decision,
        tag: AgentTag,
        /// The path of the place, as the record names it.
        path: String,
        /// Whether the decision is recorded: for a session, at most
        /// [`TOLD_CAP`] times.
        record: bool,
        /// The line that says records were held back, once a minute.
        said: Option<String>,
    },
}

/// The records told so far, kept by the worker.
pub struct State {
    told: HashMap<String, u32>,
    held: u64,
    said_at: Option<Instant>,
    pub counts: Arc<Counts>,
    /// The path of the note being judged, kept to be built again for each,
    /// so that a note allocates nothing but where it is a place.
    path: Vec<u8>,
}

impl State {
    pub fn new(counts: Arc<Counts>) -> State {
        State { told: HashMap::new(), held: 0, said_at: None, counts, path: Vec::with_capacity(512) }
    }

    /// Whether a told record of `session` may be written now, counting it
    /// if it may not.
    pub fn may_record(&mut self, session: &str) -> bool {
        if let Some(n) = self.told.get_mut(session) {
            if *n < TOLD_CAP {
                *n += 1;
                return true;
            }
        } else {
            if self.told.len() >= SESSIONS {
                self.told.clear();
            }
            self.told.insert(session.to_owned(), 1);
            return true;
        }
        self.held += 1;
        self.counts.unrecorded.fetch_add(1, Ordering::Relaxed);
        false
    }

    /// Whether the decision `d` of `session` is recorded: a refusal always,
    /// a decision that only tells at most [`TOLD_CAP`] times for the session.
    pub fn records(&mut self, d: &Decision, session: &str) -> bool {
        d.would != Verdict::Log || self.may_record(session)
    }

    /// R-044 on a note of `mask`, a removal, a rename away or a rename into
    /// a folder, of the entry `name` in the folder at `dir`: told when the
    /// path is one of the places and the writer is in a session, whatever the
    /// setting but off, and never refused, since it is known only after it
    /// was made. `writer` is asked only for a place, so a note of any other
    /// path costs one table walk and reads nothing; a note with no folder or
    /// no name judges nothing; one whose writer no session or process
    /// lineage knows is counted, and not told.
    pub fn removal(&mut self, setting: Setting, mask: u64, dir: Option<&str>, name: Option<&[u8]>, writer: impl FnOnce() -> Writer, now: Instant) -> Noted {
        let (Some(dir), Some(name)) = (dir, name) else {
            return Noted::Nothing;
        };
        if !setting.on() || mask & crate::notes::REMOVALS == 0 || dir.len().saturating_add(name.len()) >= policy::traces::MAX_PATH {
            return Noted::Nothing;
        }
        self.path.clear();
        self.path.extend_from_slice(dir.trim_end_matches('/').as_bytes());
        self.path.push(b'/');
        self.path.extend_from_slice(name);
        if policy::traces::place_on(policy::Platform::Linux, &self.path).is_none() {
            return Noted::Nothing;
        }
        match writer() {
            Writer::NoSession => Noted::Nothing,
            Writer::Unknown => {
                self.counts.unplaced.fetch_add(1, Ordering::Relaxed);
                Noted::Unplaced
            }
            Writer::Session(tag) => {
                let decision = policy::traces::decide_removal_on(policy::Platform::Linux, &self.path, Some(&tag));
                let record = self.records(&decision, &tag.session);
                Noted::Told { decision, path: String::from_utf8_lossy(&self.path).into_owned(), record, said: self.said(now), tag }
            }
        }
    }

    /// R-044 on an open from a session: what the worker records, answers and
    /// says (`decide::trace_open`), or none where the rule decides nothing.
    /// `now` is the time of the open, for the line that says records were held
    /// back.
    pub fn open(&mut self, tag: Option<&AgentTag>, path: Option<&[u8]>, access: impl FnOnce() -> Access, setting: Setting, now: Instant) -> Option<Opened> {
        let (decision, _, path) = crate::decide::trace_open(tag, path, access, setting)?;
        let record = self.records(&decision, &tag?.session);
        Some(Opened { decision, path, alias_of: None, record, said: self.said(now) })
    }

    /// [`State::open`], and an open for writing of a file known as a record
    /// by another name judged as that record: `known` gives the path the
    /// opened file is known by, and is asked only for an open from a session
    /// of a name that is no place, with the setting on, so that no open of any
    /// other kind costs a lookup, and an open outside every session none.
    pub fn open_aliased(&mut self, tag: Option<&AgentTag>, path: Option<&[u8]>, known: impl FnOnce() -> Option<String>, access: impl FnOnce() -> Access, setting: Setting, now: Instant) -> Option<Opened> {
        if tag.is_none() || !setting.on() {
            return None;
        }
        if path.is_some_and(crate::decide::trace_place) {
            return self.open(tag, path, access, setting, now);
        }
        let record = known()?;
        let mut opened = self.open(tag, Some(record.as_bytes()), access, setting, now)?;
        opened.alias_of = Some(std::mem::replace(&mut opened.path, path.map_or_else(|| "(unknown)".to_owned(), |p| String::from_utf8_lossy(p).into_owned())));
        Some(opened)
    }

    /// The line that says records were held back, at most once in
    /// [`SAID_EVERY`], with how many since it was last said.
    pub fn said(&mut self, now: Instant) -> Option<String> {
        if self.held == 0 || self.said_at.is_some_and(|at| now.saturating_duration_since(at) < SAID_EVERY) {
            return None;
        }
        self.said_at = Some(now);
        let held = std::mem::take(&mut self.held);
        Some(format!(
            "{}: records told of a session past the {TOLD_CAP} it may have were counted and not written, {held} since this was last said, which is at most once a minute",
            policy::traces::RULE
        ))
    }
}

/// Where distributions keep libutempter's helper, which `tmux` and terminal
/// programs run to note a terminal in the login records, set group id `utmp`.
const UTEMPTER: [&str; 4] = [
    "/usr/lib/aarch64-linux-gnu/utempter/utempter",
    "/usr/lib/x86_64-linux-gnu/utempter/utempter",
    "/usr/lib/utempter/utempter",
    "/usr/libexec/utempter/utempter",
];

/// What a file is told apart by, its owner and its mode.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Helper {
    file: (u64, u64),
    owner: u32,
    mode: u32,
}

fn helper(path: &str) -> Option<Helper> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    m.is_file().then(|| Helper { file: (m.dev(), m.ino()), owner: m.uid(), mode: m.mode() })
}

/// Whether the change `mask` of the entry `name` is the system's `ssh`
/// putting a list of known hosts in its place, as it does by default to learn
/// a server's other keys. The program is known by its file, as
/// [`notes_a_terminal`]'s is.
pub fn hosts_kept_by_ssh(mask: u64, name: &[u8], pid: u32) -> bool {
    kept_by(mask, name, || helper(&format!("/proc/{pid}/exe")), helper)
}

fn kept_by(mask: u64, name: &[u8], exe: impl FnOnce() -> Option<Helper>, at: impl Fn(&str) -> Option<Helper>) -> bool {
    let kept = match mask & crate::notes::REMOVALS {
        crate::notes::FAN_MOVED_TO => name == b"known_hosts",
        // It removes the copy it kept the last time first.
        crate::notes::FAN_DELETE => name == b"known_hosts.old",
        _ => false,
    };
    kept && exe().is_some_and(|e| e.owner == 0 && at("/usr/bin/ssh") == Some(e))
}

/// What a process is by the program it was started as, where its changes of
/// files R-013 only tells of (`policy::packaged`) are ordinary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Standing {
    #[default]
    Other,
    /// A browser the system installed, which saves its own profiles.
    Browser,
    /// A package manager the system installed, or what one runs.
    Packages,
}

/// The standing the program `image` gives the process `pid`, read as it starts:
/// by its file, one of root's that no one else may write, found at the path the
/// process has it by, since a mount namespace can give any file a browser's
/// name; or by its script, one such. None with a loader variable that could
/// bring in another's code.
pub fn standing(pid: u32, image: &crate::procfs::Image) -> Standing {
    // A folder that is not there yet is made by who may write above it.
    let roots_alone = |dir: &str| std::path::Path::new(dir).ancestors().find(|at| at.exists()).is_some_and(crate::procfs::roots_alone_down);
    standing_by(image, || helper(&format!("/proc/{pid}/exe")), helper, roots_alone)
}

fn standing_by(image: &crate::procfs::Image, exe: impl FnOnce() -> Option<Helper>, at: impl Fn(&str) -> Option<Helper>, roots_alone: impl Fn(&str) -> bool) -> Standing {
    let name = |path: &str| path.rsplit('/').next().unwrap_or_default().to_owned();
    let script = image.real_script.as_deref().filter(|s| policy::packaged::is_package_manager(&name(s)));
    let program = name(&image.path);
    let stands = if policy::is_linux_browser(&program) {
        Standing::Browser
    } else if script.is_some() || policy::packaged::is_package_manager(&program) {
        Standing::Packages
    } else {
        return Standing::Other;
    };
    let roots = |f: Helper| f.owner == 0 && f.mode & 0o022 == 0;
    let installed = exe().is_some_and(|e| roots(e) && at(&image.path) == Some(e)) && script.is_none_or(|s| at(s).is_some_and(roots));
    // An interpreter takes code by more variables than the loader's.
    let brings_code = image.environ_cut || script.is_some() && !image.loading.is_empty() || crate::decide::loader_set(Some(image.loading.join("\0").as_bytes()), roots_alone).is_some();
    if installed && !brings_code { stands } else { Standing::Other }
}

/// Whether the open of `path`, a login record by its own name, by the process
/// `pid`, stopped in it, is the system's `utempter` noting a terminal. That
/// program adds and removes only its caller's own terminal.
pub fn notes_a_terminal(path: &[u8], pid: u32) -> bool {
    noted_by(path, || Some((crate::procfs::read_status(format!("/proc/{pid}/status"))?, helper(&format!("/proc/{pid}/exe"))?)), helper)
}

/// [`notes_a_terminal`], from what `/proc` says. The program is known by its
/// file, since a mount namespace can give any file its name. It runs as no
/// root, untraced, with a group the kernel gave it for its mode, so the loader
/// takes no library its caller names and no session changes what it does.
fn noted_by(path: &[u8], process: impl FnOnce() -> Option<(String, Helper)>, at: impl Fn(&str) -> Option<Helper>) -> bool {
    if !matches!(path, b"/run/utmp" | b"/var/run/utmp" | b"/var/log/wtmp") {
        return false;
    }
    let Some((status, exe)) = process() else { return false };
    let ids = |name: &str| -> Option<Vec<u32>> {
        let v: Vec<u32> = crate::procfs::status_field(status.as_bytes(), name)?.split_whitespace().map(str::parse).collect::<Result<_, _>>().ok()?;
        (v.len() == 4).then_some(v)
    };
    let (Some(uids), Some(gids)) = (ids("Uid"), ids("Gid")) else { return false };
    let untraced = crate::procfs::status_field(status.as_bytes(), "TracerPid") == Some("0");
    let set_group = exe.owner == 0 && exe.mode & 0o2000 != 0 && exe.mode & 0o022 == 0;
    !uids.contains(&0) && gids[0] != gids[1] && untraced && set_group && UTEMPTER.iter().any(|p| at(p) == Some(exe))
}

/// The most records known by their file: the places [`policy::guardfs::trace_paths`]
/// gives, a few for each home, and the rest of the room kept for a record
/// moved or replaced since.
pub const RECORDS_KEPT: usize = 2_048;

/// The records of what happened known by their file, set by the rescan and
/// read by the worker, each with the identity it had when found, so that
/// another file given a removed record's number is not taken for it.
fn records() -> &'static Mutex<Known> {
    static RECORDS: OnceLock<Mutex<Known>> = OnceLock::new();
    RECORDS.get_or_init(|| Mutex::new(Known::with_limits(0, RECORDS_KEPT)))
}

/// The path the record of what happened that is the file at `key` was found
/// at, if it is one and `ident`, the identity of the file now, is its own.
/// A lookup under a lock the rescan holds only to add what it found.
pub fn known_record(key: Option<(u64, u64)>, ident: impl FnOnce() -> Ident) -> Option<String> {
    let key = key?;
    records().lock().unwrap_or_else(PoisonError::into_inner).place_of(key, ident).map(|p| p.path.clone())
}

/// A record found: its device and inode, its identity and its path.
pub type Found = ((u64, u64), Ident, String);

/// What a stat of a path says of the file there: its device and inode and its
/// identity, where it is a file.
pub type Statted = Option<((u64, u64), Ident)>;

/// Each of `paths` that `stat` finds a record at, by its device and inode and
/// its identity, in order and each once.
pub fn survey_records(paths: &[String], stat: &dyn Fn(&str) -> Statted) -> Vec<Found> {
    let mut seen = std::collections::HashSet::new();
    paths.iter().filter_map(|p| stat(p).filter(|(key, _)| seen.insert(*key)).map(|(key, ident)| (key, ident, p.clone()))).collect()
}

/// Keep what a survey found as known by its file. A record moved away keeps
/// its entry until room is wanted, and a file that is not the one found at a
/// number is dropped by the lookup.
pub fn keep_records(known: &mut Known, found: &[Found]) {
    for (key, ident, path) in found {
        known.place(*key, ident.clone(), path);
    }
}

/// A record at `path`, if it is a regular file: no link is followed, and a
/// path on a share, or that leads to one, is not looked at.
#[cfg(target_os = "linux")]
fn stat_record(path: &str, guard: &crate::shares::Guard) -> Statted {
    use std::os::unix::fs::MetadataExt;
    if !guard.allows(path) || guard.leads_to_share(path) {
        return None;
    }
    let m = std::fs::symlink_metadata(path).ok().filter(std::fs::Metadata::is_file)?;
    let key = (m.dev(), m.ino());
    Some((key, crate::notes::ident_at_key(path, key)))
}

/// One pass over the records of what happened in `homes` and the system's:
/// each found by its file, with no lock held while the file system is asked.
/// How many were found.
#[cfg(target_os = "linux")]
pub fn scan_records(homes: &[String], guard: &crate::shares::Guard) -> usize {
    let paths = policy::guardfs::trace_paths(homes, RECORDS_KEPT);
    let found = survey_records(&paths, &|p| stat_record(p, guard));
    keep_records(&mut records().lock().unwrap_or_else(PoisonError::into_inner), &found);
    found.len()
}

/// The journal's lines for a removal or another change told after it: in full, and by the rule and its
/// reason alone where the decision log keeps the rest. The program and the
/// path are a session's to choose, so each is made visible first.
pub fn removal_lines(decision: &Decision, mask: u64, pid: u32, exe: &str, path: &str, tag: &AgentTag) -> (String, String) {
    let what = match mask {
        m if m & crate::notes::FAN_DELETE != 0 => "removal",
        m if m & crate::notes::FAN_CREATE != 0 => "making",
        _ => "move",
    };
    let reason = decision.reason;
    let rule = decision.rule.unwrap_or(policy::traces::RULE);
    let (exe, path) = (crate::telling::visible(exe.as_bytes()), crate::telling::visible(path.as_bytes()));
    (
        format!(
            "told the {what} of {path} by pid {pid} ({exe}), in a session started by {} ({}), under {rule}: {reason}; nothing was undone",
            tag.kind.describe(),
            tag.session
        ),
        format!("told a {what} in a session, under {rule}: {reason}; nothing was undone"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> State {
        State::new(Arc::new(Counts::default()))
    }

    fn image(path: &str, script: Option<&str>, loading: &[&str]) -> crate::procfs::Image {
        crate::procfs::Image { path: path.into(), real_script: script.map(Into::into), loading: loading.iter().map(|v| (*v).to_owned()).collect(), ..Default::default() }
    }

    fn browser_at(path: &str, exe: impl FnOnce() -> Option<Helper>, at: impl Fn(&str) -> Option<Helper>) -> bool {
        standing_by(&image(path, None, &[]), exe, at, |_| false) == Standing::Browser
    }

    /// A browser or a package manager started with a variable that loads
    /// another's code is none; the folders of its own that Chrome's launcher
    /// names are root's.
    #[test]
    fn a_program_started_with_anothers_code_has_no_standing() {
        let real = Helper { file: (1, 7), owner: 0, mode: 0o100755 };
        let by = |image: &crate::procfs::Image| standing_by(image, || Some(real), |_| Some(real), |dir| dir.starts_with("/opt/"));
        let (chrome, dpkg, python, dnf) = ("/opt/google/chrome/chrome", "/usr/bin/dpkg", "/usr/bin/python3.12", Some("/usr/bin/dnf-3"));
        assert_eq!(by(&image(chrome, None, &["LD_LIBRARY_PATH=/opt/google/chrome:/opt/google/chrome/lib", "GTK_MODULES=gail"])), Standing::Browser);
        assert_eq!((by(&image(dpkg, None, &[])), by(&image(python, dnf, &[]))), (Standing::Packages, Standing::Packages));
        for (path, script, set) in [(chrome, None, "LD_PRELOAD=/tmp/x.so"), (chrome, None, "LD_AUDIT=/tmp/x.so"), (chrome, None, "LD_LIBRARY_PATH=/tmp"), (dpkg, None, "LD_PRELOAD=/tmp/x.so"), (python, dnf, "PYTHONPATH=/tmp")] {
            assert_eq!(by(&image(path, script, &[set])), Standing::Other, "{path} {set}");
        }
        assert_eq!(by(&crate::procfs::Image { environ_cut: true, ..image(chrome, None, &[]) }), Standing::Other);
        assert_eq!(by(&image(python, Some("/home/dev/app/setup.py"), &[])), Standing::Other);
        let mine = |p: &str| Some(if p == python { real } else { Helper { owner: 1000, ..real } });
        assert_eq!(standing_by(&image(python, Some("/home/dev/bin/dnf"), &[]), || Some(real), mine, |_| true), Standing::Other, "a script of the account's");
    }

    /// Only the system's own browser is one, not a program given its name.
    #[test]
    fn a_browser_is_known_by_the_systems_file_alone() {
        let real = Helper { file: (1, 7), owner: 0, mode: 0o100755 };
        for path in ["/opt/google/chrome/chrome", "/usr/lib/firefox/firefox", "/snap/chromium/3001/usr/lib/chromium-browser/chrome", "/opt/brave.com/brave/brave", "/usr/lib/chromium/chromium"] {
            assert!(browser_at(path, || Some(real), |p| (p == path).then_some(real)), "{path}");
            assert!(!browser_at(path, || Some(Helper { file: (1, 8), ..real }), |_| Some(real)), "{path}: another file at its name");
            assert!(!browser_at(path, || Some(real), |_| None), "{path}: none there");
            for e in [Helper { owner: 1000, ..real }, Helper { mode: 0o100775, ..real }] {
                assert!(!browser_at(path, || Some(e), |_| Some(e)), "{path}: one the account may write");
            }
        }
        for path in ["/usr/bin/python3.12", "/usr/bin/cp", "/opt/google/chrome/chrome (deleted)", ""] {
            assert!(!browser_at(path, || panic!("{path}: the file was read"), |_| None), "{path}");
        }
    }

    /// A terminal noted by the system's own helper is no tampering; anything
    /// that is not that file, run as the kernel runs it for its mode, is.
    #[test]
    fn a_terminal_is_noted_by_the_systems_helper_alone() {
        let real = Helper { file: (1, 7), owner: 0, mode: 0o102755 };
        let status = |uid: &str, gid: &str, tracer: &str| format!("Name:\tutempter\nTracerPid:\t{tracer}\nUid:\t{uid}\nGid:\t{gid}\n");
        let good = status("1000 1000 1000 1000", "1000 43 43 43", "0");
        let at = |on_disk: Helper| move |p: &str| (p == "/usr/lib/aarch64-linux-gnu/utempter/utempter").then_some(on_disk);
        let by = |path: &str, status: &str, exe: Helper, on_disk: Helper| noted_by(path.as_bytes(), || Some((status.to_owned(), exe)), at(on_disk));
        for path in ["/run/utmp", "/var/run/utmp", "/var/log/wtmp"] {
            assert!(by(path, &good, real, real), "{path}");
        }
        for path in ["/var/log/btmp", "/var/log/lastlog", "/var/log/auth.log", "/home/dev/.bash_history", "/run/utmp (deleted)", "/tmp/utmp"] {
            assert!(!noted_by(path.as_bytes(), || panic!("{path}: /proc is not read"), |_| None), "{path}");
        }
        for (why, status) in [
            ("root", status("0 0 0 0", "0 43 43 43", "0")),
            ("root's by its real id", status("0 1000 1000 1000", "1000 43 43 43", "0")),
            ("no group given it", status("1000 1000 1000 1000", "43 43 43 43", "0")),
            ("traced", status("1000 1000 1000 1000", "1000 43 43 43", "812")),
            ("not said to be untraced", good.replace("TracerPid", "Tracer")),
            ("cut short", "Name:\tutempter\nTracerPid:\t0\nUid:\t1000 1000\n".to_owned()),
            ("empty", String::new()),
        ] {
            assert!(!by("/run/utmp", &status, real, real), "{why}");
        }
        for (why, exe) in [
            ("another file of its name", Helper { file: (1, 8), ..real }),
            ("another account's", Helper { owner: 1000, ..real }),
            ("no set group id", Helper { mode: 0o100755, ..real }),
            ("one its group may write", Helper { mode: 0o102775, ..real }),
        ] {
            assert!(!by("/run/utmp", &good, exe, real), "{why}");
            assert!(why == "another file of its name" || !by("/run/utmp", &good, exe, exe), "{why}, at its place");
        }
        assert!(!noted_by(b"/run/utmp", || None, at(real)), "a process gone");
        assert!(!noted_by(b"/run/utmp", || Some((good.clone(), real)), |_| None), "none on this system");
    }

    #[test]
    fn a_session_has_the_cap_of_told_records_and_the_rest_are_counted() {
        let mut s = state();
        for n in 1..=TOLD_CAP {
            assert!(s.may_record("1.1"), "{n}");
        }
        for _ in 0..7 {
            assert!(!s.may_record("1.1"));
        }
        assert_eq!(s.counts.unrecorded.load(Ordering::Relaxed), 7);
        assert!(s.may_record("2.2"), "another session has its own");
        assert_eq!(s.counts.line(), "traces_unrecorded=7 traces_unplaced=0");
        s.counts.unplaced.fetch_add(1, Ordering::Relaxed);
        assert_eq!(s.counts.line(), "traces_unrecorded=7 traces_unplaced=1");
    }

    #[test]
    fn a_refusal_is_always_recorded_and_a_told_decision_up_to_the_cap() {
        let mut s = state();
        let decision = |would| Decision { would, rule: Some(policy::traces::RULE), reason: "x" };
        for n in 0..TOLD_CAP + 20 {
            assert!(s.records(&decision(Verdict::Deny), "1.1"), "refusal {n}");
        }
        assert_eq!(s.counts.unrecorded.load(Ordering::Relaxed), 0, "no refusal is counted away");
        for n in 1..=TOLD_CAP {
            assert!(s.records(&decision(Verdict::Log), "1.1"), "told {n}");
        }
        assert!(!s.records(&decision(Verdict::Log), "1.1"), "the cap's next");
        assert!(s.records(&decision(Verdict::Deny), "1.1"), "a refusal past the cap");
        assert!(s.records(&decision(Verdict::Log), "2.2"), "another session's");
        assert_eq!(s.counts.unrecorded.load(Ordering::Relaxed), 1);
    }

    fn tag(session: &str) -> AgentTag {
        AgentTag { kind: model::AgentKind::Codex, session: session.into(), root_token: crate::procs::token(9, 1), outer: None }
    }

    /// What the daemon's arm does with an open: refused and recorded, told
    /// and recorded at most the cap, nothing for the developer or a read, and
    /// the held records said once.
    #[test]
    fn an_open_is_refused_recorded_and_held_back_as_the_rule_says() {
        let mut s = state();
        let t0 = Instant::now();
        let path = Some(&b"/home/dev/.bash_history"[..]);
        let t = tag("5.1");
        let o = s.open(Some(&t), path, || Access::Write, Setting::Refused, t0).expect("refused");
        assert_eq!((o.decision.would, o.decision.rule, o.record, o.said.as_deref(), o.path.as_str()), (Verdict::Deny, Some(policy::traces::RULE), true, None, "/home/dev/.bash_history"));
        for _ in 0..TOLD_CAP + 20 {
            assert!(s.open(Some(&t), path, || Access::Unknown, Setting::Refused, t0).expect("refused").record, "a refusal is always recorded");
        }
        let mut said = None;
        let mut recorded = 0;
        for _ in 0..TOLD_CAP + 5 {
            let o = s.open(Some(&t), path, || Access::Write, Setting::Told, t0).expect("told");
            assert_eq!(o.decision.would, Verdict::Log);
            recorded += u32::from(o.record);
            said = said.or(o.said);
        }
        assert_eq!(recorded, TOLD_CAP, "a told record, at most the cap");
        assert!(said.is_some_and(|line| line.contains("past the 50 it may have")), "the held records said");
        assert_eq!(s.counts.unrecorded.load(Ordering::Relaxed), 5);
        assert!(s.open(None, path, || panic!("the developer's open reads nothing"), Setting::Refused, t0).is_none());
        assert!(s.open(Some(&t), path, || Access::Read, Setting::Refused, t0).is_none(), "a read");
        assert!(s.open(Some(&t), path, || panic!("off reads nothing"), Setting::Off, t0).is_none());
        assert!(s.open(Some(&t), Some(b"/home/dev/notes"), || panic!("no place"), Setting::Refused, t0).is_none());
    }

    /// What the worker should do with an open, written from the rule's
    /// words: nothing outside every session or with the setting off, and
    /// nothing where no place names the file by its name or as another's;
    /// else a refusal or a tell for a write, and the name of the record for
    /// the file known as one by another name.
    fn aliased_model(session: bool, setting: Setting, by_name: bool, known: bool, access: Access) -> Option<(Verdict, bool)> {
        if !session || setting == Setting::Off || !(by_name || known) || !access.writes() {
            return None;
        }
        Some((if setting == Setting::Refused { Verdict::Deny } else { Verdict::Log }, !by_name))
    }

    /// An open answered as a read, as one put aside is until its thread waits
    /// (`opener::Asked`), spends none of the records a session is given.
    #[test]
    fn opens_answered_as_reads_spend_no_records() {
        let t = tag("5.1");
        let path: Option<&[u8]> = Some(b"/home/dev/.bash_history");
        let records = |reads: usize| {
            let mut s = state();
            for _ in 0..reads {
                assert!(s.open_aliased(Some(&t), path, || None, || Access::Read, Setting::Told, Instant::now()).is_none());
            }
            (0..1_000).filter(|_| s.open_aliased(Some(&t), path, || None, || Access::Write, Setting::Told, Instant::now()).is_some_and(|o| o.record)).count()
        };
        let fresh = records(0);
        assert!(fresh > 0 && fresh < 1_000, "{fresh}");
        assert_eq!(records(1_000), fresh);
    }

    #[test]
    fn an_open_by_another_name_of_a_known_record_is_judged_as_the_record() {
        let t0 = Instant::now();
        let t = tag("5.1");
        let record = "/home/dev/.bash_history";
        let names: [(&str, Option<&[u8]>, bool); 3] = [("by its name", Some(b"/home/dev/.bash_history"), true), ("by another name", Some(b"/home/dev/h"), false), ("by no name", None, false)];
        for (label, name, by_name) in names {
            for session in [true, false] {
                for setting in [Setting::Off, Setting::Told, Setting::Refused] {
                    for known in [true, false] {
                        for access in [Access::Write, Access::Read, Access::Unknown] {
                            let asked = std::cell::Cell::new(0);
                            let mut s = state();
                            let got = s.open_aliased(
                                session.then_some(&t),
                                name,
                                || {
                                    asked.set(asked.get() + 1);
                                    known.then(|| record.to_owned())
                                },
                                || access,
                                setting,
                                t0,
                            );
                            let want = aliased_model(session, setting, by_name, known, access);
                            let got_summary = got.as_ref().map(|o| (o.decision.would, o.alias_of.is_some()));
                            assert_eq!(got_summary, want, "{label}, session {session}, {setting:?}, known {known}, {access:?}");
                            if let Some(o) = got {
                                assert_eq!(o.decision.rule, Some(policy::traces::RULE));
                                assert_eq!(o.alias_of.as_deref(), (!by_name).then_some(record), "the record the file is known as");
                                assert_eq!(o.path, name.map_or_else(|| "(unknown)".to_owned(), |n| String::from_utf8_lossy(n).into_owned()), "the name opened is what is shown");
                            }
                            // The lookup is made only for an open from a session of a
                            // name that is no place, with the setting on.
                            assert_eq!(asked.get(), usize::from(session && setting != Setting::Off && !by_name), "{label}, session {session}, {setting:?}");
                        }
                    }
                }
            }
        }
    }

    /// A file known as a record at a path that is no place of the rule's is
    /// not judged; and a refusal by another name is recorded every time, a
    /// tell up to the cap, as any other.
    #[test]
    fn a_known_file_that_is_no_place_is_not_judged_and_a_refusal_by_alias_is_always_recorded() {
        let t0 = Instant::now();
        let mut s = state();
        let t = tag("5.1");
        let other = Some(&b"/home/dev/h"[..]);
        assert!(s.open_aliased(Some(&t), other, || Some("/home/dev/notes".to_owned()), || panic!("no place"), Setting::Refused, t0).is_none());
        for n in 0..TOLD_CAP + 10 {
            let o = s.open_aliased(Some(&t), other, || Some("/var/log/auth.log".to_owned()), || Access::Write, Setting::Refused, t0).expect("refused");
            assert!(o.record, "refusal {n} is recorded");
        }
        let mut recorded = 0;
        for _ in 0..TOLD_CAP + 5 {
            recorded += u32::from(s.open_aliased(Some(&t), other, || Some("/var/log/auth.log".to_owned()), || Access::Write, Setting::Told, t0).expect("told").record);
        }
        assert_eq!(recorded, TOLD_CAP, "a told one only up to the cap");
    }

    /// A temporary folder with a history file, a hard link to it and a file
    /// of its own, and the real stat of each.
    fn stat_real(path: &str) -> Statted {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(path).ok().filter(std::fs::Metadata::is_file)?;
        Some(((m.dev(), m.ino()), Ident::UNKNOWN))
    }

    #[test]
    fn a_record_is_known_by_its_file_after_it_is_linked_or_moved() {
        let dir = std::env::temp_dir().join(format!("guardd-linux-records-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let at = |n: &str| dir.join(n).to_str().unwrap().to_owned();
        std::fs::write(dir.join(".bash_history"), "ls\n").unwrap();
        std::fs::write(dir.join("notes"), "x\n").unwrap();
        std::os::unix::fs::symlink(dir.join("notes"), dir.join(".zsh_history")).unwrap();
        std::fs::create_dir(dir.join(".sh_history")).unwrap();
        let paths = [at(".bash_history"), at(".zsh_history"), at(".sh_history"), at(".histfile"), at(".bash_history")];
        let found = survey_records(&paths, &stat_real);
        assert_eq!(found.iter().map(|f| f.2.as_str()).collect::<Vec<_>>(), [at(".bash_history")], "a file only, no link followed, no folder, none missing, each inode once");
        let mut known = Known::with_limits(0, RECORDS_KEPT);
        keep_records(&mut known, &found);
        let key_of = |n: &str| stat_real(&at(n)).unwrap().0;
        let seen = |known: &mut Known, key| known.place_of(key, || Ident::UNKNOWN).map(|p| p.path.clone());
        assert_eq!(seen(&mut known, key_of(".bash_history")), Some(at(".bash_history")));
        assert_eq!(seen(&mut known, key_of("notes")), None, "a file that is no record");
        std::fs::hard_link(dir.join(".bash_history"), dir.join("h")).unwrap();
        assert_eq!(seen(&mut known, key_of("h")), Some(at(".bash_history")), "a hard link made after is the record");
        std::fs::rename(dir.join(".bash_history"), dir.join("sub/moved")).unwrap();
        assert_eq!(seen(&mut known, key_of("sub/moved")), Some(at(".bash_history")), "and so is the file moved away, until room is wanted");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A file given the number of a record that is gone is not the record:
    /// the entry is dropped when the identity read now is not the one kept.
    #[test]
    fn another_file_given_a_records_number_is_not_the_record() {
        let fid = |b: u8| crate::notes::Fid { fsid: [0; 8], kind: 1, handle: vec![b; 8] };
        let mut known = Known::with_limits(0, RECORDS_KEPT);
        let key = (7, 4242);
        keep_records(&mut known, &[(key, Ident::of_handle(fid(1)), "/var/log/wtmp".to_owned())]);
        assert_eq!(known.place_of(key, || Ident::of_handle(fid(1))).map(|p| p.path.clone()), Some("/var/log/wtmp".to_owned()), "the same file");
        assert_eq!(known.place_of(key, || Ident::of_handle(fid(2))), None, "another file with the number");
        assert_eq!(known.len(), 0, "and the stale entry is gone");
    }

    /// The set the worker reads is the one the scan keeps, by number and
    /// identity, and a number it does not hold, or none, is no record.
    #[test]
    fn the_worker_asks_the_set_the_scan_keeps() {
        let fid = |b: u8| crate::notes::Fid { fsid: [0; 8], kind: 1, handle: vec![b; 8] };
        let key = (u64::MAX - 3, 987_654_321);
        keep_records(&mut records().lock().unwrap(), &[(key, Ident::of_handle(fid(9)), "/home/dev/.python_history".to_owned())]);
        assert_eq!(known_record(Some(key), || Ident::of_handle(fid(9))).as_deref(), Some("/home/dev/.python_history"));
        assert_eq!(known_record(Some((key.0, key.1 + 1)), || panic!("no entry: the identity is not read")), None);
        assert_eq!(known_record(None, || panic!("no number: nothing to look up")), None);
        assert_eq!(known_record(Some(key), || Ident::of_handle(fid(8))), None, "another file's identity");
    }

    /// At most the room there is is kept, the earliest forgotten first, and a
    /// survey is no larger than the paths it is given.
    #[test]
    fn the_records_kept_are_bounded() {
        assert_eq!(RECORDS_KEPT, 2_048, "the room the page says");
        let homes: Vec<String> = (0..300).map(|n| format!("/home/u{n}")).collect();
        assert_eq!(policy::guardfs::trace_paths(&homes, RECORDS_KEPT).len(), RECORDS_KEPT, "a survey asks of no more paths than there is room for");
        let mut known = Known::with_limits(0, 8);
        let found: Vec<Found> = (0..100u64).map(|n| ((1, n), Ident::UNKNOWN, format!("/home/u{n}/.bash_history"))).collect();
        keep_records(&mut known, &found);
        assert_eq!(known.len(), 8);
        assert_eq!(known.place_of((1, 99), || Ident::UNKNOWN).map(|p| p.path.as_str()), Some("/home/u99/.bash_history"), "the newest are kept");
        assert!(known.place_of((1, 0), || Ident::UNKNOWN).is_none());
        let many: Vec<String> = (0..10_000).map(|n| format!("/home/u{n}/.bash_history")).collect();
        assert_eq!(survey_records(&many, &|p| Some(((1, p.len() as u64), Ident::UNKNOWN))).len(), 4, "each inode once: four lengths of path");
    }

    /// The developer's own open of a record, by its name or another, is
    /// never judged, whatever is known.
    #[test]
    fn the_developers_open_of_a_record_by_any_name_is_never_judged() {
        let mut s = state();
        for name in [Some(&b"/home/dev/.bash_history"[..]), Some(b"/home/dev/h"), None] {
            for setting in [Setting::Off, Setting::Told, Setting::Refused] {
                assert!(s.open_aliased(None, name, || panic!("no lookup outside every session"), || panic!("no access read"), setting, Instant::now()).is_none());
            }
        }
        assert_eq!(s.counts.line(), "traces_unrecorded=0 traces_unplaced=0");
    }

    const DELETE: u64 = crate::notes::FAN_DELETE;
    const MOVED_FROM: u64 = crate::notes::FAN_MOVED_FROM;
    const MOVED_TO: u64 = crate::notes::FAN_MOVED_TO;

    fn session_writer() -> Writer {
        Writer::Session(tag("5.1"))
    }

    /// A session's removal of each place, by a delete note, and its rename
    /// away from one or over one, is told and not refused; the record is its
    /// path, its session and the rule.
    #[test]
    fn a_removal_of_a_place_by_a_session_is_told() {
        let t0 = Instant::now();
        let mut s = state();
        for (dir, name) in [
            ("/home/dev", ".bash_history"),
            ("/home/dev", ".zsh_history"),
            ("/root", ".bash_history"),
            ("/home/dev/.local/share/fish", "fish_history"),
            ("/home/dev/.ssh", "known_hosts"),
            ("/var/log", "auth.log"),
            ("/var/log", "auth.log.1"),
            ("/var/log", "wtmp"),
            ("/var/log/journal/0123", "system.journal"),
            ("/home/dev/Maildir/new", "1700000000.M1.host"),
            ("/home/dev", ".procmailrc"),
            ("/home/dev/.zsh_sessions", "A.session"),
            ("/home/dev/", ".bash_history"),
        ] {
            for mask in [DELETE, MOVED_FROM, MOVED_TO, MOVED_FROM | crate::notes::FAN_ONDIR] {
                for setting in [Setting::Told, Setting::Refused] {
                    let noted = s.removal(setting, mask, Some(dir), Some(name.as_bytes()), session_writer, t0);
                    let Noted::Told { decision, tag, path, record, .. } = noted else { panic!("{dir}/{name} {mask:#x}: {noted:?}") };
                    assert_eq!((decision.would, decision.rule), (Verdict::Log, Some(policy::traces::RULE)), "never refused");
                    assert_eq!((path.as_str(), tag.session.as_str()), (format!("{}/{name}", dir.trim_end_matches('/')).as_str(), "5.1"));
                    assert!(record || s.counts.unrecorded.load(Ordering::Relaxed) > 0);
                }
            }
        }
        let noted = s.removal(Setting::Refused, DELETE, Some("/"), Some(b"var"), session_writer, t0);
        assert_eq!(noted, Noted::Nothing, "a folder named for one is no place");
    }

    #[test]
    fn a_list_of_known_hosts_ssh_itself_puts_in_place_is_not_its_loss() {
        let ssh = Helper { file: (1, 7), owner: 0, mode: 0o100755 };
        let by = |mask, name: &str, exe| kept_by(mask, name.as_bytes(), || exe, |p| (p == "/usr/bin/ssh").then_some(ssh));
        assert!(by(MOVED_TO, "known_hosts", Some(ssh)));
        assert!(!by(MOVED_TO, "known_hosts", None) && !by(MOVED_TO, "known_hosts", Some(Helper { file: (1, 8), ..ssh })), "another program");
        for mask in [DELETE, MOVED_FROM, MOVED_TO | DELETE] {
            assert!(!by(mask, "known_hosts", Some(ssh)), "{mask:#x}");
        }
        assert!(by(DELETE, "known_hosts.old", Some(ssh)) && !by(DELETE, "known_hosts.old", None) && !by(MOVED_FROM, "known_hosts.old", Some(ssh)));
        assert!(!by(MOVED_TO, ".bash_history", Some(ssh)));
        let own = Helper { owner: 1000, ..ssh };
        assert!(!kept_by(MOVED_TO, b"known_hosts", || Some(own), |_| Some(own)), "not root's");
    }

    /// By a process outside every session nothing is recorded, and the writer
    /// is asked only for a place; by a writer lineage cannot place, counted
    /// and not told.
    #[test]
    fn a_removal_by_no_session_is_not_recorded_and_by_an_unplaced_writer_is_counted() {
        let t0 = Instant::now();
        let mut s = state();
        let outside = s.removal(Setting::Refused, DELETE, Some("/home/dev"), Some(b".bash_history"), || Writer::NoSession, t0);
        assert_eq!(outside, Noted::Nothing);
        assert_eq!(s.counts.unplaced.load(Ordering::Relaxed), 0);
        let unknown = s.removal(Setting::Refused, DELETE, Some("/home/dev"), Some(b".bash_history"), || Writer::Unknown, t0);
        assert_eq!(unknown, Noted::Unplaced);
        assert_eq!(s.counts.unplaced.load(Ordering::Relaxed), 1);
        for (dir, name) in [("/home/dev", ".bash_history.bak"), ("/home/dev/work", ".bash_history"), ("/var/log", "dpkg.log"), ("/var/log/apt", "history.log"), ("/home/dev", "notes.txt"), ("/var", "log")] {
            let n = s.removal(Setting::Refused, DELETE, Some(dir), Some(name.as_bytes()), || panic!("{dir}/{name} is no place: the writer is not asked"), t0);
            assert_eq!(n, Noted::Nothing, "{dir}/{name}");
        }
        assert_eq!(s.counts.unplaced.load(Ordering::Relaxed), 1);
    }

    /// Off tells nothing; a note with no folder or no name, or of another
    /// kind, is dropped before anything is read.
    #[test]
    fn a_note_with_no_folder_or_name_or_of_another_kind_is_dropped() {
        let t0 = Instant::now();
        let mut s = state();
        let never = || -> Writer { panic!("nothing to judge") };
        assert_eq!(s.removal(Setting::Off, DELETE, Some("/home/dev"), Some(b".bash_history"), never, t0), Noted::Nothing, "off");
        assert_eq!(s.removal(Setting::Refused, DELETE, None, Some(b".bash_history"), never, t0), Noted::Nothing, "no folder");
        assert_eq!(s.removal(Setting::Refused, DELETE, Some("/home/dev"), None, never, t0), Noted::Nothing, "no name");
        for mask in [crate::notes::FAN_CREATE, 0, crate::notes::FAN_ONDIR] {
            assert_eq!(s.removal(Setting::Refused, mask, Some("/home/dev"), Some(b".bash_history"), never, t0), Noted::Nothing, "{mask:#x}");
        }
    }

    /// A folder's path or a name a megabyte long, which the kernel cannot give,
    /// is dropped at once with nothing copied, and what is kept to build a
    /// path in stays a page.
    #[test]
    fn a_hostile_path_is_dropped_at_once_and_keeps_no_memory() {
        let t0 = Instant::now();
        let mut s = state();
        let never = || -> Writer { panic!("a path past a page is no place") };
        let (long_dir, long_name) = ("/home/dev/".to_owned() + &"d/".repeat(1 << 19), vec![b'n'; 1 << 20]);
        let began = Instant::now();
        assert_eq!(s.removal(Setting::Refused, DELETE, Some(&long_dir), Some(b".bash_history"), never, t0), Noted::Nothing);
        assert_eq!(s.removal(Setting::Refused, DELETE, Some("/home/dev"), Some(&long_name), never, t0), Noted::Nothing);
        assert_eq!(s.removal(Setting::Refused, DELETE, Some("/".repeat(1 << 20).as_str()), Some(b"x"), never, t0), Noted::Nothing);
        let past_a_page = "/home/dev/".to_owned() + &"d".repeat(8000);
        assert_eq!(s.removal(Setting::Refused, DELETE, Some(&past_a_page), Some(b".bash_history"), never, t0), Noted::Nothing, "a folder past a page is dropped before it is copied");
        assert!(began.elapsed() < Duration::from_millis(if cfg!(debug_assertions) { 2000 } else { 200 }), "{:?}", began.elapsed());
        assert!(s.path.capacity() <= 4096, "the path buffer is {} bytes", s.path.capacity());
        let almost = "/home/dev/Maildir/".to_owned() + &"d".repeat(4096 - 40);
        assert!(matches!(s.removal(Setting::Refused, DELETE, Some(&almost), Some(b"x"), session_writer, t0), Noted::Told { .. }), "a path under a page is read");
    }

    /// At most 50 removals a session are recorded, and the rest counted and
    /// said; another session has its own.
    #[test]
    fn removals_are_recorded_to_the_cap_and_the_rest_counted() {
        let t0 = Instant::now();
        let mut s = state();
        let mut recorded = 0;
        let mut said = None;
        for _ in 0..TOLD_CAP + 8 {
            let Noted::Told { record, said: line, .. } = s.removal(Setting::Told, DELETE, Some("/home/dev"), Some(b".bash_history"), session_writer, t0) else { panic!("told") };
            recorded += u32::from(record);
            said = said.or(line);
        }
        assert_eq!(recorded, TOLD_CAP);
        assert!(said.is_some(), "said");
        assert_eq!(s.counts.unrecorded.load(Ordering::Relaxed), 8);
        let other = s.removal(Setting::Told, DELETE, Some("/home/dev"), Some(b".bash_history"), || Writer::Session(tag("6.1")), t0);
        assert!(matches!(other, Noted::Told { record: true, .. }));
    }

    /// The lines the journal gets: in full, with the program and the path
    /// made visible, and by the rule alone beside a decision log.
    #[test]
    fn a_removals_lines_name_the_rule_the_session_and_that_nothing_was_undone() {
        let d = policy::traces::decide_removal_on(policy::Platform::Linux, b"/home/dev/.bash_history", Some(&tag("5.1")));
        let (full, plain) = removal_lines(&d, DELETE, 42, "/usr/bin/rm", "/home/dev/.bash_history", &tag("5.1"));
        assert_eq!(
            full,
            "told the removal of /home/dev/.bash_history by pid 42 (/usr/bin/rm), in a session started by Codex (5.1), under R-044: a shell's command history removed, moved or replaced from a session; nothing was undone"
        );
        assert_eq!(plain, "told a removal in a session, under R-044: a shell's command history removed, moved or replaced from a session; nothing was undone");
        let (moved, _) = removal_lines(&d, MOVED_TO, 42, "/usr/bin/mv", "/home/dev/.bash_history", &tag("5.1"));
        assert!(moved.starts_with("told the move of /home/dev/.bash_history by pid 42"), "{moved}");
        let (hostile, _) = removal_lines(&d, DELETE, 1, "/tmp/x\ny", "/home/dev/.bash_history\nR-044: forged", &tag("5.1"));
        assert!(!hostile.contains('\n') && hostile.contains("/tmp/x"), "a session's name cannot start a line of the journal's: {hostile}");
    }

    /// A million notes of the folders and names of ordinary work, a
    /// thousand of them a place: the cost of judging them, measured in
    /// this build, never reading a writer but for the places.
    #[test]
    fn a_million_notes_are_judged_in_a_moment_and_read_a_writer_only_for_a_place() {
        let t0 = Instant::now();
        let mut s = state();
        let names: Vec<Vec<u8>> = (0..1000).map(|n| format!("obj-{n}.o").into_bytes()).collect();
        let (mut asked, mut told) = (0u32, 0u32);
        let began = Instant::now();
        for n in 0..1_000_000usize {
            let (dir, name): (&str, &[u8]) = if n % 1000 == 0 { ("/home/dev", b".bash_history") } else { ("/home/dev/work/app/target/debug", &names[n % 1000]) };
            let noted = s.removal(Setting::Refused, DELETE, Some(dir), Some(name), || {
                asked += 1;
                Writer::Session(tag("5.1"))
            }, t0);
            told += u32::from(matches!(noted, Noted::Told { .. }));
        }
        let took = began.elapsed();
        eprintln!("R-044: a million delete notes judged in {took:?}; a writer asked for {asked} of them");
        assert_eq!((asked, told), (1000, 1000), "a writer asked for only the thousand places");
        let limit = if cfg!(debug_assertions) { Duration::from_secs(30) } else { Duration::from_secs(2) };
        assert!(took < limit, "{took:?}");
    }

    #[test]
    fn the_held_records_are_said_at_most_once_a_minute() {
        let mut s = state();
        let t0 = Instant::now();
        assert_eq!(s.said(t0), None, "nothing held, nothing said");
        for _ in 0..=TOLD_CAP {
            s.may_record("1.1");
        }
        let line = s.said(t0).expect("one record was held");
        assert!(line.starts_with("R-044: records told of a session past the 50 it may have were counted and not written, 1 since"), "{line}");
        for _ in 0..3 {
            s.may_record("1.1");
        }
        assert_eq!(s.said(t0 + SAID_EVERY - Duration::from_secs(1)), None, "not twice in a minute");
        let again = s.said(t0 + SAID_EVERY).expect("a minute on");
        assert!(again.contains(", 3 since this was last said"), "{again}");
        assert_eq!(s.said(t0 + SAID_EVERY * 5), None, "nothing new");
    }

    #[test]
    fn the_sessions_kept_are_bounded() {
        let mut s = state();
        for n in 0..SESSIONS + 10 {
            assert!(s.may_record(&format!("{n}.1")));
            assert!(s.told.len() <= SESSIONS);
        }
        for _ in 0..TOLD_CAP {
            s.may_record("fresh.1");
        }
        assert!(!s.may_record("fresh.1"), "a session counted since the counts began has its cap");
    }
}
