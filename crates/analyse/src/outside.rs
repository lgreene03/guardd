//! What programs do outside every agent session: one that opens several
//! kinds of saved credential within a minute, and a script that sets a
//! program to start by itself.
//!
//! The daemons record an open of a protected credential whoever makes it,
//! with the rule that covers it, and each start-up entry put in place. A
//! record outside every session is no part of a window: it is read here
//! alone, and nothing here reaches a model.
//!
//! A tool opens its own login, and one kind is no evidence. What counts is
//! how unlike each other the kinds are, and who opens them. A program with a
//! name of its own may keep one or two; an interpreter, and a program that
//! prints or copies whatever it is given, has none. So a script that runs a
//! tool for each of four clouds is left alone, and one that copies four
//! logins is not.
//!
//! One start-up entry is enough, since few programs make any, but only from a
//! program that runs what it is given or was just fetched: an application that
//! adds its own has a name of its own.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use model::{Answer, EventKind, ProcessKey, Record, Target};
use serde::Serialize;

use crate::alert::{DROPPED_KIND, DROPPED_SCHEMA, Evidence, State};
use crate::attack::Technique;
use crate::features::Ev;
use crate::summary::{cut, cut_middle, hash, parse_ts};

/// The detector's name, in the configuration and in its alerts.
pub const DETECTOR: &str = control::alert::OUTSIDE_DETECTOR;
/// The name in the alerts of start-up entries, on and off with the other.
pub const STARTUP: &str = control::alert::STARTUP_DETECTOR;
/// The schema of its alert, which no reader of a session's alert or of a
/// finding takes for either.
pub const SCHEMA: u32 = control::alert::SCHEMA_OUTSIDE;
/// What its alert calls itself.
pub const KIND: &str = control::alert::KIND_OUTSIDE;

/// How long apart two opens may be and still count together.
pub const WINDOW_US: i64 = 60 * 1_000_000;
/// The kinds that must be opened: by an interpreter or an unsigned program,
/// where one is a browser's logins, a wallet or a password store; where one is private; and where none is.
pub const KINDS_STORE: u32 = 2;
pub const KINDS_PRIVATE: u32 = 3;
pub const KINDS_ANY: u32 = 4;
/// How long an alert waits for the kinds opened after those that made it, so
/// that it names every one that needs changing.
pub const GATHER_US: i64 = 10 * 1_000_000;
/// How soon the same program, started by the same one, is told of again.
pub const COOLDOWN_US: i64 = 10 * WINDOW_US;
/// The most alerts in an hour for one account, and for all, apart from those of
/// the sessions. A log that names no account has one allowance.
pub const PER_HOUR: usize = 6;
pub const PER_HOUR_ALL: usize = 24;
const HOUR_US: i64 = 60 * WINDOW_US;
/// How often a note of the sweeps past an allowance is written, at most.
const NOTE_EVERY_US: i64 = WINDOW_US;
/// How many opens in a row must be older than the window before the clock is
/// taken to have been set back; fewer are stragglers, and end nothing.
const BEHIND: u32 = 4;

/// The processes remembered, the newest; how far up from a reader its
/// ancestors are followed; and the opens, the waiting alerts and the programs
/// told of that are kept, with the sweeps last held back.
const PROCESSES: usize = 4_096;
const ANCESTORS: usize = 8;
const READS: usize = 256;
const WAITING: usize = 16;
const TOLD: usize = 64;
const HELD: usize = 64;
/// The most programs and processes an alert names, and the most programs told
/// apart in one.
const PROGRAMS: usize = 4;
const PIDS: usize = 8;
/// The processes counted for one alert, the newest of which it names.
const PIDS_COUNTED: usize = 256;
const APART: usize = 64;

/// How much a kind of credential says of the program that opens it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Weight {
    /// Opened by programs of all sorts: named, and not counted by itself.
    Common,
    Counted,
    /// Opened by few programs but its own.
    Private,
    /// The same, and by no tool that a script runs.
    Store,
}

struct Kind {
    rule: &'static str,
    phrase: &'static str,
    weight: Weight,
    technique: Technique,
}

const FILES: Technique = Technique { id: "T1552.001", name: "Credentials In Files" };
const KEYS: Technique = Technique { id: "T1552.004", name: "Private Keys" };
const STARTS: Technique = Technique { id: "T1543", name: "Create or Modify System Process" };
const AUTOSTART: Technique = Technique { id: "T1547.013", name: "XDG Autostart Entries" };
const CRON: Technique = Technique { id: "T1053.003", name: "Cron" };
const BROWSERS: Technique = Technique { id: "T1555.003", name: "Credentials from Web Browsers" };
const STORES: Technique = Technique { id: "T1555", name: "Credentials from Password Stores" };

const fn kind(rule: &'static str, phrase: &'static str, weight: Weight, technique: Technique) -> Kind {
    Kind { rule, phrase, weight, technique }
}

/// The rule of a file that runs code later.
const STARTUP_RULE: &str = "R-013";
/// The most files one alert of start-up entries names.
const FILES_NAMED: usize = 8;

/// The kinds, each by the rule the daemon gives an open of one, which no path
/// or name a program chooses can change. One rule is one kind, so `docker`
/// and `kubectl` are the same.
const KINDS: [Kind; 11] = [
    kind("R-002", "SSH keys", Weight::Private, KEYS),
    kind("R-005", "browser logins", Weight::Store, BROWSERS),
    kind("R-019", "a wallet or password store", Weight::Store, STORES),
    kind("R-020", "the keychain or keyring", Weight::Common, STORES),
    kind("R-001", "AWS keys", Weight::Counted, FILES),
    kind("R-004", "GitHub or git logins", Weight::Counted, FILES),
    kind("R-003", "npm tokens", Weight::Counted, FILES),
    kind("R-010", "package registry tokens", Weight::Counted, FILES),
    kind("R-015", "container and cloud logins", Weight::Counted, FILES),
    kind("R-011", "coding agent logins", Weight::Counted, FILES),
    kind("R-009", "a .netrc file", Weight::Common, FILES),
];
const BROWSER: Kinds = 1 << 1;
const WALLET: Kinds = 1 << 2;
const KEYRING: Kinds = 1 << 3;

/// A set of kinds, a bit for each by its place in [`KINDS`].
type Kinds = u16;

fn count(kinds: Kinds, of: impl Fn(Weight) -> bool) -> u32 {
    KINDS.iter().enumerate().filter(|(i, k)| kinds & (1 << i) != 0 && of(k.weight)).count() as u32
}

/// What a program is, for what its opens say.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Class {
    /// A program that does one thing wherever it runs.
    Own,
    /// One that a Mac's log says nobody signed, so that it is no browser or
    /// password manager. Linux records no signatures.
    Unsigned,
    /// One that runs what it is given: each process is its own.
    Interpreter,
    /// One that prints, copies, searches, packs or sends any file, and the
    /// shells: none has a credential, so all that one program starts count
    /// together.
    FileTool,
    /// Several that one started, of any class.
    Several,
}

/// The kinds that count, and how many are too many for a program of `class`;
/// None if there are fewer.
fn enough(class: Class, kinds: Kinds) -> Option<(u32, u32)> {
    let stores = count(kinds, |w| w == Weight::Store);
    let mut n = count(kinds, |w| w != Weight::Common);
    match class {
        // A browser opens its logins, and the wallets of its extensions.
        Class::Own => n -= stores.saturating_sub(1),
        // A store's key is in the keychain.
        Class::FileTool if stores > 0 && kinds & KEYRING != 0 => n += 1,
        _ => {}
    }
    let private = count(kinds, |w| w == Weight::Private) + stores > 0;
    let threshold = match class {
        Class::Interpreter | Class::Unsigned if stores > 0 => KINDS_STORE,
        Class::Several => KINDS_ANY,
        _ if private => KINDS_PRIVATE,
        _ => KINDS_ANY,
    };
    (n >= threshold).then_some((n, threshold))
}

/// Programs that run what they are given, each without the version its name
/// may end in.
const INTERPRETERS: &[&str] = &["node", "nodejs", "deno", "bun", "python", "pypy", "perl", "ruby", "php", "java", "lua", "luajit", "jsc", "tclsh", "wish", "expect", "osaapplet", "swift-frontend"];

/// The common programs that hand on any file they are told to: a list, so one
/// not on it is taken for a program with a name of its own. The last line is
/// of those that serve or open files for others, some of them Apple's where
/// none can write.
const FILE_TOOLS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "pwsh", "osascript",
    "cat", "tac", "cp", "mv", "ln", "dd", "install", "tee", "head", "tail", "less", "more", "strings", "xxd", "od", "hexdump", "nl", "base64", "openssl",
    "grep", "egrep", "fgrep", "ugrep", "rg", "ag", "find", "sed", "awk", "gawk", "mawk", "sort", "uniq", "cut", "paste", "join", "split", "diff", "cmp", "comm", "jq", "yq", "sqlite3",
    "gcat", "gcp", "ghead", "gtail", "ggrep", "gsed", "gsort", "gcut", "busybox", "coreutils",
    "tar", "bsdtar", "gtar", "pax", "cpio", "zip", "gzip", "bzip2", "xz", "zstd", "7z", "7zz", "ditto", "rsync", "rclone", "scp", "sftp", "curl", "wget", "nc", "ncat",
    "sftp-server", "sshd", "sshd-session", "ftpd", "tftpd", "smbd", "httpd", "uucico", "authopen", "ab", "cupsfilter", "plistbuddy",
];

fn class(path: &str) -> Class {
    let name = path.rsplit('/').next().unwrap_or(path).chars().take(64).collect::<String>().to_ascii_lowercase();
    if FILE_TOOLS.contains(&name.as_str()) {
        Class::FileTool
    } else if INTERPRETERS.contains(&name.trim_end_matches(|c: char| c.is_ascii_digit() || matches!(c, '.' | '-'))) || !path.starts_with('/') {
        // A reader the daemon could not name is some program, never a known one.
        Class::Interpreter
    } else {
        Class::Own
    }
}

/// The class of the program that acts in `r`, with what a Mac says of who
/// signed it.
fn class_of(r: &Record) -> Class {
    match (class(&r.actor.path), &r.actor.code) {
        (Class::Own, Some(c)) if !c.platform && r.actor.team_id.is_none() => Class::Unsigned,
        (c, _) => c,
    }
}

/// Whether a start-up entry that the program at `path` makes is told of: one
/// that runs what it is given, VS Code's host of its extensions and those of
/// the editors made from it among them, or one that nobody signed, run from
/// where downloads and package managers' caches lie. Linux's log says of no
/// program who signed it, so there each run from such a place is told of. Not
/// Homebrew's own Ruby, which copies the job of each service it starts.
fn plants(path: &str, class: Class) -> bool {
    let brew = ["/opt/homebrew/Library/Homebrew/vendor/portable-ruby/", "/usr/local/Homebrew/Library/Homebrew/vendor/portable-ruby/"];
    let fetched = || {
        ["/private/tmp/", "/private/var/tmp/", "/private/var/folders/"].iter().any(|p| path.starts_with(p))
            || path.strip_prefix("/Users/").and_then(|p| p.split_once('/')).is_some_and(|(_, p)| ["Downloads/", "Library/Caches/", ".cache/", ".npm/"].iter().any(|f| p.starts_with(f)))
    };
    match class {
        Class::Interpreter => !brew.iter().any(|p| path.starts_with(p)),
        Class::FileTool => true,
        Class::Unsigned => path.ends_with(" Helper (Plugin)") || fetched(),
        Class::Own | Class::Several => path.ends_with(" Helper (Plugin)") || fetched_on_linux(path),
    }
}

/// Whether `path` is where a program just fetched runs from on Linux, by paths
/// a Mac has none of. An AppImage, a desktop application in one file, runs from
/// a mount of its own in `/tmp`.
fn fetched_on_linux(path: &str) -> bool {
    let home = path.strip_prefix("/root/").or_else(|| path.strip_prefix("/home/").and_then(|p| p.split_once('/')).map(|(_, p)| p));
    (["/tmp/", "/var/tmp/", "/dev/shm/"].iter().any(|p| path.starts_with(p)) && !path.starts_with("/tmp/.mount_"))
        || home.is_some_and(|p| ["Downloads/", ".cache/", ".npm/"].iter().any(|f| p.starts_with(f)))
}

/// The technique a start-up entry at `path` is.
fn starts(path: &str) -> Technique {
    match path {
        p if p.ends_with(".desktop") => AUTOSTART,
        p if p.starts_with("/var/spool/cron/") => CRON,
        _ => STARTS,
    }
}

/// Whether the program is a daemon that runs as root and that no login
/// started, such as an installer's. One run through `sudo` keeps the login it
/// was run from.
fn no_login(r: &Record) -> bool {
    let users = r.actor.token.users;
    users.euid == 0 && users.auid == u32::MAX
}

/// Whether the reader is part of the system or of Guard: the installed
/// `guard`; on a Mac a program of Apple's in a place no one can write, such as
/// the ones that index and back up, or a daemon that runs as root and that no
/// login started. Linux records neither users nor signatures.
fn of_the_system(r: &Record, class: Class) -> bool {
    let path = r.actor.path.as_str();
    let sealed = ["/System/", "/usr/libexec/", "/usr/sbin/"].iter().any(|p| path.starts_with(p)) && !path.starts_with("/System/Volumes/");
    let apple = r.actor.code.as_ref().is_some_and(|c| c.platform) && sealed;
    path == control::paths::GUARD || (matches!(class, Class::Own | Class::Unsigned) && (apple || no_login(r)))
}

/// One open of a kind of credential.
#[derive(Debug)]
struct Read {
    ts: i64,
    kind: Kinds,
    class: Class,
    /// What counts as one program, by its class.
    unit: u64,
    /// Its path as shown, and which it is by the whole of it.
    path: String,
    program: u64,
    /// The reader, then those that started it, nearest first.
    chain: Vec<ProcessKey>,
    ev: Ev,
}

#[derive(Debug)]
struct Process {
    path: Arc<str>,
    program: u64,
    parent: Option<ProcessKey>,
}

/// An alert that waits for what else is opened.
#[derive(Debug)]
struct Waiting {
    due: i64,
    /// The process below which the opens count, and the program they are of,
    /// or None for all below it.
    root: ProcessKey,
    unit: Option<u64>,
    sweep: Sweep,
}

/// What was found: a sweep of credentials, or start-up entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sweep {
    ts: String,
    run: String,
    /// The account, where the log has it.
    uid: Option<u32>,
    kinds: Kinds,
    class: Class,
    /// The programs that opened them, told apart by their whole paths, the
    /// first of them named, and the processes, the last to open one last.
    apart: Vec<u64>,
    programs: Vec<String>,
    pids: Vec<u32>,
    /// The nearest above that is another program, where the log names it, and
    /// the process that started the reader.
    started_by: Option<(u64, String)>,
    parent: Option<ProcessKey>,
    /// The first open of each kind, or each start-up entry.
    evidence: Vec<(Kinds, Ev)>,
    /// The start-up entries among them, each by its whole path. None in a
    /// sweep of credentials.
    entries: Vec<u64>,
}

/// A sweep told of.
#[derive(Debug)]
struct Told {
    at: i64,
    uid: Option<u32>,
    program: u64,
    started_by: Option<u64>,
    parent: Option<ProcessKey>,
    kinds: Kinds,
    entries: Vec<u64>,
}

/// Why a sweep is not told of.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Held {
    /// The same was, a short while ago.
    Again,
    /// The hour's allowance is used.
    Hour,
    /// As many as may wait do.
    Room,
}

/// The programs outside every session, and the credentials they opened.
#[derive(Debug, Default)]
pub struct Outside {
    processes: HashMap<ProcessKey, Process>,
    order: VecDeque<ProcessKey>,
    reads: VecDeque<Read>,
    waiting: Vec<Waiting>,
    told: VecDeque<Told>,
    /// The last hour's, each detector's apart.
    hour: VecDeque<(&'static str, Option<u32>, i64)>,
    latest: i64,
    /// Opens in a row that were older than the window.
    behind: u32,
    /// The sweeps last held back, each counted once in a minute however many
    /// more files it opens, and the note of them not yet given.
    held: VecDeque<(ProcessKey, Option<u64>, bool, i64)>,
    unsaid: Option<(i64, Dropped)>,
    noted: Option<i64>,
    /// Sweeps told of; those past the hour's allowance or past the most that
    /// may wait; and those of a program told of a short while ago.
    pub alerts: u64,
    pub capped: u64,
    pub quiet: u64,
}

impl Outside {
    /// Take a record in, if it is of a process outside every session. The
    /// sweeps whose wait is over by its time.
    pub fn feed(&mut self, r: &Record) -> Vec<Sweep> {
        if r.agent.is_some() {
            return Vec::new();
        }
        // First, so that a wait that is over takes in nothing of this record.
        let ripe = if self.waiting.is_empty() { Vec::new() } else { self.ripe(parse_ts(&r.ts)) };
        match (&r.target, r.event) {
            (Target::File { path: at, .. } | Target::Move { destination: at, .. }, _) if r.rule.as_deref() == Some(STARTUP_RULE) => {
                if r.sent == Answer::Allow {
                    self.entered(r, at);
                }
            }
            (Target::Process(p), EventKind::AuthExec | EventKind::NotifyExec) => {
                self.keep(p.token.key, Process { path: cut_middle(&p.path).into(), program: hash(&p.path), parent: r.parent_token.map(|t| t.key) });
            }
            // A child runs its parent's program until it runs another.
            (Target::Process(p), EventKind::NotifyFork) => {
                let key = r.actor.token.key;
                let (path, program) = self.processes.get(&key).map_or_else(|| (cut_middle(&r.actor.path).into(), hash(&r.actor.path)), |a| (a.path.clone(), a.program));
                self.keep(p.token.key, Process { path, program, parent: Some(key) });
            }
            (Target::File { path, .. } | Target::Move { source: path, .. }, EventKind::AuthOpen | EventKind::AuthClone | EventKind::AuthLink) => {
                // An open that empties the file reads nothing of it.
                let kind = r.rule.as_deref().and_then(|rule| KINDS.iter().position(|k| k.rule == rule));
                if let Some(kind) = kind.filter(|_| !r.trunc && r.sent == Answer::Allow) {
                    self.opened(r, 1 << kind, path);
                }
            }
            _ => {}
        }
        ripe
    }

    /// The sweeps whose wait is over by `now_us`, or all.
    pub fn settle(&mut self, now_us: Option<i64>) -> Vec<Sweep> {
        self.ripe(now_us)
    }

    /// What was told of and what was not, for `watch`'s counts.
    pub fn line(&self) -> String {
        format!("outside sessions: alerts {} capped {} quiet {}", self.alerts, self.capped, self.quiet)
    }

    /// Whether there is anything to count.
    pub fn any(&self) -> bool {
        self.alerts + self.capped + self.quiet > 0
    }

    /// The note due of the sweeps past an allowance, one a minute at most, or
    /// of all not yet noted where it is the `last`.
    pub fn note(&mut self, last: bool) -> Option<Dropped> {
        let at = self.unsaid.as_ref()?.0;
        if !last && self.noted.is_some_and(|t| t.abs_diff(at) < NOTE_EVERY_US as u64) {
            return None;
        }
        self.noted = Some(at);
        self.unsaid.take().map(|(_, d)| d)
    }

    /// How many processes, opens, waiting alerts, programs told of and sweeps
    /// held back are kept.
    pub fn kept(&self) -> [usize; 5] {
        [self.processes.len(), self.reads.len(), self.waiting.len(), self.told.len(), self.held.len()]
    }

    fn keep(&mut self, key: ProcessKey, p: Process) {
        if self.processes.insert(key, p).is_none() {
            self.order.push_back(key);
            if self.order.len() > PROCESSES
                && let Some(old) = self.order.pop_front()
            {
                self.processes.remove(&old);
            }
        }
    }

    /// The process that opened, then its ancestors as far as the log has
    /// them. The first process of the system starts everything, and says
    /// nothing.
    fn chain(&self, r: &Record) -> Vec<ProcessKey> {
        let mut chain = vec![r.actor.token.key];
        let mut next = r.parent_token.map(|p| p.key);
        while let Some(key) = next.filter(|k| k.pid > 1 && !chain.contains(k) && chain.len() < ANCESTORS) {
            chain.push(key);
            next = self.processes.get(&key).and_then(|p| p.parent);
        }
        chain
    }

    /// The time of `r`, with the clock kept.
    fn now(&mut self, r: &Record) -> i64 {
        let now = parse_ts(&r.ts).unwrap_or(self.latest);
        self.behind = if self.latest.saturating_sub(now) > WINDOW_US { self.behind + 1 } else { 0 };
        if self.behind == 0 || self.behind >= BEHIND {
            self.latest = if self.behind == 0 { now.max(self.latest) } else { now };
            self.behind = 0;
        }
        now
    }

    /// A start-up entry made at `at`, by a program told of for it or not.
    fn entered(&mut self, r: &Record, at: &str) {
        let class = class_of(r);
        if no_login(r) || !plants(&r.actor.path, class) {
            return;
        }
        let (now, entry, chain) = (self.now(r), hash(at), self.chain(r));
        let mut sweep = Sweep::new(r, class);
        sweep.enter(entry, Ev { seq: r.seq, ts: cut(&r.ts), event: r.event, what: cut_middle(at) });
        sweep.name(hash(&r.actor.path), &cut_middle(&r.actor.path), chain[0].pid);
        self.offer(sweep, &chain, (chain[0], Some(entry)), now);
    }

    fn opened(&mut self, r: &Record, kind: Kinds, what: &str) {
        let class = class_of(r);
        if of_the_system(r, class) {
            return;
        }
        let now = self.now(r);
        let key = r.actor.token.key;
        let unit = match class {
            Class::Own | Class::Unsigned => hash(&r.actor.path),
            Class::Interpreter => hash(&format!("{}.{}", key.pid, key.generation)),
            Class::FileTool | Class::Several => 0,
        };
        let ev = Ev { seq: r.seq, ts: cut(&r.ts), event: r.event, what: cut_middle(what) };
        let read = Read { ts: now, kind, class, unit, path: cut_middle(&r.actor.path), program: hash(&r.actor.path), chain: self.chain(r), ev };
        if let Some(w) = self.waiting.iter_mut().find(|w| read.chain.contains(&w.root) && w.unit.is_none_or(|u| u == unit)) {
            w.sweep.saw(&read);
            return;
        }
        // The same program's next open of the kind, from the same place.
        let near = |t: i64| t.abs_diff(now).min(t.abs_diff(self.latest)) <= WINDOW_US as u64;
        self.reads.retain(|x| near(x.ts) && !(x.kind == kind && x.unit == unit && x.program == read.program && x.chain[1..] == read.chain[1..]));
        if self.reads.len() >= READS {
            self.make_room();
        }
        self.reads.push_back(read);
        self.judge(r, now);
    }

    /// Whether the open just kept makes a sweep: of its program, or of all
    /// that one process above it started, the nearest first.
    fn judge(&mut self, r: &Record, now: i64) {
        let Some(last) = self.reads.back() else { return };
        let by = |x: &Read, root: &ProcessKey, unit: Option<u64>| x.ts.abs_diff(now) <= WINDOW_US as u64 && x.chain.contains(root) && unit.is_none_or(|u| u == x.unit);
        let of = |reads: &VecDeque<Read>, root: &ProcessKey, unit: Option<u64>| reads.iter().filter(|x| by(x, root, unit)).fold(0, |a, x| a | x.kind);
        let found = last.chain.iter().find_map(|root| {
            if enough(last.class, of(&self.reads, root, Some(last.unit))).is_some() {
                return Some((*root, last.class, Some(last.unit)));
            }
            // A store counts only where a program with none of its own opened it.
            let given = self.reads.iter().any(|x| by(x, root, None) && x.kind & (BROWSER | WALLET) != 0 && x.class != Class::Own);
            (given && enough(Class::Several, of(&self.reads, root, None)).is_some()).then_some((*root, Class::Several, None))
        });
        let Some((root, class, unit)) = found else { return };
        let mut sweep = Sweep::new(r, class);
        for x in self.reads.iter().filter(|x| by(x, &root, unit)) {
            sweep.saw(x);
        }
        let chain = last.chain.clone();
        self.offer(sweep, &chain, (root, unit), now);
    }

    /// Have `sweep`, by the first process of `chain`, wait for what else comes,
    /// or hold it back.
    fn offer(&mut self, mut sweep: Sweep, chain: &[ProcessKey], (root, unit): (ProcessKey, Option<u64>), now: i64) {
        sweep.parent = chain.get(1).copied();
        sweep.started_by = chain[1..].iter().filter_map(|k| self.processes.get(k)).find(|p| !sweep.apart.contains(&p.program)).map(|p| (p.program, p.path.to_string()));
        // One place to a program and what started it, so that no program run
        // over and over keeps another's from waiting.
        if self.again(&sweep, now) {
            self.hold_back(&sweep, (root, unit), now, Held::Again);
        } else if let Some(w) = self.waiting.iter_mut().find(|w| w.sweep.alike(&sweep)) {
            w.sweep.merge(sweep);
        } else if self.waiting.len() < WAITING {
            self.waiting.push(Waiting { due: now.saturating_add(GATHER_US), root, unit, sweep });
        } else {
            self.hold_back(&sweep, (root, unit), now, Held::Room);
        }
    }

    /// Drop the oldest open of the kind there are most of, so that many opens
    /// of one never push out the others.
    fn make_room(&mut self) {
        let mut each = [0usize; KINDS.len()];
        for x in &self.reads {
            each[x.kind.trailing_zeros() as usize] += 1;
        }
        let most = (0..each.len()).max_by_key(|i| each[*i]).unwrap_or(0);
        if let Some(i) = self.reads.iter().position(|x| x.kind == 1 << most) {
            self.reads.remove(i);
        }
    }

    /// The sweeps whose wait is over by `now`, or all without one. One that
    /// would wait far longer than any does was made before the clock went back.
    fn ripe(&mut self, now: Option<i64>) -> Vec<Sweep> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.waiting.len() {
            if now.is_some_and(|now| (now + 1..=now + 2 * GATHER_US).contains(&self.waiting[i].due)) {
                i += 1;
                continue;
            }
            let w = self.waiting.remove(i);
            if self.admit(&w) {
                out.push(w.sweep);
            }
        }
        out
    }

    /// Whether to tell of a sweep, which the hour's allowance decides unless
    /// the same was told of already.
    fn admit(&mut self, w: &Waiting) -> bool {
        let (s, at) = (&w.sweep, w.due - GATHER_US);
        if self.again(s, at) {
            self.hold_back(s, (w.root, w.unit), at, Held::Again);
            return false;
        }
        self.hour.retain(|(.., t)| at.abs_diff(*t) < HOUR_US as u64);
        let used = |of: &dyn Fn(Option<u32>) -> bool| self.hour.iter().filter(|(d, uid, _)| *d == s.detector() && of(*uid)).count();
        if used(&|_| true) >= PER_HOUR_ALL || used(&|uid| uid == s.uid) >= PER_HOUR {
            self.hold_back(s, (w.root, w.unit), at, Held::Hour);
            return false;
        }
        self.hour.push_back((s.detector(), s.uid, at));
        let mut told = Told { at, uid: s.uid, program: s.apart[0], started_by: s.starter(), parent: s.parent, kinds: s.kinds, entries: s.entries.clone() };
        if let Some(i) = self.told.iter().position(|t| (t.uid, t.program, t.started_by, &t.entries) == (told.uid, told.program, told.started_by, &told.entries) && (t.started_by.is_some() || t.parent == told.parent)) {
            told.kinds |= self.told.remove(i).map_or(0, |t| t.kinds);
        }
        if self.told.len() >= TOLD {
            self.told.pop_front();
        }
        self.told.push_back(told);
        self.alerts += 1;
        true
    }

    /// Whether the same was told of: one program and what started it, with no
    /// kind it had not opened, within the cooldown, or ever for a program that
    /// does one thing. Where the log does not name the starter, two scripts of
    /// one interpreter are told apart by the process that started each, but
    /// not where they opened just the same kinds: a job run again by a timer
    /// has a new parent each time. A start-up entry is the same where one
    /// program puts it at one place again.
    fn again(&self, s: &Sweep, at: i64) -> bool {
        if !s.entries.is_empty() {
            return s.entries.iter().all(|e| self.told.iter().any(|t| (t.uid, t.program) == (s.uid, s.apart[0]) && t.entries.contains(e)));
        }
        let once = matches!(s.class, Class::Own | Class::Unsigned);
        self.told.iter().any(|t| {
            (t.uid, t.program, t.started_by) == (s.uid, s.apart[0], s.starter())
                && s.kinds & !t.kinds == 0
                && (once || (at.abs_diff(t.at) < COOLDOWN_US as u64 && (t.started_by.is_some() || t.parent == s.parent || t.kinds == s.kinds)))
        })
    }

    /// Count a sweep that is not told of, once in a minute, and note it where
    /// an allowance kept it back.
    fn hold_back(&mut self, s: &Sweep, (root, unit): (ProcessKey, Option<u64>), at: i64, why: Held) {
        let quiet = why == Held::Again;
        self.held.retain(|(.., t)| t.abs_diff(at) < WINDOW_US as u64);
        if self.held.iter().any(|(r, u, q, _)| (*r, *u, *q) == (root, unit, quiet)) {
            return;
        }
        if self.held.len() >= HELD {
            self.held.pop_front();
        }
        self.held.push_back((root, unit, quiet, at));
        if quiet {
            self.quiet += 1;
            return;
        }
        self.capped += 1;
        let before = self.unsaid.take().map_or(0, |(_, d)| d.dropped);
        self.unsaid = Some((at, Dropped::new(s, why, before + 1)));
    }
}

impl Sweep {
    /// Nothing yet, as of `r`.
    fn new(r: &Record, class: Class) -> Sweep {
        Sweep {
            ts: cut(&r.ts),
            run: cut(&r.run),
            uid: (r.msg_version != 0).then_some(r.actor.token.users.euid),
            kinds: 0,
            class,
            apart: Vec::new(),
            programs: Vec::new(),
            pids: Vec::new(),
            started_by: None,
            parent: None,
            evidence: Vec::new(),
            entries: Vec::new(),
        }
    }

    fn saw(&mut self, x: &Read) {
        if self.kinds & x.kind == 0 {
            self.evidence.push((x.kind, x.ev.clone()));
        }
        self.kinds |= x.kind;
        self.name(x.program, &x.path, x.chain[0].pid);
    }

    /// Name a start-up entry. One past the most a note names is not kept, so
    /// that the next note names it.
    fn enter(&mut self, entry: u64, ev: Ev) {
        if self.entries.len() < FILES_NAMED && !self.entries.contains(&entry) {
            self.entries.push(entry);
            self.evidence.push((0, ev));
        }
    }

    fn name(&mut self, program: u64, path: &str, pid: u32) {
        if self.apart.len() < APART && !self.apart.contains(&program) {
            self.apart.push(program);
            if self.programs.len() < PROGRAMS {
                self.programs.push(path.to_owned());
            }
        }
        self.ran(pid);
    }

    /// The process `pid` opened one after those before it.
    fn ran(&mut self, pid: u32) {
        if let Some(i) = self.pids.iter().position(|p| *p == pid) {
            self.pids.remove(i);
        } else if self.pids.len() >= PIDS_COUNTED {
            self.pids.remove(0);
        }
        self.pids.push(pid);
    }

    fn starter(&self) -> Option<u64> {
        self.started_by.as_ref().map(|(program, _)| *program)
    }

    /// Whether the two are of one program, one starter by name and one account,
    /// and both of start-up entries or neither.
    fn alike(&self, s: &Sweep) -> bool {
        (self.uid, self.apart[0], self.starter(), self.detector()) == (s.uid, s.apart[0], s.starter(), s.detector())
    }

    fn detector(&self) -> &'static str {
        if self.entries.is_empty() { DETECTOR } else { STARTUP }
    }

    fn merge(&mut self, s: Sweep) {
        if s.entries.is_empty() {
            self.evidence.extend(s.evidence.into_iter().filter(|(kind, _)| self.kinds & kind == 0));
        } else {
            s.entries.iter().zip(s.evidence).for_each(|(entry, (_, ev))| self.enter(*entry, ev));
        }
        self.kinds |= s.kinds;
        for (i, program) in s.apart.iter().enumerate().filter(|(_, p)| !self.apart.contains(p)).map(|(i, p)| (i, *p)).collect::<Vec<_>>() {
            if self.apart.len() < APART {
                self.apart.push(program);
                self.programs.extend(s.programs.get(i).filter(|_| self.programs.len() < PROGRAMS).cloned());
            }
        }
        s.pids.into_iter().for_each(|pid| self.ran(pid));
    }

    fn each(&self) -> impl Iterator<Item = &'static Kind> + '_ {
        KINDS.iter().enumerate().filter(|(i, _)| self.kinds & (1 << i) != 0).map(|(_, k)| k)
    }

    /// The kinds opened, in words.
    pub fn phrases(&self) -> Vec<&'static str> {
        self.each().map(|k| k.phrase).collect()
    }
}

/// The alert, one line of the findings log, schema 4. Its words are fixed, and
/// what a program chose, its own path and the files', is in fields of its own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Alert {
    pub schema: u32,
    pub kind: &'static str,
    pub id: u64,
    pub ts: String,
    pub run: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    pub detector: &'static str,
    pub state: State,
    pub techniques: Vec<Technique>,
    pub reason: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub opened: Vec<&'static str>,
    pub count: u32,
    pub threshold: u32,
    pub window_s: i64,
    pub programs: Vec<String>,
    /// How many more there were than are named.
    #[serde(skip_serializing_if = "is_zero")]
    pub more_programs: u32,
    /// The last processes that opened them, the newest last.
    pub pids: Vec<u32>,
    /// How many more there were, of the last [`PIDS_COUNTED`].
    #[serde(skip_serializing_if = "is_zero")]
    pub more_pids: u32,
    /// Absent where the log does not name it, as on Linux it never does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_by: Option<String>,
    pub evidence: Vec<Evidence>,
    pub did: &'static str,
    pub did_not: &'static str,
    pub advice: &'static str,
    pub rate: &'static str,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// A note of sweeps not told of for want of an allowance: of the schema and
/// kind of the sessions' own, with no session, so that `guard status` counts
/// them together.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Dropped {
    pub schema: u32,
    pub kind: &'static str,
    pub ts: String,
    pub run: String,
    pub detector: &'static str,
    pub used: &'static str,
    pub reason: String,
    pub dropped: u64,
}

impl Dropped {
    fn new(s: &Sweep, why: Held, dropped: u64) -> Dropped {
        let (used, reason) = match why {
            Held::Room => ("room", format!("{WAITING} alerts of programs outside sessions were already waiting")),
            Held::Hour | Held::Again => ("hour", format!("the allowance of {PER_HOUR} alerts an hour for the programs of one account outside sessions, or of {PER_HOUR_ALL} for all, was used")),
        };
        Dropped { schema: DROPPED_SCHEMA, kind: DROPPED_KIND, ts: s.ts.clone(), run: s.run.clone(), detector: s.detector(), used, reason, dropped }
    }
}

/// What Guard saw, in fixed words.
pub fn reason(s: &Sweep) -> String {
    let (last, init) = s.phrases().split_last().map(|(l, i)| (*l, i.join(", "))).unwrap_or_default();
    let who = if s.apart.len() == 1 { "one program" } else { "programs started together" };
    format!(
        "In about a minute, outside every agent session, {who} opened {init} and {last}. Few programs need more than their own; opening so many can be a program gathering them to steal. A backup, a search of the home folder, a secret scanner or a move to a new machine can look like this too."
    )
}

const DID_NOT: &str = "It did not stop the program or keep it from the files, sent you no notification, and changed nothing.";
const ADVICE: &str = "If you know the program named here and meant it to read these, nothing is needed. If not, stop it, then change every key, token and password of the kinds named here: Guard saw the files opened, and cannot see where their contents went.";
/// The same of start-up entries.
const STARTUP_REASON: &str = "Outside every agent session, a script, a shell command or a program just fetched put in place a file that can start a program by itself, now or at a later login or restart. Code from a bad package, an editor extension or a pasted command does this to stay on a machine. An installer, a tool that adds a service or your own command can look like this too.";
const STARTUP_DID_NOT: &str = "It did not stop the program or change the file, and sent you no notification.";
const STARTUP_ADVICE: &str = "If you know the program named here and meant it to do this, nothing is needed. If not, open the file named in the records to see what it starts, stop that and remove the file, then change the keys, tokens and passwords of the account that ran it, since a program that does this has often read them first.";
const RATE: &str = "Not measured: no figure for how often this alerts when nothing is wrong has been made yet.";

impl Alert {
    pub fn new(s: &Sweep, state: State, id: u64) -> Alert {
        let mut techniques: Vec<Technique> = Vec::new();
        for k in s.each() {
            if !techniques.contains(&k.technique) {
                techniques.push(k.technique);
            }
        }
        let startup = !s.entries.is_empty();
        let (count, threshold) = if startup { (s.evidence.len() as u32, 1) } else { enough(s.class, s.kinds).unwrap_or_default() };
        if startup {
            for t in s.evidence.iter().map(|(_, e)| starts(&e.what)) {
                if !techniques.contains(&t) {
                    techniques.push(t);
                }
            }
        }
        Alert {
            schema: SCHEMA,
            kind: KIND,
            id,
            ts: s.ts.clone(),
            run: s.run.clone(),
            uid: s.uid,
            detector: s.detector(),
            state,
            techniques,
            reason: if startup { STARTUP_REASON.into() } else { reason(s) },
            opened: s.phrases(),
            count,
            threshold,
            window_s: if startup { GATHER_US } else { WINDOW_US } / 1_000_000,
            programs: s.programs.clone(),
            more_programs: (s.apart.len() - s.programs.len()) as u32,
            pids: s.pids[s.pids.len().saturating_sub(PIDS)..].to_vec(),
            more_pids: s.pids.len().saturating_sub(PIDS) as u32,
            started_by: s.started_by.as_ref().map(|(_, path)| path.clone()),
            evidence: s.evidence.iter().map(|(_, e)| Evidence::of(e)).collect(),
            did: state.did(),
            did_not: if startup { STARTUP_DID_NOT } else { DID_NOT },
            advice: if startup { STARTUP_ADVICE } else { ADVICE },
            rate: RATE,
        }
    }
}

#[cfg(test)]
mod tests;
