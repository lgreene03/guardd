//! `guard ran`: whether a package's install or build script ran on this
//! machine, by the decision log, for someone who reads that a package was
//! harmful.
//!
//! The answer never reads as an all-clear. What the log does not hold is given
//! as what Guard cannot say, and where it holds nothing of the package that
//! comes first. The package is the one each script's environment names, which
//! the script's own package manager sets and anything else can too, so it is
//! called a claim throughout.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::File;
use std::io::{BufReader, Seek};

use control::protocol::{NOT_PLACED, NOT_PROVEN, Outcome, Status, UNPLACED, UNPROVEN};
use model::{AgentKind, AgentTag, Answer, ClaimedPackage, EventKind, Outer, Record, Target};
use policy::Platform;
use serde::Serialize;

use crate::timeline::{self, LogRead, Scope, Source};
use crate::words::{self, NAME_LEN, clean, counted, named};
use crate::{time, why};

/// The longest name and version a record keeps (`lineage::claimed_package`).
const MAX_NAME: usize = 214;
const MAX_VERSION: usize = 64;
/// The most scripts of the package whose records are read, the newest.
const MAX_SCRIPTS: usize = 20_000;
/// The most things of one list given. What to change is gathered over all.
const SHOWN: usize = 20;
/// Scripts this close in time are given as of the same install, since a
/// package manager may run them from several processes.
const SAME_INSTALL_MS: u64 = 5 * 60 * 1000;
/// 1 January 2025. A time before it is a wrong clock's.
const EARLIEST_MS: u64 = 1_735_689_600_000;

/// The last line of every answer.
pub const NOTICE: &str = "This is not an all-clear.";

/// The package asked of.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Asked {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// `NAME` or `NAME@VERSION`, where a name may begin with an `@` of its own.
pub fn asked(text: &str) -> Option<Asked> {
    let fine = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic());
    let (name, version) = match text.rfind('@') {
        Some(at) if at > 0 => (&text[..at], Some(&text[at + 1..])),
        _ => (text, None),
    };
    if !fine(name.trim_start_matches('@')) || name.contains(['=', '<', '>']) || name.len() > MAX_NAME || name.starts_with('-') || !version.is_none_or(fine) {
        return None;
    }
    let bare = |v: &str| v.strip_prefix('v').filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit())).unwrap_or(v).chars().take(MAX_VERSION).collect();
    Some(Asked { name: name.to_owned(), version: version.map(bare) })
}

impl Asked {
    /// "left-pad 1.3.1", safe to repeat.
    fn words(&self) -> String {
        package_words(&self.name, self.version.as_deref())
    }

    fn command(&self) -> String {
        command(&self.name, self.version.as_deref())
    }
}

fn package_words(name: &str, version: Option<&str>) -> String {
    let version = version.map(|v| format!(" {}", clean(v, MAX_VERSION))).unwrap_or_default();
    format!("{}{version}", clean(name, MAX_NAME))
}

fn command(name: &str, version: Option<&str>) -> String {
    let package = version.map_or_else(|| name.to_owned(), |v| format!("{name}@{v}"));
    format!("sudo guard ran {}", words::shell_word(&package))
}

/// Said to anyone but root.
pub fn root_only(asked: &Asked) -> String {
    format!(
        "This says nothing of {}: it is read from the decision log, which only root can read. To see it, run {}.",
        asked.words(),
        asked.command()
    )
}

/// `said`, why there is no answer, and what that leaves open.
pub fn unanswered(said: &str) -> String {
    format!("{said}\nSo Guard cannot say whether the package ran here. {NOTICE}")
}

/// One script's start, as its record gives it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Script {
    pub session: String,
    pub run: String,
    pub unix_ms: u64,
    pub kind: AgentKind,
    /// The agent session it was started in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outer: Option<Outer>,
    /// What its environment says it is of, which Guard does not check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claimed_package: Option<ClaimedPackage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// The credential variables in its environment, by name. Left out where
    /// none is recorded, as on Linux always.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub credential_variables: Vec<String>,
}

impl Script {
    fn of(r: &Record, tag: &AgentTag, unix_ms: u64) -> Script {
        Script {
            session: tag.session.clone(),
            run: r.run.clone(),
            unix_ms,
            kind: tag.kind,
            outer: tag.outer.clone(),
            claimed_package: r.claimed_package.clone(),
            step: r.npm_lifecycle_event.clone(),
            project: r.project.clone(),
            credential_variables: r.credential_env.clone(),
        }
    }

    /// What it says it is of, in quotation marks, or that it says nothing.
    fn claim(&self) -> String {
        self.claimed_package.as_ref().map_or_else(|| "a package it does not name".to_owned(), |c| named(&package_words(&c.name, c.version.as_deref())))
    }

    /// The command that gives all Guard recorded of it.
    fn log(&self) -> String {
        format!("sudo guard log --session {} --run {}", clean(&self.session, NAME_LEN), words::shell_word(&clean(&self.run, NAME_LEN)))
    }
}

/// What an act was on, for what is said first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Sort {
    /// A credential that Guard planted.
    Decoy,
    Credential,
    /// A place from which code runs later.
    StartUp,
    Other,
}

/// One thing a script did, or was refused, and how often.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Act {
    pub what: String,
    pub sort: Sort,
    /// The credential, in words.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential: Option<&'static str>,
    pub times: u64,
    pub first_unix_ms: u64,
}

/// Acts of one state: the first [`SHOWN`] different things of each sort.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Acts {
    pub acts: Vec<Act>,
    /// How many acts on further things there were.
    pub more: u64,
}

impl Acts {
    fn add(&mut self, act: Act) {
        if let Some(a) = self.acts.iter_mut().find(|a| a.what == act.what) {
            a.times += 1;
        } else if self.acts.iter().filter(|a| a.sort == act.sort).count() < SHOWN {
            self.acts.push(act);
        } else {
            self.more += 1;
        }
    }
}

/// A script with what it did.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Followed {
    #[serde(flatten)]
    pub script: Script,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_unix_ms: Option<u64>,
    pub refused: Acts,
    pub let_through: Acts,
    /// Other scripts of the same install, or within minutes of it.
    pub same_install: Vec<Script>,
    pub same_install_more: u64,
}

/// What all the package's scripts did between them, those not shown too.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Together {
    /// The credential variables in their environments, by name.
    pub credential_variables: BTreeSet<String>,
    /// Credentials, in words: of each there is one name, so never many.
    pub let_through: BTreeSet<&'static str>,
    pub refused: BTreeSet<&'static str>,
    /// What it put where code runs from later.
    pub left_behind: Acts,
    /// Left out where not so, and always for a caller in a session.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub touched_a_decoy: bool,
    /// For one script or more, no end is on record.
    pub an_end_is_missing: bool,
}

/// One version of the package that a script gave.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Version {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub scripts: u64,
    pub first_unix_ms: u64,
    pub last_unix_ms: u64,
}

/// How far the log reaches.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Reach {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub begins_unix_ms: Option<u64>,
    /// Older records are gone: its first run's first ones are not there.
    pub older_gone: bool,
    /// Some of its times cannot be right.
    pub clock_was_wrong: bool,
    /// How many runs of Guard it is of, and when the newest began. Not given
    /// to a session.
    pub runs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub newest_run_unix_ms: Option<u64>,
    #[serde(flatten)]
    pub read: LogRead,
}

/// The answer, as words and JSON are made from it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Ran {
    pub asked: Asked,
    pub log: Reach,
    /// The newest of the package's scripts, oldest first. None where no
    /// version was asked for: `versions` then has them.
    pub scripts: Vec<Followed>,
    /// Older ones, which are not in `scripts` but are in `together`.
    pub scripts_not_shown: usize,
    /// Older ones still, in neither.
    pub scripts_not_read: u64,
    pub together: Together,
    /// The versions a script gave with this name.
    pub versions: Vec<Version>,
    /// Names like the one asked of, but not it.
    pub close_names: Vec<String>,
    pub open_not_recorded: Vec<String>,
    pub not_known: Vec<String>,
    pub next: Vec<String>,
    /// For a caller in a session, that it is shown that session alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub notice: &'static str,
}

/// What the first reading found.
#[derive(Default)]
struct Found {
    log: Reach,
    /// The newest [`MAX_SCRIPTS`] of the package and version asked of.
    scripts: VecDeque<Script>,
    scripts_not_read: u64,
    versions: BTreeMap<Option<String>, Version>,
    close_names: BTreeSet<String>,
    /// Scripts that named no package.
    unnamed: u64,
}

/// Every record of the log through `each`, with its session's tag where this
/// caller may see that session. The files are opened once, so a log that turns
/// over between two readings hides nothing.
fn read(files: &mut [File], scope: &Scope, each: &mut dyn FnMut(&Record, u64, Option<&AgentTag>)) -> LogRead {
    let mut read = LogRead { files: files.len(), ..LogRead::default() };
    for f in files {
        let done = f.rewind().and_then(|()| {
            timeline::lines(BufReader::new(&*f), &mut read, &mut |text| {
                let Some((r, ms)) = timeline::record(text) else { return false };
                each(&r, ms, r.agent.as_ref().filter(|tag| scope.sees_tag(tag, &r.run)));
                true
            })
        });
        if let Err(e) = done {
            read.errors.push(e.to_string());
        }
    }
    read
}

/// Whether `r`, of the session `tag`, is the start of a script.
fn starts_script(r: &Record, tag: &AgentTag) -> bool {
    tag.kind.is_script() && timeline::is_start(r, tag)
}

/// Whether `r` gives the name and version asked of.
fn claims(r: &Record, asked: &Asked) -> bool {
    r.claimed_package.as_ref().is_some_and(|c| c.name == asked.name && (asked.version.is_none() || c.version == asked.version))
}

fn find(files: &mut [File], scope: &Scope, asked: &Asked) -> Found {
    let (mut out, mut log) = (Found::default(), Reach::default());
    let (mut first_run, mut last_run, mut seen, mut least) = (None::<String>, String::new(), 0_u32, u64::MAX);
    log.read = read(files, scope, &mut |r, ms, tag| {
        log.clock_was_wrong |= ms < EARLIEST_MS;
        log.begins_unix_ms = log.begins_unix_ms.into_iter().chain(Some(ms).filter(|ms| *ms >= EARLIEST_MS)).min();
        // Records are written nearly in the order of their numbers.
        if first_run.get_or_insert_with(|| r.run.clone()) == &r.run && seen < 1000 {
            (seen, least) = (seen + 1, least.min(r.seq));
        }
        if last_run != r.run {
            last_run.clone_from(&r.run);
            (log.runs, log.newest_run_unix_ms) = (log.runs + 1, Some(ms));
        }
        let Some(tag) = tag.filter(|tag| starts_script(r, tag)) else { return };
        match &r.claimed_package {
            Some(c) if c.name == asked.name => {
                let v = out.versions.entry(c.version.clone()).or_insert_with(|| Version { version: c.version.clone(), scripts: 0, first_unix_ms: ms, last_unix_ms: ms });
                (v.scripts, v.first_unix_ms, v.last_unix_ms) = (v.scripts + 1, v.first_unix_ms.min(ms), v.last_unix_ms.max(ms));
            }
            Some(c) if out.close_names.len() < SHOWN && folded(&c.name) == folded(&asked.name) => _ = out.close_names.insert(c.name.clone()),
            Some(_) => {}
            None => out.unnamed += 1,
        }
        if asked.version.is_some() && claims(r, asked) {
            if out.scripts.len() == MAX_SCRIPTS {
                out.scripts.pop_front();
                out.scripts_not_read += 1;
            }
            out.scripts.push_back(Script::of(r, tag, ms));
        }
    });
    log.older_gone = seen > 0 && least > 1;
    if scope.session.is_some() {
        (log.runs, log.newest_run_unix_ms) = (0, None);
    }
    out.log = log;
    out
}

/// The credential `r` is of, in words, where the rule that judged it is that
/// credential's own.
fn credential(r: &Record, platform: Platform) -> Option<&'static str> {
    let rule = r.rule.as_deref()?;
    if rule == policy::AGENT_SOCKET.rule {
        return Some(words::credential_noun(policy::Credential::SshKey.name(), "", rule));
    }
    let places: [Option<&str>; 3] = match &r.target {
        Target::File { path, alias_of } => [alias_of.as_deref(), Some(path), None],
        Target::Move { source, destination, source_alias_of, .. } => [source_alias_of.as_deref(), Some(source), Some(destination)],
        _ => return None,
    };
    let of = |path: &str| policy::protected_on(platform, path).into_iter().chain(policy::reads::secret_on(platform, path)).find(|p| p.rule == rule);
    places.into_iter().flatten().find_map(of).map(|p| words::credential_noun(p.credential.name(), p.what, rule))
}

/// What `r` records, and whether it was refused. None for a record no rule
/// judged. A caller in a session is never told that a file is a decoy: what
/// the decoys' own rule judged is left out, and the rest reads as of any file.
fn act(r: &Record, unix_ms: u64, platform: Platform, home: Option<&str>, in_session: bool) -> Option<(bool, Act)> {
    let refused = r.sent == Answer::Deny;
    let rule = r.rule.as_deref().unwrap_or_default();
    if (!refused && r.rule.is_none()) || (in_session && rule == policy::canary::RULE) {
        return None;
    }
    let at = words::target_words(&r.target, home);
    let decoy = r.canary.is_some() && !in_session;
    let credential = credential(r, platform).filter(|_| !decoy);
    let event = match r.event {
        EventKind::AuthExec | EventKind::NotifyExec => "run".to_owned(),
        e => words::event_words(e),
    };
    let mut what = if r.event == EventKind::NotifySent {
        let amount = policy::net::Amount::read(&r.args.join(" ")).map_or_else(|| "an amount this version of Guard cannot read".to_owned(), |a| a.words());
        format!("an amount sent to {at}: {amount}")
    } else if rule == policy::net::RULE {
        let class = r.args.first().map_or_else(|| "another destination".to_owned(), |a| clean(a, 200));
        format!("a connection to {at}, {class}")
    } else if decoy {
        format!("a decoy credential that Guard planted: {event} {at}")
    } else if let Some(noun) = credential {
        format!("{noun}: {event} {at}")
    } else {
        format!("{event} {at}")
    };
    if !rule.is_empty() {
        what.push_str(&format!(" (rule {})", clean(rule, NAME_LEN)));
    }
    match timeline::outcome_of(r) {
        Some(Outcome::WouldDeny) => what.push_str(", which Guard has a rule against and let through"),
        Some(Outcome::AllowedByException) => what.push_str(", by an exception"),
        Some(Outcome::ObservedWhilePaused) => what.push_str(", while Guard was paused"),
        _ => {}
    }
    let sort = match credential {
        _ if decoy => Sort::Decoy,
        Some(_) => Sort::Credential,
        None if [policy::persist::RULE, policy::outside::LAUNCHD_RULE, policy::footholds::SIGN_IN_RULE].contains(&rule) => Sort::StartUp,
        None => Sort::Other,
    };
    Some((refused, Act { what, sort, credential, times: 1, first_unix_ms: unix_ms }))
}

/// What `scripts` did: each of the newest [`SHOWN`], and all of them together.
fn follow(files: &mut [File], scope: &Scope, asked: &Asked, scripts: &VecDeque<Script>, platform: Platform, home: Option<&str>) -> (Vec<Followed>, Together) {
    let older = scripts.len().saturating_sub(SHOWN);
    let mut shown: Vec<Followed> = scripts
        .iter()
        .skip(older)
        .map(|s| Followed { script: s.clone(), ended_unix_ms: None, refused: Acts::default(), let_through: Acts::default(), same_install: Vec::new(), same_install_more: 0 })
        .collect();
    let index: HashMap<(&str, &str), usize> = scripts.iter().enumerate().map(|(i, s)| ((s.run.as_str(), s.session.as_str()), i)).collect();
    let credential_variables = scripts.iter().flat_map(|s| &s.credential_variables).map(|n| clean(n, NAME_LEN)).collect();
    let mut together = Together { credential_variables, ..Together::default() };
    let mut ended = vec![false; scripts.len()];
    read(files, scope, &mut |r, ms, tag| {
        let Some(tag) = tag else { return };
        if starts_script(r, tag) && !claims(r, asked) {
            for f in shown.iter_mut().filter(|f| f.script.run == r.run && f.script.unix_ms.abs_diff(ms) <= SAME_INSTALL_MS) {
                if f.same_install.len() < SHOWN {
                    f.same_install.push(Script::of(r, tag, ms));
                } else {
                    f.same_install_more += 1;
                }
            }
        }
        let Some(&i) = index.get(&(r.run.as_str(), tag.session.as_str())) else { return };
        let mut f = i.checked_sub(older).map(|i| &mut shown[i]);
        if r.event == EventKind::NotifySessionEnd {
            ended[i] = true;
            f.iter_mut().for_each(|f| f.ended_unix_ms = Some(ms));
        }
        let Some((refused, act)) = act(r, ms, platform, home, scope.session.is_some()) else { return };
        together.touched_a_decoy |= act.sort == Sort::Decoy;
        if refused { &mut together.refused } else { &mut together.let_through }.extend(act.credential);
        if !refused && act.sort == Sort::StartUp {
            together.left_behind.add(act.clone());
        }
        if let Some(f) = f {
            if refused { &mut f.refused } else { &mut f.let_through }.add(act);
        }
    });
    together.an_end_is_missing = ended.contains(&false);
    for acts in shown.iter_mut().flat_map(|f| [&mut f.refused, &mut f.let_through]) {
        acts.acts.sort_by_key(|a| (a.sort, a.first_unix_ms));
    }
    (shown, together)
}

/// A name as registries that fold names compare it.
fn folded(name: &str) -> String {
    name.to_ascii_lowercase().replace(['_', '.'], "-")
}

/// Every answer `guard ran` gives, from root's own files. `st` is the daemon's
/// status, for the caller and for the records it knows are missing.
pub fn look(asked: &Asked, st: &Status, source: &Source<'_>, platform: Platform, home: Option<&str>) -> Result<Ran, String> {
    let scope = Scope::of(&st.caller, &st.run);
    if !scope.is_root() {
        return Err(root_only(asked));
    }
    match st.caller.session.as_deref() {
        Some(UNPLACED) => return Err(unanswered(&format!("{NOT_PLACED}."))),
        Some(UNPROVEN) => return Err(unanswered(&format!("{NOT_PROVEN}."))),
        _ => {}
    }
    let mut opened = LogRead::default();
    let mut files = timeline::open_rotated(&source.decisions, source.open, 0, &mut opened);
    if files.is_empty() {
        let mut said = vec!["There was no decision log to read.".to_owned()];
        said.extend(words::read_notes("decision log", &opened));
        return Err(unanswered(&said.join(" ")));
    }
    let mut found = find(&mut files, &scope, asked);
    found.log.read.errors.splice(0..0, opened.errors);
    let (scripts, together) = if found.scripts.is_empty() { Default::default() } else { follow(&mut files, &scope, asked, &found.scripts, platform, home) };
    let mut versions: Vec<Version> = found.versions.into_values().collect();
    versions.sort_by_key(|v| v.last_unix_ms);
    let mut ran = Ran {
        asked: asked.clone(),
        scripts_not_shown: found.scripts.len() - scripts.len(),
        scripts,
        scripts_not_read: found.scripts_not_read,
        together,
        versions,
        close_names: found.close_names.into_iter().collect(),
        open_not_recorded: Vec::new(),
        not_known: Vec::new(),
        next: Vec::new(),
        note: words::in_session_note(&scope, words::SESSION_AND_SCRIPTS),
        notice: NOTICE,
        log: found.log,
    };
    ran.open_not_recorded = ran.open(platform);
    ran.not_known = ran.unknown(st, platform, found.unnamed);
    ran.next = ran.what_next();
    Ok(ran)
}

/// What a package's script may do with no record of it, by what its
/// `model::origin` profile and the rules leave alone.
const OPEN: [&str; 4] = [
    "The files of the project it ran in, and every other file in a place Guard has no rule for. The .env files Guard knows are not among them.",
    "Each connection Guard has no cause to tell of, and what was sent over any connection.",
    "What another program did for it once asked, such as a service that was already running.",
    "The programs it ran, unless the log's level keeps them.",
];

/// What to change, in the order of how far each reaches.
const BY_REACH: &str = "tokens that publish packages (npm, PyPI, crates.io, RubyGems); then tokens for your code host; then cloud and cluster logins; \
     then SSH keys; then what is in the project's .env files; then browser sessions and wallets";

impl Ran {
    fn open(&self, platform: Platform) -> Vec<String> {
        if self.scripts.is_empty() {
            return Vec::new();
        }
        let variables = &self.together.credential_variables;
        let mut out = vec![match (platform, variables.is_empty()) {
            (Platform::Linux, _) => "Its environment, with every key and token the shell that ran the install had exported. On Linux Guard does not record which.".to_owned(),
            (_, true) => "Its environment. Guard saw no variable there with a name it knows as a credential's, and does not write down the others.".to_owned(),
            (_, false) => format!("Its environment. These credential variables were in it: {}. Guard records no other by name.", listed(variables.iter(), 0)),
        }];
        out.extend(OPEN.map(str::to_owned));
        out
    }

    /// What is so of this log comes first, then what is so of every log.
    fn unknown(&self, st: &Status, platform: Platform, unnamed: u64) -> Vec<String> {
        let log = &self.log;
        let mut out = vec![if log.read.records == 0 {
            "What happened at any time: the log holds no record that could be read.".to_owned()
        } else {
            let gone = if log.older_gone { " The log is kept by size, and its older records are gone." } else { "" };
            format!("What happened before {}.{gone}", log.begins_unix_ms.map_or_else(|| "the log begins".to_owned(), date))
        }];
        let runs = log.newest_run_unix_ms.map(|ms| format!(" The log is of {}, the newest from {}.", counted(log.runs, "run of Guard", "runs of Guard"), date(ms)));
        out.push(format!("What happened while Guard was not running. It keeps no record of when that was.{}", runs.unwrap_or_default()));
        if log.clock_was_wrong {
            out.push("When things happened. Some times in the log cannot be right, so this machine's clock was wrong for part of it.".to_owned());
        }
        if self.scripts_not_read > 0 {
            out.push(format!("What the {} of this package did. Only its newest {MAX_SCRIPTS} are read.", counted(self.scripts_not_read, "oldest script", "oldest scripts")));
        }
        if self.note.is_none() {
            out.extend(why::records_missing(st));
        }
        out.extend(words::read_notes("decision log", &log.read));
        if platform != Platform::Linux && !self.scripts.is_empty() && st.analyser.as_ref().is_some_and(|a| a.log_level == "decisions") {
            out.push("When a script ended. The log's level is decisions, which leaves that out.".to_owned());
        } else if self.together.an_end_is_missing {
            out.push("Whether a program that one of these scripts started is still running, where no end is given above.".to_owned());
        }
        out.push("Whether it ran inside another script, such as your own project's install script, another package's, or a Python build. Guard records all of that under the first script alone.".to_owned());
        out.push("Whether the package's code ran when a program loaded it. Guard does not record which packages a program loads.".to_owned());
        out.push("Whether a script started while Guard was too busy to write it down. That can happen when many start close together. What such a script was refused is in the log all the same, with no package's name.".to_owned());
        if platform != Platform::Linux {
            out.push("Whether a script started while an older version of Guard wrote the log, if its level was decisions: that version leaves a script's start out.".to_owned());
        }
        let mut names = "What package any other script is of, such as a Python or Ruby build's. Only the scripts of npm, pnpm, Yarn and Cargo give a name. A package of the same name on PyPI or RubyGems is another package.".to_owned();
        if unnamed > 0 && self.note.is_none() {
            names.push_str(&format!(" The log holds {}. To see them, run sudo guard log --sessions.", counted(unnamed, "script that gave none", "scripts that gave none")));
        }
        out.push(names);
        out
    }

    fn what_next(&self) -> Vec<String> {
        if self.scripts.is_empty() {
            let mut out = Vec::new();
            if self.asked.version.is_none() && !self.versions.is_empty() {
                out.push("Ask of the version you were warned of, by the command beside it above.".to_owned());
            }
            out.push("Look for the package in your projects' lock files, such as package-lock.json, pnpm-lock.yaml, yarn.lock or Cargo.lock.".to_owned());
            out.push(format!("If it is or was there, follow its own advisory as if it had run here. Change first {BY_REACH}."));
            return out;
        }
        let mut out = vec!["Before you change a key, look for what was left behind, stop it and remove it, and back up your files. A program that is still running can take the new key too.".to_owned()];
        let Together { credential_variables, let_through, refused, left_behind, touched_a_decoy, .. } = &self.together;
        if !left_behind.acts.is_empty() {
            out[0].push_str(&format!(" Look first at: {}.", listed(left_behind.acts.iter().map(|a| &a.what), left_behind.more)));
        }
        if *touched_a_decoy {
            out.push("It touched a decoy credential that Guard planted. An ordinary install has no use for one, so treat the package as harmful.".to_owned());
        }
        // An agent cannot be changed: the keys in it can.
        let to_change = |nouns: &BTreeSet<&'static str>| listed(nouns.iter().map(|n| if *n == "your SSH agent" { "each SSH key that ssh-add -l lists" } else { n }), 0);
        if !let_through.is_empty() {
            out.push(format!("Treat as taken, and change: {}.", to_change(let_through)));
        }
        out.push(if credential_variables.is_empty() {
            "Change every key and token that was exported in the shell that ran the install, under whatever name.".to_owned()
        } else {
            format!("Change the keys in {}, and any other that was exported in the shell that ran the install.", listed(credential_variables.iter(), 0))
        });
        out.push(format!("Then, for what Guard cannot say, change {BY_REACH}."));
        let refused: BTreeSet<&'static str> = refused.difference(let_through).copied().collect();
        if !refused.is_empty() {
            out.push(format!(
                "Last, what is under Refused: {}. A copy in a place Guard has no rule for, or a tool that was asked to print a credential, is not covered by that.",
                to_change(&refused)
            ));
        }
        out
    }

    pub fn json(&self) -> Result<String, String> {
        serde_json::to_string(self).map_err(|e| e.to_string())
    }

    pub fn text(&self, home: Option<&str>) -> String {
        let mut out: Vec<String> = self.note.iter().cloned().collect();
        out.push(self.first_line());
        if !self.versions.is_empty() {
            out.push("The name is each script's own claim, which Guard does not check.".to_owned());
        }
        for n in &self.close_names {
            out.push(format!("A script gave a name close to it: {}. To see it, run {}.", named(&clean(n, MAX_NAME)), command(n, None)));
        }
        if let Some(ms) = self.log.begins_unix_ms {
            out.push(format!("Guard's log begins on {}.", date(ms)));
        }
        if self.scripts.is_empty() {
            self.listed_versions(&mut out);
        }
        for f in &self.scripts {
            out.push(String::new());
            f.lines(home, &mut out);
        }
        if self.scripts_not_shown > 0 {
            out.push(format!("\n{} not shown. What to do next covers them too.", counted(self.scripts_not_shown as u64, "older script of this package is", "older scripts of this package are")));
        }
        let mut part = |title: &str, lines: &[String], numbered: bool| {
            if !lines.is_empty() {
                out.push(format!("\n{title}"));
                out.extend(lines.iter().enumerate().map(|(i, l)| if numbered { format!("  {}. {l}", i + 1) } else { format!("  - {l}") }));
            }
        };
        part("Open to it, and not written down", &self.open_not_recorded, false);
        part("Guard cannot say", &self.not_known, false);
        part("What to do next", &self.next, true);
        out.push(format!("\n{NOTICE}"));
        out.join("\n") + "\n"
    }

    /// Where no script gave the name, what Guard cannot say.
    fn first_line(&self) -> String {
        let package = self.asked.words();
        if self.asked.version.is_none() && !self.versions.is_empty() {
            return format!("Guard has records of scripts that gave the name {package}.");
        }
        if self.scripts.is_empty() {
            return format!("Guard cannot say whether {package} ran here. It has no record of a script that gave that name{}.", if self.asked.version.is_some() { " and version" } else { "" });
        }
        let all = (self.scripts.len() + self.scripts_not_shown) as u64 + self.scripts_not_read;
        format!("Guard has a record of {} {package}.", counted(all, "script that gave its name as", "scripts that gave their name as"))
    }

    fn listed_versions(&self, out: &mut Vec<String>) {
        if self.versions.is_empty() {
            return;
        }
        if self.asked.version.is_some() {
            out.push("It has records of scripts that gave the same name:".to_owned());
        }
        for v in self.versions.iter().rev().take(SHOWN) {
            let when = match (date(v.first_unix_ms), date(v.last_unix_ms)) {
                (first, last) if first == last => first,
                (first, last) => format!("{first} to {last}"),
            };
            let scripts = counted(v.scripts, "script", "scripts");
            out.push(match &v.version {
                Some(version) => format!("  {}: {scripts}, {when}. To see it, run {}.", named(&clean(version, MAX_VERSION)), command(&self.asked.name, Some(version))),
                None => format!("  no version given: {scripts}, {when}. To find it, run sudo guard log --sessions."),
            });
        }
        if self.versions.len() > SHOWN {
            out.push(format!("  and {} more, which --json gives.", self.versions.len() - SHOWN));
        }
    }
}

fn date(unix_ms: u64) -> String {
    if unix_ms < EARLIEST_MS { "a time that cannot be right".to_owned() } else { time::date(i64::try_from(unix_ms / 1000).unwrap_or(i64::MAX)) }
}

/// At most [`SHOWN`] of `items`, and how many more there are, with `more` that
/// are not among them.
fn listed(items: impl Iterator<Item: ToString>, more: u64) -> String {
    let mut all: Vec<String> = items.map(|i| i.to_string()).collect();
    let more = more + all.len().saturating_sub(SHOWN) as u64;
    all.truncate(SHOWN);
    all.extend((more > 0).then(|| format!("and {more} more")));
    all.join("; ")
}

impl Followed {
    fn lines(&self, home: Option<&str>, out: &mut Vec<String>) {
        let s = &self.script;
        let inside = s.outer.as_ref().map(|o| format!(", inside session {}", clean(&o.session, NAME_LEN))).unwrap_or_default();
        out.push(format!("{}, session {}{inside}: {}, which says it is of {}.", date(s.unix_ms), clean(&s.session, NAME_LEN), words::session_kind(s.kind, s.outer.as_ref()), s.claim()));
        if let Some(step) = &s.step {
            out.push(format!("  Its package manager ran it for the {} step.", clean(step, NAME_LEN)));
        }
        if let Some(project) = &s.project {
            out.push(format!("  It started in {}.", words::shown(project, home)));
        }
        out.extend(self.ended_unix_ms.map(|ms| format!("  It ended at {}.", date(ms))));
        out.push(format!("  For all Guard recorded of it, run {}.", s.log()));
        for (title, acts, none) in [
            ("Refused", &self.refused, "Guard has no record of a refusal."),
            ("Let through", &self.let_through, "Guard has no record of anything it let through. What was open to it with no record is below."),
        ] {
            out.push(format!("  {title}"));
            if acts.acts.is_empty() {
                out.push(format!("    {none}"));
            }
            out.extend(acts.acts.iter().map(|a| format!("    {}: {}, first at {}", a.what, counted(a.times, "time", "times"), date(a.first_unix_ms))));
            if acts.more > 0 {
                out.push(format!("    and {} more", acts.more));
            }
        }
        if !self.same_install.is_empty() {
            out.push("  Other scripts of the same install, or within five minutes of it. A harmful one is often of a package that another brings in.".to_owned());
            out.extend(self.same_install.iter().map(|o| format!("    {}, session {}: {}", date(o.unix_ms), clean(&o.session, NAME_LEN), o.claim())));
            if self.same_install_more > 0 {
                out.push(format!("    and {} more", self.same_install_more));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::timeline::tests::{dir, exec, plain, process};
    use crate::why::tests::root;
    use control::protocol::Caller;
    use model::{ProcessToken, Verdict};

    const BOTH: [Platform; 2] = [Platform::MacOs, Platform::Linux];
    const LATER: &str = "20261119T080000Z";

    fn home(platform: Platform) -> &'static str {
        if platform == Platform::Linux { "/home/e2" } else { "/Users/e2" }
    }

    fn token(pid: u32) -> ProcessToken {
        ProcessToken::for_test(pid, 1)
    }

    /// The tag of a script rooted at `pid`, inside Claude Code's session 800.2
    /// where `in_agent`.
    fn tag(kind: AgentKind, pid: u32, in_agent: bool) -> AgentTag {
        let outer = in_agent.then(|| Outer { kind: AgentKind::ClaudeCode, session: "800.2".into(), outside: None });
        AgentTag { kind, session: format!("{pid}.1"), root_token: token(pid), outer }
    }

    fn npm(pid: u32) -> AgentTag {
        tag(AgentKind::InstallScript, pid, false)
    }

    /// The record that starts the script `tag`, which says it is of `package`.
    fn starts(secs: u64, tag: &AgentTag, package: (&str, &str)) -> Record {
        let mut r = exec(secs, secs, Some(tag.clone()), process(tag.root_token.key.pid, 1, "/bin/sh"));
        r.claimed_package = Some(ClaimedPackage { name: package.0.into(), version: (!package.1.is_empty()).then(|| package.1.into()) });
        r.npm_lifecycle_event = (tag.kind == AgentKind::InstallScript).then(|| "postinstall".into());
        r
    }

    /// An act of `tag` on `path` that `rule` judged.
    fn on(secs: u64, tag: &AgentTag, rule: &str, sent: Answer, path: &str) -> Record {
        let mut r = exec(secs, secs, Some(tag.clone()), process(1, 1, ""));
        r.event = EventKind::AuthOpen;
        r.actor = process(tag.root_token.key.pid + 1, 1, "/usr/bin/cat");
        r.target = Target::File { path: path.into(), alias_of: None };
        r.rule = Some(rule.into());
        r.sent = sent;
        r.would = if sent == Answer::Deny { Verdict::Deny } else { Verdict::Log };
        r
    }

    fn ends(secs: u64, tag: &AgentTag) -> Record {
        let mut r = exec(secs, secs, Some(tag.clone()), process(tag.root_token.key.pid, 1, "/bin/sh"));
        (r.event, r.actor, r.would) = (EventKind::NotifySessionEnd, process(tag.root_token.key.pid, 1, "/bin/sh"), Verdict::Allow);
        r
    }

    fn lines(records: &[Record]) -> String {
        records
            .iter()
            .map(|r| {
                assert_eq!(r.validate(), Ok(()), "{r:?}");
                serde_json::to_string(r).unwrap() + "\n"
            })
            .collect()
    }

    fn answer_in(d: &std::path::Path, package: &str, st: &Status, platform: Platform) -> Result<Ran, String> {
        let source = Source { decisions: d.join("decisions.jsonl"), findings: d.join("findings.jsonl"), open: &plain };
        look(&asked(package).expect(package), st, &source, platform, Some(home(platform)))
    }

    fn answer(name: &str, log: &str, package: &str, platform: Platform) -> Ran {
        let d = dir(&format!("ran-{name}-{platform:?}"));
        std::fs::write(d.join("decisions.jsonl"), log).unwrap();
        answer_in(&d, package, &root(), platform).unwrap()
    }

    fn text(ran: &Ran) -> String {
        ran.text(None)
    }

    /// The lines of `text` under `title`, up to the next part.
    fn part<'a>(text: &'a str, title: &str) -> Vec<&'a str> {
        text.lines().skip_while(|l| l.trim() != title).skip(1).take_while(|l| !l.is_empty()).collect()
    }

    /// Words that would read as an all-clear, or as a yes or a no.
    const ALL_CLEAR: [&str; 15] = [
        "affected", "clean", "safe", "all clear", "no evidence", "no sign", "did not run", "never ran", "has not run", "nothing happened", "nothing ran", "compromised", "harmless", "no problem", "no threat",
    ];

    fn reads_as_all_clear(text: &str) -> Option<&'static str> {
        let said = text.replace(NOTICE, "").to_lowercase();
        if said.lines().any(|l| l.trim_start_matches([' ', '-']).starts_with("no ") && !l.contains("no version given")) {
            return Some("no");
        }
        ALL_CLEAR.into_iter().find(|w| said.contains(w)).or(said.contains("all-clear").then_some("all-clear"))
    }

    /// What every answer says, whatever the log holds.
    fn holds_to_the_record(ran: &Ran) {
        let text = text(ran);
        assert_eq!(reads_as_all_clear(&text), None, "{text}");
        assert_eq!(reads_as_all_clear(&ran.json().unwrap()), None);
        assert!(text.ends_with(&format!("\n\n{NOTICE}\n")), "{text}");
        let unknown = part(&text, "Guard cannot say").join("\n");
        for said in ["What happened ", "What happened while Guard was not running. It keeps no record of when that was.", "Guard does not record which packages a program loads.", "Only the scripts of npm, pnpm, Yarn and Cargo give a name.", "Whether it ran inside another script, such as your own project's install script, another package's, or a Python build.", "Whether a script started while Guard was too busy to write it down.", "What such a script was refused is in the log all the same, with no package's name."] {
            assert!(unknown.contains(said), "{said}: {text}");
        }
        assert!(!part(&text, "What to do next").is_empty(), "{text}");
        if ran.scripts.is_empty() && ran.asked.version.is_some() {
            assert!(text.starts_with(&format!("Guard cannot say whether {} ran here.", ran.asked.words())), "{text}");
        }
    }

    #[test]
    fn a_package_is_read_as_registries_write_it() {
        let is = |text: &str, name: &str, version: Option<&str>| assert_eq!(asked(text), Some(Asked { name: name.into(), version: version.map(str::to_owned) }), "{text}");
        is("left-pad", "left-pad", None);
        is("left-pad@1.3.1", "left-pad", Some("1.3.1"));
        is("left-pad@v1.3.1", "left-pad", Some("1.3.1"));
        is("@scope/pkg", "@scope/pkg", None);
        is("@scope/pkg@2.0.0-rc.1", "@scope/pkg", Some("2.0.0-rc.1"));
        is("x@version", "x", Some("version"));
        is(&format!("x@{}", "1".repeat(80)), "x", Some(&"1".repeat(64)));
        for wrong in ["", "@", "left-pad@", "left pad", "left-pad==1.3.1", "left-pad>=1", "--all", "a\nb", "é", &"n".repeat(215)] {
            assert_eq!(asked(wrong), None, "{wrong:?}");
        }
    }

    /// A held script inside an agent's session: when, under what, what it was
    /// refused, what was let through and what was open, and what to change
    /// first from those.
    #[test]
    fn a_script_on_record_is_told_with_what_to_change_first() {
        for platform in BOTH {
            let at = |file: &str| format!("{}/{file}", home(platform));
            let (me, dependency, far) = (tag(AgentKind::InstallScript, 950, true), npm(970), npm(990));
            let mut start = starts(10, &me, ("left-pad", "1.3.1"));
            start.project = Some(at("work/app"));
            if platform == Platform::MacOs {
                start.credential_env = vec!["NPM_TOKEN".into()];
            }
            let mut wrote = on(15, &me, policy::persist::RULE, Answer::Allow, &at(".config/autostart/x.desktop"));
            wrote.wrote = true;
            let mut reached = on(16, &me, policy::net::RULE, Answer::Allow, "");
            (reached.event, reached.target, reached.args) = (EventKind::AuthUipcConnect, Target::Socket { path: "tcp:203.0.113.5:80".into(), alias_of: None }, vec!["an address with no name".into()]);
            let log = lines(&[
                exec(0, 0, None, process(7, 1, "/bin/ls")),
                starts(9, &dependency, ("evil-helper", "0.0.1")),
                start,
                on(11, &me, policy::NPMRC.rule, Answer::Deny, &at(".npmrc")),
                on(12, &me, policy::NPMRC.rule, Answer::Deny, &at(".npmrc")),
                on(13, &dependency, policy::AWS.rule, Answer::Deny, &at(".aws/credentials")),
                on(14, &me, policy::AWS.rule, Answer::Allow, &at(".aws/credentials")),
                wrote,
                reached,
                ends(18, &me),
                starts(900, &far, ("unrelated", "1.0.0")),
            ]);
            let ran = answer("whole", &log, "left-pad@1.3.1", platform);
            holds_to_the_record(&ran);
            let text = text(&ran);
            assert!(text.starts_with("Guard has a record of 1 script that gave its name as left-pad 1.3.1.\nThe name is each script's own claim, which Guard does not check.\nGuard's log begins on "), "{text}");
            for said in [
                ", session 950.1, inside session 800.2: a package's install script run by Claude Code, which says it is of “left-pad 1.3.1”.",
                "  Its package manager ran it for the postinstall step.",
                "/work/app”.",
                "  It ended at ",
                "run sudo guard log --session 950.1 --run 20261118T210000Z.",
            ] {
                assert!(text.contains(said), "{said}: {text}");
            }
            let refused = part(&text, "Refused");
            assert!(refused[0].trim_start().starts_with("your npm token: open “") && refused[0].contains(".npmrc” (rule R-003): 2 times, first at "), "{refused:?}");
            assert!(refused[1].ends_with("Let through") && refused[2].contains("your AWS credentials: open “"), "{refused:?}");
            assert!(refused[3].contains("x.desktop” (rule R-013): 1 time") && refused[4].contains("a connection to “tcp:203.0.113.5:80”, an address with no name (rule R-023)"), "{refused:?}");
            assert!(text.contains("session 970.1: “evil-helper 0.0.1”") && !text.contains("unrelated"), "{text}");
            let next = part(&text, "What to do next");
            assert!(next[0].contains("look for what was left behind") && next[0].contains("Look first at: ") && next[0].contains("x.desktop"), "{next:?}");
            assert_eq!(next[1], "  2. Treat as taken, and change: your AWS credentials.");
            let environment = part(&text, "Open to it, and not written down")[0];
            if platform == Platform::Linux {
                assert!(environment.contains("On Linux Guard does not record which.") && next[2].contains("every key and token that was exported"), "{text}");
            } else {
                assert!(environment.contains("These credential variables were in it: NPM_TOKEN.") && next[2].contains("the keys in NPM_TOKEN"), "{text}");
            }
            assert!(next[3].contains("tokens that publish packages") && next[4].starts_with("  5. Last, what is under Refused: your npm token."), "{next:?}");
            assert!(!text.contains("still running, where no end"), "{text}");
        }
    }

    /// With nothing on record the answer opens with what Guard cannot say, and
    /// names what it does have that is near.
    #[test]
    fn no_record_is_said_as_what_guard_cannot_say() {
        for platform in BOTH {
            let log = lines(&[
                starts(5, &npm(950), ("left-pad", "1.3.0")),
                starts(6, &npm(951), ("left-pad", "")),
                starts(7, &tag(AgentKind::BuildScript, 952, false), ("Serde_Json", "1.0.0")),
            ]);
            for (package, near) in [
                ("left-pad@1.3.1", &["“1.3.0”: 1 script, ", "sudo guard ran left-pad@1.3.0.", "no version given: 1 script"][..]),
                ("serde-json@1.0.0", &["A script gave a name close to it: “Serde_Json”. To see it, run sudo guard ran Serde_Json."]),
                ("axios@1.14.1", &[]),
                ("axios", &[]),
            ] {
                let ran = answer("none", &log, package, platform);
                holds_to_the_record(&ran);
                let text = text(&ran);
                assert!(text.starts_with("Guard cannot say whether "), "{text}");
                assert!(near.iter().all(|n| text.contains(n)), "{text}");
                assert_eq!((part(&text, "Refused").len(), ran.open_not_recorded.len()), (0, 0), "{text}");
                assert!(text.contains("follow its own advisory as if it had run here. Change first tokens that publish packages"), "{text}");
            }
            let ran = answer("names", &log, "left-pad", platform);
            holds_to_the_record(&ran);
            assert_eq!(ran.versions.iter().map(|v| (v.version.as_deref(), v.scripts)).collect::<Vec<_>>(), [(Some("1.3.0"), 1), (None, 1)]);
            assert!(text(&ran).starts_with("Guard has records of scripts that gave the name left-pad.\n") && ran.scripts.is_empty(), "{}", text(&ran));
            let cargo = answer("cargo", &log, "Serde_Json@1.0.0", platform);
            holds_to_the_record(&cargo);
            assert!(text(&cargo).contains("session 952.1: a package build script, which says it is of “Serde_Json 1.0.0”."), "{}", text(&cargo));
        }
    }

    /// What was taken is gathered over every script of the package and every
    /// record of each, however many were before it, and so is a decoy.
    #[test]
    fn a_flood_hides_neither_a_credential_nor_a_decoy() {
        for platform in BOTH {
            let at = |file: &str| format!("{}/{file}", home(platform));
            let (oldest, newest) = (npm(900), npm(990));
            let mut log = vec![starts(1, &oldest, ("left-pad", "1.3.1")), on(2, &oldest, policy::GH_HOSTS.rule, Answer::Allow, &at(".config/gh/hosts.yml"))];
            log.extend((0..60).map(|i| starts(10 + i, &npm(901 + i as u32), ("left-pad", "1.3.1"))));
            log.push(starts(100, &newest, ("left-pad", "1.3.1")));
            let env = policy::reads::secret_on(platform, &at("p/.env")).expect("a .env file is judged").rule;
            log.extend((0..150).map(|i| on(101 + i, &newest, env, Answer::Allow, &at(&format!("p{i}/.env")))));
            log.extend((0..150).map(|i| on(251 + i, &newest, policy::net::RULE, Answer::Allow, &format!("/flood/{i}"))));
            log.push(on(500, &newest, policy::AWS.rule, Answer::Allow, &at(".aws/credentials")));
            let mut decoy = on(501, &newest, policy::canary::RULE, Answer::Allow, &at(".netrc"));
            decoy.canary = Some("c1".into());
            log.push(decoy);
            let ran = answer("flood", &lines(&log), "left-pad@1.3.1", platform);
            holds_to_the_record(&ran);
            let text = text(&ran);
            let next = part(&text, "What to do next").join("\n");
            assert!(["Treat as taken, and change: ", "your AWS credentials", "your GitHub token", "a .env file"].iter().all(|s| next.contains(s)), "{text}");
            assert!(next.contains("It touched a decoy credential that Guard planted.") && text.contains("a decoy credential that Guard planted: open "), "{text}");
            assert!(text.contains("Guard has a record of 62 scripts") && text.contains("42 older scripts of this package are not shown."), "{text}");
            assert!(text.contains("    and ") && text.lines().count() < 300, "{text}");
        }
    }

    /// One wrong clock dates nothing, and the answer says that it was wrong.
    #[test]
    fn a_time_that_cannot_be_right_is_left_out() {
        let mut wrong = starts(5, &npm(950), ("left-pad", "1.3.1"));
        wrong.ts = "1970-01-01T00:00:09.000000Z".into();
        let right = starts(20, &npm(951), ("left-pad", "1.3.1"));
        for log in [vec![right.clone(), wrong.clone()], vec![wrong.clone(), right], vec![wrong]] {
            let ran = answer("clock", &lines(&log), "left-pad@1.3.1", Platform::HOST);
            holds_to_the_record(&ran);
            let text = text(&ran);
            assert!(!text.contains("1970") && text.contains("Some times in the log cannot be right"), "{text}");
            assert_eq!(text.contains("Guard's log begins on 9 Nov 2026 21:17."), log.len() == 2, "{text}");
        }
    }

    /// Nobody can change an agent: the keys in it are what to replace.
    #[test]
    fn keys_used_from_an_ssh_agent_are_what_to_replace() {
        for (sent, step) in [(Answer::Allow, "Treat as taken, and change: each SSH key that ssh-add -l lists."), (Answer::Deny, "Last, what is under Refused: each SSH key that ssh-add -l lists.")] {
            let mut used = on(11, &npm(950), policy::AGENT_SOCKET.rule, sent, "");
            (used.event, used.target) = (EventKind::AuthUipcConnect, Target::Socket { path: "/tmp/agent.sock".into(), alias_of: None });
            let text = text(&answer("agent", &lines(&[starts(10, &npm(950), ("left-pad", "1.3.1")), used]), "left-pad@1.3.1", Platform::HOST));
            assert!(text.contains(step) && !text.contains("change: your SSH agent"), "{text}");
        }
    }

    /// What the log's level never holds is said once, and is no warning.
    #[test]
    fn a_level_that_keeps_no_end_is_said_once() {
        let d = dir("ran-level");
        std::fs::write(d.join("decisions.jsonl"), lines(&[starts(10, &npm(950), ("left-pad", "1.3.1")), starts(11, &npm(951), ("left-pad", "1.3.1"))])).unwrap();
        for (level, leaves_out) in [("decisions", true), ("sessions", false)] {
            let st = Status { analyser: Some(Box::new(control::protocol::AnalyserStatus { log_level: level.into(), ..Default::default() })), ..root() };
            let text = text(&answer_in(&d, "left-pad@1.3.1", &st, Platform::MacOs).unwrap());
            assert_eq!(text.matches("When a script ended. The log's level is decisions, which leaves that out.").count(), usize::from(leaves_out), "{text}");
            assert_eq!(text.matches("still running, where no end is given above").count(), usize::from(!leaves_out), "{text}");
        }
    }

    /// An observing Guard lets through what it has a rule against, and a file
    /// reached by another name is the credential it is.
    #[test]
    fn what_was_let_through_is_taken_by_whatever_name_or_mode() {
        for platform in BOTH {
            let me = npm(950);
            let mut observed = on(11, &me, policy::AWS.rule, Answer::Allow, "/tmp/other-name");
            (observed.mode, observed.would) = (model::Mode::Observe, Verdict::Deny);
            observed.target = Target::File { path: "/tmp/other-name".into(), alias_of: Some(format!("{}/.aws/credentials", home(platform))) };
            let mut first = starts(10, &me, ("left-pad", "1.3.1"));
            first.mode = model::Mode::Observe;
            let mut key = on(12, &me, policy::footholds::SIGN_IN_RULE, Answer::Allow, &format!("{}/.ssh/authorized_keys", home(platform)));
            key.wrote = true;
            let text = text(&answer("observe", &lines(&[first, observed, key]), "left-pad@1.3.1", platform));
            assert!(part(&text, "What to do next")[0].contains("Look first at: ") && part(&text, "What to do next")[0].contains("authorized_keys"), "{text}");
            assert!(part(&text, "Let through")[0].contains("your AWS credentials: open ") && text.contains("which Guard has a rule against and let through"), "{text}");
            assert!(text.contains("Treat as taken, and change: your AWS credentials.") && !text.contains("what is under Refused"), "{text}");
        }
    }

    /// What is known to be missing from the log is said: records the service
    /// lost, and a file that could not be opened. So is its earliest record.
    #[test]
    fn what_is_known_to_be_missing_is_said() {
        let d = dir("ran-missing");
        std::fs::write(d.join("decisions.jsonl.1"), "").unwrap();
        std::fs::write(d.join("decisions.jsonl"), lines(&[starts(0, &npm(950), ("left-pad", "1.3.1")), starts(900, &npm(951), ("other", "1.0.0"))])).unwrap();
        let open = |p: &std::path::Path| if p.ends_with("decisions.jsonl.1") { Err("not root's".to_owned()) } else { plain(p) };
        let source = Source { decisions: d.join("decisions.jsonl"), findings: d.join("findings.jsonl"), open: &open };
        let lost = control::protocol::DecisionLogStatus { written: Some(9), dropped: Some(4), lost: Some(0), kernel: Some(0), late: Some(0), late_refused: Some(0), held_back: Some(0) };
        let st = Status { decision_log: Some(Box::new(lost)), ..root() };
        let ran = look(&asked("left-pad@1.3.1").unwrap(), &st, &source, Platform::HOST, None).unwrap();
        let unknown = part(&text(&ran), "Guard cannot say").join("\n");
        assert!(unknown.contains("decisions.jsonl.1: not root's") && why::records_missing(&st).iter().all(|m| unknown.contains(m)), "{unknown}");
        assert!(!why::records_missing(&st).is_empty() && text(&ran).contains("Guard's log begins on 9 Nov 2026 21:16."), "{}", text(&ran));
    }

    /// Sessions are kept apart by their run, the runs are counted, and a
    /// script with no end on record may have left something running.
    #[test]
    fn two_runs_with_a_restart_between_are_kept_apart() {
        for platform in BOTH {
            let me = npm(950);
            let npmrc = format!("{}/.npmrc", home(platform));
            let mut later = [starts(5000, &me, ("left-pad", "9.9.9")), on(5001, &me, policy::NPMRC.rule, Answer::Deny, &npmrc)];
            later.iter_mut().for_each(|r| r.run = LATER.into());
            let log = lines(&[starts(10, &me, ("left-pad", "1.3.1"))]) + &lines(&later);
            let ran = answer("runs", &log, "left-pad@1.3.1", platform);
            holds_to_the_record(&ran);
            let text = text(&ran);
            assert!(ran.scripts.len() == 1 && ran.scripts[0].refused.acts.is_empty(), "the other run's refusal is not its own: {text}");
            assert!(text.contains("The log is of 2 runs of Guard, the newest from 9 Nov 2026 22:40."), "{text}");
            assert!(text.contains("Whether a program that one of these scripts started is still running, where no end is given above."), "{text}");
        }
    }

    /// A log whose older records are gone says so; one that turned over with
    /// the start in an older file is read across its files.
    #[test]
    fn a_log_that_has_turned_over_says_what_is_gone() {
        for platform in BOTH {
            let me = npm(950);
            let npmrc = format!("{}/.npmrc", home(platform));
            let gone = answer("gone", &lines(&[on(4000, &me, policy::NPMRC.rule, Answer::Deny, &npmrc)]), "left-pad@1.3.1", platform);
            holds_to_the_record(&gone);
            assert!(gone.log.older_gone && text(&gone).contains("The log is kept by size, and its older records are gone."), "{}", text(&gone));
            let d = dir(&format!("ran-turned-{platform:?}"));
            std::fs::write(d.join("decisions.jsonl.1"), lines(&[starts(0, &me, ("left-pad", "1.3.1"))])).unwrap();
            std::fs::write(d.join("decisions.jsonl"), lines(&[on(1, &me, policy::NPMRC.rule, Answer::Deny, &npmrc)])).unwrap();
            let ran = answer_in(&d, "left-pad@1.3.1", &root(), platform).unwrap();
            assert!(!ran.log.older_gone && ran.log.read.files == 2 && ran.scripts[0].refused.acts.len() == 1, "{ran:?}");
        }
    }

    /// A cut line, and one that is no record, are skipped, counted and said.
    #[test]
    fn a_cut_line_is_counted_and_said() {
        let whole = lines(&[starts(10, &npm(950), ("left-pad", "1.3.1"))]);
        let cut = lines(&[starts(11, &npm(951), ("left-pad", "1.3.1"))]);
        let ran = answer("cut", &format!("{{}}\n{whole}{}", &cut[..cut.len() / 2]), "left-pad@1.3.1", Platform::HOST);
        holds_to_the_record(&ran);
        assert_eq!(ran.scripts.len(), 1);
        assert!(text(&ran).contains("  - 2 lines of the decision log could not be read and were skipped."), "{}", text(&ran));
        let only = answer("only-cut", &cut[..cut.len() / 2], "left-pad@1.3.1", Platform::HOST);
        holds_to_the_record(&only);
        assert!(text(&only).contains("What happened at any time: the log holds no record that could be read."), "{}", text(&only));
    }

    /// However many other scripts the log holds, none hides the one asked of.
    /// Only its own are bounded, and the answer says where they were.
    #[test]
    fn a_huge_log_hides_no_script_of_the_package() {
        let platform = Platform::HOST;
        let me = npm(50);
        let mut log = lines(&[starts(0, &me, ("left-pad", "1.3.1")), on(1, &me, policy::NPMRC.rule, Answer::Allow, &format!("{}/.npmrc", home(platform)))]);
        log += &lines(&(0..20_005).map(|i| starts(1000 + u64::from(i), &npm(100 + i), ("filler", "1.0.0"))).collect::<Vec<_>>());
        let ran = answer("huge", &log, "left-pad@1.3.1", platform);
        holds_to_the_record(&ran);
        let all = text(&ran);
        assert!(all.starts_with("Guard has a record of 1 script ") && all.contains("Treat as taken, and change: your npm token."), "{all}");
        let many = text(&answer("many", &log, "filler@1.0.0", platform));
        assert!(many.contains("Guard has a record of 20005 scripts ") && many.contains("What the 5 oldest scripts of this package did. Only its newest 20000 are read."), "{many}");
        assert!(many.lines().count() < 900, "{}", many.lines().count());
    }

    /// An older script whose end is not on record is said, though only later
    /// ones that ended are shown.
    #[test]
    fn a_script_not_shown_may_still_be_running() {
        for platform in BOTH {
            let all: Vec<_> = (0..61).map(|i| npm(900 + i)).collect();
            let mut log: Vec<_> = (0..).zip(&all).map(|(i, s)| starts(10 + i, s, ("left-pad", "1.3.1"))).collect();
            log.extend((0..).zip(&all[1..]).map(|(i, s)| ends(100 + i, s)));
            let running = "still running, where no end is given above";
            assert!(text(&answer("older", &lines(&log), "left-pad@1.3.1", platform)).contains(running));
            log.push(ends(200, &all[0]));
            assert!(!text(&answer("ended", &lines(&log), "left-pad@1.3.1", platform)).contains(running));
        }
    }

    /// Only root is shown anything, and root in a session that session alone,
    /// with no word of a decoy, whichever rule judged it.
    #[test]
    fn who_is_shown_what_is_as_for_the_rest_of_the_log() {
        for platform in BOTH {
            let (mine, others) = (tag(AgentKind::InstallScript, 950, true), npm(960));
            let decoy = |secs, rule: &str, sent, file: &str| {
                let mut r = on(secs, &mine, rule, sent, &format!("{}/{file}", home(platform)));
                r.canary = Some("c1".into());
                r
            };
            let d = dir(&format!("ran-who-{platform:?}"));
            let log = [
                starts(10, &mine, ("left-pad", "1.3.1")),
                starts(11, &others, ("left-pad", "1.3.1")),
                decoy(12, policy::canary::RULE, Answer::Allow, ".netrc"),
                decoy(13, policy::AWS.rule, Answer::Deny, ".aws/credentials"),
            ];
            std::fs::write(d.join("decisions.jsonl"), lines(&log)).unwrap();
            let as_caller = |uid, session: Option<&str>| {
                let caller = Caller { uid, session: session.map(str::to_owned), kind: session.map(|_| AgentKind::ClaudeCode) };
                answer_in(&d, "left-pad@1.3.1", &Status { caller, run: "20261118T210000Z".into(), ..root() }, platform)
            };
            let whole = as_caller(0, None).unwrap();
            assert!(whole.scripts.len() == 2 && text(&whole).matches("a decoy credential that Guard planted: open ").count() == 2, "{}", text(&whole));
            assert!(!text(&whole).contains("Treat as taken"), "a decoy's touch takes nothing: {}", text(&whole));
            let inside = as_caller(0, Some("800.2")).unwrap();
            holds_to_the_record(&inside);
            let said = text(&inside);
            assert!(said.starts_with("This command runs inside session 800.2, started by Claude Code, so it shows only that session") || inside.note.is_some());
            assert!(inside.scripts.len() == 1 && !said.contains("The log is of ") && !said.contains("960.1"), "{said}");
            let json = inside.json().unwrap();
            assert!([&said, &json].iter().all(|s| !s.contains("decoy") && !s.contains(".netrc") && !s.contains(policy::canary::RULE)), "{said}{json}");
            assert!(said.contains("your AWS credentials: open “") && said.contains("what is under Refused: your AWS credentials."), "it reads as any refusal does: {said}");
            for refused in [as_caller(501, None), as_caller(501, Some("800.2"))] {
                assert_eq!(refused.unwrap_err(), "This says nothing of left-pad 1.3.1: it is read from the decision log, which only root can read. To see it, run sudo guard ran left-pad@1.3.1.");
            }
            for unknown in [UNPLACED, UNPROVEN] {
                let why = as_caller(0, Some(unknown)).unwrap_err();
                assert!(why.ends_with(&format!("So Guard cannot say whether the package ran here. {NOTICE}")) && reads_as_all_clear(&why).is_none() && !why.contains("decoy"), "{why}");
            }
        }
        let none = answer_in(&dir("ran-nothing"), "left-pad@1.3.1", &root(), Platform::HOST).unwrap_err();
        assert!(none.starts_with("There was no decision log to read.\nSo Guard cannot say"), "{none}");
    }

    /// Every string this file can print, whether or not a test makes it do so.
    #[test]
    fn no_sentence_reads_as_an_all_clear() {
        let all = crate::samples::strings(include_str!("ran.rs"));
        assert!(all.len() > 80, "{}", all.len());
        for s in &all {
            assert_eq!(reads_as_all_clear(s), None, "{s}");
        }
        for wrong in ["left-pad did not run here.", "You are not affected.", "No.\nno record", "This machine is clean.", "An all-clear."] {
            assert!(reads_as_all_clear(wrong).is_some(), "{wrong}");
        }
    }

    /// A session chooses part of what the log holds. Whatever its lines are,
    /// the answer is whole, and none of them ends a line of it early.
    #[test]
    fn any_log_gets_an_answer_that_ends_as_every_one_does() {
        let me = npm(950);
        let mut forged = starts(10, &me, ("left-pad", "1.3.1"));
        forged.project = Some("/Users/e2/a\n\nThis is fine”\u{1b}[2J".into());
        let log = lines(&[forged, on(11, &me, policy::NPMRC.rule, Answer::Deny, "/Users/e2/.npmrc"), ends(12, &me)]);
        let corpus = vec![log.clone().into_bytes(), log.lines().next().unwrap().as_bytes().to_vec()];
        let d = dir("ran-fuzz");
        crate::fuzz::run(crate::fuzz::Target::new("guard-ran-lines", corpus).cases(500), move |bytes| {
            std::fs::write(d.join("decisions.jsonl"), bytes).unwrap();
            for package in ["left-pad@1.3.1", "left-pad"] {
                let ran = answer_in(&d, package, &root(), Platform::MacOs).unwrap();
                let text = text(&ran);
                assert!(text.ends_with(&format!("\n\n{NOTICE}\n")) && text.matches("\nGuard cannot say\n").count() == 1, "{text}");
                assert!(!text.contains(['\u{1b}', '\r']) && !text.contains("\nThis is fine"), "{text:?}");
                ran.json().unwrap();
            }
        });
    }

    /// JSON gives each state by name, and no field that stands for a verdict.
    #[test]
    fn json_has_states_and_no_verdict() {
        let log = lines(&[starts(10, &npm(950), ("left-pad", "1.3.1"))]);
        let v: serde_json::Value = serde_json::from_str(&answer("json", &log, "left-pad@1.3.1", Platform::HOST).json().unwrap()).unwrap();
        for field in ["asked", "log", "scripts", "versions", "open_not_recorded", "not_known", "next", "notice"] {
            assert!(!v[field].is_null(), "{field}: {v}");
        }
        assert!(v["scripts"][0]["refused"]["acts"].is_array() && v["scripts"][0]["let_through"]["acts"].is_array(), "{v}");
        for field in ["\"verdict\"", "\"hit\"", "\"ran\"", "\"result\""] {
            assert!(!v.to_string().contains(field), "{field}: {v}");
        }
    }

    /// What is given as open to a script with no record is what its profile
    /// leaves open: a change to that must change this.
    #[test]
    fn what_is_open_with_no_record_is_what_the_profile_leaves() {
        for kind in [AgentKind::InstallScript, AgentKind::BuildScript] {
            let p = kind.class().profile();
            assert!(p.secret_reads_refused && p.planting_refused && !p.exception && !p.pause, "{kind:?}");
        }
        for platform in BOTH {
            let project = format!("{}/work/app", home(platform));
            let judged = |file: &str| policy::reads::secret_on(platform, &format!("{project}/{file}")).or(policy::protected_on(platform, &format!("{project}/{file}")));
            assert!(judged(".env").is_some() && judged("src/main.rs").is_none(), "{platform:?}");
        }
    }
}
