//! `guard why`: what Guard refused in the last ten minutes, for the person
//! whose build or command has just failed.
//!
//! It says that Guard refused nothing only where everything Guard refused in
//! that time is known to have been seen, and then of that time alone.
//! Anything that could have hidden a refusal is a reason not to say it, and
//! is given as one.

use control::guardfile::Grantee;
use control::protocol::{Block, CallError, Caller, DecisionLogStatus, NOT_PLACED, NOT_PROVEN, OUTSIDE_STOPPED_RECORDS, OUTSIDE_STOPPED_TELLING, Outcome, Status, UNPLACED, UNPROVEN};
use model::TripAction;
use policy::Platform;
use serde::Serialize;

use crate::timeline::{Entry, GUARDD_KEEPS, Recorded, Scope, Unmatched};
use crate::{answer, grant, selftest, time, words};

/// How far back it looks.
pub const WINDOW_S: u64 = 10 * 60;
/// The most refusals it shows.
const SHOWN: usize = 3;
/// The most refusals of the decision log's alone it looks through for the
/// newest that differ.
pub const LOOKED_THROUGH: usize = 1000;

/// Said after why there is no answer.
const NOT_SETTLED: &str = "So this does not say whether the failure was Guard's.";

/// What `guard why` was told, and when.
pub struct Seen<'a> {
    pub status: &'a Status,
    /// The newest blocks the caller may see.
    pub blocks: &'a [Block],
    /// Whether older ones were left out of the answer that gave them.
    pub cut: bool,
    /// The latest block's seq, of every account.
    pub total: u64,
    /// For root outside every session, what the decision log adds.
    pub log: Option<&'a Unmatched>,
    pub now_ms: u64,
    pub platform: Platform,
}

/// Whose refusals are shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Whose {
    Session,
    Account,
    EveryAccount,
}

/// One refusal: a block `guardd` gave, or one the decision log alone holds.
#[derive(Clone, Debug, PartialEq)]
pub enum Refusal {
    Block(Box<Block>),
    Recorded(Box<Recorded>),
}

impl Refusal {
    fn unix_ms(&self) -> u64 {
        match self {
            Refusal::Block(b) => b.unix_ms,
            Refusal::Recorded(r) => r.unix_ms,
        }
    }

    /// Whether `other` is the same refusal made again.
    fn again(&self, other: &Refusal) -> bool {
        match (self, other) {
            (Refusal::Block(a), Refusal::Block(b)) => {
                let of = |b: &Block| (b.session.clone(), b.rule.clone(), b.event.clone(), b.file.clone(), b.process.clone(), b.detail.clone(), b.auid);
                a.outcome == b.outcome && a.tripwire == b.tripwire && of(a) == of(b)
            }
            (Refusal::Recorded(a), Refusal::Recorded(b)) => {
                (&a.session, &a.rule, a.event, &a.program, &a.args) == (&b.session, &b.rule, b.event, &b.program, &b.args) && a.target == b.target
            }
            _ => false,
        }
    }

    fn json(&self, times: u64, words: &dyn Fn(&Block) -> serde_json::Value) -> serde_json::Value {
        match self {
            Refusal::Block(b) => serde_json::json!({ "times": times, "block": b, "words": words(b) }),
            Refusal::Recorded(r) => serde_json::json!({ "times": times, "recorded": r }),
        }
    }
}

/// What Guard refused, and what keeps it from being sure that is all.
#[derive(Clone, Debug, PartialEq)]
pub struct Why {
    pub whose: Whose,
    platform: Platform,
    now_ms: u64,
    /// Whether Guard only observed in the time looked at.
    observes: bool,
    /// At most [`SHOWN`], the newest first, each with how many times it came.
    pub refused: Vec<(Refusal, u64)>,
    /// How many more there were.
    pub more: u64,
    /// Where there were none, the newest from before then, if one is held.
    pub before: Option<Refusal>,
    /// Said where Apple's `ssh` was refused a key file again.
    ssh: Option<String>,
    /// Each reason a refusal may not be shown. Empty only where there is
    /// none.
    pub unsure: Vec<String>,
}

/// The start of the time looked at.
pub fn since(now_ms: u64) -> u64 {
    now_ms.saturating_sub(WINDOW_S * 1000)
}

/// What is said where Guard gave no status.
pub fn unanswered(daemon: &str, e: &CallError) -> String {
    not_settled(&answer::status_words(daemon, e))
}

/// `said`, why Guard gave no answer, and what that leaves open.
pub fn not_settled(said: &str) -> String {
    format!("{said}\n{NOT_SETTLED}")
}

/// Whether `guardd` knows where the caller runs, which decides what it is
/// shown, or what is said where it does not.
pub fn placed(caller: &Caller) -> Result<(), String> {
    match caller.session.as_deref() {
        Some(UNPLACED) => Err(not_settled(&format!("{NOT_PLACED}."))),
        Some(UNPROVEN) => Err(not_settled(&format!("{NOT_PROVEN}."))),
        _ => Ok(()),
    }
}

/// Said to a session that is shown nothing, whatever Guard keeps from it.
const IN_SESSION: &str = "run guard why in your own terminal, outside the session, to see more";

/// Whether `b` can be why something failed: a refusal, or a session Guard
/// paused or ended, and not the self-test's.
fn failed(b: &Block) -> bool {
    if selftest::probes_own(b.kind, b.outer.as_ref(), b.root_actor, &b.process) {
        return false;
    }
    b.outcome == Outcome::Denied || b.tripwire.as_ref().is_some_and(|t| t.action != TripAction::Told)
}

/// Why records of a refusal may be missing, by the daemon's own counts. They
/// are since it started, with no time, so any at all may be of now.
///
/// An act a late answer let through is no refusal, and what the log's file
/// did not take is missing only for root, who is shown what is read from it.
pub(crate) fn records_missing(st: &Status) -> Vec<String> {
    let not_said = || "Guard does not say whether any of its records are missing.".to_owned();
    let Some(l) = st.decision_log.as_deref() else { return vec![not_said()] };
    let of_file = |n: Option<u64>| if st.caller.uid == 0 { n } else { Some(0) };
    let l = &DecisionLogStatus { late: l.late_refused, dropped: of_file(l.dropped), lost: of_file(l.lost), ..l.clone() };
    let unknown = [l.dropped, l.lost, l.kernel, l.late, l.held_back].contains(&None);
    let said = [words::log_missing_line(Some(l), &st.mode), words::log_held_back_line(Some(l)), unknown.then(not_said)];
    said.into_iter().flatten().collect()
}

/// Whether the blocks given are all there were in the time looked at:
/// `guardd` keeps only so many, of every account.
fn reach_back(seen: &Seen<'_>, since: u64) -> bool {
    let all = !seen.cut && seen.total <= GUARDD_KEEPS;
    all || seen.blocks.iter().any(|b| b.unix_ms < since)
}

/// Yama's setting, where it keeps every debugger from a program that root
/// did not start it on.
fn debuggers(st: &Status) -> Option<String> {
    let scope = st.linux.as_ref()?.ptrace_scope.as_deref()?.trim();
    let why = match scope {
        "2" => "need sudo on this machine, since Yama's ptrace_scope is 2, which installing Guard with --bind-tools sets",
        "3" => "do not work on this machine, since Yama's ptrace_scope is 3",
        _ => return None,
    };
    Some(format!("Debuggers such as gdb and strace {why}. That is not a refusal of Guard's, and is not listed."))
}

/// Every reason a refusal may not be shown to a caller outside every session.
fn unsure(seen: &Seen<'_>, since: u64) -> Vec<String> {
    let st = seen.status;
    let mut out = Vec::new();
    if st.started_unix.saturating_mul(1000) > since {
        out.push(format!("Guard started at {}, and may not know what was refused before that.", time::clock(st.started_unix)));
    }
    if !reach_back(seen, since) {
        out.push("Guard gives only the newest things it refused or told of, and those do not go back that far.".to_owned());
    }
    let paused = |b: &Block| b.unix_ms < since && b.tripwire.as_ref().is_some_and(|t| t.action == TripAction::Paused);
    if seen.blocks.iter().any(paused) {
        out.push("Guard paused a session earlier, and one it paused stays stopped until you resume it: guard tripwire lists them.".to_owned());
    }
    out.extend(records_missing(st));
    if st.caller.uid == 0 {
        out.extend(seen.log.map(|l| words::read_notes("decision log", &l.read)).unwrap_or_default());
        if seen.log.is_none_or(|l| l.read.files == 0) {
            out.push("There was no decision log to read.".to_owned());
        }
    } else {
        out.push("Some refusals are only in the decision log, which your account cannot read, such as one made in no session, or one like another Guard had told of before.".to_owned());
        out.push("If what failed ran as another account, that account's refusals are not shown here.".to_owned());
    }
    out.extend(debuggers(st));
    // The programs in the kernel refuse all the same.
    if let Some(o) = st.linux.as_ref().and_then(|l| l.outside.as_ref()) {
        let untold = [OUTSIDE_STOPPED_RECORDS, OUTSIDE_STOPPED_TELLING];
        out.extend(o.stopped.iter().filter(|p| untold.contains(&p.as_str())).map(|p| format!("On this machine {}.", crate::linux::stopped_words(p))));
    }
    if st.network.as_ref().is_some_and(|n| n.answered || n.not_recorded > 0) {
        out.push("Guard's network filter is in use, and can refuse a connection with no record of it.".to_owned());
    }
    out
}

/// What was refused in the time looked at, for the caller `seen.status` names.
pub fn why(seen: &Seen<'_>) -> Why {
    let since = since(seen.now_ms);
    let scope = Scope::of(&seen.status.caller, &seen.status.run);
    let whose = match (&scope.session, scope.is_root()) {
        (Some(_), _) => Whose::Session,
        (None, true) => Whose::EveryAccount,
        (None, false) => Whose::Account,
    };
    let in_session = whose == Whose::Session;
    let shown = |b: &&Block| failed(b) && scope.sees_block(b) && !(in_session && b.never_shown_to_a_session());
    let log = seen.log.filter(|_| !in_session);
    let (now, earlier): (Vec<&Block>, Vec<&Block>) = seen.blocks.iter().filter(shown).partition(|b| b.unix_ms >= since);
    let of = |b: &Block| Refusal::Block(Box::new(b.clone()));
    let recorded = |r: &Recorded| Refusal::Recorded(Box::new(r.clone()));
    let count = now.len() as u64 + log.map_or(0, |l| l.refused);
    let mut all: Vec<Refusal> = now.into_iter().map(of).chain(log.iter().flat_map(|l| &l.newest).map(recorded)).collect();
    all.sort_by_key(|r| std::cmp::Reverse(r.unix_ms()));
    let mut refused: Vec<(Refusal, u64)> = Vec::new();
    for r in all {
        if let Some((_, times)) = refused.iter_mut().find(|(shown, _)| shown.again(&r)) {
            *times += 1;
        } else if refused.len() < SHOWN {
            refused.push((r, 1));
        }
    }
    let before = earlier.into_iter().map(of).chain(log.and_then(|l| l.before.as_ref()).map(recorded)).max_by_key(Refusal::unix_ms);
    Why {
        whose,
        platform: seen.platform,
        now_ms: seen.now_ms,
        observes: seen.status.mode == "observe" && seen.status.started_unix.saturating_mul(1000) <= since,
        more: count.saturating_sub(refused.iter().map(|(_, times)| times).sum()),
        before: before.filter(|_| refused.is_empty()),
        refused,
        ssh: log.filter(|l| l.ssh_keys > 0).map(|l| {
            format!("ssh was refused a key file {}, which Guard tells of only the first time. {}, {}.", times(l.ssh_keys), words::SSH_KEYS_KEPT, words::SSH_AGENT_WAY)
        }),
        unsure: if in_session { vec![format!("A session is not told whether that is all: {IN_SESSION}.")] } else { unsure(seen, since) },
    }
}

fn times(n: u64) -> String {
    if n == 1 { "once".to_owned() } else { format!("{n} times") }
}

/// How to go on from `b`, or why no command lets it through. A session paused
/// or ended has it in its own line. `later` holds each command already given,
/// with the session of the refusal it lets through: `guard allow` takes the
/// newest refusal of a file and program.
fn way_on(b: &Block, home: Option<&str>, platform: Platform, later: &mut Vec<(String, String)>) -> String {
    if b.outcome != Outcome::Denied {
        return String::new();
    }
    if let Some(hint) = words::allow_hint_on(b, home, platform) {
        if later.iter().any(|(given, session)| *given == hint && *session != b.session) {
            return "The command above lets through the later refusal in another session, and not this one.".to_owned();
        }
        later.push((hint.clone(), b.session.clone()));
        return words::offered_of(b, "it", &hint, &time::duration_words(grant::MAX_ALLOW));
    }
    if let Some(why) = words::no_command(b, home) {
        return format!("No command is given to let it through: {why}.");
    }
    let refusal = if platform == Platform::MacOs && b.rule == policy::net::RULE { grant::host_refusal(b, false) } else { grant::refusal(b) };
    format!("No exception is offered for this: {}.", refusal.unwrap_or("Guard has none for it"))
}

impl Why {
    /// Whether Guard is known to have refused nothing in the time looked at.
    /// It says nothing of any time before.
    pub fn nothing_refused(&self) -> bool {
        self.refused.is_empty() && self.unsure.is_empty() && self.ssh.is_none()
    }

    pub fn text(&self, home: Option<&str>) -> String {
        let time = format!("the last {}", time::duration_words(WINDOW_S));
        let mut later = Vec::new();
        let mut out = String::new();
        if self.refused.is_empty() {
            out.push_str(&self.nothing(&time));
            if let Some(r) = &self.before {
                let ago = self.now_ms.saturating_sub(r.unix_ms()) / 60_000 * 60;
                let ago = if ago < 24 * 3600 { format!("{} ago", time::duration_words(ago)) } else { "more than a day ago".to_owned() };
                out.push_str(&format!("\nThe last refusal it can show you was {ago}:\n{}", self.entry(r, 1, home, &mut later)));
                if let Refusal::Block(b) = r
                    && self.whose != Whose::Session
                    && !later.is_empty()
                    && (b.rule == policy::net::RULE || matches!(grant::grantee_for(b), Grantee::Session(_)))
                {
                    out.push_str(&format!(
                        "That works only while session {} is still running. If it has ended, run the step again first.\n",
                        words::clean(&b.session, words::NAME_LEN)
                    ));
                }
            }
        } else {
            let to = match self.whose {
                Whose::Session => "to this session",
                Whose::Account => "to any session of your account",
                Whose::EveryAccount => "on this machine",
            };
            out.push_str(&format!("What Guard refused in {time} {to}, newest first."));
            if self.whose != Whose::Session {
                out.push_str(" It does not show which terminal or folder a session began in.");
            }
            out.push('\n');
            for (r, times) in &self.refused {
                out.push_str(&format!("\n{}", self.entry(r, *times, home, &mut later)));
            }
        }
        // A session is given what its agent is told instead, once.
        if self.whose == Whose::Session {
            let shown = self.refused.iter().map(|(r, _)| r).chain(&self.before);
            let stop = words::stop_words(shown.filter_map(|r| if let Refusal::Block(b) = r { Some(&**b) } else { None }));
            if !stop.is_empty() {
                out.push_str(&format!("\n{stop}\n"));
            }
        }
        if self.more > 0 {
            let shows = if self.whose == Whose::EveryAccount { "sudo guard log --sessions lists the sessions they are in" } else { "guard log shows them" };
            out.push_str(&format!("\n{} more in that time: {shows}.\n", self.more));
        }
        if let Some(ssh) = &self.ssh {
            out.push_str(&format!("\n{ssh}\n"));
        }
        out
    }

    /// What is said where there is no refusal to show from `time`.
    fn nothing(&self, time: &str) -> String {
        if self.whose == Whose::Session {
            return format!("Guard shows this session no refusal in {time}, which does not say whether the failure was Guard's: {IN_SESSION}.\n");
        }
        if self.observes {
            return "Guard is in observe mode and refuses nothing, apart from what its own credential broker refuses.\n".to_owned();
        }
        if self.nothing_refused() {
            return format!("Guard refused nothing in {time}. If what you ran failed in that time, no refusal of Guard's caused it.\n");
        }
        let mut out = format!("Guard has no refusal to show you from {time}. That does not rule Guard out.\n");
        if self.whose == Whose::Account {
            out.push_str("To check everything: sudo guard why\n");
        }
        if !self.unsure.is_empty() {
            let reasons: Vec<String> = self.unsure.iter().map(|r| format!("  - {r}\n")).collect();
            out.push_str(&format!("What it may have missed:\n{}", reasons.concat()));
        }
        if self.whose == Whose::EveryAccount {
            out.push_str("sudo guard log --sessions lists what Guard has recorded.\n");
        }
        out
    }

    /// One refusal, and how to go on from it.
    fn entry(&self, r: &Refusal, n: u64, home: Option<&str>, later: &mut Vec<(String, String)>) -> String {
        let in_session = self.whose == Whose::Session;
        let (line, way) = match r {
            Refusal::Block(b) if in_session => (words::log_entry(b, home, self.platform, true), String::new()),
            Refusal::Block(b) => (words::log_entry(b, home, self.platform, false), way_on(b, home, self.platform, later)),
            Refusal::Recorded(r) => (
                words::entry_line(&Entry::Recorded(r.clone()), &r.session, home, false),
                match r.session.as_str() {
                    "" => "It was made in no session, and no command lets it through.".to_owned(),
                    s => format!("For the rest of that session: sudo guard log --session {}", words::clean(s, words::NAME_LEN)),
                },
            ),
        };
        let again = if n > 1 { format!(" ({})", times(n)) } else { String::new() };
        let way = if way.is_empty() { way } else { format!("{way}\n") };
        format!("{line}{again}\n{way}")
    }

    /// As `guard why --json` gives it, with `words` for each block as `guard
    /// log --json --words` has them. `nothing_refused` is of the window alone,
    /// and true or not known.
    pub fn json(&self, words: &dyn Fn(&Block) -> serde_json::Value) -> serde_json::Value {
        let refused: Vec<serde_json::Value> = self.refused.iter().map(|(r, times)| r.json(*times, words)).collect();
        serde_json::json!({
            "window_s": WINDOW_S,
            "whose": self.whose,
            "nothing_refused": self.nothing_refused().then_some(true),
            "refused": refused,
            "more": self.more,
            "before": self.before.as_ref().map(|r| r.json(1, words)),
            "unsure": self.unsure.iter().chain(&self.ssh).collect::<Vec<_>>(),
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::answer::tests::{asked, missing, refusal};
    use crate::words::tests::block;
    use control::protocol::{DecisionLogStatus, GuardsSource, GuardsView, NetworkStatus, Op, Request};
    use model::{AgentKind, EventKind, Target};

    const NOW: u64 = 1_794_260_000_000;
    const MINUTE: u64 = 60_000;
    const HOME: Option<&str> = Some("/Users/e2");

    fn whole_log() -> DecisionLogStatus {
        DecisionLogStatus { written: Some(9), dropped: Some(0), lost: Some(0), kernel: Some(0), late: Some(0), late_refused: Some(0), held_back: Some(0) }
    }

    /// Guard up for an hour, with nothing missing, asked by account 501
    /// outside every session.
    fn status() -> Status {
        Status {
            canaries: None,
            pid: 90,
            version: "0.0.1".into(),
            started_unix: (NOW - 60 * MINUTE) / 1000,
            run: "r".into(),
            mode: "enforce".into(),
            roots: vec![],
            consumers: vec![],
            protected_known: Some(3),
            guards: GuardsView { file: None, source: GuardsSource::Loaded, note: String::new(), pause_until_unix: None, exceptions: vec![], unattributed: None, hosts: Vec::new() },
            blocks_seen: 0,
            blocks_since_start: 0,
            caller: Caller { uid: 501, session: None, kind: None },
            self_protection: true,
            self_protection_note: String::new(),
            listing: None,
            linux: None,
            network: None,
            identity_keys: None,
            other_process: None,
            session_root: None,
            path_lookalike: None,
            session_tools: None,
            disguise: None,
            records: None,
            analyser: None,
            handover: None,
            decision_log: Some(Box::new(whole_log())),
            hooks: None,
        }
    }

    fn inside(session: &str, kind: Option<AgentKind>) -> Status {
        Status { caller: Caller { uid: 501, session: Some(session.into()), kind }, decision_log: None, protected_known: None, ..status() }
    }

    pub(crate) fn root() -> Status {
        Status { caller: Caller { uid: 0, session: None, kind: None }, ..status() }
    }

    fn at(minutes_ago: u64) -> Block {
        Block { unix_ms: NOW - minutes_ago * MINUTE, seq: 10_000 - minutes_ago, auid: 501, ..block() }
    }

    fn seen<'a>(status: &'a Status, blocks: &'a [Block]) -> Seen<'a> {
        Seen { status, blocks, cut: false, total: blocks.len() as u64, log: None, now_ms: NOW, platform: Platform::MacOs }
    }

    fn recorded(minutes_ago: u64) -> Recorded {
        Recorded {
            ts: String::new(),
            unix_ms: NOW - minutes_ago * MINUTE,
            session: "800.2".into(),
            kind: Some(AgentKind::ClaudeCode),
            outcome: Outcome::Denied,
            rule: "R-022".into(),
            event: EventKind::AuthRename,
            program: "/usr/bin/mv".into(),
            pid: 77,
            target: Target::File { path: "/home/e2/p/AGENTS.md".into(), alias_of: None },
            args: vec![],
        }
    }

    fn log_read(newest: Vec<Recorded>) -> Unmatched {
        Unmatched { refused: newest.len() as u64, newest, ssh_keys: 0, before: None, read: crate::timeline::LogRead { files: 1, records: 9, ..Default::default() } }
    }

    const CLEARED: &str = "Guard refused nothing in the last 10 minutes. If what you ran failed in that time, no refusal of Guard's caused it.\n";
    const NOT_RULED_OUT: &str = "Guard has no refusal to show you from the last 10 minutes. That does not rule Guard out.\n";

    /// What root is told, with `log` read.
    fn to_root(st: &Status, blocks: &[Block], log: &Unmatched, platform: Platform) -> Why {
        why(&Seen { log: Some(log), platform, ..seen(st, blocks) })
    }

    /// Its words clear Guard nowhere but in that one sentence, and its JSON
    /// says so alike.
    fn never_clears(w: &Why, why: &str) {
        let text = w.text(HOME);
        assert!(!w.nothing_refused() && !text.contains("caused it") && !text.contains("refused nothing in"), "{why}: {text}");
        assert!(w.json(&|_| serde_json::Value::Null)["nothing_refused"].is_null(), "{why}");
    }

    #[test]
    fn a_refusal_is_shown_as_guard_log_has_it_with_how_to_go_on() {
        let (st, blocks) = (status(), [at(2)]);
        let w = why(&seen(&st, &blocks));
        let text = w.text(HOME);
        never_clears(&w, "one refusal");
        assert!(text.contains(&words::log_entry(&blocks[0], HOME, Platform::MacOs, false)), "{text}");
        assert!(text.contains("To let it through for 8 hours: guard allow ~/.aws/credentials --tool python3"), "{text}");
        assert!(text.contains("does not show which terminal or folder"), "{text}");
        // One no exception covers says so, and names no command.
        let script = [Block { kind: AgentKind::InstallScript, ..at(1) }];
        let text = why(&seen(&st, &script)).text(HOME);
        assert!(!text.contains("guard allow") && text.contains("No exception is offered for this: Guard never offers an exception to a package's install"), "{text}");
        let hidden = [Block { file: "/Users/e2/.aws/cre\ndentials".into(), ..at(1) }];
        let text = why(&seen(&st, &hidden)).text(HOME);
        assert!(!text.contains("guard allow") && text.contains("No command is given to let it through: "), "{text}");
    }

    /// The self-test runs at every install, and its refusals are of nothing
    /// the person ran.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn the_self_tests_own_refusals_are_left_out() {
        let probe = |kind, minutes| Block { kind, process: control::paths::PROBE.into(), root_actor: true, outer: None, ..at(minutes) };
        let blocks = [probe(AgentKind::SelfTest, 20), probe(AgentKind::InstallScript, 15), probe(AgentKind::SelfTest, 3), probe(AgentKind::InstallScript, 2)];
        let (st, log) = (root(), log_read(vec![]));
        let w = to_root(&st, &blocks, &log, Platform::MacOs);
        assert_eq!((w.refused.len(), w.more, &w.before, w.text(HOME)), (0, 0, &None, CLEARED.to_owned()));
        let json = w.json(&|_| serde_json::Value::Null);
        assert!(json["refused"].as_array().is_some_and(Vec::is_empty) && json["before"].is_null(), "{json}");
        // A real refusal before them is neither buried nor counted with them.
        let blocks = [vec![at(5)], blocks.to_vec()].concat();
        let w = to_root(&st, &blocks, &log, Platform::MacOs);
        assert_eq!((w.refused, w.more), (vec![(Refusal::Block(Box::new(at(5))), 1)], 0));
        // Just after an install, that is why there is no answer.
        let st = Status { started_unix: (NOW - 4 * MINUTE) / 1000, ..root() };
        let w = to_root(&st, &blocks[3..], &log, Platform::MacOs);
        never_clears(&w, "just installed");
        assert!(w.text(HOME).contains("Guard started at "), "{}", w.text(HOME));
    }

    /// An agent, or a package's script, that runs the probe or passes for it
    /// has its refusals shown.
    #[test]
    fn what_only_looks_like_the_self_test_is_shown() {
        let outer = || Some(model::Outer { kind: AgentKind::ClaudeCode, session: "600.1".into(), outside: None });
        let probe = || Block { kind: AgentKind::InstallScript, process: control::paths::PROBE.into(), root_actor: true, outer: None, ..at(2) };
        let (st, log) = (root(), log_read(vec![]));
        for (b, why) in [
            (Block { root_actor: false, ..probe() }, "the probe run by a package's script"),
            (Block { root_actor: false, kind: AgentKind::SelfTest, ..probe() }, "the probe below another root"),
            (Block { outer: outer(), ..probe() }, "the probe as a script an agent ran"),
            (Block { outer: outer(), kind: AgentKind::SelfTest, ..probe() }, "the probe inside another session"),
            (Block { kind: AgentKind::ClaudeCode, ..probe() }, "the probe in an agent's session"),
            (Block { process: "/Users/e2/p/guard-probe".into(), ..probe() }, "another program of its name"),
            (Block { process: "/bin/sh".into(), kind: AgentKind::SelfTest, ..probe() }, "another program in a session of its kind"),
        ] {
            let w = to_root(&st, std::slice::from_ref(&b), &log, Platform::MacOs);
            assert_eq!(w.refused, [(Refusal::Block(Box::new(b)), 1)], "{why}");
        }
    }

    /// A command is offered only where the notice and `guard log` offer one,
    /// on each system.
    #[test]
    fn a_way_on_is_offered_only_where_guard_log_offers_it() {
        for platform in [Platform::MacOs, Platform::Linux] {
            for b in crate::samples::blocks(&[AgentKind::ClaudeCode, AgentKind::InstallScript], &[Outcome::Denied]) {
                let b = Block { unix_ms: NOW, auid: 501, ..b };
                let st = status();
                let text = why(&Seen { platform, ..seen(&st, std::slice::from_ref(&b)) }).text(HOME);
                assert_eq!(text.contains("To let it through"), words::allow_hint_on(&b, HOME, platform).is_some(), "{text}");
                assert!(text.contains("To let it through") || text.contains("No exception is offered") || text.contains("No command is given"), "each has a way on or why none: {text}");
            }
        }
    }

    #[test]
    fn the_newest_three_come_first_and_the_rest_are_counted() {
        let st = status();
        let blocks: Vec<Block> = [30, 9, 7, 5, 3, 1].iter().map(|m| Block { process: format!("/usr/bin/tool{m}"), ..at(*m) }).collect();
        let w = why(&seen(&st, &blocks));
        let ago: Vec<u64> = w.refused.iter().map(|(r, _)| (NOW - r.unix_ms()) / MINUTE).collect();
        assert_eq!((ago, w.more), (vec![1, 3, 5], 2));
        assert!(w.text(HOME).ends_with("2 more in that time: guard log shows them.\n"), "{}", w.text(HOME));
    }

    /// An agent tries again, so the same refusal made again is one, and does
    /// not hide the one before it.
    #[test]
    fn a_refusal_made_again_is_shown_once_with_how_many_times() {
        let st = status();
        let other = Block { file: "/Users/e2/.netrc".into(), ..at(8) };
        let blocks: Vec<Block> = std::iter::once(other).chain([6, 5, 4, 3].map(|m| Block { pid: 900 + m as u32, ..at(m) })).collect();
        let w = why(&seen(&st, &blocks));
        let text = w.text(HOME);
        assert_eq!((w.refused.iter().map(|(_, n)| *n).collect::<Vec<_>>(), w.more), (vec![4, 1], 0), "{text}");
        assert!(text.contains(&format!("{} (4 times)\n", words::log_entry(&blocks[4], HOME, Platform::MacOs, false))) && text.contains(".netrc"), "{text}");
        assert_eq!(w.json(&|_| serde_json::Value::Null)["refused"][0]["times"], 4);
        let (st, log) = (root(), log_read(vec![recorded(1), recorded(2)]));
        assert_eq!(to_root(&st, &[], &log, Platform::Linux).refused.len(), 1);
    }

    /// `guard allow` takes the newest refusal of a file and program, so under
    /// an older one of another session the same command would let through what
    /// the line above it says.
    #[test]
    fn a_command_is_given_only_under_the_refusal_it_lets_through() {
        let st = status();
        let blocks = [Block { session: "700.9".into(), ..at(4) }, at(2)];
        let text = why(&seen(&st, &blocks)).text(HOME);
        assert_eq!(text.matches("guard allow ").count(), 1, "{text}");
        assert!(text.trim_end().ends_with("The command above lets through the later refusal in another session, and not this one."), "{text}");
    }

    #[test]
    fn a_file_whose_name_a_shell_would_split_is_quoted_in_the_command() {
        let st = status();
        let b = Block { file: "/Users/e2/my work's/.aws/credentials".into(), process: "/opt/=x y".into(), ..at(1) };
        let text = why(&seen(&st, &[b])).text(HOME);
        assert!(text.contains("guard allow ~/'my work'\\''s/.aws/credentials' --tool '=x y'"), "{text}");
    }

    /// Only a refusal can have broken anything; a change told of, one
    /// observed or one let through is not shown, and does not stand in the
    /// way of saying that nothing was refused.
    #[test]
    fn what_guard_let_through_is_no_refusal() {
        let (st, log) = (root(), log_read(vec![]));
        for outcome in [Outcome::Told, Outcome::WouldDeny, Outcome::AllowedByException, Outcome::ObservedWhilePaused] {
            let w = to_root(&st, &[Block { outcome, ..at(1) }], &log, Platform::MacOs);
            assert!(w.refused.is_empty() && w.nothing_refused(), "{outcome:?}: {:?}", w.unsure);
        }
    }

    /// A session paused or ended has failed by Guard's hand, though no one
    /// act of it was refused then; one only told of has not.
    #[test]
    fn a_session_guard_paused_or_ended_is_shown() {
        let (st, log) = (root(), log_read(vec![]));
        for (action, shown) in [(model::TripAction::Paused, true), (model::TripAction::Stopped, true), (model::TripAction::Told, false)] {
            let b = Block { unix_ms: NOW - MINUTE, auid: 501, ..crate::samples::trip(AgentKind::ClaudeCode, action) };
            let w = to_root(&st, std::slice::from_ref(&b), &log, Platform::MacOs);
            assert_eq!((w.refused.len(), w.nothing_refused()), (usize::from(shown), !shown), "{action:?}");
            assert!(!shown || w.text(HOME).contains(&words::log_entry(&b, HOME, Platform::MacOs, false)) && !w.text(HOME).contains("No exception"), "{}", w.text(HOME));
            // Paused long ago, it may be so still.
            let w = to_root(&st, &[Block { unix_ms: NOW - 30 * MINUTE, ..b }], &log, Platform::MacOs);
            assert_eq!(w.nothing_refused(), action != model::TripAction::Paused, "{action:?}");
        }
    }

    /// Guard is cleared of the time looked at alone.
    #[test]
    fn nothing_refused_and_nothing_missing_is_said_of_that_time_alone() {
        let (st, log) = (root(), log_read(vec![]));
        for platform in [Platform::MacOs, Platform::Linux] {
            let w = to_root(&st, &[], &log, platform);
            assert_eq!((w.text(HOME).as_str(), w.nothing_refused()), (CLEARED, true));
        }
    }

    /// A long build is refused early and fails at its end, so the last refusal
    /// held is shown, however long ago, with how to go on.
    #[test]
    fn the_last_refusal_before_that_time_is_shown_where_there_is_none_in_it() {
        let blocks = [Block { file: "/Users/e2/.netrc".into(), ..at(50) }, at(40), Block { outcome: Outcome::Told, ..at(20) }];
        let line = words::log_entry(&blocks[1], HOME, Platform::MacOs, false);
        let way = "To let it through for 8 hours: guard allow ~/.aws/credentials --tool python3\n";
        let only = "That works only while session 800.2 is still running. If it has ended, run the step again first.\n";
        let said = format!("\nThe last refusal it can show you was 40 minutes ago:\n{line}\n{way}{only}");
        let (st, me, log) = (root(), status(), log_read(vec![]));
        let w = to_root(&st, &blocks, &log, Platform::MacOs);
        assert_eq!(w.text(HOME), format!("{CLEARED}{said}"));
        assert_eq!(w.json(&|b| b.seq.into())["before"]["words"], 9960);
        let text = why(&seen(&me, &blocks)).text(HOME);
        assert!(text.starts_with(NOT_RULED_OUT) && text.ends_with(&said), "{text}");
        // One the log alone holds, if it is the later.
        let log = Unmatched { before: Some(recorded(30)), ..log_read(vec![]) };
        let text = to_root(&st, &blocks, &log, Platform::MacOs).text(HOME);
        assert!(text.contains("was 30 minutes ago:\n") && text.contains("AGENTS.md"), "{text}");
        let text = why(&seen(&me, &[at(3000)])).text(HOME);
        assert!(text.contains("was more than a day ago:\n"), "{text}");
        let w = why(&seen(&me, &[at(40), at(2)]));
        assert!(w.before.is_none() && !w.text(HOME).contains("still running"), "{}", w.text(HOME));
        // One for a program Guard can name outlives the session it asked in.
        let signed = Block { rule: "R-003".into(), credential: "npmrc".into(), file: "/Users/e2/.npmrc".into(), process: "/opt/tool".into(), signing_id: Some("tool".into()), team_id: Some("ABCDE12345".into()), platform: false, ..at(40) };
        assert!(!matches!(grant::grantee_for(&signed), control::guardfile::Grantee::Session(_)));
        let text = why(&seen(&me, &[signed])).text(HOME);
        assert!(text.contains("To let it through") && !text.contains("still running"), "{text}");
    }

    /// Each thing that can hide a refusal takes the sentence away and is
    /// said.
    #[test]
    fn nothing_shown_is_not_called_nothing_refused_where_a_refusal_could_be_hidden() {
        let log = |change: fn(&mut DecisionLogStatus)| {
            let mut l = whole_log();
            change(&mut l);
            Status { decision_log: Some(Box::new(l)), ..root() }
        };
        let filter = |n: NetworkStatus| Status { network: Some(Box::new(n)), ..root() };
        let whole = log_read(vec![]);
        let cases: Vec<(&str, Status)> = vec![
            ("Guard started ", Status { started_unix: NOW / 1000 - 300, ..root() }),
            ("does not say", Status { decision_log: None, ..root() }),
            ("does not say", log(|l| l.late_refused = None)),
            ("does not say", log(|l| l.kernel = None)),
            ("does not say", log(|l| l.held_back = None)),
            ("missing 1 record", log(|l| l.late_refused = Some(1))),
            ("missing 2 records", log(|l| l.kernel = Some(2))),
            ("missing 1 record", log(|l| l.dropped = Some(1))),
            ("missing 1 record", log(|l| l.lost = Some(1))),
            ("left 4 records out", log(|l| l.held_back = Some(4))),
            ("network filter", filter(NetworkStatus { answered: true, ..Default::default() })),
            ("network filter", filter(NetworkStatus { not_recorded: 1, ..Default::default() })),
        ];
        for (said, st) in &cases {
            let w = to_root(st, &[], &whole, Platform::MacOs);
            let text = w.text(HOME);
            never_clears(&w, said);
            assert!(text.contains(said) && text.starts_with(&format!("{NOT_RULED_OUT}What it may have missed:\n  - ")), "{said}: {text}");
            assert!(!text.contains("sudo guard why") && text.ends_with("sudo guard log --sessions lists what Guard has recorded.\n"), "{text}");
        }
        let clears = |st: &Status| to_root(st, &[], &whole, Platform::MacOs).nothing_refused();
        assert!(clears(&filter(NetworkStatus { service: true, watched: true, ..Default::default() })), "no filter in use refuses nothing");
        assert!(clears(&log(|l| l.late = Some(7))), "what a late answer let through is no refusal");
    }

    /// `guardd` keeps only so many blocks, of every account: without one
    /// from before the time looked at, one in it may be gone.
    #[test]
    fn blocks_that_do_not_reach_back_ten_minutes_settle_nothing() {
        let (old, recent) = ([at(11)], [Block { outcome: Outcome::Told, ..at(3) }]);
        let (st, log) = (root(), log_read(vec![]));
        let busy = |blocks| Seen { total: GUARDD_KEEPS + 1, log: Some(&log), ..seen(&st, blocks) };
        for blocks in [&[][..], &recent] {
            never_clears(&why(&busy(blocks)), "the newest thousand are others'");
            never_clears(&why(&Seen { cut: true, log: Some(&log), ..seen(&st, blocks) }), "the answer was cut");
        }
        assert!(why(&busy(&old)).nothing_refused());
        assert!(why(&Seen { total: GUARDD_KEEPS, log: Some(&log), ..seen(&st, &[]) }).nothing_refused());
    }

    /// Some refusals are in the decision log alone, which only root reads, so
    /// an account of its own is told that, and what to type, and is never told
    /// that nothing was refused.
    #[test]
    fn an_account_that_cannot_read_the_log_is_sent_to_sudo_guard_why() {
        for platform in [Platform::MacOs, Platform::Linux] {
            let st = Status { decision_log: Some(Box::new(DecisionLogStatus { dropped: Some(4), lost: None, ..whole_log() })), ..status() };
            let w = why(&Seen { platform, ..seen(&st, &[]) });
            never_clears(&w, "an account of its own");
            let text = w.text(HOME);
            assert!(text.starts_with(&format!("{NOT_RULED_OUT}To check everything: sudo guard why\nWhat it may have missed:\n")), "{text}");
            assert!(text.contains("only in the decision log, which your account cannot read") && text.contains("ran as another account"), "{text}");
            assert_eq!(w.unsure.len(), 2, "what the log's file did not take is nothing to one who cannot read it: {text}");
        }
    }

    /// Yama's setting stops a debugger with the same words Guard's refusals
    /// have, and no record.
    #[test]
    fn a_debugger_yama_keeps_out_is_said() {
        let log = log_read(vec![]);
        for (scope, said) in [(Some("2"), Some("need sudo on this machine")), (Some("3\n"), Some("do not work on this machine")), (Some("1"), None), (None, None)] {
            let linux = control::protocol::LinuxStatus { ptrace_scope: scope.map(str::to_owned), ..crate::linux::tests::linux() };
            let st = Status { linux: Some(linux), ..root() };
            let w = to_root(&st, &[], &log, Platform::Linux);
            assert_eq!(w.nothing_refused(), said.is_none(), "{scope:?}");
            assert!(said.is_none_or(|s| w.text(HOME).contains(s)), "{}", w.text(HOME));
        }
    }

    #[test]
    fn observe_mode_is_said_to_refuse_nothing_and_no_more() {
        let said = "Guard is in observe mode and refuses nothing, apart from what its own credential broker refuses.\n";
        let (st, me) = (Status { mode: "observe".into(), ..root() }, Status { mode: "observe".into(), ..status() });
        assert_eq!(to_root(&st, &[], &log_read(vec![]), Platform::MacOs).text(HOME), said);
        assert_eq!(why(&seen(&me, &[])).text(HOME), said);
        // Started since, it may have been enforcing before.
        let text = why(&seen(&Status { started_unix: NOW / 1000 - 60, ..me }, &[])).text(HOME);
        assert!(text.starts_with(NOT_RULED_OUT) && text.contains("Guard started at "), "{text}");
    }

    /// The programs in the kernel go on refusing once the thread that tells
    /// of it has stopped, and leave no record.
    #[test]
    fn a_linux_guard_that_no_longer_tells_settles_nothing() {
        let log = log_read(vec![]);
        for part in ["records", "telling"] {
            let mut linux = crate::linux::tests::linux();
            linux.ptrace_scope = Some("1".into());
            linux.outside = Some(Box::new(control::protocol::LinuxOutside { stopped: vec![part.into()], ..crate::linux::tests::loaded() }));
            let w = to_root(&Status { linux: Some(linux), ..root() }, &[], &log, Platform::Linux);
            never_clears(&w, part);
            assert!(w.text(HOME).contains("so their refusals go on untold"), "{}", w.text(HOME));
        }
    }

    #[test]
    fn root_is_shown_what_the_decision_log_alone_holds() {
        let (st, blocks) = (root(), [at(2)]);
        let outside = Recorded { session: String::new(), kind: None, rule: "R-013".into(), program: "/usr/sbin/cfprefsd".into(), ..recorded(3) };
        let w = to_root(&st, &blocks, &log_read(vec![recorded(1), outside]), Platform::Linux);
        let text = w.text(HOME);
        assert!(matches!(&w.refused[..], [(Refusal::Recorded(_), 1), (Refusal::Block(_), 1), (Refusal::Recorded(_), 1)]), "{text}");
        assert!(text.contains("AGENTS.md") && text.contains("sudo guard log --session 800.2"), "{text}");
        assert!(text.contains("cfprefsd") && text.trim_end().ends_with("It was made in no session, and no command lets it through."), "{text}");
        let many = log_read((1..=3).map(|m| Recorded { pid: 1, program: format!("/bin/p{m}"), ..recorded(m) }).collect());
        let w = to_root(&st, &blocks, &many, Platform::MacOs);
        assert!(w.text(HOME).ends_with("1 more in that time: sudo guard log --sessions lists the sessions they are in.\n"), "{}", w.text(HOME));
    }

    /// `ssh` refused a key again is told of by no one, and may be what broke
    /// where no SSH agent holds the key.
    #[test]
    fn a_key_refused_to_ssh_again_is_said_after_the_rest() {
        let (st, log) = (root(), Unmatched { ssh_keys: 2, ..log_read(vec![]) });
        for blocks in [&[][..], &[at(2)]] {
            let w = to_root(&st, blocks, &log, Platform::MacOs);
            never_clears(&w, "ssh");
            let text = w.text(HOME);
            assert!(text.contains("\nssh was refused a key file 2 times, ") && text.ends_with("if it failed, load the key with ssh-add.\n"), "{text}");
        }
    }

    #[test]
    fn a_decision_log_not_read_whole_settles_nothing() {
        let st = root();
        let none = Unmatched::default();
        let mut bad = log_read(vec![]);
        bad.read.bad_lines = 1;
        let mut unread = log_read(vec![]);
        unread.read.errors.push("/x: no".into());
        for (said, log) in [("no decision log", Some(&none)), ("1 line of the decision log", Some(&bad)), ("Part of the decision log was not read", Some(&unread)), ("no decision log", None)] {
            let w = why(&Seen { log, ..seen(&st, &[]) });
            never_clears(&w, said);
            assert!(w.text(HOME).contains(said), "{said}: {}", w.text(HOME));
        }
    }

    /// Each way of getting no status is said, and none as Guard's having
    /// refused nothing.
    #[test]
    fn a_guard_that_does_not_answer_settles_nothing() {
        let req = Request::new(Op::Status);
        let silent = asked("why-silent", &req, None).unwrap_err();
        let refused = asked("why-refused", &req, Some(refusal())).unwrap_err();
        for e in [missing(), silent, refused] {
            let said = unanswered("guardd", &e);
            assert!(said.starts_with(&answer::status_words("guardd", &e)), "{said}");
            assert!(said.ends_with("So this does not say whether the failure was Guard's.") && !said.contains("refused nothing"), "{said}");
        }
    }

    #[test]
    fn a_caller_guardd_cannot_place_is_told_that_and_nothing_else() {
        for (session, said) in [(UNPLACED, NOT_PLACED), (UNPROVEN, NOT_PROVEN)] {
            let told = placed(&inside(session, None).caller).unwrap_err();
            assert!(told.starts_with(said) && told.ends_with(NOT_SETTLED), "{told}");
        }
        assert_eq!(placed(&status().caller), Ok(()));
        assert_eq!(placed(&inside("800.2", Some(AgentKind::ClaudeCode)).caller), Ok(()));
    }

    /// Inside a session, its own refusals are shown as `guard log` shows
    /// them there, with no reason and no limit, and another's never.
    #[test]
    fn a_session_is_shown_what_guard_log_shows_it() {
        let st = inside("800.2", Some(AgentKind::ClaudeCode));
        let blocks = [Block { session: "700.9".into(), pid: 4, ..at(1) }, at(2), Block { rule: policy::bulk::RULE.into(), event: "unlink".into(), detail: None, ..at(3) }];
        let w = why(&seen(&st, &blocks));
        let text = w.text(HOME);
        assert_eq!((w.refused.len(), w.more, w.whose), (2, 0, Whose::Session));
        for b in &blocks[1..] {
            assert!(text.contains(&words::log_entry(b, HOME, Platform::MacOs, true)), "{text}");
        }
        assert_eq!(text.matches(control::hooks::STOP).count(), 1, "what to do is said once: {text}");
        assert!(!text.contains("Why: ") && !text.contains("No exception") && !text.contains("700.9"), "{text}");
        let earlier = [at(30), Block { session: "700.9".into(), ..at(20) }];
        let text = why(&seen(&st, &earlier)).text(HOME);
        assert!(text.contains("The last refusal it can show you was 30 minutes ago:") && !text.contains("700.9"), "{text}");
    }

    /// With nothing to show, a session is told the same whatever Guard keeps
    /// from it, and never that nothing was refused.
    #[test]
    fn a_session_shown_nothing_is_told_the_same_whatever_is_kept_from_it() {
        let st = inside("800.2", Some(AgentKind::ClaudeCode));
        let plain = why(&seen(&st, &[]));
        never_clears(&plain, "in a session");
        let decoy = Block { rule: policy::canary::RULE.into(), ..at(1) };
        let kept = why(&seen(&st, std::slice::from_ref(&decoy)));
        let busy = why(&Seen { total: 9000, cut: true, ..seen(&st, &[]) });
        let started = Status { started_unix: NOW / 1000 - 10, ..st.clone() };
        for other in [kept, busy, why(&seen(&started, &[]))] {
            assert_eq!(other.text(HOME), plain.text(HOME));
            assert_eq!(other.json(&|_| serde_json::Value::Null), plain.json(&|_| serde_json::Value::Null));
        }
    }

    #[test]
    fn the_json_says_what_the_text_does() {
        let (st, blocks) = (status(), [at(40), at(2)]);
        let w = why(&seen(&st, &blocks)).json(&|b| serde_json::json!({ "line": b.seq }));
        assert_eq!((w["window_s"].as_u64(), w["whose"].as_str(), w["more"].as_u64()), (Some(600), Some("account"), Some(0)));
        assert_eq!((&w["refused"][0]["block"]["seq"], &w["refused"][0]["words"]["line"]), (&9998.into(), &9998.into()));
        assert!(w["nothing_refused"].is_null() && w["before"].is_null(), "{w}");
        let (root, read) = (root(), log_read(vec![]));
        let clear = to_root(&root, &[], &read, Platform::MacOs).json(&|_| unreachable!());
        assert_eq!((&clear["nothing_refused"], &clear["refused"], &clear["unsure"]), (&true.into(), &serde_json::json!([]), &serde_json::json!([])));
        let w = to_root(&root, &[], &log_read(vec![recorded(1)]), Platform::MacOs).json(&|_| unreachable!());
        assert_eq!(w["refused"][0]["recorded"]["rule"], "R-022");
        assert_eq!(w["whose"], "every_account");
    }
}
