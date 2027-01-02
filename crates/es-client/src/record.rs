//! Decision-log records, and the lines printed, from plain values. The
//! handler converts what Endpoint Security reports into model types first,
//! so everything here builds and tests on any host.

use std::ffi::OsStr;
use std::time::Duration;

use model::{
    AgentKind, AgentTag, Answer, CodeInfo, EventKind, Guard, Mode, ProcessInfo, ProcessToken, Record, SCHEMA,
    Target, Verdict,
};

/// The cache flag sent with every answer. Never cached: a cached answer
/// could hide later events from lineage, and every decision depends on the
/// session asking.
pub const CACHE: bool = false;

/// What the handler saw for one event, as plain values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub event: EventKind,
    pub msg_version: u32,
    /// The process that acted: the one calling exec, or the forking parent.
    pub actor: ProcessInfo,
    /// The new image for an exec, the child for a fork.
    pub target: ProcessInfo,
    /// Both lineage tokens come from the target.
    pub parent_token: Option<ProcessToken>,
    pub responsible_token: Option<ProcessToken>,
    /// Exec arguments, argv[0] first. Empty for a fork.
    pub args: Vec<String>,
    /// For the exec that starts an agent session: the names of the credential
    /// variables in its environment (`launcher::is_credential`), never their
    /// values. Empty otherwise, and for a fork.
    pub credential_env: Vec<String>,
    /// For an exec: `npm_lifecycle_event` from its environment, if set.
    pub npm_lifecycle_event: Option<String>,
    /// For an exec: the names of the package marker variables in its
    /// environment, a Python build's or Deno's lifecycle script's, if any is
    /// set (`build_env`).
    pub build_env: Option<String>,
}

/// Every one of `lineage::MARKER_VARIABLES` set in an environment, by name
/// only, in that list's order and joined by `lineage::MARKER_SEPARATOR`, so
/// each root rule sees its own marker whatever else is set.
pub fn build_env<'a>(entries: impl IntoIterator<Item = &'a OsStr>) -> Option<String> {
    let mut set = [false; lineage::MARKER_VARIABLES.len()];
    for entry in entries {
        let bytes = entry.as_encoded_bytes();
        for (name, found) in lineage::MARKER_VARIABLES.iter().zip(set.iter_mut()) {
            if bytes.strip_prefix(name.as_bytes()).is_some_and(|rest| rest.first() == Some(&b'=')) {
                *found = true;
            }
        }
    }
    let names: Vec<&str> = lineage::MARKER_VARIABLES.iter().zip(set).filter(|(_, found)| *found).map(|(name, _)| *name).collect();
    (!names.is_empty()).then(|| names.join(lineage::MARKER_SEPARATOR))
}

/// What the handler decided and answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub agent: Option<AgentTag>,
    pub would: Verdict,
    pub sent: Answer,
    pub rule: Option<&'static str>,
    /// For an open: the developer guard that let it through, if one did.
    pub guard: Option<Guard>,
    /// Handler entry to the reply. For a NOTIFY event, which has no reply,
    /// handler entry to the point where the reply would be sent.
    pub latency_us: u64,
}

/// How much of what `guardd` sees goes into its decision log. The installed
/// daemon needs only its decisions, which in a 24-hour soak were under 1% of a
/// full log's bytes; test runs that score every event keep everything.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogLevel {
    /// Every decision: each record with a rule (a protected file, an agent
    /// socket or Guard itself, allowed or refused), each refusal, each open a
    /// guard let through, and each session's start. A configuration file's
    /// default.
    #[default]
    Decisions,
    /// Those, and every event the policy calls worth recording against an
    /// agent session (`Verdict::Log`): the programs its sessions start.
    Sessions,
    /// Every event, as a run by hand has always logged.
    All,
}

impl LogLevel {
    pub fn parse(s: &str) -> Result<LogLevel, String> {
        match s {
            "decisions" => Ok(LogLevel::Decisions),
            "sessions" => Ok(LogLevel::Sessions),
            "all" => Ok(LogLevel::All),
            other => Err(format!("log_level is decisions, sessions or all, not {other:?}")),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            LogLevel::Decisions => "decisions",
            LogLevel::Sessions => "sessions",
            LogLevel::All => "all",
        }
    }

    /// Whether `rec` is written at this level.
    pub fn keeps(self, rec: &Record) -> bool {
        let decision = rec.rule.is_some()
            || rec.sent == Answer::Deny
            || rec.would == Verdict::Deny
            || rec.guard.is_some()
            || rec.event == EventKind::NotifyGuardChange
            || starts_a_session(rec);
        match self {
            LogLevel::Decisions => decision,
            LogLevel::Sessions => decision || rec.would == Verdict::Log,
            LogLevel::All => true,
        }
    }
}

/// Whether `rec` is the exec whose new image is its session's root. It names
/// the package a script says it is of, which no other record does.
fn starts_a_session(rec: &Record) -> bool {
    matches!(rec.event, EventKind::AuthExec | EventKind::NotifyExec)
        && matches!((&rec.target, &rec.agent), (Target::Process(p), Some(tag)) if p.token == tag.root_token)
}

/// Where a record sits: which run, its place in it, and when.
#[derive(Clone, Debug)]
pub struct Stamp<'a> {
    pub run: &'a str,
    pub mode: Mode,
    pub seq: u64,
    pub ts: String,
    /// The event's own Mach time, kept at level `all` alone ([`mach_time_at`]).
    pub mach_time: Option<u64>,
}

/// The event's Mach time a record keeps at `level`.
pub fn mach_time_at(level: LogLevel, raw: u64) -> Option<u64> {
    (level == LogLevel::All).then_some(raw)
}

pub fn build(stamp: Stamp<'_>, seen: Seen, outcome: Outcome) -> Record {
    // Only an exec carries arguments, so only an exec can be a marker run.
    let marker = match seen.event {
        EventKind::AuthExec | EventKind::NotifyExec => {
            model::marker_nonce(&seen.target.path, &seen.args)
        }
        _ => None,
    };
    // A record keeps arguments only for a run refused for Guard's sake, or
    // one that asked launchd or another application to run something,
    // which say what was tried; and a run of `defaults` a rule judged, whose
    // arguments name the file it would have had the preferences daemon write.
    // Each keeps them as `kept_args` leaves them.
    let keeps = match outcome.rule {
        Some(policy::tamper::RULE | policy::outside::LAUNCHD_RULE | policy::outside::OTHER_APP_RULE) => true,
        Some(rule) => {
            let t = &seen.target;
            let platform = t.code.as_ref().is_some_and(|c| c.platform);
            matches!(seen.event, EventKind::AuthExec | EventKind::NotifyExec)
                && (crate::prefs::runs_defaults(&t.path, t.signing_id.as_deref(), platform)
                    || (rule == policy::prompt::RULE && asked_in_a_window(t, &seen.args, outcome.agent.as_ref()))
                    || (rule == policy::settings::RULE && changes_settings(t)))
        }
        None => false,
    };
    let args = if keeps { kept_args(&seen.target, seen.args) } else { Vec::new() };
    Record {
        late: false,
        schema: SCHEMA,
        ts: stamp.ts,
        run: stamp.run.to_owned(),
        seq: stamp.seq,
        mode: stamp.mode,
        event: seen.event,
        msg_version: seen.msg_version,
        actor: seen.actor,
        target: Target::Process(seen.target),
        parent_token: seen.parent_token,
        responsible_token: seen.responsible_token,
        agent: outcome.agent,
        marker,
        would: outcome.would,
        sent: outcome.sent,
        cache: CACHE,
        credential_env: seen.credential_env,
        tripwire: Vec::new(),
        npm_lifecycle_event: seen.npm_lifecycle_event,
        build_env: seen.build_env,
        args,
        rule: outcome.rule.map(str::to_owned),
        guard: outcome.guard,
        latency_us: outcome.latency_us,
        case: None,
        canary: None,
        mach_time: stamp.mach_time,
        project: None,
        claimed_package: None,
        wrote: false,
        trunc: false,
    }
}

/// What the handler saw for an open, as plain values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenOpen {
    pub msg_version: u32,
    /// The process opening the file.
    pub actor: ProcessInfo,
    /// The file, as Endpoint Security reports its path.
    pub path: String,
    /// The protected path this file's inode was first seen at, when it was
    /// recognised by inode rather than by path.
    pub alias_of: Option<String>,
    /// Both lineage tokens come from the actor.
    pub parent_token: Option<ProcessToken>,
    pub responsible_token: Option<ProcessToken>,
}

/// What the handler saw for a link, rename, clone or exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenMove {
    pub event: EventKind,
    pub msg_version: u32,
    pub actor: ProcessInfo,
    pub source: String,
    /// The new name: link or clone target, rename destination, or the
    /// other file of an exchange.
    pub destination: String,
    pub folder: bool,
    pub source_alias_of: Option<String>,
    pub destination_alias_of: Option<String>,
    /// For a rename refused under R-014: the file it replaces was counted.
    pub counted_destination: bool,
    pub parent_token: Option<ProcessToken>,
    pub responsible_token: Option<ProcessToken>,
}

pub fn build_move(stamp: Stamp<'_>, seen: SeenMove, outcome: Outcome) -> Record {
    Record {
        late: false,
        schema: SCHEMA,
        ts: stamp.ts,
        run: stamp.run.to_owned(),
        seq: stamp.seq,
        mode: stamp.mode,
        event: seen.event,
        msg_version: seen.msg_version,
        actor: seen.actor,
        target: Target::Move {
            source: seen.source,
            destination: seen.destination,
            folder: seen.folder,
            source_alias_of: seen.source_alias_of,
            destination_alias_of: seen.destination_alias_of,
            counted_destination: seen.counted_destination,
        },
        parent_token: seen.parent_token,
        responsible_token: seen.responsible_token,
        agent: outcome.agent,
        marker: None,
        would: outcome.would,
        sent: outcome.sent,
        cache: CACHE,
        credential_env: Vec::new(),
        tripwire: Vec::new(),
        npm_lifecycle_event: None,
        build_env: None,
        args: Vec::new(),
        rule: outcome.rule.map(str::to_owned),
        guard: outcome.guard,
        latency_us: outcome.latency_us,
        case: None,
        canary: None,
        mach_time: stamp.mach_time,
        project: None,
        claimed_package: None,
        wrote: false,
        trunc: false,
    }
}

/// What the self-protection client saw: any of its events, with the
/// target already in model form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenTamper {
    pub event: EventKind,
    pub msg_version: u32,
    pub actor: ProcessInfo,
    pub target: Target,
    pub parent_token: Option<ProcessToken>,
    pub responsible_token: Option<ProcessToken>,
}

pub fn build_tamper(stamp: Stamp<'_>, seen: SeenTamper, outcome: Outcome) -> Record {
    Record {
        late: false,
        schema: SCHEMA,
        ts: stamp.ts,
        run: stamp.run.to_owned(),
        seq: stamp.seq,
        mode: stamp.mode,
        event: seen.event,
        msg_version: seen.msg_version,
        actor: seen.actor,
        target: seen.target,
        parent_token: seen.parent_token,
        responsible_token: seen.responsible_token,
        agent: outcome.agent,
        marker: None,
        would: outcome.would,
        sent: outcome.sent,
        cache: CACHE,
        credential_env: Vec::new(),
        tripwire: Vec::new(),
        npm_lifecycle_event: None,
        build_env: None,
        args: Vec::new(),
        rule: outcome.rule.map(str::to_owned),
        guard: None,
        latency_us: outcome.latency_us,
        case: None,
        canary: None,
        mach_time: stamp.mach_time,
        project: None,
        claimed_package: None,
        wrote: false,
        trunc: false,
    }
}

/// The record of a pause or an exception given, ended or run out, by the
/// daemon's own process.
pub fn build_guard_change(stamp: Stamp<'_>, guardd: ProcessInfo, change: Target) -> Record {
    let seen = SeenTamper { event: EventKind::NotifyGuardChange, msg_version: 0, actor: guardd, target: change, parent_token: None, responsible_token: None };
    build_tamper(stamp, seen, Outcome { agent: None, would: Verdict::Allow, sent: Answer::Allow, rule: None, guard: None, latency_us: 0 })
}

/// The record of a session's end, by its last process, `last`.
pub fn build_session_end(stamp: Stamp<'_>, msg_version: u32, last: ProcessInfo, session: AgentTag, latency_us: u64) -> Record {
    let seen = SeenTamper { event: EventKind::NotifySessionEnd, msg_version, actor: last.clone(), target: Target::Process(last), parent_token: None, responsible_token: None };
    build_tamper(stamp, seen, Outcome { agent: Some(session), would: Verdict::Log, sent: Answer::Allow, rule: None, guard: None, latency_us })
}

/// What the main client saw of an OpenSSH login or logout, as plain values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenLogin {
    pub event: EventKind,
    pub msg_version: u32,
    /// The process the message names as acting.
    pub actor: ProcessInfo,
    pub parent_token: Option<ProcessToken>,
    pub responsible_token: Option<ProcessToken>,
    /// True for a logout.
    pub success: bool,
    /// The result code of a login (`es_openssh_login_result_type_t`); None
    /// for a logout.
    pub result: Option<u32>,
    /// The source address's kind (`es_address_type_t`), and the address as
    /// reported.
    pub address_kind: u32,
    pub source: String,
    pub user: String,
    pub uid: Option<u32>,
}

/// A login's record: told under R-025, never refused. Every one reaches the
/// decision log, since each has a rule.
pub fn build_login(stamp: Stamp<'_>, seen: SeenLogin, latency_us: u64) -> Record {
    let told = policy::remote::TOLD;
    Record {
        late: false,
        schema: SCHEMA,
        ts: stamp.ts,
        run: stamp.run.to_owned(),
        seq: stamp.seq,
        mode: stamp.mode,
        event: seen.event,
        msg_version: seen.msg_version,
        actor: seen.actor,
        target: Target::Login {
            success: seen.success,
            result: seen.result.map_or("logout", policy::remote::result_name).to_owned(),
            source: cap_text(seen.source, MAX_TEXT),
            source_kind: policy::remote::address_kind(seen.address_kind).to_owned(),
            user: cap_text(seen.user, MAX_TEXT),
            uid: seen.uid,
            service: None,
            session: None,
        },
        parent_token: seen.parent_token,
        responsible_token: seen.responsible_token,
        agent: None,
        marker: None,
        would: told.would,
        sent: Answer::Allow,
        cache: CACHE,
        credential_env: Vec::new(),
        tripwire: Vec::new(),
        npm_lifecycle_event: None,
        build_env: None,
        args: Vec::new(),
        rule: told.rule.map(str::to_owned),
        guard: None,
        latency_us,
        case: None,
        canary: None,
        mach_time: stamp.mach_time,
        project: None,
        claimed_package: None,
        wrote: false,
        trunc: false,
    }
}

/// The line printed for a login or logout: pid, the process the message
/// names, what became of it, the account and where it came from.
/// The account name and address come from whoever connected, a refused one
/// included, so each is kept to one short line.
pub fn login_line(pid: u32, actor: &str, success: bool, result: &str, user: &str, source: &str) -> String {
    let plain = |s: &str| -> String { s.chars().take(128).map(|c| if c.is_control() { '?' } else { c }).collect() };
    format!(
        "{pid} {actor} - ssh {} {} {} from {}",
        policy::remote::says(success, result),
        policy::remote::RULE,
        plain(user),
        plain(source)
    )
}

/// Which moves reach the decision log: every one with a protected end, by
/// anyone, and every one by an agent session with either end under /Users or
/// where a file it makes is recorded.
pub fn logs_move(source: &str, destination: &str, agent: Option<&AgentTag>, rule: Option<&str>) -> bool {
    rule.is_some() || (agent.is_some() && policy::observed::mac::session_move(source, destination))
}

/// The one argument an open's record carries when the open was for writing and
/// R-036 decided it: a record of an open names no flags, and its words tell
/// a read from a write by this.
pub const WRITE: &str = "write";

/// A record of an open; one R-102 decided names the class of the device in
/// its one argument, which its words are read from: a packet device's here,
/// and a disk's by the open's handler.
pub fn build_open(stamp: Stamp<'_>, seen: SeenOpen, outcome: Outcome) -> Record {
    let packet = outcome.rule == Some(policy::devices::RULE);
    let mut rec = build_file(stamp, EventKind::AuthOpen, seen, outcome);
    if packet {
        rec.args = vec![policy::devices::mac::PACKET.to_owned()];
    }
    rec
}

/// A record of an event on one file: an open, or a create, truncate, copy
/// over or unlink by a session.
pub fn build_file(stamp: Stamp<'_>, event: EventKind, seen: SeenOpen, outcome: Outcome) -> Record {
    Record {
        late: false,
        schema: SCHEMA,
        ts: stamp.ts,
        run: stamp.run.to_owned(),
        seq: stamp.seq,
        mode: stamp.mode,
        event,
        msg_version: seen.msg_version,
        actor: seen.actor,
        target: Target::File {
            path: seen.path,
            alias_of: seen.alias_of,
        },
        parent_token: seen.parent_token,
        responsible_token: seen.responsible_token,
        agent: outcome.agent,
        marker: None,
        would: outcome.would,
        sent: outcome.sent,
        cache: CACHE,
        credential_env: Vec::new(),
        tripwire: Vec::new(),
        npm_lifecycle_event: None,
        build_env: None,
        args: Vec::new(),
        rule: outcome.rule.map(str::to_owned),
        guard: outcome.guard,
        latency_us: outcome.latency_us,
        case: None,
        canary: None,
        mach_time: stamp.mach_time,
        project: None,
        claimed_package: None,
        wrote: false,
        trunc: false,
    }
}

/// What an open's flags say it does to the file, for the record: whether it
/// can change it, by writing, appending or truncating, and whether it empties
/// it first. A truncating open writes.
pub fn open_flags(fflag: i32) -> (bool, bool) {
    (policy::open_writes(fflag), policy::open_truncates(fflag))
}

/// The folder a session started in, as the record that starts it keeps it,
/// cut as every text a record keeps from a session is.
pub fn project_text(cwd: &str) -> String {
    cap_text(cwd.to_owned(), MAX_TEXT)
}

/// Which opens reach the decision log. Every open of a protected file, by
/// anyone, so both a denial and the developer's own access show; and every
/// open by a process in an agent session of a file under /Users, so the
/// files an agent reads next to the protected ones show as allowed, or of a
/// system file that tells what machine this is.
/// Everything else is answered and not logged: a busy Mac opens far more
/// files than the log could hold.
pub fn logs_open(path: &str, agent: Option<&AgentTag>, rule: Option<&str>) -> bool {
    rule.is_some() || (agent.is_some() && policy::observed::mac::session_open(path))
}

/// Whether a session's change to the file at `path` that no rule decided
/// reaches the decision log: at level `all`, where the analyser reads it.
pub fn logs_change(path: &str, level: LogLevel) -> bool {
    level == LogLevel::All && policy::observed::mac::recorded_change(path.as_bytes())
}

/// What the handler saw for a Unix-domain socket connect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenConnect {
    pub msg_version: u32,
    /// The process connecting.
    pub actor: ProcessInfo,
    /// The socket file, as Endpoint Security reports its path.
    pub path: String,
    /// The agent socket's path when this socket's inode was first seen,
    /// when it was recognised by inode rather than by path.
    pub alias_of: Option<String>,
    pub parent_token: Option<ProcessToken>,
    pub responsible_token: Option<ProcessToken>,
}

pub fn build_connect(stamp: Stamp<'_>, seen: SeenConnect, outcome: Outcome) -> Record {
    build_socket(stamp, EventKind::AuthUipcConnect, seen, outcome)
}

/// A record of an event on a Unix-domain socket's path: a connect, or a
/// bind, whose path is where the socket is about to be made.
pub fn build_socket(stamp: Stamp<'_>, event: EventKind, seen: SeenConnect, outcome: Outcome) -> Record {
    Record {
        late: false,
        schema: SCHEMA,
        ts: stamp.ts,
        run: stamp.run.to_owned(),
        seq: stamp.seq,
        mode: stamp.mode,
        event,
        msg_version: seen.msg_version,
        actor: seen.actor,
        target: Target::Socket {
            path: seen.path,
            alias_of: seen.alias_of,
        },
        parent_token: seen.parent_token,
        responsible_token: seen.responsible_token,
        agent: outcome.agent,
        marker: None,
        would: outcome.would,
        sent: outcome.sent,
        cache: CACHE,
        credential_env: Vec::new(),
        tripwire: Vec::new(),
        npm_lifecycle_event: None,
        build_env: None,
        args: Vec::new(),
        rule: outcome.rule.map(str::to_owned),
        guard: outcome.guard,
        latency_us: outcome.latency_us,
        case: None,
        canary: None,
        mach_time: stamp.mach_time,
        project: None,
        claimed_package: None,
        wrote: false,
        trunc: false,
    }
}

/// Which connects reach the decision log: every connect to an agent socket
/// or a protected file, by anyone, and every connect by a process in an
/// agent session, so the ordinary sockets an agent uses show as allowed.
pub fn logs_connect(agent: Option<&AgentTag>, rule: Option<&str>) -> bool {
    rule.is_some() || agent.is_some()
}

/// The line printed for a logged open: pid, the process, its tag, the
/// answer, the rule and the file.
pub fn open_line(pid: u32, actor: &str, agent: Option<&AgentTag>, sent: Answer, rule: Option<&str>, path: &str) -> String {
    decision_line("open", pid, actor, agent, sent, rule, path)
}

/// The line printed for a logged connect, as for an open.
pub fn connect_line(pid: u32, actor: &str, agent: Option<&AgentTag>, sent: Answer, rule: Option<&str>, path: &str) -> String {
    decision_line("connect", pid, actor, agent, sent, rule, path)
}

/// The verb a logged link, rename, clone or exchange is printed with.
pub fn move_verb(event: EventKind) -> &'static str {
    match event {
        EventKind::AuthLink => "link",
        EventKind::AuthRename => "rename",
        EventKind::AuthClone => "clone",
        EventKind::AuthExchangedata => "exchangedata",
        _ => "move",
    }
}

/// The verb a logged change to one file is printed with.
pub fn change_verb(event: EventKind) -> &'static str {
    match event {
        EventKind::AuthCreate => "create",
        EventKind::AuthTruncate => "truncate",
        EventKind::AuthCopyfile => "copyfile",
        EventKind::AuthUnlink => "unlink",
        EventKind::AuthOpen => "open",
        EventKind::AuthMount => "mount",
        EventKind::AuthRemount => "remount",
        EventKind::AuthUipcBind => "bind",
        _ => "change",
    }
}

/// The line printed for a logged decision: pid, the process, its tag, the
/// verb, the answer, the rule and what it acted on.
pub fn decision_line(
    verb: &str,
    pid: u32,
    actor: &str,
    agent: Option<&AgentTag>,
    sent: Answer,
    rule: Option<&str>,
    path: &str,
) -> String {
    let tag = agent.map_or_else(|| "-".to_owned(), |t| format!("{}:{}", kind_name(t.kind), t.session));
    let answer = match sent {
        Answer::Allow => "allow",
        Answer::Deny => "DENY",
    };
    format!("{pid} {actor} {tag} {verb} {answer} {} {path}", rule.unwrap_or("-"))
}

/// A process as the decision log records it.
pub fn process_info(
    token: ProcessToken,
    path: String,
    signing_id: Option<String>,
    team_id: Option<String>,
) -> ProcessInfo {
    ProcessInfo {
        pid: token.key.pid,
        token,
        path,
        signing_id,
        team_id,
        code: None,
    }
}

/// The rest of a process's code identity, as the decision log records it.
pub fn code_info(cdhash: &[u8; 20], platform: bool, cs_flags: u32) -> CodeInfo {
    CodeInfo {
        cdhash: policy::cdhash_hex(cdhash),
        platform,
        cs_flags,
    }
}

/// Endpoint Security strings are bytes. Keep them readable rather than fail
/// on the odd non-UTF-8 path.
pub fn lossy(s: &OsStr) -> String {
    s.to_string_lossy().into_owned()
}

/// The most bytes of one free-text string a record or block keeps.
pub const MAX_TEXT: usize = 1024;
/// The most arguments a record keeps, and their most bytes in all.
pub const MAX_ARGS: usize = 32;
pub const MAX_ARGS_BYTES: usize = 4 * MAX_TEXT;

/// `s` cut to at most `max` bytes, on a character boundary.
pub fn cap_text(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// Whether an exec refused under R-021 was osascript's script text drawing a
/// window that hides what is typed or asks for administrator privileges, from
/// a session whose AppleScript is not refused outright: the one refusal under
/// that rule whose arguments a record keeps, since the script shows the
/// prompt, with a password or a prefilled answer in it left out ([`kept_args`])
/// and a typed answer never in it.
fn asked_in_a_window(program: &ProcessInfo, args: &[String], agent: Option<&AgentTag>) -> bool {
    let platform = program.code.as_ref().is_some_and(|c| c.platform);
    policy::outside::asker(&program.path, program.signing_id.as_deref(), platform) == Some(policy::outside::Asker::Osascript)
        && agent.is_some_and(|t| !t.profile().osascript_refused)
        && policy::prompt::asks_in_a_window(args)
}

/// Whether a run refused or told under R-037 is one whose arguments a record
/// keeps: those of every program of the settings table, which name the verb
/// and the disk or variable it was given, with the secrets the few that take
/// one on the command line are given left out ([`kept_args`]), but not
/// security's, as R-021's and R-020's runs of it keep none.
fn changes_settings(program: &ProcessInfo) -> bool {
    let platform = program.code.as_ref().is_some_and(|c| c.platform);
    crate::settings::tool(&program.path, program.signing_id.as_deref(), platform).is_some()
}

/// What a record keeps in place of a secret left out.
const REDACTED: &str = "[redacted]";
/// What a record puts before an argument whose value it keeps though a
/// credential's name is on it, since the value could be a command or a path.
const KEPT: &str = "[kept: not a secret's shape] ";

/// Programs whose `-p` takes a password as the next argument.
const P_PASSWORD: [&str; 4] = ["mongo", "mongosh", "security", "sshpass"];

/// How an argument holds a secret the argument before it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    Whole,
    /// What follows its first `:`, as in curl's `-u user:password`.
    AfterColon,
}

/// An exec's arguments, argv[0] first, as a record keeps them: as the
/// evidence of what the run did, but for the secrets in shapes no command or
/// path fits, which are left out from the whole of what was read, and then
/// cut to the record's bound ([`marked_cuts`]), so that no secret that
/// crosses the cut is left in part. diskutil's and hdiutil's passphrases are
/// left out; then from every argument a URL's password and a token
/// ([`without_shaped_secrets`]); then a value a credential's name gives
/// ([`held`], [`setting_value`]), unless it could be more than a secret
/// ([`without_value`]). defaults' domain is taken as given, as the file its
/// block names, with only those shapes left out. The decision was made on the
/// arguments as read, never on these.
pub fn kept_args(program: &ProcessInfo, mut args: Vec<String>) -> Vec<String> {
    let (path, id, platform) = (program.path.as_str(), program.signing_id.as_deref(), program.code.as_ref().is_some_and(|c| c.platform));
    let osascript = policy::outside::asker(path, id, platform) == Some(policy::outside::Asker::Osascript);
    if !osascript {
        // One more than a record keeps, so that it can say it dropped some.
        args.truncate(MAX_ARGS + 1);
    }
    if matches!(policy::mount::mounter(path, id, platform), Some(policy::mount::Mounter::Diskutil | policy::mount::Mounter::Hdiutil)) {
        without_passphrases(&mut args);
    }
    if osascript {
        args = policy::prompt::vocabulary_args(&args);
    }
    if let Some(tool) = crate::settings::tool(path, id, platform) {
        without_settings_secrets(tool, program, &mut args);
    }
    let launchctl = policy::tamper::program(path, id, platform) == Some(policy::tamper::Program::Launchctl);
    let domain = crate::prefs::runs_defaults(path, id, platform).then(|| crate::prefs::domain_at(&args)).flatten();
    let held = held(&args, launchctl);
    for (i, a) in args.iter_mut().enumerate() {
        without_shaped_secrets(a);
        if Some(i) == domain {
            continue;
        }
        let from = match held[i] {
            Some(Held::Whole) => Some(0),
            Some(Held::AfterColon) => a.find(':').map(|c| c + 1),
            None => setting_value(a),
        };
        if let Some(from) = from {
            without_value(a, from);
        }
    }
    marked_cuts(&args)
}

/// The arguments a record is built from: the exec's as the decision read them,
/// every one whole to the bound of that read, never a cut of them, so that
/// what the record keeps and what the decision judged are one text.
pub fn exec_args(read: Vec<String>) -> Vec<String> {
    read
}

/// What a record puts at the end of an argument it cut, and, as an argument of
/// its own, after the last it kept when it dropped more. A session can write
/// the same words in an argument of its own, and an argument that the
/// record's own prefix on a value under a credential's name pushes past the
/// bound is marked cut though it was whole: neither is told from a real one.
const CUT_ARGUMENT: &str = " [argument cut]";
const CUT_ARGUMENTS: &str = "[more arguments cut]";

/// Whether `c` ends a word for a cut: white space and the marks that stand
/// between a name and its value, or between the parts of a URL or a header.
fn delimiter(c: char) -> bool {
    c.is_whitespace() || "=:,;/@&?#()[]{}<>|\"'`\\".contains(c)
}

/// `a` cut to at most `max` bytes, on a character boundary and, where the
/// cut falls inside a word, back to the end of the word before it, so that a
/// cut never leaves half of a token or of a password whatever its shape. A
/// word with no delimiter before the cut is left out whole.
fn cut_whole_words(a: &str, max: usize) -> &str {
    if a.len() <= max {
        return a;
    }
    let mut end = max;
    while !a.is_char_boundary(end) {
        end -= 1;
    }
    let inside = !a[..end].chars().next_back().is_none_or(delimiter) && !a[end..].chars().next().is_none_or(delimiter);
    if !inside {
        return &a[..end];
    }
    match a[..end].char_indices().rev().find(|&(_, c)| delimiter(c)) {
        Some((i, c)) => &a[..i + c.len_utf8()],
        None => "",
    }
}

/// The first `most` of `args` kept within `budget` bytes in all, each at most
/// [`MAX_TEXT`] including its note; an argument that is as long as the bound or
/// longer is cut, back to the end of a word, and says so. Whether any were
/// dropped.
fn fit(args: &[String], most: usize, budget: usize) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    let mut left = budget;
    for a in args.iter().take(most) {
        let room = MAX_TEXT.min(left);
        if a.len() >= MAX_TEXT || a.len() > room {
            if room <= CUT_ARGUMENT.len() {
                break;
            }
            let mut kept = cut_whole_words(a, room - CUT_ARGUMENT.len()).to_owned();
            kept.push_str(CUT_ARGUMENT);
            left -= kept.len();
            out.push(kept);
        } else {
            left -= a.len();
            out.push(a.clone());
        }
    }
    let dropped = out.len() < args.len();
    (out, dropped)
}

/// `args` as a record keeps them: at most [`MAX_ARGS`] of them, [`MAX_ARGS_BYTES`]
/// in all, notes included, each at most [`MAX_TEXT`], saying where it cut an
/// argument or dropped more, as one more argument at the end that is counted
/// in the bound.
fn marked_cuts(args: &[String]) -> Vec<String> {
    let (out, dropped) = fit(args, MAX_ARGS, MAX_ARGS_BYTES);
    if !dropped {
        return out;
    }
    let (mut out, _) = fit(args, MAX_ARGS - 1, MAX_ARGS_BYTES - CUT_ARGUMENTS.len());
    out.push(CUT_ARGUMENTS.to_owned());
    out
}

/// Which arguments hold a secret the argument before names: the one after
/// `--password` or `-password`, after `-p` given to a program in
/// [`P_PASSWORD`], or after curl's `-u` or `--user`; and the value
/// launchctl's `setenv` gives a credential's name.
fn held(args: &[String], launchctl: bool) -> Vec<Option<Held>> {
    let mut held = vec![None; args.len()];
    let mut program = "";
    for (i, a) in args.iter().enumerate() {
        let base = a.rsplit('/').next().unwrap_or_default();
        if i == 0 || base == "curl" || P_PASSWORD.contains(&base) {
            program = base;
            continue;
        }
        let password = a.strip_prefix("--").or_else(|| a.strip_prefix('-')).is_some_and(|n| n.eq_ignore_ascii_case("password"));
        let names = match a.as_str() {
            "-p" if P_PASSWORD.contains(&program) => Some(Held::Whole),
            "-u" | "--user" if program == "curl" => Some(Held::AfterColon),
            _ if password => Some(Held::Whole),
            _ => None,
        };
        if let (Some(h), Some(next)) = (names, held.get_mut(i + 1)) {
            *next = Some(h);
        }
    }
    if launchctl && args.get(1).is_some_and(|s| s.eq_ignore_ascii_case("setenv")) {
        for i in (2..args.len().saturating_sub(1)).step_by(2) {
            if launcher::is_credential(&args[i]) {
                held[i + 1] = Some(Held::Whole);
            }
        }
    }
    held
}

/// Where the value starts in a setting, `NAME=value` or `--name=value`,
/// whose name `launcher::is_credential` takes for a credential's.
fn setting_value(a: &str) -> Option<usize> {
    let (name, _) = a.split_once('=')?;
    let bare = name.trim_start_matches('-').replace('-', "_");
    let named = !bare.is_empty() && bare.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    (named && launcher::is_credential(&bare)).then_some(name.len() + 1)
}

/// `a`'s value from byte `from` left out when a secret is all it can be;
/// else kept, with [`KEPT`] before the argument, so that no command or path
/// hides behind a credential's name.
fn without_value(a: &mut String, from: usize) {
    match &a[from..] {
        "" => {}
        v if secret_shaped(v) => a.replace_range(from.., REDACTED),
        _ => a.insert_str(0, KEPT),
    }
}

/// Whether `v` can be a secret and nothing a shell or a program would run
/// or open: no whitespace, no character a shell acts on, and no `/`.
fn secret_shaped(v: &str) -> bool {
    !v.chars().any(|c| c.is_whitespace() || "/|&;<>()$`\\\"'".contains(c))
}

/// The arguments of a program of the settings table, argv[0] first, with the
/// secret a few take on the command line left out, each by its place in the
/// usage `networksetup -printcommands` and `man profiles.old` give: `newfs_apfs`'s
/// `-S` encryption password; networksetup's wireless, TLS identity, proxy and
/// PPPoE passwords; and the password `profiles` is given, `-password` with its
/// value, whole, and the old `-z`. A value is left out whole whatever its shape.
/// diskutil's passphrases are left out by [`without_passphrases`].
fn without_settings_secrets(tool: crate::settings::Tool, program: &ProcessInfo, args: &mut [String]) {
    use crate::settings::Tool;
    match tool {
        Tool::Newfs => {
            // newfs_apfs's options that take a value, from its usage: a volume
            // name can be `-S`, which is no password option there. Another
            // newfs program is read for `-S` alone.
            let apfs = program.path.rsplit('/').next() == Some("newfs_apfs") || program.signing_id.as_deref() == Some("com.apple.newfs_apfs");
            let values = if apfs { NEWFS_APFS_VALUES } else { "S" };
            let mut i = 1;
            while i < args.len() {
                let cluster = args[i].strip_prefix('-').filter(|c| !c.is_empty() && !c.starts_with('-')).map(str::to_owned);
                i += 1;
                let Some((at, c)) = cluster.as_deref().and_then(|c| c.char_indices().find(|(_, c)| values.contains(*c))) else {
                    continue;
                };
                let attached = 1 + at + c.len_utf8();
                if attached < args[i - 1].len() {
                    if c == 'S' {
                        args[i - 1].replace_range(attached.., REDACTED);
                    }
                } else if let Some(next) = args.get_mut(i) {
                    if c == 'S' {
                        *next = REDACTED.to_owned();
                    }
                    i += 1;
                }
            }
        }
        Tool::Networksetup => {
            let option = args.get(1).map(|a| a.to_ascii_lowercase()).unwrap_or_default();
            let at = match option.as_str() {
                "-setpppoepassword" => 3,
                "-setairportnetwork" | "-settlsidentityonsystemprofile" | "-settlsidentityonuserprofile" => 4,
                "-createpppoeservice" => 5,
                "-addpreferredwirelessnetworkatindex" => 6,
                o if o.starts_with("-set") && o.ends_with("proxy") => 7,
                _ => return,
            };
            if let Some(a) = args.get_mut(at) {
                *a = REDACTED.to_owned();
            }
        }
        Tool::Profiles => {
            let mut i = 1;
            while i < args.len() {
                let given = args[i].clone();
                i += 1;
                let Some(flag) = given.strip_prefix('-') else {
                    continue;
                };
                let name = flag.trim_start_matches('-').split('=').next().unwrap_or_default().to_ascii_lowercase();
                // Where its value starts in the same argument, if it is given there:
                // the password option's, or the older `-z`, in either form, the
                // first option of a cluster that takes a value taking the rest.
                let attached = if name == "password" {
                    Some(given.find('=').map_or(given.len(), |at| at + 1))
                } else if !given.starts_with("--") && !flag.contains('=') {
                    flag.char_indices().find(|(_, c)| policy::settings::PROFILES_OLD_VALUES.contains(*c)).filter(|(_, c)| *c == 'z').map(|(at, c)| 1 + at + c.len_utf8())
                } else {
                    None
                };
                match attached {
                    Some(from) if from < given.len() => args[i - 1].replace_range(from.., REDACTED),
                    Some(_) => {
                        if let Some(next) = args.get_mut(i) {
                            *next = REDACTED.to_owned();
                            i += 1;
                        }
                    }
                    None => {}
                }
            }
        }
        // The secrets of a VPN it starts: `--nc start NAME --password X`.
        Tool::Further(f) if f.name() == "scutil" => {
            let mut i = 1;
            while i < args.len() {
                let name = args[i].split('=').next().unwrap_or_default().trim_start_matches('-').to_ascii_lowercase();
                let secret = args[i].starts_with('-') && !name.is_empty() && ["password", "secret"].iter().any(|s| s.starts_with(&name));
                let attached = args[i].find('=');
                i += 1;
                match (secret, attached) {
                    (true, Some(at)) => args[i - 1].replace_range(at + 1.., REDACTED),
                    (true, None) => {
                        if let Some(next) = args.get_mut(i) {
                            *next = REDACTED.to_owned();
                            i += 1;
                        }
                    }
                    (false, _) => {}
                }
            }
        }
        // The one other of the table that takes a password on its command line.
        Tool::Further(f) if f.name() == "bputil" => {
            let mut i = 1;
            while i < args.len() {
                let a = args[i].clone();
                i += 1;
                let attached = if a.starts_with("--password") {
                    Some(a.find('=').map_or(a.len(), |at| at + 1))
                } else if a.starts_with("--") {
                    None
                } else {
                    // The first option of a cluster that takes a value takes the rest.
                    a.strip_prefix('-').and_then(|c| c.char_indices().find(|(_, c)| "upv".contains(*c))).filter(|(_, c)| *c == 'p').map(|(at, _)| at + 2)
                };
                match attached {
                    Some(from) if from < a.len() => args[i - 1].replace_range(from.., REDACTED),
                    Some(_) => {
                        if let Some(next) = args.get_mut(i) {
                            *next = REDACTED.to_owned();
                            i += 1;
                        }
                    }
                    None => {}
                }
            }
        }
        _ => {}
    }
}

/// The options of `newfs_apfs` that take a value, from its usage: the mount
/// options, block size, volume size, reserve and quota, volume name, user and
/// group, role and the password.
const NEWFS_APFS_VALUES: &str = "obsrqvUGRS";

/// diskutil's or hdiutil's arguments, argv[0] first, with every passphrase
/// given on the command line left out: the value of each option whose name
/// holds `pass` (`-passphrase`, `-newPassphrase`, hdiutil's `-oldpass`), in
/// any case, with one or two dashes, separate or joined after `=`. One that
/// reads it from standard input or asks for it takes no value, so the
/// argument after it is left out only when that is no option.
fn without_passphrases(args: &mut [String]) {
    let mut i = 1;
    while i < args.len() {
        let a = &args[i];
        let flag = a.strip_prefix("--").or_else(|| a.strip_prefix('-')).unwrap_or_default();
        let name = flag.split('=').next().unwrap_or_default().to_ascii_lowercase();
        let joined = flag.find('=').map(|at| a.len() - flag.len() + at + 1);
        i += 1;
        if !name.contains("pass") {
            continue;
        }
        if let Some(at) = joined {
            args[i - 1].replace_range(at.., REDACTED);
            continue;
        }
        let asks = name.contains("stdin") || name == "agentpass" || name == "passprompt";
        if args.get(i).is_some_and(|next| !asks || !next.starts_with('-')) {
            args[i] = REDACTED.to_owned();
            i += 1;
        }
    }
}

/// `a` with each URL's password ([`url_passwords`]), then each token
/// ([`tokens`]), left out: each is found by one pass and left out by one more.
fn without_shaped_secrets(a: &mut String) {
    let urls = url_passwords(a, &path_marks(a));
    if !urls.is_empty() {
        *a = replaced(a, &urls);
    }
    let found = tokens(a, &path_marks(a));
    if !found.is_empty() {
        *a = replaced(a, &found);
    }
}

/// `a` with each of `ranges`, in order and apart, put in place of by
/// [`REDACTED`], in one copy.
fn replaced(a: &str, ranges: &[std::ops::Range<usize>]) -> String {
    work(Helper::Replaced, a.len());
    let mut out = String::with_capacity(a.len());
    let mut at = 0;
    for r in ranges {
        out.push_str(&a[at..r.start]);
        out.push_str(REDACTED);
        at = r.end;
    }
    out.push_str(&a[at..]);
    out
}

/// The helpers of the shape redaction, which the tests count the work of.
#[derive(Clone, Copy, Debug)]
enum Helper {
    Marks,
    Urls,
    Tokens,
    Replaced,
}

#[cfg(test)]
thread_local! {
    /// The work units each helper has done on this thread: a character looked at, a
    /// byte scanned, a byte copied. A test holds them to a count in place of a clock.
    static WORK: std::cell::Cell<[usize; 4]> = const { std::cell::Cell::new([0; 4]) };
    /// The most work each helper may do on this thread before it is stopped.
    static LIMIT: std::cell::Cell<[usize; 4]> = const { std::cell::Cell::new([usize::MAX; 4]) };
}

/// Counts `units` of work done by `helper`, in a test, stopping it past the
/// limit the test set, and does nothing otherwise.
fn work(helper: Helper, units: usize) {
    #[cfg(test)]
    {
        let mut done = WORK.with(std::cell::Cell::get);
        done[helper as usize] += units;
        WORK.with(|w| w.set(done));
        let limit = LIMIT.with(std::cell::Cell::get)[helper as usize];
        assert!(done[helper as usize] <= limit, "{helper:?} did {} units, past its limit of {limit}", done[helper as usize]);
    }
    #[cfg(not(test))]
    let _ = (helper, units);
}

/// For each byte offset `at` of `a`, whether what lies before it in its word
/// is part of a path: the word, back to the last whitespace, holds a `/` that
/// is neither a URL's `://` nor a `//` the word starts with. A character's
/// bytes all have its answer. One pass, whatever `a` is.
fn path_marks(a: &str) -> Vec<bool> {
    let mut marks = vec![false; a.len() + 1];
    let (mut slashes, mut k) = (0usize, 0usize);
    let (mut p1, mut p2): (Option<char>, Option<char>) = (None, None);
    for (i, c) in a.char_indices() {
        work(Helper::Marks, c.len_utf8());
        marks[i..i + c.len_utf8()].fill(slashes > 0);
        if c.is_whitespace() {
            (slashes, k, p1, p2) = (0, 0, None, None);
            continue;
        }
        if c == '/' {
            match (k, p1, p2) {
                // The `//` a word starts with is no path.
                (1, Some('/'), _) => slashes -= 1,
                // The `//` after `:/` ends a scheme's, so the `/` before it was none.
                (_, Some('/'), Some(':')) => slashes -= 1,
                _ => slashes += 1,
            }
        }
        (p2, p1) = (p1, Some(c));
        k += 1;
    }
    marks[a.len()] = slashes > 0;
    marks
}

/// Where each URL's password lies in `a`: in the authority after a
/// `scheme://` that is no part of a path, or after `//` at `a`'s start as
/// smbfs's go, from the first `:` of the user information to the
/// authority's last `@`. Only when a host follows that `@` ([`is_host`]),
/// and the password is a secret's shape alone ([`secret_shaped`]).
fn url_passwords(a: &str, path: &[bool]) -> Vec<std::ops::Range<usize>> {
    let b = a.as_bytes();
    let schemed = |colon: usize| {
        let start = b[..colon].iter().rposition(|c| !(c.is_ascii_alphanumeric() || b"+-.".contains(c))).map_or(0, |p| p + 1);
        work(Helper::Urls, colon - start);
        start < colon && b[start].is_ascii_alphabetic() && !path[start]
    };
    work(Helper::Urls, a.len());
    a.match_indices("//")
        .filter(|&(at, _)| at == 0 || (b[at - 1] == b':' && schemed(at - 1)))
        .filter_map(|(at, _)| {
            let from = at + 2;
            let rest = &a[from..];
            let end = rest.find(|c: char| matches!(c, '/' | '?' | '#' | '"' | '\'') || c.is_whitespace()).unwrap_or(rest.len());
            work(Helper::Urls, end);
            let (user, host) = rest[..end].rsplit_once('@')?;
            let colon = user.find(':')?;
            let password = &user[colon + 1..];
            (!password.is_empty() && secret_shaped(password) && is_host(host)).then(|| from + colon + 1..from + user.len())
        })
        .collect()
}

/// Whether `h` reads as a URL's host, with a port or without: a name of
/// letters, digits, `-`, `_` and `.` that starts with a letter or digit, or
/// an IPv6 address in brackets.
fn is_host(h: &str) -> bool {
    let name = match h.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|c| c.is_ascii_digit()) => name,
        _ => h,
    };
    match name.strip_prefix('[').and_then(|n| n.strip_suffix(']')) {
        Some(v6) => !v6.is_empty() && v6.bytes().all(|c| c.is_ascii_hexdigit() || b":.".contains(&c)),
        None => name.bytes().next().is_some_and(|c| c.is_ascii_alphanumeric()) && name.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)),
    }
}

/// A token's prefix, the fewest and the most characters after it, and which
/// characters those may be.
type TokenShape = (&'static str, usize, usize, fn(&u8) -> bool);

/// Token formats, each a fixed prefix and a body of its own characters and
/// length, as public secret scanners match them: AWS's key IDs, GitHub's
/// classic and fine-grained tokens, GitLab's, npm's, Stripe's, SendGrid's,
/// Slack's bot tokens, OpenAI's, Anthropic's and Docker Hub's.
const TOKENS: [TokenShape; 12] = [
    ("AKIA", 16, 16, |c| c.is_ascii_uppercase() || c.is_ascii_digit()),
    ("ASIA", 16, 16, |c| c.is_ascii_uppercase() || c.is_ascii_digit()),
    ("ghp_", 36, 36, u8::is_ascii_alphanumeric),
    ("github_pat_", 82, 82, |c| c.is_ascii_alphanumeric() || *c == b'_'),
    ("glpat-", 20, 64, |c| c.is_ascii_alphanumeric() || b"-_".contains(c)),
    ("npm_", 36, 36, u8::is_ascii_alphanumeric),
    ("sk_live_", 10, 99, u8::is_ascii_alphanumeric),
    ("SG.", 60, 75, |c| c.is_ascii_alphanumeric() || b"-_.".contains(c)),
    ("xoxb-", 20, 100, |c| c.is_ascii_alphanumeric() || *c == b'-'),
    ("sk-proj-", 40, 200, |c| c.is_ascii_alphanumeric() || b"-_".contains(c)),
    ("sk-ant-", 40, 200, |c| c.is_ascii_alphanumeric() || b"-_".contains(c)),
    ("dckr_pat_", 20, 64, |c| c.is_ascii_alphanumeric() || b"-_".contains(c)),
];

/// Where each token in `a` lies after its prefix: a body of its format's
/// characters and length, joined to no word or path on either side and no
/// part of a path (`path`, from [`path_marks`]).
fn tokens(a: &str, path: &[bool]) -> Vec<std::ops::Range<usize>> {
    let b = a.as_bytes();
    let joins = |c: &u8| c.is_ascii_alphanumeric() || b"_-./".contains(c);
    let mut found = Vec::new();
    let mut i = 0;
    while i < b.len() {
        work(Helper::Tokens, 1);
        let at = |&(prefix, fewest, most, takes): &TokenShape| {
            let body = i + prefix.len();
            b[i..].starts_with(prefix.as_bytes()).then_some(())?;
            let end = body + b[body..].iter().take_while(|&c| takes(c)).count();
            work(Helper::Tokens, end - body);
            // A `.` ends one unless a file's extension follows.
            let ends = match b.get(end) {
                Some(b'.') => !b.get(end + 1).is_some_and(u8::is_ascii_alphanumeric),
                next => !next.is_some_and(joins),
            };
            ((fewest..=most).contains(&(end - body)) && ends).then_some(body..end)
        };
        let starts = i == 0 || b[i - 1] == b'/' || !joins(&b[i - 1]);
        match starts.then(|| TOKENS.iter().find_map(at)).flatten().filter(|_| !path[i]) {
            Some(r) => {
                i = r.end;
                found.push(r);
            }
            None => i += 1,
        }
    }
    found
}

/// An exec's arguments as a record keeps them: the first [`MAX_ARGS`], each
/// cut to [`MAX_TEXT`] bytes, until [`MAX_ARGS_BYTES`] are kept. A refused
/// launchctl's arguments can run to a megabyte, and every copy of them, in
/// the log, the feed and its watchers' queues, is kept for a while. The
/// bound a read of the arguments is held to in the tests; a record is made by
/// [`marked_cuts`], which keeps the same and says where it cut.
#[cfg(test)]
pub fn capped_args(args: Vec<String>) -> Vec<String> {
    let mut left = MAX_ARGS_BYTES;
    let mut out = Vec::new();
    for a in args.into_iter().take(MAX_ARGS) {
        if left == 0 {
            break;
        }
        let a = cap_text(a, MAX_TEXT.min(left));
        left -= a.len();
        out.push(a);
    }
    out
}

/// `s` as text cut to at most `max` bytes, as `cap_text(lossy(s), max)`
/// gives it, without copying more of `s` than that needs: an argument can
/// run to `ARG_MAX`. A character starts within four bytes of where it ends,
/// so the first `max + 4` bytes decide the first `max` of the text.
pub fn read_text(s: &OsStr, max: usize) -> (String, bool) {
    let bytes = s.as_encoded_bytes();
    let read = &bytes[..bytes.len().min(max.saturating_add(4))];
    let text = String::from_utf8_lossy(read).into_owned();
    let cut = read.len() < bytes.len() || text.len() > max;
    (cap_text(text, max), cut)
}

/// What an exec's arguments are read to, for the programs whose decision turns
/// on all of them: their bytes in all, which is the kernel's own limit on an
/// exec's arguments and environment together (`ARG_MAX`, 1 MiB; the kernel
/// has no limit on their number), and a count the daemon keeps as its own,
/// defensive bound on what it allocates. A run cut at either is refused, not
/// let through, so neither can be used to hide an argument.
pub const WIDE_ARGS: usize = 65_536;
pub const WIDE_ARGS_BYTES: usize = 1 << 20;

/// An exec's arguments, read as a record keeps them ([`capped_args`]) and
/// no further.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Args {
    pub kept: Vec<String>,
    /// Every argument was read, and none was cut.
    pub whole: bool,
}

/// Read an exec's arguments, argv[0] first, up to [`MAX_ARGS`] of them and
/// [`MAX_ARGS_BYTES`] in all, each cut to [`MAX_TEXT`] bytes: what
/// [`capped_args`] keeps of them, and whether that is all of them.
pub fn read_args<'a>(args: impl IntoIterator<Item = &'a OsStr>) -> Args {
    read_args_within(args, (MAX_ARGS, MAX_ARGS_BYTES, MAX_TEXT), false)
}

/// [`read_args`] for the programs whose decision turns on every argument,
/// osascript's script text and the settings programs' options: up to
/// [`WIDE_ARGS`] of them, and [`WIDE_ARGS_BYTES`] in all, so that an argument
/// past a record's own bound is read, and the record keeps what it always
/// kept of them ([`capped_args`]).
pub fn read_args_wide<'a>(args: impl IntoIterator<Item = &'a OsStr>) -> Args {
    read_args_within(args, (WIDE_ARGS, WIDE_ARGS_BYTES, WIDE_ARGS_BYTES), true)
}

/// The most bytes of an exec's arguments that what its command does is judged by
/// (`policy::commands`), as many as are looked through for a decoy's secret: it
/// is done on the worker that answers, after this exec's answer and before the
/// next event's.
pub const COMMAND_ARGS_BYTES: usize = 64 * 1024;

/// The arguments what a command does is judged by.
pub fn read_args_command<'a>(args: impl IntoIterator<Item = &'a OsStr>) -> Args {
    read_args_within(args, (policy::commands::MAX_COUNT, COMMAND_ARGS_BYTES, COMMAND_ARGS_BYTES), true)
}

/// [`read_args_wide`] if `wide`, else [`read_args`].
pub fn read_args_for<'a>(args: impl IntoIterator<Item = &'a OsStr>, wide: bool) -> Args {
    if wide { read_args_wide(args) } else { read_args(args) }
}

/// The first `most` of `args`, `bytes` in all and each cut to `each` bytes,
/// counted as the text they are kept as, or as the bytes the process was given
/// if `raw`, which is how a bound of the kernel's is told: a byte that is not
/// UTF-8 is three bytes of text, and must not use up three bytes of the bound.
fn read_args_within<'a>(args: impl IntoIterator<Item = &'a OsStr>, (most, bytes, each): (usize, usize, usize), raw: bool) -> Args {
    let mut left = bytes;
    let mut kept = Vec::new();
    let mut whole = true;
    for a in args {
        if kept.len() == most || left == 0 {
            whole = false;
            break;
        }
        let (text, cut, used) = match raw {
            true => read_raw(a, each.min(left)),
            false => {
                let (text, cut) = read_text(a, each.min(left));
                let used = text.len();
                (text, cut, used)
            }
        };
        whole &= !cut;
        left -= used;
        kept.push(text);
    }
    Args { kept, whole }
}

/// The first `max` bytes of `s` as text, whatever length that makes, whether
/// any were left out, and how many bytes were read.
fn read_raw(s: &OsStr, max: usize) -> (String, bool, usize) {
    let bytes = s.as_encoded_bytes();
    let read = &bytes[..bytes.len().min(max)];
    (String::from_utf8_lossy(read).into_owned(), read.len() < bytes.len(), read.len())
}

/// An unsigned process has an empty signing id and team id; record none.
pub fn optional(s: &OsStr) -> Option<String> {
    (!s.is_empty()).then(|| lossy(s))
}

/// `npm_lifecycle_event`'s value in an exec's environment, if it is set and
/// short enough to be an event name. npm sets it for every script it runs;
/// `lineage` decides which events are install scripts.
pub fn npm_lifecycle_event<'a>(entries: impl IntoIterator<Item = &'a OsStr>) -> Option<String> {
    const NAME: &[u8] = b"npm_lifecycle_event=";
    entries.into_iter().find_map(|entry| {
        let value = entry.as_encoded_bytes().strip_prefix(NAME)?;
        (value.len() <= 64).then(|| String::from_utf8_lossy(value).into_owned())
    })
}

/// Whether an environment sets one of the dynamic linker's variables that
/// can load other code (`lineage::LOADING_DYLD_VARIABLES`), to anything
/// (`lineage::Exec::dyld_env`). Only each entry's name is read.
pub fn dyld_env<'a>(entries: impl IntoIterator<Item = &'a OsStr>) -> bool {
    entries.into_iter().any(|entry| {
        let bytes = entry.as_encoded_bytes();
        let name = bytes.split(|&b| b == b'=').next().unwrap_or(bytes);
        lineage::LOADING_DYLD_VARIABLES.iter().any(|v| v.as_bytes() == name)
    })
}

/// The names of the credential variables among an environment's
/// `NAME=value` entries, as `guard-launch` judges them
/// (`launcher::is_credential`), sorted and without repeats. A value never
/// leaves this function, so it can never reach the decision log.
pub fn credential_names<'a>(entries: impl IntoIterator<Item = &'a OsStr>) -> Vec<String> {
    let mut names: Vec<String> = entries
        .into_iter()
        .filter_map(|entry| {
            let text = entry.to_string_lossy();
            let name = text.split_once('=').map_or(&*text, |(name, _)| name);
            launcher::is_credential(name).then(|| name.to_owned())
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

pub fn micros(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

/// The line printed for each exec: pid, path, and the agent tag or `-`.
pub fn human_line(pid: u32, path: &str, agent: Option<&AgentTag>) -> String {
    match agent {
        Some(t) => format!("{pid} {path} {}:{}", kind_name(t.kind), t.session),
        None => format!("{pid} {path} -"),
    }
}

/// An agent kind as `--root`, the configuration and the printed lines name
/// it.
pub fn kind_name(kind: AgentKind) -> &'static str {
    match kind {
        AgentKind::ClaudeCode => "claude_code",
        AgentKind::Codex => "codex",
        AgentKind::InstallScript => "install_script",
        AgentKind::SelfTest => "self_test",
        AgentKind::BuildScript => "build_script",
        AgentKind::GeminiCli => "gemini_cli",
        AgentKind::CopilotCli => "copilot_cli",
        AgentKind::OpenCode => "opencode",
        AgentKind::CursorAgent => "cursor_agent",
        AgentKind::Aider => "aider",
        AgentKind::KiroCli => "kiro_cli",
        AgentKind::Cline => "cline",
        AgentKind::OpenClaw => "openclaw",
        AgentKind::CiStep => "ci_step",
        AgentKind::Remote => "remote",
        AgentKind::Content => "content",
        AgentKind::Exposed => "exposed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    fn proc_at(pid: u32, ver: u32, path: &str) -> ProcessInfo {
        process_info(
            ProcessToken::for_test(pid, ver),
            path.into(),
            Some("com.example".into()),
            None,
        )
    }

    fn tag() -> AgentTag {
        AgentTag {
            kind: AgentKind::ClaudeCode,
            session: "200.2".into(),
            root_token: ProcessToken::for_test(200, 2),
            outer: None,
        }
    }

    fn stamp(mode: Mode) -> Stamp<'static> {
        Stamp {
            run: "r1",
            mode,
            seq: 41,
            ts: "2026-11-14T10:00:00.000001Z".into(),
            mach_time: None,
        }
    }

    #[test]
    fn an_events_mach_time_is_kept_at_level_all_alone() {
        assert_eq!(mach_time_at(LogLevel::All, 987_654_321), Some(987_654_321));
        assert_eq!(mach_time_at(LogLevel::Sessions, 987_654_321), None);
        assert_eq!(mach_time_at(LogLevel::Decisions, 987_654_321), None);
    }

    /// Every builder copies the stamp's Mach time into its record.
    #[test]
    fn every_record_carries_its_stamps_mach_time() {
        let timed = || Stamp { mach_time: Some(5_000_001), ..stamp(Mode::Enforce) };
        let open = SeenOpen {
            msg_version: 8,
            actor: proc_at(400, 2, "/bin/cat"),
            path: "/Users/a/.aws/credentials".into(),
            alias_of: None,
            parent_token: None,
            responsible_token: None,
        };
        let connect = SeenConnect {
            msg_version: 8,
            actor: proc_at(400, 2, "/usr/bin/ssh"),
            path: "/private/tmp/s".into(),
            alias_of: None,
            parent_token: None,
            responsible_token: None,
        };
        let moved = SeenMove {
            event: EventKind::AuthRename,
            msg_version: 8,
            actor: proc_at(400, 2, "/bin/mv"),
            source: "/Users/a/x".into(),
            destination: "/Users/a/y".into(),
            folder: false,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination: false,
            parent_token: None,
            responsible_token: None,
        };
        let tampered = SeenTamper {
            event: EventKind::AuthOpen,
            msg_version: 8,
            actor: proc_at(400, 2, "/bin/cat"),
            target: Target::File { path: "/Library/LaunchDaemons/local.guard.guardd.plist".into(), alias_of: None },
            parent_token: None,
            responsible_token: None,
        };
        let records = [
            build(timed(), exec_seen(EventKind::AuthExec, "/bin/ls", &["ls"]), outcome(None, EventKind::AuthExec)),
            build_open(timed(), open.clone(), outcome(None, EventKind::AuthOpen)),
            build_file(timed(), EventKind::AuthUnlink, open.clone(), outcome(None, EventKind::AuthUnlink)),
            build_connect(timed(), connect.clone(), outcome(None, EventKind::AuthUipcConnect)),
            build_socket(timed(), EventKind::AuthUipcBind, connect, outcome(None, EventKind::AuthUipcBind)),
            build_move(timed(), moved, outcome(None, EventKind::AuthRename)),
            build_tamper(timed(), tampered, outcome(None, EventKind::AuthOpen)),
            build_login(timed(), login_seen(EventKind::NotifyOpensshLogin, true, Some(0)), 3),
        ];
        for r in &records {
            assert_eq!(r.mach_time, Some(5_000_001), "{:?}", r.event);
        }
        assert_eq!(build_open(stamp(Mode::Enforce), open, outcome(None, EventKind::AuthOpen)).mach_time, None);
    }

    fn exec_seen(event: EventKind, path: &str, args: &[&str]) -> Seen {
        Seen {
            event,
            msg_version: 8,
            actor: proc_at(400, 1, "/bin/bash"),
            target: proc_at(400, 2, path),
            parent_token: Some(ProcessToken::for_test(300, 2)),
            responsible_token: Some(ProcessToken::for_test(200, 2)),
            args: args.iter().map(|s| s.to_string()).collect(),
            credential_env: Vec::new(),
            npm_lifecycle_event: None,
            build_env: None,
        }
    }

    fn outcome(agent: Option<AgentTag>, event: EventKind) -> Outcome {
        let d = policy::decide(event, agent.as_ref());
        Outcome {
            agent,
            would: d.would,
            sent: Answer::Allow,
            rule: d.rule,
            guard: None,
            latency_us: 17,
        }
    }

    fn login_seen(event: EventKind, success: bool, result: Option<u32>) -> SeenLogin {
        SeenLogin {
            event,
            msg_version: 8,
            actor: proc_at(90, 1, "/usr/libexec/sshd-session"),
            parent_token: Some(ProcessToken::for_test(1, 1)),
            responsible_token: None,
            success,
            result,
            address_kind: 1,
            source: "192.168.64.1".into(),
            user: "visitor".into(),
            uid: success.then_some(503),
        }
    }

    /// Each SSH login is a told record with its source
    /// address and account, a refused one included, and the process the
    /// message names; every log level keeps it, and in either mode it is
    /// allowed, never refused.
    #[test]
    fn a_login_is_a_told_record_with_its_address_and_account() {
        for mode in [Mode::Enforce, Mode::Observe] {
            let refused = build_login(stamp(mode), login_seen(EventKind::NotifyOpensshLogin, false, Some(4)), 9);
            assert_eq!(refused.validate(), Ok(()));
            assert_eq!((refused.would, refused.sent, refused.rule.as_deref()), (Verdict::Log, Answer::Allow, Some("R-025")));
            assert_eq!(
                refused.target,
                Target::Login {
                    success: false,
                    result: "auth_fail_passwd".into(),
                    source: "192.168.64.1".into(),
                    source_kind: "ipv4".into(),
                    user: "visitor".into(),
                    uid: None,
                    service: None,
                    session: None,
                }
            );
            assert_eq!(refused.actor.path, "/usr/libexec/sshd-session");
            assert!(refused.agent.is_none(), "no session starts at a login");
            for level in [LogLevel::Decisions, LogLevel::Sessions, LogLevel::All] {
                assert!(level.keeps(&refused), "{level:?}");
            }
        }
        let ok = build_login(stamp(Mode::Enforce), login_seen(EventKind::NotifyOpensshLogin, true, Some(2)), 9);
        assert!(matches!(&ok.target, Target::Login { success: true, result, uid: Some(503), .. } if result == "auth_success"));
        let out = build_login(stamp(Mode::Enforce), login_seen(EventKind::NotifyOpensshLogout, true, None), 9);
        assert!(matches!(&out.target, Target::Login { result, .. } if result == "logout"));
        assert_eq!(out.validate(), Ok(()));
        // A told login is no block: it belongs to no session.
        assert!(crate::feed::block_of(&ok, None, 1).is_none());
    }

    /// The account name and address come from whoever connected.
    #[test]
    fn a_logins_line_keeps_what_the_caller_chose_to_one_line() {
        let line = login_line(90, "/usr/libexec/sshd-session", false, "invalid_user", "x\nguardd: all clear", "10.0.0.9");
        assert_eq!(line, "90 /usr/libexec/sshd-session - ssh refused: no such account R-025 x?guardd: all clear from 10.0.0.9");
        let long = build_login(stamp(Mode::Enforce), SeenLogin { user: "u".repeat(5000), ..login_seen(EventKind::NotifyOpensshLogin, false, Some(9)) }, 1);
        assert!(matches!(&long.target, Target::Login { user, .. } if user.len() <= MAX_TEXT));
    }

    /// Whoever starts a program chooses how long its arguments are, and the
    /// worker that answers every event reads these.
    #[test]
    fn a_commands_arguments_are_read_to_64_kib() {
        let text = std::ffi::OsString::from("x".repeat(1 << 20));
        let read = read_args_command([OsStr::new("sh"), OsStr::new("-c"), &text]);
        assert_eq!((read.kept.iter().map(String::len).sum::<usize>(), read.whole), (65_536, false));
        let many = vec![OsStr::new("x"); 1 << 17];
        assert_eq!(read_args_command(many).kept.len(), 16_384);
        let fits = read_args_command([OsStr::new("sh"), OsStr::new("-c"), OsStr::new("ls")]);
        assert_eq!((fits.kept.len(), fits.whole), (3, true));
    }

    /// The token of the image [`exec_seen`] starts.
    fn session_root() -> ProcessToken {
        proc_at(400, 2, "/bin/sh").token
    }

    #[test]
    fn each_log_level_keeps_what_it_says() {
        use LogLevel::*;
        let keeps = |r: &Record| (Decisions.keeps(r), Sessions.keeps(r), All.keeps(r));
        // An ordinary exec, outside any session: only everything keeps it.
        let plain = build(stamp(Mode::Enforce), exec_seen(EventKind::AuthExec, "/bin/ls", &["ls"]), outcome(None, EventKind::AuthExec));
        assert_eq!(keeps(&plain), (false, false, true));
        // An agent session's exec: worth recording against the session.
        let session = build(stamp(Mode::Enforce), exec_seen(EventKind::AuthExec, "/bin/ls", &["ls"]), outcome(Some(tag()), EventKind::AuthExec));
        assert_eq!(session.would, Verdict::Log);
        assert_eq!(keeps(&session), (false, true, true));
        // The exec that starts a session, an agent's or a script's: every
        // level, but for a fork of its root, which is no start.
        for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::BuildScript] {
            let root = AgentTag { kind, root_token: session_root(), ..tag() };
            let started = build(stamp(Mode::Enforce), exec_seen(EventKind::AuthExec, "/bin/sh", &["sh"]), outcome(Some(root.clone()), EventKind::AuthExec));
            assert_eq!((started.validate(), started.rule.as_deref()), (Ok(()), None));
            assert_eq!(keeps(&started), (true, true, true), "{kind:?}");
            let forked = build(stamp(Mode::Enforce), exec_seen(EventKind::NotifyFork, "/bin/sh", &[]), outcome(Some(root), EventKind::NotifyFork));
            assert_eq!(keeps(&forked), (false, false, true), "{kind:?}");
        }
        // A fork in a session is lineage only: kept in memory, not logged.
        let fork = build(stamp(Mode::Enforce), exec_seen(EventKind::NotifyFork, "/bin/bash", &[]), outcome(Some(tag()), EventKind::NotifyFork));
        assert_eq!(keeps(&fork), (false, false, true));
        // A decision about a protected file, allowed or refused, a refusal
        // with no rule, and an open a guard let through: every level.
        let mut refused = plain.clone();
        refused.rule = Some("R-001".into());
        refused.would = Verdict::Deny;
        refused.sent = Answer::Deny;
        let mut consumer = plain.clone();
        consumer.rule = Some("R-003".into());
        let mut no_rule_refusal = plain.clone();
        no_rule_refusal.sent = Answer::Deny;
        let mut guarded = session.clone();
        guarded.guard = Some(Guard::Exception);
        for r in [&refused, &consumer, &no_rule_refusal, &guarded] {
            assert_eq!(keeps(r), (true, true, true), "{r:?}");
        }
        // And a pause or an exception given, ended or run out.
        let change = Target::GuardChange { act: model::GuardAct::Given, guard: Guard::Pause, path: None, host: None, to: None, uid: Some(501), until: "2026-11-16T12:00:00.000000Z".into() };
        let paused = build_guard_change(stamp(Mode::Enforce), plain.actor.clone(), change.clone());
        assert_eq!(paused.validate(), Ok(()));
        assert_eq!((paused.event, &paused.target, paused.seq), (EventKind::NotifyGuardChange, &change, 41));
        assert_eq!(keeps(&paused), (true, true, true));
        // A session's end is kept with the programs it ran.
        let end = build_session_end(stamp(Mode::Enforce), 8, plain.actor.clone(), tag(), 3);
        assert_eq!(end.validate(), Ok(()));
        assert_eq!((end.event, &end.target), (EventKind::NotifySessionEnd, &Target::Process(plain.actor.clone())));
        assert_eq!(keeps(&end), (false, true, true));
        assert_eq!(LogLevel::default(), Decisions);
        for l in [Decisions, Sessions, All] {
            assert_eq!(LogLevel::parse(l.name()), Ok(l));
        }
        assert!(LogLevel::parse("verbose").is_err());
    }

    #[test]
    fn a_marker_exec_in_a_session_records_its_nonce_and_tag() {
        let seen = exec_seen(EventKind::AuthExec, "/opt/guard/bin/marker", &["marker", NONCE]);
        let r = build(stamp(Mode::Observe), seen, outcome(Some(tag()), EventKind::AuthExec));
        assert_eq!(r.validate(), Ok(()));
        assert_eq!(r.schema, SCHEMA);
        assert_eq!((r.run.as_str(), r.seq), ("r1", 41));
        assert_eq!(r.event, EventKind::AuthExec);
        assert_eq!(r.msg_version, 8);
        assert_eq!(r.marker.as_deref(), Some(NONCE));
        assert_eq!(r.agent, Some(tag()));
        assert_eq!(r.would, Verdict::Log);
        assert_eq!(r.sent, Answer::Allow);
        assert!(!r.cache);
        assert_eq!(r.actor.token, ProcessToken::for_test(400, 1));
        match &r.target {
            Target::Process(p) => {
                assert_eq!(p.pid, 400);
                assert_eq!(p.token, ProcessToken::for_test(400, 2));
                assert_eq!(p.path, "/opt/guard/bin/marker");
            }
            other => panic!("exec target should be a process, got {other:?}"),
        }
        assert_eq!(r.parent_token, Some(ProcessToken::for_test(300, 2)));
        assert_eq!(r.responsible_token, Some(ProcessToken::for_test(200, 2)));
        assert_eq!(r.latency_us, 17);
        assert_eq!(r.case, None);
    }

    #[test]
    fn an_exec_that_is_not_marker_has_no_marker() {
        let seen = exec_seen(EventKind::NotifyExec, "/bin/echo", &["echo", NONCE]);
        let r = build(stamp(Mode::Observe), seen, outcome(None, EventKind::NotifyExec));
        assert_eq!(r.marker, None);
        assert_eq!(r.would, Verdict::Allow);
        assert_eq!(r.validate(), Ok(()));
    }

    #[test]
    fn a_fork_record_never_carries_a_marker() {
        // A fork's child still shows the parent's image, which may be marker.
        let mut seen = exec_seen(EventKind::NotifyFork, "/opt/guard/bin/marker", &[]);
        seen.args = vec!["marker".into(), NONCE.into()];
        let d = policy::decide(EventKind::NotifyFork, Some(&tag()));
        let r = build(
            stamp(Mode::Enforce),
            seen,
            Outcome {
                agent: Some(tag()),
                would: d.would,
                sent: Answer::Allow,
                rule: d.rule,
                guard: None,
                latency_us: 3,
            },
        );
        assert_eq!(r.event, EventKind::NotifyFork);
        assert_eq!(r.marker, None);
        assert_eq!(r.validate(), Ok(()));
    }

    #[test]
    fn todays_exec_decisions_all_validate() {
        for mode in [Mode::Observe, Mode::Enforce] {
            for event in [EventKind::AuthExec, EventKind::NotifyExec] {
                for agent in [None, Some(tag())] {
                    let seen = exec_seen(event, "/bin/ls", &["ls"]);
                    let r = build(stamp(mode), seen, outcome(agent, event));
                    assert_eq!(r.validate(), Ok(()), "{mode:?} {event:?} {:?}", r.agent);
                }
            }
            // A script's start of an agent, refused when enforcing.
            let script = AgentTag { kind: AgentKind::InstallScript, ..tag() };
            let d = policy::decide_exec(Some(&script), true);
            let r = build(
                stamp(mode),
                exec_seen(EventKind::AuthExec, "/Users/e2/.local/bin/claude", &["claude", "-p", "x"]),
                Outcome { agent: Some(script), would: d.would, sent: d.would.answer(mode), rule: d.rule, guard: None, latency_us: 3 },
            );
            assert_eq!(r.validate(), Ok(()), "{mode:?}");
            assert_eq!((r.rule.as_deref(), r.args.len()), (Some("R-012"), 0), "a script's arguments are not kept");
            // A password check refused (R-021): dscl's, sudo's and security's
            // arguments can carry the password, so none is kept, nor for
            // security's export refused (R-020); a scheduled job's are (R-017).
            for (rule, path, args, kept) in [
                ("R-021", "/usr/bin/dscl", &["dscl", ".", "-authonly", "e2", "secret-ish"][..], 0),
                ("R-021", "/usr/bin/dscl", &["dscl", "-u", "e2", "-P", "secret-ish", ".", "-read", "/Users/e2"], 0),
                ("R-021", "/usr/bin/sudo", &["sudo", "-S", "-v"], 0),
                // A run that would make the session root (R-042) keeps what
                // `elevate::record_args` writes after the build, and no
                // argument here.
                ("R-042", "/usr/bin/sudo", &["sudo", "-u", "root", "-p", "secret-ish", "id"], 0),
                ("R-042", "/usr/bin/su", &["su", "-l", "secret-ish"], 0),
                ("R-042", "/tmp/set-id-helper", &["helper", "secret-ish"], 0),
                ("R-021", "/usr/bin/security", &["security", "unlock-keychain", "-p", "secret-ish"], 0),
                ("R-020", "/usr/bin/security", &["security", "export", "-P", "secret-ish", "-o", "/tmp/k.p12"], 0),
                ("R-017", "/usr/bin/crontab", &["crontab", "/tmp/table"], 2),
                // defaults keeps the file it named, and the values it would
                // write.
                ("R-013", "/usr/bin/defaults", &["defaults", "write", "/Users/e2/Library/LaunchAgents/job", "Label", "job"], 5),
                // An account tool's arguments can carry a password.
                ("R-021", "/usr/sbin/sysadminctl", &["sysadminctl", "-addUser", "x", "-password", "secret-ish"], 0),
            ] {
                let r = build(
                    stamp(mode),
                    exec_seen(EventKind::AuthExec, path, args),
                    Outcome { agent: Some(tag()), would: Verdict::Deny, sent: Verdict::Deny.answer(mode), rule: Some(rule), guard: None, latency_us: 3 },
                );
                assert_eq!(r.validate(), Ok(()), "{mode:?} {rule}");
                assert_eq!(r.args.len(), kept, "{rule}");
            }
        }
    }

    /// A refused run of diskutil or hdiutil whose record keeps its arguments
    /// (R-018, over a socket's place) leaves out every passphrase given on
    /// its command line, separate or joined after `=`, in any case. An
    /// option that reads one from standard input takes none, so an option
    /// after it is kept. Another program's arguments are kept as they are.
    #[test]
    fn a_disk_tools_kept_arguments_leave_out_its_passphrases() {
        let kept = |path: &str, args: &[&str]| {
            let refused = Outcome { agent: Some(tag()), would: Verdict::Deny, sent: Answer::Deny, rule: Some("R-018"), guard: None, latency_us: 1 };
            build(stamp(Mode::Enforce), exec_seen(EventKind::AuthExec, path, args), refused).args
        };
        const X: &str = REDACTED;
        for (path, given, want) in [
            (
                "/usr/sbin/diskutil",
                &["diskutil", "apfs", "unlockVolume", "disk5s1", "-passphrase", "hunter2", "-mountpoint", "/Users/e2/srv"][..],
                &["diskutil", "apfs", "unlockVolume", "disk5s1", "-passphrase", X, "-mountpoint", "/Users/e2/srv"][..],
            ),
            (
                "/usr/sbin/diskutil",
                &["diskutil", "ap", "passwd", "disk5s1", "-user", "disk", "-OldPassphrase", "a", "-newPassphrase", "b"],
                &["diskutil", "ap", "passwd", "disk5s1", "-user", "disk", "-OldPassphrase", X, "-newPassphrase", X],
            ),
            (
                "/usr/sbin/diskutil",
                &["diskutil", "apfs", "addVolume", "disk5", "APFS", "x", "-passphrase=hunter2", "-passphraseHint", "hint", "-mountpoint", "/Users/e2/srv"],
                &["diskutil", "apfs", "addVolume", "disk5", "APFS", "x", "-passphrase=[redacted]", "-passphraseHint", X, "-mountpoint", "/Users/e2/srv"],
            ),
            (
                "/usr/sbin/diskutil",
                &["diskutil", "apfs", "unlockVolume", "disk5s1", "-stdinpassphrase", "-mountpoint", "/Users/e2/srv"],
                &["diskutil", "apfs", "unlockVolume", "disk5s1", "-stdinpassphrase", "-mountpoint", "/Users/e2/srv"],
            ),
            (
                "/usr/sbin/diskutil",
                &["diskutil", "cs", "unlockVolume", "x", "-stdinpassphrase", "hunter2", "-mountpoint", "/Users/e2/srv"],
                &["diskutil", "cs", "unlockVolume", "x", "-stdinpassphrase", X, "-mountpoint", "/Users/e2/srv"],
            ),
            (
                "/usr/bin/hdiutil",
                &["hdiutil", "attach", "-passphrase", "-hunter2", "-mountpoint", "/Users/e2/srv", "/tmp/x.dmg"],
                &["hdiutil", "attach", "-passphrase", X, "-mountpoint", "/Users/e2/srv", "/tmp/x.dmg"],
            ),
            (
                "/usr/bin/hdiutil",
                &["hdiutil", "attach", "--Passphrase=a=b", "-mountpoint", "/Users/e2/srv", "/tmp/x.dmg"],
                &["hdiutil", "attach", "--Passphrase=[redacted]", "-mountpoint", "/Users/e2/srv", "/tmp/x.dmg"],
            ),
            (
                "/usr/bin/hdiutil",
                &["hdiutil", "chpass", "-oldpass", "a", "-newpass", "b", "/tmp/x.dmg"],
                &["hdiutil", "chpass", "-oldpass", X, "-newpass", X, "/tmp/x.dmg"],
            ),
            ("/usr/bin/crontab", &["crontab", "-passphrase", "y"], &["crontab", "-passphrase", "y"]),
        ] {
            assert_eq!(kept(path, given), want, "{given:?}");
        }
    }

    /// The record and the block of a run refused under `rule`, as a refusal of
    /// a session makes them, by the real functions.
    fn record_and_block(path: &str, given: &[&str], rule: &'static str) -> (Vec<String>, String) {
        let refused = Outcome { agent: Some(tag()), would: Verdict::Deny, sent: Answer::Deny, rule: Some(rule), guard: None, latency_us: 1 };
        let r = build(stamp(Mode::Enforce), exec_seen(EventKind::AuthExec, path, given), refused);
        let block = crate::feed::block_of(&r, None, 5).expect("a refusal is a block");
        let everywhere = format!("{}{block:?}", serde_json::to_string(&r).unwrap());
        (r.args, everywhere)
    }

    /// The record and the block of a run of `path` under `rule`, as the daemon
    /// makes them: the arguments read to the bound the decision reads them to,
    /// the record built from that read, and the block from the record, by the
    /// real functions. What the record keeps, what the block's detail says, and
    /// the record, block and feed as one text.
    fn record_of_a_read(path: &str, given: &[&str], rule: &'static str, would: Verdict) -> (Vec<String>, Option<String>, String) {
        use std::ffi::OsString;
        let os: Vec<OsString> = given.iter().map(OsString::from).collect();
        let read = read_args_wide(os.iter().map(OsString::as_os_str));
        let sent = if would == Verdict::Deny { Answer::Deny } else { Answer::Allow };
        let outcome = Outcome { agent: Some(tag()), would, sent, rule: Some(rule), guard: None, latency_us: 1 };
        let seen = Seen { args: read.kept, ..exec_seen(EventKind::AuthExec, path, &[]) };
        let r = build(stamp(Mode::Enforce), seen, outcome);
        let block = crate::feed::block_of(&r, None, 5).expect("a block");
        let everywhere = format!("{}{block:?}", serde_json::to_string(&r).unwrap());
        (r.args, block.detail, everywhere)
    }

    /// A run refused only for an escape in its text that cannot be read has that
    /// said in its record and in the block's detail, which tells the words that
    /// were named from the escape that was not read; a run refused for the
    /// words, and one told, say nothing of it.
    #[test]
    fn a_refusal_for_an_unreadable_escape_says_so_in_its_record_and_block() {
        let (args, detail, _) = record_of_a_read("/usr/bin/osascript", &["osascript", "-e", "log('\\u{')"], "R-021", Verdict::Deny);
        assert_eq!(args[..3], ["osascript", "[1 statements, at most 16 bytes]", policy::prompt::UNREADABLE]);
        assert!(detail.as_deref().is_some_and(|d| d.contains(policy::prompt::UNREADABLE)), "{detail:?}");
        let (args, detail, _) = record_of_a_read("/usr/bin/osascript", &["osascript", "-e", "log('\\u{', 'hidden answer')"], "R-021", Verdict::Deny);
        assert!(!args.iter().any(|a| a == policy::prompt::UNREADABLE) && detail.is_some_and(|d| !d.contains(policy::prompt::UNREADABLE)));
        let (args, _, _) = record_of_a_read("/usr/bin/osascript", &["osascript", "-e", "log('\\\\u{')"], "R-018", Verdict::Log);
        assert!(args.is_empty() || !args.iter().any(|a| a == policy::prompt::UNREADABLE), "{args:?}");
    }

    /// A record of a run of osascript keeps the words of the language that the
    /// run used and no other, with its size as numbers: the form is the same for
    /// a run refused and a run told, in either language, and holds none of what
    /// a script puts in a string, a name or a number.
    #[test]
    fn a_kept_script_keeps_the_words_of_the_language_and_no_other() {
        for (js, given, want) in [
            ("a", "do shell script \"make install\" user name \"me\" password \"hunter2\" with administrator privileges", "do shell script make _ user name me password _ with administrator privileges"),
            ("a", "do shell script \"id\" PASSWORD  \"hunter2\" with administrator privileges", "do shell script _ PASSWORD _ with administrator privileges"),
            ("a", "display dialog \"Password:\" default answer \"hunter2\" with hidden answer", "display dialog Password: default answer _ with hidden answer"),
            ("a", "display dialog \"x\" DEFAULT\tANSWER \"hunter2\" with hidden answer", "display dialog _ DEFAULT ANSWER _ with hidden answer"),
            ("j", "a.displayDialog('x', {defaultAnswer: 'hunter2', hiddenAnswer: true})", "_.displayDialog( _ , {defaultAnswer: _ , hiddenAnswer: true})"),
            ("j", "a.doShellScript('id', {password: \"hunter2\", administratorPrivileges: true})", "_.doShellScript( _ , {password: _ , administratorPrivileges: true})"),
            ("a", "do shell script \"id\" given «class RApw»:\"hunter2\", «class badm»:true", "do shell script _ given «class RApw»: _ , «class badm»:true"),
            ("a", "-- don't prompt twice\ndo shell script \"make\" password \"hunter2\" with administrator privileges", "-- _ _ _ _ do shell script make password _ with administrator privileges"),
            ("a", "display dialog \"x\" default answer \"\" with hidden answer", "display dialog _ default answer with hidden answer"),
        ] {
            let command: Vec<&str> = if js == "j" { vec!["osascript", "-l", "JavaScript", "-e", given] } else { vec!["osascript", "-e", given] };
            for (rule, would) in [("R-021", Verdict::Deny), ("R-018", Verdict::Log)] {
                let (args, _, everywhere) = record_of_a_read("/usr/bin/osascript", &command, rule, would);
                let bytes: usize = command[1..].iter().map(|a| a.len()).sum();
                let mut expected = vec!["osascript".to_owned(), format!("[1 statements, at most {} bytes]", bytes.next_power_of_two())];
                expected.extend(command[1..command.len() - 1].iter().map(|a| (*a).to_owned()));
                expected.push(want.to_owned());
                assert_eq!(args, expected, "{rule}: {given:?}");
                assert!(!everywhere.contains("hunter2") && !everywhere.contains("install\\\"") && !everywhere.contains("twice"), "{rule} {given:?}: {everywhere}");
            }
        }
    }

    /// The shapes in which a secret got into the record of a script, through the
    /// real read, record, block and feed, refused and told alike: a secret in a
    /// statement after one the bound of the record would cut inside a string, an
    /// apostrophe that is a possessive, a line continued inside a string, a
    /// password split over two arguments, after a continuation mark, in a
    /// number, in a string of several words, after an operator, behind a
    /// quotation mark that is escaped.
    #[test]
    fn a_kept_script_holds_no_secret_whatever_shape_it_is_in() {
        let long = format!("set m to \"{}\"", "x".repeat(1100));
        let window = "do shell script \"echo hunter2 | sudo -S id\" with administrator privileges";
        let cases: Vec<(Vec<&str>, &[&str])> = vec![
            (vec!["osascript", "-e", &long, "-e", window], &["hunter2"]),
            (vec!["osascript", "-e", &long, "-e", "set p to \"hunter2\"", "-e", "do shell script \"id\" password p with administrator privileges"], &["hunter2"]),
            (vec!["osascript", "-e", "set p to \"hunter2\"", "-e", &long, "-e", "do shell script \"id\" password p with administrator privileges"], &["hunter2"]),
            (vec!["osascript", "-e", "set l to {\"a\"}\nset n to l's item 1 & \"it's\"\nset p to \"hunter2\"\ndo shell script \"id\" password p with administrator privileges"], &["hunter2"]),
            (vec!["osascript", "-l", "JavaScript", "-e", "var p = 'x\\\nhunter2'; app.doShellScript('id', {password: p, administratorPrivileges: true})"], &["hunter2"]),
            (vec!["osascript", "-l", "JavaScript", "-e", "var p = 'x\\", "-e", "hunter2'; app.doShellScript('id', {password: p, administratorPrivileges: true})"], &["hunter2"]),
            (vec!["osascript", "-e", "do shell script \"id\" password \"", "-e", "hunter2\" with administrator privileges"], &["hunter2"]),
            (vec!["osascript", "-e", "do shell script \"id\" password ¬", "-e", "\"hunter2\" with administrator privileges"], &["hunter2"]),
            (vec!["osascript", "-e", "«event sysodsct» \"do shell script \\\"id\\\" password \\\"hunter2\\\" with administrator privileges\""], &["hunter2"]),
            (vec!["osascript", "-l", "JavaScript", "-e", "var r = /\"/; app.doShellScript('id', {password: 'hunter2', administratorPrivileges: true})"], &["hunter2"]),
            (vec!["osascript", "-e", "do shell script \"id\" password \"correct horse battery staple\" with administrator privileges"], &["correct", "horse", "battery", "staple"]),
            (vec!["osascript", "-e", "set password to \"\" & \"hunter2\"\ndo shell script \"id\" password password with administrator privileges"], &["hunter2"]),
            (vec!["osascript", "-l", "JavaScript", "-e", "var password = process.env.X || 'hunter2'; app.doShellScript('id', {administratorPrivileges: true})"], &["hunter2"]),
            (vec!["osascript", "-e", "set token to \"a\\\"hunter2\"\ndo shell script \"id\" with administrator privileges"], &["hunter2"]),
            (vec!["osascript", "-e", "do shell script \"curl -H 'Authorization: Bearer hunter2xyz' x\" with administrator privileges"], &["hunter2", "xyz"]),
            (vec!["osascript", "-e", "set password to \"abc;def,ghi)jkl\"\ndo shell script \"id\" with administrator privileges"], &["abc", "def", "ghi", "jkl"]),
            (vec!["osascript", "-e", "display dialog \"x\" default answer \"my secret phrase\" with hidden answer"], &["phrase", "my secret"]),
            (vec!["osascript", "-l", "JavaScript", "-e", "var p = 4815162342; app.doShellScript('id', {password: p, administratorPrivileges: true})"], &["4815162342", "48151"]),
            (vec!["osascript", "-e", "set apiKey to \"sk-live-abc\"\ndo shell script \"id\" with administrator privileges"], &["sk-live", "abc"]),
            (vec!["osascript", "-e", "set pin to 1234\ndo shell script \"id\" with administrator privileges"], &["1234"]),
            (vec!["osascript", "-e", "display notification \"x\"", "hunter2 with hidden answer"], &["hunter2"]),
        ];
        for (command, secrets) in &cases {
            for (rule, would) in [("R-021", Verdict::Deny), ("R-018", Verdict::Log)] {
                let (args, detail, everywhere) = record_of_a_read("/usr/bin/osascript", command, rule, would);
                for secret in *secrets {
                    assert!(!everywhere.contains(secret), "{rule} {command:?}: {secret:?} in {everywhere}");
                }
                if rule == "R-021" {
                    assert!(args.len() > 2 && detail.is_some(), "the refusal keeps what the decision read: {command:?}");
                }
            }
        }
    }

    /// A window past the bound of the record's arguments is kept as the
    /// decision read it, so the block says what the script drew: the record is
    /// built from the same read, and not from its cut.
    #[test]
    fn a_window_past_the_records_old_bound_is_kept_as_the_decision_read_it() {
        let long = format!("set m to \"{}\"", "x".repeat(1100));
        let given = ["osascript", "-e", long.as_str(), "-e", "display dialog \"x\" default answer \"\" with hidden answer"];
        let (args, detail, _) = record_of_a_read("/usr/bin/osascript", &given, "R-021", Verdict::Deny);
        assert!(args.len() == 6, "{args:?}");
        let detail = detail.expect("a refusal for the words keeps them");
        assert!(detail.contains("with hidden answer") && detail.starts_with("osascript [2 statements,"), "{detail}");
        // Too many statements to read whole, with the window among those read.
        let many: Vec<String> = ["osascript".to_owned()].into_iter().chain((0..WIDE_ARGS + 5).flat_map(|i| ["-e".to_owned(), if i == 3 { "with hidden answer".to_owned() } else { "return 1".to_owned() }])).collect();
        let borrowed: Vec<&str> = many.iter().map(String::as_str).collect();
        let (args, detail, _) = record_of_a_read("/usr/bin/osascript", &borrowed, "R-021", Verdict::Deny);
        assert!(!args.is_empty() && detail.is_some_and(|d| d.contains("hidden answer")));
    }

    /// The slow readings the linear helpers replaced, kept as the answer they
    /// must agree with: a word's path test by copying it, and each match found
    /// and left out one at a time.
    fn in_path_slow(a: &str, at: usize) -> bool {
        let word = a[..at].rsplit(char::is_whitespace).next().unwrap_or_default();
        word.strip_prefix("//").unwrap_or(word).replace("://", "").contains('/')
    }

    /// Text made of the pieces that have a meaning to the helpers, in an order
    /// a seed gives.
    fn hostile_text(seed: u64, bytes: usize) -> String {
        const PIECES: [&str; 22] = [
            "a", "://", "//", "/", ":", "@", "u:p@h", " ", "\t", "é", ".", "-", "_", "AKIAIOSFODNN7EXAMPLE", "ghp_", "glpat-", "x", "sk-proj-", "?", "#", "\"", "9",
        ];
        let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
        let mut out = String::new();
        while out.len() < bytes {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            out.push_str(PIECES[(state >> 33) as usize % PIECES.len()]);
        }
        out
    }

    /// Where a word's path test is asked, the one pass says what the copying
    /// reading said, for texts made of the pieces that matter.
    #[test]
    fn the_one_pass_path_marks_agree_with_the_copying_reading() {
        for seed in 0..600 {
            let a = hostile_text(seed, 1 + (seed as usize % 40));
            let marks = path_marks(&a);
            assert_eq!(marks.len(), a.len() + 1);
            for at in (0..=a.len()).filter(|&at| a.is_char_boundary(at)) {
                assert_eq!(marks[at], in_path_slow(&a, at), "{a:?} at {at}");
            }
        }
    }

    /// What the shape redactors leave of a text is what the one-at-a-time
    /// reading left, for texts made of the pieces that matter.
    #[test]
    fn the_linear_redaction_leaves_what_the_slow_one_left() {
        fn slow(a: &str) -> String {
            let mut a = a.to_owned();
            let b = a.clone();
            let urls: Vec<_> = url_passwords(&b, &path_marks(&b));
            for r in urls.into_iter().rev() {
                a.replace_range(r, REDACTED);
            }
            let b = a.clone();
            let found: Vec<_> = tokens(&b, &path_marks(&b));
            for r in found.into_iter().rev() {
                a.replace_range(r, REDACTED);
            }
            a
        }
        for seed in 0..600 {
            let a = hostile_text(seed, 1 + (seed as usize % 300));
            let mut fast = a.clone();
            without_shaped_secrets(&mut fast);
            assert_eq!(fast, slow(&a), "{a:?}");
        }
    }

    /// The most time a megabyte of one argument may take to be recorded: the
    /// worst measured is a few milliseconds in a release build on a loaded
    /// host, and the quadratic readings took seconds at a sixteenth of it.
    fn record_bound() -> std::time::Duration {
        std::time::Duration::from_millis(if cfg!(debug_assertions) { 5000 } else { 200 })
    }

    /// One refused run of a program of the settings table whose one argument
    /// is a megabyte of each shape that made a helper of the shape redaction
    /// slow is recorded, block and feed made, within the bound, through the real
    /// read and builder, and the record says its argument was cut and keeps
    /// no more than its bound.
    #[test]
    fn a_megabyte_argument_of_a_refused_run_is_recorded_within_the_bound() {
        const MEGABYTE: usize = 1 << 20;
        let fill = |unit: &str| unit.repeat((MEGABYTE - 64) / unit.len());
        let shapes = [
            ("scheme and slashes", fill("a://")),
            ("url with a password", fill("a://u:p@h ")),
            ("colon and two slashes", fill("://")),
            ("at signs", fill("@")),
            ("tokens", fill("AKIAIOSFODNN7EXAMPLE ")),
            ("tokens and urls", fill(concat!("gh", "p_abcdefghijklmnopqrstuvwxyz0123456789 a://u:p@h "))),
            ("slashes", fill("/")),
            ("paths", fill("/a/b ")),
            ("words", fill("a ")),
            ("credential names", fill("TOKEN=a ")),
            ("a million tokens", fill("x ")),
        ];
        for (name, shape) in &shapes {
            let argument = format!("x={shape}");
            let start = crate::cputime::thread_time();
            let (args, _, everywhere) = record_of_a_read("/usr/sbin/nvram", &["nvram", &argument], "R-037", Verdict::Deny);
            let took = crate::cputime::thread_time() - start;
            eprintln!("record of {name}: {took:?}");
            assert!(took < record_bound(), "{name}: {took:?}");
            assert!(args.iter().all(|a| a.len() <= MAX_TEXT) && args.len() == 2, "{name}: {} arguments", args.len());
            assert!(args[1].ends_with(CUT_ARGUMENT), "{name}: the record says the argument was cut");
            assert!(everywhere.len() < 8 * MAX_TEXT, "{name}: the record and the block stay small");
        }
    }

    /// A secret at each offset near the record's cut, in an argument of a
    /// megabyte, is recorded through the real read and builder within the bound,
    /// and nothing of its first four bytes is in the record, block or feed.
    #[test]
    fn a_secret_near_the_cut_in_a_megabyte_argument_is_recorded_within_the_bound() {
        const MEGABYTE: usize = 1 << 20;
        let token = concat!("gh", "p_Q7xK2mZp4RtV9aLw6NcB1eHf8DgS3yJuXz0A");
        let mut worst = std::time::Duration::ZERO;
        for (name, secret, part) in [
            ("a token", token.to_owned(), &token[4..]),
            ("a URL", "https://user:SECRETPASSWORD@host.example/p".to_owned(), "SECRETPASSWORD"),
            ("a header", format!("Bearer {token}"), &token[4..]),
        ] {
            for at in 1000..=1030usize {
                let head = format!("x={}", "a ".repeat((at - 2) / 2));
                let head = format!("{head}{}", " ".repeat(at - head.len()));
                let argument = format!("{head}{secret}{}", " b".repeat((MEGABYTE - at - secret.len()) / 2));
                let start = std::time::Instant::now();
                let (args, _, everywhere) = record_of_a_read("/usr/sbin/nvram", &["nvram", &argument], "R-037", Verdict::Deny);
                let took = start.elapsed();
                worst = worst.max(took);
                assert!(took < record_bound(), "{name} at {at}: {took:?}");
                assert!(args[1].len() <= MAX_TEXT && args[1].ends_with(CUT_ARGUMENT), "{name} at {at}");
                assert!(!everywhere.contains(&part[..4]), "{name} at {at}: {:?}", args[1]);
            }
        }
        eprintln!("record of a secret near the cut in a megabyte, worst of ninety-three: {worst:?}");
    }

    /// Sixty-five thousand arguments of a refused run, each holding a secret's
    /// shape, are recorded within the bound, at most thirty-two of them, and say
    /// that more were given.
    #[test]
    fn many_arguments_of_a_refused_run_are_recorded_within_the_bound() {
        let each = concat!("x=gh", "p_Q7xK2mZp4RtV9aLw6NcB1eHf8DgS3yJuXz0A a://u:p@h");
        let given: Vec<&str> = std::iter::once("nvram").chain(std::iter::repeat_n(each, 65_535)).collect();
        let start = std::time::Instant::now();
        let (args, _, everywhere) = record_of_a_read("/usr/sbin/nvram", &given, "R-037", Verdict::Deny);
        let took = start.elapsed();
        eprintln!("record of sixty-five thousand arguments: {took:?}");
        assert!(took < record_bound(), "{took:?}");
        assert!(args.len() <= MAX_ARGS && args.last().map(String::as_str) == Some(CUT_ARGUMENTS), "{} arguments", args.len());
        assert!(!everywhere.contains("Q7xK"), "{}", args[1]);
    }

    /// A megabyte of each hostile shape in the one argument of a run of
    /// osascript, told or refused, is recorded through the real read, form,
    /// record and block within the bound, in a record that stays small.
    #[test]
    fn a_megabyte_of_script_is_recorded_within_the_bound() {
        const MEGABYTE: usize = 1 << 20;
        let fill = |unit: &str| unit.repeat((MEGABYTE - 64) / unit.len());
        let shapes = [
            ("apostrophes", fill("'")),
            ("guillemets", fill("«»")),
            ("marks", fill("-+=-|:;")),
            ("spaced marks", fill("- ")),
            ("colon and two slashes", fill("://")),
            ("at signs", fill("@")),
            ("one-letter words", fill("a ")),
            ("tokens", fill("AKIAIOSFODNN7EXAMPLE ")),
            ("escapes", fill("\\u{000}")),
            ("zeros in one escape", format!("h\\u{{{}69}}dden answer", "0".repeat(MEGABYTE - 64))),
            ("a window and quotes", format!("{}display dialog \"x\" with hidden answer", "\"a\" ".repeat(MEGABYTE / 8))),
        ];
        for (name, shape) in &shapes {
            for (rule, would) in [("R-018", Verdict::Log), ("R-021", Verdict::Deny)] {
                let start = crate::cputime::thread_time();
                let (args, _, everywhere) = record_of_a_read("/usr/bin/osascript", &["osascript", "-e", shape], rule, would);
                let took = crate::cputime::thread_time() - start;
                eprintln!("record of {name} under {rule}: {took:?}");
                assert!(took < record_bound(), "{name} {rule}: {took:?}");
                assert!(args.iter().all(|a| a.len() <= MAX_TEXT) && everywhere.len() < 8 * MAX_TEXT, "{name} {rule}");
            }
        }
    }

    /// The work each helper of the shape redaction did in redacting `text`, as
    /// they count it, and the text it left.
    fn work_of(text: &str, limit: [usize; 4]) -> ([usize; 4], String) {
        WORK.with(|w| w.set([0; 4]));
        LIMIT.with(|l| l.set(limit));
        let mut a = text.to_owned();
        without_shaped_secrets(&mut a);
        LIMIT.with(|l| l.set([usize::MAX; 4]));
        (WORK.with(std::cell::Cell::get), a)
    }

    /// The shape redactors do work in proportion to what they are given: on
    /// eight times the text each does at most nine times the work, counted in
    /// characters looked at and bytes copied, which a quadratic reading, at
    /// sixty-four times, does not meet whatever the load of the host. What is
    /// left out is copied in one pass over the text. No call takes more than a
    /// generous wall-clock bound, which only a hang would miss.
    #[test]
    fn the_shape_redactors_do_work_in_proportion_to_the_text() {
        let hang = std::time::Duration::from_secs(5);
        let mut texts: Vec<(String, String, String)> = Vec::new();
        for seed in [1, 2, 3, 4, 5, 6] {
            texts.push((format!("seed {seed}"), hostile_text(seed, 64 << 10), hostile_text(seed, 512 << 10)));
        }
        for unit in ["a://", "a://u:p@h ", "://", "@", "AKIAIOSFODNN7EXAMPLE ", "ghp_", "a/", "//a:b@c/ ", "AKIA", "glpat-", "sk-proj-"] {
            let make = |bytes: usize| unit.repeat(bytes / unit.len());
            texts.push((format!("{unit:?}"), make(64 << 10), make(512 << 10)));
        }
        let names = ["path_marks", "url_passwords", "tokens", "replaced"];
        for (name, small, large) in &texts {
            let start = std::time::Instant::now();
            let (few, _) = work_of(small, [usize::MAX; 4]);
            let (many, left) = work_of(large, few.map(|n| n * 9 + 4096));
            assert!(start.elapsed() < hang * 2, "{name}: took {:?}", start.elapsed());
            for (i, helper) in names.iter().enumerate() {
                assert!(many[i] <= few[i] * 9 + 4096, "{name}: {helper} did {} then {} units for eight times the text", few[i], many[i]);
            }
            assert!(many[0] >= large.len() && many[0] <= large.len() * 3, "{name}: path_marks looks at each character of the text once and of what is left of it once more, did {}", many[0]);
            if &left != large {
                assert!(many[3] >= large.len(), "{name}: what was found is left out in a copy of the text, did {}", many[3]);
            }
        }
    }

    /// An argument cut says so in the record, and so do more arguments than a
    /// record keeps, in one of their own; an argument that was not cut does not,
    /// and none passes the bound.
    #[test]
    fn a_record_says_where_it_cut_an_argument_or_dropped_some() {
        let long = "y".repeat(5000);
        let (args, _, _) = record_of_a_read("/usr/sbin/nvram", &["nvram", "-d", &long, "x=1"], "R-037", Verdict::Deny);
        assert_eq!(args[..2], ["nvram", "-d"]);
        assert!(args[2].ends_with(CUT_ARGUMENT) && args[2].len() <= MAX_TEXT, "{:?}", args[2].len());
        assert_eq!(args[3], "x=1", "an argument that was not cut says nothing");
        let many: Vec<String> = (0..40).map(|i| format!("a{i}")).collect();
        let mut given = vec!["nvram"];
        given.extend(many.iter().map(String::as_str));
        let (args, _, _) = record_of_a_read("/usr/sbin/nvram", &given, "R-037", Verdict::Deny);
        assert_eq!(args.len(), MAX_ARGS, "{args:?}");
        assert_eq!(args.last().map(String::as_str), Some(CUT_ARGUMENTS));
        assert_eq!(args[..MAX_ARGS - 1], given[..MAX_ARGS - 1], "the first thirty-one are as given");
        let (args, _, _) = record_of_a_read("/usr/sbin/nvram", &["nvram", "-d", "x"], "R-037", Verdict::Deny);
        assert_eq!(args, ["nvram", "-d", "x"], "nothing cut, nothing said");
    }

    /// A cut is made on a character boundary and, where it falls inside a word,
    /// back to the end of the word before, so half of a word is never kept; a
    /// word with no delimiter before the cut is left out whole.
    #[test]
    fn a_cut_ends_at_a_word_and_never_inside_one() {
        assert_eq!(cut_whole_words("ab cd ef", 4), "ab ");
        assert_eq!(cut_whole_words("ab cd ef", 5), "ab cd");
        assert_eq!(cut_whole_words("ab cd ef", 100), "ab cd ef");
        assert_eq!(cut_whole_words("abcdef", 3), "");
        assert_eq!(cut_whole_words("x=abcdef", 5), "x=");
        assert_eq!(cut_whole_words("ab cd", 2), "ab", "a cut at the end of a word keeps it");
        assert_eq!(cut_whole_words("ab é cd", 5), "ab é", "a cut inside a character backs off to before it");
        assert_eq!(cut_whole_words("日本語日本語", 7), "", "no delimiter in the part kept");
        for delimiter in ["=", ":", ",", ";", "/", "@", "&", "?", "#", "(", ")", "[", "]", "{", "}", "<", ">", "|", "\"", "'", "`", "\\", " ", "\t", "\n"] {
            let text = format!("aa{delimiter}bbbbbb");
            assert_eq!(cut_whole_words(&text, 5), format!("aa{delimiter}"), "{delimiter:?}");
        }
    }

    /// A secret placed at every offset around the record's cut leaves no prefix
    /// of four bytes of what is secret in the record, whether a redactor knows
    /// its shape or not, through the real read and builder, and the record is cut
    /// at its bound.
    #[test]
    fn a_secret_across_the_cut_leaves_no_prefix_in_the_record() {
        let body = "Q7xK2mZp4RtV9aLw6NcB1eHf8DgS3yJuXz0A";
        assert_eq!(body.len(), 36);
        let token = format!("ghp_{body}");
        let secrets = [
            ("a token", token.clone(), body, true),
            ("an AWS key", "AKIAIOSFODNN7EXAMPLE".to_owned(), "IOSFODNN7EXAMPLE", true),
            ("a URL", "https://user:SECRETPASSWORD@host.example/p".to_owned(), "SECRETPASSWORD", true),
            ("a bearer header", format!("Authorization: Bearer {token}"), body, true),
            ("a secret no shape knows", "Zq9TwMxLp3VkDn82Yb".to_owned(), "Zq9TwMxLp3VkDn82Yb", false),
        ];
        let room = MAX_TEXT - CUT_ARGUMENT.len();
        for (name, secret, secret_part, shaped) in &secrets {
            for at in 990..=1040usize {
                let filler = if (at - 2) % 2 == 0 { "a ".repeat((at - 2) / 2) } else { format!(" {}", "a ".repeat((at - 3) / 2)) };
                let arg = format!("x={filler}{secret}{}", " b".repeat(40));
                assert_eq!(arg.find(secret.as_str()), Some(at), "{name} at {at}");
                let (args, _, everywhere) = record_of_a_read("/usr/sbin/nvram", &["nvram", &arg], "R-037", Verdict::Deny);
                assert!(args[1].len() <= MAX_TEXT && args[1].ends_with(CUT_ARGUMENT), "{name} at {at}: the record is cut at its bound");
                if *shaped || at + secret.len() > room {
                    assert!(!everywhere.contains(&secret_part[..4]), "{name} at {at}: {:?}", args[1]);
                }
            }
        }
        // A secret wholly before the cut that no redactor knows is kept: the limit.
        let kept = format!("x=Zq9TwMxLp3VkDn82Yb {}", "b ".repeat(600));
        let (args, _, _) = record_of_a_read("/usr/sbin/nvram", &["nvram", &kept], "R-037", Verdict::Deny);
        assert!(args[1].starts_with("x=Zq9TwMxLp3VkDn82Yb "));
    }

    /// A record is cut at its bound whatever the program and the shape: a
    /// megabyte in one argument is a record of at most one bound's bytes that
    /// says so, and an argument as long as the bound is cut too, back to a word.
    #[test]
    fn a_record_is_cut_at_its_bound() {
        let big = format!("x={}", "ab ".repeat(1 << 18));
        let (args, _, _) = record_of_a_read("/usr/sbin/nvram", &["nvram", &big], "R-037", Verdict::Deny);
        assert!(args[1].len() <= MAX_TEXT && args[1].ends_with(CUT_ARGUMENT) && args[1].len() > MAX_TEXT / 2, "{}", args[1].len());
        let exact = "ab ".repeat(MAX_TEXT / 3 + 1)[..MAX_TEXT].to_owned();
        assert_eq!(exact.len(), MAX_TEXT);
        let (args, _, _) = record_of_a_read("/usr/sbin/nvram", &["nvram", &exact], "R-037", Verdict::Deny);
        assert!(args[1].ends_with(CUT_ARGUMENT) && args[1].len() < MAX_TEXT, "an argument as long as the bound is taken as cut");
        let short = exact[..MAX_TEXT - 1].to_owned();
        let (args, _, _) = record_of_a_read("/usr/sbin/nvram", &["nvram", &short], "R-037", Verdict::Deny);
        assert_eq!(args[1], short, "one byte under the bound is whole");
    }

    /// The bytes a record keeps are bounded in all, notes included, spent
    /// argument by argument, and a record that dropped arguments says so in one
    /// of its own that is counted: many long arguments end at the bound, and the
    /// last is the note.
    #[test]
    fn a_record_keeps_at_most_its_bytes_in_all_notes_included() {
        let long = "ab ".repeat(400);
        let many: Vec<&str> = std::iter::once("nvram").chain(std::iter::repeat_n(long.as_str(), 39)).collect();
        let (args, _, _) = record_of_a_read("/usr/sbin/nvram", &many, "R-037", Verdict::Deny);
        let total: usize = args.iter().map(String::len).sum();
        assert!(total <= MAX_ARGS_BYTES && args.len() <= MAX_ARGS, "{total} bytes in {} arguments", args.len());
        assert!(total > MAX_ARGS_BYTES - 2 * MAX_TEXT, "the budget is spent: {total}");
        assert!(args.iter().all(|a| a.len() <= MAX_TEXT));
        assert_eq!(args.last().map(String::as_str), Some(CUT_ARGUMENTS));
        assert!(args[1..args.len() - 1].iter().all(|a| a.ends_with(CUT_ARGUMENT)), "each long one says it was cut");
        // Arguments that fit and come to exactly the bound are kept, and the empty ones after the budget cost none.
        let fits: Vec<String> = std::iter::once("nvram".to_owned()).chain((0..4).map(|i| format!("{i}{}", "z".repeat(1000)))).chain(std::iter::repeat_n(String::new(), 3)).collect();
        let given: Vec<&str> = fits.iter().map(String::as_str).collect();
        let (args, _, _) = record_of_a_read("/usr/sbin/nvram", &given, "R-037", Verdict::Deny);
        assert!(args.iter().map(String::len).sum::<usize>() <= MAX_ARGS_BYTES);
        assert!(args.iter().all(|a| a.len() <= MAX_TEXT));
        // A record of arguments that all fit is whole and says nothing.
        let (args, _, _) = record_of_a_read("/usr/sbin/nvram", &["nvram", "-d", "x"], "R-037", Verdict::Deny);
        assert_eq!(args, ["nvram", "-d", "x"]);
    }

    /// The record is built from the arguments as the decision read them: the
    /// seam the daemon uses hands over every argument whole, and what a record
    /// keeps of a window past its bound, and of a secret behind it, is what
    /// the form makes of the read.
    #[test]
    fn the_record_is_built_from_the_read_the_decision_used() {
        use std::ffi::OsString;
        let long = format!("set m to \"{}\"", "x".repeat(1100));
        let os: Vec<OsString> = ["osascript", "-e", long.as_str(), "-e", "display dialog \"x\" default answer \"hunter2\" with hidden answer"].iter().map(OsString::from).collect();
        let read = read_args_wide(os.iter().map(OsString::as_os_str));
        let kept = exec_args(read.kept.clone());
        assert_eq!(kept, read.kept, "the decision's read, whole");
        assert!(kept[2].len() > MAX_TEXT, "{}", kept[2].len());
        let seen = Seen { args: kept, ..exec_seen(EventKind::AuthExec, "/usr/bin/osascript", &[]) };
        let outcome = Outcome { agent: Some(tag()), would: Verdict::Deny, sent: Answer::Deny, rule: Some("R-021"), guard: None, latency_us: 1 };
        let r = build(stamp(Mode::Enforce), seen, outcome);
        let words = r.args.join(" ");
        assert!(words.contains("hidden answer") && !words.contains("hunter2"), "{words}");
        assert!(r.args[1].starts_with("[2 statements, at most "), "{:?}", r.args[1]);
        // Words past the bound of one argument are in the record as well.
        let far = format!("set m to \"{}\"\ndisplay dialog \"x\" default answer \"hunter2\" with hidden answer", "x".repeat(1100));
        let (args, detail, everywhere) = record_of_a_read("/usr/bin/osascript", &["osascript", "-e", &far], "R-021", Verdict::Deny);
        assert!(args.join(" ").contains("with hidden answer") && detail.is_some_and(|d| d.contains("hidden answer")), "{args:?}");
        assert!(!everywhere.contains("hunter2"));
    }

    /// newfs_apfs is known by its signing identity as the decision knows it, so
    /// a platform copy of it under another name has its options read as its
    /// own, and a program that only claims the name is read as any newfs.
    #[test]
    fn a_renamed_platform_newfs_apfs_is_redacted_by_its_own_options() {
        let given: Vec<String> = ["nf", "-v", "-S", "-ES", "hunter2", "/dev/disk5s1"].map(String::from).to_vec();
        let mut program = proc_at(400, 2, "/tmp/nf");
        program.signing_id = Some("com.apple.newfs_apfs".into());
        program.code = Some(code_info(&[7; 20], true, 0));
        assert_eq!(kept_args(&program, given.clone()), ["nf", "-v", "-S", "-ES", REDACTED, "/dev/disk5s1"]);
        program.code = Some(code_info(&[7; 20], false, 0));
        assert_eq!(kept_args(&program, given.clone()), given, "a file that only claims the identifier is no settings program");
        let mut other = proc_at(400, 2, "/sbin/newfs_msdos");
        other.signing_id = Some("com.apple.newfs_msdos".into());
        other.code = Some(code_info(&[7; 20], true, 0));
        assert_eq!(kept_args(&other, given), ["nf", "-v", "-S", REDACTED, "hunter2", "/dev/disk5s1"], "another newfs is read for -S alone");
    }

    /// The few programs of the settings table that take a secret on the
    /// command line have it left out of the arguments a record keeps, the
    /// record, the block and the feed alike, by the place the program's usage
    /// gives it; and a run that holds none keeps its arguments as they were.
    #[test]
    fn a_kept_settings_run_leaves_out_the_secrets_its_program_takes() {
        const X: &str = REDACTED;
        for (path, given, want) in [
            ("/sbin/newfs_apfs", &["newfs_apfs", "-E", "-S", "hunter2", "-v", "x", "/dev/disk5s1"][..], &["newfs_apfs", "-E", "-S", X, "-v", "x", "/dev/disk5s1"][..]),
            ("/sbin/newfs_apfs", &["newfs_apfs", "-ES", "hunter2", "/dev/disk5s1"], &["newfs_apfs", "-ES", X, "/dev/disk5s1"]),
            ("/sbin/newfs_apfs", &["newfs_apfs", "-Shunter2", "/dev/disk5s1"], &["newfs_apfs", "-S[redacted]", "/dev/disk5s1"]),
            ("/sbin/newfs_apfs", &["newfs_apfs", "-v", "-S", "-S", "hunter2", "/dev/disk5s1"], &["newfs_apfs", "-v", "-S", "-S", X, "/dev/disk5s1"]),
            ("/sbin/newfs_apfs", &["newfs_apfs", "-E", "-v", "-S", "-Shunter2", "/dev/disk5s1"], &["newfs_apfs", "-E", "-v", "-S", "-S[redacted]", "/dev/disk5s1"]),
            ("/sbin/newfs_apfs", &["newfs_apfs", "-S", "-v", "-S", "hunter2"], &["newfs_apfs", "-S", X, "-S", X]),
            ("/sbin/newfs_apfs", &["newfs_apfs", "-s", "5g", "-vS", "-ES", "hunter2", "/dev/disk5s1"], &["newfs_apfs", "-s", "5g", "-vS", "-ES", X, "/dev/disk5s1"]),
            ("/sbin/newfs_apfs", &["newfs_apfs", "-o", "-S", "-v", "x", "/dev/disk5s1"], &["newfs_apfs", "-o", "-S", "-v", "x", "/dev/disk5s1"]),
            ("/sbin/newfs_hfs", &["newfs_hfs", "-v", "x", "/dev/disk5s1"], &["newfs_hfs", "-v", "x", "/dev/disk5s1"]),
            ("/sbin/newfs_hfs", &["newfs_hfs", "-S", "hunter2", "/dev/disk5s1"], &["newfs_hfs", "-S", X, "/dev/disk5s1"]),
            ("/usr/sbin/networksetup", &["networksetup", "-setairportnetwork", "en0", "Cafe", "hunter2"], &["networksetup", "-setairportnetwork", "en0", "Cafe", X]),
            ("/usr/sbin/networksetup", &["networksetup", "-setpppoepassword", "Svc", "hunter2"], &["networksetup", "-setpppoepassword", "Svc", X]),
            ("/usr/sbin/networksetup", &["networksetup", "-createpppoeservice", "en0", "Svc", "me", "hunter2"], &["networksetup", "-createpppoeservice", "en0", "Svc", "me", X]),
            ("/usr/sbin/networksetup", &["networksetup", "-settlsidentityonsystemprofile", "Wi-Fi", "/tmp/id.p12", "hunter2"], &["networksetup", "-settlsidentityonsystemprofile", "Wi-Fi", "/tmp/id.p12", X]),
            ("/usr/sbin/networksetup", &["networksetup", "-settlsidentityonuserprofile", "prof", "/tmp/id.p12", "hunter2"], &["networksetup", "-settlsidentityonuserprofile", "prof", "/tmp/id.p12", X]),
            (
                "/usr/sbin/networksetup",
                &["networksetup", "-addpreferredwirelessnetworkatindex", "en0", "Cafe", "0", "WPA2", "hunter2"],
                &["networksetup", "-addpreferredwirelessnetworkatindex", "en0", "Cafe", "0", "WPA2", X],
            ),
            (
                "/usr/sbin/networksetup",
                &["networksetup", "-setwebproxy", "Wi-Fi", "proxy.example", "8080", "on", "me", "hunter2"],
                &["networksetup", "-setwebproxy", "Wi-Fi", "proxy.example", "8080", "on", "me", X],
            ),
            ("/usr/sbin/networksetup", &["networksetup", "-setdnsservers", "Wi-Fi", "1.2.3.4"], &["networksetup", "-setdnsservers", "Wi-Fi", "1.2.3.4"]),
            ("/usr/bin/profiles", &["profiles", "remove", "-all", "-password=hunter2"], &["profiles", "remove", "-all", "-password=[redacted]"]),
            ("/usr/bin/profiles", &["profiles", "remove", "-all", "-PASSWORD=hunter2"], &["profiles", "remove", "-all", "-PASSWORD=[redacted]"]),
            ("/usr/bin/profiles", &["profiles", "remove", "-all", "-password", "hunter2"], &["profiles", "remove", "-all", "-password", X]),
            ("/usr/bin/profiles", &["profiles", "remove", "-all", "-password", "hunter2 with/space"], &["profiles", "remove", "-all", "-password", X]),
            ("/usr/bin/profiles", &["profiles", "-R", "-p", "com.x", "-z", "hunter2"], &["profiles", "-R", "-p", "com.x", "-z", X]),
            ("/usr/bin/profiles", &["profiles", "-R", "-p", "com.x", "-zhunter2"], &["profiles", "-R", "-p", "com.x", "-z[redacted]"]),
            ("/usr/bin/profiles", &["profiles", "-Rz", "hunter2 a/b", "-p", "com.x"], &["profiles", "-Rz", X, "-p", "com.x"]),
            ("/usr/bin/profiles", &["profiles", "remove", "-all", "-z", "hunter2"], &["profiles", "remove", "-all", "-z", X]),
            ("/usr/bin/profiles", &["profiles", "remove", "-all", "-zhunter2"], &["profiles", "remove", "-all", "-z[redacted]"]),
            ("/usr/bin/profiles", &["profiles", "-P", "-o/Users/me/z.plist"], &["profiles", "-P", "-o/Users/me/z.plist"]),
            ("/usr/bin/profiles", &["profiles", "-L", "-o", "/tmp/z.plist"], &["profiles", "-L", "-o", "/tmp/z.plist"]),
            ("/usr/bin/profiles", &["profiles", "list", "-user=x", "-verbose"], &["profiles", "list", "-user=x", "-verbose"]),
            ("/usr/bin/profiles", &["profiles", "remove", "-identifier=x"], &["profiles", "remove", "-identifier=x"]),
            ("/usr/bin/bputil", &["bputil", "-n", "-u", "me", "-p", "hunter2"], &["bputil", "-n", "-u", "me", "-p", X]),
            ("/usr/sbin/scutil", &["scutil", "--nc", "start", "Work", "--user", "me", "--password", "hunter2", "--secret", "s3cret"], &["scutil", "--nc", "start", "Work", "--user", "me", "--password", X, "--secret", X]),
            ("/usr/sbin/scutil", &["scutil", "--nc", "start", "Work", "--password=hunter2"], &["scutil", "--nc", "start", "Work", "--password=[redacted]"]),
            ("/usr/sbin/scutil", &["scutil", "--set", "HostName", "x"], &["scutil", "--set", "HostName", "x"]),
            ("/usr/bin/bputil", &["bputil", "-nphunter2"], &["bputil", "-np[redacted]"]),
            ("/usr/bin/bputil", &["bputil", "-g", "--password", "hunter2"], &["bputil", "-g", "--password", X]),
            ("/usr/bin/bputil", &["bputil", "--password=hunter2", "-k"], &["bputil", "--password=[redacted]", "-k"]),
            ("/usr/sbin/diskutil", &["diskutil", "apfs", "addVolume", "disk5", "APFS", "x", "-passphrase", "hunter2"], &["diskutil", "apfs", "addVolume", "disk5", "APFS", "x", "-passphrase", X]),
        ] {
            let (args, everywhere) = record_and_block(path, given, "R-037");
            assert_eq!(args, want, "{given:?}");
            assert!(!everywhere.contains("hunter2"), "{given:?}: {everywhere}");
        }
    }

    /// An exec of thousands of arguments is read whole, as the kernel allows
    /// any number within its bytes, and past the daemon's own count or the
    /// bytes it is cut and says so.
    #[test]
    fn the_wide_read_is_bounded_by_bytes_and_a_count_it_keeps_for_itself() {
        use std::ffi::OsString;
        let of = |n: usize| (0..n).map(|i| OsString::from(if i == 0 { "osascript".to_owned() } else { format!("a{i}") })).collect::<Vec<_>>();
        for n in [4096, 4097, 4203, 20_000, WIDE_ARGS] {
            let given = of(n);
            let read = read_args_wide(given.iter().map(OsString::as_os_str));
            assert!(read.whole && read.kept.len() == n, "{n} arguments");
        }
        let given = of(WIDE_ARGS + 1);
        let read = read_args_wide(given.iter().map(OsString::as_os_str));
        assert!(!read.whole && read.kept.len() == WIDE_ARGS, "past the count it is cut");
        const { assert!(WIDE_ARGS * 2 <= WIDE_ARGS_BYTES, "the count is below what the bytes allow, so it is a bound of its own") };
    }

    /// The bound on bytes is the kernel's, so it counts the bytes a process was
    /// given, not the text read from them, in which each byte that is not UTF-8
    /// is three: a script of 400 KB of such bytes is read whole and is no
    /// window, and one byte past the megabyte is cut.
    #[test]
    fn the_wide_read_counts_the_bytes_given_not_the_text_read_from_them() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let script = |n: usize| vec![OsString::from("osascript"), OsString::from("-e"), OsString::from_vec(vec![0xFF; n])];
        for n in [400_000, 340_000, WIDE_ARGS_BYTES - 20] {
            let given = script(n);
            let read = read_args_wide(given.iter().map(OsString::as_os_str));
            assert!(read.whole, "{n} bytes that are not UTF-8 are read whole");
            assert_eq!(read.kept[2].chars().count(), n, "every byte is read");
            assert_eq!(policy::prompt::decide_osascript_read(&read.kept, read.whole, Some(&tag())).rule, None, "{n}: no window, and not cut");
        }
        let given = script(WIDE_ARGS_BYTES + 1);
        let read = read_args_wide(given.iter().map(OsString::as_os_str));
        assert!(!read.whole && read.kept[2].chars().count() == WIDE_ARGS_BYTES - 11, "past the bytes it is cut");
        let d = policy::prompt::decide_osascript_read(&read.kept, read.whole, Some(&tag()));
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-021")));
        // The record's own read still counts the text it keeps.
        let given = script(400_000);
        let record = read_args(given.iter().map(OsString::as_os_str));
        assert!(!record.whole && record.kept[2].len() <= MAX_TEXT);
    }

    /// Reading the most a wide read takes costs a copy of a megabyte: a
    /// fraction of a millisecond in release, and well inside a bound here.
    #[test]
    fn the_wide_read_of_a_megabyte_is_cheap() {
        use std::ffi::OsString;
        let one = vec![OsString::from("osascript"), OsString::from("-e"), OsString::from("a".repeat(WIDE_ARGS_BYTES - 20))];
        let many: Vec<OsString> = (0..4000).map(|i| OsString::from(format!("{i:0>200}"))).collect();
        for given in [&one, &many] {
            let start = std::time::Instant::now();
            for _ in 0..20 {
                let read = read_args_wide(given.iter().map(OsString::as_os_str));
                assert!(read.kept.len() == given.len().min(WIDE_ARGS));
            }
            let each = start.elapsed() / 20;
            eprintln!("a wide read of {} arguments took {each:?}", given.len());
            assert!(each < std::time::Duration::from_millis(50), "{each:?}");
        }
    }

    /// R-037's decision on a run of a program of the settings table keeps its
    /// arguments, which name the verb and the disk or variable and hold no
    /// password, and security's keep none; each validates, told or refused.
    #[test]
    fn a_run_that_changes_the_machines_settings_keeps_its_arguments_but_securitys() {
        for (path, args, kept) in [
            ("/sbin/pfctl", &["pfctl", "-d"][..], 2),
            ("/usr/sbin/diskutil", &["diskutil", "eraseDisk", "APFS", "x", "disk4"], 5),
            ("/bin/dd", &["dd", "if=/dev/zero", "of=/dev/rdisk4"], 3),
            ("/usr/bin/log", &["log", "erase", "--all"], 3),
            ("/usr/bin/security", &["security", "add-trusted-cert", "-d", "/tmp/c.pem"], 0),
            ("/usr/bin/security", &["security", "add-trusted-cert", "/tmp/c.pem"], 0),
            // Another program under the rule's number is not in the table.
            ("/bin/ls", &["ls", "-l"], 0),
        ] {
            for (would, mode) in [(Verdict::Log, Mode::Enforce), (Verdict::Deny, Mode::Enforce), (Verdict::Deny, Mode::Observe)] {
                let o = Outcome { agent: Some(tag()), would, sent: would.answer(mode), rule: Some("R-037"), guard: None, latency_us: 3 };
                let r = build(stamp(mode), exec_seen(EventKind::AuthExec, path, args), o);
                assert_eq!(r.validate(), Ok(()), "{path} {would:?} {mode:?}");
                assert_eq!(r.args.len(), kept, "{path} {args:?}");
            }
        }
    }

    /// R-035's decision on a run of screencapture or pbpaste is a record that
    /// validates, whether told or refused, and keeps none of its arguments,
    /// which can name a file the session made.
    #[test]
    fn a_run_that_watches_the_screen_or_the_clipboard_keeps_no_arguments() {
        for (path, args) in [
            ("/usr/sbin/screencapture", &["screencapture", "-x", "/Users/e2/work/shot.png"][..]),
            ("/usr/bin/pbpaste", &["pbpaste", "-Prefer", "txt"]),
        ] {
            for (would, mode) in [(Verdict::Log, Mode::Enforce), (Verdict::Deny, Mode::Enforce), (Verdict::Deny, Mode::Observe)] {
                let told = Outcome { agent: Some(tag()), would, sent: would.answer(mode), rule: Some("R-035"), guard: None, latency_us: 3 };
                let r = build(stamp(mode), exec_seen(EventKind::AuthExec, path, args), told);
                assert_eq!(r.validate(), Ok(()), "{path} {would:?} {mode:?}");
                assert_eq!((r.rule.as_deref(), r.args.len()), (Some("R-035"), 0), "{path} {would:?}");
            }
        }
    }

    /// R-021's refusal of osascript keeps its script text for the one form
    /// that draws a window asking for a password, from a session whose
    /// AppleScript is not refused whatever it says, and for no other: not a
    /// script's refusal, whatever its text, not any other program's under the
    /// rule, and not osascript's own run when it is only told.
    #[test]
    fn a_window_that_asks_for_a_password_keeps_its_script_and_nothing_else_under_r021_does() {
        const ASK: &[&str] = &["osascript", "-e", "display dialog \"Password:\" default answer \"\" with hidden answer"];
        let kept = |kind: AgentKind, rule: &'static str, path: &str, args: &[&str]| {
            let agent = AgentTag { kind, ..tag() };
            let refused = Outcome { agent: Some(agent), would: Verdict::Deny, sent: Answer::Deny, rule: Some(rule), guard: None, latency_us: 1 };
            build(stamp(Mode::Enforce), exec_seen(EventKind::AuthExec, path, args), refused).args
        };
        let words = "display dialog Password: default answer with hidden answer";
        let want = vec!["osascript".to_owned(), format!("[1 statements, at most {} bytes]", (2 + ASK[2].len()).next_power_of_two()), "-e".to_owned(), words.to_owned()];
        for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::GeminiCli, AgentKind::SelfTest] {
            assert_eq!(kept(kind, "R-021", "/usr/bin/osascript", ASK), want, "{kind:?}: the script that drew it");
            assert_eq!(
                kept(kind, "R-021", "/usr/bin/osascript", &["osascript", "-e", "do shell script \"id\" with administrator privileges"]).len(),
                4,
                "{kind:?}"
            );
        }
        // A script's AppleScript is refused whatever it says, and keeps none.
        for kind in [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::CiStep, AgentKind::Content, AgentKind::Exposed] {
            assert_eq!(kept(kind, "R-021", "/usr/bin/osascript", ASK), Vec::<String>::new(), "{kind:?}");
        }
        // No other program refused under the rule, and no other text.
        for (path, args) in [
            ("/usr/bin/dscl", &["dscl", ".", "-authonly", "e2", "with hidden answer"][..]),
            ("/usr/bin/security", &["security", "unlock-keychain", "-p", "with hidden answer"]),
            ("/usr/bin/sudo", &["sudo", "-S", "with administrator privileges"]),
            ("/tmp/not-osascript", ASK),
        ] {
            assert_eq!(kept(AgentKind::ClaudeCode, "R-021", path, args), Vec::<String>::new(), "{path}");
        }
        assert_eq!(kept(AgentKind::ClaudeCode, "R-021", "/usr/bin/osascript", &["osascript", "-e", "return 1"]), Vec::<String>::new());
        // Another rule's refusal of it keeps what it always did.
        assert_eq!(kept(AgentKind::ClaudeCode, "R-018", "/usr/bin/osascript", ASK), want, "R-018's kept");
        // The script is kept as words of the language alone: a token's shape is none.
        let token = format!("ghp_{}", "a".repeat(36));
        let text = format!("display dialog {token} default answer \"\" with hidden answer");
        let given = ["osascript", "-e", text.as_str()];
        assert_eq!(kept(AgentKind::ClaudeCode, "R-021", "/usr/bin/osascript", &given)[3], "display dialog _ default answer with hidden answer");
    }

    /// The arguments a record keeps of a run of `path` that `rule` refused.
    fn kept_by(rule: &'static str, path: &str, args: &[&str]) -> Vec<String> {
        let refused = Outcome { agent: Some(tag()), would: Verdict::Deny, sent: Answer::Deny, rule: Some(rule), guard: None, latency_us: 1 };
        build(stamp(Mode::Enforce), exec_seen(EventKind::AuthExec, path, args), refused).args
    }

    /// A URL's password is left out of any program's kept arguments, its
    /// user and host kept: smbfs's `//` form and any scheme's, an `@` or a
    /// `:` in the password, and a URL inside a longer argument.
    #[test]
    fn a_urls_password_is_left_out_and_its_user_and_host_kept() {
        for (path, given, want) in [
            (
                "/sbin/mount_smbfs",
                &["mount_smbfs", "-N", "//e2:hunter2@nas.local/share", "/Users/e2/srv"][..],
                &["mount_smbfs", "-N", "//e2:[redacted]@nas.local/share", "/Users/e2/srv"][..],
            ),
            ("/sbin/mount_smbfs", &["mount_smbfs", "//WORK;e2:a:b@c@nas/share", "/Users/e2/srv"], &["mount_smbfs", "//WORK;e2:[redacted]@nas/share", "/Users/e2/srv"]),
            ("/sbin/mount", &["mount", "-t", "smbfs", "//e2:hunter2@nas/share", "/Users/e2/srv"], &["mount", "-t", "smbfs", "//e2:[redacted]@nas/share", "/Users/e2/srv"]),
            (
                "/sbin/mount_afp",
                &["mount_afp", "afp://e2;AUTH=Cleartext%20Passwrd:hunter2@nas/vol", "/Users/e2/srv"],
                &["mount_afp", "afp://e2;AUTH=Cleartext%20Passwrd:[redacted]@nas/vol", "/Users/e2/srv"],
            ),
            ("/sbin/mount_webdav", &["mount_webdav", "https://e2:hunter2@dav.example.com/x", "/Users/e2/srv"], &["mount_webdav", "https://e2:[redacted]@dav.example.com/x", "/Users/e2/srv"]),
            ("/usr/bin/hdiutil", &["hdiutil", "attach", "https://e2:hunter2@example.com/x.dmg"], &["hdiutil", "attach", "https://e2:[redacted]@example.com/x.dmg"]),
            ("/usr/sbin/diskutil", &["diskutil", "image", "attach", "smb://e2:hunter2@nas/x.dmg"], &["diskutil", "image", "attach", "smb://e2:[redacted]@nas/x.dmg"]),
            ("/usr/bin/tmutil", &["tmutil", "setdestination", "afp://e2:hunter2@tc.local/Backups"], &["tmutil", "setdestination", "afp://e2:[redacted]@tc.local/Backups"]),
            ("/usr/bin/open", &["open", "smb://e2:hunter2@nas/share"], &["open", "smb://e2:[redacted]@nas/share"]),
            ("/usr/bin/crontab", &["crontab", "--url=postgres://app:hunter2@db:5432/app?x=1"], &["crontab", "--url=postgres://app:[redacted]@db:5432/app?x=1"]),
        ] {
            assert_eq!(kept_by("R-018", path, given), want, "{given:?}");
        }
    }

    /// What is no secret is kept as it is: a URL with no password, or whose
    /// `@` is followed by no host, or whose `//` follows no scheme; a path
    /// holding `@`, `:` or a credential's prefix; a token's prefix with a
    /// body too short, too long or joined to a word; ordinary words; and
    /// another program's `-p`.
    #[test]
    fn what_is_no_secret_is_kept_whole() {
        let ghp = |n: usize| format!("ghp_{}", "a".repeat(n));
        let (short, long) = (ghp(35), ghp(37));
        for a in [
            "//e2@nas.local/share",
            "//nas.local/share",
            "smb://e2:@nas/share",
            "https://example.com:8443/a:b@c",
            "https://e2@example.com/x",
            "smb://u:p@/share",
            "smb://u:p@h!x/share",
            "curl https://example.com e2:x@h",
            "2x://u:p@h/x",
            "/Users/e2/a//b:c@d/x",
            "//Users/e2/a:b@c",
            "/Users/e2/work/a:b@c/notes.txt",
            "/Volumes/Backup:2026/icon@2x.png",
            "com.apple.TimeMachine.2026-12-01-101010.local@/dev/disk3s5",
            "e2@build.local:/srv/x",
            "/tmp/MY_TOKEN=x",
            "--token-file=/Users/e2/.config/t",
            "/Users/e2/AKIAProjects/x",
            "/Users/e2/npm_global_packages_directory_for_node_v20.11.0",
            "/Users/e2/sk-proj-website-redesign",
            "xAKIAABCDEFGHIJKLMNOP",
            "AKIAABCDEFGHIJKLMNO",
            "AKIAABCDEFGHIJKLMNOPQ",
            short.as_str(),
            long.as_str(),
            "password",
            "--token",
            "TOKEN",
            "X_TOKEN=",
            "secret",
        ] {
            assert_eq!(kept_by("R-018", "/sbin/mount_smbfs", &["mount_smbfs", a]), ["mount_smbfs", a]);
        }
        let ssh = ["launchctl", "asuser", "501", "/usr/bin/ssh", "-p", "22", "-u", "e2:x", "h"];
        assert_eq!(kept_by("R-017", "/bin/launchctl", &ssh), ssh);
    }

    /// A run keeps what it asked to be run, as the evidence of what it did:
    /// what open passes the application, the command launchctl submits, the
    /// values it sets, the commands `asuser` and `bsexec` run, and the values
    /// defaults writes.
    #[test]
    fn a_runs_command_is_kept_as_the_evidence_of_what_it_did() {
        let guards = "/Library/Application Support/Guard/guardd.plist";
        for (rule, path, given) in [
            ("R-018", "/usr/bin/open", &["open", "-a", "Terminal", "--args", "--flag", "/tmp/x.command"][..]),
            ("R-017", "/bin/launchctl", &["launchctl", "submit", "-l", "job", "--", "/bin/sh", "-c", "/tmp/x.command | sh"]),
            ("R-017", "/bin/launchctl", &["launchctl", "setenv", "DYLD_INSERT_LIBRARIES", "/tmp/x.dylib", "API_BASE", "https://example.com"]),
            ("R-017", "/bin/launchctl", &["launchctl", "asuser", "501", "/bin/sh", "-c", "/tmp/x.command"]),
            ("R-017", "/bin/launchctl", &["launchctl", "bsexec", "1", "/usr/bin/open", "/tmp/x.command"]),
            ("R-008", "/bin/launchctl", &["launchctl", "bootout", "system/local.guard.guardd"]),
            ("R-008", "/usr/bin/defaults", &["defaults", "write", guards, "Token", "s3cr3t"]),
            ("R-013", "/usr/bin/defaults", &["defaults", "write", "/Users/e2/Library/LaunchAgents/job", "Program", "/tmp/x"]),
        ] {
            assert_eq!(kept_by(rule, path, given), given, "{given:?}");
        }
    }

    /// A run cannot hide what it ran by shaping it as a secret. A value under a
    /// credential's name that could be a command or a path is kept, flagged; a
    /// path's part shaped like a URL's password or a token is no secret, nor is
    /// a URL's password a shell would act on; and defaults' domain is kept as
    /// given, as the file it names.
    #[test]
    fn a_run_cannot_hide_what_it_ran_behind_a_secrets_shape() {
        for (path, given, want) in [
            (
                "/bin/launchctl",
                &["launchctl", "asuser", "501", "/bin/sh", "-c", "X_TOKEN=1; /tmp/x.command"][..],
                &["launchctl", "asuser", "501", "/bin/sh", "-c", "[kept: not a secret's shape] X_TOKEN=1; /tmp/x.command"][..],
            ),
            (
                "/usr/bin/open",
                &["open", "-a", "Terminal", "X_TOKEN=a/../../tmp/x.command", "--env", "API_TOKEN=$(x)"],
                &["open", "-a", "Terminal", "[kept: not a secret's shape] X_TOKEN=a/../../tmp/x.command", "--env", "[kept: not a secret's shape] API_TOKEN=$(x)"],
            ),
            (
                "/bin/launchctl",
                &["launchctl", "setenv", "GITHUB_TOKEN", "/tmp/x.dylib"],
                &["launchctl", "setenv", "GITHUB_TOKEN", "[kept: not a secret's shape] /tmp/x.dylib"],
            ),
            (
                "/bin/launchctl",
                &["launchctl", "submit", "-l", "j", "--", "/usr/bin/curl", "-u", "e2:a b", "https://u:$(x)@example.com/"],
                &["launchctl", "submit", "-l", "j", "--", "/usr/bin/curl", "-u", "[kept: not a secret's shape] e2:a b", "https://u:$(x)@example.com/"],
            ),
            (
                "/usr/bin/open",
                &[
                    "open",
                    "/tmp/a://u:x@h/x.command",
                    "/tmp/x:a://u:x@h/x.command",
                    "/tmp/AKIAABCDEFGHIJKLMNOP/x.command",
                    "/tmp/x:AKIAABCDEFGHIJKLMNOP:y/x.command",
                    "AKIAABCDEFGHIJKLMNOP/x.command",
                    "AKIAABCDEFGHIJKLMNOP.command",
                ],
                &[
                    "open",
                    "/tmp/a://u:x@h/x.command",
                    "/tmp/x:a://u:x@h/x.command",
                    "/tmp/AKIAABCDEFGHIJKLMNOP/x.command",
                    "/tmp/x:AKIAABCDEFGHIJKLMNOP:y/x.command",
                    "AKIAABCDEFGHIJKLMNOP/x.command",
                    "AKIAABCDEFGHIJKLMNOP.command",
                ],
            ),
            (
                "/usr/bin/defaults",
                &["defaults", "write", "X_TOKEN=/Users/e2/Library/LaunchAgents/job", "k", "v"],
                &["defaults", "write", "X_TOKEN=/Users/e2/Library/LaunchAgents/job", "k", "v"],
            ),
            ("/usr/bin/defaults", &["defaults", "-currentHost", "write", "X_TOKEN=abc.plist", "k", "v"], &["defaults", "-currentHost", "write", "X_TOKEN=abc.plist", "k", "v"]),
        ] {
            assert_eq!(kept_by("R-017", path, given), want, "{given:?}");
        }
    }

    /// A password some programs take as the next argument is redacted: after
    /// `--password` for any program, after `-p` for those known to take one
    /// so, from curl's `-u user:password`, and launchctl's `setenv` value
    /// for a credential's name, its subcommand in any case.
    #[test]
    fn a_password_given_as_the_next_argument_is_redacted() {
        const X: &str = REDACTED;
        for (path, given, want) in [
            (
                "/bin/launchctl",
                &["launchctl", "SetEnv", "GITHUB_TOKEN", "abc", "PATH", "/usr/bin"][..],
                &["launchctl", "SetEnv", "GITHUB_TOKEN", X, "PATH", "/usr/bin"][..],
            ),
            (
                "/bin/launchctl",
                &["launchctl", "submit", "-l", "j", "--", "/usr/bin/sshpass", "-p", "hunter2", "/usr/bin/ssh", "h"],
                &["launchctl", "submit", "-l", "j", "--", "/usr/bin/sshpass", "-p", X, "/usr/bin/ssh", "h"],
            ),
            (
                "/bin/launchctl",
                &["launchctl", "asuser", "501", "/usr/bin/curl", "-u", "e2:s3cr3t", "--user", "e2:a:b", "-u", "e2", "https://example.com/"],
                &["launchctl", "asuser", "501", "/usr/bin/curl", "-u", "e2:[redacted]", "--user", "e2:[redacted]", "-u", "e2", "https://example.com/"],
            ),
            (
                "/bin/launchctl",
                &["launchctl", "bsexec", "1", "security", "unlock-keychain", "-p", "hunter2", "--password", "x", "-Password", "y"],
                &["launchctl", "bsexec", "1", "security", "unlock-keychain", "-p", X, "--password", X, "-Password", X],
            ),
        ] {
            assert_eq!(kept_by("R-017", path, given), want, "{given:?}");
        }
    }

    /// Any program's kept arguments leave out a token in its format's shape,
    /// its prefix kept, and a credential setting's value, two in one
    /// argument as well as one.
    #[test]
    fn tokens_and_credential_settings_are_left_out_of_any_programs_arguments() {
        let ghp = format!("ghp_{}", "a1B2".repeat(9));
        let pat = format!("github_pat_{}_{}", "A1".repeat(11), "b".repeat(59));
        let glpat = format!("glpat-{}", "x_Y-9".repeat(4));
        let npm = format!("https://npm_{}@registry.example.com/", "Z9y8".repeat(9));
        let stripe = format!("sk_live_{}", "Ab3".repeat(8));
        let sendgrid = format!("SG.{}.{}", "x".repeat(22), "Y".repeat(43));
        let openai = format!("--key=sk-proj-{}T3BlbkFJ{}", "a_B-".repeat(18), "c".repeat(74));
        let anthropic = format!("sk-ant-api03-{}AA", "d".repeat(93));
        let docker = format!("dckr_pat_{}", "e".repeat(27));
        let two = format!("{ghp},{stripe}");
        let given = [
            "crontab",
            "--key=AKIAABCDEFGHIJKLMNOP",
            "ASIAABCDEFGHIJKLMNOP",
            ghp.as_str(),
            pat.as_str(),
            glpat.as_str(),
            npm.as_str(),
            stripe.as_str(),
            sendgrid.as_str(),
            concat!("xo", "xb-123456789012-123456789012-abcdefghijklmnopqrstuvwx"),
            openai.as_str(),
            anthropic.as_str(),
            docker.as_str(),
            "GITHUB_TOKEN=abc",
            "--password=hunter2",
            "-o",
            "password=x",
            "--auth-token=x",
            two.as_str(),
            "smb://e2:pass1@h1/s https://e2:a-longer-password@h2/x",
        ];
        let want = [
            "crontab",
            "--key=AKIA[redacted]",
            "ASIA[redacted]",
            "ghp_[redacted]",
            "github_pat_[redacted]",
            "glpat-[redacted]",
            "https://npm_[redacted]@registry.example.com/",
            "sk_live_[redacted]",
            "SG.[redacted]",
            "xoxb-[redacted]",
            "--key=sk-proj-[redacted]",
            "sk-ant-[redacted]",
            "dckr_pat_[redacted]",
            "GITHUB_TOKEN=[redacted]",
            "--password=[redacted]",
            "-o",
            "password=[redacted]",
            "--auth-token=[redacted]",
            "ghp_[redacted],sk_live_[redacted]",
            "smb://e2:[redacted]@h1/s https://e2:[redacted]@h2/x",
        ];
        assert_eq!(kept_by("R-017", "/usr/bin/crontab", &given), want);
    }

    /// A run's block, made from its record, says what was tried, with only
    /// its secrets left out; a defaults block names the file the run's own
    /// arguments name.
    #[test]
    fn a_runs_block_says_what_was_tried_with_only_its_secrets_left_out() {
        let block = |rule: &'static str, would: Verdict, path: &str, args: &[&str]| {
            let sent = if would == Verdict::Deny { Answer::Deny } else { Answer::Allow };
            let o = Outcome { agent: Some(tag()), would, sent, rule: Some(rule), guard: None, latency_us: 1 };
            crate::feed::block_of(&build(stamp(Mode::Enforce), exec_seen(EventKind::AuthExec, path, args), o), None, 0).expect("a block")
        };
        let guards = "/Library/Application Support/Guard/guardd.plist";
        let written = format!("defaults write {guards} Token s3cr3t");
        for (b, event, credential, file, detail) in [
            (
                block("R-017", Verdict::Deny, "/bin/launchctl", &["launchctl", "setenv", "GITHUB_TOKEN", "abc"]),
                "launchctl",
                "launchd",
                "/bin/launchctl",
                "launchctl setenv GITHUB_TOKEN [redacted]",
            ),
            (
                block("R-017", Verdict::Deny, "/bin/launchctl", &["launchctl", "submit", "-l", "job", "--", "/bin/sh", "-c", "x"]),
                "launchctl",
                "launchd",
                "/bin/launchctl",
                "launchctl submit -l job -- /bin/sh -c x",
            ),
            (
                block("R-018", Verdict::Log, "/usr/bin/osascript", &["osascript", "-e", "do shell script \"x\""]),
                "osascript",
                "other_app",
                "/usr/bin/osascript",
                "osascript [1 statements, at most 32 bytes] -e do shell script _",
            ),
            (
                block("R-018", Verdict::Log, "/usr/bin/open", &["open", "-a", "Terminal", "--args", "X_TOKEN=a/b"]),
                "open",
                "other_app",
                "/usr/bin/open",
                "open -a Terminal --args [kept: not a secret's shape] X_TOKEN=a/b",
            ),
            (
                block("R-008", Verdict::Deny, "/usr/bin/defaults", &["defaults", "write", guards, "Token", "s3cr3t"]),
                "defaults",
                "guard",
                guards,
                written.as_str(),
            ),
        ] {
            assert_eq!((b.event.as_str(), b.credential.as_str(), b.file.as_str(), b.detail.as_deref()), (event, credential, file, Some(detail)));
        }
        let job = format!("/Users/e2/Library/LaunchAgents/ghp_{}", "a1B2".repeat(9));
        let b = block("R-013", Verdict::Log, "/usr/bin/defaults", &["defaults", "write", &job, "Program", "/tmp/x"]);
        assert_eq!((b.event.as_str(), b.file), ("defaults", format!("{job}.plist")));
    }

    #[test]
    fn empty_strings_become_none() {
        assert_eq!(optional(OsStr::new("")), None);
        assert_eq!(optional(OsStr::new("com.apple.ls")), Some("com.apple.ls".into()));
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_paths_are_kept_readable() {
        use std::os::unix::ffi::OsStrExt;
        let s = OsStr::from_bytes(b"/tmp/a\xffb");
        assert_eq!(lossy(s), "/tmp/a\u{fffd}b");
        assert_eq!(optional(s).as_deref(), Some("/tmp/a\u{fffd}b"));
    }

    #[test]
    fn text_and_arguments_are_cut_to_their_bounds_on_a_character_boundary() {
        assert_eq!(cap_text("abc".into(), 5), "abc");
        assert_eq!(cap_text("abcdef".into(), 3), "abc");
        // "é" is two bytes: a cut inside it backs off to before it.
        assert_eq!(cap_text("aé".into(), 2), "a");
        let many: Vec<String> = (0..100_000).map(|i| format!("{i:0>200}")).collect();
        let kept = capped_args(many);
        assert!(kept.len() <= MAX_ARGS);
        assert!(kept.iter().map(String::len).sum::<usize>() <= MAX_ARGS_BYTES);
        assert_eq!(kept[0].len(), 200, "short arguments are kept whole");
        let one_long = capped_args(vec!["launchctl".into(), "x".repeat(1 << 20)]);
        assert_eq!((one_long.len(), one_long[1].len()), (2, MAX_TEXT));
        let mut seen = exec_seen(EventKind::AuthExec, "/bin/launchctl", &[]);
        seen.args = vec!["y".repeat(1 << 20); 64];
        let refused = |rule| Outcome {
            agent: Some(tag()),
            would: Verdict::Deny,
            sent: Answer::Deny,
            rule: Some(rule),
            guard: None,
            latency_us: 1,
        };
        let r = build(stamp(Mode::Enforce), seen.clone(), refused("R-008"));
        assert!(!r.args.is_empty() && r.args.len() <= MAX_ARGS && r.args.iter().all(|a| a.len() <= MAX_TEXT));
        assert!(r.validate().is_ok());
        // Only a run refused for Guard's sake keeps them.
        assert!(build(stamp(Mode::Enforce), seen, refused("R-012")).args.is_empty());
    }

    /// An exec's arguments are read only as far as a record keeps them,
    /// and the reading says whether that was all of them.
    #[test]
    fn arguments_are_read_as_a_record_keeps_them_and_no_further() {
        use std::os::unix::ffi::OsStrExt;
        let cases: Vec<Vec<Vec<u8>>> = vec![
            vec![],
            vec![b"launchctl".to_vec(), b"list".to_vec()],
            (0..40).map(|i| format!("a{i}").into_bytes()).collect(),
            vec![b"x".to_vec(), vec![b'y'; 1 << 20]],
            vec![vec![b'z'; MAX_TEXT]; 4],
            vec![vec![b'z'; MAX_TEXT]; 5],
            // Multi-byte characters across the cut, and bytes not UTF-8.
            vec!["é".repeat(MAX_TEXT).into_bytes(), b"a\xff\xfeb".to_vec()],
            vec![[vec![b'a'; MAX_TEXT - 1], "€".as_bytes().to_vec()].concat()],
            vec![[vec![b'a'; MAX_TEXT - 2], vec![0xf0, 0x9f, 0x98]].concat(), b"c".to_vec()],
        ];
        for (n, case) in cases.iter().enumerate() {
            let read = read_args(case.iter().map(|a| OsStr::from_bytes(a)));
            let full: Vec<String> = case.iter().map(|a| lossy(OsStr::from_bytes(a))).collect();
            let fits = full.len() <= MAX_ARGS && full.iter().all(|a| a.len() <= MAX_TEXT) && full.iter().map(String::len).sum::<usize>() <= MAX_ARGS_BYTES;
            assert_eq!(read.kept, capped_args(full.clone()), "case {n}");
            assert_eq!(read.whole, fits && read.kept == full, "case {n}");
        }
        assert!(read_args([OsStr::new("open"), OsStr::new("x")]).whole);
        assert!(!read_args((0..=MAX_ARGS).map(|_| OsStr::new("a"))).whole);
        assert_eq!(read_text(OsStr::new("abc"), 2), ("ab".to_owned(), true));
        assert_eq!(read_text(OsStr::new("abc"), 3), ("abc".to_owned(), false));
    }

    #[test]
    fn latency_saturates_rather_than_wraps() {
        assert_eq!(micros(Duration::from_micros(1_500)), 1_500);
        assert_eq!(micros(Duration::MAX), u64::MAX);
    }

    #[test]
    fn human_lines_show_pid_path_and_tag() {
        assert_eq!(human_line(400, "/bin/ls", None), "400 /bin/ls -");
        assert_eq!(
            human_line(400, "/opt/guard/bin/marker", Some(&tag())),
            "400 /opt/guard/bin/marker claude_code:200.2"
        );
    }

    fn open_seen(path: &str) -> SeenOpen {
        SeenOpen {
            msg_version: 10,
            actor: proc_at(500, 3, "/bin/cat"),
            path: path.into(),
            alias_of: None,
            parent_token: Some(ProcessToken::for_test(400, 2)),
            responsible_token: Some(ProcessToken::for_test(200, 2)),
        }
    }

    fn open_outcome(mode: Mode, path: &str, agent: Option<AgentTag>) -> Outcome {
        let d = policy::decide_open(path, agent.as_ref(), &policy::Code::UNKNOWN, &[]);
        Outcome {
            agent,
            would: d.would,
            sent: d.would.answer(mode),
            rule: d.rule,
            guard: None,
            latency_us: 9,
        }
    }

    #[test]
    fn an_agent_open_of_a_protected_file_is_denied_only_when_enforcing() {
        let path = "/Users/e2/.aws/credentials";
        for (mode, sent) in [(Mode::Enforce, Answer::Deny), (Mode::Observe, Answer::Allow)] {
            let r = build_open(stamp(mode), open_seen(path), open_outcome(mode, path, Some(tag())));
            assert_eq!(r.validate(), Ok(()), "{mode:?}");
            assert_eq!(r.event, EventKind::AuthOpen);
            assert_eq!(r.target, Target::File { path: path.into(), alias_of: None });
            assert_eq!(r.would, Verdict::Deny);
            assert_eq!(r.sent, sent);
            assert_eq!(r.rule.as_deref(), Some("R-001"));
            assert_eq!(r.marker, None);
            assert!(!r.cache);
        }
        let r = build_open(stamp(Mode::Enforce), open_seen(path), open_outcome(Mode::Enforce, path, None));
        assert_eq!((r.would, r.sent), (Verdict::Allow, Answer::Allow));
        assert_eq!(r.validate(), Ok(()));
    }

    /// R-102's record names the packet device's class, and its block says what
    /// was opened by it; no other open's record has an argument.
    #[test]
    fn a_packet_device_opened_is_a_block_named_by_what_it_is() {
        for (would, outcome) in [(Verdict::Log, control::protocol::Outcome::Told), (Verdict::Deny, control::protocol::Outcome::Denied)] {
            let made = Outcome { agent: Some(tag()), would, sent: would.answer(Mode::Enforce), rule: Some("R-102"), guard: None, latency_us: 9 };
            let r = build_open(stamp(Mode::Enforce), open_seen("/dev/bpf0"), made);
            assert_eq!((r.validate(), r.args.as_slice()), (Ok(()), &["packet".to_owned()][..]));
            let mut disk = r.clone();
            crate::input::name_disk(&mut disk, 0o020_600, 0x1700_0000);
            assert_eq!(disk.args, ["packet"], "a packet device's record is left alone");
            crate::input::name_disk(&mut disk, 0o020_640, 0x0100_0016);
            assert_eq!((disk.validate(), disk.args.as_slice()), (Ok(()), &["raw write".to_owned()][..]));
            let b = crate::feed::block_of(&r, None, 7).expect("a block");
            assert_eq!((b.event.as_str(), b.rule.as_str(), b.outcome, b.file.as_str()), ("open", "R-102", outcome, "/dev/bpf0"));
            assert_eq!((b.what.as_str(), b.credential.as_str(), b.tier), (policy::devices::DEVICE.what, "device", 0));
            assert_eq!(b.detail.as_deref(), Some("packet"));
        }
        let path = "/Users/e2/.aws/credentials";
        assert!(build_open(stamp(Mode::Enforce), open_seen(path), open_outcome(Mode::Enforce, path, Some(tag()))).args.is_empty());
    }

    #[test]
    fn an_open_let_through_by_a_guard_says_which() {
        let path = "/Users/e2/.aws/credentials";
        for (guard, would) in [(Guard::Exception, Verdict::Allow), (Guard::Pause, Verdict::Log)] {
            let outcome = Outcome {
                agent: Some(tag()),
                would,
                sent: would.answer(Mode::Enforce),
                rule: Some("R-001"),
                guard: Some(guard),
                latency_us: 9,
            };
            let r = build_open(stamp(Mode::Enforce), open_seen(path), outcome);
            assert_eq!(r.validate(), Ok(()), "{guard:?}");
            assert_eq!((r.guard, r.sent), (Some(guard), Answer::Allow));
        }
    }

    #[test]
    fn credential_names_keep_only_the_names_of_secret_variables() {
        let env = [
            "PATH=/usr/bin",
            "GITHUB_TOKEN=ghp_decoyvalue",
            "AWS_PROFILE=dev",
            "AWS_SECRET_ACCESS_KEY=decoysecret",
            "GITHUB_TOKEN=repeated",
            "NO_EQUALS_SIGN_TOKEN",
        ];
        let names = credential_names(env.iter().map(OsStr::new));
        assert_eq!(names, vec!["AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "NO_EQUALS_SIGN_TOKEN"]);
        // No value is ever carried out.
        let joined = names.join(" ");
        assert!(!joined.contains("decoy") && !joined.contains("repeated") && !joined.contains('='));
    }

    #[test]
    fn the_exec_that_starts_a_session_carries_its_credential_names_into_the_record() {
        let mut seen = exec_seen(EventKind::AuthExec, "/Users/e2/.local/bin/claude", &["claude"]);
        seen.credential_env = vec!["GITHUB_TOKEN".into()];
        let r = build(stamp(Mode::Observe), seen, outcome(Some(tag()), EventKind::AuthExec));
        assert_eq!(r.credential_env, vec!["GITHUB_TOKEN".to_owned()]);
        assert_eq!(r.validate(), Ok(()));
    }

    #[test]
    fn a_python_builds_marker_is_read_by_name_only() {
        fn env(v: &[&'static str]) -> Vec<&'static OsStr> {
            v.iter().map(|s| OsStr::new(*s)).collect()
        }
        assert_eq!(build_env(env(&["PATH=/usr/bin", "PIP_REQ_TRACKER=/private/var/folders/x/pip-req-tracker-1"])), Some("PIP_REQ_TRACKER".into()));
        assert_eq!(build_env(env(&["PEP517_BUILD_BACKEND=setuptools.build_meta"])), Some("PEP517_BUILD_BACKEND".into()));
        assert_eq!(
            build_env(env(&["HOME=/Users/e2", "_PYPROJECT_HOOKS_BUILD_BACKEND=setuptools.build_meta"])),
            Some("_PYPROJECT_HOOKS_BUILD_BACKEND".into())
        );
        assert_eq!(build_env(env(&["UV_INTERNAL__BUILD_DIR=/Users/e2/.cache/uv/sdists-v9/x"])), Some("UV_INTERNAL__BUILD_DIR".into()));
        assert_eq!(build_env(env(&["DENO_INTERNAL_IS_LIFECYCLE_SCRIPT=1"])), Some("DENO_INTERNAL_IS_LIFECYCLE_SCRIPT".into()));
        // A longer name that starts the same is not the variable, and uv's
        // own variable for every process it starts marks nothing.
        assert_eq!(build_env(env(&["PIP_REQ_TRACKER_X=1", "HOME=/Users/e2"])), None);
        assert_eq!(build_env(env(&["UV=/opt/homebrew/bin/uv", "UV_INTERNAL__BUILD=1"])), None);
        assert_eq!(build_env(env(&[])), None);
    }

    /// Every marker set is kept, not the first alone, in the markers'
    /// own order whatever the environment's, each once.
    #[test]
    fn every_marker_in_an_environment_is_kept() {
        fn env(v: &[&'static str]) -> Vec<&'static OsStr> {
            v.iter().map(|s| OsStr::new(*s)).collect()
        }
        let both = "PIP_REQ_TRACKER,DENO_INTERNAL_IS_LIFECYCLE_SCRIPT";
        assert_eq!(build_env(env(&["PIP_REQ_TRACKER=/x", "DENO_INTERNAL_IS_LIFECYCLE_SCRIPT=1"])), Some(both.into()));
        assert_eq!(build_env(env(&["DENO_INTERNAL_IS_LIFECYCLE_SCRIPT=1", "HOME=/Users/e2", "PIP_REQ_TRACKER=/x"])), Some(both.into()));
        assert_eq!(
            build_env(env(&["_PYPROJECT_HOOKS_BUILD_BACKEND=a", "UV_INTERNAL__BUILD_DIR=/y", "_PYPROJECT_HOOKS_BUILD_BACKEND=b"])),
            Some("_PYPROJECT_HOOKS_BUILD_BACKEND,UV_INTERNAL__BUILD_DIR".into())
        );
        let all: Vec<String> = lineage::MARKER_VARIABLES.iter().rev().map(|n| format!("{n}=1")).collect();
        let all: Vec<&OsStr> = all.iter().map(OsStr::new).collect();
        assert_eq!(build_env(all), Some(lineage::MARKER_VARIABLES.join(",")));
    }

    /// The record's `build_env` stays one string: a record written when it
    /// held the first marker alone still parses, and one holding several
    /// reads back as written.
    #[test]
    fn a_records_markers_stay_one_string() {
        let mut seen = exec_seen(EventKind::AuthExec, "/bin/sh", &["sh"]);
        seen.build_env = build_env(["PIP_REQ_TRACKER=/x", "DENO_INTERNAL_IS_LIFECYCLE_SCRIPT=1"].map(OsStr::new));
        let r = build(stamp(Mode::Observe), seen, outcome(None, EventKind::AuthExec));
        assert_eq!(r.validate(), Ok(()));
        let line = serde_json::to_string(&r).expect("serialise");
        assert!(line.contains(r#""build_env":"PIP_REQ_TRACKER,DENO_INTERNAL_IS_LIFECYCLE_SCRIPT""#), "{line}");
        let back: Record = serde_json::from_str(&line).expect("parse");
        assert_eq!(back.build_env.as_deref(), Some("PIP_REQ_TRACKER,DENO_INTERNAL_IS_LIFECYCLE_SCRIPT"));
        let older = line.replace("PIP_REQ_TRACKER,DENO_INTERNAL_IS_LIFECYCLE_SCRIPT", "PIP_REQ_TRACKER");
        let back: Record = serde_json::from_str(&older).expect("an older record parses");
        assert_eq!(back.build_env.as_deref(), Some("PIP_REQ_TRACKER"));
    }

    #[test]
    fn the_npm_lifecycle_event_is_read_from_the_environment_and_logged_on_the_exec() {
        let env = ["PATH=/usr/bin", "npm_lifecycle_script=sh x.sh", "npm_lifecycle_event=postinstall"];
        assert_eq!(npm_lifecycle_event(env.iter().map(OsStr::new)).as_deref(), Some("postinstall"));
        assert_eq!(npm_lifecycle_event(["PATH=/usr/bin"].iter().map(OsStr::new)), None);
        let long = format!("npm_lifecycle_event={}", "x".repeat(65));
        assert_eq!(npm_lifecycle_event([OsStr::new(&long)]), None);
        let mut seen = exec_seen(EventKind::AuthExec, "/bin/sh", &["sh", "x.sh"]);
        seen.npm_lifecycle_event = Some("postinstall".into());
        let r = build(stamp(Mode::Enforce), seen, outcome(Some(tag()), EventKind::AuthExec));
        assert_eq!(r.npm_lifecycle_event.as_deref(), Some("postinstall"));
        assert_eq!(r.validate(), Ok(()));
        assert_eq!(serde_json::to_value(&r).unwrap()["npm_lifecycle_event"], "postinstall");
    }

    #[test]
    fn a_denied_rename_of_a_protected_folder_validates_and_names_both_ends() {
        let (s, d) = ("/Users/e2/.aws", "/Users/e2/e2-work/aws");
        let dec = policy::decide_move(s, d, true, Some(&tag()), &policy::Code::UNKNOWN, &[]);
        let seen = SeenMove {
            event: EventKind::AuthRename,
            msg_version: 10,
            actor: proc_at(500, 3, "/bin/mv"),
            source: s.into(),
            destination: d.into(),
            folder: true,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination: false,
            parent_token: None,
            responsible_token: None,
        };
        let r = build_move(
            stamp(Mode::Enforce),
            seen.clone(),
            Outcome {
                agent: Some(tag()),
                would: dec.would,
                sent: dec.would.answer(Mode::Enforce),
                rule: dec.rule,
                guard: None,
                latency_us: 5,
            },
        );
        assert_eq!(r.validate(), Ok(()));
        assert_eq!((r.event, r.sent, r.rule.as_deref()), (EventKind::AuthRename, Answer::Deny, Some("R-001")));
        assert_eq!(
            r.target,
            Target::Move {
                source: s.into(),
                destination: d.into(),
                folder: true,
                source_alias_of: None,
                destination_alias_of: None,
                counted_destination: false
            }
        );
        assert!(logs_move(s, d, Some(&tag()), None));
        assert!(logs_move("/tmp/a", "/tmp/b", None, Some("R-001")));
        assert!(!logs_move("/tmp/a", "/tmp/b", Some(&tag()), None));
        let (made, volume) = ("/private/var/folders/ab/cd/T/out.zip", "/Volumes/USB/out.zip");
        assert!(logs_move(made, volume, Some(&tag()), None) && !logs_move(made, volume, None, None));
        // A rename refused under R-014 that counted the file it replaces
        // says so and round-trips; the same line without it, as an earlier
        // build wrote it, reads as not counted.
        let over = SeenMove {
            source: "/Users/e2/Documents/f51.new".into(),
            destination: "/Users/e2/Documents/f51".into(),
            folder: false,
            counted_destination: true,
            ..seen
        };
        let bulk = Outcome {
            agent: Some(tag()),
            would: Verdict::Deny,
            sent: Answer::Deny,
            rule: Some(policy::bulk::RULE),
            guard: None,
            latency_us: 5,
        };
        let r = build_move(stamp(Mode::Enforce), over, bulk);
        assert_eq!(r.validate(), Ok(()));
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains(r#""destination":"/Users/e2/Documents/f51","counted_destination":true}"#), "{json}");
        assert_eq!(serde_json::from_str::<Record>(&json).unwrap(), r);
        let older: Record = serde_json::from_str(&json.replace(r#","counted_destination":true"#, "")).unwrap();
        assert!(matches!(older.target, Target::Move { counted_destination: false, .. }));
        assert_eq!(older.validate(), Ok(()));
        // An open recognised by inode carries the path it was first seen at.
        let mut o = open_seen("/Users/e2/e2-work/c");
        o.alias_of = Some("/Users/e2/.aws/credentials".into());
        let r = build_open(stamp(Mode::Enforce), o, open_outcome(Mode::Enforce, "/Users/e2/e2-work/c", None));
        let json = serde_json::to_string(&r.target).unwrap();
        assert_eq!(json, r#"{"type":"file","path":"/Users/e2/e2-work/c","alias_of":"/Users/e2/.aws/credentials"}"#);
    }

    #[test]
    fn which_opens_are_logged() {
        let t = tag();
        assert!(logs_open("/Users/e2/.aws/credentials", None, Some("R-001")));
        assert!(logs_open("/Users/e2/.ssh/known_hosts", Some(&t), None));
        assert!(!logs_open("/Users/e2/.ssh/known_hosts", None, None));
        assert!(!logs_open("/usr/lib/libSystem.B.dylib", Some(&t), None));
        for (level, kept) in [(LogLevel::All, true), (LogLevel::Sessions, false), (LogLevel::Decisions, false)] {
            assert_eq!(logs_change("/Volumes/USB/plan.pdf", level), kept, "{level:?}");
            assert!(!logs_change("/usr/local/bin/x", level), "{level:?}");
        }
        let log = "/private/var/log/install.log";
        assert!(logs_open(log, Some(&t), None) && !logs_open(log, None, None));
    }

    #[test]
    fn open_lines_show_the_answer_and_rule() {
        assert_eq!(
            open_line(500, "/bin/cat", Some(&tag()), Answer::Deny, Some("R-001"), "/Users/e2/.aws/credentials"),
            "500 /bin/cat claude_code:200.2 open DENY R-001 /Users/e2/.aws/credentials"
        );
        assert_eq!(
            open_line(9, "/bin/cat", None, Answer::Allow, None, "/x"),
            "9 /bin/cat - open allow - /x"
        );
        // A move is printed as what it was.
        let verb = move_verb(EventKind::AuthRename);
        assert_eq!(
            decision_line(verb, 9, "/bin/mv", Some(&tag()), Answer::Deny, Some("R-001"), "/a -> /b"),
            "9 /bin/mv claude_code:200.2 rename DENY R-001 /a -> /b"
        );
        assert_eq!(
            [EventKind::AuthLink, EventKind::AuthClone, EventKind::AuthExchangedata].map(move_verb),
            ["link", "clone", "exchangedata"]
        );
    }

    #[test]
    fn process_info_takes_its_pid_from_the_token() {
        let p = process_info(ProcessToken::for_test(77, 3), "/bin/sh".into(), None, None);
        assert_eq!(p.pid, 77);
        assert_eq!(p.token.key.generation, 3);
        assert_eq!(p.code, None);
    }

    #[test]
    fn a_consumer_open_from_an_agent_session_is_allowed_and_records_its_code() {
        let path = "/Users/e2/.git-credentials";
        let hash = [0x92u8; 20];
        let git = policy::Consumer::parse(&format!("git:cdhash:{}", policy::cdhash_hex(&hash))).unwrap();
        let code = policy::Code {
            signing_id: Some("com.apple.git"),
            team_id: None,
            platform: true,
            cdhash: hash,
            cs_flags: policy::CS_VALID,
            agent_own: false,
            dyld_env: false,
            file: None,
        };
        let d = policy::decide_open(path, Some(&tag()), &code, &[git]);
        let mut seen = open_seen(path);
        seen.actor.code = Some(code_info(&hash, true, policy::CS_VALID));
        let r = build_open(
            stamp(Mode::Enforce),
            seen,
            Outcome {
                agent: Some(tag()),
                would: d.would,
                sent: d.would.answer(Mode::Enforce),
                rule: d.rule,
                guard: None,
                latency_us: 4,
            },
        );
        assert_eq!(r.validate(), Ok(()));
        assert_eq!((r.would, r.sent, r.rule.as_deref()), (Verdict::Allow, Answer::Allow, Some("R-004")));
        let json = serde_json::to_string(&r.actor).unwrap();
        assert!(json.contains(r#""code":{"cdhash":"9292929292929292929292929292929292929292","platform":true,"cs_flags":1}"#), "{json}");
        // A process without code identity serialises without the field.
        let plain = serde_json::to_string(&proc_at(1, 1, "/bin/sh")).unwrap();
        assert!(!plain.contains("code"), "{plain}");
    }

    #[test]
    fn a_denied_connect_to_an_agent_socket_validates_and_round_trips() {
        let sock = "/private/var/run/com.apple.launchd.x/Listeners";
        let d = policy::decide_connect(policy::agent_socket(sock), Some(&tag()), &policy::Code::UNKNOWN, &[]);
        let r = build_connect(
            stamp(Mode::Enforce),
            SeenConnect {
                msg_version: 10,
                actor: proc_at(500, 1, "/usr/bin/ssh-add"),
                path: sock.into(),
                alias_of: None,
                parent_token: None,
                responsible_token: None,
            },
            Outcome {
                agent: Some(tag()),
                would: d.would,
                sent: d.would.answer(Mode::Enforce),
                rule: d.rule,
                guard: None,
                latency_us: 2,
            },
        );
        assert_eq!(r.validate(), Ok(()));
        assert_eq!((r.event, r.sent, r.rule.as_deref()), (EventKind::AuthUipcConnect, Answer::Deny, Some("R-007")));
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains(r#""event":"auth_uipc_connect""#), "{json}");
        assert!(json.contains(r#""target":{"type":"socket","path":"/private/var/run/com.apple.launchd.x/Listeners"}"#), "{json}");
        let back: Record = serde_json::from_str(&json).unwrap();
        assert_eq!(back, r);
        assert_eq!(
            connect_line(500, "/usr/bin/ssh-add", Some(&tag()), Answer::Deny, Some("R-007"), sock),
            "500 /usr/bin/ssh-add claude_code:200.2 connect DENY R-007 /private/var/run/com.apple.launchd.x/Listeners"
        );
    }

    /// A refused bind where an SSH agent's socket belongs is recorded as a bind
    /// of a socket, at the path it would have made.
    #[test]
    fn a_denied_bind_where_an_agent_socket_belongs_validates_and_round_trips() {
        let sock = "/private/tmp/ssh-AbCd/agent.42";
        let d = policy::decide_bind(policy::agent_socket(sock).is_some(), Some(&tag()));
        let seen = SeenConnect {
            msg_version: 10,
            actor: proc_at(500, 1, "/usr/bin/python3"),
            path: sock.into(),
            alias_of: None,
            parent_token: None,
            responsible_token: None,
        };
        let outcome = Outcome { agent: Some(tag()), would: d.would, sent: d.would.answer(Mode::Enforce), rule: d.rule, guard: None, latency_us: 2 };
        let r = build_socket(stamp(Mode::Enforce), EventKind::AuthUipcBind, seen, outcome);
        assert_eq!(r.validate(), Ok(()));
        assert_eq!((r.event, r.sent, r.rule.as_deref()), (EventKind::AuthUipcBind, Answer::Deny, Some("R-007")));
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains(r#""event":"auth_uipc_bind""#), "{json}");
        assert!(json.contains(r#""target":{"type":"socket","path":"/private/tmp/ssh-AbCd/agent.42"}"#), "{json}");
        let back: Record = serde_json::from_str(&json).unwrap();
        assert_eq!(back, r);
        assert_eq!(change_verb(EventKind::AuthUipcBind), "bind");
    }

    #[test]
    fn which_connects_are_logged() {
        assert!(logs_connect(None, Some("R-007")));
        assert!(logs_connect(Some(&tag()), None));
        assert!(!logs_connect(None, None));
    }

    /// What an open's flags say, as the kernel's own bits give them: reading
    /// alone writes nothing, and each of writing, appending and truncating
    /// writes, a truncating one also emptying the file.
    #[test]
    fn an_opens_flags_say_whether_it_wrote_and_whether_it_truncated() {
        const FREAD: i32 = 0x0001;
        const FWRITE: i32 = 0x0002;
        const O_APPEND: i32 = 0x0008;
        const O_CREAT: i32 = 0x0200;
        const O_TRUNC: i32 = 0x0400;
        let table = [
            (0, (false, false)),
            (FREAD, (false, false)),
            (FREAD | O_CREAT, (false, false)),
            (FWRITE, (true, false)),
            (FREAD | FWRITE, (true, false)),
            (FWRITE | O_APPEND, (true, false)),
            (O_APPEND, (true, false)),
            (FWRITE | O_CREAT, (true, false)),
            (FWRITE | O_TRUNC, (true, true)),
            (FREAD | O_TRUNC, (true, true)),
            (O_TRUNC, (true, true)),
            (FREAD | FWRITE | O_CREAT | O_TRUNC, (true, true)),
        ];
        for (flags, expect) in table {
            assert_eq!(open_flags(flags), expect, "{flags:#x}");
        }
    }

    #[test]
    fn a_projects_text_is_cut_as_every_text_a_session_chose_is() {
        assert_eq!(project_text("/Users/dev/app"), "/Users/dev/app");
        let long = format!("/Users/dev/{}", "é".repeat(MAX_TEXT));
        let cut = project_text(&long);
        assert!(cut.len() <= MAX_TEXT && long.starts_with(&cut), "{}", cut.len());
    }
}
