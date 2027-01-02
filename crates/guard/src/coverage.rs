//! `guard coverage`: what Guard covers on this Mac right now, and what it
//! does not. For each credential, whether agents may read it (Read) and
//! whether they can still have its own tool act with it (Use), with the
//! reason; the agents recognised and not; and the gaps Guard knows of. It
//! only reads `guardd`'s status and the code signatures of programs on the
//! PATH; what is enforced stays `guardd`'s decision.

use std::path::{Path, PathBuf};

use control::protocol::{HookAsked, Status};
use model::AgentKind;
use policy::{Consumer, Identity};
use serde::Serialize;

use crate::exposure::on_path;
use crate::time;

/// Claude Code versions the corpus has run against.
pub const TESTED_CLAUDE: [&str; 2] = ["2.1.319", "2.1.327"];

/// A program's code signature, as `codesign -dv` reports it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sig {
    pub id: Option<String>,
    pub team: Option<String>,
    pub cdhash: Option<String>,
    pub platform: bool,
    pub adhoc: bool,
}

impl Sig {
    /// Parse `codesign -dv --verbose=4`'s standard error. A program signed
    /// by Apple's own software signing certificate counts as a platform
    /// binary, as Endpoint Security reports it: the Command Line Tools' git
    /// shows codesign no platform identifier, yet Endpoint Security calls it
    /// a platform binary and the `git:platform:com.apple.git` binding holds.
    pub fn parse(text: &str) -> Sig {
        let mut s = Sig::default();
        let authorities: Vec<&str> = text.lines().filter_map(|l| l.strip_prefix("Authority=")).collect();
        if matches!(authorities.first(), Some(&("Software Signing" | "macOS Software Signing")))
            && authorities.last() == Some(&"Apple Root CA")
        {
            s.platform = true;
        }
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("Identifier=") {
                s.id = Some(v.trim().to_owned());
            } else if let Some(v) = line.strip_prefix("TeamIdentifier=") {
                let v = v.trim();
                if v != "not set" {
                    s.team = Some(v.to_owned());
                }
            } else if let Some(v) = line.strip_prefix("CDHash=") {
                s.cdhash = Some(v.trim().to_ascii_lowercase());
            } else if line.starts_with("Platform identifier=") {
                s.platform = true;
            } else if line.contains("flags=") && line.contains("adhoc") {
                s.adhoc = true;
            }
        }
        s
    }

    fn matches(&self, identity: &Identity) -> bool {
        match identity {
            Identity::Platform(id) => self.platform && self.id.as_deref() == Some(id.as_str()),
            Identity::Team { team, id } => self.team.as_deref() == Some(team.as_str()) && self.id.as_deref() == Some(id.as_str()),
            Identity::CdHash(h) => self.cdhash.as_deref() == Some(policy::cdhash_hex(h).as_str()),
            // A file's identity is the Linux daemon's; a signature never is one.
            Identity::File { .. } => false,
        }
    }

    fn describe(&self) -> String {
        match (&self.team, &self.id, self.platform, self.adhoc) {
            (_, Some(id), true, _) => format!("Apple's {id}"),
            (Some(team), Some(id), _, _) => format!("{id} from team {team}"),
            (_, _, _, true) => "ad hoc signed, with no team".to_owned(),
            (_, Some(id), _, _) => format!("{id}, with no team"),
            _ => "unsigned".to_owned(),
        }
    }
}

/// What the view is drawn from, so tests can stand in for the Mac.
pub struct Inputs<'a> {
    /// `guardd`'s status, or None when it is not answering.
    pub status: Option<&'a Status>,
    pub now_unix: u64,
    pub path_dirs: Vec<PathBuf>,
    /// The code signature of a program, by path.
    pub sig: &'a dyn Fn(&Path) -> Option<Sig>,
    /// Agents and install tools present that Guard does not recognise,
    /// from the exposure scan.
    pub unrecognised: Vec<(&'static str, bool)>,
    /// Claude Code versions installed, as their folder names.
    pub claude_versions: Vec<String>,
    /// Guard's Claude Code hook is in the managed settings.
    pub claude_hook: Hook,
    /// Guard's Codex hook, in Codex's managed requirements.
    pub codex_hook: Hook,
    /// The running macOS's version, as `sw_vers -productVersion` gives it.
    pub macos: Option<String>,
    /// The last self-test's result, as `guard self-test` kept it.
    pub last_self_test: Option<crate::selftest::Record>,
    /// Guard's SSH agent is installed (`crate::sshagent::PROXY_JOB`).
    pub ssh_agent: bool,
    /// `guard-filter`'s state as `systemextensionsctl list` gives it
    /// ([`filter_state`]), or None where it lists no such extension.
    pub filter: Option<String>,
}

/// `guard-filter`'s system extension, by its bundle identifier.
pub const FILTER_ID: &str = control::paths::FILTER_IDENTIFIER;

/// `guard-filter`'s state in `systemextensionsctl list`'s output: the
/// bracketed words ending its line, such as `activated enabled`, or None
/// where no line names it.
pub fn filter_state(listing: &str) -> Option<String> {
    listing.lines().find(|l| l.split_whitespace().any(|w| w == FILTER_ID)).and_then(|l| {
        let open = l.rfind('[')?;
        let close = l[open..].find(']')? + open;
        Some(l[open + 1..close].trim().to_owned())
    })
}

/// The network layer's row (R-023): whether `guard-filter` is approved, as
/// macOS lists its system extension, running and answered, as `guardd`
/// says it has answered it since it started, and how R-023 is set (off, told
/// or on), which `guardd` says in its status and an older one does not. The
/// filter's own second approval, to filter the Mac's traffic, is not listed
/// by macOS's tool; an answer is the sign it was given.
fn filter_row(i: &Inputs<'_>) -> (State, String) {
    let Some(st) = i.status else { return (State::Off, "Off".to_owned()) };
    let Some(net) = &st.network else {
        return match st.caller.session.as_deref() {
            Some(control::protocol::UNPLACED) => (
                State::Unknown,
                "Not shown yet: guardd cannot yet tell whether this command runs inside a session; run it again in a moment".to_owned(),
            ),
            Some(control::protocol::UNPROVEN) => (
                State::Unknown,
                "Not shown: guardd cannot show this command runs outside every session, since it was started below a process left running before guardd restarted; run it from a new terminal".to_owned(),
            ),
            Some(_) => (State::Unknown, "Not shown inside a session: guardd reports it only outside every session".to_owned()),
            None => (State::Unknown, "Not reported by this guardd".to_owned()),
        };
    };
    if net.watched && !net.answered {
        let lost = match net.not_recorded {
            0 => String::new(),
            n => format!("; {n} connections were not recorded, too many at once"),
        };
        let cut = match net.cut_short {
            0 => String::new(),
            n => format!("; {n} readings ended before every socket was read"),
        };
        let how = if net.each {
            "guardd reads each session's connections four times a second, and macOS gives it each one as it closes, however short; where a datagram sent without a connection went is not known"
        } else {
            "guardd reads each session's connections four times a second, so one that is opened and closed in between is missed, and of a program that uses macOS's own network frameworks only that it does"
        };
        return (
            State::Bypassable,
            format!("Told, not refused (R-023): {how}; refusing one needs guard-filter, which does not answer{lost}{cut}"),
        );
    }
    if !net.service {
        return (State::Off, "Off: guardd serves no channel for guard-filter".to_owned());
    }
    match &i.filter {
        None => return (State::Off, "Off: guard-filter is not installed".to_owned()),
        Some(s) if s != "activated enabled" => return (State::Off, format!("Not approved: macOS lists guard-filter as {}", crate::words::clean(s, 80))),
        Some(_) => {}
    }
    if !net.answered {
        return (
            State::Unknown,
            format!(
                "Approved, but guardd has answered nothing from it in the last {}, so whether it runs is not known",
                crate::time::duration_words(control::protocol::ANSWERED_WITHIN.as_secs())
            ),
        );
    }
    let lost = match net.not_recorded {
        0 => String::new(),
        n => format!("; {n} refused or told connections were not recorded, the queue full"),
    };
    let cannot_judge = "a connection guardd cannot judge (an ask it cannot read, one before its start-up seed is done, one from a process it is in doubt of) is still dropped";
    match net.setting.as_str() {
        "" => return (State::Unknown, "Not known: this guardd does not say how R-023 is set".to_owned()),
        control::protocol::NETWORK_OFF => {
            return (State::Off, format!("Off (R-023): guard-filter is approved and answered, but the layer is off and every flow of a session is let through untold; {cannot_judge}"));
        }
        control::protocol::NETWORK_TOLD => {
            return (
                State::Bypassable,
                format!("Told, not refused (R-023): a refusal that would have been made is recorded and let through; {cannot_judge}{lost}"),
            );
        }
        control::protocol::NETWORK_ON => {}
        other => return (State::Unknown, format!("Not known: guardd says R-023 is set to {}", crate::words::clean(other, 40))),
    }
    if st.mode != "enforce" {
        return (
            State::Observe,
            format!("Observe only (R-023): approved, running and answered; a refusal is logged, not made, though a connection guardd cannot judge is still refused{lost}"),
        );
    }
    let agents = if net.agents_refused { "refused" } else { "told" };
    let remote = match net.remote.as_str() {
        control::protocol::NETWORK_OFF => "not judged",
        control::protocol::NETWORK_TOLD => "told",
        control::protocol::NETWORK_REFUSED => "refused",
        _ => "not known",
    };
    (
        State::Enforced,
        format!(
            "Enforced (R-023): approved, running and answered; a script's session is refused what its registry does not list, an agent's other destinations are {agents}, a remote login's are {remote}{lost}"
        ),
    )
}

/// How R-033 is set, as `guardd` reports it, or why it is not shown.
fn other_process_setting<'a>(i: &Inputs<'a>) -> Result<&'a control::protocol::OtherProcessStatus, (State, String)> {
    let Some(st) = i.status else { return Err((State::Off, "Off".to_owned())) };
    st.other_process.as_deref().ok_or_else(|| match st.caller.session {
        Some(_) => (State::Unknown, "Not shown inside a session: guardd reports it only outside every session".to_owned()),
        None => (State::Unknown, "Not reported by this guardd".to_owned()),
    })
}

/// What a session's request for another process's task control port, its
/// suspension and its task read port comes to, as the setting says, in words
/// that follow "a session's request for".
pub(crate) fn other_process_how(o: &control::protocol::OtherProcessStatus) -> String {
    let port = |setting: &str, what: &str| match setting {
        "refused" => format!("{what} is refused"),
        "told" => format!("{what} is let through and told, not refused"),
        _ => format!("{what} is not judged"),
    };
    format!("{}; {}", port(&o.setting, "the task control port of a process outside it, or to suspend it,"), port(&o.read_port, "the task read port"))
}

/// How R-033 treats a tool that asks about many processes at once, and what
/// it tells, by the settings `guardd` reports: the words follow what is so,
/// so a refused read port is not said to be told as one record.
pub(crate) fn other_process_treatment(o: &control::protocol::OtherProcessStatus) -> Vec<&'static str> {
    let setting = |name: &str| policy::footholds::Setting::parse(name).unwrap_or(policy::footholds::Setting::Off);
    policy::reach::treatment(setting(&o.setting), setting(&o.read_port))
}

/// What R-033 has let through without judging, and what it has told, since
/// `guardd` started, in words, for `guard status` and `guard coverage`.
pub(crate) fn other_process_let_through(o: &control::protocol::OtherProcessStatus) -> String {
    format!(
        "Let through unjudged since guardd started: {} answered late that lineage could not judge, {} from a process lineage had no record of, {} from a process in no \
         session since Endpoint Security lost a message (mostly the developer's own tools). Judged and let through, but answered late where the worker would have \
         recorded it (told, or refused in observe mode): {}. Told since guardd started: {} control port or \
         suspend requests and {} read port requests, counted apart and never towards the probing tripwire.",
        o.late, o.unrecorded, o.after_loss, o.late_told, o.told_control, o.told_read
    )
}

/// The analyser's counts and setting as `guardd` reports them, or why they
/// are not shown.
fn analyser_status<'a>(i: &Inputs<'a>) -> Result<&'a control::protocol::AnalyserStatus, (State, String)> {
    let Some(st) = i.status else { return Err((State::Off, "Off".to_owned())) };
    st.analyser.as_deref().ok_or_else(|| match st.caller.session {
        Some(_) => (State::Unknown, "Not shown to a session".to_owned()),
        None => (State::Unknown, "Not reported by this guardd".to_owned()),
    })
}

/// The row for an alert of the analyser's (R-040): told, never refused, and
/// off until `guard-analyse` is installed, which `guardd` does not know.
fn analyser_alert_row(i: &Inputs<'_>) -> (State, String) {
    let a = match analyser_status(i) {
        Ok(a) => a,
        Err(row) => return row,
    };
    let rule = control::alert::ALERT_RULE;
    let counts = format!("{} offered, {} past the cap and {} requests refused since guardd started", a.offered, a.capped, a.refused);
    if a.offered > 0 {
        return (State::Bypassable, format!("Told, not refused ({rule}): the analyser's alerts, in Guard's own words, offered to the account a session runs as and never to the session; {counts}"));
    }
    (
        State::Unknown,
        format!("Told, not refused ({rule}): an alert of the analyser's is offered once it is installed (sudo guard-setup install --analyse) and a detector is set to told; {counts}, and guardd does not know whether the analyser runs"),
    )
}

/// The row for a session paused at the analyser's request (R-041): off
/// unless the owner sets `guardd` to tell or to pause, and for which
/// detectors.
fn analyser_hold_row(i: &Inputs<'_>) -> (State, String) {
    let a = match analyser_status(i) {
        Ok(a) => a,
        Err(row) => return row,
    };
    let rule = control::alert::HOLD_RULE;
    let list = a.detectors.join(", ");
    match a.action.as_str() {
        "" | "off" => (State::Off, format!("Off ({rule}): no session is paused at the analyser's request; guardd's analyser action is off")),
        "told" => (State::Bypassable, format!("Told, not paused ({rule}): a request for {list} is answered as one that would pause, and nothing is stopped; {} would have been since guardd started", a.would_hold)),
        "paused" if i.status.is_some_and(|st| st.mode != "enforce") => (State::Observe, format!("Observe only ({rule}): a request for {list} is said, not paused")),
        "paused" => (
            State::Bypassable,
            format!("Paused, not refused ({rule}): a session an alert of {list} names is paused, never ended, after eight checks; {} paused, {} would have been and {} told for want of the day's budget since guardd started", a.held, a.would_hold, a.spent),
        ),
        other => (State::Unknown, format!("Not understood ({rule}): guardd reports the action {:?}", crate::words::clean(other, 24))),
    }
}

/// The row for another process's memory and control (R-033): by the setting
/// `guardd` runs with, and what it has let through unjudged.
fn other_process_row(i: &Inputs<'_>) -> (State, String) {
    let o = match other_process_setting(i) {
        Ok(o) => o,
        Err(row) => return row,
    };
    let rule = policy::reach::RULE;
    let (setting, read) = (o.setting.as_str(), o.read_port.as_str());
    if setting == "off" {
        return (State::Off, format!("Off ({rule}): guardd is set not to judge a session's request for another process's task ports or to suspend one"));
    }
    if i.status.is_some_and(|st| st.mode != "enforce") {
        return (State::Observe, format!("Observe only ({rule}): logged, not refused"));
    }
    let (how, kept) = (other_process_how(o), other_process_let_through(o));
    match (setting, read) {
        ("told", _) => (State::Bypassable, format!("Told, not refused ({rule}): a session's request for {how}. {kept}")),
        (_, "refused") => (State::Enforced, format!("Enforced ({rule}): a session's request for {how}. {kept}")),
        // The state says the rule is not whole, as Linux's rows do.
        _ => (State::Bypassable, format!("Enforced in part ({rule}): a session's request for {how}. {kept}")),
    }
}

/// What the macOS rule leaves, said by the setting: the attach and the
/// thread, which Endpoint Security reports only once made; how a tool that
/// asks about every process is treated; what is not judged; and the limits
/// of who is outside. None while it is off.
fn other_process_gaps(i: &Inputs<'_>) -> Vec<String> {
    let Some(o) = other_process_setting(i).ok().filter(|o| o.setting != "off") else { return Vec::new() };
    let treated = other_process_treatment(o).into_iter().map(|t| format!("Another process's memory and control (R-033): {t}"));
    let mut gaps = vec![
        format!(
            "Another process's memory and control (R-033): a session's request for {}. A trace attach and a thread made in another process's \
             task are only told, since Endpoint Security reports them after they are made, and a thread made in a process outside the \
             session is not counted as a refusal though its control port was already obtained. A signal that ends or pauses a program \
             shown to be outside the session is told, not refused, once in a session for each program. Whether an attach gives a session anything \
             without a task port is not verified, nor which tools of Apple's a session may use against a process outside it.",
            other_process_how(o)
        ),
        "Another process's memory and control (R-033): a session is outside only what is beyond the session and the sessions started inside it, \
         one level in, so a remote login is refused the processes of a script its agent started; and a remote login, a session by default, \
         is refused the debugger on a process outside it that the developer would run at the console. Both may change."
            .to_owned(),
    ];
    // What the treatment says, after the first gap, which names the settings.
    gaps.splice(1..1, treated);
    if o.read_port == "told" {
        gaps.push(
            "Another process's memory and control (R-033): while the task read port is told, a stock tool of Apple's can read the heap of a process of \
             the same account that was built to be debugged (one signed with get-task-allow), without root, and the developer is told, on a record of \
             that process's own."
                .to_owned(),
        );
    }
    gaps
}

/// How R-042 is set, as `guardd` reports it, or why it is not shown.
fn session_root_setting<'a>(i: &Inputs<'a>) -> Result<&'a str, (State, String)> {
    let Some(st) = i.status else { return Err((State::Off, "Off".to_owned())) };
    st.session_root.as_deref().map(|s| s.setting.as_str()).ok_or_else(|| match st.caller.session {
        Some(_) => (State::Unknown, "Not shown inside a session: guardd reports it only outside every session".to_owned()),
        None => (State::Unknown, "Not reported by this guardd".to_owned()),
    })
}

/// What a session's run of the programs that would make it root comes to, in
/// words that follow "a session's run of".
const SESSION_ROOT_WHAT: &str = "sudo, su, login or the system's authorisation helpers, or of a set-ID program that Apple did not sign";

/// The row for a session becoming root (R-042): by the setting `guardd` runs
/// with.
fn session_root_row(i: &Inputs<'_>) -> (State, String) {
    let setting = match session_root_setting(i) {
        Ok(s) => s,
        Err(row) => return row,
    };
    let rule = policy::elevate::RULE;
    if setting == "off" {
        return (State::Off, format!("Off ({rule}): guardd is set not to judge a session's run of {SESSION_ROOT_WHAT}"));
    }
    if i.status.is_some_and(|st| st.mode != "enforce") {
        return (State::Observe, format!("Observe only ({rule}): logged, not refused"));
    }
    match setting {
        "told" => (State::Bypassable, format!("Told, not refused ({rule}): a session's run of {SESSION_ROOT_WHAT} is let through and told")),
        "refused" => (State::Enforced, format!("Enforced ({rule}): a session's run of {SESSION_ROOT_WHAT} is refused")),
        other => (State::Unknown, format!("Not known ({rule}): guardd reports the setting {}", crate::words::clean(other, 20))),
    }
}

/// What the rule leaves, said by the setting. None while it is off.
fn session_root_gaps(i: &Inputs<'_>) -> Vec<String> {
    let Some(setting) = session_root_setting(i).ok().filter(|s| *s != "off") else { return Vec::new() };
    let done = if setting == "told" { "let through and told, not refused" } else { "refused" };
    vec![format!(
        "Root from a session (R-042): a session's run of {SESSION_ROOT_WHAT} is {done}, but for sudo's own options that only read or reduce what it keeps \
         (-k, -K, -l, -V and -h). In a remote login's session the setting for remote logins decides: where that is told, the run is let through and told. \
         A session that is already root, a program a session builds that asks the system to run something as root, and a grant \
         made through the system's own prompt are not stopped by this rule, and the setting of a set-ID bit on a file is not judged. Whether `sudo` runs \
         at all from a session with no terminal, and the signing identifiers of `su`, `login`, `authopen` and `security_authtrampoline` on any macOS, only \
         sudo's having been recorded in the test VMs, are not verified."
    )]
}

/// How R-038 is set, as `guardd` reports it, or why it is not shown.
fn path_lookalike_setting<'a>(i: &Inputs<'a>) -> Result<&'a str, (State, String)> {
    let Some(st) = i.status else { return Err((State::Off, "Off".to_owned())) };
    st.path_lookalike.as_deref().map(|p| p.setting.as_str()).ok_or_else(|| match st.caller.session {
        Some(_) => (State::Unknown, "Not shown inside a session: guardd reports it only outside every session".to_owned()),
        None => (State::Unknown, "Not reported by this guardd".to_owned()),
    })
}

/// The row for a file named like one of Guard's commands put in a folder on
/// the PATH (R-038): by the setting `guardd` runs with.
fn path_lookalike_row(i: &Inputs<'_>) -> (State, String) {
    let setting = match path_lookalike_setting(i) {
        Ok(s) => s,
        Err(row) => return row,
    };
    let rule = policy::lookalike::RULE;
    if setting == "off" {
        return (State::Off, format!("Off ({rule}): guardd is set not to judge it; R-013 still refuses a script's and tells an agent's"));
    }
    if i.status.is_some_and(|st| st.mode != "enforce") {
        return (State::Observe, format!("Observe only ({rule}): logged, not refused"));
    }
    match setting {
        "told" => (State::Bypassable, format!("Told, not refused ({rule}): a file named like one of Guard's commands put in a folder on the PATH is let through and told, where R-013 does not refuse it")),
        _ => (State::Enforced, format!("Enforced ({rule}): a file named like one of Guard's commands put in a folder on the PATH that R-013 names is refused, to a session of any kind")),
    }
}

/// How R-103 is set, as `guardd` reports it, or why it is not shown.
fn session_tools_setting<'a>(i: &Inputs<'a>) -> Result<&'a str, (State, String)> {
    told_setting(i, |st| st.session_tools.as_deref().map(|t| t.setting.as_str()))
}

/// A setting `guardd` reports only outside every session.
fn told_setting<'a>(i: &Inputs<'a>, of: impl Fn(&'a Status) -> Option<&'a str>) -> Result<&'a str, (State, String)> {
    let Some(st) = i.status else { return Err((State::Off, "Off".to_owned())) };
    of(st).ok_or_else(|| match st.caller.session {
        Some(_) => (State::Unknown, "Not shown inside a session: guardd reports it only outside every session".to_owned()),
        None => (State::Unknown, "Not reported by this guardd".to_owned()),
    })
}

/// The row for what a session runs (R-103), told and never refused.
fn session_tools_row(i: &Inputs<'_>) -> (State, String) {
    let rule = policy::tools::RULE;
    match session_tools_setting(i) {
        Err(row) => row,
        Ok("told") => (State::Bypassable, format!("Told, not refused ({rule}): a session's first run of a program of a named kind, or of a command that does one of a few things")),
        Ok("off") => (State::Off, format!("Off ({rule}): guardd is set to tell none")),
        Ok(_) => (State::Unknown, format!("Not known ({rule}): this guard does not know the setting guardd reports")),
    }
}

/// The row for the records of what happened (R-044), by the setting.
fn records_row(i: &Inputs<'_>) -> (State, String) {
    let rule = policy::traces::RULE;
    let setting = match told_setting(i, |st| st.records.as_deref().map(|t| t.setting.as_str())) {
        Err(row) => return row,
        Ok(s) => s,
    };
    if setting == "off" {
        return (State::Off, format!("Off ({rule}): a session's change to a history, the record of logins or a mail store is not judged"));
    }
    if i.status.is_some_and(|st| st.mode != "enforce") {
        return (State::Observe, format!("Observe only ({rule}): logged, not refused"));
    }
    match setting {
        "refused" => (State::Enforced, format!("Enforced ({rule})")),
        "told" => (State::Bypassable, format!("Told, not refused ({rule}): a session's change to a history, the record of logins or a mail store is let through and told")),
        _ => (State::Unknown, format!("Not known ({rule}): this guard does not know the setting guardd reports")),
    }
}

/// The row for disguised names and programs (R-045), told and never refused.
fn disguise_row(i: &Inputs<'_>) -> (State, String) {
    let rule = policy::disguise::RULE;
    match told_setting(i, |st| st.disguise.as_deref().map(|t| t.setting.as_str())) {
        Err(row) => row,
        Ok("told") => (State::Bypassable, format!("Told, not refused ({rule}): a name a session makes that hides or reverses a character, ends in a space or is hidden in a shared folder, a program it runs that is so named, has a document's name, is packed or is a renamed copy of one of Apple's, and code the system's loader is given from memory")),
        Ok("off") => (State::Off, format!("Off ({rule}): guardd is set to tell none")),
        Ok(_) => (State::Unknown, format!("Not known ({rule}): this guard does not know the setting guardd reports")),
    }
}

/// What R-103 leaves. None while it is off.
fn session_tools_gaps(i: &Inputs<'_>) -> Vec<String> {
    let Some(_) = session_tools_setting(i).ok().filter(|s| *s == "told") else { return Vec::new() };
    vec![
        "What a session runs (R-103): a program is known by its file's name, or on macOS by the name it was signed under too, so a copy signed again, or on Linux renamed, is not told, and what a command does by its arguments and the pipe between \
         two programs, so the same act by another tool, inside a shell or a program, or with a third program between the two is not told. Ordinary work can be told, an \
         installer run as curl piped into sh, a load test, a chmod 777, a touch -d in a build that sets its files' times, or a tool installed from /tmp into /usr/local/bin among it. Nothing is refused."
            .to_owned(),
    ]
}

/// What R-038 leaves: the folders on the PATH it does not cover, and what it
/// does not judge. None while it is off.
fn path_lookalike_gaps(i: &Inputs<'_>) -> Vec<String> {
    let Some(_) = path_lookalike_setting(i).ok().filter(|s| *s != "off") else { return Vec::new() };
    vec![
        "A fake guard on the PATH (R-038): only the folders on the PATH that R-013 names are covered, /opt/homebrew/bin and /opt/homebrew/sbin, /usr/local/bin and \
         /usr/local/sbin, and ~/bin, ~/.local/bin, ~/.cargo/bin, ~/go/bin, ~/.bun/bin, ~/.deno/bin and ~/.npm-global/bin. A version manager's folder of shims, \
         MacPorts' /opt/local/bin and a language's own per-user bin folder are not covered, since Guard reads no shell's PATH; which of them is on yours is \
         unverified."
            .to_owned(),
        "A fake guard on the PATH (R-038): the names covered are guard, guard-launch, guard-setup and git-credential-guard, put in place by a write, a create, a symbolic \
         link, a rename, a link, a clone or an exchange; a file already there that is moved away or removed is not judged, nor is anything put there by a program \
         outside every session."
            .to_owned(),
    ]
}

/// macOS major versions the corpus and the checks have run on, in the test
/// VMs.
pub const TESTED_MACOS: [&str; 2] = ["26", "27"];

/// A Read or Use state, as data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Enforced,
    Bypassable,
    Blocked,
    Paused,
    Observe,
    Off,
    Unknown,
    /// Not applicable: nothing reads it this way, or nothing uses it.
    None,
}

/// One row: a credential, or Guard itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Row {
    pub name: String,
    pub rule: String,
    pub read: String,
    pub read_state: State,
    #[serde(rename = "use")]
    pub used: String,
    pub use_state: State,
    /// For a bypassable use, and a read bypassable through the same tool:
    /// how, in plain words, so the claim can be checked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

/// The agent's own defence, which Guard cannot impose, since only the
/// developer adds keys. Not said to a session.
const DESTINATION_CONSTRAINTS: &str = "To limit where a key may sign in at all, add it with ssh-add -h, naming the hosts and the hops \
     it may be used through, which your agent then enforces for everyone (OpenSSH's destination constraints).";

/// How a session still uses the SSH agent: through Guard's SSH agent where
/// it is on, which refuses its forwarding, or as R-007 alone lets it.
fn agent_why(fronted: bool, in_session: bool) -> String {
    let how = match fronted {
        true => "Only ssh may connect to the SSH agent from a session, and only through Guard's SSH agent, which lets each of a session's \
             ssh processes sign in once and refuses its forwarding, and adding, removing or locking keys. A session's ssh still signs \
             in as you where it likes, and a far side it reaches through a socket it forwards may have one sign-in.",
        false => why_bypassable("R-007", Some("ssh")).unwrap_or_default(),
    };
    if in_session { how.to_owned() } else { format!("{how} {DESTINATION_CONSTRAINTS}") }
}

/// How an agent can still use a credential it cannot read, by the rule's
/// consumer.
pub(crate) fn why_bypassable(rule: &str, consumer: Option<&str>) -> Option<&'static str> {
    Some(match (rule, consumer?) {
        ("R-007", _) => {
            "Only ssh may connect to the SSH agent from a session, but an agent can run ssh, which asks the SSH agent to sign as you. \
             Closing this needs a credential broker, which Guard does not have yet."
        }
        (_, "aws") => {
            "An agent cannot open the keys, but it can run the AWS CLI, which reads them to act as you on AWS, and which prints them \
             through its own configuration commands, so an agent can read them through the AWS CLI as well as use them. Closing \
             this needs a credential broker, which Guard does not have yet."
        }
        (_, "gh") => {
            "An agent cannot open the token itself, but it can run gh, which reads it to act as you on GitHub, and which prints it \
             when asked, so an agent can read it through gh as well as use it. Closing this needs a credential broker, which Guard \
             does not have yet."
        }
        (_, "git") => {
            "An agent cannot open the stored credentials itself, but it can run git, which reads them to push or fetch as you, and \
             whose credential helpers print them when asked, so an agent can read them through git as well as use them. Closing \
             this needs a credential broker, which Guard does not have yet."
        }
        (_, "netrc") => {
            "An agent cannot open ~/.netrc, but it can run curl or git, which read it to log in as you to the machines it names, \
             and curl prints a file it is pointed at, so an agent can read it through curl as well as use it. Closing this needs a \
             credential broker, which Guard does not have yet."
        }
        (_, "registry") => {
            "An agent cannot open the tokens, but it can run the publishing tool bound for them, which reads them to publish as you. \
             Closing this needs a credential broker, which Guard does not have yet."
        }
        (_, "kubectl") => {
            "An agent cannot open the cluster credentials itself, but it can run kubectl, which reads them to act on your clusters \
             as you, and which prints them whole when asked, so an agent can read them through kubectl as well as use them. \
             Closing this needs a credential broker, which Guard does not have yet."
        }
        (_, "docker") => {
            "An agent cannot open the registry logins, but it can run docker, which reads them to pull and push as you. Closing this \
             needs a credential broker, which Guard does not have yet."
        }
        (_, "terraform") => {
            "An agent cannot open the token, but it can run terraform, which reads it to act on HCP Terraform and private registries \
             as you. Closing this needs a credential broker, which Guard does not have yet."
        }
        (_, "keychain") => {
            "An agent cannot copy the keychain files with a general tool or a script, but it can run security or another signed \
             Keychain client, which reads the login keychain and can be asked for an item; each item's own access list decides \
             whether it is given. security's export and decrypted dump are refused from sessions. Its find commands, by which \
             tools read their own logins, are refused a password only in an install or build script and in code from outside; in \
             an agent's session you are told of any program but the agent's own and gh that asks for one, and a shell asking for \
             Claude Code's own login is recorded and not told."
        }
        _ => return None,
    })
}

/// A line about the agents: recognised, not recognised, or neither (None).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AgentLine {
    pub recognised: Option<bool>,
    pub text: String,
}

/// A line that is either fine or a gap, or where that is not known, neither:
/// a tested version, a hook in place.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Note {
    pub ok: Option<bool>,
    pub text: String,
}

/// One check of the health panel: OK, or naming what is wrong.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Health {
    pub name: String,
    pub ok: bool,
    pub text: String,
}

/// The counts for the menu's first line: credential files whose reading is
/// enforced, and the credentials an agent can still have their own tool
/// use, shown beside them as gaps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub enforced: usize,
    pub gaps: usize,
}

/// The coverage view as data: what `guard coverage` prints, and what
/// `guard coverage --json` gives the menu bar app, so both say the same.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct View {
    pub running: bool,
    pub headline: String,
    pub rows: Vec<Row>,
    pub explain: String,
    pub agents: Vec<AgentLine>,
    pub notes: Vec<Note>,
    pub gaps: Vec<String>,
    pub counts: Counts,
    pub health: Vec<Health>,
    /// The listing of what listens to the network: whether it ran, how long
    /// ago, and what it found. It tells only, so it is never a gap or a
    /// pass.
    pub listening: String,
}

/// The line for what listens to the network, from `guardd`'s summary of its
/// last listing, which it makes only when `guard exposure` asks.
fn listening_line(i: &Inputs<'_>) -> String {
    match i.status {
        None => "Not listed: Guard is not running. guard exposure lists your own programs' listeners.".to_owned(),
        Some(st) => match &st.listing {
            None => "Not listed since guardd started. guard exposure lists what listens beyond loopback.".to_owned(),
            Some(sum) => listing_said(sum, i.now_unix),
        },
    }
}

/// What the daemon's last listing found and how long ago, as the coverage
/// line says it on macOS and Linux alike.
pub fn listing_said(sum: &control::protocol::ListingSummary, now_unix: u64) -> String {
    let n = |count: usize, one: &str, many: &str| format!("{count} {}", if count == 1 { one } else { many });
    format!(
        "The last listing, {} ago, found {} beyond loopback and {} on loopback{}. guard exposure lists them.",
        time::duration_words(now_unix.saturating_sub(sum.listed_unix)),
        n(sum.exposed, "listener", "listeners"),
        n(sum.loopback_risky, "risky listener", "risky listeners"),
        if sum.whole { "" } else { ", though not every process could be read in time" }
    )
}

/// Codex's managed requirements, where Guard's Codex hook lives.
pub const CODEX_REQUIREMENTS: &str = "/etc/codex/requirements.toml";
/// The first line by which guard-setup marks that file as Guard's.
pub const CODEX_MARK: &str = "# Guard's Codex hook, written by guard-setup and removed when Guard is uninstalled.";

/// Which agent's hook file is read: Codex's TOML or Claude Code's JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookFile {
    Codex,
    Claude,
}

/// The longest hook file read; a longer one is [`Hook::Unclear`].
const HOOK_FILE_LEN: u64 = 1 << 20;

/// Whether an agent's settings have Guard's hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hook {
    /// They run Guard's hook.
    Installed,
    /// The hook is in them in a form not read here, or they cannot be read.
    Unclear,
    /// They are there and do not run it.
    NotGuards,
    /// No such file.
    Missing,
}

impl Hook {
    /// Read from `path`, `file`'s settings, as it is now.
    pub fn read(path: &std::path::Path, file: HookFile) -> Hook {
        use std::io::Read;
        let mut text = Vec::new();
        match std::fs::File::open(path).and_then(|f| f.take(HOOK_FILE_LEN + 1).read_to_end(&mut text)) {
            Ok(n) if n as u64 <= HOOK_FILE_LEN => Hook::of(&text, file),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Hook::Missing,
            _ => Hook::Unclear,
        }
    }

    /// Read from `text`, in one pass, as the installers' `hook_state` reads
    /// it: the hook counts where it is the whole string given to a
    /// `command`, outside every comment, whoever else's rules are beside it.
    /// Elsewhere outside a comment, in a TOML string over several lines, in
    /// JSON with comments or beside a setting that turns hooks off, it is
    /// unclear.
    fn of(text: &[u8], file: HookFile) -> Hook {
        #[derive(PartialEq)]
        enum In {
            Code,
            Str(u8),
            Line,
            Block,
        }
        let toml = file == HookFile::Codex;
        let words = if toml { " hook codex" } else { " hook claude" }.as_bytes();
        // Whether `s` ends with the hook's command, `quotes` after guard.
        let ends = |s: &[u8], before: &[u8], quotes: &dyn Fn(&[u8]) -> usize| {
            s.strip_suffix(words).is_some_and(|s| s[..s.len() - quotes(s)].ends_with(before))
        };
        let one = |s: &[u8]| usize::from(matches!(s.last(), Some(b'"' | b'\'')));
        let any = |s: &[u8]| s.iter().rev().take_while(|c| matches!(c, b'"' | b'\'' | b'\\')).count();
        let command: &[u8] = if toml { b"command=" } else { b"command:" };
        let off: &[u8] = if toml { b"hooks=false" } else { b"disableAllHooks:true" };
        let (mut at, mut escaped, mut before, mut empty) = (In::Code, false, 0u8, 0u8);
        // The code with no space and each string but a key looked for made S,
        // the string being read, and all but the comments.
        let (mut mask, mut value, mut seen): (Vec<u8>, Vec<u8>, Vec<u8>) = Default::default();
        let (mut runs, mut said, mut odd) = (false, false, false);
        for &c in text {
            if at == In::Line {
                if c != b'\n' {
                    continue;
                }
                at = In::Code;
            }
            if at == In::Block {
                if c == b'/' && before == b'*' {
                    (at, before) = (In::Code, 0);
                } else {
                    before = c;
                }
                continue;
            }
            seen.push(c);
            said = said || (Some(&c) == words.last() && ends(&seen, b"guard", &any));
            if let In::Str(quote) = at {
                if escaped {
                    escaped = false;
                    if !matches!(c, b'"' | b'\\') {
                        value.push(b'\\');
                    }
                    value.push(c);
                } else if c == b'\\' && quote == b'"' {
                    escaped = true;
                } else if c == quote {
                    at = In::Code;
                    let key = mask.strip_suffix(command).is_some_and(|m| matches!(m.last(), None | Some(b'{' | b',')));
                    runs = runs || (key && ends(&value, b"/guard", &one));
                    mask.extend_from_slice(if matches!(value.as_slice(), b"command" | b"hooks" | b"disableAllHooks") { &value } else { b"S" });
                    empty = if value.is_empty() { quote } else { 0 };
                } else if c == b'\n' {
                    at = In::Code;
                    mask.clear();
                    odd = true;
                } else {
                    value.push(c);
                }
                continue;
            }
            if c == b'"' || (toml && c == b'\'') {
                odd = odd || empty == c;
                at = In::Str(c);
                value.clear();
                (empty, before) = (0, 0);
                continue;
            }
            empty = 0;
            let comment = match c {
                b'#' => Some(In::Line),
                b'/' if !toml && before == b'/' => Some(In::Line),
                b'*' if !toml && before == b'/' => Some(In::Block),
                _ => None,
            };
            if let Some(kind) = comment {
                at = kind;
                odd = odd || !toml;
                before = 0;
                continue;
            }
            before = c;
            if toml && c == b'\n' {
                mask.clear();
            }
            if !matches!(c, b' ' | b'\t' | b'\r' | b'\n' | b'/') {
                mask.push(c);
            }
            let off_here = mask.strip_suffix(off).is_some_and(|m| matches!(m.last(), None | Some(b'{' | b',')) || (toml && m.ends_with(b".")));
            odd = odd || off_here;
        }
        match (runs && !odd, runs || said) {
            (true, _) => Hook::Installed,
            (false, true) => Hook::Unclear,
            (false, false) => Hook::NotGuards,
        }
    }
}

/// Whether an agent's hook, installed, has run, as far as `st` says. Its being
/// installed shows nothing of that: an agent's other settings can leave it out.
fn hook_asked(agent: &str, kind: AgentKind, st: Option<&Status>) -> Note {
    let asked = st.and_then(|s| s.hooks.as_ref()).map(|all| all.iter().find(|h| h.kind == kind));
    let (ok, text) = match asked {
        Some(Some(HookAsked { last_unix: Some(t), in_last_session, .. })) => {
            let but = if *in_last_session { "" } else { ", but not in this agent's last session" };
            (Some(*in_last_session), format!("installed, last asked {}{but}", time::stamp(*t)))
        }
        Some(Some(_)) => (Some(false), "installed, but not run in this agent's last session. It runs at a tool call".to_owned()),
        Some(None) => (None, "installed, but not seen to run since Guard started".to_owned()),
        None => (None, "installed. Whether it runs is not known here".to_owned()),
    };
    Note { ok, text: format!("Guard's hook for {agent}: {text}.") }
}

/// Whether each agent has Guard's hook, which tells it why a block happened,
/// and whether the hook has run.
pub fn hook_notes(claude: Hook, codex: Hook, st: Option<&Status>) -> [Note; 2] {
    let unclear = |agent: &str, path: &str| {
        format!("Whether {agent} is told why a block happened is not known: {path} cannot be read, or holds Guard's hook in a form guard coverage does not read.")
    };
    let claude = match claude {
        Hook::Installed => hook_asked("Claude Code", AgentKind::ClaudeCode, st),
        Hook::Unclear => Note { ok: Some(false), text: unclear("Claude Code", "managed-settings.d/50-guard.json") },
        Hook::NotGuards | Hook::Missing => {
            Note { ok: Some(false), text: "Claude Code is NOT told why a block happened: Guard's hook is not in its managed settings.".to_owned() }
        }
    };
    let codex = match codex {
        Hook::Installed => hook_asked("Codex", AgentKind::Codex, st),
        Hook::Unclear => Note { ok: Some(false), text: unclear("Codex", CODEX_REQUIREMENTS) },
        Hook::NotGuards => Note {
            ok: Some(false),
            text: "Codex is NOT told why a block happened: /etc/codex/requirements.toml is not Guard's and does not run its hook, so Guard left it alone."
                .to_owned(),
        },
        Hook::Missing => Note {
            ok: Some(false),
            text: "Codex is NOT told why a block happened: Guard's hook is not in its managed requirements.".to_owned(),
        },
    };
    [claude, codex]
}

/// One credential's row: its name, its rule, and its consumer's name.
const CREDENTIALS: [(&str, &str, Option<&str>); 19] = [
    ("AWS credentials", "R-001", Some("aws")),
    // No program reads a key from a session, ssh included ([`KEYS_USE`]).
    ("SSH private keys", "R-002", None),
    ("SSH agent", "R-007", Some("ssh")),
    ("npm token", "R-003", Some("npm")),
    ("GitHub CLI token", "R-004", Some("gh")),
    ("git credential store", "R-004", Some("git")),
    ("netrc logins", "R-009", Some("netrc")),
    ("registry tokens", "R-010", Some("registry")),
    ("Kubernetes config", "R-015", Some("kubectl")),
    ("Docker logins", "R-015", Some("docker")),
    ("Terraform token", "R-015", Some("terraform")),
    ("Google Cloud login", "R-015", Some("gcloud")),
    ("Azure tokens", "R-015", Some("azure")),
    ("agent logins", "R-011", None),
    ("browser stores", "R-005", None),
    ("wallets and passwords", "R-019", None),
    ("mail and messages", "R-100", None),
    // Read by Keychain clients by the kind of code they are, not bound.
    ("Keychain files", "R-020", Some("keychain")),
    // What `guard broker` handed back, until the developer moves it.
    ("broker hand-backs", policy::broker::RULE, None),
];

/// What the SSH keys' row says of Use: no program opens a key from a
/// session, ssh included (`policy::consumer_opens`), so sessions use keys
/// through the SSH agent alone, whose own row says how far.
const KEYS_USE: &str = "Through your SSH agent only (R-007); no session reads them";

/// The credential rows' files that are Tier 0, which no pause uncovers.
const NEVER_PAUSED: [policy::Protected; 7] = [
    policy::SSH,
    policy::WALLET,
    policy::EXTENSION_STORE,
    policy::PASSWORD_STORE,
    policy::KEYCHAIN_DB,
    policy::LOGIN_KEYCHAIN,
    policy::BROKER_HAND_BACK,
];

/// What the Keychain files' row says of Use: a Keychain client reads the
/// login keychain, and an agent can run one.
fn keychain_use(st: &Status) -> (State, String) {
    if st.mode != "enforce" {
        return (State::Observe, "Observe only: logged, not refused".to_owned());
    }
    (
        State::Bypassable,
        "Bypassable: an agent can run security or another signed Keychain client, which reads the login keychain".to_owned(),
    )
}

/// The tools that are scripts an interpreter runs, which no binding can
/// name, so nothing in a session can read their credentials: the name the
/// row's consumer goes by, and what to say.
const SCRIPT_TOOLS: [(&str, &str); 3] = [
    ("npm", "Blocked: npm runs under node, an interpreter, so it cannot be bound and agents' npm cannot read it"),
    (
        "gcloud",
        "Blocked: the Google Cloud CLI is a script that Python runs, so it cannot be bound and agents' runs of it cannot read them",
    ),
    (
        "azure",
        "Blocked: the Azure CLI is a script that Python runs, so it cannot be bound and agents' runs of it cannot read them",
    ),
];

/// What the agents' logins row says of Use: each agent is its own login's
/// only reader, which is the point, not a way around the rule.
fn logins_use(i: &Inputs<'_>, st: &Status) -> (State, String) {
    if st.mode != "enforce" {
        return (State::Observe, "Observe only: logged, not refused".to_owned());
    }
    if let Some(t) = paused_until(i, st) {
        return (State::Paused, format!("Paused until {}: let through and recorded", time::clock(t)));
    }
    (
        State::None,
        "Codex, Claude Code, Copilot CLI and OpenCode each read only their own, by signature; Gemini CLI, Aider, Kiro CLI, \
         Cline and OpenClaw only their own, by the agent's own process; the Copilot editor plugins' token is read by none"
            .to_owned(),
    )
}

/// The program a consumer binding names: for `.netrc`, curl, the first of
/// its two consumers.
pub(crate) fn tool_of(name: &str) -> &str {
    match name {
        "netrc" => "curl",
        other => other,
    }
}

/// The program that actually reads the credential: `/usr/bin/git` is
/// Xcode's shim, which runs the Command Line Tools' or Xcode's git.
fn real_program(path: PathBuf) -> PathBuf {
    let path = std::fs::canonicalize(&path).unwrap_or(path);
    if path == Path::new("/usr/bin/git") {
        for p in [
            "/Library/Developer/CommandLineTools/usr/bin/git",
            "/Applications/Xcode.app/Contents/Developer/usr/bin/git",
        ] {
            if Path::new(p).is_file() {
                return PathBuf::from(p);
            }
        }
    }
    path
}

/// The interpreter a script names on its first line, if the program is a
/// script: "/opt/homebrew/Cellar/awscli/2.39.6/libexec/bin/python" for
/// Homebrew's aws, "python3 through env" for `#!/usr/bin/env python3`.
fn script_interpreter(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut head = [0u8; 256];
    let n = std::fs::File::open(path).ok()?.read(&mut head).ok()?;
    let line = std::str::from_utf8(&head[..n]).ok()?.lines().next()?;
    let mut words = line.strip_prefix("#!")?.split_whitespace();
    let first = words.next()?;
    Some(match (first.rsplit('/').next(), words.next()) {
        (Some("env"), Some(prog)) => format!("{prog} through env"),
        _ => first.to_owned(),
    })
}

/// The pause in force, if any: it lets agents' Tier 1 reads through, which
/// every credential file here is but those of [`NEVER_PAUSED`].
fn paused_until(i: &Inputs<'_>, st: &Status) -> Option<u64> {
    st.guards.pause_until_unix.filter(|t| *t > i.now_unix)
}

/// The bound tools, by consumer name, that print the whole credential they
/// read when asked: kubectl prints its configuration, secrets included; gh
/// its token; git the stored credentials; curl, `.netrc`'s consumer, a file
/// it is pointed at; and the AWS CLI its keys, through its own
/// configuration commands. ssh would print a private key given as its
/// configuration file, but opens no key from a session.
pub(crate) const PRINTS_IT: [&str; 5] = ["kubectl", "gh", "git", "netrc", "aws"];

/// The Read state, bypassable where an agent can use the credential through
/// a tool that prints it ([`PRINTS_IT`]): reading it is then as open as
/// using it. The words, which name the program ([`tool_of`]), stay inside
/// the Read column of [`text`].
fn read_through(read: (State, String), used: &(State, String), consumer: Option<&str>) -> (State, String) {
    match consumer {
        Some(name) if read.0 == State::Enforced && used.0 == State::Bypassable && PRINTS_IT.contains(&name) => {
            (State::Bypassable, format!("Bypassable: {} prints it", tool_of(name)))
        }
        _ => read,
    }
}

fn read_state(i: &Inputs<'_>, rule: &str) -> (State, String) {
    let Some(st) = i.status else {
        return (State::Off, "Off: Guard is not running".to_owned());
    };
    if st.mode != "enforce" {
        return (State::Observe, format!("Observe only ({rule}): logged, not refused"));
    }
    let tier_zero = NEVER_PAUSED.iter().any(|p| p.rule == rule && p.tier == policy::Tier::Zero);
    match paused_until(i, st).filter(|_| !tier_zero) {
        Some(t) => (State::Paused, format!("Paused until {}: let through and recorded", time::clock(t))),
        None => (State::Enforced, format!("Enforced ({rule})")),
    }
}

/// The consumers named NAME in `guardd`'s configuration.
fn consumers_named(st: &Status, name: &str) -> Vec<Consumer> {
    st.consumers
        .iter()
        .filter_map(|c| Consumer::parse(c).ok())
        .filter(|c| c.name == name)
        .collect()
}

/// The command that binds Homebrew's builds of these tools as they are now.
pub const BIND_TOOLS: &str = "sudo '/Library/Application Support/Guard/bin/guard-setup' bind-tools";

/// The command that binds Homebrew's build of `tool` as it is now: `gh`, which
/// can print its own login, has to be asked for by name.
pub(crate) fn bind_command(tool: &str) -> String {
    if tool == "gh" { format!("{BIND_TOOLS} --gh") } else { BIND_TOOLS.to_owned() }
}

const REBOUND: [&str; 3] = ["gh", "kubectl", "docker"];

/// Whether `real`, with every link in it resolved, is a build of `tool` that
/// [`BIND_TOOLS`] looks at: Homebrew's, by the folders guard-setup knows.
pub(crate) fn homebrews(tool: &str, real: &Path) -> bool {
    REBOUND.contains(&tool) && ["/opt/homebrew/Cellar", "/opt/homebrew/Caskroom", "/usr/local/Cellar", "/usr/local/Caskroom"].iter().any(|b| real.starts_with(b))
}

/// What says how to bind `tool`'s build at `real`, where it can be. Binding it
/// lets a session use it, so a session is not told how.
pub(crate) fn how_bound(st: &Status, tool: &str, real: &Path, sig: Option<&Sig>) -> String {
    match st.caller.session.is_none() && homebrews(tool, real) && sig.is_some_and(|s| s.adhoc) {
        true => format!("; {} binds it, if you installed it yourself", bind_command(tool)),
        false => String::new(),
    }
}

/// `guard status`'s line for each of Homebrew's builds on the PATH that is
/// not the one bound, as one is not once upgraded.
pub fn unbound_tools(st: &Status, path_dirs: &[PathBuf], real: &dyn Fn(PathBuf) -> PathBuf, sig: &dyn Fn(&Path) -> Option<Sig>) -> Vec<String> {
    REBOUND
        .iter()
        .filter_map(|tool| {
            let real = real(on_path(path_dirs, tool)?);
            let s = homebrews(tool, &real).then(|| sig(&real)).flatten()?;
            let bound = consumers_named(st, tool).iter().any(|c| s.matches(&c.identity));
            (s.adhoc && !bound).then(|| {
                format!("{tool} at {} is not bound, so in a session it is refused its own login. If you installed or upgraded it yourself, {} binds it.", real.display(), bind_command(tool))
            })
        })
        .collect()
}

/// Whether an agent can have the credential's own tool act with it, while
/// enforcing.
fn bound_use(i: &Inputs<'_>, st: &Status, name: &str) -> (State, String) {
    if let Some((_, text)) = SCRIPT_TOOLS.iter().find(|(tool, _)| *tool == name) {
        return (State::Blocked, (*text).to_owned());
    }
    let bound = consumers_named(st, name);
    if name == "registry" {
        return match bound.is_empty() {
            true => (State::Blocked, "Blocked: no tool may use them from a session; publish from your own terminal".to_owned()),
            false => (State::Bypassable, "Bypassable: an agent can have the publishing tool bound for them act with them".to_owned()),
        };
    }
    let tool = tool_of(name);
    if bound.is_empty() {
        let how = on_path(&i.path_dirs, tool).map(real_program).filter(|r| homebrews(tool, r)).map_or(String::new(), |r| how_bound(st, tool, &r, (i.sig)(&r).as_ref()));
        return (State::Blocked, format!("Blocked: no {tool} is bound, so nothing in a session can use it{how}"));
    }
    let Some(path) = on_path(&i.path_dirs, tool) else {
        return (State::Bypassable, format!("Bypassable through {tool}, which is not on this PATH"));
    };
    let real = real_program(path.clone());
    // A script has no signature of its own: the interpreter it names runs
    // it and opens the credential, and an interpreter is never bound.
    if let Some(interpreter) = script_interpreter(&real) {
        return (
            State::Blocked,
            format!(
                "Blocked for {}: it is a script that {interpreter} runs, not the {tool} Guard binds, so agents' runs of it cannot read the credential",
                path.display()
            ),
        );
    }
    match (i.sig)(&real) {
        Some(sig) if bound.iter().any(|c| sig.matches(&c.identity)) => {
            (State::Bypassable, format!("Bypassable: an agent can have {tool} act with it"))
        }
        Some(sig) => (
            State::Blocked,
            format!(
                "Blocked for {}: it is {}, not the {tool} Guard binds, so agents' runs of it cannot read the credential{}",
                path.display(),
                sig.describe(),
                how_bound(st, tool, &real, Some(&sig))
            ),
        ),
        None => (State::Unknown, format!("Unknown: cannot read the signature of {}", real.display())),
    }
}

fn use_state(i: &Inputs<'_>, rule: &str, consumer: Option<&str>) -> (State, String) {
    let Some(st) = i.status else {
        return (State::Off, "Off".to_owned());
    };
    let Some(name) = consumer else {
        return (State::None, "Nothing uses it from a session".to_owned());
    };
    let (state, text) = bound_use(i, st, name);
    // A use that enforcing would block is let through while observing, and
    // while paused, which covers reads but not the SSH agent's socket.
    if state == State::Blocked {
        if st.mode != "enforce" {
            return (State::Observe, "Observe only: logged, not refused".to_owned());
        }
        if let Some(t) = paused_until(i, st).filter(|_| rule != "R-007") {
            return (State::Paused, format!("Paused until {}: let through and recorded", time::clock(t)));
        }
    }
    (state, text)
}

fn pad(s: &str, n: usize) -> String {
    format!("{s:<n$}")
}

/// The gaps Guard knows of, whatever its state.
const KNOWN_GAPS: [&str; 11] = [
    "AppleScript and open can ask another application, such as Terminal, to run commands outside the session. Endpoint Security \
     does not show what one application asks another, so Guard tells you of these rather than refusing them.",
    "Terminal multiplexers other than tmux and screen, and their sockets kept elsewhere, are not recognised.",
    "Agents started from an IDE or a desktop app have not been tested.",
    "While guardd restarts, for about a second, nothing is checked. Afterwards it finds the sessions already running from the \
     processes still running, but a process whose agent had already exited is not recognised.",
    "A process inside a session can make up tool calls, so a later hook may not mention refusals that background processes caused \
     between tool calls.",
    "Another program can draw a password dialog that looks like Guard's. Every genuine Guard confirmation and password prompt starts \
     with your phrase (guard phrase), which no program in a session can read: one that does not is not Guard's. That does not stop \
     the look-alike being drawn, nor help if you do not look.",
    "A program speaking to launchd itself, rather than through launchctl, is not refused.",
    "Only the startup items, shell profiles, git files and agent and editor settings Guard lists are guarded against changes from \
     a session; other places that run code later are not.",
    "An agent started in the home folder has no project: its bulk changes are told and never refused, those below a folder that \
     was a project of its own and those in Downloads are not counted, and none of a project's settings may be changed. The bulk \
     changes of a session guardd did not see start are not counted.",
    "Credentials outside the list above, such as HashiCorp Vault's token and PostgreSQL's passwords, are not protected: guard \
     exposure lists them.",
    "Without Apple's Endpoint Security entitlement, Guard runs only where System Integrity Protection is off.",
];

pub(crate) fn row(name: &str, rule: &str, consumer: Option<&str>, read: (State, String), used: (State, String)) -> Row {
    let ((read_state, read), (use_state, used)) = (read, used);
    Row {
        name: name.to_owned(),
        rule: rule.to_owned(),
        read_state,
        read,
        use_state,
        used,
        why: (use_state == State::Bypassable).then(|| why_bypassable(rule, consumer)).flatten().map(str::to_owned),
    }
}

/// The coverage view, worked out once, for the words and the data alike.
pub fn view(i: &Inputs<'_>) -> View {
    let headline = match i.status {
        Some(st) => format!(
            "Guard is running and {}. Self-protection is {}.",
            if st.mode == "enforce" { "enforcing" } else { "only observing" },
            if st.self_protection { "on (R-008)" } else { "OFF" }
        ),
        None => "Guard is NOT running: nothing below is enforced until it is.".to_owned(),
    };

    let mut rows: Vec<Row> = CREDENTIALS
        .iter()
        .map(|&(what, rule, consumer)| {
            if rule == "R-011" || rule == policy::LOGIN_KEYCHAIN.rule {
                let used = match i.status {
                    Some(st) if rule == "R-011" => logins_use(i, st),
                    Some(st) => keychain_use(st),
                    None => (State::Off, "Off".to_owned()),
                };
                return row(what, rule, consumer, read_state(i, rule), used);
            }
            if rule == policy::SSH.rule {
                let used = match i.status {
                    Some(_) => (State::None, KEYS_USE.to_owned()),
                    None => (State::Off, "Off".to_owned()),
                };
                return row(what, rule, consumer, read_state(i, rule), used);
            }
            if rule != "R-007" {
                let used = use_state(i, rule, consumer);
                return row(what, rule, consumer, read_through(read_state(i, rule), &used, consumer), used);
            }
            // The SSH agent's socket is connected to, never read.
            let (state, text) = use_state(i, rule, consumer);
            let used = match state {
                State::Off => text,
                _ if i.ssh_agent => format!("Through Guard's SSH agent: a session's ssh signs in, its forwarding refused (R-007). {text}"),
                _ => format!("Only a bound ssh may connect from a session (R-007). {text}"),
            };
            let mut r = row(what, rule, consumer, (State::None, "-".to_owned()), (state, used));
            if r.why.is_some() {
                r.why = Some(agent_why(i.ssh_agent, i.status.is_some_and(|s| s.caller.session.is_some())));
            }
            r
        })
        .collect();
    let counts = Counts {
        enforced: rows.iter().filter(|r| r.read_state == State::Enforced).count(),
        gaps: rows.iter().filter(|r| r.use_state == State::Bypassable).count(),
    };
    let own = match i.status {
        Some(st) if st.self_protection && st.mode != "enforce" => (State::Observe, "Observe only (R-008): logged, not refused"),
        Some(st) if st.self_protection => (State::Enforced, "Enforced (R-008)"),
        Some(_) => (State::Off, "Off: self-protection is not running"),
        None => (State::Off, "Off"),
    };
    rows.push(row(
        "Guard itself",
        policy::tamper::RULE,
        None,
        (own.0, own.1.to_owned()),
        (State::None, "-".to_owned()),
    ));
    // The layers beyond credentials, which no pause or exception uncovers.
    for (name, rule) in [
        ("agents from scripts", policy::START_AGENT.rule),
        ("startup and settings", policy::persist::RULE),
        ("bulk changes", policy::bulk::RULE),
        ("tmux and screen", policy::outside::TERMINAL_RULE),
        ("launchd, cron and at", policy::outside::LAUNCHD_RULE),
        ("other applications", policy::outside::OTHER_APP_RULE),
        ("password checks", policy::prompt::RULE),
        ("what scripts read", policy::reads::RULE),
        ("screen and clipboard", policy::input::RULE),
        ("packet devices and disks", policy::devices::RULE),
        ("other volumes", policy::volume::RULE),
        ("machine settings", policy::settings::RULE),
        ("the privacy database", policy::privacy::RULE),
        ("the Mac's own secrets", policy::system::RULE),
    ] {
        let state = match i.status {
            // Told, never refused: what one application asks another is
            // not seen.
            Some(_) if rule == policy::outside::OTHER_APP_RULE => {
                (State::Bypassable, format!("Told, not refused ({rule})"))
            }
            // Told by default, and refused only for a write by code from
            // outside, by the developer's setting, which the daemon's status
            // does not carry.
            Some(_) if rule == policy::volume::RULE => {
                (State::Bypassable, format!("Told ({rule}); a write by code from outside refused only where the setting says so"))
            }
            Some(st) if st.mode != "enforce" => (State::Observe, format!("Observe only ({rule}): logged, not refused")),
            Some(_) if rule == policy::input::RULE => (State::Enforced, format!("Enforced ({rule}): screencapture and pbpaste told to an agent and refused to a script, what a program reaches itself told")),
            Some(_) if rule == policy::settings::RULE => (State::Enforced, format!("Enforced ({rule}): settings changes are refused, and a download's mark removed is told")),
            Some(_) if rule == policy::devices::RULE => (State::Enforced, format!("Enforced ({rule}): told to an agent and refused to a script")),
            Some(_) => (State::Enforced, format!("Enforced ({rule})")),
            None => (State::Off, "Off".to_owned()),
        };
        rows.push(row(name, rule, None, state, (State::None, "-".to_owned())));
    }
    // Decoy credentials (R-030): told, never refused, and off until the
    // developer plants them.
    let decoys = match i.status.map(|st| st.canaries.as_deref()) {
        Some(Some(c)) if c.on => (State::Bypassable, format!("Told, not refused (R-030): {} watched, the decoys and their ignore files", c.watched)),
        Some(Some(_)) => (State::Off, "Off: none planted; sudo guard canaries on plants them".to_owned()),
        Some(None) => (State::Unknown, "Not reported by this guardd".to_owned()),
        None => (State::Off, "Off".to_owned()),
    };
    rows.push(row("decoy credentials", policy::canary::RULE, None, decoys, (State::None, "-".to_owned())));
    rows.push(row("network connections", policy::net::RULE, None, filter_row(i), (State::None, "-".to_owned())));
    rows.push(row("other processes", policy::reach::RULE, None, other_process_row(i), (State::None, "-".to_owned())));
    rows.push(row("root from a session", policy::elevate::RULE, None, session_root_row(i), (State::None, "-".to_owned())));
    rows.push(row("a fake guard on the PATH", policy::lookalike::RULE, None, path_lookalike_row(i), (State::None, "-".to_owned())));
    rows.push(row("programs a session runs", policy::tools::RULE, None, session_tools_row(i), (State::None, "-".to_owned())));
    rows.push(row("records of what happened", policy::traces::RULE, None, records_row(i), (State::None, "-".to_owned())));
    rows.push(row("disguised names and programs", policy::disguise::RULE, None, disguise_row(i), (State::None, "-".to_owned())));
    rows.push(row("analyser alerts", control::alert::ALERT_RULE, None, analyser_alert_row(i), (State::None, "-".to_owned())));
    rows.push(row("analyser pauses", control::alert::HOLD_RULE, None, analyser_hold_row(i), (State::None, "-".to_owned())));

    let mut agents: Vec<AgentLine> = match i.status {
        Some(st) => st.roots.iter().map(|r| AgentLine { recognised: Some(true), text: describe_root(r) }).collect(),
        None => vec![AgentLine { recognised: None, text: "none: Guard is not running".to_owned() }],
    };
    for (name, agent) in &i.unrecognised {
        agents.push(AgentLine {
            recognised: Some(false),
            text: format!("{name}: {}", if *agent { "its sessions are not guarded" } else { "its install scripts are not guarded" }),
        });
    }

    let mut notes = Vec::new();
    let mut versions: Vec<&String> = i.claude_versions.iter().collect();
    versions.sort_by_key(|v| version_key(v));
    if let Some(latest) = versions.last() {
        notes.push(if TESTED_CLAUDE.contains(&latest.as_str()) {
            Note { ok: Some(true), text: format!("Claude Code {latest} is a version Guard has been tested with.") }
        } else {
            Note {
                ok: Some(false),
                text: format!(
                    "Claude Code {latest} has not been tested with Guard (tested: {}). It is recognised by its signing \
                     identity, which has held across versions so far.",
                    TESTED_CLAUDE.join(", ")
                ),
            }
        });
    }
    notes.extend(hook_notes(i.claude_hook, i.codex_hook, i.status));

    View {
        running: i.status.is_some(),
        headline,
        rows,
        explain: "Read: whether an agent session or install script may open the file. Use: whether it may still have the \
                  credential's own tool act with it, such as git push, without reading the secret. Closing a bypassable use \
                  needs a credential broker, which Guard does not have yet."
            .to_owned(),
        agents,
        notes,
        gaps: KNOWN_GAPS.iter().map(|g| (*g).to_owned()).chain(other_process_gaps(i)).chain(session_root_gaps(i)).chain(path_lookalike_gaps(i)).chain(session_tools_gaps(i)).collect(),
        counts,
        health: health(i),
        listening: listening_line(i),
    }
}

/// The health panel: Guard running, enforcing, Full Disk Access,
/// self-protection, the macOS version, the rule set and the last self-test.
fn health(i: &Inputs<'_>) -> Vec<Health> {
    let check = |name: &str, ok: bool, text: String| Health { name: name.to_owned(), ok, text };
    let mut h = Vec::new();
    match i.status {
        Some(st) => {
            h.push(check("Guard running", true, format!("guardd answers, pid {}.", st.pid)));
            h.push(if st.mode == "enforce" {
                check("Enforcing", true, "It refuses what the rules refuse.".to_owned())
            } else {
                check("Enforcing", false, "It only observes: it records what it would refuse, and refuses nothing.".to_owned())
            });
            h.push(check(
                "Full Disk Access",
                true,
                "Granted: guardd's Endpoint Security client could not run without it.".to_owned(),
            ));
            h.push(if st.self_protection {
                check("Self-protection", true, "On: no agent session may stop or change Guard (R-008).".to_owned())
            } else {
                let why = if st.self_protection_note.is_empty() { "this guardd does not report it" } else { &st.self_protection_note };
                check("Self-protection", false, format!("Off ({why}): an agent session with root could stop or change Guard."))
            });
        }
        None => {
            h.push(check(
                "Guard running",
                false,
                "guardd is not answering. Run guard status in a terminal, or reinstall Guard.".to_owned(),
            ));
            h.push(check(
                "Full Disk Access",
                false,
                "Unknown while guardd is not running. Without it, guardd cannot start: System Settings, Privacy & Security, Full Disk Access."
                    .to_owned(),
            ));
        }
    }
    h.push(match i.macos.as_deref() {
        Some(v) if TESTED_MACOS.contains(&v.split('.').next().unwrap_or("")) => {
            check("macOS version", true, format!("macOS {v}, a version Guard has been tested on."))
        }
        Some(v) => check(
            "macOS version",
            false,
            format!("macOS {v} has not been tested with Guard (tested: macOS {}).", TESTED_MACOS.join(" and ")),
        ),
        None => check("macOS version", false, "Unknown: sw_vers did not answer.".to_owned()),
    });
    if let Some(st) = i.status {
        h.push(check("Rule set", true, format!("guardd {}, run {}.", st.version, st.run)));
    }
    // The record sits in the developer's own Library, where any program
    // they run could write it, so it is said as a note, not a proof.
    h.push(match &i.last_self_test {
        Some(r) if r.passed => check(
            "Last self-test",
            true,
            format!("Passed at {}, by the record in your Library, a note rather than proof. {}", time::stamp(r.unix), r.summary),
        ),
        Some(r) => check(
            "Last self-test",
            false,
            format!("Failed at {}, by the record in your Library: {}", time::stamp(r.unix), r.summary),
        ),
        None => check("Last self-test", false, "Not run on this account yet: guard self-test, or Run Self-Test… in the menu, runs it.".to_owned()),
    });
    h
}

/// The view on Windows, where no version of Guard runs yet: what it will and
/// will not cover (`windows::coverage_view`).
pub fn view_windows() -> View {
    crate::windows::coverage_view()
}

/// The view as `guard coverage` prints it.
pub fn text(v: &View) -> String {
    let mut s = format!("{}\n\n", v.headline);
    s.push_str(&format!("{}{}{}\n", pad("Credential", 22), pad("Read", 30), "Use"));
    for r in &v.rows {
        s.push_str(&format!("{}{}{}\n", pad(&r.name, 22), pad(&r.read, 30), r.used));
    }
    s.push_str(&format!("\n{}\n\n", v.explain));
    s.push_str("Agents and install scripts\n");
    for a in &v.agents {
        match a.recognised {
            Some(true) => s.push_str(&format!("  recognised      {}\n", a.text)),
            Some(false) => s.push_str(&format!("  NOT recognised  {}\n", a.text)),
            None => s.push_str(&format!("  {}\n", a.text)),
        }
    }
    for n in &v.notes {
        s.push_str(&format!("  {}\n", n.text));
    }
    s.push_str(&format!("\nListening to the network\n  {}\n", v.listening));
    s.push_str("\nKnown gaps\n");
    for g in &v.gaps {
        s.push_str(&format!("  {g}\n"));
    }
    s
}

/// A root rule in plain words.
pub(crate) fn describe_root(r: &str) -> String {
    let mut parts = r.splitn(3, ':');
    let (kind, form, rest) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let who = match kind {
        "claude_code" => "Claude Code",
        "codex" => "Codex CLI",
        "gemini_cli" => "Gemini CLI",
        "copilot_cli" => "GitHub Copilot CLI",
        "opencode" => "OpenCode",
        "cursor_agent" => "Cursor's agent",
        "kiro_cli" => "Kiro CLI",
        "cline" => "Cline",
        "openclaw" => "OpenClaw",
        "aider" => "Aider",
        "install_script" => "install scripts",
        "build_script" => "build scripts",
        "self_test" => "the self-test's probe",
        other => other,
    };
    match form {
        "team" => {
            let (team, id) = rest.split_once(':').unwrap_or((rest, ""));
            format!("{who}, by its signature ({id}, team {team})")
        }
        "script" => format!("{who}, by the script its interpreter runs (…{rest})"),
        "npm" => format!(
            "{who} of npm, pnpm, Yarn and Bun, by the lifecycle variable each sets for a package's scripts, as npm does"
        ),
        "cargo" => format!("Cargo's {who}, by the name Cargo gives them"),
        "python" => format!("Python package {who} run by pip, by the variables pip sets for them"),
        "ruby" => format!("Ruby gems' {who} run by gem and Bundler, by the build file in the installed gem's folder"),
        "path" => format!("{who}, by path ({rest})"),
        "signing" => format!("{who}, by signing identifier {rest}"),
        "file" => format!("{who}, by file name {rest}"),
        _ => r.to_owned(),
    }
}

/// A version's numbers, for sorting "2.1.327" after "2.1.319".
fn version_key(v: &str) -> Vec<u64> {
    v.split('.').map(|p| p.parse().unwrap_or(0)).collect()
}

/// The code signature of a program, read with `codesign`.
pub fn read_sig(path: &Path) -> Option<Sig> {
    let out = std::process::Command::new("/usr/bin/codesign")
        .args(["-dv", "--verbose=4"])
        .arg(path)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() && !text.contains("Identifier=") {
        return None;
    }
    Some(Sig::parse(&text))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use control::protocol::{Caller, GuardsSource, GuardsView};

    fn status() -> Status {
        Status {
            canaries: None,
            pid: 90,
            version: "0.0.1".into(),
            started_unix: 1,
            run: "r".into(),
            mode: "enforce".into(),
            roots: vec![
                "claude_code:team:Q6L2SF6YDW:com.anthropic.claude-code".into(),
                "install_script:npm".into(),
            ],
            consumers: vec![
                "ssh:platform:com.apple.ssh".into(),
                "git:platform:com.apple.git".into(),
                "gh:team:VEKTX9H2N7:gh".into(),
                "aws:team:94KV3E626L:7d7ae5-aws".into(),
            ],
            protected_known: Some(3),
            guards: GuardsView {
                file: None,
                source: GuardsSource::Loaded,
                note: String::new(),
                pause_until_unix: None,
                exceptions: vec![],
                unattributed: None,
                hosts: Vec::new(),
            },
            blocks_seen: 0,
            blocks_since_start: 0,
            caller: Caller {
                uid: 501,
                session: None,
                kind: None,
            },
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
            decision_log: None,
            hooks: None,
        }
    }

    struct Bin(PathBuf);
    impl Drop for Bin {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn executable(path: &Path, text: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn bin(name: &str, programs: &[&str]) -> Bin {
        let dir = std::env::temp_dir().join(format!("guard-coverage-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for p in programs {
            executable(&dir.join(p), "");
        }
        Bin(dir)
    }

    fn render(i: &Inputs<'_>) -> String {
        text(&view(i))
    }

    fn fake_sig(path: &Path) -> Option<Sig> {
        let name = path.file_name()?.to_str()?;
        Some(match name {
            "ssh" => Sig {
                id: Some("com.apple.ssh".into()),
                platform: true,
                ..Sig::default()
            },
            "gh" => Sig {
                id: Some("gh".into()),
                team: Some("VEKTX9H2N7".into()),
                ..Sig::default()
            },
            // Homebrew's aws: an ad hoc signed interpreter script's runner.
            "aws" => Sig {
                id: Some("python3.13".into()),
                adhoc: true,
                ..Sig::default()
            },
            _ => return None,
        })
    }

    pub(crate) fn inputs<'a>(st: Option<&'a Status>, dir: &Path, sig: &'a dyn Fn(&Path) -> Option<Sig>) -> Inputs<'a> {
        Inputs {
            status: st,
            now_unix: 1_000,
            path_dirs: vec![dir.to_path_buf()],
            sig,
            unrecognised: vec![("Windsurf", true), ("an installer", false)],
            claude_versions: vec!["2.1.319".into(), "2.1.327".into()],
            claude_hook: Hook::Installed,
            codex_hook: Hook::Installed,
            macos: Some("27.2".into()),
            last_self_test: Some(crate::selftest::Record { unix: 900, passed: true, summary: "All 18 file opens denied.".into() }),
            ssh_agent: false,
            filter: None,
        }
    }

    /// The network layer's row (R-023): whether `guard-filter` is approved,
    /// as macOS lists it, running and answered, as guardd says; each part
    /// missing said as such, and nothing claimed from a guardd that does
    /// not say.
    #[test]
    fn the_filters_row_says_whether_it_is_approved_running_and_answered() {
        let b = bin("filter", &[]);
        let row = |st: Option<&Status>, filter: Option<&str>| {
            view(&Inputs { filter: filter.map(str::to_owned), ..inputs(st, &b.0, &fake_sig) }).rows.into_iter().find(|r| r.rule == policy::net::RULE).unwrap()
        };
        let approved = Some("activated enabled");
        assert_eq!(row(None, approved).read_state, State::Off, "Guard not running");
        let mut st = status();
        assert_eq!(row(Some(&st), approved).read, "Not reported by this guardd");
        let inside = Status { caller: control::protocol::Caller { uid: 501, session: Some("800.2".into()), kind: Some(model::AgentKind::ClaudeCode) }, ..st.clone() };
        assert!(row(Some(&inside), approved).read.starts_with("Not shown inside a session"), "withheld, not unreported");
        let unplaced = Status { caller: control::protocol::Caller { uid: 501, session: Some(control::protocol::UNPLACED.into()), kind: None }, ..st.clone() };
        assert!(row(Some(&unplaced), approved).read.starts_with("Not shown yet"), "not yet placed, not said to be in a session");
        let unproven = Status { caller: control::protocol::Caller { uid: 501, session: Some(control::protocol::UNPROVEN.into()), kind: None }, ..st.clone() };
        let read = row(Some(&unproven), approved).read;
        assert!(read.contains("left running before guardd restarted") && !read.contains("moment"), "unproven, never told to wait: {read}");
        st.network = Some(Box::new(control::protocol::NetworkStatus::default()));
        assert!(row(Some(&st), approved).read.contains("serves no channel"));
        st.network = Some(Box::new(control::protocol::NetworkStatus { service: true, ..Default::default() }));
        assert_eq!(row(Some(&st), None).read, "Off: guard-filter is not installed");
        let waiting = row(Some(&st), Some("activated waiting for user"));
        assert_eq!((waiting.read_state, waiting.read.as_str()), (State::Off, "Not approved: macOS lists guard-filter as activated waiting for user"));
        let unknown = row(Some(&st), approved);
        assert_eq!(unknown.read_state, State::Unknown);
        assert!(unknown.read.contains("answered nothing from it in the last 10 minutes"), "{}", unknown.read);
        st.network = Some(Box::new(control::protocol::NetworkStatus { service: true, answered: true, setting: control::protocol::NETWORK_ON.into(), ..Default::default() }));
        let on = row(Some(&st), approved);
        assert_eq!((on.name.as_str(), on.read_state), ("network connections", State::Enforced));
        assert!(on.read.starts_with("Enforced (R-023): approved, running and answered"), "{}", on.read);
        st.network = Some(Box::new(control::protocol::NetworkStatus { service: true, answered: true, not_recorded: 3, setting: control::protocol::NETWORK_ON.into(), ..Default::default() }));
        assert!(row(Some(&st), approved).read.ends_with("; 3 refused or told connections were not recorded, the queue full"));
        st.mode = "observe".into();
        let observing = row(Some(&st), approved);
        assert_eq!(observing.read_state, State::Observe);
        assert!(observing.read.contains("a connection guardd cannot judge is still refused"), "{}", observing.read);
    }

    /// The row follows the layer's switch, not only whether the filter
    /// answers: off with the filter answering is off, told is not refused,
    /// a daemon that does not say is not known (never on), on says what is
    /// refused and what is told, and a setting that is not one of the three
    /// is not known too.
    #[test]
    fn the_filters_row_follows_the_network_switch() {
        use control::protocol::{NetworkStatus, NETWORK_OFF, NETWORK_ON, NETWORK_REFUSED, NETWORK_TOLD};
        let b = bin("filter-switch", &[]);
        let row = |st: &Status| {
            view(&Inputs { filter: Some("activated enabled".to_owned()), ..inputs(Some(st), &b.0, &fake_sig) }).rows.into_iter().find(|r| r.rule == policy::net::RULE).unwrap()
        };
        let with = |setting: &str, agents_refused: bool, remote: &str, mode: &str| Status {
            network: Some(Box::new(NetworkStatus {
                service: true,
                answered: true,
                setting: setting.into(),
                agents_refused,
                remote: remote.into(),
                ..Default::default()
            })),
            mode: mode.into(),
            ..status()
        };
        let off = row(&with(NETWORK_OFF, false, NETWORK_TOLD, "enforce"));
        assert_eq!(off.read_state, State::Off, "answering is not enforcing");
        assert!(off.read.contains("every flow of a session is let through untold") && off.read.contains("is still dropped"), "{}", off.read);
        assert!(!off.read.starts_with("Enforced"), "{}", off.read);
        let told = row(&with(NETWORK_TOLD, true, NETWORK_REFUSED, "enforce"));
        assert_eq!(told.read_state, State::Bypassable);
        assert!(told.read.starts_with("Told, not refused (R-023): a refusal that would have been made is recorded and let through"), "{}", told.read);
        assert!(!told.read.contains("Enforced"), "{}", told.read);
        let told_observing = row(&with(NETWORK_TOLD, false, NETWORK_TOLD, "observe"));
        assert_eq!(told_observing.read_state, State::Bypassable, "told is told in either mode");
        let silent = row(&with("", false, "", "enforce"));
        assert_eq!(silent.read_state, State::Unknown, "an older daemon is not said to enforce");
        assert_eq!(silent.read, "Not known: this guardd does not say how R-023 is set");
        let odd = row(&with("refused", false, "", "enforce"));
        assert_eq!(odd.read_state, State::Unknown);
        assert!(odd.read.contains("R-023 is set to refused"), "{}", odd.read);
        let on = row(&with(NETWORK_ON, false, NETWORK_TOLD, "enforce"));
        assert_eq!(on.read_state, State::Enforced);
        assert!(on.read.contains("an agent's other destinations are told, a remote login's are told"), "{}", on.read);
        let refusing = row(&with(NETWORK_ON, true, NETWORK_REFUSED, "enforce"));
        assert!(refusing.read.contains("an agent's other destinations are refused, a remote login's are refused"), "{}", refusing.read);
        let remote_off = row(&with(NETWORK_ON, false, NETWORK_OFF, "enforce"));
        assert!(remote_off.read.contains("a remote login's are not judged"), "{}", remote_off.read);
        let remote_silent = row(&with(NETWORK_ON, false, "", "enforce"));
        assert!(remote_silent.read.contains("a remote login's are not known"), "{}", remote_silent.read);
        let observing = row(&with(NETWORK_ON, true, NETWORK_REFUSED, "observe"));
        assert_eq!(observing.read_state, State::Observe, "on in observe mode keeps its own state");
        assert!(observing.read.starts_with("Observe only (R-023)"), "{}", observing.read);
    }

    /// Whatever the switch says, a filter that is not served, not installed,
    /// not approved or not answered is said so first: a setting is not read
    /// into a filter that does not run.
    #[test]
    fn the_filters_state_is_judged_before_its_switch() {
        use control::protocol::{NetworkStatus, NETWORK_ON};
        let b = bin("filter-order", &[]);
        let row = |st: &Status, filter: Option<&str>| {
            view(&Inputs { filter: filter.map(str::to_owned), ..inputs(Some(st), &b.0, &fake_sig) }).rows.into_iter().find(|r| r.rule == policy::net::RULE).unwrap()
        };
        let net = |service, answered| Status { network: Some(Box::new(NetworkStatus { service, answered, setting: NETWORK_ON.into(), ..Default::default() })), ..status() };
        assert!(row(&net(false, true), Some("activated enabled")).read.contains("serves no channel"));
        assert_eq!(row(&net(true, true), None).read, "Off: guard-filter is not installed");
        assert_eq!(row(&net(true, true), Some("activated waiting for user")).read_state, State::Off);
        assert_eq!(row(&net(true, false), Some("activated enabled")).read_state, State::Unknown);
        let silent = Status { network: Some(Box::new(NetworkStatus { service: true, answered: false, ..Default::default() })), ..status() };
        assert!(row(&silent, Some("activated enabled")).read.contains("answered nothing from it"), "the answer is asked for before the switch");
    }

    /// With no filter answering, the row says what reading the sockets does,
    /// and says so whether or not a filter is listed; an answer puts the
    /// filter's own words first.
    #[test]
    fn the_filters_row_says_when_connections_are_read_instead() {
        use control::protocol::{NetworkStatus, NETWORK_TOLD};
        let b = bin("filter-watched", &[]);
        let row = |net: NetworkStatus| {
            let st = Status { network: Some(Box::new(net)), ..status() };
            let r = view(&Inputs { filter: None, ..inputs(Some(&st), &b.0, &fake_sig) }).rows.into_iter().find(|r| r.rule == policy::net::RULE).unwrap();
            (r.read_state, r.read)
        };
        let watched = NetworkStatus { service: true, watched: true, setting: NETWORK_TOLD.into(), ..Default::default() };
        let (state, said) = row(watched.clone());
        assert_eq!(state, State::Bypassable);
        assert!(said.starts_with("Told, not refused (R-023)") && said.contains("is missed"), "{said}");
        let (state, said) = row(NetworkStatus { each: true, ..watched.clone() });
        assert_eq!(state, State::Bypassable);
        assert!(said.contains("however short") && !said.contains("is missed"), "{said}");
        assert!(row(NetworkStatus { not_recorded: 2, ..watched.clone() }).1.contains("2 connections were not recorded"));
        assert!(row(NetworkStatus { cut_short: 3, ..watched }).1.contains("3 readings ended before every socket was read"));
        assert_eq!(row(NetworkStatus { service: true, ..Default::default() }).0, State::Off);
    }

    /// An older daemon's network status, with none of the three switches in
    /// its text, is read with them empty and false, and a newer one's round
    /// trips.
    #[test]
    fn an_older_daemons_network_status_reads_with_its_switches_empty() {
        use control::protocol::{NetworkStatus, NETWORK_ON, NETWORK_REFUSED};
        let old: NetworkStatus = serde_json::from_str(r#"{"service":true,"answered":true}"#).unwrap();
        assert_eq!((old.setting.as_str(), old.agents_refused, old.remote.as_str()), ("", false, ""));
        let new = NetworkStatus { service: true, answered: true, setting: NETWORK_ON.into(), agents_refused: true, remote: NETWORK_REFUSED.into(), ..Default::default() };
        let text = serde_json::to_string(&new).unwrap();
        assert_eq!(serde_json::from_str::<NetworkStatus>(&text).unwrap(), new);
        assert!(text.contains("\"setting\":\"on\"") && text.contains("\"agents_refused\":true") && text.contains("\"remote\":\"refused\""), "{text}");
    }

    /// The gap of a look-alike dialog names the phrase and still says what it
    /// does not do.
    #[test]
    fn the_look_alike_gap_names_the_phrase_and_says_what_it_does_not_do() {
        let b = bin("phrase-gap", &[]);
        let v = view(&inputs(None, &b.0, &fake_sig));
        let gap = v.gaps.iter().find(|g| g.starts_with("Another program can draw a password dialog")).expect("the gap is listed");
        assert!(gap.contains("starts with your phrase (guard phrase)") && gap.contains("which no program in a session can read"), "{gap}");
        assert!(gap.contains("does not stop the look-alike being drawn") && gap.contains("nor help if you do not look"), "{gap}");
    }

    /// R-033's row and gaps say what the setting makes of each route:
    /// refused for the control port and suspension with the read port told,
    /// as by default, which the state says is not whole; refused throughout,
    /// which it says is; told throughout; off; observed; nothing claimed where
    /// the daemon does not say, nor inside a session; what has been let
    /// through unjudged; and how a tool that asks about every process is
    /// treated, which the gaps say unless the rule is off.
    /// The analyser's two rows say what is built and set: alerts told and
    /// never refused, known only by what `guardd` has offered; and a pause
    /// off unless the owner sets it, told, or made, by the setting and for
    /// the detectors named, observe mode told only.
    #[test]
    fn the_analysers_rows_follow_what_guardd_reports() {
        let b = bin("analyser", &[]);
        let rows = |st: Option<&Status>| {
            let v = view(&inputs(st, &b.0, &fake_sig));
            let pick = |rule: &str| v.rows.iter().find(|r| r.rule == rule).cloned().unwrap_or_else(|| panic!("no row for {rule}"));
            (pick(control::alert::ALERT_RULE), pick(control::alert::HOLD_RULE))
        };
        let with = |a: Option<control::protocol::AnalyserStatus>, mode: &str| Status { analyser: a.map(Box::new), mode: mode.into(), ..status() };
        let (alerts, hold) = rows(None);
        assert_eq!((alerts.name.as_str(), alerts.read_state, hold.name.as_str(), hold.read_state), ("analyser alerts", State::Off, "analyser pauses", State::Off), "Guard not running");
        let (alerts, hold) = rows(Some(&with(None, "enforce")));
        assert_eq!((alerts.read_state, alerts.read.as_str(), hold.read_state), (State::Unknown, "Not reported by this guardd", State::Unknown));
        let quiet = control::protocol::AnalyserStatus::default();
        let (alerts, hold) = rows(Some(&with(Some(quiet.clone()), "enforce")));
        assert_eq!(alerts.read_state, State::Unknown, "none offered: not known to be running");
        assert!(alerts.read.starts_with("Told, not refused (R-040):") && alerts.read.contains("guardd does not know whether the analyser runs"), "{}", alerts.read);
        assert_eq!(hold.read_state, State::Off);
        assert!(hold.read.starts_with("Off (R-041): no session is paused at the analyser's request"), "{}", hold.read);
        let offered = control::protocol::AnalyserStatus { offered: 2, capped: 1, refused: 3, ..quiet.clone() };
        let (alerts, _) = rows(Some(&with(Some(offered), "enforce")));
        assert_eq!(alerts.read_state, State::Bypassable);
        assert!(alerts.read.contains("2 offered, 1 past the cap and 3 requests refused") && !alerts.read.contains("does not know"), "{}", alerts.read);
        let set = |action: &str, mode: &str| {
            let a = control::protocol::AnalyserStatus { action: action.into(), detectors: vec!["staging".into(), "history_cleared".into()], held: 1, would_hold: 2, spent: 3, ..quiet.clone() };
            rows(Some(&with(Some(a), mode))).1
        };
        let told = set("told", "enforce");
        assert_eq!(told.read_state, State::Bypassable);
        assert!(told.read.starts_with("Told, not paused (R-041): a request for staging, history_cleared") && told.read.contains("2 would have been"), "{}", told.read);
        let paused = set("paused", "enforce");
        assert_eq!(paused.read_state, State::Bypassable);
        assert!(paused.read.starts_with("Paused, not refused (R-041):") && paused.read.contains("1 paused, 2 would have been and 3 told for want of the day's budget"), "{}", paused.read);
        let observe = set("paused", "observe");
        assert_eq!(observe.read_state, State::Observe);
        assert!(observe.read.starts_with("Observe only (R-041)"), "{}", observe.read);
        assert_eq!(set("off", "enforce").read_state, State::Off);
        assert_eq!(set("kill", "enforce").read_state, State::Unknown);
    }

    #[test]
    fn the_other_process_row_and_gap_follow_the_setting() {
        let b = bin("reach", &[]);
        let both = |st: Option<&Status>| {
            let v = view(&inputs(st, &b.0, &fake_sig));
            let gap = v.gaps.iter().find(|g| g.starts_with("Another process's memory and control (R-033): a session's request for")).cloned();
            let all = v.gaps.iter().filter(|g| g.starts_with("Another process's memory and control (R-033)")).count();
            (v.rows.into_iter().find(|r| r.rule == policy::reach::RULE).unwrap(), gap, all)
        };
        let set = |st: &Status, setting: &str, read_port: &str| Status {
            other_process: Some(Box::new(control::protocol::OtherProcessStatus { setting: setting.into(), read_port: read_port.into(), ..Default::default() })),
            ..st.clone()
        };
        let st = status();
        let (none, gap, _) = both(None);
        assert_eq!((none.name.as_str(), none.read_state, gap), ("other processes", State::Off, None), "Guard not running");
        let (older, gap, all) = both(Some(&st));
        assert_eq!((older.read_state, older.read.as_str(), gap, all), (State::Unknown, "Not reported by this guardd", None, 0));
        let inside = Status { caller: control::protocol::Caller { uid: 501, session: Some("800.2".into()), kind: Some(model::AgentKind::ClaudeCode) }, ..st.clone() };
        assert!(both(Some(&inside)).0.read.starts_with("Not shown inside a session"));
        let (by_default, gap, all) = both(Some(&set(&st, "refused", "told")));
        assert_eq!(by_default.read_state, State::Bypassable, "in part: not the state of a rule that is whole");
        assert!(by_default.read.starts_with("Enforced in part (R-033): a session's request for the task control port of a process outside it, or to suspend it, is refused; the task read port is let through and told, not refused. Let through unjudged since guardd started: 0 answered late that lineage could not judge, 0 from a process lineage had no record of, 0 from a process in no session since Endpoint Security lost a message (mostly the developer's own tools). Judged and let through, but answered late where the worker would have recorded it (told, or refused in observe mode): 0. Told since guardd started: 0 control port or suspend requests and 0 read port requests, counted apart and never towards the probing tripwire."), "{}", by_default.read);
        let gap = gap.expect("a gap while it is on");
        assert!(gap.contains("is refused; the task read port is let through and told, not refused"), "{gap}");
        assert!(gap.contains("A signal that ends or pauses a program shown to be outside the session is told, not refused, once in a session for each program."), "{gap}");
        assert!(gap.contains("A trace attach and a thread made in another process's task are only told") && gap.contains("not verified"), "{gap}");
        assert_eq!(all, 4, "the gap, how a tool asking about every process is treated, who is outside, the heap of a debuggable process");
        let gaps_of = |setting: &str, read_port: &str| view(&inputs(Some(&set(&st, setting, read_port)), &b.0, &fake_sig)).gaps;
        let said = |gaps: &[String], what: &str| gaps.iter().any(|g| g.contains(what));
        let by_default = gaps_of("refused", "told");
        assert!(said(&by_default, "as ps and top do") && said(&by_default, "told as one record") && said(&by_default, "Every other request is told on a record of its own") && said(&by_default, "A tool of Apple's") && said(&by_default, "never counted as a refusal"), "{by_default:?}");
        assert!(said(&by_default, "get-task-allow"), "the evidence beside the default");
        // With the read port refused each process is a refusal, said so, and
        // none of it is said to be told as one record.
        let refused = gaps_of("refused", "refused");
        assert!(said(&refused, "Apple's ps and top") && said(&refused, "counted towards the probing tripwire"), "{refused:?}");
        assert!(!said(&refused, "one record") && !said(&refused, "get-task-allow"), "{refused:?}");
        // With it not judged, nothing is said of it; with the rest told, its
        // told requests are said to be counted apart.
        let off = gaps_of("refused", "off");
        assert!(!said(&off, "one record") && !said(&off, "ps and top") && !said(&off, "get-task-allow"), "{off:?}");
        let told = gaps_of("told", "told");
        assert!(said(&told, "told as one record") && said(&told, "counted apart and never towards the probing tripwire"), "{told:?}");
        assert!(said(&by_default, "a remote login is refused the processes of a script its agent started") && said(&by_default, "at the console. Both may change."));
        let (all_refused, gap, _) = both(Some(&set(&st, "refused", "refused")));
        assert_eq!((all_refused.read_state, all_refused.read.starts_with("Enforced (R-033)")), (State::Enforced, true), "{}", all_refused.read);
        assert!(gap.unwrap().contains("the task read port is refused"));
        let (told, gap, _) = both(Some(&set(&st, "told", "told")));
        assert_eq!(told.read_state, State::Bypassable);
        assert!(told.read.starts_with("Told, not refused (R-033)") && gap.unwrap().contains("suspend it, is let through and told, not refused"), "{}", told.read);
        let (read_off, gap, _) = both(Some(&set(&st, "refused", "off")));
        assert_eq!(read_off.read_state, State::Bypassable, "with the read port not judged the rule is in part too");
        assert!(read_off.read.starts_with("Enforced in part (R-033)") && gap.unwrap().contains("the task read port is not judged"));
        let (off, gap, all) = both(Some(&set(&st, "off", "off")));
        assert_eq!((off.read_state, gap, all), (State::Off, None, 0));
        assert!(off.read.starts_with("Off (R-033)"), "{}", off.read);
        let observing = Status { mode: "observe".into(), ..set(&st, "refused", "told") };
        let (seen, _, _) = both(Some(&observing));
        assert_eq!((seen.read_state, seen.read.as_str()), (State::Observe, "Observe only (R-033): logged, not refused"));
        // What was let through unjudged is said, in the row, the status and
        // the words.
        let counted = Status {
            other_process: Some(Box::new(control::protocol::OtherProcessStatus { setting: "refused".into(), read_port: "told".into(), late: 3, late_told: 4, unrecorded: 2, after_loss: 7, told_control: 5, told_read: 9 })),
            ..st.clone()
        };
        let tail = "Let through unjudged since guardd started: 3 answered late that lineage could not judge, 2 from a process lineage had no record of, 7 from a process in no session since Endpoint Security lost a message (mostly the developer's own tools). Judged and let through, but answered late where the worker would have recorded it (told, or refused in observe mode): 4. Told since guardd started: 5 control port or suspend requests and 9 read port requests, counted apart and never towards the probing tripwire.";
        for (setting, read_port, starts) in [("refused", "told", "Enforced in part"), ("refused", "refused", "Enforced ("), ("told", "told", "Told, not refused"), ("refused", "off", "Enforced in part")] {
            let with = Status { other_process: Some(Box::new(control::protocol::OtherProcessStatus { setting: setting.into(), read_port: read_port.into(), late: 3, late_told: 4, unrecorded: 2, after_loss: 7, told_control: 5, told_read: 9 })), ..st.clone() };
            let (row, _, _) = both(Some(&with));
            assert!(row.read.starts_with(starts) && row.read.ends_with(tail), "{setting} {read_port}: {}", row.read);
        }
        let (row, _, _) = both(Some(&counted));
        assert!(row.read.ends_with(tail), "{}", row.read);
        assert!(text(&view(&inputs(Some(&counted), &b.0, &fake_sig))).contains("Another process's memory and control (R-033)"), "the words say it too");
    }

    /// R-042's row and gap follow the setting: refused is enforced, told is
    /// a gap, off is off and has none, observed is observed; nothing is
    /// claimed where the daemon does not say, nor inside a session.
    #[test]
    fn the_session_root_row_and_gap_follow_the_setting() {
        let b = bin("root", &[]);
        let both = |st: Option<&Status>| {
            let v = view(&inputs(st, &b.0, &fake_sig));
            let gaps: Vec<String> = v.gaps.iter().filter(|g| g.starts_with("Root from a session (R-042)")).cloned().collect();
            (v.rows.into_iter().find(|r| r.rule == policy::elevate::RULE).unwrap(), gaps)
        };
        let set = |st: &Status, setting: &str| Status { session_root: Some(Box::new(control::protocol::SessionRootStatus { setting: setting.into() })), ..st.clone() };
        let st = status();
        let (none, gaps) = both(None);
        assert_eq!((none.name.as_str(), none.read_state, gaps.len()), ("root from a session", State::Off, 0), "Guard not running");
        assert_eq!(none.use_state, State::None);
        let (older, gaps) = both(Some(&st));
        assert_eq!((older.read_state, older.read.as_str(), gaps.len()), (State::Unknown, "Not reported by this guardd", 0));
        let inside = Status { caller: control::protocol::Caller { uid: 501, session: Some("800.2".into()), kind: Some(model::AgentKind::ClaudeCode) }, ..st.clone() };
        assert!(both(Some(&inside)).0.read.starts_with("Not shown inside a session"));
        let (refused, gaps) = both(Some(&set(&st, "refused")));
        assert_eq!(refused.read_state, State::Enforced);
        assert_eq!(
            refused.read,
            "Enforced (R-042): a session's run of sudo, su, login or the system's authorisation helpers, or of a set-ID program that Apple did not sign is refused"
        );
        assert_eq!(gaps.len(), 1);
        for said in [
            "is refused, but for sudo's own options that only read or reduce what it keeps (-k, -K, -l, -V and -h)",
            "In a remote login's session the setting for remote logins decides: where that is told, the run is let through and told.",
            "already root",
            "not stopped by this rule",
            "not verified",
        ] {
            assert!(gaps[0].contains(said), "{said}: {}", gaps[0]);
        }
        assert!(
            gaps[0].contains("the signing identifiers of `su`, `login`, `authopen` and `security_authtrampoline` on any macOS, only sudo's having been recorded in the test VMs, are not verified"),
            "{}",
            gaps[0]
        );
        assert!(!gaps[0].contains("newest macOS"), "the identifiers are unverified on every macOS: {}", gaps[0]);
        let (told, gaps) = both(Some(&set(&st, "told")));
        assert_eq!(told.read_state, State::Bypassable, "told is a gap, not an enforcement");
        assert!(told.read.starts_with("Told, not refused (R-042)") && told.read.ends_with("is let through and told"), "{}", told.read);
        assert!(gaps[0].contains("is let through and told, not refused, but for sudo's own options"), "{}", gaps[0]);
        let (off, gaps) = both(Some(&set(&st, "off")));
        assert_eq!((off.read_state, gaps.len()), (State::Off, 0));
        assert!(off.read.starts_with("Off (R-042)"), "{}", off.read);
        let (seen, _) = both(Some(&Status { mode: "observe".into(), ..set(&st, "refused") }));
        assert_eq!((seen.read_state, seen.read.as_str()), (State::Observe, "Observe only (R-042): logged, not refused"));
        // Written only when set, and an older daemon's status, which has no
        // such field, reads as none.
        assert_eq!(serde_json::to_value(set(&st, "told")).unwrap()["session_root"]["setting"], "told");
        let older = serde_json::to_value(&st).unwrap();
        assert!(older.get("session_root").is_none(), "{older}");
        assert_eq!(serde_json::from_value::<Status>(older).unwrap().session_root, None);
        let (odd, _) = both(Some(&set(&st, "sometimes")));
        assert_eq!(odd.read_state, State::Unknown, "a setting this build does not know is not claimed");
        assert!(text(&view(&inputs(Some(&set(&st, "refused")), &b.0, &fake_sig))).contains("Root from a session (R-042)"), "the words say it too");
    }

    /// The privacy database's row (R-043) is a layer beyond credentials like
    /// the others: enforced while Guard enforces, observed while it observes,
    /// off when it is not running.
    #[test]
    fn the_privacy_database_has_its_row_beside_the_other_layers() {
        let b = bin("privacy", &[]);
        let row = |st: Option<&Status>| view(&inputs(st, &b.0, &fake_sig)).rows.into_iter().find(|r| r.rule == policy::privacy::RULE).unwrap();
        let st = status();
        let on = row(Some(&st));
        assert_eq!((on.name.as_str(), on.read_state, on.read.as_str(), on.use_state), ("the privacy database", State::Enforced, "Enforced (R-043)", State::None));
        let seen = row(Some(&Status { mode: "observe".into(), ..st }));
        assert_eq!((seen.read_state, seen.read.as_str()), (State::Observe, "Observe only (R-043): logged, not refused"));
        assert_eq!((row(None).read_state, row(None).read.as_str()), (State::Off, "Off"));
    }

    /// R-038's row and gaps follow the setting: enforced where refused, told
    /// and not whole where told, off where off, observed in observe mode,
    /// nothing claimed where the daemon does not say or inside a session; and
    /// the gaps name the folders on the PATH it does not cover and what it
    /// does not judge, unless it is off.
    #[test]
    fn the_fake_guard_row_and_gaps_follow_the_setting() {
        let b = bin("lookalike", &[]);
        let both = |st: Option<&Status>| {
            let v = view(&inputs(st, &b.0, &fake_sig));
            let gaps: Vec<String> = v.gaps.iter().filter(|g| g.starts_with("A fake guard on the PATH (R-038)")).cloned().collect();
            (v.rows.into_iter().find(|r| r.rule == policy::lookalike::RULE).unwrap(), gaps)
        };
        let set = |st: &Status, setting: &str| Status { path_lookalike: Some(Box::new(control::protocol::PathLookalikeStatus { setting: setting.into() })), ..st.clone() };
        let st = status();
        let (none, gaps) = both(None);
        assert_eq!((none.name.as_str(), none.read_state, gaps.len()), ("a fake guard on the PATH", State::Off, 0), "Guard not running");
        let (older, gaps) = both(Some(&st));
        assert_eq!((older.read_state, older.read.as_str(), gaps.len()), (State::Unknown, "Not reported by this guardd", 0));
        let inside = Status { caller: control::protocol::Caller { uid: 501, session: Some("800.2".into()), kind: Some(model::AgentKind::ClaudeCode) }, ..st.clone() };
        assert!(both(Some(&inside)).0.read.starts_with("Not shown inside a session"));
        let (refused, gaps) = both(Some(&set(&st, "refused")));
        assert_eq!(refused.read_state, State::Enforced);
        assert_eq!(
            refused.read,
            "Enforced (R-038): a file named like one of Guard's commands put in a folder on the PATH that R-013 names is refused, to a session of any kind"
        );
        assert_eq!((refused.use_state, refused.used.as_str()), (State::None, "-"));
        assert_eq!(gaps.len(), 2);
        for folder in ["/opt/homebrew/bin", "/usr/local/sbin", "~/.local/bin", "~/.npm-global/bin"] {
            assert!(gaps[0].contains(folder), "{folder}");
        }
        assert!(gaps[0].contains("version manager's folder of shims") && gaps[0].contains("MacPorts' /opt/local/bin") && gaps[0].contains("unverified"), "{}", gaps[0]);
        assert!(gaps[1].contains("guard, guard-launch, guard-setup and git-credential-guard") && gaps[1].contains("moved away or removed is not judged"), "{}", gaps[1]);
        let (told, gaps) = both(Some(&set(&st, "told")));
        assert_eq!(told.read_state, State::Bypassable);
        assert!(told.read.starts_with("Told, not refused (R-038)") && told.read.contains("where R-013 does not refuse it"), "{}", told.read);
        assert_eq!(gaps.len(), 2);
        let (off, gaps) = both(Some(&set(&st, "off")));
        assert_eq!((off.read_state, gaps.len()), (State::Off, 0));
        assert!(off.read.starts_with("Off (R-038)") && off.read.contains("R-013 still refuses a script's"), "{}", off.read);
        let observing = Status { mode: "observe".into(), ..set(&st, "refused") };
        let (seen, _) = both(Some(&observing));
        assert_eq!((seen.read_state, seen.read.as_str()), (State::Observe, "Observe only (R-038): logged, not refused"));
        assert!(text(&view(&inputs(Some(&set(&st, "refused")), &b.0, &fake_sig))).contains("A fake guard on the PATH (R-038)"), "the words say it too");
    }

    /// R-044's row, the same, and it is not enforced where nothing is.
    #[test]
    fn the_records_have_their_row_by_the_setting() {
        let b = bin("records", &[]);
        let read = |st: Option<&Status>| {
            let r = view(&inputs(st, &b.0, &fake_sig)).rows.into_iter().find(|r| r.rule == policy::traces::RULE).unwrap();
            (r.read_state, r.read)
        };
        let st = status();
        let set = |setting: &str| Status { records: Some(Box::new(control::protocol::RecordsStatus { setting: setting.into() })), ..st.clone() };
        assert_eq!((read(None).0, read(Some(&st)).0), (State::Off, State::Unknown));
        assert_eq!(read(Some(&set("refused"))), (State::Enforced, "Enforced (R-044)".into()));
        assert_eq!(read(Some(&Status { mode: "observe".into(), ..set("refused") })).0, State::Observe);
        assert_eq!(read(Some(&set("told"))).0, State::Bypassable);
        assert_eq!((read(Some(&set("off"))).0, read(Some(&set("x"))).0), (State::Off, State::Unknown));
    }

    /// R-045's row follows the setting, and claims nothing the daemon does not
    /// say.
    #[test]
    fn disguised_names_have_their_row_by_the_setting() {
        let b = bin("disguise", &[]);
        let read = |st: Option<&Status>| {
            let r = view(&inputs(st, &b.0, &fake_sig)).rows.into_iter().find(|r| r.rule == policy::disguise::RULE).unwrap();
            (r.read_state, r.read)
        };
        let st = status();
        let set = |setting: &str| Status { disguise: Some(Box::new(control::protocol::DisguiseStatus { setting: setting.into() })), ..st.clone() };
        assert_eq!((read(None).0, read(Some(&st))), (State::Off, (State::Unknown, "Not reported by this guardd".into())));
        let (state, told) = read(Some(&set("told")));
        assert!(state == State::Bypassable && told.starts_with("Told, not refused (R-045): "), "{told}");
        assert_eq!(read(Some(&set("off"))), (State::Off, "Off (R-045): guardd is set to tell none".into()));
        assert_eq!(read(Some(&set("refused"))).0, State::Unknown);
    }

    /// R-103's row and gap follow the setting: told and never whole, off where
    /// off, and nothing claimed where the daemon does not say or inside a
    /// session.
    #[test]
    fn what_a_session_runs_has_its_row_and_gap_by_the_setting() {
        let b = bin("session-tools", &[]);
        let both = |st: Option<&Status>| {
            let v = view(&inputs(st, &b.0, &fake_sig));
            let gaps = v.gaps.iter().filter(|g| g.starts_with("What a session runs (R-103)")).count();
            let r = v.rows.into_iter().find(|r| r.rule == policy::tools::RULE).unwrap();
            (r.read_state, r.read, gaps)
        };
        let st = status();
        let set = |setting: &str| Status { session_tools: Some(Box::new(control::protocol::SessionToolsStatus { setting: setting.into() })), ..st.clone() };
        assert_eq!(both(None), (State::Off, "Off".into(), 0));
        assert_eq!(both(Some(&st)), (State::Unknown, "Not reported by this guardd".into(), 0));
        let inside = Status { caller: control::protocol::Caller { uid: 501, session: Some("800.2".into()), kind: Some(model::AgentKind::ClaudeCode) }, ..st.clone() };
        assert!(both(Some(&inside)).1.starts_with("Not shown inside a session"));
        let (state, read, gaps) = both(Some(&set("told")));
        assert!(state == State::Bypassable && read.starts_with("Told, not refused (R-103): ") && gaps == 1, "{read}");
        assert_eq!(both(Some(&set("off"))), (State::Off, "Off (R-103): guardd is set to tell none".into(), 0));
        assert_eq!((both(Some(&set("refused"))).0, both(Some(&set("refused"))).2), (State::Unknown, 0));
    }

    /// `systemextensionsctl list`'s line for guard-filter gives its state;
    /// another extension's, or none, gives nothing.
    #[test]
    fn the_filters_state_is_read_from_its_own_line() {
        let listing = "2 extension(s)\n--- com.apple.system_extension.network_extension\n\
                       enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n\
                       *\t*\t-\tlocal.guard.filter (1.0/1)\tGuardFilter\t[activated enabled]\n\
                       \t\tABCDE12345\tcom.example.other (2.0/2)\tOther\t[activated waiting for user]\n";
        assert_eq!(filter_state(listing).as_deref(), Some("activated enabled"));
        assert_eq!(filter_state("0 extension(s)\n"), None);
        assert_eq!(filter_state("*\t*\t-\tlocal.guard.filter.other (1.0/1)\tX\t[activated enabled]\n"), None);
    }

    /// The SSH agent's row: with Guard's SSH agent on, its Use is told as
    /// the proxy's, forwarding refused, still bypassable, since a session's
    /// ssh signs in as you; either way the agent's own defence, destination
    /// constraints, is suggested.
    #[test]
    fn the_ssh_agents_row_tells_the_proxy_and_suggests_destination_constraints() {
        let st = status();
        let b = bin("agent", &["ssh"]);
        let off = view(&inputs(Some(&st), &b.0, &fake_sig));
        let row = |v: &View| v.rows.iter().find(|r| r.name == "SSH agent").cloned().unwrap();
        let r = row(&off);
        assert_eq!(r.use_state, State::Bypassable);
        assert!(r.why.as_deref().is_some_and(|w| w.starts_with("Only ssh may connect to the SSH agent from a session") && w.contains("ssh-add -h")), "{r:?}");
        let on = view(&Inputs { ssh_agent: true, ..inputs(Some(&st), &b.0, &fake_sig) });
        let r = row(&on);
        assert_eq!(r.use_state, State::Bypassable);
        assert!(r.used.starts_with("Through Guard's SSH agent: a session's ssh signs in, its forwarding refused (R-007)."), "{}", r.used);
        let why = r.why.unwrap();
        assert!(why.contains("refuses its forwarding") && why.contains("one sign-in") && why.contains("ssh-add -h"), "{why}");
        assert!(text(&on).contains("Through Guard's SSH agent: a session's ssh signs in, its forwarding refused (R-007)."), "the words say so too");
    }

    /// R-030's row: told, never refused, while decoys are watched; off until
    /// planted; and not claimed from a guardd that does not say.
    #[test]
    fn the_decoys_row_says_told_or_off() {
        let b = bin("decoys", &[]);
        let row = |st: &Status| view(&inputs(Some(st), &b.0, &fake_sig)).rows.into_iter().find(|r| r.rule == "R-030").unwrap();
        let mut st = status();
        assert_eq!(row(&st).read_state, State::Unknown, "an older guardd says nothing");
        st.canaries = Some(Box::new(control::protocol::CanaryStatus { on: true, watched: 4, ..Default::default() }));
        let on = row(&st);
        assert_eq!((on.name.as_str(), on.read_state), ("decoy credentials", State::Bypassable));
        assert!(on.read.contains("4 watched, the decoys and their ignore files") && on.read.contains("not refused"), "{}", on.read);
        st.canaries = Some(Box::new(control::protocol::CanaryStatus::default()));
        let off = row(&st);
        assert_eq!(off.read_state, State::Off);
        assert!(off.read.contains("sudo guard canaries on"));
    }

    /// A consumer on the PATH that is a script, as Homebrew's aws is, is run
    /// by its interpreter, which no binding names: Blocked, and why.
    #[test]
    fn a_consumer_that_is_a_script_is_blocked_by_its_interpreter() {
        let st = status();
        let b = bin("script", &["ssh"]);
        executable(&b.0.join("aws"), "#!/opt/homebrew/Cellar/awscli/2.39.6/libexec/bin/python\nimport sys\n");
        executable(&b.0.join("gh"), "#!/usr/bin/env python3 -u\n");
        let v = view(&inputs(Some(&st), &b.0, &fake_sig));
        let aws = v.rows.iter().find(|r| r.name == "AWS credentials").unwrap();
        assert_eq!(aws.use_state, State::Blocked);
        assert_eq!(
            aws.used,
            format!(
                "Blocked for {}: it is a script that /opt/homebrew/Cellar/awscli/2.39.6/libexec/bin/python runs, not the aws Guard binds, so agents' runs of it cannot read the credential",
                b.0.join("aws").display()
            )
        );
        let gh = v.rows.iter().find(|r| r.name == "GitHub CLI token").unwrap();
        assert!(gh.used.contains("it is a script that python3 through env runs"), "{}", gh.used);
    }

    /// The data the menu bar app reads says what the words say: each row's
    /// states, the counts for its first line, and the health panel.
    #[test]
    fn the_view_as_data_matches_the_words() {
        let st = status();
        let b = bin("data", &["ssh", "gh", "aws"]);
        let i = inputs(Some(&st), &b.0, &fake_sig);
        let v = view(&i);
        let state = |name: &str| v.rows.iter().find(|r| r.name == name).map(|r| (r.read_state, r.use_state)).unwrap();
        assert_eq!(state("AWS credentials"), (State::Enforced, State::Blocked));
        // Agent only: no program reads a key from a session, ssh included,
        // so neither its Read nor its Use is bypassable; sessions use keys
        // through the SSH agent, whose row says that use is bypassable.
        assert_eq!(state("SSH private keys"), (State::Enforced, State::None));
        assert_eq!(state("SSH agent"), (State::None, State::Bypassable));
        assert_eq!(state("npm token"), (State::Enforced, State::Blocked));
        assert_eq!(state("browser stores"), (State::Enforced, State::None));
        assert_eq!(state("agent logins"), (State::Enforced, State::None));
        assert_eq!(state("wallets and passwords"), (State::Enforced, State::None));
        assert_eq!(state("Keychain files"), (State::Enforced, State::Bypassable));
        assert_eq!(state("broker hand-backs"), (State::Enforced, State::None));
        assert_eq!(state("Guard itself"), (State::Enforced, State::None));
        // The bound gh and git print what they read, so its Read is as
        // bypassable as its Use, on the PATH or not.
        assert_eq!(state("GitHub CLI token"), (State::Bypassable, State::Bypassable));
        assert_eq!(state("git credential store"), (State::Bypassable, State::Bypassable));
        // Sixteen kinds of credential file enforced (not the SSH agent's socket, the
        // GitHub CLI token or the git credential store, nor Guard itself);
        // the gaps are the uses an agent can still make.
        let gaps = v.rows.iter().filter(|r| r.use_state == State::Bypassable).count();
        assert_eq!(v.counts, Counts { enforced: 16, gaps });
        let keychain = v.rows.iter().find(|r| r.name == "Keychain files").unwrap();
        assert!(keychain.why.as_deref().is_some_and(|w| w.contains("it can run security")), "{keychain:?}");
        let logins = v.rows.iter().find(|r| r.name == "agent logins").unwrap();
        assert!(logins.used.starts_with("Codex, Claude Code, Copilot CLI and OpenCode each read only their own"), "{}", logins.used);
        assert!(logins.used.contains("Gemini CLI, Aider, Kiro CLI, Cline and OpenClaw only their own, by the agent's own process"), "{}", logins.used);
        assert!(v.health.iter().all(|h| h.ok), "{:?}", v.health);
        assert_eq!(
            v.health.iter().map(|h| h.name.as_str()).collect::<Vec<_>>(),
            ["Guard running", "Enforcing", "Full Disk Access", "Self-protection", "macOS version", "Rule set", "Last self-test"]
        );
        assert!(v.health.last().unwrap().text.ends_with(". All 18 file opens denied."), "{:?}", v.health.last());
        let json: serde_json::Value = serde_json::from_str(&serde_json::to_string(&v).unwrap()).unwrap();
        assert_eq!(json["rows"][1]["use_state"], "none");
        assert_eq!(json["rows"][2]["use_state"], "bypassable");
        // Every bypassable row says why; no other row does.
        for r in &v.rows {
            assert_eq!(r.why.is_some(), r.use_state == State::Bypassable, "{}: {:?}", r.name, r.why);
        }
        assert!(json["rows"][2]["why"].as_str().unwrap().starts_with("Only ssh may connect to the SSH agent from a session"));
        assert!(json["rows"][0].get("why").is_none(), "a blocked row has no why");
        assert!(json["rows"][1].get("why").is_none(), "nor the keys' row");
        assert_eq!(json["rows"][1]["use"], "Through your SSH agent only (R-007); no session reads them");
        assert_eq!(json["rows"][1]["read"], "Enforced (R-002)");
        assert_eq!(json["counts"]["enforced"], 16);

        // Stopped, on an untested macOS: the panel names each problem.
        let mut i = inputs(None, &b.0, &fake_sig);
        i.macos = Some("28.0".into());
        i.last_self_test = None;
        let v = view(&i);
        assert!(!v.running);
        assert_eq!(v.counts.enforced, 0);
        let bad: Vec<&str> = v.health.iter().filter(|h| !h.ok).map(|h| h.name.as_str()).collect();
        assert_eq!(bad, ["Guard running", "Full Disk Access", "macOS version", "Last self-test"]);
        assert!(v.health.iter().any(|h| h.text == "macOS 28.0 has not been tested with Guard (tested: macOS 26 and 27)."));
    }

    /// A Homebrew build that is not the one bound is named with the command
    /// that binds it; one bound, one a team signed, and one found elsewhere,
    /// which that command would not bind, are not.
    #[test]
    fn an_upgraded_homebrew_build_is_named_with_the_command_that_binds_it() {
        let mut st = status();
        let b = bin("rebind", &["gh", "kubectl", "docker"]);
        let hash = "00000000000000000000000000000000000000aa";
        let cellar = |p: PathBuf| Path::new("/opt/homebrew/Cellar").join(p.file_name().unwrap());
        let adhoc = |_: &Path| Some(Sig { cdhash: Some(hash.into()), adhoc: true, ..Sig::default() });
        let team = |_: &Path| Some(Sig { team: Some("ABCDE12345".into()), id: Some("gh".into()), ..Sig::default() });
        let dirs = [b.0.clone()];
        let lines = unbound_tools(&st, &dirs, &cellar, &adhoc);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines[0].starts_with("gh at /opt/homebrew/Cellar/gh is not bound") && lines[0].contains(&format!("{BIND_TOOLS} --gh binds")) && lines[1].contains(&format!("{BIND_TOOLS} binds")), "{lines:?}");
        assert!(unbound_tools(&st, &dirs, &cellar, &team).is_empty());
        assert!(unbound_tools(&st, &dirs, &|p| p, &adhoc).is_empty(), "elsewhere");
        assert!(unbound_tools(&st, &[], &cellar, &adhoc).is_empty());
        st.consumers.push(format!("gh:cdhash:{}bb", &hash[..38]));
        assert_eq!(unbound_tools(&st, &dirs, &cellar, &adhoc).len(), 3, "the build before it");
        st.consumers.push(format!("gh:cdhash:{hash}"));
        let lines = unbound_tools(&st, &dirs, &cellar, &adhoc);
        assert!(lines.len() == 2 && lines.iter().all(|l| !l.starts_with("gh ")), "{lines:?}");
        let how = |tool, at: &str, s: Option<Sig>| how_bound(&st, tool, Path::new(at), s.as_ref());
        assert_eq!(how("gh", "/usr/local/Cellar/gh/2.0/bin/gh", adhoc(Path::new(""))), format!("; {BIND_TOOLS} --gh binds it, if you installed it yourself"));
        for (tool, at, s) in [
            ("gh", "/usr/local/bin/gh", adhoc(Path::new(""))),
            ("gh", "/opt/homebrew/Cellar/gh/2.0/bin/gh", team(Path::new(""))),
            ("gh", "/opt/homebrew/Cellar/gh/2.0/bin/gh", None),
            ("aws", "/opt/homebrew/Cellar/awscli/2.0/bin/aws", adhoc(Path::new(""))),
        ] {
            assert_eq!(how(tool, at, s), "", "{tool} {at}");
        }
        let inside = Status { caller: Caller { uid: 501, session: Some("800.1".into()), kind: Some(model::AgentKind::ClaudeCode) }, ..st.clone() };
        assert_eq!(how_bound(&inside, "gh", Path::new("/usr/local/Cellar/gh/2.0/bin/gh"), adhoc(Path::new("")).as_ref()), "", "never in a session");
    }

    /// The cloud, cluster and container rows: Terraform bound by its team,
    /// kubectl by the exact build the installer found, Docker not bound, and
    /// the Google Cloud and Azure CLIs, scripts, never.
    #[test]
    fn cloud_and_container_rows_say_what_is_bound() {
        let mut st = status();
        st.consumers.push("terraform:team:D38WU7D763:terraform".into());
        st.consumers.push("kubectl:cdhash:00000000000000000000000000000000000000aa".into());
        let b = bin("cloud", &["terraform", "kubectl", "docker"]);
        let sig = |path: &Path| -> Option<Sig> {
            Some(match path.file_name()?.to_str()? {
                "terraform" => Sig { id: Some("terraform".into()), team: Some("D38WU7D763".into()), ..Sig::default() },
                "kubectl" => Sig { id: Some("a.out".into()), cdhash: Some("00000000000000000000000000000000000000aa".into()), adhoc: true, ..Sig::default() },
                "docker" => Sig { id: Some("a.out".into()), adhoc: true, ..Sig::default() },
                _ => return None,
            })
        };
        let v = view(&inputs(Some(&st), &b.0, &sig));
        let row = |name: &str| v.rows.iter().find(|r| r.name == name).unwrap().clone();
        for name in ["Docker logins", "Terraform token", "Google Cloud login", "Azure tokens"] {
            let r = row(name);
            assert_eq!((r.rule.as_str(), r.read_state), ("R-015", State::Enforced), "{name}");
        }
        assert_eq!(row("Terraform token").use_state, State::Bypassable);
        assert!(row("Terraform token").why.unwrap().contains("it can run terraform"));
        // The bound kubectl prints the kubeconfig, so Read is as
        // bypassable as Use, and the reason says so.
        let kube = row("Kubernetes config");
        assert_eq!((kube.read_state, kube.use_state), (State::Bypassable, State::Bypassable));
        assert_eq!(kube.read, "Bypassable: kubectl prints it");
        assert!(kube.why.as_deref().unwrap().contains("an agent can read them through kubectl as well as use them"), "{:?}", kube.why);
        // The Read words end inside their column, apart from Use.
        let line = "Kubernetes config     Bypassable: kubectl prints it Bypassable: an agent can have kubectl act with it";
        assert!(text(&v).contains(line), "{}", text(&v));
        let enforced = v.counts.enforced;
        let docker = row("Docker logins");
        assert_eq!((docker.use_state, docker.used.as_str()), (State::Blocked, "Blocked: no docker is bound, so nothing in a session can use it"));
        for name in ["Google Cloud login", "Azure tokens"] {
            let r = row(name);
            assert_eq!(r.use_state, State::Blocked, "{name}");
            assert!(r.used.contains("is a script that Python runs, so it cannot be bound"), "{}", r.used);
        }
        // Another kubectl build than the one bound reads nothing.
        st.consumers.retain(|c| !c.starts_with("kubectl:"));
        st.consumers.push("kubectl:cdhash:00000000000000000000000000000000000000bb".into());
        let v = view(&inputs(Some(&st), &b.0, &sig));
        let kube = v.rows.iter().find(|r| r.name == "Kubernetes config").unwrap();
        assert_eq!(kube.use_state, State::Blocked, "{}", kube.used);
        assert_eq!((kube.read_state, kube.read.as_str()), (State::Enforced, "Enforced (R-015)"), "nothing prints it");
        assert_eq!(v.counts.enforced, enforced + 1, "counted as enforced only when kubectl cannot print it");
        // While observing, Read says so, as for every other row.
        st.consumers.push("kubectl:cdhash:00000000000000000000000000000000000000aa".into());
        st.mode = "observe".into();
        let v = view(&inputs(Some(&st), &b.0, &sig));
        let kube = v.rows.iter().find(|r| r.name == "Kubernetes config").unwrap();
        assert_eq!(kube.read_state, State::Observe);
    }

    /// The bound curl and AWS CLI each print what they read, so where one
    /// is bound and on the PATH its credential's Read is as bypassable as its
    /// Use, named by the program, within the Read column, and says why. ssh
    /// would print a key given as its configuration file too, but opens no key
    /// from a session, bound and on the PATH or not.
    #[test]
    fn curl_and_the_aws_cli_print_what_they_read_and_ssh_reads_no_key() {
        let mut st = status();
        st.consumers.push("netrc:platform:com.apple.curl".into());
        let b = bin("prints", &["ssh", "curl", "aws"]);
        let sig = |path: &Path| -> Option<Sig> {
            Some(match path.file_name()?.to_str()? {
                "ssh" => Sig { id: Some("com.apple.ssh".into()), platform: true, ..Sig::default() },
                "curl" => Sig { id: Some("com.apple.curl".into()), platform: true, ..Sig::default() },
                "aws" => Sig { id: Some("7d7ae5-aws".into()), team: Some("94KV3E626L".into()), ..Sig::default() },
                _ => return None,
            })
        };
        let v = view(&inputs(Some(&st), &b.0, &sig));
        let row = |name: &str| v.rows.iter().find(|r| r.name == name).unwrap().clone();
        let keys = row("SSH private keys");
        assert_eq!((keys.read_state, keys.use_state, keys.read.as_str()), (State::Enforced, State::None, "Enforced (R-002)"));
        for (name, read, why) in [
            ("netrc logins", "Bypassable: curl prints it", "an agent can read it through curl as well as use it"),
            ("AWS credentials", "Bypassable: aws prints it", "an agent can read them through the AWS CLI as well as use them"),
        ] {
            let r = row(name);
            assert_eq!((r.read_state, r.use_state, r.read.as_str()), (State::Bypassable, State::Bypassable, read), "{name}");
            assert!(r.read.len() < 30, "{name}: {} fits the Read column", r.read);
            assert!(r.why.as_deref().is_some_and(|w| w.contains(why)), "{name}: {:?}", r.why);
        }
        let words = text(&v);
        for line in [
            "SSH private keys      Enforced (R-002)              Through your SSH agent only (R-007); no session reads them",
            "netrc logins          Bypassable: curl prints it    Bypassable: an agent can have curl act with it",
            "AWS credentials       Bypassable: aws prints it     Bypassable: an agent can have aws act with it",
        ] {
            assert!(words.contains(line), "{words}");
        }
        // Nothing bound for them: their files' Read stays enforced.
        st.consumers.retain(|c| !(c.starts_with("ssh:") || c.starts_with("netrc:") || c.starts_with("aws:")));
        let v = view(&inputs(Some(&st), &b.0, &sig));
        for name in ["netrc logins", "AWS credentials"] {
            let r = v.rows.iter().find(|r| r.name == name).unwrap();
            assert_eq!((r.read_state, r.use_state), (State::Enforced, State::Blocked), "{name}");
        }
        let keys = v.rows.iter().find(|r| r.name == "SSH private keys").unwrap();
        assert_eq!((keys.read_state, keys.use_state), (State::Enforced, State::None));
    }

    /// The line for what listens to the network says whether a listing ran,
    /// how long ago, and what it found; it only tells.
    #[test]
    fn the_listening_line_says_when_it_listed_and_what_it_found() {
        let b = bin("listening", &[]);
        let text = render(&inputs(None, &b.0, &fake_sig));
        assert!(text.contains("Listening to the network\n  Not listed: Guard is not running."), "{text}");
        let mut st = status();
        let v = view(&inputs(Some(&st), &b.0, &fake_sig));
        assert!(v.listening.starts_with("Not listed since guardd started"), "{}", v.listening);
        st.listing = Some(control::protocol::ListingSummary { listed_unix: 1_000 - 300, exposed: 3, loopback_risky: 1, whole: true });
        let v = view(&inputs(Some(&st), &b.0, &fake_sig));
        assert_eq!(
            v.listening,
            "The last listing, 5 minutes ago, found 3 listeners beyond loopback and 1 risky listener on loopback. guard exposure lists them."
        );
        st.listing = Some(control::protocol::ListingSummary { listed_unix: 1_000, exposed: 1, loopback_risky: 0, whole: false });
        let v = view(&inputs(Some(&st), &b.0, &fake_sig));
        assert!(v.listening.contains("under a minute ago, found 1 listener beyond loopback and 0 risky listeners"), "{}", v.listening);
        assert!(v.listening.contains("not every process could be read"), "{}", v.listening);
        let json: serde_json::Value = serde_json::to_value(&v).unwrap();
        assert!(json["listening"].as_str().is_some());
    }

    /// The installer marks Codex's requirements as Guard's with exactly the
    /// line the coverage view looks for, and the hook it writes is Guard's.
    #[test]
    fn the_installer_marks_codexs_requirements_as_the_view_reads_them() {
        let setup = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/guard-setup.sh")).unwrap();
        assert!(setup.contains(&format!("codex_mark=\"{CODEX_MARK}\"")), "guard-setup.sh's codex_mark differs");
        assert!(setup.contains(&format!("codex_req=\"$codex_dir/{}\"", "requirements.toml")));
        assert!(setup.contains("codex_dir=/etc/codex") && CODEX_REQUIREMENTS == "/etc/codex/requirements.toml");
        assert!(setup.contains("command = \"%s hook codex\"\\ntimeout = 5\\n' \"$ct_e\" \"$ct_e\" \"'$bin/guard'\""));
        // As the installers of macOS and Linux write it, rules added or not.
        for command in ["'/Library/Application Support/Guard/bin/guard' hook codex", "/opt/guard/bin/guard hook codex"] {
            let text = format!("{CODEX_MARK}\n[[hooks.PostToolUse.hooks]]\ncommand = \"{command}\"\ntimeout = 5\nallowed_sandbox_modes = [\"read-only\"]\n");
            assert_eq!(Hook::of(text.as_bytes(), HookFile::Codex), Hook::Installed, "{command}");
        }
        let out = format!("{CODEX_MARK}\n# command = \"/opt/guard/bin/guard hook codex\"\n[features]\nhooks = true\n");
        assert_eq!(Hook::of(out.as_bytes(), HookFile::Codex), Hook::NotGuards, "the hook taken out");
    }

    /// The installers' `hook_state` is held to the same cases by their own
    /// tests, so all three say the same of a file.
    #[test]
    fn a_hook_file_reads_as_the_shared_cases_say() {
        // Some cases hold a byte that is not UTF-8, which the file spells ~.
        let cases = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/hook-cases.tsv")).unwrap();
        let mut n = 0;
        for line in cases.lines().filter(|l| !l.starts_with('#')) {
            let f: Vec<&str> = line.splitn(3, '\t').collect();
            let file = if f[0] == "codex" { HookFile::Codex } else { HookFile::Claude };
            let want = match f[1] {
                "runs" => Hook::Installed,
                "unclear" => Hook::Unclear,
                "no" => Hook::NotGuards,
                other => panic!("{other}"),
            };
            for guard in ["/opt/guard/bin/guard", "'/Library/Application Support/Guard/bin/guard'"] {
                // A TOML literal string holds no single quote.
                if guard.starts_with('\'') && f[2].contains("'@") {
                    continue;
                }
                let text = f[2].replace('|', "\n").replace('@', guard);
                let bytes: Vec<u8> = text.bytes().map(|c| if c == b'~' { 0xff } else { c }).collect();
                assert_eq!(Hook::of(&bytes, file), want, "{text}");
                n += 1;
            }
        }
        assert!(n >= 95, "{n}");
    }

    /// A hook file that is not there, one too long to read, and one whose
    /// notes say it is not known.
    #[test]
    fn a_hook_file_that_cannot_be_judged_is_not_said_to_be_told_or_not() {
        let dir = std::env::temp_dir().join(format!("guard-hook-file-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("requirements.toml");
        assert_eq!(Hook::read(&path.with_extension("none"), HookFile::Codex), Hook::Missing);
        let hook = "command = \"/opt/guard/bin/guard hook codex\"\n";
        std::fs::write(&path, hook).unwrap();
        assert_eq!(Hook::read(&path, HookFile::Codex), Hook::Installed);
        std::fs::write(&path, format!("{hook}{}", "#".repeat(HOOK_FILE_LEN as usize))).unwrap();
        assert_eq!(Hook::read(&path, HookFile::Codex), Hook::Unclear);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
        let notes = hook_notes(Hook::Unclear, Hook::Unclear, None);
        assert!(notes.iter().all(|n| n.ok == Some(false) && n.text.contains("is not known") && !n.text.contains("NOT")), "{notes:?}");
    }

    /// The file alone never has an agent said to be told: only its hook's
    /// having asked does, and then when.
    #[test]
    fn an_installed_hook_is_said_to_have_asked_only_where_it_has() {
        let said = |hooks: Option<Vec<HookAsked>>| hook_notes(Hook::Installed, Hook::Installed, Some(&Status { hooks, ..status() }));
        let asked = |kind, last_unix, in_last_session| HookAsked { kind, last_unix, in_last_session };
        let [claude, codex] = said(Some(vec![asked(AgentKind::ClaudeCode, Some(1_000), true), asked(AgentKind::Codex, Some(900), false)]));
        assert_eq!(claude, Note { ok: Some(true), text: format!("Guard's hook for Claude Code: installed, last asked {}.", time::stamp(1_000)) });
        assert_eq!(codex, Note { ok: Some(false), text: format!("Guard's hook for Codex: installed, last asked {}, but not in this agent's last session.", time::stamp(900)) });
        let [claude, codex] = said(Some(vec![asked(AgentKind::ClaudeCode, None, false)]));
        assert_eq!(claude, Note { ok: Some(false), text: "Guard's hook for Claude Code: installed, but not run in this agent's last session. It runs at a tool call.".into() });
        // An agent never used is neither fine nor a gap.
        assert!(codex.ok.is_none() && codex.text.contains("not seen to run since Guard started"), "{codex:?}");
        for notes in [said(None), hook_notes(Hook::Installed, Hook::Installed, None)] {
            assert!(notes.iter().all(|n| n.ok.is_none() && n.text.ends_with("Whether it runs is not known here.") && !n.text.contains("told")), "{notes:?}");
        }
    }

    #[test]
    fn signatures_parse_from_codesign() {
        let s = Sig::parse(
            "Executable=/usr/bin/ssh\nIdentifier=com.apple.ssh\nFormat=Mach-O universal\nCodeDirectory v=20400 size=1 flags=0x0(none) hashes=1\nPlatform identifier=17\nCDHash=ABCDEF\nTeamIdentifier=not set\n",
        );
        assert_eq!(s, Sig { id: Some("com.apple.ssh".into()), team: None, cdhash: Some("abcdef".into()), platform: true, adhoc: false });
        let a = Sig::parse("Identifier=python3\nCodeDirectory v=20400 size=1 flags=0x20002(adhoc,linker-signed) hashes=1\n");
        assert!(a.adhoc && !a.platform);
        // The Command Line Tools' git, as codesign prints it.
        let git = Sig::parse(
            "Executable=/Library/Developer/CommandLineTools/usr/bin/git\nIdentifier=com.apple.git\n\
             CodeDirectory v=20400 size=29809 flags=0x2000(library-validation) hashes=926+2 location=embedded\n\
             Authority=Software Signing\nAuthority=Apple Code Signing Certification Authority\nAuthority=Apple Root CA\n\
             TeamIdentifier=59GAB85EFG\n",
        );
        assert!(git.platform && git.matches(&Identity::Platform("com.apple.git".into())));
        // Someone else's certificate under Apple's root is not Apple's.
        let dev = Sig::parse("Identifier=x\nAuthority=Developer ID Application: Someone (ABCDE12345)\nAuthority=Developer ID Certification Authority\nAuthority=Apple Root CA\nTeamIdentifier=ABCDE12345\n");
        assert!(!dev.platform);
    }

    #[test]
    fn each_credential_says_read_and_use_with_the_reason() {
        let st = status();
        let b = bin("enforce", &["ssh", "gh", "aws"]);
        let text = render(&inputs(Some(&st), &b.0, &fake_sig));
        assert!(text.starts_with("Guard is running and enforcing. Self-protection is on (R-008)."), "{text}");
        assert!(text.contains("AWS credentials       Enforced (R-001)"), "{text}");
        assert!(text.contains("it is ad hoc signed, with no team, not the aws Guard binds"), "{text}");
        assert!(text.contains("SSH private keys      Enforced (R-002)              Through your SSH agent only (R-007); no session reads them"), "{text}");
        assert!(text.contains("GitHub CLI token      Bypassable: gh prints it      Bypassable: an agent can have gh act with it"), "{text}");
        assert!(text.contains("npm token             Enforced (R-003)              Blocked: npm runs under node"), "{text}");
        assert!(text.contains("git credential store  Bypassable: git prints it     Bypassable through git, which is not on this PATH"), "{text}");
        assert!(text.contains("Guard itself          Enforced (R-008)"), "{text}");
        assert!(text.contains("recognised      Claude Code, by its signature (com.anthropic.claude-code, team Q6L2SF6YDW)"), "{text}");
        assert!(
            text.contains("recognised      install scripts of npm, pnpm, Yarn and Bun, by the lifecycle variable each sets"),
            "{text}"
        );
        assert!(text.contains("NOT recognised  Windsurf: its sessions are not guarded"), "{text}");
        assert!(text.contains("NOT recognised  an installer: its install scripts are not guarded"), "{text}");
        assert!(text.contains("Claude Code 2.1.327 is a version Guard has been tested with."), "{text}");
    }

    #[test]
    fn paused_observing_untested_and_stopped_each_say_so() {
        let mut st = status();
        st.guards.pause_until_unix = Some(5_000);
        let b = bin("states", &[]);
        let text = render(&inputs(Some(&st), &b.0, &fake_sig));
        assert!(text.contains("AWS credentials       Paused until"), "{text}");
        // A pause never uncovers a Tier 0 file.
        assert!(text.contains("wallets and passwords Enforced (R-019)"), "{text}");
        assert!(text.contains("Keychain files        Enforced (R-020)"), "{text}");
        assert!(text.contains("SSH private keys      Enforced (R-002)"), "{text}");
        assert!(text.contains("broker hand-backs     Enforced (R-031)              Nothing uses it from a session"), "{text}");

        st.guards.pause_until_unix = None;
        st.mode = "observe".into();
        st.self_protection = false;
        let mut i = inputs(Some(&st), &b.0, &fake_sig);
        i.claude_versions = vec!["2.1.400".into(), "2.1.319".into()];
        i.claude_hook = Hook::Missing;
        let text = render(&i);
        assert!(text.starts_with("Guard is running and only observing. Self-protection is OFF."), "{text}");
        assert!(text.contains("Observe only (R-001)"), "{text}");
        assert!(text.contains("Claude Code 2.1.400 has not been tested with Guard"), "{text}");
        assert!(text.contains("Claude Code is NOT told why"), "{text}");
        i.codex_hook = Hook::NotGuards;
        assert!(render(&i).contains("Codex is NOT told why a block happened: /etc/codex/requirements.toml is not Guard's"));

        let text = render(&inputs(None, &b.0, &fake_sig));
        assert!(text.starts_with("Guard is NOT running"), "{text}");
        assert!(text.contains("AWS credentials       Off: Guard is not running"), "{text}");
    }

    /// Each state comes from the decision, never from the words, so a path
    /// keeps its case and the SSH agent's row says one thing.
    #[test]
    fn states_are_decided_not_read_back_from_the_words() {
        let mut st = status();
        st.consumers.retain(|c| !c.starts_with("ssh:"));
        st.consumers.push("netrc:platform:com.apple.curl".into());
        let b = bin("States-Case", &["gh", "aws", "curl"]);
        let v = view(&inputs(Some(&st), &b.0, &fake_sig));
        let row = |name: &str| v.rows.iter().find(|r| r.name == name).unwrap().clone();
        let agent = row("SSH agent");
        assert_eq!(agent.use_state, State::Blocked);
        assert_eq!(
            agent.used,
            "Only a bound ssh may connect from a session (R-007). Blocked: no ssh is bound, so nothing in a session can use it"
        );
        let aws = row("AWS credentials");
        assert_eq!(aws.use_state, State::Blocked);
        assert!(aws.used.contains("States-Case"), "the path keeps its case: {}", aws.used);
        let netrc = row("netrc logins");
        assert!(!netrc.used.contains("netrc Guard binds") && !netrc.used.contains("no netrc"), "{}", netrc.used);

        assert_eq!(row("machine settings").read, "Enforced (R-037): settings changes are refused, and a download's mark removed is told");

        // Observing, nothing is blocked, Guard itself included.
        st.mode = "observe".into();
        let v = view(&inputs(Some(&st), &b.0, &fake_sig));
        for r in &v.rows {
            assert_ne!(r.use_state, State::Blocked, "{}: {}", r.name, r.used);
            assert!(!r.used.starts_with("Blocked") && !r.used.contains(". Blocked"), "{}: {}", r.name, r.used);
        }
        let state = |name: &str| v.rows.iter().find(|r| r.name == name).map(|r| (r.read_state, r.read.clone())).unwrap();
        assert_eq!(state("bulk changes").0, State::Observe);
        assert_eq!(state("launchd, cron and at").0, State::Observe);
        assert_eq!(state("password checks"), (State::Observe, "Observe only (R-021): logged, not refused".to_owned()));
        assert_eq!(state("what scripts read").0, State::Observe);
        // Asking another application is told whatever the mode.
        assert_eq!(state("other applications"), (State::Bypassable, "Told, not refused (R-018)".to_owned()));
        // The screen and the clipboard, other volumes and the machine's
        // settings have rows of their own.
        assert_eq!(state("screen and clipboard").0, State::Observe);
        assert_eq!(state("machine settings"), (State::Observe, "Observe only (R-037): logged, not refused".to_owned()));
        assert_eq!(state("other volumes").0, State::Bypassable);
    }
}
