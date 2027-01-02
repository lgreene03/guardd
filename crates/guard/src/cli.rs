//! What a command line asks of `guard` on each system, read and checked
//! before anything is asked of the daemon or done. `guard` runs by this parser
//! alone, so a command that one of Guard's messages names can be held to it.

use control::protocol;
use model::AgentKind;
use policy::Platform;

use crate::grant::{MAX_ALLOW, MAX_PAUSE};
use crate::time::{self, MINUTE};
use crate::{canaries, diagnose, linux, phrase, ran, timeline, words};

/// What `guard tripwire` takes.
pub const TRIPWIRE_USAGE: &str = "usage: guard tripwire [resume SESSION]";
const STATUS_USAGE: &str = "guard status [--json] [--daemon a|b]";
const SELF_TEST_USAGE: &str = "guard self-test [--json] [--daemon a|b]";
const REVOKE_USAGE: &str = "usage: guard revoke FILE\n       guard revoke --host HOST";
const NO_NETWORK_ON_MACOS: &str =
    "This is not built for macOS yet: sudo guard log --session ID shows a session's refused and told connections";

/// One command, its arguments checked.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Status { json: bool, daemon: Option<model::Slot> },
    /// The settings, or the one of this name, if there is one.
    Get { name: Option<String>, json: bool },
    /// One setting to change, and what to.
    Set { name: String, value: String },
    Log(LogArgs),
    Why { json: bool },
    Allow(AllowArgs),
    AllowHost(HostArgs),
    Revoke(String),
    RevokeHost(String),
    /// A pause of this many seconds.
    Pause(u64),
    Resume,
    SelfTest { json: bool, daemon: Option<model::Slot> },
    /// The self-test's own, on Linux.
    Probe,
    Exposure { json: bool },
    Coverage { json: bool },
    Network { json: bool },
    Ran { asked: ran::Asked, json: bool },
    Tripwire,
    TripwireResume(String),
    /// These read the arguments after their name themselves.
    Phrase,
    Canaries,
    Diagnose,
    Update,
    Broker,
    Notify,
    LoginSession,
    /// The hook of this agent.
    Hook(AgentKind),
    Help,
    Version,
    /// No command `guard` knows, by the name given.
    Unknown(String),
    /// No command at all.
    Missing,
}

/// The commands a mistyped name is held against.
const COMMANDS: [&str; 23] = [
    "status", "get", "set", "log", "why", "ran", "allow", "revoke", "pause", "resume", "self-test", "exposure", "coverage", "network", "tripwire", "phrase", "canaries", "diagnose", "update", "broker", "notify", "help", "--version",
];

/// What a name that is no command gets: one line, with the nearest command of
/// `platform` where one is close.
pub fn no_such(name: &str, platform: Platform) -> String {
    let elsewhere = |c: &str| if platform == Platform::Linux { linux::not_on_linux(c).is_some() } else { matches!(c, "network" | "set") };
    let typed = name.to_lowercase();
    // Each is nearest by its letters to the command that does the opposite.
    let meant = match typed.as_str() {
        "unpause" => Some("resume"),
        "unallow" | "disallow" | "deny" => Some("revoke"),
        _ => None,
    };
    let most = if typed.chars().count() > 4 { 2 } else { 1 };
    // None is as long as this, and a name of any length may be given.
    let near = COMMANDS
        .iter()
        .filter(|c| typed.len() < 20 && !elsewhere(c))
        .map(|c| (slips(&typed, c), c))
        .filter(|(n, _)| *n <= most)
        .min_by_key(|(n, _)| *n)
        .map(|(_, c)| *c);
    let near = meant.or(near).map(|c| format!(" Did you mean guard {c}?"));
    format!("unknown command {:?}.{} guard help lists them all.", words::clean(name, words::NAME_LEN), near.unwrap_or_default())
}

/// How many letters left out, added, changed or swapped with the next make
/// `a` into `b`.
fn slips(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut rows: Vec<Vec<usize>> = vec![(0..=b.len()).collect()];
    for i in 1..=a.len() {
        let mut row = vec![i];
        for j in 1..=b.len() {
            let changed = rows[i - 1][j - 1] + usize::from(a[i - 1] != b[j - 1]);
            let mut least = changed.min(rows[i - 1][j] + 1).min(row[j - 1] + 1);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                least = least.min(rows[i - 2][j - 2] + 1);
            }
            row.push(least);
        }
        rows.push(row);
    }
    rows[a.len()][b.len()]
}

/// What `guard log` shows.
#[derive(Debug, PartialEq, Eq)]
pub enum LogView {
    Blocks,
    Sessions,
    Session(String),
    Findings,
}

/// `guard log`'s arguments.
#[derive(Debug, PartialEq, Eq)]
pub struct LogArgs {
    pub count: Option<usize>,
    pub json: bool,
    pub words: bool,
    pub view: LogView,
    pub run: Option<String>,
}

/// `guard allow FILE`'s arguments.
#[derive(Debug, PartialEq, Eq)]
pub struct AllowArgs {
    pub file: String,
    pub tool: String,
    pub secs: u64,
    pub seq: Option<u64>,
    pub want: Option<String>,
}

/// `guard allow --host`'s arguments.
#[derive(Debug, PartialEq, Eq)]
pub struct HostArgs {
    pub host: String,
    pub kind_wide: bool,
    pub secs: u64,
    pub seq: Option<u64>,
    pub want: Option<String>,
}

/// The command `args` name on `platform`, or why there is none: its usage, or
/// what it says where it has no meaning.
pub fn parse(args: &[String], platform: Platform) -> Result<Command, String> {
    let Some((name, rest)) = args.split_first() else { return Ok(Command::Missing) };
    let mac = platform != Platform::Linux;
    if let Some(why) = linux::not_on_linux(name).filter(|_| !mac) {
        return Err(why.to_owned());
    }
    Ok(match name.as_str() {
        "status" if mac => daemon_flags(rest, STATUS_USAGE).map(|(json, daemon)| Command::Status { json, daemon })?,
        "status" => Command::Status { json: json_flag(rest, "guard status [--json]")?, daemon: None },
        "get" => get_args(rest)?,
        "set" => match rest {
            [name, value] if !rest.iter().any(|a| a.starts_with('-')) => Command::Set { name: name.clone(), value: value.clone() },
            _ => return Err("usage: guard set NAME VALUE".into()),
        },
        "log" => Command::Log(log_args(rest)?),
        "why" => Command::Why { json: json_flag(rest, "guard why [--json]")? },
        "ran" => ran_args(rest)?,
        "allow" | "revoke" if !mac && rest.iter().any(|a| a == "--host") => return Err(linux::NO_HOST.into()),
        "allow" if rest.iter().any(|a| a == "--host") => Command::AllowHost(host_args(rest)?),
        "allow" => Command::Allow(allow_args(rest)?),
        "revoke" => match rest {
            [flag, host] if flag == "--host" => Command::RevokeHost(host.clone()),
            [file] if !file.starts_with("--") => Command::Revoke(file.clone()),
            _ => return Err(REVOKE_USAGE.into()),
        },
        "pause" => Command::Pause(pause_secs(rest)?),
        "resume" if rest.is_empty() => Command::Resume,
        "resume" => return Err("usage: guard resume".into()),
        "self-test" if mac => daemon_flags(rest, SELF_TEST_USAGE).map(|(json, daemon)| Command::SelfTest { json, daemon })?,
        "self-test" => Command::SelfTest { json: json_flag(rest, "guard self-test [--json]")?, daemon: None },
        #[cfg(target_os = "linux")]
        crate::selftest::PROBE_COMMAND if !mac => Command::Probe,
        "exposure" => Command::Exposure { json: json_flag(rest, "guard exposure [--json]")? },
        "coverage" => Command::Coverage { json: json_flag(rest, "guard coverage [--json]")? },
        "network" if mac => return Err(NO_NETWORK_ON_MACOS.into()),
        "network" => Command::Network { json: json_flag(rest, "guard network [--json]")? },
        "tripwire" => match rest {
            [] => Command::Tripwire,
            [verb, session] if verb == "resume" && protocol::is_session_name(session) => Command::TripwireResume(session.clone()),
            _ => return Err(TRIPWIRE_USAGE.into()),
        },
        "phrase" => phrase::check(rest).map(|()| Command::Phrase)?,
        "canaries" => canaries::check(rest).map(|()| Command::Canaries)?,
        "diagnose" => diagnose::check(rest).map(|()| Command::Diagnose)?,
        "update" => Command::Update,
        "broker" => Command::Broker,
        "notify" => Command::Notify,
        "login-session" if mac => Command::LoginSession,
        "hook" if rest.first().is_some_and(|a| a == "claude") => Command::Hook(AgentKind::ClaudeCode),
        "hook" if rest.first().is_some_and(|a| a == "codex") => Command::Hook(AgentKind::Codex),
        "help" | "-h" | "--help" => Command::Help,
        "--version" | "-V" | "version" => Command::Version,
        other => Command::Unknown(other.to_owned()),
    })
}

/// What `guard help` says inside a session, and what is said there of a
/// command line `guard` cannot run.
pub const HELP_IN_SESSION: &str = "\
usage: guard status [--json]
       guard why [--json]
       guard log [-n COUNT] [--json [--words]]
       guard log --sessions [-n COUNT] [--json]
       guard log --session ID [-n COUNT] [--json]
       guard coverage [--json]
       guard exposure [--json]
       guard tripwire
       guard --version

This runs inside a session. The commands that change what Guard enforces are
refused here and left out. Some others are left out too.";

/// What is wrong with a command line that [`asks_how`], for a session. The
/// usage of a command that changes what Guard enforces is not given.
pub fn wrong_in_session(args: &[String], platform: Platform) -> Option<String> {
    const SHOWN: [&str; 7] = ["status", "why", "log", "coverage", "exposure", "self-test", "diagnose"];
    let name = args.first()?;
    match parse(args, platform) {
        Ok(Command::Unknown(_)) => Some(format!("unknown command {:?}", words::clean(name, words::NAME_LEN))),
        Err(why) if SHOWN.contains(&name.as_str()) => Some(why),
        Err(_) => Some(format!("{name:?} cannot be run as it was given")),
        Ok(_) => None,
    }
}

/// Whether `args` are answered with help, a usage or the names of commands,
/// and not by running one.
pub fn asks_how(args: &[String], platform: Platform) -> bool {
    match parse(args, platform) {
        Err(_) | Ok(Command::Help | Command::Missing | Command::Unknown(_)) => true,
        Ok(Command::Canaries) => matches!(args.get(1).map(String::as_str), Some("help" | "-h" | "--help")),
        Ok(_) => false,
    }
}

impl Command {
    /// Whether the command is refused to anyone but root, so that it works
    /// only when it is run with `sudo`. A change to what is enforced is not
    /// one: it asks for the password itself (`admin::as_root`), but for a
    /// resume of a paused session on Linux, which the daemon serves to root
    /// alone (`control::tripwire::RESUME_NOT_ROOT`), and a setting there.
    pub fn only_as_root(&self, platform: Platform) -> bool {
        match self {
            Command::Log(l) => l.view == LogView::Findings || l.run.is_some(),
            Command::Network { .. } | Command::Ran { .. } => true,
            Command::TripwireResume(_) | Command::Set { .. } => platform == Platform::Linux,
            _ => false,
        }
    }
}

/// Whether a command that takes only `--json` was given it.
pub fn json_flag(args: &[String], usage: &str) -> Result<bool, String> {
    match args {
        [] => Ok(false),
        [j] if j == "--json" => Ok(true),
        _ => Err(format!("usage: {usage}")),
    }
}

/// `--json` and `--daemon SLOT`, either or both, each at most once, in either
/// order: whether JSON was asked for, and the slot whose own daemon alone is.
pub fn daemon_flags(args: &[String], usage: &str) -> Result<(bool, Option<model::Slot>), String> {
    let (mut json, mut slot) = (false, None);
    let mut rest = args.iter();
    while let Some(a) = rest.next() {
        match a.as_str() {
            "--json" if !json => json = true,
            "--daemon" if slot.is_none() => slot = Some(rest.next().and_then(|s| model::Slot::parse(s)).ok_or_else(|| format!("usage: {usage}"))?),
            _ => return Err(format!("usage: {usage}")),
        }
    }
    Ok((json, slot))
}

/// `guard get`'s arguments: a name and `--json`, in either order. Whether it
/// is a setting's is said by [`crate::settings::view`], never to a session.
fn get_args(args: &[String]) -> Result<Command, String> {
    let (flags, named): (Vec<_>, Vec<_>) = args.iter().partition(|a| *a == "--json");
    if flags.len() > 1 || named.len() > 1 || named.iter().any(|n| n.starts_with('-')) {
        return Err("usage: guard get [NAME] [--json]".into());
    }
    Ok(Command::Get { name: named.first().map(|n| (*n).clone()), json: !flags.is_empty() })
}

/// `guard ran`'s arguments: a package and `--json`, in either order.
fn ran_args(args: &[String]) -> Result<Command, String> {
    let (flags, named): (Vec<_>, Vec<_>) = args.iter().partition(|a| *a == "--json");
    match named.as_slice() {
        [one] if flags.len() < 2 => ran::asked(one).map(|asked| Command::Ran { asked, json: !flags.is_empty() }),
        _ => None,
    }
    .ok_or_else(|| "usage: guard ran NAME[@VERSION] [--json]".into())
}

fn log_args(args: &[String]) -> Result<LogArgs, String> {
    let usage = "usage: guard log [-n COUNT] [--json [--words]]
       guard log --sessions [-n COUNT] [--json]
       guard log --session ID [--run RUN] [-n COUNT] [--json]
       guard log --findings [-n COUNT] [--json]";
    let mut l = LogArgs { count: None, json: false, words: false, view: LogView::Blocks, run: None };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => l.json = true,
            "--words" => l.words = true,
            "--sessions" if l.view == LogView::Blocks => l.view = LogView::Sessions,
            "--findings" if l.view == LogView::Blocks => l.view = LogView::Findings,
            "--session" if l.view == LogView::Blocks => {
                let id = it.next().filter(|id| timeline::is_session_id(id)).ok_or(words::SESSION_ID)?;
                l.view = LogView::Session(id.clone());
            }
            "--run" if l.run.is_none() => {
                l.run = Some(it.next().filter(|r| timeline::is_run_id(r)).ok_or(words::RUN_ID)?.clone());
            }
            "-n" => {
                l.count = Some(
                    it.next()
                        .and_then(|v| v.parse().ok())
                        .filter(|v| (1..=protocol::MAX_LIMIT).contains(v))
                        .ok_or_else(|| format!("-n takes a count from 1 to {}", protocol::MAX_LIMIT))?,
                )
            }
            _ => return Err(usage.into()),
        }
    }
    if l.words && (!l.json || l.view != LogView::Blocks) {
        return Err(usage.into());
    }
    if l.run.is_some() && !matches!(l.view, LogView::Session(_)) {
        return Err(usage.into());
    }
    Ok(l)
}

/// How long an exception is to last: eight hours unless it says otherwise.
fn allow_secs(dur: Option<&str>) -> Result<u64, String> {
    let secs = time::parse_duration(dur.unwrap_or("8h"))?;
    if secs > MAX_ALLOW {
        return Err(format!("an exception lasts at most {}", time::duration_words(MAX_ALLOW)));
    }
    if secs < MINUTE {
        return Err("an exception lasts at least a minute".into());
    }
    Ok(secs)
}

fn allow_args(args: &[String]) -> Result<AllowArgs, String> {
    let usage = "usage: guard allow FILE --tool PROGRAM [--for DURATION] [--block N --grantee WHO]";
    let (mut file, mut tool, mut dur, mut seq, mut want) = (None, None, None, None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--tool" => tool = Some(it.next().ok_or(usage)?.clone()),
            "--for" => dur = Some(it.next().ok_or(usage)?.clone()),
            "--block" => seq = Some(it.next().and_then(|v| v.parse::<u64>().ok()).ok_or(usage)?),
            "--grantee" => want = Some(it.next().ok_or(usage)?.clone()),
            f if !f.starts_with("--") && file.is_none() => file = Some(f.to_owned()),
            _ => return Err(usage.into()),
        }
    }
    let (Some(file), Some(tool)) = (file, tool) else {
        return Err(usage.into());
    };
    Ok(AllowArgs { file, tool, secs: allow_secs(dur.as_deref())?, seq, want })
}

/// `guard allow --host`'s arguments, checked before anything is asked.
fn host_args(args: &[String]) -> Result<HostArgs, String> {
    let usage = "usage: guard allow --host HOST [--kind] [--for DURATION] [--block N --grantee WHO]";
    let (mut host, mut kind_wide, mut dur, mut seq, mut want) = (None, false, None, None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--host" if host.is_none() => host = Some(policy::net::canonical(it.next().ok_or(usage)?)),
            "--kind" => kind_wide = true,
            "--for" => dur = Some(it.next().ok_or(usage)?.clone()),
            "--block" => seq = Some(it.next().and_then(|v| v.parse::<u64>().ok()).ok_or(usage)?),
            "--grantee" => want = Some(it.next().ok_or(usage)?.clone()),
            _ => return Err(usage.into()),
        }
    }
    let host = host.ok_or(usage)?;
    if !control::guardfile::valid_host(&host) {
        return Err(format!("{} is not a host name or address", words::clean(&host, control::guardfile::MAX_HOST)));
    }
    Ok(HostArgs { host, kind_wide, secs: allow_secs(dur.as_deref())?, seq, want })
}

fn pause_secs(args: &[String]) -> Result<u64, String> {
    let [dur] = args else {
        return Err("usage: guard pause DURATION, such as 15m, 1h or 4h".into());
    };
    let secs = time::parse_duration(dur)?;
    if secs > MAX_PAUSE {
        return Err(format!("a pause lasts at most {}", time::duration_words(MAX_PAUSE)));
    }
    if secs < MINUTE {
        return Err("a pause lasts at least a minute".into());
    }
    Ok(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bad_flag_gets_the_commands_own_usage() {
        assert_eq!(json_flag(&[], "guard coverage [--json]"), Ok(false));
        assert_eq!(json_flag(&["--json".into()], "guard coverage [--json]"), Ok(true));
        assert_eq!(json_flag(&["--jsn".into()], "guard coverage [--json]"), Err("usage: guard coverage [--json]".into()));
    }

    /// `guard allow --host` checks what it is given before anything is
    /// asked: one host, a name or an address, a duration of a minute to
    /// eight hours; and `guard revoke --host` takes one host.
    #[test]
    fn allow_host_checks_its_arguments_before_asking_anything() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let a = host_args(&args(&["--host", "Docs.Example.com.", "--kind", "--for", "2h"])).unwrap();
        assert_eq!((a.host.as_str(), a.kind_wide, a.secs, a.seq, a.want), ("docs.example.com", true, 2 * 3600, None, None));
        let a = host_args(&args(&["--host", "2606:2800:220:1::1", "--block", "7", "--grantee", "session:200.3"])).unwrap();
        assert_eq!((a.secs, a.seq, a.want.as_deref()), (MAX_ALLOW, Some(7), Some("session:200.3")));
        for bad in [&["--host"][..], &["--kind"], &["--host", "a.example", "--bogus"], &["--host", "a.example", "--host", "b.example"]] {
            assert!(host_args(&args(bad)).unwrap_err().starts_with("usage: guard allow --host"), "{bad:?}");
        }
        assert!(host_args(&args(&["--host", "a b"])).unwrap_err().contains("not a host name"));
        assert!(host_args(&args(&["--host", "a.example", "--for", "9h"])).unwrap_err().contains("at most 8 hours"));
        assert!(host_args(&args(&["--host", "a.example", "--for", "30s"])).unwrap_err().contains("at least a minute"));
        assert!(parse(&args(&["revoke", "--host"]), Platform::MacOs).unwrap_err().contains("guard revoke --host HOST"));
    }

    /// `guard log`'s forms do not mix, and a session must be named as
    /// `--sessions` names one. Each is refused before `guardd` is asked.
    #[test]
    fn log_forms_do_not_mix() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let usage = log_args(&args(&["--bogus"])).unwrap_err();
        assert!(usage.starts_with("usage: guard log"), "{usage}");
        for bad in [
            &["--sessions", "--session", "1.2"][..],
            &["--session", "1.2", "--sessions"],
            &["--session", "1.2", "--session", "1.3"],
            &["--sessions", "--json", "--words"],
            &["--session", "1.2", "--json", "--words"],
            &["--words"],
            &["--findings", "--sessions"],
            &["--session", "1.2", "--findings"],
            &["--findings", "--json", "--words"],
            &["--run", "20261109T193000Z"],
            &["--sessions", "--run", "20261109T193000Z"],
            &["--findings", "--run", "20261109T193000Z"],
            &["--session", "1.2", "--run", "a", "--run", "b"],
        ] {
            assert_eq!(log_args(&args(bad)).unwrap_err(), usage, "{bad:?}");
        }
        for bad in [&["--session"][..], &["--session", "a b"], &["--session", ""]] {
            assert_eq!(log_args(&args(bad)).unwrap_err(), words::SESSION_ID, "{bad:?}");
        }
        for bad in [&["--session", "1.2", "--run"][..], &["--session", "1.2", "--run", "a b"], &["--run", ""]] {
            assert_eq!(log_args(&args(bad)).unwrap_err(), words::RUN_ID, "{bad:?}");
        }
        assert!(log_args(&args(&["--sessions", "-n", "0"])).unwrap_err().starts_with("-n takes a count"));
    }

    /// `--daemon` takes a slot's name, a or b alone, once, and `--json` once, in
    /// either order, and anything else gets the command's own usage: no word
    /// but a slot is ever taken for one.
    #[test]
    fn the_daemon_flag_names_one_slot_and_nothing_else() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let usage = "guard status [--json] [--daemon a|b]";
        let ok = |a: &[&str]| daemon_flags(&args(a), usage);
        assert_eq!(ok(&[]), Ok((false, None)));
        assert_eq!(ok(&["--json"]), Ok((true, None)));
        assert_eq!(ok(&["--daemon", "a"]), Ok((false, Some(model::Slot::A))));
        assert_eq!(ok(&["--daemon", "b"]), Ok((false, Some(model::Slot::B))));
        assert_eq!(ok(&["--json", "--daemon", "b"]), Ok((true, Some(model::Slot::B))));
        assert_eq!(ok(&["--daemon", "a", "--json"]), Ok((true, Some(model::Slot::A))));
        let refused = format!("usage: {usage}");
        for bad in [
            &["--daemon"][..],
            &["--daemon", "c"],
            &["--daemon", "A"],
            &["--daemon", "ab"],
            &["--daemon", ""],
            &["--daemon", "a", "--daemon", "b"],
            &["--daemon", "a", "--daemon", "a"],
            &["--json", "--json"],
            &["--daemon", "--json"],
            &["a"],
            &["--daemon=a"],
            &["--json", "extra"],
        ] {
            assert_eq!(ok(bad), Err(refused.clone()), "{bad:?}");
        }
    }

    /// Each command by its name on each system, with what it was given, and
    /// which of them only root is served.
    #[test]
    fn each_command_is_read_with_what_it_needs() {
        let args = |a: &str| a.split(' ').map(str::to_owned).collect::<Vec<_>>();
        let on = |a: &str, p: Platform| parse(&args(a), p);
        for p in [Platform::MacOs, Platform::Linux] {
            assert_eq!(on("allow ~/.aws/credentials --tool cat --for 2h", p), Ok(Command::Allow(AllowArgs { file: "~/.aws/credentials".into(), tool: "cat".into(), secs: 7200, seq: None, want: None })));
            assert_eq!(on("pause 15m", p), Ok(Command::Pause(900)));
            assert_eq!(on("resume", p), Ok(Command::Resume));
            assert_eq!(on("revoke /a", p), Ok(Command::Revoke("/a".into())));
            assert_eq!(on("tripwire", p), Ok(Command::Tripwire));
            assert_eq!(on("canaries on", p), Ok(Command::Canaries));
            assert_eq!(on("canaries reader add platform:com.apple.mds", p), Ok(Command::Canaries));
            for bad in ["pause", "pause 5h", "pause 5s", "resume now", "revoke", "allow /a", "tripwire resume", "canaries", "canaries reader add /bin/cat", "phrase --new", "diagnose --in x", "coverage x"] {
                assert!(on(bad, p).is_err(), "{bad}");
            }
            assert_eq!(on("get", p), Ok(Command::Get { name: None, json: false }));
            for line in ["get records --json", "get --json records"] {
                assert_eq!(on(line, p), Ok(Command::Get { name: Some("records".into()), json: true }));
            }
            for bad in ["get --json --json", "get records drives", "get --all"] {
                assert_eq!(on(bad, p), Err("usage: guard get [NAME] [--json]".into()), "{bad}");
            }
            // A name is held against the settings only once the caller is
            // known to be outside every session.
            assert_eq!(on("get trace", p), Ok(Command::Get { name: Some("trace".into()), json: false }));
            assert!(!HELP_IN_SESSION.contains("guard get") && !HELP_IN_SESSION.contains("guard set"));
            // So is a value, for guard set.
            let set = on("set trace x", p).unwrap();
            assert_eq!(set, Command::Set { name: "trace".into(), value: "x".into() });
            assert_eq!(set.only_as_root(p), p == Platform::Linux);
            for bad in ["set", "set records", "set records told off", "set records --json", "set --all told"] {
                assert_eq!(on(bad, p), Err("usage: guard set NAME VALUE".into()), "{bad}");
                assert_eq!(wrong_in_session(&args(bad), p).as_deref(), Some("\"set\" cannot be run as it was given"));
            }
            assert!(!on("get", p).unwrap().only_as_root(p));
            assert_eq!(on("reboot", p), Ok(Command::Unknown("reboot".into())));
            assert_eq!((on("why", p), on("why --json", p)), (Ok(Command::Why { json: false }), Ok(Command::Why { json: true })));
            assert_eq!(on("why now", p), Err("usage: guard why [--json]".into()));
            assert!(!on("why", p).unwrap().only_as_root(p));
            for asked in ["--version", "-V", "version"] {
                assert_eq!(on(asked, p), Ok(Command::Version));
            }
            assert_eq!(on("hook vim", p), Ok(Command::Unknown("hook".into())));
            assert_eq!((on("hook claude", p), on("hook codex", p)), (Ok(Command::Hook(AgentKind::ClaudeCode)), Ok(Command::Hook(AgentKind::Codex))));
            assert_eq!(parse(&[], p), Ok(Command::Missing));
            for (line, root) in [("log", false), ("log --session 812.3", false), ("log --session 812.3 --run 20261109T193000Z", true), ("log --findings", true), ("log --sessions", false), ("allow /a --tool cat", false)] {
                assert_eq!(on(line, p).unwrap().only_as_root(p), root, "{line}");
            }
            let left_pad = |json| Ok(Command::Ran { asked: ran::asked("left-pad@1.3.1").unwrap(), json });
            assert_eq!((on("ran left-pad@1.3.1", p), on("ran left-pad@1.3.1 --json", p), on("ran --json left-pad@1.3.1", p)), (left_pad(false), left_pad(true), left_pad(true)));
            assert!(on("ran left-pad", p).unwrap().only_as_root(p));
            for wrong in ["ran", "ran --json", "ran a b", "ran a --json --json", "ran left-pad@", "ran --all"] {
                assert_eq!(on(wrong, p), Err("usage: guard ran NAME[@VERSION] [--json]".into()), "{wrong}");
            }
            let resume = on("tripwire resume 812.3", p).unwrap();
            assert_eq!((&resume, resume.only_as_root(p)), (&Command::TripwireResume("812.3".into()), p == Platform::Linux));
        }
        assert_eq!(on("allow --host a.example", Platform::Linux), Err(linux::NO_HOST.to_owned()));
        assert!(matches!(on("allow --host a.example", Platform::MacOs), Ok(Command::AllowHost(_))));
        assert_eq!(on("status --daemon a", Platform::MacOs), Ok(Command::Status { json: false, daemon: Some(model::Slot::A) }));
        assert!(on("status --daemon a", Platform::Linux).is_err() && on("network", Platform::MacOs).is_err());
        assert!(on("network", Platform::Linux).unwrap().only_as_root(Platform::Linux));
    }

    /// A name mistyped gets one line, with the nearest command where one is
    /// close, and of this system's alone.
    #[test]
    fn a_mistyped_command_is_told_the_nearest_in_one_line() {
        for p in [Platform::MacOs, Platform::Linux] {
            for (typed, near) in [("stauts", "status"), ("logs", "log"), ("wyh", "why"), ("selftest", "self-test"), ("covrage", "coverage"), ("Status", "status"), ("alow", "allow")] {
                assert_eq!(no_such(typed, p), format!("unknown command {typed:?}. Did you mean guard {near}? guard help lists them all."));
            }
            // The opposite of a command is never the nearest to it.
            for (typed, near) in [("unpause", "resume"), ("unallow", "revoke"), ("disallow", "revoke"), ("deny", "revoke")] {
                assert_eq!(no_such(typed, p), format!("unknown command {typed:?}. Did you mean guard {near}? guard help lists them all."));
            }
            for typed in ["reboot", "x", "", "hook", "please-help-me"] {
                assert_eq!(no_such(typed, p), format!("unknown command {typed:?}. guard help lists them all."));
            }
            assert_eq!(no_such("a\nb\u{1b}[0m", p).lines().count(), 1);
            assert!(!no_such("a\u{1b}", p).contains('\u{1b}') && no_such(&"y".repeat(5000), p).len() < 200);
            for name in COMMANDS {
                let known = !matches!(parse(&[name.to_owned()], p), Ok(Command::Unknown(_)));
                assert!(known, "{name}");
            }
        }
        assert_eq!(no_such("netwrk", Platform::Linux), "unknown command \"netwrk\". Did you mean guard network? guard help lists them all.");
        assert!(!no_such("netwrk", Platform::MacOs).contains("Did you mean") && !no_such("brokr", Platform::Linux).contains("Did you mean"));
    }
}
