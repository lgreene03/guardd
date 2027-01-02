//! `guard` on Linux: what it says of `guardd-linux`, and of the commands
//! that have no meaning there yet. `guardd-linux` answers the same report
//! protocol as `guardd` (`crates/linux-client/src/report.rs`), so `guard
//! log` and the notifier read it as they read `guardd`, each account shown
//! its own sessions' blocks. What differs is said here: the status, with
//! what binding each credential's own tool depends on; and that Linux
//! serves no hook. Built and tested on every
//! system; only the Linux `guard` uses it.

use control::protocol::{
    LinuxSelfProtection, LinuxStatus, MARKS_FILESYSTEM, MARKS_INODES, OUTSIDE_ATTACH, OUTSIDE_BULK, OUTSIDE_BUS_PROXY, OUTSIDE_CORE, OUTSIDE_GUARD, OUTSIDE_GUARD_SIGNALS, OUTSIDE_NET, OUTSIDE_NET_NAMES, OUTSIDE_NET_SENT, OUTSIDE_PLACES, OUTSIDE_PROC,
    OUTSIDE_READS, OUTSIDE_RECEIVED, OUTSIDE_SIGN_IN, OUTSIDE_SIGNALS, OUTSIDE_STAMPS, REACH_OFF, REACH_REFUSED, REACH_TOLD, ROOT_SOCKETS_ALL, ROOT_SOCKETS_SCRIPTS, ROOT_SOCKETS_TOLD,
    OUTSIDE_STOPPED_LINEAGE, OUTSIDE_STOPPED_RECORDS, OUTSIDE_STOPPED_TABLES, OUTSIDE_STOPPED_TELLING, OUTSIDE_STOPPED_WINDOW, Status, ToolBinding, Traces,
};
use control::protocol::{OUTSIDE_EVADE, OUTSIDE_KEPT};

use crate::agents::{self, Found};
use crate::time;

/// The installer's record of its choices (`packaging/linux/guard-setup.sh`),
/// readable by every account.
pub const SETUP_CONF: &str = "/etc/guard-linux/setup.conf";
/// `guardd-linux`, where the installer puts it.
const DAEMON: &str = "/opt/guard/bin/guardd-linux";
/// Guard's Claude Code hook, as the installer writes it.
pub const CLAUDE_HOOK: &str = "/etc/claude-code/managed-settings.d/50-guard.json";

/// The tools the installer records when it finds them, by name and path
/// (`TOOLS` in `packaging/linux/guard-setup.sh`).
pub const INSTALLER_TOOLS: [(&str, &str); 2] = [("git", "/usr/bin/git"), ("gh", "/usr/bin/gh")];

pub const USAGE: &str = "\
usage: guard status [--json]
       guard get [NAME] [--json]
       guard set NAME VALUE
       guard why [--json]
       guard log [-n COUNT] [--json [--words]]
       guard log --sessions [-n COUNT] [--json]
       guard log --session ID [--run RUN] [-n COUNT] [--json]
       guard ran NAME[@VERSION] [--json]
       guard coverage [--json]
       guard self-test [--json]
       guard exposure [--json]
       guard network [--json]
       guard tripwire [resume SESSION]
       guard phrase [--json | --rotate]
       guard allow FILE --tool PROGRAM [--for DURATION]
       guard revoke FILE
       guard pause DURATION
       guard resume
       guard diagnose [--out DIR]
       guard canaries list | on | off | reader add|remove IDENTITY
       guard --version

New here? guard self-test shows Guard refusing, guard status says whether it
is on, and guard log says what was refused and how to let it through.

  status    whether guardd-linux is running, its mode, the session roots,
            each credential's own tool and whether it binds, and why or
            why not: --bind-tools, Yama's ptrace_scope and core dumps
  get       the settings you may want to change, such as what happens when an
            agent uses Docker: what each is now, what that means and which
            are not the usual ones. With NAME, that one, and how to change
            it. Not shown inside a session
  set       changes one of those settings and keeps the others: sudo guard
            set NAME VALUE. It says what will change first, and how to undo
            it after. Refused inside a session
  why       after a command failed: what Guard refused you in the last ten
            minutes, the newest three, with how to go on from each, or the
            last refusal before that. Run it as root (sudo guard why), for
            every account, to have the refusals that only the decision log
            holds, and to be told where Guard refused nothing in that time
  log       recent blocks, in plain words (default the last 20); --json for
            the blocks themselves, and --words with it for the words of
            each. --sessions lists the sessions you may see, most recently
            seen last, each with its blocks by outcome; --session ID shows
            one session and the scripts started in it, in time order. They
            are drawn from the blocks guardd-linux keeps for you, the
            newest 1000 of every account since it last started. Run as root
            (sudo guard log ...), they also read guardd-linux's decision
            log, root's alone in /var/lib/guard-linux, for when each session
            started, the programs it ran and the refusals no longer kept,
            and --run RUN names
            another run of guardd-linux. Inside a session, only that session
            is shown
  ran       when you read that a package was harmful: whether its install or
            build script ran here, what it was refused, what was let through
            or open to it, what Guard cannot say, and what to change first.
            NAME alone lists the versions seen. Root only, since it is read
            from the decision log
  coverage  for each credential, whether sessions may read it and use it,
            and why; the sessions recognised; and the gaps Guard on Linux
            has, said plainly
  self-test whether Guard refuses, shown now: it puts a harmless file where
            AWS credentials and SSH keys are kept, tries to open each as
            an npm install script, and removes them. It opens no file of
            yours; run it from your own terminal
  exposure  what this machine offers the network: what listens beyond
            loopback, as guardd-linux lists every account's, each account
            shown its own and the system's; the risky listeners on
            loopback; the remote login services found listening; and ufw's
            state. It changes nothing
  network   the network layer (R-023): for each session in the decision
            log that you may see, the lists it reaches untold, what it
            reached beyond them and was told, and what it was refused.
            Root only, since it is read from the decision log
  tripwire  the sessions refused so many different things that
            guardd-linux took them to be searching for a gap, each
            told, or paused or stopped as its --tripwire setting says;
            resume SESSION continues one held paused, for root alone and
            from outside every session: sudo guard tripwire resume SESSION
  phrase    the four words every Guard confirmation and password prompt
            starts with: one that does not is not Guard's, so do not type
            your password into it. Only outside an agent session is it
            shown; --rotate gives you four new ones, asking for your
            password through sudo

  allow     let one agent session read one file Guard refused it, reading
            only, for eight hours or --for DURATION:
              guard allow FILE --tool PROGRAM [--for DURATION]
            The refusal must be a recent one. It is held to the session
            that asked, since a Linux program carries no signature Guard
            could hold it to, and it ends early if guardd-linux restarts.
            Never an SSH key or another secret Guard never lets through, nor
            an install script
  revoke    guard revoke FILE ends every exception for a file now
  pause     guard pause DURATION, at most four hours: agents may read most
            credential files, each read recorded; all else stays refused
  resume    ends a pause sooner
            Each of these four asks for your password through sudo, and is
            refused inside an agent session

  diagnose  guard diagnose [--out DIR]: writes a folder for a bug report:
            versions, status, coverage, the installer's settings, counts from
            the decision log and the daemon's last lines, and no file's
            content. It can name accounts and folders, so read it before
            you send it. sudo includes what only root can read
  canaries  decoy credentials nothing legitimate reads, whose every touch
            is told: list where they are, turn them on or off, or name a
            known reader (guard canaries help)

guard notify runs the notifier, which the desktop session starts.
update is not built for Linux yet; the credential broker has no
design for Linux at all, so guard broker has no meaning there either.
Each says so.";

/// What `guard allow --host` says on Linux, whose guards file `guardd-linux`
/// reads for files and a pause alone.
pub const NO_HOST: &str = "Guard on Linux applies no exception for a host yet: guard allow and guard revoke there take a file.";

/// What a pause does on Linux, said before it starts.
pub const PAUSE: &str = "agents may read most of your credential files, and Guard records each time. Your SSH keys, Guard itself and other secrets Guard never lets through stay protected, every write Guard stops is still stopped, and so is whatever an install script reads.";

/// What a command with no meaning on Linux yet says, or None for one that
/// has one.
pub fn not_on_linux(command: &str) -> Option<&'static str> {
    Some(match command {
        "update" => "Self-update is not built for Linux: guard-setup.sh upgrade installs a new build.",
        "broker" => "Guard's credential broker holds secrets only on macOS; it has no design for Linux yet.",
        _ => return None,
    })
}

/// `said`, why a command could not ask `guardd-linux`, with what to do next
/// where it is not running: by whether the installer's record is here, since
/// a `guard` just built is a command with nothing behind it. Any other fault
/// is given back as it was.
pub fn with_next_step(said: &str, installed: bool) -> String {
    next_step(said, installed, why_not_running)
}

/// Why `guardd-linux` does not run, as far as systemd, its program and its
/// own count of failed starts say; nothing where they know of no fault.
pub fn why_not_running() -> Option<String> {
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    let unit = std::process::Command::new("/usr/bin/systemctl")
        .args(["show", "--property=LoadState,ActiveState,UnitFileState", "--", "guardd-linux.service"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let mut starts = String::new();
    if let Ok(f) = std::fs::File::open(control::paths::LINUX_STARTS) {
        let _ = f.take(control::starts::MOST).read_to_string(&mut starts);
    }
    let runnable = std::fs::metadata(DAEMON).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
    not_running(&unit, runnable, &control::starts::Starts::parse(&starts))
}

/// [`why_not_running`], from the unit's properties, whether its program can
/// be run, and the count.
fn not_running(unit: &str, runnable: bool, starts: &control::starts::Starts) -> Option<String> {
    let is = |line: &str| unit.lines().any(|l| l == line);
    if !runnable {
        return Some(format!("Its program, {DAEMON}, is missing or cannot be run, so it cannot start: install Guard again."));
    }
    if is("LoadState=not-found") {
        return Some("Its service is missing: install Guard again.".to_owned());
    }
    let masked = is("LoadState=masked") || unit.lines().any(|l| l.starts_with("UnitFileState=masked"));
    if !masked && !is("ActiveState=inactive") && !is("ActiveState=failed") {
        // Only a unit that runs, or is about to, is known to be tried again.
        return starts.said(is("ActiveState=active") || is("ActiveState=activating"));
    }
    let now = if masked {
        "It is masked, so nothing starts it: sudo systemctl unmask guardd-linux lets it start again. One masked for a single start of the \
         machine, with systemd.mask, starts again at the next."
            .to_owned()
    } else if is("UnitFileState=enabled") {
        "It was stopped. It starts again when the machine does.".to_owned()
    } else {
        "It is stopped and turned off, by hand or by an install that did not finish, so it does not start with the machine: \
         sudo systemctl enable guardd-linux has it start then again."
            .to_owned()
    };
    Some(match starts.said(false) {
        Some(before) => format!("{now} Before that: {before}"),
        None => now,
    })
}

fn next_step(said: &str, installed: bool, why: impl Fn() -> Option<String>) -> String {
    let said = said.replacen("guardd is not answering", "guardd-linux is not answering", 1);
    if !said.contains("guardd-linux is not answering") {
        return said;
    }
    let next = if installed {
        "Until it runs again, nothing keeps your credential files from an agent.\n  \
         sudo /opt/guard/bin/guard-setup restart     starts it\n  \
         sudo journalctl -u guardd-linux -n 20       its last words, if it does not stay up\n  \
         sudo /opt/guard/bin/guard-setup status      looks the whole install over"
    } else {
        "Guard is not installed on this machine, so it guards nothing here: there is no /etc/guard-linux/setup.conf. This is only \
         its command. Install Guard's package, or run packaging/linux/guard-setup.sh from Guard's own folder; with the word check \
         after it, that says what this machine lacks and changes nothing."
    };
    match why().filter(|_| installed) {
        Some(why) => format!("{said}\n{why}\n{next}"),
        None => format!("{said}\n{next}"),
    }
}

/// `guard status` in a line, before the detail: whether an agent is refused
/// anything now, and the one thing most worth knowing if not all of it is.
fn in_short(st: &Status, agents: &[Found]) -> String {
    let outside = st.linux.as_ref().and_then(|l| l.outside.as_deref());
    let say = if st.mode != "enforce" {
        "Guard refuses nothing now. It only tells what it would refuse.".to_owned()
    } else if st.roots.is_empty() {
        "Guard is on, but no agent and no install tool is named to it, so it looks for none.".to_owned()
    } else if let Some(until) = st.guards.pause_until_unix {
        format!("Guard is on, but paused until {}: an agent may read most of your credentials.", time::clock(until))
    } else if outside.is_none() {
        "Guard is on and keeps your credentials from agents and install scripts, but does not say whether an agent can get out of its \
         reach here: see Starts outside the session, below."
            .to_owned()
    } else if outside.is_some_and(|o| !o.loaded(OUTSIDE_CORE) || !o.bus_refused()) {
        "Guard is on and keeps your credentials from agents and install scripts, but an agent can get out of its reach here: see \
         Starts outside the session, below."
            .to_owned()
    } else {
        "Guard is on and keeps your credentials from agents and install scripts.".to_owned()
    };
    let loose = agents::not_held(agents);
    let say = if loose.is_empty() {
        say
    } else {
        let (them, it) = if loose.len() == 1 { ("that agent", "it") } else { ("those agents", "them") };
        format!("Guard does not hold {}, found on this machine: {them} can read your credentials, and nothing is refused {it}. For the rest: {say}", and_list(&loose))
    };
    format!("In short: {say} The rest is the detail.")
}

/// `n` and the noun, singular or plural.
fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The developer's exceptions and pause, as `guard status` says them, or
/// that there is none and why.
fn guards_lines(st: &Status, out: &mut Vec<String>) {
    let (home, now) = (crate::words::home(), time::now_unix());
    if let Some(until) = st.guards.pause_until_unix {
        out.push(format!("Paused until {} ({} left): {PAUSE} guard resume ends it.", time::clock(until), time::duration_words(until.saturating_sub(now))));
    }
    out.extend(st.guards.exceptions.iter().map(|e| crate::words::exception_line(e, home.as_deref(), now)));
    if let Some(n) = st.guards.unattributed {
        out.push(format!("{} in force that no account is named for: sudo guard status shows {}.", count(n as usize, "exception", "exceptions"), if n == 1 { "it" } else { "them" }));
    }
    if st.guards.pause_until_unix.is_none() && st.guards.exceptions.is_empty() && st.guards.unattributed.is_none() {
        out.push(format!("Exceptions and pause: none: {}.", st.guards.note.trim_end_matches('.')));
    }
}

/// `guard status` on Linux, in words: `st` as `guardd-linux` gave it, and
/// the installer's record, if there is one.
pub fn status_text(st: &Status, setup_conf: Option<&str>) -> String {
    status_text_with(st, setup_conf, None)
}

/// [`status_text`], with the agents found on this machine, where they were
/// looked for.
pub fn status_text_with(st: &Status, setup_conf: Option<&str>, agents: Option<&[Found]>) -> String {
    let mut out: Vec<String> = Vec::new();
    out.push(format!(
        "Guard is running and {} (guardd-linux pid {}, since {}, run {}).",
        if st.mode == "enforce" { "enforcing" } else { "only observing: it refuses nothing" },
        st.pid,
        time::stamp(st.started_unix),
        st.run
    ));
    out.push(in_short(st, agents.unwrap_or_default()));
    out.extend(agents.map(agents::lines).unwrap_or_default());
    out.extend(agents::cut_short(st).map(str::to_owned));
    out.push(match st.protected_known {
        Some(n) => format!(
            "Rules: {}, {}, {} known by inode.",
            count(st.roots.len(), "agent root", "agent roots"),
            count(st.consumers.len(), "consumer", "consumers"),
            count(n, "protected file", "protected files")
        ),
        None => format!(
            "Rules: {}, {}, protected files known by inode not shown to a session.",
            count(st.roots.len(), "agent root", "agent roots"),
            count(st.consumers.len(), "consumer", "consumers")
        ),
    });
    for r in &st.roots {
        out.push(format!("  agent root  {r}"));
    }
    if let Some(k) = &st.identity_keys {
        out.push(crate::words::identity_keys_line(k));
    }
    if let Some(a) = &st.analyser {
        out.push(crate::words::analyser_line(a));
        out.extend([crate::words::starved_line(a), crate::words::outside_line(a)].into_iter().flatten());
    }
    out.extend(crate::words::log_missing_line(st.decision_log.as_deref(), &st.mode));
    out.extend(crate::words::log_held_back_line(st.decision_log.as_deref()));
    let choice = setup_conf.and_then(|t| t.lines().find_map(|l| l.strip_prefix("bind_tools=")).map(str::trim));
    let in_session = st.caller.session.is_some();
    match &st.linux {
        None => out.push("Tools bound by their file: this guardd-linux does not report them; it may be older than the guard command.".into()),
        Some(l) => {
            if l.tools.is_empty() && st.consumers.is_empty() {
                out.push("No tool is bound by its file, so every credential is refused to every session process, its own tool included.".into());
            } else {
                out.push("Tools bound by their file: from a session, a credential may be opened by its own tool alone, and only while it binds.".into());
            }
            for t in &l.tools {
                out.push(match binds(t, l) {
                    Ok(why) => format!("  {}  {}: binds from sessions. {why}", t.name, t.path),
                    Err(why) => format!("  {}  {}: binds nothing from sessions, so they are refused its credential too: {why}.", t.name, t.path),
                });
            }
            if choice.is_some() {
                for (name, path) in INSTALLER_TOOLS.iter().filter(|(n, _)| !l.tools.iter().any(|t| t.name == *n)) {
                    out.push(format!(
                        "  {name}  {path}: not recorded, so it binds nothing: the installer records it only once it is there, root's \
                         alone down its path and its package's own."
                    ));
                }
            }
            out.push(match choice {
                // How to change the choice is not a session's to know.
                Some("yes") if in_session => "--bind-tools: on, so the machine is set for tools to bind.".into(),
                Some("no") if in_session => "--bind-tools: off, as by default. On Ubuntu's own settings no tool binds then.".into(),
                Some("yes") => "--bind-tools: on. The installer stopped and masked apport, raised Yama's ptrace_scope to 2 and has \
                                guardd-linux give every program a session starts a core limit of 0, so that tools can bind; \
                                guard-setup.sh uninstall puts each back."
                    .into(),
                Some("no") => "--bind-tools: off, as by default. On Ubuntu's own settings no tool binds then; sudo guard-setup.sh \
                               install --bind-tools changes the whole machine so that they can."
                    .into(),
                _ => format!(
                    "--bind-tools: no choice recorded: Guard's installer for a developer's machine did not install this guardd-linux, \
                     or its record ({SETUP_CONF}) could not be read."
                ),
            });
            out.push(match l.ptrace_scope.as_deref() {
                None => "Yama's ptrace_scope: could not be read, so no tool binds.".into(),
                // A restart is asked for only once it would help: while the
                // scope is low, raising it comes first.
                Some(s) => match (matches!(s, "2" | "3"), l.scope_seen_low) {
                    (true, false) => format!("Yama's ptrace_scope: {s}."),
                    (true, true) => format!(
                        "Yama's ptrace_scope: {s}. It has been below 2, or could not be read, since guardd-linux started, so no tool \
                         binds until it starts again."
                    ),
                    (false, _) => format!(
                        "Yama's ptrace_scope: {s}. A tool binds only at 2 or 3, where no process of its user can change its code; once \
                         it is raised, guardd-linux must start again before any tool binds."
                    ),
                },
            });
            out.push(match l.core_pattern.as_deref() {
                None => "Core dumps: kernel.core_pattern could not be read, so no tool binds.".into(),
                Some(p) if p.starts_with('|') => format!(
                    "Core dumps: piped to {}, which is given a dump whatever a core limit says, so no tool that can dump binds.",
                    p[1..].split_whitespace().next().unwrap_or("a program")
                ),
                Some(p) if l.session_cores_zero => {
                    format!("Core dumps: written to a file ({p}), and every program a session starts is given a core limit of 0.")
                }
                Some(p) => format!(
                    "Core dumps: written to a file ({p}); a tool binds only with a hard core limit of 0, which the programs a session \
                     starts are given only with --bind-tools."
                ),
            });
        }
    }
    out.push(self_protection_line(st));
    out.push(outside_line(st));
    if let Some(line) = environ_line(st) {
        out.push(line);
    }
    if let Some(line) = reach_line(st) {
        out.push(line);
    }
    if let Some(line) = root_sockets_line(st) {
        out.push(line);
    }
    if let Some(line) = guard_line(st) {
        out.push(line);
    }
    if let Some(line) = evade_line(st) {
        out.push(line);
    }
    if let Some(line) = modules_line(st) {
        out.push(line);
    }
    if let Some(line) = trace_line(st) {
        out.push(line);
    }
    if let Some(line) = bulk_line(st) {
        out.push(line);
    }
    if let Some(line) = network_line(st) {
        out.push(line);
    }
    if let Some(line) = crate::words::path_lookalike_line(st.path_lookalike.as_deref().map(|p| p.setting.as_str())) {
        out.push(line);
    }
    if let Some(line) = history_line(st) {
        out.push(line);
    }
    if let Some(line) = system_line(st) {
        out.push(line);
    }
    if let Some(line) = tools_line(st) {
        out.push(line);
    }
    if let Some(line) = devices_line(st) {
        out.push(line);
    }
    out.push(footholds_line(st));
    if let Some(line) = log_level_line(st) {
        out.push(line);
    }
    out.push(notifier_line(st.linux.as_ref().and_then(|l| l.watched_since_unix)));
    guards_lines(st, &mut out);
    if let (Some(s), Some(kind)) = (&st.caller.session, st.caller.kind) {
        out.push(format!("This command runs inside a session started by {} ({s}), so it is shown only that session's blocks.", kind.describe()));
    }
    out.push(if st.caller.uid == 0 && st.caller.session.is_none() {
        format!("Blocks since guardd-linux started, of every account: {}. guard log shows them.", st.blocks_since_start)
    } else {
        format!("Blocks of yours since guardd-linux started: {}, of the newest 1,000 it keeps. guard log shows them.", st.blocks_since_start)
    });
    let mut text = out.join("\n");
    text.push('\n');
    text
}

/// What the decision log keeps of a session beyond its decisions, by the
/// level `guardd-linux` was started with; nothing from one that does not say
/// its level.
fn log_level_line(st: &Status) -> Option<String> {
    let level = st.linux.as_ref()?.log_level.as_deref()?;
    Some(match level {
        "decisions" => "Decision log level: decisions, each rule's decision and each session's start; what a session runs, opens or creates is not recorded.".to_owned(),
        "sessions" => "Decision log level: sessions, which adds each program a session runs; what a session opens or creates is not recorded.".to_owned(),
        "all" => "Decision log level: all, which adds each program a session runs, each file it opens under a home folder or in a listed system place, and each file it creates outside build folders, at most 100 a second for each session; the volume is unmeasured, and what the developer runs outside every session is never recorded but where a rule decides, as for a protected credential it opens.".to_owned(),
        other => format!("Decision log level: {other}, which this guard command does not know."),
    })
}

/// The roots for code from outside as `guardd-linux` runs them: each
/// switch, and for the exposed kind how its listeners are marked, how
/// many are and any listens lost.
fn footholds_line(st: &Status) -> String {
    let Some(h) = st.linux.as_ref().and_then(|l| l.footholds.as_deref()) else {
        return "Roots from outside: this guardd-linux does not say them; it may be older than the guard command.".to_owned();
    };
    let told = |s: &str| match s {
        "told" => ", its refusals told but R-008's, R-013's, R-016's, R-017's, R-018's, R-027's and R-028's",
        _ => ", refused as in any session",
    };
    let remote = match h.remote.as_str() {
        "off" | "" => "remote logins off".to_owned(),
        r => format!("remote logins {r}: every SSH login is a session of its own{}", told(r)),
    };
    let exposed = match h.exposed.as_str() {
        "off" | "" => "listeners' children off".to_owned(),
        e => {
            let how = if h.at_listen {
                format!("each listener marked as it listens and by a listing every {} s", h.listing_interval_s)
            } else {
                format!(
                    "listeners MARKED BY THE LISTING ALONE, every {} s, so what a listener starts before then is in no session ({})",
                    h.listing_interval_s, h.at_listen_not
                )
            };
            let lost = if h.lost > 0 { format!("; {} listens lost since the start, each followed by a listing at once", h.lost) } else { String::new() };
            let whole = match (h.marking_not_whole, h.unjudged) {
                (false, _) => String::new(),
                (true, 0) => "; THE LAST LISTING THAT MARKS WAS NOT WHOLE, its walk or its sockets not read whole, so a listener it should mark may not be".to_owned(),
                (true, n) => format!("; THE LAST LISTING THAT MARKS WAS NOT WHOLE, {n} holders beyond loopback left unjudged, so a listener it should mark may not be"),
            };
            let not: String = h.not_running.iter().map(|n| format!("; {n}")).collect();
            format!(
                "listeners' children {e}: what a process listening beyond loopback starts that is not its own code is a session of its own{}; {how}; {} marked now{lost}{whole}{not}",
                told(e),
                h.marked
            )
        }
    };
    // A daemon older than the content switch says none: off.
    let content = match h.content.as_str() {
        "off" | "" => "content handlers' children off".to_owned(),
        c => {
            let handlers = if h.handlers.is_empty() { "NO HANDLER MARKED".to_owned() } else { format!("handlers {}", h.handlers.join(", ")) };
            let not: String = h.content_not.iter().map(|n| format!("; {n}")).collect();
            format!(
                "content handlers' children {c}: what a handler named by its packaged files starts that is not its own code is a session of its own{}; {handlers}{not}",
                told(c)
            )
        }
    };
    let off = |s: &str| s == "off" || s.is_empty();
    let tail = if off(&h.remote) && off(&h.content) && off(&h.exposed) { ", so what an SSH login, a content handler or a listener starts is yours, in no session, as before" } else { "" };
    format!("Roots from outside: {remote}; {content}; {exposed}{tail}.")
}

/// What self-protection on Linux holds against, and what it does not.
const SELF_PROTECTION_LIMITS: &str = "It holds against a session that is not root: one started as root, as under sudo npm install -g, \
                                       is not contained, and a rename, removal or link of Guard's files by path is not seen.";

/// Self-protection's parts on Linux in words, each on or off, from what
/// `guardd-linux` holds.
fn self_protection_parts(sp: &LinuxSelfProtection) -> [(bool, &'static str); 3] {
    [
        (sp.privilege, "running a program that can make it root (R-027)"),
        (sp.guard_files, "opening Guard's files to write them (R-008)"),
        (sp.polkit_socket && sp.polkit_rule, "every request polkit decides, a systemctl stop of guardd-linux among them (polkit's rule)"),
    ]
}

/// Words joined as a list: `a`, `a and b`, `a, b and c`.
fn and_list(words: &[&str]) -> String {
    match words {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// `guard status`'s line on self-protection: on, in part, off, or observed
/// only, part by part, as `guardd-linux` holds it; from a daemon that gives
/// no parts, its own note.
fn self_protection_line(st: &Status) -> String {
    let off_line = || format!("Self-protection: off ({}). A session that gains root could stop or change Guard.", st.self_protection_note);
    let Some(l) = &st.linux else {
        return off_line();
    };
    let parts = self_protection_parts(&l.self_protection);
    let on: Vec<&str> = parts.iter().filter(|(o, _)| *o).map(|(_, w)| *w).collect();
    let off: Vec<&str> = parts.iter().filter(|(o, _)| !*o).map(|(_, w)| *w).collect();
    if st.self_protection {
        return format!("Self-protection: on. A session is refused {}. {SELF_PROTECTION_LIMITS}", and_list(&on));
    }
    if on.is_empty() {
        return off_line();
    }
    if st.mode != "enforce" {
        return format!(
            "Self-protection: observed only ({}): a session's {} is told, not refused.",
            st.self_protection_note,
            and_list(&on)
        );
    }
    format!(
        "Self-protection: in part. A session is refused {}, but not {} ({}). A session that gains root could stop or change Guard.",
        and_list(&on),
        and_list(&off),
        st.self_protection_note
    )
}

/// Whether a notifier watches for the caller's account, as `guardd-linux`
/// sees its watchers: a program of the account outside any session that
/// has watched since `since`, as `guard notify` does; and plainly that a
/// session can stop it, since it runs as the developer.
fn notifier_line(since: Option<u64>) -> String {
    let stop = "Any session can stop, mask or replace it, since it runs as you, with no root. /usr/local/bin/guard log shows every \
                block.";
    match since {
        Some(t) => format!(
            "Notifier: a program of yours outside any session has watched for blocks since {}, as guard notify does. {stop}",
            time::stamp(t)
        ),
        None => format!(
            "Notifier: none is watching for you, so you are told of no block. The desktop session starts guard notify; {}",
            stop.replacen("Any", "any", 1)
        ),
    }
}

/// `guard coverage` on Linux: `st` as `guardd-linux` gave it, or None when
/// it is not answering; the installer's record; and `/etc/os-release`.
pub fn coverage_view(
    st: Option<&Status>,
    setup_conf: Option<&str>,
    os_release: Option<&str>,
    claude_hook: crate::coverage::Hook,
    codex: crate::coverage::Hook,
) -> crate::coverage::View {
    use crate::coverage::{AgentLine, Counts, Health, Note, State, View, row};
    let headline = match st {
        Some(st) => format!(
            "Guard is running and {} on Linux.{}",
            if st.mode == "enforce" { "enforcing" } else { "only observing" },
            if st.self_protection { "" } else { " Self-protection is off, or off in part: guard status says which." }
        ),
        None => "Guard is NOT running: guardd-linux is not answering, so nothing below is enforced until it is.".to_owned(),
    };
    let read = |rule: &str| -> (State, String) {
        match st {
            None => (State::Off, "Off: Guard is not running".to_owned()),
            Some(st) if st.mode != "enforce" => (State::Observe, format!("Observe only ({rule}): logged, not refused")),
            Some(st) => match st.linux.as_ref().and_then(|l| l.unmarked.as_deref()).filter(|u| !u.is_empty()) {
                Some(u) => (State::Bypassable, format!("Enforced in part ({rule}): NOT marked yet, so opens there are not judged until each is: {}", unmarked_said(u))),
                None => (State::Enforced, format!("Enforced ({rule})")),
            },
        }
    };
    let off = |text: &str| -> (State, String) { (State::Off, text.to_owned()) };
    let none = || (State::None, "-".to_owned());
    // Guard's SSH agent, when setup.conf records one made for an account.
    let agent_on = setup_conf.and_then(crate::linux_ssh::agent_uid).is_some();
    let sp = st.and_then(|s| s.linux.as_ref()).map(|l| l.self_protection.clone()).unwrap_or_default();
    let mut rows = Vec::new();
    for &(what, rule, used) in &LINUX_CREDENTIALS {
        let consumer = match used {
            Use::Tool(name) => Some(name),
            _ => None,
        };
        let (read, used) = match (st, used) {
            (None, _) => (read(rule), (State::Off, "Off".to_owned())),
            (Some(_), Use::Agent) if agent_on => (
                read(rule),
                (State::Bypassable, "Bypassable: a session's real ssh, by its file alone, may have Guard's agent sign a sign-in".to_owned()),
            ),
            (Some(_), Use::Agent) => (
                (State::Off, "Not guarded: Linux tells Guard of no connect".to_owned()),
                (State::Bypassable, "Bypassable: any session process can ask your SSH agent to sign as you".to_owned()),
            ),
            (Some(_), Use::Keys) if agent_on => (read(rule), (State::Bypassable, KEYS_USE_AGENT.to_owned())),
            (Some(_), Use::Keys) => (read(rule), (State::Bypassable, KEYS_USE.to_owned())),
            (Some(st), Use::Script(text)) if st.mode == "enforce" => (read(rule), (State::Blocked, text.to_owned())),
            (Some(st), Use::Own(text)) if st.mode == "enforce" => (read(rule), (State::None, text.to_owned())),
            (Some(st), Use::Tool(name)) if st.mode == "enforce" => {
                let used = tool_use(st, name);
                let read = match used.0 {
                    State::Bypassable if crate::coverage::PRINTS_IT.contains(&name) => {
                        (State::Bypassable, format!("Bypassable: {} prints it", crate::coverage::tool_of(name)))
                    }
                    _ => read(rule),
                };
                (read, used)
            }
            (Some(_), Use::Nothing) => (read(rule), (State::None, "Nothing uses it from a session".to_owned())),
            (Some(_), _) => (read(rule), (State::Observe, "Observe only: logged, not refused".to_owned())),
        };
        // R-101's own: the setting and the walk, never whole.
        let read = match st {
            Some(st) if rule == policy::system::RULE => system_state(st),
            _ => read,
        };
        rows.push(row(what, rule, consumer, read, used));
    }
    let not_built = |rule: &str| (State::Off, format!("Off: not built on Linux yet ({rule})"));
    let guard_itself = match st {
        None => off("Off"),
        Some(_) if sp.guard_files => read(policy::tamper::RULE),
        Some(_) => (State::Off, format!("Off ({}): no write to Guard's files is refused, as under --marks inodes", policy::tamper::RULE)),
    };
    rows.push(row("Guard itself", policy::tamper::RULE, None, guard_itself, none()));
    // Decoy credentials (R-030): told, never refused, and off until a
    // register is named or none are planted; `guard canaries on` plants them,
    // shared with macOS.
    let decoys = match st.map(|st| st.canaries.as_deref()) {
        Some(Some(c)) if c.on => (State::Bypassable, format!("Told, not refused (R-030): {} watched, the decoys and their ignore files", c.watched)),
        Some(Some(_)) => (State::Off, "Off: none planted; sudo guard canaries on plants them".to_owned()),
        Some(None) => (State::Unknown, "Not reported by this guardd-linux".to_owned()),
        None => (State::Off, "Off".to_owned()),
    };
    rows.push(row("decoy credentials", policy::canary::RULE, None, decoys, none()));
    for (name, rule) in [
        ("agents from scripts", policy::START_AGENT.rule),
        ("startup and settings", policy::persist::RULE),
        ("bulk changes", policy::bulk::RULE),
        ("tmux and screen", policy::outside::TERMINAL_RULE),
        ("cron, at and services", policy::outside::LAUNCHD_RULE),
        ("other applications", policy::outside::OTHER_APP_RULE),
        ("what scripts read", policy::reads::RULE),
        ("records of what happened", policy::traces::RULE),
        ("the network layer", policy::net::RULE),
    ] {
        let state = match st {
            None => off("Off"),
            Some(_) if rule == policy::START_AGENT.rule => read(rule),
            Some(st) if rule == policy::persist::RULE => persist_state(st),
            Some(st) if rule == policy::net::RULE => network_state(st),
            Some(st) if rule == policy::traces::RULE => traces_state(st),
            Some(st) if OUTSIDE_RULES.contains(&rule) => outside_state(st, rule),
            // Seen, as R-008 is, only through file system marks; and known
            // by its files, not only its names, only through the
            // notification group.
            Some(st) if rule == policy::reads::RULE && sp.guard_files && st.mode == "enforce" && !st.linux.as_ref().is_some_and(|l| l.notifications) => (
                State::Bypassable,
                format!(
                    "Enforced in part ({rule}): by name alone, since guardd-linux holds no notification group, so a file the rule names \
                     can be read under another name"
                ),
            ),
            // Refused at the open, but a script's rename or link not refused
            // where Guard's BPF programs for them are not loaded; an older
            // daemon names no such group.
            Some(st) if rule == policy::reads::RULE && sp.guard_files && st.mode == "enforce" && reads_not_loaded(st) => (
                State::Bypassable,
                format!(
                    "Enforced in part ({rule}): at the open, but Guard's BPF programs for a script's renames and links are not loaded, so a \
                     file the rule names that Guard does not know by its file can be read under a name a script gives it"
                ),
            ),
            // The rename and link programs loaded, but skippable or skipped
            Some(st) if rule == policy::reads::RULE && sp.guard_files && st.mode == "enforce" && reads_skips(st).is_some() => (
                State::Bypassable,
                format!("Enforced in part ({rule}): {}", reads_skips(st).unwrap_or_default()),
            ),
            Some(_) if rule == policy::reads::RULE && sp.guard_files => read(rule),
            Some(_) if rule == policy::reads::RULE => (State::Off, format!("Off ({rule}): no open beyond the credentials is seen, as under --marks inodes")),
            // R-014's, from what guardd-linux says of its BPF programs and
            // its marks.
            Some(st) if rule == policy::bulk::RULE => bulk_state(st),
            Some(_) => not_built(rule),
        };
        rows.push(row(name, rule, None, state, none()));
    }
    // R-029's, from what guardd-linux says of its BPF programs and of the
    // machine.
    let environ = match st {
        None => off("Off"),
        Some(st) => environ_state(st),
    };
    rows.push(row("process environments", policy::environ::RULE, None, environ, none()));
    // R-033's, from what guardd-linux says of its two BPF programs.
    let reach = match st {
        None => off("Off"),
        Some(st) => reach_state(st),
    };
    rows.push(row("other processes", policy::reach::RULE, None, reach, none()));
    // R-035's, from what guardd-linux says of its setting.
    let input = match st {
        None => off("Off"),
        Some(st) => input_state(st),
    };
    rows.push(row("screen, keyboard and sound", control::protocol::INPUT_RULE, None, input, none()));
    // R-036's, from what guardd-linux says of the volumes it marked.
    let volumes = match st {
        None => off("Off"),
        Some(st) => volumes_state(st),
    };
    rows.push(row("removable disks and shares", control::protocol::VOLUME_RULE, None, volumes, none()));
    // R-027's sockets, from the setting guardd-linux says.
    let root_sockets = match st {
        None => off("Off"),
        Some(st) => root_sockets_state(st),
    };
    rows.push(row("sockets as good as root", policy::privilege::RULE, None, root_sockets, none()));
    // R-008's programs beyond the open, from the settings guardd-linux says.
    let guard_programs = match st {
        None => off("Off"),
        Some(st) => guard_state(st),
    };
    rows.push(row("Guard itself, beyond opens", policy::tamper::RULE, None, guard_programs, none()));
    // R-038's, from the setting guardd-linux runs with and its marks.
    let lookalike = match st {
        None => off("Off"),
        Some(st) => path_lookalike_state(st),
    };
    rows.push(row("a fake guard on the PATH", policy::lookalike::RULE, None, lookalike, none()));
    // R-045's, from the setting guardd-linux says it runs under.
    let disguise = match st {
        None => off("Off"),
        Some(st) => disguise_state(st),
    };
    rows.push(row("disguised names and programs", policy::disguise::RULE, None, disguise, none()));
    // R-046's, from the settings guardd-linux says.
    let evade = match st {
        None => off("Off"),
        Some(st) => evade_state(st),
    };
    rows.push(row("hidden runs and attributes", policy::evade::RULE, None, evade, none()));
    // R-047's, from the setting guardd-linux says and whether its program loaded.
    let modules = match st {
        None => off("Off"),
        Some(st) => modules_state(st),
    };
    rows.push(row("modules the kernel loads", policy::modules::RULE, None, modules, none()));
    // R-044's kernel half, from the setting guardd-linux says.
    let traced = match st {
        None => off("Off"),
        Some(st) => trace_state(st),
    };
    rows.push(row("changes to records of what happened", policy::guardfs::TRACE_RULE, None, traced, none()));
    // R-100's, from what guardd-linux says of its history setting.
    let records = match st {
        None => off("Off"),
        Some(st) => records_state(st),
    };
    rows.push(row("mail stores and history", policy::records::RULE, None, records, none()));
    // R-103's, from the setting guardd-linux says.
    let tools = match st {
        None => off("Off"),
        Some(st) => tools_state(st),
    };
    rows.push(row("programs a session runs", control::protocol::TOOLS_RULE, None, tools, none()));
    // R-102's, from the settings guardd-linux says and whether its program loaded.
    let devices = match st {
        None => off("Off"),
        Some(st) => devices_state(st),
    };
    rows.push(row("devices a session opens", control::protocol::DEVICE_RULE, None, devices, none()));
    rows.push(row(
        "closed folders",
        policy::CLOSED.rule,
        None,
        (State::None, "In CI jobs only: no folder is closed on a developer's machine".to_owned()),
        none(),
    ));
    let counts = Counts {
        enforced: rows.iter().filter(|r| r.read_state == State::Enforced).count(),
        gaps: rows.iter().filter(|r| r.use_state == State::Bypassable).count(),
    };

    let mut agents: Vec<AgentLine> = match st {
        Some(st) => st.roots.iter().map(|r| AgentLine { recognised: Some(true), text: crate::coverage::describe_root(r) }).collect(),
        None => vec![AgentLine { recognised: None, text: "none: Guard is not running".to_owned() }],
    };
    agents.push(AgentLine {
        recognised: Some(false),
        text: "Amp, Goose, and an agent built into an editor itself: \
               guardd-linux names no root for them by default, so their sessions are not guarded. guard status names those found here"
            .to_owned(),
    });
    agents.push(AgentLine { recognised: None, text: "Agents started from an IDE or a desktop app have not been tested on Linux.".to_owned() });

    let mut notes = Vec::new();
    let field = |name: &str| {
        os_release?.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix('=')).map(|v| v.trim().trim_matches('"').to_owned())
    };
    let pretty = field("PRETTY_NAME").unwrap_or_else(|| "This distribution".to_owned());
    notes.push(match (field("ID").as_deref(), field("VERSION_ID").as_deref()) {
        (Some("ubuntu"), Some("24.04")) => Note { ok: Some(true), text: format!("{pretty}: Ubuntu 24.04 is the distribution Guard on Linux is tested on.") },
        _ => Note { ok: Some(false), text: format!("{pretty} has not been tested with Guard: Guard on Linux is tested on Ubuntu 24.04 alone.") },
    });
    let choice = setup_conf.and_then(|t| t.lines().find_map(|l| l.strip_prefix("bind_tools=")).map(str::trim));
    notes.push(match choice {
        Some("yes") => Note { ok: Some(true), text: "--bind-tools is on, so the machine is set for tools to bind: guard status says which do.".to_owned() },
        Some("no") => Note {
            ok: Some(false),
            text: "--bind-tools is off, as by default: on Ubuntu's own settings no tool binds, so each credential is refused to its own \
                   tool too."
                .to_owned(),
        },
        _ => Note { ok: Some(false), text: "No --bind-tools choice is recorded: Guard's installer did not install this guardd-linux.".to_owned() },
    });
    notes.extend(crate::coverage::hook_notes(claude_hook, codex, st));
    // The roots for code from outside, as guard status says them; a gap where
    // listeners are marked by the listing alone, the last listing that marks
    // was not whole, or part of the kind does not run; and where the content
    // switch is on but a handler is left out, no handler marks, or the sockets
    // as good as root are not refused.
    if let Some(st) = st {
        let gap = st.linux.as_ref().and_then(|l| l.footholds.as_deref()).is_some_and(|h| {
            let exposed = h.exposed != "off" && (!h.at_listen || h.marking_not_whole || !h.not_running.is_empty());
            let content = !matches!(h.content.as_str(), "off" | "") && (h.handlers.is_empty() || !h.content_not.is_empty());
            exposed || content
        });
        notes.push(Note { ok: Some(!gap), text: footholds_line(st) });
    }

    let root_gap = root_sockets_gap(st);
    let self_gap = self_protection_gap(st);
    let check = |name: &str, ok: bool, text: String| Health { name: name.to_owned(), ok, text };
    let health = match st {
        Some(st) => vec![
            check("Guard running", true, format!("guardd-linux answers, pid {}.", st.pid)),
            if st.mode == "enforce" {
                check("Enforcing", true, "It refuses what the rules refuse.".to_owned())
            } else {
                check("Enforcing", false, "It only observes: it records what it would refuse, and refuses nothing.".to_owned())
            },
            check(
                "Self-protection",
                st.self_protection,
                self_protection_line(st).trim_start_matches("Self-protection: ").to_owned(),
            ),
            check("Rule set", true, format!("guardd-linux {}, run {}.", st.version, st.run)),
        ],
        None => vec![check(
            "Guard running",
            false,
            "guardd-linux is not answering. sudo systemctl status guardd-linux says why.".to_owned(),
        )],
    };

    View {
        running: st.is_some(),
        headline,
        rows,
        explain: "Read: whether an agent session or a package's install or build script may open the file. Use: whether it may \
                  still have something act with the credential without reading it: the credential's own tool, while it binds by \
                  its file, or your SSH agent. Closing a bypassable use needs a credential broker, which Guard does not have yet."
            .to_owned(),
        agents,
        notes,
        gaps: LINUX_GAPS
            .iter()
            .map(|g| {
                if g.starts_with("Guard itself (R-008)") && sp.guard_files && sp.privilege {
                    self_gap.as_str()
                } else if g.starts_with("Sockets as good as root (R-027)") {
                    root_gap.as_str()
                } else if g.starts_with("SSH agents (R-007)") && agent_on {
                    AGENT_GAP
                } else if g.starts_with("What install and build scripts read (R-022)") && st.is_some_and(|s| s.mode == "enforce" && !reads_not_loaded(s) && s.linux.as_ref().is_some_and(|l| l.outside.is_some())) {
                    READS_GAP
                } else {
                    g
                }
                .to_owned()
            })
            .chain(path_lookalike_gaps(st))
            .chain(st.filter(|s| moves_not_loaded(s)).map(|_| MOVES_GAP.to_owned()))
            .collect(),
        counts,
        health,
        listening: listening_line(st, time::now_unix()),
    }
}

/// The coverage line for what listens to the network, from
/// `guardd-linux`'s summary of its last listing, which it makes only when
/// `guard exposure` asks.
pub fn listening_line(st: Option<&Status>, now_unix: u64) -> String {
    match st {
        None => "Not listed: guardd-linux is not running.".to_owned(),
        Some(st) => match &st.listing {
            None => "Not listed since guardd-linux started. guard exposure lists what listens beyond loopback.".to_owned(),
            Some(sum) if sum.whole => crate::coverage::listing_said(sum, now_unix),
            // Not whole, for whatever reason the listing gives, which
            // guard exposure says.
            Some(sum) => {
                let n = |count: usize, one: &str, many: &str| format!("{count} {}", if count == 1 { one } else { many });
                format!(
                    "The last listing, {} ago, found {} beyond loopback and {} on loopback, though it was not whole. guard exposure lists them and says why.",
                    time::duration_words(now_unix.saturating_sub(sum.listed_unix)),
                    n(sum.exposed, "listener", "listeners"),
                    n(sum.loopback_risky, "risky listener", "risky listeners"),
                )
            }
        },
    }
}

/// R-045's row: it tells and never refuses, so it is shown as told, with
/// what it leaves out; off, or from a daemon that does not say, as that.
fn disguise_state(st: &Status) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    let rule = policy::disguise::RULE;
    match st.linux.as_ref().and_then(|l| l.disguise.as_deref()).map(|d| d.setting.as_str()) {
        Some("told") => (
            State::Bypassable,
            format!(
                "Told, not refused ({rule}): a name a session makes or writes that reverses or hides a character, ends in a space or is a dot name in a \
                 shared temporary folder; a name or program made outside every session is not judged"
            ),
        ),
        Some("off") => (State::Off, format!("Off ({rule}): --disguise off, so no disguised name or program is told")),
        _ => (State::Unknown, "Not reported by this guardd-linux".to_owned()),
    }
}

/// The rules Guard's BPF programs serve that have a row of their own.
const OUTSIDE_RULES: [&str; 3] = [policy::outside::TERMINAL_RULE, policy::outside::LAUNCHD_RULE, policy::outside::OTHER_APP_RULE];

/// A row enforced under `rule`.
fn enforced(rule: &str) -> (crate::coverage::State, String) {
    (crate::coverage::State::Enforced, format!("Enforced ({rule})"))
}

/// A row observed only under `rule`, in observe mode.
fn observed(rule: &str) -> (crate::coverage::State, String) {
    (crate::coverage::State::Observe, format!("Observe only ({rule}): logged, not refused"))
}

/// A row for what `guardd-linux` does not say, as one older than this
/// `guard` does not: not known, never enforced.
fn not_known(rule: &str, what: &str) -> (crate::coverage::State, String) {
    (crate::coverage::State::Unknown, format!("Not known ({rule}): this guardd-linux does not say {what}; it may be older than the guard command"))
}

/// The paths not marked yet, because they lie on a share, as a row says them:
/// the first few, with how many more.
fn unmarked_said(unmarked: &[String]) -> String {
    const SHOWN: usize = 3;
    match unmarked.len().checked_sub(SHOWN) {
        Some(more) if more > 0 => format!("{}, and {more} more", unmarked[..SHOWN].join("; ")),
        _ => unmarked.join("; "),
    }
}

/// R-013's row, from the marks `guardd-linux` placed: only file system
/// marks show it a session's write of a place that runs code later, and only
/// its notification group a rename or link into one.
fn persist_state(st: &Status) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    let rule = policy::persist::RULE;
    let Some(l) = &st.linux else {
        return not_known(rule, "which marks it placed");
    };
    match l.marks.as_deref() {
        Some(MARKS_FILESYSTEM) if st.mode != "enforce" => observed(rule),
        Some(MARKS_FILESYSTEM) if !l.notifications => (
            State::Bypassable,
            format!(
                "Enforced in part ({rule}): at the open alone, since guardd-linux holds no notification group, so a rename or link \
                 into a place is not seen"
            ),
        ),
        Some(MARKS_FILESYSTEM) => enforced(rule),
        Some(MARKS_INODES) => (State::Off, format!("Off ({rule}): no write of a place that runs code later is seen, as under --marks inodes")),
        _ => not_known(rule, "which marks it placed"),
    }
}

/// R-038's row, from the setting `guardd-linux` runs with and the marks it
/// placed: as R-013's, only file system marks show it a session's open for
/// writing, and only its notification group a rename or link of the name.
fn path_lookalike_state(st: &Status) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    let rule = policy::lookalike::RULE;
    let Some(setting) = st.path_lookalike.as_deref().map(|p| p.setting.as_str()) else {
        return (State::Unknown, "Not reported by this guardd-linux".to_owned());
    };
    let Some(l) = &st.linux else {
        return not_known(rule, "which marks it placed");
    };
    match (setting, l.marks.as_deref()) {
        ("off", _) => (State::Off, format!("Off ({rule}): guardd-linux is set not to judge it; R-013 alone judges a program put on the PATH")),
        (_, Some(MARKS_INODES)) => (State::Off, format!("Off ({rule}): no write of a place that runs code later is seen, as under --marks inodes")),
        (_, Some(MARKS_FILESYSTEM)) if st.mode != "enforce" => observed(rule),
        ("told", Some(MARKS_FILESYSTEM)) => (
            State::Bypassable,
            format!("Told, not refused ({rule}): a file named like one of Guard's commands put in a folder on the PATH is let through and told, where R-013 does not refuse it"),
        ),
        (_, Some(MARKS_FILESYSTEM)) if !l.notifications => (
            State::Bypassable,
            format!(
                "Enforced in part ({rule}): an open for writing of a file named like one of Guard's commands in a folder on the PATH is refused to a session of any kind, but \
                 guardd-linux holds no notification group, so a rename or link of the name into one is not seen"
            ),
        ),
        (_, Some(MARKS_FILESYSTEM)) => (
            State::Enforced,
            format!(
                "Enforced ({rule}): an open for writing of a file named like one of Guard's commands in a folder on the PATH is refused to a session of any kind, and a file \
                 renamed or linked there is held, or a link removed, once made"
            ),
        ),
        _ => not_known(rule, "which marks it placed"),
    }
}

/// What R-038 leaves on Linux: the folders on the PATH it does not cover,
/// that a rename or link is seen only after it is made, and what is not
/// judged. None while it is off.
fn path_lookalike_gaps(st: Option<&Status>) -> Vec<String> {
    if !st.and_then(|s| s.path_lookalike.as_deref()).map(|p| p.setting.as_str()).is_some_and(|s| s != "off") {
        return Vec::new();
    }
    vec![
        "A fake guard on the PATH (R-038): only the folders on the PATH that R-013 names are covered, /usr/local/bin and /usr/local/sbin, ~/bin, ~/.local/bin, \
         ~/.cargo/bin, ~/go/bin, ~/.bun/bin, ~/.deno/bin and ~/.npm-global/bin, and the programs' folders of nvm and fnm. A version manager's other folder of shims, \
         Linuxbrew's /home/linuxbrew/.linuxbrew/bin and a language's own per-user bin folder are not covered, since Guard reads no shell's PATH; which of them is \
         on yours is unverified."
            .to_owned(),
        "A fake guard on the PATH (R-038): fanotify refuses an open and not a rename or a link, so a name put by a rename or a link is seen after it is made. A file \
         renamed or linked into place is held, so that every open and run of it is refused to every process, yours too, and a link is removed; whether your shell then \
         tries the next folder on the PATH or stops is unverified. A file already there that is moved away or removed, and anything put there outside every session, \
         are not judged. Refusing the rename or the link in the kernel would take a BPF program of Guard's own on the kernel's checks of a rename, a link, a symbolic \
         link and a create, judging the name the kernel keeps against the table of names for the folders on the PATH; it is not built."
            .to_owned(),
    ]
}

/// R-044's row, from the setting `guardd-linux` says and the marks it placed:
/// off where the setting is, or where inode marks see no open at all; told,
/// not refused, under told; enforced where an open is refused and a
/// removal told, in part without the notification group that tells it.
fn traces_state(st: &Status) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    let rule = policy::traces::RULE;
    let Some(l) = &st.linux else {
        return not_known(rule, "whether it is on");
    };
    match (l.traces, l.marks.as_deref()) {
        (Some(Traces::Off), _) => (
            State::Off,
            format!("Off ({rule}): a session's write of a record of what happened, a history, a log or a mail store, is not refused, nor its removal told; --traces refused turns it on"),
        ),
        (Some(Traces::Told | Traces::Refused), Some(MARKS_INODES)) => {
            (State::Off, format!("Off ({rule}): no open of a record of what happened is seen, as under --marks inodes"))
        }
        (Some(Traces::Told), Some(MARKS_FILESYSTEM)) => (
            State::Bypassable,
            format!(
                "Told, not refused ({rule}): a session's write of a record of what happened is let through and told, and its removal is told{}; --traces refused refuses the write",
                if l.notifications { "" } else { ", but only where guardd-linux holds a notification group, which it does not" }
            ),
        ),
        (Some(Traces::Refused), Some(MARKS_FILESYSTEM)) if st.mode != "enforce" => observed(rule),
        (Some(Traces::Refused), Some(MARKS_FILESYSTEM)) if !l.notifications => (
            State::Bypassable,
            format!(
                "Enforced in part ({rule}): a session's write of a record of what happened is refused at the open, but its removal is not told, since guardd-linux holds no notification group"
            ),
        ),
        (Some(Traces::Refused), Some(MARKS_FILESYSTEM)) => enforced(rule),
        _ => not_known(rule, "whether it is on, or which marks it placed"),
    }
}

/// R-016's, R-017's or R-018's row, from what `guardd-linux` says Guard's
/// BPF programs hold: enforced where the groups the rule needs loaded and
/// the session bus is refused; in part where only some did, saying what is
/// left; off, with why, where none did.
fn outside_state(st: &Status, rule: &str) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    use policy::outside::{LAUNCHD_RULE, OTHER_APP_RULE, TERMINAL_RULE};
    let Some(o) = st.linux.as_ref().and_then(|l| l.outside.as_deref()) else {
        return not_known(rule, "whether Guard's BPF programs are loaded");
    };
    if !o.loaded(OUTSIDE_CORE) {
        return match o.not_loaded.as_str() {
            "" => (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded")),
            why => (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded: {why}")),
        };
    }
    if st.mode != "enforce" {
        return observed(rule);
    }
    let (bus, places) = (o.bus_refused() || rule == TERMINAL_RULE, o.loaded(OUTSIDE_PLACES));
    if rule == OTHER_APP_RULE && !bus && !places {
        return (
            State::Bypassable,
            format!(
                "Told, not refused ({rule}): the session bus's other services can still be asked to act for a session, and another \
                 program's socket made outside it removed or renamed, since the place programs are not loaded"
            ),
        );
    }
    let mut left: Vec<String> = Vec::new();
    if !bus && rule == LAUNCHD_RULE {
        left.push("the session bus is told, not refused, so the user manager can still be asked through it to start a program".into());
    } else if !bus {
        left.push("the session bus is told, not refused, so its other services can still be asked to act for a session".into());
    }
    if !places {
        let whose = match rule {
            TERMINAL_RULE => "the socket of a multiplexer's or an editor's server",
            LAUNCHD_RULE => "the user manager's or the bus's socket",
            _ => "another program's socket made outside the session",
        };
        left.push(format!("{whose} can be removed or renamed, since the place programs are not loaded"));
    } else if !o.kept_before {
        left.push("a socket bound before guardd-linux started can be removed or renamed".into());
    }
    // The user manager's own private socket and bus path, and, with the
    // exposed or the content switch on, a rootless Docker's or Podman's
    // API socket, told by name but promoted to refused under this same
    // rule by `root_flagged`, are among the names map's entries, read
    // for a direct connect by the core group's own program and, for one
    // already connected but only handed to a session rather than
    // connected by it, by the received group's: with the received group
    // not loaded, that second route is unjudged, the core group's own
    // direct-connect check standing alone (R-016's and R-018's rows rest
    // on no entry of that map, so neither needs this).
    if rule == LAUNCHD_RULE && !o.loaded(OUTSIDE_RECEIVED) {
        left.push(
            "a socket already connected to the user manager's private socket or its bus, or, with the exposed or the \
             content switch on, a rootless Docker's or Podman's API socket, handed to a session rather than connected \
             by it, is not judged, since the received group is not loaded"
                .into(),
        );
    } else if rule == LAUNCHD_RULE && o.unixrecvd_full > 0 {
        // The received group's own route rests on `unixrecvd`, a bounded
        // map: once it fills, the mark the names map's own lookup needs to
        // re-check a socket connected only after its hand-over cannot be
        // made at all, so that same route goes unjudged for every
        // session, not only the one that filled it, until some of its
        // marks are freed.
        left.push(format!(
            "that same route's own re-check has already gone without catching a socket it should, since unixrecvd, its mark map, has \
             filled {} times since the start",
            o.unixrecvd_full
        ));
    }
    // The groups whose programs the rule rests on: a multiplexer's server
    // is reached by its socket alone, so not through the bus; R-018 reads
    // no entry of the names map, so the received group is not one of its
    // own either.
    let rests_on: &[&str] = match rule {
        TERMINAL_RULE => &[OUTSIDE_CORE, OUTSIDE_PLACES],
        LAUNCHD_RULE => &[OUTSIDE_CORE, OUTSIDE_BUS_PROXY, OUTSIDE_PLACES, OUTSIDE_RECEIVED],
        _ => &[OUTSIDE_CORE, OUTSIDE_BUS_PROXY, OUTSIDE_PLACES],
    };
    if let Some(s) = skips_part(o, rests_on) {
        left.push(s);
    }
    if left.is_empty() {
        return enforced(rule);
    }
    (State::Bypassable, format!("Enforced in part ({rule}): {}", left.join("; ")))
}

/// R-029's row: a session's reads of the environment and auxiliary vector
/// of a process outside it through `/proc` are refused where Guard's BPF
/// program for them is loaded, but never whole while Guard refuses no
/// session a raise of another process's core limit nor a signal that makes
/// it dump, so it is in part, naming each residual ([`environ_residuals`]);
/// off, with why, where it is not loaded; observed in observe mode; not known
/// from an older daemon.
fn environ_state(st: &Status) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    let rule = policy::environ::RULE;
    let Some(l) = &st.linux else {
        return not_known(rule, "whether Guard's BPF programs are loaded");
    };
    let Some(o) = l.outside.as_deref() else {
        return not_known(rule, "whether Guard's BPF programs are loaded");
    };
    if !o.loaded(OUTSIDE_CORE) {
        return match o.not_loaded.as_str() {
            "" => (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded")),
            why => (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded: {why}")),
        };
    }
    if !o.loaded(OUTSIDE_PROC) {
        return (State::Off, format!("Off ({rule}): Guard's BPF program for it is not loaded, and guardd-linux's log says why"));
    }
    if st.mode != "enforce" {
        return observed(rule);
    }
    (State::Bypassable, format!("Enforced in part ({rule}): {}", environ_residuals(l, o).join("; ")))
}

/// What R-029 leaves where its program runs: the attach family, which Yama
/// alone judges until Guard's own program for it is built, by the scope it
/// is at (at 1 and 2 `ns_capable` in the target's user namespace lets the
/// account's own namespaces' processes through, `security/yama/yama_lsm.c`
/// and `security/commoncap.c`, Linux 6.8; only 3 refuses every attach); the
/// dump route, by where dumps go, since the account may raise another of its
/// processes' core limit up to its hard limit and signal it to dump
/// (`check_prlimit_permission` in `kernel/sys.c`) and Guard refuses neither;
/// a script's root not yet moved; and a skip of the program.
fn environ_residuals(l: &LinuxStatus, o: &control::protocol::LinuxOutside) -> Vec<String> {
    let mut left: Vec<String> = Vec::new();
    // The attach family is Yama's alone unless Guard's own program for it
    // refuses (R-033); an older daemon, which says nothing of one, has none.
    let (signals, attach_program) = (reach_signals(o), reach_attach(o));
    let attach = match attach_program {
        Program::Refused => None,
        Program::Told => Some("ptrace, /proc/PID/mem, process_vm_readv and pidfd_getfd are Yama's to refuse, as Guard's own program for them only tells"),
        Program::Off | Program::NotLoaded => Some("ptrace, /proc/PID/mem, process_vm_readv and pidfd_getfd are Yama's to refuse until Guard's own program for them runs, which guardd-linux --attach turns on"),
        Program::NotSaid => Some("ptrace, /proc/PID/mem, process_vm_readv and pidfd_getfd are Yama's to refuse until Guard's own program for them is built"),
    };
    if let Some(attach) = attach {
        match l.ptrace_scope.as_deref() {
            Some("3") => {}
            Some("2") => left.push(format!(
                "{attach}, and at ptrace_scope 2 Yama lets a session reach a process in a user namespace your account made, as a rootless container's, a Flatpak app's or a browser's sandbox; only 3 refuses every session"
            )),
            Some("1") => left.push(format!(
                "{attach}, and at ptrace_scope 1 Yama lets a session reach a process that named any tracer or one in a user namespace your account made; only 3 refuses every session"
            )),
            Some(scope) => left.push(format!("{attach}, and at ptrace_scope {scope} Yama refuses a session none of them")),
            None => left.push(format!("{attach}, and its ptrace_scope could not be read")),
        }
    }
    // The dump route: a session raises another process's core limit and
    // signals it to dump, which Guard's signal program refuses where it
    // refuses (R-033) and otherwise at most tells; and a session can have a
    // process dump with no signal that program sees, by a lowered CPU or
    // file-size limit or a signal routed through a file's owner, which stay
    // whatever the program is set to. So the route is named under every
    // setting.
    let unseen = policy::reach::DUMP_UNSEEN;
    match l.core_pattern.as_deref() {
        Some(p) if p.starts_with('|') => {
            let program = p[1..].split_whitespace().next().unwrap_or("a program");
            let what = if program == "/usr/share/apport/apport" {
                "which writes a dump, its process's environment in it, where your account can read it; --bind-tools stops apport, but a dump then goes to a file your account reads, which a session can still have a process of yours make"
            } else {
                "which may keep a dump, its process's environment in it, where your account can read it; --bind-tools changes apport's alone"
            };
            let signal = match signals {
                Program::Refused => "a session may signal a process of yours to dump, which Guard's signal program refuses, but can still make one dump with no such signal",
                Program::Told => "a session may signal a process of yours to dump, which Guard tells but does not refuse, and can make one dump with no such signal",
                _ => "a session may signal a process of yours to dump, which Guard does not refuse, and can make one dump with no such signal",
            };
            left.push(format!("core dumps are piped to {program}, which is given one whatever a core limit says, and {signal}, {unseen}; {program} {what}"));
        }
        Some(_) => {
            let signal = match signals {
                Program::Refused => "a session may raise the core limit of a process of yours up to its hard limit, which Guard does not refuse, and Guard's signal program refuses its signal to dump, but it can still make one dump with no such signal",
                Program::Told => "a session may raise the core limit of a process of yours up to its hard limit and signal it to dump, neither of which Guard refuses, though it tells the signal, and it can make one dump with no such signal",
                _ => "a session may raise the core limit of a process of yours up to its hard limit and signal it to dump, neither of which Guard refuses, and it can make one dump with no such signal",
            };
            left.push(format!("core dumps are written to a file your account reads, and {signal}, {unseen}, so --bind-tools does not close this"));
        }
        None => left.push(format!("where core dumps go could not be read, and a session can make a process of yours dump with no signal Guard's program sees, {unseen}")),
    }
    left.push("a script's root not yet moved into its session, as one linked statically or any under --marks inodes, is judged by its parent's session until it is moved".into());
    if let Some(s) = skips_part(o, &[OUTSIDE_PROC]) {
        left.push(s);
    }
    left
}

/// `guard status`'s line on R-029, where Guard's BPF programs are loaded at
/// all: refused in part, with what is left; observed only; or not refused,
/// since its program is not loaded.
fn environ_line(st: &Status) -> Option<String> {
    let l = st.linux.as_ref()?;
    let o = l.outside.as_deref()?;
    if !o.loaded(OUTSIDE_CORE) {
        return None;
    }
    let head = "Other processes' environments (R-029):";
    Some(if !o.loaded(OUTSIDE_PROC) {
        format!("{head} NOT refused, since Guard's BPF program for them is not loaded; guardd-linux's log says why.")
    } else if st.mode != "enforce" {
        format!("{head} observed only: a session's read of one outside it through /proc is told, not refused.")
    } else {
        format!("{head} a session's read of one outside it through /proc is refused, but only in part: {}.", environ_residuals(l, o).join("; "))
    })
}

/// How one of R-033's two programs stands, from the setting `guardd-linux`
/// says and whether its group loaded: not said by an older daemon, off,
/// asked for but not loaded, told, or refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Program {
    NotSaid,
    Off,
    NotLoaded,
    Told,
    Refused,
}

fn reach_program(o: &control::protocol::LinuxOutside, setting: &str, group: &str) -> Program {
    match setting {
        REACH_OFF => Program::Off,
        REACH_TOLD | REACH_REFUSED if !o.loaded(group) => Program::NotLoaded,
        REACH_TOLD => Program::Told,
        REACH_REFUSED => Program::Refused,
        _ => Program::NotSaid,
    }
}

/// R-008's program for Guard's own files and its program for a signal to one
/// of Guard's own programs: how each stands.
fn guard_files_program(o: &control::protocol::LinuxOutside) -> Program {
    reach_program(o, &o.guard_files, OUTSIDE_GUARD)
}

fn guard_signals_program(o: &control::protocol::LinuxOutside) -> Program {
    reach_program(o, &o.guard_signals, OUTSIDE_GUARD_SIGNALS)
}

/// What R-008's programs beyond the open do where guardd-linux is set as it
/// says, in words that follow "a session's": the files' program, the signal
/// program, then what neither judges. `observe` says what a program that
/// refuses would do.
fn guard_items(o: &control::protocol::LinuxOutside, observe: bool) -> Vec<String> {
    let files = "rename or removal of Guard's own files and folders and of the folders above them, and its change of their mode, owner or size";
    let signal = "signal, any but 0, to one of Guard's own programs";
    let say = |program: Program, what: &str, flag: &str| match (program, observe) {
        (Program::Refused, false) => format!("{what} is refused, a session started as root's too"),
        (Program::Refused, true) => format!("{what} would be refused, and is let through and told"),
        (Program::Told, _) => format!("{what} is let through and told, not refused"),
        (Program::Off, _) => format!("{what} is not judged, since Guard's BPF programs for it are off, as by default; guardd-linux's {flag} turns them on"),
        (Program::NotLoaded, _) => format!("{what} is NOT judged, since Guard's BPF programs for it are not loaded, and guardd-linux's log says why"),
        (Program::NotSaid, _) => format!("{what} is not judged by an older guardd-linux"),
    };
    let mut items = vec![say(guard_files_program(o), files, "--guard-files"), say(guard_signals_program(o), signal, "--guard-signals")];
    items.push("a change of times alone, a signal 0 and a process's signal to itself are never refused".into());
    items.push("a file made in Guard's folders, or one that replaces another, is judged from the next survey, five seconds on".into());
    items.push("a hard link of one of Guard's files, a mount over its folders and the unloading of its programs are not judged by these programs".into());
    items.push("what runs outside every session, you among it, is never refused or told, so you can still upgrade and remove Guard".into());
    if let Some(s) = skips_part(o, &[OUTSIDE_GUARD, OUTSIDE_GUARD_SIGNALS]) {
        items.push(s);
    }
    items
}

/// The row for R-008's programs beyond the open: a session's rename, removal,
/// change of mode, owner or size of Guard's own files, and its signal to its
/// programs, each by its own setting, which is told or refused, or off: never
/// whole, so enforced in part where either refuses and told where neither
/// does; off, with why, where neither is loaded, as by default; observed in
/// observe mode; not known from an older daemon.
fn guard_state(st: &Status) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    let rule = policy::tamper::RULE;
    let Some(o) = st.linux.as_ref().and_then(|l| l.outside.as_deref()) else {
        return not_known(rule, "whether Guard's BPF programs are loaded");
    };
    if !o.loaded(OUTSIDE_CORE) {
        return match o.not_loaded.as_str() {
            "" => (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded")),
            why => (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded: {why}")),
        };
    }
    let (files, signals) = (guard_files_program(o), guard_signals_program(o));
    if files == Program::NotSaid && signals == Program::NotSaid {
        return not_known(rule, "whether its programs for Guard's own files and programs run");
    }
    let running = |p: Program| matches!(p, Program::Told | Program::Refused);
    if !running(files) && !running(signals) {
        return (
            State::Off,
            format!("Off ({rule}): neither Guard's BPF programs for a session's change of its own files nor its program for a signal to its programs is loaded: {}", guard_items(o, false)[..2].join("; ")),
        );
    }
    if st.mode != "enforce" {
        return observed(rule);
    }
    let head = if files == Program::Refused || signals == Program::Refused { "Enforced in part" } else { "Told, not refused" };
    (State::Bypassable, format!("{head} ({rule}): a session's {}", guard_items(o, false).join("; ")))
}

/// `guard status`'s line on R-008's programs beyond the open: what each does
/// and what is left; observed only in observe mode; none where Guard's BPF
/// programs are not loaded at all, which the line on starts outside the
/// session says.
fn guard_line(st: &Status) -> Option<String> {
    let l = st.linux.as_ref()?;
    let o = l.outside.as_deref()?;
    if !o.loaded(OUTSIDE_CORE) {
        return None;
    }
    let head = "Guard's own files and programs beyond opens (R-008):";
    if o.guard_files.is_empty() && o.guard_signals.is_empty() {
        return Some(format!("{head} this guardd-linux does not say whether its programs run; it may be older than the guard command."));
    }
    let observe = st.mode != "enforce";
    let items = guard_items(o, observe);
    Some(if observe {
        format!("{head} observed only, so nothing is refused: a session's {}.", items.join("; "))
    } else {
        format!("{head} a session's {}.", items.join("; "))
    })
}

/// R-046's two programs: how each stands. The program for a hidden attribute
/// is told or off, never refused.
fn exec_by_fd_program(o: &control::protocol::LinuxOutside) -> Program {
    reach_program(o, &o.exec_by_fd, OUTSIDE_EVADE)
}

fn hidden_attributes_program(o: &control::protocol::LinuxOutside) -> Program {
    reach_program(o, &o.hidden_attributes, OUTSIDE_EVADE)
}

/// What R-046 does where guardd-linux is set as it says, in words that follow
/// "a session's": the program for a run, the program for an attribute, then
/// what they leave. `observe` says what a program that refuses would do.
fn evade_items(o: &control::protocol::LinuxOutside, observe: bool) -> Vec<String> {
    let run = "run of a program from an open file, by /dev/fd/N or /proc/self/fd/N";
    let attribute = "set of a user. file attribute of 256 bytes or more";
    let mut items = vec![
        match (exec_by_fd_program(o), observe) {
            (Program::Refused, false) => format!("{run} is refused"),
            (Program::Refused, true) => format!("{run} would be refused, and is let through and told"),
            (Program::Told, _) => format!("{run} is let through and told, not refused"),
            (Program::Off, _) => format!("{run} is not judged, since Guard's BPF program for it is off, as by default; guardd-linux's --exec-by-fd turns it on"),
            (Program::NotLoaded, _) => format!("{run} is NOT judged, since Guard's BPF program for it is not loaded, and guardd-linux's log says why"),
            (Program::NotSaid, _) => format!("{run} is not judged by an older guardd-linux"),
        },
        match hidden_attributes_program(o) {
            Program::Told | Program::Refused => format!("{attribute} is let through and told, never refused"),
            Program::Off => format!("{attribute} is not judged, since Guard's BPF program for it is off, as by default; guardd-linux's --hidden-attributes told turns it on"),
            Program::NotLoaded => format!("{attribute} is NOT judged, since Guard's BPF program for it is not loaded, and guardd-linux's log says why"),
            Program::NotSaid => format!("{attribute} is not judged by an older guardd-linux"),
        },
    ];
    items.push(policy::evade::EXEC_FD_LIMITS.to_owned());
    items.push(policy::evade::XATTR_LIMITS.to_owned());
    items.push("what runs outside every session, you among it, is never refused or told".into());
    if let Some(s) = skips_part(o, &[OUTSIDE_EVADE]) {
        items.push(s);
    }
    items
}

/// R-046's row: a session's run of a program from an open file told or
/// refused by `--exec-by-fd`, and its set of a large attribute told by
/// `--hidden-attributes`: never whole, so enforced in part where the first
/// refuses and told where either tells; off, with why, where both are off, as
/// by default, or not loaded; observed in observe mode; not known from an
/// older daemon.
fn evade_state(st: &Status) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    let rule = policy::evade::RULE;
    let Some(o) = st.linux.as_ref().and_then(|l| l.outside.as_deref()) else {
        return not_known(rule, "whether Guard's BPF programs are loaded");
    };
    if !o.loaded(OUTSIDE_CORE) {
        return match o.not_loaded.as_str() {
            "" => (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded")),
            why => (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded: {why}")),
        };
    }
    let (exec, attr) = (exec_by_fd_program(o), hidden_attributes_program(o));
    if exec == Program::NotSaid && attr == Program::NotSaid {
        return not_known(rule, "whether its programs for a run from an open file and a large attribute run");
    }
    let running = |p: Program| matches!(p, Program::Told | Program::Refused);
    if !running(exec) && !running(attr) {
        return (State::Off, format!("Off ({rule}): neither Guard's BPF program for a session's run of a program from an open file nor its program for a large attribute is loaded: a session's {}", evade_items(o, false)[..2].join("; ")));
    }
    if st.mode != "enforce" {
        return observed(rule);
    }
    let head = if exec == Program::Refused { "Enforced in part" } else { "Told, not refused" };
    (State::Bypassable, format!("{head} ({rule}): a session's {}", evade_items(o, false).join("; ")))
}

/// `guard status`'s line on R-046: what each program does and what is left;
/// observed only in observe mode; none where Guard's BPF programs are not
/// loaded at all, which the line on starts outside the session says.
fn evade_line(st: &Status) -> Option<String> {
    let l = st.linux.as_ref()?;
    let o = l.outside.as_deref()?;
    if !o.loaded(OUTSIDE_CORE) {
        return None;
    }
    let head = "Hidden runs and attributes (R-046):";
    if o.exec_by_fd.is_empty() && o.hidden_attributes.is_empty() {
        return Some(format!("{head} this guardd-linux does not say whether its programs run; it may be older than the guard command."));
    }
    let observe = st.mode != "enforce";
    let items = evade_items(o, observe);
    Some(if observe { format!("{head} observed only, so nothing is refused: a session's {}.", items.join("; ")) } else { format!("{head} a session's {}.", items.join("; ")) })
}

/// What R-047 judges.
const MODULES_JUDGED: &str = "a request that the kernel load a module, from a remote login, a listener's or content handler's child or a package script,";

/// What R-047's row and line say after how it is judged.
fn modules_left(o: &control::protocol::LinuxOutside) -> String {
    let skips = skips_part(o, &[control::protocol::OUTSIDE_MODULES]).map(|s| format!("; {s}")).unwrap_or_default();
    format!("a coding agent's session, and what runs outside every session, you among it, are never judged; {}{skips}", policy::modules::LIMITS)
}

/// R-047's row: a request by code from outside that the kernel load a module,
/// told, or refused and so enforced in part, by `--module-loads`; off, with
/// why, where it is off, as by default, or not loaded; observed in observe
/// mode; not known from an older daemon.
fn modules_state(st: &Status) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    let rule = policy::modules::RULE;
    let Some(o) = st.linux.as_ref().and_then(|l| l.outside.as_deref()) else {
        return not_known(rule, "how it judges a module the kernel loads");
    };
    match reach_program(o, &o.module_loads, control::protocol::OUTSIDE_MODULES) {
        Program::NotSaid => not_known(rule, "how it judges a module the kernel loads"),
        Program::Off => (State::Off, format!("Off ({rule}): Guard's BPF program for it is off, as by default, so {MODULES_JUDGED} is not judged; guardd-linux's --module-loads turns it on")),
        _ if !o.loaded(OUTSIDE_CORE) => match o.not_loaded.as_str() {
            "" => (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded")),
            why => (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded: {why}")),
        },
        Program::NotLoaded => (State::Off, format!("Off ({rule}): the kernel took no BPF program for it, so {MODULES_JUDGED} is not judged, and guardd-linux's log says why")),
        _ if st.mode != "enforce" => observed(rule),
        Program::Refused => (State::Bypassable, format!("Enforced in part ({rule}): {MODULES_JUDGED} is refused; {}", modules_left(o))),
        Program::Told => (State::Bypassable, format!("Told, not refused ({rule}): {MODULES_JUDGED} is let through and told; {}", modules_left(o))),
    }
}

/// `guard status`'s line on R-047; none from an older daemon, or where Guard's
/// BPF programs are not loaded at all, which another line says.
fn modules_line(st: &Status) -> Option<String> {
    let o = st.linux.as_ref()?.outside.as_deref()?;
    if !o.loaded(OUTSIDE_CORE) {
        return None;
    }
    let how = match reach_program(o, &o.module_loads, control::protocol::OUTSIDE_MODULES) {
        Program::NotSaid => return None,
        Program::Off => return Some(format!("Kernel modules (R-047): {MODULES_JUDGED} is not judged, since Guard's BPF program for it is off, as by default; guardd-linux's --module-loads turns it on.")),
        Program::NotLoaded => return Some(format!("Kernel modules (R-047): {MODULES_JUDGED} is NOT judged, since Guard's BPF program for it is not loaded, and guardd-linux's log says why.")),
        Program::Refused if st.mode != "enforce" => "would be refused, and in observe mode is let through and told",
        Program::Refused => "is refused",
        Program::Told => "is let through and told, not refused",
    };
    Some(format!("Kernel modules (R-047): {MODULES_JUDGED} {how}; {}.", modules_left(o)))
}

/// What Guard's programs do with a session's change to a record of what
/// happened, in words that follow "a session's": the setting's own, then what
/// they leave. `observe` says what a program that refuses would do.
fn trace_items(o: &control::protocol::LinuxOutside, observe: bool) -> Vec<String> {
    let what = "change to a record of what happened, its times named, as touch -d names them, or its mode, owner or size";
    let mut items = vec![match (reach_program(o, &o.trace_programs, OUTSIDE_GUARD), observe) {
        (Program::Refused, false) => format!("{what} is refused"),
        (Program::Refused, true) => format!("{what} would be refused, and is let through and told"),
        (Program::Told, _) => format!("{what} is let through and told, not refused"),
        (Program::Off, _) => format!("{what} is not judged, since Guard's BPF programs for it are off, as by default; guardd-linux's --trace-programs turns them on"),
        (Program::NotLoaded, _) => format!("{what} is NOT judged, since Guard's BPF programs for it are not loaded, and guardd-linux's log says why"),
        (Program::NotSaid, _) => format!("{what} is not judged by an older guardd-linux"),
    }];
    items.push("a plain touch, which names no time, is let through, and a rename or a removal of a record is not judged by these programs".into());
    items.push("the records are the shells' and tools' history files in each home and the system's logins and logs, found at the start and every five seconds, so a record made since is judged from the next pass, and a rotated copy is no record".into());
    items.push("what runs outside every session, you among it, is never refused or told".into());
    if let Some(s) = skips_part(o, &[OUTSIDE_GUARD]) {
        items.push(s);
    }
    items
}

/// The row for what Guard's programs do with a change to a record of what
/// happened: told where they tell, enforced in part where they refuse, never
/// whole; off, with why, where they are off, as by default, or not loaded;
/// observed in observe mode; not known from an older daemon.
fn trace_state(st: &Status) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    let rule = policy::guardfs::TRACE_RULE;
    let Some(o) = st.linux.as_ref().and_then(|l| l.outside.as_deref()) else {
        return not_known(rule, "whether Guard's BPF programs are loaded");
    };
    if !o.loaded(OUTSIDE_CORE) {
        return match o.not_loaded.as_str() {
            "" => (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded")),
            why => (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded: {why}")),
        };
    }
    let program = reach_program(o, &o.trace_programs, OUTSIDE_GUARD);
    if program == Program::NotSaid {
        return not_known(rule, "whether its programs for a change to a record of what happened run");
    }
    if !matches!(program, Program::Told | Program::Refused) {
        return (State::Off, format!("Off ({rule}): a session's {}", trace_items(o, false)[0]));
    }
    if st.mode != "enforce" {
        return observed(rule);
    }
    let head = if program == Program::Refused { "Enforced in part" } else { "Told, not refused" };
    (State::Bypassable, format!("{head} ({rule}): a session's {}", trace_items(o, false).join("; ")))
}

/// `guard status`'s line on them: what they do and what is left; observed only
/// in observe mode; none where Guard's BPF programs are not loaded at all.
fn trace_line(st: &Status) -> Option<String> {
    let l = st.linux.as_ref()?;
    let o = l.outside.as_deref()?;
    if !o.loaded(OUTSIDE_CORE) {
        return None;
    }
    let head = "Records of what happened, changed (R-044):";
    if o.trace_programs.is_empty() {
        return Some(format!("{head} this guardd-linux does not say whether its programs run; it may be older than the guard command."));
    }
    let observe = st.mode != "enforce";
    let items = trace_items(o, observe);
    Some(if observe { format!("{head} observed only, so nothing is refused: a session's {}.", items.join("; ")) } else { format!("{head} a session's {}.", items.join("; ")) })
}

/// R-008's gap on Linux, which says what the programs beyond the open leave
/// where guardd-linux says its settings, and what the default leaves where it
/// does not.
fn self_protection_gap(st: Option<&Status>) -> String {
    let o = st.and_then(|s| s.linux.as_ref()).and_then(|l| l.outside.as_deref());
    let (files, signals) = o.map_or((Program::NotSaid, Program::NotSaid), |o| (guard_files_program(o), guard_signals_program(o)));
    if !matches!(files, Program::Told | Program::Refused) && !matches!(signals, Program::Told | Program::Refused) {
        return SELF_PROTECTION_GAP.to_owned();
    }
    let seen = match files {
        Program::Refused => "a session's rename, removal and change of mode, owner or size of Guard's files and folders is refused (guardd-linux's --guard-files refused), a session started as root's too, but a hard link of one is not seen, and a file made since the last survey is judged from the next, five seconds on",
        Program::Told => "a session's rename, removal and change of mode, owner or size of Guard's files and folders is let through and told, not refused (guardd-linux's --guard-files told), and a hard link of one is not seen",
        _ => "a rename, removal or link of Guard's files by path is not seen",
    };
    let signal = match signals {
        Program::Refused => " A session's signal, any but 0, to one of Guard's own programs is refused (guardd-linux's --guard-signals refused).",
        Program::Told => " A session's signal, any but 0, to one of Guard's own programs is let through and told, not refused (guardd-linux's --guard-signals told).",
        _ => "",
    };
    format!(
        "Guard itself (R-008, R-027) is protected on Linux only against a session that is not root: a session started as root, as under sudo npm install -g, is not contained, but for what \
         Guard's programs refuse; {seen}; a mount over Guard's folders and the unloading of its programs are not judged; and a program started outside the session, as by the account's \
         own servers, is not judged as the session's.{signal}"
    )
}

/// The signal program's and the attach program's standing.
fn reach_signals(o: &control::protocol::LinuxOutside) -> Program {
    reach_program(o, &o.signals, OUTSIDE_SIGNALS)
}

fn reach_attach(o: &control::protocol::LinuxOutside) -> Program {
    reach_program(o, &o.attach, OUTSIDE_ATTACH)
}

/// What R-033 does where its programs are set as they are, in words that
/// follow "a session's": each of its two programs, then what neither does.
/// `observe` says what a program that refuses would do.
fn reach_items(l: &LinuxStatus, o: &control::protocol::LinuxOutside, observe: bool) -> Vec<String> {
    let mut items = Vec::new();
    let signal = "a session's signal that makes a process outside it dump its memory";
    items.push(match (reach_signals(o), observe) {
        (Program::Refused, false) => format!("{signal} is refused"),
        (Program::Refused, true) => format!("{signal} would be refused, and is let through and told"),
        (Program::Told, _) => format!("{signal} is let through and told, not refused"),
        (Program::Off, _) => format!("{signal} is not judged, since Guard's program for it is off, as by default"),
        (Program::NotLoaded, _) => format!("{signal} is NOT judged, since Guard's BPF program for it is not loaded, and guardd-linux's log says why"),
        (Program::NotSaid, _) => format!("{signal} is not judged by an older guardd-linux"),
    });
    let attach = format!("a session's attach to a process outside it, by {}", policy::reach::ATTACH_ROUTES);
    let scope = match l.ptrace_scope.as_deref() {
        Some("3") => ", which Yama refuses every session at ptrace_scope 3".to_owned(),
        Some(s @ ("1" | "2")) => format!(", which Yama at ptrace_scope {s} lets a session do to a process in a user namespace your account made, and at 1 to one that named any tracer"),
        Some(s) => format!(", which Yama refuses a session none of at ptrace_scope {s}"),
        None => ", and its ptrace_scope could not be read".to_owned(),
    };
    items.push(match (reach_attach(o), observe) {
        (Program::Refused, false) => format!("{attach} is refused"),
        (Program::Refused, true) => format!("{attach} would be refused, and is let through and told"),
        (Program::Told, _) => format!("{attach} is let through and told, not refused, so Yama alone refuses it{scope}"),
        (Program::Off, _) => format!("{attach} is Yama's to refuse alone, since Guard's program for it is off, as by default{scope}"),
        (Program::NotLoaded, _) => format!("{attach} is Yama's to refuse alone, since Guard's BPF program for it is not loaded, and guardd-linux's log says why{scope}"),
        (Program::NotSaid, _) => format!("{attach} is Yama's to refuse alone, as an older guardd-linux has no program for it{scope}"),
    });
    items.push("a signal other than the ten that make a process dump, SIGTERM and SIGKILL among them, is never refused".into());
    items.push(format!("a session can still make a process outside it dump with no signal Guard's signal program sees, {}", policy::reach::DUMP_UNSEEN));
    items.push("a raise of another process's core limit is not judged".into());
    let (signals, attach_program) = (reach_signals(o), reach_attach(o));
    // Told is judged by the same programs for every kind of session.
    if signals == Program::Told || attach_program == Program::Told {
        items.push("where a program is told it is told in every kind of session, the remote, content and exposed kinds' included".into());
    }
    // What refusing costs the developer, and a session's own process refused
    // in three cases, both to sessions alone.
    if signals == Program::Refused || attach_program == Program::Refused {
        items.push("a remote login is a session, so where a program refuses, a thread dump (kill -3), jstack, jcmd or gdb -p from an SSH login of a process outside that login is refused too".into());
        items.push(
            "a session can be refused its own process in three cases: a session's root not yet moved into it, whose session's cgroup exists already, signalling or attaching to a child it made before the move; a process whose first thread ended before the move, judged by that thread's cgroup; and a process whose cgroup the program does not find, past the 32 cgroup hierarchies it reads or moved at each of its four reads"
                .into(),
        );
    }
    if [signals, attach_program, guard_signals_program(o)].iter().any(|p| matches!(p, Program::Told | Program::Refused)) {
        items.push("a session's process whose cgroup the program does not find, past the 32 cgroup hierarchies it reads or moved at each of its four reads, is let through unless the daemon's own record names its session; guardd-linux's log counts both".into());
    }
    items.push("a script's root not yet moved into its session, as one linked statically or any under --marks inodes, is judged by its parent's session until it is moved".into());
    if let Some(s) = skips_part(o, &[OUTSIDE_SIGNALS, OUTSIDE_ATTACH]) {
        items.push(s);
    }
    items
}

/// R-033's row: a session's dumping signal to a process outside it and its
/// attach to one, each by its own program, which is told or refused, or off:
/// never whole while a raise of a core limit is not judged, so enforced in
/// part where either refuses and told where neither does; off, with why,
/// where neither is loaded; observed in observe mode; not known from an
/// older daemon.
fn reach_state(st: &Status) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    let rule = policy::reach::RULE;
    let Some(o) = st.linux.as_ref().and_then(|l| l.outside.as_deref()) else {
        return not_known(rule, "whether Guard's BPF programs are loaded");
    };
    let Some(l) = st.linux.as_ref() else { return not_known(rule, "whether Guard's BPF programs are loaded") };
    if !o.loaded(OUTSIDE_CORE) {
        return match o.not_loaded.as_str() {
            "" => (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded")),
            why => (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded: {why}")),
        };
    }
    let (signals, attach) = (reach_signals(o), reach_attach(o));
    if signals == Program::NotSaid && attach == Program::NotSaid {
        return not_known(rule, "whether its programs run");
    }
    let running = |p: Program| matches!(p, Program::Told | Program::Refused);
    if !running(signals) && !running(attach) {
        return (State::Off, format!("Off ({rule}): neither Guard's BPF program for a session's dumping signal nor its program for an attach to another process is loaded: {}", reach_items(l, o, false)[..2].join("; ")));
    }
    if st.mode != "enforce" {
        return observed(rule);
    }
    let refuses = signals == Program::Refused || attach == Program::Refused;
    let head = if refuses { "Enforced in part" } else { "Told, not refused" };
    (State::Bypassable, format!("{head} ({rule}): {}", reach_items(l, o, false).join("; ")))
}

/// `guard status`'s line on R-033: what each program does, and what is left;
/// observed only in observe mode; none where Guard's BPF programs are not
/// loaded at all, which the line on starts outside the session says.
fn reach_line(st: &Status) -> Option<String> {
    let l = st.linux.as_ref()?;
    let o = l.outside.as_deref()?;
    if !o.loaded(OUTSIDE_CORE) {
        return None;
    }
    let head = "Other processes' memory and control (R-033):";
    if o.signals.is_empty() && o.attach.is_empty() {
        return Some(format!("{head} this guardd-linux does not say whether its programs run; it may be older than the guard command."));
    }
    let observe = st.mode != "enforce";
    let items = reach_items(l, o, observe);
    Some(if observe {
        format!("{head} observed only, so nothing is refused: {}.", items.join("; "))
    } else {
        format!("{head} {}.", items.join("; "))
    })
}

/// What R-035 leaves, in words that follow its row's head: the names it
/// judges by, where a session's connection is not seen, and what is
/// unverified.
const INPUT_LIMITS: &str = "a session's connection to a display, audio or accessibility server is judged by the bound name of its socket, \
     found where a process outside every session holds the listener, an X server's abstract name beside its path included; any other abstract \
     name is not seen, nor is what a client says over a connection it is let make, nor a device node; the names are held to their makers' documents, and none is yet seen to be \
     what a real desktop binds (unverified)";

/// R-035's row: a session's connection to a display, audio or accessibility
/// server told or refused by `--input`, by the core group's program, so
/// told where it is told and enforced in part where it is refused, never
/// whole; off, with why, where the setting is off or the programs are not
/// loaded; observed in observe mode; not known from an older daemon.
fn input_state(st: &Status) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    let rule = control::protocol::INPUT_RULE;
    let Some(o) = st.linux.as_ref().and_then(|l| l.outside.as_deref()) else {
        return not_known(rule, "whether Guard's BPF programs are loaded");
    };
    if !o.loaded(OUTSIDE_CORE) {
        return match o.not_loaded.as_str() {
            "" => (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded")),
            why => (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded: {why}")),
        };
    }
    let skips = skips_part(o, &[OUTSIDE_CORE]).map(|s| format!("; {s}")).unwrap_or_default();
    match o.input.as_str() {
        "" => not_known(rule, "how it judges a display, audio or accessibility server"),
        REACH_OFF => (State::Off, format!("Off ({rule}): --input off was given, so {INPUT_NOT_JUDGED}")),
        _ if st.mode != "enforce" => observed(rule),
        REACH_TOLD => (State::Bypassable, format!("Told, not refused ({rule}): {INPUT_LIMITS}{skips}")),
        REACH_REFUSED => (State::Bypassable, format!("Enforced in part ({rule}): refused to every kind of session; {INPUT_LIMITS}{skips}")),
        _ => not_known(rule, "how it judges a display, audio or accessibility server"),
    }
}

/// What R-036 leaves, in words that follow its row's head.
const VOLUME_LIMITS: &str = "a use is seen after it is made, so it is told and never refused; an open is told as an open, which a write also makes, \
     and a write as a write; a volume that holds a session's project is that session's own and is never judged for it; a volume mounted \
     is marked within a quarter of a second, and a use in that time is not seen; most share types, FUSE, virtiofs, CIFS and 9p among them, \
     cannot take the mark by file handle, and show above as NOT watched; whether a share that takes it reports a use is unverified";

/// R-036's row: a session's first write to, and first open of a file on, a
/// removable disk or a share is told, once for each session and volume, by
/// the notification group's marks on the volumes `guardd-linux` found; told
/// and never refused, so in part; off, with why, where the setting is off or
/// no group sees a use; observed in observe mode; not known from an older
/// daemon.
fn volumes_state(st: &Status) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    let rule = control::protocol::VOLUME_RULE;
    let Some(v) = st.linux.as_ref().and_then(|l| l.volumes.as_deref()) else {
        return not_known(rule, "which volumes it judges");
    };
    match v.setting.as_str() {
        "off" => (State::Off, format!("Off ({rule}): --volumes off was given, so a session's use of a removable disk or a share is not judged")),
        "told" if !v.watched => (State::Off, format!("Off ({rule}): guardd-linux holds no notification group for volumes, as under --marks inodes, or the thread that follows them has ended, so a session's use of a volume is not seen")),
        "told" if st.mode != "enforce" => observed(rule),
        "told" => {
            let marked = match (v.marked.is_empty(), v.marked_more) {
                (true, _) => "no removable disk or share is mounted now, so none is marked".to_owned(),
                (false, 0) => format!("marked: {}", v.marked.join(", ")),
                (false, more) => format!("marked: {}, and {more} more", v.marked.join(", ")),
            };
            let not_watched = |why: &str, list: &[String]| if list.is_empty() { String::new() } else { format!("; NOT watched, {why}: {}", list.join("; ")) };
            let failed = not_watched("since it is not marked yet, and is asked again", &v.failed);
            let unsupported = not_watched("since the kernel will not mark it, and is not asked again for this mount", &v.unsupported);
            let stuck = not_watched("since its server did not answer, and is not asked again until it does", &v.stuck);
            let dropped = if v.dropped == 0 { String::new() } else { format!("; at least {} use(s) not seen, since the queue that carries them was full, and one overflow stands for any number lost", v.dropped) };
            let cut = if v.cut.is_empty() { String::new() } else { format!("; NOT all seen: the mount table was cut at {}, so volumes mounted after it are not seen, and those already marked stay marked", v.cut) };
            (State::Bypassable, format!("Told, not refused ({rule}): {marked}{failed}{unsupported}{stuck}{dropped}{cut}; {VOLUME_LIMITS}"))
        }
        _ => not_known(rule, "how it judges a removable disk or a share"),
    }
}

/// R-100's row: a session's open of a mail store in a home is refused, and
/// its write to a history file told by R-100 (never refused by it), or not
/// told with `--history off`; the records rule (R-044) judges a history in
/// `/home` or `/root` first, as `traces` says; observed in observe mode; an
/// older daemon names no setting, which is said and not taken as either.
fn records_state(st: &Status) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    let rule = policy::records::RULE;
    let history = match (st.linux.as_ref().and_then(|l| l.history_told), st.linux.as_ref().and_then(|l| l.traces)) {
        (Some(false), _) => "a write to a history file is not told (--history off)",
        (Some(true), Some(Traces::Refused)) => "a write to a history file in /home or /root is refused by R-044 first, and told by this rule, never refused, only for one in another home",
        (Some(true), Some(Traces::Told)) => "a write to a history file in /home or /root is let through and told by R-044 first, and told by this rule only for one in another home",
        (Some(true), _) => "a write to a history file is told, never refused",
        (None, _) => "this guardd-linux does not say whether a write to a history file is told",
    };
    if st.mode == "enforce" { (State::Enforced, format!("Enforced ({rule}): a mail store is refused; {history}")) } else { (State::Observe, format!("Observe only ({rule}): a mail store is logged, not refused; {history}")) }
}

/// `guard status`'s line on R-100's history setting: how a session's write to
/// a shell's or a command's history is judged. None from an older daemon.
/// The records rule (R-044) judges a history in `/home` or `/root` before
/// R-100 does, so with `traces` refused or told R-100's tell is made only for
/// a history in another home.
fn history_line(st: &Status) -> Option<String> {
    let l = st.linux.as_ref()?;
    Some(match (l.history_told?, l.traces) {
        (false, _) => "History: off. A session's write to the history a shell or a command keeps is not told (rule R-100); the mail stores are refused whatever it says.".to_owned(),
        (true, Some(Traces::Refused)) => "History: told, but the records rule (R-044) is refused, so a session's write to a history in /home or /root is refused by it first; rule R-100 tells a write to a history in another home, once for each file, and never refuses it.".to_owned(),
        (true, Some(Traces::Told)) => "History: told, but the records rule (R-044) is told, so a session's write to a history in /home or /root is let through and told by it first; rule R-100 tells a write to a history in another home, once for each file, and never refuses it.".to_owned(),
        (true, _) => "History: told. A session's write to the history a shell or a command keeps is let through and told, once for each file (rule R-100); it is never refused.".to_owned(),
    })
}

/// What R-101 leaves, in words that follow its row's head.
const SYSTEM_LIMITS: &str = "a file on a tmpfs, which Guard does not mark, is not seen: a container's secrets, a pod's service account, \
     /run/user/UID/krb5cc*, and /tmp and the credential caches in it where /tmp is a tmpfs; the kernel keyring's and KCM's Kerberos \
     caches are not files; while guardd-linux is far behind, the late path refuses a key to a process it cannot show to be outside \
     every session, once it has waited ten seconds for the worker, and lets the password files, and a process shown outside, through; a copy of a file, and a key kept at a name no table gives, are not known";

/// The system's folders R-101 walked and the ones a limit cut, as words that
/// follow a row's or a line's head.
fn system_walk(s: &control::protocol::LinuxSystem) -> String {
    let walked = if s.walked.is_empty() { "none of the system's folders that hold secrets is walked yet".to_owned() } else { format!("walked: {}", s.walked.join(", ")) };
    let cut = if s.cut.is_empty() {
        String::new()
    } else {
        format!("; NOT all seen: a limit cut the walk of {}, so a file past the cut is known by its name alone", s.cut.join(", "))
    };
    format!("{walked}{cut}")
}

/// R-101's row: the machine's own secrets, the keys refused and the password
/// files told; told alone under `told`; off where the setting is off;
/// observed in observe mode; never whole, since a tmpfs is not marked; not
/// known from an older daemon.
fn system_state(st: &Status) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    let rule = policy::system::RULE;
    let Some(s) = st.linux.as_ref().and_then(|l| l.system.as_deref()) else {
        return not_known(rule, "how it judges the machine's own secrets");
    };
    match s.setting.as_str() {
        "off" => (State::Off, format!("Off ({rule}): --system-secrets off was given, so no file that holds the machine's own secrets is judged")),
        "told" | "refused" if st.mode != "enforce" => observed(rule),
        "told" => (State::Bypassable, format!("Told, not refused ({rule}): {}; {SYSTEM_LIMITS}", system_walk(s))),
        "refused" => (
            State::Bypassable,
            format!("Enforced in part ({rule}): the keys refused and the password files told; {}; {SYSTEM_LIMITS}", system_walk(s)),
        ),
        _ => not_known(rule, "how it judges the machine's own secrets"),
    }
}

/// `guard status`' line for R-101: the setting and what the walk found; none
/// from an older daemon, which says nothing of it.
fn system_line(st: &Status) -> Option<String> {
    let s = st.linux.as_ref()?.system.as_deref()?;
    let rule = policy::system::RULE;
    Some(match s.setting.as_str() {
        "off" => format!("System secrets ({rule}): off, so no file that holds the machine's own secrets is judged."),
        "told" => format!("System secrets ({rule}): told, so a session's open of one is let through and told; {}.", system_walk(s)),
        "refused" => format!("System secrets ({rule}): refused, so a session's open of a key is refused and of a password file told; {}.", system_walk(s)),
        other => format!("System secrets ({rule}): a setting this guard does not know, {:?}.", other.chars().take(24).collect::<String>()),
    })
}

const INPUT_NOT_JUDGED: &str = "a session's connection to a display, audio or accessibility server is not judged";

/// What R-103 judges and leaves, in words that follow its row's head.
const TOOLS_LIMITS: &str = "a session's first run of each program of a named kind is let through and told: a prompt program such as zenity, pinentry or \
     ssh-askpass, a program that captures the screen, the clipboard, sound or video, a password cracker, a cryptocurrency miner, a mail-sending program, \
     and kmod, which insmod, modprobe, rmmod and lsmod are the one file of on current distributions (unverified here), so a run of lsmod is told too; \
     it is by the name of the file the kernel opens to run, a link followed, so a renamed or copied program is not told, mail may be mail.mailutils or \
     bsd-mailx, nothing a session does inside a process of its own is judged, and a path that is not UTF-8 is not judged; so are told, once for each \
     session, a program that hides data in pictures, floods or loads a service, guesses sign-ins, lets another machine use this one, rewrites code, forges a sign-in cookie or stands between two machines or a \
     person and a sign-in page, and what a command does by its arguments and its pipes: runs what another program fetches, decodes, unpacks, decrypts or cuts \
     out of a file for it, is given code that decodes more, loads a dropped library or calls the system directly, pads a file, strips a dropped program or \
     puts one among the system's, says it is a browser, has a database run a program, decides by the machine's uptime, decrypts with a key taken from the \
     machine, hides a window, goes by a kernel thread's name, alters a dropped program's parts, rewrites its own script, takes a hidden lock, scrambles a file with a \
     cipher of its own, covers a system program, changes a site's front or sign-in page, compiles a source file dropped in a shared temporary folder, clears a cron table or a \
     unit's start, runs from such a folder ignoring a hangup, waits an hour or more, looks for a debugger, gives a file a set-ID bit, a \
     capability, a time, another owner or every account's writing, changes its access list or the marks that lock it, sets the clock, asks a directory for an account, keeps the \
     machine awake, stops a security program, gives programs that start later a loader variable or a PATH, or is a shell kept from saving its history; \
     nothing is ever refused, since a name is not an identity";

/// R-103's row: a session's run of a program a table names, told by the exec
/// worker whether or not any BPF group loaded; told and never refused, so in
/// part; off where the setting is off; observed in observe mode; not known
/// from an older daemon.
fn tools_state(st: &Status) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    let rule = control::protocol::TOOLS_RULE;
    let Some(o) = st.linux.as_ref().and_then(|l| l.outside.as_deref()) else {
        return not_known(rule, "how it judges a program a session runs");
    };
    match o.session_tools.as_str() {
        REACH_OFF => (State::Off, format!("Off ({rule}): --session-tools off was given, so a session's run of a program a table names is not told")),
        _ if st.mode != "enforce" && o.session_tools == REACH_TOLD => observed(rule),
        REACH_TOLD => (State::Bypassable, format!("Told, not refused ({rule}): {TOOLS_LIMITS}")),
        _ => not_known(rule, "how it judges a program a session runs"),
    }
}

/// What R-102 judges and leaves, in words that follow its row's head.
const DEVICES_LIMITS: &str = "a session's open of a device node is judged by its type and numbers, never its name, so a node made elsewhere with mknod is \
     judged the same; a wipe by a program that never opens a node by path and an ioctl \
     on a descriptor passed in are not seen, which are one gap; the kernel's DRM nodes, /dev/fuse, /dev/kvm and a terminal are not judged; /dev/kmem is there only where a \
     kernel is built with it; the program runs on every open on the machine, with about forty stack stores before its type test, and its cost is unmeasured; and the verifier's taking the program on \
     6.8 and 7.0, the LSM form against the tracing form, and the offsets read from the kernel's BTF are not shown (unverified)";

/// How a class is judged, in words, by its setting: `told_only` for a class
/// whose refusal is of a write alone and whose read is told, as raw is.
fn device_class_said(setting: &str, raw: bool) -> String {
    match (setting, raw) {
        (REACH_REFUSED, true) => "refused when opened for writing and told when read".to_owned(),
        (REACH_REFUSED, false) => "refused".to_owned(),
        (REACH_TOLD, _) => "told".to_owned(),
        _ => "not judged".to_owned(),
    }
}

/// R-102's row: a session's open of a device node, told or refused by the two
/// settings, by Guard's own BPF program, so told where both tell, enforced in
/// part where either refuses, never whole; off, with why, where both settings
/// are off, Guard's programs are not loaded or the kernel took no program for
/// it; observed in observe mode; not known from an older daemon.
fn devices_state(st: &Status) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    let rule = control::protocol::DEVICE_RULE;
    let Some(o) = st.linux.as_ref().and_then(|l| l.outside.as_deref()) else {
        return not_known(rule, "how it judges a device node");
    };
    if o.device_capture.is_empty() && o.device_raw.is_empty() {
        return not_known(rule, "how it judges a device node");
    }
    let on = |s: &str| s == REACH_TOLD || s == REACH_REFUSED;
    if !on(&o.device_capture) && !on(&o.device_raw) {
        return (State::Off, format!("Off ({rule}): --device-capture off and --device-raw off were given, so a session's open of a device node is not judged"));
    }
    if !o.loaded(OUTSIDE_CORE) {
        return match o.not_loaded.as_str() {
            "" => (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded")),
            why => (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded: {why}")),
        };
    }
    if !o.loaded(control::protocol::OUTSIDE_DEVICES) {
        return (State::Off, format!("Off ({rule}): the kernel took no BPF program for a session's open of a device node, so none is judged"));
    }
    if st.mode != "enforce" {
        return observed(rule);
    }
    let skips = skips_part(o, &[control::protocol::OUTSIDE_DEVICES]).map(|s| format!("; {s}")).unwrap_or_default();
    let (capture, raw) = (device_class_said(&o.device_capture, false), device_class_said(&o.device_raw, true));
    let head = if o.device_capture == REACH_REFUSED || o.device_raw == REACH_REFUSED { "Enforced in part" } else { "Told, not refused" };
    (State::Bypassable, format!("{head} ({rule}): input, video, sound and framebuffer devices and nodes that inject input are {capture}; disk devices and kernel memory are {raw}; {DEVICES_LIMITS}{skips}"))
}

/// `guard status`'s line on R-102: each class's setting, and whether the
/// kernel took the program; none from an older daemon, which says nothing.
fn devices_line(st: &Status) -> Option<String> {
    let o = st.linux.as_ref()?.outside.as_deref()?;
    if o.device_capture.is_empty() && o.device_raw.is_empty() {
        return None;
    }
    let loaded = if o.loaded(control::protocol::OUTSIDE_DEVICES) {
        "loaded"
    } else if o.device_capture == REACH_OFF && o.device_raw == REACH_OFF {
        "not loaded, as both are off"
    } else {
        "NOT LOADED, so nothing is judged"
    };
    Some(format!(
        "Devices a session opens (R-102): input, video, sound and framebuffer devices and nodes that inject input are {} (--device-capture {}); disk devices and kernel memory are {} (--device-raw {}); Guard's BPF program is {loaded}.",
        device_class_said(&o.device_capture, false),
        o.device_capture,
        device_class_said(&o.device_raw, true),
        o.device_raw
    ))
}

/// `guard status`'s line on R-103: told or off, from the setting
/// `guardd-linux` says; none from an older daemon, which says nothing.
fn tools_line(st: &Status) -> Option<String> {
    let o = st.linux.as_ref()?.outside.as_deref()?;
    match o.session_tools.as_str() {
        REACH_TOLD => Some(format!("Programs a session runs (R-103): {TOOLS_LIMITS}.")),
        REACH_OFF => Some("Programs a session runs (R-103): off (--session-tools off), so no program is told by its name.".to_owned()),
        _ => None,
    }
}

/// How `--root-sockets` stands, from the setting `guardd-linux` says: told,
/// scripts or all; or not said, by an older daemon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RootSockets {
    NotSaid,
    Told,
    Scripts,
    All,
}

fn root_sockets_setting(o: &control::protocol::LinuxOutside) -> RootSockets {
    match o.root_sockets.as_str() {
        ROOT_SOCKETS_TOLD => RootSockets::Told,
        ROOT_SOCKETS_SCRIPTS => RootSockets::Scripts,
        ROOT_SOCKETS_ALL => RootSockets::All,
        _ => RootSockets::NotSaid,
    }
}

/// Whether the listeners' children or the content handlers' children are
/// sessions here, the kinds whose sessions are refused the sockets as good as
/// root whatever the setting says.
fn root_kinds_on(l: &LinuxStatus) -> bool {
    l.footholds.as_deref().is_some_and(|h| !matches!(h.exposed.as_str(), "off" | "") || !matches!(h.content.as_str(), "off" | ""))
}

/// What R-027 does with a session's connection to a socket as good as root
/// where guardd-linux is set as it says, in words that follow "a session's":
/// which sessions are refused it and which told, and what no setting
/// judges. `observe` says what a refusal would do.
fn root_sockets_items(l: &LinuxStatus, setting: RootSockets, observe: bool) -> Vec<String> {
    let connection = "connection to a socket as good as root, one a container runtime or a virtual machine manager listens on or a disk group's service holds,";
    let (refuse, refused) = if observe { ("would be refused, and is let through and told", "would be refused") } else { ("is refused", "is refused") };
    let kinds = root_kinds_on(l);
    let mut items = Vec::new();
    items.push(match (setting, kinds) {
        (RootSockets::All, _) => format!("{connection} {refuse} in every session, a coding agent's, a remote login's and the probe's among them, and so is a connection to a container engine's own socket (R-017)"),
        (RootSockets::Scripts, true) => format!(
            "{connection} {refuse} in an install or build script's session, wherever it runs, and in a listener's child or a content handler's child, and is told, not refused, in any other, a coding agent's, a remote login's and the probe's among them, so one of those can become root through it; guardd-linux's --root-sockets all refuses it there too"
        ),
        (RootSockets::Scripts, false) => format!(
            "{connection} {refuse} in an install or build script's session, wherever it runs, and is told, not refused, in any other, a coding agent's, a remote login's and the probe's among them, so one of those can become root through it; guardd-linux's --root-sockets all refuses it there too"
        ),
        (_, true) => format!(
            "{connection} {refused} in a listener's child or a content handler's child, and is told, not refused, in any other, an install or build script's session among them, so a script can become root through it; guardd-linux's --root-sockets scripts refuses it there too"
        ),
        (_, false) => format!(
            "{connection} is told, not refused, in every session, so a session can become root through it; guardd-linux's --root-sockets scripts refuses it to an install or build script's session, and all to every session"
        ),
    });
    items.push("what runs outside every session, you among it, is never refused or told, and a CI step's own commands, which no cgroup holds, are not judged by the programs".into());
    items.push("a socket in a group the installer does not name, or one a service of root's opens to every account by another way, is not named".into());
    items
}

/// R-027's row for a session's connection to a socket as good as root: told
/// where no session is refused it, enforced in part where any is, never
/// whole; off, with why, where Guard's BPF programs are not loaded; observed
/// in observe mode; not known from an older daemon.
fn root_sockets_state(st: &Status) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    let rule = policy::privilege::RULE;
    let Some(l) = st.linux.as_ref() else { return not_known(rule, "whether Guard's BPF programs are loaded") };
    let Some(o) = l.outside.as_deref() else { return not_known(rule, "whether Guard's BPF programs are loaded") };
    if !o.loaded(OUTSIDE_CORE) {
        return match o.not_loaded.as_str() {
            "" => (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded, so a session's connection to a socket as good as root is not judged")),
            why => (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded, so a session's connection to a socket as good as root is not judged: {why}")),
        };
    }
    let setting = root_sockets_setting(o);
    if setting == RootSockets::NotSaid {
        return not_known(rule, "which sessions are refused a socket as good as root");
    }
    if st.mode != "enforce" {
        return observed(rule);
    }
    let refuses = setting != RootSockets::Told || root_kinds_on(l);
    let head = if refuses { "Enforced in part" } else { "Told, not refused" };
    (State::Bypassable, format!("{head} ({rule}): a session's {}", root_sockets_items(l, setting, false).join("; ")))
}

/// `guard status`'s line on R-027's sockets: which sessions are refused them
/// and which told; observed only in observe mode; none where Guard's BPF
/// programs are not loaded at all, which the line on starts outside the
/// session says.
fn root_sockets_line(st: &Status) -> Option<String> {
    let l = st.linux.as_ref()?;
    let o = l.outside.as_deref()?;
    if !o.loaded(OUTSIDE_CORE) {
        return None;
    }
    let head = "Sockets as good as root (R-027):";
    let setting = root_sockets_setting(o);
    if setting == RootSockets::NotSaid {
        return Some(format!("{head} this guardd-linux does not say which sessions are refused them; it may be older than the guard command."));
    }
    let observe = st.mode != "enforce";
    let items = root_sockets_items(l, setting, observe);
    Some(if observe {
        format!("{head} observed only, so nothing is refused: a session's {}.", items.join("; "))
    } else {
        format!("{head} a session's {}.", items.join("; "))
    })
}

/// R-027's gap for sockets as good as root, which says which sessions are
/// refused them where guardd-linux says its setting, and what the default
/// leaves where it does not.
fn root_sockets_gap(st: Option<&Status>) -> String {
    let setting = st.and_then(|s| s.linux.as_ref()).and_then(|l| l.outside.as_deref()).map_or(RootSockets::NotSaid, root_sockets_setting);
    let kinds = st.and_then(|s| s.linux.as_ref()).is_some_and(root_kinds_on);
    let who = match (setting, kinds) {
        (RootSockets::All, _) => "is refused in every session, a coding agent's, a remote login's and the probe's among them, so none can become root through such a socket, at the cost of docker, podman, lxc and incus to every session",
        (RootSockets::Scripts, _) => "is refused in an install or build script's session, wherever it runs, and told, not refused, in a coding agent's, a remote login's and the probe's, so one of those can become root through it: guardd-linux's --root-sockets all refuses it there too, at the cost of docker, podman, lxc and incus to an agent",
        (_, true) => "is refused in a listener's child and a content handler's child, and told, not refused, in every other session, an install or build script's among them, so such a session can become root through it: guardd-linux's --root-sockets scripts refuses it to a script, and all to every session",
        (_, false) => "is told, not refused, in every session, so a session can become root through it, which no other rule of Guard's stops: guardd-linux's --root-sockets scripts refuses it to an install or build script's session, and all to every session",
    };
    format!(
        "Sockets as good as root (R-027): a session's connection to a socket whose file is in a group that makes an account as good as root, one a container runtime or a virtual \
         machine manager listens on, {who}. What runs outside every session, you among it, is never judged, nor is a CI step's own commands, which no cgroup holds. A socket in a \
         group the installer does not name, or one a service of root's opens to every account by another way, is not named."
    )
}

/// R-014's row: a session's removals, renames and truncations by path are
/// counted by Guard's BPF programs where they are loaded, and its opens for
/// writing by `guardd-linux` where file system marks show it every open,
/// in one count; never whole, each residual named ([`bulk_residuals`]);
/// off, with why, where neither is counted; observed in observe mode; not
/// known from an older daemon.
fn bulk_state(st: &Status) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    let rule = policy::bulk::RULE;
    let Some(l) = &st.linux else {
        return not_known(rule, "whether Guard's BPF programs are loaded");
    };
    let Some(o) = l.outside.as_deref() else {
        return not_known(rule, "whether Guard's BPF programs are loaded");
    };
    let opens = l.marks.as_deref() == Some(MARKS_FILESYSTEM);
    if !bulk_loaded(o) && !opens {
        return (
            State::Off,
            format!("Off ({rule}): Guard's BPF programs for a session's removals, renames, truncations and hard links are not loaded{}, and its opens for writing are not seen under --marks inodes", bulk_why(o)),
        );
    }
    if st.mode != "enforce" {
        return observed(rule);
    }
    (State::Bypassable, format!("Enforced in part ({rule}): {}", bulk_residuals(l, o).join("; ")))
}

/// Whether R-014's programs are loaded.
fn bulk_loaded(o: &control::protocol::LinuxOutside) -> bool {
    o.loaded(OUTSIDE_CORE) && o.loaded(OUTSIDE_BULK)
}

/// Why R-014's programs are not loaded, where the status says.
fn bulk_why(o: &control::protocol::LinuxOutside) -> String {
    if o.not_loaded.is_empty() { String::new() } else { format!(": {}", o.not_loaded) }
}

/// What R-014 leaves on Linux where its programs are loaded, each said in
/// these words by the coverage row, the gap and the public coverage page, which
/// a test holds to this one list so they cannot drift apart.
pub const BULK_LEFT: [&str; 13] = [
    "a file of yours that already had a second name where changes are not counted, as in the project, a hidden top-level folder, a dependency or build folder or outside every home, changed through that name, is not counted",
    "a folder renamed out of your files is one change, its files counted only as each is changed after, where macOS counts them all at the rename",
    "an rm of a home folder is not refused before it starts where rm opens no shared library, as musl's BusyBox",
    "a project marker a session makes beside a build folder of yours stops the counting below it, as on macOS",
    "a script's root not yet moved into its session, as one linked statically, is counted with the session its cgroup is in, and a CI step's own commands, which no cgroup holds, are not counted by the programs",
    "a process a window holds whose session's cgroup is not made yet is not counted",
    "a session whose root changes folder before guardd-linux reads it has that folder for its project",
    "an agent or a CI step started in a home folder has no project, so its opens for writing alone are counted, and are told and never refused; a script inside its session is refused past the limit at those opens, and its removals, renames, truncations and hard links by path are not counted",
    "an open for writing in a home outside /home and /root, through a mount in a session's own namespace, or answered by the late path is not counted by guardd-linux",
    "a file on a file system mounted inside a home is counted at an open for writing but not by the programs",
    "a descriptor open for writing that a session did not open itself, as one inherited from the shell that started it, is not counted",
    "while guardd-linux is stopped, a session made then is not counted",
    "a project folder removed and its number given to another folder while the session lives is taken for the project",
];

/// What R-014 leaves on Linux: with its programs, [`BULK_LEFT`], an unseen
/// open under inode marks, and a skip; without them, every removal,
/// rename, truncation and hard link.
fn bulk_residuals(l: &LinuxStatus, o: &control::protocol::LinuxOutside) -> Vec<String> {
    let mut left: Vec<String> = Vec::new();
    if !bulk_loaded(o) {
        left.push(format!(
            "only a session's opens for writing are counted, by guardd-linux; its removals, renames, truncations and hard links by path are NOT, since Guard's BPF programs for them are not loaded{}",
            bulk_why(o)
        ));
        return left;
    }
    if l.marks.as_deref() != Some(MARKS_FILESYSTEM) {
        left.push("its opens for writing are not seen under --marks inodes, so only its removals, renames, truncations and hard links by path are counted, and an rm of a home folder is not refused before it starts".into());
    }
    left.extend(BULK_LEFT.iter().map(|s| (*s).to_owned()));
    if let Some(s) = skips_part(o, &[OUTSIDE_BULK]) {
        left.push(s);
    }
    left
}

/// `guard status`'s line on R-014, where `guardd-linux` says whether its
/// programs are loaded: counted in part, with what is left; observed only;
/// or not counted, with why.
fn bulk_line(st: &Status) -> Option<String> {
    use crate::coverage::State;
    let l = st.linux.as_ref()?;
    let o = l.outside.as_deref()?;
    let head = "Bulk changes (R-014):";
    let (state, _) = bulk_state(st);
    Some(match state {
        State::Off => format!(
            "{head} NOT counted: Guard's BPF programs for a session's removals, renames, truncations and hard links by path are not loaded{}, and its opens for writing are not seen under --marks inodes.",
            bulk_why(o)
        ),
        State::Observe => format!("{head} observed only: a session's changes of your files outside its project are counted and told, not refused."),
        _ if !bulk_loaded(o) => format!(
            "{head} only a session's opens for writing are counted, by guardd-linux; its removals, renames, truncations and hard links by path are NOT counted, since Guard's BPF programs for them are not loaded{}; guardd-linux's log says why.",
            bulk_why(o)
        ),
        _ => format!(
            "{head} a session's changes of your files outside its project are counted, and refused past 50 within ten seconds for five minutes, as on macOS, but only in part: {}.{}{}",
            bulk_residuals(l, o).join("; "),
            if o.bulk_birth { "" } else { " No file's birth is read in the kernel, so a session's own new files count too." },
            moved_fill(o)
        ),
    })
}

/// The moved map's fill, where any folder is marked: past its room a
/// session's rename of a folder is refused.
fn moved_fill(o: &control::protocol::LinuxOutside) -> String {
    if o.moved_marks == 0 {
        return String::new();
    }
    format!(
        " {} of {} folders are marked as moved, each kept while its folder is there; past them a session's rename of a folder is refused.",
        o.moved_marks,
        control::protocol::MOVED_ROOM
    )
}

/// Whether the network layer's judging group is loaded (R-023): without
/// it, a session's connections and sends go unjudged, as every other
/// connection does while the layer is off.
pub(crate) fn network_loaded(o: &control::protocol::LinuxOutside) -> bool {
    o.loaded(OUTSIDE_CORE) && o.loaded(OUTSIDE_NET)
}

/// Why the network layer's programs are not loaded, where the status says.
fn network_why(o: &control::protocol::LinuxOutside) -> String {
    if o.not_loaded.is_empty() { String::new() } else { format!(": {}", o.not_loaded) }
}

/// Why the network layer is enforced only in part, where it is: either
/// its own BPF groups, the judges and the way to its forwarder of names,
/// which load together or not whether or not the forwarder's own process
/// ever runs; or that process itself not answering, read live, which the
/// BPF groups loading says nothing of. With the layer told no lookup is
/// refused.
fn network_in_part(o: &control::protocol::LinuxOutside) -> Option<&'static str> {
    if !o.loaded(OUTSIDE_NET_NAMES) {
        return Some(
            "Guard's programs for its forwarder of names could not be loaded, so a session's lookups are never redirected to it",
        );
    }
    if o.forwarder_up != Some(true) {
        if o.network == control::protocol::NETWORK_TOLD {
            return Some(
                "Guard's forwarder of names does not answer, so every session's lookups go to the resolver asked, an install or \
                 build script's told, and where they lead is judged by address alone",
            );
        }
        return Some(
            "Guard's forwarder of names does not answer, so install and build scripts are refused every name, closed, and an \
             agent's or exposed session's lookups go to the resolver asked, judged by address alone",
        );
    }
    None
}

/// R-023's row: off where the judges never load at all, with why; not
/// known from an older daemon, and from one that does not say how the
/// switch is set; told, not refused, where the switch is `told`, with what
/// is left in part; observed in observe mode; enforced where both of its
/// groups load and its forwarder of names answers; in part where one group
/// loads and the other does not, or both load but the forwarder's own
/// process does not answer (`network_in_part`).
fn network_state(st: &Status) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    let rule = policy::net::RULE;
    let Some(l) = &st.linux else {
        return not_known(rule, "whether Guard's BPF programs are loaded");
    };
    let Some(o) = l.outside.as_deref() else {
        return not_known(rule, "whether Guard's BPF programs are loaded");
    };
    if !network_loaded(o) {
        return (State::Off, format!("Off ({rule}): Guard's BPF programs for the network layer are not loaded{}", network_why(o)));
    }
    match o.network.as_str() {
        control::protocol::NETWORK_ON => {}
        control::protocol::NETWORK_TOLD => {
            let left = network_in_part(o).map(|why| format!(" Also, {why}.")).unwrap_or_default();
            return (
                State::Bypassable,
                format!("Told, not refused ({rule}): a refusal that would have been made is recorded and let through; a session's connections and sends are judged by where they go.{left}"),
            );
        }
        // Empty from an older daemon; any other word, off among them with the
        // judges loaded, is not one this daemon can have said.
        _ => return not_known(rule, "how R-023 is set"),
    }
    if st.mode != "enforce" {
        return observed(rule);
    }
    if let Some(why) = network_in_part(o) {
        return (State::Bypassable, format!("Enforced in part ({rule}): a session's connections and sends are judged by where they go, but {why}"));
    }
    (State::Enforced, format!("Enforced ({rule})"))
}

/// `guard status`'s line on R-023: enforced, in part with what is left,
/// told with nothing refused, not known, or not loaded, with why; observed
/// in observe mode; and where it judges but its programs that count how much
/// a session sends are not loaded, that too.
fn network_line(st: &Status) -> Option<String> {
    use crate::coverage::State;
    let l = st.linux.as_ref()?;
    let o = l.outside.as_deref()?;
    let head = "The network layer (R-023):";
    let (state, _) = network_state(st);
    let uncounted = if matches!(state, State::Off | State::Unknown) || o.loaded(OUTSIDE_NET_SENT) { "" } else { " How much a session sends is not counted." };
    let line = match state {
        State::Off => format!("{head} NOT judged: Guard's BPF programs for a session's connections and sends are not loaded{}.", network_why(o)),
        State::Unknown => format!("{head} not known: this guardd-linux does not say how it is set; it may be older than the guard command."),
        State::Observe => format!("{head} observed only: a session's connections and sends beyond its lists are told, not refused."),
        State::Bypassable if o.network == control::protocol::NETWORK_TOLD => format!(
            "{head} TOLD, not refused: a session's connections and sends are judged by where they go, and what would have been refused is let through and recorded.{}",
            network_in_part(o).map(|why| format!(" Also, {why}.")).unwrap_or_default()
        ),
        State::Bypassable => {
            format!("{head} a session's connections and sends are judged by where they go, but {}.", network_in_part(o).unwrap_or_default())
        }
        _ => format!("{head} a session's connections and sends are judged by where they go, and its lookups of names redirected to Guard's forwarder."),
    };
    Some(line + uncounted)
}

/// What a stopped part of Guard's BPF layer leaves, by its name in the
/// status (`control`'s `OUTSIDE_STOPPED_*`).
pub(crate) fn stopped_words(part: &str) -> String {
    match part {
        OUTSIDE_STOPPED_TABLES => "the tables of Guard's BPF programs are no longer kept, so they judge by the tables as they last were".into(),
        OUTSIDE_STOPPED_RECORDS => "the records of Guard's BPF programs are no longer read, so their refusals go on untold, a CI step's count and its on-block among them".into(),
        OUTSIDE_STOPPED_TELLING => "the records of Guard's BPF programs are no longer told, so their refusals go on untold, a CI step's count and its on-block among them".into(),
        OUTSIDE_STOPPED_WINDOW => "the window map of Guard's BPF programs is no longer kept, so a process a window holds before its move is seen in no session by them".into(),
        OUTSIDE_STOPPED_LINEAGE => "the lineage map of Guard's BPF programs is no longer written, so no process is judged by its stamp".into(),
        other => format!("the {other} of Guard's BPF programs stopped"),
    }
}

/// What the kernel can skip of Guard's BPF programs in `groups`, or has,
/// where a program of theirs that refuses runs as a tracing program on a
/// model that may preempt it, or a skip of one was counted; none where
/// neither. A daemon that names no groups for either is read as naming every
/// group.
fn skips_part(o: &control::protocol::LinuxOutside, groups: &[&str]) -> Option<String> {
    // A stopped part that changes what is refused, not only what is told
    // the lineage map's, for the groups that read the stamps alone.
    let stamped = groups.iter().any(|g| *g == OUTSIDE_PLACES || *g == OUTSIDE_READS);
    // R-029's program reads no table, the window map alone.
    let tabled = groups.iter().any(|g| *g != OUTSIDE_PROC && *g != control::protocol::OUTSIDE_DEVICES);
    if let Some(part) = o
        .stopped
        .iter()
        .find(|p| p.as_str() == OUTSIDE_STOPPED_WINDOW || (tabled && p.as_str() == OUTSIDE_STOPPED_TABLES) || (stamped && p.as_str() == OUTSIDE_STOPPED_LINEAGE))
    {
        return Some(format!("{}, as guardd-linux's log says that part stopped", stopped_words(part)));
    }
    let touches = |of: &[String]| of.is_empty() || of.iter().any(|g| groups.contains(&g.as_str()));
    if o.skipped > 0 && touches(&o.skipped_groups) {
        return Some(format!(
            "the kernel has skipped {} runs of Guard's BPF programs that refuse since guardd-linux started, so a refusal can have been let through",
            o.skipped
        ));
    }
    (!o.skippable.is_empty() && touches(&o.skippable_groups)).then(|| format!("{}, which the kernel can skip, so a refusal can be let through", o.skippable))
}

/// Whether `guardd-linux` says its BPF programs for a script's renames and
/// links (R-022) are not loaded: none of its programs are, or that group
/// is not; an older one, which says nothing of its programs, does not.
fn reads_not_loaded(st: &Status) -> bool {
    st.linux.as_ref().and_then(|l| l.outside.as_deref()).is_some_and(|o| !o.loaded(OUTSIDE_READS))
}

/// Whether `guardd-linux` says those programs do not refuse a session's move
/// of a folder that holds credentials.
fn moves_not_loaded(st: &Status) -> bool {
    st.linux.as_ref().and_then(|l| l.outside.as_deref()).is_some_and(|o| !o.loaded(OUTSIDE_KEPT))
}

/// The gap where they do not.
const MOVES_GAP: &str = "Moves of credentials (R-006 and each credential's rule): Guard's BPF programs do not refuse a session's rename, exchange or hard link \
     of a folder that holds credentials, or of a credential, since the kernel would not take that test or they are not loaded, which guard status says. What is moved is \
     refused where it lands only if Guard knows the file by its inode, as it does each one the walk of the home lists; the messages of a mailbox, a password store's \
     history and any made since the last walk are known by their names alone.";

/// [`skips_part`] for R-022's row, where its programs are loaded.
fn reads_skips(st: &Status) -> Option<String> {
    st.linux.as_ref().and_then(|l| l.outside.as_deref()).filter(|o| o.loaded(OUTSIDE_READS)).and_then(|o| skips_part(o, &[OUTSIDE_READS]))
}

/// `guard status`'s line on starts outside the session: which of Guard's BPF
/// programs `guardd-linux` loaded, what they do with the session bus, and
/// plainly what they leave, as `guard coverage`'s rows say it.
fn outside_line(st: &Status) -> String {
    let Some(o) = st.linux.as_ref().and_then(|l| l.outside.as_deref()) else {
        return "Starts outside the session: this guardd-linux does not say whether Guard's BPF programs are loaded; it may be older than \
                the guard command."
            .into();
    };
    if !o.loaded(OUTSIDE_CORE) {
        return format!(
            "Starts outside the session: NOT refused, since Guard's BPF programs are not loaded{}. A session can have the user manager, \
             a multiplexer's server or this machine's SSH server start a program outside it.",
            if o.not_loaded.is_empty() { String::new() } else { format!(": {}", o.not_loaded) }
        );
    }
    let groups = and_list(&o.groups.iter().map(String::as_str).collect::<Vec<_>>());
    if st.mode != "enforce" {
        return format!(
            "Starts outside the session: observed only: Guard's BPF programs ({groups} loaded) refuse nothing in observe mode, and tell \
             what they would refuse."
        );
    }
    let bus = match o.bus_proxy.as_deref() {
        _ if !o.bus_refused() => "the session bus told, not refused, so a session can still have the user manager start a program outside it".to_owned(),
        Some(p) if o.loaded(OUTSIDE_BUS_PROXY) => {
            format!("the session bus refused to sessions, which reach it through Guard's bus proxy at {}", p.replace("%U", "UID"))
        }
        Some(_) => "the session bus refused to sessions, and the way to Guard's bus proxy NOT in place, so they cannot reach their bus".to_owned(),
        None => "the session bus refused to sessions too".to_owned(),
    };
    let mut left: Vec<String> = Vec::new();
    if !o.loaded(OUTSIDE_SIGN_IN) {
        left.push("a sign-in to this machine is NOT refused (R-028)".into());
    }
    if !o.loaded(OUTSIDE_PLACES) {
        left.push("a socket's place is NOT kept, so a session can remove or rename a socket made outside it".into());
    } else if !o.kept_before {
        left.push("a socket bound before guardd-linux started is NOT kept".into());
    }
    if !o.loaded(OUTSIDE_READS) {
        left.push("a script's renames and links of the files R-022 names are NOT refused".into());
    }
    if !o.loaded(OUTSIDE_KEPT) {
        left.push("a session's rename or hard link of a folder that holds credentials, or of a credential, is NOT refused (R-006), so one moved can be known by nothing where it lands".into());
    }
    // The core group judges the names map's own entries for a fresh,
    // direct connect; the received group judges them again for a socket
    // already connected to one but only handed to a session, never
    // connected by it.
    if !o.loaded(OUTSIDE_RECEIVED) {
        left.push("a socket already connected to one of the names map's own entries, handed to a session rather than connected by it, is NOT judged".into());
    } else if o.unixrecvd_full > 0 {
        left.push(format!(
            "that same judging has already gone without catching a socket it should, since unixrecvd, its mark map, has filled {} times since \
             the start",
            o.unixrecvd_full
        ));
    }
    if let Some(s) = skips_part(o, &[OUTSIDE_CORE, OUTSIDE_SIGN_IN, OUTSIDE_BUS_PROXY, OUTSIDE_PLACES, OUTSIDE_READS, OUTSIDE_PROC, OUTSIDE_RECEIVED]) {
        left.push(s);
    }
    // Each part of the layer that stopped since the start, in its own words
    for part in &o.stopped {
        left.push(format!("{}, as guardd-linux's log says", stopped_words(part)));
    }
    // The stamps are read by the places' and R-022's programs alone.
    if !o.loaded(OUTSIDE_STAMPS) && (o.loaded(OUTSIDE_PLACES) || o.loaded(OUTSIDE_READS)) {
        left.push("a script's root not yet moved into its session is judged by the session it was started in until its move, since the fork and exec stamps are NOT loaded".into());
    }
    let mut line = format!("Starts outside the session: refused by Guard's BPF programs ({groups} loaded); {bus}.");
    if !left.is_empty() {
        line.push_str(&format!(" But {}.", left.join(", and ")));
    }
    line
}

/// How a credential's row on Linux says Use.
#[derive(Clone, Copy)]
enum Use {
    /// By its own tool, by consumer name, while it binds by its file.
    Tool(&'static str),
    /// A script an interpreter runs, which no binding names.
    Script(&'static str),
    /// The SSH keys: through the developer's SSH agent alone.
    Keys,
    /// The SSH agent's socket, which Linux shows Guard no connect to.
    Agent,
    /// Each agent its own login.
    Own(&'static str),
    /// Nothing reads it from a session.
    Nothing,
}

/// What the SSH keys' row says of Use on Linux: no program opens a key
/// from a session, and the agent is not guarded there.
const KEYS_USE: &str = "Bypassable through your SSH agent, which Guard on Linux does not guard; no session reads them";

/// The same with Guard's own SSH agent on.
const KEYS_USE_AGENT: &str =
    "Bypassable only through Guard's SSH agent: from a session the real ssh alone may have it sign a sign-in; no session reads them";

/// The gap self-protection on Linux leaves, once R-027 and R-008 are on.
const SELF_PROTECTION_GAP: &str = "Guard itself (R-008, R-027) is protected on Linux only against a session that is not root: a \
                                   session started as root, as under sudo npm install -g, is not contained; a rename, removal \
                                   or link of Guard's files by path is not seen; and a program started outside the session, as \
                                   by the account's own servers, is not judged as the session's.";

/// The gap the SSH agent leaves with Guard's own agent on.
const AGENT_GAP: &str = "SSH agents other than Guard's own (R-007), the desktop's among them, are not guarded: keys loaded \
                         there are not kept from sessions. Guard's own lets a session's real ssh, by its file alone, have it sign \
                         a sign-in, so a session steering its ssh could sign in where it likes while it runs.";

/// Each credential's row on Linux: what it is, its rule, and how its Use
/// is said. The credentials are `policy::protected_on`'s for Linux.
const LINUX_CREDENTIALS: [(&str, &str, Use); 18] = [
    ("AWS credentials", "R-001", Use::Tool("aws")),
    ("SSH private keys", "R-002", Use::Keys),
    ("SSH agent", "R-007", Use::Agent),
    ("npm token", "R-003", Use::Script("Blocked: npm runs under node, an interpreter, so it cannot be bound and agents' npm cannot read it")),
    ("GitHub CLI token", "R-004", Use::Tool("gh")),
    ("git credential store", "R-004", Use::Tool("git")),
    ("netrc logins", "R-009", Use::Tool("netrc")),
    ("registry tokens", "R-010", Use::Tool("registry")),
    ("Kubernetes config", "R-015", Use::Tool("kubectl")),
    ("Docker logins", "R-015", Use::Tool("docker")),
    ("Terraform token", "R-015", Use::Tool("terraform")),
    (
        "Google Cloud login",
        "R-015",
        Use::Script("Blocked: the Google Cloud CLI is a script that Python runs, so it cannot be bound and agents' runs of it cannot read them"),
    ),
    (
        "Azure tokens",
        "R-015",
        Use::Script("Blocked: the Azure CLI is a script that Python runs, so it cannot be bound and agents' runs of it cannot read them"),
    ),
    (
        "cloud and tool logins",
        "R-015",
        Use::Script("Blocked: these tools have no consumer bound, so an agent's run of one cannot read its login; run the tool from your own terminal"),
    ),
    (
        "agent logins",
        "R-011",
        Use::Own("Each agent reads only its own, by the agent's own process; the Copilot editor plugins' token is read by none"),
    ),
    ("browser stores", "R-005", Use::Nothing),
    ("wallets and passwords", "R-019", Use::Nothing),
    ("system secrets", policy::system::RULE, Use::Nothing),
];

/// Whether an agent can have a credential's own tool act with it on Linux,
/// while enforcing: only while the tool binds by its file.
fn tool_use(st: &Status, name: &str) -> (crate::coverage::State, String) {
    use crate::coverage::State;
    let tool = crate::coverage::tool_of(name);
    let found = st.linux.as_ref().and_then(|l| l.tools.iter().find(|t| t.name == name).map(|t| (t, l)));
    match found {
        None if name == "registry" => {
            (State::Blocked, "Blocked: no tool may use them from a session; publish from your own terminal".to_owned())
        }
        None => (State::Blocked, format!("Blocked: no {tool} is bound, so nothing in a session can use it")),
        Some((t, l)) => match binds(t, l) {
            Ok(_) => (State::Bypassable, format!("Bypassable: an agent can have {tool} act with it")),
            Err(_) => (State::Blocked, format!("Blocked: {tool} binds nothing now, so sessions' {tool} cannot use it either; guard status says why")),
        },
    }
}

/// R-022's gap where Guard's BPF programs for a script's renames and links
/// run, in place of [`LINUX_GAPS`]'s: what they refuse, and what they leave.
const READS_GAP: &str = "What install and build scripts read (R-022) is refused at the open, and Guard's BPF programs refuse a script's rename, \
     exchange or hard link of such a file, by the names the kernel keeps, and judge a process whose fork or exec guardd-linux has not \
     yet applied as a script's, so a script's root that runs before guardd-linux moves it into its session, as one linked statically, \
     one whose first open is answered while guardd-linux is behind, or any under --marks inodes, is refused too. What they leave: \
     where the kernel does not run the bpf LSM, the programs are tracing programs, which a kernel that preempts in the kernel can skip, \
     each skip counted after the fact (guard status says whether that is so here), and the programs that stamp each fork and exec are \
     tracing programs everywhere, so a process whose stamp was skipped is judged as guardd-linux has applied it, as is every process \
     where the kernel will not take them (guard status says so); while guardd-linux is stopped only what a session already \
     held starts is judged by its stamp, an agent's own commands among it, so a script the developer or a remote login starts then can rename such a file, \
     and the last word of one killed judges those made after it as scripts' for thirty seconds at most; a statically linked root that writes over its own environment before \
     guardd-linux reads it is read as it made it; while guardd-linux is far behind, a file it does not know by its file is known \
     by its name alone, so a mount's alias of it can be read. In a case-folded folder a spelling of such a file's name that folds \
     to it, as the long s or the Kelvin sign does, is refused as the name is, but for one past 32 bytes, which no name the rule names \
     has.";

/// The gaps Guard on Linux knows of, whatever its state.
const LINUX_GAPS: [&str; 25] = [
    "Guard itself (R-008) is not protected on Linux yet: a session that gains root, as through sudo, could stop guardd-linux or \
     change its files.",
    "SSH agents (R-007) are not guarded: Linux tells Guard of no connect to a socket, so any session process can ask your SSH \
     agent to sign as you.",
    "Places that run code later (R-013) are refused to a session at the open on Linux, but Linux lets Guard refuse no rename or \
     link, so one into a place is undone or held only once made.",
    "Bulk changes (R-014): a session's removals, renames, truncations and hard links by path of your files outside its project \
     are counted by Guard's BPF programs where the kernel takes them, which guard status says, and its opens for writing by \
     guardd-linux, in one count, the 51st within ten seconds refused and every such change after it for five minutes, as on \
     macOS. What it leaves: a file of yours that already had a second name where changes are not counted, as in the project, a \
     hidden top-level folder, a dependency or build folder or outside every home, changed through that name, is not counted; a \
     folder renamed out of your files is one change, its files counted only as each is changed after, where macOS counts them all \
     at the rename; an rm of a home folder is not refused before it starts where rm opens no shared library, as \
     musl's BusyBox; a project marker a session makes beside a build folder of yours stops the counting below it, as on macOS; a \
     script's root not yet moved into its session, as one linked statically, is counted with the session its cgroup is in, and a \
     CI step's own commands, which no cgroup holds, are not counted by the programs; a process a window holds whose session's \
     cgroup is not made yet is not counted; a session whose root changes folder before guardd-linux reads it has that folder for \
     its project; an agent or a CI step started in a home folder has no project, so its opens for writing alone are counted, and \
     are told and never refused; a script inside its session is refused past the limit at those opens, and its removals, renames, \
     truncations and hard links by path are not counted; an open for writing in a home outside /home and /root, through a mount in a session's own \
     namespace, or answered by the late path is not counted by guardd-linux; a file on a file system mounted \
     inside a home is counted at an open for writing but not by the programs; a descriptor open for writing that a session did \
     not open itself, as one inherited from the shell that started it, is not counted; while guardd-linux is stopped, a session \
     made then is not counted; a project folder removed and its number given to another folder while the session lives is taken \
     for the project; and where the kernel's BTF lacks ext4's types, no birth is read, so a session's own new files count too.",
    "Starts outside the session that write no file are refused by Guard's own BPF programs only where the kernel takes them, \
     which guard status and guard-setup.sh status say: the account's user manager's private socket (R-017), a multiplexer's or an editor's \
     server or an ssh master the session did not start (R-016), gpg-agent's SSH socket and every Unix socket an incoming SSH \
     login listens on, an agent it forwards among them (R-007), a sign-in to this machine \
     (R-028), and a session's removal or renaming of a socket made outside it (R-018). The session bus, through which the user \
     manager starts programs too, is refused to sessions where Guard's bus proxy is installed, and they reach it through the \
     proxy, which lets through notifications and a bound tool's own Secret Service items alone; where it is not, the bus is \
     told, not refused, so a session can still have the user manager start a program outside it.",
    "What install and build scripts read (R-022) is refused at the open. Guard's BPF programs that refuse a script's rename or \
     hard link of such a file are not loaded, so under another name it is refused only where Guard knows the file: the files the \
     start finds in each home, and others once an agent opens them or you make or rename them. A file Guard does not know yet, \
     as a project's .env, can be read under a name a script gives it by a rename or link, and so can any such file under \
     another name while guardd-linux is far behind.",
    "Another process's environment (R-029): a session's reads of the environment and auxiliary vector of a process outside it, \
     through /proc, are refused by Guard's BPF program where the kernel takes it, which guard status says; a process of the session's \
     own and one of a session inside it are let through. It is enforced in part, wherever it runs. What it leaves: command lines, \
     which every account may read, the memory maps files and the links in /proc/PID/fd; a session's own environment, inherited at \
     its start; ptrace, /proc/PID/mem, process_vm_readv and pidfd_getfd, which Yama refuses every session only at ptrace_scope 3, \
     since at 1 and 2 it lets a session reach a process in a user namespace your account made, and at 1 one that named any \
     tracer, unless Guard's own program for them (R-033) is set to refuse them, which it is not unless guardd-linux is given \
     --attach refused; a core dump of a process of yours, which holds its environment, since a \
     session may raise the core limit of a process of yours up to its hard limit and signal it to dump, neither of which Guard \
     refuses, the signal not judged by default, told with guardd-linux's --signals told and refused only with --signals \
     refused, and the dump is your account's whether apport or a file takes it, --bind-tools included, and a session can \
     make a process of yours dump with no signal Guard's program sees, by lowering its CPU or file-size limit, which makes \
     the kernel raise SIGXCPU or SIGXFSZ in it when it passes the limit, or by routing a signal through the owner of a file, \
     F_SETOWN with F_SETSIG, which another kernel hook judges, whatever --signals is; a script's root not yet \
     moved into its session, judged by its parent's session until it is moved; and a CI step's own commands, which no cgroup \
     holds, so the program sees them in no session. The account's user manager, a terminal multiplexer's server and the session \
     bus hold an environment too, and are judged as R-017, R-016 and Guard's bus proxy judge them.",
    "Another process's memory and control (R-033): a session's signal that makes a process outside it dump its memory, one of \
     SIGQUIT, SIGILL, SIGTRAP, SIGABRT, SIGBUS, SIGFPE, SIGSEGV, SIGXCPU, SIGXFSZ and SIGSYS, is judged by Guard's BPF program \
     only if guardd-linux is given --signals told or refused, which it is not by default, and refused only with --signals \
     refused; a session's attach to a process outside it by ptrace, /proc/PID/mem, process_vm_readv, process_vm_writev, \
     pidfd_getfd, a read of /proc/PID/syscall, /proc/PID/stack or /proc/PID/personality, and perf_event_open with sigtrap is \
     judged by Guard's BPF program only if guardd-linux is given --attach told or refused, which it is not by default. Both \
     programs are off unless asked for, and where one is told it is told \
     for every kind of session, the remote, content and exposed kinds' included; so by default nothing is told or refused of \
     either, and Yama alone refuses an attach, as the line on R-029 says. What it leaves: every \
     other signal, SIGTERM and SIGKILL among them, which is never refused; a session's way to make a process outside it dump \
     with no signal the signal program sees, by lowering its CPU or file-size limit, which makes the kernel raise SIGXCPU or \
     SIGXFSZ in it when it passes the limit, or by routing a signal through the owner of a file, F_SETOWN with F_SETSIG, \
     which another kernel hook judges; a session's raise of another process's core limit; \
     a script's root not yet moved into its session, judged by its parent's session until it is moved; and a CI step's own \
     commands, which no cgroup holds, so the programs see them in no session. Where a program refuses, a remote login is a \
     session too, so a thread dump (kill -3), jstack, jcmd or gdb -p from an SSH login of a process outside that login is \
     refused, and a session can be refused its own process in three cases: a session's root not yet moved into it, whose \
     session's cgroup exists already, signalling or attaching to a child it made before the move; a process whose first \
     thread ended before the move, judged by that thread's cgroup; and a process whose cgroup the program does not find, past \
     the 32 cgroup hierarchies it reads or moved at each of its four reads. A caller whose cgroup it does not find \
     is let through unless the daemon's own record names its session, and so it is by the program of --guard-signals; the log counts both.",
    "Sockets as good as root (R-027): a session's connection to one is told, not refused, unless guardd-linux's --root-sockets says \
     otherwise, which guard status and guard coverage say.",
    "fanotify does not say whether an open is for reading or writing: Guard reads it from the opening thread for the places that \
     run code later and the files scripts may not read, but decides every open of a credential alike, so a bound tool's write \
     to its credential is let through. Guard is told of no removal.",
    "A tool binds only while the machine is set for it, which on Ubuntu's own settings needs --bind-tools; the installer records \
     git and gh alone.",
    "An exception on Linux is held to the session that asked and ends when guardd-linux restarts, and there is none for a host. \
     Neither an exception nor a pause covers an open whose access Guard cannot tell, as openat2's.",
    "Notifications need a desktop session; with none, guard log is the only place a block is told.",
    "The notifier runs as you, in your own systemd user manager, so a session can stop it, mask it or replace it with a \
     program of its own, with no root: guard status says whether one is watching for you, and guard log shows every block \
     whatever it does.",
    "Blocks are kept in a file of root's in /run, the newest 1000 given: they outlive a restart of guardd-linux but not a \
     reboot. Every refusal stays in the decision log, which only root reads (sudo guard log).",
    "While guardd-linux restarts, opens are let through until it is back; systemd starts it again at once.",
    "Mail stores and history (R-100): a session's open of a mail store in a home is refused by its name, so a file below a Maildir, a \
     Thunderbird profile's mail, Evolution's or Geary's folder is known by its name alone, not by its inode, and a hard link to one \
     made where the start's walk did not list it is not refused; the system's spools are not covered; and a mail account's server \
     side is not judged. A session's write to a shell's or a tool's history is told by this rule once for each session and file and never \
     refused by it, but the records rule (R-044) judges a history in /home or /root first and refuses it with --traces refused, \
     the default, so this tell is made only for a history in another home or with --traces off; an unlink or a truncate of a \
     history file by path is not seen, an interactive shell's own write when it ends is told too, and --history off tells none.",
    "Credentials outside the list above, and the Mac's stores such as the Keychain, are not protected on Linux. Of the browsers, \
     the Chromium family's and the Gecko family's stores are, in a home, a snap or a Flatpak; a browser not named is not. Of \
     the tools' logins, doctl's, hcloud's, Pulumi's, Netlify's, Stripe's, glab's, hub's, IBM Cloud's and Terraform's are; \
     helm's and rclone's, `~/.yarnrc.yml` and a key or certificate kept under any name in a project are not, and nor are \
     `~/.pgpass`, `~/.my.cnf` and `~/.vault-token`, which only a script's read refuses (R-022).",
    "Hidden runs and attributes (R-046): a session's run of a program by /dev/fd/N or /proc/self/fd/N, as fexecve and \
     execveat of a descriptor give, is judged by Guard's BPF program only if guardd-linux is given --exec-by-fd told or refused, \
     which it is not by default, since the program has not yet run in a virtual machine; refused has to be asked for, since \
     container runtimes run programs from descriptors as ordinary work outside every session. A session's set of a user. file \
     attribute of 256 bytes or more is told, never refused, only if guardd-linux is given --hidden-attributes told, which it is \
     not by default. What they leave: a program mapped from memory or from an open file with mmap or dlopen, a path that names a \
     process by its number, and every run by name; an attribute under 256 bytes, which can carry less, and one in security., \
     system. or trusted., and the file an attribute was set on, which the hook does not give cheaply; what runs outside every \
     session is never judged.",
    "Modules the kernel loads (R-047): a request by a remote login, a listener's or content handler's child or a package script that the \
     kernel load a module is judged by Guard's BPF program only if guardd-linux is given --module-loads told or refused, which it is not by \
     default. A module already loaded, or built into the kernel, is not covered, nor is one that something outside the session asks for, \
     a listener's own process among it, nor one the kernel asks for in a thread of its own, as its crypto layer does, so a module may load \
     although Guard refused a request. Refused also stops ordinary work in a remote login, such as ss, which then shows less than there is. A session that is root can load a module by other ways, and a remote login, a listener's child and a \
     content handler's are sessions only where their own settings say so. The program that asked may find the feature missing, with no word of Guard; guard log says why.",
    "Changes to records of what happened (R-044, kernel half): a session's change of the times of a history file in a home, or of \
     a login or system log, that names a time, as touch -d does, and of its mode, owner or size, is judged by Guard's BPF programs \
     only if guardd-linux is given --trace-programs told or refused, which it is not by default, since the programs have not yet \
     run in a virtual machine. What it leaves: a plain touch, which names no time; a rename or a removal of a record, which these \
     programs do not judge; a record made since the last survey, five seconds on at most; a rotated copy; and what runs outside \
     every session, which is never judged.",
    "The machine's own secrets (R-101) on a tmpfs are not seen, since Guard marks no tmpfs: a container's secrets and a pod's service \
     account token, /run/user/UID/krb5cc*, and /tmp, with the Kerberos credential caches in it, where /tmp is a tmpfs, as on Fedora and \
     Arch. They are named, so a mark that reaches them judges them.",
    "Kerberos credential caches kept in the kernel keyring (KEYRING:persistent) or by a KCM daemon are not files, so Guard does not \
     judge them (R-101); whether this machine's kinit writes to the keyring or to a file is not shown.",
    "Programs a session runs (R-103): a session's run of a program of a named kind, a prompt program, a capture program, a password cracker, a \
     cryptocurrency miner, a mail-sending program or kmod, is told by the name of the file the kernel opens to run, once for each session and \
     program, and never refused. A renamed or copied program is not told, mail may be mail.mailutils or bsd-mailx, kmod stands for insmod, \
     modprobe and rmmod and lsmod too (unverified here), nothing a session does inside a process of its own is judged, and a few \
     acts alone are told by a command's arguments and pipes: the same act by another tool, or by code the session wrote, is not. Ordinary work can \
     be told, a load test or a tool installed from /tmp into /usr/local/bin among it.",
    "Devices a session opens (R-102): a session's open of an input, video, sound or framebuffer device, or of a node that injects input, is told, \
     and of a disk device or kernel memory refused for a write and told for a read, by default, by Guard's BPF program where the kernel takes it, \
     which guard status says. A node is judged by its type and numbers when it is opened: a wipe by a program that never opens a node by path, \
     and an ioctl on a descriptor passed in are not seen, and the kernel's DRM nodes, \
     /dev/fuse, /dev/kvm and a terminal are not judged. An agent flashing a card is refused: run it yourself, outside the session.",
];

/// Whether a tool binds from sessions now, and why or why not, from what
/// `guardd-linux` gave: Ok with what lets it, Err with what keeps it from
/// it. The file's fault comes first, since recording it again mends it; the
/// machine's after, in the order the daemon judges them
/// (`crates/linux-client/src/binding.rs`). This says what the machine and
/// the file allow; each open is still judged as it comes, so a tool under a
/// tracer, in another user namespace or started before the daemon binds
/// nothing whatever this says.
pub fn binds(t: &ToolBinding, l: &LinuxStatus) -> Result<String, String> {
    match t.file.as_str() {
        "recorded" => {}
        "differs" => {
            return Err("its file's SHA-256 is not the one recorded, as after a change by hand; the installer's apt hook records it \
                        again after each run of dpkg, once it is its package's own"
                .into());
        }
        "unhashed" => return Err("its file could not be hashed: longer than guardd-linux hashes, not read whole, or changed while read".into()),
        _ => return Err("its file is missing, is not a regular file, or it or a folder above it is not root's alone".into()),
    }
    // The scope as it is now first: while it is low a restart alone mends
    // nothing.
    let Some(scope) = l.ptrace_scope.as_deref() else {
        return Err("Yama's ptrace_scope could not be read".into());
    };
    if !matches!(scope, "2" | "3") {
        return Err(format!("Yama's ptrace_scope is {scope}, and a tool binds only at 2 or 3, where no other process of its user can change its code"));
    }
    if l.scope_seen_low {
        return Err("Yama's ptrace_scope has been below 2, or could not be read, since guardd-linux started, so no tool binds until \
                    guardd-linux starts again"
            .into());
    }
    let Some(pattern) = l.core_pattern.as_deref() else {
        return Err("kernel.core_pattern could not be read, so where a dump of it would go is not known".into());
    };
    if let Some(program) = pattern.strip_prefix('|') {
        return Err(format!(
            "core dumps are piped to {}, which is given a dump whatever a core limit says, so a dump of it could reach its user",
            program.split_whitespace().next().unwrap_or("a program")
        ));
    }
    if !l.session_cores_zero {
        return Err("core dumps go to a file, but the programs sessions start keep the core limit they were given, and a tool binds \
                    only with a hard core limit of 0; --bind-tools gives each a limit of 0"
            .into());
    }
    Ok(format!(
        "Its file is root's alone and its SHA-256 the one recorded, ptrace_scope is {scope}, core dumps go to a file and every \
         program a session starts has a core limit of 0. It binds as a program guardd-linux saw start, untraced and in \
         guardd-linux's own user namespace."
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The view on a machine with neither agent's hook.
    fn coverage_view(st: Option<&Status>, setup_conf: Option<&str>, os_release: Option<&str>) -> crate::coverage::View {
        super::coverage_view(st, setup_conf, os_release, crate::coverage::Hook::Missing, crate::coverage::Hook::Missing)
    }

    #[test]
    fn coverage_says_whether_each_agent_is_told_why() {
        use crate::coverage::Hook;
        let said = |claude, codex| super::coverage_view(None, None, None, claude, codex).notes;
        let has = |notes: &[crate::coverage::Note], ok: Option<bool>, start: &str| notes.iter().any(|n| n.ok == ok && n.text.starts_with(start));
        let both = said(Hook::Installed, Hook::Installed);
        assert!(has(&both, None, "Guard's hook for Claude Code: installed.") && has(&both, None, "Guard's hook for Codex: installed."));
        let st = Status { hooks: Some(vec![control::protocol::HookAsked { kind: AgentKind::ClaudeCode, last_unix: Some(1_000), in_last_session: true }]), ..status() };
        let asked = super::coverage_view(Some(&st), None, None, Hook::Installed, Hook::Installed).notes;
        assert!(has(&asked, Some(true), "Guard's hook for Claude Code: installed, last asked "));
        let neither = said(Hook::NotGuards, Hook::NotGuards);
        assert!(has(&neither, Some(false), "Claude Code is NOT told why") && has(&neither, Some(false), "Codex is NOT told why"));
    }
    use control::protocol::{
        BUS_REFUSED, BUS_TOLD, Caller, GuardsSource, GuardsView, LinuxOutside, LinuxSelfProtection, MARKS_FILESYSTEM, MARKS_INODES,
        OUTSIDE_BULK, OUTSIDE_BUS_PROXY, OUTSIDE_CORE, OUTSIDE_KEPT, OUTSIDE_NET, OUTSIDE_NET_NAMES, OUTSIDE_NET_SENT, OUTSIDE_PLACES, OUTSIDE_PROC, OUTSIDE_READS,
        OUTSIDE_RECEIVED, OUTSIDE_SIGN_IN, OUTSIDE_STAMPS,
    };
    use model::AgentKind;

    pub(crate) fn linux() -> LinuxStatus {
        LinuxStatus {
            ptrace_scope: Some("2".into()),
            scope_seen_low: false,
            core_pattern: Some("core".into()),
            suid_dumpable: Some("0".into()),
            session_cores_zero: true,
            consumers_file: Some("/etc/guard-linux/consumers".into()),
            tools: vec![git("recorded")],
            watched_since_unix: None,
            self_protection: LinuxSelfProtection { privilege: true, guard_files: true, polkit_socket: true, polkit_rule: true },
            notifications: true,
            outside: Some(Box::new(loaded())),
            marks: Some(MARKS_FILESYSTEM.into()),
            footholds: None,
            volumes: None,
            agent_programs: None,
            unmarked: None,
            log_level: None,
            traces: Some(Traces::Refused),
            disguise: None,
            history_told: Some(true),
            system: None,
        }
    }

    /// Every group of Guard's BPF programs loaded, the session bus refused
    /// to sessions, which reach it through Guard's bus proxy.
    pub(crate) fn loaded() -> LinuxOutside {
        LinuxOutside {
            groups: [OUTSIDE_CORE, OUTSIDE_RECEIVED, OUTSIDE_SIGN_IN, OUTSIDE_BUS_PROXY, OUTSIDE_PLACES, OUTSIDE_READS, OUTSIDE_STAMPS, OUTSIDE_PROC, OUTSIDE_BULK, OUTSIDE_KEPT]
                .map(str::to_owned)
                .to_vec(),
            not_loaded: String::new(),
            kept_before: true,
            session_bus: BUS_REFUSED.into(),
            bus_proxy: Some("/run/user/%U/guard-bus".into()),
            bulk_birth: true,
            ..LinuxOutside::default()
        }
    }

    /// R-014 on Linux: enforced in part wherever its programs run or the
    /// daemon sees opens, never whole, each residual named; only opens for
    /// writing where the programs are not loaded; off where neither;
    /// A path the start left to a thread of its own, being on a share, is
    /// said not marked on every row that reads Enforced, with the first few
    /// and how many more, and the rows read without it when none is left.
    #[test]
    fn a_path_on_a_share_not_marked_yet_is_said_on_the_rows_that_read_enforced() {
        use crate::coverage::State;
        let said = |unmarked: Vec<String>, mode: &str| {
            let mut st = status();
            st.mode = mode.into();
            st.linux.as_mut().unwrap().unmarked = Some(unmarked).filter(|u| !u.is_empty()).map(Box::new);
            let v = coverage_view(Some(&st), None, None);
            let r = row(&v, "Guard itself");
            (r.read_state, r.read.clone())
        };
        let (state, read) = said(Vec::new(), "enforce");
        assert_eq!((state, read.as_str()), (State::Enforced, "Enforced (R-008)"), "none left: as before");
        let (state, read) = said(vec!["/home/dev: not marked yet, since it is on a nfs4 file system, which has not answered".into()], "enforce");
        assert_eq!(state, State::Bypassable);
        assert!(read.starts_with("Enforced in part (R-008): NOT marked yet, so opens there are not judged until each is: /home/dev: not marked yet, since it is on a nfs4 file system"), "{read}");
        let many: Vec<String> = (0..5).map(|i| format!("/h{i}: not marked yet")).collect();
        let (_, read) = said(many, "enforce");
        assert!(read.contains("/h2: not marked yet, and 2 more") && !read.contains("/h3"), "{read}");
        let (state, read) = said(vec!["/home/dev: x".into()], "observe");
        assert_eq!(state, State::Observe, "{read}");
        assert!(!read.contains("NOT marked yet"), "observe mode refuses nothing, so nothing is said of marks: {read}");
        assert_eq!(unmarked_said(&[]), "");
    }

    /// R-100's row and line: a mail store refused and a history write told
    /// with the setting told, the history not told with it off, observed in
    /// observe mode, and the setting not said by an older daemon.
    #[test]
    fn the_row_of_mail_stores_and_history_follows_the_setting() {
        use crate::coverage::State;
        let with = |f: &dyn Fn(&mut Status)| {
            let mut st = status();
            f(&mut st);
            let v = coverage_view(Some(&st), None, None);
            let r = row(&v, "mail stores and history");
            assert_eq!(r.rule, "R-100");
            (r.read_state, r.read.clone(), status_text(&st, None))
        };
        let (state, read, said) = with(&|_| {});
        assert_eq!(
            (state, read.as_str()),
            (State::Enforced, "Enforced (R-100): a mail store is refused; a write to a history file in /home or /root is refused by R-044 first, and told by this rule, never refused, only for one in another home")
        );
        assert!(
            said.lines().any(|l| l == "History: told, but the records rule (R-044) is refused, so a session's write to a history in /home or /root is refused by it first; rule R-100 tells a write to a history in another home, once for each file, and never refuses it."),
            "{said}"
        );
        let (_, read, said) = with(&|st| st.linux.as_mut().unwrap().traces = Some(Traces::Told));
        assert!(read.ends_with("a write to a history file in /home or /root is let through and told by R-044 first, and told by this rule only for one in another home"), "{read}");
        assert!(said.lines().any(|l| l.starts_with("History: told, but the records rule (R-044) is told, so ") && l.contains("let through and told by it first")), "{said}");
        for traces in [Some(Traces::Off), None, Some(Traces::Unknown)] {
            let (_, read, said) = with(&|st| st.linux.as_mut().unwrap().traces = traces);
            assert!(read.ends_with("a write to a history file is told, never refused"), "{traces:?}: {read}");
            assert!(said.lines().any(|l| l == "History: told. A session's write to the history a shell or a command keeps is let through and told, once for each file (rule R-100); it is never refused."), "{traces:?}: {said}");
        }
        let (state, read, said) = with(&|st| st.linux.as_mut().unwrap().history_told = Some(false));
        assert_eq!((state, read.as_str()), (State::Enforced, "Enforced (R-100): a mail store is refused; a write to a history file is not told (--history off)"));
        assert!(said.contains("History: off. A session's write to the history a shell or a command keeps is not told (rule R-100); the mail stores are refused whatever it says."), "{said}");
        let (state, read, _) = with(&|st| st.mode = "observe".into());
        assert_eq!(state, State::Observe, "{read}");
        assert!(read.starts_with("Observe only (R-100): a mail store is logged, not refused;"), "{read}");
        let (_, read, said) = with(&|st| st.linux.as_mut().unwrap().history_told = None);
        assert!(read.contains("this guardd-linux does not say whether a write to a history file is told"), "{read}");
        assert!(!said.contains("History:"), "an older daemon: no line");
    }

    /// observed in observe mode; not known from an older daemon; and said
    /// by `guard status` in a line of its own.
    #[test]
    fn the_rows_of_bulk_changes_follow_the_programs_and_the_marks() {
        use crate::coverage::State;
        let with = |f: &dyn Fn(&mut Status)| {
            let mut st = status();
            f(&mut st);
            let v = coverage_view(Some(&st), None, None);
            let r = row(&v, "bulk changes");
            (r.read_state, r.read.clone(), status_text(&st, None))
        };
        let (state, read, said) = with(&|_| {});
        assert_eq!(state, State::Bypassable, "{read}");
        assert!(read.starts_with("Enforced in part (R-014): "), "{read}");
        // Every residual, the one list the documents name too.
        for want in BULK_LEFT {
            assert!(read.contains(want), "{want}: {read}");
        }
        assert!(!read.contains("let through uncounted until"), "a build folder not judged is counted: {read}");
        assert!(!read.contains("birth") && !read.contains("--marks inodes"), "{read}");
        let line = said.lines().find(|l| l.starts_with("Bulk changes (R-014): ")).unwrap_or_default().to_owned();
        assert!(line.contains("refused past 50 within ten seconds") && line.contains("but only in part") && line.contains("build folder"), "{said}");
        assert!(!line.contains("birth"), "{line}");
        // The moved map's fill, said with its room.
        let (_, _, said) = with(&|st| st.linux.as_mut().unwrap().outside.as_mut().unwrap().moved_marks = 12_000);
        assert!(said.contains("12000 of 16384 folders are marked as moved"), "{said}");
        let (_, _, said) = with(&|_| {});
        assert!(!said.contains("marked as moved"), "none marked: not said");
        // No birth read: said, as more is counted, not as a residual.
        let (state, read, said) = with(&|st| st.linux.as_mut().unwrap().outside.as_mut().unwrap().bulk_birth = false);
        assert!(state == State::Bypassable && !read.contains("birth"), "{read}");
        assert!(said.contains("No file's birth is read in the kernel, so a session's own new files count too."), "{said}");
        // Opens not seen under --marks inodes.
        let (state, read, _) = with(&|st| st.linux.as_mut().unwrap().marks = Some(MARKS_INODES.into()));
        assert!(state == State::Bypassable && read.contains("opens for writing are not seen under --marks inodes"), "{read}");
        // The programs not loaded: the daemon's opens for writing alone.
        let (state, read, said) = with(&|st| st.linux.as_mut().unwrap().outside.as_mut().unwrap().groups.retain(|g| g != OUTSIDE_BULK));
        assert_eq!(state, State::Bypassable);
        assert!(read.starts_with("Enforced in part (R-014): only a session's opens for writing are counted, by guardd-linux; its removals, renames, truncations and hard links by path are NOT"), "{read}");
        assert!(!read.contains("build folder"), "{read}");
        assert!(said.contains("Bulk changes (R-014): ") && said.contains("removals, renames, truncations and hard links by path are NOT counted"), "{said}");
        let (state, read, _) = with(&|st| {
            let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
            o.groups.clear();
            o.not_loaded = "--outside off was given".into();
        });
        assert!(state == State::Bypassable && read.contains("opens for writing are counted") && read.contains("--outside off was given"), "{read}");
        // Neither: off, with why.
        let (state, read, _) = with(&|st| {
            let l = st.linux.as_mut().unwrap();
            l.marks = Some(MARKS_INODES.into());
            l.outside.as_mut().unwrap().groups.retain(|g| g != OUTSIDE_BULK);
        });
        assert_eq!(state, State::Off);
        assert!(read.starts_with("Off (R-014): ") && read.contains("not loaded") && read.contains("--marks inodes"), "{read}");
        // A program the kernel can skip, its own group's alone.
        let (_, read, _) = with(&|st| {
            let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
            o.skippable = "bulkrm run as tracing programs on the full model".into();
            o.skippable_groups = vec![OUTSIDE_BULK.into()];
        });
        assert!(read.contains("bulkrm run as tracing programs"), "{read}");
        let (_, read, _) = with(&|st| {
            let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
            o.skippable = "procopen run as tracing programs on the full model".into();
            o.skippable_groups = vec![OUTSIDE_PROC.into()];
        });
        assert!(!read.contains("procopen"), "{read}");
        let (state, _, said) = with(&|st| st.mode = "observe".into());
        assert_eq!(state, State::Observe);
        assert!(said.contains("Bulk changes (R-014): observed only"), "{said}");
        let (state, read, _) = with(&|st| st.linux.as_mut().unwrap().outside = None);
        assert!(state == State::Unknown && read.starts_with("Not known (R-014)"), "{read}");
        assert_eq!(row(&coverage_view(None, None, None), "bulk changes").read_state, State::Off);
        // The gap says what the rule leaves, whatever its state.
        let v = coverage_view(Some(&status()), None, None);
        let gap = v.gaps.iter().find(|g| g.starts_with("Bulk changes (R-014)")).expect("R-014's gap");
        for left in BULK_LEFT.iter().copied().chain(["birth", "guard status says"]) {
            assert!(gap.contains(left), "{left}: {gap}");
        }
        assert!(!v.gaps.iter().any(|g| g.contains("R-014") && g.contains("not built")), "{:#?}", v.gaps);
    }

    /// R-023 on Linux: off by default (`loaded()` carries neither of its
    /// groups, as the layer is built but not yet turned on), enforced in
    /// part where its judging programs run but the forwarder of names does
    /// not, enforced where both do; observed in observe mode; not known
    /// from an older daemon; and said by `guard status` in a line of its
    /// own.
    #[test]
    fn the_rows_of_the_network_layer_follow_its_programs_and_the_forwarder() {
        use crate::coverage::State;
        let with = |f: &dyn Fn(&mut Status)| {
            let mut st = status();
            f(&mut st);
            let v = coverage_view(Some(&st), None, None);
            let r = row(&v, "the network layer");
            (r.read_state, r.read.clone(), status_text(&st, None))
        };
        // Neither group loaded, as `loaded()` has it by default: off.
        let (state, read, said) = with(&|_| {});
        assert_eq!(state, State::Off, "{read}");
        assert!(read.starts_with("The network layer (R-023): NOT judged") || read.starts_with("Off (R-023): "), "{read}");
        assert!(said.contains("The network layer (R-023): NOT judged"), "{said}");
        // The judges' own group loaded, the forwarder's group not: a
        // genuine partial load failure, enforced in part.
        let judging = |st: &mut Status| {
            let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
            o.groups.push(OUTSIDE_NET.into());
            o.network = control::protocol::NETWORK_ON.into();
        };
        let (state, read, said) = with(&judging);
        assert_eq!(state, State::Bypassable, "{read}");
        assert!(read.starts_with("Enforced in part (R-023): ") && read.contains("could not be loaded"), "{read}");
        assert!(said.contains("could not be loaded"), "{said}");
        // Both groups loaded, but the forwarder's own process not
        // answering: still enforced in part, for a different reason
        let both_groups = |st: &mut Status| {
            judging(st);
            st.linux.as_mut().unwrap().outside.as_mut().unwrap().groups.push(OUTSIDE_NET_NAMES.into());
        };
        let (state, read, said) = with(&both_groups);
        assert_eq!(state, State::Bypassable, "{read}");
        assert!(read.starts_with("Enforced in part (R-023): ") && read.contains("does not answer"), "{read}");
        assert!(said.contains("does not answer"), "{said}");
        // Both groups loaded, and the forwarder answering: enforced.
        let (state, read, said) = with(&|st| {
            both_groups(st);
            st.linux.as_mut().unwrap().outside.as_mut().unwrap().forwarder_up = Some(true);
        });
        assert_eq!(state, State::Enforced, "{read}");
        assert_eq!(read, "Enforced (R-023)");
        assert!(said.contains("The network layer (R-023): a session's connections and sends are judged") && said.contains("redirected to Guard's forwarder"), "{said}");
        assert!(said.contains("Guard's forwarder. How much a session sends is not counted."), "{said}");
        let (state, _, said) = with(&|st| {
            both_groups(st);
            let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
            o.forwarder_up = Some(true);
            o.groups.push(OUTSIDE_NET_SENT.into());
        });
        assert!(state == State::Enforced && !said.contains("a session sends is not counted"), "{said}");
        // The count and the refusal of moves of credentials: each said of
        // itself alone, and both where both are not to be had.
        for (counted, moves) in [(true, true), (true, false), (false, true), (false, false)] {
            let (state, _, said) = with(&|st| {
                both_groups(st);
                let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
                o.forwarder_up = Some(true);
                o.groups.retain(|g| moves || g != OUTSIDE_KEPT);
                o.groups.extend(counted.then(|| OUTSIDE_NET_SENT.to_owned()));
            });
            let says = (said.contains("How much a session sends is not counted."), said.contains("or of a credential, is NOT refused (R-006)"));
            assert_eq!((state, says), (State::Enforced, (!counted, !moves)), "{said}");
        }
        let (_, _, said) = with(&|_| {});
        assert!(said.contains("The network layer (R-023): NOT judged") && !said.contains("a session sends is not counted"), "{said}");
        // Observe mode: observed, whatever the programs.
        let (state, _, said) = with(&|st| {
            judging(st);
            st.mode = "observe".into();
        });
        assert_eq!(state, State::Observe);
        assert!(said.contains("The network layer (R-023): observed only"), "{said}");
        // Not known from an older daemon.
        let (state, read, _) = with(&|st| st.linux.as_mut().unwrap().outside = None);
        assert!(state == State::Unknown && read.starts_with("Not known (R-023)"), "{read}");
        assert_eq!(row(&coverage_view(None, None, None), "the network layer").read_state, State::Off);
    }

    /// R-023 on Linux follows the switch, not only the groups: told with
    /// both groups loaded and the forwarder answering is told, not refused,
    /// in `guard coverage` and `guard status`; told keeps saying what is left
    /// in part; a daemon that does not say how it is set is not known, even
    /// with the groups loaded; with the layer off, no group loads and the row
    /// stays off whatever the word; and `on` is as it was.
    #[test]
    fn the_network_row_follows_the_switch_and_not_only_the_groups() {
        use crate::coverage::State;
        use control::protocol::{NETWORK_OFF, NETWORK_ON, NETWORK_TOLD};
        let with = |network: &str, names: bool, forwarder: Option<bool>, mode: &str| {
            let mut st = status();
            st.mode = mode.into();
            let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
            o.groups.push(OUTSIDE_NET.into());
            if names {
                o.groups.push(OUTSIDE_NET_NAMES.into());
            }
            o.forwarder_up = forwarder;
            o.network = network.into();
            let v = coverage_view(Some(&st), None, None);
            let r = row(&v, "the network layer");
            (r.read_state, r.read.clone(), status_text(&st, None))
        };
        let (state, read, said) = with(NETWORK_TOLD, true, Some(true), "enforce");
        assert_eq!(state, State::Bypassable, "{read}");
        assert!(read.starts_with("Told, not refused (R-023): a refusal that would have been made is recorded and let through"), "{read}");
        assert!(!read.contains("Enforced") && !read.contains("does not answer"), "{read}");
        assert!(said.contains("The network layer (R-023): TOLD, not refused") && said.contains("let through and recorded"), "{said}");
        assert!(!said.contains("redirected to Guard's forwarder"), "told is not said to be enforced: {said}");
        let (state, read, said) = with(NETWORK_TOLD, true, Some(false), "enforce");
        assert_eq!(state, State::Bypassable);
        assert!(read.starts_with("Told, not refused (R-023)") && read.contains("Also, Guard's forwarder of names does not answer"), "{read}");
        assert!(!read.contains("refused every name") && read.contains("go to the resolver asked, an install or build script's told"), "told refuses no lookup: {read}");
        assert!(said.contains("TOLD, not refused") && said.contains("does not answer"), "{said}");
        let (state, read, _) = with(NETWORK_TOLD, false, Some(true), "enforce");
        assert!(state == State::Bypassable && read.contains("could not be loaded"), "{read}");
        let (state, read, said) = with(NETWORK_TOLD, true, Some(true), "observe");
        assert_eq!(state, State::Bypassable, "told is told in observe mode: {read}");
        assert!(said.contains("TOLD, not refused"), "{said}");
        let (state, read, said) = with("", true, Some(true), "enforce");
        assert_eq!(state, State::Unknown, "{read}");
        assert!(read.starts_with("Not known (R-023)") && read.contains("how R-023 is set"), "{read}");
        assert!(said.contains("The network layer (R-023): not known"), "{said}");
        let (state, read, said) = with(NETWORK_ON, true, Some(true), "enforce");
        assert_eq!((state, read.as_str()), (State::Enforced, "Enforced (R-023)"));
        assert!(said.contains("redirected to Guard's forwarder"), "{said}");
        let (_, read, _) = with(NETWORK_ON, true, Some(false), "enforce");
        assert!(read.contains("install and build scripts are refused every name"), "{read}");
        let (state, read, _) = with(NETWORK_ON, true, Some(true), "observe");
        assert_eq!(state, State::Observe, "{read}");
        // Off sets no group: the row is off, with the word as the daemon gave it.
        let mut st = status();
        st.linux.as_mut().unwrap().outside.as_mut().unwrap().network = NETWORK_OFF.into();
        let v = coverage_view(Some(&st), None, None);
        assert_eq!(row(&v, "the network layer").read_state, State::Off);
        // A word that is no switch's, or off with the judges loaded, is read
        // as not known, never as on.
        for odd in ["sometimes", NETWORK_OFF] {
            let (state, read, _) = with(odd, true, Some(true), "enforce");
            assert_eq!(state, State::Unknown, "{odd}: {read}");
        }
    }

    /// What R-014 costs the developer on Linux, which the security model's
    /// R-014 paragraph names in these words.
    const BULK_COSTS: [&str; 11] = [
        "an exchange counts at both ends, and twice where the bpf LSM runs",
        "a hard link of your file outside the project counts as a change, so a local clone or a link-based copy of another of your repositories can pass the limit",
        "a change below a build folder not judged yet counts until the judgement lands",
        "on a file system other than ext4 a build folder a program asks about is judged to have no marker",
        "a project marker past a folder's first 4,096 entries is not seen, and a judge kept busy leaves a build folder counted until it is judged",
        "past 4,095 sessions running at once the rest share one count and one cool-down",
        "a session whose root's folder cannot be read counts every change",
        "an open whose access cannot be told counts as a write",
        "a folder moved into a session's project while it runs counts against that session",
        "a moved folder's mark stays while the folder is there, on a file system other than ext4 until the machine restarts, and once the moved map is full a session's rename of a folder is refused",
        "on a file system with no birth read a session's own new files count",
    ];

    /// The security model names every cost of R-014 on Linux in these words.
    #[test]
    fn the_security_model_names_every_cost_of_bulk_changes() {
        let model = include_str!("../../../docs/security-model.md").replace('\u{2019}', "'");
        let r014 = model.find("**On Linux, R-014 counts").map(|i| &model[i..]).expect("the R-014 paragraph");
        let r014 = &r014[..r014.find("\n\n").unwrap_or(r014.len())];
        for cost in BULK_COSTS {
            assert!(r014.contains(cost), "{cost}");
        }
    }

    /// The coverage page names what R-014 leaves on Linux in the row's own
    /// words, a curly apostrophe read as a straight one.
    #[test]
    fn the_coverage_page_names_every_residual_of_bulk_changes_the_row_names() {
        let page = include_str!("../../../docs/attack-coverage.md").replace('\u{2019}', "'");
        for left in BULK_LEFT {
            assert!(page.contains(left), "{left}");
        }
    }

    /// R-045's row: told, and not refused, where the daemon says told; off
    /// where it says off, or Guard is not running; not known from an older
    /// daemon, or one that names a setting this `guard` does not.
    #[test]
    fn the_row_of_disguised_names_follows_the_setting() {
        use crate::coverage::State;
        use control::protocol::LinuxDisguise;
        let name = "disguised names and programs";
        let with = |setting: Option<&str>| {
            let mut st = status();
            st.linux.as_mut().unwrap().disguise = setting.map(|s| Box::new(LinuxDisguise { setting: s.into() }));
            let v = coverage_view(Some(&st), None, None);
            let r = row(&v, name);
            (r.rule.clone(), r.read_state, r.read.clone(), r.use_state)
        };
        let (rule, state, read, used) = with(Some("told"));
        assert_eq!((rule.as_str(), state, used), (policy::disguise::RULE, State::Bypassable, State::None));
        assert!(read.starts_with(&format!("Told, not refused ({}): ", policy::disguise::RULE)) && read.contains("outside every session is not judged"), "{read}");
        let (_, state, read, _) = with(Some("off"));
        assert_eq!(state, State::Off);
        assert_eq!(read, format!("Off ({}): --disguise off, so no disguised name or program is told", policy::disguise::RULE));
        for other in [None, Some("refused"), Some("")] {
            let (_, state, read, _) = with(other);
            assert_eq!((state, read.as_str()), (State::Unknown, "Not reported by this guardd-linux"), "{other:?}");
        }
        let v = coverage_view(None, None, None);
        assert_eq!((row(&v, name).read_state, row(&v, name).read.as_str()), (State::Off, "Off"));
    }

    fn git(file: &str) -> ToolBinding {
        ToolBinding { name: "git".into(), path: "/usr/bin/git".into(), file: file.into() }
    }

    pub(crate) fn status() -> Status {
        Status {
            canaries: None,
            pid: 812,
            version: "0.0.1".into(),
            started_unix: 1_795_000_000,
            run: "linux-2026-11-26T09:59:00".into(),
            mode: "enforce".into(),
            roots: vec!["claude_code:path:/home/*/.local/share/claude/versions/*".into(), "install_script:npm".into()],
            consumers: vec!["git".into()],
            protected_known: Some(12),
            guards: GuardsView {
                file: None,
                source: GuardsSource::None,
                note: "Guard on Linux applies no exception and no pause".into(),
                exceptions: vec![],
                pause_until_unix: None,
                unattributed: None,
                hosts: Vec::new(),
            },
            blocks_seen: 3,
            blocks_since_start: 3,
            caller: Caller { uid: 1000, session: None, kind: None },
            self_protection: true,
            self_protection_note: String::new(),
            listing: None,
            linux: Some(linux()),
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

    /// The roots for code from outside: `guard status` and `guard
    /// coverage` say each switch as guardd-linux runs it, and for the
    /// exposed kind how its listeners are marked, how many are, and any
    /// listens lost; from a daemon that does not say them, that it does
    /// not.
    #[test]
    fn status_says_what_the_log_is_missing_and_nothing_where_nothing_is() {
        let with = |dropped| Status { decision_log: Some(Box::new(control::protocol::DecisionLogStatus { written: Some(9), dropped, lost: Some(0), kernel: Some(0), late: Some(0), late_refused: Some(0), held_back: Some(0) })), ..status() };
        assert!(status_text(&with(Some(3)), None).contains("Guard's log is missing 3 records since it started: 3 that came faster than Guard could write them."));
        for quiet in [with(Some(0)), with(None), status()] {
            assert!(!status_text(&quiet, None).contains("missing"));
            assert!(!status_text(&quiet, None).contains("on purpose"));
        }
        let mut held = with(Some(0));
        held.decision_log.as_mut().unwrap().held_back = Some(4);
        let text = status_text(&held, None);
        assert!(text.contains("Guard has left 4 records out of its log on purpose since it started: ") && !text.contains("missing"), "{text}");
    }

    #[test]
    fn status_and_coverage_say_each_foothold_switch() {
        use control::protocol::LinuxFootholds;
        let with = |h: Option<LinuxFootholds>| {
            let mut st = status();
            st.linux.as_mut().unwrap().footholds = h.map(Box::new);
            st
        };
        let note = |st: &Status| coverage_view(Some(st), None, None).notes.into_iter().find(|n| n.text.starts_with("Roots from outside")).expect("the note");
        let old = with(None);
        assert!(status_text(&old, None).contains("Roots from outside: this guardd-linux does not say them"));
        let off = with(Some(LinuxFootholds { remote: "off".into(), exposed: "off".into(), ..Default::default() }));
        let text = status_text(&off, None);
        assert!(text.contains("Roots from outside: remote logins off; content handlers' children off; listeners' children off, so what an SSH login, a content handler or a listener starts is yours, in no session, as before."), "{text}");
        assert_eq!(note(&off).ok, Some(true));
        let on = with(Some(LinuxFootholds { remote: "off".into(), exposed: "told".into(), listing_interval_s: 60, at_listen: true, marked: 3, ..Default::default() }));
        let text = status_text(&on, None);
        assert!(
            text.contains("listeners' children told: what a process listening beyond loopback starts that is not its own code is a session of its own, its refusals told but R-008's, R-013's, R-016's, R-017's, R-018's, R-027's and R-028's; each listener marked as it listens and by a listing every 60 s; 3 marked now."),
            "{text}"
        );
        assert!(note(&on).ok == Some(true) && note(&on).text.contains("listeners' children told"));
        let alone = with(Some(LinuxFootholds {
            remote: "told".into(),
            exposed: "refused".into(),
            listing_interval_s: 3600,
            at_listen: false,
            at_listen_not: "Guard's BPF programs are not loaded: --outside off was given".into(),
            lost: 2,
            ..Default::default()
        }));
        let text = status_text(&alone, None);
        assert!(text.contains("remote logins told") && text.contains("listeners' children refused"), "{text}");
        assert!(text.contains("MARKED BY THE LISTING ALONE, every 3600 s, so what a listener starts before then is in no session (Guard's BPF programs are not loaded: --outside off was given)"), "{text}");
        assert!(text.contains("2 listens lost since the start, each followed by a listing at once"), "{text}");
        assert_eq!(note(&alone).ok, Some(false), "the listing alone: a gap");
        // The last listing that marks not whole: said, with the holders it left
        // unjudged, and a gap.
        let short = with(Some(LinuxFootholds { remote: "off".into(), exposed: "told".into(), listing_interval_s: 60, at_listen: true, marking_not_whole: true, unjudged: 12, ..Default::default() }));
        let text = status_text(&short, None);
        assert!(text.contains("THE LAST LISTING THAT MARKS WAS NOT WHOLE, 12 holders beyond loopback left unjudged"), "{text}");
        assert_eq!(note(&short).ok, Some(false), "a listing that marks, not whole: a gap");
        let walk = with(Some(LinuxFootholds { remote: "off".into(), exposed: "told".into(), at_listen: true, marking_not_whole: true, ..Default::default() }));
        assert!(status_text(&walk, None).contains("its walk or its sockets not read whole"));
        // What of the kind does not run, said, and a gap.
        let bare = with(Some(LinuxFootholds {
            remote: "off".into(),
            exposed: "told".into(),
            at_listen: true,
            not_running: vec!["THE SOCKETS AS GOOD AS ROOT ARE NOT REFUSED to an exposed session, since Guard's BPF programs do not run".into()],
            ..Default::default()
        }));
        let text = status_text(&bare, None);
        assert!(text.contains("; THE SOCKETS AS GOOD AS ROOT ARE NOT REFUSED to an exposed session, since Guard's BPF programs do not run"), "{text}");
        assert_eq!(note(&bare).ok, Some(false), "the sockets not refused: a gap");
        // The content switch: off, said alike; on, with the handlers it marks
        // by; what of it does not run, a handler left out among it, said and a
        // gap.
        let content_off = with(Some(LinuxFootholds { remote: "off".into(), content: "off".into(), exposed: "off".into(), ..Default::default() }));
        let text = status_text(&content_off, None);
        assert!(
            text.contains("Roots from outside: remote logins off; content handlers' children off; listeners' children off, so what an SSH login, a content handler or a listener starts is yours, in no session, as before."),
            "{text}"
        );
        let content = with(Some(LinuxFootholds {
            remote: "off".into(),
            content: "told".into(),
            handlers: vec!["browser".into(), "mediator".into()],
            exposed: "off".into(),
            ..Default::default()
        }));
        let text = status_text(&content, None);
        assert!(
            text.contains("content handlers' children told: what a handler named by its packaged files starts that is not its own code is a session of its own, its refusals told but R-008's, R-013's, R-016's, R-017's, R-018's, R-027's and R-028's; handlers browser, mediator"),
            "{text}"
        );
        assert_eq!(note(&content).ok, Some(true));
        let short = with(Some(LinuxFootholds {
            remote: "off".into(),
            content: "refused".into(),
            handlers: vec!["browser".into()],
            content_not: vec!["CONTENT HANDLER viewer HAS NO CONFIRMED IMAGE: it is marked by its path alone".into()],
            exposed: "off".into(),
            ..Default::default()
        }));
        let text = status_text(&short, None);
        assert!(text.contains("content handlers' children refused") && text.contains("; CONTENT HANDLER viewer HAS NO CONFIRMED IMAGE"), "{text}");
        assert_eq!(note(&short).ok, Some(false), "a handler with no confirmed image: a gap");
        // From a daemon older than the content switch, which says none: off.
        let older = with(Some(LinuxFootholds { remote: "off".into(), exposed: "told".into(), at_listen: true, listing_interval_s: 60, ..Default::default() }));
        assert!(status_text(&older, None).contains("content handlers' children off"));
    }

    #[test]
    fn a_recorded_tool_binds_only_while_the_machine_is_set_for_it() {
        let l = linux();
        let ok = binds(&git("recorded"), &l).expect("binds");
        assert!(ok.contains("ptrace_scope is 2") && ok.contains("core limit of 0"), "{ok}");
        let why = |t: ToolBinding, l: LinuxStatus| binds(&t, &l).expect_err("binds nothing");
        assert!(why(git("differs"), linux()).contains("not the one recorded"));
        assert!(why(git("unhashed"), linux()).contains("could not be hashed"));
        assert!(why(git("unsafe"), linux()).contains("not root's alone"));
        assert!(why(git("recorded"), LinuxStatus { scope_seen_low: true, ..linux() }).contains("until guardd-linux starts again"));
        assert!(why(git("recorded"), LinuxStatus { ptrace_scope: Some("1".into()), ..linux() }).contains("ptrace_scope is 1"));
        assert!(why(git("recorded"), LinuxStatus { ptrace_scope: None, ..linux() }).contains("could not be read"));
        let piped = LinuxStatus { core_pattern: Some("|/usr/share/apport/apport -p%p".into()), ..linux() };
        assert!(why(git("recorded"), piped).contains("piped to /usr/share/apport/apport"));
        let cores = why(git("recorded"), LinuxStatus { session_cores_zero: false, ..linux() });
        assert!(cores.contains("--bind-tools"), "{cores}");
        // The file's fault comes first: it is what recording again mends.
        let both = LinuxStatus { ptrace_scope: Some("1".into()), ..linux() };
        assert!(why(git("differs"), both).contains("not the one recorded"));
        // A scope low now is said as it is: a restart alone mends nothing.
        let low_now = why(git("recorded"), LinuxStatus { scope_seen_low: true, ptrace_scope: Some("1".into()), ..linux() });
        assert!(low_now.contains("ptrace_scope is 1") && !low_now.contains("starts again"), "{low_now}");
    }

    /// Status says a restart is needed only once the scope is 2 or 3 again;
    /// while it is low, that raising it and then a restart are.
    #[test]
    fn status_asks_for_a_restart_only_when_one_would_help() {
        let line = |l: LinuxStatus| {
            let mut st = status();
            st.linux = Some(l);
            status_text(&st, None).lines().find(|x| x.starts_with("Yama's ptrace_scope")).unwrap_or_default().to_owned()
        };
        let low_now = line(LinuxStatus { scope_seen_low: true, ptrace_scope: Some("1".into()), ..linux() });
        assert_eq!(
            low_now,
            "Yama's ptrace_scope: 1. A tool binds only at 2 or 3, where no process of its user can change its code; once it is raised, \
             guardd-linux must start again before any tool binds."
        );
        let raised = line(LinuxStatus { scope_seen_low: true, ..linux() });
        assert_eq!(
            raised,
            "Yama's ptrace_scope: 2. It has been below 2, or could not be read, since guardd-linux started, so no tool binds until it \
             starts again."
        );
        assert_eq!(line(linux()), "Yama's ptrace_scope: 2.");
    }

    #[test]
    fn status_says_what_runs_what_binds_and_what_linux_lacks() {
        let text = status_text(&status(), Some("# Written by Guard\nbind_tools=yes\n"));
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[0].starts_with("Guard is running and enforcing (guardd-linux pid 812, since "), "{text}");
        assert!(lines[0].ends_with(", run linux-2026-11-26T09:59:00)."), "{text}");
        for want in [
            "Rules: 2 agent roots, 1 consumer, 12 protected files known by inode.",
            "  agent root  claude_code:path:/home/*/.local/share/claude/versions/*",
            "  git  /usr/bin/git: binds from sessions.",
            "--bind-tools: on.",
            "Yama's ptrace_scope: 2.",
            "Self-protection: on. A session is refused running a program that can make it root (R-027),",
            "Exceptions and pause: none: Guard on Linux applies no exception and no pause.",
            "Blocks of yours since guardd-linux started: 3, of the newest 1,000 it keeps. guard log shows them.",
        ] {
            assert!(lines.iter().any(|l| l.starts_with(want)), "{want:?} in\n{text}");
        }
        // gh, which the installer records when it finds it, is said not to be.
        assert!(text.contains("  gh  /usr/bin/gh: not recorded, so it binds nothing"), "{text}");
        let off = status_text(&status(), Some("bind_tools=no\n"));
        assert!(off.contains("--bind-tools: off, as by default"), "{off}");
        let none = status_text(&status(), None);
        assert!(none.contains("--bind-tools: no choice recorded"), "{none}");
        assert!(!none.contains("  gh  "), "the installer's tools are named only when it installed Guard");
        // Observe mode, and a caller inside a session.
        let mut st = status();
        st.mode = "observe".into();
        st.caller = Caller { uid: 1000, session: Some("800.1".into()), kind: Some(AgentKind::ClaudeCode) };
        let seen = status_text(&st, None);
        assert!(seen.starts_with("Guard is running and only observing: it refuses nothing (guardd-linux pid 812"), "{seen}");
        assert!(seen.contains("This command runs inside a session started by Claude Code (800.1), so it is shown only that session's blocks."), "{seen}");
        // No consumer at all.
        let mut bare = status();
        bare.consumers.clear();
        bare.linux = Some(LinuxStatus { tools: vec![], ..linux() });
        assert!(status_text(&bare, None).contains("No tool is bound by its file, so every credential is refused to every session process, its own tool included."));
    }

    /// A count of the caller's own blocks is said as its own, and root's as
    /// every account's.
    #[test]
    fn status_says_whose_blocks_it_counts() {
        let mut st = status();
        st.caller = Caller { uid: 0, session: None, kind: None };
        assert!(status_text(&st, None).contains("\nBlocks since guardd-linux started, of every account: 3. guard log shows them.\n"));
    }

    /// Status says whether a notifier watches for this account, from
    /// guardd-linux's own watchers, and plainly that a session can stop,
    /// mask or replace it with no root.
    #[test]
    fn status_says_whether_a_notifier_watches_and_that_a_session_can_stop_it() {
        let line = |st: &Status| status_text(st, None).lines().find(|l| l.starts_with("Notifier:")).unwrap_or_default().to_owned();
        let mut st = status();
        assert_eq!(
            line(&st),
            "Notifier: none is watching for you, so you are told of no block. The desktop session starts guard notify; any \
             session can stop, mask or replace it, since it runs as you, with no root. /usr/local/bin/guard log shows every \
             block."
        );
        st.linux = Some(LinuxStatus { watched_since_unix: Some(1_795_000_100), ..linux() });
        assert_eq!(
            line(&st),
            format!(
                "Notifier: a program of yours outside any session has watched for blocks since {}, as guard notify does. Any \
                 session can stop, mask or replace it, since it runs as you, with no root. /usr/local/bin/guard log shows every \
                 block.",
                time::stamp(1_795_000_100)
            )
        );
        let v = coverage_view(Some(&status()), None, None);
        assert!(v.gaps.iter().any(|g| g.contains("stop it, mask it or replace it") && g.contains("with no root")), "{:#?}", v.gaps);
        assert!(v.gaps.iter().any(|g| g.starts_with("Mail stores and history (R-100)") && g.contains("known by its name alone, not by its inode") && g.contains("--history off tells none")), "{:#?}", v.gaps);
    }

    const UBUNTU: &str = "PRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n";

    fn row<'a>(v: &'a crate::coverage::View, name: &str) -> &'a crate::coverage::Row {
        v.rows.iter().find(|r| r.name == name).unwrap_or_else(|| panic!("no row {name}"))
    }

    /// Each credential Linux protects, with Read refused and Use through a
    /// bound tool or the SSH agent said honestly, the layers Linux lacks
    /// shown off, and every known gap listed.
    #[test]
    fn coverage_shows_linuxs_real_coverage_gaps_included() {
        use crate::coverage::State;
        let v = coverage_view(Some(&status()), Some("bind_tools=yes\n"), Some(UBUNTU));
        assert!(v.running && v.headline.starts_with("Guard is running and enforcing on Linux"), "{}", v.headline);
        let aws = row(&v, "AWS credentials");
        assert_eq!((aws.read_state, aws.read.as_str()), (State::Enforced, "Enforced (R-001)"));
        assert_eq!((aws.use_state, aws.used.as_str()), (State::Blocked, "Blocked: no aws is bound, so nothing in a session can use it"));
        // git is bound and binds: its use, and so its read, are bypassable.
        let git = row(&v, "git credential store");
        assert_eq!((git.read_state, git.use_state), (State::Bypassable, State::Bypassable));
        assert_eq!(git.used, "Bypassable: an agent can have git act with it");
        assert!(git.why.as_deref().is_some_and(|w| w.contains("it can run git")), "{:?}", git.why);
        // gh is not recorded here.
        assert_eq!(row(&v, "GitHub CLI token").use_state, State::Blocked);
        // Keys are read by no one; the agent is not guarded on Linux.
        let keys = row(&v, "SSH private keys");
        assert_eq!((keys.read_state, keys.use_state), (State::Enforced, State::Bypassable));
        let agent = row(&v, "SSH agent");
        assert_eq!((agent.read_state, agent.use_state), (State::Off, State::Bypassable));
        assert!(agent.used.contains("any session process"), "{}", agent.used);
        assert_eq!(row(&v, "npm token").use_state, State::Blocked);
        let logins = row(&v, "cloud and tool logins");
        assert_eq!((logins.read_state, logins.read.as_str(), logins.use_state), (State::Enforced, "Enforced (R-015)", State::Blocked));
        assert!(logins.used.contains("run the tool from your own terminal"), "{}", logins.used);
        let records = row(&v, "mail stores and history");
        assert_eq!(
            (records.read_state, records.read.as_str()),
            (State::Enforced, "Enforced (R-100): a mail store is refused; a write to a history file in /home or /root is refused by R-044 first, and told by this rule, never refused, only for one in another home")
        );
        let browsers = row(&v, "browser stores");
        assert_eq!((browsers.read_state, browsers.read.as_str(), browsers.use_state), (State::Enforced, "Enforced (R-005)", State::None));
        assert_eq!(row(&v, "wallets and passwords").read_state, State::Enforced);
        assert!(v.rows.iter().all(|r| r.name != "Keychain files"), "no Keychain on Linux");
        // The layers: each enforced on Linux, from what guardd-linux holds,
        // but bulk changes, which are in part (their own test).
        for (layer, rule) in [
            ("agents from scripts", "R-012"),
            ("startup and settings", "R-013"),
            ("tmux and screen", "R-016"),
            ("cron, at and services", "R-017"),
            ("other applications", "R-018"),
            ("what scripts read", "R-022"),
        ] {
            let r = row(&v, layer);
            assert_eq!((r.read_state, r.read.as_str()), (State::Enforced, format!("Enforced ({rule})").as_str()), "{layer}");
        }
        // R-029 is in part wherever its program runs.
        let environ = row(&v, "process environments");
        assert!(environ.read_state == State::Bypassable && environ.read.starts_with("Enforced in part (R-029): "), "{}", environ.read);
        let bulk = row(&v, "bulk changes");
        assert_eq!(bulk.read_state, State::Bypassable);
        assert!(bulk.read.starts_with("Enforced in part (R-014): "), "{}", bulk.read);
        // What R-022 leaves is a gap of its own, and no gap says it is not
        // built. With its rename and link programs loaded, the gap says
        // they refuse a script's renames and links, and what they leave
        // never that Linux cannot refuse them.
        let r022 = v.gaps.iter().find(|g| g.starts_with("What install and build scripts read (R-022)")).expect("R-022's gap");
        assert!(r022.contains("Guard's BPF programs refuse a script's rename, exchange or hard link") && !r022.contains("does not let Guard refuse"), "{r022}");
        for left in ["before guardd-linux moves it", "is refused too", "stamp was skipped", "by its name alone", "case-folded folder a spelling", "past 32 bytes"] {
            assert!(r022.contains(left), "{left}: {r022}");
        }
        assert!(!v.gaps.iter().any(|g| g.contains("R-022") && g.contains("not built")), "{:#?}", v.gaps);
        // Nor does any say R-013 is not mapped, or that every open is
        // decided as a read: neither is so.
        assert!(!v.gaps.iter().any(|g| g.contains("not mapped") || g.contains("decided as a read")), "{:#?}", v.gaps);
        assert!(v.gaps.iter().any(|g| g.starts_with("Places that run code later (R-013) are refused")), "{:#?}", v.gaps);
        // Starts outside the session are refused by Guard's BPF programs on
        // Linux, so no gap says R-016, R-017 or R-018 is not built; the one
        // that says what they leave names where the kernel will not take
        // them, and the session bus with Guard's bus proxy and without it.
        assert!(!v.gaps.iter().any(|g| ["R-016", "R-017", "R-018"].iter().any(|r| g.contains(r)) && g.contains("not built")), "{:#?}", v.gaps);
        assert!(
            v.gaps.iter().any(|g| g.contains("BPF programs")
                && ["R-016", "R-017", "R-018", "R-028"].iter().all(|r| g.contains(r))
                && g.contains("guard-setup.sh status")
                && g.contains("bus proxy")
                && g.contains("told")),
            "{:#?}",
            v.gaps
        );
        assert!(v.gaps.iter().any(|g| g.starts_with("Bulk changes (R-014)")), "{:#?}", v.gaps);
        for want in ["R-008", "R-007", "R-013", "R-014", "R-022", "exception", "desktop session", "outlive a restart of guardd-linux but not a reboot", "writing"] {
            assert!(v.gaps.iter().any(|g| g.contains(want)), "{want} in {:#?}", v.gaps);
        }
        assert!(v.agents.iter().any(|a| a.recognised == Some(true) && a.text.starts_with("Claude Code, by path")), "{:?}", v.agents);
        assert!(v.agents.iter().any(|a| a.recognised == Some(false) && a.text.contains("Amp, Goose")), "{:?}", v.agents);
        assert!(v.notes.iter().any(|n| n.ok == Some(true) && n.text.contains("Ubuntu 24.04")), "{:?}", v.notes);
        assert!(v.listening.starts_with("Not listed since guardd-linux started. guard exposure lists"), "{}", v.listening);
        assert_eq!(v.counts.enforced, v.rows.iter().filter(|r| r.read_state == State::Enforced).count());
        let text = crate::coverage::text(&v);
        assert!(text.contains("Known gaps") && text.contains("Enforced (R-001)"), "{text}");
    }

    /// Decoy credentials (R-030): told, never refused, while decoys are
    /// watched; off with no register or with one that gives none; unknown
    /// if an older guardd-linux reports none; and off outright while
    /// guardd-linux is not running.
    #[test]
    fn coverage_shows_decoy_credentials_told_not_refused() {
        use control::protocol::CanaryStatus;
        use crate::coverage::State;
        let watched = CanaryStatus { on: true, watched: 6, note: "canaries on".into(), ..CanaryStatus::default() };
        let st = Status { canaries: Some(Box::new(watched)), ..status() };
        let v = coverage_view(Some(&st), Some("bind_tools=yes\n"), Some(UBUNTU));
        let decoys = row(&v, "decoy credentials");
        assert_eq!((decoys.read_state, decoys.read.as_str()), (State::Bypassable, "Told, not refused (R-030): 6 watched, the decoys and their ignore files"));
        let off = Status { canaries: Some(Box::new(CanaryStatus::default())), ..status() };
        let v_off = coverage_view(Some(&off), Some("bind_tools=yes\n"), Some(UBUNTU));
        assert_eq!(row(&v_off, "decoy credentials").read_state, State::Off);
        let v_unknown = coverage_view(Some(&status()), Some("bind_tools=yes\n"), Some(UBUNTU));
        assert_eq!(row(&v_unknown, "decoy credentials").read_state, State::Unknown);
        let v_not_running = coverage_view(None, Some("bind_tools=yes\n"), Some(UBUNTU));
        assert_eq!(row(&v_not_running, "decoy credentials").read_state, State::Off);
    }

    /// The coverage line: whether a listing ran, how long
    /// ago, and what it found, as on the Mac; it only tells.
    #[test]
    fn the_listening_line_on_linux_says_when_it_listed_and_what_it_found() {
        assert_eq!(listening_line(None, 1_000), "Not listed: guardd-linux is not running.");
        let mut st = status();
        assert_eq!(listening_line(Some(&st), 1_000), "Not listed since guardd-linux started. guard exposure lists what listens beyond loopback.");
        st.listing = Some(control::protocol::ListingSummary { listed_unix: 1_000 - 300, exposed: 9, loopback_risky: 0, whole: true });
        assert_eq!(
            listening_line(Some(&st), 1_000),
            "The last listing, 5 minutes ago, found 9 listeners beyond loopback and 0 risky listeners on loopback. guard exposure lists them."
        );
        // One not whole says so, and names no cause the listing did not give.
        st.listing = Some(control::protocol::ListingSummary { listed_unix: 1_000, exposed: 2, loopback_risky: 0, whole: false });
        assert_eq!(
            listening_line(Some(&st), 1_000),
            "The last listing, under a minute ago, found 2 listeners beyond loopback and 0 risky listeners on loopback, though it was not whole. guard exposure lists them and says why."
        );
        assert!(USAGE.contains("guard exposure [--json]"), "{USAGE}");
        assert_eq!(not_on_linux("exposure"), None);
    }

    /// A status of the machine's own, as `guardd-linux` says its two R-033
    /// programs: each setting, and the group named where it loaded.
    fn with_reach(st: &mut Status, signals: &str, attach: &str) {
        let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
        o.signals = signals.into();
        o.attach = attach.into();
        o.groups.retain(|g| g != OUTSIDE_SIGNALS && g != OUTSIDE_ATTACH);
        for (setting, group) in [(signals, OUTSIDE_SIGNALS), (attach, OUTSIDE_ATTACH)] {
            if setting != "off" {
                o.groups.push(group.into());
            }
        }
    }

    /// R-038's row and gaps follow the setting and the marks `guardd-linux`
    /// reports: enforced where refused with file system marks and the
    /// notification group, in part without the group, told where told, off
    /// where off or under inode marks, observed in observe mode, not
    /// reported by an older daemon; the gaps name the folders not covered and
    /// what the kernel side lacks, unless it is off; and `guard status` says
    /// the setting in a line.
    #[test]
    fn the_fake_guard_row_and_gaps_follow_the_setting_and_the_marks() {
        use crate::coverage::State;
        let set = |setting: Option<&str>, f: &dyn Fn(&mut Status)| {
            let mut st = status();
            st.path_lookalike = setting.map(|s| Box::new(control::protocol::PathLookalikeStatus { setting: s.into() }));
            f(&mut st);
            let v = coverage_view(Some(&st), None, None);
            let gaps: Vec<String> = v.gaps.iter().filter(|g| g.starts_with("A fake guard on the PATH (R-038)")).cloned().collect();
            let row = v.rows.into_iter().find(|r| r.rule == policy::lookalike::RULE).expect("R-038's row");
            (row, gaps, status_text(&st, None))
        };
        let none = |_: &mut Status| {};
        let (row, gaps, said) = set(Some("refused"), &none);
        assert_eq!((row.name.as_str(), row.read_state, row.used.as_str()), ("a fake guard on the PATH", State::Enforced, "-"));
        assert!(row.read.starts_with("Enforced (R-038): an open for writing of a file named like one of Guard's commands in a folder on the PATH is refused to a session of any kind"), "{}", row.read);
        assert!(row.read.ends_with("a file renamed or linked there is held, or a link removed, once made"), "{}", row.read);
        assert_eq!(gaps.len(), 2);
        for want in ["/usr/local/bin", "~/.local/bin", "nvm and fnm", "Linuxbrew's /home/linuxbrew/.linuxbrew/bin", "unverified"] {
            assert!(gaps[0].contains(want), "{want}: {}", gaps[0]);
        }
        for want in ["fanotify refuses an open and not a rename or a link", "refused to every process, yours too", "whether your shell then tries the next folder on the PATH or stops is unverified", "a BPF program of Guard's own on the kernel's checks of a rename, a link, a symbolic link and a create", "it is not built"] {
            assert!(gaps[1].contains(want), "{want}: {}", gaps[1]);
        }
        assert!(said.contains("Look-alike commands: a session's putting a file named like one of Guard's commands, guard among them, in a folder on the PATH is refused (rule R-038)."), "{said}");
        let (row, _, _) = set(Some("refused"), &|st| st.linux.as_mut().unwrap().notifications = false);
        assert_eq!(row.read_state, State::Bypassable);
        assert!(row.read.starts_with("Enforced in part (R-038)") && row.read.contains("holds no notification group, so a rename or link of the name into one is not seen"), "{}", row.read);
        let (row, gaps, said) = set(Some("told"), &none);
        assert_eq!(row.read_state, State::Bypassable);
        assert!(row.read.starts_with("Told, not refused (R-038)") && gaps.len() == 2, "{}", row.read);
        assert!(said.contains("is let through and told, once for each session and folder"), "{said}");
        let (row, gaps, said) = set(Some("off"), &none);
        assert_eq!((row.read_state, gaps.len()), (State::Off, 0));
        assert!(row.read.starts_with("Off (R-038)") && row.read.contains("R-013 alone judges a program put on the PATH"), "{}", row.read);
        assert!(said.contains("Look-alike commands: off (rule R-038)."), "{said}");
        let (row, gaps, _) = set(Some("refused"), &|st| st.linux.as_mut().unwrap().marks = Some(MARKS_INODES.into()));
        assert_eq!((row.read_state, gaps.len()), (State::Off, 2));
        assert!(row.read.starts_with("Off (R-038): no write of a place that runs code later is seen, as under --marks inodes"), "{}", row.read);
        let (row, _, _) = set(Some("refused"), &|st| st.mode = "observe".into());
        assert_eq!((row.read_state, row.read.as_str()), (State::Observe, "Observe only (R-038): logged, not refused"));
        let (row, gaps, said) = set(None, &none);
        assert_eq!((row.read_state, row.read.as_str(), gaps.len()), (State::Unknown, "Not reported by this guardd-linux", 0), "an older daemon");
        assert!(!said.contains("Look-alike commands"), "{said}");
        let (row, _, _) = set(Some("refused"), &|st| st.linux = None);
        assert_eq!(row.read_state, State::Unknown);
        assert_eq!(coverage_view(None, None, None).rows.iter().find(|r| r.rule == policy::lookalike::RULE).map(|r| r.read_state), Some(State::Off), "no daemon");
    }

    /// R-033's row: told where neither program refuses, enforced in part
    /// where either does, never whole, each program's setting and what is
    /// left named; off where neither is loaded, with why; observed in
    /// observe mode; not known from an older daemon; and said by `guard
    /// status` in a line of its own, with the gap beside the rest.
    #[test]
    fn the_rows_of_other_processes_follow_the_two_programs() {
        use crate::coverage::State;
        let with = |f: &dyn Fn(&mut Status)| {
            let mut st = status();
            f(&mut st);
            let v = coverage_view(Some(&st), None, None);
            let r = row(&v, "other processes");
            (r.read_state, r.read.clone(), r.use_state, status_text(&st, None))
        };
        let line = |said: &str| said.lines().find(|l| l.starts_with("Other processes' memory and control (R-033): ")).unwrap_or_default().to_owned();
        // The signal program asked for told, the attach program off, as the
        // daemon runs when given `--signals told` alone.
        let (state, read, used, said) = with(&|st| with_reach(st, "told", "off"));
        assert_eq!((state, used), (State::Bypassable, State::None), "{read}");
        assert!(read.starts_with("Told, not refused (R-033): "), "{read}");
        for want in [
            "a session's signal that makes a process outside it dump its memory is let through and told, not refused",
            "is Yama's to refuse alone, since Guard's program for it is off, as by default",
            "at ptrace_scope 2 lets a session do to a process in a user namespace your account made",
            "SIGTERM and SIGKILL among them, is never refused",
            "a raise of another process's core limit is not judged",
            "not yet moved",
        ] {
            assert!(read.contains(want), "{want}: {read}");
        }
        let l = line(&said);
        assert!(l.contains("let through and told, not refused") && l.contains("Yama's to refuse alone") && l.ends_with('.'), "{said}");
        // The signal program refusing, and the attach program refusing.
        let (state, read, ..) = with(&|st| with_reach(st, "refused", "off"));
        assert_eq!(state, State::Bypassable);
        assert!(read.starts_with("Enforced in part (R-033): ") && read.contains("dump its memory is refused;"), "{read}");
        let (state, read, ..) = with(&|st| with_reach(st, "told", "refused"));
        assert_eq!(state, State::Bypassable);
        assert!(read.starts_with("Enforced in part (R-033): ") && read.contains("perf_event_open with sigtrap is refused;") && read.contains("let through and told, not refused"), "{read}");
        let (_, read, ..) = with(&|st| with_reach(st, "told", "told"));
        assert!(read.starts_with("Told, not refused (R-033): ") && read.contains("so Yama alone refuses it"), "{read}");
        // Never whole: refused both ways, the raise of a limit, the two
        // routes to a dump no signal of a session's reaches, and the unmoved
        // root remain.
        let (state, read, ..) = with(&|st| with_reach(st, "refused", "refused"));
        assert_eq!(state, State::Bypassable);
        assert!(read.contains("is refused; a session's attach") && read.contains("core limit is not judged") && !read.contains("Yama's to refuse"), "{read}");
        // The attach program's routes are named in full, the three files
        // through `lock_trace` and perf's sigtrap among them.
        for route in ["ptrace", "/proc/PID/mem", "process_vm_readv", "process_vm_writev", "pidfd_getfd", "/proc/PID/syscall", "/proc/PID/stack", "/proc/PID/personality", "perf_event_open with sigtrap"] {
            assert!(read.contains(route), "{route}: {read}");
        }
        assert!(read.contains(policy::reach::ATTACH_ROUTES), "{read}");
        // A dump with no signal the signal program sees stays named, in every
        // setting, the signal program refusing or not: a lowered CPU or
        // file-size limit, and a signal routed through a file's owner.
        for (signals, attach) in [("refused", "refused"), ("told", "off"), ("told", "told"), ("refused", "off")] {
            let (_, read, ..) = with(&|st| with_reach(st, signals, attach));
            assert!(read.contains(&format!("with no signal Guard's signal program sees, {}", policy::reach::DUMP_UNSEEN)), "{signals} {attach}: {read}");
        }
        // Where a program refuses, the developer's SSH login is a session
        // and the three cases of a session refused its own process are
        // named; where none refuses they are not.
        for (signals, attach, refuses) in [("refused", "off", true), ("off", "refused", true), ("told", "told", false), ("off", "off", false)] {
            let (_, read, ..) = with(&|st| with_reach(st, signals, attach));
            assert_eq!(read.contains("a remote login is a session, so where a program refuses, a thread dump (kill -3), jstack, jcmd or gdb -p"), refuses, "{signals} {attach}: {read}");
            assert_eq!(read.contains("a session can be refused its own process in three cases"), refuses, "{signals} {attach}: {read}");
            assert_eq!(read.contains("a session's process whose cgroup the program does not find, past the 32 cgroup hierarchies it reads"), signals != "off" || attach != "off", "{signals} {attach}: {read}");
        }
        // Where a program is told, told is said to hold for every kind of
        // session; where none is told, not.
        for (signals, attach, told) in [("told", "off", true), ("off", "told", true), ("refused", "refused", false), ("off", "off", false)] {
            let (_, read, ..) = with(&|st| with_reach(st, signals, attach));
            assert_eq!(read.contains("it is told in every kind of session, the remote, content and exposed kinds' included"), told, "{signals} {attach}: {read}");
        }
        // Asked for and not loaded: not judged, and said so.
        let (_, read, ..) = with(&|st| {
            with_reach(st, "refused", "refused");
            let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
            o.groups.retain(|g| g != OUTSIDE_SIGNALS);
        });
        assert!(read.starts_with("Enforced in part (R-033): ") && read.contains("is NOT judged, since Guard's BPF program for it is not loaded"), "{read}");
        // Neither loaded, as the daemon runs by default: both programs off,
        // said for each in its words.
        let (state, read, _, said) = with(&|st| with_reach(st, "off", "off"));
        assert_eq!(state, State::Off);
        assert!(read.starts_with("Off (R-033): neither Guard's BPF program for a session's dumping signal nor its program for an attach"), "{read}");
        for want in [
            "a session's signal that makes a process outside it dump its memory is not judged, since Guard's program for it is off, as by default",
            "a session's attach to a process outside it, by ptrace, /proc/PID/mem, process_vm_readv, process_vm_writev, pidfd_getfd, a read of /proc/PID/syscall, /proc/PID/stack or /proc/PID/personality, and perf_event_open with sigtrap is Yama's to refuse alone, since Guard's program for it is off, as by default",
        ] {
            assert!(read.contains(want), "{want}: {read}");
            assert!(line(&said).contains(want), "{want}: {said}");
        }
        assert!(!read.contains("--signals off"), "{read}");
        // Skips of either program are named, and of another group's are not.
        let (_, read, ..) = with(&|st| {
            with_reach(st, "told", "refused");
            let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
            o.skippable = "sigdump run as tracing programs on the full model".into();
            o.skippable_groups = vec![OUTSIDE_SIGNALS.into()];
        });
        assert!(read.contains("sigdump run as tracing programs"), "{read}");
        let (_, read, ..) = with(&|st| {
            with_reach(st, "told", "refused");
            let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
            o.skippable = "readsmove run as tracing programs on the full model".into();
            o.skippable_groups = vec![OUTSIDE_READS.into()];
        });
        assert!(!read.contains("readsmove"), "{read}");
        // Observe mode: observed, the line saying what would be refused.
        let (state, _, _, said) = with(&|st| {
            with_reach(st, "refused", "refused");
            st.mode = "observe".into();
        });
        assert_eq!(state, State::Observe);
        assert!(line(&said).starts_with("Other processes' memory and control (R-033): observed only, so nothing is refused: ") && line(&said).contains("would be refused"), "{said}");
        // Not known from an older daemon, which says neither setting.
        let (state, read, _, said) = with(&|_| {});
        assert!(state == State::Unknown && read.starts_with("Not known (R-033)"), "{read}");
        assert!(line(&said).contains("does not say whether its programs run"), "{said}");
        let (state, read, ..) = with(&|st| st.linux.as_mut().unwrap().outside = None);
        assert!(state == State::Unknown && read.starts_with("Not known (R-033)"), "{read}");
        // Guard's BPF programs not loaded at all.
        let (state, read, _, said) = with(&|st| {
            with_reach(st, "told", "off");
            let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
            o.groups.clear();
            o.not_loaded = "--outside off was given".into();
        });
        assert_eq!((state, read.as_str()), (State::Off, "Off (R-033): Guard's BPF programs are not loaded: --outside off was given"));
        assert!(line(&said).is_empty(), "no line where none is loaded: {said}");
        // Not running.
        let v = coverage_view(None, None, None);
        assert_eq!(row(&v, "other processes").read_state, State::Off);
        // The gap says what the rule leaves, whatever its state.
        let v = coverage_view(Some(&status()), None, None);
        let gap = v.gaps.iter().find(|g| g.starts_with("Another process's memory and control (R-033)")).expect("R-033's gap");
        for left in [
            "SIGTERM and SIGKILL among them, which is never refused",
            "--signals told or refused, which it is not by default",
            "--attach told or refused, which it is not by default",
            "Both programs are off unless asked for",
            "a session's raise of another process's core limit",
            "not yet moved",
            "no cgroup holds",
            "where one is told it is told for every kind of session, the remote, content and exposed kinds' included",
            "a remote login is a session too, so a thread dump (kill -3), jstack, jcmd or gdb -p from an SSH login of a process outside that login is refused",
            "a session can be refused its own process in three cases",
            "A caller whose cgroup it does not find",
        ] {
            assert!(gap.contains(left), "{left}: {gap}");
        }
        // The routes are named as the policy names them, in full: the attach
        // program's, and the two to a dump no signal of a session's reaches.
        for words in [policy::reach::ATTACH_ROUTES, policy::reach::DUMP_UNSEEN] {
            assert!(gap.contains(words), "{words}: {gap}");
        }
        let environ = v.gaps.iter().find(|g| g.starts_with("Another process's environment (R-029)")).expect("R-029's gap");
        assert!(environ.contains(policy::reach::DUMP_UNSEEN) && environ.contains("whatever --signals is"), "{environ}");
    }

    /// A status of the machine's own, as `guardd-linux` says `--root-sockets`,
    /// and whether the listeners' children switch is on.
    fn with_root_sockets(st: &mut Status, setting: &str, exposed: bool) {
        use control::protocol::LinuxFootholds;
        let l = st.linux.as_mut().unwrap();
        l.outside.as_mut().unwrap().root_sockets = setting.into();
        l.footholds = Some(Box::new(LinuxFootholds { remote: "off".into(), exposed: if exposed { "told" } else { "off" }.into(), ..Default::default() }));
    }

    /// R-027's row for a session's connection to a socket as good as root:
    /// told where no session is refused it, enforced in part where any is,
    /// never whole, each setting and what no setting judges said; off where
    /// Guard's BPF programs are not loaded, with why; observed in observe mode;
    /// not known from an older daemon; said by `guard status` in a line of its
    /// own, with the gap beside the rest, which says the same.
    #[test]
    fn the_row_of_the_sockets_as_good_as_root_follows_the_setting() {
        use crate::coverage::State;
        let with = |f: &dyn Fn(&mut Status)| {
            let mut st = status();
            f(&mut st);
            let v = coverage_view(Some(&st), None, None);
            let r = row(&v, "sockets as good as root");
            let gap = v.gaps.iter().find(|g| g.starts_with("Sockets as good as root (R-027)")).cloned().unwrap_or_default();
            (r.read_state, r.read.clone(), r.use_state, status_text(&st, None), gap)
        };
        let line = |said: &str| said.lines().find(|l| l.starts_with("Sockets as good as root (R-027): ")).unwrap_or_default().to_owned();
        let connection = "a session's connection to a socket as good as root";
        // Told, as by default, with neither kind of session on: refused to
        // none, said so, with how to change it.
        let (state, read, used, said, gap) = with(&|st| with_root_sockets(st, "told", false));
        assert_eq!((state, used), (State::Bypassable, State::None), "{read}");
        assert!(read.starts_with(&format!("Told, not refused (R-027): {connection}")), "{read}");
        for want in [
            "is told, not refused, in every session, so a session can become root through it",
            "guardd-linux's --root-sockets scripts refuses it to an install or build script's session, and all to every session",
        ] {
            assert!(read.contains(want) && line(&said).contains(want), "{want}: {read}");
        }
        assert!(line(&said).starts_with("Sockets as good as root (R-027): a session's connection") && line(&said).ends_with('.'), "{said}");
        assert!(gap.contains("is told, not refused, in every session") && !gap.contains("is refused in"), "{gap}");
        // Told with the listeners' children on: refused to them alone.
        let (state, read, _, said, gap) = with(&|st| with_root_sockets(st, "told", true));
        assert_eq!(state, State::Bypassable);
        assert!(read.starts_with("Enforced in part (R-027): ") && read.contains("is refused in a listener's child or a content handler's child, and is told, not refused, in any other, an install or build script's session among them"), "{read}");
        assert!(line(&said).contains("is refused in a listener's child") && gap.contains("is refused in a listener's child and a content handler's child, and told, not refused, in every other session, an install or build script's among them"), "{said} {gap}");
        // Scripts: an install or build script's session refused wherever it
        // runs; every other told, and what would refuse them said.
        for exposed in [false, true] {
            let (state, read, _, said, gap) = with(&|st| with_root_sockets(st, "scripts", exposed));
            assert_eq!(state, State::Bypassable);
            assert!(read.starts_with("Enforced in part (R-027): "), "{read}");
            for want in [
                "is refused in an install or build script's session, wherever it runs, ",
                "is told, not refused, in any other, a coding agent's, a remote login's and the probe's among them, so one of those can become root through it",
                "guardd-linux's --root-sockets all refuses it there too",
            ] {
                assert!(read.contains(want) && line(&said).contains(want), "{want}: {read}");
            }
            assert_eq!(read.contains("and in a listener's child or a content handler's child"), exposed, "{read}");
            assert!(gap.contains("is refused in an install or build script's session, wherever it runs, and told, not refused, in a coding agent's, a remote login's and the probe's"), "{gap}");
            assert!(gap.contains("at the cost of docker, podman, lxc and incus to an agent"), "{gap}");
        }
        // All: every session, the engines' own sockets too, with its cost.
        let (state, read, _, said, gap) = with(&|st| with_root_sockets(st, "all", false));
        assert_eq!(state, State::Bypassable);
        assert!(read.starts_with("Enforced in part (R-027): "), "{read}");
        let every = "is refused in every session, a coding agent's, a remote login's and the probe's among them, and so is a connection to a container engine's own socket (R-017)";
        assert!(read.contains(every) && line(&said).contains(every) && !read.contains("is told, not refused"), "{read}");
        assert!(gap.contains("is refused in every session, a coding agent's, a remote login's and the probe's among them, so none can become root through such a socket, at the cost of docker, podman, lxc and incus to every session"), "{gap}");
        // What no setting judges is said in every one.
        for (setting, exposed) in [("told", false), ("told", true), ("scripts", false), ("all", false)] {
            let (_, read, _, said, gap) = with(&|st| with_root_sockets(st, setting, exposed));
            for left in ["what runs outside every session, you among it, is never refused or told", "a CI step's own commands, which no cgroup holds", "is not named"] {
                assert!(read.contains(left) && line(&said).contains(left), "{setting}: {left}: {read}");
            }
            assert!(gap.contains("What runs outside every session, you among it, is never judged") && gap.contains("no cgroup holds") && gap.contains("is not named"), "{gap}");
        }
        // Observe mode: observed, the line saying what would be refused.
        let (state, _, _, said, _) = with(&|st| {
            with_root_sockets(st, "scripts", false);
            st.mode = "observe".into();
        });
        assert_eq!(state, State::Observe);
        assert!(line(&said).starts_with("Sockets as good as root (R-027): observed only, so nothing is refused: ") && line(&said).contains("would be refused, and is let through and told"), "{said}");
        // Not known from an older daemon, which says no setting; the gap then
        // says what the default does.
        let (state, read, _, said, gap) = with(&|_| {});
        assert!(state == State::Unknown && read.starts_with("Not known (R-027)"), "{read}");
        assert!(line(&said).contains("does not say which sessions are refused them"), "{said}");
        assert!(gap.contains("is told, not refused, in every session"), "{gap}");
        let (state, read, ..) = with(&|st| st.linux.as_mut().unwrap().outside = None);
        assert!(state == State::Unknown && read.starts_with("Not known (R-027)"), "{read}");
        // Guard's BPF programs not loaded at all.
        let (state, read, _, said, _) = with(&|st| {
            with_root_sockets(st, "all", false);
            let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
            o.groups.clear();
            o.not_loaded = "--outside off was given".into();
        });
        assert_eq!(state, State::Off);
        assert_eq!(read, "Off (R-027): Guard's BPF programs are not loaded, so a session's connection to a socket as good as root is not judged: --outside off was given");
        assert!(line(&said).is_empty(), "no line where none is loaded: {said}");
        // Not running.
        let v = coverage_view(None, None, None);
        assert_eq!(row(&v, "sockets as good as root").read_state, State::Off);
        assert!(v.gaps.iter().any(|g| g.starts_with("Sockets as good as root (R-027)") && g.contains("is told, not refused, in every session")), "{:#?}", v.gaps);
        // The row's words are plain.
        for text in [LINUX_GAPS.iter().find(|g| g.starts_with("Sockets as good as root")).copied().unwrap_or_default(), &with(&|st| with_root_sockets(st, "all", true)).1] {
            assert!(!text.contains('\u{2014}') && !text.contains('\u{2013}') && !text.contains("  "), "{text}");
        }
    }

    /// A status of the machine's own, as `guardd-linux` says `--guard-files`
    /// and `--guard-signals`, each group named where it is asked for.
    fn with_guard_programs(st: &mut Status, files: &str, signals: &str) {
        let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
        o.guard_files = files.into();
        o.guard_signals = signals.into();
        o.groups.retain(|g| g != OUTSIDE_GUARD && g != OUTSIDE_GUARD_SIGNALS);
        for (setting, group) in [(files, OUTSIDE_GUARD), (signals, OUTSIDE_GUARD_SIGNALS)] {
            if setting == "told" || setting == "refused" {
                o.groups.push(group.into());
            }
        }
    }

    /// The row for R-008's programs beyond the open: off by default, with how
    /// to turn each on; told where neither refuses, enforced in part where
    /// either does, never whole, each program said by its own setting, what
    /// neither judges said in every one; off where Guard's BPF programs are
    /// not loaded, with why; observed in observe mode; not known from an older
    /// daemon; said by `guard status` in a line of its own, and the gap beside
    /// the rest says what the settings make of it.
    #[test]
    fn the_row_beyond_opens_follows_the_two_guard_settings() {
        use crate::coverage::State;
        let with = |f: &dyn Fn(&mut Status)| {
            let mut st = status();
            f(&mut st);
            let v = coverage_view(Some(&st), None, None);
            let r = row(&v, "Guard itself, beyond opens");
            let gap = v.gaps.iter().find(|g| g.starts_with("Guard itself (R-008")).cloned().unwrap_or_default();
            (r.read_state, r.read.clone(), r.use_state, status_text(&st, None), gap)
        };
        let line = |said: &str| said.lines().find(|l| l.starts_with("Guard's own files and programs beyond opens (R-008): ")).unwrap_or_default().to_owned();
        let files = "a session's rename or removal of Guard's own files and folders and of the folders above them, and its change of their mode, owner or size";
        // Off, as by default: neither program, each said with its flag.
        let (state, read, used, said, gap) = with(&|st| with_guard_programs(st, "off", "off"));
        assert_eq!((state, used), (State::Off, State::None), "{read}");
        assert!(read.starts_with("Off (R-008): neither Guard's BPF programs for a session's change of its own files nor its program for a signal to its programs is loaded: "), "{read}");
        for want in ["is not judged, since Guard's BPF programs for it are off, as by default; guardd-linux's --guard-files turns them on", "guardd-linux's --guard-signals turns them on"] {
            assert!(read.contains(want) && line(&said).contains(want), "{want}: {read}");
        }
        assert_eq!(gap, SELF_PROTECTION_GAP, "the default's gap as before");
        // Told: let through and told, never refused.
        let (state, read, _, said, gap) = with(&|st| with_guard_programs(st, "told", "told"));
        assert_eq!(state, State::Bypassable);
        assert!(read.starts_with("Told, not refused (R-008): a session's "), "{read}");
        assert!(read.contains(&format!("{files} is let through and told, not refused")) && read.contains("signal, any but 0, to one of Guard's own programs is let through and told, not refused"), "{read}");
        assert!(line(&said).contains("is let through and told, not refused") && !read.contains("is refused"), "{said}");
        assert!(gap.contains("--guard-files told") && gap.contains("--guard-signals told") && gap.contains("let through and told, not refused"), "{gap}");
        // Refused: each program alone, the other as it was.
        for (f, g) in [("refused", "off"), ("off", "refused"), ("refused", "told"), ("told", "refused"), ("refused", "refused")] {
            let (state, read, _, said, gap) = with(&|st| with_guard_programs(st, f, g));
            assert_eq!(state, State::Bypassable, "{f} {g}");
            assert!(read.starts_with("Enforced in part (R-008): "), "{f} {g}: {read}");
            assert_eq!(read.contains(&format!("{files} is refused, a session started as root's too")), f == "refused", "{f} {g}: {read}");
            assert_eq!(read.contains("signal, any but 0, to one of Guard's own programs is refused, a session started as root's too"), g == "refused", "{f} {g}: {read}");
            assert!(line(&said).starts_with("Guard's own files and programs beyond opens (R-008): a session's ") && line(&said).ends_with('.'), "{said}");
            assert_eq!(gap.contains("--guard-files refused"), f == "refused", "{gap}");
            assert_eq!(gap.contains("--guard-signals refused"), g == "refused", "{gap}");
            assert!(gap.contains("a mount over Guard's folders and the unloading of its programs are not judged"), "{gap}");
        }
        // What neither judges is said in every setting that runs.
        for (f, g) in [("told", "off"), ("refused", "refused")] {
            let (_, read, _, said, _) = with(&|st| with_guard_programs(st, f, g));
            for left in [
                "a change of times alone, a signal 0 and a process's signal to itself are never refused",
                "a file made in Guard's folders, or one that replaces another, is judged from the next survey, five seconds on",
                "a hard link of one of Guard's files, a mount over its folders and the unloading of its programs are not judged by these programs",
                "what runs outside every session, you among it, is never refused or told, so you can still upgrade and remove Guard",
            ] {
                assert!(read.contains(left) && line(&said).contains(left), "{f} {g}: {left}");
            }
        }
        // Asked for and not loaded: said NOT judged, the row off.
        let (state, read, ..) = with(&|st| {
            with_guard_programs(st, "refused", "refused");
            st.linux.as_mut().unwrap().outside.as_mut().unwrap().groups.retain(|g| g != OUTSIDE_GUARD && g != OUTSIDE_GUARD_SIGNALS);
        });
        assert_eq!(state, State::Off);
        assert!(read.contains("is NOT judged, since Guard's BPF programs for it are not loaded, and guardd-linux's log says why"), "{read}");
        // Observe mode: observed, the line saying what would be refused.
        let (state, _, _, said, _) = with(&|st| {
            with_guard_programs(st, "refused", "off");
            st.mode = "observe".into();
        });
        assert_eq!(state, State::Observe);
        assert!(line(&said).starts_with("Guard's own files and programs beyond opens (R-008): observed only, so nothing is refused: ") && line(&said).contains("would be refused, and is let through and told"), "{said}");
        // Not known from an older daemon, which says no setting.
        let (state, read, _, said, gap) = with(&|_| {});
        assert!(state == State::Unknown && read.starts_with("Not known (R-008)"), "{read}");
        assert!(line(&said).contains("does not say whether its programs run"), "{said}");
        assert_eq!(gap, SELF_PROTECTION_GAP);
        let (state, read, ..) = with(&|st| st.linux.as_mut().unwrap().outside = None);
        assert!(state == State::Unknown && read.starts_with("Not known (R-008)"), "{read}");
        // Guard's BPF programs not loaded at all.
        let (state, read, _, said, _) = with(&|st| {
            with_guard_programs(st, "refused", "refused");
            let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
            o.groups.clear();
            o.not_loaded = "--outside off was given".into();
        });
        assert_eq!(state, State::Off);
        assert_eq!(read, "Off (R-008): Guard's BPF programs are not loaded: --outside off was given");
        assert!(line(&said).is_empty(), "no line where none is loaded: {said}");
        // Not running.
        let v = coverage_view(None, None, None);
        assert_eq!(row(&v, "Guard itself, beyond opens").read_state, State::Off);
        // The words are plain.
        let all = with(&|st| with_guard_programs(st, "refused", "refused"));
        for text in [all.1.clone(), all.4.clone(), line(&all.3)] {
            assert!(!text.contains('\u{2014}') && !text.contains('\u{2013}') && !text.contains("  "), "{text}");
        }
    }

    /// R-029's row follows R-033's programs: its attach family is Yama's
    /// alone unless Guard's program for it refuses, said as it was by an
    /// older daemon, and its dump route stays unless Guard's signal program
    /// refuses, the signal told where it only tells.
    #[test]
    fn the_environment_row_follows_the_attach_and_signal_programs() {
        let with = |f: &dyn Fn(&mut Status)| {
            let mut st = status();
            f(&mut st);
            let v = coverage_view(Some(&st), None, None);
            let r = row(&v, "process environments");
            (r.read.clone(), status_text(&st, None))
        };
        let yama = "ptrace, /proc/PID/mem, process_vm_readv and pidfd_getfd are Yama's to refuse";
        // An older daemon, which has no program.
        let (read, _) = with(&|_| {});
        assert!(read.contains(&format!("{yama} until Guard's own program for them is built")), "{read}");
        // Off, as by default: Yama's, until the program is turned on.
        let (read, said) = with(&|st| with_reach(st, "told", "off"));
        assert!(read.contains(&format!("{yama} until Guard's own program for them runs, which guardd-linux --attach turns on")) && !read.contains("is built"), "{read}");
        assert!(said.contains("until Guard's own program for them runs"), "{said}");
        // Told: still Yama's, as the program only tells.
        let (read, _) = with(&|st| with_reach(st, "told", "told"));
        assert!(read.contains(&format!("{yama}, as Guard's own program for them only tells")), "{read}");
        // Asked for but not loaded: as off.
        let (read, _) = with(&|st| {
            with_reach(st, "told", "refused");
            st.linux.as_mut().unwrap().outside.as_mut().unwrap().groups.retain(|g| g != OUTSIDE_ATTACH);
        });
        assert!(read.contains("until Guard's own program for them runs"), "{read}");
        // Refused and loaded in enforce mode: no longer Yama's, whatever the scope.
        for scope in [None, Some("0"), Some("1"), Some("2"), Some("3")] {
            let (read, said) = with(&|st| {
                with_reach(st, "told", "refused");
                st.linux.as_mut().unwrap().ptrace_scope = scope.map(str::to_owned);
            });
            assert!(!read.contains("Yama") && !read.contains("process_vm_readv") && !read.contains("pidfd_getfd"), "{scope:?}: {read}");
            assert!(read.starts_with("Enforced in part (R-029): ") && read.contains("raise the core limit"), "{scope:?}: {read}");
            let line = said.lines().find(|l| l.starts_with("Other processes' environments (R-029): ")).unwrap_or_default().to_owned();
            assert!(!line.contains("Yama's"), "{scope:?}: {line}");
        }
        // The dump route: the signal off, as by default, or off by its group
        // not loading, not even told; told, still not refused; refused, the
        // signal's own route closed but not the two that make a dump with no
        // signal the program sees: the residual stays, naming both.
        let unseen = policy::reach::DUMP_UNSEEN;
        let (read, _) = with(&|st| with_reach(st, "off", "off"));
        assert!(read.contains("neither of which Guard refuses, and it can make one dump with no such signal") && read.contains("so --bind-tools does not close this") && !read.contains("tells"), "{read}");
        let (read, _) = with(&|st| {
            with_reach(st, "off", "off");
            st.linux.as_mut().unwrap().core_pattern = Some("|/usr/share/apport/apport -p%p".into());
        });
        assert!(read.contains("signal a process of yours to dump, which Guard does not refuse, and can make one dump with no such signal") && !read.contains("tells"), "{read}");
        let (read, _) = with(&|st| {
            with_reach(st, "told", "off");
            st.linux.as_mut().unwrap().outside.as_mut().unwrap().groups.retain(|g| g != OUTSIDE_SIGNALS);
        });
        assert!(read.contains("neither of which Guard refuses, and it can make one dump with no such signal") && !read.contains("tells"), "{read}");
        let (read, _) = with(&|st| with_reach(st, "told", "off"));
        assert!(read.contains("neither of which Guard refuses, though it tells the signal, and it can make one dump with no such signal"), "{read}");
        let (read, _) = with(&|st| {
            with_reach(st, "told", "off");
            st.linux.as_mut().unwrap().core_pattern = Some("|/usr/share/apport/apport -p%p".into());
        });
        assert!(read.contains("signal a process of yours to dump, which Guard tells but does not refuse, and can make one dump with no such signal"), "{read}");
        for (pattern, says) in [
            (None, "where core dumps go could not be read, and a session can make a process of yours dump with no signal Guard's program sees"),
            (Some("core"), "Guard's signal program refuses its signal to dump, but it can still make one dump with no such signal"),
            (Some("|/usr/share/apport/apport -p%p"), "which Guard's signal program refuses, but can still make one dump with no such signal"),
        ] {
            let (read, said) = with(&|st| {
                with_reach(st, "refused", "off");
                st.linux.as_mut().unwrap().core_pattern = pattern.map(str::to_owned);
            });
            assert!(read.starts_with("Enforced in part (R-029): ") && read.contains(says) && read.contains(unseen) && read.contains("not yet moved"), "{pattern:?}: {read}");
            assert!(said.contains(unseen), "the status line names both routes too: {said}");
        }
        // Every setting names both routes, whatever it does of the signal.
        for (signals, attach) in [("off", "off"), ("told", "off"), ("refused", "off"), ("refused", "refused")] {
            let (read, _) = with(&|st| with_reach(st, signals, attach));
            assert!(read.contains("lowering its CPU or file-size limit") && read.contains("F_SETOWN with F_SETSIG"), "{signals} {attach}: {read}");
        }
        // Observe mode says nothing of what a program does.
        let (read, _) = with(&|st| {
            with_reach(st, "refused", "refused");
            st.mode = "observe".into();
        });
        assert!(read.starts_with("Observe only (R-029)"), "{read}");
    }

    /// R-029's row: never enforced whole while Guard refuses no session a raise
    /// of another process's core limit and no dumping signal, so in part
    /// wherever its program is loaded in enforce mode, naming each residual:
    /// the attach family, Yama's, reaching processes in user namespaces the
    /// account made at 1 and 2, only 3 refusing every session; the dump route,
    /// by where dumps go, `--bind-tools` named as a remedy only for apport's
    /// pipe; and a script's root not yet moved. Off, with why, where it is not
    /// loaded; observed in observe mode; not known from an older daemon. guard
    /// status says the same in a line of its own, and the gaps what the rule
    /// leaves whatever its state.
    #[test]
    fn the_rows_of_another_processs_environment_follow_the_program_and_the_machine() {
        use crate::coverage::State;
        let with = |f: &dyn Fn(&mut Status)| {
            let mut st = status();
            f(&mut st);
            let v = coverage_view(Some(&st), None, None);
            let r = row(&v, "process environments");
            (r.read_state, r.read.clone(), r.use_state, status_text(&st, None))
        };
        // --bind-tools's own settings: scope 2, dumps to a file. In part,
        // the dump route and the user namespaces named, and the unmoved root.
        let (state, read, used, said) = with(&|_| {});
        assert_eq!((state, used), (State::Bypassable, State::None), "{read}");
        assert!(read.starts_with("Enforced in part (R-029): "), "{read}");
        for want in ["at ptrace_scope 2", "user namespace your account made", "only 3 refuses every session", "raise the core limit", "--bind-tools does not close this", "not yet moved"] {
            assert!(read.contains(want), "{want}: {read}");
        }
        let line = said.lines().find(|l| l.starts_with("Other processes' environments (R-029): ")).unwrap_or_default().to_owned();
        assert!(line.contains("refused, but only in part") && line.contains("user namespace your account made") && line.contains("raise the core limit"), "{said}");
        // Scope 3: Yama refuses every session the attach family; the dump
        // route and the unmoved root stay.
        let (state, read, ..) = with(&|st| st.linux.as_mut().unwrap().ptrace_scope = Some("3".into()));
        assert_eq!(state, State::Bypassable);
        assert!(!read.contains("user namespace") && !read.contains("Yama") && read.contains("raise the core limit") && read.contains("not yet moved"), "{read}");
        // Scope 1: a named tracer or a user namespace of the account's.
        let (_, read, ..) = with(&|st| st.linux.as_mut().unwrap().ptrace_scope = Some("1".into()));
        assert!(read.contains("ptrace_scope 1") && read.contains("named any tracer") && read.contains("user namespace your account made") && read.contains("process_vm_readv"), "{read}");
        let (_, read, ..) = with(&|st| st.linux.as_mut().unwrap().ptrace_scope = Some("0".into()));
        assert!(read.contains("ptrace_scope 0") && read.contains("refuses a session none of them"), "{read}");
        let (_, read, ..) = with(&|st| st.linux.as_mut().unwrap().ptrace_scope = None);
        assert!(read.starts_with("Enforced in part (R-029): ") && read.contains("could not be read"), "{read}");
        // apport given the dumps, as on Ubuntu's own settings: --bind-tools
        // named as stopping it, but not as closing the route.
        let (state, read, ..) = with(&|st| st.linux.as_mut().unwrap().core_pattern = Some("|/usr/share/apport/apport -p%p".into()));
        assert_eq!(state, State::Bypassable);
        assert!(read.contains("piped to /usr/share/apport/apport") && read.contains("--bind-tools stops apport") && read.contains("a file your account reads"), "{read}");
        // Another program given the dumps: --bind-tools does not change it
        let (_, read, ..) = with(&|st| st.linux.as_mut().unwrap().core_pattern = Some("|/usr/lib/systemd/systemd-coredump %P %u".into()));
        assert!(read.contains("piped to /usr/lib/systemd/systemd-coredump") && read.contains("--bind-tools changes apport's alone") && !read.contains("stops apport"), "{read}");
        // Never enforced whole, whatever the scope and wherever dumps go.
        for scope in [None, Some("0"), Some("1"), Some("2"), Some("3")] {
            for pattern in [None, Some("core"), Some("|/usr/share/apport/apport -p%p"), Some("|/bin/false")] {
                let (state, read, ..) = with(&|st| {
                    let l = st.linux.as_mut().unwrap();
                    l.ptrace_scope = scope.map(str::to_owned);
                    l.core_pattern = pattern.map(str::to_owned);
                });
                assert_eq!(state, State::Bypassable, "{scope:?} {pattern:?}: {read}");
            }
        }
        // A program the kernel can skip.
        let (_, read, ..) = with(&|st| {
            let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
            o.skippable = "procopen run as tracing programs on the full model".into();
            o.skippable_groups = vec![OUTSIDE_PROC.into()];
        });
        assert!(read.contains("procopen run as tracing programs"), "{read}");
        // A skip of another group's program is not this row's.
        let (_, read, ..) = with(&|st| {
            let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
            o.skippable = "readsmove run as tracing programs on the full model".into();
            o.skippable_groups = vec![OUTSIDE_READS.into()];
        });
        assert!(!read.contains("readsmove"), "{read}");
        // Not loaded: off, said by guard status's own line too.
        let (state, read, _, said) = with(&|st| st.linux.as_mut().unwrap().outside.as_mut().unwrap().groups.retain(|g| g != OUTSIDE_PROC));
        assert_eq!(state, State::Off);
        assert!(read.starts_with("Off (R-029): ") && read.contains("not loaded"), "{read}");
        assert!(said.contains("Other processes' environments (R-029): NOT refused, since Guard's BPF program for them is not loaded"), "{said}");
        let (state, read, ..) = with(&|st| {
            let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
            o.groups.clear();
            o.not_loaded = "--outside off was given".into();
        });
        assert_eq!((state, read.as_str()), (State::Off, "Off (R-029): Guard's BPF programs are not loaded: --outside off was given"));
        let (state, _, _, said) = with(&|st| st.mode = "observe".into());
        assert_eq!(state, State::Observe);
        assert!(said.contains("Other processes' environments (R-029): observed only"), "{said}");
        let (state, read, ..) = with(&|st| st.linux.as_mut().unwrap().outside = None);
        assert!(state == State::Unknown && read.starts_with("Not known (R-029)"), "{read}");
        // Not running.
        let v = coverage_view(None, None, None);
        assert_eq!(row(&v, "process environments").read_state, State::Off);
        // The gap says what the rule leaves, whatever its state, the other
        // rules that hold the same environment elsewhere among it.
        let v = coverage_view(Some(&status()), None, None);
        let gap = v.gaps.iter().find(|g| g.starts_with("Another process's environment (R-029)")).expect("R-029's gap");
        for left in [
            "command lines",
            "a session's own environment",
            "ptrace",
            "process_vm_readv",
            "pidfd_getfd",
            "only at ptrace_scope 3",
            "user namespace your account made",
            "raise the core limit",
            "not yet moved",
            "no cgroup",
            "user manager",
            "multiplexer",
        ] {
            assert!(gap.contains(left), "{left}: {gap}");
        }
        assert!(!gap.contains("unless --bind-tools stops apport") && !gap.contains("refuses every session only at ptrace_scope 2"), "{gap}");
    }

    /// `procopen` reads the hierarchy and the window map, no table, so a stop
    /// of the tables' thread is not R-029's, while a stop of the window map's
    /// keeping is.
    #[test]
    fn a_stop_of_the_tables_is_not_r029s_but_the_window_maps_is() {
        let read = |part: &str| {
            let mut st = status();
            st.linux.as_mut().unwrap().outside.as_mut().unwrap().stopped = vec![part.into()];
            row(&coverage_view(Some(&st), None, None), "process environments").read.clone()
        };
        assert!(!read(OUTSIDE_STOPPED_TABLES).contains("tables"), "{}", read(OUTSIDE_STOPPED_TABLES));
        assert!(read(OUTSIDE_STOPPED_WINDOW).contains("window map"), "{}", read(OUTSIDE_STOPPED_WINDOW));
        assert!(!read(OUTSIDE_STOPPED_LINEAGE).contains("lineage map"), "the stamps are not R-029's either");
    }

    #[test]
    fn coverage_follows_the_binding_the_mode_and_whether_guardd_linux_runs() {
        use crate::coverage::State;
        // git recorded but not binding: its use is blocked, its read enforced.
        let mut st = status();
        st.linux.as_mut().expect("linux").ptrace_scope = Some("1".into());
        let v = coverage_view(Some(&st), None, Some("ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12\"\n"));
        let git = row(&v, "git credential store");
        assert_eq!((git.read_state, git.use_state), (State::Enforced, State::Blocked));
        assert!(git.used.starts_with("Blocked: git binds nothing now"), "{}", git.used);
        assert!(v.notes.iter().any(|n| n.ok == Some(false) && n.text.contains("Debian GNU/Linux 12")), "{:?}", v.notes);
        // Observe mode.
        st.mode = "observe".into();
        let v = coverage_view(Some(&st), None, None);
        assert_eq!(row(&v, "AWS credentials").read_state, State::Observe);
        assert!(v.headline.contains("only observing"), "{}", v.headline);
        // Not running.
        let v = coverage_view(None, None, None);
        assert!(!v.running && v.headline.contains("NOT running"), "{}", v.headline);
        assert!(v.rows.iter().all(|r| r.read_state == State::Off || r.read_state == State::None), "{:#?}", v.rows);
    }

    /// Self-protection's real state, part by part, as guardd-linux holds
    /// it: on, in part, off, observed only, and from an older daemon its own
    /// note.
    #[test]
    fn status_says_self_protections_real_state() {
        let line = |st: &Status| status_text(st, None).lines().find(|l| l.starts_with("Self-protection:")).unwrap_or_default().to_owned();
        let on = line(&status());
        assert!(
            on.starts_with(
                "Self-protection: on. A session is refused running a program that can make it root (R-027), opening Guard's files to \
                 write them (R-008) and every request polkit decides"
            ),
            "{on}"
        );
        assert!(on.contains("started as root") && on.contains("is not contained"), "{on}");
        let mut part = status();
        part.self_protection = false;
        part.self_protection_note = "no polkit socket is served, so polkit's rule leaves every request to polkit".into();
        part.linux.as_mut().expect("linux").self_protection.polkit_socket = false;
        let p = line(&part);
        assert!(
            p.starts_with(
                "Self-protection: in part. A session is refused running a program that can make it root (R-027) and opening \
                 Guard's files to write them (R-008), but not every request polkit decides"
            ),
            "{p}"
        );
        assert!(p.contains("(no polkit socket is served"), "{p}");
        let mut off = status();
        off.self_protection = false;
        off.self_protection_note = "R-027 judges no program's run, as under --marks inodes".into();
        off.linux.as_mut().expect("linux").self_protection = LinuxSelfProtection::default();
        assert_eq!(
            line(&off),
            "Self-protection: off (R-027 judges no program's run, as under --marks inodes). A session that gains root could stop or \
             change Guard."
        );
        let mut seen = status();
        seen.mode = "observe".into();
        seen.self_protection = false;
        seen.self_protection_note = "observe mode refuses nothing".into();
        assert!(line(&seen).starts_with("Self-protection: observed only (observe mode refuses nothing): "), "{}", line(&seen));
        let mut old = status();
        old.linux = None;
        old.self_protection = false;
        old.self_protection_note = "not built on Linux yet".into();
        assert_eq!(line(&old), "Self-protection: off (not built on Linux yet). A session that gains root could stop or change Guard.");
    }

    /// Coverage follows the SSH agent setup.conf records and the parts of
    /// self-protection guardd-linux holds.
    #[test]
    fn coverage_follows_self_protection_and_the_ssh_agent() {
        use crate::coverage::State;
        let v = coverage_view(Some(&status()), Some("bind_tools=no\nssh_agent=1000\n"), Some(UBUNTU));
        let keys = row(&v, "SSH private keys");
        assert_eq!(keys.use_state, State::Bypassable);
        assert!(keys.used.starts_with("Bypassable only through Guard's SSH agent"), "{}", keys.used);
        let agent = row(&v, "SSH agent");
        assert_eq!((agent.read_state, agent.use_state), (State::Enforced, State::Bypassable));
        assert!(agent.used.contains("real ssh"), "{}", agent.used);
        assert!(v.gaps.iter().any(|g| g.contains("R-007") && g.contains("other than Guard's own")), "{:#?}", v.gaps);
        for off in ["bind_tools=no\nssh_agent=no\n", "bind_tools=no\nssh_agent=unnamed\n"] {
            let v = coverage_view(Some(&status()), Some(off), None);
            assert_eq!(row(&v, "SSH private keys").used, KEYS_USE, "{off}");
            assert_eq!(row(&v, "SSH agent").read_state, State::Off, "{off}");
        }
        // Self-protection on: Guard itself enforced, its check passing, the
        // gap its limits.
        let v = coverage_view(Some(&status()), None, None);
        assert_eq!(row(&v, "Guard itself").read_state, State::Enforced);
        assert!(v.health.iter().any(|h| h.name == "Self-protection" && h.ok), "{:#?}", v.health);
        assert!(!v.headline.contains("not built"), "{}", v.headline);
        assert!(v.gaps.iter().any(|g| g.contains("R-008") && g.contains("started as root")), "{:#?}", v.gaps);
        // R-027 and R-008 off, as under --marks inodes.
        let mut off = status();
        off.self_protection = false;
        off.self_protection_note = "R-027 judges no program's run, as under --marks inodes".into();
        off.linux.as_mut().expect("linux").self_protection = LinuxSelfProtection { polkit_socket: true, polkit_rule: true, ..Default::default() };
        let v = coverage_view(Some(&off), None, None);
        assert_eq!(row(&v, "Guard itself").read_state, State::Off);
        assert!(v.health.iter().any(|h| h.name == "Self-protection" && !h.ok), "{:#?}", v.health);
        assert!(v.headline.contains("guard status says which"), "{}", v.headline);
        // And what scripts read, which inode marks do not see either.
        let reads = row(&v, "what scripts read");
        assert_eq!(reads.read_state, State::Off);
        assert!(reads.read.contains("R-022") && reads.read.contains("--marks inodes"), "{}", reads.read);
    }

    /// With file system marks but no notification group, what scripts read is
    /// refused by its names alone, so the row says it is enforced only in part,
    /// and why; in observe mode it is observed. An older daemon,
    /// which sends no such field, is taken to hold no group.
    #[test]
    fn what_scripts_read_is_enforced_in_part_without_the_notification_group() {
        use crate::coverage::State;
        let mut st = status();
        st.linux.as_mut().expect("linux").notifications = false;
        let v = coverage_view(Some(&st), None, None);
        let reads = row(&v, "what scripts read");
        assert_eq!(reads.read_state, State::Bypassable, "{}", reads.read);
        assert!(reads.read.contains("R-022") && reads.read.contains("in part") && reads.read.contains("another name"), "{}", reads.read);
        st.mode = "observe".into();
        assert_eq!(row(&coverage_view(Some(&st), None, None), "what scripts read").read_state, State::Observe);
        let v = coverage_view(Some(&status()), None, None);
        let full = row(&v, "what scripts read");
        assert_eq!((full.read_state, full.read.as_str()), (State::Enforced, "Enforced (R-022)"));
        // With Guard's BPF programs for a script's renames and links not
        // loaded, enforced in part, and why; the gap in its other form, and
        // status's "But".
        let without = with_outside(Some(LinuxOutside { groups: groups(&[OUTSIDE_CORE, OUTSIDE_RECEIVED, OUTSIDE_SIGN_IN, OUTSIDE_BUS_PROXY, OUTSIDE_PLACES, OUTSIDE_STAMPS, OUTSIDE_PROC]), ..loaded() }));
        let v = coverage_view(Some(&without), None, None);
        let part = row(&v, "what scripts read");
        assert_eq!(part.read_state, State::Bypassable, "{}", part.read);
        assert!(part.read.starts_with("Enforced in part (R-022): ") && part.read.contains("not loaded") && part.read.contains("a name a script gives it"), "{}", part.read);
        let r022 = v.gaps.iter().find(|g| g.starts_with("What install and build scripts read (R-022)")).expect("R-022's gap");
        assert!(r022.contains("are not loaded") && r022.contains("a rename or link"), "{r022}");
        let said = status_text(&without, None);
        assert!(said.contains(" But a script's renames and links of the files R-022 names are NOT refused, and a session's rename or hard link of a folder that holds credentials"), "{said}");
        // Where the whole set is not loaded, so too; and an older daemon,
        // which names no group of R-022's, is taken as before.
        let none = with_outside(Some(LinuxOutside { groups: vec![], not_loaded: "--outside off was given".into(), kept_before: false, ..loaded() }));
        assert_eq!(row(&coverage_view(Some(&none), None, None), "what scripts read").read_state, State::Bypassable);
        assert_eq!(row(&coverage_view(Some(&with_outside(None)), None, None), "what scripts read").read_state, State::Enforced);
        // Where a program that refuses runs as a tracing program on a model
        // that may preempt it, or a skip of one has been counted, the rows its
        // group holds say so, in part, and status's "But" says it too; the rows
        // of other groups do not.
        let places_rows = ["tmux and screen", "cron, at and services", "other applications"];
        let all_rows = ["what scripts read", "tmux and screen", "cron, at and services", "other applications"];
        for (o, words, rows_in_part) in [
            (
                LinuxOutside { skippable: "stream, readsmove run as tracing programs on the full model".into(), skippable_groups: vec![OUTSIDE_CORE.into(), OUTSIDE_READS.into()], ..loaded() },
                "stream, readsmove run as tracing programs on the full model, which the kernel can skip",
                &all_rows[..],
            ),
            (
                LinuxOutside { skippable: "unlink run as tracing programs on the full model".into(), skippable_groups: vec![OUTSIDE_PLACES.into()], ..loaded() },
                "unlink run as tracing programs on the full model, which the kernel can skip",
                &places_rows[..],
            ),
            (LinuxOutside { skipped: 4, skipped_groups: vec![OUTSIDE_READS.into()], ..loaded() }, "the kernel has skipped 4 runs of Guard's BPF programs that refuse", &all_rows[..1]),
            // A daemon that names no groups: every row.
            (
                LinuxOutside { skippable: "stream run as tracing programs on the full model".into(), ..loaded() },
                "stream run as tracing programs on the full model, which the kernel can skip",
                &all_rows[..],
            ),
        ] {
            let st = with_outside(Some(o));
            let v = coverage_view(Some(&st), None, None);
            for name in all_rows {
                let r = row(&v, name);
                if rows_in_part.contains(&name) {
                    assert_eq!(r.read_state, State::Bypassable, "{name}: {}", r.read);
                    assert!(r.read.contains("Enforced in part") && r.read.contains(words), "{name}: {}", r.read);
                } else {
                    assert!(!r.read.contains(words), "{name}, of another group: {}", r.read);
                }
            }
            let said = status_text(&st, None);
            assert!(said.contains(&format!(" But {words}")), "{said}");
        }
        let calm = coverage_view(Some(&status()), None, None);
        assert_eq!(row(&calm, "tmux and screen").read_state, State::Enforced, "neither: enforced");
        let mut older = serde_json::to_value(linux()).expect("a status");
        older.as_object_mut().expect("an object").remove("notifications");
        assert!(!serde_json::from_value::<LinuxStatus>(older).expect("an older status").notifications);
    }

    /// R-035's row: told where the setting tells, enforced in part where it
    /// refuses, each naming the same limits, never whole; off, with why,
    /// where the setting is off or the programs are not loaded; observed in
    /// observe mode; not known from an older daemon, which says no setting.
    #[test]
    fn the_row_of_screen_keyboard_and_sound_follows_the_input_setting() {
        use crate::coverage::State;
        let with = |setting: &str, mode: &str, outside: &dyn Fn(LinuxOutside) -> LinuxOutside| {
            let mut st = with_outside(Some(outside(LinuxOutside { input: setting.into(), ..loaded() })));
            st.mode = mode.into();
            let v = coverage_view(Some(&st), None, None);
            let r = row(&v, "screen, keyboard and sound");
            (r.read_state, r.read.clone(), r.rule.clone())
        };
        let same = |o: LinuxOutside| o;
        let (state, read, rule) = with("told", "enforce", &same);
        assert_eq!((state, rule.as_str()), (State::Bypassable, "R-035"), "{read}");
        assert!(read.starts_with("Told, not refused (R-035): "), "{read}");
        for limit in ["bound name of its socket", "where a process outside every session holds the listener", "an X server's abstract name beside its path included", "any other abstract name is not seen", "what a client says over a connection it is let make", "a device node", "(unverified)"] {
            assert!(read.contains(limit), "{limit}: {read}");
        }
        let (state, refused, _) = with("refused", "enforce", &same);
        assert_eq!(state, State::Bypassable);
        assert!(refused.starts_with("Enforced in part (R-035): refused to every kind of session; ") && refused.contains("a device node"), "{refused}");
        let (state, off, _) = with("off", "enforce", &same);
        assert_eq!(state, State::Off);
        assert!(off.starts_with("Off (R-035): --input off was given") && off.contains("is not judged"), "{off}");
        let (state, observed, _) = with("told", "observe", &same);
        assert_eq!((state, observed.as_str()), (State::Observe, "Observe only (R-035): logged, not refused"));
        // An older daemon says no setting: not known, never in force, in
        // either mode.
        for mode in ["enforce", "observe"] {
            let (state, read, _) = with("", mode, &same);
            assert_eq!(state, State::Unknown, "{mode}: {read}");
            assert!(read.starts_with("Not known (R-035): "), "{read}");
        }
        // Not loaded, whatever the setting: off, with why.
        let (state, read, _) = with("told", "enforce", &|o| LinuxOutside { groups: vec![], not_loaded: "--outside off was given".into(), ..o });
        assert_eq!(state, State::Off);
        assert_eq!(read, "Off (R-035): Guard's BPF programs are not loaded: --outside off was given");
        // A run the kernel skips is said, as the other rows say it.
        let (_, skipped, _) = with("told", "enforce", &|o| LinuxOutside { skipped: 4, skipped_groups: vec![OUTSIDE_CORE.into()], ..o });
        assert!(skipped.contains("skipped"), "{skipped}");
        // The daemon's own status, with Guard not answering at all.
        let none = coverage_view(None, None, None);
        assert_eq!(row(&none, "screen, keyboard and sound").read_state, State::Off);
    }

    /// R-101's row and line: the setting and what the walk found, never
    /// whole, since a tmpfs is not marked; off where the setting is off;
    /// observed in observe mode; not known from an older daemon; and its two
    /// gaps, the unmarked tmpfs and the kernel keyring, among the gaps.
    #[test]
    fn the_row_of_system_secrets_follows_the_setting_and_the_walk_and_is_never_whole() {
        use crate::coverage::State;
        use control::protocol::LinuxSystem;
        let with = |system: Option<LinuxSystem>, mode: &str| {
            let mut st = status();
            st.linux.as_mut().expect("linux").system = system.map(Box::new);
            st.mode = mode.into();
            let v = coverage_view(Some(&st), None, None);
            let r = row(&v, "system secrets");
            (r.read_state, r.read.clone(), r.rule.clone(), status_text(&st, None), v.gaps.clone())
        };
        let on = |setting: &str, walked: &[&str], cut: &[&str]| LinuxSystem {
            setting: setting.into(),
            walked: walked.iter().map(|s| (*s).to_owned()).collect(),
            cut: cut.iter().map(|s| (*s).to_owned()).collect(),
        };
        let (state, read, rule, said, gaps) = with(Some(on("refused", &["/etc", "/var/lib/etcd"], &[])), "enforce");
        assert_eq!((state, rule.as_str()), (State::Bypassable, "R-101"), "{read}");
        assert!(read.starts_with("Enforced in part (R-101): the keys refused and the password files told; walked: /etc, /var/lib/etcd; "), "{read}");
        for limit in ["a file on a tmpfs, which Guard does not mark, is not seen", "the kernel keyring's and KCM's Kerberos caches are not files", "the late path refuses a key to a process it cannot show to be outside every session"] {
            assert!(read.contains(limit), "{limit}: {read}");
        }
        assert!(said.contains("System secrets (R-101): refused, so a session's open of a key is refused and of a password file told; walked: /etc, /var/lib/etcd."), "{said}");
        assert!(gaps.iter().any(|g| g.contains("on a tmpfs are not seen") && g.contains("Fedora")), "{gaps:?}");
        assert!(gaps.iter().any(|g| g.contains("KEYRING:persistent") && g.contains("KCM")), "{gaps:?}");
        let (_, cut, ..) = with(Some(on("refused", &["/etc", "/var/lib/etcd"], &["/var/lib/etcd"])), "enforce");
        assert!(cut.contains("; NOT all seen: a limit cut the walk of /var/lib/etcd, so a file past the cut is known by its name alone"), "{cut}");
        let (_, whole, ..) = with(Some(on("refused", &["/etc"], &[])), "enforce");
        assert!(!whole.contains("NOT all seen"), "{whole}");
        let (_, none, ..) = with(Some(on("refused", &[], &[])), "enforce");
        assert!(none.contains("none of the system's folders that hold secrets is walked yet"), "{none}");
        let (state, told, _, said, _) = with(Some(on("told", &["/etc"], &[])), "enforce");
        assert_eq!(state, State::Bypassable);
        assert!(told.starts_with("Told, not refused (R-101): walked: /etc; "), "{told}");
        assert!(said.contains("System secrets (R-101): told, so a session's open of one is let through and told; walked: /etc."), "{said}");
        let (state, off, _, said, _) = with(Some(on("off", &[], &[])), "enforce");
        assert_eq!(state, State::Off);
        assert!(off.starts_with("Off (R-101): --system-secrets off was given"), "{off}");
        assert!(said.contains("System secrets (R-101): off, so no file that holds the machine's own secrets is judged."), "{said}");
        let (state, observed, ..) = with(Some(on("refused", &["/etc"], &[])), "observe");
        assert_eq!((state, observed.as_str()), (State::Observe, "Observe only (R-101): logged, not refused"));
        let (state, older, _, said, _) = with(None, "enforce");
        assert_eq!(state, State::Unknown);
        assert!(older.starts_with("Not known (R-101): "), "{older}");
        assert!(!said.contains("System secrets"), "an older daemon says nothing of it: {said}");
        let (state, odd, ..) = with(Some(on("always", &[], &[])), "enforce");
        assert_eq!(state, State::Unknown, "a setting this guard does not know is not taken for one it does: {odd}");
        assert_eq!(row(&coverage_view(None, None, None), "system secrets").read_state, State::Off);
    }

    /// R-103's row, status line and gap: told where the setting tells, never
    /// whole, naming the name-only limits and the kmod links; off where the
    /// setting is off, whether or not any BPF program loaded; observed in
    /// observe mode; not known from an older daemon, which says no setting
    /// and has no line in `guard status`.
    #[test]
    fn the_row_of_programs_a_session_runs_follows_the_session_tools_setting() {
        use crate::coverage::State;
        let with = |setting: &str, mode: &str, outside: &dyn Fn(LinuxOutside) -> LinuxOutside| {
            let mut st = with_outside(Some(outside(LinuxOutside { session_tools: setting.into(), ..loaded() })));
            st.mode = mode.into();
            st
        };
        let same = |o: LinuxOutside| o;
        let read = |st: &Status| {
            let v = coverage_view(Some(st), None, None);
            let r = row(&v, "programs a session runs");
            (r.read_state, r.read.clone(), r.rule.clone())
        };
        let (state, told, rule) = read(&with("told", "enforce", &same));
        assert_eq!((state, rule.as_str()), (State::Bypassable, "R-103"), "{told}");
        assert!(told.starts_with("Told, not refused (R-103): "), "{told}");
        for limit in [
            "a renamed or copied program is not told",
            "mail may be mail.mailutils or bsd-mailx",
            "insmod, modprobe, rmmod and lsmod are the one file of",
            "so a run of lsmod is told too",
            "nothing a session does inside a process of its own is judged",
            "runs what another program fetches, decodes, unpacks, decrypts or cuts out of a file for it",
            "goes by a kernel thread's name",
            "a shell kept from saving its history",
            "nothing is ever refused",
        ] {
            assert!(told.contains(limit), "{limit}: {told}");
        }
        // Told by the exec worker: no BPF program is needed.
        let (state, unloaded, _) = read(&with("told", "enforce", &|o| LinuxOutside { groups: vec![], not_loaded: "--outside off was given".into(), ..o }));
        assert_eq!((state, unloaded.as_str()), (State::Bypassable, told.as_str()));
        let (state, off, _) = read(&with("off", "enforce", &same));
        assert_eq!(state, State::Off);
        assert!(off.starts_with("Off (R-103): --session-tools off was given") && off.contains("is not told"), "{off}");
        let (state, observed, _) = read(&with("told", "observe", &same));
        assert_eq!((state, observed.as_str()), (State::Observe, "Observe only (R-103): logged, not refused"));
        for mode in ["enforce", "observe"] {
            let (state, unknown, _) = read(&with("", mode, &same));
            assert_eq!(state, State::Unknown, "{mode}: {unknown}");
            assert!(unknown.starts_with("Not known (R-103): "), "{unknown}");
        }
        assert_eq!(row(&coverage_view(None, None, None), "programs a session runs").read_state, State::Off);
        // `guard status` says it, or says nothing for an older daemon.
        let line = |st: &Status| status_text(st, None).lines().find(|l| l.starts_with("Programs a session runs (R-103): ")).map(str::to_owned);
        assert!(line(&with("told", "enforce", &same)).is_some_and(|l| l.contains("is let through and told") && l.contains("nothing is ever refused")));
        assert!(line(&with("off", "enforce", &same)).is_some_and(|l| l.contains("off (--session-tools off)")));
        assert_eq!(line(&with("", "enforce", &same)), None);
        // The gap is always listed, whatever the daemon says.
        for st in [with("told", "enforce", &same), with("off", "enforce", &same), with("", "enforce", &same)] {
            let v = coverage_view(Some(&st), None, None);
            let gap = v.gaps.iter().find(|g| g.starts_with("Programs a session runs (R-103)")).expect("R-103's gap");
            assert!(gap.contains("A renamed or copied program is not told") && gap.contains("never refused"), "{gap}");
        }
    }

    /// R-102's row, status line and gap: told where both classes tell,
    /// enforced in part where either refuses, never whole, saying each class
    /// as it is set and the limits; off with why where both are off, Guard's
    /// programs are not loaded or the kernel took none for it; observed in
    /// observe mode; not known from an older daemon, which says no setting
    /// and has no line in `guard status`.
    #[test]
    fn the_row_of_devices_a_session_opens_follows_the_two_settings_and_the_program() {
        use crate::coverage::State;
        use control::protocol::OUTSIDE_DEVICES;
        let st = |capture: &str, raw: &str, mode: &str, devices: bool| {
            let mut o = LinuxOutside { device_capture: capture.into(), device_raw: raw.into(), ..loaded() };
            if devices {
                o.groups.push(OUTSIDE_DEVICES.into());
            }
            let mut st = with_outside(Some(o));
            st.mode = mode.into();
            st
        };
        let read = |st: &Status| {
            let v = coverage_view(Some(st), None, None);
            let r = row(&v, "devices a session opens");
            (r.read_state, r.read.clone(), r.rule.clone())
        };
        let (state, said, rule) = read(&st("told", "refused", "enforce", true));
        assert_eq!((state, rule.as_str()), (State::Bypassable, "R-102"), "{said}");
        assert!(said.starts_with("Enforced in part (R-102): input, video, sound and framebuffer devices and nodes that inject input are told; disk devices and kernel memory are refused when opened for writing and told when read; "), "{said}");
        for limit in [
            "judged by its type and numbers, never its name",
            "a node made elsewhere with mknod is judged the same",
            "a wipe by a program that never opens a node by path",
            "an ioctl on a descriptor passed in are not seen",
            "the verifier's taking the program on 6.8 and 7.0",
            "(unverified)",
        ] {
            assert!(said.contains(limit), "{limit}: {said}");
        }
        let (_, told, _) = read(&st("told", "told", "enforce", true));
        assert!(told.starts_with("Told, not refused (R-102): ") && told.contains("disk devices and kernel memory are told;"), "{told}");
        let (_, refused, _) = read(&st("refused", "told", "enforce", true));
        assert!(refused.starts_with("Enforced in part (R-102): ") && refused.contains("nodes that inject input are refused;"), "{refused}");
        let (_, only_raw, _) = read(&st("off", "refused", "enforce", true));
        assert!(only_raw.contains("input are not judged;") && only_raw.starts_with("Enforced in part"), "{only_raw}");
        let (state, off, _) = read(&st("off", "off", "enforce", false));
        assert_eq!(state, State::Off);
        assert!(off.starts_with("Off (R-102): --device-capture off and --device-raw off were given"), "{off}");
        let (state, none, _) = read(&st("told", "refused", "enforce", false));
        assert_eq!(state, State::Off);
        assert!(none.starts_with("Off (R-102): the kernel took no BPF program"), "{none}");
        let mut unloaded = st("told", "refused", "enforce", true);
        if let Some(l) = unloaded.linux.as_mut().and_then(|l| l.outside.as_mut()) {
            l.groups.clear();
            l.not_loaded = "--outside off was given".into();
        }
        assert_eq!(read(&unloaded).1, "Off (R-102): Guard's BPF programs are not loaded: --outside off was given");
        let (state, observed, _) = read(&st("told", "refused", "observe", true));
        assert_eq!((state, observed.as_str()), (State::Observe, "Observe only (R-102): logged, not refused"));
        for mode in ["enforce", "observe"] {
            let (state, unknown, _) = read(&st("", "", mode, false));
            assert_eq!(state, State::Unknown, "{mode}: {unknown}");
            assert!(unknown.starts_with("Not known (R-102): "), "{unknown}");
        }
        assert_eq!(row(&coverage_view(None, None, None), "devices a session opens").read_state, State::Off);
        let line = |s: &Status| status_text(s, None).lines().find(|l| l.starts_with("Devices a session opens (R-102): ")).map(str::to_owned);
        let l = line(&st("told", "refused", "enforce", true)).expect("a line");
        assert!(l.contains("(--device-capture told)") && l.contains("(--device-raw refused)") && l.contains("Guard's BPF program is loaded."), "{l}");
        assert!(line(&st("told", "refused", "enforce", false)).is_some_and(|l| l.contains("NOT LOADED, so nothing is judged")));
        assert!(line(&st("off", "off", "enforce", false)).is_some_and(|l| l.contains("not loaded, as both are off")));
        assert_eq!(line(&st("", "", "enforce", false)), None);
        for s in [st("told", "refused", "enforce", true), st("", "", "enforce", false)] {
            let v = coverage_view(Some(&s), None, None);
            let gap = v.gaps.iter().find(|g| g.starts_with("Devices a session opens (R-102)")).expect("R-102's gap");
            assert!(gap.contains("an ioctl on a descriptor passed in are not seen") && gap.contains("run it yourself, outside the session"), "{gap}");
        }
    }

    /// R-036's row: told where the setting tells, naming each volume marked
    /// and each that could not be, and the limits; off with why where the
    /// setting is off or no group sees a use; observed in observe mode; not
    /// known from an older daemon.
    #[test]
    fn the_row_of_removable_disks_and_shares_follows_what_the_daemon_marked() {
        use crate::coverage::State;
        use control::protocol::LinuxVolumes;
        let with = |volumes: Option<LinuxVolumes>, mode: &str| {
            let mut st = status();
            st.linux.as_mut().expect("linux").volumes = volumes.map(Box::new);
            st.mode = mode.into();
            let v = coverage_view(Some(&st), None, None);
            let r = row(&v, "removable disks and shares");
            (r.read_state, r.read.clone(), r.rule.clone())
        };
        let told = |marked: &[&str], more: u32, failed: &[&str]| LinuxVolumes {
            setting: "told".into(),
            watched: true,
            marked: marked.iter().map(|s| (*s).to_owned()).collect(),
            marked_more: more,
            failed: failed.iter().map(|s| (*s).to_owned()).collect(),
            ..LinuxVolumes::default()
        };
        let (state, read, rule) = with(Some(told(&["/media/dev/usb", "/mnt/nas"], 0, &[])), "enforce");
        assert_eq!((state, rule.as_str()), (State::Bypassable, "R-036"), "{read}");
        assert!(read.starts_with("Told, not refused (R-036): marked: /media/dev/usb, /mnt/nas; "), "{read}");
        for limit in ["never refused", "an open is told as an open", "holds a session's project is that session's own", "a use in that time is not seen", "is unverified"] {
            assert!(read.contains(limit), "{limit}: {read}");
        }
        let (_, more, _) = with(Some(told(&["/a"], 5, &[])), "enforce");
        assert!(more.contains("marked: /a, and 5 more; "), "{more}");
        let (_, none, _) = with(Some(told(&[], 0, &[])), "enforce");
        assert!(none.contains("no removable disk or share is mounted now, so none is marked"), "{none}");
        let (_, failed, _) = with(Some(told(&["/a"], 0, &["/mnt/nas: Operation not supported"])), "enforce");
        assert!(failed.contains("; NOT watched, since it is not marked yet, and is asked again: /mnt/nas: Operation not supported; "), "{failed}");
        let (_, cut, _) = with(Some(LinuxVolumes { cut: "32 MiB".into(), ..told(&["/a"], 0, &[]) }), "enforce");
        assert!(cut.contains("; NOT all seen: the mount table was cut at 32 MiB, so volumes mounted after it are not seen, and those already marked stay marked"), "{cut}");
        let (_, whole, _) = with(Some(told(&["/a"], 0, &[])), "enforce");
        assert!(!whole.contains("was cut"), "{whole}");
        let (_, kinds, _) = with(Some(LinuxVolumes { unsupported: vec!["/mnt/ssh: Operation not supported".into()], stuck: vec!["/mnt/nas".into()], dropped: 12, ..told(&["/a"], 0, &[]) }), "enforce");
        assert!(kinds.contains("; NOT watched, since the kernel will not mark it, and is not asked again for this mount: /mnt/ssh: Operation not supported"), "{kinds}");
        assert!(kinds.contains("; NOT watched, since its server did not answer, and is not asked again until it does: /mnt/nas"), "{kinds}");
        assert!(kinds.contains("; at least 12 use(s) not seen, since the queue that carries them was full, and one overflow stands for any number lost"), "{kinds}");
        assert!(read.contains("cannot take the mark by file handle"), "the limit says most shares cannot be marked: {read}");
        let (state, off, _) = with(Some(LinuxVolumes { setting: "off".into(), watched: true, ..LinuxVolumes::default() }), "enforce");
        assert_eq!(state, State::Off);
        assert!(off.starts_with("Off (R-036): --volumes off was given"), "{off}");
        let (state, blind, _) = with(Some(LinuxVolumes { setting: "told".into(), watched: false, ..LinuxVolumes::default() }), "enforce");
        assert_eq!(state, State::Off);
        assert!(blind.contains("holds no notification group for volumes") && blind.contains("is not seen"), "{blind}");
        let (state, observed, _) = with(Some(told(&["/a"], 0, &[])), "observe");
        assert_eq!((state, observed.as_str()), (State::Observe, "Observe only (R-036): logged, not refused"));
        let (state, older, _) = with(None, "enforce");
        assert_eq!(state, State::Unknown);
        assert!(older.starts_with("Not known (R-036): "), "{older}");
        let (state, odd, _) = with(Some(LinuxVolumes { setting: "refused".into(), watched: true, ..LinuxVolumes::default() }), "enforce");
        assert_eq!(state, State::Unknown, "a setting this guard does not know is not taken for one it does: {odd}");
        assert_eq!(row(&coverage_view(None, None, None), "removable disks and shares").read_state, State::Off);
    }

    /// The groups named, as the status gives them.
    fn groups(names: &[&str]) -> Vec<String> {
        names.iter().map(|g| (*g).to_owned()).collect()
    }

    /// The status, its BPF programs' part replaced.
    fn with_outside(o: Option<LinuxOutside>) -> Status {
        let mut st = status();
        st.linux.as_mut().expect("linux").outside = o.map(Box::new);
        st
    }

    /// The rows of starts outside the session, R-016 to R-018, as
    /// guardd-linux says its BPF programs hold them: enforced where their
    /// groups loaded; in part where only some did, saying what is missing;
    /// off with the reason where none did; and not known from an older
    /// daemon, never enforced.
    #[test]
    fn starts_outside_the_session_are_shown_as_the_bpf_programs_hold_them() {
        use crate::coverage::State;
        const OUTSIDE: [(&str, &str); 3] = [("tmux and screen", "R-016"), ("cron, at and services", "R-017"), ("other applications", "R-018")];
        let rows = |st: &Status| {
            let v = coverage_view(Some(st), None, None);
            OUTSIDE.map(|(name, _)| {
                let r = row(&v, name);
                (r.read_state, r.read.clone())
            })
        };
        // Every group loaded, the bus refused: each enforced.
        for ((state, read), (_, rule)) in rows(&status()).into_iter().zip(OUTSIDE) {
            assert_eq!((state, read.as_str()), (State::Enforced, format!("Enforced ({rule})").as_str()));
        }
        // The place programs not loaded: each in part, saying so.
        let no_places = with_outside(Some(LinuxOutside {
            groups: groups(&[OUTSIDE_CORE, OUTSIDE_SIGN_IN, OUTSIDE_BUS_PROXY]),
            kept_before: false,
            ..loaded()
        }));
        for ((state, read), (_, rule)) in rows(&no_places).into_iter().zip(OUTSIDE) {
            assert_eq!(state, State::Bypassable, "{read}");
            assert!(read.starts_with(&format!("Enforced in part ({rule}): ")), "{read}");
            assert!(read.contains("removed or renamed") && read.contains("place programs are not loaded"), "{read}");
        }
        // The socket files bound before the start not kept: in part.
        for ((state, read), (_, rule)) in rows(&with_outside(Some(LinuxOutside { kept_before: false, ..loaded() }))).into_iter().zip(OUTSIDE) {
            assert_eq!(state, State::Bypassable, "{read}");
            assert!(read.starts_with(&format!("Enforced in part ({rule}): ")) && read.contains("bound before guardd-linux started"), "{read}");
        }
        // The bus told, with no proxy: R-016 enforced, R-017 and R-018 in
        // part, each saying what the bus leaves.
        let told = with_outside(Some(LinuxOutside {
            groups: groups(&[OUTSIDE_CORE, OUTSIDE_SIGN_IN, OUTSIDE_PLACES]),
            session_bus: BUS_TOLD.into(),
            bus_proxy: None,
            ..loaded()
        }));
        let [r16, r17, r18] = rows(&told);
        assert_eq!(r16, (State::Enforced, "Enforced (R-016)".to_owned()));
        assert_eq!(r17.0, State::Bypassable, "{}", r17.1);
        assert!(r17.1.starts_with("Enforced in part (R-017): ") && r17.1.contains("session bus is told") && r17.1.contains("user manager"), "{}", r17.1);
        assert_eq!(r18.0, State::Bypassable, "{}", r18.1);
        assert!(r18.1.starts_with("Enforced in part (R-018): ") && r18.1.contains("session bus is told"), "{}", r18.1);
        // The bus refused with no proxy, or with a proxy whose way is not in
        // place: still refused, so each enforced.
        for proxy in [None, Some("/run/user/%U/guard-bus".to_owned())] {
            let refused = with_outside(Some(LinuxOutside { groups: groups(&[OUTSIDE_CORE, OUTSIDE_RECEIVED, OUTSIDE_SIGN_IN, OUTSIDE_PLACES]), bus_proxy: proxy.clone(), ..loaded() }));
            assert!(rows(&refused).iter().all(|(s, _)| *s == State::Enforced), "{proxy:?}: {:?}", rows(&refused));
        }
        // Neither the bus refused nor the places kept: R-018 told alone.
        let bare = with_outside(Some(LinuxOutside { groups: groups(&[OUTSIDE_CORE]), kept_before: false, session_bus: BUS_TOLD.into(), bus_proxy: None, ..loaded() }));
        let [_, _, r18] = rows(&bare);
        assert_eq!(r18.0, State::Bypassable, "{}", r18.1);
        assert!(r18.1.starts_with("Told, not refused (R-018): "), "{}", r18.1);
        // None loaded: each off, with the reason, in either mode.
        for why in ["--outside off was given", "the kernel's BTF could not be read"] {
            let mut off = with_outside(Some(LinuxOutside { groups: vec![], not_loaded: why.into(), kept_before: false, ..loaded() }));
            for mode in ["enforce", "observe"] {
                off.mode = mode.into();
                for ((state, read), (_, rule)) in rows(&off).into_iter().zip(OUTSIDE) {
                    assert_eq!((state, read.as_str()), (State::Off, format!("Off ({rule}): Guard's BPF programs are not loaded: {why}").as_str()), "{mode}");
                }
            }
        }
        // Observe mode with them loaded: observed.
        let mut seen = status();
        seen.mode = "observe".into();
        assert!(rows(&seen).iter().all(|(s, _)| *s == State::Observe), "{:?}", rows(&seen));
        // An older daemon, which does not say: not known, never enforced.
        for ((state, read), (_, rule)) in rows(&with_outside(None)).into_iter().zip(OUTSIDE) {
            assert_eq!(state, State::Unknown, "{read}");
            assert!(read.starts_with(&format!("Not known ({rule}): ")) && read.contains("older than the guard command"), "{read}");
        }
        // Not running: off.
        let v = coverage_view(None, None, None);
        assert!(OUTSIDE.iter().all(|(name, _)| row(&v, name).read_state == State::Off), "{:#?}", v.rows);
    }

    /// With every other group loaded but the received group refused, a
    /// socket already connected to the user manager's private socket or
    /// its bus, handed to a session rather than connected by it, is no
    /// longer judged; `guard coverage` must say R-017 is enforced only in
    /// part, not claim it whole, while R-016 and R-018, which rest on no
    /// entry of the names map, stay fully enforced.
    #[test]
    fn r017_is_enforced_only_in_part_when_the_received_group_alone_is_refused() {
        use crate::coverage::State;
        let without_received = with_outside(Some(LinuxOutside {
            groups: groups(&[OUTSIDE_CORE, OUTSIDE_SIGN_IN, OUTSIDE_BUS_PROXY, OUTSIDE_PLACES, OUTSIDE_READS, OUTSIDE_STAMPS, OUTSIDE_PROC, OUTSIDE_BULK, OUTSIDE_KEPT]),
            ..loaded()
        }));
        let v = coverage_view(Some(&without_received), None, None);
        let r16 = row(&v, "tmux and screen");
        assert_eq!((r16.read_state, r16.read.as_str()), (State::Enforced, "Enforced (R-016)"), "R-016 rests on no entry of the names map");
        let r17 = row(&v, "cron, at and services");
        assert_eq!(r17.read_state, State::Bypassable, "{}", r17.read);
        assert!(
            r17.read.starts_with("Enforced in part (R-017): ")
                && r17.read.contains("handed to a session rather than connected by it")
                && r17.read.contains("received group is not loaded")
                // The rootless Docker's and Podman's sockets are told
                // by name but promoted to refused under R-017 too, by
                // the same route the received group alone judges.
                && r17.read.contains("rootless Docker's or Podman's API socket"),
            "{}",
            r17.read
        );
        let r18 = row(&v, "other applications");
        assert_eq!((r18.read_state, r18.read.as_str()), (State::Enforced, "Enforced (R-018)"), "R-018 rests on no entry of the names map either");
        // `guard status`'s own line says the same gap, not just the coverage
        // row.
        let said = status_text(&without_received, None);
        assert!(
            said.contains("But a socket already connected to one of the names map's own entries, handed to a session rather than connected by it, is NOT judged"),
            "{said}"
        );
    }

    /// With the received group loaded but its own mark map, `unixrecvd`,
    /// counted full at least once, `guard coverage` must say R-017's
    /// second route has stopped catching something it should, rather than
    /// claim it whole: the group loading says nothing of whether its own
    /// bounded map is still working.
    #[test]
    fn r017_is_enforced_only_in_part_when_unixrecvd_has_filled() {
        use crate::coverage::State;
        let full = with_outside(Some(LinuxOutside { unixrecvd_full: 3, ..loaded() }));
        let v = coverage_view(Some(&full), None, None);
        let r16 = row(&v, "tmux and screen");
        assert_eq!((r16.read_state, r16.read.as_str()), (State::Enforced, "Enforced (R-016)"), "R-016 rests on no entry of the names map");
        let r17 = row(&v, "cron, at and services");
        assert_eq!(r17.read_state, State::Bypassable, "{}", r17.read);
        assert!(
            r17.read.starts_with("Enforced in part (R-017): ") && r17.read.contains("unixrecvd, its mark map, has filled 3 times since the start"),
            "{}",
            r17.read
        );
        let r18 = row(&v, "other applications");
        assert_eq!((r18.read_state, r18.read.as_str()), (State::Enforced, "Enforced (R-018)"), "R-018 rests on no entry of the names map either");
        // `guard status`'s own line says the same gap, not just the coverage
        // row.
        let said = status_text(&full, None);
        assert!(said.contains("that same judging has already gone without catching a socket it should"), "{said}");
        // A map that has never filled says nothing of this: the received
        // group's own row, and the status line, read as whole.
        let never_full = with_outside(Some(LinuxOutside { unixrecvd_full: 0, ..loaded() }));
        let v = coverage_view(Some(&never_full), None, None);
        assert_eq!(row(&v, "cron, at and services").read.as_str(), "Enforced (R-017)");
        assert!(!status_text(&never_full, None).contains("has filled"));
    }

    /// R-013's row from the marks guardd-linux placed: enforced with file
    /// system marks, in part without the notification group, off under
    /// inode marks, and not known from a daemon that does not say.
    #[test]
    fn startup_and_settings_follow_the_marks_guardd_linux_placed() {
        use crate::coverage::State;
        let read = |l: LinuxStatus, mode: &str| {
            let mut st = status();
            st.mode = mode.into();
            st.linux = Some(l);
            let v = coverage_view(Some(&st), None, None);
            let r = row(&v, "startup and settings");
            (r.read_state, r.read.clone())
        };
        assert_eq!(read(linux(), "enforce"), (State::Enforced, "Enforced (R-013)".to_owned()));
        assert_eq!(read(linux(), "observe").0, State::Observe);
        let (state, text) = read(LinuxStatus { notifications: false, ..linux() }, "enforce");
        assert_eq!(state, State::Bypassable, "{text}");
        assert!(text.starts_with("Enforced in part (R-013): ") && text.contains("rename or link") && text.contains("notification group"), "{text}");
        let (state, text) = read(LinuxStatus { marks: Some(MARKS_INODES.into()), notifications: false, ..linux() }, "enforce");
        assert_eq!(state, State::Off, "{text}");
        assert!(text.starts_with("Off (R-013): ") && text.contains("--marks inodes"), "{text}");
        for unknown in [None, Some("other".to_owned())] {
            let (state, text) = read(LinuxStatus { marks: unknown.clone(), ..linux() }, "enforce");
            assert_eq!(state, State::Unknown, "{unknown:?}: {text}");
            assert!(text.starts_with("Not known (R-013): ") && text.contains("older than the guard command"), "{text}");
        }
    }

    /// R-044's row from the setting and the marks guardd-linux says: off
    /// where the setting is off or under inode marks, told and not refused
    /// under told, enforced when refused and in part without the
    /// notification group, observed in observe mode, and not known from a
    /// daemon that says no setting.
    #[test]
    fn the_records_row_follows_the_traces_setting_and_the_marks() {
        use crate::coverage::State;
        let read = |l: LinuxStatus, mode: &str| {
            let mut st = status();
            st.mode = mode.into();
            st.linux = Some(l);
            let v = coverage_view(Some(&st), None, None);
            let r = row(&v, "records of what happened");
            assert_eq!(r.rule, policy::traces::RULE);
            (r.read_state, r.read.clone())
        };
        let with = |traces: Option<Traces>| LinuxStatus { traces, ..linux() };
        assert_eq!(read(with(Some(Traces::Refused)), "enforce"), (State::Enforced, format!("Enforced ({})", policy::traces::RULE)));
        assert_eq!(read(with(Some(Traces::Refused)), "observe").0, State::Observe);
        let (state, text) = read(LinuxStatus { notifications: false, ..with(Some(Traces::Refused)) }, "enforce");
        assert_eq!(state, State::Bypassable, "{text}");
        assert!(text.starts_with("Enforced in part (R-044): ") && text.contains("refused at the open") && text.contains("removal is not told"), "{text}");
        let (state, text) = read(with(Some(Traces::Told)), "enforce");
        assert_eq!(state, State::Bypassable, "{text}");
        assert!(text.starts_with("Told, not refused (R-044): ") && text.contains("--traces refused refuses the write"), "{text}");
        let (state, text) = read(with(Some(Traces::Off)), "enforce");
        assert_eq!(state, State::Off, "{text}");
        assert!(text.starts_with("Off (R-044): ") && text.contains("--traces refused turns it on"), "{text}");
        for setting in [Traces::Refused, Traces::Told] {
            let (state, text) = read(LinuxStatus { marks: Some(MARKS_INODES.into()), ..with(Some(setting)) }, "enforce");
            assert_eq!(state, State::Off, "{setting:?}: {text}");
            assert!(text.contains("--marks inodes"), "{text}");
        }
        for (traces, marks) in [(None, Some(MARKS_FILESYSTEM)), (Some(Traces::Unknown), Some(MARKS_FILESYSTEM)), (Some(Traces::Refused), None)] {
            let (state, text) = read(LinuxStatus { marks: marks.map(str::to_owned), ..with(traces) }, "enforce");
            assert_eq!(state, State::Unknown, "{traces:?} {marks:?}: {text}");
            assert!(text.starts_with("Not known (R-044): "), "{text}");
        }
        let mut st = status();
        st.linux = None;
        assert_eq!(row(&coverage_view(Some(&st), None, None), "records of what happened").read_state, State::Unknown);
        assert_eq!(row(&coverage_view(None, None, None), "records of what happened").read_state, State::Off, "guardd-linux not answering");
    }

    /// guard status says in one line which starts outside the session
    /// Guard's BPF programs refuse, for a developer who does not run guard
    /// coverage.
    #[test]
    fn status_says_plainly_which_starts_outside_the_session_are_refused() {
        let line = |st: &Status| status_text(st, None).lines().find(|l| l.starts_with("Starts outside the session:")).unwrap_or_default().to_owned();
        assert_eq!(
            line(&status()),
            "Starts outside the session: refused by Guard's BPF programs (core, received sockets, sign-in, bus proxy, places, script renames, stamps, environments, bulk changes and credential folders loaded); \
             the session bus refused to sessions, which reach it through Guard's bus proxy at /run/user/UID/guard-bus."
        );
        let unkept = LinuxOutside { groups: loaded().groups.into_iter().filter(|g| g != OUTSIDE_KEPT).collect(), ..loaded() };
        let gaps = |st: &Status| coverage_view(Some(st), None, None).gaps.into_iter().filter(|g| g.starts_with("Moves of credentials (R-006")).count();
        assert_eq!((gaps(&status()), gaps(&with_outside(Some(unkept.clone()))), gaps(&with_outside(None))), (0, 1, 0));
        assert_eq!(gaps(&with_outside(Some(LinuxOutside { not_loaded: "--outside off".into(), ..LinuxOutside::default() }))), 1, "none loaded");
        let unkept = line(&with_outside(Some(unkept)));
        assert!(unkept.contains(" But a session's rename or hard link of a folder that holds credentials, or of a credential, is NOT refused (R-006)"), "{unkept}");
        let told = line(&with_outside(Some(LinuxOutside {
            groups: groups(&[OUTSIDE_CORE, OUTSIDE_RECEIVED, OUTSIDE_SIGN_IN, OUTSIDE_PLACES, OUTSIDE_READS, OUTSIDE_STAMPS, OUTSIDE_PROC, OUTSIDE_KEPT]),
            session_bus: BUS_TOLD.into(),
            bus_proxy: None,
            ..loaded()
        })));
        assert!(told.contains("; the session bus told, not refused, so a session can still have the user manager start a program outside it."), "{told}");
        assert!(!told.contains(" But "), "{told}");
        let short = line(&with_outside(Some(LinuxOutside { groups: groups(&[OUTSIDE_CORE, OUTSIDE_BUS_PROXY]), kept_before: false, ..loaded() })));
        assert!(short.contains(" But a sign-in to this machine is NOT refused (R-028)") && short.contains("a socket's place is NOT kept"), "{short}");
        let unsurveyed = line(&with_outside(Some(LinuxOutside { kept_before: false, ..loaded() })));
        assert!(unsurveyed.contains(" But a socket bound before guardd-linux started is NOT kept."), "{unsurveyed}");
        let no_way = line(&with_outside(Some(LinuxOutside { groups: groups(&[OUTSIDE_CORE, OUTSIDE_SIGN_IN, OUTSIDE_PLACES]), ..loaded() })));
        assert!(no_way.contains("the way to Guard's bus proxy NOT in place"), "{no_way}");
        let refused = line(&with_outside(Some(LinuxOutside { groups: groups(&[OUTSIDE_CORE, OUTSIDE_SIGN_IN, OUTSIDE_PLACES]), bus_proxy: None, ..loaded() })));
        // The stamps alone not loaded, said; and not where neither group that
        // reads them is.
        let unstamped = line(&with_outside(Some(LinuxOutside { groups: groups(&[OUTSIDE_CORE, OUTSIDE_RECEIVED, OUTSIDE_SIGN_IN, OUTSIDE_BUS_PROXY, OUTSIDE_PLACES, OUTSIDE_READS, OUTSIDE_PROC, OUTSIDE_KEPT]), ..loaded() })));
        assert!(
            unstamped.ends_with(" But a script's root not yet moved into its session is judged by the session it was started in until its move, since the fork and exec stamps are NOT loaded."),
            "{unstamped}"
        );
        assert!(!short.contains("stamps"), "{short}");
        // A part of the layer that stopped, said; each in its own words.
        let stopped = line(&with_outside(Some(LinuxOutside { stopped: vec!["tables".into(), "records".into(), "window map".into(), "lineage map".into()], ..loaded() })));
        for words in [
            "the tables of Guard's BPF programs are no longer kept, so they judge by the tables as they last were",
            "the records of Guard's BPF programs are no longer read, so their refusals go on untold, a CI step's count and its on-block among them",
            "the window map of Guard's BPF programs is no longer kept, so a process a window holds before its move is seen in no session by them",
            "the lineage map of Guard's BPF programs is no longer written, so no process is judged by its stamp",
        ] {
            assert!(stopped.contains(words), "{words}: {stopped}");
        }
        assert!(stopped.contains("as guardd-linux's log says"), "{stopped}");
        // And coverage shows the rules they hold enforced in part where the
        // stopped part changes what is refused, not where it is only told.
        use crate::coverage::State;
        for (part, in_part) in [("tables", true), ("window map", true), ("lineage map", true), ("records", false), ("telling", false)] {
            let st = with_outside(Some(LinuxOutside { stopped: vec![part.into()], ..loaded() }));
            let v = coverage_view(Some(&st), None, None);
            let reads = row(&v, "what scripts read");
            assert_eq!(reads.read_state == State::Bypassable, in_part, "{part}: {}", reads.read);
            if in_part {
                assert!(reads.read.starts_with("Enforced in part (R-022): ") && reads.read.contains("stopped"), "{part}: {}", reads.read);
            }
        }
        assert!(refused.contains("; the session bus refused to sessions too."), "{refused}");
        let off = line(&with_outside(Some(LinuxOutside { groups: vec![], not_loaded: "--outside off was given".into(), kept_before: false, ..loaded() })));
        assert!(off.starts_with("Starts outside the session: NOT refused, since Guard's BPF programs are not loaded: --outside off was given."), "{off}");
        let mut seen = status();
        seen.mode = "observe".into();
        assert!(line(&seen).starts_with("Starts outside the session: observed only:"), "{}", line(&seen));
        for older in [with_outside(None), Status { linux: None, ..status() }] {
            let said = line(&older);
            assert!(said.contains("does not say") && said.contains("older than the guard command"), "{said}");
        }
    }

    #[test]
    fn the_commands_linux_lacks_say_so_plainly() {
        for (cmd, want) in [
            ("update", "not built for Linux"),
            ("broker", "no design for Linux"),
        ] {
            let said = not_on_linux(cmd).unwrap_or_else(|| panic!("{cmd} says nothing"));
            assert!(said.contains(want), "{cmd}: {said}");
        }
        for cmd in ["status", "log", "coverage", "exposure", "self-test", "notify", "help", "allow", "revoke", "pause", "resume"] {
            assert_eq!(not_on_linux(cmd), None, "{cmd}");
        }
        for cmd in ["  allow     let one", "  revoke    guard revoke FILE", "  pause     guard pause DURATION", "  resume    ends a pause"] {
            assert!(USAGE.contains(cmd), "{USAGE}");
        }
    }

    /// `guard help` names every command there is in its first lines and says
    /// what each is for, and which four ask for a password.
    #[test]
    fn the_help_names_every_command_and_says_what_it_is_for() {
        let (synopsis, rest) = USAGE.split_once("\n\n").expect("two parts");
        for cmd in [
            "status", "get", "set", "log", "ran", "coverage", "self-test", "exposure", "network", "tripwire", "phrase", "allow", "revoke", "pause", "resume", "diagnose", "canaries",
        ] {
            assert!(synopsis.lines().any(|l| l.trim_start_matches("usage: ").trim_start().starts_with(&format!("guard {cmd}"))), "{cmd}: {synopsis}");
            assert!(rest.lines().any(|l| l.strip_prefix("  ").and_then(|l| l.strip_prefix(cmd)).is_some_and(|l| l.starts_with(' '))), "{cmd}: {rest}");
            assert_eq!(not_on_linux(cmd), None, "{cmd}");
        }
        let four = rest.find("Each of these four asks for your password").expect("said");
        for cmd in ["\n  allow ", "\n  revoke ", "\n  pause ", "\n  resume "] {
            assert!(rest.find(cmd).expect(cmd) < four, "{cmd}");
        }
        assert!(four < rest.find("\n  diagnose ").expect("diagnose"), "diagnose asks for none");
    }

    /// A command that finds no `guardd-linux` says what to do next, by
    /// whether Guard is installed; any other fault is said as it was.
    #[test]
    fn a_command_that_finds_no_daemon_says_what_to_do_next() {
        let gone = "Guard is not running: guardd-linux is not answering on /run/guard/guardd.sock: No such file or directory (os error 2)";
        let installed = with_next_step(gone, true);
        assert!(installed.starts_with(&format!("{gone}\n")), "{installed}");
        for cmd in ["sudo /opt/guard/bin/guard-setup restart ", "sudo journalctl -u guardd-linux -n 20 ", "sudo /opt/guard/bin/guard-setup status "] {
            assert!(installed.contains(cmd), "{installed}");
        }
        assert!(!installed.contains("not installed"), "{installed}");
        let bare = with_next_step(gone, false);
        assert!(bare.contains("Guard is not installed on this machine") && !bare.contains("restart"), "{bare}");
        let log = with_next_step("guardd is not answering on /run/guard/guardd.sock: refused", true);
        assert!(log.starts_with("guardd-linux is not answering on ") && log.contains("guard-setup restart"), "{log}");
        for other in ["guardd-linux is running but refused to answer: too many clients.", "HOME is not set", "", USAGE] {
            assert_eq!(with_next_step(other, true), other);
            assert_eq!(with_next_step(other, false), other);
        }
        // Every command's own fault goes through it, and the self-test's,
        // which it prints itself.
        for (source, call) in [
            (include_str!("main.rs"), "linux_command(&args).map_err(|e| guard_cli::linux::with_next_step(&e, "),
            (include_str!("selftest.rs"), "Err(e) if LINUX => return inconclusive(crate::linux::with_next_step(&e, "),
        ] {
            assert!(source.contains(call), "{call}");
        }
    }

    /// Not answering is followed by why, where anything knows, and a daemon
    /// that runs is never said to be stopped.
    #[test]
    fn a_daemon_that_does_not_run_says_why() {
        use control::starts::Starts;
        let up = "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n";
        let none = Starts::default();
        assert_eq!(not_running(up, true, &none), None);
        assert_eq!(not_running("", true, &none), None, "a systemd that says nothing");
        let failing = Starts { begun: 8, why: Some("no fanotify".into()), started: None };
        let said = not_running(up, true, &failing).unwrap();
        assert!(said.contains("ended 7 times in a row") && said.contains("tries again by itself") && said.contains("The last reason it gave: no fanotify."), "{said}");
        assert!(not_running("LoadState=loaded\nActiveState=activating\n", true, &failing).unwrap().contains("tries again by itself"));
        assert!(!not_running("", true, &failing).unwrap().contains("tries again"), "a systemd that says nothing");
        for (unit, words) in [
            ("LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n", "sudo systemctl enable guardd-linux"),
            ("LoadState=loaded\nActiveState=failed\nUnitFileState=enabled\n", "starts again when the machine does"),
            ("LoadState=masked\nActiveState=inactive\nUnitFileState=masked\n", "sudo systemctl unmask guardd-linux"),
            ("LoadState=masked\nActiveState=inactive\nUnitFileState=\n", "sudo systemctl unmask guardd-linux"),
            ("LoadState=loaded\nActiveState=active\nUnitFileState=masked-runtime\n", "sudo systemctl unmask guardd-linux"),
        ] {
            let said = not_running(unit, true, &failing).unwrap();
            assert!(said.contains(words) && said.contains("Before that: It ended 7 times in a row") && !said.contains("tries again"), "{unit}: {said}");
            assert!(!unit.contains("masked") || !said.contains("systemctl enable"), "{said}");
        }
        assert!(not_running(up, false, &failing).unwrap().contains("/opt/guard/bin/guardd-linux, is missing"));
        assert!(not_running("LoadState=not-found\nActiveState=inactive\n", true, &none).unwrap().contains("service is missing"));
        for state in ["inactive", "failed"] {
            let of = |unit: &str| not_running(&format!("LoadState=loaded\nActiveState={state}\nUnitFileState={unit}\n"), true, &none).unwrap();
            assert!(of("enabled").contains("starts again when the machine does"));
            assert!(of("disabled").contains("does not start with the machine: sudo systemctl enable guardd-linux"));
        }
        let gone = "guardd-linux is not answering on /run/guard/guardd.sock: refused";
        let why = || Some("Because.".to_owned());
        assert!(next_step(gone, true, why).starts_with(&format!("{gone}\nBecause.\nUntil it runs again")));
        assert!(!next_step(gone, false, why).contains("Because."));
        assert_eq!(next_step("HOME is not set", true, why), "HOME is not set");
        let setup = include_str!("../../../packaging/linux/guard-setup.sh");
        assert!(setup.contains("\nBIN=/opt/guard/bin\n") && DAEMON == "/opt/guard/bin/guardd-linux");
    }

    /// A status that finds an agent Guard does not hold says so first, in
    /// the line most people read.
    #[test]
    fn status_says_in_short_that_an_agent_found_is_not_held() {
        let found = |kind: &str, held| Found { kind: kind.into(), path: format!("/usr/bin/{kind}"), held };
        let of = |agents: &[Found]| status_text_with(&status(), None, Some(agents));
        let short = |t: &str| t.lines().find(|l| l.starts_with("In short: ")).unwrap().to_owned();
        let all_well = short(&status_text(&status(), None));
        let held = of(&[found("codex", agents::Held::Yes), found("claude_code", agents::Held::NotItsLogin("other programs can change it where it is installed")), found("gemini_cli", agents::Held::Untold)]);
        assert_eq!(short(&held), all_well);
        assert!(held.contains("\n  Codex  /usr/bin/codex: held.\n"), "{held}");
        let one = of(&[found("codex", agents::Held::Yes), found("goose", agents::Held::No)]);
        assert!(short(&one).starts_with("In short: Guard does not hold Goose, found on this machine: that agent can read your credentials, and nothing is refused it. For the rest: Guard is on"), "{one}");
        assert!(one.contains("\n  Goose  /usr/bin/goose: NOT HELD: "), "{one}");
        let two = of(&[found("goose", agents::Held::No), found("cursor_agent", agents::Held::No), found("goose", agents::Held::No)]);
        assert!(short(&two).contains("does not hold Goose and Cursor's agent, found"), "{two}");
        assert!(of(&[]).contains("\nCoding agents on this machine: none found"));
        assert!(!status_text(&status(), None).contains("Coding agents"));
        let mut st = status();
        let programs = |cut_short| Some(Box::new(control::protocol::AgentPrograms { files: vec![(1, 2)], whole: true, cut_short }));
        for (cut, said) in [(false, false), (true, true)] {
            st.linux.as_mut().unwrap().agent_programs = programs(cut);
            assert_eq!(status_text(&st, None).contains("\nGuard's look for the agents' programs, when it started, stopped before its end"), said);
            assert_eq!(status_text(&st, None).contains("and a link a session puts in place of a folder above it may stay, until it is installed"), said);
            assert_eq!(status_text(&st, None).contains("One put in place of a link of your own that leads to npm's folders may stay for as long as Guard runs."), said);
        }
    }

    /// `guard status` says in one line, right after its first, whether an
    /// agent is refused anything now, and never more than is so.
    #[test]
    fn status_says_in_short_whether_an_agent_is_refused_anything() {
        let line = |st: &Status| status_text(st, None).lines().nth(1).unwrap_or_default().to_owned();
        assert_eq!(line(&status()), "In short: Guard is on and keeps your credentials from agents and install scripts. The rest is the detail.");
        let mut st = status();
        st.mode = "observe".into();
        st.guards.pause_until_unix = Some(u64::MAX / 4);
        assert!(line(&st).starts_with("In short: Guard refuses nothing now."), "{}", line(&st));
        st.mode = "enforce".into();
        assert!(line(&st).starts_with("In short: Guard is on, but paused until "), "{}", line(&st));
        let mut st = status();
        st.roots.clear();
        assert!(line(&st).contains("no agent and no install tool is named to it") && !line(&st).contains("keeps your credentials"), "{}", line(&st));
        let mut st = status();
        st.linux.as_mut().unwrap().outside.as_mut().unwrap().groups.clear();
        assert!(line(&st).contains("an agent can get out of its reach here"), "{}", line(&st));
        assert!(status_text(&st, None).contains("\nStarts outside the session: NOT refused"), "the line it points to is there");
        let mut st = status();
        st.linux.as_mut().unwrap().outside.as_mut().unwrap().session_bus = BUS_TOLD.into();
        assert!(line(&st).contains("an agent can get out of its reach here"), "{}", line(&st));
        assert!(status_text(&st, None).contains("the session bus told, not refused"), "the line it points to is there");
        st.linux.as_mut().unwrap().outside = None;
        assert!(line(&st).contains("does not say whether an agent can get out of its reach here"), "{}", line(&st));
        assert!(status_text(&st, None).contains("\nStarts outside the session: this guardd-linux does not say"), "the line it points to is there");
    }

    /// `guard status` names the decision log's level and what it keeps, from
    /// the level `guardd-linux` was started with, and says nothing of one that
    /// does not report it.
    #[test]
    fn status_names_the_decision_log_level_and_what_it_keeps() {
        let line = |level: Option<&str>| {
            let mut st = status();
            st.linux = Some(LinuxStatus { log_level: level.map(str::to_owned), ..linux() });
            status_text(&st, None).lines().find(|l| l.starts_with("Decision log level:")).map(str::to_owned)
        };
        assert_eq!(line(None), None, "an older guardd-linux says no level");
        let decisions = line(Some("decisions")).expect("said");
        assert!(decisions.contains("each rule's decision and each session's start") && decisions.contains("not recorded"), "{decisions}");
        let sessions = line(Some("sessions")).expect("said");
        assert!(sessions.contains("adds each program a session runs") && !sessions.contains("home folder"), "{sessions}");
        let all = line(Some("all")).expect("said");
        for words in ["each program a session runs", "under a home folder or in a listed system place", "each file it creates outside build folders", "at most 100 a second", "never recorded but where a rule decides"] {
            assert!(all.contains(words), "{words}: {all}");
        }
        assert!(line(Some("everything")).expect("said").contains("does not know"));
        let mut st = status();
        st.linux = None;
        assert!(!status_text(&st, None).contains("Decision log level:"));
    }

    /// R-047's row, status line and gap: told, enforced in part where refused
    /// and never whole, off by default, not loaded, observed, and not known
    /// from an older daemon.
    #[test]
    fn the_row_of_modules_the_kernel_loads_follows_its_setting() {
        use crate::coverage::State;
        use control::protocol::OUTSIDE_MODULES;
        let with = |setting: &str, loaded: bool, f: &dyn Fn(&mut Status)| {
            let mut st = status();
            let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
            o.module_loads = setting.into();
            if loaded {
                o.groups.push(OUTSIDE_MODULES.into());
            }
            f(&mut st);
            let v = coverage_view(Some(&st), None, None);
            assert!(v.gaps.iter().any(|g| g.starts_with("Modules the kernel loads (R-047)") && g.contains("a thread of its own") && g.contains("such as ss")));
            let r = row(&v, "modules the kernel loads");
            let line = status_text(&st, None).lines().find(|l| l.starts_with("Kernel modules (R-047): ")).unwrap_or_default().to_owned();
            (r.read_state, r.read.clone(), line)
        };
        for (setting, head, said) in [("told", "Told, not refused (R-047): ", "is let through and told"), ("refused", "Enforced in part (R-047): ", "is refused")] {
            let (state, read, line) = with(setting, true, &|_| {});
            assert!(state == State::Bypassable && read.starts_with(head) && read.contains(said) && read.contains(policy::modules::LIMITS) && read.contains("never judged"), "{read}");
            assert!(line.contains(said) && line.ends_with('.'), "{line}");
        }
        let (state, read, line) = with("off", false, &|_| {});
        assert!(state == State::Off && read.starts_with("Off (R-047): ") && read.contains("off, as by default") && line.contains("off, as by default"), "{read}");
        let (state, read, line) = with("refused", false, &|_| {});
        assert!(state == State::Off && read.contains("took no BPF program") && line.contains("is NOT judged"), "{read}");
        let (state, _, line) = with("refused", true, &|st| st.mode = "observe".into());
        assert!(state == State::Observe && line.contains("would be refused"), "{line}");
        let (state, read, line) = with("", false, &|_| {});
        assert!(state == State::Unknown && read.starts_with("Not known (R-047)") && line.is_empty(), "{read}");
        let (state, _, line) = with("refused", false, &|st| st.linux.as_mut().unwrap().outside.as_mut().unwrap().groups.clear());
        assert!(state == State::Off && line.is_empty());
    }

    /// A status of the machine's own, as `guardd-linux` says R-046's two
    /// programs: each setting, and their group named where either loaded.
    fn with_evade(st: &mut Status, exec_by_fd: &str, hidden_attributes: &str) {
        let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
        o.exec_by_fd = exec_by_fd.into();
        o.hidden_attributes = hidden_attributes.into();
        o.groups.retain(|g| g != OUTSIDE_EVADE);
        if !matches!(exec_by_fd, "off" | "") || !matches!(hidden_attributes, "off" | "") {
            o.groups.push(OUTSIDE_EVADE.into());
        }
    }

    /// R-046's row: told where the programs tell, enforced in part where the
    /// one for a run refuses, never whole, what they leave named; off, with
    /// why, where both are off, as by default, or not loaded; observed in
    /// observe mode; not known from an older daemon; and said by `guard
    /// status` in a line of its own, with the gap beside the rest.
    #[test]
    fn the_row_of_hidden_runs_and_attributes_follows_the_two_programs() {
        use crate::coverage::State;
        let with = |f: &dyn Fn(&mut Status)| {
            let mut st = status();
            f(&mut st);
            let v = coverage_view(Some(&st), None, None);
            let r = row(&v, "hidden runs and attributes");
            (r.read_state, r.read.clone(), r.use_state, status_text(&st, None))
        };
        let line = |said: &str| said.lines().find(|l| l.starts_with("Hidden runs and attributes (R-046): ")).unwrap_or_default().to_owned();
        let run = "run of a program from an open file, by /dev/fd/N or /proc/self/fd/N";
        let attr = "set of a user. file attribute of 256 bytes or more";
        let (state, read, used, said) = with(&|st| with_evade(st, "told", "off"));
        assert_eq!((state, used), (State::Bypassable, State::None), "{read}");
        assert!(read.starts_with(&format!("Told, not refused (R-046): a session's {run} is let through and told, not refused")), "{read}");
        assert!(read.contains(&format!("{attr} is not judged, since Guard's BPF program for it is off, as by default; guardd-linux's --hidden-attributes told turns it on")), "{read}");
        for want in [policy::evade::EXEC_FD_LIMITS, policy::evade::XATTR_LIMITS, "what runs outside every session, you among it, is never refused or told"] {
            assert!(read.contains(want) && line(&said).contains(want), "{want}: {read}");
        }
        assert!(line(&said).ends_with('.'), "{said}");
        let (state, read, _, said) = with(&|st| with_evade(st, "refused", "told"));
        assert_eq!(state, State::Bypassable);
        assert!(read.starts_with(&format!("Enforced in part (R-046): a session's {run} is refused; {attr} is let through and told, never refused;")), "{read}");
        assert!(line(&said).contains("is refused;"), "{said}");
        // The attribute program alone: told, and the run's program off.
        let (state, read, ..) = with(&|st| with_evade(st, "off", "told"));
        assert_eq!(state, State::Bypassable);
        assert!(read.starts_with("Told, not refused (R-046): "), "{read}");
        assert!(read.contains(&format!("{run} is not judged, since Guard's BPF program for it is off, as by default; guardd-linux's --exec-by-fd turns it on")), "{read}");
        // Both off, as the daemon runs by default.
        let (state, read, _, said) = with(&|st| with_evade(st, "off", "off"));
        assert_eq!(state, State::Off);
        assert!(read.starts_with("Off (R-046): neither Guard's BPF program for a session's run of a program from an open file nor its program for a large attribute is loaded: a session's "), "{read}");
        assert!(read.contains("--exec-by-fd turns it on") && read.contains("--hidden-attributes told turns it on"), "{read}");
        assert!(line(&said).contains("--exec-by-fd turns it on"), "{said}");
        // Asked for and not loaded: not judged, and said.
        let (state, read, ..) = with(&|st| {
            with_evade(st, "refused", "told");
            st.linux.as_mut().unwrap().outside.as_mut().unwrap().groups.retain(|g| g != OUTSIDE_EVADE);
        });
        assert_eq!(state, State::Off);
        assert!(read.contains("is NOT judged, since Guard's BPF program for it is not loaded"), "{read}");
        // Observe mode: observed, the line saying what would be refused.
        let (state, _, _, said) = with(&|st| {
            with_evade(st, "refused", "told");
            st.mode = "observe".into();
        });
        assert_eq!(state, State::Observe);
        assert!(line(&said).starts_with("Hidden runs and attributes (R-046): observed only, so nothing is refused: ") && line(&said).contains("would be refused"), "{said}");
        // Not known from an older daemon, which says no setting.
        let (state, read, _, said) = with(&|_| {});
        assert!(state == State::Unknown && read.starts_with("Not known (R-046)"), "{read}");
        assert!(line(&said).contains("does not say whether its programs run"), "{said}");
        let (state, read, ..) = with(&|st| st.linux.as_mut().unwrap().outside = None);
        assert!(state == State::Unknown && read.starts_with("Not known (R-046)"), "{read}");
        // Guard's BPF programs not loaded at all.
        let (state, read, _, said) = with(&|st| {
            with_evade(st, "told", "told");
            let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
            o.groups.clear();
            o.not_loaded = "--outside off was given".into();
        });
        assert_eq!((state, read.as_str()), (State::Off, "Off (R-046): Guard's BPF programs are not loaded: --outside off was given"));
        assert!(line(&said).is_empty(), "no line where none is loaded: {said}");
        // Not running.
        let v = coverage_view(None, None, None);
        assert_eq!(row(&v, "hidden runs and attributes").read_state, State::Off);
        // The gap says what the rule leaves, whatever its state.
        let v = coverage_view(Some(&status()), None, None);
        let gap = v.gaps.iter().find(|g| g.starts_with("Hidden runs and attributes (R-046)")).expect("R-046's gap");
        for left in [
            "--exec-by-fd told or refused, which it is not by default",
            "container runtimes run programs from descriptors as ordinary work",
            "--hidden-attributes told, which it is not by default",
            "told, never refused",
            "mmap or dlopen",
            "under 256 bytes",
            "every run by name",
            "never judged",
        ] {
            assert!(gap.contains(left), "{left}: {gap}");
        }
        for text in [&read, gap, &line(&said)] {
            assert!(!text.contains('\u{2014}') && !text.contains('\u{2013}'), "{text}");
        }
    }

    /// `--trace-programs` in the status: its row, told where it tells,
    /// enforced in part where it refuses, off, with the flag that turns it
    /// on, by default, not judged where asked for and not loaded, observed in
    /// observe mode, not known from an older daemon; and the line and the gap.
    #[test]
    fn the_row_of_changes_to_records_of_what_happened_follows_the_trace_setting() {
        use crate::coverage::State;
        let with = |setting: &str, f: &dyn Fn(&mut Status)| {
            let mut st = status();
            {
                let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
                o.trace_programs = setting.into();
                if !matches!(setting, "off" | "") {
                    o.groups.push(OUTSIDE_GUARD.into());
                }
            }
            f(&mut st);
            let v = coverage_view(Some(&st), None, None);
            let r = row(&v, "changes to records of what happened");
            (r.read_state, r.read.clone(), status_text(&st, None))
        };
        let line = |said: &str| said.lines().find(|l| l.starts_with("Records of what happened, changed (R-044): ")).unwrap_or_default().to_owned();
        let what = "change to a record of what happened, its times named, as touch -d names them, or its mode, owner or size";
        let (state, read, said) = with("told", &|_| {});
        assert_eq!(state, State::Bypassable);
        assert!(read.starts_with(&format!("Told, not refused (R-044): a session's {what} is let through and told, not refused;")), "{read}");
        for want in ["a plain touch, which names no time, is let through", "a rename or a removal of a record is not judged", "a rotated copy is no record", "is never refused or told"] {
            assert!(read.contains(want) && line(&said).contains(want), "{want}: {read}");
        }
        let (state, read, said) = with("refused", &|_| {});
        assert_eq!(state, State::Bypassable);
        assert!(read.starts_with(&format!("Enforced in part (R-044): a session's {what} is refused;")) && line(&said).contains("is refused;"), "{read}");
        let (state, read, said) = with("off", &|_| {});
        assert_eq!(state, State::Off);
        assert!(read.starts_with(&format!("Off (R-044): a session's {what} is not judged, since Guard's BPF programs for it are off, as by default; guardd-linux's --trace-programs turns them on")), "{read}");
        assert!(line(&said).contains("--trace-programs turns them on"), "{said}");
        let (state, read, _) = with("refused", &|st| st.linux.as_mut().unwrap().outside.as_mut().unwrap().groups.retain(|g| g != OUTSIDE_GUARD));
        assert_eq!(state, State::Off);
        assert!(read.contains("is NOT judged, since Guard's BPF programs for it are not loaded"), "{read}");
        let (state, _, said) = with("refused", &|st| st.mode = "observe".into());
        assert_eq!(state, State::Observe);
        assert!(line(&said).starts_with("Records of what happened, changed (R-044): observed only, so nothing is refused: ") && line(&said).contains("would be refused"), "{said}");
        let (state, read, said) = with("", &|_| {});
        assert!(state == State::Unknown && read.starts_with("Not known (R-044)"), "{read}");
        assert!(line(&said).contains("does not say whether its programs run"), "{said}");
        let (state, read, _) = with("told", &|st| {
            let o = st.linux.as_mut().unwrap().outside.as_mut().unwrap();
            o.groups.clear();
            o.not_loaded = "--outside off was given".into();
        });
        assert_eq!((state, read.as_str()), (State::Off, "Off (R-044): Guard's BPF programs are not loaded: --outside off was given"));
        assert_eq!(row(&coverage_view(None, None, None), "changes to records of what happened").read_state, State::Off);
        let v = coverage_view(Some(&status()), None, None);
        let gap = v.gaps.iter().find(|g| g.starts_with("Changes to records of what happened (R-044, kernel half)")).expect("the gap");
        for left in ["--trace-programs told or refused, which it is not by default", "names a time, as touch -d does", "a plain touch, which names no time", "a rename or a removal of a record", "never judged"] {
            assert!(gap.contains(left), "{left}: {gap}");
        }
        for text in [&read, gap, &line(&said)] {
            assert!(!text.contains('\u{2014}') && !text.contains('\u{2013}'), "{text}");
        }
    }
}
