//! Command-line and configuration file parsing for `guardd`.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::SystemTime;

use lineage::{Matcher, RootRule};
use model::{AgentKind, Mode, Slot};
use serde::Deserialize;

use crate::record::{LogLevel, kind_name};

pub const USAGE: &str = "\
usage: guardd --config PATH [--slot a|b [--shadow | --primary]]
       guardd --check-handler NAME=own|child:IDENTITY
       guardd (--observe|--enforce) --log PATH [--run ID] [--exec-events auth|notify]
              [--credential-boundary [--guards PATH] [--consumer NAME:platform:ID
               | --consumer NAME:team:TEAMID:ID | --consumer NAME:cdhash:HEX]...]
              [--root KIND:team:TEAMID:ID | --root KIND:signing:ID
               | --root KIND:file:NAME | --root KIND:path:/abs
               | --root KIND:script:/PATTERN
               | --root install_script:npm | --root build_script:cargo
               | --root build_script:python | --root build_script:ruby
               | --root self_test:path:/abs]...
              [--self-protection]
              [--network off|told|on [--network-agents told|refused]
               [--network-remote off|told|refused]]
              [--other-process off|told|refused
               [--other-process-read off|told|refused]]
              [--volumes off|told|refused] [--volume-own MOUNT]...
              [--session-root off|told|refused]
              [--path-lookalike off|told|refused]
              [--session-tools off|told] [--disguise off|told]
              [--traces off|told|refused]

  KIND is claude_code, codex, gemini_cli, copilot_cli, opencode,
  cursor_agent, aider, kiro_cli, cline, openclaw or install_script, and
  --root may repeat.
  team matches the signing identifier and the team ID together; prefer it.
  install_script:npm matches every script a package manager runs while
  installing packages (preinstall, install, postinstall, prepare and the
  like), by the lifecycle event npm puts in its environment, which pnpm,
  Yarn and Bun set too; not the project's own `npm run` scripts.
  build_script:cargo matches every Cargo build script,
  build_script:python every package build pip runs, and build_script:ruby
  every native build of a gem that gem or bundle runs. KIND:script:PATTERN
  matches an interpreter running a script whose path ends as PATTERN does,
  where `*` stands for any one folder: Gemini CLI, Copilot CLI, Cursor's
  agent, Aider, Cline and OpenClaw are scripts.
  self_test:path:/abs names the self-test's probe, which guardd treats as an
  agent so `guard self-test` can watch the boundary hold.
  --exec-events defaults to auth. --run defaults to the start time in UTC.
  --credential-boundary adds AUTH_OPEN: agent-session opens of protected
  credential files are denied with --enforce, and logged as would-deny with
  --observe. It also guards them against links, renames, clones and
  exchanges, and adds AUTH_UIPC_CONNECT: agent-session connects to an SSH
  agent's socket are denied the same way. With AUTH_CREATE, AUTH_TRUNCATE,
  AUTH_COPYFILE and AUTH_UNLINK it refuses sessions' changes to startup and
  settings files, and their bulk changes outside their project.
  With AUTH_EXEC, a script's start of a coding agent is refused.
  --guards PATH (with --credential-boundary) reads the developer's scoped
  exceptions and pause from PATH, a JSON file re-read when it changes. It is
  used only while PATH and every folder above it are owned by root and
  writable by no one else; otherwise no guard applies.
  --consumer lets a credential's own consumer open it from agent sessions;
  ssh may also connect to an agent socket. NAME is ssh, git, gh, aws, npm,
  netrc, registry, kubectl, docker or terraform; platform needs an Apple
  platform binary, team a
  signing identifier with its team ID, and cdhash exactly that code.
  --self-protection starts a second client that refuses agent sessions'
  attempts to stop or change Guard; with AUTH_EXEC, sessions' launchctl runs
  that stop or change Guard, and shutdown, reboot and halt, are refused too.
  --network told or on judges where a session's connections and sends go:
  each kind of session reaches its own lists untold and anything else told
  or, with on, refused; off, the default, lets everything through untold.
  --network-agents refused refuses an agent's other destinations, told by
  default; --network-remote says a remote login's, told by default too,
  off leaving it untold and refused keeping it refused. Either needs
  --network told or on, which says how the judgement itself runs.
  --other-process judges a session's request for the task control port of a
  process outside it, and to suspend one: refused by default, told to let it
  through and tell it, off to leave it alone. --other-process-read says the
  same of the task read port, refused by default and never stricter than
  --other-process. Both need --credential-boundary. What is told is never a
  refusal: while the read port is told, a tool of Apple's that asks about
  many processes at once, as ps does for the read port of each it lists,
  has what it asks of programs of Apple's told as one record, and every
  other request is told on a record of its own; with it refused, Apple's ps
  and top are treated so, and any other program is refused.
  --volumes says what a session's access to a removable or shared volume,
  outside its project, comes to: told once per session and volume by
  default, refused for a write by code from outside (an install or build
  script, a CI step, what a content handler or a listener started) with
  refused, not judged with off. --volume-own MOUNT names a volume, by its absolute mount
  point, as the developer's own, which is not judged; it may repeat.
  --session-root judges a session's run of sudo, su, login or the system's
  authorisation helpers, and of a program with a set-ID bit that Apple did
  not sign: refused by default, told to let it through and tell it, off to
  leave it alone. sudo's own -k, -K, -l, -V and -h are let through.
  --path-lookalike judges a session's putting a file, a folder or a link
  named guard, guard-launch, guard-setup or git-credential-guard in a folder
  on the PATH that R-013 names, such as /opt/homebrew/bin, /usr/local/bin or
  ~/.local/bin: refused by default; told to let it through and tell it, once
  for each session and folder, where R-013 does not refuse it (R-013 refuses
  a script's); off to leave it to R-013 alone. It needs
  --credential-boundary. A folder on the PATH that R-013 does not name is not
  judged.
  --session-tools tells a session's run of a program of a named kind, such as
  a password cracker, a miner or one that captures the screen, and a few acts
  by a command's arguments and pipes, such as curl piped into a shell, once
  for each session: told by default, off to tell none. Never refused.
  --disguise tells a file a session makes or runs whose name or place is made
  to be taken for something else, such as a program named like a document or a
  renamed copy of a system program: told by default, off to tell none. Never
  refused.
  --traces judges a session's change to a record of what happened, a shell's
  or tool's command history, the record of logins, the audit log, a mail
  store or a mail rule, by a write, a delete or a move: refused by default;
  told to let it through and tell it, once for each session and file; off to
  judge none. It needs --credential-boundary.
  Test-only flags, never for real use: --e9-slow-open PREFIX:MICROS holds
  opens under PREFIX before their decision; --e9-no-fail-closed switches the
  fail-closed path off; --test-keep-default-mutes leaves Endpoint Security's
  default mute set as a new client has it, so the tools in it, sample and
  spindump among them, go unjudged; --test-reconcile-interval-s SECONDS
  (1 to 3600) shortens the canaries reconciliation thread's own wait, never
  the shipped default; --test-control-socket serves the control socket at
  its installed path, for a run by hand with the installed daemon stopped.
  --config PATH takes everything from a JSON configuration file instead,
  read only while it and every folder above it are root's and writable by
  no one else; it alone can make guardd quiet, rotate its log, keep block
  history, forward blocks to the system log and serve the control socket,
  as the daemon does. --slot a|b, with --config alone, runs guardd in that
  slot: its control service is the configuration's with the slot's name
  after it, and its sockets are bound in the slot's own folder before they
  are moved to their paths. --shadow, with --slot, starts it as the shadow
  of the other slot's daemon: it enforces and answers as that one does, but
  binds no public socket and writes its decisions beside the log, until it is
  told to promote with SIGUSR1 and the other slot's daemon agrees. It runs as
  the one that enforces if active-slot already names its slot. A daemon in a
  slot started with neither flag runs as a shadow if active-slot names the
  other slot, since two that enforce and tell both write the decision log;
  --primary has it run as the one that enforces all the same.
  guardd runs as root and needs the Endpoint Security entitlement, or a test
  machine with System Integrity Protection disabled. Stop it with Ctrl-C or
  SIGTERM.";

/// Which exec event `guardd` decides on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecEvents {
    /// AUTH_EXEC, always answered allow at once, with NOTIFY_EXEC to commit
    /// each exec that happens. The default.
    Auth,
    /// NOTIFY_EXEC alone, which has no deadline. Execs are never refused by
    /// the main client, so this sees the same; self-protection then cannot
    /// refuse a launchctl run.
    Notify,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub mode: Mode,
    pub log: PathBuf,
    /// None means use `default_run_id` at start-up.
    pub run: Option<String>,
    pub exec_events: ExecEvents,
    /// Subscribe to AUTH_OPEN and the other file events, and apply the
    /// credential boundary.
    pub credential_boundary: bool,
    /// Consumers allowed their own credential from agent sessions.
    pub consumers: Vec<policy::Consumer>,
    pub roots: Vec<RootRule>,
    /// Test only, `--e9-slow-open PREFIX:MICROS`: opens under PREFIX wait
    /// that long before their decision, to make guardd fall behind on
    /// purpose and exercise the fail-closed path.
    pub slow_open: Option<(String, std::time::Duration)>,
    /// Test only, `--e9-no-fail-closed`: never take the fail-closed path.
    pub no_fail_closed: bool,
    /// Test only, `--test-keep-default-mutes`: leave Endpoint Security's
    /// default mute set as a new client has it, as `guardd` did before it
    /// unmuted the tools in it (`mutes`), so that a check can show the
    /// difference and time it. Never in a configuration file.
    pub keep_default_mutes: bool,
    /// Test only, `--test-reconcile-interval-s SECONDS`: the canaries
    /// reconciliation thread's own interval, shortened so a check can see
    /// it fire with no manual `guard canaries reconcile` call, never the
    /// shipped default. Never in a configuration file: a shorter interval
    /// narrows the gap a session could otherwise use to time a race against the
    /// folder it names, and nothing a real install ever needs reaches for a
    /// configuration file's own route to it anyway.
    pub test_reconcile_interval_s: Option<u64>,
    /// The developer's scoped exceptions and pause, read from this file and
    /// re-read when it changes (`guards`). None means the boundary alone.
    pub guards: Option<PathBuf>,
    /// Run as a daemon: no line per event on standard output. Starting,
    /// guards changes and errors still go to standard error. Only a
    /// configuration file sets it.
    pub quiet: bool,
    /// Rotate the decision log; None keeps one file that only grows. Only a
    /// configuration file sets it.
    pub rotation: Option<dlog::Rotation>,
    /// What the decision log keeps (`record::LogLevel`). A run by hand logs
    /// everything; a configuration file's default is `LogLevel::Decisions`.
    pub log_level: LogLevel,
    /// Serve the control socket here. Only a configuration file sets it, so
    /// a run by hand never takes the installed daemon's socket.
    pub control_socket: Option<PathBuf>,
    /// Answer the same requests as this launchd Mach service over XPC,
    /// which the daemon's plist must name in its `MachServices`. Only a
    /// configuration file sets it.
    pub control_service: Option<String>,
    /// `guard-filter`'s own channel over XPC,
    /// a launchd Mach service of its own, which the
    /// daemon's plist must name in its `MachServices`. Only a configuration
    /// file sets it.
    pub network_service: Option<String>,
    /// The code directory hash of the installed `guard-filter`, which the
    /// network service then admits beside its identifier, so that another
    /// ad hoc program with that identifier is refused. Only a configuration
    /// file sets it, and only with `network_service`.
    pub network_filter_cdhash: Option<[u8; 20]>,
    /// Refuse agent sessions' attempts to stop or change Guard, through a
    /// second Endpoint Security client sent only events aimed at Guard. On
    /// by default in a configuration file; `--self-protection` by hand.
    pub self_protection: bool,
    /// Keep each block here, and take the kept blocks back at start
    /// (`history`). Only a configuration file sets it.
    pub history: Option<PathBuf>,
    /// Write each block, and each told change, to the system log as one
    /// line, from the history's writer thread (`forward`). Off unless a
    /// configuration file sets it, and then only with `history`.
    pub forward_blocks: bool,
    /// The roots for code from outside, each behind a switch, every one off
    /// unless a configuration file turns it on (`Footholds`).
    pub footholds: Footholds,
    /// The probing tripwire's setting, threshold and window: told, past 5
    /// different refusals within 10 minutes, unless a configuration
    /// file's `tripwire` says otherwise.
    pub tripwire: policy::tripwire::Limits,
    /// What a request of the analyser's that a session be paused does: off
    /// unless a configuration file's `analyser` says otherwise, with the
    /// detectors that may have a session paused and how many a day.
    pub analyser: control::hold::Setting,
    /// The network layer's switches (`policy::net::Switches`): off, letting
    /// every connection through untold, unless `--network`, by hand, or a
    /// configuration file's `network` section turns it on.
    pub network: policy::net::Switches,
    /// How a session's request for another process's task ports, or to
    /// suspend it, is judged (R-033): refused unless `--other-process`, or a
    /// configuration file's `other_process`, says otherwise.
    pub other_process: OtherProcess,
    /// R-036's setting, told unless `--volumes` or a configuration file's
    /// `volumes` says otherwise, and the volumes named as the developer's own.
    pub volumes: Volumes,
    /// How a session's run of sudo, su, login or the system's authorisation
    /// helpers, or of a set-ID program Apple did not sign, is judged (R-042):
    /// refused unless `--session-root`, or a configuration file's
    /// `session_root`, says otherwise. Refused holds for every kind of
    /// session but a remote login's, which follows its own switch
    /// (`policy::footholds::TOLD_IN_REMOTE`).
    pub session_root: policy::footholds::Setting,
    /// Guard's SSH agent proxy on macOS, for the accounts it names; None
    /// unless a configuration file has the section (`SshAgent`).
    pub ssh_agent: Option<SshAgent>,
    /// Serve `guard-broker`'s own answer socket (`crate::broker_answer`), gated
    /// the same way `control_socket` and `ssh_agent`, above, already are: only
    /// a configuration file sets it, true there unless it says otherwise, so
    /// that a run by hand can never unlink and take the installed daemon's own
    /// socket.
    pub broker: bool,
    /// `guard-broker`'s own code directory hash, so `guardd`'s answer
    /// socket can admit it (`crate::broker_answer::Facts::expected_cdhash`).
    /// `None` leaves that method at its all-zero placeholder, which refuses
    /// every asker. Only a configuration file sets it, and only together with
    /// `broker`.
    pub broker_cdhash: Option<[u8; 20]>,
    /// Guard's own `guard`'s code directory hash, so that R-008 lets it,
    /// as root outside every session, read and move the broker store and
    /// its key (`policy::tamper::decide_store`). `None` admits no `guard`.
    /// Only a configuration file sets it.
    pub guard_cdhash: Option<[u8; 20]>,
    /// How a session's putting a file named like Guard's command in a
    /// folder on the PATH is judged (R-038): refused unless
    /// `--path-lookalike`, or a configuration file's `path_lookalike`, says
    /// otherwise.
    pub path_lookalike: policy::footholds::Setting,
    /// Whether R-103 tells what a session runs: it does, unless
    /// `--session-tools off`, or a configuration file's `session_tools`,
    /// says otherwise.
    pub session_tools: bool,
    /// Whether R-045 tells a disguised name or program: it does, unless
    /// `--disguise off`, or a configuration file's `disguise`, says otherwise.
    pub disguise: bool,
    /// How a session's change to a record of what happened is judged
    /// (R-044): refused unless `--traces`, or a configuration file's
    /// `traces`, says otherwise.
    pub traces: policy::footholds::Setting,
    /// The slot this `guardd` runs in, from `--slot` beside `--config`. With
    /// none, as when run by hand or before slots, its control service and
    /// socket slot are the base ones.
    pub slot: Option<Slot>,
    /// Whether it was started as the shadow of the other slot's daemon
    /// (`--shadow`), which it still is only while active-slot does not name
    /// its slot.
    pub shadow: bool,
    /// Whether it was started to run as the one that enforces and tells
    /// whatever active-slot says (`--primary`).
    pub primary: bool,
}

impl Config {
    /// The control service this daemon registers: the configuration's name,
    /// with its slot's after it where it runs in one, so that each slot's
    /// daemon answers at a name of its own.
    pub fn service_name(&self) -> Option<String> {
        self.in_slot(self.control_service.as_deref())
    }

    /// The filter's service this daemon registers, its slot's name after it
    /// likewise: launchd leaves a name two jobs declare with the first, so one
    /// name for both slots would be served by nobody after a handover.
    pub fn network_service_name(&self) -> Option<String> {
        self.in_slot(self.network_service.as_deref())
    }

    fn in_slot(&self, name: Option<&str>) -> Option<String> {
        name.map(|name| match self.slot {
            Some(slot) => format!("{name}.{slot}"),
            None => name.to_owned(),
        })
    }

    /// The slot this daemon binds its sockets in before moving each to its
    /// path: its own slot's name where it runs in one.
    pub fn socket_slot(&self) -> &'static str {
        self.slot.map_or(control::paths::SOCKET_SLOT, Slot::name)
    }
}

/// What a session's access to a removable or shared volume comes to
/// (`policy::volume`): the setting, told unless given, and the volumes, by
/// mount point, the developer named as their own, which are not judged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Volumes {
    pub setting: policy::footholds::Setting,
    pub own: Vec<String>,
}

impl Default for Volumes {
    fn default() -> Volumes {
        Volumes { setting: policy::volume::DEFAULT, own: Vec::new() }
    }
}

/// The most own volumes a run or a configuration file may name, and the
/// longest mount point.
pub const MAX_OWN_VOLUMES: usize = 64;
const MAX_MOUNT_POINT: usize = 1024;

/// `--volume-own`'s, or a configuration file's `volumes.own`, mount point: an
/// absolute path of no control character, which is not the root.
fn own_volume(field: &str, v: &str) -> Result<String, String> {
    if !v.starts_with('/') || v.len() > MAX_MOUNT_POINT || v.chars().any(char::is_control) {
        return Err(format!("{field} is an absolute mount point of at most {MAX_MOUNT_POINT} bytes, not {v:?}"));
    }
    if v.trim_end_matches('/').is_empty() {
        return Err(format!("{field} names the root of the file system, which is no volume to name as one's own"));
    }
    Ok(v.to_owned())
}

/// Guard's SSH agent proxy on macOS, `guard-ssh-agent`: the accounts
/// whose agent is behind it, and the answer socket it asks. For each, R-007
/// refuses every session process, `ssh` included, every agent socket of the
/// account's that launchd made but the proxy's own, and the agent the proxy
/// fronts instead of the keys' job's, if one is named; and the answer
/// socket answers the account's proxy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshAgent {
    pub accounts: Vec<AgentAccount>,
    pub socket: PathBuf,
}

/// One account behind the proxy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentAccount {
    pub uid: u32,
    /// The agent the proxy stands in front of, where it is not the keys'
    /// job's, Apple's own `ssh-agent -l` under Guard's label.
    pub upstream: Option<String>,
}

/// The most accounts the section may name.
pub const MAX_AGENT_ACCOUNTS: usize = 16;

/// A configuration file's `ssh_agent`: the accounts, or `off` alone, which the
/// installer writes for a proxy turned off, so that an upgrade keeps it off.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SshAgentFile {
    #[serde(default)]
    off: bool,
    #[serde(default)]
    accounts: Vec<AgentAccountFile>,
    #[serde(default)]
    socket: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentAccountFile {
    uid: u32,
    #[serde(default)]
    upstream: Option<String>,
}

/// Whether `path` may be an agent the proxy fronts: an SSH agent's socket
/// R-007 knows by its path (`policy::agent_socket`), such as 1Password's or
/// Secretive's, so that a session's connection to it is refused on the
/// late path too, and not one launchd makes afresh at each login, which no
/// configuration can name.
pub fn check_upstream(path: &str) -> Result<(), String> {
    if !path.starts_with('/') {
        return Err(format!("ssh_agent upstream {path:?} is not an absolute path"));
    }
    if path.len() > 103 {
        return Err(format!("ssh_agent upstream {path:?} is longer than a socket's path may be"));
    }
    if policy::launchd_socket(path) {
        return Err(format!("ssh_agent upstream {path:?} is a socket launchd makes afresh at each login, so it cannot be named"));
    }
    if policy::agent_socket(path).is_none() {
        return Err(format!(
            "ssh_agent upstream {path:?} is not an SSH agent's socket R-007 knows by its path, such as 1Password's or Secretive's, so a session could reach it on the late path"
        ));
    }
    Ok(())
}

impl SshAgentFile {
    fn read(&self) -> Result<Option<SshAgent>, String> {
        if self.off {
            return match self.accounts.is_empty() && self.socket.is_none() {
                true => Ok(None),
                false => Err("ssh_agent is off, so it takes no accounts and no socket".into()),
            };
        }
        if self.accounts.is_empty() {
            return Err("ssh_agent names no account".into());
        }
        if self.accounts.len() > MAX_AGENT_ACCOUNTS {
            return Err(format!("ssh_agent names {} accounts, more than {MAX_AGENT_ACCOUNTS}", self.accounts.len()));
        }
        let mut accounts: Vec<AgentAccount> = Vec::new();
        for a in &self.accounts {
            if a.uid == 0 {
                return Err("ssh_agent names root's account, which is no developer's".into());
            }
            if accounts.iter().any(|b| b.uid == a.uid) {
                return Err(format!("ssh_agent names uid {} twice", a.uid));
            }
            if let Some(u) = &a.upstream {
                check_upstream(u)?;
            }
            accounts.push(AgentAccount { uid: a.uid, upstream: a.upstream.clone() });
        }
        let socket = self.socket.clone().unwrap_or_else(|| PathBuf::from(control::agent::SOCKET));
        if !socket.is_absolute() {
            return Err(format!("ssh_agent socket needs an absolute path, not {:?}", socket.display()));
        }
        Ok(Some(SshAgent { accounts, socket }))
    }
}

/// The roots for code from outside, each behind a switch in the
/// configuration file's `footholds`, off where the file leaves it out.
/// With every switch off, `guardd` makes no session of these kinds and
/// decides exactly as before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Footholds {
    /// Each kind's setting (`policy::footholds`).
    pub switches: policy::footholds::Switches,
    /// The content handlers the configuration names, each by its name and
    /// as lineage marks by it; they mark only while the content switch is
    /// on.
    pub content_handlers: Vec<(String, lineage::Handler)>,
    /// How often `guardd` lists what listens beyond loopback, to mark the
    /// listeners, while the exposed switch is on; it lists when asked too.
    /// [`LISTING_INTERVAL`] unless the configuration says otherwise.
    pub listing_interval: std::time::Duration,
}

/// How often the listing runs while the exposed switch is on.
pub const LISTING_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

impl Default for Footholds {
    fn default() -> Self {
        Footholds {
            switches: policy::footholds::Switches::OFF,
            content_handlers: Vec::new(),
            listing_interval: LISTING_INTERVAL,
        }
    }
}

impl Footholds {
    /// The handlers lineage marks processes by, for the switches that are
    /// on: none with every switch off.
    pub fn handlers(&self) -> Vec<lineage::Handler> {
        let mut handlers = Vec::new();
        if self.switches.remote.on() {
            handlers.push(lineage::sshd());
        }
        if self.switches.content.on() {
            handlers.extend(self.content_handlers.iter().map(|(_, h)| h.clone()));
        }
        handlers
    }

    /// Each switch in words, for guardd's first lines.
    pub fn describe(&self) -> String {
        let named: Vec<&str> = self.content_handlers.iter().map(|(n, _)| n.as_str()).collect();
        let handlers = match named.is_empty() {
            true => "no handler named".to_owned(),
            false => format!("handlers {}", named.join(", ")),
        };
        let exposed = match self.switches.exposed.on() {
            true => format!("{}, listed every {} s", self.switches.exposed.name(), self.listing_interval.as_secs()),
            false => self.switches.exposed.name().to_owned(),
        };
        format!(
            "remote logins {}, content handlers' children {} ({handlers}), exposed listeners' children {exposed}",
            self.switches.remote.name(),
            self.switches.content.name()
        )
    }
}

/// How R-033 treats a session's request for another process's task control
/// port, its suspension, and its task read port. `setting` is for the first
/// two; `read_port` is the read port's own, never stricter than `setting`. Each
/// is `refused`, `told` (let through and told) or `off` (not judged, and
/// its events not subscribed to).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OtherProcess {
    pub setting: policy::footholds::Setting,
    pub read_port: policy::footholds::Setting,
}

impl Default for OtherProcess {
    fn default() -> Self {
        OtherProcess { setting: policy::footholds::Setting::Refused, read_port: policy::footholds::Setting::Refused }
    }
}

impl OtherProcess {
    /// The settings named, each from its own flag or key (`names`), the
    /// default where one is left out. The read port left out takes the
    /// rule's own setting; one named
    /// stricter than the rule's is an error, since it could not apply.
    pub fn new(setting: Option<policy::footholds::Setting>, read_port: Option<policy::footholds::Setting>, names: (&str, &str)) -> Result<OtherProcess, String> {
        let defaults = OtherProcess::default();
        let setting = setting.unwrap_or(defaults.setting);
        let read_port = match read_port {
            Some(r) if r > setting => {
                return Err(format!("{} {} is stricter than {} {}, which holds the rest of the rule", names.1, r.name(), names.0, setting.name()));
            }
            Some(r) => r,
            None => setting,
        };
        Ok(OtherProcess { setting, read_port })
    }

    /// How the settings are reported to `guard status`: as named, or off
    /// where the credential boundary is, since no event is then subscribed to
    /// and nothing is judged. The counts are the daemon's to add.
    pub fn reported(self, boundary: bool) -> control::protocol::OtherProcessStatus {
        let s = if boundary { self } else { OtherProcess { setting: policy::footholds::Setting::Off, read_port: policy::footholds::Setting::Off } };
        control::protocol::OtherProcessStatus { setting: s.setting.name().to_owned(), read_port: s.read_port.name().to_owned(), ..Default::default() }
    }

    /// The settings for a request of the program `platform` and `signing_id`
    /// name: one that lists every process is told of where the read port is
    /// refused ([`policy::reach::lists`]).
    pub fn asked_by(self, platform: bool, signing_id: Option<&str>) -> OtherProcess {
        match self.read_port == policy::footholds::Setting::Refused && policy::reach::lists(platform, signing_id) {
            true => OtherProcess { read_port: policy::footholds::Setting::Told, ..self },
            false => self,
        }
    }

    /// The setting a route is held to.
    pub fn of(self, route: policy::reach::Route) -> policy::footholds::Setting {
        match route {
            policy::reach::Route::ReadPort => self.read_port,
            _ => self.setting,
        }
    }
}

impl Config {
    /// How R-042 is reported to `guard status`: as set, or off where no exec
    /// is decided, which NOTIFY_EXEC alone refuses none of.
    pub fn session_root_reported(&self) -> String {
        match self.exec_events {
            ExecEvents::Auth => self.session_root.name().to_owned(),
            ExecEvents::Notify => policy::footholds::Setting::Off.name().to_owned(),
        }
    }
}

/// R-038's or R-044's setting as `guard status` reports it: as named, or off where the
/// credential boundary is, since no file event is then subscribed to and
/// nothing is judged.
pub fn path_lookalike_reported(setting: policy::footholds::Setting, boundary: bool) -> &'static str {
    if boundary { setting.name() } else { "off" }
}

/// R-103's or R-045's setting as a flag or a configuration file names it. A
/// name is no ground to refuse, so there is no `refused`.
fn parse_told(name: &str, v: &str) -> Result<bool, String> {
    match v {
        "told" => Ok(true),
        "off" => Ok(false),
        _ => Err(format!("{name} is off or told, not {v:?}")),
    }
}

/// One of R-033's settings as a flag or a configuration file names it.
fn parse_other_process(name: &str, v: &str) -> Result<policy::footholds::Setting, String> {
    policy::footholds::Setting::parse(v).ok_or_else(|| format!("{name} is off, told or refused, not {v:?}"))
}

/// A configuration file's `footholds`: each kind's setting, `off`, `told`
/// or `refused`, `off` when left out; and the content handlers, in the
/// form [`parse_handler`] reads.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FootholdsFile {
    #[serde(default)]
    remote: Option<String>,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    handlers: Vec<String>,
    #[serde(default)]
    exposed: Option<String>,
    #[serde(default)]
    listing_interval_s: Option<u64>,
}

/// One switch's setting as a configuration file names it.
fn setting(name: &str, value: Option<&str>) -> Result<policy::footholds::Setting, String> {
    match value {
        None => Ok(policy::footholds::Setting::Off),
        Some(v) => policy::footholds::Setting::parse(v).ok_or_else(|| format!("footholds.{name} is off, told or refused, not {v:?}")),
    }
}

/// `--network OFF|TOLD|ON`, and a configuration file's `network.network`.
fn parse_net_switch(v: &str) -> Option<policy::net::Switch> {
    match v {
        "off" => Some(policy::net::Switch::Off),
        "told" => Some(policy::net::Switch::Told),
        "on" => Some(policy::net::Switch::On),
        _ => None,
    }
}

/// `--network-remote OFF|TOLD|REFUSED`, and a configuration file's
/// `network.remote`: `refused` is the same `policy::net::Switch::On` a
/// remote login's own column already reads as refused.
fn parse_net_remote(v: &str) -> Option<policy::net::Switch> {
    match v {
        "off" => Some(policy::net::Switch::Off),
        "told" => Some(policy::net::Switch::Told),
        "refused" => Some(policy::net::Switch::On),
        _ => None,
    }
}

/// The network layer's switches with no `--network` flag or configuration
/// section given: off, as every other switch that widens the boundary is
/// unless asked for, agents told and a remote login told otherwise, the
/// shared `policy::net::Switches::default`'s own defaults for both.
fn default_network() -> policy::net::Switches {
    policy::net::Switches { network: policy::net::Switch::Off, ..policy::net::Switches::default() }
}

/// One line of a content handler, `NAME=own:IDENTITY` for one of its own
/// images, or `NAME=child:IDENTITY` for a program it may start that is no
/// root, such as a native messaging host. IDENTITY is `platform:ID`, one of
/// Apple's programs by its signing identifier, or `team:TEAMID:ID`, a
/// signing identifier with its team ID. NAME, of letters, digits, dots,
/// hyphens and underscores, groups the lines of one handler.
///
/// Refused: a path, since anyone who can write its folder, the handler itself
/// among them, could put a program of their own there; and a shell, an
/// interpreter or a general tool (`policy::grant`), as its own image or a
/// child, since what such a program runs or reads is whatever it is given, so
/// naming one would let the handler run anything unjudged. A handler's own list
/// should hold its helpers only.
pub fn parse_handler(s: &str) -> Result<(String, bool, Matcher), String> {
    let (name, own, matcher) = parse_handler_form(s)?;
    let id = match &matcher {
        Matcher::Platform(id) | Matcher::Signed { signing_id: id, .. } => id.as_str(),
        _ => return Err(format!("footholds handler {s:?} names no code identity")),
    };
    let names = policy::grant::known_as(None, Some(id));
    if policy::grant::interpreter(&names) || policy::grant::general_tool(&names) {
        return Err(format!(
            "footholds handler {s:?} names a shell, an interpreter or a general tool, which would run or read anything unjudged"
        ));
    }
    Ok((name, own, matcher))
}

/// [`parse_handler`]'s form alone.
fn parse_handler_form(s: &str) -> Result<(String, bool, Matcher), String> {
    let bad = || format!("footholds handler {s:?} is not NAME=own:IDENTITY or NAME=child:IDENTITY");
    let (name, rest) = s.split_once('=').ok_or_else(bad)?;
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) {
        return Err(bad());
    }
    let (role, identity) = rest.split_once(':').ok_or_else(bad)?;
    let own = match role {
        "own" => true,
        "child" => false,
        _ => return Err(bad()),
    };
    let (how, value) = identity.split_once(':').ok_or_else(bad)?;
    let matcher = match how {
        "platform" if !value.is_empty() => Matcher::Platform(value.into()),
        "path" => return Err(format!("footholds handler {s:?}: a handler is named by its code identity, never by a path")),
        "team" => {
            let Some((team, id)) = value.split_once(':') else {
                return Err(bad());
            };
            if team.len() != 10 || !team.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) || id.is_empty() {
                return Err(format!("footholds handler {s:?}: {team:?} is not a ten-character team ID with a signing identifier"));
            }
            Matcher::Signed { team_id: team.into(), signing_id: id.into() }
        }
        _ => return Err(bad()),
    };
    Ok((name.to_owned(), own, matcher))
}

impl FootholdsFile {
    fn read(&self) -> Result<Footholds, String> {
        let mut content_handlers: Vec<(String, lineage::Handler)> = Vec::new();
        for line in &self.handlers {
            let (name, own, matcher) = parse_handler(line)?;
            let at = match content_handlers.iter().position(|(n, _)| *n == name) {
                Some(i) => i,
                None => {
                    // On the Mac handlers keep apart: one's own image run
                    // by another is that one's root.
                    content_handlers.push((name, lineage::Handler { kind: model::AgentKind::Content, own: Vec::new(), children: Vec::new(), judged: Vec::new(), chains: false, mediates: false }));
                    content_handlers.len() - 1
                }
            };
            let h = &mut content_handlers[at].1;
            if own { h.own.push(matcher) } else { h.children.push(matcher) }
        }
        if let Some((name, _)) = content_handlers.iter().find(|(_, h)| h.own.is_empty()) {
            return Err(format!("footholds handler {name} names no image of its own"));
        }
        // One place is the remote handler's.
        if content_handlers.len() >= lineage::MAX_HANDLERS {
            return Err(format!("footholds names {} handlers, more than {}", content_handlers.len(), lineage::MAX_HANDLERS - 1));
        }
        let listing_interval = match self.listing_interval_s {
            None => LISTING_INTERVAL,
            Some(s) if (5..=3600).contains(&s) => std::time::Duration::from_secs(s),
            Some(s) => return Err(format!("footholds.listing_interval_s {s} is not between 5 and 3600")),
        };
        Ok(Footholds {
            switches: policy::footholds::Switches {
                remote: setting("remote", self.remote.as_deref())?,
                content: setting("content", self.content.as_deref())?,
                exposed: setting("exposed", self.exposed.as_deref())?,
            },
            content_handlers,
            listing_interval,
        })
    }
}

/// What a daemon in a slot was told of its role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotFlag {
    /// Nothing: the slot's role follows active-slot.
    None,
    /// `--shadow`.
    Shadow,
    /// `--primary`.
    Primary,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Run(Box<Config>),
    /// `--config PATH`: read everything from a configuration file
    /// (`from_json`), which must be one only root can have written.
    RunFile(PathBuf),
    /// `--config PATH --slot SLOT [--shadow | --primary]`: the same, in a
    /// slot, as the shadow of the other slot's daemon or as the one that
    /// enforces and tells, if asked.
    RunInSlot(PathBuf, Slot, SlotFlag),
    /// `--check-handler LINE`: judge one content handler's line as a
    /// configuration file's would be ([`check_handler`]), and stop; the
    /// installer asks it of each before it stops anything.
    CheckHandler(String),
    /// `--check-ssh-upstream PATH`: whether `PATH` may be an agent the SSH
    /// agent proxy fronts ([`check_upstream`]), and stop.
    CheckUpstream(String),
    Help,
}

/// Whether `line` is a content handler's line a configuration file would
/// take ([`parse_handler`]), and if not, why.
pub fn check_handler(line: &str) -> Result<(), String> {
    parse_handler(line).map(|_| ())
}

/// What a `guardd` started by anyone but root says.
pub const NOT_ROOT: &str = "runs as root, started by launchd, and does nothing for anyone else";

/// What `args` ask of a `guardd` running as `euid`. Its bundle can be opened
/// like any app, so without root it takes only what judges its own arguments
/// and stops, the help and the two checks the installer asks for; anything
/// else, no arguments among it, is `NOT_ROOT` before a file is read.
pub fn started_as<I>(euid: u32, args: I) -> Result<Command, String>
where
    I: IntoIterator<Item = OsString>,
{
    match parse_args(args) {
        Ok(c @ (Command::Help | Command::CheckHandler(_) | Command::CheckUpstream(_))) => Ok(c),
        _ if euid != 0 => Err(NOT_ROOT.into()),
        Err(msg) => Err(format!("{msg}\n\n{USAGE}")),
        run => run,
    }
}

/// Parse the arguments after the program name.
pub fn parse_args<I>(args: I) -> Result<Command, String>
where
    I: IntoIterator<Item = OsString>,
{
    let args: Vec<OsString> = args.into_iter().collect();
    if args.first().is_some_and(|a| a == "--check-handler") {
        return match args.as_slice() {
            [_, line] => Ok(Command::CheckHandler(line.to_string_lossy().into_owned())),
            _ => Err("--check-handler LINE judges one handler's line, so it must be the only argument".into()),
        };
    }
    if args.first().is_some_and(|a| a == "--check-ssh-upstream") {
        return match args.as_slice() {
            [_, path] => Ok(Command::CheckUpstream(path.to_string_lossy().into_owned())),
            _ => Err("--check-ssh-upstream PATH judges one agent's socket, so it must be the only argument".into()),
        };
    }
    if args.first().is_some_and(|a| a == "--config") {
        let absolute = |path: &OsString| {
            let path = PathBuf::from(path);
            if path.is_absolute() { Ok(path) } else { Err(format!("--config needs an absolute path, not {:?}", path.display())) }
        };
        return match args.as_slice() {
            [_, path] => absolute(path).map(Command::RunFile),
            [_, path, flag, slot, rest @ ..] if flag == "--slot" && matches!(rest, [] | [_]) => {
                let path = absolute(path)?;
                let slot = slot.to_str().and_then(Slot::parse).ok_or_else(|| format!("--slot is a or b, not {slot:?}"))?;
                let flag = match rest {
                    [] => SlotFlag::None,
                    [flag] if flag == "--shadow" => SlotFlag::Shadow,
                    [flag] if flag == "--primary" => SlotFlag::Primary,
                    _ => return Err("only --shadow or --primary may follow --slot a|b".into()),
                };
                Ok(Command::RunInSlot(path, slot, flag))
            }
            _ => Err("--config PATH takes the whole configuration from PATH, so only --slot a|b, and --shadow or --primary after it, may go with it".into()),
        };
    }
    let mut mode = None;
    let mut log = None;
    let mut run = None;
    let mut exec_events = None;
    let mut credential_boundary = false;
    let mut consumers = Vec::new();
    let mut roots = Vec::new();
    let mut slow_open = None;
    let mut no_fail_closed = false;
    let mut keep_default_mutes = false;
    let mut test_reconcile_interval_s = None;
    let mut test_control_socket = false;
    let mut guards = None;
    let mut self_protection = false;
    let mut network = None;
    let mut net_agents = None;
    let mut net_remote = None;
    let mut other_process = None;
    let mut other_process_read = None;
    let mut volumes = None;
    let mut volumes_own = Vec::new();
    let mut session_root = None;
    let mut path_lookalike = None;
    let mut session_tools = None;
    let mut disguise = None;
    let mut traces = None;

    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let arg = utf8(arg)?;
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--observe" | "--enforce" => {
                let m = if arg == "--observe" { Mode::Observe } else { Mode::Enforce };
                if mode.replace(m).is_some() {
                    return Err("give exactly one of --observe and --enforce".into());
                }
            }
            "--log" => {
                let v = value(&mut it, "--log")?;
                set_once(&mut log, "--log", PathBuf::from(v))?;
            }
            "--run" => {
                let v = value(&mut it, "--run")?;
                if v.trim().is_empty() {
                    return Err("--run needs a non-empty id".into());
                }
                set_once(&mut run, "--run", v)?;
            }
            "--exec-events" => {
                let v = value(&mut it, "--exec-events")?;
                let e = match v.as_str() {
                    "auth" => ExecEvents::Auth,
                    "notify" => ExecEvents::Notify,
                    _ => return Err(format!("--exec-events is auth or notify, not {v:?}")),
                };
                set_once(&mut exec_events, "--exec-events", e)?;
            }
            "--root" => roots.push(parse_root(&value(&mut it, "--root")?)?),
            "--consumer" => {
                let c = policy::Consumer::parse(&value(&mut it, "--consumer")?).map_err(|e| format!("--{e}"))?;
                consumers.push(c);
            }
            "--e9-slow-open" => {
                let v = value(&mut it, "--e9-slow-open")?;
                set_once(&mut slow_open, "--e9-slow-open", parse_slow_open(&v)?)?;
            }
            "--config" => return Err("--config PATH must be the only argument".into()),
            "--guards" => {
                let v = value(&mut it, "--guards")?;
                if !v.starts_with('/') {
                    return Err(format!("--guards needs an absolute path, not {v:?}"));
                }
                set_once(&mut guards, "--guards", PathBuf::from(v))?;
            }
            "--e9-no-fail-closed" => {
                if std::mem::replace(&mut no_fail_closed, true) {
                    return Err("--e9-no-fail-closed given twice".into());
                }
            }
            "--test-keep-default-mutes" => {
                if std::mem::replace(&mut keep_default_mutes, true) {
                    return Err("--test-keep-default-mutes given twice".into());
                }
            }
            "--test-control-socket" => {
                if std::mem::replace(&mut test_control_socket, true) {
                    return Err("--test-control-socket given twice".into());
                }
            }
            "--test-reconcile-interval-s" => {
                let v = value(&mut it, "--test-reconcile-interval-s")?;
                set_once(&mut test_reconcile_interval_s, "--test-reconcile-interval-s", parse_reconcile_interval(&v)?)?;
            }
            "--credential-boundary" => {
                if std::mem::replace(&mut credential_boundary, true) {
                    return Err("--credential-boundary given twice".into());
                }
            }
            "--self-protection" => {
                if std::mem::replace(&mut self_protection, true) {
                    return Err("--self-protection given twice".into());
                }
            }
            "--network" => {
                let v = value(&mut it, "--network")?;
                let s = parse_net_switch(&v).ok_or_else(|| format!("--network is off, told or on, not {v:?}"))?;
                set_once(&mut network, "--network", s)?;
            }
            "--network-agents" => {
                let v = value(&mut it, "--network-agents")?;
                let refused = match v.as_str() {
                    "told" => false,
                    "refused" => true,
                    _ => return Err(format!("--network-agents is told or refused, not {v:?}")),
                };
                set_once(&mut net_agents, "--network-agents", refused)?;
            }
            "--network-remote" => {
                let v = value(&mut it, "--network-remote")?;
                let s = parse_net_remote(&v).ok_or_else(|| format!("--network-remote is off, told or refused, not {v:?}"))?;
                set_once(&mut net_remote, "--network-remote", s)?;
            }
            "--other-process" => {
                let v = value(&mut it, "--other-process")?;
                set_once(&mut other_process, "--other-process", parse_other_process("--other-process", &v)?)?;
            }
            "--other-process-read" => {
                let v = value(&mut it, "--other-process-read")?;
                set_once(&mut other_process_read, "--other-process-read", parse_other_process("--other-process-read", &v)?)?;
            }
            "--volumes" => {
                let v = value(&mut it, "--volumes")?;
                let s = policy::footholds::Setting::parse(&v).ok_or_else(|| format!("--volumes is off, told or refused, not {v:?}"))?;
                set_once(&mut volumes, "--volumes", s)?;
            }
            "--volume-own" => {
                if volumes_own.len() >= MAX_OWN_VOLUMES {
                    return Err(format!("--volume-own may be given at most {MAX_OWN_VOLUMES} times"));
                }
                volumes_own.push(own_volume("--volume-own", &value(&mut it, "--volume-own")?)?);
            }
            "--session-root" => {
                let v = value(&mut it, "--session-root")?;
                set_once(&mut session_root, "--session-root", parse_other_process("--session-root", &v)?)?;
            }
            "--traces" => {
                let v = value(&mut it, "--traces")?;
                set_once(&mut traces, "--traces", parse_other_process("--traces", &v)?)?;
            }
            "--disguise" => {
                let v = value(&mut it, "--disguise")?;
                set_once(&mut disguise, "--disguise", parse_told("--disguise", &v)?)?;
            }
            "--session-tools" => {
                let v = value(&mut it, "--session-tools")?;
                set_once(&mut session_tools, "--session-tools", parse_told("--session-tools", &v)?)?;
            }
            "--path-lookalike" => {
                let v = value(&mut it, "--path-lookalike")?;
                set_once(&mut path_lookalike, "--path-lookalike", parse_other_process("--path-lookalike", &v)?)?;
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }

    // No default mode: observe and enforce must be a deliberate choice.
    let mode = mode.ok_or("give --observe or --enforce; there is no default mode")?;
    let log = log.ok_or("--log PATH is required")?;
    if !consumers.is_empty() && !credential_boundary {
        return Err("--consumer only means something with --credential-boundary".into());
    }
    if guards.is_some() && !credential_boundary {
        return Err("--guards only means something with --credential-boundary".into());
    }
    if network.unwrap_or(policy::net::Switch::Off) == policy::net::Switch::Off && (net_agents.is_some() || net_remote.is_some()) {
        return Err("--network-agents and --network-remote say how the network layer judges; give --network told or on too".into());
    }
    let network = policy::net::Switches {
        network: network.unwrap_or(policy::net::Switch::Off),
        agents_refused: net_agents.unwrap_or(false),
        remote: net_remote.unwrap_or(policy::net::Switch::Told),
    };
    if (other_process.is_some() || other_process_read.is_some()) && !credential_boundary {
        return Err("--other-process and --other-process-read only mean something with --credential-boundary".into());
    }
    let other_process = OtherProcess::new(other_process, other_process_read, ("--other-process", "--other-process-read"))?;
    if path_lookalike.is_some() && !credential_boundary {
        return Err("--path-lookalike only means something with --credential-boundary".into());
    }
    if traces.is_some() && !credential_boundary {
        return Err("--traces only means something with --credential-boundary".into());
    }
    Ok(Command::Run(Box::new(Config {
        mode,
        log,
        run,
        exec_events: exec_events.unwrap_or(ExecEvents::Auth),
        credential_boundary,
        consumers,
        roots,
        slow_open,
        no_fail_closed,
        keep_default_mutes,
        test_reconcile_interval_s,
        guards,
        quiet: false,
        rotation: None,
        log_level: LogLevel::All,
        control_socket: test_control_socket.then(|| PathBuf::from(control::paths::SOCKET)),
        control_service: None,
        network_service: None,
        network_filter_cdhash: None,
        self_protection,
        history: None,
        forward_blocks: false,
        footholds: Footholds::default(),
        tripwire: policy::tripwire::Limits::default(),
        analyser: control::hold::Setting::default(),
        network,
        other_process,
        volumes: Volumes { setting: volumes.unwrap_or(policy::volume::DEFAULT), own: volumes_own },
        session_root: session_root.unwrap_or(policy::elevate::DEFAULT),
        ssh_agent: None,
        broker: false,
        broker_cdhash: None,
        guard_cdhash: None,
        slot: None,
        shadow: false,
        primary: false,
        path_lookalike: path_lookalike.unwrap_or(policy::footholds::Setting::Refused),
        session_tools: session_tools.unwrap_or(true),
        disguise: disguise.unwrap_or(true),
        traces: traces.unwrap_or(policy::footholds::Setting::Refused),
    })))
}

/// The most a configuration file may hold.
pub const CONFIG_MAX_BYTES: u64 = 64 * 1024;

/// A daemon's decision log rotates at this size unless its configuration
/// says otherwise, keeping `DEFAULT_LOG_KEEP` earlier files, so it is
/// bounded at about 300 MiB however long it runs.
const DEFAULT_LOG_MAX_BYTES: u64 = 50 * 1024 * 1024;
const DEFAULT_LOG_KEEP: usize = 5;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    version: u32,
    mode: String,
    log: PathBuf,
    #[serde(default)]
    log_max_bytes: Option<u64>,
    #[serde(default)]
    log_keep: Option<usize>,
    #[serde(default)]
    log_level: Option<String>,
    #[serde(default = "yes")]
    credential_boundary: bool,
    #[serde(default)]
    guards: Option<PathBuf>,
    #[serde(default)]
    roots: Vec<String>,
    #[serde(default)]
    consumers: Vec<String>,
    #[serde(default)]
    exec_events: Option<String>,
    #[serde(default)]
    quiet: bool,
    #[serde(default)]
    run: Option<String>,
    #[serde(default)]
    control_socket: Option<PathBuf>,
    #[serde(default)]
    control_service: Option<String>,
    #[serde(default)]
    network_service: Option<String>,
    #[serde(default)]
    network_filter_cdhash: Option<String>,
    #[serde(default = "yes")]
    self_protection: bool,
    #[serde(default)]
    history: Option<PathBuf>,
    #[serde(default)]
    forward_blocks: bool,
    #[serde(default)]
    footholds: Option<FootholdsFile>,
    #[serde(default)]
    tripwire: Option<TripwireFile>,
    #[serde(default)]
    analyser: Option<AnalyserFile>,
    #[serde(default)]
    ssh_agent: Option<SshAgentFile>,
    #[serde(default = "yes")]
    broker: bool,
    #[serde(default)]
    broker_cdhash: Option<String>,
    #[serde(default)]
    guard_cdhash: Option<String>,
    #[serde(default)]
    network: Option<NetworkFile>,
    #[serde(default)]
    other_process: Option<String>,
    #[serde(default)]
    other_process_read: Option<String>,
    #[serde(default)]
    path_lookalike: Option<String>,
    #[serde(default)]
    session_tools: Option<String>,
    #[serde(default)]
    disguise: Option<String>,
    #[serde(default)]
    traces: Option<String>,
    volumes: Option<VolumesFile>,
    #[serde(default)]
    session_root: Option<String>,
}

/// A configuration file's `volumes`: its `setting`, `off`, `told` or
/// `refused`, told unless named, and `own`, the mount points of the volumes
/// that are the developer's own, none unless named.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VolumesFile {
    #[serde(default)]
    setting: Option<String>,
    #[serde(default)]
    own: Vec<String>,
}

impl VolumesFile {
    fn read(&self) -> Result<Volumes, String> {
        let setting = match self.setting.as_deref() {
            None => policy::volume::DEFAULT,
            Some(v) => policy::footholds::Setting::parse(v).ok_or_else(|| format!("volumes.setting is off, told or refused, not {v:?}"))?,
        };
        if self.own.len() > MAX_OWN_VOLUMES {
            return Err(format!("volumes.own names {} volumes, more than {MAX_OWN_VOLUMES}", self.own.len()));
        }
        let own = self.own.iter().map(|v| own_volume("volumes.own", v)).collect::<Result<Vec<_>, _>>()?;
        Ok(Volumes { setting, own })
    }
}

/// A configuration file's `network`: the layer's own switch, `off`
/// (letting every connection through untold), `told` or `on`, off unless
/// named; `agents_refused`, an agent session's other destinations refused
/// rather than told, false unless named; and `remote`, a remote login's,
/// `off`, `told` or `refused`, told unless named. `agents_refused` and
/// `remote` mean something only with the layer's own switch told or on.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkFile {
    #[serde(default)]
    network: Option<String>,
    #[serde(default)]
    agents_refused: Option<bool>,
    #[serde(default)]
    remote: Option<String>,
}

impl NetworkFile {
    fn read(&self) -> Result<policy::net::Switches, String> {
        let network = match self.network.as_deref() {
            None => policy::net::Switch::Off,
            Some(v) => parse_net_switch(v).ok_or_else(|| format!("network.network is off, told or on, not {v:?}"))?,
        };
        if network == policy::net::Switch::Off && (self.agents_refused.is_some() || self.remote.is_some()) {
            return Err(
                "network.agents_refused and network.remote say how the network layer judges; network.network needs told or on too".into(),
            );
        }
        let remote = match self.remote.as_deref() {
            None => policy::net::Switch::Told,
            Some(v) => parse_net_remote(v).ok_or_else(|| format!("network.remote is off, told or refused, not {v:?}"))?,
        };
        Ok(policy::net::Switches { network, agents_refused: self.agents_refused.unwrap_or(false), remote })
    }
}

/// A configuration file's `analyser`: what a request that a session be
/// paused does, `off`, `told` or `paused`, `off` unless named; the detectors
/// that may have a session paused, by their reason ids, none unless named
/// and at least one with anything but `off`; and how many sessions it may
/// pause in a day, 3 unless named.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnalyserFile {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    detectors: Vec<String>,
    #[serde(default)]
    per_day: Option<u32>,
}

impl AnalyserFile {
    fn read(&self) -> Result<control::hold::Setting, String> {
        let action = match self.action.as_deref() {
            None => control::hold::Action::Off,
            Some(v) => control::hold::Action::parse(v).ok_or_else(|| format!("analyser.action is off, told or paused, not {v:?}"))?,
        };
        control::hold::Setting::new(action, self.detectors.clone(), self.per_day.unwrap_or(control::hold::PER_DAY)).map_err(|e| format!("analyser: {e}"))
    }
}

/// A configuration file's `tripwire`: its setting, `off`, `told`,
/// `paused` or `stopped`, told unless named, with its threshold and window
/// in seconds, 5 and 600 unless named, and the day's threshold, 20 unless
/// named.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TripwireFile {
    #[serde(default)]
    setting: Option<String>,
    #[serde(default)]
    threshold: Option<u32>,
    #[serde(default)]
    window_s: Option<u64>,
    #[serde(default)]
    day_threshold: Option<u32>,
}

impl TripwireFile {
    fn read(&self) -> Result<policy::tripwire::Limits, String> {
        use policy::tripwire::{Limits, Setting, THRESHOLD, WINDOW};
        let setting = match self.setting.as_deref() {
            None => Setting::default(),
            Some(v) => Setting::parse(v).ok_or_else(|| format!("tripwire.setting is off, told, paused or stopped, not {v:?}"))?,
        };
        if !setting.on() && (self.threshold.is_some() || self.window_s.is_some() || self.day_threshold.is_some()) {
            return Err("tripwire.threshold, tripwire.window_s and tripwire.day_threshold set the tripwire's count; with it off nothing is counted".into());
        }
        let window = self.window_s.map_or(WINDOW, std::time::Duration::from_secs);
        let limits = Limits::new(setting, self.threshold.unwrap_or(THRESHOLD), window).map_err(|e| format!("tripwire: {e}"))?;
        match self.day_threshold {
            Some(n) => limits.with_day(n).map_err(|e| format!("tripwire: {e}")),
            None => Ok(limits),
        }
    }
}

fn yes() -> bool {
    true
}

/// A launchd Mach service name as Guard writes one: reverse-DNS, of ASCII
/// letters, digits, dots, hyphens and underscores, with a dot in it.
fn is_service_name(s: &str) -> bool {
    (3..=128).contains(&s.len())
        && s.contains('.')
        && !s.starts_with('.')
        && !s.ends_with('.')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// A configuration file's text, version 1, to a `Config`. It says, as JSON,
/// what the flags would: `mode` ("enforce" or "observe"), `log`, `run`,
/// `roots` and `consumers` in the `--root` and `--consumer` forms, `guards`,
/// `exec_events`, `credential_boundary` (default true) and
/// `self_protection` (default true). Only a configuration file can set
/// `quiet`, `log_max_bytes`, `log_keep`, `log_level`, `history`,
/// `forward_blocks` (default false, and only with `history`),
/// `control_socket`, `control_service` and `network_service`. A daemon's
/// log always rotates, by default at 50 MiB keeping 5, and by default
/// keeps only decisions. Only a configuration file can turn `broker`
/// off; it is true there by default, so an ordinary install still
/// serves `guard-broker`'s own answer socket with no entry needed.
/// `broker_cdhash` names the cdhash that socket admits, 40 hex digits,
/// never all zero, and only together with `broker`; `guard_cdhash` names
/// Guard's own `guard`'s the same way, with `broker` or without. Only a
/// configuration file's `network` section, read by `NetworkFile`, or
/// `--network` and its two own flags by hand, turn the network layer on.
pub fn from_json(text: &str) -> Result<Config, String> {
    let f: ConfigFile = serde_json::from_str(text).map_err(|e| format!("not a guardd configuration: {e}"))?;
    if f.version != 1 {
        return Err(format!("configuration version {} is not 1", f.version));
    }
    let mode = match f.mode.as_str() {
        "enforce" => Mode::Enforce,
        "observe" => Mode::Observe,
        other => return Err(format!("mode is enforce or observe, not {other:?}")),
    };
    if !f.log.is_absolute() {
        return Err(format!("log needs an absolute path, not {:?}", f.log.display()));
    }
    if let Some(g) = &f.guards
        && !g.is_absolute()
    {
        return Err(format!("guards needs an absolute path, not {:?}", g.display()));
    }
    if f.roots.is_empty() {
        return Err("roots is empty: guardd would recognise no agent".into());
    }
    let roots = f.roots.iter().map(|r| parse_root(r)).collect::<Result<Vec<_>, _>>()?;
    let consumers = f
        .consumers
        .iter()
        .map(|c| policy::Consumer::parse(c))
        .collect::<Result<Vec<_>, _>>()?;
    if !f.credential_boundary && (!consumers.is_empty() || f.guards.is_some()) {
        return Err("consumers and guards only mean something with credential_boundary".into());
    }
    let exec_events = match f.exec_events.as_deref() {
        None | Some("auth") => ExecEvents::Auth,
        Some("notify") => ExecEvents::Notify,
        Some(other) => return Err(format!("exec_events is auth or notify, not {other:?}")),
    };
    let max = f.log_max_bytes.unwrap_or(DEFAULT_LOG_MAX_BYTES);
    let keep = f.log_keep.unwrap_or(DEFAULT_LOG_KEEP);
    if max < 64 * 1024 {
        return Err(format!("log_max_bytes {max} is under 65536"));
    }
    if !(1..=100).contains(&keep) {
        return Err(format!("log_keep {keep} is not between 1 and 100"));
    }
    let rotation = Some(dlog::Rotation { max_bytes: max, keep });
    let log_level = match f.log_level.as_deref() {
        None => LogLevel::Decisions,
        Some(l) => LogLevel::parse(l)?,
    };
    if let Some(r) = &f.run
        && r.trim().is_empty()
    {
        return Err("run needs a non-empty id".into());
    }
    if let Some(s) = &f.control_socket
        && !s.is_absolute()
    {
        return Err(format!("control_socket needs an absolute path, not {:?}", s.display()));
    }
    if let Some(s) = &f.control_service
        && !is_service_name(s)
    {
        return Err(format!(
            "control_service is a reverse-DNS name of letters, digits, dots, hyphens and underscores, not {s:?}"
        ));
    }
    if let Some(s) = &f.network_service
        && !is_service_name(s)
    {
        return Err(format!(
            "network_service is a reverse-DNS name of letters, digits, dots, hyphens and underscores, not {s:?}"
        ));
    }
    if let Some(h) = &f.history {
        if !h.is_absolute() {
            return Err(format!("history needs an absolute path, not {:?}", h.display()));
        }
        // Two writers on one file would interleave and rotate each other's.
        if h == &f.log {
            return Err("history and log must be different files".into());
        }
    }
    // The history's writer thread is what forwards each block.
    if f.forward_blocks && f.history.is_none() {
        return Err("forward_blocks needs history: each block is forwarded by the history's writer".into());
    }
    let footholds = match &f.footholds {
        Some(file) => file.read()?,
        None => Footholds::default(),
    };
    if footholds.switches.any() && !f.credential_boundary {
        return Err("footholds only mean something with credential_boundary".into());
    }
    let tripwire = f.tripwire.as_ref().map_or_else(|| Ok(policy::tripwire::Limits::default()), TripwireFile::read)?;
    let analyser = f.analyser.as_ref().map_or_else(|| Ok(control::hold::Setting::default()), AnalyserFile::read)?;
    let network = f.network.as_ref().map_or_else(|| Ok(default_network()), NetworkFile::read)?;
    let setting = |name: &str, v: &Option<String>| v.as_deref().map(|v| parse_other_process(name, v)).transpose();
    if (f.other_process.is_some() || f.other_process_read.is_some()) && !f.credential_boundary {
        return Err("other_process and other_process_read only mean something with credential_boundary".into());
    }
    let other_process = OtherProcess::new(
        setting("other_process", &f.other_process)?,
        setting("other_process_read", &f.other_process_read)?,
        ("other_process", "other_process_read"),
    )?;
    let volumes = f.volumes.as_ref().map_or_else(|| Ok(Volumes::default()), VolumesFile::read)?;
    let session_root = setting("session_root", &f.session_root)?.unwrap_or(policy::elevate::DEFAULT);
    if f.path_lookalike.is_some() && !f.credential_boundary {
        return Err("path_lookalike only means something with credential_boundary".into());
    }
    let path_lookalike = setting("path_lookalike", &f.path_lookalike)?.unwrap_or(policy::footholds::Setting::Refused);
    if f.traces.is_some() && !f.credential_boundary {
        return Err("traces only means something with credential_boundary".into());
    }
    let traces = setting("traces", &f.traces)?.unwrap_or(policy::footholds::Setting::Refused);
    let session_tools = f.session_tools.as_deref().map_or(Ok(true), |v| parse_told("session_tools", v))?;
    let disguise = f.disguise.as_deref().map_or(Ok(true), |v| parse_told("disguise", v))?;
    let ssh_agent = f.ssh_agent.as_ref().map(SshAgentFile::read).transpose()?.flatten();
    if ssh_agent.is_some() && !f.credential_boundary {
        return Err("ssh_agent only means something with credential_boundary".into());
    }
    let cdhash = |field: &str, hex: Option<&str>| {
        hex.map(|hex| {
            let h = policy::parse_cdhash(hex).ok_or_else(|| format!("{field} {hex:?}: a cdhash is 40 hex digits"))?;
            if h == [0; 20] {
                return Err(format!("{field} {hex:?} is all zero, which no real code directory hash is"));
            }
            Ok(h)
        })
        .transpose()
    };
    let broker_cdhash = cdhash("broker_cdhash", f.broker_cdhash.as_deref())?;
    if broker_cdhash.is_some() && !f.broker {
        return Err("broker_cdhash only means something with broker".into());
    }
    let guard_cdhash = cdhash("guard_cdhash", f.guard_cdhash.as_deref())?;
    let network_filter_cdhash = cdhash("network_filter_cdhash", f.network_filter_cdhash.as_deref())?;
    if network_filter_cdhash.is_some() && f.network_service.is_none() {
        return Err("network_filter_cdhash only means something with network_service".into());
    }
    Ok(Config {
        mode,
        log: f.log,
        run: f.run,
        exec_events,
        credential_boundary: f.credential_boundary,
        consumers,
        roots,
        slow_open: None,
        no_fail_closed: false,
        keep_default_mutes: false,
        test_reconcile_interval_s: None,
        guards: f.guards,
        quiet: f.quiet,
        rotation,
        log_level,
        control_socket: f.control_socket,
        control_service: f.control_service,
        network_service: f.network_service,
        network_filter_cdhash,
        self_protection: f.self_protection,
        history: f.history,
        forward_blocks: f.forward_blocks,
        footholds,
        tripwire,
        analyser,
        network,
        other_process,
        volumes,
        session_root,
        ssh_agent,
        broker: f.broker,
        broker_cdhash,
        guard_cdhash,
        slot: None,
        shadow: false,
        primary: false,
        path_lookalike,
        session_tools,
        disguise,
        traces,
    })
}

/// A root rule in the form `--root` takes, for `guard status`.
pub fn describe_root(r: &RootRule) -> String {
    let kind = kind_name(r.kind);
    match &r.matcher {
        Matcher::Path(p) => format!("{kind}:path:{p}"),
        Matcher::FileName(n) => format!("{kind}:file:{n}"),
        Matcher::SigningId(s) => format!("{kind}:signing:{s}"),
        Matcher::Signed { team_id, signing_id } => format!("{kind}:team:{team_id}:{signing_id}"),
        Matcher::NpmInstallScript => format!("{kind}:npm"),
        Matcher::CargoBuildScript => format!("{kind}:cargo"),
        Matcher::PythonBuild => format!("{kind}:python"),
        Matcher::RubyBuild => format!("{kind}:ruby"),
        Matcher::Script(p) => format!("{kind}:script:{p}"),
        Matcher::Platform(id) => format!("{kind}:platform:{id}"),
        // Linux's alone; no root rule on the Mac uses it.
        Matcher::Packaged { path, .. } => format!("{kind}:packaged:{path}"),
    }
}

/// Whether a new image is a coding agent that one of `roots` names, matched
/// as `lineage` matches a root rule; script and self-test roots name no
/// agent.
pub fn starts_agent(roots: &[RootRule], e: &lineage::Exec<'_>) -> bool {
    roots.iter().filter(|r| r.kind.is_agent()).any(|r| r.matcher.matches(e))
}

/// A consumer in the form `--consumer` takes, for `guard status`.
pub fn describe_consumer(c: &policy::Consumer) -> String {
    match &c.identity {
        policy::Identity::Platform(id) => format!("{}:platform:{id}", c.name),
        policy::Identity::Team { team, id } => format!("{}:team:{team}:{id}", c.name),
        policy::Identity::CdHash(h) => format!("{}:cdhash:{}", c.name, policy::cdhash_hex(h)),
        policy::Identity::File { path, sha256 } => format!("{}:file:{path}:sha256:{}", c.name, policy::sha256_hex(sha256)),
    }
}

/// 1 to 3600: never the shipped default (`crate::reconcile::INTERVAL`, 24
/// hours), only a check's own shorter wait.
fn valid_reconcile_interval(secs: u64) -> bool {
    (1..=3600).contains(&secs)
}

/// `SECONDS` for `--test-reconcile-interval-s`.
fn parse_reconcile_interval(s: &str) -> Result<u64, String> {
    let bad = || format!("--test-reconcile-interval-s {s:?} is not a number of seconds between 1 and 3600");
    let secs: u64 = s.parse().map_err(|_| bad())?;
    if !valid_reconcile_interval(secs) {
        return Err(bad());
    }
    Ok(secs)
}

/// `PREFIX:MICROS`, an absolute path prefix and a wait of at most 10 s.
fn parse_slow_open(s: &str) -> Result<(String, std::time::Duration), String> {
    let bad = || format!("--e9-slow-open {s:?} is not /PREFIX:MICROSECONDS (at most 10000000)");
    let (prefix, micros) = s.rsplit_once(':').ok_or_else(bad)?;
    let micros: u64 = micros.parse().map_err(|_| bad())?;
    if !prefix.starts_with('/') || micros == 0 || micros > 10_000_000 {
        return Err(bad());
    }
    Ok((prefix.to_owned(), std::time::Duration::from_micros(micros)))
}

/// `KIND:team:TEAMID:ID`, `KIND:signing:ID`, `KIND:file:NAME`,
/// `KIND:path:/abs` or `KIND:script:/PATTERN`. Only the first two colons
/// separate, so a value may
/// itself contain one; for `team` the value is `TEAMID:ID`. Four rules take
/// no value: `install_script:npm`, `build_script:cargo`,
/// `build_script:python` and `build_script:ruby` (`lineage::Matcher`).
pub fn parse_root(s: &str) -> Result<RootRule, String> {
    if s == "install_script:npm" {
        return Ok(RootRule {
            kind: AgentKind::InstallScript,
            matcher: Matcher::NpmInstallScript,
        });
    }
    if s == "build_script:cargo" {
        return Ok(RootRule {
            kind: AgentKind::BuildScript,
            matcher: Matcher::CargoBuildScript,
        });
    }
    if s == "build_script:python" {
        return Ok(RootRule {
            kind: AgentKind::BuildScript,
            matcher: Matcher::PythonBuild,
        });
    }
    if s == "build_script:ruby" {
        return Ok(RootRule {
            kind: AgentKind::BuildScript,
            matcher: Matcher::RubyBuild,
        });
    }
    let mut parts = s.splitn(3, ':');
    let (Some(kind), Some(how), Some(value)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(format!("--root {s:?} is not KIND:team|signing|file|path:VALUE"));
    };
    let kind = match kind {
        "claude_code" => AgentKind::ClaudeCode,
        "codex" => AgentKind::Codex,
        "gemini_cli" => AgentKind::GeminiCli,
        "copilot_cli" => AgentKind::CopilotCli,
        "opencode" => AgentKind::OpenCode,
        "cursor_agent" => AgentKind::CursorAgent,
        "aider" => AgentKind::Aider,
        "kiro_cli" => AgentKind::KiroCli,
        "cline" => AgentKind::Cline,
        "openclaw" => AgentKind::OpenClaw,
        "install_script" => AgentKind::InstallScript,
        // Only by path: the self-test's probe is root's, at a fixed place.
        "self_test" if how == "path" => AgentKind::SelfTest,
        "self_test" => return Err(format!("--root {s:?}: a self_test root is matched by path only")),
        _ => {
            return Err(format!(
                "--root kind {kind:?} is not claude_code, codex, gemini_cli, copilot_cli, opencode, cursor_agent, aider, \
                 kiro_cli, cline, openclaw, install_script or self_test (build scripts are build_script:cargo, build_script:python and build_script:ruby)"
            ));
        }
    };
    if value.is_empty() {
        return Err(format!("--root {s:?} has an empty value"));
    }
    let matcher = match how {
        "file" if value.contains('/') => {
            return Err(format!(
                "--root {s:?}: a file name has no '/'; use {}:path:/abs for a full path",
                kind_name(kind)
            ));
        }
        "file" => Matcher::FileName(value.into()),
        "signing" => Matcher::SigningId(value.into()),
        "team" => {
            let Some((team, id)) = value.split_once(':') else {
                return Err(format!("--root {s:?}: a team rule is KIND:team:TEAMID:ID"));
            };
            // Apple team IDs are ten upper-case letters and digits.
            if team.len() != 10
                || !team.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return Err(format!("--root {s:?}: {team:?} is not a ten-character team ID"));
            }
            if id.is_empty() {
                return Err(format!("--root {s:?}: the signing identifier is empty"));
            }
            Matcher::Signed {
                team_id: team.into(),
                signing_id: id.into(),
            }
        }
        "path" if !value.starts_with('/') => {
            return Err(format!("--root {s:?}: a path must be absolute"));
        }
        "path" => Matcher::Path(value.into()),
        // A pattern of one folder and a file at least, so it cannot name
        // every script of a name.
        "script" if !kind.is_agent() => {
            return Err(format!("--root {s:?}: only a coding agent is matched by its script"));
        }
        "script" if !value.starts_with('/') || value.split('/').filter(|c| !c.is_empty()).count() < 2 => {
            return Err(format!("--root {s:?}: a script pattern is /FOLDER/FILE or longer, matched at the path's end"));
        }
        "script" => Matcher::Script(value.into()),
        _ => {
            return Err(format!(
                "--root {s:?}: match by team, signing, file, path or script, not {how:?}"
            ));
        }
    };
    Ok(RootRule { kind, matcher })
}

/// A run id from the start time, such as `20261109T193000Z`. Seconds are
/// enough: two runs started in the same second can pass `--run`.
pub fn default_run_id(now: SystemTime) -> String {
    // rfc3339_utc always gives `YYYY-MM-DDTHH:MM:SS.ffffffZ`.
    let ts = model::rfc3339_utc(now);
    let mut id: String = ts[..19].chars().filter(|c| *c != '-' && *c != ':').collect();
    id.push('Z');
    id
}

fn utf8(arg: OsString) -> Result<String, String> {
    arg.into_string()
        .map_err(|a| format!("argument {a:?} is not UTF-8"))
}

/// The value after a flag. A value that looks like another flag is refused,
/// so `--log --observe` is caught rather than logging to a file of that name.
fn value(it: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<String, String> {
    let v = utf8(it.next().ok_or_else(|| format!("{flag} needs a value"))?)?;
    if v.starts_with("--") {
        return Err(format!("{flag} needs a value, not {v:?}"));
    }
    Ok(v)
}

fn set_once<T>(slot: &mut Option<T>, flag: &str, v: T) -> Result<(), String> {
    if slot.replace(v).is_some() {
        return Err(format!("{flag} given twice"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    fn parse(args: &[&str]) -> Result<Command, String> {
        parse_args(args.iter().map(OsString::from))
    }

    fn config(args: &[&str]) -> Config {
        match parse(args) {
            Ok(Command::Run(c)) => *c,
            other => panic!("expected a config, got {other:?}"),
        }
    }

    /// Without root `guardd` runs nothing, whatever it is asked, and says so in
    /// one line; the help and the installer's two checks answer all the same.
    #[test]
    fn guardd_without_root_only_judges_its_own_arguments() {
        let as_user = |euid, args: &[&str]| started_as(euid, args.iter().map(OsString::from));
        let run: [&[&str]; 8] = [
            &[],
            &["-psn_0_12345"],
            &["--nonsense"],
            &["--observe", "--log", "/tmp/g.jsonl"],
            &["--enforce", "--log", "/tmp/g.jsonl", "--test-control-socket"],
            &["--config", "/Library/Application Support/Guard/guardd.json"],
            &["--config", "/Library/Application Support/Guard/guardd.json", "--slot", "a"],
            &["--config", "/Library/Application Support/Guard/guardd.json", "--slot", "b", "--shadow"],
        ];
        for args in run {
            for euid in [1, 501, u32::MAX] {
                assert_eq!(as_user(euid, args), Err(NOT_ROOT.into()), "{euid} {args:?}");
            }
            assert_ne!(as_user(0, args), Err(NOT_ROOT.into()), "{args:?}");
            assert_eq!(as_user(0, args).is_ok(), parse(args).is_ok(), "{args:?}");
        }
        assert!(!NOT_ROOT.contains('\n'));
        for args in [&["--help"][..], &["-h"], &["--check-handler", "x=own:path:/tmp/x"], &["--check-ssh-upstream", "/tmp/a"]] {
            assert_eq!(as_user(501, args), parse(args), "{args:?}");
        }
        assert!(as_user(0, &["--nonsense"]).unwrap_err().ends_with(USAGE));
    }

    /// `main` asks that first of all, and only then runs or reads anything.
    #[test]
    fn main_judges_who_started_it_before_anything_else() {
        let main = include_str!("main.rs");
        let body = &main[main.find("fn main() -> ExitCode {").expect("main")..];
        let first = body.lines().map(str::trim).skip(1).find(|l| !l.starts_with("//")).expect("a line");
        assert_eq!(first, "match cli::started_as(unsafe { libc::geteuid() }, std::env::args_os().skip(1)) {");
    }

    /// `--check-handler LINE` judges one content handler's line as the
    /// configuration would, alone, so the installer can check each before it
    /// stops anything.
    #[test]
    fn check_handler_judges_one_line_alone() {
        assert_eq!(parse(&["--check-handler", "viewer=own:platform:com.apple.Preview"]), Ok(Command::CheckHandler("viewer=own:platform:com.apple.Preview".into())));
        assert!(parse(&["--check-handler"]).is_err());
        assert!(parse(&["--check-handler", "a=own:platform:x", "--enforce"]).is_err());
        assert_eq!(check_handler("viewer=own:platform:com.apple.Preview"), Ok(()));
        for bad in ["x=own:path:/tmp/x", "x=child:platform:com.apple.zsh", "x=own", "x=own:team:short:com.example.x"] {
            assert!(check_handler(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn minimal_observe_run_takes_the_defaults() {
        let c = config(&["--observe", "--log", "/tmp/g.jsonl"]);
        assert_eq!(c.mode, Mode::Observe);
        assert_eq!(c.log, PathBuf::from("/tmp/g.jsonl"));
        assert_eq!(c.run, None);
        assert_eq!(c.exec_events, ExecEvents::Auth);
        assert!(!c.credential_boundary);
        assert!(c.roots.is_empty());
    }

    #[test]
    fn config_must_be_the_only_argument_and_absolute() {
        assert_eq!(
            parse(&["--config", "/Library/Application Support/Guard/guardd.json"]),
            Ok(Command::RunFile(PathBuf::from("/Library/Application Support/Guard/guardd.json")))
        );
        assert!(parse(&["--config", "guardd.json"]).is_err());
        assert!(parse(&["--config"]).is_err());
        assert!(parse(&["--config", "/a.json", "--enforce"]).is_err());
        assert!(parse(&["--enforce", "--log", "/tmp/g", "--config", "/a.json"]).is_err());
    }

    /// `--slot a|b` goes with `--config` alone: nothing else is taken from
    /// the command line beside a configuration file, and only a slot's name.
    #[test]
    fn a_slot_goes_with_the_configuration_file_alone() {
        let file = PathBuf::from("/Library/Application Support/Guard/guardd.json");
        let path = "/Library/Application Support/Guard/guardd.json";
        assert_eq!(parse(&["--config", path, "--slot", "a"]), Ok(Command::RunInSlot(file.clone(), Slot::A, SlotFlag::None)));
        assert_eq!(parse(&["--config", path, "--slot", "b"]), Ok(Command::RunInSlot(file.clone(), Slot::B, SlotFlag::None)));
        assert_eq!(parse(&["--config", path, "--slot", "b", "--shadow"]), Ok(Command::RunInSlot(file.clone(), Slot::B, SlotFlag::Shadow)));
        assert_eq!(parse(&["--config", path, "--slot", "a", "--primary"]), Ok(Command::RunInSlot(file, Slot::A, SlotFlag::Primary)));
        for bad in [
            vec!["--config", path, "--slot"],
            vec!["--config", path, "--slot", "c"],
            vec!["--config", path, "--slot", "A"],
            vec!["--config", path, "--slot", ""],
            vec!["--config", path, "--log", "a"],
            vec!["--config", path, "slot", "a"],
            vec!["--config", path, "--slot", "a", "--enforce"],
            vec!["--config", path, "--slot", "a", "--shadows"],
            vec!["--config", path, "--slot", "a", "--shadow", "--shadow"],
            vec!["--config", path, "--slot", "a", "--shadow", "--primary"],
            vec!["--config", path, "--slot", "a", "--primary", "--shadow"],
            vec!["--config", path, "--primary"],
            vec!["--config", path, "--slot", "a", "--primarily"],
            vec!["--config", path, "--slot", "a", "--shadow", "--enforce"],
            vec!["--config", path, "--shadow"],
            vec!["--config", path, "--shadow", "--slot", "a"],
            vec!["--shadow", "--config", path, "--slot", "a"],
            vec!["--enforce", "--log", "/tmp/g", "--shadow"],
            vec!["--config", path, "--enforce", "--slot", "a"],
            vec!["--config", "guardd.json", "--slot", "a"],
            vec!["--slot", "a", "--config", path],
            vec!["--enforce", "--log", "/tmp/g", "--slot", "a"],
        ] {
            assert!(parse(&bad).is_err(), "{bad:?}");
        }
        assert!(USAGE.contains("--slot a|b") && USAGE.contains("--shadow") && USAGE.contains("--primary") && USAGE.contains("SIGUSR1"));
    }

    /// A daemon in a slot registers the configuration's control service with
    /// its slot's name after it and binds in its slot's folder; one in none,
    /// as every run by hand and every Guard before slots, keeps the base
    /// names.
    #[test]
    fn a_daemons_service_and_socket_slot_follow_its_slot() {
        let mut c = from_json(DAEMON).unwrap();
        c.control_service = Some("local.guard.control".into());
        assert_eq!(c.network_service_name(), None);
        c.network_service = Some("local.guard.network".into());
        assert_eq!(c.network_service_name().as_deref(), Some("local.guard.network"));
        assert_eq!((c.slot, c.service_name().as_deref(), c.socket_slot()), (None, Some("local.guard.control"), "a"));
        c.slot = Some(Slot::A);
        assert_eq!((c.service_name().as_deref(), c.socket_slot()), (Some("local.guard.control.a"), "a"));
        assert_eq!(c.network_service_name().as_deref(), Some("local.guard.network.a"));
        c.slot = Some(Slot::B);
        assert_eq!(c.network_service_name().as_deref(), Some("local.guard.network.b"));
        assert_eq!((c.service_name().as_deref(), c.socket_slot()), (Some("local.guard.control.b"), "b"));
        c.control_service = None;
        assert_eq!(c.service_name(), None, "no service where the configuration names none");
        assert_eq!(config(&["--enforce", "--log", "/tmp/g"]).slot, None, "a run by hand is in none");
        assert_eq!(from_json(DAEMON).unwrap().slot, None, "and a configuration file never names one");
        assert!(!config(&["--enforce", "--log", "/tmp/g"]).shadow && !from_json(DAEMON).unwrap().shadow, "neither is a shadow");
        assert!(!config(&["--enforce", "--log", "/tmp/g"]).primary && !from_json(DAEMON).unwrap().primary, "nor told to be the primary");
    }

    const DAEMON: &str = r#"{
        "version": 1,
        "mode": "enforce",
        "log": "/Library/Logs/Guard/decisions.jsonl",
        "log_max_bytes": 52428800,
        "guards": "/Library/Application Support/Guard/guards.json",
        "roots": ["claude_code:team:Q6L2SF6YDW:com.anthropic.claude-code", "codex:team:2DC432GLL2:codex"],
        "consumers": ["ssh:platform:com.apple.ssh", "git:platform:com.apple.git"],
        "quiet": true
    }"#;

    /// The installer writes each setting at its default too, so that an upgrade
    /// keeps it: that says the same as leaving them all out.
    #[test]
    fn every_setting_written_at_its_default_changes_nothing() {
        let written = r#""quiet": true, "log_max_bytes": 52428800, "log_keep": 5, "log_level": "decisions", "forward_blocks": false,
            "footholds": {"remote": "off", "content": "off", "exposed": "off"}, "network": {"network": "off"},
            "other_process": "refused", "other_process_read": "refused", "path_lookalike": "refused", "session_tools": "told",
            "disguise": "told", "traces": "refused", "volumes": {"setting": "told", "own": []}, "session_root": "refused",
            "tripwire": {"setting": "told", "threshold": 5, "window_s": 600}, "analyser": {"action": "off"}, "ssh_agent": {"off": true}"#;
        let short = DAEMON.replace("\"log_max_bytes\": 52428800,", "");
        assert_eq!(from_json(&short.replace("\"quiet\": true", written)).unwrap(), from_json(&short).unwrap());
        for off in [r#""tripwire": {"setting": "off"}"#, r#""network": {"network": "told", "agents_refused": false, "remote": "told"}"#] {
            from_json(&DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, {off}"))).unwrap();
        }
    }

    /// Each setting `guard get` shows that is kept here takes the words its
    /// table gives and no other setting's, is reported by the same word, and is
    /// at its usual one where it is left out, but the network layer, which is
    /// off.
    #[test]
    fn the_configuration_takes_the_words_of_guards_table_of_settings() {
        let rows: Vec<Vec<&str>> = include_str!("../../guard/src/settings.tsv").lines().filter(|l| l.starts_with("macos\t")).map(|l| l.split('\t').collect()).collect();
        let is = |c: &Config, name: &str| {
            match name {
                "connections" => crate::net_tell::switches_reported(&c.network).setting,
                "drives" => c.volumes.setting.name().to_owned(),
                "records" => path_lookalike_reported(c.traces, true).to_owned(),
                "searching" => c.tripwire.setting.name().to_owned(),
                _ => c.log_level.name().to_owned(),
            }
        };
        let words: std::collections::BTreeSet<&str> = rows.iter().map(|r| r[5]).collect();
        for name in ["connections", "drives", "records", "searching", "log-detail"] {
            let of: Vec<&Vec<&str>> = rows.iter().filter(|r| r[1] == name).collect();
            for word in &words {
                let section = of[0][4].trim_start_matches('/').split('/').rev().fold(format!("\"{word}\""), |inner, key| format!("{{\"{key}\": {inner}}}"));
                let json = DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, {}", &section[1..section.len() - 1]));
                let taken = from_json(&json).ok().map(|c| is(&c, name));
                assert_eq!(taken.as_deref(), of.iter().any(|r| r[5] == *word).then_some(*word), "{name} {word}");
            }
            let usual = of.iter().find(|r| r[3] == "usual").expect("a usual value")[5];
            assert_eq!(is(&from_json(DAEMON).unwrap(), name), if name == "connections" { "off" } else { usual }, "{name}");
        }
    }

    /// Guard's SSH agent proxy, off unless the section names an account:
    /// each account a person's, once, with the agent it fronts if not the
    /// keys' job's, which R-007 must know by its path, so that the late
    /// path refuses it too; the answer socket at its place unless given.
    #[test]
    fn the_ssh_agent_section_names_the_accounts_behind_the_proxy() {
        let with = |extra: &str| DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"ssh_agent\": {extra}"));
        assert_eq!(from_json(DAEMON).unwrap().ssh_agent, None, "off by default");
        let c = from_json(&with(r#"{"accounts": [{"uid": 501}]}"#)).unwrap();
        let a = c.ssh_agent.unwrap();
        assert_eq!(a.accounts, vec![AgentAccount { uid: 501, upstream: None }]);
        assert_eq!(a.socket, PathBuf::from("/var/run/guard/agent.sock"));
        let one_password = "/Users/dev/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock";
        let c = from_json(&with(&format!(r#"{{"accounts": [{{"uid": 502, "upstream": "{one_password}"}}], "socket": "/tmp/a.sock"}}"#))).unwrap();
        let a = c.ssh_agent.unwrap();
        assert_eq!(a.accounts, vec![AgentAccount { uid: 502, upstream: Some(one_password.into()) }]);
        assert_eq!(a.socket, PathBuf::from("/tmp/a.sock"));
        assert_eq!(from_json(&with(r#"{"off": true}"#)).unwrap().ssh_agent, None, "turned off, as the installer records it");
        for bad in [
            "{}",
            r#"{"off": false}"#,
            r#"{"off": true, "accounts": [{"uid": 501}]}"#,
            r#"{"off": true, "socket": "/tmp/a.sock"}"#,
            r#"{"accounts": []}"#,
            r#"{"accounts": [{"uid": 0}]}"#,
            r#"{"accounts": [{"uid": 501}, {"uid": 501}]}"#,
            r#"{"accounts": [{"uid": 501, "upstream": "relative.sock"}]}"#,
            r#"{"accounts": [{"uid": 501, "upstream": "/Users/dev/agent.sock"}]}"#,
            r#"{"accounts": [{"uid": 501, "upstream": "/private/var/run/com.apple.launchd.x/Listeners"}]}"#,
            r#"{"accounts": [{"uid": 501}], "socket": "relative"}"#,
            r#"{"accounts": [{"uid": 501, "more": 1}]}"#,
            r#"{"accounts": [{"uid": 501}], "more": 1}"#,
        ] {
            assert!(from_json(&with(bad)).is_err(), "{bad}");
        }
        let many = (0..=MAX_AGENT_ACCOUNTS).map(|i| format!(r#"{{"uid": {}}}"#, 501 + i)).collect::<Vec<_>>().join(", ");
        assert!(from_json(&with(&format!(r#"{{"accounts": [{many}]}}"#))).is_err());
        let off = DAEMON.replace("\"quiet\": true", "\"quiet\": true, \"credential_boundary\": false, \"consumers\": [], \"ssh_agent\": {\"accounts\": [{\"uid\": 501}]}").replace("\"guards\": \"/Library/Application Support/Guard/guards.json\",", "").replace("\"consumers\": [\"ssh:platform:com.apple.ssh\", \"git:platform:com.apple.git\"],", "");
        assert!(from_json(&off).unwrap_err().contains("credential_boundary"), "the proxy means something only with the boundary");
        assert_eq!(check_upstream(one_password), Ok(()));
        assert!(check_upstream("/Users/dev/agent.sock").is_err());
        assert_eq!(parse_args(["--check-ssh-upstream", one_password].map(OsString::from)), Ok(Command::CheckUpstream(one_password.into())));
        assert!(parse_args(["--check-ssh-upstream"].map(OsString::from)).is_err());
    }

    #[test]
    fn a_daemon_configuration_parses_with_its_defaults() {
        let c = from_json(DAEMON).unwrap();
        assert_eq!(c.mode, Mode::Enforce);
        assert!(c.credential_boundary && c.quiet);
        assert_eq!(c.roots.len(), 2);
        assert_eq!(c.consumers.len(), 2);
        assert_eq!(c.exec_events, ExecEvents::Auth);
        assert_eq!(c.rotation, Some(dlog::Rotation { max_bytes: 52_428_800, keep: 5 }));
        assert_eq!(c.guards, Some(PathBuf::from("/Library/Application Support/Guard/guards.json")));
        assert_eq!((c.slow_open, c.no_fail_closed, c.run), (None, false, None));
        // A configuration file never keeps Endpoint Security's default mute
        // set: only the test-only flag, by hand, does.
        assert!(!c.keep_default_mutes);
        let e = from_json(&DAEMON.replacen('{', "{\"keep_default_mutes\": true, ", 1)).unwrap_err();
        assert!(e.contains("keep_default_mutes"), "{e}");
        // Nor does a configuration file ever shorten the reconciliation
        // thread's own interval: only the test-only flag, by hand, does (a
        // shorter interval, reachable this way with no real install
        // ever needing it, narrows the gap an attacker could use to time
        // a race against the folder the thread names).
        assert_eq!(c.test_reconcile_interval_s, None);
        let e = from_json(&DAEMON.replacen('{', "{\"test_reconcile_interval_s\": 20, ", 1)).unwrap_err();
        assert!(e.contains("test_reconcile_interval_s"), "{e}");
    }

    #[test]
    fn a_bad_configuration_is_refused_with_a_reason() {
        let with = |from: &str, to: &str| DAEMON.replace(from, to);
        for bad in [
            with("\"version\": 1", "\"version\": 2"),
            with("\"enforce\"", "\"block\""),
            with("\"/Library/Logs/Guard/decisions.jsonl\"", "\"decisions.jsonl\""),
            with("\"/Library/Application Support/Guard/guards.json\"", "\"guards.json\""),
            with(
                "\"claude_code:team:Q6L2SF6YDW:com.anthropic.claude-code\", \"codex:team:2DC432GLL2:codex\"",
                "",
            ),
            with("\"ssh:platform:com.apple.ssh\"", "\"vim:platform:com.apple.vim\""),
            with("52428800", "1000"),
            with("\"quiet\": true", "\"quiet\": true, \"log_keep\": 0"),
            with("\"quiet\": true", "\"quiet\": true, \"surprise\": 1"),
            with("\"quiet\": true", "\"quiet\": true, \"credential_boundary\": false"),
            "not json".to_owned(),
        ] {
            assert!(from_json(&bad).is_err(), "should refuse {bad}");
        }
    }

    #[test]
    fn a_daemon_log_always_rotates() {
        // No size given: the default, so a daemon's log is always bounded.
        let neither = DAEMON.replace("\"log_max_bytes\": 52428800,", "");
        assert_eq!(from_json(&neither).unwrap().rotation, Some(dlog::Rotation { max_bytes: 52_428_800, keep: 5 }));
        // log_keep alone keeps the default size.
        let keep_only = DAEMON.replace("\"log_max_bytes\": 52428800,", "\"log_keep\": 3,");
        assert_eq!(from_json(&keep_only).unwrap().rotation, Some(dlog::Rotation { max_bytes: 52_428_800, keep: 3 }));
        // Both given.
        let both = DAEMON.replace("\"log_max_bytes\": 52428800,", "\"log_max_bytes\": 262144, \"log_keep\": 3,");
        assert_eq!(from_json(&both).unwrap().rotation, Some(dlog::Rotation { max_bytes: 262_144, keep: 3 }));
    }

    #[test]
    fn flags_never_make_guardd_quiet_rotate_its_log_or_serve_the_socket() {
        let c = config(&["--enforce", "--log", "/tmp/g"]);
        assert_eq!((c.quiet, c.rotation, c.control_socket, c.history), (false, None, None, None));
    }

    #[test]
    fn a_daemon_logs_its_decisions_and_a_run_by_hand_everything() {
        assert_eq!(config(&["--enforce", "--log", "/tmp/g"]).log_level, LogLevel::All);
        assert_eq!(from_json(DAEMON).unwrap().log_level, LogLevel::Decisions);
        for (name, level) in [("decisions", LogLevel::Decisions), ("sessions", LogLevel::Sessions), ("all", LogLevel::All)] {
            let with = DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"log_level\": \"{name}\""));
            assert_eq!(from_json(&with).unwrap().log_level, level);
        }
        let bad = DAEMON.replace("\"quiet\": true", "\"quiet\": true, \"log_level\": \"verbose\"");
        assert!(from_json(&bad).is_err());
    }

    #[test]
    fn only_a_configuration_file_keeps_block_history_and_it_is_absolute() {
        assert_eq!(from_json(DAEMON).unwrap().history, None);
        let with = DAEMON.replace("\"quiet\": true", "\"quiet\": true, \"history\": \"/Library/Logs/Guard/blocks.jsonl\"");
        assert_eq!(from_json(&with).unwrap().history, Some(PathBuf::from("/Library/Logs/Guard/blocks.jsonl")));
        let relative = DAEMON.replace("\"quiet\": true", "\"quiet\": true, \"history\": \"blocks.jsonl\"");
        assert!(from_json(&relative).is_err());
        let same = DAEMON.replace("\"quiet\": true", "\"quiet\": true, \"history\": \"/Library/Logs/Guard/decisions.jsonl\"");
        assert!(from_json(&same).is_err(), "history and the decision log in one file");
    }

    #[test]
    fn forwarding_to_the_system_log_is_off_unless_a_configuration_file_sets_it_with_history() {
        assert!(!config(&["--enforce", "--log", "/tmp/g"]).forward_blocks);
        assert!(parse(&["--enforce", "--log", "/tmp/g", "--forward-blocks"]).is_err(), "no flag forwards");
        assert!(!from_json(DAEMON).unwrap().forward_blocks, "off by default");
        let with = |extra: &str| {
            DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"history\": \"/Library/Logs/Guard/blocks.jsonl\"{extra}"))
        };
        assert!(!from_json(&with("")).unwrap().forward_blocks, "history alone forwards nothing");
        assert!(from_json(&with(", \"forward_blocks\": true")).unwrap().forward_blocks);
        assert!(!from_json(&with(", \"forward_blocks\": false")).unwrap().forward_blocks);
        assert!(from_json(&with(", \"forward_blocks\": \"yes\"")).is_err());
        let alone = DAEMON.replace("\"quiet\": true", "\"quiet\": true, \"forward_blocks\": true");
        let e = from_json(&alone).unwrap_err();
        assert!(e.contains("history"), "{e}");
    }

    /// Every foothold switch is off unless a configuration file turns it
    /// on, and then it is told or refused; with every switch off, as when
    /// none is named or each is named off, lineage is given no handler.
    #[test]
    fn every_foothold_switch_is_off_unless_a_configuration_file_turns_it_on() {
        use policy::footholds::Setting;
        let with = |extra: &str| DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"footholds\": {extra}"));
        assert_eq!(config(&["--enforce", "--log", "/tmp/g"]).footholds, Footholds::default());
        for off in [from_json(DAEMON).unwrap(), from_json(&with("{}")).unwrap(), from_json(&with(r#"{"remote": "off"}"#)).unwrap()] {
            assert_eq!(off.footholds.switches, policy::footholds::Switches::OFF);
            assert!(off.footholds.handlers().is_empty(), "no handler with every switch off");
        }
        for (name, setting) in [("told", Setting::Told), ("refused", Setting::Refused)] {
            let c = from_json(&with(&format!(r#"{{"remote": "{name}"}}"#))).unwrap();
            assert_eq!(c.footholds.switches.remote, setting);
            assert_eq!(c.footholds.handlers(), vec![lineage::sshd()]);
            assert_eq!(
                c.footholds.describe(),
                format!("remote logins {name}, content handlers' children off (no handler named), exposed listeners' children off")
            );
        }
        for bad in [r#"{"remote": "on"}"#, r#"{"remote": true}"#, r#"{"elsewhere": "told"}"#] {
            assert!(from_json(&with(bad)).is_err(), "should refuse {bad}");
        }
        let unguarded = with(r#"{"remote": "told"}"#).replace("\"quiet\": true", "\"quiet\": true, \"credential_boundary\": false");
        assert!(from_json(&unguarded).unwrap_err().contains("credential_boundary"));
    }

    /// The probing tripwire: told, past 5 different refusals within 10
    /// minutes, unless the configuration's `tripwire` says otherwise; its
    /// threshold and window within their bounds, and neither with it off.
    #[test]
    fn the_analysers_pause_is_off_unless_the_configuration_names_it_and_each_part_is_checked() {
        use control::hold::{Action, Setting};
        let with = |extra: &str| DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"analyser\": {extra}"));
        assert_eq!(config(&["--enforce", "--log", "/tmp/g"]).analyser, Setting::default());
        assert_eq!(from_json(DAEMON).unwrap().analyser, Setting::default());
        assert_eq!(from_json(&with("{}")).unwrap().analyser, Setting::default());
        let c = from_json(&with(r#"{"action": "paused", "detectors": ["staging", "history_cleared"], "per_day": 2}"#)).unwrap();
        assert_eq!((c.analyser.action, c.analyser.detectors.clone(), c.analyser.per_day), (Action::Paused, vec!["staging".to_owned(), "history_cleared".to_owned()], 2));
        assert_eq!(from_json(&with(r#"{"action": "told", "detectors": ["staging"]}"#)).unwrap().analyser.per_day, 3);
        for bad in [
            r#"{"action": "paused"}"#,
            r#"{"action": "told"}"#,
            r#"{"detectors": ["staging"]}"#,
            r#"{"action": "off", "detectors": ["staging"]}"#,
            r#"{"action": "stopped", "detectors": ["staging"]}"#,
            r#"{"action": "paused", "detectors": ["x"]}"#,
            r#"{"action": "paused", "detectors": ["staging", "staging"]}"#,
            r#"{"action": "paused", "detectors": ["staging"], "per_day": 0}"#,
            r#"{"action": "paused", "detectors": ["staging"], "per_day": 25}"#,
            r#"{"action": "paused", "detectors": ["staging"], "extra": 1}"#,
        ] {
            assert!(from_json(&with(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_tripwire_is_told_past_five_in_ten_minutes_unless_configured() {
        use policy::tripwire::{Limits, Setting};
        let with = |extra: &str| DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"tripwire\": {extra}"));
        assert_eq!(config(&["--enforce", "--log", "/tmp/g"]).tripwire, Limits::default());
        assert_eq!(from_json(DAEMON).unwrap().tripwire, Limits::default());
        assert_eq!(from_json(&with("{}")).unwrap().tripwire, Limits::default());
        for (word, s) in [("off", Setting::Off), ("told", Setting::Told), ("paused", Setting::Paused), ("stopped", Setting::Stopped)] {
            assert_eq!(from_json(&with(&format!(r#"{{"setting": "{word}"}}"#))).unwrap().tripwire.setting, s, "{word}");
        }
        let c = from_json(&with(r#"{"setting": "paused", "threshold": 3, "window_s": 60}"#)).unwrap();
        assert_eq!(c.tripwire, Limits::new(Setting::Paused, 3, Duration::from_secs(60)).unwrap());
        // The day's threshold.
        assert_eq!(from_json(&with("{}")).unwrap().tripwire.day_threshold, 20);
        let c = from_json(&with(r#"{"threshold": 3, "day_threshold": 12}"#)).unwrap();
        assert_eq!(c.tripwire.day_threshold, 12);
        for bad in [
            r#"{"setting": "refused"}"#,
            r#"{"setting": true}"#,
            r#"{"threshold": 0}"#,
            r#"{"threshold": 65}"#,
            r#"{"window_s": 0}"#,
            r#"{"window_s": 86401}"#,
            r#"{"setting": "off", "threshold": 3}"#,
            r#"{"setting": "off", "day_threshold": 30}"#,
            r#"{"day_threshold": 4}"#,
            r#"{"day_threshold": 65}"#,
            r#"{"elsewhere": 1}"#,
        ] {
            assert!(from_json(&with(bad)).is_err(), "should refuse {bad}");
        }
    }

    /// The exposed switch needs no handler: the listing marks, at the
    /// proposed interval of a minute unless the configuration names one,
    /// from 5 seconds to an hour.
    #[test]
    fn the_exposed_switch_lists_at_its_interval_and_needs_no_handler() {
        let with = |extra: &str| DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"footholds\": {extra}"));
        assert_eq!(from_json(DAEMON).unwrap().footholds.listing_interval, LISTING_INTERVAL);
        let on = from_json(&with(r#"{"exposed": "told"}"#)).unwrap();
        assert_eq!((on.footholds.switches.exposed, on.footholds.listing_interval), (policy::footholds::Setting::Told, Duration::from_secs(60)));
        assert!(on.footholds.handlers().is_empty(), "the listing marks, not a handler");
        assert!(on.footholds.describe().ends_with("exposed listeners' children told, listed every 60 s"), "{}", on.footholds.describe());
        let quick = from_json(&with(r#"{"exposed": "refused", "listing_interval_s": 10}"#)).unwrap();
        assert_eq!(quick.footholds.listing_interval, Duration::from_secs(10));
        for bad in [r#"{"exposed": "told", "listing_interval_s": 1}"#, r#"{"listing_interval_s": 7200}"#, r#"{"exposed": "yes"}"#] {
            assert!(from_json(&with(bad)).is_err(), "should refuse {bad}");
        }
    }

    /// The content handlers a configuration names: each by its own images
    /// and the children on its list, grouped by name, marking only while
    /// the content switch is on.
    #[test]
    fn content_handlers_are_named_by_identity_and_mark_only_with_their_switch_on() {
        let with = |extra: &str| DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"footholds\": {extra}"));
        let handlers = r#""handlers": ["browser=own:team:ABCDE12345:com.example.browser", "browser=own:team:ABCDE12345:com.example.browser.helper", "browser=child:team:FGHIJ67890:com.example.nmhost", "viewer=own:platform:com.apple.Preview", "standin=own:platform:com.apple.caffeinate", "standin=child:platform:com.apple.time"]"#;
        let on = from_json(&with(&format!(r#"{{"content": "told", {handlers}}}"#))).unwrap();
        assert_eq!(on.footholds.switches.content, policy::footholds::Setting::Told);
        let made = on.footholds.handlers();
        assert_eq!(made.len(), 3);
        assert!(made.iter().all(|h| h.kind == model::AgentKind::Content));
        assert_eq!(
            made[0],
            lineage::Handler {
                kind: model::AgentKind::Content,
                own: vec![
                    Matcher::Signed { team_id: "ABCDE12345".into(), signing_id: "com.example.browser".into() },
                    Matcher::Signed { team_id: "ABCDE12345".into(), signing_id: "com.example.browser.helper".into() },
                ],
                children: vec![Matcher::Signed { team_id: "FGHIJ67890".into(), signing_id: "com.example.nmhost".into() }],
                judged: Vec::new(),
                chains: false,
                mediates: false,
            }
        );
        assert_eq!(made[1].own, vec![Matcher::Platform("com.apple.Preview".into())]);
        assert_eq!(made[2].own, vec![Matcher::Platform("com.apple.caffeinate".into())]);
        assert!(on.footholds.describe().contains("content handlers' children told (handlers browser, viewer, standin)"));
        // Named, but with the switch off, they mark nothing.
        let off = from_json(&with(&format!("{{{handlers}}}"))).unwrap();
        assert!(off.footholds.handlers().is_empty());
        // Both switches on: sshd first, then each handler.
        let both = from_json(&with(&format!(r#"{{"remote": "told", "content": "refused", {handlers}}}"#))).unwrap();
        assert_eq!(both.footholds.handlers()[0], lineage::sshd());
        assert_eq!(both.footholds.handlers().len(), 4);
        for bad in [
            r#"{"content": "told", "handlers": ["browser=child:team:ABCDE12345:com.example.x"]}"#,
            r#"{"handlers": ["browser=own:path:relative"]}"#,
            r#"{"handlers": ["browser=own:team:short:com.example.x"]}"#,
            r#"{"handlers": ["browser=own:signing:com.example.x"]}"#,
            r#"{"handlers": ["=own:platform:com.apple.Preview"]}"#,
            r#"{"handlers": ["a b=own:platform:com.apple.Preview"]}"#,
            r#"{"handlers": ["browser=sibling:platform:com.apple.Preview"]}"#,
            r#"{"content": "maybe"}"#,
        ] {
            assert!(from_json(&with(bad)).is_err(), "should refuse {bad}");
        }
        // No path, which whoever can write its folder can fill, and no shell,
        // interpreter or general tool, own or a child, since what one runs is
        // anything at all.
        for line in [
            "x=own:path:/Users/Shared/x/StandIn",
            "x=child:path:/usr/local/bin/host",
            "x=own:platform:com.apple.zsh",
            "x=child:platform:com.apple.bash",
            "x=child:platform:com.apple.python3",
            "x=child:platform:com.apple.osascript",
            "x=child:platform:com.apple.cat",
            "x=child:platform:com.apple.curl",
            "x=own:team:ABCDE12345:org.python.python",
            "x=child:team:ABCDE12345:com.example.node",
        ] {
            let e = parse_handler(line).expect_err(line);
            assert!(e.contains(line), "{e}");
        }
    }

    #[test]
    fn only_a_configuration_file_names_the_control_service_and_it_is_a_service_name() {
        assert_eq!(config(&["--enforce", "--log", "/tmp/g"]).control_service, None);
        assert_eq!(from_json(DAEMON).unwrap().control_service, None);
        let with = DAEMON.replace("\"quiet\": true", "\"quiet\": true, \"control_service\": \"local.guard.control\"");
        assert_eq!(from_json(&with).unwrap().control_service.as_deref(), Some("local.guard.control"));
        for bad in ["", "guard", ".guard.control", "local.guard.", "local guard.control", "local.guard/control", "lokál.guard"] {
            let with = DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"control_service\": {bad:?}"));
            assert!(from_json(&with).is_err(), "{bad:?} is not a service name");
        }
    }

    #[test]
    fn only_a_configuration_file_names_the_network_service_and_it_is_a_service_name() {
        assert_eq!(config(&["--enforce", "--log", "/tmp/g"]).network_service, None);
        assert_eq!(from_json(DAEMON).unwrap().network_service, None);
        let with = DAEMON.replace("\"quiet\": true", "\"quiet\": true, \"network_service\": \"local.guard.network\"");
        assert_eq!(from_json(&with).unwrap().network_service.as_deref(), Some("local.guard.network"));
        for bad in ["", "guard", ".guard.network", "local.guard.", "local guard.network"] {
            let with = DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"network_service\": {bad:?}"));
            assert!(from_json(&with).is_err(), "{bad:?} is not a service name");
        }
    }

    #[test]
    fn only_a_configuration_file_names_the_control_socket_and_it_is_absolute() {
        assert_eq!(from_json(DAEMON).unwrap().control_socket, None);
        let with = DAEMON.replace("\"quiet\": true", "\"quiet\": true, \"control_socket\": \"/var/run/guard/guardd.sock\"");
        assert_eq!(from_json(&with).unwrap().control_socket, Some(PathBuf::from("/var/run/guard/guardd.sock")));
        let relative = DAEMON.replace("\"quiet\": true", "\"quiet\": true, \"control_socket\": \"guardd.sock\"");
        assert!(from_json(&relative).is_err());
    }

    /// A run by hand never serves `guard-broker`'s own answer socket, so it can
    /// never unlink and take the installed daemon's place; an ordinary
    /// configuration file serves it by default, with no entry needed, and can
    /// turn it off.
    #[test]
    fn only_a_configuration_file_may_turn_off_guard_brokers_own_socket() {
        assert!(!config(&["--enforce", "--log", "/tmp/g"]).broker, "a run by hand never binds it");
        assert!(from_json(DAEMON).unwrap().broker, "on by default, with no entry needed");
        let off = DAEMON.replace("\"quiet\": true", "\"quiet\": true, \"broker\": false");
        assert!(!from_json(&off).unwrap().broker);
    }

    /// `broker_cdhash` names the cdhash `guardd`'s answer socket admits
    /// (`crate::broker_answer::Facts::expected_cdhash`), on the same
    /// `--consumer NAME:cdhash:HEX` pattern. Absent, it changes nothing
    /// for an installation that never sets it; malformed, all-zero, or
    /// given with `broker` off, each is refused loudly rather than left
    /// looking configured.
    #[test]
    fn only_a_configuration_file_may_name_guard_brokers_own_cdhash() {
        const HASH: &str = "2e3eb377881dca0f24c407abcc4b933ec3d66ecf";
        assert_eq!(config(&["--enforce", "--log", "/tmp/g"]).broker_cdhash, None, "a run by hand never names one");
        assert_eq!(from_json(DAEMON).unwrap().broker_cdhash, None, "absent by default, so every asker is still refused");
        let with = DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"broker_cdhash\": \"{}\"", HASH.to_uppercase()));
        assert_eq!(from_json(&with).unwrap().broker_cdhash, Some(policy::parse_cdhash(HASH).unwrap()), "either case is read");
        let zero = "0".repeat(40);
        for bad in ["2e3e", "zz3eb377881dca0f24c407abcc4b933ec3d66ecf", &format!("{HASH}0"), zero.as_str()] {
            let with = DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"broker_cdhash\": {bad:?}"));
            assert!(from_json(&with).is_err(), "{bad:?}");
        }
        let off = DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"broker\": false, \"broker_cdhash\": \"{HASH}\""));
        assert!(from_json(&off).unwrap_err().contains("broker_cdhash"), "broker_cdhash means something only with broker");
    }

    /// `network_filter_cdhash` pins the installed filter by its code
    /// directory hash, as `broker_cdhash` pins guard-broker: read in either
    /// case, refused when malformed or all zero, and refused without
    /// `network_service`, which it pins the caller of.
    #[test]
    fn only_a_configuration_file_may_pin_the_network_filter_by_its_code_hash() {
        const HASH: &str = "2e3eb377881dca0f24c407abcc4b933ec3d66ecf";
        let service = "\"quiet\": true, \"network_service\": \"local.guard.network\"";
        assert_eq!(config(&["--enforce", "--log", "/tmp/g"]).network_filter_cdhash, None, "a run by hand never names one");
        assert_eq!(from_json(DAEMON).unwrap().network_filter_cdhash, None, "absent by default, so the identifier alone admits");
        let with = |hash: &str| DAEMON.replace("\"quiet\": true", &format!("{service}, \"network_filter_cdhash\": {hash:?}"));
        assert_eq!(from_json(&with(&HASH.to_uppercase())).unwrap().network_filter_cdhash, Some(policy::parse_cdhash(HASH).unwrap()), "either case is read");
        assert_eq!(from_json(&with(HASH)).unwrap().network_service.as_deref(), Some("local.guard.network"));
        let zero = "0".repeat(40);
        for bad in ["2e3e", "zz3eb377881dca0f24c407abcc4b933ec3d66ecf", &format!("{HASH}0"), zero.as_str(), ""] {
            let err = from_json(&with(bad)).unwrap_err();
            assert!(err.contains("network_filter_cdhash"), "{bad:?}: {err}");
        }
        let unserved = DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"network_filter_cdhash\": \"{HASH}\""));
        assert!(from_json(&unserved).unwrap_err().contains("network_service"), "a pin means something only with the service");
    }

    /// A second daemon beside the installed one, given a configuration naming
    /// no socket, service, history, guards file or SSH agent, with `broker`
    /// off, takes none of the installed daemon's places.
    #[test]
    fn a_configuration_naming_no_shared_place_takes_none() {
        let second = r#"{"version": 1, "mode": "observe", "log": "/private/var/root/second/decisions.jsonl",
            "log_level": "all", "quiet": true, "run": "second", "roots": ["claude_code:path:/Users/Shared/second/agent-sh"],
            "consumers": ["ssh:platform:com.apple.ssh"], "broker": false}"#;
        let c = from_json(second).unwrap();
        assert_eq!((c.control_socket, c.control_service, c.network_service), (None, None, None));
        assert_eq!((c.history, c.guards, c.ssh_agent, c.broker, c.forward_blocks), (None, None, None, false, false));
        assert_eq!((c.mode, c.log_level, c.quiet), (Mode::Observe, LogLevel::All, true));
    }

    /// `guard_cdhash` names Guard's own `guard`, which R-008 lets read and
    /// move the broker store as root outside every session, read and
    /// refused as `broker_cdhash` is. Absent, no `guard` is admitted.
    #[test]
    fn only_a_configuration_file_may_name_guards_own_cdhash() {
        const HASH: &str = "9a3eb377881dca0f24c407abcc4b933ec3d66ec0";
        assert_eq!(config(&["--enforce", "--log", "/tmp/g"]).guard_cdhash, None, "a run by hand never names one");
        assert_eq!(from_json(DAEMON).unwrap().guard_cdhash, None, "absent by default, so no guard is admitted");
        let with = DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"guard_cdhash\": \"{}\"", HASH.to_uppercase()));
        assert_eq!(from_json(&with).unwrap().guard_cdhash, Some(policy::parse_cdhash(HASH).unwrap()), "either case is read");
        let zero = "0".repeat(40);
        for bad in ["9a3e", "zz3eb377881dca0f24c407abcc4b933ec3d66ec0", &format!("{HASH}0"), zero.as_str()] {
            let with = DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"guard_cdhash\": {bad:?}"));
            assert!(from_json(&with).unwrap_err().contains("guard_cdhash"), "{bad:?}");
        }
        let off = DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"broker\": false, \"guard_cdhash\": \"{HASH}\""));
        assert!(from_json(&off).unwrap().guard_cdhash.is_some(), "guard reads the store whether or not guard-broker's socket is served");
    }

    /// The network layer's switches: off, letting everything through
    /// untold, unless `--network`, by hand, or a configuration file's
    /// `network` section, turns it on; `--network-agents` and
    /// `--network-remote`, or their configuration file fields, mean
    /// something only with it told or on.
    #[test]
    fn the_network_switches_are_off_unless_given_and_checked() {
        use policy::net::Switch;
        let off = policy::net::Switches { network: Switch::Off, ..policy::net::Switches::default() };
        assert_eq!(config(&["--enforce", "--log", "/tmp/g"]).network, off, "a run by hand never judges by default");
        assert_eq!(from_json(DAEMON).unwrap().network, off, "an ordinary configuration file never judges by default either");
        let c = config(&["--enforce", "--log", "/tmp/g", "--network", "on", "--network-agents", "refused", "--network-remote", "refused"]);
        assert_eq!(c.network, policy::net::Switches { network: Switch::On, agents_refused: true, remote: Switch::On });
        let with = |extra: &str| DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"network\": {extra}"));
        let c = from_json(&with(r#"{"network": "told", "agents_refused": true, "remote": "off"}"#)).unwrap();
        assert_eq!(c.network, policy::net::Switches { network: Switch::Told, agents_refused: true, remote: Switch::Off });
        for bad in [
            &["--network", "yes"][..],
            &["--network-agents", "refused"],
            &["--network", "off", "--network-agents", "refused"],
            &["--network", "off", "--network-remote", "refused"],
            &["--network", "on", "--network-agents", "yes"],
            &["--network", "on", "--network-remote", "yes"],
            &["--network", "on", "--network", "on"],
        ] {
            let mut args = vec!["--enforce", "--log", "/tmp/g"];
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        for bad in [
            r#"{"network": "yes"}"#,
            r#"{"agents_refused": true}"#,
            r#"{"network": "off", "remote": "off"}"#,
            r#"{"network": "on", "remote": "yes"}"#,
            r#"{"network": "on", "elsewhere": 1}"#,
        ] {
            assert!(from_json(&with(bad)).is_err(), "{bad}");
        }
        assert!(USAGE.contains("--network off|told|on") && USAGE.contains("--network-agents told|refused") && USAGE.contains("--network-remote off|told|refused"));
    }

    /// R-033's setting: refused for the control port, suspension and the
    /// read port unless given, each of refused, told and off taken
    /// by a flag or a configuration file's key, the read port never
    /// stricter than the rest, and nothing named without the boundary.
    #[test]
    fn the_other_process_setting_is_refused_and_each_choice_works() {
        use policy::footholds::Setting::{Off, Refused, Told};
        let of = |setting, read_port| OtherProcess { setting, read_port };
        assert_eq!(OtherProcess::default(), of(Refused, Refused));
        assert_eq!(of(Refused, Refused).asked_by(true, Some("com.apple.ps")), of(Refused, Told), "ps lists every process");
        assert_eq!(of(Refused, Refused).asked_by(false, Some("com.apple.ps")), of(Refused, Refused));
        assert_eq!(of(Refused, Off).asked_by(true, Some("com.apple.top")), of(Refused, Off), "never stricter than was set");
        assert_eq!(config(&["--enforce", "--log", "/tmp/g"]).other_process, of(Refused, Refused), "a run by hand takes the default");
        assert_eq!(from_json(DAEMON).unwrap().other_process, of(Refused, Refused), "an ordinary configuration file does too");
        let by_hand = |extra: &[&str]| {
            let mut args = vec!["--enforce", "--log", "/tmp/g", "--credential-boundary"];
            args.extend_from_slice(extra);
            parse(&args).map(|c| match c {
                Command::Run(c) => c.other_process,
                other => panic!("expected a config, got {other:?}"),
            })
        };
        assert_eq!(by_hand(&["--other-process", "refused"]), Ok(of(Refused, Refused)));
        assert_eq!(by_hand(&["--other-process-read", "told"]), Ok(of(Refused, Told)));
        assert_eq!(by_hand(&["--other-process", "told"]), Ok(of(Told, Told)));
        assert_eq!(by_hand(&["--other-process", "off"]), Ok(of(Off, Off)), "off takes the read port with it");
        assert_eq!(by_hand(&["--other-process-read", "refused"]), Ok(of(Refused, Refused)));
        assert_eq!(by_hand(&["--other-process", "refused", "--other-process-read", "off"]), Ok(of(Refused, Off)));
        assert_eq!(by_hand(&["--other-process", "told", "--other-process-read", "told"]), Ok(of(Told, Told)));
        let with = |extra: &str| DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, {extra}"));
        assert_eq!(from_json(&with(r#""other_process": "told""#)).unwrap().other_process, of(Told, Told));
        assert_eq!(from_json(&with(r#""other_process": "off""#)).unwrap().other_process, of(Off, Off));
        assert_eq!(from_json(&with(r#""other_process_read": "refused""#)).unwrap().other_process, of(Refused, Refused));
        for bad in [
            &["--other-process", "on"][..],
            &["--other-process-read", "yes"],
            &["--other-process", "told", "--other-process-read", "refused"],
            &["--other-process", "off", "--other-process-read", "told"],
            &["--other-process", "told", "--other-process", "told"],
        ] {
            assert!(by_hand(bad).is_err(), "{bad:?}");
        }
        for bad in [
            r#""other_process": "on""#,
            r#""other_process": "told", "other_process_read": "refused""#,
            r#""other_process": "off", "other_process_read": "told""#,
        ] {
            assert!(from_json(&with(bad)).is_err(), "{bad}");
        }
        // Without the boundary nothing is subscribed, so naming a setting
        // means nothing; the default alone is no mistake.
        assert!(parse(&["--enforce", "--log", "/tmp/g", "--other-process", "told"]).is_err());
        let bare = |extra: &str| format!(r#"{{"version": 1, "mode": "enforce", "log": "/tmp/l", "roots": ["claude_code:file:claude"], "credential_boundary": false{extra}}}"#);
        assert!(from_json(&bare(r#", "other_process": "told""#)).is_err());
        assert!(from_json(&bare(r#", "other_process_read": "told""#)).is_err());
        assert_eq!(from_json(&bare("")).unwrap().other_process, of(Refused, Refused), "the default is no mistake");
        assert!(USAGE.contains("--other-process off|told|refused") && USAGE.contains("--other-process-read off|told|refused"));
        assert!(USAGE.contains("as ps does for the read port") && USAGE.contains("one record"), "the usage says how ps is told");
        assert!(USAGE.contains("a tool of Apple's that asks about") && USAGE.contains("other request is told on a record of its own"), "and that only an Apple tool's requests are folded");
        assert!(USAGE.contains("with it refused, Apple's ps\n  and top are treated so, and any other program is refused"), "and what a refused read port lets through");
    }

    /// What `guard status` is told is what is in force: the settings
    /// named with the boundary, and off without it, where nothing is
    /// subscribed to.
    #[test]
    fn the_other_process_setting_reported_is_off_without_the_boundary() {
        use policy::footholds::Setting::{Refused, Told};
        let s = OtherProcess { setting: Refused, read_port: Told };
        let on = s.reported(true);
        assert_eq!((on.setting.as_str(), on.read_port.as_str(), on.late, on.unrecorded, on.after_loss), ("refused", "told", 0, 0, 0));
        let off = s.reported(false);
        assert_eq!((off.setting.as_str(), off.read_port.as_str()), ("off", "off"));
        let hand = config(&["--enforce", "--log", "/tmp/g"]);
        assert!(!hand.credential_boundary);
        assert_eq!(hand.other_process.reported(hand.credential_boundary).setting, "off", "a run by hand without the boundary");
        assert_eq!(config(&["--enforce", "--log", "/tmp/g", "--credential-boundary"]).other_process.reported(true).setting, "refused");
    }

    /// R-042's setting is refused unless named, by a flag or a configuration
    /// file's key, with the credential boundary or without it, since an exec
    /// is judged either way; a word that is none of the three is refused; and
    /// what `guard status` is told is what is in force: off where only
    /// NOTIFY_EXEC runs, which refuses none.
    #[test]
    fn the_session_root_setting_is_refused_unless_named_and_reported_as_in_force() {
        use policy::footholds::Setting::{Off, Refused, Told};
        assert_eq!(policy::elevate::DEFAULT, Refused);
        assert_eq!(config(&["--enforce", "--log", "/tmp/g"]).session_root, Refused, "a run by hand takes the default");
        assert_eq!(from_json(DAEMON).unwrap().session_root, Refused, "an ordinary configuration file does too");
        let by_hand = |extra: &[&str]| {
            let mut args = vec!["--enforce", "--log", "/tmp/g"];
            args.extend_from_slice(extra);
            parse(&args).map(|c| match c {
                Command::Run(c) => c.session_root,
                other => panic!("expected a config, got {other:?}"),
            })
        };
        assert_eq!(by_hand(&["--session-root", "refused"]), Ok(Refused));
        assert_eq!(by_hand(&["--session-root", "told"]), Ok(Told));
        assert_eq!(by_hand(&["--session-root", "off"]), Ok(Off));
        assert_eq!(by_hand(&["--credential-boundary", "--session-root", "told"]), Ok(Told), "with the boundary too");
        for bad in [&["--session-root", "on"][..], &["--session-root", "Refused"], &["--session-root", ""], &["--session-root"], &["--session-root", "told", "--session-root", "told"]] {
            assert!(by_hand(bad).is_err(), "{bad:?}");
        }
        let with = |extra: &str| DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, {extra}"));
        assert_eq!(from_json(&with(r#""session_root": "told""#)).unwrap().session_root, Told);
        assert_eq!(from_json(&with(r#""session_root": "off""#)).unwrap().session_root, Off);
        assert_eq!(from_json(&with(r#""session_root": "refused""#)).unwrap().session_root, Refused);
        for bad in [r#""session_root": "on""#, r#""session_root": "Told""#, r#""session_root": """#, r#""session_root": 1"#, r#""session_root": true"#] {
            assert!(from_json(&with(bad)).is_err(), "{bad}");
        }
        let bare = |extra: &str| format!(r#"{{"version": 1, "mode": "enforce", "log": "/tmp/l", "roots": ["claude_code:file:claude"], "credential_boundary": false{extra}}}"#);
        assert_eq!(from_json(&bare(r#", "session_root": "told""#)).unwrap().session_root, Told, "an exec is judged without the boundary");
        for (extra, shown) in [(&[][..], "refused"), (&["--session-root", "told"], "told"), (&["--session-root", "off"], "off"), (&["--exec-events", "notify"], "off"), (&["--exec-events", "auth"], "refused")] {
            let mut args = vec!["--enforce", "--log", "/tmp/g"];
            args.extend_from_slice(extra);
            assert_eq!(config(&args).session_root_reported(), shown, "{extra:?}");
        }
        assert!(USAGE.contains("--session-root off|told|refused") && USAGE.contains("-k, -K, -l, -V and -h are let through"), "the usage says it");
    }

    /// R-038's setting is refused unless given, each of refused, told and
    /// off taken by a flag or a configuration file's key, given only with
    /// the boundary, and reported as off without it.
    #[test]
    fn the_path_lookalike_setting_is_refused_unless_given_and_each_choice_works() {
        use policy::footholds::Setting::{Off, Refused, Told};
        assert_eq!(config(&["--enforce", "--log", "/tmp/g"]).path_lookalike, Refused, "a run by hand takes the default");
        assert_eq!(from_json(DAEMON).unwrap().path_lookalike, Refused, "an ordinary configuration file does too");
        let by_hand = |extra: &[&str]| {
            let mut args = vec!["--enforce", "--log", "/tmp/g", "--credential-boundary"];
            args.extend_from_slice(extra);
            parse(&args).map(|c| match c {
                Command::Run(c) => c.path_lookalike,
                other => panic!("expected a config, got {other:?}"),
            })
        };
        assert_eq!(by_hand(&[]), Ok(Refused));
        for (given, want) in [("refused", Refused), ("told", Told), ("off", Off)] {
            assert_eq!(by_hand(&["--path-lookalike", given]), Ok(want), "{given}");
        }
        for bad in [&["--path-lookalike", "on"][..], &["--path-lookalike"], &["--path-lookalike", "told", "--path-lookalike", "told"]] {
            assert!(by_hand(bad).is_err(), "{bad:?}");
        }
        let with = |extra: &str| DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, {extra}"));
        for (given, want) in [("refused", Refused), ("told", Told), ("off", Off)] {
            assert_eq!(from_json(&with(&format!(r#""path_lookalike": "{given}""#))).unwrap().path_lookalike, want, "{given}");
        }
        for bad in [r#""path_lookalike": "on""#, r#""path_lookalike": """#, r#""path_lookalike": 1"#] {
            assert!(from_json(&with(bad)).is_err(), "{bad}");
        }
        assert!(parse(&["--enforce", "--log", "/tmp/g", "--path-lookalike", "told"]).is_err(), "named without the boundary");
        let bare = |extra: &str| format!(r#"{{"version": 1, "mode": "enforce", "log": "/tmp/l", "roots": ["claude_code:file:claude"], "credential_boundary": false{extra}}}"#);
        assert!(from_json(&bare(r#", "path_lookalike": "told""#)).is_err());
        assert_eq!(from_json(&bare("")).unwrap().path_lookalike, Refused, "the default is no mistake");
        assert_eq!(path_lookalike_reported(Told, true), "told");
        assert_eq!(path_lookalike_reported(Refused, true), "refused");
        assert_eq!(path_lookalike_reported(Refused, false), "off", "nothing is judged without the boundary");
        assert!(USAGE.contains("[--path-lookalike off|told|refused]") && USAGE.contains("--path-lookalike judges a session's putting a file"));
        assert!(USAGE.contains("A folder on the PATH that R-013 does not name is not\n  judged."), "the usage says what is not covered");
    }

    /// R-103's setting: told unless off is given, by a flag or a configuration
    /// file's key, with or without the boundary, and never refused.
    #[test]
    fn the_session_tools_setting_is_told_unless_off_is_given() {
        assert!(config(&["--enforce", "--log", "/tmp/g"]).session_tools);
        assert!(from_json(DAEMON).unwrap().session_tools);
        for (given, want) in [("told", true), ("off", false)] {
            assert_eq!(config(&["--enforce", "--log", "/tmp/g", "--session-tools", given]).session_tools, want, "{given}");
            let file = DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"session_tools\": \"{given}\""));
            assert_eq!(from_json(&file).unwrap().session_tools, want, "{given}");
        }
        for bad in [&["--session-tools", "refused"][..], &["--session-tools", "on"], &["--session-tools"], &["--session-tools", "told", "--session-tools", "off"]] {
            assert!(parse(&[&["--enforce", "--log", "/tmp/g"], bad].concat()).is_err(), "{bad:?}");
        }
        for bad in [r#""refused""#, r#""""#, "true"] {
            assert!(from_json(&DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"session_tools\": {bad}"))).is_err(), "{bad}");
        }
        assert!(USAGE.contains("[--session-tools off|told]") && USAGE.contains("--session-tools tells a session's run"));
    }

    /// R-044's setting: refused unless another is given, by a flag or a
    /// configuration file's key, and only with the boundary.
    #[test]
    fn the_traces_setting_is_refused_unless_given_and_each_choice_works() {
        use policy::footholds::Setting::{Off, Refused, Told};
        let boundary = ["--enforce", "--log", "/tmp/g", "--credential-boundary"];
        assert_eq!((config(&boundary).traces, from_json(DAEMON).unwrap().traces), (Refused, Refused));
        for (given, want) in [("off", Off), ("told", Told), ("refused", Refused)] {
            assert_eq!(config(&[&boundary[..], &["--traces", given]].concat()).traces, want, "{given}");
            let file = DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"traces\": \"{given}\""));
            assert_eq!(from_json(&file).unwrap().traces, want, "{given}");
        }
        for bad in [&["--traces", "on"][..], &["--traces"], &["--traces", "told", "--traces", "told"]] {
            assert!(parse(&[&boundary[..], bad].concat()).is_err(), "{bad:?}");
        }
        assert!(parse(&["--enforce", "--log", "/tmp/g", "--traces", "told"]).is_err(), "named without the boundary");
        assert!(from_json(&DAEMON.replace("\"quiet\": true", "\"quiet\": true, \"traces\": \"on\"")).is_err());
        assert!(USAGE.contains("[--traces off|told|refused]") && USAGE.contains("--traces judges a session's change to a record"));
    }

    /// R-045's setting: told unless off is given, by a flag or a configuration
    /// file's key, with or without the boundary, and never refused.
    #[test]
    fn the_disguise_setting_is_told_unless_off_is_given() {
        assert!(config(&["--enforce", "--log", "/tmp/g"]).disguise);
        assert!(from_json(DAEMON).unwrap().disguise);
        for (given, want) in [("told", true), ("off", false)] {
            assert_eq!(config(&["--enforce", "--log", "/tmp/g", "--disguise", given]).disguise, want, "{given}");
            let file = DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"disguise\": \"{given}\""));
            assert_eq!(from_json(&file).unwrap().disguise, want, "{given}");
        }
        for bad in [&["--disguise", "refused"][..], &["--disguise", "on"], &["--disguise"], &["--disguise", "told", "--disguise", "off"]] {
            assert!(parse(&[&["--enforce", "--log", "/tmp/g"], bad].concat()).is_err(), "{bad:?}");
        }
        for bad in [r#""refused""#, r#""""#, "true"] {
            assert!(from_json(&DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"disguise\": {bad}"))).is_err(), "{bad}");
        }
        assert!(USAGE.contains("[--disguise off|told]") && USAGE.contains("--disguise tells a file a session makes or runs"));
    }

    /// A configuration with the boundary off names none of the keys that mean
    /// something only with it: each is refused alone. The reach check's
    /// no-boundary configuration drops each, so this holds the list it drops.
    #[test]
    fn each_key_that_needs_the_boundary_is_refused_alone_without_it() {
        let bare = |extra: &str| format!(r#"{{"version": 1, "mode": "enforce", "log": "/tmp/l", "roots": ["claude_code:file:claude"], "credential_boundary": false{extra}}}"#);
        assert!(from_json(&bare("")).is_ok(), "the bare configuration is no mistake");
        for extra in [
            r#", "consumers": ["ssh:platform:com.apple.ssh"]"#,
            r#", "guards": "/Library/Application Support/Guard/guards.json""#,
            r#", "footholds": {"remote": "told"}"#,
            r#", "other_process": "told""#,
            r#", "other_process_read": "told""#,
            r#", "path_lookalike": "told""#,
            r#", "ssh_agent": {"accounts": [{"uid": 501}]}"#,
        ] {
            let err = from_json(&bare(extra)).unwrap_err();
            assert!(err.contains("credential_boundary"), "{extra}: {err}");
        }
    }

    /// R-036's setting is told unless given, a mount point is absolute, and
    /// a bad value, a mount point that is not, a setting given twice and a
    /// list past its bound are refused, by hand and in a configuration file.
    #[test]
    fn the_volume_setting_is_told_unless_given_and_checked() {
        use policy::footholds::Setting;
        let told = Volumes { setting: Setting::Told, own: Vec::new() };
        assert_eq!(config(&["--enforce", "--log", "/tmp/g"]).volumes, told, "a run by hand tells by default");
        assert_eq!(from_json(DAEMON).unwrap().volumes, told, "so does a configuration file");
        let c = config(&["--enforce", "--log", "/tmp/g", "--volumes", "refused", "--volume-own", "/Volumes/My Disk", "--volume-own", "/Volumes/Backup/"]);
        assert_eq!(c.volumes, Volumes { setting: Setting::Refused, own: vec!["/Volumes/My Disk".into(), "/Volumes/Backup/".into()] });
        for s in ["off", "told", "refused"] {
            assert_eq!(config(&["--enforce", "--log", "/tmp/g", "--volumes", s]).volumes.setting, Setting::parse(s).unwrap());
        }
        let own = config(&["--enforce", "--log", "/tmp/g", "--volume-own", "/Volumes/x"]).volumes;
        assert_eq!((own.setting, own.own.len()), (Setting::Told, 1), "a list alone leaves the setting as it was");
        let with = |extra: &str| DAEMON.replace("\"quiet\": true", &format!("\"quiet\": true, \"volumes\": {extra}"));
        let c = from_json(&with(r#"{"setting": "off", "own": ["/Volumes/My Disk"]}"#)).unwrap();
        assert_eq!(c.volumes, Volumes { setting: Setting::Off, own: vec!["/Volumes/My Disk".into()] });
        assert_eq!(from_json(&with("{}")).unwrap().volumes, told);
        let long = format!("/{}", "a".repeat(1024));
        for bad in [
            &["--volumes", "on"][..],
            &["--volumes", "Told"],
            &["--volumes", ""],
            &["--volumes", "told", "--volumes", "told"],
            &["--volume-own", "Volumes/x"],
            &["--volume-own", ""],
            &["--volume-own", "./x"],
            &["--volume-own", "/"],
            &["--volume-own", "//"],
            &["--volume-own", "/Volumes/x\ny"],
            &["--volume-own", &long],
        ] {
            let mut args = vec!["--enforce", "--log", "/tmp/g"];
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        let mut many = vec!["--enforce", "--log", "/tmp/g"];
        let mounts: Vec<String> = (0..=MAX_OWN_VOLUMES).map(|i| format!("/Volumes/v{i}")).collect();
        for m in &mounts {
            many.extend(["--volume-own", m.as_str()]);
        }
        assert!(parse(&many).is_err(), "past the bound");
        many.truncate(3 + 2 * MAX_OWN_VOLUMES);
        assert!(parse(&many).is_ok(), "at the bound");
        for bad in [
            r#"{"setting": "on"}"#,
            r#"{"setting": 1}"#,
            r#"{"own": ["Volumes/x"]}"#,
            r#"{"own": ["/"]}"#,
            r#"{"own": "/Volumes/x"}"#,
            r#"{"own": [1]}"#,
            r#"{"elsewhere": 1}"#,
        ] {
            assert!(from_json(&with(bad)).is_err(), "{bad}");
        }
        let too_many = serde_json::to_string(&serde_json::json!({ "own": mounts })).unwrap();
        assert!(from_json(&with(&too_many)).is_err(), "past the bound");
        assert!(USAGE.contains("--volumes off|told|refused") && USAGE.contains("--volume-own MOUNT"));
    }

    #[test]
    fn rules_and_consumers_are_described_as_they_are_given() {
        for spec in [
            "claude_code:team:Q6L2SF6YDW:com.anthropic.claude-code",
            "codex:signing:codex",
            "claude_code:file:claude",
            "self_test:path:/Library/Application Support/Guard/bin/guard-probe",
            "install_script:npm",
            "build_script:cargo",
            "build_script:python",
            "build_script:ruby",
        ] {
            assert_eq!(describe_root(&parse_root(spec).unwrap()), spec);
        }
        for spec in [
            "ssh:platform:com.apple.ssh",
            "gh:team:VEKTX9H2N7:gh",
            "gh:cdhash:0123456789abcdef0123456789abcdef01234567",
        ] {
            assert_eq!(describe_consumer(&policy::Consumer::parse(spec).unwrap()), spec);
        }
    }

    #[test]
    fn guards_need_the_boundary_an_absolute_path_and_are_given_once() {
        let c = config(&["--enforce", "--log", "/tmp/g", "--credential-boundary", "--guards", "/var/db/guard/guards.json"]);
        assert_eq!(c.guards, Some(PathBuf::from("/var/db/guard/guards.json")));
        assert_eq!(config(&["--enforce", "--log", "/tmp/g"]).guards, None);
        assert!(parse(&["--enforce", "--log", "/tmp/g", "--guards", "/var/db/g.json"]).is_err());
        assert!(parse(&["--enforce", "--log", "/tmp/g", "--credential-boundary", "--guards", "g.json"]).is_err());
        assert!(
            parse(&["--enforce", "--log", "/tmp/g", "--credential-boundary", "--guards", "/a", "--guards", "/b"]).is_err()
        );
    }

    #[test]
    fn the_credential_boundary_is_opt_in_and_given_once() {
        let c = config(&["--enforce", "--log", "/tmp/g.jsonl", "--credential-boundary"]);
        assert!(c.credential_boundary);
        assert!(parse(&["--enforce", "--log", "/tmp/g", "--credential-boundary", "--credential-boundary"]).is_err());
    }

    #[test]
    fn consumers_need_the_boundary_and_a_valid_spec() {
        let c = config(&[
            "--enforce",
            "--log",
            "/tmp/g",
            "--credential-boundary",
            "--consumer",
            "ssh:platform:com.apple.ssh",
            "--consumer",
            "git:team:59GAB85EFG:com.apple.git",
        ]);
        assert_eq!(c.consumers.len(), 2);
        assert_eq!(c.consumers[1].credential, policy::Credential::GitCredentials);
        assert!(minimal_has_no_consumers());
        let e = parse(&["--enforce", "--log", "/tmp/g", "--consumer", "ssh:platform:com.apple.ssh"]).unwrap_err();
        assert!(e.contains("--credential-boundary"), "{e}");
        let e = parse(&["--enforce", "--log", "/tmp/g", "--credential-boundary", "--consumer", "ssh:path:/usr/bin/ssh"]).unwrap_err();
        assert!(e.starts_with("--consumer"), "{e}");
    }

    #[test]
    fn the_slow_open_test_flag_is_opt_in_and_checked() {
        assert_eq!(config(&["--observe", "--log", "/tmp/g"]).slow_open, None);
        let c = config(&["--enforce", "--log", "/tmp/g", "--e9-slow-open", "/Users/Shared/e9/:250000"]);
        assert_eq!(
            c.slow_open,
            Some(("/Users/Shared/e9/".to_owned(), std::time::Duration::from_micros(250_000)))
        );
        for bad in ["Users/x:5", "/x:0", "/x:10000001", "/x", "/x:fast"] {
            assert!(parse(&["--enforce", "--log", "/tmp/g", "--e9-slow-open", bad]).is_err(), "{bad}");
        }
    }

    #[test]
    fn keeping_the_default_mute_set_is_a_test_only_flag_given_once() {
        assert!(!config(&["--enforce", "--log", "/tmp/g"]).keep_default_mutes);
        assert!(config(&["--enforce", "--log", "/tmp/g", "--test-keep-default-mutes"]).keep_default_mutes);
        let e = parse(&["--enforce", "--log", "/tmp/g", "--test-keep-default-mutes", "--test-keep-default-mutes"]).unwrap_err();
        assert!(e.contains("given twice"), "{e}");
        assert!(USAGE.contains("--test-keep-default-mutes"));
    }

    /// A run by hand serves no control socket unless this test flag asks, and
    /// then at the installed path, so that it can answer what a check asks of
    /// the installed daemon while that one is stopped.
    #[test]
    fn serving_the_control_socket_by_hand_is_a_test_flag_given_once() {
        assert_eq!(config(&["--enforce", "--log", "/tmp/g"]).control_socket, None);
        assert_eq!(
            config(&["--enforce", "--log", "/tmp/g", "--test-control-socket"]).control_socket,
            Some(PathBuf::from(control::paths::SOCKET))
        );
        let e = parse(&["--enforce", "--log", "/tmp/g", "--test-control-socket", "--test-control-socket"]).unwrap_err();
        assert!(e.contains("given twice"), "{e}");
        assert!(USAGE.contains("--test-control-socket"));
    }

    #[test]
    fn the_reconcile_interval_test_flag_is_opt_in_bounded_and_checked() {
        assert_eq!(config(&["--enforce", "--log", "/tmp/g"]).test_reconcile_interval_s, None);
        assert_eq!(config(&["--enforce", "--log", "/tmp/g", "--test-reconcile-interval-s", "20"]).test_reconcile_interval_s, Some(20));
        for bad in ["0", "3601", "-5", "soon"] {
            let e = parse(&["--enforce", "--log", "/tmp/g", "--test-reconcile-interval-s", bad]).unwrap_err();
            assert!(e.contains("--test-reconcile-interval-s"), "{bad}: {e}");
        }
        let e = parse(&["--enforce", "--log", "/tmp/g", "--test-reconcile-interval-s", "20", "--test-reconcile-interval-s", "30"]).unwrap_err();
        assert!(e.contains("given twice"), "{e}");
        assert!(USAGE.contains("--test-reconcile-interval-s"));
    }

    fn minimal_has_no_consumers() -> bool {
        config(&["--observe", "--log", "/tmp/g.jsonl"]).consumers.is_empty()
    }

    #[test]
    fn every_option_in_any_order() {
        let c = config(&[
            "--root",
            "claude_code:file:claude",
            "--exec-events",
            "notify",
            "--enforce",
            "--run",
            "e1-07",
            "--root",
            "codex:signing:codex",
            "--log",
            "/var/tmp/x.jsonl",
            "--root",
            "install_script:path:/usr/local/bin/npm",
            "--root",
            "install_script:npm",
        ]);
        assert_eq!(c.mode, Mode::Enforce);
        assert_eq!(c.run.as_deref(), Some("e1-07"));
        assert_eq!(c.exec_events, ExecEvents::Notify);
        assert_eq!(
            c.roots,
            vec![
                RootRule {
                    kind: AgentKind::ClaudeCode,
                    matcher: Matcher::FileName("claude".into())
                },
                RootRule {
                    kind: AgentKind::Codex,
                    matcher: Matcher::SigningId("codex".into())
                },
                RootRule {
                    kind: AgentKind::InstallScript,
                    matcher: Matcher::Path("/usr/local/bin/npm".into())
                },
                RootRule {
                    kind: AgentKind::InstallScript,
                    matcher: Matcher::NpmInstallScript
                },
            ]
        );
        // The npm rule is for install scripts only, and takes no value.
        assert!(parse_root("claude_code:npm").is_err());
        assert!(parse_root("install_script:npm:x").is_err());
        // The self-test's probe is named by path, and only by path.
        assert_eq!(
            parse_root("self_test:path:/Library/Application Support/Guard/bin/guard-probe"),
            Ok(RootRule {
                kind: AgentKind::SelfTest,
                matcher: Matcher::Path("/Library/Application Support/Guard/bin/guard-probe".into())
            })
        );
        assert!(parse_root("self_test:file:guard-probe").is_err());
        assert!(parse_root("self_test:signing:guard-probe").is_err());
    }

    #[test]
    fn mode_must_be_given_exactly_once() {
        assert!(parse(&["--log", "/tmp/g"]).unwrap_err().contains("no default mode"));
        assert!(parse(&["--observe", "--enforce", "--log", "/tmp/g"]).is_err());
        assert!(parse(&["--observe", "--observe", "--log", "/tmp/g"]).is_err());
    }

    #[test]
    fn log_is_required_once_and_needs_a_value() {
        assert!(parse(&["--observe"]).unwrap_err().contains("--log"));
        assert!(parse(&["--observe", "--log"]).is_err());
        assert!(parse(&["--log", "--observe"]).is_err());
        assert!(parse(&["--observe", "--log", "/a", "--log", "/b"]).is_err());
    }

    #[test]
    fn bad_values_are_refused() {
        assert!(parse(&["--observe", "--log", "/a", "--exec-events", "both"]).is_err());
        assert!(parse(&["--observe", "--log", "/a", "--run", ""]).is_err());
        assert!(parse(&["--observe", "--log", "/a", "--verbose"]).is_err());
        assert!(parse(&["--observe", "--log", "/a", "--exec-events", "auth", "--exec-events", "auth"]).is_err());
    }

    #[test]
    fn help_wins() {
        assert_eq!(parse(&["--help"]), Ok(Command::Help));
        assert_eq!(parse(&["--observe", "-h"]), Ok(Command::Help));
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_arguments_are_an_error_not_a_panic() {
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(vec![0x2f, 0xff, 0xfe]);
        let args = vec![OsString::from("--observe"), OsString::from("--log"), bad];
        assert!(parse_args(args).unwrap_err().contains("not UTF-8"));
    }

    #[test]
    fn root_rules_parse_and_check_their_values() {
        assert_eq!(
            parse_root("codex:path:/opt/a:b/codex"),
            Ok(RootRule {
                kind: AgentKind::Codex,
                matcher: Matcher::Path("/opt/a:b/codex".into())
            })
        );
        assert!(parse_root("claude_code:file:").is_err());
        assert!(parse_root("claude_code:file:bin/claude").is_err());
        assert!(parse_root("claude_code:path:claude").is_err());
        assert!(parse_root("claude_code:hash:abc").is_err());
        assert!(parse_root("claude:file:claude").is_err());
        assert!(parse_root("claude_code:file").is_err());
        assert!(parse_root("").is_err());
    }

    /// The rules the installer writes: Claude Code and Codex by team.
    #[test]
    fn team_rules_parse_and_check_the_team_id() {
        assert_eq!(
            parse_root("codex:team:2DC432GLL2:codex"),
            Ok(RootRule {
                kind: AgentKind::Codex,
                matcher: Matcher::Signed {
                    team_id: "2DC432GLL2".into(),
                    signing_id: "codex".into()
                }
            })
        );
        assert_eq!(
            parse_root("claude_code:team:Q6L2SF6YDW:com.anthropic.claude-code"),
            Ok(RootRule {
                kind: AgentKind::ClaudeCode,
                matcher: Matcher::Signed {
                    team_id: "Q6L2SF6YDW".into(),
                    signing_id: "com.anthropic.claude-code".into()
                }
            })
        );
        assert!(parse_root("codex:team:2DC432GLL2").is_err(), "no identifier");
        assert!(parse_root("codex:team:2DC432GLL2:").is_err(), "empty identifier");
        assert!(parse_root("codex:team:2dc432gll2:codex").is_err(), "lower case");
        assert!(parse_root("codex:team:2DC432GLL:codex").is_err(), "nine characters");
    }

    /// The agents a script may not start are those the agent roots name, by
    /// team, path, file name or signing identifier; never a script's or the
    /// self-test's root.
    #[test]
    fn the_agents_a_script_may_not_start_are_the_agent_roots() {
        let roots: Vec<RootRule> = [
            "claude_code:team:Q6L2SF6YDW:com.anthropic.claude-code",
            "codex:team:2DC432GLL2:codex",
            "claude_code:path:/Users/Shared/notices/agent-sh",
            "install_script:npm",
            "build_script:cargo",
            "self_test:path:/Library/Application Support/Guard/bin/guard-probe",
        ]
        .iter()
        .map(|r| parse_root(r).unwrap())
        .collect();
        let starts = |roots: &[RootRule], path: &str, signing_id: Option<&str>, team_id: Option<&str>, script: Option<&str>| {
            let token = model::ProcessToken::for_test(1, 1);
            starts_agent(
                roots,
                &lineage::Exec {
                    token,
                    prior_token: None,
                    parent_token: None,
                    path,
                    signing_id,
                    team_id,
                    npm_lifecycle_event: Some("postinstall"),
                    build_env: None,
                    script,
                    real_script: None,
                    dyld_env: false,
                    platform: false,
                    file: None,
                },
            )
        };
        let claude = "/Users/e2/.local/share/claude/versions/2.1.327";
        assert!(starts(&roots, claude, Some("com.anthropic.claude-code"), Some("Q6L2SF6YDW"), None));
        assert!(starts(&roots, "/opt/x/codex", Some("codex"), Some("2DC432GLL2"), None));
        assert!(starts(&roots, "/Users/Shared/notices/agent-sh", Some("com.apple.sh"), None, None));
        // An ad hoc copy claiming an agent's identifier, and everything else.
        assert!(!starts(&roots, "/tmp/codex", Some("codex"), None, None));
        assert!(!starts(&roots, "/bin/sh", Some("com.apple.sh"), None, None));
        assert!(!starts(&roots, "/w/target/debug/build/x-1/build-script-build", None, None, None));
        assert!(!starts(&roots, "/Library/Application Support/Guard/bin/guard-probe", None, None, None));
        let by_name = [parse_root("codex:file:codex").unwrap(), parse_root("claude_code:signing:claude").unwrap()];
        assert!(starts(&by_name, "/anywhere/codex", None, None, None));
        assert!(starts(&by_name, "/x/y", Some("claude"), None, None));
        // An agent that is a script, by the script its interpreter runs.
        let gemini = [parse_root("gemini_cli:script:/node_modules/@google/gemini-cli/bundle/gemini.js").unwrap()];
        let script = "/opt/homebrew/lib/node_modules/@google/gemini-cli/bundle/gemini.js";
        assert!(starts(&gemini, "/opt/homebrew/bin/node", None, None, Some(script)));
        assert!(!starts(&gemini, "/opt/homebrew/bin/node", None, None, Some("/Users/e2/w/index.js")));
    }

    /// The agents that are scripts are named by a pattern for the end of
    /// the script's path, at least a folder and a file long; only an agent
    /// may be, and the pattern reads back as it was given.
    #[test]
    fn script_roots_parse_and_describe_themselves() {
        for spec in [
            "gemini_cli:script:/node_modules/@google/gemini-cli/bundle/gemini.js",
            "copilot_cli:script:/node_modules/@github/copilot/npm-loader.js",
            "cursor_agent:script:/.local/share/cursor-agent/versions/*/index.js",
            "aider:script:/bin/aider",
            "openclaw:script:/node_modules/openclaw/openclaw.mjs",
            "cline:path:/**/node_modules/cline/bin/*",
            "kiro_cli:file:kiro-cli",
            "opencode:team:5NZ4Q7NXJ4:opencode",
        ] {
            assert_eq!(describe_root(&parse_root(spec).unwrap()), spec);
        }
        assert_eq!(parse_root("aider:script:/bin/aider").unwrap().kind, AgentKind::Aider);
        for bad in ["gemini_cli:script:gemini.js", "gemini_cli:script:/gemini.js", "install_script:script:/a/b", "self_test:script:/a/b"] {
            assert!(parse_root(bad).is_err(), "{bad}");
        }
        // Every one the installer writes is one guardd reads.
        let setup = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/guard-setup.sh")).unwrap();
        let written: Vec<&str> = setup
            .lines()
            .filter_map(|l| l.trim().strip_prefix('"')?.split('"').next())
            .filter(|s| s.contains(":script:/"))
            .collect();
        assert_eq!(written.len(), 12, "{written:?}");
        for spec in written {
            assert!(parse_root(spec).is_ok(), "{spec}");
        }
        assert!(setup.contains("\topencode:team:5NZ4Q7NXJ4:opencode \\"));
    }

    /// The roots the installer writes, by its own list.
    fn installers_agents() -> Vec<RootRule> {
        let setup = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/guard-setup.sh")).unwrap();
        let list = setup.split_once("\troots=\"$(printf '%s\\n' \\\n").unwrap().1.split_once("install_script:npm").unwrap().0;
        list.split_whitespace().filter(|w| *w != "\\").map(|w| parse_root(w.trim_matches('"')).expect(w)).collect()
    }

    /// Each agent's program or script where its maker's installer, npm, uv,
    /// pipx or Homebrew puts it on macOS starts its session; an editor, a
    /// terminal the developer's shell runs in, a program of the developer's
    /// own and a project in a folder of an agent's name do not.
    #[test]
    fn the_installers_roots_take_each_agent_and_nothing_that_shares_its_name() {
        let roots = installers_agents();
        let taken = |path: &str, signed: Option<(&str, &str)>, script: Option<&str>| {
            let token = model::ProcessToken::for_test(1, 1);
            let e = lineage::Exec {
                token,
                prior_token: None,
                parent_token: None,
                path,
                signing_id: signed.map(|s| s.1),
                team_id: signed.map(|s| s.0),
                npm_lifecycle_event: None,
                build_env: None,
                script,
                real_script: None,
                dyld_env: false,
                platform: false,
                file: None,
            };
            roots.iter().find(|r| r.matcher.matches(&e)).map(|r| r.kind)
        };
        let (node, python) = ("/opt/homebrew/bin/node", "/Users/e2/.local/share/uv/tools/aider-chat/bin/python3");
        for (kind, path, script) in [
            (AgentKind::CursorAgent, node, "/Users/e2/.local/share/cursor-agent/versions/2026.12.29-c9d2c23/index.js"),
            (AgentKind::CursorAgent, node, "/opt/homebrew/Caskroom/cursor-cli/2026.12.29-c9d2c23/dist-package/index.js"),
            (AgentKind::Aider, python, "/opt/homebrew/Cellar/aider/0.86.1/libexec/bin/aider"),
            (AgentKind::Aider, python, "/Users/e2/.local/share/uv/tools/aider-chat/bin/aider"),
            (AgentKind::Aider, python, "/Users/e2/.local/pipx/venvs/aider-chat/bin/aider"),
            (AgentKind::Cline, node, "/opt/homebrew/lib/node_modules/cline/bin/cline"),
            (AgentKind::Cline, node, "/opt/homebrew/lib/node_modules/cline/dist/cli.mjs"),
            (AgentKind::OpenClaw, node, "/Users/e2/.nvm/versions/node/v24.1.0/lib/node_modules/openclaw/openclaw.mjs"),
            (AgentKind::OpenClaw, node, "/opt/homebrew/lib/node_modules/openclaw/dist/index.js"),
            (AgentKind::OpenClaw, node, "/Users/e2/.openclaw/tools/node-v24.1.0/lib/node_modules/openclaw/dist/entry.js"),
        ] {
            assert_eq!(taken(path, None, Some(script)), Some(kind), "{script}");
        }
        for (kind, path) in [
            (AgentKind::KiroCli, "/Applications/Kiro CLI.app/Contents/MacOS/kiro-cli"),
            (AgentKind::KiroCli, "/Applications/Kiro CLI.app/Contents/MacOS/kiro-cli-chat"),
            (AgentKind::KiroCli, "/Applications/Amazon Q.app/Contents/MacOS/qchat"),
            (AgentKind::Cline, "/opt/homebrew/lib/node_modules/cline/bin/.cline"),
            (AgentKind::Cline, "/opt/homebrew/lib/node_modules/cline/node_modules/@cline/cli-darwin-arm64/bin/cline"),
        ] {
            assert_eq!(taken(path, None, None), Some(kind), "{path}");
        }
        for (path, script) in [
            ("/Applications/Cursor.app/Contents/MacOS/Cursor", None),
            ("/Applications/Cursor.app/Contents/MacOS/Cursor", Some("/Applications/Cursor.app/Contents/Resources/app/out/cli.js")),
            ("/Applications/Kiro.app/Contents/MacOS/Kiro", None),
            ("/Applications/Kiro.app/Contents/MacOS/Electron", Some("/Applications/Kiro.app/Contents/Resources/app/out/cli.js")),
            ("/Applications/Visual Studio Code.app/Contents/MacOS/Electron", None),
            ("/Applications/Kiro CLI.app/Contents/MacOS/kiro-cli-term", None),
            ("/Applications/Amazon Q.app/Contents/MacOS/qterm", None),
            ("/Users/e2/.local/bin/agent", None),
            ("/usr/local/bin/q", None),
            ("/Users/e2/go/bin/cline", None),
            ("/opt/homebrew/bin/copilot", None),
            (node, Some("/Users/e2/work/openclaw/dist/index.js")),
            (node, Some("/Users/e2/work/cline/bin/cline")),
            (node, Some("/Users/e2/work/cursor-agent/index.js")),
            (python, Some("/Users/e2/work/aider/main.py")),
        ] {
            assert_eq!(taken(path, None, script), None, "{path} {script:?}");
        }
    }

    #[test]
    fn default_run_id_is_the_compact_utc_start_time() {
        let t = UNIX_EPOCH + Duration::new(1_794_252_600, 123_000);
        assert_eq!(default_run_id(t), "20261109T193000Z");
        assert_eq!(default_run_id(UNIX_EPOCH), "19700101T000000Z");
    }
}
