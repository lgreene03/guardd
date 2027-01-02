//! Shared types for every crate in the workspace.
//!
//! Nothing here touches Endpoint Security or any other platform's interface.
//! A process is named by a key that every platform has, a pid and a
//! generation, with who it runs as beside it, all plain values, so recorded
//! events replay in tests on any machine.

use std::fmt;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[cfg(test)]
mod fuzz;
#[cfg(test)]
mod fuzz_tests;
pub mod name;
pub mod origin;
pub mod slot;

#[cfg(test)]
#[global_allocator]
static COUNTING: fuzz::counting::Counting = fuzz::counting::Counting;

pub use origin::{Notified, OriginClass, Profile, StartsAgent};
pub use slot::Slot;

/// Decision-log record format version. Bump it when a field changes meaning.
pub const SCHEMA: u32 = 1;

/// One process image, on any platform: its pid and a generation that
/// changes at every exec, so a process that execs, or a pid used again, is
/// a new key. On macOS the generation is the audit token's pidversion; on
/// Linux, the count `linux-client` keeps. `lineage` keys its tree by this
/// alone, so a process that changes its users, as `sudo` does before it
/// runs a command, stays itself.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct ProcessKey {
    pub pid: u32,
    pub generation: u32,
}

/// Who a process runs as, kept beside its key rather than in it: on macOS,
/// the rest of its audit token. Linux does not read these yet, so there
/// they are 0, which means unknown, not root, and nothing on Linux reads
/// them.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Users {
    /// The audit user: who logged in, whatever the process runs as now.
    pub auid: u32,
    /// The effective user.
    pub euid: u32,
    pub egid: u32,
    /// The real user.
    pub ruid: u32,
    pub rgid: u32,
    /// The audit session.
    pub asid: u32,
}

/// A process as a record names it: its key, and who it runs as.
///
/// Written as eight decimal fields joined by colons, in the order of macOS's
/// audit token, libbsm's: auid, euid, egid, ruid, rgid, pid, asid and
/// pidversion. On macOS that is the whole token, as logs have always held
/// it; on Linux, the pid and generation in the pid and pidversion places,
/// the rest 0. So every log reads to the same keys and users, whichever
/// platform wrote it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct ProcessToken {
    pub key: ProcessKey,
    pub users: Users,
}

impl ProcessToken {
    /// The eight written fields, in the order above. On macOS it is also
    /// the order of an audit token's own fields, so the edges that talk to
    /// the kernel hand it these and read a token with
    /// [`ProcessToken::from_fields`].
    pub fn fields(&self) -> [u32; 8] {
        let (k, u) = (&self.key, &self.users);
        [u.auid, u.euid, u.egid, u.ruid, u.rgid, k.pid, u.asid, k.generation]
    }

    /// The token the eight written fields name.
    pub fn from_fields(v: [u32; 8]) -> Self {
        ProcessToken {
            key: ProcessKey { pid: v[5], generation: v[7] },
            users: Users { auid: v[0], euid: v[1], egid: v[2], ruid: v[3], rgid: v[4], asid: v[6] },
        }
    }

    /// A token for tests: a developer's process on macOS, with only the pid
    /// and generation chosen.
    pub fn for_test(pid: u32, generation: u32) -> Self {
        ProcessToken::from_fields([501, 501, 20, 501, 20, pid, 100_000, generation])
    }
}

impl fmt::Display for ProcessToken {
    /// Eight decimal fields joined by colons, so a token reads and round-trips.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v = self.fields();
        write!(
            f,
            "{}:{}:{}:{}:{}:{}:{}:{}",
            v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParseTokenError(String);

impl fmt::Display for ParseTokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The written form is an audit token's, and the words stay as
        // they were.
        write!(f, "invalid audit token: {}", self.0)
    }
}

impl std::error::Error for ParseTokenError {}

impl FromStr for ProcessToken {
    type Err = ParseTokenError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut out = [0u32; 8];
        let mut n = 0;
        for part in s.split(':') {
            if n == 8 {
                return Err(ParseTokenError(format!("more than 8 fields in {s:?}")));
            }
            out[n] = part
                .parse()
                .map_err(|_| ParseTokenError(format!("field {n} of {s:?} is not a u32")))?;
            n += 1;
        }
        if n != 8 {
            return Err(ParseTokenError(format!("expected 8 fields in {s:?}, got {n}")));
        }
        Ok(ProcessToken::from_fields(out))
    }
}

impl Serialize for ProcessToken {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ProcessToken {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Answer allow to everything and log what policy would have done.
    Observe,
    /// Act on policy.
    Enforce,
}

/// The Endpoint Security event a record describes.
///
/// The NOTIFY kinds track lineage without a deadline. The four move kinds
/// reach a file under another name: a hard link, a rename, a clone, or an
/// exchange of two files' data. Unlink, create, truncate and copy are
/// judged for sessions by the main client and, when aimed at Guard, by the
/// self-protection client, whose are also the changes of mode, owner, flags,
/// attributes and ACL, and the signals to and control of Guard's processes.
/// A mount, and a remount, is judged for sessions by the main client, by
/// its mount point; and a bind of a Unix-domain socket, by where it binds.
/// An OpenSSH login and logout are only told, by the main client.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    AuthExec,
    AuthOpen,
    AuthUipcConnect,
    NotifyExec,
    NotifyFork,
    AuthLink,
    AuthRename,
    AuthClone,
    AuthExchangedata,
    AuthUnlink,
    AuthCreate,
    AuthTruncate,
    AuthSetmode,
    AuthSetowner,
    AuthSetflags,
    AuthSetextattr,
    AuthDeleteextattr,
    AuthSetacl,
    AuthSetattrlist,
    AuthCopyfile,
    AuthSignal,
    AuthProcSuspendResume,
    AuthGetTask,
    AuthMount,
    AuthRemount,
    AuthUipcBind,
    /// On Linux, a session's request that the kernel load a module.
    AuthModuleRequest,
    /// An OpenSSH login, successful or not: one per connection.
    NotifyOpensshLogin,
    NotifyOpensshLogout,
    /// On Linux, a remote login another service than OpenSSH's opened, as
    /// logind records it, and its end.
    NotifyRemoteLogin,
    NotifyRemoteLogout,
    /// A process's attach to another by `ptrace`, as Endpoint Security
    /// reports it: told only, since it cannot be refused, and one attempt
    /// can fire it several times.
    NotifyTrace,
    /// A session's changes to many files over an hour, counted by Guard on
    /// Linux, which names no one of them: told only.
    NotifyBulkChange,
    /// The bytes a session has sent, counted by Guard, past a limit (R-023):
    /// told only.
    NotifySent,
    /// A thread made in another process's task: told only.
    NotifyRemoteThreadCreate,
    /// A process's connection to an XPC service, as Endpoint Security reports
    /// it (`es_event_xpc_connect_t`, macOS 14): told only, and only for the
    /// services a probe has shown a session reaches the system's work by.
    NotifyXpcConnect,
    /// A process's opening of a driver, as Endpoint Security reports it
    /// (`es_event_iokit_open_t`): told only, and only for an input device.
    NotifyIokitOpen,
    /// An extended attribute removed from a file, as Endpoint Security reports
    /// it once it is done: told only, and only for the mark macOS puts on a
    /// downloaded file.
    NotifyDeleteextattr,
    /// A signal sent to a process, as Endpoint Security reports it once it is
    /// sent: told only, and only where a session stops a program outside it.
    NotifySignal,
    /// A background task item added, as the system's background task manager
    /// reports it (`es_event_btm_launch_item_add_t`, macOS 13): told only.
    NotifyBtmLaunchItemAdd,
    /// A background task item removed (`es_event_btm_launch_item_remove_t`).
    NotifyBtmLaunchItemRemove,
    /// A pause or an exception that came into force or stopped being in
    /// force, as the daemon found it: of no session.
    NotifyGuardChange,
    /// The last process of a session ended: the process acted, and is the
    /// target.
    NotifySessionEnd,
    /// On Windows, a session's touch of a file, told after it was done. The
    /// Windows kinds are only ever told but for `AuthWinAccess`.
    NotifyWinFile,
    /// On Windows, a session's touch of a registry key or value.
    NotifyWinRegistry,
    /// On Windows, a session's open or making of a named pipe.
    NotifyWinPipe,
    /// On Windows, a service or scheduled task a session made or changed.
    NotifyWinService,
    /// On Windows, a session's handle to another process or thread.
    NotifyWinHandle,
    /// On Windows, a session's connection to a sign-in service of this
    /// machine.
    NotifyWinConnect,
    /// On Windows, an access that Windows' own access check refused a session
    /// Guard started, by the token and the job Guard gave it: the one record
    /// of a refusal the observer's core makes, and only for what the system
    /// itself reported refused.
    AuthWinAccess,
}

impl EventKind {
    pub fn is_auth(self) -> bool {
        !matches!(
            self,
            EventKind::NotifyExec
                | EventKind::NotifyFork
                | EventKind::NotifyOpensshLogin
                | EventKind::NotifyOpensshLogout
                | EventKind::NotifyRemoteLogin
                | EventKind::NotifyRemoteLogout
                | EventKind::NotifyTrace
                | EventKind::NotifyBulkChange
                | EventKind::NotifySent
                | EventKind::NotifyRemoteThreadCreate
                | EventKind::NotifyXpcConnect
                | EventKind::NotifyIokitOpen
                | EventKind::NotifyDeleteextattr
                | EventKind::NotifySignal
                | EventKind::NotifyBtmLaunchItemAdd
                | EventKind::NotifyBtmLaunchItemRemove
                | EventKind::NotifyGuardChange
                | EventKind::NotifySessionEnd
                | EventKind::NotifyWinFile
                | EventKind::NotifyWinRegistry
                | EventKind::NotifyWinPipe
                | EventKind::NotifyWinService
                | EventKind::NotifyWinHandle
                | EventKind::NotifyWinConnect
        )
    }

    /// A kind only Windows has.
    pub fn is_windows(self) -> bool {
        matches!(
            self,
            EventKind::NotifyWinFile
                | EventKind::NotifyWinRegistry
                | EventKind::NotifyWinPipe
                | EventKind::NotifyWinService
                | EventKind::NotifyWinHandle
                | EventKind::NotifyWinConnect
                | EventKind::AuthWinAccess
        )
    }

    /// A background task item added or removed.
    pub fn is_launch_item(self) -> bool {
        matches!(self, EventKind::NotifyBtmLaunchItemAdd | EventKind::NotifyBtmLaunchItemRemove)
    }

    /// A remote login or logout, OpenSSH's or another service's.
    pub fn is_login(self) -> bool {
        matches!(self, EventKind::NotifyOpensshLogin | EventKind::NotifyOpensshLogout | EventKind::NotifyRemoteLogin | EventKind::NotifyRemoteLogout)
    }

    /// A link, rename, clone or exchange.
    pub fn is_move(self) -> bool {
        matches!(
            self,
            EventKind::AuthLink | EventKind::AuthRename | EventKind::AuthClone | EventKind::AuthExchangedata
        )
    }
}

/// What policy decided.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow,
    Deny,
    /// Allow, but the event is worth recording against its agent session.
    Log,
}

/// What was actually answered to the kernel.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    Allow,
    Deny,
}

impl Verdict {
    /// The answer this verdict produces in a given mode.
    pub fn answer(self, mode: Mode) -> Answer {
        match (mode, self) {
            (Mode::Enforce, Verdict::Deny) => Answer::Deny,
            _ => Answer::Allow,
        }
    }
}

/// Which coding agent, or install script, a process tree belongs to: the
/// source of its origin. Its class ([`AgentKind::class`]) says how far the
/// rules trust it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentKind {
    ClaudeCode,
    Codex,
    InstallScript,
    /// `guard self-test`'s probe, which stands in for an agent so the
    /// developer can see the boundary hold. Its opens meet the boundary
    /// exactly as an agent's do.
    SelfTest,
    /// A package's build code, run on the developer's Mac while a
    /// dependency is built: a Cargo build script or a Python package build.
    /// Treated as an install script is: no exception and no pause ever
    /// covers it.
    BuildScript,
    GeminiCli,
    CopilotCli,
    #[serde(rename = "opencode")]
    OpenCode,
    /// Cursor's agent on the command line, `cursor-agent`.
    CursorAgent,
    Aider,
    /// Kiro CLI, and Amazon Q Developer CLI, which it came from.
    KiroCli,
    /// Cline on the command line.
    Cline,
    #[serde(rename = "openclaw")]
    OpenClaw,
    /// A CI job's step, whose session `guard-session` opens through
    /// `guardd-linux`'s control socket. No root rule matches it: only an
    /// opened session has it.
    CiStep,
    /// A remote login's session: what sshd's per-session program runs for
    /// whoever logged in over SSH. No root rule names it: lineage starts
    /// one only while the remote switch is on, at the first image a marked
    /// `sshd-session` executes that is not sshd's own code.
    Remote,
    /// What a content handler, a program that reads what others send it,
    /// such as a browser, starts that is not its own code. Only while the
    /// content switch is on, and only for the handlers the configuration
    /// names.
    Content,
    /// What a process listening beyond loopback starts: only while the
    /// exposed switch is on, and only once a listing of the sockets has
    /// found it listening.
    Exposed,
}

impl AgentKind {
    /// What started the session, in words: "Claude Code".
    pub fn describe(self) -> &'static str {
        match self {
            AgentKind::ClaudeCode => "Claude Code",
            AgentKind::Codex => "Codex",
            AgentKind::InstallScript => "a package's install script",
            AgentKind::SelfTest => "Guard's self-test",
            AgentKind::BuildScript => "a package build script",
            AgentKind::GeminiCli => "Gemini CLI",
            AgentKind::CopilotCli => "GitHub Copilot CLI",
            AgentKind::OpenCode => "OpenCode",
            AgentKind::CursorAgent => "Cursor's agent",
            AgentKind::Aider => "Aider",
            AgentKind::KiroCli => "Kiro CLI",
            AgentKind::Cline => "Cline",
            AgentKind::OpenClaw => "OpenClaw",
            AgentKind::CiStep => "a CI job's step",
            AgentKind::Remote => "an SSH login",
            AgentKind::Content => "a content handler",
            AgentKind::Exposed => "a listener beyond loopback",
        }
    }

    /// Whether its class is [`OriginClass::Package`]: code a package brought
    /// with it, run while installing or building. What the rules allow such
    /// a session is its [`Profile`]'s to say, not this.
    pub fn is_script(self) -> bool {
        self.class() == OriginClass::Package
    }

    /// Whether its class is [`OriginClass::Agent`]: a coding agent, which a
    /// session whose profile says so may not start (R-012).
    pub fn is_agent(self) -> bool {
        self.class() == OriginClass::Agent
    }
}

/// The lineage tag on a process: which agent session it belongs to.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AgentTag {
    pub kind: AgentKind,
    /// Lineage names it by its root's key, as `PID.GENERATION`.
    pub session: String,
    /// The process whose exec started the session: its key names the root,
    /// and its users are kept so the tag is written as it always was.
    pub root_token: ProcessToken,
    /// For a script started inside an agent's session: that session. The
    /// script has a session of its own, so it never borrows an exception
    /// or a pause the agent's session has; this keeps the link, so the
    /// agent is still told about the script's refusals. Absent in earlier
    /// logs, and on every tag that is not a script's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer: Option<Outer>,
}

/// The agent session a script was started in.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Outer {
    pub kind: AgentKind,
    pub session: String,
    /// The kind of a session of code from outside further out, where that
    /// outer session is itself inside one, as an agent's is inside a login:
    /// so that a session two deep is held by the stricter of its own
    /// profile and that one's too. Only a remote login's fills it today, since
    /// its roots alone start sessions of their own; inside a content handler's
    /// or a listener's child's session an agent stays in that session, so a
    /// script there is one deep. Absent in earlier logs, and wherever there is
    /// none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outside: Option<AgentKind>,
}

impl AgentTag {
    /// Whether this belongs to `session`: as its own, or as a script
    /// started inside it.
    pub fn in_session(&self, session: &str) -> bool {
        self.session == session || self.outer.as_ref().is_some_and(|o| o.session == session)
    }
}

/// A process as Endpoint Security, or another platform's events, report it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    /// Its key, and who it runs as.
    pub token: ProcessToken,
    pub path: String,
    pub signing_id: Option<String>,
    pub team_id: Option<String>,
    /// The rest of the code identity, so that consumer allowances can be
    /// re-derived. Absent from older records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<CodeInfo>,
}

/// The parts of a process's code identity beyond its signing and team IDs.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CodeInfo {
    /// The code directory hash, 40 lower-case hex digits.
    pub cdhash: String,
    pub platform: bool,
    /// The code-signing flags, as `kern/cs_blobs.h` defines them.
    pub cs_flags: u32,
}

/// What the event acts on: a new image for exec, a file for open, a socket
/// for connect, a source and destination for a link, rename, clone or
/// exchange.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Target {
    Process(ProcessInfo),
    File {
        path: String,
        /// For an open recognised as a protected file by its inode: the
        /// protected path that inode was first seen at.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        alias_of: Option<String>,
    },
    Socket {
        path: String,
        /// For a connect recognised as an agent socket by its inode: the
        /// agent socket's path when that inode was first seen.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        alias_of: Option<String>,
    },
    Move {
        source: String,
        destination: String,
        /// The source is a folder, which can carry protected files with it.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        folder: bool,
        /// For an end recognised as a protected file by its inode: the
        /// protected path that inode was first seen at.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_alias_of: Option<String>,
        /// As `source_alias_of`; or, for a destination that is the file a
        /// dotfile link to a file that runs code later leads to, the link's
        /// own path.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        destination_alias_of: Option<String>,
        /// For a session's rename refused under the bulk-change rule
        /// (R-014): the file it replaces was one of the changes counted, so
        /// its block names that file, not the source. Absent in earlier
        /// logs, and on every other move.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        counted_destination: bool,
    },
    /// A signal sent to a process, or a suspend, resume or task-port request
    /// on it: `signal` is 0 for the latter.
    Signal { process: ProcessInfo, signal: i32 },
    /// A remote login or logout, as Endpoint Security reports an OpenSSH
    /// one (`es_event_openssh_login_t`, `es_event_openssh_logout_t`).
    Login {
        /// The login succeeded; true for a logout.
        success: bool,
        /// What became of it: `auth_success`, a refusal such as
        /// `auth_fail_passwd` or `invalid_user`, or `logout`; on Linux
        /// also `found_open` and `found_ended`, a login found open, or
        /// found ended, when Guard read logind's sessions again after a gap,
        /// and `found_closing`, one found that logind was closing, its
        /// person gone.
        result: String,
        /// The connection's source address as reported, and its kind:
        /// `ipv4`, `ipv6`, `named_socket` or `none`.
        source: String,
        source_kind: String,
        /// The account name given.
        user: String,
        /// Its user ID, where Endpoint Security knows it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uid: Option<u32>,
        /// On Linux, where the login is read from logind: the PAM service
        /// that opened it, `sshd` for an OpenSSH login, and logind's
        /// session. Absent on macOS.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session: Option<String>,
    },
    /// The XPC service a process connected to (`es_event_xpc_connect_t`): its
    /// name, and the kind of domain it was looked up in as the header names
    /// them (`system`, `user`, `login`, `session`, `pid`, `manager`, `port`
    /// or `gui`). The connecting process is the record's actor. It names the
    /// service, not what was asked of it. For a driver opened
    /// (`es_event_iokit_open_t`), its user client's class, in the domain
    /// `iokit`.
    Service { name: String, domain: String },
    /// A background task item (`es_btm_launch_item_t`): its type as the
    /// header names it (`user_item`, `app`, `login_item`, `agent`, `daemon`),
    /// the URL or path it was registered at, and the executable the event
    /// names, empty where it names none. The process that asked for it is the
    /// record's actor. Which of these fields a macOS release fills is not
    /// verified until the probe has run.
    LaunchItem {
        item_type: String,
        item: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        executable: String,
    },
    /// On Windows, a registry key, and the value of it the act is on, if one:
    /// `operation` is `read`, `set`, `create`, `delete`, `rename_key` or
    /// `rename_value`.
    WinRegistry {
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<String>,
        operation: String,
    },
    /// On Windows, a service or a scheduled task: `kind` is `service` or
    /// `task`, `image` the program it runs as its change gave it.
    WinService { kind: String, name: String, image: String },
    /// A pause or an exception, and what became of it.
    GuardChange {
        act: GuardAct,
        guard: Guard,
        /// The file an exception covers, where it was when it was given.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        /// Or the host it covers.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        /// Who an exception lets through, in words.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<String>,
        /// The account that gave an exception, by user ID, where the guards
        /// file names it. It names none for a pause, and who ended one early
        /// is not known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uid: Option<u32>,
        /// When it ends, or was to end.
        until: String,
    },
}

/// What became of a pause or an exception.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardAct {
    /// Given, or its end moved.
    Given,
    /// Found in force as the daemon started, or as it could read the guards
    /// file again.
    InForce,
    /// Ended before its time.
    Ended,
    /// No longer applied, since the daemon cannot read the guards file.
    Unread,
    /// Its time came.
    RanOut,
}

/// Which developer guard let an agent session's open through: a scoped
/// exception, which allows it, or a pause, which observes rather than
/// denies it. Absent when no guard applied, and from older records.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Guard {
    Exception,
    Pause,
}

/// The network layer's rule (`policy::net::RULE`), whose connect records a
/// guard may shape.
pub const NETWORK_RULE: &str = "R-023";

/// The rule that tells what a session runs, named here for those who read
/// records and cannot depend on `policy`.
pub const PROGRAMS_RULE: &str = "R-103";

/// One line of the decision log.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Record {
    pub schema: u32,
    pub ts: String,
    pub run: String,
    pub seq: u64,
    pub mode: Mode,
    pub event: EventKind,
    pub msg_version: u32,
    pub actor: ProcessInfo,
    pub target: Target,
    pub parent_token: Option<ProcessToken>,
    pub responsible_token: Option<ProcessToken>,
    pub agent: Option<AgentTag>,
    pub marker: Option<String>,
    pub would: Verdict,
    pub sent: Answer,
    pub cache: bool,
    pub rule: Option<String>,
    pub latency_us: u64,
    pub case: Option<String>,
    /// For an agent session's open: the developer guard that let it through,
    /// if one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<Guard>,
    /// For the exec that starts an agent session: the names, never the
    /// values, of the credential variables in its environment, as
    /// `guard-launch` would judge them. Empty for a session started through
    /// `guard-launch`, or one whose environment carried none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credential_env: Vec<String>,
    /// For an exec: `npm_lifecycle_event` from its environment, when set,
    /// which is how an install script is recognised. Absent from older
    /// records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub npm_lifecycle_event: Option<String>,
    /// For an exec: the names, never the values, of the package marker
    /// variables in its environment (a Python build's, or Deno's for a
    /// lifecycle script), joined by commas. Older records hold the first
    /// alone, and the oldest none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_env: Option<String>,
    /// For an exec refused for Guard's sake (R-008), or one that asked
    /// launchd, cron or at (R-017) or another application (R-018) to run
    /// something: its first arguments, argv[0] first, each cut to a
    /// kilobyte. For a record of R-016 on a socket, the server it judged
    /// when that is no terminal multiplexer, one name: `ssh`, `nvim` or
    /// `emacs`. For a record of R-023 on a session's connection or send,
    /// one line: why its destination was classed so; and for one of how much
    /// a session has sent, which count that is and its bytes. For a record of a
    /// mount or remount on macOS: the volume's filesystem type, its mount
    /// flags in hexadecimal and, for an APFS volume alone, what it is
    /// mounted from. For a refusal `guard-broker` reported (R-031), the
    /// policy's name for it. For a refusal of R-014 that is not the
    /// one that passed the limit, `cooling` or `uncounted`; for a record of R-013
    /// on Linux of what a package manager changed, `system packages`; for a record of it
    /// that tells of a session started in a home folder, one line: how fast it
    /// changed files. Empty for every other record, R-021's among them, since
    /// dscl's carry a password, and absent from older records.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// For a touch of a decoy credential Guard planted (R-030): the decoy's
    /// identifier in the register, never what it holds. R-030 refuses
    /// nothing, so `rule` stays the rule that decided the event, where
    /// another did, and is R-030 where none did.
    /// Absent from every other record, and from older logs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary: Option<String>,
    /// For a decoy's touch the watchdog answered, the worker having taken
    /// the message after its due time: `sent` is the late
    /// path's answer, which may differ from the decision in `would`. Absent
    /// from every other record, and from older logs.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub late: bool,
    /// For a session's refusal that tripped the probing tripwire: each
    /// session it tripped, its own or one around it, with what was done.
    /// Empty for every other record, and absent from older records.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tripwire: Vec<Tripped>,
    /// On macOS at log level `all`: the event's Mach absolute time as
    /// Endpoint Security gave it, so that two daemons' records of one event
    /// can be compared. Absent at every other level, on Linux, and from
    /// older logs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mach_time: Option<u64>,
    /// For the exec that starts a session whose kind has a project: the
    /// folder it started in, as the daemon noted it for its bulk-change
    /// count. Absent from every other record, from a session's root with no
    /// project, and from older logs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// For the exec that starts an install or build script's session: the
    /// package its environment says it is of. The script can set that to
    /// anything, so no rule reads it. Absent otherwise, and from older logs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_package: Option<ClaimedPackage>,
    /// For an open: whether its flags can change the file, writing,
    /// appending or truncating. Absent when false, for every other record,
    /// and from older logs, where it was not kept.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub wrote: bool,
    /// For an open: whether its flags empty the file first. Implies `wrote`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub trunc: bool,
}

/// A package by what a script's own environment says of it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ClaimedPackage {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// What the probing tripwire did to a session that tripped it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TripAction {
    /// The developer was told.
    Told,
    /// Told, and every process of the session stopped until resumed.
    Paused,
    /// Told, and every process of the session ended.
    Stopped,
}

impl TripAction {
    pub fn name(self) -> &'static str {
        match self {
            TripAction::Told => "told",
            TripAction::Paused => "paused",
            TripAction::Stopped => "stopped",
        }
    }
}

/// A session that tripped the probing tripwire: refused `count` different
/// things within `window_s` seconds, `threshold` being the most it may.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Tripped {
    /// The session, as its refusals' tags name it.
    pub session: String,
    pub kind: AgentKind,
    pub action: TripAction,
    pub count: u32,
    pub threshold: u32,
    pub window_s: u64,
    /// The processes stopped or ended; none when told.
    pub processes: u32,
    /// Whether a decoy's touch, R-030, charged this trip, whatever the
    /// record's own rule: never shown to the session this trip is of, only to
    /// the developer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub from_canary: bool,
    /// For a session paused at the analyser's request, the detector that
    /// asked, by its reason id, where the tripwire did not trip it. Absent
    /// from every trip by refusals, and from older records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RecordError {
    Schema(u32),
    ObserveSentDeny,
    SentDisagreesWithVerdict { would: Verdict, sent: Answer },
    NotifyWithDeny,
    EmptyRun,
    BadTimestamp(String),
    /// A guard is recorded only on an open by an agent session, or on its
    /// network connection under [`NETWORK_RULE`].
    GuardOutsideAgentOpen,
    /// Credential variable names are recorded only on the exec that starts
    /// an agent session.
    CredentialEnvOutsideSessionExec,
    /// An npm lifecycle event is recorded only on an exec.
    LifecycleEventOutsideExec,
    /// Only a script's session is started inside another, and only inside
    /// an agent's, not another script's.
    OuterOnNonScript,
    /// A counted destination is recorded only on a session's rename.
    CountedDestinationOutsideSessionRename,
    /// A login's target goes only with a login or logout, and they only
    /// with it.
    LoginMismatch,
    /// A service's target goes only with an XPC connection or a driver opened,
    /// and they only with it.
    ServiceMismatch,
    /// A launch item's target goes only with a background task item's add or
    /// remove, and they only with it.
    LaunchItemMismatch,
    /// A pause's or an exception's target goes only with a change of them, of
    /// no session, and they only with it.
    GuardChangeMismatch,
    /// A session's end names the session and the process it ended with, and
    /// no rule.
    SessionEndMismatch,
    /// A decoy's touch always names a rule: R-030, or the one that decided.
    CanaryWithoutRule,
    /// The probing tripwire is recorded only on a session's refusal.
    TripwireOutsideSessionRefusal,
    /// A removed extended attribute's notice is of a file.
    RemovedAttributeMismatch,
    /// A project is recorded only on the exec that starts a session.
    ProjectOutsideSessionRootExec,
    /// A claimed package is recorded only on the exec that starts an install
    /// or build script's session.
    ClaimedPackageOutsideScriptStart,
    /// Whether an open writes or truncates is recorded only on an open, and
    /// a truncating open writes.
    OpenFlagsOutsideOpen,
    /// A Windows kind goes only with the targets that fit it, a Windows target
    /// only with a Windows kind, and an access Windows refused is a refusal.
    WinMismatch,
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecordError::Schema(v) => write!(f, "schema {v} is not {SCHEMA}"),
            RecordError::ObserveSentDeny => write!(f, "observe mode answered deny"),
            RecordError::SentDisagreesWithVerdict { would, sent } => {
                write!(f, "enforce mode: would={would:?} but sent={sent:?}")
            }
            RecordError::NotifyWithDeny => write!(f, "a notify event cannot be denied"),
            RecordError::EmptyRun => write!(f, "run id is empty"),
            RecordError::BadTimestamp(ts) => write!(f, "ts {ts:?} is not RFC 3339 UTC"),
            RecordError::GuardOutsideAgentOpen => write!(f, "a guard is recorded on something other than an agent session's open or network connection"),
            RecordError::CredentialEnvOutsideSessionExec => {
                write!(f, "credential variable names are recorded on something other than an agent session's exec")
            }
            RecordError::LifecycleEventOutsideExec => {
                write!(f, "an npm lifecycle event is recorded on something other than an exec")
            }
            RecordError::OuterOnNonScript => {
                write!(f, "an outer session is recorded on a tag that is not a script's, or inside a script's")
            }
            RecordError::CountedDestinationOutsideSessionRename => {
                write!(f, "a counted destination is recorded on something other than an agent session's rename")
            }
            RecordError::LoginMismatch => write!(f, "a login's target goes only with a login or logout event, and they only with it"),
            RecordError::ServiceMismatch => write!(f, "a service's target goes only with an XPC connection or a driver opened, and they only with it"),
            RecordError::LaunchItemMismatch => write!(f, "a launch item's target goes only with a background task item's add or remove, and they only with it"),
            RecordError::GuardChangeMismatch => write!(f, "a pause's or an exception's target goes only with a change of them, outside every session, and they only with it"),
            RecordError::SessionEndMismatch => write!(f, "a session's end is recorded outside every session, with a rule or with no process"),
            RecordError::CanaryWithoutRule => write!(f, "a decoy's touch is recorded with no rule"),
            RecordError::TripwireOutsideSessionRefusal => write!(f, "the tripwire is recorded on something other than a session's refusal"),
            RecordError::RemovedAttributeMismatch => write!(f, "a removed extended attribute is recorded on something other than a file"),
            RecordError::ProjectOutsideSessionRootExec => write!(f, "a project is recorded on something other than the exec that starts a session"),
            RecordError::ClaimedPackageOutsideScriptStart => write!(f, "a claimed package is recorded on something other than the exec that starts a script's session"),
            RecordError::OpenFlagsOutsideOpen => write!(f, "an open's writing or truncating is recorded on something other than an open, or a truncating open that does not write"),
            RecordError::WinMismatch => write!(f, "a Windows kind is recorded with a target that does not fit it, or a Windows target with another kind"),
        }
    }
}

impl std::error::Error for RecordError {}

impl Record {
    /// Whether this tells of a run that has a record of its own: what a command
    /// does, and on macOS a named program too, is told beside the exec's record,
    /// with the kind as its one argument. Whoever counts runs counts the other.
    pub fn beside_its_run(&self) -> bool {
        self.rule.as_deref() == Some(PROGRAMS_RULE) && !self.args.is_empty()
    }

    /// Check the invariants that hold for every record, whatever produced it.
    pub fn validate(&self) -> Result<(), RecordError> {
        if self.schema != SCHEMA {
            return Err(RecordError::Schema(self.schema));
        }
        if self.run.is_empty() {
            return Err(RecordError::EmptyRun);
        }
        if !looks_like_rfc3339_utc(&self.ts) {
            return Err(RecordError::BadTimestamp(self.ts.clone()));
        }
        if !self.event.is_auth() && self.sent == Answer::Deny {
            return Err(RecordError::NotifyWithDeny);
        }
        // The network layer's own record (R-023, a connect on the Mac) is the
        // one other decision a developer's guard shapes: a host exception
        // or the pause.
        let guarded_event = self.event == EventKind::AuthOpen || (self.event == EventKind::AuthUipcConnect && self.rule.as_deref() == Some(NETWORK_RULE));
        if self.guard.is_some() && (!guarded_event || self.agent.is_none()) {
            return Err(RecordError::GuardOutsideAgentOpen);
        }
        if !self.credential_env.is_empty()
            && (!matches!(self.event, EventKind::AuthExec | EventKind::NotifyExec) || self.agent.is_none())
        {
            return Err(RecordError::CredentialEnvOutsideSessionExec);
        }
        if (self.npm_lifecycle_event.is_some() || self.build_env.is_some())
            && !matches!(self.event, EventKind::AuthExec | EventKind::NotifyExec)
        {
            return Err(RecordError::LifecycleEventOutsideExec);
        }
        if matches!(self.target, Target::Move { counted_destination: true, .. })
            && (self.event != EventKind::AuthRename || self.agent.is_none())
        {
            return Err(RecordError::CountedDestinationOutsideSessionRename);
        }
        if matches!(self.target, Target::Login { .. }) != self.event.is_login() {
            return Err(RecordError::LoginMismatch);
        }
        if matches!(self.target, Target::Service { .. }) != matches!(self.event, EventKind::NotifyXpcConnect | EventKind::NotifyIokitOpen) {
            return Err(RecordError::ServiceMismatch);
        }
        if matches!(self.target, Target::LaunchItem { .. }) != self.event.is_launch_item() {
            return Err(RecordError::LaunchItemMismatch);
        }
        let changed = self.event == EventKind::NotifyGuardChange;
        if matches!(self.target, Target::GuardChange { .. }) != changed || (changed && (self.agent.is_some() || self.rule.is_some())) {
            return Err(RecordError::GuardChangeMismatch);
        }
        if self.event == EventKind::NotifySessionEnd && (self.agent.is_none() || self.rule.is_some() || !matches!(self.target, Target::Process(_))) {
            return Err(RecordError::SessionEndMismatch);
        }
        if self.event == EventKind::NotifyDeleteextattr && !matches!(self.target, Target::File { .. }) {
            return Err(RecordError::RemovedAttributeMismatch);
        }
        if !win_pairs(self) {
            return Err(RecordError::WinMismatch);
        }
        if self.canary.is_some() && self.rule.is_none() {
            return Err(RecordError::CanaryWithoutRule);
        }
        if !self.tripwire.is_empty() && (self.agent.is_none() || self.rule.is_none()) {
            return Err(RecordError::TripwireOutsideSessionRefusal);
        }
        let root_exec = matches!(self.event, EventKind::AuthExec | EventKind::NotifyExec)
            && matches!((&self.agent, &self.target), (Some(tag), Target::Process(p)) if p.token == tag.root_token);
        if self.project.is_some() && !root_exec {
            return Err(RecordError::ProjectOutsideSessionRootExec);
        }
        if self.claimed_package.is_some() && !(root_exec && self.agent.as_ref().is_some_and(|t| t.kind.is_script())) {
            return Err(RecordError::ClaimedPackageOutsideScriptStart);
        }
        if ((self.wrote || self.trunc) && self.event != EventKind::AuthOpen) || (self.trunc && !self.wrote) {
            return Err(RecordError::OpenFlagsOutsideOpen);
        }
        // A script's session inside a session that does not nest, or an
        // agent's or the probe's inside a remote login, whose roots start
        // sessions of their own: no other tag has an outer session.
        if let Some(tag) = &self.agent
            && let Some(outer) = &tag.outer
            && !(tag.kind.profile().nests && !outer.kind.profile().nests)
            && !(!tag.kind.profile().nests && outer.kind.profile().roots_start_sessions)
        {
            return Err(RecordError::OuterOnNonScript);
        }
        match self.mode {
            Mode::Observe if self.sent != Answer::Allow => Err(RecordError::ObserveSentDeny),
            Mode::Enforce if !self.late && self.would.answer(Mode::Enforce) != self.sent => {
                Err(RecordError::SentDisagreesWithVerdict {
                    would: self.would,
                    sent: self.sent,
                })
            }
            _ => Ok(()),
        }
    }
}

/// Whether a record's kind and target fit as the Windows kinds say: each
/// Windows kind has the targets it is made with, a Windows-only target goes
/// with no other kind, and an access Windows refused is observed to be a
/// refusal (`AuthWinAccess`: enforce mode, would deny, sent deny).
fn win_pairs(r: &Record) -> bool {
    let fits = match r.event {
        EventKind::NotifyWinFile => matches!(r.target, Target::File { .. }),
        EventKind::NotifyWinRegistry => matches!(r.target, Target::WinRegistry { .. }),
        EventKind::NotifyWinPipe | EventKind::NotifyWinConnect => matches!(r.target, Target::Socket { .. }),
        EventKind::NotifyWinService => matches!(r.target, Target::WinService { .. }),
        EventKind::NotifyWinHandle => matches!(r.target, Target::Signal { .. }),
        EventKind::AuthWinAccess => matches!(r.target, Target::File { .. } | Target::WinRegistry { .. }),
        _ => !matches!(r.target, Target::WinRegistry { .. } | Target::WinService { .. }),
    };
    fits && (r.event != EventKind::AuthWinAccess || (r.mode == Mode::Enforce && r.would == Verdict::Deny && r.sent == Answer::Deny))
}

/// The nonce from an exec of the `marker` program, if this exec is one.
///
/// `marker` is run as `marker <nonce>`, so the nonce is in its arguments and
/// visible to the Endpoint Security client at exec time.
pub fn marker_nonce(path: &str, args: &[String]) -> Option<String> {
    let name = path.rsplit('/').next()?;
    if name != "marker" {
        return None;
    }
    let nonce = args.get(1)?;
    is_valid_nonce(nonce).then(|| nonce.clone())
}

/// A nonce is 32 lowercase hex characters (128 bits).
pub fn is_valid_nonce(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// RFC 3339 UTC with microseconds, for example `2026-11-09T19:30:00.000123Z`.
pub fn rfc3339_utc(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let micros = d.subsec_micros();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (y, m, day) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}.{micros:06}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// One line to standard error, as `eprintln!` writes it, but never a panic:
/// a line that cannot be written, as on a full volume, is let go, so a
/// daemon's log can never stop the daemon.
#[macro_export]
macro_rules! stderr_line {
    ($($arg:tt)*) => {{
        use ::std::io::Write as _;
        let _ = ::std::writeln!(::std::io::stderr(), $($arg)*);
    }};
}

/// The latest time any of Guard's files or wires may give, in Unix
/// seconds: the last second RFC 3339's four-digit year writes,
/// 9999-12-31T23:59:59Z, and far within what a system's clock holds.
pub const LATEST_UNIX: u64 = 253_402_300_799;

/// RFC 3339 UTC, whole seconds only, from a plain Unix epoch second
/// count rather than a [`SystemTime`]. Exists so that a caller holding
/// an untrusted or bug-influenced count, too large to become a
/// [`SystemTime`] at all on some platforms, never has to turn it into
/// one first: `SystemTime::UNIX_EPOCH + Duration::from_secs(secs)`
/// panics once `secs` is large enough, where this function's own plain
/// integer arithmetic cannot.
pub fn rfc3339_utc_from_unix_secs(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (y, m, day) = civil_from_days(days);
    format!("{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}.000000Z", rem / 3_600, (rem % 3_600) / 60, rem % 60)
}

/// Days since 1970-01-01 to a proleptic Gregorian date (Howard Hinnant's
/// algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn looks_like_rfc3339_utc(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && s.ends_with('Z')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn sample(mode: Mode, would: Verdict, sent: Answer) -> Record {
        let actor = ProcessInfo {
            pid: 4242,
            token: ProcessToken::for_test(4242, 7),
            path: "/bin/zsh".into(),
            signing_id: Some("com.apple.zsh".into()),
            team_id: None,
            code: None,
        };
        Record {
            late: false,
            schema: SCHEMA,
            ts: "2026-11-09T19:30:00.000123Z".into(),
            run: "r1".into(),
            seq: 0,
            mode,
            event: EventKind::AuthExec,
            msg_version: 8,
            actor: actor.clone(),
            target: Target::Process(actor),
            parent_token: Some(ProcessToken::for_test(4000, 1)),
            responsible_token: None,
            agent: None,
            marker: None,
            would,
            sent,
            cache: false,
            credential_env: Vec::new(),
            npm_lifecycle_event: None,
            build_env: None,
            args: Vec::new(),
            rule: None,
            guard: None,
            latency_us: 12,
            case: None,
            canary: None,
            tripwire: Vec::new(),
            mach_time: None,
            project: None,
            claimed_package: None,
            wrote: false,
            trunc: false,
        }
    }

    /// An event's Mach time is written last and read back; a record without
    /// one is written without the field.
    #[test]
    fn an_events_mach_time_is_written_last_and_absent_unless_given() {
        let mut r = sample(Mode::Enforce, Verdict::Allow, Answer::Allow);
        let plain = serde_json::to_string(&r).unwrap();
        assert!(!plain.contains("mach_time"), "{plain}");
        r.mach_time = Some(1_234_567_890_123);
        let line = serde_json::to_string(&r).unwrap();
        assert!(line.ends_with(r#","mach_time":1234567890123}"#), "{line}");
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), r);
        assert_eq!(serde_json::from_str::<Record>(&plain).unwrap().mach_time, None);
    }

    fn session_root_exec() -> Record {
        let mut r = sample(Mode::Enforce, Verdict::Log, Answer::Allow);
        r.event = EventKind::AuthExec;
        let root = ProcessToken::for_test(4656, 9104);
        r.target = Target::Process(ProcessInfo { pid: 4656, token: root, path: "/usr/local/bin/claude".into(), signing_id: None, team_id: None, code: None });
        r.agent = Some(AgentTag { kind: AgentKind::ClaudeCode, session: "4656.9104".into(), root_token: root, outer: None });
        r
    }

    /// A session's start names the folder it started in, only on the exec
    /// that starts it; every other record is written without it.
    #[test]
    fn a_session_start_names_its_project_and_no_other_record_may() {
        let mut r = session_root_exec();
        let plain = serde_json::to_string(&r).unwrap();
        assert!(!plain.contains("project"), "{plain}");
        r.project = Some("/Users/dev/work/app".into());
        assert_eq!(r.validate(), Ok(()));
        let line = serde_json::to_string(&r).unwrap();
        assert!(line.ends_with(r#","project":"/Users/dev/work/app"}"#), "{line}");
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), r);
        assert_eq!(serde_json::from_str::<Record>(&plain).unwrap().project, None);
        let mut notify = r.clone();
        notify.event = EventKind::NotifyExec;
        assert_eq!(notify.validate(), Ok(()));
        let mut open = r.clone();
        open.event = EventKind::AuthOpen;
        assert_eq!(open.validate(), Err(RecordError::ProjectOutsideSessionRootExec));
        let mut outside = r.clone();
        outside.agent = None;
        assert_eq!(outside.validate(), Err(RecordError::ProjectOutsideSessionRootExec));
        let mut other = r.clone();
        if let Some(tag) = &mut other.agent {
            tag.root_token = ProcessToken::for_test(1, 1);
        }
        assert_eq!(other.validate(), Err(RecordError::ProjectOutsideSessionRootExec), "an exec that is not the session's root");
        let mut file = r;
        file.target = Target::File { path: "/x".into(), alias_of: None };
        assert_eq!(file.validate(), Err(RecordError::ProjectOutsideSessionRootExec));
    }

    /// The start of a script's session may name the package it claims, and
    /// no other record: not an agent's start, nor a later exec.
    #[test]
    fn only_a_scripts_start_names_the_package_it_claims() {
        let mut r = session_root_exec();
        r.claimed_package = Some(ClaimedPackage { name: "left-pad".into(), version: Some("1.3.1".into()) });
        assert_eq!(r.validate(), Err(RecordError::ClaimedPackageOutsideScriptStart), "an agent's start");
        for kind in [AgentKind::InstallScript, AgentKind::BuildScript] {
            r.agent.as_mut().unwrap().kind = kind;
            assert_eq!(r.validate(), Ok(()));
        }
        let line = serde_json::to_string(&r).unwrap();
        assert!(line.ends_with(r#","claimed_package":{"name":"left-pad","version":"1.3.1"}}"#), "{line}");
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), r);
        let bare = Record { claimed_package: Some(ClaimedPackage { name: "left-pad".into(), version: None }), ..r.clone() };
        assert!(serde_json::to_string(&bare).unwrap().ends_with(r#","claimed_package":{"name":"left-pad"}}"#));
        let mut later = r.clone();
        later.agent.as_mut().unwrap().root_token = ProcessToken::for_test(1, 1);
        for wrong in [later, Record { event: EventKind::AuthOpen, ..r }] {
            assert_eq!(wrong.validate(), Err(RecordError::ClaimedPackageOutsideScriptStart), "{wrong:?}");
        }
    }

    /// An open says whether its flags write and whether they truncate, each
    /// left out when false; a truncating open writes, and no other event
    /// says either.
    #[test]
    fn an_open_says_whether_it_wrote_or_truncated_and_no_other_event_may() {
        let mut r = sample(Mode::Enforce, Verdict::Allow, Answer::Allow);
        r.event = EventKind::AuthOpen;
        r.target = Target::File { path: "/Users/dev/a".into(), alias_of: None };
        let plain = serde_json::to_string(&r).unwrap();
        assert!(!plain.contains("wrote") && !plain.contains("trunc"), "{plain}");
        r.wrote = true;
        assert_eq!(r.validate(), Ok(()));
        let line = serde_json::to_string(&r).unwrap();
        assert!(line.ends_with(r#","wrote":true}"#), "{line}");
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), r);
        r.trunc = true;
        let line = serde_json::to_string(&r).unwrap();
        assert!(line.ends_with(r#","wrote":true,"trunc":true}"#), "{line}");
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), r);
        assert_eq!(r.validate(), Ok(()));
        assert!(!serde_json::from_str::<Record>(&plain).unwrap().wrote);
        let mut trunc_only = r.clone();
        trunc_only.wrote = false;
        assert_eq!(trunc_only.validate(), Err(RecordError::OpenFlagsOutsideOpen));
        for event in [EventKind::AuthExec, EventKind::AuthCreate, EventKind::AuthUnlink, EventKind::NotifyExec] {
            let mut other = r.clone();
            other.event = event;
            assert_eq!(other.validate(), Err(RecordError::OpenFlagsOutsideOpen), "{event:?}");
            other.trunc = false;
            assert_eq!(other.validate(), Err(RecordError::OpenFlagsOutsideOpen), "{event:?} writing");
        }
    }

    /// The refusal that trips the probing tripwire carries each session it
    /// tripped; every other record is written without it, and a tripwire
    /// goes only on a session's refusal.
    #[test]
    fn a_refusal_that_trips_the_tripwire_names_the_session_and_what_was_done() {
        let mut r = sample(Mode::Enforce, Verdict::Deny, Answer::Deny);
        r.event = EventKind::AuthOpen;
        r.target = Target::File { path: "/Users/a/.aws/credentials".into(), alias_of: None };
        r.rule = Some("R-001".into());
        r.agent = Some(AgentTag {
            kind: AgentKind::ClaudeCode,
            session: "4656.9104".into(),
            root_token: ProcessToken::for_test(4656, 9104),
            outer: None,
        });
        let plain = serde_json::to_string(&r).unwrap();
        assert!(!plain.contains("tripwire"), "absent unless tripped: {plain}");
        r.tripwire = vec![Tripped {
            session: "4656.9104".into(),
            kind: AgentKind::ClaudeCode,
            action: TripAction::Paused,
            count: 5,
            threshold: 5,
            window_s: 600,
            processes: 3,
            from_canary: false,
            by: None,
        }];
        assert_eq!(r.validate(), Ok(()));
        let line = serde_json::to_string(&r).unwrap();
        assert!(
            line.ends_with(r#","tripwire":[{"session":"4656.9104","kind":"claude_code","action":"paused","count":5,"threshold":5,"window_s":600,"processes":3}]}"#),
            "{line}"
        );
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), r);
        let mut outside = r.clone();
        outside.agent = None;
        assert_eq!(outside.validate(), Err(RecordError::TripwireOutsideSessionRefusal));
        let mut unruled = r;
        unruled.rule = None;
        assert_eq!(unruled.validate(), Err(RecordError::TripwireOutsideSessionRefusal));
    }

    /// A login is told: allowed, recorded with its rule, never refused, and
    /// its target goes only with a login or logout.
    #[test]
    fn a_login_record_round_trips_and_keeps_its_shape() {
        let mut r = sample(Mode::Enforce, Verdict::Log, Answer::Allow);
        r.event = EventKind::NotifyOpensshLogin;
        r.rule = Some("R-025".into());
        r.target = Target::Login {
            success: false,
            result: "auth_fail_passwd".into(),
            source: "192.168.64.1".into(),
            source_kind: "ipv4".into(),
            user: "visitor".into(),
            uid: None,
            service: None,
            session: None,
        };
        assert_eq!(r.validate(), Ok(()));
        let line = serde_json::to_string(&r).unwrap();
        assert!(line.contains(r#""event":"notify_openssh_login""#) && line.contains(r#""type":"login""#), "{line}");
        assert!(!line.contains("\"uid\""), "an unknown user ID is left out: {line}");
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), r);
        assert!(!EventKind::NotifyOpensshLogin.is_auth() && !EventKind::NotifyOpensshLogout.is_auth());
        let mut denied = r.clone();
        denied.sent = Answer::Deny;
        assert_eq!(denied.validate(), Err(RecordError::NotifyWithDeny));
        let mut elsewhere = r.clone();
        elsewhere.event = EventKind::AuthOpen;
        assert_eq!(elsewhere.validate(), Err(RecordError::LoginMismatch));
        let mut bare = r;
        bare.target = Target::File { path: "/x".into(), alias_of: None };
        assert_eq!(bare.validate(), Err(RecordError::LoginMismatch));
    }

    /// A decoy's touch answered by the watchdog is recorded
    /// as late, with the late answer, which may differ from the worker's
    /// decision; every other record keeps its decision and its answer one.
    #[test]
    fn a_late_answer_is_marked_and_may_differ_from_the_decision() {
        let mut r = sample(Mode::Enforce, Verdict::Allow, Answer::Deny);
        r.rule = Some("R-030".into());
        r.canary = Some("0123456789abcdef".into());
        assert!(matches!(r.validate(), Err(RecordError::SentDisagreesWithVerdict { .. })));
        r.late = true;
        assert_eq!(r.validate(), Ok(()));
        let line = serde_json::to_string(&r).unwrap();
        assert!(line.contains(r#""late":true"#), "{line}");
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), r);
        assert!(!serde_json::to_string(&sample(Mode::Enforce, Verdict::Allow, Answer::Allow)).unwrap().contains("\"late\""));
    }

    /// On Linux a login is recorded from logind: its service and logind's
    /// session are named too, and a record without them, as the Mac
    /// writes, is written without the fields.
    #[test]
    fn a_linux_login_names_its_service_and_session() {
        let mut r = sample(Mode::Enforce, Verdict::Log, Answer::Allow);
        r.event = EventKind::NotifyOpensshLogin;
        r.rule = Some("R-025".into());
        r.target = Target::Login {
            success: true,
            result: "auth_success".into(),
            source: "127.0.0.1".into(),
            source_kind: "ipv4".into(),
            user: "gfoot".into(),
            uid: Some(1001),
            service: Some("sshd".into()),
            session: Some("7".into()),
        };
        assert_eq!(r.validate(), Ok(()));
        let line = serde_json::to_string(&r).unwrap();
        assert!(line.contains(r#""service":"sshd""#) && line.contains(r#""session":"7""#), "{line}");
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), r);
        let mac = line.replace(r#","service":"sshd","session":"7""#, "");
        let read: Record = serde_json::from_str(&mac).unwrap();
        assert!(matches!(&read.target, Target::Login { service: None, session: None, .. }));
        assert_eq!(serde_json::to_string(&read).unwrap(), mac, "written back byte for byte");
    }

    #[test]
    fn token_round_trips_through_text() {
        let t = ProcessToken::from_fields([1, 2, 3, 4, 5, 6, 7, 4_294_967_295]);
        let s = t.to_string();
        assert_eq!(s, "1:2:3:4:5:6:7:4294967295");
        assert_eq!(s.parse::<ProcessToken>().unwrap(), t);
        assert_eq!((t.users.auid, t.users.euid, t.key.pid), (1, 2, 6));
        assert_eq!(t.key.generation, 4_294_967_295);
    }

    /// Each written field lands in its own place and comes back from it:
    /// the key in the pid and pidversion places, the users in the rest.
    #[test]
    fn every_written_field_has_one_place() {
        let v = [10, 11, 12, 13, 14, 15, 16, 17];
        let t = ProcessToken::from_fields(v);
        assert_eq!(t.key, ProcessKey { pid: 15, generation: 17 });
        assert_eq!(t.users, Users { auid: 10, euid: 11, egid: 12, ruid: 13, rgid: 14, asid: 16 });
        assert_eq!(t.fields(), v);
        for i in 0..8 {
            let mut one = [0; 8];
            one[i] = u32::MAX;
            assert_eq!(ProcessToken::from_fields(one).fields(), one, "field {i}");
            assert_ne!(ProcessToken::from_fields(one), ProcessToken::default(), "field {i}");
        }
        // A process known by its key alone is written with its users as 0.
        let linux = ProcessToken { key: ProcessKey { pid: 200, generation: 3 }, users: Users::default() };
        assert_eq!(linux.to_string(), "0:0:0:0:0:200:0:3");
    }

    #[test]
    fn token_rejects_bad_text() {
        assert!("1:2:3".parse::<ProcessToken>().is_err());
        assert!("1:2:3:4:5:6:7:8:9".parse::<ProcessToken>().is_err());
        assert!("1:2:3:4:5:6:7:x".parse::<ProcessToken>().is_err());
        assert!("".parse::<ProcessToken>().is_err());
    }

    #[test]
    fn record_serialises_with_its_core_field_names() {
        let r = sample(Mode::Observe, Verdict::Log, Answer::Allow);
        let v = serde_json::to_value(&r).unwrap();
        let obj = v.as_object().unwrap();
        assert_eq!(obj.len(), 19);
        assert_eq!(obj["mode"], "observe");
        assert_eq!(obj["event"], "auth_exec");
        assert_eq!(obj["target"]["type"], "process");
        assert_eq!(obj["parent_token"], "501:501:20:501:20:4000:100000:1");
        let back: Record = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(back, r);
        for key in [
            "schema",
            "ts",
            "run",
            "seq",
            "mode",
            "event",
            "msg_version",
            "actor",
            "target",
            "parent_token",
            "responsible_token",
            "agent",
            "marker",
            "would",
            "sent",
            "cache",
            "rule",
            "latency_us",
            "case",
        ] {
            assert!(obj.contains_key(key), "missing key {key}");
        }
    }

    /// R-033's two notices have names of their own in the written form, and
    /// are notify events, answered by no one.
    #[test]
    fn the_notices_of_other_processes_are_named_and_are_not_auth() {
        for (kind, name) in [(EventKind::NotifyTrace, "notify_trace"), (EventKind::NotifyRemoteThreadCreate, "notify_remote_thread_create")] {
            assert!(!kind.is_auth() && !kind.is_login() && !kind.is_move(), "{name}");
            assert_eq!(serde_json::to_string(&kind).unwrap(), format!("\"{name}\""));
            assert_eq!(serde_json::from_str::<EventKind>(&format!("\"{name}\"")).unwrap(), kind);
        }
        for kind in [EventKind::AuthGetTask, EventKind::AuthProcSuspendResume, EventKind::AuthSignal] {
            assert!(kind.is_auth(), "{kind:?}");
        }
    }

    /// A request that the Linux kernel load a module can be refused, so its
    /// kind is an auth event's, with a name of its own in the written form.
    #[test]
    fn a_module_request_is_named_and_is_auth() {
        let kind = EventKind::AuthModuleRequest;
        assert!(kind.is_auth() && !kind.is_move() && !kind.is_windows());
        assert_eq!(serde_json::to_string(&kind).unwrap(), "\"auth_module_request\"");
        assert_eq!(serde_json::from_str::<EventKind>("\"auth_module_request\"").unwrap(), kind);
    }

    /// The three notices of the system's services (an XPC connection, a
    /// background task item added or removed) have names of their own in the
    /// written form, are notify events, and come after R-033's two.
    #[test]
    fn the_notices_of_system_services_are_named_and_are_not_auth() {
        let kinds = [
            (EventKind::NotifyXpcConnect, "notify_xpc_connect"),
            (EventKind::NotifyIokitOpen, "notify_iokit_open"),
            (EventKind::NotifyBtmLaunchItemAdd, "notify_btm_launch_item_add"),
            (EventKind::NotifyBtmLaunchItemRemove, "notify_btm_launch_item_remove"),
        ];
        for (kind, name) in kinds {
            assert!(!kind.is_auth() && !kind.is_login() && !kind.is_move(), "{name}");
            assert_eq!(serde_json::to_string(&kind).unwrap(), format!("\"{name}\""));
            assert_eq!(serde_json::from_str::<EventKind>(&format!("\"{name}\"")).unwrap(), kind);
        }
        assert!(EventKind::NotifyBtmLaunchItemAdd.is_launch_item() && EventKind::NotifyBtmLaunchItemRemove.is_launch_item());
        assert!(!EventKind::NotifyXpcConnect.is_launch_item() && !EventKind::NotifyRemoteThreadCreate.is_launch_item());
    }

    /// A pause or an exception is recorded with a kind and a target of its
    /// own, of no session and under no rule, and reads back as written.
    #[test]
    fn a_pause_and_an_exception_go_only_with_their_event() {
        let mut r = sample(Mode::Enforce, Verdict::Allow, Answer::Allow);
        r.event = EventKind::NotifyGuardChange;
        r.target = Target::GuardChange { act: GuardAct::Given, guard: Guard::Pause, path: None, host: None, to: None, uid: Some(501), until: "2026-11-16T12:00:00.000000Z".into() };
        r.agent = None;
        assert_eq!(r.validate(), Ok(()));
        assert!(!r.event.is_auth());
        let line = serde_json::to_string(&r).unwrap();
        assert!(line.contains(r#""event":"notify_guard_change""#), "{line}");
        assert!(line.contains(r#""target":{"type":"guard_change","act":"given","guard":"pause","uid":501,"until":"2026-11-16T12:00:00.000000Z"}"#), "{line}");
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), r);
        for (act, name) in [(GuardAct::InForce, "in_force"), (GuardAct::Ended, "ended"), (GuardAct::Unread, "unread"), (GuardAct::RanOut, "ran_out")] {
            assert_eq!(serde_json::to_string(&act).unwrap(), format!("\"{name}\""));
        }
        let tagged = Record { agent: session_root_exec().agent, ..r.clone() };
        let ruled = Record { rule: Some("R-001".into()), ..r.clone() };
        let another_kind = Record { event: EventKind::AuthOpen, ..r.clone() };
        let another_target = Record { target: session_root_exec().target, ..r };
        for wrong in [tagged, ruled, another_kind, another_target] {
            assert_eq!(wrong.validate(), Err(RecordError::GuardChangeMismatch), "{wrong:?}");
        }
    }

    /// A session's end is of the session, by the process it ended with, and
    /// under no rule.
    #[test]
    fn a_sessions_end_names_the_session_and_a_process() {
        let r = Record { event: EventKind::NotifySessionEnd, rule: None, credential_env: Vec::new(), npm_lifecycle_event: None, build_env: None, project: None, ..session_root_exec() };
        assert_eq!(r.validate(), Ok(()));
        assert!(!r.event.is_auth());
        let line = serde_json::to_string(&r).unwrap();
        assert!(line.contains(r#""event":"notify_session_end""#), "{line}");
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), r);
        let of_none = Record { agent: None, ..r.clone() };
        let ruled = Record { rule: Some("R-001".into()), ..r.clone() };
        let of_a_file = Record { target: Target::File { path: "/a".into(), alias_of: None }, ..r };
        for wrong in [of_none, ruled, of_a_file] {
            assert_eq!(wrong.validate(), Err(RecordError::SessionEndMismatch), "{wrong:?}");
        }
    }

    /// A service's target goes only with an XPC connection and a launch
    /// item's only with a background task item's add or remove, and each
    /// reads back as it was written; a notice is never answered deny.
    #[test]
    fn a_service_and_a_launch_item_go_only_with_their_events() {
        let service = Target::Service { name: "com.apple.cfprefsd.daemon".into(), domain: "user".into() };
        let item = Target::LaunchItem { item_type: "login_item".into(), item: "file:///Applications/Stand.app/".into(), executable: String::new() };
        let mut conn = sample(Mode::Enforce, Verdict::Log, Answer::Allow);
        conn.event = EventKind::NotifyXpcConnect;
        conn.target = service.clone();
        assert_eq!(conn.validate(), Ok(()));
        let line = serde_json::to_string(&conn).unwrap();
        assert!(line.contains(r#""event":"notify_xpc_connect""#) && line.contains(r#""target":{"type":"service","name":"com.apple.cfprefsd.daemon","domain":"user"}"#), "{line}");
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), conn);
        let mut opened = conn.clone();
        opened.event = EventKind::NotifyIokitOpen;
        opened.target = Target::Service { name: "IOHIDLibUserClient".into(), domain: "iokit".into() };
        assert_eq!(opened.validate(), Ok(()));
        opened.target = item.clone();
        assert_eq!(opened.validate(), Err(RecordError::ServiceMismatch));
        let mut add = sample(Mode::Enforce, Verdict::Log, Answer::Allow);
        add.event = EventKind::NotifyBtmLaunchItemAdd;
        add.target = item.clone();
        assert_eq!(add.validate(), Ok(()));
        let line = serde_json::to_string(&add).unwrap();
        assert!(line.contains(r#""target":{"type":"launch_item","item_type":"login_item","item":"file:///Applications/Stand.app/"}"#), "an executable none is left out: {line}");
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), add);
        let mut remove = add.clone();
        remove.event = EventKind::NotifyBtmLaunchItemRemove;
        assert_eq!(remove.validate(), Ok(()));
        let mut denied = conn.clone();
        denied.sent = Answer::Deny;
        assert_eq!(denied.validate(), Err(RecordError::NotifyWithDeny));
        // Each target on the other's event, on an ordinary one, and an
        // ordinary target on each.
        let mut wrong = conn.clone();
        wrong.event = EventKind::NotifyBtmLaunchItemAdd;
        assert_eq!(wrong.validate(), Err(RecordError::ServiceMismatch));
        // A launch item on an XPC connection is two mismatches; the service's is said first.
        let mut wrong = add.clone();
        wrong.event = EventKind::NotifyXpcConnect;
        assert_eq!(wrong.validate(), Err(RecordError::ServiceMismatch));
        let mut wrong = conn.clone();
        wrong.target = item.clone();
        wrong.event = EventKind::NotifyRemoteThreadCreate;
        assert_eq!(wrong.validate(), Err(RecordError::LaunchItemMismatch));
        let mut wrong = conn.clone();
        wrong.event = EventKind::AuthOpen;
        assert_eq!(wrong.validate(), Err(RecordError::ServiceMismatch));
        let mut wrong = add.clone();
        wrong.event = EventKind::AuthOpen;
        assert_eq!(wrong.validate(), Err(RecordError::LaunchItemMismatch));
        let mut bare = conn;
        bare.target = Target::File { path: "/x".into(), alias_of: None };
        assert_eq!(bare.validate(), Err(RecordError::ServiceMismatch));
        let mut bare = add;
        bare.target = Target::File { path: "/x".into(), alias_of: None };
        assert_eq!(bare.validate(), Err(RecordError::LaunchItemMismatch));
    }

    /// The removal of an extended attribute, once it is done, is a notice of a
    /// file and of nothing else.
    #[test]
    fn a_removed_attributes_notice_goes_only_with_a_file() {
        let kind = EventKind::NotifyDeleteextattr;
        assert!(!kind.is_auth() && !kind.is_login() && !kind.is_move() && !kind.is_launch_item());
        assert_eq!(serde_json::to_string(&kind).unwrap(), "\"notify_deleteextattr\"");
        let mut told = sample(Mode::Enforce, Verdict::Log, Answer::Allow);
        told.event = kind;
        told.target = Target::File { path: "/Users/dev/Downloads/x.dmg".into(), alias_of: None };
        assert_eq!(told.validate(), Ok(()));
        for target in [
            Target::Socket { path: "/tmp/s".into(), alias_of: None },
            Target::Process(told.actor.clone()),
        ] {
            let wrong = Record { target, ..told.clone() };
            assert_eq!(wrong.validate(), Err(RecordError::RemovedAttributeMismatch));
        }
        let denied = Record { sent: Answer::Deny, ..told };
        assert_eq!(denied.validate(), Err(RecordError::NotifyWithDeny));
    }

    /// A signal reported once it is sent is a notice, which nothing refuses.
    #[test]
    fn a_sent_signals_notice_is_never_a_refusal() {
        let kind = EventKind::NotifySignal;
        assert!(!kind.is_auth() && !kind.is_login() && !kind.is_move() && !kind.is_launch_item());
        let mut told = sample(Mode::Enforce, Verdict::Log, Answer::Allow);
        told.event = kind;
        told.target = Target::Signal { process: told.actor.clone(), signal: 15 };
        assert_eq!(told.validate(), Ok(()));
        let denied = Record { sent: Answer::Deny, ..told };
        assert_eq!(denied.validate(), Err(RecordError::NotifyWithDeny));
    }

    #[test]
    fn observe_mode_never_denies() {
        assert!(sample(Mode::Observe, Verdict::Deny, Answer::Allow).validate().is_ok());
        assert_eq!(
            sample(Mode::Observe, Verdict::Deny, Answer::Deny).validate(),
            Err(RecordError::ObserveSentDeny)
        );
    }

    #[test]
    fn a_record_without_the_guard_fields_still_parses_and_they_default_empty() {
        // Older logs lack both fields.
        let mut v = serde_json::to_value(sample(Mode::Enforce, Verdict::Deny, Answer::Deny)).unwrap();
        let obj = v.as_object_mut().unwrap();
        assert!(!obj.contains_key("guard") && !obj.contains_key("credential_env"));
        let back: Record = serde_json::from_value(v).unwrap();
        assert_eq!((back.guard, back.credential_env.len()), (None, 0));
    }

    fn agent_tag() -> AgentTag {
        AgentTag {
            kind: AgentKind::ClaudeCode,
            session: "4242.7".into(),
            root_token: ProcessToken::for_test(4242, 7),
            outer: None,
        }
    }

    #[test]
    fn a_guard_round_trips_and_belongs_only_on_an_agent_open() {
        let mut r = sample(Mode::Enforce, Verdict::Allow, Answer::Allow);
        r.event = EventKind::AuthOpen;
        r.target = Target::File { path: "/Users/e2/.aws/credentials".into(), alias_of: None };
        r.agent = Some(agent_tag());
        r.rule = Some("R-001".into());
        r.guard = Some(Guard::Exception);
        assert!(r.validate().is_ok());
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["guard"], "exception");
        assert_eq!(serde_json::from_value::<Record>(v).unwrap(), r);
        // Not on an exec, and not without an agent session.
        let mut exec = r.clone();
        exec.event = EventKind::AuthExec;
        assert_eq!(exec.validate(), Err(RecordError::GuardOutsideAgentOpen));
        // The network layer's connect (R-023) may carry one; another
        // rule's connect may not, nor one outside a session.
        let mut net = r.clone();
        net.event = EventKind::AuthUipcConnect;
        net.target = Target::Socket { path: "203.0.113.9:443 (exfil.example)".into(), alias_of: None };
        net.rule = Some(NETWORK_RULE.into());
        assert!(net.validate().is_ok());
        let other_connect = Record { rule: Some("R-007".into()), ..net.clone() };
        assert_eq!(other_connect.validate(), Err(RecordError::GuardOutsideAgentOpen));
        let outside = Record { agent: None, ..net };
        assert_eq!(outside.validate(), Err(RecordError::GuardOutsideAgentOpen));
        let mut developer = r;
        developer.agent = None;
        assert_eq!(developer.validate(), Err(RecordError::GuardOutsideAgentOpen));
    }

    /// A rename refused under R-014 says when it counted the file it
    /// replaces; a move that does not say so, as in earlier logs, carries no
    /// such field and reads back as not.
    #[test]
    fn a_counted_destination_round_trips_and_belongs_only_on_a_session_rename() {
        let mut r = sample(Mode::Enforce, Verdict::Deny, Answer::Deny);
        r.event = EventKind::AuthRename;
        r.agent = Some(agent_tag());
        r.rule = Some("R-014".into());
        let target = |counted_destination| Target::Move {
            source: "/Users/e2/Documents/f51.new".into(),
            destination: "/Users/e2/Documents/f51".into(),
            folder: false,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination,
        };
        r.target = target(true);
        assert!(r.validate().is_ok());
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["target"]["counted_destination"], true);
        assert_eq!(serde_json::from_value::<Record>(v).unwrap(), r);
        // Without it: no key written, and a record without one reads back
        // as not counted.
        r.target = target(false);
        let v = serde_json::to_value(&r).unwrap();
        assert!(v["target"].get("counted_destination").is_none());
        assert_eq!(serde_json::from_value::<Record>(v).unwrap(), r);
        // Only on a rename, and only by a session.
        r.target = target(true);
        let mut link = r.clone();
        link.event = EventKind::AuthLink;
        assert_eq!(link.validate(), Err(RecordError::CountedDestinationOutsideSessionRename));
        let mut developer = r;
        developer.agent = None;
        assert_eq!(developer.validate(), Err(RecordError::CountedDestinationOutsideSessionRename));
    }

    #[test]
    fn credential_names_belong_only_on_an_agent_session_exec() {
        let mut r = sample(Mode::Observe, Verdict::Log, Answer::Allow);
        r.agent = Some(agent_tag());
        r.credential_env = vec!["GITHUB_TOKEN".into()];
        assert!(r.validate().is_ok());
        assert_eq!(serde_json::to_value(&r).unwrap()["credential_env"][0], "GITHUB_TOKEN");
        let mut open = r.clone();
        open.event = EventKind::AuthOpen;
        assert_eq!(open.validate(), Err(RecordError::CredentialEnvOutsideSessionExec));
        let mut untagged = r;
        untagged.agent = None;
        assert_eq!(untagged.validate(), Err(RecordError::CredentialEnvOutsideSessionExec));
    }

    #[test]
    fn an_npm_lifecycle_event_belongs_only_on_an_exec() {
        let mut r = sample(Mode::Observe, Verdict::Log, Answer::Allow);
        assert!(serde_json::to_value(&r).unwrap().get("npm_lifecycle_event").is_none());
        // Any exec may carry one, in a session or not: the developer's own
        // `npm run` scripts carry theirs too.
        r.npm_lifecycle_event = Some("postinstall".into());
        assert!(r.validate().is_ok());
        let back: Record = serde_json::from_value(serde_json::to_value(&r).unwrap()).unwrap();
        assert_eq!(back.npm_lifecycle_event.as_deref(), Some("postinstall"));
        let mut open = r;
        open.event = EventKind::AuthOpen;
        assert_eq!(open.validate(), Err(RecordError::LifecycleEventOutsideExec));
    }

    /// The agents added later have names of their own, and a record written
    /// before they existed still reads.
    #[test]
    fn agent_kinds_round_trip_and_older_ones_still_read() {
        for (kind, name) in [
            (AgentKind::GeminiCli, "gemini_cli"),
            (AgentKind::CopilotCli, "copilot_cli"),
            (AgentKind::OpenCode, "opencode"),
            (AgentKind::CursorAgent, "cursor_agent"),
            (AgentKind::Aider, "aider"),
            (AgentKind::KiroCli, "kiro_cli"),
            (AgentKind::Cline, "cline"),
            (AgentKind::OpenClaw, "openclaw"),
            (AgentKind::ClaudeCode, "claude_code"),
        ] {
            assert_eq!(serde_json::to_value(kind).unwrap(), name);
            assert_eq!(serde_json::from_value::<AgentKind>(name.into()).unwrap(), kind);
            assert!(kind.is_agent() && !kind.is_script(), "{kind:?}");
        }
        assert!(!AgentKind::SelfTest.is_agent() && !AgentKind::InstallScript.is_agent());
        assert_eq!(serde_json::to_value(AgentKind::CiStep).unwrap(), "ci_step");
        assert!(!AgentKind::CiStep.is_agent() && !AgentKind::CiStep.is_script());
        let mut r = sample(Mode::Observe, Verdict::Log, Answer::Allow);
        r.agent = Some(agent_tag());
        let older = serde_json::to_string(&r).unwrap();
        assert!(older.contains(r#""kind":"claude_code""#));
        assert_eq!(serde_json::from_str::<Record>(&older).unwrap(), r);
    }

    /// The roots for code from outside are kinds of their own, written
    /// under their own names, neither an agent nor a package's script; a
    /// script started inside one keeps it as its outer session.
    #[test]
    fn the_foothold_kinds_have_names_of_their_own() {
        let kinds = [(AgentKind::Remote, "remote"), (AgentKind::Content, "content"), (AgentKind::Exposed, "exposed")];
        for (kind, name) in kinds {
            assert_eq!(serde_json::to_value(kind).unwrap(), name);
            assert_eq!(serde_json::from_value::<AgentKind>(name.into()).unwrap(), kind);
            assert!(!kind.is_agent() && !kind.is_script(), "{kind:?}");
            let mut r = sample(Mode::Enforce, Verdict::Log, Answer::Allow);
            r.agent = Some(AgentTag {
                kind: AgentKind::InstallScript,
                outer: Some(Outer { kind, session: "4242.7".into(), outside: None }),
                ..agent_tag()
            });
            assert_eq!(r.validate(), Ok(()), "{kind:?}");
        }
        // An agent's or the probe's session started inside a
        // remote login keeps the login as its outer session; inside any
        // other session, an agent's still may not have one.
        let mut r = sample(Mode::Enforce, Verdict::Log, Answer::Allow);
        for kind in [AgentKind::ClaudeCode, AgentKind::SelfTest] {
            r.agent = Some(AgentTag { kind, outer: Some(Outer { kind: AgentKind::Remote, session: "4242.7".into(), outside: None }), ..agent_tag() });
            assert_eq!(r.validate(), Ok(()), "{kind:?} inside a remote login");
            for other in [AgentKind::Content, AgentKind::Exposed, AgentKind::Codex] {
                r.agent = Some(AgentTag { kind, outer: Some(Outer { kind: other, session: "4242.7".into(), outside: None }), ..agent_tag() });
                assert_eq!(r.validate(), Err(RecordError::OuterOnNonScript), "{kind:?} inside {other:?}");
            }
        }
    }

    #[test]
    fn enforce_mode_sends_what_policy_decided() {
        assert!(sample(Mode::Enforce, Verdict::Deny, Answer::Deny).validate().is_ok());
        assert!(sample(Mode::Enforce, Verdict::Log, Answer::Allow).validate().is_ok());
        assert!(sample(Mode::Enforce, Verdict::Deny, Answer::Allow).validate().is_err());
        assert!(sample(Mode::Enforce, Verdict::Allow, Answer::Deny).validate().is_err());
    }

    #[test]
    fn notify_events_cannot_be_denied() {
        let mut r = sample(Mode::Enforce, Verdict::Deny, Answer::Deny);
        r.event = EventKind::NotifyExec;
        assert_eq!(r.validate(), Err(RecordError::NotifyWithDeny));
    }

    #[test]
    fn marker_nonce_comes_from_the_marker_program_only() {
        let nonce = "0123456789abcdef0123456789abcdef".to_string();
        let args = vec!["marker".to_string(), nonce.clone()];
        assert_eq!(marker_nonce("/opt/guard/bin/marker", &args), Some(nonce.clone()));
        assert_eq!(marker_nonce("/usr/bin/echo", &args), None);
        assert_eq!(marker_nonce("/opt/guard/bin/marker", &args[..1]), None);
        let bad = vec!["marker".to_string(), "NOT-A-NONCE".to_string()];
        assert_eq!(marker_nonce("/opt/guard/bin/marker", &bad), None);
    }

    #[test]
    fn timestamps_are_rfc3339_utc() {
        assert_eq!(rfc3339_utc(UNIX_EPOCH), "1970-01-01T00:00:00.000000Z");
        // 2026-11-09T19:30:00Z is 1_794_252_600 seconds after the epoch.
        let t = UNIX_EPOCH + Duration::new(1_794_252_600, 123_000);
        assert_eq!(rfc3339_utc(t), "2026-11-09T19:30:00.000123Z");
        // A leap day.
        let t = UNIX_EPOCH + Duration::from_secs(1_709_164_800);
        assert_eq!(rfc3339_utc(t), "2024-02-29T00:00:00.000000Z");
        assert!(looks_like_rfc3339_utc(&rfc3339_utc(SystemTime::now())));
    }

    /// Run only as the child of the test below, its stderr a pipe no one
    /// reads. Exit 3 says every line was let go.
    #[test]
    #[ignore = "run only as a child whose stderr is gone"]
    fn a_line_to_stderr_gone_child() {
        if std::env::var_os("MODEL_TEST_STDERR_GONE").is_none() {
            return;
        }
        stderr_line!("a line no one reads: {}", 1);
        stderr_line!();
        std::process::exit(3);
    }

    /// A line to a stderr that cannot be written, as on a full volume, is
    /// let go, where `eprintln!` would panic.
    #[test]
    fn a_line_to_stderr_gone_is_let_go() {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "tests::a_line_to_stderr_gone_child", "--nocapture", "--test-threads=1"])
            .env("MODEL_TEST_STDERR_GONE", "1")
            .stdout(std::process::Stdio::null())
            .stderr(writer)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(3));
    }

    /// The latest time is the last second RFC 3339's four-digit year
    /// writes; one more needs a fifth digit.
    #[test]
    fn the_latest_time_is_the_last_second_of_the_year_9999() {
        assert_eq!(rfc3339_utc_from_unix_secs(LATEST_UNIX), "9999-12-31T23:59:59.000000Z");
        assert!(rfc3339_utc_from_unix_secs(LATEST_UNIX + 1).starts_with("10000-"));
        assert!(UNIX_EPOCH.checked_add(Duration::from_secs(LATEST_UNIX)).is_some());
    }

    #[test]
    fn the_unix_secs_form_agrees_with_the_system_time_form_and_never_panics() {
        assert_eq!(rfc3339_utc_from_unix_secs(0), "1970-01-01T00:00:00.000000Z");
        assert_eq!(rfc3339_utc_from_unix_secs(1_709_164_800), "2024-02-29T00:00:00.000000Z");
        // `SystemTime::UNIX_EPOCH + Duration::from_secs(u64::MAX)` panics
        // on every platform this project builds for; this function's own
        // arithmetic must not. The year here is absurd, far past four
        // digits, so `looks_like_rfc3339_utc`'s own fixed byte offsets
        // do not apply; only "did not panic, and still has the T/Z
        // shape" is checked.
        let far = rfc3339_utc_from_unix_secs(u64::MAX);
        assert!(far.contains('T') && far.ends_with('Z'), "{far}");
    }
}
