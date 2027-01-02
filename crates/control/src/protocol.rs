//! The control socket's protocol, version 1.
//!
//! A client connects to [`crate::paths::SOCKET`], writes one request as a
//! line of JSON, and reads replies, one line of JSON each. Every request but
//! `watch` gets exactly one reply and the connection closes; `watch` gets
//! `watching`, then one `block` line per new block and a `heartbeat` line
//! every [`HEARTBEAT`], until either side closes.
//!
//! Request: `{"v": 1, "op": "status" | "blocks" | "begin" | "why" | "watch" |
//! "exposure"}`,
//! with `limit` and `after` (a block's `seq`) for `blocks`, and `call` (the
//! agent's id for one tool call) for `begin` and, from a hook, `why`.
//! Reply: `{"v": 1, "reply": {"status": {...}}}` and the like.
//!
//! The socket only reports. Nothing sent on it changes what `guardd`
//! enforces: exceptions and pause live in the root-only guards file
//! (`crate::guardfile`). What a caller is shown depends on who it is, which
//! `guardd` reads from the socket itself, never from the request:
//! - a process inside an agent session sees only its own session's blocks;
//! - any other process sees the blocks of processes its user started or runs;
//! - root sees every block.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use model::{AgentKind, Outer};
use serde::{Deserialize, Serialize};

use crate::alert::{Alert, HoldAsk, Note};
use crate::connect::connect_within;

pub const VERSION: u32 = 1;
/// The longest request `guardd` reads.
pub const MAX_REQUEST: usize = 4096;
/// The longest reply line a client reads.
pub const MAX_REPLY: usize = 4 << 20;
/// The most bytes the list in a reply may take, below [`MAX_REPLY`] with
/// room to spare for the rest of it.
pub const REPLY_ROOM: usize = MAX_REPLY - 64 * 1024;
/// The most blocks one `blocks` reply carries.
pub const MAX_LIMIT: usize = 1000;
/// How often a `watch` connection hears from `guardd` when nothing happens.
pub const HEARTBEAT: Duration = Duration::from_secs(20);
/// `guardd`'s answer when it cannot tell who asked. Over the control service
/// a client takes it as a reason to ask the socket, which can.
pub const UNKNOWN_CALLER: &str = "cannot tell who is asking";
/// What the control service of a daemon that has retired answers to every
/// request: `guard` takes it as a reason to ask the control socket, as it
/// takes [`UNKNOWN_CALLER`], and a request for that daemon alone is told it.
pub const RETIRED: &str = "this daemon has retired: another is the one that enforces and tells";
/// `guardd-linux`'s answer when more callers wait to be told apart than it
/// keeps, which says nothing of who asked: [`call`] asks again while its time
/// lasts.
pub const CALLERS_WAITING: &str = "too many callers are waiting to be told apart; ask again in a moment";
/// The control service's answer to what only the socket serves
/// ([`socket_only`]).
pub const SOCKET_ONLY: &str = "served on the control socket only";
/// The session `guardd` names in the caller of a process it cannot yet
/// place in or outside every session: shown what a session is shown, which
/// is nothing of any session's.
pub const UNPLACED: &str = "not yet placed";
/// `guardd`'s answer to a request that only a placed caller is answered.
pub const NOT_PLACED: &str = "guardd cannot yet tell whether this process is in an agent session; run the command again in a moment";
/// The session `guardd` names in the caller of a process lineage records
/// outside every session but cannot show is: one started below a process
/// left running before `guardd` last restarted, which it stays until it
/// exits. Shown what a session is shown, as [`UNPLACED`] is.
pub const UNPROVEN: &str = "started below a process left running before guardd restarted";
/// `guardd`'s answer to such a caller's request that only a placed caller is
/// answered.
pub const NOT_PROVEN: &str = "guardd cannot show that this process is outside every agent session: it was started below a process left running before guardd restarted, and stays so until it exits; run this from a new terminal";
/// The answers to `begin` and `why` from outside every session.
pub const BEGIN_OUTSIDE: &str = "begin is answered only inside an agent session";
pub const WHY_OUTSIDE: &str = "why is answered only inside an agent session";
/// How the refusal of a request in a form this daemon does not know begins.
pub const NOT_A_REQUEST: &str = "not a request";
/// The longest tool call id a request may carry.
pub const MAX_CALL: usize = 128;
/// How `guardd`'s refusal of a `watch` begins when every place to watch, the
/// user's own or all, is taken.
pub const WATCHERS_FULL: &str = "too many watchers";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    /// Whether `guardd` runs, what it enforces and which guards are in force.
    Status,
    /// Recent blocks, newest last.
    Blocks,
    /// For a process inside an agent session: a tool call, named by `call`,
    /// is about to run. The agent's PreToolUse hook asks this, so the call's
    /// PostToolUse hook can be told what happened since.
    Begin,
    /// For a process inside an agent session: that session's refusals to
    /// tell the agent. With `call`, the agent's PostToolUse hook for that
    /// call asks it, and is told the refusals since the tool call before it
    /// ended; nothing is used up, so no other request can make it told less.
    /// Without, the session's refusals not yet told to such a request.
    Why,
    /// Every new block, as it happens. The notifier asks this.
    Watch,
    /// What listens to the network beyond loopback, and the risky
    /// listeners on loopback: a listing of every process's sockets, made
    /// now unless one was made moments ago. It tells only. Served on the
    /// socket alone, since a listing can take a second and the control
    /// service answers every request on one queue.
    Exposure,
    /// The sessions that tripped the probing tripwire since the daemon
    /// started, or that it still holds paused, as the caller may see
    /// them.
    Tripwire,
    /// Resume the paused session `session`. On Linux the one request that
    /// changes what the daemon does: served only to a caller outside every
    /// session, root or the account the session runs as. On macOS refused,
    /// since a change there goes through `sudo` and the guards file.
    Resume,
    /// A session's own noticing: the catalogued slugs queued since the
    /// last ask, which this empties, so the daily reconciliation plants
    /// each once. Served only to a caller outside every session, the same as
    /// `protected_known`.
    Noticed,
    /// The caller's own phrase: the four words every genuine Guard
    /// confirmation starts with. Served only to a caller outside every
    /// session, and only for the account the connection shows, so the
    /// request names nothing.
    Phrase,
    /// The analyser's own: an `alert` to offer the person, or a `hold`, a
    /// request that an alert's session be paused. Served on the socket
    /// alone, and only to root outside every session.
    Analyser,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub v: u32,
    pub op: Op,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    /// Only blocks with a `seq` above this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<u64>,
    /// The agent's id for one tool call, its hook input's `tool_use_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<String>,
    /// Which agent's hook asks, for `begin` and `why` alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<AgentKind>,
    /// The session to resume, for `resume` alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// An alert to offer, for `analyser` alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert: Option<Alert>,
    /// A request that an alert's session be paused, for `analyser` alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold: Option<HoldAsk>,
}

/// The longest session name a request may carry.
pub const MAX_SESSION: usize = 256;

/// A session's name as a request carries one: at most [`MAX_SESSION`]
/// printable ASCII characters, none a space.
pub fn is_session_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_SESSION && s.bytes().all(|b| b.is_ascii_graphic())
}

/// A tool call id as an agent gives one: at most [`MAX_CALL`] printable
/// ASCII characters, none a space.
pub fn is_call_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_CALL && id.bytes().all(|b| b.is_ascii_graphic())
}

impl Request {
    pub fn new(op: Op) -> Request {
        Request {
            v: VERSION,
            op,
            limit: None,
            after: None,
            call: None,
            agent: None,
            session: None,
            alert: None,
            hold: None,
        }
    }

    /// A resume of the session named `session`.
    pub fn resume(session: &str) -> Request {
        Request {
            session: Some(session.to_owned()),
            ..Request::new(Op::Resume)
        }
    }

    /// `op` for the tool call `call`.
    pub fn for_call(op: Op, call: &str) -> Request {
        Request {
            call: Some(call.to_owned()),
            ..Request::new(op)
        }
    }

    /// One request line, checked.
    pub fn parse(line: &str) -> Result<Request, String> {
        let r: Request = serde_json::from_str(line.trim()).map_err(|e| format!("{NOT_A_REQUEST}: {e}"))?;
        if r.v != VERSION {
            return Err(format!("protocol version {} is not {VERSION}", r.v));
        }
        match (&r.op, &r.call) {
            (_, Some(c)) if !is_call_id(c) => {
                return Err(format!("a call id is 1 to {MAX_CALL} printable characters, no spaces"));
            }
            (Op::Begin, None) => return Err("begin needs a call".into()),
            (
                Op::Status | Op::Blocks | Op::Watch | Op::Exposure | Op::Tripwire | Op::Resume | Op::Noticed | Op::Phrase | Op::Analyser,
                Some(_),
            ) => {
                return Err("only begin and why take a call".into());
            }
            _ => {}
        }
        if r.agent.is_some() && !matches!(r.op, Op::Begin | Op::Why) {
            return Err("only begin and why take an agent".into());
        }
        if r.op == Op::Phrase && (r.limit.is_some() || r.after.is_some()) {
            return Err("phrase takes nothing: it is answered for the account that asks".into());
        }
        match (&r.op, r.session.as_deref()) {
            (Op::Resume, Some(s)) if is_session_name(s) => {}
            (Op::Resume, _) => return Err(format!("resume needs a session, 1 to {MAX_SESSION} printable characters, no spaces")),
            (_, Some(_)) => return Err("only resume takes a session".into()),
            (_, None) => {}
        }
        r.check_analyser()?;
        Ok(r)
    }

    /// `analyser` carries one alert or one hold request, whole and in
    /// bounds; no other request carries either.
    fn check_analyser(&self) -> Result<(), String> {
        match (&self.op, &self.alert, &self.hold) {
            (Op::Analyser, Some(a), None) => a.validate().map_err(|r| format!("not an alert: {}", r.words())),
            (Op::Analyser, None, Some(h)) => h.validate().map_err(|r| format!("not a hold request: {}", r.words())),
            (Op::Analyser, _, _) => Err("analyser needs one alert or one hold request".into()),
            (_, None, None) => Ok(()),
            _ => Err("only analyser takes an alert or a hold request".into()),
        }
    }
}

/// What became of a block's attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Refused.
    Denied,
    /// `guardd` runs in observe mode, so it would have been refused.
    WouldDeny,
    /// Let through by an exception the developer granted.
    AllowedByException,
    /// Let through, and recorded, because protection is paused.
    ObservedWhilePaused,
    /// Let through, and told to the developer: an agent changing agent or
    /// editor settings inside its own project, or its own settings, or
    /// asking another application to act.
    Told,
}

/// One block: an agent session's open, connect or move of a protected file
/// that was refused, or that an exception or pause let through; a refused
/// attempt to stop or change Guard itself; a script's refused start of an
/// agent; a write of a file that runs code later, refused or told; or a
/// session stopped for changing files in bulk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    /// Counts up by 1 for each block, carrying on across restarts from the
    /// blocks `guardd`'s history kept.
    pub seq: u64,
    pub ts: String,
    pub unix_ms: u64,
    /// open, connect, link, rename, clone or exchangedata; delete or
    /// truncate for a credential deleted or emptied, and link for any link
    /// made in a credential's folder; for Guard itself, also launchctl,
    /// shutdown, delete, create, copy, change, signal, suspend or task; exec
    /// for a script's start of an agent; write, create, copy, truncate or
    /// delete for the persistence and bulk-change rules; launchctl,
    /// crontab, at, batch, osascript or open for a run that asked launchd,
    /// cron, at or another application to run something, named by what the
    /// program is whatever its file is called; dscl, sudo, security or
    /// osascript for a run that could check or ask for the login password;
    /// mount for a volume mounted, named by its mount point.
    pub event: String,
    pub outcome: Outcome,
    pub rule: String,
    /// What the file holds, in words: "AWS credentials".
    pub what: String,
    /// Which credential: aws, ssh_key, npmrc, gh_hosts, git_credentials,
    /// browser, netrc, registry_token, codex_login, claude_login,
    /// gemini_login, copilot_login, copilot_cli_login, opencode_login,
    /// aider_login, kiro_login, cline_login, openclaw_login, kube_config,
    /// docker_config, terraform_token, gcloud_login, azure_login, wallet,
    /// password_store, keychain, login_keychain, desktop_keyring,
    /// broker_hand_back, tool_login, mail_store or folder; guard
    /// for Guard itself; agent, persistence, files, terminal, launchd (cron
    /// and at jobs too), other_app, login_password or script_secrets for the
    /// rules beyond credentials.
    pub credential: String,
    /// 0 for a crown jewel, which no exception or pause ever uncovers; 1
    /// otherwise.
    pub tier: u8,
    /// The path the process used.
    pub file: String,
    /// The protected path, when the file was recognised under another name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias_of: Option<String>,
    /// The file's volume and inode, which an exception is keyed by.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inode: Option<u64>,
    /// The process's executable.
    pub process: String,
    pub pid: u32,
    /// The audit user: who logged in and started it.
    pub auid: u32,
    pub euid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    pub platform: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdhash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cs_flags: Option<u32>,
    /// The agent session, and what started it.
    pub session: String,
    pub kind: AgentKind,
    /// Whether the process refused was itself the session's own root, the
    /// one whose exec started it (`model::AgentTag::root_token`): read so
    /// `guard::notify`'s own probe exemption (`laundered_probe`) can
    /// require it too, never only `kind` and `outer`, which an ordinary
    /// install script session that merely runs `guard-probe` as a child
    /// of its own root program shares with the genuine, installer-started run.
    /// `#[serde(default)]` so a record an earlier build wrote, before this
    /// field existed, still reads back, as `false`, never mistaken for the
    /// genuine run.
    #[serde(default)]
    pub root_actor: bool,
    /// For a refusal that protected Guard itself (rule R-008): what was
    /// tried, such as "signal TERM" or "launchctl bootout
    /// system/local.guard.guardd"; for a run that asked launchd, cron, at or
    /// another application to run something (R-017, R-018), its arguments,
    /// but none for R-021's runs; for a
    /// move refused or told for what it did to its source (R-013), such as
    /// "rename to /tmp/x", where the source went; for R-014's telling of a
    /// session started in a home folder, how fast it changed files. Cut to
    /// a kilobyte. A program chose them, so they are never repeated whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// For a script started inside an agent's session: that session, so
    /// the agent is told about the script's refusals too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer: Option<Outer>,
    /// For a touch of a decoy credential Guard planted (R-030): the decoy's
    /// identifier. Never shown to a session: a block of R-030's own is
    /// hidden from it, and on another rule's block this is left out, so an
    /// agent's hook is never told that a file is a decoy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary: Option<String>,
    /// For a block of event `tripwire`: the session that tripped the
    /// probing tripwire, which `session` names too, and what was done.
    /// Absent from every other block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tripwire: Option<model::Tripped>,
    /// For a block of event `analyser`: what the analyser found, in its
    /// words. Never shown to a session (`Block::hidden_from_sessions`).
    /// Absent from every other block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analyser: Option<Note>,
}

/// A decoy credential touched by a process outside every session, told to
/// the developer at most once per program and day, or its own secret value
/// found whole in a session's exec with nothing else judging it (a "use"), told
/// once for the outermost agent session a flood of child script sessions could
/// otherwise each spend their own budget in, unlike a native touch's own
/// session latch, which stays keyed on the session actually touching it; capped
/// across every session together past a day-wide total besides: either way,
/// through this reply, never a numbered block, since a session must never read
/// anything back from it (R-030). The program, its parent and the process
/// responsible for it, so that a backup or a search they ran can be told from
/// code that left a session; a use, always inside one, carries neither.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Touch {
    pub ts: String,
    pub unix_ms: u64,
    /// The decoy's identifier, and what it is in words.
    pub canary: String,
    pub what: String,
    /// The path the process used, or, for a use, the decoy's own path,
    /// whole, since what the process did is name a value, not a path.
    pub file: String,
    /// open, link, rename, clone, exchangedata, copy, truncate, delete or
    /// change; used, for a decoy's own secret value found in an exec.
    pub event: String,
    pub process: String,
    pub pid: u32,
    pub auid: u32,
    pub euid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    /// The parent's and the responsible process's programs, where they
    /// could still be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub responsible: Option<String>,
    /// A use's own session, named so the notification says which one; a
    /// touch outside every session, by definition, has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// For a use whose session is a script started inside an agent's own
    /// session (`model::AgentTag`'s own `outer`): that outer session, so
    /// the per-session throttles below key on it instead of the inner
    /// script's own, short-lived one (a flood of child script sessions inside
    /// one agent session would defeat both throttles if each were keyed by the
    /// innermost session alone, a fresh one for every child).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer: Option<String>,
    /// The day's last program told: later ones that day are recorded and
    /// not told.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub last_today: bool,
}

/// The canaries as `guardd` holds them, for `guard status` (R-030). Counts
/// only: where the decoys are is in the register, root's alone.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryStatus {
    /// Whether the register was read and canaries are on, and in words what
    /// was read or why not.
    pub on: bool,
    pub note: String,
    /// Decoys watched.
    pub watched: usize,
    /// Known readers named.
    pub known_readers: usize,
    /// Touches since `guardd` started: from sessions, and told; outside
    /// every session, and told; and by known readers, recorded only.
    pub sessions: u64,
    pub sessions_told: u64,
    pub outside: u64,
    pub outside_told: u64,
    pub known: u64,
    /// Reads of the ignore files in Guard's folder, recorded only.
    #[serde(default)]
    pub markers: u64,
    /// The latest touches outside every session that were told, as this
    /// caller may see them: newest last.
    #[serde(default)]
    pub told: Vec<Touch>,
    /// The fingerprint (`control::trust::fingerprint`) of the register
    /// `guardd` last loaded, taken before the load, so any lag errs
    /// toward waiting longer, never shorter; root alone, empty for every
    /// other caller. For root's own orchestration (the planting window) to
    /// confirm `guardd` is genuinely watching the exact register just written,
    /// by this and the watched count both matching, before a placeholder is
    /// ever filled with real contents: the count alone is not enough, since a
    /// reconcile that drops one decoy and adds another could coincidentally
    /// leave the count unchanged while guardd has not reloaded yet.
    #[serde(default)]
    pub loaded: Vec<u64>,
}

/// The keys `IdentityFile` lines name outside `~/.ssh` (R-002), as the
/// daemon's reader holds them, for `guard status`. Counts only, and nothing
/// to a caller in a session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityKeysStatus {
    /// Keys known by path, and files known, since the daemon started: only
    /// ever more.
    pub keys: usize,
    pub files: usize,
    /// When the last reading of every account ended, Unix seconds; 0 for
    /// none yet.
    pub read_unix: u64,
    /// What is wrong, in words: a reading cut short, failed or stalled, or
    /// no more keys held. Empty when nothing is.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// The keys left to the tools that keep them for their own `ssh`, by
    /// path, so none is left out unsaid.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<String>,
}

impl Block {
    /// The block is in `session`: its own, or a script's started in it.
    pub fn in_session(&self, session: &str) -> bool {
        self.session == session || self.outer.as_ref().is_some_and(|o| o.session == session)
    }

    /// The profile its session is held by, as `guardd` held it: its own
    /// kind's, or inside a session of code from outside, the stricter of
    /// the two, and two deep below one, the stricter of all, by the chain
    /// its outer session names (`model::origin::held_within`).
    pub fn profile(&self) -> model::Profile {
        model::origin::held_within(self.kind, self.outer.as_ref())
    }

    /// The block is the analyser's, an alert or a session held at its
    /// request, by its note, its event or its rule, any one of which is
    /// enough. A session is never shown one: told which behaviours are
    /// watched, and at what counts, it could keep under them.
    pub fn hidden_from_sessions(&self) -> bool {
        self.analyser.is_some() || self.event == crate::alert::EVENT || self.rule == crate::alert::ALERT_RULE || self.rule == crate::alert::HOLD_RULE
    }

    /// The block is never shown to any session, whoever's: the analyser's
    /// ([`Block::hidden_from_sessions`]), a decoy's own (R-030), or the
    /// tripwire's block of a trip a decoy caused. Nothing a session can read
    /// moves for one, neither a count nor a block's number, so a session
    /// cannot tell by it that a decoy was touched or an alert raised.
    pub fn never_shown_to_a_session(&self) -> bool {
        self.hidden_from_sessions() || self.rule == policy::canary::RULE || self.tripwire.as_ref().is_some_and(|t| t.from_canary)
    }

    /// The block as a session is given it: with no decoy's mark, and none
    /// of the counts the tripwire goes by.
    pub fn as_a_session_sees(&self) -> Block {
        let mut b = Block { canary: None, ..self.clone() };
        if let Some(t) = &mut b.tripwire {
            (t.count, t.threshold, t.window_s) = (0, 0, 0);
        }
        b
    }

    /// The block protected Guard itself, not a credential.
    pub fn is_self_protection(&self) -> bool {
        self.credential == "guard"
    }

    /// The program's name: the last part of its path.
    pub fn tool(&self) -> &str {
        self.process.rsplit('/').next().unwrap_or(&self.process)
    }

    /// The protected path: where the file was first seen when it was
    /// reached under another name, else the path used.
    pub fn protected_path(&self) -> &str {
        self.alias_of.as_deref().unwrap_or(&self.file)
    }

    /// It was refused, or would have been.
    pub fn refused(&self) -> bool {
        matches!(self.outcome, Outcome::Denied | Outcome::WouldDeny)
    }
}

/// Who the caller is, as `guardd` read it from the socket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Caller {
    pub uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<AgentKind>,
}

/// When the hook of one kind of agent last asked, for `guard coverage`. A
/// session can forge it, so it informs and never protects.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookAsked {
    pub kind: AgentKind,
    /// None since the daemon started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_unix: Option<u64>,
    /// Whether the last session of this kind has asked.
    pub in_last_session: bool,
}

/// Where `guardd`'s guards come from right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardsSource {
    /// No guards file is configured.
    None,
    /// A guards file is configured but not there yet: no guards.
    Missing,
    /// The file is there but was refused, so no guard applies.
    Refused,
    /// The file was read and is in force.
    Loaded,
    /// `guardd` could not read the file for a fault of its own, or no
    /// longer reads it, so no guard applies.
    Unread,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionView {
    pub device: u64,
    pub inode: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub grantee: String,
    pub expires_unix: u64,
    /// Why this exception, though still in the guards file, is not in force
    /// and never will be, such as one for an SSH key, which no exception
    /// uncovers. Absent for one in force.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_in_force: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardsView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub source: GuardsSource,
    /// Why the file was refused, or what is in force, in words.
    pub note: String,
    /// The exceptions the caller may see: root sees every one, a user those
    /// it granted, and a process in an agent session only those for its own
    /// session. An absent list is an empty one.
    #[serde(default)]
    pub exceptions: Vec<ExceptionView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_until_unix: Option<u64>,
    /// How many exceptions in force name no account, so that only root sees
    /// them, as those granted by a build older than the per-account view do.
    /// Present only when the caller is not root and some exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unattributed: Option<u32>,
    /// The network layer's host exceptions the caller may see, as for
    /// file exceptions. Absent while there are none, and from older
    /// daemons.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<HostExceptionView>,
}

/// One host exception (R-023), as `guard status` shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostExceptionView {
    pub host: String,
    pub grantee: String,
    pub expires_unix: u64,
}

/// How recent an answer to the filter must be for `guard coverage` to say
/// it is answered: ten minutes. An approved filter is asked about every new
/// flow on the Mac, and macOS's own services make flows far more often than
/// that (an expectation, unverified); a quiet Mac past it costs only a
/// weaker claim, said as not known, never as off.
pub const ANSWERED_WITHIN: std::time::Duration = std::time::Duration::from_secs(600);

/// `guard-filter`'s channel to `guardd` (R-023), as `guard coverage` reads
/// whether the filter is answered.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkStatus {
    /// Whether `guardd` serves the filter's channel at all.
    pub service: bool,
    /// Whether it has answered the filter within [`ANSWERED_WITHIN`]: one
    /// bit, never a count or a time, since outside every session nothing of
    /// the developer's own flows is kept, not even a count. One answered
    /// longer ago than that is stale, so a filter disabled or crashing since
    /// is not still said to be answered.
    pub answered: bool,
    /// Whether `guardd` reads its sessions' sockets on macOS, which tells of a
    /// connection and refuses none, while no filter answers.
    #[serde(default)]
    pub watched: bool,
    /// Whether macOS gives it each connection as it closes too, so that none
    /// is missed for being short.
    #[serde(default)]
    pub each: bool,
    /// How many of those readings ended before every socket was read.
    #[serde(default)]
    pub cut_short: u64,
    /// A session's refused or told flows not recorded, the queue to the
    /// decision log full.
    #[serde(default)]
    pub not_recorded: u64,
    /// When the main client first lost a message, Unix seconds; 0 for none
    /// lost since `guardd` started. Any loss, of any kind and from any
    /// cause, sets it, and only a restart clears it: until then a process
    /// lineage has no record of is placed by its parent only where the
    /// parent is in a session or, on the control socket, recorded outside
    /// every session, not left running from before `guardd` restarted, and
    /// started before the first loss.
    #[serde(default)]
    pub lost_since_unix: u64,
    /// How R-023 is set: [`NETWORK_OFF`], [`NETWORK_TOLD`] or
    /// [`NETWORK_ON`]; empty from a daemon that does not say, which is read
    /// as not known, never as on.
    #[serde(default)]
    pub setting: String,
    /// Whether an agent's other destinations are refused, not told.
    #[serde(default)]
    pub agents_refused: bool,
    /// What a remote login's other destinations get: [`NETWORK_OFF`],
    /// [`NETWORK_TOLD`] or [`NETWORK_REFUSED`]; empty from a daemon that does
    /// not say.
    #[serde(default)]
    pub remote: String,
}

/// R-023's switch words in [`NetworkStatus`] (and, on Linux,
/// [`LinuxOutside`]): off, told (a refusal that would have been made is
/// recorded and let through) and on.
pub const NETWORK_OFF: &str = "off";
pub const NETWORK_TOLD: &str = "told";
pub const NETWORK_ON: &str = "on";
/// The remote login's word for a refusal made.
pub const NETWORK_REFUSED: &str = "refused";

/// How R-033 is set on the Mac, as `guard coverage` says it: the setting for
/// a session's request for another process's task control port, or to
/// suspend it, and the task read port's own, each `refused`, `told` or `off`;
/// and what it has let through without judging since `guardd` started.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtherProcessStatus {
    pub setting: String,
    pub read_port: String,
    /// Requests answered late, by the watchdog or from a full queue, that
    /// lineage could not judge, which lets them through.
    #[serde(default)]
    pub late: u64,
    /// Requests answered late that were judged and let through where the
    /// worker would have recorded them (told, or refused in observe mode),
    /// which a late answer leaves no record of.
    #[serde(default)]
    pub late_told: u64,
    /// Requests from a process lineage had no record of, itself or its
    /// parent.
    #[serde(default)]
    pub unrecorded: u64,
    /// Requests from a process in no session since Endpoint Security first
    /// lost a message, which may be a session's descendant lineage lost
    /// track of.
    #[serde(default)]
    pub after_loss: u64,
    /// Control port and suspend requests the setting told, counted apart
    /// and never towards the probing tripwire, which counts refusals.
    #[serde(default)]
    pub told_control: u64,
    /// Task read port requests the setting told, counted the same way.
    #[serde(default)]
    pub told_read: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub pid: u32,
    pub version: String,
    pub started_unix: u64,
    pub run: String,
    /// enforce or observe.
    pub mode: String,
    pub roots: Vec<String>,
    pub consumers: Vec<String>,
    /// Protected files and agent sockets known by inode; `None` to a session,
    /// since a decoy is noted only on its first open, unlike a real protected
    /// file already noted at start, so a session comparing this count before
    /// and after a candidate's own first touch could tell the two apart
    /// by whether it moved.
    pub protected_known: Option<usize>,
    pub guards: GuardsView,
    /// The latest block's seq, of every user: blocks since `guardd` started,
    /// numbered on from those its history kept from before. A reader waiting
    /// for new blocks asks for those above it.
    pub blocks_seen: u64,
    /// Blocks since `guardd` started, of every user. Absent from older
    /// daemons, whose `blocks_seen` meant the same.
    #[serde(default)]
    pub blocks_since_start: u64,
    pub caller: Caller,
    /// Whether Guard refuses agent sessions' attempts to stop or change it.
    /// False from older daemons, which never did.
    #[serde(default)]
    pub self_protection: bool,
    /// Why self-protection is off, when it is.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub self_protection_note: String,
    /// The last listing of what listens to the network, as this caller may
    /// see it; absent until one is asked for, and from older daemons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listing: Option<ListingSummary>,
    /// The decoy credentials (R-030), as `guardd` holds them. Absent from a
    /// caller in a session, and from older daemons and `guardd-linux`.
    /// Boxed, so that a status stays small beside the other replies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canaries: Option<Box<CanaryStatus>>,
    /// What `guardd-linux` adds: what binding each credential's own tool
    /// depends on. Absent from `guardd` on macOS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux: Option<LinuxStatus>,
    /// The network layer's filter channel on macOS (R-023). Absent from a
    /// caller in a session, from older daemons and from `guardd-linux`.
    /// Boxed, so that a status stays small beside the other replies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<Box<NetworkStatus>>,
    /// The keys `IdentityFile` lines name (R-002). Absent from a caller in a
    /// session and from older daemons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_keys: Option<IdentityKeysStatus>,
    /// How R-033 is set (another process's memory or control). Absent from a
    /// caller in a session, from older daemons and from `guardd-linux`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_process: Option<Box<OtherProcessStatus>>,
    /// How R-042 is set (a session becoming root). Absent from a caller in a
    /// session, from older daemons and from `guardd-linux`. Boxed, so that a
    /// status stays small beside the other replies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_root: Option<Box<SessionRootStatus>>,
    /// How R-038 is set (a file named like Guard's command put in a folder
    /// on the PATH). Absent from a caller in a session and from older
    /// daemons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_lookalike: Option<Box<PathLookalikeStatus>>,
    /// How R-103 is set on macOS (what a session runs, told). Absent from a
    /// caller in a session, from older daemons and from `guardd-linux`, which
    /// says it in [`LinuxOutside::session_tools`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_tools: Option<Box<SessionToolsStatus>>,
    /// How R-045 is set on macOS (a disguised name or program, told), absent
    /// as `session_tools` is; `guardd-linux` says it in
    /// [`LinuxOutside::disguise`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disguise: Option<Box<DisguiseStatus>>,
    /// How R-044 is set on macOS (the records a session may not change),
    /// absent as `session_tools` is; `guardd-linux` says it in
    /// [`LinuxStatus::traces`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub records: Option<Box<RecordsStatus>>,
    /// What the analyser's requests have come to since `guardd` started.
    /// Absent from a caller in a session, and from older daemons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analyser: Option<Box<AnalyserStatus>>,
    /// What part the daemon plays in a handover. Absent from older daemons
    /// and from `guardd-linux`, which then say nothing of it: read as not
    /// known, never as in force. Boxed, so that a status stays small beside
    /// the protocol's other replies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handover: Option<Box<HandoverStatus>>,
    /// What became of the decision log's records since the daemon started.
    /// `None`, written as `null`, is not known: to a caller in a session,
    /// from an older daemon, and where the records go to no log of their own.
    #[serde(default)]
    pub decision_log: Option<Box<DecisionLogStatus>>,
    /// Each kind of agent seen since the daemon started, and when its hook
    /// last asked. Absent from a caller in a session and from older daemons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hooks: Option<Vec<HookAsked>>,
}

/// The decision log's records since the daemon started. A count that is
/// `None` is not known, never none.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionLogStatus {
    #[serde(default)]
    pub written: Option<u64>,
    /// Records the writer's full queue could not take.
    #[serde(default)]
    pub dropped: Option<u64>,
    /// Records lost to an error writing the file, to there being no file, or
    /// to the thread that writes it having ended.
    #[serde(default)]
    pub lost: Option<u64>,
    /// Records of what the Linux daemon's programs in the kernel refused or
    /// told that were lost, with no room for them on their way to the daemon.
    /// Zero on macOS, which has no such programs.
    #[serde(default)]
    pub kernel: Option<u64>,
    /// Answers given from paths alone, late or, on Linux, to a process that
    /// could not be read, that left no record and are known to have been due
    /// one: each that refused, or in observe mode would have; and on macOS
    /// each request on another process let through where R-033 would have
    /// recorded it, and, at any level but `decisions`, a run let through where
    /// the late path had to learn who asked and found a session. Any other let
    /// through is not known to have been due one, and is not counted.
    #[serde(default)]
    pub late: Option<u64>,
    /// How many of `late` were refused, or in observe mode would have been: in
    /// observe mode the open of a credential may be among them, let through.
    #[serde(default)]
    pub late_refused: Option<u64>,
    /// Records left out on purpose, past a limit on how many are written, of
    /// what the Linux daemon's programs in the kernel refused or told: no loss,
    /// so not among [`DecisionLogStatus::missing`]. Zero on macOS.
    #[serde(default)]
    pub held_back: Option<u64>,
}

impl DecisionLogStatus {
    /// How many records are missing by the counts that are known, those left
    /// out on purpose not among them; `None` if none is.
    pub fn missing(&self) -> Option<u64> {
        [self.dropped, self.lost, self.kernel, self.late].into_iter().flatten().reduce(u64::saturating_add)
    }
}

/// How R-042 is set on the Mac, as `guard coverage` says it: `refused`, `told`
/// or `off`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRootStatus {
    pub setting: String,
}

/// How R-038 is set, as `guard coverage` says it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathLookalikeStatus {
    /// `refused`, `told` or `off`.
    pub setting: String,
}

/// How R-045 is set, as `guard coverage` says it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisguiseStatus {
    /// `told` or `off`.
    pub setting: String,
}

/// How R-044 is set on macOS, as `guard coverage` says it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordsStatus {
    /// `refused`, `told` or `off`.
    pub setting: String,
}

/// How R-103 is set, as `guard coverage` says it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionToolsStatus {
    /// `told` or `off`.
    pub setting: String,
}

/// What a daemon has done with the analyser's requests since it started
/// (`guard status` and `guard coverage` say it), and how it is set to answer
/// a request to pause a session. Never told to a session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyserStatus {
    /// What a request to pause a session does: `off`, `told` or `paused`.
    /// Empty from a daemon that did not say, which is `off`.
    #[serde(default)]
    pub action: String,
    /// The detectors that may have a session paused, the owner's list.
    #[serde(default)]
    pub detectors: Vec<String>,
    /// Alerts offered to the person.
    #[serde(default)]
    pub offered: u64,
    /// Alerts past a cap, counted and not offered.
    #[serde(default)]
    pub capped: u64,
    /// Requests refused, of any kind and for any reason.
    #[serde(default)]
    pub refused: u64,
    /// Sessions paused at the analyser's request, those that would have been
    /// where the setting tells or the daemon observes, and those the budget
    /// was spent for.
    #[serde(default)]
    pub held: u64,
    #[serde(default)]
    pub would_hold: u64,
    #[serde(default)]
    pub spent: u64,
    /// Alerts the analyser did not write for want of one of its own
    /// allowances, as the notes in the last megabyte of its findings log say;
    /// the daemon reads them again at most every half minute.
    #[serde(default)]
    pub dropped: u64,
    /// Alerts in the same megabyte of what programs did outside every
    /// session. It says nothing of whose they were. Left out where there are
    /// none.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub outside: u64,
    /// The decision log's level, `decisions`, `sessions` or `all`, as the
    /// daemon writes it. Empty from a daemon that did not say.
    #[serde(default)]
    pub log_level: String,
    /// The detectors the analyser's configuration sets to `told` or `hold`,
    /// as the daemon last read it (at most every half minute); none where it
    /// cannot be read.
    #[serde(default)]
    pub told: Vec<String>,
}

/// The role of a daemon that enforces and tells, in [`HandoverStatus::role`].
pub const ROLE_PRIMARY: &str = "primary";
/// The role of a shadow that has not taken over.
pub const ROLE_SHADOW: &str = "shadow";
/// The role of a daemon that gave up being the one that enforces and tells.
pub const ROLE_RETIRED: &str = "retired";

/// What `guardd` in a slot says of its part in a handover, as its own
/// control service answers it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoverStatus {
    /// Whether the daemon's clients are subscribed and its tracker read, and
    /// it is not leaving: what it needs before it may enforce as the daemon
    /// it would replace does, since until then it knows no process in a
    /// session.
    #[serde(default)]
    pub seeded: bool,
    /// [`ROLE_PRIMARY`], [`ROLE_SHADOW`] or [`ROLE_RETIRED`]; empty, or any
    /// other word, is a role not known.
    #[serde(default)]
    pub role: String,
    /// For a shadow, whether an order to promote would be taken up now: it
    /// has read the active side's offer, and is seeded. Absent for any other
    /// role.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub takes_order: Option<bool>,
}

/// What a credential's own tool binding by its file depends on, as
/// `guardd-linux` sees it (`crates/linux-client/src/binding.rs`): the
/// machine's settings read when the status was asked for, and each tool's
/// file as the daemon last checked it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxStatus {
    /// Yama's `ptrace_scope`, as read now; absent if it could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ptrace_scope: Option<String>,
    /// Whether the scope has been seen below 2, or could not be read, since
    /// `guardd-linux` started, so that no tool binds until it starts again.
    pub scope_seen_low: bool,
    /// `kernel.core_pattern`, as read now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core_pattern: Option<String>,
    /// `fs.suid_dumpable`, as read now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suid_dumpable: Option<String>,
    /// Whether every program a session starts is given a core limit of 0
    /// (`--no-session-cores`, which `--bind-tools` adds).
    pub session_cores_zero: bool,
    /// The consumers file, when one is named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumers_file: Option<String>,
    /// Each tool bound by its file, as checked at the start or the last
    /// reload.
    #[serde(default)]
    pub tools: Vec<ToolBinding>,
    /// Since when, in seconds since the epoch, a program of the caller's
    /// account outside any session has watched for blocks, as its notifier
    /// does: the longest-standing such watch. Absent when none watches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watched_since_unix: Option<u64>,
    /// Each part of self-protection on Linux, as `guardd-linux` holds it.
    /// All off from older daemons, which had none.
    #[serde(default)]
    pub self_protection: LinuxSelfProtection,
    /// Whether `guardd-linux` holds its notification group of renames and
    /// links, so that what scripts read (R-022) is known by its files as
    /// well as by its names, and R-013 sees what a rename or link puts in
    /// place. False when the group could not be made, under `--marks
    /// inodes`, and from older daemons.
    #[serde(default)]
    pub notifications: bool,
    /// Guard's own BPF programs, which refuse a session's starts outside
    /// itself that write no file, as `guardd-linux` loaded them at its
    /// start. Absent from older daemons, which did not say, so read as
    /// not known, never as in force. Boxed, so that a status stays small
    /// beside the protocol's other replies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outside: Option<Box<LinuxOutside>>,
    /// The marks `guardd-linux` placed, [`MARKS_FILESYSTEM`] or
    /// [`MARKS_INODES`]: only file system marks show it a session's write of
    /// a place that runs code later, so R-013 is in force only with them.
    /// Absent from older daemons, so not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marks: Option<String>,
    /// The roots for code from outside, as `guardd-linux` runs them.
    /// Absent from older daemons, which had none or did not say. Boxed,
    /// as `outside` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub footholds: Option<Box<LinuxFootholds>>,
    /// The volumes `guardd-linux` judges under R-036: its setting, and each
    /// removable disk or share it marked. Absent from older daemons, which
    /// had none, so not known. Boxed, as `outside` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volumes: Option<Box<LinuxVolumes>>,
    /// The agents' own programs `guardd-linux` knows by their files, which
    /// alone may read their agent's saved login where a session could put
    /// another. Absent from older daemons and with inode marks, so not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_programs: Option<Box<AgentPrograms>>,
    /// The paths the start left to a thread of their own because they lie on
    /// a share, or are reached through a link to one, that are not marked
    /// yet, each with why: the start looks at no such path, and until the
    /// thread answers, the opens there are not judged. At most
    /// [`UNMARKED_SHOWN`] of them. Empty from an older daemon, which looked at
    /// them in the start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unmarked: Option<Box<Vec<String>>>,
    /// Which events of a session the decision log records beside its
    /// decisions, `decisions`, `sessions` or `all`. Absent from older
    /// daemons, which recorded decisions alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_level: Option<String>,
    /// How R-044, the records of what happened, is set. Absent from older
    /// daemons, which had no such rule, so not known. One byte, so that the
    /// status stays as small as the protocol's other replies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traces: Option<Traces>,
    /// R-045 as `guardd-linux` runs it. Absent from older daemons, which did
    /// not say, so read as not known. Boxed, as `footholds` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disguise: Option<Box<LinuxDisguise>>,
    /// Whether a session's write to the history a shell or a command keeps
    /// is told (R-100), or off. Absent from older daemons, which had none,
    /// so not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_told: Option<bool>,
    /// What `guardd-linux` says of the files that hold the machine's own
    /// secrets (R-101). Absent from older daemons, which had none, so not
    /// known. Boxed, as `outside` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<Box<LinuxSystem>>,
}

impl LinuxStatus {
    /// The status as a caller is shown it: a caller in a session is given none
    /// of what says which rules are off, told or refused, which places are not
    /// judged yet and what the decision log keeps, as the Mac's status keeps
    /// its own (`network`, `other_process`, `session_root`, `analyser`), since
    /// reading them costs no refusal where probing by trying does. What is
    /// the machine's own, a tool's binding and whether its account's notifier
    /// watches stays.
    pub fn shown_to(mut self, in_session: bool) -> LinuxStatus {
        if in_session {
            self.outside = None;
            self.marks = None;
            self.footholds = None;
            self.volumes = None;
            self.agent_programs = None;
            self.unmarked = None;
            self.log_level = None;
            self.traces = None;
            self.disguise = None;
            self.history_told = None;
            self.system = None;
        }
        self
    }
}

/// The most files [`AgentPrograms`] names.
pub const PROGRAMS_SHOWN: usize = 1024;

/// The agents' own programs `guardd-linux` knows, each by its device and
/// inode.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPrograms {
    pub files: Vec<(u64, u64)>,
    /// Whether these are all of them.
    pub whole: bool,
    /// Whether the start's look for them stopped before its end.
    pub cut_short: bool,
}

/// How R-044 is set, as `guardd-linux` says it: off judges nothing, told lets
/// a session's open of a record of what happened through and tells it,
/// refused refuses it; a removal of one is told with the last two. A word a
/// later daemon adds reads as not known.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Traces {
    Off,
    Told,
    Refused,
    #[serde(other)]
    Unknown,
}

/// R-045 on Linux, as `guardd-linux` runs it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxDisguise {
    /// `off` or `told`, the setting `--disguise` gives.
    pub setting: String,
}

/// What `guardd-linux` says of R-101, the machine's own secrets: its setting,
/// `off`, `told` or `refused`; each of the system's folders that hold them
/// that was there and was walked at the last pass, so that a hard link to a
/// secret in one is known by its inode; and each of those a limit cut, whose
/// files past the cut are known by their names alone.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxSystem {
    pub setting: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub walked: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cut: Vec<String>,
}

/// What `guardd-linux` says of a session's use of a removable disk or a
/// share (R-036): its setting, `off` or `told`; whether the notification
/// group that sees the use is held; each volume marked, by its mount point,
/// at most [`VOLUMES_SHOWN`] of them; each not marked yet, for a failure or
/// for want of room, and tried again, with why; each the kernel will not
/// mark or whose point leads to another mount now, with why, never tried
/// again for that mount; each whose server did not answer, not asked again
/// until it does; and the least number of uses not seen because the queue
/// that carries them was full, a lower bound, since one overflow stands for
/// any number lost.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxVolumes {
    pub setting: String,
    pub watched: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub marked: Vec<String>,
    /// How many more were marked than [`LinuxVolumes::marked`] names.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub marked_more: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsupported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stuck: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub dropped: u64,
    /// Where the mount table was cut, when it was ("32 MiB", "100000
    /// lines"): a volume mounted after the cut is not seen. Empty where it
    /// was read whole.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cut: String,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

/// The most volumes a status names, of those marked and of those that could
/// not be.
pub const VOLUMES_SHOWN: usize = 16;

/// The most paths on a share a status names as not marked yet.
pub const UNMARKED_SHOWN: usize = 16;

/// The rule that judges a session's use of a removable disk or a share on
/// Linux.
pub const VOLUME_RULE: &str = "R-036";

/// The roots for code from outside on Linux, as `guardd-linux` runs
/// them: each switch, `off`, `told` or `refused`, and how the exposed
/// kind marks its listeners.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxFootholds {
    /// Remote logins' switch, `--remote-sessions`.
    pub remote: String,
    /// Content handlers' children's switch, `--content-sessions`; empty
    /// from a daemon older than the switch, which is off.
    #[serde(default)]
    pub content: String,
    /// With the content switch on, the handlers lineage marks by, by the
    /// names `--handler` gives, each with one image of its own at least
    /// whose file was checked at the start.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub handlers: Vec<String>,
    /// With the content switch on, what of it does not run, each in words:
    /// a handler's image or a whole handler left out, with why, and the
    /// sockets as good as root not refused. Empty where all of it runs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub content_not: Vec<String>,
    /// Exposed listeners' children's switch, `--exposed-sessions`.
    pub exposed: String,
    /// With the exposed switch on, how often the listing marks listeners,
    /// in seconds.
    #[serde(default)]
    pub listing_interval_s: u64,
    /// Whether Guard's BPF program records each listen, so that a listener
    /// is marked as it listens; false where listeners are marked by the
    /// listing alone, at its interval.
    #[serde(default)]
    pub at_listen: bool,
    /// Why no listen is recorded, where none is.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub at_listen_not: String,
    /// How many listeners are marked now.
    #[serde(default)]
    pub marked: u64,
    /// How many listens the program's ring buffer had no room for since the
    /// start, each time listed at once.
    #[serde(default)]
    pub lost: u64,
    /// Whether the last listing that marks was not whole: its walk or its
    /// sockets not read whole, or holders beyond loopback left unjudged,
    /// so a listener it should mark may not be.
    #[serde(default)]
    pub marking_not_whole: bool,
    /// How many holders beyond loopback that listing left unjudged past its
    /// bound.
    #[serde(default)]
    pub unjudged: u64,
    /// With the exposed switch on, what of it does not run, each in words:
    /// the sockets as good as root not refused, the listing's thread not
    /// started. Empty where all of it runs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_running: Vec<String>,
}

/// [`LinuxStatus::marks`] with file system marks: every open on each
/// marked file system is seen.
pub const MARKS_FILESYSTEM: &str = "filesystem";
/// [`LinuxStatus::marks`] with inode marks alone.
pub const MARKS_INODES: &str = "inodes";

/// Guard's own BPF programs on Linux, group by group, as `guardd-linux`
/// loaded them at its start. Each group stands or falls alone, but the
/// core, without which none is loaded.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxOutside {
    /// Each group loaded, by its name: [`OUTSIDE_CORE`],
    /// [`OUTSIDE_RECEIVED`], [`OUTSIDE_SIGN_IN`], [`OUTSIDE_BUS_PROXY`],
    /// [`OUTSIDE_PLACES`], [`OUTSIDE_READS`], [`OUTSIDE_STAMPS`],
    /// [`OUTSIDE_PROC`], [`OUTSIDE_BULK`] and [`OUTSIDE_KEPT`].
    /// Empty where none is.
    #[serde(default)]
    pub groups: Vec<String>,
    /// Why none is loaded, where none is: `--outside off` was given, or
    /// what the kernel or the machine lacked.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub not_loaded: String,
    /// Whether the socket files bound before the start were found and kept,
    /// as the place programs keep those made since. False where they could
    /// not be, and where the place programs are not loaded.
    #[serde(default)]
    pub kept_before: bool,
    /// What the programs do with a session's connection to its bus:
    /// [`BUS_REFUSED`] or [`BUS_TOLD`]. Anything else is read as told.
    #[serde(default)]
    pub session_bus: String,
    /// Guard's bus proxy's socket, `%U` for each account's user ID, to which
    /// the way to the bus proxy sends a session's connection to its bus;
    /// absent where none is given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bus_proxy: Option<String>,
    /// Which programs that refuse run as tracing programs on a kernel whose
    /// preemption model may preempt them mid-run, and on which model; empty
    /// where none does.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub skippable: String,
    /// The groups, by name, of the programs [`LinuxOutside::skippable`]
    /// names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skippable_groups: Vec<String>,
    /// Runs the kernel has skipped since the start of programs that refuse,
    /// as the stats line's `outside_skipped` counts them, and the groups of
    /// the programs it skipped.
    #[serde(default)]
    pub skipped: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_groups: Vec<String>,
    /// The parts of the BPF layer that have stopped since the start, each
    /// by its name, as the daemon's log says each loudly:
    /// [`OUTSIDE_STOPPED_LINEAGE`] among them takes the stamps' group
    /// out of [`LinuxOutside::groups`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stopped: Vec<String>,
    /// Whether R-014's programs read a file's birth in the kernel, ext4's,
    /// so that a session's own new files do not count; where not, every
    /// file counts. False from older daemons, which had no such programs.
    #[serde(default)]
    pub bulk_birth: bool,
    /// How many folders R-014's moved map holds, as its last sweep counted
    /// them, of its room, past which a session's rename of a folder is refused;
    /// 0 from older daemons.
    #[serde(default)]
    pub moved_marks: u64,
    /// How many times since the start the received group's own mark of a
    /// received socket could not be made because `unixrecvd`, the mark's
    /// own map, was already full: past 0, a socket already connected to
    /// one of the names map's own entries can reach a session with no
    /// later re-check, for every session, until some of its marks are
    /// freed; read live at each status, not cached from the start. 0 from
    /// an older daemon, which keeps no such count.
    #[serde(default)]
    pub unixrecvd_full: u64,
    /// Whether the network layer's forwarder of names currently answers
    /// (its own process, not its BPF groups, which attach whether or not
    /// it does): read live at each status, not cached from the start.
    /// Absent where the network layer is not loaded at all, or from an
    /// older daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarder_up: Option<bool>,
    /// How R-033's two programs are set, [`REACH_OFF`], [`REACH_TOLD`] or
    /// [`REACH_REFUSED`], whether or not their groups loaded: the dumping
    /// signal's, and the attach check's, each off unless it is asked for.
    /// Empty from an older daemon, which had neither, so not known.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signals: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub attach: String,
    /// How `guardd-linux` judges a session's connection to a display, audio
    /// or accessibility server (R-035), [`REACH_OFF`], [`REACH_TOLD`] or
    /// [`REACH_REFUSED`]: it is told by default, and judged by the names map
    /// of the core group's program, so no group of its own. Empty from an
    /// older daemon, which had none, so not known.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub input: String,
    /// How R-023 is set, [`NETWORK_OFF`], [`NETWORK_TOLD`] or [`NETWORK_ON`],
    /// whether or not its groups loaded: under `told` the judges run and
    /// refuse nothing, which the groups loading does not say. Empty from an
    /// older daemon, so not known.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub network: String,
    /// Which sessions are refused a connection to a socket as good as root,
    /// as `--root-sockets` is set: [`ROOT_SOCKETS_TOLD`],
    /// [`ROOT_SOCKETS_SCRIPTS`] or [`ROOT_SOCKETS_ALL`], whether or not the
    /// program that refuses them loaded. Empty from an older daemon, which
    /// says nothing, so not known.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub root_sockets: String,
    /// How the two programs that keep Guard's own files and programs from a
    /// session are set, [`REACH_OFF`], [`REACH_TOLD`] or [`REACH_REFUSED`],
    /// whether or not their groups loaded: both off unless asked for. Empty
    /// from an older daemon, which had neither, so not known.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub guard_files: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub guard_signals: String,
    /// How R-046's program for a session's run of a program from an open file
    /// is set, [`REACH_OFF`], [`REACH_TOLD`] or [`REACH_REFUSED`], whether or
    /// not its group loaded: off unless asked for. Empty from an older
    /// daemon, which had none, so not known.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exec_by_fd: String,
    /// How R-046's program for a session's set of a large `user.` attribute is
    /// set, [`REACH_OFF`] or [`REACH_TOLD`], whether or not its group loaded:
    /// it never refuses, so [`REACH_REFUSED`] is never said. Empty from an
    /// older daemon, so not known.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hidden_attributes: String,
    /// How Guard's BPF programs for R-008 treat a session's change to a record
    /// of what happened, [`REACH_OFF`], [`REACH_TOLD`] or [`REACH_REFUSED`],
    /// whether or not their group loaded. Empty from an older daemon, so not
    /// known.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub trace_programs: String,
    /// How R-103 is set, [`REACH_OFF`] or [`REACH_TOLD`]: whether a session's
    /// run of a program a table names by its file's name is told. It is
    /// judged by the exec worker, not a BPF group, so it holds whether or not
    /// any loaded. Empty from an older daemon, which had none, so not known.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_tools: String,
    /// How R-102's program judges a session's open of a device node, each
    /// class by its own setting, [`REACH_OFF`], [`REACH_TOLD`] or
    /// [`REACH_REFUSED`], whether or not its group loaded: capture, input,
    /// video, sound and framebuffer devices, and raw, disk devices and kernel
    /// memory, whose refusal is of a write alone. Empty from an older daemon,
    /// which had none, so not known.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub device_capture: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub device_raw: String,
    /// How R-047's program judges a request by a session from outside that the
    /// kernel load a module, [`REACH_OFF`], [`REACH_TOLD`] or
    /// [`REACH_REFUSED`], whether or not its group loaded: off unless asked
    /// for. Empty from an older daemon, which had none, so not known.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub module_loads: String,
}

/// The rule that judges a session's run of a program named by its file's
/// name on Linux.
pub const TOOLS_RULE: &str = "R-103";

/// The rule that judges a session's open of a device node on Linux.
pub const DEVICE_RULE: &str = "R-102";

/// The rule that judges a session's connection to a display, audio or
/// accessibility server on Linux.
pub const INPUT_RULE: &str = "R-035";

/// The room of R-014's moved map on Linux, in folders.
pub const MOVED_ROOM: u64 = 16_384;

/// [`LinuxOutside::stopped`]'s names: the thread that keeps the programs'
/// tables, the one that reads their records, the telling of them, the
/// window map's keeping and the lineage map's writing.
pub const OUTSIDE_STOPPED_TABLES: &str = "tables";
pub const OUTSIDE_STOPPED_RECORDS: &str = "records";
pub const OUTSIDE_STOPPED_TELLING: &str = "telling";
pub const OUTSIDE_STOPPED_WINDOW: &str = "window map";
pub const OUTSIDE_STOPPED_LINEAGE: &str = "lineage map";

/// The core group: a session refused the account's user manager's private
/// socket (R-017), a multiplexer's or an editor's server or an `ssh` master
/// it did not start (R-016), and gpg-agent's SSH socket and an SSH agent
/// forwarded in by a login (R-007), and its connections to the session bus
/// told or refused.
pub const OUTSIDE_CORE: &str = "core";
/// A received socket already connected or bound to anything the names
/// map names (the account's user manager's own private socket under
/// R-017, a forwarded agent's under R-007 among them), refused or told
/// the same way a direct connect already is, and the mark that lets a
/// later send through it be judged again; always on, never the network
/// switch's, but a group of its own, so a kernel that will not take one
/// of its programs costs only this check.
pub const OUTSIDE_RECEIVED: &str = "received sockets";
/// The sign-in group: a session's sign-in to this machine refused (R-028).
pub const OUTSIDE_SIGN_IN: &str = "sign-in";
/// The way to Guard's bus proxy: a session's connection to its bus sent to
/// the proxy.
pub const OUTSIDE_BUS_PROXY: &str = "bus proxy";
/// The place programs: a session refused the removal and renaming of a
/// socket file made outside it, and of the folders above one.
pub const OUTSIDE_PLACES: &str = "places";
/// R-022's group: an install or build script's session refused the rename,
/// exchange and hard link of the files R-022 names, and the moves of the
/// folders that hold them.
pub const OUTSIDE_READS: &str = "script renames";
/// The same programs' test of what no session may move: a folder that holds
/// credentials, or a credential by its name (R-006 and each credential's
/// rule). No group of its own, but left out alone where the kernel will take
/// the programs only without it.
pub const OUTSIDE_KEPT: &str = "credential folders";
/// The stamps: each fork and exec stamped as the kernel sends it, so that
/// the place programs and R-022's judge a script's root the daemon has not
/// yet moved into its session as a script's; a group of their own, so that a
/// kernel which will not take them still runs those programs, judging as before
/// them.
pub const OUTSIDE_STAMPS: &str = "stamps";
/// R-029's group: a session refused its reads of another process's
/// environment and auxiliary vector through `/proc`; a group of its own, so
/// that a kernel which will not take it still runs every other.
pub const OUTSIDE_PROC: &str = "environments";
/// R-014's group: a session's removals, renames and truncations by path of
/// the developer's files outside its project counted, with its opens for
/// writing, which `guardd-linux` counts, and refused past the limit; a
/// group of its own, so that a kernel which will not take it still runs
/// every other, and `guardd-linux` counts the opens alone.
pub const OUTSIDE_BULK: &str = "bulk changes";
/// The exposed kind's group: each listen on an Internet socket by a process
/// outside every session recorded, so that the listener is marked at its
/// listen; loaded only with the exposed switch on, and said apart from
/// the coverage's rows, in [`LinuxFootholds`].
pub const OUTSIDE_EXPOSED: &str = "exposed listeners";
/// The network layer's judging group (R-023): a session's connections
/// and sends judged by where they go, and this machine's listeners by
/// who holds them; loaded only with its switch on, a group of its own.
pub const OUTSIDE_NET: &str = "network";
/// The network layer's way to Guard's forwarder of names: a session's
/// lookups sent there and their answers given back the address asked; a
/// group of its own, whose failure leaves names unknown.
pub const OUTSIDE_NET_NAMES: &str = "network names";
/// The network layer's count of what a session's connections send, read at
/// their end; a group of its own, whose failure leaves amounts untold.
pub const OUTSIDE_NET_SENT: &str = "network amounts";
/// The probing tripwire's hold: a `SIGCONT` to a paused session's process
/// refused; loaded only with the tripwire set to pause, and said apart from the
/// coverage's rows.
pub const OUTSIDE_HOLD: &str = "tripwire hold";
/// R-033's signal program: a session's signal that makes a process outside
/// it dump its memory told or refused; loaded only with `--signals told` or
/// `refused`, off by default, and said apart from the coverage's other rows,
/// in [`LinuxOutside::signals`].
pub const OUTSIDE_SIGNALS: &str = "dump signals";
/// R-033's attach program: a session's attach to a process outside it, or
/// its read of one's memory or copy of its descriptors, told or refused;
/// loaded only with `--attach told` or `refused`, off by default.
pub const OUTSIDE_ATTACH: &str = "attach";
/// R-008's programs for Guard's own files: a session's removal, renaming or
/// change of mode, owner or size of one of Guard's files and folders, told or
/// refused; loaded only with `--guard-files told` or `refused`, off by default,
/// and said apart from the coverage's rows, in [`LinuxOutside::guard_files`].
pub const OUTSIDE_GUARD: &str = "guard files";
/// R-008's program for a signal: a session's signal, any but 0, to a process
/// running one of Guard's own programs, told or refused; loaded only with
/// `--guard-signals told` or `refused`, off by default, in
/// [`LinuxOutside::guard_signals`].
pub const OUTSIDE_GUARD_SIGNALS: &str = "guard signals";
/// R-046's programs: a session's run of a program from an open file, told or
/// refused, with `--exec-by-fd`, and its set of a large `user.` attribute,
/// told, with `--hidden-attributes`; one group, loaded when either is not
/// off, off by default, and said apart from the coverage's other rows, in
/// [`LinuxOutside::exec_by_fd`].
pub const OUTSIDE_EVADE: &str = "evasion";

/// R-102's program: a session's open of a device node, judged by its type and
/// numbers, told or refused; loaded only with `--device-capture` or
/// `--device-raw` told or refused, in [`LinuxOutside::device_capture`] and
/// [`LinuxOutside::device_raw`].
pub const OUTSIDE_DEVICES: &str = "devices";
/// R-047's program: a request by a session from outside that the kernel load a
/// module, told or refused; loaded only with `--module-loads told` or
/// `refused`, off by default, in [`LinuxOutside::module_loads`].
pub const OUTSIDE_MODULES: &str = "module loads";
/// [`LinuxOutside::signals`] and [`LinuxOutside::attach`] as `guardd-linux`
/// is set: a program that is off is not loaded, one that is told lets
/// through and tells, one that is refused refuses.
pub const REACH_OFF: &str = "off";
pub const REACH_TOLD: &str = "told";
pub const REACH_REFUSED: &str = "refused";
/// [`LinuxOutside::root_sockets`] as `guardd-linux` is set: told refuses the
/// sockets as good as root to no session but an exposed or a content one,
/// scripts also to an install or build script's, all to every session.
pub const ROOT_SOCKETS_TOLD: &str = "told";
pub const ROOT_SOCKETS_SCRIPTS: &str = "scripts";
pub const ROOT_SOCKETS_ALL: &str = "all";
/// [`LinuxOutside::session_bus`] when a session's connection to its bus is
/// refused.
pub const BUS_REFUSED: &str = "refused";
/// [`LinuxOutside::session_bus`] when it is let through and told.
pub const BUS_TOLD: &str = "told";

impl LinuxOutside {
    /// Whether the group named `name` is loaded.
    pub fn loaded(&self, name: &str) -> bool {
        self.groups.iter().any(|g| g == name)
    }

    /// Whether a session's connection to its real bus is refused, as it is
    /// wherever Guard's bus proxy is given.
    pub fn bus_refused(&self) -> bool {
        self.session_bus == BUS_REFUSED
    }
}

/// Self-protection on Linux, part by part: sessions there are kept from
/// root by their runs and polkit's rule alone.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxSelfProtection {
    /// R-027: a session refused the programs that can make it root, judged
    /// at their run, which needs file system marks.
    pub privilege: bool,
    /// R-008's Linux form: a session refused opens that write Guard's
    /// files, which needs file system marks.
    pub guard_files: bool,
    /// The polkit socket is served, which polkit's rule asks.
    pub polkit_socket: bool,
    /// The installer's polkit rule is in place, refusing a session every
    /// request polkit decides.
    pub polkit_rule: bool,
}

/// One tool bound by its file, as `guardd-linux` last checked it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolBinding {
    /// The consumer's name: git, gh, aws and so on.
    pub name: String,
    pub path: String,
    /// `recorded`: root's alone down its path, its SHA-256 the one recorded;
    /// `differs`: its SHA-256 is another; `unhashed`: no digest could be
    /// made; `unsafe`: missing, not a regular file, or it or a folder above
    /// it is not root's alone.
    pub file: String,
}

/// One socket that waits for others, beyond loopback or a risky one on
/// loopback, and the process that holds it. Its arguments are never sent:
/// they can carry a token. Only what was made of them is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listening {
    pub pid: u32,
    pub pidversion: u32,
    /// Its account, by effective user ID.
    pub uid: u32,
    pub ppid: u32,
    /// The parent's executable, when it could be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// The executable, as the kernel names its file.
    pub path: String,
    /// For an interpreter, the script it runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    pub platform: bool,
    /// tcp or udp.
    pub proto: String,
    /// The address it is bound to, as written: `0.0.0.0` and `::` are every
    /// address the Mac has.
    pub address: String,
    pub port: u16,
    /// It listens beyond loopback.
    pub exposed: bool,
    /// launchd, macos, third_party or no_team (`policy::listen::Origin`).
    pub origin: String,
    /// What the inventory says of who it is.
    pub origin_says: String,
    /// The macOS sharing service it is, by its name in Sharing settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// The risky pattern it matches (`policy::listen::Risk::name`), and what
    /// the inventory says of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub says: Option<String>,
    /// The agent or script session it is in, which only `guardd` knows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<AgentKind>,
    /// On Linux, the unit its cgroup in the unified hierarchy names, as a
    /// label only, and its kind (`policy::listen::UnitKind::name`): the
    /// account can move its own processes between its units.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_kind: Option<String>,
    /// On Linux, the socket's inode, the same for every process that holds
    /// it, as systemd and the service it hands a socket to both do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inode: Option<u64>,
    /// On Linux, its process's network namespace, by the inode
    /// `/proc/PID/ns/net` names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_ns: Option<u64>,
}

/// A listing of what listens to the network: a snapshot, which says what
/// listens, not what can be reached.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listing {
    pub listed_unix: u64,
    pub took_ms: u64,
    /// all: every account's processes, as `guardd` lists them as root, shown
    /// as the caller may see them; own: only the lister's own account's,
    /// as `guard` lists them when `guardd` is not answering.
    pub whose: String,
    /// Every process was read whole, in time.
    pub whole: bool,
    /// How many processes were listed.
    pub processes: usize,
    /// Beyond loopback first, then the risky ones on loopback.
    pub listeners: Vec<Listening>,
    /// Listeners of another account's, which this caller is not shown.
    #[serde(default)]
    pub hidden: usize,
    /// What the listing says of itself, each in words: why it is not
    /// whole, and what it does not read. Empty from `guardd` on macOS,
    /// whose listing says only `whole`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// The last listing in brief, for `guard coverage`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListingSummary {
    pub listed_unix: u64,
    /// Listeners beyond loopback the caller may see.
    pub exposed: usize,
    /// Risky listeners on loopback the caller may see.
    pub loopback_risky: usize,
    pub whole: bool,
}

impl Listing {
    pub fn summary(&self) -> ListingSummary {
        ListingSummary {
            listed_unix: self.listed_unix,
            exposed: self.listeners.iter().filter(|l| l.exposed).count(),
            loopback_risky: self.listeners.iter().filter(|l| !l.exposed).count(),
            whole: self.whole,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Status(Status),
    /// Oldest first, as [`Reply::blocks`] makes it; `left_out` of the blocks
    /// asked for, the oldest, would have made it longer than its reader
    /// reads.
    Blocks {
        blocks: Vec<Block>,
        total: u64,
        #[serde(default, skip_serializing_if = "none_left_out")]
        left_out: u64,
    },
    /// The answer to `begin`: the call's start is recorded, or already was.
    Begun,
    Why { blocks: Vec<Block> },
    Watching,
    Block(Block),
    /// On a watch: a decoy touched outside every session, told (R-030).
    /// Only to a watcher outside every session that may see it.
    Touch(Box<Touch>),
    /// On a watch: a remote login from a place not seen before (R-025), to
    /// every watcher outside a session, whoever's it was: `last` shows every
    /// account the same.
    Login(Login),
    Heartbeat,
    Error { error: String },
    Exposure(Listing),
    /// The answer to `tripwire`.
    Tripwire { sessions: Vec<TripView> },
    /// The answer to `resume`: the session's processes continued.
    Resumed { session: String, processes: u32 },
    /// The answer to `noticed`: the catalogued slugs queued since the
    /// last ask.
    Noticed { slugs: Vec<String> },
    /// The answer to `phrase`: the asking account's four words.
    Phrase { phrase: crate::phrase::Words },
    /// The answer to `analyser`, when it was not refused: what was done.
    Analysed { heard: Heard },
}

/// A remote login that succeeded, from a place its account was not signed in
/// from since `guardd` started.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Login {
    pub unix_ms: u64,
    pub user: String,
    pub uid: Option<u32>,
    pub source: String,
}

/// What `guardd` did with an alert or a hold request it did not refuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Heard {
    /// An alert, offered to the person.
    Offered,
    /// A session paused at the analyser's request: its processes stopped.
    Paused { processes: u32 },
    /// The setting tells and does not pause, or `guardd` observes: a line
    /// says what it would have done and nothing was stopped.
    WouldPause,
    /// The day's or the hour's pauses at the analyser's request are used:
    /// told, not paused.
    BudgetSpent,
}

/// A session that tripped the probing tripwire, as `tripwire` shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TripView {
    /// The session, as `resume` names it.
    pub session: String,
    pub kind: AgentKind,
    pub action: model::TripAction,
    /// Its different refusals within the window when it tripped.
    pub count: u32,
    /// When it tripped.
    pub unix_ms: u64,
    /// The account the session runs as.
    pub uid: u32,
    /// The processes stopped or ended when it tripped.
    pub processes: u32,
    /// Whether the daemon still holds it paused, until it is resumed.
    pub held: bool,
    /// Whether a decoy's touch, R-030, charged this trip (`sees`): never
    /// shown to the session itself, which must never learn from this that
    /// what it touched was a decoy, only to the developer. Absent from
    /// older records, read as `false`.
    #[serde(default)]
    pub from_canary: bool,
    /// The detector that asked, where the analyser had the session paused
    /// (R-041): `guard tripwire` says "held at the analyser's request".
    /// Never shown to a session. Absent for a trip by refusals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u32,
    pub reply: Reply,
}

/// A reply as one line, with its newline.
pub fn reply_line(reply: Reply) -> String {
    let mut s = serde_json::to_string(&Envelope { v: VERSION, reply }).unwrap_or_default();
    s.push('\n');
    s
}

/// Whether only the socket answers `op`. The control service finds its
/// caller from a process ID, which can name another process by the time it is
/// read, so it answers nothing a session must not be told or that acts on a
/// session's record: the phrase, what a session noticed, a tool call's marks
/// and the analyser's requests go only to an identity read from the
/// connection itself. `watch` is a stream, and `exposure` can take a second,
/// for which the service's one queue would make every other request wait.
pub fn socket_only(op: Op) -> bool {
    matches!(op, Op::Watch | Op::Why | Op::Begin | Op::Exposure | Op::Analyser | Op::Phrase | Op::Noticed)
}

/// A request as one line, with its newline.
pub fn request_line(req: &Request) -> String {
    let mut s = serde_json::to_string(req).unwrap_or_default();
    s.push('\n');
    s
}

/// Parse one reply line.
pub fn parse_reply(line: &str) -> Result<Reply, String> {
    let e: Envelope = serde_json::from_str(line.trim()).map_err(|e| format!("not a reply: {e}"))?;
    if e.v != VERSION {
        return Err(format!("protocol version {} is not {VERSION}", e.v));
    }
    Ok(e.reply)
}

/// Why a call to `guardd` gave no answer that can be used. Only
/// [`CallError::NotRunning`] may be told as Guard not running.
#[derive(Debug)]
pub enum CallError {
    /// Nothing answers: `guardd` is not running, or, on macOS alone, its
    /// queue of callers has stayed full, which reads the same. The words name
    /// the socket or service tried.
    NotRunning(String),
    /// No answer this time: none came in time, the connection broke first, or
    /// this process may not reach the socket.
    NoAnswer(String),
    /// `guardd` is running and refused the request, for the reason given.
    Refused(String),
    /// It answered in a form this reader does not know.
    Unreadable(String),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The menu bar app tells these apart by how each begins.
        match self {
            CallError::Refused(e) => write!(f, "guardd refused the request: {e}"),
            CallError::NotRunning(m) | CallError::NoAnswer(m) | CallError::Unreadable(m) => write!(f, "{m}"),
        }
    }
}

/// Whether a read or write ended for want of time, which each platform says
/// its own way.
fn timed_out(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
}

/// How long a caller that has waited long to connect still waits for the
/// answer, at the least.
const REPLY_AT_LEAST: Duration = Duration::from_millis(50);
/// How often a caller turned away as [`CALLERS_WAITING`] asks again.
const ASK_AGAIN: Duration = Duration::from_millis(50);

/// A connection to `guardd` that has sent its request.
pub struct Connection {
    reader: BufReader<UnixStream>,
}

impl Connection {
    /// Connect to the socket at `path`, send `req`, and wait for each reply,
    /// the first within `timeout` of now and each later one for no longer.
    pub fn open(path: &Path, req: &Request, timeout: Duration) -> Result<Connection, CallError> {
        let start = Instant::now();
        let stream = connect_within(path, timeout).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                CallError::NotRunning(format!("guardd is not answering on {}: {e}", path.display()))
            }
            // A sandbox may keep this process from a socket that is served.
            _ => CallError::NoAnswer(format!("guardd could not be asked on {}: {e}", path.display())),
        })?;
        Connection::over(stream, req, timeout.saturating_sub(start.elapsed()).max(REPLY_AT_LEAST))
    }

    /// Send `req` on `stream`. A caller turned away is answered and closed
    /// before it has sent anything, which fails the sending, so what was
    /// already said is read before the connection is given up.
    fn over(mut stream: UnixStream, req: &Request, timeout: Duration) -> Result<Connection, CallError> {
        let sent = stream
            .set_read_timeout(Some(timeout))
            .and_then(|()| stream.set_write_timeout(Some(timeout)))
            .and_then(|()| stream.write_all(request_line(req).as_bytes()));
        let mut c = Connection { reader: BufReader::new(stream) };
        match sent {
            Ok(()) => Ok(c),
            Err(e) => {
                let said = c.reader.get_ref().set_nonblocking(true).and_then(|()| c.reader.fill_buf().map(|b| !b.is_empty()));
                if said.unwrap_or(false) { Ok(c) } else { Err(CallError::NoAnswer(e.to_string())) }
            }
        }
    }

    /// The next reply, a refusal among them. A closed connection is an error.
    pub fn recv(&mut self) -> Result<Reply, CallError> {
        let mut line = String::new();
        let n = (&mut self.reader)
            .take(MAX_REPLY as u64)
            .read_line(&mut line)
            .map_err(|e| {
                let why = if timed_out(&e) { "none came in time".to_owned() } else { e.to_string() };
                CallError::NoAnswer(format!("reading guardd's reply: {why}"))
            })?;
        if n == 0 {
            return Err(CallError::NoAnswer("guardd closed the connection".into()));
        }
        parse_reply(&line).map_err(CallError::Unreadable)
    }

    /// Change how long `recv` waits.
    pub fn set_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.reader.get_ref().set_read_timeout(timeout)
    }
}

fn none_left_out(n: &u64) -> bool {
    *n == 0
}

/// The newest of `blocks`, which come oldest first, that together take at
/// most `room` bytes in a reply, still oldest first, and how many were left
/// out.
pub fn newest_within(mut blocks: Vec<Block>, room: usize) -> (Vec<Block>, u64) {
    let mut used = 0usize;
    let fits = blocks
        .iter()
        .rev()
        .take_while(|b| {
            used = used.saturating_add(serde_json::to_string(b).map_or(usize::MAX, |s| s.len().saturating_add(1)));
            used <= room
        })
        .count();
    let over = blocks.len() - fits;
    blocks.drain(..over);
    (blocks, over as u64)
}

impl Reply {
    /// The answer to `blocks`, no longer than its reader reads.
    pub fn blocks(blocks: Vec<Block>, total: u64) -> Reply {
        let (blocks, left_out) = newest_within(blocks, REPLY_ROOM);
        Reply::Blocks { blocks, total, left_out }
    }

    /// This reply, or the refusal it is: every way to ask for one reply ends
    /// here, so a caller meets a refusal only as [`CallError::Refused`].
    pub fn unless_refused(self) -> Result<Reply, CallError> {
        match self {
            Reply::Error { error } => Err(CallError::Refused(error)),
            r => Ok(r),
        }
    }
}

/// One request, one reply, at the installed socket.
pub fn call(req: &Request, timeout: Duration) -> Result<Reply, CallError> {
    call_at(Path::new(crate::paths::SOCKET), req, timeout)
}

/// [`call`], at the socket `path`.
pub fn call_at(path: &Path, req: &Request, timeout: Duration) -> Result<Reply, CallError> {
    let start = Instant::now();
    loop {
        let left = timeout.saturating_sub(start.elapsed());
        match Connection::open(path, req, left)?.recv()?.unless_refused() {
            Err(CallError::Refused(e)) if e == CALLERS_WAITING && left > ASK_AGAIN => std::thread::sleep(ASK_AGAIN),
            answer => return answer,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn block() -> Block {
        Block {
            canary: None,
            seq: 3,
            ts: "2026-11-18T21:32:05.000000Z".into(),
            unix_ms: 1_794_259_925_000,
            event: "open".into(),
            outcome: Outcome::Denied,
            rule: "R-001".into(),
            what: "AWS credentials".into(),
            credential: "aws".into(),
            tier: 1,
            file: "/Users/e2/.aws/credentials".into(),
            alias_of: None,
            device: Some(16_777_232),
            inode: Some(42),
            process: "/bin/cat".into(),
            pid: 812,
            auid: 501,
            euid: 502,
            signing_id: Some("com.apple.cat".into()),
            team_id: None,
            platform: true,
            cdhash: Some("0123456789abcdef0123456789abcdef01234567".into()),
            cs_flags: Some(1),
            session: "800.2".into(),
            kind: AgentKind::ClaudeCode,
            root_actor: false,
            detail: None,
            outer: None,
            tripwire: None,
            analyser: None,
        }
    }

    /// The probing tripwire's requests: a listing of the sessions that
    /// tripped, and a resume, which alone names a session.
    #[test]
    fn a_resume_names_one_session_and_nothing_else_does() {
        let resume = Request::resume("claude_code.4656.98765");
        assert_eq!(Request::parse(&request_line(&resume)).unwrap(), resume);
        assert_eq!(Request::parse(r#"{"v":1,"op":"tripwire"}"#).unwrap(), Request::new(Op::Tripwire));
        let long = "s".repeat(MAX_SESSION + 1);
        for bad in [
            r#"{"v":1,"op":"resume"}"#.to_owned(),
            r#"{"v":1,"op":"resume","session":""}"#.to_owned(),
            r#"{"v":1,"op":"resume","session":"a b"}"#.to_owned(),
            r#"{"v":1,"op":"resume","session":"a\nb"}"#.to_owned(),
            format!(r#"{{"v":1,"op":"resume","session":"{long}"}}"#),
            r#"{"v":1,"op":"tripwire","session":"a"}"#.to_owned(),
            r#"{"v":1,"op":"blocks","session":"a"}"#.to_owned(),
            r#"{"v":1,"op":"resume","session":"a","call":"b"}"#.to_owned(),
        ] {
            assert!(Request::parse(&bad).is_err(), "{bad}");
        }
        assert!(Request::parse(&format!(r#"{{"v":1,"op":"resume","session":"{}"}}"#, "s".repeat(MAX_SESSION))).is_ok());
    }

    #[test]
    fn a_trip_block_carries_what_was_done_and_others_are_written_as_before() {
        let plain = serde_json::to_string(&block()).unwrap();
        assert!(!plain.contains("tripwire"), "{plain}");
        let mut b = block();
        b.tripwire = Some(model::Tripped {
            session: "800.2".into(),
            kind: AgentKind::ClaudeCode,
            action: model::TripAction::Told,
            count: 5,
            threshold: 5,
            window_s: 600,
            processes: 0,
            from_canary: false,
            by: None,
        });
        let line = reply_line(Reply::Block(b.clone()));
        assert_eq!(parse_reply(&line).unwrap(), Reply::Block(b));
        let views = Reply::Tripwire {
            sessions: vec![TripView {
                session: "800.2".into(),
                kind: AgentKind::ClaudeCode,
                action: model::TripAction::Paused,
                count: 6,
                unix_ms: 1_794_259_925_000,
                uid: 501,
                processes: 3,
                held: true,
                from_canary: false,
                by: None,
            }],
        };
        assert_eq!(parse_reply(&reply_line(views.clone())).unwrap(), views);
        let resumed = Reply::Resumed { session: "800.2".into(), processes: 3 };
        assert_eq!(parse_reply(&reply_line(resumed.clone())).unwrap(), resumed);
    }

    #[test]
    fn requests_round_trip_and_bad_ones_are_refused() {
        let mut r = Request::new(Op::Blocks);
        r.limit = Some(5);
        assert_eq!(Request::parse(&request_line(&r)).unwrap(), r);
        assert_eq!(Request::parse(r#"{"v":1,"op":"why"}"#).unwrap(), Request::new(Op::Why));
        for bad in [r#"{"v":2,"op":"why"}"#, r#"{"v":1,"op":"allow"}"#, r#"{"v":1,"op":"why","grant":true}"#, "why"] {
            assert!(Request::parse(bad).is_err(), "{bad}");
        }
    }

    fn analyser(alert: Option<Alert>, hold: Option<HoldAsk>) -> Request {
        Request { alert, hold, ..Request::new(Op::Analyser) }
    }

    #[test]
    fn an_analyser_request_carries_one_whole_alert_or_one_whole_hold_request() {
        use crate::alert::sample;
        let a = analyser(Some(sample::alert()), None);
        assert_eq!(Request::parse(&request_line(&a)).unwrap(), a);
        let h = analyser(None, Some(sample::hold()));
        assert_eq!(Request::parse(&request_line(&h)).unwrap(), h);
        let line = request_line(&a);
        assert!(line.contains(r#""op":"analyser""#) && line.len() < MAX_REQUEST, "{line}");
        // Neither, both, and either on another op.
        assert!(Request::parse(&request_line(&Request::new(Op::Analyser))).is_err());
        assert!(Request::parse(&request_line(&analyser(Some(sample::alert()), Some(sample::hold())))).is_err());
        for op in [Op::Status, Op::Blocks, Op::Why, Op::Watch, Op::Exposure, Op::Tripwire, Op::Noticed] {
            let with_alert = Request { alert: Some(sample::alert()), ..Request::new(op) };
            let with_hold = Request { hold: Some(sample::hold()), ..Request::new(op) };
            assert!(Request::parse(&request_line(&with_alert)).is_err(), "{op:?} with an alert");
            assert!(Request::parse(&request_line(&with_hold)).is_err(), "{op:?} with a hold request");
        }
        // A call or a session beside the body.
        assert!(Request::parse(&request_line(&Request { call: Some("c".into()), ..a.clone() })).is_err());
        assert!(Request::parse(&request_line(&Request { session: Some("s".into()), ..a.clone() })).is_err());
        // The body is checked, not just read: a request over a field's cap is refused whole.
        let mut long = sample::alert();
        long.reason = "r".repeat(crate::alert::MAX_REASON + 1);
        assert!(Request::parse(&request_line(&analyser(Some(long), None))).is_err());
        let mut none = sample::hold();
        none.evidence_seqs.clear();
        assert!(Request::parse(&request_line(&analyser(None, Some(none)))).is_err());
        // An unknown field beside the body, and inside it.
        let extra = line.replacen(r#""v":1"#, r#""v":1,"x":1"#, 1);
        assert!(Request::parse(&extra).is_err(), "{extra}");
        let inside = line.replacen(r#""id":"#, r#""x":1,"id":"#, 1);
        assert!(Request::parse(&inside).is_err(), "{inside}");
    }

    /// Hostile text is refused in bounded time: a megabyte for one field, a
    /// million tokens, nesting a parser would recurse on, however it is shaped.
    #[test]
    fn hostile_analyser_lines_are_refused_within_the_time_bound() {
        let bound = if cfg!(debug_assertions) { Duration::from_secs(2) } else { Duration::from_millis(200) };
        let head = r#"{"v":1,"op":"analyser","alert":{"id":1,"ts":"2026-11-18T21:33:20.000000Z","run":"r","session":"s","kind":"claude_code","uid":1,"detector":"staging","rule":"R-040","state":"told","#;
        let tail = r#""count":1,"threshold":1,"evidence":[]}}"#;
        let megabyte = "a".repeat(1 << 20);
        let tokens = vec![r#""T1033""#; 1_000_000].join(",");
        let deep = "[".repeat(200_000);
        let lines = [
            format!(r#"{head}"techniques":["T1033"],"reason":"{megabyte}",{tail}"#),
            format!(r#"{head}"techniques":[{tokens}],"reason":"x",{tail}"#),
            format!(r#"{head}"techniques":{deep},"reason":"x",{tail}"#),
            format!(r#"{{"v":1,"op":"analyser","hold":{{"alert_id":1,"run":"r","session":"s","detector":"staging","evidence_seqs":[{}]}}}}"#, vec!["1"; 1_000_000].join(",")),
            format!(r#"{{"v":1,"op":"analyser","hold":{{"alert_id":1,"run":"r","session":"{megabyte}","detector":"staging","evidence_seqs":[1]}}}}"#),
        ];
        for line in lines {
            let start = std::time::Instant::now();
            assert!(Request::parse(&line).is_err());
            assert!(start.elapsed() < bound, "{:?} for {} bytes", start.elapsed(), line.len());
        }
    }

    #[test]
    fn a_block_of_the_analysers_is_hidden_from_sessions_by_its_note_event_or_rule() {
        let mut b = block();
        assert!(!b.hidden_from_sessions());
        b.analyser = Some(crate::alert::sample::alert().note());
        assert!(b.hidden_from_sessions(), "by its note");
        let mut by_event = block();
        by_event.event = crate::alert::EVENT.into();
        assert!(by_event.hidden_from_sessions(), "by its event");
        for rule in [crate::alert::ALERT_RULE, crate::alert::HOLD_RULE] {
            let mut by_rule = block();
            by_rule.rule = rule.into();
            assert!(by_rule.hidden_from_sessions(), "by {rule}");
        }
        for other in ["R-001", "R-039", "R-042", "R-0400", ""] {
            let mut b = block();
            b.rule = other.into();
            assert!(!b.hidden_from_sessions(), "{other:?}");
        }
    }

    #[test]
    fn a_block_no_session_is_shown_is_the_analysers_or_a_decoys() {
        assert!(!block().never_shown_to_a_session());
        let mut analyser = block();
        analyser.event = crate::alert::EVENT.into();
        assert!(analyser.never_shown_to_a_session(), "the analyser's");
        let mut decoy = block();
        decoy.rule = policy::canary::RULE.into();
        assert!(decoy.never_shown_to_a_session() && !decoy.hidden_from_sessions(), "R-030's own");
        let mut trip = block();
        trip.tripwire = Some(model::Tripped { session: "800.1".into(), kind: model::AgentKind::ClaudeCode, action: model::TripAction::Told, count: 0, threshold: 5, window_s: 600, processes: 0, from_canary: true, by: None });
        assert!(trip.never_shown_to_a_session(), "a trip a decoy caused");
        trip.tripwire.as_mut().unwrap().from_canary = false;
        assert!(!trip.never_shown_to_a_session(), "a trip that no decoy caused is shown");
    }

    #[test]
    fn an_analyser_note_is_written_only_when_present_and_a_reply_to_it_reads_back() {
        let plain = serde_json::to_string(&block()).unwrap();
        assert!(!plain.contains("analyser"), "{plain}");
        let mut b = block();
        b.analyser = Some(crate::alert::sample::alert().note());
        assert_eq!(parse_reply(&reply_line(Reply::Block(b.clone()))).unwrap(), Reply::Block(b));
        for heard in [Heard::Offered, Heard::Paused { processes: 3 }, Heard::WouldPause, Heard::BudgetSpent] {
            let line = reply_line(Reply::Analysed { heard });
            assert!(!line.contains("error"), "{line}");
            assert_eq!(parse_reply(&line).unwrap(), Reply::Analysed { heard });
        }
    }

    #[test]
    fn a_call_id_goes_only_with_begin_and_why_and_is_bounded() {
        let begin = Request::for_call(Op::Begin, "toolu_01ABC123");
        assert_eq!(Request::parse(&request_line(&begin)).unwrap(), begin);
        let why = Request::for_call(Op::Why, "call_9");
        assert_eq!(Request::parse(&request_line(&why)).unwrap(), why);
        let of_codex = Request { agent: Some(AgentKind::Codex), ..why };
        assert_eq!(Request::parse(&request_line(&of_codex)).unwrap(), of_codex);
        let long = "x".repeat(MAX_CALL + 1);
        for bad in [
            r#"{"v":1,"op":"begin"}"#.to_owned(),
            r#"{"v":1,"op":"status","call":"a"}"#.to_owned(),
            r#"{"v":1,"op":"watch","call":"a"}"#.to_owned(),
            r#"{"v":1,"op":"why","call":""}"#.to_owned(),
            r#"{"v":1,"op":"why","call":"a b"}"#.to_owned(),
            r#"{"v":1,"op":"why","call":"a\nb"}"#.to_owned(),
            r#"{"v":1,"op":"status","agent":"codex"}"#.to_owned(),
            r#"{"v":1,"op":"why","agent":"nobody"}"#.to_owned(),
            format!(r#"{{"v":1,"op":"begin","call":"{long}"}}"#),
        ] {
            assert!(Request::parse(&bad).is_err(), "{bad}");
        }
        assert!(is_call_id(&"y".repeat(MAX_CALL)));
    }

    #[test]
    fn replies_round_trip_as_one_line_each() {
        for reply in [
            Reply::Block(block()),
            Reply::Blocks { blocks: vec![block()], total: 9, left_out: 0 },
            Reply::Blocks { blocks: vec![block()], total: 9, left_out: 3 },
            Reply::Begun,
            Reply::Why { blocks: vec![] },
            Reply::Watching,
            Reply::Heartbeat,
            Reply::Error { error: "no".into() },
        ] {
            let line = reply_line(reply.clone());
            assert_eq!(line.matches('\n').count(), 1, "{line}");
            assert_eq!(parse_reply(&line).unwrap(), reply);
        }
    }

    #[test]
    fn a_block_names_its_tool_and_protected_path() {
        let mut b = block();
        assert_eq!((b.tool(), b.protected_path(), b.refused()), ("cat", "/Users/e2/.aws/credentials", true));
        b.file = "/Users/e2/work/c".into();
        b.alias_of = Some("/Users/e2/.aws/credentials".into());
        b.outcome = Outcome::AllowedByException;
        assert_eq!((b.protected_path(), b.refused()), ("/Users/e2/.aws/credentials", false));
        b.outcome = Outcome::Told;
        assert!(!b.refused());
        assert!(reply_line(Reply::Block(b)).contains(r#""outcome":"told""#));
    }

    /// What `guardd-linux` says of its BPF programs and its marks: a group
    /// is loaded only by its name, and the bus refused only by its word; and
    /// an older daemon's status, which says neither, reads as not known,
    /// never as in force.
    #[test]
    fn linux_says_its_bpf_groups_and_marks_and_an_older_status_reads_as_not_known() {
        let o = LinuxOutside {
            groups: vec![OUTSIDE_CORE.into(), OUTSIDE_PLACES.into()],
            not_loaded: String::new(),
            kept_before: true,
            session_bus: BUS_REFUSED.into(),
            bus_proxy: None,
            ..LinuxOutside::default()
        };
        assert!(o.loaded(OUTSIDE_CORE) && o.loaded(OUTSIDE_PLACES), "{o:?}");
        // The forms' fields read as none from a daemon that sends neither.
        let older: LinuxOutside = serde_json::from_str(r#"{"groups":["core"],"kept_before":true,"session_bus":"refused"}"#).expect("an older outside");
        assert_eq!((older.skippable.as_str(), older.skipped), ("", 0));
        assert!(!o.loaded(OUTSIDE_SIGN_IN) && !o.loaded(OUTSIDE_BUS_PROXY) && !o.loaded("Core") && !o.loaded(""), "{o:?}");
        assert!(o.bus_refused());
        for told in [BUS_TOLD, "", "Refused", "maybe"] {
            assert!(!LinuxOutside { session_bus: told.into(), ..o.clone() }.bus_refused(), "{told:?}");
        }
        // An older daemon's Linux part, with neither field.
        let l: LinuxStatus = serde_json::from_str(r#"{"scope_seen_low":false,"session_cores_zero":false}"#).expect("an older status");
        assert_eq!((l.outside.clone(), l.marks.clone(), l.traces), (None, None, None), "no setting from an older daemon");
        // A part with nothing in it: none loaded, nothing kept, the bus told.
        let empty: LinuxOutside = serde_json::from_str("{}").expect("an empty part");
        assert!(empty.groups.is_empty() && !empty.kept_before && !empty.bus_refused() && !empty.loaded(OUTSIDE_CORE), "{empty:?}");
        // And both round trip.
        let l = LinuxStatus { outside: Some(Box::new(o)), marks: Some(MARKS_FILESYSTEM.into()), traces: Some(Traces::Refused), ..l };
        let written = serde_json::to_string(&l).expect("written");
        assert!(written.contains("\"traces\":\"refused\""), "{written}");
        let back: LinuxStatus = serde_json::from_str(&written).expect("read back");
        assert_eq!(back, l);
        assert!(!serde_json::to_string(&LinuxStatus { traces: None, ..l.clone() }).expect("written").contains("traces"), "absent when not said");
        for (word, want) in [("off", Traces::Off), ("told", Traces::Told), ("refused", Traces::Refused), ("on", Traces::Unknown), ("", Traces::Unknown)] {
            let said: LinuxStatus = serde_json::from_str(&format!(r#"{{"scope_seen_low":false,"session_cores_zero":false,"traces":"{word}"}}"#)).expect("a status");
            assert_eq!(said.traces, Some(want), "{word:?}");
        }
    }

    /// R-036's part of the status: absent from an older daemon, so not known;
    /// empty lists and a zero count left out of what is sent; and the room
    /// a status gives a list the one constant says.
    #[test]
    fn the_status_says_the_volumes_and_an_older_one_says_none() {
        let l: LinuxStatus = serde_json::from_str(r#"{"scope_seen_low":false,"session_cores_zero":false}"#).expect("an older status");
        assert_eq!(l.volumes, None);
        let v = LinuxVolumes { setting: "told".into(), watched: true, ..LinuxVolumes::default() };
        let text = serde_json::to_string(&v).expect("written");
        assert_eq!(text, r#"{"setting":"told","watched":true}"#, "an empty list and a zero count are not sent");
        let back: LinuxVolumes = serde_json::from_str(&text).expect("read back");
        assert_eq!(back, v);
        let full = LinuxVolumes {
            setting: "told".into(),
            watched: true,
            marked: vec!["/a".into()],
            marked_more: 3,
            failed: vec!["/b: x".into()],
            unsupported: vec!["/c: y".into()],
            stuck: vec!["/d".into()],
            dropped: 9,
            cut: "32 MiB".into(),
        };
        assert_eq!(serde_json::from_str::<LinuxVolumes>(&serde_json::to_string(&full).expect("written")).expect("read back"), full);
        assert_eq!((VOLUME_RULE, VOLUMES_SHOWN), ("R-036", 16));
    }

    /// R-035's setting in the status: said by its word, absent from an older
    /// daemon, and the rule's name the one both sides print.
    #[test]
    fn the_status_says_the_input_setting_and_an_older_one_says_none() {
        let o = LinuxOutside { groups: vec![OUTSIDE_CORE.into()], input: REACH_TOLD.into(), ..LinuxOutside::default() };
        let back: LinuxOutside = serde_json::from_str(&serde_json::to_string(&o).expect("written")).expect("read back");
        assert_eq!(back.input, REACH_TOLD);
        let older: LinuxOutside = serde_json::from_str(r#"{"groups":["core"],"session_bus":"told","signals":"off","attach":"off"}"#).expect("an older outside");
        assert_eq!(older.input, "", "an older daemon says none, which reads as not known");
        assert!(!serde_json::to_string(&older).expect("written").contains("input"), "an empty word is not sent");
        assert_eq!(INPUT_RULE, "R-035");
    }

    /// A status from a daemon that does not count the requests answered late
    /// and judged still reads: that count is 0, and the others are as given.
    #[test]
    fn a_status_without_the_late_judged_count_reads_with_it_as_zero() {
        let old = r#"{"setting":"refused","read_port":"told","late":3,"unrecorded":2,"after_loss":1}"#;
        let status: OtherProcessStatus = serde_json::from_str(old).expect("an older daemon's status");
        assert_eq!(status, OtherProcessStatus { setting: "refused".into(), read_port: "told".into(), late: 3, late_told: 0, unrecorded: 2, after_loss: 1, told_control: 0, told_read: 0 });
        let now: OtherProcessStatus = serde_json::from_str(&serde_json::to_string(&OtherProcessStatus { late_told: 4, ..status.clone() }).unwrap()).unwrap();
        assert_eq!((now.late, now.late_told), (3, 4));
    }

    /// What the decision log is missing is not known from an older daemon or
    /// of a count it does not give, never none; written, it is always there.
    #[test]
    fn a_count_of_the_decision_logs_that_is_not_given_is_not_known() {
        let all = DecisionLogStatus { written: Some(9), dropped: Some(1), lost: Some(2), kernel: Some(8), late: Some(4), late_refused: Some(3), held_back: Some(100) };
        assert_eq!(serde_json::from_str::<DecisionLogStatus>(&serde_json::to_string(&all).unwrap()).unwrap(), all);
        assert_eq!(all.missing(), Some(15), "those refused late are among the late, and those held back are not missing");
        assert_eq!(DecisionLogStatus { written: Some(9), dropped: Some(0), lost: Some(0), kernel: Some(0), late: Some(0), late_refused: Some(0), held_back: Some(7) }.missing(), Some(0));
        let part: DecisionLogStatus = serde_json::from_str(r#"{"written":9,"lost":2,"counted_later":1}"#).unwrap();
        assert_eq!(part, DecisionLogStatus { written: Some(9), lost: Some(2), ..Default::default() });
        assert_eq!((part.missing(), DecisionLogStatus { written: Some(9), ..Default::default() }.missing()), (Some(2), None));
        assert_eq!(serde_json::to_string(&part).unwrap(), r#"{"written":9,"dropped":null,"lost":2,"kernel":null,"late":null,"late_refused":null,"held_back":null}"#);
        assert_eq!(DecisionLogStatus { lost: Some(u64::MAX), late: Some(1), ..part }.missing(), Some(u64::MAX));
    }

    #[test]
    fn nothing_listening_reads_as_not_running() {
        let path = std::env::temp_dir().join(format!("guard-no-socket-{}", std::process::id()));
        match Connection::open(&path, &Request::new(Op::Status), Duration::from_secs(1)) {
            Err(e @ CallError::NotRunning(_)) => {
                assert!(e.to_string().contains(&path.display().to_string()), "names the socket tried: {e}");
            }
            Err(e) => panic!("expected NotRunning, got {e}"),
            Ok(_) => panic!("expected NotRunning, got a connection"),
        }
    }

    /// A daemon that answers and closes with the request unread, as one with
    /// no place left does.
    #[test]
    fn a_caller_turned_away_before_it_asks_still_reads_why() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        theirs.write_all(reply_line(Reply::Error { error: "too many clients".into() }).as_bytes()).unwrap();
        drop(theirs);
        let reply = Connection::over(ours, &Request::new(Op::Status), Duration::from_secs(1)).and_then(|mut c| c.recv());
        assert!(matches!(&reply, Ok(Reply::Error { error }) if error == "too many clients"), "{:?}", reply.map_err(|e| e.to_string()));
        let (ours, theirs) = UnixStream::pair().unwrap();
        drop(theirs);
        assert!(matches!(Connection::over(ours, &Request::new(Op::Status), Duration::from_secs(1)), Err(CallError::NoAnswer(_))), "and nothing said is no answer");
    }

    /// The phrase request names nothing: no call, no session, no limit and
    /// no `after`, so no account's but the asker's can be asked for.
    #[test]
    fn a_phrase_request_carries_no_other_field() {
        let ask = Request::new(Op::Phrase);
        assert_eq!(request_line(&ask), "{\"v\":1,\"op\":\"phrase\"}\n");
        assert_eq!(Request::parse(&request_line(&ask)).unwrap(), ask);
        for bad in [
            r#"{"v":1,"op":"phrase","call":"a"}"#,
            r#"{"v":1,"op":"phrase","session":"a"}"#,
            r#"{"v":1,"op":"phrase","limit":1}"#,
            r#"{"v":1,"op":"phrase","after":0}"#,
            r#"{"v":1,"op":"phrase","uid":501}"#,
            r#"{"v":1,"op":"phrase","account":"dev"}"#,
        ] {
            assert!(Request::parse(bad).is_err(), "{bad}");
        }
        // The fields other requests take are still taken by them.
        assert!(Request::parse(r#"{"v":1,"op":"blocks","limit":1,"after":0}"#).is_ok());
    }

    #[test]
    fn a_phrase_reply_reads_back_and_its_words_are_not_in_what_debug_prints() {
        let reply = Reply::Phrase { phrase: crate::phrase::Words::new("amber ladder quiet river".into()) };
        let line = reply_line(reply.clone());
        assert_eq!(line, "{\"v\":1,\"reply\":{\"phrase\":{\"phrase\":\"amber ladder quiet river\"}}}\n");
        assert_eq!(parse_reply(&line).unwrap(), reply);
        let shown = format!("{reply:?}");
        assert!(!shown.contains("amber") && !shown.contains("river"), "{shown}");
    }

    /// R-100's setting in the status: absent from an older daemon, so not
    /// known; told or off from this one, and nothing sent when absent.
    #[test]
    fn the_status_says_the_history_setting_and_an_older_one_says_none() {
        let older: LinuxStatus = serde_json::from_str(r#"{"scope_seen_low":false,"session_cores_zero":false}"#).expect("an older status");
        assert_eq!(older.history_told, None);
        assert!(!serde_json::to_string(&older).expect("written").contains("history"), "nothing is sent when it is not known");
        let told: LinuxStatus = serde_json::from_str(r#"{"scope_seen_low":false,"session_cores_zero":false,"history_told":true}"#).expect("a status");
        assert_eq!(told.history_told, Some(true));
        let back: LinuxStatus = serde_json::from_str(&serde_json::to_string(&told).expect("written")).expect("read back");
        assert_eq!(back, told);
    }
}
