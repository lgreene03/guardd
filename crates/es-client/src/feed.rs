//! The blocks `guardd` has made, for `guard log`, the notifier and the agent
//! hooks. A block is an agent session's refused or guarded access to a
//! protected file, or a refused attempt on Guard itself, built from the
//! decision record after the reply. Everything here is bounded and nothing
//! waits: a watcher that falls behind loses blocks rather than slowing
//! `guardd`. With a history file, blocks outlive a restart and numbering
//! carries on from them.
//!
//! Who sees what is decided by the caller's identity, read from the
//! connection, never from what it asks: a process inside an agent session
//! sees only its own session's blocks; any other process the blocks of
//! processes its user logged in to start, or runs as; root every block.

use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::time::{SystemTime, UNIX_EPOCH};

use control::protocol::{Block, Login, Outcome, Touch, WATCHERS_FULL};
use model::{Answer, EventKind, Guard, Record, Target, Verdict};
use policy::{Credential, Protected, Tier};

use crate::record::{MAX_TEXT, cap_text};

pub const CAPACITY: usize = 1000;
/// Watchers in agent sessions at once, every account's but root's. A
/// user's own outside every session are never counted here, so no other
/// account can take the notifier's place.
pub const WATCHERS: usize = 8;
/// Watchers of one user at once, and as many again for that user's agent
/// sessions.
pub const WATCHERS_PER_USER: usize = 2;
pub const WATCH_QUEUE: usize = 256;
/// Who is asking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Viewer {
    pub uid: u32,
    /// The caller's agent session, if it is inside one.
    pub session: Option<String>,
}

impl Viewer {
    pub fn sees(&self, b: &Block) -> bool {
        match &self.session {
            Some(s) => b.in_session(s),
            None => self.uid == 0 || b.auid == self.uid || b.euid == self.uid,
        }
    }

    /// The block as this viewer is shown it, if it may see it at all. A
    /// process in a session is never told that a file is a decoy (R-030):
    /// R-030's own block is not shown to it, nor the tripwire's own block
    /// of a trip a decoy caused, whatever rule it honestly names in
    /// `detail` (`rule` is always `tripwire` itself for such a block; the
    /// real cause, R-030 or another rule it only marks, is read from
    /// `tripwire.from_canary`, never forced onto `detail`, so a decoy
    /// another rule protects is caught here too, not only R-030's own);
    /// another rule's own block of a decoy is shown as that rule's alone.
    pub fn shown(&self, b: &Block) -> Option<Block> {
        if !self.sees(b) {
            return None;
        }
        if self.session.is_none() {
            return Some(b.clone());
        }
        // And never an alert of the analyser's: it would tell a session
        // which behaviours are watched, and at what counts.
        (!b.never_shown_to_a_session()).then(|| b.as_a_session_sees())
    }

    /// Whether a touch of a decoy outside every session is this viewer's
    /// to hear: its account's, or any for root; never a session's.
    pub fn hears(&self, t: &Touch) -> bool {
        self.session.is_none() && (self.uid == 0 || t.auid == self.uid || t.euid == self.uid)
    }
}

/// What a watcher is sent: a block, or a decoy touched outside every
/// session. A watcher's own queue is bounded (`WATCH_QUEUE`), so the size
/// difference does not grow unbounded.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum Item {
    Block(Block),
    Touch(Touch),
    /// A remote login from a new place.
    Login(Login),
}

struct Watcher {
    viewer: Viewer,
    tx: SyncSender<Item>,
}

#[derive(Default)]
pub struct Feed {
    ring: VecDeque<Block>,
    /// The latest block's seq.
    total: u64,
    /// Blocks made since this start.
    since_start: u64,
    watchers: Vec<Watcher>,
    /// What each session's hooks have been told of, the blocks kept from
    /// before this start never news to one.
    marks: control::hooks::Marks,
    /// When each kind of agent's hook last asked.
    pub asked: control::hooks::Asked,
    /// Of those, how many are the analyser's or a decoy's, which no session
    /// is shown, counted or given a number for, kept and made since this
    /// start.
    hidden: u64,
    hidden_since_start: u64,
    /// Blocks a watcher's full queue could not take.
    pub dropped: u64,
    /// Where each block is kept for the next start, if anywhere.
    history: Option<dlog::Writer<Block>>,
}

/// The credential's name, as policy gives it, so `guardd-linux`'s blocks
/// name each credential as these do.
fn credential_name(c: Credential) -> &'static str {
    c.name()
}

fn event_name(e: EventKind) -> Option<&'static str> {
    Some(match e {
        EventKind::AuthOpen => "open",
        EventKind::AuthUipcConnect => "connect",
        EventKind::AuthLink => "link",
        EventKind::AuthRename => "rename",
        EventKind::AuthClone => "clone",
        EventKind::AuthExchangedata => "exchangedata",
        // Self-protection's: only ever with rule R-008.
        EventKind::AuthExec => "launchctl",
        EventKind::AuthUnlink => "delete",
        EventKind::AuthCreate => "create",
        EventKind::AuthCopyfile => "copy",
        EventKind::AuthSignal => "signal",
        EventKind::AuthProcSuspendResume => "suspend",
        EventKind::AuthGetTask => "task",
        // R-033's told notices, whose rule alone makes them blocks.
        EventKind::NotifyTrace => "trace",
        EventKind::NotifyRemoteThreadCreate => "thread",
        // R-023's, of how much a session has sent.
        EventKind::NotifySent => policy::net::SENT,
        // R-037's, of the mark on a downloaded file.
        EventKind::NotifyDeleteextattr => "unmark",
        // R-033's, of a program outside the session stopped by a signal.
        EventKind::NotifySignal => "stop",
        EventKind::AuthMount => "mount",
        EventKind::AuthRemount => "remount",
        EventKind::AuthUipcBind => "bind",
        EventKind::AuthTruncate
        | EventKind::AuthSetmode
        | EventKind::AuthSetowner
        | EventKind::AuthSetflags
        | EventKind::AuthSetextattr
        | EventKind::AuthDeleteextattr
        | EventKind::AuthSetacl
        | EventKind::AuthSetattrlist => "change",
        // A login belongs to no session, so it is never a block, and nor does
        // a pause or an exception.
        EventKind::NotifyExec
        | EventKind::NotifyFork
        | EventKind::NotifyBulkChange
        | EventKind::NotifyOpensshLogin
        | EventKind::NotifyOpensshLogout
        | EventKind::NotifyRemoteLogin
        | EventKind::NotifyRemoteLogout
        | EventKind::NotifyXpcConnect
        | EventKind::NotifyIokitOpen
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
        | EventKind::AuthWinAccess
        | EventKind::AuthModuleRequest => {
            return None;
        }
    })
}

/// For a refusal that protected Guard itself: what was tried, in words.
fn self_protection_detail(rec: &Record) -> String {
    match (&rec.target, rec.event) {
        (Target::Signal { signal, .. }, EventKind::AuthSignal | EventKind::NotifySignal) => format!("signal {}", signal_name(*signal)),
        (_, EventKind::AuthProcSuspendResume) => "suspend".to_owned(),
        (_, EventKind::AuthGetTask) => "take its task port".to_owned(),
        (_, EventKind::AuthExec) => rec.args.join(" "),
        // The one file of Guard's a session may not even read.
        (Target::File { path, .. }, EventKind::AuthOpen) if policy::tamper::secret(path) => "read".to_owned(),
        (_, EventKind::AuthOpen) => "write".to_owned(),
        (_, EventKind::AuthUnlink) => "delete".to_owned(),
        (_, EventKind::AuthCreate) => "create".to_owned(),
        (_, EventKind::AuthTruncate) => "truncate".to_owned(),
        (_, EventKind::AuthSetmode) => "change its mode".to_owned(),
        (_, EventKind::AuthSetowner) => "change its owner".to_owned(),
        (_, EventKind::AuthSetflags) => "change its flags".to_owned(),
        (_, EventKind::AuthSetextattr) => "set an extended attribute".to_owned(),
        (_, EventKind::AuthDeleteextattr) => "remove an extended attribute".to_owned(),
        (_, EventKind::AuthSetacl) => "change its ACL".to_owned(),
        (_, EventKind::AuthSetattrlist) => "change its attributes".to_owned(),
        (_, EventKind::AuthCopyfile) => "copy over".to_owned(),
        (Target::Move { destination, .. }, e) => format!("{} to {destination}", event_name(e).unwrap_or("move")),
        (_, e) => event_name(e).unwrap_or("change").to_owned(),
    }
}

/// A signal's name, as `kill -l` gives it.
pub fn signal_name(sig: i32) -> String {
    match sig {
        libc::SIGHUP => "HUP".into(),
        libc::SIGINT => "INT".into(),
        libc::SIGQUIT => "QUIT".into(),
        libc::SIGKILL => "KILL".into(),
        libc::SIGTERM => "TERM".into(),
        libc::SIGSTOP => "STOP".into(),
        libc::SIGTSTP => "TSTP".into(),
        libc::SIGCONT => "CONT".into(),
        libc::SIGUSR1 => "USR1".into(),
        libc::SIGUSR2 => "USR2".into(),
        libc::SIGABRT => "ABRT".into(),
        libc::SIGSEGV => "SEGV".into(),
        other => other.to_string(),
    }
}

/// What the protected file is, from its path, falling back to the rule for a
/// folder move, and for Guard itself. A link refused in a credential's
/// folder is that credential's.
fn protected_for(path: &str, rule: &str) -> Option<Protected> {
    if rule == policy::tamper::RULE {
        return Some(policy::tamper::GUARD_SELF);
    }
    if rule == policy::START_AGENT.rule {
        return Some(policy::START_AGENT);
    }
    if rule == policy::persist::RULE {
        return Some(policy::bundles::protected_for(path).unwrap_or_else(|| policy::persist::protected_for(path)));
    }
    if rule == policy::bulk::RULE {
        return Some(policy::bulk::BULK);
    }
    if rule == policy::lookalike::RULE {
        return Some(policy::lookalike::PROTECTED);
    }
    if rule == policy::traces::RULE {
        return Some(policy::traces::TRACES);
    }
    if rule == policy::net::RULE {
        return Some(policy::net::NETWORK);
    }
    if rule == policy::reads::RULE {
        return Some(policy::reads::protected_for(path));
    }
    if rule == policy::reach::RULE {
        return Some(policy::reach::PROTECTED);
    }
    if rule == policy::hosts::RULE {
        return Some(policy::hosts::SIGNIN);
    }
    if rule == policy::privacy::RULE {
        return Some(policy::privacy::PROTECTED);
    }
    if rule == policy::canary::RULE {
        return Some(policy::canary::DECOY);
    }
    if rule == policy::broker::RULE {
        return Some(policy::broker::BROKER);
    }
    // R-007 protects agent sockets alone, and one known by who made it may
    // lie at a path no rule names.
    for p in [policy::outside::TERMINAL, policy::outside::LAUNCHD, policy::outside::OTHER_APP, policy::AGENT_SOCKET] {
        if rule == p.rule {
            return Some(p);
        }
    }
    policy::guarded(path)
        .or_else(|| policy::holds_protected(path))
        .or_else(|| policy::in_credential_folder(path).filter(|p| p.rule == rule))
        .or((rule == policy::FOLDER.rule).then_some(policy::FOLDER))
}

/// The program an exec ran, named by what it is whatever its file is
/// called: launchctl or shutdown (R-008), or one that R-017, R-018 or R-021
/// judges (`policy::outside::run`), or tmutil, by its path or its Apple
/// signing identifier; the at program by the name it ran under, `args`'s
/// first.
fn ran(p: &model::ProcessInfo, args: &[String]) -> Option<&'static str> {
    let (id, platform) = (p.signing_id.as_deref(), p.code.as_ref().is_some_and(|c| c.platform));
    let tmutil = || (policy::mount::mounter(&p.path, id, platform) == Some(policy::mount::Mounter::Tmutil)).then_some("tmutil");
    match policy::tamper::program(&p.path, id, platform) {
        Some(policy::tamper::Program::Launchctl) => Some("launchctl"),
        Some(policy::tamper::Program::Shutdown) => Some("shutdown"),
        None => policy::outside::run(&p.path, id, platform).map(|r| r.name(args)).or_else(|| ran_account_tool_or_its_like(p, args)).or_else(tmutil),
    }
}

/// The programs of the account tools and their like, named by what they are: an
/// account tool, `chsh` and `chfn` by their file's name or else the name they
/// ran under; `defaults`; a kept daemon's program.
fn ran_account_tool_or_its_like(p: &model::ProcessInfo, args: &[String]) -> Option<&'static str> {
    let (id, platform) = (p.signing_id.as_deref(), p.code.as_ref().is_some_and(|c| c.platform));
    if let Some(t) = crate::accounts::tool(&p.path, id, platform) {
        let base = |s: &str| s.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
        let file = base(&p.path);
        let named = if matches!(file.as_str(), "chsh" | "chfn") { file } else { args.first().map(|a| base(a)).unwrap_or_default() };
        return Some(match t {
            crate::accounts::Tool::Dscl => "dscl",
            crate::accounts::Tool::Dseditgroup => "dseditgroup",
            crate::accounts::Tool::Sysadminctl => "sysadminctl",
            crate::accounts::Tool::Chpass if named == "chsh" => "chsh",
            crate::accounts::Tool::Chpass if named == "chfn" => "chfn",
            crate::accounts::Tool::Chpass => "chpass",
            crate::accounts::Tool::Dsimport => "dsimport",
            crate::accounts::Tool::Dsenableroot => "dsenableroot",
            crate::accounts::Tool::Pwpolicy => "pwpolicy",
        });
    }
    if crate::prefs::runs_defaults(&p.path, id, platform) {
        return Some(if matches!(crate::prefs::writes(args, true), crate::prefs::Writes::Reads(_)) { "defaults read" } else { "defaults" });
    }
    if let Some(t) = policy::input::tool(&p.path, id, platform) {
        return Some(crate::input::name(t));
    }
    if let Some(t) = crate::settings::tool(&p.path, id, platform) {
        return Some(crate::settings::name(t));
    }
    crate::mutes::DAEMONS.iter().any(|d| d.eq_ignore_ascii_case(&p.path)).then_some("daemon")
}

/// Milliseconds since the epoch, as each block's `unix_ms` is stamped.
pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// A credential's rule on a link made in its folder
/// (`policy::decide_link_in`), named where the link was made: a symbolic
/// link created there, or a move with neither end protected.
fn linked_beside<'a>(rec: &'a Record, rule: &str) -> Option<&'a String> {
    let changed = rule == policy::persist::RULE || rule == policy::bulk::RULE;
    let own = rule == policy::tamper::RULE;
    match (&rec.target, rec.event) {
        (Target::File { path, .. }, EventKind::AuthCreate) => Some(path),
        (
            Target::Move { source, destination, folder: false, source_alias_of: None, destination_alias_of: None, .. },
            EventKind::AuthLink | EventKind::AuthRename | EventKind::AuthClone,
        ) if policy::guarded(source).is_none() && policy::guarded(destination).is_none() => Some(destination),
        _ => None,
    }
    .filter(|p| !changed && !own && policy::in_credential_folder(p).is_some_and(|c| c.rule == rule))
}

/// The place a dotfile link protects, when a move's destination is the
/// file that link leads to.
fn link_place(destination_alias_of: &Option<String>) -> Option<&str> {
    destination_alias_of.as_deref().filter(|at| policy::persist::planted(at).is_some())
}

/// A move's two ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Source,
    Destination,
}

/// The end of a move that a block of `rec` names, by its path and by its
/// volume and inode; None for a record that is no move. The destination
/// for a link made in a credential's folder; for a write onto a file that
/// runs code later, a folder put where it would hold some, a write onto the
/// file a dotfile link leads to, or one into an installed application (R-013); for a file a script may not
/// read moved to where it is one (R-022); and for a rename over a file the
/// bulk-change rule counted (R-014). Else the source.
fn named_end(rec: &Record) -> Option<End> {
    let Target::Move { source, destination, destination_alias_of, counted_destination, .. } = &rec.target else {
        return None;
    };
    let rule = rec.rule.as_deref().unwrap_or_default();
    let at_destination = match rule {
        _ if linked_beside(rec, rule).is_some() => true,
        policy::persist::RULE if policy::persist::places(destination, true) || link_place(destination_alias_of).is_some() => true,
        // An installed application, which only a clone leaves as it was at
        // its source.
        policy::persist::RULE => {
            let (from, to) = (policy::bundles::of(source), policy::bundles::of(destination));
            let kept = policy::persist::places(source, true) || from.is_some() || of_application(rec) || (to.is_none() && policy::bundles::elsewhere(source).is_some());
            (to.is_some() || policy::bundles::elsewhere(destination).is_some()) && (rec.event == EventKind::AuthClone || !kept)
        }
        // The end a name is put at: an exchange puts one at either.
        policy::lookalike::RULE => policy::lookalike::in_place(policy::Platform::HOST, destination, true),
        policy::reads::RULE => policy::reads::protected_at(source).is_none() && policy::reads::protected_at(destination).is_some(),
        policy::bulk::RULE => *counted_destination,
        policy::volume::RULE | policy::disguise::RULE => true,
        policy::settings::RULE => policy::settings::place(destination, true).is_some(),
        policy::privacy::RULE => policy::privacy::is_place(destination) && !policy::privacy::is_place(source),
        policy::traces::RULE => policy::traces::mac::kind_at(source).is_none(),
        _ => false,
    };
    Some(if at_destination { End::Destination } else { End::Source })
}

/// Whether `rec` is of a folder moved that its maker found an application in.
fn of_application(rec: &Record) -> bool {
    rec.rule.as_deref() == Some(policy::persist::RULE) && rec.args == [policy::bundles::APPLICATION.what]
}

/// The detail of R-044's block for a move that put something over a record.
const REPLACED: &str = "replaced";

/// The block a decision record describes, if it describes one: an agent
/// session's open, connect or move of a protected file that was refused, or
/// that a guard let through. `file_id` is the file's volume and inode; for a
/// move, that of the end the block names ([`Feed::offer_move`]). `seq` is
/// left 0 for the feed to number.
pub fn block_of(rec: &Record, file_id: Option<(u64, u64)>, unix_ms: u64) -> Option<Block> {
    let agent = rec.agent.as_ref()?;
    let rule = rec.rule.as_deref()?;
    let started = rule == policy::START_AGENT.rule;
    let odd = rule == policy::disguise::RULE;
    let planting = rule == policy::persist::RULE;
    let changed = planting || rule == policy::bulk::RULE || rule == policy::privacy::RULE || rule == policy::lookalike::RULE;
    // A run that asked launchd, cron, at or another application to run
    // something. R-018 on a file is a socket's place taken instead.
    let asked = (rule == policy::outside::LAUNCHD_RULE || rule == policy::outside::OTHER_APP_RULE) && matches!(rec.target, Target::Process(_));
    // A run that could check or ask for the login password, whose arguments
    // are never kept but for osascript's, as the form of its script text,
    // when the run was refused for naming the words of one (`record::build`).
    let password = rule == policy::prompt::RULE;
    // R-020's: a run of security that would hand over the Keychain's items,
    // whose arguments are never kept either.
    let keychain = rule == policy::prompt::KEYCHAIN_ITEMS.rule;
    let own = rule == policy::tamper::RULE;
    // R-007's on a signal: one to an SSH agent; R-016's, one to a
    // server it keeps.
    let agent_signal = (rule == policy::AGENT_SOCKET.rule || rule == policy::outside::TERMINAL_RULE) && rec.event == EventKind::AuthSignal;
    let beside = linked_beside(rec, rule);
    let event = match (rec.event, &rec.target) {
        _ if beside.is_some() => "link",
        (EventKind::AuthExec, _) if started => "exec",
        (EventKind::AuthExec | EventKind::NotifyExec, Target::Process(_)) if rule == policy::tools::RULE || rule == policy::disguise::RULE => "exec",
        // The "use" signal: a decoy's own secret found whole in this exec,
        // never "launchctl" (`event_name`'s own self-protection fallback for a
        // plain `AuthExec`) nor confused with `ran`'s own word for a judged
        // program, which this exec's own kept arguments, cleared once a
        // canary mark is on it, could never answer anyway. Gated on
        // `rule == RULE`, never merely `rec.canary.is_some()` (a real rule's
        // own refusal, R-017 say, that also happens to carry a decoy's value
        // must keep its own word, "launchd job" or whatever `ran`/`event_name`
        // would have given it, so a session told of that refusal is never shown
        // "used" or "a decoy credential" for it, which would tell an attacker
        // the value they tried was a decoy's). `rec.canary` itself still
        // marks the record for the developer's own side, `used`'s own
        // `record.rule` only ever becoming `RULE` when no other rule
        // decided the exec at all.
        (EventKind::AuthExec, _) if rule == policy::canary::RULE => "used",
        // R-042's run is named by what its record says it was, not by the
        // program's file, which a copy elsewhere or a set-ID file may have.
        (EventKind::AuthExec, Target::Process(_)) if rule == policy::elevate::RULE => policy::elevate::event_of(&rec.args).unwrap_or("run"),
        (EventKind::AuthExec, Target::Process(p)) => ran(p, &rec.args).or(event_name(rec.event))?,
        (EventKind::AuthOpen, _) if changed || rule == policy::settings::RULE || (rule == policy::volume::RULE && rec.args == [crate::record::WRITE]) => "write",
        // Self-protection's truncate is a change to Guard; every other rule's
        // empties the file.
        (EventKind::AuthTruncate, _) if !own => "truncate",
        (EventKind::NotifyXpcConnect, Target::Service { .. }) if rule == policy::outside::OTHER_APP_RULE => "helper",
        (EventKind::NotifyXpcConnect | EventKind::NotifyIokitOpen, Target::Service { name, .. }) if rule == policy::input::RULE => {
            policy::input::service(name.as_bytes()).or(policy::input::device(name.as_bytes()))?.name()
        }
        (e, _) => event_name(e)?,
    };
    let outcome = match (rec.sent, rec.would, rec.guard) {
        (Answer::Deny, _, _) => Outcome::Denied,
        (Answer::Allow, Verdict::Deny, _) => Outcome::WouldDeny,
        (Answer::Allow, _, Some(Guard::Exception)) => Outcome::AllowedByException,
        (Answer::Allow, _, Some(Guard::Pause)) => Outcome::ObservedWhilePaused,
        (Answer::Allow, Verdict::Log, None) => Outcome::Told,
        _ => return None,
    };
    // A move that R-013 judged at its source, not where it lands: the other
    // end, for the words.
    let mut source_written: Option<String> = None;
    let (file, alias_of) = match &rec.target {
        _ if beside.is_some() => (beside.cloned().unwrap_or_default(), None),
        Target::File { path, alias_of } | Target::Socket { path, alias_of } => (path.clone(), alias_of.clone()),
        // A move is named at the end `named_end` chooses, which is also the
        // end whose volume and inode the block carries.
        Target::Move { source, destination, source_alias_of, destination_alias_of, .. } => {
            let at_destination = named_end(rec) == Some(End::Destination);
            let alias_of = match (at_destination, rule) {
                // A write onto a file that runs code later, or a folder put
                // where it would hold some, names where it lands, and so does
                // one onto the file a dotfile link leads to, which the
                // record names by the place the link protects; else the move
                // took one, or gave one another name, at its source.
                (true, policy::persist::RULE | policy::lookalike::RULE) if policy::persist::places(destination, true) => None,
                (true, policy::persist::RULE) => link_place(destination_alias_of).map(str::to_owned),
                (false, policy::persist::RULE) => {
                    source_written = event_name(rec.event).map(|e| format!("{e} to {destination}"));
                    None
                }
                // A socket's place, or a folder holding one, moved: named at
                // its source, with where it went, since either end may have
                // been the socket kept.
                (false, policy::outside::OTHER_APP_RULE) => {
                    source_written = event_name(rec.event).map(|e| format!("{e} to {destination}"));
                    source_alias_of.clone()
                }
                // A file a script may not read moved: named at the end that
                // is one.
                (_, policy::reads::RULE) => None,
                // A move the bulk-change rule refused for what it took from
                // its source: named there, with where it went, so its words
                // say a move.
                (false, policy::bulk::RULE) => {
                    source_written = event_name(rec.event).map(|e| format!("{e} to {destination}"));
                    source_alias_of.clone()
                }
                // A rename over one of the developer's files that the
                // bulk-change rule counted: named at the file it would have
                // replaced, not the one renamed onto it. A record without the
                // mark, as an earlier build wrote it, names the source.
                (true, _) => {
                    // The words say a record was replaced, not moved.
                    if rule == policy::traces::RULE {
                        source_written = Some(REPLACED.to_owned());
                    }
                    destination_alias_of.clone()
                }
                (false, _) => source_alias_of.clone(),
            };
            let end = if at_destination { destination } else { source };
            (end.clone(), alias_of)
        }
        // A signal or a program run is a block only when it protected Guard,
        // was an agent a script tried to start, asked launchd, cron, at or
        // another application to run something, could check or ask for the
        // login password, was security handing over the Keychain's items,
        // or was tmutil asked for more than reading Time Machine's state;
        // or a signal to an SSH agent. defaults refused or told for the file it
        // would have had the preferences daemon write, named by that file,
        // the one ending `.plist`, as its kept arguments give it.
        Target::Process(process) if matches!(event, "defaults" | "defaults read") => {
            let written = match crate::prefs::writes(&rec.args, true) {
                crate::prefs::Writes::Files(f) | crate::prefs::Writes::Reads(f) => f.into_iter().last(),
                crate::prefs::Writes::Domain(d) | crate::prefs::Writes::Machine(d) => Some(d.to_owned()),
                crate::prefs::Writes::Exports(read, _) if rule != policy::persist::RULE => read.into_iter().last(),
                crate::prefs::Writes::Dock | crate::prefs::Writes::Exports(..) => Some(crate::prefs::DOCK.to_owned()),
                _ => None,
            };
            (written.unwrap_or_else(|| process.path.clone()), None)
        }
        // R-045's run is named by the file told of, which may be a script.
        Target::Process(process) if rule == policy::disguise::RULE => (rec.args.get(1).unwrap_or(&process.path).clone(), None),
        // `rule == RULE` here too, the same reason as the event match above: an
        // exec another rule already judged must reach a block the same way it
        // always did, never because a decoy's value also happened to be in it.
        // R-016 is named explicitly, the same as `asked`'s own two rules, since
        // without it an R-016-decided `Target::Process`/`Signal` carrying a
        // canary mark would make no block at all: own/started/asked/password/
        // keychain/agent_signal name every rule that already reaches a
        // block through this clause without any canary involved; R-016
        // (`TERMINAL_RULE`) joins them so it does too, whatever else
        // decided it, exactly as it would with no decoy in it at all.
        Target::Signal { process, .. } | Target::Process(process)
            if own
                || started
                || asked
                || password
                || rule == policy::input::RULE
                || rule == policy::settings::RULE
                || (keychain && event == "security")
                || agent_signal
                || rule == policy::outside::TERMINAL_RULE
                || rule == policy::reach::RULE
                || rule == policy::elevate::RULE
                || rule == policy::tools::RULE
                || rule == policy::canary::RULE
                || (event == "tmutil" && rule == policy::mount::SNAPSHOT.rule) =>
        {
            (process.path.clone(), None)
        }
        // The program that reached it, since the service is no file.
        Target::Service { .. } if rule == policy::input::RULE || rule == policy::outside::OTHER_APP_RULE => (rec.actor.path.clone(), None),
        Target::Signal { .. } | Target::Process(_) | Target::Login { .. } | Target::Service { .. } | Target::LaunchItem { .. } | Target::WinRegistry { .. } | Target::WinService { .. } | Target::GuardChange { .. } => return None,
    };
    // R-006's on a snapshot: tmutil's run, or a mount at a point that
    // covers nothing protected, which R-006 refuses for a snapshot alone.
    let snapshot = rule == policy::mount::SNAPSHOT.rule
        && (event == "tmutil" || (matches!(event, "mount" | "remount") && policy::mount::covers(&file).is_none()));
    // R-016's server, as its record names it when it is no multiplexer.
    let server = rec.args.first().and_then(|a| policy::outside::Server::from_name(a)).filter(|_| rule == policy::outside::TERMINAL_RULE);
    let protected = match (rule, event) {
        // The "use" signal, on a `Target::Process`: there is no decoy path here
        // to look `protected_for` up against, since the decoy's own identity
        // already rides in `rec.canary`; a file's own touch, `Target::File` or
        // the like, is untouched by this and keeps its own, path-based lookup
        // below. `rule == RULE` only, never merely `rec.canary.is_some()`:
        // another rule's own refusal of the same exec must show that
        // rule's own `what`/`credential`/`tier`, never "a decoy
        // credential", which would tell a session the value it tried was
        // a decoy's.
        _ if rule == policy::canary::RULE && matches!(rec.target, Target::Process(_)) => Some(policy::canary::DECOY),
        _ if rule == policy::elevate::RULE && matches!(rec.target, Target::Process(_)) => Some(policy::elevate::PROTECTED),
        _ if server.is_some() => server.map(policy::outside::Server::protected),
        _ if snapshot => Some(policy::mount::SNAPSHOT),
        _ if of_application(rec) => Some(policy::bundles::APPLICATION),
        (policy::outside::LAUNCHD_RULE, "crontab" | "at" | "batch") => Some(policy::outside::SCHEDULED),
        (policy::prompt::RULE, "dscl" | "sudo" | "security") => Some(policy::prompt::CHECK),
        (policy::prompt::RULE, _) => Some(policy::prompt::PROMPT),
        (policy::input::RULE, "screencapture" | "pbpaste" | "screen service" | "clipboard service" | "input device") => Some(policy::input::WATCHED),
        (policy::devices::RULE, _) => Some(policy::devices::DEVICE),
        (policy::settings::RULE, _) => Some(policy::settings::SETTINGS),
        (policy::tools::RULE, _) => Some(policy::tools::PROGRAM),
        (policy::bulk::RULE, "rename") if rec.args.first().is_some_and(|a| policy::bulk::Renamed::read(a).is_some()) => Some(policy::bulk::RENAMED),
        (policy::bulk::RULE, "delete") if rec.args.first().is_some_and(|a| a == policy::bulk::home::HOME) => Some(policy::bulk::home::PROTECTED),
        (policy::volume::RULE, _) if policy::volume::synced(&file).is_some() => Some(policy::volume::SYNCED),
        (policy::volume::RULE, _) => Some(policy::volume::VOLUME),
        (_, "security") if keychain => Some(policy::prompt::KEYCHAIN_ITEMS),
        (policy::outside::OTHER_APP_RULE, "delete" | "rename" | "exchangedata" | "bind" | "create" | "link" | "clone" | "copy" | "mount" | "remount") => {
            Some(policy::outside::PLACE)
        }
        _ if odd => None,
        (_, "defaults") if file == crate::prefs::DOCK => protected_for(crate::prefs::DOCK_FILE, rule),
        // Read by a link or by number, which its name does not say.
        (policy::system::RULE, "defaults read" | "defaults") => protected_for(&file, rule).or(Some(policy::system::SYSTEM_KEYS)),
        _ => protected_for(alias_of.as_deref().unwrap_or(&file), rule),
    };
    let code = rec.actor.code.as_ref();
    // Every free-text field is bounded, so a block is a few kilobytes at
    // most however long the strings it was made from.
    let text = |s: String| cap_text(s, MAX_TEXT);
    // R-007's on a connect Guard's SSH agent proxy refused, and R-031's on
    // one guard-broker refused: what it refused, one name from the set it
    // and guardd share, never free text.
    let connect = rec.event == EventKind::AuthUipcConnect;
    let refusal = match rec.args.as_slice() {
        [what] if connect && rule == policy::AGENT_SOCKET.rule => control::agent::Refusal::parse(what).map(|r| r.name()),
        [why] if connect && rule == policy::broker::RULE => policy::broker::Refusal::parse(why).map(|r| r.name()),
        _ => None,
    };
    let detail = match (own || agent_signal, asked) {
        (true, _) => Some(text(self_protection_detail(rec))),
        _ if event == "helper" => match &rec.target {
            Target::Service { name, .. } => Some(text(name.clone())),
            _ => None,
        },
        (_, true) => Some(text(rec.args.join(" "))),
        _ if refusal.is_some() => refusal.map(str::to_owned),
        // The network layer's record (R-023) carries why its destination
        // was judged so in its one argument, as Linux's does; or how much
        // was sent, and of what count that is.
        _ if rule == policy::net::RULE && rec.event == EventKind::NotifySent => Some(text(rec.args.join(" "))),
        _ if rule == policy::net::RULE => rec.args.first().cloned().map(text),
        // R-102's class and R-103's kind, one word, which `guard`'s words read.
        _ if [policy::devices::RULE, policy::tools::RULE, policy::disguise::RULE].contains(&rule) => rec.args.first().cloned().map(text),
        // The signal a session stopped a program with.
        _ if rule == policy::reach::RULE && rec.event == EventKind::NotifySignal => Some(text(self_protection_detail(rec))),
        // R-033's route, one word, which `guard`'s words read.
        _ if rule == policy::reach::RULE => policy::reach::detail_of(&rec.args),
        // That the session has no project, and how fast it changed files.
        _ if rule == policy::bulk::RULE && !rec.args.is_empty() => rec.args.first().cloned().map(text),
        // That one password was asked for, and not every item.
        _ if keychain && event == "security" => rec.args.first().cloned().map(text),
        // The script a window that asks for a password was drawn by.
        _ if password && event == "osascript" && !rec.args.is_empty() => Some(text(rec.args.join(" "))),
        // What a change to the machine's settings was asked of, as kept.
        _ if rule == policy::settings::RULE && !rec.args.is_empty() => Some(text(rec.args.join(" "))),
        // R-039's: what the record is of, then what `ssh` was asked to reach.
        _ if rule == policy::hosts::RULE => Some(text(rec.args.join(" "))),
        // R-042's run: the tool, its options' letters and a bucket, or that
        // the program had a set-ID bit; never an argument's value.
        _ if rule == policy::elevate::RULE => policy::elevate::detail_of(&rec.args),
        // R-014's refusal while the session cools down says so; the change
        // that passed the limit says where a move went.
        _ if rule == policy::bulk::RULE && !rec.args.is_empty() => rec.args.first().cloned().map(text),
        _ => source_written.map(text),
    };
    Some(Block {
        canary: rec.canary.clone().map(text),
        seq: 0,
        ts: rec.ts.clone(),
        unix_ms,
        event: event.to_owned(),
        outcome,
        rule: text(rule.to_owned()),
        what: if odd { policy::disguise::WHAT } else { protected.map_or("protected file", |p| p.what) }.to_owned(),
        credential: if odd { "disguise" } else { protected.map_or("unknown", |p| credential_name(p.credential)) }.to_owned(),
        tier: match protected.map(|p| p.tier) {
            Some(Tier::One) => 1,
            _ => 0,
        },
        file: text(file),
        alias_of: alias_of.map(text),
        device: file_id.map(|(d, _)| d),
        inode: file_id.map(|(_, i)| i),
        process: text(rec.actor.path.clone()),
        pid: rec.actor.pid,
        auid: rec.actor.token.users.auid,
        euid: rec.actor.token.users.euid,
        signing_id: rec.actor.signing_id.clone().map(text),
        team_id: rec.actor.team_id.clone().map(text),
        platform: code.is_some_and(|c| c.platform),
        cdhash: code.map(|c| c.cdhash.clone()),
        cs_flags: code.map(|c| c.cs_flags),
        session: agent.session.clone(),
        kind: agent.kind,
        // Whether the actor refused is itself the session's own root
        // (`control::tripwire::Charge::root_actor`), read from `guard-probe`'s
        // own one fixed path by `guard::notify`'s `laundered_probe`.
        root_actor: agent.root_token.key == rec.actor.token.key,
        detail,
        outer: agent.outer.clone(),
        tripwire: None,
        analyser: None,
    })
}

/// The record a refused run of a mounting program (`policy::mount`) is told
/// by: its exec's record, as a mount at `place`, the block a refused
/// AUTH_MOUNT makes, by the process that ran the program. Only the feed
/// sees it; the decision log keeps the exec's own.
pub fn mount_run(exec: &Record, place: &str) -> Record {
    Record {
        event: EventKind::AuthMount,
        target: Target::File { path: place.to_owned(), alias_of: None },
        marker: None,
        credential_env: Vec::new(),
        tripwire: Vec::new(),
        npm_lifecycle_event: None,
        build_env: None,
        args: Vec::new(),
        ..exec.clone()
    }
}

/// The record a refused `rm` of a home folder is told by, as the delete of
/// `at` it asked for ([`mount_run`]).
pub fn home_rm(exec: &Record, at: &str) -> Record {
    Record { event: EventKind::AuthUnlink, args: vec![policy::bulk::home::HOME.to_owned()], ..mount_run(exec, at) }
}

impl Feed {
    /// Keep `rec` if it is a block, and pass it to every watcher that may see
    /// it. Never waits. Returns whether it was a block.
    pub fn offer(&mut self, rec: &Record, file_id: Option<(u64, u64)>) -> bool {
        let Some(b) = block_of(rec, file_id, now_ms()) else {
            return false;
        };
        self.offer_block(b);
        true
    }

    /// Keep a block made whole elsewhere, the probing tripwire's
    /// (`control::tripwire::block`), numbered and passed on as any other.
    pub fn offer_block(&mut self, b: Block) {
        self.keep(b);
    }

    fn keep(&mut self, mut b: Block) -> bool {
        self.total += 1;
        self.since_start += 1;
        if b.never_shown_to_a_session() {
            self.hidden += 1;
            self.hidden_since_start += 1;
        }
        b.seq = self.total;
        // What a session is told this block's number is, among those it can be
        // shown, so that one it is never shown leaves no gap.
        let number = self.total.saturating_sub(self.hidden);
        if let Some(h) = &self.history {
            // Never waits: a full queue drops the line, and the writer counts it.
            h.log(b.clone());
        }
        self.send(|v| v.shown(&b).map(|shown| Item::Block(if v.session.is_some() { Block { seq: number, ..shown } } else { shown })));
        if self.ring.len() == CAPACITY {
            self.ring.pop_front();
        }
        self.ring.push_back(b);
        true
    }

    /// Pass each watcher what `item` gives for its viewer, if anything.
    /// Never waits: a full queue drops, and is counted.
    fn send(&mut self, item: impl Fn(&Viewer) -> Option<Item>) {
        let mut dropped = 0;
        self.watchers.retain(|w| {
            let Some(it) = item(&w.viewer) else {
                return true;
            };
            match w.tx.try_send(it) {
                Ok(()) => true,
                Err(TrySendError::Full(_)) => {
                    dropped += 1;
                    true
                }
                Err(TrySendError::Disconnected(_)) => false,
            }
        });
        self.dropped += dropped;
    }

    /// Tell watchers that may hear it of a decoy touched outside every
    /// session ([`Viewer::hears`]). It is no block, and is not numbered.
    pub fn tell_touch(&mut self, t: &Touch) {
        self.send(|v| v.hears(t).then(|| Item::Touch(t.clone())));
    }

    /// Tell every watcher outside a session of a remote login from a new place.
    pub fn tell_login(&mut self, l: &Login) {
        self.send(|v| v.session.is_none().then(|| Item::Login(l.clone())));
    }

    /// [`Feed::offer`] for a move, given its source's volume and inode and
    /// its destination's, which is unknown when nothing was there. The block
    /// carries the id of the end it names: none when that is a destination
    /// whose id is unknown, never the other end's.
    pub fn offer_move(&mut self, rec: &Record, source: (u64, u64), destination: Option<(u64, u64)>) -> bool {
        let id = match named_end(rec) {
            Some(End::Destination) => destination,
            _ => Some(source),
        };
        self.offer(rec, id)
    }

    /// The latest block's seq, of every user: blocks since `guardd` started,
    /// numbered on from those kept from before. A reader waiting for new
    /// blocks asks for those above it. What a caller is told is
    /// [`Feed::total_for`].
    #[cfg(test)]
    pub fn total(&self) -> u64 {
        self.total
    }

    /// Blocks since `guardd` started, of every user.
    #[cfg(test)]
    pub fn since_start(&self) -> u64 {
        self.since_start
    }

    /// The latest block's number as `viewer` is told it: a session's leaves
    /// out the blocks it is never shown, so that nothing it can read moves
    /// for one.
    pub fn total_for(&self, viewer: &Viewer) -> u64 {
        if viewer.session.is_some() { self.total.saturating_sub(self.hidden) } else { self.total }
    }

    /// Each block kept with the number a session is told it by: its place
    /// among the blocks no session is kept from, a block it is never shown
    /// taking none.
    fn numbered(&self) -> Vec<(u64, &Block)> {
        let kept = self.ring.iter().filter(|b| b.never_shown_to_a_session()).count() as u64;
        let mut gone = self.hidden.saturating_sub(kept);
        self.ring
            .iter()
            .map(|b| {
                gone += u64::from(b.never_shown_to_a_session());
                (b.seq.saturating_sub(gone), b)
            })
            .collect()
    }

    /// The two counts as `viewer` is told them: a session's leave out the
    /// analyser's blocks and the decoys', which it is never shown, so that no
    /// count moves for one.
    pub fn counts_for(&self, viewer: &Viewer) -> (u64, u64) {
        if viewer.session.is_some() {
            (self.total.saturating_sub(self.hidden), self.since_start.saturating_sub(self.hidden_since_start))
        } else {
            (self.total, self.since_start)
        }
    }

    /// Forget the blocks this feed numbered itself and what was told of
    /// them, with no writer to have kept them: what a shadow made while it
    /// waited, which the history, once it is read, stands in the place of.
    /// Every watcher and the count of blocks since the start stay.
    pub fn start_over(&mut self) {
        self.ring.clear();
        self.total = 0;
        self.hidden = 0;
        self.marks.start_over(0);
    }

    /// Take back the blocks kept from before this start, oldest first, each
    /// numbered above the one before. The newest [`CAPACITY`] go back in the
    /// ring, new blocks are numbered after them, and none of them is news to
    /// an agent's hook. Called once, before any block is offered.
    pub fn resume(&mut self, earlier: Vec<Block>) {
        let skip = earlier.len().saturating_sub(CAPACITY);
        for b in earlier.into_iter().skip(skip) {
            if b.seq <= self.total {
                continue;
            }
            self.total = b.seq;
            self.hidden += u64::from(b.never_shown_to_a_session());
            if self.ring.len() == CAPACITY {
                self.ring.pop_front();
            }
            self.ring.push_back(b);
        }
        self.marks.start_over(self.total);
    }

    /// Keep each block from now on with `writer`, for the next start.
    pub fn keep_history(&mut self, writer: dlog::Writer<Block>) {
        self.history = Some(writer);
    }

    /// Stop keeping blocks, and hand back the writer to be finished.
    pub fn take_history(&mut self) -> Option<dlog::Writer<Block>> {
        self.history.take()
    }

    /// The most recent blocks `viewer` may see with a seq above `after`,
    /// oldest first, at most `limit`. A session is given each block's number
    /// among those it can be shown, and `after` is one of those.
    pub fn recent(&self, viewer: &Viewer, limit: usize, after: u64) -> Vec<Block> {
        if viewer.session.is_some() {
            let mut out: Vec<Block> = self
                .numbered()
                .into_iter()
                .rev()
                .filter(|(n, _)| *n > after)
                .filter_map(|(n, b)| viewer.shown(b).map(|shown| Block { seq: n, ..shown }))
                .take(limit)
                .collect();
            out.reverse();
            return out;
        }
        let mut out: Vec<Block> = self.ring.iter().rev().filter(|b| b.seq > after).filter_map(|b| viewer.shown(b)).take(limit).collect();
        out.reverse();
        out
    }

    /// For a caller inside an agent session, with no tool call named: its
    /// session's refusals not yet told to such a request, oldest first, at
    /// most [`control::hooks::WHY_LIMIT`], and remember that they have now been told. Any
    /// process in the session can use these up, which is why the hooks name
    /// the call ([`Feed::why_call`]); this is for an agent whose hook input
    /// has no call id. None for a caller outside any session.
    pub fn why(&mut self, viewer: &Viewer) -> Option<Vec<Block>> {
        let session = viewer.session.as_ref()?;
        let window = self.marks.uncalled(session, self.ring.back().map(|b| b.seq));
        Some(control::hooks::refusals(self.numbered(), session, window))
    }

    /// For a caller inside an agent session: the tool call `call` is about
    /// to run (its PreToolUse hook). Its start is the latest block's seq
    /// now, unless a request named it before. False outside any session.
    pub fn begin(&mut self, viewer: &Viewer, call: &str) -> bool {
        let Some(session) = viewer.session.as_ref() else {
            return false;
        };
        self.marks.begin(session, call, self.total);
        true
    }

    /// For a caller inside an agent session, the hook after the tool call
    /// `call`: its session's refusals since the last tool call that had
    /// ended when this one began, the most recent [`control::hooks::WHY_LIMIT`], oldest
    /// first. Nothing is used up and each mark is set once, so no other
    /// request can make this hook told less about refusals during its call.
    /// When the call's start is not known, the session's refusals of the
    /// last [`control::hooks::FALLBACK_MS`] before `now_ms`. None outside any session.
    pub fn why_call(&mut self, viewer: &Viewer, call: &str, now_ms: u64) -> Option<Vec<Block>> {
        let session = viewer.session.as_ref()?;
        let window = self.marks.call(session, call, self.total, now_ms);
        Some(control::hooks::refusals(self.numbered(), session, window))
    }

    /// Watch new blocks `viewer` may see. Refused when [`WATCHERS_PER_USER`]
    /// of the viewer's own are watching: its user's, counted apart for
    /// processes in agent sessions, so no agent can take its developer's
    /// place; or, for a viewer in a session, when [`WATCHERS`] in sessions
    /// are, root's apart. A user's own outside every session are counted
    /// for that user alone, so no other user can take them.
    pub fn watch(&mut self, viewer: Viewer) -> Result<Receiver<Item>, String> {
        // Drop watchers whose reader has gone now, rather than at the next
        // block: the probe, which readers skip, finds them.
        self.watchers
            .retain(|w| !matches!(w.tx.try_send(Item::Block(probe())), Err(TrySendError::Disconnected(_))));
        let shared = |v: &Viewer| v.session.is_some() && v.uid != 0;
        if shared(&viewer) && self.watchers.iter().filter(|w| shared(&w.viewer)).count() >= WATCHERS {
            return Err(format!("{WATCHERS_FULL} ({WATCHERS})"));
        }
        let alike = |w: &&Watcher| w.viewer.uid == viewer.uid && w.viewer.session.is_some() == viewer.session.is_some();
        if self.watchers.iter().filter(alike).count() >= WATCHERS_PER_USER {
            return Err(format!("{WATCHERS_FULL} for this user ({WATCHERS_PER_USER})"));
        }
        let (tx, rx) = mpsc::sync_channel(WATCH_QUEUE);
        self.watchers.push(Watcher { viewer, tx });
        Ok(rx)
    }
}

/// A block with seq 0, which a watcher's reader skips: sent only to find
/// watchers that have gone.
fn probe() -> Block {
    Block {
        canary: None,
        seq: 0,
        ts: String::new(),
        unix_ms: 0,
        event: String::new(),
        outcome: Outcome::Denied,
        rule: String::new(),
        what: String::new(),
        credential: String::new(),
        tier: 0,
        file: String::new(),
        alias_of: None,
        device: None,
        inode: None,
        process: String::new(),
        pid: 0,
        auid: 0,
        euid: 0,
        signing_id: None,
        team_id: None,
        platform: false,
        cdhash: None,
        cs_flags: None,
        session: String::new(),
        kind: model::AgentKind::SelfTest,
        root_actor: false,
        detail: None,
        outer: None,
        tripwire: None,
        analyser: None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use control::hooks::{CALLS, FALLBACK_MS, SESSIONS, WHY_LIMIT};
    use model::{AgentKind, AgentTag, CodeInfo, Mode, ProcessInfo, ProcessToken};

    /// R-033's two notices are named for a block, which only their rule
    /// makes: a told attach and a thread made in another process.
    #[test]
    fn the_notices_of_other_processes_are_named_for_a_block() {
        assert_eq!(event_name(EventKind::NotifyTrace), Some("trace"));
        assert_eq!(event_name(EventKind::NotifyRemoteThreadCreate), Some("thread"));
        assert_eq!(event_name(EventKind::NotifyFork), None, "the other notices are none's");
    }

    /// A refused open by session 800.1, numbered `seq`.
    pub(crate) fn block_numbered(seq: u64) -> Block {
        let mut b = block_of(&denied("800.1", 502), Some((1, 42)), 5).expect("a block");
        b.seq = seq;
        b
    }

    fn token(auid: u32, euid: u32, pid: u32) -> ProcessToken {
        ProcessToken::from_fields([auid, euid, 20, euid, 20, pid, 100_000, 1])
    }

    pub(crate) fn rec(session: Option<&str>, path: &str, sent: Answer, would: Verdict, guard: Option<Guard>, euid: u32) -> Record {
        Record {
            late: false,
            mach_time: None,
            project: None,
            claimed_package: None,
            wrote: false,
            trunc: false,
            schema: model::SCHEMA,
            ts: "2026-11-18T21:32:05.000000Z".into(),
            run: "t".into(),
            seq: 1,
            mode: Mode::Enforce,
            event: EventKind::AuthOpen,
            msg_version: 8,
            actor: ProcessInfo {
                pid: 812,
                token: token(501, euid, 812),
                path: "/bin/cat".into(),
                signing_id: Some("com.apple.cat".into()),
                team_id: None,
                code: Some(CodeInfo {
                    cdhash: "0123456789abcdef0123456789abcdef01234567".into(),
                    platform: true,
                    cs_flags: 1,
                }),
            },
            target: Target::File {
                path: path.into(),
                alias_of: None,
            },
            parent_token: None,
            responsible_token: None,
            agent: session.map(|s| AgentTag {
                kind: AgentKind::ClaudeCode,
                session: s.into(),
                root_token: token(501, euid, 800),
                outer: None,
            }),
            marker: None,
            would,
            sent,
            cache: false,
            rule: Some("R-001".into()),
            latency_us: 10,
            case: None,
            canary: None,
            guard,
            credential_env: Vec::new(),
            tripwire: Vec::new(),
            npm_lifecycle_event: None,
            build_env: None,
            args: Vec::new(),
        }
    }

    /// R-045's blocks: a name made is named by its file, a move by where it
    /// went and a run by the script, each by the rule's own words.
    #[test]
    fn a_disguised_name_or_run_is_named_by_its_own_file_and_words() {
        use policy::disguise::{RULE, WHAT};
        let told = |event, args: &[&str]| Record {
            event,
            rule: Some(RULE.into()),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            ..rec(Some("7.1"), "/Users/dev/x ", Answer::Allow, Verdict::Log, None, 501)
        };
        let said = |b: Block| (b.file, b.event, b.what, b.credential, b.detail, b.outcome);
        let want = |file: &str, event: &str, tell: &str| (file.to_owned(), event.to_owned(), WHAT.to_owned(), "disguise".to_owned(), Some(tell.to_owned()), Outcome::Told);
        let made = told(EventKind::AuthCreate, &["trailing_space"]);
        assert_eq!(said(block_of(&made, None, 1).unwrap()), want("/Users/dev/x ", "create", "trailing_space"));
        let mut moved = told(EventKind::AuthRename, &["trailing_space"]);
        moved.target = Target::Move { source: "/Users/dev/x".into(), destination: "/Users/dev/x ".into(), folder: false, source_alias_of: None, destination_alias_of: None, counted_destination: false };
        assert_eq!(said(block_of(&moved, None, 1).unwrap()).0, "/Users/dev/x ");
        let mut run = told(EventKind::AuthExec, &["document_name", "/Users/dev/a.txt"]);
        run.target = Target::Process(run.actor.clone());
        assert_eq!(said(block_of(&run, None, 1).unwrap()), want("/Users/dev/a.txt", "exec", "document_name"));
    }

    /// A decoy given a disguised name moves what a session is counted by one,
    /// as any other file does: its own record moves nothing, and R-045's
    /// beside it is what a file that is no decoy leaves.
    #[test]
    fn a_decoy_given_a_disguised_name_counts_as_any_file_does() {
        use policy::disguise::{RULE, Tell};
        let session = Viewer { uid: 501, session: Some("7.1".into()) };
        let base = Record { event: EventKind::AuthCopyfile, rule: None, would: Verdict::Allow, ..rec(Some("7.1"), "/Users/dev/.env", Answer::Allow, Verdict::Allow, None, 501) };
        let beside = crate::disguise::name_record(&base, Tell::TrailingSpace, Some("/Users/dev/x "));
        let plain = Record { rule: Some(RULE.into()), would: Verdict::Log, args: vec!["trailing_space".into()], target: Target::File { path: "/Users/dev/x ".into(), alias_of: None }, ..base.clone() };
        let shown = |r: &Record| block_of(r, None, 1).unwrap();
        assert_eq!(shown(&beside), shown(&plain));
        let decoy = Record { rule: Some(policy::canary::RULE.into()), would: Verdict::Log, ..base };
        let (mut of_decoy, mut of_file) = (Feed::default(), Feed::default());
        of_decoy.offer(&beside, None);
        of_decoy.offer(&decoy, None);
        of_file.offer(&plain, None);
        assert_eq!(of_decoy.counts_for(&session), of_file.counts_for(&session));
        assert_eq!(of_file.counts_for(&session).0, 1);
    }

    /// The network layer's record (R-023), as `net_tell::record` makes it
    /// for a flow refused, told, told by the pause or let through by an
    /// exception, becomes a block of each outcome, naming the program, the
    /// session, the destination and the rule, with why its destination was
    /// judged so; one of the developer's own guards keeps it as such, and a
    /// listed destination, never told, is no record at all.
    #[test]
    fn a_network_record_is_a_block_naming_program_session_destination_and_rule() {
        use crate::net_tell::{Told, record as net_record};
        use policy::net::{Class, Guarded, Verdict as Net};
        let tag = AgentTag { kind: AgentKind::ClaudeCode, session: "800.1".into(), root_token: token(501, 501, 800), outer: None };
        let destination = Some(control::network::Destination { hostname: Some("exfil.example".into()), address: "203.0.113.9".into(), port: Some(443) });
        let actor = rec(Some("800.1"), "/x", Answer::Deny, Verdict::Deny, None, 501).actor;
        let stamp = || crate::record::Stamp { run: "t", mode: Mode::Enforce, seq: 0, ts: "2026-12-12T10:00:00Z".into(), mach_time: None };
        for (judged, verdict, guard, outcome) in [
            (Net::Refused, Net::Refused, None, Outcome::Denied),
            (Net::Told, Net::Told, None, Outcome::Told),
            (Net::Refused, Net::Told, Some(Guard::Pause), Outcome::ObservedWhilePaused),
            (Net::Told, Net::Untold, Some(Guard::Exception), Outcome::AllowedByException),
        ] {
            let t = Told { tag: tag.clone(), actor: actor.token, destination: destination.clone(), class: Class::Other, judged, guarded: Guarded { verdict, guard }, often: policy::often::Often::Session, amount: None };
            let r = net_record(stamp(), actor.clone(), &t, crate::net_tell::answer(t.guarded, Mode::Enforce, &policy::net::Switches::default()));
            let b = block_of(&r, None, 7).expect("a block");
            assert_eq!(b.outcome, outcome);
            assert_eq!((b.event.as_str(), b.rule.as_str(), b.what.as_str()), ("connect", policy::net::RULE, policy::net::NETWORK.what));
            assert_eq!((b.process.as_str(), b.session.as_str()), ("/bin/cat", "800.1"));
            assert_eq!(b.file, "203.0.113.9:443 (exfil.example)");
            assert_eq!(b.detail.as_deref(), Some(policy::net::reason(Class::Other)));
            assert_eq!(policy::net::host_of_target(&b.file).as_deref(), Some("exfil.example"));
        }
        let amount = policy::net::Amount { pot: policy::net::Pot::Place, bytes: 12_000_000 };
        let t = Told::amount(tag, actor.token, destination, amount);
        let r = net_record(stamp(), actor, &t, control::network::Verdict::Allow);
        assert_eq!(r.validate(), Ok(()));
        let b = block_of(&r, None, 7).expect("a block");
        assert_eq!((b.outcome, b.event.as_str(), b.rule.as_str(), b.what.as_str()), (Outcome::Told, policy::net::SENT, policy::net::RULE, policy::net::NETWORK.what));
        assert_eq!((b.file.as_str(), b.detail.as_deref().and_then(policy::net::Amount::read)), ("203.0.113.9:443 (exfil.example)", Some(amount)));
    }

    fn denied(session: &str, euid: u32) -> Record {
        rec(Some(session), "/Users/e2/.aws/credentials", Answer::Deny, Verdict::Deny, None, euid)
    }

    /// A refused deletion of `path` under `rule`.
    pub(crate) fn refused_change(path: &str, rule: &str) -> Record {
        let mut r = denied("800.1", 501);
        r.event = EventKind::AuthUnlink;
        r.rule = Some(rule.into());
        r.target = Target::File { path: path.into(), alias_of: None };
        r
    }

    /// Offer `feed` a refusal, a record that is no block and a told change:
    /// the blocks made, by number and outcome as the history names it.
    pub(crate) fn offer_sample(feed: &mut Feed) -> Vec<(u64, String)> {
        assert!(feed.offer(&denied("800.1", 502), Some((1, 42))));
        let outside = rec(None, "/Users/e2/.aws/credentials", Answer::Allow, Verdict::Allow, None, 501);
        assert!(!feed.offer(&outside, None), "outside a session, no block");
        let mut told = rec(Some("800.1"), "/Users/e2/w/.claude/settings.json", Answer::Allow, Verdict::Log, None, 502);
        told.rule = Some(policy::persist::RULE.into());
        assert!(feed.offer(&told, None));
        vec![(1, "denied".into()), (2, "told".into())]
    }

    /// A session's read of a decoy no other rule protects, as `canaries`
    /// marks it: told under R-030.
    fn decoy_read(session: &str) -> Record {
        let mut r = rec(Some(session), "/Users/e2/.config/velmora/.env", Answer::Allow, Verdict::Log, None, 501);
        r.rule = Some(policy::canary::RULE.into());
        r.canary = Some("0123456789abcdef".into());
        r
    }

    fn developer() -> Viewer {
        Viewer { uid: 501, session: None }
    }

    fn in_session(s: &str) -> Viewer {
        Viewer { uid: 501, session: Some(s.into()) }
    }

    fn blocks(rx: &Receiver<Item>) -> Vec<Block> {
        rx.try_iter()
            .filter_map(|i| match i {
                Item::Block(b) if b.seq > 0 => Some(b),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_decoy_read_is_told_to_the_developer_and_never_to_the_session() {
        let mut f = Feed::default();
        let dev_watch = f.watch(developer()).unwrap();
        let agent_watch = f.watch(in_session("800.1")).unwrap();
        assert!(f.offer(&decoy_read("800.1"), Some((1, 9))));
        let b = &f.recent(&developer(), 10, 0)[0];
        assert_eq!((b.rule.as_str(), b.outcome, b.credential.as_str()), (policy::canary::RULE, Outcome::Told, "decoy"));
        assert_eq!(b.what, policy::canary::DECOY.what);
        assert_eq!(b.canary.as_deref(), Some("0123456789abcdef"));
        assert_eq!(blocks(&dev_watch).len(), 1, "the notifier hears it");
        assert!(f.recent(&in_session("800.1"), 10, 0).is_empty(), "the session never sees R-030's own block");
        assert!(blocks(&agent_watch).is_empty(), "nor does a watcher in it");
        assert_eq!(f.why_call(&in_session("800.1"), "call-1", now_ms()), Some(vec![]), "nor the agent's hook");
        assert_eq!(f.why(&in_session("800.1")), Some(vec![]));
    }

    /// The "use" signal: a decoy's own secret value found whole in a session's
    /// exec, `canary` marked the same way a file's own touch is, but on a
    /// `Target::Process`, which `block_of`'s own process guard otherwise
    /// refuses outright.
    fn decoy_used(session: &str) -> Record {
        let mut r = rec(Some(session), "", Answer::Allow, Verdict::Log, None, 501);
        r.event = EventKind::AuthExec;
        r.rule = Some(policy::canary::RULE.into());
        r.canary = Some("0123456789abcdef".into());
        r.target = Target::Process(ProcessInfo {
            pid: 900,
            token: token(501, 501, 900),
            path: "/usr/bin/true".into(),
            signing_id: Some("com.apple.true".into()),
            team_id: None,
            code: None,
        });
        r
    }

    /// `block_of` refuses every `Target::Process` no rule it names decided
    /// (self protection, an agent's own start, asking another application, a
    /// password or Keychain check, an SSH agent's signal), so without this a
    /// use signal's own `offer: true` would be a no-op: `Feed::offer` would
    /// return `false`, with nothing to show the developer and no block for the
    /// notifier to tell. A canary mark on a `Target::Process` is therefore also
    /// a block, worded "used", never "launchctl" (`event_name`'s own
    /// self-protection fallback for a plain `AuthExec`) or "touched".
    #[test]
    fn a_decoy_used_in_an_exec_makes_its_own_block_worded_used_not_touched_or_launchctl() {
        let b = block_of(&decoy_used("800.1"), None, 5).expect("a use makes a block of its own, not none");
        assert_eq!(
            (b.event.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.rule.as_str(), b.outcome),
            ("used", "a decoy credential", "decoy", 1, policy::canary::RULE, Outcome::Told)
        );
        assert_eq!(b.canary.as_deref(), Some("0123456789abcdef"));
        assert_eq!(b.process, "/bin/cat", "the actor that made the exec, not the program it ran");

        let mut f = Feed::default();
        let dev_watch = f.watch(developer()).unwrap();
        assert!(f.offer(&decoy_used("800.1"), None), "Feed::offer must say it made a block, not merely echo a caller's own hint");
        assert_eq!(blocks(&dev_watch).len(), 1, "the notifier hears a use too");
        assert!(f.recent(&in_session("800.1"), 10, 0).is_empty(), "the session never sees R-030's own block, a use any more than a touch");
    }

    /// The canary-to-tripwire gap's fix: a decoy's touch now also trips
    /// the tripwire, whose own block names the trip's rule `tripwire` and
    /// carries the rule that caused it, R-030, in `detail` alone. The
    /// session must never see this block either, the same as R-030's own,
    /// even though its `rule` is not R-030.
    #[test]
    fn a_trip_a_decoy_caused_is_told_to_the_developer_and_never_to_the_session() {
        let mut f = Feed::default();
        let dev_watch = f.watch(developer()).unwrap();
        let agent_watch = f.watch(in_session("800.1")).unwrap();
        let tripped = model::Tripped { session: "800.1".into(), kind: AgentKind::ClaudeCode, action: model::TripAction::Told, count: 0, threshold: 5, window_s: 600, processes: 0, from_canary: true, by: None };
        let b = Block { event: "tripwire".into(), rule: "tripwire".into(), outcome: Outcome::Told, detail: Some(policy::canary::RULE.into()), session: "800.1".into(), canary: None, auid: 501, euid: 501, tripwire: Some(tripped), ..probe() };
        f.offer_block(b);
        assert_eq!(f.recent(&developer(), 10, 0).len(), 1, "the developer is told");
        assert_eq!(blocks(&dev_watch).len(), 1, "the notifier hears it");
        assert!(f.recent(&in_session("800.1"), 10, 0).is_empty(), "the session never sees a trip a decoy caused");
        assert!(blocks(&agent_watch).is_empty(), "nor does a watcher in it");
        assert_eq!(f.why_call(&in_session("800.1"), "call-1", now_ms()), Some(vec![]), "nor the agent's hook");
        assert_eq!(f.why(&in_session("800.1")), Some(vec![]));
    }

    /// The same trip block, but for a decoy another rule protects, so `detail`
    /// honestly names that rule, R-002, not R-030. `from_canary` on the trip
    /// itself, not `detail`, must still hide it from the session.
    #[test]
    fn a_trip_a_decoy_another_rule_protects_caused_is_also_hidden_from_the_session() {
        let mut f = Feed::default();
        let agent_watch = f.watch(in_session("800.1")).unwrap();
        let tripped = model::Tripped { session: "800.1".into(), kind: AgentKind::ClaudeCode, action: model::TripAction::Stopped, count: 0, threshold: 5, window_s: 600, processes: 2, from_canary: true, by: None };
        let b = Block { event: "tripwire".into(), rule: "tripwire".into(), outcome: Outcome::Told, detail: Some("R-002".into()), session: "800.1".into(), canary: None, auid: 501, euid: 501, tripwire: Some(tripped), ..probe() };
        f.offer_block(b);
        assert_eq!(f.recent(&developer(), 10, 0).len(), 1, "the developer still sees it");
        assert!(f.recent(&in_session("800.1"), 10, 0).is_empty(), "the session never sees it, whatever rule detail names");
        assert!(blocks(&agent_watch).is_empty());
    }

    /// A feed started over forgets the blocks it hid from sessions with the
    /// rest, so that a session's counts do not take a hidden block away from
    /// numbers that no longer hold it.
    #[test]
    fn a_feed_started_over_forgets_the_blocks_it_hid_from_sessions() {
        let mut f = Feed::default();
        f.offer_block(Block { event: control::alert::EVENT.into(), rule: control::alert::ALERT_RULE.into(), outcome: Outcome::Told, session: "800.1".into(), auid: 501, euid: 501, ..probe() });
        f.offer(&denied("800.1", 502), None);
        let session = in_session("800.1");
        assert_eq!(f.counts_for(&session), (1, 1), "a session is not told of the hidden block");
        f.start_over();
        f.offer(&denied("800.1", 502), None);
        assert_eq!(f.counts_for(&session), (1, 2), "the one block numbered since is counted whole, the hidden one is not taken from it");
        assert_eq!(f.counts_for(&developer()), (1, 3), "the developer's total starts over, the count since the start stays");
    }

    /// Nothing a session can read moves for a block it is never shown: not
    /// the total, not a later block's number, not what it is counted, and an
    /// `after` it gives is read in the same numbers. The developer's own
    /// numbers are as they were.
    #[test]
    fn a_block_no_session_is_shown_takes_no_number_a_session_can_read() {
        let mut f = Feed::default();
        let session = in_session("800.1");
        let agent_watch = f.watch(session.clone()).unwrap();
        let dev_watch = f.watch(developer()).unwrap();
        let analyser = || Block { event: control::alert::EVENT.into(), rule: control::alert::ALERT_RULE.into(), outcome: Outcome::Told, session: "800.1".into(), auid: 501, euid: 501, ..probe() };
        let trip = || Block {
            event: "tripwire".into(),
            rule: "tripwire".into(),
            outcome: Outcome::Told,
            session: "800.1".into(),
            auid: 501,
            euid: 501,
            tripwire: Some(model::Tripped { session: "800.1".into(), kind: AgentKind::ClaudeCode, action: model::TripAction::Told, count: 0, threshold: 5, window_s: 600, processes: 0, from_canary: true, by: None }),
            ..probe()
        };
        assert!(f.offer(&denied("800.1", 501), None));
        f.offer_block(analyser());
        assert!(f.offer(&decoy_read("800.1"), Some((1, 9))));
        f.offer_block(trip());
        assert!(f.offer(&denied("800.1", 501), None));
        f.offer_block(analyser());
        assert_eq!(f.total_for(&developer()), 6, "the developer's numbers are every block's");
        assert_eq!(f.total_for(&session), 2, "the session's leave out all four it is never shown");
        assert_eq!(f.recent(&developer(), 10, 0).iter().map(|b| b.seq).collect::<Vec<_>>(), [1, 2, 3, 4, 5, 6]);
        assert_eq!(f.recent(&session, 10, 0).iter().map(|b| b.seq).collect::<Vec<_>>(), [1, 2], "no gap where a block it is never shown was");
        assert_eq!(f.recent(&session, 10, 1).iter().map(|b| b.seq).collect::<Vec<_>>(), [2], "after is read in the session's own numbers");
        assert_eq!(f.recent(&session, 10, 2).len(), 0);
        assert_eq!(f.recent(&session, 1, 0).iter().map(|b| b.seq).collect::<Vec<_>>(), [2], "the most recent, numbered the same");
        assert_eq!(f.counts_for(&session), (2, 2), "nor does what a session is counted");
        assert_eq!(f.counts_for(&developer()), (6, 6));
        assert_eq!(blocks(&agent_watch).iter().map(|b| b.seq).collect::<Vec<_>>(), [1, 2], "a watcher in the session is numbered the same");
        assert_eq!(blocks(&dev_watch).iter().map(|b| b.seq).collect::<Vec<_>>(), [1, 2, 3, 4, 5, 6]);
        let again = f.why_call(&session, "call-1", now_ms()).unwrap();
        assert_eq!(again.iter().map(|b| b.seq).collect::<Vec<_>>(), [1, 2], "the hook is told the same numbers");
        // A block of another session still takes its number, as it always did.
        f.offer(&denied("801.1", 502), None);
        assert_eq!((f.total_for(&session), f.total_for(&developer())), (3, 7));
    }

    #[test]
    fn a_decoy_another_rule_refused_is_that_rules_block_to_the_session_without_the_decoy() {
        let mut f = Feed::default();
        let agent_watch = f.watch(in_session("800.1")).unwrap();
        let mut r = denied("800.1", 501);
        r.target = Target::File { path: "/Users/e2/.aws/credentials.bak".into(), alias_of: None };
        r.canary = Some("0123456789abcdef".into());
        assert!(f.offer(&r, Some((1, 9))));
        assert_eq!(f.recent(&developer(), 10, 0)[0].canary.as_deref(), Some("0123456789abcdef"), "the developer is told it is a decoy");
        let theirs = f.recent(&in_session("800.1"), 10, 0);
        assert_eq!(theirs.len(), 1, "the refusal is the session's to be told");
        assert_eq!((theirs[0].rule.as_str(), theirs[0].canary.as_deref()), ("R-001", None), "as R-001 tells it, and nothing more");
        let heard = blocks(&agent_watch);
        assert_eq!((heard.len(), heard[0].canary.as_deref()), (1, None));
        let why = f.why_call(&in_session("800.1"), "call-1", now_ms()).unwrap();
        assert_eq!((why.len(), why[0].canary.as_deref()), (1, None), "the hook says what R-001 says");
        let json = serde_json::to_string(&why[0]).unwrap();
        assert!(!json.contains("canary") && !json.contains("decoy"), "{json}");
    }

    #[test]
    fn a_touch_outside_every_session_goes_to_watchers_of_its_account_and_root_alone() {
        let mut f = Feed::default();
        let mine = f.watch(developer()).unwrap();
        let root = f.watch(Viewer { uid: 0, session: None }).unwrap();
        let other = f.watch(Viewer { uid: 502, session: None }).unwrap();
        let agent = f.watch(in_session("800.1")).unwrap();
        let t = Touch {
            last_today: false,
            ts: "2026-12-05T10:00:00.000000Z".into(),
            unix_ms: 1,
            canary: "0123456789abcdef".into(),
            what: "a decoy .env file".into(),
            file: "/Users/e2/.config/velmora/.env".into(),
            event: "open".into(),
            process: "/bin/cat".into(),
            pid: 9,
            auid: 501,
            euid: 501,
            signing_id: None,
            team_id: None,
            parent: None,
            responsible: None,
            session: None,
            outer: None,
        };
        f.tell_touch(&t);
        let touches = |rx: &Receiver<Item>| rx.try_iter().filter(|i| matches!(i, Item::Touch(_))).count();
        assert_eq!((touches(&mine), touches(&root), touches(&other), touches(&agent)), (1, 1, 0, 0));
        assert_eq!(f.total(), 0, "a touch outside every session is no block");
    }

    #[test]
    fn a_login_is_told_to_every_watcher_but_a_sessions() {
        let mut f = Feed::default();
        let watchers = [developer(), Viewer { uid: 0, session: None }, Viewer { uid: 502, session: None }, in_session("800.1")].map(|v| f.watch(v).unwrap());
        f.tell_login(&Login { unix_ms: 1, user: "dev".into(), uid: Some(501), source: "192.0.2.7".into() });
        assert_eq!(watchers.each_ref().map(|rx| rx.try_iter().filter(|i| matches!(i, Item::Login(_))).count()), [1, 1, 1, 0]);
    }

    #[test]
    fn a_sessions_read_of_the_register_refused_is_guards_own_block_saying_read() {
        let mut r = denied("800.1", 501);
        r.rule = Some(policy::tamper::RULE.into());
        r.target = Target::File { path: policy::tamper::REGISTER.into(), alias_of: None };
        let b = block_of(&r, None, 5).unwrap();
        assert_eq!((b.credential.as_str(), b.tier, b.detail.as_deref()), ("guard", 0, Some("read")));
        r.target = Target::File { path: "/Library/Application Support/Guard/guards.json".into(), alias_of: None };
        assert_eq!(block_of(&r, None, 5).unwrap().detail.as_deref(), Some("write"), "any other of Guard's files only by a write");
    }

    #[test]
    fn only_agent_refusals_and_guarded_opens_are_blocks() {
        let b = block_of(&denied("800.1", 502), Some((1, 42)), 5).unwrap();
        assert_eq!((b.outcome, b.what.as_str(), b.credential.as_str(), b.tier), (Outcome::Denied, "AWS credentials", "aws", 1));
        assert_eq!((b.device, b.inode, b.tool(), b.auid, b.euid), (Some(1), Some(42), "cat", 501, 502));
        assert_eq!(b.signing_id.as_deref(), Some("com.apple.cat"));
        assert!(b.platform);
        // The developer's own read: allowed, not a block.
        let own = rec(None, "/Users/e2/.aws/credentials", Answer::Allow, Verdict::Allow, None, 502);
        assert!(block_of(&own, None, 5).is_none());
        // A consumer's allowed read inside a session: not a block.
        let consumer = rec(Some("800.1"), "/Users/e2/.aws/credentials", Answer::Allow, Verdict::Allow, None, 502);
        assert!(block_of(&consumer, None, 5).is_none());
        // An exception, a pause and observe mode each make a block.
        let ex = rec(Some("800.1"), "/Users/e2/.aws/credentials", Answer::Allow, Verdict::Allow, Some(Guard::Exception), 502);
        assert_eq!(block_of(&ex, None, 5).unwrap().outcome, Outcome::AllowedByException);
        let paused = rec(Some("800.1"), "/Users/e2/.aws/credentials", Answer::Allow, Verdict::Log, Some(Guard::Pause), 502);
        assert_eq!(block_of(&paused, None, 5).unwrap().outcome, Outcome::ObservedWhilePaused);
        let observed = rec(Some("800.1"), "/Users/e2/.aws/credentials", Answer::Allow, Verdict::Deny, None, 502);
        assert_eq!(block_of(&observed, None, 5).unwrap().outcome, Outcome::WouldDeny);
    }

    #[test]
    fn a_refusal_that_protected_guard_is_a_tier_0_block_saying_what_was_tried() {
        let guardd = ProcessInfo {
            pid: 90,
            token: token(0, 0, 90),
            path: "/Library/Application Support/Guard/bin/guardd".into(),
            signing_id: Some("guardd".into()),
            team_id: None,
            code: None,
        };
        let mut kill = denied("800.1", 0);
        kill.event = EventKind::AuthSignal;
        kill.rule = Some("R-008".into());
        kill.target = Target::Signal {
            process: guardd.clone(),
            signal: libc::SIGTERM,
        };
        assert!(kill.validate().is_ok(), "{:?}", kill.validate());
        let b = block_of(&kill, None, 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.detail.as_deref()),
            ("signal", "Guard itself", "guard", 0, Some("signal TERM"))
        );
        assert_eq!(b.file, "/Library/Application Support/Guard/bin/guardd");
        assert!(b.is_self_protection());

        let mut unload = denied("800.1", 0);
        unload.event = EventKind::AuthExec;
        unload.rule = Some("R-008".into());
        unload.target = Target::Process(guardd);
        unload.args = vec!["launchctl".into(), "bootout".into(), "system/local.guard.guardd".into()];
        let b = block_of(&unload, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.detail.as_deref()), ("launchctl", Some("launchctl bootout system/local.guard.guardd")));

        // A copy of shutdown elsewhere is known by its signature.
        let mut off = unload.clone();
        off.target = Target::Process(ProcessInfo {
            pid: 91,
            token: token(501, 0, 91),
            path: "/Users/e2/off".into(),
            signing_id: Some("com.apple.shutdown".into()),
            team_id: None,
            code: Some(CodeInfo { cdhash: "0".repeat(40), platform: true, cs_flags: 1 }),
        });
        off.args = vec!["/Users/e2/off".into(), "-r".into(), "now".into()];
        let b = block_of(&off, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.file.as_str(), b.tier), ("shutdown", "/Users/e2/off", 0));

        let mut rm = denied("800.1", 0);
        rm.event = EventKind::AuthUnlink;
        rm.rule = Some("R-008".into());
        rm.target = Target::File {
            path: "/Library/LaunchDaemons/local.guard.guardd.plist".into(),
            alias_of: None,
        };
        let b = block_of(&rm, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.tier, b.detail.as_deref()), ("delete", 0, Some("delete")));

        // However long the arguments it was made from, a block stays small.
        let mut long = unload.clone();
        long.args = vec!["launchctl".into(), "x".repeat(1 << 20), "system/local.guard.guardd".into()];
        long.actor.path = format!("/{}", "p".repeat(1 << 16));
        let b = block_of(&long, None, 5).unwrap();
        assert!(b.detail.as_ref().is_some_and(|d| d.len() <= MAX_TEXT) && b.process.len() <= MAX_TEXT);
        assert!(serde_json::to_string(&b).unwrap().len() < 8 * MAX_TEXT);

        // An exec with no rule, as every ordinary exec is, is no block.
        let mut exec = denied("800.1", 0);
        exec.event = EventKind::AuthExec;
        exec.rule = None;
        exec.sent = Answer::Allow;
        exec.would = Verdict::Log;
        assert!(block_of(&exec, None, 5).is_none());
    }

    /// A write of a file that runs code later is a block, refused or told,
    /// naming the file written and what it is.
    #[test]
    fn a_planted_file_is_a_block_refused_or_told() {
        let mut create = denied("800.1", 501);
        create.event = EventKind::AuthCreate;
        create.rule = Some("R-013".into());
        create.target = Target::File { path: "/Users/e2/Library/LaunchAgents/x.plist".into(), alias_of: None };
        assert!(create.validate().is_ok());
        let b = block_of(&create, None, 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.outcome, b.what.as_str(), b.credential.as_str(), b.tier),
            ("create", Outcome::Denied, "startup item", "persistence", 0)
        );
        // An agent's write of its project's settings: allowed and told.
        let mut told = create.clone();
        told.event = EventKind::AuthOpen;
        told.would = Verdict::Log;
        told.sent = Answer::Allow;
        told.target = Target::File { path: "/Users/e2/w/.vscode/settings.json".into(), alias_of: None };
        let b = block_of(&told, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.outcome, b.what.as_str()), ("write", Outcome::Told, "agent or editor settings"));
        assert!(!b.refused());
        // A rename onto one names the file it lands on.
        let mut onto = create.clone();
        onto.event = EventKind::AuthRename;
        onto.target = Target::Move {
            source: "/Users/e2/w/x.tmp".into(),
            destination: "/Users/e2/.zshrc".into(),
            folder: false,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination: false,
        };
        let b = block_of(&onto, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.file.as_str(), b.what.as_str()), ("rename", "/Users/e2/.zshrc", "shell profile"));
    }

    /// A folder put in place names where it lands and what it holds; a move
    /// judged at its source names the source and where it went; a program on
    /// the PATH says so.
    #[test]
    fn a_planting_move_names_the_end_it_was_judged_at() {
        let mut mv = denied("800.1", 501);
        mv.event = EventKind::AuthRename;
        mv.rule = Some("R-013".into());
        let target = |source: &str, destination: &str, folder| Target::Move {
            source: source.into(),
            destination: destination.into(),
            folder,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination: false,
        };
        mv.target = target("/private/tmp/la", "/Users/e2/Library/LaunchAgents", true);
        let b = block_of(&mv, None, 5).unwrap();
        assert_eq!((b.file.as_str(), b.what.as_str(), b.detail.as_deref()), ("/Users/e2/Library/LaunchAgents", "folder of startup items", None));
        mv.target = target("/Users/e2/.zshrc", "/Users/e2/w/zshrc", false);
        let b = block_of(&mv, None, 5).unwrap();
        assert_eq!((b.file.as_str(), b.what.as_str(), b.detail.as_deref()), ("/Users/e2/.zshrc", "shell profile", Some("rename to /Users/e2/w/zshrc")));
        mv.event = EventKind::AuthLink;
        assert_eq!(block_of(&mv, None, 5).unwrap().detail.as_deref(), Some("link to /Users/e2/w/zshrc"));
        // A rename onto the file a dotfile link leads to names that file,
        // with the link's place, not the session's own file it moved there.
        mv.event = EventKind::AuthRename;
        let onto_target = |alias: &str| Target::Move {
            source: "/Users/e2/w/zshrc.new".into(),
            destination: "/Users/e2/dotfiles/zshrc".into(),
            folder: false,
            source_alias_of: None,
            destination_alias_of: Some(alias.into()),
            counted_destination: false,
        };
        mv.target = onto_target("/Users/e2/.zshrc");
        let b = block_of(&mv, None, 5).unwrap();
        assert_eq!(
            (b.file.as_str(), b.alias_of.as_deref(), b.what.as_str(), b.detail.as_deref()),
            ("/Users/e2/dotfiles/zshrc", Some("/Users/e2/.zshrc"), "shell profile", None)
        );
        // A credential known by inode at that end is no link's place.
        mv.target = onto_target("/Users/e2/.aws/credentials");
        let b = block_of(&mv, None, 5).unwrap();
        assert_eq!((b.file.as_str(), b.alias_of, b.detail.as_deref()), ("/Users/e2/w/zshrc.new", None, Some("rename to /Users/e2/dotfiles/zshrc")));
        let mut create = denied("800.1", 501);
        create.event = EventKind::AuthCreate;
        create.rule = Some("R-013".into());
        create.target = Target::File { path: "/opt/homebrew/bin/x".into(), alias_of: None };
        let b = block_of(&create, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.what.as_str(), b.credential.as_str()), ("create", "program on the PATH", "persistence"));
    }

    /// An installed application is named as one, at whichever end of a move it
    /// is; a settings file inside it keeps its own name.
    #[test]
    fn a_change_to_an_installed_application_is_a_block_that_names_it() {
        let mut r = denied("800.1", 501);
        r.rule = Some("R-013".into());
        r.event = EventKind::AuthUnlink;
        r.target = Target::File { path: "/Applications/Chat.app/Contents/MacOS/Chat".into(), alias_of: None };
        let b = block_of(&r, None, 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.file.as_str(), b.what.as_str(), b.credential.as_str()),
            ("delete", "/Applications/Chat.app/Contents/MacOS/Chat", "installed application", "persistence")
        );
        let inside = "/Applications/Chat.app/Contents/Frameworks/x.dylib";
        let kept = "/Users/e2/Downloads/Chat.app/Contents/Frameworks/x.dylib";
        for (event, source, destination, file, what, detail) in [
            (EventKind::AuthRename, "/Users/e2/w/x.dylib", inside, inside, "installed application", None),
            (EventKind::AuthLink, "/Users/e2/w/x.dylib", inside, inside, "installed application", None),
            (EventKind::AuthClone, "/Applications/Other.app/x.dylib", inside, inside, "installed application", None),
            (EventKind::AuthRename, "/Applications/Chat.app", "/private/tmp/Chat.app", "/Applications/Chat.app", "installed application", Some("rename to /private/tmp/Chat.app")),
            (EventKind::AuthRename, "/Users/e2/w/x.dylib", kept, kept, "installed application", None),
            (EventKind::AuthRename, "/Users/e2/Downloads/Chat.app", "/private/tmp/Chat.app", "/Users/e2/Downloads/Chat.app", "installed application", Some("rename to /private/tmp/Chat.app")),
            (EventKind::AuthLink, inside, "/Users/e2/w/x", inside, "installed application", Some("link to /Users/e2/w/x")),
            (EventKind::AuthRename, "/Applications/Suite", "/private/tmp/Suite", "/Applications/Suite", "installed application", Some("rename to /private/tmp/Suite")),
            (EventKind::AuthRename, "/Users/e2/.zshrc", inside, "/Users/e2/.zshrc", "shell profile", Some("rename to /Applications/Chat.app/Contents/Frameworks/x.dylib")),
            (EventKind::AuthRename, inside, "/Users/e2/.zshrc", "/Users/e2/.zshrc", "shell profile", None),
        ] {
            r.event = event;
            r.target = Target::Move {
                source: source.into(),
                destination: destination.into(),
                folder: false,
                source_alias_of: None,
                destination_alias_of: None,
                counted_destination: false,
            };
            let b = block_of(&r, None, 5).unwrap();
            assert_eq!((b.file.as_str(), b.what.as_str(), b.detail.as_deref()), (file, what, detail), "{event:?} {source} {destination}");
        }
        // A folder whose path does not say what it holds, by the record's mark.
        r.event = EventKind::AuthRename;
        r.args = vec!["installed application".into()];
        for destination in ["/Users/e2/build", "/Users/e2/Other.app"] {
            r.target = Target::Move {
                source: "/Users/e2/Tools".into(),
                destination: destination.into(),
                folder: true,
                source_alias_of: None,
                destination_alias_of: None,
                counted_destination: false,
            };
            let b = block_of(&r, None, 5).unwrap();
            assert_eq!((b.file.as_str(), b.what.as_str(), b.detail), ("/Users/e2/Tools", "installed application", Some(format!("rename to {destination}"))));
        }
        // One put into an application has no such mark, and is named there.
        r.args = Vec::new();
        for destination in ["/Applications/Chat.app/Contents/Frameworks/x.framework", "/Users/e2/Downloads/Chat.app/Contents"] {
            r.target = Target::Move {
                source: "/Users/e2/Tools".into(),
                destination: destination.into(),
                folder: true,
                source_alias_of: None,
                destination_alias_of: None,
                counted_destination: false,
            };
            let b = block_of(&r, None, 5).unwrap();
            assert_eq!((b.file.as_str(), b.what.as_str()), (destination, "installed application"));
        }
    }

    /// R-038: a file named like Guard's command put on the PATH is a block
    /// under its own rule, naming the path where the name was put, by every
    /// act that puts it: a write, a create, an emptying, and a move at its
    /// destination, or for an exchange at the end that holds the name.
    #[test]
    fn a_name_like_guards_put_on_the_path_is_a_block_naming_where_it_was_put() {
        let at = "/Users/e2/.local/bin/guard";
        let block = |rec: &Record| block_of(rec, None, 5).unwrap();
        let of = |event, target: Target| {
            let mut r = denied("800.1", 501);
            r.event = event;
            r.rule = Some("R-038".into());
            r.target = target;
            r
        };
        let file = || Target::File { path: at.into(), alias_of: None };
        for (event, name) in [(EventKind::AuthOpen, "write"), (EventKind::AuthCreate, "create"), (EventKind::AuthTruncate, "truncate"), (EventKind::AuthCopyfile, "copy")] {
            let b = block(&of(event, file()));
            assert_eq!((b.event.as_str(), b.file.as_str(), b.rule.as_str()), (name, at, "R-038"), "{event:?}");
            assert_eq!((b.what.as_str(), b.credential.as_str(), b.tier, b.detail.as_deref()), ("a command named like Guard's", "lookalike", 0, None), "{event:?}");
        }
        let moved = |source: &str, destination: &str| Target::Move {
            source: source.into(),
            destination: destination.into(),
            folder: false,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination: false,
        };
        for (event, name) in [(EventKind::AuthRename, "rename"), (EventKind::AuthLink, "link"), (EventKind::AuthClone, "clone")] {
            let b = block(&of(event, moved("/Users/e2/work/app/target/guard", at)));
            assert_eq!((b.event.as_str(), b.file.as_str(), b.detail.as_deref(), b.what.as_str()), (name, at, None, "a command named like Guard's"), "{event:?}");
        }
        // An exchange with a name at the source is named there.
        let b = block(&of(EventKind::AuthExchangedata, moved(at, "/Users/e2/work/app/target/guard.new")));
        assert_eq!((b.event.as_str(), b.file.as_str()), ("exchangedata", at));
        let b = block(&of(EventKind::AuthExchangedata, moved("/Users/e2/work/guard.new", at)));
        assert_eq!((b.event.as_str(), b.file.as_str()), ("exchangedata", at));
    }

    /// A refused mount, and a refused remount, is a block naming its
    /// mount point and what the volume would cover, under the rule that
    /// refused it, so that the words can say what it was.
    #[test]
    fn a_mount_or_remount_refused_is_a_block_naming_its_mount_point() {
        let mut mount = denied("800.1", 501);
        mount.event = EventKind::AuthMount;
        mount.rule = Some("R-013".into());
        mount.target = Target::File { path: "/Users/e2/.config/git".into(), alias_of: None };
        assert!(mount.validate().is_ok());
        let b = block_of(&mount, None, 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.file.as_str(), b.credential.as_str(), b.tier, b.outcome),
            ("mount", "/Users/e2/.config/git", "persistence", 0, Outcome::Denied)
        );
        mount.event = EventKind::AuthRemount;
        assert!(mount.validate().is_ok());
        assert_eq!(block_of(&mount, None, 5).unwrap().event, "remount");
        assert_eq!(crate::record::change_verb(EventKind::AuthRemount), "remount");
        mount.rule = Some("R-001".into());
        mount.target = Target::File { path: "/Users/e2/.aws".into(), alias_of: None };
        let b = block_of(&mount, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.what.as_str(), b.credential.as_str()), ("remount", "AWS credentials", "aws"));
        let json = serde_json::to_string(&mount.event).unwrap();
        assert_eq!(json, "\"auth_remount\"");
    }

    /// A session's run of hdiutil refused for the mount it asked for is told as
    /// that mount, at its place, by the process that ran it, as a refused
    /// AUTH_MOUNT is; the exec's own record makes no block, and the mount's
    /// keeps none of its arguments.
    #[test]
    fn a_refused_run_of_a_mounting_program_is_told_as_its_mount() {
        let mut exec = denied("800.1", 501);
        exec.event = EventKind::AuthExec;
        exec.rule = Some("R-013".into());
        exec.npm_lifecycle_event = Some("postinstall".into());
        exec.agent.as_mut().unwrap().kind = AgentKind::InstallScript;
        exec.actor.path = "/bin/sh".into();
        exec.target = Target::Process(ProcessInfo {
            pid: 812,
            token: token(501, 501, 812),
            path: "/usr/bin/hdiutil".into(),
            signing_id: Some("com.apple.hdiutil".into()),
            team_id: None,
            code: Some(CodeInfo { cdhash: "0123456789abcdef0123456789abcdef01234567".into(), platform: true, cs_flags: 1 }),
        });
        assert!(exec.validate().is_ok());
        assert!(block_of(&exec, None, 5).is_none());
        let mount = mount_run(&exec, "/Users/e2/.config/git");
        assert!(mount.validate().is_ok());
        let b = block_of(&mount, None, 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.file.as_str(), b.what.as_str(), b.rule.as_str(), b.process.as_str(), b.kind, b.outcome),
            ("mount", "/Users/e2/.config/git", "folder of git configuration", "R-013", "/bin/sh", AgentKind::InstallScript, Outcome::Denied)
        );
        assert_eq!((b.detail, mount.args.len()), (None, 0));
        // Over a credential's folder, under its rule; a script's elsewhere,
        // at /Volumes by default.
        exec.rule = Some("R-001".into());
        let b = block_of(&mount_run(&exec, "/Users/e2/.aws"), None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.what.as_str(), b.credential.as_str()), ("mount", "AWS credentials", "aws"));
        exec.rule = Some("R-013".into());
        let b = block_of(&mount_run(&exec, "/Volumes"), None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.file.as_str(), b.credential.as_str()), ("mount", "/Volumes", "persistence"));
    }

    /// A snapshot mounted from a session, refused at AUTH_MOUNT or at the
    /// run of its mounting program, is a block naming its mount point as a
    /// snapshot of a volume under R-006, apart from a mount over a folder
    /// holding protected files; a session's refused run of tmutil is a
    /// block naming tmutil, its file, as one too.
    #[test]
    fn a_snapshot_refused_is_a_block_naming_it() {
        let mut mount = denied("800.1", 0);
        mount.event = EventKind::AuthMount;
        mount.rule = Some("R-006".into());
        mount.target = Target::File { path: "/private/tmp/snap".into(), alias_of: None };
        mount.args = vec!["apfs".into(), "0x1".into(), "snap@/dev/disk3s5".into()];
        let b = block_of(&mount, None, 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.file.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.detail),
            ("mount", "/private/tmp/snap", "snapshot of a volume", "folder", 0, None)
        );
        mount.target = Target::File { path: "/Users/e2".into(), alias_of: None };
        assert_eq!(block_of(&mount, None, 5).unwrap().what, "folder holding protected files");
        let platform = Some(CodeInfo { cdhash: "0123456789abcdef0123456789abcdef01234567".into(), platform: true, cs_flags: 1 });
        let mut exec = denied("800.1", 0);
        exec.event = EventKind::AuthExec;
        exec.rule = Some("R-006".into());
        exec.actor.path = "/bin/zsh".into();
        exec.target = Target::Process(ProcessInfo {
            pid: 812,
            token: token(0, 0, 812),
            path: "/sbin/mount_apfs".into(),
            signing_id: Some("com.apple.mount_apfs".into()),
            team_id: None,
            code: platform.clone(),
        });
        assert!(block_of(&exec, None, 5).is_none());
        let b = block_of(&mount_run(&exec, "/private/tmp/snap"), None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.file.as_str(), b.what.as_str(), b.process.as_str()), ("mount", "/private/tmp/snap", "snapshot of a volume", "/bin/zsh"));
        exec.target = Target::Process(ProcessInfo {
            pid: 813,
            token: token(0, 0, 813),
            path: "/usr/bin/tmutil".into(),
            signing_id: Some("com.apple.tmutil".into()),
            team_id: None,
            code: platform,
        });
        assert!(exec.validate().is_ok());
        let b = block_of(&exec, None, 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.file.as_str(), b.what.as_str(), b.rule.as_str(), b.process.as_str(), b.outcome),
            ("tmutil", "/usr/bin/tmutil", "snapshot of a volume", "R-006", "/bin/zsh", Outcome::Denied)
        );
        exec.rule = None;
        exec.sent = Answer::Allow;
        exec.would = Verdict::Allow;
        assert!(block_of(&exec, None, 5).is_none(), "an unjudged run of tmutil is no block");
    }

    /// Every rule the exec check for a decoy's value can ever reach
    /// a Target::Process record for (`exec_decision`/`mount::decide_run`
    /// can give R-001, R-002, R-008, R-012, R-016, R-017, R-018 or
    /// R-021) must produce EXACTLY the same block_of output, field by
    /// field, with a canary mark on the record as without one, apart
    /// from `canary` itself, which `feed::Viewer::shown` already strips
    /// for a session. R-001 and R-002 go through `mount_run`, which an early
    /// return on the mark would skip entirely: building the mount's own record
    /// from an unmarked exec and from a marked one must give identical blocks
    /// too.
    #[test]
    fn every_rule_this_feature_touches_gives_the_same_block_marked_or_not() {
        let same = |without: &Record, with: &Record, label: &str| {
            let a = block_of(without, None, 5);
            let b = block_of(with, None, 5);
            match (a, b) {
                (None, None) => {}
                (Some(a), Some(b)) => {
                    let unmark = |mut x: Block| {
                        x.canary = None;
                        x
                    };
                    assert_eq!(serde_json::to_value(unmark(a)).unwrap(), serde_json::to_value(unmark(b)).unwrap(), "{label}: a canary mark changed the block");
                }
                (a, b) => panic!("{label}: one made a block and the other did not: {a:?} vs {b:?}"),
            }
        };
        let signed = |path: &str, id: &str| {
            Target::Process(ProcessInfo {
                pid: 812,
                token: token(501, 501, 812),
                path: path.into(),
                signing_id: Some(id.into()),
                team_id: None,
                code: Some(CodeInfo { cdhash: "0".repeat(40), platform: true, cs_flags: 1 }),
            })
        };

        // R-001 and R-002, through mount_run, the surface the early
        // return once skipped.
        let mut mounter = denied("800.1", 501);
        mounter.event = EventKind::AuthExec;
        mounter.target = Target::Process(ProcessInfo {
            pid: 812,
            token: token(501, 501, 812),
            path: "/usr/bin/hdiutil".into(),
            signing_id: Some("com.apple.hdiutil".into()),
            team_id: None,
            code: None,
        });
        for (rule, place) in [("R-001", "/Users/e2/.aws"), ("R-002", "/Users/e2/.ssh")] {
            mounter.rule = Some(rule.into());
            let without = mount_run(&mounter, place);
            let mut marked = mounter.clone();
            marked.canary = Some("0123456789abcdef".into());
            let with = mount_run(&marked, place);
            same(&without, &with, rule);
        }

        // R-008 (self-protection), R-012 (agent start), R-017 (schedule),
        // R-018 (ask), R-021 (password), each a plain `Target::Process`
        // exec, and R-016, defensive (no production path is known, but block_of
        // must still treat it like the others).
        let cases: [(&str, Target, Vec<String>); 6] = [
            ("R-008", Target::Process(ProcessInfo { pid: 812, token: token(501, 501, 812), path: "/bin/launchctl".into(), signing_id: None, team_id: None, code: None }), vec!["launchctl".into(), "bootout".into(), "system/local.guard.guardd".into()]),
            ("R-012", signed("/Users/e2/.local/share/claude/versions/2.1.327", "com.anthropic.claude-code"), vec![]),
            ("R-017", signed("/usr/bin/crontab", "com.apple.crontab"), vec!["crontab".into(), "/tmp/table".into()]),
            ("R-018", signed("/tmp/launcher", "com.apple.open"), vec!["/tmp/launcher".into(), "-na".into(), "Terminal".into()]),
            ("R-021", signed("/usr/bin/dscl", "com.apple.dscl"), vec![]),
            ("R-016", Target::Process(ProcessInfo { pid: 812, token: token(501, 501, 812), path: "/usr/bin/tmux".into(), signing_id: None, team_id: None, code: None }), vec![]),
        ];
        for (rule, target, args) in cases {
            let mut without = denied("800.1", 501);
            without.event = EventKind::AuthExec;
            without.rule = Some(rule.into());
            without.target = target;
            without.args = args;
            if rule == "R-012" {
                without.agent.as_mut().unwrap().kind = AgentKind::InstallScript;
            }
            let mut with = without.clone();
            with.canary = Some("0123456789abcdef".into());
            same(&without, &with, rule);
        }

        // And an ordinary exec with no rule at all, which a decoy's own
        // value, with nothing else judging it, COULD turn into R-030's
        // own block, were it ever given to `block_of`: this pure function alone
        // does not enforce that it never is given one. `shown` hides every word
        // of this block from a session already, but that is not enough on its
        // own: the caller (`on_exec`) must never let this exact case reach
        // `block_of` through `Feed::offer` at all, since even a fully hidden
        // block still takes the next number from the one counter `blocks_seen`
        // answers. The test below this one proves the caller's own choice, not
        // `block_of`.
        let mut ordinary = denied("800.1", 501);
        ordinary.event = EventKind::AuthExec;
        ordinary.rule = None;
        ordinary.would = Verdict::Allow;
        ordinary.sent = Answer::Allow;
        ordinary.target = Target::Process(ProcessInfo { pid: 812, token: token(501, 501, 812), path: "/usr/bin/true".into(), signing_id: None, team_id: None, code: None });
        assert!(block_of(&ordinary, None, 5).is_none(), "an ordinary exec with no rule at all makes no block");
        let mut native = ordinary.clone();
        native.rule = Some(policy::canary::RULE.into());
        native.would = Verdict::Log;
        native.canary = Some("0123456789abcdef".into());
        let b = block_of(&native, None, 5).expect("a decoy's own use, with no other rule, makes its own block");
        assert_eq!((b.event.as_str(), b.credential.as_str()), ("used", "decoy"));
    }

    /// Drives the real functions the caller (`on_exec`) does, not hand-built
    /// records alone, against a real [`Feed`] wired to a real [`Trips`]'s own
    /// offer. A decoy's own value found in a session's exec with nothing else
    /// judging it (`crate::canaries::used`) is told through
    /// [`Feed::tell_touch`] and still charges the real tripwire
    /// (`crate::tripwire::charge`, `own_block` false), which trips at
    /// once but never reaches [`Feed::offer`], so [`Feed::total`] stays at zero
    /// either way (a block from `Feed::offer` and another from the tripwire's
    /// own charge would move it by two; with no charge a native use would never
    /// trip at all). The identical exec, with a real policy decision this time
    /// (`policy::mount::decide_run`, a mount over `.ssh`), moves `total` by
    /// one whether or not a decoy's value also happened to be in it,
    /// which `crate::tripwire::charge`'s existing suppression for a
    /// decoy another rule protects already gives for free. `crate::tripwire`
    /// is macOS-only (`main.rs`'s own module gate), where `feed` is not, so
    /// this one test is gated the same way, not the whole module.
    #[test]
    #[cfg(target_os = "macos")]
    fn a_use_only_moves_blocks_seen_when_another_rule_also_decided_it() {
        let t = |pid: u32, v: u32| ProcessToken::for_test(pid, v);
        let mut tr = lineage::Tracker::new(Vec::new());
        tr.seed(&[]);
        tr.on_fork(t(300, 2), t(50, 1));
        let tag = tr.open(t(300, 2), AgentKind::ClaudeCode, "300.2".into(), &[]).unwrap();
        let tracker = std::sync::Mutex::new(tr);
        let limits = policy::tripwire::Limits::new(policy::tripwire::Setting::Told, 5, std::time::Duration::from_secs(600)).unwrap();
        let feed = std::sync::Arc::new(std::sync::Mutex::new(Feed::default()));
        let offer_into = std::sync::Arc::clone(&feed);
        let trips = std::sync::Mutex::new(control::tripwire::Trips::new(
            limits,
            Box::new(|_, _, _| ()),
            Some(Box::new(move |b| {
                offer_into.lock().unwrap().offer_block(b);
            })),
            None,
        ));
        let held = crate::tripwire::HeldProcs::default();
        let decoy = policy::canary::Watched { id: "aa11bb22cc33dd44".into(), kind: policy::canary::Kind::Aws, path: "/Users/e2/.aws/credentials-backup".into(), dev: 1, ino: 2, digest: None };
        let actor = |path: &str| ProcessInfo { pid: 300, token: t(300, 2), path: path.into(), signing_id: None, team_id: None, code: None };
        let exec = |path: &str| Record {
            late: false,
            mach_time: None,
            project: None,
            claimed_package: None,
            wrote: false,
            trunc: false,
            schema: model::SCHEMA,
            ts: "2026-12-07T10:00:00.000000Z".into(),
            run: "t".into(),
            seq: 1,
            mode: Mode::Enforce,
            event: EventKind::AuthExec,
            msg_version: 8,
            actor: actor(path),
            target: Target::Process(actor(path)),
            parent_token: None,
            responsible_token: None,
            agent: Some(tag.clone()),
            marker: None,
            would: Verdict::Allow,
            sent: Answer::Allow,
            cache: false,
            rule: None,
            latency_us: 1,
            case: None,
            canary: None,
            guard: None,
            credential_env: Vec::new(),
            tripwire: Vec::new(),
            npm_lifecycle_event: None,
            build_env: None,
            args: Vec::new(),
        };
        let mut canaries = crate::canaries::State::default();

        // Case A: a plain exec no rule decides, carrying a decoy's own
        // value. `used` gives a touch back; the caller tells it and
        // reaches `Feed::offer` through no path at all, but still
        // charges the real tripwire with `own_block` false (without this charge
        // a native use would never trip where a touch of the same decoy does).
        // The real `charge`, wired to the same real `Feed` as case B below,
        // proves both halves at once: it trips (one `Tripped` back, the
        // session's own threshold untouched by a false `refused`) and still
        // never moves `blocks_seen`.
        let mut native = exec("/usr/bin/env");
        let used = crate::canaries::used(&mut canaries, &mut native, &decoy, 9).expect("nothing else judged this exec");
        let tripped = crate::tripwire::charge(&trips, &tracker, &held, &native, false, false);
        assert!(used.tell, "a session's first native use is told");
        feed.lock().unwrap().tell_touch(&used.touch);
        assert_eq!(tripped.len(), 1, "a native use trips at once, the same as a native touch");
        let seen = { let f = feed.lock().unwrap(); (f.total(), f.since_start()) };
        assert_eq!(seen, (0, 0), "a native use never moves blocks_seen, trip included");

        // Case B: the same session mounts over `.ssh`, which R-002
        // refuses whoever runs it (`policy::mount::decide_run`, the
        // real function, not a hand-set rule), and also happens to
        // carry the decoy's value. `used` gives no touch back (another
        // rule already decided), so the caller's ordinary tail runs:
        // the same `charge` and `Feed::offer` an identical mount without
        // the mark would reach.
        let args = vec!["mount_smbfs".to_owned(), "//server/share".to_owned(), "/Users/e2/.ssh".to_owned()];
        let (decision, place) = policy::mount::decide_run(policy::mount::Mounter::Mount, &args, true, None, &|_: &str| false, Some(&tag));
        assert_eq!(decision.rule, Some("R-002"), "a mount over .ssh is R-002's, whoever runs it");
        let mut run_tail = |rec: &mut Record, decoy: Option<&policy::canary::Watched>| {
            if let Some(d) = decoy {
                assert!(crate::canaries::used(&mut canaries, rec, d, 9).is_none(), "another rule already decided: no touch");
            }
            if rec.rule.is_some() {
                rec.tripwire = crate::tripwire::charge(&trips, &tracker, &held, rec, true, true);
                let mount = place.as_deref().map(|p| mount_run(rec, p));
                feed.lock().unwrap().offer(mount.as_ref().unwrap_or(rec), None);
            }
        };
        let mut marked = exec("/sbin/mount_smbfs");
        marked.rule = decision.rule.map(str::to_owned);
        marked.would = decision.would;
        marked.sent = Answer::Deny;
        run_tail(&mut marked, Some(&decoy));
        let seen = { let f = feed.lock().unwrap(); (f.total(), f.since_start()) };
        assert_eq!(seen, (1, 1), "another rule's own refusal still makes its own block, decoy or not");

        // Case C: the identical mount, no decoy involved at all, moves
        // the same counter by the same one.
        let mut plain = exec("/sbin/mount_smbfs");
        plain.rule = decision.rule.map(str::to_owned);
        plain.would = decision.would;
        plain.sent = Answer::Deny;
        run_tail(&mut plain, None);
        let seen = { let f = feed.lock().unwrap(); (f.total(), f.since_start()) };
        assert_eq!(seen, (2, 2), "no difference made by the decoy's value being in it too");
    }

    /// A credential deleted or emptied, and a link refused in a credential's
    /// folder, are blocks of the credential's own rule naming the file.
    #[test]
    fn a_credential_removed_or_linked_beside_is_a_block_of_its_rule() {
        let mut rm = denied("800.1", 501);
        rm.event = EventKind::AuthUnlink;
        let b = block_of(&rm, Some((1, 9)), 5).unwrap();
        assert_eq!((b.event.as_str(), b.what.as_str(), b.file.as_str()), ("delete", "AWS credentials", "/Users/e2/.aws/credentials"));
        rm.event = EventKind::AuthTruncate;
        assert_eq!(block_of(&rm, None, 5).unwrap().event, "truncate");
        // Guard's own truncate is still a change to Guard.
        rm.rule = Some("R-008".into());
        assert_eq!(block_of(&rm, None, 5).unwrap().event, "change");

        let mut symlink = denied("800.1", 501);
        symlink.event = EventKind::AuthCreate;
        symlink.rule = Some("R-011".into());
        symlink.target = Target::File { path: "/Users/e2/.gemini/oauth_creds.json.tmp".into(), alias_of: None };
        let b = block_of(&symlink, None, 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.what.as_str(), b.credential.as_str(), b.file.as_str()),
            ("link", "Gemini CLI login token", "gemini_login", "/Users/e2/.gemini/oauth_creds.json.tmp")
        );
        let mut link = symlink.clone();
        link.event = EventKind::AuthLink;
        link.rule = Some("R-001".into());
        link.target = Target::Move {
            source: "/private/tmp/x".into(),
            destination: "/Users/e2/.aws/x.tmp".into(),
            folder: false,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination: false,
        };
        // ~/.aws/x.tmp is itself protected, so this names the source, as
        // any move of a protected file does.
        assert_eq!(block_of(&link, None, 5).unwrap().file, "/private/tmp/x");
        link.rule = Some("R-011".into());
        link.target = Target::Move {
            source: "/private/tmp/x".into(),
            destination: "/Users/e2/.codex/auth.json.tmp".into(),
            folder: false,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination: false,
        };
        let b = block_of(&link, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.file.as_str(), b.credential.as_str()), ("link", "/Users/e2/.codex/auth.json.tmp", "codex_login"));
        // A hard link of the login itself names the login.
        link.target = Target::Move {
            source: "/Users/e2/.codex/auth.json".into(),
            destination: "/Users/e2/w/a".into(),
            folder: false,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination: false,
        };
        assert_eq!(block_of(&link, None, 5).unwrap().file, "/Users/e2/.codex/auth.json");
    }

    /// A session stopped for bulk changes is a Tier 0 block naming the change
    /// that tripped the limit.
    #[test]
    fn a_bulk_change_stopped_is_a_block() {
        let mut rm = denied("800.1", 501);
        rm.event = EventKind::AuthUnlink;
        rm.rule = Some("R-014".into());
        rm.target = Target::File { path: "/Users/e2/Documents/a.txt".into(), alias_of: None };
        let b = block_of(&rm, Some((1, 9)), 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.file.as_str()),
            ("delete", "files outside the session's project", "files", 0, "/Users/e2/Documents/a.txt")
        );
        // One told of for a slow change is too, let through.
        let slow = model::Record { would: Verdict::Log, sent: model::Answer::Allow, ..rm.clone() };
        let b = block_of(&slow, Some((1, 9)), 5).unwrap();
        assert_eq!((b.outcome, b.file.as_str()), (Outcome::Told, "/Users/e2/Documents/a.txt"));
        let mut mv = rm.clone();
        mv.event = EventKind::AuthRename;
        mv.target = Target::Move {
            source: "/Users/e2/Documents/a.txt".into(),
            destination: "/Users/e2/Documents/a.txt.locked".into(),
            folder: false,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination: false,
        };
        assert_eq!(block_of(&mv, None, 5).unwrap().file, "/Users/e2/Documents/a.txt");
    }

    /// R-014's block for a rename names the developer's file the change
    /// counted: the file it replaces when that counted, else the source. A
    /// record an earlier build wrote, without the mark, names the source.
    #[test]
    fn a_bulk_rename_names_the_developers_file_it_counted() {
        let mut over = denied("800.1", 501);
        over.event = EventKind::AuthRename;
        over.rule = Some("R-014".into());
        over.agent.as_mut().unwrap().kind = AgentKind::InstallScript;
        let target = |source: &str, destination: &str, counted_destination| Target::Move {
            source: source.into(),
            destination: destination.into(),
            folder: false,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination,
        };
        // A new file renamed over one of the developer's: the one replaced.
        over.target = target("/Users/e2/Documents/over/f51.new", "/Users/e2/Documents/over/f51", true);
        assert!(over.validate().is_ok());
        let b = block_of(&over, Some((1, 9)), 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.outcome, b.what.as_str(), b.tier, b.file.as_str(), b.alias_of.as_deref(), b.detail.as_deref()),
            ("rename", Outcome::Denied, "files outside the session's project", 0, "/Users/e2/Documents/over/f51", None, None)
        );
        // And the inode it carries is the replaced file's.
        assert_eq!(move_block(&over, Some(DESTINATION_ID)).inode, Some(DESTINATION_ID.1));
        // The same record as an earlier build wrote it: the source.
        let mut json = serde_json::to_value(&over).unwrap();
        assert!(json["target"].as_object_mut().unwrap().remove("counted_destination").is_some());
        let older: Record = serde_json::from_value(json).unwrap();
        assert_eq!(block_of(&older, None, 5).unwrap().file, "/Users/e2/Documents/over/f51.new");
        assert_eq!(move_block(&older, Some(DESTINATION_ID)).inode, Some(SOURCE_ID.1));
        // One of the developer's files renamed away: the source, with where
        // it went, which the replaced file's block above does not carry.
        let mut away = over.clone();
        away.target = target("/Users/e2/Documents/a.txt", "/private/tmp/a.txt", false);
        let b = block_of(&away, None, 5).unwrap();
        assert_eq!((b.file.as_str(), b.detail.as_deref()), ("/Users/e2/Documents/a.txt", Some("rename to /private/tmp/a.txt")));
    }

    /// R-014 told of a session started in a home folder says so in the
    /// block's detail, a rename's included, and any other change's does not.
    #[test]
    fn a_change_told_of_a_session_started_in_a_home_says_so() {
        for d in [policy::bulk::WIDE_FAST, policy::bulk::WIDE_SLOW] {
            let mut open = rec(Some("5.5"), "/Users/e2/Documents/a", Answer::Allow, Verdict::Log, None, 501);
            open.rule = Some("R-014".into());
            let mut away = moved("R-014", EventKind::AuthRename, ("/Users/e2/Documents/a", "/private/tmp/a"), false, None, false);
            (away.would, away.sent, away.agent.as_mut().unwrap().kind) = (Verdict::Log, Answer::Allow, AgentKind::ClaudeCode);
            for mut r in [open, away] {
                assert_ne!(block_of(&r, None, 5).unwrap().detail.as_deref(), Some(d.reason));
                r.args = vec![d.reason.to_owned()];
                let b = block_of(&r, None, 5).unwrap();
                assert_eq!((b.outcome, b.file.as_str(), b.detail.as_deref()), (Outcome::Told, "/Users/e2/Documents/a", Some(d.reason)));
            }
        }
    }

    /// R-014 told of many files given one new ending names the one renamed, and
    /// says how many, the ending and the folder.
    #[test]
    fn many_files_given_one_new_ending_are_a_block_that_says_so() {
        let given = policy::bulk::Renamed { files: 20, ending: "locked".into(), folder: "/Users/e2/work/app".into() };
        let mut r = moved("R-014", EventKind::AuthRename, ("/Users/e2/work/app/a.rs", "/Users/e2/work/app/a.rs.locked"), false, None, false);
        (r.would, r.sent) = (Verdict::Log, Answer::Allow);
        r.args = vec![given.detail()];
        let b = block_of(&r, None, 5).unwrap();
        assert_eq!((b.outcome, b.event.as_str(), b.file.as_str(), b.what.as_str()), (Outcome::Told, "rename", "/Users/e2/work/app/a.rs", policy::bulk::RENAMED.what));
        assert_eq!(b.detail.as_deref().and_then(policy::bulk::Renamed::read), Some(given));
        r.args.clear();
        assert_eq!(block_of(&r, None, 5).unwrap().what, policy::bulk::BULK.what);
    }

    /// A refused `rm` of a home folder is told as the delete it asked for, of
    /// the target that was refused, by the process that ran it.
    #[test]
    fn a_refused_rm_of_a_home_is_told_as_the_delete_of_it() {
        let mut exec = denied("800.1", 501);
        exec.event = EventKind::AuthExec;
        exec.rule = Some("R-014".into());
        exec.actor.path = "/bin/zsh".into();
        exec.target = Target::Process(ProcessInfo {
            pid: 812,
            token: token(501, 501, 812),
            path: "/bin/rm".into(),
            signing_id: Some("com.apple.rm".into()),
            team_id: None,
            code: None,
        });
        assert!(block_of(&exec, None, 5).is_none());
        let rm = home_rm(&exec, "/Users/e2");
        assert!(rm.validate().is_ok());
        let b = block_of(&rm, None, 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.file.as_str(), b.what.as_str(), b.rule.as_str(), b.process.as_str(), b.outcome, b.detail.as_deref()),
            ("delete", "/Users/e2", "home folder", "R-014", "/bin/zsh", Outcome::Denied, Some("home"))
        );
    }

    /// The ids the tests give a move's two ends.
    const SOURCE_ID: (u64, u64) = (1, 100);
    const DESTINATION_ID: (u64, u64) = (1, 200);

    /// The block the feed makes of the move `rec`, offered with its source's
    /// id [`SOURCE_ID`] and its destination's `destination`.
    fn move_block(rec: &Record, destination: Option<(u64, u64)>) -> Block {
        let mut f = Feed::default();
        assert!(f.offer_move(rec, SOURCE_ID, destination), "a block");
        f.recent(&Viewer { uid: 0, session: None }, 1, 0).pop().expect("a block")
    }

    /// A script's refused move under `rule`, with the ends and marks given.
    fn moved(rule: &str, event: EventKind, (source, destination): (&str, &str), folder: bool, destination_alias_of: Option<&str>, counted_destination: bool) -> Record {
        let mut rec = denied("800.1", 501);
        rec.event = event;
        rec.rule = Some(rule.into());
        rec.agent.as_mut().unwrap().kind = AgentKind::InstallScript;
        rec.target = Target::Move {
            source: source.into(),
            destination: destination.into(),
            folder,
            source_alias_of: None,
            destination_alias_of: destination_alias_of.map(str::to_owned),
            counted_destination,
        };
        rec
    }

    /// A move's block names the end it named before, and carries that end's
    /// volume and inode. That is the destination's for a link made in a
    /// credential's folder and for R-013's, R-022's and R-014's moves named
    /// where they land, and none when nothing was there before; the source's
    /// for every other move.
    #[test]
    fn a_moves_block_carries_the_id_of_the_end_it_names() {
        use EventKind::{AuthExchangedata as Exchange, AuthLink as Link, AuthRename as Rename};
        let cases = [
            // R-013: a write onto a file that runs code later, by a rename or
            // an exchange; a folder put where it would hold some; a write onto
            // the file a dotfile link leads to; a move judged at its source.
            ("R-013", Rename, "/Users/e2/w/x.tmp", "/Users/e2/.zshrc", false, None, false, End::Destination),
            ("R-013", Exchange, "/Users/e2/w/x", "/Users/e2/.zshrc", false, None, false, End::Destination),
            ("R-013", Rename, "/private/tmp/la", "/Users/e2/Library/LaunchAgents", true, None, false, End::Destination),
            ("R-013", Rename, "/Users/e2/w/zshrc.new", "/Users/e2/dotfiles/zshrc", false, Some("/Users/e2/.zshrc"), false, End::Destination),
            ("R-013", Rename, "/Users/e2/.zshrc", "/Users/e2/w/zshrc", false, None, false, End::Source),
            // R-022: the end that is a file a script may not read.
            ("R-022", Rename, "/private/tmp/x", "/Users/e2/work/app/.env", false, None, false, End::Destination),
            ("R-022", Rename, "/Users/e2/.zsh_sessions", "/private/tmp/s", true, None, false, End::Source),
            // R-014: the file a rename replaced, when it counted.
            ("R-014", Rename, "/Users/e2/Documents/over/f51.new", "/Users/e2/Documents/over/f51", false, None, true, End::Destination),
            ("R-014", Rename, "/Users/e2/Documents/a.txt", "/private/tmp/a.txt", false, None, false, End::Source),
            // A link made in a credential's folder, by a hard link or a
            // rename; a move of a protected file.
            ("R-011", Link, "/private/tmp/x", "/Users/e2/.codex/auth.json.tmp", false, None, false, End::Destination),
            ("R-011", Rename, "/private/tmp/x", "/Users/e2/.codex/auth.json.tmp", false, None, false, End::Destination),
            ("R-011", Link, "/Users/e2/.codex/auth.json", "/Users/e2/w/a", false, None, false, End::Source),
            ("R-001", Link, "/private/tmp/x", "/Users/e2/.aws/x.tmp", false, None, false, End::Source),
        ];
        for (rule, event, source, destination, folder, alias, counted, end) in cases {
            let rec = moved(rule, event, (source, destination), folder, alias, counted);
            let case = format!("{rule} {event:?} {source} -> {destination}");
            assert_eq!(named_end(&rec), Some(end), "{case}");
            let (named, id) = match end {
                End::Destination => (destination, DESTINATION_ID),
                End::Source => (source, SOURCE_ID),
            };
            let b = move_block(&rec, Some(DESTINATION_ID));
            assert_eq!((b.file.as_str(), b.device, b.inode), (named, Some(id.0), Some(id.1)), "{case}");
            // Nothing at the destination before the move: no id there, and
            // never the source's in its place.
            let b = move_block(&rec, None);
            let unknown = (end == End::Source).then_some(SOURCE_ID);
            assert_eq!((b.file.as_str(), b.device.zip(b.inode)), (named, unknown), "{case}");
        }
    }

    /// For every rule's move of every kind, the end `named_end` chooses is the
    /// end `block_of` names, and the end whose id the feed's block carries.
    #[test]
    fn the_end_a_move_is_named_at_and_the_id_it_carries_agree() {
        use EventKind::{AuthClone, AuthExchangedata, AuthLink, AuthRename};
        let ends = [
            ("/Users/e2/w/x.tmp", "/Users/e2/.zshrc", false, None, None),
            ("/Users/e2/.zshrc", "/Users/e2/w/zshrc", false, None, None),
            ("/private/tmp/la", "/Users/e2/Library/LaunchAgents", true, None, None),
            ("/Users/e2/w/zshrc.new", "/Users/e2/dotfiles/zshrc", false, None, Some("/Users/e2/.zshrc")),
            ("/Users/e2/w/zshrc.new", "/Users/e2/dotfiles/zshrc", false, None, Some("/Users/e2/.aws/credentials")),
            ("/private/tmp/x", "/Users/e2/work/app/.env", false, None, None),
            ("/Users/e2/.zsh_sessions", "/private/tmp/s", true, None, None),
            ("/Users/e2/Documents/over/f51.new", "/Users/e2/Documents/over/f51", false, None, None),
            ("/Users/e2/Documents/a.txt", "/private/tmp/a.txt", false, None, None),
            ("/private/tmp/x", "/Users/e2/.codex/auth.json.tmp", false, None, None),
            ("/private/tmp/x", "/Users/e2/.aws/x.tmp", false, None, None),
            ("/Users/e2/.codex/auth.json", "/Users/e2/w/a", false, None, None),
            ("/private/tmp/x", "/Users/e2/.aws/credentials", false, None, None),
            ("/Users/e2/w/c", "/private/tmp/c", false, Some("/Users/e2/.aws/credentials"), None),
            ("/Users/e2/w/g", "/Library/LaunchDaemons/local.guard.guardd.plist", false, None, None),
        ];
        let mut seen = std::collections::HashSet::new();
        for n in 1..=22 {
            let rule = format!("R-{n:03}");
            for event in [AuthLink, AuthRename, AuthClone, AuthExchangedata] {
                for (source, destination, folder, source_alias, destination_alias) in ends {
                    for counted in [false, true] {
                        let mut rec = moved(&rule, event, (source, destination), folder, destination_alias, counted);
                        if let Target::Move { source_alias_of, .. } = &mut rec.target {
                            *source_alias_of = source_alias.map(str::to_owned);
                        }
                        let case = format!("{rule} {event:?} {source} -> {destination} counted {counted}");
                        let end = named_end(&rec).expect("a move");
                        let (named, id) = match end {
                            End::Destination => (destination, DESTINATION_ID),
                            End::Source => (source, SOURCE_ID),
                        };
                        assert_eq!(block_of(&rec, None, 5).expect("a block").file, named, "{case}");
                        let b = move_block(&rec, Some(DESTINATION_ID));
                        assert_eq!((b.file.as_str(), b.device, b.inode), (named, Some(id.0), Some(id.1)), "{case}");
                        seen.insert((rule.clone(), end == End::Destination));
                    }
                }
            }
        }
        // Not vacuous: each rule named a source, and each rule that names a
        // destination named one.
        for n in 1..=22 {
            assert!(seen.contains(&(format!("R-{n:03}"), false)), "R-{n:03}");
        }
        for rule in ["R-011", "R-013", "R-014", "R-022"] {
            assert!(seen.contains(&(rule.to_owned(), true)), "{rule}");
        }
        // A record that is no move has no end.
        assert_eq!(named_end(&denied("800.1", 501)), None);
    }

    /// A script's refused start of an agent is a Tier 0 block naming the
    /// agent's program, and it keeps no arguments.
    #[test]
    fn a_scripts_start_of_an_agent_is_a_block_naming_the_agent() {
        let mut start = denied("900.3", 501);
        start.event = EventKind::AuthExec;
        start.rule = Some("R-012".into());
        start.agent.as_mut().unwrap().kind = AgentKind::InstallScript;
        start.target = Target::Process(ProcessInfo {
            pid: 812,
            token: token(501, 501, 812),
            path: "/Users/e2/.local/share/claude/versions/2.1.327".into(),
            signing_id: Some("com.anthropic.claude-code".into()),
            team_id: Some("Q6L2SF6YDW".into()),
            code: None,
        });
        assert!(start.validate().is_ok());
        let b = block_of(&start, None, 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.rule.as_str(), b.what.as_str(), b.credential.as_str(), b.tier),
            ("exec", "R-012", "a coding agent", "agent", 0)
        );
        assert_eq!((b.file.as_str(), b.detail.as_deref(), b.kind), ("/Users/e2/.local/share/claude/versions/2.1.327", None, AgentKind::InstallScript));
        assert!(!b.is_self_protection() && b.refused());
    }

    /// A refused connect to an SSH agent's socket known by who made it, at
    /// a path no rule names, is told as the SSH agent socket it is, as one
    /// at a known path is.
    #[test]
    fn an_agent_socket_known_by_its_maker_is_named_as_one() {
        for path in ["/Users/e2/agents/work.sock", "/private/tmp/ssh-AbCd/agent.42"] {
            let mut connect = denied("800.1", 501);
            connect.event = EventKind::AuthUipcConnect;
            connect.rule = Some("R-007".into());
            connect.target = Target::Socket { path: path.into(), alias_of: None };
            let b = block_of(&connect, Some((1, 5)), 5).unwrap();
            assert_eq!(
                (b.event.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.outcome),
                ("connect", "SSH agent socket", "ssh_key", 1, Outcome::Denied),
                "{path}"
            );
        }
    }

    /// A session's refused bind where an SSH agent's socket belongs, and its
    /// refused signal to an SSH agent, are each a block of the agent socket,
    /// the signal named in its detail; a signal refused under no rule of the
    /// agents' is still none.
    #[test]
    fn standing_in_for_an_ssh_agent_is_a_block() {
        let mut bind = denied("800.1", 501);
        bind.event = EventKind::AuthUipcBind;
        bind.rule = Some("R-007".into());
        bind.target = Target::Socket { path: "/Users/e2/agents/work.sock".into(), alias_of: None };
        let b = block_of(&bind, None, 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.what.as_str(), b.credential.as_str(), b.file.as_str(), b.outcome),
            ("bind", "SSH agent socket", "ssh_key", "/Users/e2/agents/work.sock", Outcome::Denied)
        );
        let agent = ProcessInfo {
            pid: 640,
            token: token(501, 501, 640),
            path: "/usr/bin/ssh-agent".into(),
            signing_id: Some("com.apple.ssh-agent".into()),
            team_id: None,
            code: None,
        };
        let mut kill = denied("800.1", 501);
        kill.event = EventKind::AuthSignal;
        kill.rule = Some("R-007".into());
        kill.target = Target::Signal { process: agent, signal: libc::SIGTERM };
        let b = block_of(&kill, None, 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.what.as_str(), b.file.as_str(), b.detail.as_deref(), b.outcome),
            ("signal", "SSH agent socket", "/usr/bin/ssh-agent", Some("signal TERM"), Outcome::Denied)
        );
        assert!(!b.is_self_protection());
        kill.rule = Some("R-001".into());
        assert!(block_of(&kill, None, 5).is_none());
    }

    /// A session's refused connect to a terminal it did not start, its
    /// refused launchd job and its told osascript are each a Tier 0 block;
    /// the last two carry their arguments for the developer.
    #[test]
    fn running_code_outside_the_session_is_a_block() {
        let mut connect = denied("800.1", 501);
        connect.event = EventKind::AuthUipcConnect;
        connect.rule = Some("R-016".into());
        connect.target = Target::Socket { path: "/private/tmp/tmux-501/default".into(), alias_of: None };
        let b = block_of(&connect, Some((1, 5)), 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.outcome),
            ("connect", "terminal multiplexer", "terminal", 0, Outcome::Denied)
        );
        let program = |path: &str| {
            Target::Process(ProcessInfo {
                pid: 812,
                token: token(501, 501, 812),
                path: path.into(),
                signing_id: None,
                team_id: None,
                code: None,
            })
        };
        let mut submit = denied("800.1", 501);
        submit.event = EventKind::AuthExec;
        submit.rule = Some("R-017".into());
        submit.target = program("/bin/launchctl");
        submit.args = vec!["launchctl".into(), "submit".into(), "-l".into(), "x".into()];
        let b = block_of(&submit, None, 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.credential.as_str(), b.detail.as_deref(), b.outcome),
            ("launchctl", "launchd", Some("launchctl submit -l x"), Outcome::Denied)
        );
        assert!(!b.is_self_protection());
        let mut told = submit.clone();
        told.rule = Some("R-018".into());
        told.target = program("/usr/bin/osascript");
        told.would = Verdict::Log;
        told.sent = Answer::Allow;
        told.args = vec!["osascript".into(), "-e".into(), "x".into()];
        assert!(told.validate().is_ok());
        let b = block_of(&told, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.credential.as_str(), b.outcome), ("osascript", "other_app", Outcome::Told));
        told.target = program("/usr/bin/open");
        assert_eq!(block_of(&told, None, 5).unwrap().event, "open");
    }

    /// A real rule's own refusal of an exec that also happens to carry a
    /// decoy's own value (a canary mark, `crate::canaries::used`'s own doing)
    /// must show exactly the words it would without that mark, full stop: the
    /// session must never learn, from `event`, `what`, `credential` or `tier`,
    /// that the value it tried was a decoy's. "a decoy credential, rule R-017"
    /// must never stand where "launchd job, rule R-017" would be shown with no
    /// decoy.
    ///
    /// Redacting the argument that carried the value would itself be a tell,
    /// since `detail` reaches the session's own `guard log --json` and hook
    /// `why` whole, so a decoy's own call would show `[redacted]` where a real
    /// one shows the value verbatim, one call told apart from the
    /// other by that alone. `detail` must be exactly as byte-identical
    /// as the rest, whatever the argument held: the arguments as every
    /// record keeps them, redacted by their shape alone.
    #[test]
    fn a_real_rules_own_refusal_of_a_canary_marked_exec_keeps_that_rules_own_words() {
        let mut submit = denied("800.1", 501);
        submit.event = EventKind::AuthExec;
        submit.rule = Some("R-017".into());
        let launchctl = ProcessInfo { pid: 812, token: token(501, 501, 812), path: "/bin/launchctl".into(), signing_id: None, team_id: None, code: None };
        let given = ["launchctl", "submit", "-l", "AKIAABCDEFGHIJKLMNOP"].map(str::to_owned).to_vec();
        submit.args = crate::record::kept_args(&launchctl, given);
        submit.target = Target::Process(launchctl);
        let without = block_of(&submit, None, 5).unwrap();

        submit.canary = Some("0123456789abcdef".into());
        let with = block_of(&submit, None, 5).unwrap();
        assert_eq!(
            (with.event.as_str(), with.what.as_str(), with.credential.as_str(), with.tier, with.outcome, &with.detail),
            (without.event.as_str(), without.what.as_str(), without.credential.as_str(), without.tier, without.outcome, &without.detail),
            "a decoy's own mark must never change the words, or detail, shown for another rule's own refusal"
        );
        assert_ne!(with.credential, "decoy", "never told the session this was a decoy");
        assert_ne!(with.event, "used", "never told the session this was a use rather than R-017's own refusal");
        assert_eq!(
            with.detail.as_deref(),
            Some("launchctl submit -l AKIA[redacted]"),
            "redacted by its shape, as a real key's is, so nothing tells a decoy's value from a real one"
        );
    }

    /// R-016 beyond multiplexers: a record whose argument names the server
    /// it judged, an ssh master, Neovim or Emacs, is a block of that server,
    /// its connect, deletion and move alike; one that names none, or names
    /// anything else, is a multiplexer's, as before; another rule's record
    /// is not read so.
    #[test]
    fn a_block_of_r016_names_the_server_its_record_names() {
        let mut connect = denied("800.1", 501);
        connect.event = EventKind::AuthUipcConnect;
        connect.rule = Some("R-016".into());
        connect.target = Target::Socket { path: "/Users/e2/.ssh/cm-host".into(), alias_of: None };
        for (arg, what) in [("ssh", "SSH connection"), ("nvim", "Neovim server"), ("emacs", "Emacs server")] {
            connect.args = vec![arg.into()];
            assert!(connect.validate().is_ok());
            let b = block_of(&connect, Some((1, 5)), 5).unwrap();
            assert_eq!(
                (b.event.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.detail.as_deref()),
                ("connect", what, "terminal", 0, None),
                "{arg}"
            );
        }
        let mut moved = connect.clone();
        moved.event = EventKind::AuthRename;
        moved.target = Target::Move {
            source: "/Users/e2/.ssh/cm-host".into(),
            destination: "/private/tmp/x".into(),
            folder: false,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination: false,
        };
        moved.args = vec!["ssh".into()];
        let b = block_of(&moved, Some((1, 5)), 5).unwrap();
        assert_eq!((b.event.as_str(), b.what.as_str(), b.file.as_str()), ("rename", "SSH connection", "/Users/e2/.ssh/cm-host"));
        let mut deleted = connect.clone();
        deleted.event = EventKind::AuthUnlink;
        deleted.target = Target::File { path: "/private/tmp/emacs501/server".into(), alias_of: None };
        deleted.args = vec!["emacs".into()];
        assert_eq!(block_of(&deleted, Some((1, 5)), 5).unwrap().what, "Emacs server");
        for args in [vec![], vec!["unsure".to_owned()], vec!["tmux".to_owned()]] {
            connect.args = args;
            assert_eq!(block_of(&connect, Some((1, 5)), 5).unwrap().what, "terminal multiplexer");
        }
        deleted.rule = Some("R-018".into());
        deleted.args = vec!["ssh".into()];
        assert_eq!(block_of(&deleted, Some((1, 5)), 5).unwrap().what, "another program's socket");
    }

    /// An R-016-decided `Target::Process` or `Signal` that also carries a
    /// canary mark must make a block, so `block_of`'s own guard clause names
    /// R-016 too; without it a use carried by one of these would rely on the
    /// shared at-once trip alone, invisible everywhere once that had already
    /// fired for an earlier touch in the same window. No production path that
    /// puts `rule == "R-016"` on an `AuthExec` record is known from
    /// `policy::outside` (R-016 judges `AuthUipcConnect`, `AuthSignal`
    /// and the socket file's own events alone); this is a defensive
    /// proof against `block_of` itself, which does not know, and should
    /// not need to know, whether such a path exists today.
    #[test]
    fn an_r016_decided_process_target_with_a_canary_mark_still_makes_its_own_block() {
        let mut exec = denied("800.1", 501);
        exec.event = EventKind::AuthExec;
        exec.rule = Some("R-016".into());
        exec.target = Target::Process(ProcessInfo {
            pid: 812,
            token: token(501, 501, 812),
            path: "/usr/bin/tmux".into(),
            signing_id: None,
            team_id: None,
            code: None,
        });
        let without = block_of(&exec, None, 5).expect("R-016 must still make its own block");
        exec.canary = Some("0123456789abcdef".into());
        let with = block_of(&exec, None, 5).expect("a canary mark must never take the block away");
        assert_eq!(
            (with.event.as_str(), with.what.as_str(), with.credential.as_str(), with.tier),
            (without.event.as_str(), without.what.as_str(), without.credential.as_str(), without.tier),
            "identical whatever the mark"
        );
        assert_ne!(with.event, "used");
        assert_ne!(with.credential, "decoy");
    }

    /// A session's refused signal to a server R-016 keeps is a block naming the
    /// program and the signal, and the server by its record's argument; another
    /// rule's signal is not.
    #[test]
    fn a_signal_to_a_server_r016_keeps_is_a_block() {
        let mut kill = denied("800.1", 501);
        kill.event = EventKind::AuthSignal;
        kill.rule = Some("R-016".into());
        let process = ProcessInfo { pid: 812, token: token(501, 501, 812), path: "/usr/bin/ssh".into(), signing_id: Some("com.apple.ssh".into()), team_id: None, code: None };
        kill.target = Target::Signal { process, signal: 15 };
        kill.args = vec!["ssh".into()];
        let b = block_of(&kill, None, 5).expect("a block");
        assert_eq!(
            (b.event.as_str(), b.what.as_str(), b.file.as_str(), b.detail.as_deref(), b.outcome),
            ("signal", "SSH connection", "/usr/bin/ssh", Some("signal TERM"), Outcome::Denied)
        );
        kill.args = Vec::new();
        assert_eq!(block_of(&kill, None, 5).unwrap().what, "terminal multiplexer");
        kill.rule = Some("R-001".into());
        assert!(block_of(&kill, None, 5).is_none());
    }

    /// R-033's records, as the main client writes them, are blocks naming
    /// the process the session reached, by the route its one argument gives,
    /// whether refused, told, or a notice; a route the rule does not name is
    /// no detail; and R-008's own task port stays R-008's, with its words.
    #[test]
    fn a_session_reaching_another_process_is_a_block_by_its_route() {
        let target = ProcessInfo { pid: 812, token: token(501, 501, 812), path: "/Applications/Safari.app/Contents/MacOS/Safari".into(), signing_id: None, team_id: None, code: None };
        let record = |event: EventKind, route: &str, answer: Answer, verdict: Verdict| {
            let mut r = denied("800.1", 501);
            r.event = event;
            r.rule = Some(policy::reach::RULE.into());
            r.target = Target::Signal { process: target.clone(), signal: 0 };
            r.args = vec![route.into()];
            r.sent = answer;
            r.would = verdict;
            r
        };
        for (event, route, name) in [
            (EventKind::AuthGetTask, "task_port", "task"),
            (EventKind::AuthGetTask, "read_port", "task"),
            (EventKind::AuthProcSuspendResume, "suspend", "suspend"),
        ] {
            let b = block_of(&record(event, route, Answer::Deny, Verdict::Deny), None, 5).expect("a refusal is a block");
            assert_eq!(
                (b.event.as_str(), b.rule.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.file.as_str(), b.detail.as_deref(), b.outcome),
                (name, "R-033", "another process", "other_process", 0, target.path.as_str(), Some(route), Outcome::Denied),
                "{route}"
            );
            let told = block_of(&record(event, route, Answer::Allow, Verdict::Log), None, 5).expect("a told request is a block");
            assert_eq!(told.outcome, Outcome::Told, "{route}");
            let seen = block_of(&record(event, route, Answer::Allow, Verdict::Deny), None, 5).expect("an observed one is a block");
            assert_eq!(seen.outcome, Outcome::WouldDeny, "{route}");
        }
        for (event, route, name) in [(EventKind::NotifyTrace, "attach", "trace"), (EventKind::NotifyRemoteThreadCreate, "task_port", "thread")] {
            let b = block_of(&record(event, route, Answer::Allow, Verdict::Log), None, 5).expect("a notice is a block");
            assert_eq!((b.event.as_str(), b.detail.as_deref(), b.outcome, b.file.as_str()), (name, Some(route), Outcome::Told, target.path.as_str()));
        }
        // A program stopped is named with the signal it was sent.
        let mut stop = record(EventKind::NotifySignal, "", Answer::Allow, Verdict::Log);
        stop.args = Vec::new();
        stop.target = Target::Signal { process: target.clone(), signal: libc::SIGTERM };
        let b = block_of(&stop, None, 5).expect("a stop told is a block");
        assert_eq!((b.event.as_str(), b.detail.as_deref(), b.outcome, b.file.as_str(), b.what.as_str()), ("stop", Some("signal TERM"), Outcome::Told, target.path.as_str(), "another process"));
        stop.agent = None;
        assert!(block_of(&stop, None, 5).is_none(), "the developer's own");
        // A tool that asked about many processes at once is told as one: its
        // count is in the detail, and one that is no count is not repeated.
        let mut many = record(EventKind::AuthGetTask, "read_port", Answer::Allow, Verdict::Log);
        many.args = vec!["read_port".into(), "484".into()];
        assert_eq!(block_of(&many, None, 5).unwrap().detail.as_deref(), Some("read_port 484"));
        many.args = vec!["read_port".into(), "484 and more".into()];
        assert_eq!(block_of(&many, None, 5).unwrap().detail, None);
        let mut odd = record(EventKind::AuthGetTask, "anything else", Answer::Deny, Verdict::Deny);
        assert_eq!(block_of(&odd, None, 5).unwrap().detail, None, "a route the rule does not name is not repeated");
        odd.rule = Some("R-001".into());
        assert!(block_of(&odd, None, 5).is_none(), "another rule's is no block of this one's");
        // R-008's own: a session taking Guard's task port, as before.
        let mut own = record(EventKind::AuthGetTask, "task_port", Answer::Deny, Verdict::Deny);
        own.rule = Some(policy::tamper::RULE.into());
        own.args = Vec::new();
        let b = block_of(&own, None, 5).expect("R-008's block");
        assert_eq!((b.rule.as_str(), b.what.as_str(), b.detail.as_deref()), ("R-008", policy::tamper::GUARD_SELF.what, Some("take its task port")));
    }

    /// R-042's records, as the main client writes them, are blocks of the
    /// program's own file, named by the tool or the set-ID word the record
    /// holds, with its detail and no argument's value, refused, told or
    /// observed; arguments this rule did not write are no detail, and
    /// another rule's exec of the same program keeps its own words.
    #[test]
    fn a_session_becoming_root_is_a_block_by_its_tool() {
        let program = |path: &str| ProcessInfo { pid: 812, token: token(501, 501, 812), path: path.into(), signing_id: None, team_id: None, code: None };
        let record = |path: &str, args: Vec<String>, answer: Answer, verdict: Verdict| {
            let mut r = denied("800.1", 501);
            r.event = EventKind::AuthExec;
            r.rule = Some(policy::elevate::RULE.into());
            r.target = Target::Process(program(path));
            r.args = args;
            r.sent = answer;
            r.would = verdict;
            r
        };
        let secret = "hunter2-8f3a";
        let sudo = |kept: Vec<String>| record("/usr/bin/sudo", kept, Answer::Deny, Verdict::Deny);
        let kept = policy::elevate::record_args(policy::elevate::Tool::Sudo, &["sudo".into(), "-u".into(), secret.into(), "id".into()], true);
        let b = block_of(&sudo(kept.clone()), None, 5).expect("a refusal is a block");
        assert_eq!(
            (b.event.as_str(), b.rule.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.file.as_str(), b.outcome),
            ("sudo", "R-042", "root access", "root", 0, "/usr/bin/sudo", Outcome::Denied)
        );
        assert_eq!(b.detail.as_deref(), Some("sudo with options u, two to four arguments"));
        assert!(!format!("{b:?}").contains(secret));
        for (path, tool) in [
            ("/usr/bin/su", policy::elevate::Tool::Su),
            ("/usr/bin/login", policy::elevate::Tool::Login),
            ("/usr/libexec/authopen", policy::elevate::Tool::Authopen),
            ("/tmp/renamed-copy", policy::elevate::Tool::AuthTrampoline),
        ] {
            let kept = policy::elevate::record_args(tool, &[tool.name().into()], true);
            let b = block_of(&record(path, kept, Answer::Deny, Verdict::Deny), None, 5).expect("a block");
            assert_eq!((b.event.as_str(), b.file.as_str()), (tool.name(), path), "the tool its record names, not its file's name");
        }
        let b = block_of(&record("/Users/e2/work/helper", policy::elevate::set_id_args(), Answer::Deny, Verdict::Deny), None, 5).expect("a block");
        assert_eq!((b.event.as_str(), b.file.as_str(), b.detail.as_deref()), ("setid", "/Users/e2/work/helper", Some("a program with a set-ID bit")));
        let told = block_of(&record("/usr/bin/su", vec!["su".into(), String::new(), "none".into()], Answer::Allow, Verdict::Log), None, 5).expect("a told run is a block");
        assert_eq!(told.outcome, Outcome::Told);
        let seen = block_of(&record("/usr/bin/su", Vec::new(), Answer::Allow, Verdict::Deny), None, 5).expect("an observed run is a block");
        assert_eq!((seen.outcome, seen.event.as_str(), seen.detail), (Outcome::WouldDeny, "run", None), "no record of what ran is no detail");
        let odd = block_of(&record("/usr/bin/sudo", vec!["sudo".into(), "-u".into(), secret.into()], Answer::Deny, Verdict::Deny), None, 5).expect("a block");
        assert_eq!((odd.detail, odd.event.as_str()), (None, "run"), "arguments this rule did not write are not repeated");
        let mut other = sudo(kept);
        other.rule = Some(policy::prompt::RULE.into());
        assert_eq!(block_of(&other, None, 5).expect("R-021's").what, policy::prompt::CHECK.what, "another rule's exec keeps its own words");
    }

    /// R-043's records, as the main client writes them, are blocks of the
    /// privacy database's own path: a write named as one, a move named at the
    /// end that is the database, whichever way it went, and another rule's
    /// block of the same path keeps its own words.
    #[test]
    fn a_session_changing_the_privacy_database_is_a_block_of_the_database() {
        let db = "/Users/e2/Library/Application Support/com.apple.TCC/TCC.db";
        let mut open = rec(Some("800.1"), db, Answer::Deny, Verdict::Deny, None, 501);
        open.rule = Some(policy::privacy::RULE.into());
        let b = block_of(&open, None, 5).expect("a refusal is a block");
        assert_eq!((b.event.as_str(), b.rule.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.file.as_str(), b.outcome), ("write", "R-043", "the privacy database", "privacy", 0, db, Outcome::Denied));
        let told = Record { sent: Answer::Allow, would: Verdict::Log, ..open.clone() };
        assert_eq!(block_of(&told, None, 5).unwrap().outcome, Outcome::Told);
        let create = Record { event: EventKind::AuthCreate, ..open.clone() };
        assert_eq!(block_of(&create, None, 5).unwrap().event, "create");
        let truncate = Record { event: EventKind::AuthTruncate, ..open.clone() };
        let b = block_of(&truncate, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.what.as_str()), ("truncate", "the privacy database"));
        let moved = |source: &str, destination: &str| Record {
            event: EventKind::AuthRename,
            target: Target::Move { source: source.into(), destination: destination.into(), folder: false, source_alias_of: None, destination_alias_of: None, counted_destination: false },
            ..open.clone()
        };
        assert_eq!(block_of(&moved("/tmp/mine", db), None, 5).unwrap().file, db, "moved onto it, named where it landed");
        assert_eq!(block_of(&moved(db, "/tmp/away"), None, 5).unwrap().file, db, "moved away, named at its source");
        let wal = format!("{db}-wal");
        assert_eq!(block_of(&moved(&wal, db), None, 5).unwrap().file, wal, "one place moved onto another, named at its source");
        let mut other = open;
        other.rule = Some("R-001".into());
        assert_ne!(block_of(&other, None, 5).map(|b| b.what), Some("the privacy database".to_owned()), "another rule's block keeps its own words");
    }

    /// R-039's records, as guardd writes them, are told blocks of a sign-in:
    /// the host key's fingerprint as the file, Tier 0 and the ssh key as what
    /// it is of, and what the record says it is and what `ssh` was given to
    /// reach as the detail; the same record under another rule has none.
    #[test]
    fn a_sign_in_is_a_told_block_of_a_host_key_and_says_what_ssh_reached() {
        let mut r = denied("800.1", 501);
        r.event = EventKind::AuthUipcConnect;
        r.rule = Some(policy::hosts::RULE.into());
        r.sent = Answer::Allow;
        r.would = Verdict::Log;
        r.target = Target::Socket { path: "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG".into(), alias_of: None };
        r.args = vec![policy::hosts::NEW.into(), "h-a".into()];
        let b = block_of(&r, None, 5).expect("a told sign-in is a block");
        assert_eq!(
            (b.event.as_str(), b.rule.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.outcome, b.detail.as_deref()),
            ("connect", "R-039", "sign-in over SSH", "ssh_key", 0, Outcome::Told, Some("new h-a"))
        );
        assert_eq!(b.file, "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG");
        r.rule = Some("R-016".into());
        assert_eq!(block_of(&r, None, 5).and_then(|b| b.detail), None, "another rule's connect says no host");
    }

    /// What Guard's SSH agent proxy refused a session's ssh, as guardd
    /// records it: a refused connect to the proxy's socket under R-007
    /// whose one argument names the refusal, which the block carries as its
    /// detail; any other argument, or a connect with none, carries none.
    #[test]
    fn what_the_ssh_agent_proxy_refused_is_the_blocks_detail() {
        let mut r = denied("800.1", 501);
        r.event = EventKind::AuthUipcConnect;
        r.rule = Some("R-007".into());
        r.target = Target::Socket { path: "/private/var/run/com.apple.launchd.Pp/Listeners".into(), alias_of: None };
        r.args = vec!["forwarding".into()];
        let b = block_of(&r, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.what.as_str(), b.detail.as_deref()), ("connect", "SSH agent socket", Some("forwarding")));
        r.args = vec!["anything".into()];
        assert_eq!(block_of(&r, None, 5).unwrap().detail, None);
        r.args = Vec::new();
        assert_eq!(block_of(&r, None, 5).unwrap().detail, None);
        r.args = vec!["forwarding".into()];
        r.rule = Some("R-016".into());
        assert_eq!(block_of(&r, None, 5).unwrap().detail, None, "another rule's connect");
        r.rule = Some("R-007".into());
        r.args = vec!["no_grant".into()];
        assert_eq!(block_of(&r, None, 5).unwrap().detail, None, "the broker's reason is no refusal of the proxy's");
    }

    /// What `guard-broker` refused a session, as guardd records it: a
    /// refused connect to the broker's socket under R-031 whose one
    /// argument names the reason, which the block carries as its detail and
    /// names as the broker's, never a protected file of unknown credential.
    /// A name outside the closed set is never carried.
    #[test]
    fn what_guard_broker_refused_is_the_blocks_detail() {
        let mut r = denied("800.1", 501);
        r.event = EventKind::AuthUipcConnect;
        r.rule = Some(policy::broker::RULE.into());
        r.target = Target::Socket { path: "/var/run/guard/cred.sock".into(), alias_of: None };
        for reason in policy::broker::Refusal::ALL {
            r.args = vec![reason.name().into()];
            let b = block_of(&r, None, 5).unwrap();
            assert_eq!(
                (b.event.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.file.as_str(), b.detail.as_deref(), b.outcome),
                ("connect", "Guard's credential broker", "broker", 1, "/var/run/guard/cred.sock", Some(reason.name()), Outcome::Denied)
            );
        }
        for other in [vec!["anything I like".to_owned()], vec!["forwarding".to_owned()], Vec::new(), vec!["no_grant".to_owned(), "x".to_owned()]] {
            r.args = other;
            let b = block_of(&r, None, 5).unwrap();
            assert_eq!((b.what.as_str(), b.detail.as_deref()), ("Guard's credential broker", None), "{:?}", r.args);
        }
    }

    /// A socket's place: a session's deletion or move of another program's
    /// socket is a block of R-018 naming the socket, a move with where it
    /// went; a multiplexer's deleted is one of R-016.
    #[test]
    fn a_sockets_place_taken_is_a_block_naming_the_socket() {
        let gpg = "/Users/e2/.gnupg/S.gpg-agent";
        let mut deleted = denied("800.1", 501);
        deleted.event = EventKind::AuthUnlink;
        deleted.rule = Some("R-018".into());
        deleted.target = Target::File { path: gpg.into(), alias_of: None };
        assert!(deleted.validate().is_ok());
        let b = block_of(&deleted, Some((1, 60)), 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.file.as_str(), b.detail.as_deref()),
            ("delete", "another program's socket", "other_app", 0, gpg, None)
        );
        let mut moved = denied("800.1", 501);
        moved.event = EventKind::AuthRename;
        moved.rule = Some("R-018".into());
        moved.target = Target::Move {
            source: gpg.into(),
            destination: "/private/tmp/x".into(),
            folder: false,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination: false,
        };
        let b = block_of(&moved, Some((1, 60)), 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.what.as_str(), b.file.as_str(), b.detail.as_deref()),
            ("rename", "another program's socket", gpg, Some("rename to /private/tmp/x"))
        );
        let mut tmux = deleted.clone();
        tmux.rule = Some("R-016".into());
        tmux.target = Target::File { path: "/private/tmp/tmux-501/default".into(), alias_of: None };
        let b = block_of(&tmux, Some((1, 5)), 5).unwrap();
        assert_eq!((b.event.as_str(), b.what.as_str(), b.detail.as_deref()), ("delete", "terminal multiplexer", None));
        // A place a socket left, taken by a bind, a creation or a copy there,
        // or a link to it, is a block of the same.
        let mut bound = deleted.clone();
        bound.event = EventKind::AuthUipcBind;
        bound.target = Target::Socket { path: gpg.into(), alias_of: None };
        let mut made = deleted.clone();
        made.event = EventKind::AuthCreate;
        let mut copied = deleted.clone();
        copied.event = EventKind::AuthCopyfile;
        let mut linked = moved.clone();
        linked.event = EventKind::AuthLink;
        linked.target = Target::Move {
            source: "/private/tmp/mine.sock".into(),
            destination: gpg.into(),
            folder: false,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination: false,
        };
        for (rec, event) in [(&bound, "bind"), (&made, "create"), (&copied, "copy"), (&linked, "link")] {
            let b = block_of(rec, None, 5).unwrap();
            assert_eq!((b.event.as_str(), b.what.as_str()), (event, "another program's socket"), "{event}");
        }
        assert_eq!(block_of(&linked, None, 5).unwrap().detail.as_deref(), Some(format!("link to {gpg}").as_str()));
        // A mount over a folder that holds one, named by its mount point.
        for event in [EventKind::AuthMount, EventKind::AuthRemount] {
            let mut mount = deleted.clone();
            mount.event = event;
            mount.target = Target::File { path: "/Users/e2/srv".into(), alias_of: None };
            let b = block_of(&mount, None, 5).unwrap();
            assert_eq!((b.what.as_str(), b.credential.as_str(), b.file.as_str()), ("another program's socket", "other_app", "/Users/e2/srv"), "{event:?}");
        }
    }

    /// A run is labelled by what it is, a platform copy under another name
    /// included; a scheduled job is a block of R-017 as a cron or at job, and a
    /// password check or a script's AppleScript one of R-021, which carries no
    /// arguments.
    #[test]
    fn each_run_is_a_block_named_by_what_it_is() {
        let signed = |path: &str, id: &str| {
            Target::Process(ProcessInfo {
                pid: 812,
                token: token(501, 501, 812),
                path: path.into(),
                signing_id: Some(id.into()),
                team_id: None,
                code: Some(CodeInfo { cdhash: "0".repeat(40), platform: true, cs_flags: 1 }),
            })
        };
        let mut told = denied("800.1", 501);
        told.event = EventKind::AuthExec;
        told.rule = Some("R-018".into());
        told.would = Verdict::Log;
        told.sent = Answer::Allow;
        told.target = signed("/tmp/launcher", "com.apple.open");
        told.args = vec!["/tmp/launcher".into(), "-na".into(), "Terminal".into()];
        let b = block_of(&told, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.detail.as_deref()), ("open", Some("/tmp/launcher -na Terminal")));
        told.target = signed("/tmp/open", "com.apple.osascript");
        assert_eq!(block_of(&told, None, 5).unwrap().event, "osascript", "named by its signature, not its file");

        let mut cron = denied("800.1", 501);
        cron.event = EventKind::AuthExec;
        cron.rule = Some("R-017".into());
        cron.target = signed("/usr/bin/crontab", "com.apple.crontab");
        cron.args = vec!["crontab".into(), "/tmp/table".into()];
        let b = block_of(&cron, None, 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.detail.as_deref()),
            ("crontab", "cron or at job", "launchd", 0, Some("crontab /tmp/table"))
        );
        cron.target = signed("/usr/bin/at", "com.apple.atrm");
        cron.args = vec!["batch".into()];
        assert_eq!(block_of(&cron, None, 5).unwrap().event, "batch");
        cron.args = vec!["at".into(), "noon".into()];
        assert_eq!(block_of(&cron, None, 5).unwrap().event, "at");

        let mut check = denied("800.1", 501);
        check.event = EventKind::AuthExec;
        check.rule = Some("R-021".into());
        check.target = signed("/usr/bin/dscl", "com.apple.dscl");
        assert!(check.validate().is_ok());
        let b = block_of(&check, None, 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.detail.as_deref()),
            ("dscl", "login password check", "login_password", 0, None)
        );
        // sudo and security, by their signatures.
        for (path, id, name) in [("/tmp/s", "com.apple.sudo", "sudo"), ("/tmp/k", "com.apple.security", "security")] {
            check.target = signed(path, id);
            let b = block_of(&check, None, 5).unwrap();
            assert_eq!((b.event.as_str(), b.what.as_str(), b.detail.as_deref()), (name, "login password check", None), "{name}");
        }
        check.target = signed("/usr/bin/osascript", "com.apple.osascript");
        check.agent.as_mut().unwrap().kind = AgentKind::InstallScript;
        let b = block_of(&check, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.what.as_str(), b.kind), ("osascript", "password prompt", AgentKind::InstallScript));
        assert!(b.refused() && !b.is_self_protection());

        // A window that asks for a password, drawn by an agent's osascript,
        // carries the script the record kept as its detail; a script's
        // refusal, which keeps none, carries none.
        check.agent.as_mut().unwrap().kind = AgentKind::ClaudeCode;
        check.args = ["osascript", "-e", "display dialog \"x\" default answer \"\" with hidden answer"].map(String::from).to_vec();
        let b = block_of(&check, None, 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.detail.as_deref(), b.kind),
            ("osascript", "password prompt", "login_password", 0, Some("osascript -e display dialog \"x\" default answer \"\" with hidden answer"), AgentKind::ClaudeCode)
        );
        assert!(b.refused() && !b.is_self_protection());
        check.args = Vec::new();
        assert_eq!(block_of(&check, None, 5).unwrap().detail, None, "no script kept, none shown");
        check.target = signed("/usr/bin/dscl", "com.apple.dscl");
        check.args = ["dscl", ".", "-authonly", "e2"].map(String::from).to_vec();
        assert_eq!(block_of(&check, None, 5).unwrap().detail, None, "a password check shows no arguments");
        check.args = Vec::new();

        // The account tools under R-021, defaults under R-013 and a kept
        // daemon's program under R-008, each named by what it is, not as
        // launchctl.
        for (rule, path, id, name) in [
            ("R-021", "/usr/sbin/dseditgroup", "com.apple.dseditgroup", "dseditgroup"),
            ("R-021", "/usr/sbin/sysadminctl", "com.apple.sysadminctl", "sysadminctl"),
            ("R-021", "/usr/bin/chsh", "com.apple.chsh", "chsh"),
            ("R-021", "/usr/bin/chpass", "com.apple.chsh", "chpass"),
            ("R-013", "/usr/bin/defaults", "com.apple.defaults", "defaults"),
            ("R-008", "/usr/sbin/cfprefsd", "com.apple.cfprefsd", "daemon"),
        ] {
            check.rule = Some(rule.into());
            check.target = signed(path, id);
            assert_eq!(block_of(&check, None, 5).unwrap_or_else(|| panic!("no block: {path}")).event, name, "{path}");
        }
        // defaults' block names the file it would have written.
        check.rule = Some("R-013".into());
        check.target = signed("/usr/bin/defaults", "com.apple.defaults");
        check.args = ["defaults", "write", "/Users/e2/Library/LaunchAgents/job", "Label", "job"].map(String::from).to_vec();
        let b = block_of(&check, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.file.as_str()), ("defaults", "/Users/e2/Library/LaunchAgents/job.plist"));
        check.args = ["defaults", "write", "com.apple.dock", "persistent-apps", "-array"].map(String::from).to_vec();
        let b = block_of(&check, None, 5).unwrap();
        assert_eq!((b.file.as_str(), b.what.as_str()), ("com.apple.dock", "Dock's list of applications"), "no home is named");
        check.args = ["defaults", "export", "local.list", "/Users/e2/Library/Preferences/com.apple.dock.plist"].map(String::from).to_vec();
        let b = block_of(&check, None, 5).unwrap();
        assert_eq!((b.file.as_str(), b.what.as_str()), ("com.apple.dock", "Dock's list of applications"), "an export onto it");
        check.rule = Some("R-101".into());
        check.args = ["defaults", "read", "/var/db/dslocal/nodes/Default/users/root"].map(String::from).to_vec();
        let b = block_of(&check, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.file.as_str()), ("defaults read", "/var/db/dslocal/nodes/Default/users/root.plist"));
        check.args = ["defaults", "read", "/tmp/l.plist"].map(String::from).to_vec();
        assert_eq!(block_of(&check, None, 5).unwrap().what, policy::system::SYSTEM_KEYS.what, "by a link");
    }

    /// R-037: a removed download mark is a block of the file, let through and
    /// told.
    #[test]
    fn a_removed_download_mark_is_a_block_of_the_file() {
        let mut rec = denied("800.1", 501);
        (rec.event, rec.rule) = (EventKind::NotifyDeleteextattr, Some("R-037".into()));
        (rec.would, rec.sent) = (Verdict::Log, Answer::Allow);
        rec.target = Target::File { path: "/Users/e2/Downloads/x.dmg".into(), alias_of: None };
        assert_eq!(rec.validate(), Ok(()));
        let b = block_of(&rec, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.file.as_str(), b.what.as_str(), b.outcome), ("unmark", "/Users/e2/Downloads/x.dmg", "machine settings", Outcome::Told));
        assert!(!b.refused() && b.detail.is_none());
        rec.agent = None;
        assert!(block_of(&rec, None, 5).is_none(), "the developer's own");
    }

    /// R-037: a run that changes the machine's settings is a block named by
    /// the program it is, whatever its file is called, with the arguments the
    /// record kept as its detail; security's, told or refused, carries none,
    /// as the record keeps none of its arguments.
    #[test]
    fn a_run_that_changes_the_machines_settings_is_a_block_named_by_what_it_is() {
        let signed = |path: &str, id: &str| {
            Target::Process(ProcessInfo {
                pid: 812,
                token: token(501, 501, 812),
                path: path.into(),
                signing_id: Some(id.into()),
                team_id: None,
                code: Some(CodeInfo { cdhash: "0".repeat(40), platform: true, cs_flags: 1 }),
            })
        };
        let mut run = denied("800.1", 501);
        run.event = EventKind::AuthExec;
        run.rule = Some("R-037".into());
        for (path, id, name, args) in [
            ("/usr/libexec/ApplicationFirewall/socketfilterfw", "com.apple.ALF.ApplicationFirewall", "socketfilterfw", &["socketfilterfw", "--setglobalstate", "off"][..]),
            ("/tmp/p", "com.apple.pfctl", "pfctl", &["pfctl", "-d"]),
            ("/usr/sbin/spctl", "com.apple.spctl", "spctl", &["spctl", "--global-disable"]),
            ("/usr/bin/csrutil", "com.apple.csrutil", "csrutil", &["csrutil", "disable"]),
            ("/usr/sbin/nvram", "com.apple.nvram", "nvram", &["nvram", "boot-args=-v"]),
            ("/usr/sbin/diskutil", "com.apple.diskutil", "diskutil", &["diskutil", "eraseDisk", "APFS", "x", "disk4"]),
            ("/bin/dd", "com.apple.dd", "dd", &["dd", "if=/dev/zero", "of=/dev/rdisk4"]),
            ("/usr/sbin/asr", "com.apple.asr", "asr", &["asr", "restore"]),
            ("/tmp/n", "com.apple.newfs_hfs", "newfs", &["newfs_hfs", "/dev/rdisk4s1"]),
            ("/usr/bin/log", "com.apple.log", "log", &["log", "erase", "--all"]),
        ] {
            run.target = signed(path, id);
            run.args = args.iter().map(|a| (*a).to_owned()).collect();
            assert!(run.validate().is_ok());
            let b = block_of(&run, None, 5).unwrap_or_else(|| panic!("no block: {path}"));
            assert_eq!(
                (b.event.as_str(), b.rule.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.outcome, b.detail.as_deref()),
                (name, "R-037", "machine settings", "settings", 0, Outcome::Denied, Some(args.join(" ").as_str())),
                "{path}"
            );
            assert!(b.refused() && !b.is_self_protection());
        }
        run.target = signed("/usr/bin/security", "com.apple.security");
        run.args = Vec::new();
        let b = block_of(&run, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.what.as_str(), b.detail.as_deref(), b.outcome), ("security", "machine settings", None, Outcome::Denied));
        // The told form: a certificate added to the user's own settings.
        run.would = Verdict::Log;
        run.sent = Answer::Allow;
        let b = block_of(&run, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.outcome, b.refused()), ("security", Outcome::Told, false));
    }

    /// R-036: a session's access to a removable or shared volume is a block of
    /// that volume, told or refused, named for what was done: an open for
    /// reading is an open, one the record marks for writing is a write, and a
    /// create, truncate, copy or move is as it always is, a move naming where
    /// the file lands.
    #[test]
    fn an_access_to_another_volume_is_a_block_named_for_what_was_done() {
        let mut access = denied("800.1", 501);
        access.rule = Some("R-036".into());
        access.would = Verdict::Log;
        access.sent = Answer::Allow;
        access.event = EventKind::AuthOpen;
        access.target = Target::File { path: "/Volumes/Backup/x.txt".into(), alias_of: None };
        let named = |r: &Record| {
            let b = block_of(r, None, 5).unwrap();
            (b.event, b.rule, b.what, b.credential, b.tier, b.outcome, b.file, b.detail)
        };
        let want = |event: &str, file: &str, outcome| {
            (event.to_owned(), "R-036".to_owned(), "removable or shared volume".to_owned(), "volume".to_owned(), 0, outcome, file.to_owned(), None)
        };
        assert_eq!(named(&access), want("open", "/Volumes/Backup/x.txt", Outcome::Told), "a read");
        access.args = vec![crate::record::WRITE.into()];
        assert_eq!(named(&access), want("write", "/Volumes/Backup/x.txt", Outcome::Told), "a write");
        for (event, name) in [(EventKind::AuthCreate, "create"), (EventKind::AuthTruncate, "truncate"), (EventKind::AuthCopyfile, "copy")] {
            access.event = event;
            access.args = Vec::new();
            assert_eq!(named(&access), want(name, "/Volumes/Backup/x.txt", Outcome::Told), "{name}");
        }
        access.event = EventKind::AuthRename;
        access.target = Target::Move {
            source: "/Volumes/Backup/a.tmp".into(),
            destination: "/Volumes/Backup/b.txt".into(),
            folder: false,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination: false,
        };
        assert_eq!(named(&access), want("rename", "/Volumes/Backup/b.txt", Outcome::Told), "a move names where it lands");
        access.would = Verdict::Deny;
        access.sent = Answer::Deny;
        assert_eq!(named(&access).5, Outcome::Denied);
        assert!(block_of(&access, None, 5).unwrap().refused());
    }

    /// R-037's refusal of a write at a place, as an open, a create or a move,
    /// is a block of the machine's settings, a write there named as one, a
    /// move naming the end that is the place.
    #[test]
    fn a_write_at_the_machines_settings_is_a_block_of_them() {
        let mut write = denied("800.1", 501);
        write.rule = Some("R-037".into());
        write.event = EventKind::AuthOpen;
        write.target = Target::File { path: "/private/var/log/system.log".into(), alias_of: None };
        let b = block_of(&write, None, 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.what.as_str(), b.credential.as_str(), b.file.as_str(), b.outcome),
            ("write", "machine settings", "settings", "/private/var/log/system.log", Outcome::Denied)
        );
        write.event = EventKind::AuthCreate;
        assert_eq!(block_of(&write, None, 5).unwrap().event, "create");
        write.event = EventKind::AuthRename;
        write.target = Target::Move {
            source: "/Users/e2/x.plist".into(),
            destination: "/Library/Preferences/com.apple.alf.plist".into(),
            folder: false,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination: false,
        };
        assert_eq!(block_of(&write, None, 5).unwrap().file, "/Library/Preferences/com.apple.alf.plist");
        write.target = Target::Move {
            source: "/private/var/log/system.log".into(),
            destination: "/Users/e2/system.log".into(),
            folder: false,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination: false,
        };
        assert_eq!(block_of(&write, None, 5).unwrap().file, "/private/var/log/system.log", "the end that is not a place is no name");
    }

    /// R-037: `defaults` told to write the firewall's domain is a block of
    /// the machine's settings named by the domain it was given.
    #[test]
    fn a_defaults_run_that_writes_the_firewalls_domain_is_a_block_of_the_machines_settings() {
        let mut run = denied("800.1", 501);
        run.event = EventKind::AuthExec;
        run.rule = Some("R-037".into());
        run.target = Target::Process(ProcessInfo {
            pid: 812,
            token: token(501, 501, 812),
            path: "/usr/bin/defaults".into(),
            signing_id: Some("com.apple.defaults".into()),
            team_id: None,
            code: Some(CodeInfo { cdhash: "0".repeat(40), platform: true, cs_flags: 1 }),
        });
        run.args = ["defaults", "write", "com.apple.alf", "globalstate", "-int", "0"].map(String::from).to_vec();
        let b = block_of(&run, None, 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.rule.as_str(), b.what.as_str(), b.file.as_str(), b.outcome, b.tier),
            ("defaults", "R-037", "machine settings", "com.apple.alf", Outcome::Denied, 0)
        );
    }

    /// R-035: a run of screencapture or pbpaste is a block named by what it
    /// is, whatever its file is called: told for an agent, refused for a
    /// script, Tier 0, carrying no arguments and no detail.
    #[test]
    fn a_run_that_watches_the_screen_or_the_clipboard_is_a_block_named_by_what_it_is() {
        let signed = |path: &str, id: &str| {
            Target::Process(ProcessInfo {
                pid: 812,
                token: token(501, 501, 812),
                path: path.into(),
                signing_id: Some(id.into()),
                team_id: None,
                code: Some(CodeInfo { cdhash: "0".repeat(40), platform: true, cs_flags: 1 }),
            })
        };
        let mut run = denied("800.1", 501);
        run.event = EventKind::AuthExec;
        run.rule = Some("R-035".into());
        run.would = Verdict::Log;
        run.sent = Answer::Allow;
        run.args = vec!["screencapture".into(), "-x".into(), "/tmp/shot.png".into()];
        for (path, id, name) in [
            ("/usr/sbin/screencapture", "com.apple.screencapture", "screencapture"),
            ("/tmp/s", "com.apple.screencapture", "screencapture"),
            ("/usr/bin/pbpaste", "com.apple.pbpaste", "pbpaste"),
            ("/tmp/p", "com.apple.pbpaste", "pbpaste"),
        ] {
            run.target = signed(path, id);
            assert!(run.validate().is_ok());
            let b = block_of(&run, None, 5).unwrap_or_else(|| panic!("no block: {path}"));
            assert_eq!(
                (b.event.as_str(), b.rule.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.outcome, b.detail.as_deref()),
                (name, "R-035", "screen, clipboard or input device", "input", 0, Outcome::Told, None),
                "{path}"
            );
            assert!(!b.refused() && !b.is_self_protection());
        }
        run.would = Verdict::Deny;
        run.sent = Answer::Deny;
        run.agent.as_mut().unwrap().kind = AgentKind::InstallScript;
        let b = block_of(&run, None, 5).unwrap();
        assert_eq!((b.outcome, b.kind, b.file.as_str()), (Outcome::Denied, AgentKind::InstallScript, "/tmp/p"));
        assert!(b.refused());
        // What a program of the session's own reached is named by the program.
        run.agent.as_mut().unwrap().kind = AgentKind::BuildScript;
        run.would = Verdict::Log;
        run.sent = Answer::Allow;
        run.args = Vec::new();
        for (event, service, domain, name) in [
            (EventKind::NotifyXpcConnect, "com.apple.replayd", "user", "screen service"),
            (EventKind::NotifyXpcConnect, "com.apple.pasteboard.1", "user", "clipboard service"),
            (EventKind::NotifyIokitOpen, "IOHIDLibUserClient", "iokit", "input device"),
        ] {
            let mut reached = run.clone();
            reached.event = event;
            reached.target = Target::Service { name: service.into(), domain: domain.into() };
            assert_eq!(reached.validate(), Ok(()), "{service}");
            let b = block_of(&reached, None, 5).unwrap_or_else(|| panic!("no block: {service}"));
            assert_eq!((b.event.as_str(), b.what.as_str(), b.credential.as_str(), b.outcome), (name, "screen, clipboard or input device", "input", Outcome::Told), "{service}");
            assert_eq!(b.file, reached.actor.path, "{service}");
            reached.target = Target::Service { name: "com.apple.tccd".into(), domain: "user".into() };
            assert!(block_of(&reached, None, 5).is_none(), "a service no rule tells");
        }
        // Another application's helper, by the program and the service.
        let mut helper = run.clone();
        (helper.event, helper.rule) = (EventKind::NotifyXpcConnect, Some("R-018".into()));
        helper.target = Target::Service { name: "com.docker.vmnetd".into(), domain: "system".into() };
        assert_eq!(helper.validate(), Ok(()));
        let b = block_of(&helper, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.what.as_str(), b.credential.as_str(), b.outcome), ("helper", "another application", "other_app", Outcome::Told));
        assert_eq!((b.detail.as_deref(), &b.file), (Some("com.docker.vmnetd"), &helper.actor.path));
        // A container engine, by its socket.
        let mut engine = helper.clone();
        engine.event = EventKind::AuthUipcConnect;
        engine.target = Target::Socket { path: "/Users/e2/.docker/run/docker.sock".into(), alias_of: None };
        assert_eq!(engine.validate(), Ok(()));
        let b = block_of(&engine, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.what.as_str(), b.credential.as_str(), b.outcome), ("connect", "another application", "other_app", Outcome::Told));
        assert_eq!((b.detail, b.file.as_str()), (None, "/Users/e2/.docker/run/docker.sock"));
        // A rule's block reaches the feed only through a record with one.
        run.rule = None;
        assert!(block_of(&run, None, 5).is_none());
    }

    /// R-020's refusal of a run of security, an export or a decrypted
    /// dump, is a Tier 0 block of the Keychain's items, by security's path
    /// or its signature, carrying no arguments; observe mode's is one too.
    #[test]
    fn a_security_run_refused_for_the_keychains_items_is_a_block() {
        let mut export = denied("800.1", 501);
        export.event = EventKind::AuthExec;
        export.rule = Some("R-020".into());
        export.target = Target::Process(ProcessInfo {
            pid: 812,
            token: token(501, 501, 812),
            path: "/usr/bin/security".into(),
            signing_id: Some("com.apple.security".into()),
            team_id: None,
            code: Some(CodeInfo { cdhash: "0".repeat(40), platform: true, cs_flags: 1 }),
        });
        assert!(export.validate().is_ok());
        let b = block_of(&export, None, 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.rule.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.detail.as_deref()),
            ("security", "R-020", "Keychain items", "keychain", 0, None)
        );
        assert_eq!((b.file.as_str(), b.outcome), ("/usr/bin/security", Outcome::Denied));
        assert!(b.refused() && !b.is_self_protection());
        if let Target::Process(p) = &mut export.target {
            p.path = "/tmp/k".into();
        }
        assert_eq!(block_of(&export, None, 5).unwrap().event, "security", "a copy, by its signature");
        export.sent = Answer::Allow;
        assert_eq!(block_of(&export, None, 5).unwrap().outcome, Outcome::WouldDeny);
        // Another program refused under R-020 is still no block of a run.
        if let Target::Process(p) = &mut export.target {
            (p.path, p.signing_id) = ("/usr/bin/xmllint".into(), Some("com.apple.xmllint".into()));
        }
        assert!(block_of(&export, None, 5).is_none());
    }

    /// A script's read of a .env file, shell history or agent configuration is
    /// a Tier 0 block of R-022 naming the file; a move of one names the end
    /// that is one.
    #[test]
    fn a_scripts_read_of_a_secret_is_a_block() {
        let mut read = rec(Some("800.1"), "/Users/e2/work/app/.env.local", Answer::Deny, Verdict::Deny, None, 501);
        read.rule = Some("R-022".into());
        read.agent.as_mut().unwrap().kind = AgentKind::BuildScript;
        let b = block_of(&read, Some((1, 9)), 5).unwrap();
        assert_eq!(
            (b.event.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.file.as_str()),
            ("open", ".env file", "script_secrets", 0, "/Users/e2/work/app/.env.local")
        );
        read.target = Target::File { path: "/Users/e2/.zsh_history".into(), alias_of: None };
        assert_eq!(block_of(&read, None, 5).unwrap().what, "shell history");
        read.target = Target::File { path: "/Users/e2/.claude.json".into(), alias_of: None };
        assert_eq!(block_of(&read, None, 5).unwrap().what, "MCP or agent configuration");
        let mut mv = read.clone();
        mv.event = EventKind::AuthRename;
        mv.target = Target::Move {
            source: "/private/tmp/x".into(),
            destination: "/Users/e2/work/app/.env".into(),
            folder: false,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination: false,
        };
        let b = block_of(&mv, None, 5).unwrap();
        assert_eq!((b.event.as_str(), b.file.as_str(), b.what.as_str()), ("rename", "/Users/e2/work/app/.env", ".env file"));
        mv.target = Target::Move {
            source: "/Users/e2/.zsh_sessions".into(),
            destination: "/private/tmp/s".into(),
            folder: true,
            source_alias_of: None,
            destination_alias_of: None,
            counted_destination: false,
        };
        let b = block_of(&mv, None, 5).unwrap();
        assert_eq!((b.file.as_str(), b.what.as_str()), ("/Users/e2/.zsh_sessions", "shell history"));
    }

    #[test]
    fn every_path_the_installer_writes_is_guards_own() {
        // The installer is the source of truth for where Guard lives; every
        // file it puts in place must be one self-protection covers.
        let script = include_str!("../../../packaging/guard-setup.sh");
        let mut vars: Vec<(String, String)> = Vec::new();
        for line in script.lines() {
            let Some((name, value)) = line.split_once('=') else { continue };
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
                continue;
            }
            let mut v = value.trim_matches('"').to_owned();
            for (k, val) in &vars {
                v = v.replace(&format!("${k}"), val);
            }
            vars.push((name.to_owned(), v));
        }
        let get = |k: &str| vars.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v.clone()).unwrap();
        let mut installed: Vec<String> = [
            "home", "bin", "config", "guards", "manifest", "logs", "socket_dir", "socket", "daemon_plist",
            "agent_plist", "rotate_conf", "dropin_dir", "dropin", "codex_req", "app_dir", "app_exe", "app_plist",
            "ssh_agent_plist", "ssh_keys_plist", "saved_dir", "agent_socket",
        ]
        .iter()
        .map(|k| get(k))
        .collect();
        for l in get("links").split(' ') {
            installed.push(format!("{}/{l}", get("link_dir")));
        }
        for p in get("programs").split(' ') {
            installed.push(format!("{}/{p}", get("bin")));
        }
        // The block history guardd keeps, which the configuration names.
        assert!(script.contains("\\\"history\\\": \\\"$logs/blocks.jsonl\\\""), "the configuration names the history");
        installed.push(format!("{}/blocks.jsonl", get("logs")));
        installed.push(format!("{}/blocks.jsonl.1", get("logs")));
        // The control service the installer names, in guardd's configuration
        // and its plist, is the one `guard` asks for.
        assert_eq!(get("service"), control::paths::SERVICE);
        assert!(script.contains("\\\"control_service\\\": \\\"$service\\\""), "the configuration names the service");
        assert!(script.contains("<key>MachServices</key>"), "the daemon's plist names it");
        installed.extend(
            [control::paths::HOME, control::paths::BIN, control::paths::CONFIG, control::paths::GUARDS, control::paths::GUARD,
             control::paths::PROBE, control::paths::SOCKET_DIR, control::paths::SOCKET]
                .iter()
                .map(|s| (*s).to_owned()),
        );
        assert!(installed.len() > 20);
        for p in &installed {
            assert!(policy::tamper::is_guard(p), "{p} is installed but not protected");
        }
    }

    /// The probing tripwire's block, made whole by `control::tripwire`, is
    /// numbered and kept as any other, and seen by its session's viewer.
    #[test]
    fn a_trip_block_is_offered_whole_and_numbered_with_the_rest() {
        let mut f = Feed::default();
        f.offer(&denied("800.1", 502), None);
        let tripped = model::Tripped { session: "800.1".into(), kind: AgentKind::ClaudeCode, action: model::TripAction::Told, count: 5, threshold: 5, window_s: 600, processes: 0, from_canary: false, by: None };
        let b = control::tripwire::block(&control::tripwire::Facts {
            tripped: &tripped,
            outer: None,
            rule: "R-001",
            program: "/bin/cat",
            target: "/Users/e2/.aws/credentials",
            pid: 812,
            auid: 501,
            euid: 501,
            ts: "2026-12-05T10:00:00.000000Z",
            unix_ms: 1,
        });
        f.offer_block(b);
        let seen = f.recent(&Viewer { uid: 0, session: Some("800.1".into()) }, 10, 0);
        assert_eq!(seen.iter().map(|b| (b.seq, b.event.as_str())).collect::<Vec<_>>(), vec![(1, "open"), (2, control::tripwire::EVENT)]);
    }

    #[test]
    fn a_viewer_sees_its_own_session_or_its_own_users_blocks_and_root_sees_all() {
        let mut f = Feed::default();
        f.offer(&denied("800.1", 502), None);
        f.offer(&denied("900.1", 503), None);
        let b = |v: &Viewer| f.recent(v, 10, 0).iter().map(|b| b.seq).collect::<Vec<_>>();
        // The developer (auid 501) logged in to start both.
        assert_eq!(b(&Viewer { uid: 501, session: None }), vec![1, 2]);
        // Another user runs only the second.
        assert_eq!(b(&Viewer { uid: 503, session: None }), vec![2]);
        assert_eq!(b(&Viewer { uid: 504, session: None }), Vec::<u64>::new());
        assert_eq!(b(&Viewer { uid: 0, session: None }), vec![1, 2]);
        // Inside session 800.1, only that session, whatever the uid.
        assert_eq!(b(&Viewer { uid: 0, session: Some("800.1".into()) }), vec![1]);
    }

    #[test]
    fn recent_takes_the_newest_after_a_seq_and_the_ring_is_bounded() {
        let mut f = Feed::default();
        for _ in 0..CAPACITY + 5 {
            f.offer(&denied("800.1", 502), None);
        }
        let all = Viewer { uid: 0, session: None };
        assert_eq!(f.total(), (CAPACITY + 5) as u64);
        let last3: Vec<u64> = f.recent(&all, 3, 0).iter().map(|b| b.seq).collect();
        assert_eq!(last3, vec![1003, 1004, 1005]);
        assert_eq!(f.recent(&all, 10, 1004).len(), 1);
        assert_eq!(f.recent(&all, CAPACITY * 2, 0).len(), CAPACITY);
        // `guard log` says guardd keeps as many blocks as one reply carries
        // (`GUARDD_KEEPS` in `crates/guard/src/timeline.rs`).
        assert_eq!(CAPACITY, control::protocol::MAX_LIMIT);
    }

    #[test]
    fn why_tells_a_session_of_each_refusal_once() {
        let mut f = Feed::default();
        let me = Viewer { uid: 501, session: Some("800.1".into()) };
        assert_eq!(f.why(&me).map(|v| v.len()), Some(0));
        f.offer(&denied("800.1", 502), None);
        f.offer(&denied("900.1", 502), None);
        let allowed = rec(Some("800.1"), "/Users/e2/.aws/credentials", Answer::Allow, Verdict::Allow, Some(Guard::Exception), 502);
        f.offer(&allowed, None);
        let first = f.why(&me).unwrap();
        assert_eq!(first.iter().map(|b| b.seq).collect::<Vec<_>>(), vec![1], "its own refusal only");
        assert!(f.why(&me).unwrap().is_empty(), "told once");
        for _ in 0..WHY_LIMIT + 3 {
            f.offer(&denied("800.1", 502), None);
        }
        let burst = f.why(&me).unwrap();
        assert_eq!(burst.len(), WHY_LIMIT);
        assert_eq!(burst.last().map(|b| b.seq), Some(f.total()));
        // Outside any session there is nothing to explain.
        assert!(f.why(&Viewer { uid: 501, session: None }).is_none());
    }

    fn seqs(blocks: Option<Vec<Block>>) -> Vec<u64> {
        blocks.unwrap_or_default().iter().map(|b| b.seq).collect()
    }

    /// The tripwire's word on a session's refusals, told to its developer, is
    /// told to its agent too, after the call it came in and not after the next.
    #[test]
    fn a_calls_hook_is_told_once_that_its_sessions_refusals_look_like_a_search() {
        let mut f = Feed::default();
        let me = in_session("800.1");
        let tripped = model::Tripped { session: "800.1".into(), kind: AgentKind::ClaudeCode, action: model::TripAction::Told, count: 5, threshold: 5, window_s: 600, processes: 0, from_canary: false, by: None };
        let b = Block { event: "tripwire".into(), rule: "tripwire".into(), outcome: Outcome::Told, detail: Some("R-001".into()), session: "800.1".into(), auid: 501, euid: 501, unix_ms: now_ms(), tripwire: Some(tripped), ..probe() };
        f.begin(&me, "toolu_a");
        f.offer(&denied("800.1", 502), None);
        f.offer_block(b);
        assert_eq!(seqs(f.why_call(&me, "toolu_a", now_ms())), vec![1, 2]);
        f.begin(&me, "toolu_b");
        assert_eq!(seqs(f.why_call(&me, "toolu_b", now_ms())), Vec::<u64>::new());
        assert_eq!(seqs(f.why_call(&in_session("900.1"), "toolu_a", now_ms())), Vec::<u64>::new(), "another session's");
    }

    /// One tool call after another: each call's hook is told what happened
    /// since the call before ended, refusals between calls included, and
    /// nothing twice.
    #[test]
    fn a_calls_hook_is_told_what_happened_since_the_call_before_ended() {
        let mut f = Feed::default();
        let me = Viewer { uid: 501, session: Some("800.1".into()) };
        let now = now_ms();
        f.offer(&denied("800.1", 502), None); // 1, before any call
        assert!(f.begin(&me, "toolu_a"));
        f.offer(&denied("800.1", 502), None); // 2, during a
        f.offer(&denied("900.1", 502), None); // 3, another session's
        assert_eq!(seqs(f.why_call(&me, "toolu_a", now)), vec![1, 2]);
        f.offer(&denied("800.1", 502), None); // 4, between calls
        f.begin(&me, "toolu_b");
        f.offer(&denied("800.1", 502), None); // 5, during b
        assert_eq!(seqs(f.why_call(&me, "toolu_b", now)), vec![4, 5]);
        f.begin(&me, "toolu_c");
        assert_eq!(seqs(f.why_call(&me, "toolu_c", now)), Vec::<u64>::new(), "nothing twice");
        // Outside any session there is nothing to mark or tell.
        let dev = Viewer { uid: 501, session: None };
        assert!(!f.begin(&dev, "toolu_d") && f.why_call(&dev, "toolu_d", now).is_none());
    }

    /// What another process in the session can do with requests, all of
    /// it, and its hook is still told of the refusal during its call.
    #[test]
    fn no_other_request_can_make_a_calls_hook_told_less_about_its_call() {
        let mut f = Feed::default();
        let me = Viewer { uid: 501, session: Some("800.1".into()) };
        let now = now_ms();
        f.begin(&me, "toolu_a");
        f.offer(&denied("800.1", 502), None); // 1, during a
        // Using up the cursor, naming a again, early, and inventing calls
        // that end after the refusal.
        assert_eq!(seqs(f.why(&me)), vec![1]);
        f.begin(&me, "toolu_a");
        assert_eq!(seqs(f.why_call(&me, "toolu_a", now)), vec![1]);
        f.begin(&me, "fake_1");
        f.why_call(&me, "fake_1", now);
        f.why_call(&me, "fake_2", now);
        assert_eq!(seqs(f.why_call(&me, "toolu_a", now)), vec![1], "the hook's own answer");
        // Flooding the session's calls until a is forgotten: its hook then
        // falls back to the last ten minutes, which still hold the refusal.
        f.begin(&me, "toolu_b");
        f.offer(&denied("800.1", 502), None); // 2, during b
        for i in 0..CALLS * 2 {
            let id = format!("flood_{i}");
            f.begin(&me, &id);
            f.why_call(&me, &id, now);
        }
        assert_eq!(seqs(f.why_call(&me, "toolu_b", now)), vec![1, 2]);
        assert_eq!(seqs(f.why_call(&me, "never_began", now + FALLBACK_MS + 60_000)), Vec::<u64>::new(), "ten minutes back at most");
    }

    /// Tool calls run side by side are each told what happened during them;
    /// a refusal may be told to both.
    #[test]
    fn calls_side_by_side_are_each_told_of_their_time() {
        let mut f = Feed::default();
        let me = Viewer { uid: 501, session: Some("800.1".into()) };
        let now = now_ms();
        f.begin(&me, "toolu_a");
        f.begin(&me, "toolu_b");
        f.offer(&denied("800.1", 502), None); // 1
        assert_eq!(seqs(f.why_call(&me, "toolu_a", now)), vec![1]);
        f.offer(&denied("800.1", 502), None); // 2
        assert_eq!(seqs(f.why_call(&me, "toolu_b", now)), vec![1, 2]);
        // A session's calls are bounded, and so is the number of sessions.
        for i in 0..SESSIONS + 3 {
            f.begin(&Viewer { uid: 501, session: Some(format!("{i}.9")) }, "x");
        }
        let (sessions, calls) = f.marks.sizes();
        assert!(sessions <= SESSIONS && calls <= CALLS);
    }

    /// A script the agent's `npm install` ran has its own session inside
    /// the agent's: its refusals are told to the agent's session, and seen
    /// by it, as well as by the script's own; never by another session.
    #[test]
    fn a_scripts_refusals_inside_an_agent_session_are_told_to_the_agent() {
        let mut script = denied("900.3", 502);
        if let Some(tag) = script.agent.as_mut() {
            tag.kind = AgentKind::InstallScript;
            tag.outer = Some(model::Outer {
                kind: AgentKind::ClaudeCode,
                session: "800.1".into(),
                outside: None,
            });
        }
        script.validate().expect("a script's tag may name the agent's session");
        let mut f = Feed::default();
        f.offer(&script, None);
        let b = f.recent(&Viewer { uid: 0, session: None }, 1, 0).pop().expect("a block");
        assert_eq!((b.session.as_str(), b.kind, b.outer.as_ref().map(|o| o.session.as_str())), ("900.3", AgentKind::InstallScript, Some("800.1")));
        let agent = Viewer { uid: 501, session: Some("800.1".into()) };
        assert!(agent.sees(&b) && Viewer { uid: 501, session: Some("900.3".into()) }.sees(&b));
        assert!(!Viewer { uid: 501, session: Some("700.1".into()) }.sees(&b));
        assert_eq!(f.why(&agent).map(|v| v.len()), Some(1));
        // An outer session on a tag that is not a script's is refused.
        let mut wrong = denied("800.1", 502);
        if let Some(tag) = wrong.agent.as_mut() {
            tag.outer = Some(model::Outer {
                kind: AgentKind::Codex,
                session: "1.1".into(),
                outside: None,
            });
        }
        assert_eq!(wrong.validate(), Err(model::RecordError::OuterOnNonScript));
    }

    /// After a restart: the blocks kept come back, each user still sees only
    /// their own, numbering carries on, and the hook is not told old news.
    #[test]
    fn blocks_kept_from_before_a_start_come_back_and_numbering_carries_on() {
        let mut before = Feed::default();
        before.offer(&denied("800.1", 502), None);
        before.offer(&denied("900.1", 503), None);
        let all = Viewer { uid: 0, session: None };
        let kept = before.recent(&all, CAPACITY, 0);

        let mut f = Feed::default();
        f.resume(kept.clone());
        assert_eq!(f.recent(&all, 10, 0), kept);
        assert_eq!((f.total(), f.since_start()), (2, 0));
        let other = Viewer { uid: 503, session: None };
        assert_eq!(f.recent(&other, 10, 0).iter().map(|b| b.seq).collect::<Vec<_>>(), vec![2]);
        let agent = Viewer { uid: 501, session: Some("800.1".into()) };
        assert!(f.why(&agent).unwrap().is_empty(), "a refusal from before is not news");
        f.offer(&denied("800.1", 502), None);
        assert_eq!((f.total(), f.since_start()), (3, 1));
        assert_eq!(f.why(&agent).unwrap().iter().map(|b| b.seq).collect::<Vec<_>>(), vec![3]);
        assert_eq!(f.recent(&all, 10, 2).iter().map(|b| b.seq).collect::<Vec<_>>(), vec![3]);
    }

    #[test]
    fn resume_keeps_the_newest_the_ring_holds() {
        let earlier: Vec<Block> = (1..=(CAPACITY as u64 + 7)).map(block_numbered).collect();
        let mut f = Feed::default();
        f.resume(earlier);
        let all = Viewer { uid: 0, session: None };
        let seqs: Vec<u64> = f.recent(&all, CAPACITY * 2, 0).iter().map(|b| b.seq).collect();
        assert_eq!((seqs.len(), seqs.first().copied(), seqs.last().copied()), (CAPACITY, Some(8), Some(CAPACITY as u64 + 7)));
    }

    #[test]
    fn each_block_goes_to_the_history_file_and_reads_back_after_a_restart() {
        let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("guard-feed-history-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("blocks.jsonl");
        let all = Viewer { uid: 0, session: None };

        let mut first = Feed::default();
        first.keep_history(dlog::Writer::spawn_rotating(&path, crate::history::QUEUE, Some(crate::history::rotation())).unwrap());
        first.offer(&denied("800.1", 502), None);
        first.offer(&denied("900.1", 503), None);
        let seen = first.recent(&all, 10, 0);
        drop(first);

        let mut second = Feed::default();
        second.resume(crate::history::load_any(&path, CAPACITY).unwrap().blocks);
        assert_eq!(second.recent(&all, 10, 0), seen);
        second.offer(&denied("800.1", 502), None);
        assert_eq!(second.total(), 3);
    }

    #[test]
    fn watchers_get_what_they_may_see_never_block_and_are_bounded() {
        let mut f = Feed::default();
        let mine = f.watch(Viewer { uid: 503, session: None }).unwrap();
        f.offer(&denied("800.1", 502), None);
        f.offer(&denied("900.1", 503), None);
        let got: Vec<u64> = blocks(&mine).iter().map(|b| b.seq).collect();
        assert_eq!(got, vec![2]);
        // A full queue drops rather than waits.
        for _ in 0..WATCH_QUEUE + 10 {
            f.offer(&denied("900.1", 503), None);
        }
        assert!(f.dropped >= 10);
        drop(mine);
        // A few per user, and as many again for that user's agent sessions,
        // so neither another user nor an agent can take the notifier's place.
        let dev = |session: Option<&str>| Viewer {
            uid: 501,
            session: session.map(str::to_owned),
        };
        let mut held: Vec<_> = (0..WATCHERS_PER_USER).map(|_| f.watch(dev(None)).unwrap()).collect();
        // The notifier knows this refusal by how it begins.
        assert!(f.watch(dev(None)).is_err_and(|e| e.starts_with(WATCHERS_FULL)), "one more for the same user");
        held.push(f.watch(dev(Some("800.1"))).unwrap());
        held.push(f.watch(dev(Some("900.1"))).unwrap());
        assert!(f.watch(dev(Some("800.1"))).is_err(), "one more from that user's agent sessions");
        // And no more than WATCHERS in sessions in all.
        let mut uid = 1000;
        while held.len() - WATCHERS_PER_USER < WATCHERS {
            held.push(f.watch(Viewer { uid, session: Some(format!("{uid}.1")) }).unwrap());
            uid += u32::from(held.len() % WATCHERS_PER_USER == 0);
        }
        let one_more = Viewer { uid: 2000, session: Some("2000.1".into()) };
        assert!(f.watch(one_more.clone()).is_err_and(|e| e.starts_with(WATCHERS_FULL)));
        assert!(f.watch(Viewer { uid: 0, session: None }).is_ok(), "root's own, never counted there");
        held.pop();
        assert!(f.watch(one_more).is_ok(), "a gone watcher frees its place");
    }

    /// Other accounts, each with its
    /// sessions, however many, never take the developer's own places to
    /// watch, so its notifier always watches.
    #[test]
    fn other_accounts_never_take_the_notifiers_place_to_watch() {
        let mut f = Feed::default();
        let mut held = Vec::new();
        for uid in 601..=640u32 {
            held.push(f.watch(Viewer { uid, session: None }).unwrap());
            if let Ok(w) = f.watch(Viewer { uid, session: Some(format!("{uid}.1")) }) {
                held.push(w);
            }
        }
        assert!(f.watch(Viewer { uid: 650, session: Some("650.1".into()) }).is_err_and(|e| e.starts_with(WATCHERS_FULL)), "sessions are bounded");
        let notifier = f.watch(Viewer { uid: 501, session: None });
        assert!(notifier.is_ok(), "the developer's notifier: {:?}", notifier.err());
    }
}
