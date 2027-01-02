//! The blocks `guardd-linux` has made, for `guard log`, `guard status` and
//! the notifier, in the form `guardd` gives them on macOS
//! (`control::protocol::Block`), so the same `guard` reads both. A block is
//! a session's refused open of a protected file, its refused run of a program
//! that could make it root, its refused connection to what would act for it
//! outside the session, or a script's refused start of a coding agent,
//! built from the decision record. Linux applies no
//! exception and no pause and tells nothing yet, so every block is a refusal,
//! or one observe mode let through.
//!
//! Who sees what is `guardd`'s rule (`Viewer::sees` in
//! `crates/es-client/src/feed.rs`): a process inside a session sees only its
//! own session's blocks and its scripts'; any other process the blocks of
//! processes its user logged in to start, or runs as; root every block. The
//! caller's user comes from the socket, never from what it asks.
//!
//! Everything here is bounded and nothing waits: the newest [`CAPACITY`]
//! blocks are given, and a watcher that falls behind loses blocks rather
//! than slowing a decision. With the report socket, each block is also kept
//! in a file of root's beside it, mode 600, written on a thread of its own
//! ([`history_writer`]) and read back at the next start ([`load_history`]),
//! so the blocks outlive a restart of `guardd-linux`; the socket's folder is
//! in `/run`, so they do not outlive a reboot. Every refusal stays in the
//! decision log (`logging.rs`).

use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};

use control::protocol::{Block, Login, Outcome, Touch, WATCHERS_FULL};
use model::{Answer, EventKind, Record, Target, Verdict};
use policy::{Platform, Protected, Tier};

/// The most blocks kept, of every account: as many as one reply carries.
pub const CAPACITY: usize = control::protocol::MAX_LIMIT;
/// Watchers in sessions at once, every account's but root's. A user's own
/// outside every session are never counted here, so no other account and no
/// session can take the notifier's place. At most [`WATCH_QUEUE`] blocks of
/// at most a few KiB wait for each.
pub const WATCHERS: usize = 8;
/// Watchers of one user at once, with as many again for that user's
/// sessions: `guardd`'s limit.
pub const WATCHERS_PER_USER: usize = 2;
/// Blocks waiting for one watcher; past it, that watcher loses them.
pub const WATCH_QUEUE: usize = 256;
/// The longest text a block keeps of a path or a program, in bytes, as
/// `guardd` keeps it (`MAX_TEXT` in `crates/es-client/src/record.rs`).
pub const MAX_TEXT: usize = 1024;

/// Who is asking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Viewer {
    pub uid: u32,
    /// The caller's session, if it is inside one.
    pub session: Option<String>,
}

impl Viewer {
    pub fn sees(&self, b: &Block) -> bool {
        match &self.session {
            // Names start again at each start of guardd-linux, so the account
            // must match too.
            Some(s) => b.in_session(s) && (b.auid == self.uid || b.euid == self.uid),
            None => self.uid == 0 || b.auid == self.uid || b.euid == self.uid,
        }
    }

    /// The block as this viewer is shown it, if it may see it at all,
    /// as `crates/es-client/src/feed.rs`'s own `Viewer::shown` does: without it
    /// a session's own `guard log --json` would show a decoy's touch verbatim.
    /// A process in a session is never told that a file is a
    /// decoy (R-030): the probing tripwire's own block of a trip a decoy
    /// caused is hidden from it, whatever rule it honestly names in
    /// `detail` (`rule` is always `"tripwire"` for such a block; the real
    /// cause, R-030 or another rule it only marks, is read from
    /// `tripwire.from_canary`); a block built straight from a record
    /// whose own `rule` is R-030 (none yet on Linux, kept for when one
    /// is) is hidden the same way. Another rule's own block of a decoy
    /// is shown as that rule's alone, since `feed::block_shaped` already
    /// gives it no `canary` or `tripwire` mark of its own.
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

/// Who a refused process ran as: who logged in to start it, from
/// `/proc/PID/loginuid` (`u32::MAX` where no login is set), and its
/// effective user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Users {
    pub auid: u32,
    pub euid: u32,
}

/// The users a block of the process `pid` is for: its own while it runs, by
/// when it started, and its session's root's once it has ended, as a
/// short-lived program's often has, read now or as the session started;
/// root's alone where neither is known.
pub fn users_of<R: crate::procfs::Reader>(procs: &crate::procs::Procs<R>, files: &impl crate::opener::Files, pid: u32, start: Option<u64>, root: model::ProcessToken) -> Users {
    let none = Users { auid: u32::MAX, euid: u32::MAX };
    let whose = || procs.told_for_run(pid, start, root);
    for _ in 0..2 {
        let Some(p) = whose() else { break };
        let users = crate::opener::Facts::read(files, p, p, true).users.unwrap_or(none);
        // Read while it was still that process, and whole.
        if whose() == Some(p) && users.euid != u32::MAX {
            return users;
        }
    }
    procs.owner(root).unwrap_or(none)
}

/// Who a telling of what the process `pid` did says did it: that process while
/// it runs, by when it started, and its session's root once it has ended, or
/// the same process with its program unknown where both have; its program; and
/// [`users_of`].
pub fn maker<R: crate::procfs::Reader>(procs: &crate::procs::Procs<R>, files: &impl crate::opener::Files, pid: u32, start: Option<u64>, root: model::ProcessToken) -> (u32, String, Users) {
    let by = procs.told_for_run(pid, start, root);
    let exe = by.map_or_else(|| crate::telling::UNKNOWN.to_owned(), |p| crate::opener::Facts::read(files, p, p, false).exe);
    (by.unwrap_or(pid), exe, users_of(procs, files, pid, start, root))
}

/// Whether `b` is the same try to become root as `last`. A shell such as
/// `dash`, and Python, go on to the next folder of the PATH when a program is
/// refused, and where `/bin` is a link to `/usr/bin` that is the same program
/// again. The decision log keeps both.
fn tried_again(last: &Block, b: &Block) -> bool {
    const AT_ONCE_MS: u64 = 1_000;
    let same = |x: &Block| (x.pid, x.session.clone(), x.rule.clone(), x.event.clone(), x.file.clone(), x.outcome);
    b.rule == policy::privilege::RULE && matches!(b.event.as_str(), "sudo" | "su" | "raise") && b.unix_ms.saturating_sub(last.unix_ms) < AT_ONCE_MS && same(last) == same(b)
}

/// Whether a decision in the session `tag`, `before` a foothold switch
/// shaped it and `after`, is told as a block: a refusal the switch set to
/// told turned into a notice (`policy::footholds::Switches::shape_on`), in
/// a session of code from outside or one held inside it, whose profile
/// alone refuses asking another application to act
/// (`model::Profile::asking_refused`); so the worker reads its opener's
/// users for it, as for a refusal. A notice the rule gave of its own is not
/// one.
pub fn told_block(tag: Option<&model::AgentTag>, before: Verdict, after: Verdict) -> bool {
    before == Verdict::Deny && after == Verdict::Log && tag.is_some_and(|t| t.profile().asking_refused)
}

/// Whether a notice of `rule`'s own on `event`, let through in a session, is a
/// block told, which no foothold switch made: an agent's reach beyond its
/// lists (R-023) and its sign-in over SSH (R-039), a record of what
/// happened (R-044), a disguised name or program (R-045), a program run from an
/// open file or a hidden attribute (R-046), a module the kernel was asked for
/// (R-047), a write to a history file (R-100),
/// a read of a system secret (R-101), a device node (R-102) and a program a
/// table names (R-103), an agent's read of a shell's history (R-022), and many files changed slowly (R-014). The worker asks it too, since such a block needs its
/// opener's users, read before the answer.
pub fn told_alone(rule: &str, event: EventKind) -> bool {
    [
        policy::net::RULE,
        policy::hosts::RULE,
        policy::traces::RULE,
        policy::disguise::RULE,
        policy::records::RULE,
        policy::system::RULE,
        policy::tools::RULE,
        policy::devices::RULE,
        policy::bulk::RULE,
        policy::reads::RULE,
        policy::modules::RULE,
    ]
    .contains(&rule)
        || (rule == policy::evade::RULE && matches!(event, EventKind::AuthExec | EventKind::AuthSetextattr))
}

/// [`told_alone`], and R-013's notice of a change to a file that ordinary work
/// changes as well (`policy::packaged`), which its path tells from its other
/// notices.
pub fn told_of(rule: &str, event: EventKind, target: &Target) -> bool {
    told_alone(rule, event) || rule == policy::persist::RULE && matches!(target, Target::File { path, .. } if packaged(event, path).is_some())
}

/// What `policy::packaged` says of `path`, changed as `event` says: of one
/// removed or moved, what its loss is too.
fn packaged(event: EventKind, path: &str) -> Option<policy::packaged::Kind> {
    match event {
        EventKind::AuthUnlink | EventKind::AuthRename => policy::packaged::removed_on(Platform::Linux, path),
        _ => policy::packaged::kind_on(Platform::Linux, path),
    }
}

/// The block a decision record describes, if it describes one: a session's
/// open of a protected file, or a script's start of a coding agent, that
/// was refused or that observe mode let through. `file_id` is the opened
/// file's device and inode. `seq` is left 0 for the feed to number. The
/// worker asks [`block_shaped`], which says whether a switch shaped it.
#[cfg(test)]
pub fn block_of(rec: &Record, users: Users, file_id: Option<(u64, u64)>, unix_ms: u64) -> Option<Block> {
    block_shaped(rec, users, file_id, unix_ms, false)
}

/// [`block_of`], for a record whose decision a foothold switch set to told
/// may have shaped: `shaped` where it turned the rule's refusal into a
/// notice ([`told_block`]), which in a session of code from outside or one
/// held inside it is a block told, as the Mac's feed has it, so that
/// `guard notify` tells it as the session's profile says.
pub fn block_shaped(rec: &Record, users: Users, file_id: Option<(u64, u64)>, unix_ms: u64, shaped: bool) -> Option<Block> {
    let agent = rec.agent.as_ref()?;
    let rule = rec.rule.as_deref()?;
    let outcome = match (rec.sent, rec.would) {
        (Answer::Deny, _) => Outcome::Denied,
        (Answer::Allow, Verdict::Deny) => Outcome::WouldDeny,
        (Answer::Allow, _) if rec.guard == Some(model::Guard::Exception) => Outcome::AllowedByException,
        (Answer::Allow, _) if rec.guard == Some(model::Guard::Pause) => Outcome::ObservedWhilePaused,
        (Answer::Allow, Verdict::Log) if told_of(rule, rec.event, &rec.target) => Outcome::Told,
        (Answer::Allow, Verdict::Log) if shaped && told_block(Some(agent), Verdict::Deny, rec.would) => Outcome::Told,
        _ => return None,
    };
    // One that a package manager made is told as all of them.
    let joined = rec.args.first().and_then(|a| policy::packaged::of_what(a));
    let packaged = |at: &str| packaged(rec.event, at).filter(|_| rule == policy::persist::RULE).map(|k| joined.unwrap_or(k).protected());
    let (event, file, alias_of, protected) = match (rec.event, &rec.target) {
        (EventKind::AuthOpen, Target::File { path, alias_of }) => {
            let at = alias_of.as_deref().unwrap_or(path);
            let p = if rule == policy::CLOSED.rule {
                Some(policy::CLOSED)
            } else if rule == policy::disguise::RULE {
                None
            } else if rule == policy::bulk::RULE {
                // A session's open for writing counted past R-014's limit.
                Some(policy::bulk::BULK)
            } else if rule == policy::devices::RULE {
                // A device node, by its numbers.
                Some(policy::devices::DEVICE)
            } else if rule == policy::reads::RULE {
                // What scripts read, by the file the rule names it as.
                Some(policy::reads::protected_for_on(Platform::Linux, at))
            } else if rule == policy::traces::RULE {
                Some(policy::traces::TRACES)
            } else if rule == policy::records::RULE {
                policy::records::block_protected(Platform::Linux, at)
            } else if rule == policy::system::RULE {
                // By its place; a decoy a check named is known by its inode
                // alone, which no table names.
                Some(policy::protected_on(Platform::Linux, at).filter(|p| policy::system::is_system(*p)).unwrap_or(policy::system::SYSTEM_KEYS))
            } else {
                packaged(at).or_else(|| policy::protected_on(Platform::Linux, at))
            };
            ("open", path.clone(), alias_of.clone(), p)
        }
        // A record of what happened removed, or moved away or over, told
        // after it was made (R-044).
        (EventKind::AuthUnlink | EventKind::AuthRename, Target::File { path, alias_of }) if rule == policy::traces::RULE => {
            (if rec.event == EventKind::AuthUnlink { "delete" } else { "rename" }, path.clone(), alias_of.clone(), Some(policy::traces::TRACES))
        }
        // A file that installing a package changes too, told after the change.
        (EventKind::AuthUnlink | EventKind::AuthRename | EventKind::AuthCreate, Target::File { path, .. }) if rec.would == Verdict::Log && let Some(p) = packaged(path) => {
            let event = match rec.event {
                EventKind::AuthUnlink => "delete",
                EventKind::AuthCreate => "create",
                _ => "rename",
            };
            (event, path.clone(), None, Some(p))
        }
        // A session's rename or link of a folder that holds credentials, or
        // of a credential, or one over either, named by the end the rule
        // protects.
        (EventKind::AuthRename | EventKind::AuthLink, Target::Move { source, destination, .. }) if policy::held::RULES.contains(&rule) => {
            let at = |p: &str| {
                policy::protected_on(Platform::Linux, p)
                    .or_else(|| policy::holds_protected_on(Platform::Linux, p))
                    .filter(|p| p.rule == rule)
            };
            let (end, p) = match (at(source), at(destination)) {
                (None, Some(p)) => (destination, Some(p)),
                (p, _) => (source, p.or((rule == policy::FOLDER.rule).then_some(policy::FOLDER))),
            };
            (if rec.event == EventKind::AuthLink { "link" } else { "rename" }, end.clone(), None, p)
        }
        // A counted change the kernel refused (R-014), by the names it gave,
        // which are no whole paths: as the Mac's feed has it, a rename over a
        // file by the file it would have replaced, and any other by its source.
        (EventKind::AuthUnlink | EventKind::AuthTruncate, Target::File { path, alias_of }) if rule == policy::bulk::RULE => {
            let home = rec.args.first().is_some_and(|a| a == policy::bulk::home::HOME);
            let p = if home { policy::bulk::home::PROTECTED } else { policy::bulk::BULK };
            (if rec.event == EventKind::AuthUnlink { "delete" } else { "truncate" }, path.clone(), alias_of.clone(), Some(p))
        }
        (EventKind::AuthRename | EventKind::AuthLink, Target::Move { source, destination, counted_destination, .. }) if rule == policy::bulk::RULE => {
            let event = if rec.event == EventKind::AuthRename { "rename" } else { "link" };
            // Many files given one new ending, told after the rename.
            let given = rec.args.first().is_some_and(|a| policy::bulk::Renamed::read(a).is_some());
            (event, if *counted_destination { destination } else { source }.clone(), None, Some(if given { policy::bulk::RENAMED } else { policy::bulk::BULK }))
        }
        (EventKind::AuthExec, Target::Process(p)) if rule == policy::START_AGENT.rule => {
            ("exec", p.path.clone(), None, Some(policy::START_AGENT))
        }
        (EventKind::AuthExec, Target::Process(p)) if rule == policy::disguise::RULE => ("exec", p.path.clone(), None, None),
        // A program that could make the session root (R-027), by its name
        // where it has words of its own.
        (EventKind::AuthExec, Target::Process(p)) if rule == policy::privilege::RULE => {
            let event = match p.path.as_str() {
                "/usr/bin/sudo" => "sudo",
                "/usr/bin/su" => "su",
                _ => "raise",
            };
            (event, p.path.clone(), None, Some(policy::privilege::ROOT))
        }
        (EventKind::AuthExec, Target::Process(p)) if rule == policy::tools::RULE => ("exec", p.path.clone(), None, Some(policy::tools::PROGRAM)),
        (EventKind::AuthUipcConnect, Target::Socket { path, alias_of }) if rule == policy::net::RULE => {
            ("connect", path.clone(), alias_of.clone(), Some(policy::net::NETWORK))
        }
        // How much a session has sent to a place, or to several.
        (EventKind::NotifySent, Target::Socket { path, alias_of }) if rule == policy::net::RULE => {
            (policy::net::SENT, path.clone(), alias_of.clone(), Some(policy::net::NETWORK))
        }
        (EventKind::AuthUipcConnect, Target::Socket { path, alias_of }) if rule == policy::hosts::RULE => {
            ("connect", path.clone(), alias_of.clone(), Some(policy::hosts::SIGNIN))
        }
        // A connection out of the session: to an SSH agent or a terminal's
        // server, in the words the Mac has for them, or to what would start a
        // program outside it, by the name asked for where it was the bus.
        (EventKind::AuthUipcConnect, Target::Socket { path, alias_of }) if policy::outside::connected(rule).is_some() => {
            let event = if rule == policy::AGENT_SOCKET.rule || rule == policy::outside::TERMINAL_RULE { "connect" } else { "connect_out" };
            // R-016's server, as its record names it when it is no multiplexer.
            let server = rec.args.first().and_then(|a| policy::outside::Server::from_name(a)).filter(|_| rule == policy::outside::TERMINAL_RULE);
            (event, path.clone(), alias_of.clone(), server.map(policy::outside::Server::protected).or_else(|| policy::outside::connected(rule)))
        }
        // Many files changed over an hour (R-014), no one of them known: the
        // file is the session's own program.
        (EventKind::NotifyBulkChange, Target::Process(p)) if rule == policy::bulk::RULE => (policy::bulk::MANY, p.path.clone(), None, Some(policy::bulk::BULK)),
        // A session's run of a program from an open file (R-046), by the name
        // the kernel gave it.
        (EventKind::AuthExec, Target::Process(p)) if rule == policy::evade::RULE => ("exec_fd", p.path.clone(), None, Some(policy::evade::EVADE)),
        // And its set of a large attribute, named by the attribute: the hook
        // gives no path.
        (EventKind::AuthSetextattr, Target::File { path, .. }) if rule == policy::evade::RULE => ("setxattr", path.clone(), None, Some(policy::evade::EVADE)),
        // A module a session from outside asked the kernel for (R-047), by the
        // name the kernel was asked for.
        (EventKind::AuthModuleRequest, Target::File { path, .. }) if rule == policy::modules::RULE => ("module", path.clone(), None, Some(policy::modules::MODULE)),
        _ => return None,
    };
    // The network layer's record (R-023) carries the class its destination
    // was given in its one argument, as R-016's carries the server it
    // judged; every other rule here keeps no detail.
    // An amount's record, whose detail is its two, is read whole.
    let detail = if rule == policy::hosts::RULE || rec.event == EventKind::NotifySent { Some(rec.args.join(" ")) } else { (rule == policy::net::RULE || rule == policy::disguise::RULE).then(|| rec.args.first().cloned()).flatten() };
    // R-046's size of an attribute, the record's second argument.
    let detail = if rule == policy::evade::RULE { rec.args.get(1).cloned() } else { detail };
    // A block of R-103 names in its detail what the command does, or the class
    // of the program by its name.
    // R-014's says which refusal it was, or for the change that passed the
    // limit where a move went.
    let detail = match &rec.target {
        Target::Move { destination, counted_destination: false, .. } if rule == policy::bulk::RULE && rec.args.is_empty() => Some(format!("{event} to {destination}")),
        _ if rule == policy::bulk::RULE => rec.args.first().cloned(),
        Target::Process(p) if rule == policy::tools::RULE => rec.args.first().cloned().or_else(|| policy::tools::class_of(&p.path).map(|(c, _)| c.name().to_owned())),
        // R-102's record names the node's class, and for a raw node whether it was written.
        Target::File { .. } if rule == policy::devices::RULE => rec.args.first().map(|_| rec.args.join(" ")),
        _ => detail,
    };
    let text = |s: String| cap_text(s, MAX_TEXT);
    Some(Block {
        canary: None,
        seq: 0,
        ts: rec.ts.clone(),
        unix_ms,
        event: event.to_owned(),
        outcome,
        rule: text(rule.to_owned()),
        what: if rule == policy::disguise::RULE { policy::disguise::WHAT } else { protected.map_or("protected file", |p: Protected| p.what) }.to_owned(),
        credential: if rule == policy::disguise::RULE { "disguise" } else { protected.map_or("unknown", |p| p.credential.name()) }.to_owned(),
        tier: match protected.map(|p| p.tier) {
            Some(Tier::One) => 1,
            _ => 0,
        },
        file: text(file),
        alias_of: alias_of.map(text),
        device: file_id.map(|(d, _)| d),
        inode: file_id.map(|(_, i)| i),
        process: if rec.actor.path == "(ended)" { "a program that has ended".to_owned() } else { text(rec.actor.path.clone()) },
        pid: rec.actor.pid,
        auid: users.auid,
        euid: users.euid,
        signing_id: None,
        team_id: None,
        platform: false,
        cdhash: None,
        cs_flags: None,
        session: agent.session.clone(),
        kind: agent.kind,
        // Linux has no self-test of its own yet to exempt
        // (`control::tripwire::is_probe`'s own path check has no Linux
        // variant either), so this is never read in anger; `false`
        // never risks a false exemption, which `true` could.
        root_actor: false,
        detail: detail.map(text),
        outer: agent.outer.clone(),
        tripwire: None,
        analyser: None,
    })
}

/// `s` cut to at most `max` bytes, on a character boundary.
pub(crate) fn cap_text(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// What a watcher is sent: a block, or a decoy touched outside every
/// session (R-030), ported from `crates/es-client/src/feed.rs`'s own
/// `Item`. A watcher's own queue is bounded (`WATCH_QUEUE`).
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
    /// When it began to watch, in seconds since the epoch.
    since_unix: u64,
}

/// The blocks kept, and who watches for new ones.
#[derive(Default)]
pub struct Feed {
    ring: VecDeque<Block>,
    total: u64,
    /// Blocks made since this start.
    since_start: u64,
    /// The highest number of a block kept from before this start, which no
    /// viewer inside a session is shown, since names start again.
    resumed_to: u64,
    /// Of the blocks made since this start, how many no session is ever
    /// shown, the analyser's and the decoys', which take no number from what a
    /// session is told.
    hidden: u64,
    /// What each session's hooks have been told of.
    marks: control::hooks::Marks,
    /// When each kind of agent's hook last asked.
    pub asked: control::hooks::Asked,
    watchers: Vec<Watcher>,
    /// Blocks a watcher's full queue could not take.
    pub dropped: u64,
    /// Where each block is kept for the next start, if anywhere.
    history: Option<dlog::Writer<Block>>,
}

/// The size at which the kept blocks' file rotates, and the earlier files
/// kept, as `guardd` keeps its block history
/// (`crates/es-client/src/history.rs`).
pub const HISTORY_MAX_BYTES: u64 = 2 * 1024 * 1024;
/// The kept blocks' file, beside the report socket.
pub const HISTORY_FILE: &str = "blocks.jsonl";
pub const HISTORY_KEEP: usize = 1;
/// Blocks queued for the history's writer before one is dropped.
pub const HISTORY_QUEUE: usize = 4096;
/// A kept line longer than this is skipped unread.
pub const HISTORY_MAX_LINE: usize = 64 * 1024;

/// The writer that keeps each block at `path`, on a thread of its own,
/// making each file with mode 600, root's alone for the daemon.
pub fn history_writer(path: &std::path::Path) -> std::io::Result<dlog::Writer<Block>> {
    let rotation = dlog::Rotation { max_bytes: HISTORY_MAX_BYTES, keep: HISTORY_KEEP };
    dlog::Writer::spawn_with_mode(path, HISTORY_QUEUE, Some(rotation), 0o600)
}

/// What [`load_history`] read back.
#[derive(Debug, Default)]
pub struct Loaded {
    /// The newest blocks, oldest first, each numbered above the one before.
    pub blocks: Vec<Block>,
    /// Lines that did not read, or were numbered out of order.
    pub skipped: usize,
}

/// How a kept file is opened: as root, only one root alone can have
/// written (`control::trust::open_trusted`).
pub type Open<'a> = &'a dyn Fn(&std::path::Path) -> std::io::Result<std::fs::File>;

/// Read the blocks kept at `path` and its earlier file, the newest
/// [`CAPACITY`].
pub fn load_history(path: &std::path::Path, open: Open<'_>) -> std::io::Result<Loaded> {
    use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
    // The most read from the end of one file: no more is written to one.
    const MAX_READ: u64 = HISTORY_MAX_BYTES + HISTORY_MAX_LINE as u64;
    let mut earlier = path.as_os_str().to_owned();
    earlier.push(".1");
    let mut kept: VecDeque<Block> = VecDeque::new();
    let (mut skipped, mut last) = (0usize, 0u64);
    for f in [std::path::PathBuf::from(earlier), path.to_path_buf()] {
        match std::fs::symlink_metadata(&f) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
            Ok(_) => {}
        }
        let mut file = open(&f)?;
        let len = file.metadata()?.len();
        // Only the newest part of an oversized file, from its first whole line.
        let mut torn = len > MAX_READ;
        if torn {
            file.seek(SeekFrom::Start(len - MAX_READ))?;
        }
        let mut reader = BufReader::new(file);
        loop {
            let mut line = Vec::new();
            if (&mut reader).take(HISTORY_MAX_LINE as u64 + 1).read_until(b'\n', &mut line)? == 0 {
                break;
            }
            if line.len() > HISTORY_MAX_LINE && line.last() != Some(&b'\n') {
                // The rest of an overlong line, unkept.
                let mut rest = Vec::new();
                (&mut reader).take(MAX_READ).read_until(b'\n', &mut rest)?;
                skipped += 1;
                torn = false;
                continue;
            }
            if std::mem::take(&mut torn) || line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            match serde_json::from_slice::<Block>(&line) {
                Ok(b) if b.seq > last => {
                    last = b.seq;
                    if kept.len() == CAPACITY {
                        kept.pop_front();
                    }
                    kept.push_back(b);
                }
                _ => skipped += 1,
            }
        }
    }
    Ok(Loaded { blocks: kept.into(), skipped })
}

impl Feed {
    /// Keep `b`, numbered after the last, and pass it to every watcher that
    /// may see it. Never waits.
    pub fn offer(&mut self, mut b: Block) {
        if self.ring.iter().rev().take(8).any(|last| tried_again(last, &b)) {
            return;
        }
        self.total += 1;
        self.since_start += 1;
        self.hidden += u64::from(b.never_shown_to_a_session());
        b.seq = self.total;
        // What a session is told this block's number is, among those it can
        // be shown, so that one it is never shown leaves no gap.
        let number = self.total - self.hidden;
        if let Some(h) = &self.history {
            // Never waits: a full queue drops the line, and the writer counts it.
            h.log(b.clone());
        }
        let mut dropped = 0;
        self.watchers.retain(|w| {
            let Some(shown) = w.viewer.shown(&b) else {
                return true;
            };
            let shown = if w.viewer.session.is_some() { Block { seq: number, ..shown } } else { shown };
            match w.tx.try_send(Item::Block(shown)) {
                Ok(()) => true,
                Err(TrySendError::Full(_)) => {
                    dropped += 1;
                    true
                }
                Err(TrySendError::Disconnected(_)) => false,
            }
        });
        self.dropped += dropped;
        if self.ring.len() == CAPACITY {
            self.ring.pop_front();
        }
        self.ring.push_back(b);
    }

    /// The latest block's seq, of every user: numbered on across restarts
    /// from the blocks kept. What a caller is told is [`Feed::total_for`].
    #[cfg(test)]
    pub fn total(&self) -> u64 {
        self.total
    }

    /// The latest block's number as `viewer` is told it: a session's leaves
    /// out the blocks it is never shown, so that nothing it can read moves
    /// for one.
    pub fn total_for(&self, viewer: &Viewer) -> u64 {
        if viewer.session.is_some() { self.total.saturating_sub(self.hidden) } else { self.total }
    }

    /// Each block kept with the number a session is told it by: its place
    /// among the blocks made since this start that it can be shown, a block
    /// it is never shown taking none.
    fn numbered(&self) -> Vec<(u64, &Block)> {
        let kept = self.ring.iter().filter(|b| b.seq > self.resumed_to && b.never_shown_to_a_session()).count() as u64;
        let mut gone = self.hidden.saturating_sub(kept);
        self.ring
            .iter()
            .map(|b| {
                gone += u64::from(b.seq > self.resumed_to && b.never_shown_to_a_session());
                (b.seq.saturating_sub(gone), b)
            })
            .collect()
    }

    /// Blocks made since this start, of every user.
    #[cfg(test)]
    pub fn since_start(&self) -> u64 {
        self.since_start
    }

    /// Take back the blocks kept from before this start, oldest first, each
    /// numbered above the one before: the newest [`CAPACITY`] go back in the
    /// ring, and new blocks are numbered after them. Called once, before any
    /// block is offered.
    pub fn resume(&mut self, earlier: Vec<Block>) {
        let skip = earlier.len().saturating_sub(CAPACITY);
        for b in earlier.into_iter().skip(skip) {
            if b.seq <= self.total {
                continue;
            }
            self.total = b.seq;
            self.resumed_to = b.seq;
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

    /// Stop keeping blocks, and hand back the writer to be finished. The
    /// daemon never stops but by exiting, so only the tests call it.
    #[cfg(test)]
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
                .filter(|(n, b)| b.seq > self.resumed_to && *n > after)
                .filter_map(|(n, b)| viewer.shown(b).map(|shown| Block { seq: n, ..shown }))
                .take(limit)
                .collect();
            out.reverse();
            return out;
        }
        let this_start = |b: &Block| viewer.session.is_none() || b.seq > self.resumed_to;
        let mut out: Vec<Block> =
            self.ring.iter().rev().filter(|b| b.seq > after && this_start(b)).filter_map(|b| viewer.shown(b)).take(limit).collect();
        out.reverse();
        out
    }

    /// The hook before the tool call `call`, from inside a session; false
    /// outside any.
    pub fn begin(&mut self, viewer: &Viewer, call: &str) -> bool {
        let Some(session) = viewer.session.as_deref() else { return false };
        self.marks.begin(session, call, self.total);
        true
    }

    /// The hook after a tool call, or one that names none: its session's
    /// refusals since, as `control::hooks` keeps them. None outside any
    /// session.
    pub fn why(&mut self, viewer: &Viewer, call: Option<&str>, now_ms: u64) -> Option<Vec<Block>> {
        let session = viewer.session.as_deref()?;
        let window = match call {
            Some(call) => self.marks.call(session, call, self.total, now_ms),
            None => self.marks.uncalled(session, self.ring.back().map(|b| b.seq)),
        };
        Some(control::hooks::refusals(self.numbered().into_iter().filter(|(_, b)| viewer.sees(b)), session, window))
    }

    /// The blocks kept that `viewer` may see, and of those the ones made
    /// since this start: root's of every account, anyone else's its own, so
    /// no account is given a count of another's.
    pub fn counts(&self, viewer: &Viewer) -> (u64, u64) {
        if viewer.uid == 0 && viewer.session.is_none() {
            return (self.total, self.since_start);
        }
        let this_start = |b: &Block| viewer.session.is_none() || b.seq > self.resumed_to;
        // A session is counted what it may be shown, so no count moves for
        // an alert of the analyser's or a touch of a decoy.
        let seen = self.ring.iter().filter(|b| viewer.sees(b) && this_start(b) && (viewer.session.is_none() || !b.never_shown_to_a_session()));
        seen.fold((0, 0), |(all, since), b| (all + 1, since + u64::from(b.seq > self.resumed_to)))
    }

    /// Since when, in seconds since the epoch, a watcher of `uid` outside any
    /// session has watched, the longest-standing, as a notifier watches;
    /// None when none does. A session's watch is not its account's notifier.
    pub fn watched_since(&mut self, uid: u32) -> Option<u64> {
        self.drop_gone();
        self.watchers.iter().filter(|w| w.viewer.uid == uid && w.viewer.session.is_none()).map(|w| w.since_unix).min()
    }

    /// Drop watchers whose reader has gone: the probe, which readers skip,
    /// finds them.
    fn drop_gone(&mut self) {
        self.watchers.retain(|w| !matches!(w.tx.try_send(Item::Block(probe())), Err(TrySendError::Disconnected(_))));
    }

    /// Tell watchers that may hear it of a decoy touched outside every
    /// session ([`Viewer::hears`]). It is no block, and is not numbered.
    pub fn tell_touch(&mut self, t: &Touch) {
        self.tell(|v| v.hears(t).then(|| Item::Touch(t.clone())));
    }

    /// Tell every watcher outside a session of a remote login from a new place.
    pub fn tell_login(&mut self, l: &Login) {
        self.tell(|v| v.session.is_none().then(|| Item::Login(l.clone())));
    }

    /// Send each watcher the item `of` gives for it, if any.
    fn tell(&mut self, of: impl Fn(&Viewer) -> Option<Item>) {
        let mut dropped = 0;
        self.watchers.retain(|w| {
            let Some(item) = of(&w.viewer) else { return true };
            match w.tx.try_send(item) {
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

    /// Watch new blocks `viewer` may see. Refused when [`WATCHERS`] are
    /// already watching, or [`WATCHERS_PER_USER`] of the viewer's own: its
    /// user's, counted apart for processes in sessions, so no user can take
    /// every place and no session its developer's, as `guardd` limits them.
    pub fn watch(&mut self, viewer: Viewer) -> Result<Receiver<Item>, String> {
        // Watchers whose reader has gone are dropped now, rather than at the
        // next block.
        self.drop_gone();
        let shared = |v: &Viewer| v.session.is_some() && v.uid != 0;
        if shared(&viewer) && self.watchers.iter().filter(|w| shared(&w.viewer)).count() >= WATCHERS {
            return Err(format!("{WATCHERS_FULL} ({WATCHERS})"));
        }
        let alike = |w: &&Watcher| w.viewer.uid == viewer.uid && w.viewer.session.is_some() == viewer.session.is_some();
        if self.watchers.iter().filter(alike).count() >= WATCHERS_PER_USER {
            return Err(format!("{WATCHERS_FULL} for this user ({WATCHERS_PER_USER})"));
        }
        let (tx, rx) = mpsc::sync_channel(WATCH_QUEUE);
        let since_unix = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        self.watchers.push(Watcher { viewer, tx, since_unix });
        Ok(rx)
    }
}

/// A block with seq 0, which a watcher's reader skips: sent only to find
/// watchers that have gone.
pub fn probe() -> Block {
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
mod tests {
    use super::*;
    use model::{AgentKind, AgentTag, Mode, Outer, ProcessInfo};

    fn tag(session: &str, kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: session.into(), root_token: crate::procs::token(800, 1), outer: None }
    }

    /// A record as `decide::record` writes one: an open of `path` by `cat`,
    /// in `session` if any, answered `sent` for `would` under `rule`.
    fn open(session: Option<&str>, path: &str, alias_of: Option<&str>, sent: Answer, would: Verdict, rule: Option<&str>) -> Record {
        Record {
            late: false,
            mach_time: None,
            project: None,
            claimed_package: None,
            wrote: false,
            trunc: false,
            schema: model::SCHEMA,
            ts: "2026-11-26T10:00:00.000001Z".into(),
            run: "linux-2026-11-26T09:59:00".into(),
            seq: 4,
            mode: if sent == Answer::Deny || would != Verdict::Deny { Mode::Enforce } else { Mode::Observe },
            event: EventKind::AuthOpen,
            msg_version: 0,
            actor: ProcessInfo { pid: 812, token: crate::procs::token(812, 3), path: "/usr/bin/cat".into(), signing_id: None, team_id: None, code: None },
            target: Target::File { path: path.into(), alias_of: alias_of.map(str::to_owned) },
            parent_token: None,
            responsible_token: None,
            agent: session.map(|s| tag(s, AgentKind::ClaudeCode)),
            marker: None,
            would,
            sent,
            cache: false,
            rule: rule.map(str::to_owned),
            latency_us: 30,
            case: None,
            canary: None,
            guard: None,
            credential_env: Vec::new(),
            tripwire: Vec::new(),
            npm_lifecycle_event: None,
            build_env: None,
            args: Vec::new(),
        }
    }

    /// A record as `run.rs`'s `tell_net` writes one: a connection or send
    /// of `curl` to `path`, in `session` if any, with `args` carrying the
    /// class's reason where one is given.
    fn connect(session: Option<&str>, path: &str, args: Vec<String>, sent: Answer, would: Verdict) -> Record {
        Record {
            args,
            event: EventKind::AuthUipcConnect,
            target: Target::Socket { path: path.into(), alias_of: None },
            actor: ProcessInfo { pid: 4242, token: crate::procs::token(4242, 1), path: "/usr/bin/curl".into(), signing_id: None, team_id: None, code: None },
            rule: Some(policy::net::RULE.to_owned()),
            ..open(session, "", None, sent, would, None)
        }
    }

    const ME: Users = Users { auid: 1000, euid: 1000 };

    fn denied(session: &str) -> Record {
        open(Some(session), "/home/dev/.aws/credentials", None, Answer::Deny, Verdict::Deny, Some("R-001"))
    }

    fn block(session: &str, users: Users) -> Block {
        block_of(&denied(session), users, Some((2049, 42)), 5_000).expect("a block")
    }

    /// A read the developer's exception or pause let through is a block that
    /// says so; the same read let through by neither is none.
    #[test]
    fn a_read_a_guard_let_through_is_a_block_that_says_which() {
        for (would, guard, want) in [
            (Verdict::Allow, Some(model::Guard::Exception), Some(Outcome::AllowedByException)),
            (Verdict::Log, Some(model::Guard::Pause), Some(Outcome::ObservedWhilePaused)),
            (Verdict::Allow, None, None),
        ] {
            let rec = Record { guard, ..open(Some("800.1"), "/home/dev/.aws/credentials", None, Answer::Allow, would, Some("R-001")) };
            assert_eq!(block_of(&rec, ME, Some((2049, 42)), 5_000).map(|b| b.outcome), want);
        }
    }

    #[test]
    fn a_sessions_refused_open_is_a_block_named_as_guardd_names_it() {
        let b = block("800.1", ME);
        assert_eq!((b.event.as_str(), b.outcome, b.rule.as_str()), ("open", Outcome::Denied, "R-001"));
        assert_eq!((b.what.as_str(), b.credential.as_str(), b.tier), ("AWS credentials", "aws", 1));
        assert_eq!((b.file.as_str(), b.alias_of.as_deref(), b.device, b.inode), ("/home/dev/.aws/credentials", None, Some(2049), Some(42)));
        assert_eq!((b.process.as_str(), b.tool(), b.pid, b.auid, b.euid), ("/usr/bin/cat", "cat", 812, 1000, 1000));
        assert_eq!((b.session.as_str(), b.kind, b.seq, b.unix_ms), ("800.1", AgentKind::ClaudeCode, 0, 5_000));
        assert_eq!(b.ts, "2026-11-26T10:00:00.000001Z");
        // Linux programs carry no signature Guard reads.
        assert!(b.signing_id.is_none() && b.team_id.is_none() && b.cdhash.is_none() && b.cs_flags.is_none() && !b.platform);
        // An SSH key is Tier 0, as on macOS.
        let key = open(Some("800.1"), "/home/dev/.ssh/id_ed25519", None, Answer::Deny, Verdict::Deny, Some("R-002"));
        let k = block_of(&key, ME, None, 1).expect("a block");
        assert_eq!((k.credential.as_str(), k.tier, k.what.as_str()), ("ssh_key", 0, policy::SSH.what));
    }

    /// R-023: a session's refused connection is a block naming the
    /// destination it reached for, the network credential and the class
    /// its one argument carries; a told one, an agent's reach beyond its
    /// lists, is a block told; one with no argument carries no detail.
    #[test]
    fn a_sessions_refused_connection_is_a_block_naming_the_destination_and_class() {
        let reason = "a destination beyond this machine that is on none of the session's lists";
        let r = connect(Some("900.1"), "tcp:93.184.216.34:443", vec![reason.to_owned()], Answer::Deny, Verdict::Deny);
        let b = block_of(&r, ME, None, 9_000).expect("a block");
        assert_eq!((b.event.as_str(), b.outcome, b.rule.as_str()), ("connect", Outcome::Denied, policy::net::RULE));
        assert_eq!((b.what.as_str(), b.credential.as_str(), b.tier), ("network connection", "network", 0));
        assert_eq!((b.file.as_str(), b.detail.as_deref()), ("tcp:93.184.216.34:443", Some(reason)));
        assert_eq!((b.process.as_str(), b.pid), ("/usr/bin/curl", 4242));
        let told = connect(Some("900.1"), "tcp:1.2.3.4:80", vec!["a destination beyond this machine".into()], Answer::Allow, Verdict::Log);
        assert_eq!(block_of(&told, ME, None, 1).map(|b| b.outcome), Some(Outcome::Told));
        let bare = connect(Some("900.1"), "tcp:1.2.3.4:80", Vec::new(), Answer::Deny, Verdict::Deny);
        assert_eq!(block_of(&bare, ME, None, 1).and_then(|b| b.detail), None);
        // The developer's own, outside every session, is no block.
        let own = connect(None, "tcp:1.2.3.4:80", vec![reason.to_owned()], Answer::Deny, Verdict::Deny);
        assert!(block_of(&own, ME, None, 1).is_none());
    }

    /// R-045: a session's write of a name that tells is a block told, with
    /// the tell in its detail and no credential, and never one for the
    /// developer's own, nor for a refusal under the rule, which it never makes.
    #[test]
    fn a_sessions_told_disguised_name_is_a_block_told_naming_its_tell() {
        let name = "/home/dev/invoice\u{202e}gpj.sh";
        let mut r = open(Some("900.1"), name, None, Answer::Allow, Verdict::Log, Some(policy::disguise::RULE));
        r.args = vec![policy::disguise::Tell::BidiControl.name().to_owned()];
        let b = block_of(&r, ME, Some((2049, 7)), 9_000).expect("a block");
        assert_eq!((b.event.as_str(), b.outcome, b.rule.as_str()), ("open", Outcome::Told, policy::disguise::RULE));
        assert_eq!((b.what.as_str(), b.credential.as_str(), b.tier), (policy::disguise::WHAT, "disguise", 0));
        assert_eq!((b.file.as_str(), b.alias_of.as_deref(), b.detail.as_deref()), (name, None, Some("bidi_control")));
        // A file in a credential's folder is no credential's block under this rule.
        let inside = open(Some("900.1"), "/home/dev/.aws/x ", None, Answer::Allow, Verdict::Log, Some(policy::disguise::RULE));
        assert_eq!(block_of(&inside, ME, None, 1).map(|b| (b.credential, b.what)), Some(("disguise".to_owned(), policy::disguise::WHAT.to_owned())));
        let own = open(None, name, None, Answer::Allow, Verdict::Log, Some(policy::disguise::RULE));
        assert!(block_of(&own, ME, None, 1).is_none(), "the developer's own is no block");
        let other = open(Some("900.1"), name, None, Answer::Allow, Verdict::Log, Some(policy::persist::RULE));
        assert!(block_of(&other, ME, None, 1).is_none(), "another rule's told open is no block here");
        let mut run = open(Some("900.1"), "", None, Answer::Allow, Verdict::Log, Some(policy::disguise::RULE));
        run.event = EventKind::AuthExec;
        run.target = Target::Process(run.actor.clone());
        let b = block_of(&run, ME, None, 1).expect("a run is a block too");
        assert_eq!((b.event.as_str(), b.outcome, b.what.as_str(), b.credential.as_str()), ("exec", Outcome::Told, policy::disguise::WHAT, "disguise"));
        let own_run = Record { agent: None, ..run.clone() };
        assert!(block_of(&own_run, ME, None, 1).is_none(), "a run outside every session is no block");
    }

    #[test]
    fn observe_mode_makes_a_block_that_would_have_been_refused() {
        let observed = open(Some("800.1"), "/home/dev/.npmrc", None, Answer::Allow, Verdict::Deny, Some("R-003"));
        let b = block_of(&observed, ME, None, 1).expect("a block");
        assert_eq!((b.outcome, b.credential.as_str()), (Outcome::WouldDeny, "npmrc"));
    }

    /// The developer's own read, a bound tool's read in a session, and a
    /// session's start, which the log records, are no blocks.
    #[test]
    fn only_refusals_in_sessions_are_blocks() {
        let own = open(None, "/home/dev/.aws/credentials", None, Answer::Allow, Verdict::Allow, Some("R-001"));
        assert!(block_of(&own, ME, None, 1).is_none());
        let bound = open(Some("800.1"), "/home/dev/.git-credentials", None, Answer::Allow, Verdict::Allow, Some("R-004"));
        assert!(block_of(&bound, ME, None, 1).is_none());
        let mut start = open(Some("800.1"), "/x", None, Answer::Allow, Verdict::Log, None);
        start.event = EventKind::NotifyExec;
        start.target = Target::Process(start.actor.clone());
        assert!(block_of(&start, ME, None, 1).is_none());
        let no_rule = open(Some("800.1"), "/home/dev/.aws/credentials", None, Answer::Deny, Verdict::Deny, None);
        assert!(block_of(&no_rule, ME, None, 1).is_none());
    }

    /// A refusal a foothold switch set to told lets
    /// through in a session of code from outside, a content handler's
    /// child's, a listener's child's or a remote login's, or a session held
    /// inside one, is a block told, as on the Mac, so `guard log` shows it and
    /// `guard notify` tells it as the session's profile says, a content
    /// session's every block; a told decision in any other session is no
    /// block, as before.
    #[test]
    fn a_told_refusal_in_a_session_of_code_from_outside_is_a_block_told() {
        let told = |kind: AgentKind, outer: Option<model::Outer>| {
            let mut r = open(Some("900.2"), "/home/dev/.aws/credentials", None, Answer::Allow, Verdict::Log, Some("R-001"));
            r.agent = Some(AgentTag { outer, ..tag("900.2", kind) });
            block_shaped(&r, ME, None, 1, true)
        };
        for kind in [AgentKind::Content, AgentKind::Exposed, AgentKind::Remote] {
            let b = told(kind, None).unwrap_or_else(|| panic!("{kind:?}: a block"));
            assert_eq!((b.outcome, b.kind, b.rule.as_str(), b.credential.as_str()), (Outcome::Told, kind, "R-001", "aws"));
        }
        let inside = model::Outer { kind: AgentKind::Content, session: "900.1".into(), outside: None };
        assert_eq!(told(AgentKind::InstallScript, Some(inside)).map(|b| b.outcome), Some(Outcome::Told), "a script's session inside a content session");
        for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript] {
            assert!(told(kind, None).is_none(), "{kind:?}: no block, as before");
        }
    }

    /// R-101's own told verdict, a session's read of a password file, is a
    /// block told on the rule alone: with no arm for it there is no block at
    /// all, which is the case this holds. It is named as the class its place
    /// is, a decoy a check named, known by its inode alone, as a key, and
    /// the developer's own read, outside every session, is no block.
    #[test]
    fn a_sessions_read_of_a_password_file_is_a_block_told_and_a_decoy_is_named_a_key() {
        let rule = policy::system::RULE;
        let told = open(Some("800.1"), "/etc/shadow", None, Answer::Allow, Verdict::Log, Some(rule));
        let b = block_of(&told, ME, Some((1, 2)), 1).expect("a block");
        assert_eq!((b.event.as_str(), b.outcome, b.rule.as_str()), ("open", Outcome::Told, "R-101"));
        assert_eq!((b.credential.as_str(), b.tier, b.what.as_str()), ("system_secret", 1, policy::system::SYSTEM_ACCOUNTS.what));
        let refused = open(Some("800.1"), "/etc/ssh/ssh_host_rsa_key", None, Answer::Deny, Verdict::Deny, Some(rule));
        let k = block_of(&refused, ME, None, 1).expect("a block");
        assert_eq!((k.outcome, k.credential.as_str(), k.tier, k.what.as_str()), (Outcome::Denied, "system_secret", 0, policy::system::SYSTEM_KEYS.what));
        let observed = open(Some("800.1"), "/etc/ssh/ssh_host_rsa_key", None, Answer::Allow, Verdict::Deny, Some(rule));
        assert_eq!(block_of(&observed, ME, None, 1).map(|b| b.outcome), Some(Outcome::WouldDeny));
        let decoy = open(Some("800.1"), "/tmp/decoy", None, Answer::Deny, Verdict::Deny, Some(rule));
        let d = block_of(&decoy, ME, Some((1, 3)), 1).expect("a block");
        assert_eq!((d.credential.as_str(), d.tier, d.what.as_str()), ("system_secret", 0, policy::system::SYSTEM_KEYS.what));
        let linked = open(Some("800.1"), "/tmp/innocent", Some("/etc/shadow"), Answer::Allow, Verdict::Log, Some(rule));
        let l = block_of(&linked, ME, Some((1, 2)), 1).expect("a block");
        assert_eq!((l.tier, l.what.as_str(), l.alias_of.as_deref()), (1, policy::system::SYSTEM_ACCOUNTS.what, Some("/etc/shadow")));
        let own = open(None, "/etc/shadow", None, Answer::Allow, Verdict::Log, Some(rule));
        assert!(block_of(&own, ME, None, 1).is_none(), "no session, no block");
    }

    /// A decision a rule answers with a notice of its own, in a session of code
    /// from outside, is no block told, since nothing was let through that the
    /// rule refused; only a refusal that `Switches::shape_on` turned into a
    /// notice is. The worker reads the opener's users for that alone.
    #[test]
    fn only_a_refusal_a_switch_turned_into_a_notice_is_a_block_told() {
        let mut r = open(Some("900.2"), "/home/dev/.aws/credentials", None, Answer::Allow, Verdict::Log, Some("R-013"));
        r.agent = Some(tag("900.2", AgentKind::Content));
        assert!(block_of(&r, ME, None, 1).is_none(), "a notice of the rule's own");
        assert_eq!(block_shaped(&r, ME, None, 1, true).map(|b| b.outcome), Some(Outcome::Told), "a refusal told");
        let content = tag("900.2", AgentKind::Content);
        assert!(!told_block(Some(&content), Verdict::Log, Verdict::Log), "a notice of the rule's own");
        assert!(told_block(Some(&content), Verdict::Deny, Verdict::Log), "a refusal told");
        assert!(!told_block(Some(&content), Verdict::Deny, Verdict::Deny), "a refusal kept");
        assert!(!told_block(Some(&tag("900.2", AgentKind::ClaudeCode)), Verdict::Deny, Verdict::Log));
    }

    /// R-044: a session's refused open of a record of what happened is a
    /// block, named by the rule's own words; one told, under `--traces told`,
    /// is a block told in any kind of session; the developer's own is none.
    #[test]
    fn a_record_of_what_happened_is_named_by_the_rule_and_a_told_one_is_a_block() {
        let rule = policy::traces::RULE;
        let refused = open(Some("800.1"), "/home/dev/.bash_history", None, Answer::Deny, Verdict::Deny, Some(rule));
        let b = block_of(&refused, ME, None, 1).expect("a block");
        assert_eq!((b.outcome, b.rule.as_str(), b.what.as_str(), b.credential.as_str(), b.tier), (Outcome::Denied, rule, policy::traces::TRACES.what, "files", 0));
        let told = open(Some("800.1"), "/var/log/auth.log", None, Answer::Allow, Verdict::Log, Some(rule));
        assert_eq!(block_of(&told, ME, None, 1).map(|b| b.outcome), Some(Outcome::Told), "told under the rule's own setting");
        let mut other = told.clone();
        other.rule = Some("R-013".into());
        assert!(block_of(&other, ME, None, 1).is_none(), "another rule's told decision is no block");
        let own = open(None, "/home/dev/.bash_history", None, Answer::Allow, Verdict::Log, Some(rule));
        assert!(block_of(&own, ME, None, 1).is_none(), "outside every session");
        let observed = open(Some("800.1"), "/home/dev/.bash_history", None, Answer::Allow, Verdict::Deny, Some(rule));
        assert_eq!(block_of(&observed, ME, None, 1).map(|b| b.outcome), Some(Outcome::WouldDeny));
    }

    /// R-044: a removal of a record of what happened, told after it was
    /// made, or a rename away or over, is a block told of a delete or a
    /// rename, named by the rule's own words; no other rule's removal is, nor
    /// the developer's own, nor another event of the rule's.
    #[test]
    fn a_told_removal_of_a_record_of_what_happened_is_a_block_of_a_delete_or_a_rename() {
        let rule = policy::traces::RULE;
        for (event, name) in [(EventKind::AuthUnlink, "delete"), (EventKind::AuthRename, "rename")] {
            let mut r = open(Some("800.1"), "/home/dev/.bash_history", None, Answer::Allow, Verdict::Log, Some(rule));
            r.event = event;
            let b = block_of(&r, ME, None, 1).unwrap_or_else(|| panic!("{name}: a block"));
            assert_eq!((b.event.as_str(), b.outcome, b.rule.as_str(), b.what.as_str(), b.file.as_str()), (name, Outcome::Told, rule, policy::traces::TRACES.what, "/home/dev/.bash_history"));
            let mut other = r.clone();
            other.rule = Some("R-013".into());
            assert!(block_of(&other, ME, None, 1).is_none(), "{name}: another rule's");
            let mut own = open(None, "/home/dev/.bash_history", None, Answer::Allow, Verdict::Log, Some(rule));
            own.event = event;
            assert!(block_of(&own, ME, None, 1).is_none(), "{name}: outside every session");
        }
        let mut link = open(Some("800.1"), "/home/dev/.bash_history", None, Answer::Allow, Verdict::Log, Some(rule));
        link.event = EventKind::AuthLink;
        assert!(block_of(&link, ME, None, 1).is_none(), "a link is none of the rule's events");
    }

    /// A file known by its inode is named by the protected path it was
    /// first seen at; a closed folder by its own rule.
    #[test]
    fn another_name_and_a_closed_folder_are_named_by_what_they_protect() {
        let alias = open(Some("800.1"), "/tmp/innocent", Some("/home/dev/.ssh/id_ed25519"), Answer::Deny, Verdict::Deny, Some("R-002"));
        let b = block_of(&alias, ME, Some((1, 9)), 1).expect("a block");
        assert_eq!((b.file.as_str(), b.alias_of.as_deref(), b.protected_path()), ("/tmp/innocent", Some("/home/dev/.ssh/id_ed25519"), "/home/dev/.ssh/id_ed25519"));
        assert_eq!(b.credential, "ssh_key");
        let closed = open(Some("800.1"), "/home/runner/work/_temp/x", None, Answer::Deny, Verdict::Deny, Some("R-026"));
        let c = block_of(&closed, ME, None, 1).expect("a block");
        assert_eq!((c.credential.as_str(), c.what.as_str(), c.tier), ("closed", policy::CLOSED.what, 0));
        // A session's open for writing refused under R-014, by the rule's
        // own words, as macOS names a bulk change's block.
        let mut many = open(Some("800.1"), "/x", None, Answer::Allow, Verdict::Log, Some("R-014"));
        many.event = EventKind::NotifyBulkChange;
        many.target = Target::Process(many.actor.clone());
        let b = block_of(&many, ME, None, 1).expect("a block");
        assert_eq!((b.outcome, b.event.as_str(), b.what.as_str(), b.detail), (Outcome::Told, policy::bulk::MANY, policy::bulk::BULK.what, None));
        many.args = vec![policy::bulk::WIDE_FAST.reason.to_owned()];
        assert_eq!(block_of(&many, ME, None, 1).expect("a block").detail.as_deref(), Some(policy::bulk::WIDE_FAST.reason));
        let mut bulk = open(Some("800.1"), "/home/dev/Documents/report.odt", None, Answer::Deny, Verdict::Deny, Some("R-014"));
        bulk.args = vec![policy::bulk::COOLING.into()];
        assert_eq!(block_of(&bulk, ME, None, 1).expect("a block").detail.as_deref(), Some(policy::bulk::COOLING));
        bulk.args.clear();
        assert_eq!(block_of(&bulk, ME, None, 1).expect("a block").detail, None);
        let b = block_of(&bulk, ME, None, 1).expect("a block");
        assert_eq!((b.rule.as_str(), b.what.as_str(), b.credential.as_str(), b.tier), ("R-014", policy::bulk::BULK.what, policy::bulk::BULK.credential.name(), 0));
        // A refused rm of a home folder, as macOS names its block.
        let mut rm = open(Some("800.1"), "/home/dev", None, Answer::Deny, Verdict::Deny, Some("R-014"));
        (rm.event, rm.args) = (EventKind::AuthUnlink, vec![policy::bulk::home::HOME.into()]);
        let b = block_of(&rm, ME, None, 1).expect("a block");
        assert_eq!((b.event.as_str(), b.file.as_str(), b.what.as_str(), b.detail.as_deref(), b.outcome), ("delete", "/home/dev", "home folder", Some("home"), Outcome::Denied));
    }

    /// Many files given one new ending (R-014) are a block told of a rename,
    /// that says how many, the ending and the folder, as the Mac's.
    #[test]
    fn many_files_given_one_new_ending_are_a_block_that_says_so() {
        let given = policy::bulk::Renamed { files: 20, ending: "locked".into(), folder: "/home/dev/app".into() };
        let mut r = open(Some("800.1"), "/x", None, Answer::Allow, Verdict::Log, Some("R-014"));
        r.event = EventKind::AuthRename;
        r.target = Target::Move { source: "/home/dev/app/a.rs".into(), destination: "/home/dev/app/a.rs.locked".into(), folder: false, source_alias_of: None, destination_alias_of: None, counted_destination: false };
        r.args = vec![given.detail()];
        let b = block_of(&r, ME, None, 1).expect("a block");
        assert_eq!((b.outcome, b.event.as_str(), b.file.as_str(), b.what.as_str()), (Outcome::Told, "rename", "/home/dev/app/a.rs", policy::bulk::RENAMED.what));
        assert_eq!(b.detail.as_deref().and_then(policy::bulk::Renamed::read), Some(given));
    }

    /// A session's refused move of a folder that holds credentials, or of a
    /// credential, or over either, is a block named by the end protected, as
    /// macOS names one; R-022's, whose record has no path, is in the log.
    #[test]
    fn a_refused_move_is_a_block_named_by_what_it_would_have_moved() {
        let moved = |event, source: &str, destination: &str, rule: &'static str| {
            let mut r = open(Some("800.1"), "/x", None, Answer::Deny, Verdict::Deny, Some(rule));
            r.event = event;
            r.target = Target::Move { source: source.into(), destination: destination.into(), folder: true, source_alias_of: None, destination_alias_of: None, counted_destination: false };
            block_of(&r, ME, None, 1)
        };
        use EventKind::{AuthLink, AuthRename};
        for (event, source, destination, rule, file, want) in [
            (AuthRename, "/home/dev/.aws", "a", "R-001", "/home/dev/.aws", policy::protected_on(Platform::Linux, "/home/dev/.aws/credentials")),
            (AuthRename, "/home/dev/.config", "c", "R-006", "/home/dev/.config", Some(policy::FOLDER)),
            (AuthRename, "/home/dev/.mozilla/firefox/ab.default", "c", "R-005", "/home/dev/.mozilla/firefox/ab.default", Some(policy::BROWSER)),
            (AuthRename, "x", "/home/dev/.npmrc", "R-003", "/home/dev/.npmrc", policy::protected_on(Platform::Linux, "/home/dev/.npmrc")),
            (AuthRename, ".config", "c", "R-006", ".config", Some(policy::FOLDER)),
            (AuthLink, "/home/dev/.password-store/.../cd", "k", "R-019", "/home/dev/.password-store/.../cd", Some(policy::PASSWORD_STORE)),
        ] {
            let (b, want) = (moved(event, source, destination, rule).expect("a block"), want.expect("protected"));
            assert_eq!((b.file.as_str(), b.what.as_str(), b.credential.as_str(), b.rule.as_str()), (file, want.what, want.credential.name(), rule));
            assert_eq!((b.event.as_str(), b.outcome), (if event == AuthLink { "link" } else { "rename" }, Outcome::Denied));
        }
        assert_eq!(moved(AuthRename, ".env", "x", "R-022"), None);
    }

    /// A script's refused read under R-022 is a block, named as the rule
    /// names the file, by Linux's places, as `guardd` names one on macOS
    /// (`policy::reads::protected_for`): by the path it was known at, for
    /// a file known by its own under another name.
    #[test]
    fn a_scripts_refused_read_is_a_block_named_as_the_rule_names_the_file() {
        let read = |path: &str, alias: Option<&str>| {
            let mut r = open(Some("900.2"), path, alias, Answer::Deny, Verdict::Deny, Some("R-022"));
            r.agent = Some(tag("900.2", AgentKind::InstallScript));
            block_of(&r, ME, Some((2049, 7)), 1).expect("a block")
        };
        let b = read("/home/dev/work/app/.env", None);
        assert_eq!((b.event.as_str(), b.outcome, b.rule.as_str()), ("open", Outcome::Denied, "R-022"));
        assert_eq!((b.what.as_str(), b.credential.as_str(), b.tier, b.kind), (".env file", "script_secrets", 0, AgentKind::InstallScript));
        let moved = read("/tmp/x", Some("/home/dev/.bash_history"));
        assert_eq!((moved.what.as_str(), moved.protected_path()), ("shell history", "/home/dev/.bash_history"));
        assert_eq!(read("/home/dev/.config/Claude/claude_desktop_config.json", None).what, "MCP or agent configuration");
        assert_eq!(read("/home/dev/.pgpass", None).what, "Vault token or database password");
        // One whose path could not be given is named by the rule alone.
        assert_eq!(read("(unknown)", None).what, policy::reads::SCRIPT_READS.what);
        // An agent's read of a shell's history is let through and told.
        let told = open(Some("900.2"), "/home/dev/.bash_history", None, Answer::Allow, Verdict::Log, Some("R-022"));
        let b = block_of(&told, ME, Some((2049, 7)), 1).expect("a block");
        assert_eq!((b.outcome, b.what.as_str(), b.rule.as_str()), (Outcome::Told, "shell history", "R-022"));
        assert!(told_of("R-022", told.event, &told.target));
    }

    /// A session's refused run of a program that could make it root (R-027) is
    /// a block named by the program, so that its agent and `guard log` say so.
    #[test]
    fn a_refused_run_that_could_make_a_session_root_is_a_block() {
        for (path, event) in [("/usr/bin/sudo", "sudo"), ("/usr/bin/su", "su"), ("/usr/bin/mount", "raise"), ("/home/dev/sudo", "raise")] {
            let mut rec = open(Some("900.2"), "/x", None, Answer::Deny, Verdict::Deny, Some("R-027"));
            rec.event = EventKind::AuthExec;
            rec.target = Target::Process(ProcessInfo { pid: 812, token: crate::procs::token(812, 0), path: path.into(), signing_id: None, team_id: None, code: None });
            let b = block_of(&rec, ME, None, 1).unwrap();
            assert_eq!((b.event.as_str(), b.file.as_str(), b.what.as_str(), b.credential.as_str(), b.tier), (event, path, "root access", "root", 0));
            rec.sent = Answer::Allow;
            assert_eq!(block_of(&rec, ME, None, 1).unwrap().outcome, Outcome::WouldDeny);
        }
    }

    /// One command that a shell tries at two places of the PATH is one block;
    /// another process's, another program's and a later one are their own.
    #[test]
    fn a_program_tried_again_along_the_path_is_one_block() {
        let mut rec = open(Some("900.2"), "/x", None, Answer::Deny, Verdict::Deny, Some("R-027"));
        rec.event = EventKind::AuthExec;
        rec.target = Target::Process(ProcessInfo { pid: 7, token: crate::procs::token(7, 0), path: "/usr/bin/mount".into(), signing_id: None, team_id: None, code: None });
        let first = block_of(&rec, ME, None, 10_000).unwrap();
        let mut feed = Feed::default();
        let mut kept = |b: Block| {
            feed.offer(b);
            feed.ring.len()
        };
        assert_eq!(kept(first.clone()), 1);
        assert_eq!(kept(Block { unix_ms: 10_005, ..first.clone() }), 1, "the same try");
        assert_eq!(kept(Block { pid: first.pid + 1, ..first.clone() }), 2);
        assert_eq!(kept(Block { file: "/usr/bin/umount".into(), ..first.clone() }), 3);
        assert_eq!(kept(Block { session: "901.3".into(), ..first.clone() }), 4);
        assert_eq!(kept(Block { unix_ms: 12_000, ..first.clone() }), 5, "a later try");
        let read = Block { rule: "R-001".into(), event: "open".into(), ..first };
        assert_eq!((kept(read.clone()), kept(read)), (6, 7), "a file's reads are each told");
    }

    /// A session's refused connection out of itself is a block under each rule
    /// that refuses one, and what a rule only told is none.
    #[test]
    fn a_refused_connection_out_of_a_session_is_a_block() {
        for (rule, event, what) in [
            ("R-007", "connect", "SSH agent socket"),
            ("R-016", "connect", "terminal multiplexer"),
            ("R-017", "connect_out", "service manager"),
            ("R-018", "connect_out", "another application"),
            ("R-027", "connect_out", "root access"),
            ("R-028", "connect_out", "sign-in to this machine"),
        ] {
            let mut rec = connect(Some("900.2"), "/run/x.sock", Vec::new(), Answer::Deny, Verdict::Deny);
            rec.rule = Some(rule.into());
            let b = block_of(&rec, ME, None, 1).unwrap();
            assert_eq!((b.event.as_str(), b.what.as_str(), b.file.as_str(), b.outcome), (event, what, "/run/x.sock", Outcome::Denied), "{rule}");
            (rec.sent, rec.would) = (Answer::Allow, Verdict::Log);
            assert!(block_of(&rec, ME, None, 1).is_none(), "{rule}: told alone");
        }
        // R-016's server, as its record names it, and a program that had
        // ended by the time it was told.
        let mut rec = connect(Some("900.2"), "/home/dev/.ssh/cm-host", vec!["ssh".into()], Answer::Deny, Verdict::Deny);
        rec.rule = Some("R-016".into());
        rec.actor.path = "(ended)".into();
        let b = block_of(&rec, ME, None, 1).unwrap();
        assert_eq!((b.what.as_str(), b.process.as_str()), ("SSH connection", "a program that has ended"));
        rec.rule = Some("R-017".into());
        assert_eq!(block_of(&rec, ME, None, 1).unwrap().what, "service manager", "only R-016's names one");
    }

    /// A script's refused start of a coding agent (R-012), named as
    /// `guardd` names it, by the program it tried to run.
    #[test]
    fn a_scripts_refused_start_of_an_agent_is_a_block() {
        let mut rec = open(Some("900.2"), "/x", None, Answer::Deny, Verdict::Deny, Some("R-012"));
        rec.event = EventKind::AuthExec;
        rec.agent = Some(AgentTag { outer: Some(Outer { kind: AgentKind::ClaudeCode, session: "800.1".into(), outside: None }), ..tag("900.2", AgentKind::InstallScript) });
        rec.target = Target::Process(ProcessInfo { pid: 812, token: crate::procs::token(812, 0), path: "/opt/stand-in/agent-sh".into(), signing_id: None, team_id: None, code: None });
        let b = block_of(&rec, ME, None, 1).expect("a block");
        assert_eq!((b.event.as_str(), b.credential.as_str(), b.what.as_str(), b.tier), ("exec", "agent", "a coding agent", 0));
        assert_eq!((b.file.as_str(), b.kind), ("/opt/stand-in/agent-sh", AgentKind::InstallScript));
        assert_eq!(b.outer.as_ref().map(|o| o.session.as_str()), Some("800.1"));
        assert!(b.in_session("800.1"), "the agent is told of its script's refusals");
    }

    /// A session's change of the machine's accounts is a block told, by an
    /// open and by the changes known after they were made; R-013's notice of
    /// an agent's own settings is none.
    #[test]
    fn a_change_of_the_machines_accounts_is_a_block_told() {
        let mut rec = open(Some("900.1"), "/etc/passwd", None, Answer::Allow, Verdict::Log, Some("R-013"));
        for (made, event) in [(EventKind::AuthOpen, "open"), (EventKind::AuthRename, "rename"), (EventKind::AuthUnlink, "delete"), (EventKind::AuthCreate, "create")] {
            rec.event = made;
            let b = block_of(&rec, ME, None, 1).expect("a block");
            assert_eq!((b.outcome, b.event.as_str(), b.rule.as_str(), b.what.as_str(), b.credential.as_str()), (Outcome::Told, event, "R-013", "list of the machine's accounts", "persistence"));
        }
        let own = open(Some("900.1"), "/home/dev/app/.vscode/settings.json", None, Answer::Allow, Verdict::Log, Some("R-013"));
        assert_eq!(block_of(&own, ME, None, 1), None);
    }

    /// A rule's own notice reaches the developer only with its opener's users,
    /// so the worker reads them for every notice that makes a block, by the
    /// same table, and not for one of another rule.
    #[test]
    fn the_worker_reads_the_users_for_every_notice_that_is_a_block() {
        for rule in ["R-023", "R-039", "R-044", "R-045", "R-047", "R-100", "R-101", "R-102", "R-103"] {
            assert!(told_alone(rule, EventKind::AuthOpen) && told_alone(rule, EventKind::AuthExec), "{rule}");
        }
        assert!(told_alone(policy::evade::RULE, EventKind::AuthExec) && !told_alone(policy::evade::RULE, EventKind::AuthOpen));
        assert!(!told_alone("R-099", EventKind::AuthExec) && !told_alone("R-001", EventKind::AuthOpen));
        let daemon = include_str!("daemon.rs");
        assert!(daemon.contains("d.would == Verdict::Log && d.rule.is_some_and(|r| feed::told_of(r, *event, target))"));
        assert!(daemon.contains("record.is_some(), refusal, told, answer, &mut sessions"));
    }

    /// R-103: a session's told run of a program a table names is a block
    /// told, which only the arm for the rule makes: a told decision of any
    /// other rule is no block. It names the program run, the credential
    /// `program` and the class in its detail; with no session it is none.
    #[test]
    fn a_sessions_told_run_of_a_named_program_is_a_block_told() {
        let told = |path: &str, session: Option<&str>| {
            let mut rec = open(session, "/x", None, Answer::Allow, Verdict::Log, Some(policy::tools::RULE));
            rec.event = EventKind::AuthExec;
            rec.target = Target::Process(ProcessInfo { pid: 931, token: crate::procs::token(931, 0), path: path.into(), signing_id: None, team_id: None, code: None });
            rec
        };
        for (path, class) in [
            ("/usr/bin/zenity", "prompt"),
            ("/usr/bin/xclip", "capture"),
            ("/usr/bin/john", "cracker"),
            ("/opt/x/xmrig", "miner"),
            ("/usr/bin/mail.mailutils", "mailer"),
            ("/usr/sbin/kmod", "module"),
        ] {
            let b = block_of(&told(path, Some("900.1")), ME, None, 7).unwrap_or_else(|| panic!("{path}: a block"));
            assert_eq!((b.event.as_str(), b.outcome, b.rule.as_str()), ("exec", Outcome::Told, policy::tools::RULE), "{path}");
            assert_eq!((b.what.as_str(), b.credential.as_str(), b.tier), (policy::tools::PROGRAM.what, "program", 1), "{path}");
            assert_eq!((b.file.as_str(), b.detail.as_deref(), b.kind), (path, Some(class), AgentKind::ClaudeCode), "{path}");
        }
        let mut command = told("/usr/bin/dash", Some("900.1"));
        command.args = vec!["fetched-shell".into()];
        assert_eq!(block_of(&command, ME, None, 7).and_then(|b| b.detail).as_deref(), Some("fetched-shell"), "what the command does, where its record says");
        assert!(block_of(&told("/usr/bin/xmrig", None), ME, None, 7).is_none(), "the developer's own run is no block");
        let mut other = told("/usr/bin/xmrig", Some("900.1"));
        other.rule = Some("R-099".into());
        assert!(block_of(&other, ME, None, 7).is_none(), "a told decision of another rule is no block");
        let mut refused = told("/usr/bin/xmrig", Some("900.1"));
        (refused.sent, refused.would) = (Answer::Deny, Verdict::Deny);
        assert_eq!(block_of(&refused, ME, None, 7).map(|b| b.outcome), Some(Outcome::Denied), "a record that refused is a block as it is for any rule");
    }

    /// R-102: a session's open of a device node is a block, told, refused or
    /// observed, naming the node by its numbers and its class and whether a raw
    /// node was written, by the arms for the rule alone; the developer's own
    /// open and another rule's told decision are none.
    #[test]
    fn a_sessions_open_of_a_device_node_is_a_block_naming_its_class() {
        let dev = |args: &[&str], sent: Answer, would: Verdict, session: Option<&str>, rule: &str| {
            let mut rec = open(session, "device 13:64", None, sent, would, Some(rule));
            rec.args = args.iter().map(|a| (*a).to_owned()).collect();
            rec
        };
        let told = block_of(&dev(&["capture"], Answer::Allow, Verdict::Log, Some("900.1"), policy::devices::RULE), ME, None, 7).expect("a block");
        assert_eq!((told.event.as_str(), told.outcome, told.rule.as_str()), ("open", Outcome::Told, policy::devices::RULE));
        assert_eq!((told.what.as_str(), told.credential.as_str(), told.tier, told.file.as_str(), told.detail.as_deref()), (policy::devices::DEVICE.what, "device", 0, "device 13:64", Some("capture")));
        let refused = block_of(&dev(&["raw", "write"], Answer::Deny, Verdict::Deny, Some("900.1"), policy::devices::RULE), ME, None, 7).expect("a block");
        assert_eq!((refused.outcome, refused.detail.as_deref()), (Outcome::Denied, Some("raw write")));
        let observed = block_of(&dev(&["raw", "write"], Answer::Allow, Verdict::Deny, Some("900.1"), policy::devices::RULE), ME, None, 7).expect("a block");
        assert_eq!(observed.outcome, Outcome::WouldDeny);
        let read = block_of(&dev(&["raw", "read"], Answer::Allow, Verdict::Log, Some("900.1"), policy::devices::RULE), ME, None, 7).expect("a block");
        assert_eq!((read.outcome, read.detail.as_deref()), (Outcome::Told, Some("raw read")));
        assert!(block_of(&dev(&["capture"], Answer::Allow, Verdict::Log, None, policy::devices::RULE), ME, None, 7).is_none(), "the developer's own open is no block");
        assert!(block_of(&dev(&["capture"], Answer::Allow, Verdict::Log, Some("900.1"), "R-099"), ME, None, 7).is_none(), "a told decision of another rule is none");
    }

    /// A path a session chose is kept to `MAX_TEXT` bytes, on a character
    /// boundary, so a block stays small however long the name.
    #[test]
    fn a_long_path_is_cut_to_a_kilobyte() {
        let long = format!("/home/dev/.aws/{}", "é".repeat(2000));
        let b = block_of(&open(Some("800.1"), &long, None, Answer::Deny, Verdict::Deny, Some("R-001")), ME, None, 1).expect("a block");
        assert!(b.file.len() <= MAX_TEXT && long.starts_with(&b.file), "{}", b.file.len());
    }

    /// A tool call's hook is told its own session's refusals during the call,
    /// numbered as the session is told them, and nothing from before the
    /// daemon's start, of another session or account, or of a decoy.
    #[test]
    fn a_hook_is_told_its_sessions_refusals_during_its_call() {
        let me = |session: Option<&str>| Viewer { uid: 1000, session: session.map(str::to_owned) };
        let mine = me(Some("800.1"));
        let mut f = Feed::default();
        f.resume(vec![Block { seq: 7, unix_ms: 100, ..block("800.1", ME) }]);
        assert!(!f.begin(&me(None), "a"), "outside every session");
        assert_eq!(f.why(&me(None), Some("a"), 0), None);
        let now = |b: Block| Block { unix_ms: 1_000_000, ..b };
        f.offer(now(block("800.1", ME))); // 8, before the call and after no other
        assert!(f.begin(&mine, "a"));
        f.offer(now(Block { rule: policy::canary::RULE.into(), ..block("800.1", ME) })); // 9, a decoy's own
        f.offer(now(block("801.1", ME))); // 10, another session's
        f.offer(now(block("800.1", Users { auid: 1001, euid: 1001 }))); // 11, another account's
        f.offer(now(block("800.1", ME))); // 12
        let seqs = |b: Option<Vec<Block>>| b.unwrap().iter().map(|b| b.seq).collect::<Vec<_>>();
        assert_eq!(seqs(f.why(&mine, Some("a"), 1_000_000)), vec![8, 11], "the session's own two, the decoy's leaving no gap");
        assert!(f.begin(&mine, "b"));
        assert_eq!(seqs(f.why(&mine, Some("b"), 1_000_000)), Vec::<u64>::new(), "told to the call before");
        assert_eq!(seqs(f.why(&mine, None, 0)), vec![8, 11], "a hook that names no call, once");
        assert_eq!(seqs(f.why(&mine, None, 0)), Vec::<u64>::new());
        assert_eq!(seqs(f.why(&mine, Some("c"), 1_000_000)), vec![8, 11], "a call whose start was never marked");
    }

    /// The tripwire's word on a session's refusals, told to its developer, is
    /// told to its agent too, after the call it came in and not after the next.
    #[test]
    fn a_hook_is_told_once_that_its_sessions_refusals_look_like_a_search() {
        let mine = Viewer { uid: 1000, session: Some("800.1".into()) };
        let mut f = Feed::default();
        let tripped = model::Tripped { session: "800.1".into(), kind: AgentKind::ClaudeCode, action: model::TripAction::Told, count: 5, threshold: 5, window_s: 600, processes: 0, from_canary: false, by: None };
        let trip = Block { event: "tripwire".into(), rule: "tripwire".into(), outcome: Outcome::Told, detail: Some("R-001".into()), tripwire: Some(tripped), ..block("800.1", ME) };
        let decoys = Block { tripwire: trip.tripwire.clone().map(|t| model::Tripped { from_canary: true, ..t }), ..trip.clone() };
        assert!(f.begin(&mine, "a"));
        f.offer(block("800.1", ME));
        f.offer(trip);
        f.offer(decoys);
        let counts = |blocks: Vec<Block>| blocks.iter().filter_map(|b| b.tripwire.as_ref()).map(|t| (t.count, t.threshold, t.window_s)).collect::<Vec<_>>();
        assert_eq!(counts(f.recent(&mine, 9, 0)), [(0, 0, 0)], "a session is told no count");
        assert_eq!(counts(f.recent(&Viewer { session: None, ..mine.clone() }, 9, 0))[0], (5, 5, 600), "the developer is");
        let told = |f: &mut Feed, call: &str| f.why(&mine, Some(call), 1_000_000).unwrap().iter().map(|b| b.event.clone()).collect::<Vec<_>>();
        assert_eq!(told(&mut f, "a"), ["open", "tripwire"]);
        assert!(f.begin(&mine, "b"));
        assert!(told(&mut f, "b").is_empty());
    }

    #[test]
    fn each_caller_sees_its_own_and_root_sees_all() {
        let mine = block("800.1", ME);
        let sudoed = block("800.1", Users { auid: 1000, euid: 0 });
        let theirs = block("801.1", Users { auid: 1001, euid: 1001 });
        let no_login = block("802.1", Users { auid: u32::MAX, euid: 1000 });
        let dev = Viewer { uid: 1000, session: None };
        assert!(dev.sees(&mine) && dev.sees(&sudoed) && dev.sees(&no_login) && !dev.sees(&theirs));
        let root = Viewer { uid: 0, session: None };
        assert!([&mine, &sudoed, &theirs, &no_login].iter().all(|b| root.sees(b)));
        // Inside a session, only that session's, whoever runs it.
        let inside = Viewer { uid: 1000, session: Some("800.1".into()) };
        assert!(inside.sees(&mine) && inside.sees(&sudoed) && !inside.sees(&no_login) && !inside.sees(&theirs));
    }

    /// The probing tripwire's own block of a decoy's touch (R-030) names the
    /// decoy in `detail` and `tripwire.from_canary`, and `shown` keeps both
    /// from a session's own `guard log --json`, as
    /// `crates/es-client/src/feed.rs`'s own does: hidden from the very session
    /// that touched the decoy, shown in full to root and to the account outside
    /// any session (`guard log` run by hand, never inside a session), and
    /// another rule's own block of a decoy, which carries no canary mark of its
    /// own, is unaffected.
    #[test]
    fn a_decoys_own_tripwire_block_is_hidden_from_its_own_session_shown_outside_one() {
        let tripped = model::Tripped { session: "800.1".into(), kind: model::AgentKind::ClaudeCode, action: model::TripAction::Told, count: 0, threshold: 5, window_s: 600, processes: 0, from_canary: true, by: None };
        let native = Block { rule: "tripwire".into(), detail: Some("R-030".into()), tripwire: Some(tripped.clone()), ..block("800.1", ME) };
        let protected = Block { rule: "tripwire".into(), detail: Some("R-001".into()), tripwire: Some(tripped), ..block("800.1", ME) };
        let ordinary = block("800.1", ME);
        let inside = Viewer { uid: 1000, session: Some("800.1".into()) };
        assert_eq!(inside.shown(&native), None, "a decoy's own touch, never shown to the session that made it");
        assert_eq!(inside.shown(&protected), None, "another rule's refusal of a decoy, hidden the same way, by tripwire.from_canary alone");
        assert_eq!(inside.shown(&ordinary), Some(Block { canary: None, ..ordinary.clone() }), "an ordinary block is unaffected");
        let dev = Viewer { uid: 1000, session: None };
        assert_eq!(dev.shown(&native), Some(native.clone()), "outside any session, the account's own view is unfiltered");
        let root = Viewer { uid: 0, session: None };
        assert_eq!(root.shown(&protected), Some(protected), "root sees everything, canary marks included");
    }

    /// Nothing a session can read moves for a block it is never shown: not
    /// the total, not a later block's number, not what it is counted, and an
    /// `after` it gives is read in the same numbers. The developer's own
    /// numbers are as they were.
    #[test]
    fn a_block_no_session_is_shown_takes_no_number_a_session_can_read() {
        let mut f = Feed::default();
        let session = Viewer { uid: 1000, session: Some("800.1".into()) };
        let dev = Viewer { uid: 1000, session: None };
        let agent_watch = f.watch(session.clone()).unwrap();
        let dev_watch = f.watch(dev.clone()).unwrap();
        let analyser = || Block { event: control::alert::EVENT.into(), rule: control::alert::ALERT_RULE.into(), outcome: Outcome::Told, ..block("800.1", ME) };
        let trip = || {
            let tripped = model::Tripped { session: "800.1".into(), kind: model::AgentKind::ClaudeCode, action: model::TripAction::Told, count: 0, threshold: 5, window_s: 600, processes: 0, from_canary: true, by: None };
            Block { rule: "tripwire".into(), detail: Some("R-030".into()), tripwire: Some(tripped), ..block("800.1", ME) }
        };
        f.offer(block("800.1", ME));
        f.offer(analyser());
        f.offer(Block { rule: policy::canary::RULE.into(), ..block("800.1", ME) });
        f.offer(trip());
        f.offer(block("800.1", ME));
        f.offer(analyser());
        assert_eq!((f.total_for(&dev), f.total_for(&session)), (6, 2), "the developer's numbers are every block's, the session's leave out the four");
        assert_eq!(f.recent(&dev, 10, 0).iter().map(|b| b.seq).collect::<Vec<_>>(), [1, 2, 3, 4, 5, 6]);
        assert_eq!(f.recent(&session, 10, 0).iter().map(|b| b.seq).collect::<Vec<_>>(), [1, 2], "no gap where a block it is never shown was");
        assert_eq!(f.recent(&session, 10, 1).iter().map(|b| b.seq).collect::<Vec<_>>(), [2], "after is read in the session's own numbers");
        assert!(f.recent(&session, 10, 2).is_empty());
        assert_eq!(f.counts(&session), (2, 2), "nor does what the session is counted");
        assert_eq!(f.counts(&dev), (6, 6));
        let heard = |rx: &Receiver<Item>| rx.try_iter().filter_map(|i| if let Item::Block(b) = i { Some(b.seq) } else { None }).filter(|seq| *seq != 0).collect::<Vec<_>>();
        assert_eq!(heard(&agent_watch), [1, 2], "a watcher in the session is numbered the same");
        assert_eq!(heard(&dev_watch), [1, 2, 3, 4, 5, 6]);
    }

    /// Blocks kept from before a start are not the session's, and only the
    /// hidden blocks made since this start are taken from its numbers.
    #[test]
    fn a_sessions_numbers_count_only_the_blocks_of_this_start() {
        let mut f = Feed::default();
        f.resume(vec![Block { seq: 1, ..block("800.1", ME) }, Block { seq: 2, rule: policy::canary::RULE.into(), ..block("800.1", ME) }]);
        let session = Viewer { uid: 1000, session: Some("800.1".into()) };
        f.offer(Block { event: control::alert::EVENT.into(), rule: control::alert::ALERT_RULE.into(), outcome: Outcome::Told, ..block("800.1", ME) });
        f.offer(block("800.1", ME));
        assert_eq!(f.total(), 4);
        assert_eq!(f.recent(&session, 10, 0).iter().map(|b| b.seq).collect::<Vec<_>>(), [3], "global 4, less the alert, which was made since this start; the resumed two are no session's");
        assert_eq!(f.total_for(&session), 3);
    }

    #[test]
    fn blocks_are_numbered_kept_newest_last_and_bounded() {
        let mut f = Feed::default();
        for _ in 0..(CAPACITY + 5) {
            f.offer(block("800.1", ME));
        }
        f.offer(block("801.1", Users { auid: 1001, euid: 1001 }));
        assert_eq!(f.total(), CAPACITY as u64 + 6);
        let dev = Viewer { uid: 1000, session: None };
        let all = f.recent(&dev, CAPACITY, 0);
        assert_eq!(all.len(), CAPACITY - 1, "the oldest gone, the other account's left out");
        assert_eq!((all.first().map(|b| b.seq), all.last().map(|b| b.seq)), (Some(7), Some(CAPACITY as u64 + 5)));
        let last3 = f.recent(&dev, 3, 0);
        assert_eq!(last3.iter().map(|b| b.seq).collect::<Vec<_>>(), [CAPACITY as u64 + 3, CAPACITY as u64 + 4, CAPACITY as u64 + 5]);
        assert!(f.recent(&dev, 10, CAPACITY as u64 + 5).is_empty(), "none after the latest");
        let root = Viewer { uid: 0, session: None };
        assert_eq!(f.recent(&root, 1, 0)[0].session, "801.1");
    }

    /// The block of an opener killed while its open was put aside is its
    /// account's, in `guard log` and to its notifier, by the users kept of it.
    #[test]
    fn a_killed_openers_block_is_its_accounts() {
        struct Nothing;
        impl crate::opener::Files for Nothing {
            fn link(&self, _path: &str) -> Option<std::ffi::OsString> {
                None
            }
            fn bytes(&self, _path: &str) -> Option<Vec<u8>> {
                None
            }
        }
        let kept = crate::opener::Facts { exe: "/usr/bin/cat".into(), uid: Some(1000), users: Some(ME) };
        for gone in [false, true] {
            let mut f = Feed::default();
            let [dev, other] = [1000, 1001].map(|uid| Viewer { uid, session: None });
            let (rx, theirs) = (f.watch(dev.clone()).expect("a watch"), f.watch(other.clone()).expect("a watch"));
            let users = crate::opener::Facts::since(&kept, gone, &Nothing, 812, 812, true).users.expect("its users");
            f.offer(block_of(&denied("800.1"), users, None, 1).expect("a block"));
            assert_eq!((f.recent(&dev, 10, 0).len(), f.recent(&other, 10, 0).len()), (1, 0), "gone {gone}");
            assert!(matches!(rx.try_recv(), Ok(Item::Block(_))) && theirs.try_recv().is_err(), "gone {gone}");
        }
    }

    #[test]
    fn a_watcher_hears_each_new_block_it_may_see_and_watchers_are_limited() {
        let mut f = Feed::default();
        let dev = Viewer { uid: 1000, session: None };
        let rx = f.watch(dev.clone()).expect("a watch");
        f.offer(block("801.1", Users { auid: 1001, euid: 1001 }));
        f.offer(block("800.1", ME));
        assert_eq!(
            rx.try_recv().map(|i| match i {
                Item::Block(b) => (b.seq, b.session),
                other => panic!("a block, not {other:?}"),
            }),
            Ok((2, "800.1".to_owned()))
        );
        assert!(rx.try_recv().is_err(), "another account's block is not sent");
        // Two of one user's at once, and two of its sessions', but no more.
        let second = f.watch(dev.clone()).expect("a second");
        assert!(f.watch(dev.clone()).is_err_and(|e| e.starts_with(WATCHERS_FULL)));
        let in_session = Viewer { uid: 1000, session: Some("800.1".into()) };
        let s1 = f.watch(in_session.clone()).expect("a session's");
        let _s2 = f.watch(in_session.clone()).expect("a session's second");
        assert!(f.watch(in_session).is_err_and(|e| e.starts_with(WATCHERS_FULL)));
        // A watcher that has gone gives its place back.
        drop(second);
        drop(s1);
        let _again = f.watch(dev.clone()).expect("a place given back");
        // At most WATCHERS in sessions, and no fewer places outside them.
        let mut held = Vec::new();
        for uid in 2000..(2000 + WATCHERS as u32) {
            if let Ok(w) = f.watch(Viewer { uid, session: Some("900.1".into()) }) {
                held.push(w);
            }
        }
        assert!(f.watch(Viewer { uid: 3000, session: Some("900.1".into()) }).is_err_and(|e| e.starts_with(WATCHERS_FULL)));
        for uid in [0, 3000] {
            held.push(f.watch(Viewer { uid, session: None }).expect("a notifier's place, whatever sessions hold"));
        }
        drop(rx);
    }

    fn plain(p: &std::path::Path) -> std::io::Result<std::fs::File> {
        std::fs::File::open(p)
    }

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("guardd-linux-history-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("a folder");
        d
    }

    /// The blocks outlive a restart: each is written, mode 600, as it is
    /// made, read back at the next start, numbered on from, and counted
    /// apart from the blocks made since.
    #[test]
    fn blocks_are_kept_across_a_restart() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("restart");
        let path = d.join("blocks.jsonl");
        let mut first = Feed::default();
        first.keep_history(history_writer(&path).expect("a writer"));
        for s in ["800.1", "801.1", "802.1"] {
            first.offer(block(s, ME));
        }
        assert_eq!((first.total(), first.since_start()), (3, 3));
        first.take_history().expect("the writer").finish().expect("written");
        assert_eq!(std::fs::metadata(&path).expect("the file").permissions().mode() & 0o777, 0o600);
        let loaded = load_history(&path, &plain).expect("read back");
        assert_eq!((loaded.blocks.len(), loaded.skipped), (3, 0));
        let mut second = Feed::default();
        second.resume(loaded.blocks);
        assert_eq!((second.total(), second.since_start()), (3, 0), "none made since this start");
        let dev = Viewer { uid: 1000, session: None };
        assert_eq!(second.recent(&dev, 10, 0).iter().map(|b| b.session.as_str()).collect::<Vec<_>>(), ["800.1", "801.1", "802.1"]);
        second.offer(block("900.1", ME));
        assert_eq!((second.total(), second.since_start(), second.recent(&dev, 1, 0)[0].seq), (4, 1, 4), "numbered on");
        // No file yet is no history, not an error.
        assert!(load_history(&d.join("none.jsonl"), &plain).expect("nothing").blocks.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A line that does not read, one cut short or numbered out of order is
    /// skipped and counted; the earlier file is read first; and only the
    /// newest `CAPACITY` are kept.
    #[test]
    fn a_kept_line_that_does_not_read_is_skipped_and_the_newest_kept() {
        let d = dir("skip");
        let path = d.join("blocks.jsonl");
        let line = |seq: u64| {
            let mut b = block("800.1", ME);
            b.seq = seq;
            serde_json::to_string(&b).expect("a line")
        };
        let older: Vec<String> = (1..=CAPACITY as u64).map(line).collect();
        std::fs::write(d.join("blocks.jsonl.1"), format!("{}\nnot a block\n", older.join("\n"))).expect("written");
        let newer = format!("{}\n{}\n{}\n{}", line(CAPACITY as u64 + 1), line(5), line(CAPACITY as u64 + 2), &line(CAPACITY as u64 + 3)[..30]);
        std::fs::write(&path, newer).expect("written");
        let loaded = load_history(&path, &plain).expect("read");
        assert_eq!(loaded.skipped, 3, "garbage, one out of order and one cut short");
        assert_eq!(loaded.blocks.len(), CAPACITY);
        assert_eq!((loaded.blocks[0].seq, loaded.blocks[CAPACITY - 1].seq), (3, CAPACITY as u64 + 2));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Session names start again at each start of guardd-linux, so a session
    /// is shown only blocks made since this start, and only of its own
    /// account, whatever their session's name; outside a session, the
    /// account's blocks from before the restart too.
    #[test]
    fn a_session_is_shown_no_block_of_another_start_or_another_account() {
        let seqs = |v: Vec<Block>| v.iter().map(|b| b.seq).collect::<Vec<_>>();
        let other_account = Users { auid: 1001, euid: 1001 };
        let mut first = Feed::default();
        first.offer(block("800.1", ME));
        first.offer(block("800.2", other_account));
        let mut f = Feed::default();
        f.resume(first.recent(&Viewer { uid: 0, session: None }, 10, 0));
        // The same names, given again after the restart.
        f.offer(block("800.1", ME));
        f.offer(block("800.2", other_account));
        let s = Viewer { uid: 1000, session: Some("800.1".into()) };
        assert_eq!(seqs(f.recent(&s, 10, 0)), [3], "not the block of an earlier start's session of that name");
        let rx = f.watch(Viewer { uid: 1000, session: Some("800.2".into()) }).expect("a watch");
        assert!(f.recent(&Viewer { uid: 1000, session: Some("800.2".into()) }, 10, 0).is_empty(), "nor another account's");
        f.offer(block("800.2", other_account));
        assert!(rx.try_recv().is_err(), "nor is a watcher in a session sent another account's");
        assert_eq!(seqs(f.recent(&Viewer { uid: 1000, session: None }, 10, 0)), [1, 3], "outside a session, the account's, kept ones too");
    }

    /// Two accounts holding every watch they may leave room for every other.
    #[test]
    fn two_accounts_cannot_hold_every_place_to_watch() {
        let mut f = Feed::default();
        let mut held = Vec::new();
        for uid in [2000, 2001] {
            for session in [None, Some("800.1")] {
                for _ in 0..WATCHERS_PER_USER {
                    held.push(f.watch(Viewer { uid, session: session.map(str::to_owned) }).expect("its own share"));
                }
            }
        }
        assert!(f.watch(Viewer { uid: 1000, session: None }).is_ok(), "the developer's notifier still has a place");
    }

    /// Whether a program of an account outside any session, as its notifier,
    /// is watching, and since when, is the feed's own to say from its
    /// watchers; a session's watch is not its account's notifier, and one
    /// gone is not watching.
    #[test]
    fn whether_an_account_is_watched_is_the_feeds_own_to_say() {
        let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let mut f = Feed::default();
        assert_eq!(f.watched_since(1000), None);
        let before = now();
        let rx = f.watch(Viewer { uid: 1000, session: None }).expect("a watch");
        let _in_session = f.watch(Viewer { uid: 1001, session: Some("800.1".into()) }).expect("a session's watch");
        let since = f.watched_since(1000).expect("watched");
        assert!(since >= before && since <= now(), "{since}");
        assert_eq!(f.watched_since(1001), None, "a session's watch is not its account's notifier");
        assert_eq!(f.watched_since(1002), None);
        drop(rx);
        assert_eq!(f.watched_since(1000), None, "a watcher gone is not watching");
    }

    /// A watcher that does not read loses blocks past its queue; the feed
    /// never waits for it, and counts what it lost.
    /// A session's write to a history file, told under R-100, is a block the
    /// developer is shown, naming the file as the shell's or a command's
    /// history; without the feed's arm for the rule it is in the decision log
    /// alone. A refusal of a mail store under the same rule is a block too.
    #[test]
    fn a_told_history_write_and_a_refused_mail_store_are_blocks() {
        let told = open(Some("900.1"), "/home/dev/.bash_history", None, Answer::Allow, Verdict::Log, Some("R-100"));
        let b = block_of(&told, ME, None, 1).expect("a block for a told history write");
        assert_eq!((b.outcome, b.rule.as_str(), b.what.as_str(), b.credential.as_str(), b.file.as_str()), (Outcome::Told, "R-100", "shell history", "script_secrets", "/home/dev/.bash_history"));
        let command = open(Some("900.1"), "/home/dev/.psql_history", None, Answer::Allow, Verdict::Log, Some("R-100"));
        assert_eq!(block_of(&command, ME, None, 1).map(|b| b.what), Some("command history".to_owned()));
        // Outside every session it is no block, and another rule's told open is none.
        let outside = open(None, "/home/dev/.bash_history", None, Answer::Allow, Verdict::Log, Some("R-100"));
        assert!(block_of(&outside, ME, None, 1).is_none());
        let other = open(Some("900.1"), "/home/dev/.bash_history", None, Answer::Allow, Verdict::Log, Some("R-099"));
        assert!(block_of(&other, ME, None, 1).is_none());
        let mail = open(Some("900.1"), "/home/dev/Maildir/cur/x", None, Answer::Deny, Verdict::Deny, Some("R-100"));
        let b = block_of(&mail, ME, None, 1).expect("a block for a refused mail store");
        assert_eq!((b.outcome, b.credential.as_str(), b.what.as_str(), b.tier), (Outcome::Denied, "mail_store", "mail store", 1));
    }

    #[test]
    fn a_watcher_that_falls_behind_loses_blocks_and_nothing_waits() {
        let mut f = Feed::default();
        let rx = f.watch(Viewer { uid: 1000, session: None }).expect("a watch");
        for _ in 0..(WATCH_QUEUE + 10) {
            f.offer(block("800.1", ME));
        }
        assert_eq!(f.dropped, 10);
        assert_eq!(rx.try_iter().count(), WATCH_QUEUE);
    }

    /// R-046: a session's run of a program from an open file is a block named
    /// by the rule's own words, refused, told or observed; a told one of
    /// another rule is none, nor is the developer's own, nor a different
    /// event of the rule's.
    #[test]
    fn a_run_from_an_open_file_is_named_by_the_rule_and_told_or_refused_as_a_block() {
        let rule = policy::evade::RULE;
        let exec = |session: Option<&str>, sent: Answer, would: Verdict, rule: &str| {
            let mut r = open(session, "/dev/fd/5", None, sent, would, Some(rule));
            r.event = EventKind::AuthExec;
            r.target = Target::Process(ProcessInfo { pid: 812, token: crate::procs::token(812, 3), path: "/dev/fd/5".into(), signing_id: None, team_id: None, code: None });
            r
        };
        for (sent, would, outcome) in [(Answer::Deny, Verdict::Deny, Outcome::Denied), (Answer::Allow, Verdict::Log, Outcome::Told), (Answer::Allow, Verdict::Deny, Outcome::WouldDeny)] {
            let b = block_of(&exec(Some("800.1"), sent, would, rule), ME, None, 1).unwrap_or_else(|| panic!("{outcome:?}: a block"));
            assert_eq!((b.event.as_str(), b.outcome, b.rule.as_str(), b.what.as_str(), b.credential.as_str(), b.tier, b.file.as_str()), ("exec_fd", outcome, rule, policy::evade::EVADE.what, "files", 0, "/dev/fd/5"));
        }
        assert!(block_of(&exec(Some("800.1"), Answer::Allow, Verdict::Log, "R-013"), ME, None, 1).is_none(), "another rule's told decision is no block");
        assert!(block_of(&exec(None, Answer::Allow, Verdict::Log, rule), ME, None, 1).is_none(), "outside every session");
        assert!(block_of(&open(Some("800.1"), "/dev/fd/5", None, Answer::Allow, Verdict::Log, Some(rule)), ME, None, 1).is_none(), "an open is none of the rule's events");
    }

    /// R-047: a module a session from outside asked for is a block named by the
    /// module, told or refused; with no session it is none.
    #[test]
    fn a_module_a_session_asked_for_is_a_block() {
        let made = |answer, verdict, session: Option<&str>| {
            let mut rec = open(session, "net-pf-29", None, answer, verdict, Some(policy::modules::RULE));
            rec.event = EventKind::AuthModuleRequest;
            block_of(&rec, ME, None, 1)
        };
        for (answer, verdict, outcome) in [(Answer::Deny, Verdict::Deny, Outcome::Denied), (Answer::Allow, Verdict::Log, Outcome::Told)] {
            let b = made(answer, verdict, Some("900.1")).expect("a block");
            assert_eq!((b.event.as_str(), b.outcome, b.rule.as_str(), b.what.as_str(), b.file.as_str(), b.detail), ("module", outcome, "R-047", "a kernel module", "net-pf-29", None));
        }
        assert!(made(Answer::Allow, Verdict::Log, None).is_none());
    }

    /// R-046's set of a large attribute is a block told, named by the
    /// attribute and carrying its size, never a refusal's; another rule's, the
    /// developer's own and a different event of the rule's are none.
    #[test]
    fn a_hidden_attribute_is_a_told_block_named_by_the_attribute_with_its_size() {
        let rule = policy::evade::RULE;
        let set = |session: Option<&str>, rule: &str| {
            let mut r = open(session, "user.payload", None, Answer::Allow, Verdict::Log, Some(rule));
            r.event = EventKind::AuthSetextattr;
            r.args = vec!["setxattr".into(), "300".into()];
            r
        };
        let b = block_of(&set(Some("800.1"), rule), ME, None, 1).expect("a block");
        assert_eq!((b.event.as_str(), b.outcome, b.rule.as_str(), b.what.as_str(), b.file.as_str(), b.detail.as_deref()), ("setxattr", Outcome::Told, rule, policy::evade::EVADE.what, "user.payload", Some("300")));
        assert!(block_of(&set(Some("800.1"), "R-013"), ME, None, 1).is_none(), "another rule's");
        assert!(block_of(&set(None, rule), ME, None, 1).is_none(), "outside every session");
        let mut unlink = set(Some("800.1"), rule);
        unlink.event = EventKind::AuthUnlink;
        assert!(block_of(&unlink, ME, None, 1).is_none(), "another event of the rule's");
        let mut exec = open(Some("800.1"), "/dev/fd/5", None, Answer::Allow, Verdict::Log, Some(rule));
        exec.event = EventKind::AuthExec;
        exec.target = Target::Process(ProcessInfo { pid: 812, token: crate::procs::token(812, 3), path: "/dev/fd/5".into(), signing_id: None, team_id: None, code: None });
        exec.args = vec!["exec_fd".into()];
        assert_eq!(block_of(&exec, ME, None, 1).and_then(|b| b.detail), None, "a run carries no size");
    }
}
