//! The answer socket for Guard's SSH agent proxy on macOS, `guard-ssh-agent`
//! (`control::agent`), served on threads of its own, never by an Endpoint
//! Security worker.
//!
//! It answers only a process running Guard's proxy from Guard's folder, in
//! no session, as an account the configuration's `ssh_agent` names, or as
//! another account, for which every peer is answered whole, so that R-007
//! judges that account's sessions as before. Three requests:
//!
//! - the proxy names the socket it listens on, which becomes its account's
//!   proxy socket, by volume and inode, once `guardd` finds the proxy
//!   listening there, and stays so while the naming's connection is open;
//! - it asks about a peer, by its audit token and the handle of the socket
//!   at its end: a process in no session, whole; one in a session, bound;
//!   anything else, refused. A peer answered is a live process of the
//!   proxy's account or root's, the image the token names before and after
//!   its descriptors are read, holding a socket with that handle, and one
//!   lineage recorded. A closed socket's handle goes to the next socket
//!   made, so the socket found is the connection's other end only with the
//!   proxy's own check: it reads its end's peer handle again once answered,
//!   and refuses the connection unless that end is still the one it named;
//! - it reports what a session's connection was refused, which `guardd`
//!   records under R-007 in the peer's session, as a refused connect to the
//!   proxy's socket, the block telling what was refused;
//! - it reports the host key a session's connection signed in to, as its
//!   fingerprint alone, which `guardd` tells under R-039 in the peer's
//!   session if its account has no record of the key (`policy::hosts`),
//!   for a peer answered bound and for a share of asks each, and never
//!   refuses anything for it.
//!
//! In observe mode every peer is answered whole, refusing nothing, as
//! Linux's proxy does.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};

use control::agent::{Answer, Ask, Refusal};
use model::{AgentTag, Mode, ProcessInfo, ProcessKey, ProcessToken};

/// Guard's proxy, as the installer puts it.
pub const PROXY: &str = "/Library/Application Support/Guard/bin/guard-ssh-agent";

/// The most peers remembered as answered bound, for their refusals'
/// records, in all.
pub const MAX_ASKED: usize = 1024;

/// The most of them one account's proxy may have remembered: past it the
/// oldest of that account's is forgotten, never another account's.
pub const MAX_ASKED_PER_ACCOUNT: usize = 256;

/// The most sessions of one account remembered by name, with their tags,
/// for a sign-in to be told in one whose peer is no longer held.
pub const MAX_SESSIONS_PER_ACCOUNT: usize = 256;

/// The sign-ins of one process told of: one `ssh` makes one bound
/// connection and signs in on it once.
pub const MAX_HOST_ASKS: u32 = 2;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One account's proxy socket, as named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Named {
    pub dev: u64,
    pub ino: u64,
    pub path: String,
    /// Which naming it is, so that only its own end forgets it.
    pub generation: u64,
}

#[derive(Debug, Default)]
struct Account {
    upstream: Option<String>,
    /// The fronted agent's socket's volume and inode, where its path leads,
    /// as a naming last found them.
    upstream_id: Option<(u64, u64)>,
    named: Option<Named>,
    /// The sockets the keys' agent listens on, its own in `~/.ssh/agent`
    /// among them, oldest first.
    keys: VecDeque<KeysSocket>,
}

/// A socket the keys' agent listens on: by volume and inode, where it was
/// found, and the agent's process by pid and pidversion, which the record
/// that keeps it across a restart asks after.
#[derive(Clone, Debug, PartialEq, Eq)]
struct KeysSocket {
    id: (u64, u64),
    path: String,
    process: (u32, u32),
}

/// The most sockets of the keys' agent's kept for one account; the oldest
/// is forgotten past it, to be found again by a listing at a session's next
/// connect to it.
pub const MAX_KEYS_SOCKETS: usize = 64;

/// The accounts behind the proxy, and each one's proxy socket once named.
#[derive(Debug, Default)]
pub struct Proxies {
    accounts: HashMap<u32, Account>,
    next: u64,
}

impl Proxies {
    /// The accounts the configuration names, each with the agent it fronts
    /// if not the keys' job's.
    pub fn new(accounts: &[(u32, Option<String>)]) -> Proxies {
        Proxies { accounts: accounts.iter().map(|(u, up)| (*u, Account { upstream: up.clone(), ..Account::default() })).collect(), next: 0 }
    }

    /// Whether the account's agent is behind the proxy.
    pub fn fronted(&self, uid: u32) -> bool {
        self.accounts.contains_key(&uid)
    }

    /// The account's proxy socket, once named.
    pub fn named(&self, uid: u32) -> Option<&Named> {
        self.accounts.get(&uid).and_then(|a| a.named.as_ref())
    }

    /// The account's proxy socket is the one at `path`, `(dev, ino)`, from
    /// now; gives the naming's generation, or None for an account not
    /// behind the proxy.
    pub fn name(&mut self, uid: u32, (dev, ino): (u64, u64), path: &str) -> Option<u64> {
        let a = self.accounts.get_mut(&uid)?;
        self.next += 1;
        a.named = Some(Named { dev, ino, path: path.to_owned(), generation: self.next });
        Some(self.next)
    }

    /// The agent the account's proxy fronts, if not the keys' job's.
    pub fn upstream(&self, uid: u32) -> Option<&str> {
        self.accounts.get(&uid).and_then(|a| a.upstream.as_deref())
    }

    /// Where the agent the account's proxy fronts leads, as found.
    pub fn found_upstream(&mut self, uid: u32, id: Option<(u64, u64)>) {
        if let Some(a) = self.accounts.get_mut(&uid) {
            a.upstream_id = id;
        }
    }

    /// The socket `(dev, ino)` is one the keys' agent of the account `owner`
    /// listens on, Apple's `ssh-agent -l` run by Guard's keys' job
    /// (`sockets::Holder::launchd_ssh_agent`): behind the proxy from now,
    /// whatever its name, found at `path`, listened on by the keys' agent's
    /// `process`, by pid and pidversion. Nothing for an account not behind it.
    /// True if it is new, for the record to keep it.
    pub fn note_keys(&mut self, owner: u32, id: (u64, u64), path: &str, process: (u32, u32)) -> bool {
        let Some(a) = self.accounts.get_mut(&owner) else { return false };
        if a.keys.iter().any(|k| k.id == id) {
            return false;
        }
        a.keys.push_back(KeysSocket { id, path: path.to_owned(), process });
        while a.keys.len() > MAX_KEYS_SOCKETS {
            a.keys.pop_front();
        }
        true
    }

    /// Every account's keys' sockets, for the record.
    pub fn kept(&self) -> Vec<crate::keys_record::Kept> {
        let mut out = Vec::new();
        for (uid, a) in &self.accounts {
            for k in &a.keys {
                let (dev, ino) = k.id;
                out.push(crate::keys_record::Kept { uid: *uid, dev, ino, path: k.path.clone(), pid: k.process.0, generation: k.process.1 });
            }
        }
        out
    }

    /// How R-007 sees the socket at `path`, `(dev, ino)`, owned by `owner`
    /// (`policy::Fronted`).
    pub fn fronted_as(&self, path: &str, id: (u64, u64), owner: u32) -> policy::Fronted {
        let Some(a) = self.accounts.get(&owner) else {
            return policy::Fronted::Not;
        };
        if a.named.as_ref().is_some_and(|n| (n.dev, n.ino) == id) {
            return policy::Fronted::Proxy;
        }
        let upstream = a.upstream.as_deref().is_some_and(|u| policy::same_path(u, path)) || a.upstream_id == Some(id);
        if policy::launchd_socket(path) || upstream || a.keys.iter().any(|k| k.id == id) {
            return policy::Fronted::Behind;
        }
        policy::Fronted::Not
    }

    /// The naming `generation` has ended: forgotten, unless a newer one
    /// took its place.
    pub fn forget(&mut self, uid: u32, generation: u64) {
        if let Some(a) = self.accounts.get_mut(&uid)
            && a.named.as_ref().is_some_and(|n| n.generation == generation)
        {
            a.named = None;
        }
    }
}

/// What `guardd` reads of the processes and files an answer is about.
pub trait Facts {
    /// Why the process `asker` names is not Guard's proxy, running from
    /// Guard's folder, signed, in no session, recorded by lineage and
    /// started with no loading `DYLD_` variable, as an account that is not
    /// root's; None if it is.
    fn not_proxy(&self, asker: ProcessToken) -> Option<String>;
    /// Whether the pid runs the image `token` names, now.
    fn alive(&self, token: ProcessToken) -> bool;
    /// Whether the process holds the socket with this handle; None if its
    /// descriptors cannot be read whole.
    fn holds(&self, pid: u32, handle: u64) -> Option<bool>;
    /// The image's session as lineage holds it, `Some(None)` outside every
    /// one, and None for an image it has not recorded: read together, so that
    /// one forgotten between two reads is never taken for one outside.
    fn standing(&self, token: ProcessToken) -> Option<Option<AgentTag>>;
    /// The process, as a record names it.
    fn info(&self, token: ProcessToken) -> ProcessInfo;
    /// The file at `path`: its volume, inode and owner, if it is a socket.
    fn socket(&self, path: &str) -> Option<(u64, u64, u32)>;
    /// Whether the process listens at `path`; None if its descriptors
    /// cannot be read whole.
    fn listens(&self, pid: u32, path: &str) -> Option<bool>;
    /// Where `path` leads, its links followed, if a socket is there: its
    /// volume and inode.
    fn resolve(&self, path: &str) -> Option<(u64, u64)>;
    /// What `ssh`, the process the token names, was given to reach, by its
    /// own arguments: none where they name none or cannot be read.
    fn hint(&self, _token: ProcessToken) -> Option<String> {
        None
    }
}

/// The answer for the peer `token` names, asked by the proxy of the
/// account `asker_uid`, at whose end of the connection is the socket
/// `handle`; and its session, when bound.
pub fn decide_peer(asker_uid: u32, fronted: bool, mode: Mode, token: ProcessToken, handle: u64, facts: &dyn Facts) -> (Answer, Option<AgentTag>) {
    let refused = |why: String| (Answer::Refused { why }, None);
    let (pid, euid) = (token.key.pid, token.users.euid);
    if euid != asker_uid && euid != 0 {
        return refused(format!("pid {pid} runs as uid {euid}, and this agent serves uid {asker_uid} and root alone"));
    }
    // An account not behind the proxy: its sessions are judged by R-007 as
    // before, at the connect.
    if !fronted {
        return (Answer::Whole {}, None);
    }
    if !facts.alive(token) {
        return refused(format!("pid {pid}, the process that last used the connection, has ended or runs another program, so who uses it cannot be judged"));
    }
    match facts.holds(pid, handle) {
        Some(true) => {}
        Some(false) => return refused(format!(
            "pid {pid} held no socket with the connection's handle when its descriptors were read, so either another process holds the connection or its client closed its end before they were read"
        )),
        None => return refused(format!("pid {pid}'s descriptors could not be read, so whether it holds the connection cannot be told")),
    }
    // The descriptors were read by pid: they were the token's image's only
    // if that image still runs once they have been read, since a pid ended
    // and reused meanwhile would have had another process's read.
    if !facts.alive(token) {
        return refused(format!("pid {pid} ended or ran another program while its descriptors were read, so whether it holds the connection cannot be told"));
    }
    let Some(session) = facts.standing(token) else {
        return refused(format!("guardd holds no record of how pid {pid} started, so whether it is in a session cannot be told"));
    };
    match session {
        _ if mode == Mode::Observe => (Answer::Whole {}, None),
        Some(t) => (Answer::Bound { session: t.session.clone() }, Some(t)),
        None => (Answer::Whole {}, None),
    }
}

/// Whether the socket at `path` may be named as the account `uid`'s proxy
/// socket by its proxy, the process `pid`: a socket launchd made for a
/// job's `Listeners` (`policy::launchd_socket`), owned by the account, at
/// which the proxy listens. Gives its volume and inode.
pub fn check_name(uid: u32, pid: u32, path: &str, facts: &dyn Facts) -> Result<(u64, u64), String> {
    if !policy::launchd_socket(path) {
        return Err(format!("{path} is not a socket launchd made for a job"));
    }
    let Some((dev, ino, owner)) = facts.socket(path) else {
        return Err(format!("no socket is at {path}"));
    };
    if owner != uid {
        return Err(format!("the socket at {path} is uid {owner}'s, not uid {uid}'s"));
    }
    match facts.listens(pid, path) {
        Some(true) => Ok((dev, ino)),
        Some(false) => Err(format!("pid {pid} does not listen at {path}")),
        None => Err(format!("pid {pid}'s descriptors could not be read")),
    }
}

/// The peers answered bound, by process key, for their refusals' records.
#[derive(Debug, Default)]
pub struct Asked {
    by_key: HashMap<ProcessKey, (u32, ProcessInfo, AgentTag)>,
    /// Each account's peers, oldest first, so that no account evicts
    /// another's.
    order: HashMap<u32, VecDeque<ProcessKey>>,
    /// Each account's sessions by name, oldest first.
    sessions: HashMap<u32, VecDeque<AgentTag>>,
    /// Sign-ins that could not be told, for the line that says so.
    silenced: u64,
    /// How many sign-ins of each process were told of, kept as long as the
    /// peers are, not begun again by another connection of the same process.
    host_asks: HashMap<ProcessKey, u32>,
    host_order: VecDeque<ProcessKey>,
}


impl Asked {
    fn keep(&mut self, asker_uid: u32, info: ProcessInfo, tag: AgentTag) {
        let key = info.token.key;
        let sessions = self.sessions.entry(asker_uid).or_default();
        if !sessions.iter().any(|t| t.session == tag.session) {
            sessions.push_back(tag.clone());
            while sessions.len() > MAX_SESSIONS_PER_ACCOUNT {
                sessions.pop_front();
            }
        }
        let order = self.order.entry(asker_uid).or_default();
        if self.by_key.insert(key, (asker_uid, info, tag)).is_none() {
            order.push_back(key);
        }
        while order.len() > MAX_ASKED_PER_ACCOUNT {
            if let Some(old) = order.pop_front() {
                self.by_key.remove(&old);
            }
        }
    }

    /// The tag of the account's session named `name`, if it is remembered.
    fn session_tag(&self, asker_uid: u32, name: &str) -> Option<AgentTag> {
        self.sessions.get(&asker_uid)?.iter().find(|t| t.session == name).cloned()
    }

    /// Count a sign-in that could not be told; true when it is one to say,
    /// which is the first, the second, the fourth, the eighth and so on.
    fn silenced(&mut self) -> bool {
        self.silenced += 1;
        self.silenced.is_power_of_two()
    }

    fn get(&self, asker_uid: u32, key: ProcessKey) -> Option<(ProcessInfo, AgentTag)> {
        self.by_key.get(&key).filter(|(u, ..)| *u == asker_uid).map(|(_, i, t)| (i.clone(), t.clone()))
    }

    /// The peer, if it was answered bound for this account's proxy, and
    /// whether it has asked more than [`MAX_HOST_ASKS`] times, counting this
    /// one: a process that asks again and again is told of in doubt, not
    /// refused.
    fn host_ask(&mut self, asker_uid: u32, key: ProcessKey) -> Option<(ProcessInfo, AgentTag, bool)> {
        let (info, tag) = self.get(asker_uid, key)?;
        if !self.host_asks.contains_key(&key) {
            self.host_order.push_back(key);
            while self.host_order.len() > MAX_ASKED {
                if let Some(old) = self.host_order.pop_front() {
                    self.host_asks.remove(&old);
                }
            }
        }
        let n = self.host_asks.entry(key).or_insert(0);
        let over = *n >= MAX_HOST_ASKS;
        *n = n.saturating_add(1);
        Some((info, tag, over))
    }
}

/// A refusal to record: the peer, its session, the proxy's socket and what
/// it was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub info: ProcessInfo,
    pub tag: AgentTag,
    pub socket: String,
    pub what: Refusal,
}

/// What is to be told of a sign-in: the peer, its session, and which line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedIn {
    pub info: ProcessInfo,
    pub tag: AgentTag,
    pub what: Said,
}

/// A host to tell, or the one line for a flood of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Said {
    Tell(policy::hosts::Tell),
    Summary(policy::hosts::Summary),
}

/// What the telling of a sign-in needs: the record, the clock, where it is
/// told and where a fault of the record is said.
pub struct Recording<'a> {
    pub hosts: &'a Mutex<control::signed_hosts::Store>,
    /// Seconds since the epoch, now.
    pub now: &'a (dyn Fn() -> u64 + Sync),
    pub told: &'a (dyn Fn(SignedIn) + Sync),
    pub said: &'a (dyn Fn(&str) + Sync),
}

/// What an answer needs beside the facts.
pub struct Answerer<'a> {
    pub proxies: &'a Mutex<Proxies>,
    pub asked: &'a Mutex<Asked>,
    pub mode: Mode,
    pub record: &'a (dyn Fn(Report) + Sync),
    /// The telling of sign-ins; none where this `guardd` does not tell them.
    pub signin: Option<&'a Recording<'a>>,
}

/// What became of a naming, for its connection to hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    pub uid: u32,
    pub generation: u64,
}

impl Answerer<'_> {
    /// The answer to one request from the process `asker` names; and for a
    /// name taken, the naming its connection holds.
    pub fn answer(&self, asker: ProcessToken, ask: &Ask, facts: &dyn Facts) -> (Answer, Option<Held>) {
        let error = |error: String| (Answer::Error { error }, None);
        if let Some(why) = facts.not_proxy(asker) {
            return error(format!("guardd answers Guard's SSH agent proxy alone, and pid {} is not it: {why}", asker.key.pid));
        }
        let uid = asker.users.euid;
        let fronted = lock(self.proxies).fronted(uid);
        match ask {
            Ask::Name { socket } => {
                if !fronted {
                    return error(format!("uid {uid}'s agent is not behind Guard's proxy in guardd's configuration"));
                }
                match check_name(uid, asker.key.pid, socket, facts) {
                    // Its sockets were read by pid: the asker's only if it
                    // still runs the image its token names once they have
                    // been read.
                    Ok(_) if !facts.alive(asker) => (
                        Answer::Refused { why: format!("pid {} ended or ran another program while its sockets were read", asker.key.pid) },
                        None,
                    ),
                    Ok(id) => {
                        // Where the fronted agent leads, read here, off the
                        // worker, so that a link to it is known by inode.
                        let upstream = lock(self.proxies).upstream(uid).map(str::to_owned);
                        let found = upstream.as_deref().and_then(|u| facts.resolve(u));
                        let mut proxies = lock(self.proxies);
                        proxies.found_upstream(uid, found);
                        match proxies.name(uid, id, socket) {
                            Some(generation) => (Answer::Named {}, Some(Held { uid, generation })),
                            None => error(format!("uid {uid}'s agent is not behind Guard's proxy in guardd's configuration")),
                        }
                    }
                    Err(why) => (Answer::Refused { why }, None),
                }
            }
            Ask::Peer { token, handle } => {
                let token = ProcessToken::from_fields(*token);
                let (answer, tag) = decide_peer(uid, fronted, self.mode, token, *handle, facts);
                if let Some(t) = tag {
                    lock(self.asked).keep(uid, facts.info(token), t);
                }
                (answer, None)
            }
            Ask::Refused { token, what } => {
                let key = ProcessToken::from_fields(*token).key;
                let Some((info, tag)) = lock(self.asked).get(uid, key) else {
                    return error(format!("no connection of pid {} was answered bound for uid {uid}'s proxy", key.pid));
                };
                let socket = lock(self.proxies).named(uid).map(|n| n.path.clone()).unwrap_or_else(|| control::agent::SOCKET.to_owned());
                (self.record)(Report { info, tag, socket, what: *what });
                (Answer::Recorded {}, None)
            }
            Ask::Host { token, fingerprint, session } => {
                let Some(recording) = self.signin else {
                    return error("this guardd does not record the host keys sessions sign in to".to_owned());
                };
                if !fronted {
                    return error(format!("uid {uid}'s agent is not behind Guard's proxy in guardd's configuration"));
                }
                let peer = ProcessToken::from_fields(*token);
                // The peer as it was answered bound, or, where the table no
                // longer holds it, as lineage still has it, or by the
                // session the proxy was told it was in: told on any doubt,
                // never silenced, and in doubt never recorded.
                let held = lock(self.asked).host_ask(uid, peer.key);
                let (info, tag, doubt) = match held {
                    Some((info, tag, over)) => (info, tag, over.then_some("repeated")),
                    None => {
                        let live = facts.standing(peer).flatten().filter(|_| peer.users.euid == uid || peer.users.euid == 0);
                        let named = || session.as_deref().and_then(control::agent::session_name).and_then(|n| lock(self.asked).session_tag(uid, n));
                        match live.or_else(named) {
                            Some(tag) => (facts.info(peer), tag, Some("untracked")),
                            None => {
                                if lock(self.asked).silenced() {
                                    (recording.said)(&format!("a sign-in of pid {} to a host key could not be told: no session of uid {uid}'s proxy is known for it", peer.key.pid));
                                }
                                return error(format!("no connection of pid {} was answered bound for uid {uid}'s proxy, and no session is known for it", peer.key.pid));
                            }
                        }
                    }
                };
                let hint = facts.hint(peer);
                let signin = policy::hosts::Signin {
                    uid: Some(uid),
                    pid: info.pid,
                    session: Some(policy::hosts::Session { id: &tag.session, kind: Some(tag.kind) }),
                    fingerprint: policy::hosts::Fingerprint::parse(fingerprint),
                    hint: hint.as_deref(),
                    doubt,
                };
                let decision = lock(recording.hosts).decide(&signin, (recording.now)(), recording.said);
                match decision {
                    policy::hosts::Decision::Tell(t) => (recording.told)(SignedIn { info, tag, what: Said::Tell(t) }),
                    policy::hosts::Decision::Summary(s) => (recording.told)(SignedIn { info, tag, what: Said::Summary(s) }),
                    policy::hosts::Decision::Outside | policy::hosts::Decision::Known | policy::hosts::Decision::Over => {}
                }
                (Answer::Recorded {}, None)
            }
        }
    }
}

/// The connections open on the answer socket, counted so that no one can
/// hold every place: at most [`MAX_OPEN`] in all, at most [`MAX_PER_ACCOUNT`]
/// of one account's proxy, and its namings, which last as long as both run,
/// counted apart, at most [`MAX_NAMINGS`].
#[derive(Debug, Default)]
pub struct Open {
    total: usize,
    by_account: HashMap<u32, usize>,
    namings: HashMap<u32, usize>,
}

/// Requests open at once, every account's.
pub const MAX_OPEN: usize = 64;
/// Requests one account's proxy may have open at once.
pub const MAX_PER_ACCOUNT: usize = 16;
/// Namings one account's proxy may hold.
pub const MAX_NAMINGS: usize = 2;

impl Open {
    /// A place for a request of `uid`'s proxy; false if none is left.
    pub fn take(&mut self, uid: u32) -> bool {
        let mine = self.by_account.get(&uid).copied().unwrap_or(0);
        if self.total >= MAX_OPEN || mine >= MAX_PER_ACCOUNT {
            return false;
        }
        self.total += 1;
        self.by_account.insert(uid, mine + 1);
        true
    }

    /// A request's place given back.
    pub fn give(&mut self, uid: u32) {
        self.total = self.total.saturating_sub(1);
        if let Some(n) = self.by_account.get_mut(&uid) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.by_account.remove(&uid);
            }
        }
    }

    /// A request of `uid`'s that took a name holds a naming instead of its
    /// request's place; false if the account holds its namings already.
    pub fn name(&mut self, uid: u32) -> bool {
        let held = self.namings.get(&uid).copied().unwrap_or(0);
        if held >= MAX_NAMINGS {
            return false;
        }
        self.namings.insert(uid, held + 1);
        self.give(uid);
        true
    }

    /// A naming ended.
    pub fn unname(&mut self, uid: u32) {
        if let Some(n) = self.namings.get_mut(&uid) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.namings.remove(&uid);
            }
        }
    }
}

/// The socket itself: an accept loop and a thread for each connection from
/// Guard's proxy, its asker named at the accept and any other closed there,
/// unread; places counted by [`Open`]; each request read within
/// [`server::REQUEST_TIME`], and every thread ending within
/// [`server::POLL`] of `stop`.
#[cfg(target_os = "macos")]
pub mod server {
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, RawFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use control::agent::{self as wire, Answer};
    use model::ProcessToken;

    use super::{Answerer, Facts, Open, lock};
    /// A request has this long, in all, to arrive.
    pub const REQUEST_TIME: Duration = Duration::from_secs(2);
    /// How often a wait looks at `stop`.
    pub const POLL: Duration = Duration::from_millis(500);

    fn readable(fd: RawFd, timeout: Duration) -> bool {
        let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let ms = libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX);
        // SAFETY: one valid pollfd for the length of the call.
        unsafe { libc::poll(&mut p, 1, ms) > 0 }
    }

    /// One request line, within [`REQUEST_TIME`] however it trickles in.
    fn read_line(c: &mut UnixStream) -> io::Result<String> {
        let until = Instant::now() + REQUEST_TIME;
        let mut line = Vec::new();
        let mut buf = [0u8; 256];
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "the request took too long to arrive"));
            }
            c.set_read_timeout(Some(left))?;
            let n = c.read(&mut buf)?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "closed before a whole request"));
            }
            line.extend_from_slice(&buf[..n]);
            if let Some(end) = line.iter().position(|&b| b == b'\n') {
                line.truncate(end);
                return Ok(String::from_utf8_lossy(&line).into_owned());
            }
            if line.len() > wire::MAX_LINE {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "a request too long"));
            }
        }
    }

    /// Serve `l` until `stop`. Each connection's asker is named at its
    /// accept, before any byte is read: with nothing sent yet, the token
    /// names the process that connected (`sockets::peer_token`). Anything
    /// but Guard's proxy is closed there, unread, holding no place, so that
    /// no other process, a session's included, can starve the proxy's requests.
    pub fn run(l: &UnixListener, a: &Answerer<'_>, facts: &(dyn Facts + Sync), stop: &AtomicBool) {
        if l.set_nonblocking(true).is_err() {
            return;
        }
        let open = Mutex::new(Open::default());
        std::thread::scope(|s| {
            while !stop.load(Ordering::Relaxed) {
                if !readable(l.as_raw_fd(), POLL) {
                    continue;
                }
                let c = match l.accept() {
                    Ok((c, _)) => c,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(50));
                        continue;
                    }
                };
                if c.set_nonblocking(false).is_err() {
                    continue;
                }
                let Ok(connector) = sockets::peer_token(c.as_raw_fd()) else { continue };
                if facts.not_proxy(connector).is_some() {
                    continue;
                }
                let uid = connector.users.euid;
                if !lock(&open).take(uid) {
                    continue;
                }
                let open = &open;
                let started = std::thread::Builder::new().name("guardd-agent-client".into()).spawn_scoped(s, move || {
                    connection(c, connector, a, facts, stop, open);
                });
                if started.is_err() {
                    lock(open).give(uid);
                }
            }
        });
    }

    /// One connection from Guard's proxy, `connector`: its request, then
    /// its asker named again, which must be the process that connected; its
    /// answer; and, for a name taken, the wait until either side ends it,
    /// held as a naming rather than a request, the name then forgotten.
    fn connection(mut c: UnixStream, connector: ProcessToken, a: &Answerer<'_>, facts: &dyn Facts, stop: &AtomicBool, open: &Mutex<Open>) {
        let uid = connector.users.euid;
        let mut naming = false;
        serve_one(&mut c, connector, a, facts, stop, open, &mut naming);
        let mut o = lock(open);
        if naming { o.unname(uid) } else { o.give(uid) }
    }

    fn serve_one(c: &mut UnixStream, connector: ProcessToken, a: &Answerer<'_>, facts: &dyn Facts, stop: &AtomicBool, open: &Mutex<Open>, naming: &mut bool) {
        let _ = c.set_write_timeout(Some(REQUEST_TIME));
        let Ok(line) = read_line(c) else { return };
        let Ok(asker) = sockets::peer_token(c.as_raw_fd()) else { return };
        if asker.key != connector.key {
            return;
        }
        let (mut answer, mut held) = match wire::parse_ask(&line) {
            Ok(ask) => a.answer(asker, &ask, facts),
            Err(error) => (Answer::Error { error }, None),
        };
        if let Some(h) = held {
            if lock(open).name(h.uid) {
                *naming = true;
            } else {
                lock(a.proxies).forget(h.uid, h.generation);
                held = None;
                answer = Answer::Error { error: format!("uid {}'s proxy holds {} namings already", h.uid, super::MAX_NAMINGS) };
            }
        }
        if c.write_all(wire::line(&answer).as_bytes()).is_err() {
            if let Some(h) = held {
                lock(a.proxies).forget(h.uid, h.generation);
            }
            return;
        }
        let Some(h) = held else { return };
        let mut buf = [0u8; 64];
        while !stop.load(Ordering::Relaxed) {
            if readable(c.as_raw_fd(), POLL) && !matches!(c.read(&mut buf), Ok(n) if n > 0) {
                break;
            }
        }
        lock(a.proxies).forget(h.uid, h.generation);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, Users};
    use std::collections::HashSet;

    fn token(pid: u32, euid: u32) -> ProcessToken {
        ProcessToken { key: ProcessKey { pid, generation: 1 }, users: Users { auid: 501, euid, egid: 20, ruid: euid, rgid: 20, asid: 7 } }
    }

    fn tag(session: &str) -> AgentTag {
        AgentTag { session: session.into(), kind: AgentKind::ClaudeCode, root_token: token(800, 501), outer: None }
    }

    /// Stand-in facts: the proxy is pid 600, alive; pids alive, holding,
    /// recorded and in sessions as set.
    #[derive(Default)]
    struct Stand {
        proxy: u32,
        alive: HashSet<u32>,
        holding: HashMap<u32, Option<bool>>,
        recorded: HashSet<u32>,
        sessions: HashMap<u32, AgentTag>,
        sockets: HashMap<String, (u64, u64, u32)>,
        listening: HashMap<(u32, String), bool>,
        resolved: HashMap<String, (u64, u64)>,
        hints: HashMap<u32, String>,
    }

    impl Facts for Stand {
        fn not_proxy(&self, asker: ProcessToken) -> Option<String> {
            (asker.key.pid != self.proxy).then(|| "not Guard's proxy".to_owned())
        }
        fn alive(&self, t: ProcessToken) -> bool {
            self.alive.contains(&t.key.pid) || t.key.pid == self.proxy
        }
        fn holds(&self, pid: u32, handle: u64) -> Option<bool> {
            self.holding.get(&pid).copied().flatten().map(|h| h && handle == 77)
        }
        fn standing(&self, t: ProcessToken) -> Option<Option<AgentTag>> {
            // As lineage's: a process in a session is a recorded one.
            let session = self.sessions.get(&t.key.pid).cloned();
            (session.is_some() || self.recorded.contains(&t.key.pid)).then_some(session)
        }
        fn info(&self, t: ProcessToken) -> ProcessInfo {
            ProcessInfo { pid: t.key.pid, token: t, path: "/usr/bin/ssh".into(), signing_id: Some("com.apple.ssh".into()), team_id: None, code: None }
        }
        fn socket(&self, path: &str) -> Option<(u64, u64, u32)> {
            self.sockets.get(path).copied()
        }
        fn listens(&self, pid: u32, path: &str) -> Option<bool> {
            Some(self.listening.get(&(pid, path.to_owned())).copied().unwrap_or(false))
        }
        fn resolve(&self, path: &str) -> Option<(u64, u64)> {
            self.resolved.get(path).copied()
        }
        fn hint(&self, t: ProcessToken) -> Option<String> {
            self.hints.get(&t.key.pid).cloned()
        }
    }

    fn stand() -> Stand {
        let mut s = Stand { proxy: 600, ..Stand::default() };
        for pid in [700, 812, 813] {
            s.alive.insert(pid);
            s.holding.insert(pid, Some(true));
            s.recorded.insert(pid);
        }
        s.sessions.insert(812, tag("812.3"));
        s.sessions.insert(813, tag("812.3"));
        s
    }

    /// A live process of the account, holding the connection, recorded:
    /// whole outside every session, bound in one; whole for an account not
    /// behind the proxy, and for every peer in observe mode.
    #[test]
    fn a_peer_is_whole_outside_sessions_and_bound_inside() {
        let s = stand();
        assert_eq!(decide_peer(501, true, Mode::Enforce, token(700, 501), 77, &s), (Answer::Whole {}, None));
        assert_eq!(decide_peer(501, true, Mode::Enforce, token(812, 501), 77, &s), (Answer::Bound { session: "812.3".into() }, Some(tag("812.3"))));
        assert_eq!(decide_peer(501, true, Mode::Enforce, token(812, 0), 77, &s).0, Answer::Bound { session: "812.3".into() }, "root's process too");
        assert_eq!(decide_peer(501, false, Mode::Enforce, token(812, 501), 77, &s).0, Answer::Whole {}, "an account not behind the proxy");
        assert_eq!(decide_peer(501, true, Mode::Observe, token(812, 501), 77, &s).0, Answer::Whole {}, "observe mode refuses nothing");
    }

    /// Anything else is refused: another account's process, one ended or
    /// running another image, one not holding the connection's other end,
    /// one whose descriptors cannot be read, one lineage never recorded.
    #[test]
    fn anything_else_is_refused() {
        let mut s = stand();
        s.alive.insert(900);
        s.holding.insert(900, None);
        s.recorded.insert(900);
        s.alive.insert(901);
        s.holding.insert(901, Some(true));
        let refused = |d: (Answer, Option<AgentTag>)| matches!(d.0, Answer::Refused { .. }) && d.1.is_none();
        assert!(refused(decide_peer(501, true, Mode::Enforce, token(812, 502), 77, &s)), "another account's");
        assert!(refused(decide_peer(501, false, Mode::Enforce, token(812, 502), 77, &s)), "another account's, unfronted too");
        assert!(refused(decide_peer(501, true, Mode::Enforce, token(999, 501), 77, &s)), "ended");
        assert!(refused(decide_peer(501, true, Mode::Enforce, token(812, 501), 78, &s)), "not holding the other end");
        assert!(refused(decide_peer(501, true, Mode::Enforce, token(900, 501), 77, &s)), "unreadable");
        assert!(refused(decide_peer(501, true, Mode::Enforce, token(901, 501), 77, &s)), "not recorded");
        // What guardd found, held no socket with the handle, which is so of
        // another process's connection and of one whose own client closed it
        // before the descriptors were read; not that the process is not the one
        // using it.
        let (a, _) = decide_peer(501, true, Mode::Enforce, token(812, 501), 78, &s);
        assert!(
            matches!(&a, Answer::Refused { why } if why.starts_with("pid 812 held no socket with the connection's handle when its descriptors were read") && !why.contains("not the one that uses it")),
            "{a:?}"
        );
    }

    /// A pid reused while `guardd` reads its descriptors: they are read by
    /// pid, so what was read may be another process's, and the process must
    /// still run the image the token names once they have been read, or it
    /// is refused.
    #[test]
    fn a_pid_reused_while_its_descriptors_are_read_is_refused() {
        use std::cell::Cell;
        /// The stand-in facts, but the pid runs another image once its
        /// descriptors have been read.
        struct Reused<'a> {
            s: &'a Stand,
            read: Cell<bool>,
        }
        impl Facts for Reused<'_> {
            fn not_proxy(&self, asker: ProcessToken) -> Option<String> {
                self.s.not_proxy(asker)
            }
            fn alive(&self, t: ProcessToken) -> bool {
                !self.read.get() && self.s.alive(t)
            }
            fn holds(&self, pid: u32, handle: u64) -> Option<bool> {
                self.read.set(true);
                self.s.holds(pid, handle)
            }
            fn standing(&self, t: ProcessToken) -> Option<Option<AgentTag>> {
                self.s.standing(t)
            }
            fn info(&self, t: ProcessToken) -> ProcessInfo {
                self.s.info(t)
            }
            fn socket(&self, path: &str) -> Option<(u64, u64, u32)> {
                self.s.socket(path)
            }
            fn listens(&self, pid: u32, path: &str) -> Option<bool> {
                self.s.listens(pid, path)
            }
            fn resolve(&self, path: &str) -> Option<(u64, u64)> {
                self.s.resolve(path)
            }
        }
        let s = stand();
        assert_eq!(decide_peer(501, true, Mode::Enforce, token(700, 501), 77, &s), (Answer::Whole {}, None), "the same image throughout");
        for pid in [700, 812] {
            let r = Reused { s: &s, read: Cell::new(false) };
            let d = decide_peer(501, true, Mode::Enforce, token(pid, 501), 77, &r);
            assert!(matches!(d.0, Answer::Refused { .. }) && d.1.is_none(), "pid {pid}: {d:?}");
        }
    }

    /// The second read of the peer's liveness comes straight after its
    /// descriptors are read and before lineage is asked, so nothing judged
    /// after it can be another process's.
    #[test]
    fn the_peer_is_read_again_straight_after_its_descriptors() {
        use std::cell::RefCell;
        /// The stand-in facts, keeping the order they are asked in.
        struct Order<'a> {
            s: &'a Stand,
            asked: RefCell<Vec<&'static str>>,
        }
        impl Facts for Order<'_> {
            fn not_proxy(&self, asker: ProcessToken) -> Option<String> {
                self.s.not_proxy(asker)
            }
            fn alive(&self, t: ProcessToken) -> bool {
                self.asked.borrow_mut().push("alive");
                self.s.alive(t)
            }
            fn holds(&self, pid: u32, handle: u64) -> Option<bool> {
                self.asked.borrow_mut().push("holds");
                self.s.holds(pid, handle)
            }
            fn standing(&self, t: ProcessToken) -> Option<Option<AgentTag>> {
                self.asked.borrow_mut().push("standing");
                self.s.standing(t)
            }
            fn info(&self, t: ProcessToken) -> ProcessInfo {
                self.s.info(t)
            }
            fn socket(&self, path: &str) -> Option<(u64, u64, u32)> {
                self.s.socket(path)
            }
            fn listens(&self, pid: u32, path: &str) -> Option<bool> {
                self.s.listens(pid, path)
            }
            fn resolve(&self, path: &str) -> Option<(u64, u64)> {
                self.s.resolve(path)
            }
        }
        let s = stand();
        for pid in [700, 812] {
            let o = Order { s: &s, asked: RefCell::default() };
            decide_peer(501, true, Mode::Enforce, token(pid, 501), 77, &o);
            assert_eq!(*o.asked.borrow(), ["alive", "holds", "alive", "standing"], "pid {pid}: lineage is asked once");
        }
    }

    /// A name is taken only for a socket launchd made, the account's, at
    /// which the proxy listens.
    #[test]
    fn a_name_is_taken_only_where_the_proxy_listens() {
        let mut s = stand();
        let at = "/private/var/run/com.apple.launchd.Pp/Listeners";
        s.sockets.insert(at.into(), (1, 50, 501));
        s.sockets.insert("/private/var/run/com.apple.launchd.Qq/Listeners".into(), (1, 51, 502));
        s.sockets.insert("/Users/dev/p.sock".into(), (1, 52, 501));
        s.listening.insert((600, at.into()), true);
        s.listening.insert((600, "/Users/dev/p.sock".into()), true);
        assert_eq!(check_name(501, 600, at, &s), Ok((1, 50)));
        assert!(check_name(501, 600, "/private/var/run/com.apple.launchd.Qq/Listeners", &s).is_err(), "another account's");
        assert!(check_name(501, 600, "/Users/dev/p.sock", &s).is_err(), "not launchd's");
        assert!(check_name(501, 600, "/private/var/run/com.apple.launchd.Zz/Listeners", &s).is_err(), "no socket there");
        s.listening.insert((600, at.into()), false);
        assert!(check_name(501, 600, at, &s).is_err(), "not listening there");
    }

    /// Behind the proxy, by the socket's owner: every socket launchd made
    /// for the account but its proxy's own, before its proxy has named it
    /// too, and the agent it fronts, by its path, and by its inode once a
    /// naming has found where it leads; nothing of an account not behind
    /// it, and no other agent's.
    #[test]
    fn behind_the_proxy_is_every_launchd_socket_of_the_account_but_its_own() {
        use policy::Fronted;
        let one_password = "/Users/dev/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock";
        let mut p = Proxies::new(&[(501, None), (502, Some(one_password.into()))]);
        let (at, keys) = ("/private/var/run/com.apple.launchd.Pp/Listeners", "/private/var/run/com.apple.launchd.Kk/Listeners");
        assert_eq!(p.fronted_as(at, (1, 50), 501), Fronted::Behind, "before its proxy names it");
        p.name(501, (1, 50), at);
        assert_eq!(p.fronted_as(at, (1, 50), 501), Fronted::Proxy);
        assert_eq!(p.fronted_as("/var/run/com.apple.launchd.Pp/Listeners", (1, 50), 501), Fronted::Proxy, "by inode, whatever the name");
        assert_eq!(p.fronted_as(keys, (1, 51), 501), Fronted::Behind);
        assert_eq!(p.fronted_as("/Users/dev/.ssh/agent/s.1", (1, 52), 501), Fronted::Not, "an agent not behind the proxy");
        assert_eq!(p.fronted_as(keys, (1, 51), 503), Fronted::Not, "an account not behind it");
        assert_eq!(p.fronted_as(one_password, (1, 60), 502), Fronted::Behind);
        assert_eq!(p.fronted_as(&one_password.to_uppercase(), (1, 60), 502), Fronted::Behind, "its path as R-007 folds it");
        assert_eq!(p.fronted_as("/Users/dev/.1password/agent.sock", (1, 61), 502), Fronted::Not);
        p.found_upstream(502, Some((1, 61)));
        assert_eq!(p.fronted_as("/Users/dev/.1password/agent.sock", (1, 61), 502), Fronted::Behind, "by inode, once found");
        assert_eq!(p.fronted_as(keys, (1, 51), 502), Fronted::Behind, "the launchd sockets of an account fronting another agent too");
        assert_eq!(p.upstream(502), Some(one_password));
    }

    /// A socket the keys' agent listens on, its own in `~/.ssh/agent` among
    /// them, is behind the proxy by its inode, whatever its name, renamed or
    /// linked; another socket in that folder, as an agent the developer starts
    /// by hand makes, is not; a noting is its account's alone, and an account
    /// not behind the proxy notes nothing; the notings are bounded.
    #[test]
    fn the_keys_agents_own_sockets_are_behind_the_proxy_by_inode() {
        use policy::Fronted;
        let mut p = Proxies::new(&[(501, None)]);
        let own = "/Users/dev/.ssh/agent/s.tvFkULa2Qf.agent.MvNsNZw5pP";
        assert_eq!(p.fronted_as(own, (1, 80), 501), Fronted::Not, "before it is known for the keys' agent's");
        assert!(p.note_keys(501, (1, 80), own, (50, 1)), "new");
        assert!(!p.note_keys(501, (1, 80), own, (50, 1)), "known already");
        assert_eq!(p.fronted_as(own, (1, 80), 501), Fronted::Behind);
        // Behind under another name refuses a session's connect only where
        // R-007 also names the socket an agent's, as its index does from the
        // bind and from the record of the keys' sockets.
        assert_eq!(p.fronted_as("/Users/dev/elsewhere.sock", (1, 80), 501), Fronted::Behind, "renamed or linked");
        assert_eq!(p.fronted_as("/Users/dev/.ssh/agent/s.dev.agent.1", (1, 81), 501), Fronted::Not, "an agent the developer started by hand");
        assert_eq!(p.fronted_as(own, (1, 80), 502), Fronted::Not, "uid 501's alone");
        assert!(!p.note_keys(503, (1, 82), "/x", (50, 1)));
        assert_eq!(p.fronted_as("/x", (1, 82), 503), Fronted::Not, "an account not behind the proxy");
        assert_eq!(
            p.kept(),
            vec![crate::keys_record::Kept { uid: 501, dev: 1, ino: 80, path: own.into(), pid: 50, generation: 1 }],
            "what the record keeps"
        );
        for i in 0..MAX_KEYS_SOCKETS as u64 * 2 {
            p.note_keys(501, (2, i), "/y", (50, 1));
        }
        assert!(p.fronted_as("/y", (2, MAX_KEYS_SOCKETS as u64 * 2 - 1), 501) == Fronted::Behind, "the newest kept");
        assert!(p.accounts[&501].keys.len() <= MAX_KEYS_SOCKETS);
    }

    /// A name is not taken for an asker whose pid ran another image while its
    /// sockets were read, since they are read by pid, as a peer's descriptors
    /// are.
    #[test]
    fn a_name_is_not_taken_for_an_asker_whose_pid_changed_while_its_sockets_were_read() {
        use std::cell::Cell;
        /// The stand-in facts, but the asker's pid runs another image once
        /// its sockets have been read.
        struct Reused<'a> {
            s: &'a Stand,
            read: Cell<bool>,
        }
        impl Facts for Reused<'_> {
            fn not_proxy(&self, asker: ProcessToken) -> Option<String> {
                self.s.not_proxy(asker)
            }
            fn alive(&self, t: ProcessToken) -> bool {
                !self.read.get() && self.s.alive(t)
            }
            fn holds(&self, pid: u32, handle: u64) -> Option<bool> {
                self.s.holds(pid, handle)
            }
            fn standing(&self, t: ProcessToken) -> Option<Option<AgentTag>> {
                self.s.standing(t)
            }
            fn info(&self, t: ProcessToken) -> ProcessInfo {
                self.s.info(t)
            }
            fn socket(&self, path: &str) -> Option<(u64, u64, u32)> {
                self.s.socket(path)
            }
            fn listens(&self, pid: u32, path: &str) -> Option<bool> {
                self.read.set(true);
                self.s.listens(pid, path)
            }
            fn resolve(&self, path: &str) -> Option<(u64, u64)> {
                self.s.resolve(path)
            }
        }
        let mut s = stand();
        let at = "/private/var/run/com.apple.launchd.Pp/Listeners";
        s.sockets.insert(at.into(), (1, 50, 501));
        s.listening.insert((600, at.into()), true);
        let proxies = Mutex::new(Proxies::new(&[(501, None)]));
        let asked = Mutex::new(Asked::default());
        let record = |_: Report| {};
        let a = Answerer { proxies: &proxies, asked: &asked, mode: Mode::Enforce, record: &record, signin: None };
        let r = Reused { s: &s, read: Cell::new(false) };
        let (answer, held) = a.answer(token(600, 501), &Ask::Name { socket: at.into() }, &r);
        assert!(matches!(answer, Answer::Refused { .. }) && held.is_none(), "{answer:?}");
        assert_eq!(proxies.lock().unwrap().named(501), None, "nothing named");
        assert_eq!(a.answer(token(600, 501), &Ask::Name { socket: at.into() }, &s).0, Answer::Named {}, "the same image throughout");
    }

    /// A name taken finds where the agent the proxy fronts leads, so that a
    /// link to it is known too.
    #[test]
    fn a_name_finds_where_the_fronted_agent_leads() {
        let mut s = stand();
        let link = "/Users/dev/.1password/agent.sock";
        let at = "/private/var/run/com.apple.launchd.Pp/Listeners";
        s.sockets.insert(at.into(), (1, 50, 501));
        s.listening.insert((600, at.into()), true);
        s.resolved.insert(link.into(), (1, 70));
        let proxies = Mutex::new(Proxies::new(&[(501, Some(link.into()))]));
        let asked = Mutex::new(Asked::default());
        let record = |_: Report| {};
        let a = Answerer { proxies: &proxies, asked: &asked, mode: Mode::Enforce, record: &record, signin: None };
        assert_eq!(a.answer(token(600, 501), &Ask::Name { socket: at.into() }, &s).0, Answer::Named {});
        let behind = proxies.lock().unwrap().fronted_as("/Users/dev/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock", (1, 70), 501);
        assert_eq!(behind, policy::Fronted::Behind);
    }

    #[test]
    fn a_naming_lasts_until_its_own_end() {
        let mut p = Proxies::new(&[(501, None), (502, Some("/x".into()))]);
        assert!(p.fronted(501) && !p.fronted(503));
        assert_eq!(p.name(503, (1, 1), "/a"), None);
        let first = p.name(501, (1, 50), "/a").unwrap();
        let second = p.name(501, (1, 51), "/b").unwrap();
        p.forget(501, first);
        assert_eq!(p.named(501).map(|n| n.ino), Some(51), "an older naming's end forgets nothing");
        p.forget(501, second);
        assert_eq!(p.named(501), None);
    }

    /// The requests end to end: only Guard's proxy is answered; a name, an
    /// ask and a refusal reported, recorded in the session of the peer the
    /// same account's proxy was answered bound for, at the socket named.
    #[test]
    fn the_proxy_names_asks_and_reports() {
        let mut s = stand();
        let at = "/private/var/run/com.apple.launchd.Pp/Listeners";
        s.sockets.insert(at.into(), (1, 50, 501));
        s.listening.insert((600, at.into()), true);
        let proxies = Mutex::new(Proxies::new(&[(501, None)]));
        let asked = Mutex::new(Asked::default());
        let records: Mutex<Vec<Report>> = Mutex::default();
        let record = |r: Report| records.lock().unwrap().push(r);
        let a = Answerer { proxies: &proxies, asked: &asked, mode: Mode::Enforce, record: &record, signin: None };
        let proxy = token(600, 501);
        let (ans, held) = a.answer(proxy, &Ask::Name { socket: at.into() }, &s);
        assert_eq!(ans, Answer::Named {});
        assert_eq!(held.map(|h| h.uid), Some(501));
        assert_eq!(proxies.lock().unwrap().named(501).map(|n| (n.dev, n.ino)), Some((1, 50)));
        let peer = token(812, 501);
        assert_eq!(a.answer(proxy, &Ask::Peer { token: peer.fields(), handle: 77 }, &s).0, Answer::Bound { session: "812.3".into() });
        assert_eq!(a.answer(proxy, &Ask::Refused { token: peer.fields(), what: Refusal::Forwarding }, &s).0, Answer::Recorded {});
        let r = records.lock().unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].tag.session.as_str(), r[0].socket.as_str(), r[0].what, r[0].info.pid), ("812.3", at, Refusal::Forwarding, 812));
        drop(r);
        // A refusal for a peer never answered bound is not recorded.
        assert!(matches!(a.answer(proxy, &Ask::Refused { token: token(700, 501).fields(), what: Refusal::Add }, &s).0, Answer::Error { .. }));
        // Anyone but the proxy is answered nothing but an error.
        for ask in [Ask::Name { socket: at.into() }, Ask::Peer { token: peer.fields(), handle: 77 }] {
            assert!(matches!(a.answer(token(700, 501), &ask, &s).0, Answer::Error { .. }));
        }
        assert_eq!(records.lock().unwrap().len(), 1);
        // Another account's proxy, not behind it: every peer of its own whole,
        // its name not taken, nothing recorded.
        let other = token(600, 502);
        assert!(matches!(a.answer(other, &Ask::Name { socket: at.into() }, &s).0, Answer::Error { .. }));
        assert_eq!(a.answer(other, &Ask::Peer { token: token(812, 502).fields(), handle: 77 }, &s).0, Answer::Whole {});
        assert!(matches!(a.answer(other, &Ask::Refused { token: peer.fields(), what: Refusal::Forwarding }, &s).0, Answer::Error { .. }), "the other account's peer");
    }

    /// The socket end to end, this test process standing for the proxy: a
    /// name taken holds while its connection is open and is forgotten once
    /// it closes; a peer asked about on a connection of its own; every
    /// thread gone once stopped.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_socket_holds_a_name_while_its_connection_is_open() {
        use std::io::{Read, Write};
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};
        let me = std::process::id();
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        let mut s = stand();
        s.proxy = me;
        s.sessions.insert(812, tag("812.3"));
        let at = "/private/var/run/com.apple.launchd.Tt/Listeners";
        s.sockets.insert(at.into(), (1, 60, uid));
        s.listening.insert((me, at.into()), true);
        let dir = std::path::PathBuf::from(format!("/tmp/gaa-{me}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("a");
        let l = UnixListener::bind(&path).unwrap();
        let proxies = Mutex::new(Proxies::new(&[(uid, None)]));
        let asked = Mutex::new(Asked::default());
        let record = |_: Report| {};
        let a = Answerer { proxies: &proxies, asked: &asked, mode: Mode::Enforce, record: &record, signin: None };
        let stop = AtomicBool::new(false);
        let exchange = |ask: &Ask| -> (Answer, UnixStream) {
            let mut c = UnixStream::connect(&path).unwrap();
            c.write_all(control::agent::line(ask).as_bytes()).unwrap();
            let mut line = Vec::new();
            let mut b = [0u8; 1];
            while c.read(&mut b).unwrap() == 1 && b[0] != b'\n' {
                line.push(b[0]);
            }
            (control::agent::parse_answer(&String::from_utf8(line).unwrap()).unwrap(), c)
        };
        // Stops the server however the test ends, so that a failed assertion
        // fails the test rather than holding the scope open for good.
        struct StopOnDrop<'a>(&'a AtomicBool);
        impl Drop for StopOnDrop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        std::thread::scope(|scope| {
            let served = scope.spawn(|| server::run(&l, &a, &s, &stop));
            let _stopper = StopOnDrop(&stop);
            let (named, held) = exchange(&Ask::Name { socket: at.into() });
            assert_eq!(named, Answer::Named {});
            assert_eq!(proxies.lock().unwrap().named(uid).map(|n| n.ino), Some(60));
            let peer = ProcessToken { users: Users { euid: uid, ..token(812, uid).users }, ..token(812, uid) };
            assert_eq!(exchange(&Ask::Peer { token: peer.fields(), handle: 77 }).0, Answer::Bound { session: "812.3".into() });
            assert_eq!(proxies.lock().unwrap().named(uid).map(|n| n.ino), Some(60), "held while open");
            drop(held);
            let began = Instant::now();
            while proxies.lock().unwrap().named(uid).is_some() {
                assert!(began.elapsed() < Duration::from_secs(3), "forgotten once its connection closed");
                std::thread::sleep(Duration::from_millis(20));
            }
            let (_, again) = exchange(&Ask::Name { socket: at.into() });
            stop.store(true, Ordering::Relaxed);
            let began = Instant::now();
            served.join().unwrap();
            assert!(began.elapsed() < server::POLL * 3, "stopped promptly, a naming held open included");
            drop(again);
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Each account's proxy has its share of the request places, which
    /// another's cannot take, and its namings are held apart from its requests,
    /// two at most.
    #[test]
    fn each_accounts_requests_and_namings_have_places_of_their_own() {
        let mut o = Open::default();
        for _ in 0..MAX_PER_ACCOUNT {
            assert!(o.take(501));
        }
        assert!(!o.take(501), "its share is held");
        assert!(o.take(502), "another account's share is its own");
        assert!(o.name(501), "a naming leaves the requests");
        assert!(o.take(501), "so another request has its place");
        assert!(o.name(501));
        assert!(!o.name(501), "two namings at most");
        o.unname(501);
        assert!(o.name(501));
        let mut o = Open::default();
        for uid in 600..600 + (MAX_OPEN / MAX_PER_ACCOUNT) as u32 {
            for _ in 0..MAX_PER_ACCOUNT {
                assert!(o.take(uid));
            }
        }
        assert!(!o.take(700), "every place is held");
        o.give(600);
        assert!(o.take(700));
    }

    /// A stranger's connections, more than the socket has places, each sending
    /// a byte and no end of line, hold nothing, since each is closed at its
    /// accept, unread, once its token names a process that is not Guard's
    /// proxy; the proxy's requests are answered and its naming taken meanwhile.
    /// Each stranger is `nc`, a process of its own.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_strangers_connections_hold_no_place() {
        use std::io::{Read, Write};
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::process::{Command, Stdio};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;
        let me = std::process::id();
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        let mut s = stand();
        s.proxy = me;
        let at = "/private/var/run/com.apple.launchd.Ss/Listeners";
        s.sockets.insert(at.into(), (1, 61, uid));
        s.listening.insert((me, at.into()), true);
        let dir = std::path::PathBuf::from(format!("/tmp/gaa-m2-{me}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("a");
        let l = UnixListener::bind(&path).unwrap();
        let proxies = Mutex::new(Proxies::new(&[(uid, None)]));
        let asked = Mutex::new(Asked::default());
        let record = |_: Report| {};
        let a = Answerer { proxies: &proxies, asked: &asked, mode: Mode::Enforce, record: &record, signin: None };
        let stop = AtomicBool::new(false);
        let exchange = |ask: &Ask| -> Option<(Answer, UnixStream)> {
            let mut c = UnixStream::connect(&path).ok()?;
            c.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
            c.write_all(control::agent::line(ask).as_bytes()).ok()?;
            let mut line = Vec::new();
            let mut b = [0u8; 1];
            while matches!(c.read(&mut b), Ok(1)) && b[0] != b'\n' {
                line.push(b[0]);
            }
            Some((control::agent::parse_answer(&String::from_utf8(line).ok()?).ok()?, c))
        };
        struct StopOnDrop<'a>(&'a AtomicBool);
        impl Drop for StopOnDrop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let mut strangers = Vec::new();
        std::thread::scope(|scope| {
            let served = scope.spawn(|| server::run(&l, &a, &s, &stop));
            let _stopper = StopOnDrop(&stop);
            for _ in 0..24 {
                let mut child = Command::new("/usr/bin/nc").arg("-U").arg(&path).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
                let _ = child.stdin.as_mut().unwrap().write_all(b"{");
                strangers.push(child);
            }
            std::thread::sleep(Duration::from_millis(300));
            let peer = ProcessToken { users: Users { euid: uid, ..token(812, uid).users }, ..token(812, uid) };
            for _ in 0..5 {
                let answered = exchange(&Ask::Peer { token: peer.fields(), handle: 77 }).map(|x| x.0);
                assert_eq!(answered, Some(Answer::Bound { session: "812.3".into() }), "the proxy is answered while the strangers hold their connections");
            }
            let named = exchange(&Ask::Name { socket: at.into() });
            assert_eq!(named.as_ref().map(|x| &x.0), Some(&Answer::Named {}), "and its naming is taken");
            stop.store(true, Ordering::Relaxed);
            served.join().unwrap();
            drop(named);
        });
        for mut c in strangers {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A place for the record that keeps nothing but what was written.
    struct Mem(std::sync::Arc<Mutex<Vec<Vec<u8>>>>);

    impl control::signed_hosts::Place for Mem {
        fn read(&self, _: u64) -> Result<Option<Vec<u8>>, String> {
            Ok(None)
        }
        fn write(&self, text: &[u8]) -> Result<(), String> {
            self.0.lock().unwrap().push(text.to_vec());
            Ok(())
        }
    }

    /// What the telling of sign-ins is made of, in memory: the record, what
    /// was told and said, the clock, and what was written.
    struct Telling {
        proxies: Mutex<Proxies>,
        asked: Mutex<Asked>,
        hosts: Mutex<control::signed_hosts::Store>,
        told: Mutex<Vec<SignedIn>>,
        said: Mutex<Vec<String>>,
        wrote: std::sync::Arc<Mutex<Vec<Vec<u8>>>>,
        now: std::sync::atomic::AtomicU64,
    }

    impl Telling {
        fn new() -> Telling {
            let wrote: std::sync::Arc<Mutex<Vec<Vec<u8>>>> = std::sync::Arc::default();
            Telling {
                proxies: Mutex::new(Proxies::new(&[(501, None)])),
                asked: Mutex::new(Asked::default()),
                hosts: Mutex::new(control::signed_hosts::Store::load(Box::new(Mem(std::sync::Arc::clone(&wrote)))).0),
                told: Mutex::default(),
                said: Mutex::default(),
                wrote,
                now: std::sync::atomic::AtomicU64::new(1_000_000),
            }
        }

        fn run<R>(&self, f: impl FnOnce(&Answerer<'_>) -> R) -> R {
            let record = |_: Report| {};
            let told = |t: SignedIn| self.told.lock().unwrap().push(t);
            let said = |l: &str| self.said.lock().unwrap().push(l.to_owned());
            let now = || self.now.load(std::sync::atomic::Ordering::Relaxed);
            let recording = Recording { hosts: &self.hosts, now: &now, told: &told, said: &said };
            f(&Answerer { proxies: &self.proxies, asked: &self.asked, mode: Mode::Enforce, record: &record, signin: Some(&recording) })
        }

        fn tells(&self) -> usize {
            self.told.lock().unwrap().iter().filter(|t| matches!(t.what, Said::Tell(_))).count()
        }

        fn summaries(&self) -> usize {
            self.told.lock().unwrap().iter().filter(|t| matches!(t.what, Said::Summary(_))).count()
        }
    }

    fn fingerprint(n: u32) -> String {
        let mut d = [0u8; 32];
        d[..4].copy_from_slice(&n.to_le_bytes());
        policy::hosts::Fingerprint::of_digest(&d).as_str().to_owned()
    }

    /// The proxy's two asks for one peer: who it is, and the host key it
    /// signed in to.
    fn sign_in(a: &Answerer<'_>, s: &Stand, peer: ProcessToken, fingerprint: &str) -> (Answer, Answer) {
        let proxy = token(600, 501);
        let bound = a.answer(proxy, &Ask::Peer { token: peer.fields(), handle: 77 }, s).0;
        (bound, a.answer(proxy, &Ask::Host { token: peer.fields(), fingerprint: fingerprint.to_owned(), session: None }, s).0)
    }

    /// A session's process signing in to a host key its account has no record
    /// of is told once, in its session, with the process it was; the same key
    /// again, from the same or another process of the account, is not, and
    /// the record is written for the first alone.
    #[test]
    fn a_bound_peers_first_sign_in_to_a_host_is_told_once_in_its_session() {
        let s = stand();
        let t = Telling::new();
        t.run(|a| {
            assert_eq!(sign_in(a, &s, token(812, 501), &fingerprint(1)), (Answer::Bound { session: "812.3".into() }, Answer::Recorded {}));
            assert_eq!(sign_in(a, &s, token(813, 501), &fingerprint(1)).1, Answer::Recorded {}, "the same key from another process");
            assert_eq!(sign_in(a, &s, token(812, 501), &fingerprint(1)).1, Answer::Recorded {}, "and again");
        });
        let told = t.told.lock().unwrap();
        assert_eq!(told.len(), 1);
        assert_eq!((told[0].tag.session.as_str(), told[0].info.pid), ("812.3", 812));
        let Said::Tell(tell) = &told[0].what else { panic!() };
        assert_eq!(tell.record.map(|r| (r.uid, r.kind)), Some((501, AgentKind::ClaudeCode)));
        assert_eq!(tell.fingerprint.map(|f| f.as_str().to_owned()), Some(fingerprint(1)));
        assert_eq!(t.wrote.lock().unwrap().len(), 1, "written for the first alone");
    }

    /// A peer that was not answered bound is refused as a refusal's is:
    /// one in no session, one never asked about, one of another account's
    /// proxy; nothing is told, kept or written.
    #[test]
    fn a_sign_in_of_a_peer_not_answered_bound_is_refused_and_nothing_is_kept() {
        let mut s = stand();
        s.alive.insert(999);
        let t = Telling::new();
        t.run(|a| {
            let proxy = token(600, 501);
            // In no session: answered whole, so never kept as bound.
            assert_eq!(sign_in(a, &s, token(700, 501), &fingerprint(1)).0, Answer::Whole {});
            assert!(matches!(a.answer(proxy, &Ask::Host { token: token(700, 501).fields(), fingerprint: fingerprint(1), session: None }, &s).0, Answer::Error { .. }));
            // A process in no session, never asked about, told of in a
            // session by no one.
            assert!(matches!(a.answer(proxy, &Ask::Host { token: token(699, 501).fields(), fingerprint: fingerprint(2), session: None }, &s).0, Answer::Error { .. }));
            assert!(matches!(a.answer(proxy, &Ask::Host { token: token(699, 501).fields(), fingerprint: fingerprint(2), session: Some("999.9".into()) }, &s).0, Answer::Error { .. }), "a session nobody remembers");
            // Refused: another account's process.
            assert!(matches!(sign_in(a, &s, token(812, 502), &fingerprint(3)).0, Answer::Refused { .. }));
            assert!(matches!(a.answer(proxy, &Ask::Host { token: token(812, 502).fields(), fingerprint: fingerprint(3), session: None }, &s).0, Answer::Error { .. }));
            // Anyone but the proxy is answered an error.
            assert!(matches!(a.answer(token(700, 501), &Ask::Host { token: token(812, 501).fields(), fingerprint: fingerprint(4), session: None }, &s).0, Answer::Error { .. }));
            // The proxy of an account not behind it.
            assert!(matches!(a.answer(token(600, 502), &Ask::Host { token: token(812, 501).fields(), fingerprint: fingerprint(5), session: None }, &s).0, Answer::Error { .. }));
        });
        assert!(t.told.lock().unwrap().is_empty() && t.wrote.lock().unwrap().is_empty() && t.hosts.lock().unwrap().hosts().is_empty());
    }

    /// A session's process that guardd's table of bound peers no longer holds
    /// is told of in doubt, as lineage has it: never silenced.
    #[test]
    fn a_session_cannot_silence_its_sign_in_by_filling_the_table_of_bound_peers() {
        let mut s = stand();
        for pid in 40_000..40_000 + 2 * MAX_ASKED_PER_ACCOUNT as u32 {
            s.alive.insert(pid);
            s.holding.insert(pid, Some(true));
            s.recorded.insert(pid);
            s.sessions.insert(pid, tag("812.3"));
        }
        let t = Telling::new();
        t.run(|a| {
            let proxy = token(600, 501);
            a.answer(proxy, &Ask::Peer { token: token(812, 501).fields(), handle: 77 }, &s);
            // The session's connectors fill the account's share of the table.
            for pid in 40_000..40_000 + 2 * MAX_ASKED_PER_ACCOUNT as u32 {
                a.answer(proxy, &Ask::Peer { token: token(pid, 501).fields(), handle: 77 }, &s);
            }
            assert_eq!(t.asked.lock().unwrap().get(501, token(812, 501).key), None, "the bound entry was evicted");
            let answer = a.answer(proxy, &Ask::Host { token: token(812, 501).fields(), fingerprint: fingerprint(1), session: Some("812.3".into()) }, &s).0;
            assert_eq!(answer, Answer::Recorded {});
        });
        let told = t.told.lock().unwrap();
        assert_eq!(told.len(), 1, "told all the same");
        let Said::Tell(tell) = &told[0].what else { panic!() };
        assert_eq!((tell.doubt.as_deref(), tell.record.is_none(), tell.session.as_str(), told[0].info.pid), (Some("untracked"), true, "812.3", 812));
        assert!(t.wrote.lock().unwrap().is_empty(), "in doubt nothing is recorded");
    }

    /// One account's connectors never evict another's bound peers, whatever
    /// their number.
    #[test]
    fn one_accounts_connectors_never_evict_anothers_peers() {
        let mut s = stand();
        for pid in 41_000..41_000 + 3 * MAX_ASKED_PER_ACCOUNT as u32 {
            s.alive.insert(pid);
            s.holding.insert(pid, Some(true));
            s.recorded.insert(pid);
            s.sessions.insert(pid, tag("500.1"));
        }
        s.alive.insert(900);
        s.holding.insert(900, Some(true));
        s.recorded.insert(900);
        s.sessions.insert(900, tag("900.1"));
        let t = Telling { proxies: Mutex::new(Proxies::new(&[(501, None), (502, None)])), ..Telling::new() };
        t.run(|a| {
            a.answer(token(600, 502), &Ask::Peer { token: token(900, 502).fields(), handle: 77 }, &s);
            for pid in 41_000..41_000 + 3 * MAX_ASKED_PER_ACCOUNT as u32 {
                a.answer(token(600, 501), &Ask::Peer { token: token(pid, 501).fields(), handle: 77 }, &s);
            }
        });
        let asked = t.asked.lock().unwrap();
        assert!(asked.get(502, token(900, 502).key).is_some(), "another account's peer is kept");
        assert!(asked.by_key.values().filter(|(u, ..)| *u == 501).count() <= MAX_ASKED_PER_ACCOUNT);
        assert!(asked.sessions.get(&501).is_some_and(|v| v.len() <= MAX_SESSIONS_PER_ACCOUNT));
    }

    /// Whatever pattern of asks a session makes, the sign-ins that reach
    /// guardd from a session's process are told up to the flood rule and no
    /// fewer: none is refused for the table, the count or the order.
    #[test]
    fn no_pattern_of_asks_takes_a_sessions_tells_below_the_flood_rule() {
        let mut s = stand();
        for pid in 42_000..42_100u32 {
            s.alive.insert(pid);
            s.holding.insert(pid, Some(true));
            s.recorded.insert(pid);
            s.sessions.insert(pid, tag("812.3"));
        }
        let t = Telling::new();
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        t.run(|a| {
            let proxy = token(600, 501);
            for i in 0..4_000u32 {
                let pid = 42_000 + (next() % 100) as u32;
                let peer = token(pid, 501);
                // A random run of connectors, and sometimes the peer's own bind.
                if next() % 3 != 0 {
                    a.answer(proxy, &Ask::Peer { token: peer.fields(), handle: 77 }, &s);
                }
                let session = if next() % 2 == 0 { Some("812.3".to_owned()) } else { None };
                let answer = a.answer(proxy, &Ask::Host { token: peer.fields(), fingerprint: fingerprint(i), session }, &s).0;
                assert_eq!(answer, Answer::Recorded {}, "ask {i} of pid {pid}");
            }
        });
        assert_eq!((t.tells(), t.summaries()), (policy::hosts::TOLD_PER_WINDOW as usize, 1), "eight told and the one line, whatever the pattern");
    }

    /// A guardd that tells no sign-ins answers an ask for one with an error.
    #[test]
    fn without_a_telling_a_sign_in_is_answered_an_error() {
        let s = stand();
        let proxies = Mutex::new(Proxies::new(&[(501, None)]));
        let asked = Mutex::new(Asked::default());
        let a = Answerer { proxies: &proxies, asked: &asked, mode: Mode::Enforce, record: &|_: Report| {}, signin: None };
        let proxy = token(600, 501);
        a.answer(proxy, &Ask::Peer { token: token(812, 501).fields(), handle: 77 }, &s);
        assert!(matches!(a.answer(proxy, &Ask::Host { token: token(812, 501).fields(), fingerprint: fingerprint(1), session: None }, &s).0, Answer::Error { .. }));
    }

    /// One process is told of as two sign-ins and no more as it is held; a
    /// third, and the ones after it, are told in doubt and counted in the
    /// window: the count is not begun again by another connection's ask.
    #[test]
    fn a_process_that_asks_more_than_twice_is_told_in_doubt_not_refused() {
        let s = stand();
        let t = Telling::new();
        t.run(|a| {
            let peer = token(812, 501);
            let proxy = token(600, 501);
            let host = |n: u32| a.answer(proxy, &Ask::Host { token: peer.fields(), fingerprint: fingerprint(n), session: None }, &s).0;
            a.answer(proxy, &Ask::Peer { token: peer.fields(), handle: 77 }, &s);
            assert_eq!(host(1), Answer::Recorded {});
            a.answer(proxy, &Ask::Peer { token: peer.fields(), handle: 77 }, &s);
            assert_eq!(host(2), Answer::Recorded {});
            a.answer(proxy, &Ask::Peer { token: peer.fields(), handle: 77 }, &s);
            assert_eq!(host(3), Answer::Recorded {});
        });
        assert_eq!(t.tells(), 3);
        let told = t.told.lock().unwrap();
        let Said::Tell(third) = &told[2].what else { panic!() };
        assert_eq!((third.doubt.as_deref(), third.record.is_none()), (Some("repeated"), true));
        assert_eq!(t.wrote.lock().unwrap().len(), 2, "the first two were recorded, the third was not");
    }

    /// What cannot be read whole is told and never kept: a fingerprint that
    /// is not one, whatever it is made of.
    #[test]
    fn a_fingerprint_that_is_not_one_is_told_and_never_kept() {
        let t = Telling::new();
        let bad = ["", "x", "'; drop table", &"A".repeat(42), &"A".repeat(44), &format!("SHA256:{}", fingerprint(1)), "\u{e9}\u{e9}\u{e9}", &"=".repeat(43)];
        t.run(|a| {
            for (i, f) in bad.iter().enumerate() {
                let pid = 1000 + i as u32;
                let mut stand = stand();
                stand.alive.insert(pid);
                stand.holding.insert(pid, Some(true));
                stand.recorded.insert(pid);
                stand.sessions.insert(pid, tag(&format!("{pid}.1")));
                assert_eq!(sign_in(a, &stand, token(pid, 501), f).1, Answer::Recorded {}, "{f:?}");
            }
        });
        let told = t.told.lock().unwrap();
        assert_eq!(told.len(), bad.len(), "told each time");
        for t in told.iter() {
            let Said::Tell(tell) = &t.what else { panic!() };
            assert!(tell.record.is_none() && tell.fingerprint.is_none());
            assert!(tell.words().contains("could not be read") && tell.words().contains("R-039"));
        }
        assert!(t.hosts.lock().unwrap().hosts().is_empty() && t.wrote.lock().unwrap().is_empty());
    }

    /// What `ssh` was given to reach is read by guardd from the process
    /// itself and made plain, never taken from the proxy.
    #[test]
    fn the_hint_is_read_by_guardd_from_the_process_and_made_plain() {
        let mut s = stand();
        s.hints.insert(812, "git@github.com\n(x)".into());
        let t = Telling::new();
        t.run(|a| {
            sign_in(a, &s, token(812, 501), &fingerprint(1));
            sign_in(a, &s, token(813, 501), &fingerprint(2));
        });
        let told = t.told.lock().unwrap();
        let hints: Vec<Option<String>> = told.iter().map(|t| match &t.what { Said::Tell(x) => x.hint.clone(), Said::Summary(_) => None }).collect();
        assert_eq!(hints, vec![Some("git@github.com??x?".to_owned()), None]);
        assert!(!control::agent::line(&Ask::Host { token: token(812, 501).fields(), fingerprint: fingerprint(1), session: None }).contains("github"), "the proxy sends none");
    }

    /// A flood of new hosts from one session, each from a process of its
    /// own, is eight told and one summary, the rest nothing, and the memory
    /// of each part is bounded.
    #[test]
    fn a_flood_of_new_hosts_from_one_session_is_eight_told_then_one_summary() {
        let mut s = stand();
        for pid in 2000..2400 {
            s.alive.insert(pid);
            s.holding.insert(pid, Some(true));
            s.recorded.insert(pid);
            s.sessions.insert(pid, tag("9.9"));
        }
        let t = Telling::new();
        t.run(|a| {
            for (i, pid) in (2000..2400).enumerate() {
                assert_eq!(sign_in(a, &s, token(pid, 501), &fingerprint(i as u32)).1, Answer::Recorded {});
            }
        });
        assert_eq!((t.tells(), t.summaries()), (8, 1));
        assert_eq!(t.hosts.lock().unwrap().hosts().len(), 8, "the rest are not kept");
        assert_eq!(t.wrote.lock().unwrap().len(), 8);
        let told = t.told.lock().unwrap();
        assert!(matches!(told[8].what, Said::Summary(_)), "the one line comes ninth");
        assert!(t.asked.lock().unwrap().by_key.len() <= MAX_ASKED);
    }

    /// The developer and whatever is outside every session is never told or
    /// recorded anything, over arbitrary shapes of caller: peers in no
    /// session, refused, ended, of another account, not holding the
    /// connection, never recorded, asked about or not, with every kind of
    /// fingerprint, asked by this account's proxy, another's or no proxy at
    /// all. A sign-in is taken only from this account's proxy, for a peer it
    /// had answered bound, within its share; whatever is told is a session's.
    #[test]
    fn nothing_outside_every_session_is_ever_told_or_recorded() {
        let mut s = stand();
        for pid in 3000..3040 {
            s.alive.insert(pid);
            s.holding.insert(pid, Some(true));
            s.recorded.insert(pid);
            if (3010..3020).contains(&pid) {
                s.sessions.insert(pid, tag(&format!("s{pid}")));
            }
        }
        s.alive.remove(&3001);
        s.alive.remove(&3011);
        s.holding.insert(3002, Some(false));
        s.holding.insert(3012, Some(false));
        s.holding.insert(3003, None);
        s.recorded.remove(&3004);
        s.recorded.remove(&3014);
        let t = Telling::new();
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let mut recorded = 0u32;
        let mut bound = std::collections::HashSet::new();
        let proxy = token(600, 501);
        t.run(|a| {
            for i in 0..6000u32 {
                let pid = 3000 + (next() % 40) as u32;
                let euid = [501, 501, 0, 502][(next() % 4) as usize];
                let peer = token(pid, euid);
                let asker = [proxy, proxy, token(600, 502), token(700, 501)][(next() % 4) as usize];
                let f = if next() % 3 == 0 { "junk".to_owned() } else { fingerprint(i) };
                if next() % 2 == 0 && a.answer(proxy, &Ask::Peer { token: peer.fields(), handle: 77 }, &s).0 == (Answer::Bound { session: format!("s{pid}") }) {
                    bound.insert(pid);
                }
                let answer = a.answer(asker, &Ask::Host { token: peer.fields(), fingerprint: f, session: None }, &s).0;
                // Taken from this account's proxy alone, for a process of a
                // session that runs as the account or root: bound or not,
                // in doubt where it was not.
                let expected = asker == proxy && (bound.contains(&pid) || ((3010..3020).contains(&pid) && (euid == 501 || euid == 0)));
                if expected {
                    recorded += 1;
                }
                assert_eq!(matches!(answer, Answer::Recorded {}), expected, "pid {pid} euid {euid} asked by {}: {answer:?}", asker.key.pid);
            }
        });
        assert!(recorded > 0, "the shapes reached a session");
        let told = t.told.lock().unwrap();
        assert!(told.iter().all(|t| (3010..3020).contains(&t.info.pid) && t.tag.session == format!("s{}", t.info.pid)), "told only in a session, as its own");
        assert!(told.len() <= recorded as usize);
        let said = t.said.lock().unwrap();
        assert!(said.iter().all(|l| l.contains("could not be told")) && said.len() <= 14, "what could not be told is said on the first, second, fourth and so on: {said:?}");
    }

    /// A million asks of one process cost bounded time and memory: each is
    /// answered, the first eight told and the one line, the rest counted in
    /// the window and said by nothing, the count of processes kept bounded.
    /// The time is judged against the host's own speed: the first ten thousand
    /// asks are timed, and the million may take no more than three hundred
    /// times that, where a cost that stays the same takes a hundred and one
    /// that grows with the count takes many more, whatever else the host is
    /// doing.
    #[test]
    fn a_million_asks_are_answered_within_their_bounds() {
        let s = stand();
        let t = Telling::new();
        let began = crate::cputime::thread_time();
        let mut first = std::time::Duration::ZERO;
        t.run(|a| {
            let proxy = token(600, 501);
            let peer = token(812, 501);
            a.answer(proxy, &Ask::Peer { token: peer.fields(), handle: 77 }, &s);
            let ask = Ask::Host { token: peer.fields(), fingerprint: fingerprint(1), session: None };
            let mut recorded = 0;
            for i in 0..1_000_000 {
                if i == 10_000 {
                    first = crate::cputime::thread_time() - began;
                }
                if matches!(a.answer(proxy, &ask, &s).0, Answer::Recorded {}) {
                    recorded += 1;
                }
            }
            assert_eq!(recorded, 1_000_000);
        });
        assert!(first > std::time::Duration::ZERO, "the first ten thousand were timed");
        let all = crate::cputime::thread_time() - began;
        assert!(all < first * 300, "{all:?} for a million, {first:?} for the first ten thousand");
        assert_eq!((t.tells(), t.summaries()), (policy::hosts::TOLD_PER_WINDOW as usize, 1));
        let asked = t.asked.lock().unwrap();
        assert!(asked.host_asks.len() <= MAX_ASKED && asked.by_key.len() <= MAX_ASKED);
    }

    /// Over the socket, this test process standing for the proxy: a peer is
    /// asked about on a connection of its own, its sign-in told on another,
    /// and the answer is that it was recorded; a process past its share, and a
    /// peer never asked about, are told in doubt.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_sign_in_is_told_over_the_socket() {
        use std::io::{Read, Write};
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::sync::atomic::{AtomicBool, Ordering};
        let me = std::process::id();
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        let mut s = stand();
        s.proxy = me;
        let dir = std::path::PathBuf::from(format!("/tmp/gaa-host-{me}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("a");
        let l = UnixListener::bind(&path).unwrap();
        let t = Telling {
            proxies: Mutex::new(Proxies::new(&[(uid, None)])),
            ..Telling::new()
        };
        let stop = AtomicBool::new(false);
        let exchange = |ask: &Ask| -> Answer {
            let mut c = UnixStream::connect(&path).unwrap();
            c.write_all(control::agent::line(ask).as_bytes()).unwrap();
            let mut line = Vec::new();
            let mut b = [0u8; 1];
            while c.read(&mut b).unwrap() == 1 && b[0] != b'\n' {
                line.push(b[0]);
            }
            control::agent::parse_answer(&String::from_utf8(line).unwrap()).unwrap()
        };
        struct StopOnDrop<'a>(&'a AtomicBool);
        impl Drop for StopOnDrop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        t.run(|a| {
            std::thread::scope(|scope| {
                let served = scope.spawn(|| server::run(&l, a, &s, &stop));
                let _stopper = StopOnDrop(&stop);
                let peer = ProcessToken { users: Users { euid: uid, ..token(812, uid).users }, ..token(812, uid) };
                assert_eq!(exchange(&Ask::Peer { token: peer.fields(), handle: 77 }), Answer::Bound { session: "812.3".into() });
                assert_eq!(exchange(&Ask::Host { token: peer.fields(), fingerprint: fingerprint(1), session: None }), Answer::Recorded {});
                assert_eq!(exchange(&Ask::Host { token: peer.fields(), fingerprint: fingerprint(1), session: None }), Answer::Recorded {});
                assert_eq!(exchange(&Ask::Host { token: peer.fields(), fingerprint: fingerprint(2), session: None }), Answer::Recorded {}, "a third of one process's, told in doubt");
                assert_eq!(exchange(&Ask::Host { token: token(813, uid).fields(), fingerprint: fingerprint(3), session: None }), Answer::Recorded {}, "a peer never asked about, in a session by lineage, told in doubt");
                stop.store(true, Ordering::Relaxed);
                served.join().unwrap();
            });
        });
        assert_eq!(t.tells(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two accounts behind the proxy each have their own record: the same
    /// host key is told once for each, and a peer is taken only from the
    /// proxy of its own account.
    #[test]
    fn a_host_key_is_told_once_for_each_account() {
        let mut s = stand();
        for pid in [900, 901] {
            s.alive.insert(pid);
            s.holding.insert(pid, Some(true));
            s.recorded.insert(pid);
            s.sessions.insert(pid, tag(&format!("{pid}.1")));
        }
        let t = Telling { proxies: Mutex::new(Proxies::new(&[(501, None), (502, None)])), ..Telling::new() };
        t.run(|a| {
            let (one, two) = (token(812, 501), token(900, 502));
            let sign_in = |proxy: ProcessToken, peer: ProcessToken, n: u32| {
                a.answer(proxy, &Ask::Peer { token: peer.fields(), handle: 77 }, &s);
                a.answer(proxy, &Ask::Host { token: peer.fields(), fingerprint: fingerprint(n), session: None }, &s).0
            };
            assert_eq!(sign_in(token(600, 501), one, 1), Answer::Recorded {});
            assert_eq!(sign_in(token(600, 502), two, 1), Answer::Recorded {});
            assert!(matches!(sign_in(token(600, 502), one, 5), Answer::Error { .. }), "another account's peer");
            assert_eq!(sign_in(token(600, 501), token(813, 501), 1), Answer::Recorded {}, "known to its own account");
        });
        let told = t.told.lock().unwrap();
        assert_eq!(told.len(), 2, "once for each account");
        let uids: Vec<u32> = told.iter().map(|t| match &t.what { Said::Tell(x) => x.record.map_or(0, |r| r.uid), Said::Summary(_) => 0 }).collect();
        assert_eq!(uids, vec![501, 502]);
    }

    /// More processes than the table holds, each bound and asked once: the
    /// table of asks stays within its bound, however many are asked about.
    #[test]
    fn the_table_of_sign_in_asks_stays_within_its_bound() {
        let mut s = stand();
        let n = 3 * MAX_ASKED as u32;
        for pid in 20_000..20_000 + n {
            s.alive.insert(pid);
            s.holding.insert(pid, Some(true));
            s.recorded.insert(pid);
            s.sessions.insert(pid, tag(&format!("s{pid}")));
        }
        let t = Telling::new();
        t.run(|a| {
            for pid in 20_000..20_000 + n {
                assert_eq!(sign_in(a, &s, token(pid, 501), &fingerprint(pid)).1, Answer::Recorded {});
            }
        });
        let asked = t.asked.lock().unwrap();
        assert!(asked.host_asks.len() <= MAX_ASKED && asked.host_order.len() <= MAX_ASKED, "{} {}", asked.host_asks.len(), asked.host_order.len());
    }

    /// The clock is the one guardd gives: the time a host was first seen is
    /// kept as it was, and a session's eight in an hour begin again in the
    /// next.
    #[test]
    fn the_time_is_the_clock_guardd_gives_and_an_hour_later_a_session_is_told_again() {
        let s = stand();
        let t = Telling::new();
        t.run(|a| {
            for n in 0..9 {
                sign_in(a, &s, token(812, 501), &fingerprint(n));
                t.asked.lock().unwrap().host_asks.clear();
            }
            assert_eq!((t.tells(), t.summaries()), (8, 1), "eight in the hour and one line");
            t.now.fetch_add(3_700, std::sync::atomic::Ordering::Relaxed);
            for n in 100..103 {
                sign_in(a, &s, token(812, 501), &fingerprint(n));
                t.asked.lock().unwrap().host_asks.clear();
            }
            assert_eq!(t.tells(), 11, "told again in the next hour");
        });
        let hosts = t.hosts.lock().unwrap();
        let text = hosts.hosts().text();
        assert!(text.contains(&format!(" {} ", 1_000_000)) && text.contains(&format!(" {} ", 1_003_700)), "first seen as the clock said: {text}");
        assert!(!text.contains(" 0 "), "never as 0");
    }

    /// A process that has ended and a table that no longer holds it: told in
    /// the session the proxy names where the account remembers the session
    /// by an earlier peer of it, and told nowhere where it does not.
    #[test]
    fn a_process_gone_is_told_in_the_session_the_proxy_named_where_the_account_remembers_it() {
        let mut s = stand();
        s.alive.insert(40_001);
        s.holding.insert(40_001, Some(true));
        s.recorded.insert(40_001);
        s.sessions.insert(40_001, tag("999.9"));
        let t = Telling::new();
        t.run(|a| {
            let proxy = token(600, 501);
            assert_eq!(a.answer(proxy, &Ask::Peer { token: token(40_001, 501).fields(), handle: 77 }, &s).0, Answer::Bound { session: "999.9".into() });
            let gone = token(40_002, 501);
            let ask = |session: Option<&str>| Ask::Host { token: gone.fields(), fingerprint: fingerprint(7), session: session.map(str::to_owned) };
            assert!(matches!(a.answer(proxy, &ask(None), &s).0, Answer::Error { .. }), "no session named, none known");
            assert!(matches!(a.answer(proxy, &ask(Some("555.5")), &s).0, Answer::Error { .. }), "a session nobody remembers");
            assert_eq!(a.answer(proxy, &ask(Some("999.9")), &s).0, Answer::Recorded {});
        });
        let told = t.told.lock().unwrap();
        assert_eq!(told.len(), 1);
        let Said::Tell(tell) = &told[0].what else { panic!() };
        assert_eq!((tell.doubt.as_deref(), tell.session.as_str(), told[0].tag.session.as_str()), (Some("untracked"), "999.9", "999.9"));
    }

    /// The bounds of the tables of bound peers and of sessions are these.
    #[test]
    fn the_tables_of_bound_peers_and_sessions_are_bounded_as_designed() {
        assert_eq!((MAX_ASKED, MAX_ASKED_PER_ACCOUNT, MAX_SESSIONS_PER_ACCOUNT, MAX_HOST_ASKS), (1024, 256, 256, 2));
    }
}
