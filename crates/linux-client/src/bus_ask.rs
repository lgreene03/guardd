//! guardd-linux's answer socket for the session bus's proxy:
//! `guard-bus-proxy` asks, with the pidfd of the process that connected
//! to it, whether that process may make a Secret Service call, and tells
//! each call it refused. The wire format is `bus_wire.rs`'s.
//!
//! Who may ask: a process in no session, of the same account as the
//! process it asks about, both by the kernel's own records, the asker's by
//! its connection's credentials and the other by the pidfd it passes. A
//! session's process, which runs as the same account, is never heard.
//!
//! The Secret Service: a process in no session reaches it as before. From
//! a session only a consumer bound by its file reaches an item, and only
//! one the configuration maps to it (`secret_items.rs`), by the consumers'
//! own binding rules (`binding.rs`, `Binder::facts_seen`), and only on a
//! connection it holds close-on-exec, as `ssh` must hold its connection to
//! the SSH agent (`agent_ask.rs`), so that a connection a script made and
//! kept while it ran the tool is refused. With nothing mapped, as the
//! installer leaves it, every session is refused the Secret Service.
//!
//! Each refusal the proxy tells is written under its rule, R-017 for the
//! user manager and R-018 for the bus's other services, at most so many a
//! minute for each session, whatever names it gives. The decisions, the words and the
//! limits are built and tested on every system; the socket is served on
//! Linux alone.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use model::{AgentTag, Mode, Target};
use policy::{Consumer, Credential, Decision};

use crate::agent_ask::Holding;
use crate::binding::Facts;
use crate::bus_wire::{Answer, Attributes, Refusal};
use crate::secret_items::Mapped;

/// What asked, for the words.
pub struct Peer<'a> {
    pub pid: u32,
    pub exe: &'a str,
}

/// The most refusals told a minute for one session, whatever names it
/// gives, so that varying the name does not lift the bound;
/// past it they are counted, and the next told says how many were left
/// out.
pub const TOLD_PER_MINUTE: u32 = 5;
/// The most sessions whose count is kept; past it the oldest is forgotten.
pub const TOLD_KEYS: usize = 1024;
const TOLD_WINDOW: Duration = Duration::from_secs(60);

/// How many refusals were told, and left out, for each session in its
/// minute.
#[derive(Debug, Default)]
pub struct Told {
    by: HashMap<String, (Instant, u32, u32)>,
}

// ---- implementation ----

/// A Secret Service item, as a protected thing: R-018, its credential the
/// consumer's.
fn item(credential: Credential) -> policy::Protected {
    policy::Protected { rule: policy::outside::OTHER_APP_RULE, what: "Secret Service item", credential, tier: policy::Tier::One }
}

const OWN_ITEM: &str = "the credential's own consumer, by its file, reaching its own Secret Service item";
const NOT_OWN: &str = "a Secret Service item reached from a session by a program that is not its own tool";
const OUTSIDE: &str = "a Secret Service item reached outside any session";

fn whose(tag: &AgentTag) -> String {
    format!("{}'s session {}", tag.kind.describe(), tag.session)
}

/// The decision for a Secret Service call reaching items with each of
/// `sets`, or with None the service at all, and the answer. Outside any
/// session, allowed. From a session, allowed only to a consumer bound by
/// its file (`facts`, from `Binder::facts_seen`, read only for a consumer
/// some line maps every set to) on a connection it holds close-on-exec,
/// which `holding` reads only then. In observe mode every refusal is
/// recorded and the call let through.
#[allow(clippy::too_many_arguments)]
pub fn decide_secret(
    peer: &Peer<'_>,
    tag: Option<&AgentTag>,
    sets: Option<&[Attributes]>,
    mapped: &[Mapped],
    consumers: &[Consumer],
    mut facts: impl FnMut(Credential) -> Option<Facts>,
    holding: impl FnOnce() -> Holding,
    mode: Mode,
) -> (Decision, Answer) {
    let Some(t) = tag else {
        return (Decision { would: model::Verdict::Allow, rule: Some(policy::outside::OTHER_APP_RULE), reason: OUTSIDE }, Answer::Allowed { consumer: "outside".into() });
    };
    let refuse = |why: String| {
        let d = Decision { would: model::Verdict::Deny, rule: Some(policy::outside::OTHER_APP_RULE), reason: NOT_OWN };
        let answer = if mode == Mode::Observe {
            Answer::Allowed { consumer: "observe".into() }
        } else {
            Answer::Refused {
                why: format!(
                    "Guard refused this call from a session ({}): from a session, only a credential's own tool reads its own items in the Secret Service, and pid {}, {}, in {}, may not: {why}. {}",
                    policy::outside::OTHER_APP_RULE,
                    peer.pid,
                    peer.exe,
                    whose(t),
                    control::hooks::stop(t.kind)
                ),
            }
        };
        (d, answer)
    };
    if mapped.is_empty() {
        return refuse(
            "no item in the Secret Service is mapped to a credential's own tool (/etc/guard-linux/secret-items holds none), so every session is refused it".into(),
        );
    }
    // The consumers every set is the item, or the search, of.
    let mut candidates: Vec<&str> = match sets {
        Some(sets) if !sets.is_empty() => {
            let mut c = crate::secret_items::owners_of(mapped, &sets[0]);
            for s in &sets[1..] {
                let o = crate::secret_items::owners_of(mapped, s);
                c.retain(|n| o.contains(n));
            }
            c
        }
        _ => mapped.iter().map(|m| m.consumer.as_str()).collect(),
    };
    candidates.sort_unstable();
    candidates.dedup();
    if candidates.is_empty() {
        return refuse("the items it reaches are no credential's own tool's".into());
    }
    let mut faults = None;
    let mut bound = None;
    'found: for name in &candidates {
        for c in consumers.iter().filter(|c| c.name == *name) {
            let f = facts(c.credential);
            let code = policy::Code { file: f.as_ref().map(Facts::view), ..policy::Code::UNKNOWN };
            let d = policy::decide_protected_open_on(policy::Platform::Linux, Some(item(c.credential)), Some(t), &code, consumers);
            if d.would == model::Verdict::Allow && policy::consumer_opens(item(c.credential)) {
                bound = Some(*name);
                break 'found;
            }
            if let Some(f) = f {
                faults = Some(f.faults());
            }
        }
    }
    let Some(name) = bound else {
        let tools = candidates.join(" or ");
        return refuse(match faults {
            Some(f) => format!("it is not {tools}'s own tool as it stands: {f}"),
            None => format!("it is not {tools}'s own tool, bound by its file"),
        });
    };
    match holding() {
        Holding::CloseOnExec => (Decision { would: model::Verdict::Allow, rule: Some(policy::outside::OTHER_APP_RULE), reason: OWN_ITEM }, Answer::Allowed { consumer: name.to_owned() }),
        h => refuse(format!("the connection is not one {} made itself: {}", peer.exe, h.why())),
    }
}

impl Told {
    /// Whether to tell a refusal of `session`'s, empty for one in no
    /// session, at `now`, whatever it was for: Some with how many were left
    /// out before it, or None to leave it out and count it.
    pub fn allow(&mut self, session: &str, now: Instant) -> Option<u32> {
        let key = session.to_owned();
        if !self.by.contains_key(&key)
            && self.by.len() >= TOLD_KEYS
            && let Some(oldest) = self.by.iter().min_by_key(|(_, v)| v.0).map(|(k, _)| k.clone())
        {
            self.by.remove(&oldest);
        }
        let e = self.by.entry(key).or_insert((now, 0, 0));
        if now.saturating_duration_since(e.0) >= TOLD_WINDOW {
            e.0 = now;
            e.1 = 0;
        }
        if e.1 < TOLD_PER_MINUTE {
            e.1 += 1;
            Some(std::mem::take(&mut e.2))
        } else {
            e.2 += 1;
            None
        }
    }
}

/// The decision a refusal the proxy told is recorded with, under its rule.
pub fn told_decision(r: &Refusal) -> Decision {
    use crate::bus_wire::Refused;
    let reason = match r.kind {
        Refused::Call if r.name == crate::bus_wire::USER_MANAGER => "a call on the session bus to the user manager, refused by Guard's bus proxy",
        Refused::Call => "a call on the session bus to a service a session may not reach, refused by Guard's bus proxy",
        Refused::Own => "a session's claim of a name on the session bus, refused by Guard's bus proxy",
        Refused::Monitor => "a session's watch of the session bus, refused by Guard's bus proxy",
        Refused::Start => "a session's start of a service through the session bus, refused by Guard's bus proxy",
        Refused::Environment => "a session's change of the session bus's activation environment, refused by Guard's bus proxy",
        Refused::Signal => "a signal a session sent on the session bus, refused by Guard's bus proxy",
        Refused::Secret => "a Secret Service call beyond reading an item, refused by Guard's bus proxy",
        Refused::Notify => "a session's notification in Guard's name, or of another's, refused by Guard's bus proxy",
    };
    Decision { would: model::Verdict::Deny, rule: Some(crate::bus_wire::rule_of(r.kind, &r.name)), reason }
}

/// The answer to a refusal told, and what its record says was sent, by
/// guardd-linux's mode: in observe mode the call is let through, and recorded
/// as allowed; otherwise it is refused.
pub fn told_answer(mode: Mode) -> (Answer, model::Answer) {
    if mode == Mode::Observe { (Answer::Observed, model::Answer::Allow) } else { (Answer::Told, model::Answer::Deny) }
}

/// What a bus refusal's record names: the account's proxy, as the socket
/// the session reached, and the bus name it asked for.
pub fn target(uid: u32, name: &str) -> Target {
    Target::Socket { path: crate::bus_wire::proxy_socket(uid), alias_of: Some(name.to_owned()) }
}

fn left_out(n: u32) -> String {
    if n == 0 { String::new() } else { format!(", and {n} more like it in the minute before were left out") }
}

/// The journal's line for a refusal, where the records go to the journal:
/// the process, its program, its session and what it asked for, each made
/// visible.
pub fn told_line(peer: &Peer<'_>, tag: Option<&AgentTag>, r: &Refusal, left: u32) -> String {
    let v = |s: &str| crate::telling::visible(s.as_bytes());
    let who = tag.map_or_else(|| "in no session".to_owned(), |t| format!("in {}", whose(t)));
    format!(
        "bus: refused pid {}, {}, {who}, a call on the session bus to {} ({}.{}) under {}: run it outside the session{}",
        peer.pid,
        v(peer.exe),
        v(&r.name),
        v(&r.interface),
        v(&r.member),
        crate::bus_wire::rule_of(r.kind, &r.name),
        left_out(left)
    )
}

/// The journal's line for a refusal beside a decision log: by rule alone,
/// naming no process, program or name of a session's, which the decision
/// log keeps.
pub fn told_plain(r: &Refusal, left: u32) -> String {
    let to = if r.name == crate::bus_wire::USER_MANAGER { " to the user manager" } else { "" };
    format!("bus: refused a process in a session a call on the session bus{to} under {}{}", crate::bus_wire::rule_of(r.kind, &r.name), left_out(left))
}

/// The journal's line beside a decision log for a Secret Service call
/// refused to a session, or let through in observe mode.
pub fn secret_plain(refused: bool) -> &'static str {
    if refused {
        "bus: refused a process in a session the Secret Service under R-018"
    } else {
        "bus: a process in a session would be refused the Secret Service under R-018 (observe: allowed)"
    }
}

/// How long a proxy has to send its whole ask, however it sends it.
pub const ASK_WAIT: Duration = Duration::from_secs(2);

/// The most asks served at once, and the most of one account's (plans), so
/// that no peer holding its connection keeps another's ask waiting.
pub const ASKING_AT_ONCE: usize = 16;
pub const ASKING_PER_ACCOUNT: usize = 4;

/// The asks being served, by account.
#[derive(Debug, Default)]
pub struct Slots {
    by_uid: std::sync::Mutex<HashMap<u32, usize>>,
}

/// An ask's place among those served at once, given back when dropped.
#[derive(Debug)]
pub struct Slot {
    slots: std::sync::Arc<Slots>,
    uid: u32,
}

impl Slots {
    /// A place for an ask of `uid`'s, or None while [`ASKING_AT_ONCE`] are
    /// served, or [`ASKING_PER_ACCOUNT`] of that account's.
    pub fn take(self: &std::sync::Arc<Self>, uid: u32) -> Option<Slot> {
        let mut by = self.by_uid.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let all: usize = by.values().sum();
        let mine = by.get(&uid).copied().unwrap_or(0);
        if all >= ASKING_AT_ONCE || mine >= ASKING_PER_ACCOUNT {
            return None;
        }
        by.insert(uid, mine + 1);
        Some(Slot { slots: std::sync::Arc::clone(self), uid })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut by = self.slots.by_uid.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = by.get_mut(&self.uid) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                by.remove(&self.uid);
            }
        }
    }
}

/// The rest of an ask whose first read gave `ask`, read from `s` until its
/// newline, held to one deadline, `until`, for the whole ask, and to
/// [`crate::bus_wire::MAX_ASK`] bytes, so that a peer sending a byte at a
/// time cannot hold the socket. `wait` sets how long the next
/// read of `s` may wait.
pub fn rest_of_ask<S: std::io::Read>(s: &mut S, mut ask: Vec<u8>, until: Instant, mut wait: impl FnMut(&mut S, Duration) -> std::io::Result<()>) -> Result<Vec<u8>, &'static str> {
    while !ask.ends_with(b"\n") {
        if ask.len() > crate::bus_wire::MAX_ASK {
            return Err("the ask is longer than any the proxy sends");
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("the ask was not sent within its time");
        }
        wait(s, left).map_err(|_| "the ask could not be read")?;
        let mut more = [0u8; 4096];
        match s.read(&mut more) {
            Ok(0) => return Err("the proxy closed its connection before its ask was whole"),
            Ok(n) => ask.extend_from_slice(&more[..n]),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return Err("the ask was not sent within its time"),
            Err(_) => return Err("the ask could not be read"),
        }
    }
    Ok(ask)
}

/// Whether a process whose `/proc/PID/cgroup` is `cgroup` is in a session
/// by guardd-linux's own cgroup hierarchy, named `hierarchy`: so an ask
/// from it is refused on the socket's thread, with no trip to the worker.
/// Unreadable, or with no hierarchy, it is left to the worker, which judges by
/// lineage too.
pub fn in_session_by_cgroup(cgroup: Option<&[u8]>, hierarchy: Option<&str>) -> bool {
    match (cgroup, hierarchy) {
        (Some(c), Some(h)) => crate::membership::path_in(c, h).is_some_and(|p| crate::membership::depth(&p) > 0),
        _ => false,
    }
}

/// So many lines said a minute, the rest counted, so that a peer looping
/// asks cannot fill the journal.
#[derive(Debug)]
pub struct Lines {
    since: Option<Instant>,
    said: u32,
    left_out: u32,
    cap: u32,
}

/// The most lines of the answer socket's said a minute.
pub const LINES_PER_MINUTE: u32 = 10;

impl Lines {
    pub fn new(cap: u32) -> Lines {
        Lines { since: None, said: 0, left_out: 0, cap }
    }

    /// `line` to say at `now`, with how many were left out before it, or
    /// None to leave it out and count it.
    pub fn allow(&mut self, line: &str, now: Instant) -> Option<String> {
        if self.since.is_none_or(|s| now.saturating_duration_since(s) >= Duration::from_secs(60)) {
            self.since = Some(now);
            self.said = 0;
        }
        if self.said >= self.cap {
            self.left_out = self.left_out.saturating_add(1);
            return None;
        }
        self.said += 1;
        Some(match std::mem::take(&mut self.left_out) {
            0 => line.to_owned(),
            n => format!("{line} ({n} more lines like it in the minute before were left out)"),
        })
    }
}

/// A question for the worker: the proxy's process `asker`, of the account
/// `uid`, asks `ask` about the process `pid`, of the same account, whose
/// pidfd the socket thread holds; the answer's bytes go back on `reply`.
pub struct BusAsked {
    pub asker: u32,
    pub uid: u32,
    pub pid: u32,
    pub ask: crate::bus_wire::Ask,
    pub reply: std::sync::mpsc::SyncSender<Vec<u8>>,
}

#[cfg(target_os = "linux")]
pub use serve::serve;

/// The socket itself. Linux only.
#[cfg(target_os = "linux")]
mod serve {
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::{Arc, mpsc};
    use std::time::{Duration, Instant};

    use super::{ASK_WAIT, BusAsked, LINES_PER_MINUTE, Lines, Slots};
    use crate::bus_wire;
    use crate::control::Msg;
    use crate::control::socket;

    /// How long the worker has to answer.
    const ANSWER_WAIT: Duration = Duration::from_secs(5);

    fn euid_of(pid: u32) -> Option<u32> {
        let st = crate::procfs::read_status(format!("/proc/{pid}/status"))?;
        crate::binding::effective_uid(&st)
    }

    /// An answer given at once, unread, to a connection that may not ask,
    /// never waiting on it, since the accept loop serves every account.
    fn turned_away(s: UnixStream, why: &str) {
        socket::refuse_now(s, &bus_wire::error_answer(why));
    }

    /// Serve the answer socket, heard only from the accounts `accounts`
    /// names, any other turned away unread: each ask on a thread of its own, so
    /// many at once and so many of each account's; one past them is answered at
    /// once, unread. An asker in a session by guardd-linux's cgroup hierarchy,
    /// named `hierarchy`, is refused on its thread, never sent to the worker,
    /// and the socket's lines are said so many a minute.
    pub fn serve(listener: UnixListener, worker: mpsc::Sender<Msg>, accounts: Vec<u32>, hierarchy: Option<String>, log: impl Fn(String) + Send + Sync + 'static) {
        let lines = std::sync::Mutex::new(Lines::new(LINES_PER_MINUTE));
        let log = Arc::new(move |line: String| {
            let said = lines.lock().unwrap_or_else(std::sync::PoisonError::into_inner).allow(&line, Instant::now());
            if let Some(l) = said {
                log(l);
            }
        });
        let hierarchy = Arc::new(hierarchy);
        let slots = Arc::new(Slots::default());
        for s in listener.incoming() {
            let Ok(s) = s else {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            };
            let Ok((asker, uid, _)) = crate::pidfd::peer_cred(s.as_fd()) else {
                continue;
            };
            if !accounts.contains(&uid) {
                turned_away(s, "guardd-linux hears the bus proxy of the accounts the installer named alone, and this is not one");
                continue;
            }
            let Some(slot) = slots.take(uid) else {
                turned_away(s, "guardd-linux is answering as many asks as it may at once");
                continue;
            };
            let (worker, log, hierarchy) = (worker.clone(), Arc::clone(&log), Arc::clone(&hierarchy));
            let _ = std::thread::Builder::new().name("bus-ask".into()).spawn(move || {
                let _slot = slot;
                if let Err(why) = one(s, asker, uid, hierarchy.as_deref(), &worker) {
                    log(format!("bus: {why}"));
                }
            });
        }
    }

    fn one(s: UnixStream, asker: u32, uid: u32, hierarchy: Option<&str>, worker: &mpsc::Sender<Msg>) -> Result<(), String> {
        // The asker pinned as the process that connected, so that the pid
        // the worker judges is no other process given its number since.
        let asker_fd = crate::pidfd::peer_pidfd(s.as_fd()).map_err(|e| format!("no pidfd for the asking process {asker}: {e}"))?;
        // A session's own ask, told apart by its cgroup, read while the
        // pidfd shows the asker still runs: refused here, unheard, with no
        // trip to the worker. The worker judges the rest by
        // lineage too.
        let cgroup = std::fs::read(format!("/proc/{asker}/cgroup")).ok();
        if super::in_session_by_cgroup(cgroup.as_deref(), hierarchy) && crate::pidfd::still_runs(asker_fd.as_fd()) {
            let why = "the asking process is in a session, which the bus proxy's answer socket never hears";
            let _ = socket::finish(s, &bus_wire::error_answer(why));
            // By rule alone, naming no process of a session's.
            return Err("refused an ask from a process in a session".to_owned());
        }
        // One deadline for the whole ask, its first read with the pidfd
        // among it.
        let until = Instant::now() + ASK_WAIT;
        s.set_read_timeout(Some(ASK_WAIT)).map_err(|e| e.to_string())?;
        s.set_write_timeout(Some(ASK_WAIT)).map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; bus_wire::MAX_ASK];
        let r = crate::fdpass::recv_with_fds(s.as_fd(), &mut buf, 1).map_err(|e| format!("cannot read an ask: {e}"))?;
        let fail = |s: UnixStream, why: &str| {
            let _ = socket::finish(s, &bus_wire::error_answer(why));
            Err(format!("uid {uid}, pid {asker}: {why}"))
        };
        let mut reader = &s;
        let ask = match super::rest_of_ask(&mut reader, buf[..r.len].to_vec(), until, |s, d| s.set_read_timeout(Some(d))) {
            Ok(a) => a,
            Err(why) => return fail(s, why),
        };
        let parsed = match bus_wire::parse_ask(&ask) {
            Ok(a) => a,
            Err(why) => return fail(s, why),
        };
        let pidfd: OwnedFd = match (r.truncated, r.fds.into_iter().next()) {
            (false, Some(fd)) => fd,
            _ => return fail(s, "the ask carried no pidfd, or more than one"),
        };
        let Some(pid) = crate::pidfd::pid_of(pidfd.as_fd()) else {
            return fail(s, "the process that connected to the proxy has ended");
        };
        if euid_of(pid) != Some(uid) {
            return fail(s, "the process that connected to the proxy is not of the account whose proxy asks");
        }
        let (tx, rx) = mpsc::sync_channel(1);
        if worker.send(Msg::Bus(BusAsked { asker, uid, pid, ask: parsed, reply: tx })).is_err() {
            return fail(s, "guardd-linux is stopping");
        }
        let Ok(answer) = rx.recv_timeout(ANSWER_WAIT) else {
            return fail(s, "guardd-linux did not answer in time");
        };
        // Judged by what its pidfd names, which must still run, so the pid
        // was no other process's while it was judged; and so must the
        // asker, whose pid the worker judged in no session.
        if !crate::pidfd::still_runs(pidfd.as_fd()) {
            return fail(s, "the process that connected to the proxy ended while it was judged");
        }
        if !crate::pidfd::still_runs(asker_fd.as_fd()) {
            return fail(s, "the asking process ended while it was judged");
        }
        socket::finish(s, &answer).map_err(|e| format!("uid {uid}: could not answer: {e}"))
    }
}

// ---- end of implementation ----

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus_wire::Refused;
    use model::{AgentKind, Verdict};

    fn tag() -> AgentTag {
        AgentTag { kind: AgentKind::ClaudeCode, session: "200.3".into(), root_token: crate::procs::token(200, 3), outer: None }
    }

    const SHA: [u8; 32] = [0xcd; 32];

    fn gh() -> Vec<Consumer> {
        vec![Consumer::parse(&format!("gh:file:/usr/bin/gh:sha256:{}", "cd".repeat(32))).unwrap()]
    }

    /// The facts of the real gh, bound but for what `change` alters.
    fn facts(change: impl FnOnce(&mut Facts)) -> Facts {
        let mut f = Facts {
            path: "/usr/bin/gh".into(),
            sha256: Some(SHA),
            roots_alone: true,
            traced: false,
            foreign_code: false,
            attachable: false,
            other_user_ns: false,
            dump_exposed: false,
            unvouched: false,
            helper_group: None,
            helper_faults: Vec::new(),
        };
        change(&mut f);
        f
    }

    fn mapped() -> Vec<Mapped> {
        crate::secret_items::parse("gh service=gh:github.com\n").mapped
    }

    fn set(p: &[(&str, &str)]) -> Attributes {
        p.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())).collect()
    }

    fn peer(exe: &str) -> Peer<'_> {
        Peer { pid: 4242, exe }
    }

    /// The bound gh, holding its own connection, reaches its own item, by
    /// an item looked up or a search, and the service at all.
    #[test]
    fn a_bound_consumer_reaches_its_own_items_alone() {
        let t = tag();
        let own = set(&[("service", "gh:github.com"), ("username", "dev")]);
        for sets in [Some(vec![own.clone()]), Some(vec![own.clone(), own.clone()]), None] {
            let (d, a) = decide_secret(&peer("/usr/bin/gh"), Some(&t), sets.as_deref(), &mapped(), &gh(), |c| (c == Credential::GhHosts).then(|| facts(|_| {})), || Holding::CloseOnExec, Mode::Enforce);
            assert_eq!((d.would, d.rule, a), (Verdict::Allow, Some("R-018"), Answer::Allowed { consumer: "gh".into() }), "{sets:?}");
        }
        // Another tool's item, or one no line maps, or a search wider than
        // gh's own, is refused, gh or not.
        let git_item = set(&[("xdg:schema", "org.git.Password"), ("server", "github.com")]);
        for sets in [vec![git_item.clone()], vec![own.clone(), git_item], vec![set(&[])], vec![set(&[("username", "dev")])]] {
            let (d, a) = decide_secret(&peer("/usr/bin/gh"), Some(&t), Some(&sets), &mapped(), &gh(), |_| panic!("no facts read for an item no tool owns"), || panic!(), Mode::Enforce);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-018")), "{sets:?}");
            let Answer::Refused { why } = a else { panic!("{a:?}") };
            assert!(why.contains("Guard") && why.contains("R-018") && why.ends_with(control::hooks::STOP) && why.contains("no credential's own tool's"), "{why}");
        }
    }

    /// Any other program, gh unbound, or gh on a connection it did not make
    /// itself, is refused, each with why.
    #[test]
    fn anything_but_the_bound_tool_on_its_own_connection_is_refused() {
        let t = tag();
        let own = vec![set(&[("service", "gh:github.com")])];
        let (d, a) = decide_secret(&peer("/usr/bin/python3.12"), Some(&t), Some(&own), &mapped(), &gh(), |_| None, || panic!("not read"), Mode::Enforce);
        assert_eq!(d.would, Verdict::Deny);
        let Answer::Refused { why } = a else { panic!() };
        assert!(why.contains("/usr/bin/python3.12") && why.contains("gh's own tool"), "{why}");
        let traced = facts(|f| f.traced = true);
        let (d, a) = decide_secret(&peer("/usr/bin/gh"), Some(&t), Some(&own), &mapped(), &gh(), |_| Some(traced.clone()), || panic!("not read"), Mode::Enforce);
        assert_eq!(d.would, Verdict::Deny);
        let Answer::Refused { why } = a else { panic!() };
        assert!(why.contains("tracer"), "{why}");
        for h in [Holding::Kept, Holding::NotHeld, Holding::Shared, Holding::Stdio] {
            let (d, a) = decide_secret(&peer("/usr/bin/gh"), Some(&t), Some(&own), &mapped(), &gh(), |_| Some(facts(|_| {})), || h, Mode::Enforce);
            assert_eq!(d.would, Verdict::Deny, "{h:?}");
            let Answer::Refused { why } = a else { panic!() };
            assert!(why.contains("not one /usr/bin/gh made itself"), "{why}");
        }
    }

    /// With nothing mapped, the installer's default, every session is
    /// refused, the bound tool too, and told why; outside every session
    /// nothing changes; in observe mode the call passes and is recorded.
    #[test]
    fn with_nothing_mapped_sessions_are_refused_and_outside_nothing_changes() {
        let t = tag();
        let own = vec![set(&[("service", "gh:github.com")])];
        let (d, a) = decide_secret(&peer("/usr/bin/gh"), Some(&t), Some(&own), &[], &gh(), |_| Some(facts(|_| {})), || Holding::CloseOnExec, Mode::Enforce);
        assert_eq!(d.would, Verdict::Deny);
        let Answer::Refused { why } = a else { panic!() };
        assert!(why.contains("secret-items") && why.contains("no item"), "{why}");
        let (d, a) = decide_secret(&peer("/usr/bin/python3"), None, Some(&own), &[], &[], |_| panic!(), || panic!(), Mode::Enforce);
        assert_eq!((d.would, a), (Verdict::Allow, Answer::Allowed { consumer: "outside".into() }));
        let (d, a) = decide_secret(&peer("/usr/bin/python3"), Some(&t), Some(&own), &mapped(), &gh(), |_| None, || panic!(), Mode::Observe);
        assert_eq!((d.would, a), (Verdict::Deny, Answer::Allowed { consumer: "observe".into() }));
    }

    /// A peer that sends its ask a byte at a time, each in
    /// less than the wait for one read, is let go at the one deadline for
    /// the whole ask, not held for as long as it keeps sending; a whole ask
    /// within it is read.
    #[test]
    fn a_trickling_ask_is_let_go_at_its_one_deadline() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        let (mut peer, mut s) = UnixStream::pair().unwrap();
        s.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        let trickle = std::thread::spawn(move || {
            for _ in 0..20 {
                if peer.write_all(b"x").is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            let _ = peer.write_all(b"\n");
        });
        let t = Instant::now();
        let got = rest_of_ask(&mut s, b"told ".to_vec(), t + Duration::from_millis(300), |s, d| s.set_read_timeout(Some(d)));
        assert!(got.is_err(), "{got:?}");
        assert!(t.elapsed() < Duration::from_millis(900), "let go at its deadline, not after {:?}", t.elapsed());
        drop(s);
        let _ = trickle.join();
        let (mut peer, mut s) = UnixStream::pair().unwrap();
        peer.write_all(b"1 any\n").unwrap();
        assert_eq!(rest_of_ask(&mut s, b"secret ".to_vec(), Instant::now() + Duration::from_secs(2), |s, d| s.set_read_timeout(Some(d))), Ok(b"secret 1 any\n".to_vec()));
    }

    /// So many asks served at once, and so many of one account's; a place is
    /// given back when its ask is done.
    #[test]
    fn asks_are_served_so_many_at_once_and_so_many_for_each_account() {
        let slots = std::sync::Arc::new(Slots::default());
        let mine: Vec<Slot> = (0..ASKING_PER_ACCOUNT).map(|_| slots.take(1000).expect("a place")).collect();
        assert!(slots.take(1000).is_none(), "one account's share is full");
        let other = slots.take(1001).expect("another account still has its share");
        drop(other);
        drop(mine);
        assert!(slots.take(1000).is_some(), "given back once done");
        let held: Vec<Slot> = (0..ASKING_AT_ONCE as u32).filter_map(|u| slots.take(2000 + u)).collect();
        assert_eq!(held.len(), ASKING_AT_ONCE);
        assert!(slots.take(9999).is_none(), "all served at once");
    }

    /// An asker in a session by Guard's cgroup is refused on
    /// the socket's thread; one in no session, or whose cgroup cannot be
    /// read, goes to the worker.
    #[test]
    fn an_asker_in_a_session_by_its_cgroup_is_told_apart_on_the_sockets_thread() {
        let name = "guard-00112233445566778899aabbccddeeff";
        let inside = format!("2:name={name}:/claude_code.200.5\n0::/user.slice\n");
        let outside = format!("2:name={name}:/\n0::/user.slice\n");
        assert!(in_session_by_cgroup(Some(inside.as_bytes()), Some(name)));
        assert!(!in_session_by_cgroup(Some(outside.as_bytes()), Some(name)));
        assert!(!in_session_by_cgroup(None, Some(name)), "unreadable: the worker judges");
        assert!(!in_session_by_cgroup(Some(inside.as_bytes()), None), "no hierarchy: the worker judges");
    }

    /// So many of the socket's lines a minute; the first said after the minute
    /// says how many were left out.
    #[test]
    fn the_sockets_lines_are_said_so_many_a_minute() {
        let mut l = Lines::new(3);
        let t0 = Instant::now();
        for _ in 0..3 {
            assert_eq!(l.allow("bus: x", t0).as_deref(), Some("bus: x"));
        }
        assert_eq!(l.allow("bus: x", t0 + Duration::from_secs(10)), None);
        assert_eq!(l.allow("bus: y", t0 + Duration::from_secs(20)), None);
        let next = l.allow("bus: z", t0 + Duration::from_secs(61)).expect("a new minute");
        assert!(next.starts_with("bus: z") && next.contains("2 more"), "{next}");
        assert_eq!(l.allow("bus: z", t0 + Duration::from_secs(62)).as_deref(), Some("bus: z"));
    }

    /// So many told a minute for each session, whatever names it varies; the
    /// next told once the minute is over says how many were left out; another
    /// session has its own count.
    #[test]
    fn refusals_are_told_so_many_a_minute_for_each_session() {
        let mut t = Told::default();
        let t0 = Instant::now();
        // Each refusal for another name, as a session varying it would.
        for _ in 0..TOLD_PER_MINUTE {
            assert_eq!(t.allow("200.3", t0), Some(0));
        }
        assert_eq!(t.allow("200.3", t0), None);
        assert_eq!(t.allow("200.3", t0 + Duration::from_secs(30)), None, "another name, the same session's count");
        assert_eq!(t.allow("201.1", t0), Some(0), "another session");
        assert_eq!(t.allow("200.3", t0 + Duration::from_secs(61)), Some(2), "two left out");
        assert_eq!(t.allow("200.3", t0 + Duration::from_secs(62)), Some(0));
        let mut full = Told::default();
        for i in 0..=TOLD_KEYS {
            full.allow(&format!("s{i}"), t0 + Duration::from_millis(i as u64));
        }
        assert_eq!(full.by.len(), TOLD_KEYS, "bounded");
        assert!(!full.by.contains_key("s0"), "the oldest forgotten");
    }

    /// The proxy follows guardd-linux's mode, so in observe
    /// mode a refusal told is let through and recorded as allowed.
    #[test]
    fn a_refusal_told_in_observe_mode_is_let_through() {
        assert_eq!(told_answer(Mode::Enforce), (Answer::Told, model::Answer::Deny));
        assert_eq!(told_answer(Mode::Observe), (Answer::Observed, model::Answer::Allow));
    }

    /// Each refusal's record falls under its rule; beside a decision log
    /// the journal's line names no process, program or name a session
    /// chose, where the records go to the journal it names them, made visible.
    #[test]
    fn a_refusal_is_recorded_under_its_rule_and_its_plain_line_names_nothing_a_session_chose() {
        let manager = Refusal { kind: Refused::Call, name: "org.freedesktop.systemd1".into(), interface: "org.freedesktop.systemd1.Manager".into(), member: "StartTransientUnit".into() };
        let chosen = Refusal { kind: Refused::Call, name: "org.example.Evil\u{202e}".into(), interface: "org.example.I".into(), member: "Run".into() };
        let d = told_decision(&manager);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-017")));
        assert_eq!(told_decision(&chosen).rule, Some("R-018"));
        assert_eq!(told_decision(&Refusal { kind: Refused::Environment, ..chosen.clone() }).rule, Some("R-017"));
        match target(1000, "org.freedesktop.systemd1") {
            Target::Socket { path, alias_of } => assert_eq!((path.as_str(), alias_of.as_deref()), ("/run/user/1000/guard-bus", Some("org.freedesktop.systemd1"))),
            t => panic!("{t:?}"),
        }
        let t = tag();
        let full = told_line(&Peer { pid: 4242, exe: "/home/dev/x\u{202e}" }, Some(&t), &chosen, 3);
        assert!(full.contains("4242") && full.contains("200.3") && full.contains("R-018") && full.contains("3 more"), "{full}");
        assert!(!full.contains('\u{202e}'), "made visible: {full}");
        for (r, rule) in [(&manager, "R-017"), (&chosen, "R-018")] {
            let plain = told_plain(r, 0);
            assert!(plain.contains(rule) && plain.contains("in a session"), "{plain}");
            assert!(!plain.contains("4242") && !plain.contains("200.3") && !plain.contains("Evil") && !plain.contains("StartTransientUnit"), "{plain}");
        }
        assert!(told_plain(&manager, 0).contains("user manager"));
        assert!(secret_plain(true).contains("refused") && secret_plain(false).contains("observe"));
    }
}
