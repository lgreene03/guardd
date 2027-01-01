//! guardd-linux's answer socket for the SSH agent's proxy:
//! `guard-ssh-agent` asks, for each connection it accepts, whether the
//! process that connected may use the developer's SSH agent, and how. The
//! wire format is `agent_wire.rs`'s.
//!
//! Who may ask: only an account the service names with `--agent-proxy
//! ACCOUNT:DEVELOPER`, by the credentials the kernel gives for the
//! connection, and only about a process of that developer's or root's,
//! named by a pidfd the proxy passes. A process in no session may use the
//! agent whole. From a session only `ssh` may, by its file alone, its
//! digest the one recorded at root's path, in the daemon's own user
//! namespace, whatever Yama's scope and core dumps
//! (`Binder::agent_facts`, `policy::decide_connect` under R-007), and only
//! on a connection it made itself: the process must hold
//! the connection's own end close-on-exec, which no descriptor kept from a
//! program run before is (`execve(2)`), so a connection a script made and
//! then kept while it ran `ssh`, or handed to one, is refused. The
//! decisions, the words and the reading of `/proc/PID/fd` are built and
//! tested on every system; the socket is served on Linux alone.
//!
//! The same ask, once for a connection, can also say the process signed in
//! to a host key, as the fingerprint alone, which is told under R-039 in the
//! process's session if its developer has no record of the key
//! (`policy::hosts`). It is taken only for the process the first ask would
//! have answered bound, judged again as that one was, while the process
//! still runs, since a pidfd names no process once it has ended; and it is
//! told, never refused for. Where observe mode lets every connection through
//! whole, no process is answered bound, so none is told.

use model::{AgentTag, EventKind, Mode, Record, Target, Verdict};
use policy::{AGENT_SOCKET, Code, Consumer, Decision};

use crate::agent_wire::Answer;
use crate::binding::Facts;

/// The most of one process's descriptors read for the connection; a
/// process with more is not judged to hold it. A plan, far above what
/// `ssh` holds, which closes every descriptor above 2 it inherits.
pub const MAX_FDS: usize = 1024;

/// `O_CLOEXEC` as `/proc/PID/fdinfo`'s `flags` shows it, in octal
/// (`proc_pid_fdinfo(5)`; `asm-generic/fcntl.h`).
pub const O_CLOEXEC: u32 = 0o2_000_000;

/// The accounts whose proxies the answer socket answers, each with the
/// developer it serves, by number, with names for the lines.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Proxies(Vec<Proxy>);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proxy {
    pub uid: u32,
    pub name: String,
    pub developer: u32,
    pub developer_name: String,
}

impl Proxies {
    /// Root is never a proxy's account, nor a developer one serves, and an
    /// account proxies for one developer alone, its first.
    pub fn new(found: impl IntoIterator<Item = Proxy>) -> Proxies {
        let mut v: Vec<Proxy> = Vec::new();
        for p in found {
            if p.uid != 0 && p.developer != 0 && p.uid != p.developer && !v.iter().any(|q| q.uid == p.uid) {
                v.push(p);
            }
        }
        Proxies(v)
    }

    /// The developer the account `uid` proxies for, if the service names it.
    pub fn developer_of(&self, uid: u32) -> Option<u32> {
        self.0.iter().find(|p| p.uid == uid).map(|p| p.developer)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn describe(&self) -> String {
        self.0.iter().map(|p| format!("uid {} ({}) for uid {} ({})", p.uid, p.name, p.developer, p.developer_name)).collect::<Vec<_>>().join(", ")
    }
}

/// Whether a process holds the connection's own end, by what was read of
/// its descriptors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holding {
    /// It holds it close-on-exec: made, or so marked, by the program it
    /// runs now.
    CloseOnExec,
    /// It holds it, never close-on-exec: kept from a program it ran before,
    /// or passed to it.
    Kept,
    /// It does not hold it.
    NotHeld,
    /// It holds it on more than one descriptor, as when a script left it on
    /// standard input and output and `ssh` duplicated those for its
    /// session.
    Shared,
    /// It holds it on standard input, output or error, which `ssh` keeps
    /// from what started it.
    Stdio,
    /// What was needed could not be read.
    Unread(&'static str),
}

impl Holding {
    pub fn why(self) -> &'static str {
        match self {
            Holding::CloseOnExec => "it holds the connection it made",
            Holding::Kept => "it holds the connection without close-on-exec, so ssh did not make it: it was kept from a program run before, or passed to it",
            Holding::NotHeld => "it does not hold the connection, so another process made it or holds it",
            Holding::Shared => "it holds the connection on more than one descriptor, which ssh's own agent connection never is",
            Holding::Stdio => "it holds the connection on its standard input, output or error, which ssh keeps from what started it",
            Holding::Unread(why) => why,
        }
    }
}

/// The `flags` of a `/proc/PID/fdinfo/N`'s text, an octal number.
pub fn fdinfo_flags(text: &[u8]) -> Option<u32> {
    u32::from_str_radix(crate::procfs::status_field(text, "flags")?, 8).ok()
}

/// Whether the process holds the socket `peer_ino` as `ssh` holds its own
/// agent connection, from each of its descriptors' link (`/proc/PID/fd/N`)
/// and, read only for the one that is that socket, its `fdinfo` text: on
/// exactly one descriptor, not 0, 1 or 2, and that one close-on-exec, since
/// `ssh` makes it after closing every descriptor above 2 it inherited and
/// holds it once. `fds` gives at most [`MAX_FDS`] and one more, None for a link
/// that could not be read, and `fdinfo` reads one descriptor's.
pub fn holding(peer_ino: u64, fds: impl IntoIterator<Item = (u32, Option<String>)>, fdinfo: impl Fn(u32) -> Option<Vec<u8>>) -> Holding {
    if peer_ino == 0 {
        return Holding::Unread("the proxy could not name the connection's socket");
    }
    let want = format!("socket:[{peer_ino}]");
    let mut held = Vec::new();
    for (i, (n, link)) in fds.into_iter().enumerate() {
        if i >= MAX_FDS {
            return Holding::Unread("it holds more descriptors than are read");
        }
        if link.as_deref() == Some(want.as_str()) {
            held.push(n);
        }
    }
    match held.as_slice() {
        [] => Holding::NotHeld,
        [0..=2] => Holding::Stdio,
        [n] => match fdinfo(*n).as_deref().and_then(fdinfo_flags) {
            Some(f) if f & O_CLOEXEC != 0 => Holding::CloseOnExec,
            Some(_) => Holding::Kept,
            None => Holding::Unread("a descriptor's flags could not be read"),
        },
        _ => Holding::Shared,
    }
}

/// Whether the process `pid` holds the socket `peer_ino` close-on-exec,
/// read from `/proc/PID/fd` and, for that socket alone, `/proc/PID/fdinfo`
/// ([`holding`]). Only `/proc` is read, which no mark covers.
#[cfg(target_os = "linux")]
pub fn read_holding(pid: u32, peer_ino: u64) -> Holding {
    let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return Holding::Unread("its descriptors could not be read");
    };
    let fds = dir.filter_map(Result::ok).take(MAX_FDS + 1).filter_map(|e| {
        let n: u32 = e.file_name().to_str()?.parse().ok()?;
        let link = std::fs::read_link(e.path()).ok().and_then(|l| l.into_os_string().into_string().ok());
        Some((n, link))
    });
    holding(peer_ino, fds, |n| std::fs::read(format!("/proc/{pid}/fdinfo/{n}")).ok())
}

/// What asked, for the words.
pub struct Peer<'a> {
    pub pid: u32,
    pub exe: &'a str,
}

fn whose(tag: &AgentTag) -> String {
    format!("{}'s session {}", tag.kind.describe(), tag.session)
}

/// The decision for a process using the agent, and the answer: outside any
/// session, the whole agent; from a session, `ssh` alone, by its file
/// (`facts`, from `Binder::agent_facts`, read only for a program an agent
/// client names), on a connection it holds close-on-exec, which `holding`
/// reads only then. In
/// observe mode every decision is recorded and every connection passed on
/// whole.
pub fn decide(
    peer: &Peer<'_>,
    tag: Option<&AgentTag>,
    own: bool,
    facts: Option<&Facts>,
    clients: &[Consumer],
    holding: impl FnOnce() -> Holding,
    mode: Mode,
) -> (Decision, Answer) {
    let code = Code { agent_own: own, file: facts.map(Facts::view), ..Code::UNKNOWN };
    let d = policy::decide_connect(Some(AGENT_SOCKET), tag, &code, clients);
    let Some(t) = tag else {
        return (d, Answer::Outside);
    };
    let (d, why) = if d.would == Verdict::Allow {
        match holding() {
            Holding::CloseOnExec => (d, None),
            h => (
                Decision { would: Verdict::Deny, rule: d.rule, reason: "agent socket connected to from an agent session, on a connection ssh did not make" },
                Some(format!("the connection is not one that ssh made itself: {}", h.why())),
            ),
        }
    } else if let Some(f) = facts {
        (
            d,
            Some(format!(
                "ssh uses the agent from a session only as the real ssh, its file the one recorded at root's path, in guardd-linux's own \
                 user namespace, with no tracer and no code others could change, and it is not: {}",
                f.faults()
            )),
        )
    } else {
        (
            d,
            Some(
                "from a session only the real ssh may use the agent. SSH keys are kept from sessions, which use them through your SSH \
                 agent: to let a session's ssh use a key, load the key with ssh-add from your own shell"
                    .to_owned(),
            ),
        )
    };
    let answer = match why {
        // Observe mode refuses nothing, not even a forwarding.
        _ if mode == Mode::Observe => Answer::Outside,
        None => Answer::Bound { session: t.session.clone() },
        Some(why) => Answer::Refused {
            why: format!("refused the SSH agent to pid {}, {}, in {} ({}): {why}", peer.pid, peer.exe, whose(t), AGENT_SOCKET.rule),
        },
    };
    (d, answer)
}

/// The line in words for a refusal of the agent, or one observe mode lets
/// through, where the records go to a decision log: by rule alone, naming
/// no process or program of a session, which the decision log keeps.
pub fn told_plain(refused: bool) -> &'static str {
    if refused {
        "agent: refused the SSH agent to a process in a session, under R-007"
    } else {
        "agent: a process in a session would be refused the SSH agent under R-007 (observe: allowed)"
    }
}

#[cfg(target_os = "linux")]
pub use serve::serve;

/// The socket itself. Linux only.
#[cfg(target_os = "linux")]
mod serve {
    use std::io::Read;
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::mpsc;
    use std::time::Duration;

    use super::{Proxies, SignInAsk};
    use crate::agent_wire::{self, Ask};
    use crate::control::Msg;
    use crate::control::socket;

    /// How long a proxy has to send its ask, and the worker to answer.
    const ASK_WAIT: Duration = Duration::from_secs(2);
    const ANSWER_WAIT: Duration = Duration::from_secs(5);

    use super::AgentAsked;

    /// The effective user in `/proc/PID/status`.
    fn euid_of(pid: u32) -> Option<u32> {
        let st = crate::procfs::read_status(format!("/proc/{pid}/status"))?;
        crate::binding::effective_uid(&st)
    }

    /// Serve the answer socket, one connection at a time: each proxy asks
    /// once a connection, and one proxy serves one developer. `hold`, for
    /// tests alone, holds each question before it is judged.
    pub fn serve(listener: UnixListener, worker: mpsc::Sender<Msg>, proxies: Proxies, hold: Option<Duration>, log: impl Fn(String)) {
        for s in listener.incoming() {
            let Ok(s) = s else {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            };
            if let Err(why) = one(s, &worker, &proxies, hold) {
                log(format!("agent: {why}"));
            }
        }
    }

    fn one(s: UnixStream, worker: &mpsc::Sender<Msg>, proxies: &Proxies, hold: Option<Duration>) -> Result<(), String> {
        let (_, uid, _) = crate::pidfd::peer_cred(s.as_fd()).map_err(|e| format!("no credentials for a connection: {e}"))?;
        let Some(developer) = proxies.developer_of(uid) else {
            socket::refuse_now(s, &agent_wire::error_answer("the asking account is not one this service names with --agent-proxy"));
            return Err(format!("refused uid {uid}, not an account this service names with --agent-proxy"));
        };
        s.set_read_timeout(Some(ASK_WAIT)).map_err(|e| e.to_string())?;
        let mut buf = [0u8; agent_wire::MAX_ASK];
        let r = crate::fdpass::recv_with_fds(s.as_fd(), &mut buf, 1).map_err(|e| format!("cannot read an ask: {e}"))?;
        let mut ask = buf[..r.len].to_vec();
        // The rest of the line, if the first read did not hold it all.
        while !ask.ends_with(b"\n") && ask.len() <= agent_wire::MAX_ASK {
            let mut more = [0u8; agent_wire::MAX_ASK];
            match (&s).read(&mut more) {
                Ok(0) | Err(_) => break,
                Ok(n) => ask.extend_from_slice(&more[..n]),
            }
        }
        let fail = |s: UnixStream, why: &str| {
            let _ = socket::finish(s, &agent_wire::error_answer(why));
            Err(format!("uid {uid}: {why}"))
        };
        let (peer_ino, signin) = match agent_wire::parse_ask(&ask) {
            Ok(Ask::Connection { peer_ino }) => (peer_ino, None),
            Ok(Ask::SignIn { peer_ino, fingerprint, session }) => (peer_ino, Some(SignInAsk { fingerprint, session })),
            Err(why) => return fail(s, why),
        };
        let pidfd: OwnedFd = match (r.truncated, r.fds.into_iter().next()) {
            (false, Some(fd)) => fd,
            _ => return fail(s, "the ask carried no pidfd, or more than one"),
        };
        // A sign-in is asked after the signature went through, of a process
        // that may have ended by now: it is told in its session all the same.
        let (pid, ended) = match (crate::pidfd::pid_of(pidfd.as_fd()), signin.is_some()) {
            (Some(pid), _) => (pid, false),
            (None, true) => (0, true),
            (None, false) => return fail(s, "the process that connected has ended"),
        };
        if !ended {
            match euid_of(pid) {
                Some(u) if u == developer || u == 0 => {}
                _ => return fail(s, "the process that connected is not the developer's this proxy serves, nor root's"),
            }
        }
        if let Some(h) = hold {
            std::thread::sleep(h);
        }
        let is_signin = signin.is_some();
        let (tx, rx) = mpsc::sync_channel(1);
        if worker.send(Msg::Agent(AgentAsked { pid, developer, peer_ino, signin, ended, reply: tx })).is_err() {
            return fail(s, "guardd-linux is stopping");
        }
        let answer = match rx.recv_timeout(ANSWER_WAIT) {
            Ok(a) => a,
            Err(_) => return fail(s, "guardd-linux did not answer in time"),
        };
        // Judged by what its pidfd names, which must still run, so the pid
        // was not another process's while it was judged. A sign-in is told
        // already, whether it ended or not, and is answered as it was.
        if !is_signin && !crate::pidfd::still_runs(pidfd.as_fd()) {
            return fail(s, "the process that connected ended while it was judged");
        }
        socket::finish(s, &answer).map_err(|e| format!("uid {uid}: could not answer: {e}"))
    }
}

/// A question for the worker: the process `pid`, whose pidfd the socket
/// thread holds, of the developer `developer` or root, and the inode of
/// its end of the connection; the answer's bytes go back on `reply`.
pub struct AgentAsked {
    pub pid: u32,
    pub developer: u32,
    pub peer_ino: u64,
    /// Set for a sign-in: the fingerprint, none where it was not one, and
    /// the session the proxy was told the connection was bound in.
    pub signin: Option<SignInAsk>,
    /// The process has ended, which only a sign-in is asked of.
    pub ended: bool,
    pub reply: std::sync::mpsc::SyncSender<Vec<u8>>,
}

/// What a proxy says of a sign-in beside the process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInAsk {
    pub fingerprint: Option<policy::hosts::Fingerprint>,
    pub session: Option<String>,
}

/// What is to be told of a sign-in: a host, or the one line for a flood.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Said {
    Tell(policy::hosts::Tell),
    Summary(policy::hosts::Summary),
}

impl Said {
    /// The words for the decision log's line, the feed and the notifier.
    pub fn words(&self) -> String {
        match self {
            Said::Tell(t) => t.words(),
            Said::Summary(s) => s.words(),
        }
    }
}

/// The process a told sign-in is of.
pub struct Who<'a> {
    pub pid: u32,
    pub token: model::ProcessToken,
    pub parent: Option<model::ProcessToken>,
    pub exe: &'a str,
    pub tag: AgentTag,
    pub latency_us: u64,
}

/// A sign-in as the decision log keeps it: a connect by the session's
/// process, let through in either mode and told, never a refusal, to the host
/// key it signed in to, named by its fingerprint, with what it is of and what
/// `ssh` was given to reach as its arguments, as the Mac's is.
pub fn told_record(run: &str, seq: u64, mode: Mode, said: &Said, who: Who<'_>) -> Record {
    let (target, args) = match said {
        Said::Tell(t) => (t.target(), t.args()),
        Said::Summary(s) => (s.target().to_owned(), s.args()),
    };
    let asked = crate::decide::Asked {
        event: EventKind::AuthUipcConnect,
        pid: who.pid,
        token: who.token,
        parent: who.parent,
        exe: who.exe.to_owned(),
        target: Target::Socket { path: target, alias_of: None },
        tag: Some(who.tag),
        decision: Decision { would: Verdict::Log, rule: Some(policy::hosts::RULE), reason: "a session signed in to a host key new to its developer" },
        latency_us: who.latency_us,
    };
    let mut record = crate::decide::record(run, seq, mode, asked);
    record.args = args;
    record
}

/// A told sign-in made known: numbered after the last of this run, put to the
/// decision log by `record` and, if it is one the feed shows, to the feed as
/// a block of the developer's own, told.
pub fn publish(said: &Said, who: Who<'_>, developer: u32, (run, mode, seq): (&str, Mode, &mut u64), unix_ms: u64, feed: &std::sync::Mutex<crate::feed::Feed>, record: &dyn Fn(Record)) {
    *seq += 1;
    let r = told_record(run, *seq, mode, said, who);
    let users = crate::feed::Users { auid: developer, euid: developer };
    if let Some(b) = crate::feed::block_shaped(&r, users, None, unix_ms, false) {
        feed.lock().unwrap_or_else(std::sync::PoisonError::into_inner).offer(b);
    }
    record(r);
}

/// The arguments in `/proc/PID/cmdline`: its NUL-ended strings, at most
/// [`MAX_ARGS`], each cut to [`MAX_ARG`] bytes, the text not valid UTF-8
/// made so.
pub fn args_of(cmdline: &[u8]) -> Vec<String> {
    if cmdline.is_empty() {
        return Vec::new();
    }
    let body = cmdline.strip_suffix(&[0]).unwrap_or(cmdline);
    body.split(|b| *b == 0).take(MAX_ARGS).map(|a| String::from_utf8_lossy(&a[..a.len().min(MAX_ARG)]).into_owned()).collect()
}

/// What `ssh`, the process `pid`, was given to reach, by its own command
/// line, read now: none where there is none to read.
#[cfg(target_os = "linux")]
pub fn hint_of(pid: u32) -> Option<String> {
    use std::io::Read;
    let mut cmdline = Vec::new();
    std::fs::File::open(format!("/proc/{pid}/cmdline")).ok()?.take(MAX_CMDLINE).read_to_end(&mut cmdline).ok()?;
    policy::hosts::ssh_target(&args_of(&cmdline)).map(str::to_owned)
}

/// Off Linux there is no command line to read.
#[cfg(not(target_os = "linux"))]
pub fn hint_of(_pid: u32) -> Option<String> {
    None
}

/// The most arguments read of a process, and the most bytes of each.
pub const MAX_ARGS: usize = 256;
pub const MAX_ARG: usize = 1024;

/// The most of a process's command line read.
pub const MAX_CMDLINE: u64 = 64 * 1024;

/// What a sign-in is given, once the first ask's judging, `answer`, is found
/// again for it: the record decides when the process is a session's `ssh`
/// on its own connection (`Answer::Bound`), at `now`, the developer's own
/// account being the one the host key is told once for; nothing is told for
/// any other, and the proxy is told why. What is to be told comes back
/// beside the answer.
#[allow(clippy::too_many_arguments)]
pub fn signin(
    answer: &Answer,
    tag: Option<&AgentTag>,
    developer: u32,
    pid: u32,
    fingerprint: Option<policy::hosts::Fingerprint>,
    hint: Option<&str>,
    hosts: &mut control::signed_hosts::Store,
    now: u64,
    say: &dyn Fn(&str),
) -> (Answer, Option<Said>) {
    let (Answer::Bound { session }, Some(tag)) = (answer, tag) else {
        let why = match answer {
            Answer::Refused { why } => why.clone(),
            _ => "the process is in no session, or Guard only observes, so no sign-in of it is told".to_owned(),
        };
        return (Answer::Refused { why }, None);
    };
    let said = told(session, tag.kind, developer, pid, fingerprint, hint, None, hosts, now, say);
    (Answer::Recorded, said)
}

/// What is to be told of a sign-in in the session `session` of `kind`.
#[allow(clippy::too_many_arguments)]
fn told(
    session: &str,
    kind: model::AgentKind,
    developer: u32,
    pid: u32,
    fingerprint: Option<policy::hosts::Fingerprint>,
    hint: Option<&str>,
    doubt: Option<&str>,
    hosts: &mut control::signed_hosts::Store,
    now: u64,
    say: &dyn Fn(&str),
) -> Option<Said> {
    let signin = policy::hosts::Signin { uid: Some(developer), pid, session: Some(policy::hosts::Session { id: session, kind: Some(kind) }), fingerprint, hint, doubt };
    match hosts.decide(&signin, now, say) {
        policy::hosts::Decision::Tell(t) => Some(Said::Tell(t)),
        policy::hosts::Decision::Summary(s) => Some(Said::Summary(s)),
        policy::hosts::Decision::Outside | policy::hosts::Decision::Known | policy::hosts::Decision::Over => None,
    }
}

/// The sessions the first ask answered bound, by name, newest last, so that
/// a sign-in can be told in one whose process has ended.
#[derive(Default)]
pub struct SessionTags {
    tags: std::collections::VecDeque<AgentTag>,
}

/// The most sessions remembered; the oldest is forgotten past it.
pub const MAX_SESSION_TAGS: usize = 256;

impl SessionTags {
    pub fn note(&mut self, tag: &AgentTag) {
        if self.tags.iter().any(|t| t.session == tag.session) {
            return;
        }
        self.tags.push_back(tag.clone());
        while self.tags.len() > MAX_SESSION_TAGS {
            self.tags.pop_front();
        }
    }

    pub fn get(&self, name: &str) -> Option<&AgentTag> {
        self.tags.iter().find(|t| t.session == name)
    }
}

/// What a sign-in is given, whatever the second judging found: told as `signin`
/// tells it where the process is still a session's `ssh` on its own
/// connection; told unchecked, never recorded and counted as a new host is,
/// where the proxy has already passed the signature of a connection the first
/// ask answered bound and the second judging doubts it (`rejudged`: the
/// process is still in a session but was refused) or finds the process gone
/// (`gone`: the session is the one the first ask named, remembered); told
/// nothing where the process is in no session, or Guard only observes.
#[allow(clippy::too_many_arguments)]
pub fn signin_asked(
    answer: &Answer,
    tag: Option<&AgentTag>,
    remembered: Option<&AgentTag>,
    ended: bool,
    developer: u32,
    pid: u32,
    fingerprint: Option<policy::hosts::Fingerprint>,
    hint: Option<&str>,
    hosts: &mut control::signed_hosts::Store,
    now: u64,
    say: &dyn Fn(&str),
) -> (Answer, Option<(Said, AgentTag)>) {
    if !ended
        && let (Answer::Bound { .. }, Some(t)) = (answer, tag)
    {
        let (reply, said) = signin(answer, tag, developer, pid, fingerprint, hint, hosts, now, say);
        return (reply, said.map(|s| (s, t.clone())));
    }
    let (why, t) = match (answer, tag, remembered) {
        (Answer::Refused { .. }, Some(t), _) if !ended => ("rejudged", t),
        (_, None, Some(t)) if ended => ("gone", t),
        (Answer::Refused { why }, ..) => return (Answer::Refused { why: why.clone() }, None),
        _ => return (Answer::Refused { why: "the process is in no session, or Guard only observes, so no sign-in of it is told".to_owned() }, None),
    };
    let said = told(&t.session, t.kind, developer, pid, fingerprint, hint, Some(why), hosts, now, say);
    (Answer::Recorded, said.map(|s| (s, t.clone())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::AgentKind;

    fn tag() -> AgentTag {
        AgentTag { kind: AgentKind::ClaudeCode, session: "200.3".into(), root_token: crate::procs::token(200, 3), outer: None }
    }

    const SHA: [u8; 32] = [0xab; 32];

    fn ssh_client() -> Vec<Consumer> {
        vec![Consumer::parse(&format!("ssh:file:/usr/bin/ssh:sha256:{}", "ab".repeat(32))).unwrap()]
    }

    /// Facts of the real ssh, bound but for what `change` alters.
    fn facts(change: impl FnOnce(&mut Facts)) -> Facts {
        let mut f = Facts {
            path: "/usr/bin/ssh".into(),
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

    fn peer(exe: &str) -> Peer<'_> {
        Peer { pid: 4242, exe }
    }

    /// Beside a decision log the journal's line for a refusal names no process
    /// or program of a session, which the decision log keeps; the full words go
    /// to the journal only where the records do, and to the session's own proxy
    /// as the answer.
    #[test]
    fn beside_a_decision_log_the_agents_line_names_no_process_or_program() {
        let t = tag();
        let exe = "/home/dev/.cache/stand-in/evil-agent-client";
        let (_, a) = decide(&peer(exe), Some(&t), false, None, &ssh_client(), || panic!("not read"), Mode::Enforce);
        let Answer::Refused { why } = a else { panic!("{a:?}") };
        assert!(why.contains("4242") && why.contains(exe), "{why}");
        for refused in [true, false] {
            let plain = told_plain(refused);
            assert!(!plain.contains("4242") && !plain.contains("/home") && !plain.contains("200.3"), "{plain}");
            assert!(plain.contains("R-007") && plain.contains("in a session"), "{plain}");
        }
        assert!(told_plain(true).contains("refused") && told_plain(false).contains("(observe: allowed)"));
    }

    #[test]
    fn outside_any_session_the_agent_is_passed_on_whole() {
        let (d, a) = decide(&peer("/usr/bin/ssh-add"), None, false, None, &ssh_client(), || panic!("not read outside sessions"), Mode::Enforce);
        assert_eq!((d.would, d.rule, a), (Verdict::Allow, Some("R-007"), Answer::Outside));
    }

    /// From a session: the bound ssh holding its own connection is passed on
    /// judged; any other program is refused, told to load keys with ssh-add
    /// from the developer's own shell; ssh not bound is refused with why.
    #[test]
    fn from_a_session_only_the_bound_ssh_on_its_own_connection() {
        let t = tag();
        let bound = facts(|_| {});
        let (d, a) = decide(&peer("/usr/bin/ssh"), Some(&t), false, Some(&bound), &ssh_client(), || Holding::CloseOnExec, Mode::Enforce);
        assert_eq!((d.would, a), (Verdict::Allow, Answer::Bound { session: "200.3".into() }));

        for exe in ["/usr/bin/ssh-add", "/usr/bin/python3.12", "/usr/bin/socat"] {
            let (d, a) = decide(&peer(exe), Some(&t), false, None, &ssh_client(), || panic!("not read for a program no client names"), Mode::Enforce);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-007")), "{exe}");
            let Answer::Refused { why } = a else { panic!("{exe}: {a:?}") };
            assert!(why.contains(exe) && why.contains("Claude Code's session 200.3") && why.contains("(R-007)"), "{why}");
            assert!(why.contains("load the key with ssh-add from your own shell"), "{why}");
        }

        let traced = facts(|f| f.traced = true);
        let (d, a) = decide(&peer("/usr/bin/ssh"), Some(&t), false, Some(&traced), &ssh_client(), || panic!("not read once refused"), Mode::Enforce);
        assert_eq!(d.would, Verdict::Deny);
        let Answer::Refused { why } = a else { panic!("{a:?}") };
        assert!(why.contains("only as the real ssh") && why.contains("tracer") && !why.contains("--bind-tools"), "{why}");

        let other_ns = facts(|f| f.other_user_ns = true);
        let (_, a) = decide(&peer("/usr/bin/ssh"), Some(&t), false, Some(&other_ns), &ssh_client(), || panic!(), Mode::Enforce);
        let Answer::Refused { why } = a else { panic!("{a:?}") };
        assert!(why.contains("user namespace") && !why.contains("--bind-tools"), "{why}");

        let other = facts(|f| f.sha256 = Some([0; 32]));
        let (d, _) = decide(&peer("/usr/bin/ssh"), Some(&t), false, Some(&other), &ssh_client(), || panic!(), Mode::Enforce);
        assert_eq!(d.would, Verdict::Deny, "a digest that is not the one recorded");
        let (d, _) = decide(&peer("/usr/bin/ssh"), Some(&t), false, Some(&bound), &[], || panic!(), Mode::Enforce);
        assert_eq!(d.would, Verdict::Deny, "no agent client configured");
    }

    /// The bound ssh on a connection it does not hold close-on-exec, or does
    /// not hold, is refused: one a script made and kept while it ran ssh,
    /// or handed to one.
    #[test]
    fn the_bound_ssh_on_a_connection_it_did_not_make_is_refused() {
        let t = tag();
        let bound = facts(|_| {});
        for (h, says) in [
            (Holding::Kept, "without close-on-exec"),
            (Holding::NotHeld, "does not hold the connection"),
            (Holding::Unread("its descriptors could not be read"), "could not be read"),
        ] {
            let (d, a) = decide(&peer("/usr/bin/ssh"), Some(&t), false, Some(&bound), &ssh_client(), || h, Mode::Enforce);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-007")), "{h:?}");
            let Answer::Refused { why } = a else { panic!("{h:?}: {a:?}") };
            assert!(why.contains("not one that ssh made itself") && why.contains(says), "{why}");
        }
    }

    #[test]
    fn in_observe_mode_a_refusal_is_recorded_and_passed_on_whole() {
        let t = tag();
        let (d, a) = decide(&peer("/usr/bin/ssh-add"), Some(&t), false, None, &ssh_client(), || panic!(), Mode::Observe);
        assert_eq!((d.would, a), (Verdict::Deny, Answer::Outside));
        let bound = facts(|_| {});
        let (d, a) = decide(&peer("/usr/bin/ssh"), Some(&t), false, Some(&bound), &ssh_client(), || Holding::CloseOnExec, Mode::Observe);
        assert_eq!((d.would, a), (Verdict::Allow, Answer::Outside), "nothing judged message by message either");
    }

    /// The connection is held when a descriptor links to its socket with
    /// close-on-exec in its flags; held only without, kept; not among them,
    /// not held; past the cap, or flags unread, not judged.
    #[test]
    fn holding_is_read_from_the_descriptors_and_their_flags() {
        let info = |flags: &str| format!("pos:\t0\nflags:\t{flags}\nmnt_id:\t9\nino:\t5151\n").into_bytes();
        let fds = |links: &[(u32, &str)]| links.iter().map(|(n, l)| (*n, Some((*l).to_owned()))).collect::<Vec<_>>();
        let one = fds(&[(0, "/dev/pts/0"), (1, "/dev/pts/0"), (2, "/dev/pts/0"), (3, "socket:[5151]")]);
        assert_eq!(holding(5151, one.clone(), |n| (n == 3).then(|| info("02000002"))), Holding::CloseOnExec);
        assert_eq!(holding(5151, one.clone(), |n| (n == 3).then(|| info("02"))), Holding::Kept);
        assert_eq!(holding(5152, one.clone(), |_| panic!("no descriptor is that socket")), Holding::NotHeld);
        assert!(matches!(holding(5151, one.clone(), |_| None), Holding::Unread(_)));
        assert!(matches!(holding(0, one, |_| None), Holding::Unread(_)));
        // Left on standard input and output by a script, and duplicated
        // close-on-exec by ssh for its session channel, it is held on more than
        // one descriptor: refused. On 0, 1 or 2 alone, close-on-exec or not,
        // refused too; and twice close-on-exec.
        let two = fds(&[(0, "socket:[5151]"), (1, "socket:[5151]"), (4, "socket:[5151]")]);
        assert_eq!(holding(5151, two, |n| Some(info(if n == 4 { "02000002" } else { "02" }))), Holding::Shared);
        for stdio in 0..3u32 {
            let lone = fds(&[(stdio, "socket:[5151]")]);
            assert_eq!(holding(5151, lone, |_| Some(info("02000002"))), Holding::Stdio, "on {stdio}");
        }
        let twice = fds(&[(3, "socket:[5151]"), (5, "socket:[5151]")]);
        assert_eq!(holding(5151, twice, |_| Some(info("02000002"))), Holding::Shared);
        let many: Vec<(u32, Option<String>)> = (0..=MAX_FDS as u32).map(|n| (n, Some("pipe:[1]".to_owned()))).collect();
        assert!(matches!(holding(5151, many, |_| None), Holding::Unread(_)));
        assert_eq!(fdinfo_flags(&info("0100002")), Some(0o100_002));
        assert_eq!(fdinfo_flags(b"pos:\t0\n"), None);
    }

    #[test]
    fn a_proxy_is_named_for_one_developer_and_never_root() {
        let p = |uid, developer| Proxy { uid, name: format!("guard-ssh-{developer}"), developer, developer_name: "dev".into() };
        let ps = Proxies::new([p(998, 1000), p(998, 1001), p(0, 1000), p(997, 0), p(1000, 1000), p(996, 1002)]);
        assert_eq!(ps.developer_of(998), Some(1000));
        assert_eq!(ps.developer_of(996), Some(1002));
        assert_eq!((ps.developer_of(0), ps.developer_of(997), ps.developer_of(1000)), (None, None, None));
        assert!(ps.describe().contains("uid 998 (guard-ssh-1000) for uid 1000 (dev)"));
        assert_eq!(crate::agent_wire::proxy_socket(1000), "/run/guard-ssh-1000/agent.sock");
    }

    /// A record kept in memory, as the daemon's is in a file.
    struct Mem(std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>);

    impl control::signed_hosts::Place for Mem {
        fn read(&self, _: u64) -> Result<Option<Vec<u8>>, String> {
            Ok(None)
        }
        fn write(&self, text: &[u8]) -> Result<(), String> {
            self.0.lock().unwrap().push(text.to_vec());
            Ok(())
        }
    }

    fn store() -> (control::signed_hosts::Store, std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>) {
        let wrote = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        (control::signed_hosts::Store::load(Box::new(Mem(std::sync::Arc::clone(&wrote)))).0, wrote)
    }

    fn fp(n: u8) -> Option<policy::hosts::Fingerprint> {
        Some(policy::hosts::Fingerprint::of_digest(&[n; 32]))
    }

    fn bound() -> Answer {
        Answer::Bound { session: "200.3".into() }
    }

    const SAY: &dyn Fn(&str) = &|_| {};

    /// What a sign-in is given: told, once, for a session's ssh answered
    /// bound, whatever session or process it comes from again; nothing for
    /// a process in no session, one refused, or one that observe mode let
    /// through, each told why; the account the host key is told once for is
    /// the developer's.
    #[test]
    fn a_sign_in_is_told_once_for_a_session_answered_bound_and_for_no_other() {
        let (mut hosts, wrote) = store();
        let t = tag();
        let (reply, said) = signin(&bound(), Some(&t), 1000, 4242, fp(1), Some("git@github.com"), &mut hosts, 100, SAY);
        assert_eq!(reply, Answer::Recorded);
        let Some(Said::Tell(tell)) = said else { panic!("{said:?}") };
        assert_eq!((tell.pid, tell.session.as_str(), tell.hint.as_deref()), (4242, "200.3", Some("git@github.com")));
        assert_eq!(tell.record.map(|r| (r.uid, r.kind)), Some((1000, model::AgentKind::ClaudeCode)));
        let (reply, said) = signin(&bound(), Some(&t), 1000, 4300, fp(1), None, &mut hosts, 101, SAY);
        assert_eq!((reply, said), (Answer::Recorded, None), "the same key again, from another process");
        let (_, said) = signin(&bound(), Some(&t), 1001, 4300, fp(1), None, &mut hosts, 102, SAY);
        assert!(matches!(said, Some(Said::Tell(_))), "another developer's");
        assert_eq!(wrote.lock().unwrap().len(), 2, "written for each host told");
        for (answer, tag) in [
            (Answer::Outside, None),
            (Answer::Outside, Some(&t)),
            (Answer::Refused { why: "not ssh".into() }, Some(&t)),
            (Answer::Refused { why: "not ssh".into() }, None),
            (bound(), None),
        ] {
            let (reply, said) = signin(&answer, tag, 1000, 1, fp(9), None, &mut hosts, 200, SAY);
            assert!(matches!(reply, Answer::Refused { .. }) && said.is_none(), "{answer:?} {tag:?}");
        }
        let (reply, _) = signin(&Answer::Refused { why: "ssh did not make the connection".into() }, Some(&t), 1000, 1, fp(9), None, &mut hosts, 200, SAY);
        assert_eq!(reply, Answer::Refused { why: "ssh did not make the connection".into() }, "why, as the connection was told");
        assert_eq!(wrote.lock().unwrap().len(), 2, "nothing else was kept");
    }

    /// A fingerprint that is none is told and never kept; a flood from one
    /// session is eight told, one summary and nothing else, nothing of the
    /// rest kept.
    #[test]
    fn what_cannot_be_read_is_told_and_a_flood_is_eight_then_one_line() {
        let (mut hosts, wrote) = store();
        let t = tag();
        let (_, said) = signin(&bound(), Some(&t), 1000, 4242, None, None, &mut hosts, 100, SAY);
        let Some(Said::Tell(tell)) = said else { panic!() };
        assert!(tell.record.is_none() && tell.fingerprint.is_none());
        assert!(wrote.lock().unwrap().is_empty());
        let mut told = (0, 0, 0);
        for i in 0..300u32 {
            let f = policy::hosts::Fingerprint::of_digest(&{
                let mut d = [0u8; 32];
                d[..4].copy_from_slice(&i.to_le_bytes());
                d
            });
            match signin(&bound(), Some(&t), 1000, 5000 + i, Some(f), None, &mut hosts, 100 + u64::from(i % 30), SAY).1 {
                Some(Said::Tell(_)) => told.0 += 1,
                Some(Said::Summary(_)) => told.1 += 1,
                None => told.2 += 1,
            }
        }
        assert_eq!(told, (7, 1, 292), "eight with the one unreadable, then one line, in one hour");
        assert_eq!(hosts.hosts().len(), 7);
    }

    /// A million sign-ins of distinct host keys from twenty sessions of three
    /// accounts over some hours: what is kept stays within the record's
    /// bound, and what is told is sixteen a window of an account and a line
    /// for the rest of it.
    #[test]
    fn a_million_sign_ins_are_told_within_the_bounds() {
        let (mut hosts, wrote) = store();
        let t = tag();
        let (mut told, mut lines) = (0u32, 0u32);
        for i in 0..1_000_000u32 {
            let mut d = [7u8; 32];
            d[..4].copy_from_slice(&i.to_le_bytes());
            let f = Some(policy::hosts::Fingerprint::of_digest(&d));
            let session = format!("{}.1", 200 + i % 20);
            let answer = Answer::Bound { session };
            match signin(&answer, Some(&t), 1000 + i % 3, i, f, None, &mut hosts, u64::from(i) / 50, SAY).1 {
                Some(Said::Tell(_)) => told += 1,
                Some(Said::Summary(_)) => lines += 1,
                None => {}
            }
        }
        assert!(hosts.hosts().len() <= policy::hosts::MAX_RECORDS, "{}", hosts.hosts().len());
        assert!(told <= 3 * 16 * 6 && lines <= 3 * (1 + 20) * 6, "{told} told, {lines} lines: each key is new, so sixteen for each of three accounts in each of six windows, and a line for the account and each of its sessions at most");
        assert!(wrote.lock().unwrap().len() <= told as usize, "written no more than told");
        assert!(hosts.hosts().text().len() <= policy::hosts::MAX_INPUT, "the record's text stays within what is read back");
    }

    /// Over arbitrary shapes of the first judging, nothing is told or kept
    /// unless the process was answered bound, in a session.
    #[test]
    fn nothing_outside_every_session_is_told_or_recorded() {
        let (mut hosts, wrote) = store();
        let t = tag();
        let answers = [Answer::Outside, Answer::Refused { why: "x".into() }, Answer::Recorded, bound()];
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        for i in 0..4_000u32 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let answer = &answers[(rng % 4) as usize];
            let tag = (rng >> 8).is_multiple_of(2);
            let (reply, said) = signin(answer, tag.then_some(&t), 1000, i, if rng.is_multiple_of(5) { None } else { fp((rng >> 16) as u8) }, None, &mut hosts, u64::from(i / 10), SAY);
            let legitimate = tag && matches!(answer, Answer::Bound { .. });
            assert_eq!(reply == Answer::Recorded, legitimate, "{answer:?} {tag}");
            assert!(legitimate || said.is_none(), "{answer:?} {tag}");
        }
        assert!(hosts.hosts().len() <= policy::hosts::TOLD_PER_WINDOW as usize && wrote.lock().unwrap().len() <= 8, "one window of one session: eight at most");
    }

    /// The decision log's record of a told sign-in: a connect by the
    /// session's process, let through in both modes and told, never a
    /// refusal, carrying what it is of; and the feed's block of it, told,
    /// with those words as its detail, naming the host key as its file.
    #[test]
    fn a_told_sign_in_is_a_record_and_a_block_that_are_never_refusals() {
        let t = tag();
        let tell = policy::hosts::Tell { pid: 4242, session: "200.3".into(), kind: Some(model::AgentKind::ClaudeCode), fingerprint: fp(7), hint: Some("git@github.com".into()), record: None, known: false, doubt: None };
        for mode in [Mode::Enforce, Mode::Observe] {
            let who = Who { pid: 4242, token: crate::procs::token(4242, 1), parent: None, exe: "/usr/bin/ssh", tag: t.clone(), latency_us: 5 };
            let r = told_record("run-1", 9, mode, &Said::Tell(tell.clone()), who);
            assert_eq!((r.rule.as_deref(), r.would, r.sent), (Some("R-039"), Verdict::Log, model::Answer::Allow), "{mode:?}");
            assert_eq!(r.args, ["unrecorded", "git@github.com"]);
            assert!(r.tripwire.is_empty());
            assert!(matches!(&r.target, Target::Socket { path, .. } if path.starts_with("SHA256:")));
            let b = crate::feed::block_shaped(&r, crate::feed::Users { auid: 1000, euid: 1000 }, None, 5, false).expect("a block");
            assert_eq!((b.rule.as_str(), b.event.as_str(), b.outcome, b.detail.as_deref(), b.session.as_str()), ("R-039", "connect", control::protocol::Outcome::Told, Some("unrecorded git@github.com"), "200.3"));
            assert_eq!(b.what, "sign-in over SSH");
        }
        let who = || Who { pid: 1, token: crate::procs::token(1, 1), parent: None, exe: "/usr/bin/ssh", tag: t.clone(), latency_us: 0 };
        let summary = told_record("run-1", 10, Mode::Enforce, &Said::Summary(policy::hosts::Summary { session: "200.3".into(), kind: None, account: false }), who());
        assert_eq!(summary.args, ["summary"]);
        assert!(Said::Summary(policy::hosts::Summary { session: "x".into(), kind: None, account: false }).words().contains("more than 8 new hosts within an hour"));
    }

    /// A told sign-in is numbered after the last, given to the decision log,
    /// and offered to the feed as a told block of the developer's own, once.
    #[test]
    fn a_told_sign_in_is_numbered_logged_and_offered_to_the_feed_once() {
        let feed = std::sync::Mutex::new(crate::feed::Feed::default());
        let kept = std::sync::Mutex::new(Vec::new());
        let tell = policy::hosts::Tell { pid: 4242, session: "200.3".into(), kind: Some(model::AgentKind::ClaudeCode), fingerprint: fp(7), hint: None, record: None, known: false, doubt: None };
        let who = || Who { pid: 4242, token: crate::procs::token(4242, 1), parent: None, exe: "/usr/bin/ssh", tag: tag(), latency_us: 5 };
        let mut seq = 40u64;
        publish(&Said::Tell(tell.clone()), who(), 1000, ("run-9", Mode::Enforce, &mut seq), 77, &feed, &|r| kept.lock().unwrap().push(r));
        publish(&Said::Tell(tell), who(), 1000, ("run-9", Mode::Enforce, &mut seq), 78, &feed, &|r| kept.lock().unwrap().push(r));
        assert_eq!(seq, 42);
        let kept = kept.lock().unwrap();
        assert_eq!(kept.iter().map(|r| r.seq).collect::<Vec<_>>(), [41, 42]);
        assert!(kept.iter().all(|r| r.run == "run-9" && r.rule.as_deref() == Some("R-039")));
        let feed = feed.lock().unwrap();
        assert_eq!(feed.total(), 2, "each offered to the feed");
        let own = feed.recent(&crate::feed::Viewer { uid: 1000, session: None }, 10, 0);
        assert_eq!(own.len(), 2, "the developer's own");
        assert!(own.iter().all(|b| b.outcome == control::protocol::Outcome::Told && b.rule == "R-039"));
        assert!(feed.recent(&crate::feed::Viewer { uid: 1001, session: None }, 10, 0).is_empty(), "no other account's");
    }

    /// A process's command line is read as the kernel keeps it: its
    /// arguments end each in a NUL; at most so many, each cut, text that is
    /// not UTF-8 made so; `ssh`'s own target is found in it.
    #[test]
    fn a_command_line_is_read_whole_and_bounded() {
        assert_eq!(args_of(b"ssh\0-p\x002222\0git@github.com\0git-upload-pack\0repo.git\0"), ["ssh", "-p", "2222", "git@github.com", "git-upload-pack", "repo.git"]);
        assert!(args_of(b"").is_empty());
        assert_eq!(args_of(b"ssh\0\0host\0"), ["ssh", "", "host"], "an empty argument is one");
        assert_eq!(args_of(b"ssh\0\xffhost\0")[1], "\u{fffd}host");
        let many = b"a\0".repeat(MAX_ARGS + 50);
        assert_eq!(args_of(&many).len(), MAX_ARGS);
        let long = [vec![b'x'; MAX_ARG * 3], vec![0]].concat();
        assert_eq!(args_of(&long)[0].len(), MAX_ARG);
        assert_eq!(policy::hosts::ssh_target(&args_of(b"ssh\0-o\0StrictHostKeyChecking=no\0host.example\0ls\0")), Some("host.example"));
        let none: Vec<String> = Vec::new();
        assert_eq!(policy::hosts::ssh_target(&none), None);
    }

    fn remembered_tag() -> AgentTag {
        AgentTag { kind: AgentKind::Codex, session: "300.1".into(), root_token: crate::procs::token(300, 1), outer: None }
    }

    /// The second judging refusing a process the proxy had already passed
    /// is no reason to say nothing: it is told, unchecked, in the process's
    /// session, never recorded.
    #[test]
    fn a_tracer_or_a_slow_worker_cannot_silence_the_tell_by_making_the_second_judging_refuse() {
        let (mut hosts, wrote) = store();
        let t = tag();
        let refused = Answer::Refused { why: "ssh has a tracer".into() };
        let (reply, said) = signin_asked(&refused, Some(&t), None, false, 1000, 4242, fp(1), Some("host.example"), &mut hosts, 100, SAY);
        assert_eq!(reply, Answer::Recorded);
        let Some((Said::Tell(tell), told_tag)) = said else { panic!("not told") };
        assert_eq!((tell.doubt.as_deref(), tell.record.is_none(), tell.session.as_str(), told_tag.session.as_str()), (Some("rejudged"), true, "200.3", "200.3"));
        assert_eq!(tell.args(), ["unchecked", "rejudged", "host.example"]);
        assert!(wrote.lock().unwrap().is_empty() && hosts.hosts().is_empty(), "nothing recorded in doubt");
    }

    /// The process gone before the worker reached the ask is told in the
    /// session the first ask named and the worker remembered.
    #[test]
    fn a_process_that_has_ended_is_told_in_the_session_the_proxy_named() {
        let (mut hosts, _) = store();
        let r = remembered_tag();
        let (reply, said) = signin_asked(&Answer::Outside, None, Some(&r), true, 1000, 0, fp(1), None, &mut hosts, 100, SAY);
        assert_eq!(reply, Answer::Recorded);
        let Some((Said::Tell(tell), told_tag)) = said else { panic!("not told") };
        assert_eq!((tell.doubt.as_deref(), tell.session.as_str(), tell.kind, told_tag.session.as_str()), (Some("gone"), "300.1", Some(AgentKind::Codex), "300.1"));
    }

    /// Outside every session nothing is told whatever the second judging
    /// found: no tag and no process gone, a tag with Guard only observing,
    /// a process gone of no session remembered.
    #[test]
    fn what_is_outside_every_session_is_told_nothing_on_any_doubt() {
        let (mut hosts, _) = store();
        let t = tag();
        let r = remembered_tag();
        for (answer, tag, remembered, ended) in [
            (Answer::Outside, None, None, false),
            (Answer::Outside, None, Some(&r), false),
            (Answer::Refused { why: "x".into() }, None, Some(&r), false),
            (Answer::Refused { why: "x".into() }, None, None, false),
            (Answer::Outside, Some(&t), Some(&r), false),
            (Answer::Outside, None, None, true),
            (Answer::Refused { why: "x".into() }, None, None, true),
        ] {
            let (reply, said) = signin_asked(&answer, tag, remembered, ended, 1000, 1, fp(1), None, &mut hosts, 100, SAY);
            assert!(said.is_none() && matches!(reply, Answer::Refused { .. }), "{answer:?} {tag:?} {remembered:?} {ended}");
        }
        assert!(hosts.hosts().is_empty());
    }

    /// Whatever shapes the second judging and the proxy's facts take, a
    /// sign-in is told exactly when the process was a session's by one of the
    /// three ways and in no other, and a flood of doubts is the flood rule.
    #[test]
    fn no_shape_of_doubt_is_told_outside_a_session_or_silenced_inside_one() {
        let (mut hosts, _) = store();
        let t = tag();
        let r = remembered_tag();
        let mut rng = 0x2545_f491_4f6c_dd1du64;
        let (mut told_n, mut lines) = (0u32, 0u32);
        for i in 0..6_000u32 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let answer = match rng % 3 {
                0 => bound(),
                1 => Answer::Refused { why: "x".into() },
                _ => Answer::Outside,
            };
            let tag = (rng >> 8).is_multiple_of(2);
            let remembered = (rng >> 9).is_multiple_of(2);
            let ended = (rng >> 10).is_multiple_of(4);
            let fingerprint = Some(policy::hosts::Fingerprint::of_digest(&{
                let mut d = [0u8; 32];
                d[..4].copy_from_slice(&i.to_le_bytes());
                d
            }));
            let live = tag && !ended;
            let eligible = (live && matches!(answer, Answer::Bound { .. } | Answer::Refused { .. })) || (ended && remembered);
            let (reply, said) = signin_asked(&answer, live.then_some(&t), remembered.then_some(&r), ended, 1000, i, fingerprint, None, &mut hosts, u64::from(i / 2) * 100, SAY);
            assert_eq!(reply == Answer::Recorded, eligible, "{answer:?} tag {tag} remembered {remembered} ended {ended}");
            match said {
                Some((Said::Tell(tell), _)) => {
                    assert!(eligible);
                    told_n += 1;
                    let unchecked = tell.doubt.is_some();
                    assert_eq!(unchecked, !(live && matches!(answer, Answer::Bound { .. })), "doubt is named exactly when the second judging did not bind it");
                }
                Some((Said::Summary(_), _)) => {
                    assert!(eligible);
                    lines += 1;
                }
                None => {}
            }
        }
        assert!(told_n > 0 && lines > 0);
        assert!(hosts.hosts().len() <= policy::hosts::MAX_RECORDS);
    }

    /// The sessions remembered are bounded, one to a name, the oldest
    /// forgotten.
    #[test]
    fn the_sessions_remembered_are_bounded_and_one_to_a_name() {
        let mut tags = SessionTags::default();
        for i in 0..(MAX_SESSION_TAGS as u32 + 40) {
            tags.note(&AgentTag { kind: AgentKind::Codex, session: format!("{i}.1"), root_token: crate::procs::token(i, 1), outer: None });
        }
        assert_eq!(tags.tags.len(), MAX_SESSION_TAGS);
        assert!(tags.get("39.1").is_none() && tags.get("40.1").is_some() && tags.get("295.1").is_some());
        tags.note(&AgentTag { kind: AgentKind::Codex, session: "295.1".into(), root_token: crate::procs::token(295, 1), outer: None });
        assert_eq!(tags.tags.len(), MAX_SESSION_TAGS, "a name already held is held once");
        tags.note(&AgentTag { kind: AgentKind::Codex, session: "299.1".into(), root_token: crate::procs::token(299, 1), outer: None });
        assert!(tags.get("40.1").is_none() && tags.get("41.1").is_some() && tags.get("299.1").is_some());
    }

    /// The bounds on what is read of a process's command line are these,
    /// pinned apart from the tests that use them.
    #[test]
    fn what_is_read_of_a_command_line_is_bounded_as_designed() {
        assert_eq!((MAX_ARGS, MAX_ARG, MAX_CMDLINE, MAX_SESSION_TAGS), (256, 1024, 64 * 1024, 256));
    }
}
