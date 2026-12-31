//! `guardd`'s answer to `guard-broker`'s one question: a token's session,
//! if it has one, and its code identity, read live, right now; given only
//! to `guard-broker` itself, known by its code identity, in no session,
//! on the pattern of the answer socket to Guard's SSH agent proxy
//! (`crate::agent_answer`).
//!
//! Lineage's own tracker keeps a session tag per process, never a code
//! identity (`crates/lineage/src/lib.rs`'s `Tracker::procs`, a
//! `HashMap<ProcessKey, Option<AgentTag>>`; `AgentTag` carries no code
//! identity field at all). The `signing_id`/`team_id` lineage's `Exec`,
//! `Running` and `Listener` carry are read only transiently, at a fork, a
//! seed or a listing, to match a root rule or to print a listener's own
//! code (`OwnCode`, an irreversible hash, never a string a later query
//! could read back); none of it is kept in a form a later ask by audit
//! token or process key could read. So this question answers from a live read
//! of the kernel instead, by the token's own pid, the same `sockets::holder`
//! and `csops`-backed facts the SSH agent proxy's own answer already reads for
//! its own asker and its peers (`crate::es::AgentFacts`), never from anything
//! lineage retains.
//!
//! Unlike the SSH agent proxy's answer, this question needs no socket
//! handle and holds nothing open: one request, one answer, over a
//! connection of its own.
//!
//! `guard-broker` also reports the helper requests it refused, which
//! `guardd` records under R-031 in the helper's session, as it records
//! the SSH agent proxy's refusals under R-007: only for a token it
//! answered in a session, remembered as `crate::agent_answer`'s `Asked`
//! remembers the proxy's peers.
//!
//! Bound at [`control::broker::SOCKET`] from `guardd`'s own start-up
//! (`crate::es`'s `broker_serve`/`BrokerFacts`), on the same lifecycle the
//! SSH agent proxy's own answer socket already has. `guard-broker` is its
//! one real caller.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};

use control::broker::{self as wire, AskerRefusal, IdentityRefusal, Membership};
use model::{AgentTag, ProcessInfo, ProcessKey, ProcessToken};
use policy::broker::Refusal;

/// The most tokens remembered as answered in a session, for their
/// refusals' records.
pub const MAX_ASKED: usize = 1024;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A token's code identity, read live, right now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeFacts {
    /// Its executable, as the kernel names the file; used only to
    /// recognise `guard-broker`'s own asker, never reported on the wire.
    pub path: String,
    pub signing_id: Option<String>,
    pub team_id: Option<String>,
    /// An Apple platform binary (`policy::Code::platform`'s own
    /// equivalent field), read live, by pid, the way
    /// `sockets::Holder::platform` already derives it from `cs_flags`
    /// (`cs_flags & CS_PLATFORM_BINARY`): unlike `crate::es::code_of`,
    /// which reads a field Endpoint Security itself reports at an exec,
    /// a message this live token-identity question never has at all. Kept as
    /// its own field regardless, because `policy::Identity::Platform`/`Team`
    /// match on it as a field of its own, not a bit inside the status word.
    pub platform: bool,
    /// The code directory hash (`policy::Code::cdhash`'s own
    /// equivalent field): the one identifier an ad hoc signed binary,
    /// such as Guard's own payload, cannot have forged to match another's.
    /// `None` where the kernel could not read it at all, kept structurally
    /// distinct from a genuinely read value (never folded into an all-zero
    /// default the way `cs_flags`, just below, folds "the kernel could not say"
    /// into 0): a real code directory hash is never all zero, so `not_broker`
    /// must be able to refuse an unread one outright, rather than risk it
    /// falling back to a value that happens to equal what it expects.
    pub cdhash: Option<[u8; 20]>,
    /// The kernel's code-signing status flags, as `kern/cs_blobs.h`
    /// defines them (`policy::CS_VALID`, `policy::CS_DEBUGGED`,
    /// `policy::CS_GET_TASK_ALLOW`); 0 where the kernel could not say,
    /// which reports as neither valid nor debugged rather than
    /// defaulting to trusted.
    pub cs_flags: u32,
    /// The key this code was actually read for: `sockets::holder`
    /// re-derives its own read from a bare pid, so a pid reused between
    /// the read and the decision could otherwise report a different
    /// process's identity under the original token. `not_broker` and
    /// `decide_identity` each compare this against the token they were
    /// asked about, refusing a mismatch rather than trusting the read
    /// blindly, the same defence `crate::es::AgentFacts` already holds
    /// a peer's descriptors to (checked by key, and by a re-check of
    /// `alive` straight after the pid-based read, not only before it).
    pub read_for: ProcessKey,
}

impl CodeFacts {
    /// The kernel counts its signature valid right now
    /// (`policy::CS_VALID`).
    fn valid(&self) -> bool {
        self.cs_flags & policy::CS_VALID != 0
    }

    /// Whether it is being debugged right now (`policy::CS_DEBUGGED`
    /// alone): the fourth fact, reported on its own, never
    /// folded into `valid`. Distinct from `trustworthy`, below, which
    /// also weighs `policy::CS_GET_TASK_ALLOW`, a capability rather than
    /// an active debugger, for the asker's own trust decision, not for
    /// what this answer reports of the token asked about.
    fn debugged(&self) -> bool {
        self.cs_flags & policy::CS_DEBUGGED != 0
    }

    /// Whether this code could be attached to and inspected by a
    /// debugger right now (`policy::CS_GET_TASK_ALLOW`), a lasting
    /// capability rather than an active debugger: a fact reported on its own,
    /// alongside `debugged`, never folded together, so that `policy::broker`,
    /// which only ever sees what this answer reports, can still apply
    /// `policy::Code::trustworthy`'s own full bar, which weighs both
    /// together, rather than being handed an already-narrowed fact it
    /// cannot widen back out.
    fn debuggable(&self) -> bool {
        self.cs_flags & policy::CS_GET_TASK_ALLOW != 0
    }

    /// Whether this code can be trusted as `guard-broker`'s own right
    /// now: validly signed, and not debugged nor capable of being, the
    /// same bar `policy::Code::trustworthy` already holds every
    /// credential's consumer to.
    pub(crate) fn trustworthy(&self) -> bool {
        self.valid() && self.cs_flags & (policy::CS_DEBUGGED | policy::CS_GET_TASK_ALLOW) == 0
    }
}

/// What `guardd` reads to answer `guard-broker`'s question.
pub trait Facts {
    /// Whether the pid runs the image `token` names, now.
    fn alive(&self, token: ProcessToken) -> bool;
    /// Where the image stands as to sessions, as lineage holds it, whether
    /// lineage recorded it and its session read together, so that an image
    /// lineage forgets between the two is never answered outside.
    fn session(&self, token: ProcessToken) -> Membership;
    /// The image's code identity, read live, right now; None if it
    /// cannot be read at all: the process has ended, or is not the image
    /// the token names any more.
    fn code(&self, token: ProcessToken) -> Option<CodeFacts>;
    /// The pid's own effective user id, read live, right now; None if it
    /// cannot be read. `guard-broker` is a root launchd daemon,
    /// so `not_broker` holds its asker to this,
    /// never to the token's own, once-read `users.euid` field alone: everything
    /// this answer trusts is read live, right now, the same stance `alive` and
    /// `code` already take.
    fn euid(&self, token: ProcessToken) -> Option<u32>;
    /// The pid's own real user id, read live, right now; None if it
    /// cannot be read. Read alongside `euid`: a root launchd daemon's real user
    /// id is root's too.
    fn ruid(&self, token: ProcessToken) -> Option<u32>;
    /// Whether `key`'s image was started with a `DYLD_` variable that can
    /// load other code into it (`lineage::LOADING_DYLD_VARIABLES`,
    /// `lineage::Tracker::started_with_dyld`'s own real equivalent,
    /// mirrored here by name and shape): false where not known. The real
    /// `Facts` reads this straight off lineage's own tracker
    /// (`crate::es::BrokerFacts::started_with_dyld`), the same precedent
    /// `AgentFacts::not_proxy` already follows for its own asker, wired into
    /// guardd's own real start-up (`crate::es`'s `broker_serve`).
    fn started_with_dyld(&self, key: ProcessKey) -> bool;
    /// `guard-broker`'s own code directory hash, as the installer reads it
    /// from the program it places: the one
    /// identifier an ad hoc signed binary, such as Guard's own payload,
    /// cannot have forged to match another's (seen with an ad hoc-resigned copy
    /// of `/usr/bin/git` claiming `com.apple.git`'s own signing identifier byte
    /// for byte). `not_broker` checks this, not
    /// `signing_id`/`team_id`/`platform`, because Guard's own payload is ad hoc
    /// signed (`packaging/make-payload.sh`'s `codesign --sign -`): an ad hoc
    /// signature carries no team ID (`TeamIdentifier=not set`) and its signing
    /// identifier is a plain string anyone can choose. Nor is `guard-broker` an
    /// Apple platform binary, so `policy::Identity::Platform` is not an option
    /// either. Not a compile-time constant, because an ad hoc build's own real
    /// cdhash is only known once packaging actually signs it: a real
    /// implementation reads it from wherever that signing step records
    /// it, rather than this trait assuming a fixed value that could
    /// only ever be wrong until a further code change updated it.
    fn expected_cdhash(&self) -> [u8; 20];
}

/// `guard-broker`, as the installer places it: the path `guardd`
/// recognises it by, on the pattern
/// of the SSH agent proxy's own `PROXY` (`crate::agent_answer::PROXY`).
pub const BROKER: &str = policy::tamper::BROKER_PROGRAM;

/// Whether `asker` may ask `guardd` this question: its code identity is
/// `guard-broker`'s own, trustworthy right now, running as root, and it
/// is in no session, a root daemon never started inside one. None if it
/// may.
pub fn not_broker(asker: ProcessToken, facts: &dyn Facts) -> Option<AskerRefusal> {
    let Some(code) = facts.code(asker) else {
        // Alive, and this read simply failed, is a different case
        // from the process having ended or changed entirely.
        return Some(if facts.alive(asker) { AskerRefusal::Unreadable } else { AskerRefusal::NotBroker });
    };
    if code.read_for != asker.key {
        // The read was of a different image under a reused pid, never trusted
        // as if it were still the one asked about.
        return Some(AskerRefusal::NotBroker);
    }
    // The data volume's own name for Guard's folder is taken too, as the
    // SSH agent proxy's own check already allows for
    // (`crate::es::AgentFacts::not_proxy`).
    let path = code.path.strip_prefix("/System/Volumes/Data").unwrap_or(&code.path);
    if path != BROKER || !code.valid() {
        return Some(AskerRefusal::NotBroker);
    }
    let Some(cdhash) = code.cdhash else {
        // Unread, never treated as if it matched by falling back to a default;
        // see `CodeFacts::cdhash`'s own doc comment.
        return Some(AskerRefusal::NotBroker);
    };
    if cdhash == [0; 20] || cdhash != facts.expected_cdhash() {
        // The one identifier an ad hoc signed forgery cannot share
        // with Guard's own code. A genuine code directory hash, ad hoc
        // included, is never all zero (`code.valid()` above already
        // refused unsigned code), so refusing a genuinely read zero
        // here too closes the one path a `Facts` implementation built
        // the obvious way could otherwise admit every asker by accident; see
        // `Facts::expected_cdhash`'s own doc comment.
        return Some(AskerRefusal::NotBroker);
    }
    if facts.euid(asker) != Some(0) || facts.ruid(asker) != Some(0) {
        // A root launchd daemon runs as root, not merely as whatever the token
        // happened to carry when it connected.
        return Some(AskerRefusal::NotBroker);
    }
    if !code.trustworthy() {
        return Some(AskerRefusal::Debugged);
    }
    match facts.session(asker) {
        Membership::Unknown => return Some(AskerRefusal::NotRecorded),
        Membership::In(_) => return Some(AskerRefusal::InSession),
        Membership::Outside => {}
    }
    if facts.started_with_dyld(asker.key) {
        // Code started with a variable that can load other code into it is not
        // trustworthy as guard-broker's own, the same bar
        // `crate::es::AgentFacts::not_proxy` already holds its own
        // asker to, checked last there too.
        return Some(AskerRefusal::NotBroker);
    }
    None
}

/// The answer to the question about `token`: where it stands as to
/// sessions, and its code identity, read live, right now. Never a
/// judgement on the facts it reports, which `policy::broker` weighs
/// instead. And, when answered in a session, the process as a record
/// names it, and its session, for [`Asked`] to keep.
pub fn decide_identity(token: ProcessToken, facts: &dyn Facts) -> (wire::Answer, Option<(ProcessInfo, AgentTag)>) {
    let refused = |why| (wire::Answer::Refused { why }, None);
    if !facts.alive(token) {
        return refused(IdentityRefusal::Gone);
    }
    let Some(code) = facts.code(token) else {
        // Alive, and this read simply failed, is a different case
        // from the process having ended or changed entirely.
        return refused(if facts.alive(token) { IdentityRefusal::Unreadable } else { IdentityRefusal::Gone });
    };
    if code.read_for != token.key {
        // The read was of a different image under a reused pid.
        return refused(IdentityRefusal::Gone);
    }
    if !facts.alive(token) {
        // Re-checked again straight after the pid-based code read,
        // the same two-sided defence `crate::es::AgentFacts::decide_peer`
        // already holds `alive` to, not only before the read.
        return refused(IdentityRefusal::Gone);
    }
    let session = facts.session(token);
    let kept = match &session {
        Membership::In(tag) => {
            let info = ProcessInfo { pid: token.key.pid, token, path: code.path.clone(), signing_id: code.signing_id.clone(), team_id: code.team_id.clone(), code: None };
            Some((info, tag.clone()))
        }
        Membership::Outside | Membership::Unknown => None,
    };
    let (valid_signature, debugged, debuggable) = (code.valid(), code.debugged(), code.debuggable());
    let answer = wire::Answer::Identity {
        session,
        signing_id: code.signing_id,
        team_id: code.team_id,
        platform: code.platform,
        // This answer only ever reports a fact, never decides on it, so
        // an unread cdhash falls back to the wire's existing all-zero
        // convention, the same convention `cs_flags` already holds to elsewhere
        // in `CodeFacts`, rather than `not_broker`'s own stricter, structurally
        // distinct `None` (see `CodeFacts::cdhash`'s own doc comment).
        cdhash: code.cdhash.unwrap_or([0; 20]),
        valid_signature,
        debugged,
        debuggable,
    };
    (answer, kept)
}

/// The tokens answered in a session, by process key, for their refusals'
/// records: at most [`MAX_ASKED`], the oldest forgotten first.
#[derive(Debug, Default)]
pub struct Asked {
    by_key: HashMap<ProcessKey, (ProcessInfo, AgentTag)>,
    order: VecDeque<ProcessKey>,
}

impl Asked {
    fn keep(&mut self, info: ProcessInfo, tag: AgentTag) {
        let key = info.token.key;
        if self.by_key.insert(key, (info, tag)).is_none() {
            self.order.push_back(key);
        }
        while self.order.len() > MAX_ASKED {
            if let Some(old) = self.order.pop_front() {
                self.by_key.remove(&old);
            }
        }
    }

    fn get(&self, key: ProcessKey) -> Option<(ProcessInfo, AgentTag)> {
        self.by_key.get(&key).cloned()
    }
}

/// A refusal to record: the helper, as it was answered in its session,
/// and the policy's kind of refusal; nothing else `guard-broker` sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub info: ProcessInfo,
    pub tag: AgentTag,
    pub reason: Refusal,
}

/// What an answer needs beside the facts.
pub struct Answerer<'a> {
    pub asked: &'a Mutex<Asked>,
    pub record: &'a (dyn Fn(Report) + Sync),
}

impl Answerer<'_> {
    /// The answer to one request from the process `asker` names: refused
    /// at once if `asker` is not `guard-broker` itself, in no session;
    /// otherwise the question it asks answered, or the refusal it reports
    /// recorded.
    pub fn answer(&self, asker: ProcessToken, ask: &wire::Ask, facts: &dyn Facts) -> wire::Answer {
        if let Some(why) = not_broker(asker, facts) {
            return wire::Answer::NotAllowed { why };
        }
        match ask {
            wire::Ask::Identity { token } => {
                let (answer, kept) = decide_identity(ProcessToken::from_fields(*token), facts);
                if let Some((info, tag)) = kept {
                    lock(self.asked).keep(info, tag);
                }
                answer
            }
            wire::Ask::Refused { token, reason } => {
                let Some((info, tag)) = lock(self.asked).get(ProcessToken::from_fields(*token).key) else {
                    return wire::Answer::NotRemembered {};
                };
                (self.record)(Report { info, tag, reason: *reason });
                wire::Answer::Recorded {}
            }
        }
    }
}

/// The socket itself: an accept loop and a thread for each connection
/// that is actually `guard-broker`'s own, its asker named and checked at
/// the accept, before any byte is read or any thread spawned, so that no
/// other process can hold a place or starve `guard-broker`'s requests (the same
/// defence the SSH agent proxy's own answer socket holds,
/// `crate::agent_answer::server`). At most [`server::MAX_OPEN`] connections
/// open at once; a connection's asker is named again once its request has been
/// read, so that a swap mid-read is not trusted either. No place is held open
/// past one request: the broker's own question carries no socket handle.
#[cfg(target_os = "macos")]
pub mod server {
    use std::io::{self, Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use control::broker::{self as wire, IdentityRefusal};

    use super::{Answerer, Facts};

    /// A request has this long, in all, to arrive and be answered.
    pub const REQUEST_TIME: Duration = Duration::from_secs(2);
    /// How often a wait looks at `stop`.
    pub const POLL: Duration = Duration::from_millis(500);
    /// Connections open on this socket at once. `guard-broker` answers a single
    /// root daemon, never an account with many sessions behind it the way the
    /// SSH agent proxy's own answer socket does (`crate::agent_answer::Open`,
    /// split per account), so one small, flat ceiling is enough: comfortably
    /// more than `guard-broker` ever needs open at once (it asks at most six
    /// questions at a time), and far below the ~256-descriptor soft limit,
    /// which 253 connections never closed would cross.
    pub const MAX_OPEN: usize = 8;

    fn readable(fd: std::os::fd::RawFd, timeout: Duration) -> bool {
        let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let ms = libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX);
        // SAFETY: one valid pollfd for the length of the call.
        unsafe { libc::poll(&mut p, 1, ms) > 0 }
    }

    /// One request line, within [`REQUEST_TIME`] however it trickles in.
    fn read_line(c: &mut std::os::unix::net::UnixStream) -> io::Result<String> {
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

    /// A place taken on [`MAX_OPEN`], given back however the connection
    /// that took it ends, so that every one of `serve_one`'s own early
    /// returns still frees it (mirroring `StopOnDrop` elsewhere in this
    /// crate's own tests: a guard that cannot be forgotten to run).
    struct Freed<'a>(&'a AtomicUsize);
    impl Drop for Freed<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// A place for one more connection, up to [`MAX_OPEN`]; false if none
    /// is left. `pub(super)` only so this module's own tests can pin its
    /// behaviour directly, without a live socket.
    pub(super) fn take(open: &AtomicUsize) -> bool {
        let mut n = open.load(Ordering::Relaxed);
        loop {
            if n >= MAX_OPEN {
                return false;
            }
            match open.compare_exchange_weak(n, n + 1, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(actual) => n = actual,
            }
        }
    }

    /// Serve `l` until `stop`. Each connection's asker is named at its
    /// accept, before any byte is read: with nothing sent yet, the token
    /// names the process that connected (`sockets::peer_token`).
    /// Anything that is not `guard-broker` itself is closed there,
    /// unread, holding no place and spawning no thread; likewise once every
    /// place is already held.
    pub fn run(l: &UnixListener, a: &Answerer<'_>, facts: &(dyn Facts + Sync), stop: &AtomicBool) {
        if l.set_nonblocking(true).is_err() {
            return;
        }
        let open = AtomicUsize::new(0);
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
                if super::not_broker(connector, facts).is_some() {
                    // Closed here, unread: dropping `c` closes it.
                    continue;
                }
                if !take(&open) {
                    // Every place is held; closed unread rather than
                    // queued, the same as a stranger is.
                    continue;
                }
                let open = &open;
                let started = std::thread::Builder::new().name("guardd-broker-client".into()).spawn_scoped(s, move || {
                    let _freed = Freed(open);
                    serve_one(c, connector, a, facts);
                });
                if started.is_err() {
                    // The closure above, `c` included, never ran: its
                    // place is given back here instead, and `c` is
                    // dropped, closing it, when the failed `Err` itself
                    // is dropped.
                    open.fetch_sub(1, Ordering::Relaxed);
                }
            }
        });
    }

    fn serve_one(mut c: std::os::unix::net::UnixStream, connector: model::ProcessToken, a: &Answerer<'_>, facts: &dyn Facts) {
        let _ = c.set_write_timeout(Some(REQUEST_TIME));
        let Ok(line) = read_line(&mut c) else { return };
        let Ok(asker) = sockets::peer_token(c.as_raw_fd()) else { return };
        if asker.key != connector.key {
            return;
        }
        let answer = match wire::parse_ask(&line) {
            Ok(ask) => a.answer(asker, &ask, facts),
            Err(_) => return,
        };
        // A genuine answer that will not fit this wire's own length limit (an
        // over-length signing identifier, among other things, pushes
        // `Answer::Identity` over it) must still get a real, honest answer,
        // never silence: silence here is indistinguishable from the broker
        // itself being unreachable. `Unrepresentable` carries no
        // variable-length field, so it fits by construction; the `expect` holds
        // for exactly that reason, never because of anything a caller sent.
        let s = wire::line(&answer).unwrap_or_else(|_| {
            wire::line(&wire::Answer::Refused { why: IdentityRefusal::Unrepresentable })
                .expect("a fixed refusal with no variable-length field always fits MAX_LINE")
        });
        let _ = c.write_all(s.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, AgentTag, ProcessKey, Users};
    use std::collections::{HashMap, HashSet};

    fn token(pid: u32, euid: u32) -> ProcessToken {
        ProcessToken { key: ProcessKey { pid, generation: 1 }, users: Users { auid: 501, euid, egid: 20, ruid: euid, rgid: 20, asid: 7 } }
    }

    /// Takes an explicit `kind` rather than defaulting to
    /// `AgentKind::ClaudeCode`, which would silently turn "install and build
    /// scripts get nothing" into "scripts are treated as agents" if copied
    /// uncritically.
    fn tag(kind: AgentKind, session: &str) -> AgentTag {
        AgentTag { session: session.into(), kind, root_token: token(800, 501), outer: None }
    }

    /// The cdhash every call site below gets unless it overrides it
    /// (via struct update syntax): deliberately not zero and not any
    /// other sentinel value used in these tests, so a test that means
    /// to prove a match is never satisfied by two sides that happen to
    /// agree only because both default to the same placeholder.
    const CDHASH: [u8; 20] = [7; 20];

    fn code(pid: u32, path: &str, signing_id: Option<&str>, team_id: Option<&str>, cs_flags: u32) -> CodeFacts {
        CodeFacts {
            path: path.into(),
            signing_id: signing_id.map(str::to_owned),
            team_id: team_id.map(str::to_owned),
            platform: false,
            cdhash: Some(CDHASH),
            cs_flags,
            read_for: ProcessKey { pid, generation: 1 },
        }
    }

    const BROKER_PID: u32 = 600;

    /// Stand-in facts: pid `BROKER_PID` is `guard-broker`'s own code,
    /// validly signed, not debugged, running as root, outside every
    /// session; pids alive, recorded, in sessions and with code as set.
    /// `euid`/`ruid` default to whatever the asked-about token itself
    /// carries, unless overridden, since every existing test already
    /// builds its tokens with the right value for its own case; a
    /// per-pid override lets a test disagree with the token on purpose.
    #[derive(Default)]
    struct Stand {
        alive: HashSet<u32>,
        recorded: HashSet<u32>,
        sessions: HashMap<u32, AgentTag>,
        codes: HashMap<u32, CodeFacts>,
        euid_override: HashMap<u32, Option<u32>>,
        ruid_override: HashMap<u32, Option<u32>>,
        dyld: HashSet<u32>,
        /// `Facts::expected_cdhash`'s own answer: defaults to zero via
        /// `#[derive(Default)]`, same as an unset `[u8; 20]` field
        /// would anywhere else, but `stand()` always sets it to
        /// [`CDHASH`] explicitly, the same non-zero value `code`'s own
        /// default cdhash uses, so a test that wants a mismatch has to
        /// ask for one on purpose rather than get one for free.
        expected_cdhash: [u8; 20],
    }

    impl Facts for Stand {
        fn alive(&self, t: ProcessToken) -> bool {
            self.alive.contains(&t.key.pid)
        }
        fn session(&self, t: ProcessToken) -> Membership {
            if !self.recorded.contains(&t.key.pid) {
                return Membership::Unknown;
            }
            self.sessions.get(&t.key.pid).cloned().map_or(Membership::Outside, Membership::In)
        }
        fn code(&self, t: ProcessToken) -> Option<CodeFacts> {
            self.codes.get(&t.key.pid).cloned()
        }
        fn euid(&self, t: ProcessToken) -> Option<u32> {
            self.euid_override.get(&t.key.pid).copied().unwrap_or(Some(t.users.euid))
        }
        fn ruid(&self, t: ProcessToken) -> Option<u32> {
            self.ruid_override.get(&t.key.pid).copied().unwrap_or(Some(t.users.ruid))
        }
        fn started_with_dyld(&self, k: ProcessKey) -> bool {
            self.dyld.contains(&k.pid)
        }
        fn expected_cdhash(&self) -> [u8; 20] {
            self.expected_cdhash
        }
    }

    fn stand() -> Stand {
        let mut s = Stand { expected_cdhash: CDHASH, ..Stand::default() };
        for pid in [BROKER_PID, 700, 812] {
            s.alive.insert(pid);
            s.recorded.insert(pid);
        }
        s.codes.insert(BROKER_PID, code(BROKER_PID, BROKER, Some("local.guard.guard-broker"), Some("ABCDE12345"), policy::CS_VALID));
        s.codes.insert(700, code(700, "/usr/local/bin/aws", Some("7d7ae5-aws"), Some("94KV3E626L"), policy::CS_VALID));
        s.codes.insert(812, code(812, "/usr/bin/git", Some("com.apple.git"), None, policy::CS_VALID));
        s.sessions.insert(812, tag(AgentKind::ClaudeCode, "812.3"));
        s
    }

    /// `guard-broker`'s own asker, trustworthy and in no session, may
    /// ask.
    #[test]
    fn guard_broker_outside_every_session_may_ask() {
        let s = stand();
        assert_eq!(not_broker(token(BROKER_PID, 0), &s), None);
    }

    /// A different code identity, no valid signature, the wrong path, or
    /// one the kernel could not read at all is refused as not
    /// `guard-broker`'s own.
    #[test]
    fn a_different_code_is_refused_as_not_broker() {
        let mut s = stand();
        assert_eq!(not_broker(token(700, 501), &s), Some(AskerRefusal::NotBroker), "a different program");
        s.codes.insert(BROKER_PID, code(BROKER_PID, BROKER, Some("local.guard.guard-broker"), Some("ABCDE12345"), 0));
        assert_eq!(not_broker(token(BROKER_PID, 0), &s), Some(AskerRefusal::NotBroker), "no valid signature");
        s.codes.insert(BROKER_PID, code(BROKER_PID, "/tmp/guard-broker", Some("local.guard.guard-broker"), Some("ABCDE12345"), policy::CS_VALID));
        assert_eq!(not_broker(token(BROKER_PID, 0), &s), Some(AskerRefusal::NotBroker), "not Guard's own path");
        s.codes.insert(
            BROKER_PID,
            code(BROKER_PID, &format!("/System/Volumes/Data{BROKER}"), Some("local.guard.guard-broker"), Some("ABCDE12345"), policy::CS_VALID),
        );
        assert_eq!(not_broker(token(BROKER_PID, 0), &s), None, "the data volume's own name for Guard's folder");
    }

    /// `guard-broker`'s own path, signing identifier, team ID and a
    /// valid signature are not enough on their own; a different code
    /// directory hash is still refused as not `guard-broker`'s own,
    /// since that is the one identifier an ad hoc signed forgery of the
    /// same strings cannot share.
    #[test]
    fn a_different_cdhash_with_every_other_field_matching_is_still_refused() {
        let mut s = stand();
        s.codes.insert(
            BROKER_PID,
            CodeFacts { cdhash: Some([9; 20]), ..code(BROKER_PID, BROKER, Some("local.guard.guard-broker"), Some("ABCDE12345"), policy::CS_VALID) },
        );
        assert_eq!(not_broker(token(BROKER_PID, 0), &s), Some(AskerRefusal::NotBroker));
    }

    /// A cdhash the kernel could not read at all is refused outright, never
    /// treated as if it matched by falling back to a default, even though every
    /// other field of `guard-broker`'s own code matches.
    #[test]
    fn an_unread_cdhash_is_refused_even_with_every_other_field_matching() {
        let mut s = stand();
        s.codes.insert(
            BROKER_PID,
            CodeFacts { cdhash: None, ..code(BROKER_PID, BROKER, Some("local.guard.guard-broker"), Some("ABCDE12345"), policy::CS_VALID) },
        );
        assert_eq!(not_broker(token(BROKER_PID, 0), &s), Some(AskerRefusal::NotBroker));
    }

    /// A cdhash genuinely read as all zero is refused too, the exact value a
    /// naive `Facts` implementation would default an unread cdhash to, which
    /// would otherwise equal a placeholder expected value baked in the same way
    /// and admit every asker by accident.
    #[test]
    fn a_cdhash_read_as_all_zero_is_refused_even_with_every_other_field_matching() {
        let mut s = stand();
        s.codes.insert(
            BROKER_PID,
            CodeFacts { cdhash: Some([0; 20]), ..code(BROKER_PID, BROKER, Some("local.guard.guard-broker"), Some("ABCDE12345"), policy::CS_VALID) },
        );
        assert_eq!(not_broker(token(BROKER_PID, 0), &s), Some(AskerRefusal::NotBroker));
    }

    /// A cdhash that genuinely matches `Facts::expected_cdhash` is admitted,
    /// the positive case the two refusals above are proven against: `stand()`
    /// itself already relies on this (every other admission test in this file
    /// is this same case with one further thing also wrong), named here once on
    /// its own so the match itself is not left merely implicit.
    #[test]
    fn a_cdhash_matching_the_expected_value_exactly_is_admitted() {
        let s = stand();
        assert_eq!(not_broker(token(BROKER_PID, 0), &s), None);
    }

    /// Alive, and the same image the token names, but the code read
    /// itself simply failed, refuses distinctly from a confirmed
    /// different program or a process that has ended outright.
    #[test]
    fn an_asker_whose_code_read_failed_while_still_alive_is_refused_distinctly() {
        let mut s = stand();
        s.codes.remove(&BROKER_PID);
        assert_eq!(not_broker(token(BROKER_PID, 0), &s), Some(AskerRefusal::Unreadable), "alive, read failed");
        s.alive.remove(&BROKER_PID);
        assert_eq!(not_broker(token(BROKER_PID, 0), &s), Some(AskerRefusal::NotBroker), "not alive either: a plain refusal, not Unreadable");
    }

    /// The code actually read was for a different key than the one
    /// asked about, a pid reused under the same token; never trusted as
    /// if it were still the one asked about.
    #[test]
    fn an_asker_whose_code_was_read_for_a_different_key_is_refused() {
        let mut s = stand();
        s.codes.insert(
            BROKER_PID,
            CodeFacts { read_for: ProcessKey { pid: BROKER_PID, generation: 2 }, ..code(BROKER_PID, BROKER, Some("local.guard.guard-broker"), Some("ABCDE12345"), policy::CS_VALID) },
        );
        assert_eq!(not_broker(token(BROKER_PID, 0), &s), Some(AskerRefusal::NotBroker));
    }

    /// `guard-broker` is a root launchd daemon; anything not running as root,
    /// by its live-read effective user id, by its real one, or by either being
    /// unreadable, is refused as not it.
    #[test]
    fn an_asker_not_running_as_root_is_refused() {
        let mut s = stand();
        s.euid_override.insert(BROKER_PID, Some(501));
        assert_eq!(not_broker(token(BROKER_PID, 0), &s), Some(AskerRefusal::NotBroker), "effective user id not root's, live");
        s.euid_override.insert(BROKER_PID, None);
        assert_eq!(not_broker(token(BROKER_PID, 0), &s), Some(AskerRefusal::NotBroker), "effective user id could not be read");
        let mut s = stand();
        s.ruid_override.insert(BROKER_PID, Some(501));
        assert_eq!(not_broker(token(BROKER_PID, 0), &s), Some(AskerRefusal::NotBroker), "real user id not root's");
    }

    /// Code started with a variable that can load other code into
    /// it is not trustworthy as `guard-broker`'s own.
    #[test]
    fn an_asker_started_with_a_loading_dyld_variable_is_refused() {
        let mut s = stand();
        s.dyld.insert(BROKER_PID);
        assert_eq!(not_broker(token(BROKER_PID, 0), &s), Some(AskerRefusal::NotBroker));
    }

    /// `guard-broker`'s own code, valid, but under a debugger or capable
    /// of being one, is refused distinctly from a different code
    /// entirely, so the two are never confused.
    #[test]
    fn guard_brokers_own_code_under_a_debugger_is_refused() {
        let mut s = stand();
        for flags in [policy::CS_VALID | policy::CS_DEBUGGED, policy::CS_VALID | policy::CS_GET_TASK_ALLOW] {
            s.codes.insert(BROKER_PID, code(BROKER_PID, BROKER, Some("local.guard.guard-broker"), Some("ABCDE12345"), flags));
            assert_eq!(not_broker(token(BROKER_PID, 0), &s), Some(AskerRefusal::Debugged), "{flags:#x}");
        }
    }

    /// A caller guardd has not seen start cannot be told apart from one
    /// in a session, so is refused on the same footing, never assumed
    /// outside every session by default.
    #[test]
    fn an_asker_not_recorded_is_refused() {
        let mut s = stand();
        s.recorded.remove(&BROKER_PID);
        assert_eq!(not_broker(token(BROKER_PID, 0), &s), Some(AskerRefusal::NotRecorded));
    }

    /// `guard-broker`'s own code, in a session, is refused even though
    /// its code identity matches: the "no session" half of the check is
    /// its own, not implied by the code identity half.
    #[test]
    fn an_asker_in_a_session_is_refused_even_with_the_right_code() {
        let mut s = stand();
        s.sessions.insert(BROKER_PID, tag(AgentKind::ClaudeCode, "1.1"));
        assert_eq!(not_broker(token(BROKER_PID, 0), &s), Some(AskerRefusal::InSession));
    }

    /// A token this module can fully identify: its session, and every
    /// code identity field, reported, valid and not debugged.
    #[test]
    fn a_fully_identified_token_is_answered_in_full() {
        let s = stand();
        assert_eq!(
            decide_identity(token(812, 501), &s).0,
            wire::Answer::Identity {
                session: Membership::In(tag(AgentKind::ClaudeCode, "812.3")),
                signing_id: Some("com.apple.git".into()),
                team_id: None,
                platform: false,
                cdhash: CDHASH,
                valid_signature: true,
                debugged: false,
                debuggable: false,
            }
        );
    }

    /// A script's own session tag, not an agent's, survives through
    /// to the answer as a full `AgentTag`, its `kind` distinct from an
    /// agent's: `policy::broker::decide`'s own `Asker::Session` needs
    /// the tag's `kind` to tell a script's session from an agent's at
    /// all, which a bare session id string could never carry.
    #[test]
    fn a_scripts_own_session_kind_survives_distinctly_from_an_agents() {
        let mut s = stand();
        s.sessions.insert(700, tag(AgentKind::InstallScript, "700.1"));
        let script = decide_identity(token(700, 501), &s).0;
        let agent = decide_identity(token(812, 501), &s).0;
        let (wire::Answer::Identity { session: Membership::In(script_tag), .. }, wire::Answer::Identity { session: Membership::In(agent_tag), .. }) = (&script, &agent) else {
            panic!("expected both to be identified sessions: {script:?}, {agent:?}");
        };
        assert_eq!(script_tag.kind, AgentKind::InstallScript);
        assert_eq!(agent_tag.kind, AgentKind::ClaudeCode);
        assert_ne!(script_tag.kind, agent_tag.kind);
    }

    /// A token outside every session, the developer's own terminal among
    /// them, is answered with no session, not refused: "no session" is
    /// an answer, never a refusal.
    #[test]
    fn a_token_outside_every_session_is_answered_not_refused() {
        let s = stand();
        assert_eq!(
            decide_identity(token(700, 501), &s).0,
            wire::Answer::Identity {
                session: Membership::Outside,
                signing_id: Some("7d7ae5-aws".into()),
                team_id: Some("94KV3E626L".into()),
                platform: false,
                cdhash: CDHASH,
                valid_signature: true,
                debugged: false,
                debuggable: false,
            }
        );
    }

    /// A recorded process in no session answers outside, a session's member its
    /// session, and a key lineage never recorded unknown, which is never
    /// outside: a session guardd lost track of is never given the developer's
    /// own answer.
    #[test]
    fn outside_a_session_and_unknown_are_answered_apart() {
        let session_of = |a: wire::Answer| match a {
            wire::Answer::Identity { session, .. } => session,
            other => panic!("not an identity: {other:?}"),
        };
        let mut s = stand();
        s.recorded.remove(&812);
        s.sessions.remove(&812);
        assert_eq!(session_of(decide_identity(token(700, 501), &s).0), Membership::Outside);
        s.sessions.insert(700, tag(AgentKind::ClaudeCode, "700.1"));
        assert_eq!(session_of(decide_identity(token(700, 501), &s).0), Membership::In(tag(AgentKind::ClaudeCode, "700.1")));
        assert_eq!(session_of(decide_identity(token(812, 501), &s).0), Membership::Unknown);
    }

    /// A token that cannot be read at all, whether because its process
    /// has ended or the kernel cannot say while it is still alive, is
    /// refused with its own distinct reason, never confused with
    /// "identified but has no session" (and never confused with each other
    /// either: see the two dedicated tests below for that distinction
    /// specifically).
    #[test]
    fn a_token_that_cannot_be_read_at_all_is_refused() {
        let mut s = stand();
        assert_eq!(decide_identity(token(999, 501), &s).0, wire::Answer::Refused { why: IdentityRefusal::Gone }, "never alive");
        s.codes.remove(&812);
        assert_eq!(decide_identity(token(812, 501), &s).0, wire::Answer::Refused { why: IdentityRefusal::Unreadable }, "alive, but the read itself failed");
    }

    /// Alive, and the same image, but the code read itself failed,
    /// is `Unreadable`; truly gone, or a different image under a reused
    /// pid, is `Gone`: pinned here distinctly, not only by the incidental
    /// overlap (a "not alive" stand-in that also happened to be "not
    /// recorded").
    #[test]
    fn unreadable_and_gone_are_refused_distinctly() {
        let mut s = stand();
        s.codes.remove(&812);
        assert_eq!(decide_identity(token(812, 501), &s).0, wire::Answer::Refused { why: IdentityRefusal::Unreadable }, "alive, read failed");
        s.alive.remove(&812);
        assert_eq!(decide_identity(token(812, 501), &s).0, wire::Answer::Refused { why: IdentityRefusal::Gone }, "not alive either");
    }

    /// The code actually read was for a different key than the one
    /// asked about; refused as `Gone`, never trusted as if it were still
    /// the image the token names.
    #[test]
    fn a_token_whose_code_was_read_for_a_different_key_is_refused_as_gone() {
        let mut s = stand();
        s.codes.insert(812, CodeFacts { read_for: ProcessKey { pid: 812, generation: 2 }, ..code(812, "/usr/bin/git", Some("com.apple.git"), None, policy::CS_VALID) });
        assert_eq!(decide_identity(token(812, 501), &s).0, wire::Answer::Refused { why: IdentityRefusal::Gone });
    }

    /// A stand-in whose `alive` answer is tied to whether `code` has been read
    /// yet, rather than fixed throughout one decision, so each of
    /// `decide_identity`'s own two `alive` checks can be pinned apart from the
    /// other: a fixed answer cannot, since removing either check then leaves
    /// the other to see the same fixed value and refuse `Gone` all the same
    /// (with a constant `alive` the first check always fires first and the
    /// second is never actually exercised at all).
    struct AliveTiedToCodeRead {
        code: CodeFacts,
        /// Set the moment `code` is first read.
        code_read: std::cell::Cell<bool>,
        /// Which of the two checks this isolates: true ties `alive` to
        /// `code_read` directly (false until read, true after), which
        /// only lets the *first* check, before anything is read, ever
        /// see false; false inverts it (true until read, false after),
        /// which only lets the *second*, post-read check ever see
        /// false.
        isolates_first_check: bool,
    }

    impl Facts for AliveTiedToCodeRead {
        fn alive(&self, _: ProcessToken) -> bool {
            self.code_read.get() == self.isolates_first_check
        }
        fn session(&self, _: ProcessToken) -> Membership {
            Membership::Outside
        }
        fn code(&self, _: ProcessToken) -> Option<CodeFacts> {
            self.code_read.set(true);
            Some(self.code.clone())
        }
        fn euid(&self, _: ProcessToken) -> Option<u32> {
            None
        }
        fn ruid(&self, _: ProcessToken) -> Option<u32> {
            None
        }
        fn started_with_dyld(&self, _: ProcessKey) -> bool {
            false
        }
        fn expected_cdhash(&self) -> [u8; 20] {
            CDHASH
        }
    }

    /// The very first `alive` check in `decide_identity`, before anything else
    /// is even read, is responsible for `Gone` on its own: `code` is proven
    /// never to have been read at all once the answer comes back, which only
    /// the first check, textually before any read, could have produced; the
    /// second, post-read check could not have, since reaching it requires
    /// `code` to have been read first.
    #[test]
    fn decide_identitys_first_alive_check_alone_is_responsible_for_gone() {
        let f = AliveTiedToCodeRead {
            code: code(812, "/usr/bin/git", Some("com.apple.git"), None, policy::CS_VALID),
            code_read: std::cell::Cell::new(false),
            isolates_first_check: true,
        };
        assert_eq!(decide_identity(token(812, 501), &f).0, wire::Answer::Refused { why: IdentityRefusal::Gone });
        assert!(!f.code_read.get(), "refused before `code` was ever read: the first check alone, never the second");
    }

    /// The second, post-read `alive` check is responsible for `Gone` on its
    /// own, the first having already passed (otherwise `code` would never be
    /// read at all) by the time it fires.
    #[test]
    fn decide_identitys_second_alive_check_alone_is_responsible_for_gone() {
        let f = AliveTiedToCodeRead {
            code: code(812, "/usr/bin/git", Some("com.apple.git"), None, policy::CS_VALID),
            code_read: std::cell::Cell::new(false),
            isolates_first_check: false,
        };
        assert_eq!(decide_identity(token(812, 501), &f).0, wire::Answer::Refused { why: IdentityRefusal::Gone });
        assert!(f.code_read.get(), "refused only after `code` was read: the second check alone, never the first");
    }

    /// Each code identity fact is reported on its own, independently: a
    /// valid signature while being debugged is reported as both, not
    /// folded into one or hidden by the other, since judging that
    /// combination is policy's job, not this one's. `debugged` (`CS_DEBUGGED`)
    /// and `debuggable` (`CS_GET_TASK_ALLOW`) are each their own fact too, one
    /// set without the other in both directions.
    #[test]
    fn each_code_identity_fact_is_reported_independently() {
        let mut s = stand();
        s.codes.insert(812, code(812, "/usr/bin/git", None, None, 0));
        assert_eq!(
            decide_identity(token(812, 501), &s).0,
            wire::Answer::Identity {
                session: Membership::In(tag(AgentKind::ClaudeCode, "812.3")),
                signing_id: None,
                team_id: None,
                platform: false,
                cdhash: CDHASH,
                valid_signature: false,
                debugged: false,
                debuggable: false,
            },
            "no signing id, no team, not valid, neither debugged nor debuggable"
        );
        s.codes.insert(812, code(812, "/usr/bin/git", Some("com.apple.git"), None, policy::CS_VALID | policy::CS_DEBUGGED));
        assert_eq!(
            decide_identity(token(812, 501), &s).0,
            wire::Answer::Identity {
                session: Membership::In(tag(AgentKind::ClaudeCode, "812.3")),
                signing_id: Some("com.apple.git".into()),
                team_id: None,
                platform: false,
                cdhash: CDHASH,
                valid_signature: true,
                debugged: true,
                debuggable: false,
            },
            "debugged (CS_DEBUGGED) but not debuggable (CS_GET_TASK_ALLOW): the case that must not be hidden by this answer's own shape"
        );
        s.codes.insert(812, code(812, "/usr/bin/git", Some("com.apple.git"), Some("ABCDE12345"), policy::CS_GET_TASK_ALLOW));
        assert_eq!(
            decide_identity(token(812, 501), &s).0,
            wire::Answer::Identity {
                session: Membership::In(tag(AgentKind::ClaudeCode, "812.3")),
                signing_id: Some("com.apple.git".into()),
                team_id: Some("ABCDE12345".into()),
                platform: false,
                cdhash: CDHASH,
                valid_signature: false,
                debugged: false,
                debuggable: true,
            },
            "debuggable (CS_GET_TASK_ALLOW) but not debugged: neither an invalid signature nor an active debugger, by this answer's own, literal reading of the design's five facts"
        );
    }

    /// `answer` ties the two checks together: refused at once for an
    /// asker that is not `guard-broker`, answered in full for one that
    /// is.
    #[test]
    fn answer_refuses_a_stranger_and_answers_broker() {
        let s = stand();
        let asked = Mutex::new(Asked::default());
        let a = quiet(&asked);
        assert_eq!(
            a.answer(token(700, 501), &wire::Ask::Identity { token: token(812, 501).fields() }, &s),
            wire::Answer::NotAllowed { why: AskerRefusal::NotBroker }
        );
        assert_eq!(
            a.answer(token(BROKER_PID, 0), &wire::Ask::Identity { token: token(812, 501).fields() }, &s),
            wire::Answer::Identity {
                session: Membership::In(tag(AgentKind::ClaudeCode, "812.3")),
                signing_id: Some("com.apple.git".into()),
                team_id: None,
                platform: false,
                cdhash: CDHASH,
                valid_signature: true,
                debugged: false,
                debuggable: false,
            }
        );
    }

    fn ignore(_: Report) {}

    fn quiet(asked: &Mutex<Asked>) -> Answerer<'_> {
        Answerer { asked, record: &ignore }
    }

    fn identity(t: ProcessToken) -> wire::Ask {
        wire::Ask::Identity { token: t.fields() }
    }

    fn refused(t: ProcessToken, reason: Refusal) -> wire::Ask {
        wire::Ask::Refused { token: t.fields(), reason }
    }

    /// Only `guard-broker` itself may report a refusal: a stranger, or
    /// `guard-broker`'s own code under a debugger, is refused as an asker
    /// and nothing is recorded, even for a token answered in a session.
    #[test]
    fn a_non_admitted_asker_cannot_report() {
        let mut s = stand();
        let asked = Mutex::new(Asked::default());
        let records: Mutex<Vec<Report>> = Mutex::default();
        let record = |r: Report| records.lock().unwrap().push(r);
        let a = Answerer { asked: &asked, record: &record };
        assert!(matches!(a.answer(token(BROKER_PID, 0), &identity(token(812, 501)), &s), wire::Answer::Identity { session: Membership::In(_), .. }));
        assert_eq!(a.answer(token(700, 501), &refused(token(812, 501), Refusal::NoGrant), &s), wire::Answer::NotAllowed { why: AskerRefusal::NotBroker });
        s.codes.insert(BROKER_PID, code(BROKER_PID, BROKER, Some("local.guard.guard-broker"), Some("ABCDE12345"), policy::CS_VALID | policy::CS_DEBUGGED));
        assert_eq!(a.answer(token(BROKER_PID, 0), &refused(token(812, 501), Refusal::NoGrant), &s), wire::Answer::NotAllowed { why: AskerRefusal::Debugged });
        assert!(records.lock().unwrap().is_empty());
    }

    /// A report for a token never answered in a session records nothing
    /// and is answered so: one never asked about, one answered outside
    /// every session, and one answered unknown.
    #[test]
    fn a_report_for_an_unremembered_token_records_nothing() {
        let mut s = stand();
        s.alive.insert(813);
        s.codes.insert(813, code(813, "/usr/bin/git", Some("com.apple.git"), None, policy::CS_VALID));
        let asked = Mutex::new(Asked::default());
        let records: Mutex<Vec<Report>> = Mutex::default();
        let record = |r: Report| records.lock().unwrap().push(r);
        let a = Answerer { asked: &asked, record: &record };
        let broker = token(BROKER_PID, 0);
        assert_eq!(a.answer(broker, &refused(token(812, 501), Refusal::NoGrant), &s), wire::Answer::NotRemembered {}, "never asked about");
        assert!(matches!(a.answer(broker, &identity(token(700, 501)), &s), wire::Answer::Identity { session: Membership::Outside, .. }));
        assert_eq!(a.answer(broker, &refused(token(700, 501), Refusal::NoGrant), &s), wire::Answer::NotRemembered {}, "answered outside");
        assert!(matches!(a.answer(broker, &identity(token(813, 501)), &s), wire::Answer::Identity { session: Membership::Unknown, .. }));
        assert_eq!(a.answer(broker, &refused(token(813, 501), Refusal::NotEligible), &s), wire::Answer::NotRemembered {}, "answered unknown");
        assert!(records.lock().unwrap().is_empty());
    }

    /// A token answered in a session, then reported, is recorded once,
    /// as the process and session `guardd` itself answered, with the
    /// policy's kind of refusal. Nothing else from the report reaches the
    /// record or the answer: its token is a key to look up and no more,
    /// so other users written into it are not the record's.
    #[test]
    fn a_remembered_tokens_report_is_recorded_once_and_echoes_nothing() {
        let s = stand();
        let asked = Mutex::new(Asked::default());
        let records: Mutex<Vec<Report>> = Mutex::default();
        let record = |r: Report| records.lock().unwrap().push(r);
        let a = Answerer { asked: &asked, record: &record };
        let (broker, helper) = (token(BROKER_PID, 0), token(812, 501));
        assert!(matches!(a.answer(broker, &identity(helper), &s), wire::Answer::Identity { session: Membership::In(_), .. }));
        let forged = ProcessToken { users: Users { auid: 0, euid: 0, egid: 0, ruid: 0, rgid: 0, asid: 99 }, ..helper };
        assert_eq!(a.answer(broker, &refused(forged, Refusal::NoGrant), &s), wire::Answer::Recorded {});
        let r = records.lock().unwrap();
        assert_eq!(
            r.as_slice(),
            [Report {
                info: ProcessInfo { pid: 812, token: helper, path: "/usr/bin/git".into(), signing_id: Some("com.apple.git".into()), team_id: None, code: None },
                tag: tag(AgentKind::ClaudeCode, "812.3"),
                reason: Refusal::NoGrant,
            }]
        );
    }

    /// The memory holds at most `MAX_ASKED` tokens, the oldest forgotten
    /// first: its report is no longer recorded, the newest's still is.
    #[test]
    fn the_remembered_tokens_are_bounded() {
        let mut s = stand();
        let first = 10_000;
        let pids: Vec<u32> = (first..first + MAX_ASKED as u32 + 1).collect();
        for &pid in &pids {
            s.alive.insert(pid);
            s.recorded.insert(pid);
            s.codes.insert(pid, code(pid, "/usr/bin/git", Some("com.apple.git"), None, policy::CS_VALID));
            s.sessions.insert(pid, tag(AgentKind::ClaudeCode, "812.3"));
        }
        let asked = Mutex::new(Asked::default());
        let records: Mutex<Vec<Report>> = Mutex::default();
        let record = |r: Report| records.lock().unwrap().push(r);
        let a = Answerer { asked: &asked, record: &record };
        let broker = token(BROKER_PID, 0);
        for &pid in &pids {
            a.answer(broker, &identity(token(pid, 501)), &s);
        }
        let kept = asked.lock().unwrap();
        assert_eq!((kept.by_key.len(), kept.order.len()), (MAX_ASKED, MAX_ASKED));
        drop(kept);
        assert_eq!(a.answer(broker, &refused(token(first, 501), Refusal::NoGrant), &s), wire::Answer::NotRemembered {}, "the oldest, forgotten");
        assert_eq!(a.answer(broker, &refused(token(first + 1, 501), Refusal::NoGrant), &s), wire::Answer::Recorded {}, "the next, kept");
        assert_eq!(a.answer(broker, &refused(token(*pids.last().unwrap(), 501), Refusal::NoGrant), &s), wire::Answer::Recorded {});
        assert_eq!(records.lock().unwrap().len(), 2);
    }

    /// The socket end to end, this test process standing for
    /// `guard-broker`: a question asked and answered over a real
    /// connection, with the test process's own audit token named at the
    /// accept and again once the request is read. The real connection's
    /// own effective and real user ids, and the real code's own key
    /// (`sockets::pid_token`'s generation, not the synthetic `1` every
    /// other stand-in token in this file uses), are read live and then
    /// overridden in the stand-in facts to stand in for root and for
    /// `guard-broker`'s own code, since this test process itself runs as
    /// neither.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_socket_answers_a_real_connection() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        let me = std::process::id();
        let me_key = sockets::pid_token(me as i32).expect("this process's own token").key;
        let mut s = stand();
        s.alive.insert(me);
        s.recorded.insert(me);
        s.codes.insert(me, CodeFacts { read_for: me_key, ..code(me, BROKER, Some("local.guard.guard-broker"), Some("ABCDE12345"), policy::CS_VALID) });
        s.euid_override.insert(me, Some(0));
        s.ruid_override.insert(me, Some(0));
        let dir = std::path::PathBuf::from(format!("/tmp/gba-{me}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("a");
        let l = UnixListener::bind(&path).unwrap();
        let stop = AtomicBool::new(false);
        let remembered = Mutex::new(Asked::default());
        let asked = token(812, 501);
        std::thread::scope(|scope| {
            let served = scope.spawn(|| server::run(&l, &quiet(&remembered), &s, &stop));
            // Stops the server however this test ends, so a panic
            // before `stop` is otherwise set below does not hang this
            // scope's own implicit join waiting for a server thread
            // that would otherwise run on regardless (this crate's own
            // `agent_answer`'s precedent).
            struct StopOnDrop<'a>(&'a AtomicBool);
            impl Drop for StopOnDrop<'_> {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Relaxed);
                }
            }
            let _stopper = StopOnDrop(&stop);
            let mut c = std::os::unix::net::UnixStream::connect(&path).unwrap();
            c.write_all(wire::line(&wire::Ask::Identity { token: asked.fields() }).unwrap().as_bytes()).unwrap();
            let mut line = Vec::new();
            let mut b = [0u8; 1];
            while c.read(&mut b).unwrap() == 1 && b[0] != b'\n' {
                line.push(b[0]);
            }
            let answer = wire::parse_answer(&String::from_utf8(line).unwrap()).unwrap();
            assert_eq!(
                answer,
                wire::Answer::Identity {
                    session: Membership::In(tag(AgentKind::ClaudeCode, "812.3")),
                    signing_id: Some("com.apple.git".into()),
                    team_id: None,
                    platform: false,
                    cdhash: CDHASH,
                    valid_signature: true,
                    debugged: false,
                    debuggable: false,
                }
            );
            drop(c);
            stop.store(true, Ordering::Relaxed);
            served.join().unwrap();
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A session asked about whose own facts cannot be written within
    /// `wire::MAX_LINE` at all (here, a signing identifier long enough on its
    /// own to push `Answer::Identity` over the limit once encoded, the
    /// real-world cause being roughly 200 control-character bytes in an ad hoc
    /// identifier, each escaping to six bytes) still gets a real answer, naming
    /// `IdentityRefusal::Unrepresentable`, rather than the connection simply
    /// closing unread: silence there would be indistinguishable from the broker
    /// itself being unreachable.
    #[cfg(target_os = "macos")]
    #[test]
    fn an_identity_too_large_to_write_is_refused_not_silenced() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        let me = std::process::id();
        let me_key = sockets::pid_token(me as i32).expect("this process's own token").key;
        let mut s = stand();
        s.alive.insert(me);
        s.recorded.insert(me);
        s.codes.insert(me, CodeFacts { read_for: me_key, ..code(me, BROKER, Some("local.guard.guard-broker"), Some("ABCDE12345"), policy::CS_VALID) });
        s.euid_override.insert(me, Some(0));
        s.ruid_override.insert(me, Some(0));
        const HUGE_PID: u32 = 901;
        s.alive.insert(HUGE_PID);
        s.recorded.insert(HUGE_PID);
        s.codes.insert(
            HUGE_PID,
            CodeFacts { signing_id: Some("x".repeat(wire::MAX_LINE)), ..code(HUGE_PID, "/usr/local/bin/huge", None, None, policy::CS_VALID) },
        );
        let dir = std::path::PathBuf::from(format!("/tmp/gba-m2-{me}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("a");
        let l = UnixListener::bind(&path).unwrap();
        let stop = AtomicBool::new(false);
        let remembered = Mutex::new(Asked::default());
        let asked = token(HUGE_PID, 501);
        std::thread::scope(|scope| {
            let served = scope.spawn(|| server::run(&l, &quiet(&remembered), &s, &stop));
            struct StopOnDrop<'a>(&'a AtomicBool);
            impl Drop for StopOnDrop<'_> {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Relaxed);
                }
            }
            let _stopper = StopOnDrop(&stop);
            let mut c = std::os::unix::net::UnixStream::connect(&path).unwrap();
            c.write_all(wire::line(&wire::Ask::Identity { token: asked.fields() }).unwrap().as_bytes()).unwrap();
            let mut line = Vec::new();
            let mut b = [0u8; 1];
            while c.read(&mut b).unwrap() == 1 && b[0] != b'\n' {
                line.push(b[0]);
            }
            assert!(!line.is_empty(), "a real answer, not silence");
            let answer = wire::parse_answer(&String::from_utf8(line).unwrap()).unwrap();
            assert_eq!(answer, wire::Answer::Refused { why: IdentityRefusal::Unrepresentable });
            drop(c);
            stop.store(true, Ordering::Relaxed);
            served.join().unwrap();
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A stranger's connection, never `guard-broker`'s own, is closed at the
    /// accept, unread, rather than held open waiting for a request that never
    /// comes: proven by timing, since a server that read first would hold every
    /// connection open until a full line arrived or `server::REQUEST_TIME` (two
    /// seconds) ran out, while this one closes it as soon as the accept-time
    /// identity check refuses it.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_strangers_connection_is_closed_unread_promptly() {
        use std::io::Read;
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Instant;
        let me = std::process::id();
        // This test process is never registered as `guard-broker` in
        // `s`, so it is a stranger to `not_broker` from the first check
        // onward.
        let s = stand();
        let dir = std::path::PathBuf::from(format!("/tmp/gba-m1-{me}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("a");
        let l = UnixListener::bind(&path).unwrap();
        let stop = AtomicBool::new(false);
        let remembered = Mutex::new(Asked::default());
        std::thread::scope(|scope| {
            let served = scope.spawn(|| server::run(&l, &quiet(&remembered), &s, &stop));
            // Stops the server however this test ends, so a panic
            // before `stop` is otherwise set below does not hang this
            // scope's own implicit join waiting for a server thread
            // that would otherwise run on regardless (this crate's own
            // `agent_answer`'s precedent).
            struct StopOnDrop<'a>(&'a AtomicBool);
            impl Drop for StopOnDrop<'_> {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Relaxed);
                }
            }
            let _stopper = StopOnDrop(&stop);
            let mut c = std::os::unix::net::UnixStream::connect(&path).unwrap();
            // Refused (EINVAL) once the peer has closed, when a read ends at once.
            let _ = c.set_read_timeout(Some(server::REQUEST_TIME * 3));
            let began = Instant::now();
            let mut b = [0u8; 1];
            let n = c.read(&mut b);
            assert!(matches!(n, Ok(0)), "closed, not merely silent: {n:?}");
            assert!(
                began.elapsed() < server::REQUEST_TIME,
                "closed promptly, at the accept, well under the two-second read timeout: {:?}",
                began.elapsed()
            );
            drop(c);
            stop.store(true, Ordering::Relaxed);
            served.join().unwrap();
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `take` enforces `server::MAX_OPEN` exactly: a place for each
    /// connection up to the cap, none beyond it, and a place given back
    /// is available again. `server` itself is macOS-only (the socket it
    /// serves is), so this test is too, the same as every other test in
    /// this file that names it.
    #[cfg(target_os = "macos")]
    #[test]
    fn take_enforces_max_open_exactly() {
        use std::sync::atomic::AtomicUsize;
        let open = AtomicUsize::new(0);
        for _ in 0..server::MAX_OPEN {
            assert!(server::take(&open));
        }
        assert!(!server::take(&open), "every place is held");
        open.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        assert!(server::take(&open), "a place given back is free again");
    }

    /// `server::run` actually calls `take` and honours its result, not merely
    /// that `take` itself counts correctly in isolation (deleting the call
    /// site, or ignoring its result, would pass the suite above on its own):
    /// proven over real connections, every one of them from this one test
    /// process standing in for `guard-broker`, so each passes the accept-time
    /// identity check on its own merits regardless of the cap. One more
    /// than `server::MAX_OPEN` of them, each held open by never sending
    /// a whole request (the same technique the stranger-flood test
    /// above already uses to hold a connection open on purpose), proves
    /// the cap: the extra one is closed unread while every earlier one
    /// is still held, then admitted once one of the held places is
    /// given back.
    #[cfg(target_os = "macos")]
    #[test]
    fn servers_max_open_is_enforced_end_to_end_over_real_connections() {
        use std::io::Read;
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;
        let me = std::process::id();
        let me_key = sockets::pid_token(me as i32).expect("this process's own token").key;
        let mut s = stand();
        s.alive.insert(me);
        s.recorded.insert(me);
        s.codes.insert(me, CodeFacts { read_for: me_key, ..code(me, BROKER, Some("local.guard.guard-broker"), Some("ABCDE12345"), policy::CS_VALID) });
        s.euid_override.insert(me, Some(0));
        s.ruid_override.insert(me, Some(0));
        let dir = std::path::PathBuf::from(format!("/tmp/gba-max-{me}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("a");
        let l = UnixListener::bind(&path).unwrap();
        let stop = AtomicBool::new(false);
        let remembered = Mutex::new(Asked::default());
        std::thread::scope(|scope| {
            let served = scope.spawn(|| server::run(&l, &quiet(&remembered), &s, &stop));
            struct StopOnDrop<'a>(&'a AtomicBool);
            impl Drop for StopOnDrop<'_> {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Relaxed);
                }
            }
            let _stopper = StopOnDrop(&stop);
            // Every one of these holds its place open by never sending
            // a whole request: `serve_one` blocks in `read_line` until
            // one arrives, or `server::REQUEST_TIME` runs out, far
            // longer than this test takes.
            let mut held: Vec<UnixStream> = (0..server::MAX_OPEN).map(|_| UnixStream::connect(&path).unwrap()).collect();
            std::thread::sleep(Duration::from_millis(300));
            let mut extra = UnixStream::connect(&path).unwrap();
            extra.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            let mut b = [0u8; 1];
            assert!(matches!(extra.read(&mut b), Ok(0)), "no place left: closed unread, the same as a stranger");
            drop(extra);
            // One place given back, by closing one of the held
            // connections: the server notices the peer has gone and
            // frees its place almost at once, well before `REQUEST_TIME`.
            held.pop();
            std::thread::sleep(Duration::from_millis(300));
            let mut retried = UnixStream::connect(&path).unwrap();
            retried.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
            let n = retried.read(&mut b);
            assert!(!matches!(n, Ok(0)), "a place freed is available again, held open rather than closed: {n:?}");
            drop(retried);
            drop(held);
            stop.store(true, Ordering::Relaxed);
            served.join().unwrap();
        });
        let _ = std::fs::remove_dir_all(&dir);
    }
}
