//! The proxy itself: listen, name the socket to `guardd`, and serve each
//! connection as `guardd` answers for its peer (`conn`).

use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use control::agent::{Answer, Refusal};
use model::{ProcessKey, ProcessToken};

use crate::args::Options;
use crate::conn::{self, Ending, How, Peer, Told};
use crate::judge::Grants;
use crate::lines::Lines;
use crate::places::{MAX_JUDGED, MAX_PER_PROCESS, MAX_QUEUED, MAX_WAITING, MAX_WHOLE, Place, Places, Unplaced};
use crate::upstream::{self, Keys, Source};

/// How long a judged connection waits on the keys' agent for each answer:
/// a key added with `ssh-add -c` asks the developer first, and a security
/// key waits for a touch, while the agent serves no one else (OpenSSH's agent
/// serves its clients in one loop, unverified here).
pub const KEYS_WAIT: Duration = Duration::from_secs(30);

/// How long a connection to be passed on whole waits for a place while
/// every one is held, before it is answered with failure.
pub const PLACE_WAIT: Duration = Duration::from_secs(30);

/// What every connection's thread shares.
pub struct Shared {
    pub me: u32,
    pub keys: Mutex<Keys>,
    pub lines: Lines,
    /// The places for connections, kept apart (`crate::places`).
    pub places: Arc<Places>,
    /// How long a judged connection waits on the keys' agent for each
    /// answer ([`KEYS_WAIT`]).
    pub keys_wait: Duration,
    /// How long a connection waits for a place among the whole
    /// ([`PLACE_WAIT`]).
    pub place_wait: Duration,
    /// `guardd`'s answer socket.
    pub ask: PathBuf,
    pub grants: Mutex<Grants>,
}

/// The peer's effective user, as the kernel gives it for a connection.
pub fn peer_uid(c: &UnixStream) -> Option<u32> {
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: `uid` and `gid` are writable, as getpeereid(3) needs.
    (unsafe { libc::getpeereid(c.as_raw_fd(), &mut uid, &mut gid) } == 0).then_some(uid)
}

fn me() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

/// Descriptors for every place at once: each connection has one of its own,
/// and one to `guardd` or to the keys' agent, or both while it is judged, but
/// for one waiting for a place among the whole; and some for all else.
const DESCRIPTORS: libc::rlim_t = (2 * (MAX_WAITING + MAX_WHOLE) + 3 * MAX_JUDGED + MAX_QUEUED + 64) as libc::rlim_t;

/// Have [`DESCRIPTORS`] at least, where the hard limit lets it: launchd
/// starts a job with 256, which a full proxy is past, and a connection
/// accepted then could reach neither `guardd` nor the keys' agent.
fn raise_descriptors() {
    let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `l` is a writable rlimit, then one within its hard limit.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) == 0 && l.rlim_cur < DESCRIPTORS {
            l.rlim_cur = DESCRIPTORS.min(l.rlim_max);
            libc::setrlimit(libc::RLIMIT_NOFILE, &l);
        }
    }
}

/// Run the proxy; gives the exit status.
pub fn run(o: Options) -> i32 {
    raise_descriptors();
    let lines = Lines::new(o.log.clone());
    let listeners = match &o.listen {
        Some(p) => crate::listen::bind(p).map(|l| vec![l]),
        None => crate::listen::launchd(crate::args::SOCKET_NAME),
    };
    let listeners = match listeners {
        Ok(l) => l,
        Err(e) => {
            lines.say(&e);
            return 2;
        }
    };
    let source = match o.upstream_for(me()) {
        Some(p) => Source::Path(p),
        None => Source::Variable(o.keys_variable.clone()),
    };
    let shared = Arc::new(Shared {
        me: me(),
        keys: Mutex::new(Keys::new(source)),
        lines,
        places: Arc::default(),
        keys_wait: KEYS_WAIT,
        place_wait: PLACE_WAIT,
        ask: o.ask.clone(),
        grants: Mutex::new(Grants::default()),
    });
    let at: Option<String> = listeners.first().and_then(crate::listen::path_of);
    shared.lines.say(&format!(
        "serving uid {} at {}, the keys' agent {}, asking guardd at {}; {} of this Mac's own SSH host keys read from {}",
        shared.me,
        at.as_deref().unwrap_or("a socket with no path"),
        describe(shared.keys.lock().unwrap_or_else(PoisonError::into_inner).source()),
        shared.ask.display(),
        crate::hostkeys::machine().len(),
        crate::hostkeys::DIR,
    ));
    // guardd learns which socket is this account's proxy's from the proxy
    // itself, again whenever either starts.
    if let Some(socket) = at {
        let s = Arc::clone(&shared);
        let started = std::thread::Builder::new().name("name".into()).spawn(move || crate::ask::keep_named(&s.ask, &socket, &|l| s.lines.say(l)));
        if let Err(e) = started {
            shared.lines.say(&format!("cannot start the thread that names the socket to guardd: {e}"));
        }
    }
    let mut threads = Vec::new();
    for l in listeners {
        let s = Arc::clone(&shared);
        match std::thread::Builder::new().name("accept".into()).spawn(move || accept(&l, &s)) {
            Ok(t) => threads.push(t),
            Err(e) => shared.lines.say(&format!("cannot start a thread to accept connections: {e}")),
        }
    }
    if threads.is_empty() {
        return 1;
    }
    for t in threads {
        let _ = t.join();
    }
    1
}

fn describe(s: &Source) -> String {
    match s {
        Source::Path(p) => format!("at {}", p.display()),
        Source::Variable(v) => format!("named by {v}"),
    }
}

/// Accept connections for good, each once a waiting place is free: while
/// every one is held, the next connection waits in the listener's queue,
/// and so the developer waits rather than being closed.
pub fn accept(l: &UnixListener, s: &Arc<Shared>) {
    loop {
        let waiting = s.places.waiting();
        let c = match l.accept() {
            Ok((c, _)) => c,
            Err(_) => {
                drop(waiting);
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        let _ = c.set_nonblocking(false);
        // Another account's connection is closed at once, its bytes never
        // read: the proxy serves the account it runs as, and root.
        match peer_uid(&c) {
            Some(uid) if uid == s.me || uid == 0 => {}
            Some(uid) => {
                s.lines.say(&format!("closed a connection of uid {uid} at once: this agent serves uid {} and root alone", s.me));
                continue;
            }
            None => {
                s.lines.say("closed a connection at once: the kernel gave no credentials for it");
                continue;
            }
        }
        let s = Arc::clone(s);
        // A thread that cannot start drops the connection and its place.
        let _ = std::thread::Builder::new().name("connection".into()).spawn(move || one(c, &s, waiting));
    }
}

/// The place a connection has once `guardd` has answered for its peer, its
/// waiting place given back first: one among the whole, waited for while the
/// client is there, or one among the judged, if one is left for its process.
fn admit(s: &Shared, held: &mut Option<Place>, h: &How, key: ProcessKey, gone: &dyn Fn() -> bool) -> Result<(), Ending> {
    *held = None;
    let place = match h {
        How::Whole => s.places.whole(s.place_wait, gone),
        How::Bound(_) | How::Refused(_) => s.places.judged(key).ok_or(Unplaced::Full),
    };
    *held = Some(place.map_err(|why| match why {
        Unplaced::Full => Ending::Full,
        Unplaced::Gone => Ending::Client(format!("the client closed its end while it waited for one of the {MAX_WHOLE} places")),
    })?);
    Ok(())
}

/// How long the keys' job may take to start once a connection has woken
/// it, as launchd starts it on demand. On a busy machine, as just after a
/// login, `guardd` alone may take many seconds to answer for the agent's
/// start; 3 s ended the developer's own first `ssh-add` once.
const WAKE_WAIT: Duration = Duration::from_secs(30);

/// The keys' agent, connected to: the path found, found again once if it
/// does not answer. The first connection to a path the variable named wakes
/// the keys' job, whose agent is then known for Apple's before anything is
/// sent (`upstream::wait_for_agent`). For a judged connection, each read and
/// write on it is held to [`Shared::keys_wait`], past which the connection
/// ends.
fn keys(s: &Shared, judged: bool) -> Result<UnixStream, String> {
    let mut last = String::new();
    for _ in 0..2 {
        let (p, known) = s.keys.lock().unwrap_or_else(PoisonError::into_inner).path(&|n| std::env::var(n).ok(), &upstream::launchd_value, s.me, &Kernel)?;
        let connected = UnixStream::connect(&p);
        if connected.is_ok() && !known {
            if let Err(why) = upstream::wait_for_agent(&p, s.me, &Kernel, WAKE_WAIT) {
                s.keys.lock().unwrap_or_else(PoisonError::into_inner).forget(&p);
                return Err(why);
            }
            s.keys.lock().unwrap_or_else(PoisonError::into_inner).known(&p);
        }
        match connected {
            Ok(k) if !judged => return Ok(k),
            Ok(k) => {
                let wait = Some(s.keys_wait);
                crate::relay::set(k.set_read_timeout(wait)).map_err(|e| format!("the keys' agent's wait could not be set: {e}"))?;
                crate::relay::set(k.set_write_timeout(wait)).map_err(|e| format!("the keys' agent's wait could not be set: {e}"))?;
                return Ok(k);
            }
            Err(e) => {
                last = format!("the keys' agent could not be reached at {}: {e}", p.display());
                s.keys.lock().unwrap_or_else(PoisonError::into_inner).forget(&p);
            }
        }
    }
    Err(last)
}

/// How long the proxy may take to list its account's listeners, to know
/// the keys' agent's socket.
const LOOK_WAIT: Duration = Duration::from_secs(2);

/// The kernel, as the proxy reads it to know the keys' agent's socket
/// (`upstream::check`).
struct Kernel;

impl upstream::Look for Kernel {
    fn socket_owner(&self, path: &str) -> Option<u32> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let m = std::fs::symlink_metadata(path).ok()?;
        m.file_type().is_socket().then(|| m.uid())
    }

    fn listeners(&self, uid: u32, path: &str) -> Option<Vec<i32>> {
        let want = upstream::private_form(path);
        let found = sockets::unix_listeners(uid, std::time::Instant::now() + LOOK_WAIT)?;
        Some(found.into_iter().filter(|(_, p)| upstream::private_form(p) == want).map(|(pid, _)| pid).collect())
    }

    fn holder(&self, pid: i32) -> Option<sockets::Holder> {
        sockets::holder(pid)
    }
}

/// The proxy's end of a connection, and the handle of the socket at the
/// peer's end, read at the accept: the connection's, whoever holds it.
#[derive(Clone, Copy)]
struct End {
    fd: RawFd,
    handle: Option<u64>,
}

impl End {
    fn new(fd: RawFd) -> End {
        End { fd, handle: sockets::peer_handle(fd) }
    }

    /// Whether the peer's end has closed since. One that closed its sending
    /// half alone, and waits for its answer, has not.
    fn gone(self) -> bool {
        sockets::peer_handle(self.fd) != self.handle
    }
}

/// The peer as the kernel names it, and `guardd`'s answers for it.
struct Real<'a> {
    end: End,
    ask: &'a Path,
    /// Whether the last answer was the proxy's own refusal of an end gone.
    closed: bool,
}

impl<'a> Real<'a> {
    /// The connection `fd`, its peer's handle read now, at the accept.
    fn new(fd: RawFd, ask: &'a Path) -> Real<'a> {
        Real { end: End::new(fd), ask, closed: false }
    }
}

impl Peer for Real<'_> {
    fn token(&mut self) -> std::io::Result<ProcessToken> {
        sockets::peer_token(self.end.fd)
    }

    /// `guardd`'s answer, taken only if the peer's end is still the one
    /// read at the accept once it has answered. A socket closed leaves its
    /// handle to the next one made, and closing the peer's end disconnects
    /// this one, which then names no peer; while it names the same one, no
    /// other socket can have had its handle, so the socket `guardd` found
    /// held was this connection's other end
    /// An end gone is the proxy's to say, as the client's close, with
    /// `guardd`'s refusal kept after it where it gave one. The proxy cannot
    /// tell a close before `guardd`'s scan from one just after it, so either
    /// refuses; any failure to read the end again refuses alike.
    fn ask(&mut self, token: ProcessToken) -> Option<Answer> {
        self.closed = false;
        let Some(h) = self.end.handle else {
            return Some(Answer::Refused { why: "the connection's other end could not be named".into() });
        };
        let answer = crate::ask::peer(self.ask, token, h);
        if !self.end.gone() {
            return answer;
        }
        self.closed = true;
        let why = match answer {
            Some(Answer::Refused { why }) => format!("the client closed its end of the connection while guardd was asked, and guardd refused it: {why}"),
            _ => "the client closed its end of the connection before guardd's answer could be used, so it was not used".into(),
        };
        Some(Answer::Refused { why })
    }

    fn report(&mut self, token: ProcessToken, what: Refusal) {
        crate::ask::report(self.ask, token, what);
    }

    fn signed_in(&mut self, token: ProcessToken, host_key: &[u8], session: Option<&str>) -> Result<(), String> {
        crate::ask::signed_in(self.ask, token, host_key, session)
    }

    fn closed(&self) -> bool {
        self.closed
    }

    fn gone(&self) -> bool {
        self.end.gone()
    }
}

/// Serve one connection, from the waiting place it was accepted in, and say
/// what became of it.
fn one(c: UnixStream, s: &Shared, waiting: Place) {
    let mut peer = Real::new(c.as_raw_fd(), &s.ask);
    let end = peer.end;
    let mut held = Some(waiting);
    let mut place = |h: &How, key: ProcessKey| admit(s, &mut held, h, key, &|| end.gone());
    let mut to_keys = |judged: bool| keys(s, judged);
    let told = conn::serve(c, &mut peer, &s.grants, &mut place, &mut to_keys, &mut crate::hostkeys::machine);
    if let Some(line) = line(&told) {
        s.lines.say(&line);
    }
}

/// The proxy's line for a connection, if it is worth one: anything
/// refused or ended, and every connection judged while `guardd` did not
/// answer. A connection passed on whole, or a session's sign-in that asked
/// for nothing more, says nothing.
pub fn line(t: &Told) -> Option<String> {
    let pid = t.token.map(|t| t.key.pid).unwrap_or(0);
    let who = match &t.how {
        Some(How::Bound(Some(session))) => format!("pid {pid}, ssh, in session {session}"),
        Some(How::Bound(None)) => format!("pid {pid} (judged as a session's, since guardd did not answer)"),
        _ => format!("pid {pid}"),
    };
    let ended = t.ended.as_ref().map(|e| match e {
        Ending::Refused(Refusal::Forwarding) => format!(
            "refused to forward the SSH agent from {who} to another host (R-007): a session's ssh may sign in with your keys through the agent, but not lend them to the far side; forward from your own terminal if you mean to. The connection was ended"
        ),
        Ending::Refused(Refusal::ThisMachine) => format!(
            "refused the SSH agent to {who}, signing in to this Mac (R-007): a sign-in here starts a shell outside any session, so a session's ssh may not sign in to this Mac's own SSH server through the agent. The connection was ended"
        ),
        Ending::Refused(Refusal::Unbound) => format!(
            "refused the SSH agent to {who} (R-007): a session's connection to the agent must first bind to the host it signs in to, as ssh's own sign-in does, and this one did not, as a socket forwarded to the agent does not. The connection was ended"
        ),
        Ending::Refused(Refusal::Again) => format!(
            "refused {who} a second connection to the SSH agent (R-007): each ssh of a session has one, for its own sign-in"
        ),
        Ending::Refused(r) => format!("ended the SSH agent's connection from {who} (R-007): it tried to {}", r.tried()),
        Ending::Unnamed(why) => format!("ended a connection from {who}: the process using it could not be named ({why}), so who uses it cannot be judged"),
        Ending::Changed { was, now } => format!("ended a connection from {who}: another process used it, and the answer for it was {now:?}, not {was:?}"),
        Ending::Closed(why) => format!("ended a connection from {who}: another process used it, and {why}"),
        Ending::Keys(why) => format!("ended a connection from {who}: {why}"),
        Ending::Client(why) => format!("a connection from {who} ended: {why}"),
        Ending::Full if t.how == Some(How::Whole) => {
            format!("answered {who} with failure: {MAX_WHOLE} connections to the SSH agent are open, and none ended while it waited, or {MAX_QUEUED} more wait already")
        }
        Ending::Full => format!(
            "answered a judged connection from {who} with failure at once: {MAX_JUDGED} judged connections are open, or this process holds {MAX_PER_PROCESS}; connections passed on whole have places of their own"
        ),
    });
    let refused: Vec<&str> = t.refused.iter().filter(|r| !matches!(t.ended, Some(Ending::Refused(e)) if e == **r)).map(|r| r.tried()).collect();
    let refused = (!refused.is_empty()).then(|| {
        format!(
            "refused {who} what a sign-in does not need (R-007): it tried to {}. From a session the agent only lists keys and signs a sign-in to the host the connection is bound to; SSH keys are kept from sessions, so load a key with ssh-add from your own shell",
            refused.join("; to ")
        )
    });
    let how = match &t.how {
        Some(How::Refused(why)) => Some(format!("refused the SSH agent to {who}: {why}")),
        Some(How::Bound(None)) if t.ended.is_none() && t.refused.is_empty() => {
            Some(format!("guardd did not answer, so pid {pid} was judged as a session's connection: sign-ins work; forwarding, adding, removing and locking wait until guardd answers"))
        }
        _ => None,
    };
    let untold = (t.untold > 0).then(|| {
        format!(
            "{} of these refusals were not told to guardd, since pid {pid}'s first {} were",
            t.untold,
            crate::judge::MAX_TOLD_PER_PROCESS
        )
    });
    let signin = match &t.signin {
        Some(Err(why)) => Some(format!("could not tell guardd which host key {who} signed in to ({why}); the sign-in itself went through")),
        _ => None,
    };
    let parts: Vec<String> = [how, refused, ended, untold, signin].into_iter().flatten().collect();
    (!parts.is_empty()).then(|| parts.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::tests::{ask, stand_in_agent};
    use policy::agent::{ADD_IDENTITY, REQUEST_IDENTITIES};

    /// A folder of a test's own, short, for its sockets.
    pub fn short_dir(name: &str) -> PathBuf {
        let d = PathBuf::from(format!("/tmp/gsa-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        d
    }

    /// A stand-in keys' agent listening at `path`, serving each connection.
    pub fn keys_agent(path: &Path) {
        let l = UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                stand_in_agent(c);
            }
        });
    }

    /// A stand-in guardd answering every peer whole.
    fn whole_guardd(path: &Path) {
        let l = UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                use std::io::{Read, Write};
                let mut b = [0u8; 1024];
                let _ = c.read(&mut b);
                let _ = c.write_all(control::agent::line(&Answer::Whole {}).as_bytes());
            }
        });
    }

    fn shared(keys_at: PathBuf, ask: PathBuf) -> Arc<Shared> {
        Arc::new(Shared {
            me: me(),
            keys: Mutex::new(Keys::new(Source::Path(keys_at))),
            lines: Lines::new(None),
            places: Arc::default(),
            keys_wait: KEYS_WAIT,
            place_wait: PLACE_WAIT,
            ask,
            grants: Mutex::new(Grants::default()),
        })
    }

    /// A socket the variable named is never handed on before who listens
    /// there is known. Only launchd can make such a socket, so this reads
    /// the source.
    #[test]
    fn nothing_is_passed_on_before_the_listener_is_known() {
        let me = include_str!("serve.rs");
        let (_, keys) = me.split_once("fn keys(").unwrap();
        let (before, _) = keys.split_once("match connected {").unwrap();
        let (_, unknown) = before.split_once("if connected.is_ok() && !known {").unwrap();
        let (_, refused) = unknown.split_once("if let Err(why) = upstream::wait_for_agent(&p, s.me, &Kernel, WAKE_WAIT) {").unwrap();
        assert!(refused.split_once('}').unwrap().0.trim_end().ends_with("return Err(why);"));
        assert!(!before.contains("Ok(k)"));
    }

    /// Run by the next test alone, under launchd's soft limit: exit 3 says
    /// the proxy, stopped at a socket it cannot bind, has room for every
    /// place.
    #[test]
    #[ignore = "run only as a child with few descriptors"]
    fn room_for_every_place_child() {
        if std::env::var_os("GSA_TEST_DESCRIPTORS").is_none() {
            return;
        }
        let o = match crate::args::parse(["--listen", "/nowhere/at/all", "--log", "-"].map(Into::into), None) {
            Ok(crate::args::Parsed::Run(o)) => o,
            _ => std::process::exit(4),
        };
        run(o);
        let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: `l` is a writable rlimit.
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) };
        std::process::exit(if l.rlim_cur >= DESCRIPTORS { 3 } else { 5 });
    }

    #[test]
    fn the_proxy_has_descriptors_for_every_place() {
        let status = std::process::Command::new("/bin/sh")
            .args(["-c", "ulimit -S -n 256; exec \"$0\" --ignored --exact serve::tests::room_for_every_place_child --nocapture --test-threads=1"])
            .arg(std::env::current_exe().unwrap())
            .env("GSA_TEST_DESCRIPTORS", "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(3));
    }

    /// `guardd` answers for the start of the keys' agent within half the
    /// kernel's deadline, which is some tens of seconds.
    #[test]
    fn the_keys_agent_is_given_longer_to_start_than_guardd_may_hold_it() {
        assert!(WAKE_WAIT >= Duration::from_secs(20));
    }

    /// The proxy end to end, at a socket of its own in front of a stand-in
    /// keys' agent, its peer named by the kernel and asked about of a
    /// stand-in guardd: this process, answered whole, has everything.
    #[test]
    fn each_connection_reaches_the_keys_agent() {
        let d = short_dir("serve");
        let (proxy, keys_at, guardd) = (d.join("p"), d.join("k"), d.join("g"));
        keys_agent(&keys_at);
        whole_guardd(&guardd);
        let s = shared(keys_at, guardd);
        let l = crate::listen::bind(&proxy).unwrap();
        let s2 = Arc::clone(&s);
        std::thread::spawn(move || accept(&l, &s2));
        for _ in 0..3 {
            let mut c = UnixStream::connect(&proxy).unwrap();
            assert_eq!(ask(&mut c, &[REQUEST_IDENTITIES]), [REQUEST_IDENTITIES + 100]);
            assert_eq!(ask(&mut c, &[ADD_IDENTITY, 1]), [ADD_IDENTITY + 100]);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// With no guardd, a connection is judged: the list with no bind first
    /// is refused, and nothing reaches the keys' agent.
    #[test]
    fn with_no_guardd_a_connection_is_judged() {
        let d = short_dir("noguardd");
        let (proxy, keys_at) = (d.join("p"), d.join("k"));
        keys_agent(&keys_at);
        let s = shared(keys_at, d.join("none"));
        let l = crate::listen::bind(&proxy).unwrap();
        let s2 = Arc::clone(&s);
        std::thread::spawn(move || accept(&l, &s2));
        let mut c = UnixStream::connect(&proxy).unwrap();
        assert_eq!(ask(&mut c, &[REQUEST_IDENTITIES]), [policy::agent::FAILURE]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// While connections that send nothing hold every waiting place, the
    /// developer's connection waits and is then served, never closed at once;
    /// and each of those is closed once its first message is
    /// [`crate::relay::FIRST_WAIT`] late.
    #[test]
    fn the_developer_waits_behind_connections_that_send_nothing() {
        use std::io::Read;
        let wait = crate::relay::FIRST_WAIT;
        let d = short_dir("m1");
        let (proxy, keys_at, guardd) = (d.join("p"), d.join("k"), d.join("g"));
        keys_agent(&keys_at);
        whole_guardd(&guardd);
        let s = shared(keys_at, guardd);
        let l = crate::listen::bind(&proxy).unwrap();
        let s2 = Arc::clone(&s);
        std::thread::spawn(move || accept(&l, &s2));
        let idle: Vec<UnixStream> = (0..crate::places::MAX_WAITING + 4).map(|_| UnixStream::connect(&proxy).unwrap()).collect();
        std::thread::sleep(Duration::from_millis(200));
        let began = std::time::Instant::now();
        let mut c = UnixStream::connect(&proxy).unwrap();
        c.set_read_timeout(Some(wait * 3)).unwrap();
        assert_eq!(ask(&mut c, &[REQUEST_IDENTITIES]), [REQUEST_IDENTITIES + 100], "served, not shut out");
        assert!(began.elapsed() < wait * 3);
        for mut i in idle {
            // One closed already refuses the timeout (`relay::set`).
            crate::relay::set(i.set_read_timeout(Some(wait + Duration::from_secs(1)))).unwrap();
            assert!(matches!(i.read(&mut [0u8; 1]), Ok(0)), "an idle connection is closed once its first message is late");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A judged connection waits on the keys' agent no longer than
    /// [`Shared::keys_wait`], and is then ended; one passed on
    /// whole waits as long as the agent takes, as a confirmation or a
    /// security key's touch may.
    #[test]
    fn a_judged_connection_waits_on_the_keys_agent_for_a_time_alone() {
        use std::io::{Read, Write};
        use std::time::Instant;
        let d = short_dir("l7");
        let (proxy, keys_at, guardd) = (d.join("p"), d.join("k"), d.join("g"));
        // A keys' agent that takes each request and never answers.
        let held: Arc<Mutex<Vec<UnixStream>>> = Arc::default();
        let kept = Arc::clone(&held);
        let k = UnixListener::bind(&keys_at).unwrap();
        std::thread::spawn(move || {
            for c in k.incoming().flatten() {
                kept.lock().unwrap().push(c);
            }
        });
        // A stand-in guardd answering every peer bound in a session.
        let g = UnixListener::bind(&guardd).unwrap();
        std::thread::spawn(move || {
            for mut c in g.incoming().flatten() {
                let mut b = [0u8; 1024];
                let _ = c.read(&mut b);
                let _ = c.write_all(control::agent::line(&Answer::Bound { session: "8.1".into() }).as_bytes());
            }
        });
        let mut s = shared(keys_at, guardd);
        Arc::get_mut(&mut s).unwrap().keys_wait = Duration::from_millis(500);
        let l = crate::listen::bind(&proxy).unwrap();
        let s2 = Arc::clone(&s);
        std::thread::spawn(move || accept(&l, &s2));
        let mut c = UnixStream::connect(&proxy).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let began = Instant::now();
        policy::agent::write_message(&mut c, &policy::agent::build::bind(0)).unwrap();
        let answer = policy::agent::read_message(&mut c);
        assert!(began.elapsed() < Duration::from_secs(2), "ended within the keys' wait, not held: {answer:?}");
        assert!(matches!(&answer, Ok(Some(b)) if *b == [policy::agent::FAILURE]), "{answer:?}");
        assert!(matches!(policy::agent::read_message(&mut c), Ok(None)), "and then its end");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Prompts that no one answers, each of a client that has given up, hold
    /// no place: past as many as there are places, the next connection is
    /// served. A client that has closed only its sending half still waits
    /// for its answer.
    #[test]
    fn a_client_that_gave_up_on_a_prompt_holds_no_place() {
        use std::io::Read;
        let d = short_dir("gone");
        let (proxy, keys_at, guardd) = (d.join("p"), d.join("k"), d.join("g"));
        // A keys' agent that never answers an add, and answers a list late.
        let k = UnixListener::bind(&keys_at).unwrap();
        let (prompted, prompts) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for mut c in k.incoming().flatten() {
                let prompted = prompted.clone();
                std::thread::spawn(move || {
                    while let Ok(Some(b)) = policy::agent::read_message(&mut c) {
                        if b[0] == ADD_IDENTITY {
                            let _ = prompted.send(());
                            let _ = c.read(&mut [0u8; 1]);
                            return;
                        }
                        std::thread::sleep(crate::relay::LOOK_EVERY * 3);
                        let _ = policy::agent::write_message(&mut c, &[b[0] + 100]);
                    }
                });
            }
        });
        whole_guardd(&guardd);
        let s = shared(keys_at, guardd);
        let l = crate::listen::bind(&proxy).unwrap();
        let s2 = Arc::clone(&s);
        std::thread::spawn(move || accept(&l, &s2));
        for _ in 0..crate::places::MAX_WHOLE {
            let mut c = UnixStream::connect(&proxy).unwrap();
            policy::agent::write_message(&mut c, &[ADD_IDENTITY, 1]).unwrap();
            prompts.recv_timeout(Duration::from_secs(5)).expect("the agent asked, its client still there");
        }
        let mut c = UnixStream::connect(&proxy).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        policy::agent::write_message(&mut c, &[REQUEST_IDENTITIES]).unwrap();
        c.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(policy::agent::read_message(&mut c).unwrap(), Some(vec![REQUEST_IDENTITIES + 100]));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// With every place among the whole held by clients still there, the
    /// next waits for one: for a time alone, and is then answered with failure
    /// rather than left waiting for good, or until one comes free.
    #[test]
    fn a_connection_that_no_place_comes_free_for_is_answered_with_failure() {
        for frees in [false, true] {
            let d = short_dir(if frees { "freed" } else { "full" });
            let (proxy, keys_at, guardd) = (d.join("p"), d.join("k"), d.join("g"));
            keys_agent(&keys_at);
            whole_guardd(&guardd);
            let mut s = shared(keys_at, guardd);
            if !frees {
                Arc::get_mut(&mut s).unwrap().place_wait = Duration::from_millis(500);
            }
            let l = crate::listen::bind(&proxy).unwrap();
            let s2 = Arc::clone(&s);
            std::thread::spawn(move || accept(&l, &s2));
            let mut held: Vec<UnixStream> = (0..MAX_WHOLE)
                .map(|_| {
                    let mut c = UnixStream::connect(&proxy).unwrap();
                    assert_eq!(ask(&mut c, &[REQUEST_IDENTITIES]), [REQUEST_IDENTITIES + 100]);
                    c
                })
                .collect();
            if frees {
                held.pop();
            }
            let mut c = UnixStream::connect(&proxy).unwrap();
            c.set_read_timeout(Some(PLACE_WAIT)).unwrap();
            let wanted = if frees { REQUEST_IDENTITIES + 100 } else { policy::agent::FAILURE };
            assert_eq!(ask(&mut c, &[REQUEST_IDENTITIES]), [wanted], "{frees}");
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// A connection waiting for a place among the whole has given back the
    /// one it was accepted in, so that the next is accepted meanwhile; and one
    /// whose client leaves ends as that, not as one no place came free for.
    #[test]
    fn a_connection_waiting_among_the_whole_keeps_no_other_waiting() {
        let s = shared("/nowhere".into(), "/nowhere".into());
        let _whole: Vec<Place> = (0..MAX_WHOLE).map(|_| s.places.whole(PLACE_WAIT, &|| false).ok().unwrap()).collect();
        let mut accepted: Vec<Place> = (0..MAX_WAITING).map(|_| s.places.waiting()).collect();
        let mut held = accepted.pop();
        let (next, is_next) = std::sync::mpsc::channel();
        let places = Arc::clone(&s.places);
        std::thread::spawn(move || {
            let _place = places.waiting();
            let _ = next.send(());
        });
        let (took, began) = (std::cell::Cell::new(false), std::time::Instant::now());
        let key = ProcessKey { pid: 700, generation: 1 };
        // Its client leaves once the next connection has a place to be
        // accepted in, or has waited long enough for one; asked with the
        // places' lock held, so never waiting here.
        let ended = admit(&s, &mut held, &How::Whole, key, &|| {
            took.set(took.get() || is_next.try_recv().is_ok());
            took.get() || began.elapsed() > Duration::from_secs(10)
        });
        assert!(took.get(), "the next is accepted meanwhile");
        let ended = ended.expect_err("no place");
        assert!(matches!(&ended, Ending::Client(why) if why.contains("while it waited")), "{ended:?}");
        let said = line(&Told { how: Some(How::Whole), ended: Some(ended), ..Told::default() }).unwrap();
        assert!(!said.contains("failure"), "{said}");
    }

    /// A socket's handle is the kernel's hash of its address, and a socket
    /// closed leaves its handle to the next one made (`sockets`' own tests). A
    /// client that closes its end while `guardd` is asked about it leaves the
    /// handle the proxy read at the accept to another socket, which `guardd`'s
    /// holder check then finds held; that answer is not this connection's, so
    /// the message read already never reaches the keys' agent. While the
    /// client's end is open, the same answer passes it on whole.
    #[test]
    fn an_answer_for_an_end_closed_while_guardd_is_asked_is_not_taken() {
        use control::agent::Ask;
        use policy::agent::REMOVE_ALL_IDENTITIES;
        use std::io::{Read, Write};
        use std::sync::mpsc;
        let d = short_dir("reuse");
        let keys_at = d.join("k");
        // A keys' agent keeping every message it is sent.
        let sent: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let kept = Arc::clone(&sent);
        let k = UnixListener::bind(&keys_at).unwrap();
        std::thread::spawn(move || {
            for mut c in k.incoming().flatten() {
                while let Ok(Some(body)) = policy::agent::read_message(&mut c) {
                    kept.lock().unwrap().push(body.clone());
                    if policy::agent::write_message(&mut c, &[body[0].wrapping_add(100)]).is_err() {
                        break;
                    }
                }
            }
        });
        // One connection, its first message sent. Once `guardd` is asked
        // about it, if `close`, the client's end is closed and sockets made
        // until one holds its handle again. `guardd`'s stand-in answers whole
        // if the process the token names holds a socket with the handle
        // asked about, as `guardd`'s holder check does, and refuses it
        // otherwise. Gives whether the stand-in found it held, and what an
        // open client heard.
        let round = |n: usize, close: bool| -> (bool, Option<Vec<u8>>) {
            let (proxy, guardd) = (d.join(format!("p{n}")), d.join(format!("g{n}")));
            let g = UnixListener::bind(&guardd).unwrap();
            let (asked_tx, asked_rx) = mpsc::channel::<u64>();
            let (go_tx, go_rx) = mpsc::channel::<()>();
            let stand_in = std::thread::spawn(move || {
                let (mut c, _) = g.accept().unwrap();
                let mut line = Vec::new();
                let mut b = [0u8; 1];
                while c.read(&mut b).unwrap() == 1 && b[0] != b'\n' {
                    line.push(b[0]);
                }
                let Ok(Ask::Peer { token, handle }) = control::agent::parse_ask(&String::from_utf8(line).unwrap()) else {
                    panic!("not an ask about a peer");
                };
                asked_tx.send(handle).unwrap();
                go_rx.recv().unwrap();
                let pid = ProcessToken::from_fields(token).key.pid as i32;
                let held = sockets::holds(pid, handle) == Some(true);
                let answer = if held { Answer::Whole {} } else { Answer::Refused { why: "not held".into() } };
                let _ = c.write_all(control::agent::line(&answer).as_bytes());
                held
            });
            let s = shared(keys_at.clone(), guardd);
            let l = UnixListener::bind(&proxy).unwrap();
            let mut client = UnixStream::connect(&proxy).unwrap();
            let (end, _) = l.accept().unwrap();
            let s2 = Arc::clone(&s);
            let served = std::thread::spawn(move || {
                let waiting = s2.places.waiting();
                one(end, &s2, waiting);
            });
            policy::agent::write_message(&mut client, &[REMOVE_ALL_IDENTITIES]).unwrap();
            let handle = asked_rx.recv_timeout(Duration::from_secs(5)).expect("guardd asked");
            let mut made = Vec::new();
            let heard = if close {
                drop(client);
                for _ in 0..32 {
                    made.push(UnixStream::pair().unwrap());
                    if sockets::holds(std::process::id() as i32, handle) == Some(true) {
                        break;
                    }
                }
                go_tx.send(()).unwrap();
                None
            } else {
                go_tx.send(()).unwrap();
                client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let heard = policy::agent::read_message(&mut client).ok().flatten();
                // The proxy then waits on the client, which ends here.
                drop(client);
                heard
            };
            let held = stand_in.join().unwrap();
            served.join().unwrap();
            drop(made);
            (held, heard)
        };
        let (held, heard) = round(0, false);
        assert!(held, "an open end's holder is found");
        assert_eq!(heard, Some(vec![REMOVE_ALL_IDENTITIES + 100]), "passed on whole");
        assert_eq!(sent.lock().unwrap().len(), 1);
        // A socket another test makes may take the handle first and close
        // it again, so the round is tried until the handle is found held.
        let taken = (1..=20).any(|n| round(n, true).0);
        assert!(taken, "a closed end's handle was never found held again, so this shows nothing");
        assert_eq!(sent.lock().unwrap().len(), 1, "a message whose connection's end closed while guardd was asked never reaches the keys' agent");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Another process sends on a connection passed on whole, so `conn::same`
    /// asks about it, and the connection's end closes while `guardd` is asked.
    /// The proxy's refusal is said as the proxy's, not as an answer of
    /// `guardd`'s, and the other process's message never reaches the keys'
    /// agent. The other process is perl, holding the client's end as its
    /// standard output.
    #[test]
    fn a_re_ask_whose_end_closes_is_ended_as_the_proxys_own() {
        use std::io::{Read, Write};
        use std::os::fd::OwnedFd;
        use std::process::{Command, Stdio};
        use std::sync::mpsc;
        let d = short_dir("reask");
        let (proxy, keys_at, guardd) = (d.join("p"), d.join("k"), d.join("g"));
        // A keys' agent keeping every message it is sent.
        let sent: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let kept = Arc::clone(&sent);
        let k = UnixListener::bind(&keys_at).unwrap();
        std::thread::spawn(move || {
            for mut c in k.incoming().flatten() {
                while let Ok(Some(body)) = policy::agent::read_message(&mut c) {
                    kept.lock().unwrap().push(body.clone());
                    if policy::agent::write_message(&mut c, &[body[0].wrapping_add(100)]).is_err() {
                        break;
                    }
                }
            }
        });
        // A stand-in guardd answering whole, the second ask only once told.
        let (asked_tx, asked_rx) = mpsc::channel::<()>();
        let (go_tx, go_rx) = mpsc::channel::<()>();
        let g = UnixListener::bind(&guardd).unwrap();
        std::thread::spawn(move || {
            for (n, mut c) in g.incoming().flatten().enumerate() {
                let mut b = [0u8; 1];
                while matches!(c.read(&mut b), Ok(1)) && b[0] != b'\n' {}
                if n == 1 {
                    let _ = asked_tx.send(());
                    let _ = go_rx.recv();
                }
                let _ = c.write_all(control::agent::line(&Answer::Whole {}).as_bytes());
            }
        });
        let s = shared(keys_at, guardd);
        let l = UnixListener::bind(&proxy).unwrap();
        let mut client = UnixStream::connect(&proxy).unwrap();
        let (end, _) = l.accept().unwrap();
        let s2 = Arc::clone(&s);
        let served = std::thread::spawn(move || {
            let mut peer = Real::new(end.as_raw_fd(), &s2.ask);
            let at = peer.end;
            let mut held = Some(s2.places.waiting());
            let mut place = |h: &How, key: ProcessKey| admit(&s2, &mut held, h, key, &|| at.gone());
            let mut to_keys = |judged: bool| keys(&s2, judged);
            conn::serve(end, &mut peer, &s2.grants, &mut place, &mut to_keys, &mut Vec::new)
        });
        assert_eq!(ask(&mut client, &[REQUEST_IDENTITIES]), [REQUEST_IDENTITIES + 100], "the first message passed on whole");
        let theirs: OwnedFd = client.try_clone().unwrap().into();
        let mut other = Command::new("/usr/bin/perl")
            .arg("-e")
            .arg("syswrite STDOUT, pack('N', 1) . chr(11); sleep 10")
            .stdin(Stdio::null())
            .stdout(Stdio::from(theirs))
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let asked = asked_rx.recv_timeout(Duration::from_secs(5));
        let _ = other.kill();
        let _ = other.wait();
        asked.expect("guardd asked about the other process");
        drop(client);
        go_tx.send(()).unwrap();
        let told = served.join().unwrap();
        let said = line(&told).unwrap_or_default();
        assert!(said.contains("another process used it, and the client closed its end of the connection"), "{said}");
        assert!(!said.contains("guardd answered"), "{said}");
        assert_eq!(sent.lock().unwrap().len(), 1, "the other process's message never reaches the keys' agent");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// With `guardd` not answering, an end closed meanwhile is refused, not
    /// judged as a session's, while an open end is judged as a session's as
    /// before.
    #[test]
    fn a_closed_end_is_refused_when_guardd_does_not_answer() {
        let d = short_dir("silent");
        // A guardd that takes each ask and closes it unanswered.
        let at = d.join("g");
        let l = UnixListener::bind(&at).unwrap();
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                drop(c);
            }
        });
        let ask = |open: bool| {
            let (a, b) = UnixStream::pair().unwrap();
            let fd = a.as_raw_fd();
            let token = sockets::peer_token(fd).unwrap();
            let mut peer = Real::new(fd, &at);
            if !open {
                drop(b);
                (peer.ask(token), peer.closed())
            } else {
                let answer = (peer.ask(token), peer.closed());
                drop(b);
                answer
            }
        };
        assert_eq!(ask(true), (None, false), "an open end with guardd silent is judged as a session's");
        let (closed, own) = ask(false);
        assert!(
            own && matches!(&closed, Some(Answer::Refused { why }) if why.starts_with("the client closed its end of the connection before guardd's answer could be used")),
            "{closed:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `guardd`'s own refusal stands, its reason kept; any other answer is
    /// taken only while the end is the one named at the accept. An end
    /// closed meanwhile is the proxy's to say, as the client's close, with
    /// `guardd`'s refusal after it where it gave one, so that a closed end's
    /// own process is not said to be another's.
    #[test]
    fn a_closed_end_is_the_proxys_to_say_and_guardds_refusal_keeps_its_reason() {
        use std::io::{Read, Write};
        let d = short_dir("realask");
        // A stand-in guardd at `path` giving `answer` to every ask, once its
        // line is read.
        let answering = |path: &Path, answer: Answer| {
            let l = UnixListener::bind(path).unwrap();
            std::thread::spawn(move || {
                for mut c in l.incoming().flatten() {
                    let mut b = [0u8; 1];
                    while matches!(c.read(&mut b), Ok(1)) && b[0] != b'\n' {}
                    let _ = c.write_all(control::agent::line(&answer).as_bytes());
                }
            });
        };
        let (whole, refusing) = (d.join("w"), d.join("r"));
        answering(&whole, Answer::Whole {});
        answering(&refusing, Answer::Refused { why: "guardd's own reason".into() });
        let ask = |at: &Path, open: bool| {
            let (a, b) = UnixStream::pair().unwrap();
            let fd = a.as_raw_fd();
            let token = sockets::peer_token(fd).unwrap();
            let mut peer = Real::new(fd, at);
            if !open {
                drop(b);
                peer.ask(token)
            } else {
                let answer = peer.ask(token);
                drop(b);
                answer
            }
        };
        assert_eq!(ask(&whole, true), Some(Answer::Whole {}), "an open end's answer is guardd's");
        let closed = ask(&whole, false);
        assert!(
            matches!(&closed, Some(Answer::Refused { why }) if why.starts_with("the client closed its end of the connection before guardd's answer could be used")),
            "{closed:?}"
        );
        assert_eq!(ask(&refusing, true), Some(Answer::Refused { why: "guardd's own reason".into() }), "guardd's refusal stands");
        let closed = ask(&refusing, false);
        assert!(
            matches!(&closed, Some(Answer::Refused { why }) if why.starts_with("the client closed its end of the connection while guardd was asked") && why.ends_with("guardd refused it: guardd's own reason")),
            "the close said first, guardd's refusal kept after it: {closed:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The lines: nothing for a connection passed on whole or a session's
    /// plain sign-in; Guard's words for each refusal and ending.
    #[test]
    fn a_line_is_said_only_for_what_was_refused_or_ended() {
        let t = |how, refused, ended| Told { how: Some(how), token: None, passed: 1, refused, ended, untold: 0, signin: None };
        assert_eq!(line(&t(How::Whole, vec![], None)), None);
        assert_eq!(line(&t(How::Bound(Some("8.1".into())), vec![], None)), None);
        let fwd = line(&t(How::Bound(Some("8.1".into())), vec![Refusal::Forwarding], Some(Ending::Refused(Refusal::Forwarding)))).unwrap();
        assert!(fwd.starts_with("refused to forward the SSH agent from pid 0, ssh, in session 8.1 to another host (R-007)"), "{fwd}");
        assert!(!fwd.contains("what a sign-in does not need"), "the ending is not said twice: {fwd}");
        let add = line(&t(How::Bound(Some("8.1".into())), vec![Refusal::Add, Refusal::Lock], None)).unwrap();
        assert!(add.contains("it tried to add a key to your SSH agent; to lock or unlock your SSH agent"), "{add}");
        assert_eq!(
            line(&t(How::Bound(None), vec![], None)).unwrap(),
            "guardd did not answer, so pid 0 was judged as a session's connection: sign-ins work; forwarding, adding, removing and locking wait until guardd answers"
        );
        let unanswered = line(&t(How::Bound(None), vec![Refusal::Forwarding], Some(Ending::Refused(Refusal::Forwarding)))).unwrap();
        assert!(
            unanswered.starts_with("refused to forward the SSH agent from pid 0 (judged as a session's, since guardd did not answer) to another host (R-007)"),
            "{unanswered}"
        );
        assert!(line(&t(How::Refused("the process has ended".into()), vec![], None)).unwrap().ends_with("the process has ended"));
        for r in Refusal::ALL {
            assert!(line(&t(How::Bound(Some("8.1".into())), vec![r], Some(Ending::Refused(r)))).unwrap().contains("(R-007)"));
        }
        // A changed answer is not said as guardd's, since no answer, or the
        // proxy's own, may be the one it changed to.
        let changed = line(&t(How::Whole, vec![], Some(Ending::Changed { was: How::Whole, now: How::Bound(None) }))).unwrap();
        assert!(changed.ends_with("another process used it, and the answer for it was Bound(None), not Whole"), "{changed}");
    }

    /// A sign-in told is said nothing of; one that could not be told is
    /// said, with why, and that the sign-in itself went through.
    #[test]
    fn a_sign_in_that_could_not_be_told_is_said_and_one_that_was_is_not() {
        let t = |signin| Told { how: Some(How::Bound(Some("8.1".into()))), token: None, passed: 3, refused: vec![], ended: None, untold: 0, signin };
        assert_eq!(line(&t(None)), None);
        assert_eq!(line(&t(Some(Ok(())))), None);
        let said = line(&t(Some(Err("guardd could not be reached at /var/run/guard/agent.sock".into())))).unwrap();
        assert_eq!(
            said,
            "could not tell guardd which host key pid 0, ssh, in session 8.1 signed in to (guardd could not be reached at /var/run/guard/agent.sock); the sign-in itself went through"
        );
    }
}
