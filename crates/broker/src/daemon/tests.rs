//! Real sockets in folders of each test's own under `/tmp`, short enough
//! for a socket's name, with a stand-in `guardd` beside each daemon.

use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, Cursor, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use broker_wire::socket::{Ask, MAX_ASK_LINE, answer_line, ask_line};
use control::broker::{self as guardd, Membership};
use control::broker_store::Credential;
use guard_cred::{Failure, QUIT};
use model::{AgentKind, AgentTag, ProcessKey, Users};
use policy::broker::{AwsScope, GitHubScope};

use super::*;
use crate::config::{self, Config};
use crate::deps::{GrantsFile, GuarddSocket, SystemClock, UserDatabase};
use crate::places::{MAX_ARRIVING_PER_PROCESS, MAX_PER_ACCOUNT, MAX_PER_SESSION};
use crate::{STAND_IN_PREFIX, StandIn};

const HELPER: [u8; 20] = [7; 20];
const DECOY: &str = "DECOY-STORE-SECRET-not-a-real-one";
const GET: &[u8] = b"protocol=https\nhost=github.com\npath=acme/widgets.git\n\n";

fn me() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

fn moved_in() -> Scope {
    Scope::GitHub(GitHubScope { repositories: vec!["acme/widgets".into()], permissions: vec!["contents:read".into(), "contents:write".into()] })
}

/// The store's one credential: a decoy, this account's, by its user ID and
/// the GeneratedUID the user database gives it, for GitHub.
struct Decoy;

impl StoreReader for Decoy {
    fn credential_for(&self, provider: Provider) -> Result<Option<Opened>, StoreError> {
        let guid = control::broker_store::generated_uid(me()).read().unwrap();
        Ok((provider == Provider::GitHub).then(|| Credential { label: "decoy".into(), secret: DECOY.into(), owner_uid: Some(me()), owner_guid: Some(guid), move_in: Some(moved_in()) }).map(Opened::from))
    }
}

fn identity(session: Membership) -> guardd::Answer {
    guardd::Answer::Identity {
        session,
        signing_id: Some("guard-cred".into()),
        team_id: None,
        platform: false,
        cdhash: HELPER,
        valid_signature: true,
        debugged: false,
        debuggable: false,
    }
}

type Answers = fn(&guardd::Ask) -> guardd::Answer;

fn outside(ask: &guardd::Ask) -> guardd::Answer {
    match ask {
        guardd::Ask::Identity { .. } => identity(Membership::Outside),
        guardd::Ask::Refused { .. } => guardd::Answer::Recorded {},
    }
}

fn in_session(ask: &guardd::Ask) -> guardd::Answer {
    match ask {
        guardd::Ask::Identity { token } => identity(Membership::In(AgentTag {
            kind: AgentKind::ClaudeCode,
            session: "812.3".into(),
            root_token: ProcessToken { key: ProcessKey { pid: 812, generation: 3 }, users: ProcessToken::from_fields(*token).users },
            outer: None,
        })),
        guardd::Ask::Refused { .. } => guardd::Answer::Recorded {},
    }
}

fn unknown(ask: &guardd::Ask) -> guardd::Answer {
    match ask {
        guardd::Ask::Identity { .. } => identity(Membership::Unknown),
        guardd::Ask::Refused { .. } => guardd::Answer::NotRemembered {},
    }
}

/// A stand-in `guardd` at `path`, answering each question with `answers`'
/// line and keeping what it was asked.
fn stand_in_guardd(path: &Path, answers: Answers, asks: Arc<Mutex<Vec<guardd::Ask>>>) {
    let l = UnixListener::bind(path).unwrap();
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            let mut line = String::new();
            if BufReader::new(&c).read_line(&mut line).is_err() {
                continue;
            }
            let Ok(ask) = guardd::parse_ask(&line) else { continue };
            asks.lock().unwrap().push(ask.clone());
            let _ = (&c).write_all(guardd::line(&answers(&ask)).unwrap().as_bytes());
        }
    });
}

#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<Logged>>>);

impl Log for Lines {
    fn say(&self, what: Logged) {
        self.0.lock().unwrap().push(what);
    }
}

/// The real reader, except that read `at` on each connection, 0 being the
/// accept, names another process: a peer cannot be swapped mid-connection
/// in a host test, so this stands in for one that was.
struct Swapped {
    at: usize,
    reads: AtomicUsize,
}

impl Peer for Swapped {
    fn token(&self, c: &UnixStream) -> io::Result<ProcessToken> {
        let mut t = LocalPeerToken.token(c)?;
        if self.reads.fetch_add(1, Ordering::SeqCst) == self.at {
            t.key.pid += 1;
        }
        Ok(t)
    }
}

/// The real reader, except that `change` makes one of the asker's users
/// another: its real or effective user another account's, as a set-user-ID
/// copy of `guard-cred` run by another account would have it, or its audit
/// user another login's, as `sudo -u` from that login gives it, or none, as
/// a process started outside every login has. A host test can run none.
struct OtherUser {
    change: fn(&mut Users),
}

impl Peer for OtherUser {
    fn token(&self, c: &UnixStream) -> io::Result<ProcessToken> {
        let mut t = LocalPeerToken.token(c)?;
        (self.change)(&mut t.users);
        Ok(t)
    }
}

/// The real reader, except that each connection open is another process's, as
/// each `guard-cred`'s is.
struct Apart;

impl Peer for Apart {
    fn token(&self, c: &UnixStream) -> io::Result<ProcessToken> {
        use std::os::fd::AsRawFd;
        let mut t = LocalPeerToken.token(c)?;
        t.key.generation = u32::try_from(c.as_raw_fd()).unwrap();
        Ok(t)
    }
}

fn naming(helper: Option<[u8; 20]>) -> Arc<Mutex<Option<[u8; 20]>>> {
    Arc::new(Mutex::new(helper))
}

struct Setup {
    helper: Arc<Mutex<Option<[u8; 20]>>>,
    guardd: Option<Answers>,
    swap_at: Option<usize>,
    other_user: Option<OtherUser>,
    apart: bool,
    request_time: Duration,
}

impl Setup {
    /// The developer outside every session, asking Guard's own helper.
    fn new() -> Setup {
        Setup { helper: naming(Some(HELPER)), guardd: Some(outside), swap_at: None, other_user: None, apart: false, request_time: REQUEST_TIME }
    }
}

/// A daemon serving its own socket.
struct Running {
    dir: PathBuf,
    socket: PathBuf,
    asks: Arc<Mutex<Vec<guardd::Ask>>>,
    lines: Lines,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn start(name: &str, s: Setup) -> Running {
    let dir = PathBuf::from(format!("/tmp/gbrk-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let socket = dir.join("cred.sock");
    let listener = open_socket(&socket).unwrap();
    let guardd_path = dir.join("guardd.sock");
    let asks = Arc::<Mutex<Vec<guardd::Ask>>>::default();
    if let Some(answers) = s.guardd {
        stand_in_guardd(&guardd_path, answers, Arc::clone(&asks));
    }
    let lines = Lines::default();
    let log = lines.clone();
    let grants = GrantsFile { path: dir.join("broker-grants.json") };
    std::thread::spawn(move || {
        let guardd = GuarddSocket::new(guardd_path);
        let swapped = s.swap_at.map(|at| Swapped { at, reads: AtomicUsize::new(0) });
        let peer: &(dyn Peer + Sync) = match (&swapped, &s.other_user) {
            (Some(p), _) => p,
            (None, Some(p)) => p,
            (None, None) if s.apart => &Apart,
            (None, None) => &LocalPeerToken,
        };
        let d = Daemon {
            helper_cdhash: &|| *s.helper.lock().unwrap(),
            guardd: &guardd,
            store: &Decoy,
            accounts: &UserDatabase,
            grants: &grants,
            issuer: &StandIn,
            clock: &SystemClock,
            peer,
            log: &log,
            request_time: s.request_time,
        };
        serve(&listener, &d);
    });
    Running { dir, socket, asks, lines }
}

impl Running {
    fn git_get(&self) -> guard_cred::Outcome {
        guard_cred::run(&[OsString::from("get")], &mut Cursor::new(GET.to_vec()), &self.socket, guard_cred::DEADLINE)
    }

    /// `bytes` sent on a connection of their own, and the line that came
    /// back, if any.
    fn raw(&self, bytes: &[u8]) -> String {
        let mut c = UnixStream::connect(&self.socket).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let _ = c.write_all(bytes);
        let mut got = String::new();
        let _ = BufReader::new(&c).read_line(&mut got);
        got
    }

    /// `n` silent connections, each given its place.
    fn hold(&self, n: usize) -> Vec<UnixStream> {
        let before = self.asks().len();
        let held = (0..n).map(|_| UnixStream::connect(&self.socket).unwrap()).collect();
        let until = Instant::now() + Duration::from_secs(5);
        while self.asks().len() < before + n && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        // From the last answer to the place it gives.
        std::thread::sleep(Duration::from_millis(200));
        held
    }

    /// The line that comes back on a connection that asks nothing.
    fn unasked(&self) -> String {
        let c = UnixStream::connect(&self.socket).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut got = String::new();
        let _ = BufReader::new(&c).read_line(&mut got);
        got
    }

    /// Every line logged, once there are at least `n`.
    fn logged(&self, n: usize) -> Vec<Logged> {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            let l = self.lines.0.lock().unwrap().clone();
            if l.len() >= n || Instant::now() >= until {
                return l;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn asks(&self) -> Vec<guardd::Ask> {
        self.asks.lock().unwrap().clone()
    }
}

fn unavailable() -> String {
    answer_line(&Answer::Refused { reason: Reason::Unavailable }).unwrap()
}

fn refused_as(reason: Reason, out: &guard_cred::Outcome) {
    assert_eq!(out.stdout, QUIT, "{}", String::from_utf8_lossy(&out.stdout));
    assert_eq!(out.stderr, Failure::Refused(reason).line(), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn a_developer_is_granted_end_to_end_through_guard_cred() {
    let r = start("granted", Setup::new());
    let out = r.git_get();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!((out.code, out.stderr.as_slice()), (0, &b""[..]), "{stdout}");
    assert!(stdout.contains("username=x-access-token\n"), "{stdout}");
    let password = stdout.lines().find_map(|l| l.strip_prefix("password=")).unwrap_or_else(|| panic!("no password: {stdout}"));
    assert!(password.starts_with(STAND_IN_PREFIX), "{password}");
    assert_eq!(r.logged(1), [Logged::Granted { delivered: true }]);

    let asks = r.asks();
    let [guardd::Ask::Identity { token }, guardd::Ask::Identity { token: again }] = asks[..] else { panic!("{asks:?}") };
    assert_eq!(token, again, "asked at the accept, for its place, and again once its request is read");
    let token = ProcessToken::from_fields(token);
    assert_eq!((token.key.pid, token.users.euid), (std::process::id(), me()), "the asker's own token, read from its connection");
}

#[test]
fn a_session_is_refused_and_reported_to_guardd_exactly_once() {
    let r = start("session", Setup { guardd: Some(in_session), ..Setup::new() });
    refused_as(Reason::NothingGranted, &r.git_get());
    assert_eq!(r.logged(1), [Logged::Refused { reason: Reason::NothingGranted, cause: None, delivered: true }]);
    let refused: Vec<_> = r.asks().into_iter().filter(|a| matches!(a, guardd::Ask::Refused { .. })).collect();
    let [guardd::Ask::Refused { token, reason: Refusal::NoGrant }] = refused[..] else { panic!("{refused:?}") };
    assert_eq!(ProcessToken::from_fields(token).key.pid, std::process::id());
}

#[test]
fn guardd_absent_is_unavailable_and_guard_cred_quits() {
    let r = start("no-guardd", Setup { guardd: None, ..Setup::new() });
    refused_as(Reason::Unavailable, &r.git_get());
    assert_eq!(r.logged(1), [Logged::Refused { reason: Reason::Unavailable, cause: Some(Cause::GuarddUnreachable), delivered: true }]);
}

/// The helper named is the one `Setup::new` grants to, so only the
/// configuration's absence or untrust refuses here.
#[test]
fn a_missing_or_untrusted_configuration_is_unavailable() {
    if me() == 0 {
        return;
    }
    let dir = PathBuf::from(format!("/tmp/gbrk-cfg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir(&dir).unwrap();
    let path = dir.join("broker.json");
    let absent = config::read(&path);
    fs::write(&path, format!(r#"{{"version":1,"helper_cdhash":"{}"}}"#, "07".repeat(20))).unwrap();
    let untrusted = config::read(&path);
    let _ = fs::remove_dir_all(&dir);
    assert_eq!((absent, untrusted), (Config::Absent, Config::Untrusted));

    for (name, c) in [("cfg-absent", absent), ("cfg-untrusted", untrusted)] {
        let r = start(name, Setup { helper: naming(c.helper_cdhash()), ..Setup::new() });
        refused_as(Reason::Unavailable, &r.git_get());
        assert_eq!(r.logged(1), [Logged::Refused { reason: Reason::Unavailable, cause: Some(Cause::NoHelper), delivered: true }], "{name}");
        assert!(r.asks().is_empty(), "{name}: nothing to check guardd's answer against");
    }
}

#[test]
fn the_helper_is_asked_for_each_request_so_one_configured_later_is_served() {
    let helper = naming(None);
    let r = start("later", Setup { helper: Arc::clone(&helper), ..Setup::new() });
    refused_as(Reason::Unavailable, &r.git_get());
    *helper.lock().unwrap() = Some(HELPER);
    assert!(String::from_utf8_lossy(&r.git_get().stdout).contains(STAND_IN_PREFIX));
    *helper.lock().unwrap() = Some([8; 20]);
    refused_as(Reason::NotEligible, &r.git_get());
}

#[test]
fn a_configuration_read_again_is_said_in_plain_words() {
    let said = |to, kept| Logged::Reread(config::Changed { to, kept }).text();
    assert_eq!(said(Config::Helper(HELPER), false), "the configuration changed: the helper is configured");
    assert_eq!(said(Config::Malformed, true), "the configuration changed: the configuration is malformed, so the last good one is kept");
    assert_eq!(said(Config::Untrusted, false), "the configuration changed: the configuration is not root's alone, so every request is refused as unavailable");
    assert_eq!(Logged::Started(Config::Absent).text(), "listening; there is no configuration, so every request is refused as unavailable");
}

#[test]
fn a_malformed_request_is_answered_unavailable_and_never_judged() {
    let r = start("malformed", Setup::new());
    let cases: [(&[u8], WireError); 5] = [
        (b"not json\n", WireError::NotJson),
        (b"\xff\xfe{}\n", WireError::NotJson),
        (b"{\"op\":\"forget\"}\n", WireError::NotRecognised),
        (b"{\"op\":\"credential\",\"target\":null,\"requested\":{\"provider\":\"ssh\",\"principals\":[\"deploy\"]}}\n", WireError::SshNotServedHere),
        (b"{\"op\":\"credential\",\"target\":\"a\\u0007b\",\"requested\":{\"provider\":\"aws\",\"role\":\"r\",\"session_policy\":null}}\n", WireError::ControlCharacter),
    ];
    for (i, (bytes, why)) in cases.into_iter().enumerate() {
        assert_eq!(r.raw(bytes), unavailable(), "{why:?}");
        assert_eq!(r.logged(i + 1).get(i), Some(&Logged::Malformed(why)));
        assert_eq!(r.asks().len(), i + 1, "for the connection's place alone");
    }
}

#[test]
fn an_over_long_request_is_answered_unavailable() {
    let r = start("long", Setup::new());
    assert_eq!(r.raw(&vec![b'x'; MAX_ASK_LINE + 1]), unavailable(), "no end of line");
    let long = format!(r#"{{"op":"credential","target":"{}","requested":{{"provider":"aws","role":"r","session_policy":null}}}}"#, "x".repeat(MAX_ASK_LINE)) + "\n";
    assert_eq!(r.raw(long.as_bytes()), unavailable(), "a whole line, too long");
    assert_eq!(r.logged(2), [Logged::Malformed(WireError::TooLong); 2]);
    assert_eq!(r.asks().len(), 2, "for each connection's place alone");
}

#[test]
fn a_request_that_does_not_arrive_in_time_is_closed_unanswered() {
    let r = start("slow", Setup { request_time: Duration::from_millis(300), ..Setup::new() });
    assert_eq!(r.raw(b"{\"op\""), "");
    assert_eq!(r.logged(1), [Logged::RequestUnread]);
}

/// Each read frees a little room, which is no new time to be waited for.
#[test]
fn an_answer_read_a_little_at_a_time_is_ended_in_time() {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    let reader = std::thread::spawn(move || {
        let mut buf = [0u8; 64];
        while theirs.read(&mut buf).is_ok_and(|n| n > 0) {
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    // Longer than a socket's own buffer.
    let answer = Answer::Granted { issued: Issued::GitHub { token: "t".repeat(15_000) }, expires_unix: broker_wire::Expiry::new(1_900_000_000).unwrap() };
    let began = Instant::now();
    assert!(!write_answer(&ours, &answer, Duration::from_millis(300)));
    let took = began.elapsed();
    drop(ours);
    reader.join().unwrap();
    assert!(took < Duration::from_millis(1500), "{took:?}");
}

/// Each byte that arrives gives a request no more time.
#[test]
fn a_request_that_trickles_in_is_closed_in_time() {
    let r = start("trickle", Setup { request_time: Duration::from_millis(300), ..Setup::new() });
    let mut c = UnixStream::connect(&r.socket).unwrap();
    let began = Instant::now();
    while c.write_all(b" ").is_ok() {
        assert!(began.elapsed() < Duration::from_secs(5), "still open");
        std::thread::sleep(Duration::from_millis(30));
    }
    assert_eq!(r.logged(1), [Logged::RequestUnread]);
}

/// A socket that never listened refuses every accept.
#[test]
fn an_accept_that_keeps_failing_is_said() {
    let (never, _) = UnixStream::pair().unwrap();
    let l = UnixListener::from(std::os::fd::OwnedFd::from(never));
    let lines = Lines::default();
    let log = lines.clone();
    std::thread::spawn(move || {
        let guardd = GuarddSocket::new(PathBuf::from("/nowhere"));
        let grants = GrantsFile { path: PathBuf::from("/nowhere") };
        let d = Daemon {
            helper_cdhash: &|| None,
            guardd: &guardd,
            store: &Decoy,
            accounts: &UserDatabase,
            grants: &grants,
            issuer: &StandIn,
            clock: &SystemClock,
            peer: &LocalPeerToken,
            log: &log,
            request_time: REQUEST_TIME,
        };
        serve(&l, &d);
    });
    let until = Instant::now() + Duration::from_secs(5);
    while lines.0.lock().unwrap().is_empty() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(matches!(lines.0.lock().unwrap().first(), Some(Logged::NotAccepted(Some(_)))));
}

/// As long as a real token: a line that grew to hold one would leave its
/// shorter self behind.
#[test]
fn an_answers_line_is_wiped_once_written() {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    let token = "DECOY-ISSUED".repeat(90);
    let answer = Answer::Granted { issued: Issued::GitHub { token: token.clone() }, expires_unix: broker_wire::Expiry::new(1_900_000_000).unwrap() };
    let seen = crate::wipe::freed::holding("DECOY-ISSUED", || assert!(write_answer(&ours, &answer, WRITE_TIME)));
    drop(ours);
    let mut got = String::new();
    theirs.read_to_string(&mut got).unwrap();
    assert!(got.contains(&token), "written before it is wiped: {got}");
    assert_eq!(seen, 0);
}

/// What was put in the line before the part that did not fit.
#[test]
fn an_answer_too_long_for_its_line_leaves_no_part_of_itself() {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    let issued = Issued::Aws { access_key_id: "DECOY-ISSUED".into(), secret_access_key: "s".into(), session_token: "t".repeat(broker_wire::socket::MAX_ANSWER_LINE) };
    let answer = Answer::Granted { issued, expires_unix: broker_wire::Expiry::new(1_900_000_000).unwrap() };
    let seen = crate::wipe::freed::holding("DECOY-ISSUED", || assert!(!write_answer(&ours, &answer, WRITE_TIME)));
    drop(ours);
    let mut got = String::new();
    theirs.read_to_string(&mut got).unwrap();
    assert_eq!((got, seen), (unavailable(), 0));
}

#[test]
fn each_accounts_open_connections_are_capped() {
    let r = start("cap", Setup { apart: true, request_time: Duration::from_secs(30), ..Setup::new() });
    let mut held = r.hold(MAX_PER_ACCOUNT);
    assert_eq!(r.unasked(), unavailable(), "told, unread");
    assert_eq!(r.logged(1), [Logged::AtCapacity(Share::Account)]);

    held.pop();
    let until = Instant::now() + Duration::from_secs(5);
    while !String::from_utf8_lossy(&r.git_get().stdout).contains("password=") {
        assert!(Instant::now() < until, "no place came back: {:?}", r.logged(1));
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(held);
}

/// Eight at once while `guardd` is slow to say whose the first are.
#[test]
fn one_process_connecting_in_a_loop_leaves_places_for_others() {
    fn slow(ask: &guardd::Ask) -> guardd::Answer {
        std::thread::sleep(Duration::from_millis(1500));
        outside(ask)
    }
    let r = start("loop", Setup { guardd: Some(slow), ..Setup::new() });
    let _held: Vec<UnixStream> = (0..MAX_PER_ACCOUNT).map(|_| UnixStream::connect(&r.socket).unwrap()).collect();
    let refused = MAX_PER_ACCOUNT - MAX_ARRIVING_PER_PROCESS;
    assert_eq!(r.logged(refused)[..refused], vec![Logged::AtCapacity(Share::Process); refused]);
}

/// Two sessions of silent connections fill every place an account's sessions
/// have, and give back every one they took to arrive.
#[test]
fn an_accounts_sessions_holding_every_place_they_can_leave_the_developer_served() {
    static PLACED: AtomicUsize = AtomicUsize::new(0);
    fn two_sessions_then_the_developer(ask: &guardd::Ask) -> guardd::Answer {
        let guardd::Ask::Identity { token } = ask else { return guardd::Answer::Recorded {} };
        let session = match PLACED.fetch_add(1, Ordering::SeqCst) / MAX_PER_SESSION {
            0 => "1.1",
            1 => "2.1",
            _ => return outside(ask),
        };
        identity(Membership::In(AgentTag { kind: AgentKind::ClaudeCode, session: session.into(), root_token: ProcessToken::from_fields(*token), outer: None }))
    }
    let r = start("two", Setup { guardd: Some(two_sessions_then_the_developer), apart: true, request_time: Duration::from_secs(30), ..Setup::new() });
    let held = r.hold(2 * MAX_PER_SESSION);
    assert_eq!(held.len(), MAX_PER_ACCOUNT, "as many as may arrive at once");
    let out = r.git_get();
    assert!(String::from_utf8_lossy(&out.stdout).contains(STAND_IN_PREFIX), "{}", String::from_utf8_lossy(&out.stderr));
}

/// A session's silent connections fill its own places, never those its
/// developer's helper is served from.
#[test]
fn a_session_holding_every_place_it_can_leaves_the_developer_served() {
    static DEVELOPER: AtomicBool = AtomicBool::new(false);
    fn either(ask: &guardd::Ask) -> guardd::Answer {
        if DEVELOPER.load(Ordering::SeqCst) { outside(ask) } else { in_session(ask) }
    }
    let r = start("hold", Setup { guardd: Some(either), apart: true, request_time: Duration::from_secs(30), ..Setup::new() });
    let held = r.hold(MAX_PER_SESSION);
    for i in 0..2 * MAX_PER_ACCOUNT {
        assert_eq!(r.unasked(), unavailable());
        assert_eq!(r.logged(i + 1).get(i), Some(&Logged::AtCapacity(Share::Session)));
    }
    DEVELOPER.store(true, Ordering::SeqCst);
    let out = r.git_get();
    assert!(String::from_utf8_lossy(&out.stdout).contains(STAND_IN_PREFIX), "{}", String::from_utf8_lossy(&out.stderr));
    DEVELOPER.store(false, Ordering::SeqCst);
    assert_eq!(r.git_get().stdout, QUIT, "and the session's own is still not");

    // The session's places come back as its connections end.
    drop(held);
    let until = Instant::now() + Duration::from_secs(5);
    while r.git_get().stderr != Failure::Refused(Reason::NothingGranted).line() {
        assert!(Instant::now() < until, "no place came back");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// `guardd` not reached puts nobody in the developer's place, and is waited
/// for once, not once for the place and again for the request.
#[test]
fn guardd_not_reached_gives_no_developers_place_and_one_wait() {
    let r = start("untold", Setup { guardd: None, apart: true, request_time: Duration::from_secs(30), ..Setup::new() });
    let began = Instant::now();
    refused_as(Reason::Unavailable, &r.git_get());
    assert!(began.elapsed() < 2 * crate::deps::REACH_WAIT, "{:?}", began.elapsed());
    let _held: Vec<UnixStream> = (0..MAX_PER_SESSION).map(|_| UnixStream::connect(&r.socket).unwrap()).collect();
    std::thread::sleep(crate::deps::REACH_WAIT + Duration::from_millis(500));
    assert_eq!(r.unasked(), unavailable());
    assert_eq!(r.logged(2)[1], Logged::AtCapacity(Share::Session));
}

#[test]
fn the_socket_is_open_to_every_account_in_a_folder_only_its_owner_writes() {
    let dir = PathBuf::from(format!("/tmp/gbrk-mode-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let path = dir.join("cred.sock");
    let l = open_socket(&path).unwrap();
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let (socket, folder) = (mode(&path), mode(&dir));
    drop(l);
    let _ = fs::remove_dir_all(&dir);
    assert_eq!((socket, folder), (0o666, 0o755));
}

/// `guard-broker` binds its socket in a slot of its own, never `guardd`'s.
#[test]
fn the_socket_is_bound_in_a_slot_apart_from_guardds() {
    assert_ne!(control::paths::BROKER_SLOT, control::paths::SOCKET_SLOT);
    let dir = PathBuf::from(format!("/tmp/gbrk-slot-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let l = open_socket(&dir.join("cred.sock")).unwrap();
    let bound = dir.join("slots").join(control::paths::BROKER_SLOT).join("cred.sock");
    let listens = sockets::listens_at(std::process::id() as i32, &bound.to_string_lossy());
    drop(l);
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(listens, Some(true), "bound at {}", bound.display());
}

#[test]
fn the_store_secret_reaches_no_answer_and_no_log_line() {
    let aws = ask_line(&Ask::Credential { target: None, requested: Scope::Aws(AwsScope { role: "decoy-role".into(), session_policy: None }) }).unwrap();
    let mut seen: Vec<String> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    let mut issued = Vec::new();
    for (name, s) in [
        ("decoy-developer", Setup::new()),
        ("decoy-session", Setup { guardd: Some(in_session), ..Setup::new() }),
        ("decoy-unknown", Setup { guardd: Some(unknown), ..Setup::new() }),
        ("decoy-no-guardd", Setup { guardd: None, ..Setup::new() }),
        ("decoy-no-helper", Setup { helper: naming(None), ..Setup::new() }),
        ("decoy-swapped", Setup { swap_at: Some(2), ..Setup::new() }),
    ] {
        let r = start(name, s);
        let out = r.git_get();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        issued.extend(stdout.lines().filter_map(|l| l.strip_prefix("password=")).map(str::to_owned));
        seen.extend([stdout, String::from_utf8_lossy(&out.stderr).into_owned()]);
        seen.push(r.raw(aws.as_bytes()));
        seen.push(r.raw(b"not json\n"));
        let logged = r.logged(3);
        assert_eq!(logged.len(), 3, "{name}: one line for each request: {logged:?}");
        lines.extend(logged.into_iter().map(|l| line(&l.text())));
    }
    assert_eq!(issued.len(), 1, "the developer alone is granted");
    for text in seen.iter().chain(&lines) {
        assert!(!text.contains(DECOY), "{text}");
    }
    for l in &lines {
        assert!(!issued.iter().any(|t| l.contains(t.as_str())), "an issued token logged: {l}");
        assert!(l.starts_with("guard-broker: ") && l.ends_with('\n') && l.matches('\n').count() == 1, "{l:?}");
    }
}

/// Each of the three reads, swapped in turn: at the accept or after the
/// request, the request is never judged, `guardd` having been asked for the
/// connection's place alone; just before the answer, the decision was made
/// and its grant withheld.
#[test]
fn a_peer_that_changes_during_its_request_is_refused() {
    for at in 0..3 {
        let r = start(&format!("swap-{at}"), Setup { swap_at: Some(at), ..Setup::new() });
        refused_as(Reason::Unavailable, &r.git_get());
        assert_eq!(r.logged(1), [Logged::PeerChanged], "read {at}");
        assert_eq!(r.asks().len(), 1 + usize::from(at == 2), "read {at}");
    }
}

/// The asker's real, effective and audit users, read from its connection,
/// must each be the credential's owner: any one another account's, or no
/// audit user at all, is refused as another account's helper is, and
/// only no audit user is named in the line. This test's own process
/// has its login's audit user, which is its own.
#[test]
fn an_asker_whose_real_effective_or_audit_user_differs_is_refused() {
    type Change = (&'static str, fn(&mut Users));
    let changes: [Change; 4] = [
        ("ruid", |u| u.ruid += 1),
        ("euid", |u| u.euid += 1),
        ("auid", |u| u.auid += 1),
        ("noauid", |u| u.auid = u32::MAX),
    ];
    for (name, change) in changes {
        let r = start(name, Setup { other_user: Some(OtherUser { change }), ..Setup::new() });
        refused_as(Reason::NothingGranted, &r.git_get());
        let cause = (name == "noauid").then_some(Cause::NoAuditUser);
        assert_eq!(r.logged(1), [Logged::Refused { reason: Reason::NothingGranted, cause, delivered: true }], "{name}");
    }
}

/// A refusal for no audit user says so, in the words of the closed
/// set, so that a cron job or a system launchd job that has lost service is
/// told from nothing having been moved in; a refusal that has another
/// cause, or that is for an unknown asker, keeps that one.
#[test]
fn a_refusal_for_no_audit_user_names_it_and_one_for_another_cause_keeps_its_own() {
    let noauid = || Some(OtherUser { change: |u| u.auid = u32::MAX });
    let said = line(&Logged::Refused { reason: Reason::NothingGranted, cause: Some(Cause::NoAuditUser), delivered: true }.text());
    assert_eq!(said, "guard-broker: refused a request (nothing_granted): the asker has no audit user ID, so it was started outside every login\n");
    let r = start("noauid-session", Setup { guardd: Some(in_session), other_user: noauid(), ..Setup::new() });
    refused_as(Reason::NothingGranted, &r.git_get());
    assert_eq!(r.logged(1), [Logged::Refused { reason: Reason::NothingGranted, cause: Some(Cause::NoAuditUser), delivered: true }]);
    let r = start("noauid-no-guardd", Setup { guardd: None, other_user: noauid(), ..Setup::new() });
    refused_as(Reason::Unavailable, &r.git_get());
    assert_eq!(r.logged(1), [Logged::Refused { reason: Reason::Unavailable, cause: Some(Cause::GuarddUnreachable), delivered: true }]);
    let r = start("noauid-unknown", Setup { guardd: Some(unknown), other_user: noauid(), ..Setup::new() });
    refused_as(Reason::NotEligible, &r.git_get());
    assert_eq!(r.logged(1), [Logged::Refused { reason: Reason::NotEligible, cause: None, delivered: true }]);
}

#[test]
fn no_core_file_can_be_written() {
    forbid_core_files().unwrap();
    let mut r = libc::rlimit { rlim_cur: 1, rlim_max: 1 };
    // SAFETY: a writable rlimit for the call.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut r) }, 0);
    assert_eq!((r.rlim_cur, r.rlim_max), (0, 0));
}

/// The longest answer, taken a little at a time: each write alone is in
/// time, the whole is not, and it is given up.
#[test]
fn an_answer_has_one_time_limit_however_slowly_it_is_read() {
    let issued = Answer::Granted {
        issued: Issued::Aws { access_key_id: "a".into(), secret_access_key: "b".into(), session_token: "t".repeat(15_000) },
        expires_unix: broker_wire::Expiry::new(1_800_000_000).unwrap(),
    };
    let (ours, theirs) = UnixStream::pair().unwrap();
    let reader = std::thread::spawn(move || {
        let (mut theirs, mut buf) = (theirs, [0u8; 1024]);
        while theirs.read(&mut buf).is_ok_and(|n| n > 0) {
            std::thread::sleep(Duration::from_millis(500));
        }
    });
    let began = std::time::Instant::now();
    assert!(!write_answer(&ours, &issued, WRITE_TIME), "not written whole in time");
    assert!(began.elapsed() < WRITE_TIME * 3 / 2, "{:?}", began.elapsed());
    drop(ours);
    reader.join().unwrap();
}
