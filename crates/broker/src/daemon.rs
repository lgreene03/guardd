//! The socket `guard-cred` asks on: a blocking accept loop, a thread for
//! each connection, the connections of each account and of each session
//! capped ([`crate::places`]), and one request read, decided and answered on
//! each. What it says on standard error comes
//! from a closed set, [`Logged`], so no request, token or secret reaches it.

use std::cell::Cell;
use std::io::{self, Read};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use broker_wire::socket::{self as wire, Answer, Issued, Reason, WireError};
use model::ProcessToken;
use policy::broker::{Provider, Refusal, Scope};

use crate::config::{Changed, Config};
use crate::deps::set_deadline;
use crate::places::{Holder, Open, Share};
use crate::wipe::{Spent, wipe};
use crate::{Accounts, Clock, Deps, GrantsReader, Guardd, Issuer, NotIssued, Opened, PeerFacts, StoreError, StoreReader, Unreachable, Untrusted, decide_request, has_no_audit_user, holds_no_grant, peer_consistent};

#[cfg(all(test, target_os = "macos"))]
mod tests;

/// How long a request has, in all, to arrive.
pub const REQUEST_TIME: Duration = Duration::from_secs(2);
/// How long the whole answer has to be written, however slowly it is read.
pub const WRITE_TIME: Duration = Duration::from_secs(2);

/// No core file, which could hold a secret, is ever written for this
/// process.
pub fn forbid_core_files() -> io::Result<()> {
    let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: a valid rlimit, read for the length of the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Listen at `path`, in a folder [`sockets::listen`] makes or checks.
pub fn open_socket(path: &Path) -> io::Result<UnixListener> {
    // Open to every account on purpose: the developer's own guard-cred must
    // reach it, each asker is told apart by its audit token rather than by
    // this mode, and the folder, root's alone, keeps the socket from being
    // replaced.
    sockets::listen(path, control::paths::BROKER_SLOT, sockets::Reach::Anyone).map(|(l, _)| l)
}

/// Reads the audit token of the process at the other end of a connection.
pub trait Peer {
    fn token(&self, c: &UnixStream) -> io::Result<ProcessToken>;
}

/// `LOCAL_PEERTOKEN`, which names whichever process last sent or read on
/// the other end, so each connection's is read three times.
#[cfg(target_os = "macos")]
pub struct LocalPeerToken;

#[cfg(target_os = "macos")]
impl Peer for LocalPeerToken {
    fn token(&self, c: &UnixStream) -> io::Result<ProcessToken> {
        use std::os::fd::AsRawFd;
        sockets::peer_token(c.as_raw_fd())
    }
}

/// Where [`Logged`] lines go.
pub trait Log {
    fn say(&self, what: Logged);
}

/// `text`, a [`Logged`]'s, as a line of standard error.
pub fn line(text: &str) -> String {
    format!("guard-broker: {text}\n")
}

/// Everything the daemon says, at most once for each connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Logged {
    Started(Config),
    Reread(Changed),
    NoCoreLimit,
    NotListening(Option<i32>),
    NotAccepted(Option<i32>),
    AtCapacity(Share),
    PeerUnreadable,
    PeerChanged,
    RequestUnread,
    Malformed(WireError),
    Granted { delivered: bool },
    Refused { reason: Reason, cause: Option<Cause>, delivered: bool },
}

/// What a decision's surroundings failed at, as far as the daemon saw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    NoHelper,
    GuarddUnreachable,
    GuarddOutOfKind,
    StoreUnreadable,
    GrantsUnusable,
    NotIssued,
    NoAuditUser,
}

impl Cause {
    fn text(self) -> &'static str {
        match self {
            Cause::NoHelper => "no trusted configuration names the helper",
            Cause::GuarddUnreachable => "guardd could not be reached",
            Cause::GuarddOutOfKind => "guardd did not answer in kind",
            Cause::StoreUnreadable => "the store could not be read or trusted",
            Cause::GrantsUnusable => "the grants file is untrusted or holds an entry",
            Cause::NotIssued => "the provider issued nothing",
            Cause::NoAuditUser => "the asker has no audit user ID, so it was started outside every login",
        }
    }
}

fn reason_name(r: Reason) -> &'static str {
    match r {
        Reason::NotEligible => "not_eligible",
        Reason::NothingGranted => "nothing_granted",
        Reason::Unavailable => "unavailable",
    }
}

/// What a configuration read means for requests; `kept` where the last good
/// one stays in use.
fn configured(c: Config, kept: bool) -> String {
    let what = match c {
        Config::Helper(_) => return "the helper is configured".to_owned(),
        Config::Absent => "there is no configuration",
        Config::Untrusted => "the configuration is not root's alone",
        Config::Malformed => "the configuration is malformed",
    };
    let so = if kept { "the last good one is kept" } else { "every request is refused as unavailable" };
    format!("{what}, so {so}")
}

impl Logged {
    pub fn text(self) -> String {
        let unwritten = |delivered: bool| if delivered { "" } else { "; the answer could not be written" };
        match self {
            Logged::Started(c) => format!("listening; {}", configured(c, false)),
            Logged::Reread(c) => format!("the configuration changed: {}", configured(c.to, c.kept)),
            Logged::NoCoreLimit => "core files could not be turned off, so it will not run".to_owned(),
            Logged::NotListening(errno) => format!("could not listen on its socket (errno {})", errno.unwrap_or(0)),
            Logged::NotAccepted(errno) => format!("could not accept a connection (errno {})", errno.unwrap_or(0)),
            Logged::AtCapacity(Share::Process) => "refused a connection unread: its process has as many waiting to be placed as it may".to_owned(),
            Logged::AtCapacity(Share::Account) => "refused a connection unread: its account holds every place it may".to_owned(),
            Logged::AtCapacity(Share::Session) => "refused a connection unread: its session, or its account's sessions together, hold every place they may".to_owned(),
            Logged::PeerUnreadable => "refused a request: the asker's audit token could not be read".to_owned(),
            Logged::PeerChanged => "refused a request: the process at the other end changed during it".to_owned(),
            Logged::RequestUnread => "closed a connection: no whole request arrived in time".to_owned(),
            Logged::Malformed(e) => format!("refused a malformed request: {}", e.text()),
            Logged::Granted { delivered } => format!("granted a credential{}", unwritten(delivered)),
            Logged::Refused { reason, cause, delivered } => {
                let cause = cause.map_or(String::new(), |c| format!(": {}", c.text()));
                format!("refused a request ({}){cause}{}", reason_name(reason), unwritten(delivered))
            }
        }
    }
}

/// Everything one daemon answers with.
pub struct Daemon<'a> {
    /// The installed `guard-cred`'s code directory hash, asked for each
    /// request; `None` when no trusted configuration names one.
    pub helper_cdhash: &'a (dyn Fn() -> Option<[u8; 20]> + Sync),
    pub guardd: &'a (dyn Guardd + Sync),
    pub store: &'a (dyn StoreReader + Sync),
    pub accounts: &'a (dyn Accounts + Sync),
    pub grants: &'a (dyn GrantsReader + Sync),
    pub issuer: &'a (dyn Issuer + Sync),
    pub clock: &'a (dyn Clock + Sync),
    pub peer: &'a (dyn Peer + Sync),
    pub log: &'a (dyn Log + Sync),
    pub request_time: Duration,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A place given back however its connection ends.
struct Place<'a> {
    open: &'a Mutex<Open>,
    uid: u32,
    holder: Holder,
}

impl<'a> Place<'a> {
    fn take(open: &'a Mutex<Open>, uid: u32, holder: Holder) -> Result<Place<'a>, Share> {
        // Made only once a place is taken, since dropping one gives it back.
        lock(open).take(uid, &holder).map(|()| Place { open, uid, holder })
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        lock(self.open).give(self.uid, &self.holder);
    }
}

/// Serve `l` for as long as it accepts. Each connection's asker is read at
/// the accept, and one there is no place for is refused unread.
pub fn serve(l: &UnixListener, d: &Daemon<'_>) {
    let open = Mutex::new(Open::default());
    std::thread::scope(|s| {
        for c in l.incoming() {
            let c = match c {
                Ok(c) => c,
                Err(e) => {
                    d.log.say(Logged::NotAccepted(e.raw_os_error()));
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
            };
            let Ok(first) = d.peer.token(&c) else {
                d.log.say(Logged::PeerUnreadable);
                continue;
            };
            let uid = first.users.euid;
            let arriving = match Place::take(&open, uid, Holder::Arriving(first.key)) {
                Ok(place) => place,
                Err(share) => {
                    full(&c);
                    d.log.say(Logged::AtCapacity(share));
                    continue;
                }
            };
            // Should the thread not start, the closure, its place and its
            // connection with it, is dropped: the place given back and the
            // connection closed.
            let _ = std::thread::Builder::new().name("guard-broker-request".into()).spawn_scoped(s, move || {
                d.log.say(place_and_answer(c, first, arriving, d));
            });
        }
    });
}

/// Tells the asker that it is not served now, so that it does not take a
/// closed connection for a broker that is broken. Never waited for: this
/// connection holds no place.
fn full(c: &UnixStream) {
    write_answer(c, &Answer::Refused { reason: Reason::Unavailable }, Duration::ZERO);
}

/// `guardd` is asked whose the connection is before a byte of it is read, so
/// that one which stays silent holds a place of its own session's, never the
/// developer's. The request is judged by a second answer, once it is read.
fn place_and_answer(c: UnixStream, first: ProcessToken, arriving: Place<'_>, d: &Daemon<'_>) -> Logged {
    let helper_cdhash = (d.helper_cdhash)().filter(|h| *h != [0; 20]);
    // With no helper to check an answer against, everyone is refused.
    let told = helper_cdhash.map(|_| d.guardd.identity(first.fields()));
    let guardd_reached = told != Some(Err(Unreachable));
    let holder = Holder::from_answer(told.and_then(Result::ok));
    let placed = Place::take(arriving.open, arriving.uid, holder);
    drop(arriving);
    let _place = match placed {
        Ok(place) => place,
        Err(share) => {
            full(&c);
            return Logged::AtCapacity(share);
        }
    };
    answer_one(c, first, helper_cdhash, guardd_reached, d)
}

enum Unread {
    TooLong,
    NotText,
    Short,
}

/// One request line, its end of line included, within `within` however it
/// trickles in.
fn read_request(c: &mut UnixStream, within: Duration) -> Result<String, Unread> {
    let until = Instant::now() + within;
    let mut line = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Unread::Short);
        }
        set_deadline(c.set_read_timeout(Some(left))).map_err(|_| Unread::Short)?;
        let n = match c.read(&mut buf) {
            Ok(0) => return Err(Unread::Short),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Unread::Short),
        };
        line.extend_from_slice(&buf[..n]);
        if let Some(end) = line.iter().position(|&b| b == b'\n') {
            line.truncate(end + 1);
            return String::from_utf8(line).map_err(|_| Unread::NotText);
        }
        if line.len() > wire::MAX_ASK_LINE {
            return Err(Unread::TooLong);
        }
    }
}

/// The answer written within `within`; false if it was not, or was not this
/// one.
fn write_answer(c: &UnixStream, a: &Answer, within: Duration) -> bool {
    let unavailable = || wire::answer_line(&Answer::Refused { reason: Reason::Unavailable }).expect("a refusal always fits its line");
    let (mut line, whole) = match wire::answer_line(a) {
        Ok(l) => (l, true),
        Err(_) => (unavailable(), false),
    };
    let written = control::write::write_within(c, line.as_bytes(), within).is_ok();
    wipe(&mut line);
    written && whole
}

fn refuse(c: &UnixStream, why: Logged) -> Logged {
    write_answer(c, &Answer::Refused { reason: Reason::Unavailable }, WRITE_TIME);
    why
}

/// One request on `c`, whose connector was `first`, answered: the asker
/// read again after its request and before its answer, and refused unless
/// all three reads name one process. `guardd` not reached a moment ago is not
/// asked again, so that an asker is not kept waiting twice.
fn answer_one(mut c: UnixStream, first: ProcessToken, helper_cdhash: Option<[u8; 20]>, guardd_reached: bool, d: &Daemon<'_>) -> Logged {
    let line = match read_request(&mut c, d.request_time) {
        Ok(line) => line,
        Err(Unread::TooLong) => return refuse(&c, Logged::Malformed(WireError::TooLong)),
        Err(Unread::NotText) => return refuse(&c, Logged::Malformed(WireError::NotJson)),
        Err(Unread::Short) => return Logged::RequestUnread,
    };
    let Ok(second) = d.peer.token(&c) else { return refuse(&c, Logged::PeerUnreadable) };
    // Checked here too, so that no request is judged for a process that did
    // not connect.
    if !peer_consistent([first.key, second.key, second.key]) {
        return refuse(&c, Logged::PeerChanged);
    }
    let ask = match wire::parse_ask(&line) {
        Ok(ask) => ask,
        Err(e) => return refuse(&c, Logged::Malformed(e)),
    };
    let noted = Noted { d, guardd_reached, cause: Cell::new(None) };
    if helper_cdhash.is_none() {
        noted.note(Cause::NoHelper);
    }
    let deps = Deps { helper_cdhash, guardd: &noted, store: &noted, accounts: d.accounts, grants: &noted, issuer: &noted, clock: d.clock };
    let answer = Spent(decide_request(PeerFacts { token: second, euid: second.users.euid }, &ask, &deps));
    // Past every check but the asker's users, which no audit user fails.
    if matches!(answer.0, Answer::Refused { reason: Reason::NothingGranted }) && has_no_audit_user(&second) {
        noted.note(Cause::NoAuditUser);
    }
    let Ok(third) = d.peer.token(&c) else { return refuse(&c, Logged::PeerUnreadable) };
    if !peer_consistent([first.key, second.key, third.key]) {
        return refuse(&c, Logged::PeerChanged);
    }
    let delivered = write_answer(&c, &answer.0, WRITE_TIME);
    match answer.0 {
        Answer::Granted { .. } => Logged::Granted { delivered },
        Answer::Refused { reason } => Logged::Refused { reason, cause: noted.cause.get(), delivered },
    }
}

/// The daemon's surroundings for one decision, each failure noted for its
/// line.
struct Noted<'a, 'b> {
    d: &'a Daemon<'b>,
    guardd_reached: bool,
    cause: Cell<Option<Cause>>,
}

impl Noted<'_, '_> {
    fn note(&self, c: Cause) {
        if self.cause.get().is_none() {
            self.cause.set(Some(c));
        }
    }
}

impl Guardd for Noted<'_, '_> {
    fn identity(&self, token: [u32; 8]) -> Result<control::broker::Answer, Unreachable> {
        let answer = if self.guardd_reached { self.d.guardd.identity(token) } else { Err(Unreachable) };
        match &answer {
            Ok(control::broker::Answer::Identity { .. } | control::broker::Answer::Refused { .. }) => {}
            Ok(_) => self.note(Cause::GuarddOutOfKind),
            Err(Unreachable) => self.note(Cause::GuarddUnreachable),
        }
        answer
    }

    fn report(&self, token: [u32; 8], reason: Refusal) -> Result<(), Unreachable> {
        self.d.guardd.report(token, reason)
    }
}

impl StoreReader for Noted<'_, '_> {
    fn credential_for(&self, provider: Provider) -> Result<Option<Opened>, StoreError> {
        let c = self.d.store.credential_for(provider);
        if c.is_err() {
            self.note(Cause::StoreUnreadable);
        }
        c
    }
}

impl GrantsReader for Noted<'_, '_> {
    fn read(&self) -> Result<Option<String>, Untrusted> {
        let file = self.d.grants.read();
        match &file {
            Ok(Some(text)) if !holds_no_grant(text) => self.note(Cause::GrantsUnusable),
            Err(Untrusted) => self.note(Cause::GrantsUnusable),
            Ok(_) => {}
        }
        file
    }
}

impl Issuer for Noted<'_, '_> {
    fn mint(&self, scope: &Scope) -> Result<Issued, NotIssued> {
        let issued = self.d.issuer.mint(scope);
        if issued.is_err() {
            self.note(Cause::NotIssued);
        }
        issued
    }
}
