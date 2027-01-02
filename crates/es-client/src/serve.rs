//! The control socket (`control::protocol`), and the answers the control
//! service gives over XPC ([`answer_text`]).
//!
//! It only reports: nothing a client sends changes what is enforced. Who a
//! caller is comes from the peer's audit token, never from the request, and
//! decides what it is shown (`feed::Viewer`). It is a bulkhead: its own
//! threads, a bounded share of them for each account's own programs, for
//! each session and for callers not yet placed (`control::places`), time
//! limits on every request and write, and only short locks on what the Endpoint Security handler uses, so a
//! flood of clients can slow only the socket, never a decision.

use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use control::protocol::{
    Caller, HEARTBEAT, MAX_LIMIT, MAX_REQUEST, NOT_PLACED, NOT_PROVEN, Op, Reply, Request, SOCKET_ONLY, Status, UNKNOWN_CALLER,
    UNPLACED, UNPROVEN, reply_line,
};
use model::ProcessToken;

use crate::feed::{Feed, Viewer};
use control::guards::{self, GuardState};
pub use control::places::MAX_CLIENTS;
use control::places::{Key, Places};
use control::write::write_within;

/// Each reply must be written whole within this, however slowly it is read.
pub const IO_LIMIT: Duration = Duration::from_secs(2);
/// `blocks` with no limit returns this many.
pub const DEFAULT_LIMIT: usize = 50;

/// What `status` reports that does not change while `guardd` runs.
#[derive(Clone, Debug)]
pub struct Fixed {
    pub pid: u32,
    pub started_unix: u64,
    pub run: String,
    pub mode: String,
    pub roots: Vec<String>,
    pub consumers: Vec<String>,
    pub guards_path: Option<PathBuf>,
    /// How R-033 is set (`cli::OtherProcess`), for `guard coverage`.
    pub other_process: control::protocol::OtherProcessStatus,
    /// How R-023 is set (`net_tell::switches_reported`), merged into the
    /// network status; only its three switch fields are read.
    pub network: control::protocol::NetworkStatus,
    /// How R-042 is set, `refused`, `told` or `off`, for `guard coverage`.
    pub session_root: String,
    /// How R-038 is set (`cli::path_lookalike_reported`), for `guard
    /// coverage`.
    pub path_lookalike: String,
    /// How R-103 is set, `told` or `off`, for the same.
    pub session_tools: String,
    /// How R-045 is set, `told` or `off`, for the same.
    pub disguise: String,
    /// How R-044 is set (`cli::path_lookalike_reported`), for the same.
    pub traces: String,
}

/// What R-033 has let through without judging, and what it has told, since
/// `guardd` started, kept by the handler and read by the status.
#[derive(Debug, Default)]
pub struct LetThrough {
    pub late: std::sync::atomic::AtomicU64,
    /// Answered late, judged and let through where the worker would have
    /// recorded it.
    pub late_told: std::sync::atomic::AtomicU64,
    /// How many of `late_told` observe mode alone let through.
    pub late_would_refuse: std::sync::atomic::AtomicU64,
    pub unrecorded: std::sync::atomic::AtomicU64,
    pub after_loss: std::sync::atomic::AtomicU64,
    /// What it told: control port and suspend requests, and read port ones.
    pub told_control: std::sync::atomic::AtomicU64,
    pub told_read: std::sync::atomic::AtomicU64,
}

impl LetThrough {
    /// The status's counts, over the settings `reported` names.
    pub fn status(&self, reported: &control::protocol::OtherProcessStatus) -> control::protocol::OtherProcessStatus {
        use std::sync::atomic::Ordering::Relaxed;
        control::protocol::OtherProcessStatus {
            late: self.late.load(Relaxed),
            late_told: self.late_told.load(Relaxed),
            unrecorded: self.unrecorded.load(Relaxed),
            after_loss: self.after_loss.load(Relaxed),
            told_control: self.told_control.load(Relaxed),
            told_read: self.told_read.load(Relaxed),
            ..reported.clone()
        }
    }
}

/// What the socket shares with the Endpoint Security handler.
pub struct Shared {
    pub fixed: Fixed,
    pub feed: Arc<Mutex<Feed>>,
    pub guards: Arc<Mutex<GuardState>>,
    pub index: Arc<Mutex<policy::Index>>,
    /// Whether self-protection runs, and if not, why. Set once its client
    /// is up, or has failed to start.
    pub self_protection: Arc<Mutex<(bool, String)>>,
    /// What listens to the network, listed when a client asks.
    pub inventory: Arc<crate::listing::Inventory>,
    /// The decoy credentials as guardd holds them (R-030), counted for
    /// `guard status`: nothing of them to a caller in a session.
    pub canaries: Arc<Mutex<crate::canaries::State>>,
    /// The keys `IdentityFile` lines name (R-002), counted for `guard
    /// status`: nothing of them to a caller in a session.
    pub identity: Arc<Mutex<crate::identity_keys::State>>,
    /// The probing tripwire, for `tripwire`.
    pub tripwire: Arc<Mutex<control::tripwire::Trips>>,
    /// A session's own noticing, for `noticed`.
    pub noticed: Arc<Mutex<policy::canary::Noticed>>,
    /// The network layer's filter channel, for `guard coverage`.
    pub network: Arc<crate::net_tell::Counters>,
    /// When the main client lost a message, for `guard status`.
    pub losses: Arc<crate::es::Losses>,
    /// Where lineage places a caller ([`Locate`]).
    pub locate: Arc<Locate>,
    /// What R-033 let through unjudged, for `guard status`.
    pub let_through: Arc<LetThrough>,
    /// What became of the decision log's records, for `guard status`.
    pub log_counts: Arc<crate::shadow::LogCounts>,
    /// Where each account's phrase is kept, for `phrase`.
    pub phrases: Arc<dyn control::phrase::Source>,
    /// The analyser's requests, for `analyser`: the cap on alerts offered and
    /// what became of them, for `guard status`.
    pub analyser: Arc<control::intake::Intake>,
    /// The pause the analyser may ask for, where this daemon answers one;
    /// without it a request to pause is refused.
    pub hold: Option<Arc<crate::analyser::Hold>>,
    /// The daemon's part in a handover, for `guard status`.
    pub stance: Arc<crate::shadow::Stance>,
}

/// Where lineage places a caller, once it has caught up with the moment the
/// caller arrived, or has been given as long as it may.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Placed {
    Session(model::AgentTag),
    Outside,
    /// Found nowhere, nor its parent, or in doubt: a session's child whose
    /// fork is still queued looks so, so it is never taken for a process
    /// outside every session.
    Unplaced,
    /// Recorded outside every session, but below an orphan the seed found,
    /// as a process a session left running before a restart is: never
    /// shown to be outside, for as long as it runs.
    Unproven,
}

/// Places a caller's token, which arrived at the given time, waiting at
/// most the given time for lineage to catch up with it.
pub type Locate = dyn Fn(ProcessToken, Instant, Duration) -> Placed + Send + Sync;

/// How long the control socket waits for lineage to catch up with a caller
/// it cannot yet place: well within every client's own time for a request,
/// the hooks' shortest of half a second among them.
pub const CATCH_UP: Duration = Duration::from_millis(200);

/// How the server learns who is on the other end of a connection.
pub type PeerToken = fn(&UnixStream) -> Option<ProcessToken>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Who the peer, arrived at `arrived`, is, lineage given up to `wait` to
/// place it: its user, its agent session if it is in one, and the share of
/// places it counts against. One not yet placed is viewed as a session that
/// is no session's ([`UNPLACED`]), so it is shown nothing any session or
/// the developer is kept from.
fn placed(shared: &Shared, token: ProcessToken, arrived: Instant, wait: Duration) -> (Viewer, Caller, Key) {
    let uid = token.users.euid;
    let place = (shared.locate)(token, arrived, wait);
    let key = key_of(uid, &place);
    let (session, kind) = match place {
        Placed::Session(tag) => (Some(tag.session), Some(tag.kind)),
        Placed::Outside => (None, None),
        Placed::Unplaced => (Some(UNPLACED.to_owned()), None),
        Placed::Unproven => (Some(UNPROVEN.to_owned()), None),
    };
    (Viewer { uid, session: session.clone() }, Caller { uid, session, kind }, key)
}

/// Whether `viewer` is one [`placed`] could not place, or not show is
/// outside every session.
fn unplaced(viewer: &Viewer) -> bool {
    matches!(viewer.session.as_deref(), Some(UNPLACED | UNPROVEN))
}

/// The refusal of a request only a placed caller is answered, to `viewer`,
/// one [`unplaced`]: to wait, or, for an unproven one, that waiting will
/// not help.
fn not_placed(viewer: &Viewer) -> Reply {
    let error = if viewer.session.as_deref() == Some(UNPROVEN) { NOT_PROVEN } else { NOT_PLACED };
    Reply::Error { error: error.into() }
}

fn status(shared: &Shared, caller: Caller) -> Status {
    let f = &shared.fixed;
    let guards = guards::view(&lock(&shared.guards), f.guards_path.as_deref(), SystemTime::now(), &caller);
    let (self_protection, self_protection_note) = lock(&shared.self_protection).clone();
    let (blocks_seen, blocks_since_start) = lock(&shared.feed).counts_for(&Viewer { uid: caller.uid, session: caller.session.clone() });
    let hooks = lock(&shared.feed).asked.shown_to(&caller);
    Status {
        canaries: lock(&shared.canaries).status(caller.uid, caller.session.is_some()).map(Box::new),
        self_protection,
        self_protection_note,
        pid: f.pid,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        started_unix: f.started_unix,
        run: f.run.clone(),
        mode: f.mode.clone(),
        roots: f.roots.clone(),
        consumers: f.consumers.clone(),
        protected_known: caller.session.is_none().then(|| lock(&shared.index).len()),
        guards,
        blocks_seen,
        blocks_since_start,
        listing: shared.inventory.last().map(|l| control::listening::visible_to(&l, caller.uid).summary()),
        // guardd-linux's alone.
        linux: None,
        network: caller.session.is_none().then(|| {
            Box::new(control::protocol::NetworkStatus {
                lost_since_unix: shared.losses.since_unix(),
                setting: f.network.setting.clone(),
                agents_refused: f.network.agents_refused,
                remote: f.network.remote.clone(),
                ..shared.network.status(std::time::Instant::now())
            })
        }),
        identity_keys: caller.session.is_none().then(|| {
            let index = lock(&shared.index);
            lock(&shared.identity).status(&index, caller.uid)
        }),
        other_process: caller.session.is_none().then(|| Box::new(shared.let_through.status(&f.other_process))),
        session_root: caller.session.is_none().then(|| Box::new(control::protocol::SessionRootStatus { setting: f.session_root.clone() })),
        path_lookalike: caller.session.is_none().then(|| Box::new(control::protocol::PathLookalikeStatus { setting: f.path_lookalike.clone() })),
        session_tools: caller.session.is_none().then(|| Box::new(control::protocol::SessionToolsStatus { setting: f.session_tools.clone() })),
        disguise: caller.session.is_none().then(|| Box::new(control::protocol::DisguiseStatus { setting: f.disguise.clone() })),
        records: caller.session.is_none().then(|| Box::new(control::protocol::RecordsStatus { setting: f.traces.clone() })),
        analyser: caller.session.is_none().then(|| Box::new(shared.analyser.status())),
        handover: caller.session.is_none().then(|| Box::new(shared.stance.status())),
        decision_log: caller.session.is_none().then(|| {
            let of = |n: &std::sync::atomic::AtomicU64| n.load(std::sync::atomic::Ordering::Relaxed);
            Box::new(shared.log_counts.status(of(&shared.let_through.late_told), of(&shared.let_through.late_would_refuse)))
        }),
        hooks,
        caller,
    }
}

/// The one reply to every request but `watch`. A caller not yet placed is
/// given its status, as a session would be, and the listeners its account
/// may see, and refused the rest until it can be placed.
pub fn answer(shared: &Shared, viewer: &Viewer, caller: Caller, req: &Request) -> Reply {
    if unplaced(viewer) && !matches!(req.op, Op::Status | Op::Exposure) {
        return not_placed(viewer);
    }
    if matches!(req.op, Op::Begin | Op::Why) {
        lock(&shared.feed).asked.asked(&caller, req.agent, crate::feed::now_ms() / 1000);
    }
    match req.op {
        Op::Status => Reply::Status(status(shared, caller)),
        Op::Blocks => {
            let limit = req.limit.unwrap_or(DEFAULT_LIMIT).min(MAX_LIMIT);
            let (blocks, total) = {
                let feed = lock(&shared.feed);
                (feed.recent(viewer, limit, req.after.unwrap_or(0)), feed.total_for(viewer))
            };
            Reply::blocks(blocks, total)
        }
        Op::Begin => match req.call.as_deref() {
            Some(call) if lock(&shared.feed).begin(viewer, call) => Reply::Begun,
            Some(_) => Reply::Error {
                error: control::protocol::BEGIN_OUTSIDE.into(),
            },
            None => Reply::Error {
                error: "begin needs a call".into(),
            },
        },
        Op::Why => {
            let mut feed = lock(&shared.feed);
            let told = match req.call.as_deref() {
                Some(call) => feed.why_call(viewer, call, crate::feed::now_ms()),
                None => feed.why(viewer),
            };
            match told {
                Some(blocks) => Reply::Why { blocks },
                None => Reply::Error {
                    error: control::protocol::WHY_OUTSIDE.into(),
                },
            }
        }
        Op::Watch => Reply::Error {
            error: "watch is served on its own connection".into(),
        },
        // Each account sees its own listeners and macOS's; root sees all.
        Op::Exposure => match shared.inventory.get() {
            Some(l) => Reply::Exposure(control::listening::shown(&l, caller.uid)),
            None => Reply::Error {
                error: "the running processes could not be listed".into(),
            },
        },
        // Root sees every trip; a process in a session its own session's;
        // any other its own account's.
        Op::Tripwire => Reply::Tripwire {
            sessions: lock(&shared.tripwire).views(viewer.uid, viewer.session.as_deref()),
        },
        // A change goes through sudo and the guards file on macOS.
        Op::Resume => Reply::Error {
            error: if caller.session.is_some() { control::tripwire::RESUME_IN_SESSION } else { control::tripwire::RESUME_ON_MACOS }.into(),
        },
        // Root's alone, not merely outside every session: unlike
        // protected_known, a read-only count, this carries content and
        // empties the queue, so any other local account reading it would
        // both learn what a session's own work named and silently turn
        // the whole feature off for whoever reconciles next.
        Op::Noticed if caller.session.is_none() && caller.uid == 0 => Reply::Noticed {
            slugs: lock(&shared.noticed).drain(),
        },
        Op::Noticed => Reply::Error {
            error: "noticed is answered only to root, outside every session".into(),
        },
        // The account the connection shows, outside every session alone; an
        // unplaced caller was refused above.
        Op::Phrase => control::phrase::answer(&*shared.phrases, &caller),
        // Root's alone, and outside every session (`Intake::request`); a
        // request to pause a session is checked eight ways before it acts
        // (`analyser::Hold::answer`).
        Op::Analyser if req.hold.is_some() && shared.hold.is_some() => {
            let (ask, hold) = (req.hold.as_ref().expect("a hold request"), shared.hold.as_ref().expect("a hold"));
            hold.answer(ask, caller.session.is_none() && caller.uid == 0, &shared.analyser)
        }
        Op::Analyser => match shared.analyser.request(caller.session.is_none() && caller.uid == 0, req, &model::rfc3339_utc(SystemTime::now()), crate::feed::now_ms()) {
            Ok(block) => {
                lock(&shared.feed).offer_block(block);
                Reply::Analysed { heard: control::protocol::Heard::Offered }
            }
            Err(reply) => *reply,
        },
    }
}

/// What the control service says once its daemon has given up being the one
/// that enforces and tells: that it has retired, which `guard` takes as a
/// reason to ask the control socket, which the daemon that took over serves,
/// and which a request for that daemon alone reads as what it is.
pub fn retired_reply() -> String {
    reply_line(Reply::Error { error: control::protocol::RETIRED.into() })
}

/// The control service's handler over XPC: the socket's answers, for the
/// process `token` finds for the peer, until `retired` is set, and then
/// [`retired_reply`] for every request.
#[cfg(target_os = "macos")]
pub fn service_handler(shared: Arc<Shared>, retired: Arc<AtomicBool>, token: impl Fn(xpc::Peer) -> Option<ProcessToken> + Send + Sync + 'static) -> Arc<xpc::Handler> {
    Arc::new(move |peer: xpc::Peer, req: xpc::Request<'_>| {
        if retired.load(Ordering::Acquire) {
            return retired_reply();
        }
        match req {
            xpc::Request::Text(t) => answer_text(&shared, token(peer), t),
            xpc::Request::TooLong(n) => too_long(n),
            xpc::Request::Missing => answer_text(&shared, token(peer), ""),
        }
    })
}

/// One request as text, answered as one reply line: the whole of the
/// control service, which carries the socket's protocol over XPC. `token`
/// is who asked, as the caller found it; with none, nothing is answered.
/// Some requests stay on the socket (`protocol::socket_only`). A caller
/// lineage cannot place at once is told it cannot be told, without waiting,
/// since the service has one queue, so its client asks the socket, which
/// waits for it on a thread of its own.
pub fn answer_text(shared: &Shared, token: Option<ProcessToken>, request: &str) -> String {
    if request.len() > MAX_REQUEST {
        return too_long(request.len());
    }
    let reply = match token {
        None => Reply::Error {
            error: UNKNOWN_CALLER.into(),
        },
        Some(t) => match Request::parse(request) {
            Err(e) => Reply::Error { error: e },
            Ok(req) if control::protocol::socket_only(req.op) => Reply::Error {
                error: SOCKET_ONLY.into(),
            },
            Ok(req) => match placed(shared, t, Instant::now(), Duration::ZERO) {
                (viewer, _, _) if unplaced(&viewer) => Reply::Error { error: UNKNOWN_CALLER.into() },
                (viewer, caller, _) => answer(shared, &viewer, caller, &req),
            },
        },
    };
    reply_line(reply)
}

/// The answer to a request of `len` bytes, over [`MAX_REQUEST`], which was
/// measured but never read.
pub fn too_long(len: usize) -> String {
    too_long_line(Some(len))
}

/// The same answer when the request's whole length is not known.
fn too_long_line(len: Option<usize>) -> String {
    let error = match len {
        Some(n) => format!("a request is at most {MAX_REQUEST} bytes, not {n}"),
        None => format!("a request is at most {MAX_REQUEST} bytes"),
    };
    reply_line(Reply::Error { error })
}

/// The server's threads. `finish` stops them.
pub struct Server {
    stop: Arc<AtomicBool>,
    path: PathBuf,
    /// The socket's device and inode, so `finish` removes only its own.
    socket: (u64, u64),
    handle: JoinHandle<()>,
}

impl Server {
    /// Stop accepting, wait for the accept loop, which notices within
    /// [`ACCEPT_POLL`], and remove the socket if it is still this server's.
    /// Watchers end at their next heartbeat at the latest.
    pub fn finish(self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.handle.join();
        if let Ok(m) = fs::symlink_metadata(&self.path)
            && self.socket == (m.dev(), m.ino())
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

// In `sockets`, so that `guard-broker` shares them without linking
// Endpoint Security.
pub use sockets::{Reach, SLOT_WAIT, listen_until};

/// How often the accept loop checks whether to stop.
pub const ACCEPT_POLL: Duration = Duration::from_millis(500);
/// A client has this long, in all, to send its request.
pub const REQUEST_TIME: Duration = Duration::from_secs(3);

/// The share of the places a caller of `uid` placed as `place` counts
/// against.
fn key_of(uid: u32, place: &Placed) -> Key {
    match place {
        Placed::Outside => Key::Outside(uid),
        Placed::Unplaced | Placed::Unproven => Key::Unplaced(uid),
        Placed::Session(tag) => Key::of_session(uid, tag),
    }
}

/// Refuse a connection at once: a reply this short fits a new socket's
/// buffer, so this never waits on the client.
fn turn_away(mut stream: UnixStream, error: String) {
    let _ = stream.set_nonblocking(true);
    let _ = stream.write_all(reply_line(Reply::Error { error }).as_bytes());
}

/// Whether `fd` has something to read within `timeout`.
fn readable(fd: std::os::fd::RawFd, timeout: Duration) -> bool {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX);
    // SAFETY: one valid pollfd for the length of the call.
    unsafe { libc::poll(&mut p, 1, ms) > 0 }
}

/// Serve `shared` on `listener` until `finish`, as [`listen`] gave it with
/// its socket's device and inode.
pub fn spawn((listener, socket): (UnixListener, (u64, u64)), path: PathBuf, shared: Arc<Shared>, peer: PeerToken) -> io::Result<Server> {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let places = Arc::new(Places::default());
    // Accept never waits: the loop waits in poll, so it sees `stop` in time.
    listener.set_nonblocking(true)?;
    let handle = thread::Builder::new().name("control".into()).spawn(move || {
        while !flag.load(Ordering::Relaxed) {
            if !readable(listener.as_raw_fd(), ACCEPT_POLL) {
                continue;
            }
            let stream = match listener.accept() {
                Ok((s, _)) => s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                // Out of descriptors, say: wait rather than spin.
                Err(_) => {
                    thread::sleep(Duration::from_millis(50));
                    continue;
                }
            };
            let arrived = Instant::now();
            // An accepted socket can inherit the listener's non-blocking mode.
            if stream.set_nonblocking(false).is_err() {
                continue;
            }
            // From the kernel's record of the connect, which waits on
            // nothing the caller does.
            let token = peer(&stream);
            // Looked up without waiting first: one lineage places at once,
            // the notifier and the app among them, takes its own share
            // straight away, so callers still being placed can never keep
            // it from arriving.
            let key = match token {
                None => Key::Unplaced(u32::MAX),
                Some(t) => match (shared.locate)(t, arrived, Duration::ZERO) {
                    Placed::Unplaced => Key::Arriving(t.users.euid),
                    place => key_of(t.users.euid, &place),
                },
            };
            let place = match places.take(key) {
                Ok(p) => p,
                Err(error) => {
                    turn_away(stream, error);
                    continue;
                }
            };
            let (shared, flag) = (Arc::clone(&shared), Arc::clone(&flag));
            let spawned = thread::Builder::new().name("control-client".into()).spawn(move || {
                // Placed first, before the request is read, so that an
                // arriving place is held no longer than lineage takes.
                let (who, _place) = match token.map(|t| placed(&shared, t, arrived, CATCH_UP)) {
                    Some((viewer, caller, key)) => match place.rekey(key) {
                        Ok(p) => (Some((viewer, caller)), p),
                        Err(error) => return turn_away(stream, error),
                    },
                    None => (None, place),
                };
                let _ = client(&shared, stream, who, &flag);
            });
            if spawned.is_err() {
                // The closure was dropped unrun, and its place with it.
                model::stderr_line!("guardd: cannot start a control client thread");
            }
        }
    })?;
    Ok(Server {
        stop,
        path,
        socket,
        handle,
    })
}

fn send(stream: &mut UnixStream, reply: Reply) -> io::Result<()> {
    write_within(stream, reply_line(reply).as_bytes(), IO_LIMIT)
}

/// What a client sent as its request.
#[derive(Debug, PartialEq, Eq)]
enum Line {
    /// One line, at most [`MAX_REQUEST`] bytes.
    Text(String),
    /// More than [`MAX_REQUEST`] bytes with no end of line.
    TooLong,
}

/// Read one request line, all of it within `within` however slowly it
/// trickles in, so a client cannot hold its place by sending a byte at a
/// time. A connection closed early gives what came.
fn read_request(stream: &UnixStream, within: Duration) -> io::Result<Line> {
    let late = || io::Error::new(io::ErrorKind::TimedOut, "the request took too long to arrive");
    let deadline = Instant::now() + within;
    let mut line = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(late());
        }
        stream.set_read_timeout(Some(left))?;
        let n = match (&mut &*stream).read(&mut buf) {
            Ok(n) => n,
            // A read timeout shows as either, by platform.
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => return Err(late()),
            Err(e) => return Err(e),
        };
        if n == 0 {
            break;
        }
        line.extend_from_slice(&buf[..n]);
        if let Some(end) = line.iter().position(|&b| b == b'\n') {
            line.truncate(end);
            break;
        }
        if line.len() > MAX_REQUEST {
            break;
        }
    }
    if line.len() > MAX_REQUEST {
        return Ok(Line::TooLong);
    }
    Ok(Line::Text(String::from_utf8_lossy(&line).into_owned()))
}

/// One client, `who` as [`placed`] placed it, or None for a caller who
/// cannot be told.
fn client(shared: &Shared, mut stream: UnixStream, who: Option<(Viewer, Caller)>, stop: &AtomicBool) -> io::Result<()> {
    // The request is read before any answer, the refusal of a caller who
    // cannot be told included: answered and closed first, the connection
    // would fail a request written after the close with a broken pipe, and
    // its client would never read the answer.
    let line = read_request(&stream, REQUEST_TIME)?;
    let Some((viewer, caller)) = who else {
        return send(&mut stream, Reply::Error { error: UNKNOWN_CALLER.into() });
    };
    let line = match line {
        Line::Text(t) => t,
        Line::TooLong => return write_within(&stream, too_long_line(None).as_bytes(), IO_LIMIT),
    };
    let req = match Request::parse(&line) {
        Ok(r) => r,
        Err(e) => return send(&mut stream, Reply::Error { error: e }),
    };
    if req.op != Op::Watch {
        return send(&mut stream, answer(shared, &viewer, caller, &req));
    }
    // A watch would hear nothing, for as long as it lasted.
    if unplaced(&viewer) {
        return send(&mut stream, not_placed(&viewer));
    }
    let rx = match lock(&shared.feed).watch(viewer) {
        Ok(rx) => rx,
        Err(e) => return send(&mut stream, Reply::Error { error: e }),
    };
    send(&mut stream, Reply::Watching)?;
    while !stop.load(Ordering::Relaxed) {
        match rx.recv_timeout(HEARTBEAT) {
            // seq 0 is the feed's probe for watchers that have gone.
            Ok(crate::feed::Item::Block(b)) if b.seq == 0 => {}
            Ok(crate::feed::Item::Block(b)) => send(&mut stream, Reply::Block(b))?,
            Ok(crate::feed::Item::Touch(t)) => send(&mut stream, Reply::Touch(Box::new(t)))?,
            Ok(crate::feed::Item::Login(l)) => send(&mut stream, Reply::Login(l))?,
            Err(RecvTimeoutError::Timeout) => send(&mut stream, Reply::Heartbeat)?,
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use control::places::{ARRIVING, PER_ACCOUNT, PER_SESSION, Place, SESSIONS_PER_ACCOUNT};
    use control::protocol::{Connection, GuardsSource};
    use std::io::{BufRead, BufReader};
    use std::path::Path;
    use lineage::{Exec, Matcher, RootRule, Tracker};
    use model::{AgentKind, AgentTag, Answer, EventKind, Mode, ProcessInfo, Record, Target, Verdict};
    use sockets::listen;

    /// Each test's socket, named by the test so they can run at once.
    fn socket(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("gd-{}-{name}", std::process::id())).join("s.sock")
    }

    fn agent_token() -> ProcessToken {
        ProcessToken::from_fields([501, 501, 20, 501, 20, 700, 100_000, 3])
    }

    /// An exec of `path` by `token`, with no parent known.
    fn exec(token: ProcessToken, path: &str) -> Exec<'_> {
        Exec {
            token,
            prior_token: None,
            parent_token: None,
            path,
            signing_id: None,
            team_id: None,
            npm_lifecycle_event: None,
            build_env: None,
            script: None,
            real_script: None,
            dyld_env: false,
            platform: false,
            file: None,
        }
    }

    /// Lineage's place for a token as it stands, with no wait: the waiting
    /// and the parent are `es::control_place`'s, tested there.
    fn as_it_stands(tracker: Arc<Mutex<Tracker>>) -> Arc<Locate> {
        Arc::new(move |token: ProcessToken, _: Instant, _: Duration| match lock(&tracker).attribute_recent(token, None, Instant::now()) {
            lineage::Recent::Session(tag) => Placed::Session(tag),
            lineage::Recent::Outside => Placed::Outside,
            lineage::Recent::Unknown | lineage::Recent::Doubt => Placed::Unplaced,
        })
    }

    fn shared() -> Arc<Shared> {
        shared_and_lineage().0
    }

    /// [`shared`], with the tracker its callers are placed by, for a test
    /// that applies a fork.
    fn shared_and_lineage() -> (Arc<Shared>, Arc<Mutex<Tracker>>) {
        let mut tracker = Tracker::new(vec![RootRule {
            kind: AgentKind::ClaudeCode,
            matcher: Matcher::FileName("claude".into()),
        }]);
        // A Claude Code session whose root is the process the tests connect as.
        tracker.on_exec(&exec(agent_token(), "/usr/local/bin/claude"));
        // The developer's, another account's and root's own `guard`, each
        // recorded in no session.
        for t in [developer_token(), other_user_token(), root_token(), service_token()] {
            tracker.on_exec(&exec(t, "/usr/local/bin/guard"));
        }
        let tracker = Arc::new(Mutex::new(tracker));
        let s = Arc::new(Shared {
            fixed: Fixed {
                pid: 99,
                started_unix: 1,
                run: "t".into(),
                mode: "enforce".into(),
                roots: vec!["claude_code:file:claude".into()],
                consumers: vec![],
                guards_path: None,
                other_process: control::protocol::OtherProcessStatus { setting: "refused".into(), read_port: "told".into(), ..Default::default() },
                network: control::protocol::NetworkStatus {
                    setting: control::protocol::NETWORK_TOLD.into(),
                    agents_refused: true,
                    remote: control::protocol::NETWORK_REFUSED.into(),
                    ..Default::default()
                },
                session_root: "refused".into(),
                path_lookalike: "refused".into(),
                session_tools: "told".into(),
                disguise: "told".into(),
                traces: "refused".into(),
            },
            feed: Arc::new(Mutex::new(Feed::default())),
            guards: Arc::new(Mutex::new(GuardState::default())),
            locate: as_it_stands(Arc::clone(&tracker)),
            index: Arc::new(Mutex::new(policy::Index::default())),
            self_protection: Arc::new(Mutex::new((true, String::new()))),
            inventory: Arc::new(crate::listing::Inventory::new(Box::new(|| Some(stand_in_listing())))),
            canaries: Arc::new(Mutex::new(crate::canaries::State { on: true, watched: 4, ..Default::default() })),
            identity: Arc::new(Mutex::new(crate::identity_keys::State::default())),
            tripwire: Arc::new(Mutex::new(control::tripwire::Trips::new(policy::tripwire::Limits::default(), Box::new(|_, _, _| ()), None, None))),
            noticed: Arc::new(Mutex::new(policy::canary::Noticed::default())),
            network: Arc::new(crate::net_tell::Counters::default()),
            losses: Arc::new(crate::es::Losses::new()),
            let_through: Arc::new(LetThrough::default()),
            log_counts: Arc::default(),
            phrases: Arc::new(StandIn::default()),
            analyser: Arc::new(control::intake::Intake::new()),
            hold: None,
            stance: a_primary_that_is_seeded(),
        });
        (s, tracker)
    }

    /// The part a daemon plays, as a status reads it: the one that enforces
    /// and tells, seeded.
    fn a_primary_that_is_seeded() -> Arc<crate::shadow::Stance> {
        let progress = Arc::new(crate::shadow::Progress::default());
        progress.mark_seeded();
        let orders: &'static crate::shadow::Orders = Box::leak(Box::new(crate::shadow::Orders::new()));
        Arc::new(crate::shadow::Stance::new(crate::shadow::Role::Primary, progress, Arc::default(), Arc::default(), orders))
    }

    /// A listing as `guardd` would make it as root: the developer's
    /// inspector, launchd's Remote Login, and another account's server.
    fn stand_in_listing() -> control::protocol::Listing {
        let one = |pid: u32, uid: u32, port: u16, origin: &str| control::protocol::Listening {
            pid,
            pidversion: 1,
            uid,
            ppid: 1,
            parent: None,
            path: "/x".into(),
            script: None,
            signing_id: None,
            team_id: None,
            platform: false,
            proto: "tcp".into(),
            address: "0.0.0.0".into(),
            port,
            exposed: true,
            origin: origin.into(),
            origin_says: String::new(),
            service: None,
            risk: None,
            says: None,
            session: None,
            kind: None,
            unit: None,
            unit_kind: None,
            inode: None,
            net_ns: None,
        };
        control::protocol::Listing {
            listed_unix: 5,
            took_ms: 3,
            whose: "all".into(),
            whole: true,
            processes: 3,
            listeners: vec![one(700, 501, 9229, "no_team"), one(1, 0, 22, "launchd"), one(900, 502, 8080, "no_team")],
            hidden: 0,
            notes: Vec::new(),
        }
    }

    fn denied(session: &str) -> Record {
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
                token: ProcessToken::from_fields([501, 501, 20, 501, 20, 812, 100_000, 1]),
                path: "/bin/cat".into(),
                signing_id: Some("com.apple.cat".into()),
                team_id: None,
                code: None,
            },
            target: Target::File {
                path: "/Users/e2/.aws/credentials".into(),
                alias_of: None,
            },
            parent_token: None,
            responsible_token: None,
            agent: Some(AgentTag {
                kind: AgentKind::ClaudeCode,
                session: session.into(),
                root_token: agent_token(),
                outer: None,
            }),
            marker: None,
            would: Verdict::Deny,
            sent: Answer::Deny,
            cache: false,
            rule: Some("R-001".into()),
            latency_us: 10,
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

    fn as_agent(_: &UnixStream) -> Option<ProcessToken> {
        Some(agent_token())
    }

    fn developer_token() -> ProcessToken {
        ProcessToken::from_fields([501, 501, 20, 501, 20, 900, 100_000, 1])
    }

    fn other_user_token() -> ProcessToken {
        ProcessToken::from_fields([502, 502, 20, 502, 20, 950, 100_000, 1])
    }

    fn root_token() -> ProcessToken {
        ProcessToken::from_fields([0, 0, 0, 0, 0, 902, 100_000, 1])
    }

    /// A service's own account, such as `_www`, outside every session.
    fn service_token() -> ProcessToken {
        ProcessToken::from_fields([70, 70, 70, 70, 70, 960, 100_000, 1])
    }

    fn as_service(_: &UnixStream) -> Option<ProcessToken> {
        Some(service_token())
    }

    /// Where each account's phrase is kept, stood in for: its own words, and
    /// a record of whose were read.
    #[derive(Default)]
    struct StandIn {
        read: Mutex<Vec<u32>>,
    }

    impl control::phrase::Source for StandIn {
        fn phrase_of(&self, uid: u32) -> Result<control::phrase::Words, String> {
            lock(&self.read).push(uid);
            Ok(control::phrase::Words::new(format!("amber ladder quiet river{uid}")))
        }
    }

    fn words_of(uid: u32) -> Reply {
        Reply::Phrase { phrase: control::phrase::Words::new(format!("amber ladder quiet river{uid}")) }
    }

    fn as_developer(_: &UnixStream) -> Option<ProcessToken> {
        Some(developer_token())
    }

    fn as_root(_: &UnixStream) -> Option<ProcessToken> {
        Some(root_token())
    }

    /// Root's own uid, at the exact pid and generation `agent_token`
    /// already roots a session at: the tracker attributes a session by
    /// that key alone, never by uid, so this is still inside one.
    fn as_root_in_session(_: &UnixStream) -> Option<ProcessToken> {
        Some(ProcessToken::from_fields([0, 0, 0, 0, 0, 700, 100_000, 3]))
    }

    fn as_nobody(_: &UnixStream) -> Option<ProcessToken> {
        None
    }

    fn start(name: &str, shared: &Arc<Shared>, peer: PeerToken) -> (Server, PathBuf) {
        let path = socket(name);
        let server = spawn(listen(&path, "a", Reach::Anyone).unwrap(), path.clone(), Arc::clone(shared), peer).unwrap();
        (server, path)
    }

    fn ask(path: &Path, op: Op) -> Reply {
        ask_req(path, &Request::new(op))
    }

    fn ask_req(path: &Path, req: &Request) -> Reply {
        Connection::open(path, req, Duration::from_secs(2)).unwrap().recv().unwrap()
    }

    /// The hooks' way: begin before the tool call, why after it, both naming
    /// the call. A why with no call in between uses nothing up.
    #[test]
    fn a_calls_hook_is_told_of_its_call_whatever_else_asks() {
        let s = shared();
        let (agent, agent_path) = start("why-call", &s, as_agent);
        assert_eq!(ask_req(&agent_path, &Request::for_call(Op::Begin, "toolu_a")), Reply::Begun);
        lock(&s.feed).offer(&denied("700.3"), Some((1, 42)));
        match ask(&agent_path, Op::Why) {
            Reply::Why { blocks } => assert_eq!(blocks.len(), 1, "a why with no call is told too"),
            other => panic!("{other:?}"),
        }
        match ask_req(&agent_path, &Request::for_call(Op::Why, "toolu_a")) {
            Reply::Why { blocks } => assert_eq!(blocks.iter().map(|b| b.seq).collect::<Vec<_>>(), vec![1]),
            other => panic!("{other:?}"),
        }
        agent.finish();
        let (dev, dev_path) = start("why-call-dev", &s, as_developer);
        assert!(matches!(ask_req(&dev_path, &Request::for_call(Op::Begin, "toolu_b")), Reply::Error { .. }), "outside a session");
        let Reply::Status(st) = ask(&dev_path, Op::Status) else { panic!("a status") };
        assert!(matches!(&st.hooks.as_deref(), Some([h]) if h.last_unix.is_some() && h.in_last_session), "the hook's asking is kept: {:?}", st.hooks);
        dev.finish();
    }

    /// The hook's agent is the one it names, or where it names none, as an
    /// older one does, the session's own.
    #[test]
    fn a_hook_that_names_its_agent_is_kept_as_that_agents() {
        for (named, kept) in [(Some(AgentKind::Codex), AgentKind::Codex), (None, AgentKind::ClaudeCode)] {
            let s = shared();
            let (agent, path) = start("why-agent", &s, as_agent);
            assert!(matches!(ask_req(&path, &Request { agent: named, ..Request::new(Op::Why) }), Reply::Why { .. }));
            agent.finish();
            let (dev, path) = start("why-agent-dev", &s, as_developer);
            let Reply::Status(st) = ask(&path, Op::Status) else { panic!("a status") };
            assert_eq!(st.hooks.unwrap().iter().map(|h| h.kind).collect::<Vec<_>>(), [kept]);
            dev.finish();
        }
    }

    /// Only the developer is told how a paused session is resumed.
    #[test]
    fn a_session_that_asks_to_be_resumed_is_not_told_how() {
        let s = shared();
        for (who, told) in [(as_agent as fn(&UnixStream) -> Option<ProcessToken>, control::tripwire::RESUME_IN_SESSION), (as_developer, control::tripwire::RESUME_ON_MACOS)] {
            let (server, path) = start("resume", &s, who);
            assert_eq!(ask_req(&path, &Request::resume("700.3")), Reply::Error { error: told.into() });
            server.finish();
        }
    }

    #[test]
    fn status_reports_and_names_the_caller() {
        let s = shared();
        let (server, path) = start("status", &s, as_agent);
        match ask(&path, Op::Status) {
            Reply::Status(st) => {
                assert_eq!((st.pid, st.mode.as_str(), st.guards.source), (99, "enforce", GuardsSource::None));
                assert_eq!(st.caller.session.as_deref(), Some("700.3"));
                assert_eq!(st.caller.kind, Some(AgentKind::ClaudeCode));
            }
            other => panic!("{other:?}"),
        }
        server.finish();
        assert!(!path.exists(), "the socket is removed at finish");
    }

    /// A decoy is noted in the index on its own first open, where a real
    /// protected file already there at start is noted from the first, so a
    /// session comparing `protected_known` before and after a candidate's own
    /// first touch could tell a decoy from a real file by whether the count
    /// moved. Hidden from a session, as `canaries` already is; the developer
    /// still sees it.
    #[test]
    fn protected_known_is_hidden_from_a_session_and_shown_outside_one() {
        let s = shared();
        lock(&s.index).note(1, 42, policy::AWS, "/Users/e2/.aws/credentials");
        let (agent, agent_path) = start("protected-known-agent", &s, as_agent);
        match ask(&agent_path, Op::Status) {
            Reply::Status(st) => assert_eq!(st.protected_known, None),
            other => panic!("{other:?}"),
        }
        agent.finish();
        let (dev, dev_path) = start("protected-known-dev", &s, as_developer);
        match ask(&dev_path, Op::Status) {
            Reply::Status(st) => assert_eq!(st.protected_known, Some(1)),
            other => panic!("{other:?}"),
        }
        dev.finish();
    }

    /// The keys `IdentityFile` lines name are counted outside every session
    /// and hidden from one, as `protected_known` is.
    #[test]
    fn the_identity_keys_are_hidden_from_a_session_and_shown_outside_one() {
        let s = shared();
        let (agent, agent_path) = start("identity-keys-agent", &s, as_agent);
        match ask(&agent_path, Op::Status) {
            Reply::Status(st) => assert_eq!(st.identity_keys, None),
            other => panic!("{other:?}"),
        }
        agent.finish();
        let (dev, dev_path) = start("identity-keys-dev", &s, as_developer);
        match ask(&dev_path, Op::Status) {
            Reply::Status(st) => assert!(st.identity_keys.is_some()),
            other => panic!("{other:?}"),
        }
        dev.finish();
    }

    /// How R-033 is set is shown outside every session and hidden from one,
    /// as `protected_known` is: a session told which route is only told
    /// would know where to reach.
    #[test]
    fn how_r033_is_set_is_hidden_from_a_session_and_shown_outside_one() {
        let s = shared();
        s.let_through.late.store(3, std::sync::atomic::Ordering::Relaxed);
        s.let_through.late_told.store(13, std::sync::atomic::Ordering::Relaxed);
        s.let_through.unrecorded.store(2, std::sync::atomic::Ordering::Relaxed);
        s.let_through.after_loss.store(5, std::sync::atomic::Ordering::Relaxed);
        s.let_through.told_control.store(7, std::sync::atomic::Ordering::Relaxed);
        s.let_through.told_read.store(11, std::sync::atomic::Ordering::Relaxed);
        let (agent, agent_path) = start("other-process-agent", &s, as_agent);
        match ask(&agent_path, Op::Status) {
            Reply::Status(st) => assert_eq!(st.other_process, None),
            other => panic!("{other:?}"),
        }
        agent.finish();
        let (dev, dev_path) = start("other-process-dev", &s, as_developer);
        match ask(&dev_path, Op::Status) {
            Reply::Status(st) => assert_eq!(st.other_process.as_deref(), Some(&control::protocol::OtherProcessStatus { setting: "refused".into(), read_port: "told".into(), late: 3, late_told: 13, unrecorded: 2, after_loss: 5, told_control: 7, told_read: 11 })),
            other => panic!("{other:?}"),
        }
        dev.finish();
    }

    /// What the decision log is missing is shown outside every session, and
    /// hidden from one, which could otherwise see a flood of its own work; it
    /// counts R-033's late answers that would have been recorded.
    #[test]
    fn what_the_log_is_missing_is_hidden_from_a_session_and_shown_outside_one() {
        let s = shared();
        s.log_counts.answered_late(true);
        s.let_through.late_told.store(5, std::sync::atomic::Ordering::Relaxed);
        s.let_through.late_would_refuse.store(3, std::sync::atomic::Ordering::Relaxed);
        s.let_through.late.store(50, std::sync::atomic::Ordering::Relaxed);
        let status = control::protocol::request_line(&Request::new(Op::Status));
        match service(&s, Some(developer_token()), &status) {
            Reply::Status(st) => assert_eq!(st.decision_log.as_deref(), Some(&control::protocol::DecisionLogStatus { written: Some(0), dropped: Some(0), lost: Some(0), kernel: Some(0), late: Some(6), late_refused: Some(4), held_back: Some(0) })),
            other => panic!("{other:?}"),
        }
        match service(&s, Some(agent_token()), &status) {
            Reply::Status(st) => assert_eq!(st.decision_log, None),
            other => panic!("{other:?}"),
        }
    }

    /// How R-042 is set is shown outside every session and hidden from one,
    /// as R-033's setting is.
    #[test]
    fn how_r042_is_set_is_hidden_from_a_session_and_shown_outside_one() {
        let s = shared();
        let (agent, agent_path) = start("session-root-agent", &s, as_agent);
        match ask(&agent_path, Op::Status) {
            Reply::Status(st) => assert_eq!(st.session_root, None),
            other => panic!("{other:?}"),
        }
        agent.finish();
        let (dev, dev_path) = start("session-root-dev", &s, as_developer);
        match ask(&dev_path, Op::Status) {
            Reply::Status(st) => assert_eq!(st.session_root.as_deref(), Some(&control::protocol::SessionRootStatus { setting: "refused".into() })),
            other => panic!("{other:?}"),
        }
        dev.finish();
    }

    /// Every field of the status that says how a rule is set or what is
    /// watched is given outside every session and to none inside one.
    #[test]
    fn a_session_is_given_none_of_the_posture_the_developer_is() {
        let s = shared();
        let (agent, agent_path) = start("posture-agent", &s, as_agent);
        match ask(&agent_path, Op::Status) {
            Reply::Status(st) => {
                let kept_from_it = [
                    ("network", st.network.is_none()),
                    ("other_process", st.other_process.is_none()),
                    ("session_root", st.session_root.is_none()),
                    ("path_lookalike", st.path_lookalike.is_none()),
                    ("session_tools", st.session_tools.is_none()),
                    ("disguise", st.disguise.is_none()),
                    ("records", st.records.is_none()),
                    ("analyser", st.analyser.is_none()),
                    ("handover", st.handover.is_none()),
                    ("identity_keys", st.identity_keys.is_none()),
                    ("protected_known", st.protected_known.is_none()),
                    ("linux", st.linux.is_none()),
                ];
                for (field, kept) in kept_from_it {
                    assert!(kept, "{field} is shown to a session");
                }
            }
            other => panic!("{other:?}"),
        }
        agent.finish();
        let (dev, dev_path) = start("posture-dev", &s, as_developer);
        match ask(&dev_path, Op::Status) {
            Reply::Status(st) => {
                assert!(st.network.is_some() && st.other_process.is_some() && st.session_root.is_some() && st.path_lookalike.is_some());
                assert_eq!(st.session_tools.map(|t| t.setting), Some("told".to_owned()));
                assert_eq!(st.disguise.map(|t| t.setting), Some("told".to_owned()));
                assert_eq!(st.records.map(|t| t.setting), Some("refused".to_owned()));
                assert!(st.analyser.is_some() && st.handover.is_some() && st.identity_keys.is_some() && st.protected_known.is_some());
            }
            other => panic!("{other:?}"),
        }
        dev.finish();
    }

    /// How R-038 is set is shown outside every session and hidden from one,
    /// as R-033's is.
    #[test]
    fn how_r038_is_set_is_hidden_from_a_session_and_shown_outside_one() {
        let s = shared();
        let (agent, agent_path) = start("path-lookalike-agent", &s, as_agent);
        match ask(&agent_path, Op::Status) {
            Reply::Status(st) => assert_eq!(st.path_lookalike, None),
            other => panic!("{other:?}"),
        }
        agent.finish();
        let (dev, dev_path) = start("path-lookalike-dev", &s, as_developer);
        match ask(&dev_path, Op::Status) {
            Reply::Status(st) => assert_eq!(st.path_lookalike.as_deref(), Some(&control::protocol::PathLookalikeStatus { setting: "refused".into() })),
            other => panic!("{other:?}"),
        }
        dev.finish();
    }

    /// `noticed` is refused to a session, the same
    /// way `protected_known` is hidden from one; the developer drains it
    /// once, and a second ask finds it already empty.
    #[test]
    fn noticed_is_refused_to_anyone_but_root_outside_a_session_and_drains_once() {
        let s = shared();
        lock(&s.noticed).insert("stripe".into());
        let (agent, agent_path) = start("noticed-agent", &s, as_agent);
        match ask(&agent_path, Op::Noticed) {
            Reply::Error { .. } => {}
            other => panic!("{other:?}"),
        }
        agent.finish();
        // A non-root account outside every session must be refused
        // too, not only a session, since this carries content and
        // empties the queue, unlike protected_known's own read-only count.
        let (dev, dev_path) = start("noticed-dev", &s, as_developer);
        match ask(&dev_path, Op::Noticed) {
            Reply::Error { .. } => {}
            other => panic!("a non-root caller must be refused: {other:?}"),
        }
        dev.finish();
        let (root, root_path) = start("noticed-root", &s, as_root);
        match ask(&root_path, Op::Noticed) {
            Reply::Noticed { slugs } => assert_eq!(slugs, vec!["stripe".to_owned()]),
            other => panic!("{other:?}"),
        }
        match ask(&root_path, Op::Noticed) {
            Reply::Noticed { slugs } => assert!(slugs.is_empty(), "drained by the ask before it"),
            other => panic!("{other:?}"),
        }
        root.finish();
        // A gate of `caller.uid == 0` alone would pass every case above, since
        // none of them is root inside a session. Root at the tracked session's
        // own key must still be refused.
        let (root_in, root_in_path) = start("noticed-root-in-session", &s, as_root_in_session);
        match ask(&root_in_path, Op::Noticed) {
            Reply::Error { .. } => {}
            other => panic!("root inside a session must still be refused: {other:?}"),
        }
        root_in.finish();
    }

    fn as_other_user(_: &UnixStream) -> Option<ProcessToken> {
        Some(other_user_token())
    }

    /// The phrase is answered to a caller outside every session whose user
    /// is root or an account people log in to, and for that account alone: a
    /// session (root's too), a caller not yet placed or not shown to be
    /// outside, one that cannot be told, and a service's account are each
    /// refused, no words are read for any of them, and nothing is recorded
    /// for anyone.
    #[test]
    fn the_phrase_is_answered_only_outside_every_session_and_for_the_asking_account() {
        use control::phrase::{IN_SESSION, NOT_AN_ACCOUNT};
        let stand_in = Arc::new(StandIn::default());
        let s = Arc::new(Shared { phrases: Arc::clone(&stand_in) as Arc<dyn control::phrase::Source>, ..clone_shared(&shared()) });
        let before = lock(&s.feed).total();
        let ask_as = |name: &str, peer: PeerToken| {
            let (server, path) = start(name, &s, peer);
            let reply = ask(&path, Op::Phrase);
            server.finish();
            reply
        };
        assert_eq!(ask_as("phrase-dev", as_developer), words_of(501));
        assert_eq!(ask_as("phrase-other", as_other_user), words_of(502), "its own, never the developer's");
        assert_eq!(ask_as("phrase-root", as_root), words_of(0));
        let refused = |error: &str| Reply::Error { error: error.into() };
        assert_eq!(ask_as("phrase-agent", as_agent), refused(IN_SESSION));
        assert_eq!(ask_as("phrase-root-in", as_root_in_session), refused(IN_SESSION), "root inside a session too");
        assert_eq!(ask_as("phrase-service", as_service), refused(NOT_AN_ACCOUNT));
        assert_eq!(ask_as("phrase-nobody", as_nobody), refused(UNKNOWN_CALLER));
        for (name, place, error) in [("phrase-unplaced", Placed::Unplaced, NOT_PLACED), ("phrase-unproven", Placed::Unproven, NOT_PROVEN)] {
            let locate: Arc<Locate> = Arc::new(move |_: ProcessToken, _: Instant, _: Duration| place.clone());
            let s = Arc::new(Shared { locate, ..clone_shared(&s) });
            let (server, path) = start(name, &s, as_developer);
            assert_eq!(ask(&path, Op::Phrase), refused(error), "{name}");
            server.finish();
        }
        assert_eq!(*lock(&stand_in.read), [501, 502, 0], "no words were read for a caller refused");
        assert_eq!(lock(&s.feed).total(), before, "nothing was recorded");
        // Nor can a request name another account's.
        let (server, path) = start("phrase-named", &s, as_developer);
        for named in [Request { limit: Some(1), ..Request::new(Op::Phrase) }, Request { after: Some(0), ..Request::new(Op::Phrase) }, Request { session: Some("700.3".into()), ..Request::new(Op::Phrase) }, Request::for_call(Op::Phrase, "toolu_a")] {
            match ask_req(&path, &named) {
                Reply::Error { error } => assert!(!error.contains("amber"), "{error}"),
                other => panic!("{named:?}: {other:?}"),
            }
        }
        server.finish();
        assert_eq!(*lock(&stand_in.read), [501, 502, 0]);
    }

    /// The daemon serves each account's phrase from the installed file, not
    /// a stand-in. Read from its source, since it needs Endpoint Security to
    /// run.
    #[test]
    fn the_daemon_serves_phrases_from_the_installed_file() {
        assert!(include_str!("es.rs").contains("phrases: Arc::new(control::phrase::Store::installed()),"));
    }

    /// Every block kept, each with the longest path, in characters JSON
    /// writes as six bytes: the reply is read whole by the reader `guard`
    /// uses, holds the newest, and says how many it left out.
    #[test]
    fn a_full_feed_of_the_longest_blocks_is_still_one_readable_reply() {
        let s = shared();
        for i in 0..MAX_LIMIT {
            let mut r = denied("700.3");
            r.target = Target::File { path: format!("/Users/e2/{i}/{}", "\u{1}".repeat(2000)), alias_of: None };
            lock(&s.feed).offer(&r, None);
        }
        let (server, path) = start("longest-blocks", &s, as_developer);
        let mut c = Connection::open(&path, &Request { limit: Some(MAX_LIMIT), ..Request::new(Op::Blocks) }, Duration::from_secs(5)).unwrap();
        match c.recv().expect("a reply its reader reads") {
            Reply::Blocks { blocks, total, left_out } => {
                assert!(left_out > 0 && blocks.len() as u64 + left_out == MAX_LIMIT as u64, "{} and {left_out}", blocks.len());
                assert_eq!(blocks.last().map(|b| b.seq), Some(total), "the newest are kept");
                assert!(blocks.is_sorted_by_key(|b| b.seq));
            }
            other => panic!("{other:?}"),
        }
        server.finish();
    }

    /// Over a real XPC connection, whoever the pid is found to be: the phrase
    /// is not read, and what a session noticed is neither given nor cleared.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_control_service_gives_nobody_the_phrase_or_what_a_session_noticed() {
        for token in [developer_token(), root_token(), agent_token(), service_token()] {
            let stand_in = Arc::new(StandIn::default());
            let s = Arc::new(Shared { phrases: Arc::clone(&stand_in) as Arc<dyn control::phrase::Source>, ..clone_shared(&shared()) });
            let handler = service_handler(Arc::clone(&s), Arc::new(AtomicBool::new(false)), move |_| Some(token));
            let limits = xpc::Limits { request: MAX_REQUEST, peers: MAX_CLIENTS };
            let listener = xpc::Listener::anonymous(limits, None, handler, Arc::new(|_| {})).unwrap();
            let client = xpc::Client::to_listener(&listener, None).unwrap();
            for op in [Op::Phrase, Op::Noticed] {
                let line = client.call(&control::protocol::request_line(&Request::new(op)), Duration::from_secs(5), control::protocol::MAX_REPLY).unwrap();
                assert_eq!(control::protocol::parse_reply(&line), Ok(Reply::Error { error: SOCKET_ONLY.into() }), "{op:?} to user {}", token.users.euid);
            }
            assert!(lock(&stand_in.read).is_empty(), "no phrase was read");
        }
    }

    /// Another account's status lists none of the developer's exceptions;
    /// the developer's lists them, and the agent session only its own.
    #[test]
    fn status_lists_an_exception_only_to_whom_it_concerns() {
        let s = shared();
        *lock(&s.guards) = guards::parse(
            r#"{"version": 1, "exceptions": [
                {"device": 1, "inode": 2, "expires_unix": 4000000000, "platform": "com.apple.cat", "uid": 501},
                {"device": 1, "inode": 3, "expires_unix": 4000000000, "session": "700.3", "uid": 501}
            ]}"#,
        )
        .unwrap();
        let listed = |peer: PeerToken, name: &str| {
            let (server, path) = start(name, &s, peer);
            let inodes = match ask(&path, Op::Status) {
                Reply::Status(st) => st.guards.exceptions.iter().map(|e| e.inode).collect::<Vec<_>>(),
                other => panic!("{other:?}"),
            };
            server.finish();
            inodes
        };
        assert_eq!(listed(as_other_user, "status-other"), Vec::<u64>::new());
        assert_eq!(listed(as_developer, "status-dev"), [2, 3]);
        assert_eq!(listed(as_agent, "status-agent"), [3]);
    }

    #[test]
    fn an_agent_is_told_its_own_blocks_once_and_the_developer_sees_them_all() {
        let s = shared();
        lock(&s.feed).offer(&denied("700.3"), Some((1, 42)));
        lock(&s.feed).offer(&denied("650.1"), Some((1, 42)));
        let (agent, agent_path) = start("why-agent", &s, as_agent);
        match ask(&agent_path, Op::Why) {
            Reply::Why { blocks } => assert_eq!(blocks.iter().map(|b| b.session.as_str()).collect::<Vec<_>>(), vec!["700.3"]),
            other => panic!("{other:?}"),
        }
        assert_eq!(ask(&agent_path, Op::Why), Reply::Why { blocks: vec![] });
        match ask(&agent_path, Op::Blocks) {
            Reply::Blocks { blocks, total, .. } => assert_eq!((blocks.len(), total), (1, 2)),
            other => panic!("{other:?}"),
        }
        agent.finish();
        let (dev, dev_path) = start("why-dev", &s, as_developer);
        assert!(matches!(ask(&dev_path, Op::Why), Reply::Error { .. }), "outside a session there is no why");
        match ask(&dev_path, Op::Blocks) {
            Reply::Blocks { blocks, .. } => assert_eq!(blocks.len(), 2),
            other => panic!("{other:?}"),
        }
        dev.finish();
    }

    #[test]
    fn an_unknown_caller_and_a_bad_request_are_refused() {
        let s = shared();
        let (server, path) = start("refused", &s, as_nobody);
        assert!(matches!(ask(&path, Op::Status), Reply::Error { .. }));
        server.finish();
        let (server, path) = start("bad", &s, as_developer);
        let mut raw = UnixStream::connect(&path).unwrap();
        raw.write_all(b"{\"v\":1,\"op\":\"allow\"}\n").unwrap();
        let mut line = String::new();
        BufReader::new(&raw).read_line(&mut line).unwrap();
        assert!(matches!(control::protocol::parse_reply(&line).unwrap(), Reply::Error { .. }));
        server.finish();
    }

    /// A caller who cannot be told is answered only once its request has
    /// come, as every other caller is, so the answer can never come, and the
    /// connection close, before the request is written: a request written
    /// after the close fails with a broken pipe, and its client never reads
    /// the answer, as `Connection::open` in the test above could, when its
    /// thread waited between connecting and writing.
    #[test]
    fn an_unknown_caller_is_answered_after_its_request() {
        let s = shared();
        let (server, path) = start("refused-after", &s, as_nobody);
        let mut raw = UnixStream::connect(&path).unwrap();
        assert!(!readable(raw.as_raw_fd(), Duration::from_millis(200)), "no answer before the request");
        raw.write_all(b"{\"v\":1,\"op\":\"status\"}\n").unwrap();
        let mut line = String::new();
        BufReader::new(&raw).read_line(&mut line).unwrap();
        assert_eq!(control::protocol::parse_reply(&line).unwrap(), Reply::Error { error: UNKNOWN_CALLER.into() });
        server.finish();
    }

    /// A client that takes its reply a little at a time is given up at the
    /// limit for the whole of it, and its place is given back.
    #[test]
    fn a_reply_has_one_time_limit_however_slowly_it_is_read() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let reader = thread::spawn(move || {
            let (mut theirs, mut buf) = (theirs, [0u8; 4096]);
            while theirs.read(&mut buf).is_ok_and(|n| n > 0) {
                thread::sleep(Duration::from_millis(50));
            }
        });
        let began = Instant::now();
        let sent = send(&mut { ours }, Reply::Error { error: "x".repeat(4 << 20) });
        assert!(sent.is_err_and(|e| e.kind() == io::ErrorKind::TimedOut));
        assert!(began.elapsed() < IO_LIMIT * 2, "{:?}", began.elapsed());
        reader.join().unwrap();
    }

    #[test]
    fn a_watcher_hears_each_new_block_it_may_see() {
        let s = shared();
        let (server, path) = start("watch", &s, as_developer);
        let mut c = Connection::open(&path, &Request::new(Op::Watch), Duration::from_secs(5)).unwrap();
        assert_eq!(c.recv().unwrap(), Reply::Watching);
        lock(&s.feed).offer(&denied("700.3"), Some((1, 42)));
        match c.recv().unwrap() {
            Reply::Block(b) => assert_eq!((b.seq, b.file.as_str()), (1, "/Users/e2/.aws/credentials")),
            other => panic!("{other:?}"),
        }
        drop(c);
        server.finish();
    }

    /// The status counts the decoys for the developer and root, and says
    /// nothing of them to a caller in a session (R-030).
    #[test]
    fn status_counts_the_decoys_and_a_session_is_told_nothing_of_them() {
        let s = shared();
        let dev = answer(&s, &Viewer { uid: 501, session: None }, Caller { uid: 501, session: None, kind: None }, &Request::new(Op::Status));
        let Reply::Status(st) = dev else { panic!("{dev:?}") };
        assert_eq!(st.canaries.map(|c| (c.on, c.watched)), Some((true, 4)));
        let line = control::protocol::request_line(&Request::new(Op::Status));
        match service(&s, Some(agent_token()), &line) {
            Reply::Status(st) => {
                assert!(st.caller.session.is_some(), "asked from a session");
                assert_eq!(st.canaries, None, "nothing of the decoys to a session");
            }
            other => panic!("{other:?}"),
        }
    }

    /// The status says since when the main client has lost a message, the
    /// first one's time and not a later one's, to the developer and root, and
    /// nothing of it to a session: one that flooded would learn the flood
    /// had cost lineage a record.
    #[test]
    fn status_says_since_when_a_message_was_lost_and_a_session_is_told_nothing() {
        let s = shared();
        let dev = |s: &Shared| match answer(s, &Viewer { uid: 501, session: None }, Caller { uid: 501, session: None, kind: None }, &Request::new(Op::Status)) {
            Reply::Status(st) => st.network.expect("shown outside a session").lost_since_unix,
            other => panic!("{other:?}"),
        };
        assert_eq!(dev(&s), 0, "none lost");
        let before = std::time::SystemTime::now().duration_since(std::time::SystemTime::UNIX_EPOCH).unwrap().as_secs();
        s.losses.note(std::time::Instant::now());
        let first = dev(&s);
        assert!(first >= before && first <= before + 5, "{first} against {before}");
        std::thread::sleep(std::time::Duration::from_millis(1100));
        s.losses.note(std::time::Instant::now());
        assert_eq!(dev(&s), first, "the first loss's time stays");
        let line = control::protocol::request_line(&Request::new(Op::Status));
        match service(&s, Some(agent_token()), &line) {
            Reply::Status(st) => assert_eq!(st.network, None, "nothing of it to a session"),
            other => panic!("{other:?}"),
        }
    }

    /// The status says how R-023 is set, in all three switches, to the
    /// developer and root, and to a session nothing: what `guard coverage`
    /// says about the layer follows it.
    #[test]
    fn status_says_how_the_network_layer_is_set_and_a_session_is_told_nothing() {
        use control::protocol::{NETWORK_REFUSED, NETWORK_TOLD};
        let s = shared();
        for (uid, who) in [(501, "the developer"), (0, "root")] {
            let caller = Caller { uid, session: None, kind: None };
            let Reply::Status(st) = answer(&s, &Viewer { uid, session: None }, caller, &Request::new(Op::Status)) else { panic!("no status for {who}") };
            let net = st.network.expect("shown outside a session");
            assert_eq!((net.setting.as_str(), net.agents_refused, net.remote.as_str()), (NETWORK_TOLD, true, NETWORK_REFUSED), "{who}");
        }
        let line = control::protocol::request_line(&Request::new(Op::Status));
        match service(&s, Some(agent_token()), &line) {
            Reply::Status(st) => assert_eq!(st.network, None, "nothing of it to a session"),
            other => panic!("{other:?}"),
        }
    }

    /// `exposure` lists when asked, each account seeing its own listeners
    /// and macOS's, root all; `status` then carries the summary, as the
    /// caller may see it, and before any listing carries none. The control
    /// service leaves the listing to the socket.
    #[test]
    fn exposure_lists_what_each_account_may_see_and_status_sums_it_up() {
        let s = shared();
        let (dev, dev_path) = start("exposure-dev", &s, as_developer);
        match ask(&dev_path, Op::Status) {
            Reply::Status(st) => assert_eq!(st.listing, None, "nothing listed until asked"),
            other => panic!("{other:?}"),
        }
        match ask(&dev_path, Op::Exposure) {
            Reply::Exposure(l) => {
                assert_eq!(l.listeners.iter().map(|x| x.port).collect::<Vec<_>>(), [9229, 22]);
                assert_eq!(l.hidden, 1, "another account's server is not shown");
            }
            other => panic!("{other:?}"),
        }
        match ask(&dev_path, Op::Status) {
            Reply::Status(st) => {
                let sum = st.listing.expect("a summary once listed");
                assert_eq!((sum.listed_unix, sum.exposed, sum.loopback_risky, sum.whole), (5, 2, 0, true));
            }
            other => panic!("{other:?}"),
        }
        dev.finish();
        let (other, other_path) = start("exposure-other", &s, as_other_user);
        match ask(&other_path, Op::Exposure) {
            Reply::Exposure(l) => assert_eq!(l.listeners.iter().map(|x| x.port).collect::<Vec<_>>(), [8080, 22]),
            other => panic!("{other:?}"),
        }
        other.finish();
        let line = control::protocol::request_line(&Request::new(Op::Exposure));
        assert_eq!(service(&s, Some(agent_token()), &line), Reply::Error { error: SOCKET_ONLY.into() });
        // A listing that cannot be made is said to be so.
        let failing = Shared { inventory: Arc::new(crate::listing::Inventory::new(Box::new(|| None))), ..clone_shared(&s) };
        assert!(matches!(
            answer(&failing, &Viewer { uid: 501, session: None }, Caller { uid: 501, session: None, kind: None }, &Request::new(Op::Exposure)),
            Reply::Error { .. }
        ));
    }

    /// A listing of thousands of one program's listeners is still one reply
    /// that `guard`'s reader reads, with macOS's own among them.
    #[test]
    fn a_listing_of_thousands_is_still_one_readable_reply() {
        let make = || {
            let mut l = stand_in_listing();
            let one = l.listeners.iter().find(|x| x.uid == 501).expect("the developer's").clone();
            l.listeners.extend((10_000..20_000).map(|port| control::protocol::Listening { port, path: "\u{1}".repeat(1024), ..one.clone() }));
            Some(l)
        };
        let s = Arc::new(Shared { inventory: Arc::new(crate::listing::Inventory::new(Box::new(make))), ..clone_shared(&shared()) });
        let (server, path) = start("listing-of-thousands", &s, as_developer);
        let mut c = Connection::open(&path, &Request::new(Op::Exposure), Duration::from_secs(5)).unwrap();
        match c.recv().expect("a reply its reader reads") {
            Reply::Exposure(l) => assert!(l.listeners.iter().any(|x| x.port == 22) && !l.whole && !l.notes.is_empty(), "{:?}", l.notes),
            other => panic!("{other:?}"),
        }
        server.finish();
    }

    fn clone_shared(s: &Shared) -> Shared {
        Shared {
            fixed: s.fixed.clone(),
            feed: Arc::clone(&s.feed),
            guards: Arc::clone(&s.guards),
            index: Arc::clone(&s.index),
            self_protection: Arc::clone(&s.self_protection),
            inventory: Arc::clone(&s.inventory),
            canaries: Arc::clone(&s.canaries),
            identity: Arc::clone(&s.identity),
            tripwire: Arc::clone(&s.tripwire),
            noticed: Arc::clone(&s.noticed),
            network: Arc::clone(&s.network),
            losses: Arc::clone(&s.losses),
            locate: Arc::clone(&s.locate),
            let_through: Arc::clone(&s.let_through),
            log_counts: Arc::clone(&s.log_counts),
            phrases: Arc::clone(&s.phrases),
            analyser: Arc::clone(&s.analyser),
            hold: s.hold.clone(),
            stance: Arc::clone(&s.stance),
        }
    }

    /// What `guard status` says of the daemon's part in a handover is read
    /// where the status is made, and told to a caller outside every session
    /// alone: a session is told nothing of it.
    #[test]
    fn the_status_says_the_daemons_part_in_a_handover_to_one_outside_every_session_alone() {
        let s = shared();
        let status = control::protocol::request_line(&Request::new(Op::Status));
        match service(&s, Some(developer_token()), &status) {
            Reply::Status(st) => assert_eq!(st.handover.as_deref(), Some(&control::protocol::HandoverStatus { seeded: true, role: "primary".into(), takes_order: None })),
            other => panic!("{other:?}"),
        }
        match service(&s, Some(agent_token()), &status) {
            Reply::Status(st) => assert_eq!(st.handover, None, "a session is told nothing of it"),
            other => panic!("{other:?}"),
        }
    }

    fn service(s: &Shared, token: Option<ProcessToken>, req: &str) -> Reply {
        control::protocol::parse_reply(&answer_text(s, token, req)).unwrap()
    }

    #[test]
    fn the_control_service_answers_as_the_socket_does_but_for_watch() {
        let s = shared();
        let status = control::protocol::request_line(&Request::new(Op::Status));
        match service(&s, Some(agent_token()), &status) {
            Reply::Status(st) => assert_eq!(st.caller.session.as_deref(), Some("700.3")),
            other => panic!("{other:?}"),
        }
        assert_eq!(service(&s, None, &status), Reply::Error { error: UNKNOWN_CALLER.into() }, "nobody");
        // begin and why mark the session's record of its tool calls, so only
        // the socket answers them; nothing is marked here.
        lock(&s.feed).offer(&denied("700.3"), Some((1, 42)));
        for req in [Request::new(Op::Watch), Request::new(Op::Why), Request::for_call(Op::Begin, "toolu_a"), Request::for_call(Op::Why, "toolu_a")] {
            let line = control::protocol::request_line(&req);
            assert_eq!(service(&s, Some(agent_token()), &line), Reply::Error { error: SOCKET_ONLY.into() }, "{req:?}");
        }
        let (agent, agent_path) = start("service-then-socket", &s, as_agent);
        match ask(&agent_path, Op::Why) {
            Reply::Why { blocks } => assert_eq!(blocks.len(), 1, "the session is still to be told"),
            other => panic!("{other:?}"),
        }
        agent.finish();
        assert!(matches!(service(&s, Some(agent_token()), ""), Reply::Error { .. }), "empty");
        let long = format!("{}{}", " ".repeat(MAX_REQUEST), status);
        assert!(matches!(service(&s, Some(agent_token()), &long), Reply::Error { .. }), "too long");
        assert!(matches!(control::protocol::parse_reply(&too_long(1 << 30)).unwrap(), Reply::Error { .. }));
    }

    /// Once its daemon has given up, the control service answers that it has
    /// retired, to every request, so that `guard` asks the socket and a request
    /// for that daemon alone is told so; until then it answers as the socket
    /// does.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_retired_control_service_sends_guard_to_the_socket() {
        let s = shared();
        let me = std::process::id() as i32;
        let retired = Arc::new(AtomicBool::new(false));
        let handler = service_handler(Arc::clone(&s), Arc::clone(&retired), move |peer| (peer.pid == me).then(agent_token));
        let limits = xpc::Limits { request: MAX_REQUEST, peers: MAX_CLIENTS };
        let listener = xpc::Listener::anonymous(limits, None, handler, Arc::new(|_| {})).unwrap();
        let client = xpc::Client::to_listener(&listener, None).unwrap();
        let ask = |op: Op| {
            let line = client.call(&control::protocol::request_line(&Request::new(op)), Duration::from_secs(5), control::protocol::MAX_REPLY).unwrap();
            control::protocol::parse_reply(&line).unwrap()
        };
        assert!(matches!(ask(Op::Status), Reply::Status(_)), "answers as the socket does until it has given up");
        retired.store(true, Ordering::Release);
        for op in [Op::Status, Op::Blocks, Op::Exposure] {
            assert_eq!(ask(op), Reply::Error { error: control::protocol::RETIRED.into() }, "{op:?}");
        }
        let long = client.call(&" ".repeat(MAX_REQUEST + 10), Duration::from_secs(5), control::protocol::MAX_REPLY);
        assert!(long.is_ok_and(|l| control::protocol::parse_reply(&l) == Ok(Reply::Error { error: control::protocol::RETIRED.into() })), "too long, or not, it says the same");
        assert_eq!(control::protocol::parse_reply(&retired_reply()), Ok(Reply::Error { error: control::protocol::RETIRED.into() }), "retired, it says so, and `guard` still asks the socket");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn over_xpc_a_request_is_answered_for_the_process_that_sent_it() {
        let s = shared();
        let me = std::process::id() as i32;
        let answering = Arc::clone(&s);
        // This process stands in for the agent session's root: guardd finds
        // the token from the pid, which a test that is not root cannot.
        let handler: Arc<xpc::Handler> = Arc::new(move |peer: xpc::Peer, req: xpc::Request<'_>| match req {
            xpc::Request::Text(t) => answer_text(&answering, (peer.pid == me).then(agent_token), t),
            xpc::Request::TooLong(n) => too_long(n),
            xpc::Request::Missing => answer_text(&answering, None, ""),
        });
        let limits = xpc::Limits { request: MAX_REQUEST, peers: MAX_CLIENTS };
        let listener = xpc::Listener::anonymous(limits, None, handler, Arc::new(|_| {})).unwrap();
        let client = xpc::Client::to_listener(&listener, None).unwrap();
        let line = client
            .call(
                &control::protocol::request_line(&Request::new(Op::Status)),
                Duration::from_secs(5),
                control::protocol::MAX_REPLY,
            )
            .unwrap();
        match control::protocol::parse_reply(&line).unwrap() {
            Reply::Status(st) => assert_eq!((st.pid, st.caller.session.as_deref()), (99, Some("700.3"))),
            other => panic!("{other:?}"),
        }
    }

    /// A client must send its whole request within the time allowed, so one
    /// byte at a time cannot hold a place for long.
    #[test]
    fn a_request_that_trickles_in_is_cut_off_and_one_too_long_is_said_to_be() {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let writer = thread::spawn(move || {
            for _ in 0..20 {
                if ours.write_all(b"{").is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(100));
            }
        });
        let begun = Instant::now();
        let r = read_request(&theirs, Duration::from_millis(500));
        assert_eq!(r.map_err(|e| e.kind()), Err(io::ErrorKind::TimedOut));
        assert!(begun.elapsed() < Duration::from_millis(900));
        drop(theirs);
        writer.join().unwrap();

        let (mut ours, theirs) = UnixStream::pair().unwrap();
        ours.write_all(&[b' '; MAX_REQUEST + 10]).unwrap();
        assert_eq!(read_request(&theirs, Duration::from_secs(1)).unwrap(), Line::TooLong);
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        ours.write_all(b"{\"v\":1}\nmore").unwrap();
        assert_eq!(read_request(&theirs, Duration::from_secs(1)).unwrap(), Line::Text("{\"v\":1}".into()));

        // Over the socket, the same answer the control service gives.
        let s = shared();
        let (server, path) = start("too-long", &s, as_developer);
        let mut raw = UnixStream::connect(&path).unwrap();
        raw.write_all(&[b' '; MAX_REQUEST + 10]).unwrap();
        let mut line = String::new();
        BufReader::new(&raw).read_line(&mut line).unwrap();
        match control::protocol::parse_reply(&line).unwrap() {
            Reply::Error { error } => assert!(error.starts_with("a request is at most"), "{error}"),
            other => panic!("{other:?}"),
        }
        server.finish();
    }

    /// Each session has a share of its own,
    /// a script's inside it counted with it, so one session holding all of
    /// its own keeps no other session's hooks from an answer; an account's
    /// sessions together are bounded too.
    #[test]
    fn one_session_cannot_take_another_sessions_places() {
        let p = Arc::new(Places::default());
        let agent = Placed::Session(AgentTag { kind: AgentKind::ClaudeCode, session: "700.3".into(), root_token: agent_token(), outer: None });
        let script = Placed::Session(AgentTag {
            kind: AgentKind::InstallScript,
            session: "750.1".into(),
            root_token: agent_token(),
            outer: Some(model::Outer { kind: AgentKind::ClaudeCode, session: "700.3".into(), outside: None }),
        });
        assert_eq!(key_of(501, &script), key_of(501, &agent), "a script inside the agent's session counts with it");
        let held: Vec<Place> = (0..PER_SESSION).map(|_| p.take(key_of(501, &agent)).expect("the hostile session's own")).collect();
        assert_eq!(p.take(key_of(501, &script)).err(), Some(format!("too many clients of this session ({PER_SESSION})")));
        let others: Vec<Place> = (0..SESSIONS_PER_ACCOUNT - PER_SESSION)
            .map(|i| p.take(Key::Session(501, format!("{}.1", 800 + i / PER_SESSION))).expect("another session's hook"))
            .collect();
        assert_eq!(
            p.take(Key::Session(501, "990.1".into())).err(),
            Some(format!("too many clients of this account's sessions ({SESSIONS_PER_ACCOUNT})"))
        );
        assert!(p.take(Key::Outside(501)).is_ok(), "the developer's own, apart from its sessions'");
        drop((held, others));
    }

    /// Inside a remote login, each agent
    /// has a share of its own, apart from the login's, and a script inside
    /// an agent counts with that agent.
    #[test]
    fn inside_a_login_each_agent_has_its_own_share() {
        let tag = |kind, session: &str, outer: Option<(AgentKind, &str)>| {
            Placed::Session(AgentTag {
                kind,
                session: session.into(),
                root_token: agent_token(),
                outer: outer.map(|(kind, s)| model::Outer { kind, session: s.into(), outside: None }),
            })
        };
        let login = tag(AgentKind::Remote, "600.2", None);
        let agent = tag(AgentKind::ClaudeCode, "601.2", Some((AgentKind::Remote, "600.2")));
        let other_agent = tag(AgentKind::Codex, "603.2", Some((AgentKind::Remote, "600.2")));
        let script = tag(AgentKind::InstallScript, "602.2", Some((AgentKind::ClaudeCode, "601.2")));
        assert_eq!(key_of(501, &login), Key::Session(501, "600.2".into()));
        assert_eq!(key_of(501, &agent), Key::Session(501, "601.2".into()), "the agent, not the login");
        assert_eq!(key_of(501, &other_agent), Key::Session(501, "603.2".into()), "another agent apart");
        assert_eq!(key_of(501, &script), key_of(501, &agent), "the script with its agent");
    }

    /// Each connection takes the next account given, the developer's once
    /// none is left.
    static QUEUED: Mutex<std::collections::VecDeque<ProcessToken>> = Mutex::new(std::collections::VecDeque::new());

    fn as_queued(s: &UnixStream) -> Option<ProcessToken> {
        lock(&QUEUED).pop_front().or_else(|| as_developer(s))
    }

    /// Another account's idle connections, and a session's, fill their own
    /// shares alone; the developer is still answered.
    #[test]
    fn another_account_or_a_session_cannot_keep_the_developer_from_an_answer() {
        let s = shared();
        let other = ProcessToken::from_fields([502, 502, 20, 502, 20, 950, 100_000, 1]);
        lock(&QUEUED).extend(std::iter::repeat_n(other, PER_ACCOUNT + 1).chain(std::iter::repeat_n(agent_token(), PER_ACCOUNT + 1)));
        let (server, path) = start("places", &s, as_queued);
        let mut idle = Vec::new();
        for (who, full) in [
            ("another account", format!("too many clients of this account ({PER_ACCOUNT})")),
            ("a session", format!("too many clients of this session ({PER_SESSION})")),
        ] {
            for _ in 0..PER_ACCOUNT {
                idle.push(UnixStream::connect(&path).unwrap());
            }
            // Each is placed on a thread of its own: let them all be placed
            // before the one too many.
            thread::sleep(Duration::from_millis(200));
            let turned = UnixStream::connect(&path).unwrap();
            let mut line = String::new();
            BufReader::new(&turned).read_line(&mut line).unwrap();
            assert_eq!(control::protocol::parse_reply(&line).unwrap(), Reply::Error { error: full }, "{who}'s next connection");
        }
        match ask(&path, Op::Status) {
            Reply::Status(st) => assert_eq!((st.caller.uid, st.caller.session), (501, None)),
            other => panic!("{other:?}"),
        }
        drop(idle);
        server.finish();
    }

    /// The agent's children, one each connection, then the developer.
    static UNFORKED: Mutex<std::collections::VecDeque<ProcessToken>> = Mutex::new(std::collections::VecDeque::new());

    fn as_unforked_then_developer(s: &UnixStream) -> Option<ProcessToken> {
        lock(&UNFORKED).pop_front().or_else(|| as_developer(s))
    }

    /// A session's children whose forks
    /// lineage has not yet applied, each holding an idle connection, are
    /// never counted as the developer, before their forks are applied or
    /// after, so the developer's status is answered and its notifier
    /// watches.
    #[test]
    fn a_sessions_unforked_children_never_take_the_developers_places() {
        let (s, tracker) = shared_and_lineage();
        let kids: Vec<ProcessToken> = (0..PER_ACCOUNT as u32).map(|i| ProcessToken::from_fields([501, 501, 20, 501, 20, 810 + i, 100_000, 1])).collect();
        lock(&UNFORKED).extend(kids.iter().copied());
        let (server, path) = start("unforked", &s, as_unforked_then_developer);
        let idle: Vec<UnixStream> = (0..PER_ACCOUNT).map(|_| UnixStream::connect(&path).unwrap()).collect();
        thread::sleep(Duration::from_millis(200));
        for k in &kids {
            lock(&tracker).on_fork(*k, agent_token());
        }
        match ask(&path, Op::Status) {
            Reply::Status(st) => assert_eq!((st.caller.uid, st.caller.session), (501, None)),
            other => panic!("the developer's status: {other:?}"),
        }
        let mut watch = Connection::open(&path, &Request::new(Op::Watch), Duration::from_secs(5)).unwrap();
        assert_eq!(watch.recv().unwrap(), Reply::Watching, "the notifier's watch");
        drop(watch);
        drop(idle);
        server.finish();
    }

    /// A child of the agent's session whose fork lineage has not yet
    /// applied, so found nowhere.
    fn unforked_child() -> ProcessToken {
        ProcessToken::from_fields([501, 501, 20, 501, 20, 800, 100_000, 1])
    }

    fn as_unforked_child(_: &UnixStream) -> Option<ProcessToken> {
        Some(unforked_child())
    }

    /// A caller lineage cannot yet place, as a
    /// session's child is while its fork is still queued, is never shown the
    /// developer's view: its status is a session's, and blocks, trips, the
    /// hooks' marks and a watch are refused until it is placed.
    #[test]
    fn a_caller_not_yet_placed_is_never_shown_the_developers_view() {
        let (s, tracker) = shared_and_lineage();
        *lock(&s.guards) = guards::parse(
            r#"{"version": 1, "exceptions": [{"device": 1, "inode": 2, "expires_unix": 4000000000, "platform": "com.apple.cat", "uid": 501}]}"#,
        )
        .unwrap();
        lock(&s.index).note(1, 42, policy::AWS, "/Users/e2/.aws/credentials");
        lock(&s.feed).offer(&denied("999.1"), Some((1, 42)));
        let (server, path) = start("unplaced", &s, as_unforked_child);
        match ask(&path, Op::Status) {
            Reply::Status(st) => {
                assert_eq!(st.caller.session.as_deref(), Some(UNPLACED));
                assert_eq!((st.protected_known, st.guards.exceptions.len(), st.canaries.is_none()), (None, 0, true));
            }
            other => panic!("{other:?}"),
        }
        let refused = Reply::Error { error: NOT_PLACED.into() };
        for req in [Request::new(Op::Blocks), Request::new(Op::Tripwire), Request::for_call(Op::Begin, "toolu_a"), Request::new(Op::Why)] {
            assert_eq!(ask_req(&path, &req), refused, "{req:?}");
        }
        let mut watch = Connection::open(&path, &Request::new(Op::Watch), Duration::from_secs(5)).unwrap();
        assert_eq!(watch.recv().unwrap(), refused, "a watch that would hear nothing");
        // Its fork applied, it is in the agent's session, shown that alone.
        lock(&tracker).on_fork(unforked_child(), agent_token());
        match ask(&path, Op::Status) {
            Reply::Status(st) => assert_eq!(st.caller.session.as_deref(), Some("700.3")),
            other => panic!("{other:?}"),
        }
        assert_eq!(ask(&path, Op::Blocks), Reply::blocks(vec![], 1), "not the developer's other session's block");
        server.finish();
    }

    /// A caller lineage records outside every session
    /// but cannot show is, as below a process left running before a
    /// restart, is shown a session's view as one not yet placed is, but
    /// told why, and never to ask again in a moment, since it stays so
    /// until it exits. The service sends it to the socket, which says so.
    #[test]
    fn an_unproven_caller_is_told_waiting_will_not_place_it() {
        let unproven: Arc<Locate> = Arc::new(|_: ProcessToken, _: Instant, _: Duration| Placed::Unproven);
        let s = Arc::new(Shared { locate: unproven, ..clone_shared(&shared()) });
        let (server, path) = start("unproven", &s, as_unforked_child);
        match ask(&path, Op::Status) {
            Reply::Status(st) => {
                assert_eq!(st.caller.session.as_deref(), Some(UNPROVEN));
                assert_eq!((st.protected_known, st.canaries.is_none()), (None, true));
            }
            other => panic!("{other:?}"),
        }
        let refused = Reply::Error { error: NOT_PROVEN.into() };
        for req in [Request::new(Op::Blocks), Request::new(Op::Tripwire), Request::for_call(Op::Begin, "toolu_a"), Request::new(Op::Why)] {
            assert_eq!(ask_req(&path, &req), refused, "{req:?}");
        }
        let mut watch = Connection::open(&path, &Request::new(Op::Watch), Duration::from_secs(5)).unwrap();
        assert_eq!(watch.recv().unwrap(), refused, "a watch");
        assert!(!NOT_PROVEN.contains("moment") && NOT_PLACED.contains("moment"));
        let status = control::protocol::request_line(&Request::new(Op::Status));
        assert_eq!(service(&s, Some(unforked_child()), &status), Reply::Error { error: UNKNOWN_CALLER.into() });
        server.finish();
    }

    /// An unproven caller counts against the account's share of callers not
    /// yet placed, with the account's sessions, never against the
    /// developer's own: an orphan subtree left running before a restart,
    /// holding all of that share, leaves the developer's own `guard`
    /// commands their places.
    #[test]
    fn an_unproven_caller_counts_against_the_unplaced_share_not_the_developers() {
        assert_eq!(key_of(501, &Placed::Unproven), Key::Unplaced(501));
        assert_eq!(key_of(501, &Placed::Unplaced), Key::Unplaced(501));
        let p = Arc::new(Places::default());
        let unproven: Vec<Place> = (0..PER_ACCOUNT).map(|_| p.take(key_of(501, &Placed::Unproven)).expect("an unproven caller's place")).collect();
        assert_eq!(p.take(key_of(501, &Placed::Unproven)).err(), Some(format!("too many clients of this account ({PER_ACCOUNT})")));
        assert!(p.take(key_of(501, &Placed::Outside)).is_ok(), "the developer's own, apart from the unproven's");
        drop(unproven);
    }

    /// The control service's one queue never waits
    /// for lineage. A caller it cannot place at once is told it cannot be
    /// told, the answer `guard` takes as its cue to ask the socket, which
    /// waits for it on a thread of its own; a placed one is answered.
    #[test]
    fn the_control_service_sends_a_caller_it_cannot_place_at_once_to_the_socket() {
        let s = shared();
        let status = control::protocol::request_line(&Request::new(Op::Status));
        assert_eq!(service(&s, Some(unforked_child()), &status), Reply::Error { error: UNKNOWN_CALLER.into() });
        match service(&s, Some(developer_token()), &status) {
            Reply::Status(st) => assert_eq!(st.caller.session, None),
            other => panic!("{other:?}"),
        }
    }

    /// Children lineage is slow to place, one each connection, then the
    /// developer.
    static SLOW: Mutex<std::collections::VecDeque<ProcessToken>> = Mutex::new(std::collections::VecDeque::new());

    fn as_slow_then_developer(s: &UnixStream) -> Option<ProcessToken> {
        lock(&SLOW).pop_front().or_else(|| as_developer(s))
    }

    /// A session's children lineage is slow to place
    /// fill only their account's arriving places, each for the whole wait;
    /// the developer's notifier, placed at once, still arrives and watches,
    /// and its status is answered.
    #[test]
    fn callers_still_being_placed_never_keep_one_placed_at_once_from_arriving() {
        let slow_to_place: Arc<Locate> = Arc::new(|token: ProcessToken, _: Instant, wait: Duration| {
            if token == developer_token() {
                return Placed::Outside;
            }
            thread::sleep(wait);
            Placed::Unplaced
        });
        let s = Arc::new(Shared { locate: slow_to_place, ..clone_shared(&shared()) });
        let kids = (0..ARRIVING as u32).map(|i| ProcessToken::from_fields([501, 501, 20, 501, 20, 830 + i, 100_000, 1]));
        lock(&SLOW).extend(kids);
        let (server, path) = start("slow", &s, as_slow_then_developer);
        let slow: Vec<UnixStream> = (0..ARRIVING).map(|_| UnixStream::connect(&path).unwrap()).collect();
        let mut watch = Connection::open(&path, &Request::new(Op::Watch), Duration::from_secs(5)).unwrap();
        assert_eq!(watch.recv().unwrap(), Reply::Watching, "the notifier, while every arriving place is held");
        match ask(&path, Op::Status) {
            Reply::Status(st) => assert_eq!(st.caller.session, None),
            other => panic!("{other:?}"),
        }
        drop((watch, slow));
        server.finish();
    }

    /// The control service gives the placing no time
    /// at all. With a placing that sleeps whatever wait it is given, a
    /// caller it cannot place, and one it can, are each answered at once.
    #[test]
    fn the_control_service_gives_the_placing_no_time_to_wait() {
        let sleeps: Arc<Locate> = Arc::new(|token: ProcessToken, _: Instant, wait: Duration| {
            thread::sleep(wait);
            if token == developer_token() { Placed::Outside } else { Placed::Unplaced }
        });
        let s = Shared { locate: sleeps, ..clone_shared(&shared()) };
        let status = control::protocol::request_line(&Request::new(Op::Status));
        for token in [unforked_child(), developer_token()] {
            let started = Instant::now();
            let _ = service(&s, Some(token), &status);
            assert!(started.elapsed() < Duration::from_millis(100), "{token:?}: {:?}", started.elapsed());
        }
    }

    /// Shutdown never waits on a connection to its own path: here the path
    /// leads to another listener, which `finish` leaves alone.
    #[test]
    fn finish_is_prompt_and_removes_only_its_own_socket() {
        let s = shared();
        let (server, path) = start("finish", &s, as_developer);
        fs::remove_file(&path).unwrap();
        let other = UnixListener::bind(&path).unwrap();
        let begun = Instant::now();
        server.finish();
        assert!(begun.elapsed() < ACCEPT_POLL * 3, "{:?}", begun.elapsed());
        assert!(path.exists(), "another listener's socket is not removed");
        drop(other);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// A server knows its socket by what `listen` gave, not by what is at
    /// its path when it starts serving: a socket another daemon moved there
    /// in between, as at a handover, is left at the path, answering.
    #[test]
    fn finish_leaves_a_socket_moved_over_its_own_before_it_served() {
        let s = shared();
        let path = socket("moved-over");
        let ours = listen(&path, "a", Reach::Anyone).unwrap();
        let (theirs, id) = listen(&path, "b", Reach::Anyone).unwrap();
        assert_ne!(ours.1, id);
        spawn(ours, path.clone(), Arc::clone(&s), as_developer).unwrap().finish();
        assert_eq!(fs::symlink_metadata(&path).map(|m| (m.dev(), m.ino())).ok(), Some(id), "theirs is not removed");
        UnixStream::connect(&path).unwrap();
        drop(theirs);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    /// The reply a request's text calls for from `token`'s process, as the
    /// protocol's rules say, `watch` aside.
    fn called_for(shared: &Shared, token: Option<ProcessToken>, text: &str, socket: bool) -> Reply {
        let Some(t) = token else { return Reply::Error { error: UNKNOWN_CALLER.into() } };
        match Request::parse(text) {
            Err(e) => Reply::Error { error: e },
            Ok(r) if !socket && control::protocol::socket_only(r.op) => Reply::Error { error: SOCKET_ONLY.into() },
            Ok(r) => {
                let (viewer, caller, _) = placed(shared, t, Instant::now(), Duration::ZERO);
                answer(shared, &viewer, caller, &r)
            }
        }
    }

    /// `got` is `wanted`; or of its kind, for `status`, `begin` and `why`,
    /// which carry the time or what earlier requests marked.
    fn same_reply(got: &Reply, wanted: Reply) {
        if matches!(wanted, Reply::Status(_) | Reply::Begun | Reply::Why { .. }) {
            assert_eq!(std::mem::discriminant(got), std::mem::discriminant(&wanted), "{got:?}");
        } else {
            assert_eq!(Ok(got.clone()), control::protocol::parse_reply(reply_line(wanted).trim_end()));
        }
    }

    /// Any bytes any local account sends the control socket, and any text
    /// sent to the control service: one reply line, which the protocol's
    /// own reader reads, and the one the request calls for from that
    /// caller, or the refusal its length, its caller or its form calls for.
    #[test]
    fn any_request_is_answered_with_one_reply_line() {
        use crate::fuzz::{self, Target};
        use control::protocol::{parse_reply, request_line};
        let s = shared();
        let mut requests: Vec<Request> = [Op::Status, Op::Blocks, Op::Why, Op::Watch, Op::Exposure, Op::Tripwire, Op::Noticed, Op::Phrase].map(Request::new).to_vec();
        requests.extend([Request { limit: Some(2), after: Some(1), ..Request::new(Op::Blocks) }, Request::resume("700.3"), Request::for_call(Op::Begin, "toolu_01"), Request::for_call(Op::Why, "toolu_01")]);
        let mut corpus: Vec<Vec<u8>> = requests.iter().map(|r| request_line(r).into_bytes()).collect();
        corpus.push(request_line(&Request::new(Op::Status)).trim_end().as_bytes().to_vec());
        let peers: [PeerToken; 6] = [as_agent, as_developer, as_root, as_root_in_session, as_nobody, as_service];
        let stop = AtomicBool::new(true);
        fuzz::run(Target::new("mac-control-request", corpus), move |bytes| {
            let peer = peers[bytes.len() % peers.len()];
            let first = &bytes[..bytes.iter().position(|&b| b == b'\n').unwrap_or(bytes.len())];
            let text = String::from_utf8_lossy(first);
            let ((), sent) = fuzz::over_a_pair(bytes, |server| {
                let who = peer(&server).map(|t| {
                    let (viewer, caller, _) = placed(&s, t, Instant::now(), CATCH_UP);
                    (viewer, caller)
                });
                let _ = client(&s, server, who, &stop);
            });
            let said = String::from_utf8(sent).expect("a reply line is text");
            assert!(said.ends_with('\n') && said.matches('\n').count() == 1, "{said:?}");
            let got = parse_reply(said.trim_end()).expect("the protocol's reader reads it");
            let (a, b) = UnixStream::pair().unwrap();
            let token = peer(&a);
            drop((a, b));
            match Request::parse(&text) {
                _ if token.is_none() => assert_eq!(got, Reply::Error { error: UNKNOWN_CALLER.into() }),
                _ if first.len() > MAX_REQUEST => assert_eq!(Ok(got), parse_reply(too_long_line(None).trim_end())),
                Ok(r) if r.op == Op::Watch => assert!(matches!(got, Reply::Watching | Reply::Error { .. }), "{got:?}"),
                _ => same_reply(&got, called_for(&s, token, &text, true)),
            }

            // The control service's own reading, of the text as XPC gives it.
            let whole = String::from_utf8_lossy(bytes);
            let line = answer_text(&s, token, &whole);
            assert!(line.ends_with('\n') && line.matches('\n').count() == 1, "{line:?}");
            let got = parse_reply(line.trim_end()).expect("the protocol's reader reads it");
            if whole.len() > MAX_REQUEST {
                assert_eq!(Ok(got), parse_reply(too_long(whole.len()).trim_end()));
            } else {
                same_reply(&got, called_for(&s, token, &whole, false));
            }
        });
    }

    fn alert_request(session: &str, uid: u32) -> Request {
        let a = control::alert::Alert {
            id: 1_795_037_600_000_000,
            ts: "2026-11-18T21:33:20.000000Z".into(),
            run: "20261118T210000Z".into(),
            session: session.into(),
            kind: AgentKind::ClaudeCode,
            outer: None,
            uid,
            detector: "discovery_burst".into(),
            rule: control::alert::ALERT_RULE.into(),
            state: control::alert::AlertState::Told,
            techniques: vec!["T1033".into()],
            reason: "In about a minute this session started 6 different kinds of program.".into(),
            count: 6,
            threshold: 6,
            evidence: vec![control::alert::Evidence { seq: 21, ts: "2026-11-18T21:33:11.000000Z".into(), event: model::EventKind::AuthExec, what: "/usr/bin/whoami".into() }],
        };
        Request { alert: Some(a), ..Request::new(Op::Analyser) }
    }

    fn analysed(r: Reply) -> bool {
        matches!(r, Reply::Analysed { heard: control::protocol::Heard::Offered })
    }

    /// An alert is taken from root outside every session alone: not from root
    /// inside one, a session, any other account, nor a caller that cannot be
    /// told; each refusal is counted, the alert is offered once, and the
    /// control service over XPC does not answer it at all.
    #[test]
    fn an_alert_is_taken_from_root_outside_every_session_alone() {
        let s = shared();
        let req = alert_request("700.3", 501);
        for (name, who) in [("agent", as_agent as PeerToken), ("dev", as_developer), ("other", as_other_user), ("root-in", as_root_in_session), ("nobody", as_nobody)] {
            let (server, path) = start(&format!("analyser-{name}"), &s, who);
            match Connection::open(&path, &req, Duration::from_secs(2)).and_then(|mut c| c.recv()) {
                Ok(Reply::Error { .. }) | Err(_) => {}
                Ok(other) => panic!("{name}: {other:?}"),
            }
            server.finish();
        }
        assert_eq!(lock(&s.feed).total(), 0, "nothing was offered");
        let (root, root_path) = start("analyser-root", &s, as_root);
        assert!(analysed(ask_req(&root_path, &req)));
        assert_eq!(lock(&s.feed).total(), 1);
        match ask(&root_path, Op::Status) {
            Reply::Status(st) => {
                let a = st.analyser.expect("root is told");
                assert_eq!((a.offered, a.capped), (1, 0));
                assert!(a.refused >= 4, "each caller that reached the daemon and was refused is counted: {}", a.refused);
            }
            other => panic!("{other:?}"),
        }
        root.finish();
        let via_service = service(&s, Some(root_token()), &control::protocol::request_line(&req));
        assert_eq!(via_service, Reply::Error { error: SOCKET_ONLY.into() });
        assert_eq!(lock(&s.feed).total(), 1, "the service offered nothing");
    }

    /// A session is never shown an analyser block, by `blocks`, `why` with or
    /// without a call, a watch, or any count in `status`; the account it runs
    /// as is, and another account is not; root is.
    #[test]
    fn a_session_is_never_shown_an_alert_about_it_and_its_account_and_root_are() {
        let s = shared();
        lock(&s.feed).offer(&denied("700.3"), Some((1, 42)));
        let (agent, agent_path) = start("analyser-hidden-agent", &s, as_agent);
        let before = match ask(&agent_path, Op::Status) {
            Reply::Status(st) => (st.blocks_seen, st.blocks_since_start),
            other => panic!("{other:?}"),
        };
        let rx = lock(&s.feed).watch(Viewer { uid: 501, session: Some("700.3".into()) }).unwrap();
        let total_before = match ask(&agent_path, Op::Blocks) {
            Reply::Blocks { total, .. } => total,
            other => panic!("{other:?}"),
        };
        let (root, root_path) = start("analyser-hidden-root", &s, as_root);
        assert!(analysed(ask_req(&root_path, &alert_request("700.3", 501))));
        root.finish();
        match ask(&agent_path, Op::Blocks) {
            Reply::Blocks { blocks, total, .. } => {
                assert!(blocks.iter().all(|b| b.event != "analyser" && b.analyser.is_none()), "{blocks:?}");
                assert_eq!(total, total_before, "the total a session is told did not move for it");
                assert_eq!(blocks.iter().map(|b| b.seq).collect::<Vec<_>>(), [1], "nor is a number skipped");
            }
            other => panic!("{other:?}"),
        }
        for req in [Request::new(Op::Why), Request::for_call(Op::Why, "toolu_a")] {
            match ask_req(&agent_path, &req) {
                Reply::Why { blocks } => assert!(blocks.iter().all(|b| b.event != "analyser"), "{blocks:?}"),
                other => panic!("{other:?}"),
            }
        }
        match ask(&agent_path, Op::Status) {
            Reply::Status(st) => assert_eq!((st.blocks_seen, st.blocks_since_start), before, "no count moved for it"),
            other => panic!("{other:?}"),
        }
        assert!(rx.try_recv().is_err(), "a session's watch is sent nothing of it");
        agent.finish();
        let (dev, dev_path) = start("analyser-hidden-dev", &s, as_developer);
        match ask(&dev_path, Op::Blocks) {
            Reply::Blocks { blocks, .. } => {
                let b = blocks.iter().find(|b| b.event == "analyser").expect("its own account is shown it");
                assert_eq!((b.rule.as_str(), b.auid, b.analyser.as_ref().map(|n| n.detector.as_str())), ("R-040", 501, Some("discovery_burst")));
            }
            other => panic!("{other:?}"),
        }
        match ask(&dev_path, Op::Status) {
            Reply::Status(st) => assert_eq!(st.blocks_seen, before.0 + 1, "the account's count moved"),
            other => panic!("{other:?}"),
        }
        dev.finish();
        let (other, other_path) = start("analyser-hidden-other", &s, as_other_user);
        match ask(&other_path, Op::Blocks) {
            Reply::Blocks { blocks, .. } => assert!(blocks.iter().all(|b| b.event != "analyser"), "another account is shown none: {blocks:?}"),
            other => panic!("{other:?}"),
        }
        other.finish();
        let (root, root_path) = start("analyser-hidden-root2", &s, as_root);
        match ask(&root_path, Op::Blocks) {
            Reply::Blocks { blocks, .. } => assert!(blocks.iter().any(|b| b.event == "analyser")),
            other => panic!("{other:?}"),
        }
        root.finish();
    }

    /// The daemon's intake counts the alerts the analyser did not write from
    /// the findings log it reads for a pause, as only root's own file is read.
    #[test]
    fn the_daemons_intake_counts_dropped_alerts_from_the_findings_log_it_trusts() {
        let es = include_str!("es.rs");
        assert!(es.contains("Intake::with_setting(config.analyser.action.name(), config.analyser.detectors.clone()).counting_dropped_in(control::paths::FINDINGS, control::trust::read_trusted_tail).logging_at(config.log_level.name()).reading_detectors_in(control::paths::ANALYSE_CONFIG, control::trust::read_trusted)"));
    }

    /// A flood of valid alerts is held at the cap, the rest counted.
    #[test]
    fn a_flood_of_alerts_is_held_at_the_cap_and_the_rest_counted() {
        let s = shared();
        let (root, path) = start("analyser-flood", &s, as_root);
        let mut taken = 0;
        for n in 0..200 {
            if analysed(ask_req(&path, &alert_request(&format!("s{}", n % 50), 501))) {
                taken += 1;
            }
        }
        assert!(taken <= control::intake::PER_HOUR, "{taken}");
        assert_eq!(lock(&s.feed).total(), taken as u64);
        match ask(&path, Op::Status) {
            Reply::Status(st) => assert_eq!(st.analyser.expect("root").capped, 200 - taken as u64),
            other => panic!("{other:?}"),
        }
        root.finish();
    }

    fn hold_ask(session: &str) -> control::alert::HoldAsk {
        control::alert::HoldAsk { alert_id: 42, run: "r1".into(), session: session.into(), detector: "discovery_burst".into(), evidence_seqs: vec![21, 22] }
    }

    fn found_of(kind: AgentKind) -> control::hold::Explained {
        control::hold::Explained { kind, uid: 501, reason: "In about a minute this session started 6 kinds of program.".into(), count: 6, threshold: 6 }
    }

    /// A shared state whose pause is set as given, reading each alert as
    /// `alert` says, with the records written for `cited` sessions noted.
    fn with_hold(setting: control::hold::Setting, observe: bool, alert: Option<control::hold::Explained>, cited: &[(u64, &str)]) -> (Arc<Shared>, Arc<Mutex<Tracker>>) {
        let (s, tracker) = shared_and_lineage();
        let seen = Arc::new(Mutex::new(control::hold::Seen::default()));
        for (seq, session) in cited {
            lock(&seen).note(*seq, session);
        }
        // A tripwire whose blocks reach the feed, as the daemon's do.
        let into = Arc::clone(&s.feed);
        let offer: control::tripwire::Offer = Box::new(move |b| lock(&into).offer_block(b));
        let trips = Arc::new(Mutex::new(control::tripwire::Trips::new(policy::tripwire::Limits::default(), Box::new(|_, _, _| ()), Some(offer), None)));
        let hold = crate::analyser::Hold::new(setting.clone(), "r1".into(), observe, PathBuf::from("/nonexistent"), seen, Arc::clone(&tracker), Arc::new(crate::tripwire::HeldProcs::default()), Arc::clone(&trips))
            .explaining(move |_| alert.clone());
        let intake = Arc::new(control::intake::Intake::with_setting(setting.action.name(), setting.detectors.clone()));
        let shared = Shared { hold: Some(Arc::new(hold)), analyser: intake, tripwire: trips, ..clone_shared(&s) };
        (Arc::new(shared), tracker)
    }

    fn paused_for(detectors: &[&str], per_day: u32) -> control::hold::Setting {
        control::hold::Setting::new(control::hold::Action::Paused, detectors.iter().map(|d| (*d).to_owned()).collect(), per_day).unwrap()
    }

    fn hold_request(ask: control::alert::HoldAsk) -> Request {
        Request { hold: Some(ask), ..Request::new(Op::Analyser) }
    }

    fn refused(r: &Reply) -> Option<&str> {
        match r {
            Reply::Error { error } => Some(error),
            _ => None,
        }
    }

    /// Each of the eight checks refuses its own request, over the socket,
    /// and a request that passes every one is paused only where the setting
    /// says so: told and observe say what would have been done and stop
    /// nothing; the budget's spent tells; a session held is not held again.
    #[test]
    fn each_check_of_a_request_to_pause_refuses_and_nothing_is_stopped() {
        let ok = paused_for(&["discovery_burst"], 3);
        let found = Some(found_of(AgentKind::ClaudeCode));
        let cited: &[(u64, &str)] = &[(21, "700.3")];
        let req = hold_request(hold_ask("700.3"));
        let try_as = |who: PeerToken, shared: &Arc<Shared>, name: &str, req: &Request| {
            let (server, path) = start(name, shared, who);
            let r = ask_req(&path, req);
            server.finish();
            r
        };
        // 1: not root outside every session.
        let (s, _) = with_hold(ok.clone(), false, found.clone(), cited);
        for (name, who) in [("agent", as_agent as PeerToken), ("dev", as_developer), ("other", as_other_user), ("root-in", as_root_in_session)] {
            let r = try_as(who, &s, &format!("hold1-{name}"), &req);
            assert!(refused(&r).is_some_and(|e| e.contains("only to root")), "{name}: {r:?}");
        }
        // 2: the setting off.
        let (s, _) = with_hold(control::hold::Setting::default(), false, found.clone(), cited);
        assert!(refused(&try_as(as_root, &s, "hold2", &req)).is_some_and(|e| e.contains("not set to pause")));
        // 3: a detector the owner did not list, whatever the alert says.
        let (s, _) = with_hold(paused_for(&["staging"], 3), false, found.clone(), cited);
        assert!(refused(&try_as(as_root, &s, "hold3", &req)).is_some_and(|e| e.contains("not one Guard is set")));
        // 4: another run's request.
        let (s, _) = with_hold(ok.clone(), false, found.clone(), cited);
        let mut stale = hold_ask("700.3");
        stale.run = "r0".into();
        assert!(refused(&try_as(as_root, &s, "hold4", &hold_request(stale))).is_some_and(|e| e.contains("another run")));
        // 5: a session lineage does not know.
        assert!(refused(&try_as(as_root, &s, "hold5", &hold_request(hold_ask("999.9")))).is_some_and(|e| e.contains("not a session Guard may pause")));
        // 6: no such alert, or one of another kind than the session is.
        let (s, _) = with_hold(ok.clone(), false, None, cited);
        assert!(refused(&try_as(as_root, &s, "hold6a", &req)).is_some_and(|e| e.contains("no such alert")));
        let (s, _) = with_hold(ok.clone(), false, Some(found_of(AgentKind::Codex)), cited);
        assert!(refused(&try_as(as_root, &s, "hold6b", &req)).is_some_and(|e| e.contains("no such alert")));
        // 7: no cited record is this daemon's, or one is another session's.
        let (s, _) = with_hold(ok.clone(), false, found.clone(), &[]);
        assert!(refused(&try_as(as_root, &s, "hold7a", &req)).is_some_and(|e| e.contains("no record")));
        let (s, _) = with_hold(ok.clone(), false, found.clone(), &[(21, "700.4")]);
        assert!(refused(&try_as(as_root, &s, "hold7b", &req)).is_some_and(|e| e.contains("no record")));
        // The setting that tells, and a daemon that observes: would have, nothing done.
        let told = control::hold::Setting::new(control::hold::Action::Told, vec!["discovery_burst".into()], 3).unwrap();
        for (setting, observe, name) in [(told, false, "told"), (ok.clone(), true, "observe")] {
            let (s, _) = with_hold(setting, observe, found.clone(), cited);
            assert_eq!(try_as(as_root, &s, &format!("hold8-{name}"), &req), Reply::Analysed { heard: control::protocol::Heard::WouldPause }, "{name}");
            assert!(!lock(&s.tripwire).holding(), "{name}: nothing is held");
            assert_eq!(s.analyser.status().would_hold, 1);
        }
        // None of the refusals held anything, and each was counted.
        let (s, _) = with_hold(control::hold::Setting::default(), false, found, cited);
        let _ = try_as(as_root, &s, "hold9", &req);
        assert!(!lock(&s.tripwire).holding());
        assert_eq!(s.analyser.status().refused, 1);
    }

    /// Guard's own probe is never paused at the analyser's request, nor a
    /// session lineage does not know, even where the alert says so.
    #[test]
    fn the_probe_is_never_paused_at_the_analysers_request() {
        let mut tracker = Tracker::new(vec![RootRule { kind: AgentKind::SelfTest, matcher: Matcher::FileName("probe".into()) }]);
        let t = ProcessToken::from_fields([501, 501, 20, 501, 20, 800, 100_000, 5]);
        tracker.on_exec(&exec(t, "/usr/local/bin/probe"));
        assert_eq!(tracker.session_tag("800.5").map(|g| g.kind), Some(AgentKind::SelfTest), "lineage holds it as the probe");
        let tracker = Arc::new(Mutex::new(tracker));
        let seen = Arc::new(Mutex::new(control::hold::Seen::default()));
        lock(&seen).note(21, "800.5");
        let trips = Arc::new(Mutex::new(control::tripwire::Trips::new(policy::tripwire::Limits::default(), Box::new(|_, _, _| ()), None, None)));
        let hold = crate::analyser::Hold::new(paused_for(&["discovery_burst"], 3), "r1".into(), false, PathBuf::from("/nonexistent"), seen, tracker, Arc::new(crate::tripwire::HeldProcs::default()), Arc::clone(&trips))
            .explaining(|_| Some(found_of(AgentKind::SelfTest)));
        let intake = control::intake::Intake::new();
        let r = hold.answer(&hold_ask("800.5"), true, &intake);
        assert!(refused(&r).is_some_and(|e| e.contains("not a session Guard may pause")), "{r:?}");
        assert!(!lock(&trips).holding());
    }

    /// A request that passes every check pauses the session named and
    /// exactly it: its process is stopped, the developer's own is not, and a
    /// second request for it is refused as it is held; with the day's number
    /// spent, the next session's is told, not paused. The processes are real
    /// ones the test starts and ends.
    #[test]
    fn a_request_that_passes_every_check_pauses_the_named_session_alone_and_the_budget_ends_it() {
        use std::process::{Command, Stdio};
        let child = |_: ()| Command::new("sleep").arg("600").stdin(Stdio::null()).stdout(Stdio::null()).spawn().expect("sleep starts");
        let (mut in_session, mut developers) = (child(()), child(()));
        let (pid_a, pid_b) = (in_session.id(), developers.id());
        let token = |pid: u32| ProcessToken::from_fields([501, 501, 20, 501, 20, pid, 100_000, 1]);
        let (s, tracker) = with_hold(paused_for(&["discovery_burst"], 1), false, Some(found_of(AgentKind::ClaudeCode)), &[(21, &format!("{pid_a}.1")), (22, "700.3")]);
        lock(&tracker).on_exec(&exec(token(pid_a), "/usr/local/bin/claude"));
        lock(&tracker).on_exec(&exec(token(pid_b), "/usr/local/bin/guard"));
        use crate::tripwire::Table;
        let stopped = |pid: u32| crate::tripwire::Sys.info(pid).is_some_and(|i| i.stopped);
        let name = format!("{pid_a}.1");
        let req = hold_request(hold_ask(&name));
        let (root, path) = start("hold-real", &s, as_root);
        let first = ask_req(&path, &req);
        let mut waited = 0;
        while !stopped(pid_a) && waited < 100 {
            std::thread::sleep(Duration::from_millis(20));
            waited += 1;
        }
        let (a_stopped, b_stopped) = (stopped(pid_a), stopped(pid_b));
        let again = ask_req(&path, &req);
        let spent = ask_req(&path, &hold_request(hold_ask("700.3")));
        root.finish();
        let _ = in_session.kill();
        let _ = developers.kill();
        let _ = in_session.wait();
        let _ = developers.wait();
        assert!(matches!(first, Reply::Analysed { heard: control::protocol::Heard::Paused { processes } } if processes >= 1), "{first:?}");
        assert!(a_stopped, "the session's own process is stopped");
        assert!(!b_stopped, "the developer's is not");
        assert!(refused(&again).is_some(), "a session held is not held again: {again:?}");
        assert!(lock(&s.tripwire).holding());
        let views = lock(&s.tripwire).views(0, None);
        assert_eq!((views.len(), views[0].by.as_deref()), (1, Some("discovery_burst")));
        assert_eq!(spent, Reply::Analysed { heard: control::protocol::Heard::BudgetSpent }, "the day's one is used");
        let st = s.analyser.status();
        assert_eq!((st.held, st.spent), (1, 1));
        // The block of the pause is told to its account and to no session.
        let blocks = lock(&s.feed).recent(&Viewer { uid: 501, session: None }, 10, 0);
        let b = blocks.iter().find(|b| b.rule == "R-041").expect("its block");
        assert_eq!((b.tripwire.as_ref().and_then(|t| t.by.clone()), b.session.as_str()), (Some("discovery_burst".into()), name.as_str()));
        assert!(lock(&s.feed).recent(&Viewer { uid: 501, session: Some(name.clone()) }, 10, 0).iter().all(|b| b.rule != "R-041"));
    }
}
