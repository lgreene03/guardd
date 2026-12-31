//! The daemon's part of a handover between the daemons of two slots: the
//! reading of the process at the other end of the socket, the loop that
//! drives a side's state machine over one connection, and the two ends of
//! the connection, the active slot's that listens and the shadow's that
//! connects. What a side does when it gives up or takes over is the
//! daemon's, given as [`Hooks`].
//!
//! Only the pure parts and the loop are here, so that they run, and are
//! tested, on any host; the daemon wires them to Endpoint Security's world
//! in `es.rs`.

use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use handover::peer::Standing;
use handover::{Action, Decoder, Event, Machine, Message, PeerRefusal, Side, State, Why};
use model::{ProcessToken, Slot};

use crate::broker_answer::Facts;

/// How often a connection is looked at while nothing is read: a wait that has
/// ended, an order, a stop.
const POLL: Duration = Duration::from_millis(100);

/// How long the shadow waits before it looks for the active slot's socket
/// again, and the longest it waits between tries once they are refused.
const RETRY: Duration = Duration::from_millis(500);
const RETRY_MOST: Duration = Duration::from_secs(5);

/// How long, in milliseconds, a shadow goes on asking the active side again
/// when it is refused as a read that raced, or ended by it before it offered.
pub const RETRY_FOR_MS: u64 = 60_000;

/// How long, in milliseconds, a stopping shadow that has asked to promote
/// still waits for the active side's answer: it cannot know whether that side
/// has retired, so it reads on, but not for ever.
pub const STOP_WAIT_MS: u64 = 3_000;

/// How long a message to the other side may wait for room. The whole
/// handover's messages fit a socket's buffer many times over, so a peer whose
/// buffer has none reads nothing, and is done with.
const SEND_WAIT: Duration = Duration::from_secs(3);

/// How often, in milliseconds, a refused connection is said.
pub const REFUSAL_SAID_EVERY_MS: u64 = 1_000;

/// The role a daemon runs in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The one that enforces and tells.
    Primary,
    /// The one that enforces but waits to take over.
    Shadow,
}

/// The role a daemon in `slot` runs in, given what it was started with, the
/// slot `active-slot` names and whether that slot's launchd job is installed
/// (`active_job`), and the words to say if it is not the role it was started
/// for. Without a slot a daemon is the primary. In a slot, one that is told
/// to be the primary, `--primary`, is; otherwise it is a shadow whenever
/// `active-slot` names the other slot and that slot has a job, started so or
/// not, since two primaries would both write the decision log. Were that
/// slot without a job, nothing would enforce, so it is the primary. With no
/// `active-slot`, a Guard installed before slots or a run by hand, it is the
/// primary unless it is told to be a shadow. A shadow in the slot
/// `active-slot` names is the primary, as one launchd starts again after it
/// took over is.
pub fn role(slot: Option<Slot>, shadow: bool, primary: bool, active: Option<Slot>, active_job: bool) -> (Role, Option<String>) {
    let Some(slot) = slot else {
        return (Role::Primary, None);
    };
    match (active, shadow, primary) {
        (Some(a), true, _) if a == slot => (Role::Primary, Some("started as a shadow, but active-slot names this slot, so it runs as the one that enforces and tells".to_owned())),
        (Some(a), _, _) if a == slot => (Role::Primary, None),
        (Some(a), _, true) => (Role::Primary, Some(format!("--primary: it runs as the one that enforces and tells, though active-slot names slot {a}; a second primary writes the decision log too"))),
        (Some(a), false, false) if active_job => (Role::Shadow, Some(format!("started without --shadow, but active-slot names slot {a}, which has a launchd job, so it runs as a shadow; --primary overrides"))),
        (Some(a), false, false) => (Role::Primary, Some(format!("started without --shadow, and active-slot names slot {a}, but slot {a} has no launchd job installed, so no daemon of it enforces; it runs as the one that enforces and tells"))),
        (Some(_), true, false) => (Role::Shadow, None),
        (None, true, _) => (Role::Shadow, None),
        (None, false, _) => (Role::Primary, None),
    }
}

/// Whether a daemon in `slot` serves the handover socket: the primary of the
/// slot `active-slot` names, so that a primary of the other slot, or of a
/// Guard installed before slots, never takes the installed daemon's; and a
/// shadow that has `took_over`, which a stopping one does not, and no other.
pub fn serves(role: Role, slot: Slot, active: Option<Slot>, took_over: bool) -> bool {
    match role {
        Role::Shadow => took_over,
        Role::Primary => active == Some(slot),
    }
}

/// What a daemon in `slot` expects of the process at the other end of the
/// handover socket: the other slot's program, at the identity `recorded` gives
/// for the other slot, and not itself.
pub fn expected_peer(slot: Slot, own_pid: i32, recorded: &dyn Fn(Slot) -> Option<[u8; 20]>) -> handover::Expected {
    let other = slot.other();
    handover::Expected { exe: control::slot::program(other), cdhash: recorded(other), own_pid }
}

/// Why the process at the other end of a connection is not muted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MuteRefusal {
    /// Its pid is this daemon's own.
    Itself,
    /// It has ended, or what runs at its pid could not be read.
    Gone,
    /// Another process runs at its pid now: the token names one that ended.
    Stale,
}

impl MuteRefusal {
    pub fn words(self) -> &'static str {
        match self {
            MuteRefusal::Itself => "it is this daemon itself",
            MuteRefusal::Gone => "it has ended, or what runs at its pid cannot be read",
            MuteRefusal::Stale => "another process runs at its pid now",
        }
    }
}

/// The token to mute for the process at the other end of a connection: the one
/// its socket named, kept only while `current`, the token of what runs at that
/// pid now, is the same process image, and never this daemon's own.
pub fn mute_target(own_pid: u32, peer: ProcessToken, current: Option<ProcessToken>) -> Result<ProcessToken, MuteRefusal> {
    if peer.key.pid == own_pid {
        return Err(MuteRefusal::Itself);
    }
    match current {
        None => Err(MuteRefusal::Gone),
        Some(now) if now.key != peer.key => Err(MuteRefusal::Stale),
        Some(_) => Ok(peer),
    }
}

/// The Endpoint Security clients of a daemon, each of which mutes the process
/// at the other end of a handover. `serve` adds each as it is made and closes
/// the set before it deletes the first, and a mute holds the set for its whole
/// call, so none reaches a client that is gone.
pub struct PeerMutes<C> {
    clients: Mutex<Option<Vec<(&'static str, C)>>>,
}

impl<C> Default for PeerMutes<C> {
    fn default() -> PeerMutes<C> {
        PeerMutes { clients: Mutex::new(Some(Vec::new())) }
    }
}

impl<C: Copy> PeerMutes<C> {
    /// A client that mutes, from now until the set is closed.
    pub fn add(&self, name: &'static str, client: C) {
        if let Some(set) = self.lock().as_mut() {
            set.push((name, client));
        }
    }

    /// No client is muted on from here: called before the first is deleted.
    pub fn close(&self) {
        *self.lock() = None;
    }

    /// The names of the clients that mute, in the order they were added.
    #[cfg(test)]
    pub fn names(&self) -> Vec<&'static str> {
        self.lock().as_ref().map(|s| s.iter().map(|(n, _)| *n).collect()).unwrap_or_default()
    }

    /// `mute` called for each client, in order. One that fails undoes the
    /// others with `undo`, and gives which it was. A set that is closed, or
    /// holds no client, is a failure: nothing was muted.
    pub fn mute(&self, mute: &dyn Fn(C) -> bool, undo: &dyn Fn(C) -> bool) -> Result<(), String> {
        let guard = self.lock();
        let Some(set) = guard.as_ref() else {
            return Err("the daemon's clients are being deleted".to_owned());
        };
        if set.is_empty() {
            return Err("the daemon has no client to mute on".to_owned());
        }
        for (i, (name, client)) in set.iter().enumerate() {
            if !mute(*client) {
                for (_, done) in &set[..i] {
                    undo(*done);
                }
                return Err(format!("{name} could not mute it"));
            }
        }
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Vec<(&'static str, C)>>> {
        self.clients.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Mute the process whose audit token a connection gave, on each client of the
/// daemon: `peer` is that token as the model keeps it with the raw token it
/// came from, `current` reads what runs at a pid now, and `mute` and `undo`
/// act on one client with the raw token. Nothing is muted for a token that is
/// the daemon's own, that has ended, that another process has taken the pid
/// of, or that could not be read.
pub fn mute_peer_with<C: Copy, T>(
    own_pid: u32,
    peer: Option<(ProcessToken, T)>,
    current: &dyn Fn(i32) -> Option<ProcessToken>,
    clients: &PeerMutes<C>,
    mute: &dyn Fn(C, &T) -> bool,
    undo: &dyn Fn(C, &T) -> bool,
) -> Result<(), String> {
    let (token, raw) = peer.ok_or_else(|| "its audit token cannot be read".to_owned())?;
    let pid = i32::try_from(token.key.pid).map_err(|_| "its pid is out of range".to_owned())?;
    mute_target(own_pid, token, current(pid)).map_err(|why| why.words().to_owned())?;
    clients.mute(&|c| mute(c, &raw), &|c| undo(c, &raw))
}

/// Mute the other end of `conn` before this side sends a word that gives up or
/// takes over: when it cannot be done the peer is told `abort peer`, nothing
/// else is sent, and the handover is not gone on with.
fn mute_or_abort(conn: &mut UnixStream, hooks: &dyn Hooks) -> bool {
    match hooks.mute_peer(conn) {
        Ok(()) => true,
        Err(why) => {
            hooks.say(&format!("handover: the process at the other end passed the check but is not muted ({why}), so the handover ends"));
            let _ = conn.write_all(Message::Abort(Why::Peer).line().as_bytes());
            false
        }
    }
}

/// The file a daemon's decision log goes to while it is not the one that
/// writes the log: the log's own name, the slot and the run after it, so that
/// no reader of the log's rotations takes it for one, two daemons started in
/// one second never write one file, and R-008 keeps it from a session as it
/// keeps the log.
pub fn pending_log(log: &Path, run: &str, slot: Slot) -> PathBuf {
    let mut name = log.as_os_str().to_owned();
    name.push(format!(".pending-{run}-{slot}"));
    PathBuf::from(name)
}

/// Remove the socket at `path` if it is still the one this run made, which
/// `id` is the volume and inode of, as another daemon's, moved over it since,
/// is left. Gives whether it was removed.
pub fn remove_if_ours(path: &Path, id: (u64, u64)) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).is_ok_and(|m| (m.dev(), m.ino()) == id) && std::fs::remove_file(path).is_ok()
}

/// What may be said once in `every_ms`, and how many were held back since it
/// was last said. The count held when the last of a flood is refused is
/// never said, as no later line carries it.
pub struct Limiter {
    every_ms: u64,
    last: Option<u64>,
    held: u64,
}

impl Limiter {
    pub fn new(every_ms: u64) -> Limiter {
        Limiter { every_ms, last: None, held: 0 }
    }

    /// At time `now`: how many were held back before this one, if it may be
    /// said; nothing, if it is held back too.
    pub fn allow(&mut self, now: u64) -> Option<u64> {
        match self.last {
            Some(at) if now.saturating_sub(at) < self.every_ms => {
                self.held += 1;
                None
            }
            _ => {
                self.last = Some(now);
                Some(std::mem::take(&mut self.held))
            }
        }
    }
}

/// What a line says of the lines held back before it.
fn held_words(held: u64) -> String {
    if held == 0 { String::new() } else { format!(" ({held} more since the last said)") }
}

/// What the daemon reads of the process at the other end of the handover
/// socket, from its audit token and the live state of the process it names:
/// each fact read again, as for `guard-broker`'s asker, and any that cannot
/// be read read as the one that refuses.
pub fn peer_facts(token: ProcessToken, socket_pid: i32, facts: &dyn Facts) -> handover::Facts {
    use control::broker::Membership;
    let code = facts.code(token);
    let unread = |id: Option<u32>| id.unwrap_or(u32::MAX);
    // A process that is not the image the token names reads as one that
    // changed.
    let again = match &code {
        Some(c) if facts.alive(token) => c.read_for.generation,
        _ => !token.key.generation,
    };
    handover::Facts {
        euid: unread(facts.euid(token)),
        ruid: unread(facts.ruid(token)),
        pid: i32::try_from(token.key.pid).unwrap_or(-1),
        socket_pid,
        pidversion: token.key.generation,
        pidversion_again: again,
        standing: match facts.session(token) {
            Membership::Outside => Standing::Outside,
            Membership::In(_) => Standing::InSession,
            Membership::Unknown => Standing::Unknown,
        },
        dyld_env: facts.started_with_dyld(token.key),
        signed: code.as_ref().is_some_and(crate::broker_answer::CodeFacts::trustworthy),
        exe: code.as_ref().map(|c| c.path.clone()).unwrap_or_default(),
        cdhash: code.and_then(|c| c.cdhash),
    }
}

/// The orders to promote a shadow is given, by signal (`SIGUSR1`, which only
/// root may send a root process, and which R-008 refuses a session's). An
/// order is judged where it arrives, by whether the shadow is open to one,
/// which is from the moment it has read the active side's offer: one that
/// arrives sooner, wherever the daemon is in its start, is dropped, never
/// kept for the moment it could be taken up. One that arrives after the shadow
/// has asked, or once its handover is over, is counted apart, since the shadow
/// is no longer waiting for one. One atomic word holds the shadow's posture,
/// whether an order is held and both counts, so that an order is on one side of
/// a change of posture or the other, never between: an order held when the
/// shadow stops being open is counted by where it stands then. Only atomic
/// operations, so that a signal handler may use it.
pub struct Orders(AtomicU64);

/// Where the shadow is, as an order sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Posture {
    /// Not yet ready for an order: starting, connecting, or reading the offer.
    Before,
    /// The offer is read and the shadow waits for an order.
    Open,
    /// It has asked the active side to promote, or its handover is over.
    After,
}

const POSTURE: u64 = 0b11;
const HELD: u64 = 0b100;
const COUNT: u64 = (1 << 30) - 1;
const BEFORE_AT: u32 = 3;
const AFTER_AT: u32 = 33;

/// `word` with one more in the count at `at`, unless it is full.
const fn counted(word: u64, at: u32) -> u64 {
    if (word >> at) & COUNT < COUNT { word + (1 << at) } else { word }
}

impl Orders {
    pub const fn new() -> Orders {
        Orders(AtomicU64::new(0))
    }

    /// An order arrives: held if the shadow is open to one, otherwise counted
    /// by where the shadow is.
    pub fn arrive(&self) {
        self.update(|w| match w & POSTURE {
            1 => w | HELD,
            2 => counted(w, AFTER_AT),
            _ => counted(w, BEFORE_AT),
        });
    }

    /// Where the shadow is from now.
    pub fn stand(&self, posture: Posture) {
        let bits = match posture {
            Posture::Before => 0,
            Posture::Open => 1,
            Posture::After => 2,
        };
        self.update(|w| {
            let moved = (w & !POSTURE) | bits;
            if w & HELD != 0 && bits != 1 { counted(moved & !HELD, if bits == 2 { AFTER_AT } else { BEFORE_AT }) } else { moved }
        });
    }

    /// Whether the shadow is open to an order now: it has read the active
    /// side's offer, and has not yet asked or ended.
    pub fn open(&self) -> bool {
        self.0.load(Ordering::SeqCst) & POSTURE == 1
    }

    /// The order that arrived while it was open, forgotten once asked.
    pub fn take(&self) -> bool {
        self.0.fetch_and(!HELD, Ordering::SeqCst) & HELD != 0
    }

    /// How many arrived before it was ready since last asked.
    pub fn take_early(&self) -> u64 {
        self.take_count(BEFORE_AT)
    }

    /// How many arrived after it had asked, or its handover was over, since
    /// last asked.
    pub fn take_late(&self) -> u64 {
        self.take_count(AFTER_AT)
    }

    fn take_count(&self, at: u32) -> u64 {
        (self.update(|w| w & !(COUNT << at)) >> at) & COUNT
    }

    /// The word changed by `change`, in one atomic step, which gives what it
    /// was.
    fn update(&self, change: impl Fn(u64) -> u64) -> u64 {
        let mut seen = self.0.load(Ordering::SeqCst);
        loop {
            match self.0.compare_exchange_weak(seen, change(seen), Ordering::SeqCst, Ordering::SeqCst) {
                Ok(was) => return was,
                Err(now) => seen = now,
            }
        }
    }
}

impl Default for Orders {
    fn default() -> Orders {
        Orders::new()
    }
}

/// The daemon's own orders, which the signal handler gives.
pub static ORDERS: Orders = Orders::new();

extern "C" fn on_order(_: libc::c_int) {
    ORDERS.arrive();
}

/// Take `SIGUSR1` as the order to promote: a shadow's. The handler is
/// installed with `SA_RESTART`, as `signal` installs one on macOS, so it asks
/// the system to restart a call a signal interrupts; that a connect is
/// restarted by it is not shown, and the loop's own handling of an interrupted
/// read and connect is what keeps an order from breaking the handover. The
/// disposition is set, and the signal let through, whatever the daemon was
/// started with: a signal ignored or blocked when a process starts is ignored
/// or blocked by the program it runs. The handler comes first, so that a signal
/// already pending when it is let through meets it.
pub fn take_orders() -> std::io::Result<()> {
    take_orders_by(
        // SAFETY: setting the action of a signal, with an action `take_orders_with` made.
        &|action| unsafe { libc::sigaction(libc::SIGUSR1, action, std::ptr::null_mut()) },
        // SAFETY: changing the mask of this thread, with a set `unblock_orders_with` made.
        &|set| unsafe { libc::pthread_sigmask(libc::SIG_UNBLOCK, set, std::ptr::null_mut()) },
    )
}

/// [`take_orders`], with the system's two calls given: the handler is set,
/// and only if that is done is the signal let through.
fn take_orders_by(set: &dyn Fn(&libc::sigaction) -> libc::c_int, unblock: &dyn Fn(&libc::sigset_t) -> libc::c_int) -> std::io::Result<()> {
    take_orders_with(set)?;
    unblock_orders_with(unblock)
}

/// Let `SIGUSR1` through in this thread, with `unblock` given the set that
/// holds it alone and giving what `pthread_sigmask` gives, which is the error.
fn unblock_orders_with(unblock: impl Fn(&libc::sigset_t) -> libc::c_int) -> std::io::Result<()> {
    // SAFETY: the set is made empty before the signal is added to it.
    let set = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGUSR1);
        set
    };
    match unblock(&set) {
        0 => Ok(()),
        e => Err(std::io::Error::from_raw_os_error(e)),
    }
}

/// [`take_orders`], with the system's call given as `set`, which is handed the
/// action and gives what `sigaction` gives.
fn take_orders_with(set: impl Fn(&libc::sigaction) -> libc::c_int) -> std::io::Result<()> {
    set_disposition(on_order as extern "C" fn(libc::c_int) as libc::sighandler_t, libc::SA_RESTART, set)
}

/// Ignore `SIGUSR1`, in a daemon that is not a shadow, which it would end: the
/// order is a shadow's alone, and a wrong process id must not take the active
/// daemon down.
pub fn ignore_orders() -> std::io::Result<()> {
    // SAFETY: setting the action of a signal, with an action `ignore_orders_with` made.
    ignore_orders_with(|action| unsafe { libc::sigaction(libc::SIGUSR1, action, std::ptr::null_mut()) })
}

/// [`ignore_orders`], with the system's call given as `set`, which is handed the
/// action and gives what `sigaction` gives.
fn ignore_orders_with(set: impl Fn(&libc::sigaction) -> libc::c_int) -> std::io::Result<()> {
    set_disposition(libc::SIG_IGN, 0, set)
}

/// An action with `handler` and `flags` and an emptied mask, given to `set`,
/// whose failure is the error.
fn set_disposition(handler: libc::sighandler_t, flags: libc::c_int, set: impl Fn(&libc::sigaction) -> libc::c_int) -> std::io::Result<()> {
    // SAFETY: the action is zeroed and then given a handler that is the
    // system's ignore or one that only uses atomics, which a signal handler may
    // do, and a mask that is emptied.
    let action = unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handler;
        action.sa_flags = flags;
        libc::sigemptyset(&mut action.sa_mask);
        action
    };
    if set(&action) == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

/// What a daemon says when it could not set how `SIGUSR1` is taken, none if it
/// could: the signal then stays as the daemon was started with it, which ends
/// the process unless it was started with the signal ignored or blocked, which
/// survive an exec. A shadow that cannot take the order cannot be told to
/// promote.
pub fn order_signal_note(shadow: bool, set: &std::io::Result<()>) -> Option<String> {
    let e = set.as_ref().err()?;
    Some(if shadow {
        format!("cannot set how SIGUSR1 is taken: {e}; the signal stays as this daemon was started with it, so this shadow cannot be told to promote, and a SIGUSR1 ends it unless the daemon was started with the signal ignored or blocked, which survive an exec")
    } else {
        format!("cannot set how SIGUSR1 is taken: {e}; the signal stays as this daemon was started with it, so a stray SIGUSR1 would end it unless the daemon was started with the signal ignored or blocked, which survive an exec")
    })
}

/// How a daemon takes `SIGUSR1`, which only a daemon in a slot does: a shadow
/// takes it as the order to promote, with `take`, and any other ignores it,
/// with `ignore`, since it would end the process. The words to say if it could
/// not, none if it could or the daemon has no slot.
pub fn set_order_signal(slotted: bool, shadow: bool, take: &dyn Fn() -> std::io::Result<()>, ignore: &dyn Fn() -> std::io::Result<()>) -> Option<String> {
    if !slotted {
        return None;
    }
    let set = if shadow { take() } else { ignore() };
    order_signal_note(shadow, &set)
}

/// How far a daemon has got, which `serve` moves on and the handover thread
/// reads: seeded once its clients are subscribed and its tracker read, and
/// leaving from the moment it is told to stop, before anything is torn down.
/// A daemon that is not seeded, or is leaving, takes no order and no answer
/// that would make it the one that enforces.
#[derive(Default)]
pub struct Progress {
    seeded: AtomicBool,
    leaving: AtomicBool,
}

impl Progress {
    pub fn mark_seeded(&self) {
        self.seeded.store(true, Ordering::Release);
    }

    pub fn mark_leaving(&self) {
        self.leaving.store(true, Ordering::Release);
    }

    /// Whether it enforces as the daemon it would replace does: seeded, and
    /// not leaving.
    pub fn ready(&self) -> bool {
        self.seeded.load(Ordering::Acquire) && !self.leaving.load(Ordering::Acquire)
    }

    /// Whether the daemon is stopping: `stop` is set, or it is leaving.
    pub fn stopping(&self, stop: &AtomicBool) -> bool {
        stop.load(Ordering::Relaxed) || self.leaving.load(Ordering::Acquire)
    }
}

/// What `guard status` says of a daemon's part in a handover, from where it is:
/// retired once it has given up; a shadow until it has taken over; otherwise
/// the one that enforces and tells. `seeded` is [`Progress::ready`], and a
/// shadow is said to take an order only when it is seeded and has read the
/// active side's offer (`offer_read`).
pub fn handover_status(role: Role, seeded: bool, retired: bool, took_over: bool, offer_read: bool) -> control::protocol::HandoverStatus {
    use control::protocol::{ROLE_PRIMARY, ROLE_RETIRED, ROLE_SHADOW};
    let name = if retired {
        ROLE_RETIRED
    } else if role == Role::Shadow && !took_over {
        ROLE_SHADOW
    } else {
        ROLE_PRIMARY
    };
    control::protocol::HandoverStatus { seeded, role: name.to_owned(), takes_order: (name == ROLE_SHADOW).then_some(seeded && offer_read) }
}

/// What the daemon moves as it goes, which the status reads where it is made:
/// the role it began in, how far it has got, and whether it has given up or
/// taken over.
pub struct Stance {
    role: Role,
    progress: std::sync::Arc<Progress>,
    retired: std::sync::Arc<AtomicBool>,
    took_over: std::sync::Arc<AtomicBool>,
    orders: &'static Orders,
}

impl Stance {
    pub fn new(role: Role, progress: std::sync::Arc<Progress>, retired: std::sync::Arc<AtomicBool>, took_over: std::sync::Arc<AtomicBool>, orders: &'static Orders) -> Stance {
        Stance { role, progress, retired, took_over, orders }
    }

    /// The daemon's part in a handover, as it is now.
    pub fn status(&self) -> control::protocol::HandoverStatus {
        handover_status(self.role, self.progress.ready(), self.retired.load(Ordering::Acquire), self.took_over.load(Ordering::Acquire), self.orders.open())
    }
}

/// What a side's loop asks of the daemon.
pub trait Hooks: Sync {
    /// Milliseconds on a clock that only goes forward.
    fn now_ms(&self) -> u64;
    /// The active side's place in its decision log, to offer.
    fn watermark(&self) -> u64;
    /// Whether the daemon's own clients are subscribed and its tracker seeded,
    /// which a shadow must be before it may take over: until then it does not
    /// enforce as the one it replaces does.
    fn own_ready(&self) -> bool;
    /// The orders to promote the daemon is given.
    fn orders(&self) -> &Orders;
    /// Whether the daemon is stopping.
    fn stopping(&self) -> bool;
    /// Mute the process at the other end of `conn`, which passed the check, on
    /// each of the daemon's Endpoint Security clients, by its audit token. Each
    /// side does it before it sends a word that gives up or takes over, so that
    /// neither judges the other's opens while its own worker waits on it. An
    /// error ends the handover with the daemon unchanged.
    fn mute_peer(&self, conn: &UnixStream) -> Result<(), String>;
    /// The active side stops being primary.
    fn give_up(&self);
    /// The shadow becomes primary. Called only while the daemon is not
    /// stopping.
    fn take_over(&self);
    /// A line for the daemon's log.
    fn say(&self, line: &str);
}

/// Wait until the daemon's own clients are subscribed and its tracker seeded,
/// which neither side of a handover takes a step before: it could not tell
/// the other slot's daemon from any other process, and does not yet enforce
/// as the one it replaces does. False if the daemon stops first.
pub fn wait_ready(hooks: &dyn Hooks) -> bool {
    while !hooks.own_ready() {
        if hooks.stopping() {
            return false;
        }
        say_orders(hooks);
        thread::sleep(POLL);
    }
    true
}

/// The handover thread of a daemon in a slot, apart from what each end needs of
/// the daemon, which is given: wait until the daemon is ready; a shadow
/// connects, with `connect`, and whatever its end it no longer waits for an
/// order; the daemon that `serves` the handover socket then does so, with
/// `serve`; and the thread then says the orders that come, until `stop`.
pub fn handover_thread(hooks: &dyn Hooks, role: Role, stop: &AtomicBool, connect: &dyn Fn(), serves: &dyn Fn() -> bool, serve: &dyn Fn()) {
    if !wait_ready(hooks) {
        return;
    }
    if role == Role::Shadow {
        connect();
        hooks.orders().stand(Posture::After);
    }
    if serves() {
        serve();
    }
    while !stop.load(Ordering::Relaxed) {
        say_orders(hooks);
        thread::sleep(Duration::from_millis(200));
    }
}

/// Say the orders that came when the shadow could not take one up: those
/// before it was ready, and those after it had asked or its handover was over.
pub fn say_orders(hooks: &dyn Hooks) {
    if hooks.orders().take_early() > 0 {
        hooks.say(DROPPED);
    }
    if hooks.orders().take_late() > 0 {
        hooks.say(IGNORED);
    }
}

const IGNORED: &str = "handover: an order to promote came when this daemon had asked the active side to promote, or its handover was over or ending, so it is ignored";

const STOPPING: &str = "handover: an order to promote came as this daemon began to stop, so it is not asked for";

const TAKEN: &str = "handover: an order to promote is taken up: this shadow asks the active side to promote";

const DROPPED: &str = "handover: an order to promote came when this daemon could not take it up, so it is dropped; send it again once the shadow says it is ready";

/// Run one connection, whose first event is `first`, until the machine's end:
/// the other side done with it, an end of the handover, or the daemon's stop.
/// Returns the machine's state.
///
/// A daemon that is stopping ends a handover that has not gone as far as
/// `promote`; one that has asked keeps reading for the answer, as it cannot
/// know whether the active side has retired, and gives it up only after
/// [`STOP_WAIT_MS`].
pub fn drive(machine: &mut Machine, conn: &mut UnixStream, hooks: &dyn Hooks, first: Event) -> State {
    let mut decoder = Decoder::default();
    let mut pending = std::collections::VecDeque::from([first]);
    // A socket whose peer has already gone refuses a timeout on macOS, and has
    // nothing to read: it is a connection that has ended.
    let mut open = conn.set_read_timeout(Some(POLL)).is_ok() && conn.set_write_timeout(Some(SEND_WAIT)).is_ok();
    if !open {
        pending.push_back(Event::Disconnected);
    }
    let mut buf = [0u8; 256];
    let mut stop_began: Option<u64> = None;
    let mut last_refused = None;
    let mut said_ready = false;
    loop {
        let Some(event) = pending.pop_front() else {
            // Only once every message before it has been answered.
            if open && let Some(e) = decoder.fault() {
                hooks.say(&format!("the other slot's daemon sent what is no message ({e:?}); the connection is closed"));
                open = false;
                let _ = conn.shutdown(Shutdown::Both);
                pending.push_back(Event::Disconnected);
                continue;
            }
            let now = hooks.now_ms();
            let stopping = hooks.stopping();
            if stopping && machine.state() != State::Promoting {
                pending.push_back(Event::Cancel);
                continue;
            }
            if stopping {
                let began = *stop_began.get_or_insert(now);
                if now.saturating_sub(began) >= STOP_WAIT_MS {
                    hooks.say("handover: stopping before the active side answered promote, which is not waited for any longer");
                    open = false;
                    let _ = conn.shutdown(Shutdown::Both);
                    pending.push_back(Event::Disconnected);
                    continue;
                }
            }
            say_orders(hooks);
            // An order is held only while the shadow is open to one, which is
            // the state Ready, so that is the state it is in here. A stop that
            // began after the look above is answered by the next one, and the
            // order is dropped.
            if hooks.orders().take() {
                if hooks.stopping() {
                    hooks.say(STOPPING);
                    continue;
                }
                hooks.say(TAKEN);
                pending.push_back(Event::Promote);
                continue;
            }
            pending.push_back(Event::Tick);
            if open {
                match conn.read(&mut buf) {
                    Ok(0) => {
                        open = false;
                        pending.push_back(Event::Disconnected);
                    }
                    // An error is `fault`'s to give, above.
                    Ok(n) => pending.extend(decoder.push(&buf[..n]).unwrap_or_default().into_iter().map(Event::Received)),
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {}
                    Err(_) => {
                        open = false;
                        pending.push_back(Event::Disconnected);
                    }
                }
            } else {
                thread::sleep(POLL);
            }
            continue;
        };
        machine.set_watermark(hooks.watermark());
        let outcome = machine.step(hooks.now_ms(), event);
        if let Some(why) = outcome.refused
            && last_refused != Some((machine.state(), why))
        {
            last_refused = Some((machine.state(), why));
            hooks.say(&format!("handover: an event was refused in state {:?}: {why:?}", machine.state()));
        }
        let mut closed = false;
        for action in outcome.actions {
            match action {
                Action::Send(m) => {
                    if open && conn.write_all(m.line().as_bytes()).is_err() {
                        open = false;
                        let _ = conn.shutdown(Shutdown::Both);
                        pending.push_back(Event::Disconnected);
                    }
                }
                Action::Close => {
                    closed = true;
                    let _ = conn.shutdown(Shutdown::Write);
                }
                Action::GiveUp => hooks.give_up(),
                Action::TakeOver if hooks.stopping() => {
                    hooks.say("handover: promoted, but this daemon is stopping, so it publishes no socket and takes no decision log; the other slot's sockets stay where they are");
                }
                Action::TakeOver => hooks.take_over(),
            }
        }
        // Open to an order from the moment the offer is read, and not after
        // the shadow has asked or the handover has ended. Those that came
        // sooner are said before it says it is ready, however they came.
        if machine.side() == Side::Shadow {
            hooks.orders().stand(match machine.state() {
                // Not open to an order once the daemon is leaving: one held then
                // is not to be sent again, since the shadow will not be ready.
                State::Ready if hooks.stopping() => Posture::After,
                State::Ready if hooks.own_ready() => Posture::Open,
                State::Promoting | State::Promoted => Posture::After,
                // Offered and then ended: it is not tried again, so the shadow
                // is never ready again for an order to be sent once it is.
                State::Withdrawn if machine.offered().is_some() => Posture::After,
                _ => Posture::Before,
            });
        }
        if machine.state() == State::Ready && !said_ready {
            said_ready = true;
            say_orders(hooks);
            hooks.say(&format!("handover: ready: the active side's offer is read; `kill -USR1 {}` promotes this daemon", std::process::id()));
        }
        let done = matches!(machine.state(), State::Retired | State::Promoted | State::Withdrawn);
        if closed || done {
            if open && let Some(e) = decoder.fault() {
                hooks.say(&format!("the other slot's daemon sent what is no message ({e:?}) after the handover's last message, which changes nothing"));
            }
            say_orders(hooks);
            return machine.state();
        }
    }
}

/// The active side: take each shadow that connects to `listener`, one at a
/// time, check it with `check`, and drive the handover with it, until `stop`
/// or until this side has given up. A process that fails the check is closed
/// on, and said at most once a second, with the number held back.
pub fn serve_active(listener: &UnixListener, machine: &mut Machine, hooks: &dyn Hooks, check: &dyn Fn(&UnixStream) -> Result<(), PeerRefusal>, stop: &AtomicBool) {
    if listener.set_nonblocking(true).is_err() {
        hooks.say("handover: the socket cannot be made to wait, so no shadow can be met");
        return;
    }
    let mut limiter = Limiter::new(REFUSAL_SAID_EVERY_MS);
    while !stop.load(Ordering::Relaxed) && machine.state() != State::Retired {
        say_orders(hooks);
        match listener.accept() {
            Ok((mut conn, _)) => {
                let _ = conn.set_nonblocking(false);
                match check(&conn) {
                    Ok(()) => {
                        if mute_or_abort(&mut conn, hooks) {
                            hooks.say("handover: the other slot's daemon connected");
                            let state = drive(machine, &mut conn, hooks, Event::Accepted);
                            hooks.say(&format!("handover: this side is {state:?}"));
                        } else {
                            drive(machine, &mut conn, hooks, Event::Refused);
                        }
                    }
                    Err(why) => {
                        if let Some(held) = limiter.allow(hooks.now_ms()) {
                            hooks.say(&format!("handover: a process that connected is not the other slot's daemon: {why:?}{}", held_words(held)));
                        }
                        drive(machine, &mut conn, hooks, Event::Refused);
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => thread::sleep(POLL),
            Err(e) => {
                hooks.say(&format!("handover: accepting failed: {e}"));
                thread::sleep(POLL);
            }
        }
    }
}

/// Sleep `wait`, in short parts, ending early when `stop`.
fn sleep_unless(wait: Duration, hooks: &dyn Hooks, stop: &AtomicBool) {
    let mut left = wait;
    while !left.is_zero() && !stop.load(Ordering::Relaxed) && !hooks.stopping() {
        say_orders(hooks);
        let part = left.min(POLL);
        thread::sleep(part);
        left -= part;
    }
}

/// The shadow: connect to the active slot's socket at `path`, trying again
/// until it is there or `stop`, check what answers with `check`, and drive the
/// handover, with a new machine from `make` for each try, to its end. A check
/// that failed for a read that raced the process, and a handover the active
/// side ended before it offered, as when it had not yet recorded this process,
/// are tried again, with a longer wait each time, for [`RETRY_FOR_MS`]. Gives
/// the state the last try ended in.
pub fn connect_shadow(path: &Path, make: &dyn Fn() -> Machine, hooks: &dyn Hooks, check: &dyn Fn(&UnixStream) -> Result<(), PeerRefusal>, stop: &AtomicBool) -> State {
    connect_shadow_with(&|| UnixStream::connect(path), path, make, hooks, check, stop)
}

/// [`connect_shadow`], with the connection made by `dial`. A call that a
/// signal interrupts is made again at once, on a new socket, and is neither a
/// refusal nor a wait; the daemon's stop ends it.
fn connect_shadow_with(dial: &dyn Fn() -> std::io::Result<UnixStream>, path: &Path, make: &dyn Fn() -> Machine, hooks: &dyn Hooks, check: &dyn Fn(&UnixStream) -> Result<(), PeerRefusal>, stop: &AtomicBool) -> State {
    let began = hooks.now_ms();
    let mut said_missing = false;
    let mut limiter = Limiter::new(REFUSAL_SAID_EVERY_MS * 5);
    let mut wait = RETRY;
    let mut last = State::Starting;
    while !stop.load(Ordering::Relaxed) && !hooks.stopping() {
        let mut machine = make();
        last = machine.state();
        let mut dialled = dial();
        while dialled.as_ref().is_err_and(|e| e.kind() == ErrorKind::Interrupted) {
            if stop.load(Ordering::Relaxed) || hooks.stopping() {
                return last;
            }
            dialled = dial();
        }
        let Ok(mut conn) = dialled else {
            if !std::mem::replace(&mut said_missing, true) {
                hooks.say(&format!("handover: no one answers at {} yet; trying again", path.display()));
            }
            sleep_unless(RETRY, hooks, stop);
            continue;
        };
        let again = hooks.now_ms().saturating_sub(began) < RETRY_FOR_MS;
        match check(&conn) {
            Ok(()) => {
                if !mute_or_abort(&mut conn, hooks) {
                    return drive(&mut machine, &mut conn, hooks, Event::Refused);
                }
                hooks.say(&format!("handover: connected to the other slot's daemon at {}", path.display()));
                last = drive(&mut machine, &mut conn, hooks, Event::Accepted);
                let early = last == State::Withdrawn && machine.offered().is_none();
                if !(early && again && !stop.load(Ordering::Relaxed) && !hooks.stopping()) {
                    return last;
                }
                if let Some(held) = limiter.allow(hooks.now_ms()) {
                    hooks.say(&format!("handover: the active side's daemon ended it before it offered; trying again{}", held_words(held)));
                }
            }
            Err(why) if why.transient() && again => {
                if let Some(held) = limiter.allow(hooks.now_ms()) {
                    hooks.say(&format!("handover: what answers at {} is not yet known to be the other slot's daemon ({why:?}); trying again{}", path.display(), held_words(held)));
                }
            }
            Err(why) => {
                hooks.say(&format!("handover: what answers at {} is not the other slot's daemon: {why:?}", path.display()));
                return drive(&mut machine, &mut conn, hooks, Event::Refused);
            }
        }
        drop(conn);
        sleep_unless(wait, hooks, stop);
        wait = (wait * 2).min(RETRY_MOST);
    }
    last
}

/// The mode of every decision log guardd makes, the pending files and the
/// log a shadow takes over among them: root's alone, as `guardd-linux` makes
/// its own, since a log names every account's files.
pub const LOG_MODE: u32 = 0o600;

/// A decision log writer on `path`, which it and every file it rotates are
/// made with [`LOG_MODE`].
pub fn open_log<T: serde::Serialize + Send + 'static>(path: &Path, rotation: Option<dlog::Rotation>) -> std::io::Result<dlog::Writer<T>> {
    dlog::Writer::spawn_with_mode(path, dlog::DEFAULT_QUEUE, rotation, LOG_MODE)
}

/// The decision log's writer, which a daemon changes at its handover: a
/// shadow's records go beside the log until it takes over, and the active
/// side's go there once it has given up. Swapped, the old writer is given
/// back, for its owner to finish.
pub struct LogWriter<T = model::Record> {
    writer: Mutex<Option<dlog::Writer<T>>>,
    counts: Arc<LogCounts>,
}

/// What became of the decision log's records, over every writer there has
/// been, for the status.
#[derive(Debug, Default)]
pub struct LogCounts {
    writers: Mutex<Vec<dlog::Counts>>,
    refused_late: AtomicU64,
    let_through_late: AtomicU64,
}

impl LogCounts {
    /// An answer given late, which leaves no record: counted where it is
    /// `refused`, or in observe mode would be. One let through is not, since
    /// the late path knows neither who asked nor whether a record was due, and
    /// most of what a Mac opens is due none. A decoy's touch is counted too,
    /// though that alone is then recorded, marked late.
    pub fn answered_late(&self, refused: bool) {
        self.refused_late.fetch_add(u64::from(refused), Ordering::Relaxed);
    }

    /// One let through late that is known to have been due a record.
    pub fn let_through_late(&self) {
        self.let_through_late.fetch_add(1, Ordering::Relaxed);
    }

    /// The counts, with `more` let through late that are counted elsewhere,
    /// `would_refuse` of them to be refused but for observe mode.
    pub fn status(&self, more: u64, would_refuse: u64) -> control::protocol::DecisionLogStatus {
        let writers = self.writers.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let sum = |of: fn(dlog::Stats) -> u64| Some(writers.iter().map(|w| of(w.so_far())).sum());
        let refused = self.refused_late.load(Ordering::Relaxed);
        control::protocol::DecisionLogStatus {
            written: sum(|s| s.written),
            dropped: sum(|s| s.dropped),
            lost: sum(|s| s.failed),
            kernel: Some(0),
            late: Some(refused.saturating_add(self.let_through_late.load(Ordering::Relaxed)).saturating_add(more)),
            late_refused: Some(refused.saturating_add(would_refuse)),
            held_back: Some(0),
        }
    }

    fn follow<T: serde::Serialize + Send + 'static>(&self, w: &dlog::Writer<T>) {
        self.writers.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(w.counts());
    }
}

impl<T: serde::Serialize + Send + 'static> LogWriter<T> {
    pub fn new(writer: dlog::Writer<T>) -> LogWriter<T> {
        let counts = Arc::new(LogCounts::default());
        counts.follow(&writer);
        LogWriter { writer: Mutex::new(Some(writer)), counts }
    }

    pub fn counts(&self) -> &Arc<LogCounts> {
        &self.counts
    }

    /// Queue a record on the writer there is.
    pub fn log(&self, record: T) {
        if let Some(w) = self.lock().as_ref() {
            w.log(record);
        }
    }

    /// Put `new` in the place of the writer there is, and give that back.
    pub fn swap(&self, new: dlog::Writer<T>) -> Option<dlog::Writer<T>> {
        self.counts.follow(&new);
        self.lock().replace(new)
    }

    /// The writer changed to one on `to`, made as every log is: the one it was
    /// is finished, so that what it holds is written, and how that ended is
    /// given, none if there was none.
    pub fn switch(&self, to: &Path, rotation: Option<dlog::Rotation>) -> std::io::Result<Option<std::io::Result<dlog::Stats>>> {
        let new = open_log(to, rotation)?;
        Ok(self.swap(new).map(dlog::Writer::finish))
    }

    /// Finish the writer there is.
    pub fn finish(self) -> std::io::Result<dlog::Stats> {
        let writer = self.writer.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner);
        match writer {
            Some(w) => w.finish(),
            None => Ok(dlog::Stats { written: 0, dropped: 0, failed: 0 }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<dlog::Writer<T>>> {
        self.writer.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU64;

    use control::broker::Membership;
    use handover::{Expected, Run, Slot, peer};
    use model::{ProcessKey, ProcessToken};

    use super::*;
    use crate::broker_answer::CodeFacts;

    const PROGRAM: &str = "/Library/Application Support/Guard/slots/b/guardd.app/Contents/MacOS/guardd";
    const HASH: [u8; 20] = [0xb1; 20];

    fn token(euid: u32, pid: u32, version: u32) -> ProcessToken {
        ProcessToken::from_fields([501, euid, 20, euid, 20, pid, 100_000, version])
    }

    /// What the daemon reads of a process, given by the test.
    #[derive(Clone)]
    struct Seen {
        alive: bool,
        session: Membership,
        code: Option<CodeFacts>,
        euid: Option<u32>,
        ruid: Option<u32>,
        dyld: bool,
    }

    impl Facts for Seen {
        fn alive(&self, _: ProcessToken) -> bool {
            self.alive
        }

        fn session(&self, _: ProcessToken) -> Membership {
            self.session.clone()
        }

        fn code(&self, _: ProcessToken) -> Option<CodeFacts> {
            self.code.clone()
        }

        fn euid(&self, _: ProcessToken) -> Option<u32> {
            self.euid
        }

        fn ruid(&self, _: ProcessToken) -> Option<u32> {
            self.ruid
        }

        fn started_with_dyld(&self, _: ProcessKey) -> bool {
            self.dyld
        }

        fn expected_cdhash(&self) -> [u8; 20] {
            [0; 20]
        }
    }

    fn the_other_daemon() -> Seen {
        Seen {
            alive: true,
            session: Membership::Outside,
            code: Some(CodeFacts {
                path: PROGRAM.to_owned(),
                signing_id: None,
                team_id: None,
                platform: false,
                cdhash: Some(HASH),
                cs_flags: policy::CS_VALID,
                read_for: token(0, 812, 41).key,
            }),
            euid: Some(0),
            ruid: Some(0),
            dyld: false,
        }
    }

    fn judged(read: &Seen, token: ProcessToken, socket_pid: i32) -> Result<(), PeerRefusal> {
        let expected = Expected { exe: PROGRAM.to_owned(), cdhash: Some(HASH), own_pid: 700 };
        peer::check(&peer_facts(token, socket_pid, read), &expected)
    }

    /// The other slot's daemon, read as the daemon reads it, passes; and each
    /// wrong thing the audit token, the live process or its code can show
    /// is refused for what it is.
    #[test]
    fn the_peer_is_read_from_its_audit_token_and_each_wrong_field_is_refused() {
        let me = token(0, 812, 41);
        assert_eq!(judged(&the_other_daemon(), me, 812), Ok(()));
        let with = |f: &dyn Fn(&mut Seen)| {
            let mut r = the_other_daemon();
            f(&mut r);
            r
        };
        let code = |f: &dyn Fn(&mut CodeFacts)| with(&|r| f(r.code.as_mut().unwrap()));
        let cases: Vec<(&str, Seen, ProcessToken, i32, PeerRefusal)> = vec![
            ("an effective user that is not root", with(&|r| r.euid = Some(501)), me, 812, PeerRefusal::NotRoot),
            ("an effective user not read", with(&|r| r.euid = None), me, 812, PeerRefusal::NotRoot),
            ("a real user that is not root", with(&|r| r.ruid = Some(501)), me, 812, PeerRefusal::NotRealRoot),
            ("a real user not read", with(&|r| r.ruid = None), me, 812, PeerRefusal::NotRealRoot),
            ("a process other than the socket's", the_other_daemon(), me, 813, PeerRefusal::WrongProcess),
            ("a process that is not the one the token names", with(&|r| r.alive = false), me, 812, PeerRefusal::Changed),
            ("code read for another generation", code(&|c| c.read_for = token(0, 812, 42).key), me, 812, PeerRefusal::Changed),
            ("code that cannot be read", with(&|r| r.code = None), me, 812, PeerRefusal::Changed),
            ("this daemon itself", the_other_daemon(), token(0, 700, 41), 700, PeerRefusal::Myself),
            ("a process in a session", with(&|r| r.session = Membership::In(model::AgentTag {
                kind: model::AgentKind::ClaudeCode,
                session: "1.1".into(),
                root_token: model::ProcessToken::for_test(1, 1),
                outer: None,
            })), me, 812, PeerRefusal::InSession),
            ("a process lineage does not know", with(&|r| r.session = Membership::Unknown), me, 812, PeerRefusal::UnknownStanding),
            ("a DYLD_ variable", with(&|r| r.dyld = true), me, 812, PeerRefusal::DyldEnvironment),
            ("a signature that is not valid", code(&|c| c.cs_flags = 0), me, 812, PeerRefusal::Unsigned),
            ("code that is being debugged", code(&|c| c.cs_flags = policy::CS_VALID | policy::CS_DEBUGGED), me, 812, PeerRefusal::Unsigned),
            ("code that can be debugged", code(&|c| c.cs_flags = policy::CS_VALID | policy::CS_GET_TASK_ALLOW), me, 812, PeerRefusal::Unsigned),
            ("another program", code(&|c| c.path = "/usr/bin/true".into()), me, 812, PeerRefusal::WrongProgram),
            ("the program of the same slot", code(&|c| c.path = "/Library/Application Support/Guard/slots/a/guardd.app/Contents/MacOS/guardd".into()), me, 812, PeerRefusal::WrongProgram),
            ("another code identity", code(&|c| c.cdhash = Some([0xb2; 20])), me, 812, PeerRefusal::WrongIdentity),
            ("a code identity not read", code(&|c| c.cdhash = None), me, 812, PeerRefusal::WrongIdentity),
        ];
        for (what, read, token, socket_pid, want) in cases {
            assert_eq!(judged(&read, token, socket_pid), Err(want), "{what}");
        }
    }

    /// A fake daemon: a clock the test sets and each thing the loop does,
    /// counted.
    struct Daemon {
        now: AtomicU64,
        ready: AtomicBool,
        orders: Orders,
        /// Steps taken, counted at each `watermark`, which the loop reads before
        /// each; and the step at which an order arrives, none if 0.
        steps: AtomicU64,
        order_at: AtomicU64,
        /// An order arrives the moment the line that says the shadow is ready is said.
        order_on_ready: AtomicBool,
        /// The loop is held at its next look, and let go: `park` asks for it,
        /// `parks` counts the times it was held, `release` lets it go. An order
        /// is given at the next step the loop takes, once `order_next` is set.
        park: AtomicBool,
        parks: AtomicU64,
        release: AtomicBool,
        order_next: AtomicBool,
        /// A second order arrives the moment the line that says the first was taken is said.
        order_on_taken: AtomicBool,
        /// An order was given on the line that says the shadow is ready, and the
        /// daemon begins to stop the first time it is looked at once that order is
        /// no longer held, whatever the loop has done before.
        order_given: AtomicBool,
        stop_after_take: AtomicBool,
        /// The daemon begins to stop the moment that line is said, just after the order.
        stop_on_ready: AtomicBool,
        /// After that line, the next step brings an order and, with it, the daemon
        /// begins to leave: no longer ready, and stopping, as one flag does both.
        leave_with_order: AtomicBool,
        leave_next: AtomicBool,
        stopping: AtomicBool,
        gave_up: AtomicU64,
        took_over: AtomicU64,
        /// How many times the peer was muted, why the mute fails if it does, and
        /// the order of the mute, the give-up and the take-over.
        muted: AtomicU64,
        mute_error: Mutex<Option<String>>,
        trail: Mutex<Vec<&'static str>>,
        said: Mutex<Vec<String>>,
    }

    impl Daemon {
        /// Wait, up to 10 s, for a line that holds `text` to be said.
        fn wait_said(&self, text: &str) {
            for _ in 0..200 {
                if self.said.lock().unwrap().iter().any(|l| l.contains(text)) {
                    return;
                }
                thread::sleep(Duration::from_millis(50));
            }
            panic!("never said {text}: {:?}", self.said.lock().unwrap());
        }

        fn said(&self) -> usize {
            self.said.lock().unwrap().len()
        }

        /// A signal arrives.
        fn order(&self) {
            self.orders.arrive();
        }

        /// Hold the loop at its next look, and wait until it is held there.
        fn hold(&self) {
            let before = self.parks.load(Ordering::SeqCst);
            self.park.store(true, Ordering::SeqCst);
            while self.parks.load(Ordering::SeqCst) == before {
                thread::sleep(Duration::from_millis(5));
            }
        }

        /// Let the loop go.
        fn let_go(&self) {
            self.release.store(true, Ordering::SeqCst);
        }

        /// How many lines that hold `text` were said.
        fn said_times(&self, text: &str) -> usize {
            self.said.lock().unwrap().iter().filter(|l| l.contains(text)).count()
        }

        fn new() -> Daemon {
            Daemon { now: AtomicU64::new(0), ready: AtomicBool::new(true), orders: Orders::new(), steps: AtomicU64::new(0), order_at: AtomicU64::new(0), order_on_ready: AtomicBool::new(false), park: AtomicBool::new(false), parks: AtomicU64::new(0), release: AtomicBool::new(false), order_next: AtomicBool::new(false), order_on_taken: AtomicBool::new(false), order_given: AtomicBool::new(false), stop_after_take: AtomicBool::new(false), stop_on_ready: AtomicBool::new(false), leave_with_order: AtomicBool::new(false), leave_next: AtomicBool::new(false), stopping: AtomicBool::new(false), gave_up: AtomicU64::new(0), took_over: AtomicU64::new(0), muted: AtomicU64::new(0), mute_error: Mutex::new(None), trail: Mutex::new(Vec::new()), said: Mutex::new(Vec::new()) }
        }
    }

    impl Hooks for Daemon {
        fn now_ms(&self) -> u64 {
            self.now.load(Ordering::SeqCst)
        }

        fn watermark(&self) -> u64 {
            if self.steps.fetch_add(1, Ordering::SeqCst) + 1 == self.order_at.load(Ordering::SeqCst) || self.order_next.swap(false, Ordering::SeqCst) {
                self.order();
                if self.leave_next.swap(false, Ordering::SeqCst) {
                    self.ready.store(false, Ordering::SeqCst);
                    self.stopping.store(true, Ordering::SeqCst);
                }
            }
            1234
        }

        fn own_ready(&self) -> bool {
            self.ready.load(Ordering::SeqCst)
        }

        fn orders(&self) -> &Orders {
            &self.orders
        }

        fn stopping(&self) -> bool {
            if self.park.swap(false, Ordering::SeqCst) {
                self.parks.fetch_add(1, Ordering::SeqCst);
                while !self.release.swap(false, Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(5));
                }
            }
            if self.stop_after_take.load(Ordering::SeqCst) && self.order_given.load(Ordering::SeqCst) && self.orders.0.load(Ordering::SeqCst) & HELD == 0 {
                self.stopping.store(true, Ordering::SeqCst);
            }
            self.stopping.load(Ordering::SeqCst)
        }

        fn mute_peer(&self, _: &UnixStream) -> Result<(), String> {
            if let Some(why) = self.mute_error.lock().unwrap().clone() {
                return Err(why);
            }
            self.muted.fetch_add(1, Ordering::SeqCst);
            self.trail.lock().unwrap().push("mute");
            Ok(())
        }

        fn give_up(&self) {
            self.gave_up.fetch_add(1, Ordering::SeqCst);
            self.trail.lock().unwrap().push("give up");
        }

        fn take_over(&self) {
            self.took_over.fetch_add(1, Ordering::SeqCst);
            self.trail.lock().unwrap().push("take over");
        }

        fn say(&self, line: &str) {
            self.said.lock().unwrap().push(line.to_owned());
            if line.contains("is taken up") && self.order_on_taken.load(Ordering::SeqCst) {
                self.order();
            }
            if line.contains("promotes this daemon") && self.leave_with_order.load(Ordering::SeqCst) {
                self.order_next.store(true, Ordering::SeqCst);
                self.leave_next.store(true, Ordering::SeqCst);
            }
            if line.contains("promotes this daemon") && self.order_on_ready.load(Ordering::SeqCst) {
                self.order_given.store(true, Ordering::SeqCst);
                self.order();
                if self.stop_on_ready.load(Ordering::SeqCst) {
                    self.stopping.store(true, Ordering::SeqCst);
                }
            }
        }
    }

    /// A test of the loop that does not end in a few seconds fails the run
    /// rather than waiting for ever, as one would if the loop were wrong.
    struct Watchdog(std::sync::Arc<AtomicBool>);

    impl Watchdog {
        fn start() -> Watchdog {
            let done = std::sync::Arc::new(AtomicBool::new(false));
            let flag = std::sync::Arc::clone(&done);
            thread::spawn(move || {
                for _ in 0..200 {
                    if flag.load(Ordering::SeqCst) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                eprintln!("a test of the handover loop did not end in 20 s");
                std::process::exit(101);
            });
            Watchdog(done)
        }
    }

    impl Drop for Watchdog {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    fn active() -> Machine {
        Machine::active(Slot::A, Run::new("ra").unwrap())
    }

    fn shadow() -> Machine {
        Machine::shadow(Slot::B, Run::new("rb").unwrap())
    }

    /// Two daemons over one connection: the shadow ordered to promote, each
    /// ends where the protocol leaves it, and each does what it is told once.
    #[test]
    fn two_daemons_over_a_connection_hand_over_once() {
        let _watch = Watchdog::start();
        let (mut ca, mut cb) = UnixStream::pair().unwrap();
        let (da, db) = (Daemon::new(), Daemon::new());
        let (mut a, mut b) = (active(), shadow());
        let (sa, sb) = thread::scope(|s| {
            let ha = s.spawn(|| drive(&mut a, &mut ca, &da, Event::Accepted));
            let hb = s.spawn(|| drive(&mut b, &mut cb, &db, Event::Accepted));
            db.wait_said("promotes this daemon");
            db.order();
            (ha.join().unwrap(), hb.join().unwrap())
        });
        assert_eq!((sa, sb), (State::Retired, State::Promoted));
        assert_eq!((da.gave_up.load(Ordering::SeqCst), da.took_over.load(Ordering::SeqCst)), (1, 0));
        assert_eq!((db.gave_up.load(Ordering::SeqCst), db.took_over.load(Ordering::SeqCst)), (0, 1));
        assert_eq!(b.offered(), Some(1234), "the shadow read what the active side offered");
        assert_eq!((db.said_times("is taken up"), da.said_times("is taken up")), (1, 0), "the shadow says when it takes an order, the active side never");
        assert!(a.is_primary() != b.is_primary());
    }

    /// A shadow never ordered to promote leaves the active side primary when
    /// a wait ends: the clock is moved past it.
    #[test]
    fn a_shadow_never_told_to_promote_leaves_the_active_side_primary() {
        let _watch = Watchdog::start();
        let (mut ca, mut cb) = UnixStream::pair().unwrap();
        let (da, db) = (Daemon::new(), Daemon::new());
        let (mut a, mut b) = (active(), shadow());
        let (sa, sb) = thread::scope(|s| {
            let ha = s.spawn(|| drive(&mut a, &mut ca, &da, Event::Accepted));
            let hb = s.spawn(|| drive(&mut b, &mut cb, &db, Event::Accepted));
            // Both reach their waits, then time passes past every one.
            thread::sleep(Duration::from_millis(300));
            da.now.store(10_000_000, Ordering::SeqCst);
            db.now.store(10_000_000, Ordering::SeqCst);
            (ha.join().unwrap(), hb.join().unwrap())
        });
        assert_eq!((sa, sb), (State::Primary, State::Withdrawn));
        assert_eq!((da.gave_up.load(Ordering::SeqCst), db.took_over.load(Ordering::SeqCst)), (0, 0));
        assert!(a.is_primary() && !b.is_primary());
    }

    /// The daemon stopping ends the handover from either side, and the active
    /// side stays primary.
    #[test]
    fn a_daemon_stopping_ends_the_handover_and_the_active_side_stays_primary() {
        let _watch = Watchdog::start();
        let (mut ca, mut cb) = UnixStream::pair().unwrap();
        let (da, db) = (Daemon::new(), Daemon::new());
        let (mut a, mut b) = (active(), shadow());
        let (sa, sb) = thread::scope(|s| {
            let ha = s.spawn(|| drive(&mut a, &mut ca, &da, Event::Accepted));
            let hb = s.spawn(|| drive(&mut b, &mut cb, &db, Event::Accepted));
            thread::sleep(Duration::from_millis(300));
            db.stopping.store(true, Ordering::SeqCst);
            (ha.join().unwrap(), hb.join().unwrap())
        });
        assert_eq!((sa, sb), (State::Primary, State::Withdrawn));
        assert!(a.is_primary() && da.gave_up.load(Ordering::SeqCst) == 0);
    }

    /// A message that comes with bytes that are none after it counts as it
    /// would in a read of its own: the order is taken up and answered before
    /// the connection is closed.
    #[test]
    fn a_message_before_what_is_none_is_answered() {
        let _watch = Watchdog::start();
        let (mut ca, mut cb) = UnixStream::pair().unwrap();
        let da = Daemon::new();
        let mut a = active();
        cb.write_all(b"hello b rb 1\npromote\nthis is not a message\n").unwrap();
        assert_eq!(drive(&mut a, &mut ca, &da, Event::Accepted), State::Retired);
        assert_eq!(da.gave_up.load(Ordering::SeqCst), 1);
        assert_eq!((da.said_times("no message"), da.said_times("after the handover's last message")), (1, 1));
        drop(ca);
        let mut sent = String::new();
        cb.read_to_string(&mut sent).unwrap();
        assert!(sent.ends_with("promoted\n"), "{sent:?}");
    }

    /// Bytes that are no message close the connection and end the handover on
    /// the side that read them; the active side stays primary.
    #[test]
    fn what_is_no_message_ends_the_handover_and_the_active_side_stays_primary() {
        let _watch = Watchdog::start();
        let (mut ca, mut cb) = UnixStream::pair().unwrap();
        let da = Daemon::new();
        let mut a = active();
        cb.write_all(b"hello b rb 1\nthis is not a message\n").unwrap();
        let state = drive(&mut a, &mut ca, &da, Event::Accepted);
        assert_eq!(state, State::Primary);
        assert!(a.is_primary() && da.gave_up.load(Ordering::SeqCst) == 0);
        assert_eq!((da.said_times("no message"), da.said_times("after the handover's last message")), (1, 0));
    }

    fn said_refusals(d: &Daemon) -> usize {
        d.said.lock().unwrap().iter().filter(|l| l.contains("not the other slot's daemon")).count()
    }

    /// A peer that fails the check is told nothing and the connection ends;
    /// the active side stays primary and meets the next.
    #[test]
    fn a_peer_that_fails_the_check_is_closed_on_and_the_active_side_stays_primary() {
        let _watch = Watchdog::start();
        let dir = std::env::temp_dir().join(format!("shadow-refused-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("handover.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (da, stop) = (Daemon::new(), AtomicBool::new(false));
        let mut a = active();
        let refused = |_: &UnixStream| Err(PeerRefusal::InSession);
        thread::scope(|s| {
            let listener = &listener;
            let h = s.spawn(|| serve_active(listener, &mut a, &da, &refused, &stop));
            let mut peer = UnixStream::connect(&path).unwrap();
            let mut got = Vec::new();
            peer.read_to_end(&mut got).unwrap();
            assert!(got.is_empty(), "told nothing: {got:?}");
            // And each that connects is met as before, a flood of them said
            // once, with how many were held back said at the next.
            for _ in 0..49 {
                UnixStream::connect(&path).unwrap().read_to_end(&mut got).unwrap();
            }
            assert_eq!(said_refusals(&da), 1, "50 refusals in one second said once");
            da.now.store(REFUSAL_SAID_EVERY_MS, Ordering::SeqCst);
            UnixStream::connect(&path).unwrap().read_to_end(&mut got).unwrap();
            da.wait_said("49 more since the last said");
            stop.store(true, Ordering::SeqCst);
            h.join().unwrap();
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(a.state(), State::Primary);
        assert_eq!(said_refusals(&da), 2);
        assert!(!da.said.lock().unwrap().iter().any(|l| l.contains("this side is")), "a refusal says no second line");
    }

    /// The shadow tries again until the active slot's socket is there, then
    /// the two hand over through a real socket.
    #[test]
    fn a_shadow_that_connects_late_hands_over_through_the_socket() {
        let _watch = Watchdog::start();
        let dir = std::env::temp_dir().join(format!("shadow-late-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("handover.sock");
        let (da, db, stop) = (Daemon::new(), Daemon::new(), AtomicBool::new(false));
        let mut a = active();
        let ok = |_: &UnixStream| Ok(());
        let sb = thread::scope(|s| {
            let hb = s.spawn(|| connect_shadow(&path, &shadow, &db, &ok, &AtomicBool::new(false)));
            s.spawn(|| {
                db.wait_said("promotes this daemon");
                db.order();
            });
            thread::sleep(Duration::from_millis(700));
            let listener = UnixListener::bind(&path).unwrap();
            let (a, da, ok, stop) = (&mut a, &da, &ok, &stop);
            let ha = s.spawn(move || serve_active(&listener, a, da, ok, stop));
            let sb = hb.join().unwrap();
            ha.join().unwrap();
            sb
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!((a.state(), sb), (State::Retired, State::Promoted));
        assert!(db.said.lock().unwrap().iter().any(|l| l.contains("no one answers")), "said once that it waits");
        let connected = |d: &Daemon, text: &str| d.said.lock().unwrap().iter().filter(|l| l.contains(text)).count();
        assert_eq!(connected(&db, "handover: connected to the other slot's daemon at "), 1, "the shadow says it is connected, once");
        assert_eq!(connected(&da, "handover: the other slot's daemon connected"), 1, "and the active side says a shadow is");
        assert_eq!(connected(&db, "ready: the active side's offer is read; `kill -USR1 "), 1, "and then that it is ready to be told to promote");
        assert_eq!((da.gave_up.load(Ordering::SeqCst), db.took_over.load(Ordering::SeqCst)), (1, 1));
    }

    /// What the status says of a daemon's part: retired once it has given up,
    /// whatever else; a shadow until it has taken over; the one that enforces
    /// and tells otherwise; and a shadow takes an order only once it is seeded
    /// and has read the offer.
    #[test]
    fn the_status_names_the_daemons_part_and_whether_a_shadow_would_take_an_order() {
        use control::protocol::{ROLE_PRIMARY, ROLE_RETIRED, ROLE_SHADOW};
        let of = |role, seeded, retired, took_over, offer| handover_status(role, seeded, retired, took_over, offer);
        let cases = [
            (of(Role::Primary, true, false, false, false), ROLE_PRIMARY, true, None),
            (of(Role::Primary, false, false, false, false), ROLE_PRIMARY, false, None),
            (of(Role::Primary, true, true, false, false), ROLE_RETIRED, true, None),
            (of(Role::Shadow, true, false, false, true), ROLE_SHADOW, true, Some(true)),
            (of(Role::Shadow, true, false, false, false), ROLE_SHADOW, true, Some(false)),
            (of(Role::Shadow, false, false, false, true), ROLE_SHADOW, false, Some(false)),
            (of(Role::Shadow, false, false, false, false), ROLE_SHADOW, false, Some(false)),
            (of(Role::Shadow, true, false, true, true), ROLE_PRIMARY, true, None),
            (of(Role::Shadow, true, true, true, false), ROLE_RETIRED, true, None),
        ];
        for (i, (got, role, seeded, takes)) in cases.into_iter().enumerate() {
            assert_eq!((got.role.as_str(), got.seeded, got.takes_order), (role, seeded, takes), "case {i}");
        }
    }

    /// A shadow is open to an order from the moment it has read the offer, and
    /// not before it nor once it has asked or ended, whether or not an order is
    /// held.
    #[test]
    fn a_shadow_is_open_to_an_order_only_between_the_offer_and_its_asking() {
        let o = Orders::new();
        assert!(!o.open(), "starting");
        o.stand(Posture::Open);
        assert!(o.open());
        o.arrive();
        assert!(o.open(), "an order held does not close it");
        assert!(o.take());
        assert!(o.open(), "nor does taking it, which the loop does as it asks");
        o.stand(Posture::After);
        assert!(!o.open(), "asked or ended");
        o.stand(Posture::Before);
        assert!(!o.open());
    }

    /// The status reads what the daemon moves, where it is made: seeded and
    /// not leaving, retired, taken over, and the order's posture.
    #[test]
    fn the_stance_reads_what_the_daemon_moves() {
        use std::sync::Arc;
        let orders: &'static Orders = Box::leak(Box::new(Orders::new()));
        let (progress, retired, took_over) = (Arc::new(Progress::default()), Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let standing = Stance::new(Role::Shadow, Arc::clone(&progress), Arc::clone(&retired), Arc::clone(&took_over), orders);
        let now = || {
            let s = standing.status();
            (s.role, s.seeded, s.takes_order)
        };
        assert_eq!(now(), ("shadow".to_owned(), false, Some(false)), "just started");
        progress.mark_seeded();
        assert_eq!(now(), ("shadow".to_owned(), true, Some(false)), "seeded, no offer read");
        orders.stand(Posture::Open);
        assert_eq!(now(), ("shadow".to_owned(), true, Some(true)), "the offer is read");
        progress.mark_leaving();
        assert_eq!(now(), ("shadow".to_owned(), false, Some(false)), "leaving, so no order is taken");
        let leaving = Stance::new(Role::Shadow, Arc::new(Progress::default()), Arc::clone(&retired), Arc::clone(&took_over), orders);
        leaving.progress.mark_seeded();
        took_over.store(true, Ordering::Release);
        assert_eq!(leaving.status().role, "primary", "taken over");
        retired.store(true, Ordering::Release);
        assert_eq!(leaving.status().role, "retired", "and then given up");
    }

    /// The token to mute is the peer's own, kept only while the same image
    /// runs at its pid, and never this daemon's.
    #[test]
    fn the_token_to_mute_is_the_peers_while_the_same_image_runs_at_its_pid_and_never_the_daemons_own() {
        let peer = token(0, 812, 41);
        assert_eq!(mute_target(700, peer, Some(token(0, 812, 41))), Ok(peer));
        assert_eq!(mute_target(812, peer, Some(token(0, 812, 41))), Err(MuteRefusal::Itself), "never the daemon's own");
        assert_eq!(mute_target(812, peer, None), Err(MuteRefusal::Itself), "its own is refused before anything is read");
        assert_eq!(mute_target(700, peer, None), Err(MuteRefusal::Gone), "a process that has ended");
        assert_eq!(mute_target(700, peer, Some(token(0, 812, 42))), Err(MuteRefusal::Stale), "another image at the pid is not muted");
        assert_eq!(mute_target(700, peer, Some(token(0, 813, 41))), Err(MuteRefusal::Stale), "nor is one the pid does not name");
        let words: Vec<_> = [MuteRefusal::Itself, MuteRefusal::Gone, MuteRefusal::Stale].map(MuteRefusal::words).to_vec();
        assert!(words.iter().all(|w| !w.is_empty()) && words[0] != words[1] && words[1] != words[2] && words[0] != words[2], "each is said in words of its own");
    }

    /// Each client of the daemon that was added is asked to mute, in order; one
    /// that cannot undoes what the earlier ones did, and is named; a set that
    /// is closed, or has no client, mutes nothing.
    #[test]
    fn every_client_is_asked_to_mute_and_one_that_fails_undoes_the_rest() {
        let set: PeerMutes<u8> = PeerMutes::default();
        set.add("the main client", 1);
        set.add("the self-protection client", 2);
        set.add("the signals client", 3);
        assert_eq!(set.names(), ["the main client", "the self-protection client", "the signals client"]);
        let (asked, undone) = (Mutex::new(Vec::new()), Mutex::new(Vec::new()));
        let mute_unless = |bad: u8| {
            asked.lock().unwrap().clear();
            undone.lock().unwrap().clear();
            set.mute(
                &|c| {
                    asked.lock().unwrap().push(c);
                    c != bad
                },
                &|c| {
                    undone.lock().unwrap().push(c);
                    true
                },
            )
        };
        assert_eq!(mute_unless(0), Ok(()));
        assert_eq!((asked.lock().unwrap().clone(), undone.lock().unwrap().clone()), (vec![1, 2, 3], vec![]), "all three mute, and nothing is undone");
        assert_eq!(mute_unless(3), Err("the signals client could not mute it".to_owned()));
        assert_eq!((asked.lock().unwrap().clone(), undone.lock().unwrap().clone()), (vec![1, 2, 3], vec![1, 2]), "the two that muted are undone");
        assert_eq!(mute_unless(2), Err("the self-protection client could not mute it".to_owned()));
        assert_eq!((asked.lock().unwrap().clone(), undone.lock().unwrap().clone()), (vec![1, 2], vec![1]), "the third is not asked, the first is undone");
        assert_eq!(mute_unless(1), Err("the main client could not mute it".to_owned()));
        assert_eq!((asked.lock().unwrap().clone(), undone.lock().unwrap().clone()), (vec![1], vec![]), "nothing to undo");
        set.close();
        assert!(set.mute(&|_| panic!("a closed set is never muted on"), &|_| true).is_err(), "no mute reaches a client that is being deleted");
        set.add("a late client", 9);
        assert!(set.names().is_empty(), "nothing is added once it is closed");
        let none: PeerMutes<u8> = PeerMutes::default();
        assert!(none.mute(&|_| true, &|_| true).is_err(), "no client at all is not a mute");
    }

    /// The token that is muted is the one the socket named, on every client,
    /// and for no process that is the daemon itself, has ended, has had its
    /// pid taken by another, or whose token was not read.
    #[test]
    fn the_peers_token_is_muted_on_every_client_and_nothing_is_muted_for_one_that_is_not_the_peer() {
        let set: PeerMutes<u8> = PeerMutes::default();
        for (name, c) in [("the main client", 1), ("the self-protection client", 2), ("the signals client", 3)] {
            set.add(name, c);
        }
        let peer = token(0, 812, 41);
        let calls = Mutex::new(Vec::new());
        let run = |own: u32, given: Option<(ProcessToken, &'static str)>, now: Option<ProcessToken>| {
            calls.lock().unwrap().clear();
            let read = |pid: i32| {
                assert_eq!(pid, 812, "what runs at the peer's pid is read");
                now
            };
            let r = mute_peer_with(
                own,
                given,
                &read,
                &set,
                &|c, raw| {
                    calls.lock().unwrap().push((c, *raw));
                    true
                },
                &|_, _| true,
            );
            (r, calls.lock().unwrap().clone())
        };
        let same = Some(token(0, 812, 41));
        assert_eq!(run(700, Some((peer, "raw")), same), (Ok(()), vec![(1, "raw"), (2, "raw"), (3, "raw")]), "its own raw token, on all three");
        let nothing = |why: &str, (r, calls): (Result<(), String>, Vec<(u8, &str)>)| {
            assert!(r.is_err(), "{why}");
            assert!(calls.is_empty(), "{why}: nothing is muted");
        };
        nothing("the daemon itself", run(812, Some((peer, "raw")), same));
        nothing("a process that has ended", run(700, Some((peer, "raw")), None));
        nothing("a pid another process has taken", run(700, Some((peer, "raw")), Some(token(0, 812, 42))));
        let unread = mute_peer_with::<u8, &str>(700, None, &|_| same, &set, &|_, _| panic!("a token that was not read is muted"), &|_, _| true);
        assert!(unread.is_err(), "a token that cannot be read is no mute");
    }

    /// The side that is met and the side that connects each mute the peer once
    /// it has passed the check, and before the one gives up and the other takes
    /// over, which each does only on the other's word.
    #[test]
    fn each_side_mutes_the_peer_once_it_has_passed_the_check_and_before_it_gives_up_or_takes_over() {
        let _watch = Watchdog::start();
        let dir = std::env::temp_dir().join(format!("shadow-mute-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("handover.sock");
        let (da, db, stop) = (Daemon::new(), Daemon::new(), AtomicBool::new(false));
        let mut a = active();
        let ok = |_: &UnixStream| Ok(());
        let listener = UnixListener::bind(&path).unwrap();
        let sb = thread::scope(|s| {
            let hb = s.spawn(|| connect_shadow(&path, &shadow, &db, &ok, &AtomicBool::new(false)));
            s.spawn(|| {
                db.wait_said("promotes this daemon");
                db.order();
            });
            let (a, da, ok, stop, listener) = (&mut a, &da, &ok, &stop, &listener);
            let ha = s.spawn(move || serve_active(listener, a, da, ok, stop));
            let sb = hb.join().unwrap();
            ha.join().unwrap();
            sb
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!((a.state(), sb), (State::Retired, State::Promoted));
        assert_eq!((da.muted.load(Ordering::SeqCst), db.muted.load(Ordering::SeqCst)), (1, 1), "each muted its peer once");
        assert_eq!(*da.trail.lock().unwrap(), ["mute", "give up"], "the active side mutes before it gives up");
        assert_eq!(*db.trail.lock().unwrap(), ["mute", "take over"], "the shadow mutes before it takes over");
    }

    /// A process that fails the check is muted by no one, on either side.
    #[test]
    fn a_peer_that_fails_the_check_is_muted_by_no_one() {
        let _watch = Watchdog::start();
        let dir = std::env::temp_dir().join(format!("shadow-nomute-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("handover.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (da, stop) = (Daemon::new(), AtomicBool::new(false));
        let mut a = active();
        let refused = |_: &UnixStream| Err(PeerRefusal::InSession);
        thread::scope(|s| {
            let listener = &listener;
            let h = s.spawn(|| serve_active(listener, &mut a, &da, &refused, &stop));
            let mut got = Vec::new();
            UnixStream::connect(&path).unwrap().read_to_end(&mut got).unwrap();
            assert!(got.is_empty(), "told nothing, not even an abort: {got:?}");
            stop.store(true, Ordering::SeqCst);
            h.join().unwrap();
        });
        assert_eq!((da.muted.load(Ordering::SeqCst), a.state()), (0, State::Primary), "the active side mutes no process that failed the check");
        // The shadow, met by a process that fails the check.
        let db = Daemon::new();
        listener.set_nonblocking(false).unwrap();
        let accepted = thread::scope(|s| {
            let h = s.spawn(|| connect_shadow(&path, &shadow, &db, &refused, &AtomicBool::new(false)));
            let (mut conn, _) = listener.accept().unwrap();
            let mut got = Vec::new();
            conn.read_to_end(&mut got).unwrap();
            assert!(got.is_empty(), "the shadow sent nothing: {got:?}");
            h.join().unwrap()
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!((db.muted.load(Ordering::SeqCst), accepted), (0, State::Withdrawn), "the shadow mutes no process that failed the check");
    }

    /// A mute that fails ends the handover with the peer told `abort peer`
    /// and nothing else: the active side stays primary and gives nothing up,
    /// and the shadow takes nothing over and sends no `promote`.
    #[test]
    fn a_mute_that_fails_ends_the_handover_with_abort_peer_and_nothing_is_promoted() {
        let _watch = Watchdog::start();
        let dir = std::env::temp_dir().join(format!("shadow-mutefail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("handover.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let ok = |_: &UnixStream| Ok(());
        // The active side.
        let (da, stop) = (Daemon::new(), AtomicBool::new(false));
        *da.mute_error.lock().unwrap() = Some("the signals client could not mute it".to_owned());
        let mut a = active();
        thread::scope(|s| {
            let listener = &listener;
            let h = s.spawn(|| serve_active(listener, &mut a, &da, &ok, &stop));
            let mut peer = UnixStream::connect(&path).unwrap();
            let mut got = String::new();
            peer.read_to_string(&mut got).unwrap();
            assert_eq!(got, "abort peer\n", "told it is not a peer, and nothing more");
            da.wait_said("is not muted (the signals client could not mute it)");
            stop.store(true, Ordering::SeqCst);
            h.join().unwrap();
        });
        assert_eq!(a.state(), State::Primary, "the active side is primary and unchanged");
        assert_eq!((da.gave_up.load(Ordering::SeqCst), da.muted.load(Ordering::SeqCst)), (0, 0));
        assert!(da.trail.lock().unwrap().is_empty());
        assert!(!da.said.lock().unwrap().iter().any(|l| l.contains("this side is") || l.contains("daemon connected")), "no handover went on");
        // The shadow.
        let db = Daemon::new();
        *db.mute_error.lock().unwrap() = Some("the main client could not mute it".to_owned());
        listener.set_nonblocking(false).unwrap();
        let (end, got) = thread::scope(|s| {
            let h = s.spawn(|| connect_shadow(&path, &shadow, &db, &ok, &AtomicBool::new(false)));
            let (mut conn, _) = listener.accept().unwrap();
            let mut got = String::new();
            conn.read_to_string(&mut got).unwrap();
            (h.join().unwrap(), got)
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got, "abort peer\n", "no hello, no promote: the active side is told it is not a peer");
        assert_eq!(end, State::Withdrawn);
        assert_eq!((db.took_over.load(Ordering::SeqCst), db.muted.load(Ordering::SeqCst)), (0, 0));
        assert!(db.trail.lock().unwrap().is_empty());
    }

    /// While a daemon is not the one that writes the decision log, its records
    /// go beside it, named for its run, where R-008 keeps them from a session
    /// as it keeps the log.
    #[test]
    fn the_pending_log_is_beside_the_log_named_for_the_run_and_kept_as_the_log_is() {
        let log = Path::new("/Library/Logs/Guard/decisions.jsonl");
        let pending = pending_log(log, "20261218T101500Z", Slot::B);
        assert_eq!(pending, PathBuf::from("/Library/Logs/Guard/decisions.jsonl.pending-20261218T101500Z-b"));
        let text = pending.to_string_lossy();
        assert!(policy::tamper::secret(&text), "a session may not read what can name a decoy touched");
        assert!(policy::tamper::is_guard(&text));
        assert_ne!(pending_log(log, "r1", Slot::A), pending_log(log, "r2", Slot::A));
        assert_ne!(pending_log(log, "r1", Slot::A), pending_log(log, "r1", Slot::B), "two daemons started in one second write two files");
    }

    /// A record goes to the writer there is; swapped, the next goes to the new
    /// one, and what the old held is written when it is finished.
    #[test]
    fn a_writer_swapped_takes_the_records_after_it_and_the_old_one_keeps_its_own() {
        let dir = std::env::temp_dir().join(format!("shadow-swap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (first, second) = (dir.join("a.log"), dir.join("b.log"));
        let writer: LogWriter<String> = LogWriter::new(dlog::Writer::spawn(&first, 16).unwrap());
        writer.log("one".to_owned());
        let old = writer.swap(dlog::Writer::spawn(&second, 16).unwrap()).expect("a writer was there");
        writer.log("two".to_owned());
        assert_eq!(old.finish().unwrap().written, 1);
        let counts = Arc::clone(writer.counts());
        [true, true, false, false, false].into_iter().for_each(|refused| counts.answered_late(refused));
        counts.let_through_late();
        assert_eq!(writer.finish().unwrap().written, 1);
        let want = control::protocol::DecisionLogStatus { written: Some(2), dropped: Some(0), lost: Some(0), kernel: Some(0), late: Some(6), late_refused: Some(3), held_back: Some(0) };
        assert_eq!(counts.status(3, 1), want, "both writers' records, what was refused late, and what is known to have been due a record");
        let (a, b) = (std::fs::read_to_string(&first).unwrap(), std::fs::read_to_string(&second).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!((a.trim(), b.trim()), ("\"one\"", "\"two\""));
    }

    /// The signal is the order of a shadow, judged where it arrives: one while
    /// the shadow is not open to an order is counted as early, not kept, and
    /// one while it is open is held to be taken up. The handler restarts what
    /// it interrupts. A daemon that is not a shadow ignores the signal, which
    /// would otherwise end it.
    #[test]
    fn the_signal_is_the_order_to_promote_and_a_daemon_that_is_not_a_shadow_ignores_it() {
        let raise = || {
            // SAFETY: raising a signal this process has a handler for, or ignores.
            unsafe {
                libc::raise(libc::SIGUSR1);
            }
        };
        assert!(!ORDERS.take() && ORDERS.take_early() == 0, "none until it comes");
        let disposition = || {
            let mut set: libc::sigaction = unsafe { std::mem::zeroed() };
            // SAFETY: reading the action the process has for the signal.
            unsafe {
                libc::sigaction(libc::SIGUSR1, std::ptr::null(), &mut set);
            }
            set
        };
        // A signal ignored when the process was started stays ignored through an exec.
        // SAFETY: ignoring a signal.
        unsafe {
            libc::signal(libc::SIGUSR1, libc::SIG_IGN);
        }
        assert_eq!(disposition().sa_sigaction, libc::SIG_IGN, "the signal starts ignored");
        take_orders().expect("the signal can be taken");
        let set = disposition();
        assert_ne!(set.sa_sigaction, libc::SIG_IGN, "an inherited ignore is replaced by the handler");
        assert_ne!(set.sa_flags & libc::SA_RESTART, 0, "a call the signal interrupts is restarted");
        raise();
        assert_eq!((ORDERS.take(), ORDERS.take_early()), (false, 1), "while not open it is early, and not kept");
        assert_eq!(ORDERS.take_early(), 0, "said once");
        ORDERS.stand(Posture::Open);
        raise();
        assert_eq!((ORDERS.take(), ORDERS.take_early()), (true, 0), "while open it is held for the shadow");
        assert!(!ORDERS.take(), "and taken once");
        ORDERS.stand(Posture::After);
        raise();
        assert_eq!((ORDERS.take(), ORDERS.take_early(), ORDERS.take_late()), (false, 0, 1), "after it has asked it is late, and not kept");
        ORDERS.stand(Posture::Before);
        ignore_orders().expect("the signal can be ignored");
        assert_eq!(disposition().sa_sigaction, libc::SIG_IGN, "the action is to ignore");
        raise();
        assert_eq!((ORDERS.take(), ORDERS.take_early()), (false, 0), "ignored, it is no order, and it did not end the process");
    }

    /// An order is on one side of the opening or the other: after the shadow
    /// closes, no order is ever left held, however the signals fall.
    #[test]
    fn an_order_arriving_as_the_shadow_closes_is_never_left_held() {
        /// Ends the arrivals when the test does, however it ends.
        struct Done<'a>(&'a AtomicBool);
        impl Drop for Done<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let o = Orders::new();
        let stop = AtomicBool::new(false);
        thread::scope(|s| {
            let _done = Done(&stop);
            s.spawn(|| {
                while !stop.load(Ordering::SeqCst) {
                    o.arrive();
                }
            });
            for _ in 0..200_000 {
                o.stand(Posture::Open);
                o.stand(Posture::Before);
                o.take();
                assert!(!o.take(), "an order was held after the shadow had closed");
                o.take_early();
            }
        });
    }

    /// An order is judged by when it arrives: before the shadow is ready it is
    /// early and counted; open, it is held, and taken once; after it has asked
    /// or its handover is over it is late and counted apart; changing posture
    /// does not lose what came before.
    #[test]
    fn an_order_is_judged_where_it_arrives() {
        let o = Orders::new();
        o.arrive();
        o.arrive();
        assert_eq!((o.take(), o.take_early(), o.take_early(), o.take_late()), (false, 2, 0, 0), "two early, counted, none kept");
        o.stand(Posture::Open);
        o.arrive();
        assert_eq!((o.take(), o.take(), o.take_early(), o.take_late()), (true, false, 0, 0));
        o.arrive();
        o.stand(Posture::After);
        assert_eq!((o.take(), o.take_early(), o.take_late()), (false, 0, 1), "one held when the shadow stops being open is counted by where it stands then");
        o.arrive();
        o.arrive();
        o.arrive();
        assert_eq!((o.take(), o.take_early(), o.take_late(), o.take_late()), (false, 0, 3, 0), "after it has asked, late");
        o.stand(Posture::Before);
        o.arrive();
        o.stand(Posture::After);
        o.arrive();
        assert_eq!((o.take_early(), o.take_late()), (1, 1), "each is counted where it came, and neither count takes the other's");
        o.stand(Posture::Open);
        o.arrive();
        o.stand(Posture::Before);
        assert_eq!((o.take(), o.take_early(), o.take_late()), (false, 1, 0), "one held when the shadow goes back to before is early");
        o.stand(Posture::Open);
        o.arrive();
        o.stand(Posture::Open);
        assert!(o.take(), "staying open keeps the order held");
    }

    /// A count that is full stays full: one more is not counted, and carries
    /// into neither the other count nor the posture, held or unused bits, whether
    /// it comes as an order or as the move of one that was held.
    #[test]
    fn a_full_count_stays_full_and_carries_into_nothing() {
        let o = Orders(AtomicU64::new(COUNT << BEFORE_AT));
        o.arrive();
        assert_eq!((o.take_late(), o.take_early()), (0, COUNT), "an early order past a full early count");
        let o = Orders(AtomicU64::new((COUNT << AFTER_AT) | 2));
        o.arrive();
        assert_eq!((o.take_early(), o.take_late()), (0, COUNT), "a late order past a full late count");
        let o = Orders(AtomicU64::new((COUNT << AFTER_AT) | HELD | 1));
        o.stand(Posture::After);
        assert_eq!((o.take_early(), o.take_late()), (0, COUNT), "a held order moved into a full late count");
        let o = Orders(AtomicU64::new((COUNT << BEFORE_AT) | HELD | 1));
        o.stand(Posture::Before);
        assert_eq!((o.take_late(), o.take_early()), (0, COUNT), "a held order moved into a full early count");
        let o = Orders(AtomicU64::new((COUNT - 1) << BEFORE_AT));
        o.arrive();
        assert_eq!(o.take_early(), COUNT, "one short of full still counts");
        let o = Orders(AtomicU64::new(((COUNT - 1) << AFTER_AT) | 2));
        o.arrive();
        assert_eq!(o.take_late(), COUNT, "one short of full still counts, late");
    }

    /// A line read from `conn`, without its newline: none at the end of the
    /// connection or after `wait`.
    fn read_line(conn: &mut UnixStream, wait: Duration) -> Option<String> {
        conn.set_read_timeout(Some(wait)).ok()?;
        let (mut line, mut b) = (Vec::new(), [0u8; 1]);
        loop {
            match conn.read(&mut b) {
                Ok(1) if b[0] == b'\n' => return Some(String::from_utf8_lossy(&line).into_owned()),
                Ok(1) => line.push(b[0]),
                _ => return None,
            }
        }
    }

    /// The active side's part up to its offer: B's hello read, its own sent.
    fn greet(conn: &mut UnixStream) {
        assert!(read_line(conn, Duration::from_secs(10)).is_some_and(|l| l.starts_with("hello b ")));
        conn.write_all(b"hello a ra 1\n").unwrap();
    }

    /// Neither side begins before the daemon's own tracker is seeded; one that
    /// is stopped first never does.
    #[test]
    fn neither_side_begins_before_the_daemon_is_ready() {
        let _watch = Watchdog::start();
        let d = Daemon::new();
        d.ready.store(false, Ordering::SeqCst);
        let waited = thread::scope(|s| {
            let h = s.spawn(|| wait_ready(&d));
            thread::sleep(Duration::from_millis(300));
            assert!(!h.is_finished(), "it waits while the daemon is not ready");
            d.ready.store(true, Ordering::SeqCst);
            h.join().unwrap()
        });
        assert!(waited);
        let d = Daemon::new();
        d.ready.store(false, Ordering::SeqCst);
        let waited = thread::scope(|s| {
            let h = s.spawn(|| wait_ready(&d));
            thread::sleep(Duration::from_millis(300));
            d.stopping.store(true, Ordering::SeqCst);
            h.join().unwrap()
        });
        assert!(!waited, "a daemon that stops first never begins");
    }

    /// A shadow told to stop after it has asked to promote does not spin on
    /// refusing a stop it cannot take, as it did, a million times a second,
    /// and never read the answer: it reads on, and ends it after a bound if it
    /// does not come. An answer that does come, at once or later, or after the
    /// bound, never has it publish what the teardown would remove: the active
    /// side has retired, and the installer's step is the one that follows.
    #[test]
    fn a_stopping_shadow_that_has_asked_reads_on_for_the_answer_and_does_not_spin() {
        for answer in ["promoted", "promptly", "late", "nothing", "closed"] {
            let _watch = Watchdog::start();
            let (mut ca, mut cb) = UnixStream::pair().unwrap();
            let db = Daemon::new();
            let mut b = shadow();
            let (asked, release) = (AtomicBool::new(false), AtomicBool::new(false));
            let state = thread::scope(|s| {
                s.spawn(|| {
                    greet(&mut ca);
                    ca.write_all(b"snapshot-ready 9\n").unwrap();
                    assert_eq!(read_line(&mut ca, Duration::from_secs(10)).as_deref(), Some("promote"));
                    asked.store(true, Ordering::SeqCst);
                    while !release.load(Ordering::SeqCst) {
                        thread::sleep(Duration::from_millis(20));
                    }
                    match answer {
                        "promoted" | "promptly" => ca.write_all(b"promoted\n").unwrap(),
                        "late" => {
                            let _ = ca.write_all(b"promoted\n");
                        }
                        "closed" => {
                            let _ = ca.shutdown(Shutdown::Both);
                        }
                        _ => {}
                    }
                    // Held open until the shadow is done.
                    thread::sleep(Duration::from_secs(2));
                });
                let hb = s.spawn(|| drive(&mut b, &mut cb, &db, Event::Accepted));
                db.wait_said("promotes this daemon");
                db.order();
                while !asked.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(20));
                }
                db.stopping.store(true, Ordering::SeqCst);
                if answer != "promptly" {
                    thread::sleep(Duration::from_millis(300));
                    assert!(db.said() < 20, "{answer}: said {} lines in 300 ms", db.said());
                    assert!(!hb.is_finished(), "{answer}: it waits for the answer");
                }
                if answer == "nothing" || answer == "late" {
                    db.now.store(STOP_WAIT_MS, Ordering::SeqCst);
                }
                if answer == "late" {
                    // The answer comes after the shadow has ended it.
                    while !hb.is_finished() {
                        thread::sleep(Duration::from_millis(20));
                    }
                }
                release.store(true, Ordering::SeqCst);
                hb.join().unwrap()
            });
            let promoted = answer == "promoted" || answer == "promptly";
            assert_eq!(state, if promoted { State::Promoted } else { State::Withdrawn }, "{answer}");
            assert_eq!(db.took_over.load(Ordering::SeqCst), 0, "{answer}: a stopping daemon publishes nothing");
            assert_eq!(db.said.lock().unwrap().iter().any(|l| l.contains("publishes no socket and takes no decision log")), promoted, "{answer}");
            assert!(db.said() < 20, "{answer}: said {} lines", db.said());
        }
    }

    /// An order that comes before the shadow has read the offer, or before its
    /// own clients are subscribed and its tracker seeded, is dropped and said,
    /// not kept to promote it the moment it can. `ready_at_first` says whether
    /// the daemon is ready when the first order comes.
    fn orders_are_dropped_until_the_shadow_can_take_one_up(ready_at_first: bool) {
        let _watch = Watchdog::start();
        let (mut ca, mut cb) = UnixStream::pair().unwrap();
        let db = Daemon::new();
        db.ready.store(ready_at_first, Ordering::SeqCst);
        let mut b = shadow();
        let offer = AtomicBool::new(false);
        thread::scope(|s| {
            let peer = s.spawn(|| {
                greet(&mut ca);
                while !offer.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(20));
                }
                ca.write_all(b"snapshot-ready 9\n").unwrap();
                // No order before the last reaches the active side.
                let first = read_line(&mut ca, Duration::from_millis(800));
                // The last does.
                let second = read_line(&mut ca, Duration::from_secs(10));
                ca.write_all(b"promoted\n").unwrap();
                (first, second)
            });
            let hb = s.spawn(|| drive(&mut b, &mut cb, &db, Event::Accepted));
            thread::sleep(Duration::from_millis(300));
            // An order before the offer is read.
            db.order();
            db.wait_said("could not take it up");
            assert!(!db.orders.take() && db.orders.take_early() == 0, "the order is forgotten, not kept");
            offer.store(true, Ordering::SeqCst);
            db.wait_said("promotes this daemon");
            if !ready_at_first {
                // An order when the offer is read, but the daemon is not ready.
                db.order();
                thread::sleep(Duration::from_millis(300));
                assert!(!db.orders.take() && db.orders.take_early() == 0, "an order with the daemon not ready is dropped too");
                db.ready.store(true, Ordering::SeqCst);
            }
            thread::sleep(Duration::from_millis(900));
            db.order();
            let (first, second) = peer.join().unwrap();
            assert_eq!((first, second.as_deref()), (None, Some("promote")));
            assert_eq!(hb.join().unwrap(), State::Promoted);
        });
        let dropped = db.said.lock().unwrap().iter().filter(|l| l.contains("could not take it up")).count();
        assert_eq!(dropped, if ready_at_first { 1 } else { 2 });
    }

    #[test]
    fn an_order_before_the_shadow_has_read_the_offer_is_dropped_not_kept() {
        orders_are_dropped_until_the_shadow_can_take_one_up(true);
    }

    #[test]
    fn an_order_before_the_daemon_is_ready_is_dropped_not_kept() {
        orders_are_dropped_until_the_shadow_can_take_one_up(false);
    }

    /// The position of the first line said that holds `text`.
    fn line_of(d: &Daemon, text: &str) -> usize {
        d.said.lock().unwrap().iter().position(|l| l.contains(text)).unwrap_or_else(|| panic!("never said {text}: {:?}", d.said.lock().unwrap()))
    }

    /// An order that arrives while the active side's greeting and offer are
    /// being read is dropped, not taken the moment the offer is read. The offer
    /// is read in one step with the greeting, and the order arrives between the
    /// two, by the loop's own count of its steps.
    #[test]
    fn an_order_that_comes_while_the_offer_is_being_read_is_dropped_not_taken_at_ready() {
        let _watch = Watchdog::start();
        let (mut ca, mut cb) = UnixStream::pair().unwrap();
        ca.write_all(b"hello a ra 1\nsnapshot-ready 9\n").unwrap();
        let db = Daemon::new();
        // The steps are counted before each: accepted, a tick, the greeting, the offer.
        db.order_at.store(3, Ordering::SeqCst);
        let mut b = shadow();
        let state = thread::scope(|s| {
            let peer = s.spawn(|| {
                assert!(read_line(&mut ca, Duration::from_secs(10)).is_some_and(|l| l.starts_with("hello b ")));
                // No ask while only the order that came too soon was given.
                let early = read_line(&mut ca, Duration::from_millis(800));
                let asked = read_line(&mut ca, Duration::from_secs(10));
                ca.write_all(b"promoted\n").unwrap();
                (early, asked)
            });
            let hb = s.spawn(|| drive(&mut b, &mut cb, &db, Event::Accepted));
            db.wait_said("promotes this daemon");
            thread::sleep(Duration::from_millis(1000));
            db.order();
            let (early, asked) = peer.join().unwrap();
            assert_eq!((early, asked.as_deref()), (None, Some("promote")), "only the order sent once it said it could be promoted promotes it");
            hb.join().unwrap()
        });
        assert_eq!(state, State::Promoted);
        assert_eq!(db.said_times("could not take it up"), 1);
        assert!(line_of(&db, "could not take it up") < line_of(&db, "promotes this daemon"), "the dropped order is said before the shadow says it is ready");
        assert_eq!(db.said_times("is taken up"), 1, "and the one sent after it is said when taken");
        assert!(line_of(&db, "promotes this daemon") < line_of(&db, "is taken up"));
    }

    /// When an order to promote arrives before the shadow has read the offer.
    #[derive(Clone, Copy, Debug)]
    enum When {
        BeforeConnect,
        DuringConnect,
        Greeting,
        Waiting,
    }

    /// An order that arrives at `when` is dropped and said before the shadow
    /// says it is ready, the active side is asked to promote only by the order
    /// sent after that, and the two then hand over.
    fn an_order_before_the_offer_is_read_is_dropped(when: When) {
        let _watch = Watchdog::start();
        let dir = std::env::temp_dir().join(format!("shadow-order-{}-{when:?}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("handover.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (db, stop) = (Daemon::new(), AtomicBool::new(false));
        let ok = |_: &UnixStream| Ok(());
        let dial = || {
            if matches!(when, When::DuringConnect) {
                db.order();
            }
            UnixStream::connect(&path)
        };
        if matches!(when, When::BeforeConnect) {
            db.order();
        }
        let sb = thread::scope(|s| {
            let peer = s.spawn(|| {
                let (mut conn, _) = listener.accept().unwrap();
                assert!(read_line(&mut conn, Duration::from_secs(10)).is_some_and(|l| l.starts_with("hello b ")));
                // The loop is held at a look while it waits, the data that ends
                // the wait is written, and the order arrives at the first step it
                // takes after reading it, which is between the data and the look
                // that would judge it, as a signal in the read does.
                match when {
                    When::Greeting => {
                        db.hold();
                        db.order_next.store(true, Ordering::SeqCst);
                        conn.write_all(b"hello a ra 1\nsnapshot-ready 9\n").unwrap();
                        db.let_go();
                    }
                    When::Waiting => {
                        db.hold();
                        conn.write_all(b"hello a ra 1\n").unwrap();
                        // The next look it is held at is after it has read the greeting.
                        let held = db.parks.load(Ordering::SeqCst);
                        db.park.store(true, Ordering::SeqCst);
                        db.let_go();
                        while db.parks.load(Ordering::SeqCst) == held {
                            thread::sleep(Duration::from_millis(5));
                        }
                        db.order_next.store(true, Ordering::SeqCst);
                        conn.write_all(b"snapshot-ready 9\n").unwrap();
                        db.let_go();
                    }
                    When::BeforeConnect | When::DuringConnect => conn.write_all(b"hello a ra 1\nsnapshot-ready 9\n").unwrap(),
                }
                let early = read_line(&mut conn, Duration::from_millis(800));
                let asked = read_line(&mut conn, Duration::from_secs(10));
                conn.write_all(b"promoted\n").unwrap();
                (early, asked)
            });
            s.spawn(|| {
                db.wait_said("promotes this daemon");
                thread::sleep(Duration::from_millis(1000));
                db.order();
            });
            let sb = connect_shadow_with(&dial, &path, &shadow, &db, &ok, &stop);
            let (early, asked) = peer.join().unwrap();
            assert_eq!((early, asked.as_deref()), (None, Some("promote")), "{when:?}: only the order sent once it said it could be promoted promotes it");
            sb
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(sb, State::Promoted, "{when:?}");
        assert_eq!(db.took_over.load(Ordering::SeqCst), 1, "{when:?}");
        assert_eq!(db.said_times("could not take it up"), 1, "{when:?}");
        assert!(line_of(&db, "could not take it up") < line_of(&db, "promotes this daemon"), "{when:?}: said before it says it is ready");
        assert_eq!(db.said_times("is taken up"), 1, "{when:?}: the second order is said when taken");
        assert!(line_of(&db, "promotes this daemon") < line_of(&db, "is taken up"), "{when:?}");
    }

    #[test]
    fn an_order_before_the_shadow_connects_is_dropped_at_ready_not_kept() {
        an_order_before_the_offer_is_read_is_dropped(When::BeforeConnect);
    }

    #[test]
    fn an_order_while_the_shadow_connects_is_dropped_at_ready_not_kept() {
        an_order_before_the_offer_is_read_is_dropped(When::DuringConnect);
    }

    #[test]
    fn an_order_while_the_shadow_waits_for_the_active_sides_greeting_is_dropped() {
        an_order_before_the_offer_is_read_is_dropped(When::Greeting);
    }

    #[test]
    fn an_order_while_the_shadow_waits_for_the_active_sides_offer_is_dropped() {
        an_order_before_the_offer_is_read_is_dropped(When::Waiting);
    }

    /// An order while the daemon is still reading what is running is said and
    /// dropped at once, not only when a handover begins.
    #[test]
    fn an_order_while_the_daemon_is_starting_is_said_and_dropped() {
        let _watch = Watchdog::start();
        let d = Daemon::new();
        d.ready.store(false, Ordering::SeqCst);
        thread::scope(|s| {
            let h = s.spawn(|| wait_ready(&d));
            thread::sleep(Duration::from_millis(300));
            d.order();
            d.wait_said("could not take it up");
            d.ready.store(true, Ordering::SeqCst);
            assert!(h.join().unwrap());
        });
        assert!(!d.orders.take() && d.orders.take_early() == 0, "none is kept");
        assert_eq!(d.said_times("could not take it up"), 1);
    }

    /// An order sent the moment the shadow says it is ready is taken up, as
    /// one sent by a script that waits for that line is: the shadow is open to
    /// it before the line is said.
    #[test]
    fn an_order_sent_the_moment_the_ready_line_is_said_is_taken() {
        let _watch = Watchdog::start();
        let (mut ca, mut cb) = UnixStream::pair().unwrap();
        let db = Daemon::new();
        db.order_on_ready.store(true, Ordering::SeqCst);
        let mut b = shadow();
        let asked = thread::scope(|s| {
            let peer = s.spawn(|| {
                greet(&mut ca);
                ca.write_all(b"snapshot-ready 9\n").unwrap();
                let asked = read_line(&mut ca, Duration::from_secs(10));
                ca.write_all(b"promoted\n").unwrap();
                asked
            });
            assert_eq!(drive(&mut b, &mut cb, &db, Event::Accepted), State::Promoted);
            peer.join().unwrap()
        });
        assert_eq!(asked.as_deref(), Some("promote"));
        assert_eq!(db.said_times("could not take it up"), 0, "not dropped");
        assert_eq!(db.said_times("is taken up"), 1, "said when taken");
        assert!(line_of(&db, "promotes this daemon") < line_of(&db, "is taken up"));
    }

    /// An order that arrives while the shadow is open to one, and then the
    /// daemon begins to stop before the loop looks, is not asked for: the stop
    /// is answered first, the active side is told `abort operator` and not
    /// `promote`, and the order is said as one that is ignored.
    #[test]
    fn an_order_held_when_the_daemon_begins_to_stop_is_ignored_and_never_asked() {
        let _watch = Watchdog::start();
        let (mut ca, mut cb) = UnixStream::pair().unwrap();
        let db = Daemon::new();
        db.order_on_ready.store(true, Ordering::SeqCst);
        db.stop_on_ready.store(true, Ordering::SeqCst);
        let mut b = shadow();
        let (state, told) = thread::scope(|s| {
            let peer = s.spawn(|| {
                greet(&mut ca);
                ca.write_all(b"snapshot-ready 9\n").unwrap();
                read_line(&mut ca, Duration::from_secs(10))
            });
            (drive(&mut b, &mut cb, &db, Event::Accepted), peer.join().unwrap())
        });
        assert_eq!((state, told.as_deref()), (State::Withdrawn, Some("abort operator")));
        assert_eq!((db.said_times("is taken up"), db.said_times("so it is ignored"), db.said_times("could not take it up")), (0, 1, 0));
    }

    /// A second order that arrives after the first is taken and before the
    /// shadow has asked is ignored, once: the held flag does not carry into
    /// the time the shadow is asking, where it would be taken again and the
    /// machine would refuse it.
    #[test]
    fn an_order_between_the_taking_of_one_and_the_asking_is_said_as_ignored_once() {
        let _watch = Watchdog::start();
        let (mut ca, mut cb) = UnixStream::pair().unwrap();
        let db = Daemon::new();
        db.order_on_ready.store(true, Ordering::SeqCst);
        db.order_on_taken.store(true, Ordering::SeqCst);
        let mut b = shadow();
        let state = thread::scope(|s| {
            let peer = s.spawn(|| {
                greet(&mut ca);
                ca.write_all(b"snapshot-ready 9\n").unwrap();
                assert_eq!(read_line(&mut ca, Duration::from_secs(10)).as_deref(), Some("promote"));
                ca.write_all(b"promoted\n").unwrap();
            });
            let state = drive(&mut b, &mut cb, &db, Event::Accepted);
            peer.join().unwrap();
            state
        });
        assert_eq!(state, State::Promoted);
        assert_eq!((db.said_times("is taken up"), db.said_times("so it is ignored"), db.said_times("an event was refused")), (1, 1, 0));
    }

    /// A stop that begins after the loop has looked and before it takes the
    /// order is answered, not sent as `promote`: the active side is told
    /// `abort operator`.
    #[test]
    fn a_stop_that_begins_as_an_order_is_taken_sends_no_promote() {
        let _watch = Watchdog::start();
        let (mut ca, mut cb) = UnixStream::pair().unwrap();
        let db = Daemon::new();
        db.order_on_ready.store(true, Ordering::SeqCst);
        // The stop begins at the first look after the order is taken.
        db.stop_after_take.store(true, Ordering::SeqCst);
        let mut b = shadow();
        let (state, told) = thread::scope(|s| {
            let peer = s.spawn(|| {
                greet(&mut ca);
                ca.write_all(b"snapshot-ready 9\n").unwrap();
                read_line(&mut ca, Duration::from_secs(10))
            });
            (drive(&mut b, &mut cb, &db, Event::Accepted), peer.join().unwrap())
        });
        assert_eq!((state, told.as_deref()), (State::Withdrawn, Some("abort operator")));
        assert_eq!((db.said_times("is taken up"), db.said_times("began to stop"), db.said_times("could not take it up")), (0, 1, 0), "said as one that came as the daemon stopped, not as one to send again");
    }

    /// An order that arrives while the shadow is open to one, and is not taken
    /// up before the handover ends, is said as one that is ignored, not as one
    /// to send again once the shadow is ready, which it never is again, and
    /// not left to be taken for the next. The order comes at the step that sees
    /// the connection end.
    #[test]
    fn an_order_that_is_held_when_the_handover_ends_is_said_as_ignored() {
        let _watch = Watchdog::start();
        let (mut ca, mut cb) = UnixStream::pair().unwrap();
        ca.write_all(b"hello a ra 1\nsnapshot-ready 9\n").unwrap();
        let _ = ca.shutdown(Shutdown::Write);
        let db = Daemon::new();
        // The steps: accepted, a tick, the greeting, the offer, a tick, the end.
        db.order_at.store(6, Ordering::SeqCst);
        let mut b = shadow();
        assert_eq!(drive(&mut b, &mut cb, &db, Event::Accepted), State::Withdrawn);
        assert_eq!((db.said_times("so it is ignored"), db.said_times("could not take it up")), (1, 0));
        assert!(!db.orders.take() && db.orders.take_early() == 0, "none is left for the next");
    }

    /// A handover that ends before the offer is read may be tried again, so an
    /// order held at its end is to be sent again once the shadow is ready.
    #[test]
    fn an_order_before_the_offer_when_the_handover_ends_is_said_as_dropped() {
        let _watch = Watchdog::start();
        let (mut ca, mut cb) = UnixStream::pair().unwrap();
        ca.write_all(b"hello a ra 1\n").unwrap();
        let _ = ca.shutdown(Shutdown::Write);
        let db = Daemon::new();
        // The steps: accepted, a tick, the greeting, a tick, the end.
        db.order_at.store(5, Ordering::SeqCst);
        let mut b = shadow();
        assert_eq!(drive(&mut b, &mut cb, &db, Event::Accepted), State::Withdrawn);
        assert_eq!((db.said_times("could not take it up"), db.said_times("so it is ignored")), (1, 0));
    }

    /// An order while the shadow cannot find the active side is said and
    /// dropped as the shadow goes on trying, not only once it connects.
    #[test]
    fn an_order_while_the_shadow_cannot_find_the_active_side_is_said_and_dropped() {
        let _watch = Watchdog::start();
        let (db, stop) = (Daemon::new(), AtomicBool::new(false));
        let dial = || Err(std::io::Error::from(ErrorKind::NotFound));
        let ok = |_: &UnixStream| Ok(());
        thread::scope(|s| {
            s.spawn(|| {
                thread::sleep(Duration::from_millis(300));
                db.order();
                db.wait_said("could not take it up");
                stop.store(true, Ordering::SeqCst);
            });
            connect_shadow_with(&dial, Path::new("/nowhere"), &shadow, &db, &ok, &stop);
        });
        assert_eq!(db.said_times("could not take it up"), 1);
    }

    /// A connect that a signal interrupts is made again at once, on a new
    /// socket: no refusal, no wait, no new machine.
    #[test]
    fn a_connect_a_signal_interrupts_is_made_again_at_once_and_is_no_refusal() {
        let _watch = Watchdog::start();
        let dir = std::env::temp_dir().join(format!("shadow-eintr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("handover.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (da, db, stop) = (Daemon::new(), Daemon::new(), AtomicBool::new(false));
        let mut a = active();
        let (dials, makes, checks) = (AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
        let dial = || {
            if dials.fetch_add(1, Ordering::SeqCst) < 2 { Err(std::io::Error::from(ErrorKind::Interrupted)) } else { UnixStream::connect(&path) }
        };
        let make = || {
            makes.fetch_add(1, Ordering::SeqCst);
            shadow()
        };
        let check = |_: &UnixStream| {
            checks.fetch_add(1, Ordering::SeqCst);
            Ok(())
        };
        let ok = |_: &UnixStream| Ok(());
        let sb = thread::scope(|s| {
            let ha = s.spawn(|| serve_active(&listener, &mut a, &da, &ok, &stop));
            s.spawn(|| {
                db.wait_said("promotes this daemon");
                db.order();
            });
            let sb = connect_shadow_with(&dial, &path, &make, &db, &check, &AtomicBool::new(false));
            ha.join().unwrap();
            sb
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!((a.state(), sb), (State::Retired, State::Promoted));
        assert_eq!((dials.load(Ordering::SeqCst), makes.load(Ordering::SeqCst), checks.load(Ordering::SeqCst)), (3, 1, 1), "the connect made again at once, with the one machine and the one check");
        assert_eq!(db.said_times("no one answers"), 0, "an interrupted call is no refusal");
    }

    /// A connect that keeps being interrupted ends with the daemon, whether the
    /// stop is the loop's flag or the daemon's own, and says nothing of an
    /// active side that does not answer.
    #[test]
    fn a_connect_that_keeps_being_interrupted_ends_with_the_daemons_stop() {
        for by_flag in [true, false] {
            let _watch = Watchdog::start();
            let (db, stop, calls) = (Daemon::new(), AtomicBool::new(false), AtomicU64::new(0));
            let dial = || {
                if calls.fetch_add(1, Ordering::SeqCst) == 2 {
                    if by_flag {
                        stop.store(true, Ordering::SeqCst);
                    } else {
                        db.stopping.store(true, Ordering::SeqCst);
                    }
                }
                Err(std::io::Error::from(ErrorKind::Interrupted))
            };
            let ok = |_: &UnixStream| Ok(());
            let end = connect_shadow_with(&dial, Path::new("/nowhere"), &shadow, &db, &ok, &stop);
            assert_eq!((end, calls.load(Ordering::SeqCst), db.said()), (State::Starting, 3, 0), "stop by the loop's flag: {by_flag}");
        }
    }

    /// A read that a signal interrupts is read again, and is no end of the
    /// connection: signals sent to the loop's thread all through the wait for
    /// the offer leave the handover whole.
    #[test]
    fn a_read_a_signal_interrupts_is_read_again_and_does_not_end_the_handover() {
        extern "C" fn nothing(_: libc::c_int) {}
        // SAFETY: a handler that does nothing, with no restart, so that a
        // blocked read is interrupted.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = nothing as extern "C" fn(libc::c_int) as libc::sighandler_t;
            action.sa_flags = 0;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(libc::SIGUSR2, &action, std::ptr::null_mut());
        }
        let _watch = Watchdog::start();
        let (mut ca, mut cb) = UnixStream::pair().unwrap();
        let db = Daemon::new();
        let mut b = shadow();
        let tid = std::sync::atomic::AtomicUsize::new(0);
        let state = thread::scope(|s| {
            let peer = s.spawn(|| {
                greet(&mut ca);
                // The offer comes after the signals.
                thread::sleep(Duration::from_millis(900));
                ca.write_all(b"snapshot-ready 9\n").unwrap();
                let asked = read_line(&mut ca, Duration::from_secs(10));
                let _ = ca.write_all(b"promoted\n");
                asked
            });
            let hb = s.spawn(|| {
                // SAFETY: the calling thread's own handle.
                tid.store(unsafe { libc::pthread_self() } as usize, Ordering::SeqCst);
                drive(&mut b, &mut cb, &db, Event::Accepted)
            });
            while tid.load(Ordering::SeqCst) == 0 {
                thread::sleep(Duration::from_millis(5));
            }
            for _ in 0..12 {
                // SAFETY: the handle of a thread that is still running, a signal it has a handler for.
                unsafe {
                    libc::pthread_kill(tid.load(Ordering::SeqCst) as libc::pthread_t, libc::SIGUSR2);
                }
                thread::sleep(Duration::from_millis(40));
            }
            db.wait_said("promotes this daemon");
            db.order();
            assert_eq!(peer.join().unwrap().as_deref(), Some("promote"));
            hb.join().unwrap()
        });
        assert_eq!(state, State::Promoted, "the signals did not end the handover");
    }

    /// A shadow whose check of the active side failed for a read that raced
    /// it asks again, and the two hand over; one refused for what it is
    /// asks once.
    #[test]
    fn a_shadow_asks_again_when_the_check_raced_and_not_when_it_is_refused_for_what_it_is() {
        let _watch = Watchdog::start();
        let dir = std::env::temp_dir().join(format!("shadow-again-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("handover.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (da, db, stop) = (Daemon::new(), Daemon::new(), AtomicBool::new(false));
        let mut a = active();
        let calls = AtomicU64::new(0);
        let raced = |_: &UnixStream| {
            if calls.fetch_add(1, Ordering::SeqCst) < 2 { Err(PeerRefusal::UnknownStanding) } else { Ok(()) }
        };
        let ok = |_: &UnixStream| Ok(());
        let sb = thread::scope(|s| {
            let ha = s.spawn(|| serve_active(&listener, &mut a, &da, &ok, &stop));
            s.spawn(|| {
                db.wait_said("promotes this daemon");
                db.order();
            });
            let sb = connect_shadow(&path, &shadow, &db, &raced, &AtomicBool::new(false));
            ha.join().unwrap();
            sb
        });
        assert_eq!((a.state(), sb), (State::Retired, State::Promoted));
        assert_eq!(calls.load(Ordering::SeqCst), 3, "refused twice for a read that raced, then taken");
        // Refused for what it is: asked once.
        let calls = AtomicU64::new(0);
        let wrong = |_: &UnixStream| {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(PeerRefusal::InSession)
        };
        let end = connect_shadow(&path, &shadow, &db, &wrong, &AtomicBool::new(false));
        assert_eq!((end, calls.load(Ordering::SeqCst)), (State::Withdrawn, 1));
        // A read that raced for longer than there is time to ask again.
        let calls = AtomicU64::new(0);
        let never = |_: &UnixStream| {
            db.now.fetch_add(30_000, Ordering::SeqCst);
            calls.fetch_add(1, Ordering::SeqCst);
            Err(PeerRefusal::UnknownStanding)
        };
        db.now.store(0, Ordering::SeqCst);
        let end = connect_shadow(&path, &shadow, &db, &never, &AtomicBool::new(false));
        assert_eq!(end, State::Withdrawn);
        assert!((2..=4).contains(&calls.load(Ordering::SeqCst)), "asked until the time was up: {}", calls.load(Ordering::SeqCst));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A shadow whose first connection the active side ends before it offers,
    /// as when it has not yet recorded the shadow, asks again.
    #[test]
    fn a_shadow_asks_again_when_the_active_side_ended_it_before_it_offered() {
        let _watch = Watchdog::start();
        let dir = std::env::temp_dir().join(format!("shadow-early-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("handover.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (da, db, stop) = (Daemon::new(), Daemon::new(), AtomicBool::new(false));
        let mut a = active();
        let seen = AtomicU64::new(0);
        let unknown_first = |_: &UnixStream| {
            if seen.fetch_add(1, Ordering::SeqCst) == 0 { Err(PeerRefusal::UnknownStanding) } else { Ok(()) }
        };
        let ok = |_: &UnixStream| Ok(());
        let sb = thread::scope(|s| {
            let ha = s.spawn(|| serve_active(&listener, &mut a, &da, &unknown_first, &stop));
            s.spawn(|| {
                db.wait_said("promotes this daemon");
                db.order();
            });
            let sb = connect_shadow(&path, &shadow, &db, &ok, &AtomicBool::new(false));
            ha.join().unwrap();
            sb
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!((a.state(), sb, seen.load(Ordering::SeqCst)), (State::Retired, State::Promoted, 2));
        assert!(db.said.lock().unwrap().iter().any(|l| l.contains("ended it before it offered; trying again")));
    }

    /// A handover the active side ended after it offered, which the shadow
    /// read, is not asked for again: it could be promoted, and a second try is
    /// a second handover.
    #[test]
    fn a_shadow_does_not_ask_again_when_the_active_side_ended_it_after_it_offered() {
        let _watch = Watchdog::start();
        let dir = std::env::temp_dir().join(format!("shadow-offered-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("handover.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (db, stop, calls) = (Daemon::new(), AtomicBool::new(false), AtomicU64::new(0));
        // A second try is refused at once, and ends the loop, so that a shadow
        // that does ask again fails here rather than waiting.
        let check = |_: &UnixStream| {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok(())
            } else {
                stop.store(true, Ordering::SeqCst);
                Err(PeerRefusal::InSession)
            }
        };
        let end = thread::scope(|s| {
            s.spawn(|| {
                let (mut conn, _) = listener.accept().unwrap();
                greet(&mut conn);
                conn.write_all(b"snapshot-ready 9\n").unwrap();
                db.wait_said("promotes this daemon");
                let _ = conn.shutdown(Shutdown::Both);
            });
            connect_shadow(&path, &shadow, &db, &check, &stop)
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!((end, calls.load(Ordering::SeqCst)), (State::Withdrawn, 1));
        assert!(!db.said.lock().unwrap().iter().any(|l| l.contains("trying again")));
    }

    /// A connection whose peer has gone ends the handover at once: on macOS
    /// such a socket refuses a read timeout, and has nothing to read, which a
    /// loop that went on reading would wait on for ever.
    #[test]
    fn a_connection_whose_peer_has_gone_ends_the_handover() {
        let _watch = Watchdog::start();
        let (gone, mut conn) = UnixStream::pair().unwrap();
        drop(gone);
        let d = Daemon::new();
        let mut b = shadow();
        assert_eq!(drive(&mut b, &mut conn, &d, Event::Accepted), State::Withdrawn);
    }

    /// A peer that takes nothing it is sent ends the handover, rather than
    /// hold this side in a write for good.
    #[test]
    fn a_peer_that_takes_nothing_ends_the_handover() {
        let _watch = Watchdog::start();
        let (_deaf, mut conn) = UnixStream::pair().unwrap();
        conn.set_nonblocking(true).unwrap();
        while conn.write(&[b'x'; 64]).is_ok() {}
        while conn.write(b"x").is_ok() {}
        conn.set_nonblocking(false).unwrap();
        let mut b = shadow();
        assert_eq!(drive(&mut b, &mut conn, &Daemon::new(), Event::Accepted), State::Withdrawn);
    }

    /// A daemon is ready to take a handover step only once seeded, and not
    /// again from the moment it is leaving, whichever came first; it is
    /// stopping once told to stop or leaving.
    #[test]
    fn a_daemon_is_ready_once_seeded_and_not_once_it_is_leaving() {
        let (off, on) = (AtomicBool::new(false), AtomicBool::new(true));
        let p = Progress::default();
        assert!(!p.ready(), "it begins not seeded");
        assert!(!p.stopping(&off), "and not stopping");
        assert!(p.stopping(&on), "stopping when told to stop");
        p.mark_seeded();
        assert!(p.ready() && !p.stopping(&off));
        p.mark_leaving();
        assert!(!p.ready(), "not ready once leaving");
        assert!(p.stopping(&off), "and stopping, with no stop flag set");
        let early = Progress::default();
        early.mark_leaving();
        early.mark_seeded();
        assert!(!early.ready(), "leaving before the seed is never ready");
        let unseeded = Progress::default();
        assert!(!unseeded.stopping(&off) && !unseeded.ready());
    }

    /// A second order while the shadow is asking the active side to promote is
    /// said as one that is ignored, not as one to send again once it is ready.
    #[test]
    fn an_order_while_the_shadow_is_asking_is_said_as_ignored() {
        let _watch = Watchdog::start();
        let (mut ca, mut cb) = UnixStream::pair().unwrap();
        let db = Daemon::new();
        let mut b = shadow();
        let (answer, state) = thread::scope(|s| {
            let peer = s.spawn(|| {
                greet(&mut ca);
                ca.write_all(b"snapshot-ready 9\n").unwrap();
                assert_eq!(read_line(&mut ca, Duration::from_secs(10)).as_deref(), Some("promote"));
                // The answer waits for the second order to be said.
                while db.said_times("so it is ignored") == 0 {
                    thread::sleep(Duration::from_millis(20));
                }
                ca.write_all(b"promoted\n").unwrap();
            });
            let hb = s.spawn(|| drive(&mut b, &mut cb, &db, Event::Accepted));
            db.wait_said("promotes this daemon");
            db.order();
            db.wait_said("is taken up");
            thread::sleep(Duration::from_millis(300));
            db.order();
            let state = hb.join().unwrap();
            peer.join().unwrap();
            ((db.said_times("so it is ignored"), db.said_times("could not take it up")), state)
        });
        assert_eq!((answer, state), ((1, 0), State::Promoted));
    }

    /// Orders that come once the handover is over are said as ignored, by the
    /// loop of the daemon that goes on, whether it serves the next shadow or
    /// waits for the end.
    #[test]
    fn an_order_once_the_handover_is_over_is_said_as_ignored_where_the_daemon_serves() {
        let _watch = Watchdog::start();
        let dir = std::env::temp_dir().join(format!("shadow-over-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("handover.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (d, stop) = (Daemon::new(), AtomicBool::new(false));
        let mut a = active();
        let ok = |_: &UnixStream| Ok(());
        thread::scope(|s| {
            let serving = s.spawn(|| serve_active(&listener, &mut a, &d, &ok, &stop));
            d.orders.stand(Posture::After);
            // A shadow meets this daemon, which does not change where it stands for an order.
            drop(UnixStream::connect(&path).unwrap());
            thread::sleep(Duration::from_millis(400));
            d.order();
            d.wait_said("so it is ignored");
            stop.store(true, Ordering::SeqCst);
            serving.join().unwrap();
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!((d.said_times("so it is ignored"), d.said_times("could not take it up")), (1, 0));
        assert_eq!(wait_said_once_over(&d), 0, "none left to say");
    }

    /// What `say_orders` says now, as a count.
    fn wait_said_once_over(d: &Daemon) -> usize {
        let before = d.said();
        say_orders(d);
        d.said() - before
    }

    /// What the signal calls give is what the daemon is told: the action asked
    /// for is the order's handler with a restart, a failure of either call is an
    /// error, and an error is said in the words of the daemon's role.
    #[test]
    fn a_signal_call_that_fails_is_an_error_and_is_said() {
        let seen = Mutex::new(None);
        assert!(
            take_orders_with(|a| {
                *seen.lock().unwrap() = Some((a.sa_flags & libc::SA_RESTART, a.sa_sigaction));
                0
            })
            .is_ok()
        );
        assert_eq!(seen.lock().unwrap().map(|(restart, handler)| (restart != 0, handler != 0)), Some((true, true)));
        assert!(take_orders_with(|_| -1).is_err(), "sigaction failed");
        let ignored = Mutex::new(None);
        assert!(
            ignore_orders_with(|a| {
                *ignored.lock().unwrap() = Some((a.sa_sigaction == libc::SIG_IGN, a.sa_flags));
                0
            })
            .is_ok()
        );
        assert_eq!(*ignored.lock().unwrap(), Some((true, 0)), "the action is to ignore, not a handler");
        assert!(ignore_orders_with(|_| -1).is_err(), "sigaction failed");
        let unblocked = Mutex::new(None);
        assert!(
            unblock_orders_with(|set| {
                // SAFETY: reading the set the function made.
                *unblocked.lock().unwrap() = Some(unsafe { (libc::sigismember(set, libc::SIGUSR1), libc::sigismember(set, libc::SIGUSR2), libc::sigismember(set, libc::SIGINT)) });
                0
            })
            .is_ok()
        );
        assert_eq!(*unblocked.lock().unwrap(), Some((1, 0, 0)), "the set holds SIGUSR1 alone");
        let refused = unblock_orders_with(|_| libc::EINVAL).expect_err("pthread_sigmask failed");
        assert_eq!(refused.raw_os_error(), Some(libc::EINVAL), "its own error, not errno's");
        // The handler first, and the signal let through only once it is set.
        let calls = Mutex::new(Vec::new());
        let set = |ok: bool| {
            let calls = &calls;
            move |_: &libc::sigaction| {
                calls.lock().unwrap().push("handler");
                if ok { 0 } else { -1 }
            }
        };
        let unblock = |ok: bool| {
            let calls = &calls;
            move |_: &libc::sigset_t| {
                calls.lock().unwrap().push("unblock");
                if ok { 0 } else { libc::EPERM }
            }
        };
        assert!(take_orders_by(&set(true), &unblock(true)).is_ok());
        assert_eq!(std::mem::take(&mut *calls.lock().unwrap()), ["handler", "unblock"], "the handler, then the unblock");
        assert!(take_orders_by(&set(false), &unblock(true)).is_err());
        assert_eq!(std::mem::take(&mut *calls.lock().unwrap()), ["handler"], "a handler that cannot be set lets nothing through");
        assert_eq!(take_orders_by(&set(true), &unblock(false)).expect_err("the unblock failed").raw_os_error(), Some(libc::EPERM));
        assert_eq!(std::mem::take(&mut *calls.lock().unwrap()), ["handler", "unblock"], "an unblock that fails is the error");
        assert_eq!(order_signal_note(true, &Ok(())), None);
        let failed = || Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        let shadow_note = order_signal_note(true, &failed()).expect("said");
        assert!(shadow_note.contains("cannot set how SIGUSR1 is taken") && shadow_note.contains("cannot be told to promote"), "{shadow_note}");
        let other_note = order_signal_note(false, &failed()).expect("said");
        assert!(other_note.contains("a stray SIGUSR1 would end it") && !other_note.contains("promote"), "{other_note}");
        for note in [&shadow_note, &other_note] {
            assert!(note.contains("as this daemon was started with it") && note.contains("unless the daemon was started with the signal ignored or blocked, which survive an exec"), "a signal that cannot be set stays as inherited, which is not always the default: {note}");
        }
    }

    /// What the thread does with the orders that come once a shadow's handover
    /// is over, whether the daemon then serves the socket or not: said as
    /// ignored by the loop that waits for the stop, never as to be sent again
    /// once the shadow is ready.
    #[test]
    fn the_thread_says_an_order_after_the_handover_as_ignored() {
        let _watch = Watchdog::start();
        let (d, stop, asked) = (Daemon::new(), AtomicBool::new(false), AtomicBool::new(false));
        thread::scope(|s| {
            let thread = s.spawn(|| {
                handover_thread(
                    &d,
                    Role::Shadow,
                    &stop,
                    // The posture the loop leaves a handover that was withdrawn in.
                    &|| {
                        d.orders.stand(Posture::Open);
                        d.orders.stand(Posture::Before);
                        d.say("test: the handover ended");
                    },
                    &|| {
                        asked.store(true, Ordering::SeqCst);
                        false
                    },
                    &|| panic!("not served"),
                );
            });
            while !asked.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(10));
            }
            d.order();
            d.wait_said("so it is ignored");
            stop.store(true, Ordering::SeqCst);
            thread.join().unwrap();
        });
        assert_eq!((d.said_times("so it is ignored"), d.said_times("could not take it up")), (1, 0));
    }

    /// The thread ends at once, saying nothing, if the daemon stops before it
    /// is ready, and a daemon that is not a shadow connects to no one.
    #[test]
    fn the_thread_waits_for_the_daemon_and_only_a_shadow_connects() {
        let _watch = Watchdog::start();
        let (d, stop) = (Daemon::new(), AtomicBool::new(false));
        d.ready.store(false, Ordering::SeqCst);
        d.stopping.store(true, Ordering::SeqCst);
        handover_thread(&d, Role::Shadow, &stop, &|| panic!("not connected"), &|| panic!("not asked"), &|| panic!("not served"));
        let (d, stop, served) = (Daemon::new(), AtomicBool::new(false), AtomicU64::new(0));
        thread::scope(|s| {
            let thread = s.spawn(|| handover_thread(&d, Role::Primary, &stop, &|| panic!("a primary connects to no one"), &|| true, &|| {
                served.fetch_add(1, Ordering::SeqCst);
            }));
            while served.load(Ordering::SeqCst) == 0 {
                thread::sleep(Duration::from_millis(10));
            }
            stop.store(true, Ordering::SeqCst);
            thread.join().unwrap();
        });
        assert_eq!(served.load(Ordering::SeqCst), 1);
    }

    /// While a shadow tries again after an early end, an order is a dropped one
    /// to send again once it is ready, not an ignored one: its handover is not
    /// over.
    #[test]
    fn an_order_while_the_shadow_tries_again_is_said_as_dropped_not_ignored() {
        let _watch = Watchdog::start();
        let dir = std::env::temp_dir().join(format!("shadow-retry-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("handover.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (db, stop) = (Daemon::new(), AtomicBool::new(false));
        let ok = |_: &UnixStream| Ok(());
        let sb = thread::scope(|s| {
            let peer = s.spawn(|| {
                // The first connection is ended before the offer: the shadow tries again.
                let (mut first, _) = listener.accept().unwrap();
                assert!(read_line(&mut first, Duration::from_secs(10)).is_some_and(|l| l.starts_with("hello b ")));
                drop(first);
                db.wait_said("trying again");
                // An order while it waits to try again.
                db.order();
                db.wait_said("could not take it up");
                let (mut second, _) = listener.accept().unwrap();
                greet(&mut second);
                second.write_all(b"snapshot-ready 9\n").unwrap();
                let asked = read_line(&mut second, Duration::from_secs(10));
                second.write_all(b"promoted\n").unwrap();
                asked
            });
            s.spawn(|| {
                db.wait_said("promotes this daemon");
                db.order();
            });
            let sb = connect_shadow_with(&|| UnixStream::connect(&path), &path, &shadow, &db, &ok, &stop);
            assert_eq!(peer.join().unwrap().as_deref(), Some("promote"));
            sb
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(sb, State::Promoted);
        assert_eq!((db.said_times("so it is ignored"), db.said_times("could not take it up")), (0, 1));
    }

    /// A signal blocked when a process starts stays blocked through an exec, and
    /// a handler never runs for a signal that is blocked: a shadow started so
    /// would say it can be promoted and never be told. The daemon lets the
    /// signal through, which this shows from a child that starts with it blocked
    /// and takes the order as the daemon does.
    #[test]
    fn a_signal_blocked_when_the_daemon_starts_is_let_through() {
        use std::os::unix::process::CommandExt;
        let mut child = std::process::Command::new(std::env::current_exe().expect("this test binary"));
        child
            .args(["--ignored", "--exact", "shadow::tests::blocked_start_child", "--nocapture", "--test-threads=1"])
            .env(BLOCKED_CHILD, "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        // SAFETY: between the fork and the exec the child makes one call, which
        // is async-signal-safe, on a set it builds on its own stack.
        unsafe {
            child.pre_exec(|| {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, libc::SIGUSR1);
                if libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
            });
        }
        assert!(child.status().expect("the child ran").success(), "the child, started with SIGUSR1 blocked, did not take the order");
    }

    const BLOCKED_CHILD: &str = "GUARDD_TEST_SIGUSR1_BLOCKED";

    /// The child of the test above: it starts with `SIGUSR1` blocked.
    #[test]
    #[ignore = "run as a child by a_signal_blocked_when_the_daemon_starts_is_let_through"]
    fn blocked_start_child() {
        if std::env::var_os(BLOCKED_CHILD).is_none() {
            return;
        }
        let blocked = || {
            // SAFETY: reading this thread's mask into a set made here.
            unsafe {
                let mut now: libc::sigset_t = std::mem::zeroed();
                libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut now);
                libc::sigismember(&now, libc::SIGUSR1) == 1
            }
        };
        assert!(blocked(), "the child starts with the signal blocked");
        take_orders().expect("the signal can be taken");
        assert!(!blocked(), "taking the order lets the signal through");
        // SAFETY: raising a signal this process has a handler for.
        unsafe {
            libc::raise(libc::SIGUSR1);
        }
        assert_eq!((ORDERS.take(), ORDERS.take_early()), (false, 1), "the signal reached the handler");
    }

    /// An order held as the daemon begins to leave, with the handover not yet
    /// ended, is said as one that is ignored, not as one to send again once the
    /// shadow is ready: it will not be. In the daemon one flag does both, the
    /// shadow ceasing to be ready and the stop, and they come while the loop
    /// reads.
    #[test]
    fn an_order_held_as_the_daemon_begins_to_leave_is_not_said_as_one_to_send_again() {
        let _watch = Watchdog::start();
        let (mut ca, mut cb) = UnixStream::pair().unwrap();
        let db = Daemon::new();
        db.leave_with_order.store(true, Ordering::SeqCst);
        let mut b = shadow();
        let (state, told) = thread::scope(|s| {
            let peer = s.spawn(|| {
                greet(&mut ca);
                ca.write_all(b"snapshot-ready 9\n").unwrap();
                read_line(&mut ca, Duration::from_secs(10))
            });
            (drive(&mut b, &mut cb, &db, Event::Accepted), peer.join().unwrap())
        });
        assert_eq!((state, told.as_deref()), (State::Withdrawn, Some("abort operator")));
        assert_eq!((db.said_times("is taken up"), db.said_times("so it is ignored"), db.said_times("could not take it up")), (0, 1, 0));
    }

    /// Only a daemon in a slot takes `SIGUSR1` at all: a shadow as the order, any
    /// other as a signal to ignore; a daemon with no slot leaves it as it is.
    #[test]
    fn a_daemon_takes_the_order_signal_by_its_slot_and_its_role() {
        let (took, ignored) = (AtomicU64::new(0), AtomicU64::new(0));
        let take = || {
            took.fetch_add(1, Ordering::SeqCst);
            Ok(())
        };
        let ignore = || {
            ignored.fetch_add(1, Ordering::SeqCst);
            Ok(())
        };
        let counts = || (took.load(Ordering::SeqCst), ignored.load(Ordering::SeqCst));
        assert_eq!(set_order_signal(true, true, &take, &ignore), None);
        assert_eq!(counts(), (1, 0), "a shadow in a slot takes it as the order");
        assert_eq!(set_order_signal(true, false, &take, &ignore), None);
        assert_eq!(counts(), (1, 1), "any other daemon in a slot ignores it");
        assert_eq!(set_order_signal(false, true, &take, &ignore), None);
        assert_eq!(set_order_signal(false, false, &take, &ignore), None);
        assert_eq!(counts(), (1, 1), "a daemon with no slot sets nothing");
        let failing = || Err(std::io::Error::from_raw_os_error(libc::EINVAL));
        assert!(set_order_signal(true, true, &failing, &ignore).is_some_and(|w| w.contains("cannot be told to promote")), "a shadow's failure is said as its own");
        assert!(set_order_signal(true, false, &take, &failing).is_some_and(|w| w.contains("a stray SIGUSR1 would end it") && !w.contains("promote")), "any other's is said as its own");
        assert_eq!(set_order_signal(false, true, &failing, &failing), None, "with no slot nothing is set, so nothing fails");
    }

    /// Every decision log guardd makes is root's alone: as the one a daemon
    /// starts with is opened, the pending file of a shadow among them; as the
    /// one a handover swaps in is opened; and every file it rotates.
    #[test]
    fn every_decision_log_is_root_only_as_it_is_opened_swapped_and_rotated() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("shadow-log-modes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let log = dir.join("decisions.jsonl");
        let pending = pending_log(&log, "run1", Slot::B);
        let first = open_log::<String>(&pending, None).unwrap();
        assert!(first.log("one".into()));
        let writer = LogWriter::new(first);
        let ended = writer.switch(&log, None).unwrap();
        assert!(matches!(ended, Some(Ok(_))), "the one it was is finished");
        assert!(writer.switch(&dir.join("later.jsonl"), None).unwrap().is_some());
        assert_eq!((mode(&pending), mode(&log), mode(&dir.join("later.jsonl"))), (0o600, 0o600, 0o600), "the file a daemon starts with, the swapped one and the next");
        let rotating = open_log::<String>(&dir.join("rotating.jsonl"), Some(dlog::Rotation { max_bytes: 1, keep: 2 })).unwrap();
        for line in ["a", "b", "c"] {
            assert!(rotating.log(line.into()));
        }
        rotating.finish().unwrap();
        let rotated = dir.join("rotating.jsonl.1");
        assert!(rotated.exists(), "a file was rotated");
        assert_eq!((mode(&dir.join("rotating.jsonl")), mode(&rotated)), (0o600, 0o600), "the log and what it rotates");
        assert!(writer.switch(&dir.join("no-such-folder").join("x.jsonl"), None).is_err(), "a log that cannot be opened is an error, and the writer is as it was");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A line may be said once in the time, and the next says how many were
    /// held back.
    #[test]
    fn a_limiter_lets_one_through_in_its_time_and_counts_the_rest() {
        let mut l = Limiter::new(1_000);
        assert_eq!(l.allow(0), Some(0));
        for t in [0, 1, 500, 999] {
            assert_eq!(l.allow(t), None, "at {t}");
        }
        assert_eq!(l.allow(1_000), Some(4), "the held back are counted");
        assert_eq!(l.allow(1_999), None);
        assert_eq!(l.allow(2_000), Some(1));
        assert_eq!(l.allow(10_000), Some(0), "nothing was held back");
        let mut backwards = Limiter::new(1_000);
        assert_eq!(backwards.allow(5_000), Some(0));
        assert_eq!(backwards.allow(4_000), None, "a clock that went back holds, not floods");
    }

    /// The role of a daemon in every state it can start in.
    #[test]
    fn a_daemons_role_follows_active_slot_and_what_it_was_told() {
        use Role::{Primary, Shadow};
        let (a, b) = (Some(Slot::A), Some(Slot::B));
        let said = |slot, shadow, primary, active| role(slot, shadow, primary, active, true);
        // No slot: the primary, whatever else.
        for active in [None, a, b] {
            for job in [false, true] {
                assert_eq!(role(None, false, false, active, job), (Primary, None));
            }
        }
        // The slot active-slot names: the primary; a shadow there is told so.
        assert_eq!(said(a, false, false, a), (Primary, None));
        assert_eq!(said(a, false, true, a), (Primary, None));
        assert_eq!(role(a, true, false, a, true).0, Primary);
        assert!(role(a, true, false, a, true).1.is_some_and(|w| w.contains("active-slot names this slot")));
        // No active-slot: the primary of a Guard before slots or a run by hand, a shadow if asked.
        assert_eq!(said(a, false, false, None), (Primary, None));
        assert_eq!(said(b, true, false, None), (Shadow, None));
        // The other slot active: a shadow, started so or not, unless told to be the primary.
        assert_eq!(said(b, true, false, a), (Shadow, None));
        let (r, why) = role(b, false, false, a, true);
        assert_eq!(r, Shadow);
        assert!(why.is_some_and(|w| w.contains("started without --shadow") && w.contains("has a launchd job") && w.contains("--primary overrides")));
        let (r, why) = role(b, false, true, a, true);
        assert_eq!(r, Primary);
        assert!(why.is_some_and(|w| w.contains("--primary") && w.contains("decision log")));
        // The other slot active but with no job installed: nothing of it
        // could enforce, so a daemon started without a flag is the primary,
        // and says why; one told to be a shadow stays so.
        let (r, why) = role(b, false, false, a, false);
        assert_eq!(r, Primary);
        assert!(why.is_some_and(|w| w.contains("slot a has no launchd job installed") && w.contains("runs as the one that enforces and tells")));
        assert_eq!(role(b, true, false, a, false), (Shadow, None));
        assert_eq!(role(b, false, true, a, false).0, Primary);
        // Never two roles for one daemon in one slot at once: exactly one of
        // the two slots' daemons started without flags is the primary when
        // active-slot names one and both have a job.
        for active in [a, b] {
            let primaries = [Slot::A, Slot::B].into_iter().filter(|s| role(Some(*s), false, false, active, true).0 == Primary).count();
            assert_eq!(primaries, 1, "{active:?}");
        }
    }

    /// Only the primary of the slot active-slot names serves the handover
    /// socket from its start, and a shadow only once it has taken over, which
    /// a shadow that was stopping when it was promoted never did.
    #[test]
    fn only_the_active_primary_and_a_shadow_that_took_over_serve_the_handover_socket() {
        for (role, slot, active, took_over, want) in [
            (Role::Primary, Slot::A, Some(Slot::A), false, true),
            (Role::Primary, Slot::A, Some(Slot::B), false, false),
            (Role::Primary, Slot::A, None, false, false),
            (Role::Shadow, Slot::B, Some(Slot::A), false, false),
            (Role::Shadow, Slot::B, Some(Slot::B), false, false),
            (Role::Shadow, Slot::B, None, false, false),
            (Role::Shadow, Slot::B, Some(Slot::A), true, true),
            (Role::Shadow, Slot::B, Some(Slot::B), true, true),
            (Role::Shadow, Slot::B, None, true, true),
        ] {
            assert_eq!(serves(role, slot, active, took_over), want, "{role:?} {slot:?} {active:?} took over: {took_over}");
        }
    }

    /// What a daemon expects of the other end is the other slot's program, at
    /// the identity recorded for the other slot, and not itself.
    #[test]
    fn what_a_daemon_expects_of_the_other_end_is_the_other_slots_program_and_identity() {
        let asked = Mutex::new(Vec::new());
        let recorded = |slot: Slot| {
            asked.lock().unwrap().push(slot);
            Some(if slot == Slot::A { [0xa1; 20] } else { [0xb1; 20] })
        };
        for (slot, other, hash) in [(Slot::A, "b", [0xb1; 20]), (Slot::B, "a", [0xa1; 20])] {
            let e = expected_peer(slot, 700, &recorded);
            assert_eq!(e.exe, format!("/Library/Application Support/Guard/slots/{other}/guardd.app/Contents/MacOS/guardd"));
            assert_eq!((e.cdhash, e.own_pid), (Some(hash), 700));
        }
        assert_eq!(*asked.lock().unwrap(), [Slot::B, Slot::A], "the identity of the other slot alone is asked for");
        assert_eq!(expected_peer(Slot::A, 1, &|_| None).cdhash, None, "none recorded admits no one");
    }

    /// A socket is removed at the end only while it is still the daemon's own.
    #[test]
    fn a_socket_is_removed_only_while_it_is_still_ours() {
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!("shadow-remove-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("handover.sock");
        let mine = UnixListener::bind(&path).unwrap();
        let id = std::fs::symlink_metadata(&path).map(|m| (m.dev(), m.ino())).unwrap();
        // Another daemon's socket moved over it.
        let other = dir.join("other.sock");
        let theirs = UnixListener::bind(&other).unwrap();
        std::fs::rename(&other, &path).unwrap();
        assert!(!remove_if_ours(&path, id), "another's is left");
        assert!(path.exists());
        let id = std::fs::symlink_metadata(&path).map(|m| (m.dev(), m.ino())).unwrap();
        assert!(remove_if_ours(&path, id));
        assert!(!path.exists());
        assert!(!remove_if_ours(&path, id), "nothing there is not removed");
        drop((mine, theirs));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
