//! Guard's control channel over XPC: the one way Apple documents for
//! talking to an Endpoint Security system extension, and one a launchd
//! daemon can use too, through its plist's `MachServices`.
//!
//! The surface is deliberately narrow. A [`Listener`] answers each request,
//! a string, with a reply, a string, and says who asked ([`Peer`]); a
//! [`Client`] sends one request and waits a bounded time for the reply. What
//! the strings mean is the caller's business (`control::protocol`'s JSON
//! lines, for Guard). Nothing else of XPC is exposed, and every unsafe call
//! is in this file.
//!
//! Only public libxpc interfaces are used, as declared in the macOS 26.5
//! SDK's `xpc/connection.h` and `xpc/xpc.h`. None gives a peer's audit
//! token, so a [`Peer`] carries its pid and effective user only; a pid can
//! be reused after the peer exits (the header's own warning), and a caller
//! that needs more must say how it closes that gap.
//!
//! A listener is bounded as the control socket is ([`Limits`]). Every
//! handler runs on one serial dispatch queue of its own, so requests are
//! answered one at a time and a flood occupies only that queue; at most
//! `peers` clients are connected at once, and later ones are turned away;
//! and a request over `request` bytes is measured, never copied.
//!
//! macOS only; on any other target the crate is empty.
#![cfg(target_os = "macos")]

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::Duration;

use block2::{Block, RcBlock};

#[cfg(test)]
#[path = "../../model/src/fuzz.rs"]
mod fuzz;
#[cfg(test)]
mod fuzz_tests;

#[cfg(test)]
#[global_allocator]
static COUNTING: fuzz::counting::Counting = fuzz::counting::Counting;

type Object = *mut c_void;
type Queue = *mut c_void;

/// `XPC_CONNECTION_MACH_SERVICE_LISTENER` and `_PRIVILEGED`, from
/// `xpc/connection.h`.
const MACH_SERVICE_LISTENER: u64 = 1 << 0;
const MACH_SERVICE_PRIVILEGED: u64 = 1 << 1;
/// The message's one key each way.
const REQUEST: &CStr = c"request";
const REPLY: &CStr = c"reply";

unsafe extern "C" {
    static _xpc_type_connection: u8;
    static _xpc_type_dictionary: u8;
    static _xpc_type_error: u8;
    static _xpc_type_string: u8;
    static _xpc_error_connection_invalid: u8;
    static _xpc_error_connection_interrupted: u8;
    static _xpc_error_peer_code_signing_requirement: u8;
    static _xpc_error_key_description: *const c_char;

    fn xpc_connection_create(name: *const c_char, targetq: Queue) -> Object;
    fn xpc_connection_create_mach_service(name: *const c_char, targetq: Queue, flags: u64) -> Object;
    fn xpc_connection_create_from_endpoint(endpoint: Object) -> Object;
    fn xpc_endpoint_create(connection: Object) -> Object;
    fn xpc_connection_set_event_handler(connection: Object, handler: &Block<dyn Fn(Object)>);
    fn xpc_connection_set_target_queue(connection: Object, targetq: Queue);
    fn xpc_connection_activate(connection: Object);
    fn xpc_connection_cancel(connection: Object);
    fn xpc_connection_send_message(connection: Object, message: Object);
    fn xpc_connection_send_message_with_reply(
        connection: Object,
        message: Object,
        replyq: Queue,
        handler: &Block<dyn Fn(Object)>,
    );
    fn xpc_connection_get_pid(connection: Object) -> c_int;
    fn xpc_connection_get_euid(connection: Object) -> u32;
    fn xpc_connection_set_peer_code_signing_requirement(connection: Object, requirement: *const c_char) -> c_int;
    fn xpc_dictionary_create(keys: *const *const c_char, values: *const Object, count: usize) -> Object;
    fn xpc_dictionary_create_reply(original: Object) -> Object;
    fn xpc_dictionary_get_remote_connection(dictionary: Object) -> Object;
    fn xpc_dictionary_get_value(dictionary: Object, key: *const c_char) -> Object;
    fn xpc_dictionary_set_string(dictionary: Object, key: *const c_char, value: *const c_char);
    fn xpc_dictionary_get_string(dictionary: Object, key: *const c_char) -> *const c_char;
    fn xpc_string_get_length(string: Object) -> usize;
    fn xpc_string_get_string_ptr(string: Object) -> *const c_char;
    fn xpc_get_type(object: Object) -> *const c_void;
    fn xpc_release(object: Object);
    fn xpc_retain(object: Object) -> Object;
    fn dispatch_queue_create(label: *const c_char, attr: *mut c_void) -> Queue;
    fn dispatch_release(object: *mut c_void);
}

// The accessors below take only the address of a constant libxpc exports,
// which is safe: an XPC type or well-known error is that address.
fn type_connection() -> *const c_void {
    (&raw const _xpc_type_connection).cast()
}
fn type_dictionary() -> *const c_void {
    (&raw const _xpc_type_dictionary).cast()
}
fn type_error() -> *const c_void {
    (&raw const _xpc_type_error).cast()
}
fn type_string() -> *const c_void {
    (&raw const _xpc_type_string).cast()
}
fn error_invalid() -> *const c_void {
    (&raw const _xpc_error_connection_invalid).cast()
}
fn error_interrupted() -> *const c_void {
    (&raw const _xpc_error_connection_interrupted).cast()
}
fn error_requirement() -> *const c_void {
    (&raw const _xpc_error_peer_code_signing_requirement).cast()
}

/// Why a call did not get its reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// No such service, or it is gone for good: the connection is invalid.
    /// A daemon not running under launchd with the service named has none.
    NoService(String),
    /// The service went away before it replied, as when it exits, or it
    /// turned the connection away.
    Interrupted,
    /// The other side does not meet the code-signing requirement set for it.
    Requirement(String),
    /// No reply within the time allowed.
    Timeout,
    /// A name or string XPC cannot carry, or a reply with no answer in it,
    /// or one over the limit.
    Failed(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NoService(d) => write!(f, "no such XPC service ({d})"),
            Error::Interrupted => write!(f, "the XPC service went away, or turned the connection away, before it replied"),
            Error::Requirement(d) => write!(f, "the XPC peer does not meet the code-signing requirement ({d})"),
            Error::Timeout => write!(f, "no reply from the XPC service in time"),
            Error::Failed(d) => write!(f, "{d}"),
        }
    }
}

impl std::error::Error for Error {}

fn c_string(what: &str, s: &str) -> Result<CString, Error> {
    CString::new(s).map_err(|_| Error::Failed(format!("{what} holds a NUL byte")))
}

/// An XPC object this code made, released once when it goes, whatever path
/// that is, a panic's included.
struct Owned(Object);

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the object was made here and is released only here.
            unsafe { xpc_release(self.0) };
        }
    }
}

impl Owned {
    /// The object, no longer released by this.
    fn into_raw(self) -> Object {
        let o = self.0;
        std::mem::forget(self);
        o
    }
}

/// A block for libxpc, which runs it on its own threads: so it must be
/// `Send` and `Sync`, and a panic stops at its edge, never crossing into C.
fn block<F: Fn(Object) + Send + Sync + 'static>(f: F) -> RcBlock<dyn Fn(Object)> {
    RcBlock::new(move |o: Object| {
        let _ = catch_unwind(AssertUnwindSafe(|| f(o)));
    })
}

/// A string read from a message, measured before it is copied.
enum Read {
    Text(String),
    TooLong(usize),
    Missing,
}

/// The string under `key`, if it is one and no longer than `limit` bytes.
///
/// # Safety
/// `dict` must be a live XPC dictionary.
unsafe fn read_string(dict: Object, key: &CStr, limit: usize) -> Read {
    // SAFETY: `dict` is live; the value is owned by it, and read here only.
    unsafe {
        let v = xpc_dictionary_get_value(dict, key.as_ptr());
        if v.is_null() || xpc_get_type(v) != type_string() {
            return Read::Missing;
        }
        let len = xpc_string_get_length(v);
        if len > limit {
            return Read::TooLong(len);
        }
        let p = xpc_string_get_string_ptr(v);
        if p.is_null() {
            return Read::Missing;
        }
        let bytes = std::slice::from_raw_parts(p.cast::<u8>(), len);
        Read::Text(String::from_utf8_lossy(bytes).into_owned())
    }
}

/// What an XPC error dictionary says of itself.
///
/// # Safety
/// `err` must be a live XPC object of the error type.
unsafe fn describe(err: Object) -> String {
    let key = unsafe { _xpc_error_key_description };
    if key.is_null() {
        return "no description".into();
    }
    // SAFETY: `key` is libxpc's constant key, a C string; the value is a
    // NUL-terminated string owned by `err`, copied before it goes.
    let p = unsafe { xpc_dictionary_get_string(err, key) };
    if p.is_null() {
        return "no description".into();
    }
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

/// Who sent a request: its pid and effective user, as XPC reports them.
/// The pid is the one the peer had when the message was sent; it can be
/// reused once the peer exits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    pub pid: i32,
    pub euid: u32,
}

/// What a listener hands its handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request<'a> {
    /// The request. Bytes that are not UTF-8 are replaced, as
    /// `String::from_utf8_lossy` does.
    Text(&'a str),
    /// A request longer than the listener's limit, this many bytes, left
    /// unread.
    TooLong(usize),
    /// No request string in the message.
    Missing,
}

/// Answers a request. It runs on the listener's queue, one at a time, and
/// should be quick: every other request waits for it. If it panics, the
/// reply is empty.
pub type Handler = dyn Fn(Peer, Request<'_>) -> String + Send + Sync;
/// Answers a request later: it runs on the listener's queue, one at a time,
/// and should return at once, with the request's text copied if it needs it,
/// handing the [`Reply`] to whatever answers. A handler that panics, or lets
/// every copy of its `Reply` go unsent, answers empty.
pub type LateHandler = dyn Fn(Peer, Request<'_>, Reply) + Send + Sync;
/// Told when the listener itself fails, as when the service is not this
/// process's to serve. Never told of the listener being dropped.
pub type OnError = dyn Fn(String) + Send + Sync;

/// A listener's bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// A longer request is measured, not read: the handler is told its size.
    pub request: usize,
    /// Clients connected at once. Later ones are turned away until one goes.
    pub peers: usize,
}

/// One reply to one request, to be sent from any thread and at any time:
/// the first [`Reply::send`] sends and the rest send nothing, and a reply
/// every copy of which is dropped unsent is sent empty, as a panicking
/// handler's is, unless [`Reply::abandon`] was called, which sends nothing at
/// all. Cloning shares the one reply.
#[derive(Clone)]
pub struct Reply {
    cell: Arc<ReplyCell>,
}

struct ReplyCell {
    pending: Mutex<Option<Pending>>,
}

/// The message a reply is made for and the connection to send it on, each
/// held until the reply is sent or abandoned.
struct Pending {
    conn: Object,
    reply: Object,
}

// SAFETY: an XPC connection and a reply dictionary may be used from any
// thread, and each is held here by one owner.
unsafe impl Send for Pending {}

impl Drop for Pending {
    fn drop(&mut self) {
        // SAFETY: the reply was made for this, and the connection retained
        // for it; each is released once, here.
        unsafe {
            xpc_release(self.reply);
            xpc_release(self.conn);
        }
    }
}

impl Pending {
    fn send(self, answer: &str) {
        // A reply holding a NUL is sent empty rather than cut short.
        let answer = CString::new(answer).unwrap_or_default();
        // SAFETY: as for `Drop`; the message goes once, as `self` ends here.
        unsafe {
            xpc_dictionary_set_string(self.reply, REPLY.as_ptr(), answer.as_ptr());
            xpc_connection_send_message(self.conn, self.reply);
        }
    }
}

impl ReplyCell {
    fn take(&self) -> Option<Pending> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

impl Drop for ReplyCell {
    fn drop(&mut self) {
        if let Some(p) = self.take() {
            p.send("");
        }
    }
}

impl Reply {
    /// Takes the message's reply and a reference to its connection, which it
    /// keeps until the reply is sent or abandoned.
    ///
    /// # Safety
    /// `conn` must be the live remote connection of the message `reply` was
    /// made for, and `reply` an owned reply dictionary, given up here.
    unsafe fn new(conn: Object, reply: Owned) -> Reply {
        // SAFETY: `conn` is live; the reference taken here is released with
        // the reply.
        let held = unsafe { xpc_retain(conn) };
        Reply {
            cell: Arc::new(ReplyCell {
                pending: Mutex::new(Some(Pending { conn: held, reply: reply.into_raw() })),
            }),
        }
    }

    /// Send `answer`, if nothing was sent or abandoned before.
    pub fn send(&self, answer: &str) {
        if let Some(p) = self.cell.take() {
            p.send(answer);
        }
    }

    /// Give the request no answer, not even an empty one, for the client's
    /// own wait to decide; nothing is sent, now or when the last copy goes.
    pub fn abandon(&self) {
        drop(self.cell.take());
    }
}

/// What the listener calls on a request.
enum Dispatch {
    Serial(Arc<Handler>),
    Late(Arc<LateHandler>),
}

/// What a listener's blocks share.
struct State {
    handler: Dispatch,
    on_error: Arc<OnError>,
    limits: Limits,
    /// Clients connected now.
    peers: AtomicUsize,
    /// Set as the listener is dropped, so its own ending is not an error.
    closing: AtomicBool,
    /// The listener's queue, kept alive by the listener's connection.
    queue: usize,
}

/// A listening service. Dropping it stops it.
pub struct Listener {
    conn: Object,
    state: Arc<State>,
}

// SAFETY: an XPC connection may be used and cancelled from any thread, and
// the state is atomics and Send + Sync handlers.
unsafe impl Send for Listener {}
unsafe impl Sync for Listener {}

impl Listener {
    /// Serve the launchd Mach service `name`, which this process's job must
    /// name in its `MachServices` (or, for a system extension,
    /// `NSEndpointSecurityMachServiceName`). If it does not, `on_error` is
    /// told, once the listener finds out. With a `requirement`, a request
    /// from code that does not meet it is dropped unanswered.
    pub fn mach_service(
        name: &str,
        limits: Limits,
        requirement: Option<&str>,
        handler: Arc<Handler>,
        on_error: Arc<OnError>,
    ) -> Result<Listener, Error> {
        Self::mach(name, limits, requirement, Dispatch::Serial(handler), on_error)
    }

    /// As [`Listener::mach_service`], with a handler that answers later: it
    /// returns at once, so the next request is not kept waiting for it.
    pub fn mach_service_late(
        name: &str,
        limits: Limits,
        requirement: Option<&str>,
        handler: Arc<LateHandler>,
        on_error: Arc<OnError>,
    ) -> Result<Listener, Error> {
        Self::mach(name, limits, requirement, Dispatch::Late(handler), on_error)
    }

    fn mach(name: &str, limits: Limits, requirement: Option<&str>, handler: Dispatch, on_error: Arc<OnError>) -> Result<Listener, Error> {
        let c_name = c_string("the service name", name)?;
        let queue = new_queue()?;
        // SAFETY: a valid name and queue; the flag makes this the listener.
        let conn = unsafe { xpc_connection_create_mach_service(c_name.as_ptr(), queue, MACH_SERVICE_LISTENER) };
        Self::start(conn, queue, limits, requirement, handler, on_error)
    }

    /// A listener with no name, for tests: reach it with
    /// [`Client::to_listener`].
    pub fn anonymous(
        limits: Limits,
        requirement: Option<&str>,
        handler: Arc<Handler>,
        on_error: Arc<OnError>,
    ) -> Result<Listener, Error> {
        Self::nameless(limits, requirement, Dispatch::Serial(handler), on_error)
    }

    /// As [`Listener::anonymous`], with a handler that answers later.
    pub fn anonymous_late(
        limits: Limits,
        requirement: Option<&str>,
        handler: Arc<LateHandler>,
        on_error: Arc<OnError>,
    ) -> Result<Listener, Error> {
        Self::nameless(limits, requirement, Dispatch::Late(handler), on_error)
    }

    fn nameless(limits: Limits, requirement: Option<&str>, handler: Dispatch, on_error: Arc<OnError>) -> Result<Listener, Error> {
        let queue = new_queue()?;
        // SAFETY: a null name makes an anonymous listener on `queue`.
        let conn = unsafe { xpc_connection_create(ptr::null(), queue) };
        Self::start(conn, queue, limits, requirement, handler, on_error)
    }

    fn start(
        conn: Object,
        queue: Queue,
        limits: Limits,
        requirement: Option<&str>,
        handler: Dispatch,
        on_error: Arc<OnError>,
    ) -> Result<Listener, Error> {
        // The connection holds its own reference to the queue, so ours is
        // released once it is made.
        // SAFETY: `queue` came from dispatch_queue_create, and is released
        // once, on every path below.
        let release_queue = || unsafe { dispatch_release(queue) };
        if conn.is_null() {
            release_queue();
            return Err(Error::Failed("libxpc made no listener".into()));
        }
        let state = Arc::new(State {
            handler,
            on_error,
            limits,
            peers: AtomicUsize::new(0),
            closing: AtomicBool::new(false),
            queue: queue as usize,
        });
        // Dropped, the listener is cancelled and released; activated first
        // on every path, since releasing an inactive connection is undefined
        // (xpc/connection.h).
        let listener = Listener {
            conn,
            state: Arc::clone(&state),
        };
        let set = set_requirement(conn, requirement);
        let events = match set {
            Ok(()) => block(move |event| {
                // SAFETY: libxpc passes a live object for the handler's
                // duration.
                unsafe { on_listener_event(event, &state) }
            }),
            // Never serve without the requirement asked for: until the drop
            // below cancels it, every client is turned away.
            Err(_) => {
                state.closing.store(true, Ordering::Relaxed);
                block(|event| {
                    // SAFETY: as above; a peer may be cancelled unaccepted.
                    unsafe {
                        if xpc_get_type(event) == type_connection() {
                            xpc_connection_cancel(event);
                        }
                    }
                })
            }
        };
        // SAFETY: `conn` is live and inactive; libxpc copies the block.
        unsafe {
            xpc_connection_set_event_handler(conn, &events);
            xpc_connection_activate(conn);
        }
        release_queue();
        set.map(|()| listener)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.state.closing.store(true, Ordering::Relaxed);
        // SAFETY: `conn` is ours, and released once, here.
        unsafe {
            xpc_connection_cancel(self.conn);
            xpc_release(self.conn);
        }
    }
}

/// Require the peer to meet `requirement`, if there is one. Only for a live,
/// inactive connection with no requirement set yet, which is how both
/// constructors call it.
fn set_requirement(conn: Object, requirement: Option<&str>) -> Result<(), Error> {
    let Some(r) = requirement else { return Ok(()) };
    let c_req = c_string("the code-signing requirement", r)?;
    // SAFETY: `conn` is as above; libxpc copies the string.
    if unsafe { xpc_connection_set_peer_code_signing_requirement(conn, c_req.as_ptr()) } != 0 {
        return Err(Error::Failed(format!("not a valid code-signing requirement: {r}")));
    }
    Ok(())
}

fn new_queue() -> Result<Queue, Error> {
    // SAFETY: a static label; a null attribute makes a serial queue.
    let q = unsafe { dispatch_queue_create(c"local.guard.xpc".as_ptr(), ptr::null_mut()) };
    if q.is_null() {
        Err(Error::Failed("cannot make a dispatch queue".into()))
    } else {
        Ok(q)
    }
}

/// A listener's event: a new peer to serve or turn away, or the listener's
/// own error.
///
/// # Safety
/// `event` must be live for the call.
unsafe fn on_listener_event(event: Object, state: &Arc<State>) {
    let kind = unsafe { xpc_get_type(event) };
    if kind == type_error() {
        if state.closing.load(Ordering::Relaxed) {
            return;
        }
        let d = unsafe { describe(event) };
        (state.on_error)(if event.cast_const() == error_invalid() {
            format!("the listener is invalid: {d}")
        } else {
            d
        });
        return;
    }
    if kind != type_connection() {
        return;
    }
    // A peer: the runtime owns it and disposes of it once it goes invalid
    // (xpc/connection.h). It must be given a handler and activated, or
    // cancelled, which is how one over the limit is turned away.
    let peer = event;
    if state.peers.fetch_add(1, Ordering::AcqRel) >= state.limits.peers {
        state.peers.fetch_sub(1, Ordering::AcqRel);
        // SAFETY: `peer` is live and inactive.
        unsafe { xpc_connection_cancel(peer) };
        return;
    }
    let s = Arc::clone(state);
    let messages = block(move |message| {
        // SAFETY: as for the listener's handler.
        unsafe {
            let kind = xpc_get_type(message);
            if kind == type_dictionary() {
                on_message(message, &s);
            } else if message.cast_const() == error_invalid() {
                // The peer's last event: it has gone, or been cancelled.
                s.peers.fetch_sub(1, Ordering::AcqRel);
            }
        }
    });
    // SAFETY: `peer` is live and inactive; the block is copied; the queue is
    // the listener's, alive while the listener is.
    unsafe {
        xpc_connection_set_target_queue(peer, state.queue as Queue);
        xpc_connection_set_event_handler(peer, &messages);
        xpc_connection_activate(peer);
    }
}

/// A peer's message: answer it, if it wants a reply.
///
/// # Safety
/// `message` must be a live dictionary for the call.
unsafe fn on_message(message: Object, state: &State) {
    let conn = unsafe { xpc_dictionary_get_remote_connection(message) };
    let reply = Owned(unsafe { xpc_dictionary_create_reply(message) });
    if conn.is_null() || reply.0.is_null() {
        return;
    }
    let peer = Peer {
        pid: unsafe { xpc_connection_get_pid(conn) },
        euid: unsafe { xpc_connection_get_euid(conn) },
    };
    let read = unsafe { read_string(message, REQUEST, state.limits.request) };
    let request = match &read {
        Read::Text(t) => Request::Text(t),
        Read::TooLong(n) => Request::TooLong(*n),
        Read::Missing => Request::Missing,
    };
    let handler = match &state.handler {
        Dispatch::Serial(h) => h,
        Dispatch::Late(late) => {
            // The handler is given the reply to send, from where it likes;
            // one that panics lets its copy go, which answers empty.
            // SAFETY: `conn` is the message's remote connection, live for
            // this call, and the reply is the one made for it just above.
            let reply = unsafe { Reply::new(conn, reply) };
            let _ = catch_unwind(AssertUnwindSafe(|| late(peer, request, reply)));
            return;
        }
    };
    // A panicking handler still answers, at once and empty.
    let answer = catch_unwind(AssertUnwindSafe(|| handler(peer, request))).unwrap_or_default();
    // A reply holding a NUL is sent empty rather than cut short.
    let answer = CString::new(answer).unwrap_or_default();
    // SAFETY: `reply` is ours, made for this message, and released as it
    // goes; `conn` is the message's own connection.
    unsafe {
        xpc_dictionary_set_string(reply.0, REPLY.as_ptr(), answer.as_ptr());
        xpc_connection_send_message(conn, reply.0);
    }
}

/// A connection to a service, for one request at a time.
pub struct Client {
    conn: Object,
}

// SAFETY: an XPC connection may be used from any thread.
unsafe impl Send for Client {}
unsafe impl Sync for Client {}

impl Client {
    /// Connect to the Mach service `name` in the system's namespace, where
    /// launchd daemons and system extensions publish theirs: only root's
    /// jobs can put a name there. With a `requirement`, a reply from code
    /// that does not meet it is refused as [`Error::Requirement`].
    pub fn privileged(name: &str, requirement: Option<&str>) -> Result<Client, Error> {
        let c_name = c_string("the service name", name)?;
        // SAFETY: a valid name; a null queue is libxpc's default.
        let conn = unsafe { xpc_connection_create_mach_service(c_name.as_ptr(), ptr::null_mut(), MACH_SERVICE_PRIVILEGED) };
        Self::start(conn, requirement)
    }

    /// Connect to an anonymous listener in this process, for tests.
    pub fn to_listener(listener: &Listener, requirement: Option<&str>) -> Result<Client, Error> {
        // SAFETY: `listener.conn` is a live anonymous listener; the endpoint
        // is ours and released once the connection is made from it.
        let conn = unsafe {
            let endpoint = Owned(xpc_endpoint_create(listener.conn));
            if endpoint.0.is_null() {
                return Err(Error::Failed("no endpoint for the listener".into()));
            }
            xpc_connection_create_from_endpoint(endpoint.0)
        };
        Self::start(conn, requirement)
    }

    fn start(conn: Object, requirement: Option<&str>) -> Result<Client, Error> {
        if conn.is_null() {
            return Err(Error::Failed("libxpc made no connection".into()));
        }
        // Every reply comes to its own handler, so the connection's own
        // events, its errors, need nothing; but it must have a handler
        // before it is activated.
        let events = block(|_| {});
        // SAFETY: `conn` is live and inactive; the block is copied.
        unsafe { xpc_connection_set_event_handler(conn, &events) };
        // As for the listener: activated on every path before any release.
        let client = Client { conn };
        let set = set_requirement(conn, requirement);
        // SAFETY: `conn` has its handler.
        unsafe { xpc_connection_activate(conn) };
        set.map(|()| client)
    }

    /// Send `request` and wait at most `timeout` for a reply of at most
    /// `max_reply` bytes.
    pub fn call(&self, request: &str, timeout: Duration, max_reply: usize) -> Result<String, Error> {
        let c_req = c_string("the request", request)?;
        let (tx, rx) = mpsc::sync_channel::<Result<String, Error>>(1);
        let replies = block(move |reply| {
            // SAFETY: libxpc passes a live object for the handler's duration.
            let _ = tx.try_send(unsafe { read_reply(reply, max_reply) });
        });
        // SAFETY: the message is ours, sent then released; libxpc copies the
        // block and calls it once, with the reply or an error.
        unsafe {
            let message = Owned(xpc_dictionary_create(ptr::null(), ptr::null(), 0));
            if message.0.is_null() {
                return Err(Error::Failed("cannot make an XPC message".into()));
            }
            xpc_dictionary_set_string(message.0, REQUEST.as_ptr(), c_req.as_ptr());
            xpc_connection_send_message_with_reply(self.conn, message.0, ptr::null_mut(), &replies);
        }
        match rx.recv_timeout(timeout) {
            Ok(r) => r,
            Err(_) => Err(Error::Timeout),
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: `conn` is ours, and released once, here. A reply still on
        // its way finds its channel closed.
        unsafe {
            xpc_connection_cancel(self.conn);
            xpc_release(self.conn);
        }
    }
}

/// A reply, or the error libxpc sent in its place.
///
/// # Safety
/// `reply` must be live for the call.
unsafe fn read_reply(reply: Object, max: usize) -> Result<String, Error> {
    let kind = unsafe { xpc_get_type(reply) };
    if kind == type_dictionary() {
        return match unsafe { read_string(reply, REPLY, max) } {
            Read::Text(t) => Ok(t),
            Read::TooLong(n) => Err(Error::Failed(format!("a reply of {n} bytes is over the limit of {max}"))),
            Read::Missing => Err(Error::Failed("the reply holds no answer".into())),
        };
    }
    if kind != type_error() {
        return Err(Error::Failed("the reply is not a message".into()));
    }
    let d = unsafe { describe(reply) };
    let r = reply.cast_const();
    Err(if r == error_invalid() {
        Error::NoService(d)
    } else if r == error_interrupted() {
        Error::Interrupted
    } else if r == error_requirement() {
        Error::Requirement(d)
    } else {
        Error::Failed(d)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::Instant;

    const T: Duration = Duration::from_secs(5);
    const MAX: usize = 1 << 20;
    const LIMITS: Limits = Limits { request: 4096, peers: 8 };

    fn echo() -> Arc<Handler> {
        Arc::new(|peer: Peer, req: Request<'_>| match req {
            Request::Text(t) => format!("{}:{}:{t}", peer.pid, peer.euid),
            other => format!("{other:?}"),
        })
    }

    fn quiet() -> Arc<OnError> {
        Arc::new(|_| {})
    }

    fn listener(limits: Limits, handler: Arc<Handler>) -> Listener {
        Listener::anonymous(limits, None, handler, quiet()).unwrap()
    }

    #[test]
    fn a_request_gets_its_reply_and_the_peer_is_this_process() {
        let l = listener(LIMITS, echo());
        let c = Client::to_listener(&l, None).unwrap();
        let me = std::process::id();
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { geteuid() };
        assert_eq!(c.call("{\"op\":\"status\"}", T, MAX).unwrap(), format!("{me}:{euid}:{{\"op\":\"status\"}}"));
        // The connection serves more than one request.
        assert_eq!(c.call("again", T, MAX).unwrap(), format!("{me}:{euid}:again"));
    }

    #[test]
    fn requests_are_answered_one_at_a_time() {
        let busy = Arc::new(Mutex::new(0u32));
        let most = Arc::new(Mutex::new(0u32));
        let (b, m) = (Arc::clone(&busy), Arc::clone(&most));
        let handler: Arc<Handler> = Arc::new(move |_, req: Request<'_>| {
            let now = {
                let mut n = b.lock().unwrap();
                *n += 1;
                *n
            };
            {
                let mut x = m.lock().unwrap();
                *x = (*x).max(now);
            }
            std::thread::sleep(Duration::from_millis(20));
            *b.lock().unwrap() -= 1;
            format!("{req:?}")
        });
        let l = Arc::new(listener(LIMITS, handler));
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let l = Arc::clone(&l);
                std::thread::spawn(move || {
                    let c = Client::to_listener(&l, None).unwrap();
                    assert_eq!(c.call(&format!("r{i}"), T, MAX).unwrap(), format!("Text(\"r{i}\")"));
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(*most.lock().unwrap(), 1, "never two handlers at once");
    }

    #[test]
    fn a_request_over_the_limit_is_measured_not_read() {
        let l = listener(Limits { request: 16, peers: 8 }, echo());
        let c = Client::to_listener(&l, None).unwrap();
        assert!(c.call(&"x".repeat(16), T, MAX).unwrap().ends_with(&"x".repeat(16)));
        assert_eq!(c.call(&"x".repeat(1 << 20), T, MAX).unwrap(), "TooLong(1048576)");
    }

    #[test]
    fn a_reply_over_the_clients_limit_is_refused() {
        let l = listener(LIMITS, echo());
        let c = Client::to_listener(&l, None).unwrap();
        assert!(matches!(c.call("a long enough request", T, 8), Err(Error::Failed(_))));
    }

    #[test]
    fn clients_over_the_peer_limit_are_turned_away_until_one_goes() {
        let l = listener(Limits { request: 4096, peers: 1 }, echo());
        let first = Client::to_listener(&l, None).unwrap();
        first.call("hold", T, MAX).unwrap();
        let second = Client::to_listener(&l, None).unwrap();
        assert!(second.call("x", T, MAX).is_err(), "a second client while the first is connected");
        drop(first);
        drop(second);
        // The first peer's end reaches the listener's queue in its own time.
        let start = Instant::now();
        loop {
            let c = Client::to_listener(&l, None).unwrap();
            if c.call("x", Duration::from_secs(1), MAX).is_ok() {
                break;
            }
            assert!(start.elapsed() < T, "a client is served again once the first has gone");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn a_slow_reply_times_out_and_the_client_is_not_stuck() {
        let slow: Arc<Handler> = Arc::new(|_, _| {
            std::thread::sleep(Duration::from_millis(500));
            "late".to_owned()
        });
        let l = listener(LIMITS, slow);
        let c = Client::to_listener(&l, None).unwrap();
        assert_eq!(c.call("x", Duration::from_millis(50), MAX), Err(Error::Timeout));
    }

    #[test]
    fn a_panicking_handler_still_answers_at_once() {
        let l = listener(LIMITS, Arc::new(|_, _| panic!("a handler's bug")));
        let c = Client::to_listener(&l, None).unwrap();
        let start = Instant::now();
        assert_eq!(c.call("x", T, MAX), Ok(String::new()));
        assert!(start.elapsed() < Duration::from_secs(1));
        // And the listener carries on.
        assert_eq!(c.call("y", T, MAX), Ok(String::new()));
    }

    #[test]
    fn dropping_a_listener_is_not_reported_as_an_error() {
        let errors = Arc::new(Mutex::new(Vec::new()));
        let e = Arc::clone(&errors);
        let l = Listener::anonymous(LIMITS, None, echo(), Arc::new(move |m| e.lock().unwrap().push(m))).unwrap();
        let c = Client::to_listener(&l, None).unwrap();
        c.call("x", T, MAX).unwrap();
        drop(l);
        std::thread::sleep(Duration::from_millis(200));
        assert!(errors.lock().unwrap().is_empty(), "{:?}", errors.lock().unwrap());
    }

    #[test]
    fn a_name_no_one_serves_is_no_service() {
        let c = Client::privileged("local.guard.test.nobody-serves-this", None).unwrap();
        match c.call("x", T, MAX) {
            Err(Error::NoService(_)) => {}
            other => panic!("expected NoService, got {other:?}"),
        }
    }

    #[test]
    fn a_service_that_fails_the_clients_requirement_is_refused() {
        // A test binary is signed ad hoc, so it is no Apple code.
        let l = listener(LIMITS, echo());
        let c = Client::to_listener(&l, Some("anchor apple")).unwrap();
        match c.call("x", T, MAX) {
            Err(Error::Requirement(_)) => {}
            other => panic!("expected Requirement, got {other:?}"),
        }
    }

    #[test]
    fn a_client_that_fails_the_listeners_requirement_gets_no_answer() {
        let answered = Arc::new(Mutex::new(false));
        let a = Arc::clone(&answered);
        let handler: Arc<Handler> = Arc::new(move |_, _| {
            *a.lock().unwrap() = true;
            "answered".to_owned()
        });
        let l = Listener::anonymous(LIMITS, Some("anchor apple"), handler, quiet()).unwrap();
        let c = Client::to_listener(&l, None).unwrap();
        let r = c.call("x", Duration::from_secs(2), MAX);
        assert!(r.is_err(), "expected no answer, got {r:?}");
        assert!(!*answered.lock().unwrap(), "the handler never ran");
    }

    /// This test binary's own code-signing identifier, exactly as `codesign`
    /// reports it: a `cargo test` binary is ad hoc, linker-signed, with no
    /// explicit `-i` at build time, so its identifier is its own file name
    /// (for example `Identifier=xpc-<hash>`).
    fn own_identifier() -> String {
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new("codesign").args(["-dvvv", exe.to_str().unwrap()]).output().unwrap();
        String::from_utf8_lossy(&out.stderr)
            .lines()
            .find_map(|l| l.strip_prefix("Identifier="))
            .unwrap_or_else(|| panic!("codesign -dvvv did not report an identifier for {exe:?}"))
            .to_owned()
    }

    /// `guard-filter`'s own channel
    /// checks the filter's signing identity this way: an ad hoc build has
    /// no certificate chain to anchor on, so the requirement names an
    /// identifier alone. This test binary
    /// stands in for the filter: a listener naming its own identifier, read
    /// the way `codesign` reports it, serves it exactly as the real
    /// listener would serve a caller that really is the filter.
    #[test]
    fn a_listener_naming_the_callers_own_identifier_serves_it() {
        let mine = own_identifier();
        let requirement = format!("identifier \"{mine}\"");
        let l = Listener::anonymous(LIMITS, Some(&requirement), echo(), quiet()).unwrap();
        let c = Client::to_listener(&l, None).unwrap();
        let me = std::process::id();
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { geteuid() };
        assert_eq!(c.call("x", T, MAX).unwrap(), format!("{me}:{euid}:x"));
    }

    /// The requirement `guard-filter`'s own channel would really carry,
    /// naming the bundle identifier the filter is built and signed with
    /// (`filter/Info.plist`'s `CFBundleIdentifier`). This test binary is
    /// not it, so it stands in for the check's own VM case: a program that
    /// is not the filter refused the channel.
    #[test]
    fn a_listener_naming_the_filters_identifier_refuses_a_caller_that_is_not_it() {
        let answered = Arc::new(Mutex::new(false));
        let a = Arc::clone(&answered);
        let handler: Arc<Handler> = Arc::new(move |_, _| {
            *a.lock().unwrap() = true;
            "answered".to_owned()
        });
        let l = Listener::anonymous(LIMITS, Some("identifier \"local.guard.filter\""), handler, quiet()).unwrap();
        let c = Client::to_listener(&l, None).unwrap();
        let r = c.call("x", Duration::from_secs(2), MAX);
        assert!(r.is_err(), "expected no answer, got {r:?}");
        assert!(!*answered.lock().unwrap(), "the handler never ran");
    }

    #[test]
    fn a_bad_requirement_is_an_error_not_a_crash() {
        assert!(matches!(Listener::anonymous(LIMITS, Some("not ( a requirement"), echo(), quiet()), Err(Error::Failed(_))));
        let l = listener(LIMITS, echo());
        assert!(matches!(Client::to_listener(&l, Some("not ( a requirement")), Err(Error::Failed(_))));
    }

    #[test]
    fn a_nul_in_a_request_is_refused_before_sending() {
        let l = listener(LIMITS, echo());
        let c = Client::to_listener(&l, None).unwrap();
        assert!(matches!(c.call("a\0b", T, MAX), Err(Error::Failed(_))));
    }

    fn late_listener(handler: Arc<LateHandler>) -> Listener {
        Listener::anonymous_late(LIMITS, None, handler, quiet()).unwrap()
    }

    /// Four requests that each take 150 ms to answer, answered from threads
    /// of the handler's own, are all answered in about one wait and not four:
    /// the listener's queue is not held while a reply is waited for.
    #[test]
    fn requests_answered_later_overlap_and_each_reaches_its_own_client() {
        let handler: Arc<LateHandler> = Arc::new(|_, req: Request<'_>, reply: Reply| {
            let Request::Text(t) = req else { return reply.send("not text") };
            let text = t.to_owned();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(150));
                reply.send(&format!("late:{text}"));
            });
        });
        let l = Arc::new(late_listener(handler));
        let start = Instant::now();
        let threads: Vec<_> = (0..4)
            .map(|i| {
                let l = Arc::clone(&l);
                std::thread::spawn(move || {
                    let c = Client::to_listener(&l, None).unwrap();
                    assert_eq!(c.call(&format!("r{i}"), T, MAX).unwrap(), format!("late:r{i}"));
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert!(start.elapsed() < Duration::from_millis(500), "four waits of 150 ms overlapped: {:?}", start.elapsed());
    }

    /// A later request is answered before an earlier one when its own answer
    /// is ready first, and each answer reaches the request it was made for.
    #[test]
    fn a_later_request_may_be_answered_before_an_earlier_one() {
        let order = Arc::new(Mutex::new(Vec::new()));
        let o = Arc::clone(&order);
        let handler: Arc<LateHandler> = Arc::new(move |_, req: Request<'_>, reply: Reply| {
            let Request::Text(t) = req else { return };
            let (text, o) = (t.to_owned(), Arc::clone(&o));
            let wait = if text == "slow" { 300 } else { 10 };
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(wait));
                o.lock().unwrap().push(text.clone());
                reply.send(&format!("for:{text}"));
            });
        });
        let l = Arc::new(late_listener(handler));
        let slow = {
            let l = Arc::clone(&l);
            std::thread::spawn(move || Client::to_listener(&l, None).unwrap().call("slow", T, MAX))
        };
        std::thread::sleep(Duration::from_millis(50));
        let quick = Client::to_listener(&l, None).unwrap().call("quick", T, MAX);
        assert_eq!(quick.unwrap(), "for:quick", "answered while the slow one waits");
        assert_eq!(slow.join().unwrap().unwrap(), "for:slow");
        assert_eq!(*order.lock().unwrap(), ["quick", "slow"]);
    }

    /// A reply answered twice sends once, whichever copy sends and however
    /// often: the client sees the first, and the listener carries on.
    #[test]
    fn a_reply_answered_twice_sends_once() {
        let handler: Arc<LateHandler> = Arc::new(|_, _, reply: Reply| {
            let again = reply.clone();
            reply.send("first");
            again.send("second");
            reply.send("third");
        });
        let l = late_listener(handler);
        let c = Client::to_listener(&l, None).unwrap();
        assert_eq!(c.call("x", T, MAX).unwrap(), "first");
        assert_eq!(c.call("y", T, MAX).unwrap(), "first", "and the next request is answered afresh");
    }

    /// A handler that panics, or lets its reply go unsent, answers empty at
    /// once, as a serial handler does.
    #[test]
    fn a_panic_or_a_dropped_reply_answers_empty() {
        let l = late_listener(Arc::new(|_, _, _| panic!("a handler's bug")));
        let c = Client::to_listener(&l, None).unwrap();
        let start = Instant::now();
        assert_eq!(c.call("x", T, MAX), Ok(String::new()));
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(c.call("y", T, MAX), Ok(String::new()), "and the listener carries on");
        let l = late_listener(Arc::new(|_, _, reply: Reply| drop(reply)));
        let c = Client::to_listener(&l, None).unwrap();
        assert_eq!(c.call("x", T, MAX), Ok(String::new()));
        // A copy kept elsewhere keeps the reply open until it goes.
        let kept = Arc::new(Mutex::new(None));
        let k = Arc::clone(&kept);
        let l = late_listener(Arc::new(move |_, _, reply: Reply| *k.lock().unwrap() = Some(reply)));
        let c = Client::to_listener(&l, None).unwrap();
        assert_eq!(c.call("x", Duration::from_millis(200), MAX), Err(Error::Timeout), "a reply held is not yet sent");
        kept.lock().unwrap().take();
    }

    /// An abandoned reply sends nothing, not even an empty answer: the
    /// client's own wait decides.
    #[test]
    fn an_abandoned_reply_sends_nothing() {
        let l = late_listener(Arc::new(|_, _, reply: Reply| reply.abandon()));
        let c = Client::to_listener(&l, None).unwrap();
        let r = c.call("x", Duration::from_millis(300), MAX);
        assert!(r.is_err(), "no answer, not even an empty one: {r:?}");
        // And once abandoned, a send of a copy is nothing too.
        let l = late_listener(Arc::new(|_, _, reply: Reply| {
            let copy = reply.clone();
            reply.abandon();
            copy.send("too late");
        }));
        let c = Client::to_listener(&l, None).unwrap();
        let r = c.call("x", Duration::from_millis(300), MAX);
        assert!(r.is_err(), "{r:?}");
    }

    /// The late form is bounded as the serial one is: a request over the
    /// limit is measured and not read, a request with no text says so.
    #[test]
    fn a_late_handler_is_told_of_a_long_request_by_its_size() {
        let handler: Arc<LateHandler> = Arc::new(|_, req: Request<'_>, reply: Reply| reply.send(&format!("{req:?}")));
        let l = Listener::anonymous_late(Limits { request: 16, peers: 8 }, None, handler, quiet()).unwrap();
        let c = Client::to_listener(&l, None).unwrap();
        assert_eq!(c.call("short", T, MAX).unwrap(), "Text(\"short\")");
        assert_eq!(c.call(&"x".repeat(2048), T, MAX).unwrap(), "TooLong(2048)");
    }

    unsafe extern "C" {
        fn geteuid() -> u32;
    }
}
