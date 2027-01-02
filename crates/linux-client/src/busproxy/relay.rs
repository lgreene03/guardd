//! One client relayed to its own connection to the real bus, judged
//! message by message (`filter.rs`). Two threads: this one reads the
//! client, judges each message, and writes what passes to the bus, under a
//! serial of the proxy's own, so that its own calls, to follow the names it
//! tracks and to look up a Secret Service item's attributes, never share a
//! serial with the client's; the other reads the bus, routes each reply
//! back under the serial the client gave, and passes on only the signals
//! the client may see. Built and tested on every system, over socket
//! pairs, with a stand-in bus and a stand-in for `guardd-linux`.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::filter::{self, Owners};
use super::message::Message;
use crate::bus_wire::{Answer, Attributes, Refusal};

/// What the relay asks `guardd-linux`, through the answer socket, about
/// the client it serves.
pub trait Judge: Send + Sync {
    /// Whether the client may make a Secret Service call reaching items
    /// with each of these attribute sets, or, with None, the service at all.
    fn secret(&self, sets: Option<Vec<Attributes>>) -> Result<Answer, String>;
    /// A call refused, for `guardd-linux` to write under its rule, told
    /// before the client is answered, while the client still runs: true if
    /// `guardd-linux`, in observe mode, has the call let through.
    fn told(&self, refusal: &Refusal) -> bool;
    /// The name of the client's program, as the kernel gives it, which a
    /// notification of its is shown under (`filter::app_name`): empty where
    /// none is known.
    fn program(&self) -> String {
        String::new()
    }
}

/// The relay's bounds.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// How long the bus may take to answer a lookup of the proxy's own.
    pub lookup_wait: Duration,
    /// The most calls waiting for their reply at once; past it, a call is
    /// answered `LimitsExceeded`.
    pub max_pending: usize,
    /// The most refusals told in one second; past it they are answered
    /// but not told, so a client refused in a loop cannot hold the daemon.
    pub told_per_second: u32,
    /// How long a connection may go with no message either way before it
    /// is closed, so that idle connections do not hold the account's share.
    pub idle: Duration,
    /// How long a message the client has begun may take to be whole.
    pub message_wait: Duration,
}

/// The relay's bounds as the proxy runs. Plans.
pub const SETTINGS: Settings =
    Settings { lookup_wait: Duration::from_secs(5), max_pending: 1024, told_per_second: 20, idle: Duration::from_secs(30 * 60), message_wait: Duration::from_secs(10) };

/// The error a call past [`Settings::max_pending`] is answered with, as
/// the bus answers one past its own limits.
pub const LIMITS_EXCEEDED: &str = "org.freedesktop.DBus.Error.LimitsExceeded";

/// The most match rules a connection holds, and notifications it sends a
/// minute (plans), so that a session cannot load the developer's own bus
/// or desktop through what is allowed.
pub const MAX_RULES: usize = 64;
pub const NOTIFY_PER_MINUTE: u32 = 30;

/// How the relay ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ended {
    /// The client closed its connection between two messages.
    Client,
    /// The client closed, or failed, in the middle of a message.
    ClientCut(String),
    /// The client sent what is not the protocol, or what the bus closes a
    /// connection for.
    Violation(String),
    /// The bus closed the proxy's connection, or failed.
    Bus(String),
}

// ---- implementation ----

use std::net::Shutdown;
use std::time::Instant;

use super::filter::{Local, SecretCheck, Verdict};
use super::message::{ALLOW_INTERACTIVE_AUTHORIZATION, Kind, NO_AUTO_START, NO_REPLY_EXPECTED, Value, read_frame};

/// Who a message the proxy sent to the bus was for, by the serial it gave.
enum Origin {
    /// The client's call, its own serial, whether it was Hello, the tracked
    /// name it asked the owner of, and whether it posted a notification,
    /// whose id its reply gives.
    Client { serial: u32, hello: bool, owner_of: Option<&'static str>, notify: bool },
    /// The proxy's own question of who owns a tracked name.
    Owner(&'static str),
    /// The proxy's own lookup, waited for on the other end.
    Lookup(mpsc::SyncSender<Message>),
}

/// The calls waiting for their reply, and how many of them are the
/// client's.
#[derive(Default)]
struct Pending {
    by_serial: HashMap<u32, Origin>,
    clients: usize,
}

impl Pending {
    fn take(&mut self, serial: u32) -> Option<Origin> {
        let o = self.by_serial.remove(&serial);
        if matches!(o, Some(Origin::Client { .. })) {
            self.clients -= 1;
        }
        o
    }
}

/// What both threads share.
struct Shared {
    /// The client's connection, for writing whole messages to it.
    client: Mutex<UnixStream>,
    pending: Mutex<Pending>,
    owners: Mutex<Owners>,
    /// The client's unique name, from the bus's answer to its Hello.
    own_name: Mutex<Option<String>>,
    /// Why the bus's side ended, once it has.
    bus_ended: Mutex<Option<String>>,
    /// When a message last went either way.
    last: Mutex<Instant>,
    /// The notifications the client posted and that are not closed, by the
    /// ids the service gave, oldest first, so many at most.
    posted: Mutex<Posted>,
}

/// The most notifications of one connection's kept by id; past it the
/// oldest is forgotten, and can then be neither replaced nor closed.
const MAX_POSTED: usize = 256;

/// The bus's answer to `StartServiceByName` for a name already owned,
/// `DBUS_START_REPLY_ALREADY_RUNNING` (the D-Bus Specification,
/// "org.freedesktop.DBus.StartServiceByName").
const START_REPLY_ALREADY_RUNNING: u32 = 2;

/// The ids of the notifications a client posted.
#[derive(Default)]
struct Posted {
    ids: std::collections::HashSet<u32>,
    order: std::collections::VecDeque<u32>,
}

impl Posted {
    fn add(&mut self, id: u32) {
        if self.ids.insert(id) {
            self.order.push_back(id);
            while self.order.len() > MAX_POSTED {
                if let Some(old) = self.order.pop_front() {
                    self.ids.remove(&old);
                }
            }
        }
    }

    fn remove(&mut self, id: u32) {
        if self.ids.remove(&id) {
            self.order.retain(|i| *i != id);
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Shared {
    fn to_client(&self, m: &Message) -> io::Result<()> {
        lock(&self.client).write_all(&m.encode())?;
        *lock(&self.last) = Instant::now();
        Ok(())
    }

    /// `e`, unless the bus's side ended first, which is then why.
    fn or_bus(&self, e: Ended) -> Ended {
        match lock(&self.bus_ended).clone() {
            Some(why) => Ended::Bus(why),
            None => e,
        }
    }
}

/// A call of the proxy's own to the bus, which may not have the bus start
/// a service to take it.
fn own_call(serial: u32, destination: &str, path: &str, interface: &str, member: &str, args: &[Value]) -> Message {
    let mut m = Message::call(serial, destination, path, interface, member, args);
    m.flags |= NO_AUTO_START;
    m
}

/// The serials the proxy gives what it sends, never 0.
struct Serials(u32);

impl Serials {
    fn next(&mut self) -> u32 {
        self.0 = self.0.wrapping_add(1).max(1);
        self.0
    }
}

/// So many refusals told a second.
struct Told {
    since: Instant,
    count: u32,
    cap: u32,
}

impl Told {
    fn allow(&mut self) -> bool {
        if self.since.elapsed() >= Duration::from_secs(1) {
            self.since = Instant::now();
            self.count = 0;
        }
        self.count += 1;
        self.count <= self.cap
    }
}

/// Relay `client`, whose handshake left `leftover`, to `bus`, a connection
/// of the proxy's own to the real bus, signed in, until either ends.
pub fn relay(client: UnixStream, bus: UnixStream, leftover: Vec<u8>, judge: Arc<dyn Judge>, settings: Settings) -> Ended {
    let clones = (client.try_clone(), client.try_clone(), bus.try_clone(), bus.try_clone());
    let (Ok(client_w), Ok(client_shut), Ok(bus_r), Ok(bus_shut)) = clones else {
        return Ended::Bus("the connections could not be shared between the relay's two threads".into());
    };
    let shared = Arc::new(Shared {
        client: Mutex::new(client_w),
        pending: Mutex::new(Pending::default()),
        owners: Mutex::new(Owners::default()),
        own_name: Mutex::new(None),
        bus_ended: Mutex::new(None),
        last: Mutex::new(Instant::now()),
        posted: Mutex::new(Posted::default()),
    });
    let from_bus = {
        let shared = Arc::clone(&shared);
        std::thread::Builder::new().name("bus".into()).spawn(move || from_bus(bus_r, &shared, client_shut))
    };
    let Ok(from_bus) = from_bus else {
        return Ended::Bus("the relay's thread for the bus could not start".into());
    };
    let ended = from_client(client, leftover, bus, &shared, &*judge, settings);
    let _ = bus_shut.shutdown(Shutdown::Both);
    let _ = lock(&shared.client).shutdown(Shutdown::Both);
    let _ = from_bus.join();
    ended
}

/// The owner a reply names: the string a GetNameOwner answers, or none for
/// an error, such as NameHasNoOwner.
fn owner_in(m: &Message) -> Option<String> {
    if m.kind != Kind::MethodReturn {
        return None;
    }
    match m.args().ok()?.as_slice() {
        [Value::Str(o)] => Some(o.clone()),
        _ => None,
    }
}

/// The bus's side: each reply routed by its serial, each signal passed on
/// only if the client may see it; the client's connection ended with it.
fn from_bus(mut bus: UnixStream, sh: &Shared, client: UnixStream) {
    let why = loop {
        let bytes = match read_frame(&mut bus) {
            Ok(Some(b)) => b,
            Ok(None) => break "the bus closed the proxy's connection".to_owned(),
            Err(e) => break format!("the proxy's connection to the bus failed: {e}"),
        };
        let mut m = match Message::parse(&bytes) {
            Ok(m) => m,
            Err(e) => break format!("the bus sent what is not a message: {e}"),
        };
        match m.kind {
            Kind::MethodReturn | Kind::Error => {
                let origin = m.fields.reply_serial.and_then(|r| lock(&sh.pending).take(r));
                match origin {
                    Some(Origin::Client { serial, hello, owner_of, notify }) => {
                        if hello && let Some(name) = owner_in(&m) {
                            *lock(&sh.own_name) = Some(name);
                        }
                        if let Some(n) = owner_of {
                            lock(&sh.owners).set(n, owner_in(&m).as_deref());
                        }
                        // The id of the notification the client posted.
                        if notify
                            && m.kind == Kind::MethodReturn
                            && let Ok(args) = m.args()
                            && let [Value::U32(id)] = args.as_slice()
                        {
                            lock(&sh.posted).add(*id);
                        }
                        m.fields.reply_serial = Some(serial);
                        if let Err(e) = sh.to_client(&m) {
                            break format!("the client could not be written to: {e}");
                        }
                    }
                    Some(Origin::Owner(n)) => lock(&sh.owners).set(n, owner_in(&m).as_deref()),
                    Some(Origin::Lookup(tx)) => {
                        let _ = tx.try_send(m);
                    }
                    // A reply to nothing waiting, as to a lookup given up.
                    None => {}
                }
            }
            Kind::Signal => {
                let me = lock(&sh.own_name).clone();
                let pass = {
                    let mut owners = lock(&sh.owners);
                    filter::observe(&mut owners, &m);
                    let mut posted = lock(&sh.posted);
                    let pass = filter::passes_to_client(&m, &owners, me.as_deref(), &posted.ids);
                    // A notification of its own closed is its own no more.
                    if pass
                        && m.fields.member.as_deref() == Some("NotificationClosed")
                        && let Ok(args) = m.args()
                        && let Some(Value::U32(id)) = args.first()
                    {
                        posted.remove(*id);
                    }
                    pass
                };
                if pass && let Err(e) = sh.to_client(&m) {
                    break format!("the client could not be written to: {e}");
                }
            }
            // A call from another peer, or a type not known: never to the
            // client.
            _ => {}
        }
    };
    *lock(&sh.bus_ended) = Some(why);
    let _ = client.shutdown(Shutdown::Both);
}

/// The client's side.
struct ClientSide<'a> {
    bus: UnixStream,
    sh: &'a Shared,
    judge: &'a dyn Judge,
    settings: Settings,
    serials: Serials,
    local: Serials,
    told: Told,
    /// The match rules passed on and not taken away, each by its keys, as
    /// the bus counts them, and how many.
    rules: HashMap<Vec<(String, String)>, usize>,
    rules_held: usize,
    /// The notifications sent in the minute that began then.
    notified: (Instant, u32),
}

impl ClientSide<'_> {
    /// Why `m`, passed by the filter, is past the connection's bounds, or
    /// None; a rule within them, or one taken away, is counted.
    fn past_bounds(&mut self, m: &Message) -> Option<String> {
        let f = &m.fields;
        let (dest, member) = (f.destination.as_deref().unwrap_or(""), f.member.as_deref().unwrap_or(""));
        let rule = || match m.args().ok()?.first() {
            Some(Value::Str(r)) => super::matchrule::parse(r).ok(),
            _ => None,
        };
        match (dest, member) {
            (filter::BUS, "AddMatch") => {
                if self.rules_held >= MAX_RULES {
                    return Some(format!("Guard's bus proxy holds at most {MAX_RULES} match rules for each connection"));
                }
                *self.rules.entry(rule().unwrap_or_default()).or_insert(0) += 1;
                self.rules_held += 1;
                None
            }
            (filter::BUS, "RemoveMatch") => {
                if let Some(n) = rule().and_then(|r| self.rules.get_mut(&r))
                    && *n > 0
                {
                    *n -= 1;
                    self.rules_held -= 1;
                }
                None
            }
            (_, "Notify") => {
                if self.notified.0.elapsed() >= Duration::from_secs(60) {
                    self.notified = (Instant::now(), 0);
                }
                if self.notified.1 >= NOTIFY_PER_MINUTE {
                    return Some(format!("Guard's bus proxy passes at most {NOTIFY_PER_MINUTE} notifications a minute for each connection"));
                }
                self.notified.1 += 1;
                None
            }
            _ => None,
        }
    }
    fn write_bus(&mut self, m: &Message) -> Result<(), Ended> {
        self.bus.write_all(&m.encode()).map_err(|e| self.sh.or_bus(Ended::Bus(format!("the bus could not be written to: {e}"))))
    }

    fn to_client(&self, m: &Message) -> Result<(), Ended> {
        self.sh.to_client(m).map_err(|e| self.sh.or_bus(Ended::ClientCut(format!("the client could not be written to: {e}"))))
    }

    /// An error to the call `m`, made by the proxy, as the bus makes its own.
    fn error(&mut self, m: &Message, name: &str, text: &str) -> Result<(), Ended> {
        let me = lock(&self.sh.own_name).clone();
        let e = Message::error(self.local.next(), m.serial, name, text, me.as_deref(), filter::BUS);
        self.to_client(&e)
    }

    /// The client's call passed on under a serial of the proxy's own, with
    /// no leave to ask the developer for a password, nor to have the bus
    /// start a service to take it, which would run outside every session.
    fn forward(&mut self, mut m: Message, hello: bool, owner_of: Option<&'static str>, notify: bool) -> Result<(), Ended> {
        m.flags = (m.flags & !ALLOW_INTERACTIVE_AUTHORIZATION) | NO_AUTO_START;
        m.fields.sender = None;
        let up = self.serials.next();
        // Only a call waits for a reply; a signal let through in observe
        // mode has none.
        if m.kind == Kind::MethodCall && m.flags & NO_REPLY_EXPECTED == 0 {
            let full = {
                let mut p = lock(&self.sh.pending);
                let full = p.clients >= self.settings.max_pending;
                if !full {
                    p.by_serial.insert(up, Origin::Client { serial: m.serial, hello, owner_of, notify });
                    p.clients += 1;
                }
                full
            };
            if full {
                let text = format!("Guard's bus proxy holds at most {} calls waiting for their reply", self.settings.max_pending);
                return self.error(&m, LIMITS_EXCEEDED, &text);
            }
        }
        m.serial = up;
        self.write_bus(&m)
    }

    /// After the client's Hello: for each tracked name, a rule that has the
    /// bus tell of its owner's changes, and a question of who owns it now.
    fn follow_names(&mut self) -> Result<(), Ended> {
        for name in filter::TRACKED {
            let mut rule = own_call(self.serials.next(), filter::BUS, filter::BUS_PATH, filter::BUS, "AddMatch", &[Value::Str(filter::owner_rule(name))]);
            rule.flags |= NO_REPLY_EXPECTED;
            self.write_bus(&rule)?;
            let up = self.serials.next();
            lock(&self.sh.pending).by_serial.insert(up, Origin::Owner(name));
            self.write_bus(&own_call(up, filter::BUS, filter::BUS_PATH, filter::BUS, "GetNameOwner", &[Value::Str(name.to_owned())]))?;
        }
        Ok(())
    }

    /// The lookup attributes of the item at `path`, asked of `destination`,
    /// the service the client's call goes to, on the client's own
    /// connection to the bus. An item the service cannot say the attributes
    /// of, as one not there or locked, has none, which no tool owns, so it
    /// is refused in the same words as an item that is another's.
    fn attributes(&mut self, destination: &str, path: &str) -> Result<Attributes, Ended> {
        let (tx, rx) = mpsc::sync_channel(1);
        let up = self.serials.next();
        lock(&self.sh.pending).by_serial.insert(up, Origin::Lookup(tx));
        let ask = own_call(up, destination, path, filter::PROPERTIES, "Get", &[Value::Str(filter::SECRET_ITEM.into()), Value::Str("Attributes".into())]);
        self.write_bus(&ask)?;
        let Ok(reply) = rx.recv_timeout(self.settings.lookup_wait) else {
            lock(&self.sh.pending).take(up);
            return Ok(Vec::new());
        };
        let Some(Value::Variant(_, inner)) = reply.args().ok().filter(|_| reply.kind == Kind::MethodReturn).and_then(|a| a.into_iter().next()) else {
            return Ok(Vec::new());
        };
        let Value::Array(_, entries) = *inner else {
            return Ok(Vec::new());
        };
        let mut attrs = Vec::with_capacity(entries.len());
        for e in entries {
            match e {
                Value::Dict(k, v) => match (*k, *v) {
                    (Value::Str(k), Value::Str(v)) => attrs.push((k, v)),
                    _ => return Ok(Vec::new()),
                },
                _ => return Ok(Vec::new()),
            }
        }
        if attrs.len() > crate::bus_wire::MAX_ATTRIBUTES || attrs.iter().any(|(k, v)| k.is_empty() || k.len() > crate::bus_wire::MAX_TEXT || v.len() > crate::bus_wire::MAX_TEXT) {
            return Ok(Vec::new());
        }
        Ok(attrs)
    }

    /// A refusal, told first. In observe mode guardd-linux has it let
    /// through, once it is told; one not told is refused all the same, answered
    /// AccessDenied in Guard's words when the call wants a reply.
    fn refused(&mut self, m: Message, r: &Refusal, answer: bool) -> Result<(), Ended> {
        let observed = self.told.allow() && self.judge.told(r);
        if observed {
            self.forward(m, false, None, false)
        } else if answer {
            self.error(&m, filter::ACCESS_DENIED, &filter::refusal_text(r))
        } else {
            Ok(())
        }
    }

    /// Whether the bus says `name` is owned now, asked on the client's own
    /// connection to it, as an item's attributes are; one not answered in
    /// time counts as not owned, so the call is refused.
    fn owned_now(&mut self, name: &str) -> Result<bool, Ended> {
        let (tx, rx) = mpsc::sync_channel(1);
        let up = self.serials.next();
        lock(&self.sh.pending).by_serial.insert(up, Origin::Lookup(tx));
        self.write_bus(&own_call(up, filter::BUS, filter::BUS_PATH, filter::BUS, "GetNameOwner", &[Value::Str(name.to_owned())]))?;
        let Ok(reply) = rx.recv_timeout(self.settings.lookup_wait) else {
            lock(&self.sh.pending).take(up);
            return Ok(false);
        };
        Ok(owner_in(&reply).is_some_and(|o| !o.is_empty()))
    }

    /// guardd-linux's answer, Ok, or Err with the client's words.
    fn ask(&self, sets: Option<Vec<Attributes>>) -> Result<(), String> {
        match self.judge.secret(sets) {
            Ok(Answer::Allowed { .. }) => Ok(()),
            Ok(Answer::Refused { why }) => Err(why),
            Ok(Answer::Told | Answer::Observed) => Err(format!("Guard refused this call from a session (R-018): guardd-linux did not answer the question. {}", control::hooks::UNDECIDED)),
            Err(e) => Err(format!(
                "Guard refused this call from a session (R-018): {e}; until guardd-linux answers, no session reaches the Secret Service. {}",
                control::hooks::UNDECIDED
            )),
        }
    }

    /// Whether guardd-linux lets the client make the Secret Service call
    /// to `destination`: Ok, or Err with the client's words. For items,
    /// guardd-linux is asked first whether the client may use the service
    /// at all, so nothing is looked up for a client it refuses.
    fn secret(&mut self, destination: &str, check: SecretCheck) -> Result<Result<(), String>, Ended> {
        let sets = match check {
            SecretCheck::Any => None,
            SecretCheck::Query(a) => Some(vec![a]),
            SecretCheck::Items(paths) => {
                if let Err(why) = self.ask(None) {
                    return Ok(Err(why));
                }
                let mut sets = Vec::with_capacity(paths.len());
                for p in paths {
                    sets.push(self.attributes(destination, &p)?);
                }
                Some(sets)
            }
        };
        Ok(self.ask(sets))
    }
}

/// The client's end, read to two bounds: while no message
/// is begun, the connection may go `idle` with no message either way, the
/// bus's to the client counted from `sh`; once one is begun, it must be
/// whole within `message_wait`.
struct Paced<'a> {
    s: UnixStream,
    sh: &'a Shared,
    idle: Duration,
    message_wait: Duration,
    /// When the message begun must be whole by, once one is.
    whole_by: Option<Instant>,
}

impl Paced<'_> {
    /// A new message is next.
    fn next_message(&mut self) {
        self.whole_by = None;
    }
}

impl Read for Paced<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let now = Instant::now();
            let (until, why) = match self.whole_by {
                Some(t) => (t, format!("a message was not whole within {} s", self.message_wait.as_secs_f32())),
                None => (*lock(&self.sh.last) + self.idle, format!("no message went either way for {} s", self.idle.as_secs_f32())),
            };
            let left = until.saturating_duration_since(now);
            if left.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, why));
            }
            self.s.set_read_timeout(Some(left))?;
            match self.s.read(buf) {
                Ok(n) => {
                    if n > 0 && self.whole_by.is_none() {
                        self.whole_by = Some(Instant::now() + self.message_wait);
                        *lock(&self.sh.last) = Instant::now();
                    }
                    return Ok(n);
                }
                // The wait ran out: idle, unless the bus wrote to the
                // client meanwhile, which the next turn sees.
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
                Err(e) => return Err(e),
            }
        }
    }
}

/// The client's side: each message read whole, judged, and passed on,
/// answered or refused, in order.
fn from_client(client: UnixStream, leftover: Vec<u8>, bus: UnixStream, sh: &Shared, judge: &dyn Judge, settings: Settings) -> Ended {
    let paced = Paced { s: client, sh, idle: settings.idle, message_wait: settings.message_wait, whole_by: None };
    let mut reader = io::Cursor::new(leftover).chain(paced);
    let mut side = ClientSide {
        bus,
        sh,
        judge,
        settings,
        serials: Serials(0),
        local: Serials(0),
        told: Told { since: Instant::now(), count: 0, cap: settings.told_per_second },
        rules: HashMap::new(),
        rules_held: 0,
        notified: (Instant::now(), 0),
    };
    let mut said_hello = false;
    loop {
        reader.get_mut().1.next_message();
        let bytes = match read_frame(&mut reader) {
            Ok(Some(b)) => b,
            Ok(None) => return sh.or_bus(Ended::Client),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => return Ended::Violation(e.to_string()),
            Err(e) => return sh.or_bus(Ended::ClientCut(e.to_string())),
        };
        let m = match Message::parse(&bytes) {
            Ok(m) => m,
            Err(e) => return Ended::Violation(e.0),
        };
        let mut m = m;
        let mut verdict = filter::judge_call(&m, &lock(&sh.owners), said_hello);
        // A notification in its narrow form, judged against the ones this
        // client posted: refused, passed as it is, or passed with the body the
        // filter rebuilt, whose id is then kept.
        let mut posts = false;
        if verdict == Verdict::Notification {
            let judged = filter::notification(&m, &lock(&sh.posted).ids, &judge.program());
            match judged {
                Err(r) => verdict = Verdict::Refuse(r),
                Ok(Some(args)) => {
                    m.body = super::message::encode(m.endian, &args);
                    posts = true;
                }
                Ok(None) => {}
            }
        }
        let answer = m.kind == Kind::MethodCall && m.flags & NO_REPLY_EXPECTED == 0;
        let past = if matches!(verdict, Verdict::Forward { .. } | Verdict::Notification) { side.past_bounds(&m) } else { None };
        let done = match verdict {
            Verdict::Forward { .. } | Verdict::Notification if past.is_some() => {
                if answer { side.error(&m, LIMITS_EXCEEDED, &past.unwrap_or_default()) } else { Ok(()) }
            }
            Verdict::Notification => side.forward(m, false, None, posts),
            Verdict::Forward { hello, owner_of } => {
                let first = hello && !said_hello;
                side.forward(m, hello, owner_of, false).and_then(|()| {
                    if first {
                        said_hello = true;
                        side.follow_names()
                    } else {
                        Ok(())
                    }
                })
            }
            Verdict::Refuse(r) => side.refused(m, &r, answer),
            // Answered as the bus answers for a name already owned, never
            // passed on, once the bus says it is owned now; else refused.
            Verdict::Running { name, refusal } => match side.owned_now(name) {
                Ok(true) if answer => {
                    let me = lock(&sh.own_name).clone();
                    let running = Message::method_return(side.local.next(), m.serial, &[Value::U32(START_REPLY_ALREADY_RUNNING)], me.as_deref(), filter::BUS);
                    side.to_client(&running)
                }
                Ok(true) => Ok(()),
                Ok(false) => side.refused(m, &refusal, answer),
                Err(e) => Err(e),
            },
            Verdict::Reply(Local::Done) if answer => {
                let me = lock(&sh.own_name).clone();
                let done = Message::method_return(side.local.next(), m.serial, &[], me.as_deref(), filter::BUS);
                side.to_client(&done)
            }
            Verdict::Reply(Local::Error { name, text }) if answer => side.error(&m, name, &text),
            Verdict::Reply(_) | Verdict::Drop => Ok(()),
            Verdict::Secret(check) => match side.secret(&m.fields.destination.clone().unwrap_or_default(), check) {
                Ok(Ok(())) => side.forward(m, false, None, false),
                Ok(Err(why)) if answer => side.error(&m, filter::ACCESS_DENIED, &why),
                Ok(Err(_)) => Ok(()),
                Err(e) => Err(e),
            },
            Verdict::Close(why) => return Ended::Violation(why),
        };
        if let Err(e) = done {
            return e;
        }
    }
}

// ---- end of implementation ----

#[cfg(test)]
mod tests {
    use super::super::filter::{BUS, BUS_PATH, NOTIFICATIONS, NOTIFICATIONS_PATH, PROPERTIES, SECRET_ITEM, SECRET_SERVICE, SECRETS, SECRETS_PATH};
    use super::super::message::{self as msg, Endian, Kind, NO_REPLY_EXPECTED, Type, Value, read_frame};
    use super::*;
    use crate::bus_wire::Refused;
    use std::time::Instant;

    fn s(v: &str) -> Value {
        Value::Str(v.into())
    }

    /// The stand-in for guardd-linux: its answer to every Secret Service
    /// ask, and what it was asked and told.
    #[derive(Default)]
    struct Daemon {
        answer: Mutex<Option<Result<Answer, String>>>,
        /// The answer to an ask naming sets, where it differs.
        for_sets: Mutex<Option<Result<Answer, String>>>,
        asked: Mutex<Vec<Option<Vec<Attributes>>>>,
        told: Mutex<Vec<Refusal>>,
        /// Whether it is in observe mode, and lets each refusal told
        /// through.
        observe: Mutex<bool>,
        /// The name of the client's program.
        program: Mutex<String>,
    }

    impl Judge for Daemon {
        fn program(&self) -> String {
            self.program.lock().unwrap().clone()
        }
        fn secret(&self, sets: Option<Vec<Attributes>>) -> Result<Answer, String> {
            let named = sets.is_some();
            self.asked.lock().unwrap().push(sets);
            let differs = if named { self.for_sets.lock().unwrap().clone() } else { None };
            differs.or_else(|| self.answer.lock().unwrap().clone()).unwrap_or(Ok(Answer::Refused { why: "not a bound consumer".into() }))
        }
        fn told(&self, r: &Refusal) -> bool {
            self.told.lock().unwrap().push(r.clone());
            *self.observe.lock().unwrap()
        }
    }

    /// The stand-in bus: answers Hello with `:1.40`, AddMatch, GetNameOwner
    /// from its owners, a Secret item's Attributes, and any other call with
    /// an empty reply; keeps every message it was sent; and sends on what a
    /// test gives it to send.
    struct Bus {
        seen: Arc<Mutex<Vec<Message>>>,
        send: mpsc::Sender<Message>,
        ended: mpsc::Receiver<()>,
    }

    fn reply_to(m: &Message, serial: u32, args: &[Value]) -> Message {
        let mut r = Message::method_return(serial, m.serial, args, Some(":1.40"), m.fields.destination.as_deref().unwrap_or(BUS));
        r.flags = 0;
        r
    }

    fn start_bus(stream: UnixStream, owners: Vec<(&'static str, &'static str)>, attributes: Vec<(&'static str, Attributes)>) -> Bus {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (send, to_send) = mpsc::channel::<Message>();
        let (done, ended) = mpsc::channel();
        let mut w = stream.try_clone().unwrap();
        let writer = Arc::new(Mutex::new(stream.try_clone().unwrap()));
        let out = Arc::clone(&writer);
        std::thread::spawn(move || {
            for m in to_send {
                if out.lock().unwrap().write_all(&m.encode()).is_err() {
                    break;
                }
            }
        });
        let kept = Arc::clone(&seen);
        std::thread::spawn(move || {
            let mut r = stream;
            let mut serial = 100;
            while let Ok(Some(bytes)) = read_frame(&mut r) {
                let m = Message::parse(&bytes).expect("the proxy writes only messages");
                kept.lock().unwrap().push(m.clone());
                if m.kind != Kind::MethodCall || m.flags & NO_REPLY_EXPECTED != 0 {
                    continue;
                }
                serial += 1;
                let member = m.fields.member.clone().unwrap_or_default();
                let answer = match member.as_str() {
                    "Hello" => reply_to(&m, serial, &[s(":1.40")]),
                    // A notification's id, which this stand-in numbers by
                    // its own serial.
                    "Notify" => reply_to(&m, serial, &[Value::U32(serial)]),
                    "GetNameOwner" => {
                        let asked = match m.args().unwrap().first() {
                            Some(Value::Str(n)) => n.clone(),
                            _ => String::new(),
                        };
                        match owners.iter().find(|(n, _)| *n == asked) {
                            Some((_, o)) => reply_to(&m, serial, &[s(o)]),
                            None => Message::error(serial, m.serial, "org.freedesktop.DBus.Error.NameHasNoOwner", "none", Some(":1.40"), BUS),
                        }
                    }
                    "Get" if m.fields.interface.as_deref() == Some(PROPERTIES) => {
                        let path = m.fields.path.clone().unwrap_or_default();
                        match attributes.iter().find(|(p, _)| *p == path) {
                            Some((_, a)) => {
                                let entries = a.iter().map(|(k, v)| Value::Dict(Box::new(s(k)), Box::new(s(v)))).collect();
                                let dict = Value::Array(Type::Dict(Box::new(Type::Str), Box::new(Type::Str)), entries);
                                reply_to(&m, serial, &[Value::Variant(dict.type_of(), Box::new(dict))])
                            }
                            None => Message::error(serial, m.serial, "org.freedesktop.Secret.Error.NoSuchObject", "none", Some(":1.40"), ":1.12"),
                        }
                    }
                    _ => reply_to(&m, serial, &[]),
                };
                if writer.lock().unwrap().write_all(&answer.encode()).is_err() {
                    break;
                }
            }
            let _ = w.flush();
            let _ = done.send(());
        });
        Bus { seen, send, ended }
    }

    struct Rig {
        client: UnixStream,
        bus: Bus,
        daemon: Arc<Daemon>,
        relayed: std::thread::JoinHandle<Ended>,
    }

    fn rig_with(owners: Vec<(&'static str, &'static str)>, attributes: Vec<(&'static str, Attributes)>, settings: Settings, answer: Option<Result<Answer, String>>) -> Rig {
        let (client, proxy_client) = UnixStream::pair().unwrap();
        let (proxy_bus, bus_end) = UnixStream::pair().unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let bus = start_bus(bus_end, owners, attributes);
        let daemon = Arc::new(Daemon::default());
        *daemon.answer.lock().unwrap() = answer;
        let judge: Arc<dyn Judge> = Arc::clone(&daemon) as Arc<dyn Judge>;
        let relayed = std::thread::spawn(move || relay(proxy_client, proxy_bus, Vec::new(), judge, settings));
        Rig { client, bus, daemon, relayed }
    }

    fn rig() -> Rig {
        rig_with(vec![(NOTIFICATIONS, ":1.9"), (SECRETS, ":1.12"), ("org.freedesktop.systemd1", ":1.3")], vec![], SETTINGS, None)
    }

    fn send(c: &mut UnixStream, m: &Message) {
        c.write_all(&m.encode()).unwrap();
    }

    fn next(c: &mut UnixStream) -> Message {
        Message::parse(&read_frame(c).unwrap().expect("a message")).unwrap()
    }

    /// The client's next message, skipping the bus's signals.
    fn next_reply(c: &mut UnixStream) -> Message {
        loop {
            let m = next(c);
            if m.kind != Kind::Signal {
                return m;
            }
        }
    }

    fn call_n(serial: u32, dest: &str, path: &str, iface: &str, member: &str, args: &[Value]) -> Message {
        Message::call(serial, dest, path, iface, member, args)
    }

    /// What the bus has seen once a client has said Hello and asked one
    /// question after it: Hello, a rule and a question for each tracked
    /// name, and the client's question.
    const START: usize = 2 + 2 * filter::TRACKED.len();

    /// Hello, and then a question whose answer comes after the answers to
    /// the proxy's own questions, so that the owners it learnt are in place.
    fn hello(c: &mut UnixStream) -> Message {
        send(c, &call_n(1, BUS, BUS_PATH, BUS, "Hello", &[]));
        let reply = next_reply(c);
        send(c, &call_n(2, BUS, BUS_PATH, BUS, "NameHasOwner", &[s(NOTIFICATIONS)]));
        assert_eq!(next_reply(c).fields.reply_serial, Some(2));
        reply
    }

    /// Wait until the stand-in bus has seen `n` messages.
    fn seen_at_least(b: &Bus, n: usize) -> Vec<Message> {
        let t = Instant::now();
        loop {
            let v = b.seen.lock().unwrap().clone();
            if v.len() >= n || t.elapsed() > Duration::from_secs(5) {
                return v;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn members(v: &[Message]) -> Vec<String> {
        v.iter().map(|m| m.fields.member.clone().unwrap_or_default()).collect()
    }

    #[test]
    fn hello_gives_the_client_its_name_and_the_proxy_follows_the_names_it_tracks() {
        let mut r = rig();
        let reply = hello(&mut r.client);
        assert_eq!((reply.kind, reply.fields.reply_serial), (Kind::MethodReturn, Some(1)));
        assert_eq!(reply.args().unwrap(), vec![s(":1.40")]);
        let seen = seen_at_least(&r.bus, START);
        assert_eq!(members(&seen)[0], "Hello");
        // A rule and a question for each tracked name, the rules wanting no
        // reply, none of it answered to the client.
        for name in filter::TRACKED {
            let rule = filter::owner_rule(name);
            assert!(seen.iter().any(|m| m.fields.member.as_deref() == Some("AddMatch") && m.flags & NO_REPLY_EXPECTED != 0 && m.args().unwrap() == vec![s(&rule)]), "{name}");
            assert!(seen.iter().any(|m| m.fields.member.as_deref() == Some("GetNameOwner") && m.args().unwrap() == vec![s(name)]), "{name}");
        }
        let serials: std::collections::HashSet<u32> = seen.iter().map(|m| m.serial).collect();
        assert_eq!(serials.len(), seen.len(), "every message to the bus has a serial of its own");
        // The owners were learnt: a call to the notification service's
        // unique name goes through.
        send(&mut r.client, &call_n(3, ":1.9", NOTIFICATIONS_PATH, NOTIFICATIONS, "GetCapabilities", &[]));
        let reply = next_reply(&mut r.client);
        assert_eq!((reply.kind, reply.fields.reply_serial), (Kind::MethodReturn, Some(3)));
        drop(r.client);
        assert_eq!(r.relayed.join().unwrap(), Ended::Client);
        r.bus.ended.recv_timeout(Duration::from_secs(5)).expect("the bus connection ends with the client's");
    }

    /// The client's own serials, big-endian and out of order, never reach
    /// the bus; each reply comes back under the serial the client gave, in
    /// the client's byte order as the bus left it.
    #[test]
    fn serials_are_the_proxys_toward_the_bus_and_replies_return_under_the_clients_own() {
        let mut r = rig();
        hello(&mut r.client);
        let base = seen_at_least(&r.bus, START).len();
        let mut a = call_n(1000, NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "GetServerInformation", &[]);
        a.endian = Endian::Big;
        a.body = msg::encode(Endian::Big, &[]);
        let b = call_n(7, BUS, BUS_PATH, BUS, "AddMatch", &[s("type='signal',arg0='x'")]);
        send(&mut r.client, &a);
        send(&mut r.client, &b);
        let mut got = vec![next_reply(&mut r.client).fields.reply_serial, next_reply(&mut r.client).fields.reply_serial];
        got.sort();
        assert_eq!(got, vec![Some(7), Some(1000)]);
        let seen = seen_at_least(&r.bus, base + 2);
        let forwarded: Vec<&Message> = seen[base..].iter().collect();
        assert_eq!(forwarded.len(), 2);
        assert!(forwarded.iter().all(|m| m.serial != 1000 && m.serial != 7), "{:?}", forwarded.iter().map(|m| m.serial).collect::<Vec<_>>());
        assert_eq!(forwarded[0].endian, Endian::Big, "passed on in its own byte order");
        assert_eq!(forwarded[1].args().unwrap(), vec![s("type='signal',arg0='x'")]);
    }

    /// GLib's proxy for a well-known name asks the bus to start it as it is
    /// made, `StartServiceByName`, and gives up on any error but
    /// ServiceUnknown (GLib 2.80.0's `gio/gdbusproxy.c`; seen in
    /// an Ubuntu VM: a session's notify-send said "Error calling
    /// StartServiceByName for org.freedesktop.Notifications"). For an allowed
    /// name the bus says is owned now, the proxy answers as the bus answers for
    /// one already running, and passes nothing on, so nothing is ever started;
    /// for one with no owner, and any other name, it refuses and tells.
    #[test]
    fn starting_an_allowed_service_already_running_is_answered_so_and_never_passed_on() {
        let mut r = rig_with(vec![(NOTIFICATIONS, ":1.9")], vec![], SETTINGS, None);
        hello(&mut r.client);
        let base = seen_at_least(&r.bus, START).len();
        send(&mut r.client, &call_n(5, BUS, BUS_PATH, BUS, "StartServiceByName", &[s(NOTIFICATIONS), Value::U32(0)]));
        let reply = next_reply(&mut r.client);
        assert_eq!((reply.kind, reply.fields.reply_serial, reply.fields.sender.as_deref()), (Kind::MethodReturn, Some(5), Some(BUS)));
        assert_eq!(reply.args().unwrap(), vec![Value::U32(2)], "DBUS_START_REPLY_ALREADY_RUNNING");
        for (serial, name) in [(6, SECRETS), (7, "org.freedesktop.systemd1")] {
            send(&mut r.client, &call_n(serial, BUS, BUS_PATH, BUS, "StartServiceByName", &[s(name), Value::U32(0)]));
            let e = next_reply(&mut r.client);
            assert_eq!((e.kind, e.fields.reply_serial, e.fields.error_name.as_deref()), (Kind::Error, Some(serial), Some(filter::ACCESS_DENIED)), "{name}");
        }
        // The bus was asked who owns each allowed name, and never to start
        // anything.
        let seen = seen_at_least(&r.bus, base + 2);
        assert!(!seen.iter().any(|m| m.fields.member.as_deref() == Some("StartServiceByName")), "{:?}", members(&seen));
        let asked: Vec<Vec<Value>> = seen[base..].iter().filter(|m| m.fields.member.as_deref() == Some("GetNameOwner")).map(|m| m.args().unwrap()).collect();
        assert_eq!(asked, vec![vec![s(NOTIFICATIONS)], vec![s(SECRETS)]]);
        let told: Vec<(Refused, String)> = r.daemon.told.lock().unwrap().iter().map(|t| (t.kind, t.name.clone())).collect();
        assert_eq!(told, vec![(Refused::Start, SECRETS.to_owned()), (Refused::Start, "org.freedesktop.systemd1".to_owned())]);
    }

    /// A call refused never reaches the bus: answered AccessDenied in
    /// Guard's words, and told; with no reply expected, told alone.
    #[test]
    fn a_refused_call_never_reaches_the_bus_and_is_answered_and_told() {
        let mut r = rig();
        hello(&mut r.client);
        let base = seen_at_least(&r.bus, START).len();
        let start = call_n(9, "org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "StartTransientUnit", &[s("x.service")]);
        send(&mut r.client, &start);
        let e = next_reply(&mut r.client);
        assert_eq!((e.kind, e.fields.reply_serial, e.fields.error_name.as_deref()), (Kind::Error, Some(9), Some(filter::ACCESS_DENIED)));
        assert_eq!(e.fields.sender.as_deref(), Some(BUS));
        let Value::Str(text) = &e.args().unwrap()[0] else { panic!() };
        assert!(text.contains("Guard") && text.contains("R-017") && text.ends_with(control::hooks::STOP), "{text}");
        let mut quiet = call_n(10, ":1.3", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "StartUnit", &[s("x.service"), s("fail")]);
        quiet.flags |= NO_REPLY_EXPECTED;
        send(&mut r.client, &quiet);
        // Then an allowed call: its reply is the next the client sees.
        send(&mut r.client, &call_n(11, NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "GetCapabilities", &[]));
        assert_eq!(next_reply(&mut r.client).fields.reply_serial, Some(11));
        let seen = seen_at_least(&r.bus, base + 1);
        assert_eq!(members(&seen[base..]), vec!["GetCapabilities"], "neither refused call reached the bus");
        let told = r.daemon.told.lock().unwrap().clone();
        assert_eq!(told.len(), 2);
        assert!(told.iter().all(|t| t.kind == Refused::Call && t.name == "org.freedesktop.systemd1"), "{told:?}");
        assert_eq!(told[0].member, "StartTransientUnit");
    }

    /// Only the signals the client may see reach it; a call to it from
    /// another peer never does.
    #[test]
    fn only_the_signals_the_client_may_see_reach_it() {
        let mut r = rig();
        hello(&mut r.client);
        seen_at_least(&r.bus, START);
        let sig = |sender: &str, path: &str, iface: &str, member: &str, args: &[Value]| {
            let mut m = msg::testing::signal(None, path, iface, member, args);
            m.fields.sender = Some(sender.into());
            m.serial = 500;
            m
        };
        let mut call_in = call_n(501, ":1.40", "/x", "org.example.I", "Ping", &[]);
        call_in.fields.sender = Some(":1.55".into());
        let gives = [
            (sig(BUS, BUS_PATH, BUS, "NameOwnerChanged", &[s("org.freedesktop.systemd1"), s(":1.3"), s(":1.4")]), false),
            (sig(":1.3", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "UnitNew", &[s("a"), Value::Path("/b".into())]), false),
            (call_in, false),
            // About a notification this client did not post.
            (sig(":1.9", NOTIFICATIONS_PATH, NOTIFICATIONS, "ActionInvoked", &[Value::U32(1), s("default")]), false),
            (sig(BUS, BUS_PATH, BUS, "NameOwnerChanged", &[s(NOTIFICATIONS), s(":1.9"), s(":1.10")]), true),
            (sig(":1.10", NOTIFICATIONS_PATH, NOTIFICATIONS, "NotificationClosed", &[Value::U32(1), Value::U32(2)]), false),
            (sig(":1.9", NOTIFICATIONS_PATH, NOTIFICATIONS, "ActionInvoked", &[Value::U32(1), s("late")]), false),
        ];
        let want: Vec<String> = gives.iter().filter(|(_, pass)| *pass).map(|(m, _)| m.fields.member.clone().unwrap()).collect();
        for (m, _) in gives {
            r.bus.send.send(m).unwrap();
        }
        // A marker the client may see, last.
        r.bus.send.send(sig(BUS, BUS_PATH, BUS, "NameAcquired", &[s(":1.40")])).unwrap();
        let mut got = Vec::new();
        loop {
            let m = next(&mut r.client);
            let member = m.fields.member.clone().unwrap_or_default();
            if member == "NameAcquired" {
                break;
            }
            got.push(member);
        }
        assert_eq!(got, want, "after the owner changed, the old owner's signals no longer pass");
        // And the new owner is the one a call by unique name reaches.
        send(&mut r.client, &call_n(3, ":1.10", NOTIFICATIONS_PATH, NOTIFICATIONS, "GetCapabilities", &[]));
        assert_eq!(next_reply(&mut r.client).kind, Kind::MethodReturn);
        send(&mut r.client, &call_n(4, ":1.9", NOTIFICATIONS_PATH, NOTIFICATIONS, "GetCapabilities", &[]));
        assert_eq!(next_reply(&mut r.client).fields.error_name.as_deref(), Some(filter::ACCESS_DENIED));
    }

    fn get_secrets(serial: u32, item: &str) -> Message {
        let items = Value::Array(Type::Path, vec![Value::Path(item.into())]);
        call_n(serial, SECRETS, SECRETS_PATH, SECRET_SERVICE, "GetSecrets", &[items, Value::Path("/org/freedesktop/secrets/session/s1".into())])
    }

    /// The Secret Service: guardd-linux asked first whether the client may
    /// use it at all, so a client it refuses has nothing looked up on its
    /// behalf; then each item's attributes looked up on the client's own
    /// connection to the bus, at the call's own destination, guardd-linux
    /// asked with them, and the call passed only once it says so.
    #[test]
    fn the_secret_service_is_reached_only_once_guardd_linux_says_so() {
        let item = "/org/freedesktop/secrets/collection/login/7";
        let attrs: Attributes = vec![("service".into(), "gh:github.com".into()), ("username".into(), "dev".into())];
        let allowed = || Some(Ok(Answer::Allowed { consumer: "gh".into() }));
        // Refused, or no answer: nothing looked up, the call never passed.
        for answer in [None, Some(Err("guardd-linux is stopping".to_owned()))] {
            let mut r = rig_with(vec![(SECRETS, ":1.12")], vec![(item, attrs.clone())], SETTINGS, answer.clone());
            hello(&mut r.client);
            let base = seen_at_least(&r.bus, START).len();
            send(&mut r.client, &get_secrets(20, item));
            let reply = next_reply(&mut r.client);
            assert_eq!((reply.fields.reply_serial, reply.fields.error_name.as_deref()), (Some(20), Some(filter::ACCESS_DENIED)), "{answer:?}");
            if answer.is_some() {
                let said = format!("{:?}", reply.args().unwrap());
                assert!(said.contains(control::hooks::UNDECIDED) && !said.contains("deliberate"), "a fault is not said to be meant: {said}");
            }
            assert_eq!(r.daemon.asked.lock().unwrap().clone(), vec![None], "{answer:?}");
            std::thread::sleep(Duration::from_millis(50));
            assert_eq!(r.bus.seen.lock().unwrap().len(), base, "neither a lookup nor GetSecrets reached the bus: {answer:?}");
        }
        // Allowed, by its well-known name and by its owner's unique name:
        // looked up at the destination the call names, then passed.
        for dest in [SECRETS, ":1.12"] {
            let mut r = rig_with(vec![(SECRETS, ":1.12")], vec![(item, attrs.clone())], SETTINGS, allowed());
            hello(&mut r.client);
            let base = seen_at_least(&r.bus, START).len();
            let mut get = get_secrets(20, item);
            get.fields.destination = Some(dest.into());
            send(&mut r.client, &get);
            assert_eq!(next_reply(&mut r.client).kind, Kind::MethodReturn, "{dest}");
            let seen = seen_at_least(&r.bus, base + 2);
            let looked = &seen[base];
            assert_eq!((looked.fields.member.as_deref(), looked.fields.path.as_deref(), looked.fields.destination.as_deref()), (Some("Get"), Some(item), Some(dest)));
            assert_eq!(looked.args().unwrap(), vec![s(SECRET_ITEM), s("Attributes")]);
            assert_eq!(members(&seen[base + 1..]), vec!["GetSecrets"]);
            assert_eq!(r.daemon.asked.lock().unwrap().clone(), vec![None, Some(vec![attrs.clone()])]);
        }
        // Allowed at all but not for the items: refused in guardd-linux's
        // words, the same whether the item is there or not, since an item
        // the service cannot look up is asked about as one with no
        // attributes, which no tool owns.
        let mut words = Vec::new();
        for there in [vec![(item, attrs.clone())], vec![]] {
            let mut r = rig_with(vec![(SECRETS, ":1.12")], there.clone(), SETTINGS, allowed());
            *r.daemon.for_sets.lock().unwrap() = Some(Ok(Answer::Refused { why: "not this tool's items".into() }));
            hello(&mut r.client);
            send(&mut r.client, &get_secrets(21, item));
            let reply = next_reply(&mut r.client);
            assert_eq!(reply.fields.error_name.as_deref(), Some(filter::ACCESS_DENIED));
            words.push(reply.args().unwrap());
            let want = if there.is_empty() { vec![] } else { attrs.clone() };
            assert_eq!(r.daemon.asked.lock().unwrap().clone(), vec![None, Some(vec![want])]);
        }
        assert_eq!(words[0], words[1], "the same words whether the item is there or not");
        // Opening a session asks about the service alone.
        let mut r = rig_with(vec![(SECRETS, ":1.12")], vec![], SETTINGS, allowed());
        hello(&mut r.client);
        send(&mut r.client, &call_n(22, SECRETS, SECRETS_PATH, SECRET_SERVICE, "OpenSession", &[s("plain"), Value::Variant(Type::Str, Box::new(s("")))]));
        assert_eq!(next_reply(&mut r.client).kind, Kind::MethodReturn);
        assert_eq!(r.daemon.asked.lock().unwrap().clone(), vec![None]);
    }

    /// No call the proxy sends the bus may have the bus start a service to
    /// take it: not the client's, which asked for none, nor the proxy's own
    /// questions and lookups.
    #[test]
    fn no_call_the_proxy_sends_may_start_a_service() {
        let item = "/org/freedesktop/secrets/collection/login/7";
        let attrs: Attributes = vec![("service".into(), "gh:github.com".into())];
        let mut r = rig_with(vec![(NOTIFICATIONS, ":1.9"), (SECRETS, ":1.12")], vec![(item, attrs)], SETTINGS, Some(Ok(Answer::Allowed { consumer: "gh".into() })));
        hello(&mut r.client);
        let base = seen_at_least(&r.bus, START).len();
        send(&mut r.client, &call_n(3, NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "GetServerInformation", &[]));
        assert_eq!(next_reply(&mut r.client).fields.reply_serial, Some(3));
        send(&mut r.client, &get_secrets(4, item));
        assert_eq!(next_reply(&mut r.client).kind, Kind::MethodReturn);
        let seen = seen_at_least(&r.bus, base + 3);
        assert!(members(&seen).contains(&"Get".to_owned()) && members(&seen).contains(&"GetSecrets".to_owned()), "{:?}", members(&seen));
        for m in seen.iter().filter(|m| m.kind == Kind::MethodCall) {
            assert_ne!(m.flags & msg::NO_AUTO_START, 0, "{:?} may start a service", m.fields.member);
        }
    }

    /// So many match rules for a connection, a rule taken
    /// away giving its place back, and so many notifications a minute;
    /// past either, answered LimitsExceeded, never passed on.
    #[test]
    fn match_rules_and_notifications_are_bounded_for_each_connection() {
        let mut r = rig();
        hello(&mut r.client);
        let rule = |i: usize| s(&format!("type='signal',sender='{NOTIFICATIONS}',arg0='{i}'"));
        let mut serial = 10;
        for i in 0..MAX_RULES {
            serial += 1;
            send(&mut r.client, &call_n(serial, BUS, BUS_PATH, BUS, "AddMatch", &[rule(i)]));
            assert_eq!(next_reply(&mut r.client).kind, Kind::MethodReturn, "rule {i}");
        }
        serial += 1;
        send(&mut r.client, &call_n(serial, BUS, BUS_PATH, BUS, "AddMatch", &[rule(999)]));
        assert_eq!(next_reply(&mut r.client).fields.error_name.as_deref(), Some(LIMITS_EXCEEDED), "one past the rules");
        serial += 1;
        send(&mut r.client, &call_n(serial, BUS, BUS_PATH, BUS, "RemoveMatch", &[rule(0)]));
        assert_eq!(next_reply(&mut r.client).kind, Kind::MethodReturn);
        serial += 1;
        send(&mut r.client, &call_n(serial, BUS, BUS_PATH, BUS, "AddMatch", &[rule(999)]));
        assert_eq!(next_reply(&mut r.client).kind, Kind::MethodReturn, "a place given back");
        let hints = Value::Array(Type::Dict(Box::new(Type::Str), Box::new(Type::Variant)), vec![]);
        let notify = [s("app"), Value::U32(0), s(""), s("Summary"), s("Body"), Value::Array(Type::Str, vec![]), hints, Value::I32(-1)];
        for i in 0..NOTIFY_PER_MINUTE {
            serial += 1;
            send(&mut r.client, &call_n(serial, NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "Notify", &notify));
            assert_eq!(next_reply(&mut r.client).kind, Kind::MethodReturn, "notification {i}");
        }
        serial += 1;
        send(&mut r.client, &call_n(serial, NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "Notify", &notify));
        assert_eq!(next_reply(&mut r.client).fields.error_name.as_deref(), Some(LIMITS_EXCEEDED), "one past the notifications");
    }

    /// A notification in Guard's name is refused and told,
    /// never passed on; another passes in its narrow form, its id kept for
    /// the connection, which alone may then close it and hear of it.
    #[test]
    fn notifications_pass_narrowed_and_only_the_poster_closes_or_hears_of_them() {
        let mut r = rig();
        hello(&mut r.client);
        let base = seen_at_least(&r.bus, START).len();
        let hints = |hs: Vec<(&str, Value)>| {
            Value::Array(Type::Dict(Box::new(Type::Str), Box::new(Type::Variant)), hs.into_iter().map(|(k, v)| Value::Dict(Box::new(s(k)), Box::new(Value::Variant(v.type_of(), Box::new(v))))).collect())
        };
        let notify = |app: &str, hs| vec![s(app), Value::U32(0), s("/home/dev/x.png"), s("Summary"), s("Body"), Value::Array(Type::Str, vec![]), hs, Value::I32(-1)];
        *r.daemon.program.lock().unwrap() = "notify-send".to_owned();
        send(&mut r.client, &call_n(5, NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "Notify", &notify("Guard", hints(vec![]))));
        let e = next_reply(&mut r.client);
        assert_eq!((e.fields.reply_serial, e.fields.error_name.as_deref()), (Some(5), Some(filter::ACCESS_DENIED)));
        assert_eq!(r.daemon.told.lock().unwrap().last().map(|t| t.kind), Some(Refused::Notify));
        send(&mut r.client, &call_n(6, NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "Notify", &notify("tool", hints(vec![("urgency", Value::Byte(1)), ("image-path", s("/home/dev/.netrc"))]))));
        let reply = next_reply(&mut r.client);
        let [Value::U32(id)] = reply.args().unwrap()[..] else { panic!("{reply:?}") };
        let seen = seen_at_least(&r.bus, base + 1);
        assert_eq!(members(&seen[base..]), vec!["Notify"], "the one in Guard's name never reached the bus");
        let passed = seen[base].args().unwrap();
        assert_eq!((passed[0].clone(), passed[2].clone()), (s("notify-send"), s("")), "shown under its program's name, not the one it gave");
        assert_eq!(passed[3], s("From a session: Summary"), "marked as a session's");
        assert_eq!(passed[4], s("Body"));
        assert_eq!(passed[6], hints(vec![("urgency", Value::Byte(1))]), "only the hints that open nothing");
        send(&mut r.client, &call_n(7, NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "CloseNotification", &[Value::U32(id + 1000)]));
        assert_eq!(next_reply(&mut r.client).fields.error_name.as_deref(), Some(filter::ACCESS_DENIED), "another's to close");
        send(&mut r.client, &call_n(8, NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "CloseNotification", &[Value::U32(id)]));
        assert_eq!(next_reply(&mut r.client).kind, Kind::MethodReturn, "its own to close");
        let sig = |id: u32, key: &str| {
            let mut m = msg::testing::signal(None, NOTIFICATIONS_PATH, NOTIFICATIONS, "ActionInvoked", &[Value::U32(id), s(key)]);
            m.fields.sender = Some(":1.9".into());
            m
        };
        r.bus.send.send(sig(id + 1000, "another's")).unwrap();
        r.bus.send.send(sig(id, "its own")).unwrap();
        let got = next(&mut r.client);
        assert_eq!(got.args().unwrap(), vec![Value::U32(id), s("its own")], "only of its own");
    }

    /// In observe mode guardd-linux has a refusal told let
    /// through, so the call reaches the bus and its reply the client;
    /// a refusal it is not told of is refused still.
    #[test]
    fn in_observe_mode_a_refusal_told_is_let_through() {
        let mut r = rig();
        *r.daemon.observe.lock().unwrap() = true;
        hello(&mut r.client);
        let base = seen_at_least(&r.bus, START).len();
        send(&mut r.client, &call_n(9, "org.freedesktop.systemd1", "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager", "GetUnit", &[s("dbus.service")]));
        let reply = next_reply(&mut r.client);
        assert_eq!((reply.kind, reply.fields.reply_serial), (Kind::MethodReturn, Some(9)), "the bus's own reply");
        assert_eq!(members(&seen_at_least(&r.bus, base + 1)[base..]), vec!["GetUnit"]);
        assert_eq!(r.daemon.told.lock().unwrap().len(), 1, "told all the same");
    }

    fn ended_within(r: &Rig, wait: Duration) -> bool {
        let t = Instant::now();
        while t.elapsed() < wait {
            if r.relayed.is_finished() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        r.relayed.is_finished()
    }

    /// A connection with no message either way for so long
    /// is closed, but one the bus keeps sending to is not; and a message
    /// once begun must be whole within its wait.
    #[test]
    fn an_idle_connection_and_a_message_left_half_sent_are_closed() {
        let quick = Settings { idle: Duration::from_millis(400), message_wait: Duration::from_millis(300), ..SETTINGS };
        let owners = vec![(NOTIFICATIONS, ":1.9")];
        let mut r = rig_with(owners.clone(), vec![], quick, None);
        hello(&mut r.client);
        assert!(ended_within(&r, Duration::from_millis(1500)), "an idle connection is closed");
        let mut r = rig_with(owners.clone(), vec![], quick, None);
        hello(&mut r.client);
        for _ in 0..10 {
            let mut m = msg::testing::signal(None, BUS_PATH, BUS, "NameOwnerChanged", &[s(NOTIFICATIONS), s(":1.9"), s(":1.9")]);
            m.fields.sender = Some(BUS.into());
            r.bus.send.send(m).unwrap();
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(!r.relayed.is_finished(), "what the bus sends it keeps it open");
        let mut r = rig_with(owners, vec![], Settings { idle: Duration::from_secs(30), ..quick }, None);
        hello(&mut r.client);
        let half = call_n(3, NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "GetCapabilities", &[]).encode();
        r.client.write_all(&half[..half.len() / 2]).unwrap();
        assert!(ended_within(&r, Duration::from_millis(1500)), "a message left half sent is given up at its wait");
    }

    /// A client that ends in the middle of a message, or sends what is not
    /// the protocol, ends its own bus connection with it.
    #[test]
    fn a_client_that_ends_mid_message_or_breaks_the_protocol_ends_its_bus_connection() {
        let mut r = rig();
        hello(&mut r.client);
        let half = call_n(2, NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "GetCapabilities", &[]).encode();
        r.client.write_all(&half[..half.len() / 2]).unwrap();
        drop(r.client);
        assert!(matches!(r.relayed.join().unwrap(), Ended::ClientCut(_)));
        r.bus.ended.recv_timeout(Duration::from_secs(5)).expect("the bus connection ends");
        for bad in [vec![b'x'; 16], {
            let mut huge = half.clone();
            huge[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
            huge
        }] {
            let mut r = rig();
            hello(&mut r.client);
            r.client.write_all(&bad).unwrap();
            assert!(matches!(r.relayed.join().unwrap(), Ended::Violation(_)));
            r.bus.ended.recv_timeout(Duration::from_secs(5)).expect("the bus connection ends");
        }
        // The first message not Hello.
        let mut r = rig();
        send(&mut r.client, &call_n(1, NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "GetCapabilities", &[]));
        assert!(matches!(r.relayed.join().unwrap(), Ended::Violation(_)));
        assert!(r.bus.seen.lock().unwrap().is_empty(), "nothing reached the bus");
    }

    /// The bus's end closes the client's too.
    ///
    /// The bus's side ends the client's connection by shutting it, which the
    /// client sees as the end of its connection at once: that is read first,
    /// before the relay's own end is waited for. On Linux the relay's other
    /// thread, which reads the client, wakes at the same shut and the relay
    /// ends. On macOS, where this test also runs, that thread was seen in
    /// about one run in four hundred, under load, still blocked in its read
    /// long after the bus's thread had ended and shut the connection, past the
    /// read's own time limit too, so the test waited for ever on `join`. The
    /// relay is therefore given two seconds to end by itself and, if it has
    /// not, the client ends its own side of the connection, which wakes that
    /// read as any client's end does. Either way the relay must say the bus
    /// ended first, since the bus's end is what came first.
    #[test]
    fn the_bus_ending_ends_the_client() {
        let (mut client, proxy_client) = UnixStream::pair().unwrap();
        let (proxy_bus, bus_end) = UnixStream::pair().unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let judge: Arc<dyn Judge> = Arc::new(Daemon::default());
        let relayed = std::thread::spawn(move || relay(proxy_client, proxy_bus, Vec::new(), judge, SETTINGS));
        drop(bus_end);
        match read_frame(&mut client) {
            Ok(None) => {}
            Err(e) if !matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {}
            other => panic!("the client's connection is not closed by the bus's end: {other:?}"),
        }
        let began = Instant::now();
        while !relayed.is_finished() && began.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(10));
        }
        if !relayed.is_finished() {
            let _ = client.shutdown(std::net::Shutdown::Write);
        }
        assert!(matches!(relayed.join().unwrap(), Ended::Bus(_)));
    }

    /// Past so many calls waiting, a call is answered LimitsExceeded and
    /// never passed on; past so many refusals a second, refusals are still
    /// answered but not told.
    #[test]
    fn calls_waiting_and_refusals_told_are_bounded() {
        let settings = Settings { max_pending: 2, told_per_second: 3, ..SETTINGS };
        let (mut client, proxy_client) = UnixStream::pair().unwrap();
        let (proxy_bus, bus_end) = UnixStream::pair().unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let daemon = Arc::new(Daemon::default());
        let judge: Arc<dyn Judge> = Arc::clone(&daemon) as Arc<dyn Judge>;
        std::thread::spawn(move || relay(proxy_client, proxy_bus, Vec::new(), judge, settings));
        // A bus that reads and never answers, so the calls wait.
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut b = bus_end;
            while let Ok(Some(f)) = read_frame(&mut b) {
                let _ = tx.send(Message::parse(&f).unwrap());
            }
        });
        send(&mut client, &call_n(1, BUS, BUS_PATH, BUS, "Hello", &[]));
        for i in 0..2 {
            send(&mut client, &call_n(10 + i, NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "GetCapabilities", &[]));
        }
        let e = next_reply(&mut client);
        assert_eq!((e.fields.reply_serial, e.fields.error_name.as_deref()), (Some(11), Some(LIMITS_EXCEEDED)), "the Hello and one call wait; the next is past the bound, the proxy's own questions waiting outside it");
        for i in 0..6 {
            send(&mut client, &call_n(30 + i, "org.example.X", "/x", "org.example.I", "Run", &[]));
            assert_eq!(next_reply(&mut client).fields.error_name.as_deref(), Some(filter::ACCESS_DENIED));
        }
        assert_eq!(daemon.told.lock().unwrap().len(), 3, "told so many a second");
        let reached: Vec<String> = rx.try_iter().filter_map(|m| m.fields.member).collect();
        assert!(!reached.contains(&"Run".to_owned()));
    }
}
