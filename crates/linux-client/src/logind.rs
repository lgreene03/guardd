//! Each remote login recorded under R-025, from logind. A thread of the
//! daemon's own, off the decision path, follows the system bus's
//! `SessionNew` and `SessionRemoved` signals from
//! logind and reads each new session's `Remote`, `RemoteHost`,
//! `RemoteUser`, `Service`, `Leader`, `Audit`, `Name` and `User`
//! (org.freedesktop.login1(5)). A session marked remote is recorded with its
//! account, address and service, its actor its leader, which in sshd is the
//! monitor (pam_systemd.c), and its end when logind removes it. It tells
//! only: nothing here refuses or allows anything, and no session starts at
//! a login.
//!
//! Any process on the system bus may send this one a signal, so a signal
//! counts only from logind's own connection, by the unique name the bus
//! gives for `org.freedesktop.login1`, and a session's facts only from
//! logind's reply. A session already recorded is not recorded again, across
//! the daemon's restarts within a boot too, by the ids kept beside the
//! report socket in /run; one found closing, its person gone, is recorded once
//! as such; a leader is named only where its audit session is the
//! session's; and logind's sessions are read again whenever the bus is
//! quiet for five minutes. Only so many are kept for their end. The wire format
//! and the sign-in are the bus proxy's (`busproxy/message.rs`,
//! `busproxy/sasl.rs`).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use model::{EventKind, ProcessToken, Target};

use crate::dbus_message::{Kind, Message, Value};

/// logind's name, its manager's object and interfaces.
pub const LOGIND: &str = "org.freedesktop.login1";
pub const MANAGER_PATH: &str = "/org/freedesktop/login1";
pub const MANAGER: &str = "org.freedesktop.login1.Manager";
pub const SESSION: &str = "org.freedesktop.login1.Session";
/// Where logind's session objects are.
pub const SESSION_PATHS: &str = "/org/freedesktop/login1/session/";
/// The bus itself.
pub const BUS: &str = "org.freedesktop.DBus";
pub const BUS_PATH: &str = "/org/freedesktop/DBus";
/// The system bus's socket, as Ubuntu's dbus places it.
pub const SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";

/// The most remote sessions kept for their end, and the most calls waiting
/// for an answer; past either the oldest is let go. Plans, far above a
/// developer's machine's logins.
pub const MAX_KEPT: usize = 4096;
pub const MAX_PENDING: usize = 256;

/// A session's facts, as logind's session object gives them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub id: String,
    /// The account's name, and its user ID.
    pub name: String,
    pub uid: Option<u32>,
    pub remote: bool,
    pub remote_host: String,
    pub remote_user: String,
    /// The PAM service that opened it: `sshd` for an OpenSSH login.
    pub service: String,
    /// The process logind names as its leader: in sshd, the monitor.
    pub leader: u32,
    /// The kernel's audit session.
    pub audit: u32,
    /// Found open, or found ended, when logind's sessions were read again
    /// at a sign-in, rather than seen at its opening or its end.
    pub found: bool,
    /// The leader's start and program, read when its facts arrived, so that
    /// the worker names it only while its number still names it.
    pub leader_start: Option<u64>,
    pub leader_path: String,
    /// Its state, as logind gives it: `online`, `active` or `closing`.
    pub state: String,
}

/// The most ids of logins told that are kept for the boot. A plan, far
/// above a developer's machine's logins in one boot.
pub const MAX_TOLD: usize = 4 * MAX_KEPT;
/// The file the ids of the logins told are kept in for the boot, beside the
/// report socket in /run, as the blocks kept for the next start are
/// (`feed.rs`): it outlives a restart, not a reboot, and logind's ids are a
/// boot's.
pub const TOLD_FILE: &str = "logins-told";

/// Whether the process under a session's leader's number is the session's:
/// its audit session, `/proc/PID/sessionid`, is the session's `Audit`; or,
/// where logind gives none, the session was seen opening rather than found
/// later, so that a number long since given to another process names none
/// of a login found at a sign-in.
pub fn leader_matches(audit: u32, sessionid: Option<&str>, found: bool) -> bool {
    if audit == 0 {
        return !found;
    }
    sessionid.and_then(|s| s.trim().parse::<u32>().ok()) == Some(audit)
}

/// Whether `id` can be one of logind's sessions' ids, as a file of them is
/// read back: letters and digits, briefly.
fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// The ids of the logins told, as their file keeps them for the boot: its
/// id first, then one a line.
pub fn told_text(boot: &str, ids: &BTreeSet<String>) -> String {
    let mut out = format!("boot {boot}\n");
    for id in ids.iter().take(MAX_TOLD) {
        out.push_str(id);
        out.push('\n');
    }
    out
}

/// The ids in a file of logins told, if it is `boot`'s: none for another
/// boot's, whose sessions' ids are not this one's, and none that cannot be
/// an id, at most MAX_TOLD.
pub fn parse_told(text: &str, boot: &str) -> BTreeSet<String> {
    let mut lines = text.lines();
    if lines.next().and_then(|l| l.strip_prefix("boot ")) != Some(boot) {
        return BTreeSet::new();
    }
    lines.filter(|l| valid_id(l)).take(MAX_TOLD).map(str::to_owned).collect()
}

/// Whether the leader's number names, now, the process read when the
/// session's facts arrived: `start_now` is its start read now.
pub fn leader_is(f: &Facts, start_now: Option<u64>) -> bool {
    f.leader_start.is_some() && start_now == f.leader_start
}

/// The worker's logins, by logind's session, each with the leader its
/// login's record named, for the record of its end; the oldest let go
/// first past [`MAX_KEPT`], as the follower lets its own go.
#[derive(Debug, Default)]
pub struct Logins {
    by_id: HashMap<String, (ProcessToken, String)>,
    order: std::collections::VecDeque<String>,
}

impl Logins {
    pub fn insert(&mut self, id: String, leader: (ProcessToken, String)) {
        if self.by_id.insert(id.clone(), leader).is_none() {
            self.order.push_back(id);
        }
        while self.order.len() > MAX_KEPT {
            if let Some(old) = self.order.pop_front() {
                self.by_id.remove(&old);
            }
        }
    }

    pub fn remove(&mut self, id: &str) -> Option<(ProcessToken, String)> {
        let found = self.by_id.remove(id)?;
        self.order.retain(|k| k != id);
        Some(found)
    }
}

/// What the follower reads off the bus: a message, one too long for it,
/// skipped whole, nothing for the follower's time, or the bus's end.
#[derive(Debug, PartialEq, Eq)]
pub enum Frame {
    Message(Vec<u8>),
    Skipped(usize),
    Idle,
    End,
}

/// The D-Bus specification's longest message, 128 MiB: past it the stream
/// itself is broken.
const MAX_WIRE: usize = 1 << 27;

/// The next message on `r`. One longer than the follower reads,
/// `dbus_message::MAX_MESSAGE`, which any client of the system bus may
/// send it, is read through and skipped rather than ending the connection; one
/// past the protocol's own limit, or cut short, is an error.
pub fn next_frame<R: std::io::Read>(r: &mut R) -> std::io::Result<Frame> {
    use std::io::{Error, ErrorKind};
    let mut fixed = [0u8; 16];
    let mut got = 0;
    while got < fixed.len() {
        match r.read(&mut fixed[got..]) {
            Ok(0) if got == 0 => return Ok(Frame::End),
            Ok(0) => return Err(Error::new(ErrorKind::UnexpectedEof, "the bus ended in the middle of a message")),
            Ok(n) => got += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            // Quiet for the follower's time, between messages.
            Err(e) if got == 0 && matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => return Ok(Frame::Idle),
            Err(e) => return Err(e),
        }
    }
    let word = |b: [u8; 4]| match fixed[0] {
        b'l' => Some(u32::from_le_bytes(b) as usize),
        b'B' => Some(u32::from_be_bytes(b) as usize),
        _ => None,
    };
    let (Some(body), Some(fields)) = (word([fixed[4], fixed[5], fixed[6], fixed[7]]), word([fixed[12], fixed[13], fixed[14], fixed[15]])) else {
        return Err(Error::new(ErrorKind::InvalidData, "a message with no byte order"));
    };
    let total = (16 + fields).div_ceil(8).saturating_mul(8).saturating_add(body);
    if total > MAX_WIRE {
        return Err(Error::new(ErrorKind::InvalidData, "a message past the protocol's longest"));
    }
    if total > crate::dbus_message::MAX_MESSAGE {
        let mut rest = std::io::Read::take(&mut *r, (total - 16) as u64);
        let n = std::io::copy(&mut rest, &mut std::io::sink())?;
        if n as usize != total - 16 {
            return Err(Error::new(ErrorKind::UnexpectedEof, "the bus ended in the middle of a message"));
        }
        return Ok(Frame::Skipped(total));
    }
    let mut buf = vec![0u8; total];
    buf[..16].copy_from_slice(&fixed);
    r.read_exact(&mut buf[16..])?;
    Ok(Frame::Message(buf))
}

/// What the follower tells the worker: a remote login, or its end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seen {
    Login(Facts),
    Logout(Facts),
}

/// The most bytes of what a client chose, its account name and address, a
/// record keeps.
const MAX_TEXT: usize = 256;

fn cut(s: &str) -> String {
    let mut end = s.len().min(MAX_TEXT);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// A session's facts from the values of a `GetAll` reply, `a{sv}`. A
/// property logind gives in another type than its own is an error, so that
/// no fact is read from what is not logind's form.
pub fn facts_of(id: &str, values: &[Value]) -> Result<Facts, String> {
    let [Value::Array(_, entries)] = values else {
        return Err("a session's properties are not one a{sv}".into());
    };
    let mut f = Facts { id: id.to_owned(), ..Facts::default() };
    for e in entries {
        let Value::Dict(k, v) = e else { return Err("a property that is no entry".into()) };
        let (Value::Str(key), Value::Variant(_, v)) = (&**k, &**v) else { return Err("a property that is not a name and a variant".into()) };
        let wrong = || format!("{key} of another type than logind's");
        match (key.as_str(), &**v) {
            ("Name", Value::Str(s)) => f.name = s.clone(),
            ("User", Value::Struct(parts)) => match parts.as_slice() {
                [Value::U32(uid), Value::Path(_)] => f.uid = Some(*uid),
                _ => return Err(wrong()),
            },
            ("Remote", Value::Bool(b)) => f.remote = *b,
            ("RemoteHost", Value::Str(s)) => f.remote_host = s.clone(),
            ("RemoteUser", Value::Str(s)) => f.remote_user = s.clone(),
            ("Service", Value::Str(s)) => f.service = s.clone(),
            ("Leader", Value::U32(n)) => f.leader = *n,
            ("Audit", Value::U32(n)) => f.audit = *n,
            ("State", Value::Str(s)) => f.state = cut(s),
            ("Name" | "User" | "Remote" | "RemoteHost" | "RemoteUser" | "Service" | "Leader" | "Audit" | "State", _) => return Err(wrong()),
            _ => {}
        }
    }
    Ok(f)
}

/// The kind of address a login came from: `ipv4`, `ipv6`, or `hostname`
/// for a name the server resolved, `none` for none.
pub fn source_kind(host: &str) -> &'static str {
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => "ipv4",
        Ok(std::net::IpAddr::V6(_)) => "ipv6",
        Err(_) if host.is_empty() => "none",
        Err(_) => "hostname",
    }
}

/// A remote login's record, or its end's: told under R-025, never
/// refused, its actor the session's leader.
/// An OpenSSH login's records name it so; another service's remote
/// login's are a remote login's. Found at a sign-in rather than seen, its
/// result says so. The actor is `actor`'s process, none where the worker found
/// the leader's number reused.
pub fn record(run: &str, seq: u64, mode: model::Mode, seen: &Seen, actor: ProcessToken, leader_path: &str) -> model::Record {
    let facts = match seen {
        Seen::Login(f) | Seen::Logout(f) => f,
    };
    let openssh = facts.service == "sshd";
    let opened = if closing_found(facts) {
        "found_closing"
    } else if facts.found {
        "found_open"
    } else {
        "auth_success"
    };
    let (event, result) = match (seen, openssh, facts.found) {
        (Seen::Login(_), true, _) => (EventKind::NotifyOpensshLogin, opened),
        (Seen::Login(_), false, _) => (EventKind::NotifyRemoteLogin, opened),
        (Seen::Logout(_), true, _) => (EventKind::NotifyOpensshLogout, if facts.found { "found_ended" } else { "logout" }),
        (Seen::Logout(_), false, found) => (EventKind::NotifyRemoteLogout, if found { "found_ended" } else { "logout" }),
    };
    crate::decide::record(
        run,
        seq,
        mode,
        crate::decide::Asked {
            event,
            pid: actor.key.pid,
            token: actor,
            parent: None,
            exe: leader_path.to_owned(),
            target: Target::Login {
                success: true,
                result: result.to_owned(),
                source: cut(&facts.remote_host),
                source_kind: source_kind(&facts.remote_host).to_owned(),
                user: cut(&facts.name),
                uid: facts.uid,
                service: Some(cut(&facts.service)),
                session: Some(cut(&facts.id)),
            },
            tag: None,
            decision: policy::remote::TOLD,
            latency_us: 0,
        },
    )
}

/// Whether a session was found closing at a sign-in, its person gone: it
/// is recorded once, as found closing, and its removal ends no login of
/// the record's.
fn closing_found(f: &Facts) -> bool {
    f.found && f.state == "closing"
}

/// The ids of the sessions `ListSessions`' reply names, `a(susso)`, each
/// object one of logind's sessions'; None for a reply of another shape.
fn listed_sessions(m: &Message) -> Option<BTreeSet<String>> {
    let args = m.args().ok()?;
    let [Value::Array(_, items)] = args.as_slice() else { return None };
    items
        .iter()
        .map(|i| match i {
            Value::Struct(parts) => match parts.as_slice() {
                [Value::Str(id), Value::U32(_), Value::Str(_), Value::Str(_), Value::Path(p)] if p.starts_with(SESSION_PATHS) && !id.is_empty() => Some(id.clone()),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// A match rule for one of logind's manager's signals.
fn rule(member: &str) -> String {
    format!("type='signal',sender='{LOGIND}',path='{MANAGER_PATH}',interface='{MANAGER}',member='{member}'")
}

/// The session's id and object a signal names, `(so)`, the object one of
/// logind's sessions'.
fn session_args(m: &Message) -> Option<String> {
    match m.args().ok()?.as_slice() {
        [Value::Str(id), Value::Path(p)] if p.starts_with(SESSION_PATHS) && !id.is_empty() => Some(id.clone()),
        _ => None,
    }
}

/// The follower of logind's signals, as pure state: each message read
/// gives what to send the bus and what to tell the worker.
#[derive(Debug, Default)]
pub struct Follower {
    /// logind's connection, by the unique name the bus gives.
    owner: Option<String>,
    serial: u32,
    pending: BTreeMap<u32, Pending>,
    /// Remote sessions recorded, by id, kept for their end.
    kept: HashMap<String, Facts>,
    kept_order: Vec<String>,
    /// The ids of the remote logins told this boot, kept across the
    /// daemon's restarts, so that none is told twice; at most MAX_TOLD.
    told: BTreeSet<String>,
    told_changed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Pending {
    Owner,
    /// A session's facts, and whether it was found open at a sign-in.
    Facts(String, bool),
    /// The sessions open now, read at each sign-in.
    List,
    Other,
}

impl Follower {
    fn call(&mut self, destination: &str, path: &str, interface: &str, member: &str, args: &[Value], pending: Pending) -> Message {
        self.serial = self.serial.wrapping_add(1).max(1);
        if pending != Pending::Other {
            while self.pending.len() >= MAX_PENDING {
                self.pending.pop_first();
            }
            self.pending.insert(self.serial, pending);
        }
        Message::call(self.serial, destination, path, interface, member, args)
    }

    /// What to send once signed in: `Hello`, the match rules for logind's
    /// two signals and for its name's owner, and the owner now.
    pub fn start(&mut self) -> Vec<Message> {
        let mut out = vec![self.call(BUS, BUS_PATH, BUS, "Hello", &[], Pending::Other)];
        for r in [
            rule("SessionNew"),
            rule("SessionRemoved"),
            format!("type='signal',sender='{BUS}',path='{BUS_PATH}',interface='{BUS}',member='NameOwnerChanged',arg0='{LOGIND}'"),
        ] {
            out.push(self.call(BUS, BUS_PATH, BUS, "AddMatch", &[Value::Str(r)], Pending::Other));
        }
        out.push(self.call(BUS, BUS_PATH, BUS, "GetNameOwner", &[Value::Str(LOGIND.into())], Pending::Owner));
        out
    }

    /// The call for the sessions open now.
    fn list(&mut self) -> Message {
        self.call(LOGIND, MANAGER_PATH, MANAGER, "ListSessions", &[], Pending::List)
    }

    /// The call for a session's facts.
    fn get_all(&mut self, id: String, found: bool) -> Message {
        let path = format!("{SESSION_PATHS}{id}");
        self.call(LOGIND, &path, "org.freedesktop.DBus.Properties", "GetAll", &[Value::Str(SESSION.into())], Pending::Facts(id, found))
    }

    /// Whether a session's facts are asked for already.
    fn asking(&self, id: &str) -> bool {
        self.pending.values().any(|p| matches!(p, Pending::Facts(i, _) if i == id))
    }

    /// The state for a new connection: what was asked on the old one is
    /// forgotten, the sessions kept are not.
    pub fn reconnect(&mut self) {
        self.owner = None;
        self.pending.clear();
        self.serial = 0;
    }

    /// Whether `m` comes from logind's own connection.
    fn sent_by_logind(&self, m: &Message) -> bool {
        self.owner.is_some() && m.fields.sender.as_deref() == self.owner.as_deref()
    }

    fn keep(&mut self, f: Facts) {
        if self.kept.contains_key(&f.id) {
            return;
        }
        while self.kept_order.len() >= MAX_KEPT {
            let old = self.kept_order.remove(0);
            self.kept.remove(&old);
        }
        self.kept_order.push(f.id.clone());
        self.kept.insert(f.id.clone(), f);
    }

    /// One message read from the bus.
    pub fn on(&mut self, m: &Message) -> (Vec<Message>, Vec<Seen>) {
        let mut send = Vec::new();
        let mut seen = Vec::new();
        match m.kind {
            Kind::MethodReturn | Kind::Error => {
                let Some(asked) = m.fields.reply_serial.and_then(|s| self.pending.get(&s).cloned()) else {
                    return (send, seen);
                };
                match asked {
                    // The bus's own answer: who owns logind's name.
                    Pending::Owner if m.fields.sender.as_deref() == Some(BUS) => {
                        self.pending.remove(&m.fields.reply_serial.unwrap_or(0));
                        if m.kind == Kind::MethodReturn
                            && let Ok(args) = m.args()
                            && let [Value::Str(owner)] = args.as_slice()
                        {
                            self.owner = Some(owner.clone());
                            send.push(self.list());
                        }
                    }
                    Pending::Facts(id, found) if self.sent_by_logind(m) => {
                        self.pending.remove(&m.fields.reply_serial.unwrap_or(0));
                        if m.kind == Kind::MethodReturn
                            && let Ok(args) = m.args()
                            && let Ok(mut f) = facts_of(&id, &args)
                            && f.remote
                            && !self.kept.contains_key(&id)
                        {
                            f.found = found;
                            // Told before the daemon started again: kept for
                            // its end, not told again.
                            let again = found && self.told.contains(&id);
                            self.keep(f.clone());
                            if !again {
                                self.tell(&id);
                                seen.push(Seen::Login(f));
                            }
                        }
                    }
                    // The sessions open now: each remote one not kept asked
                    // for, as found open; each kept one gone, ended as
                    // found ended. A gap loses times, never a login.
                    Pending::List if self.sent_by_logind(m) => {
                        self.pending.remove(&m.fields.reply_serial.unwrap_or(0));
                        if m.kind == Kind::MethodReturn
                            && let Some(open) = listed_sessions(m)
                        {
                            let gone: Vec<String> = self.kept_order.iter().filter(|k| !open.contains(*k)).cloned().collect();
                            for id in gone {
                                if let Some(mut f) = self.kept.remove(&id) {
                                    self.kept_order.retain(|k| *k != id);
                                    self.untell(&id);
                                    if !closing_found(&f) {
                                        f.found = true;
                                        seen.push(Seen::Logout(f));
                                    }
                                }
                            }
                            // An id told that logind no longer lists is let go.
                            let stale: Vec<String> = self.told.iter().filter(|t| !open.contains(*t)).cloned().collect();
                            for id in stale {
                                self.untell(&id);
                            }
                            for id in open {
                                if !self.kept.contains_key(&id) && !self.asking(&id) {
                                    send.push(self.get_all(id, true));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            Kind::Signal => {
                let (path, interface, member) = (m.fields.path.as_deref(), m.fields.interface.as_deref(), m.fields.member.as_deref());
                match (path, interface, member) {
                    (Some(BUS_PATH), Some(BUS), Some("NameOwnerChanged")) if m.fields.sender.as_deref() == Some(BUS) => {
                        if let Ok(args) = m.args()
                            && let [Value::Str(name), Value::Str(_), Value::Str(new)] = args.as_slice()
                            && name == LOGIND
                        {
                            self.owner = (!new.is_empty()).then(|| new.clone());
                            if self.owner.is_some() {
                                send.push(self.list());
                            }
                        }
                    }
                    (Some(MANAGER_PATH), Some(MANAGER), Some("SessionNew")) if self.sent_by_logind(m) => {
                        if let Some(id) = session_args(m)
                            && !self.kept.contains_key(&id)
                            && !self.asking(&id)
                        {
                            send.push(self.get_all(id, false));
                        }
                    }
                    (Some(MANAGER_PATH), Some(MANAGER), Some("SessionRemoved")) if self.sent_by_logind(m) => {
                        if let Some(id) = session_args(m)
                            && let Some(f) = self.kept.remove(&id)
                        {
                            self.kept_order.retain(|k| *k != id);
                            self.untell(&id);
                            if !closing_found(&f) {
                                seen.push(Seen::Logout(f));
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        (send, seen)
    }

    /// How many remote sessions are kept for their end.
    #[cfg(test)]
    pub fn kept(&self) -> usize {
        self.kept.len()
    }

    /// The follower, with the ids of the logins told before the daemon
    /// started again this boot, so that none is told again.
    pub fn with_told(mut self, ids: impl IntoIterator<Item = String>) -> Follower {
        self.told = ids.into_iter().filter(|i| valid_id(i)).take(MAX_TOLD).collect();
        self
    }

    /// The ids of the logins told, to keep for the boot.
    pub fn told_ids(&self) -> BTreeSet<String> {
        self.told.clone()
    }

    /// Whether the ids told changed since this was last asked.
    pub fn take_told_changed(&mut self) -> bool {
        std::mem::take(&mut self.told_changed)
    }

    /// What to send when the bus has been quiet for the follower's time:
    /// a reading of logind's sessions again, once its owner is known, so
    /// that a session whose facts were lost while connected is not lost
    /// until the next sign-in.
    pub fn refresh(&mut self) -> Vec<Message> {
        if self.owner.is_some() { vec![self.list()] } else { Vec::new() }
    }

    fn tell(&mut self, id: &str) {
        if self.told.insert(id.to_owned()) {
            self.told_changed = true;
            while self.told.len() > MAX_TOLD {
                self.told.pop_first();
            }
        }
    }

    fn untell(&mut self, id: &str) {
        if self.told.remove(id) {
            self.told_changed = true;
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::follow;

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    use super::{Follower, Frame, SYSTEM_BUS, Seen, leader_matches, next_frame, parse_told, told_text};
    use crate::dbus_message::Message;

    /// How long to wait before signing in to the bus again after it ended
    /// or could not be reached.
    const RETRY: Duration = Duration::from_secs(5);
    /// The longest a write to the bus may take, and the sign-in.
    const WRITE: Duration = Duration::from_secs(5);
    /// How long the bus may be quiet before logind's sessions are read
    /// again.
    const REFRESH: Duration = Duration::from_secs(300);

    /// The leader's start and program, read as its session's facts arrive, only
    /// where the process under its number is the session's by its audit
    /// session; and the account's name as `/etc/passwd` has it now.
    fn with_leader(mut seen: Seen) -> Seen {
        if let Seen::Login(f) = &mut seen {
            let mut passwd = String::new();
            let read = std::fs::File::open("/etc/passwd").and_then(|p| p.take(1 << 20).read_to_string(&mut passwd));
            if let (Ok(_), Some(uid)) = (read, f.uid) {
                f.name = crate::account::name_now(&passwd, uid, &f.name);
            }
            let sessionid = std::fs::read_to_string(format!("/proc/{}/sessionid", f.leader)).ok();
            if leader_matches(f.audit, sessionid.as_deref(), f.found) {
                f.leader_start = std::fs::read(format!("/proc/{}/stat", f.leader)).ok().and_then(|s| crate::procfs::parse_stat_alive(&s)).map(|a| a.start);
                f.leader_path = std::fs::read_link(format!("/proc/{}/exe", f.leader)).map(|l| l.as_os_str().to_string_lossy().into_owned()).unwrap_or_default();
            }
        }
        seen
    }

    fn boot_id() -> Option<String> {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok().map(|s| s.trim().to_owned())
    }

    /// The ids of the logins told this boot before the daemon started, read
    /// only if root alone can have written them.
    fn load_told(at: &Path) -> BTreeSet<String> {
        let (Ok(f), Some(boot)) = (::control::trust::open_trusted(at), boot_id()) else { return BTreeSet::new() };
        let mut text = String::new();
        let _ = f.take(1 << 20).read_to_string(&mut text);
        parse_told(&text, &boot)
    }

    /// The ids of the logins told, kept for the boot, mode 600, whole or
    /// not at all.
    fn save_told(at: &Path, ids: &BTreeSet<String>) -> Result<(), String> {
        use std::os::unix::fs::OpenOptionsExt;
        let boot = boot_id().ok_or("this boot's id could not be read")?;
        let mut new = at.as_os_str().to_owned();
        new.push(".new");
        let new = PathBuf::from(new);
        let _ = std::fs::remove_file(&new);
        let mut f =
            std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&new).map_err(|e| format!("{}: {e}", new.display()))?;
        f.write_all(told_text(&boot, ids).as_bytes()).map_err(|e| format!("{}: {e}", new.display()))?;
        std::fs::rename(&new, at).map_err(|e| format!("{}: {e}", at.display()))
    }

    /// One connection, signed in, followed until it ends; Err with why.
    fn follow_once(f: &mut Follower, tell: &dyn Fn(Seen), started: &dyn Fn(), skipped: &dyn Fn(usize), kept: &dyn Fn(&mut Follower)) -> Result<(), String> {
        let mut s = UnixStream::connect(SYSTEM_BUS).map_err(|e| format!("cannot reach the system bus at {SYSTEM_BUS}: {e}"))?;
        s.set_write_timeout(Some(WRITE)).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(WRITE)).map_err(|e| e.to_string())?;
        // SAFETY: reads this process's effective user.
        let uid = unsafe { libc::geteuid() };
        let (_, left) = crate::dbus_sasl::client(&mut s, uid)?;
        s.set_read_timeout(Some(REFRESH)).map_err(|e| e.to_string())?;
        f.reconnect();
        for m in f.start() {
            s.write_all(&m.encode()).map_err(|e| format!("cannot write to the system bus: {e}"))?;
        }
        started();
        let mut reader = std::io::Cursor::new(left).chain(s.try_clone().map_err(|e| e.to_string())?);
        loop {
            let bytes = match next_frame(&mut reader).map_err(|e| format!("the system bus: {e}"))? {
                Frame::Message(b) => b,
                // Too long for the follower, read through and passed over
                // rather than ending the connection.
                Frame::Skipped(n) => {
                    skipped(n);
                    continue;
                }
                // Quiet for a while: logind's sessions read again.
                Frame::Idle => {
                    for out in f.refresh() {
                        s.write_all(&out.encode()).map_err(|e| format!("cannot write to the system bus: {e}"))?;
                    }
                    continue;
                }
                Frame::End => return Err("the system bus closed the connection".into()),
            };
            // A message the strict reader does not take is passed over.
            let Ok(m) = Message::parse(&bytes) else { continue };
            let (send, seen) = f.on(&m);
            for out in send {
                s.write_all(&out.encode()).map_err(|e| format!("cannot write to the system bus: {e}"))?;
            }
            for one in seen {
                tell(with_leader(one));
            }
            kept(f);
        }
    }

    /// Follow logind on a thread of its own, for as long as the daemon
    /// runs, signing in again whenever the bus ends, and reading the
    /// sessions open at each sign-in, so that a gap loses a login's times,
    /// never the login; each login and logout to `tell`, and what happens to
    /// the following, said once each time it changes, to `say`. A panic in it
    /// is contained and said, and the following goes on: elsewhere a panic ends
    /// the daemon (`watchdog::end_on_panic`).
    pub fn follow(tell: impl Fn(Seen) + Send + 'static, say: impl Fn(Result<String, String>) + Send + 'static, told_at: Option<PathBuf>) -> std::io::Result<()> {
        std::thread::Builder::new().name("logind".into()).spawn(move || {
            // The logins told this boot before the daemon started, none to
            // be told again.
            let mut f = Follower::default().with_told(told_at.as_deref().map(load_told).unwrap_or_default());
            let mut said: Option<String> = None;
            let unkept_said = std::cell::Cell::new(false);
            // A message too long to read is said once for the daemon's life,
            // since any client of the bus may send one.
            let skipped_said = std::cell::Cell::new(false);
            loop {
                let signed_in = std::cell::Cell::new(false);
                let ok = || {
                    signed_in.set(true);
                    say(Ok("remote logins recorded from logind under R-025, through the system bus; the sessions open now read, any found recorded as found open".to_owned()));
                };
                let skipped = |n: usize| {
                    if !skipped_said.replace(true) {
                        say(Err(format!("a message of {n} bytes on the system bus was too long to read, and was passed over; the following goes on")));
                    }
                };
                // The ids told kept for the boot whenever they change; a
                // failure said once, since a restart may then record the
                // logins open again, as found open.
                let kept = |f: &mut Follower| {
                    if f.take_told_changed()
                        && let Err(e) = told_at.as_deref().ok_or_else(|| "guardd-linux has no report socket to keep them beside".to_owned()).and_then(|at| save_told(at, &f.told_ids()))
                        && !unkept_said.replace(true)
                    {
                        say(Err(format!("the logins recorded are not kept across a restart of guardd-linux, so one may record those open then again, as found open: {e}")));
                    }
                };
                let ended = crate::watchdog::contained(|| follow_once(&mut f, &tell, &ok, &skipped, &kept)).unwrap_or_else(|panic| Err(format!("the thread that follows logind failed: {panic}")));
                if signed_in.get() {
                    said = None;
                }
                if let Err(e) = ended
                    && said.as_deref() != Some(e.as_str())
                {
                    say(Err(format!("remote logins are not recorded while the system bus cannot be followed: {e}; tried again every {} s, and logins open then are recorded as found open", RETRY.as_secs())));
                    said = Some(e);
                }
                std::thread::sleep(RETRY);
            }
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dbus_message::{Endian, Fields, Type};

    const LOGIND_OWNER: &str = ":1.4";

    /// A session's properties as logind gives them for a loopback SSH login
    /// by a disposable account: `GetAll`'s reply, its values in their own
    /// types (org.freedesktop.login1(5)).
    fn props(remote: bool, host: &str, service: &str, leader: u32) -> Vec<Value> {
        let entry = |k: &str, t: Type, v: Value| Value::Dict(Box::new(Value::Str(k.into())), Box::new(Value::Variant(t, Box::new(v))));
        let user = Value::Struct(vec![Value::U32(1001), Value::Path("/org/freedesktop/login1/user/_1001".into())]);
        vec![Value::Array(
            Type::Dict(Box::new(Type::Str), Box::new(Type::Variant)),
            vec![
                entry("Id", Type::Str, Value::Str("7".into())),
                entry("User", Type::Struct(vec![Type::U32, Type::Path]), user),
                entry("Name", Type::Str, Value::Str("gfoot".into())),
                entry("Remote", Type::Bool, Value::Bool(remote)),
                entry("RemoteHost", Type::Str, Value::Str(host.into())),
                entry("RemoteUser", Type::Str, Value::Str(String::new())),
                entry("Service", Type::Str, Value::Str(service.into())),
                entry("Leader", Type::U32, Value::U32(leader)),
                entry("Audit", Type::U32, Value::U32(12)),
                entry("State", Type::Str, Value::Str("active".into())),
                entry("Type", Type::Str, Value::Str("tty".into())),
                entry("Class", Type::Str, Value::Str("user".into())),
            ],
        )]
    }

    fn signal(sender: &str, path: &str, interface: &str, member: &str, args: &[Value]) -> Message {
        let mut m = crate::dbus_message::testing::signal(None, path, interface, member, args);
        m.fields.sender = Some(sender.to_owned());
        // As read off the wire.
        Message::parse(&m.encode()).expect("a well-formed signal")
    }

    fn reply(sender: &str, to: u32, args: &[Value]) -> Message {
        Message::parse(&Message::method_return(40, to, args, Some(":1.99"), sender).encode()).expect("a well-formed reply")
    }

    fn error(sender: &str, to: u32) -> Message {
        Message::parse(&Message::error(41, to, "org.freedesktop.DBus.Error.UnknownObject", "gone", Some(":1.99"), sender).encode()).expect("an error")
    }

    fn session_new(sender: &str, id: &str) -> Message {
        signal(sender, MANAGER_PATH, MANAGER, "SessionNew", &[Value::Str(id.into()), Value::Path(format!("{SESSION_PATHS}{id}"))])
    }

    fn session_removed(sender: &str, id: &str) -> Message {
        signal(sender, MANAGER_PATH, MANAGER, "SessionRemoved", &[Value::Str(id.into()), Value::Path(format!("{SESSION_PATHS}{id}"))])
    }

    /// logind's sessions as `ListSessions` gives them, `a(susso)`.
    fn sessions(ids: &[&str]) -> Value {
        let t = Type::Struct(vec![Type::Str, Type::U32, Type::Str, Type::Str, Type::Path]);
        Value::Array(
            t,
            ids.iter()
                .map(|id| {
                    Value::Struct(vec![
                        Value::Str((*id).into()),
                        Value::U32(1001),
                        Value::Str("gfoot".into()),
                        Value::Str(String::new()),
                        Value::Path(format!("{SESSION_PATHS}{id}")),
                    ])
                })
                .collect(),
        )
    }

    /// The sign-in of `f`: its start, logind's owner, and its sessions
    /// open now, `open`; what that sends and tells.
    fn sign_in(f: &mut Follower, open: &[&str]) -> (Vec<Message>, Vec<Seen>) {
        let sent = f.start();
        let owner = sent.iter().find(|m| m.fields.member.as_deref() == Some("GetNameOwner")).expect("asks logind's owner");
        let (more, seen) = f.on(&reply(BUS, owner.serial, &[Value::Str(LOGIND_OWNER.into())]));
        assert!(seen.is_empty());
        let list = more.iter().find(|m| m.fields.member.as_deref() == Some("ListSessions")).expect("asks for the sessions open now");
        assert_eq!((list.fields.destination.as_deref(), list.fields.path.as_deref()), (Some(LOGIND), Some(MANAGER_PATH)));
        f.on(&reply(LOGIND_OWNER, list.serial, &[sessions(open)]))
    }

    /// A follower that has signed in, been told logind's owner and found
    /// no session open.
    fn started() -> Follower {
        let mut f = Follower::default();
        let (more, seen) = sign_in(&mut f, &[]);
        assert!(more.is_empty() && seen.is_empty());
        f
    }

    /// A message longer than the follower reads is skipped, its bytes drained,
    /// and the next one read; one past the protocol's own limit, one with no
    /// byte order, or one cut short ends the connection.
    #[test]
    fn an_oversized_message_is_skipped_and_the_next_read() {
        let body = crate::dbus_message::MAX_MESSAGE + 1024;
        let mut big = vec![b'l', 4, 0, 1];
        big.extend_from_slice(&(body as u32).to_le_bytes());
        big.extend_from_slice(&1u32.to_le_bytes());
        big.extend_from_slice(&0u32.to_le_bytes());
        big.resize(16 + body, 0);
        let next = session_new(LOGIND_OWNER, "7").encode();
        let mut r = std::io::Cursor::new([big.clone(), next.clone()].concat());
        assert!(matches!(next_frame(&mut r), Ok(Frame::Skipped(n)) if n == 16 + body));
        assert!(matches!(next_frame(&mut r), Ok(Frame::Message(m)) if m == next));
        assert!(matches!(next_frame(&mut r), Ok(Frame::End)));
        assert!(next_frame(&mut std::io::Cursor::new(big[..1000].to_vec())).is_err(), "cut short");
        let mut huge = big[..16].to_vec();
        huge[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(next_frame(&mut std::io::Cursor::new(huge)).is_err(), "past the protocol's limit");
        assert!(next_frame(&mut std::io::Cursor::new(vec![b'x'; 16])).is_err(), "no byte order");
    }

    /// At each sign-in the follower reads the sessions open now, once logind's
    /// owner is known: a remote one not kept is recorded as found open, and a
    /// kept one no longer open is ended as found ended, so a gap loses a
    /// login's times, never the login. A list from another connection counts
    /// for nothing, and a new owner of logind's name is asked again.
    #[test]
    fn the_sessions_open_at_a_sign_in_are_read_so_a_gap_loses_no_login() {
        let mut f = started();
        let (sent, _) = f.on(&session_new(LOGIND_OWNER, "5"));
        let (_, seen) = f.on(&reply(LOGIND_OWNER, sent[0].serial, &props(true, "10.1.1.5", "sshd", 500)));
        assert!(matches!(seen.as_slice(), [Seen::Login(x)] if !x.found));
        // The connection is lost, and signed in again: logind lists 7, a
        // login made in the gap, and no longer 5, which ended in it.
        f.reconnect();
        let (more, seen) = sign_in(&mut f, &["7"]);
        assert!(matches!(seen.as_slice(), [Seen::Logout(x)] if x.id == "5" && x.found && x.leader == 500), "{seen:?}");
        let get = more.iter().find(|m| m.fields.member.as_deref() == Some("GetAll")).expect("asks for 7's facts");
        assert_eq!(get.fields.path.as_deref(), Some("/org/freedesktop/login1/session/7"));
        let (_, seen) = f.on(&reply(LOGIND_OWNER, get.serial, &props(true, "127.0.0.1", "sshd", 4242)));
        assert!(matches!(seen.as_slice(), [Seen::Login(x)] if x.id == "7" && x.found), "{seen:?}");
        // Listed again later: kept, so nothing more.
        f.reconnect();
        let (more, seen) = sign_in(&mut f, &["7"]);
        assert!(more.is_empty() && seen.is_empty());
        // A list claimed by another connection ends nothing.
        let mut g = Follower::default();
        let sent = g.start();
        let owner = sent.iter().find(|m| m.fields.member.as_deref() == Some("GetNameOwner")).unwrap();
        let (more, _) = g.on(&reply(BUS, owner.serial, &[Value::Str(LOGIND_OWNER.into())]));
        let list = more.iter().find(|m| m.fields.member.as_deref() == Some("ListSessions")).unwrap();
        let (more, seen) = g.on(&reply(":1.66", list.serial, &[sessions(&["9"])]));
        assert!(more.is_empty() && seen.is_empty());
        // logind started again under a new name: asked again.
        let moved = signal(BUS, BUS_PATH, BUS, "NameOwnerChanged", &[Value::Str(LOGIND.into()), Value::Str(LOGIND_OWNER.into()), Value::Str(":1.70".into())]);
        let (more, _) = f.on(&moved);
        assert!(more.iter().any(|m| m.fields.member.as_deref() == Some("ListSessions")), "{more:?}");
    }

    /// The worker's logins let the oldest go first, as the follower's do; and a
    /// leader whose number names another process by the time the worker reads
    /// it is no actor.
    #[test]
    fn the_workers_logins_let_the_oldest_go_and_a_reused_number_is_no_actor() {
        let mut l = Logins::default();
        for i in 0..(MAX_KEPT + 2) {
            l.insert(format!("s{i}"), (crate::procs::token(i as u32, 1), String::new()));
        }
        assert!(l.remove("s0").is_none() && l.remove("s1").is_none());
        assert!(l.remove("s2").is_some() && l.remove("s2").is_none());
        let f = Facts { leader: 4242, leader_start: Some(7), leader_path: "/usr/sbin/sshd".into(), ..Facts::default() };
        assert!(leader_is(&f, Some(7)));
        assert!(!leader_is(&f, Some(8)) && !leader_is(&f, None));
        assert!(!leader_is(&Facts { leader: 4242, ..Facts::default() }, Some(7)), "a start never read is no proof");
    }

    /// The facts of a session as logind's reply gives them.
    #[test]
    fn a_sessions_facts_are_read_from_loginds_reply() {
        let f = facts_of("7", &props(true, "127.0.0.1", "sshd", 4242)).expect("facts");
        assert_eq!(
            f,
            Facts {
                id: "7".into(),
                name: "gfoot".into(),
                uid: Some(1001),
                remote: true,
                remote_host: "127.0.0.1".into(),
                remote_user: String::new(),
                service: "sshd".into(),
                leader: 4242,
                audit: 12,
                state: "active".into(),
                ..Facts::default()
            }
        );
        assert!(facts_of("7", &[Value::U32(1)]).is_err(), "not a{{sv}}");
        assert!(facts_of("7", &[]).is_err());
        // A property of another type than logind's is not taken.
        let mut odd = props(true, "127.0.0.1", "sshd", 4242);
        if let Value::Array(_, entries) = &mut odd[0] {
            entries.retain(|e| !matches!(e, Value::Dict(k, _) if **k == Value::Str("Leader".into())));
            entries.push(Value::Dict(Box::new(Value::Str("Leader".into())), Box::new(Value::Variant(Type::Str, Box::new(Value::Str("4242".into()))))));
        }
        assert!(facts_of("7", &odd).is_err(), "a leader that is no number");
        assert_eq!(source_kind("127.0.0.1"), "ipv4");
        assert_eq!(source_kind("::1"), "ipv6");
        assert_eq!(source_kind("host.example"), "hostname");
        assert_eq!(source_kind(""), "none");
    }

    /// A session's properties in the state given.
    fn props_in(state: &str, leader: u32) -> Vec<Value> {
        let mut p = props(true, "10.1.1.8", "sshd", leader);
        if let Value::Array(_, entries) = &mut p[0] {
            for e in entries.iter_mut() {
                if let Value::Dict(k, v) = e
                    && **k == Value::Str("State".into())
                {
                    **v = Value::Variant(Type::Str, Box::new(Value::Str(state.into())));
                }
            }
        }
        p
    }

    /// A session found at a sign-in that logind says is closing, its person
    /// gone, is recorded once as found closing, not as found open, and not
    /// kept.
    #[test]
    fn a_closing_session_found_is_found_closing_not_open() {
        let mut f = Follower::default();
        let (more, _) = sign_in(&mut f, &["8"]);
        let get = more.iter().find(|m| m.fields.member.as_deref() == Some("GetAll")).expect("asks for 8's facts");
        let (_, seen) = f.on(&reply(LOGIND_OWNER, get.serial, &props_in("closing", 800)));
        let [Seen::Login(x)] = seen.as_slice() else { panic!("{seen:?}") };
        assert!(x.found && x.state == "closing");
        let r = record("run", 1, model::Mode::Enforce, &seen[0], crate::procs::token(800, 1), "/usr/sbin/sshd");
        assert!(matches!(&r.target, Target::Login { result, .. } if result == "found_closing"), "{:?}", r.target);
        // Read again at the next sign-in: not recorded again; and its
        // removal ends no login of the record's.
        f.reconnect();
        let (more, seen) = sign_in(&mut f, &["8"]);
        assert!(seen.is_empty() && more.is_empty(), "{more:?} {seen:?}");
        let (_, seen) = f.on(&session_removed(LOGIND_OWNER, "8"));
        assert!(seen.is_empty(), "{seen:?}");
    }

    /// A login told before the daemon started again, as the ids kept for the
    /// boot say, is kept for its end but not told again as found open; one
    /// opened in the gap is; and an id logind no longer lists is let go.
    #[test]
    fn a_login_told_before_a_restart_is_not_told_again() {
        let mut f = Follower::default().with_told(["7".to_owned(), "3".to_owned()]);
        let (more, _) = sign_in(&mut f, &["7", "9"]);
        let gets: Vec<&Message> = more.iter().filter(|m| m.fields.member.as_deref() == Some("GetAll")).collect();
        assert_eq!(gets.len(), 2);
        let mut told = Vec::new();
        for g in gets {
            let leader = if g.fields.path.as_deref().is_some_and(|p| p.ends_with("/7")) { 700 } else { 900 };
            told.extend(f.on(&reply(LOGIND_OWNER, g.serial, &props(true, "10.1.1.9", "sshd", leader))).1);
        }
        assert!(matches!(told.as_slice(), [Seen::Login(x)] if x.id == "9" && x.found), "{told:?}");
        assert_eq!(f.kept(), 2);
        assert!(f.take_told_changed());
        assert_eq!(f.told_ids(), ["7".to_owned(), "9".to_owned()].into_iter().collect::<BTreeSet<_>>(), "3 is no longer listed");
        // 7's end is told, from the kept facts, and 7 let go.
        let (_, seen) = f.on(&session_removed(LOGIND_OWNER, "7"));
        assert!(matches!(seen.as_slice(), [Seen::Logout(x)] if x.id == "7"), "{seen:?}");
        assert!(!f.told_ids().contains("7"));
    }

    /// The ids told are kept for the boot in a file of root's, read back only
    /// for the same boot, each a session's id, at most MAX_TOLD.
    #[test]
    fn the_ids_told_are_kept_for_the_boot() {
        let ids: BTreeSet<String> = ["7", "c2", "12"].into_iter().map(str::to_owned).collect();
        let text = told_text("b1", &ids);
        assert_eq!(parse_told(&text, "b1"), ids);
        assert!(parse_told(&text, "b2").is_empty(), "another boot's ids are not this boot's");
        assert_eq!(parse_told("boot b1\n7\n../x\n\nlong-id-with-spaces here\n", "b1"), ["7".to_owned()].into_iter().collect::<BTreeSet<_>>());
        let many: String = std::iter::once("boot b1".to_owned()).chain((0..MAX_TOLD + 10).map(|i| i.to_string())).collect::<Vec<_>>().join("\n");
        assert_eq!(parse_told(&many, "b1").len(), MAX_TOLD);
    }

    /// A leader is taken as the session's only where its audit session is the
    /// session's, or, where logind gives none, for a session seen opening
    /// rather than found later.
    #[test]
    fn a_leader_is_the_sessions_only_by_its_audit_session() {
        assert!(leader_matches(12, Some("12"), true));
        assert!(!leader_matches(12, Some("13"), true), "another login's process under the number");
        assert!(!leader_matches(12, None, false), "its audit session unread");
        assert!(!leader_matches(0, Some("4294967295"), true), "found later, with nothing to check");
        assert!(leader_matches(0, None, false), "seen opening, with nothing to check");
    }

    /// A read that waits past the follower's time with nothing of a message
    /// read is idle, and the follower then reads logind's sessions again; one
    /// that stops inside a message is broken.
    #[test]
    fn an_idle_follower_reads_the_sessions_again() {
        struct Waits(Vec<u8>);
        impl std::io::Read for Waits {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0.is_empty() {
                    return Err(std::io::ErrorKind::WouldBlock.into());
                }
                let n = buf.len().min(self.0.len());
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0.drain(..n);
                Ok(n)
            }
        }
        assert!(matches!(next_frame(&mut Waits(Vec::new())), Ok(Frame::Idle)));
        assert!(next_frame(&mut Waits(vec![b'l', 4, 0, 1])).is_err(), "stopped inside a message");
        let mut f = started();
        let again = f.refresh();
        assert!(again.iter().any(|m| m.fields.member.as_deref() == Some("ListSessions")), "{again:?}");
        assert!(Follower::default().refresh().is_empty(), "logind's owner not known yet");
    }

    /// A loopback login gives one record, with its address, sshd as its service
    /// and the monitor as its leader; its end one more on logout.
    #[test]
    fn a_remote_login_and_its_end_are_each_told_once() {
        let mut f = started();
        let (sent, seen) = f.on(&session_new(LOGIND_OWNER, "7"));
        assert!(seen.is_empty());
        assert_eq!(sent.len(), 1);
        let get = &sent[0];
        assert_eq!(
            (get.fields.destination.as_deref(), get.fields.path.as_deref(), get.fields.member.as_deref()),
            (Some(LOGIND), Some("/org/freedesktop/login1/session/7"), Some("GetAll"))
        );
        assert_eq!(get.args().unwrap(), [Value::Str(SESSION.into())]);
        let (sent, seen) = f.on(&reply(LOGIND_OWNER, get.serial, &props(true, "127.0.0.1", "sshd", 4242)));
        assert!(sent.is_empty());
        let [Seen::Login(facts)] = seen.as_slice() else { panic!("one login: {seen:?}") };
        assert_eq!((facts.remote_host.as_str(), facts.service.as_str(), facts.leader), ("127.0.0.1", "sshd", 4242));
        assert_eq!(f.kept(), 1);
        // The same session's signal again records nothing more.
        let (sent, _) = f.on(&session_new(LOGIND_OWNER, "7"));
        assert!(sent.is_empty(), "a session already recorded is not asked again");
        let (_, seen) = f.on(&session_removed(LOGIND_OWNER, "7"));
        assert!(matches!(seen.as_slice(), [Seen::Logout(f)] if f.id == "7" && f.leader == 4242), "{seen:?}");
        assert_eq!(f.kept(), 0);
        let (_, seen) = f.on(&session_removed(LOGIND_OWNER, "7"));
        assert!(seen.is_empty(), "its end once");
    }

    /// A local session is not recorded, nor its end; nor one that ended
    /// before its facts were read.
    #[test]
    fn a_local_session_and_one_gone_before_it_was_read_are_not_recorded() {
        let mut f = started();
        let (sent, _) = f.on(&session_new(LOGIND_OWNER, "c1"));
        let (_, seen) = f.on(&reply(LOGIND_OWNER, sent[0].serial, &props(false, "", "login", 900)));
        assert!(seen.is_empty());
        let (_, seen) = f.on(&session_removed(LOGIND_OWNER, "c1"));
        assert!(seen.is_empty());
        let (sent, _) = f.on(&session_new(LOGIND_OWNER, "8"));
        let (_, seen) = f.on(&error(LOGIND_OWNER, sent[0].serial));
        assert!(seen.is_empty());
    }

    /// Any process on the system bus may send this one a signal: one not
    /// from logind's own connection is passed over, as is a reply not from
    /// it, one to no call asked, a path outside logind's sessions, and
    /// arguments of the wrong shape. Before logind's owner is known, nothing
    /// counts.
    #[test]
    fn a_hostile_signal_or_reply_is_passed_over() {
        let mut fresh = Follower::default();
        fresh.start();
        let (sent, _) = fresh.on(&session_new(LOGIND_OWNER, "7"));
        assert!(sent.is_empty(), "no owner known yet");
        let mut f = started();
        for m in [
            session_new(":1.66", "7"),
            signal(LOGIND_OWNER, "/somewhere/else", MANAGER, "SessionNew", &[Value::Str("7".into()), Value::Path("/org/freedesktop/login1/session/7".into())]),
            signal(LOGIND_OWNER, MANAGER_PATH, MANAGER, "SessionNew", &[Value::Str("7".into()), Value::Path("/org/freedesktop/login1/user/_7".into())]),
            signal(LOGIND_OWNER, MANAGER_PATH, MANAGER, "SessionNew", &[Value::Str("7".into())]),
            signal(LOGIND_OWNER, MANAGER_PATH, "org.example.Other", "SessionNew", &[Value::Str("7".into()), Value::Path("/org/freedesktop/login1/session/7".into())]),
        ] {
            let (sent, seen) = f.on(&m);
            assert!(sent.is_empty() && seen.is_empty(), "{m:?}");
        }
        let (sent, _) = f.on(&session_new(LOGIND_OWNER, "7"));
        let serial = sent[0].serial;
        let (_, seen) = f.on(&reply(":1.66", serial, &props(true, "10.9.9.9", "sshd", 1)));
        assert!(seen.is_empty(), "a reply from another connection");
        let (_, seen) = f.on(&reply(LOGIND_OWNER, serial + 100, &props(true, "10.9.9.9", "sshd", 1)));
        assert!(seen.is_empty(), "a reply to nothing asked");
        let (_, seen) = f.on(&reply(LOGIND_OWNER, serial, &props(true, "127.0.0.1", "sshd", 4242)));
        assert_eq!(seen.len(), 1, "logind's own reply counts");
        // A removal claimed by another connection ends nothing.
        let (_, seen) = f.on(&session_removed(":1.66", "7"));
        assert!(seen.is_empty() && f.kept() == 1);
        // logind's name taken over by another connection, as at a restart
        // of logind: its signals count from then, the old owner's do not.
        let moved = signal(BUS, BUS_PATH, BUS, "NameOwnerChanged", &[Value::Str(LOGIND.into()), Value::Str(LOGIND_OWNER.into()), Value::Str(":1.70".into())]);
        f.on(&moved);
        let (_, seen) = f.on(&session_removed(LOGIND_OWNER, "7"));
        assert!(seen.is_empty(), "the old owner no longer counts");
        let forged = signal(":1.66", BUS_PATH, BUS, "NameOwnerChanged", &[Value::Str(LOGIND.into()), Value::Str(":1.70".into()), Value::Str(":1.66".into())]);
        f.on(&forged);
        let (_, seen) = f.on(&session_removed(":1.66", "7"));
        assert!(seen.is_empty(), "the bus's own signal alone says who owns the name");
        let (_, seen) = f.on(&session_removed(":1.70", "7"));
        assert_eq!(seen.len(), 1);
    }

    /// The sessions kept for their end, and the calls waiting, are bounded.
    #[test]
    fn what_is_kept_is_bounded() {
        let mut f = started();
        for i in 0..(MAX_KEPT + 3) {
            let id = format!("s{i}");
            let (sent, _) = f.on(&session_new(LOGIND_OWNER, &id));
            f.on(&reply(LOGIND_OWNER, sent[0].serial, &props(true, "127.0.0.1", "sshd", 4242)));
        }
        assert_eq!(f.kept(), MAX_KEPT);
        let (_, seen) = f.on(&session_removed(LOGIND_OWNER, "s0"));
        assert!(seen.is_empty(), "the oldest was let go");
        for i in 0..(MAX_PENDING + 5) {
            f.on(&session_new(LOGIND_OWNER, &format!("p{i}")));
        }
        assert!(f.pending.len() <= MAX_PENDING);
        // A reconnection forgets what was asked, not what was kept.
        f.reconnect();
        assert!(f.pending.is_empty() && f.kept() == MAX_KEPT);
    }

    /// What is sent at the start: Hello first, then the match rules, then
    /// the owner of logind's name.
    #[test]
    fn the_start_signs_on_and_asks_for_loginds_signals() {
        let mut f = Follower::default();
        let sent = f.start();
        let members: Vec<&str> = sent.iter().filter_map(|m| m.fields.member.as_deref()).collect();
        assert_eq!(members, ["Hello", "AddMatch", "AddMatch", "AddMatch", "GetNameOwner"]);
        let rules: Vec<String> = sent.iter().filter(|m| m.fields.member.as_deref() == Some("AddMatch")).map(|m| match &m.args().unwrap()[0] {
            Value::Str(s) => s.clone(),
            v => panic!("{v:?}"),
        }).collect();
        assert!(rules.iter().any(|r| r.contains("member='SessionNew'") && r.contains("sender='org.freedesktop.login1'")), "{rules:?}");
        assert!(rules.iter().any(|r| r.contains("member='SessionRemoved'")), "{rules:?}");
        assert!(rules.iter().any(|r| r.contains("member='NameOwnerChanged'") && r.contains("arg0='org.freedesktop.login1'")), "{rules:?}");
        let serials: Vec<u32> = sent.iter().map(|m| m.serial).collect();
        assert!(serials.windows(2).all(|w| w[0] < w[1]) && serials[0] != 0);
        assert!(sent.iter().all(|m| m.endian == Endian::Little && m.kind == Kind::MethodCall && m.fields.destination.as_deref() == Some(BUS)));
        let _ = Fields::default();
    }

    /// The record: told under R-025, allowed in either mode, its actor the
    /// leader, its target the account, the address and the service.
    #[test]
    fn a_logins_record_is_told_under_r025() {
        let facts = facts_of("7", &props(true, "127.0.0.1", "sshd", 4242)).unwrap();
        for mode in [model::Mode::Enforce, model::Mode::Observe] {
            let r = record("linux-run", 9, mode, &Seen::Login(facts.clone()), crate::procs::token(4242, 3), "/usr/sbin/sshd");
            assert_eq!(r.validate(), Ok(()));
            assert_eq!((r.event, r.would, r.sent, r.rule.as_deref()), (EventKind::NotifyOpensshLogin, model::Verdict::Log, model::Answer::Allow, Some("R-025")));
            assert_eq!((r.actor.pid, r.actor.path.as_str(), r.actor.token.key.generation), (4242, "/usr/sbin/sshd", 3));
            assert_eq!(
                r.target,
                Target::Login {
                    success: true,
                    result: "auth_success".into(),
                    source: "127.0.0.1".into(),
                    source_kind: "ipv4".into(),
                    user: "gfoot".into(),
                    uid: Some(1001),
                    service: Some("sshd".into()),
                    session: Some("7".into()),
                }
            );
            assert!(r.agent.is_none(), "no session starts at a login");
        }
        // Another service's remote login is a remote login of its own kind; one
        // found at a sign-in says so.
        let xrdp = Facts { service: "xrdp-sesman".into(), found: true, ..facts.clone() };
        let r = record("linux-run", 11, model::Mode::Enforce, &Seen::Login(xrdp.clone()), crate::procs::token(4242, 3), "/usr/sbin/xrdp-sesman");
        assert_eq!((r.event, r.validate()), (EventKind::NotifyRemoteLogin, Ok(())));
        assert!(matches!(&r.target, Target::Login { result, service: Some(s), .. } if result == "found_open" && s == "xrdp-sesman"));
        let r = record("linux-run", 12, model::Mode::Enforce, &Seen::Logout(xrdp), crate::procs::token(4242, 3), "");
        assert_eq!(r.event, EventKind::NotifyRemoteLogout);
        assert!(matches!(&r.target, Target::Login { result, .. } if result == "found_ended"));
        let out = record("linux-run", 10, model::Mode::Enforce, &Seen::Logout(facts), crate::procs::token(4242, 3), "/usr/sbin/sshd");
        assert_eq!(out.event, EventKind::NotifyOpensshLogout);
        assert!(matches!(&out.target, Target::Login { result, success: true, .. } if result == "logout"));
        assert_eq!(out.validate(), Ok(()));
        // What came from the client is kept to a bounded length.
        let long = Facts { remote_host: "h".repeat(5000), name: "n".repeat(5000), service: "s".repeat(5000), ..Facts::default() };
        let r = record("r", 1, model::Mode::Enforce, &Seen::Login(long), crate::procs::token(1, 1), "/usr/sbin/sshd");
        assert!(matches!(&r.target, Target::Login { source, user, service: Some(s), .. } if source.len() <= 256 && user.len() <= 256 && s.len() <= 256));
    }
}
