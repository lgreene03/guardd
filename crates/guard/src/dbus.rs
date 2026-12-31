//! A small client of the D-Bus session bus, for the notifier on Linux:
//! enough to sign in as this account, say Hello, ask the notification
//! service what it can show, and post one notification, as `notify-send`
//! does (the D-Bus Specification, “Message Protocol” and “Authentication
//! Protocol”; the Desktop Notifications Specification 1.3, “D-Bus
//! Protocol”: `GetCapabilities` and `Notify`). It has no dependency: only
//! method calls and their replies are needed, and that much of the wire
//! format is small. Each post has one time limit for all it reads and
//! writes, and every message read is bounded.
//!
//! With no session bus, as on a machine with no desktop, nothing is posted
//! and the caller is told why; nothing fails beyond that one post.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

/// The notification service's name, its object and its interface.
pub const NOTIFICATIONS: &str = "org.freedesktop.Notifications";
pub const NOTIFICATIONS_PATH: &str = "/org/freedesktop/Notifications";
/// The bus itself.
const BUS: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";
/// The longest reply read, header and body.
pub const MAX_MESSAGE: usize = 1 << 20;
/// How many messages are passed over waiting for a reply, such as the
/// bus's own signals after Hello.
const MAX_SKIPPED: usize = 64;

/// Why a call did not go through.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// No session bus could be reached: no desktop session, as on a
    /// machine with none.
    NoBus(String),
    /// The bus or the service answered with an error, by its name.
    Remote { name: String, message: String },
    /// Anything else: the connection failed, or a reply did not read.
    Failed(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NoBus(why) => write!(f, "no session bus, so no desktop to tell: {why}"),
            Error::Remote { name, message } => write!(f, "{name}: {message}"),
            Error::Failed(why) => write!(f, "{why}"),
        }
    }
}

/// Where a bus listens, from one of its addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    Path(String),
    /// A socket in Linux's abstract namespace.
    Abstract(String),
}

/// The session bus's address: the first of `DBUS_SESSION_BUS_ADDRESS`'s
/// that names a Unix socket, or else `$XDG_RUNTIME_DIR/bus`, where a
/// systemd user session keeps it, or `/run/user/UID/bus`.
pub fn session_address(env: Option<&str>, runtime_dir: Option<&str>, uid: u32) -> Result<Address, String> {
    let runtime = || match runtime_dir.filter(|d| d.starts_with('/')) {
        Some(d) => format!("{}/bus", d.trim_end_matches('/')),
        None => format!("/run/user/{uid}/bus"),
    };
    let Some(env) = env.filter(|e| !e.trim().is_empty()) else {
        return Ok(Address::Path(runtime()));
    };
    for one in env.split(';') {
        let Some(params) = one.trim().strip_prefix("unix:") else {
            continue;
        };
        for kv in params.split(',') {
            let Some((key, value)) = kv.split_once('=') else {
                continue;
            };
            let value = unescape(value).ok_or_else(|| format!("{one:?} is not a bus address"))?;
            match key {
                "path" if value.starts_with('/') => return Ok(Address::Path(value)),
                "path" => return Err(format!("{one:?} names a socket by a path that is not absolute")),
                "abstract" if !value.is_empty() => return Ok(Address::Abstract(value)),
                "runtime" if value == "yes" => return Ok(Address::Path(runtime())),
                _ => {}
            }
        }
    }
    Err(format!("DBUS_SESSION_BUS_ADDRESS ({env:?}) names no Unix socket"))
}

/// A bus address's value with each `%XX` read as the byte it stands for.
fn unescape(v: &str) -> Option<String> {
    let bytes = v.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// `s` with `&`, `<` and `>` written as XML entities, for a body a server
/// reads as markup.
pub fn escape_markup(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out
}

/// A message being written, little-endian. Alignment is from the start of
/// the message, and a body starts on an eight-byte boundary, so a body
/// written on its own aligns as it will in the message.
struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn new() -> Writer {
        Writer { buf: Vec::new() }
    }

    fn pad(&mut self, n: usize) {
        while !self.buf.len().is_multiple_of(n) {
            self.buf.push(0);
        }
    }

    fn byte(&mut self, b: u8) {
        self.buf.push(b);
    }

    fn u32(&mut self, v: u32) {
        self.pad(4);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn i32(&mut self, v: i32) {
        self.pad(4);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// A string or an object path: its length, its bytes, a nul. A nul in
    /// it, which D-Bus forbids, is dropped.
    fn string(&mut self, s: &str) {
        let bytes: Vec<u8> = s.bytes().filter(|b| *b != 0).collect();
        self.u32(bytes.len() as u32);
        self.buf.extend_from_slice(&bytes);
        self.buf.push(0);
    }

    fn signature(&mut self, s: &str) {
        self.byte(s.len() as u8);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
    }
}

/// The body of a `Notify` call, `susssasa{sv}i`: from `app`, replacing no
/// notification, with no icon, no action and no hint, shown for as long as
/// the server's own settings say.
pub fn notify_body(app: &str, summary: &str, body: &str) -> Vec<u8> {
    let mut w = Writer::new();
    w.string(app);
    w.u32(0);
    w.string("");
    w.string(summary);
    w.string(body);
    // No action: an empty `as`, its length then padding to a string's four.
    w.u32(0);
    w.pad(4);
    // No hint: an empty `a{sv}`, its length then padding to an entry's eight.
    w.u32(0);
    w.pad(8);
    w.i32(-1);
    w.buf
}

/// The header fields this client writes, by code (the D-Bus
/// Specification, “Header Fields”).
const PATH: u8 = 1;
const INTERFACE: u8 = 2;
const MEMBER: u8 = 3;
const ERROR_NAME: u8 = 4;
const REPLY_SERIAL: u8 = 5;
const DESTINATION: u8 = 6;
const SIGNATURE: u8 = 8;

/// A method call to `destination`, numbered `serial`.
pub fn method_call(serial: u32, destination: &str, path: &str, interface: &str, member: &str, signature: &str, body: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    // Little-endian, a method call, no flag, protocol version 1.
    w.byte(b'l');
    w.byte(1);
    w.byte(0);
    w.byte(1);
    w.u32(body.len() as u32);
    w.u32(serial);
    // The header fields, `a(yv)`: their length, then each on an eight-byte
    // boundary, as a struct is.
    let at = w.buf.len();
    w.u32(0);
    w.pad(8);
    let start = w.buf.len();
    let field = |w: &mut Writer, code: u8, kind: &str, value: &str| {
        w.pad(8);
        w.byte(code);
        w.signature(kind);
        match kind {
            "g" => w.signature(value),
            _ => w.string(value),
        }
    };
    field(&mut w, PATH, "o", path);
    if !destination.is_empty() {
        field(&mut w, DESTINATION, "s", destination);
    }
    if !interface.is_empty() {
        field(&mut w, INTERFACE, "s", interface);
    }
    field(&mut w, MEMBER, "s", member);
    if !signature.is_empty() {
        field(&mut w, SIGNATURE, "g", signature);
    }
    let len = (w.buf.len() - start) as u32;
    w.buf[at..at + 4].copy_from_slice(&len.to_le_bytes());
    w.pad(8);
    w.buf.extend_from_slice(body);
    w.buf
}

/// A message being read, in its own byte order, aligned from its start.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    big: bool,
}

impl<'a> Reader<'a> {
    fn align(&mut self, n: usize) -> Option<()> {
        self.pos = self.pos.div_ceil(n) * n;
        (self.pos <= self.buf.len()).then_some(())
    }

    fn byte(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn u32(&mut self) -> Option<u32> {
        self.align(4)?;
        let b: [u8; 4] = self.buf.get(self.pos..self.pos + 4)?.try_into().ok()?;
        self.pos += 4;
        Some(if self.big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) })
    }

    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let b = self.buf.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        // The nul after a string or a signature.
        (self.byte()? == 0).then_some(b)
    }

    fn string(&mut self) -> Option<String> {
        let n = self.u32()? as usize;
        String::from_utf8(self.bytes(n)?.to_vec()).ok()
    }

    fn signature(&mut self) -> Option<String> {
        let n = self.byte()? as usize;
        String::from_utf8(self.bytes(n)?.to_vec()).ok()
    }
}

/// A message read whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// 1 a method call, 2 a method's return, 3 an error, 4 a signal.
    pub kind: u8,
    pub serial: u32,
    pub reply_serial: Option<u32>,
    pub error_name: Option<String>,
    pub signature: String,
    pub body: Vec<u8>,
    pub big_endian: bool,
}

/// Read one message from `r`, at most [`MAX_MESSAGE`] bytes.
pub fn read_message(r: &mut impl Read) -> Result<Message, String> {
    let mut head = [0u8; 16];
    r.read_exact(&mut head).map_err(|e| format!("reading a message: {e}"))?;
    let big = match head[0] {
        b'l' => false,
        b'B' => true,
        other => return Err(format!("a message in no byte order D-Bus knows ({other:#x})")),
    };
    let word = |at: usize| {
        let b: [u8; 4] = head[at..at + 4].try_into().unwrap_or([0; 4]);
        (if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) }) as usize
    };
    let (body_len, serial, fields_len) = (word(4), word(8) as u32, word(12));
    let header_len = (16 + fields_len).div_ceil(8) * 8;
    if header_len.saturating_add(body_len) > MAX_MESSAGE {
        return Err(format!("a message of {} bytes, more than the {MAX_MESSAGE} read", header_len.saturating_add(body_len)));
    }
    let mut rest = vec![0u8; header_len - 16 + body_len];
    r.read_exact(&mut rest).map_err(|e| format!("reading a message: {e}"))?;
    let mut buf = head.to_vec();
    buf.extend_from_slice(&rest);
    let mut m = Message {
        kind: head[1],
        serial,
        reply_serial: None,
        error_name: None,
        signature: String::new(),
        body: buf[header_len..].to_vec(),
        big_endian: big,
    };
    let mut f = Reader { buf: &buf[..16 + fields_len], pos: 16, big };
    let bad = || "a message's header fields do not read".to_owned();
    while f.pos < 16 + fields_len {
        f.align(8).ok_or_else(bad)?;
        if f.pos >= 16 + fields_len {
            break;
        }
        let code = f.byte().ok_or_else(bad)?;
        let kind = f.signature().ok_or_else(bad)?;
        match kind.as_str() {
            "u" => {
                let v = f.u32().ok_or_else(bad)?;
                if code == REPLY_SERIAL {
                    m.reply_serial = Some(v);
                }
            }
            "s" | "o" => {
                let v = f.string().ok_or_else(bad)?;
                if code == ERROR_NAME {
                    m.error_name = Some(v);
                }
            }
            "g" => {
                let v = f.signature().ok_or_else(bad)?;
                if code == SIGNATURE {
                    m.signature = v;
                }
            }
            "y" => {
                f.byte().ok_or_else(bad)?;
            }
            _ => return Err(format!("a header field of a type this client does not read ({kind:?})")),
        }
    }
    Ok(m)
}

impl Message {
    fn body_reader(&self) -> Reader<'_> {
        Reader { buf: &self.body, pos: 0, big: self.big_endian }
    }

    /// The body as one string, `s`, as an error's message is.
    pub fn first_string(&self) -> Option<String> {
        self.signature.starts_with('s').then(|| self.body_reader().string()).flatten()
    }

    /// The body as an array of strings, `as`, as `GetCapabilities` answers.
    pub fn strings(&self) -> Option<Vec<String>> {
        if self.signature != "as" {
            return None;
        }
        let mut r = self.body_reader();
        let len = r.u32()? as usize;
        r.align(4)?;
        let end = r.pos.checked_add(len)?;
        let mut out = Vec::new();
        while r.pos < end {
            out.push(r.string()?);
        }
        Some(out)
    }

    /// The body as one `u32`, as `Notify` answers with its id.
    pub fn first_u32(&self) -> Option<u32> {
        self.signature.starts_with('u').then(|| self.body_reader().u32()).flatten()
    }
}

/// A connection to a bus, signed in and greeted, every read and write of
/// which ends by one deadline.
pub struct Bus {
    stream: UnixStream,
    serial: u32,
    deadline: Instant,
}

/// The bus's stream, which never blocks: each read and write that would
/// waits with `poll(2)` for the time left before one deadline, and fails
/// once it has passed, so a bus that sends a byte just inside each read's
/// time holds a post no longer than its whole limit. No socket time limit is
/// set, which macOS refuses on a socket whose peer has closed, unread data and
/// all.
struct Timed<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

impl Timed<'_> {
    /// Wait until the stream is ready for `events`, or the deadline.
    fn wait(&self, events: libc::c_short) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let left = self.deadline.saturating_duration_since(Instant::now());
        let late = || io::Error::new(io::ErrorKind::TimedOut, "the session bus took too long");
        if left.is_zero() {
            return Err(late());
        }
        let mut fd = libc::pollfd { fd: self.stream.as_raw_fd(), events, revents: 0 };
        let ms = libc::c_int::try_from(left.as_millis().max(1)).unwrap_or(libc::c_int::MAX);
        // SAFETY: one pollfd of this stream's own descriptor, which outlives
        // the call; only its revents is written.
        match unsafe { libc::poll(&mut fd, 1, ms) } {
            0 => Err(late()),
            n if n < 0 => {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted { Ok(()) } else { Err(e) }
            }
            _ => Ok(()),
        }
    }
}

impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match (&mut &*self.stream).read(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.wait(libc::POLLIN)?,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                other => return other,
            }
        }
    }
}

impl Write for Timed<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            match (&mut &*self.stream).write(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.wait(libc::POLLOUT)?,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                other => return other,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Read one line of the authentication exchange, to its `\r\n`, a byte at
/// a time so that nothing past it is read; at most 512 bytes.
fn auth_line(s: &mut impl Read) -> io::Result<String> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    while !line.ends_with(b"\r\n") {
        if line.len() > 512 {
            return Err(io::Error::other("the bus's answer to the sign-in is too long"));
        }
        s.read_exact(&mut b)?;
        line.push(b[0]);
    }
    line.truncate(line.len() - 2);
    Ok(String::from_utf8_lossy(&line).into_owned())
}

impl Bus {
    /// Connect to `address`, sign in as `uid` with the `EXTERNAL`
    /// mechanism, which the bus checks against the credentials the kernel
    /// gives it for the connection, and say Hello; this and every call on
    /// the connection after it end within `timeout` of now, all together.
    pub fn connect(address: &Address, uid: u32, timeout: Duration) -> Result<Bus, Error> {
        let deadline = Instant::now() + timeout;
        let stream = match address {
            Address::Path(p) => UnixStream::connect(p).map_err(|e| Error::NoBus(format!("{p}: {e}")))?,
            #[cfg(target_os = "linux")]
            Address::Abstract(name) => {
                use std::os::linux::net::SocketAddrExt;
                let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())
                    .map_err(|e| Error::NoBus(format!("@{name}: {e}")))?;
                UnixStream::connect_addr(&addr).map_err(|e| Error::NoBus(format!("@{name}: {e}")))?
            }
            #[cfg(not(target_os = "linux"))]
            Address::Abstract(name) => return Err(Error::NoBus(format!("@{name}: abstract sockets are Linux's alone"))),
        };
        let failed = |e: io::Error| Error::Failed(format!("signing in to the session bus: {e}"));
        stream.set_nonblocking(true).map_err(failed)?;
        let mut bus = Bus { stream, serial: 0, deadline };
        let hex: String = uid.to_string().bytes().map(|b| format!("{b:02x}")).collect();
        bus.timed().write_all(format!("\0AUTH EXTERNAL {hex}\r\n").as_bytes()).map_err(failed)?;
        let answer = auth_line(&mut bus.timed()).map_err(failed)?;
        if !answer.starts_with("OK ") {
            return Err(Error::Failed(format!("the session bus refused the sign-in: {answer:?}")));
        }
        bus.timed().write_all(b"BEGIN\r\n").map_err(failed)?;
        bus.call(BUS, BUS_PATH, BUS, "Hello", "", &[])?;
        Ok(bus)
    }

    fn timed(&self) -> Timed<'_> {
        Timed { stream: &self.stream, deadline: self.deadline }
    }

    /// Call `member` and wait for its reply, passing over any other
    /// message, such as the bus's signals.
    pub fn call(&mut self, destination: &str, path: &str, interface: &str, member: &str, signature: &str, body: &[u8]) -> Result<Message, Error> {
        self.serial += 1;
        let serial = self.serial;
        let msg = method_call(serial, destination, path, interface, member, signature, body);
        self.timed().write_all(&msg).map_err(|e| Error::Failed(format!("calling {member}: {e}")))?;
        for _ in 0..MAX_SKIPPED {
            let m = read_message(&mut self.timed()).map_err(|e| Error::Failed(format!("{member}'s reply: {e}")))?;
            if m.reply_serial != Some(serial) {
                continue;
            }
            return match m.kind {
                2 => Ok(m),
                3 => Err(Error::Remote {
                    name: m.error_name.clone().unwrap_or_else(|| "an error".to_owned()),
                    message: m.first_string().unwrap_or_default(),
                }),
                other => Err(Error::Failed(format!("{member} was answered with a message of type {other}"))),
            };
        }
        Err(Error::Failed(format!("no reply to {member} among {MAX_SKIPPED} messages")))
    }
}

/// Post one notification on the session bus that `address` names, as
/// `uid`, from Guard. Its body is escaped as markup, which a server that
/// shows markup reads as XML (the Desktop Notifications Specification,
/// “Markup”), so a name a session chose cannot make a link or bold text in
/// Guard's words; only a server that says it shows no markup is given the
/// text as it is. Gives the notification's id.
pub fn notify_at(address: &Address, uid: u32, title: &str, body: &str, timeout: Duration) -> Result<u32, Error> {
    let mut bus = Bus::connect(address, uid, timeout)?;
    let caps = bus.call(NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "GetCapabilities", "", &[]).ok().and_then(|m| m.strings());
    let markup = caps.is_none_or(|c| c.iter().any(|c| c == "body-markup"));
    let body = if markup { escape_markup(body) } else { body.to_owned() };
    let reply = bus.call(NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "Notify", "susssasa{sv}i", &notify_body("Guard", title, &body))?;
    Ok(reply.first_u32().unwrap_or(0))
}

/// Post one notification on this account's session bus, as the notifier
/// does on Linux: found from `DBUS_SESSION_BUS_ADDRESS`, or where a systemd
/// user session keeps it.
pub fn notify(title: &str, body: &str, timeout: Duration) -> Result<u32, Error> {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let env = std::env::var("DBUS_SESSION_BUS_ADDRESS").ok();
    let runtime = std::env::var("XDG_RUNTIME_DIR").ok();
    let address = session_address(env.as_deref(), runtime.as_deref(), uid).map_err(Error::NoBus)?;
    notify_at(&address, uid, title, body, timeout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn the_session_bus_is_found_as_a_systemd_user_session_names_it() {
        assert_eq!(session_address(Some("unix:path=/run/user/1000/bus"), None, 1000), Ok(Address::Path("/run/user/1000/bus".into())));
        assert_eq!(
            session_address(Some("unix:path=/tmp/a%2cb,guid=0123abcd"), None, 1000),
            Ok(Address::Path("/tmp/a,b".into())),
            "a value is percent-escaped, and guid is passed over"
        );
        assert_eq!(session_address(Some("unix:abstract=/tmp/dbus-XYZ,guid=1"), None, 1000), Ok(Address::Abstract("/tmp/dbus-XYZ".into())));
        assert_eq!(
            session_address(Some("tcp:host=localhost,port=1;unix:path=/run/b"), None, 1000),
            Ok(Address::Path("/run/b".into())),
            "the first that names a Unix socket"
        );
        assert_eq!(session_address(Some("unix:runtime=yes"), Some("/run/user/7"), 7), Ok(Address::Path("/run/user/7/bus".into())));
        assert_eq!(session_address(None, Some("/run/user/1000"), 1000), Ok(Address::Path("/run/user/1000/bus".into())));
        assert_eq!(session_address(None, None, 1000), Ok(Address::Path("/run/user/1000/bus".into())));
        assert!(session_address(Some("tcp:host=localhost,port=1"), None, 1000).is_err());
        assert!(session_address(Some("unix:path=relative"), None, 1000).is_err());
    }

    #[test]
    fn markup_is_escaped_whole() {
        assert_eq!(escape_markup("a<b href=\"x\">&c</b>"), "a&lt;b href=\"x\"&gt;&amp;c&lt;/b&gt;");
        assert_eq!(escape_markup("~/.aws/credentials"), "~/.aws/credentials");
    }

    /// The body of `Notify` byte by byte, worked by hand from the D-Bus
    /// Specification's marshalling rules: each string its length, bytes and
    /// a nul, aligned to four; an empty array its length 0, then padding to
    /// its element's alignment, eight for `a{sv}`'s dictionary entries.
    #[test]
    fn a_notifys_body_is_marshalled_as_the_specification_says() {
        let want: Vec<u8> = [
            &[1, 0, 0, 0, b'G', 0, 0, 0][..], // app_name "G", padded
            &[0, 0, 0, 0],                    // replaces_id 0
            &[0, 0, 0, 0, 0, 0, 0, 0],        // app_icon "", padded
            &[1, 0, 0, 0, b'T', 0, 0, 0],     // summary "T", padded
            &[1, 0, 0, 0, b'B', 0, 0, 0],     // body "B", padded
            &[0, 0, 0, 0],                    // actions: none
            &[0, 0, 0, 0, 0, 0, 0, 0],        // hints: none, padded to eight
            &[0xff, 0xff, 0xff, 0xff],        // expire_timeout -1
        ]
        .concat();
        assert_eq!(notify_body("G", "T", "B"), want);
    }

    /// A method call reads back as it was written: its header fields, its
    /// body on an eight-byte boundary, its length whole.
    #[test]
    fn a_method_call_reads_back_whole() {
        let body = notify_body("Guard", "Blocked a Read of Your AWS Credentials", "cat tried to open ~/.aws/credentials.");
        let msg = method_call(7, NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS, "Notify", "susssasa{sv}i", &body);
        assert_eq!(&msg[..4], &[b'l', 1, 0, 1]);
        assert_eq!(u32::from_le_bytes(msg[4..8].try_into().unwrap()) as usize, body.len());
        assert_eq!(u32::from_le_bytes(msg[8..12].try_into().unwrap()), 7);
        assert!(msg.ends_with(&body) && (msg.len() - body.len()).is_multiple_of(8));
        let read = read_message(&mut msg.as_slice()).expect("reads");
        assert_eq!((read.kind, read.serial, read.signature.as_str(), read.body), (1, 7, "susssasa{sv}i", body));
        let hello = method_call(1, BUS, BUS_PATH, BUS, "Hello", "", &[]);
        let read = read_message(&mut hello.as_slice()).expect("reads");
        assert_eq!((read.kind, read.signature.as_str(), read.body.len()), (1, "", 0));
    }

    /// A reply in either byte order, from the bus or the service.
    #[test]
    fn replies_read_in_either_byte_order() {
        // A big-endian error, written by hand: type 3, serial 9, replying
        // to 2, named, with a message.
        let mut be = vec![b'B', 3, 0, 1];
        let name = b"org.freedesktop.DBus.Error.ServiceUnknown";
        let text = b"no such name";
        let mut fields = Vec::new();
        // ERROR_NAME, a string.
        fields.extend_from_slice(&[4, 1, b's', 0]);
        fields.extend_from_slice(&(name.len() as u32).to_be_bytes());
        fields.extend_from_slice(name);
        fields.push(0);
        while (16 + fields.len()) % 8 != 0 {
            fields.push(0);
        }
        // REPLY_SERIAL, a u32.
        fields.extend_from_slice(&[5, 1, b'u', 0]);
        fields.extend_from_slice(&2u32.to_be_bytes());
        while (16 + fields.len()) % 8 != 0 {
            fields.push(0);
        }
        // SIGNATURE, s.
        fields.extend_from_slice(&[8, 1, b'g', 0, 1, b's', 0]);
        let mut body = (text.len() as u32).to_be_bytes().to_vec();
        body.extend_from_slice(text);
        body.push(0);
        be.extend_from_slice(&(body.len() as u32).to_be_bytes());
        be.extend_from_slice(&9u32.to_be_bytes());
        be.extend_from_slice(&(fields.len() as u32).to_be_bytes());
        be.extend_from_slice(&fields);
        while be.len() % 8 != 0 {
            be.push(0);
        }
        be.extend_from_slice(&body);
        let m = read_message(&mut be.as_slice()).expect("reads");
        assert_eq!((m.kind, m.serial, m.reply_serial, m.error_name.as_deref()), (3, 9, Some(2), Some("org.freedesktop.DBus.Error.ServiceUnknown")));
        assert_eq!(m.first_string().as_deref(), Some("no such name"));
        // Cut short, or claiming more than is allowed: refused, not waited on.
        assert!(read_message(&mut &be[..be.len() - 1]).is_err());
        let mut huge = be.clone();
        huge[4..8].copy_from_slice(&(MAX_MESSAGE as u32 + 1).to_be_bytes());
        assert!(read_message(&mut huge.as_slice()).is_err());
    }

    /// A stand-in bus, on a socket of its own: it signs the client in,
    /// answers Hello and then a signal it was not asked for, says it shows
    /// markup, and keeps what `Notify` was sent.
    fn stand_in_bus(name: &str, markup: bool) -> (std::path::PathBuf, std::thread::JoinHandle<(String, Vec<u8>)>) {
        let dir = std::env::temp_dir().join(format!("guard-dbus-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bus");
        let listener = UnixListener::bind(&path).unwrap();
        let handle = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut auth = Vec::new();
            let mut b = [0u8; 1];
            while !auth.ends_with(b"\r\n") {
                s.read_exact(&mut b).unwrap();
                auth.push(b[0]);
            }
            s.write_all(b"OK 0123456789abcdef0123456789abcdef\r\n").unwrap();
            let mut begin = Vec::new();
            while !begin.ends_with(b"\r\n") {
                s.read_exact(&mut b).unwrap();
                begin.push(b[0]);
            }
            assert_eq!(begin, b"BEGIN\r\n");
            // A method's return, numbered `serial`, replying to `to`.
            let reply = |serial: u32, to: u32, sig: &str, body: &[u8]| {
                let mut w = Writer::new();
                w.byte(b'l');
                w.byte(2);
                w.byte(0);
                w.byte(1);
                w.u32(body.len() as u32);
                w.u32(serial);
                let at = w.buf.len();
                w.u32(0);
                w.pad(8);
                let start = w.buf.len();
                w.pad(8);
                w.byte(5);
                w.signature("u");
                w.u32(to);
                if !sig.is_empty() {
                    w.pad(8);
                    w.byte(8);
                    w.signature("g");
                    w.signature(sig);
                }
                let len = (w.buf.len() - start) as u32;
                w.buf[at..at + 4].copy_from_slice(&len.to_le_bytes());
                w.pad(8);
                w.buf.extend_from_slice(body);
                w.buf
            };
            let hello = read_message(&mut s).unwrap();
            let mut name = Writer::new();
            name.string(":1.42");
            s.write_all(&reply(1, hello.serial, "s", &name.buf)).unwrap();
            // A signal, NameAcquired, which the client passes over.
            let mut signal = method_call(2, ":1.42", BUS_PATH, BUS, "NameAcquired", "s", &name.buf);
            signal[1] = 4;
            s.write_all(&signal).unwrap();
            let caps = read_message(&mut s).unwrap();
            let mut list = Writer::new();
            let mut items = Writer::new();
            for c in if markup { &["body", "body-markup"][..] } else { &["body"][..] } {
                items.string(c);
            }
            list.u32(items.buf.len() as u32);
            list.buf.extend_from_slice(&items.buf);
            s.write_all(&reply(3, caps.serial, "as", &list.buf)).unwrap();
            let notify = read_message(&mut s).unwrap();
            let mut id = Writer::new();
            id.u32(7);
            s.write_all(&reply(4, notify.serial, "u", &id.buf)).unwrap();
            (String::from_utf8_lossy(&auth).into_owned(), notify.body)
        });
        (path, handle)
    }

    #[test]
    fn a_notification_is_posted_through_a_bus_that_signs_the_account_in() {
        for markup in [true, false] {
            let (path, server) = stand_in_bus(if markup { "markup" } else { "plain" }, markup);
            let id = notify_at(&Address::Path(path.to_str().unwrap().into()), 1000, "Blocked a Read", "cat tried to open ~/<b>x</b>.", Duration::from_secs(5));
            assert_eq!(id, Ok(7));
            let (auth, body) = server.join().unwrap();
            // AUTH EXTERNAL with the user's number, "1000", in hex.
            assert_eq!(auth, "\0AUTH EXTERNAL 31303030\r\n");
            let text = if markup { "cat tried to open ~/&lt;b&gt;x&lt;/b&gt;." } else { "cat tried to open ~/<b>x</b>." };
            assert_eq!(body, notify_body("Guard", "Blocked a Read", text), "markup {markup}");
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
        }
    }

    /// A bus that sends a byte just inside each read's limit holds a post
    /// no longer than its one time limit.
    #[test]
    fn a_bus_that_trickles_holds_a_post_no_longer_than_its_limit() {
        let dir = std::env::temp_dir().join(format!("guard-dbus-trickle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bus");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            // An answer to the sign-in that never ends, a byte each 150 ms.
            for _ in 0..40 {
                if s.write_all(b"O").is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(150));
            }
        });
        let began = std::time::Instant::now();
        let posted = notify_at(&Address::Path(path.to_str().unwrap().into()), 1000, "t", "b", Duration::from_millis(500));
        let took = began.elapsed();
        assert!(matches!(posted, Err(Error::Failed(_))), "{posted:?}");
        assert!(took < Duration::from_secs(2), "given up at the post's limit, not at each read's: {took:?}");
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// No bus at all, as on a machine with no desktop: said, at once.
    #[test]
    fn with_no_bus_nothing_is_posted_and_why_is_said() {
        let missing = Address::Path("/nonexistent/guard-test/bus".into());
        let started = std::time::Instant::now();
        let e = notify_at(&missing, 1000, "t", "b", Duration::from_secs(5)).unwrap_err();
        assert!(matches!(e, Error::NoBus(_)), "{e:?}");
        assert!(e.to_string().starts_with("no session bus, so no desktop to tell"), "{e}");
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
