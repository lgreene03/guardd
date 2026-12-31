//! The authentication protocol both ways (the D-Bus Specification,
//! "Authentication Protocol"): the proxy as the server to its client, and
//! as a client to the account's real bus. A plain-text exchange of lines
//! ending `\r\n` after a single nul byte, then `BEGIN`, after which the
//! binary stream of messages starts. Only the `EXTERNAL` mechanism is
//! spoken, the one the specification recommends where credentials pass
//! out of band, as they do on a Unix socket: the client's identity is the
//! account's number, which the proxy has already checked against the
//! kernel's record of who connected. `NEGOTIATE_UNIX_FD` is answered with
//! `ERROR`, so no descriptor is ever passed: neither the notifications nor
//! the Secret Service calls a session may make carry one. Built and tested
//! on every system.

use std::io::{Read, Write};

/// The longest line either side may send, and the most lines one
/// handshake may take. Plans: an `AUTH EXTERNAL` line holding a user's
/// number in hex is under 40 bytes, and a handshake a few lines.
pub const MAX_LINE: usize = 1024;
pub const MAX_LINES: usize = 32;
/// How many refused tries a client is given before it is closed.
pub const MAX_REJECTED: usize = 3;

/// A connection held to one deadline for everything read from it and
/// written to it, so that a handshake sent a byte at a time ends at its
/// deadline, however many reads it takes.
pub struct Within<'a> {
    s: &'a std::os::unix::net::UnixStream,
    until: std::time::Instant,
}

// ---- implementation ----

impl<'a> Within<'a> {
    pub fn new(s: &'a std::os::unix::net::UnixStream, until: std::time::Instant) -> Within<'a> {
        Within { s, until }
    }
}

impl Within<'_> {
    /// The time left, or a timeout once there is none.
    fn left(&self) -> std::io::Result<std::time::Duration> {
        let d = self.until.saturating_duration_since(std::time::Instant::now());
        if d.is_zero() { Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "the handshake's time is up")) } else { Ok(d) }
    }
}

impl Read for Within<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.s.set_read_timeout(Some(self.left()?))?;
        self.s.read(buf)
    }
}

impl Write for Within<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.s.set_write_timeout(Some(self.left()?))?;
        self.s.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The next line of `s`, its `\r\n` taken off, from what `buf` holds first;
/// what comes after it is left in `buf`. Only printable ASCII is a line.
fn next_line<S: Read>(s: &mut S, buf: &mut Vec<u8>) -> Result<String, String> {
    loop {
        if let Some(i) = buf.windows(2).position(|w| w == b"\r\n") {
            let line: Vec<u8> = buf.drain(..i + 2).take(i).collect();
            if !line.iter().all(|b| (0x20..0x7f).contains(b)) {
                return Err("a handshake line that is not printable ASCII".into());
            }
            return String::from_utf8(line).map_err(|_| "a handshake line that is not ASCII".to_owned());
        }
        if buf.len() > MAX_LINE {
            return Err(format!("a handshake line longer than {MAX_LINE} bytes"));
        }
        let mut chunk = [0u8; 512];
        let n = loop {
            match s.read(&mut chunk) {
                Ok(n) => break n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(format!("the handshake could not be read: {e}")),
            }
        };
        if n == 0 {
            return Err("closed during the handshake".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn send<S: Write>(s: &mut S, line: &str) -> Result<(), String> {
    s.write_all(format!("{line}\r\n").as_bytes()).and_then(|()| s.flush()).map_err(|e| format!("the handshake could not be written: {e}"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

/// Whether an `EXTERNAL` identity, as hex, is the account `uid`: empty, for
/// the credentials the connection passed, or its number in decimal.
fn identity_is(hexed: &str, uid: u32) -> bool {
    match unhex(hexed) {
        Some(id) if id.is_empty() => true,
        Some(id) if !id.is_empty() && id.iter().all(u8::is_ascii_digit) && (id.len() == 1 || id[0] != b'0') => {
            std::str::from_utf8(&id).ok().and_then(|t| t.parse::<u32>().ok()) == Some(uid)
        }
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    WaitingForAuth,
    WaitingForData,
    Authenticated,
}

/// What a server knows during one handshake.
struct Served<'g> {
    uid: u32,
    guid: &'g mut dyn FnMut() -> Result<String, String>,
    known: Option<String>,
    rejected: usize,
    state: State,
}

impl Served<'_> {
    /// One more refused try, the client closed once it has had its share.
    fn reject<S: Write>(&mut self, s: &mut S) -> Result<(), String> {
        self.rejected += 1;
        if self.rejected > MAX_REJECTED {
            return Err(format!("the client was refused {} times", self.rejected));
        }
        self.state = State::WaitingForAuth;
        send(s, "REJECTED EXTERNAL")
    }

    /// An identity given: OK once the bus has let the proxy in, its GUID
    /// asked once, or refused.
    fn judge<S: Write>(&mut self, s: &mut S, hexed: &str) -> Result<(), String> {
        if !identity_is(hexed, self.uid) {
            return self.reject(s);
        }
        let g = match &self.known {
            Some(g) => g.clone(),
            None => {
                let g = (self.guid)()?;
                self.known = Some(g.clone());
                g
            }
        };
        self.state = State::Authenticated;
        send(s, &format!("OK {g}"))
    }
}

/// Serve the handshake to a client whose connection the kernel says is the
/// account `uid`'s, which alone it may claim. `guid` reaches the real bus
/// and gives its GUID, asked once, when the client is first accepted, so
/// that a client is told OK only once the bus has let the proxy in. Gives
/// the bytes that came after `BEGIN`, the first of the message stream.
pub fn serve<S: Read + Write>(s: &mut S, uid: u32, mut guid: impl FnMut() -> Result<String, String>) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    while buf.is_empty() {
        let mut first = [0u8; 64];
        match s.read(&mut first) {
            Ok(0) => return Err("closed before the handshake".into()),
            Ok(n) => buf.extend_from_slice(&first[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("the handshake could not be read: {e}")),
        }
    }
    if buf.remove(0) != 0 {
        return Err("the client's first byte was not the nul the protocol starts with".into());
    }
    let mut sv = Served { uid, guid: &mut guid, known: None, rejected: 0, state: State::WaitingForAuth };
    for _ in 0..MAX_LINES {
        let line = next_line(s, &mut buf)?;
        let (command, arg) = line.split_once(' ').unwrap_or((line.as_str(), ""));
        match (sv.state, command) {
            (State::Authenticated, "BEGIN") => return Ok(buf),
            (State::WaitingForAuth, "AUTH") => {
                let mut parts = arg.splitn(2, ' ');
                match (parts.next().filter(|m| !m.is_empty()), parts.next()) {
                    (None, _) => send(s, "REJECTED EXTERNAL")?,
                    (Some("EXTERNAL"), None) => {
                        sv.state = State::WaitingForData;
                        send(s, "DATA")?;
                    }
                    (Some("EXTERNAL"), Some(response)) => sv.judge(s, response)?,
                    (Some(_), _) => sv.reject(s)?,
                }
            }
            (State::WaitingForData, "DATA") => sv.judge(s, arg)?,
            (_, "CANCEL" | "ERROR") => {
                sv.state = State::WaitingForAuth;
                send(s, "REJECTED EXTERNAL")?;
            }
            (State::Authenticated, "NEGOTIATE_UNIX_FD") => send(s, "ERROR Guard's bus proxy passes no file descriptors")?,
            // An unknown command, or one out of place: an error, and the
            // exchange goes on as if it had not come.
            _ => send(s, "ERROR")?,
        }
    }
    Err(format!("a handshake of more than {MAX_LINES} lines"))
}

/// Sign in to a bus as the account `uid`, by `EXTERNAL` with its number,
/// passing no descriptor, and begin. Gives the bus's GUID and anything that
/// came after its OK.
pub fn client<S: Read + Write>(s: &mut S, uid: u32) -> Result<(String, Vec<u8>), String> {
    s.write_all(b"\0").map_err(|e| format!("the bus could not be written to: {e}"))?;
    send(s, &format!("AUTH EXTERNAL {}", hex(uid.to_string().as_bytes())))?;
    let mut buf = Vec::new();
    let line = next_line(s, &mut buf)?;
    match line.strip_prefix("OK ") {
        Some(g) if !g.is_empty() && g.len() <= 64 && g.bytes().all(|b| b.is_ascii_hexdigit()) => {
            send(s, "BEGIN")?;
            Ok((g.to_owned(), buf))
        }
        _ => Err(format!("the bus did not let this account in: it said {line:?}")),
    }
}

// ---- end of implementation ----

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::os::unix::net::UnixStream;

    /// A client's whole side given at once, as a client that pipelines its
    /// lines sends them, and what the server wrote back.
    struct Scripted {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Scripted {
        fn new(input: &[u8]) -> Scripted {
            Scripted { input: Cursor::new(input.to_vec()), output: Vec::new() }
        }
        fn said(&self) -> String {
            String::from_utf8(self.output.clone()).unwrap()
        }
    }

    impl Read for Scripted {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for Scripted {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.output.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    const GUID: &str = "0123456789abcdef0123456789abcdef";

    fn guid() -> Result<String, String> {
        Ok(GUID.to_owned())
    }

    /// A client that sends its handshake a byte at a time,
    /// each in less than the wait for one read, is let go at the one
    /// deadline for the whole handshake.
    #[test]
    fn a_trickling_handshake_is_let_go_at_its_one_deadline() {
        use std::time::{Duration, Instant};
        let (mut peer, s) = UnixStream::pair().unwrap();
        s.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        let trickle = std::thread::spawn(move || {
            for b in b"\0AUTH EXTERNAL 31303030\r\nBEGIN\r\n" {
                if peer.write_all(&[*b]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(60));
            }
        });
        let t = Instant::now();
        let got = serve(&mut Within::new(&s, t + Duration::from_millis(300)), 1000, guid);
        assert!(got.is_err(), "{got:?}");
        assert!(t.elapsed() < Duration::from_millis(900), "let go at its deadline, not after {:?}", t.elapsed());
        drop(s);
        let _ = trickle.join();
    }

    /// libdbus's way: the identity in the AUTH line, fd passing asked for
    /// and refused, BEGIN, and the first message's bytes straight after,
    /// which are handed on.
    #[test]
    fn a_client_signs_in_with_its_own_number_and_its_first_bytes_are_kept() {
        let mut s = Scripted::new(b"\0AUTH EXTERNAL 31303030\r\nNEGOTIATE_UNIX_FD\r\nBEGIN\r\nl\x01\x00\x01rest");
        let left = serve(&mut s, 1000, guid).expect("signed in");
        assert_eq!(left, b"l\x01\x00\x01rest");
        let said = s.said();
        assert!(said.starts_with(&format!("OK {GUID}\r\nERROR ")), "{said:?}");
        assert!(said.ends_with("\r\n") && said.matches("\r\n").count() == 2, "nothing answers BEGIN: {said:?}");
        assert!(!said.contains("AGREE_UNIX_FD"), "no descriptor is ever passed");
    }

    /// sd-bus's way: AUTH EXTERNAL with no identity, its DATA line sent
    /// before the server's challenge came, all of it at once.
    #[test]
    fn a_client_that_sends_its_identity_as_data_and_pipelines_signs_in() {
        let mut s = Scripted::new(b"\0AUTH EXTERNAL\r\nDATA\r\nNEGOTIATE_UNIX_FD\r\nBEGIN\r\n");
        assert_eq!(serve(&mut s, 1000, guid).unwrap(), Vec::<u8>::new());
        let said = s.said();
        assert!(said.starts_with(&format!("DATA\r\nOK {GUID}\r\nERROR")), "{said:?}");
        let mut s = Scripted::new(b"\0AUTH EXTERNAL\r\nDATA 31303030\r\nBEGIN\r\n");
        assert!(serve(&mut s, 1000, guid).is_ok());
        // An AUTH with no mechanism asks which there are.
        let mut s = Scripted::new(b"\0AUTH\r\nAUTH EXTERNAL 31303030\r\nBEGIN\r\n");
        assert!(serve(&mut s, 1000, guid).is_ok());
        assert!(s.said().starts_with("REJECTED EXTERNAL\r\nOK "), "{}", s.said());
    }

    /// Another account's number, a name, bad hex, another mechanism: each
    /// refused; after so many the client is closed. An unknown command or
    /// one out of place is an error, and the exchange goes on.
    #[test]
    fn a_wrong_identity_is_rejected_and_a_client_that_keeps_trying_is_closed() {
        for line in ["AUTH EXTERNAL 31303031", "AUTH EXTERNAL 726f6f74", "AUTH EXTERNAL 3x", "AUTH DBUS_COOKIE_SHA1 31303030", "AUTH ANONYMOUS"] {
            let mut s = Scripted::new(format!("\0{line}\r\nAUTH EXTERNAL 31303030\r\nBEGIN\r\n").as_bytes());
            assert!(serve(&mut s, 1000, guid).is_ok(), "{line}");
            assert!(s.said().starts_with("REJECTED EXTERNAL\r\nOK "), "{line}: {}", s.said());
        }
        let many = "AUTH EXTERNAL 31303031\r\n".repeat(MAX_REJECTED + 1);
        let mut s = Scripted::new(format!("\0{many}AUTH EXTERNAL 31303030\r\nBEGIN\r\n").as_bytes());
        assert!(serve(&mut s, 1000, guid).is_err(), "closed after so many tries");
        assert!(!s.said().contains("OK "));
        let mut s = Scripted::new(b"\0FOOBAR\r\nBEGIN\r\nAUTH EXTERNAL 31303030\r\nBEGIN\r\n");
        assert!(serve(&mut s, 1000, guid).is_ok());
        assert!(s.said().starts_with("ERROR"), "{}", s.said());
        assert_eq!(s.said().matches("ERROR").count(), 2, "BEGIN before OK is an error too");
        // CANCEL after OK starts again; the bus is reached once all the same.
        let mut reached = 0;
        let mut s = Scripted::new(b"\0AUTH EXTERNAL 31303030\r\nCANCEL\r\nAUTH EXTERNAL 31303030\r\nBEGIN\r\n");
        assert!(serve(&mut s, 1000, || {
            reached += 1;
            guid()
        })
        .is_ok());
        assert_eq!(reached, 1);
        assert!(s.said().contains("REJECTED EXTERNAL"), "{}", s.said());
    }

    #[test]
    fn a_handshake_that_is_not_the_protocol_is_refused() {
        let long = format!("\0AUTH EXTERNAL {}\r\n", "3".repeat(MAX_LINE));
        let lines = "ERROR\r\n".repeat(MAX_LINES + 1);
        let cases: [(&str, &[u8]); 6] = [
            ("no nul first", b"AUTH EXTERNAL 31303030\r\nBEGIN\r\n"),
            ("a line past its bound", long.as_bytes()),
            ("a byte that is not ASCII", b"\0AUTH EXTERNAL 3130\xc3\xa9\r\nBEGIN\r\n"),
            ("a nul in a line", b"\0AUTH EXTERNAL\x00 31303030\r\nBEGIN\r\n"),
            ("closed before BEGIN", b"\0AUTH EXTERNAL 31303030\r\n"),
            ("too many lines", lines.as_bytes()),
        ];
        for (why, input) in cases {
            let mut s = Scripted::new(input);
            assert!(serve(&mut s, 1000, guid).is_err(), "{why}: taken");
        }
        // The real bus could not be reached: nothing is OK.
        let mut s = Scripted::new(b"\0AUTH EXTERNAL 31303030\r\nBEGIN\r\n");
        assert!(serve(&mut s, 1000, || Err("no bus".into())).is_err());
        assert!(!s.said().contains("OK"));
    }

    /// The proxy's own sign-in to the bus: its number in hex, the bus's
    /// GUID taken, BEGIN sent; anything but OK refused.
    #[test]
    fn the_proxy_signs_in_to_the_bus_as_its_own_account() {
        let mut s = Scripted::new(format!("OK {GUID}\r\n").as_bytes());
        let (g, left) = client(&mut s, 1000).expect("signed in");
        assert_eq!((g.as_str(), left.len()), (GUID, 0));
        assert_eq!(s.output, b"\0AUTH EXTERNAL 31303030\r\nBEGIN\r\n");
        for answer in ["REJECTED EXTERNAL\r\n", "OK\r\n", "OK xyz\r\n", "DATA\r\n", "ERROR\r\n", ""] {
            let mut s = Scripted::new(answer.as_bytes());
            assert!(client(&mut s, 1000).is_err(), "{answer:?}");
            assert!(!String::from_utf8_lossy(&s.output).contains("BEGIN"), "{answer:?}");
        }
    }

    /// Both sides over a real socket pair, each in its own thread, as the
    /// proxy's server side faces a client and its client side the bus. The
    /// server's thread gives its end back rather than closing it, as the
    /// proxy keeps a connection open after its handshake: closed when
    /// `serve` returned, the client's next write could meet a closed end.
    #[test]
    fn both_sides_meet_over_a_socket() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || (serve(&mut b, 4242, guid), b));
        let (g, _) = client(&mut a, 4242).unwrap();
        assert_eq!(g, GUID);
        a.write_all(b"after").unwrap();
        drop(a);
        // Whatever of the stream came with BEGIN is handed on, the rest
        // read later as messages.
        let (signed_in, mut b) = server.join().unwrap();
        let left = signed_in.expect("signed in");
        assert!(b"after".starts_with(&left), "{left:?}");
        let mut rest = Vec::new();
        b.read_to_end(&mut rest).unwrap();
        assert_eq!([left, rest].concat(), b"after");
    }
}
