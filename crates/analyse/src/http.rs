//! A small HTTP/1.1 client for the model server on this Mac, and nothing
//! else.
//!
//! It sends one `POST` with a JSON body and a `Content-Length`, and reads one
//! response framed by `Content-Length`, by chunked transfer coding, or by the
//! server closing the connection (RFC 9112, section 6.3, points 4, 6 and 8).
//! A response with both a `Transfer-Encoding` and a `Content-Length` is
//! refused, as point 3 says it ought to be, and so is any transfer coding
//! but chunked alone, which this client never asks for. There is no TLS,
//! because it only ever talks over loopback.
//!
//! The server is named by a numeric loopback address, in 127.0.0.0/8 or ::1
//! (on Linux, 127.0.0.0/8 alone, which is all its unit lets through),
//! never by a host name, so there is no resolver to wait on and no choice of
//! address family: `localhost` resolves to `::1` first on macOS, where a
//! server listening on IPv4 alone leaves that port free for anyone. The
//! connected socket's peer must be exactly that address. Loopback alone
//! authenticates nothing, so before a byte is sent the process holding the
//! server's end of the connection is identified and checked against the
//! configured server (`crate::peer`).
//!
//! A response is capped in size, and every size read from the server is
//! compared with what is left of the cap without any addition that could
//! overflow. Every connect, check, write and read is bounded by the call's
//! deadline.

use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::Instant;

use crate::peer::{self, Expected, Refused};

/// The most a response's status line and headers may hold.
pub const MAX_HEADER_BYTES: u64 = 16 * 1024;

/// The most one chunk-size line may hold.
const MAX_CHUNK_LINE: u64 = 1024;

/// The most hexadecimal digits a chunk size may have: sixteen fill a u64.
const MAX_CHUNK_DIGITS: usize = 16;

/// Whether this build names a server by `::1`. Linux does not: the analyser's
/// unit lets 127.0.0.0/8 through and no other address (`IPAddressAllow`), so
/// a server named by `::1` would fail every call in the sandbox with no word
/// of why, and a configuration that names one is refused when it is read.
pub const V6_LOOPBACK: bool = cfg!(not(target_os = "linux"));

/// A model server's address: a numeric loopback address and a port, nothing
/// more. The path is the backend's to choose.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// An IPv4 or IPv6 address, without the brackets an IPv6 address has in
    /// a URL.
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    /// The host and port as a `Host` header and a URL write them.
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// The one address the host names, if it is a numeric address on
    /// loopback.
    pub fn addr(&self) -> Result<SocketAddr, String> {
        self.addr_with(V6_LOOPBACK)
    }

    /// [`Endpoint::addr`], with `::1` taken or refused as `v6` says.
    pub fn addr_with(&self, v6: bool) -> Result<SocketAddr, String> {
        let ip: IpAddr = self.host.parse().map_err(|_| {
            format!(
                "host {:?} is not a numeric address; name the server by its loopback address, such as 127.0.0.1 or [::1], never by a host name",
                self.host
            )
        })?;
        if ip == IpAddr::V6(Ipv6Addr::LOCALHOST) && !v6 {
            return Err(
                "host ::1 is not taken here: the analyser's service lets 127.0.0.0/8 through and no other address, so name the server as 127.0.0.1".to_owned(),
            );
        }
        if !is_loopback(ip) {
            return Err(format!(
                "host {ip} is not on loopback; the analyser talks only to a server on this Mac (127.0.0.0/8 or ::1)"
            ));
        }
        Ok(SocketAddr::new(ip, self.port))
    }
}

/// The model server: where it listens, and who must hold the other end of a
/// connection there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    pub endpoint: Endpoint,
    pub identity: Expected,
    /// Tests only: no identity check, for a test server in this process.
    #[cfg(test)]
    anyone: bool,
}

impl Server {
    pub fn new(endpoint: Endpoint, identity: Expected) -> Server {
        Server {
            endpoint,
            identity,
            #[cfg(test)]
            anyone: false,
        }
    }

    /// A server in this test process, which no identity check would pass.
    #[cfg(test)]
    pub(crate) fn anyone(endpoint: Endpoint) -> Server {
        let identity = Expected::with_uid("test", 0, "0000000000", "test").unwrap();
        Server { endpoint, identity, anyone: true }
    }
}

/// `http://ADDRESS[:PORT][/]`, and only that: no user, no path, no query,
/// and an address, never a host name. A backend adds its own path, so a URL
/// naming one would be ambiguous.
pub fn parse_url(url: &str) -> Result<Endpoint, String> {
    parse_url_with(url, V6_LOOPBACK)
}

/// [`parse_url`], with `::1` taken or refused as `v6` says.
pub fn parse_url_with(url: &str, v6: bool) -> Result<Endpoint, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("url {url:?} must start with http:// (the server is on this Mac, so there is no TLS)"))?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() {
        return Err(format!("url {url:?} names no host"));
    }
    if authority.contains(['/', '?', '#', '@']) || authority.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("url {url:?} must be only http://HOST:PORT, with no user, path or query"));
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (host, after) = v6.split_once(']').ok_or_else(|| format!("url {url:?} has an unclosed ["))?;
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':').ok_or_else(|| format!("url {url:?}: expected :PORT after ]"))?),
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h, Some(p)),
            Some(_) => return Err(format!("url {url:?}: an IPv6 address goes in brackets")),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return Err(format!("url {url:?} names no host"));
    }
    let port = match port {
        None => 80,
        Some(p) => p.parse::<u16>().ok().filter(|&p| p != 0).ok_or_else(|| format!("url {url:?}: port {p:?} is not 1 to 65535"))?,
    };
    let ep = Endpoint { host: host.to_owned(), port };
    ep.addr_with(v6).map_err(|e| format!("url {url:?}: {e}"))?;
    Ok(ep)
}

/// Whether an address is on loopback: 127.0.0.0/8 or ::1. An IPv4 address
/// mapped into IPv6 is refused, as is anything else.
pub fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.octets()[0] == 127,
        IpAddr::V6(a) => a == Ipv6Addr::LOCALHOST,
    }
}

/// What went wrong with a request.
#[derive(Debug)]
pub enum HttpError {
    /// The server is not on loopback, by address or by the connected peer.
    NotLoopback(String),
    /// The process at the other end is not the configured server, or could
    /// not be identified. Nothing was sent.
    NotTheServer(String),
    /// No connection could be made.
    Connect(io::Error),
    /// The call's deadline passed.
    Deadline,
    /// The server answered with a status other than 200.
    Status(u16),
    /// The response was larger than allowed.
    TooLarge,
    /// The response was not HTTP/1.1 as this client reads it.
    Malformed(String),
    Io(io::Error),
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::NotLoopback(m) => write!(f, "refused: {m}"),
            HttpError::NotTheServer(m) => write!(f, "refused, nothing sent: {m}"),
            HttpError::Connect(e) => write!(f, "cannot connect: {e}"),
            HttpError::Deadline => write!(f, "the deadline passed"),
            HttpError::Status(s) => write!(f, "the server answered status {s}"),
            HttpError::TooLarge => write!(f, "the response is larger than allowed"),
            HttpError::Malformed(m) => write!(f, "malformed response: {m}"),
            HttpError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for HttpError {}

fn left(deadline: Instant) -> Result<std::time::Duration, HttpError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() { Err(HttpError::Deadline) } else { Ok(left) }
}

/// An I/O error, with a timeout read as the deadline and an early end as a
/// malformed response.
fn from_io(e: io::Error) -> HttpError {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => HttpError::Deadline,
        io::ErrorKind::UnexpectedEof => HttpError::Malformed("the connection closed early".into()),
        _ => HttpError::Io(e),
    }
}

/// Reads from the socket, each read bounded by what is left of the deadline,
/// so a server that trickles bytes cannot stretch a call past it.
struct DeadlineReader<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline"));
        }
        self.stream.set_read_timeout(Some(left))?;
        let mut s = self.stream;
        s.read(buf)
    }
}

/// `POST` `body` as JSON to `path` on the server, and return the body of a
/// 200 response, at most `max_response` bytes. Before a byte is sent, the
/// process holding the server's end of the connection must be the one the
/// configuration names (`peer::verify`); if it is not, or the check cannot
/// finish by the deadline, the call fails and nothing is sent.
pub fn post_json(server: &Server, path: &str, body: &[u8], deadline: Instant, max_response: u64) -> Result<Vec<u8>, HttpError> {
    #[cfg(test)]
    if server.anyone {
        return post_checked(&server.endpoint, path, body, deadline, max_response, &|_, _, _| Ok(()));
    }
    let check = |local, peer, deadline| match peer::verify(local, peer, &server.identity, deadline) {
        Ok(()) => Ok(()),
        Err(Refused::Deadline) => Err(HttpError::Deadline),
        Err(Refused::NotTheServer(m)) => Err(HttpError::NotTheServer(m)),
    };
    post_checked(&server.endpoint, path, body, deadline, max_response, &check)
}

/// Who is at the other end, checked from the connection's own address and
/// its peer's, by the deadline.
pub(crate) type Check<'a> = &'a dyn Fn(SocketAddr, SocketAddr, Instant) -> Result<(), HttpError>;

/// As `post_json`, with the other end judged by `check`.
pub(crate) fn post_checked(ep: &Endpoint, path: &str, body: &[u8], deadline: Instant, max_response: u64, check: Check<'_>) -> Result<Vec<u8>, HttpError> {
    let addr = ep.addr().map_err(HttpError::NotLoopback)?;
    let stream = match TcpStream::connect_timeout(&addr, left(deadline)?) {
        Ok(s) => s,
        Err(e) => {
            left(deadline)?;
            return Err(HttpError::Connect(e));
        }
    };
    let peer = stream.peer_addr().map_err(HttpError::Io)?;
    if peer != addr {
        return Err(HttpError::NotLoopback(format!("the connection reached {peer}, not {addr}")));
    }
    let local = stream.local_addr().map_err(HttpError::Io)?;
    check(local, peer, deadline)?;
    exchange(&stream, ep, path, body, deadline, max_response)
}

/// Send the request on a connected socket and read the response.
fn exchange(stream: &TcpStream, ep: &Endpoint, path: &str, body: &[u8], deadline: Instant, max_response: u64) -> Result<Vec<u8>, HttpError> {
    let _ = stream.set_nodelay(true);
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        ep.authority(),
        body.len()
    );
    stream.set_write_timeout(Some(left(deadline)?)).map_err(HttpError::Io)?;
    let mut w = stream;
    w.write_all(head.as_bytes()).map_err(from_io)?;
    w.write_all(body).map_err(from_io)?;
    w.flush().map_err(from_io)?;
    let mut reader = BufReader::new(DeadlineReader { stream, deadline });
    read_response(&mut reader, max_response).map_err(|e| match e {
        HttpError::Io(e) => from_io(e),
        other => other,
    })
}

/// One line, ending in LF, of at most `max` bytes; an error if longer.
fn line(r: &mut impl BufRead, max: u64, what: &str) -> Result<String, HttpError> {
    let mut buf = Vec::new();
    r.by_ref().take(max.saturating_add(1)).read_until(b'\n', &mut buf).map_err(from_io)?;
    if buf.len() as u64 > max {
        return Err(HttpError::Malformed(format!("{what} is longer than {max} bytes")));
    }
    if buf.last() != Some(&b'\n') {
        return Err(HttpError::Malformed("the connection closed early".into()));
    }
    buf.pop();
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf).map_err(|_| HttpError::Malformed(format!("{what} is not UTF-8")))
}

/// Read a response: its status line, its headers, and its body by whichever
/// framing it uses.
fn read_response(r: &mut impl BufRead, max_body: u64) -> Result<Vec<u8>, HttpError> {
    let mut header_left = MAX_HEADER_BYTES;
    let status_line = line(r, header_left, "the status line")?;
    header_left = header_left.saturating_sub((status_line.len() as u64).saturating_add(2));
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(HttpError::Malformed(format!("status line {status_line:?}")));
    }
    let status: u16 = parts
        .next()
        .filter(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| HttpError::Malformed(format!("status line {status_line:?}")))?;
    let mut length: Option<u64> = None;
    let mut chunked = false;
    loop {
        if header_left == 0 {
            return Err(HttpError::Malformed(format!("headers longer than {MAX_HEADER_BYTES} bytes")));
        }
        let h = line(r, header_left, "a header")?;
        header_left = header_left.saturating_sub((h.len() as u64).saturating_add(2));
        if h.is_empty() {
            break;
        }
        let (name, value) = h.split_once(':').ok_or_else(|| HttpError::Malformed(format!("header {h:?}")))?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            let n: u64 = value
                .parse()
                .ok()
                .filter(|_| value.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(|| HttpError::Malformed(format!("Content-Length {value:?}")))?;
            if length.is_some_and(|l| l != n) {
                return Err(HttpError::Malformed("two different Content-Length headers".into()));
            }
            length = Some(n);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") {
                return Err(HttpError::Malformed(format!("Transfer-Encoding {value:?} is not read")));
            }
            chunked = true;
        }
    }
    if status != 200 {
        return Err(HttpError::Status(status));
    }
    if chunked && length.is_some() {
        return Err(HttpError::Malformed("both Content-Length and chunked".into()));
    }
    if chunked {
        return read_chunked(r, max_body);
    }
    let mut body = Vec::new();
    match length {
        Some(n) if n > max_body => Err(HttpError::TooLarge),
        Some(n) => {
            r.take(n).read_to_end(&mut body).map_err(from_io)?;
            if (body.len() as u64) < n {
                return Err(HttpError::Malformed("the connection closed early".into()));
            }
            Ok(body)
        }
        None => {
            r.take(max_body.saturating_add(1)).read_to_end(&mut body).map_err(from_io)?;
            if body.len() as u64 > max_body {
                return Err(HttpError::TooLarge);
            }
            Ok(body)
        }
    }
}

/// A chunk size: one to sixteen hexadecimal digits, then optional spaces or
/// tabs before any extension (RFC 9112, section 7.1). No sign, no leading
/// space, and nothing longer than a u64 holds.
fn chunk_size(line: &str) -> Result<u64, HttpError> {
    let hex = line.split(';').next().unwrap_or_default().trim_end_matches([' ', '\t']);
    if hex.is_empty() || hex.len() > MAX_CHUNK_DIGITS || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(HttpError::Malformed(format!("chunk size {hex:?}")));
    }
    u64::from_str_radix(hex, 16).map_err(|_| HttpError::Malformed(format!("chunk size {hex:?}")))
}

/// A chunked body: hexadecimal sizes, each chunk followed by CRLF, ended by a
/// zero size and any trailer lines. A chunk larger than what is left of the
/// cap is refused before any of it is read.
fn read_chunked(r: &mut impl BufRead, max_body: u64) -> Result<Vec<u8>, HttpError> {
    let mut body = Vec::new();
    loop {
        let size_line = line(r, MAX_CHUNK_LINE, "a chunk size")?;
        let size = chunk_size(&size_line)?;
        if size == 0 {
            let mut trailer_left = MAX_HEADER_BYTES;
            loop {
                let t = line(r, trailer_left, "a trailer")?;
                if t.is_empty() {
                    return Ok(body);
                }
                trailer_left = trailer_left.saturating_sub((t.len() as u64).saturating_add(2));
                if trailer_left == 0 {
                    return Err(HttpError::Malformed("trailers too long".into()));
                }
            }
        }
        // Compared with what is left, with no addition to overflow.
        if size > max_body.saturating_sub(body.len() as u64) {
            return Err(HttpError::TooLarge);
        }
        let before = body.len();
        r.take(size).read_to_end(&mut body).map_err(from_io)?;
        if (body.len() - before) as u64 != size {
            return Err(HttpError::Malformed("the connection closed early".into()));
        }
        let end = line(r, 2, "a chunk's end")?;
        if !end.is_empty() {
            return Err(HttpError::Malformed("a chunk does not end in CRLF".into()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};
    use std::thread;
    use std::time::Duration;

    #[test]
    fn a_url_is_only_an_address_and_a_port() {
        let ep = |h: &str, p| Endpoint { host: h.into(), port: p };
        assert_eq!(parse_url("http://127.0.0.1:11434"), Ok(ep("127.0.0.1", 11434)));
        assert_eq!(parse_url("http://127.0.0.2:8080/"), Ok(ep("127.0.0.2", 8080)));
        assert_eq!(parse_url("http://[::1]:1234"), Ok(ep("::1", 1234)));
        assert_eq!(parse_url("http://127.0.0.1"), Ok(ep("127.0.0.1", 80)));
        assert_eq!(ep("::1", 1234).authority(), "[::1]:1234");
        assert_eq!(ep("::1", 1234).addr(), Ok("[::1]:1234".parse().unwrap()));
        for bad in [
            "https://127.0.0.1:11434",
            "127.0.0.1:11434",
            "http://127.0.0.1:11434/api/chat",
            "http://user@127.0.0.1:11434",
            "http://127.0.0.1:0",
            "http://127.0.0.1:99999",
            "http://::1:1234",
            "http://[::1",
            "http://",
            "http://127.0.0.1:11434?x=1",
        ] {
            assert!(parse_url(bad).is_err(), "{bad} should be refused");
        }
    }

    /// A host name is never taken, `localhost` included, which macOS
    /// resolves to ::1 first, where a server on IPv4 alone leaves the port
    /// free; nor is any address off loopback.
    #[test]
    fn a_url_must_name_a_numeric_loopback_address() {
        for (bad, why) in [
            ("http://localhost:11434", "not a numeric address"),
            ("http://localhost:8080/", "not a numeric address"),
            ("http://model.example:11434", "not a numeric address"),
            ("http://no-such-host.invalid:11434", "not a numeric address"),
            ("http://10.0.0.1:11434", "not on loopback"),
            ("http://192.168.1.20:11434", "not on loopback"),
            ("http://0.0.0.0:11434", "not on loopback"),
            ("http://[::]:11434", "not on loopback"),
            ("http://[::ffff:127.0.0.1]:11434", "not on loopback"),
        ] {
            let e = parse_url(bad).unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
        }
        assert!(Endpoint { host: "localhost".into(), port: 1 }.addr().is_err());
    }

    /// Where the unit lets no IPv6 address through, a server named by `::1`
    /// is refused when the configuration is read, and the unit holds to that.
    #[test]
    fn a_build_whose_unit_allows_ipv4_loopback_alone_refuses_a_server_named_by_ipv6() {
        let url = "http://[::1]:11434";
        let e = parse_url_with(url, false).unwrap_err();
        assert!(e.contains("::1 is not taken here") && e.contains("127.0.0.1"), "{e}");
        assert_eq!(parse_url_with(url, true), Ok(Endpoint { host: "::1".into(), port: 11434 }));
        assert!(parse_url_with("http://127.0.0.1:11434", false).is_ok() && parse_url_with("http://127.7.7.7:1", false).is_ok());
        assert!(Endpoint { host: "::1".into(), port: 1 }.addr_with(false).is_err());
        assert_eq!(V6_LOOPBACK, !cfg!(target_os = "linux"));
        let unit = include_str!("../../../packaging/linux/guard-analyse.service");
        let allowed: Vec<&str> = unit.lines().filter_map(|l| l.strip_prefix("IPAddressAllow=")).flat_map(str::split_whitespace).collect();
        assert_eq!(allowed, ["127.0.0.0/8"], "the unit lets IPv4 loopback through alone, which is what the Linux build takes");
        assert!(unit.lines().any(|l| l == "IPAddressDeny=any"));
        assert!(!unit.lines().filter(|l| !l.starts_with('#')).any(|l| l.contains("::1")));
    }

    #[test]
    fn only_loopback_addresses_are_allowed() {
        assert!(is_loopback("127.0.0.1".parse().unwrap()));
        assert!(is_loopback("127.255.0.9".parse().unwrap()));
        assert!(is_loopback("::1".parse().unwrap()));
        for off in ["10.0.0.1", "192.168.1.20", "172.16.0.1", "0.0.0.0", "8.8.8.8", "::", "::ffff:127.0.0.1", "fe80::1"] {
            assert!(!is_loopback(off.parse().unwrap()), "{off}");
        }
    }

    use crate::testing::serve;

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(10)
    }

    /// A call to a test server in this process, which no identity check
    /// would pass, so the other end is taken as it is.
    fn post(ep: &Endpoint, path: &str, body: &[u8], deadline: Instant, max: u64) -> Result<Vec<u8>, HttpError> {
        post_json(&Server::anyone(ep.clone()), path, body, deadline, max)
    }

    /// A server that is not the configured one is sent nothing at all,
    /// not even the request line; the check runs between connect and send.
    #[test]
    fn a_listener_that_is_not_the_configured_server_is_sent_nothing() {
        // The refusal names this process, so no child may hold the end too.
        let _spawn = crate::testing::spawn_lock();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let ep = Endpoint { host: "127.0.0.1".into(), port: listener.local_addr().unwrap().port() };
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut got = Vec::new();
            let _ = s.read_to_end(&mut got);
            got
        });
        // Ollama.app's identity, as `codesign -dv` reads it, as the developer.
        // SAFETY: getuid has no arguments and cannot fail.
        let uid = unsafe { libc::getuid() };
        let ollama = Expected::with_uid("dev", uid, "3MU9H2V9Y9", "ai.ollama.ollama").unwrap();
        let e = post_json(&Server::new(ep, ollama), "/api/chat", b"{\"secret\":1}", soon(), 1024).unwrap_err();
        assert!(matches!(&e, HttpError::NotTheServer(m) if m.contains(&format!("process {}", std::process::id()))), "{e}");
        assert!(e.to_string().contains("nothing sent"));
        assert_eq!(server.join().unwrap(), b"");
    }

    /// With the check passing, the request goes out; with it failing, the
    /// error is the check's.
    #[test]
    fn the_check_runs_before_the_request_and_decides_it() {
        let (ep, server) = serve(crate::testing::ok("{}"), Duration::ZERO);
        let seen = std::sync::Mutex::new(None);
        let check = |local: SocketAddr, peer: SocketAddr, _| {
            *seen.lock().unwrap() = Some((local, peer));
            Ok(())
        };
        assert_eq!(post_checked(&ep, "/", b"{}", soon(), 1024, &check).unwrap(), b"{}");
        let (local, peer) = seen.lock().unwrap().unwrap();
        assert_eq!(peer, ep.addr().unwrap());
        assert!(is_loopback(local.ip()));
        server.join().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let ep = Endpoint { host: "127.0.0.1".into(), port: listener.local_addr().unwrap().port() };
        let refuse = |_, _, _| Err(HttpError::NotTheServer("no".into()));
        assert!(matches!(post_checked(&ep, "/", b"{}", soon(), 1024, &refuse), Err(HttpError::NotTheServer(_))));
    }

    #[test]
    fn reads_a_response_framed_by_content_length() {
        let body = br#"{"message":{"role":"assistant","content":"{}"},"done":true}"#;
        let mut reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        reply.extend_from_slice(body);
        let (ep, server) = serve(reply, Duration::ZERO);
        let got = post(&ep, "/api/chat", b"{\"a\":1}", soon(), 1 << 20).unwrap();
        assert_eq!(got, body);
        let request = server.join().unwrap();
        assert!(request.starts_with("POST /api/chat HTTP/1.1\r\n"), "{request}");
        assert!(request.contains(&format!("Host: 127.0.0.1:{}\r\n", ep.port)));
        assert!(request.contains("Content-Length: 7\r\n") && request.ends_with("\r\n\r\n{\"a\":1}"));
    }

    #[test]
    fn reads_a_chunked_response() {
        let reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n{\"choic\r\n1a;ext=1\r\nes\":[{\"message\":{}}]}     \r\n0\r\nX-Trailer: 1\r\n\r\n".to_vec();
        let (ep, server) = serve(reply, Duration::ZERO);
        let got = post(&ep, "/v1/chat/completions", b"{}", soon(), 1 << 20).unwrap();
        assert_eq!(got, b"{\"choices\":[{\"message\":{}}]}     ");
        server.join().unwrap();
    }

    #[test]
    fn reads_a_response_ended_by_the_close() {
        let reply = b"HTTP/1.0 200 OK\r\n\r\n{\"x\":1}".to_vec();
        let (ep, server) = serve(reply, Duration::ZERO);
        assert_eq!(post(&ep, "/", b"{}", soon(), 1 << 20).unwrap(), b"{\"x\":1}");
        server.join().unwrap();
    }

    #[test]
    fn refuses_a_response_over_the_cap_however_framed() {
        for reply in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n40\r\n".to_vec(),
            [b"HTTP/1.1 200 OK\r\n\r\n".to_vec(), vec![b'x'; 100]].concat(),
        ] {
            let (ep, server) = serve(reply, Duration::ZERO);
            let e = post(&ep, "/", b"{}", soon(), 32).unwrap_err();
            assert!(matches!(e, HttpError::TooLarge), "{e}");
            server.join().unwrap();
        }
    }

    #[test]
    fn a_status_other_than_200_and_a_malformed_reply_are_errors() {
        let (ep, server) = serve(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(), Duration::ZERO);
        assert!(matches!(post(&ep, "/", b"{}", soon(), 1024), Err(HttpError::Status(404))));
        server.join().unwrap();
        for reply in [
            b"SSH-2.0-OpenSSH\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n".to_vec(),
        ] {
            let (ep, server) = serve(reply, Duration::ZERO);
            let e = post(&ep, "/", b"{}", soon(), 1024).unwrap_err();
            assert!(matches!(e, HttpError::Malformed(_)), "{e}");
            server.join().unwrap();
        }
    }

    #[test]
    fn a_slow_server_trips_the_deadline() {
        let (ep, server) = serve(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".to_vec(), Duration::from_millis(1500));
        let started = Instant::now();
        let e = post(&ep, "/", b"{}", Instant::now() + Duration::from_millis(300), 1024).unwrap_err();
        let took = started.elapsed();
        assert!(matches!(e, HttpError::Deadline), "{e}");
        assert!(took < Duration::from_millis(1200), "took {took:?}");
        server.join().unwrap();
    }

    #[test]
    fn a_server_that_trickles_bytes_cannot_stretch_the_deadline() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let ep = Endpoint { host: "127.0.0.1".into(), port: listener.local_addr().unwrap().port() };
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            // One byte every 50 ms: each read is quick, the whole is not.
            for b in b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n".iter().chain([b'x'; 40].iter()) {
                if s.write_all(&[*b]).is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(50));
            }
        });
        let started = Instant::now();
        let e = post(&ep, "/", b"{}", Instant::now() + Duration::from_millis(400), 1024).unwrap_err();
        assert!(matches!(e, HttpError::Deadline), "{e}");
        assert!(started.elapsed() < Duration::from_millis(1500));
        server.join().unwrap();
    }

    #[test]
    fn nothing_listening_is_a_connect_error() {
        // Bind then drop, so the port is very likely closed.
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap().port();
        let ep = Endpoint { host: "127.0.0.1".into(), port };
        assert!(matches!(post(&ep, "/", b"{}", soon(), 1024), Err(HttpError::Connect(_))));
    }

    /// A one-byte chunk, then a chunk of size FFFFFFFFFFFFFFFF, then a server
    /// that streams a mebibyte at a time for as long as it may. The size is
    /// refused before any of it is read: at once, with nothing kept, where a
    /// check whose sum wraps round would read for gigabytes (or, in a debug
    /// build, panic).
    #[test]
    fn the_probes_wrapping_chunk_size_is_refused_at_once() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let ep = Endpoint { host: "127.0.0.1".into(), port: listener.local_addr().unwrap().port() };
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 65536];
            let _ = s.read(&mut buf);
            s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\nFFFFFFFFFFFFFFFF\r\n").unwrap();
            let block = vec![b'x'; 1 << 20];
            let end = Instant::now() + Duration::from_secs(3);
            let mut sent = 0u64;
            while Instant::now() < end && s.write_all(&block).is_ok() {
                sent += block.len() as u64;
            }
            sent
        });
        let started = Instant::now();
        let e = post(&ep, "/api/chat", b"{}", Instant::now() + Duration::from_secs(3), 256 * 1024).unwrap_err();
        assert!(matches!(e, HttpError::TooLarge), "{e}");
        assert!(started.elapsed() < Duration::from_millis(1000), "took {:?}", started.elapsed());
        // The client stopped reading at once, so the server could not have
        // streamed for long (a socket buffer or a few at most).
        assert!(server.join().unwrap() < 64 << 20);
    }

    /// The same sequence without a socket: refused as too large, not read
    /// (reading would find the input ended, a different error).
    #[test]
    fn a_chunk_larger_than_what_is_left_is_refused_before_reading() {
        let read = |body: &[u8], max: u64| read_chunked(&mut io::Cursor::new(body.to_vec()), max);
        assert!(matches!(read(b"1\r\nx\r\nFFFFFFFFFFFFFFFF\r\n", 256 * 1024), Err(HttpError::TooLarge)));
        assert!(matches!(read(b"FFFFFFFFFFFFFFFF\r\n", 256 * 1024), Err(HttpError::TooLarge)));
        // Chunks that add up past the cap, one at a time.
        assert!(matches!(read(b"10\r\n0123456789abcdef\r\n10\r\n0123456789abcdef\r\n1\r\n", 32), Err(HttpError::TooLarge)));
        assert_eq!(read(b"10\r\n0123456789abcdef\r\n10\r\n0123456789abcdef\r\n0\r\n\r\n", 32).unwrap().len(), 32);
        // A cap of u64::MAX cannot overflow either: one byte in, the room is
        // one less than the size; with none in, the size fits and the read
        // finds the input ended.
        assert!(matches!(read(b"1\r\nx\r\nFFFFFFFFFFFFFFFF\r\n", u64::MAX), Err(HttpError::TooLarge)));
        assert!(matches!(read(b"FFFFFFFFFFFFFFFF\r\nxyz", u64::MAX), Err(HttpError::Malformed(_))));
    }

    /// Chunk sizes are hexadecimal digits only, at most sixteen of them.
    #[test]
    fn a_chunk_size_with_a_sign_or_too_many_digits_is_malformed() {
        for bad in ["+5", "-1", " 5", "", "10000000000000000", "0x10", "5 5", "g"] {
            assert!(matches!(chunk_size(bad), Err(HttpError::Malformed(_))), "{bad:?}");
        }
        assert_eq!(chunk_size("1a;ext=1").unwrap(), 0x1a);
        assert_eq!(chunk_size("1a \t;ext").unwrap(), 0x1a);
        assert_eq!(chunk_size("FFFFFFFFFFFFFFFF").unwrap(), u64::MAX);
    }

    /// A status code is three digits, as sizes here have no sign: `+200`
    /// was read as 200. A status line with no reason phrase is taken.
    #[test]
    fn a_status_code_with_a_sign_is_malformed() {
        let read = |r: &[u8]| read_response(&mut io::Cursor::new(r.to_vec()), 1024);
        for bad in [&b"HTTP/1.1 +200 OK\r\n\r\nbody"[..], b"HTTP/1.1 0200 OK\r\n\r\nbody", b"HTTP/1.1 20 OK\r\n\r\nbody"] {
            assert!(matches!(read(bad), Err(HttpError::Malformed(_))), "{}", String::from_utf8_lossy(bad));
        }
        assert_eq!(read(b"HTTP/1.0 200\r\n\r\nbody").unwrap(), b"body");
    }

    /// Sizes in headers that no u64 holds, or with a sign, are refused, and
    /// caps at the top of the range do not overflow.
    #[test]
    fn other_sizes_cannot_overflow() {
        let read = |reply: &[u8], max: u64| read_response(&mut io::Cursor::new(reply.to_vec()), max);
        for bad in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\nContent-Length: -5\r\n\r\nhello",
        ] {
            assert!(matches!(read(bad, 1024), Err(HttpError::Malformed(_))));
        }
        assert_eq!(read(b"HTTP/1.1 200 OK\r\n\r\nend", u64::MAX).unwrap(), b"end");
        assert_eq!(read(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nend", u64::MAX).unwrap(), b"end");
        let mut r = io::Cursor::new(b"line\r\n".to_vec());
        assert_eq!(line(&mut r, u64::MAX, "a line").unwrap(), "line");
    }

    /// A response from whatever listens at the model's port, an impostor's
    /// included, fed mutated: a body is given only within its bound, and
    /// only from a 200 with one framing.
    #[test]
    fn any_response_is_read_within_its_bounds() {
        let corpus = [
            &b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"done\":true}"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n",
            b"HTTP/1.0 200 OK\r\n\r\nbody to the end",
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
        ]
        .map(<[u8]>::to_vec)
        .to_vec();
        crate::fuzz::run(crate::fuzz::Target::new("analyse-http-response", corpus), |bytes| {
            let max = 64 * 1024;
            if let Ok(body) = read_response(&mut io::Cursor::new(bytes), max) {
                assert!(body.len() as u64 <= max);
                // The status line's first two words, a reason phrase or not.
                let status = bytes.split(|&b| b == b'\n').next().unwrap_or_default();
                let mut words = status.strip_suffix(b"\r").unwrap_or(status).splitn(3, |&b| b == b' ');
                let ok = matches!(words.next(), Some(b"HTTP/1.1" | b"HTTP/1.0")) && words.next() == Some(&b"200"[..]);
                assert!(ok, "{}", crate::fuzz::show(bytes, 64));
            }
        });
    }
}
