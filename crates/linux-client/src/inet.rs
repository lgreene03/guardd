//! The kernel's own list of Internet sockets, for the exposure inventory:
//! `sock_diag` dumps of TCP sockets
//! in the listening state and of every UDP socket, IPv4 and IPv6
//! (sock_diag(7)), each with its addresses, owner and inode, and no
//! process; then each process's descriptors in `/proc/PID/fd`, joined to the
//! sockets by inode, as `ss` joins them. `/proc/net/tcp`, `tcp6`, `udp` and
//! `udp6` are the fallback (proc_pid_net(5)). A dump is of the reader's own
//! network namespace.
//!
//! What a session listens on is its own to shape, so every reply is read
//! strictly: a message or attribute cut short or overlong is an error, and a
//! dump stops at [`MAX_SOCKETS`], the listing then not whole.
//!
//! Netlink's numbers and `inet_diag`'s are Linux's own and stable:
//! `include/uapi/linux/netlink.h`, `include/uapi/linux/sock_diag.h` and
//! `include/uapi/linux/inet_diag.h`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// `NLMSG_ERROR`, `NLMSG_DONE` and `SOCK_DIAG_BY_FAMILY`.
const ERROR: u16 = 2;
const DONE: u16 = 3;
const BY_FAMILY: u16 = 20;
/// `NLM_F_REQUEST | NLM_F_DUMP`.
const DUMP: u16 = 0x1 | 0x300;
/// The netlink header, `inet_diag_req_v2` and `inet_diag_msg`.
const HEADER: usize = 16;
const REQUEST: usize = 56;
const MESSAGE: usize = 72;
/// `AF_INET` and `AF_INET6`, `IPPROTO_TCP` and `IPPROTO_UDP`.
pub const INET: u8 = 2;
pub const INET6: u8 = 10;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
/// `TCP_LISTEN` (`include/net/tcp_states.h`), and its bit in a request's
/// state mask.
pub const LISTEN: u8 = 10;
pub const LISTENING: u32 = 1 << LISTEN;
/// `TCP_CLOSE`'s bit, the state a UDP socket bound and connected to
/// nothing has, as `ss -lu` asks for it.
pub const UNCONNECTED: u32 = 1 << 7;
/// What a listing asks for, in order: listening TCP first, so that a room
/// filled by UDP sockets keeps every listener.
pub const ASKED: [(u8, u8, u32); 4] = [(INET, TCP, LISTENING), (INET6, TCP, LISTENING), (INET, UDP, UNCONNECTED), (INET6, UDP, UNCONNECTED)];

/// The most sockets one listing reads; past it what was read is kept and
/// the listing says it is not whole. A plan: far above what a developer's
/// machine holds. It bounds the sockets a session can make the listing
/// read, not what is read for each (`listing.rs` bounds that).
pub const MAX_SOCKETS: usize = 1 << 16;

/// How a reply ended: more to come, the dump's end, or the room full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    More,
    Done,
    Full,
}

/// TCP or UDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Proto {
    Tcp,
    Udp,
}

/// One Internet socket as the kernel lists it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inet {
    pub proto: Proto,
    pub local: SocketAddr,
    pub foreign: SocketAddr,
    /// Its state, `TCP_LISTEN` for a listening TCP socket.
    pub state: u8,
    /// Its owner, by user ID.
    pub uid: u32,
    /// Its inode, as `/proc/PID/fd` names it `socket:[INODE]`.
    pub inode: u32,
}

impl Inet {
    /// A socket that waits for others to reach it: a TCP socket listening,
    /// or a UDP socket bound to a port and connected to none.
    pub fn waits(&self) -> bool {
        self.local.port() != 0
            && match self.proto {
                Proto::Tcp => self.state == LISTEN,
                Proto::Udp => self.foreign.port() == 0 && self.foreign.ip().is_unspecified(),
            }
    }
}

/// The request for one family's and protocol's sockets in `states`: a
/// netlink header, then an `inet_diag_req_v2` asking for no extension.
pub fn request(seq: u32, family: u8, protocol: u8, states: u32) -> Vec<u8> {
    let mut r = Vec::with_capacity(HEADER + REQUEST);
    r.extend_from_slice(&((HEADER + REQUEST) as u32).to_le_bytes());
    r.extend_from_slice(&BY_FAMILY.to_le_bytes());
    r.extend_from_slice(&DUMP.to_le_bytes());
    r.extend_from_slice(&seq.to_le_bytes());
    r.extend_from_slice(&0u32.to_le_bytes());
    // Family, protocol, no extension, a pad; the states; then an
    // inet_diag_sockid of nothing, which a dump does not match against.
    r.extend_from_slice(&[family, protocol, 0, 0]);
    r.extend_from_slice(&states.to_le_bytes());
    r.extend_from_slice(&[0u8; REQUEST - 8]);
    r
}

fn u16_at(b: &[u8], at: usize) -> Result<u16, String> {
    b.get(at..at + 2).map(|x| u16::from_le_bytes([x[0], x[1]])).ok_or_else(|| "a sock_diag reply cut short".to_owned())
}

fn u32_at(b: &[u8], at: usize) -> Result<u32, String> {
    b.get(at..at + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]])).ok_or_else(|| "a sock_diag reply cut short".to_owned())
}

/// An address and port as `inet_diag_sockid` holds them: the port in
/// network order, the address as sixteen bytes of which IPv4 uses four.
fn sockaddr(family: u8, port: [u8; 2], addr: &[u8]) -> SocketAddr {
    let port = u16::from_be_bytes(port);
    let ip = if family == INET {
        IpAddr::V4(Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]))
    } else {
        let mut a = [0u8; 16];
        a.copy_from_slice(&addr[..16]);
        IpAddr::V6(Ipv6Addr::from(a))
    };
    SocketAddr::new(ip, port)
}

/// What one reply holds: each socket of `protocol`, and how it ended.
/// `room` is how many more sockets may be taken; past it the sockets read
/// are kept and the reply ends `Full`, so that the caller stops and says
/// the listing is not whole.
pub fn parse(buf: &[u8], seq: u32, protocol: u8, room: usize) -> Result<(Vec<Inet>, End), String> {
    let proto = match protocol {
        TCP => Proto::Tcp,
        UDP => Proto::Udp,
        _ => return Err(format!("no Internet protocol {protocol} is read")),
    };
    let mut out = Vec::new();
    let mut at = 0;
    while at < buf.len() {
        let len = u32_at(buf, at)? as usize;
        if len < HEADER || len > buf.len() - at {
            return Err("a sock_diag message cut short".into());
        }
        if u32_at(buf, at + 8)? != seq {
            return Err("a sock_diag reply to another request".into());
        }
        let body = &buf[at + HEADER..at + len];
        match u16_at(buf, at + 4)? {
            DONE => return Ok((out, End::Done)),
            ERROR => {
                let code = u32_at(body, 0)? as i32;
                return Err(format!("sock_diag refused the dump: {}", std::io::Error::from_raw_os_error(code.saturating_neg())));
            }
            BY_FAMILY => {
                if body.len() < MESSAGE {
                    return Err("a sock_diag message shorter than its socket".into());
                }
                let family = body[0];
                if family != INET && family != INET6 {
                    return Err(format!("a socket of family {family} in an Internet dump"));
                }
                // The attributes after it, each read only to be passed over,
                // and each refused if it runs past its message.
                let mut a = MESSAGE;
                while a < body.len() {
                    let alen = u16_at(body, a)? as usize;
                    if alen < 4 || alen > body.len() - a {
                        return Err("a sock_diag attribute cut short".into());
                    }
                    a += (alen + 3) & !3;
                }
                if out.len() == room {
                    return Ok((out, End::Full));
                }
                out.push(Inet {
                    proto,
                    state: body[1],
                    local: sockaddr(family, [body[4], body[5]], &body[8..24]),
                    foreign: sockaddr(family, [body[6], body[7]], &body[24..40]),
                    uid: u32_at(body, 64)?,
                    inode: u32_at(body, 68)?,
                });
            }
            _ => {}
        }
        at += (len + 3) & !3;
    }
    Ok((out, End::More))
}

/// An address as `/proc/net` writes it: hexadecimal words, each in the
/// kernel's own byte order, one for IPv4 and four for IPv6, a colon, then
/// the port in hexadecimal.
fn proc_addr(field: &str, v6: bool) -> Option<SocketAddr> {
    let (a, p) = field.split_once(':')?;
    let port = u16::from_str_radix(p, 16).ok()?;
    let words = if v6 { 4 } else { 1 };
    if a.len() != words * 8 || !a.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = Vec::with_capacity(16);
    for w in 0..words {
        let word = u32::from_str_radix(&a[w * 8..w * 8 + 8], 16).ok()?;
        bytes.extend_from_slice(&word.to_ne_bytes());
    }
    Some(sockaddr(if v6 { INET6 } else { INET }, port.to_be_bytes(), &bytes))
}

/// One line of `/proc/net/tcp`, `tcp6`, `udp` or `udp6`, for `protocol`,
/// IPv6 when `v6`: each address in the kernel's own byte order as
/// hexadecimal words, the state, the owner and the inode.
fn proc_line(line: &str, proto: Proto, v6: bool) -> Option<Inet> {
    let f: Vec<&str> = line.split_whitespace().collect();
    let local = proc_addr(f.get(1)?, v6)?;
    let foreign = proc_addr(f.get(2)?, v6)?;
    let state = u8::from_str_radix(f.get(3)?, 16).ok()?;
    let uid = f.get(7)?.parse().ok()?;
    let inode = f.get(9)?.parse().ok()?;
    Some(Inet { proto, local, foreign, state, uid, inode })
}

fn proto_of(protocol: u8) -> Proto {
    if protocol == TCP { Proto::Tcp } else { Proto::Udp }
}

/// The sockets `/proc/net/tcp`, `tcp6`, `udp` or `udp6` lists, every
/// state. Lines that do not read are passed over.
#[cfg(test)]
pub fn parse_proc_net(text: &str, protocol: u8, v6: bool) -> Vec<Inet> {
    let proto = proto_of(protocol);
    text.lines().skip(1).filter_map(|line| proc_line(line, proto, v6)).take(MAX_SOCKETS + 1).collect()
}

/// Whether a socket `/proc/net` lists is in the state a listing asks
/// `sock_diag` for: TCP listening, UDP connected to nothing.
fn asked_state(i: &Inet) -> bool {
    match i.proto {
        Proto::Tcp => i.state == LISTEN,
        Proto::Udp => i.state == 7,
    }
}

/// The fallback's reading of one `/proc/net` table: the sockets in the
/// states a listing asks for, at most `room`, and whether more were left.
/// The fallback itself reads a line at a time with the same tests.
#[cfg(test)]
pub fn waiting_in(text: &str, protocol: u8, v6: bool, room: usize) -> (Vec<Inet>, bool) {
    let proto = proto_of(protocol);
    let mut out = Vec::new();
    for i in text.lines().skip(1).filter_map(|line| proc_line(line, proto, v6)).filter(asked_state) {
        if out.len() == room {
            return (out, true);
        }
        out.push(i);
    }
    (out, false)
}

/// A receive timeout for what is `left` of a deadline, in seconds and
/// microseconds, never under one microsecond: zero would wait for ever.
pub fn timeout_of(left: std::time::Duration) -> (u64, u32) {
    match (left.as_secs(), left.subsec_micros()) {
        (0, 0) => (0, 1),
        other => other,
    }
}

/// What a dump read: the sockets, and why it is not whole, each in words.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dumped {
    pub sockets: Vec<Inet>,
    pub notes: Vec<String>,
}

/// The words for a dump whose room was filled.
pub fn full_note() -> String {
    format!("More sockets wait than the listing reads, {MAX_SOCKETS}, so those past them are not listed.")
}

/// The socket's inode a `/proc/PID/fd` link names, as `socket:[N]`.
pub fn socket_inode(link: &[u8]) -> Option<u32> {
    let digits = link.strip_prefix(b"socket:[")?.strip_suffix(b"]")?;
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

#[cfg(target_os = "linux")]
pub use linux::{dump, dump_from_proc};

#[cfg(target_os = "linux")]
mod linux {
    use std::io::BufRead;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::Instant;

    use super::{ASKED, Dumped, End, Inet, MAX_SOCKETS, TCP, UDP, asked_state, full_note, parse, proc_line, proto_of, request, timeout_of};

    /// What each request reads, for the notes.
    fn named(family: u8, protocol: u8) -> &'static str {
        match (family, protocol) {
            (super::INET, TCP) => "TCP over IPv4",
            (_, TCP) => "TCP over IPv6",
            (super::INET, _) => "UDP over IPv4",
            _ => "UDP over IPv6",
        }
    }

    /// One family's and protocol's sockets, through `sock_diag`, until
    /// `stop` or the room is full; Err with why it could not be read.
    fn one(family: u8, protocol: u8, states: u32, room: usize, stop: Instant, seq: u32) -> Result<(Vec<Inet>, End), String> {
        // SAFETY: a new descriptor, owned below.
        let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, libc::NETLINK_SOCK_DIAG) };
        if raw < 0 {
            return Err(format!("cannot open sock_diag: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: the descriptor the kernel has just given.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let left = stop.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("the listing ran out of its time".into());
        }
        let (secs, micros) = timeout_of(left);
        let tv = libc::timeval { tv_sec: secs as libc::time_t, tv_usec: micros as libc::suseconds_t };
        // SAFETY: sets a timeout from a value that outlives the call.
        unsafe {
            libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&tv as *const libc::timeval).cast(), std::mem::size_of::<libc::timeval>() as libc::socklen_t)
        };
        let req = request(seq, family, protocol, states);
        // SAFETY: sends the request's bytes, which outlive the call.
        if unsafe { libc::send(fd.as_raw_fd(), req.as_ptr().cast(), req.len(), 0) } < 0 {
            return Err(format!("cannot ask sock_diag: {}", std::io::Error::last_os_error()));
        }
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            if Instant::now() >= stop {
                return Err("the listing ran out of its time".into());
            }
            // SAFETY: reads into a buffer of its own length.
            let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(format!("cannot read sock_diag: {e}"));
            }
            if n == 0 {
                return Err("sock_diag ended its reply early".into());
            }
            let (found, end) = parse(&buf[..n as usize], seq, protocol, room - out.len())?;
            out.extend(found);
            if end != End::More {
                return Ok((out, end));
            }
        }
    }

    /// Every TCP socket listening and every UDP socket connected to
    /// nothing, IPv4 and IPv6, in this network namespace, through
    /// `sock_diag`, until `stop`, at most `MAX_SOCKETS`: what was read is
    /// kept, and why the rest was not is said. Err only when `sock_diag`
    /// gives nothing at all, for the fallback.
    pub fn dump(stop: Instant) -> Result<Dumped, String> {
        let mut d = Dumped::default();
        let mut read_any = false;
        for (i, (family, protocol, states)) in ASKED.into_iter().enumerate() {
            match one(family, protocol, states, MAX_SOCKETS - d.sockets.len(), stop, i as u32 + 1) {
                Ok((got, end)) => {
                    read_any = true;
                    d.sockets.extend(got);
                    if end == End::Full {
                        d.notes.push(full_note());
                        break;
                    }
                }
                Err(e) if !read_any && i == 0 => return Err(e),
                Err(e) => d.notes.push(format!("{} could not be read: {e}.", named(family, protocol))),
            }
        }
        Ok(d)
    }

    /// The same from `/proc/net`, the fallback where `sock_diag` cannot be
    /// read: of the network namespace of the process that reads it, or of
    /// `pid`'s; read a line at a time, in the same states, within the same
    /// room and until `stop`.
    pub fn dump_from_proc(pid: Option<u32>, stop: Instant) -> Dumped {
        let base = pid.map_or_else(|| "/proc/net".to_owned(), |p| format!("/proc/{p}/net"));
        let mut d = Dumped { notes: vec!["sock_diag could not be read, so the sockets were read from /proc/net.".to_owned()], ..Dumped::default() };
        'tables: for (file, protocol, v6) in [("tcp", TCP, false), ("tcp6", TCP, true), ("udp", UDP, false), ("udp6", UDP, true)] {
            let f = match std::fs::File::open(format!("{base}/{file}")) {
                Ok(f) => f,
                Err(e) => {
                    d.notes.push(format!("{base}/{file} could not be read: {e}."));
                    continue;
                }
            };
            for line in std::io::BufReader::new(f).lines().skip(1) {
                let Ok(line) = line else { break };
                if Instant::now() >= stop {
                    d.notes.push("The listing ran out of its time reading the sockets.".to_owned());
                    break 'tables;
                }
                if let Some(i) = proc_line(&line, proto_of(protocol), v6).filter(asked_state) {
                    if d.sockets.len() == MAX_SOCKETS {
                        d.notes.push(full_note());
                        break 'tables;
                    }
                    d.sockets.push(i);
                }
            }
        }
        d
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The replies and tables recorded in an Ubuntu VM, kernel
    /// 7.0, with stand-in listeners: Python's own `http.server` on 0.0.0.0,
    /// `::`, 127.0.0.1 and `::1`, and UDP sockets on the same.
    const RECORDED: &str = include_str!("inet-recorded.txt");

    fn recorded(name: &str) -> Vec<u8> {
        let hex = RECORDED.lines().find_map(|l| l.strip_prefix(&format!("{name} "))).expect("a recorded reply");
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    fn recorded_net(name: &str) -> String {
        let start = format!("-- {name}");
        RECORDED.lines().skip_while(|l| *l != start).skip(1).take_while(|l| !l.starts_with("-- ") && !l.starts_with("== ")).collect::<Vec<_>>().join("\n")
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn summary(v: &[Inet]) -> Vec<(Proto, String, bool, u32)> {
        let mut out: Vec<_> = v.iter().map(|i| (i.proto, i.local.to_string(), i.waits(), i.uid)).collect();
        out.sort();
        out
    }

    /// The request is a netlink header and an `inet_diag_req_v2` for the
    /// family, protocol and states asked, with no extension.
    #[test]
    fn the_request_asks_for_one_family_protocol_and_states() {
        let r = request(7, INET6, TCP, LISTENING);
        assert_eq!(r.len(), HEADER + REQUEST);
        assert_eq!(u32::from_le_bytes(r[0..4].try_into().unwrap()), 72, "its length");
        assert_eq!(u16::from_le_bytes(r[4..6].try_into().unwrap()), BY_FAMILY);
        assert_eq!(u16::from_le_bytes(r[6..8].try_into().unwrap()), DUMP);
        assert_eq!(u32::from_le_bytes(r[8..12].try_into().unwrap()), 7, "its sequence number");
        assert_eq!((r[16], r[17], r[18]), (INET6, TCP, 0), "family, protocol, no extension");
        assert_eq!(u32::from_le_bytes(r[20..24].try_into().unwrap()), 1 << 10, "TCP_LISTEN alone");
        assert!(r[24..].iter().all(|b| *b == 0), "every socket, whatever its addresses");
        let u = request(9, INET, UDP, UNCONNECTED);
        assert_eq!((u[16], u[17]), (INET, UDP));
        assert_eq!(u32::from_le_bytes(u[20..24].try_into().unwrap()), 1 << 7, "TCP_CLOSE alone");
    }

    /// The recorded replies: the TCP listeners on every address and on
    /// loopback, sshd's and systemd-resolved's among them, and every UDP
    /// socket, a connected one too, which does not wait.
    #[test]
    fn the_recorded_replies_give_each_socket() {
        let (tcp4, end) = parse(&recorded("tcp4"), 7, TCP, MAX_SOCKETS).expect("tcp4");
        assert_eq!(end, End::Done, "the dump's end is in the same reply");
        assert_eq!(
            summary(&tcp4),
            [
                (Proto::Tcp, "0.0.0.0:18401".to_owned(), true, 1000),
                (Proto::Tcp, "0.0.0.0:22".to_owned(), true, 0),
                (Proto::Tcp, "127.0.0.1:18403".to_owned(), true, 1000),
                (Proto::Tcp, "127.0.0.53:53".to_owned(), true, 991),
                (Proto::Tcp, "127.0.0.54:53".to_owned(), true, 991),
            ]
        );
        let ssh = tcp4.iter().find(|i| i.local.port() == 22).unwrap();
        assert_eq!((ssh.inode, ssh.state, ssh.foreign), (7631, LISTEN, addr("0.0.0.0:0")));
        let (tcp6, _) = parse(&recorded("tcp6"), 7, TCP, MAX_SOCKETS).expect("tcp6");
        assert_eq!(
            summary(&tcp6),
            [(Proto::Tcp, "[::1]:18404".to_owned(), true, 1000), (Proto::Tcp, "[::]:18402".to_owned(), true, 1000), (Proto::Tcp, "[::]:22".to_owned(), true, 0)]
        );
        assert_eq!(tcp6.iter().find(|i| i.local.port() == 22).unwrap().inode, 11288);
        let (udp4, _) = parse(&recorded("udp4"), 7, UDP, MAX_SOCKETS).expect("udp4");
        let waits: Vec<String> = udp4.iter().filter(|i| i.waits()).map(|i| i.local.to_string()).collect();
        assert!(waits.contains(&"0.0.0.0:50351".to_owned()) && waits.contains(&"127.0.0.1:35125".to_owned()), "{waits:?}");
        assert!(waits.contains(&"172.27.224.10:68".to_owned()), "systemd-networkd's DHCP client: {waits:?}");
        let connected = udp4.iter().find(|i| i.foreign.port() == 9).expect("the connected one");
        assert!(!connected.waits(), "a connected UDP socket waits for no one");
        let (udp6, _) = parse(&recorded("udp6"), 7, UDP, MAX_SOCKETS).expect("udp6");
        assert_eq!(summary(&udp6), [(Proto::Udp, "[::1]:48129".to_owned(), true, 1000), (Proto::Udp, "[::]:50716".to_owned(), true, 1000)]);
    }

    /// `/proc/net` gives the same sockets, as the fallback.
    #[test]
    fn proc_net_gives_the_same_sockets() {
        for (diag, net, protocol, v6) in [("tcp4", "tcp", TCP, false), ("tcp6", "tcp6", TCP, true), ("udp4", "udp", UDP, false), ("udp6", "udp6", UDP, true)] {
            let (from_diag, _) = parse(&recorded(diag), 7, protocol, MAX_SOCKETS).unwrap();
            let from_proc = parse_proc_net(&recorded_net(net), protocol, v6);
            let key = |v: &[Inet]| {
                let mut k: Vec<_> = v.iter().map(|i| (i.local, i.foreign, i.state, i.uid, i.inode)).collect();
                k.sort();
                k
            };
            assert_eq!(key(&from_proc), key(&from_diag), "{net}");
        }
        assert!(parse_proc_net("header\n  0: zz:0016 00000000:0000 0A x\n  1: 0100007F\n", TCP, false).is_empty(), "lines that do not read");
    }

    /// Each fault in a reply is an error, never a socket made up: a message
    /// or attribute cut short or overlong, a reply to another request,
    /// netlink's error, a family neither IPv4 nor IPv6, and one socket more
    /// than the room left.
    #[test]
    fn a_hostile_or_truncated_reply_is_refused() {
        let whole = recorded("tcp4");
        for cut in 1..whole.len() {
            if let Ok((found, _)) = parse(&whole[..cut], 7, TCP, MAX_SOCKETS) {
                // A cut at a message's end reads the messages before it, no
                // more and none changed.
                let (all, _) = parse(&whole, 7, TCP, MAX_SOCKETS).unwrap();
                assert_eq!(found[..], all[..found.len()], "cut at {cut}");
            }
        }
        let mut long = whole.clone();
        long[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse(&long, 7, TCP, MAX_SOCKETS).is_err(), "a length beyond the reply");
        let mut zero = whole.clone();
        zero[0..4].copy_from_slice(&0u32.to_le_bytes());
        assert!(parse(&zero, 7, TCP, MAX_SOCKETS).is_err(), "a length of nothing");
        let mut short = whole.clone();
        short[0..4].copy_from_slice(&((HEADER + 8) as u32).to_le_bytes());
        assert!(parse(&short, 7, TCP, MAX_SOCKETS).is_err(), "a message shorter than inet_diag_msg");
        assert!(parse(&whole, 8, TCP, MAX_SOCKETS).is_err(), "a reply to another request");
        let mut family = whole.clone();
        family[HEADER] = 1;
        assert!(parse(&family, 7, TCP, MAX_SOCKETS).is_err(), "AF_UNIX in an Internet dump");
        let mut attr = whole.clone();
        // The first attribute after the first message's body, given a length
        // past its message's end.
        attr[HEADER + MESSAGE..HEADER + MESSAGE + 2].copy_from_slice(&0x0400u16.to_le_bytes());
        assert!(parse(&attr, 7, TCP, MAX_SOCKETS).is_err(), "an attribute past its message");
        let mut err = vec![0u8; HEADER + 4];
        err[0..4].copy_from_slice(&((HEADER + 4) as u32).to_le_bytes());
        err[4..6].copy_from_slice(&ERROR.to_le_bytes());
        err[8..12].copy_from_slice(&7u32.to_le_bytes());
        err[HEADER..].copy_from_slice(&(-1i32).to_le_bytes());
        assert!(parse(&err, 7, TCP, MAX_SOCKETS).is_err(), "netlink's error");
        assert!(parse(&whole, 7, TCP, 5).is_ok_and(|(s, e)| s.len() == 5 && e == End::Done), "five with room for five");
        // A message of another type is passed over, as netlink allows.
        let mut noop = vec![0u8; HEADER];
        noop[0..4].copy_from_slice(&(HEADER as u32).to_le_bytes());
        noop[4..6].copy_from_slice(&1u16.to_le_bytes());
        noop[8..12].copy_from_slice(&7u32.to_le_bytes());
        noop.extend(&whole);
        assert_eq!(parse(&noop, 7, TCP, MAX_SOCKETS).unwrap().0.len(), 5);
    }

    /// Past its room a dump keeps what it read and says it is full, rather than
    /// failing and leaving nothing.
    #[test]
    fn a_dump_past_its_room_keeps_what_it_read() {
        let whole = recorded("tcp4");
        let (four, end) = parse(&whole, 7, TCP, 4).expect("what was read is kept");
        assert_eq!((four.len(), end), (4, End::Full));
        let (all, _) = parse(&whole, 7, TCP, MAX_SOCKETS).unwrap();
        assert_eq!(four[..], all[..4]);
        let (none, end) = parse(&whole, 7, TCP, 0).unwrap();
        assert!(none.is_empty() && end == End::Full);
    }

    /// UDP is asked for in the state an unconnected socket has alone,
    /// as ss -lu asks, so connected sockets never count towards the room;
    /// TCP in the listening state alone; TCP first, so a full room keeps
    /// the listeners.
    #[test]
    fn udp_is_asked_for_unconnected_alone_and_tcp_first() {
        assert_eq!(ASKED, [(INET, TCP, 1 << 10), (INET6, TCP, 1 << 10), (INET, UDP, 1 << 7), (INET6, UDP, 1 << 7)]);
    }

    /// The fallback keeps listening TCP and unconnected UDP alone,
    /// within its room, and says when it is full.
    #[test]
    fn the_fallback_reads_what_waits_within_its_room() {
        let (tcp, full) = waiting_in(&recorded_net("tcp"), TCP, false, MAX_SOCKETS);
        assert!(!full && tcp.len() == 5 && tcp.iter().all(|i| i.state == LISTEN), "{tcp:?}");
        let (udp, _) = waiting_in(&recorded_net("udp"), UDP, false, MAX_SOCKETS);
        assert!(udp.iter().all(|i| i.state == 7) && udp.iter().all(|i| i.foreign.port() == 0), "{udp:?}");
        assert_eq!(udp.len(), 5, "the connected socket is left out");
        let (two, full) = waiting_in(&recorded_net("udp"), UDP, false, 2);
        assert!(full && two.len() == 2);
        let established = "h
 0: 0100007F:0016 0100007F:C350 01 0:0 0:0 0 1000 0 77 1 0
";
        assert!(waiting_in(established, TCP, false, MAX_SOCKETS).0.is_empty(), "a connection waits for no one");
    }

    /// A receive timeout of under a microsecond is one microsecond, never zero,
    /// which would wait for ever.
    #[test]
    fn a_timeout_is_never_zero() {
        assert_eq!(timeout_of(std::time::Duration::from_nanos(10)), (0, 1));
        assert_eq!(timeout_of(std::time::Duration::ZERO), (0, 1));
        assert_eq!(timeout_of(std::time::Duration::from_millis(1500)), (1, 500_000));
    }

    #[test]
    fn a_descriptors_link_names_its_socket() {
        assert_eq!(socket_inode(b"socket:[7631]"), Some(7631));
        assert_eq!(socket_inode(b"socket:[4294967295]"), Some(u32::MAX));
        for bad in [&b"socket:[4294967296]"[..], b"socket:[]", b"socket:[x]", b"pipe:[7631]", b"/dev/null", b"socket:[7631"] {
            assert_eq!(socket_inode(bad), None, "{}", String::from_utf8_lossy(bad));
        }
    }

    /// An IPv6 socket's addresses, and an IPv4 address the kernel's own byte
    /// order gives, read the same from both readers.
    #[test]
    fn addresses_are_read_in_the_kernels_order() {
        let v4 = parse_proc_net("h\n 0: 0AE01BAC:0044 00000000:0000 07 0:0 0:0 0 998 0 8795 2 0 0\n", UDP, false);
        assert_eq!(v4[0].local, addr("172.27.224.10:68"));
        let v6 = parse_proc_net("h\n 0: 00000000000000000000000001000000:47E4 00000000000000000000000000000000:0000 0A 0:0 0:0 0 1000 0 5727566 1 0\n", TCP, true);
        assert_eq!(v6[0].local, addr("[::1]:18404"));
        assert_eq!((v6[0].uid, v6[0].inode), (1000, 5727566));
        let _ = (IpAddr::V4(Ipv4Addr::LOCALHOST), Ipv6Addr::LOCALHOST);
    }
}
