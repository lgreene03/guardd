//! Each network flow on this Mac as the kernel's statistics control gives it
//! (`com.apple.network.statistics`, which `nettop` reads): one that is
//! closed is given as it closes, however short it was, and one a program made
//! through macOS's own frameworks is given with its addresses, which no
//! descriptor shows.
//!
//! The control's messages are private to macOS: the layout is that of xnu's
//! `bsd/net/ntstat.h`, seen to hold on macOS 26 and 27. So nothing is taken on
//! trust: a message that does not fit is counted as lost and never guessed at.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::Proto;

/// One flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flow {
    pub proto: Proto,
    pub local: SocketAddr,
    /// Unspecified, at port zero, for one that was never connected.
    pub foreign: SocketAddr,
    pub pid: u32,
    /// The process it was made for, where another made it; zero for none.
    pub for_pid: u32,
    /// Whether this is its last report.
    pub closed: bool,
    /// Whether it was made through macOS's own frameworks, and is no socket.
    pub framework: bool,
    /// The bytes it sent, whatever was sent again among them, and those of them
    /// that went by an interface but the loopback one, which is read of UDP
    /// alone.
    pub sent: u64,
    pub sent_out: u64,
    /// When its socket was made, on the clock of [`continuous`]; zero if not
    /// said.
    pub start: u64,
}

/// What one reading gave.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reading {
    pub flows: Vec<Flow>,
    /// Flows known to have been missed: no room for them, or not understood.
    pub lost: u64,
    /// Of those, the ones not understood.
    pub unread: u64,
}

impl Reading {
    fn not_read(&mut self) {
        self.lost += 1;
        self.unread += 1;
    }
}

const HEADER: usize = 16;
const ERROR: u32 = 1;
const REMOVED: u32 = 10_002;
const UPDATE: u32 = 10_006;
/// Header flags: a flow's last update, and one whose last update had no room.
const CLOSING: u16 = 1 << 2;
const DROPPED: u16 = 1 << 3;
/// In an update: its counts, its provider and its descriptor.
const AT_COUNTS: usize = 32;
const AT_PROVIDER: usize = 144;
const AT_DESCRIPTOR: usize = 152;
/// In the counts, the bytes sent by cellular, Wi-Fi and wired interfaces.
const AT_SENT: [usize; 3] = [40, 56, 72];
/// In the counts, all it sent; in a descriptor, when it started; and in a UDP
/// one the interface last used. The loopback one is the first.
const AT_ALL_SENT: usize = 24;
const AT_START: usize = 16;
const AT_INTERFACE: usize = 112;
const LOOPBACK: u32 = 1;
/// The providers: TCP and UDP by socket and by framework, and QUIC.
const TCP: u32 = 2;
const TCP_FRAMEWORK: u32 = 3;
const UDP: u32 = 4;
const UDP_FRAMEWORK: u32 = 5;
const QUIC: u32 = 8;

/// Where a descriptor holds what is read of it.
struct Layout {
    local: usize,
    foreign: usize,
    pid: usize,
    for_pid: usize,
}

const OF_TCP: Layout = Layout { local: 124, foreign: 152, pid: 116, for_pid: 120 };
const OF_UDP: Layout = Layout { local: 56, foreign: 84, pid: 128, for_pid: 196 };

fn bytes<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    bytes(b, at).map(u32::from_ne_bytes)
}

/// The `sockaddr` at `at`; None for bytes that are not one.
fn address(b: &[u8], at: usize) -> Option<SocketAddr> {
    const V4: u8 = 2;
    const V6: u8 = 30;
    let b = b.get(at..at.checked_add(28)?)?;
    let [len, family] = bytes(b, 0)?;
    let port = u16::from_be_bytes(bytes(b, 2)?);
    let ip = match (family, len) {
        (0, 0) => return (port == 0).then_some(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)),
        (V4, 0 | 16) => IpAddr::V4(Ipv4Addr::from(bytes::<4>(b, 4)?)),
        (V6, 0 | 28) => IpAddr::V6(Ipv6Addr::from(bytes::<16>(b, 8)?)),
        _ => return None,
    };
    Some(SocketAddr::new(ip.to_canonical(), port))
}

fn flow(message: &[u8], flags: u16) -> Option<Flow> {
    let (proto, framework, layout) = match u32_at(message, AT_PROVIDER)? {
        TCP => (Proto::Tcp, false, OF_TCP),
        TCP_FRAMEWORK => (Proto::Tcp, true, OF_TCP),
        UDP => (Proto::Udp, false, OF_UDP),
        UDP_FRAMEWORK => (Proto::Udp, true, OF_UDP),
        QUIC => (Proto::Udp, true, OF_TCP),
        _ => return None,
    };
    let d = message.get(AT_DESCRIPTOR..)?;
    let sent = |at: usize| bytes(message, AT_COUNTS + at).map_or(0, u64::from_ne_bytes);
    let by_kind = AT_SENT.into_iter().map(sent).fold(0, u64::saturating_add);
    // A tunnel's interface is of none of the three kinds.
    let tunnelled = proto == Proto::Udp && layout.pid == OF_UDP.pid && u32_at(d, AT_INTERFACE).is_some_and(|i| i > LOOPBACK);
    Some(Flow {
        proto,
        local: address(d, layout.local)?,
        foreign: address(d, layout.foreign)?,
        pid: u32_at(d, layout.pid).filter(|p| i32::try_from(*p).is_ok())?,
        for_pid: u32_at(d, layout.for_pid)?,
        closed: flags & CLOSING != 0,
        framework,
        sent: sent(AT_ALL_SENT),
        sent_out: if tunnelled { by_kind.max(sent(AT_ALL_SENT)) } else { by_kind },
        start: bytes(d, AT_START).map(u64::from_ne_bytes)?,
    })
}

/// What a datagram from the control, of one message or several, holds, added
/// to `to`; false if the control refused a request.
pub fn read(datagram: &[u8], to: &mut Reading) -> bool {
    let mut rest = datagram;
    let mut taken = true;
    while !rest.is_empty() {
        let (Some(kind), Some(length), Some(flags)) = (u32_at(rest, 8), bytes(rest, 12).map(u16::from_ne_bytes), bytes(rest, 14).map(u16::from_ne_bytes)) else {
            to.not_read();
            break;
        };
        // A reply to a request leaves its length out.
        let length = if length == 0 { rest.len() } else { usize::from(length) };
        if length < HEADER || length > rest.len() {
            to.not_read();
            break;
        }
        let (message, after) = rest.split_at(length);
        rest = after;
        match kind {
            UPDATE => match flow(message, flags) {
                Some(f) => to.flows.push(f),
                None => to.not_read(),
            },
            REMOVED if flags & DROPPED != 0 => to.lost += 1,
            ERROR => taken = false,
            _ => {}
        }
    }
    taken
}

#[cfg(target_os = "macos")]
pub use feed::{Feed, continuous};

#[cfg(target_os = "macos")]
mod feed {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::ops::RangeInclusive;
    use std::time::{Duration, Instant};

    use mach2::mach_time::{mach_absolute_time, mach_continuous_time};

    use super::{Proto, QUIC, Reading, TCP, TCP_FRAMEWORK, UDP, UDP_FRAMEWORK, read};

    const NAME: &[u8] = b"com.apple.network.statistics";
    /// Requests: every flow of a provider from now on, and the state of all.
    const ADD_ALL: u32 = 1002;
    const GET_UPDATE: u32 = 1007;
    /// Give each flow's addresses in its last report, and none as it starts.
    const NOT_AS_ADDED: u64 = 0x10_0000;
    /// Room for the kernel to queue in: the most it grants is taken.
    const ROOM: [libc::c_int; 3] = [4 << 20, 1 << 20, 256 << 10];
    /// The most one reading takes, so that no flood holds the reader.
    const MOST: usize = 16_384;

    /// How far past `until` a reading goes on while messages come.
    const OVER: Duration = Duration::from_millis(250);
    /// How long the kernel is given to report Guard's own connections, and how
    /// far apart, in ticks, two clocks may drift before one has been asleep.
    const PROOF: Duration = Duration::from_secs(2);
    const DRIFT: u64 = 24_000_000;

    /// The control, open; how far ahead of the clock that stops in sleep the
    /// other was when the feed was last proven; and what was read since the
    /// last reading was given.
    pub struct Feed {
        fd: OwnedFd,
        ahead: u64,
        kept: Reading,
    }

    /// Whether a reading of `flows` is to be given now, though more comes.
    fn enough(flows: usize, now: Instant, until: Instant) -> bool {
        flows >= MOST || now >= until + OVER
    }

    fn unslept() -> u64 {
        // SAFETY: it takes no argument and only reads a clock.
        unsafe { mach_absolute_time() }
    }

    fn ahead() -> u64 {
        // SAFETY: neither takes an argument, and both only read a clock.
        unsafe { mach_continuous_time().saturating_sub(mach_absolute_time()) }
    }

    /// `absolute`, a time by the clock that stops while the Mac sleeps, by the
    /// one that does not, as at the present.
    pub fn continuous(absolute: u64) -> u64 {
        absolute.saturating_add(ahead())
    }

    /// Two connections of this process's own, within this machine, made and
    /// closed: each as the kernel should report it.
    fn own() -> io::Result<[(Proto, SocketAddr, SocketAddr); 2]> {
        let here = (std::net::Ipv4Addr::LOCALHOST, 0);
        let u = UdpSocket::bind(here)?;
        let to = UdpSocket::bind(here)?.local_addr()?;
        u.connect(to)?;
        let udp = (Proto::Udp, u.local_addr()?, to);
        let l = TcpListener::bind(here)?;
        let t = TcpStream::connect_timeout(&l.local_addr()?, PROOF)?;
        drop(l.accept()?);
        Ok([udp, (Proto::Tcp, t.local_addr()?, l.local_addr()?)])
    }

    fn checked(r: libc::c_int) -> io::Result<libc::c_int> {
        if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
    }

    fn request(kind: u32, context: u64, body: &[u8]) -> Vec<u8> {
        let mut m = context.to_ne_bytes().to_vec();
        m.extend(kind.to_ne_bytes());
        m.extend(u16::try_from(16 + body.len()).unwrap_or(0).to_ne_bytes());
        m.extend(0u16.to_ne_bytes());
        m.extend(body);
        m
    }

    impl Feed {
        /// Ask the kernel for every flow from now on, and see that it gives
        /// this process's own as this build reads them.
        pub fn open() -> io::Result<Feed> {
            // SAFETY: no pointer is passed, and the descriptor is owned at once.
            let fd = unsafe { OwnedFd::from_raw_fd(checked(libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL))?) };
            // SAFETY: a ctl_info and a sockaddr_ctl are plain integers and
            // bytes, for which zeroes are a value.
            let (mut info, mut to): (libc::ctl_info, libc::sockaddr_ctl) = unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
            for (to, from) in info.ctl_name.iter_mut().zip(NAME) {
                *to = *from as libc::c_char;
            }
            to.sc_len = size_of::<libc::sockaddr_ctl>() as u8;
            to.sc_family = libc::AF_SYSTEM as u8;
            to.ss_sysaddr = libc::AF_SYS_CONTROL as u16;
            // SAFETY: each call is given this open descriptor and a pointer to
            // a live value of the size said.
            unsafe {
                checked(libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC))?;
                checked(libc::ioctl(fd.as_raw_fd(), libc::CTLIOCGINFO, &raw mut info))?;
                to.sc_id = info.ctl_id;
                checked(libc::connect(fd.as_raw_fd(), (&raw const to).cast(), size_of::<libc::sockaddr_ctl>() as libc::socklen_t))?;
                ROOM.iter().find(|room| libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, std::ptr::from_ref(*room).cast(), size_of::<libc::c_int>() as libc::socklen_t) == 0);
                checked(libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK))?;
            }
            let mut feed = Feed { fd, ahead: 0, kept: Reading::default() };
            for provider in [TCP, TCP_FRAMEWORK, UDP, UDP_FRAMEWORK, QUIC] {
                // The filter, no events, the provider, and no one process.
                let mut body = NOT_AS_ADDED.to_ne_bytes().to_vec();
                body.extend(0u64.to_ne_bytes());
                body.extend(provider.to_ne_bytes());
                body.extend([0; 20]);
                feed.send(&request(ADD_ALL, u64::from(provider), &body))?;
            }
            feed.prove()?;
            Ok(feed)
        }

        /// See that it gives this process's own connections as this build
        /// reads them. What else it gives meanwhile is in the next reading.
        pub fn prove(&mut self) -> io::Result<()> {
            let (now, before) = (ahead(), continuous(unslept()));
            let mine = own()?;
            self.gives(&mine, before..=continuous(unslept()))?;
            self.ahead = now;
            Ok(())
        }

        fn gives(&mut self, mine: &[(Proto, SocketAddr, SocketAddr)], made: RangeInclusive<u64>) -> io::Result<()> {
            let mut left = mine.to_vec();
            let mut kept = Reading::default();
            let until = Instant::now() + PROOF;
            while !left.is_empty() {
                if Instant::now() >= until {
                    return Err(io::Error::other("Guard's own connections are not in it as this build reads them"));
                }
                let r = self.read_until(Instant::now() + Duration::from_millis(20))?;
                for f in &r.flows {
                    left.retain(|own| f.pid != std::process::id() || !f.closed || (f.proto, f.local, f.foreign) != *own || !made.contains(&f.start));
                }
                kept.flows.extend(r.flows);
                kept.lost += r.lost;
                kept.unread += r.unread;
            }
            self.kept = kept;
            Ok(())
        }

        /// Whether the Mac has slept since the feed was proven, after which it
        /// is to be proven again.
        pub fn slept(&self) -> bool {
            ahead().abs_diff(self.ahead) > DRIFT
        }

        fn send(&self, m: &[u8]) -> io::Result<()> {
            // SAFETY: the pointer and length are of a live slice.
            let sent = unsafe { libc::send(self.fd.as_raw_fd(), m.as_ptr().cast(), m.len(), 0) };
            if sent < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
        }

        /// Ask for the state of every open flow, given by the readings after.
        pub fn ask_open(&self) -> io::Result<()> {
            self.send(&request(GET_UPDATE, 0, &u64::MAX.to_ne_bytes()))
        }

        /// What the kernel gives until `until`, taken as it comes so that its
        /// room does not fill. An error is one after which the feed is no use.
        pub fn read_until(&mut self, until: Instant) -> io::Result<Reading> {
            let mut reading = std::mem::take(&mut self.kept);
            let mut buffer = vec![0u8; 65_536];
            loop {
                // SAFETY: the pointer and length are of a live, writable buffer.
                let got = unsafe { libc::recv(self.fd.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len(), 0) };
                match usize::try_from(got) {
                    Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(n) => {
                        if !read(&buffer[..n], &mut reading) {
                            return Err(io::Error::other("the kernel refused a request for its flows"));
                        }
                        if enough(reading.flows.len(), Instant::now(), until) {
                            return Ok(reading);
                        }
                        continue;
                    }
                    Err(_) => match io::Error::last_os_error() {
                        e if e.kind() == io::ErrorKind::WouldBlock => {}
                        e if e.kind() == io::ErrorKind::Interrupted => continue,
                        // Messages were let go for want of room.
                        e if e.raw_os_error() == Some(libc::ENOBUFS) => {
                            reading.lost += 1;
                            continue;
                        }
                        e => return Err(e),
                    },
                }
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Ok(reading);
                }
                let mut p = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                let ms = left.max(Duration::from_millis(1)).as_millis().min(1000) as libc::c_int;
                // SAFETY: one live pollfd is passed, and its count.
                unsafe { libc::poll(&raw mut p, 1, ms) };
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_reading_ends_when_it_is_full_or_long_past_its_time() {
            let t = Instant::now();
            assert_eq!([enough(MOST - 1, t, t), enough(MOST, t, t + OVER), enough(0, t + OVER, t)], [false, true, true]);
        }

        /// A feed that does not give Guard's own connections, or gives another
        /// time, is not used, and what it gave meanwhile is not lost.
        #[test]
        fn a_feed_is_proven_by_what_it_gives() {
            let mut feed = Feed::open().unwrap();
            assert!(!feed.slept());
            feed.ahead = ahead() + 2 * DRIFT;
            assert!(feed.slept());
            let mine = own().unwrap();
            assert!(feed.gives(&mine, 0..=1).is_err(), "made at another time");
            let before = continuous(unslept());
            let mine = own().unwrap();
            feed.gives(&mine, before..=continuous(unslept())).unwrap();
            let kept = feed.read_until(Instant::now()).unwrap();
            assert!(mine.iter().all(|m| kept.flows.iter().any(|f| (f.proto, f.local, f.foreign) == *m)));
            feed.prove().unwrap();
            assert!(!feed.slept());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sockaddr(a: &str) -> Vec<u8> {
        let a: SocketAddr = a.parse().unwrap();
        let mut b = match a.ip() {
            IpAddr::V4(ip) => [&[16, 2][..], &a.port().to_be_bytes(), &ip.octets()].concat(),
            IpAddr::V6(ip) => [&[28, 30][..], &a.port().to_be_bytes(), &[0; 4], &ip.octets()].concat(),
        };
        b.resize(28, 0);
        b
    }

    /// An update as the kernel lays one out, `extra` bytes longer.
    fn update(provider: u32, local: &str, foreign: &str, (pid, for_pid): (u32, u32), flags: u16, sent: usize, extra: usize) -> Vec<u8> {
        let (at, size) = if matches!(provider, UDP | UDP_FRAMEWORK) { (OF_UDP, 280) } else { (OF_TCP, 344) };
        let mut m = vec![0; AT_DESCRIPTOR + size + extra];
        let length = u16::try_from(m.len()).unwrap();
        let mut put = |at: usize, b: &[u8]| m[at..at + b.len()].copy_from_slice(b);
        put(8, &UPDATE.to_ne_bytes());
        put(12, &length.to_ne_bytes());
        put(14, &flags.to_ne_bytes());
        put(AT_COUNTS + sent, &7u64.to_ne_bytes());
        put(AT_DESCRIPTOR + AT_START, &99u64.to_ne_bytes());
        put(AT_PROVIDER, &provider.to_ne_bytes());
        put(AT_DESCRIPTOR + at.local, &sockaddr(local));
        put(AT_DESCRIPTOR + at.foreign, &sockaddr(foreign));
        put(AT_DESCRIPTOR + at.pid, &pid.to_ne_bytes());
        put(AT_DESCRIPTOR + at.for_pid, &for_pid.to_ne_bytes());
        m
    }

    fn header(kind: u32, length: u16, flags: u16) -> Vec<u8> {
        [&[0; 8][..], &kind.to_ne_bytes(), &length.to_ne_bytes(), &flags.to_ne_bytes()].concat()
    }

    /// Every kind of flow, several to a datagram, with the longer descriptor
    /// of macOS 27.
    #[test]
    fn a_flow_is_read_with_its_ends_and_its_process() {
        let removed = [header(REMOVED, 24, 0), vec![0; 8]].concat();
        let datagram = [
            update(TCP, "10.0.0.2:50000", "203.0.113.9:443", (7, 0), CLOSING, 72, 0),
            removed,
            update(TCP_FRAMEWORK, "[2001:db8::2]:50001", "[2001:db8::9]:443", (8, 9), 0, 0, 16),
            update(UDP, "0.0.0.0:50002", "0.0.0.0:0", (10, 0), CLOSING, 40, 0),
            update(UDP_FRAMEWORK, "10.0.0.2:50003", "[::ffff:203.0.113.9]:53", (11, 12), CLOSING, 56, 0),
            update(QUIC, "10.0.0.2:50004", "203.0.113.9:443", (13, 0), CLOSING, 8, 16),
        ]
        .concat();
        let mut r = Reading::default();
        assert!(read(&datagram, &mut r));
        let a = |s: &str| s.parse().unwrap();
        let of = |proto, local, foreign, pid, for_pid, closed, framework, sent_out| Flow { proto, local: a(local), foreign: a(foreign), pid, for_pid, closed, framework, sent: 0, sent_out, start: 99 };
        assert_eq!(
            r.flows,
            [
                of(Proto::Tcp, "10.0.0.2:50000", "203.0.113.9:443", 7, 0, true, false, 7),
                of(Proto::Tcp, "[2001:db8::2]:50001", "[2001:db8::9]:443", 8, 9, false, true, 0),
                of(Proto::Udp, "0.0.0.0:50002", "0.0.0.0:0", 10, 0, true, false, 7),
                of(Proto::Udp, "10.0.0.2:50003", "203.0.113.9:53", 11, 12, true, true, 7),
                of(Proto::Udp, "10.0.0.2:50004", "203.0.113.9:443", 13, 0, true, true, 0),
            ]
        );
        assert_eq!(r.lost, 0);
    }

    /// Nothing that does not fit is guessed at, and each is counted.
    #[test]
    fn what_does_not_fit_is_counted_and_never_read() {
        let good = update(TCP, "10.0.0.2:50000", "203.0.113.9:443", (7, 0), CLOSING, 72, 0);
        let lost = |m: &[u8]| {
            let mut r = Reading::default();
            read(m, &mut r);
            (r.flows.len(), r.lost)
        };
        assert_eq!(lost(&good), (1, 0));
        let with = |at: usize, b: &[u8]| {
            let mut m = good.clone();
            m[at..at + b.len()].copy_from_slice(b);
            m
        };
        let foreign = AT_DESCRIPTOR + OF_TCP.foreign;
        for (what, m) in [
            ("a family that is none", with(foreign + 1, &[9])),
            ("a length that is no address's", with(foreign, &[200])),
            ("no address, at a port", with(foreign, &[0, 0])),
            ("a process below none", with(AT_DESCRIPTOR + OF_TCP.pid, &(-1i32).to_ne_bytes())),
            ("another provider", with(AT_PROVIDER, &9u32.to_ne_bytes())),
            ("longer than what came", with(12, &60_000u16.to_ne_bytes())),
            ("shorter than a header", with(12, &3u16.to_ne_bytes())),
            ("a last report there was no room for", header(REMOVED, 16, DROPPED)),
            ("half a header", vec![0; 9]),
        ] {
            assert_eq!(lost(&m), (0, 1), "{what}");
        }
        for n in 0..good.len() {
            let mut cut = good[..n].to_vec();
            if n >= HEADER {
                cut[12..14].copy_from_slice(&u16::try_from(n).unwrap().to_ne_bytes());
            }
            assert!(lost(&cut).0 == 0 || n >= AT_DESCRIPTOR + OF_TCP.foreign + 28, "{n}");
        }
        assert!(!read(&header(ERROR, 0, 0), &mut Reading::default()), "a refusal");
        assert!(read(&header(0, 0, 0), &mut Reading::default()), "an answer");
    }

    /// By a tunnel, whose interface is of no kind the counts tell apart, and
    /// within this machine.
    #[test]
    fn what_was_sent_by_a_tunnel_left_the_machine() {
        let sent = |interface: u32| {
            let mut m = update(UDP, "10.0.0.2:50000", "203.0.113.9:443", (7, 0), CLOSING, AT_ALL_SENT, 0);
            m[AT_DESCRIPTOR + AT_INTERFACE..][..4].copy_from_slice(&interface.to_ne_bytes());
            let mut r = Reading::default();
            read(&m, &mut r);
            (r.flows[0].sent, r.flows[0].sent_out)
        };
        assert_eq!([sent(0), sent(1), sent(9)], [(7, 0), (7, 0), (7, 7)]);
    }

    /// By several kinds of interface at once, each a part of the whole; and a
    /// count as large as its bytes hold is no overflow.
    #[test]
    fn what_was_sent_by_each_kind_of_interface_is_added() {
        let mut m = update(UDP, "0.0.0.0:50000", "0.0.0.0:0", (7, 0), CLOSING, AT_ALL_SENT, 0);
        let mut read_with = |at: usize, n: u64| {
            m[AT_COUNTS + at..][..8].copy_from_slice(&n.to_ne_bytes());
            let mut r = Reading::default();
            read(&m, &mut r);
            (r.flows[0].sent, r.flows[0].sent_out)
        };
        assert_eq!(read_with(AT_ALL_SENT, 100), (100, 0));
        assert_eq!([read_with(40, 5), read_with(56, 6), read_with(72, 7)], [(100, 5), (100, 11), (100, 18)]);
        assert_eq!(read_with(40, u64::MAX), (100, u64::MAX));
    }

    #[test]
    fn no_bytes_make_it_fail() {
        let mut seed = 1u64;
        let mut next = || {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            seed >> 33
        };
        let good = update(UDP, "10.0.0.2:50000", "203.0.113.9:443", (7, 0), CLOSING, 72, 0);
        for _ in 0..100_000 {
            let mut m = good.clone();
            for _ in 0..1 + next() % 6 {
                let at = next() as usize % m.len();
                m[at] = next() as u8;
            }
            m.truncate(next() as usize % (m.len() + 1));
            read(&m, &mut Reading::default());
        }
    }

    /// The kernel itself: this process's own connection, made and closed at
    /// once, is given with its place. Connecting a UDP socket sends nothing.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_kernel_gives_a_connection_closed_at_once() {
        use std::time::{Duration, Instant};
        let mut feed = Feed::open().expect("the control");
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        s.connect("127.0.0.1:4433").unwrap();
        let local = s.local_addr().unwrap();
        drop(s);
        let until = Instant::now() + Duration::from_secs(5);
        let mut found = None;
        while found.is_none() && Instant::now() < until {
            found = feed.read_until(Instant::now() + Duration::from_millis(50)).unwrap().flows.into_iter().find(|f| f.local == local);
        }
        let f = found.expect("given");
        assert_eq!((f.pid, f.closed, f.framework, f.sent, f.sent_out), (std::process::id(), true, false, 0, 0));
        assert!(f.start > 0 && f.start <= continuous(u64::MAX / 2));
        assert_eq!(f.foreign, "127.0.0.1:4433".parse().unwrap());
    }

    /// The kernel itself: how much a connection has sent is given while it is
    /// open, when asked for, and as it closes, and is not what it received.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_kernel_gives_how_much_a_connection_sent() {
        use std::io::{Read, Write};
        use std::time::{Duration, Instant};
        const SENT: usize = 700_000;
        // What is sent again is counted too.
        let about = |n: u64| (SENT as u64..SENT as u64 + 100_000).contains(&n);
        let mut feed = Feed::open().expect("the control");
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut s, _) = l.accept().unwrap();
        let local = c.local_addr().unwrap();
        let taker = std::thread::spawn(move || {
            let mut got = vec![0; SENT];
            s.read_exact(&mut got).unwrap();
            s.write_all(&[1; 300_000]).unwrap();
            let _ = s.read(&mut [0; 1]);
        });
        c.write_all(&vec![0; SENT]).unwrap();
        c.read_exact(&mut [0; 300_000]).unwrap();
        let mut given = |closed: bool| {
            let until = Instant::now() + Duration::from_secs(5);
            while Instant::now() < until {
                feed.ask_open().unwrap();
                let flows = feed.read_until(Instant::now() + Duration::from_millis(50)).unwrap().flows;
                if let Some(f) = flows.iter().find(|f| f.local == local && f.closed == closed) {
                    return (f.sent, f.start);
                }
            }
            panic!("not given, closed: {closed}");
        };
        let (sent, start) = given(false);
        assert!(about(sent) && start > 0);
        drop(c);
        taker.join().unwrap();
        let (sent, last) = given(true);
        assert!(about(sent) && last == start, "one flow by when its socket was made");
    }
}
