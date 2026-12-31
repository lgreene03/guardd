//! Passing a connection on to the agent that holds the keys, one message at
//! a time: the agent protocol answers every request before the next is sent
//! (`policy::agent`), so the proxy reads each whole, passes it on, and
//! passes the agent's answer back. Built and tested over any pair of
//! streams.

use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use policy::agent;

/// The most requests a refused connection is answered before it is closed.
pub const MAX_REFUSED: usize = 64;

/// How long a refused connection may last in all, however its peer sends,
/// as Linux's proxy holds one.
pub const REFUSED_WAIT: Duration = Duration::from_secs(2);

/// How long a judged connection's client may take over each message, from
/// the end of the last answer; `ssh` asks at once while it signs in, then
/// closes the connection.
pub const BOUND_IDLE: Duration = Duration::from_secs(30);

/// How long any connection may take to send its first message, before
/// anyone is asked about the peer: Apple's `ssh` sends its bind at once
/// (measured on macOS 26), and a connection that sends nothing holds a waiting
/// place no longer.
pub const FIRST_WAIT: Duration = Duration::from_secs(3);

/// A client's end with a deadline that every read and write is held to:
/// one for the connection's whole life, one renewed at each message, so
/// that a peer sending a byte at a time cannot hold a connection longer
/// (as in Linux's proxy), or none, for a connection passed
/// on whole.
pub struct Timed {
    s: UnixStream,
    until: Option<Instant>,
    each: Option<Duration>,
}

impl Timed {
    /// A deadline `first` for the first message, then `each` from the start
    /// of each later one.
    pub fn first_then(s: UnixStream, first: Duration, each: Duration) -> Timed {
        Timed { s, until: Some(Instant::now() + first), each: Some(each) }
    }

    /// A new message begins: a deadline renewed at each message starts
    /// again.
    pub fn renew(&mut self) {
        if let Some(each) = self.each {
            self.until = Some(Instant::now() + each);
        }
    }

    /// From now on, one deadline, `within` from now.
    pub fn only(&mut self, within: Duration) {
        self.until = Some(Instant::now() + within);
        self.each = None;
    }

    /// From now on, no deadline.
    pub fn unbounded(&mut self) {
        self.until = None;
        self.each = None;
    }

    fn left(&self) -> io::Result<Option<Duration>> {
        let Some(until) = self.until else { return Ok(None) };
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() { Err(io::Error::new(io::ErrorKind::TimedOut, "the connection's time is up")) } else { Ok(Some(left)) }
    }
}

/// A deadline set on the socket. macOS refuses `setsockopt` with `EINVAL`
/// once a Unix-domain socket's peer has closed it (seen on this crate's
/// tests on macOS 26.5), which says only that the peer has gone: the read
/// or write that follows then gives the end, or fails, as it would.
pub fn set(r: io::Result<()>) -> io::Result<()> {
    match r {
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => Ok(()),
        r => r,
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.left()?;
        set(self.s.set_read_timeout(left))?;
        self.s.read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let left = self.left()?;
        set(self.s.set_write_timeout(left))?;
        self.s.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.s.flush()
    }
}

/// How often a wait on the keys' agent, or for a place, looks whether the
/// client is still there.
pub const LOOK_EVERY: Duration = Duration::from_millis(500);

/// A connection to the agent that holds the keys.
pub trait Agent: Read + Write {
    /// How long it may take over an answer, if there is an end to it.
    fn limit(&self) -> Option<Duration>;
    /// Whether something may be read within `within`: bytes, an end or an
    /// error.
    fn ready(&mut self, within: Duration) -> io::Result<bool>;
}

impl Agent for UnixStream {
    fn limit(&self) -> Option<Duration> {
        self.read_timeout().ok().flatten()
    }

    fn ready(&mut self, within: Duration) -> io::Result<bool> {
        let mut p = libc::pollfd { fd: self.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: `p` is one writable pollfd, as poll(2) is told.
        match unsafe { libc::poll(&mut p, 1, within.as_millis().clamp(1, 60_000) as libc::c_int) } {
            -1 => match io::Error::last_os_error() {
                e if e.kind() == io::ErrorKind::Interrupted => Ok(false),
                e => Err(e),
            },
            n => Ok(n > 0),
        }
    }
}

/// Pass one message on to the agent and give its answer, waiting for it
/// only until its limit, if it has one, or the client is `gone`: a prompt the
/// developer answers may keep the agent for as long as it likes, and a client
/// that has given up on it would otherwise hold its place all that time.
pub fn ask_agent(keys: &mut impl Agent, body: &[u8], gone: &dyn Fn() -> bool) -> io::Result<Vec<u8>> {
    agent::write_message(keys, body)?;
    let until = keys.limit().map(|l| Instant::now() + l);
    loop {
        let left = until.map_or(LOOK_EVERY, |u| u.saturating_duration_since(Instant::now()));
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "the keys' agent took too long to answer"));
        }
        if keys.ready(left.min(LOOK_EVERY))? {
            break;
        }
        if gone() {
            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "the client closed its end before the keys' agent answered"));
        }
    }
    agent::read_message(keys)?.ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "the agent ended the connection"))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use policy::agent::{EXTENSION, SUCCESS};
    use std::os::unix::net::UnixStream;

    /// A stand-in agent: accepts each bind with success, answers every other
    /// request with its number plus 100, and keeps what it was sent.
    pub fn stand_in_agent(mut a: UnixStream) -> std::thread::JoinHandle<Vec<Vec<u8>>> {
        std::thread::spawn(move || {
            let mut seen = Vec::new();
            while let Ok(Some(body)) = agent::read_message(&mut a) {
                let answer = if body[0] == EXTENSION { [SUCCESS] } else { [body[0].wrapping_add(100)] };
                seen.push(body);
                if agent::write_message(&mut a, &answer).is_err() {
                    break;
                }
            }
            seen
        })
    }

    /// What `f` gives, within half a minute: a wait that does not end fails
    /// the test and does not hold it.
    pub fn in_time<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (done, is_done) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(f());
        });
        is_done.recv_timeout(Duration::from_secs(30)).expect("it ends, with what was looked for")
    }

    /// The wait on an agent with no limit to its answer ends once the client
    /// is gone, and goes on until then.
    #[test]
    fn a_wait_with_no_limit_ends_with_the_client() {
        let (mut to_agent, _silent) = UnixStream::pair().unwrap();
        assert_eq!(to_agent.limit(), None);
        let looked = in_time(move || {
            let looks = std::cell::Cell::new(0);
            let e = ask_agent(&mut to_agent, &[agent::REQUEST_IDENTITIES], &|| {
                looks.set(looks.get() + 1);
                looks.get() == 2
            })
            .unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted);
            looks.get()
        });
        assert_eq!(looked, 2);
    }

    pub fn ask(c: &mut UnixStream, body: &[u8]) -> Vec<u8> {
        agent::write_message(c, body).unwrap();
        agent::read_message(c).unwrap().expect("an answer")
    }
}
