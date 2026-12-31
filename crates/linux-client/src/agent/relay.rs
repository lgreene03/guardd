//! Passing one connection on to the agent, as `guardd-linux` answered for
//! it: whole, for a process in no session; one message at a time, judged,
//! for a session's bound `ssh`; or not at all, every request answered with
//! failure, for anything else from a session. Built and tested on every
//! system, over any pair of streams.

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;

use super::limits::{Kind, LOOK_EVERY, Turns};
use super::protocol::{self, Binding, Ended, FAILURE_MESSAGE, Step};
use crate::agent_wire::Answer;

/// The most requests a refused connection is answered before it is closed.
pub const MAX_REFUSED: usize = 64;

/// How long a refused connection may last in all, however its peer sends.
pub const REFUSED_WAIT: Duration = Duration::from_secs(2);

/// How long a judged connection's client may take over each message, from
/// the end of the last answer; `ssh` asks at once while it signs in, then
/// closes the connection.
pub const BOUND_IDLE: Duration = Duration::from_secs(30);

/// The slot a connection has once `guardd-linux` has answered for its peer.
pub fn slot_for(answer: &Answer) -> Kind {
    match answer {
        Answer::Outside => Kind::Whole,
        Answer::Bound { .. } => Kind::Bound,
        Answer::Refused { .. } | Answer::Recorded => Kind::Refused,
    }
}

/// A client's end with a deadline that every read and write is held to:
/// one for the connection's whole life, or one renewed at each message, so
/// that a peer sending a byte at a time cannot hold a connection longer.
pub struct Timed {
    s: UnixStream,
    until: std::time::Instant,
    each: Option<Duration>,
}

impl Timed {
    /// One deadline, `within` from now, for everything.
    pub fn overall(s: UnixStream, within: Duration) -> Timed {
        Timed { s, until: std::time::Instant::now() + within, each: None }
    }

    /// A deadline `each` from the start of each message.
    pub fn per_message(s: UnixStream, each: Duration) -> Timed {
        Timed { s, until: std::time::Instant::now() + each, each: Some(each) }
    }

    /// A new message begins: a deadline renewed at each message starts
    /// again.
    pub fn renew(&mut self) {
        if let Some(each) = self.each {
            self.until = std::time::Instant::now() + each;
        }
    }

    fn left(&self) -> io::Result<Duration> {
        let left = self.until.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() { Err(io::Error::new(io::ErrorKind::TimedOut, "the connection's time is up")) } else { Ok(left) }
    }
}

/// A deadline set on the socket. macOS, where this is tested, refuses one
/// with `EINVAL` once the peer has closed, which says only that: the read or
/// write that follows gives what is left, or the end.
fn set(r: io::Result<()>) -> io::Result<()> {
    match r {
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => Ok(()),
        r => r,
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.left()?;
        set(self.s.set_read_timeout(Some(left)))?;
        self.s.read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let left = self.left()?;
        set(self.s.set_write_timeout(Some(left)))?;
        self.s.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.s.flush()
    }
}

/// Whether the client has closed its connection, rather than said all it
/// will: nothing can be sent to it any more, which a send of no bytes shows
/// without a byte sent.
fn closed(client: &UnixStream) -> bool {
    let none: [u8; 0] = [];
    // SAFETY: sends no bytes, from an empty array, on a descriptor borrowed
    // for the call.
    let sent = unsafe { libc::send(client.as_raw_fd(), none.as_ptr().cast(), 0, libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT) };
    sent == -1 && matches!(io::Error::last_os_error().raw_os_error(), Some(libc::EPIPE | libc::ECONNRESET | libc::ENOTCONN))
}

/// Pass everything on, both ways, until either side ends: for a process in
/// no session, as if the proxy were not there. A client that has closed ends
/// it soon, though the agent is yet to answer: a prompt the developer
/// answers may keep the agent for as long as it likes, and one given up on
/// would otherwise hold its place all that time.
pub fn whole(client: UnixStream, agent: UnixStream) -> io::Result<()> {
    let (client, agent) = (&client, &agent);
    let (ended, has_ended) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|s| {
        std::thread::Builder::new().name("relay-up".into()).spawn_scoped(s, move || {
            let _ = io::copy(&mut &*client, &mut &*agent);
            let _ = agent.shutdown(Shutdown::Write);
            while has_ended.recv_timeout(LOOK_EVERY) == Err(RecvTimeoutError::Timeout) {
                if closed(client) {
                    let _ = agent.shutdown(Shutdown::Both);
                    return;
                }
            }
        })?;
        let _ = io::copy(&mut &*agent, &mut &*client);
        drop(ended);
        let _ = client.shutdown(Shutdown::Both);
        let _ = agent.shutdown(Shutdown::Both);
        Ok(())
    })
}

/// What one judged connection came to, for the proxy's line.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Told {
    /// The requests refused, by why, in order, at most [`MAX_REFUSED`].
    pub refused: Vec<&'static str>,
    /// Why it was ended, if it was.
    pub ended: Option<Ended>,
    /// Why it could not go on, if a client that ended its own end is not
    /// why: what was refused before it is told all the same.
    pub failed: Option<String>,
    /// The telling of its first signature, if one was passed: Ok, or why it
    /// could not be told.
    pub signin: Option<Result<(), String>>,
}

/// Answer the client, in a time of the answer's own: what the keys' agent
/// and the telling took is not the client's, whose time for its message may
/// be up by now.
fn answer_with(client: &mut Timed, body: &[u8]) -> io::Result<()> {
    client.renew();
    protocol::write_message(client, body)
}

/// Pass one message on to the agent, in its turn, and give its answer. If it
/// gives none, the client is given the protocol's failure, so that `ssh` goes
/// on to its next way to sign in, and the error ends the connection, since an
/// answer that comes late would be taken for the next message's. The turn is
/// then kept, for [`wait_out`].
fn ask_agent(client: &mut Timed, agent: &mut (impl Read + Write), turns: &mut Turns, body: &[u8]) -> io::Result<Vec<u8>> {
    let why = if turns.take(|| !closed(&client.s)) {
        match protocol::write_message(agent, body).and_then(|()| protocol::read_message(agent)) {
            Ok(Some(answer)) => {
                turns.give();
                return Ok(answer);
            }
            Ok(None) => "the keys' agent ended the connection".to_owned(),
            Err(e) => format!("the keys' agent did not answer: {e}"),
        }
    } else if closed(&client.s) {
        // Never sent: the agent would still take it up, with no one to answer.
        return Err(io::Error::other("it had gone before its request's turn with the keys' agent came, so the agent was never sent it"));
    } else {
        "the keys' agent had another request of a session's all the time this one could wait".to_owned()
    };
    let _ = answer_with(client, &[protocol::FAILURE]);
    Err(io::Error::other(why))
}

/// Keep the turn of a request the agent did not answer in time until the
/// agent has done with it, for as long as that takes: OpenSSH's agent still
/// takes up a request whose asker has gone, so with the turn given back a
/// session could line up one prompt after another before the developer. While
/// the agent is at a prompt it serves no one, so no other is held up by this.
pub fn wait_out(agent: &UnixStream, turns: Turns) {
    if turns.held() {
        // The agent closes the connection once it has read to its end.
        let _ = agent.shutdown(Shutdown::Write);
        let _ = agent.set_read_timeout(None);
        let _ = io::copy(&mut &*agent, &mut io::sink());
    }
    drop(turns);
}

/// Pass on one message at a time, each judged ([`Binding::judge`]), the
/// agent's answer to each passed back: for a session's `ssh`. The agent
/// protocol answers every request before the next is sent. `own` gives
/// this machine's own host keys, read again when they change, asked only
/// for an extension. `signin` tells the first signature the agent signed,
/// once, as the host key the connection was bound to, before the client has
/// its answer, since the process that asked runs only while it waits for it
/// and no pidfd names one that has ended; it holds the answer up for as long
/// as the telling takes, which it is to bound, and a failure of it is the
/// connection's to say, never the sign-in's.
pub fn judged(
    client: &mut Timed,
    agent: &mut (impl Read + Write),
    turns: &mut Turns,
    own: &mut dyn FnMut() -> Vec<Vec<u8>>,
    signin: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Told {
    let mut told = Told::default();
    if let Err(e) = judge_each(client, agent, turns, own, signin, &mut told) {
        told.failed = Some(e.to_string());
    }
    told
}

fn judge_each(
    client: &mut Timed,
    agent: &mut (impl Read + Write),
    turns: &mut Turns,
    own: &mut dyn FnMut() -> Vec<Vec<u8>>,
    signin: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    told: &mut Told,
) -> io::Result<()> {
    let mut binding = Binding::default();
    loop {
        client.renew();
        let Some(body) = protocol::read_message(client)? else { return Ok(()) };
        let keys = if body.first() == Some(&protocol::EXTENSION) { own() } else { Vec::new() };
        match binding.judge(&body, &keys) {
            Step::Pass => {
                let answer = ask_agent(client, agent, turns, &body)?;
                if body.first() == Some(&protocol::SIGN_REQUEST)
                    && answer.first() != Some(&protocol::FAILURE)
                    && told.signin.is_none()
                    && let Some(host) = binding.host_key()
                {
                    told.signin = Some(signin(host));
                }
                answer_with(client, &answer)?;
            }
            Step::Bind { hostkey, session_id } => {
                let answer = ask_agent(client, agent, turns, &body)?;
                binding.answered(hostkey, session_id, &answer);
                answer_with(client, &answer)?;
            }
            Step::Refuse(why) => {
                if told.refused.len() < MAX_REFUSED {
                    told.refused.push(why);
                }
                answer_with(client, &[protocol::FAILURE])?;
            }
            Step::End(why) => {
                told.ended = Some(why);
                answer_with(client, &[protocol::FAILURE])?;
                return Ok(());
            }
        }
    }
}

/// Answer each request with failure, at most [`MAX_REFUSED`], until the
/// peer ends or the client's deadline, one for the whole connection,
/// passes: for anything from a session that is not its `ssh`. Nothing
/// reaches the agent. Gives what each asked, in order.
pub fn refused(client: &mut Timed) -> Vec<&'static str> {
    let mut asked = Vec::new();
    while asked.len() < MAX_REFUSED {
        match protocol::read_message(client) {
            Ok(Some(body)) => {
                asked.push(protocol::named(&body));
                if client.write_all(&FAILURE_MESSAGE).is_err() {
                    break;
                }
            }
            _ => break,
        }
    }
    asked
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::limits::Places;
    use crate::protocol::tests::{bind, bind_for, hostkey, sign, userauth_data};
    use crate::protocol::{ADD_IDENTITY, EXTENSION, LOCK, REQUEST_IDENTITIES, SIGN_REQUEST, SUCCESS};

    /// Turns of a connection alone in its account.
    fn turns() -> Turns {
        Turns::new(Default::default(), 1000, Duration::from_secs(10))
    }

    /// A stand-in agent: accepts each bind with success, answers every other
    /// request with its number plus 100, and keeps what it was sent.
    fn stand_in_agent(mut a: UnixStream) -> std::thread::JoinHandle<Vec<Vec<u8>>> {
        std::thread::spawn(move || {
            let mut seen = Vec::new();
            while let Ok(Some(body)) = protocol::read_message(&mut a) {
                let answer = if body[0] == EXTENSION { [SUCCESS] } else { [body[0].wrapping_add(100)] };
                seen.push(body);
                if protocol::write_message(&mut a, &answer).is_err() {
                    break;
                }
            }
            seen
        })
    }

    fn ask(c: &mut UnixStream, body: &[u8]) -> Vec<u8> {
        protocol::write_message(c, body).unwrap();
        protocol::read_message(c).unwrap().expect("an answer")
    }

    /// Run a judged connection against the stand-in agent, this machine's
    /// own host key being `hostkey(9)`; gives the client's end, the proxy's
    /// thread and the agent's.
    fn judged_pair() -> (UnixStream, std::thread::JoinHandle<Told>, std::thread::JoinHandle<Vec<Vec<u8>>>) {
        let (client, proxy_side) = UnixStream::pair().unwrap();
        let (mut to_agent, agent_side) = UnixStream::pair().unwrap();
        let agent = stand_in_agent(agent_side);
        let mut timed = Timed::per_message(proxy_side, Duration::from_secs(10));
        let proxy = std::thread::spawn(move || judged(&mut timed, &mut to_agent, &mut turns(), &mut || vec![hostkey(9)], &mut |_| Ok(())));
        (client, proxy, agent)
    }

    /// A refused peer that announces a long message and sends a byte at a time
    /// is let go at its one deadline, not held.
    #[test]
    fn a_trickling_refused_peer_is_let_go_at_its_deadline() {
        let (mut client, proxy_side) = UnixStream::pair().unwrap();
        let started = std::time::Instant::now();
        let proxy = std::thread::spawn(move || refused(&mut Timed::overall(proxy_side, Duration::from_millis(400))));
        client.write_all(&(1000u32).to_be_bytes()).unwrap();
        let trickle = std::thread::spawn(move || {
            for _ in 0..40 {
                if client.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let asked = proxy.join().unwrap();
        let took = started.elapsed();
        assert!(asked.is_empty());
        assert!(took < Duration::from_millis(1200), "held {took:?}");
        let _ = trickle.join();
    }

    /// Each answer has its own kind of slot, so that a session's `ssh` is
    /// never in the developer's.
    #[test]
    fn each_answer_has_its_kind_of_slot() {
        assert_eq!(slot_for(&Answer::Outside), Kind::Whole);
        assert_eq!(slot_for(&Answer::Bound { session: "8.1".into() }), Kind::Bound);
        assert_eq!(slot_for(&Answer::Refused { why: "no".into() }), Kind::Refused);
        assert_eq!(slot_for(&Answer::Recorded), Kind::Refused);
    }

    /// What a client sent before it closed is read all the same.
    #[test]
    fn a_message_sent_before_the_client_closed_is_read() {
        let (mut client, proxy_side) = UnixStream::pair().unwrap();
        protocol::write_message(&mut client, &[REQUEST_IDENTITIES]).unwrap();
        drop(client);
        assert_eq!(refused(&mut Timed::overall(proxy_side, Duration::from_secs(10))), ["a list of the keys"]);
    }

    /// A judged connection's client that sends nothing more is let go once
    /// its time for a message is up.
    #[test]
    fn an_idle_judged_client_is_let_go() {
        let (_client, proxy_side) = UnixStream::pair().unwrap();
        let (mut to_agent, _agent_side) = UnixStream::pair().unwrap();
        let started = std::time::Instant::now();
        let r = judged(&mut Timed::per_message(proxy_side, Duration::from_millis(300)), &mut to_agent, &mut turns(), &mut || Vec::new(), &mut |_| Ok(()));
        assert!(r.failed.is_some(), "timed out");
        assert!(started.elapsed() < Duration::from_millis(1200));
    }

    /// A keys' agent that takes the request and gives no answer, or ends, or
    /// is gone already, leaves the client with the protocol's failure, not a
    /// connection closed under it, and nothing is asked on it again.
    #[test]
    fn an_agent_that_gives_no_answer_is_a_failure_to_the_client() {
        for end in ["silent", "ends", "gone"] {
            let (mut client, proxy_side) = UnixStream::pair().unwrap();
            let (mut to_agent, mut agent_side) = UnixStream::pair().unwrap();
            to_agent.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
            let agent = std::thread::spawn(move || {
                if end != "gone" {
                    let _ = protocol::read_message(&mut agent_side);
                }
                (end == "silent").then_some(agent_side)
            });
            let held = (end == "gone").then(|| agent.join().unwrap());
            let proxy = std::thread::spawn(move || judged(&mut Timed::per_message(proxy_side, Duration::from_secs(10)), &mut to_agent, &mut turns(), &mut Vec::new, &mut |_| Ok(())));
            assert_eq!(ask(&mut client, &bind(0)), [protocol::FAILURE], "{end}");
            assert!(protocol::read_message(&mut client).unwrap().is_none(), "{end}: ended");
            let told = proxy.join().unwrap();
            assert!(told.failed.as_ref().is_some_and(|w| w.starts_with("the keys' agent")), "{end}: {told:?}");
            drop(held);
        }
    }

    /// The keys' agent's time over an answer, and the telling's, are not the
    /// client's, whose own for its message may be up by then.
    #[test]
    fn an_agent_slower_than_the_clients_own_time_is_still_answered() {
        let (mut client, proxy_side) = UnixStream::pair().unwrap();
        let (mut to_agent, mut agent_side) = UnixStream::pair().unwrap();
        std::thread::spawn(move || {
            while let Ok(Some(body)) = protocol::read_message(&mut agent_side) {
                std::thread::sleep(Duration::from_millis(500));
                let _ = protocol::write_message(&mut agent_side, &[body[0].wrapping_add(100)]);
            }
        });
        let proxy = std::thread::spawn(move || judged(&mut Timed::per_message(proxy_side, Duration::from_millis(300)), &mut to_agent, &mut turns(), &mut Vec::new, &mut |_| Ok(())));
        assert_eq!(ask(&mut client, &[REQUEST_IDENTITIES]), [REQUEST_IDENTITIES + 100]);
        drop(client);
        proxy.join().unwrap();
    }

    /// What a session was refused is told though its client then fails: one
    /// that asks for what it may not have and cuts its next message short, or
    /// says nothing more, hides nothing.
    #[test]
    fn what_was_refused_is_told_though_the_client_fails() {
        for cut in [&[0u8, 0, 0, 9, 1][..], &[]] {
            let (mut client, proxy_side) = UnixStream::pair().unwrap();
            let (mut to_agent, _agent_side) = UnixStream::pair().unwrap();
            let proxy = std::thread::spawn(move || judged(&mut Timed::per_message(proxy_side, Duration::from_millis(300)), &mut to_agent, &mut turns(), &mut Vec::new, &mut |_| Ok(())));
            assert_eq!(ask(&mut client, &[LOCK]), [protocol::FAILURE]);
            client.write_all(cut).unwrap();
            let told = proxy.join().unwrap();
            assert_eq!(told.refused.len(), 1);
            assert!(told.failed.is_some());
        }
    }

    /// A session's ssh: its list, its bind for signing in and its signature
    /// of that sign-in reach the agent and are answered; an add, a lock and
    /// a signature of anything else are answered with failure and never
    /// reach it; a bind for forwarding ends the connection, and nothing
    /// after it is read.
    #[test]
    fn a_judged_connection_passes_on_only_what_signing_in_needs() {
        let (mut client, proxy, agent) = judged_pair();
        assert_eq!(ask(&mut client, &[REQUEST_IDENTITIES]), [REQUEST_IDENTITIES + 100]);
        assert_eq!(ask(&mut client, &sign(&userauth_data(&[7u8; 32], b"publickey", None))), [protocol::FAILURE], "before the bind");
        assert_eq!(ask(&mut client, &bind(0)), [SUCCESS]);
        assert_eq!(ask(&mut client, &sign(&userauth_data(&[7u8; 32], b"publickey", None))), [SIGN_REQUEST + 100]);
        assert_eq!(ask(&mut client, &sign(b"SSHSIG\0\0\0\x03git")), [protocol::FAILURE]);
        assert_eq!(ask(&mut client, &[ADD_IDENTITY, 1]), [protocol::FAILURE]);
        assert_eq!(ask(&mut client, &[LOCK]), [protocol::FAILURE]);
        assert_eq!(ask(&mut client, &bind(1)), [protocol::FAILURE]);
        let told = proxy.join().unwrap();
        assert_eq!(told.ended, Some(Ended::Forwarding));
        assert_eq!(told.refused.len(), 4, "{:?}", told.refused);
        // Ended: the agent's side sees the end, and only what was passed on.
        drop(client);
        let seen = agent.join().unwrap();
        assert_eq!(seen.iter().map(|b| b[0]).collect::<Vec<_>>(), [REQUEST_IDENTITIES, EXTENSION, SIGN_REQUEST]);
    }

    /// A session's ssh signing in to this machine is ended at its bind, which
    /// never reaches the agent, and nothing is signed.
    #[test]
    fn a_sign_in_to_this_machine_is_ended() {
        let (mut client, proxy, agent) = judged_pair();
        assert_eq!(ask(&mut client, &[REQUEST_IDENTITIES]), [REQUEST_IDENTITIES + 100]);
        assert_eq!(ask(&mut client, &bind_for(&hostkey(9), &[7u8; 32], 0)), [protocol::FAILURE]);
        assert_eq!(proxy.join().unwrap().ended, Some(Ended::ThisMachine));
        let _ = protocol::write_message(&mut client, &sign(&userauth_data(&[7u8; 32], b"publickey", None)));
        drop(client);
        assert_eq!(agent.join().unwrap().iter().map(|b| b[0]).collect::<Vec<_>>(), [REQUEST_IDENTITIES]);
    }

    /// Anything else from a session: every request answered with failure,
    /// nothing passed on, and what each asked kept for the line.
    #[test]
    fn a_refused_connection_is_answered_failure_and_reaches_nothing() {
        let (mut client, proxy_side) = UnixStream::pair().unwrap();
        let proxy = std::thread::spawn(move || refused(&mut Timed::overall(proxy_side, Duration::from_secs(10))));
        assert_eq!(ask(&mut client, &[REQUEST_IDENTITIES]), [protocol::FAILURE]);
        assert_eq!(ask(&mut client, &[19]), [protocol::FAILURE]);
        drop(client);
        assert_eq!(proxy.join().unwrap(), vec!["a list of the keys", "every key removed"]);
    }

    /// At most so many refused requests are answered before the connection
    /// is closed.
    #[test]
    fn a_refused_connection_is_answered_only_so_often() {
        let (mut client, proxy_side) = UnixStream::pair().unwrap();
        let proxy = std::thread::spawn(move || refused(&mut Timed::overall(proxy_side, Duration::from_secs(10))));
        for _ in 0..MAX_REFUSED {
            assert_eq!(ask(&mut client, &[REQUEST_IDENTITIES]), [protocol::FAILURE]);
        }
        assert_eq!(proxy.join().unwrap().len(), MAX_REFUSED);
        let _ = protocol::write_message(&mut client, &[REQUEST_IDENTITIES]);
        assert!(matches!(protocol::read_message(&mut client), Ok(None) | Err(_)), "closed");
    }

    /// Outside any session everything is passed on as it came, both ways,
    /// whatever it asks.
    #[test]
    fn a_whole_connection_passes_on_everything() {
        let (mut client, proxy_side) = UnixStream::pair().unwrap();
        let (to_agent, agent_side) = UnixStream::pair().unwrap();
        let agent = stand_in_agent(agent_side);
        let proxy = std::thread::spawn(move || whole(proxy_side, to_agent).unwrap());
        assert_eq!(ask(&mut client, &[ADD_IDENTITY, 5]), [ADD_IDENTITY + 100]);
        assert_eq!(ask(&mut client, &bind(1)), [SUCCESS]);
        assert_eq!(ask(&mut client, &[LOCK]), [LOCK + 100]);
        drop(client);
        proxy.join().unwrap();
        assert_eq!(agent.join().unwrap().len(), 3);
    }

    /// A stand-in agent that reads one request, as at a prompt the developer
    /// has to answer, and answers it only once told to, keeping its end:
    /// gives the word to answer by, and what says that it has the request.
    fn agent_at_a_prompt(mut a: UnixStream) -> (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>) {
        let (answer, wait) = std::sync::mpsc::channel::<()>();
        let (asked, is_asked) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = protocol::read_message(&mut a);
            let _ = asked.send(());
            if wait.recv().is_ok() {
                let _ = protocol::write_message(&mut a, &[SUCCESS]);
            }
            let _ = wait.recv();
        });
        (answer, is_asked)
    }

    /// Run `f` and say when it is done.
    fn running(f: impl FnOnce() + Send + 'static) -> std::sync::mpsc::Receiver<()> {
        let (done, is_done) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            f();
            let _ = done.send(());
        });
        is_done
    }

    /// A session's `ssh` served as the proxy serves it: its client's end, and
    /// what says that all of it is over.
    fn a_sessions(places: &Arc<Places>, agent_side_wait: Duration, turn_wait: Duration) -> (UnixStream, UnixStream, std::sync::mpsc::Receiver<()>) {
        let (client, proxy_side) = UnixStream::pair().unwrap();
        let (mut to_agent, agent_side) = UnixStream::pair().unwrap();
        to_agent.set_read_timeout(Some(agent_side_wait)).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut turns = Turns::new(Arc::clone(places), 1000, turn_wait);
        let done = running(move || {
            drop(judged(&mut Timed::per_message(proxy_side, Duration::from_secs(10)), &mut to_agent, &mut turns, &mut Vec::new, &mut |_| Ok(())));
            wait_out(&to_agent, turns);
        });
        (client, agent_side, done)
    }

    /// The agent has one request of an account's sessions at a time, the next
    /// passed on once that one is answered.
    #[test]
    fn a_sessions_requests_reach_the_agent_one_at_a_time() {
        let (places, long) = (Arc::new(Places::default()), Duration::from_secs(20));
        let (mut one, agent_one, _one) = a_sessions(&places, long, long);
        let (mut two, agent_two, _two) = a_sessions(&places, long, long);
        let (answer_one, asked_one) = agent_at_a_prompt(agent_one);
        let (answer_two, asked_two) = agent_at_a_prompt(agent_two);
        protocol::write_message(&mut one, &[REQUEST_IDENTITIES]).unwrap();
        asked_one.recv_timeout(long).unwrap();
        protocol::write_message(&mut two, &[REQUEST_IDENTITIES]).unwrap();
        assert!(asked_two.recv_timeout(Duration::from_millis(300)).is_err(), "the second waits its turn");
        answer_one.send(()).unwrap();
        assert_eq!(protocol::read_message(&mut one).unwrap().unwrap(), [SUCCESS]);
        asked_two.recv_timeout(long).expect("the second is passed on, the first connection still open");
        answer_two.send(()).unwrap();
        assert_eq!(protocol::read_message(&mut two).unwrap().unwrap(), [SUCCESS]);
    }

    /// A request the agent did not answer in time, its asker told so and
    /// gone, keeps the turn until the agent has done with it.
    #[test]
    fn a_request_left_with_the_agent_keeps_its_turn_until_it_is_done_with() {
        let places = Arc::new(Places::default());
        let (mut client, mut agent_side, done) = a_sessions(&places, Duration::from_millis(200), Duration::from_secs(20));
        let (answer, answered) = std::sync::mpsc::channel::<()>();
        // As OpenSSH's: it answers, reads on, and closes at the end.
        let agent = std::thread::spawn(move || {
            assert_eq!(protocol::read_message(&mut agent_side).unwrap().unwrap(), [REQUEST_IDENTITIES]);
            answered.recv().unwrap();
            protocol::write_message(&mut agent_side, &[SUCCESS]).unwrap();
            assert!(protocol::read_message(&mut agent_side).unwrap().is_none());
        });
        assert_eq!(ask(&mut client, &[REQUEST_IDENTITIES]), [protocol::FAILURE]);
        drop(client);
        assert!(done.recv_timeout(Duration::from_millis(700)).is_err());
        assert!(!Turns::new(Arc::clone(&places), 1000, Duration::ZERO).take(|| true), "the prompt is still there");
        answer.send(()).unwrap();
        done.recv_timeout(Duration::from_secs(5)).expect("over once the agent has answered");
        agent.join().unwrap();
        assert!(Turns::new(places, 1000, Duration::ZERO).take(|| true));
    }

    /// A request whose `ssh` went while it waited its turn is never sent, and
    /// gives the turn up to the next, within a second; one whose `ssh` has
    /// only finished sending waits on.
    #[test]
    fn a_request_whose_client_has_gone_never_reaches_the_agent() {
        let (places, long) = (Arc::new(Places::default()), Duration::from_secs(20));
        let (mut one, agent_one, _one) = a_sessions(&places, long, long);
        let (answer_one, asked_one) = agent_at_a_prompt(agent_one);
        protocol::write_message(&mut one, &[REQUEST_IDENTITIES]).unwrap();
        asked_one.recv_timeout(long).unwrap();
        // Gone while the turn is another's, and gone as the turn comes.
        for comes in [false, true] {
            let (mut left, mut agent_left, done) = a_sessions(&places, long, long);
            protocol::write_message(&mut left, &[REQUEST_IDENTITIES]).unwrap();
            std::thread::sleep(Duration::from_millis(200));
            drop(left);
            if comes {
                answer_one.send(()).unwrap();
                assert_eq!(protocol::read_message(&mut one).unwrap().unwrap(), [SUCCESS]);
            }
            done.recv_timeout(Duration::from_secs(2)).expect("over though no turn came");
            let mut sent = Vec::new();
            agent_left.read_to_end(&mut sent).unwrap();
            assert!(sent.is_empty(), "the agent was sent {sent:?}");
        }
        let mut other = Turns::new(Arc::clone(&places), 1000, Duration::ZERO);
        assert!(other.take(|| true), "the turn is free");
        let (mut half, agent_half, _half) = a_sessions(&places, long, long);
        let _agent = stand_in_agent(agent_half);
        protocol::write_message(&mut half, &[REQUEST_IDENTITIES]).unwrap();
        half.shutdown(Shutdown::Write).unwrap();
        std::thread::sleep(Duration::from_millis(1200));
        other.give();
        assert_eq!(protocol::read_message(&mut half).unwrap().unwrap(), [REQUEST_IDENTITIES + 100]);
    }

    /// One whose turn does not come is answered with the protocol's failure,
    /// and nothing of it reaches the agent.
    #[test]
    fn a_request_whose_turn_does_not_come_is_refused_and_never_sent() {
        let places = Arc::new(Places::default());
        let mut other = Turns::new(Arc::clone(&places), 1000, Duration::ZERO);
        assert!(other.take(|| true));
        let (mut client, mut agent_side, done) = a_sessions(&places, Duration::from_secs(20), Duration::from_millis(200));
        assert_eq!(ask(&mut client, &[REQUEST_IDENTITIES]), [protocol::FAILURE]);
        done.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut sent = Vec::new();
        agent_side.read_to_end(&mut sent).unwrap();
        assert!(sent.is_empty(), "{sent:?}");
        assert!(other.held());
    }

    /// As many sign-ins at once as a session may have, as a fetch of many
    /// submodules makes, are all answered, each in its turn.
    #[test]
    fn a_sessions_parallel_sign_ins_are_all_answered() {
        let places = Arc::new(Places::default());
        let asking: Vec<_> = (0..crate::limits::SERVED_PER_ACCOUNT)
            .map(|_| {
                let (mut client, agent_side, _done) = a_sessions(&places, Duration::from_secs(20), Duration::from_secs(20));
                stand_in_agent(agent_side);
                std::thread::spawn(move || (0..3).all(|_| ask(&mut client, &[REQUEST_IDENTITIES]) == [REQUEST_IDENTITIES + 100]))
            })
            .collect();
        for a in asking {
            assert!(a.join().unwrap());
        }
    }

    /// A client outside any session that gave up on a prompt, and closed,
    /// does not hold its place until the agent answers.
    #[test]
    fn a_whole_connection_ends_soon_after_its_client_gives_up_on_a_prompt() {
        let (mut client, proxy_side) = UnixStream::pair().unwrap();
        let (to_agent, agent_side) = UnixStream::pair().unwrap();
        let _agent = agent_at_a_prompt(agent_side);
        let done = running(move || drop(whole(proxy_side, to_agent)));
        protocol::write_message(&mut client, &[SIGN_REQUEST]).unwrap();
        assert!(done.recv_timeout(Duration::from_millis(700)).is_err(), "while its client is there");
        drop(client);
        assert!(done.recv_timeout(Duration::from_secs(3)).is_ok(), "held after its client left");
    }

    /// A client that has said all it will, and closed only that half, still
    /// has its answer, however long the agent takes.
    #[test]
    fn a_whole_connection_half_closed_still_has_its_answer() {
        let (mut client, proxy_side) = UnixStream::pair().unwrap();
        let (to_agent, agent_side) = UnixStream::pair().unwrap();
        let (agent, _) = agent_at_a_prompt(agent_side);
        let done = running(move || drop(whole(proxy_side, to_agent)));
        protocol::write_message(&mut client, &[SIGN_REQUEST]).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        std::thread::sleep(LOOK_EVERY * 3);
        agent.send(()).unwrap();
        assert_eq!(protocol::read_message(&mut client).unwrap().unwrap(), [SUCCESS]);
        drop((client, agent));
        assert!(done.recv_timeout(Duration::from_secs(3)).is_ok());
    }

    /// A session's connection keeps its place until the agent has answered or
    /// had its time, though its client left: let go sooner, a session that
    /// asked and left could ask again at once, a prompt of the developer's
    /// each time.
    #[test]
    fn a_judged_connection_keeps_its_place_after_its_client_leaves() {
        let (mut client, proxy_side) = UnixStream::pair().unwrap();
        let (mut to_agent, agent_side) = UnixStream::pair().unwrap();
        to_agent.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let (_agent, asked) = agent_at_a_prompt(agent_side);
        let done = running(move || drop(judged(&mut Timed::per_message(proxy_side, Duration::from_secs(10)), &mut to_agent, &mut turns(), &mut Vec::new, &mut |_| Ok(()))));
        protocol::write_message(&mut client, &[REQUEST_IDENTITIES]).unwrap();
        asked.recv_timeout(Duration::from_secs(5)).unwrap();
        drop(client);
        assert!(done.recv_timeout(Duration::from_millis(1500)).is_err(), "let go before the agent's time was up");
        assert!(done.recv_timeout(Duration::from_secs(3)).is_ok());
    }

    /// A session's first signature the agent signed is told once, as the host
    /// key the connection was bound to, before the client has its answer,
    /// which waits for the telling; a second signature, the list of keys and
    /// the bind tell nothing; a telling that fails is the connection's to
    /// say and holds nothing back.
    #[test]
    fn the_first_signature_is_told_once_before_the_client_has_its_answer() {
        let (mut client, proxy_side) = UnixStream::pair().unwrap();
        let (mut to_agent, agent_side) = UnixStream::pair().unwrap();
        let agent = stand_in_agent(agent_side);
        let (at_tell, told_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let (go, go_rx) = std::sync::mpsc::channel::<Result<(), String>>();
        let mut timed = Timed::per_message(proxy_side, Duration::from_secs(10));
        let proxy = std::thread::spawn(move || {
            judged(&mut timed, &mut to_agent, &mut turns(), &mut || vec![hostkey(9)], &mut |h| {
                at_tell.send(h.to_vec()).unwrap();
                go_rx.recv_timeout(Duration::from_secs(5)).unwrap_or(Ok(()))
            })
        });
        let sign_in = sign(&userauth_data(&[7; 32], b"publickey", None));
        assert_eq!(ask(&mut client, &bind(0)), [SUCCESS]);
        assert_eq!(ask(&mut client, &[REQUEST_IDENTITIES]), [REQUEST_IDENTITIES + 100]);
        assert!(told_rx.try_recv().is_err(), "not at the bind, nor at the list of keys");
        protocol::write_message(&mut client, &sign_in).unwrap();
        assert_eq!(told_rx.recv_timeout(Duration::from_secs(2)).unwrap(), hostkey(1), "told as the host key the bind named");
        client.set_nonblocking(true).unwrap();
        let mut one = [0u8; 1];
        assert_eq!(client.read(&mut one).unwrap_err().kind(), io::ErrorKind::WouldBlock, "the client has no answer while it is told");
        client.set_nonblocking(false).unwrap();
        go.send(Err("guardd-linux could not be reached".into())).unwrap();
        assert_eq!(protocol::read_message(&mut client).unwrap().unwrap(), [SIGN_REQUEST + 100], "a failure to tell holds nothing back");
        assert_eq!(ask(&mut client, &sign_in), [SIGN_REQUEST + 100]);
        assert!(told_rx.try_recv().is_err(), "once for a connection");
        drop(client);
        let told = proxy.join().unwrap();
        assert_eq!(told.signin, Some(Err("guardd-linux could not be reached".into())));
        assert_eq!(agent.join().unwrap().len(), 4);
    }

    /// A signature that was refused, for another host, is never passed on
    /// and so never told.
    #[test]
    fn a_signature_that_was_refused_is_not_told() {
        let (mut client, proxy_side) = UnixStream::pair().unwrap();
        let (mut to_agent, agent_side) = UnixStream::pair().unwrap();
        let agent = stand_in_agent(agent_side);
        let told = std::sync::Arc::new(std::sync::Mutex::new(0));
        let count = std::sync::Arc::clone(&told);
        let mut timed = Timed::per_message(proxy_side, Duration::from_secs(10));
        let proxy = std::thread::spawn(move || {
            judged(&mut timed, &mut to_agent, &mut turns(), &mut Vec::new, &mut |_| {
                *count.lock().unwrap() += 1;
                Ok(())
            })
        });
        assert_eq!(ask(&mut client, &bind(0)), [SUCCESS]);
        assert_eq!(ask(&mut client, &sign(&userauth_data(&[8; 32], b"publickey", None))), [protocol::FAILURE]);
        drop(client);
        let r = proxy.join().unwrap();
        assert_eq!((r.signin, *told.lock().unwrap()), (None, 0));
        agent.join().unwrap();
    }

    /// The proxy's account never reads the record of signed-in hosts: no
    /// file of the proxy names it, its folder or the module that keeps it, so
    /// it learns of a host key only as the fingerprint it makes itself and
    /// sends, and what it is answered is that it was taken.
    #[test]
    fn the_proxy_never_names_the_record_of_signed_in_hosts() {
        let files = [
            ("args", include_str!("args.rs")),
            ("diag", include_str!("diag.rs")),
            ("hostkeys", include_str!("hostkeys.rs")),
            ("limits", include_str!("limits.rs")),
            ("main", include_str!("main.rs")),
            ("protocol", include_str!("protocol.rs")),
            ("relay", include_str!("relay.rs")),
            ("serve", include_str!("serve.rs")),
            ("start", include_str!("start.rs")),
            ("tell", include_str!("tell.rs")),
        ];
        let needles = [["signed", "_hosts"].concat(), ["signed", "-hosts"].concat(), ["SIGNED", "_HOSTS"].concat(), ["var/", "lib"].concat(), ["Store", "::load"].concat()];
        for (name, text) in files {
            for needle in &needles {
                assert!(!text.contains(needle.as_str()), "{name}.rs names {needle}");
            }
        }
    }

    /// A signature the agent answered with failure signed nothing: it is not
    /// told, and the next one that is signed is.
    #[test]
    fn a_signature_the_agent_failed_is_not_told_and_the_next_is() {
        let (mut client, proxy_side) = UnixStream::pair().unwrap();
        let (mut to_agent, mut agent_side) = UnixStream::pair().unwrap();
        std::thread::spawn(move || {
            let mut signs = 0;
            while let Ok(Some(body)) = protocol::read_message(&mut agent_side) {
                let answer = match body[0] {
                    EXTENSION => vec![SUCCESS],
                    SIGN_REQUEST => {
                        signs += 1;
                        if signs == 1 { vec![protocol::FAILURE] } else { vec![SIGN_REQUEST + 100] }
                    }
                    n => vec![n + 100],
                };
                if protocol::write_message(&mut agent_side, &answer).is_err() {
                    break;
                }
            }
        });
        let told = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let keep = std::sync::Arc::clone(&told);
        let mut timed = Timed::per_message(proxy_side, Duration::from_secs(10));
        let proxy = std::thread::spawn(move || {
            judged(&mut timed, &mut to_agent, &mut turns(), &mut Vec::new, &mut |h| {
                keep.lock().unwrap().push(h.to_vec());
                Ok(())
            })
        });
        let sign_in = sign(&userauth_data(&[7; 32], b"publickey", None));
        assert_eq!(ask(&mut client, &bind(0)), [SUCCESS]);
        assert_eq!(ask(&mut client, &sign_in), [protocol::FAILURE], "the agent declined");
        assert!(told.lock().unwrap().is_empty());
        assert_eq!(ask(&mut client, &sign_in), [SIGN_REQUEST + 100]);
        drop(client);
        let r = proxy.join().unwrap();
        assert_eq!((told.lock().unwrap().clone(), r.signin), (vec![hostkey(1)], Some(Ok(()))));
    }
}
