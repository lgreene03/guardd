//! One connection, as `guardd` answers for its peer.
//!
//! The first message is read before anyone is asked, since the peer's audit
//! token names the process that last sent on the connection, read when
//! asked and not at the connect (`sockets::peer_token`); a connection that
//! ends with no message asks nothing and spends nothing. Then `guardd` is
//! asked about the process the token names:
//!
//! - in no session: every message passed on, whole;
//! - in a session: one message at a time, judged (`policy::agent`, with
//!   macOS's own rules in `judge`), and only one such connection for each
//!   `ssh` process;
//! - anything else: every request answered with failure, nothing passed on.
//!
//! When `guardd` does not answer, the connection is judged as a session's,
//! so that the developer's own sign-ins work and nothing is forwarded,
//! added, removed or locked until it answers again. Before
//! every later message the token is read again, and if it names another
//! process, `guardd` is asked again: the connection ends unless the answer
//! is the same. What a session's connection is refused is told to `guardd`
//! before the client hears it, so that the record names a process that is
//! still there. A session's first signature passed on a connection is told
//! to `guardd` once, after the client has its answer, as the host key it
//! signed in to (R-039): a failure to tell is said in the proxy's line, never
//! held against the sign-in.

use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::sync::{Mutex, PoisonError};

use control::agent::{Answer, Refusal};
use model::{ProcessKey, ProcessToken};
use policy::agent::{self as protocol, Binding, Step};

use crate::judge::{self, Grants, Judged};
use crate::relay::{self, BOUND_IDLE, FIRST_WAIT, MAX_REFUSED, REFUSED_WAIT, Timed};

/// The most refusals of one connection told to `guardd`; past it they are
/// counted in the proxy's line alone.
pub const MAX_REPORTED: usize = 8;

/// Who is on the other end, and what `guardd` says of them.
pub trait Peer {
    /// The peer's audit token now.
    fn token(&mut self) -> io::Result<ProcessToken>;
    /// `guardd`'s answer for the process `token` names; None if `guardd`
    /// does not answer.
    fn ask(&mut self, token: ProcessToken) -> Option<Answer>;
    /// Tell `guardd` what a session's connection was refused.
    fn report(&mut self, token: ProcessToken, what: Refusal);
    /// Tell `guardd` that the session's connection signed in to the host key
    /// `host_key`, in the wire form its bind carried; why not, if it could not
    /// be told.
    fn signed_in(&mut self, token: ProcessToken, host_key: &[u8], session: Option<&str>) -> Result<(), String>;
    /// Whether the last answer [`Peer::ask`] gave was the proxy's own
    /// refusal, the connection's other end having closed while `guardd` was
    /// asked, rather than an answer of `guardd`'s.
    fn closed(&self) -> bool {
        false
    }
    /// Whether the connection's other end has closed.
    fn gone(&self) -> bool {
        false
    }
}

/// How a connection is served.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum How {
    /// Passed on whole: a process in no session.
    Whole,
    /// Judged: a process in the session named, or, with none named,
    /// `guardd` did not answer.
    Bound(Option<String>),
    /// Refused whole, and why.
    Refused(String),
}

/// How `guardd`'s answer has a connection served.
pub fn how(a: Option<Answer>) -> How {
    match a {
        None => How::Bound(None),
        Some(Answer::Whole {}) => How::Whole,
        Some(Answer::Bound { session }) => How::Bound(Some(session)),
        Some(Answer::Refused { why }) => How::Refused(why),
        Some(other) => How::Refused(format!("guardd gave an answer that is not one for a connection: {other:?}")),
    }
}

/// Why a connection was ended before its client ended it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ending {
    /// A session's connection, refused this.
    Refused(Refusal),
    /// The token could not be read: the process that last used the
    /// connection has ended, as `EINVAL` says.
    Unnamed(String),
    /// Another process used it, and the answer for it was another.
    Changed { was: How, now: How },
    /// Another process used it, and the connection's other end then closed
    /// while `guardd` was asked about that process: the proxy's own
    /// refusal, and why.
    Closed(String),
    /// The agent that holds the keys could not be reached, or ended.
    Keys(String),
    /// Reading or writing the client failed, or its time was up.
    Client(String),
    /// No place was left for it (`crate::places`).
    Full,
}

/// What one connection came to, for the proxy's line.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Told {
    /// How it was served; None if it ended before its first message.
    pub how: Option<How>,
    /// The peer, as first named.
    pub token: Option<ProcessToken>,
    /// Messages passed on to the agent.
    pub passed: u64,
    /// What was refused, in order, at most [`MAX_REFUSED`].
    pub refused: Vec<Refusal>,
    /// Why it was ended, if it was.
    pub ended: Option<Ending>,
    /// Refusals not told to `guardd`, since its process had had its share
    /// told already.
    pub untold: usize,
    /// The telling of its first signature, if one was passed: Ok, or why it
    /// could not be told.
    pub signin: Option<Result<(), String>>,
}

/// Serve one connection: `admit` gives it a place as `guardd` answered for
/// its peer, or how it ends with none (`crate::places`); `keys` connects to the
/// agent that holds the keys, only once the connection is to be passed on,
/// told whether it is for a judged connection, whose wait on the agent is
/// bounded; `own` gives this Mac's own host keys, asked only for an extension.
pub fn serve<K: relay::Agent>(
    client: UnixStream,
    peer: &mut dyn Peer,
    grants: &Mutex<Grants>,
    admit: &mut dyn FnMut(&How, ProcessKey) -> Result<(), Ending>,
    keys: &mut dyn FnMut(bool) -> Result<K, String>,
    own: &mut dyn FnMut() -> Vec<Vec<u8>>,
) -> Told {
    let mut told = Told::default();
    let mut c = Timed::first_then(client, FIRST_WAIT, BOUND_IDLE);
    let first = match protocol::read_message(&mut c) {
        Ok(Some(b)) => b,
        Ok(None) => return told,
        // Nothing sent within FIRST_WAIT: closed as one that sent nothing.
        Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => return told,
        Err(e) => {
            told.ended = Some(Ending::Client(e.to_string()));
            return told;
        }
    };
    let token = match peer.token() {
        Ok(t) => t,
        Err(e) => {
            told.ended = Some(Ending::Unnamed(e.to_string()));
            refuse(&mut c);
            return told;
        }
    };
    told.token = Some(token);
    let h = how(peer.ask(token));
    told.how = Some(h.clone());
    if let Err(end) = admit(&h, token.key) {
        let _ = answer_with(&mut c, &[protocol::FAILURE]);
        told.ended = Some(end);
        return told;
    }
    match &h {
        How::Refused(_) => {
            refuse(&mut c);
            told
        }
        How::Whole => {
            c.unbounded();
            whole(c, first, token, &h, peer, keys, told)
        }
        How::Bound(session) => {
            if !grants.lock().unwrap_or_else(PoisonError::into_inner).take(token.key) {
                let r = judge::again(&first);
                if session.is_some() {
                    if grants.lock().unwrap_or_else(PoisonError::into_inner).tell(token.key) {
                        peer.report(token, r);
                    } else {
                        told.untold += 1;
                    }
                }
                told.refused.push(r);
                told.ended = Some(Ending::Refused(r));
                refuse(&mut c);
                return told;
            }
            judged(c, first, token, &h, peer, grants, keys, own, told)
        }
    }
}

/// Answer the message read already and each after it with failure, at
/// most [`MAX_REFUSED`], for [`REFUSED_WAIT`] in all.
fn refuse(c: &mut Timed) {
    c.only(REFUSED_WAIT);
    for _ in 0..MAX_REFUSED {
        if c.write_all(&protocol::FAILURE_MESSAGE).is_err() {
            return;
        }
        match protocol::read_message(c) {
            Ok(Some(_)) => {}
            _ => return,
        }
    }
}

/// Answer the client, in a time of the answer's own: what `guardd` and the
/// keys' agent took is not the client's, whose time for its message may be
/// up by now.
fn answer_with(c: &mut Timed, body: &[u8]) -> io::Result<()> {
    c.renew();
    protocol::write_message(c, body)
}

/// The keys' agent gave no answer: the client is given the protocol's
/// failure, so that `ssh` goes on to its next way to sign in, and the
/// connection ends, since an answer that comes late would be taken for the
/// next message's.
fn keys_lost(c: &mut Timed, mut told: Told, why: String) -> Told {
    let _ = answer_with(c, &[protocol::FAILURE]);
    told.ended = Some(Ending::Keys(why));
    told
}

/// Before a later message: the token read again, and if it names another
/// process, `guardd` asked again, the connection going on only if the
/// answer is the one it was served by.
fn same(peer: &mut dyn Peer, last: &mut ProcessToken, was: &How) -> Result<(), Ending> {
    let t = peer.token().map_err(|e| Ending::Unnamed(e.to_string()))?;
    if t == *last {
        return Ok(());
    }
    let now = how(peer.ask(t));
    if let (true, How::Refused(why)) = (peer.closed(), &now) {
        return Err(Ending::Closed(why.clone()));
    }
    if now != *was {
        return Err(Ending::Changed { was: was.clone(), now });
    }
    *last = t;
    Ok(())
}

/// The next message, its token read again first: None at the client's
/// end, or once the connection is to end, with why in `told`.
fn next(c: &mut Timed, peer: &mut dyn Peer, last: &mut ProcessToken, was: &How, told: &mut Told) -> Option<Vec<u8>> {
    c.renew();
    let body = match protocol::read_message(c) {
        Ok(Some(b)) => b,
        Ok(None) => return None,
        Err(e) => {
            told.ended = Some(Ending::Client(e.to_string()));
            return None;
        }
    };
    if let Err(e) = same(peer, last, was) {
        told.ended = Some(e);
        return None;
    }
    Some(body)
}

/// Everything passed on, as it came.
fn whole<K: relay::Agent>(
    mut c: Timed,
    first: Vec<u8>,
    token: ProcessToken,
    h: &How,
    peer: &mut dyn Peer,
    keys: &mut dyn FnMut(bool) -> Result<K, String>,
    mut told: Told,
) -> Told {
    let mut k = match keys(false) {
        Ok(k) => k,
        Err(why) => {
            return keys_lost(&mut c, told, why);
        }
    };
    let mut last = token;
    let mut body = first;
    loop {
        let answer = match relay::ask_agent(&mut k, &body, &|| peer.gone()) {
            Ok(a) => a,
            Err(e) => {
                return keys_lost(&mut c, told, e.to_string());
            }
        };
        if let Err(e) = answer_with(&mut c, &answer) {
            told.ended = Some(Ending::Client(e.to_string()));
            return told;
        }
        told.passed += 1;
        match next(&mut c, peer, &mut last, h, &mut told) {
            Some(b) => body = b,
            None => return told,
        }
    }
}

/// What a session's connection was refused: counted, and told to `guardd`
/// first where a session is known, at most [`MAX_REPORTED`] times, and only
/// while its process has its share left (`Grants::tell`).
struct Telling<'a> {
    session: bool,
    /// Whether the connection is judged as a session's, `guardd` having
    /// answered or not, so that its first signature is told: where `guardd`
    /// did not answer, it is told what is known of the peer then.
    judged: bool,
    /// The session `guardd` answered the connection bound in, to give back.
    name: Option<String>,
    reported: usize,
    grants: &'a Mutex<Grants>,
}

impl Telling<'_> {
    fn tell(&mut self, peer: &mut dyn Peer, token: ProcessToken, told: &mut Told, r: Refusal) {
        if self.session && self.reported < MAX_REPORTED {
            if self.grants.lock().unwrap_or_else(PoisonError::into_inner).tell(token.key) {
                peer.report(token, r);
                self.reported += 1;
            } else {
                told.untold += 1;
            }
        }
        if told.refused.len() < MAX_REFUSED {
            told.refused.push(r);
        }
    }
}

/// One message at a time, each judged.
#[allow(clippy::too_many_arguments)]
fn judged<K: relay::Agent>(
    mut c: Timed,
    first: Vec<u8>,
    token: ProcessToken,
    h: &How,
    peer: &mut dyn Peer,
    grants: &Mutex<Grants>,
    keys: &mut dyn FnMut(bool) -> Result<K, String>,
    own: &mut dyn FnMut() -> Vec<Vec<u8>>,
    mut told: Told,
) -> Told {
    let mut telling = Telling { session: matches!(h, How::Bound(Some(_))), judged: matches!(h, How::Bound(_)), name: if let How::Bound(Some(s)) = &h { Some(s.clone()) } else { None }, reported: 0, grants };
    let mut binding = Binding::default();
    let mut last = token;
    let mut k: Option<K> = None;
    let mut body = first;
    let mut is_first = true;
    loop {
        let host_keys = if body.first() == Some(&protocol::EXTENSION) { own() } else { Vec::new() };
        let judged = judge::judge(&binding, &body, &host_keys, is_first);
        is_first = false;
        let ends = match &judged {
            Judged::End(r) => Some(*r),
            Judged::Step(Step::End(e)) => Some(judge::ended(*e)),
            _ => None,
        };
        match judged {
            Judged::End(_) | Judged::Step(Step::End(_)) => {
                let Some(r) = ends else { return told };
                telling.tell(peer, last, &mut told, r);
                let _ = answer_with(&mut c, &[protocol::FAILURE]);
                told.ended = Some(Ending::Refused(r));
                return told;
            }
            Judged::Step(Step::Refuse(_)) => {
                telling.tell(peer, last, &mut told, judge::refusal_of(&body));
                if let Err(e) = answer_with(&mut c, &[protocol::FAILURE]) {
                    told.ended = Some(Ending::Client(e.to_string()));
                    return told;
                }
            }
            Judged::Step(step @ (Step::Pass | Step::Bind { .. })) => {
                if k.is_none() {
                    match keys(true) {
                        Ok(new) => k = Some(new),
                        Err(why) => {
                            return keys_lost(&mut c, told, why);
                        }
                    }
                }
                let Some(agent) = k.as_mut() else { return told };
                // Not let go when its client has gone: its wait is bounded,
                // and a session that asked and left would otherwise be free
                // to ask again at once, a prompt of the developer's each time.
                let answer = match relay::ask_agent(agent, &body, &|| false) {
                    Ok(a) => a,
                    Err(e) => {
                        return keys_lost(&mut c, told, e.to_string());
                    }
                };
                let signature = matches!(step, Step::Pass) && body.first() == Some(&protocol::SIGN_REQUEST) && answer.first() != Some(&protocol::FAILURE);
                if let Step::Bind { hostkey, session_id } = step {
                    binding.answered(hostkey, session_id, &answer);
                }
                if let Err(e) = answer_with(&mut c, &answer) {
                    told.ended = Some(Ending::Client(e.to_string()));
                    return told;
                }
                told.passed += 1;
                if signature
                    && telling.judged
                    && told.signin.is_none()
                    && let Some(host) = binding.host_key()
                {
                    told.signin = Some(peer.signed_in(last, host, telling.name.as_deref()));
                }
            }
        }
        match next(&mut c, peer, &mut last, h, &mut told) {
            Some(b) => body = b,
            None => return told,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::tests::{ask, in_time, stand_in_agent};
    use model::{ProcessKey, Users};
    use policy::agent::build::{bind, bind_for, hostkey, sign, userauth_data};
    use policy::agent::{ADD_IDENTITY, EXTENSION, FAILURE, LOCK, REMOVE_ALL_IDENTITIES, REQUEST_IDENTITIES, SIGN_REQUEST, SUCCESS};
    use std::collections::{HashMap, VecDeque};
    use std::sync::Arc;

    fn token(pid: u32, generation: u32) -> ProcessToken {
        ProcessToken { key: ProcessKey { pid, generation }, users: Users { auid: 501, euid: 501, egid: 20, ruid: 501, rgid: 20, asid: 100_007 } }
    }

    /// What the stand-in `guardd` was asked and told, in order.
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Heard {
        Asked(u32),
        Told(u32, Refusal),
        SignedIn(u32, Vec<u8>, Option<String>),
    }

    /// A stand-in peer: the tokens each read gives, in turn, the last
    /// repeated; a stand-in `guardd` answering by pid, or not at all.
    struct Stand {
        tokens: VecDeque<io::Result<ProcessToken>>,
        last: Option<ProcessToken>,
        answers: HashMap<u32, Answer>,
        down: bool,
        heard: Arc<Mutex<Vec<Heard>>>,
        /// What the stand-in `guardd` gives a sign-in told to it.
        signin: Result<(), String>,
        /// Holds a telling until released, or three seconds.
        gate: Option<std::sync::mpsc::Receiver<()>>,
    }

    impl Stand {
        fn new(tokens: Vec<io::Result<ProcessToken>>, answers: &[(u32, Answer)]) -> Stand {
            Stand { tokens: tokens.into(), last: None, answers: answers.iter().cloned().collect(), down: false, heard: Arc::default(), signin: Ok(()), gate: None }
        }
    }

    impl Peer for Stand {
        fn token(&mut self) -> io::Result<ProcessToken> {
            match self.tokens.pop_front() {
                Some(Ok(t)) => {
                    self.last = Some(t);
                    Ok(t)
                }
                Some(Err(e)) => Err(e),
                None => self.last.ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL)),
            }
        }
        fn ask(&mut self, t: ProcessToken) -> Option<Answer> {
            self.heard.lock().unwrap().push(Heard::Asked(t.key.pid));
            if self.down {
                return None;
            }
            self.answers.get(&t.key.pid).cloned()
        }
        fn report(&mut self, t: ProcessToken, what: Refusal) {
            self.heard.lock().unwrap().push(Heard::Told(t.key.pid, what));
        }
        fn signed_in(&mut self, t: ProcessToken, host_key: &[u8], session: Option<&str>) -> Result<(), String> {
            self.heard.lock().unwrap().push(Heard::SignedIn(t.key.pid, host_key.to_vec(), session.map(str::to_owned)));
            if let Some(gate) = &self.gate {
                let _ = gate.recv_timeout(std::time::Duration::from_secs(3));
            }
            self.signin.clone()
        }
    }

    fn whole() -> Answer {
        Answer::Whole {}
    }

    fn bound(s: &str) -> Answer {
        Answer::Bound { session: s.into() }
    }

    /// Run one connection against the stand-in agent, this Mac's own host
    /// key being `hostkey(9)`: the client's end, the proxy's thread, the
    /// agent's, and whether the agent was ever connected to.
    /// The stand-in agent's thread, once one is connected to.
    type AgentSlot = Arc<Mutex<Option<std::thread::JoinHandle<Vec<Vec<u8>>>>>>;

    fn run(mut stand: Stand, grants: Arc<Mutex<Grants>>) -> (UnixStream, std::thread::JoinHandle<(Told, Stand)>, AgentSlot) {
        let (client, proxy_side) = UnixStream::pair().unwrap();
        let agent: AgentSlot = Arc::default();
        let agent_slot = Arc::clone(&agent);
        let proxy = std::thread::spawn(move || {
            let mut keys = |_judged: bool| {
                let (to_agent, agent_side) = UnixStream::pair().map_err(|e| e.to_string())?;
                *agent_slot.lock().unwrap() = Some(stand_in_agent(agent_side));
                Ok(to_agent)
            };
            let told = serve(proxy_side, &mut stand, &grants, &mut |_, _| Ok(()), &mut keys, &mut || vec![hostkey(9)]);
            (told, stand)
        });
        (client, proxy, agent)
    }

    /// A keys' agent that cannot be reached, ends before its answer, or
    /// answers with what is no message, is said to the client as the
    /// protocol's failure, whoever it is, and the connection then ends.
    #[test]
    fn a_keys_agent_that_gives_no_answer_is_told_to_the_client_as_a_failure() {
        for answer in [whole(), bound("812.3")] {
            for agent in [None, Some(&[][..]), Some(&[0, 0][..]), Some(&[0, 0, 0, 0][..]), Some(&[0xff, 0xff, 0xff, 0xff, 1][..])] {
                let mut stand = Stand::new(vec![Ok(token(812, 1))], &[(812, answer.clone())]);
                let (mut c, proxy_side) = UnixStream::pair().unwrap();
                let proxy = std::thread::spawn(move || {
                    let mut keys = |_: bool| {
                        let bytes = agent.ok_or("no agent")?;
                        let (to_agent, mut agent_side) = UnixStream::pair().map_err(|e| e.to_string())?;
                        std::thread::spawn(move || {
                            let _ = protocol::read_message(&mut agent_side);
                            let _ = agent_side.write_all(bytes);
                        });
                        Ok(to_agent)
                    };
                    serve(proxy_side, &mut stand, &Mutex::default(), &mut |_, _| Ok(()), &mut keys, &mut Vec::new)
                });
                protocol::write_message(&mut c, &bind(0)).unwrap();
                assert_eq!(protocol::read_message(&mut c).unwrap(), Some(vec![FAILURE]), "{answer:?}, {agent:?}");
                assert_eq!(protocol::read_message(&mut c).unwrap(), None, "and no more");
                assert!(matches!(proxy.join().unwrap().ended, Some(Ending::Keys(_))));
            }
        }
    }

    /// A client gone while the agent is asked ends the wait of a connection
    /// passed on whole, and not of one that is judged, which keeps its place
    /// until its own wait is over.
    #[test]
    fn only_a_connection_passed_on_whole_is_let_go_with_its_client() {
        struct Gone(Stand);
        impl Peer for Gone {
            fn token(&mut self) -> io::Result<ProcessToken> {
                self.0.token()
            }
            fn ask(&mut self, t: ProcessToken) -> Option<Answer> {
                self.0.ask(t)
            }
            fn report(&mut self, t: ProcessToken, what: Refusal) {
                self.0.report(t, what);
            }
            fn signed_in(&mut self, t: ProcessToken, host_key: &[u8], session: Option<&str>) -> Result<(), String> {
                self.0.signed_in(t, host_key, session)
            }
            fn gone(&self) -> bool {
                true
            }
        }
        for (answer, why) in [(whole(), "the client closed its end"), (bound("812.3"), "took too long")] {
            let mut peer = Gone(Stand::new(vec![Ok(token(812, 1))], &[(812, answer)]));
            let (mut c, proxy_side) = UnixStream::pair().unwrap();
            protocol::write_message(&mut c, &bind(0)).unwrap();
            let mut silent = Vec::new();
            let mut keys = move |_: bool| {
                let (to_agent, agent_side) = UnixStream::pair().map_err(|e| e.to_string())?;
                to_agent.set_read_timeout(Some(relay::LOOK_EVERY * 2)).map_err(|e| e.to_string())?;
                silent.push(agent_side);
                Ok(to_agent)
            };
            let told = in_time(move || serve(proxy_side, &mut peer, &Mutex::default(), &mut |_, _| Ok(()), &mut keys, &mut Vec::new));
            assert!(matches!(&told.ended, Some(Ending::Keys(e)) if e.contains(why)), "{:?}", told.ended);
        }
    }

    /// The time the keys' agent takes is not the client's: an answer that
    /// comes later than the client's own time for its message still reaches
    /// it, as when the agent starts at a session's first sign-in.
    #[test]
    fn an_answer_the_agent_was_slow_to_give_still_reaches_the_client() {
        let mut stand = Stand::new(vec![Ok(token(812, 1))], &[(812, bound("812.3"))]);
        let (mut c, proxy_side) = UnixStream::pair().unwrap();
        let proxy = std::thread::spawn(move || {
            let mut keys = |_: bool| {
                let (to_agent, agent_side) = UnixStream::pair().map_err(|e| e.to_string())?;
                std::thread::sleep(FIRST_WAIT + std::time::Duration::from_millis(300));
                stand_in_agent(agent_side);
                Ok(to_agent)
            };
            serve(proxy_side, &mut stand, &Mutex::default(), &mut |_, _| Ok(()), &mut keys, &mut Vec::new)
        });
        protocol::write_message(&mut c, &bind(0)).unwrap();
        assert_eq!(protocol::read_message(&mut c).unwrap(), Some(vec![SUCCESS]));
        drop(c);
        assert_eq!(proxy.join().unwrap().ended, None);
    }

    /// A connection given no place once `guardd` has answered for it is
    /// answered with failure at once and ends, its `ssh` keeping its one
    /// connection, the agent never reached; the place asked for is the one
    /// `guardd`'s answer calls for, by the peer's process.
    #[test]
    fn a_connection_given_no_place_ends_at_once() {
        let grants: Arc<Mutex<Grants>> = Arc::default();
        let mut stand = Stand::new(vec![Ok(token(812, 1))], &[(812, bound("812.3"))]);
        let (mut c, proxy_side) = UnixStream::pair().unwrap();
        let asked: Arc<Mutex<Vec<(How, ProcessKey)>>> = Arc::default();
        let asked2 = Arc::clone(&asked);
        let g2 = Arc::clone(&grants);
        let proxy = std::thread::spawn(move || {
            let mut admit = |h: &How, k: ProcessKey| {
                asked2.lock().unwrap().push((h.clone(), k));
                Err(Ending::Full)
            };
            let mut keys = |_: bool| -> Result<UnixStream, String> { Err("not to be reached".into()) };
            serve(proxy_side, &mut stand, &g2, &mut admit, &mut keys, &mut Vec::new)
        });
        assert_eq!(ask(&mut c, &bind(0)), [FAILURE]);
        let told = proxy.join().unwrap();
        assert_eq!(told.ended, Some(Ending::Full));
        assert_eq!(*asked.lock().unwrap(), vec![(How::Bound(Some("812.3".into())), token(812, 1).key)]);
        assert!(grants.lock().unwrap().take(token(812, 1).key), "its one connection is still to come");
    }

    fn seen(agent: &AgentSlot) -> Option<Vec<u8>> {
        agent.lock().unwrap().take().map(|h| h.join().unwrap().iter().map(|b| b[0]).collect())
    }

    /// A process in no session: everything passed on, the token read before
    /// each message, `guardd` asked once while it names the same process.
    #[test]
    fn a_process_in_no_session_has_the_whole_agent() {
        let stand = Stand::new(vec![Ok(token(700, 1))], &[(700, whole())]);
        let (mut c, proxy, agent) = run(stand, Arc::default());
        assert_eq!(ask(&mut c, &[ADD_IDENTITY, 1]), [ADD_IDENTITY + 100]);
        assert_eq!(ask(&mut c, &bind(1)), [SUCCESS]);
        assert_eq!(ask(&mut c, &[LOCK]), [LOCK + 100]);
        assert_eq!(ask(&mut c, &[REMOVE_ALL_IDENTITIES]), [REMOVE_ALL_IDENTITIES + 100]);
        drop(c);
        let (told, stand) = proxy.join().unwrap();
        assert_eq!((told.how, told.passed, told.ended), (Some(How::Whole), 4, None));
        assert_eq!(*stand.heard.lock().unwrap(), vec![Heard::Asked(700)]);
        assert_eq!(seen(&agent).unwrap().len(), 4);
    }

    /// A session's ssh: its bind first, its list and its sign-in's
    /// signature pass; an add is refused and told; a bind for forwarding
    /// ends the connection, told to `guardd` before the client hears.
    #[test]
    fn a_sessions_ssh_signs_in_and_forwards_nothing() {
        let stand = Stand::new(vec![Ok(token(812, 1))], &[(812, bound("812.3"))]);
        let heard = Arc::clone(&stand.heard);
        let (mut c, proxy, agent) = run(stand, Arc::default());
        assert_eq!(ask(&mut c, &bind(0)), [SUCCESS]);
        assert_eq!(ask(&mut c, &[REQUEST_IDENTITIES]), [REQUEST_IDENTITIES + 100]);
        assert_eq!(ask(&mut c, &sign(&userauth_data(&[7; 32], b"publickey", None))), [SIGN_REQUEST + 100]);
        assert_eq!(ask(&mut c, &[ADD_IDENTITY, 1]), [FAILURE]);
        assert!(heard.lock().unwrap().contains(&Heard::Told(812, Refusal::Add)), "told before the failure was read");
        assert_eq!(ask(&mut c, &bind(1)), [FAILURE]);
        assert!(heard.lock().unwrap().contains(&Heard::Told(812, Refusal::Forwarding)));
        let (told, _) = proxy.join().unwrap();
        assert_eq!(told.how, Some(How::Bound(Some("812.3".into()))));
        assert_eq!(told.ended, Some(Ending::Refused(Refusal::Forwarding)));
        assert_eq!(told.refused, vec![Refusal::Add, Refusal::Forwarding]);
        drop(c);
        assert_eq!(seen(&agent).unwrap(), vec![EXTENSION, REQUEST_IDENTITIES, SIGN_REQUEST]);
    }

    /// A session's connection with no bind first, as a `-R` socket's far
    /// side makes: ended at its first message, which never reaches the
    /// agent; a bind naming this Mac's own host key likewise.
    #[test]
    fn a_sessions_connection_must_bind_first_and_not_to_this_mac() {
        for (first, why) in [(vec![REQUEST_IDENTITIES], Refusal::Unbound), (bind_for(&hostkey(9), &[7; 32], 0), Refusal::ThisMachine)] {
            let stand = Stand::new(vec![Ok(token(812, 1))], &[(812, bound("812.3"))]);
            let (mut c, proxy, agent) = run(stand, Arc::default());
            assert_eq!(ask(&mut c, &first), [FAILURE]);
            let (told, stand) = proxy.join().unwrap();
            assert_eq!(told.ended, Some(Ending::Refused(why)));
            assert_eq!(*stand.heard.lock().unwrap(), vec![Heard::Asked(812), Heard::Told(812, why)]);
            drop(c);
            assert_eq!(seen(&agent).unwrap_or_default(), Vec::<u8>::new(), "nothing reached the agent");
        }
    }

    /// Each session `ssh` process has one bound connection: its second is
    /// refused whole and never reaches the agent, told as forwarding when
    /// it binds for forwarding, as `ssh -A`'s forwarded channel does; another
    /// process has its own.
    #[test]
    fn a_session_ssh_process_has_one_connection() {
        let grants: Arc<Mutex<Grants>> = Arc::default();
        let answers = [(812, bound("812.3")), (813, bound("812.3"))];
        let (mut c, proxy, _agent) = run(Stand::new(vec![Ok(token(812, 1))], &answers), Arc::clone(&grants));
        assert_eq!(ask(&mut c, &bind(0)), [SUCCESS]);
        drop(c);
        proxy.join().unwrap();
        for (first, why) in [(bind(1), Refusal::Forwarding), (bind(0), Refusal::Again), (vec![REQUEST_IDENTITIES], Refusal::Again)] {
            let (mut c, proxy, agent) = run(Stand::new(vec![Ok(token(812, 1))], &answers), Arc::clone(&grants));
            assert_eq!(ask(&mut c, &first), [FAILURE]);
            assert_eq!(ask(&mut c, &[REQUEST_IDENTITIES]), [FAILURE], "every request after it too");
            drop(c);
            let (told, stand) = proxy.join().unwrap();
            assert_eq!(told.ended, Some(Ending::Refused(why)));
            assert!(stand.heard.lock().unwrap().contains(&Heard::Told(812, why)));
            assert!(seen(&agent).is_none(), "the agent was never connected to");
        }
        let (mut c, proxy, _agent) = run(Stand::new(vec![Ok(token(813, 1))], &answers), Arc::clone(&grants));
        assert_eq!(ask(&mut c, &bind(0)), [SUCCESS], "another ssh process has its own");
        drop(c);
        proxy.join().unwrap();
    }

    /// With `guardd` not answering, every connection is judged as a
    /// session's: the developer's sign-in works, their list with no bind
    /// first does not, and nothing is told, since no one would hear it.
    #[test]
    fn with_guardd_not_answering_every_connection_is_judged() {
        let mut stand = Stand::new(vec![Ok(token(700, 1))], &[]);
        stand.down = true;
        let (mut c, proxy, _agent) = run(stand, Arc::default());
        assert_eq!(ask(&mut c, &bind(0)), [SUCCESS]);
        assert_eq!(ask(&mut c, &[ADD_IDENTITY, 1]), [FAILURE]);
        assert_eq!(ask(&mut c, &bind(1)), [FAILURE]);
        let (told, stand) = proxy.join().unwrap();
        assert_eq!(told.how, Some(How::Bound(None)));
        assert_eq!(told.ended, Some(Ending::Refused(Refusal::Forwarding)));
        assert_eq!(*stand.heard.lock().unwrap(), vec![Heard::Asked(700)], "nothing told");
        let mut stand = Stand::new(vec![Ok(token(701, 1))], &[]);
        stand.down = true;
        let (mut c, proxy, _agent) = run(stand, Arc::default());
        assert_eq!(ask(&mut c, &[REQUEST_IDENTITIES]), [FAILURE]);
        assert_eq!(proxy.join().unwrap().0.ended, Some(Ending::Refused(Refusal::Unbound)));
    }

    /// Refused by `guardd`, or with a peer that cannot be named: every
    /// request answered with failure, and the agent never connected to.
    #[test]
    fn a_refused_connection_reaches_nothing() {
        let stand = Stand::new(vec![Ok(token(900, 1))], &[(900, Answer::Refused { why: "the process has ended".into() })]);
        let (mut c, proxy, agent) = run(stand, Arc::default());
        assert_eq!(ask(&mut c, &[REQUEST_IDENTITIES]), [FAILURE]);
        assert_eq!(ask(&mut c, &bind(0)), [FAILURE]);
        drop(c);
        let (told, _) = proxy.join().unwrap();
        assert_eq!(told.how, Some(How::Refused("the process has ended".into())));
        assert!(seen(&agent).is_none());
        let stand = Stand::new(vec![Err(io::Error::from_raw_os_error(libc::EINVAL))], &[]);
        let (mut c, proxy, agent) = run(stand, Arc::default());
        assert_eq!(ask(&mut c, &bind(0)), [FAILURE]);
        drop(c);
        let (told, stand) = proxy.join().unwrap();
        assert!(matches!(told.ended, Some(Ending::Unnamed(_))), "{told:?}");
        assert!(stand.heard.lock().unwrap().is_empty(), "guardd is not asked about no one");
        assert!(seen(&agent).is_none());
    }

    /// Before each later message the token is read again: another process
    /// answered the same goes on; one answered otherwise, or one that cannot
    /// be named, ends the connection, and its message never reaches the
    /// agent.
    #[test]
    fn another_process_on_the_connection_is_asked_about_again() {
        let answers = [(700, whole()), (701, whole()), (812, bound("812.3"))];
        let stand = Stand::new(vec![Ok(token(700, 1)), Ok(token(701, 1)), Ok(token(812, 1))], &answers);
        let (mut c, proxy, agent) = run(stand, Arc::default());
        assert_eq!(ask(&mut c, &[ADD_IDENTITY]), [ADD_IDENTITY + 100]);
        assert_eq!(ask(&mut c, &[LOCK]), [LOCK + 100], "another process of no session");
        agent::write_message(&mut c, &[REMOVE_ALL_IDENTITIES]).unwrap();
        assert!(matches!(agent::read_message(&mut c), Ok(None) | Err(_)), "ended");
        let (told, stand) = proxy.join().unwrap();
        assert_eq!(told.ended, Some(Ending::Changed { was: How::Whole, now: How::Bound(Some("812.3".into())) }));
        assert_eq!(*stand.heard.lock().unwrap(), vec![Heard::Asked(700), Heard::Asked(701), Heard::Asked(812)]);
        drop(c);
        assert_eq!(seen(&agent).unwrap(), vec![ADD_IDENTITY, LOCK]);

        let stand = Stand::new(vec![Ok(token(812, 1)), Err(io::Error::from_raw_os_error(libc::EINVAL))], &answers);
        let (mut c, proxy, agent) = run(stand, Arc::default());
        assert_eq!(ask(&mut c, &bind(0)), [SUCCESS]);
        agent::write_message(&mut c, &[REQUEST_IDENTITIES]).unwrap();
        assert!(matches!(agent::read_message(&mut c), Ok(None) | Err(_)), "ended");
        assert!(matches!(proxy.join().unwrap().0.ended, Some(Ending::Unnamed(_))));
        drop(c);
        assert_eq!(seen(&agent).unwrap(), vec![EXTENSION]);
    }

    /// A connection that ends before any message asks nothing and spends no
    /// one's connection, as `ssh -A`'s empty one after its sign-in.
    #[test]
    fn a_connection_with_no_message_asks_nothing() {
        let grants: Arc<Mutex<Grants>> = Arc::default();
        let stand = Stand::new(vec![Ok(token(812, 1))], &[(812, bound("812.3"))]);
        let (c, proxy, agent) = run(stand, Arc::clone(&grants));
        drop(c);
        let (told, stand) = proxy.join().unwrap();
        assert_eq!((told.how, told.ended), (None, None));
        assert!(stand.heard.lock().unwrap().is_empty());
        assert!(seen(&agent).is_none());
        assert!(grants.lock().unwrap().take(token(812, 1).key), "its one connection is still to come");
    }

    /// A connection that sends nothing within [`FIRST_WAIT`] is closed as one
    /// that ends with no message is, asking nothing and saying nothing, so
    /// that a session holding the waiting places does not fill the proxy's
    /// log with a line for each (on macOS 26.6.2, "Resource temporarily
    /// unavailable" for each).
    #[test]
    fn a_connection_that_sends_nothing_in_time_is_closed_quietly() {
        let stand = Stand::new(vec![Ok(token(812, 1))], &[(812, bound("812.3"))]);
        let (c, proxy, agent) = run(stand, Arc::default());
        let began = std::time::Instant::now();
        let (told, stand) = proxy.join().unwrap();
        assert!(began.elapsed() >= FIRST_WAIT);
        assert_eq!((told.how, told.ended), (None, None), "closed quietly");
        assert!(stand.heard.lock().unwrap().is_empty());
        assert!(seen(&agent).is_none());
        drop(c);
    }

    /// A first message cut short ends the connection, asking nothing and
    /// reaching nothing.
    #[test]
    fn a_message_cut_short_asks_nothing() {
        let stand = Stand::new(vec![Ok(token(700, 1))], &[(700, whole())]);
        let (mut c, proxy, agent) = run(stand, Arc::default());
        c.write_all(&[0, 0, 0, 9, REQUEST_IDENTITIES]).unwrap();
        drop(c);
        let (told, stand) = proxy.join().unwrap();
        assert!(matches!(told.ended, Some(Ending::Client(_))), "{told:?}");
        assert!(stand.heard.lock().unwrap().is_empty());
        assert!(seen(&agent).is_none());
    }

    /// No more than so many refusals of one connection are told.
    #[test]
    fn only_so_many_refusals_of_one_connection_are_told() {
        let stand = Stand::new(vec![Ok(token(812, 1))], &[(812, bound("812.3"))]);
        let heard = Arc::clone(&stand.heard);
        let (mut c, proxy, _agent) = run(stand, Arc::default());
        assert_eq!(ask(&mut c, &bind(0)), [SUCCESS]);
        for _ in 0..MAX_REPORTED + 5 {
            assert_eq!(ask(&mut c, &[LOCK]), [FAILURE]);
        }
        drop(c);
        let (told, _) = proxy.join().unwrap();
        assert_eq!(told.refused.len(), MAX_REPORTED + 5);
        assert_eq!(heard.lock().unwrap().iter().filter(|h| matches!(h, Heard::Told(..))).count(), MAX_REPORTED);
    }

    /// However many connections one `ssh` process's far side opens, at most
    /// [`judge::MAX_TOLD_PER_PROCESS`] of its refusals are told to `guardd`;
    /// the rest are counted in the proxy's line.
    #[test]
    fn only_so_many_refusals_of_one_process_are_told() {
        let grants: Arc<Mutex<Grants>> = Arc::default();
        let answers = [(812, bound("812.3"))];
        let mut heard = Vec::new();
        let mut untold = 0;
        for _ in 0..judge::MAX_TOLD_PER_PROCESS + 6 {
            let stand = Stand::new(vec![Ok(token(812, 1))], &answers);
            let h = Arc::clone(&stand.heard);
            let (mut c, proxy, _agent) = run(stand, Arc::clone(&grants));
            let _ = ask(&mut c, &bind(0));
            drop(c);
            untold += proxy.join().unwrap().0.untold;
            heard.extend(h.lock().unwrap().clone());
        }
        let told = heard.iter().filter(|h| matches!(h, Heard::Told(..))).count();
        assert_eq!(told, judge::MAX_TOLD_PER_PROCESS, "{heard:?}");
        assert_eq!(untold, 6 - 1, "the first had the grant, so its connection was not refused");
    }

    use policy::agent;

    /// A session's first signature passed on a connection is told to
    /// `guardd` once, as the host key its bind named, after the client has
    /// its answer; a second signature on it, a list of keys and the bind
    /// itself tell nothing.
    #[test]
    fn a_sessions_first_passed_signature_is_told_once_as_the_host_key_signed_in_to() {
        let stand = Stand::new(vec![Ok(token(812, 1))], &[(812, bound("812.3"))]);
        let heard = Arc::clone(&stand.heard);
        let (mut c, proxy, _agent) = run(stand, Arc::default());
        let sign_in = sign(&userauth_data(&[7; 32], b"publickey", None));
        assert_eq!(ask(&mut c, &bind(0)), [SUCCESS]);
        assert_eq!(ask(&mut c, &[REQUEST_IDENTITIES]), [REQUEST_IDENTITIES + 100]);
        assert!(!heard.lock().unwrap().iter().any(|h| matches!(h, Heard::SignedIn(..))), "not at the bind, nor at the list of keys");
        assert_eq!(ask(&mut c, &sign_in), [SIGN_REQUEST + 100]);
        assert_eq!(ask(&mut c, &sign_in), [SIGN_REQUEST + 100]);
        drop(c);
        let (told, stand) = proxy.join().unwrap();
        let signed: Vec<Heard> = stand.heard.lock().unwrap().iter().filter(|h| matches!(h, Heard::SignedIn(..))).cloned().collect();
        assert_eq!(signed, vec![Heard::SignedIn(812, hostkey(1), Some("812.3".into()))], "once, as the host key the bind named, in the session the connection was answered bound in");
        assert_eq!(told.signin, Some(Ok(())));
        assert_eq!(told.passed, 4);
    }

    /// Never at a connection in no session, nor where `guardd` did not
    /// answer, nor for a signature the agent failed, nor for one refused.
    #[test]
    fn only_a_session_whose_signature_was_signed_is_told() {
        let sign_in = sign(&userauth_data(&[7; 32], b"publickey", None));
        // In no session: everything passed on whole, nothing told.
        let stand = Stand::new(vec![Ok(token(700, 1))], &[(700, whole())]);
        let heard = Arc::clone(&stand.heard);
        let (mut c, proxy, _agent) = run(stand, Arc::default());
        assert_eq!(ask(&mut c, &bind(0)), [SUCCESS]);
        assert_eq!(ask(&mut c, &sign_in), [SIGN_REQUEST + 100]);
        drop(c);
        let (told, _) = proxy.join().unwrap();
        assert_eq!(told.signin, None);
        assert!(!heard.lock().unwrap().iter().any(|h| matches!(h, Heard::SignedIn(..))));
        // guardd not answering: judged as a session's, no session named, and
        // the sign-in told all the same, with no session, for guardd to place
        // by what it knows of the process.
        let mut stand = Stand::new(vec![Ok(token(701, 1))], &[]);
        stand.down = true;
        let heard = Arc::clone(&stand.heard);
        let (mut c, proxy, _agent) = run(stand, Arc::default());
        assert_eq!(ask(&mut c, &bind(0)), [SUCCESS]);
        assert_eq!(ask(&mut c, &sign_in), [SIGN_REQUEST + 100]);
        drop(c);
        let (told, _) = proxy.join().unwrap();
        assert_eq!(told.signin, Some(Ok(())));
        let signed: Vec<Heard> = heard.lock().unwrap().iter().filter(|h| matches!(h, Heard::SignedIn(..))).cloned().collect();
        assert_eq!(signed, vec![Heard::SignedIn(701, hostkey(1), None)]);
        // A signature for another host, refused: never passed, so never told.
        let stand = Stand::new(vec![Ok(token(812, 1))], &[(812, bound("812.3"))]);
        let heard = Arc::clone(&stand.heard);
        let (mut c, proxy, _agent) = run(stand, Arc::default());
        assert_eq!(ask(&mut c, &bind(0)), [SUCCESS]);
        assert_eq!(ask(&mut c, &sign(&userauth_data(&[8; 32], b"publickey", None))), [FAILURE]);
        drop(c);
        let (told, _) = proxy.join().unwrap();
        assert_eq!(told.signin, None);
        assert!(!heard.lock().unwrap().iter().any(|h| matches!(h, Heard::SignedIn(..))));
    }

    /// A signature the agent answered with failure signed nothing: it is
    /// not told, and the next one that is signed is.
    #[test]
    fn a_signature_the_agent_failed_is_not_told_and_the_next_one_is() {
        let (client, proxy_side) = UnixStream::pair().unwrap();
        let stand = Stand::new(vec![Ok(token(812, 1))], &[(812, bound("812.3"))]);
        let heard = Arc::clone(&stand.heard);
        let proxy = std::thread::spawn(move || {
            let mut stand = stand;
            let grants: Mutex<Grants> = Mutex::default();
            let mut calls = 0;
            let mut keys = |_: bool| {
                let (to_agent, mut agent_side) = UnixStream::pair().map_err(|e| e.to_string())?;
                std::thread::spawn(move || {
                    while let Ok(Some(m)) = protocol::read_message(&mut agent_side) {
                        calls += 1;
                        let answer = match m[0] {
                            EXTENSION => vec![SUCCESS],
                            SIGN_REQUEST if calls == 2 => vec![FAILURE],
                            n => vec![n + 100],
                        };
                        if protocol::write_message(&mut agent_side, &answer).is_err() {
                            return;
                        }
                    }
                });
                Ok(to_agent)
            };
            serve(proxy_side, &mut stand, &grants, &mut |_, _| Ok(()), &mut keys, &mut Vec::new)
        });
        let mut c = client;
        let sign_in = sign(&userauth_data(&[7; 32], b"publickey", None));
        assert_eq!(ask(&mut c, &bind(0)), [SUCCESS]);
        assert_eq!(ask(&mut c, &sign_in), [FAILURE], "the agent declined");
        assert!(!heard.lock().unwrap().iter().any(|h| matches!(h, Heard::SignedIn(..))));
        assert_eq!(ask(&mut c, &sign_in), [SIGN_REQUEST + 100]);
        drop(c);
        let told = proxy.join().unwrap();
        assert_eq!(told.signin, Some(Ok(())));
        assert_eq!(heard.lock().unwrap().iter().filter(|h| matches!(h, Heard::SignedIn(..))).count(), 1);
    }

    /// A telling that fails does not hold the sign-in up or end it: the
    /// signature reached the client, the connection went on, and the proxy's
    /// line has why.
    #[test]
    fn a_failure_to_tell_never_holds_a_sign_in_up() {
        let mut stand = Stand::new(vec![Ok(token(812, 1))], &[(812, bound("812.3"))]);
        stand.signin = Err("guardd could not be reached".into());
        let (mut c, proxy, _agent) = run(stand, Arc::default());
        let sign_in = sign(&userauth_data(&[7; 32], b"publickey", None));
        assert_eq!(ask(&mut c, &bind(0)), [SUCCESS]);
        assert_eq!(ask(&mut c, &sign_in), [SIGN_REQUEST + 100]);
        assert_eq!(ask(&mut c, &[REQUEST_IDENTITIES]), [REQUEST_IDENTITIES + 100], "the connection goes on");
        drop(c);
        let (told, _) = proxy.join().unwrap();
        assert_eq!(told.signin, Some(Err("guardd could not be reached".into())));
        assert_eq!(told.ended, None);
    }

    /// The client has its answer before guardd is told, and a telling that
    /// is slow holds nothing up: the signature is read while the telling
    /// waits.
    #[test]
    fn the_sign_in_is_told_after_the_client_has_its_answer() {
        let (release, gate) = std::sync::mpsc::channel();
        let mut stand = Stand::new(vec![Ok(token(812, 1))], &[(812, bound("812.3"))]);
        stand.gate = Some(gate);
        let heard = Arc::clone(&stand.heard);
        let (mut c, proxy, _agent) = run(stand, Arc::default());
        assert_eq!(ask(&mut c, &bind(0)), [SUCCESS]);
        let began = std::time::Instant::now();
        let answer = ask(&mut c, &sign(&userauth_data(&[7; 32], b"publickey", None)));
        assert_eq!(answer, [SIGN_REQUEST + 100]);
        assert!(began.elapsed() < std::time::Duration::from_millis(1500), "the answer came after {:?}: the sign-in waited for the telling", began.elapsed());
        release.send(()).unwrap();
        drop(c);
        let (told, _) = proxy.join().unwrap();
        assert_eq!(told.signin, Some(Ok(())));
        assert_eq!(heard.lock().unwrap().iter().filter(|h| matches!(h, Heard::SignedIn(..))).count(), 1);
    }

    /// The sign-in is told as the process that last used the connection, the
    /// one that signed it, not the one that first connected: the two are not
    /// always one.
    #[test]
    fn the_sign_in_is_told_as_the_process_that_last_used_the_connection() {
        let stand = Stand::new(vec![Ok(token(812, 1)), Ok(token(813, 1))], &[(812, bound("812.3")), (813, bound("812.3"))]);
        let heard = Arc::clone(&stand.heard);
        let (mut c, proxy, _agent) = run(stand, Arc::default());
        let sign_in = sign(&userauth_data(&[7; 32], b"publickey", None));
        assert_eq!(ask(&mut c, &bind(0)), [SUCCESS]);
        assert_eq!(ask(&mut c, &sign_in), [SIGN_REQUEST + 100]);
        drop(c);
        let (told, _) = proxy.join().unwrap();
        let signed: Vec<Heard> = heard.lock().unwrap().iter().filter(|h| matches!(h, Heard::SignedIn(..))).cloned().collect();
        assert_eq!(signed, vec![Heard::SignedIn(813, hostkey(1), Some("812.3".into()))], "the last process: {:?} {:?}", told.how, heard.lock().unwrap());
    }
}
