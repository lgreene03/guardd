//! What `guard-ssh-agent` reads from a session's client, fed mutated
//! input over a real socket pair against a stand-in agent: a bound `ssh`'s
//! connection, judged one message at a time, and a refused one.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::fuzz::{self, Target, over_a_pair};
use crate::limits::Turns;
use crate::protocol::tests::{bind, bind_for, hostkey, sign, userauth_data};
use crate::protocol::{self, Binding, EXTENSION, FAILURE, FAILURE_MESSAGE, MAX_MESSAGE, REQUEST_IDENTITIES, SESSION_BIND, SIGN_REQUEST, SUCCESS, Step};
use crate::relay::{self, MAX_REFUSED, Timed};

fn framed(body: &[u8]) -> Vec<u8> {
    [&(body.len() as u32).to_be_bytes()[..], body].concat()
}

/// The stand-in agent's answer: a bind accepted or not by its length, any
/// other request its number plus 100.
fn answer(body: &[u8]) -> Vec<u8> {
    match body[0] {
        EXTENSION if !body.len().is_multiple_of(3) => vec![SUCCESS],
        EXTENSION => vec![FAILURE],
        n => vec![n.wrapping_add(100)],
    }
}

/// A stand-in agent in memory, answering each whole message as it is
/// written and keeping what it was sent.
#[derive(Default)]
struct Agent {
    inbox: Vec<u8>,
    outbox: VecDeque<u8>,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Write for Agent {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.inbox.extend_from_slice(b);
        while let Some(n) = self.inbox.first_chunk::<4>().map(|l| u32::from_be_bytes(*l) as usize) {
            if self.inbox.len() < 4 + n {
                break;
            }
            let body: Vec<u8> = self.inbox.drain(..4 + n).skip(4).collect();
            self.outbox.extend(framed(&answer(&body)));
            self.seen.lock().unwrap().push(body);
        }
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for Agent {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.outbox.len());
        for (to, from) in buf.iter_mut().zip(self.outbox.drain(..n)) {
            *to = from;
        }
        Ok(n)
    }
}

/// The whole messages at the front of a stream, by this test's own reading
/// of the agent protocol's framing, and whether it ends cleanly after them.
fn messages(mut b: &[u8]) -> (Vec<Vec<u8>>, bool) {
    let mut out = Vec::new();
    loop {
        let Some(n) = b.first_chunk::<4>().map(|l| u32::from_be_bytes(*l) as usize) else { return (out, b.is_empty()) };
        if n == 0 || n > MAX_MESSAGE || b.len() < 4 + n {
            return (out, false);
        }
        out.push(b[4..4 + n].to_vec());
        b = &b[4 + n..];
    }
}

fn corpus() -> Vec<Vec<u8>> {
    let sid = [7u8; 32];
    let frame = |bodies: &[Vec<u8>]| -> Vec<u8> { bodies.iter().flat_map(|b| framed(b)).collect() };
    vec![
        frame(&[vec![REQUEST_IDENTITIES], bind(0), sign(&userauth_data(&sid, b"publickey-hostbound-v00@openssh.com", Some(&hostkey(1)))), sign(&userauth_data(&sid, b"publickey", None))]),
        frame(&[bind_for(&hostkey(9), &sid, 0), vec![REQUEST_IDENTITIES]]),
        frame(&[bind(1), vec![REQUEST_IDENTITIES]]),
        frame(&[vec![17, 0, 0, 0, 1, b'k'], vec![19], vec![22, 0, 0, 0, 0], vec![REQUEST_IDENTITIES]]),
    ]
}

/// A bound `ssh`'s connection: the agent is sent exactly the messages the
/// shared judging passes, each whole, in order; the client one answer for
/// each message read, the agent's or failure; and the connection ends at
/// the first message that ends it, or at one cut short or out of bounds.
#[test]
fn a_bound_connection_passes_on_only_what_is_judged_and_answers_each_message() {
    let target = Target::new("linux-ssh-agent-judged", corpus()).dict(&[SESSION_BIND, b"publickey", b"ssh-connection"]);
    fuzz::run(target, |bytes| {
        let (msgs, clean) = messages(bytes);
        let own = vec![hostkey(9)];
        let mut binding = Binding::default();
        let (mut passed, mut answers, mut refused, mut ended) = (Vec::new(), Vec::new(), Vec::new(), None);
        let mut signs: Vec<Vec<u8>> = Vec::new();
        for body in &msgs {
            match binding.judge(body, &own) {
                Step::Pass => {
                    passed.push(body.clone());
                    answers.extend(framed(&answer(body)));
                    if body.first() == Some(&SIGN_REQUEST) && answer(body).first() != Some(&FAILURE) && signs.is_empty() {
                        signs.extend(binding.host_key().map(<[u8]>::to_vec));
                    }
                }
                Step::Bind { hostkey, session_id } => {
                    binding.answered(hostkey, session_id, &answer(body));
                    passed.push(body.clone());
                    answers.extend(framed(&answer(body)));
                }
                Step::Refuse(why) => {
                    if refused.len() < MAX_REFUSED {
                        refused.push(why);
                    }
                    answers.extend(FAILURE_MESSAGE);
                }
                Step::End(e) => {
                    ended = Some(e);
                    answers.extend(FAILURE_MESSAGE);
                    break;
                }
            }
        }
        let seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let agent_seen = Arc::clone(&seen);
        let signed: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let signed_in = Arc::clone(&signed);
        let (told, sent) = over_a_pair(bytes, move |proxy| {
            let signed = signed_in;
            let mut agent = Agent { seen: agent_seen, ..Agent::default() };
            let mut turns = Turns::new(Arc::default(), 1000, Duration::from_secs(10));
            relay::judged(&mut Timed::per_message(proxy, Duration::from_secs(10)), &mut agent, &mut turns, &mut || vec![hostkey(9)], &mut |h| {
                signed.lock().unwrap().push(h.to_vec());
                Ok(())
            })
        });
        assert!(*seen.lock().unwrap() == passed, "the agent was sent other than what was judged passed: {told:?}");
        assert!(*signed.lock().unwrap() == signs, "the host key told was other than the one the first passed signature signed in to");
        assert!(sent == answers, "the client was answered other than once for each message, {} bytes for {}: {told:?}", sent.len(), answers.len());
        assert!(told.refused == refused && told.ended == ended && told.failed.is_some() == (ended.is_none() && !clean), "{told:?}");
    });
}

/// A refused connection: failure for each whole message, at most
/// [`MAX_REFUSED`], nothing passed on, and what each asked named.
#[test]
fn a_refused_connection_answers_each_message_with_failure_alone() {
    fuzz::run(Target::new("linux-ssh-agent-refused", corpus()), |bytes| {
        let (msgs, _) = messages(bytes);
        let n = msgs.len().min(MAX_REFUSED);
        let (asked, sent) = over_a_pair(bytes, |proxy| relay::refused(&mut Timed::overall(proxy, Duration::from_secs(10))));
        assert_eq!(asked, msgs[..n].iter().map(|b| protocol::named(b)).collect::<Vec<_>>());
        assert!(sent == FAILURE_MESSAGE.repeat(n), "{} bytes sent for {n} messages", sent.len());
    });
}

/// The proxy's wait on its agent is bounded, but for the answer to a
/// connection passed on whole: to be accepted, and each read and write of a
/// session's.
#[test]
fn the_proxys_waits_on_its_agent_are_bounded() {
    let serve = include_str!("serve.rs");
    for pin in ["tell::connect_within(agent_sock, AGENT_ANSWER_WAIT)", "agent.set_read_timeout(Some(AGENT_ANSWER_WAIT));", "agent.set_write_timeout(Some(AGENT_ANSWER_WAIT));"] {
        assert_eq!(serve.matches(pin).count(), 1, "{pin}");
    }
    assert!(!serve.contains("UnixStream::connect(agent_sock)"));
}

/// The proxy's own code gives a session's requests turns among its account's,
/// and waits a left one out once its client is closed and all is said.
#[test]
fn a_sessions_requests_take_turns_with_the_agent() {
    let serve = include_str!("serve.rs");
    for pin in [
        "let mut turns = Turns::new(Arc::clone(places), uid, AGENT_ANSWER_WAIT);",
        "the connection ended: {why}\"));\n                }\n                drop(c);\n                relay::wait_out(&agent, turns);\n            } else {",
    ] {
        assert_eq!(serve.matches(pin).count(), 1, "{pin}");
    }
}

/// What makes R-039 happen on Linux is wired in the proxy's and the
/// daemon's own code, which the host cannot run: the proxy tells the
/// connection's inode, the host key and the session it was answered
/// bound in, with the pidfd it kept to the end of the connection; the
/// daemon takes a sign-in by the same worker, loads its record where a
/// proxy is named, from the one place and off its thread, and puts the
/// told sign-in to the log and the feed.
#[test]
fn the_wiring_that_makes_r_039_happen_is_in_the_proxys_and_the_daemons_code() {
    let serve = include_str!("serve.rs");
    for pin in [
        "let mut tell = |host: &[u8]| tell_signin(&o.ask, peer_ino, pidfd.as_fd(), host, Some(&session));",
        "relay::judged(&mut c, &mut agent, &mut turns, &mut super::hostkeys::machine, &mut tell)",
    ] {
        assert_eq!(serve.matches(pin).count(), 1, "{pin}");
    }
    assert_eq!(serve.matches("drop(pidfd);").count(), 1, "the pidfd is dropped where the connection is passed whole, and nowhere else");
    let daemon = include_str!("../daemon.rs");
    for pin in [
        "Some(ref ask) => answer_signin(&asked, ask, &mut procs, &mut agent_binder, &agent_clients, config.mode, &log, &run_id, &mut seq, &mut signed_hosts, &shared.feed, &agent_tags),",
        "None => answer_agent(&asked, &mut procs, &mut sessions, &mut agent_binder, &agent_clients, config.mode, &log, &run_id, &mut seq, &mut agent_tags),",
        "let (mut signed_hosts, signed_hosts_note) = if config.agent_proxies.is_empty() {",
        "::control::signed_hosts::Store::load_background(Box::new(::control::signed_hosts::Root::new(::control::paths::LINUX_SIGNED_HOSTS)), ::control::signed_hosts::WRITE_INTERVAL)",
        "let hint = if a.ended { None } else { crate::agent_ask::hint_of(pid) };",
        "crate::agent_ask::publish(&said, who, a.developer, (run, mode, seq), now_ms(), feed, &|r| log.record(r));",
        "session_tags.note(t);",
    ] {
        assert_eq!(daemon.matches(pin).count(), 1, "{pin}");
    }
}

/// The ask socket's serving code, which the host cannot run, takes a
/// sign-in of a process that has ended and does not refuse an answer for
/// the process's end once it is told.
#[test]
fn the_sockets_serving_takes_a_sign_in_of_an_ended_process() {
    let ask = include_str!("../agent_ask.rs");
    for pin in ["(None, true) => (0, true),", "if !is_signin && !crate::pidfd::still_runs(pidfd.as_fd()) {", "let is_signin = signin.is_some();"] {
        assert_eq!(ask.matches(pin).count(), 1, "{pin}");
    }
}
