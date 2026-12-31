//! What macOS's `guard-ssh-agent` reads from a client, fed mutated input
//! over a real socket pair, against a stand-in agent and a stand-in
//! `guardd` giving each answer it may give for the peer.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};

use control::agent::{Answer, Refusal};
use model::ProcessToken;
use policy::agent::build::{bind, bind_for, hostkey, sign, userauth_data};
use policy::agent::{Binding, EXTENSION, FAILURE, FAILURE_MESSAGE, MAX_MESSAGE, REQUEST_IDENTITIES, SESSION_BIND, SIGN_REQUEST, SUCCESS, Step};

use crate::conn::{self, Ending, How, MAX_REPORTED, Peer};
use crate::fuzz::{self, Target};
use crate::judge::{self, Grants, Judged};
use crate::relay::MAX_REFUSED;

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

impl crate::relay::Agent for Agent {
    fn limit(&self) -> Option<std::time::Duration> {
        None
    }

    fn ready(&mut self, _: std::time::Duration) -> io::Result<bool> {
        Ok(true)
    }
}

/// A stand-in peer, always the same process, and `guardd`'s answer for it.
struct Stand {
    answer: Option<Answer>,
    reported: Vec<Refusal>,
    signed: Vec<Vec<u8>>,
}

impl Peer for Stand {
    fn token(&mut self) -> io::Result<ProcessToken> {
        Ok(ProcessToken::for_test(812, 1))
    }
    fn ask(&mut self, _: ProcessToken) -> Option<Answer> {
        self.answer.clone()
    }
    fn report(&mut self, _: ProcessToken, what: Refusal) {
        self.reported.push(what);
    }
    fn signed_in(&mut self, _: ProcessToken, host_key: &[u8], _: Option<&str>) -> Result<(), String> {
        self.signed.push(host_key.to_vec());
        Ok(())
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

/// What a connection should come to: the messages the agent is sent, the
/// bytes the client is sent, what is refused and told, and how it ends,
/// `Err` for the client's own failure.
#[derive(Debug, Default, PartialEq)]
struct Came {
    passed: Vec<Vec<u8>>,
    sent: Vec<u8>,
    refused: Vec<Refusal>,
    reported: Vec<Refusal>,
    /// The host keys a session's first signature was told as, at most one.
    signed: Vec<Vec<u8>>,
    ended: Option<Result<Refusal, ()>>,
}

fn expected(msgs: &[Vec<u8>], clean: bool, how: &How) -> Came {
    let mut c = Came::default();
    let tail = |c: &mut Came| c.ended = (!clean).then_some(Err(()));
    match how {
        How::Refused(_) => c.sent = FAILURE_MESSAGE.repeat(msgs.len().min(MAX_REFUSED)),
        How::Whole => {
            for body in msgs {
                c.passed.push(body.clone());
                c.sent.extend(framed(&answer(body)));
            }
            tail(&mut c);
        }
        How::Bound(session) => {
            let own = vec![hostkey(9)];
            let mut binding = Binding::default();
            let mut all = Vec::new();
            for (i, body) in msgs.iter().enumerate() {
                let judged = judge::judge(&binding, body, &own, i == 0);
                let signature = matches!(judged, Judged::Step(Step::Pass)) && body.first() == Some(&SIGN_REQUEST) && answer(body).first() != Some(&FAILURE);
                let end = match &judged {
                    Judged::End(r) => Some(*r),
                    Judged::Step(Step::End(e)) => Some(judge::ended(*e)),
                    _ => None,
                };
                if let Some(r) = end {
                    all.push(r);
                    c.sent.extend(FAILURE_MESSAGE);
                    c.ended = Some(Ok(r));
                    break;
                }
                match judged {
                    Judged::Step(Step::Refuse(_)) => {
                        all.push(judge::refusal_of(body));
                        c.sent.extend(FAILURE_MESSAGE);
                    }
                    Judged::Step(Step::Bind { hostkey, session_id }) => {
                        binding.answered(hostkey, session_id, &answer(body));
                        c.passed.push(body.clone());
                        c.sent.extend(framed(&answer(body)));
                    }
                    _ => {
                        c.passed.push(body.clone());
                        c.sent.extend(framed(&answer(body)));
                        if signature && c.signed.is_empty() {
                            c.signed.extend(binding.host_key().map(<[u8]>::to_vec));
                        }
                    }
                }
            }
            if c.ended.is_none() {
                tail(&mut c);
            }
            c.refused = all[..all.len().min(MAX_REFUSED)].to_vec();
            if session.is_some() {
                c.reported = all[..all.len().min(MAX_REPORTED)].to_vec();
            }
        }
    }
    c
}

fn corpus() -> Vec<Vec<u8>> {
    let sid = [7u8; 32];
    let frame = |bodies: &[Vec<u8>]| -> Vec<u8> { bodies.iter().flat_map(|b| framed(b)).collect() };
    vec![
        frame(&[bind(0), vec![REQUEST_IDENTITIES], sign(&userauth_data(&sid, b"publickey-hostbound-v00@openssh.com", Some(&hostkey(1)))), sign(&userauth_data(&sid, b"publickey", None))]),
        frame(&[bind_for(&hostkey(9), &sid, 0), vec![REQUEST_IDENTITIES]]),
        frame(&[bind(1), vec![REQUEST_IDENTITIES]]),
        frame(&[vec![REQUEST_IDENTITIES], vec![17, 0, 0, 0, 1, b'k'], vec![19], vec![22, 0, 0, 0, 0]]),
        frame(&[bind(0), vec![17, 0, 0, 0, 1, b'k'], vec![19], vec![22, 0, 0, 0, 0], vec![23], vec![EXTENSION, 0, 0, 0, 1, b'x'], vec![13]]),
    ]
}

/// One connection, whichever way `guardd` answers for its peer: in no
/// session everything whole reaches the agent; in a session, or with no
/// answer, exactly what macOS's judging passes, a bind first; refused,
/// nothing. The client is answered once for each message read, the
/// connection ends where the rules or the framing end it, and a session's
/// refusals are told to `guardd` within their bound.
#[test]
fn a_connection_passes_on_only_what_its_peer_is_allowed_and_answers_each_message() {
    let target = Target::new("mac-ssh-agent", corpus()).dict(&[SESSION_BIND, b"publickey", b"ssh-connection"]);
    fuzz::run(target, |bytes| {
        let answers = [Some(Answer::Whole {}), Some(Answer::Bound { session: "812.3".into() }), Some(Answer::Refused { why: "outside every session".into() }), None];
        let given = answers[bytes.len() % answers.len()].clone();
        let (msgs, clean) = messages(bytes);
        let how = conn::how(given.clone());
        let mut want = if msgs.is_empty() { Came::default() } else { expected(&msgs, clean, &how) };
        if msgs.is_empty() && !bytes.is_empty() {
            want.ended = Some(Err(()));
        }

        let seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let mut stand = Stand { answer: given, reported: Vec::new(), signed: Vec::new() };
        let grants = Mutex::new(Grants::default());
        let mut keys = |_: bool| -> Result<Agent, String> { Ok(Agent { seen: Arc::clone(&seen), ..Agent::default() }) };
        let (told, sent) = fuzz::over_a_pair(bytes, |proxy| conn::serve(proxy, &mut stand, &grants, &mut |_, _| Ok(()), &mut keys, &mut || vec![hostkey(9)]));
        let ended = match &told.ended {
            None => None,
            Some(Ending::Refused(r)) => Some(Ok(*r)),
            Some(Ending::Client(_)) => Some(Err(())),
            Some(other) => panic!("ended as {other:?}"),
        };
        let came = Came { passed: seen.lock().unwrap().clone(), sent, refused: told.refused.clone(), reported: stand.reported, signed: stand.signed, ended };
        assert!(came == want, "came {:?}\nwanted {:?}", fuzz::show(&came.sent, 64), fuzz::show(&want.sent, 64));
        assert_eq!(told.how, (!msgs.is_empty()).then_some(how));
        assert_eq!(told.passed, want.passed.len() as u64);
    });
}

/// A stand-in agent that takes whatever it is sent, and whose answers are
/// a stream of any bytes at all.
struct Answers(VecDeque<u8>);

impl Write for Answers {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for Answers {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl crate::relay::Agent for Answers {
    fn limit(&self) -> Option<std::time::Duration> {
        None
    }

    fn ready(&mut self, _: std::time::Duration) -> io::Result<bool> {
        Ok(true)
    }
}

/// Whatever the keys' agent answers with, and wherever its answers are cut
/// off, the client is given each whole one as it came and then the
/// protocol's failure, never a part of a message and never nothing.
#[test]
fn whatever_the_keys_agent_answers_the_client_is_given_whole_messages() {
    let asked = [bind(0), vec![REQUEST_IDENTITIES], sign(&userauth_data(&[7; 32], b"publickey", None)), vec![REQUEST_IDENTITIES]];
    let client: Vec<u8> = asked.iter().flat_map(|b| framed(b)).collect();
    let corpus = vec![
        [&[SUCCESS][..], &[12, 0, 0, 0, 0], &[14, 0, 0, 0, 1, 9], &[12, 0, 0, 0, 0]].iter().flat_map(|b| framed(b)).collect(),
        [&[FAILURE][..], &[FAILURE], &[28]].iter().flat_map(|b| framed(b)).collect(),
        framed(&[SUCCESS]),
    ];
    fuzz::run(Target::new("mac-ssh-agent-answers", corpus).dict(&[&(MAX_MESSAGE as u32 + 1).to_be_bytes(), &[0xff; 4], &[0; 4]]), move |bytes| {
        let given = if bytes.len().is_multiple_of(2) { Answer::Whole {} } else { Answer::Bound { session: "812.3".into() } };
        let how = conn::how(Some(given.clone()));
        let mut answers = messages(bytes).0.into_iter();
        let mut binding = Binding::default();
        let (mut want, mut lost) = (Vec::new(), false);
        for (i, body) in asked.iter().enumerate() {
            let step = match judge::judge(&binding, body, &[], i == 0) {
                _ if how == How::Whole => Step::Pass,
                Judged::Step(step @ (Step::Pass | Step::Bind { .. })) => step,
                Judged::Step(Step::Refuse(_)) => {
                    want.extend(FAILURE_MESSAGE);
                    continue;
                }
                _ => {
                    want.extend(FAILURE_MESSAGE);
                    break;
                }
            };
            let Some(answer) = answers.next() else {
                want.extend(FAILURE_MESSAGE);
                lost = true;
                break;
            };
            want.extend(framed(&answer));
            if let Step::Bind { hostkey, session_id } = step {
                binding.answered(hostkey, session_id, &answer);
            }
        }
        let mut stand = Stand { answer: Some(given), reported: Vec::new(), signed: Vec::new() };
        let mut keys = |_: bool| Ok(Answers(bytes.iter().copied().collect()));
        let (told, sent) = fuzz::over_a_pair(&client, |proxy| conn::serve(proxy, &mut stand, &Mutex::default(), &mut |_, _| Ok(()), &mut keys, &mut Vec::new));
        assert!(sent == want, "sent {:?}\nwanted {:?}", fuzz::show(&sent, 64), fuzz::show(&want, 64));
        assert_eq!(matches!(told.ended, Some(Ending::Keys(_))), lost, "{:?}", told.ended);
    });
}

/// `guardd`'s answer line, however it is cut off or spoiled: the line up to
/// its end is read, or an error is given, and no more is held than a line
/// may be.
#[cfg(target_os = "macos")]
#[test]
fn guardds_answer_is_a_whole_line_or_an_error() {
    use control::agent as wire;
    let corpus = [Answer::Whole {}, Answer::Bound { session: "812.3".into() }, Answer::Refused { why: "outside".into() }, Answer::Error { error: "no".into() }]
        .iter()
        .map(|a| wire::line(a).into_bytes())
        .collect();
    fuzz::run(Target::new("mac-ssh-agent-guardd", corpus), |bytes| {
        let (got, _) = fuzz::over_a_pair(bytes, |mut s| crate::ask::read_line(&mut s, std::time::Duration::from_secs(5)));
        let end = bytes.iter().position(|&b| b == b'\n');
        let Ok(line) = got else {
            let whole = end.filter(|&n| n <= wire::MAX_LINE).is_some_and(|n| std::str::from_utf8(&bytes[..n]).is_ok());
            assert!(!whole, "a whole line was not read");
            return;
        };
        assert_eq!(Some(line.as_bytes()), end.map(|n| &bytes[..n]));
        if let Ok(a) = wire::parse_answer(&line) {
            assert!(line.len() <= wire::MAX_LINE);
            assert_eq!(wire::parse_answer(wire::line(&a).trim_end()), Ok(a));
        }
    });
}
