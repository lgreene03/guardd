//! The SSH agent protocol's reader and judge (`policy::agent`) fed what a
//! hostile session can write to Guard's agent proxies on Linux and macOS:
//! frames cut at every byte and split across reads, lengths at 0, 1, the
//! cap and past it, strings whose lengths lie, extension names near the
//! session bind's, binds with bad keys, and tens of thousands of mutated
//! messages from a seeded generator of this file's own. Each case is held
//! to a time bound, on a thread of its own, so a loop fails the test rather
//! than hanging it. No dependency beyond the standard library.

use std::io::{self, Read};
use std::sync::mpsc;
use std::time::Duration;

use policy::agent::{
    self, ADD_IDENTITY, Binding, Ended, Extension, FAILURE, LOCK, MAX_MESSAGE, REQUEST_IDENTITIES, SESSION_BIND, SIGN_REQUEST, SUCCESS, Step, USERAUTH_REQUEST,
};

// ---- the generator ----

/// SplitMix64: a seeded generator, so every case can be made again from
/// its number.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed ^ 0x5eed_a9e7_0000_0001)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }

    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
}

/// Lengths a hostile writer reaches for, as four bytes most significant
/// first, as the agent protocol writes them.
fn interesting(len: usize) -> [u32; 16] {
    let l = len as u32;
    [0, 1, 2, 3, 4, 5, l.wrapping_sub(1), l, l.wrapping_add(1), 0x7f, 0x80, 0xffff, MAX_MESSAGE as u32, MAX_MESSAGE as u32 + 1, 0x8000_0000, u32::MAX]
}

/// One to four changes to `input`: a bit flipped, a byte set, a length
/// written over four bytes, bytes put in, taken out or repeated, the end cut,
/// or another message's tail put on.
fn mutate(rng: &mut Rng, input: &[u8], others: &[Vec<u8>]) -> Vec<u8> {
    let mut b = input.to_vec();
    for _ in 0..1 + rng.below(4) {
        let at = rng.below(b.len() + 1);
        match rng.below(9) {
            0 if !b.is_empty() => {
                let i = rng.below(b.len());
                b[i] ^= 1 << rng.below(8);
            }
            1 if !b.is_empty() => {
                let i = rng.below(b.len());
                b[i] = [0, 1, 0x7f, 0x80, 0xff, rng.byte()][rng.below(6)];
            }
            2 if b.len() >= 4 => {
                let i = rng.below(b.len() - 3);
                let v = interesting(b.len() - i)[rng.below(16)];
                b[i..i + 4].copy_from_slice(&v.to_be_bytes());
            }
            3 => {
                let n = 1 + rng.below(8);
                let bytes: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
                b.splice(at..at, bytes);
            }
            4 if at < b.len() => {
                let end = (at + 1 + rng.below(8)).min(b.len());
                b.drain(at..end);
            }
            5 => b.truncate(at),
            6 if at < b.len() => {
                let end = (at + 1 + rng.below(16)).min(b.len());
                let copy = b[at..end].to_vec();
                b.splice(at..at, copy);
            }
            7 if !others.is_empty() => {
                let o = &others[rng.below(others.len())];
                let from = rng.below(o.len() + 1);
                b.truncate(at);
                b.extend_from_slice(&o[from..]);
            }
            _ => {
                if let Some(x) = b.get_mut(at) {
                    *x = rng.byte();
                }
            }
        }
    }
    b
}

/// Run `cases` cases on a thread of their own, each given its number, and
/// fail, naming the case, if one takes longer than `each` or panics.
fn bounded(name: &str, cases: usize, each: Duration, f: impl Fn(usize) + Send + 'static) {
    let (tx, rx) = mpsc::channel();
    let worker = std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            for i in 0..cases {
                f(i);
                if tx.send(i).is_err() {
                    return;
                }
            }
        })
        .unwrap();
    for i in 0..cases {
        match rx.recv_timeout(each) {
            Ok(_) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => panic!("{name}: case {i} ran past {each:?}"),
            Err(mpsc::RecvTimeoutError::Disconnected) => match worker.join() {
                Err(p) => std::panic::resume_unwind(p),
                Ok(()) => panic!("{name}: the cases stopped at {i}"),
            },
        }
    }
    worker.join().unwrap();
}

// ---- messages, built here by hand ----

fn s(b: &[u8]) -> Vec<u8> {
    let mut v = (b.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

fn hostkey(n: u8) -> Vec<u8> {
    let mut v = s(b"ssh-ed25519");
    v.extend(s(&[n; 32]));
    v
}

fn user_key() -> Vec<u8> {
    let mut v = s(b"ssh-ed25519");
    v.extend(s(&[0x55; 32]));
    v
}

fn bind_for(host: &[u8], sid: &[u8], flag: u8) -> Vec<u8> {
    let mut v = vec![agent::EXTENSION];
    v.extend(s(SESSION_BIND));
    v.extend(s(host));
    v.extend(s(sid));
    v.extend(s(b"signature-stand-in"));
    v.push(flag);
    v
}

fn userauth_data(sid: &[u8], method: &[u8], host: Option<&[u8]>) -> Vec<u8> {
    let mut v = s(sid);
    v.push(USERAUTH_REQUEST);
    v.extend(s(b"dev"));
    v.extend(s(b"ssh-connection"));
    v.extend(s(method));
    v.push(1);
    v.extend(s(b"ssh-ed25519"));
    v.extend(s(&user_key()));
    if let Some(h) = host {
        v.extend(s(h));
    }
    v
}

fn sign(data: &[u8]) -> Vec<u8> {
    let mut v = vec![SIGN_REQUEST];
    v.extend(s(&user_key()));
    v.extend(s(data));
    v.extend_from_slice(&0u32.to_be_bytes());
    v
}

const SID: [u8; 32] = [7; 32];
const HOSTBOUND: &[u8] = b"publickey-hostbound-v00@openssh.com";

/// The messages mutated: each kind a session's `ssh` sends, and some it
/// does not.
fn corpus() -> Vec<Vec<u8>> {
    let mut query = vec![agent::EXTENSION];
    query.extend(s(b"query"));
    vec![
        vec![REQUEST_IDENTITIES],
        bind_for(&hostkey(1), &SID, 0),
        bind_for(&hostkey(1), &SID, 1),
        bind_for(&hostkey(9), &SID, 0),
        sign(&userauth_data(&SID, b"publickey", None)),
        sign(&userauth_data(&SID, HOSTBOUND, Some(&hostkey(1)))),
        sign(&userauth_data(&[8; 32], b"publickey", None)),
        query,
        vec![ADD_IDENTITY, 0, 0, 0, 3, b'k', b'e', b'y'],
        vec![LOCK, 0, 0, 0, 0],
    ]
}

/// A reader of a message's fields, written apart from the code under test,
/// for the oracles: strict, with nothing left over unless asked.
struct Rd<'a>(&'a [u8]);

impl<'a> Rd<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        if self.0.len() < 4 {
            return None;
        }
        let n = u32::from_be_bytes([self.0[0], self.0[1], self.0[2], self.0[3]]) as u64;
        if n > (self.0.len() - 4) as u64 {
            return None;
        }
        let (v, rest) = self.0[4..].split_at(n as usize);
        self.0 = rest;
        Some(v)
    }

    fn end(&self) -> bool {
        self.0.is_empty()
    }
}

/// What a whole bind says, read independently: host key, session and flag.
fn whole_bind(body: &[u8]) -> Option<(Vec<u8>, Vec<u8>, u8)> {
    let mut r = Rd(body);
    (r.byte()? == agent::EXTENSION && r.string()? == SESSION_BIND).then_some(())?;
    let (host, sid) = (r.string()?.to_vec(), r.string()?.to_vec());
    r.string()?;
    let flag = r.byte()?;
    r.end().then_some((host, sid, flag))
}

/// Whether `body` is a sign request of a sign-in to the session `sid`, by
/// the key asked to sign, for the host `host` if it is hostbound: read
/// independently.
fn sign_in_to(body: &[u8], sid: &[u8], host: &[u8]) -> bool {
    let check = || -> Option<bool> {
        let mut r = Rd(body);
        (r.byte()? == SIGN_REQUEST).then_some(())?;
        let key = r.string()?;
        let data = r.string()?;
        (r.0.len() == 4).then_some(())?;
        let mut d = Rd(data);
        let ok = d.string()? == sid
            && d.byte()? == USERAUTH_REQUEST
            && d.string().is_some()
            && d.string()? == b"ssh-connection"
            && {
                let method = d.string()?;
                d.byte()? == 1 && d.string().is_some() && d.string()? == key && {
                    match method {
                        b"publickey" => d.end(),
                        m if m == HOSTBOUND => d.string()? == host && d.end(),
                        _ => false,
                    }
                }
            };
        Some(ok)
    };
    check() == Some(true)
}

/// A reader that hands out what it holds in pieces of the sizes given, in
/// turn, with every third read interrupted once where asked.
struct Pieces {
    data: Vec<u8>,
    at: usize,
    sizes: Vec<usize>,
    turn: usize,
    interrupt: bool,
}

impl Pieces {
    fn new(data: Vec<u8>, sizes: Vec<usize>, interrupt: bool) -> Pieces {
        Pieces { data, at: 0, sizes, turn: 0, interrupt }
    }
}

impl Read for Pieces {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.turn += 1;
        if self.interrupt && self.turn % 3 == 1 {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "a signal"));
        }
        let size = self.sizes[self.turn % self.sizes.len()].max(1);
        let n = size.min(buf.len()).min(self.data.len() - self.at);
        buf[..n].copy_from_slice(&self.data[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

fn wire(bodies: &[Vec<u8>]) -> Vec<u8> {
    let mut w = Vec::new();
    for b in bodies {
        agent::write_message(&mut w, b).unwrap();
    }
    w
}

// ---- the reader ----

/// A stream of messages cut at every byte gives the messages before the
/// cut whole, then an end between two messages or an error inside one;
/// split into pieces of every size, with reads interrupted, it gives them
/// all.
#[test]
fn a_stream_cut_or_split_at_every_byte_gives_whole_messages_or_an_error() {
    let bodies = corpus();
    let w = wire(&bodies);
    let mut ends = vec![0];
    for b in &bodies {
        ends.push(ends.last().unwrap() + 4 + b.len());
    }
    for cut in 0..=w.len() {
        let mut r = &w[..cut];
        let mut got = Vec::new();
        let last = loop {
            match agent::read_message(&mut r) {
                Ok(Some(b)) => got.push(b),
                other => break other,
            }
        };
        assert_eq!(got, bodies[..got.len()], "cut at {cut}");
        if ends.contains(&cut) {
            assert!(matches!(last, Ok(None)), "cut at {cut}, between two messages: {last:?}");
        } else {
            assert_eq!(last.unwrap_err().kind(), io::ErrorKind::UnexpectedEof, "cut at {cut}, inside a message");
        }
    }
    for size in 1..=w.len() {
        for interrupt in [false, true] {
            let mut p = Pieces::new(w.clone(), vec![size, 1, size / 2 + 1], interrupt);
            let mut got = Vec::new();
            while let Some(b) = agent::read_message(&mut p).unwrap() {
                got.push(b);
            }
            assert_eq!(got, bodies, "pieces of {size}, interrupted {interrupt}");
        }
    }
}

/// A length of 0, or past the cap, is refused from its four bytes alone,
/// nothing after them read; 1 and the cap itself are read whole.
#[test]
fn lengths_at_zero_one_the_cap_and_past_it() {
    for n in [0u32, MAX_MESSAGE as u32 + 1, MAX_MESSAGE as u32 * 2, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
        let mut w = n.to_be_bytes().to_vec();
        w.extend_from_slice(&[REQUEST_IDENTITIES; 64]);
        let mut c = io::Cursor::new(w);
        let e = agent::read_message(&mut c).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{n}");
        assert_eq!(c.position(), 4, "{n}: nothing past the length is read");
    }
    for n in [1usize, 2, MAX_MESSAGE - 1, MAX_MESSAGE] {
        let body: Vec<u8> = (0..n).map(|i| i as u8).collect();
        let w = wire(std::slice::from_ref(&body));
        assert_eq!(agent::read_message(&mut w.as_slice()).unwrap(), Some(body.clone()), "{n}");
        let cut = &w[..w.len() - 1];
        assert_eq!(agent::read_message(&mut &cut[..]).unwrap_err().kind(), io::ErrorKind::UnexpectedEof, "{n}, one byte short");
    }
}

/// Random bytes, and mutated streams, read as messages: no panic, no
/// message past the cap, every message read the bytes the stream held.
#[test]
fn random_streams_are_read_within_the_cap_and_never_panic() {
    let bodies = corpus();
    let w = wire(&bodies);
    bounded("agent-streams", 20_000, Duration::from_secs(5), move |i| {
        let mut rng = Rng::new(i as u64);
        let stream = if i % 4 == 0 { (0..rng.below(64)).map(|_| rng.byte()).collect() } else { mutate(&mut rng, &w, &bodies) };
        let mut p = Pieces::new(stream.clone(), vec![1 + rng.below(9), 1 + rng.below(200)], i % 2 == 0);
        let mut at = 0;
        for _ in 0..stream.len() + 1 {
            match agent::read_message(&mut p) {
                Ok(Some(b)) => {
                    assert!(!b.is_empty() && b.len() <= MAX_MESSAGE, "case {i}");
                    let n = u32::from_be_bytes(stream[at..at + 4].try_into().unwrap()) as usize;
                    assert_eq!(b, stream[at + 4..at + 4 + n], "case {i}: the message is the bytes its length names");
                    at += 4 + n;
                }
                Ok(None) => {
                    assert_eq!(at, stream.len(), "case {i}: an end only at the stream's end");
                    return;
                }
                Err(_) => return,
            }
        }
        panic!("case {i}: more messages than bytes");
    });
}

// ---- the judge ----

/// An extension named a session bind is a bind only when whole: its name
/// exactly, three strings and a flag of 0 or 1, nothing after. A name one
/// byte off, longer, shorter, cut, or of another case, is another
/// extension; a bind with no host key or no session is a bad bind.
#[test]
fn only_a_whole_bind_is_a_bind() {
    let name = SESSION_BIND;
    let (nul, x): (&[u8], &[u8]) = (b"\0", b"x");
    let mut names: Vec<Vec<u8>> = vec![Vec::new(), name[..name.len() - 1].to_vec(), [name, x].concat(), name.to_ascii_uppercase(), [name, nul].concat(), [nul, name].concat()];
    for i in 0..name.len() {
        let mut n = name.to_vec();
        n[i] ^= 0x20;
        names.push(n);
    }
    for n in names {
        let mut b = vec![agent::EXTENSION];
        b.extend(s(&n));
        b.extend(s(&hostkey(1)));
        b.extend(s(&SID));
        b.extend(s(b"sig"));
        b.push(0);
        assert_eq!(agent::extension(&b[1..]), Extension::Other, "{:?}", String::from_utf8_lossy(&n));
        assert!(matches!(Binding::default().judge(&b, &[]), Step::Refuse(_)), "{:?}", String::from_utf8_lossy(&n));
    }
    // A name whose length runs past the message, or says 0, is no bind.
    for len in [0u32, 1, SESSION_BIND.len() as u32 + 1, 0x8000_0000, u32::MAX] {
        let mut b = vec![agent::EXTENSION];
        b.extend_from_slice(&len.to_be_bytes());
        b.extend_from_slice(SESSION_BIND);
        assert_eq!(agent::extension(&b[1..]), Extension::Other, "{len}");
    }
    // Empty host key or session: a bad bind, which ends the connection.
    for (host, sid) in [(Vec::new(), SID.to_vec()), (hostkey(1), Vec::new()), (Vec::new(), Vec::new())] {
        assert_eq!(Binding::default().judge(&bind_for(&host, &sid, 0), &[]), Step::End(Ended::BadBind));
    }
    // Every flag but 0 and 1, and every cut and every byte more, ends it.
    for flag in 2..=255u8 {
        assert_eq!(Binding::default().judge(&bind_for(&hostkey(1), &SID, flag), &[]), Step::End(Ended::BadBind), "flag {flag}");
    }
    let whole = bind_for(&hostkey(1), &SID, 0);
    let name_end = 1 + 4 + SESSION_BIND.len();
    for cut in name_end..whole.len() {
        assert_eq!(Binding::default().judge(&whole[..cut], &[]), Step::End(Ended::BadBind), "cut at {cut}");
    }
    let extras: [&[u8]; 4] = [&[0], &[1], &[0, 0, 0, 0], b"more"];
    for extra in extras {
        assert_eq!(Binding::default().judge(&[whole.as_slice(), extra].concat(), &[]), Step::End(Ended::BadBind), "{extra:?} after");
    }
}

/// A sign request's strings with lengths that lie, at 0, 1, past the end
/// and at the most four bytes hold, are refused on a bound connection.
#[test]
fn a_sign_requests_lengths_that_lie_are_refused() {
    let mut bound = Binding::default();
    bound.answered(hostkey(1), SID.to_vec(), &[SUCCESS]);
    let good = sign(&userauth_data(&SID, b"publickey", None));
    assert_eq!(bound.judge(&good, &[]), Step::Pass);
    // Each four bytes of the request that hold a length.
    let mut lengths = Vec::new();
    let mut at = 1;
    let mut r = Rd(&good[1..]);
    let key_len = r.string().unwrap().len();
    lengths.push(at);
    at += 4 + key_len;
    lengths.push(at);
    let data_at = at + 4;
    let mut d = Rd(&good[data_at..good.len() - 4]);
    let mut inner = data_at;
    // The session, its number, the user, the service, the method, the 1,
    // the algorithm and the key: eight fields, two of them single bytes.
    for field in 0..8 {
        if field == 1 || field == 5 {
            d.byte().unwrap();
            inner += 1;
            continue;
        }
        lengths.push(inner);
        inner += 4 + d.string().unwrap().len();
    }
    for &at in &lengths {
        let real = u32::from_be_bytes(good[at..at + 4].try_into().unwrap());
        for v in [0u32, 1, real.wrapping_sub(1), real + 1, (good.len() - at) as u32, 0x8000_0000, u32::MAX - 3, u32::MAX] {
            if v == real {
                continue;
            }
            let mut b = good.clone();
            b[at..at + 4].copy_from_slice(&v.to_be_bytes());
            assert!(matches!(bound.judge(&b, &[]), Step::Refuse(_)), "the length at {at} given as {v}");
        }
    }
}

/// The judge over tens of thousands of mutated messages, on fresh, bound
/// and tried connections: no panic, and nothing passes or binds but what
/// an independent reading of the bytes says it may. Own host keys include
/// the one the bound session names, and others.
#[test]
fn mutated_messages_are_judged_as_an_independent_reading_says() {
    let bodies = corpus();
    bounded("agent-judge", 60_000, Duration::from_secs(5), move |i| {
        let mut rng = Rng::new(0x1000_0000 + i as u64);
        let body = mutate(&mut rng, &bodies[i % bodies.len()], &bodies);
        let own = [hostkey(9), hostkey(8)];
        let fresh = Binding::default();
        let mut bound = Binding::default();
        bound.answered(hostkey(1), SID.to_vec(), &[SUCCESS]);
        let mut tried = Binding::default();
        tried.answered(hostkey(1), SID.to_vec(), &[FAILURE]);
        for (which, b) in [("fresh", &fresh), ("bound", &bound), ("tried", &tried)] {
            let step = b.judge(&body, &own);
            let why = || format!("case {i}, {which}: {body:?} gave {step:?}");
            match &step {
                Step::Pass if body == [REQUEST_IDENTITIES] => {}
                Step::Pass => {
                    assert_eq!(which, "bound", "{}", why());
                    assert!(sign_in_to(&body, &SID, &hostkey(1)), "{}", why());
                }
                Step::Bind { hostkey: h, session_id } => {
                    assert_eq!(which, "fresh", "{}", why());
                    let (host, sid, flag) = whole_bind(&body).unwrap_or_else(|| panic!("{}", why()));
                    assert!(flag == 0 && host == *h && sid == *session_id && !host.is_empty() && !sid.is_empty() && !own.contains(&host), "{}", why());
                }
                Step::End(Ended::Forwarding) => assert_eq!(whole_bind(&body).map(|b| b.2), Some(1), "{}", why()),
                Step::End(Ended::ThisMachine) => assert!(whole_bind(&body).is_some_and(|(h, _, f)| f == 0 && own.contains(&h)), "{}", why()),
                Step::End(Ended::BadBind) => {
                    let named_bind = {
                        let mut r = Rd(&body);
                        r.byte() == Some(agent::EXTENSION) && r.string() == Some(SESSION_BIND)
                    };
                    assert!(named_bind, "{}", why());
                }
                Step::Refuse(_) => {
                    assert!(body != [REQUEST_IDENTITIES], "{}", why());
                    assert!(!(which == "bound" && sign_in_to(&body, &SID, &hostkey(1))), "{}", why());
                }
            }
            let _ = agent::named(&body);
        }
    });
}

/// A connection's whole life, as a proxy drives it, over random sequences
/// of mutated messages and answers: at most one bind is ever passed on,
/// nothing is signed before the agent accepted it, and a step that ends
/// the connection is the last.
#[test]
fn a_connection_binds_once_and_signs_only_once_bound() {
    let bodies = corpus();
    bounded("agent-life", 10_000, Duration::from_secs(5), move |i| {
        let mut rng = Rng::new(0x2000_0000 + i as u64);
        let mut b = Binding::default();
        let mut binds = 0;
        let mut bound_to: Option<(Vec<u8>, Vec<u8>)> = None;
        for _ in 0..1 + rng.below(12) {
            let pick = &bodies[rng.below(bodies.len())];
            let body = if rng.below(3) == 0 { pick.clone() } else { mutate(&mut rng, pick, &bodies) };
            match b.judge(&body, &[hostkey(9)]) {
                Step::Bind { hostkey, session_id } => {
                    binds += 1;
                    assert_eq!(binds, 1, "case {i}: a second bind passed on");
                    let answer = if rng.below(2) == 0 { vec![SUCCESS] } else { vec![FAILURE] };
                    if answer == [SUCCESS] {
                        bound_to = Some((hostkey.clone(), session_id.clone()));
                    }
                    b.answered(hostkey, session_id, &answer);
                }
                Step::Pass if body.first() == Some(&SIGN_REQUEST) => {
                    let (h, sid) = bound_to.as_ref().unwrap_or_else(|| panic!("case {i}: signed before the agent accepted a bind"));
                    assert!(sign_in_to(&body, sid, h), "case {i}: signed what is no sign-in to the bound session");
                }
                Step::Pass => assert_eq!(body, [REQUEST_IDENTITIES], "case {i}"),
                Step::End(_) => return,
                Step::Refuse(_) => {}
            }
        }
    });
}
