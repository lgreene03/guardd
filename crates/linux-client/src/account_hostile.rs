//! The account socket's request reader fed what any local process may send
//! it, a session's among them, since the socket is open to every account:
//! requests oversized, at their caps and one past, half sent, cut and split
//! at every byte, two in one stream, with hexadecimal that is not, and tens
//! of thousands mutated, from a seeded generator of this file's own. Then
//! what a request taken becomes: guard-session's arguments, read with its
//! own parser and written again, and the step's environment as the carriers
//! take it to the guard-session root starts. Each case is held to a time
//! bound, on a thread of its own, so a loop fails the test rather than
//! hanging it. The socket's own reads, which pass descriptors, run only on
//! Linux and are not here.

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::sync::mpsc;
use std::time::Duration;

use crate::account;
use crate::carriers;
use crate::session_args::{self, Parsed};
use crate::wire::{self, AccountRequest, MAX_ACCOUNT_REQUEST, MAX_PEER_LINE, MAX_RUN_ARGS, MAX_RUN_ENV};

// ---- the generator ----

/// SplitMix64: a seeded generator, so every case can be made again from
/// its number.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed ^ 0xacc0_0e7a_0000_0001)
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

    fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len())]
    }
}

/// One to four changes to `input`, as a hostile writer of lines makes
/// them: a byte flipped or set, often to a newline, a nul or a letter of
/// the request's words, bytes put in, taken out or repeated, the end cut,
/// or another request's tail put on.
fn mutate(rng: &mut Rng, input: &[u8], others: &[Vec<u8>]) -> Vec<u8> {
    let mut b = input.to_vec();
    for _ in 0..1 + rng.below(4) {
        let at = rng.below(b.len() + 1);
        match rng.below(8) {
            0 if !b.is_empty() => {
                let i = rng.below(b.len());
                b[i] ^= 1 << rng.below(8);
            }
            1 if !b.is_empty() => {
                let i = rng.below(b.len());
                b[i] = *rng.pick(&[b'\n', 0, b' ', b'=', b'g', b'o', b'0', b'f', b'F', b'x', 0xc3, 0xff]);
            }
            2 => {
                let words: [&[u8]; 8] = [b"\ngo\n", b"go\n", b"\n", b"arg ", b"env ", b"run\n", b"job start a b\n", b"00"];
                let w = *rng.pick(&words);
                b.splice(at..at, w.iter().copied());
            }
            3 if at < b.len() => {
                let end = (at + 1 + rng.below(8)).min(b.len());
                b.drain(at..end);
            }
            4 => b.truncate(at),
            5 if at < b.len() => {
                let end = (at + 1 + rng.below(16)).min(b.len());
                let copy = b[at..end].to_vec();
                b.splice(at..at, copy);
            }
            6 if !others.is_empty() => {
                let o = rng.pick(others);
                let from = rng.below(o.len() + 1);
                b.truncate(at);
                b.extend_from_slice(&o[from..]);
            }
            _ => {
                let n = 1 + rng.below(4);
                let bytes: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
                b.splice(at..at, bytes);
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

// ---- requests ----

fn words(w: &[&str]) -> Vec<Vec<u8>> {
    w.iter().map(|s| s.as_bytes().to_vec()).collect()
}

fn run(args: &[&str], env: &[&str]) -> AccountRequest {
    AccountRequest::Run { args: words(args), env: words(env) }
}

fn corpus() -> Vec<Vec<u8>> {
    let requests = [
        run(&["--secret", "TOKEN", "--closed", "/home/runner/work/_temp", "--", "make", "test"], &["PATH=/usr/bin", "HOME=/home/runner", "TOKEN=x", "A=", "B=c=d", "==x"]),
        run(&["--allow-agents", "--on-block", "tell", "--", "sh", "-c", "echo caf\u{e9}"], &[]),
        run(&["true"], &["X=\n"]),
        AccountRequest::JobStart { runner: "runner-1".into(), job: "17.1.build".into() },
        AccountRequest::JobEnd { runner: "runner-1".into(), job: "17.1.build".into() },
    ];
    requests.iter().map(|r| wire::encode_account_request(r).unwrap()).collect()
}

/// What a request taken must be, read apart from the code: within its cap,
/// ending at its first go line, its words within their caps and as the
/// forms say, and written again, the same request.
fn check_taken(bytes: &[u8], r: &AccountRequest, case: &str) {
    assert!(bytes.len() <= MAX_ACCOUNT_REQUEST, "{case}");
    assert_eq!(wire::account_request_end(bytes), Some(bytes.len()), "{case}: taken past its first go line");
    match r {
        AccountRequest::Run { args, env } => {
            assert!(!args.is_empty() && args.len() <= MAX_RUN_ARGS && env.len() <= MAX_RUN_ENV, "{case}");
            assert!(args.iter().all(|a| !a.contains(&0)), "{case}: an argument holding a nul");
            assert!(env.iter().all(|v| !v.contains(&0) && v.iter().skip(1).any(|b| *b == b'=')), "{case}: a variable that is not NAME=VALUE");
        }
        AccountRequest::JobStart { runner, job } | AccountRequest::JobEnd { runner, job } => {
            for w in [runner, job] {
                assert!(!w.is_empty() && w.len() <= 128 && w.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)), "{case}: {w:?}");
            }
        }
    }
    let again = wire::encode_account_request(r).unwrap_or_else(|e| panic!("{case}: taken but cannot be written: {e}"));
    assert_eq!(wire::parse_account_request(&again).as_ref(), Ok(r), "{case}: written again it reads otherwise");
}

/// The request a reader of the socket would end at, reading `chunks` in
/// turn as `read_request` does: its first byte alone, then each read
/// looked at with the three bytes before it.
fn end_as_read(chunks: &[&[u8]]) -> Option<usize> {
    let mut got: Vec<u8> = Vec::new();
    let mut seen = 0;
    let mut first = true;
    for c in chunks {
        if first && !c.is_empty() {
            got.push(c[0]);
            first = false;
            if let Some(end) = wire::account_request_end_from(&got, seen) {
                return Some(end);
            }
            seen = got.len();
            got.extend_from_slice(&c[1..]);
        } else {
            got.extend_from_slice(c);
        }
        if let Some(end) = wire::account_request_end_from(&got, seen) {
            return Some(end);
        }
        seen = got.len();
    }
    None
}

/// A request sent whole, cut at every byte, split in two at every byte and
/// in pieces of every size, and followed by a second request or by signal
/// lines: it ends at its own go line, found whatever the reads, never at
/// the second's; half sent, it has no end and is not taken.
#[test]
fn a_request_cut_or_split_anywhere_ends_at_its_own_go_line() {
    let reqs = corpus();
    for (k, r) in reqs.iter().enumerate() {
        let other = &reqs[(k + 1) % reqs.len()];
        for tail in [&b""[..], other, b"signal TERM\n", b"go\n"] {
            let stream = [r.as_slice(), tail].concat();
            assert_eq!(wire::account_request_end(&stream), Some(r.len()), "request {k}");
            for cut in 0..r.len() {
                assert_eq!(wire::account_request_end(&r[..cut]), None, "request {k} cut at {cut}");
                assert!(wire::parse_account_request(&r[..cut]).is_err(), "request {k} cut at {cut} taken");
                assert_eq!(end_as_read(&[&stream[..cut], &stream[cut..]]), Some(r.len()), "request {k} split at {cut}");
            }
            for size in 1..=16 {
                let pieces: Vec<&[u8]> = stream.chunks(size).collect();
                assert_eq!(end_as_read(&pieces), Some(r.len()), "request {k} in pieces of {size}");
            }
            assert_eq!(wire::parse_account_request(&stream[..r.len()]).map(|_| ()), Ok(()), "request {k}");
        }
    }
    // A go line split across reads at each of its four bytes.
    let r = &reqs[2];
    for back in 1..=4 {
        let at = r.len() - back;
        assert_eq!(end_as_read(&[&r[..at], &r[at..]]), Some(r.len()), "the go line split {back} from the end");
        assert_eq!(end_as_read(&[&r[..at], &r[at..at + 1], &r[at + 1..]]), Some(r.len()), "the go line split twice");
    }
}

/// Each cap at its limit is taken and one past it refused, never cut: the
/// arguments, the variables, and the request's whole length.
#[test]
fn a_request_at_its_caps_is_taken_and_one_past_refused() {
    let hex = |b: &[u8]| wire::hex(b);
    let lines = |args: usize, env: usize| {
        let mut s = String::from("run\n");
        for _ in 0..args {
            s.push_str("arg 41\n");
        }
        for _ in 0..env {
            s.push_str("env 413d\n");
        }
        s.push_str("go\n");
        s.into_bytes()
    };
    assert!(wire::parse_account_request(&lines(MAX_RUN_ARGS, 0)).is_ok());
    assert!(wire::parse_account_request(&lines(MAX_RUN_ARGS + 1, 0)).is_err());
    assert!(wire::parse_account_request(&lines(1, MAX_RUN_ENV)).is_ok());
    assert!(wire::parse_account_request(&lines(1, MAX_RUN_ENV + 1)).is_err());
    assert!(wire::parse_account_request(&lines(0, 1)).is_err(), "no argument");
    // The whole length: `run`, one argument line of L bytes in hexadecimal,
    // `go`: 4 + 4 + 2L + 1 + 3 bytes, at the cap exactly; then two lines,
    // one byte past it.
    let at_cap = format!("run\narg {}\ngo\n", hex(&vec![b'a'; (MAX_ACCOUNT_REQUEST - 12) / 2])).into_bytes();
    assert_eq!(at_cap.len(), MAX_ACCOUNT_REQUEST);
    assert!(wire::parse_account_request(&at_cap).is_ok());
    let half = (MAX_ACCOUNT_REQUEST - 16) / 4;
    let past = format!("run\narg {}\narg {}\ngo\n", hex(&vec![b'a'; half]), hex(&vec![b'b'; half])).into_bytes();
    assert_eq!(past.len(), MAX_ACCOUNT_REQUEST + 1);
    assert!(wire::parse_account_request(&past).is_err());
    // Writing one past the caps is refused too, not cut.
    let many = AccountRequest::Run { args: vec![b"a".to_vec(); MAX_RUN_ARGS + 1], env: Vec::new() };
    assert!(wire::encode_account_request(&many).is_err());
    let long = AccountRequest::Run { args: vec![vec![b'a'; MAX_ACCOUNT_REQUEST / 2]], env: Vec::new() };
    assert!(wire::encode_account_request(&long).is_err());
}

/// Lines whose hexadecimal is not: odd, of letters past f, of characters
/// that are not ASCII, of capitals; arguments holding a nul, variables
/// without a name or an `=`, an argument after a variable, a word other
/// than arg or env, a job of other words.
#[test]
fn a_requests_lines_that_are_not_its_forms_are_refused() {
    let refused: [&[u8]; 18] = [
        b"run\narg 4\ngo\n",
        b"run\narg 4g\ngo\n",
        b"run\narg \xc3\xa9\xc3\xa9\ngo\n",
        b"run\narg 41 42\ngo\n",
        b"run\narg 00\ngo\n",
        b"run\narg 41\nenv 3d41\ngo\n",
        b"run\narg 41\nenv 41\ngo\n",
        b"run\narg 41\nenv 413d00\ngo\n",
        b"run\narg 41\nenv 413d\narg 41\ngo\n",
        b"run\nargs 41\ngo\n",
        b"run\narg41\ngo\n",
        b"run \narg 41\ngo\n",
        b"job start a\ngo\n",
        b"job start a b c\ngo\n",
        b"job begin a b\ngo\n",
        b"job start a b\narg 41\ngo\n",
        b"job start a/b c\ngo\n",
        b"go\n",
    ];
    for r in refused {
        assert!(wire::parse_account_request(r).is_err(), "{:?} taken", String::from_utf8_lossy(r));
    }
    // Capitals read as the same bytes, and the request so read writes in
    // small letters.
    let caps = wire::parse_account_request(b"run\narg 4A\nenv 413D42\ngo\n").unwrap();
    assert_eq!(caps, AccountRequest::Run { args: vec![b"J".to_vec()], env: vec![b"A=B".to_vec()] });
    let a = wire::parse_account_request(b"run\narg 6a\ngo\n").unwrap();
    assert_eq!(wire::encode_account_request(&a).unwrap(), b"run\narg 6a\ngo\n");
}

/// Tens of thousands of requests mutated, and random bytes: no panic, and
/// each taken is what a request must be.
#[test]
fn mutated_requests_are_taken_only_in_their_forms() {
    let reqs = corpus();
    bounded("account-requests", 60_000, Duration::from_secs(5), move |i| {
        let mut rng = Rng::new(0xb000_0000 + i as u64);
        let bytes = if i % 10 == 0 { (0..rng.below(40)).map(|_| rng.byte()).collect() } else { mutate(&mut rng, &reqs[i % reqs.len()], &reqs) };
        let end = wire::account_request_end(&bytes);
        if let Some(e) = end {
            assert!(e <= bytes.len() && bytes[..e].ends_with(b"go\n"), "case {i}");
        }
        if let Ok(r) = wire::parse_account_request(&bytes) {
            check_taken(&bytes, &r, &format!("case {i}"));
        }
        // As the socket reads it: to its go line, in two reads.
        if let Some(e) = end {
            let cut = rng.below(bytes.len() + 1);
            assert_eq!(end_as_read(&[&bytes[..cut], &bytes[cut..]]), Some(e), "case {i}, split at {cut}");
        }
    });
}

/// Requests made of random arguments and variables, any bytes in them, in
/// hexadecimal of either case: taken exactly when the forms allow, as an
/// independent reading says, and as the very words written.
#[test]
fn requests_of_random_words_are_taken_exactly_as_their_forms_allow() {
    bounded("account-words", 30_000, Duration::from_secs(5), |i| {
        let mut rng = Rng::new(0xc000_0000 + i as u64);
        let word = |rng: &mut Rng| -> Vec<u8> {
            let pool: [&[u8]; 9] = [b"", b"a", b"A=", b"=x", b"==", b"\0", b"caf\xc3\xa9", b"\xff\n=", b"N=V=W"];
            let mut w = rng.pick(&pool).to_vec();
            if rng.below(3) == 0 {
                w.extend((0..rng.below(6)).map(|_| rng.byte()));
            }
            w
        };
        let args: Vec<Vec<u8>> = (0..rng.below(4)).map(|_| word(&mut rng)).collect();
        let env: Vec<Vec<u8>> = (0..rng.below(4)).map(|_| word(&mut rng)).collect();
        let upper = rng.below(2) == 0;
        let mut text = b"run\n".to_vec();
        for (w, items) in [("arg", &args), ("env", &env)] {
            for item in items {
                let h = wire::hex(item);
                text.extend_from_slice(format!("{w} {}\n", if upper { h.to_ascii_uppercase() } else { h }).as_bytes());
            }
        }
        text.extend_from_slice(b"go\n");
        let ok = !args.is_empty() && args.iter().all(|a| !a.contains(&0)) && env.iter().all(|v| !v.contains(&0) && v.iter().skip(1).any(|b| *b == b'='));
        let got = wire::parse_account_request(&text);
        assert_eq!(got.is_ok(), ok, "case {i}: {args:?} {env:?}");
        if let Ok(r) = got {
            assert_eq!(r, AccountRequest::Run { args, env }, "case {i}");
            check_taken(&text, &r, &format!("case {i}"));
        }
    });
}

/// The lines a peer sends once its step runs: only the three signals,
/// each exactly, are read as one, each within the line's cap.
#[test]
fn only_the_three_signal_lines_are_read_as_signals() {
    for (name, n) in wire::PEER_SIGNALS {
        let line = wire::signal_line(n).unwrap();
        assert!(line.len() <= MAX_PEER_LINE, "{name}");
        assert_eq!(wire::parse_signal_line(&line[..line.len() - 1]), Some(n));
    }
    bounded("account-signals", 20_000, Duration::from_secs(5), |i| {
        let mut rng = Rng::new(0xd000_0000 + i as u64);
        let base = *rng.pick(&[&b"signal TERM"[..], b"signal INT", b"signal HUP", b"signal KILL", b"signal 9"]);
        let line = if i % 2 == 0 { mutate(&mut rng, base, &[]) } else { base.to_vec() };
        let want = match line.as_slice() {
            b"signal TERM" => Some(15),
            b"signal INT" => Some(2),
            b"signal HUP" => Some(1),
            _ => None,
        };
        assert_eq!(wire::parse_signal_line(&line), want, "case {i}: {:?}", String::from_utf8_lossy(&line));
    });
}

// ---- what a request becomes ----

/// Arguments of guard-session's options and values, at random: a request's
/// own are passed on only as guard-session reads them, after its
/// `--from-guardd`, and guard-session reads what is passed on as the very
/// same options, the account guardd-linux gives and no other, never
/// `--allow-missing`, and its command after `--`.
#[test]
fn a_requests_arguments_reach_guard_session_only_as_it_reads_them() {
    bounded("account-arguments", 30_000, Duration::from_secs(5), |i| {
        let mut rng = Rng::new(0xe000_0000 + i as u64);
        let pool: [&[u8]; 34] = [
            b"--secret", b"--keep", b"--user", b"--read", b"--closed", b"--observed", b"--readable", b"--allow-missing", b"--allow-agents", b"--on-block", b"fail", b"tell",
            b"--from-guardd", b"0:0", b"1000:1000", b"--", b"-h", b"--help", b"--job-started", b"/a", b"/a/", b"/tmp", b"/", b"/a/../b", b"rel", b"TOKEN", b"GITHUB_TOKEN",
            b"x=y", b"make", b"-x", b"\xff", b"", b"--secret=TOKEN", b"--user=root",
        ];
        let args: Vec<Vec<u8>> = (0..rng.below(9)).map(|_| rng.pick(&pool).to_vec()).collect();
        let case = format!("case {i}: {:?}", args.iter().map(|a| String::from_utf8_lossy(a).into_owned()).collect::<Vec<_>>());
        let Ok(out) = account::session_args(1000, 1001, &args) else { return };
        assert_eq!(out[..2], [OsString::from("--from-guardd"), OsString::from("1000:1001")], "{case}");
        let Ok(Parsed::Run(own)) = session_args::parse(args.iter().map(|a| OsString::from_vec(a.clone()))) else {
            panic!("{case}: passed on, though guard-session does not read it as a step");
        };
        let Ok(Parsed::Run(passed)) = session_args::parse(out.clone()) else {
            panic!("{case}: what is passed on does not read as a step: {out:?}");
        };
        assert_eq!(passed.from_guardd, Some((1000, 1001)), "{case}");
        assert!(passed.user.is_none() && !passed.allow_missing, "{case}");
        assert!(own.user.is_none() && own.from_guardd.is_none() && !own.allow_missing, "{case}: a request naming an account or --allow-missing passed on");
        assert_eq!(passed, session_args::Options { from_guardd: Some((1000, 1001)), ..own }, "{case}: read otherwise once passed on");
        assert_eq!(session_args::to_args(&passed), out[2..], "{case}");
        // The command is the end of what is passed on, right after a `--`
        // (an option's value may be `--` too, so the first is not it).
        let start = out.len() - passed.command.len();
        assert!(start >= 3 && out[start - 1].as_bytes() == b"--", "{case}: no -- before the command");
        assert_eq!(out[start..], passed.command[..], "{case}: the command is not all after --");
    });
}

/// Variables of any bytes but a nul, as a request takes them: each split at
/// its first `=` after its first byte, put back whole, and carried to the
/// guard-session root starts as exactly the same variables, however many
/// and however long, across as many carriers as they need.
#[test]
fn a_requests_variables_are_carried_to_guard_session_as_they_came() {
    bounded("account-environment", 20_000, Duration::from_secs(5), |i| {
        let mut rng = Rng::new(0xf000_0000 + i as u64);
        let n = rng.below(if i % 500 == 0 { 3000 } else { 6 });
        let env: Vec<Vec<u8>> = (0..n)
            .map(|_| {
                let mut name: Vec<u8> = (0..1 + rng.below(4)).map(|_| rng.byte().max(1)).collect();
                if rng.below(4) == 0 {
                    name[0] = b'=';
                }
                let value: Vec<u8> = (0..rng.below(if i % 500 == 0 { 64 } else { 12 })).map(|_| rng.byte().max(1)).collect();
                [name.as_slice(), b"=", &value].concat()
            })
            .collect();
        let pairs = account::env_pairs(&env);
        assert_eq!(pairs.len(), env.len(), "case {i}: a variable lost");
        for ((name, value), whole) in pairs.iter().zip(&env) {
            assert!(!name.is_empty(), "case {i}");
            assert_eq!([name.as_bytes(), b"=", value.as_bytes()].concat(), *whole, "case {i}");
        }
        let carried = carriers::encode(&pairs);
        assert!(carried.iter().all(|(_, v)| v.len() <= carriers::CHUNK + 16), "case {i}: a carrier past its chunk");
        assert_eq!(carriers::decode(&carried).as_ref(), Ok(&pairs), "case {i}: carried otherwise");
        // A carrier changed by a byte, lost, or given twice, is refused or
        // carries other variables, never the same ones by chance.
        if !carried.is_empty() {
            let mut changed = carried.clone();
            let k = rng.below(changed.len());
            let mut v = changed[k].1.as_bytes().to_vec();
            if !v.is_empty() {
                let at = rng.below(v.len());
                v[at] = v[at].wrapping_add(1 + rng.below(250) as u8);
                changed[k].1 = OsString::from_vec(v);
                assert_ne!(carriers::decode(&changed).as_ref(), Ok(&pairs), "case {i}: a changed carrier read the same");
            }
            let mut twice = carried.clone();
            twice.push(carried[0].clone());
            assert!(carriers::decode(&twice).is_err(), "case {i}");
            if carried.len() > 1 {
                let mut lost = carried.clone();
                lost.remove(rng.below(lost.len()));
                assert!(carriers::decode(&lost).is_err(), "case {i}");
            }
        }
    });
}
