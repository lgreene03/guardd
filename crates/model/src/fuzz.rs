//! A fuzzer for the parsers' tests, with nothing beyond the standard
//! library: a seeded xorshift generator, mutators that know bytes, text
//! lines and JSON, and a runner that holds every case to a time bound and,
//! where the test binary counts its allocations, to a bound on what it
//! holds, naming the seed, the case and the input of any failure.
//!
//! Each crate includes this one file in its tests (`#[path]`), so no crate
//! of its own is needed and `Cargo.lock` does not change. A test binary
//! that wants allocations counted names [`counting::Counting`] its global
//! allocator once.
//!
//! The environment sets a long run: `GUARD_FUZZ_ITERS` cases per seed,
//! `GUARD_FUZZ_SEEDS` seeds from `GUARD_FUZZ_SEED`, within
//! `GUARD_FUZZ_SECS` seconds a target; `GUARD_FUZZ_SAVE`, a folder, keeps
//! each case's input there before it runs, so that a crash the runner
//! cannot catch, such as a stack overflow, leaves its input behind. A
//! target that the time budget ends before its cases are done prints
//! `fuzz: budget reached after N cases` and still passes, unless it is made
//! with `Target::finish` and the caller did not set `GUARD_FUZZ_SECS`.

#![allow(dead_code)]

use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Xorshift64*, its state never zero.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        // SplitMix64 spreads a small seed over every bit.
        let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Rng((z ^ (z >> 31)) | 1)
    }

    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// Below `n`, or 0 when `n` is 0.
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }

    pub fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }

    pub fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }

    pub fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len())]
    }
}

/// Bytes a parser's grammar gives meaning to.
const INTERESTING: &[u8] = b"\0\x01\x1b\x7f\x80\xff\"\\{}[],:\n\r\t =/%.-+eE0@#?";

/// Byte sequences that are not UTF-8: a stray continuation, an overlong
/// form, a cut sequence, a surrogate, a code point past U+10FFFF.
const NOT_UTF8: &[&[u8]] = &[b"\xff", b"\xfe", b"\x80", b"\xc0\x80", b"\xc3", b"\xe2\x82", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\xf0\x9f\x98", b"\xf8\x88\x80\x80\x80"];

const HUGE: &[&[u8]] = &[
    b"18446744073709551615",
    b"18446744073709551616",
    b"340282366920938463463374607431768211456",
    b"9223372036854775807",
    b"9223372036854775808",
    b"4294967295",
    b"4294967296",
    b"2147483648",
    b"65536",
    b"1e400",
    b"1.7976931348623157e309",
    b"1E+2",
    b"0.5",
    b"1e-400",
    b"00",
    b"0x10",
    b"253402300799",
    b"253402300800",
    b"99999999999999999999999999999999999999999999",
];

const NEGATIVE: &[&[u8]] = &[b"-1", b"-0", b"-2147483649", b"-9223372036854775808", b"-9223372036854775809", b"-18446744073709551616", b"-1e400", b"-"];

const JSON_TOKENS: &[&[u8]] = &[
    b"null",
    b"true",
    b"false",
    b"{}",
    b"[]",
    b"\"\"",
    b"0",
    b",",
    b":",
    b"[null]",
    b"{\"\":0}",
    b"\"\\u0000\"",
    b"\"\\ud800\"",
    b"\"\\udc00\\ud800\"",
    b"\"\\u202e\"",
    b"\"\\u0085\"",
    b"\"\\u001b[2J\"",
    b"\"\\n\"",
    b"\"\\\\\"",
    b"\"\\/\"",
    b"\"\\uFFFF\"",
];

/// What a string's contents may be made: empty, long, escaped, a control or
/// forging character, raw or escaped.
const STRING_CONTENTS: &[&[u8]] = &[
    b"",
    b"\\u0000",
    b"\\u001b[31m",
    b"\\n",
    b"x\\ny",
    b"\\r",
    b"\\t",
    b"\\\\",
    b"\\\"",
    b"\\ud800",
    b"\\udfff\\ud800",
    b"\\u202e",
    b"\xe2\x80\xae",
    b"\xe2\x80\x8b",
    b"\xc2\x85",
    b"\xf3\xa0\x80\x81",
    b"\xc3\xa9",
    b"%00",
    b"%0a",
    b"%",
    b"%zz",
    b"\x01",
    b"..",
    b"/",
    b"a:b",
    b" ",
];

/// One to four changes to `input`, drawn from every kind this module knows,
/// another entry of `corpus` spliced in, or a token of `dict` put in.
pub fn mutate(rng: &mut Rng, input: &[u8], corpus: &[Vec<u8>], dict: &[Vec<u8>]) -> Vec<u8> {
    let mut b = input.to_vec();
    for _ in 0..1 + rng.below(4) {
        change(rng, &mut b, corpus, dict);
    }
    b.truncate(MAX_INPUT);
    b
}

/// The longest input made, so that a case's own size stays bounded.
pub const MAX_INPUT: usize = 2 << 20;

fn change(rng: &mut Rng, b: &mut Vec<u8>, corpus: &[Vec<u8>], dict: &[Vec<u8>]) {
    let at = rng.below(b.len() + 1);
    match rng.below(20) {
        0 if !b.is_empty() => {
            let i = rng.below(b.len());
            b[i] ^= 1 << rng.below(8);
        }
        1 if !b.is_empty() => {
            let i = rng.below(b.len());
            b[i] = *rng.pick(INTERESTING);
        }
        2 => {
            let n = 1 + rng.below(8);
            let bytes: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
            b.splice(at..at, bytes);
        }
        3 if at < b.len() => {
            let end = (at + 1 + rng.below(16)).min(b.len());
            b.drain(at..end);
        }
        4 => b.truncate(at),
        5 if at < b.len() => {
            let end = (at + 1 + rng.below(32)).min(b.len());
            let copy = b[at..end].to_vec();
            for _ in 0..1 + rng.below(3) {
                b.splice(at..at, copy.iter().copied());
            }
        }
        6 if !corpus.is_empty() => {
            let o = rng.pick(corpus);
            let from = rng.below(o.len() + 1);
            b.truncate(at);
            b.extend_from_slice(&o[from..]);
        }
        7 => {
            let n = if rng.chance(32) { *rng.pick(&[16 * 1024, 16 * 1024 + 1, 65536, 1 << 20]) } else { *rng.pick(&[17, 64, 255, 256, 257, 1023, 1024, 1025, 4096]) };
            let c = *rng.pick(b"a0\\\" \xff{[%\n");
            b.splice(at..at, std::iter::repeat_n(c, n));
        }
        8 => nest(rng, b, at),
        9 => b.insert(at, 0),
        10 => {
            let s = rng.pick(NOT_UTF8);
            b.splice(at..at, s.iter().copied());
        }
        11 => number(rng, b, at, HUGE),
        12 => number(rng, b, at, NEGATIVE),
        13 => {
            let t: &[u8] = if !dict.is_empty() && rng.chance(2) { rng.pick(dict) } else { rng.pick(JSON_TOKENS) };
            let end = if rng.chance(2) { at } else { (at + rng.below(8)).min(b.len()) };
            b.splice(at..end, t.iter().copied());
        }
        14 => field(rng, b, at, true),
        15 => field(rng, b, at, false),
        16 => string(rng, b, at),
        17 if !b.is_empty() => {
            let i = rng.below(b.len());
            b[i] = if b[i].is_ascii_lowercase() { b[i].to_ascii_uppercase() } else { b[i].to_ascii_lowercase() };
        }
        18 if !b.is_empty() => {
            // Two ranges swapped.
            let (x, y) = (rng.below(b.len()), rng.below(b.len()));
            let (x, y) = (x.min(y), x.max(y));
            let n = (1 + rng.below(16)).min(y - x).min(b.len() - y);
            if n > 0 {
                let (left, right) = b.split_at_mut(y);
                left[x..x + n].swap_with_slice(&mut right[..n]);
            }
        }
        _ => {
            if let Some(x) = b.get_mut(at) {
                *x = rng.byte();
            }
        }
    }
}

/// Deep nesting: openers put in at `at`, and closers after them, or not.
fn nest(rng: &mut Rng, b: &mut Vec<u8>, at: usize) {
    let n = if rng.chance(32) { *rng.pick(&[10_000, 100_000]) } else { *rng.pick(&[2, 64, 127, 128, 129, 200, 1000]) };
    let (open, close): (&[u8], &[u8]) = *rng.pick(&[(&b"["[..], &b"]"[..]), (b"{\"a\":", b"}"), (b"[{\"\":", b"}]"), (b"{\"op\":", b"}")]);
    let opens: Vec<u8> = open.iter().copied().cycle().take(open.len() * n).collect();
    b.splice(at..at, opens.iter().copied());
    if rng.chance(2) {
        let after = at + opens.len() + rng.below(b.len() - at - opens.len() + 1);
        let closes: Vec<u8> = close.iter().copied().cycle().take(close.len() * n).collect();
        b.splice(after..after, closes);
    }
}

/// The number at or after `at`, or a new one there, replaced by one of `with`.
fn number(rng: &mut Rng, b: &mut Vec<u8>, at: usize, with: &[&[u8]]) {
    let s = rng.pick(with);
    let Some(start) = (at..b.len()).find(|&i| b[i].is_ascii_digit()) else {
        b.splice(at..at, s.iter().copied());
        return;
    };
    let start = if start > 0 && b[start - 1] == b'-' { start - 1 } else { start };
    let mut end = start + 1;
    while end < b.len() && (b[end].is_ascii_digit() || b".eE+-".contains(&b[end])) {
        end += 1;
    }
    b.splice(start..end, s.iter().copied());
}

/// A field, the bytes from one comma to the next, repeated or taken out,
/// the shape of a key given twice or left out.
fn field(rng: &mut Rng, b: &mut Vec<u8>, at: usize, repeat: bool) {
    let Some(start) = (at..b.len()).find(|&i| b[i] == b',') else {
        return;
    };
    let end = (start + 1..b.len()).find(|&i| matches!(b[i], b',' | b'}' | b']' | b'\n')).unwrap_or(b.len());
    if repeat {
        let copy = b[start..end].to_vec();
        for _ in 0..1 + rng.below(3) {
            b.splice(end..end, copy.iter().copied());
        }
    } else {
        b.drain(start..end);
    }
}

/// The contents of the string at or after `at` replaced.
fn string(rng: &mut Rng, b: &mut Vec<u8>, at: usize) {
    let Some(open) = (at..b.len()).find(|&i| b[i] == b'"') else {
        return;
    };
    let mut close = open + 1;
    while close < b.len() && b[close] != b'"' {
        close += if b[close] == b'\\' { 2 } else { 1 };
    }
    let close = close.min(b.len());
    let with: Vec<u8> = match rng.below(4) {
        0 => std::iter::repeat_n(b'a', if rng.chance(32) { 65536 } else { *rng.pick(&[64, 255, 256, 257, 1024, 4097]) }).collect(),
        _ => {
            let parts = 1 + rng.below(3);
            (0..parts).flat_map(|_| rng.pick(STRING_CONTENTS).iter().copied()).collect()
        }
    };
    b.splice(open + 1..close, with);
}

/// The words and strings of `corpus`, as a dictionary for [`mutate`].
pub fn tokens(corpus: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for entry in corpus {
        for word in entry.split(|b| b" \t\r\n,:{}[]=&?/;".contains(b)) {
            if (1..=64).contains(&word.len()) && !out.iter().any(|w| w == word) {
                out.push(word.to_vec());
            }
        }
        let mut i = 0;
        while let Some(open) = (i..entry.len()).find(|&j| entry[j] == b'"') {
            let Some(close) = (open + 1..entry.len()).find(|&j| entry[j] == b'"') else { break };
            let s = &entry[open..=close];
            if s.len() <= 66 && !out.iter().any(|w| w == s) {
                out.push(s.to_vec());
            }
            i = close + 1;
        }
        if out.len() >= 512 {
            break;
        }
    }
    out
}

/// How many bytes a case may hold at once: `per_byte` for each byte of its
/// input, and `base` besides.
#[derive(Clone, Copy, Debug)]
pub struct Held {
    pub per_byte: usize,
    pub base: usize,
}

/// One parser's campaign.
pub struct Target {
    pub name: String,
    pub corpus: Vec<Vec<u8>>,
    pub dict: Vec<Vec<u8>>,
    /// Cases a seed, unless `GUARD_FUZZ_ITERS` says.
    pub cases: usize,
    /// The longest one case may take.
    pub each: Duration,
    /// The most a case may hold, judged only where allocations are counted.
    pub held: Option<Held>,
    /// Whether the time budget running out before every case has run fails
    /// the test, unless the caller set `GUARD_FUZZ_SECS` to box the time.
    pub finish: bool,
    /// What the cases share, made on their own thread before the first of
    /// them, so that no case is charged for it.
    pub before: Option<fn()>,
}

/// The time a target gets unless `GUARD_FUZZ_SECS` says.
pub const BUDGET: Duration = Duration::from_secs(60);

impl Target {
    /// A campaign over `corpus`, its dictionary drawn from it: 2000 cases,
    /// each within 2 s, holding at most 64 bytes for each byte of input and
    /// 1 MiB besides.
    pub fn new(name: &str, corpus: Vec<Vec<u8>>) -> Target {
        assert!(!corpus.is_empty(), "{name}: a campaign needs a corpus");
        let dict = tokens(&corpus);
        Target { name: name.to_owned(), corpus, dict, cases: 2000, each: Duration::from_secs(2), held: Some(Held { per_byte: 64, base: 1 << 20 }), finish: false, before: None }
    }

    /// Fails the test if the budget ends the campaign before every case has
    /// run, so that a slow host shows as a failure and not as a lesser test.
    pub fn finish(mut self) -> Target {
        self.finish = true;
        self
    }

    pub fn before(mut self, f: fn()) -> Target {
        self.before = Some(f);
        self
    }

    pub fn cases(mut self, n: usize) -> Target {
        self.cases = n;
        self
    }

    pub fn dict(mut self, extra: &[&[u8]]) -> Target {
        self.dict.extend(extra.iter().map(|t| t.to_vec()));
        self
    }

    pub fn held(mut self, held: Option<Held>) -> Target {
        self.held = held;
        self
    }
}

/// What a campaign ran.
#[derive(Clone, Debug)]
pub struct Report {
    pub cases: usize,
    pub seeds: usize,
    pub slowest: Duration,
    pub most_held: usize,
    pub stopped_early: bool,
}

fn env_number(name: &str) -> Option<u64> {
    let v = std::env::var(name).ok()?;
    let v = v.trim();
    match v.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => v.parse().ok(),
    }
}

/// The input of case `case` under `seed`: made again exactly from the two.
pub fn input(target: &Target, seed: u64, case: usize) -> Vec<u8> {
    let mut rng = Rng::new(seed ^ (case as u64).wrapping_mul(0xd1b5_4a32_d192_ed03));
    let base = rng.pick(&target.corpus);
    match rng.below(64) {
        0 => Vec::new(),
        1 => (0..rng.below(64)).map(|_| rng.byte()).collect(),
        2 => base.clone(),
        _ => {
            let mut b = base.clone();
            for _ in 0..1 + rng.below(8) {
                change(&mut rng, &mut b, &target.corpus, &target.dict);
                b.truncate(MAX_INPUT);
            }
            b
        }
    }
}

/// `bytes` as a Rust byte string, at most `max` of them shown.
pub fn show(bytes: &[u8], max: usize) -> String {
    let mut s: String = bytes.iter().take(max).flat_map(|&b| std::ascii::escape_default(b)).map(char::from).collect();
    if bytes.len() > max {
        s += &format!("... ({} bytes in all)", bytes.len());
    }
    format!("b\"{s}\"")
}

enum Said {
    Ready,
    Done(usize, Duration, usize),
    Failed(usize, String),
}

/// What a panic said.
fn message(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<&str>().map(|s| (*s).to_owned()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_else(|| "a panic with no message".to_owned())
}

/// Fail the test with the case's seed, number and input, the input kept in
/// a file too.
fn fail(name: &str, current: &Mutex<(u64, usize, Vec<u8>)>, why: &str) -> ! {
    let (seed, case, bytes) = current.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    let kept = std::env::temp_dir().join(format!("guard-fuzz-{name}-{seed:#x}-{case}.bin"));
    let _ = std::fs::write(&kept, &bytes);
    panic!("fuzz {name}: seed {seed:#x}, case {case}: {why}\ninput ({} bytes, kept in {}): {}", bytes.len(), kept.display(), show(&bytes, 1024));
}

/// Run `check` on every case of `target`, on a thread of its own: a panic
/// in it, a case past `each`, or one holding past `held`, fails the test,
/// naming the seed, the case and the input.
///
/// A campaign the time budget ends before every case has run says so on
/// standard error, past what a test captures: `fuzz: budget reached after N
/// cases`. It still passes, unless its target must finish and the caller did
/// not set `GUARD_FUZZ_SECS` to box the time.
pub fn run(target: Target, check: impl Fn(&[u8]) + Send + Sync + 'static) -> Report {
    let (budget, boxed) = budget_of(env_number("GUARD_FUZZ_SECS"));
    run_within(target, budget, boxed, &mut std::io::stderr(), check)
}

/// The budget, and whether the caller boxed the time, given what
/// `GUARD_FUZZ_SECS` held.
pub fn budget_of(secs: Option<u64>) -> (Duration, bool) {
    match secs {
        Some(s) => (Duration::from_secs(s), true),
        None => (BUDGET, false),
    }
}

/// [`run`] with the budget given, `boxed` when the caller chose it, and the
/// stream that says the budget was reached.
pub fn run_within(target: Target, budget: Duration, boxed: bool, said: &mut dyn std::io::Write, check: impl Fn(&[u8]) + Send + Sync + 'static) -> Report {
    let cases = env_number("GUARD_FUZZ_ITERS").map_or(target.cases, |n| n as usize);
    let seeds = env_number("GUARD_FUZZ_SEEDS").map_or(1, |n| n.max(1) as usize);
    let first = env_number("GUARD_FUZZ_SEED").unwrap_or(0x67_7561_7264);
    let finish = target.finish;
    let save = std::env::var_os("GUARD_FUZZ_SAVE").map(PathBuf::from);
    if let Some(dir) = &save {
        let _ = std::fs::create_dir_all(dir);
    }
    let counted = counting::installed();
    let name = target.name.clone();
    let each = target.each;
    let held = target.held.filter(|_| counted);
    let current: Arc<Mutex<(u64, usize, Vec<u8>)>> = Arc::new(Mutex::new((first, 0, Vec::new())));
    let started = Instant::now();
    let (tx, rx) = mpsc::channel();
    let worker = {
        let current = Arc::clone(&current);
        let name = name.clone();
        std::thread::Builder::new()
            .name(format!("fuzz-{name}"))
            .spawn(move || {
                if let Some(f) = target.before {
                    f();
                }
                if tx.send(Said::Ready).is_err() {
                    return;
                }
                let started = Instant::now();
                for s in 0..seeds {
                    let seed = first.wrapping_add(s as u64);
                    for case in 0..cases {
                        if started.elapsed() > budget {
                            return;
                        }
                        let bytes = input(&target, seed, case);
                        if let Some(dir) = &save {
                            let _ = std::fs::write(dir.join(format!("{name}.current")), &bytes);
                        }
                        *current.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = (seed, case, bytes.clone());
                        let began = Instant::now();
                        let (outcome, peak) = counting::peak_during(|| panic::catch_unwind(AssertUnwindSafe(|| check(&bytes))));
                        let took = began.elapsed();
                        let said = match outcome {
                            Err(p) => Said::Failed(case, format!("panicked: {}", message(&*p))),
                            Ok(()) => match held {
                                Some(h) if peak > h.base + h.per_byte * bytes.len() => Said::Failed(case, format!("held {peak} bytes at once, over {} for {} bytes of input", h.base + h.per_byte * bytes.len(), bytes.len())),
                                _ => Said::Done(case, took, peak),
                            },
                        };
                        let failed = matches!(said, Said::Failed(..));
                        if tx.send(said).is_err() || failed {
                            return;
                        }
                    }
                }
            })
            .expect("a fuzz thread")
    };
    let mut report = Report { cases: 0, seeds, slowest: Duration::ZERO, most_held: 0, stopped_early: false };
    let mut ready = false;
    loop {
        match rx.recv_timeout(if ready { each } else { BUDGET }) {
            Ok(Said::Ready) => ready = true,
            Ok(Said::Done(_, took, peak)) => {
                report.cases += 1;
                report.slowest = report.slowest.max(took);
                report.most_held = report.most_held.max(peak);
            }
            Ok(Said::Failed(_, why)) => fail(&name, &current, &why),
            Err(mpsc::RecvTimeoutError::Timeout) if ready => fail(&name, &current, &format!("ran past {each:?}")),
            Err(mpsc::RecvTimeoutError::Timeout) => panic!("fuzz {name}: what the cases share was not made within {BUDGET:?}"),
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    if let Err(p) = worker.join() {
        panic::resume_unwind(p);
    }
    report.stopped_early = report.cases < cases * seeds;
    eprintln!(
        "fuzz {name}: {} cases, {seeds} seed(s) from {first:#x}, in {} ms, slowest {} us, most held {}{}",
        report.cases,
        started.elapsed().as_millis(),
        report.slowest.as_micros(),
        if counted { format!("{} bytes", report.most_held) } else { "not counted".to_owned() },
        if report.stopped_early { ", stopped at the time budget" } else { "" }
    );
    if report.stopped_early {
        let planned = cases * seeds;
        let _ = writeln!(said, "fuzz: budget reached after {} cases ({name}, {planned} planned, budget {} s)", report.cases, budget.as_secs());
        assert!(
            !finish || boxed,
            "fuzz {name}: the {} s budget ended the campaign after {} of {planned} cases; a host this slow fails the test and does not weaken it",
            budget.as_secs(),
            report.cases
        );
    }
    report
}

/// `serve` run on one end of a Unix socket pair whose other end sends
/// `bytes` and then shuts its sending half: what it gave, and every byte the
/// other end was sent until `serve`'s end closed. The input and the shut are
/// queued before `serve` starts wherever the pair can hold them, since on
/// macOS a shut that comes while the reading end is blocked in a read is at
/// times not seen until that read's own time limit. The other end is one
/// descriptor, never a duplicate: on macOS one closed while a program such as
/// `lsof` looks at it leaves the socket's other descriptors reading as bad.
pub fn over_a_pair<T>(bytes: &[u8], serve: impl FnOnce(std::os::unix::net::UnixStream) -> T) -> (T, Vec<u8>) {
    use std::io::{Read, Write};
    let (client, server) = std::os::unix::net::UnixStream::pair().expect("a socket pair");
    let room = bytes.len().saturating_add(4096);
    raise_buffers(&client, &server, room);
    client.set_nonblocking(true).expect("a socket's mode");
    let mut sent = 0;
    while sent < bytes.len() {
        match (&client).write(&bytes[sent..]) {
            Ok(n) => sent += n,
            Err(_) => break,
        }
    }
    client.set_nonblocking(false).expect("a socket's mode");
    let rest = bytes[sent..].to_vec();
    let client = std::sync::Arc::new(client);
    let sender = std::sync::Arc::clone(&client);
    let writer = std::thread::spawn(move || {
        let _ = (&*sender).write_all(&rest);
        let _ = sender.shutdown(std::net::Shutdown::Write);
    });
    if sent == bytes.len() {
        let _ = writer.join();
    }
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        // Cut off by a server that closed with input unread, which is its to
        // do; any other error is the harness's, and would pass for a server
        // that gave less.
        if let Err(e) = (&*client).read_to_end(&mut out) {
            assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset, "reading what the server sent: {e}");
        }
        out
    });
    let got = serve(server);
    let out = reader.join().expect("the reader");
    (got, out)
}

/// Both ends' buffers raised to hold `room` bytes unread, where the system
/// allows it.
fn raise_buffers(client: &std::os::unix::net::UnixStream, server: &std::os::unix::net::UnixStream, room: usize) {
    use std::os::fd::AsRawFd;
    #[cfg(target_os = "macos")]
    const OPTIONS: (i32, i32, i32) = (0xffff, 0x1001, 0x1002);
    #[cfg(target_os = "linux")]
    const OPTIONS: (i32, i32, i32) = (1, 7, 8);
    unsafe extern "C" {
        fn setsockopt(fd: i32, level: i32, name: i32, value: *const std::ffi::c_void, len: u32) -> i32;
    }
    let (level, send, receive) = OPTIONS;
    let Ok(room) = i32::try_from(room.min(4 << 20)) else { return };
    for (fd, name) in [(client.as_raw_fd(), send), (server.as_raw_fd(), receive)] {
        // SAFETY: a live socket of this process and an int option, read for
        // the length of the call; a refusal leaves the buffer as it was.
        unsafe { setsockopt(fd, level, name, (&raw const room).cast(), 4) };
    }
}

/// Counting what one thread holds, for a bound on a case's allocations.
pub mod counting {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// The system's allocator, counting the bytes the measured thread holds.
    pub struct Counting;

    static USED: AtomicBool = AtomicBool::new(false);

    thread_local! {
        static ON: Cell<bool> = const { Cell::new(false) };
        static NOW: Cell<isize> = const { Cell::new(0) };
        static PEAK: Cell<isize> = const { Cell::new(0) };
    }

    fn add(n: isize) {
        let _ = ON.try_with(|on| {
            if on.get() {
                let now = NOW.with(|c| {
                    c.set(c.get() + n);
                    c.get()
                });
                PEAK.with(|p| p.set(p.get().max(now)));
            }
        });
    }

    // SAFETY: the system allocator's own calls, each counted.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            USED.store(true, Ordering::Relaxed);
            // SAFETY: as the caller's.
            let p = unsafe { System.alloc(l) };
            if !p.is_null() {
                add(l.size() as isize);
            }
            p
        }

        unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
            USED.store(true, Ordering::Relaxed);
            // SAFETY: as the caller's.
            let p = unsafe { System.alloc_zeroed(l) };
            if !p.is_null() {
                add(l.size() as isize);
            }
            p
        }

        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            // SAFETY: as the caller's.
            unsafe { System.dealloc(p, l) };
            add(-(l.size() as isize));
        }

        unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
            // SAFETY: as the caller's.
            let q = unsafe { System.realloc(p, l, new) };
            if !q.is_null() {
                add(new as isize - l.size() as isize);
            }
            q
        }
    }

    /// Whether this binary's allocator is [`Counting`].
    pub fn installed() -> bool {
        drop(std::hint::black_box(Box::new(0u8)));
        USED.load(Ordering::Relaxed)
    }

    /// What `f` gave, and the most bytes this thread held at once while it
    /// ran, above what it held when it began; 0 where nothing is counted.
    pub fn peak_during<T>(f: impl FnOnce() -> T) -> (T, usize) {
        NOW.with(|c| c.set(0));
        PEAK.with(|c| c.set(0));
        ON.with(|c| c.set(true));
        let out = f();
        ON.with(|c| c.set(false));
        (out, usize::try_from(PEAK.with(Cell::get)).unwrap_or(0))
    }
}
