//! The record of signed-in hosts (`policy::hosts`) read from what a hostile
//! or damaged file can hold, and asked about by a flood: a line of 10 MB, a
//! million short lines, bytes that are all NUL or not UTF-8, lines at the
//! bound's edge, a flood of sign-ins. Each case is held to a time bound and
//! a bound on the memory it asks for beyond its own input, on a thread of
//! its own so that a loop fails the test rather than hanging it. A single
//! test makes the cases one at a time, so that nothing else allocates while
//! one is measured. No dependency beyond the standard library.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use model::AgentKind;
use policy::hosts::{Decision, Fingerprint, Hosts, MAX_INPUT, MAX_LINE, MAX_RECORDS, MAX_RECORDS_PER_ACCOUNT, Seen, Session, Signin};

/// The allocator, counting the bytes live and the most there have been.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            let now = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        unsafe { System.dealloc(p, layout) };
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, p: *mut u8, layout: Layout, new: usize) -> *mut u8 {
        let q = unsafe { System.realloc(p, layout, new) };
        if !q.is_null() {
            let now = if new >= layout.size() { LIVE.fetch_add(new - layout.size(), Ordering::Relaxed) + (new - layout.size()) } else { LIVE.fetch_sub(layout.size() - new, Ordering::Relaxed) - (layout.size() - new) };
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        q
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// Every case is to finish within this.
const TIME: Duration = Duration::from_secs(1);

/// The memory a case may ask for beyond what was live when it began.
const MEMORY: usize = 4 * 1024 * 1024;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

fn fingerprint(n: u64) -> Fingerprint {
    let mut d = [0u8; 32];
    d[..8].copy_from_slice(&n.to_le_bytes());
    Fingerprint::of_digest(&d)
}

fn record(n: u64) -> Seen {
    Seen { uid: 501, fingerprint: fingerprint(n), first_seen: 1_766_000_000, kind: AgentKind::ClaudeCode }
}

/// Runs `case` on a thread of its own: its time, and the most memory it had
/// live beyond the start, which are held to [`TIME`] and [`MEMORY`], and
/// what it returned.
fn bounded<T: Send + 'static>(name: &str, case: impl FnOnce() -> T + Send + 'static) -> (T, Duration, usize) {
    let (tx, rx) = mpsc::channel();
    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    std::thread::spawn(move || {
        let start = Instant::now();
        let out = case();
        let _ = tx.send((out, start.elapsed()));
    });
    let (out, took) = rx.recv_timeout(Duration::from_secs(30)).unwrap_or_else(|_| panic!("{name}: no end within 30 s"));
    let used = PEAK.load(Ordering::Relaxed).saturating_sub(base);
    eprintln!("{name}: {took:?}, {used} bytes beyond the input");
    assert!(took < TIME, "{name}: {took:?}");
    assert!(used < MEMORY, "{name}: {used} bytes");
    (out, took, used)
}

fn read(name: &str, input: Vec<u8>) -> Hosts {
    bounded(name, move || Hosts::from_text(&input)).0
}

#[test]
fn hostile_text_and_floods_are_bounded_in_time_and_memory() {
    const TEN_MB: usize = 10 * 1024 * 1024;
    let mut rng = Rng(99);

    // A line of 10 MB with no end, one of them with records after it, and
    // the same line made of every kind of byte.
    assert!(read("a line of 10 MB", vec![b'A'; TEN_MB]).is_empty());
    let mut after = vec![b'9'; TEN_MB];
    after.push(b'\n');
    after.extend(record(1).line().as_bytes());
    let h = read("a line of 10 MB, then a record", after);
    assert_eq!(h.records().collect::<Vec<_>>(), vec![&record(1)], "the record after the long line is read");
    let mut spaces = vec![b' '; TEN_MB];
    spaces.push(b'\n');
    spaces.extend(record(2).line().as_bytes());
    assert_eq!(read("10 MB of spaces, then a record", spaces).len(), 1);

    // A million short lines, blank and not, and a million fields.
    assert!(read("a million blank lines", vec![b'\n'; 1_000_000]).is_empty());
    assert!(read("a million short lines", b"1\n".repeat(1_000_000)).is_empty());
    assert!(read("a million lines of one field", b"501 \n".repeat(1_000_000)).is_empty());
    assert!(read("a million spaces", vec![b' '; 1_000_000]).is_empty());

    // NULs and bytes that are not UTF-8.
    assert!(read("10 MB of NUL", vec![0u8; TEN_MB]).is_empty());
    let noise: Vec<u8> = (0..TEN_MB).map(|_| rng.next() as u8).collect();
    assert!(read("10 MB of noise", noise).is_empty());
    let mut mixed = Vec::new();
    for i in 0..60_000u64 {
        mixed.extend_from_slice(b"\xff\xfe\0\0 \n");
        mixed.extend_from_slice(record(i).line().as_bytes());
    }
    let h = read("records after bytes that are not UTF-8", mixed);
    assert!(h.len() > 1_000 && h.len() <= MAX_RECORDS);

    // More records than the bound, and more bytes than the input bound,
    // with the newest read last.
    let many: String = (0..200_000u64).map(|i| record(i).line()).collect();
    assert!(many.len() > 10 * MAX_INPUT);
    let h = read("200,000 records", many.into_bytes());
    assert_eq!(h.len(), MAX_RECORDS_PER_ACCOUNT, "one account's records are bounded by its own share");
    assert!(h.knows(501, fingerprint(199_999)) && !h.knows(501, fingerprint(0)));

    // Lines at the edge of the bound, each skipped and the record after it
    // read; and a corrupt line between every two records.
    for n in [MAX_LINE - 1, MAX_LINE, MAX_LINE + 1] {
        let text = format!("{}\n{}", "x".repeat(n), record(3).line());
        assert_eq!(read("a line at the bound's edge", text.into_bytes()).records().collect::<Vec<_>>(), vec![&record(3)], "{n} bytes");
    }
    let mut between = String::new();
    for n in 0..5_000u64 {
        between.push_str(&record(n).line());
        between.push_str(&"y".repeat(MAX_LINE - 1));
        between.push('\n');
    }
    let h = read("a corrupt line between every two records", between.into_bytes());
    assert!(h.len() <= MAX_RECORDS && h.len() > 1_000);
    assert!(h.knows(501, fingerprint(4_999)));

    // A flood of sign-ins: one session, many sessions, one host again and
    // again, and nothing outside every session.
    let ((told, known), took, _) = bounded("10,000 sign-ins", || {
        let mut hosts = Hosts::default();
        let (mut told, mut known) = (0u32, 0u32);
        for i in 0..10_000u64 {
            let id = format!("{}.{}", i % 700, i % 13);
            let s = Signin { uid: Some(501), pid: 1, session: Some(Session { id: &id, kind: Some(AgentKind::Codex) }), fingerprint: Some(fingerprint(i % 3_000)), hint: Some("h\n(x)"), doubt: None };
            match hosts.decide(&s, i / 10) {
                Decision::Tell(t) if !t.known => told += 1,
                Decision::Tell(_) | Decision::Known => known += 1,
                Decision::Summary(_) | Decision::Over => {}
                Decision::Outside => unreachable!(),
            }
        }
        (told, known)
    });
    assert!(told > 0 && known > 0, "{took:?}");
    let (out, _, _) = bounded("10,000 sign-ins outside every session", || {
        let mut hosts = Hosts::default();
        (0..10_000u64).all(|i| hosts.decide(&Signin { uid: Some(501), pid: 1, session: None, fingerprint: Some(fingerprint(i)), hint: None, doubt: None }, i) == Decision::Outside) && hosts.is_empty()
    });
    assert!(out, "nothing recorded outside every session");
}
