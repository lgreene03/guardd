//! Hostile input and bounds: each input a hostile process or a hostile Windows
//! could make is read in bounded time and bounded memory.
//!
//! Every time is for the call or the pass that reads the input, and is held to
//! 200 ms in a release build; a debug build is held to forty times that. Every
//! memory figure is the most the thread holds at once above what it held when
//! the call began, counted by this file's allocator. Floods are of a million
//! events in a release build and a fiftieth of that in a debug build, which is
//! slow by itself; `cargo test --release` runs the full figures.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::time::{Duration, Instant};

use common::*;
use windows_client::config::Config;
use windows_client::observer::Observer;
use windows_client::os::{Connection, Event, FileOp, FileTouch, HandleOpen, ImageFacts, Integrity, LogonId, PipeTouch, ProcId, ProcRow, RegOp, RegTouch, Reported, ServiceChange, ServiceKind, Start};
use windows_client::records::MemoryLog;
use windows_client::sessions::{MAX_PROCESSES, MAX_SESSIONS};

/// The system's allocator, counting the bytes the measured thread holds.
struct Counting;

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
        // SAFETY: as the caller's.
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            add(l.size() as isize);
        }
        p
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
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

#[global_allocator]
static COUNTING: Counting = Counting;

/// What `f` gave, how long it took and the most bytes it held at once.
fn measure<T>(f: impl FnOnce() -> T) -> (T, Duration, usize) {
    NOW.with(|c| c.set(0));
    PEAK.with(|c| c.set(0));
    ON.with(|c| c.set(true));
    let t = Instant::now();
    let out = f();
    let took = t.elapsed();
    ON.with(|c| c.set(false));
    (out, took, usize::try_from(PEAK.with(Cell::get)).unwrap_or(0))
}

const RELEASE: bool = !cfg!(debug_assertions);
const KIB: usize = 1 << 10;
const MIB: usize = 1 << 20;

/// The time a call or a pass may take.
fn limit() -> Duration {
    Duration::from_millis(if RELEASE { 200 } else { 8_000 })
}

/// The events a pass reads in these floods. A pass is the unit the 200 ms is held to. An
/// event of a session costs from a few to some forty microseconds in a release build, one
/// that judges a file the most, and a loaded host several times that, so a caller that
/// wants a pass under 200 ms gives it no more than this.
const PASS: usize = 128;

/// A flood's size: the full figure in a release build, a fiftieth in a debug build.
fn flood(full: usize) -> usize {
    if RELEASE { full } else { full / 50 }
}

fn say(what: &str, took: Duration, peak: usize) {
    eprintln!("hostile: {what}: {took:?}, peak {} KiB", peak / KIB);
}

fn within(what: &str, took: Duration, peak: usize, most: usize) {
    say(what, took, peak);
    assert!(took < limit(), "{what}: {took:?}");
    assert!(peak <= most, "{what}: {} KiB held, over {} KiB", peak / KIB, most / KIB);
}

fn agent_rig() -> (Rig, ProcId) {
    let mut o = observer(fake(), false);
    let a = agent_session(&mut o);
    (o, a)
}

fn start_by(creator: ProcId, image: &str, line: String) -> Event {
    Event::Start(Start { id: id(40_000), creator, named_parent: Some(creator), image: image.into(), command_line: line, read_whole: true, integrity: Some(Integrity::Medium), logon: Some(LogonId(7)) })
}

/// A command line of a mebibyte, or of a million words, however it is made, is read
/// in time and memory, and cut and read as the worst.
#[test]
fn a_command_line_of_a_mebibyte_or_a_million_words_is_cut_and_read_as_the_worst() {
    let lines: Vec<(&str, String)> = vec![
        ("a mebibyte of one word", format!("certutil.exe -urlcache {}", "a".repeat(MIB))),
        ("a million words", format!("certutil.exe -urlcache {}", "a ".repeat(1_000_000))),
        ("a million quoted words", format!("certutil.exe -urlcache {}", "\"a\" ".repeat(MIB / 4))),
        ("a mebibyte of unclosed quotes", format!("certutil.exe -urlcache {}", "\"".repeat(MIB))),
        ("backslash runs before quotes", format!("certutil.exe -urlcache {}", "\\\"".repeat(MIB / 2))),
        ("carets and percents", format!("certutil.exe -urlcache {}", "^%".repeat(MIB / 2))),
        ("null bytes", format!("certutil.exe -urlcache {}", "\0".repeat(MIB))),
        ("wide characters", format!("certutil.exe -urlcache {}", "\u{20ac}".repeat(MIB / 3))),
    ];
    for (what, line) in lines {
        let mut o = observer(fake(), false);
        let root = install_session(&mut o);
        o.os_mut().push(start_by(root, r"C:\Windows\System32\certutil.exe", line)).expect("fits");
        let before = o.log().records().len();
        let (_, took, peak) = measure(|| while !o.pump(8).drained {});
        let rs = o.log().records()[before..].to_vec();
        within(what, took, peak, 8 * MIB);
        assert_eq!(rs.len(), 1, "{what}");
        assert!(rs[0].args.iter().any(|a| a == "detail=unread"), "{what}: {:?}", rs[0].args);
        assert_eq!(rs[0].would, model::Verdict::Deny, "{what}: a script is refused a line that was cut");
    }
}

/// A name of a hundred thousand parts, of a mebibyte, or of exactly the longest a name
/// can be, is read in time and memory, and the one too long is judged as the strictest.
#[test]
fn a_path_a_hundred_thousand_deep_and_a_name_of_the_longest_length_are_read_in_bounds() {
    let names: Vec<(&str, String, bool)> = vec![
        ("a hundred thousand parts", format!("C:\\{}", "a\\".repeat(100_000)), true),
        ("forty-nine thousand parts", format!("C:\\{}", "a\\".repeat(49_000)), false),
        ("a name of 32,767 characters", format!("C:\\x\\{}", "a".repeat(32_767 - 5)), false),
        ("a mebibyte", format!("C:\\x\\{}", "a".repeat(MIB)), true),
        ("a mebibyte of dots", format!("C:\\{}", ".\\".repeat(MIB / 2)), true),
        ("a thousand short names", format!("C:\\Users\\dev\\{}", "PROGRA~1\\".repeat(1_000)), false),
        ("a mebibyte of streams", format!("C:\\x{}", ":a".repeat(MIB / 2)), true),
    ];
    for (what, name, strict) in names {
        let (mut o, a) = agent_rig();
        let e = Event::File(FileTouch { actor: a, op: FileOp::Write, names: vec![name], to: Vec::new(), result: Reported::Done });
        o.os_mut().push(e).expect("fits");
        let before = o.log().records().len();
        let (_, took, peak) = measure(|| while !o.pump(8).drained {});
        within(what, took, peak, 16 * MIB);
        let told = o.log().records().len() - before;
        if strict {
            assert_eq!(told, 1, "{what}: a name too long is judged as the strictest");
        }
    }
}

/// A registry key or pipe name of a mebibyte, and a value name of one, is read in
/// time and memory; a key too long to be one is refused a write.
#[test]
fn a_registry_key_and_a_pipe_name_of_a_mebibyte_are_read_in_bounds() {
    let (mut o, a) = agent_rig();
    let key = format!(r"HKCU\Software\Vendor\{}", "k".repeat(MIB));
    let events = vec![
        ("a registry key of a mebibyte", Event::Registry(RegTouch { actor: a, op: RegOp::Set, key: key.clone(), value: Some("x".into()), link: false, result: Reported::Done })),
        ("a value name of a mebibyte", Event::Registry(RegTouch { actor: a, op: RegOp::Set, key: r"HKCU\Software\Vendor".into(), value: Some("v".repeat(MIB)), link: false, result: Reported::Done })),
        ("a key renamed to a mebibyte", Event::Registry(RegTouch { actor: a, op: RegOp::RenameKey("n".repeat(MIB)), key: r"HKCU\Software\Vendor".into(), value: None, link: false, result: Reported::Done })),
        ("a pipe name of a mebibyte", Event::Pipe(PipeTouch { actor: a, name: format!(r"\\.\pipe\{}", "p".repeat(MIB)), result: Reported::Done })),
        ("a service name of a mebibyte", Event::Service(ServiceChange { actor: a, kind: ServiceKind::Service, name: "s".repeat(MIB), image: "i".repeat(MIB) })),
        ("a destination of a mebibyte", Event::Connect(Connection { actor: a, dest: "d".repeat(MIB), port: 3389, tcp: true })),
    ];
    for (what, e) in events {
        o.os_mut().push(e).expect("fits");
        let before = o.log().records().len();
        let (_, took, peak) = measure(|| while !o.pump(8).drained {});
        within(what, took, peak, 8 * MIB);
        let made = o.log().records().len() - before;
        if !what.starts_with("a pipe") {
            assert_eq!(made, 1, "{what}: judged as the strictest reading");
        }
        for r in &o.log().records()[before..] {
            assert!(r.validate().is_ok(), "{what}");
            let text = format!("{r:?}");
            assert!(text.len() < 64 * KIB, "{what}: a record of {} bytes", text.len());
        }
    }
}

/// What a session's process table holds at its fullest is bounded, and what is
/// started past it is counted, not tracked, with the observer blind.
#[test]
fn a_fork_flood_is_bounded_in_what_it_tracks_and_says_it_is_blind() {
    let n = flood(1_000_000);
    let (mut o, root) = agent_rig();
    o.os_mut().feed((0..n as u32).map(move |i| {
        Event::Start(Start {
            id: ProcId { pid: 100_000 + i, start: 1 + u64::from(i) },
            creator: root,
            named_parent: Some(root),
            image: r"C:\x\a.exe".into(),
            command_line: "a".into(),
            read_whole: true,
            integrity: Some(Integrity::Medium),
            logon: Some(LogonId(7)),
        })
    }));
    let mut slowest = Duration::ZERO;
    let mut passes = 0usize;
    let (_, total, peak) = measure(|| loop {
        let t = Instant::now();
        let p = o.pump(PASS);
        let took = t.elapsed();
        passes += 1;
        if took > Duration::from_millis(15) {
            eprintln!("hostile: pass {passes} of the fork flood took {took:?}");
        }
        slowest = slowest.max(took);
        if p.drained {
            break;
        }
    });
    eprintln!("hostile: a fork flood of {n}: {total:?} in all, the slowest pass of {PASS} {slowest:?}, {:.2} us a start", total.as_secs_f64() * 1e6 / n as f64);
    say("a fork flood, memory", total, peak);
    assert!(slowest < limit(), "a pass of {PASS} starts took {slowest:?}");
    let tracked = o.sessions().tracked();
    assert!(tracked <= MAX_PROCESSES + 8, "{tracked} tracked");
    assert!(o.sessions().processes() <= MAX_PROCESSES);
    // Bytes held for each process the tracker and the tables hold, at their fullest.
    let each = peak / MAX_PROCESSES.min(n);
    eprintln!("hostile: held for each process tracked: {each} bytes; at {MAX_PROCESSES} processes, {} MiB", each * MAX_PROCESSES / MIB);
    assert!(peak <= 40 * MIB, "{} MiB held", peak / MIB);
    let s = o.standing();
    assert!(s.blind && s.overflowed > 0 || n <= MAX_PROCESSES, "{s:?}");
    assert_eq!(s.tells + s.ends, 1, "one session");
}

/// How much lineage's tracker and the tables hold for each process, below the cap,
/// which is what a fork flood costs for each process it makes.
#[test]
fn lineage_holds_a_few_hundred_bytes_for_each_process_of_a_fork_flood() {
    let n = 20_000u32;
    let (mut o, root) = agent_rig();
    let before = o.sessions().tracked();
    for i in 0..n {
        o.os_mut().push(start_from(100_000 + i, root, r"C:\x\a.exe", "a")).expect("fits");
    }
    let (_, took, peak) = measure(|| while !o.pump(PASS).drained {});
    let grown = o.sessions().tracked() - before;
    assert_eq!(grown, n as usize, "every process is tracked below the cap");
    let each = peak / n as usize;
    eprintln!("hostile: lineage growth under a fork flood: {n} processes in a session, {} KiB held, {each} bytes each, {took:?}", peak / KIB);
    assert!(each < 1_024, "{each} bytes a process");
}

/// A million events from one session are read in passes that each take bounded
/// time, with the records bounded by the log's room and the rest counted.
#[test]
fn a_million_events_from_one_session_are_read_in_bounded_passes() {
    let n = flood(1_000_000);
    let mut os = fake();
    os.feed((0..n as u32).map(|i| {
        let name = match i % 4 {
            0 => r"C:\Users\dev\.aws\credentials",
            1 => r"C:\Users\dev\proj\main.rs",
            2 => r"C:\Users\dev\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a.lnk",
            _ => r"C:\Users\dev\.ssh\id_ed25519",
        };
        Event::File(FileTouch { actor: id(200), op: if i % 2 == 0 { FileOp::Write } else { FileOp::Open }, names: vec![name.into()], to: Vec::new(), result: Reported::Done })
    }));
    let mut o = Observer::new(os, MemoryLog::with_cap(10_000), Config::default());
    o.start().expect("starts");
    o.os_mut().push(start_from(200, SHELL, CLAUDE, "claude")).expect("fits");
    while !o.pump(8).drained && o.sessions().tag_of(id(200)).is_none() {}
    assert!(o.claim_of(id(200)).is_some());
    let mut slowest = Duration::ZERO;
    let (_, total, peak) = measure(|| loop {
        let t = Instant::now();
        let p = o.pump(PASS);
        slowest = slowest.max(t.elapsed());
        if p.drained {
            break;
        }
    });
    eprintln!("hostile: {n} events from one session: {total:?} in all, the slowest pass of {PASS} {slowest:?}, {:.2} us an event", total.as_secs_f64() * 1e6 / n as f64);
    say("a million events from one session, memory", total, peak);
    assert!(slowest < limit(), "{slowest:?}");
    assert!(peak <= 48 * MIB, "{} MiB held", peak / MIB);
    let s = o.standing();
    assert_eq!(o.log().records().len(), 10_000);
    assert!(s.told > 10_000 && s.records_lost == s.told - 10_000, "{s:?}");
}

/// A hundred thousand sessions give facts to the most the tripwire holds and
/// the rest are counted; a tool is told of for the most the table of told holds,
/// and the standing is read in time.
#[test]
fn a_hundred_thousand_sessions_are_bounded_in_what_is_kept_and_what_is_told() {
    let n = flood(100_000);
    let mut os = fake();
    os.feed((0..n as u32).flat_map(|i| {
        let root = ProcId { pid: 100_000 + 2 * i, start: 1 + u64::from(i) };
        let child = ProcId { pid: 100_001 + 2 * i, start: 1 + u64::from(i) };
        let start = |id, creator, image: &str, line: &str| {
            Event::Start(Start { id, creator, named_parent: Some(creator), image: image.into(), command_line: line.into(), read_whole: true, integrity: Some(Integrity::Medium), logon: Some(LogonId(7)) })
        };
        [start(root, SHELL, CLAUDE, "claude"), start(child, root, r"C:\Windows\System32\mshta.exe", "mshta a.hta"), Event::Exit { id: child }, Event::Exit { id: root }]
    }));
    let mut o = Observer::new(os, MemoryLog::with_cap(1_000), Config::default());
    o.start().expect("starts");
    let mut slowest = Duration::ZERO;
    let (_, total, peak) = measure(|| loop {
        let t = Instant::now();
        let p = o.pump(PASS);
        slowest = slowest.max(t.elapsed());
        if p.drained {
            break;
        }
    });
    say("a hundred thousand sessions, each told of mshta once", total, peak);
    assert!(slowest < limit(), "{slowest:?}");
    assert!(peak <= 40 * MIB, "{} MiB held", peak / MIB);
    assert!(o.told_len() <= policy::win::tools::MAX_TOLD, "{}", o.told_len());
    assert!(o.told_len() > 0);
    let (s, took, peak) = measure(|| o.standing());
    within("the standing", took, peak, MIB);
    assert!(s.refuses + s.tells + s.ends <= MAX_SESSIONS as u64);
    // The sessions that stay open: the facts are given to no more than the tripwire holds.
    let mut open = observer(fake(), false);
    for i in 0..(MAX_SESSIONS as u32 + 100) {
        open.os_mut().push(start_from(100_000 + i, SHELL, CLAUDE, "claude")).expect("fits");
    }
    while !open.pump(PASS).drained {}
    let s = open.standing();
    assert_eq!(s.tells + s.ends + s.refuses, MAX_SESSIONS as u64);
    assert!(s.doubt >= 100, "{s:?}");
}

/// A hostile Windows that gives a table of a million processes, a machine with more
/// names than any has, and an image with a mebibyte of names, is read to a count
/// and in time, and what is left out is counted and says the observer is blind.
#[test]
fn a_hostile_windows_that_gives_huge_tables_is_read_to_a_count() {
    let rows = flood(1_000_000).max(MAX_PROCESSES + 5_000);
    let table: Vec<ProcRow> = (0..rows as u32)
        .map(|i| ProcRow { id: ProcId { pid: 1_000 + i, start: u64::from(i) + 1 }, ppid: if i == 0 { 4 } else { 1_000 }, image: r"C:\x\a.exe".into(), command_line: String::new(), read_whole: true, integrity: None, logon: None })
        .collect();
    let mut os = fake();
    os.set_table(table);
    let mut spec = windows_client::fake::MachineSpec::default();
    spec.facts.machine = (0..100_000).map(|n| format!("host{n}")).collect();
    spec.this.names = (0..100_000).map(|n| format!("host{n}")).collect();
    spec.distributions = (0..100_000).map(|n| format!(r"C:\d{n}")).collect();
    os.set_machine(spec);
    let mut o = Observer::new(os, MemoryLog::with_cap(10), Config::default());
    let (r, took, peak) = measure(|| o.start());
    assert!(r.is_ok());
    say(&format!("a table of {rows} processes and a machine of a hundred thousand names"), took, peak);
    assert!(took < limit() * 4, "{took:?}");
    assert!(peak <= 256 * MIB, "{} MiB held", peak / MIB);
    assert!(o.sessions().processes() <= MAX_PROCESSES);
    let s = o.standing();
    assert!(s.blind && s.overflowed >= (rows - MAX_PROCESSES) as u64, "{s:?}");
    // What a machine names itself by is read to a count: the names a hundred thousand, the first
    // are this machine's and the last are not.
    let mut os = fake();
    let mut spec = windows_client::fake::MachineSpec::default();
    spec.this.names = (0..100_000).map(|n| format!("host{n}")).collect();
    os.set_machine(spec);
    let mut m = observer(os, false);
    let agent = agent_session(&mut m);
    let to = |dest: &str| Event::Connect(Connection { actor: agent, dest: dest.into(), port: 3389, tcp: true });
    let rs = feed(&mut m, vec![to("host5"), to("host99999"), to(&format!("host{}", windows_client::observer::MAX_MACHINE_NAMES - 1)), to(&format!("host{}", windows_client::observer::MAX_MACHINE_NAMES))]);
    assert_eq!(rs.len(), 2, "the names past the count are not this machine's: {rs:?}");
    // An image whose names are a mebibyte long, for a program in a session.
    let (mut o, a) = agent_rig();
    let mut facts = ImageFacts::signed(&"s".repeat(MIB), &"n".repeat(MIB));
    facts.original_name = Some("n".repeat(MIB));
    o.os_mut().set_image(r"C:\x\big.exe", facts);
    let (_, took, peak) = {
        o.os_mut().push(start_from(40_000, a, r"C:\x\big.exe", "big")).expect("fits");
        measure(|| while !o.pump(8).drained {})
    };
    within("an image with names a mebibyte long", took, peak, 16 * MIB);
    assert!(o.claim_of(id(40_000)).is_some());
}

/// A handle with every right a caller can ask, and every kind of event on one process, take no
/// more than a plain event does.
#[test]
fn a_handle_with_every_right_is_read_in_bounds() {
    let (mut o, a) = agent_rig();
    o.os_mut().push(Event::Handle(HandleOpen { actor: a, target: id(101), thread: false, rights: u32::MAX, result: Reported::Done })).expect("fits");
    let (_, took, peak) = measure(|| while !o.pump(8).drained {});
    within("a handle with every right", took, peak, MIB);
}

/// Every cap is the figure the documents state, so that a change of one is a
/// change the documents and these bounds are changed with.
#[test]
fn the_caps_are_the_figures_the_documents_state() {
    use windows_client::{cover, judge, observer, records, sessions};
    assert_eq!(sessions::MAX_PROCESSES, 65_536);
    assert_eq!(sessions::MAX_PIDS, 131_072);
    assert_eq!(sessions::MAX_SESSIONS, policy::tripwire::SESSIONS);
    assert_eq!(policy::tripwire::SESSIONS, 4_096);
    assert_eq!(sessions::MAX_INSTALLERS, 1_024);
    assert_eq!(sessions::MAX_LOGONS, 4_096);
    assert_eq!(sessions::MAX_DEFERRED, 64);
    assert_eq!(sessions::DEFER_STARTS, 256);
    assert_eq!(sessions::MAX_COVERED, 64);
    assert_eq!(judge::MAX_NAMES, 64);
    assert_eq!(judge::MAX_DEST, 1_024);
    assert_eq!(cover::MAX_NAMES, 8);
    assert_eq!(records::MAX_TEXT, 4_096);
    assert_eq!(observer::MAX_MACHINE_NAMES, 1_024);
    assert_eq!(policy::win::tools::MAX_TOLD, 4_096);
    assert_eq!(policy::win::path::MAX_INPUT, 3 * 32_767 + 64);
    assert_eq!(policy::win::cmdline::MAX_CHARS, 32_766);
    assert_eq!(windows_client::text::cut(&"a".repeat(MIB)).len(), policy::win::path::MAX_INPUT + 4);
    assert_eq!((observer::MAX_DECOYS, observer::HOLD_PASS, observer::HOLD_PASSES), (64, 128, 8));
    assert_eq!(policy::tripwire::PASSES, 32);
}
