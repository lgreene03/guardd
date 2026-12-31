//! The fuzz helper's own tests, run in this crate alone.

use std::time::Duration;

use crate::fuzz::{BUDGET, Held, MAX_INPUT, Rng, Target, budget_of, input, run, run_within, show};

fn target(name: &str) -> Target {
    Target::new(name, vec![br#"{"op":"name","socket":"/var/run/x"}"#.to_vec(), b"protocol=https\nhost=example.com\n".to_vec()])
}

#[test]
fn the_generator_is_the_same_from_the_same_seed() {
    let a: Vec<u64> = (0..8).scan(Rng::new(7), |r, _| Some(r.next())).collect();
    let b: Vec<u64> = (0..8).scan(Rng::new(7), |r, _| Some(r.next())).collect();
    let c: Vec<u64> = (0..8).scan(Rng::new(8), |r, _| Some(r.next())).collect();
    assert_eq!(a, b);
    assert_ne!(a, c);
    assert!(Rng::new(0).next() != 0);
}

#[test]
fn a_case_is_made_again_from_its_seed_and_number() {
    let t = target("again");
    for case in 0..200 {
        assert_eq!(input(&t, 3, case), input(&t, 3, case));
        assert!(input(&t, 3, case).len() <= MAX_INPUT);
    }
    assert!((0..50).any(|case| input(&t, 3, case) != input(&t, 4, case)));
}

#[test]
fn the_mutators_reach_every_shape_they_name() {
    let t = target("shapes");
    let made: Vec<Vec<u8>> = (0..2000).map(|case| input(&t, 1, case)).collect();
    let has = |f: &dyn Fn(&[u8]) -> bool| made.iter().any(|m| f(m));
    assert!(has(&|m| m.contains(&0)), "a NUL");
    assert!(has(&|m| std::str::from_utf8(m).is_err()), "not UTF-8");
    assert!(has(&|m| m.windows(20).any(|w| w == b"18446744073709551616")), "a huge number");
    assert!(has(&|m| m.windows(2).any(|w| w == b"-1")), "a negative number");
    assert!(has(&|m| m.windows(128).any(|w| w.iter().all(|&b| b == b'['))), "deep nesting");
    assert!(has(&|m| m.len() >= 65536), "a long string");
    assert!(has(&|m| m.windows(26).any(|w| w == br#"{"op":"name","socket":"/va"#) && m.windows(2).filter(|w| w == b"\",").count() > 1), "a field repeated");
    assert!(has(&|m| m.is_empty()), "nothing");
    assert!(has(&|m| m.len() < 10 && !m.is_empty()), "cut short");
}

#[test]
fn a_clean_campaign_counts_its_cases() {
    let r = run(target("clean").cases(300), |b| {
        let _ = std::str::from_utf8(b);
    });
    assert_eq!((r.cases, r.stopped_early), (300, false));
}

/// A campaign the budget ends says so in the words a log search finds, with
/// the count of cases it ran, and still passes.
#[test]
fn a_campaign_the_budget_ends_says_so_and_passes() {
    let mut said = Vec::new();
    let r = run_within(target("slow").cases(100_000), Duration::from_millis(60), false, &mut said, |_| std::thread::sleep(Duration::from_millis(5)));
    let said = String::from_utf8(said).unwrap();
    assert!(r.stopped_early && r.cases > 0 && r.cases < 100_000, "{} cases", r.cases);
    assert!(said.starts_with(&format!("fuzz: budget reached after {} cases", r.cases)), "{said:?}");
    assert!(said.contains("slow") && said.ends_with('\n'));
}

#[test]
fn a_campaign_that_finishes_says_nothing_of_the_budget() {
    let mut said = Vec::new();
    let r = run_within(target("quick").cases(50), Duration::from_secs(60), false, &mut said, |_| {});
    assert_eq!((r.cases, r.stopped_early), (50, false));
    assert!(said.is_empty(), "{:?}", String::from_utf8_lossy(&said));
}

#[test]
fn the_default_budget_is_a_minute_and_a_set_one_is_boxed() {
    assert_eq!(BUDGET, Duration::from_secs(60));
    assert_eq!(budget_of(None), (Duration::from_secs(60), false));
    assert_eq!(budget_of(Some(7)), (Duration::from_secs(7), true));
}

/// A target that must finish fails when the budget ends it, and says so
/// first.
#[test]
#[should_panic(expected = "budget ended the campaign after")]
fn a_target_that_must_finish_fails_when_the_budget_ends_it() {
    let _ = run_within(target("must").cases(100_000).finish(), Duration::from_millis(60), false, &mut Vec::new(), |_| std::thread::sleep(Duration::from_millis(5)));
}

/// A caller who boxed the time chose the stop, so it is no failure.
#[test]
fn a_target_that_must_finish_passes_when_the_caller_boxed_the_time() {
    let mut said = Vec::new();
    let r = run_within(target("boxed").cases(100_000).finish(), Duration::from_millis(60), true, &mut said, |_| std::thread::sleep(Duration::from_millis(5)));
    assert!(r.stopped_early);
    assert!(String::from_utf8(said).unwrap().starts_with("fuzz: budget reached after "));
}

#[test]
fn a_target_that_must_finish_passes_when_it_does() {
    let r = run_within(target("done").cases(40).finish(), Duration::from_secs(60), false, &mut Vec::new(), |_| {});
    assert_eq!((r.cases, r.stopped_early), (40, false));
}

#[test]
#[should_panic(expected = "panicked: no braces")]
fn a_panic_names_its_case() {
    run(target("panics").cases(500), |b| assert!(!b.contains(&b'{') || b.contains(&b'}'), "no braces"));
}

#[test]
#[should_panic(expected = "ran past")]
fn a_case_that_hangs_fails_at_its_bound() {
    let mut t = target("hangs").cases(1);
    t.each = Duration::from_millis(20);
    run(t, |_| std::thread::sleep(Duration::from_millis(300)));
}

/// What the cases share is made before the first of them, and none of them
/// is charged for it, however long it took.
#[test]
fn what_the_cases_share_is_charged_to_none_of_them() {
    let mut t = target("before").cases(3).before(|| std::thread::sleep(Duration::from_millis(1500)));
    t.each = Duration::from_secs(1);
    let r = run(t, |_| ());
    assert_eq!(r.cases, 3);
    assert!(r.slowest < Duration::from_secs(1), "{:?}", r.slowest);
}

/// It is made on the cases' own thread, where a value no other thread may
/// have can be kept.
#[test]
fn what_the_cases_share_is_made_on_their_thread() {
    thread_local!(static MADE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });
    let r = run(target("thread").cases(3).before(|| MADE.with(|m| m.set(true))), |_| assert!(MADE.with(std::cell::Cell::get), "made elsewhere"));
    assert_eq!(r.cases, 3);
}

/// The time given to a campaign is its cases' alone, so none ends before
/// its first case for what came before it.
#[test]
#[should_panic(expected = "panicked: a fault")]
fn a_slow_start_does_not_leave_the_cases_out() {
    let t = target("slow start").cases(3).finish().before(|| std::thread::sleep(Duration::from_millis(300)));
    let _ = run_within(t, Duration::from_millis(100), true, &mut Vec::new(), |_| panic!("a fault"));
}

/// A failure there fails the test.
#[test]
#[should_panic(expected = "no key")]
fn a_panic_before_the_first_case_fails_the_test() {
    run(target("no key").cases(1).before(|| panic!("no key")), |_| ());
}

/// This crate's tests count allocations, so a case holding more than its
/// bound fails.
#[test]
#[should_panic(expected = "bytes at once")]
fn a_case_that_holds_too_much_fails() {
    let t = target("holds").cases(5).held(Some(Held { per_byte: 1, base: 4096 }));
    run(t, |b| {
        let v = vec![1u8; 4096 + 2 * b.len() + 1];
        std::hint::black_box(&v);
    });
}

/// A socket pair's sender gives every byte, then its end, whatever the
/// size, and the server's own answer comes back.
#[test]
fn a_pair_delivers_every_byte_then_its_end() {
    use std::io::{Read, Write};
    for n in [0, 1, 8192, 3 << 20] {
        let input: Vec<u8> = (0..n).map(|i| i as u8).collect();
        let (got, sent) = crate::fuzz::over_a_pair(&input, |mut s| {
            let mut all = Vec::new();
            s.read_to_end(&mut all).unwrap();
            s.write_all(b"answered").unwrap();
            all
        });
        assert!(got == input && sent == b"answered", "{n} bytes");
    }
}

/// A pair delivers its answers whole while something looks at this process's
/// descriptors, as `lsof` does: macOS marks a socket whose descriptor is
/// closed during such a look, and every other descriptor of that socket then
/// reads as a bad one.
#[cfg(target_os = "macos")]
#[test]
fn a_pair_delivers_while_its_descriptors_are_looked_at() {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicBool, Ordering};
    unsafe extern "C" {
        fn proc_pidfdinfo(pid: i32, fd: i32, flavour: i32, buffer: *mut std::ffi::c_void, size: i32) -> i32;
    }
    const SOCKET: i32 = 3;
    const SIZE: usize = 792;
    /// Ends the looking however the runs end.
    struct Done<'a>(&'a AtomicBool);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let done = AtomicBool::new(false);
    let seen = std::thread::scope(|s| {
        let looker = s.spawn(|| {
            let (mut info, mut seen) = ([0u64; SIZE / 8], 0u64);
            while !done.load(Ordering::Relaxed) {
                for fd in 3..16 {
                    // SAFETY: a buffer of the size given, written for the
                    // length of the call.
                    seen += u64::from(unsafe { proc_pidfdinfo(std::process::id() as i32, fd, SOCKET, info.as_mut_ptr().cast(), SIZE as i32) } > 0);
                }
            }
            seen
        });
        let ends = Done(&done);
        let short = (0..5_000).find(|_| {
            let (_, sent) = crate::fuzz::over_a_pair(b"abc", |mut s| {
                let _ = s.read_to_end(&mut Vec::new());
                let _ = s.write_all(b"answered");
            });
            sent != b"answered"
        });
        drop(ends);
        assert_eq!(short, None, "the run whose answer was cut");
        looker.join().unwrap()
    });
    assert!(seen > 0, "no socket was looked at");
}

#[test]
fn bytes_are_shown_escaped_and_cut() {
    assert_eq!(show(b"a\n\xff", 16), "b\"a\\n\\xff\"");
    assert_eq!(show(&[b'x'; 5], 2), "b\"xx... (5 bytes in all)\"");
}
