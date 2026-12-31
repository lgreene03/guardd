//! The processor time a test takes. A test that bounds the cost of reading
//! hostile input is about the work done, which the clock on the wall also
//! counts the rest of a busy machine in.

use std::time::Duration;

/// The processor time this thread has used.
#[cfg(unix)]
pub fn thread_time() -> Duration {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `t` is a timespec of our own, written before it is read.
    let done = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &raw mut t) };
    assert_eq!(done, 0, "the thread's processor time was not given");
    Duration::new(t.tv_sec.try_into().unwrap(), t.tv_nsec.try_into().unwrap())
}

/// What `work` took of the processor on this thread.
pub fn taken(work: impl FnOnce()) -> Duration {
    let began = thread_time();
    work();
    thread_time() - began
}

/// Work counts, and waiting does not.
#[test]
fn work_is_counted_and_waiting_is_not() {
    let slept = taken(|| std::thread::sleep(Duration::from_millis(50)));
    assert!(slept < Duration::from_millis(25), "{slept:?}");
    let worked = taken(|| {
        std::hint::black_box((0..2_000_000u64).fold(0, |a, b| std::hint::black_box(a ^ b)));
    });
    assert!(worked > slept && worked > Duration::from_micros(100), "{worked:?} against {slept:?}");
}
