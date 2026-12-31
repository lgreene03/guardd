//! The system calls a thread of the daemon's can be kept in by the kernel for
//! as long as another program is starved, or a lock of the kernel's is held.
//!
//! No bound on a step's time can end one of them, so each is named while it
//! lasts, and counted: a slow step says how many of each it made and how long
//! they took ([`Calls::take`]), and a daemon that ends for a step that never
//! came back says which it was in, with the kernel's function its thread
//! sleeps in ([`Calls::now_in`]).

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Call {
    /// An opener's `wchan` and `syscall`: the second waits for a thread that
    /// is queued to run and asleep by its state.
    Opener = 1,
    /// A cgroup made or removed, or a process written into one, which waits
    /// for every fork and exit under way.
    CgroupWrite = 2,
    /// A process's `cgroup`, read under the lock the writes hold.
    CgroupRead = 3,
    /// A process's `cmdline`, read under its memory's lock.
    Arguments = 4,
    /// The watchdog's lock, or its answer to the same open.
    Watchdog = 5,
}

const CALLS: usize = 5;

impl Call {
    const ALL: [Call; CALLS] = [Call::Opener, Call::CgroupWrite, Call::CgroupRead, Call::Arguments, Call::Watchdog];

    /// What the log calls it.
    pub fn words(self) -> &'static str {
        match self {
            Call::Opener => "looks at an opener's thread",
            Call::CgroupWrite => "writes to cgroups",
            Call::CgroupRead => "reads of a process's cgroup",
            Call::Arguments => "reads of a process's arguments",
            Call::Watchdog => "waits for the watchdog",
        }
    }
}

/// How many of one call, how long they took, and the longest of them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Took {
    pub count: u64,
    pub time: Duration,
    pub longest: Duration,
}

/// Those of one thread since they were last taken.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Made([Took; CALLS]);

impl Made {
    /// Each call made, for the log; empty where none was.
    pub fn describe(&self) -> String {
        let each: Vec<String> = Call::ALL
            .into_iter()
            .zip(self.0)
            .filter(|(_, t)| t.count > 0)
            .map(|(c, t)| format!("{} {} ms ({}, the longest {} ms)", c.words(), t.time.as_millis(), t.count, t.longest.as_millis()))
            .collect();
        if each.is_empty() { String::new() } else { format!("; in it, {}", each.join(", ")) }
    }
}

/// One thread's calls: written by that thread, read by the overseer's too.
#[derive(Debug)]
pub struct Calls {
    /// The call it is in, 0 for none, and since when, in milliseconds after
    /// `origin`.
    on: AtomicU8,
    since: AtomicU64,
    origin: Instant,
    /// Its number, 0 until it is known.
    tid: AtomicU32,
    count: [AtomicU64; CALLS],
    nanos: [AtomicU64; CALLS],
    longest: [AtomicU64; CALLS],
}

impl Default for Calls {
    fn default() -> Calls {
        let none = || std::array::from_fn(|_| AtomicU64::new(0));
        Calls { on: AtomicU8::new(0), since: AtomicU64::new(0), origin: Instant::now(), tid: AtomicU32::new(0), count: none(), nanos: none(), longest: none() }
    }
}

thread_local! {
    static MINE: RefCell<Option<Arc<Calls>>> = const { RefCell::new(None) };
}

/// The thread that calls this keeps its calls in `calls` from here on.
pub fn keep(calls: &Arc<Calls>) {
    // SAFETY: gettid takes nothing and cannot fail.
    #[cfg(target_os = "linux")]
    calls.tid.store(unsafe { libc::gettid() } as u32, Ordering::Relaxed);
    MINE.with(|m| *m.borrow_mut() = Some(Arc::clone(calls)));
}

/// Make `call` by `f`, kept where this thread keeps its calls.
pub fn during<T>(call: Call, f: impl FnOnce() -> T) -> T {
    let Some(calls) = MINE.with(|m| m.borrow().clone()) else { return f() };
    let _in = calls.begin(call, Instant::now());
    f()
}

/// A call under way: over once this is let go, by a panic too.
struct In<'a> {
    calls: &'a Calls,
    call: Call,
    began: Instant,
    was: (u8, u64),
}

impl Drop for In<'_> {
    fn drop(&mut self) {
        self.calls.add(self.call, self.began.elapsed());
        self.calls.since.store(self.was.1, Ordering::Relaxed);
        self.calls.on.store(self.was.0, Ordering::Release);
    }
}

impl Calls {
    fn begin(&self, call: Call, at: Instant) -> In<'_> {
        let since = u64::try_from(at.saturating_duration_since(self.origin).as_millis()).unwrap_or(u64::MAX);
        let was = (self.on.load(Ordering::Relaxed), self.since.swap(since, Ordering::Relaxed));
        self.on.store(call as u8, Ordering::Release);
        In { calls: self, call, began: at, was }
    }

    fn add(&self, call: Call, took: Duration) {
        let (n, ns) = (call as usize - 1, u64::try_from(took.as_nanos()).unwrap_or(u64::MAX));
        self.count[n].fetch_add(1, Ordering::Relaxed);
        self.nanos[n].fetch_add(ns, Ordering::Relaxed);
        self.longest[n].fetch_max(ns, Ordering::Relaxed);
    }

    /// Those made since the last time, which are counted from none again.
    pub fn take(&self) -> Made {
        let of = |a: &AtomicU64| a.swap(0, Ordering::Relaxed);
        Made(std::array::from_fn(|n| Took { count: of(&self.count[n]), time: Duration::from_nanos(of(&self.nanos[n])), longest: Duration::from_nanos(of(&self.longest[n])) }))
    }

    /// Where `who`, the thread that keeps its calls here, is at `now`: the
    /// call it is in, and the kernel's function it sleeps in. Empty where no
    /// thread keeps them.
    pub fn now_in(&self, who: &str, now: Instant) -> String {
        let on = self.on.load(Ordering::Acquire);
        let call = Call::ALL.into_iter().find(|c| *c as u8 == on);
        let tid = self.tid.load(Ordering::Relaxed);
        if call.is_none() && tid == 0 {
            return String::new();
        }
        let since = Duration::from_millis(self.since.load(Ordering::Relaxed));
        let call = call.map_or_else(
            || "none of the calls it counts".to_owned(),
            |c| format!("its {} for {} ms", c.words(), now.saturating_duration_since(self.origin).saturating_sub(since).as_millis()),
        );
        format!("; {who} is in {call}{}", asleep_in(std::fs::read(format!("/proc/self/task/{tid}/wchan")).ok().as_deref()))
    }
}

/// What a thread's `wchan` says, which is read without waiting for it: "0"
/// for one that runs, or is queued to.
fn asleep_in(wchan: Option<&[u8]>) -> String {
    match wchan.map(|w| w.trim_ascii()) {
        None | Some(b"") => String::new(),
        Some(b"0") => ", and is not asleep".to_owned(),
        Some(w) => format!(", asleep in the kernel's {}", String::from_utf8_lossy(&w[..w.len().min(64)]).escape_debug()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    /// The call a thread is in is named to another while it lasts, by a panic
    /// no longer, and the one it was made in is named again after it.
    #[test]
    fn a_call_is_named_while_it_lasts() {
        let c = Arc::new(Calls::default());
        let t0 = c.origin;
        assert_eq!(c.now_in("the worker", t0), "", "no thread keeps its calls there");
        {
            let _a = c.begin(Call::CgroupWrite, t0 + 100 * MS);
            assert_eq!(c.now_in("the worker", t0 + 30_100 * MS), "; the worker is in its writes to cgroups for 30000 ms");
            {
                let _b = c.begin(Call::Opener, t0 + 200 * MS);
                assert_eq!(c.now_in("the worker", t0 + 201 * MS), "; the worker is in its looks at an opener's thread for 1 ms");
            }
            assert_eq!(c.now_in("the worker", t0 + 300 * MS), "; the worker is in its writes to cgroups for 200 ms");
        }
        assert_eq!(c.now_in("the worker", t0), "");
        let seen = Arc::clone(&c);
        std::thread::spawn(move || {
            keep(&seen);
            let ended = std::panic::catch_unwind(|| during(Call::Watchdog, || panic!("a part that can be done without")));
            assert!(ended.is_err());
            assert!(!seen.now_in("the worker", Instant::now()).contains("waits for the watchdog"));
            during(Call::Watchdog, || assert!(seen.now_in("the worker", Instant::now()).starts_with("; the worker is in its waits for the watchdog for ")));
        })
        .join()
        .unwrap();
        assert_eq!(c.take().0[4].count, 2);
    }

    /// Each call is counted, on the thread that keeps them alone, and from
    /// none again once taken.
    #[test]
    fn calls_are_counted_by_kind() {
        let c = Arc::new(Calls::default());
        for ms in [3, 700, 20] {
            c.add(Call::Opener, ms * MS);
        }
        c.add(Call::CgroupRead, 5 * MS);
        during(Call::Arguments, || {});
        assert_eq!(
            c.take().describe(),
            "; in it, looks at an opener's thread 723 ms (3, the longest 700 ms), reads of a process's cgroup 5 ms (1, the longest 5 ms)",
            "and none of a thread that keeps none"
        );
        assert_eq!((c.take(), c.take().describe()), (Made::default(), String::new()));
    }

    #[test]
    fn where_a_thread_sleeps_is_said_as_the_kernel_names_it() {
        for (given, said) in [
            (None, ""),
            (Some(&b""[..]), ""),
            (Some(b"0"), ", and is not asleep"),
            (Some(b"0\n"), ", and is not asleep"),
            (Some(b"wait_task_inactive"), ", asleep in the kernel's wait_task_inactive"),
            (Some(b"a\nb"), ", asleep in the kernel's a\\nb"),
        ] {
            assert_eq!(asleep_in(given), said);
        }
        assert_eq!(asleep_in(Some(&[b'x'; 500])).matches('x').count(), 64);
    }

    /// The numbers are the places the counts are kept at.
    #[test]
    fn each_call_has_a_place_of_its_own() {
        for (n, c) in Call::ALL.into_iter().enumerate() {
            assert_eq!(c as usize, n + 1);
        }
    }

    /// Each call that can wait is made where it is kept, in the worker and on
    /// the watchdog's thread.
    #[test]
    fn the_calls_that_can_wait_are_kept() {
        let one = |text: &str, what: &str| assert_eq!(text.split_whitespace().collect::<Vec<_>>().join(" ").matches(what).count(), 1, "{what}");
        let code = |t: &'static str| t.split("\nmod tests {").next().unwrap();
        one(code(include_str!("opener.rs")), "calls::during(calls::Call::Opener, || line_asleep(|| read(\"wchan\"), || read(\"syscall\")))");
        let procfs = code(include_str!("procfs.rs"));
        one(procfs, "Call::CgroupRead, || read_capped(Path::new(&format!(\"/proc/{pid}/task/{tid}/cgroup\")))");
        one(procfs, "Call::CgroupRead, || read_capped(Path::new(&format!(\"{base}/cgroup\")))");
        one(procfs, "Call::Arguments, || first_word(std::fs::File::open(format!(\"/proc/{pid}/cmdline\")).ok()?)");
        one(procfs, "Call::Arguments, || std::fs::File::open(format!(\"/proc/{pid}/cmdline\")).and_then(");
        let writes = include_str!("membership.rs").split("impl CgroupFs for RootFs<'_> {").nth(1).and_then(|r| r.split("\n    }\n").next()).unwrap();
        for (name, args) in [("mkdir", ""), ("write_procs", ", pid: u32"), ("rmdir", "")] {
            one(writes, &format!("fn {name}(&mut self, rel: &str{args}) -> io::Result<()> {{ during(Call::CgroupWrite, || {{"));
        }
        let dog = code(include_str!("watchdog.rs"));
        one(dog, "during(Call::Watchdog, || { let mut i = self.inner();");
        one(dog, "pub fn run(&self, r: &impl Responder) { calls::keep(&self.own_calls);");
        one(code(include_str!("daemon.rs")), "calls::keep(&watchdog.worker_calls); let mut steps = Steps::new(");
    }
}
