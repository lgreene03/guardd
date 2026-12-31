//! What the daemon says on standard error. Anyone who can connect can have a
//! line written, so how much a loop of connections adds in a day is bounded.
//! A count still owed when the daemon stops is lost.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::daemon::{Log, Logged, line};

/// How long lines are counted over.
pub const WINDOW: Duration = Duration::from_secs(600);
/// Lines written within one [`WINDOW`] beyond the first of each kind.
pub const REPEATS: usize = 20;

/// One window's lines. The first of each kind is always written, the next
/// [`REPEATS`] of any kind too, and the rest are counted by kind. Kinds are
/// [`Logged`]'s texts, a closed set, so this stays small.
#[derive(Default)]
struct Window {
    began: Option<Instant>,
    repeats: usize,
    /// Each kind written, with how many more were left out.
    left_out: BTreeMap<String, u64>,
}

impl Window {
    /// The lines to write for `text`, said at `now`.
    fn say(&mut self, text: String, now: Instant, window: Duration) -> Vec<String> {
        let mut out = self.close(now, window);
        self.began.get_or_insert(now);
        if let Some(n) = self.left_out.get_mut(&text) {
            if self.repeats >= REPEATS {
                *n = n.saturating_add(1);
                return out;
            }
            self.repeats += 1;
        } else {
            self.left_out.insert(text.clone(), 0);
        }
        out.push(line(&text));
        out
    }

    /// The counts of what was left out, once the window has ended.
    fn close(&mut self, now: Instant, window: Duration) -> Vec<String> {
        if self.ends(window).is_none_or(|end| now < end) {
            return Vec::new();
        }
        let ended = std::mem::take(self);
        ended.left_out.into_iter().filter(|(_, n)| *n > 0).map(|(text, n)| line(&format!("{n} more in {} left out: {text}", lasting(window)))).collect()
    }

    fn ends(&self, window: Duration) -> Option<Instant> {
        self.began.map(|b| b + window)
    }

    fn owes(&self) -> bool {
        self.left_out.values().any(|n| *n > 0)
    }
}

fn lasting(window: Duration) -> String {
    match window.as_secs() {
        s if s >= 60 && s % 60 == 0 => format!("{} minutes", s / 60),
        s => format!("{s} seconds"),
    }
}

/// A log bounded by [`Window`], written to `out`.
pub struct Bounded<W> {
    out: Mutex<(Window, W)>,
    /// Told when the window comes to owe a count.
    owing: Condvar,
    window: Duration,
}

/// Standard error, for `guard-broker` itself.
pub fn stderr() -> Bounded<io::Stderr> {
    Bounded::new(io::stderr(), WINDOW)
}

impl<W: Write> Bounded<W> {
    pub fn new(out: W, window: Duration) -> Bounded<W> {
        Bounded { out: Mutex::new((Window::default(), out)), owing: Condvar::new(), window }
    }

    fn lock(&self) -> MutexGuard<'_, (Window, W)> {
        self.out.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Writes each window's counts at its end, whether or not anything more
    /// is said. It waits without a time limit while nothing is owed.
    pub fn count_forever(&self) {
        let mut g = self.lock();
        loop {
            let now = Instant::now();
            let lines = g.0.close(now, self.window);
            write_all(&mut g.1, &lines);
            g = match g.0.ends(self.window).filter(|_| g.0.owes()) {
                Some(end) => self.owing.wait_timeout(g, end.saturating_duration_since(now)).unwrap_or_else(PoisonError::into_inner).0,
                None => self.owing.wait(g).unwrap_or_else(PoisonError::into_inner),
            };
        }
    }
}

fn write_all(out: &mut impl Write, lines: &[String]) {
    for l in lines {
        let _ = out.write_all(l.as_bytes());
    }
}

impl<W: Write> Log for Bounded<W> {
    fn say(&self, what: Logged) {
        let mut g = self.lock();
        let owed = g.0.owes();
        let lines = g.0.say(what.text(), Instant::now(), self.window);
        write_all(&mut g.1, &lines);
        if !owed && g.0.owes() {
            self.owing.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use broker_wire::socket::Reason;

    use super::*;
    use crate::daemon::Cause;
    use crate::places::Share;

    const REFUSED: Logged = Logged::Refused { reason: Reason::NothingGranted, cause: None, delivered: true };

    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<Vec<u8>>>);

    impl Write for Kept {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Kept {
        fn lines(&self) -> Vec<String> {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap().lines().map(str::to_owned).collect()
        }
    }

    #[test]
    fn a_thousand_connections_give_a_few_lines_and_the_rest_are_counted() {
        let (kept, window) = (Kept::default(), Duration::from_millis(400));
        let log = Arc::new(Bounded::new(kept.clone(), window));
        let counting = Arc::clone(&log);
        std::thread::spawn(move || counting.count_forever());
        // So that it already waits, with nothing owed, when the first is said.
        std::thread::sleep(Duration::from_millis(200));
        for _ in 0..1000 {
            log.say(REFUSED);
        }
        // A new kind is written however many of another came first.
        log.say(Logged::AtCapacity(Share::Account));
        let refused = "refused a request (nothing_granted)";
        assert_eq!(kept.lines()[..=REPEATS], vec![format!("guard-broker: {refused}"); REPEATS + 1]);
        assert_eq!(kept.lines()[REPEATS + 1..], [line(&Logged::AtCapacity(Share::Account).text()).trim_end()]);

        // Nothing more is said, and the count is written all the same.
        let until = Instant::now() + Duration::from_secs(5);
        while kept.lines().len() < REPEATS + 3 && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(kept.lines()[REPEATS + 2..], [format!("guard-broker: {} more in 0 seconds left out: {refused}", 1000 - 1 - REPEATS)]);
    }

    #[test]
    fn a_window_ends_by_its_time_and_the_next_starts_afresh() {
        let mut w = Window::default();
        let t = Instant::now();
        let mut said = 0;
        for i in 0..100 {
            said += w.say("a".into(), t + Duration::from_secs(i), WINDOW).len();
        }
        assert_eq!(said, 1 + REPEATS);
        assert!(w.close(t + WINDOW - Duration::from_secs(1), WINDOW).is_empty(), "not yet ended");
        assert_eq!(w.say("b".into(), t + WINDOW, WINDOW), ["guard-broker: 79 more in 10 minutes left out: a\n", "guard-broker: b\n"]);
        assert_eq!(w.say("a".into(), t + WINDOW, WINDOW), ["guard-broker: a\n"]);
        assert!(w.close(t + 3 * WINDOW, WINDOW).is_empty(), "nothing left out, nothing said");
    }

    /// At its worst, every kind repeated without end, a day's lines stay
    /// under two megabytes.
    #[test]
    fn a_days_lines_are_bounded() {
        let mut w = Window::default();
        let t = Instant::now();
        let kinds: Vec<String> = [Reason::NotEligible, Reason::NothingGranted, Reason::Unavailable]
            .into_iter()
            .flat_map(|reason| {
                let causes = [Cause::NoHelper, Cause::GuarddUnreachable, Cause::GuarddOutOfKind, Cause::StoreUnreadable, Cause::GrantsUnusable, Cause::NotIssued, Cause::NoAuditUser];
                causes.map(|c| Logged::Refused { reason, cause: Some(c), delivered: false }.text())
            })
            .collect();
        let mut bytes = 0;
        for s in (0..86_400).step_by(5) {
            for k in &kinds {
                bytes += w.say(k.clone(), t + Duration::from_secs(s), WINDOW).iter().map(String::len).sum::<usize>();
            }
        }
        assert!(bytes < 2 << 20, "{bytes}");
    }
}
