//! What a session does with the signals that end a step. guard-session
//! passes SIGTERM, SIGINT and SIGHUP on to the command, through the
//! namespace's first process when there is one, so that a cancelled step's
//! command can clean up. If the command has not ended `GRACE` after the
//! first of them, every process in the session is ended with SIGKILL.
//! How the runner cancels a step is not sourced, so the grace period is
//! a choice.
//!
//! This is the decision alone, so it can be tested anywhere; `linux.rs`
//! waits for the signals and sends them.

use std::time::{Duration, Instant};

/// The signals passed on to the command.
pub const FORWARDED: [i32; 3] = [libc::SIGTERM, libc::SIGINT, libc::SIGHUP];

/// How long the command has, after the first signal passed on, before
/// every process in the session is ended.
pub const GRACE: Duration = Duration::from_secs(10);

/// The longest single wait for a signal, so that a child's end is noticed
/// even if its SIGCHLD is somehow missed.
pub const POLL: Duration = Duration::from_secs(1);

/// A signal's name, for a message.
pub fn name(signal: i32) -> &'static str {
    match signal {
        libc::SIGTERM => "SIGTERM",
        libc::SIGINT => "SIGINT",
        libc::SIGHUP => "SIGHUP",
        _ => "a signal",
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// Pass this signal on. `first` if it starts the grace period.
    Pass { signal: i32, first: bool },
    /// The grace period is over: end every process in the session.
    EndAll,
}

/// The state of one session's ending.
#[derive(Debug)]
pub struct Supervisor {
    grace: Duration,
    deadline: Option<Instant>,
    ended: bool,
}

impl Supervisor {
    pub fn new(grace: Duration) -> Supervisor {
        Supervisor { grace, deadline: None, ended: false }
    }

    /// A signal guard-session received. Every one of `FORWARDED` is
    /// passed on until the session is ended; only the first starts the
    /// grace period, so a second signal cannot put the end off.
    pub fn on_signal(&mut self, signal: i32, now: Instant) -> Option<Step> {
        if self.ended || !FORWARDED.contains(&signal) {
            return None;
        }
        let first = self.deadline.is_none();
        if first {
            self.deadline = Some(now + self.grace);
        }
        Some(Step::Pass { signal, first })
    }

    /// The time has moved on: end the session once, when the grace period
    /// is over.
    pub fn on_tick(&mut self, now: Instant) -> Option<Step> {
        match self.deadline {
            Some(d) if !self.ended && now >= d => {
                self.ended = true;
                Some(Step::EndAll)
            }
            _ => None,
        }
    }

    /// How long to wait for the next signal: until the end of the grace
    /// period, if that is sooner than `POLL`.
    pub fn wait(&self, now: Instant) -> Duration {
        match self.deadline {
            Some(d) if !self.ended => d.saturating_duration_since(now).min(POLL),
            _ => POLL,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(start: Instant, ms: u64) -> Instant {
        start + Duration::from_millis(ms)
    }

    #[test]
    fn each_signal_is_passed_on_and_only_the_first_starts_the_grace_period() {
        let t = Instant::now();
        let mut s = Supervisor::new(GRACE);
        assert_eq!(s.wait(t), POLL);
        assert_eq!(s.on_tick(at(t, 60_000)), None, "no signal, so no end");
        assert_eq!(s.on_signal(libc::SIGINT, t), Some(Step::Pass { signal: libc::SIGINT, first: true }));
        assert_eq!(s.on_signal(libc::SIGTERM, at(t, 7_500)), Some(Step::Pass { signal: libc::SIGTERM, first: false }));
        assert_eq!(s.on_signal(libc::SIGHUP, at(t, 8_000)), Some(Step::Pass { signal: libc::SIGHUP, first: false }));
        // The second signal did not move the end: it is still GRACE after
        // the first.
        assert_eq!(s.on_tick(at(t, 9_999)), None);
        assert_eq!(s.on_tick(at(t, 10_000)), Some(Step::EndAll));
        assert_eq!(s.on_tick(at(t, 10_001)), None, "the session is ended once");
        assert_eq!(s.on_signal(libc::SIGTERM, at(t, 10_002)), None, "nothing is passed on once it is ended");
    }

    #[test]
    fn other_signals_are_not_passed_on_and_start_nothing() {
        let t = Instant::now();
        let mut s = Supervisor::new(GRACE);
        for sig in [libc::SIGCHLD, libc::SIGUSR1, libc::SIGQUIT, libc::SIGKILL] {
            assert_eq!(s.on_signal(sig, t), None, "{sig}");
        }
        assert_eq!(s.on_tick(at(t, 3_600_000)), None);
    }

    #[test]
    fn the_wait_ends_at_the_grace_periods_end_and_is_never_longer_than_poll() {
        let t = Instant::now();
        let mut s = Supervisor::new(Duration::from_millis(2_500));
        s.on_signal(libc::SIGTERM, t);
        assert_eq!(s.wait(t), POLL);
        assert_eq!(s.wait(at(t, 2_000)), Duration::from_millis(500));
        assert_eq!(s.wait(at(t, 3_000)), Duration::ZERO);
        assert_eq!(s.on_tick(at(t, 3_000)), Some(Step::EndAll));
        assert_eq!(s.wait(at(t, 3_000)), POLL);
    }

    #[test]
    fn the_signals_have_their_names_and_the_same_numbers_on_every_system() {
        assert_eq!(FORWARDED.map(name), ["SIGTERM", "SIGINT", "SIGHUP"]);
        assert_eq!(FORWARDED, [15, 2, 1]);
        assert_eq!(name(libc::SIGUSR1), "a signal");
    }

    #[test]
    fn the_usage_states_the_grace_period_in_force() {
        let said = format!("ended {} s after the\n  first", GRACE.as_secs());
        assert!(crate::args::USAGE.contains(&said), "{}", crate::args::USAGE);
    }
}
