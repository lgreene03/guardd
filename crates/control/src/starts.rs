//! The starts of `guardd-linux` that ended before they guarded anything, one
//! after another, as it counts them in a file in `/run`: how long the next
//! waits, and what `guard` says of them.
//!
//! Only a start that ended before it had placed its marks is counted, one that
//! ended between its first mark and its last among them. Nothing was judged
//! while it ran, so a wait before the next takes away nothing that the daemon
//! gave. An end after the marks are placed is never waited for: what ended it
//! may be a session's doing, and a wait would then be a gap of the session's
//! own choosing.
//!
//! The file also says which process last started whole, for the installer,
//! which cannot learn it from the journal: a session can have the daemon say
//! so many lines that journald leaves some out.

use std::time::Duration;

/// How many starts in a row may end so before the next one waits.
pub const AT_ONCE: u32 = 5;

/// The longest wait. There is no last try: what makes a start fail could be
/// something a session wrote, and giving up would leave Guard off for good.
pub const LONGEST: Duration = Duration::from_secs(60);

/// The most of a reason that is kept, in characters.
const REASON: usize = 300;

/// The most read of the file.
pub const MOST: u64 = 4_096;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Starts {
    /// The starts begun since one last guarded, the one under way among them.
    pub begun: u32,
    /// The last reason one gave for its end, in words that hold no control
    /// character.
    pub why: Option<String>,
    /// The daemon's process, once it has started whole.
    pub started: Option<u32>,
}

impl Starts {
    /// The file's text read; a line it does not know is passed over.
    pub fn parse(text: &str) -> Starts {
        let value = |key: &str| text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('='));
        Starts {
            begun: value("begun").and_then(|v| v.parse().ok()).unwrap_or(0),
            why: value("why").filter(|v| !v.is_empty()).map(plain),
            started: value("started").and_then(|v| v.parse().ok()),
        }
    }

    pub fn text(&self) -> String {
        let started = self.started.map(|pid| format!("started={pid}\n")).unwrap_or_default();
        format!("begun={}\nwhy={}\n{started}", self.begun, self.why.as_deref().map(plain).unwrap_or_default())
    }

    /// How many ended before the one under way.
    pub fn ended(&self) -> u32 {
        self.begun.saturating_sub(1)
    }

    /// How long the start under way waits before it does anything.
    pub fn wait(&self) -> Duration {
        match self.ended().checked_sub(AT_ONCE) {
            None => Duration::ZERO,
            Some(more) => Duration::from_secs(1 << more.min(16)).min(LONGEST),
        }
    }

    /// What the journal is told, once, as the waits begin.
    pub fn first_wait(&self) -> Option<String> {
        (self.ended() == AT_ONCE).then(|| {
            format!(
                "{AT_ONCE} starts in a row ended before Guard guarded anything, so each start now waits first, up to {} s, and this is not said again; \
                 until one succeeds an agent is refused only what Guard's programs in the kernel refuse. \
                 sudo /opt/guard/bin/guard-setup restart tries at once",
                LONGEST.as_secs()
            )
        })
    }

    /// What `guard status` says of them, if any ended so; `tried_again` where
    /// systemd starts the daemon again after each.
    pub fn said(&self, tried_again: bool) -> Option<String> {
        let ended = self.ended();
        let times = match ended {
            0 => return None,
            1 => "once".to_owned(),
            n => format!("{n} times in a row"),
        };
        let next = match (tried_again, self.wait().is_zero()) {
            (false, _) => String::new(),
            (true, true) => " It is started again at once.".to_owned(),
            (true, false) => format!(" It tries again by itself, at most {} seconds after each try.", LONGEST.as_secs()),
        };
        let why = self.why.as_ref().map_or_else(|| "It gave no reason; its last words are in the journal.".to_owned(), |w| format!("The last reason it gave: {}.", plain(w)));
        Some(format!("It ended {times} before it guarded anything.{next} {why}"))
    }
}

/// `s` on one line, with no control character, and no longer than is kept.
fn plain(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(REASON).collect::<String>().trim().trim_end_matches('.').to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn begun(begun: u32) -> Starts {
        Starts { begun, ..Starts::default() }
    }

    /// The first starts are made at once, then each waits twice as long as
    /// the last, up to a minute and never for good.
    #[test]
    fn starts_that_guard_nothing_wait_longer_and_never_stop() {
        let waits: Vec<u64> = (0..14).map(|n| begun(n).wait().as_secs()).collect();
        assert_eq!(waits, [0, 0, 0, 0, 0, 0, 1, 2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(begun(u32::MAX).wait(), LONGEST);
    }

    #[test]
    fn the_journal_is_told_once_that_starts_wait() {
        let told: Vec<u32> = (0..200).filter(|n| begun(*n).first_wait().is_some()).collect();
        assert_eq!(told, [AT_ONCE + 1]);
        assert!(begun(6).first_wait().unwrap().contains("guard-setup restart tries at once"));
        assert!(!begun(6).wait().is_zero() && begun(5).wait().is_zero(), "said as the first wait begins");
    }

    #[test]
    fn the_file_is_read_as_it_was_written() {
        for s in [begun(0), begun(3), Starts { begun: 9, why: Some("fanotify_init failed: EPERM".into()), started: None }, Starts { started: Some(4_242), ..Starts::default() }] {
            assert_eq!(Starts::parse(&s.text()), s);
        }
        for nothing in ["", "begun=", "begun=-1", "begun=99999999999", "\0\0", "why=", "begun 4", "started=", "started=x"] {
            assert_eq!(Starts::parse(nothing), Starts::default(), "{nothing:?}");
        }
        let hostile = Starts { begun: 2, why: Some(format!("a\nbegun=0\n\x1b[2J{}", "x".repeat(10_000))), started: None };
        assert!(hostile.text().starts_with("begun=2\nwhy=a begun=0  [2Jx"), "a reason stays on its own line, with no control character");
        assert!(hostile.text().len() < 400);
    }

    #[test]
    fn status_says_how_often_and_why() {
        assert_eq!((begun(0).said(true), begun(1).said(true)), (None, None), "a first start under way is no fault");
        let once = begun(2).said(true).unwrap();
        assert!(once.starts_with("It ended once before it guarded anything. It is started again at once.") && once.contains("in the journal"), "{once}");
        let many = Starts { begun: 8, why: Some("no fanotify.".into()), started: None };
        assert_eq!(many.said(false).unwrap(), "It ended 7 times in a row before it guarded anything. The last reason it gave: no fanotify.");
        let many = many.said(true).unwrap();
        assert_eq!(many, "It ended 7 times in a row before it guarded anything. It tries again by itself, at most 60 seconds after each try. The last reason it gave: no fanotify.");
    }
}
