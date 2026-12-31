//! The proxy's lines: to standard error, and to the developer's own log,
//! kept small, as the notifier keeps `~/Library/Logs/guard-notify.log`. At
//! most so many a second, the rest counted and said once the second is
//! over, so that a session connecting in a loop cannot bury what was
//! refused (as Linux's proxy). What a session was refused is recorded by
//! `guardd` too, in its decision log.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The most lines written in one second.
pub const LINES_PER_SECOND: u32 = 20;

/// The log is moved aside once it passes this, keeping one earlier file.
pub const LOG_MAX_BYTES: u64 = 1 << 20;

/// The lines, throttled.
#[derive(Debug)]
pub struct Throttle {
    since: Instant,
    written: u32,
    dropped: u32,
}

impl Throttle {
    pub fn new(now: Instant) -> Throttle {
        Throttle { since: now, written: 0, dropped: 0 }
    }

    /// Whether a line may be written now, and how many were left out in the
    /// second before, to say first, once.
    pub fn allow(&mut self, now: Instant) -> (bool, Option<u32>) {
        let mut said = None;
        if now.duration_since(self.since) >= Duration::from_secs(1) {
            if self.dropped > 0 {
                said = Some(self.dropped);
            }
            self.since = now;
            self.written = 0;
            self.dropped = 0;
        }
        if self.written < LINES_PER_SECOND {
            self.written += 1;
            (true, said)
        } else {
            self.dropped += 1;
            (false, said)
        }
    }
}

/// Where the lines go.
pub struct Lines {
    log: Option<PathBuf>,
    throttle: Mutex<Throttle>,
}

impl Lines {
    pub fn new(log: Option<PathBuf>) -> Lines {
        if let Some(dir) = log.as_deref().and_then(Path::parent) {
            let _ = std::fs::create_dir_all(dir);
        }
        Lines { log, throttle: Mutex::new(Throttle::new(Instant::now())) }
    }

    /// Write a line, if the throttle lets it.
    pub fn say(&self, line: &str) {
        let (write, left_out) = self.throttle.lock().unwrap_or_else(PoisonError::into_inner).allow(Instant::now());
        let mut text = String::new();
        let stamp = model::rfc3339_utc(std::time::SystemTime::now());
        if let Some(n) = left_out {
            text.push_str(&format!("{stamp} guard-ssh-agent: {n} more lines in the second before were left out\n"));
        }
        if write {
            text.push_str(&format!("{stamp} guard-ssh-agent: {}\n", one_line(line)));
        }
        if text.is_empty() {
            return;
        }
        // Let go if stderr cannot take it, as on a full volume: `eprint!`
        // would panic and end the connection's thread.
        let _ = std::io::Write::write_all(&mut std::io::stderr(), text.as_bytes());
        if let Some(p) = &self.log {
            append(p, &text);
        }
    }
}

/// A line kept to one: each control character a space.
fn one_line(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

/// Append to the log, moving it aside first once it is past
/// [`LOG_MAX_BYTES`]. Only a regular file of this account's with one name
/// is written, opened with no link followed, so that a link a session puts
/// at the log's name leads the proxy's lines nowhere, and without waiting, so
/// that a pipe put there holds no connection up.
fn append(p: &Path, text: &str) {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    if std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && m.len() > LOG_MAX_BYTES) {
        let _ = std::fs::rename(p, p.with_extension("log.0"));
    }
    let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p) else {
        return;
    };
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    if f.metadata().is_ok_and(|m| m.is_file() && m.uid() == me && m.nlink() == 1) {
        let _ = f.write_all(text.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_throttled_and_what_was_left_out_is_said() {
        let t0 = Instant::now();
        let mut t = Throttle::new(t0);
        for _ in 0..LINES_PER_SECOND {
            assert_eq!(t.allow(t0), (true, None));
        }
        assert_eq!(t.allow(t0), (false, None));
        assert_eq!(t.allow(t0 + Duration::from_millis(500)), (false, None));
        assert_eq!(t.allow(t0 + Duration::from_millis(1001)), (true, Some(2)));
        assert_eq!(t.allow(t0 + Duration::from_millis(2500)), (true, None));
    }

    /// Each line goes to the log on one line, and the log is moved aside
    /// once it is past its size.
    #[test]
    fn the_log_is_one_line_a_line_and_kept_small() {
        let dir = std::env::temp_dir().join(format!("guard-ssh-agent-lines-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let log = dir.join("Logs/guard-ssh-agent.log");
        let lines = Lines::new(Some(log.clone()));
        lines.say("refused\nforwarding");
        let text = std::fs::read_to_string(&log).unwrap();
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(text.trim_end().ends_with("guard-ssh-agent: refused forwarding"), "{text}");
        std::fs::write(&log, vec![b'x'; LOG_MAX_BYTES as usize + 1]).unwrap();
        lines.say("after");
        assert!(dir.join("Logs/guard-ssh-agent.log.0").exists());
        assert!(std::fs::read_to_string(&log).unwrap().ends_with("guard-ssh-agent: after\n"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A pipe at the log's name, which anything of the account's may put
    /// there, holds no line up: every connection says its own.
    #[test]
    fn a_pipe_at_the_logs_name_holds_nothing_up() {
        let dir = std::env::temp_dir().join(format!("guard-ssh-agent-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("guard-ssh-agent.log");
        let name = std::ffi::CString::new(log.to_str().unwrap()).unwrap();
        // SAFETY: `name` is a string mkfifo(2) may read.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let (said, saying) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            Lines::new(Some(log)).say("refused");
            let _ = said.send(());
        });
        saying.recv_timeout(Duration::from_secs(5)).expect("the line let go");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The log is written only as a regular file of the account's with one
    /// name, no link followed: a symbolic link at its name, to a file there or
    /// not, gets nothing and makes nothing, and a second name of another file
    /// gets nothing.
    #[test]
    fn the_log_follows_no_link() {
        let dir = std::env::temp_dir().join(format!("guard-ssh-agent-l1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("Logs")).unwrap();
        let target = dir.join("config");
        std::fs::write(&target, "Host *\n").unwrap();
        let log = dir.join("Logs/guard-ssh-agent.log");
        std::os::unix::fs::symlink(&target, &log).unwrap();
        let lines = Lines::new(Some(log.clone()));
        lines.say("refused");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "Host *\n", "a link to a file there");
        std::fs::remove_file(&log).unwrap();
        let missing = dir.join("missing");
        std::os::unix::fs::symlink(&missing, &log).unwrap();
        lines.say("refused");
        assert!(!missing.exists(), "a link to a file not there makes nothing");
        std::fs::remove_file(&log).unwrap();
        std::fs::hard_link(&target, &log).unwrap();
        lines.say("refused");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "Host *\n", "a second name of another file");
        std::fs::remove_file(&log).unwrap();
        lines.say("kept");
        assert!(std::fs::read_to_string(&log).unwrap().ends_with("guard-ssh-agent: kept\n"), "the log itself is made and written");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
