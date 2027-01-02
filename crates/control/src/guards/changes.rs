//! What the decision log records of the pause and the exceptions: each one
//! that comes into force or stops being in force, found by comparing what is
//! in force now with what was.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use model::{Guard, GuardAct, Target};

use super::GuardState;
use crate::protocol::GuardsSource;

/// When a change was found, and the change.
pub type Change = (SystemTime, Target);

/// The changes not recorded yet, oldest first.
pub type Changes = Arc<Mutex<Vec<Change>>>;

/// Take the changes not recorded yet.
pub fn take(changes: &Changes) -> Vec<Change> {
    std::mem::take(&mut changes.lock().unwrap_or_else(PoisonError::into_inner))
}

/// The most bytes of a path, and of the words for who an exception lets
/// through, that a record keeps.
const PATH_KEPT: usize = 1024;
const WHO_KEPT: usize = 256;

/// A pause or an exception the guards file puts in force.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Held {
    /// What it covers and for whom, which a new end leaves as it is.
    key: String,
    guard: Guard,
    path: Option<String>,
    host: Option<String>,
    to: Option<String>,
    uid: Option<u32>,
    granted: Option<u64>,
    until: u64,
}

impl Held {
    fn target(&self, act: GuardAct) -> Target {
        Target::GuardChange {
            act,
            guard: self.guard,
            path: self.path.clone(),
            host: self.host.clone(),
            to: self.to.clone(),
            uid: self.uid,
            until: model::rfc3339_utc_from_unix_secs(self.until),
        }
    }
}

fn cut(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// Everything `state` puts in force, what has ended by the clock included.
/// An exception held back is never in force, so it is left out.
fn held(state: &GuardState) -> Vec<Held> {
    let f = &state.file;
    let none = Held { key: "pause".into(), guard: Guard::Pause, path: None, host: None, to: None, uid: None, granted: None, until: 0 };
    let pause = f.pause_until_unix.map(|until| Held { until, ..none.clone() });
    let files = f.exceptions.iter().filter(|e| !state.unapplied.iter().any(|u| (u.device, u.inode) == (e.device, e.inode))).map(|e| {
        let who = e.grantee();
        Held {
            key: format!("{}:{}:{who:?}", e.device, e.inode),
            guard: Guard::Exception,
            path: e.path.as_deref().map(|p| cut(p, PATH_KEPT)),
            to: who.ok().map(|w| cut(&w.describe(), WHO_KEPT)),
            uid: e.uid,
            granted: e.granted_unix,
            until: e.expires_unix,
            ..none.clone()
        }
    });
    let hosts = f.hosts.iter().map(|h| Held {
        key: format!("{}:{:?}", h.host, h.grantee()),
        guard: Guard::Exception,
        host: Some(h.host.clone()),
        to: Some(cut(&h.describe(), WHO_KEPT)),
        uid: h.uid,
        granted: h.granted_unix,
        until: h.expires_unix,
        ..none.clone()
    });
    pause.into_iter().chain(files).chain(hosts).collect()
}

/// What was in force at the last look, and what the file says since.
#[derive(Debug, Default)]
pub(super) struct Watch {
    was: Vec<Held>,
    says: Vec<Held>,
    /// Whether the file was read since the last look.
    read: bool,
    /// Whether the file is there and was refused, or could not be read.
    unread: bool,
    /// Whether what the file newly holds was given since the last look: not at
    /// the first, nor at the first after it could not be read.
    followed: bool,
}

impl Watch {
    /// The file was read.
    pub(super) fn read(&mut self, state: &GuardState) {
        self.says = held(state);
        self.unread = matches!(state.source, GuardsSource::Refused | GuardsSource::Unread);
        self.read = true;
    }

    /// What changed by `now`.
    pub(super) fn step(&mut self, now: SystemTime) -> Vec<Change> {
        let secs = now.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        if !std::mem::take(&mut self.read) && self.was.iter().all(|h| h.until > secs) {
            return Vec::new();
        }
        let next: Vec<Held> = self.says.iter().filter(|h| h.until > secs).cloned().collect();
        let was = std::mem::replace(&mut self.was, next);
        let given = if std::mem::replace(&mut self.followed, !self.unread) { GuardAct::Given } else { GuardAct::InForce };
        let early = if self.unread { GuardAct::Unread } else { GuardAct::Ended };
        let gone = was.iter().filter(|h| !self.was.iter().any(|n| n.key == h.key));
        let gone = gone.map(|h| h.target(if h.until <= secs { GuardAct::RanOut } else { early }));
        let new = self.was.iter().filter(|h| !was.contains(h)).map(|h| h.target(given));
        gone.chain(new).map(|t| (now, t)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guards::{Unapplied, parse_in, strict};
    use std::time::Duration;

    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    /// Each change a file's text brings at a time, in few words.
    fn told(w: &mut Watch, text: Option<&str>, now: u64) -> Vec<String> {
        if let Some(t) = text {
            w.read(&parse_in(t, Some("A")).unwrap());
        }
        words(w.step(at(now)), now)
    }

    fn words(changes: Vec<Change>, now: u64) -> Vec<String> {
        changes
            .into_iter()
            .map(|(when, t)| {
                assert_eq!(when, at(now));
                let Target::GuardChange { act, guard, path, host, to, uid, until } = t else { panic!("{t:?}") };
                let what = path.or(host).unwrap_or_default();
                format!("{act:?} {guard:?} {what} {} {} {}", to.unwrap_or_default(), uid.map_or("nobody".into(), |u| u.to_string()), &until[11..19])
            })
            .collect()
    }

    const NONE: &str = r#"{"version": 1}"#;

    #[test]
    fn a_pause_is_told_as_it_is_given_and_as_it_ends_or_runs_out() {
        let paused = |until: u64| format!(r#"{{"version": 1, "pause_until_unix": {until}}}"#);
        let mut w = Watch::default();
        assert!(told(&mut w, Some(NONE), 10).is_empty());
        assert_eq!(told(&mut w, Some(&paused(100)), 11), ["Given Pause   nobody 00:01:40"]);
        assert!(told(&mut w, None, 12).is_empty(), "once");
        assert_eq!(told(&mut w, Some(&paused(200)), 13), ["Given Pause   nobody 00:03:20"], "a later end is a pause given again");
        assert_eq!(told(&mut w, Some(NONE), 14), ["Ended Pause   nobody 00:03:20"]);
        assert_eq!(told(&mut w, Some(&paused(100)), 15).len(), 1);
        assert!(told(&mut w, None, 99).is_empty());
        assert_eq!(told(&mut w, None, 100), ["RanOut Pause   nobody 00:01:40"], "with no change to the file");
        assert!(told(&mut w, Some(NONE), 101).is_empty(), "the command clears it away later");
    }

    #[test]
    fn each_exception_is_told_with_what_it_covers_and_for_whom() {
        let file = |until: u64, granted: u64| {
            format!(
                r#"{{"version": 1, "exceptions": [
                    {{"device": 1, "inode": 2, "expires_unix": {until}, "granted_unix": {granted}, "platform": "com.apple.cat", "path": "/Users/e2/.npmrc", "uid": 502}},
                    {{"device": 1, "inode": 2, "expires_unix": 90, "session": "700.3", "boot": "B", "path": "/Users/e2/.npmrc"}}],
                  "hosts": [{{"host": "docs.example.com", "expires_unix": 50, "kind": "claude_code", "uid": 501}}]}}"#
            )
        };
        let mut w = Watch::default();
        assert!(told(&mut w, Some(NONE), 1).is_empty());
        assert_eq!(
            told(&mut w, Some(&file(60, 1)), 2),
            ["Given Exception /Users/e2/.npmrc the Apple program com.apple.cat 502 00:01:00", "Given Exception docs.example.com every Claude Code session 501 00:00:50"],
            "never one from another boot"
        );
        assert_eq!(told(&mut w, None, 50), ["RanOut Exception docs.example.com every Claude Code session 501 00:00:50"]);
        assert_eq!(told(&mut w, Some(&file(60, 51)), 51).len(), 1, "given again with the same end");
        assert_eq!(told(&mut w, Some(NONE), 52), ["Ended Exception /Users/e2/.npmrc the Apple program com.apple.cat 502 00:01:00"]);
    }

    /// What was given before the daemon started is told as found, and what
    /// ended before then not at all.
    #[test]
    fn what_is_in_force_at_the_start_is_told_as_found() {
        let text = r#"{"version": 1, "pause_until_unix": 20, "exceptions": [{"device": 1, "inode": 2, "expires_unix": 5, "platform": "a"}]}"#;
        assert_eq!(told(&mut Watch::default(), Some(text), 10), ["InForce Pause   nobody 00:00:20"]);
        assert!(told(&mut Watch::default(), Some(text), 20).is_empty());
    }

    /// A file that cannot be read puts nothing in force, which is no one's
    /// act, and nor is its being read again; an exception held back never was.
    #[test]
    fn a_file_refused_and_read_again_is_told_as_no_ones_act() {
        let text = r#"{"version": 1, "pause_until_unix": 90, "exceptions": [{"device": 1, "inode": 2, "expires_unix": 95, "platform": "com.apple.ssh", "path": "/Users/e2/.ssh/id_ed25519"}]}"#;
        let mut state = parse_in(text, None).unwrap();
        state.unapplied = vec![Unapplied { device: 1, inode: 2, reason: "a key" }];
        let mut w = Watch::default();
        w.read(&state);
        assert_eq!(words(w.step(at(1)), 1), ["InForce Pause   nobody 00:01:30"]);
        for (unread, now) in [(strict("a fault"), 2), (GuardState { source: GuardsSource::Refused, ..GuardState::default() }, 20)] {
            w.read(&unread);
            assert_eq!(words(w.step(at(now)), now), ["Unread Pause   nobody 00:01:30"]);
            assert!(words(w.step(at(now + 1)), now + 1).is_empty(), "once");
            w.read(&state);
            assert_eq!(words(w.step(at(now + 2)), now + 2), ["InForce Pause   nobody 00:01:30"]);
        }
        assert_eq!(told(&mut w, Some(NONE), 30), ["Ended Pause   nobody 00:01:30"], "then each is somebody's act again");
        assert_eq!(told(&mut w, Some(r#"{"version": 1, "pause_until_unix": 90}"#), 31), ["Given Pause   nobody 00:01:30"]);
    }

    #[test]
    fn a_long_path_and_a_long_name_are_cut() {
        let mut state = GuardState::default();
        let mut e = crate::guardfile::Entry::new(1, 2, 90, &crate::guardfile::Grantee::Platform("p".repeat(5000)));
        e.path = Some(format!("/{}", "é".repeat(5000)));
        state.file.exceptions.push(e);
        let mut w = Watch::default();
        w.read(&state);
        let got = w.step(at(1));
        let [(_, Target::GuardChange { path: Some(path), to: Some(to), .. })] = &got[..] else { panic!("{got:?}") };
        assert!(path.len() <= PATH_KEPT && path.len() > PATH_KEPT - 2 && to.len() == WHO_KEPT, "{} {}", path.len(), to.len());
    }
}
