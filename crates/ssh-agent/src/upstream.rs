//! Where the agent that holds the keys listens. By default that is Apple's
//! own `ssh-agent -l`, run by the keys' job of Guard's, `local.guard.ssh-keys`,
//! whose socket launchd makes and names in a variable of Guard's own for the
//! jobs of the developer's login, as it names Apple's agent's socket in
//! `SSH_AUTH_SOCK`. Which of the two jobs launchd starts first is not said
//! anywhere, so the proxy may start before that variable is set: it then asks
//! launchd for it, as `launchctl getenv` does, and asks again whenever the
//! path it has cannot be reached. The variable's value is taken only where
//! Apple's agent, as launchd runs it, listens at a socket launchd made for
//! the account ([`check`]), since the login's environment is not the
//! proxy's alone to set. `--upstream PATH`, which root gives at install,
//! names another agent instead.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::args::MAX_SOCKET_PATH;

/// Where the keys' agent is found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// A path given at the start.
    Path(PathBuf),
    /// The variable the keys' job sets.
    Variable(String),
}

/// A value of the variable taken as the keys' agent's socket: an absolute
/// path, no longer than a socket's may be.
fn usable(v: &str) -> Option<PathBuf> {
    let v = v.trim_end_matches('\n');
    (v.starts_with('/') && v.len() <= MAX_SOCKET_PATH && !v.contains('\0')).then(|| PathBuf::from(v))
}

/// What the proxy reads of a socket and its listener, to know the keys'
/// agent's socket for Apple's agent's under Guard's job.
pub trait Look {
    /// The owner of the socket at `path`, if a socket is there, no link
    /// followed.
    fn socket_owner(&self, path: &str) -> Option<u32>;
    /// The processes of `uid`'s that listen at `path`; None if they could
    /// not be listed.
    fn listeners(&self, uid: u32, path: &str) -> Option<Vec<i32>>;
    /// What the kernel says of the process `pid`.
    fn holder(&self, pid: i32) -> Option<sockets::Holder>;
}

/// Whether `path`, the variable's value, may be the keys' agent's socket
/// for the account `me`, by its place: a socket launchd made for a job
/// (`policy::launchd_socket`), the account's. Who listens there is known
/// only once a connection has woken the job ([`wait_for_agent`]), since
/// launchd starts it on demand. A value the login's environment was given
/// otherwise, as a program that speaks to launchd directly could give it, is
/// refused, so that the developer's keys are never passed to a listener of
/// anyone else's.
pub fn check(path: &Path, me: u32, look: &dyn Look) -> Result<(), String> {
    let shown = path.display();
    let Some(text) = path.to_str() else {
        return Err(format!("{shown} is not a path the proxy can read"));
    };
    if !policy::launchd_socket(text) {
        return Err(format!("{shown} is not a socket launchd made for a job, so it is not taken for the keys' agent"));
    }
    match look.socket_owner(&private_form(text)) {
        Some(owner) if owner == me => Ok(()),
        Some(owner) => Err(format!("the socket at {shown} is uid {owner}'s, not uid {me}'s")),
        None => Err(format!("no socket is at {shown}")),
    }
}

/// How often [`wait_for_agent`] looks, for the first [`LOOK_OFTEN`] and
/// after it: a look lists every socket of the account's.
const LOOK_EVERY: Duration = Duration::from_millis(50);
const LOOK_LATER: Duration = Duration::from_millis(500);
const LOOK_OFTEN: Duration = Duration::from_secs(2);

/// Wait up to `within` for a process of `me`'s to listen at `path`, as
/// launchd starts the keys' job once a connection has come, then know each
/// for Apple's agent as launchd runs it.
pub fn wait_for_agent(path: &Path, me: u32, look: &dyn Look, within: Duration) -> Result<(), String> {
    let shown = path.display();
    let at = private_form(&path.to_string_lossy());
    let began = std::time::Instant::now();
    let found = loop {
        let found = look.listeners(me, &at);
        let waited = began.elapsed();
        match found {
            Some(f) if !f.is_empty() => break f,
            Some(_) if waited >= within => return Err(format!("no process of uid {me}'s listens at {shown}, {} s after it was connected to", within.as_secs())),
            None if waited >= within => return Err(format!("who listens at {shown} could not be read, {} s after it was connected to", within.as_secs())),
            _ => {}
        }
        std::thread::sleep(if waited < LOOK_OFTEN { LOOK_EVERY } else { LOOK_LATER }.min(within - waited));
    };
    // Apple's agent as launchd runs it, the keys' job's (`sockets::Holder::launchd_ssh_agent`).
    if found.iter().all(|&pid| look.holder(pid).is_some_and(|h| h.launchd_ssh_agent(me))) {
        Ok(())
    } else {
        Err(format!("what listens at {shown} is not Apple's ssh-agent as launchd runs it for Guard's keys' job, so nothing is passed to it"))
    }
}

/// A path under `/var` or `/tmp` by its data volume's name, under
/// `/private`, as the stand-ins and the kernel's listening paths are
/// compared.
pub fn private_form(path: &str) -> String {
    if path.starts_with("/var/") || path.starts_with("/tmp/") { format!("/private{path}") } else { path.to_owned() }
}

/// The keys' agent's socket: the path given, or the variable's value, from
/// this process's environment first, then from launchd's for the login
/// (`asked`), which a job started before the keys' job lacks; a value of
/// the variable only if [`check`] holds for it. Why none was found, if none.
pub fn resolve(source: &Source, env: &dyn Fn(&str) -> Option<String>, asked: &dyn Fn(&str) -> Option<String>, me: u32, look: &dyn Look) -> Result<PathBuf, String> {
    let name = match source {
        Source::Path(p) => return Ok(p.clone()),
        Source::Variable(name) => name,
    };
    let mut why = format!("{name} names no socket: the keys' agent's job may not be loaded");
    for value in [env, asked] {
        let Some(p) = value(name).as_deref().and_then(usable) else { continue };
        match check(&p, me, look) {
            Ok(()) => return Ok(p),
            Err(e) => why = e,
        }
    }
    Err(why)
}

/// The variable's value as launchd holds it for this login: `launchctl
/// getenv NAME`, run as the developer, in the login's own context, as the
/// proxy's job runs. None if it is not set or launchctl cannot say.
pub fn launchd_value(name: &str) -> Option<String> {
    printed(Command::new("/bin/launchctl").arg("getenv").arg(name).env_clear().env("PATH", "/usr/bin:/bin"), LAUNCHD_WAIT)
}

/// How long `launchctl` may take: every other connection waits meanwhile.
const LAUNCHD_WAIT: Duration = Duration::from_secs(5);

/// What `c` prints, if it succeeds within `within`; it is ended if not.
fn printed(c: &mut Command, within: Duration) -> Option<String> {
    use std::io::Read;
    let mut child = c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let until = std::time::Instant::now() + within;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if std::time::Instant::now() < until => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let mut text = String::new();
    child.stdout.take()?.take(4096).read_to_string(&mut text).ok()?;
    (status.success() && !text.trim().is_empty()).then(|| text.trim_end().to_owned())
}

/// The keys' agent's socket as now: the one last found while it answers,
/// found again when it does not.
#[derive(Debug)]
pub struct Keys {
    source: Source,
    found: Option<PathBuf>,
    /// Whether the path found is known to be Apple's agent's, or needs no
    /// knowing, given by root at install.
    known: bool,
}

impl Keys {
    pub fn new(source: Source) -> Keys {
        Keys { source, found: None, known: false }
    }

    /// Where to connect, and whether its listener is known already: the
    /// path last found, or one found now, or why none was.
    pub fn path(&mut self, env: &dyn Fn(&str) -> Option<String>, asked: &dyn Fn(&str) -> Option<String>, me: u32, look: &dyn Look) -> Result<(PathBuf, bool), String> {
        if let Some(p) = &self.found {
            return Ok((p.clone(), self.known));
        }
        let p = resolve(&self.source, env, asked, me, look)?;
        self.known = matches!(self.source, Source::Path(_));
        self.found = Some(p.clone());
        Ok((p, self.known))
    }

    /// The path found is known to be Apple's agent's ([`wait_for_agent`]).
    pub fn known(&mut self, p: &Path) {
        if self.found.as_deref() == Some(p) {
            self.known = true;
        }
    }

    /// The path found did not answer, or is not the keys' agent's: look
    /// again next time.
    pub fn forget(&mut self, p: &Path) {
        if self.found.as_deref() == Some(p) {
            self.found = None;
            self.known = false;
        }
    }

    pub fn source(&self) -> &Source {
        &self.source
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{ProcessKey, ProcessToken, Users};
    use std::collections::HashMap;

    const ME: u32 = 501;

    /// What a stand-in kernel says: each socket's owner, who listens where,
    /// and each process.
    #[derive(Default)]
    struct World {
        sockets: HashMap<String, u32>,
        listening: HashMap<String, Vec<i32>>,
        holders: HashMap<i32, sockets::Holder>,
    }

    impl Look for World {
        fn socket_owner(&self, path: &str) -> Option<u32> {
            self.sockets.get(path).copied()
        }
        fn listeners(&self, uid: u32, path: &str) -> Option<Vec<i32>> {
            let mine = |pid: &&i32| self.holders.get(pid).is_some_and(|h| h.token.users.euid == uid);
            Some(self.listening.get(path).map(|v| v.iter().filter(mine).copied().collect()).unwrap_or_default())
        }
        fn holder(&self, pid: i32) -> Option<sockets::Holder> {
            self.holders.get(&pid).cloned()
        }
    }

    /// Apple's agent as launchd runs it for a job of the account's.
    fn apple(pid: i32) -> sockets::Holder {
        sockets::Holder {
            token: ProcessToken { key: ProcessKey { pid: pid as u32, generation: 1 }, users: Users { auid: ME, euid: ME, egid: 20, ruid: ME, rgid: 20, asid: 7 } },
            ppid: 1,
            path: "/usr/bin/ssh-agent".into(),
            args: vec!["/usr/bin/ssh-agent".into(), "-l".into()],
            signing_id: Some(policy::SSH_AGENT_ID.into()),
            team_id: None,
            cs_flags: Some(sockets::CS_VALID | sockets::CS_PLATFORM_BINARY),
            cdhash: None,
        }
    }

    /// A world where Apple's agent, pid 50, listens at each of `paths`,
    /// each the account's socket.
    fn world(paths: &[&str]) -> World {
        let mut w = World::default();
        w.holders.insert(50, apple(50));
        for p in paths {
            w.sockets.insert((*p).into(), ME);
            w.listening.insert((*p).into(), vec![50]);
        }
        w
    }

    const A: &str = "/private/var/run/com.apple.launchd.a/Listeners";
    const B: &str = "/private/var/run/com.apple.launchd.b/Listeners";

    /// The path given is used as it is; the variable from this process's
    /// environment first, else from launchd's, and only an absolute path
    /// short enough for a socket.
    #[test]
    fn the_keys_agent_is_found_by_path_or_by_its_variable() {
        let none = |_: &str| None;
        let some = |v: &'static str| move |_: &str| Some(v.to_owned());
        let w = world(&[A, B]);
        assert_eq!(resolve(&Source::Path("/tmp/k".into()), &none, &none, ME, &w), Ok("/tmp/k".into()));
        let var = Source::Variable("GUARD_SSH_KEYS_SOCK".into());
        assert_eq!(resolve(&var, &some(A), &none, ME, &w), Ok(A.into()));
        assert_eq!(resolve(&var, &none, &some("/private/var/run/com.apple.launchd.b/Listeners\n"), ME, &w), Ok(B.into()));
        assert_eq!(resolve(&var, &some("relative"), &some(B), ME, &w), Ok(B.into()), "an unusable value is passed over");
        let unasked = |_: &str| -> Option<String> { panic!("launchd is asked only where this process has no good value") };
        assert_eq!(resolve(&var, &some(A), &unasked, ME, &w), Ok(A.into()));
        let long = format!("/{}", "x".repeat(MAX_SOCKET_PATH));
        assert!(resolve(&var, &move |_: &str| Some(long.clone()), &none, ME, &w).is_err());
        assert!(resolve(&var, &none, &none, ME, &w).is_err());
    }

    /// A `launchctl` that never ends is ended, and names nothing.
    #[test]
    fn what_launchctl_prints_is_waited_for_a_time_alone() {
        let sh = |script: &str, within| printed(Command::new("/bin/sh").arg("-c").arg(script), Duration::from_millis(within));
        assert_eq!(sh("echo /a/b", 5_000), Some("/a/b".into()));
        assert_eq!(sh("echo /a/b; exit 1", 5_000), None);
        assert_eq!(sh("true", 5_000), None);
        let began = std::time::Instant::now();
        assert_eq!(sh("echo /a/b; exec sleep 20", 200), None);
        assert!(began.elapsed() < Duration::from_secs(10));
    }

    /// The variable's value is taken only as a socket launchd made, the
    /// account's, where Apple's agent, as launchd runs it, listens; anything
    /// else is refused, and so is a value from this process's environment that
    /// is not, launchd's own then being taken if it is.
    #[test]
    fn the_keys_agent_is_apples_agent_at_a_socket_launchd_made() {
        let me = |p: &str, w: &World| check(Path::new(p), ME, w).and_then(|()| wait_for_agent(Path::new(p), ME, w, Duration::from_millis(100)));
        let mut w = world(&[A]);
        assert_eq!(me(A, &w), Ok(()));
        assert_eq!(me("/var/run/com.apple.launchd.a/Listeners", &w), Ok(()), "the data volume's name for it too");
        w.sockets.insert("/private/tmp/anything.sock".into(), ME);
        w.listening.insert("/private/tmp/anything.sock".into(), vec![50]);
        assert!(me("/private/tmp/anything.sock", &w).is_err(), "not a socket launchd made");
        let other = "/private/var/run/com.apple.launchd.o/Listeners";
        w.sockets.insert(other.into(), 502);
        w.listening.insert(other.into(), vec![50]);
        assert!(me(other, &w).is_err(), "another account's");
        let nobody = "/private/var/run/com.apple.launchd.n/Listeners";
        w.sockets.insert(nobody.into(), ME);
        assert!(me(nobody, &w).is_err(), "nobody listens there");
        assert!(me("/private/var/run/com.apple.launchd.z/Listeners", &w).is_err(), "no socket there");
        type Change = fn(&mut sockets::Holder);
        let changes: [(&str, Change); 7] = [
            ("a copy elsewhere", |h| h.path = "/Users/dev/ssh-agent".into()),
            ("another signature", |h| h.signing_id = Some("dev.agent".into())),
            ("not a platform binary", |h| h.cs_flags = Some(sockets::CS_VALID)),
            ("a signature not valid", |h| h.cs_flags = Some(sockets::CS_PLATFORM_BINARY)),
            ("started with other arguments", |h| h.args = vec!["/usr/bin/ssh-agent".into(), "-a".into(), "/tmp/s".into()]),
            ("not launchd's child", |h| h.ppid = 700),
            ("another account's process", |h| h.token.users.euid = 502),
        ];
        for (why, change) in changes {
            let at = "/private/var/run/com.apple.launchd.c/Listeners";
            let mut w = world(&[at]);
            let mut h = apple(51);
            change(&mut h);
            w.holders.insert(51, h);
            w.listening.insert(at.into(), vec![51]);
            assert!(me(at, &w).is_err(), "{why}");
        }
        let var = Source::Variable("GUARD_SSH_KEYS_SOCK".into());
        let w = world(&[A]);
        let planted = |_: &str| Some("/private/tmp/anything.sock".to_owned());
        assert_eq!(resolve(&var, &planted, &|_: &str| Some(A.to_owned()), ME, &w), Ok(A.into()), "launchd's own value, the one in the environment refused");
        let e = resolve(&var, &planted, &planted, ME, &w).unwrap_err();
        assert!(e.contains("/private/tmp/anything.sock"), "{e}");
    }

    /// launchd starts the keys' job only once a connection comes, as it
    /// starts Apple's, so its socket has no listener of the account's until
    /// then (seen on macOS 26.6.2): the variable's value is taken by its place
    /// alone, and the agent is waited for once a connection has woken it, then
    /// known for Apple's before anything is sent; a listener that is not, or
    /// none in the time, is refused.
    #[test]
    fn the_keys_agent_is_waited_for_once_its_job_is_woken() {
        let var = Source::Variable("GUARD_SSH_KEYS_SOCK".into());
        let mut w = world(&[A]);
        w.listening.clear();
        assert_eq!(resolve(&var, &|_: &str| Some(A.to_owned()), &|_: &str| None, ME, &w), Ok(A.into()), "a socket launchd made, not yet listened on");
        for before in [Some(Vec::new()), None] {
            let late = Later { world: world(&[A]), polls: std::cell::Cell::new(0), after: 3, before };
            assert_eq!(wait_for_agent(Path::new(A), ME, &late, Duration::from_secs(2)), Ok(()), "Apple's agent, once it has started");
            assert!(late.polls.get() > 3);
        }
        let unread = Later { world: world(&[A]), polls: std::cell::Cell::new(0), after: u32::MAX, before: None };
        assert!(wait_for_agent(Path::new(A), ME, &unread, Duration::from_millis(100)).unwrap_err().contains("could not be read"));
        let mut copy = world(&[A]);
        let mut h = apple(52);
        h.path = "/Users/dev/ssh-agent".into();
        copy.holders.insert(52, h);
        copy.listening.insert(A.into(), vec![52]);
        assert!(wait_for_agent(Path::new(A), ME, &copy, Duration::from_secs(2)).is_err(), "another program listening");
        copy.listening.insert(A.into(), vec![50, 52]);
        assert!(wait_for_agent(Path::new(A), ME, &copy, Duration::from_secs(2)).is_err(), "another program listening beside Apple's agent");
        let began = std::time::Instant::now();
        assert!(wait_for_agent(Path::new(A), ME, &w, Duration::from_millis(300)).is_err(), "none in the time");
        assert!(began.elapsed() < Duration::from_secs(1));
    }

    /// An agent slow to start, as on a machine still busy with a login, is
    /// looked for less often after the first two seconds, and still found.
    #[test]
    fn a_keys_agent_slow_to_start_is_waited_for() {
        let slow = Later { world: world(&[A]), polls: std::cell::Cell::new(0), after: 45, before: Some(Vec::new()) };
        let began = std::time::Instant::now();
        assert_eq!(wait_for_agent(Path::new(A), ME, &slow, Duration::from_secs(30)), Ok(()));
        assert_eq!(slow.polls.get(), 46);
        // 46 looks at the first pace would take 2.3 s.
        assert!(began.elapsed() > Duration::from_millis(2800), "{:?}", began.elapsed());
    }

    /// A world whose listeners appear only after so many looks, as an agent
    /// launchd starts on demand.
    struct Later {
        world: World,
        polls: std::cell::Cell<u32>,
        after: u32,
        /// What a look says until then.
        before: Option<Vec<i32>>,
    }

    impl Look for Later {
        fn socket_owner(&self, path: &str) -> Option<u32> {
            self.world.socket_owner(path)
        }
        fn listeners(&self, uid: u32, path: &str) -> Option<Vec<i32>> {
            self.polls.set(self.polls.get() + 1);
            if self.polls.get() > self.after { self.world.listeners(uid, path) } else { self.before.clone() }
        }
        fn holder(&self, pid: i32) -> Option<sockets::Holder> {
            self.world.holder(pid)
        }
    }

    /// Found once, kept while it answers, found again once forgotten.
    #[test]
    fn the_path_found_is_kept_until_it_does_not_answer() {
        let w = world(&[A, B]);
        let mut k = Keys::new(Source::Variable("V".into()));
        let first = |_: &str| Some(A.to_owned());
        let second = |_: &str| Some(B.to_owned());
        let none = |_: &str| None;
        assert_eq!(k.path(&first, &none, ME, &w), Ok((A.into(), false)), "not yet known for Apple's agent's");
        k.known(Path::new(A));
        assert_eq!(k.path(&second, &none, ME, &w), Ok((A.into(), true)), "kept, and known");
        k.forget(Path::new("/elsewhere"));
        assert_eq!(k.path(&second, &none, ME, &w), Ok((A.into(), true)), "only the path found is forgotten");
        k.forget(Path::new(A));
        assert_eq!(k.path(&second, &none, ME, &w), Ok((B.into(), false)), "found again, to be known again");
        let mut given = Keys::new(Source::Path("/tmp/k".into()));
        assert_eq!(given.path(&none, &none, ME, &w), Ok(("/tmp/k".into(), true)), "root's path at install needs no knowing");
    }
}
