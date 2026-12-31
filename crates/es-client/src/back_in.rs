//! A session's own login to this Mac over SSH, kept in the session.
//!
//! sshd's processes are launchd's, so the shell a session gets by signing in
//! to this Mac's own SSH server would be outside every session. When
//! `sshd-session` is about to run a login's first program, the connection it
//! serves is looked for among the sockets the sessions hold: the socket whose
//! two addresses are its own, the other way round, is the connection's other
//! end. The login's process is then put in that session, and what it runs
//! follows. A login from another machine, or by a program in no session,
//! a remote desktop's tunnel or the developer's own, matches none.
//!
//! Not seen: a login that comes back through another machine or a relay in no
//! session, and what `sshd-session` does itself for a login that runs no
//! program (a forwarded port, `internal-sftp`).

use std::net::SocketAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use lineage::Tracker;
use model::{AgentKind, AgentTag, ProcessToken};
use sockets::{Inet, Proto};

/// The most the search takes, well inside an exec's deadline.
const SEARCH: Duration = Duration::from_millis(500);

/// The most sockets read of one process: more than the descriptors one is
/// given leave to open by default.
const SOCKETS: usize = 65_536;

/// Whether an exec is a login's first program: `prior`, the image it
/// replaces, is Apple's `sshd-session`, and `next` is not sshd's own.
pub fn login_runs(prior: (&str, bool), next: (&str, bool)) -> bool {
    let own = |(id, platform): (&str, bool)| platform && lineage::SSHD_OWN.contains(&id);
    prior.1 && prior.0 == lineage::SSHD_OWN[0] && !own(next)
}

/// Puts `prior`, a fork of sshd-session about to run a login's program, in
/// the session that made the login's connection, if one did.
/// `served_by` is its parent, the sshd-session process that serves the
/// connection. One already in a session that is no remote login's is left.
pub fn keep(tracker: &Mutex<Tracker>, prior: ProcessToken, served_by: Option<ProcessToken>) {
    let holders: Vec<(i32, AgentTag)> = {
        let tracker = lock(tracker);
        let placed = tracker.placed(prior.key).flatten();
        if placed.is_some_and(|t| t.kind != AgentKind::Remote) {
            return;
        }
        let sessions = tracker.in_sessions().filter(|(_, t)| t.kind != AgentKind::Remote);
        sessions.filter_map(|(k, t)| Some((i32::try_from(k.pid).ok()?, t.clone()))).collect()
    };
    if holders.is_empty() {
        return;
    }
    let until = Instant::now() + SEARCH;
    let held = |pid: i32| connections(&sockets::internet_of(pid, SOCKETS, 0, &mut std::collections::HashSet::new()));
    let mut served: Vec<_> = [Some(prior), served_by].into_iter().flatten().filter_map(|t| i32::try_from(t.key.pid).ok()).collect();
    served.dedup();
    let served: Vec<_> = served.into_iter().flat_map(held).collect();
    match other_end(&served, &holders, &held, &|| Instant::now() >= until) {
        Found::In(tag) => {
            let kept = lock(tracker).retag(prior.key, Some(tag.clone()));
            model::stderr_line!("guardd: an SSH login to this Mac was made from session {}: what it runs is {}.", tag.session, if kept { "in that session" } else { "not known, so in no session" });
        }
        Found::None => {}
        Found::Late => model::stderr_line!("guardd: whether a session made an SSH login to this Mac could not be read in time: its program is taken for no session's."),
    }
}

fn lock(tracker: &Mutex<Tracker>) -> MutexGuard<'_, Tracker> {
    tracker.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A process's TCP connections: this end, and the other.
fn connections(holding: &sockets::Holding) -> Vec<(SocketAddr, SocketAddr)> {
    let connected = |s: &Inet| s.proto == Proto::Tcp && !s.listening && s.local.port() != 0 && s.foreign.port() != 0;
    holding.sockets.iter().map(|(_, s)| s).filter(|s| connected(s)).map(|s| (plain(s.local), plain(s.foreign))).collect()
}

/// An address without what differs between a connection's two ends: an IPv4
/// address held by an IPv6 socket, and an IPv6 address's scope.
fn plain(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

#[derive(Debug, PartialEq, Eq)]
enum Found {
    In(AgentTag),
    None,
    /// The time ran out with processes unread.
    Late,
}

/// The session of the first of `holders` that holds the other end of one of
/// the connections `served`.
fn other_end(served: &[(SocketAddr, SocketAddr)], holders: &[(i32, AgentTag)], held: &dyn Fn(i32) -> Vec<(SocketAddr, SocketAddr)>, late: &dyn Fn() -> bool) -> Found {
    if served.is_empty() {
        return Found::None;
    }
    for (pid, tag) in holders {
        if late() {
            return Found::Late;
        }
        if held(*pid).iter().any(|(local, foreign)| served.contains(&(*foreign, *local))) {
            return Found::In(tag.clone());
        }
    }
    Found::None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag(session: &str) -> AgentTag {
        AgentTag { kind: AgentKind::ClaudeCode, session: session.into(), root_token: ProcessToken::for_test(800, 2), outer: None }
    }

    fn pair(a: &str, b: &str) -> (SocketAddr, SocketAddr) {
        (a.parse().unwrap(), b.parse().unwrap())
    }

    #[test]
    fn only_a_logins_first_program_is_looked_at() {
        let (session, auth) = ("com.apple.sshd-session", "com.apple.sshd-auth");
        assert!(login_runs((session, true), ("com.apple.zsh", true)));
        assert!(login_runs((session, true), ("", false)));
        assert!(login_runs((session, true), (auth, false)), "one that only claims the name");
        assert!(!login_runs((session, true), (auth, true)));
        assert!(!login_runs((session, false), ("com.apple.zsh", true)), "an ad hoc sshd-session");
        assert!(!login_runs(("com.apple.zsh", true), ("com.apple.ls", true)));
    }

    #[test]
    fn the_session_that_holds_the_other_end_is_found() {
        let served = [pair("127.0.0.1:22", "127.0.0.1:50000")];
        let holders = [(10, tag("10.1")), (11, tag("11.1"))];
        let ours = |pid: i32| match pid {
            10 => vec![pair("192.0.2.4:50000", "192.0.2.9:22")],
            _ => vec![pair("127.0.0.1:50000", "127.0.0.1:22")],
        };
        let never = || false;
        assert_eq!(other_end(&served, &holders, &ours, &never), Found::In(tag("11.1")));
        assert_eq!(other_end(&served, &holders[..1], &ours, &never), Found::None, "another connection's port alone");
        assert_eq!(other_end(&served, &[], &ours, &never), Found::None);
        assert_eq!(other_end(&[], &holders, &ours, &never), Found::None);
        let same_side = |_| vec![served[0]];
        assert_eq!(other_end(&served, &holders, &same_side, &never), Found::None, "the server's own end is not the other");
        assert_eq!(other_end(&served, &holders, &ours, &|| true), Found::Late);
    }

    /// Over both families, with a server listening on `::`, whose sockets for
    /// IPv4 are IPv6 ones.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_real_connections_ends_match() {
        use std::net::{TcpListener, TcpStream};
        let server = TcpListener::bind("[::]:0").unwrap();
        let port = server.local_addr().unwrap().port();
        for to in ["127.0.0.1", "::1"] {
            let client = TcpStream::connect((to, port)).unwrap();
            let (served, _) = server.accept().unwrap();
            let all = connections(&sockets::internet_of(std::process::id() as i32, SOCKETS, 0, &mut std::collections::HashSet::new()));
            let (local, foreign) = (plain(served.local_addr().unwrap()), plain(served.peer_addr().unwrap()));
            assert!(all.contains(&(local, foreign)), "{to}: the server's end: {all:?}");
            assert_eq!(other_end(&[(local, foreign)], &[(1, tag("1.1"))], &|_| all.clone(), &|| false), Found::In(tag("1.1")), "{to}");
            drop(client);
        }
    }
}
