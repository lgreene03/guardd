//! Whether the sockets of Guard's daemons are at their paths, for `guard
//! status`: a daemon that could not listen runs on without its socket and
//! says why only in its own log.

use std::fs;
use std::os::unix::fs::FileTypeExt;
use std::path::Path;

/// `guard-broker`'s job, as the installer places it.
pub const BROKER_JOB: &str = "/Library/LaunchDaemons/local.guard.broker.plist";

/// Each socket guardd's configuration `config` and `guard-broker`'s job
/// (`broker_job`, installed or not) call for, with what is lost while it is
/// missing. A configuration that cannot be read calls for none of guardd's.
pub fn expected(config: Option<&serde_json::Value>, broker_job: bool) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    if let Some(c) = config {
        if let Some(p) = c.get("control_socket").and_then(serde_json::Value::as_str) {
            out.push((p.to_owned(), "guardd's control socket, so the agents' hooks, the block notifier and guard exposure cannot reach guardd"));
        }
        if let Some(p) = c.pointer("/ssh_agent/socket").and_then(serde_json::Value::as_str) {
            out.push((p.to_owned(), "the SSH agent proxy's answer socket, so the proxy judges every connection as an agent session's"));
        }
        if c.get("broker").and_then(serde_json::Value::as_bool).unwrap_or(true) {
            out.push((control::broker::SOCKET.to_owned(), "guardd's answer socket for guard-broker, so guard-broker refuses every request"));
        }
    }
    if broker_job {
        out.push((broker_wire::socket::SOCKET.to_owned(), "guard-broker's socket, so guard-cred cannot ask for a credential"));
    }
    out
}

/// A line for each socket of `expected` that `is_socket` does not find.
pub fn missing(expected: &[(String, &str)], is_socket: impl Fn(&Path) -> bool) -> Vec<String> {
    expected
        .iter()
        .filter(|(p, _)| !is_socket(Path::new(p)))
        .map(|(p, what)| format!("Socket missing: {p}, {what}. Its daemon's log says why."))
        .collect()
}

/// Whether a socket is at `path` itself.
pub fn is_socket(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// guardd's configuration calls for its control socket, the SSH agent
    /// proxy's answer socket and the broker's answer socket where it names
    /// them, the broker's unless turned off; `guard-broker`'s job calls for
    /// its own. Only those missing are said, each with what is lost.
    #[test]
    fn each_socket_called_for_and_missing_is_said() {
        let full = serde_json::json!({"control_socket": "/var/run/guard/guardd.sock", "ssh_agent": {"socket": "/var/run/guard/agent.sock"}});
        let paths = |c: Option<&serde_json::Value>, job| expected(c, job).into_iter().map(|(p, _)| p).collect::<Vec<_>>();
        assert_eq!(paths(Some(&full), true), ["/var/run/guard/guardd.sock", "/var/run/guard/agent.sock", control::broker::SOCKET, broker_wire::socket::SOCKET]);
        assert_eq!(paths(Some(&serde_json::json!({"broker": false})), false), Vec::<String>::new(), "the broker turned off");
        assert_eq!(paths(None, true), [broker_wire::socket::SOCKET], "a configuration that cannot be read");
        let lines = missing(&expected(Some(&full), true), |p| p != Path::new(control::broker::SOCKET));
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with(&format!("Socket missing: {}, guardd's answer socket for guard-broker", control::broker::SOCKET)), "{lines:?}");
        assert!(policy::tamper::is_guard(BROKER_JOB));
        let dir = std::env::temp_dir().join(format!("gds-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("folder")).unwrap();
        let _l = std::os::unix::net::UnixListener::bind(dir.join("s.sock")).unwrap();
        assert!(is_socket(&dir.join("s.sock")));
        assert!(!is_socket(&dir.join("folder")) && !is_socket(&dir.join("none")));
        let _ = fs::remove_dir_all(&dir);
    }
}
