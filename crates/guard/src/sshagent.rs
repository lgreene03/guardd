//! What `guard status` says of Guard's SSH agent on macOS: whether each
//! login's `SSH_AUTH_SOCK`, read in that login's own context, names Guard's
//! proxy, since which of two jobs launchd lets set it is not documented and
//! a job of the developer's own can take it, and whether guardd's
//! configuration puts that account behind the proxy at all; and, with
//! Remote Login on and the footholds `remote` switch not refused, that a far
//! side reached through a socket a session's `ssh` forwards to the proxy
//! could sign in to this Mac.

/// The proxy's job file, as the installer writes it.
pub const PROXY_JOB: &str = "/Library/LaunchAgents/local.guard.ssh-agent.plist";

/// Guard's proxy, as installed.
pub const PROXY: &str = "/Library/Application Support/Guard/bin/guard-ssh-agent";

/// One login, as read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Login {
    pub uid: u32,
    /// `SSH_AUTH_SOCK` in its launchd context; None if it names nothing.
    pub sock: Option<String>,
    /// Whether Guard's proxy listens at that path; None if it could not be
    /// read.
    pub proxy: Option<bool>,
}

/// The footholds `remote` switch, as guardd's configuration sets it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Remote {
    Off,
    /// An SSH login is a session whose reads are told, not refused.
    Told,
    /// An SSH login is a session whose reads are refused.
    Refused,
}

/// What was read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    pub installed: bool,
    pub logins: Vec<Login>,
    /// Whether Remote Login is on, by launchd's override for `sshd`; None
    /// if it could not be read.
    pub remote_login: Option<bool>,
    /// The footholds `remote` switch in guardd's configuration.
    pub remote_switch: Remote,
    /// The accounts guardd's configuration puts behind the proxy; None if
    /// it could not be read.
    pub fronted: Option<Vec<u32>>,
    /// Whether this runs as root, which reads every login's context.
    pub root: bool,
}

/// `guard status`'s lines for the SSH agent; none where it is not
/// installed.
pub fn lines(f: &Facts) -> Vec<String> {
    if !f.installed {
        return Vec::new();
    }
    let mut out = Vec::new();
    for l in &f.logins {
        let uid = l.uid;
        out.push(match (&l.sock, l.proxy) {
            (None, _) if f.root => format!(
                "SSH agent: uid {uid}'s login sets no SSH_AUTH_SOCK, so its sessions find no agent; log out and in, so that Guard's SSH agent's job sets it."
            ),
            (None, _) => "SSH agent: SSH_AUTH_SOCK is not set in this login's launchd context, as in an SSH login, so which agent the Mac's logins name is not known here; run guard status in a terminal at the Mac, or sudo guard status, which reads each login's.".to_owned(),
            (Some(_), Some(true)) => match &f.fronted {
                Some(accounts) if accounts.contains(&uid) => format!(
                    "SSH agent: uid {uid}'s login names Guard's SSH agent in SSH_AUTH_SOCK, so a session's ssh signs in through it, its forwarding refused (rule R-007)."
                ),
                Some(_) => format!(
                    "SSH agent: uid {uid}'s login names Guard's SSH agent in SSH_AUTH_SOCK, but guardd's configuration does not put uid {uid}'s agent behind it, so its sessions' forwarding is not refused: a session's ssh may use the agent as without Guard's SSH agent (rule R-007). Guard's SSH agent fronts the developer named at install."
                ),
                None => format!(
                    "SSH agent: uid {uid}'s login names Guard's SSH agent in SSH_AUTH_SOCK; whether guardd's configuration puts uid {uid}'s agent behind it could not be read."
                ),
            },
            (Some(s), Some(false)) => format!(
                "WARNING: SSH agent: uid {uid}'s login names {s} in SSH_AUTH_SOCK, not Guard's SSH agent, so a session's ssh started from it is refused that agent and signs in without your keys. Log out and in; if it still names another, a job of your own in ~/Library/LaunchAgents may set SSH_AUTH_SOCK after Guard's."
            ),
            (Some(s), None) => format!(
                "SSH agent: uid {uid}'s login names {s} in SSH_AUTH_SOCK; whether Guard's SSH agent listens there could not be read."
            ),
        });
    }
    if f.remote_login == Some(true) {
        match f.remote_switch {
            Remote::Off => out.push(
                "WARNING: SSH agent: Remote Login is on, so a far side that a session's ssh reaches through a socket it forwards to Guard's SSH agent could sign in to this Mac with one of your keys, to a shell in no session. Turning Remote Login off in System Settings, or the footholds remote switch (guard-setup install --remote-sessions refused), closes it.".to_owned(),
            ),
            Remote::Told => out.push(
                "WARNING: SSH agent: Remote Login is on and the footholds remote switch is told, so a far side that a session's ssh reaches through a socket it forwards to Guard's SSH agent could sign in to this Mac with one of your keys, to a remote session whose reads of your files are told, not refused. Turning Remote Login off in System Settings, or guard-setup install --remote-sessions refused, closes it.".to_owned(),
            ),
            Remote::Refused => {}
        }
    }
    out
}

/// What `guard status` reads, as the account running it: every logged-in
/// account's login through `launchctl asuser` where it runs as root, else
/// its own, `launchctl getenv` in its own context; who listens at each path
/// from the account's own sockets (`sockets::unix_listeners`); Remote Login
/// by launchd's override for `sshd`; the remote switch from guardd's
/// configuration.
#[cfg(target_os = "macos")]
pub fn read() -> Facts {
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    let root = me == 0;
    let uids = if root { logged_in() } else { vec![me] };
    let logins = uids
        .into_iter()
        .map(|uid| {
            let sock = auth_sock(uid, root);
            let proxy = sock.as_deref().and_then(|s| proxy_at(uid, s));
            Login { uid, sock, proxy }
        })
        .collect();
    let remote_login = crate::network::read_overrides().and_then(|o| o.iter().find(|(label, _)| label == "com.openssh.sshd").map(|(_, on)| *on));
    Facts {
        installed: std::path::Path::new(PROXY_JOB).exists(),
        logins,
        remote_login,
        remote_switch: remote_switch(control::paths::CONFIG),
        fronted: fronted(control::paths::CONFIG),
        root,
    }
}

/// The accounts logged in at the Mac: the console's, and every one with a
/// login window, as the installer finds them.
#[cfg(target_os = "macos")]
fn logged_in() -> Vec<u32> {
    use std::os::unix::fs::MetadataExt;
    let mut uids: Vec<u32> = std::fs::metadata("/dev/console").map(|m| vec![m.uid()]).unwrap_or_default();
    if let Ok(out) = std::process::Command::new("/bin/ps").args(["-axo", "uid=,comm="]).output() {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let mut w = line.split_whitespace();
            if let (Some(uid), Some(comm)) = (w.next().and_then(|u| u.parse().ok()), w.next())
                && comm.ends_with("loginwindow")
            {
                uids.push(uid);
            }
        }
    }
    uids.retain(|&u| u > 0);
    uids.sort_unstable();
    uids.dedup();
    uids
}

/// `SSH_AUTH_SOCK` in the login of `uid`, read in its own context.
#[cfg(target_os = "macos")]
fn auth_sock(uid: u32, root: bool) -> Option<String> {
    let mut c = std::process::Command::new("/bin/launchctl");
    if root {
        c.args(["asuser", &uid.to_string(), "/bin/launchctl"]);
    }
    let out = c.args(["getenv", "SSH_AUTH_SOCK"]).stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().ok()?;
    let v = String::from_utf8_lossy(&out.stdout).trim_end().to_owned();
    (out.status.success() && v.starts_with('/')).then_some(v)
}

/// Whether Guard's proxy, a process of `uid`'s, listens at `path`; None if
/// the account's sockets could not be read whole in time.
#[cfg(target_os = "macos")]
fn proxy_at(uid: u32, path: &str) -> Option<bool> {
    let stop = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let found = sockets::unix_listeners(uid, stop)?;
    Some(found.iter().any(|(pid, p)| {
        p == path && sockets::exec_path(*pid).is_some_and(|e| e.strip_prefix("/System/Volumes/Data").unwrap_or(&e) == PROXY)
    }))
}

/// The account `guard coverage` speaks for: the caller's, or, run as root
/// through `sudo`, the account that ran it. Only what is shown turns on it.
pub fn caller_uid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    if me == 0
        && let Some(u) = std::env::var("SUDO_UID").ok().and_then(|s| s.parse().ok())
    {
        return u;
    }
    me
}

fn config(path: &str) -> Option<serde_json::Value> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

/// The footholds `remote` switch in guardd's configuration at `path`; off
/// where it cannot be read.
pub fn remote_switch(path: &str) -> Remote {
    match config(path).as_ref().and_then(|v| v.pointer("/footholds/remote")).and_then(|s| s.as_str()) {
        Some("told") => Remote::Told,
        Some("refused") => Remote::Refused,
        _ => Remote::Off,
    }
}

/// The accounts guardd's configuration at `path` puts behind the proxy,
/// its `ssh_agent` section's; none without one; None if the configuration
/// cannot be read.
pub fn fronted(path: &str) -> Option<Vec<u32>> {
    let v = config(path)?;
    let Some(accounts) = v.pointer("/ssh_agent/accounts").and_then(|a| a.as_array()) else {
        return Some(Vec::new());
    };
    Some(accounts.iter().filter_map(|a| a.get("uid").and_then(serde_json::Value::as_u64)).filter_map(|u| u32::try_from(u).ok()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(logins: Vec<Login>) -> Facts {
        Facts { installed: true, logins, remote_login: Some(false), remote_switch: Remote::Off, fronted: Some(vec![501]), root: false }
    }

    /// A login whose SSH_AUTH_SOCK names the proxy is said to have its
    /// forwarding refused only for an account guardd's configuration puts
    /// behind it; another account's is said not to, and a configuration that
    /// cannot be read is said so.
    #[test]
    fn only_an_account_behind_the_proxy_is_said_to_have_its_forwarding_refused() {
        let at = "/private/var/run/com.apple.launchd.Pp/Listeners";
        let other = Facts { fronted: Some(vec![502]), ..facts(vec![login(Some(at), Some(true))]) };
        let l = lines(&other);
        assert_eq!(l.len(), 1);
        assert!(l[0].starts_with("SSH agent: uid 501's login names Guard's SSH agent in SSH_AUTH_SOCK, but guardd's configuration does not put uid 501's agent behind it"), "{l:?}");
        assert!(l[0].contains("forwarding is not refused"), "{l:?}");
        assert!(!l[0].contains("its forwarding refused"), "{l:?}");
        let unknown = Facts { fronted: None, ..facts(vec![login(Some(at), Some(true))]) };
        let l = lines(&unknown);
        assert!(l[0].contains("whether guardd's configuration puts uid 501's agent behind it could not be read"), "{l:?}");
    }

    /// With the remote switch told, a far side's sign-in to this Mac is still
    /// warned of, its reads told rather than refused; only refused leaves the
    /// warning out.
    #[test]
    fn the_remote_switch_told_still_warns_of_the_far_sides_sign_in() {
        let at = "/private/var/run/com.apple.launchd.Pp/Listeners";
        let on = Facts { remote_login: Some(true), ..facts(vec![login(Some(at), Some(true))]) };
        let told = lines(&Facts { remote_switch: Remote::Told, ..on.clone() });
        assert_eq!(told.len(), 2, "{told:?}");
        assert!(told[1].starts_with("WARNING: SSH agent: Remote Login is on and the footholds remote switch is told"), "{told:?}");
        assert!(told[1].contains("told, not refused") && told[1].contains("--remote-sessions refused"), "{told:?}");
        assert_eq!(lines(&Facts { remote_switch: Remote::Refused, ..on }).len(), 1);
    }

    /// The accounts behind the proxy are read from guardd's configuration's
    /// `ssh_agent` section; none without one; None if it cannot be read.
    #[test]
    fn the_accounts_behind_the_proxy_are_read_from_guardds_configuration() {
        let dir = std::env::temp_dir().join(format!("guard-sshagent-fronted-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let c = dir.join("guardd.json");
        let at = c.to_str().unwrap();
        std::fs::write(&c, r#"{"ssh_agent": {"accounts": [{"uid": 501}, {"uid": 502, "upstream": "/x"}]}}"#).unwrap();
        assert_eq!(fronted(at), Some(vec![501, 502]));
        std::fs::write(&c, r#"{"version": 1}"#).unwrap();
        assert_eq!(fronted(at), Some(vec![]));
        assert_eq!(fronted(dir.join("none").to_str().unwrap()), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn login(sock: Option<&str>, proxy: Option<bool>) -> Login {
        Login { uid: 501, sock: sock.map(str::to_owned), proxy }
    }

    /// A login whose SSH_AUTH_SOCK names the proxy is said so, plainly; one
    /// naming another agent is warned of, with what to do; one naming none,
    /// as from an SSH login, says where to look instead.
    #[test]
    fn each_logins_ssh_auth_sock_is_judged() {
        let at = "/private/var/run/com.apple.launchd.Pp/Listeners";
        let l = lines(&facts(vec![login(Some(at), Some(true))]));
        assert_eq!(l, vec![String::from("SSH agent: uid 501's login names Guard's SSH agent in SSH_AUTH_SOCK, so a session's ssh signs in through it, its forwarding refused (rule R-007).")]);
        let l = lines(&facts(vec![login(Some("/private/var/run/com.apple.launchd.Aa/Listeners"), Some(false))]));
        assert_eq!(l.len(), 1);
        assert!(l[0].starts_with("WARNING: SSH agent: uid 501's login names /private/var/run/com.apple.launchd.Aa/Listeners in SSH_AUTH_SOCK, not Guard's SSH agent"), "{l:?}");
        assert!(l[0].contains("Log out and in") && l[0].contains("~/Library/LaunchAgents"), "{l:?}");
        let l = lines(&facts(vec![login(None, None)]));
        assert!(l[0].starts_with("SSH agent: SSH_AUTH_SOCK is not set in this login's launchd context, as in an SSH login"), "{l:?}");
        assert!(l[0].contains("sudo guard status"), "{l:?}");
        let l = lines(&Facts { root: true, ..facts(vec![login(None, None)]) });
        assert!(l[0].starts_with("SSH agent: uid 501's login sets no SSH_AUTH_SOCK"), "{l:?}");
        let l = lines(&facts(vec![login(Some(at), None)]));
        assert!(l[0].contains("whether Guard's SSH agent listens there could not be read"), "{l:?}");
        assert!(lines(&Facts { installed: false, ..facts(vec![login(Some(at), Some(false))]) }).is_empty(), "not installed");
    }

    /// The remote switch is on only where guardd's configuration says told
    /// or refused.
    #[test]
    fn the_remote_switch_is_read_from_guardds_configuration() {
        let dir = std::env::temp_dir().join(format!("guard-sshagent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let c = dir.join("guardd.json");
        let at = c.to_str().unwrap();
        for (text, on) in [
            (r#"{"footholds": {"remote": "refused"}}"#, Remote::Refused),
            (r#"{"footholds": {"remote": "told"}}"#, Remote::Told),
            (r#"{"footholds": {"remote": "off"}}"#, Remote::Off),
            (r#"{"footholds": {"content": "told"}}"#, Remote::Off),
            (r#"{"version": 1}"#, Remote::Off),
            ("not json", Remote::Off),
        ] {
            std::fs::write(&c, text).unwrap();
            assert_eq!(remote_switch(at), on, "{text}");
        }
        assert_eq!(remote_switch(dir.join("none").to_str().unwrap()), Remote::Off);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// With Remote Login on and the remote switch off, a far side's sign-in
    /// to this Mac through a forwarded socket is warned of, naming the
    /// switch; with either off, nothing.
    #[test]
    fn a_far_sides_sign_in_to_this_mac_is_warned_of() {
        let at = "/private/var/run/com.apple.launchd.Pp/Listeners";
        let on = Facts { remote_login: Some(true), ..facts(vec![login(Some(at), Some(true))]) };
        let l = lines(&on);
        assert_eq!(l.len(), 2);
        assert!(l[1].starts_with("WARNING: SSH agent: Remote Login is on"), "{l:?}");
        assert!(l[1].contains("footholds remote switch") && l[1].contains("--remote-sessions"), "{l:?}");
        assert_eq!(lines(&Facts { remote_switch: Remote::Refused, ..on.clone() }).len(), 1);
        assert_eq!(lines(&Facts { remote_login: Some(false), ..on.clone() }).len(), 1);
        assert_eq!(lines(&Facts { remote_login: None, ..on }).len(), 1);
    }
}
