//! `guard status` on Linux: Guard's SSH agent, and the warning of a key in
//! it that would sign in to an SSH server on this machine, the same check
//! and words as `guard-setup.sh status`. A session able to steer its own
//! `ssh` could sign in here with such a key and reach a shell outside the
//! session, so the sign-in is made visible rather than refused.
//! Only public keys are read: the agent's, which the caller outside any
//! session is given whole, and the authorised keys files the caller can
//! read, so as root every account's and as the developer their own. Built
//! and tested on every system; only the Linux `guard` uses it.

/// A key Guard's SSH agent holds: its blob in base64, as an authorised keys
/// file writes it, and its name for the words, its comment or else its type
/// and the start of its blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub blob: String,
    pub name: String,
}

/// What the check reads of the machine, so the tests can stand it in.
pub trait Machine {
    /// Whether this runs as root.
    fn root(&self) -> bool;
    /// The caller's own user ID.
    fn uid(&self) -> u32;
    /// Whether OpenSSH's socket unit, `ssh.socket`, is active.
    fn ssh_socket_active(&self) -> bool;
    /// `ss -Hltnp`'s lines, or nothing.
    fn listeners(&self) -> String;
    /// `/proc/net/tcp` and `/proc/net/tcp6` together, or nothing.
    fn proc_net(&self) -> String;
    /// The keys the agent at `socket` holds.
    fn keys(&self, socket: &str) -> Result<Vec<Key>, String>;
    /// `sshd -T`'s `authorizedkeysfile` value, if it could be read.
    fn sshd_patterns(&self) -> Option<String>;
    /// `/etc/passwd`'s text.
    fn passwd(&self) -> String;
    /// A file's text, if the caller can read it.
    fn read(&self, path: &str) -> Option<String>;
}

/// The SSH agent `setup.conf` records: the developer's user ID when one is
/// on; `no` and `unnamed` are none.
pub fn agent_uid(setup_conf: &str) -> Option<u32> {
    let v = setup_conf.lines().find_map(|l| l.strip_prefix("ssh_agent="))?.trim();
    v.parse::<u32>().ok().filter(|u| *u != 0)
}

/// The agent's own socket for the developer `uid`, behind the proxy.
pub fn agent_socket(uid: u32) -> String {
    format!("/run/guard-ssh-{uid}/agent.sock")
}

/// How the agent was turned off, which no session is told.
const TURNED_OFF: &str = ", turned off with --no-ssh-agent or ssh-agent disable";

/// The agent's state in words, from `setup.conf`, as the installer says it:
/// None where there is no installer's record.
pub fn state_line(setup_conf: Option<&str>) -> Option<String> {
    let conf = setup_conf?;
    if let Some(uid) = agent_uid(conf) {
        return Some(format!(
            "SSH agent: on for uid {uid}, at {}: from a session only the real ssh uses it, by its file, to list keys and sign, and \
             never has a key.",
            agent_socket(uid)
        ));
    }
    let v = conf.lines().find_map(|l| l.strip_prefix("ssh_agent=")).map(str::trim);
    Some(match v {
        Some("no") => format!("SSH agent: off{TURNED_OFF}, so nothing on Linux keeps a session from an SSH agent's keys."),
        _ => "SSH agent: on by default, but none made, since no account was named at install: keys in any agent are not protected from \
              sessions until sudo /opt/guard/bin/guard-setup ssh-agent enable --user NAME makes one for that account."
            .into(),
    })
}

/// One SSH string, a length and its bytes, from the front of `b`.
fn take_string<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = b.split_first_chunk::<4>()?;
    let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
    let (s, rest) = (rest.get(..len)?, rest.get(len..)?);
    *b = rest;
    Some(s)
}

/// Bytes a session or a name could hold, shown with every control
/// character as `?`.
fn shown(b: &[u8]) -> String {
    String::from_utf8_lossy(b).chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

/// The body of the agent's answer to a request for its identities
/// (`SSH_AGENT_IDENTITIES_ANSWER`, 12), after its length: each key's blob and
/// comment, as `draft-miller-ssh-agent` gives them. None if it is not one.
pub fn parse_identities(body: &[u8]) -> Option<Vec<Key>> {
    let (&kind, mut rest) = body.split_first()?;
    if kind != 12 {
        return None;
    }
    let (n, r) = rest.split_first_chunk::<4>()?;
    rest = r;
    let n = u32::from_be_bytes(*n);
    let mut keys = Vec::new();
    for _ in 0..n {
        let blob = take_string(&mut rest)?;
        let comment = take_string(&mut rest)?;
        let b64 = base64(blob);
        let name = if comment.is_empty() {
            let mut inner = blob;
            let kind = take_string(&mut inner).map(shown).unwrap_or_else(|| "key".into());
            format!("{kind} {}...", &b64[..b64.len().min(24)])
        } else {
            shown(comment)
        };
        keys.push(Key { blob: b64, name });
    }
    Some(keys)
}

/// base64, RFC 4648 with padding, as an authorised keys file writes a blob.
pub fn base64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The keys of `keys` that `text`, an authorised keys file, authorises: a
/// key's blob as a whole field, whatever options come before it, on a line
/// that is not a comment.
pub fn authorized<'a>(keys: &'a [Key], text: &str) -> Vec<&'a Key> {
    keys.iter()
        .filter(|k| {
            text.lines().filter(|l| !l.trim_start().starts_with('#')).any(|l| l.split_whitespace().any(|f| f == k.blob))
        })
        .collect()
}

/// The files sshd reads authorised keys from for `user`, whose home is
/// `home` and user ID `uid`, by `patterns`, sshd's `AuthorizedKeysFile`:
/// its tokens `%h`, `%u`, `%U` and `%%` filled in, a pattern not beginning
/// with `/` taken under the home, and `none` meaning none.
pub fn authorized_files(user: &str, home: &str, uid: u32, patterns: &str) -> Vec<String> {
    let mut out = Vec::new();
    for p in patterns.split_whitespace().filter(|p| *p != "none") {
        let mut f = String::new();
        let mut chars = p.chars();
        while let Some(c) = chars.next() {
            if c != '%' {
                f.push(c);
                continue;
            }
            match chars.next() {
                Some('h') => f.push_str(home),
                Some('u') => f.push_str(user),
                Some('U') => f.push_str(&uid.to_string()),
                Some('%') => f.push('%'),
                Some(d) => {
                    f.push('%');
                    f.push(d);
                }
                None => f.push('%'),
            }
        }
        out.push(if f.starts_with('/') { f } else { format!("{home}/{f}") });
    }
    out
}

/// Whether an SSH server listens here: `ssh.socket` active, an `sshd` among
/// `ss`'s listeners, which only root is shown, or a TCP socket listening on
/// port 22.
pub fn server_listening(m: &impl Machine) -> bool {
    m.ssh_socket_active()
        || m.listeners().contains("\"sshd\"")
        || m.proc_net().lines().any(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            f.len() > 3 && f[3] == "0A" && f[1].rsplit(':').next() == Some("0016")
        })
}

/// The warning for the key `name`, held by Guard's agent, authorised in
/// `file`: `guard-setup.sh status`'s words.
pub fn warning(name: &str, file: &str) -> String {
    format!(
        "SSH agent: warning: an SSH server is listening on this machine, and the key {name}, held by Guard's SSH agent, is in {file}: \
         a session able to steer its own ssh could sign in here with it and reach a shell outside the session. Turning off the SSH server, or removing that key from {file}, \
         closes it"
    )
}

/// The lines `guard status` gives of Guard's SSH agent: its state, then a
/// warning for each key it holds that a local account's authorised keys,
/// as far as the caller can read them, would let sign in to an SSH server
/// listening here.
pub fn status_lines(setup_conf: Option<&str>, m: &impl Machine) -> Vec<String> {
    let Some(state) = state_line(setup_conf) else {
        return Vec::new();
    };
    let mut out = vec![state];
    let Some(uid) = setup_conf.and_then(agent_uid) else {
        return out;
    };
    // The proxy is its developer's: another account, not root, is given the
    // state alone, and the agent is not asked.
    if !m.root() && m.uid() != uid {
        return out;
    }
    if !server_listening(m) {
        return out;
    }
    let socket = agent_socket(uid);
    let keys = match m.keys(&socket) {
        Ok(k) if k.is_empty() => return out,
        Ok(k) => k,
        Err(why) => {
            out.push(format!(
                "SSH agent: an SSH server is listening on this machine, and the keys in Guard's SSH agent could not be listed, through \
                 {socket}, to say whether one would sign in here: {why}"
            ));
            return out;
        }
    };
    let patterns = m.sshd_patterns().unwrap_or_else(|| ".ssh/authorized_keys .ssh/authorized_keys2".into());
    let mut found: Vec<(String, String)> = Vec::new();
    for line in m.passwd().lines() {
        let f: Vec<&str> = line.split(':').collect();
        let (Some(user), Some(uid), Some(home)) = (f.first(), f.get(2).and_then(|u| u.parse::<u32>().ok()), f.get(5)) else {
            continue;
        };
        for file in authorized_files(user, home, uid, &patterns) {
            if let Some(text) = m.read(&file) {
                for k in authorized(&keys, &text) {
                    found.push((k.name.clone(), file.clone()));
                }
            }
        }
    }
    found.sort();
    found.dedup();
    out.extend(found.iter().map(|(name, file)| warning(name, file)));
    if !m.root() {
        out.push(
            "SSH agent: only the authorised keys files you can read were checked for a key in it that would sign in here; sudo guard \
             status checks every account's, as guard-setup.sh status does."
                .into(),
        );
    }
    out
}

/// The lines `guard status` gives its caller: [`status_lines`] outside a
/// session; inside one the state alone, since the agent would refuse
/// the session's connection to list its keys.
pub fn caller_lines(setup_conf: Option<&str>, m: &impl Machine, in_session: bool) -> Vec<String> {
    if in_session {
        return state_line(setup_conf).map(|l| l.replace(TURNED_OFF, "")).into_iter().collect();
    }
    status_lines(setup_conf, m)
}

/// The same for `guard status --json`: the agent's developer's user ID,
/// if one is recorded, and the lines.
pub fn json(setup_conf: Option<&str>, m: &impl Machine, in_session: bool) -> serde_json::Value {
    serde_json::json!({
        "uid": setup_conf.and_then(agent_uid),
        "lines": caller_lines(setup_conf, m, in_session),
    })
}

/// The machine itself.
#[cfg(unix)]
pub struct Real;

#[cfg(unix)]
impl Machine for Real {
    fn root(&self) -> bool {
        // SAFETY: geteuid reads this process's effective user, and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }
    fn uid(&self) -> u32 {
        // SAFETY: getuid reads this process's real user, and cannot fail.
        unsafe { libc::getuid() }
    }
    fn ssh_socket_active(&self) -> bool {
        std::process::Command::new("systemctl").args(["is-active", "--quiet", "ssh.socket"]).status().is_ok_and(|s| s.success())
    }
    fn listeners(&self) -> String {
        std::process::Command::new("ss").arg("-Hltnp").output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default()
    }
    fn proc_net(&self) -> String {
        ["/proc/net/tcp", "/proc/net/tcp6"].iter().filter_map(|p| std::fs::read_to_string(p).ok()).collect::<Vec<_>>().join("\n")
    }
    /// Asked once, within five seconds, through the proxy, which passes the
    /// whole agent to a process in no session.
    fn keys(&self, socket: &str) -> Result<Vec<Key>, String> {
        use std::io::{Read, Write};
        let mut s = std::os::unix::net::UnixStream::connect(socket).map_err(|e| e.to_string())?;
        let wait = Some(std::time::Duration::from_secs(5));
        s.set_read_timeout(wait).map_err(|e| e.to_string())?;
        s.set_write_timeout(wait).map_err(|e| e.to_string())?;
        // SSH_AGENTC_REQUEST_IDENTITIES, 11, with its length.
        s.write_all(&[0, 0, 0, 1, 11]).map_err(|e| e.to_string())?;
        let mut len = [0u8; 4];
        s.read_exact(&mut len).map_err(|e| e.to_string())?;
        let len = u32::from_be_bytes(len);
        if len > 256 * 1024 {
            return Err(format!("an answer of {len} bytes"));
        }
        let mut body = vec![0u8; len as usize];
        s.read_exact(&mut body).map_err(|e| e.to_string())?;
        parse_identities(&body).ok_or_else(|| "the agent did not list its keys".to_owned())
    }
    fn sshd_patterns(&self) -> Option<String> {
        let o = std::process::Command::new("/usr/sbin/sshd").arg("-T").output().ok()?;
        String::from_utf8_lossy(&o.stdout).lines().find_map(|l| l.strip_prefix("authorizedkeysfile ")).map(str::to_owned)
    }
    fn passwd(&self) -> String {
        std::fs::read_to_string("/etc/passwd").unwrap_or_default()
    }
    fn read(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// A stand-in machine: root or not, a server listening or not, the
    /// agent's keys, and the files the caller can read.
    struct Fake {
        root: bool,
        uid: u32,
        socket_unit: bool,
        port22: bool,
        keys: Result<Vec<Key>, String>,
        patterns: Option<String>,
        files: HashMap<String, String>,
    }

    impl Machine for Fake {
        fn root(&self) -> bool {
            self.root
        }
        fn uid(&self) -> u32 {
            self.uid
        }
        fn ssh_socket_active(&self) -> bool {
            self.socket_unit
        }
        fn listeners(&self) -> String {
            String::new()
        }
        fn proc_net(&self) -> String {
            let head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
            let ssh = if self.port22 { "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 20001 1\n" } else { "" };
            format!("{head}   1: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 20002 1\n{ssh}")
        }
        fn keys(&self, socket: &str) -> Result<Vec<Key>, String> {
            assert_eq!(socket, "/run/guard-ssh-1000/agent.sock");
            self.keys.clone()
        }
        fn sshd_patterns(&self) -> Option<String> {
            self.patterns.clone()
        }
        fn passwd(&self) -> String {
            "root:x:0:0:root:/root:/bin/bash\ndev:x:1000:1000:dev:/home/dev:/bin/bash\nother:x:1001:1001::/home/other:/bin/sh\n".into()
        }
        fn read(&self, path: &str) -> Option<String> {
            self.files.get(path).cloned()
        }
    }

    const BLOB: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIGd1YXJkLXN0YW5kLWluLWtleS1ub3QtYS1yZWFsLW9uZQ";
    const CONF: &str = "# guard-setup\nbind_tools=no\nssh_agent=1000\ndecision_dir_made=yes\n";

    fn fake() -> Fake {
        Fake {
            root: false,
            uid: 1000,
            socket_unit: true,
            port22: false,
            keys: Ok(vec![Key { blob: BLOB.into(), name: "dev@laptop".into() }]),
            patterns: None,
            files: HashMap::from([("/home/dev/.ssh/authorized_keys".to_owned(), format!("# mine\nssh-ed25519 {BLOB} dev@laptop\n"))]),
        }
    }

    /// `guard status --json` holds the same lines the words give, with the
    /// agent's developer; inside a session the state alone.
    #[test]
    fn the_json_holds_the_same_lines_as_the_words() {
        let m = fake();
        let lines = status_lines(Some(CONF), &m);
        assert_eq!(caller_lines(Some(CONF), &m, false), lines);
        assert_eq!(json(Some(CONF), &m, false), serde_json::json!({ "uid": 1000, "lines": lines }));
        let state = state_line(Some(CONF)).expect("a state");
        assert_eq!(caller_lines(Some(CONF), &m, true), vec![state.clone()]);
        assert_eq!(json(Some(CONF), &m, true), serde_json::json!({ "uid": 1000, "lines": [state] }));
        assert_eq!(json(Some("ssh_agent=no\n"), &m, false)["uid"], serde_json::Value::Null);
        assert_eq!(json(None, &m, false), serde_json::json!({ "uid": null, "lines": [] }));
    }

    #[test]
    fn the_agent_recorded_and_its_state() {
        assert_eq!(agent_uid(CONF), Some(1000));
        for none in ["ssh_agent=no\n", "ssh_agent=unnamed\n", "ssh_agent=0\n", "ssh_agent=x\n", "bind_tools=no\n"] {
            assert_eq!(agent_uid(none), None, "{none}");
        }
        assert_eq!(agent_socket(1000), "/run/guard-ssh-1000/agent.sock");
        assert!(state_line(Some(CONF)).is_some_and(|l| l.starts_with("SSH agent: on for uid 1000")));
        assert!(state_line(Some("ssh_agent=no\n")).is_some_and(|l| l.contains("off")));
        assert!(state_line(Some("ssh_agent=unnamed\n")).is_some_and(|l| l.contains("ssh-agent enable --user NAME")));
        assert_eq!(state_line(None), None, "no installer's record: nothing said");
    }

    /// An identities answer: two keys, the second with no comment.
    #[test]
    fn the_agents_keys_are_read_from_its_answer() {
        fn s(b: &[u8]) -> Vec<u8> {
            let mut v = u32::try_from(b.len()).unwrap().to_be_bytes().to_vec();
            v.extend_from_slice(b);
            v
        }
        let blob1 = [s(b"ssh-ed25519"), s(&[7; 32])].concat();
        let blob2 = [s(b"ssh-rsa"), s(&[1, 0, 1]), s(&[9; 8])].concat();
        let body = [vec![12], 2u32.to_be_bytes().to_vec(), s(&blob1), s(b"dev@laptop"), s(&blob2), s(b"")].concat();
        let keys = parse_identities(&body).expect("an answer");
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0], Key { blob: base64(&blob1), name: "dev@laptop".into() });
        assert!(keys[1].name.starts_with("ssh-rsa ") && keys[1].name.ends_with("..."), "{}", keys[1].name);
        assert_eq!(parse_identities(&[5]), None, "a failure answer");
        assert_eq!(parse_identities(&[12, 0, 0, 0, 1, 0, 0, 0, 9]), None, "cut short");
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
        assert_eq!(base64(b""), "");
    }

    #[test]
    fn a_key_is_authorised_by_its_blob_as_a_whole_field_on_a_line_not_a_comment() {
        let keys = vec![Key { blob: BLOB.into(), name: "dev@laptop".into() }];
        assert_eq!(authorized(&keys, &format!("from=\"10.0.0.1\",no-pty ssh-ed25519 {BLOB} dev@laptop\n")).len(), 1, "behind options");
        assert!(authorized(&keys, &format!("# ssh-ed25519 {BLOB}\n")).is_empty(), "a comment line");
        assert!(authorized(&keys, &format!("ssh-ed25519 {BLOB}AA other\n")).is_empty(), "a blob that only begins with it");
        assert!(authorized(&keys, "ssh-ed25519 AAAAother other\n").is_empty());
    }

    #[test]
    fn sshds_files_for_an_account() {
        assert_eq!(
            authorized_files("dev", "/home/dev", 1000, ".ssh/authorized_keys .ssh/authorized_keys2"),
            ["/home/dev/.ssh/authorized_keys", "/home/dev/.ssh/authorized_keys2"]
        );
        assert_eq!(
            authorized_files("dev", "/home/dev", 1000, "/etc/ssh/keys/%u %h/.k/%U %%x none"),
            ["/etc/ssh/keys/dev", "/home/dev/.k/1000", "/home/dev/%x"]
        );
        assert!(authorized_files("dev", "/home/dev", 1000, "none").is_empty());
    }

    #[test]
    fn a_server_listens_by_its_socket_unit_or_port_22() {
        let mut m = fake();
        assert!(server_listening(&m));
        m.socket_unit = false;
        assert!(!server_listening(&m), "port 631 alone");
        m.port22 = true;
        assert!(server_listening(&m));
    }

    #[test]
    fn the_warning_names_the_key_and_the_file_and_how_to_close_it() {
        let w = warning("dev@laptop", "/home/dev/.ssh/authorized_keys");
        assert!(w.starts_with("SSH agent: warning: an SSH server is listening on this machine, and the key dev@laptop"), "{w}");
        assert!(w.contains("is in /home/dev/.ssh/authorized_keys") && w.contains("reach a shell outside the session"), "{w}");
        assert!(w.contains("Turning off the SSH server, or removing that key from /home/dev/.ssh/authorized_keys, closes it"), "{w}");
    }

    /// The whole check: the state, then one warning for the one key
    /// authorised; as the developer, a line that other accounts' files
    /// are read only as root; and none with no server, no key, or no agent.
    #[test]
    fn status_warns_of_a_key_that_would_sign_in_here() {
        let m = fake();
        let lines = status_lines(Some(CONF), &m);
        assert!(lines[0].starts_with("SSH agent: on for uid 1000"), "{lines:?}");
        assert_eq!(lines.iter().filter(|l| l.starts_with("SSH agent: warning:")).count(), 1, "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("sudo guard status")), "{lines:?}");
        let mut root = fake();
        root.root = true;
        root.files.insert("/home/other/.ssh/authorized_keys2".into(), format!("ssh-ed25519 {BLOB} dev@laptop\n"));
        let lines = status_lines(Some(CONF), &root);
        assert_eq!(lines.iter().filter(|l| l.starts_with("SSH agent: warning:")).count(), 2, "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("sudo guard status")), "{lines:?}");
        let mut quiet = fake();
        quiet.socket_unit = false;
        assert_eq!(status_lines(Some(CONF), &quiet).len(), 1, "no server: the state alone");
        let mut empty = fake();
        empty.keys = Ok(Vec::new());
        assert_eq!(status_lines(Some(CONF), &empty).len(), 1, "no key: the state alone");
        let mut broken = fake();
        broken.keys = Err("no answer".into());
        let lines = status_lines(Some(CONF), &broken);
        assert!(lines.iter().any(|l| l.contains("could not be listed")), "{lines:?}");
        assert_eq!(status_lines(Some("ssh_agent=no\n"), &m).len(), 1, "off: the state alone");
        // Another account than the agent's developer, not root: its keys are
        // not asked for, since the proxy is that developer's.
        let mut other = fake();
        other.uid = 1001;
        other.keys = Err("not asked".into());
        assert_eq!(status_lines(Some(CONF), &other).len(), 1, "another account: the state alone");
        assert!(status_lines(None, &m).is_empty());
    }
}
