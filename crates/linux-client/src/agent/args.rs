//! `guard-ssh-agent`'s command line.

use std::ffi::OsString;

pub const USAGE: &str = "\
usage: guard-ssh-agent --for UID [--dir /abs/FOLDER] [--ask /abs/SOCKET]
                       [--agent /abs/ssh-agent]

  The proxy in front of a developer's SSH agent.
  It runs as an account of its own, never root and never the developer's,
  so that no process of the developer's account can reach the agent's own
  socket, remove or replace the proxy's, or stop either. It starts
  OpenSSH's ssh-agent as its child, with its socket in FOLDER/keys, a
  folder of its account's alone, and listens at FOLDER/agent.sock, where
  the developer's SSH_AUTH_SOCK points. For each connection from a process
  of the developer whose user ID is UID, or of root's, it asks
  guardd-linux at SOCKET who connected: a process in no session uses the
  agent whole; a session's ssh, the real one by its file and holding the
  connection it made itself, may list keys and sign, and nothing else, not
  even forward the agent; anything else from a session is refused, every
  request answered with the agent's failure, and why is said on standard
  output. If guardd-linux does not answer, every connection is refused,
  since a session cannot then be told from the developer. If the agent
  ends, so does the proxy.

  --dir is the folder, by default /run/guard-ssh-UID: its account's, which
  no one else may write, below a folder of root's. --ask is guardd-linux's
  answer socket, by default /run/guard-linux-agent/ask.sock. --agent is
  the agent's program, by default /usr/bin/ssh-agent.";

/// What the command line asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// The developer's user ID.
    pub developer: u32,
    pub dir: String,
    pub ask: String,
    pub agent: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    Run(Options),
    Help,
}

/// A plain absolute path: no empty, `.` or `..` part, and not `/`.
fn absolute(flag: &str, v: &str) -> Result<String, String> {
    let ok = v.strip_prefix('/').is_some_and(|rest| !rest.is_empty() && rest.split('/').all(|c| !c.is_empty() && c != "." && c != ".."));
    if ok { Ok(v.to_owned()) } else { Err(format!("{flag} needs a plain absolute path, not {v:?}")) }
}

pub fn parse<I: IntoIterator<Item = OsString>>(args: I) -> Result<Parsed, String> {
    let (mut developer, mut dir, mut ask, mut agent) = (None, None, None, None);
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let arg = arg.into_string().map_err(|a| format!("argument {a:?} is not UTF-8"))?;
        let mut value = |flag: &str| -> Result<String, String> {
            let v = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
            v.into_string().map_err(|v| format!("{flag} {v:?} is not UTF-8"))
        };
        let slot = match arg.as_str() {
            "-h" | "--help" => return Ok(Parsed::Help),
            "--for" => {
                let v = value("--for")?;
                let uid: u32 = v.parse().map_err(|_| format!("--for needs the developer's user ID, a number, not {v:?}"))?;
                if uid == 0 {
                    return Err("--for names the developer, never root".into());
                }
                if developer.replace(uid).is_some() {
                    return Err("--for given twice".into());
                }
                continue;
            }
            "--dir" => &mut dir,
            "--ask" => &mut ask,
            "--agent" => &mut agent,
            other => return Err(format!("unknown argument {other:?}")),
        };
        let v = absolute(&arg, &value(&arg)?)?;
        if slot.replace(v).is_some() {
            return Err(format!("{arg} given twice"));
        }
    }
    let developer = developer.ok_or("give --for, the developer's user ID")?;
    Ok(Parsed::Run(Options {
        developer,
        dir: dir.unwrap_or_else(|| crate::agent_wire::proxy_dir(developer)),
        ask: ask.unwrap_or_else(|| crate::agent_wire::DEFAULT_AGENT_SOCKET.to_owned()),
        agent: agent.unwrap_or_else(|| "/usr/bin/ssh-agent".to_owned()),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_strs(a: &[&str]) -> Result<Parsed, String> {
        parse(a.iter().map(OsString::from))
    }

    #[test]
    fn the_developer_is_needed_and_the_rest_have_defaults() {
        assert_eq!(
            parse_strs(&["--for", "1000"]),
            Ok(Parsed::Run(Options {
                developer: 1000,
                dir: "/run/guard-ssh-1000".into(),
                ask: "/run/guard-linux-agent/ask.sock".into(),
                agent: "/usr/bin/ssh-agent".into(),
            }))
        );
        let o = parse_strs(&["--for", "1001", "--dir", "/run/t/1001", "--ask", "/run/t/ask.sock", "--agent", "/opt/ssh-agent"]);
        assert!(matches!(o, Ok(Parsed::Run(Options { developer: 1001, ref dir, .. })) if dir == "/run/t/1001"));
        assert_eq!(parse_strs(&["--help"]), Ok(Parsed::Help));
        for bad in [
            &[][..],
            &["--for", "0"],
            &["--for", "dev"],
            &["--for", "1000", "--for", "1001"],
            &["--for", "1000", "--dir", "run/guard-ssh/1000"],
            &["--for", "1000", "--dir", "/run/../tmp"],
            &["--for", "1000", "--dir", "/"],
            &["--for", "1000", "--ask"],
            &["--for", "1000", "--agent", "/a", "--agent", "/b"],
            &["--for", "1000", "--verbose"],
        ] {
            assert!(parse_strs(bad).is_err(), "{bad:?}");
        }
    }
}
