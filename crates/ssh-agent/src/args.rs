//! The command line. launchd runs the proxy with none of these: it takes
//! its socket from its job, `Listeners`, and finds the keys' agent by the
//! variable the keys' job sets.

use std::ffi::OsString;
use std::path::PathBuf;

/// The variable the keys' job, `local.guard.ssh-keys`, has launchd set to
/// its socket, as Apple's job sets `SSH_AUTH_SOCK`.
pub const KEYS_VARIABLE: &str = "GUARD_SSH_KEYS_SOCK";

/// The socket's name in the job's `Sockets`, as Apple's job names its own.
pub const SOCKET_NAME: &str = "Listeners";

/// The longest socket path, as `sockaddr_un` holds it on macOS (104 bytes,
/// its last a NUL).
pub const MAX_SOCKET_PATH: usize = 103;

pub const USAGE: &str = "usage: guard-ssh-agent [--listen PATH] [--upstream PATH [--upstream-uid UID]] [--keys-variable NAME] [--ask PATH] [--log PATH|-]

Guard's proxy in front of the developer's SSH agent, run by launchd in the
developer's login from the job local.guard.ssh-agent, which gives it its
socket and SSH_AUTH_SOCK. For each connection guardd is asked whether its
peer is in a session: a process in no session uses the agent whole, a
session's ssh only to sign in, one connection for each ssh process, never
forwarding it, and anything else is refused.

  --listen PATH        listen at PATH instead of the job's socket
  --upstream PATH      the agent that holds the keys; by default the one at
                       the path the keys' job sets in GUARD_SSH_KEYS_SOCK
  --upstream-uid UID   that agent is uid UID's alone: the proxy of any other
                       account uses the keys' job's
  --keys-variable NAME the variable to read the keys' agent from
  --ask PATH           guardd's answer socket, by default
                       /var/run/guard/agent.sock
  --log PATH|-         the proxy's lines, kept small; - for standard error
                       alone. By default ~/Library/Logs/guard-ssh-agent.log";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    pub listen: Option<PathBuf>,
    pub upstream: Option<PathBuf>,
    /// The account `upstream` is for; None for every account.
    pub upstream_uid: Option<u32>,
    pub keys_variable: String,
    /// `guardd`'s answer socket.
    pub ask: PathBuf,
    /// None for standard error alone.
    pub log: Option<PathBuf>,
}

impl Options {
    /// The agent the proxy of the account `uid` fronts, where it is not the
    /// keys' job's: one job file serves every account's login, and an
    /// agent given for the developer is theirs alone.
    pub fn upstream_for(&self, uid: u32) -> Option<PathBuf> {
        match self.upstream_uid {
            Some(u) if u != uid => None,
            _ => self.upstream.clone(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    Run(Options),
    Help,
}

/// A socket path the proxy may be given: absolute, and short enough to
/// connect to or bind.
fn socket_path(flag: &str, v: OsString) -> Result<PathBuf, String> {
    let p = PathBuf::from(v);
    let len = p.as_os_str().len();
    if !p.is_absolute() {
        return Err(format!("{flag} takes an absolute path, not {}", p.display()));
    }
    if len > MAX_SOCKET_PATH {
        return Err(format!("{flag} {} is {len} bytes, more than a socket's path may be ({MAX_SOCKET_PATH})", p.display()));
    }
    Ok(p)
}

/// A variable's name: ASCII capitals, digits and underscores, not starting
/// with a digit.
fn variable(v: &str) -> bool {
    !v.is_empty() && !v.starts_with(|c: char| c.is_ascii_digit()) && v.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

pub fn parse(args: impl IntoIterator<Item = OsString>, home: Option<&str>) -> Result<Parsed, String> {
    let mut o = Options {
        listen: None,
        upstream: None,
        upstream_uid: None,
        keys_variable: KEYS_VARIABLE.to_owned(),
        ask: PathBuf::from(control::agent::SOCKET),
        log: home.map(|h| PathBuf::from(h).join("Library/Logs/guard-ssh-agent.log")),
    };
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let mut value = |flag: &str| it.next().ok_or_else(|| format!("{flag} needs a value"));
        match a.to_str() {
            Some("-h" | "--help") => return Ok(Parsed::Help),
            Some("--listen") => o.listen = Some(socket_path("--listen", value("--listen")?)?),
            Some("--upstream") => o.upstream = Some(socket_path("--upstream", value("--upstream")?)?),
            Some("--ask") => o.ask = socket_path("--ask", value("--ask")?)?,
            Some("--upstream-uid") => {
                let v = value("--upstream-uid")?;
                o.upstream_uid = Some(v.to_str().and_then(|s| s.parse().ok()).ok_or_else(|| format!("--upstream-uid takes a user id, not {}", v.to_string_lossy()))?);
            }
            Some("--keys-variable") => {
                let v = value("--keys-variable")?.into_string().map_err(|_| "--keys-variable takes a name".to_owned())?;
                if !variable(&v) {
                    return Err(format!("--keys-variable takes a variable's name, not {v:?}"));
                }
                o.keys_variable = v;
            }
            Some("--log") => {
                let v = value("--log")?;
                o.log = match v.to_str() {
                    Some("-") => None,
                    _ => {
                        let p = PathBuf::from(v);
                        if !p.is_absolute() {
                            return Err(format!("--log takes an absolute path or -, not {}", p.display()));
                        }
                        Some(p)
                    }
                };
            }
            _ => return Err(format!("unknown argument {}", a.to_string_lossy())),
        }
    }
    if o.upstream_uid.is_some() && o.upstream.is_none() {
        return Err("--upstream-uid says whose --upstream is, so it needs --upstream".into());
    }
    Ok(Parsed::Run(o))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str]) -> Result<Options, String> {
        match parse(args.iter().map(OsString::from), Some("/Users/dev"))? {
            Parsed::Run(o) => Ok(o),
            Parsed::Help => Err("help".into()),
        }
    }

    /// With nothing given, as launchd runs it: the job's socket, the keys'
    /// agent by its variable, the lines in the developer's own log.
    #[test]
    fn launchd_runs_it_with_nothing() {
        let o = run(&[]).unwrap();
        assert_eq!(o.listen, None);
        assert_eq!(o.upstream, None);
        assert_eq!(o.keys_variable, KEYS_VARIABLE);
        assert_eq!(o.ask, PathBuf::from("/var/run/guard/agent.sock"));
        assert_eq!(o.log, Some(PathBuf::from("/Users/dev/Library/Logs/guard-ssh-agent.log")));
        assert_eq!(parse(Vec::<OsString>::new(), None).unwrap(), Parsed::Run(Options { log: None, ..o }));
    }

    #[test]
    fn each_option_is_read_and_checked() {
        let o = run(&["--listen", "/tmp/p.sock", "--upstream", "/tmp/k.sock", "--keys-variable", "OTHER_SOCK", "--log", "-"]).unwrap();
        assert_eq!((o.listen.unwrap(), o.upstream.unwrap()), (PathBuf::from("/tmp/p.sock"), PathBuf::from("/tmp/k.sock")));
        assert_eq!((o.keys_variable.as_str(), o.log), ("OTHER_SOCK", None));
        assert_eq!(run(&["--log", "/tmp/l"]).unwrap().log, Some(PathBuf::from("/tmp/l")));
        assert_eq!(run(&["--ask", "/tmp/a.sock"]).unwrap().ask, PathBuf::from("/tmp/a.sock"));
        let o = run(&["--upstream", "/tmp/k.sock", "--upstream-uid", "501"]).unwrap();
        assert_eq!(o.upstream_for(501), Some(PathBuf::from("/tmp/k.sock")), "the account it is for");
        assert_eq!(o.upstream_for(502), None, "any other account uses the keys' job's agent");
        assert_eq!(run(&["--upstream", "/tmp/k.sock"]).unwrap().upstream_for(502), Some(PathBuf::from("/tmp/k.sock")), "given for every account");
        assert!(run(&["--upstream-uid", "x"]).is_err());
        assert!(run(&["--upstream-uid", "501"]).is_err(), "an account with no upstream");
        for bad in [
            &["--listen", "p.sock"][..],
            &["--upstream", "relative"],
            &["--ask", "a.sock"],
            &["--keys-variable", "lower"],
            &["--keys-variable", "1X"],
            &["--log", "l"],
            &["--listen"],
            &["--other"],
        ] {
            assert!(run(bad).is_err(), "{bad:?}");
        }
        let long = format!("/{}", "x".repeat(MAX_SOCKET_PATH));
        assert!(run(&["--upstream", &long]).is_err(), "longer than a socket's path");
        assert!(run(&["--upstream", &long[..MAX_SOCKET_PATH]]).is_ok());
        assert_eq!(parse([OsString::from("--help")], None).unwrap(), Parsed::Help);
    }
}
