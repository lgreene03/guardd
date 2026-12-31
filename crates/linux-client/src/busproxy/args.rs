//! `guard-bus-proxy`'s command line, and the socket systemd hands it.

use std::ffi::OsString;

pub const USAGE: &str = "\
usage: guard-bus-proxy [--bus /abs/SOCKET] [--ask /abs/SOCKET] [--listen /abs/SOCKET]

  Guard's filtering proxy for the session bus. It runs as the developer,
  outside every session, as the user unit guard-bus-proxy.service, which
  guard-bus-proxy.socket starts when a program first connects to its socket,
  $XDG_RUNTIME_DIR/guard-bus, handing it that socket. For each connection,
  which must be the account's own, it makes a connection of its own to the
  account's real bus and lets through
  only the bus's own few calls, the desktop's notifications, and the Secret
  Service's reads of an item that guardd-linux says the caller's own tool
  may make. Everything else is answered with an error naming Guard, and
  told to guardd-linux, which writes it under R-017, for the user manager,
  or R-018. No file descriptor is passed either way.
  --bus names the account's real bus, by default $XDG_RUNTIME_DIR/bus, or
  /run/user/UID/bus. --ask names guardd-linux's answer socket, by default
  /run/guard-linux-bus/ask.sock. --listen makes a socket of its own there,
  mode 600, in place of the one systemd hands it, for a test.";

/// The command line, read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    pub bus: Option<String>,
    pub ask: String,
    pub listen: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    Run(Options),
    Help,
}

// ---- implementation ----

/// An absolute path to a socket: starting `/`, not ending `/`.
fn socket_path(flag: &str, v: Option<OsString>) -> Result<String, String> {
    let v = v.ok_or_else(|| format!("{flag} needs a value"))?.into_string().map_err(|_| format!("{flag}'s value is not UTF-8"))?;
    if !v.starts_with('/') || v.ends_with('/') {
        return Err(format!("{flag} needs an absolute path to a socket, not {v:?}"));
    }
    Ok(v)
}

fn once(slot: &mut Option<String>, flag: &str, v: String) -> Result<(), String> {
    if slot.replace(v).is_some() {
        return Err(format!("{flag} given twice"));
    }
    Ok(())
}

pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Parsed, String> {
    let (mut bus, mut ask, mut listen) = (None, None, None);
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("-h" | "--help") => return Ok(Parsed::Help),
            Some("--bus") => once(&mut bus, "--bus", socket_path("--bus", it.next())?)?,
            Some("--ask") => once(&mut ask, "--ask", socket_path("--ask", it.next())?)?,
            Some("--listen") => once(&mut listen, "--listen", socket_path("--listen", it.next())?)?,
            _ => return Err(format!("unknown argument {a:?}")),
        }
    }
    Ok(Parsed::Run(Options { bus, ask: ask.unwrap_or_else(|| crate::bus_wire::DEFAULT_BUS_SOCKET.to_owned()), listen }))
}

/// The descriptor of the socket systemd handed this process, `my_pid`, as
/// `sd_listen_fds(3)` says it is handed: `LISTEN_PID` this process's pid,
/// `LISTEN_FDS` how many, starting at descriptor 3. None when they are not
/// set, or set for another process; an error for anything but one socket.
pub fn listened(my_pid: u32, listen_pid: Option<&str>, listen_fds: Option<&str>) -> Result<Option<i32>, String> {
    let Some(pid) = listen_pid else {
        return Ok(None);
    };
    let pid: u32 = pid.parse().map_err(|_| format!("LISTEN_PID {pid:?} is not a process ID"))?;
    if pid != my_pid {
        return Ok(None);
    }
    match listen_fds {
        Some("1") => Ok(Some(3)),
        Some(n) => Err(format!("systemd handed {n:?} sockets, and the proxy takes one")),
        None => Err("LISTEN_PID names this process but LISTEN_FDS is not set".into()),
    }
}

/// The account's real bus: the one `--bus` names, or `bus` in its runtime
/// folder, where a systemd user session keeps it.
pub fn real_bus(given: Option<&str>, runtime_dir: Option<&str>, uid: u32) -> String {
    if let Some(g) = given {
        return g.to_owned();
    }
    match runtime_dir.filter(|d| d.starts_with('/')) {
        Some(d) => format!("{}/bus", d.trim_end_matches('/')),
        None => format!("/run/user/{uid}/bus"),
    }
}

// ---- end of implementation ----

#[cfg(test)]
mod tests {
    use super::*;

    fn p(a: &[&str]) -> Result<Parsed, String> {
        parse(a.iter().map(OsString::from))
    }

    #[test]
    fn the_command_line_names_each_socket_once_and_absolutely() {
        assert_eq!(p(&[]), Ok(Parsed::Run(Options { bus: None, ask: crate::bus_wire::DEFAULT_BUS_SOCKET.into(), listen: None })));
        assert_eq!(
            p(&["--bus", "/run/user/1000/bus", "--ask", "/run/x/ask.sock", "--listen", "/tmp/t/guard-bus"]),
            Ok(Parsed::Run(Options { bus: Some("/run/user/1000/bus".into()), ask: "/run/x/ask.sock".into(), listen: Some("/tmp/t/guard-bus".into()) }))
        );
        assert_eq!(p(&["--help"]), Ok(Parsed::Help));
        for bad in [&["--bus"][..], &["--bus", "bus"], &["--ask", "a/b"], &["--listen", "/a/"], &["--bus", "/a", "--bus", "/b"], &["--other"], &["--ask", ""]] {
            assert!(p(bad).is_err(), "{bad:?}");
        }
    }

    /// The socket systemd hands it: one, at descriptor 3, and only when
    /// LISTEN_PID names this process (`sd_listen_fds(3)`).
    #[test]
    fn the_socket_systemd_hands_it_is_taken_only_when_meant_for_it() {
        assert_eq!(listened(4242, Some("4242"), Some("1")), Ok(Some(3)));
        assert_eq!(listened(4242, None, None), Ok(None), "no socket activation");
        assert_eq!(listened(4242, Some("4243"), Some("1")), Ok(None), "meant for another process");
        for (pid, fds) in [("4242", "2"), ("4242", "0"), ("4242", "x"), ("4242x", "1")] {
            assert!(listened(4242, Some(pid), Some(fds)).is_err(), "{pid} {fds}");
        }
        assert!(listened(4242, Some("4242"), None).is_err());
    }

    #[test]
    fn the_real_bus_is_the_one_given_or_the_runtime_folders() {
        assert_eq!(real_bus(Some("/x/bus"), Some("/run/user/7"), 7), "/x/bus");
        assert_eq!(real_bus(None, Some("/run/user/1000/"), 1000), "/run/user/1000/bus");
        assert_eq!(real_bus(None, Some("relative"), 1000), "/run/user/1000/bus");
        assert_eq!(real_bus(None, None, 1000), "/run/user/1000/bus");
    }

    #[test]
    fn the_usage_says_what_it_lets_through_and_where_it_listens() {
        let u = USAGE.replace("\n  ", " ");
        for words in ["$XDG_RUNTIME_DIR/guard-bus", "the desktop's notifications", "Secret Service", "R-017", "No file descriptor is passed"] {
            assert!(u.contains(words), "{words}");
        }
    }
}
