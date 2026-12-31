//! The proxy itself, on Linux: take the socket systemd hands it, or make
//! one for a test; for each connection, the account's own alone, sign the
//! client in, sign in to the real bus as the account, and relay
//! (`relay.rs`), asking `guardd-linux` with the client's pidfd.

use std::io::{self, Write};
use std::os::fd::{AsFd, FromRawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use super::args::{self, Options};
use super::ask::Asker;
use super::limits::Throttle;
use super::relay::{self, Ended};
use super::sasl;
use super::shares::{Full, MAX_CONNECTIONS, MAX_PER_PROCESS, Shares};

/// How long a client and the bus may take over the whole handshake.
const HANDSHAKE_WAIT: Duration = Duration::from_secs(10);
/// How long a write to a client or the bus may wait: a client that stops
/// reading is closed after it, its bus connection with it, so it holds no
/// other.
const WRITE_WAIT: Duration = Duration::from_secs(30);

/// A line for the journal, so many a second at most, as the SSH agent's
/// proxy says its own.
fn say(line: String) {
    static THROTTLE: OnceLock<Mutex<Throttle>> = OnceLock::new();
    let (write, left_out) = THROTTLE.get_or_init(|| Mutex::new(Throttle::new(Instant::now()))).lock().unwrap_or_else(PoisonError::into_inner).allow(Instant::now());
    let mut out = io::stdout().lock();
    if let Some(n) = left_out {
        let _ = writeln!(out, "guard-bus-proxy: {n} more lines in the second before were left out, so that the journal keeps up");
    }
    if write {
        let _ = writeln!(out, "guard-bus-proxy: {line}");
    }
    let _ = out.flush();
}

/// The listening socket: systemd's, or one made at `--listen`.
fn listener(o: &Options) -> Result<UnixListener, String> {
    let env = |k: &str| std::env::var(k).ok();
    let handed = args::listened(std::process::id(), env("LISTEN_PID").as_deref(), env("LISTEN_FDS").as_deref())?;
    // SAFETY: read and cleared before any thread starts, so no other reads
    // the environment meanwhile; the programs this one never starts need
    // none of it.
    unsafe {
        std::env::remove_var("LISTEN_PID");
        std::env::remove_var("LISTEN_FDS");
        std::env::remove_var("LISTEN_FDNAMES");
    }
    match (handed, &o.listen) {
        (Some(fd), None) => {
            // SAFETY: systemd handed this descriptor to this process alone,
            // and it is taken here once.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
            Ok(unsafe { UnixListener::from_raw_fd(fd) })
        }
        (_, Some(at)) => {
            use std::os::unix::fs::FileTypeExt;
            match std::fs::symlink_metadata(at) {
                Ok(m) if m.file_type().is_socket() => std::fs::remove_file(at).map_err(|e| format!("cannot remove the old socket {at}: {e}"))?,
                Ok(_) => return Err(format!("{at} is there and is not a socket, so it is left as it is")),
                Err(_) => {}
            }
            let l = UnixListener::bind(at).map_err(|e| format!("cannot listen at {at}: {e}"))?;
            std::fs::set_permissions(at, std::fs::Permissions::from_mode(0o600)).map_err(|e| format!("cannot keep {at} to its account: {e}"))?;
            Ok(l)
        }
        (None, None) => Err("no socket was handed to it by systemd, and --listen names none".into()),
    }
}

/// Run the proxy; gives the exit status.
pub fn run(o: Options) -> i32 {
    // SAFETY: reads this process's effective user.
    let me = unsafe { libc::geteuid() };
    if me == 0 {
        say("runs as the account whose bus it stands in front of, never as root".into());
        return 2;
    }
    let l = match listener(&o) {
        Ok(l) => l,
        Err(e) => {
            say(e);
            return 2;
        }
    };
    let bus = args::real_bus(o.bus.as_deref(), std::env::var("XDG_RUNTIME_DIR").ok().as_deref(), me);
    say(format!("serving uid {me}, its real bus at {bus}, asking guardd-linux at {}", o.ask));
    let shares = Arc::new(Shares::default());
    let (bus, path) = (Arc::new(bus), Arc::new(o.ask));
    for c in l.incoming() {
        let Ok(c) = c else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        // Who connected, before anything is read: another account's
        // connection is closed at once.
        let (pid, uid) = match crate::pidfd::peer_cred(c.as_fd()) {
            Ok((pid, uid, _)) => (pid, uid),
            Err(e) => {
                say(format!("closed a connection at once: the kernel gave no credentials for it: {e}"));
                continue;
            }
        };
        if uid != me {
            say(format!("closed pid {pid}'s connection at once, uid {uid}: this proxy serves uid {me} alone"));
            continue;
        }
        let share = match shares.take(pid) {
            Ok(s) => s,
            Err(Full::All) => {
                say(format!("closed pid {pid}'s connection at once: {MAX_CONNECTIONS} are served already"));
                continue;
            }
            Err(Full::Process) => {
                say(format!("closed pid {pid}'s connection at once: {MAX_PER_PROCESS} of its own are served already"));
                continue;
            }
        };
        let (bus, path) = (Arc::clone(&bus), Arc::clone(&path));
        let spawned = std::thread::Builder::new().name("connection".into()).spawn(move || {
            let _share = share;
            one(c, pid, me, &bus, &path);
        });
        if spawned.is_err() {
            say(format!("closed pid {pid}'s connection: no thread could start for it"));
        }
    }
    1
}

/// The name of the program the process `pid` runs, the last part of the file
/// the kernel gives for it: what its notifications are shown under. Empty
/// where it cannot be read; the filter takes only plain characters of it.
fn program_of(pid: u32) -> String {
    std::fs::read_link(format!("/proc/{pid}/exe")).map(|exe| super::ask::program_name(&exe)).unwrap_or_default()
}

/// Serve one connection of the process `pid`.
fn one(c: UnixStream, pid: u32, me: u32, bus_path: &str, ask_path: &str) {
    let pidfd = match crate::pidfd::peer_pidfd(c.as_fd()) {
        Ok(p) => Some(Arc::new(p)),
        Err(e) => {
            say(format!("pid {pid}: the kernel gave no pidfd for its connection, so it is refused the Secret Service and its refusals are told here alone: {e}"));
            None
        }
    };
    let peer_ino = match super::diag::peer_inode(c.as_fd()) {
        Ok(i) => u64::from(i),
        Err(e) => {
            say(format!("pid {pid}: the connection's other end could not be named, so it is refused the Secret Service: {e}"));
            0
        }
    };
    // One deadline for the whole handshake, both sides of it, however
    // many reads it takes.
    let until = Instant::now() + HANDSHAKE_WAIT;
    let mut upstream = None;
    let leftover = sasl::serve(&mut sasl::Within::new(&c, until), me, || {
        let b = UnixStream::connect(bus_path).map_err(|e| format!("the real bus could not be reached at {bus_path}: {e}"))?;
        let (guid, left) = sasl::client(&mut sasl::Within::new(&b, until), me)?;
        if !left.is_empty() {
            return Err("the real bus sent bytes before it was asked anything".into());
        }
        upstream = Some(b);
        Ok(guid)
    });
    let (leftover, b) = match (leftover, upstream) {
        (Ok(l), Some(b)) => (l, b),
        (Err(e), _) => {
            say(format!("pid {pid}: the handshake failed: {e}"));
            return;
        }
        (Ok(_), None) => return,
    };
    // Connections a session keeps open while idle; a write that waits on
    // a peer that stops reading is given up after its wait.
    let _ = c.set_read_timeout(None);
    let _ = b.set_read_timeout(None);
    let _ = c.set_write_timeout(Some(WRITE_WAIT));
    let _ = b.set_write_timeout(Some(WRITE_WAIT));
    let judge = Arc::new(Asker { path: ask_path.to_owned(), pidfd, peer_ino, program: program_of(pid), say });
    match relay::relay(c, b, leftover, judge, relay::SETTINGS) {
        Ended::Client => {}
        other => say(format!("pid {pid}: the connection ended: {other:?}")),
    }
}
