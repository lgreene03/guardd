//! The proxy itself, on Linux: start the agent, listen, and for each
//! connection ask `guardd-linux` who connected and pass it on as answered.

use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use super::args::Options;
use super::limits::{Held, JUDGING_PER_ACCOUNT, JUDGING_WAIT, Kind, Places, SERVED_PER_ACCOUNT, Throttle, Turns, raise_descriptors};
use super::protocol::Ended;
use super::relay::{self, Timed};
use super::start::{self, Seen};
use super::tell::{self, SIGNIN_REACH_WAIT, SIGNIN_WAIT, tell_signin};
use crate::agent_wire::{self, Answer};

/// How long guardd-linux may take to be reached, as it restarts.
const REACH_WAIT: Duration = Duration::from_secs(2);
/// How long it may take to answer.
const ANSWER_WAIT: Duration = Duration::from_secs(6);
/// How long the agent may take to make its socket.
const AGENT_START_WAIT: Duration = Duration::from_secs(5);
/// How long the agent may take to accept a connection, and over one answer
/// to a session's `ssh`, which asks only for its list and a signature.
const AGENT_ANSWER_WAIT: Duration = Duration::from_secs(30);

/// Write a line, at most so many a second, saying first how many were left out
/// in the second before.
fn say(line: impl AsRef<str>) {
    static THROTTLE: OnceLock<Mutex<Throttle>> = OnceLock::new();
    let (write, left_out) = THROTTLE.get_or_init(|| Mutex::new(Throttle::new(Instant::now()))).lock().unwrap_or_else(PoisonError::into_inner).allow(Instant::now());
    let mut out = io::stdout().lock();
    if let Some(n) = left_out {
        let _ = writeln!(out, "guard-ssh-agent: {n} more lines in the second before were left out, so that the journal keeps up");
    }
    if write {
        let _ = writeln!(out, "guard-ssh-agent: {}", line.as_ref());
    }
    let _ = out.flush();
}

fn seen(p: &Path) -> io::Result<Seen> {
    let m = std::fs::symlink_metadata(p)?;
    Ok(Seen { uid: m.uid(), mode: m.mode(), is_dir: m.is_dir(), is_link: m.file_type().is_symlink() })
}

/// Remove a socket left at `p` by an earlier run; anything else there is
/// refused, never removed.
fn clear_socket(p: &Path) -> Result<(), String> {
    use std::os::unix::fs::FileTypeExt;
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(p).map_err(|e| format!("cannot remove the old socket {}: {e}", p.display())),
        Ok(_) => Err(format!("{} is there and is not a socket, so it is left as it is", p.display())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot look at {}: {e}", p.display())),
    }
}

/// Run the proxy; gives the exit status.
pub fn run(o: Options) -> i32 {
    raise_descriptors();
    // SAFETY: reads this process's effective user.
    let me = unsafe { libc::geteuid() };
    if let Some(why) = start::account_fault(me, o.developer) {
        say(why);
        return 2;
    }
    let dir = PathBuf::from(&o.dir);
    let parent = dir.parent().unwrap_or(Path::new("/"));
    match (seen(&dir), seen(parent)) {
        (Ok(d), Ok(p)) => {
            if let Some(why) = start::dir_fault(d, p, me) {
                say(format!("{}: {why}", dir.display()));
                return 2;
            }
        }
        (Err(e), _) | (_, Err(e)) => {
            say(format!("cannot look at {}: {e}", dir.display()));
            return 2;
        }
    }
    let keys = dir.join("keys");
    if seen(&keys).is_err()
        && let Err(e) = std::fs::create_dir(&keys)
    {
        say(format!("cannot make {}: {e}", keys.display()));
        return 2;
    }
    let _ = std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700));
    match seen(&keys) {
        Ok(k) => {
            if let Some(why) = start::keys_fault(k, me) {
                say(format!("{}: {why}", keys.display()));
                return 2;
            }
        }
        Err(e) => {
            say(format!("cannot look at {}: {e}", keys.display()));
            return 2;
        }
    }
    let agent_sock = keys.join("agent.sock");
    let proxy_sock = dir.join("agent.sock");
    for p in [&agent_sock, &proxy_sock] {
        if let Err(why) = clear_socket(p) {
            say(why);
            return 2;
        }
    }

    // The agent, OpenSSH's, in the foreground as this process's child, with
    // nothing of this process's environment but a plain PATH.
    let mut child = match Command::new(&o.agent)
        .arg("-D")
        .arg("-a")
        .arg(&agent_sock)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            say(format!("cannot start the agent, {}: {e}", o.agent));
            return 1;
        }
    };
    let started = Instant::now();
    while UnixStream::connect(&agent_sock).is_err() {
        if started.elapsed() > AGENT_START_WAIT || matches!(child.try_wait(), Ok(Some(_))) {
            say(format!("the agent, {}, made no socket at {} within {} s", o.agent, agent_sock.display(), AGENT_START_WAIT.as_secs()));
            let _ = child.kill();
            return 1;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let listener = match UnixListener::bind(&proxy_sock) {
        Ok(l) => l,
        Err(e) => {
            say(format!("cannot listen at {}: {e}", proxy_sock.display()));
            let _ = child.kill();
            return 1;
        }
    };
    // Any account may connect, since connecting needs write permission on
    // the socket (unix(7)); the proxy serves the developer and root alone.
    if let Err(e) = std::fs::set_permissions(&proxy_sock, std::fs::Permissions::from_mode(0o666)) {
        say(format!("cannot open {} to the developer: {e}", proxy_sock.display()));
        let _ = child.kill();
        return 1;
    }
    say(format!(
        "serving uid {} at {}, its agent {} at {}, asking guardd-linux at {}",
        o.developer,
        proxy_sock.display(),
        o.agent,
        agent_sock.display(),
        o.ask
    ));

    // This machine's own host keys, read now and again when they change: a
    // session's ssh may not sign in here.
    say(format!("{} of this machine's own SSH host keys read from {}", super::hostkeys::machine().len(), super::hostkeys::DIR));

    // If the agent ends, so does the proxy, and systemd starts both again.
    std::thread::Builder::new()
        .name("agent".into())
        .spawn(move || {
            let status = child.wait();
            say(format!("the agent ended ({status:?}); ending, so that both start again"));
            std::process::exit(1);
        })
        .expect("the agent's thread starts");

    // Slots for each account, counted once the peer is known.
    let places = Arc::new(Places::default());
    let o = Arc::new(o);
    let agent_sock: Arc<str> = agent_sock.to_string_lossy().into();
    for c in listener.incoming() {
        let Ok(c) = c else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        // Who connected, before anything is read: another account's is
        // closed at once, its bytes never read.
        let (pid, uid) = match crate::pidfd::peer_cred(c.as_fd()) {
            Ok((pid, uid, _)) => (pid, uid),
            Err(e) => {
                say(format!("closed a connection at once: the kernel gave no credentials for it: {e}"));
                continue;
            }
        };
        if uid != o.developer && uid != 0 {
            say(format!("closed pid {pid}'s connection at once, uid {uid}: this agent serves uid {} and root alone", o.developer));
            continue;
        }
        // One more than are judged at once waits here, and those after it to
        // be accepted, rather than being closed: judging one is short, and
        // bounded though guardd-linux is away.
        let Some(judging) = places.wait(uid, Kind::Judging, JUDGING_WAIT) else {
            say(format!("closed pid {pid}'s connection: uid {uid} had {JUDGING_PER_ACCOUNT} others being judged for {} s", JUDGING_WAIT.as_secs()));
            continue;
        };
        let (o, agent_sock, places) = (Arc::clone(&o), Arc::clone(&agent_sock), Arc::clone(&places));
        // A thread that cannot start drops the connection and its slot.
        let _ = std::thread::Builder::new().name("connection".into()).spawn(move || one(c, pid, uid, judging, &places, &o, &agent_sock));
    }
    1
}

/// Refuse a connection, and say `why`: every request answered with failure,
/// nothing passed on, and one deadline for all of it, in a refused one's
/// slot; closed with no answer when its account has none left, `why` then
/// said from the slot it had.
fn refuse(c: UnixStream, held: Held, why: String) {
    let slot = held.change(Kind::Refused);
    say(why);
    if slot.is_ok() {
        relay::refused(&mut Timed::overall(c, relay::REFUSED_WAIT));
    }
    drop(slot);
}

/// Ask guardd-linux about the process the pidfd names, whose end of the
/// connection is the socket `peer_ino`.
fn ask(path: &str, peer_ino: u64, pidfd: std::os::fd::BorrowedFd<'_>) -> Result<Answer, String> {
    tell::ask_line(path, &agent_wire::encode_ask(peer_ino), pidfd, REACH_WAIT, ANSWER_WAIT)
}

/// Serve one connection of the account `uid`, holding a judging slot
/// until it is answered.
fn one(c: UnixStream, pid: u32, uid: u32, judging: Held, places: &Arc<Places>, o: &Options, agent_sock: &str) {
    let pidfd = match crate::pidfd::peer_pidfd(c.as_fd()) {
        Ok(p) => p,
        Err(e) => {
            return refuse(c, judging, format!("refused pid {pid}: the kernel gave no pidfd for it, so who connected cannot be judged: {e}"));
        }
    };
    let peer_ino = match super::diag::peer_inode(c.as_fd()) {
        Ok(i) => u64::from(i),
        Err(e) => {
            say(format!("pid {pid}: the connection's other end could not be named, so a session's ssh is refused on it: {e}"));
            0
        }
    };
    let answer = match ask(&o.ask, peer_ino, pidfd.as_fd()) {
        Ok(a) => a,
        Err(why) => {
            return refuse(c, judging, format!("refused pid {pid}: {why}; until guardd-linux answers, a session cannot be told from the developer, so no one is let through"));
        }
    };
    let recorded = || format!("refused pid {pid}: guardd-linux answered a connection with an answer for a sign-in");
    // Judged: its slot is the next one's, whatever the agent or the peer takes.
    let held = match judging.change(relay::slot_for(&answer)) {
        Ok(h) => h,
        Err(judging) => {
            let why = match answer {
                Answer::Refused { why } => why,
                Answer::Recorded => recorded(),
                Answer::Bound { .. } => format!("refused pid {pid}: uid {uid} has {SERVED_PER_ACCOUNT} connections of sessions' ssh served already"),
                Answer::Outside => format!("refused pid {pid}: uid {uid} has {SERVED_PER_ACCOUNT} connections outside sessions served already"),
            };
            return refuse(c, judging, why);
        }
    };
    match answer {
        Answer::Refused { why } => refuse(c, held, why),
        Answer::Recorded => refuse(c, held, recorded()),
        Answer::Outside | Answer::Bound { .. } => {
            // Its queue may be full of connections left while it waited at a
            // prompt, and a plain connect(2) waits for room without end.
            let agent = match tell::connect_within(agent_sock, AGENT_ANSWER_WAIT) {
                Ok(a) => a,
                Err(e) => {
                    return refuse(c, held, format!("refused pid {pid}: the agent could not be reached at {agent_sock}: {e}"));
                }
            };
            if let Answer::Bound { session } = answer {
                let _ = agent.set_read_timeout(Some(AGENT_ANSWER_WAIT));
                let _ = agent.set_write_timeout(Some(AGENT_ANSWER_WAIT));
                let (mut c, mut agent) = (Timed::per_message(c, relay::BOUND_IDLE), agent);
                // The process is named by the pidfd it was asked about with,
                // which the sign-in's telling is made with as well, while
                // the process waits for its signature.
                let mut turns = Turns::new(Arc::clone(places), uid, AGENT_ANSWER_WAIT);
                let mut tell = |host: &[u8]| tell_signin(&o.ask, peer_ino, pidfd.as_fd(), host, Some(&session));
                let told = relay::judged(&mut c, &mut agent, &mut turns, &mut super::hostkeys::machine, &mut tell);
                if let Some(Err(why)) = &told.signin {
                    say(format!(
                        "could not tell guardd-linux which host key pid {pid}, ssh, in session {session} signed in to ({why}); the sign-in was held up for {} ms at most and went through",
                        SIGNIN_REACH_WAIT.as_millis() + SIGNIN_WAIT.as_millis()
                    ));
                }
                if !told.refused.is_empty() {
                    say(format!(
                        "refused {} to pid {pid}, ssh, in session {session} (R-007): from a session the agent only lists keys and signs a sign-in to the host the connection is bound to; SSH keys are kept from sessions, so load a key with ssh-add from your own shell",
                        told.refused.join(", ")
                    ));
                }
                match told.ended {
                    Some(Ended::Forwarding) => say(format!(
                        "refused to forward the SSH agent from session {session}, pid {pid}, ssh, to another host (R-007): a session's ssh may sign in with your keys through the agent, but not lend them to the far side; the connection was ended"
                    )),
                    Some(Ended::ThisMachine) => say(format!(
                        "refused the SSH agent to pid {pid}, ssh, in session {session}, signing in to this machine (R-007): a sign-in here starts a shell outside any session, so a session's ssh may not sign in to this machine's own SSH server through the agent; the connection was ended"
                    )),
                    Some(Ended::BadBind) => say(format!(
                        "ended the SSH agent's connection from pid {pid}, ssh, in session {session} (R-007): it bound the connection to a host a second time, or in a form not known"
                    )),
                    None => {}
                }
                if let Some(why) = told.failed {
                    say(format!("pid {pid}, ssh, in session {session}: the connection ended: {why}"));
                }
                drop(c);
                relay::wait_out(&agent, turns);
            } else {
                drop(pidfd);
                let _ = relay::whole(c, agent);
            }
            drop(held);
        }
    }
}
