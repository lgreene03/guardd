//! guard-session's side of `guardd-linux`'s control socket (`wire.rs`):
//! asking it to open the session at the namespace's first process before
//! that process does anything, and, once the command has ended, for what
//! was refused to the session, which also ends guardd-linux's record of it.
//! Only root may ask, so only guard-session started as root does.

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::args::OnBlock;
use crate::telling;
use crate::wire::{self, Request, Summary};

/// How long one request to guardd-linux may take in all, from connecting to
/// the reply's end.
const WAIT: Duration = Duration::from_secs(10);
/// How long to wait before connecting again while the socket's queue of
/// connections is full.
const CONNECT_RETRY: Duration = Duration::from_millis(10);

/// The time left before `deadline`, or a timeout if none is.
pub(crate) fn left(deadline: Instant) -> io::Result<Duration> {
    let d = deadline.saturating_duration_since(Instant::now());
    if d.is_zero() { Err(io::Error::from(io::ErrorKind::TimedOut)) } else { Ok(d) }
}

/// Connect to `socket` by `deadline`. A connect that would block, as on
/// Linux while the listener's queue is full, is tried again until then
/// rather than waited on without end.
pub(crate) fn connect_by(socket: &Path, deadline: Instant) -> io::Result<UnixStream> {
    let bytes = socket.as_os_str().as_bytes();
    // SAFETY: a sockaddr_un of zeroes is a valid empty address.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= addr.sun_path.len() {
        return Err(io::Error::other("the socket's path is too long"));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (to, from) in addr.sun_path.iter_mut().zip(bytes) {
        *to = *from as libc::c_char;
    }
    // The address's length: the fields before the path, the path, its NUL.
    let len = (std::mem::size_of::<libc::sockaddr_un>() - addr.sun_path.len() + bytes.len() + 1) as libc::socklen_t;
    #[cfg(target_os = "macos")]
    {
        addr.sun_len = len as u8;
    }
    loop {
        // SAFETY: makes a socket, owned below.
        let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a descriptor just made, owned by nothing else.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: set this descriptor's flags: close-on-exec, non-blocking.
        unsafe {
            libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
            let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        // SAFETY: connects to an address this function owns, of its length.
        let r = unsafe { libc::connect(fd.as_raw_fd(), (&addr as *const libc::sockaddr_un).cast(), len) };
        if r != 0 {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EAGAIN) => {
                    std::thread::sleep(CONNECT_RETRY.min(left(deadline)?));
                    continue;
                }
                Some(libc::EINPROGRESS) => {
                    let mut p = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
                    let ms = libc::c_int::try_from(left(deadline)?.as_millis()).unwrap_or(libc::c_int::MAX).max(1);
                    // SAFETY: polls one descriptor this function owns.
                    if unsafe { libc::poll(&mut p, 1, ms) } != 1 {
                        return Err(io::Error::from(io::ErrorKind::TimedOut));
                    }
                    let mut err: libc::c_int = 0;
                    let mut n = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                    // SAFETY: reads the socket's pending error into an int this function owns.
                    unsafe { libc::getsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ERROR, (&mut err as *mut libc::c_int).cast(), &mut n) };
                    if err != 0 {
                        return Err(io::Error::from_raw_os_error(err));
                    }
                }
                _ => return Err(e),
            }
        }
        let s = UnixStream::from(fd);
        s.set_nonblocking(false)?;
        return Ok(s);
    }
}

/// Send one request and read its reply, at most `wire::MAX_REPLY` bytes.
fn ask(socket: &Path, r: &Request) -> Result<Vec<u8>, String> {
    ask_within(socket, r, WAIT)
}

/// `ask`, the whole of it within `wait`.
fn ask_within(socket: &Path, r: &Request, wait: Duration) -> Result<Vec<u8>, String> {
    let request = wire::encode_request(r).map_err(|why| format!("cannot ask guardd-linux: {why}"))?;
    let deadline = Instant::now() + wait;
    let gone = |e: io::Error| match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => format!("guardd-linux did not answer within {} s at {}", wait.as_secs_f32(), socket.display()),
        _ => format!("guardd-linux does not answer at {}: {e}", socket.display()),
    };
    let mut s = connect_by(socket, deadline).map_err(gone)?;
    s.set_write_timeout(Some(left(deadline).map_err(gone)?)).map_err(gone)?;
    s.write_all(&request).map_err(gone)?;
    s.shutdown(std::net::Shutdown::Write).map_err(gone)?;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        // macOS refuses the timeout on a socket its peer has closed; the
        // read then ends at once, so that refusal changes nothing.
        let _ = s.set_read_timeout(Some(left(deadline).map_err(gone)?));
        match s.read(&mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() > wire::MAX_REPLY {
                    return Ok(out);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(gone(e)),
        }
    }
}

/// Open a CI step's session at `pid`, this process's child, keeping each
/// of `readable` readable to it below a closed path, refusing each of
/// `located` to it and to a script's session inside it alike, a file an
/// environment variable in its own environment located as a credential
/// (R-032, `environment::located`), and letting it start a coding agent if
/// `agents`, as its workflow allows. `job` is the runner and job this
/// session's own process ran for (`account_socket::this_job`), sent so
/// `guardd-linux` keeps what this session locates apart from every other
/// job's, structurally, whether or not its own hooks ever ran for this
/// job at all. Gives the session's name and guardd-linux's mode, or why there
/// is none.
pub fn open(socket: &Path, pid: u32, job: &wire::Job, readable: &[PathBuf], located: &[wire::LocatedFile], agents: bool) -> Result<(String, String), String> {
    let readable = readable.iter().map(|p| p.as_os_str().as_bytes().to_vec()).collect();
    wire::parse_opened(&ask(socket, &Request::Open { pid, job: job.clone(), readable, located: located.to_vec(), agents })?)
}

/// How a workflow allows its steps to start a coding agent, said with each
/// refusal of one (R-012).
pub const ALLOW_AGENTS: &str = "a CI step may start a coding agent only if its workflow allows agents: set allow-agents: true on Guard's action, or name guard-shell --allow-agents {0} as the step's shell";

/// What was refused to the session, which ends guardd-linux's record of it.
pub fn end(socket: &Path, session: &str) -> Result<Summary, String> {
    wire::parse_summary(&ask(socket, &Request::End { session: session.to_owned() })?)
}

/// What guard-session says once the session's record is ended: workflow
/// command lines for standard output, its own lines for standard error,
/// and whether the step fails.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ended {
    pub out: Vec<String>,
    pub err: Vec<String>,
    pub failed: bool,
}

/// What to say once the session's record is ended, and whether that fails
/// the step. Each refusal the record names is told as a workflow command,
/// an error in enforce mode and a warning in observe mode (step 3), and the
/// rest are counted. With `on-block` fail, in enforce mode, a step with
/// refusals fails. In enforce mode a record that cannot be read fails a
/// step too, since it may then have run unguarded, as when guardd-linux
/// lost it; in observe mode it is said.
pub fn ended(mode: &str, record: Result<Summary, String>, on_block: OnBlock) -> Ended {
    match record {
        Ok(s) => {
            let enforce = s.mode == "enforce";
            let (level, done) = if enforce { ("error", "refused") } else { ("warning", "would have refused") };
            let out: Vec<String> = s
                .shown
                .iter()
                .map(|r| {
                    let title = format!("Guard {done} this step under {}", r.rule);
                    let mut message = format!("Guard {done} {} under {}: {}", telling::program(&r.program), r.rule, telling::visible(&r.path));
                    if r.rule == policy::START_AGENT.rule {
                        message.push_str("; ");
                        message.push_str(ALLOW_AGENTS);
                    } else if r.rule == policy::privilege::RULE {
                        message.push_str("; ");
                        message.push_str(policy::privilege::TOLD);
                    }
                    telling::command(level, &title, &message)
                })
                .collect();
            let mut err: Vec<String> = told(&s).into_iter().collect();
            if s.by_rule.iter().any(|(rule, _)| rule == policy::START_AGENT.rule) {
                err.push(format!("guard-session: {ALLOW_AGENTS}"));
            }
            let left = s.total.saturating_sub(out.len() as u64);
            if left > 0 && !out.is_empty() {
                err.push(format!(
                    "guard-session: {left} more refusal{} of this step {} not shown here; guardd-linux's log names each",
                    if left == 1 { "" } else { "s" },
                    if left == 1 { "is" } else { "are" }
                ));
            }
            if s.restarted {
                err.push("guard-session: guardd-linux restarted while the session ran; what it refused before then is in its log alone".into());
            }
            let failed = enforce && on_block == OnBlock::Fail && s.total > 0;
            if failed {
                err.push(format!("guard-session: failed: guardd-linux refused this step {}, and on-block is fail", times(s.total)));
            }
            Ended { out, err, failed }
        }
        Err(why) if mode == "enforce" => Ended {
            err: vec![format!("guard-session: failed: guardd-linux's record of the session could not be read, so the step may have run unguarded: {why}")],
            failed: true,
            ..Ended::default()
        },
        Err(why) => Ended { err: vec![format!("guard-session: cannot read guardd-linux's record of the session: {why}")], ..Ended::default() },
    }
}

/// `once`, or `N times`.
fn times(n: u64) -> String {
    if n == 1 { "once".to_owned() } else { format!("{n} times") }
}

/// The line that tells what was refused, by rule and count alone, never a
/// path or a program, which a session chose: none if nothing was.
pub fn told(s: &Summary) -> Option<String> {
    if s.total == 0 {
        return None;
    }
    let rules: Vec<String> = s.by_rule.iter().map(|(rule, n)| format!("{rule} {n}")).collect();
    let verb = if s.mode == "observe" { "would have refused" } else { "refused" };
    Some(format!("guard-session: guardd-linux {verb} this session {} ({}); its log names each", times(s.total), rules.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    /// A stand-in guardd-linux that answers each connection with one reply,
    /// after reading the request to its end.
    fn stand_in(replies: Vec<Vec<u8>>) -> (PathBuf, std::thread::JoinHandle<Vec<Vec<u8>>>) {
        let dir = std::env::temp_dir().join(format!("guard-session-ask-{}-{}", std::process::id(), replies.len()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("c.sock");
        let l = UnixListener::bind(&path).unwrap();
        let h = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for reply in replies {
                let (mut s, _) = l.accept().unwrap();
                let mut req = Vec::new();
                s.read_to_end(&mut req).unwrap();
                asked.push(req);
                s.write_all(&reply).unwrap();
            }
            asked
        });
        (path, h)
    }

    #[test]
    fn it_asks_to_open_and_end_and_reads_each_reply() {
        let summary = Summary { mode: "enforce".into(), total: 2, by_rule: vec![("R-026".into(), 2)], ..Summary::default() };
        let (path, h) = stand_in(vec![wire::opened_reply("1002.7", "enforce"), wire::encode_summary(&summary), wire::error_reply("no such session")]);
        let readable = [PathBuf::from("/home/runner/work/_temp/0c5e.sh")];
        let located = [wire::LocatedFile { path: b"/home/runner/.aws/ci-credentials".to_vec(), ident: Some((64, 9001)) }];
        let job = wire::Job { runner: "runner-1".into(), job: "7.1.build".into() };
        assert_eq!(open(&path, 1002, &job, &readable, &located, true), Ok(("1002.7".to_owned(), "enforce".to_owned())));
        assert_eq!(end(&path, "1002.7"), Ok(summary));
        assert_eq!(end(&path, "1002.7"), Err("guardd-linux refused: no such session".to_owned()));
        let asked = h.join().unwrap();
        assert_eq!(
            wire::parse_request(&asked[0]),
            Ok(Request::Open { pid: 1002, job: job.clone(), readable: vec![readable[0].as_os_str().as_bytes().to_vec()], located: located.to_vec(), agents: true })
        );
        assert_eq!(wire::parse_request(&asked[1]), Ok(Request::End { session: "1002.7".into() }));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// More readable files than a request holds is said, not
    /// cut to fit.
    #[test]
    fn more_readable_files_than_a_request_holds_is_said() {
        let many: Vec<PathBuf> = (0..=wire::MAX_READABLE).map(|i| PathBuf::from(format!("/r/{i}"))).collect();
        let e = open(Path::new("/nonexistent/guard-linux/control.sock"), 5, &wire::Job::default(), &many, &[], false).unwrap_err();
        assert!(e.starts_with("cannot ask guardd-linux: "), "{e}");
    }

    /// The whole request, from connecting to the reply's end,
    /// has one deadline, so a daemon that trickles its reply cannot hold a
    /// step past it.
    #[test]
    fn a_reply_that_trickles_is_given_up_on_at_the_deadline() {
        let dir = std::env::temp_dir().join(format!("guard-session-trickle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("c.sock");
        let l = UnixListener::bind(&path).unwrap();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut req = Vec::new();
            s.read_to_end(&mut req).unwrap();
            for b in b"ok 1002.7 enforce" {
                if s.write_all(&[*b]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let started = std::time::Instant::now();
        let e = ask_within(&path, &Request::End { session: "1002.7".into() }, Duration::from_millis(300)).unwrap_err();
        assert!(started.elapsed() < Duration::from_millis(900), "{:?}", started.elapsed());
        assert!(e.contains("did not answer within"), "{e}");
        let _ = h.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_daemon_is_said_plainly() {
        let e = open(Path::new("/nonexistent/guard-linux/control.sock"), 5, &wire::Job::default(), &[], &[], false).unwrap_err();
        assert!(e.starts_with("guardd-linux does not answer at /nonexistent/guard-linux/control.sock: "), "{e}");
    }

    /// In enforce mode a record that cannot be read, the case
    /// in which the step may have run unguarded, fails a step that
    /// succeeded; in observe mode it is told. A record kept across a restart
    /// says so.
    #[test]
    fn an_unread_record_fails_the_step_in_enforce_mode_only() {
        let e = ended("enforce", Err("guardd-linux refused: no such session".into()), OnBlock::Tell);
        assert!(e.failed);
        assert_eq!(e.err, ["guard-session: failed: guardd-linux's record of the session could not be read, so the step may have run unguarded: guardd-linux refused: no such session"]);
        let e = ended("observe", Err("guardd-linux does not answer".into()), OnBlock::Fail);
        assert!(!e.failed);
        assert_eq!(e.err, ["guard-session: cannot read guardd-linux's record of the session: guardd-linux does not answer"]);
        let kept = Summary { mode: "enforce".into(), total: 1, by_rule: vec![("R-026".into(), 1)], restarted: true, ..Summary::default() };
        let e = ended("enforce", Ok(kept), OnBlock::Tell);
        assert!(!e.failed);
        assert_eq!(e.err.len(), 2);
        assert!(e.err[1].contains("guardd-linux restarted while the session ran"), "{:?}", e.err);
        assert_eq!(ended("enforce", Ok(Summary { mode: "enforce".into(), ..Summary::default() }), OnBlock::Fail), Ended::default());
    }

    fn refusal(i: usize) -> wire::Shown {
        wire::Shown { rule: "R-026".into(), program: b"/usr/bin/cat".to_vec(), path: format!("/w/_temp/{i}").into_bytes() }
    }

    /// Step 3: each refusal the record names is told on the step's own log
    /// as a workflow command, an error in enforce mode and a warning in
    /// observe mode, each value made visible and escaped; the rest are
    /// counted on one line.
    #[test]
    fn each_refusal_is_told_as_a_workflow_command_and_the_rest_counted() {
        let s = Summary { mode: "enforce".into(), total: 20, by_rule: vec![("R-026".into(), 20)], shown: (0..3).map(refusal).collect(), ..Summary::default() };
        let e = ended("enforce", Ok(s.clone()), OnBlock::Tell);
        assert_eq!(e.out.len(), 3);
        assert_eq!(e.out[0], "::error title=Guard refused this step under R-026::Guard refused /usr/bin/cat under R-026: /w/_temp/0");
        assert!(e.err.contains(&"guard-session: 17 more refusals of this step are not shown here; guardd-linux's log names each".to_owned()), "{:?}", e.err);
        assert!(!e.failed, "on-block tell");
        let o = ended("observe", Ok(Summary { mode: "observe".into(), ..s }), OnBlock::Fail);
        assert_eq!(o.out[2], "::warning title=Guard would have refused this step under R-026::Guard would have refused /usr/bin/cat under R-026: /w/_temp/2");
        assert!(!o.failed, "observe mode fails nothing");
        // A path that holds a line break and a command stays one line.
        let odd = wire::Shown { rule: "R-001".into(), program: b"/bin/sh".to_vec(), path: b"/x\n::stop-commands::t\xff".to_vec() };
        let e = ended("enforce", Ok(Summary { mode: "enforce".into(), total: 1, by_rule: vec![("R-001".into(), 1)], shown: vec![odd], ..Summary::default() }), OnBlock::Tell);
        assert_eq!(e.out, ["::error title=Guard refused this step under R-001::Guard refused /bin/sh under R-001: /x\\u{A}::stop-commands::t\\x{FF}"]);
    }

    /// Seen once under load: a record whose program guardd-linux could not
    /// read made the step's log say "Guard refused  under R-026". An empty
    /// program is named as one not read, in either mode.
    #[test]
    fn a_program_not_read_is_named_never_left_out() {
        let cat = wire::Shown { rule: "R-026".into(), program: Vec::new(), path: b"/w/_temp/0".to_vec() };
        let s = Summary { mode: "enforce".into(), total: 1, by_rule: vec![("R-026".into(), 1)], shown: vec![cat], ..Summary::default() };
        let e = ended("enforce", Ok(s.clone()), OnBlock::Tell);
        assert_eq!(e.out, ["::error title=Guard refused this step under R-026::Guard refused (unknown) under R-026: /w/_temp/0"]);
        let o = ended("observe", Ok(Summary { mode: "observe".into(), ..s }), OnBlock::Tell);
        assert_eq!(o.out, ["::warning title=Guard would have refused this step under R-026::Guard would have refused (unknown) under R-026: /w/_temp/0"]);
        assert!(!e.out.iter().chain(&o.out).any(|l| l.contains("refused  under")), "{:?} {:?}", e.out, o.out);
    }

    /// A refused start of a coding agent says how
    /// the workflow allows one, on the step's log and on its own line.
    #[test]
    fn a_refused_agent_says_how_to_allow_one() {
        let agent = wire::Shown { rule: "R-012".into(), program: b"/usr/bin/dash".to_vec(), path: b"/home/runner/.local/share/claude/versions/2.1".to_vec() };
        let s = Summary { mode: "enforce".into(), total: 1, by_rule: vec![("R-012".into(), 1)], shown: vec![agent], ..Summary::default() };
        let e = ended("enforce", Ok(s.clone()), OnBlock::Fail);
        assert_eq!(e.out.len(), 1);
        assert!(e.out[0].starts_with("::error title=Guard refused this step under R-012::Guard refused /usr/bin/dash under R-012: /home/runner/.local/share/claude/versions/2.1; "), "{}", e.out[0]);
        assert!(e.out[0].contains("allow-agents: true on Guard's action"), "{}", e.out[0]);
        assert!(e.err.contains(&format!("guard-session: {ALLOW_AGENTS}")), "{:?}", e.err);
        assert!(e.failed);
        let other = ended("enforce", Ok(Summary { by_rule: vec![("R-026".into(), 1)], shown: vec![refusal(0)], ..s }), OnBlock::Fail);
        assert!(!other.err.iter().any(|l| l.contains("allow-agents")), "{:?}", other.err);
    }

    /// R-027: a step refused a program that could make it root is told, on
    /// its log, that Guard keeps sessions from becoming root.
    #[test]
    fn a_step_refused_becoming_root_is_told_why() {
        let run0 = wire::Shown { rule: "R-027".into(), program: b"/usr/bin/bash".to_vec(), path: b"/usr/bin/systemd-run".to_vec() };
        let s = Summary { mode: "enforce".into(), total: 1, by_rule: vec![("R-027".into(), 1)], shown: vec![run0], ..Summary::default() };
        let e = ended("enforce", Ok(s), OnBlock::Fail);
        assert_eq!(
            e.out,
            [format!(
                "::error title=Guard refused this step under R-027::Guard refused /usr/bin/bash under R-027: /usr/bin/systemd-run; {}",
                policy::privilege::TOLD
            )]
        );
        assert!(!e.err.iter().any(|l| l.contains("allow-agents")), "{:?}", e.err);
    }

    /// `on-block: fail`: in enforce mode a step with refusals fails, with
    /// guard-session's failure line; in observe mode, or with tell, or with
    /// nothing refused, it does not.
    #[test]
    fn on_block_fail_fails_a_step_with_refusals_in_enforce_mode_only() {
        let s = |mode: &str, total: u64| Summary { mode: mode.into(), total, by_rule: vec![("R-026".into(), total)], shown: vec![refusal(0)], ..Summary::default() };
        let e = ended("enforce", Ok(s("enforce", 2)), OnBlock::Fail);
        assert!(e.failed);
        assert!(e.err.contains(&"guard-session: failed: guardd-linux refused this step 2 times, and on-block is fail".to_owned()), "{:?}", e.err);
        assert!(!ended("enforce", Ok(s("enforce", 2)), OnBlock::Tell).failed);
        assert!(!ended("observe", Ok(s("observe", 2)), OnBlock::Fail).failed);
        assert!(!ended("enforce", Ok(Summary { mode: "enforce".into(), ..Summary::default() }), OnBlock::Fail).failed);
        assert!(ended("enforce", Ok(s("enforce", 1)), OnBlock::Fail).err.iter().any(|l| l.ends_with("refused this step once, and on-block is fail")));
    }

    #[test]
    fn the_line_names_rules_and_counts_never_a_path() {
        let mut s = Summary { mode: "enforce".into(), total: 3, by_rule: vec![("R-001".into(), 1), ("R-026".into(), 2)], ..Summary::default() };
        s.shown.push(wire::Shown { rule: "R-026".into(), program: b"/usr/bin/cat".to_vec(), path: b"::error::forged".to_vec() });
        assert_eq!(told(&s).as_deref(), Some("guard-session: guardd-linux refused this session 3 times (R-001 1, R-026 2); its log names each"));
        s.mode = "observe".into();
        s.total = 1;
        s.by_rule = vec![("R-026".into(), 1)];
        assert_eq!(told(&s).as_deref(), Some("guard-session: guardd-linux would have refused this session once (R-026 1); its log names each"));
        assert_eq!(told(&Summary { mode: "enforce".into(), ..Summary::default() }), None);
    }
}
