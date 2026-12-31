//! guard-session's side of guardd-linux's account socket (`wire.rs`).
//! Started as an account that sudo will not make root, guard-session asks
//! guardd-linux to make the step's session as root: it sends its own
//! options, the step's cleaned environment, and its standard input, output
//! and error and its working folder by SCM_RIGHTS, then stays the step's
//! process, passing on each signal that ends a step, until the step's status
//! comes back. The runner's hooks open and end the job's record here too.

use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::args::{self, Options};
use crate::fdpass;
use crate::guard;
use crate::wire::{self, AccountRequest, RunLine, Summary};

/// How long guardd-linux may take to start the step, from connecting.
pub const START_WAIT: Duration = Duration::from_secs(10);
/// How long a hook's request may take in all.
const JOB_WAIT: Duration = Duration::from_secs(10);
/// How often the step's process looks for a signal to pass on, while it
/// waits for the status.
const TICK: Duration = Duration::from_millis(50);
/// The most of the reply kept unread past a line's end.
const MAX_LINE: usize = 256;

/// What asking guardd-linux to run the step came to.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The step ran there, and this is its status.
    Ran(i32),
    /// It did not start, and why.
    NotStarted(String),
}

/// The request for a step: `o`'s options but for the account and
/// `--allow-missing`, which guardd-linux alone decides, and `env`.
pub fn run_request(o: &Options, env: &[(std::ffi::OsString, std::ffi::OsString)]) -> Result<Vec<u8>, String> {
    let args = args::to_args(o).iter().map(|a| a.as_bytes().to_vec()).collect();
    let env = env
        .iter()
        .map(|(k, v)| {
            let mut pair = k.as_bytes().to_vec();
            pair.push(b'=');
            pair.extend_from_slice(v.as_bytes());
            pair
        })
        .collect();
    wire::encode_account_request(&AccountRequest::Run { args, env }).map_err(|why| format!("cannot ask guardd-linux: {why}"))
}

/// Why a step did not start through the account socket.
#[derive(Debug, PartialEq, Eq)]
pub enum NotStarted {
    /// Nothing was sent, or guardd-linux refused: the step did not start,
    /// and another route may be taken.
    Refused(String),
    /// The whole request was sent and no answer came: the step may have
    /// started, so no other route is taken.
    NoAnswer(String),
}

/// The user the server at the other end runs as, by the kernel's
/// credentials for the connection.
pub fn server_uid(s: &UnixStream) -> io::Result<u32> {
    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: fills a ucred this function owns, of the length given.
        if unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut cred as *mut libc::ucred).cast(), &mut len) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(cred.uid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: fills two integers this function owns.
        if unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(uid)
    }
}

/// Connect to the account socket by `deadline`, and check that `server`,
/// root for guardd-linux, is the user who answers.
fn connect_to(socket: &Path, deadline: Instant, server: u32) -> Result<UnixStream, String> {
    let s = guard::connect_by(socket, deadline).map_err(|e| format!("guardd-linux does not answer at {}: {e}", socket.display()))?;
    match server_uid(&s) {
        Ok(uid) if uid == server => Ok(s),
        Ok(uid) => Err(format!("what answers at {} runs as uid {uid}, not guardd-linux's", socket.display())),
        Err(e) => Err(format!("cannot tell who answers at {}: {e}", socket.display())),
    }
}

/// Send `request` with `fds` on its first byte to the account socket, where
/// `server` must answer, and read the first line of the reply by
/// `deadline`: the stream, once the step has started, or why it has not.
pub fn start(socket: &Path, request: &[u8], fds: &[BorrowedFd<'_>], deadline: Instant, server: u32) -> Result<(UnixStream, Vec<u8>), NotStarted> {
    let gone = |e: io::Error| match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => format!("guardd-linux did not answer within {} s at {}", START_WAIT.as_secs(), socket.display()),
        _ => format!("guardd-linux does not answer at {}: {e}", socket.display()),
    };
    let refused = |why: String| NotStarted::Refused(why);
    let mut s = connect_to(socket, deadline, server).map_err(refused)?;
    s.set_write_timeout(Some(guard::left(deadline).map_err(gone).map_err(refused)?)).map_err(gone).map_err(refused)?;
    fdpass::send_with_fds(s.as_fd(), &request[..1], fds).map_err(gone).map_err(refused)?;
    s.write_all(&request[1..]).map_err(gone).map_err(refused)?;
    // From here the request is whole at guardd-linux.
    let no_answer = |why: String| NotStarted::NoAnswer(why);
    let mut got = Vec::new();
    loop {
        if let Some(i) = got.iter().position(|b| *b == b'\n') {
            let rest = got.split_off(i + 1);
            got.pop();
            return match wire::parse_run_line(&got).map_err(no_answer)? {
                RunLine::Started => Ok((s, rest)),
                RunLine::Refused(why) => Err(NotStarted::Refused(why)),
                RunLine::Status(_) => Err(no_answer("guardd-linux gave a status before it started the step".into())),
            };
        }
        if got.len() > MAX_LINE {
            return Err(no_answer("guardd-linux gave a reply that is not one".into()));
        }
        let _ = s.set_read_timeout(Some(guard::left(deadline).map_err(gone).map_err(no_answer)?));
        let mut buf = [0u8; 256];
        match s.read(&mut buf) {
            Ok(0) => return Err(no_answer(format!("guardd-linux closed the connection at {} without an answer", socket.display()))),
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(no_answer(gone(e))),
        }
    }
}

/// Wait for the step's status on `s`, `got` already read, passing on each
/// signal `pending` gives as a line. Gives the status, or why there is
/// none: guardd-linux ended the step without one.
pub fn follow(mut s: UnixStream, mut got: Vec<u8>, mut pending: impl FnMut() -> Option<i32>) -> Result<i32, String> {
    let _ = s.set_nonblocking(true);
    loop {
        // Every line after `started` is the last.
        if let Some(i) = got.iter().position(|b| *b == b'\n') {
            got.truncate(i);
            return match wire::parse_run_line(&got)? {
                RunLine::Status(n) => Ok(n),
                RunLine::Refused(why) => Err(why),
                RunLine::Started => Err("guardd-linux said twice that it started the step".into()),
            };
        }
        if got.len() > MAX_LINE {
            return Err("guardd-linux gave a reply that is not one".into());
        }
        if let Some(sig) = pending()
            && let Some(line) = wire::signal_line(sig)
        {
            // A step already ended reads it no more; its status still comes.
            let _ = s.write_all(&line);
        }
        let mut p = libc::pollfd { fd: s.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: polls one descriptor this function holds.
        unsafe { libc::poll(&mut p, 1, TICK.as_millis() as libc::c_int) };
        let mut buf = [0u8; 256];
        match s.read(&mut buf) {
            Ok(0) => return Err("guardd-linux ended the step without its status".into()),
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {}
            Err(e) => return Err(format!("guardd-linux's connection failed while the step ran: {e}")),
        }
    }
}

/// This process's working folder, as a descriptor to pass.
pub fn working_folder() -> io::Result<OwnedFd> {
    // SAFETY: opens "." and gives a new descriptor or -1.
    let fd = unsafe { libc::open(c".".as_ptr(), o_path() | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a descriptor just made, this process's alone.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `O_PATH` where the system has it; elsewhere a plain read-only open.
fn o_path() -> libc::c_int {
    #[cfg(target_os = "linux")]
    return libc::O_PATH;
    #[cfg(not(target_os = "linux"))]
    return libc::O_RDONLY;
}

/// Ask for a hook's request and read the whole reply. A reset after the
/// reply has come, as Linux gives when guardd-linux closes with this side's
/// bytes unread, still gives the reply.
fn ask_job(socket: &Path, r: &AccountRequest, server: u32) -> Result<Vec<u8>, String> {
    let request = wire::encode_account_request(r).map_err(|why| format!("cannot ask guardd-linux: {why}"))?;
    let deadline = Instant::now() + JOB_WAIT;
    let gone = |e: io::Error| format!("guardd-linux does not answer at {}: {e}", socket.display());
    let mut s = connect_to(socket, deadline, server)?;
    s.set_write_timeout(Some(guard::left(deadline).map_err(gone)?)).map_err(gone)?;
    s.write_all(&request).map_err(gone)?;
    let mut out = Vec::new();
    loop {
        let _ = s.set_read_timeout(Some(guard::left(deadline).map_err(gone)?));
        let mut buf = [0u8; 4096];
        match s.read(&mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() > wire::MAX_REPLY {
                    return Ok(out);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset && out.ends_with(b"\n") => return Ok(out),
            Err(e) => return Err(gone(e)),
        }
    }
}

/// One word of a job's name from a variable, as `wire::job_word_ok` takes
/// it: every other character made `_`, cut to 64, or `unknown`.
fn word(v: Option<std::ffi::OsString>) -> String {
    let w: String = v
        .map(|v| v.to_string_lossy().chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '_' }).take(64).collect())
        .unwrap_or_default();
    if w.is_empty() { "unknown".into() } else { w }
}

/// The names `this_job` reads, in no particular order: never removed
/// from a step's own environment by `environment::filter`, whatever
/// `--secret` names, the same way a located-credential variable is kept
/// back from it, since none of them is a credential at all, and
/// removing one would only move this step's own tracking into a
/// different job partition than the one its own job-started and
/// job-completed hooks use, reading the process's own environment
/// unfiltered and so never losing it.
pub const JOB_IDENTITY_VARIABLES: [&str; 4] = ["RUNNER_NAME", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_JOB"];

/// The runner and the job a hook runs for, from the default variables the
/// hooks get (GitHub's page on running scripts before or after a job): the
/// runner's name, and the job's run, attempt and name.
pub fn this_job(env: impl Fn(&str) -> Option<std::ffi::OsString>) -> (String, String) {
    let runner = word(env("RUNNER_NAME"));
    let job = format!("{}.{}.{}", word(env("GITHUB_RUN_ID")), word(env("GITHUB_RUN_ATTEMPT")), word(env("GITHUB_JOB")));
    (runner, job)
}

/// The job-started hook: open this runner's job record in guardd-linux.
/// Gives the lines to print, and whether it failed.
pub fn job_started(socket: &Path, server: u32) -> (Vec<String>, bool) {
    let (runner, job) = this_job(|n| std::env::var_os(n));
    match ask_job(socket, &AccountRequest::JobStart { runner, job }, server).and_then(|r| wire::parse_job_started(&r)) {
        Ok(started) => {
            let mut lines = vec!["guard-session: guardd-linux opened this job's record".to_owned()];
            match started {
                wire::JobStarted::Opened => {}
                wire::JobStarted::Reopened => lines.push("guard-session: this job's record was open already, or had been ended; the completed hook will fail in enforce mode".into()),
                wire::JobStarted::EndedEarlier(n) => lines.push(format!("guard-session: an earlier job's record of this runner was still open, its end not seen, and is ended, with {n} refused; guardd-linux's log names each")),
            }
            (lines, false)
        }
        Err(why) => (vec![format!("guard-session: failed: guardd-linux did not open this job's record, so the job does not run: {why}")], true),
    }
}

/// What the job-completed hook says, and its status: 0, or 1 when anything
/// was refused in enforce mode or the record was ended or opened again
/// during the job, or 125 when there is no record, the case in which the
/// job may have run unguarded.
pub fn job_completed(socket: &Path, server: u32) -> (Vec<String>, i32) {
    let (runner, job) = this_job(|n| std::env::var_os(n));
    let summary = ask_job(socket, &AccountRequest::JobEnd { runner, job }, server).and_then(|r| wire::parse_summary(&r));
    completed_lines(summary)
}

/// `job_completed`'s lines from the record, or from why there is none.
pub fn completed_lines(summary: Result<Summary, String>) -> (Vec<String>, i32) {
    let s = match summary {
        Ok(s) => s,
        Err(why) => {
            return (
                vec![format!("guard-session: failed: guardd-linux has no record of this job, so it may have run unguarded, as when guardd-linux restarted during it: {why}")],
                125,
            );
        }
    };
    let enforce = s.mode == "enforce";
    let (level, done) = if enforce { ("error", "refused") } else { ("warning", "would have refused") };
    let mut lines: Vec<String> = s
        .shown
        .iter()
        .map(|r| {
            let title = format!("Guard {done} this job under {}", r.rule);
            let message = format!("Guard {done} {} under {}: {}", crate::telling::program(&r.program), r.rule, crate::telling::visible(&r.path));
            crate::telling::command(level, &title, &message)
        })
        .collect();
    if s.total == 0 {
        lines.push(format!("guard-session: guardd-linux, in {} mode, refused this job nothing", s.mode));
    } else {
        let rules: Vec<String> = s.by_rule.iter().map(|(rule, n)| format!("{rule} {n}")).collect();
        let times = if s.total == 1 { "once".to_owned() } else { format!("{} times", s.total) };
        lines.push(format!("guard-session: guardd-linux {done} this job's processes {times} ({}); its log names each", rules.join(", ")));
    }
    if s.reopened {
        let then = if enforce { "failed: " } else { "" };
        lines.push(format!("guard-session: {then}this job's record was ended or opened again during the job, so it may not hold all that was refused"));
    }
    (lines, i32::from(enforce && (s.total > 0 || s.reopened)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;

    /// This test's own user, who serves the stand-in sockets here.
    fn me() -> u32 {
        // SAFETY: reads this process's effective user.
        unsafe { libc::geteuid() }
    }

    fn listener(name: &str) -> (PathBuf, UnixListener) {
        let dir = std::env::temp_dir().join(format!("guard-account-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("a.sock");
        let l = UnixListener::bind(&path).unwrap();
        (path, l)
    }

    /// The step's request carries guard-session's own options but for the
    /// account and --allow-missing, and its environment.
    #[test]
    fn the_request_carries_the_options_and_environment_but_never_an_account() {
        let o = match args::parse(["--user", "runner", "--allow-missing", "--secret", "S", "--", "bash", "/w/s.sh"].map(std::ffi::OsString::from)) {
            Ok(args::Parsed::Run(o)) => o,
            other => panic!("{other:?}"),
        };
        let env = vec![("PATH".into(), "/usr/bin".into())];
        let r = wire::parse_account_request(&run_request(&o, &env).unwrap()).unwrap();
        let AccountRequest::Run { args, env } = r else { panic!() };
        let words: Vec<String> = args.iter().map(|a| String::from_utf8_lossy(a).into_owned()).collect();
        assert_eq!(words, ["--secret", "S", "--", "bash", "/w/s.sh"]);
        assert_eq!(env, [b"PATH=/usr/bin".to_vec()]);
    }

    /// A stand-in guardd-linux takes the request with its four descriptors,
    /// says it started the step, takes the signals passed on and gives the
    /// status; the step's process gives that status back.
    #[test]
    fn a_step_started_takes_its_signals_and_gives_its_status() {
        let (path, l) = listener("run");
        let h = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut first = [0u8; 1];
            let r = fdpass::recv_with_fds(s.as_fd(), &mut first, wire::RUN_FDS).unwrap();
            assert_eq!((r.fds.len(), r.truncated), (wire::RUN_FDS, false));
            let mut req = first.to_vec();
            let mut buf = [0u8; 4096];
            while wire::account_request_end(&req).is_none() {
                let n = (&s).read(&mut buf).unwrap();
                req.extend_from_slice(&buf[..n]);
            }
            assert!(matches!(wire::parse_account_request(&req), Ok(AccountRequest::Run { .. })));
            (&s).write_all(wire::STARTED).unwrap();
            let mut line = Vec::new();
            while !line.ends_with(b"\n") {
                let n = (&s).read(&mut buf).unwrap();
                line.extend_from_slice(&buf[..n]);
            }
            assert_eq!(line, b"signal TERM\n");
            (&s).write_all(&wire::status_reply(3)).unwrap();
        });
        let req = wire::encode_account_request(&AccountRequest::Run { args: vec![b"--".to_vec(), b"true".to_vec()], env: vec![] }).unwrap();
        let cwd = working_folder().unwrap();
        let (stdin, stdout, stderr) = (io::stdin(), io::stdout(), io::stderr());
        let fds = [stdin.as_fd(), stdout.as_fd(), stderr.as_fd(), cwd.as_fd()];
        let (s, rest) = start(&path, &req, &fds, Instant::now() + START_WAIT, me()).expect("started");
        let mut once = Some(15);
        assert_eq!(follow(s, rest, || once.take()), Ok(3));
        h.join().unwrap();
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// A refusal before the start is said, and the step does not start; a
    /// connection that ends without a status is a failure, never a pass.
    #[test]
    fn a_refusal_or_a_missing_status_is_never_a_pass() {
        let (path, l) = listener("refuse");
        let h = std::thread::spawn(move || {
            for reply in [&wire::error_reply("the asking process is in a session")[..], wire::STARTED] {
                let (s, _) = l.accept().unwrap();
                let mut buf = [0u8; 4096];
                let mut req = Vec::new();
                while wire::account_request_end(&req).is_none() {
                    let n = (&s).read(&mut buf).unwrap();
                    req.extend_from_slice(&buf[..n]);
                }
                (&s).write_all(reply).unwrap();
            }
        });
        let req = wire::encode_account_request(&AccountRequest::Run { args: vec![b"true".to_vec()], env: vec![] }).unwrap();
        let e = start(&path, &req, &[], Instant::now() + START_WAIT, me()).unwrap_err();
        assert_eq!(e, NotStarted::Refused("guardd-linux refused: the asking process is in a session".into()));
        let (s, rest) = start(&path, &req, &[], Instant::now() + START_WAIT, me()).expect("started");
        h.join().unwrap();
        assert_eq!(follow(s, rest, || None), Err("guardd-linux ended the step without its status".into()));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
        let Err(NotStarted::Refused(e)) = start(Path::new("/nonexistent/guard-linux-account/account.sock"), &req, &[], Instant::now() + START_WAIT, me()) else {
            panic!("refused");
        };
        assert!(e.starts_with("guardd-linux does not answer at /nonexistent/"), "{e}");
    }

    /// Once the whole request is sent, a missing answer is not a step that did
    /// not start, so no other route is taken.
    #[test]
    fn no_answer_once_the_request_is_sent_is_never_a_step_not_started() {
        let (path, l) = listener("noanswer");
        let h = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut buf = [0u8; 4096];
            let mut req = Vec::new();
            while wire::account_request_end(&req).is_none() {
                let n = (&s).read(&mut buf).unwrap();
                req.extend_from_slice(&buf[..n]);
            }
            // Read it all, then close with no answer.
        });
        let req = wire::encode_account_request(&AccountRequest::Run { args: vec![b"true".to_vec()], env: vec![] }).unwrap();
        let e = start(&path, &req, &[], Instant::now() + START_WAIT, me()).unwrap_err();
        h.join().unwrap();
        assert!(matches!(e, NotStarted::NoAnswer(_)), "{e:?}");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// A socket served by another user than the one expected, root for
    /// guardd-linux, is not asked.
    #[test]
    fn a_socket_served_by_another_user_is_not_asked() {
        let (path, _l) = listener("server");
        let req = wire::encode_account_request(&AccountRequest::Run { args: vec![b"true".to_vec()], env: vec![] }).unwrap();
        let Err(NotStarted::Refused(e)) = start(&path, &req, &[], Instant::now() + START_WAIT, me() + 1) else {
            panic!("refused");
        };
        assert!(e.contains("not guardd-linux's"), "{e}");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// A hook names the runner and the job from the default variables, each a
    /// safe word.
    #[test]
    fn a_hook_names_its_runner_and_job_from_the_default_variables() {
        let env = |n: &str| match n {
            "RUNNER_NAME" => Some("runner 1/x".into()),
            "GITHUB_RUN_ID" => Some("7012".into()),
            "GITHUB_RUN_ATTEMPT" => Some("2".into()),
            "GITHUB_JOB" => Some("build".into()),
            _ => None,
        };
        assert_eq!(this_job(env), ("runner_1_x".to_owned(), "7012.2.build".to_owned()));
        assert_eq!(this_job(|_| None), ("unknown".to_owned(), "unknown.unknown.unknown".to_owned()));
        let (runner, job) = this_job(env);
        assert!(wire::job_word_ok(&runner) && wire::job_word_ok(&job));
    }

    /// The completed hook tells each refusal as a workflow command and fails
    /// in enforce mode when anything was refused; no record is a failure of
    /// its own, since the job may have run unguarded.
    #[test]
    fn the_completed_hook_tells_and_fails_as_the_record_says() {
        let shown = vec![wire::Shown { rule: "R-026".into(), program: b"/usr/bin/cat".to_vec(), path: b"/w/_temp/x\n".to_vec() }];
        let s = Summary { mode: "enforce".into(), total: 2, by_rule: vec![("R-026".into(), 2)], shown, ..Summary::default() };
        let (lines, code) = completed_lines(Ok(s.clone()));
        assert_eq!(code, 1);
        assert_eq!(lines[0], "::error title=Guard refused this job under R-026::Guard refused /usr/bin/cat under R-026: /w/_temp/x\\u{A}");
        assert_eq!(lines[1], "guard-session: guardd-linux refused this job's processes 2 times (R-026 2); its log names each");
        let once = Summary { mode: "enforce".into(), total: 1, by_rule: vec![("R-026".into(), 1)], ..Summary::default() };
        assert_eq!(completed_lines(Ok(once)).0, ["guard-session: guardd-linux refused this job's processes once (R-026 1); its log names each"]);
        let (lines, code) = completed_lines(Ok(Summary { mode: "observe".into(), ..s }));
        assert_eq!(code, 0);
        assert!(lines[0].starts_with("::warning title=Guard would have refused this job under R-026::"));
        assert_eq!(completed_lines(Ok(Summary { mode: "enforce".into(), ..Summary::default() })).1, 0);
        let (lines, code) = completed_lines(Err("guardd-linux refused: no job record of this account".into()));
        assert_eq!(code, 125);
        assert!(lines[0].starts_with("guard-session: failed: guardd-linux has no record of this job"), "{lines:?}");
        // A record ended or opened again during its job fails in enforce
        // mode, nothing refused or not, and is said in observe mode.
        let reopened = Summary { mode: "enforce".into(), reopened: true, ..Summary::default() };
        let (lines, code) = completed_lines(Ok(reopened.clone()));
        assert_eq!(code, 1);
        assert!(lines.iter().any(|l| l.contains("failed: this job's record was ended or opened again during the job")), "{lines:?}");
        assert_eq!(completed_lines(Ok(Summary { mode: "observe".into(), ..reopened })).1, 0);
    }

    /// A record whose program guardd-linux could not read names it as one
    /// not read, never "refused  under", and still fails the job.
    #[test]
    fn the_completed_hook_names_a_program_not_read() {
        let shown = vec![wire::Shown { rule: "R-026".into(), program: Vec::new(), path: b"/w/_temp/x".to_vec() }];
        let s = Summary { mode: "enforce".into(), total: 1, by_rule: vec![("R-026".into(), 1)], shown, ..Summary::default() };
        let (lines, code) = completed_lines(Ok(s.clone()));
        assert_eq!(code, 1);
        assert_eq!(lines[0], "::error title=Guard refused this job under R-026::Guard refused (unknown) under R-026: /w/_temp/x");
        let (lines, _) = completed_lines(Ok(Summary { mode: "observe".into(), ..s }));
        assert_eq!(lines[0], "::warning title=Guard would have refused this job under R-026::Guard would have refused (unknown) under R-026: /w/_temp/x");
        assert!(!lines.iter().any(|l| l.contains("refused  under")), "{lines:?}");
    }
}
