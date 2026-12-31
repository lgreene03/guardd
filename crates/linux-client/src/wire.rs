//! The control socket's wire format, which `guardd-linux` serves and
//! `guard-session` speaks. Plain text, one request per connection, every
//! line ending in a newline, and every length capped, so that neither
//! side reads more than it allows.
//! A path is written in hexadecimal, since a name need not be UTF-8 and may
//! hold a newline.
//!
//! Requests, from a process that is root and in no session:
//!
//! ```text
//! open PID
//! job RUNNER JOB             (always: which job this session's own
//!                             located files belong to)
//! agents                     (at most once: the workflow allows agents)
//! located HEX [DEV:INO]      (up to MAX_LOCATED lines)
//! readable HEX               (up to MAX_READABLE lines)
//! ```
//!
//! opens a CI step's session at PID, a child of the asker, and keeps each
//! path readable to the session's own processes below a closed path; with
//! `agents`, the session may start a coding agent,
//! which otherwise it may not. `job` is the same RUNNER and
//! JOB `account_socket::this_job` reads for `--job-started`/
//! `--job-completed`, `unknown`/`unknown.unknown.unknown` where the real
//! ones are not to be had, always sent, whether or not the account
//! socket's own hooks ever ran for this job at all: every `located` file
//! this session gives is kept apart, structurally, by this job alone. Each
//! `located` path, a file an environment variable in the session's own
//! environment located as a credential (`environment::located`), is refused to
//! the session's own processes and to a script's session inside it alike
//! (R-032), by that exact path and, where `guard-session` could read it when
//! the session opened, by the device and inode `DEV:INO` names too, so a hard
//! link or a rename to it is refused as well, as a fixed credential known by
//! inode already is; a `located` line may not follow a `readable` one. The
//! reply is `ok SESSION MODE`, the daemon's `enforce` or `observe`, or
//! `error WORDS`.
//!
//! ```text
//! refusals SESSION
//! end SESSION
//! ```
//!
//! give what was refused to the session, or to a script's session inside
//! it, and `end` forgets the session's record too, but not the session:
//! its processes stay in it. The reply is `ok MODE TOTAL [RULE=COUNT]...`,
//! then a line `refused RULE HEX-PROGRAM HEX-PATH` for each of the first
//! refusals, at most MAX_SHOWN, or `error WORDS`.
//!
//! The account socket is a second socket, which any account may reach,
//! for an account that is not root and in no session. Its requests end
//! with a
//! line `go`:
//!
//! ```text
//! run
//! arg HEX               (up to MAX_RUN_ARGS lines: guard-session's options,
//!                        `--`, the command and its arguments)
//! env HEX               (up to MAX_RUN_ENV lines: NAME=VALUE)
//! go
//! ```
//!
//! with exactly `RUN_FDS` descriptors on its first byte, the step's standard
//! input, output and error and its working folder. The reply is `started`,
//! or `error WORDS`; then the peer may send `signal TERM`, `signal INT` or
//! `signal HUP`, a line each, and the last line is `status N`, the step's
//! status, or `error WORDS`. `job start RUNNER JOB` and `job end RUNNER
//! JOB`, each followed by `go`, open and end the record of one job of one
//! runner of the asking account, RUNNER the runner's name and JOB the
//! job's run, attempt and name: `ok job`, `ok job reopened` when that job's
//! record was open already or had been ended, or `ok job ended-earlier N`
//! when another job's record of that runner was still open, with N
//! refused; and for `end` a summary as `refusals` gives one, with the word
//! `reopened` when the record was ended or opened again during its job.
//!
//! This module is shared by the two programs, and holds no system call.

/// Where `guardd-linux` listens, in a folder only root may enter.
pub const DEFAULT_SOCKET: &str = "/run/guard-linux/control.sock";
/// Where `guardd-linux --account-socket` is asked for by default, in a
/// folder of root's that any account may enter.
pub const DEFAULT_ACCOUNT_SOCKET: &str = "/run/guard-linux-account/account.sock";
/// The most an account's request may hold, hexadecimal and all.
pub const MAX_ACCOUNT_REQUEST: usize = 512 * 1024;
/// The most of guard-session's arguments a `run` may carry.
pub const MAX_RUN_ARGS: usize = 1024;
/// The most variables a `run` may carry.
pub const MAX_RUN_ENV: usize = 4096;
/// The descriptors a `run` carries: standard input, output and error, and
/// the working folder.
pub const RUN_FDS: usize = 4;
/// The longest line a peer sends once its step has started.
pub const MAX_PEER_LINE: usize = 16;
/// The most a request may hold: more than the largest the other caps
/// allow, eight readable and eight located files of `MAX_READABLE_PATH`
/// bytes each written in hexadecimal.
pub const MAX_REQUEST: usize = 40 * 1024;
/// The most a reply may hold.
pub const MAX_REPLY: usize = 64 * 1024;
/// The most files a session may keep readable.
pub const MAX_READABLE: usize = 8;
/// The longest path of a file kept readable: a step's script or the
/// artifacts list, in the runner's temporary folder.
pub const MAX_READABLE_PATH: usize = 1024;
/// The most files a session may be opened with as located by an
/// environment variable (R-032).
pub const MAX_LOCATED: usize = 8;
/// The longest path, as the kernel's `PATH_MAX`.
pub const MAX_PATH: usize = 4096;
/// The most refusals named one by one in a reply.
pub const MAX_SHOWN: usize = 16;
/// The longest name of a session: `PID.GENERATION`.
const MAX_SESSION: usize = 24;
/// The longest rule's name, such as `R-026`.
const MAX_RULE: usize = 16;

/// A file an environment variable in a session's own environment located
/// as a credential (R-032): the exact path it named when the session
/// opened, and, where `guard-session` could read it then, the device and
/// inode it led to, so a hard link or a rename to it is refused too, as a
/// fixed credential known by inode already is.
/// The runner and the job a session's own process ran for, the same two
/// words `account_socket::this_job` reads from `RUNNER_NAME`,
/// `GITHUB_RUN_ID`, `GITHUB_RUN_ATTEMPT` and `GITHUB_JOB` for
/// `--job-started`/`--job-completed`, read here too and sent with every
/// `open`, so that `guardd-linux`'s own record of what a session located
/// as a credential (R-032) is kept apart, structurally, from every other
/// job's, whether or not the account socket's own hooks ever ran for this
/// job at all (a session's own open decision must never consult another job's
/// entries, active or ended, and that must hold even where nothing ever tells
/// `guardd-linux` a job has started or ended). Always present: GitHub sets all
/// four variables in every job, hosted or self-hosted, and `this_job` gives
/// `unknown` or `unknown.unknown.unknown` where one is missing, never nothing,
/// so a session with no real job context still gets one value, consistent
/// with every other session with none either, rather than joining every
/// job whose own context happened to be missing the same way.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Job {
    pub runner: String,
    pub job: String,
}

impl Default for Job {
    /// What `this_job` itself gives when every one of the four variables
    /// is missing: not empty, since `job_word_ok` refuses that, but the
    /// same `unknown`/`unknown.unknown.unknown` a session with no real
    /// job context already gets.
    fn default() -> Job {
        Job { runner: "unknown".into(), job: "unknown.unknown.unknown".into() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocatedFile {
    pub path: Vec<u8>,
    pub ident: Option<(u64, u64)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Open { pid: u32, job: Job, readable: Vec<Vec<u8>>, located: Vec<LocatedFile>, agents: bool },
    Refusals { session: String },
    End { session: String },
}

/// A session's refusals, as a reply gives them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// `enforce` or `observe`: in observe mode each was only told.
    pub mode: String,
    pub total: u64,
    pub by_rule: Vec<(String, u64)>,
    pub shown: Vec<Shown>,
    /// `guardd-linux` restarted while the session ran: its record was kept,
    /// but what was refused before the restart is in the log alone.
    pub restarted: bool,
    /// A job's record was ended or opened again during its job, so it may
    /// not hold all that was refused.
    pub reopened: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    pub rule: String,
    pub program: Vec<u8>,
    pub path: Vec<u8>,
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

/// A session's name as lineage gives it: digits, a dot, digits.
pub fn session_ok(s: &str) -> bool {
    s.len() <= MAX_SESSION
        && s.split_once('.')
            .is_some_and(|(p, g)| !p.is_empty() && !g.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && g.bytes().all(|b| b.is_ascii_digit()))
}

fn rule_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_RULE && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// An absolute path, no longer than the kernel's limit, with no NUL.
pub fn path_ok(p: &[u8]) -> bool {
    p.first() == Some(&b'/') && p.len() <= MAX_PATH && !p.contains(&0)
}

/// Whether `p` may be kept readable: an absolute path within its cap.
pub fn readable_ok(p: &[u8]) -> bool {
    path_ok(p) && p.len() <= MAX_READABLE_PATH
}

/// A request as sent, or why it cannot be: one past the caps is refused,
/// never cut to fit.
pub fn encode_request(r: &Request) -> Result<Vec<u8>, &'static str> {
    let out = match r {
        Request::Open { pid, job, readable, located, agents } => {
            if readable.len() > MAX_READABLE {
                return Err("more readable files than a request holds");
            }
            if located.len() > MAX_LOCATED {
                return Err("more located files than a request holds");
            }
            if let Some(p) = readable.iter().find(|p| !readable_ok(p)) {
                return Err(if p.len() > MAX_READABLE_PATH { "a readable file's path is too long" } else { "a readable file is not an absolute path" });
            }
            if let Some(l) = located.iter().find(|l| !readable_ok(&l.path)) {
                return Err(if l.path.len() > MAX_READABLE_PATH { "a located file's path is too long" } else { "a located file is not an absolute path" });
            }
            if !job_word_ok(&job.runner) || !job_word_ok(&job.job) {
                return Err("a runner's or job's name is not a word of letters, digits, '.', '_' and '-'");
            }
            let mut s = format!("open {pid}\njob {} {}\n", job.runner, job.job);
            if *agents {
                s.push_str("agents\n");
            }
            for l in located {
                match l.ident {
                    Some((dev, ino)) => s.push_str(&format!("located {} {dev}:{ino}\n", hex(&l.path))),
                    None => s.push_str(&format!("located {}\n", hex(&l.path))),
                }
            }
            for p in readable {
                s.push_str(&format!("readable {}\n", hex(p)));
            }
            s
        }
        Request::Refusals { session } => format!("refusals {session}\n"),
        Request::End { session } => format!("end {session}\n"),
    };
    Ok(out.into_bytes())
}

/// A request as read from the socket. Anything that is not exactly one of
/// the forms above is refused, with why.
pub fn parse_request(bytes: &[u8]) -> Result<Request, &'static str> {
    if bytes.len() > MAX_REQUEST {
        return Err("the request is too long");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "the request is not text")?;
    let text = text.strip_suffix('\n').ok_or("the request does not end in a newline")?;
    let mut lines = text.split('\n');
    let first = lines.next().unwrap_or_default();
    let (verb, arg) = first.split_once(' ').ok_or("the request names no argument")?;
    let rest: Vec<&str> = lines.collect();
    match verb {
        "open" => {
            if arg.is_empty() || arg.len() > 10 || !arg.bytes().all(|b| b.is_ascii_digit()) {
                return Err("open needs a process's number");
            }
            let pid: u32 = arg.parse().map_err(|_| "open needs a process's number")?;
            if pid < 2 {
                return Err("open needs a process's number");
            }
            let mut rest = rest.as_slice();
            let job = {
                let line = rest.first().and_then(|l| l.strip_prefix("job ")).ok_or("open needs a job line")?;
                let (runner, job) = line.split_once(' ').ok_or("a job line names no job")?;
                if !job_word_ok(runner) || !job_word_ok(job) {
                    return Err("a job line's runner or job is not a word of letters, digits, '.', '_' and '-'");
                }
                rest = &rest[1..];
                Job { runner: runner.to_owned(), job: job.to_owned() }
            };
            let agents = rest.first() == Some(&"agents");
            if agents {
                rest = &rest[1..];
            }
            let mut located: Vec<LocatedFile> = Vec::new();
            while let Some(line) = rest.first().and_then(|l| l.strip_prefix("located ")) {
                if located.len() >= MAX_LOCATED {
                    return Err("too many located files");
                }
                let (hexed, ident) = match line.split_once(' ') {
                    Some((h, idents)) => {
                        let (dev, ino) = idents.split_once(':').ok_or("a located line's identity is not DEV:INO")?;
                        let dev: u64 = dev.parse().map_err(|_| "a located line's device is not a number")?;
                        let ino: u64 = ino.parse().map_err(|_| "a located line's inode is not a number")?;
                        (h, Some((dev, ino)))
                    }
                    None => (line, None),
                };
                let p = unhex(hexed).ok_or("a located line is not hexadecimal")?;
                if !readable_ok(&p) {
                    return Err("a located file is not an absolute path within its cap");
                }
                if !located.iter().any(|l| l.path == p) {
                    located.push(LocatedFile { path: p, ident });
                }
                rest = &rest[1..];
            }
            if rest.len() > MAX_READABLE {
                return Err("too many readable files");
            }
            let mut readable = Vec::new();
            for line in rest {
                let p = line.strip_prefix("readable ").and_then(unhex).ok_or("a line after open is not a readable file, or a located one comes after a readable one")?;
                if !readable_ok(&p) {
                    return Err("a readable file is not an absolute path within its cap");
                }
                if !readable.contains(&p) {
                    readable.push(p);
                }
            }
            Ok(Request::Open { pid, job, readable, located, agents })
        }
        "refusals" | "end" if rest.is_empty() => {
            if !session_ok(arg) {
                return Err("not a session's name");
            }
            let session = arg.to_owned();
            Ok(if verb == "end" { Request::End { session } } else { Request::Refusals { session } })
        }
        "refusals" | "end" => Err("the request has more than one line"),
        _ => Err("not a request"),
    }
}

/// An error reply: the words, kept to one line of plain text.
pub fn error_reply(why: &str) -> Vec<u8> {
    let words: String = why.chars().map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' }).take(200).collect();
    format!("error {words}\n").into_bytes()
}

pub fn opened_reply(session: &str, mode: &str) -> Vec<u8> {
    format!("ok {session} {mode}\n").into_bytes()
}

pub fn encode_summary(s: &Summary) -> Vec<u8> {
    let mut out = format!("ok {} {}", s.mode, s.total);
    for (rule, n) in &s.by_rule {
        out.push_str(&format!(" {rule}={n}"));
    }
    if s.restarted {
        out.push_str(" restarted");
    }
    if s.reopened {
        out.push_str(" reopened");
    }
    out.push('\n');
    // Each refusal named while the reply stays within its cap; the count
    // covers the rest.
    for r in s.shown.iter().take(MAX_SHOWN) {
        let line = format!("refused {} {} {}\n", r.rule, hex(&r.program), hex(&r.path));
        if out.len() + line.len() > MAX_REPLY {
            break;
        }
        out.push_str(&line);
    }
    out.into_bytes()
}

/// The reply's first line, or why the reply was not one.
fn first_line(bytes: &[u8]) -> Result<(&str, Vec<&str>), String> {
    if bytes.len() > MAX_REPLY {
        return Err("the reply is too long".into());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "the reply is not text".to_owned())?;
    let text = text.strip_suffix('\n').ok_or("the reply was cut short")?;
    let mut lines = text.split('\n');
    let first = lines.next().unwrap_or_default();
    if let Some(why) = first.strip_prefix("error ") {
        return Err(format!("guardd-linux refused: {why}"));
    }
    Ok((first, lines.collect()))
}

/// The session `open` made, and the daemon's mode, or why there is none.
pub fn parse_opened(bytes: &[u8]) -> Result<(String, String), String> {
    let (first, rest) = first_line(bytes)?;
    match first.strip_prefix("ok ").and_then(|w| w.split_once(' ')) {
        Some((s, mode)) if session_ok(s) && matches!(mode, "enforce" | "observe") && rest.is_empty() => Ok((s.to_owned(), mode.to_owned())),
        _ => Err("guardd-linux gave a reply that is not one".into()),
    }
}

pub fn parse_summary(bytes: &[u8]) -> Result<Summary, String> {
    let bad = || "guardd-linux gave a reply that is not one".to_owned();
    let (first, rest) = first_line(bytes)?;
    let mut words = first.strip_prefix("ok ").ok_or_else(bad)?.split(' ');
    let mode = words.next().filter(|m| matches!(*m, "enforce" | "observe")).ok_or_else(bad)?.to_owned();
    let total: u64 = words.next().and_then(|t| t.parse().ok()).ok_or_else(bad)?;
    let mut by_rule = Vec::new();
    let mut restarted = false;
    let mut reopened = false;
    for w in words {
        if w == "restarted" {
            restarted = true;
            continue;
        }
        if w == "reopened" {
            reopened = true;
            continue;
        }
        let (rule, n) = w.split_once('=').ok_or_else(bad)?;
        if !rule_ok(rule) {
            return Err(bad());
        }
        by_rule.push((rule.to_owned(), n.parse().map_err(|_| bad())?));
    }
    if rest.len() > MAX_SHOWN {
        return Err(bad());
    }
    let mut shown = Vec::new();
    for line in rest {
        let mut w = line.strip_prefix("refused ").ok_or_else(bad)?.split(' ');
        let (Some(rule), Some(program), Some(path), None) = (w.next(), w.next(), w.next(), w.next()) else {
            return Err(bad());
        };
        if !rule_ok(rule) {
            return Err(bad());
        }
        shown.push(Shown { rule: rule.to_owned(), program: unhex(program).ok_or_else(bad)?, path: unhex(path).ok_or_else(bad)? });
    }
    Ok(Summary { mode, total, by_rule, shown, restarted, reopened })
}

/// A request at the account socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountRequest {
    /// Make a step's session: guard-session's arguments, and the step's
    /// environment, each `NAME=VALUE`.
    Run { args: Vec<Vec<u8>>, env: Vec<Vec<u8>> },
    JobStart { runner: String, job: String },
    JobEnd { runner: String, job: String },
}

/// A word naming a runner or a job: 1 to 128 letters, digits, `.`, `_` and
/// `-`.
pub fn job_word_ok(w: &str) -> bool {
    !w.is_empty() && w.len() <= 128 && w.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A variable as an environment holds it: a name of at least one byte, an
/// `=` after it, and no NUL.
fn variable_ok(v: &[u8]) -> bool {
    !v.contains(&0) && v.iter().skip(1).any(|b| *b == b'=')
}

/// A request as sent, or why it cannot be: one past the caps is refused when
/// it is made, never cut.
pub fn encode_account_request(r: &AccountRequest) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    match r {
        AccountRequest::Run { args, env } => {
            if args.is_empty() || args.len() > MAX_RUN_ARGS {
                return Err("a run carries one argument or more, and at most MAX_RUN_ARGS");
            }
            if env.len() > MAX_RUN_ENV {
                return Err("more variables than a run may carry");
            }
            if args.iter().any(|a| a.contains(&0)) {
                return Err("an argument holds a NUL");
            }
            if !env.iter().all(|v| variable_ok(v)) {
                return Err("a variable is not NAME=VALUE");
            }
            out.extend_from_slice(b"run\n");
            for (word, items) in [("arg", args), ("env", env)] {
                for item in items {
                    out.extend_from_slice(format!("{word} {}\n", hex(item)).as_bytes());
                    if out.len() > MAX_ACCOUNT_REQUEST {
                        return Err("the request is past its cap");
                    }
                }
            }
        }
        AccountRequest::JobStart { runner, job } | AccountRequest::JobEnd { runner, job } => {
            if !job_word_ok(runner) || !job_word_ok(job) {
                return Err("a runner's or job's name is not a word of letters, digits, '.', '_' and '-'");
            }
            let verb = if matches!(r, AccountRequest::JobStart { .. }) { "start" } else { "end" };
            out.extend_from_slice(format!("job {verb} {runner} {job}\n").as_bytes());
        }
    }
    out.extend_from_slice(b"go\n");
    if out.len() > MAX_ACCOUNT_REQUEST {
        return Err("the request is past its cap");
    }
    Ok(out)
}

/// Where a request read so far ends, just past its `go` line, if it holds
/// one yet; what follows belongs to the step that runs.
pub fn account_request_end(bytes: &[u8]) -> Option<usize> {
    account_request_end_from(bytes, 0)
}

/// `account_request_end`, looking only at the bytes from `from` on and the
/// three before them, which the reads before have been looked through.
pub fn account_request_end_from(bytes: &[u8], from: usize) -> Option<usize> {
    if bytes.starts_with(b"go\n") {
        return Some(3);
    }
    let start = from.saturating_sub(3).min(bytes.len());
    bytes[start..].windows(4).position(|w| w == b"\ngo\n").map(|i| start + i + 4)
}

/// A request as read, its `go` line included. Anything that is not exactly
/// one of the forms is refused, with why.
pub fn parse_account_request(bytes: &[u8]) -> Result<AccountRequest, &'static str> {
    if bytes.len() > MAX_ACCOUNT_REQUEST {
        return Err("the request is too long");
    }
    let body = bytes.strip_suffix(b"go\n").ok_or("the request does not end with go")?;
    if account_request_end(bytes) != Some(bytes.len()) {
        return Err("the request has a go line before its end");
    }
    let text = std::str::from_utf8(body).map_err(|_| "the request is not text")?;
    let mut lines = text.strip_suffix('\n').unwrap_or(text).split('\n');
    match lines.next().unwrap_or_default() {
        first if first.starts_with("job ") => {
            if lines.next().is_some() {
                return Err("a job request has one line before go");
            }
            let mut w = first.split(' ').skip(1);
            match (w.next(), w.next(), w.next(), w.next()) {
                (Some(verb @ ("start" | "end")), Some(runner), Some(job), None) if job_word_ok(runner) && job_word_ok(job) => {
                    let (runner, job) = (runner.to_owned(), job.to_owned());
                    Ok(if verb == "start" { AccountRequest::JobStart { runner, job } } else { AccountRequest::JobEnd { runner, job } })
                }
                _ => Err("a job request is job start or job end, a runner's name and a job's"),
            }
        }
        "run" => {
            let (mut args, mut env) = (Vec::new(), Vec::new());
            for line in lines {
                let (word, h) = line.split_once(' ').ok_or("a line of run is not arg or env")?;
                let item = unhex(h).ok_or("a line of run is not hexadecimal")?;
                match word {
                    "arg" if env.is_empty() && !item.contains(&0) => args.push(item),
                    "arg" if env.is_empty() => return Err("an argument holds a NUL"),
                    "arg" => return Err("an argument comes after a variable"),
                    "env" if variable_ok(&item) => env.push(item),
                    "env" => return Err("a variable is not NAME=VALUE"),
                    _ => return Err("a line of run is not arg or env"),
                }
                if args.len() > MAX_RUN_ARGS || env.len() > MAX_RUN_ENV {
                    return Err("the run carries more than its caps");
                }
            }
            if args.is_empty() {
                return Err("the run carries no argument");
            }
            Ok(AccountRequest::Run { args, env })
        }
        _ => Err("not a request"),
    }
}

/// The reply once the step has started.
pub const STARTED: &[u8] = b"started\n";

/// The last line: the step's status.
pub fn status_reply(code: i32) -> Vec<u8> {
    format!("status {code}\n").into_bytes()
}

/// What `job start` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobStarted {
    /// A new record.
    Opened,
    /// That job's record was open already, or had been ended: it is open,
    /// marked reopened.
    Reopened,
    /// Another job's record of the same runner was still open, its end not
    /// seen; it is ended, with this many refused, and a new one opened.
    EndedEarlier(u64),
}

/// The reply to `job start`.
pub fn job_started_reply(j: JobStarted) -> Vec<u8> {
    match j {
        JobStarted::Opened => b"ok job\n".to_vec(),
        JobStarted::Reopened => b"ok job reopened\n".to_vec(),
        JobStarted::EndedEarlier(n) => format!("ok job ended-earlier {n}\n").into_bytes(),
    }
}

/// A line the account socket sends a `run`, as the peer reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunLine {
    Started,
    Status(i32),
    Refused(String),
}

/// One line of the reply to a `run`, without its newline.
pub fn parse_run_line(line: &[u8]) -> Result<RunLine, String> {
    let bad = || "guardd-linux gave a reply that is not one".to_owned();
    let text = std::str::from_utf8(line).map_err(|_| bad())?;
    if text == "started" {
        return Ok(RunLine::Started);
    }
    if let Some(why) = text.strip_prefix("error ") {
        return Ok(RunLine::Refused(format!("guardd-linux refused: {why}")));
    }
    match text.strip_prefix("status ").and_then(|n| n.parse::<i32>().ok()) {
        Some(n) if (0..=255).contains(&n) => Ok(RunLine::Status(n)),
        _ => Err(bad()),
    }
}

/// What the reply to `job start` says, or why there is no record.
pub fn parse_job_started(bytes: &[u8]) -> Result<JobStarted, String> {
    let (first, rest) = first_line(bytes)?;
    let bad = || "guardd-linux gave a reply that is not one".to_owned();
    if !rest.is_empty() {
        return Err(bad());
    }
    match first {
        "ok job" => Ok(JobStarted::Opened),
        "ok job reopened" => Ok(JobStarted::Reopened),
        other => other
            .strip_prefix("ok job ended-earlier ")
            .and_then(|n| n.parse().ok())
            .map(JobStarted::EndedEarlier)
            .ok_or_else(bad),
    }
}

/// The signals a peer passes on, by their names on the line and their
/// numbers, the same on every Linux system.
pub const PEER_SIGNALS: [(&str, i32); 3] = [("TERM", 15), ("INT", 2), ("HUP", 1)];

/// The line that passes a signal on, if it is one of `PEER_SIGNALS`.
pub fn signal_line(signal: i32) -> Option<Vec<u8>> {
    PEER_SIGNALS.iter().find(|(_, n)| *n == signal).map(|(name, _)| format!("signal {name}\n").into_bytes())
}

/// The signal a peer's line passes on, without its newline; none if the
/// line is not exactly one.
pub fn parse_signal_line(line: &[u8]) -> Option<i32> {
    let name = line.strip_prefix(b"signal ")?;
    PEER_SIGNALS.iter().find(|(n, _)| n.as_bytes() == name).map(|(_, s)| *s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str], env: &[&[u8]]) -> AccountRequest {
        AccountRequest::Run { args: args.iter().map(|a| a.as_bytes().to_vec()).collect(), env: env.iter().map(|v| v.to_vec()).collect() }
    }

    /// The account socket's requests round-trip, each value written in
    /// hexadecimal, and each ends with go.
    #[test]
    fn account_requests_round_trip_and_end_with_go() {
        for r in [
            run(&["--closed", "/w/_temp", "--", "bash", "/w/_temp/a b.sh"], &[b"PATH=/usr/bin", b"ODD=a\nb\xff", b"EMPTY="]),
            run(&["--", "true"], &[]),
            AccountRequest::JobStart { runner: "runner-1".into(), job: "7012.1.build".into() },
            AccountRequest::JobEnd { runner: "runner-1".into(), job: "7012.1.build".into() },
        ] {
            let bytes = encode_account_request(&r).expect("a request");
            assert!(bytes.ends_with(b"\ngo\n"));
            assert_eq!(account_request_end(&bytes), Some(bytes.len()));
            assert_eq!(parse_account_request(&bytes), Ok(r));
        }
    }

    /// Bytes after go belong to the step: the request ends at its go line.
    #[test]
    fn a_request_ends_at_its_go_line_and_what_follows_is_the_steps() {
        let mut bytes = encode_account_request(&run(&["--", "true"], &[])).unwrap();
        let end = bytes.len();
        bytes.extend_from_slice(b"signal TERM\n");
        assert_eq!(account_request_end(&bytes), Some(end));
        assert_eq!(account_request_end(b"run\narg 74\n"), None, "not yet whole");
        assert_eq!(account_request_end(b"run\narg 6f67\n"), None, "go inside a value is hexadecimal");
    }

    /// Each read's bytes are looked through once, with the three before them,
    /// so a go line split across reads is found, and one before `from` is not
    /// looked for again.
    #[test]
    fn the_end_is_looked_for_in_the_new_bytes_and_the_three_before() {
        let req = encode_account_request(&run(&["--", "true"], &[])).unwrap();
        for split in 0..req.len() {
            assert_eq!(account_request_end_from(&req, split), Some(req.len()), "split at {split}");
        }
        let mut two = req.clone();
        two.extend_from_slice(&req[1..]);
        assert_eq!(account_request_end_from(&two, req.len() + 3), Some(two.len()), "the first go line is behind the bytes looked at");
        assert_eq!(account_request_end_from(b"run\narg 74\n", 5), None);
    }

    /// A request past the caps is refused when it is made, never cut, and
    /// one that is not exactly a request is refused with why.
    #[test]
    fn an_account_request_past_its_caps_or_malformed_is_refused() {
        let many: Vec<&str> = std::iter::repeat_n("x", MAX_RUN_ARGS + 1).collect();
        assert!(encode_account_request(&run(&many, &[])).is_err());
        let vars: Vec<Vec<u8>> = (0..=MAX_RUN_ENV).map(|i| format!("V{i}=1").into_bytes()).collect();
        let refs: Vec<&[u8]> = vars.iter().map(Vec::as_slice).collect();
        assert!(encode_account_request(&run(&["true"], &refs)).is_err());
        let big = "y".repeat(MAX_ACCOUNT_REQUEST / 2);
        assert!(encode_account_request(&run(&[&big], &[])).unwrap_err().contains("cap"));
        assert!(encode_account_request(&run(&[], &[])).is_err(), "no argument");
        assert!(encode_account_request(&run(&["a\0b"], &[])).is_err());
        for bad in [&b"=x"[..], b"NOEQUALS", b"A=\0"] {
            assert!(encode_account_request(&run(&["true"], &[bad])).is_err(), "{bad:?}");
        }
        for (bytes, why) in [
            (&b"run\narg 74727565\n"[..], "go"),
            (b"run\ngo\n", "no argument"),
            (b"run\nenv 413d31\narg 74727565\ngo\n", "after a variable"),
            (b"run\narg 7400\ngo\n", "NUL"),
            (b"run\narg zz\ngo\n", "hexadecimal"),
            (b"run\nenv 3d31\narg 74\ngo\n", "NAME=VALUE"),
            (b"run\nother 74\ngo\n", "not arg or env"),
            (b"run\narg 74\ngo\ngo\n", "go line before"),
            (b"job start\nmore\ngo\n", "one line"),
            (b"job stop r1 j1\ngo\n", "job start or job end"),
            (b"job start r1\ngo\n", "job start or job end"),
            (b"job start r/1 j1\ngo\n", "job start or job end"),
            (b"job start r1 j1 x\ngo\n", "job start or job end"),
            (b"open 5\ngo\n", "not a request"),
            (b"run\narg \xff\ngo\n", "not text"),
        ] {
            let e = parse_account_request(bytes).expect_err(&String::from_utf8_lossy(bytes));
            assert!(e.contains(why), "{:?}: {e}", String::from_utf8_lossy(bytes));
        }
        assert!(parse_account_request(&vec![b'a'; MAX_ACCOUNT_REQUEST + 1]).is_err());
    }

    /// The replies a peer reads, and the signals it may pass on: TERM, INT
    /// and HUP alone, by their numbers on every Linux system.
    #[test]
    fn run_replies_and_signal_lines_are_exact() {
        assert_eq!(parse_run_line(b"started"), Ok(RunLine::Started));
        assert_eq!(parse_run_line(b"status 137"), Ok(RunLine::Status(137)));
        assert_eq!(parse_run_line(&status_reply(3)[..status_reply(3).len() - 1]), Ok(RunLine::Status(3)));
        assert_eq!(parse_run_line(b"error the asking process is in a session"), Ok(RunLine::Refused("guardd-linux refused: the asking process is in a session".into())));
        for bad in [&b"status"[..], b"status -1", b"status 256", b"status x", b"begun", b"\xff"] {
            assert!(parse_run_line(bad).is_err(), "{bad:?}");
        }
        for j in [JobStarted::Opened, JobStarted::Reopened, JobStarted::EndedEarlier(3)] {
            assert_eq!(parse_job_started(&job_started_reply(j)), Ok(j));
        }
        assert_eq!(parse_job_started(&error_reply("busy")), Err("guardd-linux refused: busy".into()));
        for bad in [&b"ok jobs\n"[..], b"ok job replaced\n", b"ok job ended-earlier x\n", b"ok job\nmore\n"] {
            assert!(parse_job_started(bad).is_err(), "{bad:?}");
        }
        for (sig, line) in [(15, &b"signal TERM\n"[..]), (2, b"signal INT\n"), (1, b"signal HUP\n")] {
            assert_eq!(signal_line(sig).as_deref(), Some(line));
            assert_eq!(parse_signal_line(&line[..line.len() - 1]), Some(sig));
            assert!(line.len() <= MAX_PEER_LINE);
        }
        assert_eq!(signal_line(9), None, "SIGKILL is never passed on as a line");
        for bad in [&b"signal KILL"[..], b"signal term", b"signal TERM ", b"TERM", b"signal 15"] {
            assert_eq!(parse_signal_line(bad), None, "{bad:?}");
        }
    }

    fn located(path: &[u8], ident: Option<(u64, u64)>) -> LocatedFile {
        LocatedFile { path: path.to_vec(), ident }
    }

    #[test]
    fn requests_round_trip_and_each_path_is_written_in_hexadecimal() {
        let odd = b"/home/runner/work/_temp/a\nb\xff".to_vec();
        for r in [
            Request::Open { job: Job::default(), pid: 4242, readable: vec![b"/home/runner/work/_temp/0c5e.sh".to_vec(), odd.clone()], located: vec![], agents: false },
            Request::Open { job: Job::default(), pid: 4243, readable: vec![odd.clone()], located: vec![located(b"/home/runner/.aws/ci-credentials", Some((64, 9001)))], agents: true },
            Request::Open { job: Job::default(), pid: 7, readable: vec![], located: vec![], agents: false },
            Request::Open { job: Job::default(), pid: 8, readable: vec![], located: vec![located(&odd, None)], agents: true },
            Request::Refusals { session: "4242.17".into() },
            Request::End { session: "4242.17".into() },
        ] {
            let bytes = encode_request(&r).expect("a request");
            assert!(bytes.ends_with(b"\n"));
            let lines = 1 + if let Request::Open { readable, located, agents, .. } = &r { readable.len() + located.len() + usize::from(*agents) + 1 } else { 0 };
            assert_eq!(bytes.iter().filter(|b| **b == b'\n').count(), lines, "{r:?}");
            assert_eq!(parse_request(&bytes), Ok(r));
        }
    }

    /// An open may say its workflow allows agents,
    /// once, by a line of its own.
    #[test]
    fn an_open_may_allow_agents_once() {
        let job = Job { runner: "r".into(), job: "j".into() };
        let r = parse_request(b"open 5\njob r j\nagents\n");
        assert_eq!(r, Ok(Request::Open { job: job.clone(), pid: 5, readable: vec![], located: vec![], agents: true }));
        assert_eq!(parse_request(b"open 5\njob r j\n"), Ok(Request::Open { job, pid: 5, readable: vec![], located: vec![], agents: false }));
        assert!(parse_request(b"open 5\njob r j\nagents\nagents\n").is_err());
        assert!(parse_request(b"open 5\nagents\n").is_err(), "no job line at all");
    }

    /// A located line may come after agents but must come before every
    /// readable line, never after one, and may carry the device and inode
    /// its path led to when the session opened.
    #[test]
    fn located_lines_come_before_readable_ones_and_may_carry_an_identity() {
        let job = Job { runner: "r".into(), job: "j".into() };
        let r = parse_request(b"open 5\njob r j\nagents\nlocated 2f61\nreadable 2f62\n");
        assert_eq!(r, Ok(Request::Open { job: job.clone(), pid: 5, readable: vec![b"/b".to_vec()], located: vec![located(b"/a", None)], agents: true }));
        assert!(parse_request(b"open 5\njob r j\nreadable 2f62\nlocated 2f61\n").is_err(), "a located line after a readable one");
        let r = parse_request(b"open 5\njob r j\nlocated 2f61 64:9001\n");
        assert_eq!(r, Ok(Request::Open { job, pid: 5, readable: vec![], located: vec![located(b"/a", Some((64, 9001)))], agents: false }));
        for bad in ["located 2f61 64", "located 2f61 x:1", "located 2f61 1:x", "located 2f61 64:9001 more"] {
            assert!(parse_request(format!("open 5\njob r j\n{bad}\n").as_bytes()).is_err(), "{bad}");
        }
    }

    /// The largest request the caps allow fits the request's
    /// own cap, and one past them is refused when it is made, never cut.
    #[test]
    fn the_caps_agree_and_a_request_past_them_is_refused_not_cut() {
        let longest = |i: usize| {
            let mut p = format!("/r/{i}/").into_bytes();
            p.resize(MAX_READABLE_PATH, b'a');
            p
        };
        let largest = Request::Open { job: Job::default(),
            pid: u32::MAX,
            readable: (0..MAX_READABLE).map(longest).collect(),
            located: (0..MAX_LOCATED).map(|i| located(&longest(i + 100), Some((u64::MAX, u64::MAX)))).collect(),
            agents: true,
        };
        let bytes = encode_request(&largest).expect("the largest request");
        assert!(bytes.len() <= MAX_REQUEST, "{} bytes", bytes.len());
        assert_eq!(parse_request(&bytes), Ok(largest));
        let too_many = Request::Open { job: Job::default(), pid: 5, readable: (0..=MAX_READABLE).map(|i| format!("/r/{i}").into_bytes()).collect(), located: vec![], agents: false };
        assert!(encode_request(&too_many).unwrap_err().contains("readable files"));
        let too_many_located = Request::Open { job: Job::default(), pid: 5, readable: vec![], located: (0..=MAX_LOCATED).map(|i| located(format!("/l/{i}").as_bytes(), None)).collect(), agents: false };
        assert!(encode_request(&too_many_located).unwrap_err().contains("located files"));
        let mut long = longest(0);
        long.push(b'a');
        assert!(encode_request(&Request::Open { job: Job::default(), pid: 5, readable: vec![long.clone()], located: vec![], agents: false }).unwrap_err().contains("too long"));
        assert!(encode_request(&Request::Open { job: Job::default(), pid: 5, readable: vec![], located: vec![located(&long, None)], agents: false }).unwrap_err().contains("too long"));
        let line = format!("open 5\njob r j\nreadable {}\n", hex(&long));
        assert!(parse_request(line.as_bytes()).is_err(), "a path past the cap read");
        let line = format!("open 5\njob r j\nlocated {}\n", hex(&long));
        assert!(parse_request(line.as_bytes()).is_err(), "a located path past the cap read");
    }

    #[test]
    fn anything_but_a_request_is_refused_with_why() {
        let long = format!("open 5\njob r j\nreadable {}\n", hex(&[b'a'; MAX_PATH + 1]));
        let many: String = std::iter::once("open 5\njob r j\n".to_owned()).chain((0..=MAX_READABLE).map(|i| format!("readable {}\n", hex(format!("/r/{i}").as_bytes())))).collect();
        for (bytes, why) in [
            (&b"open 5"[..], "newline"),
            (b"open\n", "no argument"),
            (b"open x\n", "process's number"),
            (b"open 1\n", "process's number"),
            (b"open 0\n", "process's number"),
            (b"open 99999999999\n", "process's number"),
            (b"open -5\n", "process's number"),
            (b"open 5\nreadable 2f61\n", "job line"),
            (b"open 5\njob r j\nreadable 2f61\nnope\n", "not a readable file"),
            (b"open 5\njob r j\nreadable 6162\n", "absolute path"),
            (b"open 5\njob r j\nreadable 2f6100\n", "absolute path"),
            (b"open 5\njob r j\nreadable 2f6\n", "not a readable file"),
            (long.as_bytes(), "absolute path"),
            (many.as_bytes(), "too many"),
            (b"end 5\n", "session's name"),
            (b"end 5.1 x\n", "session's name"),
            (b"end 5.1\nmore\n", "more than one line"),
            (b"refusals ../x\n", "session's name"),
            (b"close 5.1\n", "not a request"),
            (b"open 5\xff\n", "not text"),
        ] {
            let e = parse_request(bytes).expect_err(&String::from_utf8_lossy(bytes));
            assert!(e.contains(why), "{:?}: {e}", String::from_utf8_lossy(bytes));
        }
        assert!(parse_request(&vec![b'a'; MAX_REQUEST + 1]).is_err());
    }

    #[test]
    fn replies_round_trip_and_an_error_is_one_plain_line() {
        assert_eq!(parse_opened(&opened_reply("4242.17", "observe")), Ok(("4242.17".to_owned(), "observe".to_owned())));
        assert!(parse_opened(b"ok 4242.17\n").is_err(), "no mode");
        assert!(parse_opened(b"ok 4242.17 maybe\n").is_err(), "not a mode");
        let e = parse_opened(&error_reply("the asking process is in a session\nok 1.1")).unwrap_err();
        assert_eq!(e, "guardd-linux refused: the asking process is in a session?ok 1.1");
        assert!(parse_opened(b"ok ../etc\n").is_err());
        assert!(parse_opened(b"ok 1.1").is_err(), "cut short");
        let s = Summary {
            mode: "enforce".into(),
            total: 3,
            by_rule: vec![("R-026".into(), 2), ("R-001".into(), 1)],
            shown: vec![Shown { rule: "R-026".into(), program: b"/usr/bin/cat".to_vec(), path: b"/home/runner/work/_temp/x y\n".to_vec() }],
            restarted: false,
            reopened: false,
        };
        assert_eq!(parse_summary(&encode_summary(&s)), Ok(s.clone()));
        let after = Summary { restarted: true, ..s };
        assert!(encode_summary(&after).starts_with(b"ok enforce 3 R-026=2 R-001=1 restarted\n"));
        assert_eq!(parse_summary(&encode_summary(&after)), Ok(after.clone()));
        let reopened = Summary { reopened: true, ..after };
        assert!(encode_summary(&reopened).starts_with(b"ok enforce 3 R-026=2 R-001=1 restarted reopened\n"));
        assert_eq!(parse_summary(&encode_summary(&reopened)), Ok(reopened));
        let none = Summary { mode: "observe".into(), ..Summary::default() };
        assert_eq!(encode_summary(&none), b"ok observe 0\n");
        assert_eq!(parse_summary(b"ok observe 0\n"), Ok(none));
        for bad in [&b"ok maybe 0\n"[..], b"ok enforce x\n", b"ok enforce 1 R 026=1\n", b"ok enforce 1 R-026=x\n", b"ok enforce 1\nrefused R-026 zz 2f\n", b"ok enforce 1\nother\n"] {
            assert!(parse_summary(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }
}
