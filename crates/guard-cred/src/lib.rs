//! `guard-cred`, the helper git and AWS tools run for a short-lived
//! credential. It holds nothing: it puts the tool's request to
//! `guard-broker` on one socket and prints the answer in the tool's own
//! format (`broker_wire`). Every failure fails closed: git is answered
//! `quit=true` alone, so it neither prompts nor asks another helper, and
//! AWS is given nothing on standard output and a non-zero exit. It reads
//! no other path and none of its environment, runs no other program,
//! falls back to no other credential source and writes nothing to disk.
//! What it says on standard error comes from a closed set, [`Failure`],
//! so that it never repeats the request or the answer.

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use broker_wire::socket::{self as wire, Answer, Ask, Issued, Reason};
use git_credential_guard::take_request;
use policy::broker::{AwsScope, GitHubScope, Scope};

#[cfg(test)]
mod tests;

/// How long the broker has to answer, from the connect to the end of its
/// line.
pub const DEADLINE: Duration = Duration::from_secs(5);

/// The username GitHub takes with an installation token.
pub const GITHUB_USERNAME: &str = "x-access-token";

/// git's answer to every failure, `broker_wire::git::Answer::Refused`'s
/// text, kept as a constant so that no failure can fall back to printing
/// nothing.
pub const QUIT: &[u8] = b"quit=true\n";

/// git's `get` does not say whether it fetches or pushes, so both are
/// asked for and the broker narrows them to what was granted.
const GITHUB_PERMISSIONS: [&str; 2] = ["contents:read", "contents:write"];

/// What one run prints on standard output and standard error, and its
/// exit status. No `Debug`, so that a stray `{:?}` cannot print a
/// credential.
pub struct Outcome {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub code: i32,
}

/// Why no credential was printed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Usage,
    Request,
    NotServed,
    TooLong,
    Unreachable,
    Closed,
    TooSlow,
    Malformed,
    Refused(Reason),
}

impl Failure {
    pub fn text(self) -> &'static str {
        match self {
            Failure::Usage => "usage: guard-cred get|store|erase, or guard-cred aws --role ARN",
            Failure::Request => "git's request could not be read, so nothing was asked",
            Failure::NotServed => "only https://github.com is served, so nothing was asked",
            Failure::TooLong => "the request is too long to put to the broker",
            Failure::Unreachable => "the broker could not be reached",
            Failure::Closed => "the broker closed the connection without answering",
            Failure::TooSlow => "the broker did not answer in time",
            Failure::Malformed => "the broker's answer could not be read",
            Failure::Refused(r) => r.text(),
        }
    }

    /// The line written to standard error.
    pub fn line(self) -> Vec<u8> {
        format!("guard-cred: {}\n", self.text()).into_bytes()
    }
}

/// One run: `args` without the program's name, git's request on `stdin`,
/// which only git's operations read, and the broker asked at `socket`
/// within `within`.
pub fn run(args: &[OsString], stdin: &mut dyn Read, socket: &Path, within: Duration) -> Outcome {
    match mode(args) {
        Some(Mode::GitGet) => match git_get(stdin, socket, within) {
            Ok(stdout) => Outcome { stdout, stderr: Vec::new(), code: 0 },
            Err(f) => Outcome { stdout: QUIT.to_vec(), stderr: f.line(), code: 0 },
        },
        Some(Mode::GitOther) => {
            let _ = take_request(stdin);
            Outcome { stdout: Vec::new(), stderr: Vec::new(), code: 0 }
        }
        Some(Mode::Aws(role)) => match aws(role, socket, within) {
            Ok(stdout) => Outcome { stdout, stderr: Vec::new(), code: 0 },
            Err(f) => Outcome { stdout: Vec::new(), stderr: f.line(), code: 1 },
        },
        None => Outcome { stdout: Vec::new(), stderr: Failure::Usage.line(), code: 1 },
    }
}

enum Mode {
    GitGet,
    /// `store`, `erase` and any operation git adds later, which git's own
    /// helpers ignore.
    GitOther,
    Aws(String),
}

fn mode(args: &[OsString]) -> Option<Mode> {
    let args: Vec<&str> = args.iter().map(|a| a.to_str()).collect::<Option<_>>()?;
    match args[..] {
        ["aws", "--role", role] if !role.is_empty() => Some(Mode::Aws(role.to_owned())),
        ["aws", ..] => None,
        ["get"] => Some(Mode::GitGet),
        [_] => Some(Mode::GitOther),
        _ => None,
    }
}

fn git_get(stdin: &mut dyn Read, socket: &Path, within: Duration) -> Result<Vec<u8>, Failure> {
    let input = take_request(stdin).map_err(|_| Failure::Request)?;
    let request = broker_wire::git::read_request(&input).map_err(|_| Failure::Request)?;
    let (target, requested) = github(&request).ok_or(Failure::NotServed)?;
    match ask(socket, &Ask::Credential { target: Some(target), requested }, within)? {
        Answer::Granted { issued: Issued::GitHub { token }, expires_unix } => {
            broker_wire::git::Answer::Granted { username: GITHUB_USERNAME.to_owned(), password: token, expires: expires_unix }.format().map_err(|_| Failure::Malformed)
        }
        Answer::Granted { .. } => Err(Failure::Malformed),
        Answer::Refused { reason } => Err(Failure::Refused(reason)),
    }
}

/// git's request as the target and GitHub scope asked for: https to
/// github.com alone, its path, if git gave one, the repository, without
/// a trailing `.git`. None for any other request.
fn github(c: &broker_wire::git::Credential) -> Option<(String, Scope)> {
    if c.protocol.as_deref() != Some("https") || c.host.as_deref() != Some("github.com") {
        return None;
    }
    let path = c.path.as_deref().filter(|p| !p.is_empty());
    let target = path.map_or_else(|| "github.com".to_owned(), |p| format!("github.com/{p}"));
    let repositories = path.map(|p| p.strip_suffix(".git").unwrap_or(p).to_owned()).into_iter().collect();
    let permissions = GITHUB_PERMISSIONS.map(str::to_owned).into();
    Some((target, Scope::GitHub(GitHubScope { repositories, permissions })))
}

fn aws(role: String, socket: &Path, within: Duration) -> Result<Vec<u8>, Failure> {
    let requested = Scope::Aws(AwsScope { role, session_policy: None });
    match ask(socket, &Ask::Credential { target: None, requested }, within)? {
        Answer::Granted { issued: Issued::Aws { access_key_id, secret_access_key, session_token }, expires_unix } => {
            let c = broker_wire::aws::Credential { access_key_id, secret_access_key, session_token, expiration: expires_unix };
            broker_wire::aws::stdout(Some(&c)).map(String::into_bytes).map_err(|_| Failure::Malformed)
        }
        Answer::Granted { .. } => Err(Failure::Malformed),
        Answer::Refused { reason } => Err(Failure::Refused(reason)),
    }
}

/// The broker's answer to `ask`, all of it within `within`: the exchange
/// runs on a thread of its own, left behind at the deadline, so that no
/// connect, write or read can hold the tool past it.
fn ask(socket: &Path, ask: &Ask, within: Duration) -> Result<Answer, Failure> {
    let line = wire::ask_line(ask).map_err(|_| Failure::TooLong)?;
    let socket = socket.to_path_buf();
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .spawn(move || {
            let _ = tx.send(exchange(&socket, line.as_bytes()));
        })
        .map_err(|_| Failure::Unreachable)?;
    let got = rx.recv_timeout(within).unwrap_or(Err(Failure::TooSlow))?;
    wire::parse_answer(&got).map_err(|_| Failure::Malformed)
}

/// One line written, and one line read back.
fn exchange(socket: &Path, line: &[u8]) -> Result<String, Failure> {
    let mut s = UnixStream::connect(socket).map_err(|_| Failure::Unreachable)?;
    // A broker with no place for this connection answers it unread and closes
    // it, which can fail the write, so its answer is looked for all the same.
    let _ = s.write_all(line);
    let mut got = Vec::new();
    let _ = BufReader::new(s.take(wire::MAX_ANSWER_LINE as u64 + 1)).read_until(b'\n', &mut got);
    if got.is_empty() {
        return Err(Failure::Closed);
    }
    if !got.ends_with(b"\n") {
        return Err(Failure::Malformed);
    }
    String::from_utf8(got).map_err(|_| Failure::Malformed)
}
