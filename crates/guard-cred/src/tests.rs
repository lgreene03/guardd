use super::*;
use broker_wire::Expiry;
use broker_wire::socket::{Answer, Ask, Issued, MAX_ANSWER_LINE, answer_line, parse_ask};
use policy::broker::{AwsScope, GitHubScope, Scope};
use std::io::{BufRead, BufReader, Cursor, ErrorKind, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

const TOKEN: &str = "decoy-installation-token-7f3a";
const ACCESS_KEY: &str = "decoy-access-key-id-41b0";
const SECRET_KEY: &str = "decoy-secret-access-key-91c2";
const SESSION_TOKEN: &str = "decoy-session-token-c5e8";
const ROLE: &str = "arn:aws:iam::000000000000:role/decoy";
const GET: &[u8] = b"protocol=https\nhost=github.com\npath=acme/widgets.git\n\n";
const QUICK: Duration = Duration::from_secs(5);

fn expires() -> Expiry {
    Expiry::new(1_800_000_000).unwrap()
}

fn github_grant() -> Answer {
    Answer::Granted { issued: Issued::GitHub { token: TOKEN.into() }, expires_unix: expires() }
}

fn aws_grant() -> Answer {
    Answer::Granted {
        issued: Issued::Aws { access_key_id: ACCESS_KEY.into(), secret_access_key: SECRET_KEY.into(), session_token: SESSION_TOKEN.into() },
        expires_unix: expires(),
    }
}

/// A socket path of one test's own, short enough for a socket's name.
fn socket_path(name: &str) -> PathBuf {
    let p = PathBuf::from(format!("/tmp/gcred-{name}-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

/// What a stand-in broker does with each connection.
enum Does {
    /// Reads the ask, then answers this.
    Answer(Answer),
    /// Reads the ask, then writes these bytes and closes.
    Raw(Vec<u8>),
    /// Reads the ask, then closes without answering.
    Close,
    /// Closes before reading anything.
    Hangup,
    /// Reads the ask, waits this long, then answers a grant.
    Slow(Duration),
}

/// A stand-in broker at a socket of its own, keeping every ask it reads.
struct Broker {
    path: PathBuf,
    asks: Arc<Mutex<Vec<Ask>>>,
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn broker(name: &str, does: Does) -> Broker {
    let path = socket_path(name);
    let listener = UnixListener::bind(&path).unwrap();
    let asks: Arc<Mutex<Vec<Ask>>> = Arc::default();
    let keep = Arc::clone(&asks);
    std::thread::spawn(move || {
        for c in listener.incoming().flatten() {
            if matches!(does, Does::Hangup) {
                continue;
            }
            let mut line = String::new();
            if BufReader::new(&c).read_line(&mut line).is_err() {
                continue;
            }
            if let Ok(ask) = parse_ask(&line) {
                keep.lock().unwrap().push(ask);
            }
            let reply = match &does {
                Does::Answer(a) => answer_line(a).unwrap().into_bytes(),
                Does::Raw(bytes) => bytes.clone(),
                Does::Close | Does::Hangup => continue,
                Does::Slow(d) => {
                    std::thread::sleep(*d);
                    answer_line(&github_grant()).unwrap().into_bytes()
                }
            };
            let _ = (&c).write_all(&reply);
        }
    });
    Broker { path, asks }
}

/// A listener that is never answered on, to show that nothing connected.
fn unanswered(name: &str) -> (PathBuf, UnixListener) {
    let path = socket_path(name);
    let l = UnixListener::bind(&path).unwrap();
    l.set_nonblocking(true).unwrap();
    (path, l)
}

fn nothing_connected(l: &UnixListener, case: &str) {
    assert_eq!(l.accept().map(|_| ()).unwrap_err().kind(), ErrorKind::WouldBlock, "{case}: something connected");
}

fn git(op: &str, input: &[u8], socket: &Path, within: Duration) -> Outcome {
    run(&[OsString::from(op)], &mut Cursor::new(input.to_vec()), socket, within)
}

/// A standard input that AWS mode must never read, since the AWS CLI's
/// may be the terminal.
struct Unread;

impl Read for Unread {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        panic!("standard input was read");
    }
}

fn aws(socket: &Path, within: Duration) -> Outcome {
    let args: Vec<OsString> = ["aws", "--role", ROLE].iter().map(OsString::from).collect();
    run(&args, &mut Unread, socket, within)
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// git failed closed: `quit=true` alone and exit 0, `why` on standard
/// error.
fn git_closed(o: &Outcome, why: Failure, case: &str) {
    assert_eq!(QUIT, broker_wire::git::Answer::Refused.format().unwrap());
    assert_eq!(text(&o.stdout), "quit=true\n", "{case}");
    assert_eq!(o.code, 0, "{case}");
    assert_eq!(text(&o.stderr), text(&why.line()), "{case}");
}

/// AWS failed closed: nothing on standard output and a non-zero exit,
/// `why` on standard error.
fn aws_closed(o: &Outcome, why: Failure, case: &str) {
    assert!(o.stdout.is_empty(), "{case}: {}", text(&o.stdout));
    assert_ne!(o.code, 0, "{case}");
    assert_eq!(text(&o.stderr), text(&why.line()), "{case}");
}

#[test]
fn an_unreachable_broker_fails_closed() {
    let absent = socket_path("absent");
    let refused = socket_path("refused");
    drop(UnixListener::bind(&refused).unwrap());
    for (at, case) in [(&absent, "no socket"), (&refused, "no one listening")] {
        git_closed(&git("get", GET, at, QUICK), Failure::Unreachable, case);
        aws_closed(&aws(at, QUICK), Failure::Unreachable, case);
    }
    let _ = std::fs::remove_file(&refused);
}

#[test]
fn a_broker_that_closes_without_answering_fails_closed() {
    let b = broker("closes", Does::Close);
    git_closed(&git("get", GET, &b.path, QUICK), Failure::Closed, "after the ask");
    aws_closed(&aws(&b.path, QUICK), Failure::Closed, "after the ask");
    assert_eq!(b.asks.lock().unwrap().len(), 2, "each asked before the close");
    let b = broker("hangs-up", Does::Hangup);
    git_closed(&git("get", GET, &b.path, QUICK), Failure::Closed, "before the ask");
    aws_closed(&aws(&b.path, QUICK), Failure::Closed, "before the ask");
}

/// One with no place for a connection answers without reading it. Asked with
/// more than a socket holds, so the write is still under way at the close
/// and is sure to fail.
#[test]
fn an_answer_sent_before_the_ask_was_read_is_heard() {
    let path = socket_path("unread");
    let listener = UnixListener::bind(&path).unwrap();
    let refusal = answer_line(&Answer::Refused { reason: Reason::Unavailable }).unwrap();
    let sent = refusal.clone();
    let broker = std::thread::spawn(move || listener.accept().unwrap().0.write_all(sent.as_bytes()).unwrap());
    let heard = exchange(&path, &vec![b'x'; 8 << 20]);
    broker.join().unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(heard, Ok(refusal));
}

/// A broker slower than the deadline, or one that never takes the
/// connection, is given up on at the deadline, not when it answers.
#[test]
fn a_broker_slower_than_the_deadline_fails_closed_at_the_deadline() {
    let within = Duration::from_millis(300);
    let began = Instant::now();
    let b = broker("slow", Does::Slow(Duration::from_secs(10)));
    git_closed(&git("get", GET, &b.path, within), Failure::TooSlow, "slow");
    aws_closed(&aws(&b.path, within), Failure::TooSlow, "slow");
    let (path, _held) = unanswered("never-taken");
    git_closed(&git("get", GET, &path, within), Failure::TooSlow, "never taken");
    aws_closed(&aws(&path, within), Failure::TooSlow, "never taken");
    assert!(began.elapsed() < Duration::from_secs(8), "{:?}", began.elapsed());
    let _ = std::fs::remove_file(&path);
}

/// Answers that are not a grant this tool can use, each built from the
/// grant `right` that it can.
fn malformed(right: &Answer, wrong: &Answer) -> Vec<(&'static str, Vec<u8>)> {
    let line = answer_line(right).unwrap();
    let body = line.trim_end();
    vec![
        ("not JSON", b"not json\n".to_vec()),
        ("a reason not in the set", b"{\"answer\":\"refused\",\"reason\":\"because I said so\"}\n".to_vec()),
        ("an unknown field", format!("{},\"extra\":true}}\n", &body[..body.len() - 1]).into_bytes()),
        ("an expiry of zero", line.replace("1800000000", "0").into_bytes()),
        ("the other provider's credential", answer_line(wrong).unwrap().into_bytes()),
        ("cut short", body.as_bytes().to_vec()),
        ("not UTF-8", b"\xff\xfe\n".to_vec()),
        ("longer than an answer line", [vec![b'x'; MAX_ANSWER_LINE + 1], b"\n".to_vec()].concat()),
    ]
}

#[test]
fn a_malformed_answer_fails_closed() {
    let mut git_cases = malformed(&github_grant(), &aws_grant());
    let newline = Answer::Granted { issued: Issued::GitHub { token: "decoy\nurl=https://elsewhere.invalid/".into() }, expires_unix: expires() };
    git_cases.push(("a token holding a newline", answer_line(&newline).unwrap().into_bytes()));
    for (i, (case, raw)) in git_cases.into_iter().enumerate() {
        let b = broker(&format!("bad-git-{i}"), Does::Raw(raw));
        git_closed(&git("get", GET, &b.path, QUICK), Failure::Malformed, case);
    }
    for (i, (case, raw)) in malformed(&aws_grant(), &github_grant()).into_iter().enumerate() {
        let b = broker(&format!("bad-aws-{i}"), Does::Raw(raw));
        aws_closed(&aws(&b.path, QUICK), Failure::Malformed, case);
    }
}

#[test]
fn a_refused_answer_fails_closed() {
    for reason in [Reason::NotEligible, Reason::NothingGranted, Reason::Unavailable] {
        let b = broker(&format!("refused-{reason:?}"), Does::Answer(Answer::Refused { reason }));
        git_closed(&git("get", GET, &b.path, QUICK), Failure::Refused(reason), "refused");
        aws_closed(&aws(&b.path, QUICK), Failure::Refused(reason), "refused");
    }
}

#[test]
fn a_granted_answer_is_printed_exactly_as_broker_wires_formatters_print_it() {
    let b = broker("git-granted", Does::Answer(github_grant()));
    let o = git("get", GET, &b.path, QUICK);
    let want = broker_wire::git::Answer::Granted { username: GITHUB_USERNAME.into(), password: TOKEN.into(), expires: expires() }.format().unwrap();
    assert_eq!(text(&o.stdout), text(&want));
    assert_eq!((o.code, text(&o.stderr)), (0, String::new()));

    let b = broker("aws-granted", Does::Answer(aws_grant()));
    let o = aws(&b.path, QUICK);
    let c = broker_wire::aws::Credential {
        access_key_id: ACCESS_KEY.into(),
        secret_access_key: SECRET_KEY.into(),
        session_token: SESSION_TOKEN.into(),
        expiration: expires(),
    };
    assert_eq!(text(&o.stdout), broker_wire::aws::stdout(Some(&c)).unwrap());
    assert_eq!((o.code, text(&o.stderr)), (0, String::new()));
}

/// git's request for github.com is asked for as a GitHub scope, its path,
/// if git gave one, the repository; AWS's as the role named.
#[test]
fn each_tool_is_asked_for_as_its_providers_scope() {
    let b = broker("scopes", Does::Answer(Answer::Refused { reason: Reason::NothingGranted }));
    git("get", GET, &b.path, QUICK);
    git("get", b"protocol=https\nhost=github.com\nusername=dev\n", &b.path, QUICK);
    aws(&b.path, QUICK);
    let permissions = vec!["contents:read".to_owned(), "contents:write".to_owned()];
    assert_eq!(
        *b.asks.lock().unwrap(),
        [
            Ask::Credential {
                target: Some("github.com/acme/widgets.git".into()),
                requested: Scope::GitHub(GitHubScope { repositories: vec!["acme/widgets".into()], permissions: permissions.clone() }),
            },
            Ask::Credential { target: Some("github.com".into()), requested: Scope::GitHub(GitHubScope { repositories: vec![], permissions }) },
            Ask::Credential { target: None, requested: Scope::Aws(AwsScope { role: ROLE.into(), session_policy: None }) },
        ]
    );
}

/// Anything but https to github.com is answered `quit=true` without the
/// broker ever being reached, and so is a request that cannot be read.
#[test]
fn a_request_not_for_github_over_https_never_connects() {
    let (path, l) = unanswered("not-github");
    let long = format!("protocol=https\nhost=github.com\npath={}\n", "a".repeat(git_credential_guard::MAX_REQUEST));
    for (input, why) in [
        (&b"protocol=https\nhost=gitlab.com\n"[..], Failure::NotServed),
        (b"protocol=http\nhost=github.com\n", Failure::NotServed),
        (b"protocol=https\nhost=github.com.elsewhere.invalid\n", Failure::NotServed),
        (b"protocol=https\nhost=GitHub.com\n", Failure::NotServed),
        (b"protocol=https\nhost=github.com:443\n", Failure::NotServed),
        (b"protocol=https\n", Failure::NotServed),
        (b"host=github.com\n", Failure::NotServed),
        (b"protocol=https\nhost\n", Failure::Request),
        (long.as_bytes(), Failure::Request),
    ] {
        let case = text(&input[..input.len().min(60)]);
        git_closed(&git("get", input, &path, QUICK), why, &case);
        nothing_connected(&l, &case);
    }
    let _ = std::fs::remove_file(&path);
}

/// A caller that ends its request with a blank line and keeps the stream
/// open, waiting for the answer, has it.
#[test]
fn a_request_is_answered_at_its_blank_line() {
    let (path, _l) = unanswered("blank-line");
    for op in ["get", "store"] {
        let (mut ours, mut theirs) = UnixStream::pair().unwrap();
        ours.write_all(b"protocol=https\nhost=gitlab.com\n\n").unwrap();
        let (tx, rx) = mpsc::channel();
        let at = path.clone();
        std::thread::spawn(move || {
            let _ = tx.send(run(&[op.into()], &mut theirs, &at, QUICK).stdout);
        });
        let want = if op == "get" { QUIT } else { b"" };
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).as_deref(), Ok(want), "{op}");
        drop(ours);
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn store_and_erase_never_connect_and_answer_nothing() {
    let (path, l) = unanswered("store-erase");
    let input = format!("protocol=https\nhost=github.com\nusername={GITHUB_USERNAME}\npassword={TOKEN}\n");
    for op in ["store", "erase", "list"] {
        let mut stdin = Cursor::new(input.clone().into_bytes());
        let o = run(&[OsString::from(op)], &mut stdin, &path, QUICK);
        assert!(o.stdout.is_empty() && o.stderr.is_empty() && o.code == 0, "{op}");
        assert_eq!(stdin.position(), input.len() as u64, "{op}: its input read and discarded");
        nothing_connected(&l, op);
    }
    let _ = std::fs::remove_file(&path);
}

/// A decoy secret in a granted answer reaches standard output once, in
/// its own field, and never standard error; one for the other tool
/// reaches neither.
#[test]
fn a_decoy_secret_reaches_standard_output_alone_in_its_own_field() {
    let github = broker("decoy-github", Does::Answer(github_grant()));
    let amazon = broker("decoy-aws", Does::Answer(aws_grant()));

    let o = git("get", GET, &github.path, QUICK);
    let out = text(&o.stdout);
    assert_eq!(out.matches(TOKEN).count(), 1);
    assert_eq!(out.lines().filter(|l| l.contains(TOKEN)).collect::<Vec<_>>(), [format!("password={TOKEN}")]);
    assert!(o.stderr.is_empty());

    let o = aws(&amazon.path, QUICK);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!((v["AccessKeyId"].as_str(), v["SecretAccessKey"].as_str(), v["SessionToken"].as_str()), (Some(ACCESS_KEY), Some(SECRET_KEY), Some(SESSION_TOKEN)));
    for secret in [ACCESS_KEY, SECRET_KEY, SESSION_TOKEN] {
        assert_eq!(text(&o.stdout).matches(secret).count(), 1, "{secret}");
    }
    assert!(o.stderr.is_empty());

    let o = git("get", GET, &amazon.path, QUICK);
    git_closed(&o, Failure::Malformed, "an AWS credential to git");
    let o = aws(&github.path, QUICK);
    aws_closed(&o, Failure::Malformed, "a GitHub token to AWS");
    for secret in [TOKEN, ACCESS_KEY, SECRET_KEY, SESSION_TOKEN, "decoy"] {
        for f in [Failure::Usage, Failure::Request, Failure::NotServed, Failure::TooLong, Failure::Unreachable, Failure::Closed, Failure::TooSlow, Failure::Malformed] {
            assert!(!text(&f.line()).contains(secret));
        }
    }
}

/// Neither tool's call, so nothing asked and nothing read.
#[test]
fn a_call_that_is_neither_tools_fails_closed_without_asking() {
    let (path, l) = unanswered("usage");
    let cases: [&[&str]; 6] = [&[], &["aws"], &["aws", "--role"], &["aws", "--role", ""], &["aws", "--profile", "decoy"], &["get", "more"]];
    for args in cases {
        let case = args.join(" ");
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        aws_closed(&run(&args, &mut Unread, &path, QUICK), Failure::Usage, &case);
        nothing_connected(&l, &case);
    }
    let _ = std::fs::remove_file(&path);
}

/// The library is given no path but the socket's, and neither it nor the
/// binary names a file, the environment or another program; the binary
/// passes the broker's own socket alone.
#[test]
fn the_library_takes_no_path_but_the_sockets() {
    let _: fn(&[OsString], &mut dyn Read, &Path, Duration) -> Outcome = run;
    let lib = include_str!("lib.rs");
    for word in ["fs::", "File", "env::", "Command", "process::", "Path::new", "PathBuf::from", "home"] {
        assert!(!lib.contains(word), "lib.rs names {word}");
    }
    let main = include_str!("main.rs");
    for word in ["fs::", "File", "env::var", "Command", "home"] {
        assert!(!main.contains(word), "main.rs names {word}");
    }
    assert_eq!(main.matches("Path::new(").count(), 1);
    assert!(main.contains("Path::new(broker_wire::socket::SOCKET)"));
}
