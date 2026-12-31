//! `guard-cred` fed mutated input on both sides: git's request on its
//! standard input, from inside a session, and the broker's answer on its
//! socket. Whatever comes, it prints a credential in the tool's own format
//! or fails closed, and asks the broker only in a line the broker reads.

#[path = "../../model/src/fuzz.rs"]
mod fuzz;

#[global_allocator]
static COUNTING: fuzz::counting::Counting = fuzz::counting::Counting;

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use broker_wire::Expiry;
use broker_wire::socket::{self, Answer, Issued, MAX_ANSWER_LINE, WireError};
use fuzz::Target;
use guard_cred::{Failure, QUIT, run};

const TOKEN: &str = "decoy-installation-token-7f3a";
const GET: &[u8] = b"protocol=https\nhost=github.com\npath=acme/widgets.git\n\n";
const WITHIN: Duration = Duration::from_secs(5);

/// A stand-in broker: each connection's line kept, then `reply` written and
/// the connection closed.
struct Broker {
    path: PathBuf,
    asked: Arc<Mutex<Option<Vec<u8>>>>,
    reply: Arc<Mutex<Vec<u8>>>,
}

fn broker(name: &str) -> Broker {
    let dir = std::env::temp_dir().join(format!("gcf-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("s");
    let listener = UnixListener::bind(&path).unwrap();
    let asked = Arc::new(Mutex::new(None));
    let reply = Arc::new(Mutex::new(Vec::new()));
    let (a, r) = (Arc::clone(&asked), Arc::clone(&reply));
    std::thread::spawn(move || {
        for c in listener.incoming() {
            let Ok(mut c) = c else { continue };
            let mut line = Vec::new();
            let _ = BufReader::new((&c).take(64 * 1024)).read_until(b'\n', &mut line);
            *a.lock().unwrap() = Some(line);
            let _ = c.write_all(&r.lock().unwrap());
        }
    });
    Broker { path, asked, reply }
}

fn args(a: &[&str]) -> Vec<OsString> {
    a.iter().map(OsString::from).collect()
}

/// What the helper may say on standard error: a line of its own closed set.
fn closed_set(stderr: &[u8]) -> bool {
    let reasons = [broker_wire::socket::Reason::NotEligible, broker_wire::socket::Reason::NothingGranted, broker_wire::socket::Reason::Unavailable];
    let mut lines: Vec<Vec<u8>> = [Failure::Usage, Failure::Request, Failure::NotServed, Failure::TooLong, Failure::Unreachable, Failure::Closed, Failure::TooSlow, Failure::Malformed].iter().map(|f| f.line()).collect();
    lines.extend(reasons.map(|r| Failure::Refused(r).line()));
    stderr.is_empty() || lines.iter().any(|l| l == stderr)
}

fn github_grant() -> Vec<u8> {
    socket::answer_line(&Answer::Granted { issued: Issued::GitHub { token: TOKEN.into() }, expires_unix: Expiry::new(1_800_000_000).unwrap() }).unwrap().into_bytes()
}

/// git's request, whatever it holds: `quit=true` alone or the granted
/// credential, the broker asked only in a line it reads, and only for
/// GitHub over HTTPS.
#[test]
fn any_request_from_git_is_answered_or_fails_closed() {
    let b = broker("req");
    *b.reply.lock().unwrap() = github_grant();
    let corpus = [GET, b"protocol=https\nhost=github.com\n", b"url=https://github.com/acme/widgets\n", b"protocol=http\nhost=github.com\n", b"protocol=https\r\nhost=github.com\r\npath=a%0b\r\n"].map(<[u8]>::to_vec).to_vec();
    let granted = broker_wire::git::Answer::Granted { username: guard_cred::GITHUB_USERNAME.into(), password: TOKEN.into(), expires: Expiry::new(1_800_000_000).unwrap() }.format().unwrap();
    let asks = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asks);
    fuzz::run(Target::new("guard-cred-request", corpus), move |bytes| {
        *b.asked.lock().unwrap() = None;
        let out = run(&args(&["get"]), &mut &bytes[..], &b.path, WITHIN);
        assert_eq!(out.code, 0);
        assert!(out.stdout == QUIT || out.stdout == granted, "{}", fuzz::show(&out.stdout, 256));
        assert!(closed_set(&out.stderr), "{}", fuzz::show(&out.stderr, 256));
        if let Some(line) = b.asked.lock().unwrap().take() {
            counted.fetch_add(1, Ordering::Relaxed);
            let request = broker_wire::git::read_request(bytes).expect("asked, so read");
            assert_eq!((request.protocol.as_deref(), request.host.as_deref()), (Some("https"), Some("github.com")));
            let line = String::from_utf8(line).expect("the ask is text");
            assert!(line.ends_with('\n') && line.len() <= socket::MAX_ASK_LINE);
            match socket::parse_ask(&line) {
                Ok(_) | Err(WireError::ControlCharacter) => {}
                Err(e) => panic!("the helper asked in a line the broker refuses as {e:?}: {line:?}"),
            }
        }
    });
    assert!(asks.load(Ordering::Relaxed) > 0, "the broker was never asked");
}

/// The broker's answer, whatever it holds: for git, `quit=true` alone or
/// a credential whose password is the token the answer reads as; for AWS,
/// nothing and a failure, or JSON of the credential.
#[test]
fn any_answer_from_the_broker_is_printed_whole_or_fails_closed() {
    let b = broker("ans");
    let aws = socket::answer_line(&Answer::Granted {
        issued: Issued::Aws { access_key_id: "decoy-access-key".into(), secret_access_key: "decoy-secret".into(), session_token: "decoy-session".into() },
        expires_unix: Expiry::new(1_800_000_000).unwrap(),
    })
    .unwrap()
    .into_bytes();
    let corpus = vec![github_grant(), aws, socket::answer_line(&Answer::Refused { reason: socket::Reason::NothingGranted }).unwrap().into_bytes()];
    let grants = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&grants);
    fuzz::run(Target::new("guard-cred-answer", corpus).cases(1500), move |bytes| {
        *b.reply.lock().unwrap() = bytes.to_vec();
        let read = bytes.iter().position(|&x| x == b'\n').filter(|&n| n <= MAX_ANSWER_LINE).and_then(|n| String::from_utf8(bytes[..=n].to_vec()).ok()).and_then(|l| socket::parse_answer(&l).ok());

        let out = run(&args(&["get"]), &mut &GET[..], &b.path, WITHIN);
        assert_eq!(out.code, 0);
        assert!(closed_set(&out.stderr), "{}", fuzz::show(&out.stderr, 256));
        match &read {
            Some(Answer::Granted { issued: Issued::GitHub { token }, .. }) if !token.contains(['\n', '\r', '\0']) => {
                counted.fetch_add(1, Ordering::Relaxed);
                let back = broker_wire::git::read_request(&out.stdout).unwrap();
                assert_eq!(back.password.as_deref(), Some(token.as_str()));
            }
            _ => assert_eq!(out.stdout, QUIT, "{}", fuzz::show(&out.stdout, 256)),
        }

        let out = run(&args(&["aws", "--role", "arn:aws:iam::000000000000:role/decoy"]), &mut &b""[..], &b.path, WITHIN);
        assert!(closed_set(&out.stderr), "{}", fuzz::show(&out.stderr, 256));
        match &read {
            Some(Answer::Granted { issued: Issued::Aws { access_key_id, .. }, .. }) => {
                assert_eq!(out.code, 0);
                let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
                assert_eq!(v["AccessKeyId"].as_str(), Some(access_key_id.as_str()));
            }
            _ => assert_eq!((out.code, out.stdout.as_slice()), (1, &b""[..])),
        }
    });
    assert!(grants.load(Ordering::Relaxed) > 0, "no grant was printed");
}
