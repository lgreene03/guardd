//! The broker's wire fed mutated input: the ask `guard-broker` reads from a
//! helper inside a session, the answer the helper reads back, and the git
//! and AWS answers the helper prints from it.

#[path = "../../model/src/fuzz.rs"]
mod fuzz;

#[global_allocator]
static COUNTING: fuzz::counting::Counting = fuzz::counting::Counting;

use broker_wire::socket::{self, Answer, Ask, Issued, MAX_ANSWER_LINE, MAX_ASK_LINE, Reason};
use broker_wire::{Expiry, MAX_EXPIRY_UNIX_SECS, aws, git};
use fuzz::Target;
use policy::broker::{AwsScope, GitHubScope, Scope, SshScope};

/// The characters the socket refuses in free text, written out here apart
/// from the crate's own list, so that the two are held against each other.
fn forging(c: char) -> bool {
    c.is_control()
        || matches!(u32::from(c), 0xad | 0x61c | 0x115f..=0x1160 | 0x180e | 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x2064 | 0x2066..=0x206f | 0x3164 | 0xfeff | 0xffa0 | 0xfff9..=0xfffb | 0xe0000..=0xe007f)
}

fn clean(s: &str) -> bool {
    !s.chars().any(forging)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn asks() -> Vec<Vec<u8>> {
    let policy = "{\r\n\t\"Version\": \"2012-10-17\",\r\n\t\"Statement\": [{\"Effect\": \"Allow\", \"Action\": \"s3:GetObject\", \"Resource\": \"*\"}]\r\n}";
    let built = [
        Ask::Credential { target: Some("decoy-profile".into()), requested: Scope::Aws(AwsScope { role: "decoy-role".into(), session_policy: None }) },
        Ask::Credential { target: None, requested: Scope::GitHub(GitHubScope { repositories: vec!["acme/widgets".into()], permissions: vec!["contents:read".into()] }) },
        Ask::Credential { target: Some("github.com/acme/widgets.git".into()), requested: Scope::GitHub(GitHubScope { repositories: vec!["acme/widgets".into(), "acme/gadgets".into()], permissions: vec!["contents:read".into(), "contents:write".into()] }) },
        Ask::Credential { target: None, requested: Scope::Aws(AwsScope { role: "decoy-role".into(), session_policy: Some(policy.into()) }) },
        Ask::Credential { target: None, requested: Scope::Ssh(SshScope { principals: vec!["deploy".into()] }) },
    ];
    let mut out: Vec<Vec<u8>> = built.iter().map(|a| socket::ask_line(a).unwrap().into_bytes()).collect();
    for raw in [
        r#"{"op":"credential","target":null,"requested":{"provider":"aws","role":"r","session_policy":null}}"#,
        r#"["credential",null,["aws","decoy-role",null]]"#,
        r#"{"op":"credential","target":null,"requested":{"provider":"github","repositories":[],"permissions":[],"installation_id":1}}"#,
    ] {
        out.push(raw.as_bytes().to_vec());
    }
    let reversed = char::from_u32(0x202e).unwrap();
    out.push(serde_json::json!({"op": "credential", "target": format!("decoy-{reversed}-tail"), "requested": {"provider": "aws", "role": "r", "session_policy": null}}).to_string().into_bytes());
    out
}

fn answers() -> Vec<Vec<u8>> {
    let at = Expiry::new(1_800_000_000).unwrap();
    let built = [
        Answer::Granted { issued: Issued::Aws { access_key_id: "decoy-access-key".into(), secret_access_key: "decoy-secret-key".into(), session_token: "decoy-session-token".into() }, expires_unix: at },
        Answer::Granted { issued: Issued::GitHub { token: "decoy-installation-token".into() }, expires_unix: at },
        Answer::Refused { reason: Reason::NotEligible },
        Answer::Refused { reason: Reason::NothingGranted },
        Answer::Refused { reason: Reason::Unavailable },
    ];
    let mut out: Vec<Vec<u8>> = built.iter().map(|a| socket::answer_line(a).unwrap().into_bytes()).collect();
    out.push(br#"{"answer":"granted","issued":{"provider":"aws","access_key_id":"a","secret_access_key":"b","session_token":"c"},"expires_unix":253402300799}"#.to_vec());
    out
}

/// What `parse_ask` takes, it takes only as the socket's rules allow, and
/// reads back the same once written again.
#[test]
fn an_ask_is_taken_only_whole_and_clean() {
    fuzz::run(Target::new("broker-wire-ask", asks()).cases(4000), |bytes| {
        let line = text(bytes);
        let Ok(ask) = socket::parse_ask(&line) else { return };
        assert!(line.len() <= MAX_ASK_LINE);
        assert!(serde_json::from_str::<serde_json::Value>(line.trim_end()).is_ok(), "taken, so it is JSON");
        let Ask::Credential { target, requested } = &ask;
        assert!(target.as_deref().is_none_or(clean), "target {target:?}");
        match requested {
            Scope::Aws(a) => {
                assert!(clean(&a.role), "role {:?}", a.role);
                let policy_ok = |p: &str| p.chars().all(|c| matches!(c, '\t' | '\n' | '\r') || (u32::from(c) <= 0xff && !c.is_control()));
                assert!(a.session_policy.as_deref().is_none_or(policy_ok), "session policy {:?}", a.session_policy);
            }
            Scope::GitHub(g) => assert!(g.repositories.iter().chain(&g.permissions).all(|s| clean(s)), "{g:?}"),
            Scope::Ssh(_) => panic!("an SSH ask was taken"),
        }
        let again = serde_json::to_string(&ask).unwrap();
        if again.len() < MAX_ASK_LINE {
            assert_eq!(socket::parse_ask(&again), Ok(ask), "written again: {again}");
        }
    });
}

/// What `parse_answer` takes is one of the answers, its expiry within
/// bounds, and reads back the same once written again.
#[test]
fn an_answer_is_taken_only_whole_and_in_bounds() {
    fuzz::run(Target::new("broker-wire-answer", answers()).cases(4000), |bytes| {
        let line = text(bytes);
        let Ok(answer) = socket::parse_answer(&line) else { return };
        assert!(line.len() <= MAX_ANSWER_LINE);
        if let Answer::Granted { expires_unix, .. } = &answer {
            assert!((1..=MAX_EXPIRY_UNIX_SECS).contains(&expires_unix.get()));
        }
        if let Ok(again) = socket::answer_line(&answer) {
            assert_eq!(socket::parse_answer(&again), Ok(answer), "written again: {again}");
        }
    });
}

/// Split fuzz bytes into two strings and a number, for the formatters: no
/// longer than an answer line, since that is all a credential can be.
fn parts(bytes: &[u8]) -> (String, String, u64) {
    let bytes = &bytes[..bytes.len().min(MAX_ANSWER_LINE)];
    let cut = bytes.iter().position(|&b| b == 0xfe).unwrap_or(bytes.len() / 2);
    let (a, rest) = bytes.split_at(cut);
    let rest = rest.get(1..).unwrap_or_default();
    let n = rest.iter().rev().take(8).fold(0u64, |n, &b| n << 8 | u64::from(b));
    (text(a), text(rest), n)
}

/// git's answer, written for any username and password, is refused when
/// either could add a line, and otherwise reads back, through the same
/// reader of git's format, as exactly what was written.
#[test]
fn a_git_answer_reads_back_as_written_or_is_refused() {
    let corpus = vec![b"x-access-token\xfedecoy-installation-token".to_vec(), b"user\xfepass\r".to_vec(), b"a\xfeb\nurl=https://attacker.invalid/".to_vec()];
    fuzz::run(Target::new("broker-wire-git-answer", corpus).cases(3000), |bytes| {
        let (username, password, n) = parts(bytes);
        let expires = Expiry::new(n % MAX_EXPIRY_UNIX_SECS + 1).unwrap();
        let answer = git::Answer::Granted { username: username.clone(), password: password.clone(), expires };
        let Ok(out) = answer.format() else {
            assert!(username.contains(['\n', '\r', '\0']) || password.contains(['\n', '\r', '\0']));
            return;
        };
        let back = git::read_request(&out).expect("git's reader takes the answer");
        assert_eq!((back.username.as_deref(), back.password.as_deref()), (Some(username.as_str()), Some(password.as_str())), "{}", fuzz::show(&out, 512));
    });
}

/// AWS's answer is JSON whatever the credential holds, and reads back as it
/// was given, its expiry an RFC 3339 time.
#[test]
fn an_aws_answer_is_json_that_reads_back() {
    let corpus = vec![b"decoy-access-key\xfedecoy-secret-key".to_vec(), b"\"\\\xfe\x00\x1b[2J".to_vec()];
    fuzz::run(Target::new("broker-wire-aws-answer", corpus).cases(3000), |bytes| {
        let (key, secret, n) = parts(bytes);
        let c = aws::Credential { access_key_id: key.clone(), secret_access_key: secret.clone(), session_token: secret.clone(), expiration: Expiry::new(n % MAX_EXPIRY_UNIX_SECS + 1).unwrap() };
        let v: serde_json::Value = serde_json::from_str(&aws::format_success(&c)).unwrap();
        assert_eq!((v["AccessKeyId"].as_str(), v["SecretAccessKey"].as_str(), v["Version"].as_u64()), (Some(key.as_str()), Some(secret.as_str()), Some(1)));
        let e = v["Expiration"].as_str().unwrap();
        assert!(e.len() >= 20 && e.as_bytes()[4] == b'-' && e.ends_with('Z'), "{e}");
    });
}
