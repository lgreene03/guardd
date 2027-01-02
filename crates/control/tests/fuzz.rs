//! What `guardd` and its peers read fed mutated input: the answer sockets
//! to the SSH agent proxy and the broker, the control protocol, the
//! filter's channel, the broker's store, sealed and plain, the guards file,
//! the tripwire's record and the check of a file only root can have
//! written.

#[path = "../../model/src/fuzz.rs"]
mod fuzz;

#[global_allocator]
static COUNTING: fuzz::counting::Counting = fuzz::counting::Counting;

use std::os::unix::ffi::OsStrExt;

use control::{agent, broker, broker_store, guardfile, network, protocol, tripwire, trust};
use fuzz::Target;
use model::{AgentKind, AgentTag, ProcessKey, ProcessToken, Users};
use policy::broker::{AwsScope, GitHubScope, Refusal, Scope, SshScope};

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn lines<T>(items: &[T], write: impl Fn(&T) -> String) -> Vec<Vec<u8>> {
    items.iter().map(|i| write(i).into_bytes()).collect()
}

/// Valid JSON, as anything a parser here takes must be: by RFC 8259's
/// grammar, which a `Value` is not, since it refuses a number past an
/// `f64`'s range, such as `-1e400`, that the grammar allows and an ignored
/// field may hold.
fn json(line: &str) {
    assert!(serde_json::from_str::<serde::de::IgnoredAny>(line.trim()).is_ok(), "taken, so it is JSON");
}

/// Text a message may carry: no control or forging character.
fn plain(s: &str) -> bool {
    !s.chars().any(|c| c.is_control() || matches!(u32::from(c), 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x2069 | 0xfeff))
}

const TOKEN: [u32; 8] = [501, 501, 20, 501, 20, 812, 100_007, 3];

#[test]
fn the_agent_sockets_ask_is_taken_whole_and_reads_back() {
    let asks = [
        agent::Ask::Name { socket: "/private/var/run/com.apple.launchd.a/Listeners".into() },
        agent::Ask::Peer { token: TOKEN, handle: 0x1a39_faf8_726e_6146 },
        agent::Ask::Refused { token: TOKEN, what: agent::Refusal::Forwarding },
        agent::Ask::Refused { token: TOKEN, what: agent::Refusal::ThisMachine },
    ];
    fuzz::run(Target::new("control-agent-ask", lines(&asks, agent::line)), |bytes| {
        let line = text(bytes);
        let Ok(ask) = agent::parse_ask(&line) else { return };
        assert!(line.len() <= agent::MAX_LINE);
        json(&line);
        let again = agent::line(&ask);
        if again.len() <= agent::MAX_LINE {
            assert_eq!(agent::parse_ask(&again), Ok(ask), "written again: {again}");
        }
    });
}

#[test]
fn the_agent_sockets_answer_is_taken_whole_and_reads_back() {
    let answers = [
        agent::Answer::Named {},
        agent::Answer::Whole {},
        agent::Answer::Bound { session: "812.3".into() },
        agent::Answer::Refused { why: "the process has ended".into() },
        agent::Answer::Recorded {},
        agent::Answer::Error { error: "no".into() },
    ];
    fuzz::run(Target::new("control-agent-answer", lines(&answers, agent::line)), |bytes| {
        let line = text(bytes);
        let Ok(answer) = agent::parse_answer(&line) else { return };
        assert!(line.len() <= agent::MAX_LINE);
        json(&line);
        let again = agent::line(&answer);
        if again.len() <= agent::MAX_LINE {
            assert_eq!(agent::parse_answer(&again), Ok(answer), "written again: {again}");
        }
    });
}

fn tag(session: &str) -> AgentTag {
    AgentTag {
        session: session.into(),
        kind: AgentKind::ClaudeCode,
        root_token: ProcessToken { key: ProcessKey { pid: 800, generation: 1 }, users: Users { auid: 501, euid: 501, egid: 20, ruid: 501, rgid: 20, asid: 7 } },
        outer: None,
    }
}

#[test]
fn the_broker_sockets_ask_is_taken_whole_and_reads_back() {
    let mut asks = vec![broker::Ask::Identity { token: TOKEN }];
    asks.extend(Refusal::ALL.map(|reason| broker::Ask::Refused { token: TOKEN, reason }));
    fuzz::run(Target::new("control-broker-ask", lines(&asks, |a| broker::line(a).unwrap())), |bytes| {
        let line = text(bytes);
        let Ok(ask) = broker::parse_ask(&line) else { return };
        assert!(line.len() <= broker::MAX_LINE);
        json(&line);
        if let Ok(again) = broker::line(&ask) {
            assert_eq!(broker::parse_ask(&again), Ok(ask), "written again: {again}");
        }
    });
}

#[test]
fn the_broker_sockets_answer_is_taken_whole_and_reads_back() {
    let identity = |session, signing_id: Option<&str>| broker::Answer::Identity {
        session,
        signing_id: signing_id.map(str::to_owned),
        team_id: Some("VEKTX9H2N7".into()),
        platform: false,
        cdhash: [7; 20],
        valid_signature: true,
        debugged: false,
        debuggable: false,
    };
    let answers = [
        identity(broker::Membership::In(tag("812.3")), Some("com.apple.ssh")),
        identity(broker::Membership::Outside, None),
        identity(broker::Membership::Unknown, None),
        broker::Answer::Refused { why: broker::IdentityRefusal::Gone },
        broker::Answer::NotAllowed { why: broker::AskerRefusal::InSession },
        broker::Answer::Recorded {},
        broker::Answer::NotRemembered {},
    ];
    fuzz::run(Target::new("control-broker-answer", lines(&answers, |a| broker::line(a).unwrap())), |bytes| {
        let line = text(bytes);
        let Ok(answer) = broker::parse_answer(&line) else { return };
        assert!(line.len() <= broker::MAX_LINE);
        json(&line);
        if let Ok(again) = broker::line(&answer) {
            assert_eq!(broker::parse_answer(&again), Ok(answer), "written again: {again}");
        }
    });
}

/// A request is taken only as the protocol's rules allow, and reads back.
#[test]
fn a_control_request_is_taken_only_in_its_forms_and_reads_back() {
    use protocol::{MAX_CALL, MAX_SESSION, Op, Request};
    let mut requests = vec![
        Request::new(Op::Status),
        Request { limit: Some(50), after: Some(7), ..Request::new(Op::Blocks) },
        Request::for_call(Op::Begin, "toolu_01ABCdef"),
        Request::for_call(Op::Why, "toolu_01ABCdef"),
        Request::resume("812.3"),
    ];
    requests.extend([Op::Why, Op::Watch, Op::Exposure, Op::Tripwire, Op::Noticed, Op::Phrase].map(Request::new));
    fuzz::run(Target::new("control-request", lines(&requests, protocol::request_line)), |bytes| {
        let line = text(bytes);
        let Ok(r) = Request::parse(&line) else { return };
        json(&line);
        assert_eq!(r.v, protocol::VERSION);
        let graphic = |s: &str, max: usize| !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_graphic());
        match &r.call {
            Some(c) => assert!(matches!(r.op, Op::Begin | Op::Why) && graphic(c, MAX_CALL), "{r:?}"),
            None => assert_ne!(r.op, Op::Begin),
        }
        match &r.session {
            Some(s) => assert!(r.op == Op::Resume && graphic(s, MAX_SESSION), "{r:?}"),
            None => assert_ne!(r.op, Op::Resume),
        }
        if r.op == Op::Phrase {
            assert!(r.call.is_none() && r.session.is_none() && r.limit.is_none() && r.after.is_none(), "{r:?}");
        }
        assert_eq!(Request::parse(&protocol::request_line(&r)), Ok(r));
    });
}

fn sample_alert() -> control::alert::Alert {
    use control::alert::{Alert, AlertState, Evidence};
    Alert {
        id: 1_795_037_600_000_000,
        ts: "2026-11-18T21:33:20.000000Z".into(),
        run: "20261118T210000Z".into(),
        session: "950.1".into(),
        kind: AgentKind::ClaudeCode,
        outer: Some(AgentKind::InstallScript),
        uid: 501,
        detector: "discovery_burst".into(),
        rule: "R-040".into(),
        state: AlertState::Hold,
        techniques: vec!["T1033".into(), "T1087.001".into()],
        reason: "In about a minute this session started 6 different kinds of program.".into(),
        count: 6,
        threshold: 6,
        evidence: vec![
            Evidence { seq: 21, ts: "2026-11-18T21:33:11.000000Z".into(), event: model::EventKind::AuthExec, what: "/usr/bin/whoami".into() },
            Evidence { seq: 22, ts: "2026-11-18T21:33:20.000000Z".into(), event: model::EventKind::AuthExec, what: "/bin/ps".into() },
        ],
    }
}

fn sample_hold() -> control::alert::HoldAsk {
    control::alert::HoldAsk { alert_id: 1_795_037_600_000_000, run: "20261118T210000Z".into(), session: "950.1".into(), detector: "discovery_burst".into(), evidence_seqs: vec![21, 22] }
}

/// An analyser request is taken only whole: one alert or one hold request,
/// every field in bounds by a second reckoning kept here, apart from the
/// crate's own; it reads back; and a byte after it never leaves it taken.
#[test]
fn an_analyser_request_is_taken_only_whole_and_reads_back() {
    use protocol::{Op, Request};
    let requests = [
        Request { alert: Some(sample_alert()), ..Request::new(Op::Analyser) },
        Request { hold: Some(sample_hold()), ..Request::new(Op::Analyser) },
    ];
    fuzz::run(Target::new("control-analyser-request", lines(&requests, protocol::request_line)), |bytes| {
        let line = text(bytes);
        let Ok(r) = Request::parse(&line) else { return };
        json(&line);
        let graphic = |s: &str, max: usize| !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_graphic());
        let shows = |s: &str, max: usize| !s.is_empty() && s.len() <= max && s.chars().all(|c| !c.is_control() && !matches!(u32::from(c), 0xad | 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x206f | 0xfeff));
        let time = |s: &str| !s.is_empty() && s.len() <= 40 && s.bytes().all(|b| b.is_ascii_digit() || b"-:.TZ+".contains(&b));
        match (r.op, &r.alert, &r.hold) {
            (Op::Analyser, Some(a), None) => {
                assert!(a.id != 0 && time(&a.ts) && graphic(&a.run, 64) && graphic(&a.session, 256) && a.uid != u32::MAX, "{a:?}");
                assert!(a.rule == "R-040" && control::alert::DETECTORS.contains(&a.detector.as_str()), "{a:?}");
                assert!((1..=6).contains(&a.techniques.len()) && a.techniques.iter().all(|t| t.starts_with('T') && t.len() >= 5 && t.len() <= 9), "{a:?}");
                assert!(shows(&a.reason, 600) && a.count <= 1 << 32 && a.threshold <= 1 << 32, "{a:?}");
                assert!(a.evidence.len() <= 8 && a.evidence.iter().all(|e| time(&e.ts) && shows(&e.what, 160)), "{a:?}");
            }
            (Op::Analyser, None, Some(h)) => {
                assert!(h.alert_id != 0 && graphic(&h.run, 64) && graphic(&h.session, 256), "{h:?}");
                assert!(control::alert::DETECTORS.contains(&h.detector.as_str()), "{h:?}");
                assert!((1..=8).contains(&h.evidence_seqs.len()), "{h:?}");
            }
            (Op::Analyser, _, _) => panic!("analyser with neither or both: {r:?}"),
            (_, None, None) => return,
            _ => panic!("a body on another op: {r:?}"),
        }
        assert_eq!(Request::parse(&protocol::request_line(&r)), Ok(r.clone()));
        for tail in ["x", "}", ",", " x", "\u{0}", "{\"v\":1}", "\"", "\\"] {
            assert!(Request::parse(&format!("{}{tail}", line.trim_end())).is_err(), "a byte after a whole request: {tail:?}");
        }
    });
}

/// What a client reads back from `guardd` is only a reply of the protocol's
/// version, and reads back the same.
#[test]
fn a_control_reply_reads_back() {
    use protocol::{Block, Outcome, Reply};
    let block = Block {
        canary: None,
        seq: 3,
        ts: "2026-11-18T21:32:05.000000Z".into(),
        unix_ms: 1_794_259_925_000,
        event: "open".into(),
        outcome: Outcome::Denied,
        rule: "R-001".into(),
        what: "AWS credentials".into(),
        credential: "aws".into(),
        tier: 1,
        file: "/Users/e2/.aws/credentials".into(),
        alias_of: None,
        device: Some(16_777_232),
        inode: Some(42),
        process: "/bin/cat".into(),
        pid: 812,
        auid: 501,
        euid: 502,
        signing_id: Some("com.apple.cat".into()),
        team_id: None,
        platform: true,
        cdhash: Some("0123456789abcdef0123456789abcdef01234567".into()),
        cs_flags: Some(1),
        session: "800.2".into(),
        kind: AgentKind::ClaudeCode,
        root_actor: false,
        detail: None,
        outer: None,
        tripwire: None,
        analyser: None,
    };
    let replies = [
        Reply::Block(block.clone()),
        Reply::blocks(vec![block], 1),
        Reply::Watching,
        Reply::Heartbeat,
        Reply::Error { error: "cannot tell who is asking".into() },
        Reply::Noticed { slugs: vec!["stripe".into(), "github".into()] },
        Reply::Phrase { phrase: control::phrase::Words::new("amber ladder quiet river".into()) },
    ];
    let corpus: Vec<Vec<u8>> = replies.into_iter().map(|r| protocol::reply_line(r).into_bytes()).collect();
    fuzz::run(Target::new("control-reply", corpus), |bytes| {
        let line = text(bytes);
        let Ok(reply) = protocol::parse_reply(&line) else { return };
        json(&line);
        assert_eq!(protocol::parse_reply(&protocol::reply_line(reply.clone())), Ok(reply));
    });
}

/// A status with the handover's fields reads back whole, one without them
/// reads as one that does not say, and what is half there or wrongly typed is
/// refused or read as the stricter, never as a daemon that says it is fit.
#[test]
fn a_status_with_the_handover_fields_reads_back_and_one_without_says_nothing() {
    use protocol::{Caller, GuardsSource, GuardsView, HandoverStatus, Reply, Status};
    let status = |handover: Option<Box<HandoverStatus>>| Status {
        canaries: None,
        pid: 90,
        version: "0.0.1".into(),
        started_unix: 1,
        run: "r".into(),
        mode: "enforce".into(),
        roots: Vec::new(),
        consumers: Vec::new(),
        protected_known: Some(0),
        guards: GuardsView { file: None, source: GuardsSource::Loaded, note: String::new(), pause_until_unix: None, exceptions: Vec::new(), unattributed: None, hosts: Vec::new() },
        blocks_seen: 0,
        blocks_since_start: 0,
        caller: Caller { uid: 501, session: None, kind: None },
        self_protection: true,
        self_protection_note: String::new(),
        listing: None,
        linux: None,
        network: None,
        identity_keys: None,
        other_process: None,
        session_root: None,
        session_tools: None,
        disguise: None,
        records: None,
        path_lookalike: None,
        analyser: None,
        handover,
        decision_log: None,
        hooks: None,
    };
    let h = |seeded, role: &str, takes_order| Some(Box::new(HandoverStatus { seeded, role: role.into(), takes_order }));
    let statuses = [None, h(true, protocol::ROLE_PRIMARY, None), h(true, protocol::ROLE_SHADOW, Some(true)), h(false, protocol::ROLE_SHADOW, Some(false)), h(true, protocol::ROLE_RETIRED, None)];
    let corpus: Vec<Vec<u8>> = statuses.iter().cloned().map(|s| protocol::reply_line(Reply::Status(status(s))).into_bytes()).collect();
    // A daemon that says nothing of a handover writes nothing, so the field is absent and reads as none.
    assert!(!String::from_utf8_lossy(&corpus[0]).contains("handover"));
    for (line, want) in corpus.iter().zip(statuses) {
        let Ok(Reply::Status(st)) = protocol::parse_reply(&text(line)) else { panic!("a status reads back") };
        assert_eq!(st.handover, want);
    }
    // Half there: every field of it has a default, which is the stricter reading.
    let half = String::from_utf8_lossy(&corpus[2]).replace("\"seeded\":true,", "").replace("\"role\":\"shadow\",", "");
    let Ok(Reply::Status(st)) = protocol::parse_reply(&half) else { panic!("a status with a half handover reads: {half}") };
    assert_eq!(st.handover.as_deref(), Some(&HandoverStatus { seeded: false, role: String::new(), takes_order: Some(true) }), "not seeded, no role");
    // The decision log's counts are always written, as null where they are not
    // known, and a daemon from before them gives none.
    let counted = protocol::reply_line(Reply::Status(Status { decision_log: Some(Box::new(protocol::DecisionLogStatus { dropped: Some(3), ..Default::default() })), ..status(None) }));
    let older = String::from_utf8_lossy(&corpus[0]).replace(",\"decision_log\":null", "");
    assert!(!older.contains("decision_log") && String::from_utf8_lossy(&corpus[0]).contains("\"decision_log\":null"));
    for (line, want) in [(older.clone(), None), (counted.clone(), Some(Some(3)))] {
        let Ok(Reply::Status(st)) = protocol::parse_reply(&line) else { panic!("a status reads: {line}") };
        assert_eq!(st.decision_log.map(|l| l.dropped), want);
    }
    let corpus: Vec<Vec<u8>> = corpus.into_iter().chain([older.into_bytes(), counted.into_bytes()]).collect();
    fuzz::run(Target::new("control-status-handover", corpus), |bytes| {
        let line = text(bytes);
        let Ok(reply) = protocol::parse_reply(&line) else { return };
        json(&line);
        assert_eq!(protocol::parse_reply(&protocol::reply_line(reply.clone())), Ok(reply));
    });
}

#[test]
fn the_filters_ask_and_reply_read_back() {
    let destination = network::Destination { hostname: Some("example.com".into()), address: "93.184.216.34".into(), port: Some(443) };
    let asks = [network::Ask::new([1; 8], Some([2; 8]), destination), network::Ask::tokens_only([1; 8], None)];
    let mut corpus = lines(&asks, network::ask_line);
    corpus.extend([network::Verdict::Allow, network::Verdict::Drop].map(|v| network::reply_line(&network::Reply::new(v)).into_bytes()));
    fuzz::run(Target::new("control-network", corpus), |bytes| {
        let line = text(bytes);
        if let Ok(a) = network::Ask::parse(&line) {
            json(&line);
            assert_eq!(a.v, network::VERSION);
            assert_eq!(network::Ask::parse(&network::ask_line(&a)), Ok(a));
        }
        if let Ok(r) = network::Reply::parse(&line) {
            assert_eq!(network::Reply::parse(&network::reply_line(&r)), Ok(r));
        }
    });
}

fn decoy_store() -> broker_store::Store {
    let mut s = broker_store::Store::default();
    s.add("aws-prod", "DECOY-SECRET with \"quotes\", a \\ and \u{e9}", 501, Scope::Aws(AwsScope { role: "decoy-role".into(), session_policy: None })).unwrap();
    s.add("gh", "DECOY-SECRET-TWO", 501, Scope::GitHub(GitHubScope { repositories: vec!["acme/widgets".into()], permissions: vec!["contents:read".into()] })).unwrap();
    let owner = broker_store::Owner { uid: 502, guid: Some("0A1B2C3D-4E5F-4061-8728-394A5B6C7D8E".into()) };
    s.add("ssh", "DECOY-SECRET-THREE", owner, Scope::Ssh(SshScope { principals: vec!["deploy".into()] })).unwrap();
    s
}

/// The secrets a store's text holds, where none is also a label.
fn secrets(text: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else { return Vec::new() };
    let credentials = v.get("credentials").and_then(|c| c.as_array()).cloned().unwrap_or_default();
    let field = |c: &serde_json::Value, f: &str| c.get(f).and_then(|s| s.as_str()).map(str::to_owned);
    let labels: Vec<String> = credentials.iter().filter_map(|c| field(c, "label")).collect();
    credentials.iter().filter_map(|c| field(c, "secret")).filter(|s| s.len() >= 8 && !labels.iter().any(|l| l.contains(s.as_str()))).collect()
}

/// The store's text is taken only as the store's checks allow, reads back,
/// and no refusal of it carries a secret or a character that forges text.
#[test]
fn the_broker_stores_text_is_taken_only_when_valid() {
    let corpus = vec![
        decoy_store().to_json().into_bytes(),
        br#"{"version":1,"credentials":[{"label":"old","secret":"x"},{"label":"owner-only","secret":"y","owner_uid":501}]}"#.to_vec(),
        br#"{"version":1,"credentials":[]}"#.to_vec(),
    ];
    fuzz::run(Target::new("control-broker-store-json", corpus), |bytes| {
        let line = text(bytes);
        match broker_store::parse(&line) {
            Ok(s) => {
                assert!([broker_store::VERSION, broker_store::VERSION_WITHOUT_GUID].contains(&s.version));
                assert!(s.credentials.len() <= broker_store::MAX_CREDENTIALS);
                for c in &s.credentials {
                    assert!(!c.label.is_empty() && c.label.len() <= broker_store::MAX_LABEL_BYTES && plain(&c.label), "{c:?}");
                    assert!(!c.secret.is_empty() && c.secret.len() <= broker_store::MAX_SECRET_BYTES);
                    assert_ne!(c.owner_uid, Some(0));
                    assert!(c.owner_guid.is_none() || (s.version == broker_store::VERSION && c.owner_uid.is_some()), "{c:?}");
                }
                assert_eq!(broker_store::parse(&s.to_json()), Ok(s));
            }
            Err(e) => {
                assert!(plain(&e), "{e:?}");
                for secret in secrets(&line) {
                    assert!(!e.contains(&secret), "the refusal {e:?} carries a secret");
                }
            }
        }
    });
}

const KEY: [u8; 32] = *b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// A sealed store opens only exactly as it was sealed: any change to any
/// byte, any cut or anything added is refused, in words that carry neither
/// a secret nor the key.
#[test]
fn a_sealed_store_opens_only_unchanged() {
    let key = broker_store::StoreKey::from_bytes(&KEY).unwrap();
    let sealed = vec![
        broker_store::seal(&decoy_store().to_json(), &key).unwrap(),
        broker_store::seal(&broker_store::Store::default().to_json(), &key).unwrap(),
        broker_store::seal("", &key).unwrap(),
    ];
    let originals = sealed.clone();
    fuzz::run(Target::new("control-broker-store-sealed", sealed).cases(3000), move |bytes| {
        let key = broker_store::StoreKey::from_bytes(&KEY).unwrap();
        match broker_store::open(bytes, &key) {
            Ok(_) => assert!(originals.iter().any(|o| o == bytes), "opened, so unchanged"),
            Err(e) => assert!(!e.contains("DECOY-SECRET") && !e.contains("AAAA") && plain(&e), "{e:?}"),
        }
        if let Ok(s) = broker_store::open_store(bytes, Some(&key)) {
            assert_eq!(broker_store::parse(&s.to_json()), Ok(s));
        }
        assert_eq!(broker_store::StoreKey::from_bytes(bytes).is_ok(), bytes.len() == broker_store::KEY_BYTES);
    });
}

/// The guards file is taken only with its rules met, reads back, and every
/// grantee it holds can be described.
#[test]
fn the_guards_file_is_taken_only_when_valid() {
    let one = "0123456789abcdef0123456789abcdef01234567";
    let corpus = vec![
        format!(
            r#"{{"version": 1, "pause_until_unix": 2000000000, "exceptions": [
                {{"device": 1, "inode": 2, "expires_unix": 2000000000, "platform": "com.apple.cat"}},
                {{"device": 1, "inode": 2, "expires_unix": 2000000000, "team": "VEKTX9H2N7", "id": "gh"}},
                {{"device": 1, "inode": 2, "expires_unix": 2000000000, "cdhash": "{one}"}},
                {{"device": 1, "inode": 2, "expires_unix": 2000000000, "session": "123.4", "path": "/Users/e2/.aws/credentials", "granted_unix": 1999990000, "boot": "A", "uid": 501}}
            ]}}"#
        )
        .into_bytes(),
        br#"{"version": 1, "resumes": [{"session": "4656.9104", "at_ms": 1000000}], "hosts": [{"host": "docs.example.com", "expires_unix": 200, "session": "200.3"}, {"host": "2606:2800:220:1::1", "expires_unix": 200, "kind": "claude_code"}]}"#.to_vec(),
        br#"{"version": 1}"#.to_vec(),
    ];
    fuzz::run(Target::new("control-guards-file", corpus), |bytes| {
        let line = text(bytes);
        let Ok(f) = guardfile::parse(&line) else { return };
        assert_eq!(f.version, guardfile::VERSION);
        assert!(f.exceptions.len() <= guardfile::MAX_EXCEPTIONS && f.hosts.len() <= guardfile::MAX_EXCEPTIONS);
        for e in &f.exceptions {
            assert_ne!(e.expires_unix, 0);
            let _ = e.grantee().expect("taken, so it names one grantee").describe();
        }
        for h in &f.hosts {
            assert!(guardfile::valid_host(&h.host) && h.expires_unix != 0 && h.grantee().is_ok(), "{h:?}");
            let _ = h.describe();
        }
        assert_eq!(guardfile::parse(&f.to_json()), Ok(f));
    });
}

/// The tripwire's record keeps at most its bound, each line on its own,
/// and what it keeps reads back.
#[test]
fn the_tripwires_record_reads_back() {
    let kept = |session: &str, cgroup: Option<&str>| tripwire::Kept {
        session: session.into(),
        kind: AgentKind::ClaudeCode,
        uid: 501,
        count: 5,
        unix_ms: 1_800_000_000_000,
        processes: 3,
        cgroup: cgroup.map(str::to_owned),
        root: (812, 1_700_000_000_000_000),
        boot: Some("A".into()),
        from_canary: true,
        by: None,
    };
    let corpus = vec![tripwire::encode(&[kept("812.3", None), kept("900.1", Some("/sys/fs/cgroup/guard/s1"))])];
    fuzz::run(Target::new("control-tripwire-record", corpus), |bytes| {
        let got = tripwire::parse(bytes);
        assert!(got.len() <= tripwire::MAX_KEPT);
        assert_eq!(tripwire::parse(&tripwire::encode(&got)), got);
    });
}

/// The judgement of a file only root can have written, against a reading
/// of its rule of this test's own; and the reader, given any path, ends.
#[test]
fn only_roots_file_in_roots_folders_is_trusted() {
    let corpus = vec![vec![0, 0, 0, 0, 0xa4, 0x81, 0, 0, 0, 0, 0, 0, 0xed, 0x41, 0, 0], b"/etc/hosts".to_vec(), b"/Library/Application Support/Guard/guards.json".to_vec()];
    fuzz::run(Target::new("control-trust", corpus), |bytes| {
        let word = |c: &[u8]| u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        let owners: Vec<trust::Owner> = bytes.as_chunks::<8>().0.iter().map(|c| trust::Owner { uid: word(&c[..4]) % 4, mode: word(&c[4..]) }).collect();
        if let Some((file, folders)) = owners.split_first() {
            let ok = |o: &trust::Owner| o.uid == 0 && o.mode & 0o022 == 0;
            assert_eq!(trust::trusted(*file, folders).is_ok(), ok(file) && !folders.is_empty() && folders.iter().all(ok), "{file:?} {folders:?}");
        }
        let path = std::path::Path::new(std::ffi::OsStr::from_bytes(&bytes[..bytes.len().min(4096)]));
        let _ = trust::read_trusted(path, 1024);
    });
}

/// The phrase file's text is taken only as whole lines of an account's
/// phrase, never more than the bounds, and what is written reads back whole.
#[test]
fn the_phrase_files_text_is_taken_only_in_whole_lines_and_reads_back() {
    use control::phrase::{self, MAX_ACCOUNTS, MAX_BYTES, WORDS};
    let words = WORDS[..4].join(" ");
    let other = WORDS[10..14].join(" ");
    let corpus = vec![
        format!("501 {words}\n").into_bytes(),
        format!("501 {words}\n502 {other}\n0 {other}\n").into_bytes(),
        format!("501 {words}\ngarbage\n\n501 {other}\n70 {words}\n").into_bytes(),
        format!("{} {words}\n", u32::MAX).into_bytes(),
    ];
    fuzz::run(Target::new("control-phrase-file", corpus), |bytes| {
        let line = text(bytes);
        let parsed = phrase::parse(&line);
        assert!(parsed.accounts.len() <= MAX_ACCOUNTS);
        for (uid, phrase) in &parsed.accounts {
            assert!(phrase::is_account(*uid) && phrase::is_phrase(phrase), "{uid} {phrase}");
        }
        let written = phrase::format(&parsed.accounts);
        assert!(written.len() as u64 <= MAX_BYTES);
        assert_eq!(phrase::parse(&written), phrase::Parsed { accounts: parsed.accounts, dropped: 0 });
    });
}
