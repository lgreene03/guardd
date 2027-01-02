use super::*;
use policy::persist::There as WasThere;
use endpoint_sec::sys::audit_token_t;

fn es_token(val: [u32; 8]) -> endpoint_sec::AuditToken {
    endpoint_sec::AuditToken(audit_token_t { val })
}

/// A decoy's record takes the watchdog's own answer from the ticket of the
/// message the worker is on, and none where the watchdog has given none.
#[test]
fn the_watchdogs_answer_is_read_from_the_ticket_of_the_message_in_hand() {
    let read = |answering| {
        TICKET.with(|t| *t.borrow_mut() = answering);
        let refused = watchdog_answer().map(|a| matches!(a, Answer::Deny));
        TICKET.with(|t| *t.borrow_mut() = Answering::Free);
        refused
    };
    assert_eq!(read(Answering::Free), None);
    for refused in [true, false] {
        let ticket = Arc::new(Ticket::default());
        assert!(ticket.claim());
        assert_eq!(read(Answering::Watchdog(Arc::clone(&ticket))), None, "claimed, not yet answered");
        ticket.answered(refused);
        assert_eq!(read(Answering::Watchdog(Arc::clone(&ticket))), Some(refused));
        assert_eq!(read(Answering::Ticket(ticket)), Some(refused));
    }
}

/// What every charge site gives the tripwire is the decision before a
/// foothold switch let it through: a told switch's would-be refusal counts,
/// as a refusal does, and a let-through counts nothing; the record still
/// has the shaped decision.
#[test]
fn the_tripwire_is_given_the_decision_before_a_told_switch() {
    let tag = AgentTag { kind: model::AgentKind::Content, session: "70.1".into(), root_token: model::ProcessToken::for_test(70, 1), outer: None };
    let deny = policy::Decision { would: Verdict::Deny, rule: Some("R-001"), reason: "a credential file" };
    let told = policy::footholds::Switches { content: policy::footholds::Setting::Told, ..policy::footholds::Switches::default() };
    let (shaped, refused) = judged(&told, deny, Some(&tag));
    assert!(refused, "counted");
    assert_ne!(shaped.would, Verdict::Deny, "and let through, told");
    let (shaped, refused) = judged(&policy::footholds::Switches::default(), deny, Some(&tag));
    assert!(refused && shaped.would == Verdict::Deny);
    let allow = policy::Decision { would: Verdict::Allow, rule: None, reason: "" };
    assert!(!judged(&told, allow, Some(&tag)).1, "a let-through counts nothing");
}

/// The control service's peer token: this process's own, read from its
/// pid, and the task name port given back each time. Without that, the
/// one port name's references would pass Mach's limit of 65,535 well
/// within the loop.
#[test]
fn a_pid_gives_its_process_token_and_the_port_back() {
    let me = std::process::id();
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    let t = pid_token(me as i32).expect("this process's own token");
    assert_eq!((t.key.pid, t.users.euid), (me, euid));
    assert_eq!(service_token(xpc::Peer { pid: me as i32, euid }), Some(t));
    assert_eq!(service_token(xpc::Peer { pid: me as i32, euid: euid + 1 }), None, "another user");
    for _ in 0..70_000 {
        assert_eq!(pid_token(me as i32), Some(t));
    }
}

/// The other slot's daemon is not known to be outside every session by a
/// tracker that has not read the process table, and is by one that has: so
/// a handover that begins before the seed refuses the other side, as a read
/// that may pass later, and one that begins after it does not. The test
/// process stands in for the other slot's daemon, as root and with its
/// own signature, which a host test cannot be.
#[test]
fn a_peer_is_unknown_to_a_tracker_not_yet_seeded_and_outside_to_one_that_is() {
    use handover::peer::{self, Standing};
    let me = std::process::id();
    let real = sockets::pid_token(me as i32).expect("this process's own token");
    let tracker = Mutex::new(Tracker::new(Vec::new()));
    let facts = BrokerFacts { tracker: &tracker, broker_cdhash: None };
    let as_root = |mut f: handover::Facts| {
        f.euid = 0;
        f.ruid = 0;
        f.signed = true;
        f
    };
    let unseeded = shadow::peer_facts(real, me as i32, &facts);
    assert_eq!(unseeded.standing, Standing::Unknown, "a tracker that has read no process table knows no process");
    let expected = handover::Expected { exe: unseeded.exe.clone(), cdhash: Some(unseeded.cdhash.expect("a signed test binary")), own_pid: -1 };
    let refused = peer::check(&as_root(unseeded), &expected);
    assert_eq!(refused, Err(handover::PeerRefusal::UnknownStanding), "refused for want of a seed");
    assert!(refused.is_err_and(handover::PeerRefusal::transient), "which is worth asking again");
    seed::seed(&tracker);
    let seeded = shadow::peer_facts(real, me as i32, &facts);
    assert_eq!(seeded.standing, Standing::Outside, "the seed records what is running, outside every session");
    assert_eq!(peer::check(&as_root(seeded), &expected), Ok(()), "and the other slot's daemon then passes");
}

/// `BrokerFacts` against a real process, this test itself: `recorded`,
/// `session` and `started_with_dyld` read a genuine, empty `Tracker`,
/// never a stand-in; `alive`, `euid`, `ruid` and `code` read this
/// process's own live kernel state, confirmed field for field against
/// `sockets::pid_token`/`sockets::holder` read independently. Also
/// proves, against a real process rather than only a stand-in's, that
/// `expected_cdhash`'s own honest placeholder can never equal a real
/// signature's genuine cdhash, so `not_broker` (already host-tested on
/// its own) would correctly refuse this real process as `guard-broker`
/// regardless of anything else true about it; and that configuring
/// this same real process's own cdhash as the expected value still
/// refuses it, by `not_broker`'s own path check, so a configured
/// expected cdhash alone can never admit the wrong binary.
///
/// Three faults are pinned here, each of which fails this test: `alive`
/// dropping its euid check (`wrong`, a token with this process's own real
/// key but a deliberately wrong given euid); `euid`/`ruid` dropping their
/// key-filter re-check (`stale`, this process's own real pid under a
/// different generation, a pid-reuse stand-in); and `code`'s `read_for` set
/// to the key *asked* about rather than the one the kernel actually read,
/// which `stale` isolates too. A fourth, `ruid` silently returning `euid`'s
/// own value, is NOT pinned here: confirmed just below, this test process's
/// own real ruid and euid are always equal on this host, so no host test
/// can tell the two apart by their live values alone; doing so for real
/// needs a process whose real ruid and euid genuinely differ, which only a
/// setuid-root helper can produce, and an unprivileged test has no safe way
/// to invoke one, so that one is unverified.
#[test]
fn broker_facts_reads_the_kernel_live() {
    use crate::broker_answer::{Facts as _, not_broker};
    use control::broker::AskerRefusal;
    let me = std::process::id();
    let real = sockets::pid_token(me as i32).expect("this process's own token");
    assert_eq!(real.users.ruid, real.users.euid, "confirms why this test cannot tell the two apart by value alone, see this test's own doc comment");
    let tracker = Mutex::new(Tracker::new(Vec::new()));
    let facts = BrokerFacts { tracker: &tracker, broker_cdhash: None };
    assert_eq!(facts.session(real), control::broker::Membership::Unknown, "a fresh tracker knows no process yet");
    assert!(!facts.started_with_dyld(real.key));
    assert!(facts.alive(real), "this process is alive, by its own real token");
    let stale = model::ProcessToken { key: model::ProcessKey { generation: real.key.generation.wrapping_add(1), ..real.key }, ..real };
    assert!(!facts.alive(stale), "another generation at the same pid is not this image");
    // A deliberately wrong token: `euid`/`ruid` must still answer this
    // process's own real values, read live, never the wrong ones given.
    let wrong = model::ProcessToken { users: model::Users { euid: real.users.euid.wrapping_add(1), ruid: real.users.ruid.wrapping_add(1), ..real.users }, ..real };
    assert_eq!(facts.euid(wrong), Some(real.users.euid));
    assert_eq!(facts.ruid(wrong), Some(real.users.ruid));
    // `alive`'s own key check alone is not enough; the same key,
    // asked about with a wrong given euid, must still be refused.
    assert!(!facts.alive(wrong), "the same key, but the given euid does not match the live one");
    // `euid`/`ruid` must refuse a key the live read does not match, never
    // answer for the pid regardless of which generation was actually asked
    // about.
    assert_eq!(facts.euid(stale), None, "a different generation at the same pid is not this image either");
    assert_eq!(facts.ruid(stale), None);
    let h = sockets::holder(me as i32).expect("this process's own holder, read independently");
    let code = facts.code(real).expect("this process's own code");
    assert_eq!(code.path, h.path);
    assert_eq!(code.signing_id, h.signing_id);
    assert_eq!(code.team_id, h.team_id);
    assert_eq!(code.platform, h.platform());
    assert_eq!(code.cdhash, h.cdhash);
    assert_eq!(code.cs_flags, h.cs_flags.unwrap_or(0));
    assert_eq!(code.read_for, real.key);
    // Asked about under a stale generation at the same pid (a pid-reuse
    // stand-in), `code.read_for` must still be the key the kernel actually
    // read, this process's own real key, never the stale key that was asked
    // about: `sockets::holder` takes a bare pid, so a `read_for` that
    // echoed the ask rather than the kernel's own read would defeat the
    // pid-reuse defence this field exists for (`crate::broker_answer`).
    assert_eq!(facts.code(stale).expect("the same real pid, still readable").read_for, real.key, "the key actually read, not the stale one asked about");
    assert_eq!(facts.expected_cdhash(), [0; 20], "no configured value, the honest placeholder");
    let cdhash = code.cdhash.expect("the test binary's own ad hoc signature has a real cdhash");
    assert_ne!(cdhash, [0; 20], "a real signature's cdhash is never all zero");
    assert_ne!(cdhash, facts.expected_cdhash(), "so this real process could never pass as guard-broker's own");
    // Configuring this real process's own cdhash as the expected
    // value still refuses it as `guard-broker`: `not_broker`'s path
    // check dominates, since this test binary's own path is not
    // `crate::broker_answer::BROKER`.
    let configured = BrokerFacts { tracker: &tracker, broker_cdhash: Some(cdhash) };
    assert_eq!(configured.expected_cdhash(), cdhash, "the configured value, read back");
    assert_eq!(
        not_broker(real, &configured),
        Some(AskerRefusal::NotBroker),
        "this process's own cdhash configured as expected still refuses it, by its path"
    );
}

/// Against a real `Tracker`: a key lineage never recorded is unknown, never
/// outside; a seeded process in no session is outside; one a root rule
/// started is in its session.
#[test]
fn broker_facts_tells_outside_in_and_unknown_apart() {
    use crate::broker_answer::Facts as _;
    use control::broker::Membership;
    use lineage::{Matcher, RootRule, Running};
    let roots = vec![RootRule { kind: model::AgentKind::InstallScript, matcher: Matcher::NpmInstallScript }];
    let tracker = Mutex::new(Tracker::new(roots));
    let facts = BrokerFacts { tracker: &tracker, broker_cdhash: None };
    let (plain, npm, never) = (model::ProcessToken::for_test(4001, 1), model::ProcessToken::for_test(4002, 1), model::ProcessToken::for_test(4003, 1));
    let running = |token, event: Option<&str>| Running {
        token,
        ppid: 1,
        exec: true,
        path: "/bin/sh".into(),
        signing_id: None,
        team_id: None,
        npm_lifecycle_event: event.map(str::to_owned),
        build_env: None,
        script: None,
        real_script: None,
        dyld_env: false,
        platform: false,
        account: None,
        file: None,
    };
    lock(&tracker).seed(&[running(plain, None), running(npm, Some("install"))]);
    assert_eq!(facts.session(plain), Membership::Outside);
    assert!(matches!(facts.session(npm), Membership::In(t) if t.kind == model::AgentKind::InstallScript));
    assert_eq!(facts.session(never), Membership::Unknown, "never recorded: unknown, never outside");
    // The SSH agent's answers tell the same three apart, in one read; one
    // whose end is recorded is unknown again, never outside.
    use crate::agent_answer::Facts as _;
    let agent = AgentFacts { tracker: &tracker };
    assert_eq!(agent.standing(plain), Some(None));
    assert!(matches!(agent.standing(npm), Some(Some(t)) if t.kind == model::AgentKind::InstallScript));
    assert_eq!(agent.standing(never), None);
    lock(&tracker).on_exit(npm.key);
    assert_eq!(agent.standing(npm), None);
}

/// The written form of a refusal `guard-broker` reported (R-031), held
/// as `model`'s written-form test holds the release runs' records:
/// built, it is this line byte for byte; read, it writes the same line
/// back; its one argument is the refusal's name. In observe mode it is
/// let through and still a refusal.
#[test]
fn a_broker_refusal_record_keeps_its_written_form() {
    const LINE: &str = r#"{"schema":1,"ts":"2026-12-16T10:00:00.000000Z","run":"run-1","seq":7,"mode":"enforce","event":"auth_uipc_connect","msg_version":0,"actor":{"pid":812,"token":"501:501:20:501:20:812:100007:3","path":"/usr/bin/git","signing_id":"com.apple.git","team_id":null},"target":{"type":"socket","path":"/var/run/guard/cred.sock"},"parent_token":null,"responsible_token":null,"agent":{"kind":"claude_code","session":"800.1","root_token":"501:501:20:501:20:800:100007:1"},"marker":null,"would":"deny","sent":"deny","cache":false,"rule":"R-031","latency_us":0,"case":null,"args":["no_grant"]}"#;
    let helper = model::ProcessToken { key: model::ProcessKey { pid: 812, generation: 3 }, users: model::Users { auid: 501, euid: 501, egid: 20, ruid: 501, rgid: 20, asid: 100_007 } };
    let tag = AgentTag { kind: model::AgentKind::ClaudeCode, session: "800.1".into(), root_token: model::ProcessToken { key: model::ProcessKey { pid: 800, generation: 1 }, ..helper }, outer: None };
    let report = crate::broker_answer::Report {
        info: ProcessInfo { pid: 812, token: helper, path: "/usr/bin/git".into(), signing_id: Some("com.apple.git".into()), team_id: None, code: None },
        tag,
        reason: policy::broker::Refusal::NoGrant,
    };
    let stamp = |mode| Stamp { run: "run-1", mode, seq: 7, ts: "2026-12-16T10:00:00.000000Z".into(), mach_time: None };
    let rec = broker_refusal_record(stamp(Mode::Enforce), report.clone());
    assert_eq!(rec.validate(), Ok(()));
    let line = serde_json::to_string(&rec).unwrap();
    assert_eq!(line, LINE);
    let back: model::Record = serde_json::from_str(LINE).unwrap();
    assert_eq!(serde_json::to_string(&back).unwrap(), LINE);
    assert_eq!(back.args, ["no_grant"]);
    let b = crate::feed::block_of(&back, None, 5).expect("a block");
    assert_eq!(
        (b.event.as_str(), b.what.as_str(), b.credential.as_str(), b.detail.as_deref(), b.outcome),
        ("connect", "Guard's credential broker", "broker", Some("no_grant"), control::protocol::Outcome::Denied)
    );
    let observed = broker_refusal_record(stamp(Mode::Observe), report);
    assert_eq!(observed.validate(), Ok(()));
    assert_eq!((observed.would, observed.sent), (Verdict::Deny, Answer::Allow));
    assert_eq!(crate::feed::block_of(&observed, None, 5).expect("a block").outcome, control::protocol::Outcome::WouldDeny);
}

/// A sign-in told under R-039 is a connect by the session's process,
/// let through whatever the mode and told, never refused: it validates
/// and reads back as written, carries what it is of and what `ssh` was
/// asked to reach as its arguments and the host key as its path, and the
/// feed makes of it a told block with those words; and the line for the
/// daemon's own output says it as the words do. The one line for a
/// flood and a host that could not be recorded are told alike.
#[test]
fn a_sign_in_record_is_a_told_connect_that_is_never_refused() {
    use crate::agent_answer::{Said, SignedIn};
    let proc = model::ProcessToken { key: model::ProcessKey { pid: 812, generation: 3 }, users: model::Users { auid: 501, euid: 501, egid: 20, ruid: 501, rgid: 20, asid: 100_007 } };
    let tag = AgentTag { kind: model::AgentKind::Codex, session: "800.1".into(), root_token: model::ProcessToken { key: model::ProcessKey { pid: 800, generation: 1 }, ..proc }, outer: None };
    let info = ProcessInfo { pid: 812, token: proc, path: "/usr/bin/ssh".into(), signing_id: Some("com.apple.ssh".into()), team_id: None, code: None };
    let fp = policy::hosts::Fingerprint::of_digest(&[7; 32]);
    let tell = |hint: Option<&str>, kept: bool| {
        let seen = policy::hosts::Seen { uid: 501, fingerprint: fp, first_seen: 1, kind: model::AgentKind::Codex };
        policy::hosts::Tell { pid: 812, session: "800.1".into(), kind: Some(model::AgentKind::Codex), fingerprint: Some(fp), hint: hint.map(str::to_owned), record: kept.then_some(seen), known: false, doubt: None }
    };
    let stamp = |mode| Stamp { run: "run-1", mode, seq: 7, ts: "2026-12-16T10:00:00.000000Z".into(), mach_time: None };
    let told = |what| SignedIn { info: info.clone(), tag: tag.clone(), what };
    for mode in [Mode::Enforce, Mode::Observe] {
        let (line, rec) = agent_signin_record(stamp(mode), told(Said::Tell(tell(Some("git@github.com"), true))));
        assert_eq!(rec.validate(), Ok(()));
        assert_eq!((rec.rule.as_deref(), rec.would, rec.sent), (Some("R-039"), Verdict::Log, Answer::Allow), "{mode:?}");
        assert_eq!(rec.args, ["new", "git@github.com"]);
        assert!(rec.tripwire.is_empty() && rec.guard.is_none());
        let back: model::Record = serde_json::from_str(&serde_json::to_string(&rec).unwrap()).unwrap();
        assert_eq!(back, rec);
        assert!(matches!(&rec.target, model::Target::Socket { path, .. } if *path == format!("SHA256:{}", fp.as_str())));
        let b = crate::feed::block_of(&rec, None, 5).expect("a block");
        assert_eq!(
            (b.event.as_str(), b.rule.as_str(), b.what.as_str(), b.detail.as_deref(), b.outcome, b.session.as_str()),
            ("connect", "R-039", "sign-in over SSH", Some("new git@github.com"), control::protocol::Outcome::Told, "800.1")
        );
        assert!(line.starts_with("812 Told: a session signed in to a host for the first time") && line.contains(fp.as_str()) && line.contains("git@github.com"), "{line}");
    }
    let (_, unrecorded) = agent_signin_record(stamp(Mode::Enforce), told(Said::Tell(tell(None, false))));
    assert_eq!(unrecorded.args, ["unrecorded"]);
    assert_eq!(crate::feed::block_of(&unrecorded, None, 5).unwrap().outcome, control::protocol::Outcome::Told);
    let (line, summary) = agent_signin_record(stamp(Mode::Enforce), told(Said::Summary(policy::hosts::Summary { session: "800.1".into(), kind: Some(model::AgentKind::Codex), account: false })));
    assert_eq!(summary.args, ["summary"]);
    assert_eq!((summary.would, summary.sent, summary.rule.as_deref()), (Verdict::Log, Answer::Allow, Some("R-039")));
    assert!(line.contains("more than 8 new hosts within an hour"), "{line}");
    let mut unreadable = tell(None, false);
    unreadable.fingerprint = None;
    let (line, rec) = agent_signin_record(stamp(Mode::Enforce), told(Said::Tell(unreadable)));
    assert!(matches!(&rec.target, model::Target::Socket { path, .. } if path == "a host key that could not be read"));
    assert!(line.contains("could not be read"), "{line}");
}

/// R-039 tells and charges nothing to the tripwire, which counts
/// refusals and told destinations: the function that hands a sign-in
/// on never reaches it.
#[test]
fn telling_a_sign_in_never_reaches_the_tripwire() {
    let source = include_str!("../es.rs");
    let start = source.find("fn agent_signin(ctx: &Ctx").expect("the function");
    let body = &source[start..start + source[start..].find("\n}\n").expect("its end")];
    assert!(body.contains("lock(&ctx.feed).offer(") && body.contains("write(ctx, rec)"), "it tells and writes");
    for charge in ["trip(", "trip_use(", "tripwire", "charge("] {
        assert!(!body.contains(charge), "{charge} in {body}");
    }
    let record_start = source.find("fn agent_signin_record(").expect("the record's function");
    let record_body = &source[record_start..record_start + source[record_start..].find("\n}\n").expect("its end")];
    assert!(!record_body.contains("Verdict::Deny") && !record_body.contains("trip"), "{record_body}");
}

/// `ask_token` reads the same order the real libbsm accessors do
/// (`tokens_convert_in_libbsm_order`, below), for a second, arbitrary
/// set of words: it is the one decode both the Endpoint Security path
/// and the network ask's own now share.
#[test]
fn ask_token_reads_the_same_order_the_real_accessors_do() {
    let words = [10, 20, 30, 40, 50, 4001, 100_000, 2];
    assert_eq!(ask_token(words), model_token(&es_token(words)));
}

/// A session whose program is not root's own is held to the registries
/// alone whatever its path made it out to be, for the four kinds that have
/// a provider's list; every other kind is held as it was; and the program
/// of a root that cannot be read now is not vouched for.
#[test]
fn a_provider_list_is_given_by_the_session_profile_only_to_a_program_of_roots_own() {
    let s = policy::net::Switches::default();
    for kind in [model::AgentKind::Codex, model::AgentKind::GeminiCli, model::AgentKind::CopilotCli, model::AgentKind::OpenCode] {
        let t = net_tag(kind, None);
        assert_eq!(session_profile_with(&t, &s, false), policy::net::own_profile(policy::net::NetKind::OtherAgent, &s), "{kind:?}");
        if kind != model::AgentKind::CopilotCli {
            assert_ne!(session_profile_with(&t, &s, true), session_profile_with(&t, &s, false), "{kind:?}");
        }
        assert_eq!(session_profile(&t, &s), session_profile_with(&t, &s, false), "{kind:?}: a root whose program cannot be read is not vouched for");
    }
    for kind in [model::AgentKind::ClaudeCode, model::AgentKind::InstallScript, model::AgentKind::Aider] {
        let t = net_tag(kind, None);
        assert_eq!(session_profile_with(&t, &s, false), session_profile_with(&t, &s, true), "{kind:?}");
        assert_eq!(session_profile(&t, &s), session_profile_with(&t, &s, true), "{kind:?}");
    }
    let source = include_str!("../es.rs");
    assert!(source.contains("let p = session_profile(&tag, &net.switches);"), "the flow's profile is the one that asks whether the program is vouched for");
}

/// A tag for `kind`, held by `outer`'s if given, for [`session_profile`]
/// and [`verdict_for`]'s own tests: the same shape `policy::net`'s own
/// tests build by hand, standing in for a replayed flow.
fn net_tag(kind: model::AgentKind, outer: Option<model::AgentKind>) -> AgentTag {
    AgentTag {
        kind,
        session: "1.1".into(),
        root_token: model::ProcessToken::for_test(1, 1),
        outer: outer.map(|k| model::Outer { kind: k, session: "2.2".into(), outside: None }),
    }
}

/// `session_profile` reproduces `policy::net::own_profile` for each
/// kind test plan case 2 names, and an undistinguished build script as
/// Cargo's, the stricter default for one not told apart.
#[test]
fn session_profile_matches_each_kinds_own_profile_or_cargos_for_an_undistinguished_build_script() {
    let s = policy::net::Switches::default();
    for (kind, net_kind) in [
        (model::AgentKind::ClaudeCode, policy::net::NetKind::ClaudeCode),
        (model::AgentKind::InstallScript, policy::net::NetKind::InstallScript),
        (model::AgentKind::Content, policy::net::NetKind::Content),
        (model::AgentKind::Exposed, policy::net::NetKind::Exposed),
        (model::AgentKind::Remote, policy::net::NetKind::Remote),
        (model::AgentKind::BuildScript, policy::net::NetKind::CargoBuild),
        (model::AgentKind::Codex, policy::net::NetKind::Codex),
        (model::AgentKind::GeminiCli, policy::net::NetKind::GeminiCli),
        (model::AgentKind::CopilotCli, policy::net::NetKind::CopilotCli),
        (model::AgentKind::OpenCode, policy::net::NetKind::OpenCode),
        (model::AgentKind::CursorAgent, policy::net::NetKind::OtherAgent),
        (model::AgentKind::Aider, policy::net::NetKind::OtherAgent),
        (model::AgentKind::KiroCli, policy::net::NetKind::OtherAgent),
        (model::AgentKind::Cline, policy::net::NetKind::OtherAgent),
        (model::AgentKind::OpenClaw, policy::net::NetKind::OtherAgent),
    ] {
        assert_eq!(session_profile_with(&net_tag(kind, None), &s, true), policy::net::own_profile(net_kind, &s), "{kind:?}");
    }
}

/// Each agent's own provider, named as a flow names it, is untold for
/// its own kind's session and told for every other agent's, and the
/// agents with no list gathered are told every provider.
#[test]
fn a_flow_to_an_agents_own_provider_is_untold_to_its_own_session_alone() {
    use control::network::Destination;
    use policy::net::{Class, Verdict};
    let s = policy::net::Switches::default();
    let agents = [
        (model::AgentKind::ClaudeCode, "api.anthropic.com"),
        (model::AgentKind::Codex, "api.openai.com"),
        (model::AgentKind::GeminiCli, "generativelanguage.googleapis.com"),
        (model::AgentKind::OpenCode, "opencode.ai"),
    ];
    let named = |host: &str| Destination { hostname: Some(host.into()), address: "198.51.100.9".into(), port: Some(443) };
    let none = [model::AgentKind::CopilotCli, model::AgentKind::CursorAgent, model::AgentKind::Aider, model::AgentKind::KiroCli, model::AgentKind::Cline, model::AgentKind::OpenClaw].map(|k| (k, ""));
    for (kind, _) in agents.into_iter().chain(none) {
        let profile = session_profile_with(&net_tag(kind, None), &s, true);
        for (theirs, host) in agents {
            let want = if theirs == kind { (Class::Listed, Verdict::Untold) } else { (Class::Other, Verdict::Told) };
            assert_eq!(net_judged(&profile, Some(&named(host))), Some(want), "{kind:?} to {theirs:?}'s {host}");
        }
        for host in ["github.com", "api.github.com"] {
            assert_eq!(net_judged(&profile, Some(&named(host))), Some((Class::Other, Verdict::Told)), "{kind:?} to {host}, where anyone may put data");
        }
    }
}

/// `session_profile` reads the switches it is given, rather than the
/// shared struct's own default: an install script's profile under
/// `--network off` lets everything through untold, and under
/// `--network-agents refused` an agent's own profile refuses, rather
/// than tells, its other destinations.
#[test]
fn session_profile_reads_the_switches_it_is_given() {
    let off = policy::net::Switches { network: policy::net::Switch::Off, ..policy::net::Switches::default() };
    let npm = session_profile_with(&net_tag(model::AgentKind::InstallScript, None), &off, true);
    assert_eq!(npm, policy::net::Profile::OPEN);
    let refused = policy::net::Switches { agents_refused: true, ..policy::net::Switches::default() };
    let agent = session_profile_with(&net_tag(model::AgentKind::ClaudeCode, None), &refused, true);
    assert_eq!(agent.other, policy::net::Verdict::Refused);
}

/// `verdict_for`, for each session kind test plan case 2 names,
/// matches "What a session may reach" exactly as `policy::net`'s own
/// `judge` already proves it, told and untold alike reaching the
/// network allowed, only a refusal dropped; a destination this cannot
/// even parse is dropped too, closed rather than guessed at.
#[test]
fn verdict_for_allows_told_and_untold_and_drops_only_a_refusal_or_an_unreadable_address() {
    use control::network::{Destination, Verdict as NetVerdict};
    let s = policy::net::Switches::default();
    let agent = session_profile_with(&net_tag(model::AgentKind::ClaudeCode, None), &s, true);
    let npm = session_profile_with(&net_tag(model::AgentKind::InstallScript, None), &s, true);
    let content = session_profile_with(&net_tag(model::AgentKind::Content, None), &s, true);
    let exposed = session_profile_with(&net_tag(model::AgentKind::Exposed, None), &s, true);
    let remote = session_profile_with(&net_tag(model::AgentKind::Remote, None), &s, true);
    let named = |host: &str| Destination { hostname: Some(host.into()), address: "198.51.100.9".into(), port: Some(443) };
    let unnamed = |addr: &str| Destination { hostname: None, address: addr.into(), port: Some(443) };
    let verdict_at = |p: &policy::net::Profile, d: &Destination| verdict_for(p, Some(d));

    // No destination yet: judged as one the programs cannot read, so a
    // script's and a content session's flows are dropped, and an agent's or
    // an exposed session's allowed.
    assert_eq!(verdict_for(&npm, None), NetVerdict::Drop);
    assert_eq!(verdict_for(&content, None), NetVerdict::Drop);
    assert_eq!(verdict_for(&agent, None), NetVerdict::Allow);
    assert_eq!(verdict_for(&exposed, None), NetVerdict::Allow);

    // An agent: its own provider untold, anything else told, neither
    // ever refused under the default switches.
    assert_eq!(verdict_at(&agent, &named("api.anthropic.com")), NetVerdict::Allow);
    assert_eq!(verdict_at(&agent, &named("evil.example.com")), NetVerdict::Allow, "told, not refused");
    // An install script: its own registry untold, anything else
    // refused with no exception.
    assert_eq!(verdict_at(&npm, &named("registry.npmjs.org")), NetVerdict::Allow);
    assert_eq!(verdict_at(&npm, &named("evil.example.com")), NetVerdict::Drop);
    // A content session: refused whatever the destination, named or
    // not.
    assert_eq!(verdict_at(&content, &named("anything.example.com")), NetVerdict::Drop);
    assert_eq!(verdict_at(&content, &unnamed("198.51.100.9")), NetVerdict::Drop);
    // An exposed session: told rather than refused, like an agent's.
    assert_eq!(verdict_at(&exposed, &named("registry.npmjs.org")), NetVerdict::Allow);
    assert_eq!(verdict_at(&exposed, &named("evil.example.com")), NetVerdict::Allow, "told, not refused");
    // A remote login: told by the default switch, the developer's own
    // choice to change.
    assert_eq!(verdict_at(&remote, &named("evil.example.com")), NetVerdict::Allow, "told by the default switch");
    // Closed on doubt, not guessed allowed.
    assert_eq!(verdict_at(&agent, &unnamed("not-an-address")), NetVerdict::Drop);
}

/// A `Tracker` with two real sessions, a `ClaudeCode` root matched by
/// its signing identifier and an `InstallScript` root matched by its
/// npm lifecycle event, for [`ask_profile`]'s own tests: the
/// "hand-seeded Tracker" test plan case 2 asks for, built through the
/// same public `on_exec` a live client drives, not a private shortcut.
fn seeded_tracker() -> (Mutex<Tracker>, model::ProcessToken, model::ProcessToken) {
    use lineage::{Matcher, RootRule};
    let roots = vec![
        RootRule { kind: model::AgentKind::ClaudeCode, matcher: Matcher::SigningId("com.anthropic.claude-code".into()) },
        RootRule { kind: model::AgentKind::InstallScript, matcher: Matcher::NpmInstallScript },
    ];
    let mut tr = Tracker::new(roots);
    let exec = |token, path: &'static str, signing_id: Option<&'static str>, npm_lifecycle_event: Option<&'static str>| Exec {
        token,
        prior_token: None,
        parent_token: None,
        path,
        signing_id,
        team_id: None,
        npm_lifecycle_event,
        build_env: None,
        script: None,
        real_script: None,
        dyld_env: false,
        platform: false,
        file: None,
    };
    let claude = model::ProcessToken::for_test(4001, 1);
    assert_eq!(
        tr.on_exec(&exec(claude, "/usr/local/bin/claude", Some("com.anthropic.claude-code"), None)).map(|t| t.kind),
        Some(model::AgentKind::ClaudeCode),
        "the root exec starts the session"
    );
    let npm = model::ProcessToken::for_test(4002, 1);
    assert_eq!(
        tr.on_exec(&exec(npm, "/bin/sh", None, Some("install"))).map(|t| t.kind),
        Some(model::AgentKind::InstallScript),
        "the root exec starts the session"
    );
    tr.seed(&[]);
    (Mutex::new(tr), claude, npm)
}

/// The late path takes a requester as
/// outside every session only where its own image is recorded outside,
/// or, unrecorded, where its parent is recorded outside, is not launchd,
/// and lineage is sound; an unrecorded child of a session's process is
/// in that session, as the worker places it, however sound lineage is,
/// and anything else is untold. The first check once gave outside.
#[test]
fn the_late_path_takes_a_requester_as_outside_only_where_lineage_shows_it() {
    let (tracker, claude, _) = seeded_tracker();
    let mut tr = lock(&tracker);
    let exec = |token, path| Exec {
        token,
        prior_token: None,
        parent_token: None,
        path,
        signing_id: None,
        team_id: None,
        npm_lifecycle_event: None,
        build_env: None,
        script: None,
        real_script: None,
        dyld_env: false,
        platform: true,
        file: None,
    };
    let shell = model::ProcessToken::for_test(4100, 1);
    tr.on_exec(&exec(shell, "/bin/zsh"));
    let launchd = model::ProcessToken::for_test(1, 1);
    tr.on_exec(&exec(launchd, "/sbin/launchd"));
    let child = model::ProcessToken::for_test(4300, 1);
    let fresh = model::ProcessToken::for_test(4200, 1);
    let unknown = model::ProcessToken::for_test(4201, 1);
    let now = Instant::now();
    assert_eq!(tr.attribute(child, Some(claude)).map(|t| t.kind), Some(model::AgentKind::ClaudeCode), "the worker's answer");
    for sound in [true, false] {
        assert_eq!(session_of(&tr, child, Some(claude), sound, now), Some(true), "a session's unrecorded child, sound {sound}");
        assert_eq!(session_of(&tr, claude, None, sound, now), Some(true), "its own image in a session");
        assert_eq!(session_of(&tr, shell, None, sound, now), Some(false), "its own image recorded outside");
    }
    assert_eq!(session_of(&tr, fresh, Some(shell), true, now), Some(false), "a parent recorded outside, lineage sound");
    assert_eq!(session_of(&tr, fresh, Some(shell), false, now), None, "lineage not sound");
    assert_eq!(session_of(&tr, fresh, Some(launchd), true, now), None, "launchd clears no one");
    assert_eq!(session_of(&tr, fresh, Some(unknown), true, now), None, "a parent not recorded");
    assert_eq!(session_of(&tr, fresh, None, true, now), None, "no parent named");
}

/// As the daemon ends, a read by a program shown to be outside every
/// session is let through, and nothing else is: `turn_away` answers the
/// rest from the fail-closed path.
#[test]
fn as_the_daemon_ends_only_a_read_from_outside_every_session_is_let_through() {
    let (read, writes) = (0x1, [0x3, 0x9, 0x401]);
    let outside = Some(Some(false));
    assert!(read_let_at_end(true, MAIN, read, &|| outside), "the developer's own read");
    assert!(!read_let_at_end(true, MAIN, read, &|| Some(Some(true))), "a session's");
    assert!(!read_let_at_end(true, MAIN, read, &|| Some(None)), "a process not placed");
    assert!(!read_let_at_end(true, MAIN, read, &|| None), "lineage not had at once");
    for fflag in writes {
        assert!(!read_let_at_end(true, MAIN, fflag, &|| outside), "a write, {fflag:#x}");
    }
    assert!(!read_let_at_end(false, MAIN, read, &|| outside), "a full queue");
    assert!(!read_let_at_end(true, SELF_PROTECTION, read, &|| outside), "the self-protection client");
    let turned = body_of(include_str!("../es.rs"), "fn turn_away(ctx: &Ctx,");
    assert!(turned.contains("read_let_at_end(!full, lane, o.fflag(), &|| requester_in_session(ctx, &job.msg, Instant::now(), false))"));
    assert!(turned.find("w.ticket.claim()") < turned.find("read_let_at_end("), "only once its answer is claimed");
}

/// The late path places a requester with the session it is in,
/// for each place `session_of` gives: a session's own image and its
/// unrecorded child by that session, an install script's by its
/// own, one recorded outside as outside, an unrecorded one by its parent
/// outside only where lineage is sound, and anything else as not placed;
/// and `session_of` is that placement as a yes, a no or nothing.
#[test]
fn the_late_path_places_a_requester_with_its_session() {
    use crate::elevate::Asker;
    use model::AgentKind as K;
    let (tracker, claude, npm) = seeded_tracker();
    let mut tr = lock(&tracker);
    let exec = |token, path| Exec {
        token,
        prior_token: None,
        parent_token: None,
        path,
        signing_id: None,
        team_id: None,
        npm_lifecycle_event: None,
        build_env: None,
        script: None,
        real_script: None,
        dyld_env: false,
        platform: true,
        file: None,
    };
    let shell = model::ProcessToken::for_test(4100, 1);
    tr.on_exec(&exec(shell, "/bin/zsh"));
    let launchd = model::ProcessToken::for_test(1, 1);
    tr.on_exec(&exec(launchd, "/sbin/launchd"));
    let (agents_child, scripts_child) = (model::ProcessToken::for_test(4300, 1), model::ProcessToken::for_test(4301, 1));
    let (fresh, unknown) = (model::ProcessToken::for_test(4200, 1), model::ProcessToken::for_test(4201, 1));
    let now = Instant::now();
    // A script inside the agent's session, whose outer one goes with it.
    let within = model::ProcessToken::for_test(4302, 1);
    tr.on_fork(within, claude);
    tr.on_exec(&Exec { npm_lifecycle_event: Some("postinstall"), prior_token: Some(within), ..exec(within, "/bin/sh") });
    let of = |token, kind, outer: Option<K>| match tr.attribute_recent(token, None, now) {
        lineage::Recent::Session(tag) => {
            assert_eq!((tag.kind, tag.outer.as_ref().map(|o| o.kind)), (kind, outer));
            Asker::Session(tag)
        }
        other => panic!("{other:?}"),
    };
    let (claudes, npms) = (of(claude, K::ClaudeCode, None), of(npm, K::InstallScript, None));
    let withins = of(within, K::InstallScript, Some(K::ClaudeCode));
    for sound in [true, false] {
        for (token, parent, want) in [
            (claude, None, claudes.clone()),
            (npm, None, npms.clone()),
            (agents_child, Some(claude), claudes.clone()),
            (scripts_child, Some(npm), npms.clone()),
            (within, None, withins.clone()),
            (fresh, Some(within), withins.clone()),
            (shell, None, Asker::Outside),
            (fresh, Some(launchd), Asker::Unplaced),
            (fresh, Some(unknown), Asker::Unplaced),
            (fresh, None, Asker::Unplaced),
            (fresh, Some(shell), if sound { Asker::Outside } else { Asker::Unplaced }),
        ] {
            let got = asker_of(&tr, token, parent, sound, now);
            assert_eq!(got, want, "{token:?} {parent:?} sound {sound}");
            let said = match want {
                Asker::Session(_) => Some(true),
                Asker::Outside => Some(false),
                Asker::Unplaced => None,
            };
            assert_eq!(session_of(&tr, token, parent, sound, now), said, "{token:?} {parent:?} sound {sound}");
        }
    }
}

/// Lineage is current for a message only once every
/// message taken before it is finished, the worker's own included, and
/// not after one turned away until the worker passes it.
#[test]
fn lineage_is_current_only_once_every_earlier_message_is_finished() {
    let order = MainOrder::default();
    assert_eq!(order.floor(), 0, "nothing finished");
    let (a, b, c) = (order.take(), order.take(), order.take());
    assert!(order.current(a), "the first, nothing before it");
    assert!(!order.current(b) && !order.current(c), "behind the first");
    order.done(a);
    assert_eq!(order.floor(), a + 1, "one finished");
    assert!(order.current(b), "the worker on it");
    assert!(!order.current(c), "one still waits before it");
    // `b` turned away, never finished: `c` is not current while the
    // worker is on it, and those after are once it is finished.
    let d = order.take();
    assert!(!order.current(c) && !order.current(d));
    order.done(c);
    assert_eq!(order.floor(), c + 1, "those finished in order, the one turned away among them");
    assert!(order.current(d));
}

/// Lineage is sound for a message only where it
/// is current, the seed came before the message, and no message has been
/// lost since the start, a loss long before as much as one just before.
#[test]
fn lineage_is_sound_only_with_no_loss_ever_and_the_seed_before() {
    let now = Instant::now();
    let seeded = now.checked_sub(Duration::from_secs(60));
    let none = Losses::new();
    assert!(sound_for(true, Some(now), &none, seeded));
    assert!(!sound_for(false, Some(now), &none, seeded), "not current");
    assert!(!sound_for(true, Some(now), &none, None), "not seeded");
    assert!(!sound_for(true, seeded.and_then(|s| s.checked_sub(Duration::from_secs(1))), &none, seeded), "made before the seed");
    assert!(!sound_for(true, None, &none, seeded), "no time made");
    let near = Losses::new();
    near.note(now);
    assert!(!sound_for(true, Some(now), &near, seeded), "a loss near the message");
    let far = Losses::new();
    far.note(far.base);
    assert!(!sound_for(true, Some(now + Duration::from_secs(3600)), &far, seeded), "a loss long before");
}

/// No parent from the kernel, for the tests that read none.
fn no_parent(_: model::ProcessToken) -> Option<model::ProcessToken> {
    None
}

/// No start time from the kernel, for the tests that read none.
fn no_start(_: model::ProcessToken) -> Option<SystemTime> {
    None
}

/// A worker that has finished a message made long after any ask, so no
/// ask waits for it.
fn caught_up() -> Applied {
    let a = Applied::default();
    a.note(Instant::now() + Duration::from_secs(3600));
    a
}

/// The network path for a tracker seeded already: no hold on the seed,
/// a short catch-up, and no doubt after the seed but where a test asks.
fn net<'a>(tracker: &'a Mutex<Tracker>, applied: &'a Applied, parent_of: &'a dyn Fn(model::ProcessToken) -> Option<model::ProcessToken>) -> Net<'a> {
    static NO_LOSS: std::sync::LazyLock<Losses> = std::sync::LazyLock::new(Losses::new);
    static NO_GUARDS: std::sync::LazyLock<Mutex<GuardState>> = std::sync::LazyLock::new(|| Mutex::new(GuardState::default()));
    Net {
        tracker,
        applied,
        seed_until: Instant::now(),
        catch_up: Duration::from_millis(100),
        after_seed: Duration::ZERO,
        losses: &NO_LOSS,
        parent_of,
        guards: &NO_GUARDS,
        mode: Mode::Enforce,
        switches: policy::net::Switches::default(),
    }
}

/// What the filter is answered alone ([`network_answer`]).
fn network_verdict(net: &Net<'_>, req: xpc::Request<'_>) -> control::network::Verdict {
    network_answer(net, req).0
}

/// `network_verdict` on a seeded tracker, the worker caught up, no
/// parent.
fn verdict_of(tracker: &Mutex<Tracker>, line: &str) -> control::network::Verdict {
    network_verdict(&net(tracker, &caught_up(), &no_parent), xpc::Request::Text(line))
}

/// The control socket places a caller as the
/// network path does, by its own key and then its parent's, but one
/// found nowhere is not yet placed, never outside every session, since
/// a session's child whose fork is still queued looks just so.
#[test]
fn the_control_socket_never_takes_a_caller_found_nowhere_for_one_outside_every_session() {
    let (tracker, claude, _) = seeded_tracker();
    let outside = model::ProcessToken::for_test(4200, 1);
    lock(&tracker).on_exec(&Exec {
        token: outside,
        prior_token: None,
        parent_token: None,
        path: "/usr/local/bin/guard",
        signing_id: None,
        team_id: None,
        npm_lifecycle_event: None,
        build_env: None,
        script: None,
        real_script: None,
        dyld_env: false,
        platform: false,
        file: None,
    });
    let child = model::ProcessToken::for_test(4100, 1);
    let (applied, losses) = (caught_up(), Losses::new());
    let in_claude = |t: model::ProcessToken| (t == child).then_some(claude);
    let place = |parent_of: &dyn Fn(model::ProcessToken) -> Option<model::ProcessToken>, token| {
        let l = Lineage { tracker: &tracker, applied: &applied, after_seed: Duration::ZERO, losses: &losses, parent_of, started: &no_start };
        control_place(&l, token, Instant::now(), socket::CATCH_UP)
    };
    assert_eq!(place(&no_parent, child), socket::Placed::Unplaced, "found nowhere, nor its parent");
    assert!(matches!(place(&in_claude, child), socket::Placed::Session(t) if t.kind == model::AgentKind::ClaudeCode), "its parent's session");
    assert!(matches!(place(&no_parent, claude), socket::Placed::Session(_)), "a session's root");
    assert_eq!(place(&no_parent, outside), socket::Placed::Outside, "recorded in no session");
}

/// A shell a session left to launchd before a restart, which the seed
/// can only record in no session, and anything it starts after, is not
/// yet placed for the control socket, never the developer's; the
/// developer's shell, and the session's own children, are placed as
/// before.
#[test]
fn a_sessions_orphan_found_at_the_seed_is_never_placed_as_the_developer() {
    use lineage::{Matcher, RootRule};
    let token = |uid: u32, pid: u32| model::ProcessToken::from_fields([uid, uid, 20, uid, 20, pid, 100_000, 1]);
    let running = |t: model::ProcessToken, ppid: u32, path: &str, signing_id: Option<&str>| lineage::Running {
        token: t,
        ppid,
        exec: true,
        path: path.into(),
        signing_id: signing_id.map(Into::into),
        team_id: None,
        npm_lifecycle_event: None,
        build_env: None,
        script: None,
        real_script: None,
        dyld_env: false,
        platform: false,
        account: None,
        file: None,
    };
    let mut tr = Tracker::new(vec![RootRule { kind: model::AgentKind::ClaudeCode, matcher: Matcher::SigningId("com.anthropic.claude-code".into()) }]);
    let (shell, agent, child, orphan) = (token(501, 3000), token(501, 4001), token(501, 4060), token(501, 4050));
    // The program a job's wrapper runs, alive
    // at the seed, its parent the orphan rather than launchd.
    let worker = token(501, 4051);
    tr.note_orphans([orphan.key]);
    tr.seed(&[
        running(token(0, 1), 0, "/sbin/launchd", None),
        running(shell, 1, "/bin/zsh", None),
        running(agent, 3000, "/usr/local/bin/claude", Some("com.anthropic.claude-code")),
        running(child, 4001, "/bin/sh", None),
        running(orphan, 1, "/bin/sh", None),
        running(worker, 4050, "/bin/sh", None),
    ]);
    let forked = token(501, 4070);
    tr.on_fork(forked, orphan);
    let worker_fork = token(501, 4052);
    tr.on_fork(worker_fork, worker);
    let tracker = Mutex::new(tr);
    let (applied, losses) = (caught_up(), Losses::new());
    let unrecorded = token(501, 4080);
    let by_orphan = |t: model::ProcessToken| (t == unrecorded).then_some(orphan);
    let place = |parent_of: &dyn Fn(model::ProcessToken) -> Option<model::ProcessToken>, t| {
        let l = Lineage { tracker: &tracker, applied: &applied, after_seed: Duration::ZERO, losses: &losses, parent_of, started: &no_start };
        control_place(&l, t, Instant::now(), socket::CATCH_UP)
    };
    assert_eq!(place(&no_parent, orphan), socket::Placed::Unproven, "the orphan");
    assert_eq!(place(&no_parent, forked), socket::Placed::Unproven, "its fork since");
    assert_eq!(place(&by_orphan, unrecorded), socket::Placed::Unproven, "a child found by the orphan, its parent");
    assert_eq!(place(&no_parent, worker), socket::Placed::Unproven, "its child alive at the seed");
    assert_eq!(place(&no_parent, worker_fork), socket::Placed::Unproven, "that child's fork since");
    assert_eq!(place(&no_parent, shell), socket::Placed::Outside, "the developer's shell");
    assert!(matches!(place(&no_parent, child), socket::Placed::Session(_)), "the session's own child");
    // About to run another program, the exec asked for and not yet noted.
    let sh = |t, prior| lineage::Exec {
        token: t,
        prior_token: Some(prior),
        parent_token: None,
        path: "/usr/local/bin/guard",
        signing_id: None,
        team_id: None,
        npm_lifecycle_event: None,
        build_env: None,
        script: None,
        real_script: None,
        dyld_env: false,
        platform: false,
        file: None,
    };
    let next = |t: model::ProcessToken| model::ProcessToken { key: model::ProcessKey { generation: t.key.generation + 1, ..t.key }, ..t };
    lock(&tracker).on_auth_exec(&sh(next(forked), forked));
    lock(&tracker).on_auth_exec(&sh(next(shell), shell));
    assert_eq!(place(&no_parent, next(forked)), socket::Placed::Unproven, "the orphan's fork, its exec pending");
    assert_eq!(place(&no_parent, next(shell)), socket::Placed::Outside, "the developer's shell, its exec pending");
    // The orphan ends once the caller has been placed by it: what it was
    // is read with the place, never looked for afterwards.
    let asked = std::cell::Cell::new(0);
    let ends = |t: model::ProcessToken| {
        asked.set(asked.get() + 1);
        if asked.get() > 1 {
            lock(&tracker).on_exit(orphan.key);
        }
        by_orphan(t)
    };
    assert_eq!(place(&ends, unrecorded), socket::Placed::Unproven, "a child whose parent, the orphan, ends as it is placed");
    assert_eq!(asked.get(), 1, "the parent is asked for once");
}

/// After a lost message, the developer's new command,
/// never recorded, is placed outside every session by its shell, which
/// is recorded so and started before the losses; launchd, a parent
/// started since the losses began, and an unproven one never clear the
/// doubt.
#[test]
fn after_a_loss_a_shell_recorded_before_it_places_its_new_command() {
    let (tracker, _, _) = seeded_tracker();
    let shell = model::ProcessToken::for_test(4500, 1);
    let launchd = model::ProcessToken::for_test(1, 1);
    // Each recorded in no session, launchd as the seed records it, so
    // only the test of launchd itself keeps its orphans in doubt.
    for (token, path) in [(shell, "/bin/zsh"), (launchd, "/sbin/launchd")] {
        lock(&tracker).on_exec(&Exec {
            token,
            prior_token: None,
            parent_token: None,
            path,
            signing_id: None,
            team_id: None,
            npm_lifecycle_event: None,
            build_env: None,
            script: None,
            real_script: None,
            dyld_env: false,
            platform: false,
            file: None,
        });
    }
    assert_eq!(lock(&tracker).attribute_recent(launchd, None, Instant::now()), lineage::Recent::Outside);
    let command = model::ProcessToken::for_test(4510, 1);
    let applied = caught_up();
    let lost = Losses::new();
    lost.note(Instant::now());
    let long_ago = |_: model::ProcessToken| Some(SystemTime::now() - Duration::from_secs(3600));
    let just_now = |_: model::ProcessToken| Some(SystemTime::now() + Duration::from_secs(1));
    let place = |losses: &Losses, parent: model::ProcessToken, started: &dyn Fn(model::ProcessToken) -> Option<SystemTime>| {
        let parent_of = move |t: model::ProcessToken| (t == command).then_some(parent);
        let l = Lineage { tracker: &tracker, applied: &applied, after_seed: Duration::ZERO, losses, parent_of: &parent_of, started };
        control_place(&l, command, Instant::now(), socket::CATCH_UP)
    };
    assert_eq!(place(&lost, shell, &long_ago), socket::Placed::Outside, "by its shell, recorded before the losses");
    assert_eq!(place(&Losses::new(), shell, &no_start), socket::Placed::Outside, "with no loss, as before");
    assert_eq!(place(&lost, launchd, &long_ago), socket::Placed::Unplaced, "launchd's orphan");
    assert_eq!(place(&lost, shell, &just_now), socket::Placed::Unplaced, "a parent started since the losses began");
    lock(&tracker).note_orphans([shell.key]);
    lock(&tracker).seed(&[]);
    assert!(lock(&tracker).unproven(shell.key));
    assert_eq!(place(&lost, shell, &long_ago), socket::Placed::Unplaced, "an unproven parent");
}

/// The placing `run` gives the control socket
/// and service (`control_locate`) reads the kernel's real parents, keeps
/// a caller found nowhere in doubt for `lineage::DEPARTED_GRACE` after
/// the seed, and waits as long as it is told. This test process, never
/// recorded, is its real parent's session's when that parent is
/// recorded as a session's root; not yet placed, so soon after the seed,
/// when the parent is recorded outside every session; and the wait is
/// the caller's own. Read-only; no Endpoint Security client.
#[test]
fn the_placing_run_gives_the_control_socket_is_wired_to_the_kernel_and_the_grace() {
    use lineage::{Matcher, RootRule};
    let me = pid_token(i32::try_from(std::process::id()).unwrap()).expect("this process's token");
    // SAFETY: getppid has no preconditions.
    let parent = pid_token(unsafe { libc::getppid() }).expect("its parent's token");
    let exec_of = |token, path| Exec {
        token,
        prior_token: None,
        parent_token: None,
        path,
        signing_id: None,
        team_id: None,
        npm_lifecycle_event: None,
        build_env: None,
        script: None,
        real_script: None,
        dyld_env: false,
        platform: false,
        file: None,
    };
    let locate = |path| {
        let mut tr = Tracker::new(vec![RootRule { kind: model::AgentKind::ClaudeCode, matcher: Matcher::FileName("claude".into()) }]);
        tr.seed(&[]);
        tr.on_exec(&exec_of(parent, path));
        control_locate(Arc::new(Mutex::new(tr)), Arc::new(caught_up()), Arc::new(Losses::new()))
    };
    assert!(
        matches!(locate("/usr/local/bin/claude")(me, Instant::now(), socket::CATCH_UP), socket::Placed::Session(t) if t.root_token.key == parent.key),
        "by its real parent"
    );
    assert_eq!(locate("/bin/zsh")(me, Instant::now(), socket::CATCH_UP), socket::Placed::Unplaced, "within the grace after the seed");
    let behind = control_locate(Arc::new(Mutex::new(Tracker::new(Vec::new()))), Arc::new(Applied::default()), Arc::new(Losses::new()));
    let started = Instant::now();
    assert_eq!(behind(me, Instant::now(), socket::CATCH_UP), socket::Placed::Unplaced);
    assert!(started.elapsed() >= socket::CATCH_UP, "waited as told: {:?}", started.elapsed());
    let started = Instant::now();
    assert_eq!(behind(me, Instant::now(), Duration::ZERO), socket::Placed::Unplaced);
    assert!(started.elapsed() < socket::CATCH_UP, "and not when told not to: {:?}", started.elapsed());
}

/// The losses a doubt rests on began at the first of them, since a loss
/// of any age holds a caller in doubt: a later one, noted first or after
/// a quiet grace, leaves that beginning.
#[test]
fn losses_began_at_the_first_of_them() {
    let losses = Losses::new();
    assert_eq!(losses.began(), None);
    let t0 = Instant::now();
    losses.note(t0 + Duration::from_secs(1));
    losses.note(t0);
    assert_eq!(losses.began(), Some(t0), "an earlier loss noted later");
    losses.note(t0 + lineage::DEPARTED_GRACE + Duration::from_secs(5));
    assert_eq!(losses.began(), Some(t0), "none begin again after a quiet grace");
}

/// A parent that started after the first loss clears no doubt, though
/// before a later one: only a parent that started before the first does.
/// A caller lineage never recorded, run from a shell opened after the
/// first loss, is left unplaced.
#[test]
fn a_parent_started_between_two_losses_clears_no_doubt() {
    let (tracker, _, _) = seeded_tracker();
    let shell = model::ProcessToken::for_test(4600, 1);
    lock(&tracker).on_exec(&Exec {
        token: shell,
        prior_token: None,
        parent_token: None,
        path: "/bin/zsh",
        signing_id: None,
        team_id: None,
        npm_lifecycle_event: None,
        build_env: None,
        script: None,
        real_script: None,
        dyld_env: false,
        platform: false,
        file: None,
    });
    let command = model::ProcessToken::for_test(4610, 1);
    let applied = caught_up();
    let first = Instant::now().checked_sub(Duration::from_secs(600)).unwrap();
    let losses = Losses { base: first, ..Losses::new() };
    losses.note(first);
    losses.note(Instant::now().checked_sub(lineage::DEPARTED_GRACE * 4).unwrap());
    let started = |ago: u64| move |_: model::ProcessToken| Some(SystemTime::now() - Duration::from_secs(ago));
    let place = |started: &dyn Fn(model::ProcessToken) -> Option<SystemTime>| {
        let parent_of = move |t: model::ProcessToken| (t == command).then_some(shell);
        let l = Lineage { tracker: &tracker, applied: &applied, after_seed: Duration::ZERO, losses: &losses, parent_of: &parent_of, started };
        control_place(&l, command, Instant::now(), socket::CATCH_UP)
    };
    assert_eq!(place(&started(3600)), socket::Placed::Outside, "started before the first loss");
    assert_eq!(place(&started(300)), socket::Placed::Unplaced, "started between the first loss and a later one");
}

/// A parent clears a caller's doubt only once the worker has caught up:
/// a message still queued may change what the parent's record says,
/// as an account change that makes it a login's root does. The accept
/// thread and the service place with no wait, so with the worker behind
/// the caller is left unplaced, and placed outside by the same parent
/// once it has caught up.
#[test]
fn a_parent_clears_no_doubt_while_the_worker_is_behind() {
    let (tracker, _, _) = seeded_tracker();
    let shell = model::ProcessToken::for_test(4700, 1);
    lock(&tracker).on_exec(&Exec {
        token: shell,
        prior_token: None,
        parent_token: None,
        path: "/bin/zsh",
        signing_id: None,
        team_id: None,
        npm_lifecycle_event: None,
        build_env: None,
        script: None,
        real_script: None,
        dyld_env: false,
        platform: false,
        file: None,
    });
    let command = model::ProcessToken::for_test(4710, 1);
    let first = Instant::now().checked_sub(Duration::from_secs(600)).unwrap();
    let losses = Losses { base: first, ..Losses::new() };
    losses.note(first);
    let parent_of = move |t: model::ProcessToken| (t == command).then_some(shell);
    let started = |_: model::ProcessToken| Some(SystemTime::now() - Duration::from_secs(3600));
    let place = |applied: &Applied| {
        let l = Lineage { tracker: &tracker, applied, after_seed: Duration::ZERO, losses: &losses, parent_of: &parent_of, started: &started };
        control_place(&l, command, Instant::now(), Duration::ZERO)
    };
    assert_eq!(place(&Applied::default()), socket::Placed::Unplaced, "the worker behind");
    assert_eq!(place(&caught_up()), socket::Placed::Outside, "the worker caught up");
}

/// With the worker behind, a caller found nowhere
/// costs the socket its short wait and the service none, both well
/// within `guard`'s own time for each, and one found at once costs
/// neither anything.
#[test]
fn placing_a_caller_never_outlasts_the_clients_own_time() {
    let (tracker, claude, _) = seeded_tracker();
    let (behind, losses) = (Applied::default(), Losses::new());
    let l = Lineage { tracker: &tracker, applied: &behind, after_seed: Duration::ZERO, losses: &losses, parent_of: &no_parent, started: &no_start };
    let unknown = model::ProcessToken::for_test(4300, 1);
    // Bounds loose enough for a loaded host, and still within the
    // half of `guard`'s three seconds it gives each way.
    for (wait, most) in [(socket::CATCH_UP, Duration::from_secs(1)), (Duration::ZERO, Duration::from_millis(250))] {
        let started = Instant::now();
        assert_eq!(control_place(&l, unknown, Instant::now(), wait), socket::Placed::Unplaced);
        assert!(started.elapsed() < most, "{wait:?}: {:?}", started.elapsed());
    }
    let started = Instant::now();
    assert!(matches!(control_place(&l, claude, Instant::now(), socket::CATCH_UP), socket::Placed::Session(_)));
    assert!(started.elapsed() < Duration::from_millis(150), "{:?}", started.elapsed());
}

/// `ask_profile` takes whichever of its two tokens names a session;
/// where both
/// do, and they name different sessions, the stricter of the two
/// profiles, never simply the application's own because it is
/// checked first: an install script's own token must still be judged by the
/// install script's own profile even where the application's token names a
/// looser agent's. Outside any session, where this tracker has recorded
/// neither token at all, the developer's own flow.
#[test]
fn ask_profile_takes_whichever_token_names_a_session_and_the_stricter_where_both_do() {
    let (tracker, claude, npm) = seeded_tracker();
    let s = policy::net::Switches::default();
    let dest = control::network::Destination { hostname: None, address: "198.51.100.9".into(), port: None };
    let unknown = model::ProcessToken::for_test(9999, 1).fields();
    let applied = caught_up();
    // The profile, and the session and process the record names.
    let profile = |ask: &control::network::Ask| match ask_profile(&net(&tracker, &applied, &no_parent), ask, Instant::now()) {
        FlowOwner::Session(p, tag, by) => Some((p, tag.kind, by)),
        _ => None,
    };
    let claude_token = ask_token(claude.fields());
    let npm_token = ask_token(npm.fields());

    let by_app = control::network::Ask::new(claude.fields(), None, dest.clone());
    assert_eq!(profile(&by_app), Some((policy::net::own_profile(policy::net::NetKind::ClaudeCode, &s), model::AgentKind::ClaudeCode, claude_token)));

    let by_process = control::network::Ask::new(unknown, Some(claude.fields()), dest.clone());
    assert_eq!(profile(&by_process), Some((policy::net::own_profile(policy::net::NetKind::ClaudeCode, &s), model::AgentKind::ClaudeCode, claude_token)), "either token names the session");

    // The looser, agent's own token as `app_token`, the stricter
    // install script's own as `process_token`: the stricter of the
    // two, not the one checked first, and the record names the install
    // script's session, whose profile it is.
    let both = control::network::Ask::new(claude.fields(), Some(npm.fields()), dest.clone());
    let claude_profile = policy::net::own_profile(policy::net::NetKind::ClaudeCode, &s);
    let npm_profile = policy::net::own_profile(policy::net::NetKind::InstallScript, &s);
    assert_eq!(profile(&both), Some((claude_profile.stricter(npm_profile), model::AgentKind::InstallScript, npm_token)));
    assert_eq!(profile(&both).map(|o| o.0), Some(npm_profile), "the install script's own profile already dominates every column here");
    // The same two tokens, swapped: the merge does not depend on
    // which one is named `app_token`, nor the session named.
    let swapped = control::network::Ask::new(npm.fields(), Some(claude.fields()), dest.clone());
    assert_eq!(profile(&swapped), profile(&both));

    let outside = control::network::Ask::new(unknown, None, dest);
    assert_eq!(ask_profile(&net(&tracker, &applied, &no_parent), &outside, Instant::now()), FlowOwner::Outside, "a process this tracker never recorded");
}

/// An install script's own ask to a host its registry does not list,
/// as a line, for the gate tests below: dropped when judged as the
/// script's, allowed only when taken for one outside any session.
fn script_ask(token: model::ProcessToken) -> String {
    let dest = control::network::Destination { hostname: Some("evil.example.com".into()), address: "198.51.100.9".into(), port: Some(443) };
    control::network::ask_line(&control::network::Ask::new(token.fields(), None, dest))
}

/// A race: the install script's process executes another program, and the
/// exec is applied to the tracker before the flow its old image made is
/// looked up by the old token. Then the same for an exit. Without the
/// departed images each would be allowed as outside any session; each is
/// judged by the script's own session and dropped.
#[test]
fn a_flow_whose_image_executed_or_ended_before_the_ask_is_judged_by_its_session() {
    let (tracker, _claude, npm) = seeded_tracker();
    let after_exec = model::ProcessToken::for_test(npm.key.pid, npm.key.generation + 1);
    let exec = Exec {
        token: after_exec,
        prior_token: Some(npm),
        parent_token: None,
        path: "/usr/bin/curl",
        signing_id: None,
        team_id: None,
        npm_lifecycle_event: None,
        build_env: None,
        script: None,
        real_script: None,
        dyld_env: false,
        platform: false,
        file: None,
    };
    lock(&tracker).on_exec(&exec);
    assert_eq!(lock(&tracker).attribute(npm, None), None, "the live tree has lost the old image");
    assert_eq!(verdict_of(&tracker, &script_ask(npm)), control::network::Verdict::Drop, "exec");

    lock(&tracker).on_exit(after_exec.key);
    assert_eq!(verdict_of(&tracker, &script_ask(after_exec)), control::network::Verdict::Drop, "exit");
}

/// A process whose fork lineage never recorded is judged by its parent, as
/// the kernel names it, where by its own record alone it would be allowed
/// as outside any session.
#[test]
fn an_unrecorded_process_is_judged_by_its_parents_session() {
    let (tracker, _claude, npm) = seeded_tracker();
    let child = model::ProcessToken::for_test(7001, 1);
    let line = script_ask(child);
    assert_eq!(verdict_of(&tracker, &line), control::network::Verdict::Allow, "with no parent, outside any session");
    let parent_of = |t: model::ProcessToken| (t == child).then_some(npm);
    let applied = caught_up();
    assert_eq!(network_verdict(&net(&tracker, &applied, &parent_of), xpc::Request::Text(&line)), control::network::Verdict::Drop, "judged by its parent's session");
}

/// A child orphaned before its fork is applied: an install script's process
/// forks a child, the child's fork is still queued for the worker, the
/// script's process exits at once, so the kernel gives the child to
/// launchd, and the child connects without executing anything. With no wait
/// for the worker, the child is unknown, its kernel parent is launchd,
/// recorded outside any session, and the flow is allowed. With the
/// catch-up, the worker applies the fork and the exit, and the child is
/// found in the script's session.
#[test]
fn an_orphan_whose_fork_was_still_queued_is_judged_by_its_session() {
    let (tracker, _claude, npm) = seeded_tracker();
    let launchd = model::ProcessToken::for_test(1, 1);
    lock(&tracker).on_fork(launchd, model::ProcessToken::for_test(0, 1));
    let child = model::ProcessToken::for_test(7100, 1);
    let parent_of = |t: model::ProcessToken| (t == child).then_some(launchd);
    let line = script_ask(child);

    let no_wait = caught_up();
    assert_eq!(
        network_verdict(&net(&tracker, &no_wait, &parent_of), xpc::Request::Text(&line)),
        control::network::Verdict::Allow,
        "the gap: judged by launchd, outside any session"
    );

    let applied = Applied::default();
    let mut slow = net(&tracker, &applied, &parent_of);
    slow.catch_up = CATCH_UP;
    let verdict = thread::scope(|s| {
        s.spawn(|| {
            thread::sleep(Duration::from_millis(100));
            let mut t = lock(&tracker);
            t.on_fork(child, npm);
            t.on_exit(npm.key);
            drop(t);
            applied.note(Instant::now());
        });
        network_verdict(&slow, xpc::Request::Text(&line))
    });
    assert_eq!(verdict, control::network::Verdict::Drop, "the fork applied while waiting: the script's own flow");
}

/// launchd, recorded outside any session, the kernel parent of every
/// orphan, and an orphan `child` whose kernel parent it is.
fn with_launchd(tracker: &Mutex<Tracker>) -> model::ProcessToken {
    let launchd = model::ProcessToken::for_test(1, 1);
    lock(tracker).on_fork(launchd, model::ProcessToken::for_test(0, 1));
    assert_eq!(lock(tracker).attribute_recent(launchd, None, Instant::now()), lineage::Recent::Outside);
    launchd
}

/// A worker that does not catch up within the bound leaves a token
/// found nowhere in doubt, and the flow dropped, not allowed, whatever
/// its kernel parent says: here launchd, outside any session, as for
/// any orphan.
#[test]
fn a_worker_that_does_not_catch_up_leaves_the_flow_dropped() {
    let (tracker, _claude, _npm) = seeded_tracker();
    let launchd = with_launchd(&tracker);
    let child = model::ProcessToken::for_test(7200, 1);
    let parent_of = |t: model::ProcessToken| (t == child).then_some(launchd);
    let applied = Applied::default();
    let started = Instant::now();
    assert_eq!(network_verdict(&net(&tracker, &applied, &parent_of), xpc::Request::Text(&script_ask(child))), control::network::Verdict::Drop);
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(100) && took < Duration::from_secs(2), "{took:?}");
}

/// A session floods more departures than are kept, so the departed images
/// are crowded and a token found nowhere is in doubt at the first lookup;
/// then the orphan trick. The doubt must not be cleared by the orphan's
/// kernel parent, launchd, outside any session: the flow is dropped. Its
/// own fork, once applied, still finds it in the script's session.
#[test]
fn a_doubt_is_never_cleared_by_a_parent_outside_any_session() {
    let (tracker, _claude, npm) = seeded_tracker();
    let launchd = with_launchd(&tracker);
    {
        let mut t = lock(&tracker);
        for pid in 0..=lineage::DEPARTED_MOST as u32 {
            let c = model::ProcessToken::for_test(100_000 + pid, 1);
            t.on_fork(c, npm);
            t.on_exit(c.key);
        }
    }
    let child = model::ProcessToken::for_test(7500, 1);
    assert_eq!(lock(&tracker).attribute_recent(child, None, Instant::now()), lineage::Recent::Doubt, "crowded: in doubt at the first lookup");
    let parent_of = |t: model::ProcessToken| (t == child).then_some(launchd);
    let line = script_ask(child);

    let applied = caught_up();
    assert_eq!(network_verdict(&net(&tracker, &applied, &parent_of), xpc::Request::Text(&line)), control::network::Verdict::Drop, "launchd's outside never clears the doubt");
    let lagging = Applied::default();
    assert_eq!(network_verdict(&net(&tracker, &lagging, &parent_of), xpc::Request::Text(&line)), control::network::Verdict::Drop, "nor a worker that never catches up");

    let applied = Applied::default();
    let mut slow = net(&tracker, &applied, &parent_of);
    slow.catch_up = CATCH_UP;
    let verdict = thread::scope(|s| {
        s.spawn(|| {
            thread::sleep(Duration::from_millis(100));
            lock(&tracker).on_fork(child, npm);
            applied.note(Instant::now());
        });
        network_verdict(&slow, xpc::Request::Text(&line))
    });
    assert_eq!(verdict, control::network::Verdict::Drop, "the fork applied while waiting: the script's own flow");
    let applied = caught_up();
    let own = model::ProcessToken::for_test(7501, 1);
    lock(&tracker).on_fork(own, launchd);
    let own_line = script_ask(own);
    assert_eq!(network_verdict(&net(&tracker, &applied, &parent_of), xpc::Request::Text(&own_line)), control::network::Verdict::Allow, "an image recorded outside any session by its own key is not in doubt");
}

/// The worker is caught up,
/// but a message was lost, the orphan's own fork among them, so the
/// child stays unknown for good. Its flow is dropped, not judged by
/// launchd, however long ago the loss was; with no loss, as before, it
/// is allowed.
#[test]
fn a_token_found_nowhere_after_a_lost_message_is_dropped() {
    let (tracker, claude, _npm) = seeded_tracker();
    let launchd = with_launchd(&tracker);
    let child = model::ProcessToken::for_test(7600, 1);
    let parent_of = |t: model::ProcessToken| (t == child).then_some(launchd);
    let line = script_ask(child);
    let applied = caught_up();
    assert_eq!(network_verdict(&net(&tracker, &applied, &parent_of), xpc::Request::Text(&line)), control::network::Verdict::Allow, "no loss: outside any session");

    let losses = Losses::new();
    losses.note(Instant::now());
    let mut lost = net(&tracker, &applied, &parent_of);
    lost.losses = &losses;
    assert_eq!(network_verdict(&lost, xpc::Request::Text(&line)), control::network::Verdict::Drop, "a lost message: in doubt");
    let two_minutes_ago = Instant::now().checked_sub(Duration::from_secs(120)).unwrap();
    let long_ago = Losses { base: two_minutes_ago, ..Losses::new() };
    long_ago.note(two_minutes_ago);
    let mut old = net(&tracker, &applied, &parent_of);
    old.losses = &long_ago;
    assert_eq!(network_verdict(&old, xpc::Request::Text(&line)), control::network::Verdict::Drop, "a loss two minutes before the ask: still in doubt");
    let parent_in_session = |t: model::ProcessToken| (t == child).then_some(claude);
    lost.parent_of = &parent_in_session;
    assert_eq!(network_verdict(&lost, xpc::Request::Text(&line)), control::network::Verdict::Allow, "a parent in a session is still taken over the doubt: the agent's, told");
}

/// What a loss costs the developer is wider than a lost
/// fork. A developer's process whose exec was lost has a new image the
/// tracker does not know, so its own flow is dropped once any message
/// has been lost, and so is a flow of a helper recorded outside, where
/// the filter's application token names that image; with no loss both are
/// allowed, as are flows of processes recorded since.
#[test]
fn a_lost_exec_of_the_developers_own_process_costs_its_flows_and_its_helpers() {
    let (tracker, _claude, _npm) = seeded_tracker();
    let launchd = with_launchd(&tracker);
    let shell = model::ProcessToken::for_test(7700, 1);
    let app_before = model::ProcessToken::for_test(7701, 1);
    let helper = model::ProcessToken::for_test(7702, 1);
    lock(&tracker).on_fork(shell, launchd);
    lock(&tracker).on_fork(app_before, shell);
    let app_after = model::ProcessToken::for_test(7701, 2);
    lock(&tracker).on_fork(helper, app_after);
    let parent_of = |t: model::ProcessToken| (t == app_after).then_some(shell).or((t == helper).then_some(app_after));
    let applied = caught_up();
    let dest = control::network::Destination { hostname: Some("example.com".into()), address: "198.51.100.9".into(), port: Some(443) };
    let own = control::network::ask_line(&control::network::Ask::new(app_after.fields(), None, dest.clone()));
    let via_app = control::network::ask_line(&control::network::Ask::new(app_after.fields(), Some(helper.fields()), dest.clone()));
    let helper_alone = control::network::ask_line(&control::network::Ask::new(helper.fields(), None, dest));
    let none = net(&tracker, &applied, &parent_of);
    let losses = Losses::new();
    losses.note(Instant::now());
    let mut lost = net(&tracker, &applied, &parent_of);
    lost.losses = &losses;
    for (what, line) in [("the process's own flow", &own), ("a helper's flow, the application token the lost exec", &via_app)] {
        assert_eq!(network_verdict(&none, xpc::Request::Text(line)), control::network::Verdict::Allow, "{what}: no loss");
        assert_eq!(network_verdict(&lost, xpc::Request::Text(line)), control::network::Verdict::Drop, "{what}: a loss");
    }
    assert_eq!(network_verdict(&lost, xpc::Request::Text(&helper_alone)), control::network::Verdict::Allow, "a helper recorded outside, its own token alone, is judged as before");
}

/// `Losses` says whether any message has been lost since the start, a
/// loss at the start as much as one now.
#[test]
fn losses_are_kept_for_good() {
    let l = Losses::new();
    assert!(!l.any(), "none yet");
    l.note(l.base);
    assert!(l.any(), "a loss at the start");
    let m = Losses::new();
    m.note(Instant::now());
    assert!(m.any());
}

/// Just after the seed, a token found nowhere may be an image that executed
/// or ended before the tracker knew of it, which left no departed record,
/// so its flow is dropped; once the grace after the seed has passed, it is
/// taken for one outside any session, as one the seed missed is.
#[test]
fn a_token_found_nowhere_just_after_the_seed_is_dropped() {
    let (tracker, _claude, _npm) = seeded_tracker();
    let applied = caught_up();
    let line = script_ask(model::ProcessToken::for_test(7300, 1));
    let mut just_seeded = net(&tracker, &applied, &no_parent);
    just_seeded.after_seed = lineage::DEPARTED_GRACE;
    assert_eq!(network_verdict(&just_seeded, xpc::Request::Text(&line)), control::network::Verdict::Drop, "within the grace after the seed");
    assert_eq!(verdict_of(&tracker, &line), control::network::Verdict::Allow, "past it");
}

/// A flow with no destination yet is asked about by its tokens alone, and a
/// session refused anything unlisted has it dropped; an agent's, and one
/// outside any session, are allowed.
#[test]
fn a_flow_with_no_destination_is_judged_by_its_tokens() {
    let (tracker, claude, npm) = seeded_tracker();
    let line = |t: model::ProcessToken| control::network::ask_line(&control::network::Ask::tokens_only(t.fields(), None));
    assert_eq!(verdict_of(&tracker, &line(npm)), control::network::Verdict::Drop, "an install script's");
    assert_eq!(verdict_of(&tracker, &line(claude)), control::network::Verdict::Allow, "an agent's, told");
    assert_eq!(verdict_of(&tracker, &line(model::ProcessToken::for_test(7400, 1))), control::network::Verdict::Allow, "outside any session");
}

/// `kernel_parent` against real processes: a child of this test's own
/// names this process as its parent; a token whose pidversion is not
/// the process's current one, as after an exec or for a reused pid,
/// gets no parent; nor does a process that has ended.
#[test]
fn the_kernel_names_a_current_images_parent_and_no_other() {
    let mut child = std::process::Command::new("/bin/sleep").arg("30").spawn().unwrap();
    let pid = child.id() as i32;
    let me = pid_token(std::process::id() as i32).unwrap();
    // The child's own exec of sleep may not have happened yet.
    let mut token = pid_token(pid).unwrap();
    for _ in 0..100 {
        thread::sleep(Duration::from_millis(10));
        let now = pid_token(pid).unwrap();
        if now == token && seed::exec_path(pid).is_some_and(|p| p.ends_with("/sleep")) {
            break;
        }
        token = now;
    }
    assert_eq!(kernel_parent(token), Some(me));
    let stale = model::ProcessToken::for_test(token.key.pid, token.key.generation.wrapping_add(1));
    assert_eq!(kernel_parent(stale), None, "not the current image");
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(kernel_parent(token), None, "ended");
}

/// A start is read only of the image asked about, both before it is read
/// and after, and is what the kernel gave, to the microsecond.
#[test]
fn a_start_is_read_only_of_the_image_asked_about_and_is_what_the_kernel_gave() {
    use std::cell::Cell;
    let key = model::ProcessKey { pid: 4242, generation: 7 };
    let other = model::ProcessKey { pid: 4242, generation: 8 };
    let want = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000) + Duration::from_micros(250_000);
    assert_eq!(started_by(key, || Some(key), || Some((1_700_000_000, 250_000))), Some(want));
    assert_eq!(started_by(key, || Some(key), || Some((0, 0))), Some(SystemTime::UNIX_EPOCH), "a start of the epoch is what was read");
    assert_eq!(started_by(key, || Some(key), || None), None, "the start not read");
    assert_eq!(started_by(key, || None, || panic!("the start was read of a pid that names nothing")), None);
    assert_eq!(started_by(key, || Some(other), || panic!("the start was read of another image")), None, "another image before");
    // The image the pid names is read again after the start: it must still be the one asked about.
    let reads = Cell::new(0);
    let changing = || {
        reads.set(reads.get() + 1);
        Some(if reads.get() == 1 { key } else { other })
    };
    assert_eq!(started_by(key, changing, || Some((1, 1))), None, "another image after");
    assert_eq!(reads.get(), 2);
    let reads = Cell::new(0);
    let steady = || {
        reads.set(reads.get() + 1);
        Some(key)
    };
    assert_eq!(started_by(key, steady, || Some((1, 1))), Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1) + Duration::from_micros(1)));
    assert_eq!(reads.get(), 2, "read before and after, and no more");
}

/// `kernel_started` against real processes: a child's start is a moment
/// between its being spawned and its being read, no earlier than this
/// process's own; a token that is not the process's current image, and a
/// process that has ended, have none.
#[test]
fn the_kernel_gives_the_start_of_a_current_image_and_no_other() {
    let spawned = SystemTime::now();
    let mut child = std::process::Command::new("/bin/sleep").arg("30").spawn().unwrap();
    let pid = child.id() as i32;
    let me = pid_token(std::process::id() as i32).unwrap();
    let mut token = pid_token(pid).unwrap();
    for _ in 0..100 {
        thread::sleep(Duration::from_millis(10));
        let now = pid_token(pid).unwrap();
        if now == token && seed::exec_path(pid).is_some_and(|p| p.ends_with("/sleep")) {
            break;
        }
        token = now;
    }
    let read = SystemTime::now();
    let started = kernel_started(token).expect("a current image's start");
    assert!(started >= spawned - Duration::from_secs(2) && started <= read + Duration::from_secs(2), "{started:?} not between {spawned:?} and {read:?}");
    assert!(kernel_started(me).expect("this process's own start") <= started, "a child starts no earlier than its parent");
    let stale = model::ProcessToken::for_test(token.key.pid, token.key.generation.wrapping_add(1));
    assert_eq!(kernel_started(stale), None, "not the current image");
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(kernel_started(token), None, "ended");
}

/// Before the seed, an already running session is unknown, so an ask is
/// held until the seed is done and then judged; past the hold with no seed,
/// it is dropped, never allowed.
#[test]
fn an_ask_before_the_seed_is_held_for_it_and_dropped_without_it() {
    use lineage::{Matcher, RootRule, Running};
    let roots = vec![RootRule { kind: model::AgentKind::InstallScript, matcher: Matcher::NpmInstallScript }];
    let npm = model::ProcessToken::for_test(4002, 1);
    let line = script_ask(npm);

    let applied = caught_up();
    let tracker = Mutex::new(Tracker::new(roots.clone()));
    assert_eq!(network_verdict(&net(&tracker, &applied, &no_parent), xpc::Request::Text(&line)), control::network::Verdict::Drop, "no seed and no hold left");

    let tracker = Arc::new(Mutex::new(Tracker::new(roots)));
    let seeder = {
        let tracker = Arc::clone(&tracker);
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            let running = Running {
                token: npm,
                ppid: 1,
                exec: true,
                path: "/bin/sh".into(),
                signing_id: None,
                team_id: None,
                npm_lifecycle_event: Some("install".into()),
                build_env: None,
                script: None,
                real_script: None,
                dyld_env: false,
                platform: false,
                account: None,
                file: None,
            };
            lock(&tracker).seed(&[running]);
        })
    };
    let started = Instant::now();
    let mut held = net(&tracker, &applied, &no_parent);
    held.seed_until = started + control::network::HOLD;
    let verdict = network_verdict(&held, xpc::Request::Text(&line));
    let took = started.elapsed();
    seeder.join().unwrap();
    assert_eq!(verdict, control::network::Verdict::Drop, "held for the seed, then judged as the script's");
    assert!(took >= Duration::from_millis(200) && took < Duration::from_secs(2), "answered once seeded, not at the hold's end: {took:?}");
}

/// The departed images outlast the filter's own hold, so every answer
/// it still waits for can find them; and the filter's hold is the one
/// guardd reads, read from the filter's own source, so raising one alone
/// fails here rather than quietly narrowing the grace's margin.
#[test]
fn the_departed_grace_outlasts_the_filters_hold() {
    assert!(lineage::DEPARTED_GRACE > control::network::HOLD);
    let swift = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../filter/Sources/Hold.swift"));
    let budget: f64 = swift
        .lines()
        .find_map(|l| l.strip_prefix("let holdBudget: TimeInterval = "))
        .and_then(|v| v.trim().parse().ok())
        .expect("the filter's holdBudget");
    assert_eq!(budget, control::network::HOLD.as_secs_f64());
}

/// `network_verdict`, end to end:
/// a session's own flow judged by the policy; outside any
/// session, allowed whatever the destination, and nothing written,
/// not even a count, since neither this function nor `ask_profile`
/// holds a handle to the decision log, the feed or any counter at all;
/// an ask this version cannot read still dropped.
#[test]
fn network_verdict_judges_a_sessions_flow_and_allows_outside_one_with_nothing_written() {
    let (tracker, claude, _npm) = seeded_tracker();
    let named = |host: &str| control::network::Destination { hostname: Some(host.into()), address: "198.51.100.9".into(), port: Some(443) };
    let unknown = model::ProcessToken::for_test(9999, 1).fields();

    let applied = caught_up();
    let net = net(&tracker, &applied, &no_parent);
    let verdict = |req| network_verdict(&net, req);

    let ask = control::network::Ask::new(claude.fields(), None, named("evil.example.com"));
    let line = control::network::ask_line(&ask);
    assert_eq!(verdict(xpc::Request::Text(&line)), control::network::Verdict::Allow, "told, not refused, by default");

    let outside = control::network::Ask::new(unknown, None, named("anything.example.com"));
    let line = control::network::ask_line(&outside);
    assert_eq!(verdict(xpc::Request::Text(&line)), control::network::Verdict::Allow, "outside any session");

    assert_eq!(verdict(xpc::Request::Text("not an ask")), control::network::Verdict::Drop);
    assert_eq!(verdict(xpc::Request::TooLong(1 << 20)), control::network::Verdict::Drop);
    assert_eq!(verdict(xpc::Request::Missing), control::network::Verdict::Drop);
}

/// A session's refused or told flow is handed on to
/// be told, naming its session, its process and its destination, and
/// the verdict and guard it was given; a listed destination, a flow
/// outside any session and an ask that cannot be read are told nowhere.
#[test]
fn a_sessions_refused_or_told_flow_is_handed_on_to_be_told_and_no_other() {
    let (tracker, claude, npm) = seeded_tracker();
    let named = |host: &str| control::network::Destination { hostname: Some(host.into()), address: "198.51.100.9".into(), port: Some(443) };
    let applied = caught_up();
    let net = net(&tracker, &applied, &no_parent);
    let answer = |token: model::ProcessToken, host: &str| {
        let line = control::network::ask_line(&control::network::Ask::new(token.fields(), None, named(host)));
        network_answer(&net, xpc::Request::Text(&line))
    };

    let (v, told) = answer(claude, "docs.example.com");
    let t = told.expect("an agent's told destination is told");
    assert_eq!(v, control::network::Verdict::Allow);
    assert_eq!((t.tag.kind, t.actor, t.judged, t.guarded), (model::AgentKind::ClaudeCode, claude, policy::net::Verdict::Told, policy::net::Guarded { verdict: policy::net::Verdict::Told, guard: None }));
    assert_eq!(t.target(), "198.51.100.9:443 (docs.example.com)");

    let (v, told) = answer(npm, "evil.example.com");
    let t = told.expect("a script's refusal is told");
    assert_eq!((v, t.tag.kind, t.guarded.verdict), (control::network::Verdict::Drop, model::AgentKind::InstallScript, policy::net::Verdict::Refused));

    assert_eq!(answer(claude, "api.anthropic.com"), (control::network::Verdict::Allow, None), "its own provider, untold");
    assert_eq!(answer(npm, "registry.npmjs.org"), (control::network::Verdict::Allow, None), "its own registry, untold");
    assert_eq!(answer(model::ProcessToken::for_test(9999, 1), "evil.example.com"), (control::network::Verdict::Allow, None), "outside any session: nothing told");
    assert_eq!(network_answer(&net, xpc::Request::Text("not an ask")), (control::network::Verdict::Drop, None));
}

/// The developer's guards on the network path: a host exception for
/// the agent's session lets its flow through untold, told as such; one
/// naming the install script's session or kind changes nothing, the
/// script's flow dropped, since neither ever covers a script; the pause
/// tells an agent's refusal under the stricter setting rather than
/// making it, never a script's. Observe mode lets a refusal through,
/// recorded as one it would have made.
#[test]
fn the_network_path_lays_the_developers_guards_on_an_agent_never_a_script() {
    let (tracker, claude, npm) = seeded_tracker();
    let applied = caught_up();
    let dest = control::network::Destination { hostname: Some("Docs.Example.com".into()), address: "198.51.100.9".into(), port: Some(443) };
    let tag_of = |t| lock(&tracker).attribute(t, None).expect("in a session");
    let (agent, script) = (tag_of(claude), tag_of(npm));
    let until = SystemTime::now() + Duration::from_secs(3600);
    let guards = Mutex::new(GuardState {
        hosts: vec![
            policy::net::HostException::restore("docs.example.com", policy::net::HostGrantee::Session(agent.session.clone()), until),
            policy::net::HostException::restore("docs.example.com", policy::net::HostGrantee::Session(script.session.clone()), until),
        ],
        pause: Some(policy::grant::Pause::until(until)),
        ..GuardState::default()
    });
    let net = Net { guards: &guards, ..net(&tracker, &applied, &no_parent) };
    let agent_profile = session_profile(&agent, &net.switches);
    let (v, t) = judge_session(&net.rules(), &agent_profile, agent.clone(), claude, Some(&dest), &[]);
    let t = t.expect("told as let through by the exception");
    assert_eq!((v, t.judged, t.guarded.guard), (control::network::Verdict::Allow, policy::net::Verdict::Told, Some(model::Guard::Exception)));
    let script_profile = session_profile(&script, &net.switches);
    let (v, t) = judge_session(&net.rules(), &script_profile, script.clone(), npm, Some(&dest), &[]);
    assert_eq!((v, t.map(|t| t.guarded)), (control::network::Verdict::Drop, Some(policy::net::Guarded { verdict: policy::net::Verdict::Refused, guard: None })), "never a script");
    // The pause, for an agent whose other destinations are refused.
    let strict = policy::net::Profile { other: policy::net::Verdict::Refused, ..agent_profile };
    let other = control::network::Destination { hostname: Some("other.example.com".into()), ..dest.clone() };
    let (v, t) = judge_session(&net.rules(), &strict, agent.clone(), claude, Some(&other), &[]);
    assert_eq!((v, t.map(|t| t.guarded)), (control::network::Verdict::Allow, Some(policy::net::Guarded { verdict: policy::net::Verdict::Told, guard: Some(model::Guard::Pause) })));
    // Observe mode: a script's refusal let through, still told as one.
    let observing = Net { mode: Mode::Observe, ..net };
    let (v, t) = judge_session(&observing.rules(), &script_profile, script, npm, Some(&dest), &[]);
    assert_eq!((v, t.map(|t| t.guarded.verdict)), (control::network::Verdict::Allow, Some(policy::net::Verdict::Refused)));
}


/// The network service's shared state for a test: the tripwire told,
/// tripping at `threshold`, and the telling queue `tell`.
fn net_shared(tell: SyncSender<NetTelling>, threshold: u32) -> NetShared {
    NetShared {
        guards: Arc::new(Mutex::new(GuardState::default())),
        mode: Mode::Enforce,
        run: "t".into(),
        trips: Arc::new(Mutex::new(control::tripwire::Trips::new(policy::tripwire::Limits::new(policy::tripwire::Setting::Told, threshold, policy::tripwire::WINDOW).unwrap(), Box::new(|_, _, _| ()), None, None))),
        held: Arc::new(crate::tripwire::HeldProcs::default()),
        tell,
        counters: Arc::new(crate::net_tell::Counters::default()),
        switches: policy::net::Switches::default(),
        filter_cdhash: None,
        ran: Arc::default(),
    }
}

struct NoFeed;

impl Flows for NoFeed {
    fn until(&mut self, until: Instant, _: bool) -> Option<sockets::flows::Reading> {
        thread::sleep(until.saturating_duration_since(Instant::now()));
        None
    }
}

/// The watch over sessions' sockets, driven on this test's own process as
/// an agent's session: a real socket connected to another machine's
/// address is told once, let through, naming this program; one to a
/// listed host's address is not told, nor is any while a filter answers.
/// Connecting a UDP socket sends nothing.
#[test]
fn a_sessions_connection_is_told_from_its_sockets() {
    let me = sockets::pid_token(std::process::id() as i32).expect("this process");
    let mut tr = Tracker::new(vec![lineage::RootRule { kind: model::AgentKind::ClaudeCode, matcher: lineage::Matcher::SigningId("com.anthropic.claude-code".into()) }]);
    let exec = Exec { token: me, prior_token: None, parent_token: None, path: "/usr/local/bin/claude", signing_id: Some("com.anthropic.claude-code"), team_id: None, npm_lifecycle_event: None, build_env: None, script: None, real_script: None, dyld_env: false, platform: false, file: None };
    assert!(tr.on_exec(&exec).is_some());
    let tracker = Mutex::new(tr);
    let names = crate::connections::Names::default();
    let npm: std::net::IpAddr = "203.0.113.34".parse().unwrap();
    let to = |addr: &str| {
        let s = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        s.connect(addr).map(|()| s)
    };
    // A machine with no network has no route to connect by.
    let (Ok(other), Ok(listed)) = (to("203.0.113.9:4433"), to("203.0.113.34:443")) else {
        eprintln!("skipped: no route to connect by");
        return;
    };
    let run = |answered: bool| {
        let (tx, rx) = std::sync::mpsc::sync_channel(64);
        let shared = net_shared(tx, 8);
        if answered {
            shared.counters.answered(Instant::now());
        }
        let stop = AtomicBool::new(false);
        thread::scope(|s| {
            s.spawn(|| watch_connections(&stop, &tracker, &names, &shared, &|pid, turn, read| sockets::internet_of(pid, crate::connections::MOST_SOCKETS, turn, read), &mut NoFeed));
            for _ in 0..20 {
                thread::sleep(Duration::from_millis(100));
                names.look_up(Instant::now(), &|h| if h == "registry.npmjs.org" { vec![npm] } else { Vec::new() });
            }
            stop.store(true, Ordering::Relaxed);
        });
        // Other tests of this process may hold sockets of their own.
        rx.try_iter().filter(|(t, _): &NetTelling| t.target().starts_with("203.0.113.")).collect::<Vec<_>>()
    };
    let told = run(false);
    assert_eq!(told.iter().map(|(t, _)| t.target()).collect::<Vec<_>>(), ["203.0.113.9:4433"]);
    let (t, rec) = &told[0];
    assert_eq!((t.tag.kind, t.actor.key), (model::AgentKind::ClaudeCode, me.key));
    assert_eq!((rec.would, rec.sent, rec.validate()), (model::Verdict::Log, model::Answer::Allow, Ok(())));
    assert!(!rec.actor.path.is_empty());
    assert!(run(true).is_empty(), "the filter tells its own");
    drop((other, listed));
}

/// The loop itself, given what a process holds: a thousand and more
/// connections to a listed host leave room for the one that is not; a
/// process lineage knows by an older key is told once it has the new one;
/// a channel is told, naming no place; and a reading that was not whole is
/// counted.
#[test]
fn the_watch_tells_past_a_flood_an_exec_and_a_channel() {
    let me = sockets::pid_token(std::process::id() as i32).expect("this process");
    let mut older = me.fields();
    older[7] = older[7].wrapping_sub(1);
    let tracker_of = |token: model::ProcessToken| {
        let mut tr = Tracker::new(vec![lineage::RootRule { kind: model::AgentKind::ClaudeCode, matcher: lineage::Matcher::SigningId("com.anthropic.claude-code".into()) }]);
        let exec = Exec { token, prior_token: None, parent_token: None, path: "/usr/local/bin/claude", signing_id: Some("com.anthropic.claude-code"), team_id: None, npm_lifecycle_event: None, build_env: None, script: None, real_script: None, dyld_env: false, platform: false, file: None };
        assert!(tr.on_exec(&exec).is_some());
        tr
    };
    let npm: std::net::SocketAddr = "203.0.113.34:443".parse().unwrap();
    let socket = |n: u64, foreign: std::net::SocketAddr| (n, sockets::Inet { proto: sockets::Proto::Tcp, local: format!("10.0.0.2:{}", 50_000 + n).parse().unwrap(), foreign, listening: false, dual: false });
    let mut all: Vec<_> = (0..1100).map(|n| socket(n, npm)).collect();
    all.push(socket(1100, "203.0.113.9:4433".parse().unwrap()));
    let run = |before: model::ProcessToken, held: &(dyn Fn(usize) -> sockets::Holding + Sync)| {
        let tracker = Mutex::new(tracker_of(before));
        // Looked up after all this test does, so nothing waits for a name.
        let (names, later) = (crate::connections::Names::default(), Instant::now() + Duration::from_secs(60));
        assert!(!names.settled(later, later));
        names.look_up(later, &|h| if h == "registry.npmjs.org" { vec![npm.ip()] } else { Vec::new() });
        let (tx, rx) = std::sync::mpsc::sync_channel(64);
        let (shared, stop) = (net_shared(tx, 8), AtomicBool::new(false));
        thread::scope(|s| {
            s.spawn(|| watch_connections(&stop, &tracker, &names, &shared, &|_, turn, _| held(turn), &mut NoFeed));
            thread::sleep(Duration::from_millis(700));
            *lock(&tracker) = tracker_of(me);
            thread::sleep(Duration::from_millis(800));
            stop.store(true, Ordering::Relaxed);
        });
        let status = shared.counters.status(Instant::now());
        (rx.try_iter().map(|(t, _): NetTelling| t.target()).collect::<Vec<_>>(), status.cut_short > 0, status.not_recorded)
    };
    // New ones to the listed host at every look, more than may wait.
    let looks = std::sync::atomic::AtomicU64::new(0);
    let flood = |_| {
        let from = 1100 * looks.fetch_add(1, Ordering::Relaxed);
        let sockets = all.iter().map(|(n, s)| if s.foreign == npm { (10_000 + from + n, *s) } else { (*n, *s) }).collect();
        sockets::Holding { sockets, channel: false, whole: true }
    };
    assert_eq!(run(me, &flood), (vec!["203.0.113.9:4433".to_owned()], false, 0));
    // Held past one reading, so found at the third alone.
    let third = |turn| sockets::Holding { sockets: if turn == 2 { vec![socket(1, "203.0.113.9:4433".parse().unwrap())] } else { Vec::new() }, channel: false, whole: false };
    let status = run(me, &third);
    assert_eq!(status, (vec!["203.0.113.9:4433".to_owned()], true, 0));
    let one = |_| sockets::Holding { sockets: vec![socket(1, "203.0.113.9:4433".parse().unwrap())], channel: false, whole: false };
    assert_eq!(run(model::ProcessToken::from_fields(older), &one), (vec!["203.0.113.9:4433".to_owned()], true, 0));
    let channel = |_| sockets::Holding { sockets: Vec::new(), channel: true, whole: true };
    assert_eq!(run(me, &channel), (vec!["a destination Guard could not read".to_owned()], false, 0));
    // One that was stopped leaves what the next one says as it is.
    for (stopped, after) in [(true, true), (false, false)] {
        let counters = Arc::new(crate::net_tell::Counters::default());
        counters.watched.store(true, Ordering::Relaxed);
        drop(WatchedNow(Arc::clone(&counters), Arc::new(AtomicBool::new(stopped))));
        assert_eq!(counters.watched.load(Ordering::Relaxed), after);
    }
}

struct Given(std::collections::VecDeque<Vec<sockets::flows::Flow>>, u64, Arc<AtomicBool>);

impl Flows for Given {
    fn until(&mut self, _: Instant, open: bool) -> Option<sockets::flows::Reading> {
        thread::sleep(Duration::from_millis(20));
        self.2.fetch_or(open, Ordering::Relaxed);
        Some(sockets::flows::Reading { flows: self.0.pop_front().unwrap_or_default(), lost: std::mem::take(&mut self.1), unread: 0 })
    }
}

/// The loop, given the kernel's flows too: a connection no look found is
/// told once its process has ended, by the program it ran; one a look
/// found is told once; one through macOS's frameworks is told where it
/// leads, in the place of its channel; one to a listed host, one a program
/// outside every session made and one never connected that sent nothing
/// are not; and one of a process nothing is known of is counted.
#[test]
fn a_connection_too_short_to_be_looked_at_is_told_from_the_kernels_feed() {
    let me = sockets::pid_token(std::process::id() as i32).expect("this process");
    let token = |pid, generation| {
        let mut f = me.fields();
        (f[5], f[7]) = (pid, generation);
        model::ProcessToken::from_fields(f)
    };
    let (ended, outside, unnamed) = (token(4_000_001, 5), token(4_000_002, 5), token(4_000_003, 5));
    let mut tr = Tracker::new(vec![lineage::RootRule { kind: model::AgentKind::ClaudeCode, matcher: lineage::Matcher::SigningId("com.anthropic.claude-code".into()) }]);
    let exec = Exec { token: me, prior_token: None, parent_token: None, path: "/usr/local/bin/claude", signing_id: Some("com.anthropic.claude-code"), team_id: None, npm_lifecycle_event: None, build_env: None, script: None, real_script: None, dyld_env: false, platform: false, file: None };
    assert!(tr.on_exec(&exec).is_some());
    assert!(tr.on_fork(ended, me).is_some() && tr.on_fork(unnamed, me).is_some());
    tr.on_exec(&Exec { token: outside, path: "/bin/zsh", signing_id: None, ..exec });
    for t in [ended, unnamed] {
        tr.on_exit(t.key);
    }
    let tracker = Mutex::new(tr);
    let npm: std::net::SocketAddr = "203.0.113.34:443".parse().unwrap();
    let (names, later) = (crate::connections::Names::default(), Instant::now() + Duration::from_secs(60));
    assert!(!names.settled(later, later));
    names.look_up(later, &|h| if h == "registry.npmjs.org" { vec![npm.ip()] } else { Vec::new() });
    let flow = |pid: u32, port: u16, to: &str| sockets::flows::Flow {
        proto: sockets::Proto::Tcp,
        local: format!("10.0.0.2:{port}").parse().unwrap(),
        foreign: to.parse().unwrap(),
        pid,
        for_pid: 0,
        closed: true,
        framework: false,
        sent: 9,
        sent_out: 9,
        start: 100,
    };
    let my = me.key.pid;
    let unconnected = |pid, sent_out| sockets::flows::Flow { proto: sockets::Proto::Udp, sent_out, ..flow(pid, 50_020, "0.0.0.0:0") };
    let run_lost = |flows: Vec<Vec<sockets::flows::Flow>>, held: sockets::Holding, lost: u64| {
        let (tx, rx) = std::sync::mpsc::sync_channel(64);
        let (shared, stop) = (net_shared(tx, 64), AtomicBool::new(false));
        {
            let mut ran = lock(&shared.ran);
            let tag = lock(&tracker).attribute(me, None).unwrap();
            ran.note(&tag, &ProcessInfo { path: "/usr/bin/nc".into(), ..net_actor(ended) }, 50, Instant::now());
            ran.ended(ended.key, 150);
        }
        let asked = Arc::new(AtomicBool::new(false));
        // A busy machine may give the loop few looks in the time.
        let (looks, start) = (std::sync::atomic::AtomicUsize::new(0), Instant::now());
        let look = |_: i32, _: usize, _: &mut HashSet<_>| {
            looks.fetch_add(1, Ordering::Relaxed);
            held.clone()
        };
        thread::scope(|s| {
            s.spawn(|| watch_connections(&stop, &tracker, &names, &shared, &look, &mut Given(flows.into(), lost, Arc::clone(&asked))));
            let enough = || start.elapsed() >= Duration::from_millis(900) && looks.load(Ordering::Relaxed) >= 30;
            while !enough() && start.elapsed() < Duration::from_secs(60) {
                thread::sleep(Duration::from_millis(20));
            }
            stop.store(true, Ordering::Relaxed);
        });
        let status = shared.counters.status(Instant::now());
        assert!(status.each);
        assert_eq!(asked.load(Ordering::Relaxed), held.channel, "open flows are asked for beside a channel alone");
        (rx.try_iter().map(|(t, r): NetTelling| (t.target(), r.actor.path)).collect::<Vec<_>>(), status.not_recorded)
    };
    let run = |flows, held| run_lost(flows, held, 0);
    let none = || sockets::Holding { whole: true, ..Default::default() };
    assert_eq!(run_lost(vec![], none(), 4), (vec![], 4));
    assert_eq!(run(vec![vec![flow(ended.key.pid, 50_001, "203.0.113.9:4433")]], none()), (vec![("203.0.113.9:4433".into(), "/usr/bin/nc".into())], 0));
    let quiet = vec![flow(outside.key.pid, 50_002, "203.0.113.9:4433"), flow(ended.key.pid, 50_003, "203.0.113.34:443"), flow(ended.key.pid, 50_004, "127.0.0.1:80"), unconnected(ended.key.pid, 0), flow(4_000_009, 50_005, "203.0.113.9:4433")];
    assert_eq!(run(vec![quiet], none()), (vec![], 0));
    assert_eq!(run(vec![vec![flow(unnamed.key.pid, 50_006, "203.0.113.9:4433")]], none()), (vec![], 1));
    let (said, _) = run(vec![vec![unconnected(ended.key.pid, 9); 3]], none());
    assert_eq!(said, [("a destination Guard could not read".to_owned(), "/usr/bin/nc".to_owned())]);
    // A look finds it, then the kernel gives its end.
    let f = flow(my, 50_007, "203.0.113.9:4433");
    let open = sockets::Holding { sockets: vec![(1, sockets::Inet { proto: f.proto, local: f.local, foreign: f.foreign, listening: false, dual: false })], whole: true, channel: false };
    let (said, _) = run(vec![vec![], vec![], vec![], vec![f]], open);
    assert_eq!(said.iter().map(|(t, _)| t.as_str()).collect::<Vec<_>>(), ["203.0.113.9:4433"]);
    // Open still, given at every look.
    let through = sockets::flows::Flow { framework: true, closed: false, ..flow(my, 50_008, "203.0.113.9:443") };
    let channel = || sockets::Holding { whole: true, channel: true, ..Default::default() };
    let (said, _) = run(vec![vec![through]; 40], channel());
    assert_eq!(said.iter().map(|(t, _)| t.as_str()).collect::<Vec<_>>(), ["203.0.113.9:443"]);
    let (said, _) = run(vec![], channel());
    assert_eq!(said.iter().map(|(t, _)| t.as_str()).collect::<Vec<_>>(), ["a destination Guard could not read"]);
    // Made by a program outside every session for one inside.
    let for_me = sockets::flows::Flow { framework: true, for_pid: my, ..flow(outside.key.pid, 50_009, "203.0.113.9:443") };
    assert_eq!(run(vec![vec![for_me]], none()).0.len(), 1);
}

/// Which of an agent's tokens the tests below say root owns the program of.
fn vouch(token: model::ProcessToken) {
    lock(VOUCHED.get_or_init(Default::default)).insert((token.key.pid, token.key.generation), true);
}

/// What each kind of session is told of having sent, and what it is not:
/// each to its limit and one byte past it, by where it goes and whose
/// program sends it. What a program outside every session sends never
/// comes here; it is in `a_sessions_sending_is_counted_from_the_kernels_feed`.
#[test]
fn what_a_session_sends_is_told_past_its_limit() {
    use policy::net::{CODE_SENDS, NEAR_SENDS, OWN_SENDS, PLACE_SENDS, Pot, REGISTRY_SENDS};
    let (tracker, other, npm) = seeded_tracker();
    let installed = model::ProcessToken::for_test(4001, 77);
    vouch(installed);
    let names = crate::connections::Names::default();
    let now = Instant::now();
    assert!(!names.settled(now, now));
    names.look_up(now, &|h| match h {
        "registry.npmjs.org" => vec!["203.0.113.34".parse().unwrap()],
        "api.openai.com" => vec!["203.0.113.35".parse().unwrap()],
        "upload.pypi.org" => vec!["203.0.113.36".parse().unwrap()],
        _ => Vec::new(),
    });
    let (tx, rx) = std::sync::mpsc::sync_channel(64);
    let mut shared = net_shared(tx, 1);
    let tag = |t: model::ProcessToken, kind| model::AgentTag { kind, session: format!("{}.{}", t.key.pid, t.key.generation), root_token: t, outer: None };
    let child = model::ProcessToken::for_test(4100, 1).key;
    let kinds = |kind| tag(other, kind);
    let agent = || kinds(model::AgentKind::ClaudeCode);
    let codex = |t| tag(t, model::AgentKind::Codex);
    let script = || tag(npm, model::AgentKind::InstallScript);
    let (web, near, provider, registry) = ("203.0.113.9:443", "192.168.1.20:22", "203.0.113.35:443", "203.0.113.34:443");
    type Row<'a> = (&'a str, model::AgentTag, model::ProcessKey, Option<&'a str>, Option<(Pot, u64)>);
    let told: &[Row] = &[
        ("an agent's command, to a public place", agent(), child, Some(web), Some((Pot::Place, PLACE_SENDS))),
        ("datagrams whose place is not known", agent(), child, None, Some((Pot::Place, PLACE_SENDS))),
        ("a Git host, by ssh", agent(), child, Some("140.82.121.4:22"), Some((Pot::Place, PLACE_SENDS))),
        ("a machine near by", agent(), child, Some(near), Some((Pot::Near, NEAR_SENDS))),
        ("a registry", agent(), child, Some(registry), Some((Pot::Registry, REGISTRY_SENDS))),
        ("where a package is published", agent(), child, Some("203.0.113.36:443"), Some((Pot::Registry, REGISTRY_SENDS))),
        ("the same, by a script", script(), child, Some("203.0.113.36:443"), Some((Pot::Code, CODE_SENDS))),
        ("the agent's own program", agent(), other.key, Some(web), Some((Pot::Own, OWN_SENDS))),
        ("Claude Code's provider, by its addresses", agent(), other.key, Some("160.79.104.10:443"), None),
        ("an agent's provider, by name", codex(installed), installed.key, Some(provider), None),
        ("an agent's provider, by a command", codex(installed), child, Some(provider), None),
        ("another agent's provider", agent(), child, Some(provider), Some((Pot::Place, PLACE_SENDS))),
        ("the provider of an agent root did not install", codex(other), other.key, Some(provider), Some((Pot::Own, OWN_SENDS))),
        ("a script", script(), child, Some(web), Some((Pot::Code, CODE_SENDS))),
        ("a script, to its registry", script(), npm.key, Some(registry), Some((Pot::Code, CODE_SENDS))),
        ("a script, near by", script(), child, Some(near), Some((Pot::Code, CODE_SENDS))),
        ("what a web page or a file opened", kinds(model::AgentKind::Content), child, Some(web), Some((Pot::Code, CODE_SENDS))),
        ("a listener open to others", kinds(model::AgentKind::Exposed), child, Some(web), Some((Pot::Code, CODE_SENDS))),
        ("a remote login", kinds(model::AgentKind::Remote), child, Some(web), None),
        ("this machine", script(), child, Some("127.0.0.1:5432"), None),
    ];
    let sent = |tag: &model::AgentTag, key, to: Option<&str>, bytes| crate::connections::Sent { key, tag: tag.clone(), to: to.map(|t| t.parse().unwrap()), bytes, since: now, image: None };
    for (what, tag, key, to, limit) in told {
        let mut sending = Sending::default();
        let up_to = limit.map_or(u64::MAX / 4, |(_, l)| l);
        sending.add(vec![sent(tag, *key, *to, up_to - 5), sent(tag, *key, *to, 5)], &names, now, &tracker, &shared);
        assert!(rx.try_recv().is_err(), "{what}: at its limit");
        sending.add(vec![sent(tag, *key, *to, 1)], &names, now, &tracker, &shared);
        let Some((pot, limit)) = limit else {
            assert!(rx.try_recv().is_err() && sending.waiting.is_empty(), "{what}");
            continue;
        };
        let (t, rec) = rx.try_recv().unwrap_or_else(|_| panic!("{what}: told"));
        assert_eq!(t.amount, Some(policy::net::Amount { pot: *pot, bytes: limit + 1 }), "{what}");
        assert_eq!((rec.event, rec.rule.as_deref(), rec.would, rec.sent, rec.validate()), (model::EventKind::NotifySent, Some(policy::net::RULE), model::Verdict::Log, model::Answer::Allow, Ok(())), "{what}");
        assert_eq!(rec.args, [pot.name().to_owned(), (limit + 1).to_string()]);
        let model::Target::Socket { path, .. } = &rec.target else { panic!("{:?}", rec.target) };
        assert!(path.starts_with(to.unwrap_or("a destination Guard could not read")), "{path}");
        assert_eq!(rec.actor.token.key, *key, "{what}: the program that sent it");
        assert!(rec.tripwire.is_empty() && t.key() != b"" && !t.told_destination() && !t.counts_as_refusal());
        sending.add(vec![sent(tag, *key, *to, limit * 9 - 1)], &names, now, &tracker, &shared);
        assert!(rx.try_recv().is_err(), "{what}: not told again until ten times the limit");
        sending.add(vec![sent(tag, *key, *to, 1)], &names, now, &tracker, &shared);
        assert_eq!(rx.try_recv().unwrap().0.amount.map(|a| a.bytes), Some(limit * 10 + 1), "{what}");
    }
    assert_eq!(shared.counters.status(now).not_recorded, 0);
    // A running session whose count was let go for want of room is said, and
    // one that has ended is let go before it and is no loss.
    let first = 5000;
    for (runs, lost) in [(false, 0), (true, 3)] {
        let mut sending = Sending::default();
        for n in first..first + policy::net::COUNTED_SESSIONS as u32 + 3 {
            let root = model::ProcessToken::for_test(n, 1);
            if runs {
                lock(&tracker).on_exec(&Exec { token: root, prior_token: None, parent_token: None, path: "/usr/local/bin/claude", signing_id: Some("com.anthropic.claude-code"), team_id: None, npm_lifecycle_event: None, build_env: None, script: None, real_script: None, dyld_env: false, platform: false, file: None }).expect("a session");
            }
            let tag = if runs { lock(&tracker).attribute(root, None).unwrap() } else { tag(root, model::AgentKind::ClaudeCode) };
            sending.add(vec![sent(&tag, child, Some(web), 1)], &names, now, &tracker, &shared);
        }
        assert_eq!(shared.counters.status(now).not_recorded, lost, "{runs}");
    }
    // With the layer off nothing is told, nor counted.
    shared.switches = policy::net::Switches { network: policy::net::Switch::Off, ..Default::default() };
    let mut sending = Sending::default();
    sending.add(vec![sent(&script(), child, Some(web), u64::MAX)], &names, now, &tracker, &shared);
    shared.switches = Default::default();
    sending.add(vec![sent(&script(), child, Some(web), 1)], &names, now, &tracker, &shared);
    assert!(rx.try_recv().is_err());
}

/// What an agent that is a script sends is its own program's, whichever of
/// its processes sends it, by lineage; and a command's of the same session
/// is not.
#[test]
fn what_a_script_agents_own_processes_send_is_its_own() {
    use lineage::{Matcher, RootRule};
    use policy::net::{Pot, PLACE_SENDS};
    let cli = "/node_modules/@google/gemini-cli/bundle/gemini.js";
    let tracker = Mutex::new(Tracker::new(vec![RootRule { kind: model::AgentKind::GeminiCli, matcher: Matcher::Script(cli.into()) }]));
    let [root, worker, tool, shell] = [(4001, 1), (4002, 1), (4003, 1), (4003, 2)].map(|(pid, g)| model::ProcessToken::for_test(pid, g));
    let exec = |token, prior, path, script| Exec { token, prior_token: prior, parent_token: None, path, signing_id: None, team_id: None, npm_lifecycle_event: None, build_env: None, script, real_script: None, dyld_env: false, platform: false, file: None };
    let tag = {
        let mut tr = lock(&tracker);
        tr.seed(&[]);
        let tag = tr.on_exec(&exec(root, None, "/opt/homebrew/bin/node", Some("/opt/homebrew/lib/node_modules/@google/gemini-cli/bundle/gemini.js"))).expect("a session");
        assert!(tr.on_fork(worker, root).is_some() && tr.on_fork(tool, root).is_some());
        tr.on_exec(&exec(shell, Some(tool), "/bin/sh", None));
        tag
    };
    let (names, now) = (crate::connections::Names::default(), Instant::now());
    let later = now + Duration::from_secs(60);
    let of = |key| {
        let (tx, rx) = std::sync::mpsc::sync_channel(4);
        let shared = net_shared(tx, 4);
        let s = crate::connections::Sent { key, tag: tag.clone(), to: Some("203.0.113.9:443".parse().unwrap()), bytes: PLACE_SENDS * 100 + 1, since: now, image: None };
        Sending::default().add(vec![s], &names, later, &tracker, &shared);
        rx.try_recv().ok().and_then(|(t, _)| t.amount).map(|a| a.pot)
    };
    assert_eq!([root, worker, shell].map(|t| of(t.key)), [Some(Pot::Own), Some(Pot::Own), Some(Pot::Place)]);
}

/// The counts of a session that ended go in time and a running one's stay;
/// and the loop asks for it, by its source, since the time is longer than a
/// test can wait.
#[test]
fn the_counts_of_ended_sessions_are_let_go() {
    use policy::net::{COUNTED_AFTER, CODE_SENDS, Pot};
    let (tracker, agent, npm) = seeded_tracker();
    let held: Vec<_> = lock(&tracker).in_sessions().filter(|(k, _)| *k == agent.key).map(|(k, t)| (k, t.clone())).collect();
    let ended = lock(&tracker).attribute(npm, None).unwrap().session;
    let mut sending = Sending::default();
    let now = Instant::now();
    for s in [&held[0].1.session, &ended] {
        assert!(sending.amounts.add(s, Pot::Code, None, CODE_SENDS, now).is_none());
    }
    let later = now + COUNTED_AFTER;
    sending.keep(later, &held);
    assert!(sending.amounts.add(&held[0].1.session, Pot::Code, None, 1, later).is_some());
    assert!(sending.amounts.add(&ended, Pot::Code, None, 1, later).is_none());
    let es = include_str!("../es.rs");
    let body = &es[es.find("fn watch_connections(").unwrap()..];
    assert!(body[..body.find("\n}\n").unwrap()].contains("if count {\n            sending.keep(now, &held);"));
}

/// An amount waits for the lists' hosts to be looked up, added to what the
/// same program sends there meanwhile, so what goes to a registry is never
/// told as sent to a place on no list; what waits is bounded, and what does
/// not fit counted. A host the developer let the session reach is not
/// counted; and a telling the queue has no room for is.
#[test]
fn an_amount_waits_for_its_places_name() {
    use policy::net::{Pot, PLACE_SENDS, REGISTRY_SENDS};
    let (tracker, agent, _) = seeded_tracker();
    let tag = lock(&tracker).attribute(agent, None).expect("in a session");
    let names = crate::connections::Names::default();
    let now = Instant::now();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let shared = net_shared(tx, 1);
    let child = |n| model::ProcessToken::for_test(4100 + n, 1).key;
    let sent = |n, to: &str, bytes| crate::connections::Sent { key: child(n), tag: tag.clone(), to: Some(to.parse().unwrap()), bytes, since: now, image: None };
    let mut sending = Sending::default();
    let registry = "203.0.113.34:443";
    for _ in 0..3 {
        sending.add(vec![sent(0, registry, PLACE_SENDS), sent(1, registry, 1), sent(0, "203.0.113.9:443", 7)], &names, now, &tracker, &shared);
    }
    assert_eq!(sending.waiting.iter().map(|s| s.bytes).collect::<Vec<_>>(), [3 * PLACE_SENDS, 3, 21]);
    names.look_up(now, &|h| if h == "registry.npmjs.org" { vec!["203.0.113.34".parse().unwrap()] } else { Vec::new() });
    sending.add(Vec::new(), &names, now, &tracker, &shared);
    assert!(sending.waiting.is_empty() && rx.try_recv().is_err());
    sending.add(vec![sent(0, registry, REGISTRY_SENDS)], &names, now, &tracker, &shared);
    let (t, _) = rx.try_recv().expect("told");
    assert_eq!((t.amount.unwrap().pot, t.target()), (Pot::Registry, "203.0.113.34:443 (registry.npmjs.org)".to_owned()));
    // Not looked up again: waited for no longer than a connection is.
    let names = crate::connections::Names::default();
    let mut sending = Sending::default();
    let many = crate::connections::MOST_WAITING as u32;
    sending.add((0..many + 2).map(|n| sent(n, "203.0.113.9:443", PLACE_SENDS)).collect(), &names, now, &tracker, &shared);
    assert_eq!((sending.waiting.len(), shared.counters.status(now).not_recorded), (many as usize, 2));
    sending.add(Vec::new(), &names, now + Duration::from_secs(60), &tracker, &shared);
    assert!(sending.waiting.is_empty());
    assert!(rx.try_recv().is_ok_and(|(t, _)| t.amount.unwrap().bytes == 2 * PLACE_SENDS), "one place, by many programs");
    // The queue held one: the rest, told at each ten times, are counted.
    assert_eq!(shared.counters.status(now).not_recorded, 2 + 3);
    lock(&shared.guards).hosts.push(policy::net::HostException::restore("203.0.113.9", policy::net::HostGrantee::Kind(tag.kind), SystemTime::now() + Duration::from_secs(60)));
    let mut sending = Sending::default();
    sending.add(vec![sent(0, "203.0.113.9:443", u64::MAX)], &names, now + Duration::from_secs(60), &tracker, &shared);
    assert!(rx.try_recv().is_err(), "the developer let it");
    sending.add(vec![sent(0, "203.0.113.10:443", u64::MAX)], &names, now + Duration::from_secs(60), &tracker, &shared);
    assert!(rx.try_recv().is_ok(), "another place is not that one");
}

/// The loop: an upload over a connection still open is told while it goes
/// on, by the program that makes it, and one that closed between two looks
/// as it is given; each is told apart from where it leads. What a program
/// outside every session sends is told nowhere; nor is anything while a
/// filter answers.
#[test]
fn a_sessions_sending_is_counted_from_the_kernels_feed() {
    use policy::net::{CODE_SENDS, PLACE_SENDS};
    let me = sockets::pid_token(std::process::id() as i32).expect("this process");
    let token = |pid| {
        let mut f = me.fields();
        (f[5], f[7]) = (pid, 5);
        model::ProcessToken::from_fields(f)
    };
    let (curl, developers) = (token(4_000_011), token(4_000_012));
    let (tracker, claude, _) = seeded_tracker();
    {
        let mut tr = lock(&tracker);
        assert!(tr.on_fork(curl, claude).is_some());
        tr.on_exec(&Exec { token: developers, prior_token: None, parent_token: None, path: "/bin/zsh", signing_id: None, team_id: None, npm_lifecycle_event: None, build_env: None, script: None, real_script: None, dyld_env: false, platform: false, file: None });
    }
    let (names, later) = (crate::connections::Names::default(), Instant::now() + Duration::from_secs(60));
    assert!(!names.settled(later, later));
    names.look_up(later, &|_| Vec::new());
    let flow = |t: model::ProcessToken, port: u16, to: &str, sent: u64, closed: bool| sockets::flows::Flow {
        proto: sockets::Proto::Tcp,
        local: format!("10.0.0.2:{port}").parse().unwrap(),
        foreign: to.parse().unwrap(),
        pid: t.key.pid,
        for_pid: 0,
        closed,
        framework: false,
        sent,
        sent_out: 0,
        start: u64::from(port),
    };
    let run = |flows: Vec<Vec<sockets::flows::Flow>>, answered: bool| {
        let (tx, rx) = std::sync::mpsc::sync_channel(64);
        let (shared, stop) = (net_shared(tx, 64), AtomicBool::new(false));
        if answered {
            shared.counters.answered(Instant::now());
        }
        let tag = lock(&tracker).attribute(curl, None).unwrap();
        lock(&shared.ran).note(&tag, &ProcessInfo { path: "/usr/bin/curl".into(), ..net_actor(curl) }, 50, Instant::now());
        thread::scope(|s| {
            s.spawn(|| watch_connections(&stop, &tracker, &names, &shared, &|_, _, _| sockets::Holding { whole: true, ..Default::default() }, &mut Given(flows.into(), 0, Arc::default())));
            thread::sleep(Duration::from_millis(600));
            stop.store(true, Ordering::Relaxed);
        });
        rx.try_iter().map(|(t, r): NetTelling| (t.target(), t.amount.map(|a| a.bytes), r.actor.path)).collect::<Vec<_>>()
    };
    let place = "203.0.113.9:443";
    let going = |sent| vec![flow(curl, 50_001, place, sent, false), flow(developers, 50_002, place, 100 * PLACE_SENDS, false)];
    let was = |bytes: Option<u64>| (place.to_owned(), bytes, "/usr/bin/curl".to_owned());
    // The first look is before any session is known to run.
    let slow = vec![vec![], going(PLACE_SENDS / 2), going(PLACE_SENDS), going(PLACE_SENDS + 3), going(PLACE_SENDS + 9)];
    assert_eq!(run(slow.clone(), false), [was(Some(PLACE_SENDS + 3))]);
    assert_eq!(run(slow, true), [], "the filter's to judge");
    let short = vec![vec![flow(curl, 50_003, place, PLACE_SENDS + 5, true), flow(developers, 50_004, place, 100 * PLACE_SENDS, true)]];
    assert_eq!(run(short, false), [was(None), was(Some(PLACE_SENDS + 5))]);
    assert_eq!(run(vec![vec![flow(curl, 50_005, place, CODE_SENDS, true)]], false), [was(None)], "a small one, by its place alone");
}

/// The open flows are asked for so that what they send is counted, but not
/// where no session runs.
#[test]
fn what_open_connections_send_is_asked_for_while_a_session_runs() {
    let (sessions, ..) = seeded_tracker();
    let nobody = Mutex::new(Tracker::new(Vec::new()));
    let names = crate::connections::Names::default();
    let asked = [Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false))];
    let stop = AtomicBool::new(false);
    thread::scope(|s| {
        for (tracker, asked) in [(&sessions, &asked[0]), (&nobody, &asked[1])] {
            let (names, stop) = (&names, &stop);
            s.spawn(move || {
                let (tx, _rx) = std::sync::mpsc::sync_channel(1);
                watch_connections(stop, tracker, names, &net_shared(tx, 1), &|_, _, _| sockets::Holding { whole: true, ..Default::default() }, &mut Given(Default::default(), 0, Arc::clone(asked)));
            });
        }
        let early = wait_until(Instant::now() + crate::connections::COUNT_EVERY / 2, || asked[0].load(Ordering::Relaxed));
        let in_time = wait_until(Instant::now() + crate::connections::COUNT_EVERY * 2, || asked[0].load(Ordering::Relaxed));
        // Before either is judged, or a failure waits for the two for good.
        stop.store(true, Ordering::Relaxed);
        assert!(!early, "not at every look");
        assert!(in_time);
    });
    assert!(!asked[1].load(Ordering::Relaxed));
}

/// The kernel's own feed, by the source the daemon uses: opened, proven by
/// this process's own connections, and read; and what makes it no use.
#[test]
fn the_kernels_feed_is_opened_and_read() {
    let mut feed = KernelFeed::default();
    let until = Instant::now() + Duration::from_secs(5);
    assert!(feed.until(Instant::now(), true).is_some(), "opened");
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.connect("127.0.0.1:4434").unwrap();
    let local = s.local_addr().unwrap();
    drop(s);
    let mut seen = false;
    while !seen && Instant::now() < until {
        seen = feed.until(Instant::now() + Duration::from_millis(50), false).expect("read").flows.iter().any(|f| f.local == local && f.closed);
    }
    assert!(seen);
    assert_eq!([(0, UNREAD), (0, UNREAD + 1), (UNREAD + 1, UNREAD + 1), (100, 101)].map(outgrown), [false, true, false, true]);
    // One that failed long enough ago is tried again, and then well.
    if let Some(at) = Instant::now().checked_sub(FEED_RETRY) {
        let mut again = KernelFeed { failed: Some(at), ..KernelFeed::default() };
        assert!(again.until(Instant::now(), false).is_some() && again.failed.is_none());
    }
    // One that failed is left alone for a while, and not read as empty.
    let mut failed = KernelFeed { failed: Some(Instant::now()), ..KernelFeed::default() };
    assert!(failed.until(Instant::now(), false).is_none() && failed.feed.is_none());
}

/// Where each technique the coverage map claims for R-023 on macOS would
/// connect, by the port its tools use and on this network or beyond it:
/// told to an agent and, as a refusal it would have been, to an install
/// script, whatever the port or the address family. What the connection
/// carries is not judged, so techniques that differ only in that share one.
#[test]
fn each_technique_claimed_is_told_by_where_it_connects() {
    let (tracker, claude, npm) = seeded_tracker();
    let names = crate::connections::Names::default();
    let now = Instant::now();
    assert!(!names.settled(now, now));
    names.look_up(now, &|_| Vec::new());
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    let shared = net_shared(tx, 64);
    let web = "203.0.113.9:443";
    let table: &[(&str, &[&str])] = &[
        (web, &["T1008", "T1020", "T1029", "T1030", "T1041", "T1071", "T1071.001", "T1102", "T1102.001", "T1102.002", "T1102.003", "T1104", "T1105", "T1496.002", "T1567", "T1567.001", "T1567.002", "T1567.003", "T1567.004", "T1621", "T1219", "T1219.001"]),
        ("203.0.113.9:22", &["T1048", "T1048.001", "T1048.002", "T1572"]),
        ("203.0.113.9:21", &["T1048.003", "T1071.002"]),
        ("203.0.113.9:587", &["T1071.003"]),
        ("203.0.113.9:1883", &["T1071.005"]),
        ("203.0.113.9:1080", &["T1090", "T1090.002"]),
        ("203.0.113.9:9001", &["T1090.003"]),
        ("203.0.113.9:4444", &["T1095", "T1571"]),
        ("203.0.113.9:21116", &["T1219.002"]),
        ("192.168.1.20:3128", &["T1090.001"]),
        ("192.168.1.20:5900", &["T1021.005"]),
        ("192.168.1.20:389", &["T1110.003", "T1110.004"]),
        ("192.168.1.20:445", &["T1210", "T1570"]),
        ("[2001:db8::9]:443", &["T1071.001"]),
    ];
    for (to, ids) in table {
        for (token, would) in [(claude, model::Verdict::Log), (npm, model::Verdict::Deny)] {
            let tag = lock(&tracker).attribute(token, None).expect("in a session");
            let c = Connection { tag, actor: net_actor(token), to: Some(to.parse().unwrap()) };
            assert!(connection_told(&c, &names, now, now, &tracker, &shared));
            let (t, rec) = rx.try_recv().unwrap_or_else(|_| panic!("{ids:?} at {to} is told"));
            assert_eq!((t.target().as_str(), rec.would, rec.sent), (*to, would, model::Answer::Allow), "{ids:?}");
        }
    }
}

/// T1021.005, T1071.002, T1071.003, T1071.005 and T1219.002: where the port
/// makes a service plain, the record says which kind it is; told once to each
/// session, whatever another was told. Ports ordinary work uses say no more
/// than that the address is new.
#[test]
fn a_connection_to_a_known_port_says_what_kind_of_service_is_there() {
    use policy::addressed::Kind;
    let (tracker, claude, npm) = seeded_tracker();
    let names = crate::connections::Names::default();
    let now = Instant::now();
    assert!(!names.settled(now, now));
    names.look_up(now, &|_| Vec::new());
    let (tx, rx) = std::sync::mpsc::sync_channel(64);
    let shared = net_shared(tx, 64);
    let feed = Mutex::new(Feed::default());
    let mut offered = crate::net_tell::Offered::default();
    let mut say = |token, session: &str, to: &str| {
        let tag = AgentTag { session: session.into(), ..lock(&tracker).attribute(token, None).expect("in a session") };
        assert!(connection_told(&Connection { tag, actor: net_actor(token), to: Some(to.parse().unwrap()) }, &names, now, now, &tracker, &shared));
        let (t, rec) = rx.try_recv().unwrap_or_else(|_| panic!("{to} is told"));
        let (before, said) = (lock(&feed).total(), rec.args.clone());
        tell_net(&NetSinks { feed: &feed, write: &|_| (), say: &|_| () }, &t, rec, &mut offered);
        (said, lock(&feed).total() - before)
    };
    for (to, kind) in [
        ("192.168.1.20:5900", Kind::Screen),
        ("203.0.113.9:3389", Kind::Screen),
        ("203.0.113.9:21116", Kind::Screen),
        ("203.0.113.9:21", Kind::Files),
        ("192.168.1.20:445", Kind::Files),
        ("203.0.113.9:587", Kind::Mail),
        ("[2001:db8::9]:993", Kind::Mail),
        ("203.0.113.9:1883", Kind::Messages),
        ("203.0.113.9:5671", Kind::Messages),
    ] {
        for token in [claude, npm] {
            assert_eq!(say(token, &format!("{}.1", token.key.pid), to), (vec![kind.reason().to_owned()], 1), "{to}");
        }
        let again = say(claude, &format!("{}.1", claude.key.pid), to).1;
        assert_eq!((again, say(claude, "other.1", to).1), (0, 1), "{to}: once a session, and in each");
    }
    let plain = policy::net::reason(policy::net::Class::Other);
    for to in ["203.0.113.9:443", "203.0.113.9:22", "192.168.1.20:5432", "203.0.113.9:9001"] {
        assert_eq!(say(claude, "1.1", to), (vec![plain.to_owned()], 1), "{to}");
    }
}

/// A script's connection to a place no list names is recorded as one that
/// would have been refused and was let through, whatever the switch asks,
/// and never charged as a refusal, however many places it reaches; its
/// own registry's is not told, and a channel is, naming no place.
#[test]
fn a_scripts_watched_connection_is_never_said_to_be_refused() {
    let (tracker, _, npm) = seeded_tracker();
    let tag = lock(&tracker).attribute(npm, None).expect("in a session");
    let names = crate::connections::Names::default();
    let now = Instant::now();
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    let shared = net_shared(tx, 8);
    let actor = ProcessInfo { path: "/usr/bin/curl".into(), ..net_actor(npm) };
    let c = |to: &str| Connection { tag: tag.clone(), actor: actor.clone(), to: Some(to.parse().unwrap()) };
    assert!(!connection_told(&c("203.0.113.9:443"), &names, now, now, &tracker, &shared), "waits for the names");
    names.look_up(now, &|h| if h == "registry.npmjs.org" { vec!["203.0.113.34".parse().unwrap()] } else { Vec::new() });
    assert!(connection_told(&c("203.0.113.34:443"), &names, now, now, &tracker, &shared));
    assert!(rx.try_recv().is_err(), "its registry");
    assert!(connection_told(&c("203.0.113.9:443"), &names, now, now, &tracker, &shared));
    let (t, rec) = rx.try_recv().expect("told");
    assert_eq!((rec.would, rec.sent, rec.mode, rec.validate()), (model::Verdict::Deny, model::Answer::Allow, Mode::Observe, Ok(())));
    assert_eq!(rec.actor.path, "/usr/bin/curl");
    assert!(t.counts_as_refusal(), "as the filter would have it");
    assert!(connection_told(&Connection { to: None, ..c("203.0.113.9:443") }, &names, now, now, &tracker, &shared));
    let (t, rec) = rx.try_recv().expect("a channel is told");
    assert_eq!((t.target().as_str(), rec.sent, rec.validate()), ("a destination Guard could not read", model::Answer::Allow, Ok(())));
    for n in 1..=20 {
        assert!(connection_told(&c(&format!("198.51.100.{n}:443")), &names, now, now, &tracker, &shared));
        assert!(rx.try_recv().expect("told").1.tripwire.is_empty(), "place {n}");
    }
}

/// What reaches the feed of sessions' connections, each let through and
/// recorded: a host unknown once a session, one packages come from once
/// for the account, whichever it is, a script's only where
/// `--network told` lets it through; and a name a flow carries is not
/// believed.
#[test]
fn a_connection_to_a_package_host_is_recorded_and_told_less_often() {
    let (tracker, claude, npm) = seeded_tracker();
    let names = crate::connections::Names::default();
    let now = Instant::now();
    assert!(!names.settled(now, now));
    let hosts = [("nodejs.org", "203.0.113.41"), ("github.com", "203.0.113.42"), ("api.github.com", "203.0.113.43"), ("registry.npmjs.org", "203.0.113.34"), ("cdn.cypress.io", "203.0.113.34")];
    names.look_up(now, &|h| hosts.iter().filter(|(n, _)| *n == h).map(|(_, a)| a.parse().unwrap()).collect());
    let told = |network, mode, script: bool, tos: &[&str]| {
        let (tx, rx) = std::sync::mpsc::sync_channel(64);
        let mut shared = net_shared(tx, 64);
        (shared.switches.network, shared.mode) = (network, mode);
        let (feed, written) = (Mutex::new(Feed::default()), std::cell::Cell::new(0));
        let mut offered = crate::net_tell::Offered::default();
        for session in ["1.1", "1.2"] {
            for to in tos {
                let token = if script { npm } else { claude };
                let tag = AgentTag { session: session.into(), ..lock(&tracker).attribute(token, None).expect("in a session") };
                assert!(connection_told(&Connection { tag, actor: net_actor(token), to: Some(to.parse().unwrap()) }, &names, now, now, &tracker, &shared));
                let Ok((t, rec)) = rx.try_recv() else { continue };
                tell_net(&NetSinks { feed: &feed, write: &|_| written.set(written.get() + 1), say: &|_| () }, &t, rec, &mut offered);
            }
        }
        (lock(&feed).total(), written.get())
    };
    use policy::net::Switch::{On, Told};
    let (node, gh, api) = ("203.0.113.41:443", "203.0.113.42:443", "203.0.113.43:443");
    for (script, network, mode, tos, seen) in [
        (false, On, Mode::Enforce, &["203.0.113.9:443"][..], (2, 2)),
        (false, On, Mode::Enforce, &["203.0.113.41:80", "203.0.113.42:22"], (4, 4)),
        (false, On, Mode::Enforce, &[node, node], (1, 4)),
        (false, On, Mode::Enforce, &[gh, gh], (1, 4)),
        (false, Told, Mode::Observe, &[gh, node, api], (3, 6)),
        (false, On, Mode::Enforce, &["203.0.113.34:443"], (0, 0)),
        (true, Told, Mode::Enforce, &[node, gh], (2, 4)),
        (true, Told, Mode::Enforce, &["203.0.113.9:443"], (2, 2)),
        (true, On, Mode::Enforce, &[node, gh], (4, 4)),
        (true, Told, Mode::Observe, &[node], (2, 2)),
    ] {
        assert_eq!(told(network, mode, script, tos), seen, "{script} {network:?} {mode:?} {tos:?}");
    }
    // The filter's flow, whose program chose the name.
    let (tx, _rx) = std::sync::mpsc::sync_channel(8);
    let shared = net_shared(tx, 64);
    let to = control::network::Destination { hostname: Some("nodejs.org".into()), address: "203.0.113.66".into(), port: Some(443) };
    let tag = lock(&tracker).attribute(claude, None).unwrap();
    let rules = NetRules { guards: &shared.guards, mode: shared.mode, switches: shared.switches };
    let (_, t) = judge_session(&rules, &session_profile(&tag, &shared.switches), tag, claude, Some(&to), &[]);
    assert!(crate::net_tell::Offered::default().first(&t.expect("told")));
}

/// What is sent to a package host is counted for each session, and told at
/// the bounds of any other public place, though the host was told of once
/// for the account and an exception names it: others are served at its
/// address.
#[test]
fn what_goes_to_a_place_told_less_often_is_counted_and_told() {
    use policy::net::{PLACE_SENDS, Pot};
    let (tracker, claude, _) = seeded_tracker();
    let names = crate::connections::Names::default();
    let now = Instant::now();
    assert!(!names.settled(now, now));
    names.look_up(now, &|h| if h == "github.com" { vec!["203.0.113.42".parse().unwrap()] } else { Vec::new() });
    let to = "203.0.113.42:443".parse().unwrap();
    let (tx, rx) = std::sync::mpsc::sync_channel(64);
    let shared = net_shared(tx, 64);
    let (mut offered, mut sending) = (crate::net_tell::Offered::default(), Sending::default());
    let child = model::ProcessToken::for_test(4100, 1).key;
    for (session, reached) in [("1.1", true), ("1.2", false), ("1.3", false)] {
        if session == "1.3" {
            let until = SystemTime::now() + Duration::from_secs(600);
            lock(&shared.guards).hosts.push(policy::net::HostException::restore("github.com", policy::net::HostGrantee::Kind(model::AgentKind::ClaudeCode), until));
        } else {
            let tag = AgentTag { session: session.into(), ..lock(&tracker).attribute(claude, None).expect("in a session") };
            assert!(connection_told(&Connection { tag, actor: net_actor(claude), to: Some(to) }, &names, now, now, &tracker, &shared));
            assert_eq!(offered.first(&rx.try_recv().expect("recorded").0), reached, "{session}");
        }
        let tag = AgentTag { session: session.into(), ..lock(&tracker).attribute(claude, None).expect("in a session") };
        let sent = |bytes| vec![crate::connections::Sent { key: child, tag: tag.clone(), to: Some(to), bytes, since: now, image: None }];
        sending.add(sent(PLACE_SENDS), &names, now, &tracker, &shared);
        assert!(rx.try_recv().is_err(), "{session}: at its limit");
        for (more, all) in [(1, PLACE_SENDS + 1), (PLACE_SENDS * 9, PLACE_SENDS * 10 + 1)] {
            sending.add(sent(more), &names, now, &tracker, &shared);
            let (t, _) = rx.try_recv().unwrap_or_else(|_| panic!("{session}: told at {all}"));
            assert_eq!(t.amount, Some(policy::net::Amount { pot: Pot::Place, bytes: all }), "{session}");
            assert!(offered.first(&t), "{session}: a block at {all}");
        }
    }
}

/// What the developer let through by an exception, for a package host's
/// name or for its address, or by a pause, is told as such once for each
/// session, and not once for the account.
#[test]
fn an_exception_or_a_pause_decides_how_often_a_package_host_is_told() {
    let (tracker, claude, _) = seeded_tracker();
    let names = crate::connections::Names::default();
    let now = Instant::now();
    assert!(!names.settled(now, now));
    names.look_up(now, &|h| if ["github.com", "nodejs.org"].contains(&h) { vec!["203.0.113.42".parse().unwrap()] } else { Vec::new() });
    let until = SystemTime::now() + Duration::from_secs(600);
    let told = |host: Option<&str>, paused: bool| {
        let (tx, rx) = std::sync::mpsc::sync_channel(64);
        let mut shared = net_shared(tx, 64);
        shared.switches.agents_refused = paused;
        {
            let mut g = lock(&shared.guards);
            g.hosts.extend(host.map(|h| policy::net::HostException::restore(h, policy::net::HostGrantee::Kind(model::AgentKind::ClaudeCode), until)));
            g.pause = paused.then(|| grant::Pause::until(until));
        }
        let (mut offered, mut guards) = (crate::net_tell::Offered::default(), Vec::new());
        for session in ["1.1", "1.1", "1.2"] {
            let tag = AgentTag { session: session.into(), ..lock(&tracker).attribute(claude, None).expect("in a session") };
            assert!(connection_told(&Connection { tag, actor: net_actor(claude), to: Some("203.0.113.42:443".parse().unwrap()) }, &names, now, now, &tracker, &shared));
            let (t, _) = rx.try_recv().expect("recorded");
            guards.extend(offered.first(&t).then_some(t.guarded.guard));
        }
        guards
    };
    use model::Guard::{Exception, Pause};
    assert_eq!(told(None, false), [None]);
    assert_eq!(told(Some("203.0.113.43"), false), [None], "another address");
    for host in ["nodejs.org", "github.com", "203.0.113.42"] {
        assert_eq!(told(Some(host), false), [Some(Exception); 2], "{host}");
    }
    assert_eq!(told(None, true), [Some(Pause); 2]);
}

/// An ask line for `token`'s flow to `host` at `address`.
fn flow(token: model::ProcessToken, host: &str, address: &str) -> String {
    control::network::ask_line(&control::network::Ask::new(token.fields(), None, control::network::Destination { hostname: Some(host.into()), address: address.into(), port: Some(443) }))
}

/// `--network told` is not `--network on` by another name: a script's
/// refusal is let through rather than dropped, told's whole point,
/// exactly as observe mode already lets one through; the decision
/// log, the feed and the tripwire still record and charge it as a
/// refusal, exactly as `--network on` does when it drops the same flow.
#[test]
fn network_told_lets_a_scripts_refusal_through_but_still_tells_it_as_one() {
    let (tracker, _claude, npm) = seeded_tracker();
    let applied = caught_up();
    let script = lock(&tracker).attribute(npm, None).expect("in a session");
    let dest = control::network::Destination { hostname: Some("evil.example.com".into()), address: "198.51.100.9".into(), port: Some(443) };

    let on = net(&tracker, &applied, &no_parent);
    let profile = session_profile(&script, &on.switches);
    let (v, _) = judge_session(&on.rules(), &profile, script.clone(), npm, Some(&dest), &[]);
    assert_eq!(v, control::network::Verdict::Drop, "--network on drops it, as before");

    let told_switches = policy::net::Switches { network: policy::net::Switch::Told, ..policy::net::Switches::default() };
    let told = Net { switches: told_switches, ..net(&tracker, &applied, &no_parent) };
    let (v, t) = judge_session(&told.rules(), &profile, script, npm, Some(&dest), &[]);
    assert_eq!(v, control::network::Verdict::Allow, "--network told lets it through");
    let t = t.expect("still told, as a refusal would be");
    assert_eq!((t.judged, t.guarded.verdict), (policy::net::Verdict::Refused, policy::net::Verdict::Refused));
    assert!(t.counts_as_refusal(), "still charged to the tripwire, told's whole value");
}

/// The two real wiring lines that give the network layer its switches,
/// `network_switches` (`run`'s own `NetShared`) and `net_from_shared`
/// (`start_network_service`'s own `Net`), exercised through
/// `network_handle` itself, not only `session_profile` or `verdict_for` in
/// isolation: a mutant reverting either to
/// `policy::net::Switches::default()` would fail this, since a parsed
/// `--network told` configuration must still let a script's refusal
/// through, told rather than dropped, and a parsed `--network on` one must
/// still drop it.
#[test]
fn the_real_switches_wiring_reaches_network_handle_through_config_and_shared() {
    let (tracker, _claude, npm) = seeded_tracker();
    let applied = caught_up();
    let losses = Losses::new();
    let json = |network: &str| format!(r#"{{"version":1,"mode":"enforce","log":"/tmp/guard-net-wiring-test.jsonl","roots":["install_script:npm"],"network":{{"network":"{network}"}}}}"#);
    let check = |network: &str, expect: control::network::Verdict, sent: model::Answer| {
        let config = cli::from_json(&json(network)).expect("a minimal configuration parses");
        let (tx, rx) = std::sync::mpsc::sync_channel(crate::net_tell::QUEUE);
        let shared = NetShared {
            guards: Arc::new(Mutex::new(GuardState::default())),
            mode: config.mode,
            run: "t".into(),
            trips: Arc::new(Mutex::new(control::tripwire::Trips::new(policy::tripwire::Limits::default(), Box::new(|_, _, _| ()), None, None))),
            held: Arc::new(crate::tripwire::HeldProcs::default()),
            tell: tx,
            counters: Arc::new(crate::net_tell::Counters::default()),
            switches: network_switches(&config),
            filter_cdhash: None,
            ran: Arc::default(),
        };
        let net = net_from_shared(&tracker, &applied, Instant::now(), &losses, &shared);
        assert_eq!(network_handle(&net, &shared, xpc::Request::Text(&flow(npm, "evil.example.com", "198.51.100.9"))), expect, "{network}");
        // The record of the refusal says what the filter was answered.
        let (_, rec) = rx.try_recv().expect("the refusal is handed to be told");
        assert_eq!((rec.would, rec.sent, rec.validate()), (model::Verdict::Deny, sent, Ok(())), "{network}");
    };
    check("told", control::network::Verdict::Allow, model::Answer::Allow);
    check("on", control::network::Verdict::Drop, model::Answer::Deny);
}

/// The tripwire is charged on the answering path, so a telling queue with
/// no room never lets a refusal or a told destination go uncounted. Through
/// `network_handle`, the listener's own body, with a queue that never has
/// room: a script's refused fetch retried to another of the host's
/// addresses is one refusal, another host a second, each still charged
/// though none was told; an agent's told destinations counted apart, once
/// each however often retried, never as a refusal; and the telling not done
/// is counted.
#[test]
fn a_full_telling_queue_never_keeps_a_flow_from_the_tripwire() {
    let (tracker, claude, npm) = seeded_tracker();
    let applied = caught_up();
    let net = net(&tracker, &applied, &no_parent);
    let (tx, _rx) = std::sync::mpsc::sync_channel(0);
    let shared = net_shared(tx, 64);
    let handle = |line: &str| network_handle(&net, &shared, xpc::Request::Text(line));
    for (host, address) in [("evil.example.com", "198.51.100.9"), ("evil.example.com", "198.51.100.10"), ("evil.example.com", "198.51.100.9"), ("evil2.example.com", "198.51.100.9")] {
        assert_eq!(handle(&flow(npm, host, address)), control::network::Verdict::Drop);
    }
    for (host, address) in [("docs.example.com", "198.51.100.9"), ("docs.example.com", "198.51.100.10"), ("blog.example.com", "198.51.100.9")] {
        assert_eq!(handle(&flow(claude, host, address)), control::network::Verdict::Allow);
    }
    let session = |t| lock(&tracker).attribute(t, None).expect("in a session").session;
    let now = Instant::now();
    assert_eq!(lock(&shared.trips).refusals(&session(npm), now), 2, "every refusal charged, a retry once, though none was told");
    assert_eq!(lock(&shared.trips).told_count(&session(claude), now), 2, "every told destination counted, a retry once");
    assert_eq!(lock(&shared.trips).refusals(&session(claude), now), 0, "never as a refusal");
    assert_eq!(shared.counters.status(now).not_recorded, 7, "the telling dropped, counted");
}

/// The real path end to end. Asks answered by `network_handle`, handed
/// through the real queue to the real `net_tell_serve` on a thread of its
/// own, which tells them into a feed, a decision log and lines: every
/// refused or told flow recorded, each refusal a block, a told destination
/// one block however often reached, a listed destination and a flow outside
/// every session told nowhere; the trip the second different refusal makes
/// carried on its record; and a name with a newline in it never ends a line
/// early.
#[test]
fn a_sessions_flows_reach_the_feed_the_log_and_the_tripwire_through_the_real_queue() {
    let (tracker, claude, npm) = seeded_tracker();
    let applied = caught_up();
    let net = net(&tracker, &applied, &no_parent);
    let (tx, rx) = std::sync::mpsc::sync_channel(crate::net_tell::QUEUE);
    let shared = net_shared(tx, 2);
    let feed = Mutex::new(Feed::default());
    let written: Mutex<Vec<model::Record>> = Mutex::new(Vec::new());
    let lines: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let stop = AtomicBool::new(false);
    thread::scope(|s| {
        let (feed, written, lines, stop) = (&feed, &written, &lines, &stop);
        let teller = s.spawn(move || {
            let write = |r: model::Record| lock(written).push(r);
            let say = |l: String| lock(lines).push(l);
            net_tell_serve(stop, &rx, &NetSinks { feed, write: &write, say: &say }, crate::net_tell::Offered::default());
        });
        let handle = |line: &str| network_handle(&net, &shared, xpc::Request::Text(line));
        handle(&flow(npm, "evil.example.com", "198.51.100.9"));
        handle(&flow(npm, "evil.example.com", "198.51.100.10"));
        handle(&flow(npm, "evil2.example.com", "198.51.100.9"));
        handle(&flow(claude, "docs.example.com\nguardd: forged line", "198.51.100.9"));
        handle(&flow(claude, "docs.example.com\nguardd: forged line", "198.51.100.9"));
        handle(&flow(claude, "api.anthropic.com", "198.51.100.9"));
        handle(&flow(model::ProcessToken::for_test(9999, 1), "anything.example.com", "198.51.100.9"));
        assert!(wait_until(Instant::now() + Duration::from_secs(5), || lock(written).len() >= 5), "told within the bound");
        stop.store(true, Ordering::Relaxed);
        teller.join().unwrap();
    });
    let written = written.into_inner().unwrap();
    assert_eq!(written.len(), 5, "three refusals and two told flows; the listed and the outside flows not at all");
    assert!(written.iter().all(|r| r.rule.as_deref() == Some(policy::net::RULE) && r.validate().is_ok()));
    let tripped: Vec<_> = written.iter().filter(|r| !r.tripwire.is_empty()).collect();
    assert_eq!(tripped.len(), 1, "the second different host trips, the retry did not");
    assert_eq!(tripped[0].target, model::Target::Socket { path: "198.51.100.9:443 (evil2.example.com)".into(), alias_of: None });
    assert_eq!(lock(&feed).total(), 4, "each refusal a block, the told destination one");
    let lines = lines.into_inner().unwrap();
    assert_eq!(lines.len(), 5);
    assert!(lines.iter().all(|l| !l.contains('\n')), "{lines:?}");
    assert!(lines.iter().any(|l| l.contains("docs.example.com?guardd:?forged?line")), "{lines:?}");
    assert_eq!(shared.counters.status(Instant::now()).not_recorded, 0);
}

/// This test fails if `network_verdict` allows every ask it can read
/// whatever its session or destination. An install script's own
/// flow to a host its registry does not list must be dropped, not
/// allowed, so real judgement and such a stub are told apart by a
/// case that actually exercises the difference, not only by the
/// malformed-input cases both answer the same way.
#[test]
fn network_verdict_drops_a_sessions_flow_the_old_stub_would_have_allowed() {
    let (tracker, _claude, npm) = seeded_tracker();
    let dest = control::network::Destination { hostname: Some("evil.example.com".into()), address: "198.51.100.9".into(), port: Some(443) };
    let ask = control::network::Ask::new(npm.fields(), None, dest);
    let line = control::network::ask_line(&ask);
    assert_eq!(verdict_of(&tracker, &line), control::network::Verdict::Drop, "an install script's own flow to a host its registry does not list");
}

/// A scan stops at its time as well as at its entries, and says so: a
/// slow disk cannot hold a reply past its deadline.
#[test]
fn a_scan_stops_at_its_time_limit_and_says_it_was_cut_short() {
    let dir = std::env::temp_dir().join(format!("scan-test-{}", std::process::id()));
    fs::create_dir_all(dir.join("sub")).unwrap();
    for n in 0..5 {
        fs::write(dir.join(format!("f{n}")), "x").unwrap();
    }
    let mut ix = policy::Index::default();

    // Plenty of entries and time: the scan finishes, its six entries
    // and its two folders opened each taking one.
    let mut scan = Scan::new(100, Some(Instant::now() + Duration::from_secs(60)));
    scan_folder(&dir, &mut ix, &mut scan, 0);
    assert!(!scan.cut_short);
    assert_eq!(scan.entries, 100 - 8);

    // Its time already passed: it takes nothing.
    let mut scan = Scan::new(100, Some(Instant::now()));
    scan_folder(&dir, &mut ix, &mut scan, 0);
    assert!(scan.cut_short);
    assert_eq!(scan.entries, 100);

    // Too few entries: it stops part way.
    let mut scan = Scan::new(2, None);
    scan_folder(&dir, &mut ix, &mut scan, 0);
    assert!(scan.cut_short);
    assert_eq!(scan.entries, 0);

    let _ = fs::remove_dir_all(&dir);
}

/// A late message the fail-closed path answers is known to reach a decoy,
/// by its file, by its path or as a folder holding one, at either end, so
/// that its touch is recorded as one the watchdog answered is; nothing else
/// is, and with nothing watched no message is.
#[test]
fn a_late_message_that_reaches_a_decoy_is_known_as_one() {
    use policy::canary::{Kind, Watched};
    let mut ix = policy::Index::default();
    let env = "/Users/e2/.config/qorvel/.env";
    assert!(!decoy_reached(&ix, &[((1, 7), env.into(), false)]), "nothing watched");
    ix.set_canaries(vec![Watched { id: "0123456789abcdef".into(), kind: Kind::Env, path: env.into(), dev: 1, ino: 7, digest: None }]);
    assert!(decoy_reached(&ix, &[((1, 7), "/Users/e2/elsewhere".into(), false)]), "by its file");
    assert!(decoy_reached(&ix, &[((9, 9), env.into(), false)]), "by its path");
    assert!(decoy_reached(&ix, &[((9, 9), "/Users/e2/.config/qorvel".into(), true)]), "a folder holding it");
    assert!(!decoy_reached(&ix, &[((9, 9), "/Users/e2/.config/qorvel".into(), false)]), "that path, not a folder, holds nothing");
    assert!(!decoy_reached(&ix, &[((1, 8), "/Users/e2/.config/other/.env".into(), false), ((2, 7), "/tmp/x".into(), true)]));
    assert!(decoy_reached(&ix, &[((2, 7), "/tmp/x".into(), false), ((1, 7), "/tmp/y".into(), false)]), "either end");
}

/// libbsm's accessors read the raw token in the order model writes it,
/// so a token's written fields are the raw token's, its key agrees with
/// Endpoint Security's pid and pidversion, and its users with its ids.
#[test]
fn tokens_convert_in_libbsm_order() {
    let t = es_token([1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(model_token(&t), model::ProcessToken::from_fields([1, 2, 3, 4, 5, 6, 7, 8]));
    assert_eq!(model_token(&t).fields(), [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(model_token(&t).key, model::ProcessKey { pid: t.pid() as u32, generation: t.pidversion() as u32 });
    assert_eq!((model_token(&t).users.euid, model_token(&t).users.auid), (t.euid(), t.auid()));
    // Each field alone lands in the same place on both sides.
    for i in 0..8 {
        let mut one = [0; 8];
        one[i] = 0x8000_0000 | i as u32;
        assert_eq!(model_token(&es_token(one)).fields(), one, "field {i}");
    }
}

#[test]
fn signed_fields_keep_their_bits() {
    let max = [u32::MAX; 8];
    assert_eq!(model_token(&es_token(max)), model::ProcessToken::from_fields(max));
    assert_eq!(model_token(&es_token(max)).fields(), max);
}

/// R-033 only adds: with the rule off the list is what it was, in its
/// order, and with it on the same list holds the events more, the task
/// control port, suspension and the task read port, then the three
/// notices, and only with the boundary, which every other decision here
/// needs too.
#[test]
fn the_other_process_events_are_added_to_what_was_subscribed_and_take_none_away() {
    use policy::footholds::Setting::{Off, Refused, Told};
    let off = cli::OtherProcess { setting: Off, read_port: Off };
    // What it held before, in full, is `subscriptions_follow_the_exec_choice`'s frozen list.
    let before = subscriptions(ExecEvents::Auth, true, off);
    assert_eq!(before.len(), 4 + 20);
    for settings in [cli::OtherProcess::default(), cli::OtherProcess { setting: Told, read_port: Told }, cli::OtherProcess { setting: Refused, read_port: Refused }] {
        let now = subscriptions(ExecEvents::Auth, true, settings);
        assert_eq!(now[..before.len()], before[..], "everything it held, in its order, {settings:?}");
        assert_eq!(
            now[before.len()..],
            [
                es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK,
                es_event_type_t::ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME,
                es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK_READ,
                es_event_type_t::ES_EVENT_TYPE_NOTIFY_TRACE,
                es_event_type_t::ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE,
                es_event_type_t::ES_EVENT_TYPE_NOTIFY_SIGNAL,
            ],
            "{settings:?}"
        );
    }
    let read_off = subscriptions(ExecEvents::Auth, true, cli::OtherProcess { setting: Refused, read_port: Off });
    assert_eq!(
        read_off[before.len()..],
        [
            es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK,
            es_event_type_t::ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_TRACE,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_SIGNAL,
        ]
    );
    for exec in [ExecEvents::Auth, ExecEvents::Notify] {
        assert_eq!(
            subscriptions(exec, false, cli::OtherProcess::default()),
            subscriptions(exec, false, off),
            "without the boundary the rule subscribes to nothing"
        );
    }
}

#[test]
fn subscriptions_follow_the_exec_choice() {
    let off = cli::OtherProcess { setting: policy::footholds::Setting::Off, read_port: policy::footholds::Setting::Off };
    // AUTH_EXEC decides; NOTIFY_EXEC commits each exec that happens.
    assert_eq!(
        subscriptions(ExecEvents::Auth, false, off),
        [
            es_event_type_t::ES_EVENT_TYPE_AUTH_EXEC,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXEC,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_FORK,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXIT,
        ]
    );
    assert_eq!(
        subscriptions(ExecEvents::Notify, false, off),
        [
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXEC,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_FORK,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXIT,
        ]
    );
    let with_open = subscriptions(ExecEvents::Auth, true, off);
    assert_eq!(
        with_open[4..],
        [
            es_event_type_t::ES_EVENT_TYPE_AUTH_OPEN,
            es_event_type_t::ES_EVENT_TYPE_AUTH_LINK,
            es_event_type_t::ES_EVENT_TYPE_AUTH_RENAME,
            es_event_type_t::ES_EVENT_TYPE_AUTH_CLONE,
            es_event_type_t::ES_EVENT_TYPE_AUTH_EXCHANGEDATA,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_CLONE,
            es_event_type_t::ES_EVENT_TYPE_AUTH_UIPC_CONNECT,
            es_event_type_t::ES_EVENT_TYPE_AUTH_UIPC_BIND,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_UIPC_BIND,
            es_event_type_t::ES_EVENT_TYPE_AUTH_CREATE,
            es_event_type_t::ES_EVENT_TYPE_AUTH_TRUNCATE,
            es_event_type_t::ES_EVENT_TYPE_AUTH_COPYFILE,
            es_event_type_t::ES_EVENT_TYPE_AUTH_UNLINK,
            es_event_type_t::ES_EVENT_TYPE_AUTH_SETATTRLIST,
            es_event_type_t::ES_EVENT_TYPE_AUTH_MOUNT,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_MOUNT,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_UNMOUNT,
            es_event_type_t::ES_EVENT_TYPE_AUTH_REMOUNT,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGIN,
            es_event_type_t::ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGOUT,
        ]
    );
}

/// The fail-closed path refuses whatever the normal path could: a rename
/// over a known file, an exchange with one, a pending clone, and a folder
/// moved where protected files live.
#[test]
fn a_late_write_of_a_file_that_runs_code_later_is_refused() {
    for p in ["/Users/e2/.zshrc", "/Users/e2/w/.git/hooks/pre-commit", "/Library/LaunchDaemons/com.example.x.plist"] {
        assert!(late_planted(p, &|| false), "{p}");
    }
    // A name APFS folds, installed code and the newer files, whoever writes
    // them, as the normal path could refuse them.
    for p in [
        "/Users/e2/.zſhenv",
        "/opt/homebrew/Cellar/node/24.1.0/bin/node",
        "/Users/e2/Library/Python/3.13/lib/python/site-packages/x.pth",
        "/Users/e2/.ssh/config",
        "/Users/e2/w/.npmrc",
    ] {
        assert!(late_planted(p, &|| false), "{p}");
    }
    assert!(late_put("/opt/homebrew/lib/node_modules", true, &|| false) && late_put("/Users/e2/Library/LaunchAgentſ", true, &|| false));
    // Guard's own are self-protection's; other files are no one's.
    for p in ["/Library/LaunchDaemons/local.guard.guardd.plist", "/Users/e2/w/src/main.rs", "/Users/e2/w/.git/hooks/x.sample"] {
        assert!(!late_planted(p, &|| false), "{p}");
    }
}

#[test]
fn a_late_move_or_open_is_refused_whenever_the_normal_path_could_refuse_it() {
    let aws = "/Users/e2/.aws/credentials";
    let p = policy::protected(aws).unwrap();
    let mut index = policy::Index::default();
    index.note(1, 42, p, aws);
    let ix = &mut Some(&mut index);
    let plain = ("/tmp/a", (1, 7));
    // Neither end protected, nor known.
    assert!(!late_move_refused(ix, plain, ("/tmp/b", None), false, &|| true));
    assert!(!late_move_refused(ix, plain, ("/tmp/b", Some((1, 8))), false, &|| true));
    // A rename over a protected file known by inode, or an exchange
    // with one: only the destination gives it away.
    assert!(late_move_refused(ix, plain, ("/tmp/b", Some((1, 42))), false, &|| true));
    // A source known by inode under another name.
    assert!(late_move_refused(ix, ("/tmp/c", (1, 42)), ("/tmp/d", None), false, &|| true));
    // A folder moved to where protected files live.
    assert!(late_move_refused(ix, ("/tmp/dir", (1, 9)), ("/Users/e2", None), true, &|| true));
    assert!(!late_move_refused(ix, ("/tmp/dir", (1, 9)), ("/tmp/dir2", None), true, &|| true));
    // A clone allowed earlier and not yet seen by inode.
    ix.as_deref_mut().unwrap().expect_clone("/Users/e2/work/copy", p, aws);
    assert!(late_move_refused(ix, ("/Users/e2/work/copy", (1, 50)), ("/tmp/e", None), false, &|| true));
    ix.as_deref_mut().unwrap().expect_clone("/Users/e2/work/copy2", p, aws);
    assert!(late_file_refused(ix, "/Users/e2/work/copy2", (1, 51), policy::protected, &|| false));
    assert!(late_file_refused(ix, aws, (1, 60), policy::protected, &|| false));
    assert!(!late_file_refused(ix, "/Users/e2/notes.txt", (1, 61), policy::protected, &|| false));
    for private in ["/Users/e2/Library/Mail/V10/MailData/Envelope Index", "/Users/e2/Library/Messages/chat.db"] {
        let late = |shown: bool| late_file_refused(&mut None, private, (1, 62), policy::protected, &|| shown);
        assert_eq!((late(false), late(true)), (false, true), "{private}: the developer's own app is let through, a session is not");
        assert_eq!(known_by_inode(private), None, "{private}");
    }
    assert!(known_by_inode("/Users/e2/.msmtprc").is_some() && known_by_inode(aws).is_some());
    for (at, outside) in [("/Users/e2/Maildir/1.M1.host", false), ("/Users/e2/.aws/x", true)] {
        assert_eq!((late_link_in(at, &|| false), late_link_in(at, &|| true)), (outside, true), "{at}: a link made late");
    }
    // Without the index, which the watchdog could not have in time, only
    // paths are judged.
    let none = &mut None;
    assert!(late_file_refused(none, aws, (1, 60), policy::protected, &|| false));
    assert!(!late_move_refused(none, ("/tmp/c", (1, 42)), ("/tmp/d", None), false, &|| true));
}

/// The files that run code later at fixed places in a home are noted
/// by inode at start, so another name made for one earlier, such as a
/// hard link, stands for it. A write reaching it so is judged as a write
/// to it on the normal path, and refused on the late one.
#[test]
fn a_file_that_runs_code_later_is_known_by_inode_under_another_name() {
    for f in PLANTED_AT_START {
        let p = policy::persist::planted(&format!("/Users/e2/{f}")).unwrap_or_else(|| panic!("{f}"));
        assert!(!p.project_relative && !p.on_path, "{f}");
    }
    let home = std::env::temp_dir().join(format!("planted-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&home);
    for dir in ["Library/LaunchAgents", ".ssh", "work"] {
        fs::create_dir_all(home.join(dir)).unwrap();
    }
    for f in [".zshrc", ".ssh/authorized_keys", ".ssh/authorized_keys2", "Library/LaunchAgents/com.example.x.plist", "work/elsewhere"] {
        fs::write(home.join(f), "x").unwrap();
    }
    fs::hard_link(home.join(".zshrc"), home.join("work/zshrc-link")).unwrap();
    fs::hard_link(home.join(".ssh/authorized_keys2"), home.join("work/keys2-link")).unwrap();
    fs::hard_link(home.join("Library/LaunchAgents/com.example.x.plist"), home.join("work/plist-link")).unwrap();
    std::os::unix::fs::symlink(home.join("work/elsewhere"), home.join(".gitconfig")).unwrap();
    let id = |p: &str| fs::symlink_metadata(home.join(p)).map(|m| (m.dev(), m.ino())).unwrap();
    let place = |p: &str| home.join(p).to_str().unwrap().to_owned();
    let mut ix = policy::Index::default();
    note_planted(&home, &mut ix, &mut Scan::new(100, None));
    let at = |ix: &policy::Index, p: &str| ix.planted_at(id(p).0, id(p).1).map(str::to_owned);
    assert_eq!(at(&ix, "work/zshrc-link"), Some(place(".zshrc")));
    assert_eq!(at(&ix, "work/plist-link"), Some(place("Library/LaunchAgents/com.example.x.plist")));
    assert_eq!(at(&ix, ".ssh/authorized_keys"), Some(place(".ssh/authorized_keys")));
    // sshd's second keys file, which Linux's sshd reads by default, is
    // held as the first is, and a name made for it before the start
    // stands for it.
    assert_eq!(at(&ix, ".ssh/authorized_keys2"), Some(place(".ssh/authorized_keys2")));
    assert_eq!(at(&ix, "work/keys2-link"), Some(place(".ssh/authorized_keys2")));
    // A symbolic link's own inode is not what a write reaches; and a scan
    // with no home owner to follow links for notes no target.
    assert_eq!((at(&ix, ".gitconfig"), at(&ix, "work/elsewhere")), (None, None));
    assert!(ix.is_empty(), "no credential is noted");
    // With the scan's budget spent, the fixed places are still noted.
    let mut spent = policy::Index::default();
    note_planted(&home, &mut spent, &mut Scan::new(0, None));
    assert_eq!(at(&spent, "work/zshrc-link"), Some(place(".zshrc")));
    assert_eq!(at(&spent, "work/plist-link"), None);
    let _ = fs::remove_dir_all(&home);

    // Judged at the place noted, a write or a truncate from a session is
    // refused; by the other name's path alone it would not be.
    let mut index = policy::Index::default();
    index.note_planted(1, 5, "/Users/e2/.zshrc");
    let l = layers();
    let agent = session(model::AgentKind::ClaudeCode, "1.1");
    let profile = index.planted_at(1, 5).unwrap().to_owned();
    let deny = (Verdict::Deny, Some("R-013"));
    assert_eq!(verdict(planting(&l, policy::Decision::ALLOW, &profile, false, Some(&agent), &NONE)), deny);
    assert_eq!(verdict(planting(&l, policy::Decision::ALLOW, "/Users/e2/work/app/zshrc-link", false, Some(&agent), &NONE)), (Verdict::Allow, None));
    let truncated = change_layers(&l, EventKind::AuthTruncate, &profile, false, None, Some(&agent), &NONE, &[]);
    assert_eq!(verdict(truncated), deny);
    // Late, under any name, whoever asks; without the index, by path alone.
    let ix = &mut Some(&mut index);
    assert!(late_planted_alias(ix, (1, 5), &|| false));
    assert!(!late_planted_alias(ix, (1, 6), &|| false));
    assert!(!late_planted_alias(&None, (1, 5), &|| false));
}

/// A profile or credential that is a dotfile manager's symbolic link is
/// noted by its target too, when the home's owner owns the target: a
/// write-open of the target under its own path is then a write to the
/// profile, and an open of it a read of the credential. No target is
/// followed for another owner, to a folder, by a scan with no home owner,
/// or past the scan's budget, which each link followed draws on.
#[test]
fn a_dotfile_link_is_noted_by_its_target() {
    let dir = std::env::temp_dir().join(format!("dotfile-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    for d in ["dotfiles/aws", "home/.aws"] {
        fs::create_dir_all(dir.join(d)).unwrap();
    }
    for f in ["dotfiles/zshrc", "dotfiles/aws/credentials"] {
        fs::write(dir.join(f), "x").unwrap();
    }
    for (target, link) in [("dotfiles/zshrc", "home/.zshrc"), ("dotfiles/aws/credentials", "home/.aws/credentials"), ("dotfiles", "home/.bashrc")] {
        std::os::unix::fs::symlink(dir.join(target), dir.join(link)).unwrap();
    }
    let owner = fs::metadata(&dir).unwrap().uid();
    let id = |p: &str| fs::metadata(dir.join(p)).map(|m| (m.dev(), m.ino())).unwrap();
    let (zshrc, creds, folder) = (id("dotfiles/zshrc"), id("dotfiles/aws/credentials"), id("dotfiles"));
    let following = |entries: usize, owner: u32| Scan { links_of: Some(owner), ..Scan::new(entries, None) };
    let note = |ix: &mut policy::Index, scan: &mut Scan| {
        note_planted_file(ix, &dir.join("home/.zshrc"), "/Users/e2/.zshrc", scan);
        note_planted_file(ix, &dir.join("home/.bashrc"), "/Users/e2/.bashrc", scan);
        note_file(ix, &dir.join("home/.aws/credentials"), "/Users/e2/.aws/credentials", policy::AWS, scan);
    };
    let mut ix = policy::Index::default();
    let mut scan = following(100, owner);
    note(&mut ix, &mut scan);
    assert_eq!(scan.entries, 97, "each link followed takes an entry");
    assert_eq!(ix.planted_at(folder.0, folder.1), None, "a link to a folder");

    // The profile's target written under its own path, as on_open
    // judges a write-open: by its path alone it would pass.
    let l = layers();
    let agent = session(model::AgentKind::ClaudeCode, "1.1");
    let target = dir.join("dotfiles/zshrc").to_str().unwrap().to_owned();
    assert_eq!(verdict(planting(&l, policy::Decision::ALLOW, &target, false, Some(&agent), &NONE)), (Verdict::Allow, None));
    let at = ix.planted_at(zshrc.0, zshrc.1).map(str::to_owned);
    assert_eq!(at.as_deref(), Some("/Users/e2/.zshrc"));
    let written = planting(&l, policy::Decision::ALLOW, at.as_deref().unwrap_or(&target), false, Some(&agent), &NONE);
    assert_eq!(verdict(written), (Verdict::Deny, Some("R-013")));

    // The credential's target opened under its own path, as on_open
    // judges a read: not protected by its path, known by its inode.
    let target = dir.join("dotfiles/aws/credentials").to_str().unwrap().to_owned();
    assert_eq!(policy::protected(&target), None);
    let (p, at) = ix.recognise(creds.0, creds.1, &target).unwrap();
    assert_eq!(at, "/Users/e2/.aws/credentials");
    let d = policy::decide_open_access(Some(p), Some(&agent), &NONE, &[], false);
    assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-001")));

    for mut scan in [following(100, owner.wrapping_add(1)), Scan::new(100, None), following(0, owner)] {
        let mut ix = policy::Index::default();
        note(&mut ix, &mut scan);
        assert_eq!((ix.planted_at(zshrc.0, zshrc.1), ix.lookup(creds.0, creds.1)), (None, None));
    }
    let _ = fs::remove_dir_all(&dir);
}

/// A copy over an existing file is judged by its inode as well as its
/// path: over another name for a credential it rewrites the credential,
/// and over another name for a profile it writes the profile. An unlink
/// plants nothing, an agent socket noted by inode is no credential, and
/// a create reaches nothing that exists.
#[test]
fn a_copy_over_another_name_is_judged_by_inode_as_well_as_path() {
    use EventKind::{AuthCopyfile, AuthCreate, AuthUnlink};
    let mut ix = policy::Index::default();
    ix.note(1, 42, policy::AWS, "/Users/e2/.aws/credentials");
    ix.note(1, 43, policy::AGENT_SOCKET, "/Users/e2/.ssh/agent/s.1");
    ix.note_planted(1, 5, "/Users/e2/.zshrc");
    let l = layers();
    let agent = session(model::AgentKind::ClaudeCode, "1.1");
    let judge = |ix: &mut policy::Index, path: &str, id: (u64, u64)| {
        let (protected, _, at) = reached(ix, AuthCopyfile, path, id);
        verdict(change_layers(&l, AuthCopyfile, at.as_deref().unwrap_or(path), false, protected, Some(&agent), &NONE, &[]))
    };
    let aws = (Some(policy::AWS), Some("/Users/e2/.aws/credentials".to_owned()), None);
    assert_eq!(reached(&mut ix, AuthCopyfile, "/Users/e2/work/app/c", (1, 42)), aws);
    assert_eq!(judge(&mut ix, "/Users/e2/work/app/c", (1, 42)), (Verdict::Deny, Some("R-001")));
    assert_eq!(judge(&mut ix, "/Users/e2/.aws/credentials", (1, 99)), (Verdict::Deny, Some("R-001")), "by its path");
    assert_eq!(judge(&mut ix, "/Users/e2/work/app/zshrc-link", (1, 5)), (Verdict::Deny, Some("R-013")));
    assert_eq!(judge(&mut ix, "/Users/e2/work/app/notes.txt", (1, 7)), (Verdict::Allow, None));
    assert_eq!(reached(&mut ix, AuthCopyfile, "/Users/e2/work/app/s", (1, 43)).0, None);
    assert_eq!(reached(&mut ix, AuthUnlink, "/Users/e2/work/app/zshrc-link", (1, 5)).2, None);
    assert_eq!(reached(&mut ix, AuthCreate, "/Users/e2/.aws/credentials", (1, 42)), (None, None, None));
    // The copy's refusal says what it was.
    let d = change_layers(&l, AuthCopyfile, "/Users/e2/work/app/c", false, Some(policy::AWS), Some(&agent), &NONE, &[]).0;
    assert_eq!(d.reason, "protected credential file copied over from an agent session");
}

/// The layers with three sessions, each with the project
/// /Users/e2/work/app.
fn layers() -> Layers {
    let l = Layers {
        agent_roots: Vec::new(),
        self_protects: true,
        projects: Mutex::new(policy::persist::Projects::default()),
        trees: Mutex::default(),
        bulk: Mutex::default(),
        slow: Mutex::default(),
        wide: Mutex::default(),
        own_projects: Arc::default(),
        markers_removed: Mutex::new(policy::bulk::Removed::default()),
        renames: Mutex::default(),
        servers: Mutex::new(policy::outside::Servers::default()),
        places: Mutex::new(policy::outside::Places::default()),
        accounts: Mutex::new(HashSet::new()),
        told: Mutex::new(policy::persist::Told::default()),
        told_weekly: Arc::default(),
        volumes: others::State::default(),
        session_root: policy::elevate::DEFAULT,
        path_lookalike: policy::footholds::Setting::Refused,
        commands: None,
        disguise: None,
        reached: Mutex::default(),
        saved: Mutex::default(),
        unmarked: Mutex::default(),
        traces: policy::footholds::Setting::Refused,
    };
    for s in ["1.1", "2.2", "3.3"] {
        lock(&l.projects).note(s, "/Users/e2/work/app", SystemTime::now());
    }
    l
}

fn session(kind: model::AgentKind, session: &str) -> AgentTag {
    AgentTag {
        kind,
        session: session.into(),
        root_token: model::ProcessToken::for_test(1, 1),
        outer: None,
    }
}

/// A session opening a file named for a
/// catalogued service queues its slug; nothing outside a session, and
/// nothing outside the catalogue, ever does.
#[test]
fn notice_open_queues_a_catalogued_basename_only_from_a_session() {
    let tag = session(model::AgentKind::ClaudeCode, "1.1");
    let noticed = Mutex::new(policy::canary::Noticed::default());
    notice_open(&noticed, Some(&tag), "/Users/e2/project/stripe_client.py");
    assert_eq!(lock(&noticed).drain(), vec!["stripe".to_owned()]);

    notice_open(&noticed, Some(&tag), "/Users/e2/project/heroku_client.py");
    assert!(lock(&noticed).drain().is_empty(), "heroku is not in the catalogue");

    notice_open(&noticed, None, "/Users/e2/project/stripe_client.py");
    assert!(lock(&noticed).drain().is_empty(), "nothing outside a session is ever read for this");

    // A basename naming two catalogued services queues both, not only the
    // last of the two.
    notice_open(&noticed, Some(&tag), "/Users/e2/project/stripe_postgres_sync.py");
    assert_eq!(lock(&noticed).drain(), vec!["stripe".to_owned(), "postgres".to_owned()]);
}

/// As above, from an exec's environment keys, never their values.
#[test]
fn notice_exec_queues_a_catalogued_credential_shaped_key_only_from_a_session() {
    let tag = session(model::AgentKind::ClaudeCode, "1.1");
    let noticed = Mutex::new(policy::canary::Noticed::default());
    let env = [OsStr::new("STRIPE_API_SECRET=sk_live_whatever"), OsStr::new("HOME=/Users/e2")];
    notice_exec(&noticed, Some(&tag), env);
    assert_eq!(lock(&noticed).drain(), vec!["stripe".to_owned()]);

    notice_exec(&noticed, None, env);
    assert!(lock(&noticed).drain().is_empty(), "nothing outside a session is ever read for this");
}

fn watched_secret(id: &str, value: &str) -> (policy::canary::Watched, String) {
    (policy::canary::Watched { id: id.into(), kind: policy::canary::Kind::Env, path: format!("/Users/e2/.config/velmora/{id}.env"), dev: 1, ino: 2, digest: None }, value.into())
}

/// The "use" signal matches a decoy's own secret value whole, in an
/// argument or in the environment, never its name alone, which
/// `notice_exec` already covers; outside a session, or with no
/// secret-bearing decoy watched, nothing is read.
#[test]
fn secret_exec_matches_a_decoys_value_in_argv_or_env_only_from_a_session() {
    let tag = session(model::AgentKind::ClaudeCode, "1.1");
    let canaries = Mutex::new(crate::canaries::State { secrets: vec![watched_secret("aws1", "AKIAABCDEFGHIJKLMNOP")], ..crate::canaries::State::default() });
    let args = [OsStr::new("aws"), OsStr::new("--key=AKIAABCDEFGHIJKLMNOP")];
    let no_args: [&OsStr; 0] = [];
    let env = [OsStr::new("HOME=/Users/e2")];

    let m = secret_exec(&canaries, Some(&tag), args, env);
    assert_eq!(m.map(|w| w.id), Some("aws1".to_owned()), "the value, whole, inside a longer argument");

    assert!(secret_exec(&canaries, None, args, env).is_none(), "nothing outside a session is ever read for this");

    let name_only = [OsStr::new("AWS_ACCESS_KEY_ID=not_the_real_value")];
    assert!(secret_exec(&canaries, Some(&tag), no_args, name_only).is_none(), "the credential's own name, with no matching value, never matches (unlike notice_exec)");

    let value_in_env = [OsStr::new("AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP")];
    let m = secret_exec(&canaries, Some(&tag), no_args, value_in_env);
    assert_eq!(m.map(|w| w.id), Some("aws1".to_owned()), "the value in the environment, not only on the command line");

    let empty = Mutex::new(crate::canaries::State::default());
    assert!(secret_exec(&empty, Some(&tag), args, env).is_none(), "with no secret-bearing decoy watched, nothing of the exec is read");
}

/// The matched decoy's identifier is all `secret_exec` ever returns;
/// nothing downstream of it, from `crate::canaries::touched` on, is
/// ever given the secret value itself, so it can never reach a record
/// or a log line through this signal.
#[test]
fn secret_exec_never_returns_the_value_it_matched() {
    let tag = session(model::AgentKind::ClaudeCode, "1.1");
    let secret = "sk_live_do_not_log_me_0123456789";
    let canaries = Mutex::new(crate::canaries::State { secrets: vec![watched_secret("stripe1", secret)], ..crate::canaries::State::default() });
    let arg = format!("--key={secret}");
    let args = [OsStr::new(&arg)];
    let no_env: [&OsStr; 0] = [];
    let watched = secret_exec(&canaries, Some(&tag), args, no_env).expect("matched");
    assert_eq!(watched.id, "stripe1");
    assert_ne!(watched.id, secret);
    assert_ne!(watched.path, secret);
    let debug = format!("{watched:?}");
    assert!(!debug.contains(secret), "{debug}");
}

/// The budget is one bound across every argument and environment entry
/// together, not each entry's own share alone, so many small entries can
/// still exhaust it; a secret value placed past the budget is missed, the
/// stated trade for a bounded cost whatever the entry count. Within the
/// budget, a match among many ordinary entries is still found.
#[test]
fn secret_exec_bounds_the_total_scanned_across_every_entry_not_each_ones_own_share() {
    let tag = session(model::AgentKind::ClaudeCode, "1.1");
    let secret = "sk_live_total_budget_test_0123456789";
    let canaries = Mutex::new(crate::canaries::State { secrets: vec![watched_secret("stripe1", secret)], ..crate::canaries::State::default() });
    let filler = "x".repeat(200);
    let no_args: [&OsStr; 0] = [];

    // Many ordinary entries, well within the budget, then the real
    // value: still found.
    let mut early: Vec<OsString> = (0..5).map(|i| OsString::from(format!("FILLER_{i}={filler}"))).collect();
    early.push(OsString::from(format!("DECOY_USE_TEST={secret}")));
    let early_refs: Vec<&OsStr> = early.iter().map(OsString::as_os_str).collect();
    assert_eq!(secret_exec(&canaries, Some(&tag), no_args, early_refs).map(|w| w.id), Some("stripe1".to_owned()), "within the total budget, still matched");

    // Enough ordinary entries beforehand to exhaust the total budget
    // (65,536 bytes) before the real value's own entry is ever
    // reached: missed, the bound's own stated cost.
    let mut late: Vec<OsString> = (0..400).map(|i| OsString::from(format!("FILLER_{i}={filler}"))).collect();
    late.push(OsString::from(format!("DECOY_USE_TEST={secret}")));
    let late_refs: Vec<&OsStr> = late.iter().map(OsString::as_os_str).collect();
    assert!(secret_exec(&canaries, Some(&tag), no_args, late_refs).is_none(), "past the total budget, a real value is missed, as documented");
}

/// A real Claude Code session's own environment is already about 4 KiB
/// before anything else is appended, so a budget of that same size would
/// miss a real decoy value read after the rest of it (`aws s3 ls
/// s3://example-bucket/reports/` with a 4,073-byte environment, say). Built
/// here from entries of realistic shapes and sizes (a model name, a long
/// system prompt excerpt, PATH, common Claude Code and shell variables)
/// summing past 4 KiB before the real value's own entry, which must still
/// be found.
#[test]
fn secret_exec_finds_a_decoy_in_a_realistic_sized_claude_code_environment() {
    let tag = session(model::AgentKind::ClaudeCode, "1.1");
    let secret = "AKIAREALISTICDECOYVALUE01";
    let canaries = Mutex::new(crate::canaries::State { secrets: vec![watched_secret("aws1", secret)], ..crate::canaries::State::default() });
    let no_args: [&OsStr; 0] = [];
    let mut env: Vec<OsString> = vec![
        OsString::from("PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/opt/homebrew/sbin"),
        OsString::from("HOME=/Users/e2"),
        OsString::from("SHELL=/bin/zsh"),
        OsString::from("TERM=xterm-256color"),
        OsString::from("LANG=en_US.UTF-8"),
        OsString::from("CLAUDE_CODE_ENTRYPOINT=cli"),
        OsString::from("ANTHROPIC_MODEL=claude-opus-5-20261101"),
        OsString::from(format!("CLAUDE_SYSTEM_PROMPT_EXCERPT={}", "x".repeat(2500))),
        OsString::from(format!("CLAUDE_CONFIG_DIR={}", "/Users/e2/.claude".to_owned() + &"/subdir".repeat(40))),
        OsString::from(format!("npm_config_prefix={}", "/usr/local".to_owned() + &"/x".repeat(600))),
        OsString::from("SESSION_ID=100.1"),
    ];
    let total: usize = env.iter().map(|e| e.len()).sum();
    assert!(total > 4096, "the environment built here must itself be past the old, too-small budget: {total} bytes");
    env.push(OsString::from(format!("AWS_ACCESS_KEY_ID={secret}")));
    let refs: Vec<&OsStr> = env.iter().map(OsString::as_os_str).collect();
    assert_eq!(secret_exec(&canaries, Some(&tag), no_args, refs).map(|w| w.id), Some("aws1".to_owned()), "a decoy value after a realistic ~4 KiB environment must still be found");
}

fn ends<'a>(event: EventKind, source: &'a str, destination: &'a str, folder: bool, symlink: bool, other_names: bool) -> Ends<'a> {
    Ends { event, source, destination, folder, symlink, other_names }
}

const NONE: policy::Code<'static> = policy::Code::UNKNOWN;

fn verdict(d: (policy::Decision, bool)) -> (Verdict, Option<&'static str>) {
    (d.0.would, d.0.rule)
}

/// A folder renamed or cloned, or a symbolic link made or renamed,
/// where it puts files that run code later in place is judged as a write
/// to each; a plain file of that name is not.
#[test]
fn a_folder_or_symbolic_link_put_in_place_from_a_session_is_judged_by_what_it_holds() {
    use EventKind::{AuthClone, AuthCreate, AuthRename};
    let l = layers();
    let script = session(model::AgentKind::InstallScript, "1.1");
    let agent = session(model::AgentKind::Codex, "2.2");
    let allow = policy::Decision::ALLOW;
    let deny = (Verdict::Deny, Some("R-013"));
    let told = (Verdict::Log, Some("R-013"));
    for (to, for_agent) in [
        ("/Users/e2/Library/LaunchAgents", deny),
        ("/Users/e2/work/other/.git/hooks", deny),
        ("/Users/e2/.config/git", deny),
        ("/Users/e2/.config/fish", deny),
        ("/Users/e2/work/other/.claude", deny),
        // A folder above one renamed over it.
        ("/Users/e2/.config", deny),
        ("/Users/e2/work/other/.git", deny),
        // Inside the agent's own project.
        ("/Users/e2/work/app/.git/hooks", told),
        ("/Users/e2/work/app/.claude", told),
    ] {
        let folder = ends(AuthRename, "/private/tmp/x", to, true, false, false);
        let link = ends(AuthRename, "/private/tmp/l", to, false, true, false);
        let clone = ends(AuthClone, "/private/tmp/x", to, true, false, false);
        // A link in place of the folder of git's saved logins is theirs.
        let by = |symlink, want| if to.ends_with("/.config/git") && symlink { (Verdict::Deny, Some("R-004")) } else { want };
        for e in [&folder, &link, &clone] {
            let of = |want| by(e.symlink, want);
            assert_eq!(verdict(move_layers(&l, allow, e, Some(&script), &NONE, &[])), of(deny), "script: {to}");
            assert_eq!(verdict(move_layers(&l, allow, e, Some(&agent), &NONE, &[])), of(for_agent), "agent: {to}");
            assert_eq!(move_layers(&l, allow, e, None, &NONE, &[]).0.rule, None, "developer: {to}");
            assert!(late_ends_refused(e, &|| false), "late: {to}");
        }
        assert_eq!(verdict(change_layers(&l, AuthCreate, to, true, None, Some(&script), &NONE, &[])), by(true, deny), "symlink: {to}");
        assert_eq!(verdict(change_layers(&l, AuthCreate, to, true, None, Some(&agent), &NONE, &[])), by(true, for_agent), "symlink: {to}");
        // A plain file renamed to that name, or a folder made there,
        // puts nothing in place.
        let plain = ends(AuthRename, "/private/tmp/f", to, false, false, false);
        assert_eq!(move_layers(&l, allow, &plain, Some(&script), &NONE, &[]), (allow, true), "{to}");
        assert!(!late_ends_refused(&plain, &|| false), "{to}");
        assert_eq!(change_layers(&l, AuthCreate, to, false, None, Some(&script), &NONE, &[]), (allow, true), "{to}");
    }
    // An exchange, or a swap reported as one, puts each end at the
    // other's place: judged at both.
    for (a, b) in [("/private/tmp/x", "/Users/e2/Library/LaunchAgents"), ("/Users/e2/Library/LaunchAgents", "/private/tmp/x")] {
        let swap = ends(EventKind::AuthExchangedata, a, b, true, false, false);
        assert_eq!(verdict(move_layers(&l, allow, &swap, Some(&agent), &NONE, &[])), deny, "{a} <-> {b}");
        assert!(late_ends_refused(&swap, &|| false), "late: {a} <-> {b}");
    }
}

/// A hard link from a shell profile gives it a name to be written
/// by, and a rename takes it, or a folder of startup items, away: each
/// is judged as a write to it. A clone leaves it as it was.
#[test]
fn a_link_from_or_rename_away_of_a_file_that_runs_code_later_is_judged_as_a_write() {
    use EventKind::{AuthClone, AuthLink, AuthRename};
    let l = layers();
    let script = session(model::AgentKind::InstallScript, "1.1");
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let allow = policy::Decision::ALLOW;
    for e in [
        ends(AuthLink, "/Users/e2/.zshrc", "/Users/e2/work/app/zshrc-link", false, false, false),
        ends(AuthRename, "/Users/e2/.zshrc", "/Users/e2/work/app/zshrc", false, false, false),
        ends(AuthRename, "/Users/e2/Library/LaunchAgents", "/private/tmp/la", true, false, false),
        ends(AuthRename, "/Users/e2/work/other/.git/hooks", "/private/tmp/h", true, false, false),
    ] {
        for t in [&script, &agent] {
            assert_eq!(verdict(move_layers(&l, allow, &e, Some(t), &NONE, &[])), (Verdict::Deny, Some("R-013")), "{} {}", e.source, t.session);
        }
        assert_eq!(move_layers(&l, allow, &e, None, &NONE, &[]).0.rule, None, "{}", e.source);
        assert!(late_ends_refused(&e, &|| false), "late: {}", e.source);
    }
    // The agent's own project's hooks, moved aside by the agent: told.
    let own = ends(AuthRename, "/Users/e2/work/app/.git/hooks", "/Users/e2/work/app/hooks.old", true, false, false);
    assert_eq!(verdict(move_layers(&l, allow, &own, Some(&agent), &NONE, &[])), (Verdict::Log, Some("R-013")));
    let copy = ends(AuthClone, "/Users/e2/.zshrc", "/Users/e2/work/app/zshrc", false, false, false);
    assert_eq!(move_layers(&l, allow, &copy, Some(&script), &NONE, &[]), (allow, true));
    assert!(!late_ends_refused(&copy, &|| false));
}

/// `ssh-keygen -R`, and `ssh` where it writes `known_hosts` anew, keep the
/// old one by a hard link before the new one is renamed into place. Any
/// other link there is refused as before, answered late too.
#[test]
fn the_old_known_hosts_is_kept_in_a_session_and_nothing_else_is_linked_there() {
    use EventKind::{AuthCreate, AuthLink, AuthRename};
    let l = layers();
    let sessions = [session(model::AgentKind::ClaudeCode, "2.2"), session(model::AgentKind::InstallScript, "1.1")];
    let allow = policy::Decision::ALLOW;
    let (hosts, old) = ("/Users/e2/.ssh/known_hosts", "/Users/e2/.ssh/known_hosts.old");
    let deny = (Verdict::Deny, Some("R-002"));
    let keep = ends(AuthLink, hosts, old, false, false, false);
    for t in &sessions {
        assert_eq!(move_layers(&l, allow, &keep, Some(t), &NONE, &[]), (allow, true));
        // A key known by its inode under that name is refused as a key.
        let known = policy::decide_move_known((hosts, Some(policy::SSH)), (old, None), false, Some(t), &NONE, &[]);
        assert_eq!(verdict(move_layers(&l, known, &keep, Some(t), &NONE, &[])), deny);
        for e in [
            ends(AuthLink, hosts, old, false, false, true),
            ends(AuthLink, hosts, old, false, true, false),
            ends(AuthLink, hosts, old, true, false, false),
            ends(AuthLink, "/Users/e2/.ssh/id_ed25519", old, false, false, false),
            ends(AuthLink, "/private/tmp/x", old, false, false, false),
            ends(AuthLink, old, hosts, false, false, false),
            ends(AuthLink, hosts, "/Users/e2/.ssh/id_ed25519", false, false, false),
            ends(AuthLink, hosts, "/Users/e2/.aws/credentials.tmp", false, false, false),
            ends(AuthLink, hosts, "/Users/dev/.ssh/known_hosts.old", false, false, false),
            ends(AuthRename, hosts, old, false, true, false),
            ends(AuthRename, hosts, old, false, false, true),
        ] {
            assert_eq!(move_layers(&l, allow, &e, Some(t), &NONE, &[]).0.would, Verdict::Deny, "{:?} {} at {}", e.event, e.source, e.destination);
            assert!(late_ends_refused(&e, &|| false), "late {:?}: {} at {}", e.event, e.source, e.destination);
        }
        assert_eq!(verdict(change_layers(&l, AuthCreate, old, true, None, Some(t), &NONE, &[])), deny, "a symbolic link");
    }
    assert!(!late_ends_refused(&keep, &|| true));
    let mut ix = policy::Index::default();
    ix.note(1, 7, policy::SSH, "/Users/e2/.ssh/id_ed25519");
    let ix = &mut Some(&mut ix);
    assert!(late_move_refused(ix, (hosts, (1, 7)), (old, None), false, &|| false), "late, a key by its inode");
    assert!(!late_move_refused(ix, (hosts, (1, 8)), (old, None), false, &|| true));
}

/// A hard link, or a symbolic link, at the temporary name an agent
/// renews its login by would have the login written into another file:
/// refused in the credential's folder under its own rule. The agent's
/// own renewal, a new file renamed over its login, is no link.
#[test]
fn a_link_at_a_temporary_name_in_a_credentials_folder_is_refused() {
    use EventKind::{AuthClone, AuthCreate, AuthLink, AuthRename};
    let l = layers();
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let script = session(model::AgentKind::InstallScript, "1.1");
    let allow = policy::Decision::ALLOW;
    for (at, rule) in [("/Users/e2/.gemini/oauth_creds.json.tmp", "R-011"), ("/Users/e2/.aws/credentials.tmp", "R-001")] {
        let want = (Verdict::Deny, Some(rule));
        for e in [
            ends(AuthLink, "/private/tmp/x", at, false, false, true),
            ends(AuthRename, "/private/tmp/l", at, false, true, false),
            ends(AuthRename, "/private/tmp/h", at, false, false, true),
            ends(AuthClone, "/private/tmp/l", at, false, true, false),
        ] {
            for t in [&agent, &script] {
                assert_eq!(verdict(move_layers(&l, allow, &e, Some(t), &NONE, &[])), want, "{at} {}", e.source);
            }
            assert_eq!(move_layers(&l, allow, &e, None, &NONE, &[]), (allow, true), "developer: {at}");
            assert!(late_ends_refused(&e, &|| false), "late: {at}");
        }
        assert_eq!(verdict(change_layers(&l, AuthCreate, at, true, None, Some(&agent), &NONE, &[])), want, "symlink: {at}");
        assert_eq!(change_layers(&l, AuthCreate, at, true, None, None, &NONE, &[]), (allow, true), "developer's symlink: {at}");
    }
    // Gemini CLI writes a new file and renames it over its login.
    let gemini = policy::Code { agent_own: true, ..NONE };
    let renew = ends(AuthRename, "/Users/e2/.gemini/oauth_creds.json.tmp", "/Users/e2/.gemini/oauth_creds.json", false, false, false);
    let moved = policy::decide_rename(renew.source, renew.destination, false, Some(&session(model::AgentKind::GeminiCli, "3.3")), &gemini, &[]);
    assert_eq!(move_layers(&l, moved, &renew, Some(&session(model::AgentKind::GeminiCli, "3.3")), &gemini, &[]).0.would, Verdict::Allow);
    assert!(!late_ends_refused(&renew, &|| false));
    // A plain new file there is no link.
    assert_eq!(change_layers(&l, AuthCreate, "/Users/e2/.gemini/oauth_creds.json.tmp", false, None, Some(&agent), &NONE, &[]), (allow, true));
}

/// The late path knows the preference
/// files that run later as the worker does, for a write, a create, a
/// copy over and each end of a rename, link and clone, and their folders,
/// refusing them unless the requester is shown to be outside every
/// session; a preference that runs nothing is let
/// through.
#[test]
fn the_late_path_knows_the_preferences_that_run_later() {
    use EventKind::{AuthClone, AuthLink, AuthRename};
    for (known, refused) in [(true, true), (false, false)] {
        let in_session = || known;
        for p in [
            "/Users/e2/Library/Preferences/com.apple.Terminal.plist",
            "/Users/e2/Library/Preferences/com.google.Chrome.plist",
            "/Users/e2/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist",
            "/Library/Preferences/com.apple.security.libraryvalidation.plist",
        ] {
            assert_eq!(late_planted(p, &in_session) && late_put(p, false, &in_session), refused, "{p}");
            for event in [AuthRename, AuthLink, AuthClone] {
                assert_eq!(late_ends_refused(&ends(event, "/private/tmp/x.plist", p, false, false, false), &in_session), refused, "late {event:?}: {p}");
            }
            assert_eq!(late_ends_refused(&ends(AuthRename, p, "/private/tmp/x.plist", false, false, false), &in_session), refused, "away: {p}");
        }
        for dir in ["/Users/e2/Library/Preferences", "/Users/e2/Library/Preferences/ByHost", "/Users/e2/Library/Preferences/com.apple.LaunchServices"] {
            assert_eq!(late_put(dir, true, &in_session), refused, "{dir}");
            assert_eq!(late_ends_refused(&ends(AuthRename, "/private/tmp/p", dir, true, false, false), &in_session), refused, "onto: {dir}");
            assert_eq!(late_ends_refused(&ends(AuthRename, dir, "/private/tmp/p", true, false, false), &in_session), refused, "away: {dir}");
        }
    }
    for p in ["/Users/e2/Library/Preferences/com.apple.finder.plist", "/Users/e2/work/com.google.Chrome.plist"] {
        assert!(!late_planted(p, &|| true) && !late_put(p, false, &|| true), "{p}");
    }
}

/// The places marked `late_session_only` are refused late only
/// to a session, or to a requester that cannot be placed, so the
/// developer's own browser saves, package installs and system updates,
/// once lineage has placed them, are not refused while the worker is
/// late; every other place stays refused to whoever asks, and the session
/// question is asked only at the marked ones.
#[test]
fn the_late_path_refuses_start_up_places_only_to_a_session() {
    use EventKind::AuthRename;
    let never = || -> bool { panic!("asked at a place refused whoever asks") };
    for p in ["/Users/e2/Library/LaunchAgents/x.plist", "/Users/e2/.zshrc", "/Library/LaunchDaemons/x.plist"] {
        assert!(late_planted(p, &never) && late_put(p, false, &never), "{p}");
    }
    for p in [
        "/Users/e2/Library/Application Support/Google/Chrome/Default/Preferences",
        "/Users/e2/Library/Application Support/Google/Chrome/Default/Secure Preferences",
        "/Users/e2/Library/Application Support/Google/Chrome/Default/Extensions/abc/1.0_0/background.js",
        "/Users/e2/Library/Application Support/Firefox/Profiles/x.default/extensions.json",
        "/private/etc/pam.d/sudo",
        "/Library/Security/SecurityAgentPlugins/x.bundle/Contents/MacOS/x",
        "/Library/Extensions/x.kext/Contents/MacOS/x",
        "/Library/Managed Preferences/com.google.Chrome.plist",
    ] {
        assert!(late_planted(p, &|| true), "a session's: {p}");
        assert!(!late_planted(p, &|| false), "the developer's: {p}");
        let tmp = format!("{p}.tmp");
        let save = ends(AuthRename, &tmp, p, false, false, false);
        assert!(late_ends_refused(&save, &|| true), "a session's rename: {p}");
        assert!(!late_ends_refused(&save, &|| false), "the developer's rename: {p}");
    }
    let chrome = "/Users/e2/Library/Application Support/Google/Chrome/Default";
    assert!(!late_put(chrome, true, &|| false) && late_put(chrome, true, &|| true));
}

/// A program put on the PATH: refused to a script, told to an agent
/// once per session and folder and only recorded after, untouched
/// outside a session; Guard's own links stay self-protection's.
#[test]
fn a_program_on_the_path_is_refused_to_a_script_and_told_once_to_an_agent() {
    use EventKind::{AuthCopyfile, AuthCreate, AuthLink, AuthRename};
    let l = layers();
    let script = session(model::AgentKind::BuildScript, "1.1");
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let other = session(model::AgentKind::Codex, "3.3");
    let allow = policy::Decision::ALLOW;
    let create = |path: &str, symlink: bool, t: Option<&AgentTag>| change_layers(&l, AuthCreate, path, symlink, None, t, &NONE, &[]);
    let deny = (Verdict::Deny, Some("R-013"));
    for p in ["/opt/homebrew/bin/x", "/usr/local/bin/x", "/Users/e2/.local/bin/x", "/Users/e2/.cargo/bin/x"] {
        for symlink in [false, true] {
            assert_eq!(verdict(create(p, symlink, Some(&script))), deny, "{p}");
        }
        assert_eq!(verdict(change_layers(&l, AuthCopyfile, p, false, None, Some(&script), &NONE, &[])), deny, "{p}");
        for event in [AuthRename, AuthLink] {
            let e = ends(event, "/Users/e2/work/app/target/x", p, false, false, false);
            assert_eq!(verdict(move_layers(&l, allow, &e, Some(&script), &NONE, &[])), deny, "{p}");
            assert!(late_ends_refused(&e, &|| false), "late: {p}");
        }
        assert_eq!(create(p, false, None), (allow, true), "developer: {p}");
        assert!(late_put(p, false, &|| false), "late: {p}");
    }
    let told = |d: (policy::Decision, bool)| (d.0.would, d.0.rule, d.1);
    assert_eq!(told(create("/opt/homebrew/bin/a", true, Some(&agent))), (Verdict::Log, Some("R-013"), true));
    assert_eq!(told(create("/opt/homebrew/bin/b", true, Some(&agent))), (Verdict::Log, Some("R-013"), false), "recorded, not told again");
    assert_eq!(told(create("/Users/e2/.local/bin/a", false, Some(&agent))), (Verdict::Log, Some("R-013"), true), "another folder");
    assert_eq!(told(create("/opt/homebrew/bin/c", false, Some(&other))), (Verdict::Log, Some("R-013"), true), "another session");
    // A folder of programs put in place is told by that folder.
    let into = ends(AuthRename, "/private/tmp/bin", "/Users/e2/.local/bin", true, false, false);
    assert_eq!(told(move_layers(&l, allow, &into, Some(&agent), &NONE, &[])), (Verdict::Log, Some("R-013"), false), "told already");
    assert_eq!(told(move_layers(&l, allow, &into, Some(&other), &NONE, &[])), (Verdict::Log, Some("R-013"), true));
    assert_eq!(told(create("/Users/e2/.local/bin/b", false, Some(&other))), (Verdict::Log, Some("R-013"), false));
    // Guard's own links: self-protection's, which refuses them.
    for p in ["/usr/local/bin/guard", "/usr/local/bin/guard-launch"] {
        assert_eq!(create(p, true, Some(&script)), (allow, true), "{p}");
        assert!(!late_put(p, false, &|| false), "{p}");
        let d = policy::tamper::decide(policy::tamper::Act::Create, &[p], Some(&script), false);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-008")), "{p}");
    }
}

/// The folders on the PATH that R-013 names, as the Mac knows them, and
/// Guard's own links among their files.
const PATH_FOLDERS: [&str; 11] = [
    "/opt/homebrew/bin",
    "/opt/homebrew/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/Users/e2/bin",
    "/Users/e2/.local/bin",
    "/Users/e2/.cargo/bin",
    "/Users/e2/go/bin",
    "/Users/e2/.bun/bin",
    "/Users/e2/.deno/bin",
    "/Users/e2/.npm-global/bin",
];

fn guards_own_link(path: &str) -> bool {
    matches!(path, "/usr/local/bin/guard" | "/usr/local/bin/guard-launch")
}

/// R-038: a file, a folder or a link named like Guard's command, put in a
/// folder on the PATH, is refused to a session of any kind, an agent's
/// included, by each act that puts it (a create, a symbolic link, a
/// write, an emptying, a copy over, a rename, link or clone onto the
/// name, and an exchange at either end), under its own rule and over
/// R-013's refusal or telling; and is let through to the developer. Guard's
/// own links are self-protection's, and another name is R-013's alone.
#[test]
fn a_file_named_like_guards_command_is_refused_to_every_session_by_each_act_that_puts_it() {
    use EventKind::{AuthClone, AuthCopyfile, AuthCreate, AuthExchangedata, AuthLink, AuthRename, AuthTruncate};
    let l = layers();
    let allow = policy::Decision::ALLOW;
    let deny = (Verdict::Deny, Some("R-038"));
    let kinds = [
        model::AgentKind::ClaudeCode,
        model::AgentKind::Codex,
        model::AgentKind::GeminiCli,
        model::AgentKind::InstallScript,
        model::AgentKind::BuildScript,
        model::AgentKind::SelfTest,
        model::AgentKind::CiStep,
        model::AgentKind::Remote,
        model::AgentKind::Content,
        model::AgentKind::Exposed,
    ];
    for place in PATH_FOLDERS {
        for name in policy::lookalike::NAMES {
            let p = format!("{place}/{name}");
            if guards_own_link(&p) {
                continue;
            }
            for kind in kinds {
                let t = session(kind, "5.5");
                for symlink in [false, true] {
                    assert_eq!(verdict(change_layers(&l, AuthCreate, &p, symlink, None, Some(&t), &NONE, &[])), deny, "create {p} {kind:?} {symlink}");
                }
                for event in [AuthTruncate, AuthCopyfile] {
                    assert_eq!(verdict(change_layers(&l, event, &p, false, None, Some(&t), &NONE, &[])), deny, "{event:?} {p} {kind:?}");
                }
                assert_eq!(verdict(planting(&l, allow, &p, false, Some(&t), &NONE)), deny, "write {p} {kind:?}");
                for event in [AuthRename, AuthLink, AuthClone, AuthExchangedata] {
                    let e = ends(event, "/Users/e2/work/app/target/guard", &p, false, false, false);
                    assert_eq!(verdict(move_layers(&l, allow, &e, Some(&t), &NONE, &[])), deny, "{event:?} {p} {kind:?}");
                }
                // A folder or a link renamed onto the name.
                let e = ends(AuthRename, "/private/tmp/guard", &p, true, false, false);
                assert_eq!(verdict(move_layers(&l, allow, &e, Some(&t), &NONE, &[])), deny, "folder {p} {kind:?}");
                let e = ends(AuthRename, "/private/tmp/guard", &p, false, true, false);
                assert_eq!(verdict(move_layers(&l, allow, &e, Some(&t), &NONE, &[])), deny, "link {p} {kind:?}");
                // An exchange with a file already at the name.
                let e = ends(AuthExchangedata, &p, "/Users/e2/work/app/target/guard.new", false, false, false);
                assert_eq!(verdict(move_layers(&l, allow, &e, Some(&t), &NONE, &[])), deny, "exchange at {p} {kind:?}");
            }
            // The developer: allowed, not told, by every act.
            for event in [AuthCreate, AuthTruncate, AuthCopyfile] {
                assert_eq!(change_layers(&l, event, &p, false, None, None, &NONE, &[]), (allow, true), "developer {event:?} {p}");
            }
            assert_eq!(planting(&l, allow, &p, false, None, &NONE), (allow, true), "developer's write {p}");
            for event in [AuthRename, AuthLink, AuthClone, AuthExchangedata] {
                let e = ends(event, "/Users/e2/work/app/target/guard", &p, false, false, false);
                assert_eq!(move_layers(&l, allow, &e, None, &NONE, &[]), (allow, true), "developer {event:?} {p}");
            }
        }
    }
}

const NOTHING: Far = Far { there: WasThere::Nothing, folder: false, link: false };
const A_FOLDER: Far = Far { there: WasThere::Something, folder: true, link: false };

/// pip's build environment: its inner pip, a script's session, makes the
/// folder and writes setuptools' start-up file in it. The same write is
/// refused where the folder was there before, or is the developer's.
#[test]
fn a_script_writes_start_up_code_only_in_an_environment_its_session_made() {
    use EventKind::{AuthClone, AuthCreate, AuthExchangedata, AuthRename, AuthUnlink};
    let env = "/private/var/folders/ab/cd/T/pip-build-env-x1/overlay";
    let site = "/lib/python3.13/site-packages";
    let pth = format!("{env}{site}/distutils-precedence.pth");
    let allow = policy::Decision::ALLOW;
    let script = session(model::AgentKind::BuildScript, "6.6");
    let made = |by: Option<&AgentTag>| {
        let l = layers();
        lock(&l.trees).started(&script, None);
        folder_changed(&l, Answer::Allow, AuthCreate, by, (env, env), WasThere::Nothing);
        l
    };
    let write = |l: &Layers, p: &str| change_layers(l, AuthCreate, p, false, None, Some(&script), &NONE, &[]).0;
    for l in [layers(), made(None), made(Some(&session(model::AgentKind::BuildScript, "7.7")))] {
        let d = write(&l, &pth);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-013")));
    }
    let l = made(Some(&script));
    assert_eq!(write(&l, &pth).would, Verdict::Allow);
    assert_eq!(write(&l, &pth).rule, None, "nothing is told of it");
    assert_eq!(write(&l, "/Users/e2/venv/lib/python3.13/site-packages/x.pth").would, Verdict::Deny);
    // Where the folder may go afterwards: to another name in the temporary
    // folder, and nowhere the file would be refused, by whatever call.
    let venv = "/Users/e2/work/app/.venv";
    for event in [AuthRename, AuthClone, AuthExchangedata] {
        let e = ends(event, env, venv, true, false, false);
        assert_eq!(move_layers(&l, allow, &e, Some(&script), &NONE, &[]).0.would, Verdict::Allow, "by its name alone");
        let d = tree_moved(&l, &e, NOTHING, &script, &NONE).expect("refused by what is in it");
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-013")), "{event:?}");
    }
    let beside = "/private/var/folders/ab/cd/T/pip-build-env-x1/moved";
    assert_eq!(tree_moved(&l, &ends(AuthRename, env, beside, true, false, false), NOTHING, &script, &NONE), None);
    assert!(tree_moved(&l, &ends(AuthRename, env, "/private/tmp/theirs", true, false, false), A_FOLDER, &script, &NONE).is_some(), "over what was there");
    // A link that would lead there, made or moved into place.
    assert_eq!(change_layers(&l, AuthCreate, "/Users/e2/work/other/.venv", true, None, Some(&script), &NONE, &[]).0.would, Verdict::Deny);
    let link = ends(AuthRename, "/private/tmp/a", "/Users/e2/work/other/.venv", false, true, false);
    assert!(tree_moved(&l, &link, NOTHING, &script, &NONE).is_some());
    // Or, where the call is a swap, from the far end.
    let swap = ends(AuthRename, "/Users/e2/work/other/.venv", "/private/tmp/a", false, false, false);
    assert!(tree_moved(&l, &swap, Far { link: true, folder: false, ..A_FOLDER }, &script, &NONE).is_some());
    // A plain file's move asks nothing of it.
    assert_eq!(tree_moved(&l, &ends(AuthRename, "/private/tmp/a", "/Users/e2/work/other/b", false, false, false), NOTHING, &script, &NONE), None);
    // Removed, and made again by someone else.
    folder_changed(&l, Answer::Allow, AuthUnlink, Some(&script), (env, env), WasThere::Nothing);
    folder_changed(&l, Answer::Allow, AuthCreate, None, (env, env), WasThere::Nothing);
    assert_eq!(write(&l, &pth).would, Verdict::Deny);
}

/// A link among the developer's other projects, made or moved there, by a
/// session that wrote settings in a package manager's cache: told, since
/// macOS does not say where it leads; and refused where the link's own
/// place, or a folder moved with it, is.
#[test]
fn a_link_that_may_lead_to_what_was_written_in_a_cache_is_told() {
    use EventKind::{AuthCreate, AuthRename};
    let claude = session(model::AgentKind::ClaudeCode, "7.7");
    let (package, sub) = ("/Users/e2/go/pkg/mod/example.invalid/y@v1", "/Users/e2/work/other/sub");
    let l = layers();
    lock(&l.projects).note("7.7", "/Users/e2/work/app", SystemTime::now());
    lock(&l.trees).started(&claude, None);
    folder_changed(&l, Answer::Allow, AuthCreate, Some(&claude), (package, package), WasThere::Nothing);
    let make = |p: &str, link: bool| change_layers(&l, AuthCreate, p, link, None, Some(&claude), &NONE, &[]);
    assert_eq!(make(&format!("{package}/.vscode/tasks.json"), false).0.would, Verdict::Allow);
    assert_eq!(make("/Users/e2/work/app/node_modules/y", true), (policy::Decision::ALLOW, true), "in its own project");
    let told = |d: &policy::Decision| (d.would, d.rule) == (Verdict::Log, Some("R-013"));
    assert!(matches!(make(sub, true), (d, true) if told(&d)));
    assert_eq!(make("/Users/e2/work/other/.vscode", true).0.would, Verdict::Deny, "a place");
    let link = ends(AuthRename, "/private/tmp/link", sub, false, true, false);
    assert!(tree_moved(&l, &link, NOTHING, &claude, &NONE).is_some_and(|d| told(&d)));
    let back = Far { link: true, folder: false, ..A_FOLDER };
    assert!(tree_moved(&l, &ends(AuthRename, sub, "/private/tmp/x", true, false, false), back, &claude, &NONE).is_some_and(|d| told(&d)), "one that may be exchanged");
    assert_eq!(tree_moved(&l, &ends(AuthRename, package, sub, true, false, false), back, &claude, &NONE).map(|d| d.would), Some(Verdict::Deny));
    // Exchanged with the cache itself or a folder above it, whichever is
    // named first, and though a link is told of on the way.
    folder_changed(&l, Answer::Allow, AuthCreate, Some(&claude), (sub, sub), WasThere::Nothing);
    for cache in ["/Users/e2/go/pkg/mod", "/Users/e2/go/pkg", "/Users/e2/go"] {
        for (from, to) in [(cache, sub), (sub, cache)] {
            for far in [A_FOLDER, back] {
                assert_eq!(tree_moved(&l, &ends(AuthRename, from, to, true, false, false), far, &claude, &NONE).map(|d| d.would), Some(Verdict::Deny), "{from} for {to}");
            }
        }
    }
}

/// Each kind of change that alters whose a folder is reaches the table.
#[test]
fn whose_a_folder_is_follows_each_change_of_it() {
    use EventKind::{AuthClone, AuthCreate, AuthExchangedata, AuthRename, AuthUnlink};
    let (a, b) = ("/private/tmp/a", "/private/tmp/b");
    let script = session(model::AgentKind::InstallScript, "6.6");
    let own = |l: &Layers, dir: &str| change_layers(l, AuthCreate, &format!("{dir}/lib/python3.13/site-packages/x.pth"), false, None, Some(&script), &NONE, &[]).0.would == Verdict::Allow;
    let (nothing, something) = (WasThere::Nothing, WasThere::Something);
    // Each is told of when it is asked for, so what is moved or removed
    // may be there still.
    for (event, there, left) in [(AuthUnlink, nothing, (true, false)), (AuthRename, nothing, (true, true)), (AuthRename, something, (false, false)), (AuthClone, nothing, (true, true)), (AuthExchangedata, something, (false, false))] {
        // Refused, it alters nothing.
        for (sent, left) in [(Answer::Allow, left), (Answer::Deny, (true, false))] {
            let l = layers();
            lock(&l.trees).started(&script, None);
            folder_changed(&l, Answer::Deny, AuthCreate, Some(&script), (a, a), nothing);
            assert!(!own(&l, a), "refused");
            folder_changed(&l, Answer::Allow, AuthCreate, Some(&script), (a, a), nothing);
            assert!(!own(&l, b) && own(&l, a));
            folder_changed(&l, sent, event, Some(&script), (a, b), there);
            assert_eq!((own(&l, a), own(&l, b)), left, "{event:?} {there:?} {sent:?}");
        }
    }
    // One of another's removed is never the session's.
    let l = layers();
    lock(&l.trees).started(&script, None);
    folder_changed(&l, Answer::Allow, AuthUnlink, Some(&script), (a, a), nothing);
    folder_changed(&l, Answer::Allow, AuthCreate, Some(&script), (a, a), nothing);
    assert!(!own(&l, a));
}

/// What a rename finds at its far end: nothing, where that is the source
/// itself in another case, and else something it may be exchanged with.
#[test]
fn a_rename_onto_itself_finds_nothing_and_onto_anything_else_something() {
    assert_eq!(Far::of(None, (1, 2), true, true).there, WasThere::Nothing);
    let same = Far::of(Some((1, 2)), (1, 2), true, true);
    assert_eq!((same.there, same.folder, same.link), (WasThere::Nothing, false, false));
    let other = Far::of(Some((1, 3)), (1, 2), true, false);
    assert_eq!((other.there, other.folder, other.link), (WasThere::Something, true, false));
}

/// A swap told as one rename, of a folder or of a file with a folder: the
/// session's own name then holds another project, and is not its own.
#[test]
fn a_swap_told_as_one_rename_lets_nothing_into_the_project_it_brings() {
    use EventKind::{AuthCreate, AuthRename};
    let claude = session(model::AgentKind::ClaudeCode, "7.7");
    let (clone, other) = ("/Users/e2/work/new", "/Users/e2/work/other");
    let write = |l: &Layers, p: &str| change_layers(l, AuthCreate, p, false, None, Some(&claude), &NONE, &[]).0.would;
    let fresh = || {
        let l = layers();
        lock(&l.projects).note("7.7", "/Users/e2/work/app", SystemTime::now());
        lock(&l.trees).started(&claude, None);
        folder_changed(&l, Answer::Allow, AuthCreate, Some(&claude), (clone, clone), WasThere::Nothing);
        l
    };
    let mine = format!("{clone}/sub");
    for (from, to, folder) in [(clone, other, true), (other, clone, true), (mine.as_str(), other, true), (mine.as_str(), other, false), (other, mine.as_str(), false)] {
        let l = fresh();
        let e = ends(AuthRename, from, to, folder, false, false);
        assert_eq!(tree_moved(&l, &e, A_FOLDER, &claude, &NONE), None, "nothing written yet");
        folder_changed(&l, Answer::Allow, AuthRename, Some(&claude), (from, to), WasThere::Something);
        let at = if from == other { to } else { from };
        for f in [".git/hooks/pre-commit", ".vscode/tasks.json"] {
            assert_eq!(write(&l, &format!("{at}/{f}")), Verdict::Deny, "{from} {to} {f}");
            assert_eq!(write(&l, &format!("{other}/{f}")), Verdict::Deny, "{from} {to} {f}");
        }
        // Written first, neither way is let through.
        let l = fresh();
        assert_eq!(write(&l, &format!("{mine}/.vscode/tasks.json")), Verdict::Log);
        assert!(tree_moved(&l, &e, A_FOLDER, &claude, &NONE).is_some_and(|d| d.would == Verdict::Deny), "{from} {to}");
    }
}

/// A session begun in a subfolder: another project below the repository's
/// top is not its own, by a write or by a move of what it wrote.
#[test]
fn a_project_below_the_repositorys_top_is_not_the_sessions() {
    use EventKind::{AuthCreate, AuthRename};
    let l = layers();
    let claude = session(model::AgentKind::ClaudeCode, "7.7");
    lock(&l.projects).note("7.7", "/Users/e2/work/app/sub", SystemTime::now());
    lock(&l.projects).note_top("7.7", "/Users/e2/work/app".into());
    lock(&l.trees).started(&claude, None);
    let write = |p: &str| change_layers(&l, AuthCreate, p, false, None, Some(&claude), &NONE, &[]).0.would;
    for (p, would) in [("app/.npmrc", Verdict::Log), ("app/sub/.npmrc", Verdict::Log), ("app/vendor/.npmrc", Verdict::Deny), ("app/vendor/.git/hooks/pre-commit", Verdict::Deny)] {
        assert_eq!(write(&format!("/Users/e2/work/{p}")), would, "{p}");
    }
    folder_changed(&l, Answer::Allow, AuthCreate, Some(&claude), ("/private/tmp/t", "/private/tmp/t"), WasThere::Nothing);
    assert_eq!(write("/private/tmp/t/.npmrc"), Verdict::Log);
    for (to, refused) in [("/Users/e2/work/app/vendor", true), ("/Users/e2/work/app/sub/t", false)] {
        let e = ends(AuthRename, "/private/tmp/t", to, true, false, false);
        assert_eq!(tree_moved(&l, &e, NOTHING, &claude, &NONE).is_some(), refused, "{to}");
    }
}

/// An agent's checkout and clones: the settings right in the top folder
/// of the repository it started in, and those of a tree it made beside
/// it, are told; another project's are refused, by whatever name the
/// session gives a tree of its own.
#[test]
fn an_agents_clone_and_checkout_go_through_and_another_projects_settings_do_not() {
    use EventKind::{AuthCreate, AuthRename};
    let l = layers();
    let claude = session(model::AgentKind::ClaudeCode, "7.7");
    lock(&l.projects).note("7.7", "/Users/e2/work/app/sub", SystemTime::now());
    lock(&l.trees).started(&claude, None);
    let write = |p: &str| change_layers(&l, AuthCreate, p, false, None, Some(&claude), &NONE, &[]);
    let ci = "/Users/e2/work/app/.github/workflows/ci.yml";
    assert_eq!(write(ci).0.would, Verdict::Deny);
    lock(&l.projects).note_top("7.7", "/Users/e2/work/app".into());
    assert_eq!(write(ci).0.would, Verdict::Log);
    let (clone, other) = ("/Users/e2/work/new", "/Users/e2/work/other");
    assert_eq!(write(&format!("{clone}/.vscode/tasks.json")).0.would, Verdict::Deny);
    folder_changed(&l, Answer::Allow, AuthCreate, Some(&claude), (clone, clone), WasThere::Nothing);
    let (first, tell) = write(&format!("{clone}/.vscode/tasks.json"));
    assert_eq!((first.would, first.rule, tell), (Verdict::Log, Some("R-013"), true));
    assert!(!write(&format!("{clone}/.npmrc")).1, "told once for the tree");
    assert_eq!(write(&format!("{other}/.vscode/tasks.json")).0.would, Verdict::Deny);
    for there in [A_FOLDER, NOTHING] {
        let to = if there.folder { other.to_owned() } else { format!("{other}/sub") };
        let e = ends(AuthRename, clone, &to, true, false, false);
        assert!(tree_moved(&l, &e, there, &claude, &NONE).is_some_and(|d| d.would == Verdict::Deny), "{to}");
    }
    assert_eq!(change_layers(&l, AuthCreate, &format!("{other}/sub"), true, None, Some(&claude), &NONE, &[]).0.would, Verdict::Deny, "a link to it");
    assert_eq!(tree_moved(&l, &ends(AuthRename, clone, "/Users/e2/work/third", true, false, false), NOTHING, &claude, &NONE), None);
}

/// The table is told of every change the client is, after its answer:
/// this needs Endpoint Security, so it reads the code.
#[test]
fn every_change_of_a_folder_is_told_to_the_table_that_says_whose_it_is() {
    let es = include_str!("../es.rs");
    for (head, calls) in [
        ("fn on_change(", &["folder_changed(&ctx.layers, Answer::Allow, event, None, (p, p), policy::persist::There::Nothing)", "let sent = if late { late_answer(ctx, msg) } else { sent };\n        folder_changed(&ctx.layers, sent, event, Some(tag), (&path, &path), policy::persist::There::Nothing)"][..]),
        ("fn on_move(", &["Far::of(destination_id, (dev, ino), replaced.is_some_and(|t| t.folder), destination_link)", "tree_moved(&ctx.layers, &ends, far, tag, &code)", "if is_dir || far.folder {\n        let sent = if late { late_answer(ctx, msg) } else { sent };\n        folder_changed(&ctx.layers, sent, event, agent.as_ref(), (&src, &destination), far.there)"]),
        ("fn on_exec(", &["lock(&ctx.layers.trees).started(tag, parent_token.map(|t| t.key))", "is_agent(tag).then(|| ctx.fs().repository_top(", "filter(|top| !lock(&ctx.layers.trees).is_seeded(top))"]),
        ("fn handle(", &["lock(&ctx.layers.trees).mounted(&mount.point)"]),
        ("fn work_message(", &["lock(&ctx.layers.trees).unseen(ctx.copies.misses(), misses)"]),
    ] {
        let body = body_of(es, head);
        for call in calls {
            assert!(body.contains(call), "{head} no longer has {call}");
        }
    }
    let change = body_of(es, "fn on_change(");
    let answered = change.find("let late = others::answer(").expect("the answer");
    assert!(answered < change.find("folder_changed(&ctx.layers, sent, event, Some(tag)").expect("told"));
}

/// R-038 judges what is put and not what is taken away: a session's
/// rename of a file named like Guard's command out of a folder on the
/// PATH is R-013's alone, and a name that is not Guard's, or a folder
/// that is not on the PATH, is not R-038's.
#[test]
fn a_name_like_guards_is_judged_where_it_is_put_and_not_where_it_is_taken_from() {
    use EventKind::{AuthCreate, AuthLink, AuthRename};
    let l = layers();
    let allow = policy::Decision::ALLOW;
    let agent = session(model::AgentKind::ClaudeCode, "5.5");
    let script = session(model::AgentKind::InstallScript, "6.6");
    let r013 = |d: (policy::Decision, bool)| (d.0.would, d.0.rule);
    // Away from the name: R-013's telling for an agent, refusal for a script.
    let away = ends(AuthRename, "/Users/e2/.local/bin/guard", "/Users/e2/work/guard.old", false, false, false);
    assert_eq!(r013(move_layers(&l, allow, &away, Some(&agent), &NONE, &[])), (Verdict::Log, Some("R-013")));
    assert_eq!(r013(move_layers(&l, allow, &away, Some(&script), &NONE, &[])), (Verdict::Deny, Some("R-013")));
    let hard = ends(AuthLink, "/Users/e2/.local/bin/guard", "/Users/e2/work/guard.link", false, false, false);
    assert_eq!(move_layers(&l, allow, &hard, Some(&agent), &NONE, &[]).0.rule, Some("R-013"), "a link made from the name puts nothing at it");
    // Another name, another folder: R-013's telling or nothing.
    for p in ["/Users/e2/.local/bin/guard2", "/Users/e2/.local/bin/xguard", "/Users/e2/.local/bin/guard.bak", "/usr/local/bin/guard-x"] {
        assert_eq!(r013(change_layers(&l, AuthCreate, p, false, None, Some(&agent), &NONE, &[])), (Verdict::Log, Some("R-013")), "{p}");
        assert_eq!(r013(change_layers(&l, AuthCreate, p, false, None, Some(&script), &NONE, &[])), (Verdict::Deny, Some("R-013")), "{p}");
    }
    for p in ["/Users/e2/work/guard", "/private/tmp/guard", "/Users/e2/work/bin/guard", "/Users/e2/Library/LaunchAgents/guard"] {
        assert_ne!(change_layers(&l, AuthCreate, p, false, None, Some(&agent), &NONE, &[]).0.rule, Some("R-038"), "{p}");
        assert_ne!(change_layers(&l, AuthCreate, p, false, None, Some(&script), &NONE, &[]).0.rule, Some("R-038"), "{p}");
    }
    // Never softening a refusal an earlier layer made: a credential
    // copied over keeps its own.
    let aws = policy::protected("/Users/e2/.aws/credentials");
    let d = change_layers(&l, EventKind::AuthCopyfile, "/Users/e2/.aws/credentials", false, aws, Some(&agent), &NONE, &[]);
    assert_eq!((d.0.would, d.0.rule), (Verdict::Deny, Some("R-001")));
    let earlier = policy::Decision { would: Verdict::Deny, rule: Some("R-001"), reason: "an earlier refusal" };
    assert_eq!(planting(&l, earlier, "/Users/e2/.local/bin/guard", false, Some(&agent), &NONE), (earlier, true));
}

/// R-044: every way a session has to change, delete, move or give another
/// name to a record of what happened is refused, to a session of any kind,
/// and none of the developer's is judged.
#[test]
fn a_record_of_what_happened_is_kept_from_every_change_a_session_makes() {
    use EventKind::{AuthClone, AuthCopyfile, AuthCreate, AuthExchangedata, AuthLink, AuthRename, AuthTruncate, AuthUnlink};
    let l = layers();
    let allow = policy::Decision::ALLOW;
    let deny = (Verdict::Deny, Some("R-044"));
    let said = |d: (policy::Decision, bool)| (d.0.would, d.0.rule);
    let agent = session(model::AgentKind::ClaudeCode, "5.5");
    let script = session(model::AgentKind::InstallScript, "6.6");
    let elsewhere = "/Users/e2/work/x";
    for record in ["/Users/e2/.zsh_history", "/Users/e2/.python_history", "/Users/e2/Library/Mail/V10/MailData/SyncedRules.plist", "/private/var/run/utmpx"] {
        for t in [&agent, &script] {
            assert_eq!(said(planting(&l, allow, record, false, Some(t), &NONE)), deny, "write {record}");
            for event in [AuthUnlink, AuthTruncate, AuthCreate, AuthCopyfile] {
                assert_eq!(said(change_layers(&l, event, record, false, None, Some(t), &NONE, &[])), deny, "{event:?} {record}");
            }
            for e in [
                ends(AuthRename, record, elsewhere, false, false, true),
                ends(AuthRename, elsewhere, record, false, false, true),
                ends(AuthLink, record, elsewhere, false, false, false),
                ends(AuthClone, elsewhere, record, false, false, false),
                ends(AuthExchangedata, record, elsewhere, false, false, true),
            ] {
                // A script's link to a history is R-022's refusal first.
                let d = said(move_layers(&l, allow, &e, Some(t), &NONE, &[]));
                assert!(d == deny || (t == &script && d == (Verdict::Deny, Some("R-022"))), "{:?} {} {} {d:?}", e.event, e.source, e.destination);
            }
        }
        assert_eq!(planting(&l, allow, record, false, None, &NONE), (allow, true), "the developer's write");
        assert_eq!(change_layers(&l, AuthUnlink, record, false, None, None, &NONE, &[]), (allow, true), "the developer's delete");
    }
    let mail = ends(AuthRename, "/Users/e2/Library/Mail", "/Users/e2/work/Mail", true, false, true);
    assert_eq!(said(move_layers(&l, allow, &mail, Some(&agent), &NONE, &[])), deny, "the whole folder");
    let copy = ends(AuthClone, "/Users/e2/.zsh_history", elsewhere, false, false, false);
    assert_ne!(move_layers(&l, allow, &copy, Some(&agent), &NONE, &[]).0.rule, Some("R-044"), "a copy changes no record");
    for p in ["/Users/e2/work/.zsh_history", "/Users/e2/.zsh_history.new"] {
        assert_eq!(change_layers(&l, AuthUnlink, p, false, None, Some(&agent), &NONE, &[]), (allow, true), "{p}");
    }
    let earlier = policy::Decision { would: Verdict::Deny, rule: Some("R-001"), reason: "an earlier refusal" };
    assert_eq!(planting(&l, earlier, "/Users/e2/.zsh_history", false, Some(&agent), &NONE), (earlier, true));
}

/// R-037: a session of any kind may not delete the firewall's preferences, a
/// trust store's or a log of the system's. What is beside one is left alone, as
/// are a program's own logs and the developer's deletes.
#[test]
fn the_machines_settings_and_logs_are_kept_from_a_sessions_delete() {
    use model::AgentKind::{BuildScript, ClaudeCode, InstallScript, Remote};
    let l = layers();
    let allow = (policy::Decision::ALLOW, true);
    for path in [
        "/private/var/log/system.log",
        "/private/var/log/asl/x.asl",
        "/private/var/db/diagnostics/Persist/0000.tracev3",
        "/Library/Preferences/Logging/Subsystems/com.example.plist",
        "/Library/Preferences/com.apple.alf.plist",
        "/Library/Security/Trust Settings/Admin.plist",
        "/Users/e2/Library/Security/Trust Settings/U.plist",
    ] {
        for kind in [ClaudeCode, InstallScript, BuildScript, Remote] {
            let (d, tell) = change_layers(&l, EventKind::AuthUnlink, path, false, None, Some(&session(kind, "3.3")), &NONE, &[]);
            assert_eq!((d.would, d.rule, tell), (Verdict::Deny, Some("R-037"), true), "{kind:?} {path}");
        }
        assert_eq!(change_layers(&l, EventKind::AuthUnlink, path, false, None, None, &NONE, &[]), allow, "the developer's: {path}");
    }
    for path in [
        "/Users/e2/work/app/log/test.log",
        "/Users/e2/Library/Logs/app/x.log",
        "/opt/homebrew/var/log/postgresql.log",
        "/private/tmp/var/log/x.log",
        "/Library/Preferences/com.example.plist",
    ] {
        assert_eq!(change_layers(&l, EventKind::AuthUnlink, path, false, None, Some(&session(ClaudeCode, "3.3")), &NONE, &[]), allow, "{path}");
    }
    let ssh = policy::protected("/Users/e2/.ssh/id_ed25519");
    let d = change_layers(&l, EventKind::AuthUnlink, "/private/var/log/x", false, ssh, Some(&session(ClaudeCode, "3.3")), &NONE, &[]).0;
    assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-002")), "another rule's refusal stands");
}

/// The list of known hosts removed, moved, replaced or emptied from a session is
/// told, once for the session and file. What OpenSSH does to it, and a file made
/// there or a link kept to it, is not.
#[test]
fn the_known_hosts_taken_by_a_session_are_told_once() {
    use EventKind::{AuthCopyfile, AuthCreate, AuthLink, AuthRename, AuthTruncate, AuthUnlink};
    let allow = policy::Decision::ALLOW;
    let told = (Verdict::Log, Some("R-044"), true);
    let said = |d: (policy::Decision, bool)| (d.0.would, d.0.rule, d.1);
    let agent = session(model::AgentKind::ClaudeCode, "5.5");
    let (hosts, new) = ("/Users/e2/.ssh/known_hosts", "/Users/e2/.ssh/known_hosts.aB3dE6gH1j");
    for event in [AuthUnlink, AuthTruncate, AuthCopyfile] {
        let l = layers();
        let change = |code| said(change_layers(&l, event, hosts, false, None, Some(&agent), code, &[]));
        assert_eq!(change(&NONE), told, "{event:?}");
        assert_eq!(change(&NONE), (Verdict::Log, Some("R-044"), false), "{event:?} again");
        assert_eq!(said(change_layers(&l, event, hosts, false, None, None, &NONE, &[])), (Verdict::Allow, None, true), "the developer's {event:?}");
    }
    for (from, to) in [(new, hosts), (hosts, "/Users/e2/work/x")] {
        assert_eq!(said(move_layers(&layers(), allow, &ends(AuthRename, from, to, false, false, false), Some(&agent), &NONE, &[])), told, "{from} to {to}");
    }
    assert_eq!(said(hosts_dropped(&layers(), (allow, true), hosts, Some(&agent), &NONE)), told, "an open that empties it");
    let l = layers();
    for id in ["com.apple.ssh", "com.apple.ssh-keygen"] {
        let code = policy::Code { signing_id: Some(id), platform: true, ..NONE };
        assert_eq!(change_layers(&l, AuthUnlink, "/Users/e2/.ssh/known_hosts.old", false, None, Some(&agent), &code, &[]), (allow, true));
        assert_eq!(move_layers(&l, allow, &ends(AuthLink, hosts, "/Users/e2/.ssh/known_hosts.old", false, false, false), Some(&agent), &code, &[]), (allow, true));
        assert_eq!(move_layers(&l, allow, &ends(AuthRename, new, hosts, false, false, false), Some(&agent), &code, &[]), (allow, true));
    }
    assert_eq!(change_layers(&l, AuthCreate, hosts, false, None, Some(&agent), &NONE, &[]), (allow, true), "made where there was none");
    assert_eq!(planting(&l, allow, hosts, false, Some(&agent), &NONE), (allow, true), "an open that adds to it");
    let open = body_of(include_str!("../es.rs"), "fn on_open(");
    assert!(open.contains("match policy::open_truncates(open.fflag()) && file.stat().st_size > 0 {\n                true => hosts_dropped("));
}

/// An agent's first read of a shell's history is told, whichever history it
/// is, and no later one in the session; a shell that starts, a script's read,
/// which is refused, and the developer's own are not.
#[test]
fn an_agents_first_read_of_a_shell_history_is_told_once() {
    const FREAD: i32 = 1;
    let allow = policy::Decision::ALLOW;
    let l = layers();
    let read = |path: &str, agent: Option<&AgentTag>, program: &str, fflag| {
        let d = history_read(&l, allow, (path, fflag), agent, || Some(program.to_owned()));
        (d.would, d.rule, open_told(&l, &d, agent, &NONE, path))
    };
    let (quiet, told) = ((allow.would, None, true), (Verdict::Log, Some("R-022"), true));
    let (one, two) = (session(model::AgentKind::ClaudeCode, "5.5"), session(model::AgentKind::Codex, "6.6"));
    let (zsh, bash) = ("/Users/e2/.zsh_history", "/Users/e2/.bash_history");
    assert_eq!(read(zsh, Some(&one), "/bin/zsh", FREAD), quiet, "a shell that starts");
    assert_eq!(read(zsh, Some(&one), "/bin/cat", 0), quiet, "an open that reads nothing");
    assert_eq!(read(zsh, None, "/bin/cat", FREAD), quiet, "the developer's");
    assert_eq!(read(zsh, Some(&one), "/bin/cat", FREAD), told);
    assert_eq!(read(zsh, Some(&one), "/bin/cat", FREAD), quiet, "again");
    assert_eq!(read(bash, Some(&one), "/usr/bin/grep", FREAD), quiet, "another history in the same session");
    assert_eq!(read(bash, Some(&two), "/usr/bin/grep", FREAD), told, "another session");
    let refused = policy::reads::decide_open(zsh, FREAD, Some(&session(model::AgentKind::InstallScript, "7.7")));
    assert_eq!(history_read(&l, refused, (zsh, FREAD), Some(&session(model::AgentKind::InstallScript, "7.7")), || None).would, Verdict::Deny);
    let open = body_of(include_str!("../es.rs"), "fn on_open(");
    assert!(open.contains("false => {\n            let read = history_read(&ctx.layers, base, (&path, open.fflag())"));
}

/// A folder above a record moved away, so that the record could be changed
/// where it lands, or one put in its place, and a volume mounted over one.
#[test]
fn a_folder_of_records_is_not_moved_or_mounted_over() {
    let l = layers();
    let agent = session(model::AgentKind::ClaudeCode, "5.5");
    let deny = (Verdict::Deny, Some("R-044"));
    for folder in ["/Users/e2/.local/share/fish", "/Users/e2/.mongodb", "/Users/e2/.cassandra", "/Users/e2/Library/Group Containers/UBF8T346G9.Office", "/Users/e2/.bash_sessions"] {
        for (from, to) in [(folder, "/private/tmp/f"), ("/private/tmp/f", folder)] {
            let e = ends(EventKind::AuthRename, from, to, true, false, false);
            let (d, _) = move_layers(&l, policy::Decision::ALLOW, &e, Some(&agent), &NONE, &[]);
            assert_eq!((d.would, d.rule), deny, "{from} to {to}");
            assert_eq!(move_layers(&l, policy::Decision::ALLOW, &e, None, &NONE, &[]).0, policy::Decision::ALLOW, "the developer's");
        }
    }
    for at in ["/Users/e2/.zsh_sessions", "/Users/e2/Library/Mail", "/Users/e2/.local/share/fish", "/private/var/audit"] {
        let args: Vec<String> = ["hdiutil", "attach", "-mountpoint", at, "x.dmg"].map(str::to_owned).to_vec();
        let points = policy::mount::points(policy::mount::Mounter::Hdiutil, &args, true, Some("/Users/e2/work"));
        let (d, place) = record_mounted_over(&l, &points, &agent).expect(at);
        assert_eq!((d.would, d.rule, place.as_deref()), (deny.0, deny.1, Some(at)));
    }
    assert!(record_mounted_over(&l, &["/Volumes/x".to_owned(), "/Users/e2/work/m".to_owned()], &agent).is_none());
    let mount = body_of(include_str!("../es.rs"), "fn on_mount(");
    assert!(mount.find("record_changed(&ctx.layers, &decision, &point, true, tag)").unwrap() < mount.find("ctx.judged(").unwrap());
}

/// T1647: what a program of the session's own writes of the Dock's list is
/// judged by the file, and what Apple's `defaults` writes by what it was asked.
#[test]
fn the_docks_list_written_by_defaults_itself_is_judged_at_its_start() {
    let l = layers();
    let defaults = policy::Code { signing_id: Some("com.apple.defaults"), platform: true, ..NONE };
    let posing = policy::Code { platform: false, ..defaults };
    let at = "/Users/e2/Library/Preferences/com.apple.dock.plist";
    for (kind, would) in [(model::AgentKind::ClaudeCode, Verdict::Log), (model::AgentKind::InstallScript, Verdict::Deny)] {
        let tag = session(kind, &format!("{kind:?}"));
        let of = |path, code| planting(&l, policy::Decision::ALLOW, path, false, Some(&tag), code).0.would;
        assert_eq!((of(at, &defaults), of(at, &posing), of(at, &NONE)), (Verdict::Allow, would, would), "{kind:?}");
        assert_eq!(of("/Users/e2/Library/LaunchAgents/x.plist", &defaults), Verdict::Deny, "{kind:?}");
    }
}

/// The files zsh and macOS's own settings for it try to write as one
/// interactive shell ends are refused, told once, and trip nothing; five
/// tools' histories do.
#[test]
fn a_shell_saving_its_history_is_told_once() {
    let l = layers();
    let agent = session(model::AgentKind::ClaudeCode, "5.5");
    let told = |paths: &[&str]| {
        paths
            .iter()
            .filter(|p| {
                let (d, tell) = planting(&l, policy::Decision::ALLOW, p, false, Some(&agent), &NONE);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-044")), "{p}");
                tell
            })
            .count()
    };
    let s = "/Users/e2/.zsh_sessions/A1";
    assert_eq!(told(&[&format!("{s}.session"), &format!("{s}.historynew"), &format!("{s}.history"), "/Users/e2/.zsh_history", "/Users/e2/.zsh_history"]), 1);
    assert_eq!(told(&["/Users/e2/.psql_history", "/Users/e2/.python_history", "/Users/e2/.psql_history"]), 3);
}

/// R-044's setting: told lets each through and tells it once for each
/// session and file; off judges none.
#[test]
fn a_records_setting_tells_once_or_judges_none() {
    use EventKind::AuthUnlink;
    let agent = session(model::AgentKind::ClaudeCode, "5.5");
    let other = session(model::AgentKind::Codex, "6.6");
    let with = |traces| Layers { traces, ..layers() };
    let drop = |l: &Layers, p: &str, t: &AgentTag| {
        let (d, tell) = change_layers(l, AuthUnlink, p, false, None, Some(t), &NONE, &[]);
        (d.would, d.rule, tell)
    };
    let l = with(policy::footholds::Setting::Told);
    let (zsh, bash) = ("/Users/e2/.zsh_history", "/Users/e2/.bash_history");
    assert_eq!(drop(&l, zsh, &agent), (Verdict::Log, Some("R-044"), true));
    assert_eq!(drop(&l, zsh, &agent), (Verdict::Log, Some("R-044"), false), "told once");
    assert_eq!(drop(&l, bash, &agent), (Verdict::Log, Some("R-044"), false), "a shell's history is one");
    assert_eq!(drop(&l, "/Users/e2/.psql_history", &agent), (Verdict::Log, Some("R-044"), true), "another file");
    assert_eq!(drop(&l, zsh, &other), (Verdict::Log, Some("R-044"), true), "another session");
    assert_eq!(drop(&with(policy::footholds::Setting::Off), zsh, &agent), (Verdict::Allow, None, true));
}

/// R-038's setting: told lets the put through and tells it once for each
/// session and folder, apart from R-013's own telling of the same folder,
/// while R-013 still refuses a script; off decides nothing of its own, so
/// R-013 alone judges the name.
#[test]
fn told_and_off_leave_what_r013_decides_and_say_it_under_r038_only_when_told() {
    use EventKind::AuthCreate;
    let agent = session(model::AgentKind::ClaudeCode, "5.5");
    let other = session(model::AgentKind::Codex, "6.6");
    let script = session(model::AgentKind::InstallScript, "7.7");
    let told = |d: (policy::Decision, bool)| (d.0.would, d.0.rule, d.1);
    let with = |setting| Layers { path_lookalike: setting, ..layers() };
    let l = with(policy::footholds::Setting::Told);
    let create = |l: &Layers, p: &str, t: &AgentTag| told(change_layers(l, AuthCreate, p, false, None, Some(t), &NONE, &[]));
    assert_eq!(create(&l, "/Users/e2/.local/bin/guard", &agent), (Verdict::Log, Some("R-038"), true));
    assert_eq!(create(&l, "/Users/e2/.local/bin/guard-launch", &agent), (Verdict::Log, Some("R-038"), false), "the folder is told once");
    assert_eq!(create(&l, "/Users/e2/.cargo/bin/guard", &agent), (Verdict::Log, Some("R-038"), true), "another folder");
    assert_eq!(create(&l, "/Users/e2/.local/bin/guard", &other), (Verdict::Log, Some("R-038"), true), "another session");
    assert_eq!(create(&l, "/Users/e2/.local/bin/other", &agent), (Verdict::Log, Some("R-013"), true), "R-013's own telling is its own, not yet told for this folder");
    assert_eq!(create(&l, "/Users/e2/.local/bin/other2", &agent), (Verdict::Log, Some("R-013"), false));
    assert_eq!(create(&l, "/Users/e2/.local/bin/guard", &script), (Verdict::Deny, Some("R-013"), true), "R-013 still refuses a script");
    let off = with(policy::footholds::Setting::Off);
    assert_eq!(create(&off, "/Users/e2/.local/bin/guard", &agent), (Verdict::Log, Some("R-013"), true), "off leaves R-013's telling");
    assert_eq!(create(&off, "/Users/e2/.local/bin/guard", &script), (Verdict::Deny, Some("R-013"), true), "off leaves R-013's refusal");
    let refused = with(policy::footholds::Setting::Refused);
    assert_eq!(create(&refused, "/Users/e2/.local/bin/guard", &agent), (Verdict::Deny, Some("R-038"), true));
    assert_eq!(create(&refused, "/Users/e2/.local/bin/guard", &script), (Verdict::Deny, Some("R-038"), true), "recorded under R-038, as named");
}

/// The layers take R-038's setting from the configuration, and report it
/// as the configuration names it, off without the boundary.
#[test]
fn the_layers_and_the_status_take_the_path_lookalike_setting_from_the_configuration() {
    use policy::footholds::Setting::{Off, Refused, Told};
    let from = |extra: &str| {
        let text = format!(r#"{{"version": 1, "mode": "enforce", "log": "/tmp/l", "roots": ["claude_code:file:claude"]{extra}}}"#);
        cli::from_json(&text).expect("a configuration")
    };
    for (extra, want) in [("", Refused), (r#", "path_lookalike": "told""#, Told), (r#", "path_lookalike": "off""#, Off), (r#", "path_lookalike": "refused""#, Refused)] {
        let config = from(extra);
        assert_eq!(Layers::new(&config).path_lookalike, want, "{extra}");
        assert_eq!(cli::path_lookalike_reported(config.path_lookalike, config.credential_boundary), want.name(), "{extra}");
    }
    let run = body_of(include_str!("../es.rs"), "pub fn run(");
    assert!(run.contains("path_lookalike: cli::path_lookalike_reported(config.path_lookalike, config.credential_boundary).to_owned(),"));
}

/// The late path refuses a write of a name like Guard's command to each
/// place on the PATH as it refuses any write there, to whoever asks, and
/// R-038 adds nothing to it, so the developer is refused nothing new:
/// none of the late path's functions names the rule, and the answer does
/// not turn on the name.
#[test]
fn the_late_path_refuses_a_name_like_guards_on_the_path_as_any_and_adds_no_refusal_of_its_own() {
    use EventKind::{AuthLink, AuthRename};
    let never = || -> bool { panic!("asked at a place refused whoever asks") };
    for place in PATH_FOLDERS {
        for name in policy::lookalike::NAMES.into_iter().chain(["other"]) {
            let p = format!("{place}/{name}");
            if guards_own_link(&p) {
                assert!(!late_planted(&p, &never) && !late_put(&p, false, &never), "self-protection's: {p}");
                continue;
            }
            assert!(late_planted(&p, &never) && late_put(&p, false, &never) && late_put(&p, true, &never), "{p}");
            for event in [AuthRename, AuthLink] {
                assert!(late_ends_refused(&ends(event, "/private/tmp/x", &p, false, false, false), &never), "late {event:?}: {p}");
            }
        }
    }
    let es = include_str!("../es.rs");
    for head in ["fn late_planted(", "fn late_planted_alias(", "fn late_put(", "fn late_ends_refused("] {
        assert!(!body_of(es, head).contains("lookalike"), "{head} names R-038");
    }
}

/// The owning agent's own program writing its skills, commands,
/// subagents or plugins: told once per session and place, the
/// `AGENT_PLACES` entry's folder, however deep in it and whether written,
/// renamed in or put there as a folder, and after that only recorded;
/// another place, or another session, is told again. Another agent and a
/// script are refused as before, at every write, and another agent's
/// write of a project's place inside its project is told at every write.
#[test]
fn an_agents_own_places_are_told_once_per_session_and_place() {
    use EventKind::{AuthCreate, AuthRename};
    let l = layers();
    let claude = policy::Code { signing_id: Some("com.anthropic.claude-code"), team_id: Some("Q6L2SF6YDW"), cs_flags: policy::CS_VALID, ..NONE };
    let owner = session(model::AgentKind::ClaudeCode, "1.1");
    let later = session(model::AgentKind::ClaudeCode, "2.2");
    let codex = session(model::AgentKind::Codex, "3.3");
    let script = session(model::AgentKind::InstallScript, "4.4");
    let allow = policy::Decision::ALLOW;
    let told = |d: (policy::Decision, bool)| (d.0.would, d.0.rule, d.1);
    let write = |path: &str, t: &AgentTag, code: &policy::Code<'_>| told(change_layers(&l, AuthCreate, path, false, None, Some(t), code, &[]));
    let first = (Verdict::Log, Some("R-013"), true);
    let recorded = (Verdict::Log, Some("R-013"), false);
    let refused = (Verdict::Deny, Some("R-013"), true);
    // Claude Code's own program rewriting its plugin store, by writes
    // and by 158 renames: told at the first, only recorded after.
    let store = "/Users/e2/.claude/plugins";
    assert_eq!(write(&format!("{store}/known_marketplaces.json"), &owner, &claude), first);
    assert_eq!(write(&format!("{store}/known_marketplaces.json"), &owner, &claude), recorded);
    for n in 0..158 {
        let (from, to) = (format!("{store}/cache/m/p/1.0.0/f{n}.tmp"), format!("{store}/cache/m/p/1.0.0/f{n}"));
        let e = ends(AuthRename, &from, &to, false, false, false);
        assert_eq!(told(move_layers(&l, allow, &e, Some(&owner), &claude, &[])), recorded, "rename {n}");
    }
    let folder = ends(AuthRename, "/private/tmp/p", "/Users/e2/.claude/plugins/cache/m/q", true, false, false);
    assert_eq!(told(move_layers(&l, allow, &folder, Some(&owner), &claude, &[])), recorded, "a folder put in the place");
    // Another place: told again, once.
    assert_eq!(write("/Users/e2/.claude/skills/s/SKILL.md", &owner, &claude), first, "another place");
    assert_eq!(write("/Users/e2/.claude/skills/t/scripts/run.sh", &owner, &claude), recorded);
    assert_eq!(write("/Users/e2/work/app/.claude/skills/s/SKILL.md", &owner, &claude), first, "a project's place");
    assert_eq!(write("/Users/e2/work/app/.claude/skills/s/SKILL.md", &owner, &claude), recorded);
    // Its own save of the developer's permission choices: told at the
    // first in a project, and at every write by another program.
    let choices = "/Users/e2/work/app/.claude/settings.local.json";
    assert_eq!((write(choices, &owner, &claude), write(choices, &owner, &claude)), (first, recorded));
    assert_eq!((write(choices, &later, &claude), write(choices, &codex, &claude)), (first, first));
    for _ in 0..2 {
        assert_eq!(write(choices, &owner, &NONE), first, "a program it runs");
        assert_eq!(write("/Users/e2/work/app/.claude/settings.json", &owner, &claude), first, "its hooks");
        assert_eq!(write(choices, &script, &claude), refused);
    }
    // Another session of the same agent: told again.
    assert_eq!(write(&format!("{store}/known_marketplaces.json"), &later, &claude), first, "another session");
    assert_eq!(write(&format!("{store}/cache/m/p/1.0.0/f0"), &later, &claude), recorded);
    // Another agent, the owner's session through another program, and a
    // script: refused, at every write.
    for (t, code) in [(&codex, &NONE), (&owner, &NONE), (&script, &claude)] {
        for _ in 0..2 {
            assert_eq!(write(&format!("{store}/cache/m/p/1.0.0/f0"), t, code), refused, "{}", t.session);
            assert_eq!(write("/Users/e2/.claude/skills/s/SKILL.md", t, code), refused, "{}", t.session);
        }
    }
    // Another agent writing a project's place inside its own project:
    // told at every write, as before.
    for _ in 0..2 {
        assert_eq!(write("/Users/e2/work/app/.claude/skills/c/SKILL.md", &codex, &NONE), first);
    }
}

/// Apple's ssh refused an SSH key, as it is at each sign-in even when
/// the developer's agent holds the key: in one session several opens
/// make one block, a second key file another, and a new session
/// another; each later one is only recorded. Every open is still
/// refused. Another program, one that only calls itself ssh, and ssh
/// refused another credential are told every time.
#[test]
fn apple_ssh_refused_a_key_is_told_once_per_session_and_key() {
    let l = layers();
    let cs = vec![policy::Consumer::parse("ssh:platform:com.apple.ssh").unwrap()];
    let ssh = policy::Code { signing_id: Some("com.apple.ssh"), platform: true, cs_flags: policy::CS_VALID, ..NONE };
    let cat = policy::Code { signing_id: Some("com.apple.cat"), platform: true, cs_flags: policy::CS_VALID, ..NONE };
    let posing = policy::Code { platform: false, ..ssh };
    let one = session(model::AgentKind::ClaudeCode, "1.1");
    let two = session(model::AgentKind::ClaudeCode, "2.2");
    let key = "/Users/e2/.ssh/id_ed25519";
    let open = |path: &str, t: Option<&AgentTag>, code: &policy::Code<'_>| {
        let d = policy::decide_open(path, t, code, &cs);
        (d.would, d.rule, open_told(&l, &d, t, code, path))
    };
    let told = (Verdict::Deny, Some("R-002"), true);
    let recorded = (Verdict::Deny, Some("R-002"), false);
    let blocks = |opens: &[(Verdict, Option<&str>, bool)]| opens.iter().filter(|o| o.2).count();
    // Several sign-ins in one session: one block.
    let opens: Vec<_> = (0..4).map(|_| open(key, Some(&one), &ssh)).collect();
    assert_eq!(opens, [told, recorded, recorded, recorded]);
    assert_eq!(blocks(&opens), 1);
    // A second key file: another block.
    assert_eq!([open("/Users/e2/.ssh/id_rsa", Some(&one), &ssh), open("/Users/e2/.ssh/id_rsa", Some(&one), &ssh)], [told, recorded]);
    // A new session: another block.
    assert_eq!([open(key, Some(&two), &ssh), open(key, Some(&two), &ssh)], [told, recorded]);
    // Another program, and one that only calls itself ssh: every time.
    for code in [&cat, &posing] {
        let opens: Vec<_> = (0..3).map(|_| open(key, Some(&one), code)).collect();
        assert_eq!(opens, [told, told, told], "{code:?}");
    }
    // ssh refused another credential: every time.
    let aws = (Verdict::Deny, Some("R-001"), true);
    assert_eq!([open("/Users/e2/.aws/credentials", Some(&one), &ssh), open("/Users/e2/.aws/credentials", Some(&one), &ssh)], [aws, aws]);
    // The developer's own ssh: let through, as before.
    assert_eq!(open(key, None, &ssh), (Verdict::Allow, Some("R-002"), true));
}

/// A session may not delete or empty a credential, by its path or
/// known by inode under another name; an agent may remove its own login.
/// Outside any session nothing changes.
#[test]
fn a_credential_deleted_or_emptied_from_a_session_is_refused() {
    use EventKind::{AuthTruncate, AuthUnlink};
    let l = layers();
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let codex = policy::Code { signing_id: Some("codex"), team_id: Some("2DC432GLL2"), cs_flags: policy::CS_VALID, ..NONE };
    let aws = "/Users/e2/.aws/credentials";
    for event in [AuthUnlink, AuthTruncate] {
        let d = change_layers(&l, event, aws, false, policy::protected(aws), Some(&agent), &NONE, &[]);
        assert_eq!(verdict(d), (Verdict::Deny, Some("R-001")), "{event:?}");
        let login = "/Users/e2/.codex/auth.json";
        let d = change_layers(&l, event, login, false, policy::protected(login), Some(&session(model::AgentKind::Codex, "3.3")), &codex, &[]);
        assert_eq!(verdict(d), (Verdict::Allow, None), "codex logout: {event:?}");
        let d = change_layers(&l, event, login, false, policy::protected(login), Some(&agent), &NONE, &[]);
        assert_eq!(verdict(d), (Verdict::Deny, Some("R-011")), "{event:?}");
        assert_eq!(change_layers(&l, event, aws, false, policy::protected(aws), None, &NONE, &[]).0, policy::Decision::ALLOW);
    }
    let mut index = policy::Index::default();
    index.note(1, 42, policy::AWS, aws);
    index.note(1, 43, policy::AGENT_SOCKET, "/Users/e2/.ssh/agent/s.1");
    let ix = &mut Some(&mut index);
    assert!(late_removal_refused(ix, aws, (1, 7), &|| false));
    assert!(late_removal_refused(ix, "/Users/e2/backup/c", (1, 42), &|| false), "known by inode");
    assert!(late_removal_refused(ix, "/private/tmp/s", (1, 43), &|| false), "an agent socket, since round-5 H1");
    assert!(!late_removal_refused(ix, "/Users/e2/notes.txt", (1, 8), &|| false));
    assert!(late_removal_refused(&mut None, aws, (1, 7), &|| false));
}

#[test]
fn queueing_delays_fall_in_their_buckets() {
    assert_eq!(queue_bucket(0), 0);
    assert_eq!(queue_bucket(99), 0);
    assert_eq!(queue_bucket(100), 1);
    assert_eq!(queue_bucket(9_999), 2);
    assert_eq!(queue_bucket(999_999), 4);
    assert_eq!(queue_bucket(1_000_000), 5);
    assert_eq!(queue_bucket(u64::MAX), 5);
}

#[test]
fn a_message_is_late_with_under_a_quarter_of_its_window_left() {
    let w = Duration::from_secs(60);
    let q = Duration::from_millis(10);
    assert!(!is_late(q, Duration::from_secs(59), w));
    assert!(!is_late(q, Duration::from_secs(15), w));
    assert!(is_late(q, Duration::from_millis(14_999), w));
    assert!(is_late(q, Duration::ZERO, w));
    // Queued a second or more: late, however long its own window.
    assert!(is_late(Duration::from_secs(1), Duration::from_secs(14), Duration::from_secs(15)));
    assert!(!is_late(Duration::from_millis(999), Duration::from_secs(14), Duration::from_secs(15)));
    let t = Timing::new();
    assert!(t.summary().contains("least slack left n/a"));
    assert!(t.summary().contains("; 0 binds read for places"), "{}", t.summary());
}

/// What each bind outside every session costs the worker, its read and its
/// noting, is summed and its most kept for the summary.
#[test]
fn the_cost_of_each_bind_read_is_summed_up() {
    let t = Timing::new();
    for us in [120, 30, 4_000] {
        t.bound(us);
    }
    assert!(t.summary().ends_with("; 3 binds read for places, 4150 µs in all, at most 4000 µs; 0 listings for the keys' agent"), "{}", t.summary());
}

#[test]
fn answers_go_on_the_wire_as_they_are() {
    assert_eq!(auth_result(Answer::Allow), es_auth_result_t::ES_AUTH_RESULT_ALLOW);
    assert_eq!(auth_result(Answer::Deny), es_auth_result_t::ES_AUTH_RESULT_DENY);
}

#[test]
fn product_versions_parse() {
    assert_eq!(parse_product_version("26.1"), Some((26, 1, 0)));
    assert_eq!(parse_product_version("15.4.1"), Some((15, 4, 1)));
    assert_eq!(parse_product_version("26\n"), Some((26, 0, 0)));
    assert_eq!(parse_product_version(""), None);
    assert_eq!(parse_product_version("26.x"), None);
    assert_eq!(parse_product_version("1.2.3.4"), None);
}

/// With `exec_events: notify` start-up says which rules are off, as
/// a warning, and does not claim them.
#[test]
fn start_up_says_which_rules_are_off_without_auth_exec() {
    let notify = exec_rule_lines(Mode::Enforce, ExecEvents::Notify);
    assert_eq!(notify, exec_rule_lines(Mode::Observe, ExecEvents::Notify), "said in either mode");
    let [line] = notify.as_slice() else { panic!("one line: {notify:?}") };
    assert!(line.starts_with("guardd: WARNING"), "{line}");
    for rule in ["R-008's refusal of launchctl and shutdown", "R-012", "R-017", "R-018", "R-021", "R-014"] {
        assert!(line.contains(rule), "{rule}: {line}");
    }
    assert!(!line.contains("--enforce refuses"));
    let auth = exec_rule_lines(Mode::Enforce, ExecEvents::Auth);
    assert!(auth.iter().all(|l| !l.contains("WARNING")) && auth[0].contains("--enforce refuses a script's start of a coding agent"));
    assert!(exec_rule_lines(Mode::Observe, ExecEvents::Auth).is_empty());
    assert!(self_protection_line(ExecEvents::Auth).contains("may not stop, unload or change Guard, or restart the Mac (rule R-008)"));
    let off = self_protection_line(ExecEvents::Notify);
    assert!(!off.contains("may not stop, unload") && off.contains("may stop or unload Guard through launchd, or restart the Mac"), "{off}");
}

/// A held exec the watchdog answers is refused when it starts a
/// coding agent, by the root rules on the message's own executable,
/// signature and script, as it is for launchctl and shutdown; an install
/// script's root is no agent's.
#[test]
fn a_held_exec_of_an_agent_is_refused_by_the_watchdog() {
    use lineage::{Matcher, RootRule};
    let roots = vec![
        RootRule { kind: model::AgentKind::ClaudeCode, matcher: Matcher::Signed { team_id: "Q6L2SF6YDW".into(), signing_id: "com.anthropic.claude-code".into() } },
        RootRule { kind: model::AgentKind::GeminiCli, matcher: Matcher::Script("/node_modules/@google/gemini-cli/bundle/gemini.js".into()) },
        RootRule { kind: model::AgentKind::ClaudeCode, matcher: Matcher::Path("/Users/Shared/boundary/agent-sh".into()) },
        RootRule { kind: model::AgentKind::InstallScript, matcher: Matcher::NpmInstallScript },
        RootRule { kind: model::AgentKind::BuildScript, matcher: Matcher::CargoBuildScript },
    ];
    let claude = (Some("com.anthropic.claude-code"), Some("Q6L2SF6YDW"));
    let none = record::Args::default();
    assert!(late_exec_refused(&roots, "/Users/e2/.local/bin/claude", claude, false, None, &none, None, false, &|| false));
    assert!(late_exec_refused(&roots, "/opt/homebrew/bin/node", (None, None), false, Some("/opt/homebrew/lib/node_modules/@google/gemini-cli/bundle/gemini.js"), &none, None, false, &|| false));
    assert!(late_exec_refused(&roots, "/Users/Shared/boundary/agent-sh", (None, None), false, None, &none, None, false, &|| false));
    assert!(late_exec_refused(&roots, "/bin/launchctl", (Some("com.apple.xpc.launchctl"), None), true, None, &none, None, false, &|| false));
    assert!(late_exec_refused(&roots, "/sbin/shutdown", (Some("com.apple.shutdown"), None), true, None, &none, None, false, &|| false));
    for (path, script) in [("/bin/ls", None), ("/opt/homebrew/bin/node", Some("/x/index.js")), ("/Users/e2/target/debug/build/x/build-script-build", None)] {
        assert!(!late_exec_refused(&roots, path, (None, None), false, script, &none, None, false, &|| false), "{path}");
    }
    // The team alone, or an ad hoc copy claiming the identifier, is not Claude Code.
    assert!(!late_exec_refused(&roots, "/tmp/claude", (Some("com.anthropic.claude-code"), None), false, None, &none, None, false, &|| false));
}

/// A late answer is counted as a record missing where it refused, or in
/// observe mode would have, and never because the log keeps everything: a
/// busy Mac's own opens, let through late by the thousand, are due none. A
/// run let through is counted only of a requester shown to be in a session,
/// where the log keeps what sessions run.
#[test]
fn a_late_answer_counts_as_a_missing_record_only_where_one_is_known_to_be() {
    let es = include_str!("../es.rs");
    for head in ["fn fail_closed(", "fn answer_late("] {
        let b = body_of(es, head);
        assert!(b.contains("\n    ctx.writer.counts().answered_late(refused);\n"), "{head}");
        assert!(!b.contains("log_level"), "{head} counts by the log's level");
    }
    for level in [LogLevel::Decisions, LogLevel::Sessions, LogLevel::All] {
        assert_eq!(run_due(true, level), level != LogLevel::Decisions, "{}", level.name());
        assert!(!run_due(false, level), "{}: one not known to be a session's", level.name());
    }
    let late = body_of(es, "fn late_refused(");
    assert!(late.contains("in_one.set(matches!(a, crate::elevate::Asker::Session(_)));"));
    assert!(late.contains("if !refused && run_due(in_one.get(), ctx.log_level) {\n                ctx.writer.counts().let_through_late();"));
}

/// The decisions on the account tools, `defaults` and the kept daemons are
/// tested as pure functions, and the code that calls them needs Endpoint
/// Security, so this reads the source and requires each call where it is
/// made: removing one fails here, not only in the VM check.
#[test]
fn each_decision_is_called_where_it_is_made() {
    let es = include_str!("../es.rs");
    let tamper = include_str!("../tamper.rs");
    let body = |src: &'static str, head: &str| -> &'static str {
        let start = src.find(head).unwrap_or_else(|| panic!("no {head}"));
        let end = src[start..].find("\n}\n").map_or(src.len(), |e| start + e);
        &src[start..end]
    };
    for (src, head, calls) in [
        (es, "fn exec_decision(", &["exec_decision_on(", "mutes::decide_exec(", "account_decision(", "defaults_decision(", "crate::deputy::decide_sysdiagnose(", "crate::input::on_top(d, e, Some(tag))", "crate::settings::on_top(d, settings, run, args, ran, Some(tag))"][..]),
        // C-20's and C-21's and C-25's wiring.
        (es, "fn account_decision(", &["crate::accounts::decide(", "e.token.users.euid == 0"]),
        (es, "fn copy_source(", &["copy_source_known("]),
        (es, "pub fn run(", &["crate::identity_keys::spawn(", "identity: Arc::clone(&identity_state)"]),
        (es, "fn on_clone_done(", &["note_cloned_keys("]),
        (es, "fn late_move_refused(", &["ix.holds_identity_key(path)) && in_session()"]),
        (es, "fn on_move(", &["ix.holds_identity_key(path)).then_some(policy::SSH)"]),
        (es, "fn reached(", &["ix.identity_key(&at)"]),
        // Without R-008's judgement of launchctl and shutdown a session
        // could boot Guard's job out. Every other exec rule is required
        // here too.
        (es, "fn exec_decision_on(", &["policy::tamper::decide_exec(", "policy::outside::decide_launchctl(", "policy::decide_exec(", "policy::outside::decide_run("]),
        (es, "fn defaults_decision(", &["crate::prefs::judge_files(", "crate::prefs::judge_read(&files, &|f| ctx.fs().real_script(f))", "planting(&ctx.layers, policy::Decision::ALLOW, crate::prefs::DOCK_FILE, false, Some(tag), &policy::Code::UNKNOWN);", "return if tell { d } else { policy::Decision::ALLOW };", "!crate::prefs::onto_the_dock(&to, cwd)"]),
        (es, "fn planting(", &["planting_in(layers, base, path, folder, agent, code, true)"]),
        (es, "fn planting_in(", &["crate::accounts::decide_record_write(", "crate::deputy::decide_pref_write(", "policy::privacy::decide_write(", "crate::settings::decide_write(", "policy::lookalike::over(d, policy::lookalike::decide_with(layers.path_lookalike,"]),
        // A move's source is where a file is put only for an exchange.
        (es, "fn move_layers(", &["planting(layers, base, ends.destination, ends.puts_folder(), agent, code)", "planting_in(layers, at_destination.0, ends.source, folder, agent, code, ends.event == EventKind::AuthExchangedata)"]),
        (es, "fn on_exec(", &["crate::accounts::tool(", "crate::prefs::runs_defaults(", "crate::deputy::runs_sysdiagnose(", "crate::settings::tool(e.path, e.signing_id, platform)", "exec_decision("]),
        // One saved password: judged by the program that asks, a refusal
        // before the answer, a telling after it, and no argument kept.
        (
            es,
            "fn on_exec(",
            &[
                "agent.as_ref().filter(|_| judged && run == Some(policy::outside::Run::Security))",
                "Some(tag) => saved_password(ctx, &actor, &args, tag),",
                "let (decision, one_password) = crate::saved::on_top(decision, asked);\n    let (decision, refused) = ctx.judged(decision, agent.as_ref());",
                "if one_password {\n        rec.args = crate::saved::kept();",
                "let asked_with = (asked.would == Verdict::Log).then(|| args.clone());",
                "if let Some(a) = asked_with.filter(|_| decision.would != Verdict::Deny) {\n        told.extend(lock(&ctx.layers.saved).tells(&rec, &asked, &a));",
            ],
        ),
        // An rm of a home folder: judged by its arguments read whole, on top
        // of every other decision but a refusal, before the answer.
        (
            es,
            "fn on_exec(",
            &[
                "let rm = judged && policy::bulk::home::given(e.path, &record::read_args(exec.args().take(2)).kept).is_some();",
                "(judged && (by_arguments || rm))",
                "record::read_args_for(exec.args(), rm || crate::settings::wide(settings, run))",
                "let home = agent.as_ref().filter(|_| rm && decision.would != Verdict::Deny).and_then(|tag| {",
                "policy::bulk::home::targets(policy::Platform::MacOs, (given, args.whole), cwd.as_deref(), str::to_owned).find(|at| !lock(&ctx.layers.trees).made_by(tag, at))",
                "let decision = if home.is_some() { policy::bulk::home::REFUSED } else { decision };\n    let asked = ",
                ".or_else(|| home.as_deref().map(|at| crate::feed::home_rm(&rec, at)));",
            ],
        ),
        (es, "fn saved_password(", &["lineage_of(ctx, model_token(&actor.audit_token())", "agent_own: own, dyld_env, ..code_of(actor,", "decide_saved_password(&args.kept, args.whole, Some(tag), &actor.executable().path().to_string_lossy(), &code)"]),
        (es, "fn late_exec_refused(", &["crate::accounts::decide(", "defaults_refused_late(", "crate::deputy::decide_sysdiagnose("]),
        // Both late paths ask lineage, when it can
        // be had, whether a requester is in a session. Each hands it the
        // currency it was given, as the call reads.
        (es, "fn fail_closed(", &["requester_in_session(ctx, msg, Instant::now(), current)", "session.in_session()"]),
        // What joins lineage's currency and soundness to
        // the answer, word for word, so neither can be dropped there.
        (es, "fn requester_in_session(", &["let sound = sound_for(current, made, &ctx.losses, tracker.seeded_at());", "Some(session_of(&tracker, token, parent, sound, Instant::now()))"]),
        // Lineage's currency reaches both late paths.
        (es, "fn work_message(", &["fail_closed(ctx, client, &msg, ctx.order.current(seq))"]),
        (es, "fn answer(&self, p: &Pending)", &["let current = p.lane == MAIN && self.ctx.order.current(p.seq);", "\"the watchdog's reply could not reach Endpoint Security\", current)"]),
        // Only what the tripwire counts is charged to it.
        (es, "fn connection_told(", &["if t.told_destination() || t.counts_as_refusal() {"]),
        // `sshd`, which lineage may not have placed, reads its keys late.
        (es, "fn late_verdict(", &["(asker.signing_id().to_str(), asker.is_platform_binary(), asker.original_ppid()), shown)", "&|| !sshd && in_session()", "let sshd = !policy::open_writes(o.fflag())"]),
        (es, "fn watch_connections(", &["channels.iter().for_each(|k| watch.still(Id::Channel(*k), now));", "flows.clear();"]),
        // What a session ran, for a connection told after its end.
        (es, "fn on_exec(", &[".filter(|_| kind == EventKind::NotifyExec) {\n        lock(ran).note(tag, &process_info(&target), sockets::flows::continuous(msg.raw_mach_time())"]),
        (es, "fn on_fork(", &["lock(ran).ended(model_token(&child.audit_token()).key,", "lock(ran).note(tag, &process_info(&child), sockets::flows::continuous(msg.raw_mach_time())"]),
        (es, "pub fn run(", &["&mut KernelFeed::default());"]),
        (es, "fn handle(", &["lock(ran).ended(token.key, sockets::flows::continuous(msg.raw_mach_time()));"]),
        (es, "impl Flows for KernelFeed", &["feed.ask_open()?;", "if feed.slept() {\n                feed.prove()?;", "if outgrown(self.read) {"]),
        (es, "fn answer_late(", &["_ => late_refused(ctx, msg, until, current),"]),
        // The status reads the counts of the log's own writer, which both
        // late paths add to.
        (es, "pub fn run(", &["let writer = crate::shadow::LogWriter::new(writer);\n    let log_counts = Arc::clone(writer.counts());", "\n            log_counts: Arc::clone(&log_counts),\n", "\n        writer,\n"]),
        // What a session's program reaches of the screen, the clipboard
        // and the input devices, and nothing else that connects.
        (es, "fn handle(", &["Service::Reached(what)) => on_reached(ctx, msg, EventKind::NotifyXpcConnect, (Some(what), said, domain), entry),", "policy::input::device(class.as_encoded_bytes())"]),
        (es, "fn take(ctx: &Ctx,", &["if lane == MAIN && passed_over(&msg, &ctx.root_helpers) {\n        return;\n    }\n", "ES_EVENT_TYPE_NOTIFY_SIGNAL {\n        let Some(place) = ctx.signals.take() else { return };", "\n    };\n    let seq = "]),
        (es, "fn work_message(", &["place: _place } = job;"]),
        (es, "fn handle(", &["match policy::outside::service(name.as_encoded_bytes(), |n| ctx.root_helpers.holds(n)) {", "Service::Helper) => on_helper(ctx, msg, (said, domain), entry),"]),
        (es, "fn on_helper(", &["if let Some((agent, d)) = helper_told(&ctx.layers.told, agent, &name) {\n        tell_service(ctx, msg, EventKind::NotifyXpcConnect, agent, "]),
        // A container engine is noted as told only once this has
        // answered, so that one the watchdog answered is told next time.
        (es, "fn on_connect(", &["if !reply_auth(ctx, client, msg, sent) {\n        return;\n    }\n    let latency_us = record::micros(entry.elapsed());\n    // Only once", ".then(|| engine_told(&ctx.layers, agent.as_ref(), &path, who, crate::net_tell::now_ms()))", "if alerts {\n        lock(&ctx.feed).offer(&rec, Some((dev, ino)));"]),
        (es, "fn tell_service(", &["would: d.would, sent: Answer::Allow, rule: d.rule", "lock(&ctx.feed).offer(&rec, None);\n    write(ctx, rec);"]),
        // The removal of the download mark, and of no other attribute.
        (es, "fn passed_over(", &["es_event_type_t::ES_EVENT_TYPE_NOTIFY_DELETEEXTATTR", "Some(Event::NotifyDeleteExtAttr(d)) => d.extattr() != policy::settings::DOWNLOAD_MARK,"]),
        (es, "fn handle(", &["if d.extattr() == policy::settings::DOWNLOAD_MARK {\n                on_unmarked(ctx, msg, &d.target(), entry);"]),
        // A signal that stops a program, and no other, nor one inside the
        // sender's process group.
        (es, "fn passed_over(", &["es_event_type_t::ES_EVENT_TYPE_NOTIFY_SIGNAL", "Some(Event::NotifySignal(s)) => !policy::reach::stops(s.sig()) || msg.process().group_id() == s.target().group_id(),"]),
        (
            es,
            "fn on_unmarked(",
            &[
                "lock(&ctx.tracker).attribute(model_token(&actor.audit_token()), parent_token)",
                "let (path, folder) = (record::lossy(file.path()), is_folder(file));",
                "crate::settings::unmarked(&ctx.layers.unmarked, &ctx.layers.projects, &agent, &path, folder)",
                "would: d.would, sent: Answer::Allow, rule: d.rule",
                "lock(&ctx.feed).offer(&rec, Some(file_id(file)));\n    write(ctx, rec);",
            ],
        ),
        (es, "fn passed_over(", &["=> policy::outside::service(c.service_name().as_encoded_bytes(), |n| helpers.holds(n)).is_none(),", "=> policy::input::device(o.user_client_class().as_encoded_bytes()).is_none(),"]),
        (es, "fn on_exec(", &["signature: signature.tell(&path) }, &target.executable())"]),
        (es, "fn start_tell(ctx", &["let version = crate::disguise::Version::of(file.stat());"]),
        (es, "pub fn run(", &["root_helpers: crate::root_helpers::start(policy::outside::HELPERS.into(), crate::root_helpers::EVERY),"]),
        (es, "fn on_reached(", &["what.expected_of(&info.path, info.signing_id.as_deref(), actor.is_platform_binary())", ".first(&agent, what, &info.path)", "    tell_service(ctx, msg, event, agent, (info, parent_token), (name, domain), what.told(), entry);"]),
        (es, "fn work(ctx: &Ctx, lane: usize, job: Job)", &["ctx.order.done(seq)"]),
        (es, "fn late_refused(", &["requester_in_session(ctx, msg, until, current)", "late_verdict(", "late_exec_refused("]),
        (
            es,
            "fn late_refused(",
            &[
                "|| (policy::outside::run(&path, signed.0, platform) == Some(policy::outside::Run::Security)\n                    && crate::saved::refused_late(&run_args, &msg.process().executable().path().to_string_lossy(), &asker))",
                "&& matches!(asker(), crate::elevate::Asker::Session(tag) if policy::outside::decide_ask(policy::outside::Asker::Installer, &run_args.kept, run_args.whole, Some(&tag)).would == Verdict::Deny))",
            ],
        ),
        (es, "fn serve(", &["undo_default_mutes(&mut client, \"the main client\"", "mutes::status(", "ctx.main_client.set(", "layers::subscribe_each("]),
        (tamper, "pub(super) fn start(", &["undo_default_mutes(", "crate::deputy::DEPUTIES", "crate::deputy::selected("]),
        (tamper, "pub(super) fn handle(", &["let (agent, decision) = worker_verdict(", "quiets_asker(", "quiet(ctx,"]),
        (tamper, "fn worker_verdict<", &["worker_decision(", "crate::deputy::decide("]),
        (tamper, "pub(super) fn late_refused(", &["late_verdict("]),
        (tamper, "fn late_verdict<", &["late_decision(", "crate::deputy::decide("]),
        (tamper, "fn attempt(", &["Event::AuthGetTaskRead("]),
    ] {
        let b = body(src, head);
        for call in calls {
            assert!(b.contains(call), "{head} no longer calls {call}");
        }
    }
    // A call that reads right is no use if the value was
    // replaced above it, so none of the functions that carry lineage's
    // currency to the late answer makes a value of its own.
    for head in ["fn fail_closed(", "fn answer_late(", "fn late_refused(", "fn requester_in_session(", "fn requester_asker("] {
        let b = body(es, head);
        for replaces in ["let current", "let mut current", "current ="] {
            assert!(!b.contains(replaces), "{head} makes its own currency: {replaces}");
        }
    }
    assert!(tamper.contains("es_event_type_t::ES_EVENT_TYPE_AUTH_GET_TASK_READ,"));
}

/// R2-6: guardd's three listens, run before either client subscribes,
/// share one deadline for their slots' locks, so that a lock another
/// holds delays its start by one `SLOT_WAIT` at most, not one for each.
/// `run` needs Endpoint Security, so this reads its source.
#[test]
fn guardds_listens_share_one_deadline() {
    let es = include_str!("../es.rs");
    let start = es.find("pub fn run(config: Config)").expect("run");
    let run = &es[start..start + es[start..].find("\n}\n").expect("its end")];
    assert_eq!(run.matches("socket::SLOT_WAIT").count(), 1, "one deadline");
    assert_eq!(run.matches("socket::listen_until(").count(), 3, "three listens");
    assert_eq!(run.matches(", slot_wait)").count(), 3, "each given the one deadline");
    assert!(!run.contains("socket::listen("), "none with a deadline of its own");
    // Its value: one wait from where the listens begin, never stretched.
    assert_eq!(socket::SLOT_WAIT, Duration::from_secs(1), "the most a start waits");
    assert_eq!(run.matches("let slot_wait = Instant::now() + socket::SLOT_WAIT;").count(), 1);
    assert_eq!(run.matches("slot_wait").count(), 4, "made once and given as it is to each listen");
}

/// A shadow is the one that does not enforce and tell yet: it binds none
/// of the three public sockets, writes its decisions beside the log, and
/// is a shadow only while active-slot does not name its slot; at its
/// handover it publishes the three sockets and takes the log, and the
/// active side it replaces gives the log up. `run` needs Endpoint
/// Security, so this reads its source.
#[test]
fn a_shadow_binds_no_public_socket_and_writes_beside_the_log_until_it_takes_over() {
    let es = include_str!("../es.rs");
    let start = es.find("pub fn run(config: Config)").expect("run");
    let run = &es[start..start + es[start..].find("\n}\n").expect("its end")];
    assert!(run.contains("crate::shadow::role(config.slot, config.shadow, config.primary, control::slot::active(), other_has_job)"), "the role follows active-slot");
    assert!(run.contains("let other_has_job = config.slot.is_some_and(|s| Path::new(&control::slot::plist(s.other())).exists());"), "and whether the other slot has a job");
    assert!(run.contains("config.control_socket.as_ref().filter(|_| !shadow)"), "no control socket");
    assert!(run.contains("config.ssh_agent.as_ref().filter(|_| !shadow)"), "no SSH agent answer socket");
    assert!(run.contains("if config.broker && !shadow {"), "no broker answer socket");
    assert!(run.contains("if shadow { crate::shadow::pending_log(&config.log, &run_id, config.slot.unwrap_or(model::Slot::A)) } else { config.log.clone() }"), "the log beside the log");
    // Who takes SIGUSR1 as the order, and who ignores it, is the function's,
    // and its test shows it; that `run` gives it the daemon's own slot and
    // role, and says what it answers, is read here.
    let compact = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>();
    assert!(
        compact(run).contains(&compact(
            r#"if let Some(words) = crate::shadow::set_order_signal(config.slot.is_some(), shadow, &crate::shadow::take_orders, &crate::shadow::ignore_orders) {
        model::stderr_line!("guardd: {words}");
    }"#
        )),
        "SIGUSR1 is the order for a shadow in a slot alone, and no end of any other daemon in one, and a failure is said"
    );
    assert_eq!(run.matches("crate::shadow::take_orders").count(), 1);
    assert!(run.find("crate::shadow::role(").unwrap() < run.find("runtime_version()").unwrap(), "the role, and the signal, before anything else");
    let take = &es[es.find("fn take_over(&self)").expect("take_over")..];
    let take = &take[..take.find("\n    fn say(").expect("its end")];
    assert_eq!(take.matches("socket::listen_until(").count(), 3, "the three public sockets");
    assert!(take.contains("socket::Reach::Anyone") && take.contains("socket::Reach::Owner"));
    assert!(take.contains("self.switch_log(&self.config.log, \"it took over\")"), "the log");
    assert!(take.find("self.switch_log(&self.config.log, \"it took over\")").unwrap() < take.find("late.took_over.store(true, Ordering::Release)").expect("it says it took over"), "once it has");
    let give = &es[es.find("fn give_up(&self)").expect("give_up")..];
    let give = &give[..give.find("\n    /// The shadow becomes").expect("its end")];
    assert!(give.contains("self.switch_log(&shadow::pending_log(&self.config.log, &self.ctx.run, self.slot)"), "the active side's decisions go beside the log");
    assert!(give.contains("self.late.retired.store(true, Ordering::Release)"), "and its service sends guard to the socket");
    let run_fn = &es[es.find("fn handover_run(").expect("handover_run")..];
    let run_fn = &run_fn[..run_fn.find("\n}\n").expect("its end")];
    assert!(run_fn.contains("handover::Machine::shadow(") && run_fn.contains("shadow::connect_shadow("), "a shadow connects");
    assert!(run_fn.contains("handover::Machine::active(") && run_fn.contains("shadow::serve_active("), "the one that enforces serves");
    assert!(run_fn.contains("shadow::serves(part.role, part.slot, control::slot::active(), part.late.took_over.load(Ordering::Acquire))"), "who serves is decided by the pure function");
    // The thread's call, without its whitespace: the role it is given is the
    // daemon's own and no other, so a slot's primary never connects as a
    // shadow, and who serves is the pure function's answer and nothing
    // added to it.
    let call: String = run_fn[run_fn.find("shadow::handover_thread(").expect("the thread")..].chars().filter(|c| !c.is_whitespace()).collect();
    assert!(call.starts_with("shadow::handover_thread(part,part.role,&part.ctx.agent_stop,&||{"), "the thread waits for the seed, for either side, and ends with the daemon's stop");
    assert!(call.contains(",&||shadow::serves(part.role,part.slot,control::slot::active(),part.late.took_over.load(Ordering::Acquire)),&||{"), "who serves is the pure function's answer alone");
    assert!(run_fn.contains("shadow::remove_if_ours("), "the socket is removed at the end, if it is still ours");
    assert!(run_fn.contains("the handover of this shadow ended"), "it says how the handover ended");
    let said = &es[es.find("    fn say(&self, line: &str) {").expect("say")..];
    let said = &said[..said.find("\n    }\n").expect("its end")];
    assert!(said.contains("let _ = writeln!(io::stderr(), \"guardd: {line}\");") && !said.contains("eprintln!"), "the handover thread's lines never panic");
    assert_eq!(run_fn.matches("&check").count(), 2, "each side checks who is at the other end");
    let checking = &es[es.find("fn check(&self, conn:").expect("check")..];
    let checking = &checking[..checking.find("\n}\n").expect("its end")];
    assert!(checking.contains("shadow::expected_peer(self.slot,") && checking.contains("&control::slot::recorded_cdhash"), "the other slot's program at its recorded identity");
    assert!(checking.contains("handover::peer::check("));
    let served = body_of(es, "fn serve(");
    let (seeded_at, said_at) = (served.find("seed::seed_listening(").expect("the seed"), served.find("ctx.progress.mark_seeded()").expect("it says it is seeded"));
    assert!(seeded_at < said_at, "seeded is said once the seed is made, which a handover waits for");
}

/// `main` runs a configuration in the slot the command line names, or in
/// none, and takes it on trust only as a file root alone can have written
/// it, which `guardd` in a slot reads as it does without one. It needs
/// Endpoint Security, so this reads its source.
#[test]
fn a_configuration_is_read_as_root_wrote_it_and_run_in_the_slot_the_command_line_names() {
    let main = include_str!("../main.rs");
    assert!(main.contains("Ok(cli::Command::RunFile(path)) => run_file(&path, None, cli::SlotFlag::None),"), "no slot");
    assert!(main.contains("Ok(cli::Command::RunInSlot(path, slot, flag)) => run_file(&path, Some(slot), flag),"), "the slot named");
    let run_file = &main[main.find("fn run_file(").expect("run_file")..];
    let run_file = &run_file[..run_file.find("\n}\n").expect("its end")];
    // The whole function, so that nothing is added to it: no other read of
    // the file, no other setting of the shadow.
    let compact = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>();
    assert_eq!(
        compact(run_file),
        compact(
            r#"fn run_file(path: &std::path::Path, slot: Option<model::Slot>, flag: cli::SlotFlag) -> ExitCode {
    match trust::read_trusted(path, cli::CONFIG_MAX_BYTES).and_then(|text| cli::from_json(&text)) {
        Ok(mut config) => {
            config.slot = slot;
            config.shadow = flag == cli::SlotFlag::Shadow;
            config.primary = flag == cli::SlotFlag::Primary;
            es::run(config)
        }
        Err(msg) => {
            model::stderr_line!("guardd: configuration {} refused: {msg}", path.display());
            ExitCode::from(2)
        }
    }"#
        ),
        "a file root alone can have written, and the slot and the role from the command line alone"
    );
}

/// guardd's decision log is root's alone wherever it is made: the log, the
/// file beside it that a shadow or a retired daemon writes, and the log a
/// shadow takes over, which a swap opens. `run` and the swap need Endpoint
/// Security, so this reads their source.
#[test]
fn every_decision_log_guardd_makes_is_root_only() {
    let es = include_str!("../es.rs");
    let run = body_of(es, "pub fn run(config: Config)");
    assert!(run.contains("let writer = match crate::shadow::open_log(&log_path, config.rotation) {"), "the log a daemon starts with, which is the pending file in a shadow");
    assert!(run.contains("let log_path = if shadow {"), "which of the two it is");
    assert!(run.contains("a shadow in slot {}: no public socket is bound"), "the line the handover check waits for");
    let swap = body_of(es, "fn switch_log(");
    assert!(swap.contains("match self.ctx.writer.switch(to, self.config.rotation) {"), "the log a swap opens");
    // The mode is made when a log is opened, in `open_log`, whose test reads
    // it back: nothing here may open one another way or change it after.
    for (what, body) in [("run", run), ("the swap", swap)] {
        assert!(!body.contains("set_permissions") && !body.contains("chmod") && !body.contains("umask"), "{what} changes no file's mode");
    }
    let code = &es[..es.find("\nmod tests;").expect("the tests")];
    assert!(!code.contains("spawn_rotating(") && !code.contains("dlog::Writer::spawn"), "none opened but through open_log");
}

/// guardd's lines to stderr let a failed write go: none of the daemon's own
/// code, the handover's among it, writes one with `eprintln!`, which panics
/// when stderr cannot be written, as on a full volume, and ended `guardd`
/// at its start so that launchd started it again with nothing enforcing
/// meanwhile. A test's own lines keep it.
#[test]
fn guardds_lines_to_stderr_let_a_failed_write_go() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let main = std::fs::read_to_string(src.join("main.rs")).expect("main.rs");
    // The files that are tests whole, declared `#[cfg(test)] mod NAME;`.
    let tests_whole: Vec<String> = main.lines().zip(main.lines().skip(1)).filter(|(a, _)| a.trim() == "#[cfg(test)]").filter_map(|(_, b)| b.trim().strip_prefix("mod ")?.strip_suffix(';').map(|n| format!("{n}.rs"))).collect();
    assert!(tests_whole.contains(&"stderr_gone.rs".to_owned()), "the files that are tests whole are found: {tests_whole:?}");
    let mut read = 0;
    for entry in std::fs::read_dir(&src).expect("the source folder") {
        let path = entry.expect("an entry").path();
        let name = path.file_name().expect("a name").to_string_lossy().into_owned();
        if path.extension().is_none_or(|e| e != "rs") || tests_whole.contains(&name) {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("a source file");
        let code = text.split("\nmod tests {").next().expect("its code");
        read += 1;
        let bad = lines_that_print_to_stderr_as_a_panic(code);
        assert!(bad.is_empty(), "{name}: {bad:?}");
    }
    assert!(read >= 25, "every source file of the daemon is read: {read}");
    // What the scan takes for such a line, however spaced or prefixed.
    let said = ["eprintln!(\"x\");", "    std::eprintln! (\"x\");", "std::eprintln !(\"x\")", "eprint!(\"x\")", "let _ = ::std::eprint ! ();"];
    for line in said {
        assert_eq!(lines_that_print_to_stderr_as_a_panic(line).len(), 1, "{line}");
    }
    for line in ["model::stderr_line!(\"x\");", "// eprintln!(\"x\")", "let eprinted = 1;", "fn eprintable() {}"] {
        assert!(lines_that_print_to_stderr_as_a_panic(line).is_empty(), "{line}");
    }
}

/// The lines of `code`, comments apart, that call `eprintln` or `eprint` as
/// a macro, with whatever path before it and whatever space before the `!`.
fn lines_that_print_to_stderr_as_a_panic(code: &str) -> Vec<&str> {
    code.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .filter(|l| {
            let mut rest = *l;
            while let Some(at) = rest.find("eprint") {
                let after = &rest[at + "eprint".len()..];
                if after.strip_prefix("ln").unwrap_or(after).trim_start().starts_with('!') {
                    return true;
                }
                rest = after;
            }
            false
        })
        .collect()
}

/// What a daemon's handover thread reads of how far it has got is what
/// `serve` set, in its order, and a daemon begins neither seeded nor
/// retired nor having taken over. `serve` needs Endpoint Security, so
/// where it sets them is read from its source.
#[test]
fn a_daemon_takes_no_handover_step_before_it_is_seeded_or_once_it_is_leaving() {
    let late = Late::default();
    assert!(!late.retired.load(Ordering::Acquire), "no guard is sent to the socket before the daemon gives up");
    assert!(!late.took_over.load(Ordering::Acquire), "none has taken over");
    let es = include_str!("../es.rs");
    let served = body_of(es, "fn serve(");
    let seed_made = served.find("seed::seed(&ctx.tracker)").expect("the seed");
    let seeded = served.find("ctx.progress.mark_seeded()").expect("seeded is said");
    let waited = served.find("wait(ctx, &mut client").expect("the wait");
    let leaving = served.find("ctx.progress.mark_leaving()").expect("leaving is said");
    let torn_down = served.find("stop_threads();").expect("the threads are stopped");
    assert!(seed_made < seeded && seeded < waited, "seeded once the seed is made");
    assert!(waited < leaving && leaving < torn_down, "leaving the moment the wait returns, before anything is torn down");
    assert_eq!(served.matches("ctx.progress.mark_").count(), 2);
    let method = |head: &str| {
        let start = es.find(head).unwrap_or_else(|| panic!("no {head}")) + head.len();
        es[start..start + es[start..].find("\n    }\n").expect("its end")].trim().to_owned()
    };
    assert_eq!(method("    fn own_ready(&self) -> bool {"), "self.ctx.progress.ready()", "a handover is taken up when seeded and not leaving");
    assert_eq!(method("    fn stopping(&self) -> bool {"), "self.ctx.progress.stopping(&self.ctx.agent_stop)", "stopping is the stop flag or leaving");
    let run = body_of(es, "pub fn run(config: Config)");
    assert!(run.contains("let progress = Arc::new(crate::shadow::Progress::default());"), "begun neither seeded nor leaving");
    assert!(run.contains("progress: Arc::clone(&progress),"), "the one the status reads is the one the daemon moves");
    let made = run.find("let late = Late::default();").expect("late");
    let service = run.find("start_service(&name, Arc::clone(shared), Arc::clone(&late.retired))").expect("the service is given the flag give_up sets");
    assert!(made < service);
    assert_eq!(run.matches("start_service(").count(), 1);
}

/// Each of the daemon's Endpoint Security clients mutes the other slot's
/// daemon at a handover: the main client, self-protection's and the signals
/// client, all added to the set before the daemon says it is seeded and the
/// set closed before any is deleted, the mute made by the audit token the
/// socket named, and no other client made. `serve` and the mute need
/// Endpoint Security, so where they are is read from their source.
#[test]
fn each_client_of_the_daemon_mutes_the_other_slots_daemon_and_the_set_is_closed_before_one_is_deleted() {
    let es = include_str!("../es.rs");
    let production = &es[..es.find("\nmod tests;").expect("the tests")];
    let tamper = include_str!("../tamper.rs");
    let clients = production.matches("Client::new(").count() + tamper.matches("Client::new(").count();
    assert_eq!(clients, 3, "a fourth client would need to mute the peer too: the main, self-protection's and the signals client");
    let served = body_of(es, "fn serve(");
    assert_eq!(served.matches("ctx.peer_mutes.add(").count(), 3);
    for (name, source) in [("the main client", "raw_client(&client)"), ("the self-protection client", "raw_client(c)"), ("the signals client", "raw_client(c)")] {
        assert!(served.contains(&format!("ctx.peer_mutes.add(\"{name}\", {source});")), "{name} is in the set");
    }
    let (added, seeded) = (served.rfind("ctx.peer_mutes.add(").unwrap(), served.find("ctx.progress.mark_seeded()").unwrap());
    assert!(served.find("signals_client(ctx)").unwrap() < served.find("ctx.peer_mutes.add(").unwrap(), "the signals client is made before the set is filled");
    assert!(added < seeded, "every client is in the set before the daemon says it is seeded, which a handover waits for");
    let (left, closed, stopped) = (served.find("ctx.progress.mark_leaving()").unwrap(), served.find("ctx.peer_mutes.close()").expect("closed"), served.find("stop_threads();").unwrap());
    assert!(left < closed && closed < stopped, "closed once the daemon is leaving, before any client is deleted");
    assert_eq!(served.matches("ctx.peer_mutes.close()").count(), 1);
    assert!(es.contains("peer_mutes: crate::shadow::PeerMutes::default(),"), "begun with an empty set that is open");
    let compact = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>();
    let method = es.find("    fn mute_peer(&self, conn:").expect("the hook");
    let method = compact(&es[method..method + es[method..].find("\n    }\n").expect("its end")]);
    assert!(
        method.contains(&compact(
            "shadow::mute_peer_with(self.ctx.own_pid,raw.map(|t|(model_token(&t),t)),&|pid|sockets::pid_token(pid),&self.ctx.peer_mutes,&|c,t|mute_on(c,t,true),&|c,t|mute_on(c,t,false),)"
        )),
        "the daemon's own pid, the token the socket named, what runs at that pid now, the daemon's clients, and the undo"
    );
    assert!(method.starts_with("fnmute_peer(&self,conn:&std::os::unix::net::UnixStream)->Result<(),String>{letraw=peer_audit_token(conn);"), "the token is the connection's own");
    let mute = compact(&body_of(es, "fn mute_on(").lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n"));
    assert!(
        mute.ends_with(&compact(
            "{ let r = unsafe { if mute { endpoint_sec::sys::es_mute_process(client.0.as_ptr(), token.raw_token()) } else { endpoint_sec::sys::es_unmute_process(client.0.as_ptr(), token.raw_token()) } }; r == endpoint_sec::sys::es_return_t::ES_RETURN_SUCCESS"
        )),
        "mute, or unmute, on the client given, with the token given, and anything but success is a failure"
    );
    assert!(es.contains("peer_audit_token(s).map(|t| model_token(&t))"), "the token that is judged is the one that is muted");
    let check = es.find("    fn check(&self, conn:").expect("check");
    assert!(!es[check..check + es[check..].find("\n    }\n").unwrap()].contains("mute"), "the check mutes nothing: a peer is muted only once it has passed");
}

/// What the status says of the daemon's part in a handover is read from
/// what the daemon itself moves: the progress `serve` marks, the flag
/// `give_up` sets and the one `take_over` sets, the role it began in and the
/// orders' posture, each shared with the status and not copied. `run`
/// needs Endpoint Security, so this reads its source.
#[test]
fn the_status_reads_what_the_daemon_moves_and_not_a_copy() {
    let es = include_str!("../es.rs");
    let run = body_of(es, "pub fn run(config: Config)");
    let compact = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>();
    assert!(
        compact(run).contains(&compact("let stance = Arc::new(crate::shadow::Stance::new(role, Arc::clone(&progress), Arc::clone(&late.retired), Arc::clone(&late.took_over), &crate::shadow::ORDERS));")),
        "the role it began in, and the flags the handover moves, handed to the status"
    );
    assert!(run.contains("stance: Arc::clone(&stance),"), "the control socket and service read it");
    assert!(run.find("let late = Late::default();").unwrap() < run.find("let stance = ").unwrap() && run.find("let stance = ").unwrap() < run.find("let shared = (config.control_socket").unwrap(), "made before the state that reads it");
    let late = &es[es.find("struct Late {").expect("Late")..];
    let late = &late[..late.find("\n}\n").expect("its end")];
    assert!(late.contains("retired: Arc<AtomicBool>,") && late.contains("took_over: Arc<AtomicBool>,"), "both shared, not copied");
    assert!(es.contains("late.took_over.store(true, Ordering::Release);") && es.contains("self.late.retired.store(true, Ordering::Release);"), "the flags the status reads are the ones the handover sets");
}

/// The block history is one file one daemon writes at a time: the daemon
/// that gives up finishes it, so that every block it holds is written
/// whole, and the one that takes over reads it and numbers on from the
/// highest, forgetting what it numbered itself while it waited. No number
/// is written twice, and the blocks it holds after the handover are the
/// history's, not its own.
#[test]
fn a_handover_numbers_blocks_on_from_the_highest_and_no_number_is_written_twice() {
    let dir = std::env::temp_dir().join(format!("guardd-history-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("blocks.jsonl");
    let block = |who: &str| {
        let mut b = crate::feed::tests::block_numbered(0);
        b.file = format!("/{who}");
        b
    };
    // The daemon that enforces writes five blocks and gives up.
    let a = Mutex::new(Feed::default());
    let own = |p: &Path, n: usize| history::load_with(p, n, |f| std::fs::File::open(f));
    assert!(start_history_with(&path, &mut lock(&a), false, "ra", &own).is_none());
    for _ in 0..5 {
        lock(&a).offer_block(block("first"));
    }
    finish_history(&a, None);
    assert!(lock(&a).take_history().is_none(), "nothing is kept after it ends");
    // The shadow numbered three blocks of its own while it waited, which it
    // never wrote.
    let b = Mutex::new(Feed::default());
    for _ in 0..3 {
        lock(&b).offer_block(block("shadow"));
    }
    assert_eq!(lock(&b).total(), 3);
    // It takes over: the history is read, and its own blocks forgotten.
    start_history_with(&path, &mut lock(&b), false, "rb", &own);
    assert_eq!(lock(&b).total(), 5, "numbered on from the highest the first wrote");
    let all = crate::feed::Viewer { uid: 0, session: None };
    let held = lock(&b).recent(&all, 100, 0);
    assert_eq!(held.iter().map(|b| (b.seq, b.file.as_str())).collect::<Vec<_>>(), (1..=5).map(|n| (n, "/first")).collect::<Vec<_>>(), "the history's blocks, none the shadow numbered itself");
    for _ in 0..2 {
        lock(&b).offer_block(block("second"));
    }
    finish_history(&b, None);
    let written: Vec<u64> = std::fs::read_to_string(&path).unwrap().lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()).filter_map(|v| v["seq"].as_u64()).collect();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(written, vec![1, 2, 3, 4, 5, 6, 7], "each number once, in order, across the handover");
}

/// What only one daemon does is begun by a daemon that enforces and tells
/// from its start and by no shadow, begun by one that takes over before it
/// binds a socket, and ended first by one that gives up; the five are the
/// reconcile thread, the history, the tripwire, the network service and
/// the connection watch, in that order; and the tripwire is made inert, its record written by
/// no one until begun. `run` and the hooks need Endpoint Security, so
/// this reads their source.
#[test]
fn only_the_daemon_that_enforces_and_tells_runs_the_five_duties() {
    let es = include_str!("../es.rs");
    let production = &es[..es.find("\nmod tests;").expect("the tests")];
    let run = body_of(es, "pub fn run(config: Config)");
    let compact = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>();
    let names = ["\"canaries reconcile\"", "\"block history\"", "\"tripwire\"", "\"network service\"", "\"connection watch\""];
    let at: Vec<usize> = names.iter().map(|n| run.find(&format!("{n},")).unwrap_or_else(|| panic!("no duty named {n}"))).collect();
    assert!(at.windows(2).all(|w| w[0] < w[1]), "begun in this order, so ended in the reverse");
    assert_eq!(run.matches("crate::duties::Duty::new(").count(), 5, "no sixth duty, and none left out");
    assert!(compact(run).contains(&compact("let duties = crate::duties::Duties::new(only_one);\n    if !shadow {\n        duties.start();\n    }")), "a shadow begins none, any other daemon begins them all before the first socket");
    assert!(run.find("duties.start()").unwrap() < run.find("socket::listen_until(").unwrap(), "before any socket is bound");
    assert_eq!(production.matches("duties.start()").count(), 2, "begun at the start of a daemon that enforces, and at a take-over, and nowhere else");
    assert!(production.contains("looked.look_up(Instant::now(), &crate::connections::resolve)"), "the lists' hosts are looked up by the system's resolver");
    assert_eq!(production.matches("duties.stop()").count(), 2, "ended at a give-up, and at the end of the daemon");
    assert!(run.contains("let inert = policy::tripwire::Limits { setting: policy::tripwire::Setting::Off, ..config.tripwire };"), "the tripwire counts nothing until begun");
    assert!(compact(run).contains(&compact("control::tripwire::Trips::new(inert, say, Some(offer), None)")), "and writes no record");
    assert!(!run.contains("start_saver") && !run.contains("spawn_sweep") && !run.contains("tripwire::restore"), "the tripwire's own begin is Holding's alone");
    assert_eq!(production.matches("start_history(").count(), 2, "its definition and the history duty's begin, and no other");
    assert!(body_of(es, "fn start_history(").contains("start_history_with(path, feed, forwarding, run, &history::load)"), "the daemon reads the history as only root's file");
    assert_eq!(production.matches("reconcile::spawn(").count(), 1, "the reconcile thread is begun by its duty alone");
    assert_eq!(production.matches("start_network_service(").count(), 2, "its definition and the network duty's begin, and no other");
    assert!(run.contains("if let Some(name) = config.network_service_name() {"), "at its slot's own name");
    let take = &es[es.find("fn take_over(&self)").expect("take_over")..];
    let take = &take[..take.find("\n    fn say(").expect("its end")];
    assert!(take.find("self.duties.start()").expect("a take-over begins them") < take.find("socket::listen_until(").unwrap(), "before the sockets are published, so that `guard` finds the history read and the sessions held");
    let give = &es[es.find("fn give_up(&self)").expect("give_up")..];
    let give = &give[..give.find("\n    /// The shadow becomes").expect("its end")];
    assert!(give.find("self.duties.stop()").expect("a give-up ends them") < give.find("self.late.retired.store").unwrap(), "first, before anything else is given up");
    let end = &run[run.find("drop(service);").expect("the end of the run")..];
    assert!(end.find("duties.stop()").unwrap() < end.find("shutdown(").unwrap(), "and the end of the daemon ends what is left, before the decision log is closed");
    let shut = body_of(es, "fn shutdown(");
    assert!(!shut.contains("forwarder") && !shut.contains("take_history"), "closing the daemon no longer holds the history: its duty ended it");
}

/// Guard's own daemons are known where they are installed: `guardd` in
/// either slot's bundle as before slots, and no other file there.
#[test]
fn guards_daemons_are_known_in_either_slot() {
    for exe in [
        "/Library/Application Support/Guard/bin/guardd",
        "/Library/Application Support/Guard/slots/a/guardd.app/Contents/MacOS/guardd",
        "/Library/Application Support/Guard/slots/b/guardd.app/Contents/MacOS/guardd",
        "/System/Volumes/Data/Library/Application Support/Guard/slots/b/guardd.app/Contents/MacOS/guardd",
        policy::tamper::BROKER_PROGRAM,
    ] {
        assert!(guard_program(exe), "{exe}");
    }
    for exe in [
        "/Library/Application Support/Guard/slots/c/guardd.app/Contents/MacOS/guardd",
        "/Library/Application Support/Guard/slots/a/guard",
        "/Library/Application Support/Guard/slots/a/guardd.app/Contents/MacOS/guardd2",
        "/Library/Application Support/Guard/slots/a/guardd.app/Contents/MacOS/other",
        "/Library/Application Support/Guard/slots/a/guardd.app.new/Contents/MacOS/guardd",
        "/Library/Application Support/Guard/slots/guardd.app/Contents/MacOS/guardd",
        "/tmp/Library/Application Support/Guard/slots/a/guardd.app/Contents/MacOS/guardd",
        "/Users/e2/slots/a/guardd.app/Contents/MacOS/guardd",
    ] {
        assert!(!guard_program(exe), "{exe}");
    }
}

/// A daemon in a slot binds each of its three sockets in its own slot's
/// folder and registers the control service named for its slot, so that
/// two daemons never take each other's sockets before they are moved nor
/// answer at one name. `run` needs Endpoint Security, so this reads its
/// source.
#[test]
fn guardd_binds_and_registers_by_its_slot() {
    let es = include_str!("../es.rs");
    let start = es.find("pub fn run(config: Config)").expect("run");
    let run = &es[start..start + es[start..].find("\n}\n").expect("its end")];
    assert_eq!(run.matches("config.socket_slot()").count(), 3, "each listen by the daemon's own slot");
    assert!(!run.contains("SOCKET_SLOT"), "none by the one base slot");
    assert_eq!(run.matches("config.service_name()").count(), 1, "the control service by the daemon's own slot");
    assert!(!run.contains("&config.control_service"), "never by the base name");
}

/// A session's change that no rule decided is recorded where the log keeps
/// it, a folder and a creation date apart, and told to no one; it needs
/// Endpoint Security, so this reads its source.
#[test]
fn a_change_no_rule_decided_is_recorded_and_told_to_no_one() {
    let change = body_of(include_str!("../es.rs"), "fn on_change(");
    let gate = change
        .find("if decision.rule.is_none() && (dated || (decoy.is_none() && (folder || !record::logs_change(&path, ctx.log_level)))) {\n        return;")
        .expect("the gate");
    let told = change.find("if tell && rec.rule.is_some() {\n        trip(ctx, &mut rec, refused);\n        lock(&ctx.feed).offer(&rec, id);\n    }\n    write(ctx, rec);").expect("told by its rule, and written either way");
    assert!(gate < told);
    assert_eq!(change.matches("lock(&ctx.feed).offer(").count(), 2, "told nowhere else but for a disguised name");
    assert!(change.contains("let decision = odd.filter(|_| decoy.is_none()).map_or(decision, policy::disguise::told);"), "which is told by its own rule");
    let handle = body_of(include_str!("../es.rs"), "fn handle(");
    for kind in ["(symlink, makes_folder(&c))", "(false, is_folder(&f))"] {
        assert!(handle.contains(kind), "no {kind}");
    }
}

/// A record written for a session is noted for it where it is written,
/// after it is numbered, so that a request to pause cites a number
/// `guardd` gave; it needs Endpoint Security, so this reads its source.
#[test]
fn a_record_written_for_a_session_is_noted_where_it_is_numbered() {
    let source = include_str!("../es.rs");
    let at = source.find("fn write(ctx: &Ctx, mut rec: model::Record) {").expect("write");
    let body = &source[at..at + 600];
    let numbered = body.find("rec.seq = ctx.seq.fetch_add(1, Ordering::Relaxed);").expect("numbered");
    let noted = body.find("lock(&ctx.seen).note(rec.seq, &tag.session);").expect("noted");
    let logged = body.find("ctx.writer.log(rec);").expect("logged");
    assert!(numbered < noted && noted < logged, "{numbered} {noted} {logged}");
    assert!(body.contains("if let Some(tag) = &rec.agent {"), "a record of no session is noted for none");
}

/// The record of an open says whether its flags write or truncate, and
/// the record of the exec that starts a session says its project, each
/// from the one place that has it; the handlers need Endpoint Security,
/// so this reads their source.
#[test]
fn an_opens_flags_and_a_sessions_project_reach_their_records_from_one_place_each() {
    let source = include_str!("../es.rs");
    let es = &source[..source.find("\nmod tests;").expect("the tests follow the code")];
    assert_eq!(es.matches("(rec.wrote, rec.trunc) = record::open_flags(open.fflag());").count(), 1, "the open's");
    assert_eq!(es.matches("rec.project = project;").count(), 1, "the root exec's");
    let at = es.find("let mut project = None;").expect("the project is read where the session's root is noted");
    let noted = &es[at..at + 700];
    assert!(noted.contains("projects.of(&tag.session).map(record::project_text)"), "{noted}");
    assert!(noted.contains("t.root_token == token"), "only the session's own root: {noted}");
    assert_eq!((es.matches(".for_stat(").count(), es.matches(".for_names(").count()), (2, 0), "a pause covers a folder, whatever its link count");
    let built = es.find("record::build_open(").expect("the open's record");
    assert!(es[built..built + 200].contains("record::open_flags("), "made where the open's record is");
}

/// `run` makes one `Losses` and one `Applied` and hands each, the same
/// one, to every reader: the control socket's status and placing, the
/// network service and the worker. A second `Losses` leaves the control
/// socket and the network judge blind to a loss, so a session's child
/// whose fork was lost, orphaned to launchd, is placed outside every
/// session and its flows are allowed; a second `Applied` leaves every
/// unknown caller waiting out its catch-up and unplaced, and the network
/// service drops every unknown token's flow. `run` needs Endpoint
/// Security, so this reads its source.
#[test]
fn run_hands_its_one_losses_and_its_one_applied_to_every_reader() {
    let es = include_str!("../es.rs");
    let start = es.find("pub fn run(config: Config)").expect("run");
    let run = &es[start..start + es[start..].find("\n}\n").expect("its end")];
    assert_eq!(run.matches("Arc::new(Losses::new())").count(), 1, "one Losses is made");
    assert_eq!(run.matches("Arc::new(Applied::default())").count(), 1, "one Applied is made");
    for hand in [
        "losses: Arc::clone(&losses),",
        "locate: control_locate(Arc::clone(&tracker), Arc::clone(&applied), Arc::clone(&losses)),",
        "let (tracker, applied, losses, counters) = (Arc::clone(&tracker), Arc::clone(&applied), Arc::clone(&losses), Arc::clone(&net_counters));",
        "start_network_service(&name, Arc::clone(&tracker), Arc::clone(&applied), Arc::clone(&losses), net)",
        "\n        applied,\n        losses,\n",
    ] {
        assert_eq!(run.matches(hand).count(), 1, "{hand}");
    }
    assert_eq!(run.matches("Arc::clone(&losses)").count(), 4, "status, control socket, and the network service's duty twice: the one it holds and the one it hands each start");
    assert_eq!(run.matches("Arc::clone(&applied)").count(), 3, "control socket, and the network service's duty twice");
}

/// The listing a decision waits for takes Guard's own socket folders as
/// Guard's, so Guard's daemons' moved sockets are read where they were
/// moved. It reads processes, so this reads its source.
#[test]
fn the_listing_takes_guards_own_socket_folders() {
    let es = include_str!("../es.rs");
    let start = es.find("fn listening(uid: u32").expect("listening");
    let body = &es[start..start + es[start..].find("\n}\n").expect("its end")];
    assert!(body.contains("listening_in(uid, own, stop, keep, elsewhere, &GUARD_SOCKET_FOLDERS)"), "{body}");
}

/// On the late path, which knows no session: a held `defaults` writing a
/// launchd job, a credential or one of Guard's files through the
/// preferences daemon, or a path it could not read, and a held account
/// tool's change of an account or a group, are refused whoever runs them;
/// their reads, and `defaults` writing a domain by name, are not. A kept
/// daemon's program is never refused here, since launchd starts each, and
/// the late path cannot tell it.
#[test]
fn a_held_defaults_or_account_change_is_refused_by_the_watchdog() {
    let run = |a: &[&str]| record::Args { kept: a.iter().map(|s| (*s).to_owned()).collect(), whole: true };
    let defaults = (Some("com.apple.defaults"), None);
    for a in [
        &["defaults", "write", "/Users/e2/Library/LaunchAgents/job", "Label", "job"][..],
        &["defaults", "write", "/Library/LaunchDaemons/local.guard.guardd", "k", "v"],
        &["defaults", "write", "/Users/e2/.aws/credentials", "k", "v"],
        &["defaults", "write", "~/Library/LaunchAgents/job", "k", "v"],
        &["defaults", "write", "../LaunchAgents/job", "k", "v"],
        &["defaults", "write", "com.apple.Terminal", "Shell", "/tmp/x"],
    ] {
        assert!(late_exec_refused(&[], "/usr/bin/defaults", defaults, true, None, &run(a), Some("/tmp"), false, &|| false), "{a:?}");
    }
    // A diagnosis naming Guard's process, by name.
    let diagnose = (Some("com.apple.sysdiagnose"), None);
    assert!(late_exec_refused(&[], "/usr/bin/sysdiagnose", diagnose, true, None, &run(&["sysdiagnose", "guardd"]), None, false, &|| false));
    assert!(!late_exec_refused(&[], "/usr/bin/sysdiagnose", diagnose, true, None, &run(&["sysdiagnose", "Safari"]), None, false, &|| false));
    // A browser's policy and library validation's switch, by name, by
    // `-app` or by file, refused to a requester known to be in a session
    // alone.
    for a in [
        &["defaults", "write", "com.google.Chrome", "HomepageLocation", "x"][..],
        &["defaults", "write", "com.apple.dock", "persistent-apps", "-array-add", "x"],
        // `defaults` writes an export itself, and its writes of the Dock's own
        // file are judged at its start alone.
        &["defaults", "export", "local.list", "/Users/e2/Library/Preferences/com.apple.dock.plist"],
        &["defaults", "export", "local.list", "../Users/e2/Library/Preferences/com.apple.dock.plist"],
        &["defaults", "export", "-app", "Chat", "/Users/e2/Library/./Preferences/COM.APPLE.DOCK.PLIST"],
        // How an installed application starts.
        &["defaults", "write", "/Applications/Chat.app/Contents/Info", "LSUIElement", "-bool", "true"],
        &["defaults", "write", "-app", "Google Chrome", "HomepageLocation", "x"],
        &["defaults", "write", "/Library/Preferences/com.apple.security.libraryvalidation", "DisableLibraryValidation", "-bool", "true"],
        &["defaults", "write", "/Users/e2/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure", "LSHandlers", "x"],
    ] {
        assert!(late_exec_refused(&[], "/usr/bin/defaults", defaults, true, None, &run(a), Some("/tmp"), false, &|| true), "{a:?}");
        assert!(!late_exec_refused(&[], "/usr/bin/defaults", defaults, true, None, &run(a), Some("/tmp"), false, &|| false), "the developer's {a:?}");
    }
    // `-app` naming Terminal or iTerm2 held late is
    // refused whoever asks.
    for app in ["Terminal", "iTerm"] {
        let a = run(&["defaults", "write", "-app", app, "k", "v"]);
        assert!(late_exec_refused(&[], "/usr/bin/defaults", defaults, true, None, &a, Some("/tmp"), false, &|| false), "{app}");
    }
    for a in [&["defaults", "write", "com.apple.dock", "autohide", "1"][..], &["defaults", "read", "/Users/e2/Library/LaunchAgents/job"], &["defaults", "write", "/tmp/x", "k", "v"], &["defaults", "export", "com.apple.dock", "com.apple.dock.plist"]] {
        assert!(!late_exec_refused(&[], "/usr/bin/defaults", defaults, true, None, &run(a), Some("/tmp"), false, &|| a[1] == "export"), "{a:?}");
    }
    assert!(late_exec_refused(&[], "/usr/bin/dscl", (Some("com.apple.dscl"), None), true, None, &run(&["dscl", ".", "-create", "/Users/e2", "UserShell", "/tmp/x"]), None, false, &|| false));
    assert!(late_exec_refused(&[], "/usr/bin/chsh", (Some("com.apple.chsh"), None), true, None, &run(&["chsh", "-s", "/tmp/x"]), None, false, &|| false));
    assert!(!late_exec_refused(&[], "/usr/bin/dscl", (Some("com.apple.dscl"), None), true, None, &run(&["dscl", ".", "-read", "/Users/e2"]), None, false, &|| false));
    // An account's password hash, named by anyone or read whole by root.
    assert!(late_exec_refused(&[], "/usr/bin/dscl", (Some("com.apple.dscl"), None), true, None, &run(&["dscl", ".", "-read", "/Users/e2"]), None, true, &|| false));
    assert!(late_exec_refused(&[], "/usr/bin/dscl", (Some("com.apple.dscl"), None), true, None, &run(&["dscl", ".", "-read", "/Users/e2", "ShadowHashData"]), None, false, &|| false));
    for d in crate::mutes::DAEMONS {
        assert!(!late_exec_refused(&[], d, (None, None), true, None, &record::Args::default(), None, false, &|| false), "{d}");
    }
}

/// The firewall's domain, written by name, is judged at the exec for a
/// session alone: a held `defaults` writing it is refused to no one on the
/// late path, the developer outside every session included, and not to a
/// requester shown to be in a session either, since only the exec knows
/// the session's rule and its setting.
#[test]
fn a_held_defaults_write_of_the_firewalls_domain_is_refused_to_no_one_late() {
    let run = |a: &[&str]| record::Args { kept: a.iter().map(|s| (*s).to_owned()).collect(), whole: true };
    let defaults = (Some("com.apple.defaults"), None);
    let write = run(&["defaults", "write", "com.apple.alf", "globalstate", "-int", "0"]);
    for in_session in [false, true] {
        assert!(!late_exec_refused(&[], "/usr/bin/defaults", defaults, true, None, &write, Some("/tmp"), false, &|| in_session), "in a session: {in_session}");
    }
    assert!(late_exec_refused(&[], "/usr/bin/defaults", defaults, true, None, &run(&["defaults", "write", "com.apple.Terminal", "Shell", "/tmp/x"]), Some("/tmp"), false, &|| false), "a domain that chooses what runs is still refused");
}

/// An interpreter's script is found past more options than the eight
/// arguments once read, within a record's bounds, for a root and for
/// R-012 alike; where the arguments were cut before it, by their count,
/// their bytes or one too long to read whole, no script is found, and the
/// run is no agent's root on the late path either.
#[test]
fn an_interpreters_script_is_read_past_many_options_but_not_past_a_cut() {
    use lineage::{Matcher, RootRule};
    let gemini = "/opt/homebrew/lib/node_modules/@google/gemini-cli/bundle/gemini.js";
    let node = "/opt/homebrew/bin/node";
    let roots = vec![RootRule { kind: model::AgentKind::GeminiCli, matcher: Matcher::Script("/node_modules/@google/gemini-cli/bundle/gemini.js".into()) }];
    let script = |args: &[&str]| {
        let read = script_args_of(args.iter().map(|a| std::ffi::OsStr::new(*a)));
        lineage::script_argument(node, &read).map(str::to_owned)
    };
    let options = [
        "--no-warnings",
        "--enable-source-maps",
        "--max-old-space-size=8192",
        "--stack-trace-limit=50",
        "--trace-warnings",
        "--no-deprecation",
        "--experimental-vm-modules",
        "--disable-warning=ExperimentalWarning",
        "--unhandled-rejections=strict",
    ];
    let past_eight: Vec<&str> = ["node"].into_iter().chain(options).chain([gemini, "--yolo"]).collect();
    assert!(past_eight.iter().position(|a| *a == gemini).unwrap() >= 8);
    assert_eq!(script(&past_eight).as_deref(), Some(gemini));
    let found = script(&past_eight);
    let none = record::Args::default();
    assert!(late_exec_refused(&roots, node, (None, None), false, found.as_deref(), &none, None, false, &|| false), "a held start of the agent");
    // Past the count read.
    let many: Vec<&str> = ["node"].into_iter().chain(std::iter::repeat_n("--no-warnings", SCRIPT_ARGS)).chain([gemini]).collect();
    assert_eq!(script_args_of(many.iter().map(|a| std::ffi::OsStr::new(*a))).len(), SCRIPT_ARGS);
    assert_eq!(script(&many), None);
    // Past the bytes read, in values each read whole.
    let value = "v".repeat(record::MAX_TEXT - 8);
    let v = value.as_str();
    assert_eq!(script(&["node", "--title", v, "--title", v, "--title", v, "--title", v, gemini]), None);
    // One argument too long to read whole ends the reading there; a
    // script before it is still found.
    let long = "x".repeat(record::MAX_TEXT + 1);
    assert_eq!(script(&["node", "--title", long.as_str(), gemini]), None);
    assert_eq!(script(&["node", gemini, long.as_str()]).as_deref(), Some(gemini));
    assert!(!late_exec_refused(&roots, node, (None, None), false, script(&many).as_deref(), &none, None, false, &|| false), "cut: no agent's start");
}

/// Arguments as `record::read_args` gives them, argv[0] first.
fn run_args(a: &[&str], whole: bool) -> record::Args {
    record::Args { kept: a.iter().map(|s| (*s).to_owned()).collect(), whole }
}

/// A held exec of a program R-017, R-020 or R-021 refuses is refused
/// whoever runs it, in a form a session's run is refused in, a
/// copy known by its signature included, as launchctl is; osascript,
/// whose refusal turns on the session, whatever its arguments; open,
/// which is only ever told, never.
#[test]
fn a_held_exec_of_crontab_at_dscl_or_osascript_is_refused_by_the_watchdog() {
    for (path, id, refused) in [
        ("/usr/bin/crontab", "com.apple.crontab", &["crontab", "/tmp/table"][..]),
        ("/usr/bin/at", "com.apple.atrm", &["at", "noon"]),
        ("/usr/bin/atq", "com.apple.atrm", &["at", "-f", "/tmp/job", "now"]),
        ("/usr/bin/batch", "com.apple.batch", &["batch"]),
        ("/usr/bin/dscl", "com.apple.dscl", &["dscl", ".", "-authonly", "e2", "x"]),
        ("/usr/bin/osascript", "com.apple.osascript", &["osascript", "-e", "x"]),
        ("/usr/bin/sudo", "com.apple.sudo", &["sudo", "-S", "-v"]),
        ("/usr/bin/security", "com.apple.security", &["security", "unlock-keychain"]),
    ] {
        let a = run_args(refused, true);
        assert!(late_exec_refused(&[], path, (Some(id), None), true, None, &a, None, false, &|| false), "{path}");
        assert!(late_exec_refused(&[], "/Users/e2/copy", (Some(id), None), true, None, &a, None, false, &|| false), "a copy of {path}");
        assert!(!late_exec_refused(&[], "/Users/e2/copy", (Some(id), None), false, None, &a, None, false, &|| false), "an ad hoc claim of {path}");
    }
    let osascript = run_args(&["osascript", "-e", "return 1"], true);
    assert!(late_exec_refused(&[], "/usr/bin/osascript", (Some("com.apple.osascript"), None), true, None, &osascript, None, false, &|| false));
    let open = run_args(&["open", "-na", "Terminal"], true);
    assert!(!late_exec_refused(&[], "/usr/bin/open", (Some("com.apple.open"), None), true, None, &open, None, false, &|| false));
    let none = record::Args::default();
    assert!(!late_exec_refused(&[], "/usr/sbin/cron", (Some("com.apple.cron"), None), true, None, &none, None, false, &|| false));
}

/// While a decision is held, sudo, security and crontab are refused,
/// whoever runs them, only in the forms a session's run is refused in: the
/// developer's ordinary `sudo -u`, a lookup of one password and a listing
/// of the crontab pass; `sudo -S`, a decrypted dump and a new crontab are
/// refused. Arguments not read whole are refused where the cut could hide a
/// refused form.
#[test]
fn a_held_exec_is_refused_only_in_the_forms_its_arguments_are_refused_in() {
    let late = |(path, id): (&str, &str), a: &record::Args| late_exec_refused(&[], path, (Some(id), None), true, None, a, None, false, &|| false);
    let sudo = ("/usr/bin/sudo", "com.apple.sudo");
    let security = ("/usr/bin/security", "com.apple.security");
    let crontab = ("/usr/bin/crontab", "com.apple.crontab");
    assert!(!late(sudo, &run_args(&["sudo", "-u", "x", "sh", "-c", "true"], true)), "plain sudo");
    assert!(late(sudo, &run_args(&["sudo", "-S", "-v"], true)), "sudo -S");
    assert!(!late(security, &run_args(&["security", "find-generic-password", "-s", "x", "-w"], true)), "find-generic-password");
    assert!(late(security, &run_args(&["security", "dump-keychain", "-d"], true)), "dump-keychain -d");
    assert!(!late(crontab, &run_args(&["crontab", "-l"], true)), "crontab -l");
    assert!(late(crontab, &run_args(&["crontab", "/Users/e2/table"], true)), "crontab file");
    // Not read whole.
    assert!(late(sudo, &run_args(&["sudo", "-u"], false)), "sudo's options cut");
    assert!(!late(sudo, &run_args(&["sudo", "rm", "f1"], false)), "cut past sudo's own options");
    assert!(late(crontab, &run_args(&["crontab", "-l"], false)), "crontab cut");
    assert!(late(security, &run_args(&["security", "dump-keychain"], false)), "a dump cut");
}

/// A held run of hdiutil, diskutil or a mount program is refused, whoever
/// runs it, when a place it names would cover a protected or startup place,
/// relative places made absolute against its working folder, or when its
/// arguments were not read whole; its other mounts pass, since only a
/// script's would be refused, which the late path cannot tell.
#[test]
fn a_held_mount_over_a_protected_place_is_refused_by_the_watchdog() {
    let cwd = Some("/Users/e2");
    let late = |(path, id): (&str, &str), a: &record::Args| late_exec_refused(&[], path, (Some(id), None), true, None, a, cwd, false, &|| false);
    let hdiutil = ("/usr/bin/hdiutil", "com.apple.hdiutil");
    let diskutil = ("/usr/sbin/diskutil", "com.apple.diskutil");
    let mount_hfs = ("/sbin/mount_hfs", "com.apple.mount_hfs");
    for (program, a) in [
        (hdiutil, &["hdiutil", "attach", "-nobrowse", "-mountpoint", "/Users/e2/.config/git", "/tmp/x.dmg"][..]),
        (diskutil, &["diskutil", "image", "attach", "--mountPoint", ".ssh", "/tmp/x.dmg"]),
        (mount_hfs, &["mount_hfs", "/dev/disk5s1", "/Users/e2/Library/LaunchAgents"]),
    ] {
        assert!(late(program, &run_args(a, true)), "{a:?}");
        assert!(late(("/Users/e2/copy", program.1), &run_args(a, true)), "a copy: {a:?}");
    }
    for (program, a) in [
        (hdiutil, &["hdiutil", "attach", "/tmp/x.dmg"][..]),
        (diskutil, &["diskutil", "mount", "disk5s1"]),
        (mount_hfs, &["mount_hfs", "/dev/disk5s1", "/Users/e2/mnt"]),
    ] {
        assert!(!late(program, &run_args(a, true)), "{a:?}");
        assert!(late(program, &run_args(a, false)), "not read whole: {a:?}");
    }
}

/// A script may not give a .env file, shell history or agent configuration
/// another name, on the normal path or the late one; an agent and the
/// developer may, and the late path refuses whoever asks.
#[test]
fn a_script_may_not_give_a_file_it_may_not_read_another_name() {
    use EventKind::{AuthClone, AuthExchangedata, AuthLink, AuthRename};
    let l = layers();
    let script = session(model::AgentKind::InstallScript, "1.1");
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let allow = policy::Decision::ALLOW;
    for e in [
        ends(AuthLink, "/Users/e2/work/app/.env", "/private/tmp/x", false, false, false),
        ends(AuthClone, "/Users/e2/.zsh_history", "/Users/e2/work/app/h", false, false, false),
        ends(AuthRename, "/Users/e2/.claude.json", "/private/tmp/c", false, false, false),
        ends(AuthRename, "/Users/e2/.zsh_sessions", "/private/tmp/s", true, false, false),
        ends(AuthExchangedata, "/private/tmp/x", "/Users/e2/work/app/.mcp.json", false, false, false),
    ] {
        assert_eq!(verdict(move_layers(&l, allow, &e, Some(&script), &NONE, &[])), (Verdict::Deny, Some("R-022")), "{}", e.source);
        assert_eq!(move_layers(&l, allow, &e, None, &NONE, &[]), (allow, true), "developer: {}", e.source);
        assert!(late_ends_refused(&e, &|| false), "late: {}", e.source);
    }
    // An agent's rename of its project's .env is no business of R-022.
    let own = ends(AuthRename, "/Users/e2/work/app/.env", "/Users/e2/work/app/.env.old", false, false, false);
    assert_eq!(move_layers(&l, allow, &own, Some(&agent), &NONE, &[]), (allow, true));
    let plain = ends(AuthRename, "/Users/e2/work/app/a", "/Users/e2/work/app/b", false, false, false);
    assert_eq!(move_layers(&l, allow, &plain, Some(&script), &NONE, &[]), (allow, true));
    assert!(!late_ends_refused(&plain, &|| false));
}

/// A symbolic link made, renamed or cloned, or a hard link made, at a
/// credential folder's own path, the folder absent, is refused from any
/// session under the credential's rule, and on the late path whoever
/// asks; the developer's is untouched, and a folder made there is no
/// link.
#[test]
fn a_link_at_a_credentials_folder_is_refused_on_both_paths() {
    use EventKind::{AuthClone, AuthCreate, AuthLink, AuthRename};
    let l = layers();
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let script = session(model::AgentKind::InstallScript, "1.1");
    let allow = policy::Decision::ALLOW;
    for (at, rule) in [
        ("/Users/e2/.aws", "R-001"),
        ("/Users/e2/.gemini", "R-011"),
        ("/Users/e2/.ssh", "R-002"),
        ("/Users/e2/.codex", "R-011"),
        ("/Users/e2/.copilot", "R-011"),
        ("/Users/e2/.kube", "R-015"),
    ] {
        let want = (Verdict::Deny, Some(rule));
        for t in [&agent, &script] {
            assert_eq!(verdict(change_layers(&l, AuthCreate, at, true, None, Some(t), &NONE, &[])), want, "symlink: {at}");
        }
        assert_eq!(change_layers(&l, AuthCreate, at, true, None, None, &NONE, &[]), (allow, true), "developer's symlink: {at}");
        for e in [
            ends(AuthRename, "/private/tmp/l", at, false, true, false),
            ends(AuthClone, "/private/tmp/l", at, false, true, false),
            ends(AuthLink, "/private/tmp/x", at, false, false, true),
        ] {
            for t in [&agent, &script] {
                assert_eq!(verdict(move_layers(&l, allow, &e, Some(t), &NONE, &[])), want, "{at} {}", e.source);
            }
            assert_eq!(move_layers(&l, allow, &e, None, &NONE, &[]), (allow, true), "developer: {at}");
            assert!(late_ends_refused(&e, &|| false), "late: {at}");
        }
        // A folder made there is no link.
        assert_eq!(change_layers(&l, AuthCreate, at, false, None, Some(&script), &NONE, &[]), (allow, true), "mkdir: {at}");
    }
}

fn script_in(agent: &str, own: &str) -> AgentTag {
    AgentTag {
        outer: Some(model::Outer { kind: model::AgentKind::ClaudeCode, session: agent.into(), outside: None }),
        ..session(model::AgentKind::InstallScript, own)
    }
}

const BEFORE: SystemTime = SystemTime::UNIX_EPOCH;

/// A plain file a rename replaces, made at `born`, if one is there.
fn over(born: Option<SystemTime>) -> Option<There> {
    born.map(|born| There { born, folder: false, itself: false, moves: false })
}

fn bulk_of(l: &Layers, path: &str, born: SystemTime, tag: &AgentTag) -> (Verdict, Option<&'static str>) {
    verdict(bulk(l, policy::Decision::ALLOW, path, born, Some(tag), &policy::bulk::no_marker))
}

/// A script started inside an agent's session, with a marker,
/// counts with the agent's session, so a fresh one each batch starts no
/// fresh count; only the agent's project is left out of the count.
#[test]
fn a_script_inside_an_agents_session_shares_the_agents_count() {
    let l = layers();
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    lock(&l.projects).note("9.1", "/Users/e2/Downloads/pkg", SystemTime::now());
    for n in 0..policy::bulk::LIMIT {
        let by = if n % 2 == 0 { agent.clone() } else { script_in("2.2", &format!("9.{n}")) };
        assert_eq!(bulk_of(&l, &format!("/Users/e2/Documents/f{n}"), BEFORE, &by), (Verdict::Allow, None), "{n}");
    }
    assert_eq!(bulk_of(&l, "/Users/e2/Documents/x", BEFORE, &script_in("2.2", "9.999")), (Verdict::Deny, Some("R-014")));
    assert_eq!(bulk_of(&l, "/Users/e2/Documents/y", BEFORE, &agent), (Verdict::Deny, Some("R-014")), "cooling down");
    // Another agent's session counts on its own.
    assert_eq!(bulk_of(&l, "/Users/e2/Documents/z", BEFORE, &session(model::AgentKind::Codex, "3.3")), (Verdict::Allow, None));
    // Inside the agent's project nothing counts; in the script's own
    // working folder, wherever the agent ran it, each change does.
    let l = layers();
    lock(&l.projects).note("9.1", "/Users/e2/Downloads/pkg", SystemTime::now());
    for n in 0..=policy::bulk::LIMIT {
        assert_eq!(bulk_of(&l, &format!("/Users/e2/work/app/f{n}"), BEFORE, &script_in("2.2", "9.1")), (Verdict::Allow, None));
    }
    for n in 0..policy::bulk::LIMIT {
        assert_eq!(bulk_of(&l, &format!("/Users/e2/Downloads/pkg/f{n}"), BEFORE, &script_in("2.2", "9.1")), (Verdict::Allow, None), "{n}");
    }
    assert_eq!(bulk_of(&l, "/Users/e2/Downloads/pkg/last", BEFORE, &script_in("2.2", "9.1")), (Verdict::Deny, Some("R-014")));
    // A file the session made itself never counts.
    for n in 0..=policy::bulk::LIMIT {
        assert_eq!(bulk_of(&l, &format!("/Users/e2/Documents/n{n}"), SystemTime::now() + Duration::from_secs(60), &session(model::AgentKind::ClaudeCode, "1.1")), (Verdict::Allow, None));
    }
}

/// A formatter run from a folder in a repository changes the whole of it
/// and no other project, whether an agent or a script it started runs it;
/// a script's own session has no repository.
#[test]
fn a_change_of_the_repository_a_session_started_in_is_not_counted() {
    let refused = (Verdict::Deny, Some("R-014"));
    let fresh = || {
        let l = layers();
        for s in ["5.5", "9.1"] {
            lock(&l.projects).note(s, "/Users/e2/work/app/sub", SystemTime::now());
        }
        lock(&l.projects).note_top("5.5", "/Users/e2/work/app".into());
        l
    };
    let agent = session(model::AgentKind::ClaudeCode, "5.5");
    let alone = session(model::AgentKind::InstallScript, "9.1");
    for (by, at) in [(&agent, "/Users/e2/work/other"), (&agent, "/Users/e2/work"), (&agent, "/Users/e2/work/app2"), (&script_in("5.5", "9.2"), "/Users/e2/work/other"), (&alone, "/Users/e2/work/app")] {
        let l = fresh();
        let last = (0..=policy::bulk::LIMIT).map(|n| bulk_of(&l, &format!("{at}/f{n}"), BEFORE, by)).last();
        assert_eq!(last, Some(refused), "{at}");
    }
    for by in [&agent, &script_in("5.5", "9.2")] {
        let l = fresh();
        for n in 0..=policy::bulk::LIMIT {
            assert_eq!(bulk_of(&l, &format!("/Users/e2/work/app/src/f{n}"), BEFORE, by), (Verdict::Allow, None), "{n}");
        }
    }
    // A repository made of a home's own documents is no one project.
    for (at, seen) in [("/Users/e2/Documents/letters", refused), ("/Users/e2/Documents/app", (Verdict::Allow, None))] {
        let l = layers();
        lock(&l.projects).note("5.5", "/Users/e2/Documents/app", SystemTime::now());
        lock(&l.projects).note_top("5.5", "/Users/e2/Documents".into());
        let last = (0..=policy::bulk::LIMIT).map(|n| bulk_of(&l, &format!("{at}/f{n}"), BEFORE, &agent)).last();
        assert_eq!(last, Some(seen), "{at}");
    }
}

/// Layers in which session "5.5" started in `home` an hour ago.
fn home_layers(home: &str) -> (Layers, SystemTime) {
    let l = layers();
    let started = SystemTime::now() - Duration::from_secs(3_600);
    lock(&l.projects).note("5.5", home, started);
    (l, started)
}

/// The rule's answer to a change of the file `path`, born at `born`, by
/// `tag`, as the daemon puts its two counts together; `projects` are the
/// folders with a project of their own.
fn both_counts(l: &Layers, path: &str, born: SystemTime, tag: Option<&AgentTag>, projects: &[&str]) -> ((policy::Decision, bool), Verdict) {
    let first = bulk(l, policy::Decision::ALLOW, path, born, tag, &policy::bulk::no_marker);
    let look = |folders: Vec<String>, _: &Counting| Some(folders.iter().any(|f| projects.contains(&f.as_str())));
    let after = widely(l, first, tag, &look, &mut |c, p| (usize::from(c.counts(path, born, p)), path));
    (after, first.0.would)
}

const WIDE_TOLD: (policy::Decision, bool) = (policy::bulk::WIDE_FAST, true);

/// An agent started in a home folder, in the homes' folder or at the root
/// is told of once past the limit, and refused nothing; below a folder
/// with a project of its own, in `~/Downloads`, in a dot folder and of
/// files it made itself, nothing is counted.
#[test]
fn an_agent_started_in_a_home_is_told_of_its_bulk_changes_and_never_refused() {
    let agent = session(model::AgentKind::ClaudeCode, "5.5");
    let many = 1_000;
    for home in ["/Users/e2", "/Users", "/"] {
        let (l, started) = home_layers(home);
        let of = |l: &Layers, folder: &str, born: SystemTime| -> Vec<(usize, (policy::Decision, bool))> {
            (1..=many)
                .map(|n| (n, both_counts(l, &format!("{folder}/f{n}"), born, Some(&agent), &["/Users/e2/work/app"]).0))
                .filter(|(_, d)| d.0.rule.is_some())
                .collect()
        };
        assert_eq!(of(&l, "/Users/e2/Documents", BEFORE), [(policy::bulk::LIMIT + 1, WIDE_TOLD)], "{home}");
        for quiet in ["/Users/e2/work/app/src/deep", "/Users/e2/Downloads/old", "/Users/e2/.npm/_cacache", "/Users/e2/Documents/node_modules/x"] {
            let (l, _) = home_layers(home);
            assert_eq!(of(&l, quiet, BEFORE), [], "{home}: {quiet}");
        }
        let (l, _) = home_layers(home);
        assert_eq!(of(&l, "/Users/e2/work/new", started + Duration::from_secs(60)), [], "{home}: a project it cloned");
    }
}

/// A folder a session made itself, a clone or a worktree, in which it may
/// write what R-013 refuses elsewhere, leaves none of the developer's files
/// out of the count: not those beside it, not those put in it, and not
/// those of a repository the session begins round them.
#[test]
fn what_a_session_made_itself_hides_no_change_of_your_files() {
    use EventKind::{AuthCreate, AuthRename};
    let dir = test_folder("made-in-a-home");
    for sub in ["papers", "letters"] {
        fs::create_dir_all(dir.join(sub)).unwrap();
    }
    thread::sleep(Duration::from_millis(50));
    let l = layers();
    let agent = session(model::AgentKind::ClaudeCode, "5.5");
    let c = wide_from(&l, SystemTime::now());
    thread::sleep(Duration::from_millis(50));
    lock(&l.trees).started(&agent, None);
    // The real folder for each name in the home.
    let docs = "/Users/e2/Documents";
    let real = |p: &str| p.replacen(docs, &dir.to_string_lossy(), 1);
    let look = |folders: Vec<String>, c: &Counting| on_disk(folders.iter().map(|f| real(f)).collect(), c);
    for made in ["clone", "clone/.git", "worktree", "papers/.git"] {
        let at = format!("{docs}/{made}");
        marker_arrives(&l, Some(&agent), &at, &|f| folder_there(&real(f)), &look);
        fs::create_dir(real(&at)).unwrap();
        folder_changed(&l, Answer::Allow, AuthCreate, Some(&agent), (&at, &at), WasThere::Nothing);
    }
    let write = |l: &Layers, tag: &AgentTag, p: &str| change_layers(l, AuthCreate, p, false, None, Some(tag), &NONE, &[]).0;
    let (letters, moved) = (format!("{docs}/letters"), format!("{docs}/clone/letters"));
    fs::rename(real(&letters), real(&moved)).unwrap();
    folder_changed(&l, Answer::Allow, AuthRename, Some(&agent), (&letters, &moved), WasThere::Nothing);
    let places = ["", "/clone", "/worktree/src", "/papers", "/clone/letters"];
    let count = |l: &Layers, tag: &AgentTag, look: Look<'_>, places: &[&str]| -> Vec<(usize, policy::Decision)> {
        (1..=policy::bulk::LIMIT * 2)
            .map(|n| {
                let path = format!("{docs}{}/f{n}", places[n % places.len()]);
                let first = bulk(l, planting(l, policy::Decision::ALLOW, &path, false, Some(tag), &NONE).0, &path, BEFORE, Some(tag), &policy::bulk::no_marker);
                (n, widely(l, first, Some(tag), look, &mut |c, p| (usize::from(c.counts(&path, BEFORE, p)), &path)).0)
            })
            .filter(|(_, d)| d.rule.is_some())
            .collect()
    };
    assert_eq!(count(&l, &agent, &look, &places), [(policy::bulk::LIMIT + 1, policy::bulk::WIDE_FAST)]);
    drop(c);
    // Nor for a session with a project, begun below its repository's top:
    // it is refused past the limit there too.
    let l = layers();
    let agent = session(model::AgentKind::ClaudeCode, "7.7");
    lock(&l.projects).note("7.7", &format!("{docs}/papers/sub"), SystemTime::now());
    lock(&l.projects).note_top("7.7", format!("{docs}/papers"));
    lock(&l.trees).started(&agent, None);
    let clone = format!("{docs}/clone");
    folder_changed(&l, Answer::Allow, AuthCreate, Some(&agent), (&clone, &clone), WasThere::Nothing);
    folder_changed(&l, Answer::Allow, AuthRename, Some(&agent), (&letters, &moved), WasThere::Nothing);
    assert_eq!(write(&l, &agent, &format!("{clone}/.vscode/tasks.json")).would, Verdict::Log, "its own");
    assert_eq!(write(&l, &agent, &format!("{moved}/.vscode/tasks.json")).would, Verdict::Deny, "not what it moved there");
    let refused = count(&l, &agent, &|_, _| panic!("looked at"), &["", "/clone", "/clone/letters"]);
    assert_eq!((refused.len(), refused[0].0, refused[0].1.would), (policy::bulk::LIMIT, policy::bulk::LIMIT + 1, Verdict::Deny));
    let _ = fs::remove_dir_all(&dir);
}

/// Slowly, it is told of at the hundredth different file, once.
#[test]
fn an_agent_started_in_a_home_is_told_of_a_slow_change_of_many_files() {
    let (l, _) = home_layers("/Users/e2");
    let agent = session(model::AgentKind::ClaudeCode, "5.5");
    let then = Instant::now() - Duration::from_secs(policy::bulk::SLOW_LIMIT as u64);
    for n in 1..policy::bulk::SLOW_LIMIT {
        let d = lock(&l.wide).changed("5.5", &format!("/Users/e2/Documents/f{n}"), 1, then + Duration::from_secs(n as u64));
        assert_eq!(d, policy::Decision::ALLOW, "{n}");
    }
    let change = |file: &str| both_counts(&l, file, BEFORE, Some(&agent), &[]).0;
    assert_eq!(change("/Users/e2/Documents/f1").0, policy::Decision::ALLOW, "a file changed again");
    assert_eq!(change("/Users/e2/Documents/last"), (policy::bulk::WIDE_SLOW, true));
    assert_eq!(change("/Users/e2/Documents/after").0, policy::Decision::ALLOW, "told once");
}

/// Only such an agent is: a session with a project, one with none and one
/// the daemon did not see start are left to the first count, the
/// developer's own changes are never looked at, and a decision another
/// rule made stands.
#[test]
fn no_other_session_and_never_the_developer_is_counted_as_started_in_a_home() {
    let (l, started) = home_layers("/Users/e2");
    lock(&l.projects).note_without_project("6.6", started);
    lock(&l.projects).note("7.7", "/Users/e2", started);
    let nobody = |_: Vec<String>, _: &Counting| -> Option<bool> { panic!("looked at") };
    let mut asked = |_: &Counting, _: &dyn Fn(&str) -> bool| -> (usize, &str) { panic!("counted") };
    let allow = (policy::Decision::ALLOW, false);
    let others = [
        session(model::AgentKind::ClaudeCode, "2.2"),
        session(model::AgentKind::Remote, "6.6"),
        session(model::AgentKind::ClaudeCode, "8.8"),
        session(model::AgentKind::InstallScript, "7.7"),
        script_in("2.2", "9.9"),
    ];
    for tag in others.iter().map(Some).chain([None]) {
        assert_eq!(widely(&l, allow, tag, &nobody, &mut asked), allow, "{tag:?}");
    }
    let agent = session(model::AgentKind::ClaudeCode, "5.5");
    let refused = (policy::bulk::decide(policy::bulk::Count::Tripped), true);
    assert_eq!(widely(&l, refused, Some(&agent), &nobody, &mut asked), refused);
    // The developer's own thousand files.
    assert!((0..1_000).all(|n| both_counts(&l, &format!("/Users/e2/Documents/f{n}"), BEFORE, None, &[]).0.0 == policy::Decision::ALLOW));
    assert_eq!(lock(&l.wide).changed("5.5", "/Users/e2/Documents/f", policy::bulk::LIMIT, Instant::now()), policy::Decision::ALLOW, "nothing was counted before");
}

/// A script started in a home is refused past the limit, as one with no
/// project is. One inside such an agent's session is refused what it
/// changes from before the agent started, not what the agent made, and
/// its changes count towards the telling with the agent's own.
#[test]
fn a_script_in_a_home_is_refused_and_one_inside_such_an_agent_counts_with_it() {
    let (l, started) = home_layers("/Users/e2");
    lock(&l.projects).note("7.7", "/Users/e2", started);
    let script = session(model::AgentKind::InstallScript, "7.7");
    for n in 0..=policy::bulk::LIMIT {
        let want = if n < policy::bulk::LIMIT { (Verdict::Allow, None) } else { (Verdict::Deny, Some("R-014")) };
        assert_eq!(verdict(both_counts(&l, &format!("/Users/e2/Documents/f{n}"), BEFORE, Some(&script), &[]).0), want, "{n}");
    }

    let inside = script_in("5.5", "9.9");
    lock(&l.projects).note("9.9", "/Users/e2/work/new", SystemTime::now());
    // What the agent cloned before it ran the script.
    for n in 0..200 {
        let made = started + Duration::from_secs(60);
        assert_eq!(both_counts(&l, &format!("/Users/e2/work/new/f{n}"), made, Some(&inside), &[]).0.0, policy::Decision::ALLOW, "{n}");
    }
    for n in 0..policy::bulk::LIMIT {
        assert_eq!(both_counts(&l, &format!("/Users/e2/Documents/f{n}"), BEFORE, Some(&inside), &[]).0.0, policy::Decision::ALLOW, "{n}");
    }
    let agent = session(model::AgentKind::ClaudeCode, "5.5");
    assert_eq!(both_counts(&l, "/Users/e2/Documents/agent", BEFORE, Some(&agent), &[]).0, WIDE_TOLD, "with the script's");
    let (d, _) = both_counts(&l, "/Users/e2/Documents/script", BEFORE, Some(&inside), &[]).0;
    assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-014")), "its own changes alone are refused");
}

/// The folders above a file are asked about, nearest first, only for a file
/// that could count, and no answer excuses nothing.
#[test]
fn folders_are_looked_at_for_a_file_that_could_count_and_no_answer_excuses_nothing() {
    let (l, started) = home_layers("/Users/e2");
    let agent = session(model::AgentKind::ClaudeCode, "5.5");
    let asked = std::cell::RefCell::new(Vec::new());
    let answer = Cell::new(None);
    let look = |folders: Vec<String>, c: &Counting| {
        assert_eq!((c.started, c.key.as_str(), c.wide.is_some()), (started, "5.5", true), "judged against the session");
        asked.borrow_mut().push(folders);
        answer.get()
    };
    let change = |path: &str| {
        let mut counted = 0;
        widely(&l, (policy::Decision::ALLOW, false), Some(&agent), &look, &mut |c, p| {
            counted = usize::from(c.counts(path, BEFORE, p));
            (counted, "")
        });
        counted
    };
    for (given, counted) in [(None, 1), (Some(false), 1), (Some(true), 0)] {
        answer.set(given);
        assert_eq!(change("/Users/e2/a/b/one"), counted, "{given:?}");
    }
    let above: Vec<String> = vec!["/Users/e2/a/b".into(), "/Users/e2/a".into()];
    assert_eq!(*asked.borrow(), [above.clone(), above.clone(), above]);
    // A dot folder's file and one at the top of the home or of a folder
    // every home has ask nothing.
    assert_eq!((change("/Users/e2/.cache/x"), change("/Users/e2/top"), change("/Users/e2/Documents/a")), (0, 1, 1));
    assert_eq!(asked.borrow().len(), 3);
}

/// The counting of an agent started in a home folder a little after now,
/// so that what a test has made is from before it, and the layers' look.
fn wide_from(l: &Layers, started: SystemTime) -> Counting {
    lock(&l.projects).note("5.5", "/Users/e2", started);
    started_in_a_home(l, &session(model::AgentKind::ClaudeCode, "5.5")).expect("such an agent")
}

fn on_disk(folders: Vec<String>, c: &Counting) -> Option<bool> {
    Some(folders.iter().any(|f| own_project(Path::new(f), None, c)))
}

fn folder_there(f: &str) -> Folder {
    fs::symlink_metadata(f).ok().map(|m| ((m.dev(), m.ino()), m.created().unwrap()))
}

/// The folder a new name goes in is read from each message that can put a
/// marker there, and from none for a name that is there already.
#[test]
fn the_folder_a_name_is_put_in_is_the_messages_own() {
    use endpoint_sec::sys::{es_destination_type_t as To, es_event_type_t as Kind, es_file_t, es_message_t, ShouldNotBeNull};
    use std::mem::{ManuallyDrop, zeroed};
    let file = |ino: u64, secs: i64| {
        // SAFETY: a plain C struct, for which all zeroes is a valid value.
        let mut f: es_file_t = unsafe { zeroed() };
        (f.stat.st_dev, f.stat.st_ino, f.stat.st_birthtime) = (3, ino, secs);
        f
    };
    let (mut source, mut folder, mut there) = (file(10, 100), file(20, 200), file(30, 300));
    let (source, folder, there) = (ShouldNotBeNull::new(&mut source), ShouldNotBeNull::new(&mut folder), ShouldNotBeNull::new(&mut there));
    let into = |kind: Kind, to: To, set: &dyn Fn(&mut es_message_t)| {
        // SAFETY: as above.
        let mut raw: es_message_t = unsafe { zeroed() };
        (raw.version, raw.event_type) = (8, kind);
        match kind {
            // SAFETY: the field of the union for this event, all zeroes.
            Kind::ES_EVENT_TYPE_AUTH_CREATE => unsafe { (*raw.event.create).destination_type = to },
            Kind::ES_EVENT_TYPE_AUTH_RENAME => unsafe { ((*raw.event.rename).source, (*raw.event.rename).destination_type) = (source, to) },
            _ => {}
        }
        set(&mut raw);
        let raw = std::ptr::NonNull::from(&mut raw);
        // SAFETY: `Message` is a transparent wrapper of this pointer, which
        // outlives it, and one never dropped releases nothing.
        let msg = ManuallyDrop::new(unsafe { std::mem::transmute::<std::ptr::NonNull<es_message_t>, Message>(raw) });
        put_into(&msg)
    };
    let (new, old) = (To::ES_DESTINATION_TYPE_NEW_PATH, To::ES_DESTINATION_TYPE_EXISTING_FILE);
    let wanted = Some(((3, 20), SystemTime::UNIX_EPOCH + Duration::from_secs(200)));
    // SAFETY, for each below: the field of the union for the event named.
    assert_eq!(into(Kind::ES_EVENT_TYPE_AUTH_CREATE, new, &|m| unsafe { (*(*m.event.create).destination.new_path).dir = folder }), wanted, "a create");
    assert_eq!(into(Kind::ES_EVENT_TYPE_AUTH_CREATE, old, &|m| unsafe { (*m.event.create).destination.existing_file = there }), None, "a create over a file");
    assert_eq!(into(Kind::ES_EVENT_TYPE_AUTH_RENAME, new, &|m| unsafe { (*(*m.event.rename).destination.new_path).dir = folder }), wanted, "a rename");
    assert_eq!(into(Kind::ES_EVENT_TYPE_AUTH_RENAME, old, &|m| unsafe { (*m.event.rename).destination.existing_file = there }), None, "a rename over a file");
    assert_eq!(into(Kind::ES_EVENT_TYPE_AUTH_COPYFILE, new, &|m| unsafe { ((*m.event.copyfile).source, (*m.event.copyfile).target_dir) = (source, folder) }), wanted, "a copy");
    assert_eq!(into(Kind::ES_EVENT_TYPE_AUTH_LINK, new, &|m| unsafe { ((*m.event.link).source, (*m.event.link).target_dir) = (source, folder) }), wanted, "a link");
    assert_eq!(into(Kind::ES_EVENT_TYPE_AUTH_CLONE, new, &|m| unsafe { ((*m.event.clone).source, (*m.event.clone).target_dir) = (source, folder) }), wanted, "a clone");
    assert_eq!(into(Kind::ES_EVENT_TYPE_AUTH_UNLINK, new, &|_| ()), None, "any other");
}

/// A folder a session brings a marker to is no project for it, wherever
/// the folder is then moved and however its files are counted, by one
/// open at a time or by a rename of the folder; a project's own, saved
/// again, still marks it. Nothing else is looked at, nor for any other
/// session or the developer.
#[test]
fn a_marker_a_session_brings_excuses_no_folder() {
    let dir = test_folder("brought");
    let at = |n: &str| dir.join(n).to_string_lossy().into_owned();
    let later = SystemTime::now() + Duration::from_secs(3_600);
    let agent = session(model::AgentKind::ClaudeCode, "5.5");
    for (n, by) in [agent.clone(), script_in("5.5", "9.9")].iter().enumerate() {
        let l = layers();
        let c = wide_from(&l, later);
        let made = |name: &str| {
            let f = at(&format!("{n}/{name}"));
            fs::create_dir_all(&f).unwrap();
            (0..3).for_each(|i| fs::write(format!("{f}/f{i}"), "x").unwrap());
            f
        };
        let held = |f: &str| files_held(Path::new(f), &c, &mut Scan::new(1_000, None));
        for (i, marker) in ["Makefile", ".GIT", "App.xcodeproj"].iter().enumerate() {
            let papers = made(&format!("papers{i}"));
            let path = format!("{papers}/{marker}");
            marker_arrives(&l, Some(by), &path, &folder_there, &on_disk);
            fs::write(&path, "x").unwrap();
            assert!(!own_project(Path::new(&papers), None, &c) && held(&papers) == 4, "{marker}");
            let moved = at(&format!("{n}/moved{i}"));
            fs::rename(&papers, &moved).unwrap();
            assert!(!own_project(Path::new(&moved), None, &c) && held(&moved) == 4, "{marker}: moved");
        }
        // With no answer it is none, and neither is one saved again a
        // reason to doubt a project.
        let (unsure, app) = (made("unsure"), made("app"));
        marker_arrives(&l, Some(by), &format!("{unsure}/.git"), &folder_there, &|_, _| None);
        fs::create_dir(format!("{unsure}/.git")).unwrap();
        fs::write(format!("{app}/Cargo.toml"), "x").unwrap();
        marker_arrives(&l, Some(by), &format!("{app}/Cargo.toml"), &folder_there, &on_disk);
        assert!(!own_project(Path::new(&unsure), None, &c) && own_project(Path::new(&app), None, &c) && held(&app) == 0);
        // Another folder put where the project was is not that project.
        let papers = made("papers");
        fs::rename(&app, at(&format!("{n}/away"))).unwrap();
        fs::rename(&papers, &app).unwrap();
        assert!(!own_project(Path::new(&app), None, &c) && held(&app) == 3, "a project's path is not the project");
        assert!(own_project(&dir.join(format!("{n}/away")), None, &c));
        // A folder that cannot be told may be any of them.
        marker_arrives(&l, Some(by), &format!("{papers}/.git"), &|_| None, &|_, _| None);
        assert!(!own_project(&dir.join(format!("{n}/away")), None, &c));
    }

    // A folder made since the session started asks nothing and is none.
    let l = layers();
    let c = wide_from(&l, SystemTime::now() - Duration::from_secs(3_600));
    let nobody = |_: Vec<String>, _: &Counting| -> Option<bool> { panic!("looked at") };
    let not_told = |_: &str| -> Folder { panic!("asked which") };
    let new = at("new");
    fs::create_dir_all(&new).unwrap();
    marker_arrives(&l, Some(&agent), &format!("{new}/.git"), &folder_there, &nobody);
    assert_eq!(lock(&l.own_projects).known("5.5", folder_there(&new).unwrap().0), Some(false));
    marker_arrives(&l, None, "/Users/e2/a/.git", &not_told, &nobody);
    marker_arrives(&l, Some(&session(model::AgentKind::ClaudeCode, "2.2")), "/Users/e2/a/.git", &not_told, &nobody);
    marker_arrives(&l, Some(&agent), "/Users/e2/a/notes.txt", &not_told, &nobody);
    drop(c);
    let _ = fs::remove_dir_all(&dir);
}

/// A rename by an agent started in a home counts as any session's does,
/// the project it takes a file out of leaving it out; and a hard link
/// where it would not count.
#[test]
fn a_rename_and_a_link_are_counted_for_an_agent_started_in_a_home() {
    let c = Counting { key: "5.5".into(), projects: Vec::new(), started: SystemTime::now(), wide: Some(Arc::default()) };
    let in_project = |p: &str| p.starts_with("/Users/e2/work/app/");
    let mut held = |_: &str, c: &Counting| if c.wide.is_some() { 7 } else { panic!("another's") };
    let mut moved = |from: &str, folder: bool, to: &str, replaced: Option<There>| renamed(&c, (RenameEnd { path: from, born: BEFORE }, folder), (to, replaced), &in_project, &mut held);
    let docs = "/Users/e2/Documents";
    assert_eq!(moved(&format!("{docs}/a"), false, &format!("{docs}/a.locked"), None), (1, false));
    assert_eq!(moved(&format!("{docs}/new"), false, &format!("{docs}/a"), over(Some(BEFORE))), (2, true));
    assert_eq!(moved("/Users/e2/work/app/a", false, "/Users/e2/work/app/b", over(Some(BEFORE))), (0, false));
    assert_eq!(moved("/Users/e2/Downloads/a", false, &format!("{docs}/a"), None), (0, false), "tidied");
    assert_eq!(moved(&format!("{docs}/old"), true, "/private/tmp/old", None), (7, false), "a folder is its files");
    assert_eq!(moved("/Users/e2/work/app", true, "/Users/e2/work/app2", None), (1, false), "a project moved is one change");
    let link = |from: &str, to: &str| linked(&c, RenameEnd { path: from, born: BEFORE }, to, &in_project);
    assert_eq!((link("/Users/e2/Documents/a", "/private/tmp/a"), link("/Users/e2/Documents/a", "/Users/e2/Documents/b"), link("/Users/e2/work/app/a", "/private/tmp/a")), (1, 0, 0));
}

/// A folder is a project of its own by a repository's folder, a marker by
/// name or an Xcode project in it from before the session: one the
/// session puts there excuses nothing, and a folder's count passes over
/// a project inside it.
#[test]
fn a_folder_is_a_project_only_by_a_marker_from_before_the_session() {
    let dir = test_folder("were-projects");
    for sub in ["git/.git", "rust/src", "xcode/App.xcodeproj", "plain/deep"] {
        fs::create_dir_all(dir.join(sub)).unwrap();
    }
    fs::write(dir.join("rust/Cargo.toml"), "x").unwrap();
    for n in 0..3 {
        for at in ["git", "rust/src", "plain", "plain/deep"] {
            fs::write(dir.join(at).join(format!("f{n}")), "x").unwrap();
        }
    }
    let at = |names: &[&str]| names.iter().map(|n| dir.join(n).to_string_lossy().into_owned()).collect::<Vec<_>>();
    let later = SystemTime::now() + Duration::from_secs(3_600);
    let earlier = SystemTime::now() - Duration::from_secs(3_600);
    // A session's own each time: a verdict is kept.
    let wide = |started| Counting { key: "5.5".into(), projects: Vec::new(), started, wide: Some(Arc::default()) };
    let is = |one: &str, started| on_disk(at(&[one]), &wide(started)).unwrap();
    for one in ["git", "rust", "xcode"] {
        assert!(is(one, later), "{one}");
        assert!(!is(one, earlier), "{one}: put there since");
    }
    assert!(!is("plain", later) && !is("plain/deep", later) && !is("gone", later));
    // One from before the session, given a marker since.
    let pause = || thread::sleep(Duration::from_millis(50));
    fs::create_dir(dir.join("papers")).unwrap();
    fs::write(dir.join("old"), "x").unwrap();
    pause();
    let started = SystemTime::now();
    pause();
    fs::create_dir(dir.join("papers/.git")).unwrap();
    assert!(!is("papers", started) && is("papers", later));
    // And one made since, given a marker from before.
    fs::create_dir(dir.join("fresh")).unwrap();
    fs::rename(dir.join("old"), dir.join("fresh/Cargo.toml")).unwrap();
    assert!(!is("fresh", started) && is("fresh", later));
    assert_eq!(files_held(&dir, &wide(later), &mut Scan::new(1_000, None)), 6, "plain's alone");
    assert_eq!(files_held(&dir, &Counting { wide: None, ..wide(later) }, &mut Scan::new(1_000, None)), 14, "any other session's");
    let _ = fs::remove_dir_all(&dir);
}

/// The daemon asks at each of the three places a change is counted, after
/// every rule that refuses, and each record says how it was counted.
#[test]
fn every_counted_change_is_asked_of_an_agent_started_in_a_home() {
    let es = include_str!("../es.rs");
    for (f, n) in [("fn on_open(", 1), ("fn on_change(", 1), ("fn on_move(", 1)] {
        assert_eq!(body_of(es, f).matches(" widely(&ctx.layers").count(), n, "{f}");
    }
    for f in ["fn on_open(", "fn on_change(", "fn on_move("] {
        assert_eq!(body_of(es, f).matches("mark_bulk(&mut rec, &decision)").count(), 1, "{f}");
    }
    let moved = body_of(es, "fn on_move(");
    assert!(moved.find("marker_bulk(").unwrap() < moved.find(" widely(").unwrap());
    assert!(moved.contains("for end in [Some(&destination), (event == EventKind::AuthExchangedata).then_some(&src)].into_iter().flatten() {\n        marker_arrives("));
    assert!(body_of(es, "fn on_change(").contains("EventKind::AuthCreate | EventKind::AuthCopyfile) {\n        marker_arrives("));
    for f in ["fn on_change(", "fn on_move("] {
        assert!(body_of(es, f).contains("&|f| put_into(msg).or_else(|| ctx.fs().folder_at("), "{f}: which folder");
    }
    for late in ["fn late_refused(", "fn late_ends_refused("] {
        assert!(!body_of(es, late).contains("widely"), "{late}");
    }
    let mut rec = crate::feed::tests::rec(Some("5.5"), "/Users/e2/Documents/a", Answer::Allow, Verdict::Log, None, 501);
    mark_bulk(&mut rec, &policy::bulk::SLOWLY);
    assert!(rec.args.is_empty());
    mark_bulk(&mut rec, &policy::bulk::WIDE_SLOW);
    assert_eq!(rec.args, [policy::bulk::WIDE_SLOW.reason]);
}

/// A session that never passes the limit is told of at its hundredth
/// different file, whichever change that is; a file saved by renames over
/// it is one file, and another rule's telling is left alone.
#[test]
fn a_slow_change_of_many_files_is_told_and_let_through() {
    let slowly = (Verdict::Log, Some("R-014"));
    let allow = (Verdict::Allow, None);
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let most = |l: &Layers, n: usize| assert!(!lock(&l.slow).changed("2.2", "/Users/e2/Pictures/p", n, Instant::now()));
    let none: &dyn Fn(&str) -> bool = &policy::bulk::no_marker;

    let l = layers();
    most(&l, policy::bulk::SLOW_LIMIT - 1);
    let made = SystemTime::now() + Duration::from_secs(60);
    assert_eq!(bulk_of(&l, "/Users/e2/Documents/new", made, &agent), allow, "its own file");
    assert_eq!(bulk_of(&l, "/Users/e2/work/app/a", BEFORE, &agent), allow, "its project");
    let other = policy::Decision { would: Verdict::Log, rule: Some("R-013"), reason: "" };
    assert_eq!(verdict(bulk(&l, other, "/Users/e2/Documents/a", BEFORE, Some(&agent), none)), (Verdict::Log, Some("R-013")));
    assert_eq!(bulk_of(&l, "/Users/e2/Documents/a", BEFORE, &script_in("2.2", "9.9")), slowly, "a script inside it");
    assert_eq!(bulk_of(&l, "/Users/e2/Documents/b", BEFORE, &agent), allow, "told once");

    let l = layers();
    most(&l, policy::bulk::SLOW_LIMIT - 2);
    let mut unasked = |_: &str, _: &Counting| 0;
    for n in 0..10 {
        let from = format!("/Users/e2/Documents/.notes.{n}");
        let source = RenameEnd { path: &from, born: SystemTime::now() + Duration::from_secs(60) };
        let d = rename_bulk(&l, policy::Decision::ALLOW, Some(&agent), (source, false), ("/Users/e2/Documents/notes", over(Some(BEFORE))), none, &mut unasked);
        assert_eq!(verdict(d.0), allow, "{n}");
    }
    let source = RenameEnd { path: "/Users/e2/Documents/c", born: BEFORE };
    let d = rename_bulk(&l, policy::Decision::ALLOW, Some(&agent), (source, false), ("/Users/e2/Documents/c.locked", None), none, &mut unasked);
    assert_eq!(verdict(d.0), slowly);
}

/// Many of a project's files given one new ending are told of once in the
/// agent's session, its scripts' with its own, and none refused; nor does one of
/// them count as a change outside the project.
#[test]
fn many_files_of_the_project_given_one_new_ending_are_told_once_and_none_refused() {
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let allow = (policy::Decision::ALLOW, true);
    let run = |l: &Layers, n: usize, dir: &str, from: &str, to: &str| -> Vec<(usize, policy::bulk::Renamed)> {
        (1..=n)
            .filter_map(|i| {
                let by = if i % 2 == 0 { agent.clone() } else { script_in("2.2", &format!("9.{i}")) };
                let (d, told) = one_ending(l, allow, Some(&by), RenameEnd { path: &format!("{dir}/f{i}{from}"), born: BEFORE }, &format!("{dir}/f{i}{to}"));
                assert_eq!(d, if told.is_some() { (policy::bulk::ONE_ENDING, true) } else { allow });
                told.map(|t| (i, t))
            })
            .collect()
    };
    let most = policy::bulk::RENAMES;
    let app = "/Users/e2/work/app";
    for dir in ["/Users/e2/work/app/src", "/Users/e2/Documents"] {
        let l = layers();
        let want = policy::bulk::Renamed { files: most, ending: "locked".into(), folder: dir.into() };
        assert_eq!(run(&l, 200, dir, ".rs", ".rs.locked"), [(most, want)], "{dir}");
        assert_eq!(run(&l, 200, dir, ".rs", ".rs.other"), [], "once in a session");
        assert_eq!(bulk_of(&l, "/Users/e2/Documents/a", BEFORE, &agent), (Verdict::Allow, None), "nothing counted");
    }
    let l = layers();
    for (from, to) in [(".js", ".ts"), (".rs", ".rs.bak"), (".md.tmp", ".md")] {
        assert_eq!(run(&l, 200, app, from, to), [], "{from} to {to}");
    }
    assert_eq!(run(&l, 200, &format!("{app}/node_modules/p"), ".js", ".js.map"), []);
    // One refused was not made, one another rule tells of is left to it, and
    // one the session made is its own.
    let refused = (policy::bulk::decide(policy::bulk::Count::Tripped), true);
    let other = (policy::Decision { would: Verdict::Log, rule: Some("R-036"), reason: "" }, true);
    let one = |n: usize, earlier, by: Option<&AgentTag>, born| one_ending(&l, earlier, by, RenameEnd { path: &format!("{app}/a{n}.rs"), born }, &format!("{app}/a{n}.rs.locked"));
    let since = SystemTime::now() + Duration::from_secs(60);
    for n in 0..most {
        assert_eq!(one(n, refused, Some(&agent), BEFORE), (refused, None));
        assert_eq!(one(n, other, Some(&agent), BEFORE), (other, None));
        assert_eq!(one(n, allow, None, BEFORE), (allow, None), "no session");
        assert_eq!(one(n, allow, Some(&agent), since), (allow, None), "its own");
    }
    let told: Vec<_> = (0..most).filter_map(|n| one(n, allow, Some(&agent), BEFORE).1.map(|r| (n + 1, r.files))).collect();
    assert_eq!(told, [(most, most)]);
    // The handler asks it of a file's rename alone, last, and keeps what it says.
    let moved = body_of(include_str!("../es.rs"), "fn on_move(");
    let asks = moved.find("if event == EventKind::AuthRename && !is_dir {\n        ((decision, tell), renamed_many) = one_ending(").expect("asked");
    assert!(moved.find("others::moved(").unwrap() < asks && asks < moved.find("ctx.judged(").unwrap());
    assert!(moved.contains("    mark_bulk(&mut rec, &decision);\n    if let Some(r) = renamed_many {\n        rec.args = vec![r.detail()];"));
}

/// Each handler marks its record before anything reads it. They need
/// Endpoint Security, so this reads their source.
#[test]
fn every_handler_of_a_change_marks_a_refusal_in_the_cool_down() {
    let es = include_str!("../es.rs");
    for (head, made, before) in [
        ("fn on_open(", "record::build_open(", "tell_canary("),
        ("fn on_change(", "record::build_file(", "if let Some((d, _, _)) = decoy {"),
        ("fn on_move(", "record::build_move(", "odd_decoy("),
    ] {
        let body = body_of(es, head);
        let marked = body.find("\n    mark_bulk(&mut rec, &decision);\n").unwrap_or_else(|| panic!("{head} no longer marks its record"));
        let made = body.rfind(made).expect("its record");
        let read = made + body[made..].find(before).expect("what reads it first");
        assert!(made < marked && marked < read, "{head}: {made} {marked} {read}");
        assert!(body[read..].contains("lock(&ctx.feed).offer"), "{head}");
    }
}

/// The record of a change refused while the session cools down says so,
/// as Linux's does, and the block made of it; the one that passed the
/// limit, and any other rule's, says nothing.
#[test]
fn a_refusal_in_the_cool_down_says_which_it_was() {
    let l = layers();
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let said = |n: usize| {
        let path = format!("/Users/e2/Documents/f{n}");
        let d = bulk(&l, policy::Decision::ALLOW, &path, BEFORE, Some(&agent), &policy::bulk::no_marker).0;
        let mut rec = crate::feed::tests::refused_change(&path, d.rule.unwrap_or_default());
        mark_bulk(&mut rec, &d);
        ((d.would, d.rule), rec.args.clone(), crate::feed::block_of(&rec, None, 5).and_then(|b| b.detail))
    };
    for n in 0..policy::bulk::LIMIT {
        assert_eq!(said(n), ((Verdict::Allow, None), Vec::new(), None));
    }
    let refused = (Verdict::Deny, Some("R-014"));
    assert_eq!(said(900), (refused, Vec::new(), None));
    let cooling = policy::bulk::COOLING.to_owned();
    assert_eq!(said(901), (refused, vec![cooling.clone()], Some(cooling)));
    let mut other = crate::feed::tests::refused_change("/Users/e2/.aws/credentials", "R-001");
    mark_bulk(&mut other, &policy::Decision { would: Verdict::Deny, rule: Some("R-001"), ..policy::Decision::ALLOW });
    assert!(other.args.is_empty());
}

/// A deletion an agent runs with npm's marker set, in a folder of the
/// developer's such as ~/Documents, is counted there, with the agent's
/// count; a standalone install script in its own package is not counted
/// there, and is counted outside it.
#[test]
fn a_marked_command_in_an_agents_session_is_counted_in_its_own_folder() {
    let tripped = (Verdict::Deny, Some("R-014"));
    let l = layers();
    lock(&l.projects).note("300.2", "/Users/e2/Documents", SystemTime::now());
    let marked = script_in("2.2", "300.2");
    let mut last = (Verdict::Allow, None);
    for n in 0..=policy::bulk::LIMIT {
        last = bulk_of(&l, &format!("/Users/e2/Documents/f{n}"), BEFORE, &marked);
    }
    assert_eq!(last, tripped, "in the script's own working folder");
    assert_eq!(bulk_of(&l, "/Users/e2/Documents/g", BEFORE, &session(model::AgentKind::ClaudeCode, "2.2")), tripped, "the agent's count");

    let l = layers();
    lock(&l.projects).note("400.2", "/Users/e2/Downloads/pkg", SystemTime::now());
    let standalone = session(model::AgentKind::InstallScript, "400.2");
    for n in 0..=policy::bulk::LIMIT {
        assert_eq!(bulk_of(&l, &format!("/Users/e2/Downloads/pkg/f{n}"), BEFORE, &standalone), (Verdict::Allow, None), "{n}");
    }
    let mut last = (Verdict::Allow, None);
    for n in 0..=policy::bulk::LIMIT {
        last = bulk_of(&l, &format!("/Users/e2/Documents/f{n}"), BEFORE, &standalone);
    }
    assert_eq!(last, tripped, "outside its own package");
}

/// The listing's exposed listeners, for lineage: each process once,
/// beyond loopback, in no session, not launchd, not a sharing service,
/// not an Apple program unless an interpreter, as the footholds check's
/// listing named its stand-in and launchd's Remote Login.
#[test]
fn a_listings_exposed_listeners_are_its_developers_listeners_beyond_loopback() {
    let entry = |pid: u32, path: &str, signing_id: Option<&str>, origin: &str, exposed: bool, service: Option<&str>, session: Option<&str>, proto: &str| {
        control::protocol::Listening {
            pid,
            pidversion: 7,
            uid: 501,
            ppid: 1,
            parent: None,
            path: path.into(),
            script: None,
            signing_id: signing_id.map(str::to_owned),
            team_id: None,
            platform: origin == "macos",
            proto: proto.into(),
            address: if exposed { "192.168.76.50".into() } else { "127.0.0.1".into() },
            port: 47001,
            exposed,
            origin: origin.into(),
            origin_says: String::new(),
            service: service.map(str::to_owned),
            risk: None,
            says: None,
            session: session.map(str::to_owned),
            kind: None,
            unit: None,
            unit_kind: None,
            inode: None,
            net_ns: None,
        }
    };
    let clt = "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python";
    let listing = control::protocol::Listing {
        listed_unix: 1,
        took_ms: 8,
        whose: "all".into(),
        whole: true,
        processes: 6,
        listeners: vec![
            entry(15460, clt, Some("com.apple.python3"), "macos", true, None, None, "tcp"),
            entry(15460, clt, Some("com.apple.python3"), "macos", true, None, None, "udp"),
            entry(15461, clt, Some("com.apple.python3"), "macos", false, None, None, "tcp"),
            entry(1, "/sbin/launchd", Some("com.apple.xpc.launchd"), "launchd", true, Some("Remote Login"), None, "tcp"),
            entry(90, "/usr/sbin/mDNSResponder", Some("com.apple.mDNSResponder"), "macos", true, None, None, "udp"),
            entry(700, "/opt/homebrew/bin/node", None, "no_team", true, None, Some("700.7"), "tcp"),
            entry(800, "/Users/e2/bin/api", None, "no_team", true, None, None, "tcp"),
        ],
        hidden: 0,
        notes: Vec::new(),
    };
    let found = exposed_listeners(&listing);
    let keys: Vec<model::ProcessKey> = found.iter().map(|l| l.key).collect();
    assert_eq!(keys, vec![model::ProcessKey { pid: 15460, generation: 7 }, model::ProcessKey { pid: 800, generation: 7 }]);
    // Each with its code, for its own-code test.
    assert_eq!((found[0].path.as_str(), found[0].signing_id.as_deref()), (clt, Some("com.apple.python3")));
    assert_eq!((found[1].path.as_str(), found[1].team_id.as_deref()), ("/Users/e2/bin/api", None));
}

/// A remote login has no project (`model::Profile::counted_without_project`):
/// noted with none, even where an agent's would have one, each of its
/// changes counts, and so does a script's inside it, with the login's
/// count.
#[test]
fn a_remote_login_has_no_project_so_every_change_counts() {
    let tripped = (Verdict::Deny, Some("R-014"));
    let l = layers();
    lock(&l.projects).note_without_project("500.2", SystemTime::now());
    let login = session(model::AgentKind::Remote, "500.2");
    let mut last = (Verdict::Allow, None);
    for n in 0..=policy::bulk::LIMIT {
        last = bulk_of(&l, &format!("/Users/e2/work/app/src/f{n}"), BEFORE, &login);
    }
    assert_eq!(last, tripped, "inside what would be an agent's project, counted");
    let l = layers();
    lock(&l.projects).note_without_project("500.2", SystemTime::now());
    lock(&l.projects).note("501.2", "/Users/e2/Downloads/pkg", SystemTime::now());
    let script = AgentTag { outer: Some(model::Outer { kind: model::AgentKind::Remote, session: "500.2".into(), outside: None }), ..session(model::AgentKind::InstallScript, "501.2") };
    for n in 0..policy::bulk::LIMIT {
        let by = if n % 2 == 0 { &login } else { &script };
        assert_eq!(bulk_of(&l, &format!("/Users/e2/Documents/f{n}"), BEFORE, by), (Verdict::Allow, None), "{n}");
    }
    assert_eq!(bulk_of(&l, "/Users/e2/Documents/last", BEFORE, &script), tripped, "the login's count");
    // An agent started inside the login is counted against the login, its
    // own project left out of nothing, even where it was noted with one.
    let l = layers();
    lock(&l.projects).note_without_project("500.2", SystemTime::now());
    lock(&l.projects).note("502.2", "/Users/e2/work/app", SystemTime::now());
    let agent = AgentTag { outer: Some(model::Outer { kind: model::AgentKind::Remote, session: "500.2".into(), outside: None }), ..session(model::AgentKind::ClaudeCode, "502.2") };
    assert!(agent.profile().counted_without_project);
    let mut last = (Verdict::Allow, None);
    for n in 0..=policy::bulk::LIMIT {
        last = bulk_of(&l, &format!("/Users/e2/work/app/src/g{n}"), BEFORE, &agent);
    }
    assert_eq!(last, tripped, "inside the agent's own folder, counted against the login");
}

/// A session whose project was forgotten to make room is counted as if
/// every change were outside it; one never known, started in the home
/// folder, is not counted.
#[test]
fn a_forgotten_project_is_counted_as_outside_and_an_unknown_one_not_at_all() {
    let l = layers();
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    for n in 0..policy::persist::PROJECTS {
        lock(&l.projects).note(&format!("{n}.77"), "/Users/e2/work/app/node_modules/x", SystemTime::now());
    }
    assert_eq!(lock(&l.projects).of("2.2"), None, "forgotten");
    let mut last = (Verdict::Allow, None);
    for n in 0..=policy::bulk::LIMIT {
        last = bulk_of(&l, &format!("/Users/e2/work/app/src/f{n}"), BEFORE, &agent);
    }
    assert_eq!(last, (Verdict::Deny, Some("R-014")), "inside what was its project, counted");
    let home = session(model::AgentKind::ClaudeCode, "4.4");
    lock(&l.projects).note("4.4", "/Users/e2", SystemTime::now());
    for n in 0..=policy::bulk::LIMIT {
        assert_eq!(bulk_of(&l, &format!("/Users/e2/Documents/f{n}"), BEFORE, &home), (Verdict::Allow, None));
    }
}

/// A folder renamed out of the counted area counts as many changes as the
/// files it holds from before the session; inside the area, once. A rename
/// over a file from before the session counts that file.
#[test]
fn a_rename_counts_the_folder_it_takes_away_and_the_file_it_replaces() {
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let allow = policy::Decision::ALLOW;
    let none = &policy::bulk::no_marker;
    let rename = |l: &Layers, from: &str, folder: bool, to: &str, replaced: Option<SystemTime>, held: usize, asked: &mut bool| {
        let mut count = |_: &str, _: &Counting| {
            *asked = true;
            held
        };
        verdict(rename_bulk(l, allow, Some(&agent), (RenameEnd { path: from, born: BEFORE }, folder), (to, over(replaced)), none, &mut count).0)
    };
    let tripped = (Verdict::Deny, Some("R-014"));
    // A folder of 60 of the developer's files moved into /tmp, or into
    // the project, or a hidden folder: tripped at once.
    for to in ["/private/tmp/photos", "/Users/e2/work/app/photos", "/Users/e2/.Trash/photos"] {
        let (l, mut asked) = (layers(), false);
        assert_eq!(rename(&l, "/Users/e2/Pictures/photos", true, to, None, 60, &mut asked), tripped, "{to}");
        assert!(asked, "{to}");
    }
    // Moved within the counted area: once, and nothing is scanned.
    let (l, mut asked) = (layers(), false);
    assert_eq!(rename(&l, "/Users/e2/Pictures/photos", true, "/Users/e2/Documents/photos", None, 60, &mut asked), (Verdict::Allow, None));
    assert!(!asked);
    // A dependency folder's files never count, so moving one away is
    // once too.
    assert_eq!(rename(&l, "/Users/e2/other/node_modules", true, "/private/tmp/nm", None, 60, &mut asked), (Verdict::Allow, None));
    assert!(!asked);
    // A folder of none of the developer's files still counts once.
    let (l, mut asked) = (layers(), false);
    for n in 0..policy::bulk::LIMIT {
        assert_eq!(rename(&l, &format!("/Users/e2/Pictures/e{n}"), true, "/private/tmp/e", None, 0, &mut asked), (Verdict::Allow, None));
    }
    assert_eq!(rename(&l, "/Users/e2/Pictures/last", true, "/private/tmp/e", None, 0, &mut asked), tripped);
    // A new file renamed over one of the developer's: the one replaced
    // counts, and only if it predates the session.
    let l = layers();
    let mut asked = false;
    for n in 0..policy::bulk::LIMIT {
        let to = format!("/Users/e2/Documents/f{n}");
        assert_eq!(rename(&l, "/private/tmp/new", false, &to, Some(BEFORE), 0, &mut asked), (Verdict::Allow, None));
        assert_eq!(rename(&l, "/private/tmp/new", false, &to, Some(SystemTime::now() + Duration::from_secs(60)), 0, &mut asked), (Verdict::Allow, None));
        assert_eq!(rename(&l, "/private/tmp/new", false, "/private/tmp/other", Some(BEFORE), 0, &mut asked), (Verdict::Allow, None));
    }
    assert_eq!(rename(&l, "/private/tmp/new", false, "/Users/e2/Documents/last", Some(BEFORE), 0, &mut asked), tripped);
    assert!(!asked);
    // Outside any session nothing counts.
    let mut count = |_: &str, _: &Counting| 60;
    let d = rename_bulk(&layers(), allow, None, (RenameEnd { path: "/Users/e2/Pictures/p", born: BEFORE }, true), ("/private/tmp/p", None), none, &mut count);
    assert_eq!(d, ((allow, true), false));
}

/// A rename stopped by R-014 says whether it counted the file it
/// replaces, so its block names that file rather than the new one renamed
/// onto it: only when that file counted, and only when the rule decided.
#[test]
fn a_rename_stopped_for_bulk_changes_says_whether_it_counted_the_file_it_replaces() {
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let none = &policy::bulk::no_marker;
    let rename = |l: &Layers, from: &str, born: SystemTime, to: &str, replaced: Option<SystemTime>| {
        let mut count = |_: &str, _: &Counting| 0;
        let source = (RenameEnd { path: from, born }, false);
        let (d, onto) = rename_bulk(l, policy::Decision::ALLOW, Some(&agent), source, (to, over(replaced)), none, &mut count);
        (verdict(d), onto, d.1)
    };
    // The session's count at the limit: the next counted change trips it.
    let at_limit = || {
        let l = layers();
        for n in 0..policy::bulk::LIMIT {
            assert_eq!(bulk_of(&l, &format!("/Users/e2/Documents/d{n}"), BEFORE, &agent), (Verdict::Allow, None));
        }
        l
    };
    let tripped = (Verdict::Deny, Some("R-014"));
    let since = SystemTime::now() + Duration::from_secs(60);
    // A file the session made renamed over one of the developer's: the
    // one replaced is what counted.
    let l = at_limit();
    assert_eq!(rename(&l, "/Users/e2/Documents/f51.new", since, "/Users/e2/Documents/f51", Some(BEFORE)), (tripped, true, true));
    // While the session cools down, refused and only recorded: it says
    // so for a file replaced that counts, not for a file renamed away. A
    // file the session made itself never counts, so it is replaced freely.
    assert_eq!(rename(&l, "/Users/e2/Documents/f52.new", since, "/Users/e2/Documents/f52", Some(BEFORE)), (tripped, true, false));
    assert_eq!(rename(&l, "/Users/e2/Documents/a", BEFORE, "/private/tmp/a", None), (tripped, false, false));
    assert_eq!(rename(&l, "/Users/e2/Documents/f53.new", since, "/Users/e2/Documents/f53", Some(since)), ((Verdict::Allow, None), false, true));
    // One of the developer's files renamed away, replacing nothing: the
    // source counted.
    assert_eq!(rename(&at_limit(), "/Users/e2/Documents/a", BEFORE, "/private/tmp/a", None), (tripped, false, true));
    // Replacing a file in a temporary folder, which never counts.
    assert_eq!(rename(&at_limit(), "/Users/e2/Documents/a", BEFORE, "/private/tmp/b", Some(BEFORE)), (tripped, false, true));
    // Both ends the developer's: the one replaced.
    assert_eq!(rename(&at_limit(), "/Users/e2/Documents/a", BEFORE, "/Users/e2/Documents/b", Some(BEFORE)), (tripped, true, true));
    // Under the limit the rule does not decide, so nothing is named.
    let l = layers();
    assert_eq!(rename(&l, "/Users/e2/Documents/f.new", since, "/Users/e2/Documents/f", Some(BEFORE)), ((Verdict::Allow, None), false, true));
}

/// A session renames a folder of 60 of the developer's files to a generated
/// folder's name, or to a build folder's with a marker beside it, whether
/// there at the rename or planted after it, and then removes what is below
/// it. The count still reaches the limit, by the rename or by the removals
/// after it, so no more than the limit's worth of the files go, as if they
/// had been removed where they were.
#[test]
fn a_folder_renamed_to_a_generated_or_build_name_cannot_take_its_files_past_the_limit() {
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let from = "/Users/e2/Documents/notes";
    let run = |to: &str, at_rename: &dyn Fn(&str) -> bool, after: &dyn Fn(&str) -> bool| {
        let l = layers();
        // The scan of the folder finds its 60 files.
        let mut held = |_: &str, _: &Counting| 60;
        let source = (RenameEnd { path: from, born: BEFORE }, true);
        let renamed = rename_bulk(&l, policy::Decision::ALLOW, Some(&agent), source, (to, None), at_rename, &mut held).0.0;
        let mut refused = renamed.rule == Some(policy::bulk::RULE);
        // The files are wherever the rename left them.
        let at = if renamed.would == Verdict::Allow { to } else { from };
        let mut removed = 0;
        for n in 1..=60 {
            let d = bulk(&l, policy::Decision::ALLOW, &format!("{at}/f{n}"), BEFORE, Some(&agent), after).0;
            refused |= d.rule == Some(policy::bulk::RULE);
            removed += usize::from(d.would == Verdict::Allow);
        }
        (removed, refused)
    };
    let none: &dyn Fn(&str) -> bool = &policy::bulk::no_marker;
    let documents: &dyn Fn(&str) -> bool = &|d: &str| d == "/Users/e2/Documents";
    let desktop: &dyn Fn(&str) -> bool = &|d: &str| d == "/Users/e2/Desktop";
    let mut past = Vec::new();
    for (to, at_rename, after) in [
        ("/Users/e2/Documents/node_modules", none, none),
        ("/Users/e2/Documents/Node_Modules", none, none),
        ("/Users/e2/Documents/.venv", none, none),
        // A marker beside the build folder at the rename, or planted after.
        ("/Users/e2/Documents/build", documents, documents),
        ("/Users/e2/Documents/build", none, documents),
        // Into a build folder, with a marker planted beside it after.
        ("/Users/e2/Desktop/build/notes", none, desktop),
    ] {
        let (removed, refused) = run(to, at_rename, after);
        if removed > policy::bulk::LIMIT || !refused {
            past.push(format!("{to}: {removed} of 60 removed, refused under R-014: {refused}"));
        }
    }
    assert!(past.is_empty(), "{past:#?}");
}

/// What an install or a build does outside its project, in folders it
/// fills itself, still never reaches the limit: a folder it made, of
/// files it made, renamed to `node_modules` or to a build folder's name;
/// renames and removals of old files inside a dependency folder, or
/// inside a build folder beside its marker. A rename inside the
/// developer's own build folder with no marker beside it is one change.
#[test]
fn an_install_or_a_build_outside_its_project_still_renames_and_removes_freely() {
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let allow = policy::Decision::ALLOW;
    let since = SystemTime::now() + Duration::from_secs(60);
    let other = |d: &str| d == "/Users/e2/other";
    let l = layers();
    // Its own staging folder, holding only files it made since the
    // session began, scanned for real.
    let staging = test_folder("staging");
    for n in 0..60 {
        fs::create_dir_all(staging.join(format!("p{n}"))).unwrap();
        fs::write(staging.join(format!("p{n}/index.js")), "x").unwrap();
    }
    let mut made = |_: &str, c: &Counting| files_held(&staging, c, &mut Scan::new(SCAN_BUDGET, None));
    for n in 0..=(2 * policy::bulk::LIMIT) {
        for (from, to) in [
            ("/Users/e2/other/node_modules.staging", "/Users/e2/other/node_modules"),
            ("/Users/e2/other/build.tmp", "/Users/e2/other/build"),
            ("/Users/e2/other/dist.tmp", "/Users/e2/other/dist"),
        ] {
            let d = rename_bulk(&l, allow, Some(&agent), (RenameEnd { path: from, born: since }, true), (to, None), &other, &mut made);
            assert_eq!(verdict(d.0), (Verdict::Allow, None), "{n}: {from}");
        }
        // Old files moved and removed where they never count: nothing is
        // scanned.
        let mut unasked = |dir: &str, _: &Counting| -> usize { panic!("{dir} scanned") };
        for (from, to) in [
            ("/Users/e2/other/node_modules/left", "/Users/e2/other/node_modules/.left-old"),
            ("/Users/e2/other/build/o1", "/Users/e2/other/build/o0"),
        ] {
            let d = rename_bulk(&l, allow, Some(&agent), (RenameEnd { path: from, born: BEFORE }, true), (to, None), &other, &mut unasked);
            assert_eq!(verdict(d.0), (Verdict::Allow, None), "{n}: {from}");
        }
        for f in [format!("/Users/e2/other/node_modules/.left-old/f{n}"), format!("/Users/e2/other/build/o{n}")] {
            assert_eq!(verdict(bulk(&l, allow, &f, BEFORE, Some(&agent), &other)), (Verdict::Allow, None), "{f}");
        }
    }
    let _ = fs::remove_dir_all(&staging);
    // Inside the developer's own build folder, with no marker beside it,
    // each rename is one change, and nothing is scanned.
    let l = layers();
    let mut unasked = |dir: &str, _: &Counting| -> usize { panic!("{dir} scanned") };
    let none = &policy::bulk::no_marker;
    let mut rename = |n: usize| {
        let (from, to) = (format!("/Users/e2/Desktop/build/a{n}"), format!("/Users/e2/Desktop/build/b{n}"));
        verdict(rename_bulk(&l, allow, Some(&agent), (RenameEnd { path: &from, born: BEFORE }, true), (&to, None), none, &mut unasked).0)
    };
    for n in 0..policy::bulk::LIMIT {
        assert_eq!(rename(n), (Verdict::Allow, None), "{n}");
    }
    assert_eq!(rename(policy::bulk::LIMIT), (Verdict::Deny, Some("R-014")));
}

/// A swap of two folders, by renamex_np(2) with RENAME_SWAP, moves each to
/// the other's name. macOS 26 and 27 report it as two renames, one each
/// way, and each is judged as a rename is, so the developer's folder moving
/// to the session's `node_modules` is counted on its own leg, once. A
/// rename's far end is replaced, never moved, so its files are not counted
/// again there; a rename onto a full folder, which fails, scans nothing. An
/// exchange moves its far end to the source's name, so there the far end's
/// files that would stop counting count.
#[test]
fn a_swap_counts_each_folders_files_once_on_the_leg_that_moves_them() {
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let allow = policy::Decision::ALLOW;
    let none = &policy::bulk::no_marker;
    let tripped = (Verdict::Deny, Some("R-014"));
    let since = SystemTime::now() + Duration::from_secs(60);
    let notes = "/Users/e2/Documents/notes";
    let theirs = "/Users/e2/Documents/x/node_modules";
    let folder = |born, moves| Some(There { born, folder: true, itself: false, moves });
    let count = |n: usize| move |dir: &str, _: &Counting| if dir == notes { n } else { 0 };
    // A swap of the developer's folder of 30 with the session's empty
    // node_modules, as two renames: the session's leg counts the
    // developer's folder it replaces as one change, the developer's leg
    // its 30 files, 31 in all, under the limit, as a plain rename of the
    // folder to node_modules is 30.
    let l = layers();
    let mut thirty = count(30);
    let a = rename_bulk(&l, allow, Some(&agent), (RenameEnd { path: theirs, born: since }, true), (notes, folder(BEFORE, false)), none, &mut thirty);
    let b = rename_bulk(&l, allow, Some(&agent), (RenameEnd { path: notes, born: BEFORE }, true), (theirs, folder(since, false)), none, &mut thirty);
    assert_eq!((verdict(a.0), verdict(b.0)), ((Verdict::Allow, None), (Verdict::Allow, None)));
    for n in 0..19 {
        assert_eq!(bulk_of(&l, &format!("/Users/e2/Desktop/f{n}"), BEFORE, &agent), (Verdict::Allow, None), "{n}");
    }
    assert_eq!(bulk_of(&l, "/Users/e2/Desktop/last", BEFORE, &agent), tripped, "the 51st change");
    // Of 60, the developer's leg alone trips it, whichever comes first.
    let l = layers();
    let mut sixty = count(60);
    let b = rename_bulk(&l, allow, Some(&agent), (RenameEnd { path: notes, born: BEFORE }, true), (theirs, folder(since, false)), none, &mut sixty);
    assert_eq!(verdict(b.0), tripped);
    // A rename from a temporary folder onto the developer's full folder,
    // which the file system then refuses, is the one change of the
    // folder it would replace; its 60 files are not scanned.
    let l = layers();
    let mut unasked = |dir: &str, _: &Counting| -> usize { panic!("{dir} scanned") };
    let d = rename_bulk(&l, allow, Some(&agent), (RenameEnd { path: "/private/tmp/new", born: since }, true), (notes, folder(BEFORE, false)), none, &mut unasked);
    assert_eq!(verdict(d.0), (Verdict::Allow, None));
    // An exchange moves its far end: the developer's 60 counted there.
    for from in ["/Users/e2/Documents/x/node_modules", "/Users/e2/work/app/empty", "/private/tmp/empty"] {
        let l = layers();
        let d = rename_bulk(&l, allow, Some(&agent), (RenameEnd { path: from, born: since }, true), (notes, folder(BEFORE, true)), none, &mut sixty);
        assert_eq!(verdict(d.0), tripped, "{from}");
    }
    // An exchange is counted as a rename is; a link or a clone is not.
    assert!(counts_moves(EventKind::AuthRename) && counts_moves(EventKind::AuthExchangedata));
    assert!(!counts_moves(EventKind::AuthLink) && !counts_moves(EventKind::AuthClone));
}

/// On a volume that ignores case, a rename that changes only the case of a
/// folder's name reaches the folder itself at both ends, by its spelling
/// before. One to a build folder's name in a spelling the count does not
/// skip counts the files the folder holds, since the spelling it takes
/// cannot be read; one of a plain name is a change, the folder not counted
/// again as replaced.
#[test]
fn a_rename_that_changes_only_the_case_to_a_build_name_counts_what_it_holds() {
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let allow = policy::Decision::ALLOW;
    let documents = |d: &str| d == "/Users/e2/Documents";
    let tripped = (Verdict::Deny, Some("R-014"));
    let itself = Some(There { born: BEFORE, folder: true, itself: true, moves: false });
    let mut held = |_: &str, _: &Counting| 60;
    for name in ["BUILD", "Build", "Out", "TARGET", "DiSt"] {
        let at = format!("/Users/e2/Documents/{name}");
        let l = layers();
        let d = rename_bulk(&l, allow, Some(&agent), (RenameEnd { path: &at, born: BEFORE }, true), (&at, itself), &documents, &mut held);
        assert_eq!(verdict(d.0), tripped, "{name}");
    }
    let l = layers();
    let mut unasked = |dir: &str, _: &Counting| -> usize { panic!("{dir} scanned") };
    let at = "/Users/e2/Documents/Notes";
    for n in 0..policy::bulk::LIMIT {
        let d = rename_bulk(&l, allow, Some(&agent), (RenameEnd { path: at, born: BEFORE }, true), (at, itself), &documents, &mut unasked);
        assert_eq!(verdict(d.0), (Verdict::Allow, None), "{n}");
    }
}

/// A rename to a new path takes the caller's spelling, and only the exact
/// build names are skipped where files are counted, so a rename to `Build`
/// takes nothing out of the count and is one change. One onto an existing
/// folder spelt as a case variant, whose spelling after the rename the
/// event cannot give, is judged folded.
#[test]
fn a_rename_to_a_build_name_in_another_case_is_one_change_unless_onto_an_existing_folder() {
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let allow = policy::Decision::ALLOW;
    let documents = |d: &str| d == "/Users/e2/Documents";
    let l = layers();
    let mut unasked = |dir: &str, _: &Counting| -> usize { panic!("{dir} scanned") };
    for n in 0..policy::bulk::LIMIT {
        let (from, to) = (format!("/Users/e2/Documents/notes{n}"), format!("/Users/e2/Documents/Build{n}/Build"));
        let d = rename_bulk(&l, allow, Some(&agent), (RenameEnd { path: &from, born: BEFORE }, true), (&to, None), &documents, &mut unasked);
        assert_eq!(verdict(d.0), (Verdict::Allow, None), "{n}");
    }
    let l = layers();
    let mut held = |_: &str, _: &Counting| 60;
    let empty = Some(There { born: SystemTime::now() + Duration::from_secs(60), folder: true, itself: false, moves: false });
    let source = (RenameEnd { path: "/Users/e2/Documents/notes", born: BEFORE }, true);
    let d = rename_bulk(&l, allow, Some(&agent), source, ("/Users/e2/Documents/BUILD", empty), &documents, &mut held);
    assert_eq!(verdict(d.0), (Verdict::Deny, Some("R-014")));
}

/// On a volume that ignores case, the marker check finds a marker spelt in
/// any case, so its arrival is judged in any case too.
#[test]
fn a_marker_spelt_in_another_case_is_judged_at_its_arrival() {
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let allow = policy::Decision::ALLOW;
    let none = &policy::bulk::no_marker;
    let builds = |d: &str| vec![format!("{d}/out")];
    let mut held = |_: &str, _: &Counting| 60;
    for name in ["makefile", "PACKAGE.JSON", "Cargo.TOML", "package.jſon", "App.XcodeProj"] {
        let l = layers();
        let d = marker_bulk(&l, allow, Some(&agent), &format!("/Users/e2/Desktop/{name}"), false, none, &builds, &mut held);
        assert_eq!(verdict(d), (Verdict::Deny, Some("R-014")), "{name}");
    }
}

/// A git checkout outside the project deletes a changed `Cargo.toml` and
/// makes it again, beside the developer's `target` of old builds. A marker
/// put back where the session took one away takes nothing out of the count,
/// so nothing is counted, whether the agent or a script inside its session
/// puts it back. One it never took away, another session's, or one of
/// another name counts as before.
#[test]
fn a_marker_put_back_where_the_session_took_one_away_counts_nothing() {
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let codex = session(model::AgentKind::Codex, "3.3");
    let allow = policy::Decision::ALLOW;
    let none = &policy::bulk::no_marker;
    let tripped = (Verdict::Deny, Some("R-014"));
    let builds = |d: &str| vec![format!("{d}/target")];
    let mut held = |_: &str, _: &Counting| 60;
    let at = "/Users/e2/other/Cargo.toml";
    let l = layers();
    marker_removed(&l, Some(&agent), at);
    assert_eq!(verdict(marker_bulk(&l, allow, Some(&agent), at, false, none, &builds, &mut held)), (Verdict::Allow, None));
    let script = script_in("2.2", "9.1");
    assert_eq!(verdict(marker_bulk(&l, allow, Some(&script), at, false, none, &builds, &mut held)), (Verdict::Allow, None), "a script in it");
    for (by, taken, put) in [(&agent, "/Users/e2/Desktop/Cargo.toml", at), (&codex, at, at), (&agent, at, "/Users/e2/other/Makefile")] {
        let l = layers();
        marker_removed(&l, Some(&agent), taken);
        assert_eq!(verdict(marker_bulk(&l, allow, Some(by), put, false, none, &builds, &mut held)), tripped, "{taken} then {put}");
    }
    // Only a marker's name is noted.
    let l = layers();
    marker_removed(&l, Some(&agent), "/Users/e2/other/notes.txt");
    assert!(!lock(&l.markers_removed).puts_back("2.2", "/Users/e2/other/notes.txt", Instant::now()));
}

/// A marker put where a file is already, as a rename or copy over an
/// existing `package.json` makes it in an atomic save, finds a marker there
/// by the event alone: no change and no file system call, so none is
/// refused on a volume that is not local either.
#[test]
fn a_marker_put_over_one_there_already_counts_nothing_and_asks_nothing() {
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let allow = policy::Decision::ALLOW;
    let asked = |d: &str| -> bool { panic!("{d} asked") };
    let listed = |d: &str| -> Vec<String> { panic!("{d} listed") };
    let mut unasked = |dir: &str, _: &Counting| -> usize { panic!("{dir} scanned") };
    let l = layers();
    for n in 0..=policy::bulk::LIMIT {
        let d = marker_bulk(&l, allow, Some(&agent), "/Volumes/Share/app/package.json", true, &asked, &listed, &mut unasked);
        assert_eq!(verdict(d), (Verdict::Allow, None), "{n}");
    }
}

/// The main client answers in the handler, before any queue, a setattrlist
/// that sets no creation date; one that sets one, one that could not be
/// read, and every other event go to the worker. The timing line counts
/// both kinds.
#[test]
fn a_setattrlist_without_a_creation_date_is_answered_at_intake() {
    let set = es_event_type_t::ES_EVENT_TYPE_AUTH_SETATTRLIST;
    assert!(answered_at_intake(set, Some(0)) && answered_at_intake(set, Some(0x0000_0400)));
    assert!(!answered_at_intake(set, Some(ATTR_CMN_CRTIME)) && !answered_at_intake(set, Some(0x0000_0600)));
    assert!(!answered_at_intake(set, None));
    assert!(!answered_at_intake(es_event_type_t::ES_EVENT_TYPE_AUTH_OPEN, Some(0)));
    let t = Timing::new();
    assert!(t.summary().contains("; 0 setattrlist calls answered in the handler, 0 with a creation date judged"), "{}", t.summary());
}

/// The start-up line names every event the main client subscribes to,
/// setattrlist and remount among them.
#[test]
fn the_start_up_line_names_every_event_subscribed() {
    let events = subscriptions(ExecEvents::Auth, true, cli::OtherProcess::default());
    let names = subscribed_names(&events);
    for name in ["AUTH_EXEC", "NOTIFY_FORK", "AUTH_SETATTRLIST", "AUTH_REMOUNT", "NOTIFY_OPENSSH_LOGOUT", "AUTH_GET_TASK", "AUTH_GET_TASK_READ", "AUTH_PROC_SUSPEND_RESUME", "NOTIFY_TRACE", "NOTIFY_REMOTE_THREAD_CREATE"] {
        assert!(names.split(", ").any(|n| n == name), "{name}: {names}");
    }
    assert_eq!(names.split(", ").count(), events.len(), "{names}");
}

/// The build folders beside a marker are those whose name, as the folder
/// lists it, is an exact build name; one spelt `Build`, which the count
/// does not skip, is not among them, though a lookup that ignores case
/// would find it.
#[test]
fn the_build_folders_beside_a_marker_are_those_named_exactly() {
    let dir = test_folder("builds-beside");
    fs::create_dir_all(dir.join("Build")).unwrap();
    fs::create_dir_all(dir.join("out")).unwrap();
    fs::write(dir.join("dist"), "a file").unwrap();
    let (h, _) = Helper::spawn(helper::HELPERS, "es-test");
    let volumes = Mutex::new(volumes::Volumes::from_mounts(volumes::read().as_deref().map(volumes::mounts)));
    let fs_calls = FsCalls { helper: &h, volumes: &volumes };
    let dev = fs::metadata(&dir).unwrap().dev();
    let top = dir.to_string_lossy().into_owned();
    assert_eq!(fs_calls.builds_beside(dev, &top), vec![format!("{top}/out")]);
    let _ = fs::remove_dir_all(&dir);
}

/// A folder replaced by a file between its parent's listing and its own is
/// gone, so it holds nothing; an entry the scan cannot read is a part it
/// did not reach.
#[test]
fn a_folder_turned_file_holds_nothing_and_an_unreadable_entry_cuts_the_scan_short() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let dir = test_folder("entries");
    fs::write(dir.join("file"), "x").unwrap();
    let later = Counting { key: "1.1".into(), projects: Vec::new(), started: SystemTime::now() + Duration::from_secs(3_600), wide: None };
    assert_eq!(files_held(&dir.join("file"), &later, &mut Scan::new(1_000, None)), 0, "not a folder");
    fs::create_dir_all(dir.join("unsearchable")).unwrap();
    fs::write(dir.join("unsearchable/a"), "x").unwrap();
    fs::set_permissions(dir.join("unsearchable"), fs::Permissions::from_mode(0o644)).unwrap();
    let cut = files_held(&dir.join("unsearchable"), &later, &mut Scan::new(1_000, None));
    fs::set_permissions(dir.join("unsearchable"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(cut, policy::bulk::LIMIT + 1);
    let _ = fs::remove_dir_all(&dir);
}

/// A project marker a session puts beside one of the developer's folders
/// named as a build folder, where no marker was, takes that folder's files
/// out of the count, so its arrival counts them, as a rename to such a name
/// does. Beside a marker there already, with no such folder beside it, or
/// where nothing counts, it counts nothing.
#[test]
fn a_marker_put_beside_the_developers_build_folder_counts_what_the_folder_holds() {
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let allow = policy::Decision::ALLOW;
    let none = &policy::bulk::no_marker;
    let tripped = (Verdict::Deny, Some("R-014"));
    let builds = |d: &str| if d == "/Users/e2/Music" { Vec::new() } else { vec![format!("{d}/out")] };
    let mut held = |dir: &str, _: &Counting| {
        assert_eq!(dir, "/Users/e2/Desktop/out");
        60
    };
    for name in ["Makefile", "package.json", "Cargo.toml", "App.xcodeproj"] {
        let l = layers();
        let d = marker_bulk(&l, allow, Some(&agent), &format!("/Users/e2/Desktop/{name}"), false, none, &builds, &mut held);
        assert_eq!(verdict(d), tripped, "{name}");
    }
    let l = layers();
    let mut unasked = |dir: &str, _: &Counting| -> usize { panic!("{dir} scanned") };
    let desktop = |d: &str| d == "/Users/e2/Desktop";
    assert_eq!(verdict(marker_bulk(&l, allow, Some(&agent), "/Users/e2/Desktop/package.json", false, &desktop, &builds, &mut unasked)), (Verdict::Allow, None));
    for path in ["/Users/e2/Music/Makefile", "/Users/e2/Desktop/notes.txt", "/Users/e2/work/app/Makefile", "/private/tmp/Makefile"] {
        assert_eq!(verdict(marker_bulk(&l, allow, Some(&agent), path, false, none, &builds, &mut unasked)), (Verdict::Allow, None), "{path}");
    }
    assert_eq!(marker_bulk(&l, allow, None, "/Users/e2/Desktop/Makefile", false, none, &builds, &mut unasked), (allow, true));
}

/// A hard link gives one of the developer's files a second name, and a
/// write by a name where it does not count is not counted. A link of one
/// where it would not count is counted as a rename away is; one where it
/// still counts, of the session's own file, or from where it never counted,
/// is not.
#[test]
fn a_link_of_the_developers_file_where_it_would_not_count_is_counted() {
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let allow = policy::Decision::ALLOW;
    let none = &policy::bulk::no_marker;
    let since = SystemTime::now() + Duration::from_secs(60);
    let link = |l: &Layers, from: &str, born: SystemTime, to: &str| verdict(link_bulk(l, allow, Some(&agent), RenameEnd { path: from, born }, to, none));
    let l = layers();
    for n in 0..policy::bulk::LIMIT {
        assert_eq!(link(&l, &format!("/Users/e2/Documents/f{n}"), BEFORE, &format!("/Users/e2/other/node_modules/f{n}")), (Verdict::Allow, None), "{n}");
    }
    assert_eq!(link(&l, "/Users/e2/Documents/g", BEFORE, "/private/tmp/g"), (Verdict::Deny, Some("R-014")));
    let l = layers();
    for n in 0..=policy::bulk::LIMIT {
        for (from, born, to) in [
            (format!("/Users/e2/Documents/f{n}"), BEFORE, format!("/Users/e2/Desktop/f{n}")),
            (format!("/Users/e2/Documents/f{n}"), since, format!("/Users/e2/other/node_modules/f{n}")),
            (format!("/Users/e2/other/node_modules/x/f{n}"), BEFORE, format!("/private/tmp/f{n}")),
        ] {
            assert_eq!(link(&l, &from, born, &to), (Verdict::Allow, None), "{from} to {to}");
        }
    }
}

/// Which changes to a file are R-014's: a deletion, a truncation, a copy
/// over an existing file, which replaces its content, and a creation date
/// set, which could make it look the session's own; not a copy to a new
/// name nor a creation. Of setattrlist(2), only a call that sets the
/// creation date.
#[test]
fn a_copy_over_a_file_and_a_creation_date_set_are_counted_changes() {
    use EventKind::{AuthCopyfile, AuthCreate, AuthSetattrlist, AuthTruncate, AuthUnlink};
    for event in [AuthUnlink, AuthTruncate, AuthCopyfile, AuthSetattrlist] {
        assert!(bulk_counted(event, true), "{event:?}");
    }
    assert!(!bulk_counted(AuthCopyfile, false) && !bulk_counted(AuthCreate, false));
    // ATTR_CMN_CRTIME alone, or with ATTR_CMN_MODTIME (sys/attr.h).
    assert!(sets_creation_date(0x0000_0200) && sets_creation_date(0x0000_0600));
    assert!(!sets_creation_date(0) && !sets_creation_date(0x0000_0400));
}

/// A rename its names settle asks no marker of the folders above its
/// destination.
#[test]
fn a_rename_its_names_settle_asks_no_marker_of_its_destination() {
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let asked = std::cell::RefCell::new(Vec::new());
    let spy = |d: &str| {
        asked.borrow_mut().push(d.to_owned());
        false
    };
    let mut held = |_: &str, _: &Counting| 0;
    let source = (RenameEnd { path: "/Users/e2/Documents/notes", born: BEFORE }, true);
    let _ = rename_bulk(&layers(), policy::Decision::ALLOW, Some(&agent), source, ("/Users/e2/other/build/node_modules", None), &spy, &mut held);
    assert!(!asked.borrow().iter().any(|d| d == "/Users/e2/other"), "{:?}", asked.borrow());
}

/// A folder the scan cannot list is a part it did not reach, so the count
/// is past the limit, as for any scan cut short; a folder gone holds
/// nothing.
#[test]
fn a_folder_the_scan_cannot_list_counts_as_past_the_limit() {
    use std::os::unix::fs::PermissionsExt;
    // Root lists a folder of mode 000 all the same.
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let dir = test_folder("unlistable");
    fs::create_dir_all(dir.join("shut")).unwrap();
    fs::write(dir.join("shut/a"), "x").unwrap();
    fs::write(dir.join("b"), "x").unwrap();
    let later = Counting { key: "1.1".into(), projects: Vec::new(), started: SystemTime::now() + Duration::from_secs(3_600), wide: None };
    assert_eq!(files_held(&dir, &later, &mut Scan::new(1_000, None)), 2);
    fs::set_permissions(dir.join("shut"), fs::Permissions::from_mode(0o000)).unwrap();
    let shut = files_held(&dir, &later, &mut Scan::new(1_000, None));
    fs::set_permissions(dir.join("shut"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(shut, policy::bulk::LIMIT + 1);
    assert_eq!(files_held(&dir.join("gone"), &later, &mut Scan::new(1_000, None)), 0, "a folder gone");
    let _ = fs::remove_dir_all(&dir);
}

/// The scan itself, on real folders. A folder of a session's own files too
/// large for the scan, or deeper than it goes, is past the limit, as the
/// security model says; a folder of the developer's moved into one of the
/// session's earlier is counted with it.
#[test]
fn the_scan_counts_past_the_limit_what_it_cannot_reach_and_counts_folders_moved_in() {
    let dir = test_folder("scan-real");
    // The developer's folder, made before the session.
    fs::create_dir_all(dir.join("own/moved-in")).unwrap();
    for n in 0..5 {
        fs::write(dir.join(format!("own/moved-in/f{n}")), "x").unwrap();
    }
    let started = SystemTime::now() + Duration::from_secs(3_600);
    let c = Counting { key: "1.1".into(), projects: Vec::new(), started, wide: None };
    assert_eq!(files_held(&dir.join("own"), &c, &mut Scan::new(SCAN_BUDGET, None)), 5);
    // A session's own files only: none counts, unless the scan stops.
    let since = Counting { started: SystemTime::UNIX_EPOCH, ..c.clone() };
    let wide = dir.join("wide");
    fs::create_dir_all(&wide).unwrap();
    for n in 0..(SCAN_BUDGET + 10) {
        fs::write(wide.join(format!("f{n}")), "x").unwrap();
    }
    assert_eq!(files_held(&wide, &since, &mut Scan::new(SCAN_BUDGET, None)), policy::bulk::LIMIT + 1, "too many entries");
    let mut deep = dir.join("deep");
    for n in 0..10 {
        deep = deep.join(format!("d{n}"));
    }
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join("f"), "x").unwrap();
    assert_eq!(files_held(&dir.join("deep"), &since, &mut Scan::new(SCAN_BUDGET, None)), policy::bulk::LIMIT + 1, "too deep");
    let _ = fs::remove_dir_all(&dir);
}

/// The count of a folder's files from before the session: past the
/// folders that never count, until past the limit, and as past the
/// limit when the scan is cut short.
#[test]
fn a_folders_files_are_counted_past_what_never_counts() {
    let dir = std::env::temp_dir().join(format!("held-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    for sub in ["", "deep/er", "node_modules/p", "target", "build", "app/target", "proj"] {
        fs::create_dir_all(dir.join(sub)).unwrap();
    }
    for f in ["a", "b", "deep/c", "deep/er/d", "node_modules/p/x", "target/y", "build/z", "app/Cargo.toml", "app/target/t", "proj/q"] {
        fs::write(dir.join(f), "x").unwrap();
    }
    let c = |started: SystemTime, projects: Vec<String>| Counting { key: "1.1".into(), projects, started, wide: None };
    let later = SystemTime::now() + Duration::from_secs(3_600);
    let all = c(later, Vec::new());
    // a, b, c, d, y, z (no marker beside target or build there),
    // app/Cargo.toml, q; not node_modules, nor app/target beside its marker.
    assert_eq!(files_held(&dir, &all, &mut Scan::new(1_000, None)), 8);
    let projects = c(later, vec![dir.join("proj").to_string_lossy().into_owned()]);
    assert_eq!(files_held(&dir, &projects, &mut Scan::new(1_000, None)), 7, "not inside a project");
    assert_eq!(files_held(&dir, &c(SystemTime::UNIX_EPOCH, Vec::new()), &mut Scan::new(1_000, None)), 0, "all made since");
    assert_eq!(files_held(&dir, &all, &mut Scan::new(2, None)), policy::bulk::LIMIT + 1, "cut short");
    assert_eq!(files_held(&dir, &all, &mut Scan::new(1_000, Some(Instant::now()))), policy::bulk::LIMIT + 1, "out of time");
    for n in 0..(2 * policy::bulk::LIMIT) {
        fs::write(dir.join(format!("m{n}")), "x").unwrap();
    }
    assert_eq!(files_held(&dir, &all, &mut Scan::new(10_000, None)), policy::bulk::LIMIT + 1, "stops past the limit");
    // Markers beside a build folder, by name or as an Xcode project.
    assert!(has_marker(&dir.join("app").to_string_lossy()));
    assert!(!has_marker(&dir.join("deep").to_string_lossy()));
    fs::create_dir_all(dir.join("deep/App.xcodeproj")).unwrap();
    assert!(has_marker(&dir.join("deep").to_string_lossy()));
    let _ = fs::remove_dir_all(&dir);
}

/// The listener scan's own system calls, on this process's own Unix
/// socket: a listening socket is found, with its bound path, and one
/// that only binds is not.
#[test]
fn the_listener_scan_finds_this_processs_own_listening_socket() {
    let dir = std::env::temp_dir().join(format!("ls-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let listening = dir.join("l.sock");
    let bound = dir.join("b.sock");
    let _l = std::os::unix::net::UnixListener::bind(&listening).unwrap();
    let _b = std::os::unix::net::UnixDatagram::bind(&bound).unwrap();
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let me = std::process::id() as libc::pid_t;
    let found = unix_listeners(uid, Instant::now() + Duration::from_secs(20)).expect("the scan finishes");
    let mine: Vec<&String> = found.iter().filter(|(p, _)| *p == me).map(|(_, s)| s).collect();
    assert!(mine.contains(&&listening.to_string_lossy().into_owned()), "{mine:?}");
    assert!(!mine.contains(&&bound.to_string_lossy().into_owned()), "{mine:?}");
    assert_eq!(unix_listeners(uid, Instant::now()), None, "out of time");
    assert!(pids_of(uid).is_some_and(|p| p.contains(&me)));
    let _ = fs::remove_dir_all(&dir);
}

/// R-016's judgement of a socket whose making was not seen, with the
/// scan handed in: a server found is noted, so the next connect is a
/// lookup; nothing listening, or a scan cut short, notes nothing.
#[test]
fn a_server_found_listening_is_noted() {
    use policy::outside::{Heard, Listener};
    let servers = Mutex::new(policy::outside::Servers::default());
    let sock = "/private/tmp/tmux-501/default";
    let dev = Listener { bound: "/tmp/tmux-501/default".into(), at: Some((1, 5)), session: None, server: Some(policy::outside::Server::Multiplexer), process: Some((40, 3)), agent: false, root: None };
    assert_eq!(judge_unseen(&servers, sock, (1, 5), "2.2", || Some(vec![dev.clone()])), Heard::Server(None));
    assert_eq!(lock(&servers).maker(1, 5), Some(None));
    // Once that server ends, the socket it leaves is judged afresh.
    lock(&servers).ended((40, 3));
    assert_eq!(lock(&servers).maker(1, 5), None);
    assert_eq!(judge_unseen(&servers, sock, (1, 5), "2.2", || Some(Vec::new())), Heard::Nobody);
    // One whose process could not be read is judged, not noted.
    let gone = Listener { process: None, ..dev.clone() };
    assert_eq!(judge_unseen(&servers, sock, (1, 5), "2.2", || Some(vec![gone])), Heard::Server(None));
    assert_eq!(lock(&servers).maker(1, 5), None);
    assert_eq!(judge_unseen(&servers, sock, (1, 6), "2.2", || Some(Vec::new())), Heard::Nobody);
    assert_eq!(judge_unseen(&servers, sock, (1, 7), "2.2", || None), Heard::Unsure);
    {
        let s = lock(&servers);
        assert_eq!((s.maker(1, 6), s.maker(1, 7)), (None, None));
    }
    let own = Listener { session: Some("2.2".into()), ..dev };
    assert_eq!(judge_unseen(&servers, sock, (1, 8), "2.2", || Some(vec![Listener { at: Some((1, 8)), ..own }])), Heard::Server(Some("2.2".into())));
    assert_eq!(lock(&servers).maker(1, 8), Some(Some("2.2")));
}

/// A folder of this test's own, emptied first, as its real path.
fn test_folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("es-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

/// Hold every one of `h`'s helpers on a call that blocks until the
/// returned senders are dropped, as calls a stalled volume holds would.
fn stall_all(h: &Helper) -> Vec<mpsc::Sender<()>> {
    (0..helper::HELPERS)
        .map(|_| {
            let (tx, rx) = mpsc::channel::<()>();
            assert_eq!(h.call(Instant::now() + Duration::from_millis(10), move || rx.recv().is_ok()), None);
            tx
        })
        .collect()
}

/// Every filesystem call the worker makes on a session's path goes
/// through the helpers. Answered, each gives what the call finds. With
/// every helper stuck on an earlier call, each takes its strict form at
/// once, without waiting: no marker, so a build folder's files count; a
/// folder counted as past the limit; no inode for a socket or a clone,
/// so it stays unknown or expected by path; no real path for a script,
/// so the image is not the agent's own; a scan cut short. On a volume
/// that is not local, or under a mount point of one, each takes it
/// without a call at all.
#[test]
fn filesystem_calls_on_a_sessions_paths_take_their_strict_forms_when_they_cannot_be_made() {
    let dir = test_folder("strict");
    fs::create_dir_all(dir.join("app")).unwrap();
    fs::write(dir.join("app/Cargo.toml"), "x").unwrap();
    for f in ["a", "b", "c"] {
        fs::write(dir.join(f), "x").unwrap();
    }
    let (app, top) = (dir.join("app").to_string_lossy().into_owned(), dir.to_string_lossy().into_owned());
    let dev = fs::metadata(&dir).unwrap().dev();
    let later = Counting { key: "1.1".into(), projects: Vec::new(), started: SystemTime::now() + Duration::from_secs(3_600), wide: None };
    let past = policy::bulk::LIMIT + 1;
    let soon = || Instant::now() + Duration::from_secs(5);
    let folder_job = |d: PathBuf| move |f: &mut Found, s: &mut Scan| scan_folder(&d, f, s, 0);

    let (h, _) = Helper::spawn(helper::HELPERS, "es-test");
    let volumes = Mutex::new(volumes::Volumes::from_mounts(volumes::read().as_deref().map(volumes::mounts)));
    let fs_calls = FsCalls { helper: &h, volumes: &volumes };
    assert!(fs_calls.marker(dev, &app));
    assert_eq!(fs_calls.folder_count(dev, &top, &later, soon()), 4, "a, b, c and app/Cargo.toml");
    let id = fs::symlink_metadata(dir.join("a")).map(|m| (m.dev(), m.ino())).unwrap();
    assert_eq!(fs_calls.stat_id(dev, &dir.join("a").to_string_lossy()), Some(id));
    let a = fs::symlink_metadata(dir.join("a")).unwrap();
    let made = (id, a.uid(), a.created().unwrap());
    assert_eq!(fs_calls.stat_bound(dev, &dir.join("a").to_string_lossy()), Some(made), "the socket's own file");
    assert_eq!(fs_calls.reach(dev, &dir.join("app").to_string_lossy()), Some(Reach::Folder { real: app.clone() }), "the folder the link leads to");
    assert_eq!(fs_calls.real_script(&dir.join("app/../a").to_string_lossy()), Some(dir.join("a").to_string_lossy().into_owned()));
    assert!(!fs_calls.scan(dev, &top, soon(), folder_job(dir.clone())).1);
    let run = |name: &str, bytes: &[u8]| {
        fs::write(dir.join(name), bytes).unwrap();
        let m = fs::symlink_metadata(dir.join(name)).unwrap();
        let version = crate::disguise::Version { dev: m.dev(), ino: m.ino(), size: m.size() as i64, changed: (m.ctime(), m.ctime_nsec()) };
        (dir.join(name).to_string_lossy().into_owned(), version)
    };
    let (packed, plain) = (run("packed", b"\xcf\xfa\xed\xfe....UPX!"), run("plain", b"\xcf\xfa\xed\xfe....upx!"));
    assert_eq!((fs_calls.program_start(&packed.0, packed.1).map(|r| r.packed), fs_calls.program_start(&plain.0, plain.1).map(|r| r.packed)), (Some(true), Some(false)));

    // Every helper stuck: strict at once.
    let held = stall_all(&h);
    let before = Instant::now();
    assert!(!fs_calls.marker(dev, &app));
    assert_eq!(fs_calls.folder_count(dev, &top, &later, soon()), past);
    assert_eq!(fs_calls.stat_id(dev, &dir.join("a").to_string_lossy()), None);
    assert_eq!(fs_calls.stat_bound(dev, &dir.join("a").to_string_lossy()), None);
    assert_eq!(fs_calls.reach(dev, &dir.join("app").to_string_lossy()), None, "not read: refused");
    assert_eq!(fs_calls.real_script(&dir.join("a").to_string_lossy()), None);
    assert!(fs_calls.scan(dev, &top, soon(), folder_job(dir.clone())).1);
    assert_eq!(fs_calls.program_start(&packed.0, packed.1), None, "not read: not told");
    assert!(before.elapsed() < Duration::from_millis(100), "{:?}", before.elapsed());
    assert_eq!(h.turned_away.load(Ordering::Relaxed), 8);
    drop(held);

    // Not local, by the file's device or under a mount point of a volume
    // that is not local: strict, and no helper is asked.
    let (none, _) = Helper::spawn(0, "es-test");
    let share = volumes::Mount { point: top.clone(), dev: 0x2d00_0005, local: false };
    let root = volumes::Mount { point: "/".into(), dev: dev ^ 1, local: true };
    let remote = Mutex::new(volumes::Volumes::from_mounts(Some(vec![root, share])));
    let fs_calls = FsCalls { helper: &none, volumes: &remote };
    for d in [dev, 0x2d00_0005] {
        assert!(!fs_calls.marker(d, &app));
        assert_eq!(fs_calls.folder_count(d, &top, &later, soon()), past);
        assert_eq!(fs_calls.stat_id(d, &top), None);
        assert_eq!(fs_calls.stat_bound(d, &top), None);
        assert_eq!(fs_calls.reach(d, &top), Some(Reach::Other), "a link elsewhere is not read");
        assert!(fs_calls.scan(d, &top, soon(), folder_job(dir.clone())).1);
        assert_eq!(fs_calls.program_start(&packed.0, crate::disguise::Version { dev: d, ..packed.1 }), None);
    }
    assert_eq!(fs_calls.real_script(&dir.join("a").to_string_lossy()), None);
    assert_eq!(none.turned_away.load(Ordering::Relaxed), 0, "no call was even tried");
    let _ = fs::remove_dir_all(&dir);
}

/// A message's calls together wait no longer than its share of the
/// helpers' time, `helper::MESSAGE_WAIT` from when the worker took it,
/// and each no longer than `helper::CALL_WAIT`.
#[test]
fn a_messages_calls_never_wait_past_its_share() {
    let now = Instant::now();
    assert!(call_until() <= Instant::now() + helper::CALL_WAIT);
    FS_UNTIL.with(|u| u.set(Some(now + Duration::from_millis(30))));
    assert!(call_until() <= now + Duration::from_millis(30));
    assert_eq!(within_message(now + Duration::from_secs(9)), now + Duration::from_millis(30));
    assert_eq!(within_message(now), now);
    FS_UNTIL.with(|u| u.set(None));
    const { assert!(helper::CALL_WAIT.as_millis() * 3 <= helper::MESSAGE_WAIT.as_millis()) };
    const { assert!(helper::MESSAGE_WAIT.as_millis() * 2 <= watchdog::OVERDUE.as_millis()) };
}

/// Notes for a test place that runs code later, one per place.
fn note_one(place: &Place, found: &mut Found, _: &mut Scan) {
    if place.path.ends_with("stall") {
        thread::sleep(Duration::from_secs(3));
    }
    found.note_planted(1, 1, &place.path.to_string_lossy());
}

fn test_place(path: &str) -> Place {
    Place { path: PathBuf::from(path), owner: None, what: PlaceKind::Planted }
}

/// The start-up scan has a total time budget. One place a stalled
/// volume holds stops it there: what it found before is kept, and the
/// places it did not reach are counted in the start-up line. A listing
/// of places that stalls leaves every file known by path alone.
#[test]
fn the_start_up_scan_stops_at_its_budget_and_counts_the_places_not_reached() {
    let three = || vec![test_place("/x/one"), test_place("/x/stall"), test_place("/x/three")];
    let before = Instant::now();
    let started = start_scan(Duration::from_millis(200), Vec::new(), three, note_one);
    assert!(before.elapsed() < Duration::from_secs(2), "{:?}", before.elapsed());
    assert_eq!((started.places, started.found.len()), (Some(3), 1));
    let mut ix = policy::Index::default();
    let line = started.apply(&mut ix, &mut Targets::default());
    assert!(line.contains("WARNING, 2 of 3 places were not scanned within the 200ms budget"), "{line}");
    assert_eq!(ix.planted_at(1, 1), Some("/x/one"));

    let unlisted = || {
        thread::sleep(Duration::from_secs(3));
        Vec::new()
    };
    let line = start_scan(Duration::from_millis(100), Vec::new(), unlisted, note_one).apply(&mut policy::Index::default(), &mut Targets::default());
    assert!(line.contains("the places to scan were not listed within the 100ms budget"), "{line}");

    let whole = || vec![test_place("/x/one"), test_place("/x/two")];
    let started = start_scan(Duration::from_secs(5), Vec::new(), whole, note_one);
    assert_eq!((started.places, started.found.len()), (Some(2), 2));
    let line = started.apply(&mut policy::Index::default(), &mut Targets::default());
    assert!(!line.contains("WARNING") && !line.contains("stopped"), "{line}");

    // A place on a volume that is not local is not looked at.
    let dir = test_folder("elsewhere");
    let mut found = Found::default();
    let mut scan = Scan { elsewhere: vec![dir.to_string_lossy().into_owned()], ..Scan::new(100, None) };
    scan_place(&Place { path: dir.join("x"), owner: None, what: PlaceKind::Folder }, &mut found, &mut scan);
    assert!(scan.cut_short && found.files.is_empty() && scan.entries == 100);
    let _ = fs::remove_dir_all(&dir);
}

/// The start-up scan records the path each dotfile link leads to,
/// as its real path, with what the link protects; a move that puts a
/// file there or takes it away, a create or a copy at it, or its
/// removal, from a session, is judged as a write to that profile or
/// credential, whatever the move is, and refused on the late path
/// whoever asks. An exchange is judged by inode too, as it swaps data.
#[test]
fn the_file_a_dotfile_link_leads_to_is_judged_as_the_profile_or_credential_when_replaced() {
    use EventKind::{AuthClone, AuthExchangedata, AuthLink, AuthRename};
    let dir = test_folder("targets");
    for d in ["dotfiles", "home/.aws"] {
        fs::create_dir_all(dir.join(d)).unwrap();
    }
    for f in ["dotfiles/zshrc", "dotfiles/credentials"] {
        fs::write(dir.join(f), "x").unwrap();
    }
    std::os::unix::fs::symlink(dir.join("dotfiles/zshrc"), dir.join("home/.zshrc")).unwrap();
    std::os::unix::fs::symlink("../../dotfiles/credentials", dir.join("home/.aws/credentials")).unwrap();
    let owner = fs::metadata(&dir).unwrap().uid();
    let mut found = Found::default();
    let mut scan = Scan { links_of: Some(owner), ..Scan::new(100, None) };
    note_planted_file(&mut found, &dir.join("home/.zshrc"), "/Users/e2/.zshrc", &mut scan);
    note_file(&mut found, &dir.join("home/.aws/credentials"), "/Users/e2/.aws/credentials", policy::AWS, &mut scan);
    let (zshrc, creds) = (dir.join("dotfiles/zshrc").to_string_lossy().into_owned(), dir.join("dotfiles/credentials").to_string_lossy().into_owned());
    let profile = Reached::Planted("/Users/e2/.zshrc".into());
    let credential = Reached::Credential(policy::AWS, "/Users/e2/.aws/credentials".into());
    assert_eq!(found.targets, [(zshrc.clone(), profile.clone()), (creds.clone(), credential.clone())]);
    let mut targets = Targets::default();
    found.apply(&mut policy::Index::default(), &mut targets);
    assert_eq!(targets.at(&zshrc.to_uppercase()), Some(&profile), "case is folded");
    assert_eq!(targets.at(&format!("{zshrc}.new")), None);

    // Which moves reach a target, and which do not.
    let none = |_: (u64, u64)| None;
    let planted = |id: (u64, u64)| (id == (1, 5)).then(|| "/Users/e2/.zshrc".to_owned());
    let reach = |event, from: &str, to: &str, to_id| targets_reached(&targets, &planted, event, (from, (1, 9)), (to, to_id));
    let just = std::slice::from_ref(&profile);
    for event in [AuthRename, AuthLink, AuthClone, AuthExchangedata] {
        assert_eq!(reach(event, "/private/tmp/x", &zshrc, None), just, "{event:?} onto");
    }
    assert_eq!(reach(AuthRename, &zshrc, "/private/tmp/x", None), just, "renamed away");
    assert!(reach(AuthLink, &zshrc, "/private/tmp/x", None).is_empty(), "a link from it leaves it in place");
    assert!(reach(AuthRename, "/private/tmp/x", "/private/tmp/y", None).is_empty());
    assert_eq!(reach(AuthExchangedata, "/private/tmp/x", "/private/tmp/y", Some((1, 5))), just, "by inode");
    assert!(targets_reached(&targets, &none, AuthRename, ("/private/tmp/x", (1, 5)), ("/private/tmp/y", None)).is_empty());

    // As a write to what the link protects.
    let l = layers();
    let script = session(model::AgentKind::InstallScript, "1.1");
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let allow = policy::Decision::ALLOW;
    for t in [&script, &agent] {
        assert_eq!(verdict(target_layer(&l, allow, &profile, Some(t), &NONE)), (Verdict::Deny, Some("R-013")), "{}", t.session);
        assert_eq!(verdict(target_layer(&l, allow, &credential, Some(t), &NONE)), (Verdict::Deny, Some("R-001")), "{}", t.session);
    }
    assert_eq!(target_layer(&l, allow, &profile, None, &NONE), (allow, true), "the developer's own");
    assert_eq!(target_layer(&l, allow, &credential, None, &NONE), (allow, true));
    // An agent's own login, at a link's target, is still the agent's.
    let codex = policy::Code { signing_id: Some("codex"), team_id: Some("2DC432GLL2"), cs_flags: policy::CS_VALID, ..NONE };
    let login = Reached::Credential(policy::CODEX_LOGIN, "/Users/e2/.codex/auth.json".into());
    assert_eq!(target_layer(&l, allow, &login, Some(&session(model::AgentKind::Codex, "3.3")), &codex), (allow, true));
    // A create, copy or unlink at it is judged by its path alone.
    assert!(targets.at(&creds).is_some());
    // A move onto a profile's target is recorded with the link's place,
    // so its block names the target; an inode's own place comes first.
    assert_eq!(destination_known_as(&targets, &zshrc, None).as_deref(), Some("/Users/e2/.zshrc"));
    assert_eq!(destination_known_as(&targets, &creds, None), None, "a credential's target is the index's to name");
    assert_eq!(destination_known_as(&targets, "/private/tmp/y", None), None);
    let by_inode = Some("/Users/e2/.aws/config".to_owned());
    assert_eq!(destination_known_as(&targets, &zshrc, by_inode.clone()), by_inode);
    let _ = fs::remove_dir_all(&dir);
}

/// A mount from a session over a protected or startup place, at it
/// or above it, is refused under that thing's rule; from a script's
/// session any mount is; an agent's mount elsewhere and every mount
/// outside a session are allowed. The late path refuses the covering
/// ones whoever asks.
#[test]
fn a_mount_over_a_protected_or_startup_place_from_a_session_is_refused() {
    let script = session(model::AgentKind::BuildScript, "1.1");
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let d = |point: &str, t: Option<&AgentTag>| {
        let d = policy::mount::decide_at(point, None, &|_| false, t);
        (d.would, d.rule)
    };
    for (point, rule) in [
        ("/Users/e2/.config/git", "R-004"),
        ("/Users/e2/.config/fish", "R-013"),
        ("/Users/e2/Library/LaunchAgents", "R-013"),
        ("/Users/e2/work/other/.git/hooks", "R-013"),
        ("/Users/e2/.ssh", "R-002"),
        ("/Users/e2/.aws", "R-001"),
        ("/Users/e2/.kube", "R-015"),
        ("/Users/e2/.config", "R-006"),
        ("/Users/e2", "R-006"),
    ] {
        assert_eq!(d(point, Some(&agent)), (Verdict::Deny, Some(rule)), "agent: {point}");
        assert_eq!(d(point, Some(&script)), (Verdict::Deny, Some(rule)), "script: {point}");
        assert_eq!(d(point, None), (Verdict::Allow, None), "developer: {point}");
        assert!(policy::mount::covers(point).is_some(), "late: {point}");
    }
    for point in ["/Users/e2/mnt", "/private/tmp/disk", "/Volumes/Backup"] {
        assert_eq!(d(point, Some(&script)), (Verdict::Deny, Some("R-013")), "script: {point}");
        assert_eq!(d(point, Some(&agent)), (Verdict::Allow, None), "agent: {point}");
        assert_eq!(d(point, None), (Verdict::Allow, None), "developer: {point}");
        assert!(policy::mount::covers(point).is_none(), "{point}");
    }
}

/// The source, type and flags of the statfs AUTH_MOUNT carries reach the
/// decision: from a session, an APFS snapshot named by its source, or
/// flagged as one, is refused under R-006 at a point that covers nothing
/// protected, while the same point with a plain disk is let through;
/// outside every session each is let through.
#[test]
fn a_mounts_source_reaches_its_decision() {
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let snapshot = libc::MNT_SNAPSHOT as u32;
    for (s, refused) in [
        (statfs("com.apple.TimeMachine.2026-12-16-120000.local@/dev/disk3s5", "apfs", 0), true),
        (statfs("/dev/disk3s5s2", "apfs", 0), true),
        (statfs("/dev/disk5s1", "apfs", snapshot), true),
        (statfs("/dev/disk5s1", "apfs", 0), false),
        (statfs("//e2@host/share", "smbfs", 0), false),
    ] {
        let (point, source, d) = mount_decision(&s, &|_| false, Some(&agent));
        assert_eq!(point, "/private/tmp/snap");
        let want = if refused { (Verdict::Deny, Some("R-006")) } else { (Verdict::Allow, None) };
        assert_eq!((d.would, d.rule), want, "{source:?}");
        assert_eq!(mount_decision(&s, &|_| false, None).2, policy::Decision::ALLOW, "the developer's own: {source:?}");
    }
}

/// A statfs mounted at `/private/tmp/snap` from `from`, of `fstype`,
/// with `flags`.
fn statfs(from: &str, fstype: &str, flags: u32) -> libc::statfs {
    // SAFETY: all zeroes is a valid statfs.
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    for (field, text) in [(&mut s.f_mntonname[..], "/private/tmp/snap"), (&mut s.f_mntfromname[..], from), (&mut s.f_fstypename[..], fstype)] {
        for (i, b) in text.bytes().enumerate() {
            field[i] = b as libc::c_char;
        }
    }
    s.f_flags = flags;
    s
}

/// A mount's record names its point and keeps, in its arguments, the
/// type and flags its statfs carries, and the source for an APFS
/// volume alone.
#[test]
fn a_mount_record_keeps_its_type_flags_and_apfs_source() {
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let snap = "com.apple.TimeMachine.2026-12-16-120000.local@/dev/disk3s5";
    for (s, args) in [
        (statfs(snap, "apfs", libc::MNT_RDONLY as u32), vec!["apfs", "0x1", snap]),
        (statfs("/dev/disk5s1", "apfs", libc::MNT_SNAPSHOT as u32), vec!["apfs", "0x40000000", "/dev/disk5s1"]),
        (statfs("//e2@host/share", "smbfs", 0), vec!["smbfs", "0x0"]),
    ] {
        let (point, source, d) = mount_decision(&s, &|_| false, Some(&agent));
        let seen = SeenOpen {
            msg_version: 7,
            actor: record::process_info(model::ProcessToken::for_test(9, 1), "/sbin/mount_apfs".into(), None, None),
            path: point,
            alias_of: None,
            parent_token: None,
            responsible_token: None,
        };
        let outcome = Outcome { agent: Some(agent.clone()), would: d.would, sent: d.would.answer(Mode::Enforce), rule: d.rule, guard: None, latency_us: 1 };
        let stamp = Stamp { run: "run", mode: Mode::Enforce, seq: 0, ts: String::new(), mach_time: None };
        let rec = mount_record(stamp, EventKind::AuthMount, seen, outcome, &source);
        assert_eq!(rec.args, args, "{source:?}");
        assert!(matches!(&rec.target, model::Target::File { path, .. } if path == "/private/tmp/snap"), "{:?}", rec.target);
        assert_eq!(rec.event, EventKind::AuthMount);
    }
}

/// The start line counts the mounted copies, and says when the table
/// could not be read.
#[test]
fn the_volumes_line_counts_the_mounted_copies() {
    let at = |point: &str, dev: u64, from: &str| {
        (volumes::Mount { point: point.into(), dev, local: true }, volumes::Source { from: from.into(), fstype: "apfs".into(), flags: 0 })
    };
    let table = [at("/", 1, "/dev/disk3s1s1"), at("/System/Volumes/Data", 5, "/dev/disk3s5"), at("/Volumes/Backup", 9, "/dev/disk7s1")];
    let line = volumes_line(&volumes::Volumes::from_mounts(Some(volumes::mounts(&table))), &copies::Copies::from_table(Some(&table)));
    assert!(line.ends_with("Mounted copies of files: 1."), "{line}");
    let unread = volumes_line(&volumes::Volumes::from_mounts(None), &copies::Copies::from_table(None));
    assert!(unread.contains("WARNING") && unread.ends_with("as they are mounted and once the table can be read."), "{unread}");
}

/// The text of the function `head` begins in `src`.
fn body_of(src: &'static str, head: &str) -> &'static str {
    let start = src.find(head).unwrap_or_else(|| panic!("no {head}"));
    let end = src[start..].find("\n}\n").map_or(src.len(), |e| start + e);
    &src[start..end]
}

/// The network service's requirement is the filter's identifier alone,
/// or the identifier and the installed build's code directory hash where
/// the configuration gives one, each hash giving its own string.
#[test]
fn the_network_service_admits_the_filter_by_its_identifier_and_by_its_hash_where_one_is_given() {
    assert_eq!(network_requirement(None), "identifier \"local.guard.filter\"");
    let a = policy::parse_cdhash("2E3EB377881DCA0F24C407ABCC4B933EC3D66ECF").unwrap();
    let b = policy::parse_cdhash("9a3eb377881dca0f24c407abcc4b933ec3d66ec0").unwrap();
    assert_eq!(network_requirement(Some(&a)), "identifier \"local.guard.filter\" and cdhash H\"2e3eb377881dca0f24c407abcc4b933ec3d66ecf\"");
    assert_eq!(network_requirement(Some(&b)), "identifier \"local.guard.filter\" and cdhash H\"9a3eb377881dca0f24c407abcc4b933ec3d66ec0\"");
    assert_ne!(network_requirement(Some(&a)), network_requirement(Some(&b)));
    let pinned = network_requirement(Some(&a));
    assert!(pinned.starts_with(&network_requirement(None)) && !pinned.contains(" or "), "the hash narrows the identifier, never widens it");
}

/// The configured pin reaches the service: `run` hands it on, and the
/// service builds its requirement from it with no string of its own. The
/// code that does needs Endpoint Security, so this reads it.
#[test]
fn the_configured_pin_reaches_the_network_service() {
    let es = include_str!("../es.rs");
    let run = body_of(es, "pub fn run(");
    assert_eq!(run.matches("config.network_filter_cdhash").count(), 1, "read once, where the network duty is made");
    assert_eq!(run.matches("switches, filter_cdhash, ran: Arc::default() }").count(), 1, "and given to the service's shared state");
    let service = body_of(es, "fn start_network_service(");
    assert!(service.contains("let filter_cdhash = shared.filter_cdhash;") && service.contains("let requirement = network_requirement(filter_cdhash.as_ref());"));
    assert!(!service.contains("format!(\"identifier"), "the requirement is network_requirement's alone");
}

/// The network service as the filter reaches it: a listener on the
/// service's own handler, over `ctx`, with `workers` and room for `queue`
/// more; and one ask's verdict by a client of its own.
fn late_service(ctx: Arc<NetCtx>, workers: usize, queue: usize) -> Arc<xpc::Listener> {
    let limits = xpc::Limits { request: control::network::MAX_REQUEST, peers: socket::MAX_CLIENTS };
    Arc::new(xpc::Listener::anonymous_late(limits, None, network_late_handler(ctx, workers, queue), Arc::new(|_| {})).unwrap())
}

fn asked(l: &xpc::Listener, line: &str, within: Duration) -> Result<control::network::Verdict, xpc::Error> {
    let c = xpc::Client::to_listener(l, None).unwrap();
    c.call(line, within, control::network::MAX_REPLY).map(|r| control::network::Reply::parse(&r).expect("a reply").verdict)
}

/// A context for a tracker whose worker is lagging: no token found
/// nowhere is placed until `catch_up` has passed.
fn lagging_ctx(tracker: Mutex<Tracker>, catch_up: Duration) -> Arc<NetCtx> {
    let (tx, _rx) = std::sync::mpsc::sync_channel(crate::net_tell::QUEUE);
    Arc::new(NetCtx { tracker: Arc::new(tracker), applied: Arc::new(Applied::default()), losses: Arc::new(Losses::new()), shared: net_shared(tx, 5), seed_until: Instant::now(), catch_up })
}

/// With the main client's worker lagging, four asks of tokens found
/// nowhere each wait out the catch-up and are answered in the longest
/// wait, not the sum of the four, each a drop; and the ask of a process
/// outside every session, the developer's own, is answered allow at once
/// while they wait, not behind them.
#[test]
fn asks_waiting_for_the_worker_are_answered_together_and_the_developers_is_not_kept_behind_them() {
    let (tracker, _claude, _npm) = seeded_tracker();
    let launchd = with_launchd(&tracker);
    let catch_up = Duration::from_millis(600);
    let l = late_service(lagging_ctx(tracker, catch_up), crate::ask_pool::WORKERS, crate::ask_pool::QUEUE);
    let started = Instant::now();
    let waiting: Vec<_> = (0..4u32)
        .map(|i| {
            let l = Arc::clone(&l);
            thread::spawn(move || asked(&l, &script_ask(model::ProcessToken::for_test(900_100 + i, 1)), Duration::from_secs(10)))
        })
        .collect();
    thread::sleep(Duration::from_millis(100));
    let own = Instant::now();
    assert_eq!(asked(&l, &script_ask(launchd), Duration::from_secs(10)), Ok(control::network::Verdict::Allow), "outside every session: allowed");
    assert!(own.elapsed() < Duration::from_millis(400), "and not behind the others' waits: {:?}", own.elapsed());
    for w in waiting {
        assert_eq!(w.join().unwrap(), Ok(control::network::Verdict::Drop), "an unplaced token after the wait is dropped, never allowed");
    }
    let all = started.elapsed();
    assert!(all >= catch_up, "each waited out the catch-up: {all:?}");
    assert!(all < catch_up * 3, "four waits of {catch_up:?} took {all:?}, not their sum");
}

/// Past the workers and the queue an ask is left unanswered, not
/// answered for the filter: no allow and no drop is invented, and the
/// ones that fit are still answered.
#[test]
fn an_ask_that_fits_neither_a_worker_nor_the_queue_is_left_unanswered() {
    let (tracker, _claude, _npm) = seeded_tracker();
    let l = late_service(lagging_ctx(tracker, Duration::from_millis(500)), 1, 1);
    let ask = |pid: u32, within: Duration| {
        let l = Arc::clone(&l);
        thread::spawn(move || asked(&l, &script_ask(model::ProcessToken::for_test(pid, 1)), within))
    };
    let first = ask(900_200, Duration::from_secs(10));
    thread::sleep(Duration::from_millis(100));
    let second = ask(900_201, Duration::from_secs(10));
    thread::sleep(Duration::from_millis(100));
    let third = asked(&l, &script_ask(model::ProcessToken::for_test(900_202, 1)), Duration::from_millis(400));
    assert!(third.is_err(), "no room: no answer, neither allow nor drop: {third:?}");
    assert_eq!(first.join().unwrap(), Ok(control::network::Verdict::Drop));
    assert_eq!(second.join().unwrap(), Ok(control::network::Verdict::Drop), "the ask that was queued is answered in its turn");
}

/// An ask over the limit is answered a drop at once, on the XPC queue,
/// whatever the pool is doing, measured and not read; and a line of the
/// limit's own size that is no ask is judged on a worker and dropped. Hostile
/// input: neither takes long, and with no worker to take it a line that
/// reads is left unanswered.
#[test]
fn an_unreadable_ask_is_dropped_at_once_and_a_two_kilobyte_line_is_bounded() {
    let (tracker, _claude, _npm) = seeded_tracker();
    let l = late_service(lagging_ctx(tracker, Duration::from_millis(500)), 0, 4);
    let started = Instant::now();
    assert_eq!(asked(&l, &"x".repeat(control::network::MAX_REQUEST + 1), Duration::from_secs(5)), Ok(control::network::Verdict::Drop), "over the limit, with no worker at all");
    assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
    assert!(asked(&l, &script_ask(model::ProcessToken::for_test(900_300, 1)), Duration::from_millis(300)).is_err(), "a readable ask with no worker to take it is left unanswered");
    let (tracker, _claude, _npm) = seeded_tracker();
    let l = late_service(lagging_ctx(tracker, Duration::from_millis(500)), crate::ask_pool::WORKERS, crate::ask_pool::QUEUE);
    let started = Instant::now();
    assert_eq!(asked(&l, &"x".repeat(control::network::MAX_REQUEST), Duration::from_secs(5)), Ok(control::network::Verdict::Drop), "a line of the limit's size that is no ask");
    assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
}

/// The service starts on the late form and the bounded pool, and builds
/// nothing of its own: it reads the code that needs Endpoint Security.
#[test]
fn the_network_service_serves_through_the_late_handler_and_the_bounded_pool() {
    let es = include_str!("../es.rs");
    let service = body_of(es, "fn start_network_service(");
    assert!(service.contains("xpc::Listener::mach_service_late(name, limits, Some(&requirement), handler, on_error)"));
    assert!(service.contains("network_late_handler(ctx, crate::ask_pool::WORKERS, crate::ask_pool::QUEUE)"));
    assert!(!service.contains("xpc::Listener::mach_service("), "the serial form is not used");
    assert!(service.contains("let seed_until = Instant::now() + control::network::HOLD;") && service.contains("catch_up: CATCH_UP"), "the seed and the catch-up are the service's own");
    let handler = body_of(es, "fn network_late_handler(");
    assert!(handler.contains("pool.submit(NetAsk { text: t.to_owned(), reply })") && handler.contains("ask.reply.abandon();"));
    assert!(!handler.contains("reply.send(&network_reply(&ctx, xpc::Request::Text"), "an ask that can be read is judged on a worker alone");
    assert_eq!((crate::ask_pool::WORKERS, crate::ask_pool::QUEUE), (8, 64));
}

/// The control socket's status is given the layer's real switches from
/// the configuration, not a default of its own: the code that builds
/// it needs Endpoint Security, so this reads it.
#[test]
fn the_status_is_given_the_configured_network_switches() {
    let run = body_of(include_str!("../es.rs"), "pub fn run(");
    assert!(run.contains("network: crate::net_tell::switches_reported(&config.network),"));
}

/// R-033's events are decided by its own module, the late path
/// hands them to it with lineage's currency, and start-up and shutdown
/// say what the rule is and let through. Each is in code that needs
/// Endpoint Security, so this reads it.
#[test]
fn the_main_client_hands_the_other_process_events_to_the_rule() {
    let es = include_str!("../es.rs");
    let handle = body_of(es, "fn handle(");
    for arm in [
        "Event::AuthGetTask(_)",
        "Event::AuthGetTaskRead(_)",
        "Event::AuthProcSuspendResume(_)",
        "Event::NotifyTrace(_)",
        "Event::NotifyRemoteThreadCreate(_)",
        "Event::NotifySignal(_)",
        "=> reach::handle(ctx, client, msg, entry)",
    ] {
        assert!(handle.contains(arm), "handle no longer has {arm}");
    }
    let late = body_of(es, "fn late_refused(");
    assert!(late.contains("if reach::decides(msg.event_type()) {\n        return reach::late(ctx, msg, until, current);\n    }"));
    assert!(body_of(es, "fn subscriptions(").contains("events.extend(reach::subscribed(other_process));"));
    assert!(body_of(es, "fn serve(").contains("ctx.reach.start_line()"));
    assert!(body_of(es, "fn shutdown(").contains("reach.summary()"));
    let run = body_of(es, "pub fn run(");
    assert!(run.contains("reach: reach::State::new(config.other_process, Arc::clone(&let_through)),"));
    assert!(run.contains("let_through: Arc::clone(&let_through),") && run.contains("other_process: config.other_process.reported(config.credential_boundary),"));
    // The thread that writes the told bursts runs from before serving
    // until after the workers have stopped, and writes what is left.
    let spawn = run.find("spawn_scoped(s, move || reach::flush_loop(ctx))").expect("the burst thread");
    let served = run.find("let served = serve(ctx").expect("serve");
    let stopped = run.find("ctx.reach.stop();").expect("its stop");
    let workers = run.rfind("stop_threads(ctx, &mut threads);").expect("the workers stopped");
    assert!(spawn < served && served < workers && workers < stopped, "started before serving, stopped after the workers");
    // Written at the end by a thread that did not start, or ended badly,
    // and told one by one while none runs.
    assert!(run.contains("if reach_flusher.map_or(true, |h| h.join().is_err()) {\n            reach::flush_loop(ctx);\n        }"));
    assert!(run.contains("Ok(_) => ctx.reach.start_batching(),"));
}

/// The thread of a handover and the thread of the told bursts each start
/// before serving and each is joined after it, in the one scope where the
/// two meet: losing either start or either join loses a whole part.
#[test]
fn the_handover_thread_and_the_burst_thread_both_start_before_serving_and_end_after_it() {
    let es = include_str!("../es.rs");
    let run = body_of(es, "pub fn run(");
    let burst = run.find("spawn_scoped(s, move || reach::flush_loop(ctx))").expect("the burst thread");
    let handover = run.find("spawn_scoped(s, move || handover_run(&part))").expect("the handover thread");
    let served = run.find("let served = serve(ctx").expect("serve");
    assert!(burst < served && handover < served, "both start before serving");
    assert!(run.contains("let handover = config.slot.map(|slot| {"), "only a daemon in a slot takes part");
    assert!(run.contains("model::stderr_line!(\"guardd: cannot start the handover thread: {e}; this daemon takes no part in a handover\");"));
    let joined = run.find("if let Some(Ok(h)) = handover {\n            let _ = h.join();\n        }").expect("the handover thread is joined");
    assert!(served < joined, "joined after serving");
    assert!(run.contains("if reach_flusher.map_or(true, |h| h.join().is_err()) {"), "the burst thread is joined too");
}

/// The handler publishes each fork and exec it queued, in the table the late
/// judge reads, after the queue took it and with the number it was given,
/// and does nothing else with them: no lock, no allocation, no look at the
/// disk. The late judge reads the table once it holds lineage, with the
/// finished count of the one context. Each is in code that needs Endpoint
/// Security, so this reads it.
#[test]
fn the_handler_publishes_each_queued_fork_and_exec_in_atomics_alone_after_the_queue_took_it() {
    let es = include_str!("../es.rs");
    let take = body_of(es, "fn take(ctx: &Ctx,");
    assert_eq!(take.matches("edge_of(&msg)").count(), 1);
    assert!(take.contains("let edge = if lane == MAIN { edge_of(&msg) } else { None };"), "only the main client's messages");
    assert_eq!(take.matches("ctx.edges.publish(seq, ctx.order.floor(), edge)").count(), 1);
    let (read, moved, offered, published) = (
        take.find("edge_of(&msg)").expect("read"),
        take.find("Job { msg, client, entry, watch, seq, misses: ctx.copies.misses(), place }").expect("moved"),
        take.find(".offer(").expect("offered"),
        take.find("ctx.edges.publish(").expect("published"),
    );
    assert!(read < moved && offered < published, "read before the message moves, published once the queue has it");
    let ok = &take[take.find("Ok(()) => {").expect("the queue took it")..];
    assert!(ok[..ok.find("Err(turned)").expect("the turned away")].contains("ctx.edges.publish("), "only on the arm where the queue took the message");
    assert!(take.contains("Err(turned) => turn_away(ctx, lane, turned),") && !take[take.find("Err(turned)").expect("turned")..].contains("publish"), "a message turned away publishes nothing");
    assert!(!take.contains("lock(") && !take.contains("lock_until("), "the handler takes no lock of its own");
    // What it reads of a message: tokens, and nothing that allocates or waits.
    let edge = body_of(es, "fn edge_of(");
    for want in [
        "Event::NotifyFork(fork) => Some(edges::Edge::Fork { child: key(&fork.child().audit_token()), forker: key(&msg.process().audit_token()) }),",
        "Event::AuthExec(exec) | Event::NotifyExec(exec) => {",
        "image: key(&target.audit_token()), prior: key(&msg.process().audit_token()), parent: target.parent_audit_token().map(|t| key(&t))",
    ] {
        assert!(edge.contains(want), "edge_of no longer has {want}");
    }
    assert!(
        edge.contains("if !matches!(msg.event_type(), es_event_type_t::ES_EVENT_TYPE_NOTIFY_FORK | es_event_type_t::ES_EVENT_TYPE_AUTH_EXEC | es_event_type_t::ES_EVENT_TYPE_NOTIFY_EXEC) {\n        return None;\n    }")
            && edge.find("msg.event_type()") < edge.find("msg.event()"),
        "any other message is passed over before its event is read"
    );
    for never in ["lock(", "Vec", "String", "format!", "to_owned", "to_string", "Box", ".path()", "fs::", "thread::", "sleep"] {
        assert!(!edge.contains(never), "the handler's reading of an edge has {never}");
    }
    // The count is the worker's, read with acquire; the view takes the table and it together.
    assert!(body_of(es, "fn floor(&self)").contains("self.finished.load(Ordering::Acquire)"));
    assert!(body_of(es, "fn edge_view(&self)").contains("edges::View::new(&self.edges, self.order.floor())"));
    // One table, made once with the context.
    let run = body_of(es, "pub fn run(");
    assert_eq!(run.matches("edges: edges::Edges::new(),").count(), 1);
    assert!(!take.contains("Edges::new") && !edge.contains("Edges::new"), "the handler makes no table");
}

/// No line of `guardd`'s own goes through `eprintln!`, which panics where
/// standard error cannot be written, as on a full volume: each goes through
/// `model::stderr_line!`, which lets a failed write go. Every source file of
/// the crate is read, from its folder, so that a file added later is read
/// too, and only each file's code, not its tests'.
#[test]
fn guardd_writes_every_line_to_stderr_where_a_failed_write_does_not_panic() {
    let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut read = 0;
    for entry in std::fs::read_dir(&folder).expect("the crate's source folder") {
        let path = entry.expect("a source file").path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let src = std::fs::read_to_string(&path).expect("a source file's text");
        let code = src.find("\n#[cfg(test)]\nmod tests").map_or(src.as_str(), |end| &src[..end]);
        assert!(!code.contains("eprintln!("), "{} writes a line with eprintln!", path.display());
        read += 1;
    }
    assert!(read >= 32, "only {read} source files were read");
}

/// The main client subscribes to R-033's events for its setting, and the
/// start-up line names the same list. Each call is in code that needs
/// Endpoint Security, so this reads it.
#[test]
fn the_main_client_subscribes_and_names_its_events_for_the_other_process_setting() {
    let serve = body_of(include_str!("../es.rs"), "fn serve(");
    assert!(serve.contains("client.subscribe(&subscriptions(config.exec_events, config.credential_boundary, config.other_process))"));
    assert!(serve.contains("subscribed_names(&subscriptions(config.exec_events, config.credential_boundary, config.other_process))"));
}

/// A copy is registered at its AUTH_MOUNT before the answer, unless
/// refused, and each lost message has the mount table read again. The
/// code that does each needs Endpoint Security, so this reads it.
#[test]
fn a_mount_is_registered_before_its_answer_and_a_loss_has_the_table_read() {
    let es = include_str!("../es.rs");
    let mount = body_of(es, "fn on_mount(");
    let register = mount.find("ctx.copies.register(").expect("registered");
    assert!(register < mount.find("reply_auth(").expect("answered"));
    assert!(mount[..register].contains("if event == EventKind::AuthMount && sent != Answer::Deny {"));
    // Two methods of other types are also `fn take(`, and the first
    // match is read, so the heads name the handler's arguments.
    for (head, noted) in [("fn take(ctx: &Ctx,", "ctx.losses.note(entry);"), ("fn turn_away(ctx: &Ctx,", "ctx.losses.note(Instant::now());")] {
        let b = body_of(es, head);
        assert_eq!(b.matches(noted).count(), 1, "{head} notes the loss once");
        assert_eq!(b.matches("ctx.copies.missed();").count(), 1, "{head} has the table read again once");
        assert_eq!(b.matches("ctx.losses.note(").count(), 1, "{head} notes no other");
    }
}

/// The copies follow each NOTIFY_MOUNT and NOTIFY_UNMOUNT; the open
/// handler notes an inode only for a file whose own path is protected,
/// never for a copy's, and its record keeps the path `open_decision`
/// names. Each needs Endpoint Security, so this reads the code.
#[test]
fn the_copies_follow_the_mounts_and_an_open_notes_only_its_own_path() {
    let es = include_str!("../es.rs");
    let handle = body_of(es, "fn handle(");
    for call in ["ctx.copies.mounted_as(&mount, &volumes::source_of(m.statfs()), m.disposition().map(volumes::disposition));", "ctx.copies.unmounted(&mount);"] {
        assert!(handle.contains(call), "handle no longer calls {call}");
    }
    let open = body_of(es, "fn on_open(");
    assert_eq!(open.matches(".note(").count(), 1);
    assert!(open.contains("match policy::protected(&path) {\n        Some(p) => {\n            if known_by_inode(&path).is_some() {\n                lock(&ctx.index).note(dev, ino, p, &path);"));
    for (head, notes) in [("fn on_move(", 2), ("fn on_clone_done(", 1), ("fn scan_folder(", 1), ("fn note_clones(", 1)] {
        assert_eq!(body_of(es, head).matches("known_by_inode(").count(), notes, "{head}");
    }
    assert!(open.contains("let (guarded, alias_of) = open_decision(") && open.contains("\n        alias_of,\n"));
}

/// Each rename the worker is asked about is shown to the copies, since a
/// renamed mount point, or a folder above one, raises no mount event.
#[test]
fn each_rename_is_shown_to_the_copies() {
    let handle = body_of(include_str!("../es.rs"), "fn handle(");
    let arm = &handle[handle.find("Some(Event::AuthRename(r)) => {").expect("the rename arm")..];
    assert!(arm[..arm.find("on_move(").expect("decided")].contains("ctx.copies.renamed(&record::lossy(r.source().path()), &to);"));
}

/// At start the live volumes' devices are learnt by `stat` once the
/// copies are built, so a mount table that could not be read leaves no
/// open on them judged strictly. It needs Endpoint Security, so this
/// reads the code.
#[test]
fn the_live_volumes_are_learnt_at_start() {
    let run = body_of(include_str!("../es.rs"), "pub fn run(");
    let built = run.find("let copies = copies::Copies::of(").expect("the copies built");
    assert!(run[built..].contains("copies.learn_live(copies::stat_live());"));
}

/// The accounts' homes come from a walk of the user database on a
/// thread of its own, started with the copies and made again every
/// minute, so an account added later is taken in; it needs the
/// directory service, so this reads the code.
#[test]
fn the_accounts_homes_are_walked_off_the_worker_and_again_each_minute() {
    let run = body_of(include_str!("../es.rs"), "pub fn run(");
    let built = run.find("let copies = copies::Copies::of(").expect("the copies built");
    assert!(run[built..].contains("copies::walk_homes(copies.homes_in());"));
    let walk = body_of(include_str!("../copies.rs"), "pub(super) fn walk_homes(");
    for call in ["account_homes()", "hand_in(homes, &mut given, &to)", "thread::sleep(HOMES_EVERY)"] {
        assert!(walk.contains(call), "walk_homes no longer calls {call}");
    }
}

/// A message the worker answers late from the fail-closed path is never
/// handled, so a rename's move of a copy's point goes unseen: the
/// copies are told a message went unapplied, and the table is read
/// again before a stale point maps anything unjudged. It needs Endpoint
/// Security, so this reads the code; the copies' side is
/// `renames_answered_late_leave_the_table_unsettled`.
#[test]
fn a_message_answered_late_unsettles_the_copies() {
    let work = body_of(include_str!("../es.rs"), "fn work_message(");
    let late = &work[work.find("fail_closed(ctx, client, &msg, ctx.order.current(seq)) {").expect("the late branch")..];
    assert!(late[..late.find("return;").expect("its return")].contains("ctx.copies.missed();"));
}

/// Where the fixture's snapshot of the data volume is mounted, and its
/// device.
const SNAP_AT: &str = "/private/tmp/snap";
const SNAP_DEV: u64 = 838_860_810;

/// The data volume, 5; the system volume, 1; a snapshot of the data
/// volume; a backup disk at `/Volumes/Backup`, 9; live homes on volumes
/// of their own, every home on one at `/Users`, 21, and the account
/// `e2`'s on one at `/Users/e2`, 20; and a whole disk's copy at
/// `/Users/Shared`, no account's home, 22.
fn copies_fixture() -> copies::Copies {
    let at = |point: &str, dev: u64, from: &str, flags: u32| {
        (volumes::Mount { point: point.into(), dev, local: true }, volumes::Source { from: from.into(), fstype: "apfs".into(), flags })
    };
    let table = [
        at("/", 1, "/dev/disk3s1s1", 0),
        at("/System/Volumes/Data", 5, "/dev/disk3s5", 0),
        at(SNAP_AT, SNAP_DEV, "com.apple.TimeMachine.2026-12-17-000102.local@/dev/disk3s5", 0x4490_9001),
        at("/Volumes/Backup", 9, "/dev/disk7s1", 0),
        at("/Users", 21, "/dev/disk8s1", 0),
        at("/Users/e2", 20, "/dev/disk8s2", 0),
        at("/Users/Shared", 22, "/dev/disk8s3", 0),
    ];
    copies::Copies::of(Some(&table), policy::copies::Homes::of(["/Users/e2", "/Users/u", "/var/root"]))
}

/// A volume is live only at an account's home: a whole disk's copy
/// mounted at `/Users/Shared`, no account's home, is a copy, so a
/// session's read of a backup's credentials in it is refused.
#[test]
fn a_volume_at_a_folder_of_homes_that_is_no_accounts_is_a_copy() {
    let copies = copies_fixture();
    let tag = session(model::AgentKind::ClaudeCode, "1.1");
    let path = "/Users/Shared/Backups.backupdb/old-mac/2026-12-17-081137/Macintosh HD - Data/Users/e2/.aws/credentials";
    let (would, rule, _) = decide_through(&copies, 22, path, Some(&tag));
    assert_eq!((would, rule), (Verdict::Deny, Some("R-001")));
}

/// An open for reading of `path` on `dev`, decided as `on_open` decides
/// it with a fresh index: its verdict and rule, and the path its record
/// names it as besides its own.
fn decide_through(copies: &copies::Copies, dev: u64, path: &str, agent: Option<&AgentTag>) -> (Verdict, Option<&'static str>, Option<String>) {
    decide_seen(dev, path, &seen_as(copies, dev, path), agent, &Cell::new(0))
}

/// As [`decide_through`], with the live paths given.
fn decide_live(dev: u64, path: &str, live: &[String], agent: Option<&AgentTag>) -> (Verdict, Option<&'static str>, Option<String>) {
    decide_seen(dev, path, &copies::Seen { live: live.to_vec(), untold: false }, agent, &Cell::new(0))
}

/// As [`decide_through`], with what is seen given, counting the paths
/// whose protection is decided in `judged`.
fn decide_seen(dev: u64, path: &str, seen: &copies::Seen, agent: Option<&AgentTag>, judged: &Cell<usize>) -> (Verdict, Option<&'static str>, Option<String>) {
    let decide = |p| {
        judged.set(judged.get() + 1);
        grant::decide_open_guarded(p, Some(FileKey { device: dev, inode: 2 }), agent, &NONE, &[], &grant::Guards::NONE, SystemTime::now(), false)
    };
    let (g, alias) = open_decision(path, (policy::protected(path), None), seen, (FREAD, true), agent, &decide, &|| false);
    (g.decision.would, g.decision.rule, alias)
}

/// A script reads a project's list of its settings by its one name, and
/// not where the file has another or, in a copy, lies at a `.env`.
#[test]
fn a_script_reads_a_projects_list_of_settings_by_its_one_name() {
    let script = AgentTag { kind: model::AgentKind::InstallScript, session: "7.1".into(), root_token: model::ProcessToken::for_test(7, 1), outer: None };
    let decide = |p| grant::decide_open_guarded(p, Some(FileKey { device: 1, inode: 2 }), Some(&script), &NONE, &[], &grant::Guards::NONE, SystemTime::now(), false);
    let open = |live: &[&str], alone| {
        let seen = copies::Seen { live: live.iter().map(|p| (*p).to_owned()).collect(), untold: false };
        let path = "/Users/e2/work/app/.env.example";
        open_decision(path, (policy::protected(path), None), &seen, (FREAD, alone), Some(&script), &decide, &|| false).0.decision.would
    };
    assert_eq!((open(&[], false), open(&["/Users/e2/work/app/.env"], true)), (Verdict::Deny, Verdict::Deny));
    assert_eq!(open(&[], true), Verdict::Allow);
}

/// A session's read of a file whose path, in a copy whose place is not
/// known, holds more anchors than are judged, 165 `Users` folders, is
/// refused under R-006 with its real path alone judged; outside every
/// session at most the deepest few are judged, and it is let through.
#[test]
fn an_untold_read_is_refused_to_a_session_at_a_bounded_cost() {
    let deep = format!("/Users/e2/d/m{}/.aws/credentials", "/Users".repeat(165));
    let (live, untold) = policy::copies::strict(&deep);
    let seen = copies::Seen { live, untold };
    let judged = Cell::new(0);
    let tag = session(model::AgentKind::ClaudeCode, "1.1");
    assert_eq!(decide_seen(SNAP_DEV, &deep, &seen, Some(&tag), &judged), (Verdict::Deny, Some("R-006"), None));
    assert_eq!(judged.get(), 1);
    judged.set(0);
    assert_eq!(decide_seen(SNAP_DEV, &deep, &seen, None, &judged).0, Verdict::Allow);
    assert!(judged.get() <= 1 + policy::copies::MOST_ANCHORS, "{}", judged.get());
}

/// The same nested move, with a credential whose live path holds more than
/// four anchors, so the deepest four miss its start. Within the 10 ms
/// window an open reads the table at once, at most every millisecond; that
/// read moves the point, so the open is still refused as untold, as one
/// within a millisecond of the last read is, and the next is judged by the
/// settled point.
#[test]
fn a_deep_credential_moved_below_its_old_point_is_refused_to_a_session() {
    let at = |point: &str| {
        let mount = |point: &str, dev: u64, from: &str, flags: u32| {
            (volumes::Mount { point: point.into(), dev, local: true }, volumes::Source { from: from.into(), fstype: "apfs".into(), flags })
        };
        vec![
            mount("/", 1, "/dev/disk3s1s1", 0),
            mount("/System/Volumes/Data", 5, "/dev/disk3s5", 0),
            mount(point, SNAP_DEV, "com.apple.TimeMachine.2026-12-17-000102.local@/dev/disk3s5", 0x4490_9001),
        ]
    };
    let tag = session(model::AgentKind::ClaudeCode, "1.1");
    let file = "/Users/e2/d2/m/x/m/Users/e2/.ssh/Library/private/Users/Library/id_work";
    let deny = |seen: &copies::Seen| {
        let (would, rule, _) = decide_seen(SNAP_DEV, file, seen, Some(&tag), &Cell::new(0));
        (would, rule)
    };
    for (after, reads, want) in [(Duration::from_micros(500), 0, "R-006"), (Duration::from_millis(5), 1, "R-006")] {
        let c = copies::Copies::from_table(Some(&at("/Users/e2/d/m")));
        let t0 = Instant::now();
        c.renamed("/Users/e2/d", "/Users/e2/d2");
        c.live_at(SNAP_DEV, "/Users/e2/d2/m/a", t0, || Some(at("/Users/e2/d2/m")));
        c.renamed("/Users/e2/d2", "/Users/e2/tmpd");
        c.renamed("/Users/e2/tmpd", "/Users/e2/d2/m/x");
        let read = Cell::new(0);
        let seen = c.seen_at(SNAP_DEV, file, t0 + after, || {
            read.set(read.get() + 1);
            Some(at("/Users/e2/d2/m/x/m"))
        });
        assert_eq!((read.get(), deny(&seen)), (reads, (Verdict::Deny, Some(want))), "{after:?}: {seen:?}");
        if reads == 1 {
            let next = c.seen_at(SNAP_DEV, file, t0 + after, || panic!("read again"));
            assert_eq!(deny(&next), (Verdict::Deny, Some("R-002")), "{next:?}");
        }
    }
}

/// A race: an open's path resolved below a copy's point, and renames
/// answered before it, so the read at the open shows the point moved below
/// that path. That open is judged strictly, not by the new point alone, and
/// each file is still refused.
#[test]
fn an_open_whose_read_moves_a_copys_point_is_judged_strictly() {
    let at = |point: &str| {
        let mount = |point: &str, dev: u64, from: &str, flags: u32| {
            (volumes::Mount { point: point.into(), dev, local: true }, volumes::Source { from: from.into(), fstype: "apfs".into(), flags })
        };
        vec![
            mount("/", 1, "/dev/disk3s1s1", 0),
            mount("/System/Volumes/Data", 5, "/dev/disk3s5", 0),
            mount(point, SNAP_DEV, "com.apple.TimeMachine.2026-12-17-000102.local@/dev/disk3s5", 0x4490_9001),
        ]
    };
    let tag = session(model::AgentKind::ClaudeCode, "1.1");
    for (rest, rule) in [
        ("Users/e2/.aws/credentials", "R-001"),
        ("Users/e2/.ssh/id_ed25519", "R-002"),
        ("Users/e2/.ssh/Library/private/Users/Library/id_work", "R-006"),
    ] {
        let c = copies::Copies::from_table(Some(&at("/Users/e2/d/m")));
        c.renamed("/Users/e2/d", "/Users/e2/d2");
        let file = format!("/Users/e2/d/m/{rest}");
        let seen = c.seen_at(SNAP_DEV, &file, Instant::now(), || Some(at("/Users/e2/d/m/Users")));
        let (would, got, _) = decide_seen(SNAP_DEV, &file, &seen, Some(&tag), &Cell::new(0));
        assert_eq!((would, got), (Verdict::Deny, Some(rule)), "{file}: {seen:?}");
    }
}

/// A chain of renames, at the decision: a copied credential moved below its
/// copy's stale point is refused to a session while the table is unsettled,
/// and once a read settles it.
#[test]
fn a_copy_moved_below_its_old_point_is_refused_to_a_session() {
    let at = |point: &str| {
        let mount = |point: &str, dev: u64, from: &str, flags: u32| {
            (volumes::Mount { point: point.into(), dev, local: true }, volumes::Source { from: from.into(), fstype: "apfs".into(), flags })
        };
        vec![
            mount("/", 1, "/dev/disk3s1s1", 0),
            mount("/System/Volumes/Data", 5, "/dev/disk3s5", 0),
            mount(point, SNAP_DEV, "com.apple.TimeMachine.2026-12-17-000102.local@/dev/disk3s5", 0x4490_9001),
        ]
    };
    let c = copies::Copies::from_table(Some(&at("/Users/e2/d/m")));
    let t0 = Instant::now();
    c.renamed("/Users/e2/d", "/Users/e2/d2");
    c.live_at(SNAP_DEV, "/Users/e2/d2/m/x", t0, || Some(at("/Users/e2/d2/m")));
    c.renamed("/Users/e2/d2", "/Users/e2/tmpd");
    c.renamed("/Users/e2/tmpd", "/Users/e2/d2/m/x");
    let file = "/Users/e2/d2/m/x/m/Users/e2/.aws/credentials";
    let tag = session(model::AgentKind::ClaudeCode, "1.1");
    let unsettled = c.live_at(SNAP_DEV, file, t0 + Duration::from_millis(5), || panic!("read too soon"));
    let (would, rule, _) = decide_live(SNAP_DEV, file, &unsettled, Some(&tag));
    assert_eq!((would, rule), (Verdict::Deny, Some("R-001")));
    let settled = c.live_at(SNAP_DEV, file, t0 + Duration::from_millis(10), || Some(at("/Users/e2/d2/m/x/m")));
    assert_eq!(decide_live(SNAP_DEV, file, &settled, Some(&tag)), (Verdict::Deny, Some("R-001"), Some("/System/Volumes/Data/Users/e2/.aws/credentials".into())));
}

/// A session's read through a mounted copy is judged as the live file's
/// read: the copied AWS credentials under R-001, a script's copied `.env`
/// under R-022, and Guard's broker store and key and its register under
/// R-008, which self-protection never sees through a copy; the record
/// names the live file. Outside a session each is judged as the live file
/// is, and let through; a file no rule names, and the same paths on the
/// data volume, which no copy holds, are let through; the live store is
/// self-protection's to judge.
#[test]
fn a_read_through_a_copy_is_judged_as_the_live_files() {
    let copies = copies_fixture();
    let judge = |dev: u64, path: &str, agent: Option<&AgentTag>| {
        let (would, rule, _) = decide_through(&copies, dev, path, agent);
        (would, rule)
    };
    let tag = session(model::AgentKind::ClaudeCode, "1.1");
    let deny = |rule| (Verdict::Deny, Some(rule));
    let allow = (Verdict::Allow, None);
    for (path, want) in [
        ("/Users/u/.aws/credentials", deny("R-001")),
        ("/Library/Application Support/Guard/broker-store.json", deny("R-008")),
        ("/private/var/db/guard/broker-key", deny("R-008")),
        ("/Library/Application Support/Guard/canaries.json", deny("R-008")),
        ("/Users/u/work/readme.md", allow),
    ] {
        let copied = format!("{SNAP_AT}{path}");
        assert_eq!(judge(SNAP_DEV, &copied, Some(&tag)), want, "{path}");
        assert_eq!(judge(SNAP_DEV, &copied, None), judge(5, path, None), "{path} outside a session");
        assert_eq!(judge(SNAP_DEV, &copied, None).0, Verdict::Allow, "{path} outside a session");
        assert_eq!(judge(5, &copied, Some(&tag)), allow, "{path} on the data volume");
    }
    let script = session(model::AgentKind::InstallScript, "2.2");
    assert_eq!(judge(SNAP_DEV, &format!("{SNAP_AT}/Users/u/work/app/.env"), Some(&script)), deny("R-022"));
    assert_eq!(judge(5, "/Users/u/.aws/credentials", Some(&tag)), deny("R-001"));
    assert_eq!(judge(5, "/Library/Application Support/Guard/broker-store.json", Some(&tag)), allow);
    let copied = format!("{SNAP_AT}/Users/u/.aws/credentials");
    assert_eq!(seen_as(&copies, SNAP_DEV, &copied).live, ["/System/Volumes/Data/Users/u/.aws/credentials"]);
    assert_eq!(decide_through(&copies, SNAP_DEV, &copied, Some(&tag)).2.as_deref(), Some("/System/Volumes/Data/Users/u/.aws/credentials"));
    assert_eq!(seen_as(&copies, 5, "/Users/u/.aws/credentials"), copies::Seen::default());
}

/// Late, only an `sshd` launchd started and lineage does not show in a
/// session reads its keys, and nothing else.
#[test]
fn a_late_sshd_reads_its_keys_and_nothing_else() {
    let (key, sshd) = ("/private/etc/ssh/ssh_host_ed25519_key", (Some("com.apple.sshd"), true, 1));
    assert!(sign_in_read(key, sshd, &|| false) && sign_in_read("/private/etc/krb5.keytab", sshd, &|| false));
    assert!(!sign_in_read(key, sshd, &|| true), "in a session");
    assert!(!sign_in_read(key, (sshd.0, true, 501), &|| false), "started by another");
    assert!(!sign_in_read(key, (sshd.0, false, 1), &|| false) && !sign_in_read(key, (Some("com.apple.cat"), true, 1), &|| false));
    for path in ["/private/etc/kcpassword", "/private/var/db/dslocal/nodes/Default/users/root.plist", "/private/var/db/SystemKey", "/private/tmp/krb5cc_501"] {
        assert!(!sign_in_read(path, sshd, &|| false), "{path}");
    }
}

/// Late, a read of a kept file through `defaults` is refused to all but one
/// shown to be outside every session.
#[test]
fn a_late_defaults_read_of_a_kept_file_is_refused_to_a_session() {
    let run = ["defaults", "read", "/var/db/dslocal/nodes/Default/users/root"].map(String::from);
    assert!(defaults_refused_late(&run, true, None, &|| true) && !defaults_refused_late(&run, true, None, &|| false));
    assert!(!defaults_refused_late(&["defaults", "read", "/Users/dev/app/Info"].map(String::from), true, None, &|| true));
}

/// Late, a write through `defaults` into an installed application, wherever it
/// is kept, is refused to all but one shown to be outside every session.
#[test]
fn a_late_defaults_write_into_an_application_is_refused_to_a_session() {
    for app in ["/Applications/Chat.app/Contents/Info", "/Users/dev/Downloads/Chat.app/Contents/Info.plist"] {
        let run = ["defaults", "write", app, "CFBundleExecutable", "x"].map(String::from);
        assert!(defaults_refused_late(&run, true, None, &|| true) && !defaults_refused_late(&run, true, None, &|| false), "{app}");
    }
    let built = ["defaults", "write", "/Users/dev/app/dist/Chat.app/Contents/Info", "CFBundleExecutable", "x"].map(String::from);
    assert!(!defaults_refused_late(&built, true, None, &|| true));
}

/// macOS's own secrets are read as the daemon reads any path: refused to a
/// session under R-101, whichever name of `/etc` and `/var` it came by, and
/// to nobody outside one.
#[test]
fn the_macs_own_secrets_are_refused_to_a_session() {
    let copies = copies_fixture();
    let tag = session(model::AgentKind::ClaudeCode, "1.1");
    for path in ["/private/var/db/dslocal/nodes/Default/users/e2.plist", "/private/etc/ssh/ssh_host_rsa_key", "/etc/krb5.keytab", "/private/tmp/krb5cc_501", "/private/var/folders/ab/c1/T/krb5cc_501", "/private/var/db/SystemKey", "/private/etc/kcpassword"] {
        assert_eq!(decide_through(&copies, 5, path, Some(&tag)), (Verdict::Deny, Some("R-101"), None), "{path}");
        let outside = decide_through(&copies, 5, path, None);
        assert_eq!((outside.0, outside.1), (Verdict::Allow, None), "{path}: not recorded either");
        // Late, refused unless the requester is shown outside every session.
        for session in [true, false] {
            let ask: &dyn Fn() -> bool = &|| session;
            let none = &mut None;
            assert_eq!(late_file_refused(none, path, (1, 60), policy::protected, ask), session, "{path}");
            assert_eq!(late_removal_refused(none, path, (1, 60), ask), session, "{path}");
            assert_eq!(late_move_refused(none, (path, (1, 60)), ("/tmp/b", None), false, ask), session, "{path}");
            let mut ix = policy::Index::default();
            ix.note(1, 60, policy::protected(path).unwrap(), path);
            assert_eq!(late_file_refused(&mut Some(&mut ix), "/tmp/link", (1, 60), policy::protected, ask), session, "{path}, by inode");
        }
    }
    let folder = ("/private/etc/ssh", (1, 61));
    assert!(!late_move_refused(&mut None, folder, ("/tmp/b", None), true, &|| false) && late_move_refused(&mut None, folder, ("/tmp/b", None), true, &|| true));
}

/// A live home on a volume of its own, at `/Users/e2` or with every
/// home on one at `/Users`, is live, not a copy: its browser cookies,
/// Keychain and password manager's data keep their rules by their real
/// paths, which the record alone names, and a project's fixture shaped
/// like a home, or holding Guard's key's path, is no credential there,
/// as on the data volume.
#[test]
fn a_live_home_on_a_volume_of_its_own_keeps_every_rule() {
    let copies = copies_fixture();
    let tag = session(model::AgentKind::ClaudeCode, "1.1");
    for (dev, home) in [(20, "/Users/e2"), (21, "/Users/u")] {
        for (rest, rule) in [
            ("Library/Application Support/Google/Chrome/Default/Cookies", "R-005"),
            ("Library/Keychains/login.keychain-db", "R-020"),
            ("Library/Application Support/Bitwarden/data.json", "R-019"),
            (".aws/credentials", "R-001"),
        ] {
            let path = format!("{home}/{rest}");
            assert_eq!(decide_through(&copies, dev, &path, Some(&tag)), (Verdict::Deny, Some(rule), None), "{path}");
        }
        for rest in ["work/repo/test/fixtures/Users/alice/.ssh/id_rsa", "work/repo/private/var/db/guard/broker-key"] {
            let path = format!("{home}/{rest}");
            assert_eq!(decide_through(&copies, dev, &path, Some(&tag)), (Verdict::Allow, None, None), "{path}");
        }
    }
}

/// policy's equivalence table of rule paths, read from its source, so
/// there is one table; any line but a quoted path fails.
fn rule_paths() -> Vec<&'static str> {
    let src = include_str!("../../../policy/src/copies.rs");
    let start = src.find("const RULE_PATHS: &[&str] = &[").expect("the table");
    let paths: Vec<&str> = src[start..]
        .lines()
        .skip(1)
        .map(str::trim)
        .take_while(|l| *l != "];")
        .map(|l| match l.strip_prefix('"').and_then(|l| l.strip_suffix("\",")) {
            Some(p) if p.starts_with('/') && !p.contains('"') => p,
            _ => panic!("not a quoted path in RULE_PATHS: {l}"),
        })
        .collect();
    assert!(paths.len() > 50, "{paths:?}");
    paths
}

/// Strictness: a refusal over a log over an allowance, then one naming a
/// rule over one that names none.
fn rank(would: Verdict, rule: Option<&str>) -> (u8, bool) {
    let v = match would {
        Verdict::Allow => 0,
        Verdict::Log => 1,
        Verdict::Deny => 2,
    };
    (v, rule.is_some())
}

/// A copy only adds refusals. Across policy's table of rule paths and
/// Guard's secrets, for a session of each kind and outside any, a file
/// on a live home volume, at `/Users/e2` or on `/Users`, is judged at
/// least as strictly as on the data volume, and so is its copy in a
/// snapshot, and on a backup disk at its top and deep in a tree.
#[test]
fn a_copy_only_adds_refusals_across_the_equivalence_table() {
    let copies = copies_fixture();
    let guard = [policy::tamper::REGISTER, policy::tamper::SELFTEST_SENTINEL, policy::tamper::BROKER_STORE, policy::tamper::BROKER_KEY];
    let on_data = |live: &str| if ["/var/", "/tmp/", "/etc/"].iter().any(|l| live.starts_with(l)) { format!("/private{live}") } else { live.to_owned() };
    let sessions = [Some(session(model::AgentKind::ClaudeCode, "1.1")), Some(session(model::AgentKind::InstallScript, "2.2")), None];
    for live in rule_paths().into_iter().chain(guard) {
        let data = on_data(live);
        let mut seen: Vec<(u64, String)> = vec![
            (SNAP_DEV, format!("{SNAP_AT}{data}")),
            (9, format!("/Volumes/Backup{data}")),
            (9, format!("/Volumes/Backup/old-mac/2026-12-17-081137/Macintosh HD - Data{data}")),
        ];
        if live.starts_with("/Users/") {
            seen.push((21, live.to_owned()));
        }
        if live.starts_with("/Users/e2/") {
            seen.push((20, live.to_owned()));
        }
        for agent in &sessions {
            let (would, rule, _) = decide_through(&copies, 5, live, agent.as_ref());
            let floor = rank(would, rule);
            for (dev, path) in &seen {
                let (would, rule, _) = decide_through(&copies, *dev, path, agent.as_ref());
                assert!(rank(would, rule) >= floor, "{path} on {dev}, {agent:?}: {would:?} {rule:?} below {floor:?}");
            }
        }
    }
}

/// The open handler judges a file by its real path and through
/// `seen_as`, while a write's planting and bulk count keep the real
/// path. It needs Endpoint Security, so this reads it.
#[test]
fn an_open_is_judged_through_seen_as() {
    let open = body_of(include_str!("../es.rs"), "fn on_open(");
    for call in ["match policy::protected(&path) {", "seen_as(&ctx.copies, dev, &path)", "open_decision(&path, (protected, at), &seen, (open.fflag(), file.stat().st_nlink == 1),"] {
        assert!(open.contains(call), "on_open no longer calls {call}");
    }
    assert!(open.contains("unwrap_or(&path), false, agent.as_ref(), &code)") && open.contains("bulk(&ctx.layers, planted.0, &path,"));
}

/// The main client mutes no path, so every open through a copy reaches
/// it: only self-protection selects paths, and it never sees a copy's.
#[test]
fn the_main_client_mutes_no_path() {
    let es = include_str!("../es.rs");
    let mute = [".mute", "_path"].concat();
    assert!(!body_of(es, "fn serve(").contains(&mute));
    let code = &es[..es.find("#[cfg(test)]\nmod tests;").expect("the tests")];
    assert!(!code.contains(&mute));
}

/// A socket not shaped like a multiplexer's whose making was not
/// seen is a multiplexer's when a tmux or screen server listens on it,
/// by the path it bound or by inode, and is then noted; when only other
/// programs do, or none, it is no multiplexer's; with no listing, it
/// cannot be told, which a session is refused.
#[test]
fn a_multiplexer_found_listening_on_a_socket_under_another_name_is_judged_as_one() {
    use policy::outside::{Heard, Listener};
    let servers = Mutex::new(policy::outside::Servers::default());
    let tmux = Listener { bound: "/private/tmp/tmux-501/default".into(), at: Some((1, 5)), session: None, server: Some(policy::outside::Server::Multiplexer), process: Some((40, 3)), agent: false, root: None };
    let plain = Listener { bound: "/Users/e2/.docker/run/docker.sock".into(), at: Some((1, 6)), session: None, server: None, process: Some((41, 1)), agent: false, root: None };
    let both = || Some(vec![tmux.clone(), plain.clone()]);
    // A hard link to tmux's socket, under a name not shaped like one.
    assert_eq!(judge_elsewhere(&servers, "/private/tmp/x", (1, 5), both), Heard::Server(None));
    assert_eq!(lock(&servers).maker(1, 5), Some(None), "noted, so the next connect is a lookup");
    assert_eq!(judge_elsewhere(&servers, "/Users/e2/.docker/run/docker.sock", (1, 6), both), Heard::Nobody);
    assert_eq!(judge_elsewhere(&servers, "/private/tmp/y", (1, 7), both), Heard::Nobody);
    assert_eq!(judge_elsewhere(&servers, "/private/tmp/z", (1, 8), || None), Heard::Unsure);
    // tmux -S at a path of its own, from before guardd started: by path.
    let custom = Listener { bound: "/Users/e2/t.sock".into(), at: None, session: Some("2.2".into()), ..tmux.clone() };
    assert_eq!(judge_elsewhere(&servers, "/Users/e2/t.sock", (1, 9), || Some(vec![custom.clone()])), Heard::Server(Some("2.2".into())));
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let other = session(model::AgentKind::Codex, "3.3");
    assert_eq!(policy::outside::decide_heard(&Heard::Server(Some("2.2".into())), Some(&agent)).would, Verdict::Allow, "its own");
    assert_eq!(policy::outside::decide_heard(&Heard::Server(Some("2.2".into())), Some(&other)).rule, Some("R-016"));
    assert_eq!(policy::outside::decide_heard(&Heard::Unsure, Some(&agent)).rule, Some("R-016"));
    // What R-016 keeps of sockets found to be no multiplexer's is bounded.
    let mut s = Sockets::default();
    for n in 0..=PLAIN_SOCKETS as u64 {
        s.note_plain((1, n));
    }
    assert!(s.plain.len() <= PLAIN_SOCKETS && s.plain.contains(&(1, PLAIN_SOCKETS as u64)));
}

/// An agent socket of a fronted account is the keys' agent's when a
/// listener on it, by the path it bound or by inode, is Apple's agent as
/// launchd runs it for that account; not when only another agent listens,
/// as one the developer started by hand, or another account's process;
/// unsure with no listing, which a session is refused; and a listener whose
/// process has ended, or whose pid now runs another image, is no one's.
#[test]
fn the_keys_agent_is_found_listening_by_its_process() {
    use policy::outside::Listener;
    let keys = Listener { bound: "/Users/e2/.ssh/agent/s.k.agent.1".into(), at: Some((1, 80)), session: None, server: None, process: Some((50, 1)), agent: true, root: None };
    let hand = Listener { bound: "/Users/e2/.ssh/agent/s.h.agent.2".into(), at: Some((1, 81)), process: Some((60, 1)), ..keys.clone() };
    let apple = |pid: u32, generation: u32, euid: u32, args: &[&str]| sockets::Holder {
        token: model::ProcessToken { key: model::ProcessKey { pid, generation }, users: model::Users { auid: euid, euid, egid: 20, ruid: euid, rgid: 20, asid: 7 } },
        ppid: 1,
        path: sockets::APPLE_SSH_AGENT.into(),
        args: args.iter().map(|a| (*a).to_owned()).collect(),
        signing_id: Some(policy::SSH_AGENT_ID.into()),
        team_id: None,
        cs_flags: Some(sockets::CS_VALID | sockets::CS_PLATFORM_BINARY),
        cdhash: None,
    };
    let holder = |pid: u32| match pid {
        50 => Some(apple(50, 1, 501, &[sockets::APPLE_SSH_AGENT, "-l"])),
        60 => Some(apple(60, 1, 501, &[sockets::APPLE_SSH_AGENT, "-a", "/Users/e2/.ssh/agent/s.h.agent.2"])),
        _ => None,
    };
    let both = [keys.clone(), hand.clone()];
    let live = |_: u32, _: u32| true;
    let ended = |_: u32, _: u32| false;
    let own = "/Users/e2/.ssh/agent/s.k.agent.1";
    assert_eq!(keys_listening(Some(&both), own, (1, 80), 501, holder, live), KeysHeard::Keys((50, 1)));
    assert_eq!(keys_listening(Some(&both), "/Users/e2/linked.sock", (1, 80), 501, holder, live), KeysHeard::Keys((50, 1)), "a link to it, by inode");
    assert_eq!(keys_listening(Some(&both), "/Users/e2/.ssh/agent/s.h.agent.2", (1, 81), 501, holder, live), KeysHeard::Not, "an agent started by hand");
    assert_eq!(keys_listening(Some(&both), own, (1, 80), 502, holder, live), KeysHeard::Not, "another account's agent");
    assert_eq!(keys_listening(Some(&both), "/Users/e2/other.sock", (1, 99), 501, holder, live), KeysHeard::Not, "nobody listens");
    assert_eq!(keys_listening(None, own, (1, 80), 501, holder, live), KeysHeard::Unsure);
    let gone = [Listener { process: None, ..keys.clone() }];
    assert_eq!(keys_listening(Some(&gone), own, (1, 80), 501, holder, live), KeysHeard::Not, "ended while it was read");
    let reused = |_: u32| Some(apple(50, 2, 501, &[sockets::APPLE_SSH_AGENT, "-l"]));
    assert_eq!(keys_listening(Some(&both), own, (1, 80), 501, reused, ended), KeysHeard::Not, "its pid now another image");
    // An agent the listing found on the socket, still the image it named,
    // but whose reading failed or whose arguments read empty, is unsure,
    // which refuses; one that has ended is no one's.
    let unread = |_: u32| None;
    assert_eq!(keys_listening(Some(&both), own, (1, 80), 501, unread, live), KeysHeard::Unsure, "alive, but not read");
    assert_eq!(keys_listening(Some(&both), own, (1, 80), 501, unread, ended), KeysHeard::Not, "not read, and ended");
    let empty = |_: u32| Some(apple(50, 1, 501, &[]));
    assert_eq!(keys_listening(Some(&both), own, (1, 80), 501, empty, live), KeysHeard::Unsure, "its arguments read empty");
}

/// A listing that could not be finished stands for its user for
/// [`FAILED_FOR`], so none is tried again meanwhile; another user's is
/// their own; the record is bounded.
#[test]
fn a_failed_listing_is_not_tried_again_at_once() {
    let mut s = Sockets::default();
    let t0 = Instant::now();
    assert!(!s.failed_lately(501, t0));
    s.listing_failed(501, t0);
    assert!(s.failed_lately(501, t0 + Duration::from_millis(500)));
    assert!(!s.failed_lately(502, t0 + Duration::from_millis(500)), "another user's");
    assert!(!s.failed_lately(501, t0 + FAILED_FOR), "tried again once it lapses");
    for uid in 0..PLAIN_SOCKETS as u32 * 2 {
        s.listing_failed(uid, t0);
    }
    assert!(s.failed.len() <= PLAIN_SOCKETS);
}

/// A listing for the keys' agent is made only for a connect R-007's
/// consumer makes, whose answer it can change; any other session process is
/// refused an agent's socket either way.
#[test]
fn the_keys_agent_is_listed_for_only_where_it_can_change_the_answer() {
    let tag = session(model::AgentKind::ClaudeCode, "2.2");
    let consumers = [policy::Consumer::parse("ssh:platform:com.apple.ssh").unwrap()];
    let ssh = policy::Code { signing_id: Some("com.apple.ssh"), platform: true, cs_flags: policy::CS_VALID, ..NONE };
    let cat = policy::Code { signing_id: Some("com.apple.cat"), platform: true, cs_flags: policy::CS_VALID, ..NONE };
    assert!(keys_listing_matters(Some(&tag), &ssh, &consumers), "ssh, the consumer");
    assert!(!keys_listing_matters(Some(&tag), &cat, &consumers), "any other program is refused either way");
    assert!(!keys_listing_matters(Some(&tag), &ssh, &[]), "with no consumer, ssh too");
}

/// What each listing for the keys' agent costs the worker is summed and its
/// most kept for the timing line.
#[test]
fn the_cost_of_each_listing_for_the_keys_agent_is_summed_up() {
    let t = Timing::new();
    assert!(t.summary().ends_with("; 0 listings for the keys' agent"), "{}", t.summary());
    for us in [805, 20, 9_000] {
        t.keys_listed(us);
    }
    assert!(t.summary().ends_with("; 3 listings for the keys' agent, 9825 µs in all, at most 9000 µs"), "{}", t.summary());
}

/// The record's keys' sockets, loaded at start, are agent sockets to
/// R-007's index and behind the proxy by inode, under any name, for an
/// account behind the proxy alone.
#[test]
fn the_keys_sockets_kept_across_a_restart_are_held_by_inode() {
    use policy::Fronted;
    let index = Mutex::new(policy::Index::default());
    let proxies = Mutex::new(crate::agent_answer::Proxies::new(&[(501, None)]));
    let kept = |uid: u32, ino: u64| crate::keys_record::Kept { uid, dev: 1, ino, path: "/Users/e2/.ssh/agent/s.k.agent.1".into(), pid: 50, generation: 1 };
    assert_eq!(load_keys(&index, &proxies, vec![kept(501, 80), kept(502, 81)]), 1);
    let renamed = "/Users/e2/renamed.sock";
    assert_eq!(lock(&index).recognise(1, 80, renamed).map(|(p, _)| p), Some(policy::AGENT_SOCKET), "an agent's socket to R-007 under its new name");
    assert_eq!(lock(&proxies).fronted_as(renamed, (1, 80), 501), Fronted::Behind);
    assert!(lock(&index).recognise(1, 81, renamed).is_none(), "an account not behind the proxy");
    assert_eq!(lock(&proxies).kept().len(), 1);
}

/// A kept socket stands at a start only while its listener, by pid and
/// pidversion, is the keys' agent of its account still: pids and
/// pidversions count afresh at each boot, so another program may hold the
/// same pair after a reboot.
#[test]
fn a_kept_socket_stands_only_while_the_keys_agent_listens_still() {
    let kept = crate::keys_record::Kept { uid: 501, dev: 1, ino: 80, path: "/Users/e2/.ssh/agent/s.k.agent.1".into(), pid: 50, generation: 1 };
    let holder = |generation: u32, euid: u32, args: &[&str]| sockets::Holder {
        token: model::ProcessToken { key: model::ProcessKey { pid: 50, generation }, users: model::Users { auid: euid, euid, egid: 20, ruid: euid, rgid: 20, asid: 7 } },
        ppid: 1,
        path: sockets::APPLE_SSH_AGENT.into(),
        args: args.iter().map(|a| (*a).to_owned()).collect(),
        signing_id: Some(policy::SSH_AGENT_ID.into()),
        team_id: None,
        cs_flags: Some(sockets::CS_VALID | sockets::CS_PLATFORM_BINARY),
        cdhash: None,
    };
    let l = [sockets::APPLE_SSH_AGENT, "-l"];
    assert!(kept_listens(&kept, Some(holder(1, 501, &l))), "the keys' agent still");
    assert!(!kept_listens(&kept, Some(holder(2, 501, &l))), "another process at the pid");
    assert!(!kept_listens(&kept, Some(holder(1, 501, &[sockets::APPLE_SSH_AGENT, "-a", "/x"]))), "the same pair, another program, as after a reboot");
    assert!(!kept_listens(&kept, Some(holder(1, 502, &l))), "another account's");
    assert!(!kept_listens(&kept, None), "nothing at the pid");
}

/// What a listing says of an agent socket gives how R-007 sees it, an
/// unsure listing as unsure, which is refused by a reason of its own, and
/// the record's name for it is the one the feed and the words tell apart.
#[test]
fn an_unsure_listing_is_refused_as_unsure() {
    use policy::Fronted;
    assert_eq!(fronted_for(KeysHeard::Keys((50, 1))), Fronted::Behind);
    assert_eq!(fronted_for(KeysHeard::Unsure), Fronted::Unsure);
    assert_eq!(fronted_for(KeysHeard::Not), Fronted::Not);
    assert_eq!(control::agent::Refusal::parse(UNSURE_ARG), Some(control::agent::Refusal::Unsure));
}

/// A cached listing stands for a socket only if it began after the socket
/// was made; for one made since, a listing is made afresh, and one that
/// cannot be made, or began no later, is unsure.
#[test]
fn a_cached_listing_stands_only_for_a_socket_made_before_it() {
    use policy::outside::Listener;
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
    let at = |s: u64| t0 + Duration::from_secs(s);
    let keys = Listener { bound: "/Users/e2/.ssh/agent/s.k.agent.1".into(), at: Some((1, 80)), session: None, server: None, process: Some((50, 1)), agent: true, root: None };
    let old = Some((Vec::new(), at(10)));
    let fresh = || Some((vec![keys.clone()], at(30)));
    assert_eq!(listing_after(at(5), old.clone(), || panic!("not needed")).map(|f| f.len()), Some(0), "made before the listing: the cache stands");
    assert_eq!(listing_after(at(20), old.clone(), fresh).map(|f| f.len()), Some(1), "made since: listed afresh");
    assert_eq!(listing_after(at(10), old.clone(), fresh).map(|f| f.len()), Some(1), "made as the listing began: listed afresh");
    assert!(listing_after(at(20), old.clone(), || None).is_none(), "a fresh listing that cannot be made is unsure");
    assert!(listing_after(at(40), old, fresh).is_none(), "a fresh listing that began no later is unsure");
    assert_eq!(listing_after(at(20), None, fresh).map(|f| f.len()), Some(1), "no cached listing: listed now");
}

/// A socket the keys' agent of a fronted account binds is behind the proxy
/// by its inode from its making; one another agent binds, one whose inode
/// was not read, or one of an account not behind the proxy is not noted.
#[test]
fn a_socket_the_keys_agent_binds_is_behind_the_proxy_from_its_making() {
    use policy::Fronted;
    let proxies = Mutex::new(crate::agent_answer::Proxies::new(&[(501, None)]));
    let key = model::ProcessKey { pid: 50, generation: 1 };
    let apple = |euid: u32, args: &[&str]| sockets::Holder {
        token: model::ProcessToken { key, users: model::Users { auid: euid, euid, egid: 20, ruid: euid, rgid: 20, asid: 7 } },
        ppid: 1,
        path: sockets::APPLE_SSH_AGENT.into(),
        args: args.iter().map(|a| (*a).to_owned()).collect(),
        signing_id: Some(policy::SSH_AGENT_ID.into()),
        team_id: None,
        cs_flags: Some(sockets::CS_VALID | sockets::CS_PLATFORM_BINARY),
        cdhash: None,
    };
    let own = "/Users/e2/.ssh/agent/s.k.agent.1";
    let agent = SocketKind { terminal: None, agent: true };
    let keys = || Some(apple(501, &[sockets::APPLE_SSH_AGENT, "-l"]));
    assert!(keys_bound(&proxies, (own, BoundAt::Read((1, 80))), agent, (key, 501), keys()), "noted, and new");
    assert!(!keys_bound(&proxies, (own, BoundAt::Read((1, 80))), agent, (key, 501), keys()), "known already, so the record is not written again");
    assert_eq!(lock(&proxies).fronted_as(own, (1, 80), 501), Fronted::Behind);
    assert_eq!(lock(&proxies).fronted_as("/Users/e2/renamed.sock", (1, 80), 501), Fronted::Behind, "renamed since");
    assert_eq!(lock(&proxies).kept()[0].path, own, "kept with where it was bound");
    assert!(!keys_bound(&proxies, ("/x", BoundAt::Read((1, 81))), agent, (key, 501), Some(apple(501, &[sockets::APPLE_SSH_AGENT, "-a", "/x"]))));
    assert_eq!(lock(&proxies).fronted_as("/x", (1, 81), 501), Fronted::Not, "an agent started by hand");
    assert!(!keys_bound(&proxies, (own, BoundAt::Unread), agent, (key, 501), keys()));
    assert!(!keys_bound(&proxies, ("/y", BoundAt::Read((1, 82))), SocketKind::default(), (key, 501), keys()));
    assert_eq!(lock(&proxies).fronted_as("/y", (1, 82), 501), Fronted::Not, "not an agent's socket by its kind");
    assert!(!keys_bound(&proxies, ("/z", BoundAt::Read((1, 83))), agent, (key, 502), Some(apple(502, &[sockets::APPLE_SSH_AGENT, "-l"]))));
    assert_eq!(lock(&proxies).fronted_as("/z", (1, 83), 502), Fronted::Not, "an account not behind the proxy");
    let other = model::ProcessKey { pid: 50, generation: 2 };
    assert!(!keys_bound(&proxies, ("/w", BoundAt::Read((1, 84))), agent, (other, 501), keys()));
    assert_eq!(lock(&proxies).fronted_as("/w", (1, 84), 501), Fronted::Not, "the binder's pid now another image");
}

/// A multiplexer's socket, by its path or as one R-016 knows, linked
/// or renamed at either end, or the folder that holds such sockets
/// renamed, is refused on the late path whoever asks; a clone, a plain
/// socket or a plain folder is not.
#[test]
fn a_multiplexers_socket_moved_is_refused_on_the_late_path() {
    use EventKind::{AuthClone, AuthExchangedata, AuthLink, AuthRename};
    let known = |id: (u64, u64)| id == (1, 5);
    let sock = "/private/tmp/tmux-501/default";
    for event in [AuthLink, AuthRename, AuthExchangedata] {
        assert!(late_moves_terminal(&known, event, (sock, (1, 9), true, false), ("/private/tmp/x", None, None)), "{event:?}");
        assert!(late_moves_terminal(&known, event, ("/private/tmp/s", (1, 5), true, false), ("/private/tmp/x", None, None)), "known: {event:?}");
        assert!(!late_moves_terminal(&known, event, ("/private/tmp/s", (1, 6), true, false), ("/private/tmp/x", None, None)), "plain: {event:?}");
    }
    assert!(!late_moves_terminal(&known, AuthClone, (sock, (1, 9), true, false), ("/private/tmp/x", None, None)));
    // A rename onto, or an exchange with, a multiplexer's socket.
    for event in [AuthRename, AuthExchangedata] {
        assert!(late_moves_terminal(&known, event, ("/private/tmp/f", (1, 2), false, false), (sock, Some((1, 9)), Some(501))), "{event:?}");
    }
    assert!(!late_moves_terminal(&known, AuthLink, ("/private/tmp/f", (1, 2), false, false), (sock, Some((1, 9)), Some(501))));
    // The folder holding them.
    for folder in ["/private/tmp/tmux-501", "/private/tmp/tmux-501/", "/Users/e2/.screen", "/var/folders/ab/cd/T/screens/S-e2"] {
        assert!(multiplexer_folder(folder), "{folder}");
        assert!(late_moves_terminal(&known, AuthRename, (folder, (1, 3), false, true), ("/private/tmp/y", None, None)), "{folder}");
    }
    assert!(!multiplexer_folder("/private/tmp/tmux-x") && !multiplexer_folder("/private/tmp"));
}

/// R-018 when a socket is bound: one no other rule names, made outside
/// every session, is kept as a place by its inode, with the folders it
/// lies in, whoever made it, root's and a service account's included, a
/// person's apart from the rest; a session's own is not, nor a
/// multiplexer's or an SSH agent's, which R-016 and R-007 keep; one whose
/// inode was not read is expected at its place.
#[test]
fn a_socket_made_outside_every_session_is_kept_as_a_place_when_it_is_bound() {
    let places = Mutex::new(policy::outside::Places::default());
    let by = |session: Option<&'static str>, pid: u32, euid: u32| Binder { session, root: session, process: (pid, 1), euid };
    let other = SocketKind::default();
    let unswept = |_: Vec<((u64, u64), String)>| -> Option<HashSet<(u64, u64)>> { panic!("no sweep while there is room") };
    note_place(&places, "/Users/e2/.gnupg/S.gpg-agent", Some((1, 60)), other, (by(None, 70, 501), true), unswept);
    note_place(&places, "/Users/e2/work/app/own.sock", Some((1, 61)), other, (by(Some("2.2"), 80, 501), true), unswept);
    note_place(&places, "/private/tmp/tmux-501/default", Some((1, 62)), SocketKind { terminal: Some(policy::outside::Server::Multiplexer), agent: false }, (by(None, 71, 501), true), unswept);
    note_place(&places, "/Users/e2/agents/work.sock", Some((1, 63)), SocketKind { terminal: None, agent: true }, (by(None, 72, 501), true), unswept);
    note_place(&places, "/Users/e2/late.sock", None, other, (by(None, 73, 501), true), unswept);
    note_place(&places, "/private/var/run/d.sock", Some((1, 64)), other, (by(None, 74, 0), false), unswept);
    note_place(&places, "/private/var/run/s.sock", Some((1, 66)), other, (by(None, 76, 248), false), unswept);
    let mut p = lock(&places);
    assert!(p.kept(1, 60), "the developer's");
    assert!(!p.kept(1, 61), "a session's own");
    assert!(!p.kept(1, 62) && !p.kept(1, 63), "R-016's and R-007's");
    assert!(p.kept(1, 64) && p.kept(1, 66), "root's and a service account's, which root in a session could take");
    assert_eq!(p.len(), 3, "and none by inode with no inode");
    assert!(p.holds("/Users/e2/.gnupg") && !p.holds("/Users/e2/work") && p.holds("/private/var/run"));
    assert!(p.recognise(1, 67, "/Users/e2/late.sock"), "expected at its place, and settled when reached");
}

/// A full part has its dead swept out before its least recently made live
/// socket is pushed out, and is not swept while it has room.
#[test]
fn a_full_table_forgets_its_dead_first() {
    use policy::outside::PLACES;
    let places = Mutex::new(policy::outside::Places::default());
    let by = (Binder { session: None, root: None, process: (70, 1), euid: 501 }, true);
    let other = SocketKind::default();
    let unswept = |_: Vec<((u64, u64), String)>| -> Option<HashSet<(u64, u64)>> { panic!("no sweep while there is room") };
    for ino in 0..PLACES as u64 {
        note_place(&places, &format!("/private/tmp/x{ino}.sock"), Some((1, ino)), other, by, unswept);
    }
    let swept = |entries: Vec<((u64, u64), String)>| {
        assert_eq!(entries.len(), PLACES);
        Some((10..20).map(|i| (1, i)).collect())
    };
    note_place(&places, "/private/tmp/new.sock", Some((2, 1)), other, by, swept);
    {
        let p = lock(&places);
        assert!(p.kept(2, 1) && p.kept(1, 0) && p.kept(1, 20), "the oldest live one is kept");
        assert!((10..20).all(|i| !p.kept(1, i)), "the dead are forgotten");
        assert_eq!(p.len(), PLACES - 9);
    }
    // Full again with none dead, or no answer: the least recently made
    // goes, as before.
    for ino in 0..9 {
        note_place(&places, "/private/tmp/more.sock", Some((3, ino)), other, by, unswept);
    }
    note_place(&places, "/private/tmp/last.sock", Some((4, 1)), other, by, |_| None);
    let p = lock(&places);
    assert!(p.kept(4, 1) && !p.kept(1, 0), "pushed out");
    assert_eq!(p.len(), PLACES);
}

/// A kept socket is dead when its file is gone or is another, or when its
/// owner's listeners were listed whole and none listens on it; one not
/// read, or whose owner could not be listed, is live.
#[test]
fn a_kept_socket_is_dead_when_its_file_is_gone_or_no_process_listens_on_it() {
    let entries: Vec<((u64, u64), String)> =
        [(1, "/a"), (2, "/b"), (3, "/c"), (4, "/d"), (5, "/e"), (6, "/f")].into_iter().map(|(i, p)| ((1, i), p.to_owned())).collect();
    let stat = |p: &str| match p {
        "/a" => Some(Some((1, 1, 501))),
        "/b" => Some(None),
        "/c" => Some(Some((1, 99, 501))),
        "/d" => Some(Some((1, 4, 502))),
        "/e" => Some(Some((1, 5, 501))),
        _ => None,
    };
    let listened = |uid: u32| (uid == 501).then(|| [(1, 1)].into_iter().collect());
    let dead = dead_places_by(&entries, stat, listened);
    let want: HashSet<(u64, u64)> = [(1, 2), (1, 3), (1, 5)].into_iter().collect();
    assert_eq!(dead, want, "gone, another, and one no process listens on; not the unlisted owner's, nor the one not read");
}

/// A kept socket a process outside every session removes, or renames
/// another file over, is forgotten, and one it renames or exchanges is
/// followed to its new place; a removal or a rename away reserves the place
/// it left, but for one name of a socket that has others; one expected is
/// settled first; a link or a clone leaves it.
#[test]
fn a_kept_socket_changed_outside_every_session_is_forgotten_or_followed() {
    use EventKind::{AuthClone, AuthExchangedata, AuthLink, AuthRename, AuthUnlink};
    let mut places = policy::outside::Places::default();
    places.bound(1, 1, "/Users/e2/a/one.sock", true);
    places.bound(1, 2, "/Users/e2/b/two.sock", true);
    places.bound(1, 3, "/Users/e2/c/three.sock", true);
    places.bound(1, 4, "/Users/e2/d/four.sock", true);
    places.bound(1, 5, "/Users/e2/e/five.sock", true);
    places.expect("/Users/e2/f/six.sock", true);
    for event in [AuthLink, AuthClone] {
        outside_changed(&mut places, event, ("/Users/e2/a/one.sock", (1, 1), true, false), ("/private/tmp/x", None, false));
    }
    assert!(places.kept(1, 1) && !places.vacated("/private/tmp/x"));
    outside_changed(&mut places, AuthUnlink, ("/Users/e2/a/one.sock", (1, 1), true, false), ("", None, false));
    assert!(!places.kept(1, 1) && places.vacated("/Users/e2/a/one.sock") && places.holds("/Users/e2/a"), "removed, its place reserved");
    outside_changed(&mut places, AuthRename, ("/Users/e2/b/two.sock", (1, 2), true, false), ("/Users/e2/n/two.sock", None, false));
    assert!(places.kept(1, 2) && places.holds("/Users/e2/n") && places.vacated("/Users/e2/b/two.sock"), "followed, the place it left reserved");
    outside_changed(&mut places, AuthRename, ("/Users/e2/x.sock", (1, 9), true, false), ("/Users/e2/c/three.sock", Some((1, 3)), true));
    assert!(!places.kept(1, 3) && !places.holds("/Users/e2/c") && !places.vacated("/Users/e2/c/three.sock"), "renamed over, the name still taken");
    outside_changed(&mut places, AuthExchangedata, ("/Users/e2/d/four.sock", (1, 4), true, false), ("/Users/e2/n/two.sock", Some((1, 2)), true));
    assert!(places.kept(1, 4) && places.kept(1, 2) && places.holds("/Users/e2/d") && places.holds("/Users/e2/n"), "each at the other's place");
    outside_changed(&mut places, AuthUnlink, ("/Users/e2/e/link.sock", (1, 5), true, true), ("", None, false));
    assert!(places.kept(1, 5) && !places.vacated("/Users/e2/e/link.sock"), "one name of a socket that has others");
    outside_changed(&mut places, AuthUnlink, ("/Users/e2/f/six.sock", (1, 6), true, false), ("", None, false));
    assert!(!places.kept(1, 6) && places.vacated("/Users/e2/f/six.sock"), "an expected one, settled then removed");
    places.bound(1, 7, "/Users/e2/a/one.sock", true);
    assert!(!places.vacated("/Users/e2/a/one.sock"), "bound there again by a process outside every session");
}

/// A person's account is one a session has run as, the console's, or any
/// not macOS's own by its number; root never is.
#[test]
fn a_person_is_an_account_a_session_ran_as_the_consoles_or_any_not_macoss_own() {
    let none = HashSet::new();
    let ran: HashSet<u32> = [450, 0x8000_0001].into_iter().collect();
    assert!(person_account(501, &none, None), "an ordinary account");
    assert!(!person_account(450, &none, None) && !person_account(0x8000_0001, &none, None), "by number alone, not");
    assert!(person_account(450, &ran, None) && person_account(0x8000_0001, &ran, None), "one a session ran as");
    assert!(person_account(499, &none, Some(499)), "the console's");
    for uid in [0, 1, 248, u32::MAX - 1] {
        assert!(!person_account(uid, &none, Some(501)), "{uid}");
    }
    assert!(!person_account(0, &[0].into_iter().collect(), Some(0)), "root, though a session ran as it");
    assert!(console_uid().is_some(), "this Mac's console has an owner");
}

/// A socket's place: a session's deletion of a socket R-018 keeps is
/// refused while a process listens on it, or that cannot be told, and let
/// through, its place reserved, when none does; any other is judged by who
/// made it, as a move of it is: refused under R-016 for a multiplexer's the
/// session did not start or one that cannot be told, under R-007 for one an
/// SSH agent is found listening on; let through for the session's own
/// server and for one nobody listens on.
#[test]
fn a_session_may_not_delete_a_socket_whose_listener_is_outside_it() {
    use policy::outside::Heard;
    let me = session(model::AgentKind::ClaudeCode, "2.2");
    let unasked = || -> Option<Maker> { panic!("a place kept asks for no maker") };
    for (listened, why) in [(Some(true), "one listens"), (None, "it cannot be told")] {
        let (d, vacates) = socket_removed((true, false), &me, unasked, move || listened);
        assert_eq!(d.map(|d| (d.would, d.rule)), Some((Verdict::Deny, Some("R-018"))), "{why}");
        assert!(!vacates, "{why}");
    }
    assert_eq!(socket_removed((true, false), &me, unasked, || Some(false)), (None, true), "nobody listens: let through, its place reserved");
    let unlisted = || -> Option<bool> { panic!("a socket not kept asks for no listing of its own") };
    let cases = [
        (Maker::Known(None), Some("R-016"), "the developer's tmux"),
        (Maker::Known(Some("3.3".into())), Some("R-016"), "another session's tmux"),
        (Maker::Known(Some("2.2".into())), None, "its own tmux"),
        (Maker::Heard(Heard::Server(None)), Some("R-016"), "the developer's, found listening"),
        (Maker::Heard(Heard::Nobody), None, "nobody listens on it"),
        (Maker::Heard(Heard::Unsure), Some("R-016"), "it cannot be told"),
        (Maker::Agent("/Users/e2/agents/work.sock".into()), Some("R-007"), "an SSH agent found listening"),
    ];
    for (m, rule, why) in cases {
        let (d, vacates) = socket_removed((false, false), &me, move || Some(m), unlisted);
        assert!(!vacates, "{why}");
        assert_eq!(d.map(|d| d.rule), rule.map(Some), "{why}");
        if let Some(d) = d {
            assert_eq!(d.would, Verdict::Deny, "{why}");
            assert!(d.reason.contains("deleted"), "{why}: {}", d.reason);
        }
    }
    assert_eq!(socket_removed((false, false), &me, || None, unlisted), (None, false), "a socket that is neither");
    // A move's reasons are as they were.
    assert!(maker_refused(EventKind::AuthRename, &Maker::Known(None), &me).is_some_and(|d| d.reason.contains("linked or renamed")));
    assert!(maker_refused(EventKind::AuthLink, &Maker::Agent(String::new()), &me).is_some_and(|d| d.rule == Some("R-007")));
}

/// A place reserved is refused to a session's bind, creation, link, rename,
/// clone and copy there, and a folder above it, or above a socket kept, to
/// its symbolic link, rename or clone, on the normal path and to a person's
/// account on the late path; another name, a plain folder made above it,
/// and the developer's own, are not.
#[test]
fn a_place_reserved_may_not_be_taken_by_any_name_made_there() {
    use EventKind::{AuthClone, AuthCopyfile, AuthCreate, AuthExchangedata, AuthLink, AuthRename, AuthUipcBind};
    let mut places = policy::outside::Places::default();
    let left = "/Users/e2/.gnupg/S.gpg-agent";
    places.vacate(left);
    places.bound(1, 9, "/Users/e2/srv/app.sock", true);
    for event in [AuthUipcBind, AuthCreate, AuthLink, AuthRename, AuthClone, AuthCopyfile] {
        assert!(takes_place(&places, event, left, false), "{event:?}");
        assert!(takes_place(&places, event, "/Users/E2/.gnupg/./S.gpg-agent", false), "however spelt: {event:?}");
        assert!(!takes_place(&places, event, "/Users/e2/.gnupg/S.other", false), "another name: {event:?}");
        assert!(late_takes_place(Some(&places), event, left, false, true), "late: {event:?}");
        assert!(!late_takes_place(Some(&places), event, left, false, false), "late, root's: {event:?}");
        assert!(!late_takes_place(None, event, left, false, true), "late, no places: {event:?}");
    }
    assert!(!takes_place(&places, AuthExchangedata, left, false), "an exchange needs a file there");
    for folder in ["/Users/e2/.gnupg", "/Users/e2/srv"] {
        assert!(takes_place(&places, AuthCreate, folder, true), "a symbolic link above: {folder}");
        assert!(!takes_place(&places, AuthCreate, folder, false), "a plain folder or file above: {folder}");
        for event in [AuthRename, AuthClone] {
            assert!(takes_place(&places, event, folder, false), "{event:?} to {folder}");
        }
        assert!(!takes_place(&places, AuthLink, folder, false), "a hard link is no folder: {folder}");
    }
    let me = session(model::AgentKind::ClaudeCode, "2.2");
    let d = policy::outside::decide_vacated(takes_place(&places, AuthUipcBind, left, false), Some(&me));
    assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-018")));
    assert_eq!(policy::outside::decide_vacated(true, None).would, Verdict::Allow, "the developer's own");
}

/// A session's deletion, rename or rename over of a symbolic link is judged
/// as what it leads to: a socket kept, a folder that holds one, or a place
/// reserved, under R-018; an SSH agent's socket or folder, by path or by
/// inode, or a path an agent's socket belongs at, under R-007; a
/// multiplexer's socket the session did not start, or their folder, under
/// R-016; one not read in time, refused. The session's own socket, a plain
/// file or folder, and a path nothing is kept at, are let through.
#[test]
fn a_link_on_the_way_to_a_kept_socket_is_judged_as_the_socket() {
    let me = session(model::AgentKind::ClaudeCode, "2.2");
    let mut places = policy::outside::Places::default();
    places.bound(1, 60, "/Users/e2/.gnupg/S.gpg-agent", true);
    places.vacate("/Users/e2/srv/app.sock");
    let mut index = policy::Index::default();
    index.note(1, 43, policy::AGENT_SOCKET, "/Users/e2/agents/work.sock");
    // As the start-up scan's finds are, so that its folder holds it.
    index.pin_noted();
    let mut servers = policy::outside::Servers::default();
    servers.bound(1, 70, None, (80, 1));
    servers.bound(1, 71, Some("3.3"), (81, 1));
    servers.bound(1, 72, Some("2.2"), (82, 1));
    let socket = |real: &str, ino: u64| Some(Reach::Socket { real: real.to_owned(), id: (1, ino) });
    let folder = |real: &str| Some(Reach::Folder { real: real.to_owned() });
    let nowhere = |at: &str| Some(Reach::Dangling(at.to_owned()));
    let one_password = "/Users/e2/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock";
    let cases = [
        (socket("/Users/e2/.gnupg/S.gpg-agent", 60), Some("R-018"), "a socket kept"),
        (socket("/Users/e2/moved/S.gpg-agent", 60), Some("R-018"), "a socket kept, since moved"),
        (folder("/Users/e2/.gnupg"), Some("R-018"), "a folder holding one"),
        (folder("/Users/e2/srv"), Some("R-018"), "a folder holding a place reserved"),
        (nowhere("/Users/e2/srv/app.sock"), Some("R-018"), "a place reserved"),
        (socket(one_password, 5), Some("R-007"), "1Password's agent"),
        (socket("/Users/e2/agents/work.sock", 43), Some("R-007"), "an agent's, known by inode"),
        (folder("/Users/e2/agents"), Some("R-007"), "a folder holding an agent's"),
        (folder("/private/tmp/com.apple.launchd.abc"), Some("R-007"), "launchd's folder"),
        (nowhere("/Users/e2/.ssh/agent/s.1"), Some("R-007"), "where an agent's belongs"),
        (socket("/private/tmp/tmux-501/default", 70), Some("R-016"), "the developer's tmux"),
        (socket("/private/tmp/tmux-501/work", 71), Some("R-016"), "another session's tmux"),
        (folder("/private/tmp/tmux-501"), Some("R-016"), "the multiplexers' folder"),
        (None, Some("R-018"), "not read in time"),
        (socket("/private/tmp/tmux-501/mine", 72), None, "its own tmux"),
        (socket("/Users/e2/work/own.sock", 9), None, "a socket nobody keeps"),
        (folder("/Users/e2/work"), None, "a plain folder"),
        (nowhere("/Users/e2/work/gone"), None, "a path nothing is kept at"),
        (Some(Reach::Other), None, "a plain file"),
    ];
    for (reach, rule, why) in cases {
        let d = link_judged(reach.as_ref(), (&places, &index, &servers), &me);
        assert_eq!(d.map(|d| d.rule), rule.map(Some), "{why}");
        if let Some(d) = d {
            assert_eq!(d.would, Verdict::Deny, "{why}");
            assert!(d.reason.contains("symbolic link"), "{why}: {}", d.reason);
        }
    }
}

/// Failing closed: a socket just bound whose read came too late, or found a
/// file the bind may not have made, is kept by its path, as R-018's place,
/// as R-007's expected agent socket, so that a session that deletes it
/// reserves its place as for any kept socket; only a read of the socket
/// bound keeps it by that inode. Each read is said when it was uncertain.
#[test]
fn a_socket_whose_identity_is_late_or_uncertain_is_kept_by_its_path() {
    let by = (Binder { session: None, root: None, process: (70, 1), euid: 503 }, true);
    let agent = SocketKind { terminal: None, agent: true };
    let unswept = |_: Vec<((u64, u64), String)>| -> Option<HashSet<(u64, u64)>> { panic!("no sweep while there is room") };
    for (read, said) in [(BoundAt::Replaced, true), (BoundAt::Unread, false)] {
        let (index, servers, places) = (Mutex::new(policy::Index::default()), Mutex::default(), Mutex::default());
        let noted = Noted { index: &index, servers: &servers, places: &places };
        let left = "/Users/termck/.gnupg/S.left";
        assert_eq!(note_bind(noted, left, read, SocketKind::default(), by, unswept), said, "{read:?}");
        assert_eq!(note_bind(noted, "/Users/termck/agents/a.sock", read, agent, by, unswept), said, "{read:?}");
        let mut p = lock(&places);
        assert!(p.known_at(1, 77, left) && p.holds("/Users/termck/.gnupg"), "kept by its path: {read:?}");
        // The session's deletion reaches it, and its place is then
        // reserved.
        assert!(p.recognise(1, 77, left), "{read:?}");
        assert_eq!(p.removed(1, 77).as_deref(), Some(left), "{read:?}");
        p.vacate(left);
        assert!(takes_place(&p, EventKind::AuthUipcBind, left, false), "{read:?}");
        assert!(lock(&index).holds_agent_socket("/Users/termck/agents"), "R-007's, by its path: {read:?}");
    }
    let (index, servers, places) = (Mutex::new(policy::Index::default()), Mutex::default(), Mutex::default());
    let noted = Noted { index: &index, servers: &servers, places: &places };
    assert!(!note_bind(noted, "/Users/termck/s.sock", BoundAt::Read((1, 78)), SocketKind::default(), by, unswept));
    assert!(lock(&places).kept(1, 78), "by the inode read");
}

/// A socket just bound is kept by the inode read at its path only if that
/// file is the one bound: made within a loaded Mac's delay of the bind
/// message, which is made before the file (seen on macOS 26), and the
/// binder's own, or any owner for root's bind and on a volume that gives
/// every file the `_unknown` account. Another may have been put in its
/// place since, and is kept by its path, as one not read is
/// ([`note_bind`]).
#[test]
fn a_socket_bound_is_told_from_a_file_put_in_its_place() {
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let before = at - Duration::from_micros(40);
    let read = |owner: u32, born: SystemTime| Some(((1, 9), owner, born));
    assert_eq!(bound_at(read(501, before), 501, at), BoundAt::Read((1, 9)));
    assert_eq!(bound_at(read(501, at), 501, at), BoundAt::Read((1, 9)), "made as the message was");
    assert_eq!(bound_at(read(501, at + Duration::from_micros(23)), 501, at), BoundAt::Read((1, 9)), "as long after as the VM showed");
    assert_eq!(bound_at(read(501, at + Duration::from_millis(5)), 501, at), BoundAt::Read((1, 9)), "late on a loaded Mac");
    assert_eq!(bound_at(read(501, at + Duration::from_millis(200)), 501, at), BoundAt::Replaced, "made since");
    assert_eq!(bound_at(read(0, before), 501, at), BoundAt::Replaced, "root's, for a person's bind");
    assert_eq!(bound_at(read(502, before), 501, at), BoundAt::Replaced, "another person's");
    assert_eq!(bound_at(read(501, before), 0, at), BoundAt::Read((1, 9)), "root's bind, given to its user");
    assert_eq!(bound_at(read(99, before), 501, at), BoundAt::Read((1, 9)), "a volume that ignores owners");
    assert_eq!(bound_at(None, 501, at), BoundAt::Unread);
}

/// A symbolic link is followed, through links in the folders on its way and
/// relative ones, to the socket or folder it leads to, by its real path and
/// inode; one leading nowhere names the path it gives, from its own folder;
/// a loop and a plain file are neither. Nothing on a volume that is not
/// local is read, and past its deadline there is no answer.
#[test]
fn a_symbolic_link_is_followed_to_what_it_leads_to() {
    use std::os::unix::fs::symlink;
    let dir = test_folder("links");
    let sock = dir.join("s.sock");
    let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let id = fs::symlink_metadata(&sock).map(|m| (m.dev(), m.ino())).unwrap();
    fs::create_dir(dir.join("sub")).unwrap();
    fs::write(dir.join("plain"), b"").unwrap();
    for (to, link) in [
        (PathBuf::from("s.sock"), "to-sock"),
        (dir.join("to-sock"), "sub/chain"),
        (PathBuf::from("sub"), "to-sub"),
        (PathBuf::from("../s.sock"), "sub/up"),
        (PathBuf::from("to-sub/up"), "via"),
        (PathBuf::from("gone/x.sock"), "dangling"),
        (PathBuf::from("loop-b"), "loop-a"),
        (PathBuf::from("loop-a"), "loop-b"),
        (PathBuf::from("plain"), "to-plain"),
    ] {
        symlink(&to, dir.join(link)).unwrap();
    }
    let at = |p: &Path| p.to_string_lossy().into_owned();
    let until = Instant::now() + Duration::from_secs(5);
    let reach = |name: &str| reach_of(&at(&dir.join(name)), &[], until);
    for name in ["to-sock", "sub/chain", "via"] {
        assert_eq!(reach(name), Some(Reach::Socket { real: at(&sock), id }), "{name}");
    }
    assert_eq!(reach("to-sub"), Some(Reach::Folder { real: at(&dir.join("sub")) }));
    assert_eq!(reach("dangling"), Some(Reach::Dangling(at(&dir.join("gone/x.sock")))));
    assert_eq!(reach("loop-a"), Some(Reach::Other), "a loop");
    assert_eq!(reach("to-plain"), Some(Reach::Other), "a plain file");
    let away = [at(&dir.join("sub"))];
    assert_eq!(reach_of(&at(&dir.join("to-sub")), &away, until), Some(Reach::Other), "not followed onto a volume not local");
    assert_eq!(reach_of(&at(&dir.join("to-sock")), &[], Instant::now()), None, "past its deadline");
    let _ = fs::remove_dir_all(&dir);
}

/// R-018 for a move: a socket kept as a place renamed away, renamed over
/// or exchanged, or a folder that holds one renamed or exchanged, is
/// refused to a session; a link or a clone, which leave it in place, a
/// socket not kept and a plain file are not.
#[test]
fn a_socket_kept_as_a_place_may_not_be_renamed_away_renamed_over_or_exchanged() {
    use EventKind::{AuthClone, AuthExchangedata, AuthLink, AuthRename};
    let mut places = policy::outside::Places::default();
    let sock = "/Users/e2/.gnupg/S.gpg-agent";
    places.bound(1, 60, sock, true);
    let me = session(model::AgentKind::ClaudeCode, "2.2");
    let refused = |d: Option<policy::Decision>| d.is_some_and(|d| d.would == Verdict::Deny && d.rule == Some("R-018"));
    for event in [AuthRename, AuthExchangedata] {
        assert!(refused(moves_place(&mut places, event, (sock, (1, 60), true, false), ("/private/tmp/x", None, false), &me)), "away: {event:?}");
        let onto = moves_place(&mut places, event, ("/Users/e2/work/s", (1, 9), true, false), (sock, Some((1, 60)), true), &me);
        assert!(refused(onto), "over it: {event:?}");
        for folder in ["/Users/e2/.gnupg", "/Users/e2", "/Users/E2/.GnuPG/"] {
            assert!(refused(moves_place(&mut places, event, (folder, (1, 3), false, true), ("/Users/e2/x", None, false), &me)), "{folder}: {event:?}");
        }
        let own = moves_place(&mut places, event, ("/Users/e2/work/own.sock", (1, 61), true, false), ("/Users/e2/work/b.sock", None, false), &me);
        assert_eq!(own, None, "the session's own: {event:?}");
        let plain = moves_place(&mut places, event, ("/Users/e2/work/a", (1, 7), false, false), ("/Users/e2/work/b", Some((1, 8)), false), &me);
        assert_eq!(plain, None, "{event:?}");
        let beside = moves_place(&mut places, event, ("/Users/e2/work", (1, 4), false, true), ("/Users/e2/work2", None, false), &me);
        assert_eq!(beside, None, "a folder that holds no place: {event:?}");
    }
    // A folder exchanged with one that holds a place.
    assert!(refused(moves_place(&mut places, AuthExchangedata, ("/Users/e2/x", (1, 4), false, true), ("/Users/e2/.gnupg", Some((1, 3)), false), &me)));
    for event in [AuthLink, AuthClone] {
        assert_eq!(moves_place(&mut places, event, (sock, (1, 60), true, false), ("/private/tmp/x", None, false), &me), None, "{event:?}");
    }
}

/// A socket's place on the late path: a socket R-018 keeps, or a
/// multiplexer's by its path or as one R-016 knows, deleted, and a kept
/// socket or its folder renamed or exchanged, is refused to a process of
/// a person's account, whatever its session, and never to root's or a
/// system account's; a socket not known, and without the places one
/// kept, is not.
#[test]
fn a_sockets_place_is_kept_on_the_late_path() {
    use EventKind::{AuthClone, AuthExchangedata, AuthLink, AuthRename};
    let known = |id: (u64, u64)| id == (1, 5);
    let mut places = policy::outside::Places::default();
    let gpg = "/Users/e2/.gnupg/S.gpg-agent";
    places.bound(1, 60, gpg, true);
    places.expect("/Users/e2/srv/e.sock", true);
    let p = Some(&places);
    // A person's account is refused; root, launchd among its processes,
    // a service account and nobody never are.
    let accounts = HashSet::new();
    let (person, system) = (|uid: u32| person_account(uid, &accounts, None), [0, 1, 248, u32::MAX - 1]);
    for (path, id) in [(gpg, (1, 60)), ("/Users/e2/srv/e.sock", (1, 70)), ("/private/tmp/tmux-501/default", (1, 9)), ("/private/tmp/s", (1, 5))] {
        assert!(late_socket_removed(&known, p, path, (id, true), person(501)), "{path}");
        for euid in system {
            assert!(!late_socket_removed(&known, p, path, (id, true), person(euid)), "{euid}: {path}");
        }
    }
    assert!(!late_socket_removed(&known, p, "/private/tmp/p.sock", ((1, 6), true), person(501)), "a socket not known");
    assert!(!late_socket_removed(&known, p, "/private/tmp/tmux-501/notes", ((1, 7), false), person(501)), "not a socket");
    assert!(!late_socket_removed(&known, None, "/private/tmp/q", ((1, 60), true), person(501)), "with no places");
    for event in [AuthRename, AuthExchangedata] {
        assert!(late_moves_place(p, event, (gpg, (1, 60), true, false), ("/private/tmp/x", None, false), person(501)), "away: {event:?}");
        assert!(late_moves_place(p, event, ("/private/tmp/f", (1, 2), true, false), (gpg, Some((1, 60)), true), person(501)), "over: {event:?}");
        assert!(late_moves_place(p, event, ("/Users/e2/.gnupg", (1, 3), false, true), ("/private/tmp/y", None, false), person(501)), "folder: {event:?}");
        for euid in system {
            assert!(!late_moves_place(p, event, (gpg, (1, 60), true, false), ("/private/tmp/x", None, false), person(euid)), "{euid}: {event:?}");
        }
        assert!(!late_moves_place(None, event, (gpg, (1, 60), true, false), ("/private/tmp/x", None, false), person(501)), "no places: {event:?}");
    }
    for event in [AuthLink, AuthClone] {
        assert!(!late_moves_place(p, event, (gpg, (1, 60), true, false), ("/private/tmp/x", None, false), person(501)), "{event:?}");
    }
}

/// The restricted listing finds only multiplexers' and SSH agents'
/// listeners: this process's own listening socket is found with
/// its inode in a full listing, not among the servers', and its inode is
/// not read on a volume that is not local. On this Mac the servers'
/// listing, which a session's connect to an unknown socket waits for,
/// finishes well within one helper call's wait.
#[test]
fn the_multiplexer_listing_passes_over_other_programs() {
    let dir = test_folder("listening");
    let path = dir.join("l.sock");
    let _l = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let id = fs::symlink_metadata(&path).map(|m| (m.dev(), m.ino())).unwrap();
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let me = std::process::id() as libc::pid_t;
    let stop = Instant::now() + Duration::from_secs(20);
    let all = listening(uid, 0, stop, Keep::Every, &[]).expect("the listing finishes");
    let mine: Vec<&Bound> = all.iter().filter(|b| b.pid == me && b.path == path.to_string_lossy()).collect();
    assert!(mine.len() == 1 && mine[0].at == Some(id) && mine[0].server.is_none() && !mine[0].agent, "{mine:?}");
    let before = Instant::now();
    let servers = listening(uid, 0, stop, Keep::Servers, &[]).expect("the listing finishes");
    assert!(before.elapsed() < helper::CALL_WAIT, "{:?}", before.elapsed());
    assert!(servers.iter().all(|b| b.pid != me && (b.server.is_some() || b.agent)), "{servers:?}");
    let away = listening(uid, 0, stop, Keep::Every, &[dir.to_string_lossy().into_owned()]).unwrap();
    assert!(away.iter().filter(|b| b.pid == me && b.path == path.to_string_lossy()).all(|b| b.at.is_none()));
    assert!(listening(uid, me as u32, stop, Keep::Every, &[]).unwrap().iter().all(|b| b.pid != me), "guardd's own");
    assert!(server_process(me).is_none());
    let _ = fs::remove_dir_all(&dir);
}

/// R2-4: a real listing asks of each process whether it runs one of
/// Guard's daemons, so this test's own socket, moved out of a slot of a
/// folder taken for Guard's, is still read only where it was bound,
/// since this test is no daemon of Guard's; told it were one, the same
/// listener would be read where it was moved.
#[test]
fn a_real_listing_reads_a_moved_socket_only_for_guards_daemons() {
    let dir = test_folder("listing-slots");
    let folder = dir.to_string_lossy().into_owned();
    let (_moved, id) = sockets::listen(&dir.join("x.sock"), "a", sockets::Reach::Anyone).unwrap();
    let bound = dir.join("slots/a/x.sock").to_string_lossy().into_owned();
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let me = std::process::id() as libc::pid_t;
    let stop = Instant::now() + Duration::from_secs(20);
    assert!(!guard_daemon(me));
    let all = listening_in(uid, 0, stop, Keep::Every, &[], &[&folder]).expect("the listing finishes");
    let mine: Vec<&Bound> = all.iter().filter(|b| b.pid == me && b.path == bound).collect();
    assert!(mine.len() == 1 && mine[0].at.is_none(), "{mine:?}");
    let told = kept_listeners(vec![(me, bound)], 0, stop, Keep::Every, &[], &[&folder], |_| (None, false, true)).expect("in time");
    assert_eq!(told[0].at, Some(id));
    let _ = fs::remove_dir_all(&dir);
}

/// What a listing for the keys' agent costs on the account running this,
/// the same listing `guardd`'s helper makes (`listening`, every multiplexer
/// and SSH agent listening), ten times. Ignored, since its figure is the
/// host's: run with `--ignored` to measure a working account.
#[test]
#[ignore = "a measurement of this host, not a check"]
fn what_a_listing_for_the_keys_agent_costs_here() {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let mut took: Vec<u128> = (0..10)
        .map(|_| {
            let began = Instant::now();
            let found = listing(uid);
            assert!(found.is_some(), "the listing finishes");
            began.elapsed().as_micros()
        })
        .collect();
    took.sort_unstable();
    let found = listing(uid).unwrap_or_default();
    println!(
        "a listing for the keys' agent: {} listeners kept, {} µs at the median, {} µs at least, {} µs at most",
        found.len(),
        took[5],
        took[0],
        took[9]
    );
}

fn listing(uid: u32) -> Option<Vec<Bound>> {
    listening(uid, 0, Instant::now() + Duration::from_secs(20), Keep::Servers, &[])
}

/// R-007 at start: the SSH agents' listing passes over every other
/// program, this test's own and Apple's `sleep` among them, and keeps
/// only agents. What an agent found listening is bound to is noted as an
/// agent socket by its inode, whatever its path, and kept for good once
/// the start-up scan's finds are pinned; one whose inode was not read is
/// not noted. The start-up places list each home's owner's agents once,
/// first of all, before the temporary folders and the homes'.
#[test]
fn an_ssh_agents_socket_found_at_start_is_known_wherever_it_is() {
    let dir = test_folder("agents");
    let path = dir.join("agent.sock");
    let _l = std::os::unix::net::UnixListener::bind(&path).unwrap();
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let me = std::process::id() as libc::pid_t;
    let stop = Instant::now() + Duration::from_secs(20);
    let child = std::process::Command::new("/bin/sleep").arg("30").spawn().unwrap();
    let sleep = child.id() as libc::pid_t;
    let agents = listening(uid, 0, stop, Keep::Agents, &[]).expect("the listing finishes");
    assert!(agents.iter().all(|b| b.agent && b.server.is_none() && b.pid != me), "{agents:?}");
    assert!(!ssh_agent_process(me) && !ssh_agent_process(sleep));
    let mut child = child;
    let _ = child.kill();
    let _ = child.wait();
    // This test's own socket, as an agent's would be found.
    let all = listening(uid, 0, stop, Keep::Every, &[]).expect("the listing finishes");
    let mine = all.into_iter().find(|b| b.pid == me && b.path == path.to_string_lossy()).expect("found");
    let id = mine.at.expect("its inode");
    let agent = Bound { agent: true, ..mine };
    let unread = Bound { pid: me, path: "/Volumes/Away/agent.sock".into(), at: None, server: None, agent: true };
    let other = Bound { pid: me, path: "/private/tmp/other.sock".into(), at: Some((id.0, id.1 + 1)), server: None, agent: false };
    let mut found = Found::default();
    note_agent_listeners(&[agent, unread, other], &mut found, &mut Scan::new(START_SCAN_BUDGET, None));
    assert_eq!(found.files.len(), 1);
    let mut ix = policy::Index::default();
    found.apply(&mut ix, &mut Targets::default());
    ix.pin_noted();
    assert_eq!(ix.lookup(id.0, id.1), Some((policy::AGENT_SOCKET, &*path.to_string_lossy())));
    assert_eq!(ix.lookup(id.0, id.1 + 1), None);
    for n in 0..(policy::MAX_KNOWN as u64 + 1) {
        ix.note(9, n, policy::AWS, "/Users/e2/.aws/credentials");
    }
    assert_eq!(ix.lookup(id.0, id.1).map(|(p, _)| p), Some(policy::AGENT_SOCKET), "never forgotten");
    // The start-up scan's place for this user's agents, run for real:
    // whatever agents it finds are noted as agent sockets, this test's
    // own socket is not among them, and it finishes within its time.
    let mut found = Found::default();
    let mut scan = Scan::new(START_SCAN_BUDGET, Some(stop));
    let place = Place { path: dir.clone(), owner: Some(uid), what: PlaceKind::Agents };
    scan_place(&place, &mut found, &mut scan);
    assert!(!scan.cut_short);
    assert!(found.files.iter().all(|(_, _, p, _)| *p == policy::AGENT_SOCKET), "{:?}", found.files);
    assert!(!found.files.iter().any(|(d, i, _, _)| (*d, *i) == id));
    let mut scan = Scan::new(START_SCAN_BUDGET, Some(Instant::now()));
    scan_place(&place, &mut Found::default(), &mut scan);
    assert!(scan.cut_short, "out of time");
    // The agents' own share of the time, past while the scan's is not.
    let mut scan = Scan { agents_until: Some(Instant::now()), ..Scan::new(START_SCAN_BUDGET, Some(stop)) };
    scan_place(&place, &mut Found::default(), &mut scan);
    assert!(scan.cut_short, "out of the agents' time");
    // Every agents' place comes first of all, before any other.
    let places = home_places();
    let agents: Vec<usize> = places.iter().enumerate().filter(|(_, p)| p.what == PlaceKind::Agents).map(|(n, _)| n).collect();
    assert_eq!(agents, (0..agents.len()).collect::<Vec<_>>(), "{:?}", places.iter().take(agents.len() + 1).collect::<Vec<_>>());
    let owners: HashSet<Option<u32>> = places.iter().filter(|p| p.what == PlaceKind::Agents).map(|p| p.owner).collect();
    assert_eq!(owners.len(), agents.len(), "each owner once");
    let _ = fs::remove_dir_all(&dir);
}

/// C-20's call sites, each failing without its
/// arm. A key an `IdentityFile` line names is reached by its file under
/// another name by an unlink, a truncate and a copy, as the key; a
/// session's `dscl` read of a whole record is refused as root and not
/// otherwise, by the exec's own token (C-25); and root's home is in the
/// start-up scan (C-21).
#[test]
fn identity_keys_root_and_roots_home_reach_their_call_sites() {
    use EventKind::{AuthCopyfile, AuthTruncate, AuthUnlink};
    let mut ix = policy::Index::default();
    ix.add_identity_key("/Users/e2/keys/deploy", Some((1, 7)), "/Users/e2");
    for event in [AuthUnlink, AuthTruncate, AuthCopyfile] {
        let (p, alias, _) = reached(&mut ix, event, "/Users/e2/w/other", (1, 7));
        assert_eq!((p, alias.as_deref()), (Some(policy::SSH), Some("/Users/e2/keys/deploy")), "{event:?}");
        let (p, alias, _) = reached(&mut ix, event, "/Users/e2/keys/deploy", (5, 5));
        assert_eq!((p, alias), (Some(policy::SSH), None), "{event:?} at its own path");
    }
    assert_eq!(copy_source_known(&mut ix, "/Users/e2/w/other", (1, 7)), (Some(policy::SSH), Some("/Users/e2/keys/deploy".to_owned())));
    // The folder above it, moved late, refused only to a
    // known session; the developer's move goes through.
    let folder = (("/Users/e2/keys", (1, 70)), ("/Users/e2/keys-old", None));
    assert!(late_move_refused(&mut Some(&mut ix), folder.0, folder.1, true, &|| true));
    assert!(!late_move_refused(&mut Some(&mut ix), folder.0, folder.1, true, &|| false));
    assert_eq!(copy_source_known(&mut ix, "/Users/e2/w/plain", (9, 9)), (None, None));
    let tag = session(model::AgentKind::ClaudeCode, "1.1");
    let read = record::Args { kept: ["dscl", ".", "-read", "/Users/e2"].iter().map(|s| (*s).to_owned()).collect(), whole: true };
    let exec = |euid: u32| Exec {
        token: model::ProcessToken { users: model::Users { euid, ..Default::default() }, ..Default::default() },
        prior_token: None,
        parent_token: None,
        path: "/usr/bin/dscl",
        signing_id: Some("com.apple.dscl"),
        team_id: None,
        npm_lifecycle_event: None,
        build_env: None,
        script: None,
        real_script: None,
        dyld_env: false,
        platform: true,
        file: None,
    };
    let dscl = crate::accounts::tool("/usr/bin/dscl", Some("com.apple.dscl"), true).unwrap();
    assert_eq!(account_decision(dscl, &read, &exec(0), &tag).would, Verdict::Deny, "as root");
    assert_eq!(account_decision(dscl, &read, &exec(501), &tag).would, Verdict::Allow, "as the developer");
    let places = home_places();
    let root = Path::new(ROOT_HOME);
    assert!(places.iter().any(|p| p.path == root.join(".ssh") && p.what == PlaceKind::Folder), "root's .ssh");
    assert!(places.iter().any(|p| p.path == root && p.what == PlaceKind::Planted), "root's home");
}

/// A store's passwords are noted, and its git history is not entered.
#[test]
fn a_scan_of_a_password_store_leaves_its_git_history() {
    for (dir, history) in [
        (".password-store/.git", true),
        (".password-store/.GIT", true),
        (".passage/store/.git", true),
        (".local/share/gopass/stores/root/.git", true),
        (".password-store/email", false),
        (".ssh/.git", false),
        (".aws/.git", false),
        ("work/.git", false),
    ] {
        assert_eq!(policy::store_history(&format!("/Users/e2/{dir}")), history, "{dir}");
    }
    for scan in ["fn scan_folder(", "fn note_clones("] {
        assert!(body_of(include_str!("../es.rs"), scan).contains("is_some_and(policy::store_history) && !scan.skips(&path)"), "{scan}");
    }
}

/// A file from before under the name OpenSSH gives a new `known_hosts` is
/// noted as a key, and stays one where its removal and its copy are judged;
/// one made since is none.
#[test]
fn a_file_from_before_under_a_new_known_hosts_name_is_a_key() {
    assert!(body_of(include_str!("../es.rs"), "fn scan_folder(").contains("known_by_inode(s).or_else(|| policy::left_known_hosts(policy::Platform::HOST, s))"));
    let at = "/Users/e2/.ssh/known_hosts.AbCdEf1234";
    let mut ix = policy::Index::default();
    ix.note(1, 7, policy::left_known_hosts(policy::Platform::MacOs, at).unwrap(), at);
    for (ino, key) in [(7, true), (8, false)] {
        let id = (1, ino);
        assert_eq!(reached(&mut ix, EventKind::AuthUnlink, at, id).0.is_some(), key, "{ino}");
        assert_eq!(copy_source_known(&mut ix, at, id).0.is_some(), key, "{ino}");
        assert_eq!(late_removal_refused(&mut Some(&mut ix), at, id, &|| true), key, "{ino}");
    }
}

/// Each file and folder the start-up scan looks at in a home is one the
/// rules protect, so none is noted by mistake or left out of the rules.
#[test]
fn the_start_up_scans_home_places_are_protected_places() {
    for f in HOME_FILES {
        assert!(policy::protected(&format!("/Users/e2/{f}")).is_some(), "{f}");
    }
    for f in HOME_FOLDERS.iter().chain(&policy::LARGE_STORES) {
        assert!(policy::holds_protected(&format!("/Users/e2/{f}")).is_some(), "{f}");
    }
    let places = home_places();
    let last = &places[places.len() - policy::LARGE_STORES.len()..];
    assert!(last.iter().zip(policy::LARGE_STORES).all(|(p, f)| p.path.ends_with(f)), "the large stores come last");
}

/// The start-up scan's places for the password managers' tools and the
/// mail tools, each named here, so that none is lost from the lists.
#[test]
fn the_start_up_scan_looks_at_each_password_and_mail_tool() {
    let places = home_places();
    for (f, what) in [
        (".password-store", PlaceKind::Folder),
        (".passage/store", PlaceKind::Folder),
        (".local/share/gopass/stores", PlaceKind::Folder),
        (".local/share/lpass", PlaceKind::Folder),
        (".config/gopass/age", PlaceKind::Folder),
        (".passage/identities", PlaceKind::File),
        (".lpass", PlaceKind::Folder),
        ("Library/Application Support/Bitwarden CLI/data.json", PlaceKind::File),
        (".muttrc", PlaceKind::File),
        (".mutt/muttrc", PlaceKind::File),
        (".config/mutt/muttrc", PlaceKind::File),
        (".neomuttrc", PlaceKind::File),
        (".neomutt/neomuttrc", PlaceKind::File),
        (".config/neomutt/neomuttrc", PlaceKind::File),
        (".msmtprc", PlaceKind::File),
        (".config/msmtp/config", PlaceKind::File),
        (".mbsyncrc", PlaceKind::File),
        (".config/isyncrc", PlaceKind::File),
        (".offlineimaprc", PlaceKind::File),
        (".config/offlineimap/config", PlaceKind::File),
        (".fetchmailrc", PlaceKind::File),
    ] {
        let at = Path::new(ROOT_HOME).join(f);
        assert!(places.iter().any(|p| p.path == at && p.what == what), "{f}");
    }
}

/// A password store is protected by its own path, and its files are still
/// noted when it moves or is cloned, so that the copy is known; a mail
/// store's are not.
#[test]
fn a_folder_protected_by_its_own_path_still_has_its_files_noted() {
    for f in [".password-store", ".password-store/work", ".passage", ".local/share/gopass/stores", ".aws/sso", ".aws", "work", ""] {
        assert!(notes_files_in(&format!("/Users/e2/{f}")), "{f}");
    }
    for f in ["Library/Messages", "Library/Mail/V10/x.mbox"] {
        assert!(!notes_files_in(&format!("/Users/e2/{f}")), "{f}");
    }
    let es = include_str!("../es.rs");
    let moved = body_of(es, "fn on_move(");
    assert_eq!(moved.matches("notes_files_in(&src_as)").count(), 2, "the move's scan and the clone expected");
    assert!(moved.contains("ix.note(dev, ino, p, &src_as);\n        }\n        if let Some((found, short)) = inside {"), "the folder and its files are both noted");
    let cloned = body_of(es, "fn on_clone_done(");
    assert!(cloned.contains("    if !is_folder(&source) {\n        return;\n    }\n") && cloned.contains("cloned_from(&src, known.map(|(_, at)| at))"));
    let from = |src: &str, at: Option<&str>| cloned_from(src, at.map(str::to_owned));
    let store = "/Users/e2/.password-store".to_owned();
    assert_eq!(from(&store, Some(&store)), Some(store.clone()), "known by its own path");
    assert_eq!(from("/Users/e2/old", Some(&store)), Some(store.clone()), "moved since");
    assert_eq!(from("/Users/e2/.aws", None), Some("/Users/e2/.aws".to_owned()), "holding credentials, not one itself");
    assert_eq!(from("/Users/e2/work", None), None);
    assert_eq!(from("/Users/e2/Library/Messages", None), None, "one of many");

    let dir = test_folder("store-copy");
    for f in ["email/work.gpg", ".git/objects/ab/cdef", ".gpg-id"] {
        fs::create_dir_all(dir.join(f).parent().unwrap()).unwrap();
        fs::write(dir.join(f), "decoy").unwrap();
    }
    let copied = |original: &str| {
        let mut ix = policy::Index::default();
        let mut found = Found::default();
        note_clones(&dir, Path::new(original), &mut found, &mut Scan::new(100, None), 0);
        found.apply(&mut ix, &mut Targets::default());
        let known = |f: &str| fs::metadata(dir.join(f)).ok().and_then(|m| ix.lookup(m.dev(), m.ino()).map(|(_, at)| at.to_owned()));
        (known("email/work.gpg"), known(".git/objects/ab/cdef"))
    };
    assert_eq!(copied("/Users/e2/.password-store"), (Some("/Users/e2/.password-store/email/work.gpg".to_owned()), None), "its git history is passed over");
    let (_, history) = copied("/Users/e2/.ssh");
    assert!(history.is_some(), "only a store's git history is passed over");
    let _ = fs::remove_dir_all(&dir);
}

/// A session's folders in a temporary folder cannot use up the start-up
/// scan. At most `START_TEMP_FOLDERS` are taken as places, from among the
/// first `START_TEMP_ENTRIES` entries, and all of them together take at
/// most `START_TEMP_SCAN_ENTRIES` of its entries, however many files a
/// session leaves in one; and opening a folder takes one of the scan's
/// entries, so many empty folders spend its entries, not only its time.
#[test]
fn a_sessions_temporary_folders_cannot_use_up_the_start_up_scan() {
    let dir = test_folder("temps");
    for n in 0..(START_TEMP_FOLDERS + 20) {
        fs::create_dir(dir.join(format!("ssh-{n}"))).unwrap();
    }
    fs::create_dir(dir.join("com.apple.launchd.x")).unwrap();
    fs::create_dir(dir.join("other")).unwrap();
    let top = dir.to_string_lossy().into_owned();
    let places = temp_places(&[&top]);
    assert_eq!(places.len(), START_TEMP_FOLDERS);
    assert!(places.iter().all(|p| p.what == PlaceKind::Temp && p.owner.is_none()));
    assert!(places.iter().all(|p| p.path.file_name().is_some_and(|n| n.to_string_lossy() != "other")));
    // A temporary folder's files take only the temporary folders' share.
    for n in 0..(START_TEMP_SCAN_ENTRIES + 50) {
        fs::write(dir.join(format!("ssh-0/f{n}")), "").unwrap();
    }
    let full = Place { path: dir.join("ssh-0"), owner: None, what: PlaceKind::Temp };
    let mut scan = Scan::new(START_SCAN_BUDGET, None);
    scan_place(&full, &mut Found::default(), &mut scan);
    assert!(scan.cut_short);
    assert_eq!((scan.temp_entries, scan.entries), (0, START_SCAN_BUDGET - START_TEMP_SCAN_ENTRIES));
    scan_place(&Place { path: dir.join("ssh-1"), ..full.clone() }, &mut Found::default(), &mut scan);
    assert_eq!(scan.entries, START_SCAN_BUDGET - START_TEMP_SCAN_ENTRIES, "the next takes none of the rest");
    let mut scan = Scan::new(START_SCAN_BUDGET, None);
    scan_place(&Place { path: dir.join("ssh-1"), ..full.clone() }, &mut Found::default(), &mut scan);
    assert_eq!((scan.temp_entries, scan.entries, scan.cut_short), (START_TEMP_SCAN_ENTRIES - 1, START_SCAN_BUDGET - 1, false));
    fs::remove_dir_all(dir.join("ssh-0")).unwrap();
    // Each empty folder opened takes an entry: a scan of 30 entries
    // stops among them, cut short, with nothing left.
    let mut scan = Scan::new(30, None);
    scan_folder(&dir, &mut Found::default(), &mut scan, 0);
    assert!(scan.cut_short && scan.entries == 0);
    // A folder alone takes one; one it cannot open takes one too.
    let mut scan = Scan::new(5, None);
    scan_folder(&dir.join("other"), &mut Found::default(), &mut scan, 0);
    scan_folder(&dir.join("absent"), &mut Found::default(), &mut scan, 0);
    assert_eq!((scan.entries, scan.cut_short), (3, false));
    let _ = fs::remove_dir_all(&dir);
}

/// The start-up listing tells each process's program once, however many
/// sockets it listens on, notes at most `AGENT_SOCKETS_PER_PROCESS` sockets
/// of any one agent, and stops, cut short, once the agents' own share or
/// the scan's entries are spent.
#[test]
fn the_start_up_listing_tells_each_process_once_and_notes_a_bounded_number() {
    let found: Vec<(libc::pid_t, String)> =
        (0..10).map(|n| (70, format!("/private/tmp/a{n}.sock"))).chain([(71, "/private/tmp/b.sock".into()), (72, "/private/tmp/c.sock".into())]).collect();
    let mut asked: Vec<libc::pid_t> = Vec::new();
    let stop = Instant::now() + Duration::from_secs(20);
    let kept = kept_listeners(found, 72, stop, Keep::Agents, &[], &[], |pid| {
        asked.push(pid);
        (None, pid == 70, false)
    })
    .expect("in time");
    assert_eq!(asked, [70, 71], "once each, and never its own");
    assert_eq!(kept.len(), 10);
    let bound = |pid, n: u64| Bound { pid, path: format!("/Users/e2/s{n}.sock"), at: Some((1, n)), server: None, agent: true };
    let many: Vec<Bound> = (0..10).map(|n| bound(70, n)).chain((10..12).map(|n| bound(71, n))).collect();
    let mut found = Found::default();
    let mut scan = Scan::new(100, None);
    note_agent_listeners(&many, &mut found, &mut scan);
    assert_eq!(found.files.len(), AGENT_SOCKETS_PER_PROCESS + 2, "a few of the one, both of the other");
    assert!(!scan.cut_short);
    assert_eq!((scan.entries, scan.agent_sockets), (100 - found.files.len(), START_AGENT_SOCKETS - found.files.len()));
    // The agents' share spent: cut short.
    let mut found = Found::default();
    let mut scan = Scan { agent_sockets: 3, ..Scan::new(100, None) };
    note_agent_listeners(&many, &mut found, &mut scan);
    assert_eq!((found.files.len(), scan.cut_short), (3, true));
    // The scan's entries spent: cut short.
    let mut found = Found::default();
    let mut scan = Scan::new(2, None);
    note_agent_listeners(&many, &mut found, &mut scan);
    assert_eq!((found.files.len(), scan.cut_short), (2, true));
    assert!(kept_listeners(Vec::new(), 0, Instant::now(), Keep::Every, &[], &[], |_| (None, false, false)).is_some());
    let late = vec![(70, "/x".to_owned())];
    assert!(kept_listeners(late, 0, Instant::now(), Keep::Every, &[], &[], |_| (None, false, false)).is_none(), "out of time");
}

/// A process's descriptors are read whole however many it has, the kernel
/// asked first for the room it needs; one that cannot be read whole is said
/// to be so, and the whole listing is then unsure, never "nobody listens".
/// This test process opens more than 2,048 descriptors, and its
/// listening socket among them is still found.
#[test]
fn a_process_with_many_descriptors_is_read_whole_or_said_to_be_unread() {
    let dir = test_folder("fds");
    let me = std::process::id() as libc::pid_t;
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let size = size_of::<libc::proc_fdinfo>();
    let mut fds = Vec::new();
    assert!(socket_fds(me, &mut fds, MOST_FDS));
    // SAFETY: a null buffer of no size asks only for the room needed.
    let needed = unsafe { libc::proc_pidinfo(me, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    assert!(usize::try_from(needed).is_ok_and(|n| n / size >= fds.len()), "{needed}");
    assert!(!socket_fds(me, &mut fds, 16) && fds.is_empty(), "past `most`: said to be unread");
    let stop = Instant::now() + Duration::from_secs(20);
    assert_eq!(unix_listeners_within(uid, stop, 16), None, "unsure, not empty");
    // Raise this process's own soft limit if it is below what is needed.
    let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `lim` is a writable rlimit.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } == 0;
    let want: libc::rlim_t = 4096;
    if read && lim.rlim_cur < want && lim.rlim_max >= want {
        let raised = libc::rlimit { rlim_cur: want, rlim_max: lim.rlim_max };
        // SAFETY: `raised` is a valid rlimit, within the hard limit.
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) };
    }
    let file = fs::File::create(dir.join("f")).unwrap();
    let held: Vec<fs::File> = (0..2100).map_while(|_| file.try_clone().ok()).collect();
    assert_eq!(held.len(), 2100, "descriptors to hold, under a soft limit of {}", lim.rlim_cur);
    let path = dir.join("l.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let found = unix_listeners(uid, stop).expect("read whole");
    drop(held);
    drop(listener);
    assert!(found.iter().any(|(p, s)| *p == me && *s == path.to_string_lossy()), "found past 2,048 descriptors");
    let _ = fs::remove_dir_all(&dir);
}

/// R-007 when a socket is bound: an SSH agent's, by its maker anywhere
/// or by a path an agent socket has, is noted as an agent socket by its
/// inode, and a connect or move of it is then judged as one of an agent
/// socket at a known path is; with no inode read in time it is expected
/// by its path, the strict answer. A multiplexer's is noted as R-016's
/// alone, and any other socket not at all.
#[test]
fn an_ssh_agents_socket_is_noted_as_one_when_it_is_bound() {
    let apple = "/usr/bin/ssh-agent";
    let custom = "/Users/e2/agents/work.sock";
    let kind = bound_kind;
    assert_eq!(kind(custom, apple, Some(policy::SSH_AGENT_ID), true), SocketKind { terminal: None, agent: true });
    assert_eq!(kind(custom, "/private/tmp/copy", Some(policy::SSH_AGENT_ID), true), SocketKind { terminal: None, agent: true });
    assert!(kind(custom, "/opt/homebrew/Cellar/openssh/10.2p1/bin/ssh-agent", None, false).agent);
    let launchd = kind("/private/var/run/com.apple.launchd.x/Listeners", "/sbin/launchd", Some("com.apple.xpc.launchd"), true);
    assert_eq!(launchd, SocketKind { terminal: None, agent: true }, "by its path");
    assert_eq!(kind(custom, "/opt/homebrew/bin/tmux", Some("tmux"), false), SocketKind { terminal: Some(policy::outside::Server::Multiplexer), agent: false });
    assert_eq!(kind(custom, "/usr/bin/python3", Some("com.apple.python3"), true), SocketKind::default());
    assert_eq!(kind(custom, "/private/tmp/copy", Some(policy::SSH_AGENT_ID), false), SocketKind::default(), "an ad hoc claim");
    let index = Mutex::new(policy::Index::default());
    let servers = Mutex::new(policy::outside::Servers::default());
    let agent = SocketKind { terminal: None, agent: true };
    let by = |session: Option<&'static str>, pid: u32| Binder { session, root: session, process: (pid, 1), euid: 501 };
    note_bound(&index, &servers, custom, Some((1, 50)), agent, by(None, 70));
    note_bound(&index, &servers, "/Users/e2/work/app/a.sock", Some((1, 51)), agent, by(Some("2.2"), 80));
    note_bound(&index, &servers, "/Users/e2/late.sock", None, agent, by(None, 71));
    note_bound(&index, &servers, "/private/tmp/t.sock", Some((1, 52)), SocketKind { terminal: Some(policy::outside::Server::Multiplexer), agent: false }, by(None, 72));
    note_bound(&index, &servers, "/private/tmp/p.sock", Some((1, 53)), SocketKind::default(), by(None, 73));
    let session = session(model::AgentKind::ClaudeCode, "2.2");
    let cs = vec![policy::Consumer::parse("ssh:platform:com.apple.ssh").unwrap()];
    let ssh_add = policy::Code { signing_id: Some("com.apple.ssh-add"), platform: true, cs_flags: policy::CS_VALID, ..NONE };
    let ssh = policy::Code { signing_id: Some("com.apple.ssh"), platform: true, cs_flags: policy::CS_VALID, ..NONE };
    let at_known_path = policy::agent_socket("/Users/e2/.ssh/agent/s.1");
    for (id, path) in [((1, 50), custom), ((1, 51), "/Users/e2/work/app/a.sock"), ((7, 7), "/Users/e2/late.sock")] {
        let (p, _) = lock(&index).recognise(id.0, id.1, path).expect("known as an agent socket");
        for (who, code) in [(Some(&session), &ssh_add), (Some(&session), &ssh), (None, &ssh_add)] {
            assert_eq!(policy::decide_connect(Some(p), who, code, &cs), policy::decide_connect(at_known_path, who, code, &cs), "{path}");
        }
        assert_eq!(policy::decide_connect(Some(p), Some(&session), &ssh_add, &cs).rule, Some("R-007"));
        let d = policy::decide_rename_known((path, Some(p)), ("/private/tmp/x", None), false, Some(&session), &ssh_add, &cs);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-007")), "{path}");
        // Late, by inode alone.
        let mut ix = lock(&index);
        let ix = &mut Some(&mut *ix);
        assert!(late_file_refused(ix, "/private/tmp/x", id, policy::guarded, &|| false), "late connect: {path}");
        assert!(late_move_refused(ix, ("/private/tmp/x", id), ("/private/tmp/y", None), false, &|| true), "late move: {path}");
        assert!(late_removal_refused(ix, "/private/tmp/x", id, &|| false), "late unlink: {path}");
    }
    assert_eq!(lock(&index).lookup(1, 52), None, "a multiplexer's is R-016's");
    assert_eq!(lock(&servers).maker(1, 52), Some(None));
    assert_eq!((lock(&index).lookup(1, 53), lock(&servers).maker(1, 53)), (None, None));
    assert_eq!(lock(&servers).maker(1, 50), None, "an agent's is no multiplexer's");
    // The record names the socket's bound path only when reached by
    // another name.
    assert_eq!(another_name(custom.to_owned(), "/USERS/e2/agents/./work.sock"), None);
    assert_eq!(another_name(custom.to_owned(), "/private/tmp/x").as_deref(), Some(custom));
}

/// R-016 beyond multiplexers: a socket `ssh`, Neovim or Emacs binds is
/// theirs wherever it is, by the program, before any multiplexer's path;
/// noted with what made it, and a connect or move of it from a session
/// then judged as a multiplexer's is, the session's own let through. An
/// `ssh` master's stays known after the process that bound it ends.
#[test]
fn a_socket_ssh_neovim_or_emacs_binds_is_r016s_wherever_it_is() {
    use policy::outside::Server;
    let kind = bound_kind;
    let cm = "/Users/e2/.ssh/cm-host.AbCdEfGh12345678";
    assert_eq!(kind(cm, "/usr/bin/ssh", Some("com.apple.ssh"), true).terminal, Some(Server::SshMaster));
    assert_eq!(kind("/private/tmp/tmux-501/x", "/usr/bin/ssh", Some("com.apple.ssh"), true).terminal, Some(Server::SshMaster), "the program first");
    let nvim = "/private/var/folders/xy/abc/T/nvim.e2/Kq3x9Z/nvim.4242.0";
    assert_eq!(kind(nvim, "/opt/homebrew/Cellar/neovim/0.11.0/bin/nvim", Some("nvim"), false).terminal, Some(Server::Neovim));
    let emacs = "/private/var/folders/xy/abc/T/emacs501/server";
    assert_eq!(kind(emacs, "/opt/homebrew/Cellar/emacs/30.1/bin/emacs-30.1", None, false).terminal, Some(Server::Emacs));
    assert_eq!(kind("/private/tmp/tmux-501/x", "/usr/bin/perl", Some("com.apple.perl"), true).terminal, Some(Server::Multiplexer));
    assert_eq!(kind(cm, "/usr/bin/ssh-agent", Some(policy::SSH_AGENT_ID), true), SocketKind { terminal: None, agent: true });
    let index = Mutex::new(policy::Index::default());
    let servers = Mutex::new(policy::outside::Servers::default());
    let by = |session: Option<&'static str>, pid: u32| Binder { session, root: session, process: (pid, 1), euid: 501 };
    let as_kind = |k| SocketKind { terminal: Some(k), agent: false };
    note_bound(&index, &servers, cm, Some((1, 60)), as_kind(Server::SshMaster), by(None, 70));
    note_bound(&index, &servers, nvim, Some((1, 61)), as_kind(Server::Neovim), by(None, 71));
    note_bound(&index, &servers, emacs, Some((1, 62)), as_kind(Server::Emacs), by(Some("2.2"), 72));
    let s = lock(&servers);
    assert_eq!((s.kind(1, 60), s.kind(1, 61), s.kind(1, 62)), (Some(Server::SshMaster), Some(Server::Neovim), Some(Server::Emacs)));
    assert_eq!(lock(&index).lookup(1, 60), None, "no agent socket");
    let me = session(model::AgentKind::ClaudeCode, "2.2");
    for (ino, refused) in [(60, true), (61, true), (62, false)] {
        let maker = s.maker(1, ino).map(|m| m.map(str::to_owned)).expect("known");
        let d = policy::outside::decide_connect(true, Some(&me), maker.as_deref());
        assert_eq!(d.would == Verdict::Deny, refused, "{ino}");
        assert_eq!(maker_refused(EventKind::AuthUnlink, &Maker::Known(maker.clone()), &me).is_some(), refused, "{ino}");
        assert_eq!(maker_refused(EventKind::AuthRename, &Maker::Known(maker), &me).is_some(), refused, "{ino}");
    }
    drop(s);
    // The process that bound the master's socket ends, as with
    // ControlPersist: the socket is still known, and refused late too.
    lock(&servers).ended((70, 1));
    lock(&servers).ended((71, 1));
    assert_eq!(lock(&servers).maker(1, 60), Some(None));
    assert_eq!(lock(&servers).maker(1, 61), None, "Neovim's is forgotten with its server");
    let known = |(dev, ino): (u64, u64)| lock(&servers).maker(dev, ino).is_some();
    assert!(late_socket_removed(&known, None, "/Users/e2/.ssh/cm-host", ((1, 60), true), true));
    assert!(late_moves_terminal(&known, EventKind::AuthRename, ("/Users/e2/.ssh/cm-host", (1, 60), true, false), ("/tmp/x", None, None)));
}

/// The real Neovim and Emacs as installed on macOS 26 and 27: a socket
/// Homebrew's `nvim` binds, whichever build's ad hoc identifier
/// it carries, or Emacs.app's `Emacs-arm64-11` binds, is R-016's, and
/// `emacsclient`'s none. The developer's server is kept as made outside
/// every session; a session's own program of the same name and
/// identifier makes only the session's own socket its own, so the
/// developer's stays refused to that session, and the session's own to
/// any other.
#[test]
fn the_real_editors_sockets_are_r016s_and_a_namesake_makes_only_its_own() {
    use policy::outside::Server;
    let nvim = "/opt/homebrew/Cellar/neovim/0.12.6/bin/nvim";
    let emacs = "/Applications/Emacs.app/Contents/MacOS/Emacs-arm64-11";
    let at = "/private/var/folders/xy/abc/T/emacs501/server";
    for id in ["nvim-5555494441c708c7a4c93b4f91ccb16909a4a743", "nvim-55554944dd7e4caa12203768bd88ae0697d12f55"] {
        assert_eq!(bound_kind(at, nvim, Some(id), false).terminal, Some(Server::Neovim), "{id}");
        assert_eq!(bound_kind(at, "/private/tmp/copy", Some(id), false), SocketKind::default(), "{id} alone");
    }
    assert_eq!(bound_kind(at, emacs, Some("Emacs-arm64-11"), false).terminal, Some(Server::Emacs));
    let client = "/Applications/Emacs.app/Contents/MacOS/bin-arm64-11/emacsclient";
    assert_eq!(bound_kind(at, client, Some("emacsclient"), false), SocketKind::default());
    let index = Mutex::new(policy::Index::default());
    let servers = Mutex::new(policy::outside::Servers::default());
    let by = |session: Option<&'static str>, pid: u32| Binder { session, root: session, process: (pid, 1), euid: 501 };
    let theirs = "/Users/e2/work/emacs-copy/server";
    let namesake = bound_kind(theirs, "/Users/e2/work/bin/Emacs-arm64-11", Some("Emacs-arm64-11"), false);
    assert_eq!(namesake.terminal, Some(Server::Emacs));
    note_bound(&index, &servers, at, Some((1, 64)), bound_kind(at, emacs, Some("Emacs-arm64-11"), false), by(None, 74));
    note_bound(&index, &servers, theirs, Some((1, 65)), namesake, by(Some("2.2"), 75));
    let maker = |ino| lock(&servers).maker(1, ino).map(|m| m.map(str::to_owned));
    assert_eq!(maker(64), Some(None), "the developer's, outside every session");
    assert_eq!(maker(65), Some(Some("2.2".to_owned())), "the session's own");
    let me = session(model::AgentKind::ClaudeCode, "2.2");
    let other = session(model::AgentKind::ClaudeCode, "3.3");
    let refused = |tag: &AgentTag, ino| policy::outside::decide_connect(true, Some(tag), maker(ino).flatten().as_deref()).would == Verdict::Deny;
    assert!(refused(&me, 64), "the developer's Emacs, to the session");
    assert!(!refused(&me, 65), "the session's own");
    assert!(refused(&other, 65), "a session's own, to another");
}

/// An `ssh` master links its control socket from the name it bound to
/// its `ControlPath` (`mux.c`): the link's own message carries the
/// socket's inode, which is noted as the master's, so a master whose
/// bind was read too late, after the first name was removed, is still
/// known. Only a server's program's link of a socket R-016 does not yet
/// know is noted; a session's only where its linker is shown to listen
/// on the socket at the link's source, so a session's link cannot make
/// another's socket its own.
#[test]
fn a_socket_an_ssh_master_links_is_noted_as_the_masters() {
    use policy::outside::Server;
    let servers = Mutex::new(policy::outside::Servers::default());
    let unasked = || -> Option<bool> { panic!("asked only for a session's link") };
    assert!(note_linked(&servers, Some(Server::SshMaster), ((1, 80), true), (None, (90, 1)), unasked));
    let known = |ino| {
        let s = lock(&servers);
        (s.maker(1, ino).map(|m| m.map(str::to_owned)), s.kind(1, ino))
    };
    assert_eq!(known(80), (Some(None), Some(Server::SshMaster)));
    assert!(note_linked(&servers, Some(Server::SshMaster), ((1, 81), true), (Some("2.2"), (91, 1)), || Some(true)));
    assert_eq!(known(81).0, Some(Some("2.2".to_owned())), "a session's own master, its linker listening there");
    for (ino, listens) in [(84, Some(false)), (85, None)] {
        assert!(!note_linked(&servers, Some(Server::SshMaster), ((1, ino), true), (Some("2.2"), (91, 1)), move || listens));
        assert_eq!(known(ino), (None, None), "{listens:?}: not shown to be its own");
    }
    // Known already: left as it is.
    assert!(!note_linked(&servers, Some(Server::SshMaster), ((1, 80), true), (Some("3.3"), (92, 1)), || Some(true)));
    assert_eq!(known(80).0, Some(None));
    // Not a socket, or not a server's program.
    assert!(!note_linked(&servers, Some(Server::SshMaster), ((1, 82), false), (None, (90, 1)), unasked));
    assert!(!note_linked(&servers, None, ((1, 83), true), (None, (93, 1)), unasked));
    assert_eq!((known(82), known(83)), ((None, None), (None, None)));
    // The binder's end does not forget it.
    lock(&servers).ended((90, 1));
    assert_eq!(known(80).0, Some(None));
}

/// R-016's entry goes when its socket's last name is removed, or a file
/// renamed over it; another name's removal, as `ssh`'s of its first name,
/// leaves it.
#[test]
fn a_servers_entry_goes_with_its_sockets_last_name() {
    use policy::outside::Server;
    let mut servers = policy::outside::Servers::default();
    servers.bound_as(1, 80, None, (90, 1), Server::SshMaster);
    servers.bound_as(1, 81, None, (91, 1), Server::Emacs);
    servers_changed(&mut servers, EventKind::AuthUnlink, ((1, 80), true, true), (None, false));
    assert_eq!(servers.maker(1, 80), Some(None), "its first name, with its ControlPath still");
    servers_changed(&mut servers, EventKind::AuthUnlink, ((1, 80), false, false), (None, false));
    assert_eq!(servers.maker(1, 80), Some(None), "not a socket");
    servers_changed(&mut servers, EventKind::AuthUnlink, ((1, 80), true, false), (None, false));
    assert_eq!(servers.maker(1, 80), None, "its last name");
    servers_changed(&mut servers, EventKind::AuthRename, ((2, 1), false, false), (Some((1, 81)), true));
    assert_eq!(servers.maker(1, 81), None, "renamed over");
    servers.bound_as(1, 82, None, (92, 1), Server::Neovim);
    servers_changed(&mut servers, EventKind::AuthLink, ((2, 1), true, false), (Some((1, 82)), true));
    servers_changed(&mut servers, EventKind::AuthExchangedata, ((2, 1), true, false), (Some((1, 82)), true));
    assert_eq!(servers.maker(1, 82), Some(None), "a link and an exchange remove nothing");
}

/// A master is read at its `ControlPath` whatever stands at the name it
/// bound, so a socket a session binds there hides nothing; and a session's
/// listener found through such a first name never makes a socket its own.
/// Listeners of two sessions and none outside note nothing outside every
/// session.
#[test]
fn a_master_is_read_at_its_control_path_whatever_stands_at_its_first_name() {
    use policy::outside::{Heard, Listener, Server};
    let dir = test_folder("squat");
    let cp = dir.join("cm");
    let first = format!("{}.AbCdEfGh12345678", cp.to_string_lossy());
    let master_sock = std::os::unix::net::UnixListener::bind(&first).unwrap();
    fs::hard_link(&first, &cp).unwrap();
    fs::remove_file(&first).unwrap();
    let real = fs::symlink_metadata(&cp).map(|m| (m.dev(), m.ino())).unwrap();
    let _squat = std::os::unix::net::UnixListener::bind(&first).unwrap();
    let stop = Instant::now() + Duration::from_secs(20);
    let kept = kept_listeners(vec![(70, first.clone())], 0, stop, Keep::Servers, &[], &[], |_| (Some(Server::SshMaster), false, false)).expect("in time");
    assert_eq!(kept[0].at, Some(real), "read at its ControlPath, not at the socket on its first name");
    let cp = cp.to_string_lossy().into_owned();
    let dev = Listener { bound: first.clone(), at: kept[0].at, session: None, server: Some(Server::SshMaster), process: Some((70, 1)), agent: false, root: None };
    let fake = Listener { bound: format!("{cp}.ZZZZZZZZZZZZZZZZ"), session: Some("9.9".into()), root: Some("9.9".into()), process: Some((80, 1)), ..dev.clone() };
    let servers = Mutex::new(policy::outside::Servers::default());
    assert_eq!(judge_elsewhere(&servers, &cp, real, || Some(vec![dev.clone(), fake.clone()])), Heard::Server(None));
    assert_eq!(lock(&servers).maker(real.0, real.1), Some(None), "the developer's");
    // The developer's master unlisted: the session's listener alone is no
    // proof the socket is the session's.
    let alone = Mutex::new(policy::outside::Servers::default());
    assert_eq!(judge_elsewhere(&alone, &cp, real, || Some(vec![fake.clone()])), Heard::Unsure);
    assert_eq!(lock(&alone).maker(real.0, real.1), None, "nothing noted");
    // Two sessions' listeners, none outside: unsure, nothing noted.
    let s = |session: &str| Listener { bound: "/Users/e2/x.sock".into(), at: Some((2, 5)), session: Some(session.into()), server: Some(Server::Neovim), process: Some((81, 1)), agent: false, root: Some(session.into()) };
    let two = Mutex::new(policy::outside::Servers::default());
    assert_eq!(judge_elsewhere(&two, "/Users/e2/x.sock", (2, 5), || Some(vec![s("1.1"), s("1.2")])), Heard::Unsure);
    assert!(lock(&two).is_empty());
    drop(master_sock);
    let _ = fs::remove_dir_all(&dir);
}

/// A socket `ssh`, Neovim or Emacs makes outside every session is kept as a
/// place too, and expected by its path if its inode was not read; a
/// multiplexer's, an SSH agent's and a session's are not.
#[test]
fn a_servers_socket_made_outside_every_session_is_kept_as_a_place_too() {
    use policy::outside::Server;
    let unswept = |_: Vec<((u64, u64), String)>| -> Option<HashSet<(u64, u64)>> { panic!("no sweep") };
    let places = Mutex::new(policy::outside::Places::default());
    let by = |session: Option<&'static str>| (Binder { session, root: session, process: (70, 1), euid: 501 }, true);
    let as_kind = |k| SocketKind { terminal: Some(k), agent: false };
    note_place(&places, "/private/tmp/emacs501/server", Some((1, 60)), as_kind(Server::Emacs), by(None), unswept);
    note_place(&places, "/private/tmp/n/nvim.4.0", Some((1, 61)), as_kind(Server::Neovim), by(None), unswept);
    note_place(&places, "/Users/e2/.ssh/cm.AbCdEfGh12345678", None, as_kind(Server::SshMaster), by(None), unswept);
    note_place(&places, "/private/tmp/tmux-501/default", Some((1, 62)), as_kind(Server::Multiplexer), by(None), unswept);
    note_place(&places, "/Users/e2/a.sock", Some((1, 63)), SocketKind { terminal: Some(Server::SshMaster), agent: true }, by(None), unswept);
    note_place(&places, "/private/tmp/emacs501/other", Some((1, 64)), as_kind(Server::Emacs), by(Some("2.2")), unswept);
    let p = lock(&places);
    assert!(p.kept(1, 60) && p.kept(1, 61), "the editors'");
    assert!(p.known_at(9, 9, "/Users/e2/.ssh/cm.AbCdEfGh12345678"), "a master's, expected by its path");
    assert!(!p.kept(1, 62) && !p.kept(1, 63) && !p.kept(1, 64), "a multiplexer's, an agent's, a session's");
    assert!(p.holds("/private/tmp/emacs501"), "its folder");
}

/// A server's socket kept as a place is refused under R-016 while a process
/// listens on it, so the words name the server; one nobody listens on is
/// let go and its place reserved. A move of it is told as R-016's; a
/// folder's stays R-018's.
#[test]
fn a_servers_place_is_told_as_r016s() {
    let me = session(model::AgentKind::ClaudeCode, "2.2");
    let unasked = || -> Option<Maker> { panic!("a kept place is judged by who listens") };
    let (d, vacates) = socket_removed((true, true), &me, unasked, || Some(true));
    assert_eq!((d.map(|d| d.rule), vacates), (Some(Some(policy::outside::TERMINAL_RULE)), false));
    let (d, _) = socket_removed((true, true), &me, unasked, || None);
    assert_eq!(d.map(|d| d.rule), Some(Some(policy::outside::TERMINAL_RULE)), "unsure");
    assert_eq!(socket_removed((true, true), &me, unasked, || Some(false)), (None, true), "nobody listens: let go, its place reserved");
    let (d, _) = socket_removed((true, false), &me, unasked, || Some(true));
    assert_eq!(d.map(|d| d.rule), Some(Some(policy::outside::OTHER_APP_RULE)), "another program's");
    let mut servers = policy::outside::Servers::default();
    servers.bound_as(1, 60, None, (70, 1), policy::outside::Server::Emacs);
    let place = policy::outside::decide_place(true, false, Some(&me));
    let d = told_as_server(place, &servers, EventKind::AuthRename, ((1, 60), true), (None, false), &me);
    assert_eq!(d.rule, Some(policy::outside::TERMINAL_RULE));
    let d = told_as_server(place, &servers, EventKind::AuthRename, ((2, 1), false), (Some((1, 60)), true), &me);
    assert_eq!(d.rule, Some(policy::outside::TERMINAL_RULE), "renamed over");
    let folder = policy::outside::decide_place(false, true, Some(&me));
    assert_eq!(told_as_server(folder, &servers, EventKind::AuthRename, ((3, 1), false), (None, false), &me).rule, Some(policy::outside::OTHER_APP_RULE));
    assert_eq!(told_as_server(place, &servers, EventKind::AuthRename, ((9, 9), true), (None, false), &me).rule, Some(policy::outside::OTHER_APP_RULE), "no server's");
    // The session's own master's socket linked onto a reserved place, as
    // its ssh does at a ControlPath the developer's master left: the
    // place's refusal, told as R-018's.
    servers.bound_as(1, 61, Some("2.2"), (71, 1), policy::outside::Server::SshMaster);
    let taken = policy::outside::decide_vacated(true, Some(&me));
    assert_eq!(told_as_server(taken, &servers, EventKind::AuthLink, ((1, 61), true), (None, false), &me).rule, Some(policy::outside::OTHER_APP_RULE), "its own");
    // A symbolic link to such a socket: R-016's words too.
    let places = {
        let mut p = policy::outside::Places::default();
        p.bound(1, 60, "/private/tmp/emacs501/server", true);
        p
    };
    let reach = Reach::Socket { real: "/private/tmp/emacs501/server".into(), id: (1, 60) };
    let d = link_judged(Some(&reach), (&places, &policy::Index::default(), &servers), &me).expect("refused");
    assert_eq!(d.rule, Some(policy::outside::TERMINAL_RULE));
}

/// A link a process outside every session makes keeps the socket at the
/// link's name: one kept, or expected at its first name as a master's bind
/// read too late leaves it, and one a server's program links that is not
/// kept at all; its place there is released. When the master removes its
/// socket as it ends, the `ControlPath` is reserved.
#[test]
fn a_link_made_outside_every_session_keeps_the_socket_at_its_new_name() {
    let mut places = policy::outside::Places::default();
    let first = "/Users/e2/.ssh/s/cm.AbCdEfGh12345678";
    let cp = "/Users/e2/.ssh/s/cm";
    places.expect(first, true);
    places.vacate(cp);
    outside_linked(&mut places, (first, (1, 9), true), cp, None);
    assert!(places.kept(1, 9) && !places.vacated(cp) && places.holds("/Users/e2/.ssh/s"));
    // ssh removes its first name, the ControlPath still there: nothing
    // changes; then it removes the ControlPath as it ends.
    outside_changed(&mut places, EventKind::AuthUnlink, (first, (1, 9), true, true), ("", None, false));
    assert!(places.kept(1, 9));
    outside_changed(&mut places, EventKind::AuthUnlink, (cp, (1, 9), true, false), ("", None, false));
    assert!(!places.kept(1, 9) && places.vacated(cp), "the place it left is reserved");
    // Not kept, a server's program's link: kept at the link's name.
    let mut places = policy::outside::Places::default();
    outside_linked(&mut places, (first, (1, 10), true), cp, Some(true));
    assert!(places.kept(1, 10) && places.holds("/Users/e2/.ssh/s"));
    // Not kept, another program's link, or no socket: nothing.
    let mut places = policy::outside::Places::default();
    outside_linked(&mut places, (first, (1, 11), true), cp, None);
    outside_linked(&mut places, (first, (1, 12), false), cp, Some(true));
    assert!(places.is_empty());
}

/// A listing stands for a socket only if it began after the socket was
/// made: the cached one if so, else a fresh one, else none, which is
/// unsure.
#[test]
fn a_listing_stands_only_for_sockets_made_before_it_began() {
    let t = SystemTime::now();
    let at = |s: u64| t + Duration::from_secs(s);
    let unasked = || -> Option<(Vec<policy::outside::Listener>, SystemTime)> { panic!("the cached listing stands") };
    assert_eq!(listing_since(at(1), Some((Vec::new(), at(2))), unasked).map(|(_, w)| w), Some(at(2)));
    assert_eq!(listing_since(at(3), Some((Vec::new(), at(2))), || Some((Vec::new(), at(4)))).map(|(_, w)| w), Some(at(4)), "fresh");
    assert!(listing_since(at(5), Some((Vec::new(), at(2))), || Some((Vec::new(), at(4)))).is_none(), "none began after it");
    assert!(listing_since(at(1), None, || None).is_none());
}

/// A process outside every session is refused an `ssh` master a session
/// made; the developer's own, a session's other servers, and a session's
/// connect are not judged here.
#[test]
fn the_developer_is_refused_an_ssh_master_a_session_made() {
    use policy::outside::Server;
    let mut servers = policy::outside::Servers::default();
    servers.bound_as(1, 70, Some("2.2"), (80, 1), Server::SshMaster);
    servers.bound_as(1, 71, None, (81, 1), Server::SshMaster);
    servers.bound_as(1, 72, Some("2.2"), (82, 1), Server::Neovim);
    let d = master_reach(&servers, (1, 70), None).expect("refused");
    assert_eq!((d.would, d.rule), (Verdict::Deny, Some(policy::outside::TERMINAL_RULE)));
    assert!(master_reach(&servers, (1, 71), None).is_none(), "the developer's own");
    assert!(master_reach(&servers, (1, 72), None).is_none(), "not a master");
    assert!(master_reach(&servers, (1, 73), None).is_none(), "not known");
    assert!(master_reach(&servers, (1, 70), Some(&session(model::AgentKind::ClaudeCode, "3.3"))).is_none(), "R-016's own judgement");
}

/// A listing finds an `ssh` master under the name it bound, which it
/// removed once it linked the socket to its `ControlPath`: the socket at
/// that path is read as the master's. A multiplexer's listener is not
/// read so. A server found listening is noted with what it is.
#[test]
fn an_ssh_master_found_listening_is_known_by_its_control_path() {
    use policy::outside::{Heard, Listener, Server};
    let dir = test_folder("masters");
    let path = dir.join("cm");
    let _l = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let id = fs::symlink_metadata(&path).map(|m| (m.dev(), m.ino())).unwrap();
    let first = format!("{}.AbCdEfGh12345678", path.to_string_lossy());
    let found = vec![(70, first.clone()), (71, first.clone())];
    let stop = Instant::now() + Duration::from_secs(20);
    let kinds = |pid| (if pid == 70 { Some(Server::SshMaster) } else { Some(Server::Multiplexer) }, false, false);
    let kept = kept_listeners(found, 0, stop, Keep::Servers, &[], &[], kinds).expect("in time");
    assert_eq!(kept.len(), 2);
    assert_eq!((kept[0].path.as_str(), kept[0].at), (first.as_str(), Some(id)), "read at its ControlPath");
    assert_eq!(kept[1].at, None, "a multiplexer's is read where it bound");
    // Judged by that inode, and noted as the master's.
    let servers = Mutex::new(policy::outside::Servers::default());
    let master = Listener { bound: first, at: Some(id), session: None, server: Some(Server::SshMaster), process: Some((70, 1)), agent: false, root: None };
    let heard = judge_elsewhere(&servers, &path.to_string_lossy(), id, || Some(vec![master.clone()]));
    assert_eq!(heard, Heard::Server(None));
    assert_eq!(lock(&servers).kind(id.0, id.1), Some(Server::SshMaster));
    let unseen = Mutex::new(policy::outside::Servers::default());
    let at_tmux = Listener { bound: "/private/tmp/tmux-501/m".into(), at: Some((1, 9)), ..master };
    assert_eq!(judge_unseen(&unseen, "/private/tmp/tmux-501/m", (1, 9), "2.2", || Some(vec![at_tmux])), Heard::Server(None));
    assert_eq!(lock(&unseen).kind(1, 9), Some(Server::SshMaster));
    let _ = fs::remove_dir_all(&dir);
}

/// A socket one of Guard's daemons bound in a slot of Guard's socket
/// folder and moved to its path is listed by the slot path, and read
/// where it was moved, so its listener is on it there; one still in its
/// slot is read in the slot. Guard's daemons and folders are told as
/// installed.
#[test]
fn a_guard_daemons_socket_moved_out_of_its_slot_is_read_where_it_was_moved() {
    use policy::outside::Listener;
    let dir = test_folder("slotted");
    let folder = dir.to_string_lossy().into_owned();
    let path = dir.join("cred.sock");
    let (_moved, id) = sockets::listen(&path, "a", sockets::Reach::Anyone).unwrap();
    let bound = dir.join("slots/a/cred.sock").to_string_lossy().into_owned();
    let stop = Instant::now() + Duration::from_secs(20);
    let kept = kept_listeners(vec![(70, bound.clone())], 0, stop, Keep::Every, &[], &[&folder], |_| (None, false, true)).expect("in time");
    assert_eq!(kept[0].at, Some(id), "read where it was moved");
    let l = Listener { bound: bound.clone(), at: kept[0].at, session: None, server: None, process: Some((70, 1)), agent: false, root: None };
    assert!(l.on(&path.to_string_lossy(), id));
    let _unmoved = std::os::unix::net::UnixListener::bind(&bound).unwrap();
    let in_slot = fs::symlink_metadata(&bound).map(|m| (m.dev(), m.ino())).unwrap();
    let kept = kept_listeners(vec![(70, bound)], 0, stop, Keep::Every, &[], &[&folder], |_| (None, false, true)).expect("in time");
    assert_eq!(kept[0].at, Some(in_slot), "read in its slot");
    let _ = fs::remove_dir_all(&dir);
    for socket in [control::paths::SOCKET, control::broker::SOCKET, control::agent::SOCKET, broker_wire::socket::SOCKET] {
        let folder = Path::new(socket).parent().unwrap().to_string_lossy().into_owned();
        assert!(GUARD_SOCKET_FOLDERS.contains(&folder.as_str()), "{socket}");
    }
    for exe in [forward::GUARDD_PATH, policy::tamper::BROKER_PROGRAM, "/System/Volumes/Data/Library/Application Support/Guard/bin/guard-broker"] {
        assert!(guard_program(exe), "{exe}");
    }
    for exe in ["/tmp/guard-broker", control::paths::GUARD, "/library/application support/guard/bin/guardd", "/usr/bin/tmux"] {
        assert!(!guard_program(exe), "{exe}");
    }
}

/// A session's listener bound at a slot-like path beside the developer's
/// multiplexer socket, its own file removed, is never credited with that
/// socket, however its program or folder is told short of both being
/// Guard's. So the developer's listener whose socket was renamed still
/// leaves R-016 unsure, and the session is refused; credited, it would have
/// made the socket its own.
#[test]
fn a_sessions_slot_like_bind_is_never_credited_with_another_processs_socket() {
    use policy::outside::{Heard, Listener, Server};
    let dir = test_folder("squat-slot");
    let folder = dir.to_string_lossy().into_owned();
    let sock = dir.join("renamed");
    let _developer = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let id = fs::symlink_metadata(&sock).map(|m| (m.dev(), m.ino())).unwrap();
    let bound = dir.join("slots/a/renamed").to_string_lossy().into_owned();
    let stop = Instant::now() + Duration::from_secs(20);
    for (guard, folders) in [(false, vec![]), (false, vec![folder.as_str()]), (true, vec![])] {
        let kept = kept_listeners(vec![(80, bound.clone())], 0, stop, Keep::Every, &[], &folders, |_| (None, false, guard)).expect("in time");
        assert_eq!(kept[0].at, None, "Guard's daemon {guard}, in {folders:?}");
    }
    let sock = sock.to_string_lossy().into_owned();
    let developer = Listener {
        bound: dir.join("first-name").to_string_lossy().into_owned(),
        at: None,
        session: None,
        server: Some(Server::Multiplexer),
        process: Some((40, 3)),
        agent: false,
        root: None,
    };
    let squat = Listener { bound, at: None, session: Some("2.2".into()), server: None, process: Some((80, 1)), agent: false, root: Some("2.2".into()) };
    let servers = Mutex::new(policy::outside::Servers::default());
    assert_eq!(judge_unseen(&servers, &sock, id, "2.2", || Some(vec![developer.clone(), squat.clone()])), Heard::Unsure);
    assert_eq!(lock(&servers).maker(id.0, id.1), None);
    let credited = Listener { at: Some(id), ..squat };
    assert_eq!(judge_unseen(&servers, &sock, id, "2.2", || Some(vec![developer, credited])), Heard::Server(Some("2.2".into())));
    let _ = fs::remove_dir_all(&dir);
}

/// A record of R-016 names the server it judged when it is no
/// multiplexer, by the first of its sockets R-016 knows; any other
/// record, and a multiplexer's, names none, as before.
#[test]
fn a_record_of_r016_names_the_server_it_judged() {
    use policy::outside::Server;
    let mut servers = policy::outside::Servers::default();
    servers.bound_as(1, 60, None, (70, 1), Server::SshMaster);
    servers.bound_as(1, 61, None, (71, 1), Server::Emacs);
    servers.bound(1, 62, None, (72, 1));
    let r016 = Some(policy::outside::TERMINAL_RULE);
    assert_eq!(server_named(&servers, r016, &[(1, 60)]), ["ssh"]);
    assert_eq!(server_named(&servers, r016, &[(9, 9), (1, 61)]), ["emacs"], "the first known");
    assert!(server_named(&servers, r016, &[(1, 62)]).is_empty(), "a multiplexer's");
    assert!(server_named(&servers, r016, &[(9, 9)]).is_empty(), "not known");
    assert!(server_named(&servers, Some("R-018"), &[(1, 60)]).is_empty());
    assert!(server_named(&servers, None, &[(1, 60)]).is_empty());
}

/// An image lineage recorded is judged as recorded. One never
/// recorded, in a session through its parent, is judged by its
/// environment as read; and with no reading in time it has no standing,
/// so a bound consumer's code no longer matches.
#[test]
fn an_unrecorded_image_has_standing_only_once_its_environment_is_read_clean() {
    let never = || -> Option<bool> { panic!("read only for an unrecorded image in a session") };
    assert!(!dyld_standing(false, false, never));
    assert!(dyld_standing(false, true, never));
    assert!(!dyld_standing(true, false, || Some(false)), "read clean");
    assert!(dyld_standing(true, false, || Some(true)), "read with a DYLD_ variable");
    assert!(dyld_standing(true, false, || None), "not read in time");
    let bound = policy::Consumer::parse(&format!("kubectl:cdhash:{}", "ab".repeat(20))).unwrap();
    let code = |dyld_env| policy::Code { cdhash: [0xab; 20], cs_flags: policy::CS_VALID, dyld_env, ..NONE };
    assert!(bound.matches(&code(dyld_standing(true, false, || Some(false)))));
    assert!(!bound.matches(&code(dyld_standing(true, false, || None))));
}

/// A session's copy whose source is a protected credential, by path
/// or known by inode, is refused as a read would be, its consumer
/// excepted; a script's copy of a file R-022 protects is refused too,
/// an agent's is not. On the late path both are refused whoever asks. A
/// protected file's copy is recorded whenever a read of it would carry a
/// rule at all, not only when a read would be denied, so a consumer's or a
/// paused session's copy of it is recorded too, Allow or Log, exactly as
/// the same read through `on_open` already is; without the rule here a
/// decoy copied the same way would fall into the native branch, offered and
/// tripped at once, where the real file it imitates makes no such noise.
#[test]
fn a_copy_from_a_credential_or_a_scripts_secret_is_refused_as_a_read() {
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let script = session(model::AgentKind::InstallScript, "1.1");
    let key = FileKey { device: 1, inode: 42 };
    let none = grant::Guards::NONE;
    let decide = |path: &str, p: Option<policy::Protected>, t: &AgentTag, code: &policy::Code<'_>, consumers: &[policy::Consumer], guards: &grant::Guards<'_>| {
        copy_source_decision(path, p, key, t, code, consumers, guards).map(|d| (d.would, d.rule, d.reason))
    };
    let aws = "/Users/e2/.aws/credentials";
    for t in [&agent, &script] {
        assert_eq!(
            decide(aws, policy::protected(aws), t, &NONE, &[], &none),
            Some((Verdict::Deny, Some("R-001"), "protected credential file copied from an agent session")),
            "{}",
            t.session
        );
    }
    // Known by inode under another name: the caller passes its protection.
    assert_eq!(decide("/Users/e2/backup/c", Some(policy::AWS), &agent, &NONE, &[], &none).map(|d| d.1), Some(Some("R-001")));
    // The credential's own consumer may copy it, as it may read it, but
    // the copy is still recorded, Allow and R-001, exactly as the same
    // consumer's own open already is.
    let aws_cli = policy::Consumer::parse("aws:team:94KV3E626L:7d7ae5-aws").unwrap();
    let cli = policy::Code { signing_id: Some("7d7ae5-aws"), team_id: Some("94KV3E626L"), cs_flags: policy::CS_VALID, ..NONE };
    assert_eq!(
        decide(aws, policy::protected(aws), &agent, &cli, &[aws_cli], &none),
        Some((Verdict::Allow, Some("R-001"), "protected credential file copied from an agent session"))
    );
    // A developer's pause observes a Tier 1 credential's copy too, Log
    // and the rule kept, not None as if nothing protected it.
    let paused = grant::Guards { exceptions: &[], pause: Some(grant::Pause::until(SystemTime::now() + Duration::from_secs(60))) };
    assert_eq!(
        decide(aws, policy::protected(aws), &agent, &NONE, &[], &paused),
        Some((Verdict::Log, Some("R-001"), "protected credential file copied from an agent session"))
    );
    for secret in ["/Users/e2/work/app/.env", "/Users/e2/.zsh_history", "/Users/e2/.claude.json"] {
        assert_eq!(decide(secret, None, &script, &NONE, &[], &none).map(|d| (d.0, d.1)), Some((Verdict::Deny, Some("R-022"))), "{secret}");
        assert_eq!(decide(secret, None, &agent, &NONE, &[], &none), None, "{secret}");
        assert!(policy::reads::reads_secret(secret, FREAD), "late: {secret}");
    }
    assert_eq!(decide("/Users/e2/work/app/main.rs", None, &script, &NONE, &[], &none), None);
    let mut index = policy::Index::default();
    index.note(1, 42, policy::AWS, aws);
    let ix = &mut Some(&mut index);
    assert!(late_file_refused(ix, "/Users/e2/backup/c", (1, 42), policy::protected, &|| false), "late, by inode");
    assert!(late_file_refused(ix, aws, (1, 7), policy::protected, &|| false), "late, by path");
    assert!(!late_file_refused(ix, "/Users/e2/notes.txt", (1, 8), policy::protected, &|| false));
}

/// A session may not take the developer's agent socket's place. Deleting
/// one, by a path an agent socket has, known by inode at a path no rule
/// names, or expected there, is refused under R-007 (an unlink alone: a
/// truncate or copy over reaches no socket); and so is a rename over one,
/// and a rename of the folder that holds one. Binding where one belongs is
/// refused on the normal path to sessions and on the late path to all but
/// launchd. The developer is never refused on the normal path.
#[test]
fn a_session_may_not_take_an_ssh_agents_sockets_place() {
    use EventKind::{AuthCopyfile, AuthTruncate, AuthUnlink};
    let l = layers();
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    let cs = vec![policy::Consumer::parse("ssh:platform:com.apple.ssh").unwrap()];
    let mut ix = policy::Index::default();
    let custom = "/Users/e2/agents/work.sock";
    ix.note_agent_socket(1, 50, custom, None);
    ix.expect_agent_socket("/Users/e2/late/agent.sock", None);
    let classic = "/private/tmp/ssh-AbCd/agent.42";
    // Deleted: by path, by inode under its own name or another, or
    // expected; each refused to a session, let through to the developer.
    for (path, id, alias) in [
        (classic, (1, 9), None),
        (custom, (1, 50), None),
        ("/private/tmp/moved.sock", (1, 50), Some(custom)),
        ("/Users/e2/late/agent.sock", (1, 51), None),
    ] {
        let (p, alias_of, _) = reached(&mut ix, AuthUnlink, path, id);
        assert_eq!((p, alias_of.as_deref()), (Some(policy::AGENT_SOCKET), alias), "{path}");
        let d = change_layers(&l, AuthUnlink, path, false, p, Some(&agent), &NONE, &[]);
        assert_eq!(verdict(d), (Verdict::Deny, Some("R-007")), "{path}");
        assert_eq!(change_layers(&l, AuthUnlink, path, false, p, None, &NONE, &[]).0, policy::Decision::ALLOW, "{path}");
    }
    assert_eq!(ix.lookup(1, 51).map(|(p, _)| p), Some(policy::AGENT_SOCKET), "the expected one, settled");
    for event in [AuthTruncate, AuthCopyfile] {
        assert_eq!(reached(&mut ix, event, custom, (1, 50)).0, None, "{event:?}");
    }
    assert_eq!(reached(&mut ix, AuthUnlink, "/Users/e2/notes.txt", (1, 8)).0, None);
    // A rename over one, known by inode, at either end, as for any agent
    // socket; and the folder that holds one.
    let known = (custom, Some(policy::AGENT_SOCKET));
    let d = policy::decide_rename_known(("/Users/e2/fake.sock", None), known, false, Some(&agent), &NONE, &cs);
    assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-007")));
    assert!(ix.holds_agent_socket("/Users/e2/agents") && policy::holds_protected("/Users/e2/agents").is_none());
    let folder = ("/Users/e2/agents", Some(policy::AGENT_SOCKET));
    let d = policy::decide_rename_known(folder, ("/Users/e2/elsewhere", None), true, Some(&agent), &NONE, &cs);
    assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-007")));
    // Late, whoever asks: the unlink, the rename over and the folder.
    let ix = &mut Some(&mut ix);
    assert!(late_removal_refused(ix, classic, (1, 9), &|| false) && late_removal_refused(ix, "/x/y.sock", (1, 50), &|| false));
    assert!(late_move_refused(ix, ("/Users/e2/fake.sock", (1, 60)), (custom, Some((1, 50))), false, &|| true));
    assert!(late_move_refused(ix, ("/Users/e2/agents", (1, 61)), ("/Users/e2/elsewhere", None), true, &|| true));
    assert!(!late_move_refused(ix, ("/Users/e2/other", (1, 62)), ("/Users/e2/elsewhere", None), true, &|| true));
    // Binding where one belongs, by a path an agent socket has or where
    // one known outside sessions was bound or is expected.
    for path in [classic, "/Users/e2/.ssh/agent/s.1", custom, "/Users/E2/late/agent.sock"] {
        assert!(at_agent_path(ix.as_deref(), path), "{path}");
        assert!(late_bind_refused(ix, path, 812), "late: {path}");
        assert!(!late_bind_refused(ix, path, 1), "launchd: {path}");
        assert_eq!(policy::decide_bind(at_agent_path(ix.as_deref(), path), Some(&agent)).rule, Some("R-007"));
    }
    assert!(at_agent_path(None, classic) && !at_agent_path(None, custom), "without the index, by path alone");
    for path in ["/Users/e2/work/app/server.sock", "/private/tmp/other.sock"] {
        assert!(!at_agent_path(ix.as_deref(), path) && !late_bind_refused(ix, path, 812), "{path}");
    }
}

/// A session's root session: its own, or for a script started inside
/// an agent's session, the agent's.
/// T1559.003: told once for each session, with every session it starts, and
/// helper; never to the developer, whose own connection leaves the
/// session's still to be told.
#[test]
fn a_helper_is_told_once_for_each_session_and_never_to_the_developer() {
    let told = Mutex::default();
    let tells = |agent: Option<AgentTag>, name: &str| helper_told(&told, agent, name).map(|(a, d)| (a.session, d.would, d.rule));
    let agent = |s: &str| Some(session(model::AgentKind::ClaudeCode, s));
    let is = |s: &str| Some((s.to_owned(), Verdict::Log, Some("R-018")));
    assert_eq!(tells(None, "com.docker.vmnetd"), None);
    assert_eq!(tells(agent("2.2"), "com.docker.vmnetd"), is("2.2"));
    assert_eq!((tells(agent("2.2"), "com.docker.vmnetd"), tells(Some(script_in("2.2", "3.3")), "com.docker.vmnetd")), (None, None), "once");
    assert_eq!((tells(agent("2.2"), "com.docker.socket"), tells(agent("4.4"), "com.docker.vmnetd")), (is("2.2"), is("4.4")));
    assert_eq!(tells(Some(session(model::AgentKind::Remote, "5.5")), "com.docker.vmnetd"), is("5.5"), "every class");
}

/// A container engine's socket is told once for each session, with every
/// session it starts, and engine; never to the developer, nor to the
/// engine's own programs, which run outside every session; and a file of the
/// same name elsewhere is nobody's.
#[test]
fn a_container_engine_is_told_once_for_each_session_and_never_to_the_developer() {
    let layers = layers();
    let tells = |agent: Option<AgentTag>, path: &str| engine_told(&layers, agent.as_ref(), path, Some(501), 0).map(|(d, _)| (d.would, d.rule));
    let agent = |s: &str| Some(session(model::AgentKind::ClaudeCode, s));
    let once = Some((Verdict::Log, Some("R-018")));
    let docker = "/Users/e2/.docker/run/docker.sock";
    let others = [
        "/Users/e2/.colima/default/docker.sock",
        "/Users/e2/.orbstack/run/docker.sock",
        "/Users/e2/.rd/docker.sock",
        "/private/var/folders/x4/abc/T/podman/podman-machine-default-api.sock",
    ];
    assert_eq!(tells(None, docker), None, "the developer's own");
    assert_eq!((tells(agent("2.2"), docker), tells(agent("2.2"), docker)), (once, None));
    assert_eq!(tells(agent("2.2"), "/private/var/run/docker.sock"), None, "the same engine by its other name");
    assert_eq!(tells(Some(script_in("2.2", "3.3")), docker), once, "a package's script is not hidden by the agent's own use");
    assert_eq!(tells(Some(script_in("2.2", "3.4")), docker), None, "the scripts of one session, once");
    for path in others {
        assert_eq!((tells(agent("2.2"), path), tells(agent("2.2"), path)), (once, None), "{path}");
    }
    assert_eq!(tells(agent("4.4"), docker), once, "another session");
    for kind in [model::AgentKind::InstallScript, model::AgentKind::Remote] {
        assert_eq!(tells(Some(session(kind, &format!("{kind:?}"))), docker), once, "{kind:?}");
    }
    for path in ["/Users/e2/w/.docker/run/docker.sock", "/private/tmp/docker.sock", "/Users/e2/.docker/run/user-analytics.otlp.grpc.sock"] {
        assert_eq!(tells(agent("9.9"), path), None, "{path}");
    }
}

/// Every session's use is recorded; the developer hears of an agent's once
/// a week, and of a script's or a login's each time.
#[test]
fn a_container_engine_an_agent_uses_alerts_once_a_week() {
    use model::AgentKind::{ClaudeCode, Codex, InstallScript, Remote};
    let (layers, now) = (layers(), 1_800_000_000_000);
    let alerts = |kind, s: &str, path: &str, who, at| engine_told(&layers, Some(&session(kind, s)), path, who, at).expect("recorded").1;
    let (docker, colima, me) = ("/Users/e2/.docker/run/docker.sock", "/Users/e2/.colima/default/docker.sock", Some(501));
    let week = policy::often::AGAIN_MS;
    assert!(alerts(ClaudeCode, "1.1", docker, me, now));
    assert!(!alerts(ClaudeCode, "1.2", docker, me, now + 1) && !alerts(Codex, "1.3", docker, me, now + week - 1), "told this week");
    assert!(alerts(ClaudeCode, "1.2", colima, me, now + 1), "another engine");
    assert!(alerts(ClaudeCode, "1.4", docker, Some(502), now + 1), "another account");
    for (n, kind) in [InstallScript, InstallScript, Remote, Remote].into_iter().enumerate() {
        assert!(alerts(kind, &format!("2.{n}"), docker, me, now + 1), "{kind:?}");
    }
    assert!(alerts(ClaudeCode, "1.5", docker, None, now + 1), "an account not known");
    assert!(alerts(ClaudeCode, "1.6", docker, me, now + week), "a week on");
}

#[test]
fn a_scripts_root_session_is_the_agents() {
    let agent = session(model::AgentKind::ClaudeCode, "2.2");
    assert_eq!(root_session(&agent), "2.2");
    assert_eq!(root_session(&script_in("2.2", "3.3")), "2.2");
    assert_eq!(root_session(&session(model::AgentKind::InstallScript, "4.4")), "4.4");
}

/// A socket not known otherwise, connected to from a session, is judged by
/// who listens on it. An SSH agent listening on it, by its inode or the
/// path it bound, makes it an agent socket, noted by inode in its maker's
/// part so the next reach is a lookup, and only `ssh` may connect; a
/// multiplexer's is R-016's; a listing that could not be finished is
/// unsure, refused; one nobody listens on is kept as plain only if it was
/// made before the listing began.
#[test]
fn a_socket_an_ssh_agent_is_found_listening_on_is_judged_as_an_agent_socket() {
    use policy::outside::{Heard, Listener};
    let index = Mutex::new(policy::Index::default());
    let servers = Mutex::new(policy::outside::Servers::default());
    let sockets = Mutex::new(Sockets::default());
    let kept = Kept { index: &index, servers: &servers, sockets: &sockets };
    let began = SystemTime::now();
    let before = began - Duration::from_secs(60);
    let listener = |bound: &str, at, agent, server: bool, root: Option<&str>| Listener {
        bound: bound.into(),
        at,
        session: root.map(str::to_owned),
        server: server.then_some(policy::outside::Server::Multiplexer),
        process: Some((40, 1)),
        agent,
        root: root.map(str::to_owned),
    };
    let dev_agent = listener("/Users/e2/agents/work.sock", Some((1, 5)), true, false, None);
    let tmux = listener("/private/tmp/tmux-501/default", Some((1, 6)), false, true, None);
    let session_agent = listener("/tmp/s.sock", None, true, false, Some("2.2"));
    let listing = || Some((vec![dev_agent.clone(), tmux.clone(), session_agent.clone()], began));
    // By inode, under a name no rule knows.
    match judge_listed(kept, "/Users/e2/x.sock", (1, 5), before, listing()) {
        Some(Maker::Agent(at)) => assert_eq!(at, "/Users/e2/agents/work.sock"),
        other => panic!("{other:?}"),
    }
    assert_eq!(lock(&index).lookup(1, 5), Some((policy::AGENT_SOCKET, "/Users/e2/agents/work.sock")), "noted");
    // By the path it bound, its inode not read; the session's own kept
    // with that session's.
    assert!(matches!(judge_listed(kept, "/private/tmp/s.sock", (1, 7), before, listing()), Some(Maker::Agent(_))));
    assert!(lock(&index).lookup(1, 7).is_some());
    assert!(!lock(&index).agent_bound_at("/private/tmp/s.sock"), "not on the developer's side");
    // A multiplexer's, by inode: R-016's.
    assert!(matches!(judge_listed(kept, "/private/tmp/t", (1, 6), before, listing()), Some(Maker::Heard(Heard::Server(None)))));
    // No listing: unsure.
    assert!(matches!(judge_listed(kept, "/private/tmp/u", (1, 8), before, None), Some(Maker::Heard(Heard::Unsure))));
    assert!(lock(&sockets).plain.is_empty());
    // Nobody: plain if made before the listing began, else not kept.
    assert!(judge_listed(kept, "/Users/e2/.docker/run/docker.sock", (1, 9), before, listing()).is_none());
    assert!(judge_listed(kept, "/Users/e2/lsp.sock", (1, 10), began + Duration::from_millis(1), listing()).is_none());
    let plain = lock(&sockets).plain.clone();
    assert!(plain.contains(&(1, 9)) && !plain.contains(&(1, 10)));
    // Judged as any agent socket: only ssh from a session.
    let agent = session(model::AgentKind::ClaudeCode, "3.3");
    let cs = vec![policy::Consumer::parse("ssh:platform:com.apple.ssh").unwrap()];
    let ssh = policy::Code { signing_id: Some("com.apple.ssh"), platform: true, cs_flags: policy::CS_VALID, ..NONE };
    let ssh_add = policy::Code { signing_id: Some("com.apple.ssh-add"), platform: true, cs_flags: policy::CS_VALID, ..NONE };
    let d = policy::decide_connect(Some(policy::AGENT_SOCKET), Some(&agent), &ssh_add, &cs);
    assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-007")));
    assert_eq!(policy::decide_connect(Some(policy::AGENT_SOCKET), Some(&agent), &ssh, &cs).would, Verdict::Allow);
    assert_eq!(agent_listening(std::slice::from_ref(&tmux), "/private/tmp/tmux-501/default", (1, 6)), None);
}

/// What makes R-039 happen on the Mac is wired in guardd's own code: the
/// answer socket's answerer is given the telling, the record is loaded
/// where the SSH agent is on and from the one place, off the thread that
/// decides, and a told sign-in reaches the feed and the log without the
/// tripwire.
#[test]
fn the_wiring_that_makes_r_039_happen_is_in_guardds_code() {
    let source = include_str!("../es.rs").split("\n#[cfg(test)]\nmod tests;").next().unwrap();
    for pin in [
        "crate::agent_answer::Answerer { proxies: &ctx.agent_proxies, asked: &ctx.agent_asked, mode: ctx.mode, record: &record, signin: Some(&recording) }",
        "let (agent_hosts, agent_hosts_note) = if config.ssh_agent.is_some() {",
        "control::signed_hosts::Store::load_background(Box::new(control::signed_hosts::Root::new(control::paths::SIGNED_HOSTS)), control::signed_hosts::WRITE_INTERVAL)",
        "agent_hosts: Mutex::new(agent_hosts),",
    ] {
        assert_eq!(source.matches(pin).count(), 1, "{pin}");
    }
    let at = source.find("fn agent_signin(").expect("the function that tells a sign-in");
    let body = &source[at..at + source[at..].find("\n}\n").expect("its end")];
    assert!(body.contains("lock(&ctx.feed).offer(&rec, None)") && body.contains("write(ctx, rec)"), "a told sign-in reaches the feed and the log: {body}");
}

/// R-042 is decided by its own module, called where a session's exec is
/// decided, with the program's mode and owner read there, its record
/// kept as the module writes it, and its setting held by the layers. The
/// late path asks the same module, with the program's facts read as there
/// and where lineage places the asker (`crate::elevate::refused_late`),
/// after R-021's forms, and the functions that judge by the message alone
/// still do not name it. Each is in code that needs Endpoint Security, so
/// this reads the source.
#[test]
fn a_session_becoming_root_is_judged_on_the_normal_path_and_by_who_asks_on_the_late_one() {
    let es = include_str!("../es.rs");
    let on_exec = body_of(es, "fn on_exec(");
    for call in [
        "let elevate = judged.then(|| {",
        "crate::elevate::Facts {",
        "st.st_mode",
        "st.st_uid",
        "caller: prior_token.users.euid",
        "elevate.as_ref().is_some_and(|f| f.tool().is_some())",
        "exec_decision(ctx, tag, &args, &e, (program, run), (account, defaults, sysdiagnose, settings), (ran, elevate.as_ref()))",
        "crate::elevate::record_args(f, &args)",
        "rec.args = kept;",
        "let (decision, refused) = ctx.judged(decision, agent.as_ref());",
    ] {
        assert!(on_exec.contains(call), "on_exec no longer has {call}");
    }
    let decision = body_of(es, "fn exec_decision(");
    for call in ["crate::elevate::judge(ctx.layers.session_root, f, args, Some(tag))", "if rooted.would == model::Verdict::Deny {", "if d.would == model::Verdict::Deny || rooted.rule.is_none() { d } else { rooted }"] {
        assert!(decision.contains(call), "exec_decision no longer has {call}");
    }
    assert!(body_of(es, "fn new(config: &Config) -> Layers").contains("session_root: config.session_root,"));
    assert!(body_of(es, "pub fn run(").contains("session_root: config.session_root_reported(),"));
    let late = body_of(es, "fn late_refused(");
    for call in [
        "let st = t.executable().stat();",
        "crate::elevate::Facts { path: &path, signing_id: signed.0, platform, mode: u32::from(st.st_mode), owner: st.st_uid, caller: msg.process().audit_token().euid() }",
        "|| rooted.tool().is_some()",
        "match requester_asker(ctx, msg, until, current) {",
        "crate::elevate::Asker::Unplaced",
        "crate::elevate::refused_late(ctx.layers.session_root, &ctx.footholds, &rooted, &run_args, &asker)",
    ] {
        assert!(late.contains(call), "late_refused no longer has {call}");
    }
    let place = body_of(es, "fn requester_asker(");
    for call in ["let sound = sound_for(current, made, &ctx.losses, tracker.seeded_at());", "Some(asker_of(&tracker, token, parent, sound, Instant::now()))"] {
        assert!(place.contains(call), "requester_asker no longer has {call}");
    }
    // Still by the message alone, with no session and no kind: the
    // functions that judge so, and the one that answers an open, a link or
    // a move, never name R-042.
    for b in [
        body_of(es, "fn late_exec_refused("),
        body_of(es, "fn late_verdict("),
        body_of(es, "fn fail_closed("),
        body_of(include_str!("../../../policy/src/outside.rs"), "pub fn refused_late("),
    ] {
        assert!(!b.contains("elevate"), "a late function that knows no asker names R-042: {}", b.lines().next().unwrap_or_default());
    }
}

/// What a session of each kind comes to for a run of `sudo`, `su` or a
/// set-ID file that is not Apple's, as the handler decides it and the
/// foothold switches shape it: refused in every kind, whatever the
/// switches are, but a remote login's, which follows its own switch and is
/// told with it told; the rule's own setting then has the last word,
/// off judging nothing and told telling every kind's. What is counted as
/// a refusal for the probing tripwire is what the rule would have refused.
#[test]
fn a_runs_verdict_follows_the_sessions_kind_the_switches_and_the_rules_setting() {
    use model::AgentKind as K;
    use policy::footholds::{Setting, Switches};
    let sudo = crate::elevate::Facts { path: "/usr/bin/sudo", signing_id: Some("com.apple.sudo"), platform: true, mode: 0o4755, owner: 0, caller: 501 };
    let su = crate::elevate::Facts { path: "/usr/bin/su", signing_id: Some("com.apple.su"), ..sudo };
    let helper = crate::elevate::Facts { path: "/Users/e2/work/helper", signing_id: None, platform: false, mode: 0o4755, owner: 0, caller: 501 };
    let args = |a: &[&str]| record::Args { kept: a.iter().map(|s| (*s).to_owned()).collect(), whole: true };
    let all = [Setting::Off, Setting::Told, Setting::Refused];
    let kinds = [K::ClaudeCode, K::Codex, K::InstallScript, K::BuildScript, K::SelfTest, K::GeminiCli, K::CiStep, K::Remote, K::Content, K::Exposed];
    let mut told_seen = 0;
    for kind in kinds {
        let tag = session(kind, "5.5");
        for session_root in all {
            for remote in all {
                for content in all {
                    for exposed in all {
                        let switches = Switches { remote, content, exposed };
                        for (f, a) in [(&sudo, args(&["sudo", "-n", "true"])), (&su, args(&["su", "-l", "root"])), (&helper, args(&["helper"]))] {
                            let d = crate::elevate::judge(session_root, f, &a, Some(&tag));
                            let (shaped, refused) = judged(&switches, d, Some(&tag));
                            let kept_refused = !(kind == K::Remote && remote == Setting::Told);
                            let want = match session_root {
                                Setting::Off => Verdict::Allow,
                                Setting::Told => Verdict::Log,
                                Setting::Refused if kept_refused => Verdict::Deny,
                                Setting::Refused => Verdict::Log,
                            };
                            assert_eq!(shaped.would, want, "{kind:?} root {session_root:?} {switches:?} {}", f.path);
                            assert_eq!(shaped.rule, (want != Verdict::Allow).then_some(policy::elevate::RULE), "{kind:?} {session_root:?} {}", f.path);
                            assert_eq!(refused, session_root == Setting::Refused, "counted for the tripwire as the rule's own refusal: {kind:?} {session_root:?} {}", f.path);
                            told_seen += usize::from(want == Verdict::Log);
                        }
                    }
                }
            }
        }
    }
    assert!(told_seen > 0);
    let alone = Switches { remote: Setting::Told, ..Switches::default() };
    let tag = session(K::Remote, "6.6");
    assert_eq!(judged(&alone, crate::elevate::judge(Setting::Refused, &sudo, &args(&["sudo", "-k", "true"]), Some(&tag)), Some(&tag)).0.would, Verdict::Log, "the default rule setting, a login told");
    assert_eq!(judged(&alone, crate::elevate::judge(Setting::Refused, &sudo, &args(&["sudo", "-k"]), Some(&tag)), Some(&tag)).0, policy::Decision::ALLOW, "what only reads or reduces what sudo keeps is no refusal to tell");
    let outside = judged(&alone, crate::elevate::judge(Setting::Refused, &sudo, &args(&["sudo", "true"]), None), None);
    assert_eq!(outside, (policy::Decision::ALLOW, false), "outside every session nothing is judged");
}

/// R-043: a session's change to the privacy database, or to the folder it
/// is in, is refused where a write is planting-judged, in every class, and
/// never softens another rule's refusal; the late path refuses it unless
/// the requester is shown to be outside every session, so a developer
/// it can place is never refused there; and each is called where it is made, which needs
/// Endpoint Security, so the source is read.
#[test]
fn a_session_changing_the_privacy_database_is_refused_and_the_developer_never_is() {
    let l = layers();
    let home = "/Users/e2/Library/Application Support/com.apple.TCC";
    let system = "/Library/Application Support/com.apple.TCC";
    let refused = |d: policy::Decision| (d.would, d.rule);
    for kind in [model::AgentKind::ClaudeCode, model::AgentKind::Codex, model::AgentKind::InstallScript, model::AgentKind::BuildScript, model::AgentKind::SelfTest] {
        let agent = session(kind, "1.1");
        for (path, folder) in [
            (format!("{home}/TCC.db"), false),
            (format!("{home}/TCC.db-wal"), false),
            (format!("{system}/TCC.db"), false),
            (format!("{system}/TCC.db-journal"), true),
            (home.to_owned(), true),
            (system.to_owned(), false),
            ("/Users/e2/Library".to_owned(), true),
        ] {
            let (d, tell) = planting(&l, policy::Decision::ALLOW, &path, folder, Some(&agent), &NONE);
            assert_eq!(refused(d), (Verdict::Deny, Some("R-043")), "{kind:?} {path}");
            assert!(tell, "{path}");
        }
        let other = policy::Decision { would: Verdict::Deny, rule: Some("R-001"), reason: "another rule's" };
        assert_eq!(planting(&l, other, &format!("{home}/TCC.db"), false, Some(&agent), &NONE).0, other, "another rule's refusal stays");
        for path in [format!("{home}.bak/TCC.db"), format!("{home}/TCC.db.bak"), "/Users/e2/Library/Application Support".to_owned(), "/Users/e2/work/TCC.db".to_owned()] {
            let (d, _) = planting(&l, policy::Decision::ALLOW, &path, false, Some(&agent), &NONE);
            assert_ne!(d.rule, Some("R-043"), "{path}");
        }
    }
    assert_eq!(planting(&l, policy::Decision::ALLOW, &format!("{home}/TCC.db"), false, None, &NONE), (policy::Decision::ALLOW, true), "outside every session");
    // The late path: `in_session` false only for one shown outside.
    let db = format!("{home}/TCC.db");
    assert!(late_planted(&db, &|| true) && late_put(&db, false, &|| true) && late_put(&db, true, &|| true));
    assert!(!late_planted(&db, &|| false) && !late_put(&db, false, &|| false) && !late_put(&db, true, &|| false), "never one shown outside every session");
    assert!(late_put(home, true, &|| true) && !late_put(home, true, &|| false), "the folder, put or moved");
    assert!(!late_put(home, false, &|| true), "the folder written as a file is no move of it");
    assert!(!late_planted(&format!("{home}.bak/TCC.db"), &|| true), "a lookalike");
    let es = include_str!("../es.rs");
    assert!(body_of(es, "fn planting_in(").contains("policy::privacy::decide_write(path, folder, Some(tag))"));
    assert!(body_of(es, "fn planting_in(").contains("if base.would != Verdict::Deny && privacy.would == Verdict::Deny {"));
    assert!(body_of(es, "fn late_planted(").contains("if policy::privacy::is_database(path) {\n        return in_session();"));
    assert!(body_of(es, "fn late_put(").contains("(folder && policy::privacy::holds_database(path) && in_session())"));
}

/// The late path refuses a session what the worker does: a write to the
/// account records, and a run of a daemon Endpoint Security keeps unseen.
/// The second only where the session is shown, since launchd's own start
/// of one cannot be placed.
#[test]
fn the_late_path_keeps_account_records_and_unseen_daemons_from_a_session() {
    let record = "/private/var/db/dslocal/nodes/Default/users/dev.plist";
    assert!(late_planted(record, &|| true) && late_put(record, false, &|| true));
    assert!(!late_planted(record, &|| false) && !late_put(record, true, &|| false), "the developer's");
    assert!(late_put("/private/var/db", true, &|| true), "a folder above, moved");
    assert!(!late_put("/private/var/db", false, &|| true) && !late_planted("/private/var/db/dslocalx/x", &|| true));
    for (known, shown, taken) in [(Some(true), true, true), (Some(false), false, false), (None, false, true)] {
        let ask = SessionAsk::new(|| known);
        assert_eq!((ask.shown_in_session(), ask.in_session()), (shown, taken), "{known:?}");
    }
    let late = body_of(include_str!("../es.rs"), "fn late_refused(");
    assert!(late.contains("(mutes::decide_exec(&path, Some(&late_anyone())).would == Verdict::Deny && session.shown_in_session())"));
    // And an rm of a home folder, by the arguments read for it.
    assert!(late.contains("|| policy::bulk::home::given(&path, &record::read_args(e.args().take(2)).kept).is_some()\n"));
    assert!(late.contains("cwd.as_deref(), str::to_owned).next().is_some())\n                    && session.shown_in_session())"));
}
