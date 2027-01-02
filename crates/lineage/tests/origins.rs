//! Origin classes: every decision that reads a session's profile, made for
//! every kind through the decision itself, gives the answer the check on
//! kinds it replaced gave. `model`'s own test holds each profile field to
//! that check; this one holds each call site to it, so a field read in the
//! wrong place shows as a wrong decision.

use std::time::{Duration, SystemTime};

use lineage::{Exec, Matcher, RootRule, Tracker};
use model::{AgentKind, AgentTag, Answer, EventKind, Guard, Mode, OriginClass, Outer, ProcessInfo, ProcessToken, Record, Target, Verdict, SCHEMA};
use policy::grant::{decide_open_guarded, Exception, FileKey, Grantee, Guards, Pause};
use policy::mount::{self, Mounter};
use policy::{persist, prompt, reads, Code, Platform};

const KINDS: [AgentKind; 13] = [
    AgentKind::ClaudeCode,
    AgentKind::Codex,
    AgentKind::InstallScript,
    AgentKind::SelfTest,
    AgentKind::BuildScript,
    AgentKind::GeminiCli,
    AgentKind::CopilotCli,
    AgentKind::OpenCode,
    AgentKind::CursorAgent,
    AgentKind::Aider,
    AgentKind::KiroCli,
    AgentKind::Cline,
    AgentKind::OpenClaw,
];

/// The check the rules made before classes, word for word.
fn old_is_script(kind: AgentKind) -> bool {
    matches!(kind, AgentKind::InstallScript | AgentKind::BuildScript)
}

fn tag(kind: AgentKind) -> AgentTag {
    AgentTag {
        kind,
        session: "800.2".into(),
        root_token: ProcessToken::for_test(800, 2),
        outer: None,
    }
}

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_owned()).collect()
}

/// R-012, R-021, R-022 and a mount anywhere: refused to a script's session,
/// as `is_script()` decided, and to no other.
#[test]
fn a_scripts_refusals_follow_the_old_check_for_every_kind() {
    // FREAD, from `sys/fcntl.h`.
    let read = 0x0001;
    for kind in KINDS {
        let t = tag(kind);
        let refused = if old_is_script(kind) { Verdict::Deny } else { Verdict::Allow };
        let started = policy::decide_exec(Some(&t), true).would;
        assert_eq!(started == Verdict::Deny, old_is_script(kind), "{kind:?} R-012");
        assert_ne!(policy::decide_exec(Some(&t), false).would, Verdict::Deny, "{kind:?} R-012 without an agent");
        assert_eq!(prompt::decide_osascript(&args(&["osascript", "-e", "return 1"]), Some(&t)).would, refused, "{kind:?} R-021");
        assert_eq!(reads::decide_open("/Users/e2/work/app/.env", read, Some(&t)).would, refused, "{kind:?} R-022 open");
        let moved = reads::decide_move("/Users/e2/work/app/.env", "/tmp/x", false, Some(&t)).would;
        assert_eq!(moved, refused, "{kind:?} R-022 move");
        assert_eq!(mount::decide_at("/Users/e2/mnt", None, &|_| false, Some(&t)).would, refused, "{kind:?} AUTH_MOUNT");
        let run = mount::decide_run(Mounter::Hdiutil, &args(&["hdiutil", "attach", "/tmp/x.dmg"]), true, Some("/Users/e2"), &|_| false, Some(&t));
        assert_eq!(run.0.would, refused, "{kind:?} hdiutil attach");
    }
}

/// An exception and a pause soften an agent's or the probe's refused read,
/// never a script's (`!is_script()`).
#[test]
fn exceptions_and_pause_follow_the_old_check_for_every_kind() {
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let later = now + Duration::from_secs(3600);
    let file = FileKey { device: 1, inode: 2 };
    for kind in KINDS {
        let t = tag(kind);
        let exceptions = [Exception::restore(file, Grantee::Session(t.session.clone()), later)];
        let with = |guards: &Guards<'_>| {
            decide_open_guarded(Some(policy::AWS), Some(file), Some(&t), &Code::UNKNOWN, &[], guards, now, false)
        };
        let none = with(&Guards::NONE);
        assert_eq!((none.decision.would, none.guard), (Verdict::Deny, None), "{kind:?} unguarded");
        let excepted = with(&Guards { exceptions: &exceptions, pause: None });
        let paused = with(&Guards { exceptions: &[], pause: Some(Pause::until(later)) });
        if old_is_script(kind) {
            assert_eq!((excepted.decision.would, excepted.guard), (Verdict::Deny, None), "{kind:?} exception");
            assert_eq!((paused.decision.would, paused.guard), (Verdict::Deny, None), "{kind:?} pause");
        } else {
            assert_eq!((excepted.decision.would, excepted.guard), (Verdict::Allow, Some(Guard::Exception)), "{kind:?} exception");
            assert_eq!((paused.decision.would, paused.guard), (Verdict::Log, Some(Guard::Pause)), "{kind:?} pause");
        }
    }
}

/// R-013: a script's and the probe's writes are refused (`is_script() ||
/// SelfTest`), an agent's program on the PATH told; and installed code in a
/// script's own project is its build (`is_script()` again), let through, or
/// told inside an agent's session. The paths are Homebrew's on macOS, so
/// macOS's places are named, and the test means the same on any host.
#[test]
fn files_that_run_code_later_follow_the_old_checks_for_every_kind() {
    let own = Some("/opt/homebrew/lib/node_modules/sharp");
    let built = "/opt/homebrew/lib/node_modules/sharp/build/Release/sharp.node";
    for kind in KINDS {
        let t = tag(kind);
        let refused = old_is_script(kind) || kind == AgentKind::SelfTest;
        let on_path = persist::decide_on(Platform::MacOs, "/opt/homebrew/bin/x", Some(&t), &Code::UNKNOWN, None).would;
        assert_eq!(on_path, if refused { Verdict::Deny } else { Verdict::Log }, "{kind:?} PATH");
        let d = persist::decide_on(Platform::MacOs, built, Some(&t), &Code::UNKNOWN, own);
        let want = match (old_is_script(kind), refused) {
            (true, _) => (Verdict::Allow, None),
            (false, true) => (Verdict::Deny, Some("R-013")),
            (false, false) => (Verdict::Log, Some("R-013")),
        };
        assert_eq!((d.would, d.rule), want, "{kind:?} own build");
        let nested = AgentTag {
            outer: Some(Outer { kind: AgentKind::ClaudeCode, session: "100.1".into(), outside: None }),
            ..t
        };
        if old_is_script(kind) {
            let d = persist::decide_on(Platform::MacOs, built, Some(&nested), &Code::UNKNOWN, own);
            assert_eq!((d.would, d.rule), (Verdict::Log, Some("R-013")), "{kind:?} own build inside an agent's session");
        }
    }
}

/// A process image's exec, from a parent the tracker knows.
fn exec(token: ProcessToken, parent: ProcessToken, path: &str) -> Exec<'_> {
    Exec {
        token,
        prior_token: None,
        parent_token: Some(parent),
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
    }
}

fn record(agent: AgentTag) -> Record {
    let actor = ProcessInfo {
        pid: 101,
        token: ProcessToken::for_test(101, 2),
        path: "/b".into(),
        signing_id: None,
        team_id: None,
        code: None,
    };
    Record {
        late: false,
        mach_time: None,
        project: None,
        claimed_package: None,
        wrote: false,
        trunc: false,
        schema: SCHEMA,
        ts: model::rfc3339_utc(SystemTime::UNIX_EPOCH),
        run: "r".into(),
        seq: 0,
        mode: Mode::Enforce,
        event: EventKind::NotifyExec,
        msg_version: 8,
        actor: actor.clone(),
        target: Target::Process(actor),
        parent_token: None,
        responsible_token: None,
        agent: Some(agent),
        marker: None,
        would: Verdict::Log,
        sent: Answer::Allow,
        cache: false,
        rule: None,
        latency_us: 0,
        case: None,
        canary: None,
        guard: None,
        credential_env: Vec::new(),
        tripwire: Vec::new(),
        npm_lifecycle_event: None,
        build_env: None,
        args: Vec::new(),
    }
}

/// For every pair of kinds, a root of the second started inside the first's
/// session gets a session of its own inside it exactly when the inner is a
/// script and the outer is not (`start`); and a record holds such an outer
/// session exactly then (`Record::validate`).
#[test]
fn sessions_nest_as_the_old_check_nested_them_for_every_pair_of_kinds() {
    for outer in KINDS {
        for inner in KINDS {
            let mut tr = Tracker::new(vec![
                RootRule { kind: outer, matcher: Matcher::Path("/a".into()) },
                RootRule { kind: inner, matcher: Matcher::Path("/b".into()) },
            ]);
            let (launchd, root, child) = (ProcessToken::for_test(1, 1), ProcessToken::for_test(100, 1), ProcessToken::for_test(101, 2));
            let first = tr.on_exec(&exec(root, launchd, "/a")).expect("the first root starts a session");
            assert_eq!((first.kind, first.outer.is_none()), (outer, true), "{outer:?}");
            let got = tr.on_exec(&exec(child, root, "/b")).expect("a child of a session is in one");
            let nests = old_is_script(inner) && !old_is_script(outer);
            let want = if nests {
                AgentTag {
                    kind: inner,
                    session: "101.2".into(),
                    root_token: child,
                    outer: Some(Outer { kind: outer, session: "100.1".into(), outside: None }),
                }
            } else {
                first.clone()
            };
            assert_eq!(got, want, "{inner:?} inside {outer:?}");
            let held = AgentTag {
                outer: Some(Outer { kind: outer, session: "100.1".into(), outside: None }),
                ..tag(inner)
            };
            assert_eq!(record(held).validate().is_ok(), nests, "{inner:?} recorded inside {outer:?}");
        }
    }
}

/// On Linux, a connection to a socket as good as root is refused to an
/// install or build script's session, a content handler's child's and a
/// listener's child's, and told to the other four classes.
#[test]
fn the_sockets_as_good_as_root_are_refused_to_three_of_the_seven_classes() {
    let refused = [OriginClass::Package, OriginClass::Content, OriginClass::Exposed];
    let told = [OriginClass::Agent, OriginClass::Probe, OriginClass::Pipeline, OriginClass::Remote];
    for class in refused {
        assert!(class.profile().root_sockets_refused, "{class:?}");
    }
    for class in told {
        assert!(!class.profile().root_sockets_refused, "{class:?}");
    }
}

/// Through the tracker: for every pair of kinds, the script's session inside
/// an agent's is refused the sockets as good as root and the agent's own is
/// told, and a script's session with nothing outside it is refused.
#[test]
fn a_scripts_session_is_refused_the_sockets_as_good_as_root_inside_any_kind() {
    for outer in KINDS {
        for inner in KINDS {
            let mut tr = Tracker::new(vec![
                RootRule { kind: outer, matcher: Matcher::Path("/a".into()) },
                RootRule { kind: inner, matcher: Matcher::Path("/b".into()) },
            ]);
            let (launchd, root, child) = (ProcessToken::for_test(1, 1), ProcessToken::for_test(100, 1), ProcessToken::for_test(101, 2));
            let first = tr.on_exec(&exec(root, launchd, "/a")).expect("the first root starts a session");
            assert_eq!(first.profile().root_sockets_refused, old_is_script(outer), "{outer:?} alone");
            let got = tr.on_exec(&exec(child, root, "/b")).expect("a child of a session is in one");
            let want = old_is_script(inner) || old_is_script(outer);
            assert_eq!(got.profile().root_sockets_refused, want, "{inner:?} inside {outer:?}");
        }
    }
}
