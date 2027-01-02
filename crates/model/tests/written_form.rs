//! The decision log's written form: every record of the release runs' logs
//! kept in `testdata/recorded/`, read and written again, matches its line
//! byte for byte. A change to a shared type, such as how a process is named,
//! must leave what a log says, and how it reads, as it was.

use std::path::{Path, PathBuf};
use std::process::Command;

use model::{Answer, EventKind, Record, Target, Verdict};

/// The decision logs of a release run on macOS 26 and of one on macOS 27.
fn logs() -> Vec<PathBuf> {
    let recorded = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/recorded");
    ["macos26/goal1/decisions", "macos26/goal2/guardd", "macos27/goal1/decisions", "macos27/goal2/guardd"].iter().map(|l| recorded.join(format!("release-2026-11-27-b-{l}.jsonl.gz"))).collect()
}

fn gunzip(path: &Path) -> String {
    // gzip ships with macOS and Linux; no decompression crate needed.
    let out = Command::new("gunzip")
        .arg("-c")
        .arg(path)
        .output()
        .unwrap_or_else(|e| panic!("cannot run gunzip on {}: {e}", path.display()));
    assert!(out.status.success(), "gunzip failed on {}", path.display());
    String::from_utf8(out.stdout).unwrap_or_else(|e| panic!("{} is not UTF-8: {e}", path.display()))
}

#[test]
fn every_record_of_the_release_runs_is_written_back_byte_for_byte() {
    let logs = logs();
    // One thread a log, so the check takes as long as the longest log.
    let total: usize = std::thread::scope(|s| {
        let checks: Vec<_> = logs.iter().map(|log| s.spawn(move || written_back(log))).collect();
        checks.into_iter().map(|c| c.join().expect("a log's check")).sum()
    });
    eprintln!("{total} records in all");
}

/// Every line of `log` read as a record and written again: the same bytes.
/// The number of records.
fn written_back(log: &Path) -> usize {
    let text = gunzip(log);
    let mut records = 0;
    for (i, line) in text.lines().enumerate() {
        let r: Record = serde_json::from_str(line).unwrap_or_else(|e| panic!("{} line {}: {e}", log.display(), i + 1));
        let again = serde_json::to_string(&r).unwrap();
        assert!(again == line, "{} line {}: written back as\n{again}\nnot\n{line}", log.display(), i + 1);
        records += 1;
    }
    assert!(records > 0, "{}: no records", log.display());
    eprintln!("{}: {records} records written back byte for byte", log.display());
    records
}

/// A record of either of R-033's notices is written back byte for byte, as
/// every record of the release runs is: a real record's line given each kind
/// in turn, read and written again.
#[test]
fn a_record_of_an_attach_or_a_thread_made_in_another_process_is_written_back_byte_for_byte() {
    let text = gunzip(&logs()[0]);
    let line = text.lines().find(|l| l.contains("\"event\":\"auth_open\"")).expect("an open's record");
    for name in ["notify_trace", "notify_remote_thread_create", "notify_signal"] {
        let line = line.replacen("\"event\":\"auth_open\"", &format!("\"event\":\"{name}\""), 1);
        let r: Record = serde_json::from_str(&line).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(serde_json::to_string(&r).unwrap(), line, "{name}");
        assert!(!r.event.is_auth(), "{name}");
    }
}

/// A record of each of the system services' notices, an XPC connection and a
/// background task item added or removed, and of a removed attribute's, is
/// written back byte for byte: a
/// real record given each kind and its target, written, read and written
/// again, with its target in the words the written form names, and valid.
#[test]
fn a_record_of_a_notice_with_a_target_of_its_own_is_written_back_byte_for_byte() {
    let text = gunzip(&logs()[0]);
    let line = text.lines().find(|l| l.contains("\"event\":\"auth_open\"")).expect("an open's record");
    let real: Record = serde_json::from_str(line).unwrap();
    let service = Target::Service { name: "com.apple.cfprefsd.daemon".into(), domain: "user".into() };
    let with_executable = Target::LaunchItem { item_type: "agent".into(), item: "file:///Users/dev/Library/LaunchAgents/x.plist".into(), executable: "/usr/bin/true".into() };
    let without = Target::LaunchItem { item_type: "login_item".into(), item: "file:///Applications/Stand.app/".into(), executable: String::new() };
    let cases = [
        ("notify_xpc_connect", EventKind::NotifyXpcConnect, service, r#""target":{"type":"service","name":"com.apple.cfprefsd.daemon","domain":"user"}"#),
        ("notify_iokit_open", EventKind::NotifyIokitOpen, Target::Service { name: "IOHIDLibUserClient".into(), domain: "iokit".into() }, r#""target":{"type":"service","name":"IOHIDLibUserClient","domain":"iokit"}"#),
        ("notify_deleteextattr", EventKind::NotifyDeleteextattr, Target::File { path: "/Users/dev/Downloads/x.dmg".into(), alias_of: None }, r#""target":{"type":"file","path":"/Users/dev/Downloads/x.dmg"}"#),
        ("notify_btm_launch_item_add", EventKind::NotifyBtmLaunchItemAdd, with_executable, r#""target":{"type":"launch_item","item_type":"agent","item":"file:///Users/dev/Library/LaunchAgents/x.plist","executable":"/usr/bin/true"}"#),
        ("notify_btm_launch_item_remove", EventKind::NotifyBtmLaunchItemRemove, without, r#""target":{"type":"launch_item","item_type":"login_item","item":"file:///Applications/Stand.app/"}"#),
    ];
    for (name, event, target, words) in cases {
        let mut r = real.clone();
        r.event = event;
        r.target = target;
        r.would = Verdict::Log;
        r.sent = Answer::Allow;
        r.rule = None;
        r.guard = None;
        r.agent = None;
        r.canary = None;
        r.tripwire = Vec::new();
        assert_eq!(r.validate(), Ok(()), "{name}");
        let written = serde_json::to_string(&r).unwrap();
        assert!(written.contains(&format!("\"event\":\"{name}\"")) && written.contains(words), "{name}: {written}");
        let back: Record = serde_json::from_str(&written).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(serde_json::to_string(&back).unwrap(), written, "{name}");
        assert!(!back.event.is_auth(), "{name}");
    }
}

/// A record of an open that wrote or truncated, and one of the exec that
/// started a session with its project, are written back byte for byte, and
/// the real record they were made from, which has neither, is written as it
/// was: the three fields come last and only when set.
#[test]
fn a_record_with_a_project_or_an_opens_flags_is_written_back_byte_for_byte_and_an_older_one_is_unchanged() {
    let text = gunzip(&logs()[0]);
    let line = text.lines().find(|l| l.contains("\"event\":\"auth_open\"") && l.ends_with('}') && !l.contains("\"mach_time\"")).expect("an open's record");
    let real: Record = serde_json::from_str(line).unwrap();
    assert_eq!(serde_json::to_string(&real).unwrap(), line, "an older record is written as it was");
    assert!(!real.wrote && !real.trunc && real.project.is_none());
    for (extra, wrote, trunc) in [(r#","wrote":true"#, true, false), (r#","wrote":true,"trunc":true"#, true, true)] {
        let with = format!("{},{}", &line[..line.len() - 1], &extra[1..]) + "}";
        let r: Record = serde_json::from_str(&with).unwrap_or_else(|e| panic!("{extra}: {e}"));
        assert_eq!((r.wrote, r.trunc), (wrote, trunc), "{extra}");
        assert_eq!(serde_json::to_string(&r).unwrap(), with, "{extra}");
    }
    let exec = logs()
        .iter()
        .find_map(|log| {
            let text = gunzip(log);
            let found = text.lines().find(|l| {
                (l.contains("\"event\":\"notify_exec\"") || l.contains("\"event\":\"auth_exec\""))
                    && l.contains("\"agent\":{")
                    && l.ends_with('}')
                    && !l.contains("\"mach_time\"")
            });
            found.map(str::to_owned)
        })
        .expect("a session's exec record");
    let with = format!(r#"{},"project":"/Users/dev/app"}}"#, &exec[..exec.len() - 1]);
    let r: Record = serde_json::from_str(&with).unwrap();
    assert_eq!(r.project.as_deref(), Some("/Users/dev/app"));
    assert_eq!(serde_json::to_string(&r).unwrap(), with);
}

mod windows {
    use model::{AgentKind, AgentTag, Answer, EventKind, Mode, ProcessInfo, ProcessKey, ProcessToken, Record, RecordError, Target, Users, Verdict};

    fn token(pid: u32, generation: u32) -> ProcessToken {
        ProcessToken { key: ProcessKey { pid, generation }, users: Users { asid: 0x3e7, ..Users::default() } }
    }

    fn actor() -> ProcessInfo {
        ProcessInfo { pid: 812, token: token(812, 2), path: r"C:\Users\dev\tools\agent.exe".into(), signing_id: Some("agent.exe".into()), team_id: Some("A Publisher".into()), code: None }
    }

    /// A record as the observer's core makes one, with the kind and target a
    /// case names.
    fn record(event: EventKind, target: Target, mode: Mode, would: Verdict, sent: Answer) -> Record {
        Record {
            schema: model::SCHEMA,
            ts: "2027-01-15T08:00:00.000000Z".into(),
            run: "run-1".into(),
            seq: 7,
            mode,
            event,
            msg_version: 0,
            actor: actor(),
            target,
            parent_token: Some(token(700, 1)),
            responsible_token: None,
            agent: Some(AgentTag { kind: AgentKind::ClaudeCode, session: "700.1".into(), root_token: token(700, 1), outer: None }),
            marker: None,
            would,
            sent,
            cache: false,
            rule: Some("R-013".into()),
            latency_us: 0,
            case: None,
            guard: None,
            credential_env: Vec::new(),
            npm_lifecycle_event: None,
            build_env: None,
            args: Vec::new(),
            canary: None,
            late: false,
            tripwire: Vec::new(),
            mach_time: None,
            project: None,
            claimed_package: None,
            wrote: false,
            trunc: false,
        }
    }

    fn told(event: EventKind, target: Target) -> Record {
        record(event, target, Mode::Observe, Verdict::Log, Answer::Allow)
    }

    fn file() -> Target {
        Target::File { path: r"C:\Users\dev\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a.lnk".into(), alias_of: None }
    }

    fn registry() -> Target {
        Target::WinRegistry { key: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(), value: Some("updater".into()), operation: "set".into() }
    }

    fn service() -> Target {
        Target::WinService { kind: "service".into(), name: "Updater".into(), image: r"C:\Users\dev\u.exe".into() }
    }

    fn pipe() -> Target {
        Target::Socket { path: r"\\.\pipe\openssh-ssh-agent".into(), alias_of: None }
    }

    fn handle() -> Target {
        Target::Signal { process: ProcessInfo { pid: 1204, token: token(1204, 1), path: r"C:\Windows\System32\lsass.exe".into(), signing_id: None, team_id: None, code: None }, signal: 0 }
    }

    /// One record of each Windows kind, each with the target it is made with.
    fn every_kind() -> Vec<Record> {
        let refused = record(EventKind::AuthWinAccess, file(), Mode::Enforce, Verdict::Deny, Answer::Deny);
        vec![
            told(EventKind::NotifyWinFile, file()),
            told(EventKind::NotifyWinRegistry, registry()),
            told(EventKind::NotifyWinPipe, pipe()),
            told(EventKind::NotifyWinService, service()),
            told(EventKind::NotifyWinHandle, handle()),
            told(EventKind::NotifyWinConnect, Target::Socket { path: "192.0.2.10:3389".into(), alias_of: None }),
            refused.clone(),
            Record { target: registry(), ..refused },
            record(EventKind::NotifyWinFile, file(), Mode::Observe, Verdict::Deny, Answer::Allow),
        ]
    }

    /// Each record is written, read and written again to the same bytes.
    #[test]
    fn each_windows_record_is_written_back_byte_for_byte() {
        let all = every_kind();
        assert!(all.len() >= 9);
        for r in &all {
            r.validate().unwrap_or_else(|e| panic!("{:?} {:?}: {e}", r.event, r.target));
            let line = serde_json::to_string(r).expect("written");
            let back: Record = serde_json::from_str(&line).expect("read");
            assert_eq!(&back, r);
            assert_eq!(serde_json::to_string(&back).expect("written again"), line);
        }
    }

    /// The written names of the new kinds and targets are the ones the log
    /// documents.
    #[test]
    fn the_written_names_are_the_documented_ones() {
        let names: Vec<String> = every_kind().iter().take(7).map(|r| serde_json::to_value(r.event).expect("a kind").as_str().expect("a name").to_owned()).collect();
        assert_eq!(names, ["notify_win_file", "notify_win_registry", "notify_win_pipe", "notify_win_service", "notify_win_handle", "notify_win_connect", "auth_win_access"]);
        let line = serde_json::to_string(&registry()).expect("written");
        assert_eq!(line, r#"{"type":"win_registry","key":"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run","value":"updater","operation":"set"}"#);
        let bare = Target::WinRegistry { key: "HKLM".into(), value: None, operation: "create".into() };
        assert_eq!(serde_json::to_string(&bare).expect("written"), r#"{"type":"win_registry","key":"HKLM","operation":"create"}"#);
        assert_eq!(serde_json::to_string(&service()).expect("written"), r#"{"type":"win_service","kind":"service","name":"Updater","image":"C:\\Users\\dev\\u.exe"}"#);
    }

    /// Only the access Windows refused is an AUTH kind; the others are told.
    #[test]
    fn only_the_access_windows_refused_is_an_auth_kind() {
        let auth: Vec<(EventKind, bool)> = every_kind().iter().take(7).map(|r| (r.event, r.event.is_auth())).collect();
        assert_eq!(auth.iter().filter(|(_, a)| *a).count(), 1);
        assert!(auth.contains(&(EventKind::AuthWinAccess, true)));
        for (kind, is_auth) in auth {
            assert!(kind.is_windows(), "{kind:?}");
            assert_eq!(is_auth, kind == EventKind::AuthWinAccess, "{kind:?}");
        }
        for kind in [EventKind::AuthOpen, EventKind::NotifyExec, EventKind::NotifyRemoteLogin, EventKind::AuthUipcConnect] {
            assert!(!kind.is_windows(), "{kind:?}");
        }
    }

    /// A Windows target with another kind, and a Windows kind with a target
    /// that does not fit it, are not records.
    #[test]
    fn a_windows_target_with_another_kind_and_the_reverse_are_not_records() {
        let wrong = |event, target| record(event, target, Mode::Observe, Verdict::Log, Answer::Allow).validate();
        for event in [EventKind::AuthOpen, EventKind::NotifyExec, EventKind::NotifyFork, EventKind::AuthUipcConnect, EventKind::NotifyWinFile, EventKind::NotifyWinService, EventKind::NotifyWinPipe] {
            assert_eq!(wrong(event, registry()), Err(RecordError::WinMismatch), "{event:?} with a registry key");
        }
        for event in [EventKind::AuthOpen, EventKind::NotifyExec, EventKind::NotifyWinFile, EventKind::NotifyWinRegistry, EventKind::NotifyWinHandle] {
            assert_eq!(wrong(event, service()), Err(RecordError::WinMismatch), "{event:?} with a service");
        }
        for (event, target) in [
            (EventKind::NotifyWinFile, pipe()),
            (EventKind::NotifyWinRegistry, file()),
            (EventKind::NotifyWinPipe, file()),
            (EventKind::NotifyWinConnect, handle()),
            (EventKind::NotifyWinService, registry()),
            (EventKind::NotifyWinHandle, file()),
        ] {
            assert_eq!(wrong(event, target.clone()), Err(RecordError::WinMismatch), "{event:?} with {target:?}");
        }
        // The kinds the other platforms have keep their own targets.
        for (event, target) in [(EventKind::AuthOpen, file()), (EventKind::AuthUipcConnect, pipe()), (EventKind::AuthSignal, handle())] {
            assert_eq!(wrong(event, target), Ok(()));
        }
    }

    /// An access Windows refused is a refusal, in enforce mode, and never a
    /// told one.
    #[test]
    fn an_access_windows_refused_is_a_refusal_and_nothing_else() {
        let access = |mode, would, sent| record(EventKind::AuthWinAccess, file(), mode, would, sent).validate();
        assert_eq!(access(Mode::Enforce, Verdict::Deny, Answer::Deny), Ok(()));
        assert_eq!(access(Mode::Observe, Verdict::Deny, Answer::Allow), Err(RecordError::WinMismatch));
        assert_eq!(access(Mode::Enforce, Verdict::Log, Answer::Allow), Err(RecordError::WinMismatch));
        assert_eq!(access(Mode::Enforce, Verdict::Allow, Answer::Allow), Err(RecordError::WinMismatch));
        assert_eq!(access(Mode::Enforce, Verdict::Deny, Answer::Allow), Err(RecordError::WinMismatch));
        // Whatever else is wrong with one, it is named for what it is.
        assert_eq!(access(Mode::Observe, Verdict::Deny, Answer::Deny), Err(RecordError::WinMismatch));
        assert_eq!(access(Mode::Enforce, Verdict::Log, Answer::Deny), Err(RecordError::WinMismatch));
        // A told record that would have refused is the model's one form: observe, deny, allowed.
        assert_eq!(record(EventKind::NotifyWinFile, file(), Mode::Observe, Verdict::Deny, Answer::Allow).validate(), Ok(()));
        assert_eq!(record(EventKind::NotifyWinFile, file(), Mode::Observe, Verdict::Deny, Answer::Deny).validate(), Err(RecordError::NotifyWithDeny));
    }
}
