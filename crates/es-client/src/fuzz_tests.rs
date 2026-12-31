//! What `guardd` reads fed mutated input: its configuration, root's own,
//! the root rules and content handlers in it, the block history and the
//! record of the keys' agent's sockets, and an exec's arguments, which a
//! session chooses.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

use crate::cli;
use crate::fuzz::{self, Target};
use crate::keys_record;
use crate::record::{MAX_ARGS, MAX_ARGS_BYTES, MAX_TEXT, cap_text, read_args, read_text};

const DAEMON: &str = r#"{
    "version": 1,
    "mode": "enforce",
    "log": "/Library/Logs/Guard/decisions.jsonl",
    "log_max_bytes": 52428800,
    "guards": "/Library/Application Support/Guard/guards.json",
    "roots": ["claude_code:team:Q6L2SF6YDW:com.anthropic.claude-code", "codex:team:2DC432GLL2:codex", "install_script:npm", "build_script:cargo", "gemini_cli:script:/lib/node_modules/@google/gemini-cli/dist/index.js"],
    "consumers": ["ssh:platform:com.apple.ssh", "git:platform:com.apple.git", "gh:cdhash:2e3eb377881dca0f24c407abcc4b933ec3d66ecf"],
    "quiet": true
}"#;

fn configs() -> Vec<Vec<u8>> {
    let full = DAEMON.replace(
        "\"quiet\": true",
        r#""quiet": true, "log_keep": 5, "log_level": "decisions", "exec_events": "auth", "run": "r1", "control_socket": "/var/run/guard/guardd.sock",
        "control_service": "local.guard.control", "network_service": "local.guard.network", "history": "/Library/Application Support/Guard/history.jsonl",
        "forward_blocks": true, "tripwire": {"setting": "told", "threshold": 5, "window_s": 600, "day_threshold": 20},
        "footholds": {"remote": "told", "content": "told", "handlers": ["viewer=own:platform:com.apple.Preview"], "exposed": "off", "listing_interval_s": 60},
        "network": {"network": "told", "agents_refused": false, "remote": "told"}, "ssh_agent": {"accounts": [{"uid": 501}]},
        "volumes": {"setting": "refused", "own": ["/Volumes/My Disk", "/Volumes/Backup"]},
        "broker": true, "broker_cdhash": "2e3eb377881dca0f24c407abcc4b933ec3d66ecf", "guard_cdhash": "0123456789abcdef0123456789abcdef01234567""#,
    );
    vec![DAEMON.as_bytes().to_vec(), full.into_bytes()]
}

/// A configuration is taken only with every rule of its own met.
#[test]
fn the_configuration_is_taken_only_when_valid() {
    for c in configs() {
        cli::from_json(&String::from_utf8(c).unwrap()).expect("the corpus is valid");
    }
    fuzz::run(Target::new("guardd-config", configs()), |bytes| {
        let text = String::from_utf8_lossy(bytes);
        let Ok(c) = cli::from_json(&text) else { return };
        assert!(c.log.is_absolute() && !c.roots.is_empty());
        assert!(c.guards.as_deref().is_none_or(std::path::Path::is_absolute));
        assert!(c.history.as_ref().is_none_or(|h| h.is_absolute() && *h != c.log));
        assert!(!c.forward_blocks || c.history.is_some());
        let rotation = c.rotation.expect("a daemon's log always rotates");
        assert!(rotation.max_bytes >= 64 * 1024 && (1..=100).contains(&rotation.keep));
        assert!(c.broker_cdhash.is_none_or(|h| h != [0; 20] && c.broker) && c.guard_cdhash.is_none_or(|h| h != [0; 20]));
        assert!(c.credential_boundary || (c.consumers.is_empty() && c.guards.is_none() && c.ssh_agent.is_none()));
        assert!(c.volumes.own.len() <= cli::MAX_OWN_VOLUMES && c.volumes.own.iter().all(|m| m.starts_with('/') && !m.trim_end_matches('/').is_empty() && !m.chars().any(char::is_control)));
        assert_eq!(cli::from_json(&text), Ok(c));
    });
}

/// A root rule or a content handler is taken only in its forms.
#[test]
fn a_root_rule_or_handler_is_taken_only_in_its_forms() {
    let corpus = ["claude_code:team:Q6L2SF6YDW:com.anthropic.claude-code", "codex:signing:codex", "aider:file:aider", "self_test:path:/Library/Application Support/Guard/bin/guard-probe", "gemini_cli:script:/a/b.js", "viewer=own:platform:com.apple.Preview", "opener=child:team:ABCDE12345:com.example.open"]
        .map(|s| s.as_bytes().to_vec())
        .to_vec();
    fuzz::run(Target::new("guardd-root-rule", corpus), |bytes| {
        let s = String::from_utf8_lossy(bytes);
        if let Ok(r) = cli::parse_root(&s) {
            assert_eq!(cli::parse_root(&cli::describe_root(&r)), Ok(r), "{s:?}");
        }
        let _ = cli::parse_handler(&s);
        let _ = cli::check_handler(&s);
    });
}

fn guards_files() -> Vec<Vec<u8>> {
    let one = "0123456789abcdef0123456789abcdef01234567";
    vec![
        format!(
            r#"{{"version": 1, "pause_until_unix": 2000000000, "exceptions": [
                {{"device": 1, "inode": 2, "expires_unix": 2000000000, "platform": "com.apple.cat"}},
                {{"device": 1, "inode": 2, "expires_unix": 2000000000, "team": "VEKTX9H2N7", "id": "gh"}},
                {{"device": 1, "inode": 2, "expires_unix": 2000000000, "cdhash": "{one}"}},
                {{"device": 1, "inode": 2, "expires_unix": 2000000000, "session": "123.4", "path": "/Users/e2/.aws/credentials", "granted_unix": 1999990000, "boot": "A", "uid": 501}}
            ]}}"#
        )
        .into_bytes(),
        br#"{"version": 1, "exceptions": [
            {"device": 1, "inode": 3, "expires_unix": 2000000000, "platform": "com.apple.ssh", "path": "/Users/e2/.ssh/id_ed25519", "uid": 501},
            {"device": 1, "inode": 4, "expires_unix": 1000, "session": "123.4", "uid": 502},
            {"device": 1, "inode": 5, "expires_unix": 2000000000, "platform": "com.apple.cat"}
        ], "hosts": [{"host": "docs.example.com", "expires_unix": 2000000000, "session": "123.4", "uid": 501}]}"#
            .to_vec(),
        br#"{"version": 1, "resumes": [{"session": "4656.9104", "at_ms": 1000000}], "hosts": [{"host": "docs.example.com", "expires_unix": 200, "session": "200.3", "boot": "B"}, {"host": "2606:2800:220:1::1", "expires_unix": 200, "kind": "claude_code"}]}"#.to_vec(),
        br#"{"version": 1}"#.to_vec(),
    ]
}

/// The guards file as guardd reads it: put in force exactly when the
/// shared reading takes the file, with every exception and host the file
/// holds for the boot and its pause.
#[test]
fn the_guards_file_is_put_in_force_exactly_as_it_reads() {
    fuzz::run(Target::new("guardd-guards-file", guards_files()), |bytes| {
        let text = String::from_utf8_lossy(bytes);
        let read = control::guardfile::parse(&text);
        for boot in [Some("A"), None] {
            let state = control::guards::parse_in(&text, boot);
            assert_eq!(state.is_ok(), read.is_ok(), "{state:?}");
            let (Ok(state), Ok(f)) = (state, &read) else { continue };
            assert_eq!(state.exceptions.len(), f.exceptions.iter().filter(|e| e.holds_in(boot)).count());
            assert_eq!(state.hosts.len(), f.hosts.iter().filter(|h| h.holds_in(boot)).count());
            assert_eq!(state.pause.is_some(), f.pause_until_unix.is_some());
        }
    });
}

/// The whole of one reload of the guards file but its reading from disk:
/// only exceptions the file holds are put in force, one for a file no
/// exception uncovers held back and named once in a run, the file kept as
/// read; and each caller's view of what has not ended holds only what it
/// may see, a session its own, root every one, another account those it
/// granted or, naming no account, those in a file it owns.
#[test]
fn a_reload_puts_in_force_only_what_the_file_holds_and_shows_each_caller_its_own() {
    use control::protocol::Caller;
    use std::collections::HashSet;
    use std::time::{Duration, SystemTime};
    let key = policy::protected("/Users/e2/.ssh/id_ed25519");
    assert!(key.is_some_and(|k| policy::grant::never_applied(k).is_some()), "an SSH key, which no exception uncovers");
    fuzz::run(Target::new("guardd-guards-reload", guards_files()), move |bytes| {
        let Ok(mut read) = control::guards::parse_in(&String::from_utf8_lossy(bytes), Some("A")) else { return };
        read.owner = [None, Some(501), Some(502)][bytes.len() % 3];
        let known = move |_: u64, inode: u64| key.filter(|_| inode.is_multiple_of(3));
        let mut named = HashSet::new();
        let (state, lines) = control::guards::settle(read.clone(), policy::Platform::MacOs, &known, &mut named);
        assert!(state.file == read.file && lines.first() == Some(&state.note));
        assert!(state.exceptions.iter().all(|x| read.exceptions.contains(x)), "only what the file put in force");
        for u in &state.unapplied {
            assert!(read.file.exceptions.iter().any(|e| (e.device, e.inode) == (u.device, u.inode)));
            assert!(!state.exceptions.iter().any(|x| x.file() == policy::grant::FileKey { device: u.device, inode: u.inode }), "held back");
        }
        // Each file no exception uncovers, by what guardd noted of it or
        // else its path, is out of force and listed so.
        for e in &state.file.exceptions {
            let protected = known(e.device, e.inode).or_else(|| e.path.as_deref().and_then(policy::protected));
            if protected.is_some_and(|p| policy::grant::never_applied(p).is_some()) {
                assert!(!state.exceptions.iter().any(|x| x.file() == policy::grant::FileKey { device: e.device, inode: e.inode }), "{e:?} in force");
                assert!(state.unapplied.iter().any(|u| (u.device, u.inode) == (e.device, e.inode)), "{e:?} not listed");
            }
        }
        assert_eq!(control::guards::settle(read.clone(), policy::Platform::MacOs, &known, &mut named).1.len(), 1, "each held back named once in a run");

        let now_unix = (bytes.len() as u64).saturating_mul(1_000_000);
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(now_unix);
        let live: Vec<_> = state.file.exceptions.iter().filter(|e| e.expires_unix > now_unix).collect();
        for caller in [Caller { uid: 0, session: None, kind: None }, Caller { uid: 501, session: None, kind: None }, Caller { uid: 502, session: Some("123.4".into()), kind: None }] {
            let v = control::guards::view(&state, None, now, &caller);
            assert!(v.pause_until_unix.is_none_or(|t| t > now_unix) && v.hosts.iter().all(|h| h.expires_unix > now_unix));
            let may = |e: &&control::guardfile::Entry| match &caller.session {
                Some(s) => e.session.as_deref() == Some(s.as_str()),
                None => caller.uid == 0 || e.uid.or(state.owner) == Some(caller.uid),
            };
            assert_eq!(v.exceptions.len(), live.iter().filter(|e| may(e)).count(), "{caller:?}");
            for x in &v.exceptions {
                assert!(live.iter().any(|e| may(e) && (e.device, e.inode, e.expires_unix) == (x.device, x.inode, x.expires_unix)), "{caller:?} shown {x:?}");
            }
            if caller.session.is_some() || caller.uid == 0 {
                assert_eq!(v.unattributed, None);
            }
        }
    });
}

/// The record of the keys' agent's sockets keeps at most its bound, and
/// reads back.
#[test]
fn the_keys_record_reads_back() {
    let kept = |uid, ino| keys_record::Kept { uid, dev: 16_777_232, ino, path: "/Users/e2/.ssh/agent/s.abc.agent.xyz".into(), pid: 812, generation: 3 };
    let corpus = vec![keys_record::text(&[kept(501, 7), kept(502, 9)]).into_bytes()];
    fuzz::run(Target::new("guardd-keys-record", corpus), |bytes| {
        let got = keys_record::parse(&String::from_utf8_lossy(bytes));
        assert!(got.len() <= keys_record::MAX_KEPT);
        assert_eq!(keys_record::parse(&keys_record::text(&got)), got);
    });
}

/// An exec's arguments, as a session chooses them: what is read of each is
/// what the whole would give cut to its bound, never more, and it says
/// whether that is all.
#[test]
fn an_execs_arguments_are_read_within_their_bounds() {
    let corpus = vec![b"/bin/sh\0-c\0echo hi".to_vec(), [b"launchctl\0".to_vec(), vec![b'x'; 5000], b"\0caf\xc3\xa9\xff\0".to_vec()].concat()];
    fuzz::run(Target::new("guardd-exec-args", corpus), |bytes| {
        let args: Vec<&OsStr> = bytes.split(|&b| b == 0).map(OsStr::from_bytes).collect();
        let read = read_args(args.iter().copied());
        assert!(read.kept.len() <= MAX_ARGS && read.kept.iter().map(String::len).sum::<usize>() <= MAX_ARGS_BYTES);
        let whole: Vec<String> = args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
        if read.whole {
            assert_eq!(read.kept, whole);
        }
        for (max, a) in [MAX_TEXT, 3, 0, 4096].into_iter().zip(args.iter().cycle()) {
            let (text, cut) = read_text(a, max);
            let full = a.to_string_lossy().into_owned();
            assert_eq!(text, cap_text(full.clone(), max), "{:?} at {max}", fuzz::show(a.as_bytes(), 64));
            assert_eq!(cut, text != full);
        }
    });
}

/// The block history, read back at a start: whatever the file holds, at
/// most the newest `limit` blocks, numbered upward, every other line
/// skipped and counted.
#[test]
fn the_block_history_is_read_to_its_end() {
    let dir = std::env::temp_dir().join(format!("guardd-history-fuzz-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let line = |seq| serde_json::to_string(&crate::feed::tests::block_numbered(seq)).unwrap();
    let corpus = vec![format!("{}\n{}\n{}\n", line(1), line(2), line(3)).into_bytes(), format!("{}\n{}", line(9), line(4)).into_bytes()];
    let folder = dir.clone();
    fuzz::run(Target::new("guardd-history", corpus).cases(1500), move |bytes| {
        let path = folder.join("blocks.jsonl");
        std::fs::write(&path, bytes).unwrap();
        let limit = usize::from(bytes.first().copied().unwrap_or(0) % 8);
        let loaded = crate::history::load_any(&path, limit).unwrap();
        assert!(loaded.blocks.len() <= limit);
        assert!(loaded.blocks.windows(2).all(|w| w[0].seq < w[1].seq));
        assert!(loaded.skipped <= bytes.split(|&b| b == b'\n').count());
    });
    let _ = std::fs::remove_dir_all(&dir);
}
