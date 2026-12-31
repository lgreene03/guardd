//! `guard-session` run as the account that runs the tests, with
//! no_new_privs set, so that sudo cannot make it root even where the
//! account may use sudo without a password. Not root, it cannot make a PID
//! namespace or drop groups, so every run but the refusal's gives
//! `--allow-missing`; the Landlock domain, no_new_privs and
//! the environment are applied all the same. What needs root is shown by
//! `scripts/linux/session-check.sh` in the VM. Every value is made up
//! at run time, and no test prints one.
#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const BIN: &str = env!("CARGO_BIN_EXE_guard-session");

fn root() -> bool {
    // SAFETY: reads this process's effective user.
    unsafe { libc::geteuid() == 0 }
}

/// A value made up for this run.
fn stand_in() -> String {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    format!("stand-in-{}-{nanos}", std::process::id())
}

/// A fresh folder for one test, holding `inside/file` and `outside/file`.
fn folder(test: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("guard-session-it-{}-{test}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    for d in ["inside", "outside"] {
        fs::create_dir_all(base.join(d)).expect("a test folder");
        fs::write(base.join(d).join("file"), format!("{d}-decoy\n")).expect("a decoy");
    }
    base
}

fn s(p: &Path) -> &str {
    p.to_str().expect("a UTF-8 path")
}

/// guard-session started with no_new_privs, as a session's own command
/// would be, so that sudo cannot make it root, whatever sudo allows the
/// account running the tests: these tests show the path without root.
fn unprivileged(cmd: &mut Command) -> &mut Command {
    let (one, zero): (libc::c_ulong, libc::c_ulong) = (1, 0);
    // SAFETY: prctl is async-signal-safe and sets a flag of the child.
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, one, zero, zero, zero) == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
        })
    }
}

fn session(args: &[&str], env: &[(&str, &str)]) -> Output {
    unprivileged(Command::new(BIN).args(args).envs(env.iter().copied())).output().expect("guard-session starts")
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn without_root_it_names_what_is_missing_and_runs_nothing_unless_asked() {
    if root() {
        eprintln!("skipped: needs an account that is not root");
        return;
    }
    let dir = folder("refuse");
    let marker = dir.join("ran");
    let out = session(&["--", "touch", s(&marker)], &[]);
    let err = text(&out.stderr);
    assert_eq!(out.status.code(), Some(125), "{err}");
    assert!(err.contains("guard-session: cannot start itself as root through sudo: no_new_privs is set"), "{err}");
    assert!(err.contains("guard-session: not applied: a PID namespace of its own (not started as root"), "{err}");
    assert!(
        err.contains("guard-session: not applied: the session opened in guardd-linux (not started as root, which asking guardd-linux needs)"),
        "{err}"
    );
    assert!(err.contains("not run"), "{err}");
    assert!(err.lines().all(|l| l.starts_with("guard-session: ")), "{err}");
    assert!(!marker.exists(), "the command ran");

    let out = session(&["--allow-missing", "touch", s(&marker)], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(marker.exists(), "the command did not run");
    let _ = fs::remove_dir_all(&dir);
}

/// Without root no mount namespace can be made, so the closed folders
/// cannot be hidden: named as a measure missing, and nothing run.
#[test]
fn without_root_the_closed_folders_are_named_missing() {
    if root() {
        eprintln!("skipped: needs an account that is not root");
        return;
    }
    let dir = folder("closed");
    let marker = dir.join("ran");
    let out = session(&["--closed", s(&dir.join("inside")), "--", "touch", s(&marker)], &[]);
    let err = text(&out.stderr);
    assert_eq!(out.status.code(), Some(125), "{err}");
    assert!(err.contains("guard-session: not applied: the closed folders hidden (not started as root"), "{err}");
    assert!(!marker.exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_command_loses_the_secrets_keeps_the_rest_and_no_output_holds_a_value() {
    let v = stand_in();
    let url = format!("postgres://app:{v}@db.invalid/app");
    let dir = folder("env");
    let dump = dir.join("env");
    let out = session(
        &["--secret", "SERVICE_CONN", "--keep", "KEPT_TOKEN", "--allow-missing", "sh", "-c", "env > \"$1\"", "sh", s(&dump)],
        &[("DEPLOY_TOKEN", &v), ("SERVICE_CONN", &v), ("DATABASE_URL", &url), ("KEPT_TOKEN", "kept"), ("PLAIN_SETTING", "plain")],
    );
    let err = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{}", err.replace(&v, "[stand-in]"));
    let seen = fs::read_to_string(&dump).expect("the session's environment");
    assert!(!seen.contains(&v), "a stand-in reached the command");
    for name in ["DEPLOY_TOKEN", "SERVICE_CONN", "DATABASE_URL"] {
        assert!(!seen.lines().any(|l| l.starts_with(&format!("{name}="))), "{name} reached the command");
    }
    assert!(seen.lines().any(|l| l == "PLAIN_SETTING=plain"));
    assert!(seen.lines().any(|l| l == "KEPT_TOKEN=kept"));
    assert!(err.contains("guard-session: kept KEPT_TOKEN, as --keep asks"), "{}", err.replace(&v, "[stand-in]"));
    assert!(!err.contains(&v) && !text(&out.stdout).contains(&v), "guard-session printed a stand-in");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_domain_hides_processes_outside_it_and_by_default_limits_no_read() {
    if root() {
        eprintln!("skipped: as root the session's PID namespace hides this process before the domain can");
        return;
    }
    let dir = folder("domain");
    // This test process runs as the same user, outside the session's
    // domain, and is visible, since no PID namespace is made without root.
    let environ = format!("/proc/{}/environ", std::process::id());
    let read = "cat \"$1\" > /dev/null";
    let plain = Command::new("sh").args(["-c", read, "sh", &environ]).status().expect("sh");
    assert!(plain.success(), "outside a session the environment should be readable");

    let out = session(&["--allow-missing", "sh", "-c", read, "sh", &environ], &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("Permission denied"), "{}", text(&out.stderr));

    let out = session(&["--allow-missing", "cat", s(&dir.join("outside/file"))], &[]);
    assert_eq!(text(&out.stdout), "outside-decoy\n", "{}", text(&out.stderr));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_read_list_lets_the_command_read_below_it_and_refuses_the_rest() {
    let dir = folder("read");
    let inside = dir.join("inside");
    let out = session(
        &[
            "--allow-missing",
            "--read",
            "/usr",
            "--read",
            "/etc",
            "--read",
            s(&inside),
            "sh",
            "-c",
            "cat \"$1\"; cat \"$2\"",
            "sh",
            s(&inside.join("file")),
            s(&dir.join("outside/file")),
        ],
        &[],
    );
    assert_eq!(text(&out.stdout), "inside-decoy\n");
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("Permission denied"), "{}", text(&out.stderr));

    let out = session(&["--allow-missing", "--read", "/no/such/guard-session/place", "true"], &[]);
    assert_eq!(out.status.code(), Some(125));
    assert!(text(&out.stderr).contains("/no/such/guard-session/place"), "{}", text(&out.stderr));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn no_new_privs_holds_in_the_session() {
    let out = session(&["--allow-missing", "grep", "NoNewPrivs", "/proc/self/status"], &[]);
    assert_eq!(text(&out.stdout), "NoNewPrivs:\t1\n", "{}", text(&out.stderr));
}

#[test]
fn the_status_is_the_commands_and_guard_sessions_own_are_125_to_127() {
    assert_eq!(session(&["--allow-missing", "sh", "-c", "exit 37"], &[]).status.code(), Some(37));
    // guard-session waits for the command, with a namespace or without, so
    // it exits 128 plus the signal that ended the command.
    let killed = session(&["--allow-missing", "sh", "-c", "kill -KILL $$"], &[]).status;
    assert_eq!(killed.code(), Some(128 + libc::SIGKILL), "{killed:?}");

    let out = session(&["--allow-missing", "/no/such/guard-session/program"], &[]);
    assert_eq!(out.status.code(), Some(127));
    assert!(text(&out.stderr).contains("cannot run /no/such/guard-session/program"), "{}", text(&out.stderr));

    let out = session(&["--no-such-option", "true"], &[]);
    assert_eq!(out.status.code(), Some(125));
    assert!(text(&out.stderr).contains("unknown option"));
}

#[test]
fn a_commands_own_125_to_127_are_told_from_guard_sessions_by_its_line() {
    for code in [125, 126, 127] {
        let out = session(&["--allow-missing", "sh", "-c", &format!("exit {code}")], &[]);
        let err = text(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{err}");
        assert!(!err.contains("guard-session: not run:") && !err.contains("guard-session: failed:"), "{err}");
    }
    for (args, code) in [
        (&["--no-such-option", "true"][..], 125),
        (&["--allow-missing", "/no/such/guard-session/program"][..], 127),
        (&["--allow-missing", "/"][..], 126),
    ] {
        let out = session(args, &[]);
        let err = text(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{args:?}: {err}");
        assert!(err.lines().any(|l| l.starts_with("guard-session: not run: ")), "{args:?}: {err}");
    }
}

#[test]
fn a_descriptor_its_caller_left_open_does_not_reach_the_command() {
    use std::os::fd::AsRawFd;
    let dir = folder("descriptor");
    let held = fs::File::open(dir.join("outside/file")).expect("the decoy");
    let raw = held.as_raw_fd();
    let with_nine = |cmd: &mut Command| {
        // SAFETY: dup2 and fcntl are async-signal-safe. They give the
        // child the decoy on descriptor 9, open across the exec: dup2 onto
        // the descriptor it already is, when the decoy is 9 itself, leaves
        // close-on-exec set, so it is cleared after.
        unsafe {
            cmd.pre_exec(move || {
                if libc::dup2(raw, 9) == 9 && libc::fcntl(9, libc::F_SETFD, 0) == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
            });
        }
    };
    let read_nine = "cat <&9";
    let mut plain = Command::new("sh");
    plain.args(["-c", read_nine]);
    with_nine(&mut plain);
    assert_eq!(text(&plain.output().expect("sh").stdout), "outside-decoy\n", "outside a session descriptor 9 should be readable");

    let mut confined = Command::new(BIN);
    unprivileged(&mut confined).args(["--allow-missing", "sh", "-c", read_nine]);
    with_nine(&mut confined);
    let out = confined.output().expect("guard-session starts");
    assert_eq!(text(&out.stdout), "", "the command read descriptor 9");
    assert_ne!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_command_runs_in_a_session_of_its_own() {
    // The session's number is that of the process that made it, which
    // here is the shell that the command's exec made.
    let own = "if [ \"$(cut -d' ' -f6 /proc/self/stat)\" = \"$$\" ]; then echo own; else echo shared; fi";
    let plain = Command::new("sh").args(["-c", own]).output().expect("sh");
    assert_eq!(text(&plain.stdout), "shared\n");
    let out = session(&["--allow-missing", "sh", "-c", own], &[]);
    assert_eq!(text(&out.stdout), "own\n", "{}", text(&out.stderr));
}

/// A runner's command files, empty, and its temporary folder, in `dir`.
fn runner_files(dir: &Path) -> (PathBuf, Vec<(String, String)>) {
    let runner = dir.join("runner");
    fs::create_dir_all(runner.join("temp")).expect("the runner's folders");
    let mut env = Vec::new();
    for (name, file) in [("GITHUB_ENV", "env"), ("GITHUB_PATH", "path"), ("GITHUB_OUTPUT", "output"), ("GITHUB_STEP_SUMMARY", "summary")] {
        fs::write(runner.join(file), "").expect("a command file");
        env.push((name.to_string(), s(&runner.join(file)).to_string()));
    }
    env.push(("RUNNER_TEMP".to_string(), s(&runner.join("temp")).to_string()));
    (runner, env)
}

fn with_files(args: &[&str], env: &[(String, String)]) -> Output {
    let pairs: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    session(args, &pairs)
}

#[test]
fn the_command_files_are_private_and_what_was_set_is_forwarded_and_named() {
    let dir = folder("files");
    let (runner, env) = runner_files(&dir);
    let script = r###"
        for v in "$GITHUB_ENV" "$GITHUB_PATH" "$GITHUB_OUTPUT" "$GITHUB_STEP_SUMMARY" "$RUNNER_TEMP"; do
            case $v in "$1"/*) echo real ;; *) echo private ;; esac
        done
        echo "BUILD_MODE=release" >> "$GITHUB_ENV"
        printf 'NOTES<<EOF\nline one\nline two\nEOF\n' >> "$GITHUB_ENV"
        echo "/opt/stand-in/bin" >> "$GITHUB_PATH"
        echo "version=1.2.3" >> "$GITHUB_OUTPUT"
        echo "## Stand-in summary" >> "$GITHUB_STEP_SUMMARY"
        touch "$RUNNER_TEMP/left-behind"
        dirname "$GITHUB_ENV"
    "###;
    let out = with_files(&["--allow-missing", "sh", "-c", script, "sh", s(&runner)], &env);
    let (seen, err) = (text(&out.stdout), text(&out.stderr));
    assert_eq!(out.status.code(), Some(0), "{err}");
    let lines: Vec<&str> = seen.lines().collect();
    assert_eq!(lines[..5], ["private"; 5], "{seen}");
    assert!(!Path::new(lines[5]).exists(), "the private folder {} was left", lines[5]);
    let read = |f: &str| fs::read_to_string(runner.join(f)).expect("a real file");
    assert_eq!(read("env"), "BUILD_MODE=release\nNOTES<<EOF\nline one\nline two\nEOF\n");
    assert_eq!(read("path"), "/opt/stand-in/bin\n");
    assert_eq!(read("output"), "version=1.2.3\n");
    assert_eq!(read("summary"), "## Stand-in summary\n");
    assert!(!runner.join("temp/left-behind").exists());
    assert!(
        err.contains(
            "guard-session: for later steps the session set GITHUB_ENV BUILD_MODE, NOTES; GITHUB_PATH \"/opt/stand-in/bin\"; GITHUB_OUTPUT version; GITHUB_STEP_SUMMARY 20 bytes\n"
        ),
        "{err}"
    );
    assert!(err.contains("guard-session: removed the session's own RUNNER_TEMP, which held 1 entry"), "{err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn what_is_not_forwarded_is_named_and_fails_a_command_that_succeeded() {
    let dir = folder("refused");
    let (runner, env) = runner_files(&dir);
    let v = stand_in();
    let script = "echo KEEP=1 >> \"$GITHUB_ENV\"; echo \"LD_PRELOAD=/tmp/$1.so\" >> \"$GITHUB_ENV\"; echo \"not an entry $1\" >> \"$GITHUB_ENV\"; echo AFTER=2 >> \"$GITHUB_ENV\"; exit \"$2\"";
    let out = with_files(&["--allow-missing", "sh", "-c", script, "sh", &v, "0"], &env);
    let err = text(&out.stderr);
    assert_eq!(out.status.code(), Some(125), "{err}");
    assert_eq!(fs::read_to_string(runner.join("env")).expect("env"), "KEEP=1\n");
    for said in [
        "guard-session: not forwarded: GITHUB_ENV LD_PRELOAD, as the loader loads other code by such variables",
        "guard-session: not forwarded: GITHUB_ENV from line 3, as it is neither NAME=VALUE nor NAME<<DELIMITER, and the 1 line after it",
        "guard-session: failed: the session's command files were not all forwarded",
    ] {
        assert!(err.contains(said), "{said}: {err}");
    }
    assert!(!err.contains(&v), "a value was named");
    // A command that failed itself keeps its own status.
    fs::write(runner.join("env"), "").expect("env");
    let out = with_files(&["--allow-missing", "sh", "-c", script, "sh", &v, "4"], &env);
    assert_eq!(out.status.code(), Some(4), "{}", text(&out.stderr));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_command_holds_no_capability() {
    let out = session(&["--allow-missing", "grep", "-E", "^Cap(Inh|Prm|Eff|Amb):", "/proc/self/status"], &[]);
    let seen = text(&out.stdout);
    assert_eq!(seen.lines().count(), 4, "{seen}{}", text(&out.stderr));
    assert!(seen.lines().all(|l| l.ends_with("\t0000000000000000")), "{seen}");
}

/// Start `script` in a session, as `sh -c script sh DIR`, wait until it
/// has written `DIR/ready`, then send guard-session `sig`. Gives the
/// output, and how long guard-session took to end after the signal.
fn signalled(dir: &Path, script: &str, sig: libc::c_int) -> (Output, std::time::Duration) {
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    let child = unprivileged(&mut Command::new(BIN))
        .args(["--allow-missing", "sh", "-c", script, "sh", s(dir)])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("guard-session starts");
    let ready = dir.join("ready");
    let start = Instant::now();
    while !ready.exists() && start.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(ready.exists(), "the command never got ready");
    let sent = Instant::now();
    // SAFETY: signals guard-session, this test's own child, which is
    // still running: it is only reaped below.
    assert_eq!(unsafe { libc::kill(child.id() as libc::pid_t, sig) }, 0);
    let out = child.wait_with_output().expect("guard-session ends");
    (out, sent.elapsed())
}

#[test]
fn each_signal_that_ends_a_step_reaches_the_commands_handler() {
    for (sig, name) in [(libc::SIGTERM, "TERM"), (libc::SIGINT, "INT"), (libc::SIGHUP, "HUP")] {
        let dir = folder(&format!("signal-{name}"));
        // The command's handler records the signal and exits 3; the wait
        // returns at once when a trapped signal comes.
        // Without a namespace nothing else ends the sleep, so the handler
        // does.
        let script = format!(
            "trap 'kill $p; echo handled {name} > \"$1/handled\"; exit 3' {name}; sleep 30 & p=$!; touch \"$1/ready\"; wait $p"
        );
        let (out, took) = signalled(&dir, &script, sig);
        let err = text(&out.stderr);
        assert_eq!(out.status.code(), Some(3), "SIG{name}: {err}");
        assert_eq!(fs::read_to_string(dir.join("handled")).ok().as_deref(), Some(format!("handled {name}\n").as_str()), "SIG{name}");
        assert!(err.contains(&format!("passed SIG{name} on to the command")), "{err}");
        assert!(took.as_secs() < 5, "SIG{name} took {took:?}");
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn a_command_that_ignores_the_signal_is_ended_after_the_grace_period() {
    let dir = folder("ignored");
    // The sleep inherits the ignored SIGTERM, and is what SIGKILL ends.
    let (out, took) = signalled(&dir, "trap '' TERM; touch \"$1/ready\"; exec sleep 60", libc::SIGTERM);
    let err = text(&out.stderr);
    assert_eq!(out.status.code(), Some(128 + libc::SIGKILL), "{err}");
    assert!(err.contains("passed SIGTERM on to the command; the command ends in 10 s"), "{err}");
    assert!(err.contains("had not ended 10 s after the signal, so the command was ended"), "{err}");
    assert!(took.as_secs() >= 9 && took.as_secs() < 20, "took {took:?}");
    let _ = fs::remove_dir_all(&dir);
}
