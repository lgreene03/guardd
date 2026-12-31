//! The `guard-launch` program itself, run with an environment of each
//! test's own.

use std::io::Read;
use std::process::{Command, Output, Stdio};

fn guard_launch(env: &[(&str, &str)]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_guard-launch"));
    c.env_clear().envs(env.iter().copied());
    c
}

fn text(o: &Output) -> (Option<i32>, String, String) {
    (o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
}

#[test]
fn the_program_starts_without_the_secrets_and_with_the_rest() {
    let env = [("HOME", "/nowhere"), ("MYSQL_PWD", "decoy-1"), ("DB_URL", "postgres://a:decoy-2@db/x"), ("GITHUB_TOKEN", "decoy-3")];
    let o = guard_launch(&env).args(["/usr/bin/env"]).output().unwrap();
    assert_eq!(text(&o), (Some(0), "HOME=/nowhere\n".into(), String::new()));
}

#[test]
fn the_program_takes_guard_launchs_place_with_its_arguments_and_exit_status() {
    let child = guard_launch(&[]).args(["/bin/sh", "-c", "echo $$ \"$1\"; exit 7", "sh", "--print"]).stdout(Stdio::piped()).spawn().unwrap();
    let pid = child.id();
    let (code, out, _) = text(&child.wait_with_output().unwrap());
    assert_eq!((code, out), (Some(7), format!("{pid} --print\n")));
}

#[test]
fn print_lists_the_names_alone_and_starts_nothing() {
    let env = [("HOME", "/nowhere"), ("SSHPASS", "decoy-1"), ("API_KEY", "decoy-2")];
    let o = guard_launch(&env).args(["--print", "/bin/echo", "started"]).output().unwrap();
    assert_eq!(text(&o), (Some(0), "API_KEY\nSSHPASS\n".into(), String::new()));
}

#[test]
fn a_variable_asked_to_be_kept_is_passed_on() {
    let env = [("MY_TOKEN", "decoy-1"), ("GITHUB_TOKEN", "decoy-2"), ("SSHPASS", "decoy-3")];
    let keep = ["--keep", "MY_TOKEN", "--keep", "SSHPASS"];
    let (code, out, err) = text(&guard_launch(&env).args(keep).args(["/usr/bin/env"]).output().unwrap());
    let mut lines: Vec<&str> = out.lines().collect();
    lines.sort_unstable();
    assert_eq!((code, lines, err.as_str()), (Some(0), vec!["MY_TOKEN=decoy-1", "SSHPASS=decoy-3"], ""));

    for order in [["--print", "--keep", "MY_TOKEN"], ["--keep", "MY_TOKEN", "--print"]] {
        assert_eq!(text(&guard_launch(&env).args(order).output().unwrap()), (Some(0), "GITHUB_TOKEN\nSSHPASS\n".into(), String::new()));
    }
    // The program's own arguments are not guard-launch's.
    let o = guard_launch(&env).args(["/bin/echo", "--keep", "MY_TOKEN"]).output().unwrap();
    assert_eq!(text(&o).1, "--keep MY_TOKEN\n");
}

#[test]
fn keep_without_a_name_starts_nothing_and_repeats_no_value() {
    for bad in [&["--keep"][..], &["--keep", "", "/bin/echo", "started"], &["--keep", "MY_TOKEN=decoy", "/bin/echo", "started"], &["--keep", "--print", "/bin/echo", "started"], &["--keep=MY_TOKEN", "/bin/echo", "started"]] {
        let o = guard_launch(&[]).args(bad).output().unwrap();
        assert_eq!(text(&o), (Some(2), String::new(), "guard-launch: --keep needs a variable's name alone\n".into()), "{bad:?}");
    }
}

/// A reader that has gone, as `| head -0` goes, ends the list quietly.
#[test]
fn print_to_a_closed_pipe_does_not_panic() {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let mut child = guard_launch(&[("GITHUB_TOKEN", "decoy")]).arg("--print").stdout(writer).stderr(Stdio::piped()).spawn().unwrap();
    let mut err = String::new();
    child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
    assert_eq!((child.wait().unwrap().code(), err.as_str()), (Some(0), ""));
}

#[test]
fn no_program_is_a_usage_error_and_one_that_cannot_start_is_127() {
    let (code, out, err) = text(&guard_launch(&[]).output().unwrap());
    assert_eq!((code, out.as_str()), (Some(2), ""));
    assert!(err.starts_with("usage: guard-launch "), "{err}");

    let (code, out, err) = text(&guard_launch(&[("API_KEY", "decoy")]).arg("/no/such/program").output().unwrap());
    assert_eq!((code, out.as_str()), (Some(127), ""));
    assert!(err.starts_with("guard-launch: cannot run /no/such/program: ") && !err.contains("decoy"), "{err}");
}
