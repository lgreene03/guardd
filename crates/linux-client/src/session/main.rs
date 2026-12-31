//! `guard-session`, which runs a command confined from its first process,
//! for each step of a CI job that runs package code: the job's secret
//! variables removed,
//! no_new_privs, no supplementary groups, a PID namespace with its own
//! /proc, a Landlock domain, and the job's account rather than root. Its rules
//! for the environment are `guard-launch`'s.
//!
//! It runs on Linux only. Its pure parts, the arguments, the environment,
//! the account, the Landlock rule set, what it does with a signal, how it
//! starts itself through sudo, the job's command files, the plan for
//! hiding the closed folders and the exit status, are built and tested on
//! every system, so on any other system they are left unused.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

mod account;
mod account_socket;
mod args;
mod artifacts;
#[cfg(target_os = "linux")]
mod as_account;
mod closed;
mod command_files;
#[cfg(target_os = "linux")]
mod cover;
mod environment;
/// Descriptors passed over a socket, shared with guardd-linux.
#[path = "../fdpass.rs"]
mod fdpass;
mod guard;
mod landlock;
#[cfg(target_os = "linux")]
mod linux;
mod signals;
mod status;
mod sudo;
mod telling;
/// The control socket's wire format, shared with guardd-linux. This side
/// sends requests and reads replies, so the daemon's half is unused here.
#[path = "../wire.rs"]
#[allow(dead_code)]
mod wire;

#[cfg(test)]
#[path = "../../../model/src/fuzz.rs"]
mod fuzz;
#[cfg(test)]
#[path = "../../../policy/src/cputime.rs"]
mod cputime;
#[cfg(test)]
mod fuzz_tests;

#[cfg(test)]
#[global_allocator]
static COUNTING: fuzz::counting::Counting = fuzz::counting::Counting;

fn main() {
    let o = match args::parse(std::env::args_os().skip(1)) {
        Ok(args::Parsed::Run(o)) => o,
        Ok(args::Parsed::Help) => {
            println!("{}", args::USAGE);
            return;
        }
        Ok(args::Parsed::Job(j)) => std::process::exit(job(j)),
        Err(e) => {
            model::stderr_line!("{}\n\n{}", status::not_run(&e), args::USAGE);
            std::process::exit(status::OWN_FAILURE);
        }
    };
    std::process::exit(run(o));
}

/// A runner's hook: open or end this account's job record in guardd-linux.
/// Each refusal
/// goes to standard output as a workflow command, guard-session's own lines
/// to standard error.
fn job(j: args::Job) -> i32 {
    let socket = std::path::Path::new(wire::DEFAULT_ACCOUNT_SOCKET);
    let (lines, code) = match j {
        args::Job::Started => {
            let (lines, failed) = account_socket::job_started(socket, 0);
            (lines, if failed { status::OWN_FAILURE } else { 0 })
        }
        args::Job::Completed => account_socket::job_completed(socket, 0),
    };
    for line in lines {
        if line.starts_with("::") {
            // Let go if stdout cannot take it: `println!` would panic, and
            // the hook's own code would be lost with it.
            use std::io::Write as _;
            let _ = writeln!(std::io::stdout(), "{line}");
        } else {
            model::stderr_line!("{line}");
        }
    }
    code
}

#[cfg(target_os = "linux")]
fn run(o: args::Options) -> i32 {
    linux::run(o)
}

#[cfg(not(target_os = "linux"))]
fn run(_: args::Options) -> i32 {
    model::stderr_line!("{}", status::not_run("guard-session runs on Linux only"));
    status::OWN_FAILURE
}
