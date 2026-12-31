//! `guard-ssh-agent`, the proxy in front of a developer's SSH agent on
//! Linux. It runs as an account of its own, starts OpenSSH's `ssh-agent`
//! as its child where no process of the developer's account can reach it,
//! and for each connection to its own socket asks `guardd-linux` who
//! connected: a process in no session uses the agent whole, a session's
//! bound `ssh` only to list keys and sign, and anything else from a
//! session is refused.
//!
//! It runs on Linux only. Its pure parts, the command line, the checks it
//! makes before starting, the agent protocol it reads, how it passes a
//! connection on, and the kernel's socket diagnostics it builds and reads,
//! are built and tested on every system.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

/// The answer socket's wire format, shared with guardd-linux.
#[path = "../agent_wire.rs"]
#[allow(dead_code)]
mod agent_wire;
mod args;
mod diag;
/// Descriptors passed over a socket, shared with guardd-linux.
#[path = "../fdpass.rs"]
#[allow(dead_code)]
mod fdpass;
#[cfg(test)]
#[path = "../../../model/src/fuzz.rs"]
mod fuzz;
#[cfg(test)]
mod fuzz_tests;
mod hostkeys;
mod limits;
/// The peer named by a pidfd, shared with guardd-linux.
#[cfg(target_os = "linux")]
#[path = "../pidfd.rs"]
#[allow(dead_code)]
mod pidfd;
mod protocol;
mod relay;
#[cfg(target_os = "linux")]
mod serve;
mod start;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod tell;
/// The control socket's wire format, for its session names.
#[path = "../wire.rs"]
#[allow(dead_code)]
mod wire;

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
        Err(e) => {
            model::stderr_line!("guard-ssh-agent: {e}\n\n{}", args::USAGE);
            std::process::exit(2);
        }
    };
    std::process::exit(run(o));
}

#[cfg(target_os = "linux")]
fn run(o: args::Options) -> i32 {
    serve::run(o)
}

#[cfg(not(target_os = "linux"))]
fn run(_: args::Options) -> i32 {
    model::stderr_line!("guard-ssh-agent runs on Linux only");
    2
}
