//! `guard-ssh-agent` on macOS, Guard's proxy in front of the developer's SSH
//! agent. launchd runs it
//! as the developer, in their login, from Guard's job
//! `local.guard.ssh-agent`, whose socket is the login's `SSH_AUTH_SOCK`; it
//! passes each connection on to the agent that holds the keys, Apple's own
//! `ssh-agent -l` under Guard's second job, `local.guard.ssh-keys`.
//!
//! Installed as `guard-ssh-agent`, beside Guard's other programs, in
//! `/Library/Application Support/Guard/bin`.

#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

mod args;
#[cfg(target_os = "macos")]
mod ask;
mod conn;
#[cfg(test)]
#[path = "../../model/src/fuzz.rs"]
mod fuzz;
#[cfg(test)]
mod fuzz_tests;
/// This Mac's own SSH host keys, which a session's `ssh` may not sign in
/// to through the agent: Linux's proxy's module, the same file, since
/// OpenSSH keeps them at `/etc/ssh/ssh_host_*_key.pub` on both.
#[path = "../../linux-client/src/agent/hostkeys.rs"]
mod hostkeys;
mod judge;
mod lines;
#[cfg(target_os = "macos")]
mod listen;
mod places;
mod relay;
#[cfg(target_os = "macos")]
mod serve;
mod upstream;

#[cfg(test)]
#[global_allocator]
static COUNTING: fuzz::counting::Counting = fuzz::counting::Counting;

fn main() {
    let home = std::env::var("HOME").ok();
    let o = match args::parse(std::env::args_os().skip(1), home.as_deref()) {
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

#[cfg(target_os = "macos")]
fn run(o: args::Options) -> i32 {
    serve::run(o)
}

#[cfg(not(target_os = "macos"))]
fn run(_: args::Options) -> i32 {
    model::stderr_line!("guard-ssh-agent: this is the proxy for macOS; Linux's is linux-client's guard-ssh-agent");
    2
}
