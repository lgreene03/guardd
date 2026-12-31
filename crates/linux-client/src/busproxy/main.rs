//! `guard-bus-proxy`, Guard's filtering proxy for the session bus on
//! Linux. It runs as the developer, outside every session, a systemd user
//! unit started by its socket in the account's runtime folder, and for
//! each connection makes its own
//! connection to the account's real bus. It lets a session's programs
//! through to what they need there, the bus's own few calls and the
//! desktop's notifications, and to the Secret Service only where
//! `guardd-linux` says the caller is the credential's own tool; everything
//! else is refused with an error that names Guard, and each refusal is told
//! to `guardd-linux`, which writes it under its rule.
//!
//! It runs on Linux only. Its pure parts, the wire format both ways, the
//! handshake, the filter and the relay, are built and tested on every
//! system.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

mod args;
mod ask;
/// The answer socket's wire format, shared with guardd-linux, which parses
/// what this side sends.
#[path = "../bus_wire.rs"]
#[allow(dead_code)]
mod bus_wire;
/// The kernel's socket diagnostics, shared with guard-ssh-agent, for the
/// inode of a client's end of its connection.
#[path = "../agent/diag.rs"]
#[allow(dead_code)]
mod diag;
/// Descriptors passed over a socket, shared with guardd-linux.
#[path = "../fdpass.rs"]
#[allow(dead_code)]
mod fdpass;
mod filter;
#[cfg(test)]
#[path = "../../../model/src/fuzz.rs"]
mod fuzz;
#[cfg(test)]
mod fuzz_tests;
#[cfg(test)]
mod hostile;
/// A throttle on the proxy's lines, shared with guard-ssh-agent.
#[path = "../agent/limits.rs"]
#[allow(dead_code)]
mod limits;
mod matchrule;
mod message;
/// The peer named by a pidfd, shared with guardd-linux.
#[cfg(target_os = "linux")]
#[path = "../pidfd.rs"]
#[allow(dead_code)]
mod pidfd;
mod relay;
mod sasl;
#[cfg(target_os = "linux")]
mod serve;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod shares;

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
            model::stderr_line!("guard-bus-proxy: {e}\n\n{}", args::USAGE);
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
    model::stderr_line!("guard-bus-proxy runs on Linux only");
    2
}
