//! `guardd-linux`, Guard's daemon on Linux: fanotify's permission
//! events and the process events connector, feeding the same lineage and
//! policy as `guardd` on macOS. The daemon runs on Linux only. Its decision
//! logic is plain Rust, built and tested on every system, so on any other
//! system the parts only the daemon calls are left unused.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

mod account;
#[cfg(test)]
mod account_hostile;
mod agent_ask;
mod agent_walk;
// Shared with guard-ssh-agent, which sends the asks this side parses.
#[allow(dead_code)]
mod agent_wire;
mod aside;
mod binding;
mod bus_ask;
// Decoy credentials (R-030), Linux's own watch: plain Rust, built and
// tested on any host, as the daemon on macOS keeps its own copy.
mod calls;
mod canaries;
// Shared with guard-bus-proxy, which sends the asks this side parses.
#[allow(dead_code)]
mod bus_wire;
mod commands;
mod config;
mod connector;
mod consumers;
mod content;
mod control;
#[cfg(test)]
#[path = "../../policy/src/cputime.rs"]
mod cputime;
// The account socket gives the guard-session it starts the step's
// environment as the sudo route carries it, and reads a step's request with
// guard-session's own parser, so both are shared; most of each is unused here.
#[allow(dead_code)]
#[path = "session/sudo.rs"]
mod carriers;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod cover;
#[cfg(target_os = "linux")]
mod daemon;
mod decide;
mod disguise;
// Shared with guard-dns, which says the lines this side parses.
#[allow(dead_code)]
mod dns_wire;
mod exposed;
mod fanotify;
#[allow(dead_code)]
mod fdpass;
mod feed;
mod folders;
#[cfg(test)]
#[path = "../../model/src/fuzz.rs"]
mod fuzz;
#[cfg(test)]
mod fuzz_tests;
mod inet;
mod listing;
mod logging;
/// The D-Bus wire format and the sign-in, shared with guard-bus-proxy, for
/// logind's records of remote logins (`logind.rs`).
#[path = "busproxy/message.rs"]
#[allow(dead_code)]
mod dbus_message;
#[path = "busproxy/sasl.rs"]
#[allow(dead_code)]
mod dbus_sasl;
mod logind;
mod identity_keys;
mod marks;
mod membership;
mod notes;
mod opener;
mod outside;
#[cfg(target_os = "linux")]
#[allow(dead_code)]
mod pidfd;
mod polkit;
mod procfs;
mod procs;
mod renames;
mod report;
mod script_reads;
mod secret_items;
mod selfprotect;
mod shares;
#[allow(dead_code)]
#[path = "session/args.rs"]
mod session_args;
// guard-session's lookup of an account in the password database, for the
// accounts --account-allow names.
#[allow(dead_code)]
#[path = "session/account.rs"]
mod session_account;
mod starts;
mod stats;
mod step;
mod system_secrets;
// guard-session's way of making a value visible, for the daemon's lines
// that carry a program or a path a session chose.
#[allow(dead_code)]
#[path = "session/telling.rs"]
mod telling;
mod traces;
mod tripwire;
mod volfollow;
mod volumes;
mod watchdog;
mod wide;
// Shared with guard-session, which sends the requests this side parses, so
// the client's half is unused here.
#[allow(dead_code)]
mod wire;

#[cfg(test)]
#[global_allocator]
static COUNTING: fuzz::counting::Counting = fuzz::counting::Counting;

use config::Command;

fn main() {
    // SIGHUP asks the daemon to read its consumers again; until it is
    // blocked it would end the process, so it is blocked before anything
    // else. `daemon::run` waits for it.
    #[cfg(target_os = "linux")]
    daemon::block_sighup();
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    starts::begin(&args);
    let cmd = match config::parse_args(args) {
        Ok(c) => c,
        Err(e) => {
            starts::because(&e.to_string());
            model::stderr_line!("guardd-linux: {e}\n\n{}", config::USAGE);
            std::process::exit(2);
        }
    };
    match cmd {
        Command::Help => println!("{}", config::USAGE),
        Command::Run(c) => std::process::exit(start(*c)),
        // As polkit's rule runs it: the answer alone on standard output,
        // and a status other than 0 for no answer, which the rule takes as
        // a refusal.
        Command::PolkitAsk { pid, socket } => match polkit::ask(std::path::Path::new(&socket), pid) {
            Ok(answer) => println!("{}", answer.line()),
            Err(e) => {
                model::stderr_line!("guardd-linux: {e}");
                std::process::exit(1);
            }
        },
        // As the installer asks it of each handler's line: what was found
        // on standard output, or why not on standard error and 1.
        Command::CheckHandler(line) => {
            let paths: Vec<String> = content::parse_handler(&line).map(|i| vec![i.path]).unwrap_or_default();
            // 3 where the line itself is refused, so guardd-linux would not
            // start with it; 1 where its file is, which it would keep
            // unconfirmed.
            match content::check_handler(&line, &content::Real::for_paths(&paths)) {
                Ok(found) => println!("{found}"),
                Err(e) => {
                    model::stderr_line!("guardd-linux: {}", e.words());
                    std::process::exit(match e {
                        content::Refused::Line(_) => 3,
                        content::Refused::File(_) => 1,
                    });
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn start(c: config::Config) -> i32 {
    // SAFETY: reads this process's effective user.
    if unsafe { libc::geteuid() } != 0 {
        model::stderr_line!("guardd-linux: needs root, for fanotify's permission events and the process events connector");
        return 2;
    }
    daemon::run(c)
}

#[cfg(not(target_os = "linux"))]
fn start(_: config::Config) -> i32 {
    model::stderr_line!("guardd-linux runs on Linux only; on macOS Guard's daemon is guardd");
    2
}
