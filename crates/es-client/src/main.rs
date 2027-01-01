//! `guardd`: Guard's daemon. `README.md` beside this crate describes it.
//!
//! Only `es` and `tripwire` touch macOS's own APIs, Endpoint Security and
//! the BSD process calls the probing tripwire holds processes with. The
//! other modules are plain Rust, so they build and test on any host.

// On other targets main only says guardd is macOS-only, so the pure modules
// are unused there outside tests. They still build, so CI checks them.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

mod accounts;
mod analyser;
mod agent_answer;
mod ask_pool;
mod back_in;
mod broker_answer;
mod canaries;
mod cli;
mod commands;
mod connections;
#[cfg(test)]
#[path = "../../policy/src/cputime.rs"]
mod cputime;
mod deputy;
mod disguise;
mod elevate;
mod edges;
#[cfg(target_os = "macos")]
mod duties;
#[cfg(target_os = "macos")]
mod es;
mod feed;
mod forward;
#[cfg(test)]
#[path = "../../model/src/fuzz.rs"]
mod fuzz;
#[cfg(test)]
mod fuzz_tests;
mod helper;
mod history;
mod identity_keys;
mod input;
mod keys_record;
#[cfg(target_os = "macos")]
mod layers;
mod listing;
mod mutes;
mod net_tell;
mod prefs;
mod record;
mod reconcile;
#[cfg(target_os = "macos")]
mod root_helpers;
mod saved;
mod serve;
mod settings;
mod shadow;
#[cfg(test)]
mod stderr_gone;
mod told_once;
#[cfg(target_os = "macos")]
mod tripwire;
mod watchdog;
mod worker;

#[cfg(test)]
#[global_allocator]
static COUNTING: fuzz::counting::Counting = fuzz::counting::Counting;

use std::process::ExitCode;

#[cfg(target_os = "macos")]
use control::trust;

#[cfg(target_os = "macos")]
fn main() -> ExitCode {
    // SAFETY: geteuid has no preconditions.
    match cli::started_as(unsafe { libc::geteuid() }, std::env::args_os().skip(1)) {
        Ok(cli::Command::Help) => {
            println!("{}", cli::USAGE);
            ExitCode::SUCCESS
        }
        Ok(cli::Command::Run(config)) => es::run(*config),
        // Judges the line and stops: no client is made.
        Ok(cli::Command::CheckHandler(line)) => match cli::check_handler(&line) {
            Ok(()) => ExitCode::SUCCESS,
            Err(msg) => {
                model::stderr_line!("guardd: {msg}");
                ExitCode::from(2)
            }
        },
        // Judges the path and stops: no client is made.
        Ok(cli::Command::CheckUpstream(path)) => match cli::check_upstream(&path) {
            Ok(()) => ExitCode::SUCCESS,
            Err(msg) => {
                model::stderr_line!("guardd: {msg}");
                ExitCode::from(2)
            }
        },
        Ok(cli::Command::RunFile(path)) => run_file(&path, None, cli::SlotFlag::None),
        Ok(cli::Command::RunInSlot(path, slot, flag)) => run_file(&path, Some(slot), flag),
        Err(msg) => {
            model::stderr_line!("guardd: {msg}");
            ExitCode::from(2)
        }
    }
}

/// Run as the configuration file at `path` says, in `slot` if one is given.
/// The configuration names the agents and the consumers, so only a file root
/// alone can have written is taken on trust.
#[cfg(target_os = "macos")]
fn run_file(path: &std::path::Path, slot: Option<model::Slot>, flag: cli::SlotFlag) -> ExitCode {
    match trust::read_trusted(path, cli::CONFIG_MAX_BYTES).and_then(|text| cli::from_json(&text)) {
        Ok(mut config) => {
            config.slot = slot;
            config.shadow = flag == cli::SlotFlag::Shadow;
            config.primary = flag == cli::SlotFlag::Primary;
            es::run(config)
        }
        Err(msg) => {
            model::stderr_line!("guardd: configuration {} refused: {msg}", path.display());
            ExitCode::from(2)
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn main() -> ExitCode {
    model::stderr_line!("guardd: macOS only. It runs as root and needs the Endpoint Security entitlement.");
    ExitCode::from(2)
}
