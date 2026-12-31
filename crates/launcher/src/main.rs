//! `guard-launch [--print] [--keep NAME]... PROGRAM [ARG...]` starts PROGRAM
//! with credential environment variables removed (`launcher::scrub`), but for
//! each NAME asked to be kept. It replaces itself with PROGRAM, so PROGRAM
//! keeps its process and its place in the tree. With `--print` it lists the
//! names it would remove and exits.

use std::ffi::OsString;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode};

use launcher::scrub;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let mut command = &args[..];
    let (mut print_only, mut keep) = (false, Vec::new());
    loop {
        match command {
            [flag, tail @ ..] if flag == "--print" => (print_only, command) = (true, tail),
            [flag, name, tail @ ..] if flag == "--keep" && !name.is_empty() && !name.as_bytes().starts_with(b"-") && !name.as_bytes().contains(&b'=') => {
                keep.push(name.clone());
                command = tail;
            }
            [flag, ..] if flag == "--keep" || flag.as_bytes().starts_with(b"--keep=") => {
                let _ = writeln!(std::io::stderr(), "guard-launch: --keep needs a variable's name alone");
                return ExitCode::from(2);
            }
            _ => break,
        }
    }

    let scrubbed = scrub(std::env::vars_os(), &keep);

    if print_only {
        let list: String = scrubbed.removed.iter().map(|name| format!("{name}\n")).collect();
        // A reader that has gone, as `head` goes, wants no more of it.
        return match std::io::stdout().write_all(list.as_bytes()) {
            Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => ExitCode::FAILURE,
            _ => ExitCode::SUCCESS,
        };
    }

    let Some((program, program_args)) = command.split_first() else {
        let _ = writeln!(std::io::stderr(), "usage: guard-launch [--print] [--keep NAME]... PROGRAM [ARG...]");
        let _ = writeln!(std::io::stderr(), "Starts PROGRAM with credential environment variables removed.");
        let _ = writeln!(std::io::stderr(), "With --keep, leaves the variable NAME in, whatever it holds.");
        let _ = writeln!(std::io::stderr(), "With --print, lists the variables it would remove and exits.");
        return ExitCode::from(2);
    };

    // exec returns only if the program could not be started.
    let error = Command::new(program)
        .args(program_args)
        .env_clear()
        .envs(scrubbed.kept)
        .exec();
    let _ = writeln!(std::io::stderr(), "guard-launch: cannot run {}: {error}", program.to_string_lossy());
    ExitCode::from(127)
}
