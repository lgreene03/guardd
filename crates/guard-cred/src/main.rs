//! `guard-cred get|store|erase`, git's credential helper, and
//! `guard-cred aws --role ARN`, AWS's `credential_process`, each asking
//! `guard-broker` on its own socket and nowhere else (`src/lib.rs`).

use std::io::Write;
use std::path::Path;

fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let out = guard_cred::run(&args, &mut std::io::stdin().lock(), Path::new(broker_wire::socket::SOCKET), guard_cred::DEADLINE);
    let _ = std::io::stderr().write_all(&out.stderr);
    let mut stdout = std::io::stdout().lock();
    if stdout.write_all(&out.stdout).and_then(|()| stdout.flush()).is_err() {
        std::process::exit(1);
    }
    std::process::exit(out.code);
}
