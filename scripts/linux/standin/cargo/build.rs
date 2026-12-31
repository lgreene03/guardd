//! Runs the stand-in install script that STANDIN_PROBE names, if any, as a
//! package's build script would run its own code.
fn main() {
    if let Some(probe) = std::env::var_os("STANDIN_PROBE") {
        let _ = std::process::Command::new(probe).arg("cargo-build.rs").status();
    }
}
