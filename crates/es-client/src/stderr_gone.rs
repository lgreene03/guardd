//! One of this binary's own tests run again as a child whose stderr is a
//! pipe no one reads, so that every write to it fails, as when the log's
//! volume is full.

/// Set in the child's environment.
const CHILD: &str = "GUARDD_TEST_STDERR_GONE";

/// Whether this run is such a child's.
pub fn in_child() -> bool {
    std::env::var_os(CHILD).is_some()
}

/// How `test`, an ignored one, ended when run alone as such a child: its
/// exit code, or none if a signal ended it.
pub fn run(test: &str) -> Option<i32> {
    let (reader, writer) = std::io::pipe().expect("a pipe");
    drop(reader);
    std::process::Command::new(std::env::current_exe().expect("this test binary"))
        .args(["--ignored", "--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .stdout(std::process::Stdio::null())
        .stderr(writer)
        .status()
        .expect("the child ran")
        .code()
}
