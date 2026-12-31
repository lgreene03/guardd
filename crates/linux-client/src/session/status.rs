//! Exit statuses. The command's own is passed back; guard-session's own
//! failures use the numbers `env` and `timeout` use for theirs.
//!
//! A command may exit 125, 126 or 127 itself, and that passes back
//! unchanged, so the number alone does not say whose failure it was.
//! guard-session's own always comes with a line on standard error in one
//! of two forms, `not_run`'s before the command ran and `failed`'s after.

/// guard-session failed or refused to run the command.
pub const OWN_FAILURE: i32 = 125;
/// The command was found but could not be run.
pub const CANNOT_RUN: i32 = 126;
/// The command was not found.
pub const NOT_FOUND: i32 = 127;

/// The line guard-session writes when it does not run the command.
pub fn not_run(why: &str) -> String {
    format!("guard-session: not run: {why}")
}

/// The line guard-session writes when it fails once the command has run.
pub fn failed(why: &str) -> String {
    format!("guard-session: failed: {why}")
}

/// The status to exit with once the command's command files are dealt
/// with: the command's, unless the command succeeded and they were not
/// all forwarded, which then fails the step.
pub fn with_forwarding(command: i32, all_forwarded: bool) -> i32 {
    if command == 0 && !all_forwarded { OWN_FAILURE } else { command }
}

/// The status to exit with for a child's wait status: its exit code, or
/// 128 plus the signal that ended it, as a shell reports it.
pub fn code(wait_status: i32) -> i32 {
    if libc::WIFEXITED(wait_status) {
        libc::WEXITSTATUS(wait_status)
    } else if libc::WIFSIGNALED(wait_status) {
        128 + libc::WTERMSIG(wait_status)
    } else {
        OWN_FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_exit_code_passes_through_and_a_signal_is_128_plus_its_number() {
        // A wait status holds an exit code in its second byte, or the
        // signal's number in its low seven bits.
        assert_eq!(code(0), 0);
        assert_eq!(code(37 << 8), 37);
        assert_eq!(code(255 << 8), 255);
        assert_eq!(code(libc::SIGTERM), 128 + libc::SIGTERM);
        assert_eq!(code(libc::SIGKILL), 137);
        // Stopped, which a wait without WUNTRACED never reports.
        assert_eq!(code((libc::SIGSTOP << 8) | 0x7f), OWN_FAILURE);
    }

    #[test]
    fn command_files_not_all_forwarded_fail_only_a_step_that_succeeded() {
        assert_eq!(with_forwarding(0, true), 0);
        assert_eq!(with_forwarding(0, false), OWN_FAILURE);
        for code in [1, 37, 125, 137] {
            assert_eq!(with_forwarding(code, false), code);
            assert_eq!(with_forwarding(code, true), code);
        }
    }

    #[test]
    fn guard_sessions_own_failures_have_lines_of_their_own_and_the_usage_says_so() {
        assert_eq!(not_run("no command to run"), "guard-session: not run: no command to run");
        assert_eq!(failed("cannot wait"), "guard-session: failed: cannot wait");
        let usage = crate::args::USAGE.replace("\n  ", " ");
        for said in ["\"guard-session: not run:\"", "\"guard-session: failed:\"", "125, 126 or 127 of its own"] {
            assert!(usage.contains(said), "{said}: {usage}");
        }
    }
}
