//! Starts outside the session that write no file, refused by BPF programs
//! of Guard's own: a session's connection to the account's
//! user manager, to a terminal multiplexer's server or an `ssh` master it
//! did not start, to gpg-agent's SSH socket, and to this machine's SSH
//! server, refused in the kernel; the session bus and the sockets that make
//! an account as good as root told.
//!
//! No new dependency and no compiler: each program is a short list of
//! instructions assembled here (`asm.rs`, `progs.rs`), every number the
//! kernel defines read by name from its own BTF (`btf.rs`), and the `bpf`
//! system call made directly (`sys.rs`). The daemon loads them at its start,
//! pins their links and maps under `/sys/fs/bpf/guard-linux` (`load.rs`),
//! keeps their tables current (`tables.rs`) and tells what they did from
//! their ring buffer (`record.rs`, `ring.rs`, `tell.rs`).

pub mod asm;
pub mod btf;
pub mod bulk;
pub mod decided;
pub mod diag;
pub mod flags;
pub mod ident;
pub mod keep;
pub mod kept;
pub mod listens;
pub mod load;
pub mod net;
pub mod netrun;
pub mod places;
pub mod progs;
pub mod queue;
pub mod reads;
pub mod record;
pub mod ring;
#[cfg(target_os = "linux")]
pub mod run;
pub mod sent;
pub mod sys;
pub mod tables;
pub mod slowly;
pub mod tell;
#[cfg(test)]
pub mod vm;

/// What the log says at each loss of process events, loudly. No hold is made
/// after a loss: one would never reach the opens, which lineage judges
/// throughout.
pub const LOST: &str = "THE CONNECTOR DROPPED PROCESS EVENTS: lineage was read again from /proc, which cannot place a child a session made and left in the \
     stretch lost; where no cgroup of Guard's holds such a child, it is judged as that read places it, by its new parent, by lineage and Guard's BPF \
     programs alike";

#[cfg(test)]
mod tests {
    /// No hold after a loss, so each loss says what it leaves, in one line a
    /// search of the journal finds.
    #[test]
    fn each_loss_says_what_it_leaves() {
        assert!(super::LOST.contains("cannot place a child a session made and left") && super::LOST.contains("where no cgroup of Guard's holds such a child"));
        assert!(!super::LOST.contains("  "), "{}", super::LOST);
    }
}
