//! The parts of `guard`, the developer's command: see what Guard blocked, let
//! one thing through for a while, and check what Guard covers. The same
//! program is the block notifier, the agents' hook and the self-test.

pub mod admin;
pub mod agents;
pub mod answer;
pub mod broker;
pub mod canaries;
pub mod channel;
pub mod cli;
pub mod coverage;
pub mod daemon_sockets;
pub mod dbus;
pub mod diagnose;
pub mod exposure;
pub mod extensions;
pub mod grant;
pub mod hook;
pub mod linux;
pub mod linux_net;
pub mod linux_ssh;
pub mod loads;
pub mod login_session;
pub mod network;
pub mod notify;
pub mod phrase;
pub mod ran;
pub mod saying;
pub mod selftest;
/// `guard-probe`'s own code, which on Linux `guard` runs itself.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
#[path = "probe.rs"]
pub mod probe_run;
pub mod set;
pub mod settings;
pub mod signin;
pub mod sshagent;
pub mod time;
pub mod timeline;
pub mod update;
pub mod why;
pub mod windows;
pub mod words;
pub mod writes;

#[cfg(test)]
#[path = "../../model/src/fuzz.rs"]
mod fuzz;
#[cfg(test)]
mod fuzz_tests;
#[cfg(test)]
mod samples;

#[cfg(test)]
#[global_allocator]
static COUNTING: fuzz::counting::Counting = fuzz::counting::Counting;
