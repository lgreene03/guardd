//! What `guardd` shares with the programs that talk to it: the `guard`
//! command, its notifier, the agent hooks and the menu bar app.
//!
//! - `protocol`: the control socket, which only ever reports.
//! - `alert`: what the analyser sends `guardd` over it: an alert, and a
//!   request that its session be paused, each bounded and checked.
//! - `guardfile`: the guards file, the one way to change what is enforced.
//!   Only root can write it, so every change asks for the developer's
//!   password or Touch ID.
//! - `trust`: reading a file only root can have written.
//! - `listening`: the listing of what listens to the network, which
//!   `guardd` makes for every account and `guard` for the developer's own.
//! - `agent`: the answer socket between `guardd` and Guard's SSH agent
//!   proxy on macOS.
//! - `broker`: the answer socket between `guardd` and `guard-broker` (the
//!   credential broker's daemon).
//! - `broker_store`: the credential broker's own store, as read, and its
//!   seal, which `guard` writes and `guard-broker` reads.
//! - `network`: the channel from `guard-filter` to `guardd`, a new flow's two
//!   tokens and its destination, answered with a verdict.
//! - `phrase`: the four words each account's confirmations start with, which
//!   only a caller outside every agent session is told.
//! - `places`: whose share of a control socket's places a client takes.
//! - `signed_hosts`: the record of host keys sessions have signed in to over
//!   SSH (R-039), as each daemon reads and writes it.
//! - `slot`: where each slot's daemon is, and which slot is active.
//! - `write`: a reply written whole within one time limit.
//! - `paths`: where an installed Guard keeps each of these.

pub mod agent;
pub mod agent_places;
pub mod alert;
pub mod broker;
pub mod broker_store;
pub mod connect;
pub mod guardfile;
pub mod guards;
pub mod hooks;
pub mod hold;
pub mod intake;
pub mod listening;
pub mod network;
pub mod phrase;
pub mod places;
pub mod protocol;
pub mod signed_hosts;
pub mod slot;
pub mod starts;
pub mod tripwire;
pub mod trust;
pub mod write;

#[cfg(test)]
#[path = "../../es-client/src/stderr_gone.rs"]
mod stderr_gone;

/// Where an installed Guard keeps its files. Each folder is root's and
/// writable by no one else.
pub mod paths {
    /// Guard's own folder.
    pub const HOME: &str = "/Library/Application Support/Guard";
    /// The programs.
    pub const BIN: &str = "/Library/Application Support/Guard/bin";
    /// `guardd`'s configuration.
    pub const CONFIG: &str = "/Library/Application Support/Guard/guardd.json";
    /// The developer's exceptions and pause.
    #[cfg(not(target_os = "linux"))]
    pub const GUARDS: &str = "/Library/Application Support/Guard/guards.json";
    #[cfg(target_os = "linux")]
    pub const GUARDS: &str = "/etc/guard-linux/guards.json";
    /// The host keys the account's sessions have signed in to over SSH, one
    /// line each (`policy::hosts`), written by `guardd` alone and used only
    /// while it and every folder above it are root's. R-008 keeps sessions
    /// off it, as it does the guards file.
    pub const SIGNED_HOSTS: &str = "/Library/Application Support/Guard/signed-hosts";
    /// The credential broker's own store, root's alone, sealed with
    /// `BROKER_KEY`. While `guardd` runs, R-008 (`policy::tamper`) lets only
    /// `guard-broker` and root's own `guard` outside every session open, change
    /// or move it, or move a folder above it, refusing every other process,
    /// root's included: that stops passive readers alone, since root outside
    /// every session can stop Guard and is not contained. The literal path is
    /// kept here and in `policy::tamper::BROKER_STORE` separately, as that
    /// module's own `SELFTEST_SENTINEL` already is.
    pub const BROKER_STORE: &str = "/Library/Application Support/Guard/broker-store.json";
    /// The key `BROKER_STORE` is sealed with: 32 random bytes, root's,
    /// mode 600, in a folder of root's, mode 700, made by the first `guard
    /// broker add`. Outside `HOME`, so a copy of Guard's folder, a backup or
    /// a diagnostic bundle, holds no key. R-008 keeps it, and its folder, as
    /// it does the store (`policy::tamper::BROKER_KEY`, the same literal).
    pub const BROKER_KEY: &str = "/var/db/guard/broker-key";
    /// `guard-broker`'s configuration, root's: the installed `guard-cred`'s
    /// code directory hash, `{"version":1,"helper_cdhash":"<40 hex>"}`.
    pub const BROKER_CONFIG: &str = "/Library/Application Support/Guard/broker.json";
    /// The grants a session's requests are judged against, root's.
    pub const BROKER_GRANTS: &str = "/Library/Application Support/Guard/broker-grants.json";
    /// Each account's phrase (`phrase`), a line for each, root's, mode 600,
    /// made by `guardd` at an account's first ask. R-008 keeps it from a
    /// session's read on macOS, root's included
    /// (`policy::tamper::PHRASES`, the same literal).
    #[cfg(not(target_os = "linux"))]
    pub const PHRASES: &str = "/Library/Application Support/Guard/phrases";
    /// As the Mac's, on Linux, where `guardd-linux` makes it.
    #[cfg(target_os = "linux")]
    pub const PHRASES: &str = "/etc/guard-linux/phrases";
    /// The `guard` command as installed. A change root makes, canaries
    /// (R-030) among them, runs this copy as root, never whichever `guard`
    /// is first on the PATH.
    #[cfg(not(target_os = "linux"))]
    pub const GUARD: &str = "/Library/Application Support/Guard/bin/guard";
    /// As `GUARD`, on Linux: `guard-setup.sh`'s own `$BIN/guard`.
    #[cfg(target_os = "linux")]
    pub const GUARD: &str = "/opt/guard/bin/guard";
    /// The self-test's probe. `guardd`'s configuration names it as a
    /// self-test session's root, so its opens meet the boundary as an
    /// agent's would.
    pub const PROBE: &str = "/Library/Application Support/Guard/bin/guard-probe";
    /// The self-test's own sentinel, root's, made once by `guard-setup.sh`
    /// outside any session. R-008 (`policy::tamper`) refuses even a read of
    /// it from a session, so no session, root included, can occupy, read
    /// or otherwise interfere with this probe target, unlike a sentinel
    /// under a developer's own home.
    pub const SELFTEST_SENTINEL: &str = "/Library/Application Support/Guard/selftest-sentinel";
    /// The control socket's folder, root's, recreated at every start.
    pub const SOCKET_DIR: &str = "/var/run/guard";
    /// The slot `guardd` binds its sockets in, in a folder of root's alone
    /// below its socket's, before moving each to its path, when it is given
    /// no slot of its own (`slot`).
    pub const SOCKET_SLOT: &str = "a";
    /// The folder of the slots, each with its `guardd` in a bundle
    /// (`slot::program`), root's, in Guard's own folder.
    pub const SLOTS: &str = "/Library/Application Support/Guard/slots";
    /// The file that names the active slot, `a` or `b` and a newline: the
    /// slot whose `guardd` enforces and tells, which `guard` asks. Root's
    /// alone, read only as such (`trust`). Absent in a Guard installed before
    /// slots.
    pub const ACTIVE_SLOT: &str = "/Library/Application Support/Guard/active-slot";
    /// The socket the active slot's `guardd` takes a handover on, root's
    /// alone, mode 600, in the control socket's folder.
    pub const HANDOVER_SOCKET: &str = "/var/run/guard/handover.sock";
    /// The label of the one `guardd` job of a Guard installed before slots,
    /// and the base of each slot's: `local.guard.guardd.a`.
    pub const LEGACY_LABEL: &str = "local.guard.guardd";
    /// `guard-broker`'s own slot, apart from `guardd`'s, so that neither
    /// daemon's socket is ever in the other's slot whatever their names.
    pub const BROKER_SLOT: &str = "broker";
    /// The control socket. On Linux, `guardd-linux`'s report socket
    /// (`--report-socket`), as the installer for a developer's machine
    /// offers it; `/var/run` is a link to `/run` there.
    #[cfg(not(target_os = "linux"))]
    pub const SOCKET: &str = "/var/run/guard/guardd.sock";
    #[cfg(target_os = "linux")]
    pub const SOCKET: &str = "/run/guard/guardd.sock";
    /// `guardd-linux`'s decision log, as the installer for a developer's
    /// machine names it (`--decision-log`): root's, mode 600, in a folder of
    /// root's, mode 700, which root's `guard log` reads on Linux. In
    /// `/var/lib` rather than `/var/log`, whose folders `trust` must find
    /// root's alone: Ubuntu's `/var/log` is writable by the group `syslog`
    /// (unverified here).
    pub const LINUX_DECISION_LOG: &str = "/var/lib/guard-linux/decisions.jsonl";
    /// As `SIGNED_HOSTS`, on Linux, beside the decision log.
    pub const LINUX_SIGNED_HOSTS: &str = "/var/lib/guard-linux/signed-hosts";
    /// Where `guardd-linux` counts its starts that guarded nothing
    /// ([`crate::starts`]).
    pub const LINUX_STARTS: &str = "/run/guard/starts";
    /// The analyser's own configuration, which the daemon reads, as only
    /// root's file is read, for the states its detectors are set to.
    #[cfg(not(target_os = "linux"))]
    pub const ANALYSE_CONFIG: &str = "/Library/Application Support/Guard/analyse.json";
    #[cfg(target_os = "linux")]
    pub const ANALYSE_CONFIG: &str = "/etc/guard-linux/analyse.json";
    /// The folder the analyser alone writes in on Linux, inside the daemon's
    /// own, root's, mode 700: its findings log and the files it rotates. The
    /// analyser's unit lets it write here and nowhere else, so that the
    /// decision log, the held sessions and the signed hosts beside it are
    /// out of its reach.
    pub const LINUX_FINDINGS_DIR: &str = "/var/lib/guard-linux/analyse";
    /// The analyser's findings log on Linux.
    pub const LINUX_FINDINGS: &str = "/var/lib/guard-linux/analyse/findings.jsonl";
    /// The analyser's findings log, root's alone, which holds each alert in
    /// words: `guardd` reads it before it pauses a session at the analyser's
    /// request, and root's `guard log` shows it.
    #[cfg(not(target_os = "linux"))]
    pub const FINDINGS: &str = "/Library/Logs/Guard/findings.jsonl";
    #[cfg(target_os = "linux")]
    pub const FINDINGS: &str = LINUX_FINDINGS;
    /// The folder the findings log must be directly in.
    #[cfg(not(target_os = "linux"))]
    pub const FINDINGS_DIR: &str = "/Library/Logs/Guard";
    #[cfg(target_os = "linux")]
    pub const FINDINGS_DIR: &str = LINUX_FINDINGS_DIR;
    /// The control service: the socket's answers but for `begin`, `why` and
    /// `watch`, as a launchd Mach service over XPC, which `guardd`'s plist
    /// names.
    pub const SERVICE: &str = "local.guard.control";
    /// `guard-filter`'s own channel (`network` module):
    /// a launchd Mach service of its own, apart from
    /// `SERVICE`, because its code-signing requirement names only the
    /// filter, where `SERVICE`'s accepts any local caller.
    pub const NETWORK_SERVICE: &str = "local.guard.network";
    /// `guard-filter`'s own signing identity, `filter/Info.plist`'s
    /// `CFBundleIdentifier`: the one caller `NETWORK_SERVICE`'s requirement
    /// accepts. An ad hoc build has no certificate chain to anchor on, so
    /// the requirement names this identifier alone.
    pub const FILTER_IDENTIFIER: &str = "local.guard.filter";
}

#[cfg(test)]
mod tests {
    /// `paths::BROKER_STORE` and `policy::tamper::BROKER_STORE` name the
    /// same file by two literals kept apart, as `SELFTEST_SENTINEL`'s
    /// already are; nothing checks those two against one another, so this
    /// guards the new pair against drifting apart unnoticed.
    #[test]
    fn the_broker_stores_two_literals_agree() {
        assert_eq!(super::paths::BROKER_STORE, policy::tamper::BROKER_STORE);
        assert_eq!(super::paths::BROKER_KEY, policy::tamper::BROKER_KEY);
    }

    /// The record of signed-in hosts, on each platform, lies in a place
    /// R-008 keeps sessions off, in a folder that is Guard's own.
    #[test]
    fn the_signed_hosts_record_is_guarded_on_each_platform() {
        assert!(policy::tamper::is_guard(super::paths::SIGNED_HOSTS));
        assert_eq!(super::paths::SIGNED_HOSTS, policy::tamper::SIGNED_HOSTS, "two literals kept apart, as the broker store's are");
        assert!(policy::tamper::secret(super::paths::SIGNED_HOSTS), "kept from a session's read as well as its write");
        assert!(super::paths::SIGNED_HOSTS.starts_with(super::paths::HOME));
        assert!(policy::tamper::is_guard_linux(super::paths::LINUX_SIGNED_HOSTS.as_bytes()));
        assert_eq!(super::paths::LINUX_SIGNED_HOSTS, policy::tamper::LINUX_SIGNED_HOSTS, "two literals kept apart");
        assert_eq!(std::path::Path::new(super::paths::LINUX_SIGNED_HOSTS).parent(), std::path::Path::new(super::paths::LINUX_DECISION_LOG).parent());
    }

    /// The phrase file's literal here and R-008's agree, and a session is
    /// refused a read of it on macOS.
    #[test]
    fn the_phrase_files_two_literals_agree_and_it_is_secret() {
        #[cfg(not(target_os = "linux"))]
        {
            assert_eq!(super::paths::PHRASES, policy::tamper::PHRASES);
            assert!(policy::tamper::secret(super::paths::PHRASES));
            assert!(super::paths::PHRASES.starts_with(super::paths::HOME));
        }
        #[cfg(target_os = "linux")]
        assert!(super::paths::PHRASES.starts_with("/etc/guard-linux/"));
    }

    /// The key and its folder, as `guard` makes them, are R-008's: no
    /// session may read the key, nor change either.
    #[test]
    fn the_broker_key_and_its_folder_are_guarded() {
        let key = super::paths::BROKER_KEY;
        let folder = std::path::Path::new(key).parent().unwrap().to_str().unwrap();
        assert!(policy::tamper::secret(key));
        assert!(policy::tamper::is_guard(key) && policy::tamper::is_guard(folder));
        assert!(!key.starts_with(super::paths::HOME), "outside Guard's own folder, so a copy of that folder holds no key");
    }
}
