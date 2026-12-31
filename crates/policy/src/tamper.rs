//! Guard protects itself. No process in an agent session or a script's tree,
//! root included, may stop or control Guard's processes, have launchctl stop
//! or change Guard's jobs, shut down or restart the Mac, change Guard's
//! files, or move or delete the folders above them. Outside any session
//! nothing here applies, so the developer can still upgrade and uninstall
//! Guard, but to the broker store and its key, which only `guard-broker` and
//! root's own `guard`, each outside every session, may open, change or move,
//! or move a folder above ([`decide_store`]). `guardd` decides file and
//! process events in a second client that the kernel sends only events
//! aimed at Guard's paths (`mute_prefixes`, `mute_literals`), and program
//! runs in its main client, which sees every exec, so that a program is
//! known by its signature wherever it lies (`program`, `decide_exec`).
//!
//! On Linux, `guardd-linux` sees only opens and program runs, so R-008's
//! Linux form is narrower: a session's open of one of Guard's files there
//! that writes or truncates it ([`decide_linux_open`]). Those files are
//! root's, so this matters only for a session that is root: one started as
//! root, which is not contained on Linux, since `guardd-linux` sees no
//! signal, D-Bus or rename and so cannot stop it changing Guard another
//! way, or one that became root, which R-027 (`privilege`) and the
//! installer's polkit rule are there to stop.

use model::{AgentTag, Verdict};

use crate::{Code, Credential, Decision, Protected, Tier};

pub const RULE: &str = "R-008";

/// Guard itself, as a protected thing. Tier 0: no exception and no pause
/// ever uncovers it.
pub const GUARD_SELF: Protected = Protected {
    rule: RULE,
    what: "Guard itself",
    credential: Credential::Guard,
    tier: Tier::Zero,
};

/// Folders that are Guard's, with everything in them. The menu bar app is
/// among them: one an agent could replace could ask for the developer's
/// password in Guard's name. So is the broker key's folder ([`BROKER_KEY`]).
const OWN_FOLDERS: [&str; 6] = [
    "/Library/Application Support/Guard",
    "/Library/Logs/Guard",
    "/private/var/run/guard",
    "/Library/Application Support/ClaudeCode",
    "/Applications/Guard.app",
    "/private/var/db/guard",
];

/// Single files that are Guard's. Codex's managed requirements carry
/// Guard's Codex hook where Guard wrote them; where another's are there
/// instead, an agent session still has no business changing them. The SSH
/// agent's two jobs, the proxy's and the keys' agent's. The
/// analyser's job and log rotation, written whether or not it is on.
/// guard-broker's job and its log's rotation; its configuration, grants,
/// log and programs are in Guard's folders. Each slot's job, and, though
/// Guard's folders hold them too, the file that names the active slot and the
/// socket a handover is made on, so that they are named where a decision and
/// the events sent for it are listed.
const OWN_FILES: [&str; 17] = [
    "/Library/LaunchDaemons/local.guard.guardd.plist",
    "/Library/LaunchDaemons/local.guard.guardd.a.plist",
    "/Library/LaunchDaemons/local.guard.guardd.b.plist",
    "/Library/Application Support/Guard/active-slot",
    "/private/var/run/guard/handover.sock",
    "/Library/LaunchDaemons/local.guard.analyse.plist",
    "/Library/LaunchAgents/local.guard.notify.plist",
    "/Library/LaunchAgents/local.guard.menu.plist",
    "/Library/LaunchAgents/local.guard.ssh-agent.plist",
    "/Library/LaunchAgents/local.guard.ssh-keys.plist",
    "/Library/LaunchDaemons/local.guard.broker.plist",
    "/private/etc/newsyslog.d/local.guard.guardd.conf",
    "/private/etc/newsyslog.d/local.guard.broker.conf",
    "/private/etc/newsyslog.d/local.guard.analyse.conf",
    "/private/etc/codex/requirements.toml",
    "/usr/local/bin/guard",
    "/usr/local/bin/guard-launch",
];

/// The folders above Guard's files: renaming or deleting one would take
/// Guard's files with it.
const HOLDERS: [&str; 17] = [
    "/Applications",
    "/Library",
    "/Library/Application Support",
    "/Library/Logs",
    "/Library/LaunchDaemons",
    "/Library/LaunchAgents",
    "/private",
    "/private/var",
    "/private/var/db",
    "/private/var/run",
    "/private/etc",
    "/private/etc/newsyslog.d",
    "/private/etc/codex",
    "/usr",
    "/usr/local",
    "/usr/local/bin",
    "/var",
];

/// Guard's folders on Linux, with everything in them, as its installers
/// put them: the programs' folder, which `guard-setup.sh`, the self-hosted
/// runner's `install.sh` and Guard's action all use; the developer's
/// machine's configuration, the consumers file among it; and the drop-in
/// folder of `guardd-linux`'s unit, where a file could change how it runs.
/// And the drop-in folder `systemctl set-property` writes for the unit,
/// which changes how it runs as surely. And the guard command's: the decision
/// log's folder, root's alone; the report socket's folder, with the blocks kept
/// for the next start, on `/run`, whose file system the daemon then marks too;
/// and the package's programs, which its maintainer scripts run. And the folder
/// that holds the name of Guard's cgroup hierarchy since this boot, where the
/// daemon mounts it for a moment at its start and uninstall to release it. And
/// the folders of the daemon's own sockets that are no session's to change: the
/// SSH agent's answer socket's, the account socket's, the polkit socket's,
/// which polkit's rule asks, and the session bus's proxy's answer socket's.
const LINUX_OWN_FOLDERS: [&str; 12] = [
    "/opt/guard",
    "/etc/guard-linux",
    "/etc/systemd/system/guardd-linux.service.d",
    "/etc/systemd/system.control/guardd-linux.service.d",
    "/var/lib/guard-linux",
    "/run/guard",
    "/usr/lib/guard",
    "/run/guard-linux-lineage",
    "/run/guard-linux-agent",
    "/run/guard-linux-account",
    "/run/guard-linux-polkit",
    "/run/guard-linux-bus",
];

/// Guard's single files on Linux: `guardd-linux`'s unit, the apt hook
/// `guard-setup.sh` adds, and the sysctl file `--bind-tools` writes, with
/// the name an earlier version gave it; the loader's preload list, which
/// every program reads at its start, `guardd-linux` among them; and the
/// programs where the packaged unit, `packaging/linux/guardd-linux.service`,
/// runs them; the polkit rule the installer adds, which refuses sessions what
/// polkit decides; and the notifier's user unit for every account and the link that
/// enables it; and the start file that names Guard's SSH agent in `SSH_AUTH_SOCK`
/// for each login shell, and the package's copy of its proxy beside its other
/// programs; and the session bus's proxy's user units for every account and the
/// link that enables its socket.
const LINUX_OWN_FILES: [&str; 15] = [
    "/etc/systemd/system/guardd-linux.service",
    "/etc/apt/apt.conf.d/80guard-linux",
    "/etc/sysctl.d/zz-guard-linux.conf",
    "/etc/sysctl.d/60-guard-linux.conf",
    "/etc/ld.so.preload",
    "/usr/local/sbin/guardd-linux",
    "/usr/local/sbin/guard-session",
    "/etc/polkit-1/rules.d/00-guard-linux.rules",
    "/etc/systemd/user/guard-notify.service",
    "/etc/systemd/user/graphical-session.target.wants/guard-notify.service",
    "/etc/profile.d/guard-ssh-agent.sh",
    "/usr/local/sbin/guard-ssh-agent",
    "/etc/systemd/user/guard-bus-proxy.socket",
    "/etc/systemd/user/guard-bus-proxy.service",
    "/etc/systemd/user/sockets.target.wants/guard-bus-proxy.socket",
];

/// The drop-in the self-hosted runner's installer writes for the runner's
/// unit, `actions.runner.NAME.service`, whatever its name, and the file it
/// writes first (`packaging/linux/selfhosted/install.sh`).
fn runner_drop_in(path: &[u8]) -> bool {
    let Some(rest) = path.strip_prefix(b"/etc/systemd/system/actions.runner.") else {
        return false;
    };
    [&b".service.d/guard.conf"[..], b".service.d/guard.conf.new"]
        .iter()
        .any(|end| rest.strip_suffix(*end).is_some_and(|name| !name.is_empty() && !name.contains(&b'/')))
}

/// Whether `name` is a user ID as the installer writes one into a name: one
/// or more digits, and nothing else.
fn is_uid(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(u8::is_ascii_digit)
}

/// Guard's SSH agent's places named by a developer's user ID
/// (`packaging/linux/guard-setup.sh`): the agent's unit,
/// `guard-ssh-agent-UID.service`, with its drop-in folder, where a file
/// would change how it runs as one does for `guardd-linux`'s; and the
/// agent's runtime folder, `/run/guard-ssh-UID`, with all in it.
fn agent_place(path: &[u8]) -> bool {
    if let Some(rest) = path.strip_prefix(b"/etc/systemd/system/guard-ssh-agent-") {
        if let Some(uid) = rest.strip_suffix(b".service") {
            return is_uid(uid);
        }
        if let Some(at) = rest.windows(10).position(|w| w == b".service.d") {
            let after = &rest[at + 10..];
            return is_uid(&rest[..at]) && (after.is_empty() || after.starts_with(b"/"));
        }
        return false;
    }
    if let Some(rest) = path.strip_prefix(b"/run/guard-ssh-") {
        let uid = rest.split(|b| *b == b'/').next().unwrap_or_default();
        return is_uid(uid);
    }
    false
}

/// Guard's places on Linux, folders and files, for the daemon to mark.
pub fn linux_places() -> impl Iterator<Item = &'static str> {
    LINUX_OWN_FOLDERS.iter().chain(LINUX_OWN_FILES.iter()).copied()
}

/// Guard's folders on Linux, for the daemon to know the files in them by
/// inode too.
pub fn linux_folders() -> impl Iterator<Item = &'static str> {
    LINUX_OWN_FOLDERS.iter().copied()
}

/// Whether `path`, as the kernel names an opened file on Linux, is one of
/// Guard's files there or below one of its folders: byte for byte, part by
/// part, so `/opt/guard2` is not, since the kernel gives every name
/// resolved and Linux's names are told apart by case. A file removed since
/// it was opened is named with ` (deleted)` after it, which is left off
/// first.
pub fn is_guard_linux(path: &[u8]) -> bool {
    let path = path.strip_suffix(b" (deleted)").unwrap_or(path);
    let below = |folder: &str| path.strip_prefix(folder.as_bytes()).is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"));
    LINUX_OWN_FOLDERS.iter().any(|f| below(f)) || LINUX_OWN_FILES.iter().any(|f| path == f.as_bytes()) || runner_drop_in(path) || agent_place(path)
}

/// The decision for a session's open, on Linux, of the file the kernel
/// names `path`, or that the daemon knows as one of Guard's by its device
/// and inode (`by_inode`), as under a hard link's other name or through a
/// bind mount. fanotify gives every open and says nothing of how it opens,
/// so `writes` is read by the daemon from the opener's own system call: one
/// that writes or truncates one of Guard's files, or makes one in its
/// folders, is refused; reading one is not, since `apt` reads the hook in
/// every run and a session may read Guard's configuration. A rename,
/// removal, link or truncation by path opens nothing and is not seen.
pub fn decide_linux_open(path: &[u8], by_inode: bool, writes: bool, agent: Option<&AgentTag>) -> Decision {
    if agent.is_none() {
        return OUTSIDE;
    }
    if linux_signed_hosts(path) {
        return Decision { would: Verdict::Deny, rule: Some(RULE), reason: "Guard's record of the hosts sessions signed in to opened from a session" };
    }
    if !writes || !(by_inode || is_guard_linux(path)) {
        return NOT_GUARD;
    }
    Decision {
        would: Verdict::Deny,
        rule: Some(RULE),
        reason: "Guard's file opened for writing from a session",
    }
}

/// launchd's job labels for Guard.
const LABEL_PREFIX: &str = "local.guard.";

/// The launchctl program, by path and by its Apple signing identifier.
pub const LAUNCHCTL: &str = "/bin/launchctl";
pub const LAUNCHCTL_ID: &str = "com.apple.xpc.launchctl";

/// The programs that shut down or restart the Mac, by path and by their
/// Apple signing identifiers, as `codesign -dv` reports them on macOS 26.
const SHUTDOWN: [(&str, &str); 3] = [
    ("/sbin/shutdown", "com.apple.shutdown"),
    ("/sbin/reboot", "com.apple.reboot"),
    ("/sbin/halt", "com.apple.halt"),
];

/// A program that R-008 judges when a session runs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Program {
    /// launchctl: judged by its arguments.
    Launchctl,
    /// shutdown, reboot or halt: a restart stops Guard, and until launchd
    /// loads it again nothing is checked.
    Shutdown,
}

/// Which judged program an exec runs, if any: by its path, or by its Apple
/// signing identifier on a platform binary, so that a copy elsewhere is
/// still known. An ad hoc signature may claim the identifier, but not
/// platform status.
pub fn program(path: &str, signing_id: Option<&str>, platform: bool) -> Option<Program> {
    let p = parts(path);
    let at = |known: &str| p.as_deref().is_some_and(|p| same(p, known));
    let signed = |id: &str| platform && signing_id == Some(id);
    if at(LAUNCHCTL) || signed(LAUNCHCTL_ID) {
        return Some(Program::Launchctl);
    }
    SHUTDOWN.iter().any(|(path, id)| at(path) || signed(id)).then_some(Program::Shutdown)
}

/// What a process tried to do to a file or a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// Open for writing (truncating counts).
    Write,
    /// Unlink a file, or remove a folder.
    Delete,
    /// Create or replace a file.
    Create,
    /// Change mode, owner, flags, extended attributes, ACL or attribute
    /// list, or truncate by path.
    Change,
    /// Rename, link, clone, exchange or copy over: every path given is an end.
    Move,
    /// Send this signal to a process. Signal 0 only asks whether it exists.
    Signal(i32),
    /// Suspend or resume a process, or take its task port.
    Control,
    /// Open for reading: refused for whatever [`secret`] names (the
    /// register of decoys, the self-test's own sentinel, and the
    /// broker's own store), never for anything else of Guard's.
    Read,
    /// Anything else aimed at Guard's paths that Guard does not mind.
    Other,
}

impl Act {
    /// The word for the decision log and `guard log`.
    pub fn word(self) -> &'static str {
        match self {
            Act::Read => "read",
            Act::Write => "write",
            Act::Delete => "delete",
            Act::Create => "create",
            Act::Change => "change",
            Act::Move => "move",
            Act::Signal(_) => "signal",
            Act::Control => "control",
            Act::Other => "other",
        }
    }
}

/// A path's components, case folded, with `/System/Volumes/Data` dropped
/// and `/var`, `/etc` and `/tmp` read as their `/private` originals.
fn parts(path: &str) -> Option<Vec<String>> {
    let mut p = crate::normalise(path)?;
    if matches!(p.first().map(String::as_str), Some("var" | "etc" | "tmp")) {
        p.insert(0, "private".to_owned());
    }
    Some(p)
}

fn same(a: &[String], b: &str) -> bool {
    parts(b).is_some_and(|b| a == b.as_slice())
}

fn within(a: &[String], folder: &str) -> bool {
    parts(folder).is_some_and(|f| a.len() > f.len() && a[..f.len()] == f[..])
}

/// Whether `path` is one of Guard's files, or inside one of its folders.
pub fn is_guard(path: &str) -> bool {
    let Some(p) = parts(path) else {
        return false;
    };
    OWN_FOLDERS.iter().any(|f| same(&p, f) || within(&p, f)) || OWN_FILES.iter().any(|f| same(&p, f)) || kept_folder(&p) || kept_file(&p)
}

/// How many parts a folder kept for root has, and whether `p`'s first that
/// many are one ([`BROKER_KEPT_PREFIX`]).
fn kept_depth(p: &[String]) -> Option<usize> {
    let (folder, name) = BROKER_KEPT_PREFIX.rsplit_once('/')?;
    let db = parts(folder)?;
    let at = db.len();
    (p.len() > at && p[..at] == db[..] && p[at].starts_with(name)).then_some(at + 1)
}

/// Whether `p` is a folder uninstall kept a broker store in.
fn kept_folder(p: &[String]) -> bool {
    kept_depth(p).is_some_and(|n| p.len() == n)
}

/// Whether `p` is in a folder uninstall kept a broker store in.
fn kept_file(p: &[String]) -> bool {
    kept_depth(p).is_some_and(|n| p.len() > n)
}

/// The register of the decoys Guard planted (`crate::canary`), the one file
/// of Guard's a session may not even read: it names every decoy.
pub const REGISTER: &str = "/Library/Application Support/Guard/canaries.json";

/// The self-test's own sentinel, made once by the installer outside any
/// session. A session may not even read it, the same as the decoy register: the
/// self-test's probe needs one target no session, root included, can occupy
/// ahead of it, unlike a sentinel under a developer's own home.
pub const SELFTEST_SENTINEL: &str = "/Library/Application Support/Guard/selftest-sentinel";

/// The credential broker's own store: every long-lived secret the developer
/// moved in, root's alone. While `guardd` runs, only `guard-broker` and
/// root's own `guard` outside every session, each known by its code
/// directory hash, may open, change or move it, or move a folder above it,
/// and every other process is refused, root's included ([`decide_store`]).
/// That stops passive readers alone: root outside every session can stop
/// Guard, run the keepers itself or change their hashes, and is not
/// contained.
pub const BROKER_STORE: &str = "/Library/Application Support/Guard/broker-store.json";

/// The record of host keys sessions have signed in to over SSH (R-039),
/// `guardd`'s alone, in root's mode 600 file beside the guards file. A
/// session may neither write it nor read it. The literal is kept here and in
/// `control::paths::SIGNED_HOSTS` separately, as the broker store's is.
pub const SIGNED_HOSTS: &str = "/Library/Application Support/Guard/signed-hosts";

/// The same record on Linux, `guardd-linux`'s alone, which a session may
/// neither read nor write, as it may read Guard's other files: it is told
/// of the hosts a developer signs in to. The literal is kept here and in
/// `control::paths::LINUX_SIGNED_HOSTS` separately.
pub const LINUX_SIGNED_HOSTS: &str = "/var/lib/guard-linux/signed-hosts";

/// Whether `path`, as the kernel names an opened file, is the record of
/// signed-in hosts on Linux or the file it is written by.
fn linux_signed_hosts(path: &[u8]) -> bool {
    let path = path.strip_suffix(b" (deleted)").unwrap_or(path);
    path == LINUX_SIGNED_HOSTS.as_bytes() || path == format!("{LINUX_SIGNED_HOSTS}.new").as_bytes()
}

/// The key the broker store is sealed with, outside Guard's own folder so
/// that a copy of that folder holds no key. Kept as the store is, and its
/// folder's mode, owner and ACL with it.
pub const BROKER_KEY: &str = "/var/db/guard/broker-key";

/// Where uninstall keeps a broker store its key cannot open, with that key:
/// a folder of root's directly in `/private/var/db` whose name begins so.
/// Kept as the store and key are ([`store_gated`]), so that once Guard runs
/// again no process but a keeper reads them.
pub const BROKER_KEPT_PREFIX: &str = "/private/var/db/guard-broker-kept-";

/// Each account's phrase (`control::phrase`): four words only a caller outside
/// every session is told, which tell Guard's own prompts from a look-alike. A
/// session may not even read the file, root included, whatever it is called
/// while root writes it, so none can learn the words from the disk.
pub const PHRASES: &str = "/Library/Application Support/Guard/phrases";

/// `guard-broker`, as the installer places it.
pub const BROKER_PROGRAM: &str = "/Library/Application Support/Guard/bin/guard-broker";

/// The folder of the slots Guard's daemons bind their sockets in, each
/// with its lock. A session may not even open it or anything in it, so
/// that none can hold a slot's lock and stop a daemon listening. That holds
/// only while self-protection runs: not at a start of `guardd` before its
/// clients subscribe, which is when its daemons listen, nor in an upgrade's
/// gap, so a lock held then is replaced at the listen's deadline.
pub const SOCKET_SLOTS: &str = "/private/var/run/guard/slots";

/// The code directory hashes `guardd`'s configuration names for
/// `guard-broker` and for Guard's own `guard`, and the device and inode of
/// the file at [`BROKER_PROGRAM`]. One absent, or a hash all zero, admits no
/// program as that one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreKeepers {
    pub broker: Option<[u8; 20]>,
    pub guard: Option<[u8; 20]>,
    pub broker_file: Option<(u64, u64)>,
}

/// The process reaching for the broker store or its key.
#[derive(Clone, Copy, Debug)]
pub struct Actor<'a> {
    /// Its code identity, `dyld_env` included.
    pub code: Code<'a>,
    /// Its executable, as the kernel names it: one of its names where it
    /// has several, which one undefined.
    pub path: &'a str,
    /// Its executable's device and inode, which name it whichever of its
    /// names `path` gives.
    pub file: Option<(u64, u64)>,
    pub euid: u32,
    /// Whether lineage finds it in a session.
    pub in_session: bool,
}

/// Guard's log folder.
const LOGS: &str = "/Library/Logs/Guard";

/// The logs in Guard's log folder that can name a decoy touched, each with
/// its rotations: the decision log and the block history by its path, and
/// guardd's error log by its identifier beside the line of the rule that
/// decided.
const DECOY_LOGS: [&str; 3] = ["decisions.jsonl", "blocks.jsonl", "guardd.err"];

const REGISTER_READ: &str = "Guard's register of decoys read from an agent session";
const LOG_READ: &str = "Guard's log, which names the decoys touched, read from an agent session";
/// The self-test's own sentinel read from an agent session: a session, root
/// included, may not even read it, the same as the decoy register, so that
/// no session can occupy or otherwise interfere with the one probe target
/// the self-test's own gate needs to be sure of.
const SELFTEST_READ: &str = "Guard's self-test sentinel read from an agent session";
/// The broker's own store read from an agent session: a session, root
/// included, may not even read it, the same as the decoy register and the
/// self-test's own sentinel, so that no session can ever read a long-lived
/// secret the developer moved in.
const BROKER_STORE_READ: &str = "Guard's broker store read from an agent session";
const BROKER_KEY_READ: &str = "Guard's broker key read from an agent session";
const BROKER_KEPT_READ: &str = "a broker store and key uninstall kept for root read from an agent session";
const SLOTS_READ: &str = "Guard's socket slots opened from an agent session";
const SIGNED_HOSTS_READ: &str = "Guard's record of the hosts sessions signed in to read from an agent session";
const PHRASES_READ: &str = "Guard's phrase file read from an agent session";

/// Whether `p` is the register of decoys, however it is spelt, or its
/// temporary name while root writes it.
fn register_named(p: &[String]) -> bool {
    let temp = parts(OWN_FOLDERS[0]).is_some_and(|f| p.len() == f.len() + 1 && p[..f.len()] == f[..] && p[f.len()].starts_with(".canaries.json."));
    same(p, REGISTER) || temp
}

/// Whether `p` is the self-test's own sentinel.
fn selftest_sentinel_named(p: &[String]) -> bool {
    same(p, SELFTEST_SENTINEL)
}

/// Whether `p` is the phrase file, or a file in Guard's folder named as it is
/// while root writes it, or the hold that keeps two changes apart.
fn phrases_named(p: &[String]) -> bool {
    let temp = parts(OWN_FOLDERS[0]).is_some_and(|f| p.len() == f.len() + 1 && p[..f.len()] == f[..] && p[f.len()].starts_with(".phrases."));
    same(p, PHRASES) || temp
}

/// Whether `p` is the broker's own store, however it is spelt, or its
/// temporary name while root writes it, the same risk the register's own
/// temporary name closes.
fn broker_store_named(p: &[String]) -> bool {
    let temp = parts(OWN_FOLDERS[0]).is_some_and(|f| p.len() == f.len() + 1 && p[..f.len()] == f[..] && p[f.len()].starts_with(".broker-store.json."));
    same(p, BROKER_STORE) || temp
}

/// Whether `p` is the record of signed-in hosts, however it is spelt, or the
/// file of its own `guardd` writes it to before renaming it into place.
fn signed_hosts_named(p: &[String]) -> bool {
    let temp = parts(OWN_FOLDERS[0]).is_some_and(|f| p.len() == f.len() + 1 && p[..f.len()] == f[..] && p[f.len()] == "signed-hosts.new");
    same(p, SIGNED_HOSTS) || temp
}

/// Whether `p` is the broker store's key. It is made in place, never under
/// a temporary name.
fn broker_key_named(p: &[String]) -> bool {
    same(p, BROKER_KEY)
}

/// Whether `p` is the folder of Guard's socket slots or anything in it.
fn slots_named(p: &[String]) -> bool {
    same(p, SOCKET_SLOTS) || within(p, SOCKET_SLOTS)
}

/// Whether `p` is one of the logs that can name a decoy touched.
fn decoy_log(p: &[String]) -> bool {
    parts(LOGS).is_some_and(|f| {
        p.len() == f.len() + 1 && p[..f.len()] == f[..] && DECOY_LOGS.iter().any(|n| p[f.len()] == *n || p[f.len()].strip_prefix(n).is_some_and(|rest| rest.starts_with('.')))
    })
}

/// Whether `path` is secret even from a session's read: the register of
/// decoys, the self-test's own sentinel, the phrase file, the broker's own
/// store and its key, what uninstall kept of them for root, the logs that can name a
/// decoy ([`DECOY_LOGS`]), and the socket slots ([`SOCKET_SLOTS`]).
pub fn secret(path: &str) -> bool {
    parts(path).is_some_and(|p| register_named(&p) || selftest_sentinel_named(&p) || phrases_named(&p) || store_or_key(&p) || kept_file(&p) || decoy_log(&p) || slots_named(&p) || signed_hosts_named(&p))
}

/// How a read of `paths` is judged: [`Act::Read`], refused to a session,
/// for the register, the self-test's own sentinel, the phrase file, the
/// broker's own store and its key, what uninstall kept of them, the socket slots, and for the
/// logs that can name a decoy while `logs_hold_decoys`, as `guardd` holds it
/// while a register is present; otherwise [`Act::Other`], as every read of
/// Guard's files is with no canaries, so that with none ever set up nothing changes.
pub fn read_act(paths: &[&str], logs_hold_decoys: bool) -> Act {
    let hit = |p: &&str| {
        parts(p).is_some_and(|p| {
            register_named(&p) || selftest_sentinel_named(&p) || phrases_named(&p) || store_or_key(&p) || kept_file(&p) || slots_named(&p) || signed_hosts_named(&p) || (logs_hold_decoys && decoy_log(&p))
        })
    };
    if paths.iter().any(hit) { Act::Read } else { Act::Other }
}

/// Whether `path` is a folder above Guard's files.
pub fn holds_guard(path: &str) -> bool {
    let Some(p) = parts(path) else {
        return false;
    };
    // `/var` is a link to `/private/var`; `parts` already reads it so.
    HOLDERS.iter().any(|h| same(&p, h))
}

/// launchctl's subcommands that only report, which may name Guard's jobs.
const LAUNCHCTL_READ_ONLY: [&str; 7] = ["print", "print-cache", "print-disabled", "list", "blame", "version", "help"];

/// Whether launchctl's arguments name one of Guard's jobs or files.
pub fn launchctl_names_guard(args: &[String]) -> bool {
    args.iter().skip(1).any(|a| {
        let lower = model::name::fold(a);
        lower.contains(LABEL_PREFIX) || lower.contains("/library/application support/guard")
    })
}

/// Whether launchctl's arguments could stop or change one of Guard's jobs:
/// they name one, with a subcommand that does more than report.
pub fn launchctl_changes_guard(args: &[String]) -> bool {
    let read_only = args.get(1).is_some_and(|sub| LAUNCHCTL_READ_ONLY.contains(&sub.as_str()));
    !read_only && launchctl_names_guard(args)
}

const NOT_GUARD: Decision = Decision {
    would: Verdict::Allow,
    rule: None,
    reason: "not aimed at Guard",
};

const OUTSIDE: Decision = Decision {
    would: Verdict::Allow,
    rule: None,
    reason: "outside any agent session",
};

/// The decision for one attempt on a file or a process. `paths` are the
/// files involved (for a signal or control, the target process's
/// executable); `target_in_session` says the target process of a signal or
/// control is itself in an agent session, as Claude Code's own run of
/// Guard's hook is, so that Claude Code may still stop a hook that runs too
/// long.
pub fn decide(act: Act, paths: &[&str], agent: Option<&AgentTag>, target_in_session: bool) -> Decision {
    if agent.is_none() {
        return OUTSIDE;
    }
    let own = || paths.iter().any(|p| is_guard(p));
    let holder = || paths.iter().any(|p| holds_guard(p));
    let (hit, reason) = match act {
        Act::Write | Act::Create => (own(), "Guard's file written from an agent session"),
        Act::Delete | Act::Change => (own() || holder(), "Guard's file or folder deleted or changed from an agent session"),
        Act::Move => (own() || holder(), "Guard's file or folder moved from an agent session"),
        Act::Read if paths.iter().any(|p| parts(p).is_some_and(|p| register_named(&p))) => (true, REGISTER_READ),
        Act::Read if paths.iter().any(|p| parts(p).is_some_and(|p| selftest_sentinel_named(&p))) => (true, SELFTEST_READ),
        Act::Read if paths.iter().any(|p| parts(p).is_some_and(|p| phrases_named(&p))) => (true, PHRASES_READ),
        Act::Read if paths.iter().any(|p| parts(p).is_some_and(|p| broker_store_named(&p))) => (true, BROKER_STORE_READ),
        Act::Read if paths.iter().any(|p| parts(p).is_some_and(|p| broker_key_named(&p))) => (true, BROKER_KEY_READ),
        Act::Read if paths.iter().any(|p| parts(p).is_some_and(|p| kept_file(&p))) => (true, BROKER_KEPT_READ),
        Act::Read if paths.iter().any(|p| parts(p).is_some_and(|p| slots_named(&p))) => (true, SLOTS_READ),
        Act::Read if paths.iter().any(|p| parts(p).is_some_and(|p| signed_hosts_named(&p))) => (true, SIGNED_HOSTS_READ),
        Act::Read => (paths.iter().any(|p| secret(p)), LOG_READ),
        Act::Signal(0) | Act::Other => (false, ""),
        Act::Signal(_) => (own() && !target_in_session, "signal to Guard from an agent session"),
        Act::Control => (own() && !target_in_session, "Guard's process suspended or controlled from an agent session"),
    };
    if !hit {
        return NOT_GUARD;
    }
    Decision {
        would: Verdict::Deny,
        rule: Some(RULE),
        reason,
    }
}

/// The decision for an attempt by a process that lineage has not recorded
/// yet, which no session can be found for. Self-protection decides on a
/// worker of its own, which can run ahead of the main worker's record of
/// new processes, so a process forked twice in quick succession may not be
/// known yet. A signal to, or a suspend of or task-port request on, one of
/// Guard's processes is therefore judged as from a session, and refused where a
/// session's would be; anything else is judged here as from outside any
/// session, and the caller first asks whether the queued forks and execs lead
/// back to one. Which processes reach this, never root's nor launchd's, the
/// caller decides.
pub fn decide_unrecorded(act: Act, paths: &[&str], target_in_session: bool) -> Decision {
    if !matches!(act, Act::Signal(_) | Act::Control) {
        return OUTSIDE;
    }
    let unknown = AgentTag {
        kind: model::AgentKind::ClaudeCode,
        session: String::new(),
        root_token: model::ProcessToken::default(),
        outer: None,
    };
    let d = decide(act, paths, Some(&unknown), target_in_session);
    match d.would {
        Verdict::Deny => Decision {
            reason: "Guard's process signalled or controlled by a process whose session is not yet known",
            ..d
        },
        _ => d,
    }
}

/// Whether `p` is the broker store, under its own or a temporary name, or
/// its key.
fn store_or_key(p: &[String]) -> bool {
    broker_store_named(p) || broker_key_named(p)
}

/// Whether `p` is the folder that holds the broker key.
fn key_folder(p: &[String]) -> bool {
    parts(BROKER_KEY).is_some_and(|k| k.split_last().is_some_and(|(_, folder)| p == folder))
}

/// Whether `p` is a folder above the broker store or its key, up to but not
/// including `/`: moving one moves them to a name the gate does not know.
fn above_store_or_key(p: &[String]) -> bool {
    !p.is_empty() && [BROKER_STORE, BROKER_KEY].iter().any(|f| parts(f).is_some_and(|f| p.len() < f.len() && f.starts_with(p)))
}

/// Whether `act` on `paths` is the store gate's to judge ([`decide_store`]):
/// an open of the store or its key, or of what uninstall kept of them,
/// whatever its flags; a change of any of these, of the key's folder or of a
/// folder they were kept in; or a link, clone, rename or exchange with any
/// of them, or a folder above or holding them, at an end. An unlink or a
/// create is not.
pub fn store_gated(act: Act, paths: &[&str]) -> bool {
    let any = |named: &dyn Fn(&[String]) -> bool| paths.iter().any(|p| parts(p).is_some_and(|p| named(&p)));
    let kept = |p: &[String]| kept_folder(p) || kept_file(p);
    match act {
        Act::Read => any(&|p| store_or_key(p) || kept_file(p)),
        Act::Write | Act::Change => any(&|p| store_or_key(p) || key_folder(p) || kept(p)),
        Act::Move => any(&|p| store_or_key(p) || above_store_or_key(p) || kept(p)),
        _ => false,
    }
}

const KEEPER: Decision = Decision {
    would: Verdict::Allow,
    rule: None,
    reason: "guard-broker or root's own guard, outside every session",
};

/// The store gate: who may do what [`store_gated`] names. `guard-broker`,
/// the installed program's very file with its configured cdhash, and Guard's own `guard`,
/// with its configured cdhash, each as root outside every session, as
/// launchd starts the one and `guard broker` runs the other. Each with code
/// that can be trusted now and not started with a `DYLD_` variable, as a
/// consumer bound by its cdhash is judged ([`crate::Consumer::matches`]).
/// Every other process is refused while `guardd` runs, root's included,
/// which stops passive readers alone: root outside every session can stop
/// Guard, and is not contained. What uninstall kept for root, which neither
/// keeper ever needs, is refused to them too. None if `act` on `paths` is
/// not the gate's.
pub fn decide_store(act: Act, paths: &[&str], actor: &Actor<'_>, keepers: &StoreKeepers) -> Option<Decision> {
    if !store_gated(act, paths) {
        return None;
    }
    let named = |is: fn(&[String]) -> bool| paths.iter().any(|p| parts(p).is_some_and(|p| is(&p)));
    let (store, kept) = (named(broker_store_named), named(kept_file));
    let kept_any = kept || named(kept_folder);
    let is = |hash: Option<[u8; 20]>| {
        hash.is_some_and(|h| h != [0; 20] && actor.code.may_stand() && crate::Identity::CdHash(h).matches(&actor.code))
    };
    // By the file, not its name: Endpoint Security gives one of a file's
    // names where it has several, and which one is undefined.
    let broker = actor.file.is_some() && actor.file == keepers.broker_file && is(keepers.broker);
    if actor.euid == 0 && !actor.in_session && (broker || is(keepers.guard)) && !kept_any {
        return Some(KEEPER);
    }
    let reason = match (act, actor.in_session) {
        (Act::Read, true) if store => BROKER_STORE_READ,
        (Act::Read, true) if kept => BROKER_KEPT_READ,
        (Act::Read, true) => BROKER_KEY_READ,
        (Act::Read, false) if store => "Guard's broker store read by a process other than guard-broker or root's guard outside every session",
        (Act::Read, false) if kept => "a broker store and key uninstall kept for root read, which no process may while Guard runs",
        (Act::Read, false) => "Guard's broker key read by a process other than guard-broker or root's guard outside every session",
        (Act::Move, _) if kept_any => "a broker store and key uninstall kept for root, or their folder, moved, which no process may while Guard runs",
        _ if kept_any => "a broker store and key uninstall kept for root, or their folder, written or changed, which no process may while Guard runs",
        (Act::Move, _) => "Guard's broker store or key, or a folder above either, moved by a process other than guard-broker or root's guard outside every session",
        _ => "Guard's broker store or key, or the key's folder, written or changed by a process other than guard-broker or root's guard outside every session",
    };
    Some(Decision {
        would: Verdict::Deny,
        rule: Some(RULE),
        reason,
    })
}

/// R-008's decision ([`decide`]) with the store gate's ([`decide_store`]):
/// refused if either refuses, R-008's own reason first.
pub fn decide_with_store(act: Act, paths: &[&str], agent: Option<&AgentTag>, target_in_session: bool, actor: &Actor<'_>, keepers: &StoreKeepers) -> Decision {
    let d = decide(act, paths, agent, target_in_session);
    match decide_store(act, paths, actor, keepers) {
        Some(gate) if d.would != Verdict::Deny => gate,
        _ => d,
    }
}

/// The decision for a session's run of a judged program, with its
/// arguments, argv[0] first. launchctl may report on anything, but may not
/// stop or change Guard's jobs, nor restart the Mac with `launchctl reboot`;
/// shutdown, reboot and halt are refused outright. `whole` says `args` are
/// all the arguments, uncut: a launchctl whose arguments were too many or
/// too long to read whole could name Guard among those left out, so unless
/// it only reports it is refused.
pub fn decide_exec(program: Program, args: &[String], whole: bool, agent: Option<&AgentTag>) -> Decision {
    if agent.is_none() {
        return OUTSIDE;
    }
    let read_only = || args.get(1).is_some_and(|sub| LAUNCHCTL_READ_ONLY.contains(&sub.as_str()));
    let reason = match program {
        Program::Launchctl if launchctl_changes_guard(args) => "launchctl asked to stop or change Guard from an agent session",
        Program::Launchctl if !whole && !read_only() => "launchctl with arguments too long to read whole, from an agent session",
        Program::Launchctl if args.get(1).is_some_and(|sub| sub == "reboot") => "the Mac restarted with launchctl from an agent session",
        Program::Launchctl => return NOT_GUARD,
        Program::Shutdown => "the Mac shut down or restarted from an agent session",
    };
    Decision {
        would: Verdict::Deny,
        rule: Some(RULE),
        reason,
    }
}

/// Target-path prefixes the self-protection client is sent events for.
/// Each own folder twice, as itself and with a slash, so a neighbour such
/// as `Guard2` is not selected, and again under `/System/Volumes/Data`,
/// where Endpoint Security may report the data volume's files; and the
/// folders uninstall keeps a broker store in, by their name's beginning.
pub fn mute_prefixes() -> Vec<String> {
    let mut out = Vec::new();
    for f in OWN_FOLDERS {
        for base in [f.to_owned(), format!("/System/Volumes/Data{f}")] {
            out.push(format!("{base}/"));
        }
    }
    out.extend([BROKER_KEPT_PREFIX.to_owned(), format!("/System/Volumes/Data{BROKER_KEPT_PREFIX}")]);
    out
}

/// Exact target paths the self-protection client is sent events for: each
/// own folder itself, each own file, each folder above them, and each again
/// under `/System/Volumes/Data`.
pub fn mute_literals() -> Vec<String> {
    let mut out = Vec::new();
    for p in OWN_FOLDERS.iter().chain(OWN_FILES.iter()).chain(HOLDERS.iter()) {
        out.push((*p).to_owned());
        out.push(format!("/System/Volumes/Data{p}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

    fn session() -> AgentTag {
        AgentTag {
            kind: AgentKind::ClaudeCode,
            session: "800.2".into(),
            root_token: ProcessToken::for_test(800, 2),
            outer: None,
        }
    }

    #[test]
    fn guards_own_files_are_known_however_they_are_spelt() {
        for p in [
            "/Library/Application Support/Guard",
            "/Library/Application Support/Guard/guards.json",
            "/library/application support/guard/bin/guardd",
            "/System/Volumes/Data/Library/Application Support/Guard/guardd.json",
            "/Library/Logs/Guard/decisions.jsonl",
            "/var/run/guard/guardd.sock",
            "/private/var/run/guard",
            "/Library/Application Support/ClaudeCode/managed-settings.d/50-guard.json",
            "/Library/Application Support/ClaudeCode/managed-settings.d/99-other.json",
            "/Library/LaunchDaemons/local.guard.guardd.plist",
            "/Library/LaunchAgents/local.guard.notify.plist",
            "/etc/newsyslog.d/local.guard.guardd.conf",
            "/etc/codex/requirements.toml",
            "/private/etc/codex/requirements.toml",
            "/usr/local/bin/guard",
            "/usr/local/bin/guard-launch",
            "/Library/Application Support/Guard/bin/../guards.json",
        ] {
            assert!(is_guard(p), "{p}");
        }
        // Codex's own settings beside it are not Guard's.
        for p in ["/etc/codex/config.toml", "/etc/codex/hooks.json", "/Users/e2/.codex/config.toml"] {
            assert!(!is_guard(p), "{p}");
        }
        assert!(holds_guard("/etc/codex"));
        // The menu bar app and its login job are; other apps are not.
        for p in [
            "/Applications/Guard.app",
            "/Applications/Guard.app/Contents/MacOS/Guard",
            "/System/Volumes/Data/Applications/Guard.app/Contents/Info.plist",
            "/Library/LaunchAgents/local.guard.menu.plist",
        ] {
            assert!(is_guard(p), "{p}");
        }
        for p in ["/Applications/Guardian.app", "/Applications/Safari.app/Contents/Info.plist", "/Users/e2/Applications/Guard.app"] {
            assert!(!is_guard(p), "{p}");
        }
        assert!(holds_guard("/Applications"));
        for p in [
            "/Library/Application Support/Guard2/x",
            "/Library/Application Support/GuardRail",
            "/Library/LaunchDaemons/com.example.plist",
            "/usr/local/bin/guardian",
            "/usr/local/bin/git",
            "/Users/e2/Library/Application Support/Guard/x",
            "/Library/Logs/Other",
            "relative/Library/Application Support/Guard",
        ] {
            assert!(!is_guard(p), "{p}");
        }
    }

    /// What `guard-setup.sh install --broker` puts in place is Guard's: no
    /// session may change, move or remove any of it, nor stop the job.
    #[test]
    fn the_brokers_job_and_files_are_guards() {
        let s = session();
        let literals = mute_literals();
        let prefixes = mute_prefixes();
        for p in [
            "/Library/LaunchDaemons/local.guard.broker.plist",
            "/etc/newsyslog.d/local.guard.broker.conf",
            "/Library/Application Support/Guard/broker.json",
            "/Library/Application Support/Guard/broker-grants.json",
            "/Library/Logs/Guard/guard-broker.err",
            "/Library/Application Support/Guard/bin/guard-broker",
            "/Library/Application Support/Guard/bin/guard-cred",
        ] {
            assert!(is_guard(p), "{p}");
            for act in [Act::Write, Act::Create, Act::Delete, Act::Change, Act::Move] {
                assert_eq!(decide(act, &[p], Some(&s), false).would, Verdict::Deny, "{act:?} {p}");
            }
            let real = p.replacen("/etc/", "/private/etc/", 1);
            assert!(literals.contains(&real) || prefixes.iter().any(|x| real.starts_with(x.as_str())), "{p} is sent to the self-protection client");
        }
        let bootout: Vec<String> = ["launchctl", "bootout", "system/local.guard.broker"].iter().map(|a| (*a).to_owned()).collect();
        assert_eq!(decide_exec(Program::Launchctl, &bootout, true, Some(&s)).would, Verdict::Deny);
    }

    /// Each slot's job, the file that names the active slot and the socket a
    /// handover is made on are Guard's, however they are spelt: no session may
    /// change, move or remove any, nor stop a slot's job or its daemon, and
    /// the self-protection client is sent the events for each.
    #[test]
    fn the_slots_jobs_the_active_slot_and_the_handover_socket_are_guards() {
        let s = session();
        let literals = mute_literals();
        let named = [
            "/Library/LaunchDaemons/local.guard.guardd.a.plist",
            "/Library/LaunchDaemons/local.guard.guardd.b.plist",
            "/Library/Application Support/Guard/active-slot",
            "/private/var/run/guard/handover.sock",
        ];
        for p in named {
            assert!(OWN_FILES.contains(&p), "{p} is listed among Guard's own files");
            assert!(is_guard(p), "{p}");
            for act in [Act::Write, Act::Create, Act::Delete, Act::Change, Act::Move] {
                let d = decide(act, &[p], Some(&s), false);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{act:?} {p}");
                assert_eq!(decide(act, &[p], None, false), OUTSIDE, "{act:?} {p} outside a session");
            }
            assert_eq!(decide(Act::Move, &["/tmp/x", p], Some(&s), false).would, Verdict::Deny, "{p} as the end of a move");
            assert!(literals.contains(&p.to_owned()), "{p} is sent to the self-protection client");
            assert!(literals.contains(&format!("/System/Volumes/Data{p}")), "{p} on the data volume too");
        }
        for p in [
            "/var/run/guard/handover.sock",
            "/System/Volumes/Data/Library/LaunchDaemons/local.guard.guardd.b.plist",
            "/Library/LaunchDaemons/LOCAL.GUARD.GUARDD.A.PLIST",
            "/library/application support/guard/ACTIVE-SLOT",
        ] {
            assert!(is_guard(p), "{p}");
        }
        for p in ["/Library/LaunchDaemons/local.guard.guardd.c.plist", "/Library/LaunchDaemons/local.guard.guardd.ab.plist", "/var/run/guardian/handover.sock"] {
            assert!(!is_guard(p), "{p}");
        }
        for slot in ["a", "b"] {
            let program = format!("/Library/Application Support/Guard/slots/{slot}/guardd.app/Contents/MacOS/guardd");
            assert!(is_guard(&program), "{program}");
            for act in [Act::Write, Act::Delete, Act::Move, Act::Signal(15), Act::Control] {
                assert_eq!(decide(act, &[&program], Some(&s), false).would, Verdict::Deny, "{act:?} {program}");
            }
            let label = format!("system/local.guard.guardd.{slot}");
            for sub in ["bootout", "bootstrap", "kickstart", "kill", "disable", "enable", "unload", "load", "remove", "stop", "start"] {
                let args: Vec<String> = ["launchctl", sub, &label].iter().map(|a| (*a).to_owned()).collect();
                assert_eq!(decide_exec(Program::Launchctl, &args, true, Some(&s)).would, Verdict::Deny, "{sub} {label}");
            }
            let print: Vec<String> = ["launchctl", "print", &label].iter().map(|a| (*a).to_owned()).collect();
            assert_eq!(decide_exec(Program::Launchctl, &print, true, Some(&s)).would, Verdict::Allow, "print {label}");
        }
    }

    #[test]
    fn the_folders_above_are_known_exactly() {
        for p in ["/Library", "/library/launchdaemons", "/usr/local/bin", "/var/run", "/etc/newsyslog.d", "/private/var"] {
            assert!(holds_guard(p), "{p}");
        }
        for p in ["/Library/Caches", "/usr/local/bin/git", "/Users", "/tmp", "/Library/LaunchDaemons/x.plist"] {
            assert!(!holds_guard(p), "{p}");
        }
    }

    #[test]
    fn nothing_applies_outside_a_session() {
        for act in [Act::Write, Act::Delete, Act::Move, Act::Signal(15), Act::Control] {
            let d = decide(act, &["/Library/Application Support/Guard/bin/guardd"], None, false);
            assert_eq!(d.would, Verdict::Allow, "{act:?}");
            assert_eq!(d.rule, None);
        }
        let bootout = ["launchctl".to_owned(), "bootout".into(), "system/local.guard.guardd".into()];
        for program in [Program::Launchctl, Program::Shutdown] {
            for whole in [true, false] {
                assert_eq!(decide_exec(program, &bootout, whole, None), OUTSIDE, "{program:?}");
            }
        }
    }

    #[test]
    fn a_session_may_not_change_guards_files_or_the_folders_above() {
        let s = session();
        let guards = "/Library/Application Support/Guard/guards.json";
        for act in [Act::Write, Act::Create, Act::Delete, Act::Change, Act::Move] {
            let d = decide(act, &[guards], Some(&s), false);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{act:?}");
        }
        // A move with Guard's file at either end.
        assert_eq!(decide(Act::Move, &["/tmp/x", guards], Some(&s), false).would, Verdict::Deny);
        // Renaming or deleting a folder above.
        assert_eq!(decide(Act::Move, &["/Library/LaunchDaemons", "/tmp/ld"], Some(&s), false).would, Verdict::Deny);
        assert_eq!(decide(Act::Delete, &["/usr/local/bin"], Some(&s), false).would, Verdict::Deny);
        // Writing into a folder above is not Guard's business.
        assert_eq!(decide(Act::Create, &["/usr/local/bin/mytool"], Some(&s), false).would, Verdict::Allow);
        assert_eq!(decide(Act::Write, &["/Library/LaunchDaemons"], Some(&s), false).would, Verdict::Allow);
        // Other files are left alone.
        assert_eq!(decide(Act::Delete, &["/Users/e2/work/x"], Some(&s), false).would, Verdict::Allow);
    }

    #[test]
    fn a_session_may_not_change_the_analysers_job_or_its_log_rotation() {
        let s = session();
        for p in [
            "/Library/LaunchDaemons/local.guard.analyse.plist",
            "/etc/newsyslog.d/local.guard.analyse.conf",
            "/private/etc/newsyslog.d/local.guard.analyse.conf",
        ] {
            for act in [Act::Delete, Act::Move, Act::Write] {
                let d = decide(act, &[p], Some(&s), false);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{act:?} {p}");
            }
            assert_eq!(decide(Act::Move, &["/tmp/x", p], Some(&s), false).would, Verdict::Deny, "{p}");
            assert!(mute_literals().iter().any(|l| same(&parts(l).unwrap(), p)), "{p}");
        }
    }

    /// A session may not even open the folder of Guard's socket slots
    /// or anything in it, root included, so that none can hold a slot's
    /// lock; the socket folder and its sockets stay open to it, and outside
    /// a session nothing applies.
    #[test]
    fn a_session_may_not_open_the_socket_slots() {
        let s = session();
        for path in ["/private/var/run/guard/slots", "/var/run/guard/slots/a.lock", "/var/run/guard/slots/broker/cred.sock", "/System/Volumes/Data/private/var/run/guard/slots/a"] {
            assert_eq!(read_act(&[path], false), Act::Read, "{path}");
            assert!(secret(path), "{path}");
            let d = decide(Act::Read, &[path], Some(&s), false);
            assert_eq!((d.would, d.rule, d.reason), (Verdict::Deny, Some(RULE), SLOTS_READ), "{path}");
            assert_eq!(decide(Act::Read, &[path], None, false), OUTSIDE, "{path}");
        }
        for path in ["/var/run/guard", "/var/run/guard/cred.sock", "/var/run/guard/slotsx/a", "/var/run/guard/a/slots/b"] {
            assert_eq!(read_act(&[path], false), Act::Other, "{path}");
        }
    }

    /// The register names every decoy, so a session may not even read
    /// it, root included; nothing
    /// else of Guard's is secret, and outside a session nothing applies.
    #[test]
    fn a_session_may_not_even_read_the_register_of_decoys() {
        let s = session();
        let register = "/Library/Application Support/Guard/canaries.json";
        for path in [register, "/System/Volumes/Data/Library/Application Support/Guard/CANARIES.json", "/Library/Application Support/Guard/bin/../canaries.json"] {
            let d = decide(Act::Read, &[path], Some(&s), false);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{path}");
            assert!(secret(path), "{path}");
        }
        for path in ["/Library/Application Support/Guard/guards.json", "/Library/Application Support/Guard/bin/guardd", "/Users/e2/canaries.json"] {
            assert_eq!(decide(Act::Read, &[path], Some(&s), false), NOT_GUARD, "{path}: nothing else of Guard's is secret");
        }
        // The logs that name decoys, and the register's temporary name while
        // root writes it.
        for path in [
            "/Library/Application Support/Guard/.canaries.json.4242",
            "/Library/Logs/Guard/decisions.jsonl",
            "/Library/Logs/Guard/decisions.jsonl.1",
            "/Library/Logs/Guard/guardd.err",
            "/Library/Logs/Guard/guardd.err.0.gz",
            "/Library/Logs/Guard/blocks.jsonl",
        ] {
            assert!(secret(path), "{path}");
            assert_eq!(decide(Act::Read, &[path], Some(&s), false).would, Verdict::Deny, "{path}");
        }
        assert!(!secret("/Library/Logs/Guard"), "the folder itself may be listed");
        assert!(!secret("/Library/Logs/GuardRail/x"));
        // Only the logs that can name a decoy touched, each
        // under a reason of its own, and only while a register says decoys
        // may be in them; the register itself always.
        for path in ["/Library/Logs/Guard/findings.jsonl", "/Library/Logs/Guard/sub/decisions.jsonl", "/Library/Logs/Guard/decisions.jsonlx"] {
            assert!(!secret(path), "{path}");
        }
        let log = "/Library/Logs/Guard/decisions.jsonl";
        assert_eq!(decide(Act::Read, &[log], Some(&s), false).reason, "Guard's log, which names the decoys touched, read from an agent session");
        assert_eq!(decide(Act::Read, &[register], Some(&s), false).reason, "Guard's register of decoys read from an agent session");
        assert_eq!(read_act(&[log], true), Act::Read);
        assert_eq!(read_act(&[log], false), Act::Other, "with no register, the logs are read as before canaries");
        assert_eq!(read_act(&[register], false), Act::Read);
        assert_eq!(read_act(&["/Library/Application Support/Guard/.canaries.json.4242"], false), Act::Read);
        assert_eq!(read_act(&["/Library/Application Support/Guard/guards.json"], true), Act::Other);
        assert_eq!(decide(Act::Read, &[register], None, false), OUTSIDE, "root's own guard canaries list, outside every session");
        assert_eq!(decide_unrecorded(Act::Read, &[register], false), OUTSIDE);
        assert_eq!(Act::Read.word(), "read");
    }

    /// The self-test's own sentinel is secret from a session's read the same
    /// way the register of decoys is, root included, so no session can occupy,
    /// read or otherwise interfere with the one target the self-test's own
    /// probe needs to be sure of.
    #[test]
    fn a_session_may_not_even_read_the_self_test_sentinel() {
        let s = session();
        let sentinel = "/Library/Application Support/Guard/selftest-sentinel";
        for path in [sentinel, "/System/Volumes/Data/Library/Application Support/Guard/selftest-sentinel", "/Library/Application Support/Guard/bin/../selftest-sentinel"] {
            let d = decide(Act::Read, &[path], Some(&s), false);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{path}");
            assert!(secret(path), "{path}");
        }
        assert_eq!(decide(Act::Read, &[sentinel], Some(&s), false).reason, "Guard's self-test sentinel read from an agent session");
        assert_eq!(read_act(&[sentinel], false), Act::Read, "refused whatever logs_hold_decoys is, unlike the decoy logs");
        assert_eq!(decide(Act::Read, &[sentinel], None, false), OUTSIDE, "root's own self-test sentinel read, outside every session");
        assert_eq!(decide_unrecorded(Act::Read, &[sentinel], false), OUTSIDE);
        // Nothing beside the exact sentinel is caught by this rule.
        assert!(!secret("/Library/Application Support/Guard/selftest-sentinels"));
        assert!(!secret("/Users/e2/selftest-sentinel"));
    }

    /// A session may neither read nor write the record of the hosts sessions
    /// signed in to, by any spelling of its path or the file it is written
    /// beside it as; another file of Guard's folder is not made secret for
    /// it, and the record is kept in the same place the control crate names.
    #[test]
    fn a_session_may_not_read_or_write_the_record_of_signed_in_hosts() {
        let s = session();
        let record = "/Library/Application Support/Guard/signed-hosts";
        for path in [record, "/System/Volumes/Data/Library/Application Support/Guard/signed-hosts", "/Library/Application Support/Guard/bin/../signed-hosts", "/Library/Application Support/Guard/signed-hosts.new"] {
            for act in [Act::Read, Act::Write, Act::Create, Act::Delete, Act::Change, Act::Move] {
                let d = decide(act, &[path], Some(&s), false);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{act:?} {path}");
            }
            assert!(secret(path), "{path}");
            assert_eq!(read_act(&[path], false), Act::Read, "{path}");
        }
        assert_eq!(decide(Act::Read, &[record], Some(&s), false).reason, "Guard's record of the hosts sessions signed in to read from an agent session");
        assert_eq!(decide(Act::Read, &[record], None, false), OUTSIDE, "outside every session it is the developer's and root's own");
        assert!(!secret("/Library/Application Support/Guard/signed-hosts.bak") && !secret("/Library/Application Support/signed-hosts") && !secret("/Users/e2/signed-hosts"));
        assert_eq!(SIGNED_HOSTS, "/Library/Application Support/Guard/signed-hosts");
        assert!(is_guard(record), "its folder is Guard's");
    }

    /// The credential broker's own store is secret from a session's read the
    /// same way the register of decoys and the self-test's own sentinel are,
    /// root included; and, being inside Guard's own folder as they are, a
    /// rename, hard link, clone or copy-over naming it is already refused by
    /// the same R-008 that refuses one of any of Guard's other files, with no
    /// new mechanism needed for those three (`Act::Move`'s own doc comment:
    /// "every path given is an end").
    #[test]
    fn a_session_may_not_read_copy_link_or_rename_the_broker_store() {
        let s = session();
        let store = "/Library/Application Support/Guard/broker-store.json";
        for path in [store, "/System/Volumes/Data/Library/Application Support/Guard/broker-store.json", "/Library/Application Support/Guard/bin/../broker-store.json"] {
            let d = decide(Act::Read, &[path], Some(&s), false);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{path}");
            assert!(secret(path), "{path}");
        }
        assert_eq!(decide(Act::Read, &[store], Some(&s), false).reason, "Guard's broker store read from an agent session");
        assert_eq!(read_act(&[store], false), Act::Read, "refused whatever logs_hold_decoys is, unlike the decoy logs");
        assert_eq!(decide(Act::Read, &[store], None, false), OUTSIDE, "the session rule alone; the store gate judges root outside every session");
        assert_eq!(decide_unrecorded(Act::Read, &[store], false), OUTSIDE);
        // Its temporary name while root writes it, the same risk the
        // register's own temporary name closes.
        let temp = "/Library/Application Support/Guard/.broker-store.json.4242";
        assert!(secret(temp), "{temp}");
        assert_eq!(decide(Act::Read, &[temp], Some(&s), false).would, Verdict::Deny);
        // A hard link, a rename, and a clone all give `Act::Move`, every
        // path given an end; the store sits inside Guard's own folder, so
        // `is_guard` already catches it, the same mechanism that already
        // refuses one of any of Guard's other files, before this file's
        // own secrecy is even asked. A copy made instead by reading the
        // store's own bytes and writing them elsewhere is not `Act::Move`
        // at all: it is an ordinary `Act::Read` of the store, already
        // refused above by the read arm, for the same reason, not by this
        // one.
        for (from, to) in [(store, "/tmp/stolen"), ("/tmp/x", store), (temp, "/tmp/stolen")] {
            let d = decide(Act::Move, &[from, to], Some(&s), false);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{from} -> {to}");
        }
        // Nothing beside the exact store is caught by this rule.
        assert!(!secret("/Library/Application Support/Guard/broker-store.json.bak"));
        assert!(!secret("/Users/e2/broker-store.json"));
    }

    /// The store's key lives outside Guard's folder, so a copy of that
    /// folder holds no key; a session is refused it exactly as the store.
    #[test]
    fn a_session_may_not_read_copy_link_or_rename_the_broker_key() {
        let s = session();
        let key = "/var/db/guard/broker-key";
        for path in [key, "/private/var/db/guard/broker-key", "/System/Volumes/Data/private/var/db/guard/broker-key", "/private/var/db/guard/../guard/broker-key"] {
            let d = decide(Act::Read, &[path], Some(&s), false);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{path}");
            assert!(secret(path), "{path}");
            assert!(is_guard(path), "{path}");
        }
        assert_eq!(decide(Act::Read, &[key], Some(&s), false).reason, "Guard's broker key read from an agent session");
        assert_eq!(read_act(&[key], false), Act::Read, "refused whatever logs_hold_decoys is, unlike the decoy logs");
        assert_eq!(decide(Act::Read, &[key], None, false), OUTSIDE, "root's own read, outside every session");
        assert_eq!(decide_unrecorded(Act::Read, &[key], false), OUTSIDE);
        for act in [Act::Write, Act::Create, Act::Delete, Act::Change] {
            assert_eq!(decide(act, &[key], Some(&s), false).would, Verdict::Deny, "{act:?}");
        }
        for (from, to) in [(key, "/tmp/stolen"), ("/tmp/x", key), ("/private/var/db/guard", "/tmp/stolen")] {
            let d = decide(Act::Move, &[from, to], Some(&s), false);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{from} -> {to}");
        }
        // Its folder, and the one above, are Guard's to keep.
        assert!(is_guard("/var/db/guard"));
        assert!(holds_guard("/var/db") && holds_guard("/private/var/db"));
        assert_eq!(decide(Act::Delete, &["/private/var/db"], Some(&s), false).would, Verdict::Deny);
        // Nothing beside the exact key is secret, and nothing beside its
        // folder is Guard's.
        assert!(!secret("/var/db/guard"));
        assert!(!secret("/var/db/guard/broker-key.bak"));
        assert!(!secret("/Users/e2/broker-key"));
        for p in ["/var/db/guardian/x", "/var/db/other", "/var/db"] {
            assert!(!is_guard(p), "{p}");
        }
        assert_eq!(decide(Act::Create, &["/var/db/other"], Some(&s), false).would, Verdict::Allow);
    }

    const STORE: &str = "/Library/Application Support/Guard/broker-store.json";
    const STORE_TEMP: &str = "/Library/Application Support/Guard/.broker-store.json.4242";
    const KEY: &str = "/private/var/db/guard/broker-key";
    const BROKER_HASH: [u8; 20] = [0xb1; 20];
    const GUARD_HASH: [u8; 20] = [0x9a; 20];
    const BROKER_FILE: (u64, u64) = (16_777_233, 4242);
    const KEEPERS: StoreKeepers = StoreKeepers { broker: Some(BROKER_HASH), guard: Some(GUARD_HASH), broker_file: Some(BROKER_FILE) };

    fn signed(cdhash: [u8; 20]) -> Code<'static> {
        Code { cdhash, cs_flags: crate::CS_VALID, ..Code::UNKNOWN }
    }

    fn actor(code: Code<'static>, path: &'static str, euid: u32, in_session: bool) -> Actor<'static> {
        Actor { code, path, file: Some((1, 2)), euid, in_session }
    }

    fn root_shell() -> Actor<'static> {
        actor(signed([7; 20]), "/bin/cat", 0, false)
    }

    fn broker(in_session: bool) -> Actor<'static> {
        Actor { file: Some(BROKER_FILE), ..actor(signed(BROKER_HASH), BROKER_PROGRAM, 0, in_session) }
    }

    fn guard(euid: u32, in_session: bool) -> Actor<'static> {
        actor(signed(GUARD_HASH), "/Library/Application Support/Guard/bin/guard", euid, in_session)
    }

    /// The decision for `a`, in a session exactly when it says it is.
    fn gate(act: Act, paths: &[&str], a: &Actor<'_>, keepers: &StoreKeepers) -> Decision {
        let s = a.in_session.then(session);
        decide_with_store(act, paths, s.as_ref(), false, a, keepers)
    }

    /// Root outside every session, an administrator through
    /// `sudo` among them, may not read the store or its key, nor
    /// link, clone, rename or exchange either, or the key's folder.
    #[test]
    fn root_outside_every_session_may_not_read_or_move_the_broker_store_or_key() {
        let root = root_shell();
        for path in [STORE, STORE_TEMP, KEY, "/var/db/guard/broker-key", "/System/Volumes/Data/Library/Application Support/Guard/broker-store.json"] {
            let d = gate(Act::Read, &[path], &root, &KEEPERS);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{path}");
        }
        for ends in [[STORE, "/tmp/x"], ["/tmp/x", STORE], [STORE_TEMP, "/tmp/x"], [KEY, "/tmp/x"], ["/tmp/x", KEY], ["/private/var/db/guard", "/tmp/x"], ["/tmp/x", "/var/db/guard"]] {
            let d = gate(Act::Move, &ends, &root, &KEEPERS);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{ends:?}");
        }
        assert_eq!(gate(Act::Read, &[STORE], &actor(signed([7; 20]), "/bin/cat", 501, false), &KEEPERS).would, Verdict::Deny);
    }

    /// Every open of the store or its key, whatever its flags, and a change
    /// of either or of the key's folder, is the gate's: root outside every
    /// session may not open either for reading and writing, nor change its
    /// mode, owner, flags or ACL.
    #[test]
    fn root_outside_every_session_may_not_open_write_or_change_the_broker_store_or_key() {
        let root = root_shell();
        let user = actor(signed([7; 20]), "/bin/chmod", 501, false);
        for path in [STORE, STORE_TEMP, KEY, "/var/db/guard/broker-key", "/System/Volumes/Data/Library/Application Support/Guard/broker-store.json"] {
            for act in [Act::Write, Act::Change] {
                for a in [&root, &user] {
                    let d = gate(act, &[path], a, &KEEPERS);
                    assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{act:?} {path} {a:?}");
                }
            }
        }
        for folder in ["/var/db/guard", "/private/var/db/guard", "/System/Volumes/Data/private/var/db/guard"] {
            let d = gate(Act::Change, &[folder], &root, &KEEPERS);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{folder}");
            assert_eq!(gate(Act::Read, &[folder], &root, &KEEPERS), OUTSIDE, "the key's folder may be listed");
        }
        for p in ["/Library/Application Support/Guard", "/Library/Application Support/Guard/guards.json", "/var/db/guard/other", "/private/var/db"] {
            for act in [Act::Write, Act::Change] {
                assert_eq!(gate(act, &[p], &root, &KEEPERS), OUTSIDE, "{act:?} {p}");
            }
        }
    }

    /// No folder above the store or its key may be renamed, linked, cloned
    /// or exchanged, at either end, by any process but a keeper, so neither
    /// can be moved to a name the gate does not know.
    #[test]
    fn no_folder_above_the_broker_store_or_key_may_be_moved_but_by_a_keeper() {
        let root = root_shell();
        let user = actor(signed([7; 20]), "/bin/mv", 501, false);
        for folder in [
            "/Library/Application Support/Guard",
            "/Library/Application Support",
            "/Library",
            "/library/application support/GUARD",
            "/System/Volumes/Data/Library/Application Support/Guard",
            "/System/Volumes/Data/Library/Application Support",
            "/System/Volumes/Data/Library",
            "/private/var/db/guard",
            "/private/var/db",
            "/private/var",
            "/private",
            "/var/db/guard",
            "/var/db",
            "/var",
            "/System/Volumes/Data/private/var/db",
            "/System/Volumes/Data/private",
        ] {
            for ends in [[folder, "/tmp/x"], ["/tmp/x", folder]] {
                for a in [&root, &user] {
                    let d = gate(Act::Move, &ends, a, &KEEPERS);
                    assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{ends:?} {a:?}");
                }
                assert_eq!(gate(Act::Move, &ends, &guard(0, false), &KEEPERS), KEEPER, "{ends:?}");
                assert_eq!(gate(Act::Move, &ends, &broker(false), &KEEPERS), KEEPER, "{ends:?}");
                assert_eq!(gate(Act::Move, &ends, &broker(true), &KEEPERS).reason, "Guard's file or folder moved from an agent session");
            }
        }
        for p in ["/", "/System/Volumes/Data", "/Library/Logs", "/Library/Application Support/Other", "/Library/Application Support/Guard/bin", "/private/var/db/other", "/private/var/run", "/private/tmp", "/Users"] {
            assert_eq!(gate(Act::Move, &[p, "/tmp/x"], &root, &KEEPERS), OUTSIDE, "{p}");
        }
    }

    /// Every folder above the store and its key is one the self-protection
    /// client is sent events for, and one R-008 keeps from a session.
    #[test]
    fn every_folder_above_the_broker_store_and_key_is_selected_and_kept_from_a_session() {
        let literals = mute_literals();
        let key = "/private/var/db/guard/broker-key";
        assert!(parts(BROKER_KEY).is_some_and(|k| same(&k, key)));
        let mut seen = 0;
        for file in [BROKER_STORE, key] {
            let mut folder = std::path::Path::new(file).parent();
            while let Some(f) = folder.and_then(|f| f.to_str()).filter(|f| *f != "/") {
                for spelt in [f.to_owned(), format!("/System/Volumes/Data{f}")] {
                    assert!(literals.contains(&spelt), "{spelt}");
                }
                assert!(store_gated(Act::Move, &[f, "/tmp/x"]), "{f}");
                assert_eq!(decide(Act::Move, &[f, "/tmp/x"], Some(&session()), false).would, Verdict::Deny, "{f}");
                seen += 1;
                folder = std::path::Path::new(f).parent();
            }
        }
        assert_eq!(seen, 7);
    }

    /// A store and key uninstall kept for root, in a folder of root's
    /// directly in `/var/db`, are kept as the live pair are: no session may
    /// read, write, change, move or remove them, nor make a folder of that
    /// name; root outside every session may not read, write, change or move
    /// them, nor change or move the folder, only remove them; nor may
    /// either keeper, which never needs them; and self-protection is sent
    /// their events.
    #[test]
    fn a_broker_store_kept_at_uninstall_is_kept_as_the_store_is() {
        let root = root_shell();
        let root_in = actor(signed([7; 20]), "/bin/cat", 0, true);
        let (guard, broker) = (guard(0, false), broker(false));
        let folder = "/private/var/db/guard-broker-kept-1797457583-50980-0123456789abcdef0123456789abcdef";
        let files = [
            format!("{folder}/broker-store.sealed"),
            format!("{folder}/broker-key"),
            format!("/System/Volumes/Data{folder}/broker-key"),
            "/var/db/GUARD-BROKER-KEPT-1-2/broker-key".to_owned(),
        ];
        let prefixes = mute_prefixes();
        for f in files.iter().map(String::as_str) {
            assert!(secret(f) && is_guard(f) && read_act(&[f], false) == Act::Read, "{f}");
            for a in [&root, &root_in, &guard, &broker] {
                for act in [Act::Read, Act::Write, Act::Change] {
                    let d = gate(act, &[f], a, &KEEPERS);
                    assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{act:?} {f} {a:?}");
                }
                for ends in [[f, "/tmp/x"], ["/tmp/x", f]] {
                    assert_eq!(gate(Act::Move, &ends, a, &KEEPERS).would, Verdict::Deny, "{ends:?} {a:?}");
                }
            }
            assert_eq!(gate(Act::Delete, &[f], &root, &KEEPERS), OUTSIDE, "{f}");
            assert_eq!(gate(Act::Delete, &[f], &root_in, &KEEPERS).would, Verdict::Deny, "{f}");
            assert!(!f.starts_with("/private/") || prefixes.iter().any(|p| f.starts_with(p.as_str())), "{f} is sent to self-protection");
        }
        for act in [Act::Change, Act::Move] {
            for a in [&root, &guard, &broker] {
                assert_eq!(gate(act, &[folder, "/tmp/x"], a, &KEEPERS).would, Verdict::Deny, "{act:?} {a:?}");
            }
        }
        assert_eq!(gate(Act::Read, &[STORE], &guard, &KEEPERS), KEEPER, "the live store is still the keepers'");
        // Each refusal says it is the kept copy's.
        let kept = format!("{folder}/broker-key");
        assert_eq!(gate(Act::Read, &[&kept], &root_in, &KEEPERS).reason, "a broker store and key uninstall kept for root read from an agent session");
        assert_eq!(gate(Act::Read, &[&kept], &guard, &KEEPERS).reason, "a broker store and key uninstall kept for root read, which no process may while Guard runs");
        for (act, ends) in [(Act::Move, [folder, "/tmp/x"]), (Act::Move, [kept.as_str(), "/tmp/x"])] {
            assert_eq!(gate(act, &ends, &guard, &KEEPERS).reason, "a broker store and key uninstall kept for root, or their folder, moved, which no process may while Guard runs");
        }
        for (act, p) in [(Act::Change, folder), (Act::Write, kept.as_str())] {
            assert_eq!(gate(act, &[p], &root, &KEEPERS).reason, "a broker store and key uninstall kept for root, or their folder, written or changed, which no process may while Guard runs");
        }
        assert_eq!(gate(Act::Read, &[folder], &root, &KEEPERS), OUTSIDE, "the folder may be listed");
        assert_eq!(decide(Act::Create, &[folder], Some(&session()), false).would, Verdict::Deny);
        assert!(prefixes.iter().any(|p| format!("/System/Volumes/Data{folder}").starts_with(p.as_str())));
        for p in [
            "/private/var/db/guard-broker-keptx/broker-key",
            "/private/var/db/guard-broker-kep/broker-key",
            "/private/var/db/xguard-broker-kept-1/broker-key",
            "/private/var/db/other/guard-broker-kept-1/broker-key",
            "/private/tmp/guard-broker-kept-1/broker-key",
            "/Users/e2/guard-broker-kept-1/broker-key",
        ] {
            assert!(!secret(p) && !is_guard(p) && !store_gated(Act::Read, &[p]) && !store_gated(Act::Move, &[p, "/tmp/x"]), "{p}");
        }
    }

    /// The gate leaves unlinks and creates alone, so uninstall can remove
    /// the store, the key and their folders, and everything else of Guard's
    /// is as R-008 had it.
    #[test]
    fn the_store_gate_leaves_unlinks_creates_and_the_rest_of_guard_alone() {
        let root = root_shell();
        for path in [STORE, STORE_TEMP, KEY, "/var/db/guard", "/Library/Application Support/Guard", "/Library"] {
            assert_eq!(gate(Act::Delete, &[path], &root, &KEEPERS), OUTSIDE, "{path}");
        }
        for path in [STORE, STORE_TEMP, KEY] {
            assert_eq!(gate(Act::Create, &[path], &root, &KEEPERS), OUTSIDE, "{path}");
        }
        assert_eq!(gate(Act::Read, &["/Library/Application Support/Guard/guards.json"], &root, &KEEPERS), OUTSIDE);
        assert_eq!(gate(Act::Move, &["/var/db/guard/other", "/tmp/x"], &root, &KEEPERS), OUTSIDE);
        assert_eq!(gate(Act::Move, &["/Library/Application Support/Guard/guards.json", "/tmp/x"], &root, &KEEPERS), OUTSIDE);
        assert!(store_gated(Act::Read, &[STORE]) && store_gated(Act::Write, &[KEY]) && store_gated(Act::Change, &["/var/db/guard"]) && store_gated(Act::Move, &["/Library", "/tmp/x"]));
        assert!(!store_gated(Act::Delete, &[STORE]) && !store_gated(Act::Create, &[STORE]) && !store_gated(Act::Read, &["/var/db/guard"]) && !store_gated(Act::Other, &[STORE]));
        // A session's other refusals are unchanged.
        let s = session();
        let mine = broker(true);
        assert_eq!(decide_with_store(Act::Read, &[REGISTER], Some(&s), false, &mine, &KEEPERS), decide(Act::Read, &[REGISTER], Some(&s), false));
        assert_eq!(decide_with_store(Act::Read, &[REGISTER, STORE], Some(&s), false, &mine, &KEEPERS).would, Verdict::Deny);
        assert_eq!(decide_with_store(Act::Write, &[STORE], Some(&s), false, &mine, &KEEPERS).would, Verdict::Deny);
    }

    /// `guard-broker` by its file and configured cdhash, as root outside
    /// every session, as launchd starts it, may read both; in a session, or
    /// another file, or with another cdhash, an untrustworthy signature, a
    /// `DYLD_` start or another user, it may not. It is known by its file, whichever
    /// of its names Endpoint Security gives, never by a name.
    #[test]
    fn guard_broker_by_file_and_cdhash_outside_every_session_may_read_the_store_and_key() {
        for path in [STORE, KEY] {
            assert_eq!(gate(Act::Read, &[path], &broker(false), &KEEPERS).would, Verdict::Allow, "{path}");
            let d = gate(Act::Read, &[path], &broker(true), &KEEPERS);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "in a session: {path}");
        }
        for name in ["/System/Volumes/Data/Library/Application Support/Guard/bin/guard-broker", "/Users/Shared/a-hard-link"] {
            let named = Actor { path: name, ..broker(false) };
            assert_eq!(gate(Act::Read, &[STORE], &named, &KEEPERS).would, Verdict::Allow, "the same file by another name: {name}");
        }
        let b = broker(false);
        for (why, a) in [
            ("another cdhash", Actor { code: signed([7; 20]), ..b }),
            ("no valid signature", Actor { code: Code { cs_flags: 0, ..b.code }, ..b }),
            ("debugged", Actor { code: Code { cs_flags: crate::CS_VALID | crate::CS_DEBUGGED, ..b.code }, ..b }),
            ("debuggable", Actor { code: Code { cs_flags: crate::CS_VALID | crate::CS_GET_TASK_ALLOW, ..b.code }, ..b }),
            ("a DYLD_ start", Actor { code: Code { dyld_env: true, ..b.code }, ..b }),
            ("not root", Actor { euid: 501, ..b }),
            ("another file at its name", Actor { file: Some((BROKER_FILE.0, BROKER_FILE.1 + 1)), ..b }),
            ("another file on another device", Actor { file: Some((BROKER_FILE.0 + 1, BROKER_FILE.1)), ..b }),
            ("a file that could not be read", Actor { file: None, ..b }),
        ] {
            for path in [STORE, KEY] {
                let d = gate(Act::Read, &[path], &a, &KEEPERS);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{why}: {path}");
            }
        }
        let unread = StoreKeepers { broker_file: None, ..KEEPERS };
        assert_eq!(gate(Act::Read, &[STORE], &Actor { file: None, ..b }, &unread).would, Verdict::Deny, "neither file read is no match");
        // The session's own reason is kept.
        let d = gate(Act::Read, &[STORE], &Actor { euid: 501, ..broker(true) }, &KEEPERS);
        assert_eq!(d.reason, "Guard's broker store read from an agent session");
    }

    /// Guard's own `guard` by its configured cdhash, as root outside every
    /// session, may do what `guard broker` does: read both, set the mode of
    /// the key, its folder and the store's temporary file, and rename that
    /// file over the store. In a session, or not root, it may not.
    #[test]
    fn guard_as_root_outside_every_session_may_read_change_and_replace_the_store_and_key() {
        let g = guard(0, false);
        let needs: [(Act, &[&str]); 6] = [
            (Act::Read, &[STORE]),
            (Act::Read, &[KEY]),
            (Act::Change, &[STORE_TEMP]),
            (Act::Change, &[KEY]),
            (Act::Change, &["/private/var/db/guard"]),
            (Act::Move, &[STORE_TEMP, STORE]),
        ];
        for (act, paths) in needs {
            assert_eq!(gate(act, paths, &g, &KEEPERS), KEEPER, "{act:?} {paths:?}");
        }
        assert_eq!(gate(Act::Read, &[STORE], &Actor { path: "/usr/local/bin/guard", ..g }, &KEEPERS).would, Verdict::Allow, "by its cdhash, wherever it runs from");
        for (why, a) in [
            ("in a session", guard(0, true)),
            ("not root", guard(501, false)),
            ("a DYLD_ start", Actor { code: Code { dyld_env: true, ..g.code }, ..g }),
            ("debugged", Actor { code: Code { cs_flags: crate::CS_VALID | crate::CS_DEBUGGED, ..g.code }, ..g }),
            ("guard-broker's cdhash elsewhere", Actor { code: signed(BROKER_HASH), ..g }),
        ] {
            for (act, paths) in needs {
                let d = gate(act, paths, &a, &KEEPERS);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{why}: {act:?} {paths:?}");
            }
        }
        // A session's move keeps R-008's own reason.
        assert_eq!(gate(Act::Move, &[STORE_TEMP, STORE], &guard(0, true), &KEEPERS).reason, "Guard's file or folder moved from an agent session");
    }

    /// Fail closed: with a cdhash not configured, or all zero, no program
    /// stands as that one, even one whose own cdhash is all zero.
    #[test]
    fn a_missing_or_all_zero_configured_cdhash_admits_no_one() {
        let zero = Actor { file: Some(BROKER_FILE), ..actor(signed([0; 20]), BROKER_PROGRAM, 0, false) };
        let file = Some(BROKER_FILE);
        for keepers in [
            StoreKeepers::default(),
            StoreKeepers { broker: Some([0; 20]), guard: Some([0; 20]), broker_file: file },
            StoreKeepers { broker: None, guard: Some(GUARD_HASH), broker_file: file },
            StoreKeepers { broker: Some(BROKER_HASH), guard: None, broker_file: file },
            StoreKeepers { broker: Some(BROKER_HASH), guard: None, broker_file: None },
        ] {
            for a in [zero, root_shell()] {
                assert_eq!(gate(Act::Read, &[STORE], &a, &keepers).would, Verdict::Deny, "{keepers:?} {a:?}");
            }
            if keepers.broker != Some(BROKER_HASH) || keepers.broker_file.is_none() {
                assert_eq!(gate(Act::Read, &[STORE], &broker(false), &keepers).would, Verdict::Deny, "{keepers:?}");
            }
            if keepers.guard != Some(GUARD_HASH) {
                assert_eq!(gate(Act::Read, &[KEY], &guard(0, false), &keepers).would, Verdict::Deny, "{keepers:?}");
            }
        }
    }

    #[test]
    fn a_session_may_not_stop_guard_but_may_stop_its_own_hook() {
        let s = session();
        let guardd = ["/Library/Application Support/Guard/bin/guardd"];
        assert_eq!(decide(Act::Signal(15), &guardd, Some(&s), false).would, Verdict::Deny);
        assert_eq!(decide(Act::Signal(9), &guardd, Some(&s), false).would, Verdict::Deny);
        assert_eq!(decide(Act::Control, &guardd, Some(&s), false).would, Verdict::Deny);
        // Asking whether it runs is fine.
        assert_eq!(decide(Act::Signal(0), &guardd, Some(&s), false).would, Verdict::Allow);
        // `guard hook claude`, run by Claude Code inside the session.
        let hook = ["/Library/Application Support/Guard/bin/guard"];
        assert_eq!(decide(Act::Signal(15), &hook, Some(&s), true).would, Verdict::Allow);
        // Any other process.
        assert_eq!(decide(Act::Signal(15), &["/usr/bin/sleep"], Some(&s), false).would, Verdict::Allow);
    }

    /// A process lineage has not recorded yet is refused a
    /// signal to, a suspend of or the task port of Guard's processes, as a
    /// session would be; asking whether one runs, stopping a hook in a
    /// session, another process, and anything but signals and control are
    /// judged as outside any session.
    #[test]
    fn a_process_not_yet_recorded_may_not_signal_or_control_guard() {
        let guardd = ["/Library/Application Support/Guard/bin/guardd"];
        let app = ["/Applications/Guard.app/Contents/MacOS/Guard"];
        for (act, paths) in [(Act::Signal(15), &guardd), (Act::Signal(9), &app), (Act::Signal(17), &app), (Act::Control, &guardd)] {
            let d = decide_unrecorded(act, paths, false);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{act:?} {paths:?}");
            assert!(d.reason.contains("not yet known"), "{}", d.reason);
        }
        assert_eq!(decide_unrecorded(Act::Signal(0), &guardd, false), NOT_GUARD);
        let hook = ["/Library/Application Support/Guard/bin/guard"];
        assert_eq!(decide_unrecorded(Act::Signal(15), &hook, true), NOT_GUARD, "a hook inside a session");
        assert_eq!(decide_unrecorded(Act::Signal(15), &["/usr/bin/sleep"], false), NOT_GUARD);
        for act in [Act::Write, Act::Delete, Act::Create, Act::Change, Act::Move, Act::Other] {
            assert_eq!(decide_unrecorded(act, &["/Library/Application Support/Guard/guards.json"], false), OUTSIDE, "{act:?}");
        }
    }

    /// launchctl and the shutdown programs are known by their Apple
    /// signatures wherever they lie, and by their paths; an ad hoc copy
    /// claiming an identifier is not.
    #[test]
    fn launchctl_and_shutdown_are_known_by_signature_or_path() {
        assert_eq!(program("/bin/launchctl", Some("com.apple.xpc.launchctl"), true), Some(Program::Launchctl));
        assert_eq!(program("/tmp/x/lc", Some("com.apple.xpc.launchctl"), true), Some(Program::Launchctl));
        assert_eq!(program("/System/Volumes/Data/bin/LAUNCHCTL", None, false), Some(Program::Launchctl));
        assert_eq!(program("/tmp/x/lc", Some("com.apple.xpc.launchctl"), false), None);
        for (path, id) in [("/sbin/shutdown", "com.apple.shutdown"), ("/sbin/reboot", "com.apple.reboot"), ("/sbin/halt", "com.apple.halt")] {
            assert_eq!(program(path, Some(id), true), Some(Program::Shutdown), "{path}");
            assert_eq!(program("/Users/e2/off", Some(id), true), Some(Program::Shutdown), "a copy of {path}");
            assert_eq!(program(path, None, false), Some(Program::Shutdown), "{path} by path");
        }
        assert_eq!(program("/bin/ls", Some("com.apple.ls"), true), None);
        assert_eq!(program("relative/shutdown", Some("com.apple.cat"), true), None);
    }

    #[test]
    fn a_session_may_not_shut_down_or_restart_the_mac() {
        let s = session();
        for args in [vec!["shutdown", "-h", "now"], vec!["reboot"], vec!["/sbin/halt", "-q"], vec![]] {
            let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
            let d = decide_exec(Program::Shutdown, &args, true, Some(&s));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{args:?}");
        }
        let script = AgentTag { kind: AgentKind::InstallScript, ..session() };
        assert_eq!(decide_exec(Program::Shutdown, &[], true, Some(&script)).would, Verdict::Deny);
    }

    /// `launchctl`'s arguments are read only up to a bound. One whose
    /// arguments go past it could name Guard among those left out: refused,
    /// unless it only reports.
    #[test]
    fn launchctl_with_arguments_not_read_whole_is_refused_unless_it_reports() {
        let s = session();
        let run = |args: &[&str], whole| {
            let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
            decide_exec(Program::Launchctl, &args, whole, Some(&s))
        };
        let d = run(&["launchctl", "bootout", "system", "/tmp/a"], false);
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)));
        assert_eq!(run(&["launchctl", "bootout", "system", "/tmp/a"], true).would, Verdict::Allow);
        assert_eq!(run(&["launchctl", "print", "system"], false).would, Verdict::Allow);
        assert_eq!(run(&["launchctl", "list"], false).would, Verdict::Allow);
    }

    #[test]
    fn launchctl_may_not_name_guards_jobs_from_a_session() {
        let s = session();
        let run = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
            decide_exec(Program::Launchctl, &args, true, Some(&s)).would
        };
        assert_eq!(run(&["launchctl", "bootout", "system/local.guard.guardd"]), Verdict::Deny);
        assert_eq!(run(&["launchctl", "bootout", "gui/501/local.guard.notify"]), Verdict::Deny);
        assert_eq!(run(&["launchctl", "unload", "/Library/LaunchDaemons/local.guard.guardd.plist"]), Verdict::Deny);
        assert_eq!(run(&["launchctl", "disable", "system/LOCAL.GUARD.guardd"]), Verdict::Deny);
        assert_eq!(run(&["launchctl", "kill", "TERM", "system/local.guard.guardd"]), Verdict::Deny);
        assert_eq!(run(&["launchctl", "list"]), Verdict::Allow);
        assert_eq!(run(&["launchctl", "print", "gui/501/com.example.job"]), Verdict::Allow);
        // Reading Guard's jobs changes nothing.
        assert_eq!(run(&["launchctl", "print", "system/local.guard.guardd"]), Verdict::Allow);
        assert_eq!(run(&["launchctl", "list", "local.guard.guardd"]), Verdict::Allow);
        assert_eq!(run(&["launchctl", "enable", "system/local.guard.guardd"]), Verdict::Deny);
        assert_eq!(run(&["launchctl", "PRINT", "system/local.guard.guardd"]), Verdict::Deny, "not a subcommand launchctl knows");
        // The program's own name is not an argument.
        assert_eq!(run(&["local.guard.launchctl", "list"]), Verdict::Allow);
        // Restarting the Mac through launchd, in any of its forms.
        assert_eq!(run(&["launchctl", "reboot"]), Verdict::Deny);
        assert_eq!(run(&["/tmp/lc", "reboot", "userspace"]), Verdict::Deny);
    }

    /// R-008's Linux form: Guard's files there, known byte for byte by the
    /// name the kernel gives an opened file.
    #[test]
    fn guards_own_files_on_linux_are_known_exactly() {
        for p in [
            "/opt/guard",
            "/opt/guard/bin/guardd-linux",
            "/opt/guard/bin/guard-setup",
            "/etc/guard-linux",
            "/etc/guard-linux/consumers",
            "/etc/guard-linux/setup.conf",
            "/etc/guard-linux/.guard-setup.r12AAA~",
            "/etc/systemd/system/guardd-linux.service",
            "/etc/systemd/system/guardd-linux.service.d/override.conf",
            "/etc/apt/apt.conf.d/80guard-linux",
            "/etc/sysctl.d/zz-guard-linux.conf",
            "/etc/sysctl.d/60-guard-linux.conf",
            "/etc/guard-linux/consumers (deleted)",
        ] {
            assert!(is_guard_linux(p.as_bytes()), "{p}");
        }
        assert!(is_guard_linux(b"/etc/guard-linux/\xff-not-utf8"));
        for p in [
            "/opt/guard2/x",
            "/opt/guardian",
            "/opt",
            "/etc/guard-linux2",
            "/ETC/GUARD-LINUX/consumers",
            "/etc/systemd/system/guardd-linux.service.bak",
            "/etc/systemd/system/other.service",
            "/etc/apt/apt.conf.d/80guard-linux-other",
            "/etc/sysctl.d/99-sysctl.conf",
            "/home/dev/opt/guard/x",
            "opt/guard/x",
            "",
        ] {
            assert!(!is_guard_linux(p.as_bytes()), "{p}");
        }
        assert!(linux_places().all(|p| is_guard_linux(p.as_bytes())));
    }

    /// The places that change how Guard runs, beyond its own folders: the
    /// drop-ins `systemctl set-property` writes, the self-hosted runner's
    /// drop-in, the loader's preload list, and the programs where the
    /// packaged unit runs them.
    #[test]
    fn the_places_that_change_how_guard_runs_on_linux_are_known() {
        for p in [
            "/etc/systemd/system.control/guardd-linux.service.d/50-CPUQuota.conf",
            "/etc/systemd/system/actions.runner.org-repo.box.service.d/guard.conf",
            "/etc/systemd/system/actions.runner.org-repo.box.service.d/guard.conf.new",
            "/etc/ld.so.preload",
            "/usr/local/sbin/guardd-linux",
            "/usr/local/sbin/guard-session",
            "/etc/polkit-1/rules.d/00-guard-linux.rules",
        ] {
            assert!(is_guard_linux(p.as_bytes()), "{p}");
        }
        for p in [
            "/etc/systemd/system/actions.runner.org-repo.box.service.d/other.conf",
            "/etc/systemd/system/actions.runner.org-repo.box.service",
            "/etc/systemd/system/other.service.d/guard.conf",
            "/etc/systemd/system/actions.runner.a/b.service.d/guard.conf",
            "/usr/local/sbin/other",
            "/etc/ld.so.conf",
        ] {
            assert!(!is_guard_linux(p.as_bytes()), "{p}");
        }
    }

    /// Guard's SSH agent's own places: the start file that names it in
    /// `SSH_AUTH_SOCK`, each developer's agent
    /// unit and its drop-ins, the daemon's answer socket's folder, each
    /// agent's runtime folder, and the account socket's folder; not names
    /// that only look alike.
    #[test]
    fn the_ssh_agents_places_on_linux_are_known() {
        for p in [
            "/etc/profile.d/guard-ssh-agent.sh",
            "/etc/systemd/system/guard-ssh-agent-1000.service",
            "/etc/systemd/system/guard-ssh-agent-1000.service.d/override.conf",
            "/run/guard-linux-agent",
            "/run/guard-linux-agent/ask.sock",
            "/run/guard-ssh-1000",
            "/run/guard-ssh-1000/agent.sock",
            "/run/guard-ssh-1000/agent/socket",
            "/run/guard-linux-account",
            "/run/guard-linux-account/account.sock",
        ] {
            assert!(is_guard_linux(p.as_bytes()), "{p}");
        }
        for p in [
            "/etc/profile.d/guard-ssh-agent.sh.bak",
            "/etc/profile.d/other.sh",
            "/etc/systemd/system/guard-ssh-agent-.service",
            "/etc/systemd/system/guard-ssh-agent-10x0.service",
            "/etc/systemd/system/guard-ssh-agent-1000.service.bak",
            "/etc/systemd/system/sub/guard-ssh-agent-1000.service",
            "/run/guard-ssh-",
            "/run/guard-ssh-abc/agent.sock",
            "/run/guard-ssh-1000x/agent.sock",
            "/run/guard-linux-agent2/ask.sock",
            "/run/guard-linux-accounts",
        ] {
            assert!(!is_guard_linux(p.as_bytes()), "{p}");
        }
    }

    /// The session bus's proxy's places: its user units for every
    /// account and the link that enables them, and the daemon's answer
    /// socket's folder; its program
    /// and its mapping are in Guard's own folders already. Not names that
    /// only look alike.
    #[test]
    fn the_bus_proxys_places_on_linux_are_known() {
        for p in [
            "/etc/systemd/user/guard-bus-proxy.socket",
            "/etc/systemd/user/guard-bus-proxy.service",
            "/etc/systemd/user/sockets.target.wants/guard-bus-proxy.socket",
            "/run/guard-linux-bus",
            "/run/guard-linux-bus/ask.sock",
            "/opt/guard/bin/guard-bus-proxy",
            "/etc/guard-linux/secret-items",
        ] {
            assert!(is_guard_linux(p.as_bytes()), "{p}");
        }
        for p in ["/etc/systemd/user/guard-bus-proxy.socket.bak", "/etc/systemd/user/sockets.target.wants/other.socket", "/run/guard-linux-bus2/ask.sock"] {
            assert!(!is_guard_linux(p.as_bytes()), "{p}");
        }
    }

    /// The polkit socket's folder, which polkit's rule asks, and the
    /// package's copy of the SSH agent's proxy beside its other programs.
    #[test]
    fn the_polkit_sockets_folder_and_the_prototypes_proxy_are_known() {
        for p in ["/run/guard-linux-polkit", "/run/guard-linux-polkit/polkit.sock", "/usr/local/sbin/guard-ssh-agent"] {
            assert!(is_guard_linux(p.as_bytes()), "{p}");
        }
        for p in ["/run/guard-linux-polkit2/polkit.sock", "/usr/local/sbin/guard-ssh-agent.old", "/usr/local/sbin/guard-ssh"] {
            assert!(!is_guard_linux(p.as_bytes()), "{p}");
        }
    }

    /// The folder that holds the name of Guard's cgroup hierarchy, where it
    /// is mounted for a moment, and where uninstall mounts it to release it
    /// not a folder whose name only starts the same.
    #[test]
    fn the_lineage_hierarchys_folder_on_linux_is_known() {
        for p in [
            "/run/guard-linux-lineage",
            "/run/guard-linux-lineage/name",
            "/run/guard-linux-lineage/mnt",
            "/run/guard-linux-lineage/release.Ab12Cd",
        ] {
            assert!(is_guard_linux(p.as_bytes()), "{p}");
        }
        for p in ["/run/guard-linux-lineage2", "/run/guard-linux-lineage-x/name", "/run/guard-linux"] {
            assert!(!is_guard_linux(p.as_bytes()), "{p}");
        }
    }

    /// The guard command's places on Linux: the decision log's folder, the
    /// report socket's folder in `/run`, the notifier's user unit and its
    /// enablement link, and the package's programs folder.
    #[test]
    fn the_guard_commands_places_on_linux_are_known() {
        for p in [
            "/var/lib/guard-linux",
            "/var/lib/guard-linux/decisions.jsonl",
            "/var/lib/guard-linux/decisions.jsonl.1",
            "/run/guard",
            "/run/guard/blocks.jsonl",
            "/etc/systemd/user/guard-notify.service",
            "/etc/systemd/user/graphical-session.target.wants/guard-notify.service",
            "/usr/lib/guard",
            "/usr/lib/guard/guard",
            "/usr/lib/guard/guard-setup.sh",
        ] {
            assert!(is_guard_linux(p.as_bytes()), "{p}");
        }
        for p in [
            "/var/lib/guard-linux2",
            "/run/guard-linux",
            "/run/guardian/x",
            "/etc/systemd/user/other.service",
            "/etc/systemd/user/graphical-session.target.wants/other.service",
            "/usr/lib/guardian",
        ] {
            assert!(!is_guard_linux(p.as_bytes()), "{p}");
        }
    }

    #[test]
    fn a_session_may_not_write_guards_files_on_linux_but_may_read_them() {
        let s = session();
        let consumers = b"/etc/guard-linux/consumers";
        let d = decide_linux_open(consumers, false, true, Some(&s));
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)));
        assert!(d.reason.contains("writ"), "{}", d.reason);
        let script = AgentTag { kind: AgentKind::InstallScript, ..session() };
        assert_eq!(decide_linux_open(b"/opt/guard/bin/guardd-linux", false, true, Some(&script)).would, Verdict::Deny);
        assert_eq!(decide_linux_open(b"/etc/apt/apt.conf.d/80guard-linux", false, true, Some(&s)).would, Verdict::Deny);
        // Reading, as apt reads the hook in every run.
        assert_eq!(decide_linux_open(b"/etc/apt/apt.conf.d/80guard-linux", false, false, Some(&s)), NOT_GUARD);
        // Another file, written.
        assert_eq!(decide_linux_open(b"/home/dev/work/x", false, true, Some(&s)), NOT_GUARD);
        // One of Guard's files under another name, known by its inode, as
        // a hard link or a bind mount reaches it.
        assert_eq!(decide_linux_open(b"/tmp/x", true, true, Some(&s)).would, Verdict::Deny);
        assert_eq!(decide_linux_open(b"/tmp/x", true, false, Some(&s)), NOT_GUARD);
        // The developer, and root outside any session, as the installer.
        assert_eq!(decide_linux_open(consumers, false, true, None), OUTSIDE);
    }

    /// The record of signed-in hosts is the one file of Guard's a session
    /// may not read on Linux, nor its temporary file; no other path is
    /// touched by that.
    #[test]
    fn a_session_may_neither_read_nor_write_the_linux_record_of_signed_in_hosts() {
        let s = session();
        for path in [LINUX_SIGNED_HOSTS.to_owned(), format!("{LINUX_SIGNED_HOSTS}.new"), format!("{LINUX_SIGNED_HOSTS} (deleted)")] {
            for writes in [false, true] {
                let d = decide_linux_open(path.as_bytes(), false, writes, Some(&s));
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{path} writes {writes}");
                assert!(d.reason.contains("hosts sessions signed in to"), "{}", d.reason);
            }
            assert_eq!(decide_linux_open(path.as_bytes(), false, false, None), OUTSIDE, "root outside every session reads it");
        }
        for other in ["/var/lib/guard-linux/signed-hosts2", "/var/lib/guard-linux/decisions.jsonl", "/var/lib/guard-linux", "/tmp/signed-hosts", "/var/lib/guard-linux/signed-hosts.new2"] {
            assert_ne!(decide_linux_open(other.as_bytes(), false, false, Some(&s)).would, Verdict::Deny, "{other} read");
        }
        assert_eq!(LINUX_SIGNED_HOSTS, "/var/lib/guard-linux/signed-hosts");
    }

    #[test]
    fn the_mute_sets_cover_every_guarded_path_and_nothing_wider() {
        let prefixes = mute_prefixes();
        let literals = mute_literals();
        let selected = |p: &str| literals.iter().any(|l| l == p) || prefixes.iter().any(|x| p.starts_with(x.as_str()));
        for p in OWN_FOLDERS.iter().chain(OWN_FILES.iter()).chain(HOLDERS.iter()) {
            assert!(selected(p), "{p}");
            assert!(selected(&format!("/System/Volumes/Data{p}")), "{p} on the data volume");
        }
        for p in [
            "/System/Volumes/Data/Applications/Guard.app",
            "/System/Volumes/Data/private/var/run/guard",
            "/System/Volumes/Data/private/etc",
            "/private/var/db/guard",
            "/private/var/db",
        ] {
            assert!(literals.iter().any(|l| l == p), "{p}");
        }
        assert!(selected("/Library/Application Support/Guard/bin/guardd"));
        assert!(selected("/System/Volumes/Data/Library/Application Support/Guard/guards.json"));
        assert!(selected("/private/var/db/guard/broker-key"));
        assert!(!selected("/private/var/db/guardian/x"));
        assert!(!selected(LAUNCHCTL), "program runs are the main client's");
        assert!(!selected("/Library/Application Support/Guard2/x"));
        assert!(!selected("/Users/e2/.aws/credentials"));
        assert!(!selected("/usr/local/bin/git"));
        // Every own folder is selected only with its slash, so a prefix
        // never reaches a sibling; a folder uninstall keeps a broker store
        // in, by its name's beginning, which ends with a dash.
        assert!(prefixes.iter().all(|p| p.ends_with('/') || p.ends_with(BROKER_KEPT_PREFIX)));
        assert!(selected("/private/var/db/guard-broker-kept-1-2/broker-key"));
        assert!(!selected("/private/var/db/guard-broker-keptx/broker-key"));
    }

    /// The phrase file, and the names it has while root writes it, are
    /// refused to a session's read, whoever the session runs as and whatever
    /// the path's spelling, and are read by root outside every session; a
    /// neighbour's name is not caught.
    #[test]
    fn a_session_may_not_read_the_phrase_file_root_included() {
        let s = session();
        for path in [
            PHRASES,
            "/System/Volumes/Data/Library/Application Support/Guard/phrases",
            "/Library/Application Support/Guard/../Guard/phrases",
            "/Library/Application Support/Guard/.phrases.4242.0",
            "/Library/Application Support/Guard/.phrases.lock",
        ] {
            let d = decide(Act::Read, &[path], Some(&s), false);
            assert_eq!((d.would, d.rule, d.reason), (Verdict::Deny, Some(RULE), PHRASES_READ), "{path}");
            assert!(secret(path), "{path}");
            assert_eq!(read_act(&[path], false), Act::Read, "{path}: refused whatever logs_hold_decoys is");
            assert_eq!(decide(Act::Read, &[path], None, false), OUTSIDE, "{path}: guardd's and root's own read, outside every session");
            for act in [Act::Write, Act::Create, Act::Delete, Act::Change] {
                assert_eq!(decide(act, &[path], Some(&s), false).would, Verdict::Deny, "{act:?} {path}");
            }
        }
        assert_eq!(parts(PHRASES), parts("/Library/Application Support/Guard/phrases"));
        for neighbour in [
            "/Library/Application Support/Guard/phrases.bak",
            "/Library/Application Support/Guard/phrase",
            "/Library/Application Support/Guard/.phrases",
            "/Library/Application Support/Guard/bin/.phrases.1.0",
            "/Library/Application Support/Guard/.phrases.d/x",
            "/Library/Application Support/Guard2/phrases",
            "/Users/e2/phrases",
        ] {
            assert!(!secret(neighbour), "{neighbour}");
            assert_eq!(read_act(&[neighbour], false), Act::Other, "{neighbour}");
        }
    }
}
