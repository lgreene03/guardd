//! What install and build scripts read, rule R-022. Beyond the credentials
//! every session is refused, a script's session may not open for reading
//! `.env` files, shell and other command history, the MCP and agent
//! configuration files that can hold API keys, a project's `.npmrc`, or
//! the files that keep a Vault token, database
//! passwords, or a command-line tool's login or private key ([`tools`]), nor give one another name by a link, rename, clone or
//! exchange, where it could be read. These are lists of names, not every
//! file that can hold a secret. Agents read `.env` files as ordinary work,
//! so an agent's session is refused none of them; its read of a shell's
//! history is told ([`decide_history_read_on`]). Outside any session nothing
//! here applies. No exception or pause uncovers this rule.

use model::{AgentTag, Verdict};

use crate::{below_home, Credential, Decision, Platform, Protected, Tier, RULES};

mod tools;

pub use tools::{PRIVATE_KEY, TOOL_LOGIN};

pub const RULE: &str = "R-022";

/// The rule as a protected thing; [`protected_for`] gives each file's own
/// wording.
pub const SCRIPT_READS: Protected = Protected {
    rule: RULE,
    what: "file an install script may not read",
    credential: Credential::ScriptSecrets,
    tier: Tier::Zero,
};

pub const ENV: Protected = Protected {
    what: ".env file",
    ..SCRIPT_READS
};

pub const HISTORY: Protected = Protected {
    what: "shell history",
    ..SCRIPT_READS
};

pub const AGENT_CONFIG: Protected = Protected {
    what: "MCP or agent configuration",
    ..SCRIPT_READS
};

/// A project's `.npmrc`, which can hold a registry's auth token.
pub const PROJECT_NPMRC: Protected = Protected {
    what: "project .npmrc",
    ..SCRIPT_READS
};

/// The history an interpreter or database client keeps of what was typed
/// at it, passwords and keys among it at times.
pub const COMMAND_HISTORY: Protected = Protected {
    what: "command history",
    ..SCRIPT_READS
};

/// A place below a home folder where a shell or an interpreter keeps what
/// was typed at it, its names in lower case as [`secret_on`] folds them:
/// `path` is the names below the home, `within` that every file below it is
/// one too, and `macos` and `linux` whose homes have it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryPlace {
    pub path: &'static [&'static str],
    pub within: bool,
    pub macos: bool,
    pub linux: bool,
}

const fn history(path: &'static [&'static str], within: bool) -> HistoryPlace {
    HistoryPlace { path, within, macos: true, linux: true }
}

/// Every place [`secret_on`] calls shell history or command history.
pub const HISTORY_PLACES: &[HistoryPlace] = &[
    history(&[".zsh_history"], false),
    history(&[".bash_history"], false),
    history(&[".sh_history"], false),
    history(&[".zsh_sessions"], true),
    HistoryPlace { linux: false, ..history(&[".bash_sessions"], true) },
    history(&[".local", "share", "fish", "fish_history"], false),
    history(&[".python_history"], false),
    history(&[".node_repl_history"], false),
    history(&[".psql_history"], false),
    history(&[".mysql_history"], false),
    history(&[".irb_history"], false),
    history(&[".rediscli_history"], false),
    history(&[".sqlite_history"], false),
    history(&[".mongodb", "mongosh", "mongosh_repl_history"], false),
    history(&[".cassandra", "cql_history"], false),
    HistoryPlace { macos: false, ..history(&[".histfile"], false) },
];

/// HashiCorp Vault's token, and PostgreSQL's and MySQL's saved passwords.
pub const SAVED_LOGIN: Protected = Protected {
    what: "Vault token or database password",
    ..SCRIPT_READS
};

/// Whether `path`, as Endpoint Security reports it, is a file a script may
/// not read, and which: a `.env` or `.env.*` file, or direnv's `.envrc`, in
/// any folder; zsh's, bash's, sh's and fish's history and the files in
/// `~/.zsh_sessions`, on macOS those in `~/.bash_sessions`, where Apple's
/// bash settings keep each Terminal tab's, and on Linux zsh's `~/.histfile`; Python's, Node's,
/// psql's, MySQL's, irb's, redis-cli's, mongosh's, cqlsh's and sqlite3's
/// history; a `.mcp.json`, `.cursor/mcp.json` or
/// `.gemini/settings.json` in any folder, `~/.claude.json`,
/// `~/.codex/config.toml`, OpenClaw's `~/.openclaw/openclaw.json`, and
/// Claude's desktop app's `claude_desktop_config.json`; an `.npmrc` in any folder but a home
/// folder, whose own is R-003's; and `~/.vault-token`, `~/.pgpass` and
/// `~/.my.cnf`. Case is folded and `.` and `..` resolved, as for protected
/// files. The homes are the host's ([`secret_on`]).
pub fn secret(path: &str) -> Option<Protected> {
    secret_on(RULES, path)
}

/// [`secret`] with the homes of `platform`. The files a tool keeps in a
/// home folder are the same on Linux, each from its maker's documents,
/// with two of Linux's own: zsh's new-user setup's history,
/// `~/.histfile`, and Claude's desktop app's configuration in
/// `~/.config/Claude`. Its macOS place, under `~/Library`, is macOS's
/// alone.
pub fn secret_on(platform: Platform, path: &str) -> Option<Protected> {
    let parts = crate::normalise(path)?;
    let all: Vec<&str> = parts.iter().map(String::as_str).collect();
    let name = *all.last()?;
    if name == ".env" || name.starts_with(".env.") || name == ".envrc" {
        return Some(ENV);
    }
    if matches!(all.as_slice(), [.., ".mcp.json"] | [.., ".cursor", "mcp.json"] | [.., ".gemini", "settings.json"]) {
        return Some(AGENT_CONFIG);
    }
    let home = below_home(platform, &all);
    if home == Some(&[".npmrc"][..]) {
        return None;
    }
    if name == ".npmrc" {
        return Some(PROJECT_NPMRC);
    }
    match home? {
        rest if platform.macos_only(rest) => None,
        [".zsh_history" | ".bash_history" | ".sh_history"] | [".zsh_sessions", _, ..] => Some(HISTORY),
        [".local", "share", "fish", "fish_history"] => Some(HISTORY),
        [".python_history" | ".node_repl_history" | ".psql_history" | ".mysql_history" | ".irb_history"] => {
            Some(COMMAND_HISTORY)
        }
        // redis-cli's, mongosh's and cqlsh's, each from its maker's
        // documents, and sqlite3's (unverified).
        [".rediscli_history" | ".sqlite_history"] | [".mongodb", "mongosh", "mongosh_repl_history"] | [".cassandra", "cql_history"] => {
            Some(COMMAND_HISTORY)
        }
        [".vault-token" | ".pgpass" | ".my.cnf"] => Some(SAVED_LOGIN),
        [".claude.json"] | [".codex", "config.toml"] | [".openclaw", "openclaw.json"] => Some(AGENT_CONFIG),
        ["library", "application support", "claude", "claude_desktop_config.json"] => Some(AGENT_CONFIG),
        [".bash_sessions", _, ..] if platform == Platform::MacOs => Some(HISTORY),
        [".histfile"] if platform == Platform::Linux => Some(HISTORY),
        [".config", "claude", "claude_desktop_config.json"] if platform == Platform::Linux => Some(AGENT_CONFIG),
        rest => tools::file(platform, rest),
    }
}

/// Whether a folder at `path` holds such files at a fixed place, so that
/// renaming it would put them where they could be read: `~/.zsh_sessions`,
/// macOS's `~/.bash_sessions`,
/// fish's `~/.local/share/fish`, mongosh's `~/.mongodb/mongosh` and the
/// folder above it, cqlsh's `~/.cassandra`, a `.cursor` or `.gemini` folder
/// anywhere, OpenClaw's `~/.openclaw` and Claude's desktop app's folder, `~/.config/Claude` on Linux. Files
/// known by their own names, `.env` and `.mcp.json` among them, keep those
/// names in any folder. The folders above, such as a home folder,
/// `~/.local/share` and `~/Library`, hold credentials too, so R-006 refuses
/// their moves from every session.
fn holds_secret(platform: Platform, path: &str) -> Option<Protected> {
    let parts = crate::normalise(path)?;
    let all: Vec<&str> = parts.iter().map(String::as_str).collect();
    match (below_home(platform, &all), all.as_slice()) {
        (Some([".zsh_sessions"] | [".local", "share", "fish"]), _) => Some(HISTORY),
        (Some([".bash_sessions"]), _) if platform == Platform::MacOs => Some(HISTORY),
        (Some([".mongodb"] | [".mongodb", "mongosh"] | [".cassandra"]), _) => Some(COMMAND_HISTORY),
        (_, [.., ".cursor" | ".gemini"]) | (Some([".openclaw"]), _) => Some(AGENT_CONFIG),
        (Some(["library", "application support", "claude"]), _) if platform == Platform::MacOs => Some(AGENT_CONFIG),
        (Some([".config", "claude"]), _) if platform == Platform::Linux => Some(AGENT_CONFIG),
        (Some(rest), _) => tools::holds(platform, rest),
        _ => None,
    }
}

/// Whether a walk of the homes that looks for the files a home keeps at
/// fixed places, to know each by its file wherever it is later moved, goes
/// into the folder at `path`: a home itself, and each folder on the way to
/// one of those places, `~/.local`, `~/.local/share`, fish's folder,
/// `~/.zsh_sessions`, `~/.codex`, `~/.cursor`, `~/.gemini`, `~/.openclaw`, mongosh's and
/// cqlsh's folders, and Claude's
/// desktop app's folder and those above it, by `platform`'s places.
/// `guardd-linux` walks so at its start. A file known by its name in any
/// folder, a project's `.env` among them, is found only where such a walk
/// goes, which is a home's own folder alone.
pub fn walk_enters_on(platform: Platform, path: &str) -> bool {
    let Some(parts) = crate::normalise(path) else {
        return false;
    };
    let all: Vec<&str> = parts.iter().map(String::as_str).collect();
    let rest = below_home(platform, &all);
    if rest.is_some_and(|r| tools::walk_enters(platform, r)) {
        return true;
    }
    matches!(
        (platform, rest),
        (_, Some([] | [".local"] | [".local", "share"] | [".local", "share", "fish"] | [".zsh_sessions"] | [".codex"] | [".cursor"] | [".gemini"] | [".openclaw"]))
            | (_, Some([".mongodb"] | [".mongodb", "mongosh"] | [".cassandra"]))
            | (Platform::MacOs, Some([".bash_sessions"] | ["library"] | ["library", "application support"] | ["library", "application support", "claude"]))
            | (Platform::Linux, Some([".config"] | [".config", "claude"]))
    )
}

/// Open flags from `sys/fcntl.h`, as Endpoint Security reports them in an
/// open's `fflag`: FREAD, set by an open that can read.
const FREAD: i32 = 0x0001;

/// Whether an open's flags can read the file.
pub fn open_reads(fflag: i32) -> bool {
    fflag & FREAD != 0
}

/// Whether a link, rename, clone or exchange between `source` and
/// `destination` gives such a file another name: either end is one, or,
/// when a folder moves (`folder`), a folder that holds them. The homes are
/// the host's ([`moves_secret_on`]).
pub fn moves_secret(source: &str, destination: &str, folder: bool) -> bool {
    moves_secret_on(RULES, source, destination, folder)
}

/// [`moves_secret`] with the homes of `platform`.
pub fn moves_secret_on(platform: Platform, source: &str, destination: &str, folder: bool) -> bool {
    [source, destination].iter().any(|p| secret_on(platform, p).is_some() || (folder && holds_secret(platform, p).is_some()))
}

/// The names a project commits the list of its settings under, with no secret
/// in it by convention, for a script to copy or check a `.env` against.
/// `.env.test` is not one: test runners load it, with what it holds.
const TEMPLATES: [&str; 6] = [".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults", ".env.schema"];

/// Whether `path` is named as a project's list of settings ([`TEMPLATES`]).
/// The name alone says so, so whoever lets one be read has seen that the
/// file has no other name.
pub fn is_template(path: &str) -> bool {
    crate::normalise(path).is_some_and(|parts| parts.last().is_some_and(|n| TEMPLATES.contains(&n.as_str())))
}

/// Whether an open of `path` with `fflag` reads such a file, which the
/// fail-closed path refuses whoever opens it. The homes are the host's
/// ([`reads_secret_on`]).
pub fn reads_secret(path: &str, fflag: i32) -> bool {
    reads_secret_on(RULES, path, fflag)
}

/// [`reads_secret`] with the homes of `platform`.
pub fn reads_secret_on(platform: Platform, path: &str, fflag: i32) -> bool {
    open_reads(fflag) && secret_on(platform, path).is_some()
}

const NOT_OURS: Decision = Decision {
    would: Verdict::Allow,
    rule: None,
    reason: "nothing here applies",
};

fn refused(agent: Option<&AgentTag>, hit: impl Fn() -> bool, reason: &'static str) -> Decision {
    match agent {
        Some(t) if t.profile().secret_reads_refused && hit() => Decision {
            would: Verdict::Deny,
            rule: Some(RULE),
            reason,
        },
        _ => NOT_OURS,
    }
}

/// The decision for an open of `path` with the flags `fflag`: refused to an
/// install or build script's session when it reads such a file. The homes
/// are the host's ([`decide_open_on`]).
pub fn decide_open(path: &str, fflag: i32, agent: Option<&AgentTag>) -> Decision {
    decide_open_on(RULES, path, fflag, agent)
}

/// [`decide_open`] with the homes of `platform`.
pub fn decide_open_on(platform: Platform, path: &str, fflag: i32, agent: Option<&AgentTag>) -> Decision {
    refused(
        agent,
        || reads_secret_on(platform, path, fflag),
        "a .env file, history, agent configuration or saved token read from a script's session",
    )
}

/// The decision for an agent's open of `path` to read it by `program`, asked
/// only for a shell's history: told, never refused. A shell reads its own as it
/// starts, so one does so unsaid; and the history of an interpreter or a
/// database client, which that program reads as it starts too, is none of this.
pub fn decide_history_read_on(platform: Platform, path: &str, agent: Option<&AgentTag>, program: impl FnOnce() -> Option<String>) -> Decision {
    let shell = |p: String| {
        let name = p.rsplit('/').next().unwrap_or_default();
        crate::commands::is_shell(name) || crate::commands::is_shell(crate::commands::unversioned(name))
    };
    if !agent.is_some_and(crate::persist::is_agent) || secret_on(platform, path) != Some(HISTORY) || program().is_some_and(shell) {
        return NOT_OURS;
    }
    Decision { would: Verdict::Log, rule: Some(RULE), reason: "your shell history read in an agent's session" }
}

/// [`decide_open`] of a file by its real name, `alone` if it has no other:
/// a list of a project's settings is then let through ([`is_template`]). One
/// with a second name may be a `.env` linked there.
pub fn decide_open_named(path: &str, alone: bool, fflag: i32, agent: Option<&AgentTag>) -> Decision {
    if alone && is_template(path) { NOT_OURS } else { decide_open(path, fflag, agent) }
}

/// The decision for a link, rename, clone or exchange between `source` and
/// `destination`, a folder with `folder`: refused to an install or build
/// script's session when it gives such a file another name
/// ([`moves_secret`]). The homes are the host's ([`decide_move_on`]).
pub fn decide_move(source: &str, destination: &str, folder: bool, agent: Option<&AgentTag>) -> Decision {
    decide_move_on(RULES, source, destination, folder, agent)
}

/// [`decide_move`] with the homes of `platform`.
pub fn decide_move_on(platform: Platform, source: &str, destination: &str, folder: bool, agent: Option<&AgentTag>) -> Decision {
    refused(
        agent,
        || moves_secret_on(platform, source, destination, folder),
        "a .env file, history, agent configuration or saved token moved from a script's session",
    )
}

/// What is at `path`, for a block: the file, or the folder holding them.
/// The homes are the host's ([`protected_at_on`]).
pub fn protected_at(path: &str) -> Option<Protected> {
    protected_at_on(RULES, path)
}

/// [`protected_at`] with the homes of `platform`.
pub fn protected_at_on(platform: Platform, path: &str) -> Option<Protected> {
    secret_on(platform, path).or_else(|| holds_secret(platform, path))
}

/// The rule, worded for the file or folder at `path`, for a block. The homes
/// are the host's ([`protected_for_on`]).
pub fn protected_for(path: &str) -> Protected {
    protected_for_on(RULES, path)
}

/// [`protected_for`] with the homes of `platform`.
pub fn protected_for_on(platform: Platform, path: &str) -> Protected {
    protected_at_on(platform, path).unwrap_or(SCRIPT_READS)
}

/// What must hold of the folder above a name of [`NAMES_ON_LINUX`]'s, the
/// folder holding the path's first name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Above {
    /// Any folder.
    Any,
    /// Any folder but a home.
    NotHome,
    /// A home.
    Home,
}

/// What a name of [`NAMES_ON_LINUX`]'s is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameKind {
    /// A file of the rule's, at either end of a link, a rename or an
    /// exchange.
    File,
    /// A name beginning so, a file of the rule's in the same way.
    Prefix,
    /// A folder that holds such files at a fixed place, when a folder moves.
    Folder,
    /// A folder every entry below which, at any depth, is a file of the
    /// rule's.
    Within,
}

/// A name of the rule's as a hook that reads an entry's own name, and the
/// names of the folders above it, finds it: `path`, below a folder of which
/// `above` holds, of `kind`; each name folded to lower case, as
/// [`secret_on`] folds them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NameAt {
    pub path: &'static [&'static str],
    pub above: Above,
    pub kind: NameKind,
}

const fn at(path: &'static [&'static str], above: Above, kind: NameKind) -> NameAt {
    NameAt { path, above, kind }
}

/// The names R-022's rename and link programs refuse on Linux, by the names
/// the kernel keeps for an entry and the folders above it: [`secret_on`]'s
/// files and [`holds_secret`]'s folders with Linux's homes, a test
/// holding them alike; and the folders between
/// a home and the files it keeps at fixed places, `~/.local`,
/// `~/.local/share`, `~/.config` and `~/.codex`, which stay refused to a
/// script where the kernel cannot be asked about every session's moves
/// ([`crate::held`]).
const FIXED_ON_LINUX: &[NameAt] = &[
    at(&[".env"], Above::Any, NameKind::File),
    at(&[".env."], Above::Any, NameKind::Prefix),
    at(&[".envrc"], Above::Any, NameKind::File),
    at(&[".mcp.json"], Above::Any, NameKind::File),
    at(&[".cursor", "mcp.json"], Above::Any, NameKind::File),
    at(&[".gemini", "settings.json"], Above::Any, NameKind::File),
    at(&[".npmrc"], Above::NotHome, NameKind::File),
    at(&[".zsh_history"], Above::Home, NameKind::File),
    at(&[".bash_history"], Above::Home, NameKind::File),
    at(&[".sh_history"], Above::Home, NameKind::File),
    at(&[".histfile"], Above::Home, NameKind::File),
    at(&[".local", "share", "fish", "fish_history"], Above::Home, NameKind::File),
    at(&[".python_history"], Above::Home, NameKind::File),
    at(&[".node_repl_history"], Above::Home, NameKind::File),
    at(&[".psql_history"], Above::Home, NameKind::File),
    at(&[".mysql_history"], Above::Home, NameKind::File),
    at(&[".irb_history"], Above::Home, NameKind::File),
    at(&[".rediscli_history"], Above::Home, NameKind::File),
    at(&[".sqlite_history"], Above::Home, NameKind::File),
    at(&[".mongodb", "mongosh", "mongosh_repl_history"], Above::Home, NameKind::File),
    at(&[".cassandra", "cql_history"], Above::Home, NameKind::File),
    at(&[".vault-token"], Above::Home, NameKind::File),
    at(&[".pgpass"], Above::Home, NameKind::File),
    at(&[".my.cnf"], Above::Home, NameKind::File),
    at(&[".claude.json"], Above::Home, NameKind::File),
    at(&[".codex", "config.toml"], Above::Home, NameKind::File),
    at(&[".openclaw", "openclaw.json"], Above::Home, NameKind::File),
    at(&[".config", "claude", "claude_desktop_config.json"], Above::Home, NameKind::File),
    at(&[".zsh_sessions"], Above::Home, NameKind::Within),
    at(&[".cursor"], Above::Any, NameKind::Folder),
    at(&[".gemini"], Above::Any, NameKind::Folder),
    at(&[".zsh_sessions"], Above::Home, NameKind::Folder),
    at(&[".local", "share", "fish"], Above::Home, NameKind::Folder),
    at(&[".config", "claude"], Above::Home, NameKind::Folder),
    at(&[".mongodb"], Above::Home, NameKind::Folder),
    at(&[".mongodb", "mongosh"], Above::Home, NameKind::Folder),
    at(&[".cassandra"], Above::Home, NameKind::Folder),
    at(&[".openclaw"], Above::Home, NameKind::Folder),
    // The folders between a home and its fixed places.
    at(&[".local"], Above::Home, NameKind::Folder),
    at(&[".local", "share"], Above::Home, NameKind::Folder),
    at(&[".config"], Above::Home, NameKind::Folder),
    at(&[".codex"], Above::Home, NameKind::Folder),
];

/// [`FIXED_ON_LINUX`] and the tools' places ([`tools`]).
pub static NAMES_ON_LINUX: std::sync::LazyLock<Vec<NameAt>> =
    std::sync::LazyLock::new(|| FIXED_ON_LINUX.iter().copied().chain(tools::names_on_linux()).collect());

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

    /// The exported history places are exactly the ones [`secret_on`] calls
    /// history: each is, in the homes it names, and every history name the
    /// Linux hook knows is among them.
    #[test]
    fn the_exported_history_places_are_the_rules_own() {
        let is_history = |p: Option<Protected>| p == Some(HISTORY) || p == Some(COMMAND_HISTORY);
        for h in HISTORY_PLACES {
            let tail = if h.within { "/x" } else { "" };
            let rest = format!("{}{tail}", h.path.join("/"));
            assert_eq!(is_history(secret_on(Platform::Linux, &format!("/home/dev/{rest}"))), h.linux, "{h:?}");
            assert_eq!(is_history(secret_on(Platform::MacOs, &format!("/Users/dev/{rest}"))), h.macos, "{h:?}");
        }
        for n in NAMES_ON_LINUX.iter() {
            let within = n.kind == NameKind::Within;
            if n.above != Above::Home || !(within || n.kind == NameKind::File) {
                continue;
            }
            let path = format!("/home/dev/{}{}", n.path.join("/"), if within { "/x" } else { "" });
            if is_history(secret_on(Platform::Linux, &path)) {
                assert!(HISTORY_PLACES.iter().any(|h| h.path == n.path && h.within == within), "{path} is history but is not exported");
            }
        }
    }

    /// Each name the Linux hook is given is the rule's own: a file of the
    /// rule's by [`secret_on`] where its folder is as it says, and none
    /// where it is not; a folder of the rule's by [`holds_secret`], but the
    /// folders between a home and its fixed places, which are each on the
    /// way to one.
    #[test]
    fn the_linux_hooks_names_are_the_rules_own() {
        let linux = |p: &str| secret_on(Platform::Linux, p).is_some();
        let moved = |p: &str| moves_secret_on(Platform::Linux, p, "/nonexistent-x", true);
        let between = [&[".local"][..], &[".local", "share"], &[".config"], &[".codex"]];
        for n in NAMES_ON_LINUX.iter() {
            assert!(n.path.iter().all(|s| !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii() && !b.is_ascii_uppercase())), "{n:?}");
            let rest = n.path.join("/");
            let (home, project) = (format!("/home/dev/{rest}"), format!("/home/dev/work/app/{rest}"));
            match (n.kind, n.above) {
                (NameKind::File, Above::Any) => assert!(linux(&home) && linux(&project) && linux(&format!("/tmp/x/{rest}")), "{n:?}"),
                (NameKind::File, Above::NotHome) => assert!(!linux(&home) && linux(&project) && linux(&format!("/root/x/{rest}")), "{n:?}"),
                (NameKind::File, Above::Home) => assert!(linux(&home) && linux(&format!("/root/{rest}")) && !linux(&project), "{n:?}"),
                (NameKind::Prefix, Above::Any) => assert!(linux(&format!("/tmp/x/{rest}local")) && linux(&format!("{project}x")), "{n:?}"),
                (NameKind::Within, Above::Home) => {
                    assert!(linux(&format!("{home}/a")) && linux(&format!("{home}/a/b")) && !linux(&format!("{project}/a")), "{n:?}");
                }
                (NameKind::Folder, Above::Any) => assert!(moved(&home) && moved(&project), "{n:?}"),
                (NameKind::Folder, Above::Home) if between.contains(&n.path) => {
                    assert!(!moved(&home), "{n:?}: R-006's on macOS, not this rule's there");
                    assert!(walk_enters_on(Platform::Linux, &home), "{n:?}: a folder on the way to a fixed place");
                }
                (NameKind::Folder, Above::Home) => assert!(moved(&home) && !moved(&project), "{n:?}"),
                other => panic!("{n:?}: {other:?} is no form the hook reads"),
            }
        }
        // Every file a home keeps at a fixed place is named, and each folder
        // on the way to one.
        for rel in [
            ".bash_history",
            ".zsh_history",
            ".histfile",
            ".local/share/fish/fish_history",
            ".codex/config.toml",
            ".config/claude/claude_desktop_config.json",
            ".vault-token",
            ".pgpass",
            ".my.cnf",
            ".claude.json",
            ".rediscli_history",
            ".sqlite_history",
            ".mongodb/mongosh/mongosh_repl_history",
            ".cassandra/cql_history",
        ] {
            let path: Vec<&str> = rel.split('/').collect();
            assert!(NAMES_ON_LINUX.iter().any(|n| n.path == path.as_slice() && n.kind == NameKind::File), "{rel}");
            for k in 1..path.len() {
                assert!(NAMES_ON_LINUX.iter().any(|n| n.path == &path[..k] && n.kind == NameKind::Folder), "{rel}: {:?}", &path[..k]);
            }
        }
    }

    pub(crate) fn tag(kind: AgentKind) -> AgentTag {
        AgentTag {
            kind,
            session: "800.2".into(),
            root_token: ProcessToken::for_test(800, 2),
            outer: None,
        }
    }

    const READ: i32 = 0x0001;
    const WRITE: i32 = 0x0002;

    const SECRETS: [(&str, &str); 37] = [
        ("/Users/e2/work/app/.npmrc", "project .npmrc"),
        ("/private/tmp/x/sub/.NPMRC", "project .npmrc"),
        ("/Users/e2/.local/share/fish/fish_history", "shell history"),
        ("/Users/e2/.python_history", "command history"),
        ("/Users/e2/.node_repl_history", "command history"),
        ("/Users/e2/.psql_history", "command history"),
        ("/Users/e2/.mysql_history", "command history"),
        ("/Users/e2/.irb_history", "command history"),
        ("/Users/e2/.rediscli_history", "command history"),
        ("/Users/e2/.mongodb/mongosh/mongosh_repl_history", "command history"),
        ("/Users/e2/.cassandra/cql_history", "command history"),
        ("/Users/e2/.sqlite_history", "command history"),
        ("/Users/e2/.vault-token", "Vault token or database password"),
        ("/Users/e2/.pgpass", "Vault token or database password"),
        ("/System/Volumes/Data/Users/e2/.My.Cnf", "Vault token or database password"),
        ("/Users/e2/work/app/.env", ".env file"),
        ("/Users/e2/work/app/.env.local", ".env file"),
        ("/Users/e2/work/app/sub/.ENV.Production", ".env file"),
        ("/private/tmp/x/.env", ".env file"),
        ("/Users/e2/work/app/.envrc", ".env file"),
        ("/private/tmp/x/sub/.EnvRC", ".env file"),
        ("/Users/e2/work/app/.cursor/mcp.json", "MCP or agent configuration"),
        ("/private/tmp/x/.Cursor/MCP.json", "MCP or agent configuration"),
        ("/Users/e2/.zsh_history", "shell history"),
        ("/Users/e2/.bash_history", "shell history"),
        ("/Users/e2/.sh_history", "shell history"),
        ("/Users/e2/.zsh_sessions/0A1B.history", "shell history"),
        ("/Users/e2/.bash_sessions/0A1B.historynew", "shell history"),
        ("/Users/e2/work/app/.mcp.json", "MCP or agent configuration"),
        ("/Users/e2/.mcp.json", "MCP or agent configuration"),
        ("/Users/e2/.cursor/mcp.json", "MCP or agent configuration"),
        ("/Users/e2/.claude.json", "MCP or agent configuration"),
        ("/Users/e2/.codex/config.toml", "MCP or agent configuration"),
        ("/Users/e2/Library/Application Support/Claude/claude_desktop_config.json", "MCP or agent configuration"),
        ("/Users/e2/work/app/.gemini/settings.json", "MCP or agent configuration"),
        ("/Users/e2/.gemini/settings.json", "MCP or agent configuration"),
        ("/System/Volumes/Data/Users/e2/.ZSH_HISTORY", "shell history"),
    ];

    #[test]
    fn the_files_a_script_may_not_read_are_known_however_they_are_spelt() {
        for (path, what) in SECRETS {
            assert_eq!(secret(path).map(|p| (p.what, p.rule, p.tier)), Some((what, RULE, Tier::Zero)), "{path}");
            assert_eq!(protected_for(path).what, what, "{path}");
        }
        for path in [
            "/Users/e2/work/app/env",
            "/Users/e2/work/app/x.env",
            "/Users/e2/work/app/x.envrc",
            "/Users/e2/.aider/oauth-keys.env",
            "/Users/e2/work/app/.env/x",
            "/Users/e2/work/app/.envrc/x",
            "/Users/e2/.zshrc",
            "/Users/e2/.zsh_sessions",
            "/Users/e2/.bash_sessions",
            "/Users/e2/.bash_sessions_disable",
            "/Users/e2/work/.zsh_history",
            "/Users/e2/.cursor/settings.json",
            "/Users/e2/work/app/.cursor/rules/mcp.json",
            "/Users/e2/work/app/mcp.json",
            "/Users/e2/.codex/auth.json",
            "/Users/e2/.claude/settings.json",
            "/Users/e2/Library/Application Support/Claude/other.json",
            "/Users/e2/.mongodb/mongosh/mongosh.conf",
            "/Users/e2/.mongodb/mongosh_repl_history",
            "/Users/e2/.cassandra/cqlshrc",
            "/Users/e2/work/.rediscli_history",
            "relative/.env",
        ] {
            assert_eq!(secret(path), None, "{path}");
        }
        assert_eq!(protected_for("/Users/e2/.cursor").what, "MCP or agent configuration");
        assert_eq!(protected_for("/Users/e2/work/app").what, SCRIPT_READS.what);
    }

    /// A script's read of each is refused, and only a read; an agent's and
    /// the developer's are untouched, and so is the self-test's own session.
    #[test]
    fn a_script_may_not_read_them_and_an_agent_may() {
        for (path, _) in SECRETS {
            for kind in [AgentKind::InstallScript, AgentKind::BuildScript] {
                for flags in [READ, READ | WRITE, READ | 0x0400] {
                    let d = decide_open(path, flags, Some(&tag(kind)));
                    assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} {path} {flags:#x}");
                }
                assert_eq!(decide_open(path, WRITE, Some(&tag(kind))), NOT_OURS, "{kind:?} {path}: not a read");
            }
            for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::CursorAgent, AgentKind::SelfTest] {
                assert_eq!(decide_open(path, READ, Some(&tag(kind))), NOT_OURS, "{kind:?} {path}");
            }
            assert_eq!(decide_open(path, READ, None), NOT_OURS, "the developer's own: {path}");
            assert!(reads_secret(path, READ) && !reads_secret(path, WRITE), "{path}");
        }
        let script = tag(AgentKind::InstallScript);
        assert_eq!(decide_open("/Users/e2/work/app/package.json", READ, Some(&script)), NOT_OURS);
    }

    /// An agent's read of a shell's history is told, whatever reads it but a
    /// shell; another tool's history, a file of that name elsewhere and the
    /// developer's own read are not.
    #[test]
    fn an_agents_read_of_a_shells_history_is_told_and_a_shells_own_is_not() {
        let by = |program: &'static str| move || Some(program.to_owned());
        let told = |platform, path: &str, kind, program| decide_history_read_on(platform, path, Some(&tag(kind)), by(program)).would == Verdict::Log;
        for (platform, home) in [(Platform::MacOs, "/Users/dev"), (Platform::Linux, "/home/dev")] {
            for place in [".zsh_history", ".bash_history", ".zsh_sessions/x.history", ".local/share/fish/fish_history"] {
                let path = format!("{home}/{place}");
                for program in ["/bin/cat", "/usr/bin/python3", "/Users/dev/.local/bin/claude"] {
                    assert!(told(platform, &path, AgentKind::ClaudeCode, program), "{program} {path}");
                }
                for program in ["/bin/zsh", "/opt/homebrew/bin/bash", "/usr/bin/fish", "/usr/bin/zsh-5.9"] {
                    assert!(!told(platform, &path, AgentKind::ClaudeCode, program), "{program} {path}");
                }
                assert!(!told(platform, &path, AgentKind::InstallScript, "/bin/cat"), "a script's is refused");
                assert_eq!(decide_history_read_on(platform, &path, None, by("/bin/cat")), NOT_OURS, "the developer's");
                assert!(decide_history_read_on(platform, &path, Some(&tag(AgentKind::Codex)), || None).rule.is_some(), "a program not known");
            }
            for other in [".python_history", ".psql_history", ".zshrc", "work/app/.env", "work/.zsh_history"] {
                assert_eq!(decide_history_read_on(platform, &format!("{home}/{other}"), Some(&tag(AgentKind::ClaudeCode)), || panic!("the program was read")), NOT_OURS, "{other}");
            }
        }
    }

    /// The list of a project's settings, which holds no secret by
    /// convention, is read by a script where the file has no other name; it
    /// is given no name and gives none, so no `.env` becomes one.
    #[test]
    fn a_script_reads_the_list_of_a_projects_settings_and_no_env_file_put_there() {
        let script = tag(AgentKind::InstallScript);
        let open = |p: &str, alone| decide_open_named(p, alone, FREAD, Some(&script));
        for name in [".env", ".env.test", ".env.local", ".env.production", ".env.example.local", ".env.examples", ".env.", ".envrc", ".npmrc", ".env.example/.env", ".env.defaults.bak"] {
            let p = format!("/Users/e2/work/app/{name}");
            assert_eq!((open(&p, true).would, open(&p, true).rule), (Verdict::Deny, Some(RULE)), "{p}");
        }
        for name in [".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults", ".env.schema", ".ENV.Example"] {
            let p = format!("/Users/e2/work/app/{name}");
            assert_eq!(open(&p, true), NOT_OURS, "{p}");
            assert_eq!(open(&p, false).would, Verdict::Deny, "{p}, with a second name");
            assert!(reads_secret(&p, FREAD), "{p}: the late path knows no links");
            for (from, to) in [("/Users/e2/work/app/.env", p.as_str()), (p.as_str(), "/private/tmp/x"), ("/private/tmp/x", p.as_str())] {
                assert_eq!(decide_move(from, to, false, Some(&script)).would, Verdict::Deny, "{from} -> {to}");
            }
        }
    }

    /// A script may not give one another name to read it there: by a link,
    /// rename, clone or exchange at either end, or by moving a folder that
    /// holds them at a fixed place. Agents and the developer may.
    #[test]
    fn a_script_may_not_give_them_another_name() {
        let script = tag(AgentKind::BuildScript);
        for (source, destination, folder) in [
            ("/Users/e2/work/app/.env", "/private/tmp/x", false),
            ("/Users/e2/.zsh_history", "/Users/e2/work/app/h", false),
            ("/private/tmp/x", "/Users/e2/work/app/.env", false),
            ("/Users/e2/.zsh_sessions", "/private/tmp/s", true),
            ("/Users/e2/.bash_sessions", "/private/tmp/s", true),
            ("/Users/e2/.mongodb", "/private/tmp/m", true),
            ("/Users/e2/.cassandra", "/private/tmp/c", true),
            ("/Users/e2/.cursor", "/private/tmp/c", true),
            ("/Users/e2/Library/Application Support/Claude", "/private/tmp/d", true),
        ] {
            let d = decide_move(source, destination, folder, Some(&script));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{source} -> {destination}");
            assert!(moves_secret(source, destination, folder));
            assert_eq!(decide_move(source, destination, folder, Some(&tag(AgentKind::ClaudeCode))), NOT_OURS, "{source}");
            assert_eq!(decide_move(source, destination, folder, None), NOT_OURS, "{source}");
        }
        // A folder holding .env files keeps their names wherever it goes; a
        // file named as such a folder carries nothing.
        for (source, destination, folder) in [
            ("/Users/e2/work/app", "/private/tmp/app", true),
            ("/Users/e2/work/app/src", "/private/tmp/src", true),
            ("/private/tmp/f", "/Users/e2/.cursor", false),
            ("/private/tmp/f", "/Users/e2/work/app/.cursor", false),
        ] {
            assert_eq!(decide_move(source, destination, folder, Some(&script)), NOT_OURS, "{source} -> {destination}");
        }
    }

    /// `direnv`'s `.envrc` and a project's own `.cursor/mcp.json` are
    /// files a script may not read, in any folder, nor give another name; a
    /// project's `.cursor` folder may not be moved, which would take its
    /// `mcp.json` out of it. Agents and the developer are untouched.
    #[test]
    fn envrc_and_a_projects_cursor_mcp_config_are_files_a_script_may_not_read() {
        for path in ["/Users/e2/work/app/.envrc", "/Users/e2/work/app/.cursor/mcp.json"] {
            for kind in [AgentKind::InstallScript, AgentKind::BuildScript] {
                let d = decide_open(path, READ, Some(&tag(kind)));
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{kind:?} {path}");
            }
            assert_eq!(decide_open(path, READ, Some(&tag(AgentKind::CursorAgent))), NOT_OURS, "{path}");
            assert_eq!(decide_open(path, READ, None), NOT_OURS, "{path}");
        }
        let script = tag(AgentKind::InstallScript);
        for (source, destination, folder) in [
            ("/Users/e2/work/app/.envrc", "/private/tmp/e", false),
            ("/private/tmp/e", "/Users/e2/work/other/.envrc", false),
            ("/Users/e2/work/app/.cursor/mcp.json", "/private/tmp/m", false),
            ("/Users/e2/work/app/.cursor", "/private/tmp/c", true),
            ("/private/tmp/c", "/Users/e2/work/other/.Cursor", true),
        ] {
            let d = decide_move(source, destination, folder, Some(&script));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{source} -> {destination}");
            assert_eq!(decide_move(source, destination, folder, Some(&tag(AgentKind::Codex))), NOT_OURS, "{source}");
            assert_eq!(decide_move(source, destination, folder, None), NOT_OURS, "{source}");
        }
        assert_eq!(protected_for("/Users/e2/work/app/.cursor").what, "MCP or agent configuration");
        assert_eq!(protected_for("/Users/e2/work/app/.envrc").what, ".env file");
    }

    /// A project's `.npmrc`, fish's and the interpreters' and
    /// database clients' history, and Vault's token and the databases' saved
    /// passwords are files a script may not read, nor give another name; the
    /// home folder's own `.npmrc` stays R-003's, and files merely named
    /// alike, or in another place, are not these.
    #[test]
    fn a_project_npmrc_more_history_and_saved_logins_are_files_a_script_may_not_read() {
        assert_eq!(secret("/Users/e2/.npmrc"), None, "R-003's");
        assert_eq!(crate::protected("/Users/e2/.npmrc"), Some(crate::NPMRC));
        assert_eq!(crate::protected("/Users/e2/work/app/.npmrc"), None);
        for path in [
            "/Users/e2/work/app/.npmrc.example",
            "/Users/e2/work/app/npmrc",
            "/Users/e2/work/.pgpass/x",
            "/Users/e2/work/app/.pgpass",
            "/Users/e2/work/app/.python_history",
            "/Users/e2/.local/share/fish/fish_variables",
            "/Users/e2/.config/fish/fish_history",
            "/Users/e2/.my.cnf.bak",
        ] {
            assert_eq!(secret(path), None, "{path}");
        }
        let script = tag(AgentKind::BuildScript);
        for (source, destination, folder) in [
            ("/Users/e2/work/app/.npmrc", "/private/tmp/n", false),
            ("/private/tmp/p", "/Users/e2/.pgpass", false),
            ("/Users/e2/.vault-token", "/Users/e2/work/app/t", false),
            ("/Users/e2/.local/share/fish", "/private/tmp/f", true),
        ] {
            let d = decide_move(source, destination, folder, Some(&script));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{source} -> {destination}");
            assert_eq!(decide_move(source, destination, folder, Some(&tag(AgentKind::ClaudeCode))), NOT_OURS, "{source}");
        }
        assert_eq!(protected_for("/Users/e2/.local/share/fish").what, "shell history");
        for (path, what) in [("/Users/e2/.pgpass", SAVED_LOGIN.what), ("/Users/e2/.irb_history", COMMAND_HISTORY.what)] {
            assert_eq!((protected_for(path).what, protected_for(path).tier), (what, Tier::Zero), "{path}");
        }
    }

    /// A project's `.gemini` folder may not be moved by a script, which would
    /// take its `settings.json` out of the name this rule knows, as a
    /// `.cursor` folder may not; agents and the developer may move it, and a
    /// file named `.gemini` carries nothing.
    #[test]
    fn a_projects_gemini_folder_may_not_be_moved_by_a_script() {
        let script = tag(AgentKind::InstallScript);
        for (source, destination) in [
            ("/Users/e2/work/app/.gemini", "/private/tmp/g"),
            ("/private/tmp/g", "/Users/e2/work/other/.Gemini"),
            ("/private/tmp/x/.GEMINI", "/private/tmp/y"),
        ] {
            assert!(moves_secret(source, destination, true), "{source} -> {destination}");
            let d = decide_move(source, destination, true, Some(&script));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{source} -> {destination}");
            assert_eq!(decide_move(source, destination, true, Some(&tag(AgentKind::GeminiCli))), NOT_OURS, "{source}");
            assert_eq!(decide_move(source, destination, true, None), NOT_OURS, "{source}");
        }
        assert_eq!(decide_move("/private/tmp/f", "/Users/e2/work/app/.gemini", false, Some(&script)), NOT_OURS);
        assert_eq!(decide_move("/Users/e2/work/app/.gemini-old", "/private/tmp/g", true, Some(&script)), NOT_OURS);
        assert_eq!(protected_for("/Users/e2/work/app/.gemini").what, "MCP or agent configuration");
        assert_eq!(secret("/Users/e2/work/app/.gemini"), None, "the folder is not itself a file to read");
    }

    /// On Linux a home, `/home/NAME` or `/root`, holds the same files a
    /// script may not read; Claude's desktop app's, under `~/Library`, is
    /// macOS's alone.
    #[test]
    fn linux_homes_hold_the_same_files_a_script_may_not_read() {
        let linux = |p| secret_on(Platform::Linux, p);
        for (path, want) in [
            ("/home/dev/.bash_history", HISTORY),
            ("/root/.zsh_history", HISTORY),
            ("/home/dev/.local/share/fish/fish_history", HISTORY),
            ("/home/dev/.python_history", COMMAND_HISTORY),
            ("/home/dev/.pgpass", SAVED_LOGIN),
            ("/home/dev/.claude.json", AGENT_CONFIG),
            ("/home/dev/.codex/config.toml", AGENT_CONFIG),
            ("/home/dev/work/app/.env", ENV),
            ("/home/dev/work/app/.mcp.json", AGENT_CONFIG),
            ("/home/dev/work/app/.npmrc", PROJECT_NPMRC),
        ] {
            assert_eq!(linux(path), Some(want), "{path}");
        }
        for path in [
            "/home/dev/.npmrc",
            "/root/.npmrc",
            "/home/dev/Library/Application Support/Claude/claude_desktop_config.json",
            "/Users/e2/.bash_history",
            "/home/.bash_history",
        ] {
            assert_eq!(linux(path), None, "{path}");
        }
        assert_eq!(secret_on(Platform::MacOs, "/home/dev/.bash_history"), None);
        assert_eq!(protected_at_on(Platform::Linux, "/home/dev/.zsh_sessions"), Some(HISTORY));
        assert_eq!(protected_at_on(Platform::Linux, "/home/dev/Library/Application Support/Claude"), None);
        let script = tag(AgentKind::InstallScript);
        let d = decide_open_on(Platform::Linux, "/home/dev/.bash_history", READ, Some(&script));
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)));
        assert_eq!(decide_open_on(Platform::Linux, "/home/dev/.bash_history", READ, None), NOT_OURS);
        assert_eq!(decide_move_on(Platform::Linux, "/home/dev/.local/share/fish", "/tmp/f", true, Some(&script)).would, Verdict::Deny);
        assert!(reads_secret_on(Platform::Linux, "/root/.pgpass", READ));
        assert!(moves_secret_on(Platform::Linux, "/tmp/x", "/root/.zsh_sessions", true));
        assert_eq!(protected_for_on(Platform::Linux, "/root/.pgpass"), SAVED_LOGIN);
    }

    /// Linux's own places for files the rule names, each from its maker's
    /// documents: zsh's new-user setup saves its history to
    /// `~/.histfile`, and Claude's desktop app keeps its configuration in
    /// `~/.config/Claude`, whose folder a script may not move. Neither
    /// is a place on macOS, where nothing changes.
    #[test]
    fn linux_has_places_of_its_own_for_zshs_history_and_claudes_desktop_app() {
        let script = tag(AgentKind::InstallScript);
        for (path, want) in [
            ("/home/dev/.histfile", HISTORY),
            ("/root/.histfile", HISTORY),
            ("/home/dev/.config/Claude/claude_desktop_config.json", AGENT_CONFIG),
        ] {
            assert_eq!(secret_on(Platform::Linux, path), Some(want), "{path}");
            let d = decide_open_on(Platform::Linux, path, READ, Some(&script));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{path}");
            assert_eq!(decide_open_on(Platform::Linux, path, READ, None), NOT_OURS, "{path}");
            assert_eq!(decide_open_on(Platform::Linux, path, READ, Some(&tag(AgentKind::ClaudeCode))), NOT_OURS, "{path}");
        }
        for path in ["/Users/e2/.histfile", "/Users/e2/.config/Claude/claude_desktop_config.json"] {
            assert_eq!(secret_on(Platform::MacOs, path), None, "macOS unchanged: {path}");
        }
        for path in ["/home/dev/work/.histfile", "/home/dev/.config/Claude/other.json", "/home/dev/.config/claude_desktop_config.json"] {
            assert_eq!(secret_on(Platform::Linux, path), None, "{path}");
        }
        assert_eq!(protected_at_on(Platform::Linux, "/home/dev/.config/Claude"), Some(AGENT_CONFIG));
        assert_eq!(protected_at_on(Platform::MacOs, "/Users/e2/.config/Claude"), None);
        assert!(moves_secret_on(Platform::Linux, "/home/dev/.config/Claude", "/tmp/c", true));
        assert!(!moves_secret_on(Platform::Linux, "/home/dev/.config", "/tmp/c", true), "R-006's, not this rule's");
    }

    /// The folders a walk of the homes goes into to find the files a home
    /// keeps at fixed places, as `guardd-linux` walks them at its start: a
    /// home, and each folder on the way to such a place, and no other.
    #[test]
    fn a_walk_of_the_homes_goes_only_where_they_keep_such_files() {
        for path in [
            "/home/dev",
            "/root",
            "/home/dev/.local",
            "/home/dev/.local/share",
            "/home/dev/.local/share/fish",
            "/home/dev/.zsh_sessions",
            "/home/dev/.codex",
            "/home/dev/.cursor",
            "/home/dev/.gemini",
            "/home/dev/.config",
            "/home/dev/.config/Claude",
            "/root/.codex",
        ] {
            assert!(walk_enters_on(Platform::Linux, path), "{path}");
        }
        for path in [
            "/home",
            "/home/dev/work",
            "/home/dev/.local/share/opencode",
            "/home/dev/.config/gh",
            "/home/dev/Library",
            "/home/dev/work/app/.cursor",
            "/tmp/x",
            "relative",
        ] {
            assert!(!walk_enters_on(Platform::Linux, path), "{path}");
        }
        for path in ["/Users/e2", "/Users/e2/Library", "/Users/e2/Library/Application Support", "/Users/e2/Library/Application Support/Claude", "/Users/e2/.codex"] {
            assert!(walk_enters_on(Platform::MacOs, path), "{path}");
        }
        assert!(!walk_enters_on(Platform::MacOs, "/Users/e2/.config/Claude"), "Linux's alone");
        // Every place a home keeps such a file at is in a folder it enters.
        for path in [
            "/home/dev/.bash_history",
            "/home/dev/.histfile",
            "/home/dev/.local/share/fish/fish_history",
            "/home/dev/.zsh_sessions/a.history",
            "/home/dev/.codex/config.toml",
            "/home/dev/.cursor/mcp.json",
            "/home/dev/.gemini/settings.json",
            "/home/dev/.config/Claude/claude_desktop_config.json",
            "/home/dev/.env",
            "/root/.vault-token",
        ] {
            assert!(secret_on(Platform::Linux, path).is_some(), "{path}");
            let folder = path.rsplit_once('/').map(|(f, _)| f).unwrap_or_default();
            assert!(walk_enters_on(Platform::Linux, folder), "{folder}");
        }
    }
}
