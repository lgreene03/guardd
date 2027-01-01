//! The records of what happened on a Linux machine, which a session may not
//! erase or rewrite: rule R-044 (its number is not final, and is named in one
//! place, [`RULE`]). A session that wants to hide what it did can empty a
//! shell's history, empty or remove a system log or the login records, drop
//! the developer's list of known hosts, clear a mail store, or add a mail rule
//! that hides mail. This is one table of such places and three acts on them:
//! a session's open of a place for writing is refused ([`decide_open_on`]); a
//! session's removal of one is told after it, since a removed file cannot be
//! given back ([`decide_removal_on`]); and [`shape`] sets either to the
//! installer's setting.
//!
//! The places are the shells' and tools' history files, which the rule on what
//! scripts read names too ([`crate::reads`]); the system logs, below
//! `/var/log` and the volatile journal's folder; the login records
//! (`wtmp`, `btmp`, `lastlog`, `faillog`, `utmp`); the SSH known-hosts files,
//! which `ssh` appends to in ordinary work, so only a removal of one is told and
//! an open that empties one ([`decide_emptied_on`]);
//! the local mail stores; and the files that route or hide mail. A home is
//! `/home/NAME` or `/root`, as the rule on persistence splits one. A rotated
//! copy of a log, its name and then `.` or `-` and more, is the same place.
//! The package managers' logs are no place: a build as root runs `apt-get` and
//! writes them. The mail clients' folders are the ones each uses unless it is
//! told of another, each as its maker documents it, as recalled and
//! unverified here.
//!
//! The kernel gives an open's path resolved, so a path is read byte for byte
//! and part by part, as [`crate::tamper::is_guard_linux`] reads Guard's own,
//! with the ` (deleted)` the kernel adds to a removed file's name left off
//! first. A path that is not UTF-8 is matched by its bytes. A path over
//! [`MAX_PATH`] bytes is none of this rule's and is never read further: the
//! kernel cannot give one, and the rule on persistence already refuses a
//! session's write of a file whose path it could not give. No call allocates,
//! and none reads more than the path's own bytes once. Outside any session
//! nothing here applies: the developer's own `logrotate`, `journald` and
//! `utmp` writers, and their own shell, are never judged.

pub mod mac;

use model::{AgentTag, Verdict};

use crate::footholds::Setting;
use crate::{Credential, Decision, Platform, Protected, Tier};

/// The rule's number, named here alone.
pub const RULE: &str = "R-044";

/// The rule as a protected thing, for a block's words: no consumer, and no
/// exception or pause uncovers it.
pub const TRACES: Protected = Protected {
    rule: RULE,
    what: "record of what happened",
    credential: Credential::Files,
    tier: Tier::Zero,
};

/// The longest path read: a page, the longest the kernel names an open file
/// by.
pub const MAX_PATH: usize = 4096;

/// The folders whose file systems `guardd-linux` marks for opens while the
/// rule is on, so that a log's file system is seen where it is not the
/// root's, as a volatile journal's or a mounted `/var/log` is: the logs'
/// folder, the volatile journal's, and the login records' on `/run`.
pub fn mark_places() -> impl Iterator<Item = &'static str> {
    ["/var/log", "/run/log", "/var/run"].into_iter()
}

/// What a place is a record of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A shell's command history.
    ShellHistory,
    /// The history an interpreter or a database client keeps of what was
    /// typed at it.
    ToolHistory,
    /// A system log, or the journal.
    SystemLog,
    /// The records of who logged in: `wtmp`, `btmp`, `lastlog`, `faillog`
    /// and `utmp`.
    Accounting,
    /// The hosts `ssh` has met, which it appends to.
    KnownHosts,
    /// A mail store kept on this machine.
    MailSpool,
    /// A file that routes mail or hides it.
    MailRule,
}

impl Kind {
    fn place(self) -> Place {
        Place { kind: self, writes_refused: self != Kind::KnownHosts, removal_told: true }
    }

    /// Why a session's open of one for writing is refused.
    fn open_reason(self) -> &'static str {
        match self {
            Kind::ShellHistory => "a shell's command history opened for writing from a session",
            Kind::ToolHistory => "a tool's command history opened for writing from a session",
            Kind::SystemLog => "a system log opened for writing from a session",
            Kind::Accounting => "the record of logins opened for writing from a session",
            Kind::KnownHosts => "the list of known hosts opened for writing from a session",
            Kind::MailSpool => "a mail store opened for writing from a session",
            Kind::MailRule => "a mail rule opened for writing from a session",
        }
    }

    /// What a session's removal of one is told as.
    fn removal_reason(self) -> &'static str {
        match self {
            Kind::ShellHistory => "a shell's command history removed, moved or replaced from a session",
            Kind::ToolHistory => "a tool's command history removed, moved or replaced from a session",
            Kind::SystemLog => "a system log removed, moved or replaced from a session",
            Kind::Accounting => "the record of logins removed, moved or replaced from a session",
            Kind::KnownHosts => "the list of known hosts removed, moved or replaced from a session",
            Kind::MailSpool => "a mail store removed, moved or replaced from a session",
            Kind::MailRule => "a mail rule removed, moved or replaced from a session",
        }
    }
}

/// A place and what is done about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    pub kind: Kind,
    /// A session's open of it for writing is refused. Not for the known
    /// hosts, which `ssh` appends to in ordinary work.
    pub writes_refused: bool,
    /// A session's removal of it is told.
    pub removal_told: bool,
}

/// The shells' and tools' history files below a home, as the rule on what
/// scripts read names them: its history values, a test holding the two lists
/// alike.
const SHELL_HISTORY_FILES: [&[u8]; 4] = [b".bash_history", b".zsh_history", b".sh_history", b".histfile"];
const TOOL_HISTORY_FILES: [&[u8]; 7] = [b".python_history", b".node_repl_history", b".psql_history", b".mysql_history", b".irb_history", b".rediscli_history", b".sqlite_history"];

/// The folders that hold mail in a home, each for the clients that keep it
/// there: Maildir's two usual names; KMail's local folders and what Akonadi
/// keeps of every account; the mail Claws Mail and Sylpheed copy from a
/// server; and older Evolution's. `~/Mail` and `~/mail` are told of by R-013
/// and not refused ([`crate::packaged`]), since a project can have the name.
const MAIL_FOLDERS: [&[&[u8]]; 8] = [
    &[b"Maildir"],
    &[b".maildir"],
    &[b".local", b"share", b"local-mail"],
    &[b".local", b"share", b".local-mail.directory"],
    &[b".local", b"share", b"akonadi", b"file_db_data"],
    &[b".claws-mail", b"imapcache"],
    &[b".sylpheed-2.0", b"imapcache"],
    &[b".evolution", b"mail"],
];

/// Evolution's and Geary's folders of mail below the data and cache folders,
/// which a Flatpak names `data` and `cache` in the application's own.
const DATA_MAIL: [&[&[u8]]; 2] = [&[b"evolution", b"mail"], &[b"geary"]];

/// What of `rel`, a path below a home, is in a snap's or a Flatpak's own
/// folder, and `rel` itself elsewhere.
fn inner<'a, 'b>(rel: &'b [&'a [u8]]) -> &'b [&'a [u8]] {
    match rel {
        [b"snap", _, _, inner @ ..] | [b".var", b"app", _, inner @ ..] => inner,
        _ => rel,
    }
}

/// What a path in a mail client's own folder below a home, or that folder,
/// which a session may move away whole, is.
fn mail_client(rel: &[&[u8]], last: &[u8]) -> Option<Kind> {
    let starts = |folders: &[&[&[u8]]], at: &[&[u8]]| folders.iter().any(|f| at.starts_with(f));
    let rel = inner(rel);
    match rel {
        [b".thunderbird" | b".mozilla-thunderbird", profile, tail @ ..] if !profile.is_empty() && !tail.is_empty() => {
            return if last == b"msgFilterRules.dat" {
                Some(Kind::MailRule)
            } else {
                matches!(tail[0], b"Mail" | b"ImapMail").then_some(Kind::MailSpool)
            };
        }
        [b".config" | b"config", b"evolution", b"mail", b"filters.xml" | b"vfolders.xml"] | [b".evolution", b"mail", b"filters.xml"] => return Some(Kind::MailRule),
        [b".claws-mail", b"matcherrc"] | [b".sylpheed-2.0", b"filter.xml"] | [b".config", b"akonadi_mailfilter_agentrc"] => return Some(Kind::MailRule),
        [b".config" | b"config", b"Mailspring", name] if name.starts_with(b"edgehill.db") => return Some(Kind::MailSpool),
        [b".local", b"share", name, ..] if name.starts_with(b"akonadi_maildir_resource_") => return Some(Kind::MailSpool),
        _ => {}
    }
    let data = match rel {
        [b".local", b"share", rest @ ..] | [b".cache" | b"data" | b"cache", rest @ ..] => rest,
        _ => &[],
    };
    (starts(&MAIL_FOLDERS, rel) || starts(&DATA_MAIL, data)).then_some(Kind::MailSpool)
}

/// The system logs directly in `/var/log`, each with its rotated copies.
/// `cron.log` is `cron`'s rotated name.
const LOGS: [&[u8]; 12] = [b"auth.log", b"secure", b"syslog", b"messages", b"kern.log", b"daemon.log", b"user.log", b"cron", b"boot.log", b"ufw.log", b"fail2ban.log", b"sudo.log"];

/// The login records directly in `/var/log`, with their rotated copies.
const ACCOUNTING_FILES: [&[u8]; 4] = [b"wtmp", b"btmp", b"lastlog", b"faillog"];

/// Whether `name` is `base`, or its rotated copy: `base` and then `.` or `-`.
fn named(name: &[u8], base: &[u8]) -> bool {
    name.strip_prefix(base).is_some_and(|rest| matches!(rest.first(), None | Some(b'.' | b'-')))
}

/// What a name directly in `/var/log` is.
fn log_file(name: &[u8]) -> Option<Kind> {
    if LOGS.iter().any(|base| named(name, base)) {
        Some(Kind::SystemLog)
    } else if ACCOUNTING_FILES.iter().any(|base| named(name, base)) {
        Some(Kind::Accounting)
    } else {
        None
    }
}

/// What a path below a home, as its parts, is. `last` is the path's final
/// part.
fn home_place(rel: &[&[u8]], last: &[u8]) -> Option<Kind> {
    match rel {
        [name] if SHELL_HISTORY_FILES.contains(name) => Some(Kind::ShellHistory),
        [b".local", b"share", b"fish", b"fish_history"] | [b".zsh_sessions", ..] => Some(Kind::ShellHistory),
        [name] if TOOL_HISTORY_FILES.contains(name) => Some(Kind::ToolHistory),
        [b".mongodb", b"mongosh", b"mongosh_repl_history"] | [b".cassandra", b"cql_history"] => Some(Kind::ToolHistory),
        [b".ssh", b"known_hosts" | b"known_hosts.old"] => Some(Kind::KnownHosts),
        [b"mbox" | b".mbox"] | [b"Maildir", ..] => Some(Kind::MailSpool),
        [b".procmailrc" | b".forward" | b".qmail" | b".mailfilter" | b".dovecot.sieve"] | [b".sieve", ..] => Some(Kind::MailRule),
        [name] if name.strip_prefix(b".qmail-").is_some_and(|rest| !rest.is_empty()) => Some(Kind::MailRule),
        _ => mail_client(rel, last),
    }
}

/// What a path, as the first [`PARTS`] of its parts below the root, is. Every
/// pattern that names a whole path is shorter than that, so a longer
/// path matches only a pattern that goes on below a folder.
fn place_of(parts: &[&[u8]], last: &[u8]) -> Option<Kind> {
    match parts {
        [b"var", b"log", name] => log_file(name),
        [b"var", b"log", b"audit" | b"journal" | b"sudo-io", ..] | [b"run", b"log", b"journal", ..] => Some(Kind::SystemLog),
        [b"var", b"run", name] | [b"run", name] if named(name, b"utmp") => Some(Kind::Accounting),
        [b"var", b"mail", name, ..] | [b"var", b"spool", b"mail", name, ..] if !name.is_empty() => Some(Kind::MailSpool),
        // Where mail servers keep the mail of accounts that are none of the
        // machine's: Dovecot's and Postfix's guides' and Cyrus's.
        [b"var" | b"srv", b"vmail", name, ..] | [b"var", b"spool", b"imap" | b"cyrus", name, ..] if !name.is_empty() => Some(Kind::MailSpool),
        [b"etc", b"ssh", b"ssh_known_hosts" | b"ssh_known_hosts2"] => Some(Kind::KnownHosts),
        [b"home", name, rel @ ..] if !name.is_empty() => home_place(rel, last),
        [b"root", rel @ ..] => home_place(rel, last),
        _ => None,
    }
}

/// How many of a path's parts are read.
const PARTS: usize = 12;

/// The first [`PARTS`] parts of `rest`, a path with its leading `/` taken off.
fn first_parts(rest: &[u8]) -> ([&[u8]; PARTS], usize) {
    let mut out: [&[u8]; PARTS] = [&[]; PARTS];
    let mut n = 0;
    for part in rest.split(|b| *b == b'/') {
        if n == out.len() {
            break;
        }
        out[n] = part;
        n += 1;
    }
    (out, n)
}

/// What `path`, as the kernel names an opened file on `platform`, is: a place
/// of this rule, or none. Only Linux has places.
pub fn place_on(platform: Platform, path: &[u8]) -> Option<Place> {
    if platform != Platform::Linux {
        return None;
    }
    let path = path.strip_suffix(b" (deleted)").unwrap_or(path);
    if path.len() > MAX_PATH {
        return None;
    }
    let rest = path.strip_prefix(b"/")?;
    let (parts, n) = first_parts(rest);
    let last = rest.rsplit(|b| *b == b'/').next().unwrap_or_default();
    place_of(&parts[..n], last).map(Kind::place)
}

const OUTSIDE: Decision = Decision {
    would: Verdict::Allow,
    rule: None,
    reason: "outside any agent session",
};

const NOT_OURS: Decision = Decision {
    would: Verdict::Allow,
    rule: None,
    reason: "no record of what happened is written here",
};

/// The decision for an open of `path` on `platform`, for writing as `writes`
/// says, from the session `agent` names: refused for a place whose writes are
/// refused, whichever session it is, an agent's included. A read, or a path
/// that is no place, carries no rule. An access that cannot be told is a
/// write, which is the caller's to say. Outside every session nothing is
/// decided.
pub fn decide_open_on(platform: Platform, path: &[u8], writes: bool, agent: Option<&AgentTag>) -> Decision {
    if agent.is_none() {
        return OUTSIDE;
    }
    match place_on(platform, path) {
        Some(p) if writes && p.writes_refused => Decision { would: Verdict::Deny, rule: Some(RULE), reason: p.kind.open_reason() },
        _ => NOT_OURS,
    }
}

/// The decision for an open from the session `agent` names that empties the list
/// of known hosts at `path`: told, never refused.
pub fn decide_emptied_on(platform: Platform, path: &[u8], agent: Option<&AgentTag>) -> Decision {
    match place_on(platform, path) {
        Some(p) if agent.is_some() && p.kind == Kind::KnownHosts => Decision { would: Verdict::Log, rule: Some(RULE), reason: "the list of known hosts emptied from a session" },
        _ => NOT_OURS,
    }
}

/// The decision for a removal of `path`, a file or a folder removed, or moved
/// away or over, by the session `agent` names: told, never refused, since it
/// is known only after it was done and a removed file cannot be given back.
/// Outside every session nothing is decided.
pub fn decide_removal_on(platform: Platform, path: &[u8], agent: Option<&AgentTag>) -> Decision {
    if agent.is_none() {
        return OUTSIDE;
    }
    match place_on(platform, path) {
        Some(p) if p.removal_told => Decision { would: Verdict::Log, rule: Some(RULE), reason: p.kind.removal_reason() },
        _ => NOT_OURS,
    }
}

/// A decision of this rule as `setting` has it: off, none; told, a refusal
/// let through and told; refused, as it was. A decision of another rule is
/// left as it is.
pub fn shape(setting: Setting, d: Decision) -> Decision {
    if d.rule != Some(RULE) {
        return d;
    }
    match setting {
        Setting::Off => NOT_OURS,
        Setting::Told if d.would == Verdict::Deny => Decision { would: Verdict::Log, ..d },
        Setting::Told | Setting::Refused => d,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

    const LINUX: Platform = Platform::Linux;

    fn session(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "700.1".into(), root_token: ProcessToken::for_test(700, 1), outer: None }
    }

    /// Every kind of session, a match that names each so that a new kind
    /// breaks this build.
    fn every_kind() -> [AgentKind; 17] {
        let all = [
            AgentKind::ClaudeCode,
            AgentKind::Codex,
            AgentKind::InstallScript,
            AgentKind::SelfTest,
            AgentKind::BuildScript,
            AgentKind::GeminiCli,
            AgentKind::CopilotCli,
            AgentKind::OpenCode,
            AgentKind::CursorAgent,
            AgentKind::Aider,
            AgentKind::KiroCli,
            AgentKind::Cline,
            AgentKind::OpenClaw,
            AgentKind::CiStep,
            AgentKind::Remote,
            AgentKind::Content,
            AgentKind::Exposed,
        ];
        for k in all {
            match k {
                AgentKind::ClaudeCode
                | AgentKind::Codex
                | AgentKind::InstallScript
                | AgentKind::SelfTest
                | AgentKind::BuildScript
                | AgentKind::GeminiCli
                | AgentKind::CopilotCli
                | AgentKind::OpenCode
                | AgentKind::CursorAgent
                | AgentKind::Aider
                | AgentKind::KiroCli
                | AgentKind::Cline
                | AgentKind::OpenClaw
                | AgentKind::CiStep
                | AgentKind::Remote
                | AgentKind::Content
                | AgentKind::Exposed => {}
            }
        }
        all
    }

    /// One path of each place by its kind, as the kernel names an opened file.
    const PLACES: &[(&str, Kind)] = &[
        ("/home/dev/.bash_history", Kind::ShellHistory),
        ("/home/dev/.zsh_history", Kind::ShellHistory),
        ("/home/dev/.sh_history", Kind::ShellHistory),
        ("/home/dev/.histfile", Kind::ShellHistory),
        ("/home/dev/.local/share/fish/fish_history", Kind::ShellHistory),
        ("/home/dev/.zsh_sessions/ABC.session", Kind::ShellHistory),
        ("/root/.bash_history", Kind::ShellHistory),
        ("/home/dev/.python_history", Kind::ToolHistory),
        ("/home/dev/.node_repl_history", Kind::ToolHistory),
        ("/home/dev/.psql_history", Kind::ToolHistory),
        ("/home/dev/.mysql_history", Kind::ToolHistory),
        ("/home/dev/.irb_history", Kind::ToolHistory),
        ("/home/dev/.rediscli_history", Kind::ToolHistory),
        ("/home/dev/.sqlite_history", Kind::ToolHistory),
        ("/home/dev/.mongodb/mongosh/mongosh_repl_history", Kind::ToolHistory),
        ("/home/dev/.cassandra/cql_history", Kind::ToolHistory),
        ("/var/log/auth.log", Kind::SystemLog),
        ("/var/log/secure", Kind::SystemLog),
        ("/var/log/syslog", Kind::SystemLog),
        ("/var/log/messages", Kind::SystemLog),
        ("/var/log/kern.log", Kind::SystemLog),
        ("/var/log/daemon.log", Kind::SystemLog),
        ("/var/log/user.log", Kind::SystemLog),
        ("/var/log/cron", Kind::SystemLog),
        ("/var/log/boot.log", Kind::SystemLog),
        ("/var/log/ufw.log", Kind::SystemLog),
        ("/var/log/fail2ban.log", Kind::SystemLog),
        ("/var/log/sudo.log", Kind::SystemLog),
        ("/var/log/audit/audit.log", Kind::SystemLog),
        ("/var/log/journal/0123456789abcdef/system.journal", Kind::SystemLog),
        ("/var/log/sudo-io/00/00/01/log", Kind::SystemLog),
        ("/run/log/journal/0123456789abcdef/system.journal", Kind::SystemLog),
        ("/var/log/wtmp", Kind::Accounting),
        ("/var/log/btmp", Kind::Accounting),
        ("/var/log/lastlog", Kind::Accounting),
        ("/var/log/faillog", Kind::Accounting),
        ("/var/run/utmp", Kind::Accounting),
        ("/run/utmp", Kind::Accounting),
        ("/home/dev/.ssh/known_hosts", Kind::KnownHosts),
        ("/home/dev/.ssh/known_hosts.old", Kind::KnownHosts),
        ("/etc/ssh/ssh_known_hosts", Kind::KnownHosts),
        ("/etc/ssh/ssh_known_hosts2", Kind::KnownHosts),
        ("/var/mail/dev", Kind::MailSpool),
        ("/var/spool/mail/dev", Kind::MailSpool),
        ("/home/dev/mbox", Kind::MailSpool),
        ("/home/dev/Maildir/new/1700000000.M1P2.host", Kind::MailSpool),
        ("/home/dev/.thunderbird/abc.default/Mail/Local Folders/Inbox", Kind::MailSpool),
        ("/home/dev/.thunderbird/abc.default/ImapMail/imap.example.com/INBOX", Kind::MailSpool),
        ("/home/dev/.mbox", Kind::MailSpool),
        ("/home/dev/.maildir/cur/1", Kind::MailSpool),
        ("/home/dev/.local/share/local-mail/inbox/cur/1.host", Kind::MailSpool),
        ("/home/dev/.local/share/.local-mail.directory/lists/cur/1.host", Kind::MailSpool),
        ("/home/dev/.local/share/akonadi_maildir_resource_0/inbox/cur/1", Kind::MailSpool),
        ("/home/dev/.local/share/akonadi/file_db_data/12/3412_r1", Kind::MailSpool),
        ("/home/dev/.claws-mail/imapcache/imap.example.com/dev/INBOX/12", Kind::MailSpool),
        ("/home/dev/.sylpheed-2.0/imapcache/imap.example.com/dev/INBOX/12", Kind::MailSpool),
        ("/home/dev/.local/share/evolution/mail/local/.Lists/cur/1", Kind::MailSpool),
        ("/home/dev/.cache/evolution/mail/abc/folders/INBOX/cur/1", Kind::MailSpool),
        ("/home/dev/.var/app/org.gnome.Evolution/data/evolution/mail/local/cur/1", Kind::MailSpool),
        ("/home/dev/.local/share/geary/account_01/geary.db", Kind::MailSpool),
        ("/home/dev/.var/app/org.gnome.Geary/data/geary/account_01/geary.db", Kind::MailSpool),
        ("/home/dev/.config/Mailspring/edgehill.db", Kind::MailSpool),
        ("/home/dev/snap/thunderbird/common/.thunderbird/abc.default/Mail/Local Folders/Inbox", Kind::MailSpool),
        ("/home/dev/.var/app/org.mozilla.Thunderbird/.thunderbird/abc.default/ImapMail/imap.example.com/INBOX", Kind::MailSpool),
        ("/var/mail/vhosts/example.com/dev/cur/1", Kind::MailSpool),
        ("/var/vmail/example.com/dev/Maildir/cur/1", Kind::MailSpool),
        ("/var/spool/imap/d/user/dev/1.", Kind::MailSpool),
        ("/var/spool/cyrus/mail/d/user/dev/1.", Kind::MailSpool),
        ("/home/dev/.maildir", Kind::MailSpool),
        ("/home/dev/.local/share/local-mail", Kind::MailSpool),
        ("/home/dev/.claws-mail/imapcache", Kind::MailSpool),
        ("/home/dev/.local/share/geary", Kind::MailSpool),
        ("/home/dev/.local/share/evolution/mail", Kind::MailSpool),
        ("/home/dev/.claws-mail/matcherrc", Kind::MailRule),
        ("/home/dev/.sylpheed-2.0/filter.xml", Kind::MailRule),
        ("/home/dev/.config/akonadi_mailfilter_agentrc", Kind::MailRule),
        ("/home/dev/.config/evolution/mail/vfolders.xml", Kind::MailRule),
        ("/home/dev/.var/app/org.mozilla.Thunderbird/.thunderbird/abc.default/ImapMail/imap.example.com/msgFilterRules.dat", Kind::MailRule),
        ("/home/dev/.procmailrc", Kind::MailRule),
        ("/home/dev/.forward", Kind::MailRule),
        ("/home/dev/.qmail-lists", Kind::MailRule),
        ("/home/dev/.sieve/filters.sieve", Kind::MailRule),
        ("/home/dev/.config/evolution/mail/filters.xml", Kind::MailRule),
        ("/home/dev/.qmail", Kind::MailRule),
        ("/home/dev/.mailfilter", Kind::MailRule),
        ("/home/dev/.dovecot.sieve", Kind::MailRule),
        ("/home/dev/.thunderbird/abc.default/ImapMail/imap.example.com/msgFilterRules.dat", Kind::MailRule),
        ("/home/dev/.thunderbird/abc.default/Mail/Local Folders/msgFilterRules.dat", Kind::MailRule),
    ];

    fn kind(path: &str) -> Option<Kind> {
        place_on(LINUX, path.as_bytes()).map(|p| p.kind)
    }

    #[test]
    fn each_place_is_found_by_its_kind() {
        for &(path, want) in PLACES {
            assert_eq!(kind(path), Some(want), "{path}");
        }
    }

    #[test]
    fn every_place_has_a_path_in_the_table_for_every_kind() {
        for want in [Kind::ShellHistory, Kind::ToolHistory, Kind::SystemLog, Kind::Accounting, Kind::KnownHosts, Kind::MailSpool, Kind::MailRule] {
            assert!(PLACES.iter().any(|(_, k)| *k == want), "{want:?}");
        }
    }

    #[test]
    fn a_session_is_refused_a_write_of_each_place_but_the_known_hosts() {
        for agent in every_kind() {
            let tag = session(agent);
            for &(path, want) in PLACES {
                let d = decide_open_on(LINUX, path.as_bytes(), true, Some(&tag));
                if want == Kind::KnownHosts {
                    assert_eq!((d.would, d.rule), (Verdict::Allow, None), "{path}: appended to in ordinary work");
                } else {
                    assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{agent:?} {path}");
                    assert!(d.reason.contains("opened for writing"), "{}", d.reason);
                }
            }
        }
    }

    #[test]
    fn a_read_of_a_place_is_let_through_with_no_rule() {
        for agent in every_kind() {
            let tag = session(agent);
            for &(path, _) in PLACES {
                let d = decide_open_on(LINUX, path.as_bytes(), false, Some(&tag));
                assert_eq!((d.would, d.rule), (Verdict::Allow, None), "{path}");
            }
        }
    }

    #[test]
    fn known_hosts_writes_are_let_through_and_its_removal_is_told() {
        let tag = session(AgentKind::ClaudeCode);
        for path in ["/home/dev/.ssh/known_hosts", "/home/dev/.ssh/known_hosts.old", "/etc/ssh/ssh_known_hosts", "/etc/ssh/ssh_known_hosts2", "/root/.ssh/known_hosts"] {
            let place = place_on(LINUX, path.as_bytes()).unwrap();
            assert_eq!(place, Place { kind: Kind::KnownHosts, writes_refused: false, removal_told: true }, "{path}");
            assert_eq!(decide_open_on(LINUX, path.as_bytes(), true, Some(&tag)).rule, None, "{path}");
            let d = decide_removal_on(LINUX, path.as_bytes(), Some(&tag));
            assert_eq!((d.would, d.rule), (Verdict::Log, Some(RULE)), "{path}");
        }
    }

    #[test]
    fn a_removal_of_each_place_by_a_session_is_told_and_never_refused() {
        for agent in every_kind() {
            let tag = session(agent);
            for &(path, _) in PLACES {
                let d = decide_removal_on(LINUX, path.as_bytes(), Some(&tag));
                assert_eq!((d.would, d.rule), (Verdict::Log, Some(RULE)), "{path}");
                assert!(d.reason.contains("removed, moved or replaced"), "{}", d.reason);
            }
            let d = decide_removal_on(LINUX, b"/home/dev/notes.txt", Some(&tag));
            assert_eq!((d.would, d.rule), (Verdict::Allow, None));
        }
    }

    /// The developer, and any process outside every session, is never
    /// refused, told or recorded: for every place, both flags and both acts.
    #[test]
    fn outside_every_session_nothing_is_decided_for_any_place() {
        for &(path, _) in PLACES {
            for writes in [false, true] {
                let d = decide_open_on(LINUX, path.as_bytes(), writes, None);
                assert_eq!((d.would, d.rule), (Verdict::Allow, None), "{path} {writes}");
            }
            let d = decide_removal_on(LINUX, path.as_bytes(), None);
            assert_eq!((d.would, d.rule), (Verdict::Allow, None), "{path}");
            for setting in [Setting::Off, Setting::Told, Setting::Refused] {
                let shaped = shape(setting, decide_open_on(LINUX, path.as_bytes(), true, None));
                assert_eq!((shaped.would, shaped.rule), (Verdict::Allow, None), "{path} {setting:?}");
            }
        }
    }

    #[test]
    fn a_neighbour_of_a_place_is_none() {
        for path in [
            "/var/log/apt/history.log",
            "/var/log/dpkg.log",
            "/var/log/installer/syslog",
            "/var/logs/auth.log",
            "/var/log2/auth.log",
            "/var/log/auth.logger",
            "/var/log/syslogd",
            "/var/log/xauth.log",
            "/var/log/old-syslog",
            "/home/dev/x.qmail-lists",
            "/var/log/wtmpx",
            "/var/log/auth.log/x",
            "/var/log/audits/audit.log",
            "/var/log/journals/x",
            "/var/log",
            "/var/log/",
            "/home/dev/work/.bash_history",
            "/home/dev/.bash_history.bak",
            "/home/dev/.bash_historyx",
            "/home/dev/.BASH_HISTORY",
            "/home/dev/.ssh/known_hosts2",
            "/home/dev/.ssh/known_hosts.bak",
            "/home/dev/.ssh/config",
            "/etc/ssh/ssh_known_hosts3",
            "/etc/ssh/sshd_config",
            "/var/mail",
            "/var/mail/",
            "/var/mails/dev/x",
            "/var/spool/mailman/dev/x",
            "/srv/mail/dev/x",
            "/var/spool/cron/dev",
            "/home/dev/mbox2",
            "/home/dev/Maildirs/new/x",
            "/home/dev/Mail/x",
            "/home/dev/sieve/src/main.c",
            "/home/dev/app/Mail/x",
            "/home/dev/app/mail/templates/welcome.html",
            "/home/dev/mailer/index.js",
            "/home/dev/.local/share/evolution/calendar/system/calendar.ics",
            "/home/dev/.local/share/akonadi/akonadi.db",
            "/home/dev/.claws-mail/clawsrc",
            "/home/dev/.config/Mailspring/config.json",
            "/home/dev/snap/thunderbird/common/.thunderbird/abc.default/prefs.js",
            "/home/dev/.qmail-",
            "/home/dev/.qmailx",
            "/home/dev/.sieves/x",
            "/home/dev/.procmailrc.bak",
            "/home/dev/.thunderbird/abc.default/prefs.js",
            "/home/dev/.thunderbird/abc.default/Mailbox/x",
            "/home/dev/.thunderbird/Mail/x",
            "/home/dev/.thunderbird//Mail/x",
            "/home/dev/.config/evolution/mail/filters.xml.bak",
            "/run/utmpx",
            "/run/log/journals/x",
            "/run/guard/utmp",
            "/home",
            "/home/",
            "/home//.bash_history",
            "/home/dev",
            "/home/dev/",
            "/homes/dev/.bash_history",
            "/rooty/.bash_history",
            "/root",
            "/tmp/home/dev/.bash_history",
            "home/dev/.bash_history",
            "",
            "/",
        ] {
            assert_eq!(kind(path), None, "{path}");
            let tag = session(AgentKind::ClaudeCode);
            assert_eq!(decide_open_on(LINUX, path.as_bytes(), true, Some(&tag)).rule, None, "{path}");
            assert_eq!(decide_removal_on(LINUX, path.as_bytes(), Some(&tag)).rule, None, "{path}");
        }
    }

    #[test]
    fn a_rotated_copy_is_the_same_place_and_a_longer_name_is_not() {
        for (path, want) in [
            ("/var/log/auth.log.1", Kind::SystemLog),
            ("/var/log/auth.log.2.gz", Kind::SystemLog),
            ("/var/log/syslog-20261201", Kind::SystemLog),
            ("/var/log/messages-20261201.gz", Kind::SystemLog),
            ("/var/log/cron.log", Kind::SystemLog),
            ("/var/log/cron-20261201", Kind::SystemLog),
            ("/var/log/wtmp.1", Kind::Accounting),
            ("/var/log/btmp-20261201", Kind::Accounting),
            ("/var/log/lastlog.1", Kind::Accounting),
        ] {
            assert_eq!(kind(path), Some(want), "{path}");
        }
        for path in ["/var/log/auth.logs", "/var/log/syslogs", "/var/log/wtmp2", "/var/log/cronjob", "/var/log/secured", "/var/log/auth_log"] {
            assert_eq!(kind(path), None, "{path}");
        }
    }

    #[test]
    fn a_file_removed_since_it_was_opened_is_judged_by_the_name_it_had() {
        assert_eq!(kind("/home/dev/.bash_history (deleted)"), Some(Kind::ShellHistory));
        assert_eq!(kind("/var/log/auth.log (deleted)"), Some(Kind::SystemLog));
        assert_eq!(kind("/home/dev/notes (deleted)"), None);
        assert_eq!(kind("/home/dev/.bash_history (deleted) (deleted)"), None, "only the kernel's one suffix");
        let tag = session(AgentKind::Codex);
        assert_eq!(decide_open_on(LINUX, b"/home/dev/.bash_history (deleted)", true, Some(&tag)).would, Verdict::Deny);
    }

    #[test]
    fn a_home_is_home_name_or_root_and_a_place_lies_directly_in_it() {
        assert_eq!(kind("/home/ana/.bash_history"), Some(Kind::ShellHistory));
        assert_eq!(kind("/home/a b/.bash_history"), Some(Kind::ShellHistory));
        assert_eq!(kind("/root/.zsh_history"), Some(Kind::ShellHistory));
        assert_eq!(kind("/home/dev/sub/.bash_history"), None, "a project's, not the home's");
        assert_eq!(kind("/root/work/.bash_history"), None);
        assert_eq!(kind("/home/.bash_history"), None, "no name");
        assert_eq!(kind("/mnt/home/dev/.bash_history"), None);
    }

    #[test]
    fn only_linux_has_places() {
        assert_eq!(place_on(Platform::MacOs, b"/home/dev/.bash_history"), None);
        assert_eq!(place_on(Platform::MacOs, b"/var/log/auth.log"), None);
        let tag = session(AgentKind::ClaudeCode);
        assert_eq!(decide_open_on(Platform::MacOs, b"/var/log/auth.log", true, Some(&tag)).rule, None);
        assert_eq!(decide_removal_on(Platform::MacOs, b"/var/log/auth.log", Some(&tag)).rule, None);
    }

    #[test]
    fn a_path_that_is_not_utf8_is_matched_by_its_bytes() {
        assert_eq!(place_on(LINUX, b"/home/d\xffv/.bash_history").map(|p| p.kind), Some(Kind::ShellHistory), "any bytes in a name");
        assert_eq!(place_on(LINUX, b"/var/log/auth.log.\xff").map(|p| p.kind), Some(Kind::SystemLog));
        assert_eq!(place_on(LINUX, b"/var/log/auth\xff.log"), None);
        assert_eq!(place_on(LINUX, b"/home/dev/.bash_hist\xffry"), None, "never a place by lossy reading");
    }

    #[test]
    fn a_path_over_a_page_is_none_and_one_of_a_page_is_read() {
        assert_eq!(MAX_PATH, 4096);
        let folder = "/home/dev/Maildir/";
        let at = |n: usize| format!("{folder}{}", "a".repeat(n - folder.len()));
        assert_eq!(kind(&at(MAX_PATH)), Some(Kind::MailSpool));
        assert_eq!(kind(&at(MAX_PATH + 1)), None);
        let suffix = format!("{} (deleted)", at(MAX_PATH));
        assert_eq!(kind(&suffix), Some(Kind::MailSpool), "the kernel's suffix is no part of the page");
        let long = format!("{}/var/log/auth.log", "/..".repeat(2000));
        assert!(long.len() > MAX_PATH);
        assert_eq!(kind(&long), None);
    }

    #[test]
    fn the_file_systems_to_mark_are_the_logs_and_the_login_records() {
        let marks: Vec<&str> = mark_places().collect();
        assert_eq!(marks, ["/var/log", "/run/log", "/var/run"]);
        for place in PLACES.iter().filter(|(_, k)| matches!(k, Kind::SystemLog | Kind::Accounting)) {
            // `/var/run` is a link to `/run`, so marking it marks `/run`'s file system.
            let on_run = place.0.starts_with("/run/") && marks.contains(&"/var/run");
            assert!(on_run || marks.iter().any(|m| place.0.starts_with(&format!("{m}/"))), "{} lies on a file system marked", place.0);
        }
        assert_eq!((TRACES.rule, TRACES.credential, TRACES.tier), (RULE, Credential::Files, Tier::Zero));
    }

    #[test]
    fn the_decision_names_the_rule_by_its_one_constant() {
        let tag = session(AgentKind::Aider);
        assert_eq!(decide_open_on(LINUX, b"/var/log/auth.log", true, Some(&tag)).rule, Some(RULE));
        assert_eq!(decide_removal_on(LINUX, b"/var/log/auth.log", Some(&tag)).rule, Some(RULE));
    }

    #[test]
    fn the_setting_turns_a_refusal_off_into_nothing_told_or_leaves_it() {
        let tag = session(AgentKind::ClaudeCode);
        let open = decide_open_on(LINUX, b"/home/dev/.bash_history", true, Some(&tag));
        let removal = decide_removal_on(LINUX, b"/home/dev/.bash_history", Some(&tag));
        assert_eq!((open.would, open.rule), (Verdict::Deny, Some(RULE)));
        assert_eq!(shape(Setting::Refused, open), open);
        let told = shape(Setting::Told, open);
        assert_eq!((told.would, told.rule, told.reason), (Verdict::Log, Some(RULE), open.reason));
        let off = shape(Setting::Off, open);
        assert_eq!((off.would, off.rule), (Verdict::Allow, None));
        assert_eq!(shape(Setting::Refused, removal), removal);
        assert_eq!(shape(Setting::Told, removal), removal, "a removal is told in every setting");
        assert_eq!(shape(Setting::Off, removal).rule, None);
        let other = Decision { would: Verdict::Deny, rule: Some("R-013"), reason: "another rule's" };
        for setting in [Setting::Off, Setting::Told, Setting::Refused] {
            assert_eq!(shape(setting, other), other, "another rule's decision is left as it is");
            assert_eq!(shape(setting, Decision::ALLOW), Decision::ALLOW);
        }
    }

    /// The history files are those the rule on what scripts read calls
    /// history, and nothing else: every one of its names that its own
    /// function says is a history is a place of the same kind here, in a
    /// home and in root's, and every history place here is one of its
    /// histories.
    #[test]
    fn the_history_places_are_the_scripts_reads_rules_own() {
        use crate::reads::{Above, NameKind};
        let mut seen = 0;
        for n in crate::reads::NAMES_ON_LINUX.iter() {
            let rel = n.path.join("/");
            let below = match (n.kind, n.above) {
                (NameKind::File, Above::Home) => rel,
                (NameKind::Within, Above::Home) => format!("{rel}/a"),
                _ => continue,
            };
            let want = match crate::reads::secret_on(LINUX, &format!("/home/dev/{below}")) {
                Some(p) if p == crate::reads::HISTORY => Kind::ShellHistory,
                Some(p) if p == crate::reads::COMMAND_HISTORY => Kind::ToolHistory,
                _ => continue,
            };
            for home in ["/home/dev", "/root"] {
                assert_eq!(kind(&format!("{home}/{below}")), Some(want), "{home}/{below} is a history in the scripts' rule");
            }
            seen += 1;
        }
        assert!(seen >= 15, "the list's histories were found: {seen}");
        for &(path, want) in PLACES {
            let reads = crate::reads::secret_on(LINUX, path);
            match want {
                Kind::ShellHistory => assert_eq!(reads, Some(crate::reads::HISTORY), "{path}"),
                Kind::ToolHistory => assert_eq!(reads, Some(crate::reads::COMMAND_HISTORY), "{path}"),
                _ => assert!(reads != Some(crate::reads::HISTORY) && reads != Some(crate::reads::COMMAND_HISTORY), "{path}"),
            }
        }
    }

    /// The persistence rule names neither the logs' folder nor the mail
    /// folders, and this rule must leave that true: none of its places is one
    /// that runs code later.
    #[test]
    fn no_place_is_a_file_that_runs_code_later() {
        for &(path, _) in PLACES {
            assert_eq!(crate::persist::planted_on(LINUX, path), None, "{path}");
        }
        for folder in ["/var/log", "/var/spool/mail", "/var/mail"] {
            assert_eq!(crate::persist::planted_on(LINUX, &format!("{folder}/x")), None, "{folder}");
        }
    }

    /// A path of the longest length the rule reads, built to make each
    /// matcher read as far as it can, is judged in a moment.
    #[test]
    fn the_longest_paths_are_judged_in_a_moment() {
        let limit = if cfg!(debug_assertions) { std::time::Duration::from_secs(2) } else { std::time::Duration::from_millis(200) };
        let mut paths: Vec<Vec<u8>> = vec![
            [b"/home/dev/.thunderbird/p/Mail/".as_slice(), &vec![b'a'; MAX_PATH]].concat(),
            b"/".repeat(MAX_PATH),
            b"/..".repeat(MAX_PATH / 3),
            b"/a".repeat(MAX_PATH / 2),
            [b"/var/log/".as_slice(), &vec![b'x'; MAX_PATH]].concat(),
            [b"/home/dev/.sieve/".as_slice(), &b"/a".repeat(MAX_PATH / 2)].concat(),
            vec![b'/'; 1 << 20],
            [b"/var/log/auth.log".as_slice(), &vec![b'/'; 1 << 20]].concat(),
            b"/..".repeat(1_000_000),
            b"/a".repeat(1_000_000),
        ];
        paths.push([b"/home/dev/.thunderbird/p/".as_slice(), &b"d/".repeat(MAX_PATH / 4), b"msgFilterRules.dat"].concat());
        let tag = session(AgentKind::ClaudeCode);
        let began = std::time::Instant::now();
        for p in &paths {
            let _ = place_on(LINUX, p);
            let _ = decide_open_on(LINUX, p, true, Some(&tag));
            let _ = decide_removal_on(LINUX, p, Some(&tag));
        }
        assert!(began.elapsed() < limit, "{:?} for {} hostile paths", began.elapsed(), paths.len());
    }
}
