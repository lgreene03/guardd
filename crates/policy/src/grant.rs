//! Scoped exceptions and pause: the two ways a developer may, for a time, let
//! an agent session past the credential boundary. Both sit on the base open
//! decision (`super::decide_protected_open`) and only ever soften its `Deny`.
//!
//! - A scoped exception covers one program or one session, one file, reading
//!   only, until it expires. Which program or session, and whether one is
//!   offered at all, is `guard allow`'s to decide.
//! - A pause observes, rather than denies, an agent session's reads of a
//!   Tier 1 file while it runs.
//!
//! Neither ever uncovers a Tier 0 file, an install or build script's read,
//! or an open that could change the file; [`decide_open_guarded`] holds
//! that line at every decision.

use std::time::SystemTime;

use model::{AgentTag, Guard, Verdict};

use crate::{decide_open_access, Code, Consumer, Credential, Decision, Identity, Protected, Tier};

/// Why no exception is offered for, or ever applied to, an SSH private key,
/// and what to do instead.
pub const SSH_KEYS_KEPT: &str = "SSH keys are kept from sessions, so load the key into your SSH agent with ssh-add";

/// Why an exception for a file of `p` is never applied, whatever the guards
/// file says ([`decide_open_guarded`]): no exception uncovers a Tier 0 file,
/// and an SSH key's reason is told in words of its own. None for a file an
/// exception may uncover.
pub fn never_applied(p: Protected) -> Option<&'static str> {
    match (p.tier, p.credential) {
        (Tier::Zero, Credential::SshKey) => Some(SSH_KEYS_KEPT),
        (Tier::Zero, _) => Some("no exception lets a session read a secret that Guard never lets through"),
        (Tier::One, _) => None,
    }
}

/// Programs that run code they are given.
pub const INTERPRETERS: [&str; 41] = [
    "python", "pythonw", "node", "nodejs", "ruby", "irb", "perl", "php", "lua", "luajit", "deno", "bun", "java",
    "jshell", "osascript", "swift", "sh", "bash", "zsh", "dash", "ksh", "tcsh", "csh", "fish", "pwsh", "tclsh",
    "wish", "expect", "awk", "gawk", "mawk", "nawk", "rscript", "julia", "scala", "groovy", "elixir", "erl",
    "racket", "guile", "make",
];

/// Programs whose job is to print, copy, edit or send whatever file they are
/// pointed at. One trusted by its identity would let every agent session
/// have it read the file and pass the contents on; nor is one a Keychain
/// client (R-020). On the last line, `iconv`, `textutil`, `sqlite3`, `vis`,
/// `look` and `expand` print a file; `b64encode` is `base64`'s Apple signing
/// identifier; `mv` copies a file it moves to another volume; and `aa`,
/// `hdiutil` and `xar` archive a folder.
pub const GENERAL_TOOLS: [&str; 107] = [
    "cat", "tac", "nl", "head", "tail", "less", "more", "most", "bat", "view", "strings", "od", "xxd", "hexdump",
    "hd", "base64", "base32", "uuencode", "openssl", "gpg", "grep", "egrep", "fgrep", "rg", "ag", "ack", "sed",
    "gsed", "cut", "paste", "join", "sort", "uniq", "tr", "fold", "fmt", "pr", "rev", "column", "diff", "sdiff",
    "diff3", "cmp", "comm", "jq", "yq", "plutil", "vi", "vim", "nvim", "nano", "pico", "emacs", "ed", "ex", "mg",
    "cp", "dd", "ditto", "rsync", "install", "tee", "split", "csplit", "tar", "bsdtar", "cpio", "pax", "zip",
    "unzip", "gzip", "gunzip", "zcat", "bzip2", "bzcat", "xz", "xzcat", "zstd", "lz4", "7z", "7zz", "compress",
    "curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "scp", "sftp", "ftp", "mail", "mailx", "sendmail",
    "git",
    "iconv", "textutil", "sqlite3", "vis", "look", "expand", "b64encode", "mv", "aa", "hdiutil", "xar",
];

/// Signed tools that carry files elsewhere: to a repository, a bucket, a
/// container or a cluster, among them kubectl, which has `cp`. None is a
/// Keychain client (R-020), whoever signs it; `crate::keychain_client` also
/// knows the usual builds by team and signing identifier, which may differ
/// from these names.
pub const UPLOADERS: [&str; 9] = ["gh", "aws", "docker", "kubectl", "gcloud", "gsutil", "az", "rclone", "terraform"];

/// The names a program may go by, in lower case: its file name, where
/// known, and the last part of its signing identifier (`com.apple.python3`
/// is `python3`), less the hex a linker gives an ad hoc signature
/// (`python3-5555…`). A renamed copy keeps its signing identifier, so it is
/// still known.
pub fn known_as(file_name: Option<&str>, signing_id: Option<&str>) -> Vec<String> {
    let mut names: Vec<String> = file_name.map(str::to_ascii_lowercase).into_iter().collect();
    if let Some(id) = signing_id {
        let id = id.to_ascii_lowercase();
        let last = id.rsplit('.').next().unwrap_or(&id).to_owned();
        if let Some((name, tail)) = last.split_once('-')
            && tail.len() >= 8
            && tail.bytes().all(|c| c.is_ascii_hexdigit())
        {
            names.push(name.to_owned());
        }
        names.push(last);
    }
    names
}

/// Whether `list` holds `name`, as it is or with a version suffix removed,
/// so `python3.12` is `python`.
fn listed(list: &[&str], name: &str) -> bool {
    let base = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    list.contains(&name) || list.contains(&base)
}

/// Whether a program by any of these names ([`known_as`]) is an
/// interpreter.
pub fn interpreter(names: &[String]) -> bool {
    names.iter().any(|n| listed(&INTERPRETERS, n))
}

/// Whether a program by any of these names ([`known_as`]) is a general
/// tool that prints, copies, edits or sends what it reads.
pub fn general_tool(names: &[String]) -> bool {
    names.iter().any(|n| listed(&GENERAL_TOOLS, n))
}

/// Whether a program by any of these names ([`known_as`]) carries files
/// elsewhere ([`UPLOADERS`]).
pub fn uploader(names: &[String]) -> bool {
    names.iter().any(|n| listed(&UPLOADERS, n))
}

/// A file by the volume and inode Endpoint Security reports behind its path,
/// so a rename cannot move an exception onto, or off, the file chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileKey {
    pub device: u64,
    pub inode: u64,
}

/// Who an exception lets open the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Grantee {
    /// A program, recognised by its code identity exactly as a consumer is.
    Tool(Identity),
    /// One agent session's process tree, by its session id.
    Session(String),
}

/// A scoped, time-limited exception the developer granted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exception {
    file: FileKey,
    grantee: Grantee,
    expires: SystemTime,
}

impl Exception {
    /// An exception as the guards file records it. Its requester and the
    /// file's tier are not known here; [`decide_open_guarded`] checks both
    /// at every decision instead.
    pub fn restore(file: FileKey, grantee: Grantee, expires: SystemTime) -> Exception {
        Exception { file, grantee, expires }
    }

    pub fn file(&self) -> FileKey {
        self.file
    }

    pub fn grantee(&self) -> &Grantee {
        &self.grantee
    }

    pub fn expires(&self) -> SystemTime {
        self.expires
    }

    /// Whether this exception lets `code`, in session `agent`, open `file`
    /// now.
    fn covers(&self, file: FileKey, agent: &AgentTag, code: &Code<'_>, now: SystemTime) -> bool {
        if now >= self.expires || self.file != file {
            return false;
        }
        match &self.grantee {
            Grantee::Tool(id) => id.matches(code),
            Grantee::Session(session) => &agent.session == session,
        }
    }
}

/// A pause the developer started, after authenticating: enforcement observes
/// rather than denies until it ends. It ends on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pause {
    until: SystemTime,
}

impl Pause {
    pub fn until(until: SystemTime) -> Pause {
        Pause { until }
    }

    pub fn active(&self, now: SystemTime) -> bool {
        now < self.until
    }

    pub fn ends(&self) -> SystemTime {
        self.until
    }
}

/// The exceptions in force and whether protection is paused, passed to
/// [`decide_open_guarded`]. The caller holds the list; the decision stays
/// pure.
#[derive(Clone, Copy, Debug)]
pub struct Guards<'a> {
    pub exceptions: &'a [Exception],
    pub pause: Option<Pause>,
}

impl<'a> Guards<'a> {
    /// These guards for a file with `names` names, its hard links. A file
    /// with another name may be an SSH key at a lesser credential's, which
    /// the name it is opened by does not say, so no guard covers one.
    pub fn for_names(self, names: u64) -> Guards<'a> {
        if names == 1 { self } else { Guards::NONE }
    }

    /// [`Guards::for_names`] for what has `stat`'s mode and link count. A
    /// folder counts a link for each folder in it and has no other name.
    pub fn for_stat(self, mode: u32, links: u64) -> Guards<'a> {
        const S_IFMT: u32 = 0o170_000;
        const S_IFDIR: u32 = 0o040_000;
        self.for_names(if mode & S_IFMT == S_IFDIR { 1 } else { links })
    }
}

impl Guards<'_> {
    /// No exception and no pause: the decision is the base boundary alone.
    pub const NONE: Guards<'static> = Guards {
        exceptions: &[],
        pause: None,
    };
}

/// An open decision with the guard that shaped it, if any, so the decision
/// log can say whether an allowed or observed agent read was the developer's
/// exception or a pause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Guarded {
    pub decision: Decision,
    pub guard: Option<Guard>,
}

/// The open decision with exceptions and pause layered on the credential
/// boundary. `protected` and `file` describe the file (its rule and tier, and
/// its volume and inode); `file` is `None` when the inode is unknown, and then
/// no exception can match. `writes` says the open can change the file
/// (`crate::open_writes`). Only a base `Deny` of a read is ever softened.
#[allow(clippy::too_many_arguments)]
pub fn decide_open_guarded(
    protected: Option<Protected>,
    file: Option<FileKey>,
    agent: Option<&AgentTag>,
    code: &Code<'_>,
    consumers: &[Consumer],
    guards: &Guards<'_>,
    now: SystemTime,
    writes: bool,
) -> Guarded {
    soften(decide_open_access(protected, agent, code, consumers, writes), protected, file, agent, code, guards, now, writes)
}

/// The exceptions and the pause layered on `base`, a decision already made
/// of the open: what [`decide_open_guarded`] does with the credential
/// boundary's, and what Linux does with its own, whose consumers are bound
/// another way.
#[allow(clippy::too_many_arguments)]
pub fn soften(
    base: Decision,
    protected: Option<Protected>,
    file: Option<FileKey>,
    agent: Option<&AgentTag>,
    code: &Code<'_>,
    guards: &Guards<'_>,
    now: SystemTime,
    writes: bool,
) -> Guarded {
    let unguarded = Guarded {
        decision: base,
        guard: None,
    };
    if base.would != Verdict::Deny || writes {
        return unguarded;
    }
    let (Some(p), Some(tag)) = (protected, agent) else {
        return unguarded;
    };

    // Whatever an exception says, it never uncovers a Tier 0 file, or a read
    // by a session whose profile no exception covers, a script's.
    if p.tier != Tier::Zero
        && tag.profile().exception
        && let Some(file) = file
        && guards.exceptions.iter().any(|e| e.covers(file, tag, code, now))
    {
        return Guarded {
            decision: Decision {
                would: Verdict::Allow,
                rule: Some(p.rule),
                reason: "a scoped exception the developer granted",
            },
            guard: Some(Guard::Exception),
        };
    }

    // A pause observes an agent session's reads of a Tier 1 file, never one
    // whose profile no pause covers, a script's.
    if p.tier == Tier::One
        && tag.profile().pause
        && guards.pause.is_some_and(|pause| pause.active(now))
    {
        return Guarded {
            decision: Decision {
                would: Verdict::Log,
                rule: Some(p.rule),
                reason: "observed while protection is paused",
            },
            guard: Some(Guard::Pause),
        };
    }

    unguarded
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use model::{AgentKind, ProcessToken};

    use super::*;
    use crate::{AWS, FOLDER, SSH};

    const DEV: u64 = 1;
    const INO: u64 = 42;

    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn file() -> FileKey {
        FileKey { device: DEV, inode: INO }
    }

    fn tag(kind: AgentKind, session: &str) -> AgentTag {
        AgentTag {
            kind,
            session: session.to_owned(),
            root_token: ProcessToken::default(),
            outer: None,
        }
    }

    fn agent() -> AgentTag {
        tag(AgentKind::ClaudeCode, "sess-1")
    }

    #[test]
    fn no_guard_covers_a_file_with_another_name() {
        let ex = [Exception { file: file(), grantee: Grantee::Session("sess-1".into()), expires: at(100) }];
        let guards = Guards { exceptions: &ex, pause: Some(Pause { until: at(100) }) };
        let ask = |names| {
            let g = guards.for_names(names);
            decide_open_guarded(Some(AWS), Some(file()), Some(&agent()), &Code::UNKNOWN, &[], &g, at(1), false).decision.would
        };
        assert_ne!(ask(1), Verdict::Deny);
        for names in [0, 2, u64::MAX] {
            assert_eq!(ask(names), Verdict::Deny, "{names}");
        }
    }

    /// A folder's links are the folders in it, so a pause covers one that a
    /// search opens; a file's, a link's and a device's are other names.
    #[test]
    fn a_folders_link_count_is_no_other_name() {
        let guards = Guards { exceptions: &[], pause: Some(Pause { until: at(100) }) };
        let ask = |mode, links| {
            let g = guards.for_stat(mode, links);
            decide_open_guarded(Some(AWS), Some(file()), Some(&agent()), &Code::UNKNOWN, &[], &g, at(1), false).decision.would
        };
        for links in [1, 2, 40] {
            assert_ne!(ask(0o040_700, links), Verdict::Deny, "{links}");
        }
        assert_ne!(ask(0o100_600, 1), Verdict::Deny);
        for mode in [0o100_600, 0o120_777, 0o060_600, 0o140_600, 0] {
            assert_eq!(ask(mode, 2), Verdict::Deny, "{mode:o}");
        }
    }

    /// Trustworthy code with this cdhash.
    fn code(cdhash: [u8; 20]) -> Code<'static> {
        Code {
            cdhash,
            cs_flags: crate::CS_VALID,
            ..Code::UNKNOWN
        }
    }

    fn tool(cdhash: [u8; 20]) -> Grantee {
        Grantee::Tool(Identity::CdHash(cdhash))
    }

    /// Each general tool added for R-020 is one, by its file name and by its
    /// signing identifier, as a renamed copy keeps; a program outside both
    /// lists is neither.
    #[test]
    fn the_added_general_tools_are_known_by_name_and_signature() {
        for name in ["iconv", "textutil", "sqlite3", "vis", "look", "expand", "b64encode", "mv", "aa", "hdiutil", "xar"] {
            assert!(general_tool(&known_as(Some(name), None)), "{name}");
            assert!(general_tool(&known_as(Some("renamed"), Some(&format!("com.apple.{name}")))), "{name}");
            assert!(!interpreter(&known_as(Some(name), None)), "{name}");
        }
        assert!(interpreter(&known_as(None, Some("com.apple.python3"))));
        assert!(interpreter(&known_as(Some("python3.12"), None)));
        let security = known_as(None, Some("com.apple.security"));
        assert!(!general_tool(&security) && !interpreter(&security));
    }

    #[test]
    fn a_tool_exception_covers_only_its_file_tool_and_window() {
        let ex = Exception::restore(file(), tool([7; 20]), at(100));
        // The named tool, the named file, before expiry.
        assert!(ex.covers(file(), &agent(), &code([7; 20]), at(50)));
        // Expired.
        assert!(!ex.covers(file(), &agent(), &code([7; 20]), at(100)));
        assert!(!ex.covers(file(), &agent(), &code([7; 20]), at(200)));
        // A different file (another inode).
        assert!(!ex.covers(FileKey { device: DEV, inode: 99 }, &agent(), &code([7; 20]), at(50)));
        // A different tool.
        assert!(!ex.covers(file(), &agent(), &code([8; 20]), at(50)));
        // The right tool but its signature cannot be trusted now.
        let debugged = Code {
            cs_flags: crate::CS_VALID | crate::CS_DEBUGGED,
            ..code([7; 20])
        };
        assert!(!ex.covers(file(), &agent(), &debugged, at(50)));
    }

    #[test]
    fn a_session_exception_covers_its_own_tree_whatever_the_code() {
        // An interpreter exception, pinned to session sess-1.
        let ex = Exception::restore(file(), Grantee::Session("sess-1".into()), at(100));
        // Any code in that session, before expiry.
        assert!(ex.covers(file(), &tag(AgentKind::ClaudeCode, "sess-1"), &Code::UNKNOWN, at(50)));
        // A different session is not covered.
        assert!(!ex.covers(file(), &tag(AgentKind::ClaudeCode, "sess-2"), &Code::UNKNOWN, at(50)));
    }

    #[test]
    fn a_guard_never_touches_a_base_allow() {
        // Outside any agent session, an open is allowed; a pause or exception
        // must not change that.
        let guards = Guards {
            exceptions: &[],
            pause: Some(Pause::until(at(1000))),
        };
        let d = decide_open_guarded(Some(AWS), Some(file()), None, &Code::UNKNOWN, &[], &guards, at(1), false);
        assert_eq!(d.decision.would, Verdict::Allow);
        // A file that is not protected at all.
        let d = decide_open_guarded(None, Some(file()), Some(&agent()), &Code::UNKNOWN, &[], &guards, at(1), false);
        assert_eq!(d.decision.would, Verdict::Allow);
    }

    #[test]
    fn a_covering_exception_turns_an_agent_deny_into_an_allow() {
        let ex = Exception::restore(file(), tool([7; 20]), at(100));
        let guards = Guards { exceptions: std::slice::from_ref(&ex), pause: None };
        // Without the inode, no exception can match, so it stays denied.
        let d = decide_open_guarded(Some(AWS), None, Some(&agent()), &code([7; 20]), &[], &guards, at(50), false);
        assert_eq!(d.decision.would, Verdict::Deny);
        // With the inode and the named tool, it is allowed, and says why.
        let d = decide_open_guarded(Some(AWS), Some(file()), Some(&agent()), &code([7; 20]), &[], &guards, at(50), false);
        assert_eq!((d.decision.would, d.decision.rule), (Verdict::Allow, Some("R-001")));
        assert_eq!(d.guard, Some(Guard::Exception));
        // After expiry, denied again.
        let d = decide_open_guarded(Some(AWS), Some(file()), Some(&agent()), &code([7; 20]), &[], &guards, at(150), false);
        assert_eq!(d.decision.would, Verdict::Deny);
    }

    #[test]
    fn an_exception_never_uncovers_a_crown_jewel_or_an_install_script() {
        // An exception that (impossibly) targets a Tier 0 file is ignored.
        let on_folder = Exception {
            file: file(),
            grantee: tool([7; 20]),
            expires: at(100),
        };
        let guards = Guards { exceptions: std::slice::from_ref(&on_folder), pause: None };
        let d = decide_open_guarded(Some(FOLDER), Some(file()), Some(&agent()), &code([7; 20]), &[], &guards, at(50), false);
        assert_eq!(d.decision.would, Verdict::Deny);
        // A session exception cannot cover an install script's tree.
        let ex = Exception {
            file: file(),
            grantee: Grantee::Session("s".into()),
            expires: at(100),
        };
        let guards = Guards { exceptions: std::slice::from_ref(&ex), pause: None };
        let script = tag(AgentKind::InstallScript, "s");
        let d = decide_open_guarded(Some(AWS), Some(file()), Some(&script), &Code::UNKNOWN, &[], &guards, at(50), false);
        assert_eq!(d.decision.would, Verdict::Deny);
    }

    #[test]
    fn a_pause_observes_a_tier_one_agent_read_but_not_tier_zero_or_an_install_script() {
        let guards = Guards { exceptions: &[], pause: Some(Pause::until(at(1000))) };
        // Tier 1, agent session, while paused: observed (Log), not denied.
        let d = decide_open_guarded(Some(AWS), Some(file()), Some(&agent()), &Code::UNKNOWN, &[], &guards, at(10), false);
        assert_eq!((d.decision.would, d.decision.rule), (Verdict::Log, Some("R-001")));
        assert_eq!(d.guard, Some(Guard::Pause));
        // The same once the pause has ended: denied, with no guard.
        let d = decide_open_guarded(Some(AWS), Some(file()), Some(&agent()), &Code::UNKNOWN, &[], &guards, at(1000), false);
        assert_eq!((d.decision.would, d.guard), (Verdict::Deny, None));
        // A crown jewel stays denied even while paused.
        let d = decide_open_guarded(Some(FOLDER), Some(file()), Some(&agent()), &Code::UNKNOWN, &[], &guards, at(10), false);
        assert_eq!(d.decision.would, Verdict::Deny);
        // An install script stays denied even while paused.
        let script = tag(AgentKind::InstallScript, "s");
        let d = decide_open_guarded(Some(AWS), Some(file()), Some(&script), &Code::UNKNOWN, &[], &guards, at(10), false);
        assert_eq!(d.decision.would, Verdict::Deny);
    }

    /// An exception and a pause cover reading only: a write-open of the same
    /// file, by the same tool in the same session, stays refused.
    #[test]
    fn an_exception_or_a_pause_never_covers_a_write() {
        let session = Exception::restore(file(), Grantee::Session("sess-1".into()), at(100));
        let by_tool = Exception::restore(file(), tool([7; 20]), at(100));
        let exceptions = [session, by_tool];
        let guards = Guards { exceptions: &exceptions, pause: Some(Pause::until(at(1000))) };
        let read = decide_open_guarded(Some(AWS), Some(file()), Some(&agent()), &code([7; 20]), &[], &guards, at(50), false);
        assert_eq!((read.decision.would, read.guard), (Verdict::Allow, Some(Guard::Exception)));
        let write = decide_open_guarded(Some(AWS), Some(file()), Some(&agent()), &code([7; 20]), &[], &guards, at(50), true);
        assert_eq!((write.decision.would, write.decision.rule, write.guard), (Verdict::Deny, Some("R-001"), None));
        // A pause alone neither.
        let paused = Guards { exceptions: &[], pause: Some(Pause::until(at(1000))) };
        let write = decide_open_guarded(Some(AWS), Some(file()), Some(&agent()), &Code::UNKNOWN, &[], &paused, at(50), true);
        assert_eq!((write.decision.would, write.guard), (Verdict::Deny, None));
        // The developer's own write is untouched.
        let own = decide_open_guarded(Some(AWS), Some(file()), None, &Code::UNKNOWN, &[], &guards, at(50), true);
        assert_eq!(own.decision.would, Verdict::Allow);
    }

    /// An agent started inside a remote login is held by the stricter of its
    /// profile and the login's, so neither an exception, by tool or by its own
    /// session, nor a pause uncovers its read, though the same agent at the Mac
    /// is covered by both.
    #[test]
    fn an_agent_inside_a_remote_login_borrows_no_exception_or_pause() {
        let by_session = Exception::restore(file(), Grantee::Session("sess-1".into()), at(100));
        let by_tool = Exception::restore(file(), tool([7; 20]), at(100));
        let exceptions = [by_session, by_tool];
        let guards = Guards { exceptions: &exceptions, pause: Some(Pause::until(at(1000))) };
        let over_ssh = AgentTag { outer: Some(model::Outer { kind: AgentKind::Remote, session: "500.2".into(), outside: None }), ..agent() };
        let d = decide_open_guarded(Some(AWS), Some(file()), Some(&over_ssh), &code([7; 20]), &[], &guards, at(50), false);
        assert_eq!((d.decision.would, d.guard), (Verdict::Deny, None));
        let d = decide_open_guarded(Some(AWS), Some(file()), Some(&agent()), &code([7; 20]), &[], &guards, at(50), false);
        assert_eq!((d.decision.would, d.guard), (Verdict::Allow, Some(Guard::Exception)), "at the Mac");
    }

    #[test]
    fn an_exception_wins_over_a_pause_so_the_read_is_allowed_not_merely_observed() {
        let ex = Exception::restore(file(), tool([3; 20]), at(100));
        let guards = Guards {
            exceptions: std::slice::from_ref(&ex),
            pause: Some(Pause::until(at(1000))),
        };
        let d = decide_open_guarded(Some(AWS), Some(file()), Some(&agent()), &code([3; 20]), &[], &guards, at(10), false);
        assert_eq!((d.decision.would, d.guard), (Verdict::Allow, Some(Guard::Exception)));
    }

    /// SSH private keys are crown jewels: no exception, for ssh or any other
    /// program, by tool, by signature or by session, and no pause ever
    /// uncovers one, whatever the guards file says. Sessions use keys through
    /// the developer's SSH agent alone.
    #[test]
    fn no_exception_or_pause_uncovers_an_ssh_key() {
        assert_eq!(SSH.tier, Tier::Zero);
        let ssh = Code { signing_id: Some("com.apple.ssh"), platform: true, ..code([3; 20]) };
        let exceptions = [
            Exception::restore(file(), tool([3; 20]), at(100)),
            Exception::restore(file(), Grantee::Tool(Identity::Platform("com.apple.ssh".into())), at(100)),
            Exception::restore(file(), Grantee::Session("sess-1".into()), at(100)),
        ];
        let guards = Guards { exceptions: &exceptions, pause: Some(Pause::until(at(1000))) };
        for c in [ssh, code([3; 20]), Code::UNKNOWN] {
            let d = decide_open_guarded(Some(SSH), Some(file()), Some(&agent()), &c, &[], &guards, at(10), false);
            assert_eq!((d.decision.would, d.decision.rule, d.guard), (Verdict::Deny, Some("R-002"), None), "{c:?}");
        }
        let paused = Guards { exceptions: &[], pause: Some(Pause::until(at(1000))) };
        let d = decide_open_guarded(Some(SSH), Some(file()), Some(&agent()), &Code::UNKNOWN, &[], &paused, at(10), false);
        assert_eq!((d.decision.would, d.guard), (Verdict::Deny, None));
        // The same exceptions and pause still uncover a Tier 1 file.
        let d = decide_open_guarded(Some(AWS), Some(file()), Some(&agent()), &ssh, &[], &guards, at(10), false);
        assert_eq!((d.decision.would, d.guard), (Verdict::Allow, Some(Guard::Exception)));
    }

    /// A script the agent's own `npm install` or `cargo build` ran has a
    /// session of its own inside the agent's (lineage), and borrows none of
    /// the agent session's exceptions, by session or by tool, nor its pause.
    #[test]
    fn a_script_inside_an_agent_session_borrows_none_of_its_guards() {
        let session = Exception::restore(file(), Grantee::Session("800.2".into()), at(100));
        let by_tool = Exception::restore(file(), tool([7; 20]), at(100));
        let exceptions = [session, by_tool];
        let guards = Guards { exceptions: &exceptions, pause: Some(Pause::until(at(1000))) };
        let in_agent = tag(AgentKind::ClaudeCode, "800.2");
        let d = decide_open_guarded(Some(AWS), Some(file()), Some(&in_agent), &code([7; 20]), &[], &guards, at(50), false);
        assert_eq!((d.decision.would, d.guard), (Verdict::Allow, Some(Guard::Exception)));
        for kind in [AgentKind::InstallScript, AgentKind::BuildScript] {
            let script = AgentTag {
                outer: Some(model::Outer {
                    kind: AgentKind::ClaudeCode,
                    session: "800.2".into(),
                    outside: None,
                }),
                ..tag(kind, "900.3")
            };
            let d = decide_open_guarded(Some(AWS), Some(file()), Some(&script), &code([7; 20]), &[], &guards, at(50), false);
            assert_eq!((d.decision.would, d.guard), (Verdict::Deny, None), "{kind:?}");
        }
    }

    #[test]
    fn a_restored_exception_still_cannot_uncover_a_crown_jewel_or_an_install_script() {
        // Read back from a guards file, the requester and tier are unknown, so
        // restore() accepts it; the decision is where the line holds.
        let ex = Exception::restore(file(), Grantee::Session("s".into()), at(100));
        let guards = Guards { exceptions: std::slice::from_ref(&ex), pause: None };
        let d = decide_open_guarded(Some(FOLDER), Some(file()), Some(&tag(AgentKind::ClaudeCode, "s")), &Code::UNKNOWN, &[], &guards, at(50), false);
        assert_eq!((d.decision.would, d.guard), (Verdict::Deny, None));
        let d = decide_open_guarded(Some(AWS), Some(file()), Some(&tag(AgentKind::InstallScript, "s")), &Code::UNKNOWN, &[], &guards, at(50), false);
        assert_eq!((d.decision.would, d.guard), (Verdict::Deny, None));
        // For an ordinary session reading a Tier 1 file, it applies.
        let d = decide_open_guarded(Some(AWS), Some(file()), Some(&tag(AgentKind::ClaudeCode, "s")), &Code::UNKNOWN, &[], &guards, at(50), false);
        assert_eq!((d.decision.would, d.guard), (Verdict::Allow, Some(Guard::Exception)));
    }
}
