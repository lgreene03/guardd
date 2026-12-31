//! What `guard allow` grants: one program, one file, reading only, for at
//! most eight hours. The developer names the file and the program; the
//! file's volume and inode and the program's code identity come from the
//! block Guard made, never from what was typed.

use control::guardfile::Grantee;
use control::protocol::{Block, Outcome};
use model::OriginClass;

use crate::words;

/// The longest exception.
pub const MAX_ALLOW: u64 = 8 * crate::time::HOUR;
/// The longest pause.
pub const MAX_PAUSE: u64 = 4 * crate::time::HOUR;

/// The names the block's program may go by (`policy::grant::known_as`),
/// whose lists of interpreters and general tools R-020 shares.
fn known_as(b: &Block) -> Vec<String> {
    policy::grant::known_as(Some(b.tool()), b.signing_id.as_deref())
}

/// Whether the block's program is an interpreter: by name, by signing
/// identifier, or as the Python framework's `Python.app`.
pub fn interpreter(b: &Block) -> bool {
    b.process.to_ascii_lowercase().contains("/python.app/contents/macos/") || policy::grant::interpreter(&known_as(b))
}

/// Whether the block's program is a general-purpose tool that prints,
/// copies, edits or sends what it reads.
pub fn general_tool(b: &Block) -> bool {
    policy::grant::general_tool(&known_as(b))
}

/// The agent's own program, when it opened the file itself, as Claude Code's
/// Read tool does: its name in words, and the name `--tool` takes. Claude
/// Code's native build runs from a file named after its version.
pub fn agent_program(b: &Block) -> Option<(&'static str, &'static str)> {
    match (b.signing_id.as_deref(), b.team_id.as_deref()) {
        (Some("com.anthropic.claude-code"), Some("Q6L2SF6YDW")) => Some(("Claude Code", "claude")),
        (Some("codex"), Some("2DC432GLL2")) => Some(("Codex", "codex")),
        _ => None,
    }
}

/// The program's name as the developer would type it after `--tool`, safe
/// to show.
pub fn tool_name(b: &Block) -> String {
    match agent_program(b) {
        Some((_, name)) => name.to_owned(),
        None => words::clean(b.tool(), words::NAME_LEN),
    }
}

/// Why no exception is offered for this block, if none is. Whether one is
/// offered is the session's profile's to say; the words are its class's.
pub fn refusal(b: &Block) -> Option<&'static str> {
    if !b.profile().exception_offered {
        // An agent held by a remote login's profile too is refused for the
        // login's reason, not its own kind's.
        let class = match &b.outer {
            Some(o) if b.kind.profile().exception_offered => o.kind.class(),
            _ => b.kind.class(),
        };
        return Some(match class {
            OriginClass::Probe => "the self-test's probe is never given an exception",
            OriginClass::Pipeline => "Guard never offers an exception to a CI job's step, which no one is there to grant",
            OriginClass::Remote => {
                "Guard never offers an exception to a session an SSH login started, since it cannot tell your login from one made with a stolen key"
            }
            OriginClass::Content => {
                "Guard never offers an exception to a program a content handler started, since what it runs may be what a page or a document asked for"
            }
            OriginClass::Exposed => {
                "Guard never offers an exception to a program a listener beyond loopback started, since whoever reached the listener may have asked for it"
            }
            _ => {
                "Guard never offers an exception to a package's install or build script, even one the agent ran, because a script reading a credential is never routine"
            }
        });
    }
    if b.is_self_protection() {
        return Some("no agent session may stop or change Guard");
    }
    // An SSH key, by what it is, since a block recorded before keys were
    // Tier 0 says tier 1: sessions use keys through the SSH agent alone.
    if b.credential == "ssh_key" && b.rule == policy::SSH.rule {
        return Some(policy::grant::SSH_KEYS_KEPT);
    }
    if !crate::words::reads_a_file(b) {
        return Some("an exception lets a session read a file, and this was something else");
    }
    if b.tier == 0 {
        return Some("this file is one of those that Guard keeps from every session, whatever exception or pause is given");
    }
    if b.rule == policy::records::RULE && policy::records::one_of_many(b.protected_path()) {
        return Some("a mail or message store is many files, and an exception covers one; guard pause 15m lets agents read them for that long");
    }
    if b.device.is_none() || b.inode.is_none() {
        return Some("Guard did not see which file this was by its inode");
    }
    None
}

fn trustworthy(b: &Block) -> bool {
    b.cs_flags.is_some_and(|f| f & policy::CS_VALID != 0 && f & (policy::CS_DEBUGGED | policy::CS_GET_TASK_ALLOW) == 0)
}

/// Whether the block says nothing of a signature, as none on Linux does;
/// macOS gives an unsigned program's flags all the same.
fn unsigned(b: &Block) -> bool {
    !b.platform && b.cs_flags.is_none() && b.signing_id.is_none() && b.team_id.is_none() && b.cdhash.is_none()
}

/// The identity an exception for every session may name: a signing
/// identifier under a third-party developer team. A platform binary or an ad
/// hoc build has none, so its exception is always pinned to one session.
fn identity(b: &Block) -> Option<Grantee> {
    match (&b.signing_id, &b.team_id) {
        (Some(id), Some(team)) if !b.platform && !id.is_empty() && control::guardfile::valid_team(team) => {
            Some(Grantee::Team {
                team: team.clone(),
                id: id.clone(),
            })
        }
        _ => None,
    }
}

/// Why an exception for this program holds only inside the agent session
/// that asked, rather than for the program in every session, if it does.
pub fn pinned_because(b: &Block) -> Option<&'static str> {
    if agent_program(b).is_some() {
        Some("the agent reads whatever it decides to")
    } else if interpreter(b) {
        Some("it runs whatever code it is given")
    } else if general_tool(b) {
        Some("it prints, copies or sends whatever it is pointed at")
    } else if unsigned(b) {
        Some("it carries no signature Guard could know it by")
    } else if b.platform {
        Some("it is part of macOS, and many of macOS's programs print or convert whatever file they are given")
    } else if !trustworthy(b) {
        Some("its signature cannot be trusted while it runs this way")
    } else if identity(b).is_none() {
        Some("it is not signed by a developer team Guard can name")
    } else {
        None
    }
}

/// Who the exception is for: the program by its identity, or the session.
pub fn grantee_for(b: &Block) -> Grantee {
    match (pinned_because(b), identity(b)) {
        (None, Some(g)) => g,
        _ => Grantee::Session(b.session.clone()),
    }
}

/// The grantee as `guard allow --grantee` takes it, so the stage that runs
/// as root grants exactly what the developer was shown.
pub fn grantee_arg(g: &Grantee) -> String {
    match g {
        Grantee::Platform(id) => format!("platform:{id}"),
        Grantee::Team { team, id } => format!("team:{team}:{id}"),
        Grantee::CdHash(h) => format!("cdhash:{h}"),
        Grantee::Session(s) => format!("session:{s}"),
    }
}

/// What an exception would cover, said before it is granted. `file` is the
/// path as the developer reads it.
pub fn scope(b: &Block, grantee: &Grantee, file: &str, secs: u64) -> String {
    let program = words::program(b);
    let dur = crate::time::duration_words(secs);
    match grantee {
        // A session grant covers every program in the session: inside one
        // session the agent can run the named program anyway, so holding the
        // grant to it would add nothing, and saying otherwise would mislead.
        Grantee::Session(s) => format!(
            "This lets any program in the {} session that asked ({s}) read {file} for {dur}, reading only; other \
             agent sessions stay blocked. It is held to that session rather than to {program} because {}, so within \
             the session, limiting it to {program} would add nothing. It lasts until it expires or is revoked.",
            b.kind.describe(),
            pinned_because(b).unwrap_or("Guard trusts the session, not the program")
        ),
        g => format!(
            "This lets {program} ({}) read {file} for {dur}, reading only, in every agent session. \
             No other program gains anything from it.",
            words::clean(&g.describe(), words::NAME_LEN * 2)
        ),
    }
}

/// Whether `tool`, as the developer typed it, names the block's program: its
/// full path, its name, or its name as Guard showed it.
fn names(tool: &str, b: &Block) -> bool {
    if tool.contains('/') {
        tool == b.process
    } else {
        tool == b.tool() || tool == tool_name(b)
    }
}

/// Whether `b` is a refusal of `tool` opening `file`. `file` matches the path
/// the program used or the protected path it was recognised as.
fn is_refusal_of(b: &Block, file: &str, tool: &str) -> bool {
    b.outcome == Outcome::Denied
        && b.event == "open"
        && names(tool, b)
        && (policy::same_path(&b.file, file) || policy::same_path(b.protected_path(), file))
}

/// The path an exception for the refusal `b` of `file` is kept by: as Guard
/// gave it, since the daemon compares it byte for byte with the next open's,
/// and `file` was typed, with a `..` in it perhaps.
pub fn path_blocked<'a>(b: &'a Block, file: &str) -> &'a str {
    if policy::same_path(&b.file, file) { &b.file } else { b.protected_path() }
}

/// Whether `b` was refused by a daemon before the one started at
/// `started_unix`, whose sessions' names may be used again.
pub fn before(b: &Block, started_unix: u64) -> bool {
    b.unix_ms / 1000 < started_unix
}

/// The most recent refusal of `tool` opening `file`.
pub fn find<'a>(blocks: &'a [Block], file: &str, tool: &str) -> Option<&'a Block> {
    blocks.iter().rev().find(|b| is_refusal_of(b, file, tool))
}

/// The block numbered `seq`, if it is a refusal of `tool` opening `file`.
pub fn find_seq<'a>(blocks: &'a [Block], seq: u64, file: &str, tool: &str) -> Option<&'a Block> {
    blocks.iter().find(|b| b.seq == seq && is_refusal_of(b, file, tool))
}

/// The host a network block (R-023) names: its destination's name where
/// the flow carried one, else its address (`policy::net::host_of_target`).
pub fn host_of(b: &Block) -> Option<String> {
    (b.rule == policy::net::RULE).then(|| policy::net::host_of_target(&b.file)).flatten()
}

/// Why no host exception is offered for a network block, or for its whole
/// kind with `kind_wide`, if none is. Only an agent session's is: never a
/// script's, whatever agent ran it, nor any session no exception covers.
pub fn host_refusal(b: &Block, kind_wide: bool) -> Option<&'static str> {
    if !b.profile().exception_offered {
        let class = match &b.outer {
            Some(o) if b.kind.profile().exception_offered => o.kind.class(),
            _ => b.kind.class(),
        };
        return Some(match class {
            OriginClass::Probe => "the self-test's probe is never given an exception",
            OriginClass::Pipeline => "Guard never offers an exception to a CI job's step, which no one is there to grant",
            OriginClass::Remote => {
                "Guard never offers an exception to a session an SSH login started, since it cannot tell your login from one made with a stolen key"
            }
            OriginClass::Content => "Guard never offers an exception to a program a content handler started, which reaches nothing of its own",
            OriginClass::Exposed => {
                "Guard never offers an exception to a program a listener beyond loopback started, since whoever reached the listener may have asked for it"
            }
            _ => {
                "Guard never offers an exception to a package's install or build script, even one the agent ran: a script reaches its own registry alone, \
                 so run the package's own download step outside the session"
            }
        });
    }
    match host_of(b) {
        None => return Some("Guard did not see which host this was"),
        // The name is the client's choice: one that is not a plain host
        // name or address is never offered, nor shown in a password prompt
        Some(h) if !control::guardfile::valid_host(&h) => return Some("this destination's name is not a plain host name, so no exception can name it"),
        Some(_) => {}
    }
    if kind_wide && !policy::net::kind_granted(b.kind) {
        return Some("only a coding agent's sessions may be named by their kind");
    }
    None
}

/// Who a host exception is for: the block's session, or with `kind_wide`
/// every session of its kind.
pub fn host_grantee(b: &Block, kind_wide: bool) -> policy::net::HostGrantee {
    match kind_wide {
        true => policy::net::HostGrantee::Kind(b.kind),
        false => policy::net::HostGrantee::Session(b.session.clone()),
    }
}

/// The grantee as `guard allow --host --grantee` takes it.
pub fn host_grantee_arg(g: &policy::net::HostGrantee) -> String {
    match g {
        policy::net::HostGrantee::Session(s) => format!("session:{s}"),
        policy::net::HostGrantee::Kind(k) => format!("kind:{}", control::guardfile::kind_name(*k)),
    }
}

/// What a host exception would cover, said before it is granted.
pub fn host_scope(b: &Block, g: &policy::net::HostGrantee, host: &str, secs: u64) -> String {
    let dur = crate::time::duration_words(secs);
    let host = words::clean(host, control::guardfile::MAX_HOST);
    match g {
        policy::net::HostGrantee::Session(s) => format!(
            "This lets any program in the {} session that reached it ({s}) reach {host} for {dur}, without telling you; other \
             sessions are judged as before, and no script's session is ever covered. It lasts until it expires or is revoked.",
            b.kind.describe()
        ),
        policy::net::HostGrantee::Kind(k) => format!(
            "This lets every {} session reach {host} for {dur}, without telling you; a script any of them runs is still judged \
             as before. It lasts until it expires or is revoked.",
            k.describe()
        ),
    }
}

/// Whether `b` is a network block, refused or told, naming `host`.
fn is_network_block_of(b: &Block, host: &str) -> bool {
    matches!(b.outcome, Outcome::Denied | Outcome::WouldDeny | Outcome::Told) && host_of(b).is_some_and(|h| h == policy::net::canonical(host))
}

/// The most recent network block naming `host`.
pub fn find_host<'a>(blocks: &'a [Block], host: &str) -> Option<&'a Block> {
    blocks.iter().rev().find(|b| is_network_block_of(b, host))
}

/// The block numbered `seq`, if it is a network block naming `host`.
pub fn find_host_seq<'a>(blocks: &'a [Block], seq: u64, host: &str) -> Option<&'a Block> {
    blocks.iter().find(|b| b.seq == seq && is_network_block_of(b, host))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::words::tests::block;
    use model::AgentKind;

    fn named(process: &str, signing_id: Option<&str>) -> Block {
        let mut b = block();
        b.process = process.into();
        b.signing_id = signing_id.map(str::to_owned);
        b
    }

    #[test]
    fn interpreters_are_known_by_name_signature_and_framework_path() {
        for (process, id) in [
            ("/usr/bin/python3", None),
            ("/opt/homebrew/bin/python3.12", None),
            ("/usr/local/bin/Python3", None),
            ("/opt/homebrew/bin/node", None),
            ("/bin/bash", None),
            ("/usr/bin/osascript", None),
            ("/usr/bin/perl5.34", None),
            (
                "/Library/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python",
                Some("org.python.python"),
            ),
            ("/Users/e2/bin/renamed", Some("com.apple.python3")),
            ("/Users/e2/bin/renamed", Some("python3-55554944a1b2c3d4")),
        ] {
            assert!(interpreter(&named(process, id)), "{process} {id:?}");
        }
        for name in ["/bin/cat", "/opt/homebrew/bin/gh", "/usr/local/bin/aws", "/usr/bin/git"] {
            assert!(!interpreter(&named(name, None)), "{name}");
        }
    }

    #[test]
    fn general_tools_are_known_by_name_or_signature() {
        for (process, id) in [
            ("/bin/cat", Some("com.apple.cat")),
            ("/usr/bin/curl", Some("com.apple.curl")),
            ("/usr/bin/base64", None),
            ("/opt/homebrew/bin/rg", Some("rg-0123456789abcdef")),
            ("/usr/bin/git", Some("com.apple.git")),
            ("/Users/e2/bin/innocent", Some("com.apple.cat")),
        ] {
            assert!(general_tool(&named(process, id)), "{process} {id:?}");
        }
        for (process, id) in [("/opt/homebrew/bin/gh", Some("gh")), ("/usr/local/bin/aws", Some("7d7ae5-aws"))] {
            assert!(!general_tool(&named(process, id)), "{process}");
        }
    }

    fn team_signed(process: &str, id: &str, team: &str) -> Block {
        let mut b = named(process, Some(id));
        b.platform = false;
        b.team_id = Some(team.into());
        b
    }

    /// The general tools added for R-020, each known by its name and by its
    /// signing identifier, so an exception for one is never granted by its
    /// identity; and the other programs that print or copy a file they are
    /// pointed at, each already a general tool or an interpreter.
    #[test]
    fn programs_that_print_or_copy_a_file_are_never_granted_by_their_identity() {
        for name in ["iconv", "textutil", "sqlite3", "vis", "look", "expand", "b64encode", "mv", "aa", "hdiutil", "xar"] {
            assert!(general_tool(&named(&format!("/usr/bin/{name}"), None)), "{name}");
            assert!(general_tool(&named("/Users/e2/bin/renamed", Some(&format!("com.apple.{name}")))), "{name}");
            let b = team_signed("/Users/e2/bin/renamed", name, "ABCDE12345");
            assert_eq!(grantee_for(&b), Grantee::Session(b.session.clone()), "{name}");
        }
        for name in [
            "xxd", "od", "hexdump", "strings", "base64", "plutil", "ditto", "tar", "zip", "gzip", "openssl", "sed", "less", "more",
            "head", "tail", "nl", "pr", "fold", "cut", "paste", "tee", "dd", "rsync", "scp", "curl", "nc",
        ] {
            assert!(general_tool(&named(&format!("/usr/bin/{name}"), None)), "{name}");
        }
        for name in ["perl", "ruby", "php", "awk"] {
            assert!(interpreter(&named(&format!("/usr/bin/{name}"), None)), "{name}");
        }
    }

    #[test]
    fn only_a_third_party_team_signed_program_outside_both_lists_is_granted_by_its_identity() {
        let gh = team_signed("/opt/homebrew/bin/gh", "gh", "VEKTX9H2N7");
        assert_eq!(grantee_for(&gh), Grantee::Team { team: "VEKTX9H2N7".into(), id: "gh".into() });
        assert_eq!(pinned_because(&gh), None);
        assert_eq!(grantee_arg(&grantee_for(&gh)), "team:VEKTX9H2N7:gh");

        let session = Grantee::Session("800.2".into());
        assert_eq!(grantee_arg(&session), "session:800.2");
        // An interpreter, a general tool and framework Python, whoever signed
        // them.
        assert_eq!(grantee_for(&block()), session);
        let cat = named("/bin/cat", Some("com.apple.cat"));
        assert_eq!(grantee_for(&cat), session);
        assert_eq!(pinned_because(&cat), Some("it prints, copies or sends whatever it is pointed at"));
        let framework = named("/Library/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python", None);
        assert_eq!(grantee_for(&framework), session);
        let node = team_signed("/usr/local/bin/node", "node", "HX7739G8FX");
        assert_eq!(grantee_for(&node), session);

        // Every platform binary, on either list or neither: macOS ships many
        // that print or convert any file.
        for (process, id, why) in [
            ("/usr/bin/iconv", "com.apple.iconv", "it prints, copies"),
            ("/usr/bin/textutil", "com.apple.textutil", "it prints, copies"),
            ("/usr/bin/sqlite3", "com.apple.sqlite3", "it prints, copies"),
            ("/usr/bin/xmllint", "com.apple.xmllint", "it is part of macOS"),
            ("/usr/bin/defaults", "com.apple.defaults", "it is part of macOS"),
            ("/usr/bin/security", "com.apple.security", "it is part of macOS"),
        ] {
            let b = named(process, Some(id));
            assert_eq!(grantee_for(&b), session, "{process}");
            assert!(pinned_because(&b).is_some_and(|r| r.starts_with(why)), "{process}");
        }
        // A platform binary that also carries a team ID is still pinned.
        let mut odd = team_signed("/usr/bin/look", "com.apple.look", "APPLE00000");
        odd.platform = true;
        assert_eq!(grantee_for(&odd), session);

        // An ad hoc build: its cdhash is no identity for every session.
        let mut adhoc = named("/Users/e2/bin/tool", Some("tool-55554944"));
        adhoc.platform = false;
        assert_eq!(grantee_for(&adhoc), session);
        assert_eq!(pinned_because(&adhoc), Some("it is not signed by a developer team Guard can name"));
        let mut unsigned = adhoc.clone();
        unsigned.signing_id = None;
        unsigned.cdhash = None;
        assert_eq!(grantee_for(&unsigned), session);

        // A team-signed program running debugged.
        let mut debugged = gh.clone();
        debugged.cs_flags = Some(policy::CS_VALID | policy::CS_DEBUGGED);
        assert_eq!(grantee_for(&debugged), session);
        assert_eq!(pinned_because(&debugged), Some("its signature cannot be trusted while it runs this way"));
    }

    #[test]
    fn the_scope_says_exactly_what_the_exception_covers() {
        let s = scope(&block(), &grantee_for(&block()), "~/.aws/credentials", MAX_ALLOW);
        assert_eq!(
            s,
            "This lets any program in the Claude Code session that asked (800.2) read ~/.aws/credentials for 8 hours, reading only; other agent sessions stay blocked. It is held to that session rather than to “python3” because it runs whatever code it is given, so within the session, limiting it to “python3” would add nothing. It lasts until it expires or is revoked."
        );

        let defaults = named("/usr/bin/defaults", Some("com.apple.defaults"));
        assert_eq!(
            scope(&defaults, &grantee_for(&defaults), "~/.aws/credentials", MAX_ALLOW),
            "This lets any program in the Claude Code session that asked (800.2) read ~/.aws/credentials for 8 hours, reading only; other agent sessions stay blocked. It is held to that session rather than to “defaults” because it is part of macOS, and many of macOS's programs print or convert whatever file they are given, so within the session, limiting it to “defaults” would add nothing. It lasts until it expires or is revoked."
        );

        let gh = team_signed("/opt/homebrew/bin/gh", "gh", "VEKTX9H2N7");
        let s = scope(&gh, &grantee_for(&gh), "~/.aws/credentials", MAX_ALLOW);
        assert_eq!(
            s,
            "This lets “gh” (gh, signed by team VEKTX9H2N7) read ~/.aws/credentials for 8 hours, reading only, in every agent session. No other program gains anything from it."
        );
    }

    #[test]
    fn the_agent_itself_is_named_as_such_and_trusted_only_in_its_session() {
        let mut claude = block();
        claude.process = "/Users/e2/.local/share/claude/versions/2.1.319".into();
        claude.platform = false;
        claude.signing_id = Some("com.anthropic.claude-code".into());
        claude.team_id = Some("Q6L2SF6YDW".into());
        assert_eq!(agent_program(&claude), Some(("Claude Code", "claude")));
        assert_eq!(tool_name(&claude), "claude");
        assert_eq!(grantee_for(&claude), Grantee::Session("800.2".into()));
        assert_eq!(find(std::slice::from_ref(&claude), "/Users/e2/.aws/credentials", "claude").map(|b| b.seq), Some(3));
        // The identifier alone, without Anthropic's team, is not Claude Code.
        claude.team_id = None;
        assert_eq!(agent_program(&claude), None);
    }

    #[test]
    fn no_exception_is_offered_to_an_install_script_a_tier_0_file_or_a_socket() {
        assert_eq!(refusal(&block()), None);
        let mut b = block();
        b.kind = AgentKind::InstallScript;
        assert!(refusal(&b).is_some_and(|r| !r.contains(':')));
        let mut b = block();
        b.tier = 0;
        assert!(refusal(&b).is_some());
        let mut b = block();
        b.event = "connect".into();
        assert!(refusal(&b).is_some());
        let mut b = block();
        b.inode = None;
        assert!(refusal(&b).is_some());
    }

    /// A remote login's session is offered no exception, in words of its
    /// own, not a script's.
    #[test]
    fn no_exception_is_offered_to_a_remote_login() {
        let mut b = block();
        b.kind = AgentKind::Remote;
        let why = refusal(&b).expect("refused");
        assert!(why.contains("SSH login") && !why.contains("script"), "{why}");
        b.kind = AgentKind::Content;
        let why = refusal(&b).expect("refused");
        assert!(why.contains("content handler") && !why.contains("script"), "{why}");
        b.kind = AgentKind::Exposed;
        let why = refusal(&b).expect("refused");
        assert!(why.contains("listener beyond loopback") && !why.contains("script"), "{why}");
        // An agent started inside a remote login is held by
        // the login's profile too, so it is offered none, for the login's
        // reason; the same agent at the Mac is offered one.
        b.kind = AgentKind::ClaudeCode;
        assert_eq!(refusal(&b), None, "at the Mac");
        b.outer = Some(model::Outer { kind: AgentKind::Remote, session: "500.2".into(), outside: None });
        let why = refusal(&b).expect("refused inside a remote login");
        assert!(why.contains("SSH login") && !why.contains("script"), "{why}");
    }

    /// No exception is offered for an SSH key, whichever program was refused
    /// it, and whatever tier a block recorded before keys were Tier 0 says;
    /// guard allow and the app's Allow say why, and what to do instead, and
    /// no hint offers one.
    #[test]
    fn no_exception_is_offered_for_an_ssh_key() {
        for (process, id, tier) in [("/usr/bin/ssh", "com.apple.ssh", 0), ("/bin/cat", "com.apple.cat", 0), ("/bin/cat", "com.apple.cat", 1)] {
            let mut b = block();
            b.rule = "R-002".into();
            b.credential = "ssh_key".into();
            b.what = "SSH private key".into();
            b.file = "/Users/e2/.ssh/id_ed25519".into();
            b.process = process.into();
            b.signing_id = Some(id.into());
            b.tier = tier;
            assert_eq!(refusal(&b), Some(policy::grant::SSH_KEYS_KEPT), "{process}, tier {tier}");
            assert_eq!(crate::words::allow_hint(&b, None), None, "{process}, tier {tier}");
        }
    }

    /// An exception is kept by the path Guard gave, however it was typed, and
    /// a block of an earlier daemon's is known as one.
    #[test]
    fn an_exception_is_kept_by_the_path_blocked() {
        let b = block();
        for typed in ["/Users/e2/.aws/credentials", "/Users/e2/.aws/./credentials", "/Users/e2/project/../.aws/credentials"] {
            assert!(find(std::slice::from_ref(&b), typed, "python3").is_some(), "{typed}");
            assert_eq!(path_blocked(&b, typed), "/Users/e2/.aws/credentials", "{typed}");
        }
        let second = b.unix_ms / 1000;
        assert!(before(&b, second + 1));
        assert!(!before(&b, second));
    }

    #[test]
    fn the_block_found_is_a_refusal_of_that_tool_and_file() {
        let mut older = block();
        older.seq = 1;
        let newer = block();
        let mut other_tool = block();
        other_tool.seq = 9;
        other_tool.process = "/bin/head".into();
        let mut observed = block();
        observed.seq = 10;
        observed.outcome = Outcome::WouldDeny;
        let blocks = vec![older, newer, other_tool, observed];
        assert_eq!(find(&blocks, "/Users/e2/.aws/credentials", "python3").map(|b| b.seq), Some(3));
        assert_eq!(find(&blocks, "/Users/e2/.aws/credentials", "/usr/bin/python3").map(|b| b.seq), Some(3));
        assert_eq!(find(&blocks, "/Users/e2/.aws/credentials", "head").map(|b| b.seq), Some(9));
        assert!(find(&blocks, "/Users/e2/.aws/config", "python3").is_none());
        assert!(find(&blocks, "/Users/e2/.aws/credentials", "cat").is_none());
        // By number: that block only, and only if it is what was named.
        assert_eq!(find_seq(&blocks, 1, "/Users/e2/.aws/credentials", "python3").map(|b| b.seq), Some(1));
        assert!(find_seq(&blocks, 9, "/Users/e2/.aws/credentials", "python3").is_none());
        assert!(find_seq(&blocks, 10, "/Users/e2/.aws/credentials", "python3").is_none(), "observed, not refused");
    }

    /// A network block (R-023) as the Mac's feed makes it.
    pub(crate) fn net_block(kind: AgentKind, outcome: Outcome, file: &str) -> Block {
        Block {
            rule: policy::net::RULE.into(),
            event: "connect".into(),
            what: policy::net::NETWORK.what.into(),
            credential: "network".into(),
            tier: 0,
            file: file.into(),
            detail: Some(policy::net::reason(policy::net::Class::Other).into()),
            process: "/usr/bin/curl".into(),
            kind,
            outcome,
            device: None,
            inode: None,
            ..block()
        }
    }

    /// A host exception is offered for an agent session's network block,
    /// by its session or its kind, naming its host; never for a script's,
    /// whatever agent ran it, nor a content handler's, a login's or the
    /// probe's; a block naming no host has none.
    #[test]
    fn a_host_exception_is_offered_for_an_agents_network_block_never_a_scripts() {
        let agent = net_block(AgentKind::ClaudeCode, Outcome::Denied, "203.0.113.9:443 (docs.example.com)");
        assert_eq!(host_of(&agent).as_deref(), Some("docs.example.com"));
        assert_eq!((host_refusal(&agent, false), host_refusal(&agent, true)), (None, None));
        assert_eq!(host_grantee_arg(&host_grantee(&agent, false)), "session:800.2");
        assert_eq!(host_grantee_arg(&host_grantee(&agent, true)), "kind:claude_code");
        let scope = host_scope(&agent, &host_grantee(&agent, false), "docs.example.com", MAX_ALLOW);
        assert!(scope.contains("Claude Code session that reached it (800.2) reach docs.example.com for 8 hours") && scope.contains("no script's session"), "{scope}");
        let scope = host_scope(&agent, &host_grantee(&agent, true), "docs.example.com", MAX_ALLOW);
        assert!(scope.starts_with("This lets every Claude Code session reach docs.example.com for 8 hours"), "{scope}");
        for kind in [AgentKind::InstallScript, AgentKind::BuildScript] {
            let script = Block { outer: Some(model::Outer { kind: AgentKind::ClaudeCode, session: "800.2".into(), outside: None }), ..net_block(kind, Outcome::Denied, "203.0.113.9:443 (docs.example.com)") };
            let why = host_refusal(&script, false).expect("never a script");
            assert!(why.contains("install or build script") && why.contains("outside the session"), "{why}");
            assert!(host_refusal(&script, true).is_some());
        }
        for kind in [AgentKind::Content, AgentKind::Remote, AgentKind::SelfTest, AgentKind::CiStep, AgentKind::Exposed] {
            assert!(host_refusal(&net_block(kind, Outcome::Denied, "203.0.113.9:443"), false).is_some(), "{kind:?}");
        }
        assert_eq!(host_refusal(&net_block(AgentKind::ClaudeCode, Outcome::Denied, "tcp:93.184.216.34:443"), false), Some("Guard did not see which host this was"));
        // A name that is no plain host name, as the feed writes one with a
        // space, a newline or anything else in it, is never offered.
        for file in ["203.0.113.9:443 (evil?example)", "203.0.113.9:443 (évil.example)", "203.0.113.9:443 (Evil.example)"] {
            let b = net_block(AgentKind::ClaudeCode, Outcome::Denied, file);
            assert!(host_refusal(&b, false).is_some_and(|w| w.contains("not a plain host name")), "{file}");
            assert!(words::allow_hint(&b, None).is_none(), "{file}");
        }
        // Found by host, newest first, refused or told; by number, only
        // that block naming that host.
        let older = Block { seq: 1, ..net_block(AgentKind::ClaudeCode, Outcome::Told, "198.51.100.7:443 (docs.example.com)") };
        let newer = Block { seq: 2, ..agent.clone() };
        let other = Block { seq: 3, ..net_block(AgentKind::ClaudeCode, Outcome::Denied, "198.51.100.7:443 (other.example.com)") };
        let file = Block { seq: 4, ..block() };
        let blocks = vec![older, newer, other, file];
        assert_eq!(find_host(&blocks, "Docs.Example.com").map(|b| b.seq), Some(2));
        assert_eq!(find_host_seq(&blocks, 1, "docs.example.com").map(|b| b.seq), Some(1));
        assert!(find_host_seq(&blocks, 3, "docs.example.com").is_none());
        assert!(find_host(&blocks, "/Users/e2/.aws/credentials").is_none());
    }
}
