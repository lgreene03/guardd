//! The account's record, changed for a session by the directory service.
//! `opendirectoryd`, outside every session and kept in Endpoint Security's
//! default mute set, writes what `dscl`, `dseditgroup`, `sysadminctl` and
//! `chsh` ask of it, so a session with root could set the developer's login
//! shell to a program of its own, which the next login would run outside every
//! session, as R-013 refuses for shell start files, or make an account of its
//! own an administrator. A session's run of these that changes an account or a
//! group is refused under R-021, the rule for the login password and now the
//! account's record, by its arguments as the exec gives them; R-021 already
//! refuses `dscl`'s password checks (`policy::prompt`). The record files
//! themselves, under `/var/db/dslocal`, are refused to a session's writes under
//! R-013. Each form is from the tool's own manual or usage on macOS 26. These
//! are the stock tools; a program a session builds could ask the directory
//! service itself, which the known limits say.

use model::{AgentTag, Verdict};

/// An account tool a session's run of which is judged here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    Dscl,
    Dseditgroup,
    Sysadminctl,
    /// `chpass`, also run as `chsh` and `chfn`: one program.
    Chpass,
    /// `dsimport`, which merges records from a file.
    Dsimport,
    /// `dsenableroot`, which turns the root account on or off.
    Dsenableroot,
    /// `pwpolicy`, which can set or clear an account's password policy.
    Pwpolicy,
}

/// The tools by path and Apple signing identifier, as `codesign -dv`
/// reports them on macOS 26; dscl is `policy::prompt`'s.
const DSEDITGROUP: (&str, &str) = ("/usr/sbin/dseditgroup", "com.apple.dseditgroup");
const SYSADMINCTL: (&str, &str) = ("/usr/sbin/sysadminctl", "com.apple.sysadminctl");
const CHPASS_PATHS: [&str; 3] = ["/usr/bin/chpass", "/usr/bin/chsh", "/usr/bin/chfn"];
const CHPASS_ID: &str = "com.apple.chsh";
const DSIMPORT: (&str, &str) = ("/usr/bin/dsimport", "com.apple.dsimport");
const DSENABLEROOT: (&str, &str) = ("/usr/sbin/dsenableroot", "com.apple.dsenableroot");
const PWPOLICY: (&str, &str) = ("/usr/bin/pwpolicy", "com.apple.pwpolicy");

/// Which account tool an exec runs, if any: by its path, or by its Apple
/// signing identifier on a platform binary, so a copy elsewhere is known.
pub fn tool(path: &str, signing_id: Option<&str>, platform: bool) -> Option<Tool> {
    let named = |at: &str, id: &str| path.eq_ignore_ascii_case(at) || (platform && signing_id == Some(id));
    if policy::prompt::dscl(path, signing_id, platform) {
        Some(Tool::Dscl)
    } else if named(DSEDITGROUP.0, DSEDITGROUP.1) {
        Some(Tool::Dseditgroup)
    } else if named(SYSADMINCTL.0, SYSADMINCTL.1) {
        Some(Tool::Sysadminctl)
    } else if CHPASS_PATHS.iter().any(|p| path.eq_ignore_ascii_case(p)) || (platform && signing_id == Some(CHPASS_ID)) {
        Some(Tool::Chpass)
    } else if named(DSIMPORT.0, DSIMPORT.1) {
        Some(Tool::Dsimport)
    } else if named(DSENABLEROOT.0, DSENABLEROOT.1) {
        Some(Tool::Dsenableroot)
    } else if named(PWPOLICY.0, PWPOLICY.1) {
        Some(Tool::Pwpolicy)
    } else {
        None
    }
}

/// dscl's commands that only read (`man dscl`, macOS 26), and `ls` and `cat`,
/// read in its interactive form; any other command, an alias or an MCX command
/// among them, is taken for a change.
const DSCL_READS: [&str; 11] = ["read", "readall", "readpl", "readpli", "list", "search", "diff", "ls", "cat", "help", "mcxread"];

/// dscl's options before its datasource that take a value (`man dscl`),
/// as spelt: `-P` takes the password, `-p` only prompts for it.
const DSCL_TAKES: [&str; 3] = ["-u", "-P", "-f"];

/// The attributes of an account's record that hold its login password's
/// hash or keys made from it, in lower case: `ShadowHashData`, which
/// Santa's published rule against dumping password hashes refuses `dscl`
/// to read, and `HeimdalSRPKey` and `KerberosKeys` (unverified).
const SECRET_ATTRIBUTES: [&str; 3] = ["shadowhashdata", "heimdalsrpkey", "kerberoskeys"];

/// dscl's commands that print a record's attributes, every one of them
/// where none is named (`man dscl`, macOS 26).
const DSCL_RECORD_READS: [&str; 7] = ["read", "readall", "readpl", "readpli", "cat", "search", "diff"];

/// dscl's command, the word after its datasource, in lower case without
/// its dash, and the arguments after it. Options before the datasource are
/// read as given, since `-P` takes a value and `-p` does not; every other
/// option takes none.
fn dscl_command(args: &[String]) -> (Option<String>, &[String]) {
    let mut at = 1;
    while let Some(a) = args.get(at) {
        match a.as_str() {
            o if DSCL_TAKES.contains(&o) => at += 2,
            o if o.starts_with('-') => at += 1,
            _ => break,
        }
    }
    let command = args.get(at + 1).map(|c| c.trim_start_matches('-').to_ascii_lowercase());
    (command, args.get(at + 2..).unwrap_or_default())
}

/// Why a session's dscl run with `args`, argv[0] first, read whole, reads
/// an account's password hash: one of [`SECRET_ATTRIBUTES`] named in any
/// argument, by itself or after `dsAttrTypeNative:`, whatever the command;
/// or, run as root (`root`), a read of a record in `/Users` that names no
/// attribute, which prints every one. None otherwise.
pub fn reads_secrets(args: &[String], root: bool) -> Option<&'static str> {
    let secret = |a: &String| {
        let a = a.to_ascii_lowercase();
        SECRET_ATTRIBUTES.contains(&a.strip_prefix("dsattrtypenative:").unwrap_or(&a))
    };
    if args.iter().skip(1).any(secret) {
        return Some("an account's password hash read with dscl from an agent session");
    }
    let (command, rest) = dscl_command(args);
    let records = match command.as_deref() {
        Some("diff") => 2,
        Some(c) if DSCL_RECORD_READS.contains(&c) => 1,
        _ => return None,
    };
    let in_users = |p: &String| p.split('/').any(|part| part.eq_ignore_ascii_case("users"));
    (root && rest.len() <= records && rest.iter().any(in_users)).then_some("every attribute of an account's record, its password hash among them, read with dscl as root from an agent session")
}

/// pwpolicy's options that change something, by their beginnings.
const PWPOLICY_CHANGES: [&str; 5] = ["-set", "-clear", "-enable", "-disable", "-delete"];

/// dseditgroup's operations that only report (`dseditgroup -o`).
const GROUP_READS: [&str; 2] = ["read", "checkmember"];

/// sysadminctl's options that only report when given `status`, from its
/// usage on macOS 26.
const STATUS_ONLY: [&str; 8] = [
    "-guestaccount",
    "-afpguestaccess",
    "-smbguestaccess",
    "-automatictime",
    "-use12hourclockforloginwindow",
    "-filesystem",
    "-autologin",
    "-screenlock",
];

/// Why a run with `args`, argv[0] first, read whole or not, changes an
/// account or a group, whoever runs it; None if it only reports. Where the
/// arguments were not read whole, anything left out could be a change, so
/// only a form read whole that reports is let through.
pub fn changes(tool: Tool, args: &[String], whole: bool) -> Option<&'static str> {
    let rest: Vec<String> = args.iter().skip(1).map(|a| a.to_ascii_lowercase()).collect();
    match tool {
        // A change unless its command, the word after the datasource, is a
        // known read; with no command it reads its commands unseen, which
        // R-021's password rule refuses already.
        Tool::Dscl => match dscl_command(args).0 {
            None => None,
            Some(c) if whole && DSCL_READS.contains(&c.as_str()) => None,
            Some(_) => Some("an account's record changed with dscl from an agent session"),
        },
        Tool::Dseditgroup => {
            let ops: Vec<&String> = rest.iter().enumerate().filter(|(_, a)| *a == "-o").filter_map(|(i, _)| rest.get(i + 1)).collect();
            match ops.as_slice() {
                [op] if whole && GROUP_READS.contains(&op.as_str()) => None,
                _ => Some("a group's members changed with dseditgroup from an agent session"),
            }
        }
        Tool::Dsimport => Some("account records imported with dsimport from an agent session"),
        Tool::Dsenableroot => Some("the root account turned on or off with dsenableroot from an agent session"),
        Tool::Pwpolicy => {
            let changes = rest.iter().any(|a| PWPOLICY_CHANGES.iter().any(|c| a.starts_with(c)));
            (changes || !whole).then_some("an account's password policy changed with pwpolicy from an agent session")
        }
        Tool::Sysadminctl => {
            let reports = whole
                && match rest.as_slice() {
                    [o, _] if o == "-securetokenstatus" => true,
                    [o, s] if s == "status" && STATUS_ONLY.contains(&o.as_str()) => true,
                    _ => false,
                };
            (!reports).then_some("an account or its settings changed with sysadminctl from an agent session")
        }
        Tool::Chpass => Some("an account's login shell or details changed with chsh, chfn or chpass from an agent session"),
    }
}

/// The decision for a session's run of an account tool: refused under
/// R-021 when it changes an account or a group, or when dscl reads an
/// account's password hash ([`reads_secrets`], `root` saying it runs as
/// root). Outside any session nothing here applies.
pub fn decide(tool: Tool, args: &[String], whole: bool, root: bool, agent: Option<&AgentTag>) -> policy::Decision {
    let why = changes(tool, args, whole).or_else(|| (tool == Tool::Dscl).then(|| reads_secrets(args, root)).flatten());
    match (agent, why) {
        (Some(_), Some(reason)) => policy::Decision {
            would: Verdict::Deny,
            rule: Some(policy::prompt::RULE),
            reason,
        },
        _ => policy::Decision::ALLOW,
    }
}

/// `path`'s components, folded as APFS folds names, `.` and `..` resolved, with
/// `/System/Volumes/Data` dropped and `/var` read as `/private/var`; None
/// for a relative path.
fn parts(path: &str) -> Option<Vec<String>> {
    let rest = path.strip_prefix('/')?;
    let mut out: Vec<String> = Vec::new();
    for c in rest.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            c => out.push(model::name::fold(c)),
        }
    }
    if out.len() >= 3 && out[..3] == ["system", "volumes", "data"] {
        out.drain(..3);
    }
    if out.first().is_some_and(|c| c == "var") {
        out.insert(0, "private".to_owned());
    }
    Some(out)
}

/// The local directory's store, `/var/db/dslocal`.
const DSLOCAL: [&str; 4] = ["private", "var", "db", "dslocal"];

/// Whether a change at `path` reaches the local directory's account
/// records: a file in its store, the store itself, or, for a folder moved
/// (`folder`), any folder above it.
pub fn record_place(path: &str, folder: bool) -> bool {
    let Some(p) = parts(path) else {
        return false;
    };
    let within = p.len() >= DSLOCAL.len() && p[..DSLOCAL.len()] == DSLOCAL;
    let above = folder && !p.is_empty() && p.len() < DSLOCAL.len() && p[..] == DSLOCAL[..p.len()];
    within || above
}

/// The decision on a session's change at `path` (`folder` if a folder is
/// moved there or from there): refused under R-013 when it reaches the
/// account records, which say what the account's next login runs.
pub fn decide_record_write(path: &str, folder: bool, agent: Option<&AgentTag>) -> policy::Decision {
    if agent.is_none() || !record_place(path, folder) {
        return policy::Decision::ALLOW;
    }
    policy::Decision {
        would: Verdict::Deny,
        rule: Some(policy::persist::RULE),
        reason: "the local directory's account records written from an agent session",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    fn agent() -> AgentTag {
        AgentTag {
            kind: model::AgentKind::ClaudeCode,
            session: "1.1".into(),
            root_token: model::ProcessToken::default(),
            outer: None,
        }
    }

    #[test]
    fn the_account_tools_are_known_by_path_or_identifier() {
        assert_eq!(tool("/usr/bin/dscl", None, true), Some(Tool::Dscl));
        assert_eq!(tool("/usr/sbin/dseditgroup", None, true), Some(Tool::Dseditgroup));
        assert_eq!(tool("/tmp/x", Some("com.apple.sysadminctl"), true), Some(Tool::Sysadminctl));
        for p in ["/usr/bin/chsh", "/usr/bin/chfn", "/usr/bin/chpass"] {
            assert_eq!(tool(p, Some("com.apple.chsh"), true), Some(Tool::Chpass), "{p}");
        }
        assert_eq!(tool("/tmp/x", Some("com.apple.chsh"), false), None, "an ad hoc claim");
        assert_eq!(tool("/usr/bin/id", Some("com.apple.id"), true), None);
    }

    /// A session's change of an account's login shell, home, groups or record
    /// is refused under R-021; its reads are not, and outside any session
    /// nothing is.
    #[test]
    fn a_session_may_not_change_an_account_or_a_group() {
        let a = agent();
        for (t, run) in [
            (Tool::Dscl, &["dscl", ".", "-create", "/Users/dev", "UserShell", "/tmp/x"][..]),
            (Tool::Dscl, &["dscl", ".", "-change", "/Users/dev", "NFSHomeDirectory", "/Users/dev", "/tmp/h"]),
            (Tool::Dscl, &["dscl", ".", "-append", "/Groups/admin", "GroupMembership", "other"]),
            (Tool::Dscl, &["dscl", ".", "MERGE", "/Groups/admin", "GroupMembership", "other"]),
            (Tool::Dscl, &["dscl", ".", "-delete", "/Users/dev"]),
            (Tool::Dscl, &["dscl", "/Local/Default", "-createpl", "/Users/dev", "MCXSettings", "k", "v"]),
            (Tool::Dseditgroup, &["dseditgroup", "-o", "edit", "-a", "other", "-t", "user", "admin"]),
            (Tool::Dseditgroup, &["dseditgroup", "-o", "create", "g"]),
            (Tool::Dseditgroup, &["dseditgroup", "admin"]),
            (Tool::Sysadminctl, &["sysadminctl", "-addUser", "x", "-admin"]),
            (Tool::Sysadminctl, &["sysadminctl", "-guestAccount", "on"]),
            (Tool::Sysadminctl, &["sysadminctl", "-resetPasswordFor", "dev", "-newPassword", "-"]),
            (Tool::Sysadminctl, &["sysadminctl", "-secureTokenStatus", "dev", "-addUser", "x"]),
            (Tool::Chpass, &["chsh", "-s", "/tmp/x"]),
            (Tool::Chpass, &["chpass"]),
        ] {
            let d = decide(t, &args(run), true, false, Some(&a));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-021")), "{run:?}");
            assert_eq!(decide(t, &args(run), true, false, None).rule, None, "the developer's own: {run:?}");
        }
        for (t, run) in [
            (Tool::Dscl, &["dscl", ".", "-read", "/Users/dev", "UserShell"][..]),
            (Tool::Dscl, &["dscl", ".", "-list", "/Users"]),
            (Tool::Dseditgroup, &["dseditgroup", "-o", "checkmember", "-m", "dev", "admin"]),
            (Tool::Dseditgroup, &["dseditgroup", "-o", "read", "admin"]),
            (Tool::Sysadminctl, &["sysadminctl", "-secureTokenStatus", "dev"]),
            (Tool::Sysadminctl, &["sysadminctl", "-guestAccount", "status"]),
            (Tool::Sysadminctl, &["sysadminctl", "-filesystem", "status"]),
        ] {
            assert_eq!(decide(t, &args(run), true, false, Some(&a)).rule, None, "{run:?}");
            // A report cut short could hide a change.
            if t != Tool::Dscl {
                assert_eq!(decide(t, &args(run), false, false, Some(&a)).would, Verdict::Deny, "cut: {run:?}");
            }
        }
    }

    /// dscl is a change unless its command is a known read, so an alias or an
    /// MCX command is one; dsimport, dsenableroot and pwpolicy's changes are
    /// judged; dseditgroup with more than one operation is refused.
    #[test]
    fn dscl_is_a_change_unless_it_reads_and_more_tools_are_judged() {
        let a = agent();
        for (t, run) in [
            (Tool::Dscl, &["dscl", ".", "-mk", "/Users/dev", "UserShell", "/tmp/x"][..]),
            (Tool::Dscl, &["dscl", ".", "rm", "/Users/dev"]),
            (Tool::Dscl, &["dscl", ".", "-mcxset", "/Users/dev", "com.apple.x", "k", "always", "1"]),
            (Tool::Dscl, &["dscl", "-plist", ".", "-anything", "/Users/dev"]),
            (Tool::Dscl, &["dscl", "-u", "admin", ".", "-create", "/Users/dev"]),
            (Tool::Dsimport, &["dsimport", "/tmp/records", "/Local/Default", "M"]),
            (Tool::Dsenableroot, &["dsenableroot"]),
            (Tool::Pwpolicy, &["pwpolicy", "-u", "dev", "-setpolicy", "x"]),
            (Tool::Pwpolicy, &["pwpolicy", "-clearaccountpolicies"]),
            (Tool::Dseditgroup, &["dseditgroup", "-o", "read", "-o", "edit", "-a", "x", "admin"]),
        ] {
            let d = decide(t, &args(run), true, false, Some(&a));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-021")), "{run:?}");
        }
        for (t, run) in [
            (Tool::Dscl, &["dscl", ".", "-read", "/Users/dev"][..]),
            (Tool::Dscl, &["dscl", "-plist", ".", "readall", "/Users"]),
            (Tool::Dscl, &["dscl", ".", "-search", "/Users", "UserShell", "/bin/zsh"]),
            (Tool::Dscl, &["dscl", "/Search", "-diff", "/Users/a", "/Users/b"]),
            (Tool::Dscl, &["dscl", ".", "-list", "/Users", "UniqueID"]),
            (Tool::Pwpolicy, &["pwpolicy", "-u", "dev", "-getaccountpolicies"]),
        ] {
            assert_eq!(decide(t, &args(run), true, false, Some(&a)).rule, None, "{run:?}");
        }
        assert_eq!(tool("/usr/bin/dsimport", None, true), Some(Tool::Dsimport));
        assert_eq!(tool("/tmp/x", Some("com.apple.pwpolicy"), true), Some(Tool::Pwpolicy));
        assert_eq!(tool("/usr/sbin/dsenableroot", None, true), Some(Tool::Dsenableroot));
    }

    /// R-021 on an account's password hash: a session's dscl naming
    /// `ShadowHashData`, `HeimdalSRPKey` or `KerberosKeys`, by itself or
    /// after `dsAttrTypeNative:`, is refused whatever its command and
    /// whoever it runs as; as root, a read of a record in `/Users` naming
    /// no attribute is refused too. A read that names another attribute, a
    /// read as the developer's own account, a listing and a read of a group
    /// are let through, and outside every session nothing is refused.
    #[test]
    fn a_session_may_not_read_an_accounts_password_hash() {
        let a = agent();
        for (run, root) in [
            (&["dscl", ".", "-read", "/Users/dev", "ShadowHashData"][..], false),
            (&["dscl", ".", "-read", "/Users/dev", "dsAttrTypeNative:ShadowHashData"], true),
            (&["dscl", "-plist", ".", "-read", "/Users/dev", "shadowhashdata"], true),
            (&["dscl", "/Local/Default", "-readpl", "/Users/dev", "ShadowHashData", "SALTED-SHA512-PBKDF2"], true),
            (&["dscl", ".", "-readall", "/Users", "HeimdalSRPKey"], true),
            (&["dscl", ".", "-list", "/Users", "KerberosKeys"], true),
            (&["dscl", ".", "-search", "/Users", "ShadowHashData", "x"], false),
            (&["dscl", ".", "-read", "/Users/dev"], true),
            (&["dscl", ".", "read", "/Users/root"], true),
            (&["dscl", "-u", "admin", "-P", "pw", ".", "-readall", "/Users"], true),
            (&["dscl", "localhost", "-read", "/Local/Default/Users/dev"], true),
            (&["dscl", ".", "-cat", "Users/dev"], true),
            (&["dscl", ".", "-diff", "/Users/a", "/Users/b"], true),
            (&["dscl", ".", "-readpl", "/Users/dev"], true),
        ] {
            let d = decide(Tool::Dscl, &args(run), true, root, Some(&a));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-021")), "{run:?} as root: {root}");
            assert_eq!(decide(Tool::Dscl, &args(run), true, root, None).rule, None, "the developer's own: {run:?}");
        }
        for (run, root) in [
            (&["dscl", ".", "-read", "/Users/dev"][..], false),
            (&["dscl", ".", "-read", "/Users/dev", "UserShell"], true),
            (&["dscl", ".", "-readall", "/Users", "UniqueID", "RealName"], true),
            (&["dscl", ".", "-search", "/Users", "UserShell", "/bin/zsh"], true),
            (&["dscl", ".", "-diff", "/Users/a", "/Users/b", "RealName"], true),
            (&["dscl", ".", "-list", "/Users"], true),
            (&["dscl", ".", "-read", "/Groups/admin"], true),
            (&["dscl", ".", "-read", "/Users2/x"], true),
        ] {
            assert_eq!(decide(Tool::Dscl, &args(run), true, root, Some(&a)).rule, None, "{run:?} as root: {root}");
        }
    }

    #[test]
    fn the_account_records_are_refused_to_a_session() {
        let a = agent();
        for (p, folder) in [
            ("/private/var/db/dslocal/nodes/Default/users/dev.plist", false),
            ("/var/db/dslocal/nodes/Default/groups/admin.plist", false),
            ("/System/Volumes/Data/private/var/db/dslocal/nodes/Default/users/dev.plist", false),
            ("/PRIVATE/VAR/DB/DSLOCAL/nodes/x", false),
            ("/private/var/db/x/../dslocal/nodes/x", false),
            ("/private/var/db/dslocal", true),
            ("/private/var/db", true),
            ("/var", true),
        ] {
            let d = decide_record_write(p, folder, Some(&a));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-013")), "{p}");
            assert_eq!(decide_record_write(p, folder, None).rule, None, "{p}");
        }
        for (p, folder) in [("/private/var/db/dslocalx/x", false), ("/private/var/db/other", false), ("/private/var/db", false), ("relative/dslocal", false)] {
            assert_eq!(decide_record_write(p, folder, Some(&a)).rule, None, "{p}");
        }
    }
}
