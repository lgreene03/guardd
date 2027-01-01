//! R-044 on macOS: the records a session may not change, by macOS's own
//! places. The system's logs are none of them: R-037 keeps those from a
//! write, a move or a delete ([`crate::settings`]). Names are read as the default
//! volume reads them, case folded. Mail's folder is as macOS 26 keeps it, and Outlook's and
//! Thunderbird's are from each client's own habit and unverified here.

use model::{AgentTag, Verdict};

use super::{Kind, MAX_PATH, RULE};
use crate::{Code, Decision, Platform};

/// The folder each file of a home's place is in, for a folder moved whole.
struct Found {
    kind: Kind,
    /// The path is the folder that holds the records, not one of them.
    folder: bool,
}

const fn of(kind: Kind) -> Option<Found> {
    Some(Found { kind, folder: false })
}

const fn holds(kind: Kind) -> Option<Found> {
    Some(Found { kind, folder: true })
}

fn home_place(rel: &[&str]) -> Option<Found> {
    if let Some(p) = crate::reads::HISTORY_PLACES.iter().find(|p| p.macos && rel.starts_with(p.path)) {
        let kind = if matches!(p.path[0], ".zsh_history" | ".bash_history" | ".sh_history" | ".zsh_sessions" | ".bash_sessions" | ".local") { Kind::ShellHistory } else { Kind::ToolHistory };
        return match (p.within, rel.len() == p.path.len()) {
            (true, true) => holds(kind),
            (true, false) | (false, true) => of(kind),
            (false, false) => None,
        };
    }
    // A folder above one, such as ~/.local/share/fish, which moved away takes it.
    if let Some(p) = crate::reads::HISTORY_PLACES.iter().find(|p| p.macos && !rel.is_empty() && p.path.len() > rel.len() && p.path.starts_with(rel)) {
        return holds(if p.path[0] == ".local" { Kind::ShellHistory } else { Kind::ToolHistory });
    }
    match rel {
        [".forward" | ".procmailrc"] => of(Kind::MailRule),
        ["mbox"] => of(Kind::MailSpool),
        [".ssh", "known_hosts" | "known_hosts.old"] => of(Kind::KnownHosts),
        ["library", "mail"] => holds(Kind::MailSpool),
        ["library", "mail", .., "syncedrules.plist" | "unsyncedrules.plist" | "rulesactivestate.plist"] => of(Kind::MailRule),
        ["library", "mail", _, ..] => of(Kind::MailSpool),
        ["library", "thunderbird", "profiles", _, .., "msgfilterrules.dat"] => of(Kind::MailRule),
        ["library", "thunderbird", "profiles", _, "mail" | "imapmail"] => holds(Kind::MailSpool),
        ["library", "thunderbird", "profiles", _, "mail" | "imapmail", _, ..] => of(Kind::MailSpool),
        ["library", "group containers", "ubf8t346g9.office"] | ["library", "group containers", "ubf8t346g9.office", "outlook"] => holds(Kind::MailSpool),
        ["library", "group containers", "ubf8t346g9.office", "outlook", _, ..] => of(Kind::MailSpool),
        _ => None,
    }
}

fn place(path: &str) -> Option<Found> {
    let parts = crate::normalise(path)?;
    if let Some(rel) = crate::below_home(Platform::MacOs, &parts) {
        return home_place(&rel.iter().map(String::as_str).collect::<Vec<_>>());
    }
    match parts.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["private", "var", "run"] => holds(Kind::Accounting),
        ["private", "var", "run", "utmpx"] => of(Kind::Accounting),
        ["private", "var", "audit"] => holds(Kind::SystemLog),
        ["private", "var", "audit", _, ..] => of(Kind::SystemLog),
        ["private", "etc", "ssh", "ssh_known_hosts" | "ssh_known_hosts2"] => of(Kind::KnownHosts),
        ["private", "var", "mail"] => holds(Kind::MailSpool),
        ["private", "var", "mail", _, ..] => of(Kind::MailSpool),
        _ => None,
    }
}

/// Whether a write of `path` by the account `euid` is only the system library
/// reading who is logged in. It opens the login record for writing first and,
/// refused by the file's mode, again to read, whatever program asks: `uptime`
/// and `w` do. Root alone can write the record, so only root's is a try at it.
pub fn reads_logins(path: &str, euid: u32) -> bool {
    euid != 0 && path == "/private/var/run/utmpx"
}

/// The record at `path`, or the kind of those a folder there holds.
pub fn kind_at(path: &str) -> Option<Kind> {
    place(path).map(|f| f.kind)
}

/// The decision for a session's change at `path`, or with `folder` a folder or
/// link put or moved there. A path too long to be read is R-043's to refuse. The
/// known hosts are [`decide_known_hosts`]'s.
pub fn decide_write(path: &str, folder: bool, agent: Option<&AgentTag>) -> Decision {
    if agent.is_none() || path.len() > MAX_PATH {
        return Decision::ALLOW;
    }
    match place(path) {
        Some(f) if f.kind != Kind::KnownHosts && (folder || !f.folder) => Decision { would: Verdict::Deny, rule: Some(RULE), reason: reason(f.kind) },
        _ => Decision::ALLOW,
    }
}

/// The decision for a session's removal, move, emptying or replacing of the list
/// of known hosts at `path`, by the program `code`: told, never refused. Apple's
/// `ssh` and `ssh-keygen` put a new list in its place in ordinary work. A write
/// that adds to it is the caller's not to ask of.
pub fn decide_known_hosts(path: &str, agent: Option<&AgentTag>, code: &Code<'_>) -> Decision {
    let openssh = code.platform && matches!(code.signing_id, Some("com.apple.ssh" | "com.apple.ssh-keygen"));
    if agent.is_none() || openssh || path.len() > MAX_PATH || kind_at(path) != Some(Kind::KnownHosts) {
        return Decision::ALLOW;
    }
    Decision { would: Verdict::Log, rule: Some(RULE), reason: reason(Kind::KnownHosts) }
}

/// The paths whose mode, owner, flags and access list are watched, given the
/// homes under `/Users`: each a file or folder itself, or with `true` all
/// below it. A history kept in a folder of its own, as fish's is, has that
/// folder too: one it cannot write to keeps no history. A mail client's own files are not among them, only the folder
/// that holds them, since every message it opened would be sent too.
pub fn watched(homes: &[String]) -> Vec<(String, bool)> {
    let mut out: Vec<(String, bool)> = [("/private/var/run", false), ("/private/var/run/utmpx", false), ("/private/var/audit", false), ("/private/var/audit/", true), ("/private/var/mail", false), ("/private/var/mail/", true)]
        .map(|(p, below)| (p.to_owned(), below))
        .into();
    let homes = homes.iter().filter(|h| !h.is_empty() && !h.contains('/')).map(|h| format!("/Users/{h}"));
    for home in homes.chain(["/private/var/root".to_owned()]) {
        for p in crate::reads::HISTORY_PLACES.iter().filter(|p| p.macos) {
            let at = format!("{home}/{}", p.path.join("/"));
            if p.within {
                out.push((format!("{at}/"), true));
            }
            if let [above @ .., _] = p.path && !above.is_empty() {
                out.push((format!("{home}/{}", above.join("/")), false));
            }
            out.push((at, false));
        }
        out.extend([".forward", ".procmailrc", "mbox", "Library/Mail"].map(|n| (format!("{home}/{n}"), false)));
    }
    let data: Vec<_> = out.iter().map(|(p, below)| (format!("/System/Volumes/Data{p}"), *below)).collect();
    out.extend(data);
    out
}

fn reason(kind: Kind) -> &'static str {
    match kind {
        Kind::ShellHistory => "a shell's command history changed from a session",
        Kind::ToolHistory => "a tool's command history changed from a session",
        Kind::SystemLog => "the audit log changed from a session",
        Kind::Accounting => "the record of logins changed from a session",
        Kind::KnownHosts => "the list of known hosts changed from a session",
        Kind::MailSpool => "a mail store changed from a session",
        Kind::MailRule => "a mail rule changed from a session",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{AgentKind, ProcessToken};

    const HOME: &str = "/Users/dev";

    fn judge(path: &str, folder: bool) -> Verdict {
        let a = AgentTag { kind: AgentKind::ClaudeCode, session: "7.1".into(), root_token: ProcessToken::for_test(7, 1), outer: None };
        let d = decide_write(path, folder, Some(&a));
        assert_eq!(d.rule, (d.would == Verdict::Deny).then_some(RULE), "{path}");
        assert_eq!(decide_write(path, folder, None), Decision::ALLOW, "outside every session: {path}");
        d.would
    }

    #[test]
    fn every_history_the_rule_on_reads_names_is_kept() {
        for p in crate::reads::HISTORY_PLACES {
            let at = format!("{HOME}/{}", p.path.join("/"));
            let file = if p.within { format!("{at}/x.history") } else { at.clone() };
            assert_eq!(judge(&file, false) == Verdict::Deny, p.macos, "{file}");
            if p.within {
                assert_eq!((judge(&at, true), judge(&at, false)), (Verdict::Deny, Verdict::Allow), "{at}, moved and not");
            } else {
                assert_eq!(judge(&format!("{file}.new"), false), Verdict::Allow, "{file}.new");
            }
        }
        assert_eq!(judge("/Users/dev/.ZSH_HISTORY", false), Verdict::Deny, "as the volume reads a name");
        assert_eq!(kind_at("/Users/dev/.zsh_history"), Some(Kind::ShellHistory));
        assert_eq!(kind_at("/Users/dev/.python_history"), Some(Kind::ToolHistory));
    }

    /// Every folder between a home and a record is kept from a move, either
    /// way, and a plain file made in one is not judged.
    #[test]
    fn a_folder_above_a_record_is_not_moved() {
        for p in crate::reads::HISTORY_PLACES.iter().filter(|p| p.macos) {
            for n in 1..p.path.len() {
                let above = format!("{HOME}/{}", p.path[..n].join("/"));
                assert_eq!((judge(&above, true), judge(&above, false), judge(&format!("{above}/x"), true)), (Verdict::Deny, Verdict::Allow, Verdict::Allow), "{above}");
            }
        }
        for above in ["/Users/dev/Library/Group Containers/UBF8T346G9.Office", "/private/var/run", "/Users/dev/.bash_sessions"] {
            assert_eq!((judge(above, true), judge(above, false)), (Verdict::Deny, Verdict::Allow), "{above}");
        }
        assert_eq!(judge("/Users/dev/.bash_sessions/A1.history", false), Verdict::Deny);
        assert_eq!((judge("/Users/dev", true), judge("/Users/dev/work", true)), (Verdict::Allow, Verdict::Allow));
    }

    /// Each watched path is a record or the folder of some, and each history
    /// is watched, in every home and root's.
    #[test]
    fn what_is_watched_is_what_is_kept() {
        let all = watched(&["dev".into(), String::new(), "a/b".into()]);
        for (p, below) in &all {
            let at = if *below { format!("{p}x") } else { p.clone() };
            assert_eq!(judge(&at, true), Verdict::Deny, "{at}");
        }
        for home in ["/Users/dev", "/private/var/root"] {
            for p in crate::reads::HISTORY_PLACES.iter().filter(|p| p.macos) {
                let at = format!("{home}/{}", p.path.join("/"));
                assert!(all.contains(&(at.clone(), false)), "{at}");
                assert_eq!(all.contains(&(format!("{at}/"), true)), p.within, "{at}");
                let above = at.rsplit_once('/').unwrap().0;
                assert!(above == home || all.contains(&(above.into(), false)), "{above}");
            }
        }
        assert!(all.contains(&("/Users/dev/.local/share/fish".into(), false)) && all.contains(&("/Users/dev/.cassandra".into(), false)));
        assert!(!all.iter().any(|(p, _)| p.contains("a/b") || p.starts_with("/Users//") || p.ends_with("/.local")));
    }

    #[test]
    fn a_mail_store_and_a_mail_rule_are_kept() {
        for (path, kind) in [
            ("Library/Mail/V10/ABC/INBOX.mbox/Messages/1.emlx", Kind::MailSpool),
            ("Library/Mail/V10/MailData/SyncedRules.plist", Kind::MailRule),
            ("Library/Mail/V10/MailData/UnsyncedRules.plist", Kind::MailRule),
            ("Library/Mail/V10/MailData/RulesActiveState.plist", Kind::MailRule),
            ("Library/Thunderbird/Profiles/a.default/ImapMail/host/INBOX", Kind::MailSpool),
            ("Library/Thunderbird/Profiles/a.default/ImapMail/host/msgFilterRules.dat", Kind::MailRule),
            ("Library/Group Containers/UBF8T346G9.Office/Outlook/Outlook 15 Profiles/Main Profile/Data/x", Kind::MailSpool),
            ("mbox", Kind::MailSpool),
            (".forward", Kind::MailRule),
        ] {
            let at = format!("{HOME}/{path}");
            assert_eq!((judge(&at, false), kind_at(&at)), (Verdict::Deny, Some(kind)), "{at}");
        }
        assert_eq!((judge("/private/var/mail/dev", false), kind_at("/private/var/mail/dev")), (Verdict::Deny, Some(Kind::MailSpool)));
        assert_eq!((judge("/Users/dev/Library/Mail", true), judge("/Users/dev/Library/Mail", false)), (Verdict::Deny, Verdict::Allow));
    }

    #[test]
    fn the_login_and_audit_records_are_kept() {
        for (path, kind) in [("/private/var/run/utmpx", Kind::Accounting), ("/private/var/audit/20261226.not_terminated", Kind::SystemLog)] {
            assert_eq!((judge(path, false), kind_at(path)), (Verdict::Deny, Some(kind)), "{path}");
        }
    }

    /// The known hosts are told and never refused, OpenSSH's own replacing of
    /// them is neither, and a key beside them is another rule's.
    #[test]
    fn the_known_hosts_are_told_but_not_to_openssh() {
        let a = AgentTag { kind: AgentKind::ClaudeCode, session: "7.1".into(), root_token: ProcessToken::for_test(7, 1), outer: None };
        let by = |id: &'static str, platform| Code { signing_id: Some(id), platform, ..Code::UNKNOWN };
        for path in ["/Users/dev/.ssh/known_hosts", "/Users/dev/.ssh/Known_Hosts.old", "/private/etc/ssh/ssh_known_hosts"] {
            for code in [Code::UNKNOWN, by("com.apple.rm", true), by("com.apple.ssh-keygen", false)] {
                let d = decide_known_hosts(path, Some(&a), &code);
                assert_eq!((d.would, d.rule), (Verdict::Log, Some(RULE)), "{path}");
                assert_eq!(decide_known_hosts(path, None, &code), Decision::ALLOW, "outside every session: {path}");
            }
            for id in ["com.apple.ssh", "com.apple.ssh-keygen"] {
                assert_eq!(decide_known_hosts(path, Some(&a), &by(id, true)), Decision::ALLOW, "{id} {path}");
            }
            assert_eq!((judge(path, false), judge(path, true)), (Verdict::Allow, Verdict::Allow), "never refused: {path}");
        }
        for path in ["/Users/dev/.ssh/config", "/Users/dev/.ssh/known_hosts.bak", "/Users/dev/work/.ssh/known_hosts", "/Users/dev/.zsh_history"] {
            assert_eq!(decide_known_hosts(path, Some(&a), &Code::UNKNOWN), Decision::ALLOW, "{path}");
        }
    }

    #[test]
    fn only_root_can_mean_to_write_the_login_record() {
        assert!(reads_logins("/private/var/run/utmpx", 501));
        assert!(!reads_logins("/private/var/run/utmpx", 0));
        assert!(!reads_logins("/private/var/audit/current", 501));
        assert_eq!(judge("/private/var/run/utmpx", false), Verdict::Deny, "refused all the same");
    }

    #[test]
    fn what_only_looks_like_a_record_is_not() {
        for path in [
            "/Users/dev/work/app/.zsh_history",
            "/Users/dev/work/mbox",
            "/Users/dev/.zshrc",
            "/Users/dev/Library/Mailbox/x",
            "/Users/dev/Library/Thunderbird/profiles.ini",
            "/Users/dev/.ssh/known_hosts",
            "/private/var/log/system.log",
            "/private/var/run/utmpx2",
            "relative/.zsh_history",
            "",
        ] {
            assert_eq!((judge(path, false), judge(path, true)), (Verdict::Allow, Verdict::Allow), "{path}");
        }
        assert_eq!(judge(&format!("/Users/dev/.zsh_sessions/{}", "a".repeat(MAX_PATH)), false), Verdict::Allow);
    }
}
