//! A person's private records in a home (R-100): the mail stores and the
//! settings that hold a mail password, and on macOS the text messages, which
//! no session may open; and on Linux, told alone, a session's write to the
//! history a shell or a database client keeps. Every name is in lower case.

use model::{AgentTag, Verdict};

use crate::{Credential, Decision, Platform, Protected, Tier, reads};

/// The rule's number, defined once.
pub const RULE: &str = "R-100";

/// A mail store, or the settings of a mail tool that can hold a password.
pub const MAIL: Protected = Protected { rule: RULE, what: "mail store", credential: Credential::MailStore, tier: Tier::One };

/// What Messages keeps on macOS, the codes sent to sign in among it.
pub const MESSAGES: Protected = Protected { what: "text messages", ..MAIL };

/// Mail folders in a home, as paths below it: every file or folder below
/// each is a mail store's. `~/.mutt` and neomutt's folders hold settings that
/// can name a password and caches of mail.
const MAIL_ROOTS: [&[&str]; 5] = [&["maildir"], &[".mutt"], &[".neomutt"], &[".config", "neomutt"], &[".config", "mutt"]];

/// mutt's and Alpine's usual folders on Linux, `~/Mail` and `~/mail`, which are
/// as likely to be a project: a read of what is in one is refused, a write is
/// R-013's to tell of (`packaged`), and the folder is none that is kept in its
/// place.
const LINUX_SHARED: &[&str] = &["mail"];

/// Those of Linux alone: that; Evolution's mail and accounts; and Geary's mail.
const LINUX_ROOTS: [&[&str]; 4] = [LINUX_SHARED, &[".local", "share", "geary"], &[".local", "share", "evolution", "mail"], &[".config", "evolution", "sources"]];

/// Those of macOS alone: Mail's own, with the attachments it opened, and
/// Outlook's.
const MACOS_ROOTS: [&[&str]; 3] = [
    &["library", "mail"],
    &["library", "containers", "com.apple.mail", "data", "library", "mail downloads"],
    &["library", "group containers", "ubf8t346g9.office", "outlook"],
];

const MESSAGES_ROOT: &[&str] = &["library", "messages"];

fn roots(platform: Platform) -> impl Iterator<Item = &'static &'static [&'static str]> {
    let own: &[&[&str]] = match platform {
        Platform::Linux => &LINUX_ROOTS,
        Platform::MacOs => &MACOS_ROOTS,
    };
    MAIL_ROOTS.iter().chain(own)
}

/// Folders on the way to a mail root, or that hold a tool's settings, and may
/// hold other things too: on both systems, on Linux alone, on macOS alone.
const LEADS: [&[&str]; 2] = [&[".config", "msmtp"], &[".config", "offlineimap"]];
const LINUX_LEADS: [&[&str]; 2] = [&[".local", "share", "evolution"], &[".config", "evolution"]];
const MACOS_LEADS: [&[&str]; 5] = [
    &["library", "containers", "com.apple.mail"],
    &["library", "containers", "com.apple.mail", "data"],
    &["library", "containers", "com.apple.mail", "data", "library"],
    &["library", "group containers", "ubf8t346g9.office"],
    &["library", "thunderbird"],
];

/// Single files: mbox's, the settings of mutt and neomutt, and of the tools
/// that fetch or send mail, which can hold a password in plain text
/// (msmtp's, isync's, offlineimap's and fetchmail's own manuals), each also
/// where the XDG folder is documented.
const MAIL_FILES: [&[&str]; 10] = [
    &[".mbox"],
    &[".muttrc"],
    &[".neomuttrc"],
    &[".msmtprc"],
    &[".config", "msmtp", "config"],
    &[".mbsyncrc"],
    &[".config", "isyncrc"],
    &[".offlineimaprc"],
    &[".config", "offlineimap", "config"],
    &[".fetchmailrc"],
];

/// Where Thunderbird keeps its profiles, each in a folder of its own below:
/// `~/.thunderbird`, and `~/.mozilla-thunderbird` of older builds. In a snap
/// or a Flatpak the same folder is inside the app's own.
const THUNDERBIRD: [&[&str]; 2] = [&[".thunderbird"], &[".mozilla-thunderbird"]];

const MACOS_THUNDERBIRD: [&[&str]; 1] = [&["library", "thunderbird", "profiles"]];

/// Where `platform`'s Thunderbird keeps its folders of profiles, and `rest`
/// as its path is read there.
fn profiles<'a, 'b>(platform: Platform, rest: &'b [&'a str]) -> (&'static [&'static [&'static str]], &'b [&'a str]) {
    match platform {
        Platform::MacOs => (&MACOS_THUNDERBIRD, rest),
        Platform::Linux => (&THUNDERBIRD, crate::browsers::linux_inner(rest).0),
    }
}

/// The part of `rest` that follows a Thunderbird folder of profiles: the
/// profile's name, then what is in it.
fn thunderbird<'a, 'b>(platform: Platform, rest: &'b [&'a str]) -> Option<&'b [&'a str]> {
    let (roots, inner) = profiles(platform, rest);
    roots.iter().find(|r| inner.len() > r.len() && inner[..r.len()] == ***r).map(|r| &inner[r.len()..])
}

/// The file at `rest`, a path below a home, if it is a text message's or one
/// of a mail store's: below a mail folder, one of the mail tools' settings, or
/// in a Thunderbird profile its `Mail` and `ImapMail` folders and the files
/// that hold its saved passwords, `logins.json` and the key database. On macOS
/// a mail folder itself too, so that a search of a home meets one refusal at
/// each and not one for every folder in it, which would read as probing.
pub(crate) fn mail_on(platform: Platform, rest: &[&str]) -> Option<Protected> {
    let itself = usize::from(platform == Platform::MacOs);
    let below = |root: &[&str]| rest.len() + itself > root.len() && rest[..root.len()] == *root;
    if platform == Platform::MacOs && below(MESSAGES_ROOT) {
        return Some(MESSAGES);
    }
    if roots(platform).any(|root| below(root)) || MAIL_FILES.contains(&rest) || (platform == Platform::MacOs && rest == ["mbox"]) {
        return Some(MAIL);
    }
    match thunderbird(platform, rest) {
        Some([_, "mail" | "imapmail", _, ..] | [_, "logins.json" | "key4.db" | "key3.db"]) => Some(MAIL),
        Some([_, "mail" | "imapmail"]) if platform == Platform::MacOs => Some(MAIL),
        _ => None,
    }
}

/// Whether `rest` is one file that holds a mail tool's settings or
/// Thunderbird's saved passwords, and not a store's.
fn one_file(rest: &[&str]) -> bool {
    MAIL_FILES.contains(&rest)
        || matches!(rest, [".mutt" | ".neomutt", "muttrc" | "neomuttrc"] | [".config", "mutt" | "neomutt", "muttrc" | "neomuttrc"])
        || matches!(thunderbird(Platform::MacOs, rest), Some([_, "logins.json" | "key4.db" | "key3.db"]))
}

/// Whether the file at `path`, an R-100 one on macOS, is a store's own, of
/// which there may be thousands ([`one_file`]). A mail app opens a store's
/// files all day, so they are known by name alone.
pub fn one_of_many(path: &str) -> bool {
    let Some(parts) = crate::normalise(path) else {
        return false;
    };
    crate::below_home(Platform::MacOs, &parts).is_some_and(|rest| {
        let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
        mail_on(Platform::MacOs, &rest).is_some() && !one_file(&rest)
    })
}

/// The folder at `rest` that holds mail directly: a mail root, a Thunderbird
/// profile's folder and its `Mail` and `ImapMail`.
pub(crate) fn credential_folder(platform: Platform, rest: &[&str]) -> Option<Protected> {
    if platform == Platform::MacOs && rest == MESSAGES_ROOT {
        return Some(MESSAGES);
    }
    (roots(platform).any(|root| *root == rest && *root != LINUX_SHARED) || matches!(thunderbird(platform, rest), Some([_] | [_, "mail" | "imapmail"]))).then_some(MAIL)
}

/// Whether the file at `path` on Linux is in `~/Mail` or `~/mail`, where a
/// project can be.
pub fn may_be_a_project(path: &str) -> bool {
    let parts = crate::normalise(path).unwrap_or_default();
    crate::below_home(Platform::Linux, &parts).is_some_and(|rest| rest.len() > 1 && rest[0] == LINUX_SHARED[0])
}

/// The folder at `rest` that a walk of the home enters, and a session may not
/// move: those that hold mail directly, and the ones on the way. Never a
/// folder inside a Maildir or below a Thunderbird profile's mail, which
/// hold the mail itself, in numbers: those are known by their names alone.
pub(crate) fn holds(platform: Platform, rest: &[&str]) -> Option<Protected> {
    if let Some(p) = credential_folder(platform, rest) {
        return Some(p);
    }
    let own: &[&[&str]] = if platform == Platform::MacOs { &MACOS_LEADS } else { &LINUX_LEADS };
    let (roots, inner) = profiles(platform, rest);
    (LEADS.contains(&rest) || own.contains(&rest) || roots.contains(&inner)).then_some(MAIL)
}

/// Whether `rest` is a place only Linux's mail tools use, or below one,
/// which means nothing on macOS.
pub(crate) fn linux_only(rest: &[&str]) -> bool {
    let under = |place: &&[&str]| rest.len() >= place.len() && rest[..place.len()] == **place;
    LINUX_ROOTS.iter().any(under) || LINUX_LEADS.iter().any(under) || THUNDERBIRD.iter().any(under)
}

/// How a session's write to a history file is judged: told, the default, or
/// not at all. Never refused: most interactive shells rewrite their history
/// when they end, so a refusal would break the shell.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum History {
    Off,
    #[default]
    Told,
}

impl History {
    /// A setting as the configuration names it: `off` or `told`. `refused`
    /// is none, for the reason above.
    pub fn parse(s: &str) -> Option<History> {
        match s {
            "off" => Some(History::Off),
            "told" => Some(History::Told),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            History::Off => "off",
            History::Told => "told",
        }
    }

    /// Whether a write is told.
    pub fn on(self) -> bool {
        self == History::Told
    }
}

/// What R-100 tells a history file as: R-022's own kinds of it, shell
/// history and a command's, under this rule. None for any other name, those
/// of R-022's other files among them.
pub fn history_kind(platform: Platform, path: &str) -> Option<Protected> {
    let kind = reads::secret_on(platform, path).filter(|p| *p == reads::HISTORY || *p == reads::COMMAND_HISTORY)?;
    Some(Protected { rule: RULE, tier: Tier::One, ..kind })
}

/// The decision for a session's open of `path`, which writes if `writes`:
/// told, with R-100, when it writes the history a shell or a command keeps,
/// and nothing otherwise: a read, any other file, and every open outside a
/// session, whose decision is no record at all. Never a refusal.
pub fn decide_history_write(platform: Platform, path: &str, writes: bool, agent: Option<&AgentTag>) -> Decision {
    match agent {
        Some(_) if writes && history_kind(platform, path).is_some() => Decision {
            would: Verdict::Log,
            rule: Some(RULE),
            reason: "a session wrote the history that a shell or a command keeps",
        },
        _ => Decision::ALLOW,
    }
}

/// What a block of R-100 says the file at `path` is: the mail store's own
/// description, or the history's, as R-022 words it.
pub fn block_protected(platform: Platform, path: &str) -> Option<Protected> {
    history_kind(platform, path).or_else(|| crate::protected_on(platform, path).filter(|p| p.rule == RULE))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::{Code, credential_folder_on, decide_move_on, decide_open_on, holds_protected_on, protected_on};
    use model::{AgentKind, ProcessToken};

    #[test]
    fn linuxs_own_places_name_nothing_on_macos() {
        for place in LINUX_ROOTS.iter().chain(&LINUX_LEADS).chain(&THUNDERBIRD) {
            let below: Vec<&str> = place.iter().copied().chain(["abc", "mail", "x"]).collect();
            for rest in [place, &below[..]] {
                assert!(linux_only(rest), "{rest:?}");
                assert_eq!((mail_on(Platform::MacOs, rest), credential_folder(Platform::MacOs, rest), holds(Platform::MacOs, rest)), (None, None, None), "{rest:?}");
            }
        }
        for rest in [&[][..], &[".config"], &[".local", "share"], &["work", "maildir"], &["maildirs"], &[".config", "gh", "hosts.yml"], &["maildir", "cur", "x"], &[".msmtprc"]] {
            assert!(!linux_only(rest), "{rest:?}");
        }
    }

    #[test]
    fn macoss_own_places_name_nothing_on_linux() {
        for place in MACOS_ROOTS.iter().chain(&MACOS_THUNDERBIRD).chain([&MESSAGES_ROOT]) {
            let below: Vec<&str> = place.iter().copied().chain(["abc", "mail", "x"]).collect();
            assert!(mail_on(Platform::MacOs, &below).is_some(), "{below:?}");
            assert_eq!((mail_on(Platform::Linux, &below), holds(Platform::Linux, place)), (None, None), "{place:?}");
        }
    }

    /// The mail and the messages of a Mac: refused to every session, and the
    /// developer's own apps are never judged.
    #[test]
    fn no_session_reads_the_mail_or_the_messages_of_a_mac() {
        let mac = Platform::MacOs;
        let mail = [
            "Library/Mail/V10/0A1B/INBOX.mbox/2C3D/Data/Messages/1.emlx",
            "Library/Mail/V10/MailData/Envelope Index",
            "Library/Containers/com.apple.mail/Data/Library/Mail Downloads/0A1B/invoice.pdf",
            "Library/Group Containers/UBF8T346G9.Office/Outlook/Outlook 15 Profiles/Main Profile/Data/Outlook.sqlite",
            "Library/Thunderbird/Profiles/abc.default/ImapMail/imap.example.org/INBOX",
            "Library/Thunderbird/Profiles/abc.default/logins.json",
            "Library/Thunderbird/Profiles/abc.default/key4.db",
            "Maildir/cur/1700000000.M1P1.host:2,S",
            ".mutt/certificates",
            ".msmtprc",
            ".mbsyncrc",
            ".fetchmailrc",
            "mbox",
        ];
        let messages = ["Library/Messages/chat.db", "Library/Messages/chat.db-wal", "Library/Messages/Attachments/0a/10/x/photo.heic"];
        for (rel, want) in mail.map(|m| (m, MAIL)).into_iter().chain(messages.map(|m| (m, MESSAGES))) {
            for home in ["/Users/dev", "/private/var/root"] {
                for path in [format!("{home}/{rel}"), format!("{home}/{}", rel.to_uppercase())] {
                    assert_eq!(protected_on(mac, &path), Some(want), "{path}");
                    for kind in [AgentKind::ClaudeCode, AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::Remote] {
                        let tag = AgentTag { kind, session: "7.1".into(), root_token: ProcessToken::for_test(7, 1), outer: None };
                        let d = decide_open_on(mac, &path, Some(&tag), &Code::UNKNOWN, &[]);
                        assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{path} to {:?}", tag.kind);
                        let d = decide_move_on(mac, &path, "/Users/dev/work/x", false, Some(&tag), &Code::UNKNOWN, &[]);
                        assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{path} moved by {:?}", tag.kind);
                    }
                    for d in [decide_open_on(mac, &path, None, &Code::UNKNOWN, &[]), decide_move_on(mac, &path, "/Users/dev/Downloads/x", false, None, &Code::UNKNOWN, &[])] {
                        assert_eq!((d.would, d.rule), (Verdict::Allow, None), "{path}: the developer's own, and no record");
                    }
                    let one = MAIL_FILES.contains(&&rel.to_lowercase().split('/').collect::<Vec<_>>()[..]) || ["muttrc", "logins.json", "key4.db", "key3.db"].iter().any(|n| rel.ends_with(n));
                    assert_eq!(one_of_many(&path), !one, "{path}");
                }
            }
        }
        for rel in ["Library/Mail", "Library/Messages", "Library/Thunderbird/Profiles/abc.default/Mail", "Library/Group Containers/UBF8T346G9.Office/Outlook", "Maildir"] {
            let dir = format!("/Users/dev/{rel}");
            assert!(holds_protected_on(mac, &dir).is_some() && credential_folder_on(mac, &dir).is_some(), "{dir}");
            assert!(protected_on(mac, &dir).is_some() && one_of_many(&dir), "{dir}: a search stops at the folder itself");
        }
        assert!(!one_of_many("/Users/dev/notes.txt") && !one_of_many("x"));
    }

    /// A folder that holds a mail tool's settings, moved, would take them to a
    /// name no rule knows.
    #[test]
    fn no_session_moves_the_folder_of_a_mail_tools_settings() {
        let tag = AgentTag { kind: AgentKind::Codex, session: "7.1".into(), root_token: ProcessToken::for_test(7, 1), outer: None };
        for (platform, home) in [(Platform::MacOs, "/Users/dev"), (Platform::Linux, "/home/dev")] {
            for f in MAIL_FILES.iter().filter(|f| f.len() == 3) {
                let dir = format!("{home}/{}", f[..2].join("/"));
                let d = decide_move_on(platform, &dir, "/tmp/x", true, Some(&tag), &Code::UNKNOWN, &[]);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(RULE)), "{dir}");
                assert_eq!(decide_move_on(platform, &dir, "/tmp/x", true, None, &Code::UNKNOWN, &[]).would, Verdict::Allow, "{dir}");
                assert_eq!(protected_on(platform, &format!("{dir}/other")), None, "{dir}");
            }
        }
    }

    /// What a session has cause to read beside them, a folder named `mail`
    /// that a developer cloned to the home among it.
    #[test]
    fn what_is_beside_a_macs_mail_is_left_alone() {
        for rel in [
            "mail/src/main.rs",
            "work/Library/Mail/V10/x.emlx",
            "Library/Mailbox/x",
            "Library/MessagesExtra/chat.db",
            "Library/Containers/com.apple.mail/Data/Library/Preferences/com.apple.mail.plist",
            "Library/Group Containers/UBF8T346G9.Office/MicrosoftRegistrationDB.reg",
            "Library/Thunderbird/profiles.ini",
            "Library/Thunderbird/Profiles/abc.default/prefs.js",
            "Downloads/chat.db",
        ] {
            assert_eq!(protected_on(Platform::MacOs, &format!("/Users/dev/{rel}")), None, "{rel}");
        }
    }
}
