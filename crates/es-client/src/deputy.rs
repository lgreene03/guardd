//! System programs that act for whoever asks them, judged where they act.
//!
//! The preferences daemon, `cfprefsd`, writes `<path>.plist` wherever a
//! preference domain given as a path names, for `defaults` and for any
//! program that calls the preferences API, `osascript`'s JavaScript among
//! them, and it resolves that path itself: a relative one against the
//! asker's own preferences folder, a folder link by following it. Judging the
//! asker's path at its exec cannot be made sound, so the daemon's own writes
//! are judged where they land, on self-protection's client, which unmutes it
//! and selects the places below by target path: no preference domain lives in a
//! launchd job folder, in the directory's account records or in launchd's
//! record of switched-off jobs, so the daemon's change to any of them is
//! refused whoever asked it, the developer included, as its change to Guard's
//! own files is. A session's own change to launchd's record is refused too,
//! since only launchd keeps it. Which preferences decide what a terminal or the
//! login window runs, and the run of `sysdiagnose` naming one of Guard's
//! processes, are judged here too.

use model::{AgentTag, EventKind, Verdict};
use policy::tamper::Act;

/// The system daemons that write a file wherever whoever asks them says,
/// so that no session is known for what they do: the preferences daemon,
/// the per-user one as the developer and root's as root. Kept muted on the
/// main client, where it would bring every preference write on the Mac, and
/// unmuted on self-protection's, which is sent only what is aimed at the
/// places it selects.
pub const DEPUTIES: [&str; 1] = ["/usr/sbin/cfprefsd"];

/// A place the preferences daemon may not write for anyone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// A launchd job folder: `/Library/LaunchAgents`, `/Library/LaunchDaemons`
    /// and each home's `Library/LaunchAgents`, root's among them.
    JobFolder,
    /// The local directory's account records, `/var/db/dslocal`.
    AccountRecords,
    /// launchd's record of the jobs switched off or on,
    /// `/var/db/com.apple.xpc.launchd`.
    LaunchdOverrides,
}

/// `path`'s components, folded as APFS folds names, `.` and `..` resolved, with
/// `/System/Volumes/Data` dropped and `/var` read as `/private/var`; None
/// for a relative path.
pub(crate) fn parts(path: &str) -> Option<Vec<String>> {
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

/// The place `path` is in, or is, if any.
pub fn place(path: &str) -> Option<Place> {
    let p = parts(path)?;
    let all: Vec<&str> = p.iter().map(String::as_str).collect();
    match all.as_slice() {
        ["library", "launchagents" | "launchdaemons", ..]
        | ["users", _, "library", "launchagents", ..]
        | ["private", "var", "root", "library", "launchagents", ..] => Some(Place::JobFolder),
        ["private", "var", "db", "dslocal", ..] => Some(Place::AccountRecords),
        ["private", "var", "db", "com.apple.xpc.launchd", ..] => Some(Place::LaunchdOverrides),
        _ => None,
    }
}

/// The target-path prefixes self-protection selects for these places,
/// given the homes under `/Users` at its start: each with a slash after it,
/// and again under `/System/Volumes/Data`, where Endpoint Security may
/// report the data volume's files, as `policy::tamper::mute_prefixes` does
/// for Guard's own. A home made after the start is not selected until
/// `guardd` starts again.
pub fn selected(homes: &[String]) -> Vec<String> {
    let mut base = vec![
        "/Library/LaunchAgents".to_owned(),
        "/Library/LaunchDaemons".to_owned(),
        "/private/var/root/Library/LaunchAgents".to_owned(),
        "/private/var/db/dslocal".to_owned(),
        "/private/var/db/com.apple.xpc.launchd".to_owned(),
    ];
    base.extend(homes.iter().filter(|h| !h.is_empty() && !h.contains('/')).map(|h| format!("/Users/{h}/Library/LaunchAgents")));
    base.iter().flat_map(|b| [format!("{b}/"), format!("/System/Volumes/Data{b}/")]).collect()
}

/// Whether an act puts a launchd job in a job folder: a file named `.plist`,
/// not Guard's own, made, written, copied, linked or moved there. `paths` are
/// the act's, a move's destination the second.
pub fn puts_job(act: Act, event: EventKind, paths: &[String]) -> bool {
    use EventKind::{AuthClone, AuthCopyfile, AuthCreate, AuthLink, AuthOpen, AuthRename};
    let at = match event {
        AuthOpen if act == Act::Write => paths.first(),
        AuthCreate | AuthCopyfile => paths.first(),
        AuthRename | AuthLink | AuthClone => paths.get(1),
        _ => None,
    };
    at.is_some_and(|p| model::name::fold(p).ends_with(".plist") && place(p) == Some(Place::JobFolder) && !policy::tamper::is_guard(p))
}

/// Whether an act changes what it is aimed at.
fn changes(act: Act) -> bool {
    matches!(act, Act::Write | Act::Create | Act::Delete | Act::Change | Act::Move)
}

/// The decision on a change by the program at `actor`, in the session
/// `agent` if any, to the files `paths`, as self-protection judges it for
/// the places it selects beyond Guard's own: a deputy's change to Guard's
/// files (R-008), to a launchd job folder or the account records (R-013),
/// or to launchd's record (R-008), refused whoever asked it; and a
/// session's own change to launchd's record (R-008). Anything else is left
/// to `policy::tamper::decide`, and a session's other writes to the main
/// client.
pub fn decide(actor: &str, act: Act, paths: &[&str], agent: Option<&AgentTag>) -> policy::Decision {
    if !changes(act) {
        return policy::Decision::ALLOW;
    }
    let refused = |rule, reason| policy::Decision {
        would: Verdict::Deny,
        rule: Some(rule),
        reason,
    };
    let places: Vec<Place> = paths.iter().filter_map(|p| place(p)).collect();
    if DEPUTIES.contains(&actor) {
        let anyone = AgentTag {
            kind: model::AgentKind::ClaudeCode,
            session: String::new(),
            root_token: model::ProcessToken::default(),
            outer: None,
        };
        if policy::tamper::decide(act, paths, Some(&anyone), false).would == Verdict::Deny {
            return refused(policy::tamper::RULE, "Guard's file changed by the preferences daemon, which writes for whoever asks it");
        }
        if places.contains(&Place::LaunchdOverrides) {
            return refused(policy::tamper::RULE, "launchd's record of switched-off jobs changed by the preferences daemon, which writes for whoever asks it");
        }
        if places.contains(&Place::JobFolder) {
            return refused(policy::persist::RULE, "a launchd job's plist written by the preferences daemon, which writes for whoever asks it");
        }
        if places.contains(&Place::AccountRecords) {
            return refused(policy::persist::RULE, "an account record written by the preferences daemon, which writes for whoever asks it");
        }
        return policy::Decision::ALLOW;
    }
    if agent.is_some() && places.contains(&Place::LaunchdOverrides) {
        return refused(policy::tamper::RULE, "launchd's record of switched-off jobs changed from an agent session");
    }
    policy::Decision::ALLOW
}

/// The preference files that choose what a terminal or the login window runs,
/// by name, in any `Library/Preferences` or its `ByHost` folder: Terminal's,
/// whose `Shell` and `CommandString` a new window runs; iTerm2's, which can be
/// pointed at a folder of preferences of anyone's choosing; and the login
/// window's, whose `LoginHook` runs as root. Also the browsers' own, whose
/// policies choose the extensions they run (Chrome's macOS quick start,
/// Mozilla's policy templates; Chromium's, Edge's and Brave's domains
/// unverified); LaunchServices' handlers, which choose the program each file
/// type and URL opens, in its own folder there; and library validation's
/// switch, which lets a program load code another team signed (CIS's macOS
/// benchmark).
const RUNS_LATER: [&str; 10] = [
    "com.apple.terminal",
    "com.googlecode.iterm2",
    "com.apple.loginwindow",
    "com.google.chrome",
    "org.chromium.chromium",
    "com.microsoft.edge",
    "com.brave.browser",
    "org.mozilla.firefox",
    "com.apple.launchservices.secure",
    "com.apple.security.libraryvalidation",
];

/// Whether a held write of the named `domain` is refused late whoever asks:
/// Terminal's, iTerm2's and the login window's, as before. The
/// domains added since are refused late only to a session.
pub fn refused_late_whoever(domain: &str) -> bool {
    RUNS_LATER[..3].contains(&domain)
}

/// The named domain among [`RUNS_LATER`] that `domain` is, folded as APFS
/// folds the name of its file.
pub fn runs_later_domain(domain: &str) -> Option<&'static str> {
    let domain = model::name::fold(domain);
    RUNS_LATER.iter().copied().find(|d| *d == domain)
}

/// Whether `path` is one of [`RUNS_LATER`]'s preference files.
pub fn runs_later_file(path: &str) -> bool {
    let Some(p) = parts(path) else {
        return false;
    };
    let Some((name, folder)) = p.split_last() else {
        return false;
    };
    let in_prefs = folder.ends_with(&["library".to_owned(), "preferences".to_owned()])
        || folder.ends_with(&["library".to_owned(), "preferences".to_owned(), "byhost".to_owned()])
        || folder.ends_with(&["library".to_owned(), "preferences".to_owned(), "com.apple.launchservices".to_owned()]);
    in_prefs
        && RUNS_LATER
            .iter()
            .any(|d| name.strip_prefix(d).is_some_and(|rest| rest == ".plist" || (rest.starts_with('.') && rest.ends_with(".plist"))))
}

/// Whether `path` is a folder that holds [`RUNS_LATER`]'s preference files:
/// a `Library/Preferences`, its `ByHost` or its `com.apple.LaunchServices`
/// folder. The folders above, a `Library` and a home, are R-013's already.
pub fn runs_later_folder(path: &str) -> bool {
    let Some(p) = parts(path) else {
        return false;
    };
    let all: Vec<&str> = p.iter().map(String::as_str).collect();
    matches!(all.as_slice(), [.., "library", "preferences"] | [.., "library", "preferences", "byhost" | "com.apple.launchservices"])
}

/// The decision on a session's change at `path`, a folder put or moved
/// there with `folder`: refused under R-013 when it is one of
/// [`RUNS_LATER`]'s preference files, or a folder that holds them, since
/// moving one whole would put a file of a session's in its place.
pub fn decide_pref_write(path: &str, folder: bool, agent: Option<&AgentTag>) -> policy::Decision {
    if agent.is_none() || !(runs_later_file(path) || (folder && runs_later_folder(path))) {
        return policy::Decision::ALLOW;
    }
    policy::Decision {
        would: Verdict::Deny,
        rule: Some(policy::persist::RULE),
        reason: "a preference file that chooses what runs later, or its folder, changed from an agent session",
    }
}

/// `sysdiagnose`, by path and by its Apple signing identifier, as
/// `codesign -dv` reports it on macOS 26.
const SYSDIAGNOSE: (&str, &str) = ("/usr/bin/sysdiagnose", "com.apple.sysdiagnose");

/// Whether an exec runs `sysdiagnose`.
pub fn runs_sysdiagnose(path: &str, signing_id: Option<&str>, platform: bool) -> bool {
    path.eq_ignore_ascii_case(SYSDIAGNOSE.0) || (platform && signing_id == Some(SYSDIAGNOSE.1))
}

/// sysdiagnose's options whose value is a folder or a volume, case and all
/// (`man sysdiagnose`, macOS 26).
const SYSDIAGNOSE_FOLDERS: [&str; 2] = ["-f", "-V"];

/// The decision on a session's run of `sysdiagnose` with `args`, argv[0] first,
/// read whole or not: refused under R-008 when the process it names is one of
/// Guard's, by `own_pid`, `guardd`'s, or by a name holding "guard", since the
/// tools the system runs for it suspend that process from outside the session;
/// one not read whole could name one among what was left out. Its options are
/// not parsed, since some that take a value are in no manual and could hide the
/// name after them: only an absolute path right after an option for a folder is
/// taken for one.
pub fn decide_sysdiagnose(args: &[String], whole: bool, own_pid: u32, agent: Option<&AgentTag>) -> policy::Decision {
    if agent.is_none() {
        return policy::Decision::ALLOW;
    }
    let own = own_pid.to_string();
    let named = args.windows(2).any(|w| {
        let folder = SYSDIAGNOSE_FOLDERS.contains(&w[0].as_str()) && w[1].starts_with('/');
        !folder && (w[1] == own || w[1].to_ascii_lowercase().contains("guard"))
    });
    if !named && whole {
        return policy::Decision::ALLOW;
    }
    policy::Decision {
        would: Verdict::Deny,
        rule: Some(policy::tamper::RULE),
        reason: "a system diagnosis of Guard's process asked from an agent session, which would suspend it",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent() -> AgentTag {
        AgentTag {
            kind: model::AgentKind::ClaudeCode,
            session: "1.1".into(),
            root_token: model::ProcessToken::default(),
            outer: None,
        }
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    const PREFS: &str = "/usr/sbin/cfprefsd";

    /// The preferences daemon may change none of Guard's files, for anyone; its
    /// reads, and its writes elsewhere, are not this rule's.
    #[test]
    fn the_preferences_daemon_may_not_change_guards_files_for_anyone() {
        let plist = "/Library/LaunchDaemons/local.guard.guardd.plist";
        for act in [Act::Write, Act::Create, Act::Delete, Act::Change, Act::Move] {
            let d = decide(PREFS, act, &[plist], None);
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-008")), "{act:?}");
            assert_eq!(decide(PREFS, act, &["/private/tmp/x.plist", "/Library/Application Support/Guard/guardd.json"], None).rule, Some("R-008"));
            assert_eq!(decide(PREFS, act, &["/Users/dev/Library/Preferences/x.plist"], None).rule, None, "{act:?}");
            assert_eq!(decide("/usr/bin/plutil", act, &[plist], None).rule, None, "{act:?} not a deputy");
        }
        assert_eq!(decide(PREFS, Act::Other, &[plist], None).rule, None);
        assert_eq!(decide(PREFS, Act::Signal(15), &[plist], None).rule, None);
    }

    /// The daemon's write into a launchd job folder or the account records is
    /// refused under R-013 whoever asked, however the asker named the path,
    /// since this is the path the kernel resolved; and into launchd's record
    /// under R-008. Anyone else's write there is not this rule's, but a
    /// session's to launchd's record is.
    #[test]
    fn the_preferences_daemon_may_not_plant_a_job_or_an_account_for_anyone() {
        for (path, rule) in [
            ("/Users/dev/Library/LaunchAgents/job.plist", "R-013"),
            ("/Users/dev/Library/LaunchAgents/.dat.tmp", "R-013"),
            ("/System/Volumes/Data/Users/dev/Library/LaunchAgents/job.plist", "R-013"),
            ("/Library/LaunchAgents/job.plist", "R-013"),
            ("/Library/LaunchDaemons/job.plist", "R-013"),
            ("/private/var/root/Library/LaunchAgents/job.plist", "R-013"),
            ("/var/db/dslocal/nodes/Default/users/dev.plist", "R-013"),
            ("/private/var/db/com.apple.xpc.launchd/disabled.plist", "R-008"),
        ] {
            for act in [Act::Create, Act::Write, Act::Move] {
                let d = decide(PREFS, act, &[path], None);
                assert_eq!((d.would, d.rule), (Verdict::Deny, Some(rule)), "{path} {act:?}");
                assert_eq!(decide("/bin/cp", act, &[path], None).rule, None, "the developer's own: {path}");
            }
            assert_eq!(decide(PREFS, Act::Other, &[path], None).rule, None, "a read: {path}");
        }
        let overrides = "/private/var/db/com.apple.xpc.launchd/disabled.plist";
        let d = decide("/usr/libexec/PlistBuddy", Act::Write, &[overrides], Some(&agent()));
        assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-008")));
        assert_eq!(decide("/sbin/launchd", Act::Write, &[overrides], None).rule, None, "launchd's own");
        // A session's job plist is the main client's to judge (R-013).
        assert_eq!(decide("/bin/cp", Act::Create, &["/Users/dev/Library/LaunchAgents/job.plist"], Some(&agent())).rule, None);
    }

    #[test]
    fn a_job_put_in_a_job_folder_is_known_however_it_is_put() {
        let puts = |act, event, paths: &[&str]| puts_job(act, event, &paths.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>());
        let (job, other) = ("/Users/dev/Library/LaunchAgents/x.plist", "/private/tmp/x.plist");
        for at in [job, "/Library/LaunchDaemons/x.PLIST", "/Library/LaunchAgents/x.plist", "/System/Volumes/Data/Users/dev/Library/LaunchAgents/x.plist"] {
            assert!(puts(Act::Write, EventKind::AuthOpen, &[at]), "{at}");
            assert!(puts(Act::Create, EventKind::AuthCreate, &[at]) && puts(Act::Create, EventKind::AuthCopyfile, &[at]), "{at}");
            for event in [EventKind::AuthRename, EventKind::AuthLink, EventKind::AuthClone] {
                assert!(puts(Act::Move, event, &[other, at]), "{at} {event:?}");
                assert!(!puts(Act::Move, event, &[at, other]), "taken away: {at} {event:?}");
            }
        }
        assert!(!puts(Act::Read, EventKind::AuthOpen, &[job]) && !puts(Act::Other, EventKind::AuthOpen, &[job]), "a read");
        assert!(!puts(Act::Delete, EventKind::AuthUnlink, &[job]) && !puts(Act::Change, EventKind::AuthSetmode, &[job]));
        for at in ["/Library/LaunchDaemons/local.guard.guardd.plist", "/Library/LaunchAgents/local.guard.notify.plist", "/Users/dev/Library/LaunchAgents/.dat.tmp", "/Users/dev/Library/Preferences/x.plist", "/private/var/db/com.apple.xpc.launchd/disabled.plist"] {
            assert!(!puts(Act::Create, EventKind::AuthCreate, &[at]), "{at}");
        }
    }

    #[test]
    fn self_protection_selects_each_place_for_each_home() {
        let s = selected(&["dev".to_owned(), "Shared".to_owned(), "../x".to_owned(), String::new()]);
        for want in [
            "/Library/LaunchAgents/",
            "/Library/LaunchDaemons/",
            "/Users/dev/Library/LaunchAgents/",
            "/Users/Shared/Library/LaunchAgents/",
            "/private/var/root/Library/LaunchAgents/",
            "/private/var/db/dslocal/",
            "/private/var/db/com.apple.xpc.launchd/",
            "/System/Volumes/Data/Users/dev/Library/LaunchAgents/",
        ] {
            assert!(s.iter().any(|p| p == want), "{want}");
        }
        assert!(!s.iter().any(|p| p.contains("..")), "{s:?}");
        for p in &s {
            assert!(place(p.trim_end_matches('/')).is_some() || place(&format!("{p}x")).is_some(), "{p}");
        }
    }

    /// The preference files that choose what a terminal or the login window
    /// runs are refused to a session's own writes.
    #[test]
    fn a_session_may_not_write_what_a_terminal_or_the_login_window_runs() {
        let a = agent();
        for p in [
            "/Users/dev/Library/Preferences/com.apple.Terminal.plist",
            "/Users/dev/Library/Preferences/com.googlecode.iterm2.plist",
            "/Library/Preferences/com.apple.loginwindow.plist",
            "/var/root/Library/Preferences/com.apple.loginwindow.plist",
            "/Users/dev/Library/Preferences/ByHost/com.apple.loginwindow.0000-1111.plist",
            "/Users/dev/Library/Preferences/com.google.Chrome.plist",
            "/Users/dev/Library/Preferences/org.chromium.Chromium.plist",
            "/Users/dev/Library/Preferences/com.microsoft.Edge.plist",
            "/Users/dev/Library/Preferences/com.brave.Browser.plist",
            "/Users/dev/Library/Preferences/org.mozilla.firefox.plist",
            "/Library/Preferences/com.google.Chrome.plist",
            "/Users/dev/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist",
            "/Library/Preferences/com.apple.security.libraryvalidation.plist",
        ] {
            let d = decide_pref_write(p, false, Some(&a));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-013")), "{p}");
            assert_eq!(decide_pref_write(p, false, None).rule, None, "{p}");
        }
        for p in [
            "/Users/dev/Library/Preferences/com.apple.LaunchServices/com.apple.other.plist",
            "/Users/dev/Library/Application Support/Google/Chrome/Default/com.google.Chrome.plist",
            "/Users/dev/Library/Preferences/com.google.Chromex.plist",
            "/Users/dev/Library/Preferences/com.apple.dock.plist",
            "/Users/dev/work/com.apple.Terminal.plist",
            "/Users/dev/Library/Preferences/com.apple.Terminal.plistx",
            "/Users/dev/Library/Preferences/com.apple.terminalx.plist",
        ] {
            assert_eq!(decide_pref_write(p, false, Some(&a)).rule, None, "{p}");
        }
        // The folders that hold them, moved or put
        // whole, as either end of a rename; a plain file there is no folder.
        for dir in [
            "/Users/dev/Library/Preferences",
            "/Users/dev/Library/Preferences/ByHost",
            "/Users/dev/Library/Preferences/com.apple.LaunchServices",
            "/Library/Preferences",
            "/private/var/root/Library/Preferences",
        ] {
            let d = decide_pref_write(dir, true, Some(&a));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-013")), "{dir}");
            assert_eq!(decide_pref_write(dir, true, None).rule, None, "{dir}");
            assert_eq!(decide_pref_write(dir, false, Some(&a)).rule, None, "{dir} as a file");
        }
        for dir in ["/Users/dev/Library/Preferences/com.apple.other", "/Users/dev/work/Library/Preferencesx", "/Users/dev/Library"] {
            assert_eq!(decide_pref_write(dir, true, Some(&a)).rule, None, "{dir}");
        }
        // Names folded as APFS folds them, so a
        // long s spells the same file and the same domain.
        let long_s = char::from_u32(0x17f).unwrap();
        for p in [
            "/Users/dev/Library/Preferences/com.google.Chrome.plist",
            "/Users/dev/Library/Preferences/com.microsoft.Edge.plist",
            "/Users/dev/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist",
        ] {
            let spelt = p.replace('s', &long_s.to_string());
            assert!(runs_later_file(&spelt), "{spelt}");
            assert_eq!(decide_pref_write(&spelt, false, Some(&a)).would, Verdict::Deny, "{spelt}");
        }
        assert!(runs_later_folder(&format!("/Users/dev/Library/Preference{long_s}")));
        assert_eq!(runs_later_domain(&format!("com.micro{long_s}oft.edge")), Some("com.microsoft.edge"));
        assert_eq!(place(&format!("/Library/LaunchDaemon{long_s}/x.plist")), Some(Place::JobFolder));
        assert_eq!(runs_later_domain("COM.APPLE.TERMINAL"), Some("com.apple.terminal"));
        assert_eq!(runs_later_domain("com.apple.dock"), None);
    }

    /// A session's sysdiagnose naming Guard's process is refused; one naming
    /// another, or none, is not.
    #[test]
    fn a_session_may_not_have_guards_process_diagnosed() {
        let a = agent();
        for run in [
            &["sysdiagnose", "guardd"][..],
            &["sysdiagnose", "-u", "812"],
            &["sysdiagnose", "Guard-SSH-Agent-Mac"],
            &["sysdiagnose", "-v", "guardd"],
            &["sysdiagnose", "-F", "812"],
            &["sysdiagnose", "-e", "-f", "guardd"],
            &["sysdiagnose", "-nf", "-f", "guardd"],
            &["sysdiagnose", "-x", "-A", "812"],
        ] {
            let d = decide_sysdiagnose(&args(run), true, 812, Some(&a));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-008")), "{run:?}");
            assert_eq!(decide_sysdiagnose(&args(run), true, 812, None).rule, None, "{run:?}");
        }
        for run in [&["sysdiagnose"][..], &["sysdiagnose", "Safari"], &["sysdiagnose", "-f", "/tmp/guard-out", "813"], &["sysdiagnose", "-A", "archive", "-V", "/Volumes/guard"]] {
            assert_eq!(decide_sysdiagnose(&args(run), true, 812, Some(&a)).rule, None, "{run:?}");
        }
        assert_eq!(decide_sysdiagnose(&args(&["sysdiagnose", "Safari"]), false, 812, Some(&a)).would, Verdict::Deny, "cut");
        assert!(runs_sysdiagnose("/usr/bin/sysdiagnose", None, true) && runs_sysdiagnose("/tmp/x", Some("com.apple.sysdiagnose"), true));
    }
}
