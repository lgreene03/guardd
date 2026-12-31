//! Endpoint Security's default mute set, and the part of it `guardd` undoes.
//!
//! A new client starts with some programs muted, so that their events never
//! wait on it: "The default mute set exists to protect ES clients from
//! deadlocks, and to prevent watchdog timeout panics" (ESClient.h, at
//! `es_invert_muting`; the set "may change across macOS releases", at
//! `es_new_client`). Most of it is system daemons that launchd starts outside
//! every session. But some are commands a session can run, `sample` and
//! `spindump` among them, which write their report wherever their caller
//! says (sample(1), `-file`; spindump(8), `-o`), and one is in `/usr/local`,
//! where a session with root could put a program of its own. A muted
//! program's events are never judged, so each client unmutes every entry
//! but those of the daemons Guard knows, in places System Integrity
//! Protection keeps. This module decides, with no Endpoint Security call;
//! `es.rs` reads the set, applies the decision and reads the set again.

/// The kind of a muted path, as `es_mute_path_type_t` in ESTypes.h names
/// them: a program's path, or (from macOS 13) a path an event acts on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Prefix,
    Literal,
    TargetPrefix,
    TargetLiteral,
}

impl Kind {
    /// Whether the path covers every path that starts with it.
    pub fn is_prefix(self) -> bool {
        matches!(self, Kind::Prefix | Kind::TargetPrefix)
    }

    fn name(self) -> &'static str {
        match self {
            Kind::Prefix => "prefix",
            Kind::Literal => "literal",
            Kind::TargetPrefix => "target prefix",
            Kind::TargetLiteral => "target literal",
        }
    }
}

/// One entry of a client's mute set, as `es_muted_paths_events` gives it:
/// the path, its kind and the events muted for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry<E> {
    pub kind: Kind,
    pub path: String,
    pub events: Vec<E>,
}

/// What becomes of an entry, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// A command a session can run that writes its output where its caller
    /// says, or reads what it is pointed at: unmuted.
    Tool,
    /// A path, or a prefix covering one, in a place System Integrity
    /// Protection does not keep, where a session with root could put a
    /// program of its own: unmuted, whatever Guard knows of it.
    Unprotected,
    /// Not known to Guard: unmuted wherever it is, since the places System
    /// Integrity Protection keeps hold programs a session runs beside the
    /// daemons, and said.
    Unknown,
    /// A system daemon Guard knows, which launchd starts outside every
    /// session, in a place System Integrity Protection keeps: kept muted.
    Daemon,
    /// A system daemon that writes a file wherever whoever asks it says, the
    /// preferences daemon: unmuted on the client named for it, which judges
    /// what it does there, and kept on the other.
    Deputy,
}

impl Reason {
    /// Whether `guardd` unmutes an entry for this reason.
    pub fn unmutes(self) -> bool {
        !matches!(self, Reason::Daemon)
    }

    /// Whether the entry's path is one Guard knows. A default set holding
    /// one it does not is a new macOS's change, for a person to look at.
    pub fn known(self) -> bool {
        !matches!(self, Reason::Unknown)
    }

    fn name(self) -> &'static str {
        match self {
            Reason::Tool => "a tool a session can run",
            Reason::Unprotected => "outside what System Integrity Protection keeps",
            Reason::Unknown => "not known to Guard",
            Reason::Daemon => "a system daemon",
            Reason::Deputy => "a daemon that writes for whoever asks, judged here",
        }
    }
}

/// The commands in the default mute set a session can run itself, each of
/// which looks into other processes and writes a report, some to a path the
/// caller names. As read in macOS 26.6.2 and 27.2; `/usr/appleinternal` exists
/// on Apple's own installs alone.
pub const TOOLS: [&str; 7] = [
    "/usr/bin/heap",
    "/usr/bin/lskq",
    "/usr/bin/sample",
    "/usr/bin/tailspin",
    "/usr/sbin/lsof",
    "/usr/sbin/spindump",
    "/usr/appleinternal/bin/tailspin",
];

/// The system daemons in the default mute set, each started by launchd
/// outside every session, and each a program `guardd` itself may wait on
/// (code signatures, accounts, preferences, the keychain) or whose stall
/// watchdogd answers with a panic: kept muted, as Apple advises. As read in
/// macOS 26.6.2 and 27.2; `diagnosticd` in 27.2 alone.
/// `automationdevicemonitoringd`, in `/usr/local`, is not here: no daemon is
/// kept outside what System Integrity Protection keeps.
pub const DAEMONS: [&str; 19] = [
    "/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter",
    "/System/Library/Frameworks/SystemExtensions.framework/Versions/A/Helpers/sysextd",
    "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer",
    "/System/Library/PrivateFrameworks/TCC.framework/Support/tccd",
    "/System/Library/PrivateFrameworks/TCC.framework/Versions/A/Resources/tccd",
    "/usr/libexec/amfid",
    "/usr/libexec/configd",
    "/usr/libexec/diagnosticd",
    "/usr/libexec/kernelmanagerd",
    "/usr/libexec/lightsoutmanagementd",
    "/usr/libexec/opendirectoryd",
    "/usr/libexec/remoted",
    "/usr/libexec/runningboardd",
    "/usr/libexec/sandboxd",
    "/usr/libexec/syspolicyd",
    "/usr/libexec/trustd",
    "/usr/libexec/watchdogd",
    "/usr/sbin/cfprefsd",
    "/usr/sbin/securityd",
];

/// The folders System Integrity Protection keeps, from
/// `/System/Library/Sandbox/rootless.conf`, each with a slash after it.
const KEPT: [&str; 4] = ["/System/", "/bin/", "/sbin/", "/usr/"];

/// The places inside those that something other than the system's installer
/// may write, so a program there is not the system's: rootless.conf's
/// exempt lines (`*`) under them, the volumes mounted under `/System/Volumes`,
/// the developer disk image's mount point, and the folders it names for
/// services to write (MobileAsset's). Each with a slash after it.
const CARVED: [&str; 14] = [
    "/usr/local/",
    "/usr/libexec/cups/",
    "/usr/share/man/",
    "/usr/share/snmp/",
    "/System/Volumes/",
    "/System/Developer/",
    "/System/Library/Caches/",
    "/System/Library/Speech/",
    "/System/Library/Templates/Data/",
    "/System/Library/User Template/",
    "/System/Library/Assets/",
    "/System/Library/AssetsV2/",
    "/System/Library/PreinstalledAssets/",
    "/System/Library/PreinstalledAssetsV2/",
];

/// The one exempt file rootless.conf names outside a carved folder.
const CARVED_FILE: &str = "/System/Applications/Safari.app/Contents/MacOS/SafariForWebKitDevelopment";

/// Whether `path` is absolute with no empty, `.` or `..` component; a
/// prefix may end in a slash, a literal may not, since it names a file.
fn clean(kind: Kind, path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let rest = if kind.is_prefix() { rest.strip_suffix('/').unwrap_or(rest) } else { rest };
    !rest.is_empty() && rest.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

/// What becomes of the entry for `path` of kind `kind` on the main client.
/// A path that is not plain, one outside what System Integrity Protection
/// keeps, and a prefix that covers any such place, are unmuted first,
/// whatever Guard knows of them; then the tools; the daemons Guard knows are
/// kept; and anything else is unmuted. Every comparison is exact, so a path
/// spelt any other way is unmuted: the strict side for the boundary, since one
/// kept in error leaves a program unjudged. It is not free: a daemon a later
/// macOS adds that `guardd` itself waits on, unmuted, risks the deadlock and
/// termination the set exists to prevent, which is why a new entry fails the
/// release check until a person has judged it.
#[cfg(test)]
pub fn judge(kind: Kind, path: &str) -> Reason {
    judge_for(kind, path, &[])
}

/// [`judge`] for a client that also unmutes the daemons `deputies` names,
/// as self-protection does the preferences daemon (`deputy::DEPUTIES`).
pub fn judge_for(kind: Kind, path: &str, deputies: &[&str]) -> Reason {
    if !clean(kind, path) {
        return Reason::Unprotected;
    }
    let kept = KEPT.iter().any(|k| path.starts_with(k));
    // A prefix covers a place if the place starts with it, or it lies
    // inside the place.
    let covers = |place: &str| path.starts_with(place) || (kind.is_prefix() && place.starts_with(path));
    let carved = CARVED.iter().any(|c| covers(c)) || covers(CARVED_FILE);
    if !kept || carved {
        return Reason::Unprotected;
    }
    if TOOLS.contains(&path) {
        return Reason::Tool;
    }
    if deputies.contains(&path) {
        return Reason::Deputy;
    }
    if DAEMONS.contains(&path) {
        return Reason::Daemon;
    }
    Reason::Unknown
}

/// One decision for each entry of `set`, in its order, on the main client.
#[cfg(test)]
pub fn decide<E: Clone>(set: &[Entry<E>]) -> Vec<(Entry<E>, Reason)> {
    decide_for(set, &[])
}

/// [`decide`] for a client that also unmutes `deputies`.
pub fn decide_for<E: Clone>(set: &[Entry<E>], deputies: &[&str]) -> Vec<(Entry<E>, Reason)> {
    set.iter().map(|e| (e.clone(), judge_for(e.kind, &e.path, deputies))).collect()
}

/// The entries of `after`, the set read again once the decision was
/// applied, that the decision should have unmuted: none, unless an unmute
/// did not take.
#[cfg(test)]
pub fn left<E>(after: &[Entry<E>]) -> Vec<&Entry<E>> {
    left_for(after, &[])
}

/// [`left`] for a client that also unmutes `deputies`.
pub fn left_for<'a, E>(after: &'a [Entry<E>], deputies: &[&str]) -> Vec<&'a Entry<E>> {
    after.iter().filter(|e| judge_for(e.kind, &e.path, deputies).unmutes()).collect()
}

/// The decision on a session's run of `path`. A kept daemon's program is
/// refused under R-008, since nothing it did would be judged and launchd alone
/// starts it, outside every session. Its path is compared as the path rules
/// compare one, ignoring case.
pub fn decide_exec(path: &str, agent: Option<&model::AgentTag>) -> policy::Decision {
    if agent.is_none() || !DAEMONS.iter().any(|d| policy::same_path(d, path)) {
        return policy::Decision::ALLOW;
    }
    policy::Decision {
        would: model::Verdict::Deny,
        rule: Some(policy::tamper::RULE),
        reason: "a system daemon's program run from an agent session, which Endpoint Security keeps unseen",
    }
}

/// How undoing a client's default set ended, for [`note`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Undone {
    /// The set could not be read, for this reason.
    Unread(String),
    /// Read again after unmuting, these were still muted that should not
    /// be: none when every entry that should be was unmuted.
    Left(Vec<String>),
    /// Kept whole by the test-only flag.
    Kept,
}

/// Self-protection's state for `guard status`, on and the note, from the main
/// client's set (`main`) and self-protection's own client: `Ok` with its set
/// when it runs, or `Err` with why it does not. Self-protection is on exactly
/// when its client runs with its own set undone, since only then are Guard's
/// files judged whatever program writes them; the main client's fault never
/// turns it off, but is carried in the note every time, which `guard status
/// --json` shows (the human view shows the note when self-protection is off)
/// until the status has a field of its own.
pub fn status(main: &Undone, own: Result<&Undone, &str>) -> (bool, String) {
    let main_note = note("the main client", main);
    let (on, first) = match own {
        Ok(undone) => match note("self-protection", undone) {
            Some(n) => (false, Some(n)),
            None => (true, None),
        },
        Err(e) => (false, Some(e.to_owned())),
    };
    let notes: Vec<String> = first.into_iter().chain(main_note).collect();
    (on, notes.join("; "))
}

/// What is wrong, for `guard status` and `guard coverage`, which show it as
/// self-protection off and why; None when nothing is.
pub fn note(whose: &str, undone: &Undone) -> Option<String> {
    match undone {
        Undone::Left(left) if left.is_empty() => None,
        Undone::Unread(e) => Some(format!(
            "{whose} cannot read Endpoint Security's default mute set ({e}), so sample, spindump and the other tools in it may go unjudged"
        )),
        Undone::Left(left) => Some(format!("{whose} left {} muted, so what they do is not judged", left.join(", "))),
        Undone::Kept => Some(format!("{whose} keeps Endpoint Security's default mute set by a test-only flag, so the tools in it go unjudged")),
    }
}

/// The start-up line for one client's default mute set: each entry, its
/// kind, its events by set, what became of it and why; then each set of
/// events by name. `named` gives an event's name.
pub fn line<E: PartialEq>(whose: &str, decided: &[(Entry<E>, Reason)], named: &dyn Fn(&E) -> String) -> String {
    if decided.is_empty() {
        return format!("guardd: {whose}: Endpoint Security's default mute set holds no entry.");
    }
    // Each distinct set of events once, by a label, since one set is often
    // shared by every entry and runs to dozens of names.
    let mut sets: Vec<&[E]> = Vec::new();
    let label = |i: usize| match u8::try_from(i) {
        Ok(n) if n < 26 => char::from(b'A' + n).to_string(),
        _ => (i + 1).to_string(),
    };
    let mut parts = Vec::with_capacity(decided.len() + 2);
    for (e, why) in decided {
        let events = if e.events.is_empty() {
            "no events".to_owned()
        } else {
            let i = match sets.iter().position(|s| *s == e.events.as_slice()) {
                Some(i) => i,
                None => {
                    sets.push(&e.events);
                    sets.len() - 1
                }
            };
            format!("events {}", label(i))
        };
        let became = if why.unmutes() { "unmuted" } else { "kept" };
        parts.push(format!("{} {}, {events}: {became}, {}", e.path, e.kind.name(), why.name()));
    }
    let unmuted = decided.iter().filter(|(_, r)| r.unmutes()).count();
    let unknown = decided.iter().filter(|(_, r)| !r.known()).count();
    parts.push(format!("{} kept, {unmuted} unmuted, {unknown} not known to Guard", decided.len() - unmuted));
    for (i, s) in sets.iter().enumerate() {
        let names: Vec<String> = s.iter().map(named).collect();
        parts.push(format!("events {}, {}: {}", label(i), s.len(), names.join(", ")));
    }
    let n = decided.len();
    format!(
        "guardd: {whose}: Endpoint Security's default mute set holds {n} {}; {}.",
        if n == 1 { "entry" } else { "entries" },
        parts.join("; ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deputy::DEPUTIES;

    /// The 43-event entries read in macOS 27.2, in its order; macOS
    /// 26.6.2's are the same but for `diagnosticd`.
    const P1_27: [&str; 27] = [
        "/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter",
        "/System/Library/Frameworks/SystemExtensions.framework/Versions/A/Helpers/sysextd",
        "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer",
        "/System/Library/PrivateFrameworks/TCC.framework/Support/tccd",
        "/System/Library/PrivateFrameworks/TCC.framework/Versions/A/Resources/tccd",
        "/usr/local/libexec/automationdevicemonitoringd",
        "/usr/libexec/watchdogd",
        "/usr/libexec/trustd",
        "/usr/libexec/syspolicyd",
        "/usr/libexec/sandboxd",
        "/usr/libexec/runningboardd",
        "/usr/libexec/remoted",
        "/usr/libexec/opendirectoryd",
        "/usr/libexec/lightsoutmanagementd",
        "/usr/libexec/kernelmanagerd",
        "/usr/libexec/diagnosticd",
        "/usr/libexec/configd",
        "/usr/libexec/amfid",
        "/usr/sbin/lsof",
        "/usr/sbin/cfprefsd",
        "/usr/sbin/securityd",
        "/usr/sbin/spindump",
        "/usr/bin/lskq",
        "/usr/bin/tailspin",
        "/usr/bin/sample",
        "/usr/bin/heap",
        "/usr/appleinternal/bin/tailspin",
    ];
    /// The one-event entries read in both, after those.
    const P1_ONE: [&str; 7] = [
        "/usr/sbin/spindump",
        "/usr/sbin/lsof",
        "/usr/bin/tailspin",
        "/usr/bin/lskq",
        "/usr/bin/sample",
        "/usr/bin/heap",
        "/usr/appleinternal/bin/tailspin",
    ];

    fn entry(kind: Kind, path: &str, events: &[u32]) -> Entry<u32> {
        Entry { kind, path: path.to_owned(), events: events.to_vec() }
    }

    /// The set as read, the one-event entries of kind `one`: the reading
    /// printed every kind but a prefix as literal, so which kind those are is
    /// not recorded.
    fn p1(macos27: bool, one: Kind) -> Vec<Entry<u32>> {
        let many: Vec<u32> = (0..43).collect();
        P1_27
            .iter()
            .filter(|p| macos27 || **p != "/usr/libexec/diagnosticd")
            .map(|p| entry(Kind::Literal, p, &many))
            .chain(P1_ONE.iter().map(|p| entry(one, p, &[99])))
            .collect()
    }

    #[test]
    fn the_sets_p1_read_unmute_the_tools_and_usr_local_and_keep_the_daemons() {
        for macos27 in [false, true] {
            for one in [Kind::Literal, Kind::TargetLiteral] {
                let set = p1(macos27, one);
                let decided = decide(&set);
                assert_eq!(decided.len(), set.len());
                for (e, why) in &decided {
                    let want = if TOOLS.contains(&e.path.as_str()) {
                        Reason::Tool
                    } else if e.path.starts_with("/usr/local/") {
                        Reason::Unprotected
                    } else {
                        assert!(DAEMONS.contains(&e.path.as_str()), "{}", e.path);
                        Reason::Daemon
                    };
                    assert_eq!(*why, want, "{} {:?}", e.path, e.kind);
                    assert!(why.known(), "{}", e.path);
                }
                let unmuted: Vec<&str> = decided.iter().filter(|(_, r)| r.unmutes()).map(|(e, _)| e.path.as_str()).collect();
                // Each tool twice, once for each of its entries, and the
                // program in /usr/local once.
                assert_eq!(unmuted.len(), 2 * TOOLS.len() + 1, "{unmuted:?}");
                let kept = decided.iter().filter(|(_, r)| !r.unmutes()).count();
                assert_eq!(kept, if macos27 { DAEMONS.len() } else { DAEMONS.len() - 1 });
            }
        }
    }

    #[test]
    fn every_known_daemon_and_tool_is_where_sip_keeps_it() {
        for p in DAEMONS {
            assert_eq!(judge(Kind::Literal, p), Reason::Daemon, "{p}");
            assert_eq!(judge(Kind::TargetLiteral, p), Reason::Daemon, "{p}");
        }
        for p in TOOLS {
            assert_eq!(judge(Kind::Literal, p), Reason::Tool, "{p}");
            assert_eq!(judge(Kind::TargetLiteral, p), Reason::Tool, "{p}");
        }
    }

    #[test]
    fn a_program_sip_does_not_keep_is_unmuted_whatever_its_name() {
        for p in [
            "/usr/local/libexec/automationdevicemonitoringd",
            "/usr/local/libexec/amfid",
            "/usr/local/bin/sample",
            "/usr/libexec/cups/backend/x",
            "/usr/share/man/x",
            "/System/Volumes/Data/usr/libexec/amfid",
            "/System/Volumes/Data/Users/dev/x",
            "/System/Developer/usr/bin/x",
            "/System/Library/Caches/x",
            "/System/Library/Templates/Data/usr/libexec/amfid",
            "/System/Library/User Template/x",
            "/System/Applications/Safari.app/Contents/MacOS/SafariForWebKitDevelopment",
            "/Library/Application Support/x/daemon",
            "/Applications/X.app/Contents/MacOS/X",
            "/opt/homebrew/bin/x",
            "/Users/dev/bin/sample",
            "/private/tmp/x",
            "/usr",
            "/System",
            "/",
            "",
            "usr/libexec/amfid",
            "/usr/libexec/../local/libexec/amfid",
            "/usr/libexec/./amfid",
            "/usr//libexec/amfid",
            "/USR/LIBEXEC/amfid",
        ] {
            for kind in [Kind::Literal, Kind::Prefix, Kind::TargetLiteral, Kind::TargetPrefix] {
                assert_eq!(judge(kind, p), Reason::Unprotected, "{p} {kind:?}");
            }
        }
        // A literal names a file, never a folder.
        assert_eq!(judge(Kind::Literal, "/usr/libexec/amfid/"), Reason::Unprotected);
        assert_eq!(judge(Kind::TargetLiteral, "/usr/bin/"), Reason::Unprotected);
    }

    /// A program Guard does not know is unmuted wherever it is, since places
    /// System Integrity Protection keeps hold programs a session runs beside
    /// the daemons, `PlistBuddy`, `jsc` and the system's apps among them; a new
    /// macOS's addition is said, and the VM check fails on it, so a person
    /// looks before a release.
    #[test]
    fn an_unknown_program_is_unmuted_wherever_it_is() {
        for p in [
            "/usr/bin/footprint",
            "/usr/sbin/newd",
            "/bin/x",
            "/sbin/x",
            "/usr/appleinternal/bin/x",
            "/usr/libexec/newd",
            "/usr/libexec/PlistBuddy",
            "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc",
            "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
            "/System/Library/PrivateFrameworks/X.framework/Support/xd",
            "/usr/libexec/cupsx",
        ] {
            for kind in [Kind::Literal, Kind::TargetLiteral] {
                let why = judge(kind, p);
                assert_eq!(why, Reason::Unknown, "{p} {kind:?}");
                assert!(why.unmutes() && !why.known(), "{p}");
            }
        }
    }

    /// Self-protection unmutes the preferences daemon, which writes a plist
    /// wherever whoever asks it says, so its changes to Guard's files are
    /// judged; it is still kept on the main client, where it would bring every
    /// preference write on the Mac. Nothing else is.
    #[test]
    fn self_protection_unmutes_the_preferences_daemon_and_no_other_daemon() {
        for macos27 in [false, true] {
            let set = p1(macos27, Kind::Literal);
            let main = decide(&set);
            let own = decide_for(&set, &DEPUTIES);
            for ((e, m), (_, s)) in main.iter().zip(&own) {
                if e.path == "/usr/sbin/cfprefsd" {
                    assert_eq!((*m, *s), (Reason::Daemon, Reason::Deputy), "{}", e.path);
                    assert!(s.unmutes() && s.known());
                } else {
                    assert_eq!(m, s, "{}", e.path);
                }
            }
            let left: Vec<_> = set.iter().filter(|e| e.path == "/usr/sbin/cfprefsd").cloned().collect();
            assert!(super::left(&left).is_empty() && left_for(&left, &DEPUTIES).len() == 1);
        }
    }

    /// Each deputy is a daemon the default set holds, so unmuting it on
    /// self-protection undoes an entry rather than adding one.
    #[test]
    fn each_deputy_is_a_kept_daemon() {
        assert!(DEPUTIES.iter().all(|d| DAEMONS.contains(d)));
    }

    /// A session's run of a kept daemon's program is refused, since nothing
    /// that program does would be judged; launchd alone starts them, outside
    /// every session.
    #[test]
    fn a_session_may_not_run_a_kept_daemons_program() {
        let agent = model::AgentTag {
            kind: model::AgentKind::ClaudeCode,
            session: "1.1".into(),
            root_token: model::ProcessToken::default(),
            outer: None,
        };
        for p in DAEMONS {
            let d = decide_exec(p, Some(&agent));
            assert_eq!((d.would, d.rule), (model::Verdict::Deny, Some("R-008")), "{p}");
            assert_eq!(decide_exec(&p.to_uppercase(), Some(&agent)).would, model::Verdict::Deny, "{p}");
            assert_eq!(decide_exec(&format!("/bin/..{p}"), Some(&agent)).would, model::Verdict::Deny, "{p}");
            assert_eq!(decide_exec(p, None).rule, None, "{p}");
        }
        for p in ["/usr/bin/sample", "/usr/local/libexec/automationdevicemonitoringd", "/usr/libexec/amfid2", "/usr/libexec", "/bin/sh"] {
            assert_eq!(decide_exec(p, Some(&agent)).rule, None, "{p}");
        }
    }

    /// What is wrong with a client's mute set, for `guard status`, which shows
    /// it as self-protection off and why. Self-protection is shown on whenever
    /// its own client runs with its own set undone, a fault of the main
    /// client's set never turns it off, and that fault is carried in the note
    /// whatever self-protection's state.
    #[test]
    fn self_protections_state_is_its_own_and_every_fault_is_carried() {
        let fine = Undone::Left(Vec::new());
        let left = Undone::Left(vec!["/usr/bin/sample".into()]);
        assert_eq!(status(&fine, Ok(&fine)), (true, String::new()));
        let (on, why) = status(&left, Ok(&fine));
        assert!(on, "the main client's fault does not turn self-protection off");
        assert!(why.starts_with("the main client left /usr/bin/sample muted"), "{why}");
        let (on, why) = status(&fine, Ok(&Undone::Kept));
        assert!(!on && why.starts_with("self-protection keeps"), "{why}");
        let (on, why) = status(&left, Err("cannot invert target-path muting"));
        assert!(!on && why.starts_with("cannot invert target-path muting; the main client left"), "{why}");
        assert_eq!(status(&fine, Err("not configured")), (false, "not configured".to_owned()));
    }

    #[test]
    fn the_note_says_what_is_left_unjudged() {
        assert_eq!(note("the main client", &Undone::Unread("not permitted".into())).as_deref(), Some(
            "the main client cannot read Endpoint Security's default mute set (not permitted), so sample, spindump and the other tools in it may go unjudged"
        ));
        assert_eq!(note("self-protection", &Undone::Left(vec!["/usr/bin/sample".into(), "/usr/sbin/spindump".into()])).as_deref(), Some(
            "self-protection left /usr/bin/sample, /usr/sbin/spindump muted, so what they do is not judged"
        ));
        assert_eq!(note("the main client", &Undone::Kept).as_deref(), Some(
            "the main client keeps Endpoint Security's default mute set by a test-only flag, so the tools in it go unjudged"
        ));
        assert_eq!(note("the main client", &Undone::Left(Vec::new())), None);
    }

    #[test]
    fn a_prefix_is_judged_by_everything_it_covers() {
        // Covering a carved place, or a folder of commands, unmutes it.
        for (p, want) in [
            ("/usr/", Reason::Unprotected),
            ("/usr/l", Reason::Unprotected),
            ("/usr/libexec/", Reason::Unprotected),
            ("/System/Library/", Reason::Unprotected),
            ("/System/Library/Templates/", Reason::Unprotected),
            ("/usr/b", Reason::Unknown),
            ("/usr/bin/", Reason::Unknown),
            ("/usr/sbin/s", Reason::Unknown),
            // A prefix of a tool covers the tool.
            ("/usr/bin/sam", Reason::Unknown),
            ("/usr/sbin/spindump", Reason::Tool),
            ("/usr/libexec/amfid", Reason::Daemon),
            ("/System/Library/PrivateFrameworks/", Reason::Unknown),
            ("/usr/libexec/a", Reason::Unknown),
        ] {
            for kind in [Kind::Prefix, Kind::TargetPrefix] {
                assert_eq!(judge(kind, p), want, "{p} {kind:?}");
            }
        }
        // As a literal, a folder's path names that folder alone.
        assert_eq!(judge(Kind::Literal, "/usr/libexec/a"), Reason::Unknown);
        assert_eq!(judge(Kind::Literal, "/System/Library/Templates"), Reason::Unknown);
    }

    #[test]
    fn what_is_left_muted_that_should_not_be_is_named() {
        let after = vec![
            entry(Kind::Literal, "/usr/libexec/amfid", &[1]),
            entry(Kind::Literal, "/usr/bin/sample", &[1]),
            entry(Kind::TargetLiteral, "/usr/local/libexec/automationdevicemonitoringd", &[2]),
        ];
        let left: Vec<&str> = left(&after).iter().map(|e| e.path.as_str()).collect();
        assert_eq!(left, ["/usr/bin/sample", "/usr/local/libexec/automationdevicemonitoringd"]);
        assert!(super::left(&p1(true, Kind::Literal).into_iter().filter(|e| DAEMONS.contains(&e.path.as_str())).collect::<Vec<_>>()).is_empty());
    }

    #[test]
    fn the_line_names_each_entry_its_events_and_what_became_of_it() {
        let set = vec![
            entry(Kind::Literal, "/usr/libexec/amfid", &[1, 2]),
            entry(Kind::Literal, "/usr/bin/sample", &[1, 2]),
            entry(Kind::TargetLiteral, "/usr/bin/sample", &[3]),
            entry(Kind::Literal, "/usr/libexec/newd", &[]),
        ];
        let name = |e: &u32| format!("E{e}");
        let l = line("the main client", &decide(&set), &name);
        assert!(l.starts_with("guardd: the main client: Endpoint Security's default mute set holds 4 entries; "), "{l}");
        assert!(l.contains("/usr/libexec/amfid literal, events A: kept, a system daemon"), "{l}");
        assert!(l.contains("/usr/bin/sample literal, events A: unmuted, a tool a session can run"), "{l}");
        assert!(l.contains("/usr/bin/sample target literal, events B: unmuted, a tool a session can run"), "{l}");
        assert!(l.contains("/usr/libexec/newd literal, no events: unmuted, not known to Guard"), "{l}");
        assert!(l.contains("events A, 2: E1, E2"), "{l}");
        assert!(l.contains("events B, 1: E3"), "{l}");
        assert!(l.contains("1 kept, 3 unmuted, 1 not known to Guard"), "{l}");
        assert!(!l.contains('\n'), "one line: {l}");
    }

    #[test]
    fn an_empty_set_says_so() {
        let l = line("self-protection", &decide::<u32>(&[]), &|e| e.to_string());
        assert_eq!(l, "guardd: self-protection: Endpoint Security's default mute set holds no entry.");
    }
}
