//! A file named like one of Guard's commands, put in a folder on the PATH by
//! a session, rule R-038. The developer types `guard`, the shell takes the
//! first file of that name on the PATH, and a copy put there first could take
//! the password or the confirmation typed into it. So no session of any kind,
//! an agent's included, root or not, may put a file, a folder or a symbolic
//! link at one of [`NAMES`] in a folder on the PATH that R-013 knows
//! ([`persist::planted_on`]'s programs). The places are R-013's and not a
//! list of this rule's: Guard reads no shell's PATH, so a folder on the PATH
//! that R-013 does not name is not covered.
//!
//! The name is read before the path is: the last component is compared with
//! the table, folded as the default APFS volume folds a name
//! ([`model::name::fold`]) on both systems, so on Linux, where names are told
//! apart by case, `Guard` is refused too, which no one meets. Only a path
//! that ends in a name goes on to the places. A path longer than [`MAX_PATH`]
//! cannot exist on either system and is not judged, so a hostile one costs a
//! length check. Outside every session nothing is decided: the developer is
//! never refused, told or recorded.

use model::{AgentTag, Verdict};

use crate::footholds::Setting;
use crate::{persist, tamper, Credential, Decision, Platform, Protected, Tier};

pub const RULE: &str = "R-038";

/// What a block of the rule says is kept: Guard's own command names. Tier 0,
/// so no exception or pause lets a session take one.
pub const PROTECTED: Protected = Protected { rule: RULE, what: "a command named like Guard's", credential: Credential::Lookalike, tier: Tier::Zero };

/// The names of Guard's own commands that a person, a shell or git could
/// resolve through the PATH, in lower case. `guard` and `guard-launch` are
/// the links the Mac's installer makes, `guard` the link the Linux
/// installer makes; `guard-setup` is the installer's own name and
/// `git-credential-guard` the credential helper's, which git runs by the
/// path its configuration names, so a copy on the PATH is not run by
/// Guard's own set-up and is kept for being Guard's name.
pub const NAMES: [&str; 4] = ["guard", "guard-launch", "guard-setup", "git-credential-guard"];

/// The longest path judged, in bytes. `PATH_MAX` is 1024 on macOS
/// (`sys/syslimits.h`) and 4096 on Linux (`linux/limits.h`, not opened on
/// the host that built this).
pub const MAX_PATH: usize = 4096;

const REASON: &str = "a file named like one of Guard's commands put in a folder on the PATH from a session";

/// The decision for putting something at `path`, by a write, create,
/// truncate, rename, link, clone or symbolic link, or with `folder` a folder
/// or link: refused when `agent` is in a session and the last component of
/// `path` is one of [`NAMES`] in a folder on the PATH of `platform`'s
/// places. Guard's own links are R-008's, which decides them first. The
/// kind of session does not matter.
pub fn decide(platform: Platform, path: &str, folder: bool, agent: Option<&AgentTag>) -> Decision {
    if agent.is_none() || !in_place(platform, path, folder) {
        return Decision::ALLOW;
    }
    Decision { would: Verdict::Deny, rule: Some(RULE), reason: REASON }
}

/// Whether something put at `path`, or with `folder` a folder or link put
/// there, is a name of [`NAMES`] in a folder on the PATH of `platform`'s
/// places, whoever puts it: what [`decide`] refuses a session. Guard's own
/// links on the Mac, which self-protection decides, are not.
pub fn in_place(platform: Platform, path: &str, folder: bool) -> bool {
    if path.len() > MAX_PATH || !ends_in_name(path) || guards_own(platform, path) {
        return false;
    }
    let on_path = |p: persist::Planted| p.on_path;
    // A folder or link put at the name holds nothing on the PATH below it in
    // any place today; the check stays so that a place which does is judged.
    persist::planted_on(platform, path).is_some_and(on_path) || (folder && persist::holds_planted_on(platform, path).is_some_and(on_path))
}

/// [`decide`] as the rule's setting says: refused as it is; told, which is
/// the same decision let through and recorded, once per session and folder
/// ([`persist::told_once_by_on`]); or off, which decides nothing.
pub fn decide_with(setting: Setting, platform: Platform, path: &str, folder: bool, agent: Option<&AgentTag>) -> Decision {
    if setting == Setting::Off {
        return Decision::ALLOW;
    }
    let d = decide(platform, path, folder, agent);
    match (setting, d.would) {
        (Setting::Told, Verdict::Deny) => Decision { would: Verdict::Log, ..d },
        _ => d,
    }
}

/// Whether `path` is one of Guard's own files that self-protection decides:
/// the Mac's links, which its list names; on Linux the link is not in that
/// list, so this rule decides it.
fn guards_own(platform: Platform, path: &str) -> bool {
    match platform {
        Platform::MacOs => tamper::is_guard(path),
        Platform::Linux => tamper::is_guard_linux(path.as_bytes()),
    }
}

/// The decision for a put that R-013 judged `persist` and this rule judged
/// `lookalike`: this rule's refusal over R-013's decision of any kind, so the
/// record names the rule that was meant; its telling over R-013's, but never
/// over a refusal; and R-013's as it was where this rule decides nothing.
pub fn over(persist: Decision, lookalike: Decision) -> Decision {
    match (lookalike.would, persist.would) {
        (Verdict::Deny, _) => lookalike,
        (Verdict::Log, Verdict::Deny) => persist,
        (Verdict::Log, _) => lookalike,
        _ => persist,
    }
}

/// Whether the last component of `path` that names something, as the file
/// system reads it, is one of [`NAMES`]. Empty components and `.` are
/// skipped; a path that ends in `..` is read by what it resolves to.
fn ends_in_name(path: &str) -> bool {
    match path.rsplit('/').find(|c| !c.is_empty() && *c != ".") {
        Some("..") => crate::normalise(path).is_some_and(|parts| parts.last().is_some_and(|c| NAMES.contains(&c.as_str()))),
        Some(c) => is_name(c),
        None => false,
    }
}

/// Whether `component` is one of [`NAMES`], folded as APFS folds a name. An
/// ASCII one is compared without a copy, which folds the same way.
fn is_name(component: &str) -> bool {
    if component.is_ascii() {
        NAMES.iter().any(|n| component.eq_ignore_ascii_case(n))
    } else {
        NAMES.contains(&model::name::fold(component).as_str())
    }
}

#[cfg(test)]
mod tests {
    use model::{AgentKind, ProcessToken};

    use super::*;

    const MAC_PLACES: [&str; 13] = [
        "/opt/homebrew/bin",
        "/opt/homebrew/sbin",
        "/usr/local/bin",
        "/usr/local/sbin",
        "/Users/e2/bin",
        "/Users/e2/.local/bin",
        "/Users/e2/.cargo/bin",
        "/Users/e2/go/bin",
        "/Users/e2/.bun/bin",
        "/Users/e2/.deno/bin",
        "/Users/e2/.npm-global/bin",
        "/var/root/bin",
        "/private/var/root/.local/bin",
    ];

    const LINUX_PLACES: [&str; 14] = [
        "/usr/local/bin",
        "/usr/local/sbin",
        "/home/dev/bin",
        "/home/dev/.local/bin",
        "/home/dev/.cargo/bin",
        "/home/dev/go/bin",
        "/home/dev/.bun/bin",
        "/home/dev/.deno/bin",
        "/home/dev/.npm-global/bin",
        "/home/dev/.nvm/versions/node/v22.11.0/bin",
        "/home/dev/.local/share/fnm/node-versions/v22.11.0/installation/bin",
        "/home/dev/.fnm/node-versions/v22.11.0/installation/bin",
        "/root/bin",
        "/root/.local/bin",
    ];

    /// Every kind of session. The match is exhaustive, so a kind added to
    /// the model fails to compile here until it is listed.
    fn every_kind() -> Vec<AgentKind> {
        let all = vec![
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
        for kind in &all {
            match kind {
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

    fn tag(kind: AgentKind) -> AgentTag {
        AgentTag { kind, session: "200.2".into(), root_token: ProcessToken::for_test(200, 2), outer: None }
    }

    fn inside(kind: AgentKind) -> Option<AgentTag> {
        Some(tag(kind))
    }

    fn refused(platform: Platform, path: &str, folder: bool, kind: AgentKind) -> bool {
        let d = decide(platform, path, folder, inside(kind).as_ref());
        if d.would == Verdict::Deny {
            assert_eq!((d.rule, d.reason), (Some(RULE), REASON), "{path}");
        } else {
            assert_eq!(d, Decision::ALLOW, "{path}");
        }
        d.would == Verdict::Deny
    }

    /// The Mac's own links, which self-protection decides first.
    fn mac_own(path: &str) -> bool {
        matches!(path, "/usr/local/bin/guard" | "/usr/local/bin/guard-launch")
    }

    /// Outside every session nothing is decided, for any path in any place
    /// under any name, a folder or not: no refusal, no telling, no record.
    #[test]
    fn outside_every_session_nothing_is_decided_for_any_input() {
        for (platform, places) in [(Platform::MacOs, &MAC_PLACES[..]), (Platform::Linux, &LINUX_PLACES[..])] {
            for place in places {
                for name in NAMES.iter().copied().chain(["Guard", "GUARD", "guard2", "other"]) {
                    for folder in [false, true] {
                        for path in [format!("{place}/{name}"), format!("{place}/{name}/"), format!("{place}/./x/../{name}")] {
                            assert_eq!(decide(platform, &path, folder, None), Decision::ALLOW, "{path}");
                            for setting in [Setting::Off, Setting::Told, Setting::Refused] {
                                assert_eq!(decide_with(setting, platform, &path, folder, None), Decision::ALLOW, "{path} {setting:?}");
                            }
                        }
                    }
                }
            }
        }
        for path in ["", "/", "guard", "bin/guard", "//", "/..", "\u{0}", "/usr/local/bin/\u{0}guard"] {
            assert_eq!(decide(Platform::MacOs, path, true, None), Decision::ALLOW, "{path:?}");
        }
    }

    /// Each place, each name and each kind of session on the Mac: refused,
    /// but for the links self-protection decides first.
    #[test]
    fn on_the_mac_every_session_is_refused_every_name_in_every_place() {
        for place in MAC_PLACES {
            for name in NAMES {
                let path = format!("{place}/{name}");
                for kind in every_kind() {
                    for folder in [false, true] {
                        assert_eq!(refused(Platform::MacOs, &path, folder, kind), !mac_own(&path), "{path} {kind:?} {folder}");
                    }
                }
            }
        }
    }

    /// The same on Linux, where Guard's link at `/usr/local/bin/guard` is
    /// not self-protection's, so it is refused too.
    #[test]
    fn on_linux_every_session_is_refused_every_name_in_every_place() {
        for place in LINUX_PLACES {
            for name in NAMES {
                let path = format!("{place}/{name}");
                for kind in every_kind() {
                    for folder in [false, true] {
                        assert!(refused(Platform::Linux, &path, folder, kind), "{path} {kind:?} {folder}");
                    }
                }
            }
        }
    }

    /// A folder is on the PATH of one system and not of the other: Homebrew's
    /// is the Mac's, and nothing is refused on Linux there.
    #[test]
    fn a_folder_that_is_on_the_path_of_one_system_alone_is_judged_there_alone() {
        let kind = AgentKind::ClaudeCode;
        assert!(refused(Platform::MacOs, "/opt/homebrew/bin/guard", false, kind));
        assert!(!refused(Platform::Linux, "/opt/homebrew/bin/guard", false, kind));
        assert!(refused(Platform::Linux, "/home/dev/.nvm/versions/node/v22.11.0/bin/guard", false, kind));
        assert!(!refused(Platform::MacOs, "/home/dev/.nvm/versions/node/v22.11.0/bin/guard", false, kind));
        assert!(refused(Platform::MacOs, "/Users/e2/.nvm/versions/node/v22.11.0/bin/guard", false, kind), "nvm's is on both");
    }

    /// The Mac's own links are R-008's: this rule leaves them to it, and on
    /// the Mac alone.
    #[test]
    fn guards_own_links_are_left_to_self_protection_on_the_mac_alone() {
        for path in ["/usr/local/bin/guard", "/usr/local/bin/guard-launch", "/usr/local/bin/GUARD", "/usr/local/bin/./guard", "/usr/local/bin/x/../guard-launch"] {
            assert!(tamper::is_guard(path), "{path}");
            assert!(!refused(Platform::MacOs, path, false, AgentKind::ClaudeCode), "{path}");
        }
        for path in ["/usr/local/bin/guard", "/usr/local/bin/guard-launch"] {
            assert!(!tamper::is_guard_linux(path.as_bytes()), "{path}");
            assert!(refused(Platform::Linux, path, false, AgentKind::ClaudeCode), "{path}");
        }
        assert!(refused(Platform::MacOs, "/usr/local/bin/guard-setup", false, AgentKind::ClaudeCode));
        assert!(refused(Platform::MacOs, "/usr/local/sbin/guard", false, AgentKind::ClaudeCode));
    }

    /// Case, APFS's folds and the ways a path can be spelt to the same file:
    /// the name is compared as the volume reads it, and the spellings of
    /// the path that reach it are refused as it is.
    #[test]
    fn the_name_is_read_as_the_volume_reads_it() {
        let kind = AgentKind::Codex;
        for name in ["Guard", "GUARD", "gUaRd", "Guard-Launch", "GUARD-SETUP", "Git-Credential-Guard", "guard-\u{17F}etup", "GUARD-\u{17F}ETUP"] {
            assert!(refused(Platform::MacOs, &format!("/Users/e2/.local/bin/{name}"), false, kind), "{name}");
        }
        for name in ["guard-\u{FB02}aunch", "guard-\u{131}aunch", "gu\u{FF41}rd"] {
            assert!(!refused(Platform::MacOs, &format!("/Users/e2/.local/bin/{name}"), false, kind), "{name}: a spelling the volume does not fold to the name");
        }
        for path in [
            "/Users/e2/.local/bin/guard/",
            "/Users/e2/.local/bin/guard//",
            "/Users/e2/.local/bin/guard/.",
            "/Users/e2/.local/bin/guard/./",
            "/Users/e2/.local/bin//guard",
            "/Users/e2/.local/bin/./guard",
            "/Users/e2/.local/bin/x/../guard",
            "/Users/e2/.local/bin/guard/x/..",
            "/Users/e2/./.local/../.local/bin/guard",
            "/System/Volumes/Data/Users/e2/.local/bin/guard",
            "/UsErS/E2/.LOCAL/BIN/GUARD",
        ] {
            assert!(refused(Platform::MacOs, path, false, kind), "{path}");
        }
        assert!(refused(Platform::Linux, "/home/dev/.local/bin/Guard", false, kind), "over-matched on a system that tells names apart by case");
    }

    /// Names that are not Guard's, and Guard's names where no folder on the
    /// PATH is: not this rule's.
    #[test]
    fn other_names_and_other_folders_are_not_this_rules() {
        let kind = AgentKind::ClaudeCode;
        for name in ["guard2", "guards", "xguard", "guard.bak", "guard-launch2", "guard_launch", "guar", "gua rd", "guard ", " guard", "guard\u{0}", "g\u{200D}uard", "guard-setup.sh", "git-credential-guard2", ""] {
            for place in ["/Users/e2/.local/bin", "/usr/local/bin"] {
                let path = format!("{place}/{name}");
                assert!(!refused(Platform::MacOs, &path, false, kind), "{path:?}");
            }
        }
        for path in [
            "/tmp/guard",
            "/Users/e2/work/bin/guard",
            "/Users/e2/work/guard",
            "/Users/e2/guard",
            "/Users/e2/.local/guard",
            "/Users/e2/.local/bin/guard/x",
            "/Users/e2/.local/bin/guard/guard2",
            "/Users/e2/.local/bin/x/guard",
            "/Users/e2/.local/guard/bin",
            "/usr/local/guard",
            "/usr/local/bin/x/guard",
            "/usr/guard",
            "/guard",
            "/usr/local/bin/guard/..",
            "/Users/e2/Library/Application Support/guard",
            "/Users/e2/Library/LaunchAgents/guard",
            "/Library/LaunchDaemons/guard",
            "/home/dev/.config/guard",
            "/home/dev/.config/systemd/user/guard",
        ] {
            assert!(!refused(Platform::MacOs, path, true, kind), "{path}");
            assert!(!refused(Platform::Linux, path, true, kind), "{path}");
        }
        for path in ["guard", "bin/guard", "./guard", "../bin/guard", "~/bin/guard"] {
            assert!(!refused(Platform::MacOs, path, false, kind), "{path}: a path with no place is no place's");
        }
        for path in ["/", "//", "/.", "/..", "/usr/local/bin", "/usr/local/bin/", "/usr/local/bin/.", "/usr/local/bin/..", "/usr/local/bin/guard/../.."] {
            assert!(!refused(Platform::MacOs, path, true, kind), "{path}");
        }
    }

    /// The word is the last component that names something, however the rest
    /// of the path reads: a long path, a hidden dot or a `..` that moves it.
    #[test]
    fn a_path_is_read_by_where_it_ends() {
        assert!(ends_in_name("/a/b/guard"));
        assert!(ends_in_name("/a/b/guard/."));
        assert!(ends_in_name("/a/b/guard//./"));
        assert!(ends_in_name("/a/guard/../guard"));
        assert!(ends_in_name("/a/guard/b/.."), "it resolves to the name");
        assert!(ends_in_name("guard"), "a relative path is read for its name, then has no place");
        assert!(!ends_in_name("/a/guard/b"));
        assert!(!ends_in_name("/a/b/guard/.."));
        assert!(!ends_in_name("/a/guard-setup/b/../.."), "it resolves to `a`");
        assert!(!ends_in_name(""));
        assert!(!ends_in_name("/"));
        assert!(!ends_in_name("/."));
        assert!(!ends_in_name("//.//"));
        assert!(!ends_in_name("/.."));
    }

    /// The setting: refused as it is, told as the same decision let through,
    /// and off decides nothing, for any session.
    #[test]
    fn told_lets_it_through_and_off_decides_nothing() {
        let path = "/Users/e2/.local/bin/guard";
        for kind in every_kind() {
            let session = inside(kind);
            let refused = decide_with(Setting::Refused, Platform::MacOs, path, false, session.as_ref());
            assert_eq!((refused.would, refused.rule), (Verdict::Deny, Some(RULE)), "{kind:?}");
            let told = decide_with(Setting::Told, Platform::MacOs, path, false, session.as_ref());
            assert_eq!((told.would, told.rule, told.reason), (Verdict::Log, Some(RULE), REASON), "{kind:?}");
            assert_eq!(decide_with(Setting::Off, Platform::MacOs, path, false, session.as_ref()), Decision::ALLOW, "{kind:?}");
            // Told once per session and folder, as R-013's told path is.
            assert_eq!(persist::told_once_by_on(Platform::MacOs, path, &told).as_deref(), Some("/users/e2/.local/bin"), "{kind:?}");
            assert_eq!(persist::told_once_by_on(Platform::MacOs, path, &refused), None, "a refusal is told at each");
            // What it never touches: another name, another place.
            for other in ["/Users/e2/.local/bin/guard2", "/tmp/guard"] {
                for setting in [Setting::Refused, Setting::Told, Setting::Off] {
                    assert_eq!(decide_with(setting, Platform::MacOs, other, false, session.as_ref()), Decision::ALLOW, "{other}");
                }
            }
        }
    }

    /// This rule's refusal stands over whatever R-013 decided, its telling
    /// over R-013's own telling or none but never over a refusal, and where
    /// it decides nothing R-013's stands, each pair of verdicts apart.
    #[test]
    fn the_rules_decision_stands_over_r013s_as_each_pair_of_verdicts_says() {
        let r013 = |would| Decision { would, rule: Some(persist::RULE), reason: "r013" };
        let mine = |would| Decision { would, rule: Some(RULE), reason: REASON };
        for r in [Verdict::Allow, Verdict::Log, Verdict::Deny] {
            assert_eq!(over(r013(r), mine(Verdict::Deny)), mine(Verdict::Deny), "a refusal over {r:?}");
            assert_eq!(over(r013(r), Decision::ALLOW), r013(r), "nothing decided over {r:?}");
        }
        assert_eq!(over(r013(Verdict::Allow), mine(Verdict::Log)), mine(Verdict::Log));
        assert_eq!(over(r013(Verdict::Log), mine(Verdict::Log)), mine(Verdict::Log), "its telling, so the record says which rule told");
        assert_eq!(over(r013(Verdict::Deny), mine(Verdict::Log)), r013(Verdict::Deny), "a telling never softens a refusal");
    }

    /// The words of a refusal are plain: ASCII, British, no dash, and they
    /// do not say how the file was put there.
    #[test]
    fn the_reason_is_plain() {
        assert!(REASON.is_ascii() && !REASON.contains(['-', '\u{2013}', '\u{2014}', '"', '\n']));
        assert!(REASON.starts_with("a file named like") && REASON.ends_with("from a session"));
        assert_eq!((PROTECTED.rule, PROTECTED.tier, PROTECTED.credential.name()), (RULE, Tier::Zero, "lookalike"));
    }

    /// The table is as written: lower case, one component each, no copies.
    #[test]
    fn the_names_are_as_written() {
        assert_eq!(NAMES, ["guard", "guard-launch", "guard-setup", "git-credential-guard"]);
        for name in NAMES {
            assert!(name.is_ascii() && !name.contains(['/', '.', ' ']) && name == name.to_ascii_lowercase(), "{name}");
            assert_eq!(model::name::fold(name), name);
        }
        let mut sorted = NAMES.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), NAMES.len());
    }

    /// Both installers' links onto a PATH are in the table: the Mac's
    /// `links` and the Linux link, read from the scripts as text.
    #[test]
    fn every_name_an_installer_links_onto_the_path_is_in_the_table() {
        let mac = include_str!("../../../packaging/guard-setup.sh");
        let linux = include_str!("../../../packaging/linux/guard-setup.sh");
        let links: Vec<&str> = mac.lines().filter_map(|l| l.strip_prefix("links=\"")?.strip_suffix('"')).flat_map(str::split_whitespace).collect();
        assert!(links.len() >= 2 && mac.contains("link_dir=/usr/local/bin"), "the Mac's links were found: {links:?}");
        let dir_links: Vec<&str> = linux.lines().filter_map(|l| l.strip_prefix("GUARD_LINK=/usr/local/bin/")).collect();
        assert_eq!(dir_links.len(), 1, "the Linux link was found: {dir_links:?}");
        for name in links.iter().chain(dir_links.iter()) {
            assert!(NAMES.contains(name), "{name} is linked onto the PATH and is not in the table");
        }
    }

    /// A folder put at a name holds nothing on the PATH in any place today,
    /// so the check of what a folder would hold adds nothing; this fails the
    /// day a place does, to say the check now decides.
    #[test]
    fn a_folder_put_at_a_name_holds_nothing_on_the_path_in_any_place_today() {
        for (platform, places) in [(Platform::MacOs, &MAC_PLACES[..]), (Platform::Linux, &LINUX_PLACES[..])] {
            for place in places {
                for name in NAMES {
                    let path = format!("{place}/{name}");
                    assert!(!persist::holds_planted_on(platform, &path).is_some_and(|p| p.on_path), "{path}");
                }
            }
        }
    }

    /// A name read without a copy and a name read by the fold agree on
    /// every ASCII spelling of a table name, and on every one-letter change.
    #[test]
    fn the_ascii_comparison_is_the_fold() {
        for name in NAMES {
            for mask in 0u32..(1 << name.len().min(12)) {
                let spelt: String = name.chars().enumerate().map(|(i, c)| if i < 12 && mask & (1 << i) != 0 { c.to_ascii_uppercase() } else { c }).collect();
                assert!(is_name(&spelt), "{spelt}");
                assert!(NAMES.contains(&model::name::fold(&spelt).as_str()), "{spelt}");
            }
            for i in 0..name.len() {
                let mut other = name.as_bytes().to_vec();
                other[i] = if other[i] == b'x' { b'y' } else { b'x' };
                let other = String::from_utf8(other).unwrap();
                assert!(!is_name(&other) && !NAMES.contains(&model::name::fold(&other).as_str()), "{other}");
            }
        }
    }

    /// A path past the bound is not judged and costs a length check; one at
    /// the bound is, and still ends in the name.
    #[test]
    fn a_path_past_the_bound_is_not_judged() {
        let kind = AgentKind::ClaudeCode;
        let tail = "/Users/e2/.local/bin/guard";
        let at = format!("{}{}", "/.".repeat((MAX_PATH - tail.len()) / 2), tail);
        assert!(at.len() <= MAX_PATH && at.len() >= MAX_PATH - 1, "{}", at.len());
        assert!(refused(Platform::MacOs, &at, false, kind));
        let past = format!("{}{}", "/.".repeat((MAX_PATH - tail.len()) / 2 + 2), tail);
        assert!(past.len() > MAX_PATH);
        assert!(!refused(Platform::MacOs, &past, false, kind));
    }
}
