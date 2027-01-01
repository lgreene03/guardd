//! Installed applications, part of rule R-013 on macOS. An application bundle
//! in `/Applications` or `~/Applications` mostly belongs to the person who
//! installed it, so what runs as them can add a library to it or replace its
//! program, which then runs outside every session. A session's change inside
//! one, or of one as a whole, is refused to an install or build script and
//! those held as strictly, and told of the others: an agent that installs or
//! updates an application makes the same changes, and so does an application
//! that takes connections or opens files, and updates itself through a program
//! it starts.
//!
//! A bundle put where none was changes nothing installed, and is left alone,
//! as is what the session that put it there does in it. One kept anywhere else
//! is judged the same ([`elsewhere`]), but for what is built or fetched: one in
//! a build folder, a temporary folder or a cache, in the session's own project,
//! or in a folder the session made, which its caller knows. A folder that
//! holds one is judged as it is moved ([`may_hold`]).

use model::{AgentKind, AgentTag, Verdict};

use crate::persist::{self, PLANTING};
use crate::{Decision, Platform, Protected, RULES};

/// What a block of a change to an installed application names.
pub const APPLICATION: Protected = Protected { what: "installed application", ..PLANTING };

/// How a bundle's folder is named, in lower case.
const BUNDLE: &str = ".app";

/// The installed bundle that `path` is or lies in, as `path` spells it: the
/// outermost, where one holds others.
pub fn of(path: &str) -> Option<&str> {
    of_on(RULES, path)
}

/// [`of`] on `platform`. A path with no `.app` in it costs one look at its
/// bytes: no other letter folds to one of those three.
pub fn of_on(platform: Platform, path: &str) -> Option<&str> {
    if platform != Platform::MacOs || !path.as_bytes().windows(BUNDLE.len()).any(|w| w.eq_ignore_ascii_case(BUNDLE.as_bytes())) {
        return None;
    }
    let parts = crate::normalise(path)?;
    let from = applications(&parts)?;
    let n = from + parts[from..].iter().position(|c| is_bundle(c))?;
    let mut bundle = path.trim_end_matches('/');
    for _ in n + 1..parts.len() {
        bundle = bundle.rsplit_once('/')?.0;
    }
    Some(bundle)
}

/// The folders whose applications are a build's, a package manager's or a
/// cache's, by their names.
const MADE: [&str; 15] =
    ["build", "dist", "out", "target", "release", ".build", "deriveddata", "node_modules", "site-packages", "dist-packages", "caches", ".cache", "caskroom", "cellar", ".trash"];

/// The caches named `cache` alone, known by the folders they are in: Bun's and
/// Flutter's.
const CACHES: [[&str; 3]; 2] = [[".bun", "install", "cache"], ["flutter", "bin", "cache"]];

/// Whether an application in a folder called `name` is built or fetched there,
/// whatever that folder is in.
pub fn is_made(name: &str) -> bool {
    let name = model::name::fold(name);
    MADE.contains(&name.as_str()) || name.starts_with("cmake-build-")
}

/// Whether an application below the folders `above` is built or fetched there.
/// Homebrew moves its casks' applications to `/Applications`.
fn made_there(above: &[String]) -> bool {
    let parts: Vec<&str> = above.iter().map(String::as_str).collect();
    let temporary = matches!(parts.as_slice(), ["tmp", ..] | ["private", "tmp", ..] | ["var", "tmp", ..] | ["private", "var", "tmp" | "folders", ..]);
    let developers = crate::below_home(Platform::MacOs, &parts).is_some_and(|rest| rest.starts_with(&["library", "developer"]));
    temporary || developers || parts.iter().any(|c| is_made(c)) || CACHES.iter().any(|cache| parts.windows(3).any(|w| w == cache))
}

/// Whether the folder at `path` is a place where an application it holds would
/// be one kept elsewhere ([`elsewhere`]), so that moving it takes along any.
pub fn may_hold(path: &str) -> bool {
    may_hold_on(RULES, path)
}

/// [`may_hold`] on `platform`.
pub fn may_hold_on(platform: Platform, path: &str) -> bool {
    platform == Platform::MacOs && crate::normalise(path).is_some_and(|parts| applications(&parts).is_none() && !made_there(&parts))
}

/// The application that `path` is or lies in, as `path` spells it, where it is
/// kept in none of the folders of installed ones and is not built or fetched
/// where it is. A folder that holds more than an application's `Contents` is a
/// project or a site named like one.
pub fn elsewhere(path: &str) -> Option<&str> {
    elsewhere_on(RULES, path)
}

/// [`elsewhere`] on `platform`.
pub fn elsewhere_on(platform: Platform, path: &str) -> Option<&str> {
    if platform != Platform::MacOs || !path.as_bytes().windows(BUNDLE.len()).any(|w| w.eq_ignore_ascii_case(BUNDLE.as_bytes())) {
        return None;
    }
    let parts = crate::normalise(path)?;
    let n = (0..parts.len()).find(|n| is_bundle(&parts[*n]) && parts.get(n + 1).is_none_or(|next| next == "contents"))?;
    if applications(&parts).is_some() || made_there(&parts[..n]) {
        return None;
    }
    let mut bundle = path.trim_end_matches('/');
    for _ in n + 1..parts.len() {
        bundle = bundle.rsplit_once('/')?.0;
    }
    Some(bundle)
}

/// Whether the folder at `path` is one installed applications are kept in, or
/// lies in one outside every bundle, so that moving it takes along any it
/// holds.
pub fn holds(path: &str) -> bool {
    // No other letter folds to one of these, so most paths cost one look.
    let named = |w: &[u8]| w.eq_ignore_ascii_case(b"application");
    RULES == Platform::MacOs && path.as_bytes().windows(11).any(named) && crate::normalise(path).is_some_and(|parts| applications(&parts).is_some_and(|from| !parts[from..].iter().any(|c| is_bundle(c))))
}

/// How many of `parts` name the folder of installed applications they lie in,
/// or name.
fn applications(parts: &[String]) -> Option<usize> {
    let rest = crate::below_home(Platform::MacOs, parts).unwrap_or(parts);
    (rest.first()? == "applications").then_some(parts.len() - rest.len() + 1)
}

/// Whether a folder's `name` is a bundle's.
pub fn is_bundle(name: &str) -> bool {
    name.len() > BUNDLE.len() && name.as_bytes()[name.len() - BUNDLE.len()..].eq_ignore_ascii_case(BUNDLE.as_bytes())
}

/// The decision on a change to an installed application.
pub fn decide(agent: Option<&AgentTag>) -> Decision {
    let Some(tag) = agent else { return Decision::ALLOW };
    let refused = tag.profile().planting_refused && !matches!(tag.kind, AgentKind::Exposed | AgentKind::Content);
    let (would, reason) = match refused {
        true => (Verdict::Deny, "an installed application changed from a script's session"),
        false => (Verdict::Log, "an installed application changed from a session that may update one"),
    };
    Decision { would, rule: Some(persist::RULE), reason }
}

/// The rule, worded for an installed application, where `path` is one or in
/// one, or holds some, and is none of R-013's other places.
pub fn protected_for(path: &str) -> Option<Protected> {
    ((of(path).is_some() || elsewhere(path).is_some() || holds(path)) && !persist::places(path, true)).then_some(APPLICATION)
}

#[cfg(test)]
mod tests {
    use model::ProcessToken;

    use super::*;

    #[test]
    fn a_path_in_an_installed_application_names_its_bundle_however_it_is_spelt() {
        for (path, bundle) in [
            ("/Applications/Chat.app", "/Applications/Chat.app"),
            ("/Applications/Chat.app/", "/Applications/Chat.app"),
            ("/Applications/Chat.app/Contents/MacOS/Chat", "/Applications/Chat.app"),
            ("/Users/e2/Applications/Wallet.app/Contents/Resources/app.asar", "/Users/e2/Applications/Wallet.app"),
            ("/private/var/root/Applications/X.app/Contents", "/private/var/root/Applications/X.app"),
            ("/Applications/Python 3.13/IDLE.app/Contents/Info.plist", "/Applications/Python 3.13/IDLE.app"),
            // The outermost, where one holds others.
            ("/Applications/Chat.app/Contents/Frameworks/Chat Helper.app/Contents/MacOS/x", "/Applications/Chat.app"),
            ("/System/Volumes/Data/Applications/Chat.app/Contents/x", "/System/Volumes/Data/Applications/Chat.app"),
            ("/.nofollow/Applications/Chat.app/Contents/x", "/.nofollow/Applications/Chat.app"),
            // As APFS folds a name.
            ("/APPLICATIONS/Chat.APP/Contents/x", "/APPLICATIONS/Chat.APP"),
            ("/Application\u{17F}/Chat.app/Contents/x", "/Application\u{17F}/Chat.app"),
        ] {
            assert_eq!(of_on(Platform::MacOs, path), Some(bundle), "{path}");
            assert_eq!(of_on(Platform::Linux, path), None, "{path}");
            assert_eq!(protected_for(path).map(|p| (p.rule, p.what)), Some(("R-013", "installed application")), "{path}");
        }
    }

    #[test]
    fn a_bundle_a_project_builds_and_every_other_file_is_no_installed_application() {
        for path in [
            "/Users/e2/work/app/dist/My.app/Contents/MacOS/My",
            "/Users/e2/work/app/target/release/bundle/osx/My.app/Contents/Info.plist",
            "/Users/e2/Library/Developer/Xcode/DerivedData/My-x/Build/Products/Debug/My.app/My",
            "/Users/e2/work/Applications/My.app/Contents/x",
            "/private/tmp/My.app/Contents/x",
            "/opt/homebrew/Caskroom/chat/1.0/Chat.app/Contents/x",
            "/Volumes/Chat/Chat.app/Contents/x",
            "/Applications",
            "/Applications/.app/x",
            "/Applications/notes.apple",
            "/Applications/Utilities/readme.txt",
            "/Users/e2/Applications",
            "Applications/Chat.app/x",
        ] {
            assert_eq!(of_on(Platform::MacOs, path), None, "{path}");
        }
    }

    /// An application kept anywhere else a person may keep one.
    #[test]
    fn an_application_kept_in_another_folder_is_known_by_its_contents() {
        for (path, bundle) in [
            ("/Users/e2/Downloads/Chat.app/Contents/MacOS/Chat", "/Users/e2/Downloads/Chat.app"),
            ("/Users/e2/Desktop/Tools/Chat.APP/CONTENTS/Info.plist", "/Users/e2/Desktop/Tools/Chat.APP"),
            ("/Users/Shared/Chat.app/Contents", "/Users/Shared/Chat.app"),
            ("/Users/e2/Downloads/Chat.app/", "/Users/e2/Downloads/Chat.app"),
            ("/Volumes/Disk/Apps/Chat.app/Contents/Frameworks/Helper.app/Contents/x", "/Volumes/Disk/Apps/Chat.app"),
            ("/opt/tool/Chat.app/Contents/x", "/opt/tool/Chat.app"),
            // A folder whose name is a web address, above one.
            ("/Users/e2/sites/example.app/Chat.app/Contents/x", "/Users/e2/sites/example.app/Chat.app"),
        ] {
            assert_eq!(elsewhere_on(Platform::MacOs, path), Some(bundle), "{path}");
            assert_eq!(elsewhere_on(Platform::Linux, path), None, "{path}");
            assert_eq!(protected_for(path).map(|p| p.what), Some("installed application"), "{path}");
        }
    }

    #[test]
    fn what_is_built_or_fetched_and_a_folder_named_like_an_application_are_none_kept_elsewhere() {
        for path in [
            "/Applications/Chat.app/Contents/x",
            "/Users/e2/Applications/Chat.app/Contents/x",
            "/Users/e2/work/app/dist/mac-arm64/My.app/Contents/MacOS/My",
            "/Users/e2/work/app/build/macos/Build/Products/Release/my.app/Contents/Info.plist",
            "/Users/e2/work/app/target/release/bundle/macos/My.app/Contents/Info.plist",
            "/Users/e2/work/app/.build/debug/My.app/Contents/Info.plist",
            "/Users/e2/work/app/cmake-build-debug/My.app/Contents/Info.plist",
            "/Users/e2/work/app/node_modules/electron/dist/Electron.app/Contents/Info.plist",
            "/Users/e2/Library/Developer/Xcode/DerivedData/My-x/Products/Debug/My.app/Contents/x",
            "/Users/e2/Library/Caches/ms-playwright/chromium-1200/chrome-mac/Chromium.app/Contents/x",
            "/Users/e2/.cache/puppeteer/chrome/mac_arm-140/Chrome.app/Contents/x",
            "/Users/e2/.Trash/Chat.app/Contents/x",
            "/private/tmp/My.app/Contents/x",
            "/private/var/folders/ab/cd/T/My.app/Contents/x",
            "/opt/homebrew/Caskroom/chat/1.0/Chat.app/Contents/x",
            "/opt/homebrew/Cellar/python@3.13/3.13.1/IDLE 3.app/Contents/x",
            "/Users/e2/.bun/install/cache/electron@30.0.0/Electron.app/Contents/x",
            "/Users/e2/tools/flutter/bin/cache/artifacts/engine/Tester.app/Contents/x",
            "/Users/e2/envs/ml/lib/python3.13/site-packages/PyQt6/Qt6/QtWebEngineProcess.app/Contents/x",
            // A project or a site named so.
            "/Users/e2/work/example.app/src/main.rs",
            "/Users/e2/Downloads/.app/Contents/x",
            "Chat.app/Contents/x",
        ] {
            assert_eq!(elsewhere_on(Platform::MacOs, path), None, "{path}");
        }
    }

    /// A `cache` by its name alone is no cache: anyone may call a folder so.
    #[test]
    fn a_folder_called_cache_is_one_only_where_a_tool_keeps_it() {
        for path in ["/Users/e2/cache/Chat.app/Contents/x", "/Users/e2/install/cache/Chat.app/Contents/x", "/Users/e2/bin/cache/Chat.app/Contents/x"] {
            assert!(elsewhere_on(Platform::MacOs, path).is_some(), "{path}");
        }
    }

    #[test]
    fn a_folder_an_application_kept_elsewhere_may_lie_in_is_known() {
        for path in ["/Users/e2/Tools", "/Users/Shared/Apps", "/Volumes/Disk/Apps", "/Users/e2/Downloads"] {
            assert!(may_hold_on(Platform::MacOs, path), "{path}");
            assert!(!may_hold_on(Platform::Linux, path), "{path}");
        }
        for path in [
            "/Applications/Python 3.13",
            "/Users/e2/Applications",
            "/private/tmp/x",
            "/private/var/folders/ab/cd/T/x",
            "/Users/e2/other/build",
            "/Users/e2/other/node_modules/electron",
            "/Users/e2/Library/Caches/x",
            "/Users/e2/Library/Developer/x",
            "/opt/homebrew/Cellar/python@3.13/3.13.1",
            "Tools",
        ] {
            assert!(!may_hold_on(Platform::MacOs, path), "{path}");
        }
    }

    #[test]
    fn a_folder_that_holds_installed_applications_is_known() {
        for path in ["/Applications", "/Users/e2/Applications", "/Applications/Python 3.13", "/System/Volumes/Data/Applications/Setapp"] {
            assert!(holds(path), "{path}");
        }
        for path in ["/", "/Users/e2", "/Users/e2/work/Applications", "/Applications/Chat.app", "/Applications/Chat.app/Contents"] {
            assert!(!holds(path), "{path}");
        }
    }

    /// A settings file inside a bundle is named as what it is.
    #[test]
    fn a_place_the_rule_names_already_keeps_its_name() {
        assert_eq!(protected_for("/Applications/Chat.app/Contents/Resources/.vscode/settings.json"), None);
        assert_eq!(protected_for("/Users/e2/.zshrc"), None);
    }

    #[test]
    fn a_script_is_refused_what_others_start_is_told_and_the_developer_is_neither() {
        let tag = |kind| AgentTag { kind, session: "7.1".into(), root_token: ProcessToken::for_test(7, 1), outer: None };
        for kind in [AgentKind::InstallScript, AgentKind::BuildScript, AgentKind::CiStep, AgentKind::SelfTest] {
            let d = decide(Some(&tag(kind)));
            assert_eq!((d.would, d.rule), (Verdict::Deny, Some("R-013")), "{kind:?}");
        }
        // An application that takes connections or opens files updates itself
        // through a shell, `ditto` or `mv`, which is a session of these kinds.
        for kind in [AgentKind::ClaudeCode, AgentKind::Codex, AgentKind::GeminiCli, AgentKind::Remote, AgentKind::Exposed, AgentKind::Content] {
            let d = decide(Some(&tag(kind)));
            assert_eq!((d.would, d.rule), (Verdict::Log, Some("R-013")), "{kind:?}");
        }
        assert_eq!(decide(None), Decision::ALLOW);
    }
}
