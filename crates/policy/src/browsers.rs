//! The browsers' own folders, one table for each family and platform, which
//! the credential rules (R-005, R-019) and the rule on what runs later
//! (R-013, `persist`) both read. Every name is in lower case.

use crate::{CHROMIUM_STORES, FIREFOX_STORES};

/// Chromium-family profile roots under `~/Library/Application Support` on
/// macOS: whose cookie, login and web data stores R-005 protects, and whose
/// profiles may hold a wallet extension's storage (R-019).
pub(crate) const MACOS_CHROMIUM: [&[&str]; 22] = [
    // Chrome, its Beta, Dev and Canary builds, Chrome for Testing and
    // Chromium: the Chromium project's user_data_dir document.
    &["google", "chrome"],
    &["google", "chrome beta"],
    &["google", "chrome dev"],
    &["google", "chrome canary"],
    &["google", "chrome for testing"],
    &["chromium"],
    // Edge: Group-IB; its Beta, Dev and Canary channels by the same form,
    // from third parties only.
    &["microsoft edge"],
    &["microsoft edge beta"],
    &["microsoft edge dev"],
    &["microsoft edge canary"],
    // Brave: a Brave community post; its Beta and Nightly channels by the
    // same form, unverified.
    &["bravesoftware", "brave-browser"],
    &["bravesoftware", "brave-browser-beta"],
    &["bravesoftware", "brave-browser-nightly"],
    // Vivaldi: Vivaldi's help pages.
    &["vivaldi"],
    // Opera: an Opera employee's post on Opera's forum
    // (forums.opera.com/post/21922); no Opera documentation found. Opera
    // GX by the same form, unverified.
    &["com.operasoftware.opera"],
    &["com.operasoftware.operagx"],
    // Arc: unverified; its help centre could not be read, and only third
    // parties give the path.
    &["arc", "user data"],
    // As recalled, unverified: Dia, Comet, Helium, Yandex's browser and
    // ChatGPT Atlas.
    &["dia", "user data"],
    &["comet"],
    &["net.imput.helium"],
    &["yandex", "yandexbrowser"],
    &["com.openai.atlas", "browser-data", "host"],
];

/// Gecko browsers' folders under `~/Library/Application Support` on macOS,
/// each keeping its profiles in `Profiles`: Firefox's, and Zen's,
/// LibreWolf's and Waterfox's by the same form, unverified.
pub(crate) const MACOS_GECKO: [&str; 4] = ["firefox", "zen", "librewolf", "waterfox"];

/// The Chromium browsers' user data folders below the configuration folder
/// on Linux: Chrome's channels and Chromium's (Chromium's own
/// `user_data_dir.md` page, Chrome's native messaging page), Edge's
/// (Microsoft's native messaging page; its other channels' by the same
/// form, unverified here), Vivaldi's, and Brave's maker's folder, below
/// which each channel's is (their users' reports, no maker's page found).
/// A manifest in any user data folder is an R-013 place; these are named so
/// that a session's move of the whole folder is walked.
pub(crate) const LINUX_CHROMIUM: [&str; 15] = [
    "google-chrome",
    "google-chrome-beta",
    "google-chrome-unstable",
    "google-chrome-for-testing",
    "chromium",
    "microsoft-edge",
    "microsoft-edge-beta",
    "microsoft-edge-dev",
    "vivaldi",
    "bravesoftware",
    // As recalled, unverified.
    "opera",
    "opera-beta",
    "net.imput.helium",
    "yandex-browser",
    "thorium",
];

/// The Gecko browsers' folders in a Linux home that hold manifests:
/// Firefox's and Thunderbird's `.mozilla`, and LibreWolf's and Waterfox's
/// own, as their users report (no maker's page found; kept since it costs
/// nothing).
pub(crate) const LINUX_GECKO: [&str; 4] = [".mozilla", ".librewolf", ".waterfox", ".zen"];

/// The Gecko browsers' folders of profiles in a Linux home, each holding a
/// folder for each profile: Firefox's `~/.mozilla/firefox` (Firefox's
/// source documentation on profiles) and, for newer builds,
/// `~/.config/mozilla/firefox`, which a Flatpak names `config` (unverified),
/// and LibreWolf's, Waterfox's and Zen's own, as their users report.
pub(crate) const LINUX_GECKO_PROFILES: [&[&str]; 6] =
    [&[".mozilla", "firefox"], &[".config", "mozilla", "firefox"], &["config", "mozilla", "firefox"], &[".librewolf"], &[".waterfox"], &[".zen"]];

/// How many of `app`'s names, a path below `~/.config` on Linux, name a
/// Chromium browser's user data folder ([`LINUX_CHROMIUM`]): one, or two
/// for a Brave channel's below its maker's folder.
pub(crate) fn linux_chromium_root(app: &[&str]) -> Option<usize> {
    match app {
        ["bravesoftware", _, ..] => Some(2),
        [b, ..] if *b != "bravesoftware" && LINUX_CHROMIUM.contains(b) => Some(1),
        _ => None,
    }
}

/// What of `rest`, a path below a Linux home, is in a snap's or a Flatpak's
/// own folder, as `persist` splits it for the places it names: the path
/// inside, and whether it was inside. `~/snap/NAME/REVISION/...`, where the
/// revision may be `common` or `current`, and `~/.var/app/ID/...`.
pub(crate) fn linux_inner<'a, 'b>(rest: &'b [&'a str]) -> (&'b [&'a str], bool) {
    match rest {
        ["snap", _, _, inner @ ..] | [".var", "app", _, inner @ ..] => (inner, true),
        _ => (rest, false),
    }
}

/// Whether `name` is the configuration folder, `.config`, or in a snap or a
/// Flatpak, `config` too.
fn is_config(name: &str, sandboxed: bool) -> bool {
    name == ".config" || (sandboxed && name == "config")
}

/// The Chromium user data folders' part of `inner` ([`linux_inner`]): what
/// follows the configuration folder, or, in a snap or a Flatpak, where the
/// Chromium snap keeps its folder, directly in the app's own.
fn chromium_app<'a, 'b>(inner: &'b [&'a str], sandboxed: bool) -> Option<&'b [&'a str]> {
    match inner {
        [c, app @ ..] if is_config(c, sandboxed) => Some(app),
        [b, ..] if sandboxed && LINUX_CHROMIUM.contains(b) => Some(inner),
        _ => None,
    }
}

/// Whether `rest`, a path below a Linux home, is a browser's cookie, login
/// or web data store (R-005): a Chromium-family profile's `Cookies`, `Login
/// Data` or `Web Data`, with the journals SQLite keeps beside them, at any
/// depth below the user data folder, so that `Default/Network/Cookies` is
/// one; or a Gecko browser's `cookies.sqlite`, `logins.json` or key database
/// in a profile's own folder. The same folders in a snap's or a Flatpak's.
pub(crate) fn linux_store(rest: &[&str]) -> bool {
    let (inner, sandboxed) = linux_inner(rest);
    if let Some(app) = chromium_app(inner, sandboxed)
        && let Some(root) = linux_chromium_root(app)
        && let Some(name) = app.last()
        && app.len() > root
        && CHROMIUM_STORES.contains(name)
    {
        return true;
    }
    LINUX_GECKO_PROFILES
        .iter()
        .any(|p| inner.len() == p.len() + 2 && inner[..p.len()] == **p && FIREFOX_STORES.contains(&inner[p.len() + 1]))
}

/// Whether `rest` is a folder that holds a store directly: a Chromium user
/// data folder, a profile's, and the `Network` folder in a profile, where
/// newer builds keep the cookies; a Gecko profile's folder. The folders the
/// walk of a home enters to find the stores' files, and a session may not
/// move.
pub(crate) fn linux_store_folder(rest: &[&str]) -> bool {
    let (inner, sandboxed) = linux_inner(rest);
    if let Some(app) = chromium_app(inner, sandboxed)
        && let Some(root) = linux_chromium_root(app)
        && matches!(&app[root..], [] | [_] | [_, "network"])
    {
        return true;
    }
    LINUX_GECKO_PROFILES.iter().any(|p| inner.len() == p.len() + 1 && inner[..p.len()] == **p)
}

/// Whether `rest`, a path below a Linux home, is in an installed
/// extension's code (true), or is the folder of a profile's extensions
/// (false): `Extensions/ID` in a Chromium profile, `extensions` in a Gecko
/// one, and `~/.mozilla/extensions`. The profile itself is R-005's.
pub(crate) fn linux_extension(rest: &[&str]) -> Option<bool> {
    let (inner, sandboxed) = linux_inner(rest);
    if let Some(app) = chromium_app(inner, sandboxed)
        && let Some(root) = linux_chromium_root(app)
    {
        return match &app[root..] {
            [_, "extensions"] => Some(false),
            [_, "extensions", _, ..] => Some(true),
            _ => None,
        };
    }
    let below = match inner {
        [".mozilla", "extensions", below @ ..] => below,
        _ => LINUX_GECKO_PROFILES.iter().find_map(|p| match inner.strip_prefix(*p)? {
            [_, "extensions", below @ ..] => Some(below),
            _ => None,
        })?,
    };
    Some(!below.is_empty())
}

/// Whether `rest`, a path below a Linux home, is a profile's own settings that
/// can name an extension kept elsewhere: a Chromium profile's `Preferences` and
/// `Secure Preferences`, and a Gecko one's list of extensions, the copy of it
/// read at the start, and `prefs.js`. The profile of Chrome for Testing, which
/// no person browses with, is none.
pub(crate) fn linux_profile_settings(rest: &[&str]) -> bool {
    let (inner, sandboxed) = linux_inner(rest);
    if let Some(app) = chromium_app(inner, sandboxed)
        && let Some(root) = linux_chromium_root(app)
    {
        return app[0] != "google-chrome-for-testing" && matches!(&app[root..], [_, "preferences" | "secure preferences"]);
    }
    LINUX_GECKO_PROFILES.iter().any(|p| matches!(inner.strip_prefix(*p), Some([_, "extensions.json" | "addonstartup.json.lz4" | "prefs.js"])))
}

/// Whether `name` is the program a Chromium or Gecko browser runs as on Linux,
/// by its own file's name.
pub fn is_linux_browser(name: &str) -> bool {
    [
        "brave", "chrome", "chromium", "chromium-browser", "firefox", "firefox-bin", "firefox-esr", "helium", "librewolf", "msedge", "opera", "thorium", "vivaldi-bin", "waterfox", "waterfox-bin", "yandex_browser",
        "zen", "zen-bin",
    ]
    .contains(&name)
}

/// The protection of the folder `rest`, a path below a Linux home, for a
/// walk or a move: a folder holding stores ([`linux_store_folder`]) is
/// R-005's, and so is none other; the folders above one in a snap or a
/// Flatpak, which no other rule names, are R-006's.
pub(crate) fn linux_holds(rest: &[&str]) -> Option<crate::Protected> {
    if linux_store_folder(rest) {
        return Some(crate::BROWSER);
    }
    let above = match linux_inner(rest) {
        (_, false) => matches!(rest, ["snap"] | ["snap", _] | [".var"] | [".var", "app"]),
        (inner, true) => {
            inner.is_empty()
                || matches!(inner, [c] | [c, "bravesoftware"] if is_config(c, true))
                || matches!(inner, [b] if LINUX_CHROMIUM.contains(b))
                || LINUX_GECKO_PROFILES.iter().any(|p| inner.len() <= p.len() && inner[..] == p[..inner.len()])
        }
    };
    above.then_some(crate::FOLDER)
}
