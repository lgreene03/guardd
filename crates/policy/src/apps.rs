//! The signed-in state of desktop apps built on a browser, which keeps an
//! account's cookies and tokens as a browser's profile does (R-005): whoever
//! copies it is signed in as the developer. An app keeps it below
//! `~/Library/Application Support` on macOS and `~/.config` on Linux, in
//! the same folder names, as recalled and unverified. Every name is in
//! lower case.
//!
//! Only apps named here: a developer's own app, run from a session, keeps
//! the same files in a folder of its own. Editors and Claude's desktop app
//! are left out, since sessions start or set them up.

use crate::{Platform, Protected, BROWSER};

pub const APP_LOGIN: Protected = Protected { what: "desktop app's login", ..BROWSER };

const APPS: [&str; 10] =
    ["slack", "discord", "discordptb", "discordcanary", "signal", "notion", "linear", "figma", "element", "teams-for-linux"];

/// Folders whose every file is a store.
const STORES: [&str; 4] = ["local storage", "session storage", "network", "sql"];

/// `config.json` is Signal's, which holds its database's key.
fn is_file(app: &str, name: &str) -> bool {
    matches!(name, "cookies" | "cookies-journal") || (app == "signal" && name == "config.json")
}

/// What follows the folder apps keep their own folders in.
fn below<'a, 'b>(platform: Platform, rest: &'b [&'a str]) -> Option<&'b [&'a str]> {
    match (platform, rest) {
        (Platform::MacOs, ["library", "application support", app @ ..]) | (Platform::Linux, [".config", app @ ..]) => Some(app),
        _ => None,
    }
}

/// Telegram's desktop app keeps its session's keys in `tdata`.
fn telegram(platform: Platform, rest: &[&str]) -> bool {
    matches!(
        (platform, rest),
        (Platform::MacOs, ["library", "application support", "telegram desktop", "tdata", ..])
            | (Platform::Linux, [".local", "share", "telegramdesktop", "tdata", ..])
    )
}

pub(crate) fn file(platform: Platform, rest: &[&str]) -> Option<Protected> {
    let hit = match below(platform, rest) {
        Some([app, name]) if APPS.contains(app) => is_file(app, name),
        Some([app, store, _, ..]) if APPS.contains(app) => STORES.contains(store),
        _ => telegram(platform, rest) && rest.len() > 4,
    };
    hit.then_some(APP_LOGIN)
}

/// The folder at `rest`, if it holds such files directly.
pub(crate) fn credential_folder(platform: Platform, rest: &[&str]) -> Option<Protected> {
    let hit = match below(platform, rest) {
        Some([app]) => APPS.contains(app),
        Some([app, store, ..]) if APPS.contains(app) => STORES.contains(store),
        _ => telegram(platform, rest),
    };
    hit.then_some(APP_LOGIN)
}

/// The folder at `rest`, if a move of it would take such files along.
pub(crate) fn holds(platform: Platform, rest: &[&str]) -> Option<Protected> {
    match (platform, rest) {
        (Platform::MacOs, ["library", "application support", "telegram desktop"]) | (Platform::Linux, [".local", "share", "telegramdesktop"]) => {
            Some(APP_LOGIN)
        }
        _ => credential_folder(platform, rest),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{credential_folder_on, holds_protected_on, protected_on};

    const HOMES: [(Platform, &str, &str, &str); 2] = [
        (Platform::MacOs, "/Users/e2/Library/Application Support", "/Users/e2/Library/Application Support/Telegram Desktop", "/home/dev/.config"),
        (Platform::Linux, "/home/dev/.config", "/home/dev/.local/share/TelegramDesktop", "/Users/e2/Library/Application Support"),
    ];

    #[test]
    fn an_apps_login_is_protected_where_its_system_keeps_it() {
        for (on, base, telegram, other) in HOMES {
            for app in APPS {
                for rel in ["Cookies", "Cookies-journal", "Network/Cookies", "Local Storage/leveldb/000003.log", "Session Storage/CURRENT"] {
                    let path = format!("{base}/{app}/{rel}");
                    assert_eq!(protected_on(on, &path), Some(APP_LOGIN), "{path}");
                    assert_eq!(protected_on(on, &format!("{other}/{app}/{rel}")), None, "{app} in the other system's place");
                    let folder = path.rsplit_once('/').unwrap().0;
                    assert_eq!(credential_folder_on(on, folder), Some(APP_LOGIN), "{folder}");
                    assert_eq!(holds_protected_on(on, folder), Some(APP_LOGIN), "{folder}");
                }
                assert_eq!(protected_on(on, &format!("{base}/{app}/Cache/x")), None);
            }
            assert_eq!(protected_on(on, &format!("{base}/Signal/config.json")), Some(APP_LOGIN));
            assert_eq!(protected_on(on, &format!("{base}/Signal/sql/db.sqlite")), Some(APP_LOGIN));
            assert_eq!(protected_on(on, &format!("{base}/Slack/config.json")), None);
            assert_eq!(protected_on(on, &format!("{telegram}/tdata/key_datas")), Some(APP_LOGIN));
            assert_eq!(protected_on(on, &format!("{telegram}/log.txt")), None);
            assert_eq!(holds_protected_on(on, telegram), Some(APP_LOGIN));
        }
    }

    #[test]
    fn an_app_a_developer_builds_and_an_editor_are_left_alone() {
        for (on, base, ..) in HOMES {
            for app in ["my-electron-app", "Claude", "Code", "Cursor"] {
                assert_eq!(protected_on(on, &format!("{base}/{app}/Cookies")), None, "{app}");
            }
        }
    }
}
