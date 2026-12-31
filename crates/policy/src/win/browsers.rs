//! The browsers' own folders on Windows, below an account's profile, which
//! the credential rules read alongside the tables of the other platforms
//! (`crate::browsers`, which is not changed).
//!
//! Sources: the Chromium project's `user_data_dir` document, for where Chrome's
//! channels and Chromium keep their user data on Windows. ATT&CK's T1555.003
//! names `AppData\Local\Google\Chrome\User Data\Default\Login Data`. The
//! rest is unverified, as marked: Edge's, Brave's, Vivaldi's and Opera's
//! folders, whose pages give no Windows path that was opened; `Local State`
//! as the file that holds the key the stores are encrypted with; and
//! Firefox's and its forks' profiles in the roaming folder, whose page would
//! not load.

use crate::{CHROMIUM_STORES, FIREFOX_STORES, FOLDER, BROWSER, Protected};

/// Chromium-family user data folders below a profile, in lower case.
pub const CHROMIUM: &[&[&str]] = &[
    // Chrome's channels and Chromium (the Chromium project's document).
    &["appdata", "local", "google", "chrome", "user data"],
    &["appdata", "local", "google", "chrome beta", "user data"],
    &["appdata", "local", "google", "chrome dev", "user data"],
    &["appdata", "local", "google", "chrome sxs", "user data"],
    &["appdata", "local", "google", "chrome for testing", "user data"],
    &["appdata", "local", "chromium", "user data"],
    // Unverified: Edge and its channels, Brave and its channels, Vivaldi, Opera.
    &["appdata", "local", "microsoft", "edge", "user data"],
    &["appdata", "local", "microsoft", "edge beta", "user data"],
    &["appdata", "local", "microsoft", "edge dev", "user data"],
    &["appdata", "local", "microsoft", "edge sxs", "user data"],
    &["appdata", "local", "bravesoftware", "brave-browser", "user data"],
    &["appdata", "local", "bravesoftware", "brave-browser-beta", "user data"],
    &["appdata", "local", "bravesoftware", "brave-browser-nightly", "user data"],
    &["appdata", "local", "vivaldi", "user data"],
    &["appdata", "roaming", "opera software", "opera stable"],
    &["appdata", "roaming", "opera software", "opera gx stable"],
];

/// Gecko browsers' folders of profiles below a profile. Unverified.
pub const GECKO_PROFILES: &[&[&str]] = &[
    &["appdata", "roaming", "mozilla", "firefox", "profiles"],
    &["appdata", "roaming", "librewolf", "profiles"],
    &["appdata", "roaming", "waterfox", "profiles"],
];

/// The file that holds the key a Chromium browser's stores are encrypted with
/// (unverified).
const KEY_FILE: &str = "local state";

/// Every name these tables use, for expanding an 8.3 alias against.
pub fn names() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = CHROMIUM.iter().chain(GECKO_PROFILES).flat_map(|r| r.iter().copied()).collect();
    v.extend(CHROMIUM_STORES);
    v.extend(FIREFOX_STORES);
    v.push(KEY_FILE);
    v.push("network");
    v.sort_unstable();
    v.dedup();
    v
}

fn within<'a>(rest: &'a [String], roots: &[&[&str]]) -> Option<(&'a [String], usize)> {
    roots.iter().find(|root| rest.len() >= root.len() && rest.iter().zip(root.iter()).all(|(a, b)| a == b)).map(|root| (&rest[root.len()..], root.len()))
}

/// Whether `rest`, a path below a profile, is a browser's store: a cookie,
/// login or web data store in any profile of a Chromium browser, its key file
/// directly in the user data folder, or a Gecko profile's login and cookie
/// files.
pub fn store(rest: &[String]) -> Option<Protected> {
    if let Some((inner, _)) = within(rest, CHROMIUM) {
        let last = inner.last()?;
        return (CHROMIUM_STORES.contains(&last.as_str()) || (inner.len() == 1 && last == KEY_FILE)).then_some(BROWSER);
    }
    if let Some((inner, _)) = within(rest, GECKO_PROFILES) {
        return matches!(inner, [_, name] if FIREFOX_STORES.contains(&name.as_str())).then_some(BROWSER);
    }
    None
}

/// Whether `rest` is a folder that holds a browser's stores: a user data
/// folder, a folder inside one, or a folder of a profiles above the stores. The
/// folders above them in the profile (`appdata`, `appdata/local`) are a
/// folder holding protected files ([`FOLDER`]), and the ones between that and
/// a browser's own are the browser's.
pub fn folder(rest: &[String]) -> Option<Protected> {
    let ancestor_of = |root: &[&str]| rest.len() <= root.len() && rest.iter().zip(root.iter()).all(|(a, b)| a == b);
    if within(rest, CHROMIUM).is_some() || within(rest, GECKO_PROFILES).is_some() {
        return Some(BROWSER);
    }
    CHROMIUM.iter().chain(GECKO_PROFILES).any(|root| ancestor_of(root)).then_some(if rest.len() >= 3 { BROWSER } else { FOLDER })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|p| (*p).to_owned()).collect()
    }

    #[test]
    fn a_chromium_profile_holds_stores_by_name_at_any_depth() {
        for stores in [&["login data"][..], &["cookies"], &["web data-journal"], &["network", "cookies"]] {
            let mut p = s(&["appdata", "local", "google", "chrome", "user data", "default"]);
            p.extend(stores.iter().map(|x| (*x).to_owned()));
            assert_eq!(store(&p), Some(BROWSER), "{p:?}");
        }
        assert_eq!(store(&s(&["appdata", "local", "google", "chrome", "user data", "local state"])), Some(BROWSER));
        for not in [
            s(&["appdata", "local", "google", "chrome", "user data", "default", "history"]),
            s(&["appdata", "local", "google", "chrome", "user data", "default", "local state"]),
            s(&["appdata", "local", "google", "chrome", "login data"]),
            s(&["appdata", "local", "google", "login data"]),
        ] {
            assert_eq!(store(&not), None, "{not:?}");
        }
    }

    #[test]
    fn a_gecko_profile_holds_its_logins_and_cookies() {
        let p = |name: &str| s(&["appdata", "roaming", "mozilla", "firefox", "profiles", "abcd.default", name]);
        for name in ["logins.json", "key4.db", "cookies.sqlite"] {
            assert_eq!(store(&p(name)), Some(BROWSER), "{name}");
        }
        assert_eq!(store(&p("places.sqlite")), None);
    }

    #[test]
    fn the_folders_on_the_way_are_the_browsers_or_hold_protected_files() {
        assert_eq!(folder(&s(&["appdata"])), Some(FOLDER));
        assert_eq!(folder(&s(&["appdata", "local"])), Some(FOLDER));
        assert_eq!(folder(&s(&["appdata", "local", "google"])), Some(BROWSER));
        assert_eq!(folder(&s(&["appdata", "local", "google", "chrome", "user data", "default"])), Some(BROWSER));
        assert_eq!(folder(&s(&["appdata", "local", "other"])), None);
        assert_eq!(folder(&s(&["documents"])), None);
    }
}
