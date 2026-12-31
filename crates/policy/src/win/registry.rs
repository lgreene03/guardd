//! A registry key as the place it names.
//!
//! Sources, from Microsoft Learn: "Registry Hives"
//! (`windows/win32/sysinfo/registry-hives`), "Registry Keys Affected by WOW64"
//! (`windows/win32/winprog64/shared-registry-keys`, for `HKEY_CURRENT_USER` as a
//! link to `HKEY_USERS\[SID]`, `HKEY_CLASSES_ROOT` as a merge of two keys, the
//! `Wow6432Node` key and the `_Classes` link) and "Registry element size
//! limits" (`windows/win32/sysinfo/registry-element-size-limits`, for a key
//! name having no backslash). `\REGISTRY\MACHINE` as the native name of
//! `HKEY_LOCAL_MACHINE` is from an example in the Windows endpoint security
//! platform's documentation as a search summary gave it. Unverified:
//! `\REGISTRY\USER\SID`, `HKLM:` and `Registry::` paths (and a provider
//! qualified one, `Microsoft.PowerShell.Core\Registry::`, and `reg.exe`'s
//! `\\host\HKLM\...`), `HKEY_CURRENT_CONFIG`'s
//! place, `HKEY_CURRENT_USER_LOCAL_SETTINGS` as a name a command takes and as
//! `Software\Classes\Local Settings`, `ControlSet001` as the same key as
//! `CurrentControlSet`, a NUL ending a name for the Win32 layer but not the
//! native one, an empty component, a slash as the separator in a PowerShell
//! path, white space or backslashes before the hive, and a string over
//! [`MAX_INPUT`]. Each is read every way it could be, and none narrows a key.
//!
//! A PowerShell drive other than `HKLM:` and `HKCU:` (one made with
//! `New-PSDrive`) is no key this model can read: a sensor gives native names, and a
//! command line that names such a drive is for the command-line judge to say
//! it cannot read.
//!
//! Every spelling of a key reduces to the keys it could be: the hive it lies
//! in, and its components in lower case below it. A spelling that could be more
//! than one key, because of a NUL in it, an empty component or a symbolic link,
//! is [`Keys::ambiguous`], and is judged as every key it could be.

use super::names;

/// The hive a key is in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hive {
    /// `HKEY_LOCAL_MACHINE`.
    Machine,
    /// One account's: `HKEY_USERS\SID`, by its folded SID.
    User(String),
    /// An account's that the name does not say: `HKEY_CURRENT_USER` of an
    /// account not known.
    AnyUser,
}

impl Hive {
    /// Whether a key in this hive could be one in `other`.
    pub fn could_be(&self, other: &Hive) -> bool {
        self == other || matches!((self, other), (Hive::AnyUser, Hive::User(_)) | (Hive::User(_), Hive::AnyUser))
    }
}

/// A key, by its hive and its components below it, in lower case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    pub hive: Hive,
    pub parts: Vec<String>,
}

impl Key {
    /// The components below `prefix`, if the key lies there.
    pub fn below(&self, prefix: &[&str]) -> Option<&[String]> {
        let n = prefix.len();
        (self.parts.len() >= n && self.parts.iter().zip(prefix).all(|(a, b)| a.as_str() == *b)).then(|| &self.parts[n..])
    }

    /// Whether this key could be `other`: the hive could be, and the same
    /// components.
    pub fn could_be(&self, other: &Key) -> bool {
        self.hive.could_be(&other.hive) && self.parts == other.parts
    }

    /// The key written out once, in a form that is read as the same key.
    pub fn render(&self) -> String {
        let hive = match &self.hive {
            Hive::Machine => "hklm".to_owned(),
            Hive::User(sid) => format!("hku\\{sid}"),
            Hive::AnyUser => "hkcu".to_owned(),
        };
        std::iter::once(hive).chain(self.parts.iter().cloned()).collect::<Vec<_>>().join("\\")
    }
}

/// What a spelling names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keys {
    /// Every key it could be, the first as spelt; none where it names no key.
    pub readings: Vec<Key>,
    /// It could be more than one place whatever the hive and the redirections:
    /// an embedded NUL, an empty component or a link.
    pub ambiguous: bool,
}

impl Keys {
    /// Whether any reading is `key`, or could be.
    pub fn is(&self, key: &Key) -> bool {
        self.readings.iter().any(|r| r.could_be(key))
    }
}

/// How many readings of one spelling are made at most. A spelling has at most
/// 24 (six ways to take its start, a merged hive's two, and a name's two
/// aliases); one with a NUL in it, which is read cut and whole, can have 48, and
/// is ambiguous whichever are kept.
pub const MAX_READINGS: usize = 32;

/// The longest string read as a key, in bytes: a key name is at most 255
/// characters and a tree at most 512 levels deep ("Registry element size
/// limits"), and a character takes at most three bytes of UTF-8. A longer one
/// names no key, and is read as none and as ambiguous, which a session's
/// writes are refused for.
pub const MAX_INPUT: usize = 3 * 512 * 256 + 64;

/// How many levels deep a key is at most ("Registry element size limits").
const MAX_LEVELS: usize = 512;

#[derive(Clone, Copy)]
enum Which {
    Machine,
    CurrentUser,
    Users,
    Classes,
    Config,
    /// `HKEY_CURRENT_USER_LOCAL_SETTINGS`: the account's `Software\Classes\Local Settings`.
    Local,
}

/// The predefined key a name starts with, and the rest: by its long or short
/// name, with a colon after it as PowerShell writes it, or by its native name.
fn which(text: &str) -> Option<(Which, &str)> {
    // `reg.exe`'s remote form, `\\host\HKLM\...`: the key is read as this machine's whoever the host is,
    // which only ever reads more keys.
    let text = match text.strip_prefix(r"\\").and_then(|r| r.split_once('\\')) {
        Some((host, below)) if !host.is_empty() => below,
        _ => text,
    };
    // PowerShell's provider-qualified form, `Microsoft.PowerShell.Core\Registry::HKEY_...`.
    let qualified = "microsoft.powershell.core\\";
    let text = match text.get(..qualified.len()) {
        Some(p) if p.eq_ignore_ascii_case(qualified) => &text[qualified.len()..],
        _ => text,
    };
    let text = match text.get(..10) {
        Some(p) if p.eq_ignore_ascii_case("registry::") => &text[10..],
        _ => text,
    };
    if let Some(native) = text.strip_prefix('\\') {
        let (a, after) = native.split_once('\\').unwrap_or((native, ""));
        let (b, rest) = after.split_once('\\').unwrap_or((after, ""));
        if !a.eq_ignore_ascii_case("registry") {
            return None;
        }
        return match names::fold(b).as_str() {
            "machine" => Some((Which::Machine, rest)),
            "user" => Some((Which::Users, rest)),
            _ => None,
        };
    }
    let end = text.find(['\\', ':']).unwrap_or(text.len());
    // The longest name is under 20 characters, and a character folds to at most 3 bytes of one.
    if end > 64 {
        return None;
    }
    let rest = text[end..].strip_prefix(':').unwrap_or(&text[end..]);
    let kind = match names::fold(&text[..end]).as_str() {
        "hkey_local_machine" | "hklm" => Which::Machine,
        "hkey_current_user" | "hkcu" => Which::CurrentUser,
        "hkey_users" | "hku" => Which::Users,
        "hkey_classes_root" | "hkcr" => Which::Classes,
        "hkey_current_config" | "hkcc" => Which::Config,
        "hkey_current_user_local_settings" => Which::Local,
        _ => return None,
    };
    Some((kind, rest))
}

fn strings(of: &[&str]) -> Vec<String> {
    of.iter().map(|s| (*s).to_owned()).collect()
}

/// The keys one string names.
fn read_one(text: &str, current: Option<&str>, out: &mut Vec<Key>, ambiguous: &mut bool) {
    let Some((kind, rest)) = which(text) else { return };
    let mut parts: Vec<String> = Vec::new();
    let pieces: Vec<&str> = rest.split('\\').collect();
    // A tree is at most 512 levels deep (and the empty names a spelling may add are few): a key with more
    // names no key, and is ambiguous.
    if pieces.len() > MAX_LEVELS + 2 {
        *ambiguous = true;
        return;
    }
    for (i, raw) in pieces.iter().enumerate() {
        if raw.is_empty() {
            // A leading backslash, as the hive's name is followed by, is none; a second
            // and a trailing one name a key with no name.
            *ambiguous |= i > 0 && !(i == 1 && pieces[0].is_empty() && pieces.len() == 2);
            continue;
        }
        parts.push(names::fold(raw));
    }
    let me = current.map_or(Hive::AnyUser, |sid| Hive::User(names::fold(sid)));
    let mut starts: Vec<(Hive, Vec<String>)> = Vec::new();
    match kind {
        Which::Machine => starts.push((Hive::Machine, parts)),
        Which::CurrentUser => starts.push((me, parts)),
        Which::Users => {
            // `HKEY_USERS\SID`, `HKEY_USERS\SID_Classes`, `HKEY_USERS\.DEFAULT`.
            let Some((first, below)) = parts.split_first() else { return };
            let own = |sid: &str| (sid.starts_with("s-") || sid == ".default") && !sid.ends_with("_classes");
            let (sid, classes) = match first.strip_suffix("_classes") {
                Some(sid) if own(sid) => (sid.to_owned(), true),
                _ => (first.clone(), false),
            };
            let mut at = if classes { strings(&["software", "classes"]) } else { Vec::new() };
            at.extend(below.iter().cloned());
            starts.push((Hive::User(sid), at));
        }
        Which::Classes => {
            // A merge of the machine's classes and the account's.
            for hive in [Hive::Machine, me] {
                let mut at = strings(&["software", "classes"]);
                at.extend(parts.iter().cloned());
                starts.push((hive, at));
            }
        }
        Which::Config => {
            let mut at = strings(&["system", "currentcontrolset", "hardware profiles", "current"]);
            at.extend(parts);
            starts.push((Hive::Machine, at));
        }
        Which::Local => {
            let mut at = strings(&["software", "classes", "local settings"]);
            at.extend(parts);
            starts.push((me, at));
        }
    }
    for (hive, at) in starts {
        for variant in alternatives(&hive, at) {
            if out.iter().any(|k| k.hive == hive && k.parts == variant) {
                continue;
            }
            if out.len() < MAX_READINGS {
                out.push(Key { hive: hive.clone(), parts: variant });
            }
        }
    }
}

/// A key and the others it is by the registry's own aliases: with the
/// `Wow6432Node` of the 32-bit view taken out, and a numbered control set read
/// as the current one.
fn alternatives(hive: &Hive, parts: Vec<String>) -> Vec<Vec<String>> {
    let mut all = vec![parts.clone()];
    let add = |v: Vec<String>, all: &mut Vec<Vec<String>>| {
        if !all.contains(&v) {
            all.push(v);
        }
    };
    if parts.first().is_some_and(|p| p == "software") {
        // `SOFTWARE\Wow6432Node\X` is `SOFTWARE\X`, and `SOFTWARE\Wow6432Node\Classes\X`, which is
        // linked to `SOFTWARE\Classes\Wow6432Node\X`, is `SOFTWARE\Classes\X`.
        for i in [1, 2] {
            if parts.get(i).is_some_and(|p| p == "wow6432node") && (i == 1 || parts[1] == "classes") {
                let mut v = parts.clone();
                v.remove(i);
                add(v, &mut all);
            }
        }
    }
    let numbered = |p: &String| p.strip_prefix("controlset").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    if matches!(hive, Hive::Machine) && parts.first().is_some_and(|p| p == "system") && parts.get(1).is_some_and(|p| p == "currentcontrolset" || numbered(p)) {
        for base in all.clone() {
            let mut v = base;
            v[1] = "currentcontrolset".to_owned();
            add(v, &mut all);
        }
    }
    all
}

/// The ways one string may be read before it is cut into components: as written; with the white space off its
/// start; with the backslashes off its start too (a `\\\HKLM` with an empty host, which `reg.exe` and PowerShell
/// may or may not take as `HKLM`); and each of those with a slash taken as the separator it is in PowerShell's
/// provider paths (`HKCU:/Software/...`), where it is also a character a key name may hold, so both are read.
fn spellings(text: &str) -> Vec<String> {
    let mut all: Vec<String> = Vec::new();
    let trimmed = text.trim_start();
    let bare = trimmed.trim_start_matches('\\');
    for base in [text, trimmed, bare] {
        for with_slashes in [false, true] {
            if with_slashes && !base.contains('/') {
                continue;
            }
            let v = if with_slashes { base.replace('/', "\\") } else { base.to_owned() };
            if !all.contains(&v) {
                all.push(v);
            }
        }
    }
    all
}

/// The keys `input` names. `current` is the security identifier of the account
/// whose `HKEY_CURRENT_USER` it is, if known; `link` says the sensor found the
/// key or one above it to be a symbolic link, whose target a name does not say.
/// Pure and linear in the string, and a string longer than [`MAX_INPUT`] is not read.
pub fn parse(input: &str, current: Option<&str>, link: bool) -> Keys {
    let mut readings = Vec::new();
    let mut ambiguous = link;
    if input.len() > MAX_INPUT {
        return Keys { readings, ambiguous: true };
    }
    // A NUL ends a name for the Win32 layer, and is a character in one for the
    // native layer: the key is both.
    if let Some((cut, _)) = input.split_once('\0') {
        ambiguous = true;
        for text in spellings(cut) {
            read_one(&text, current, &mut readings, &mut ambiguous);
        }
    }
    for text in spellings(input) {
        read_one(&text, current, &mut readings, &mut ambiguous);
    }
    Keys { readings, ambiguous }
}
