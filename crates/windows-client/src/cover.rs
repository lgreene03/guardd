//! Whether an act was at a place the access list of a session Guard started
//! names, by the policy's own path and registry models.
//!
//! The answer is yes only where it is shown. A name that cannot be read, a key
//! that could be more than one, or more names than are read, is not shown to be
//! covered: a refusal is made only for what is, and the rest is told.

use policy::win::path::{self, Facts, Parsed, Root};
use policy::win::registry;

use crate::text;

/// The most names of one file looked at, the first ones.
pub const MAX_NAMES: usize = 8;

/// Whether any of `names` lies at or below any of the `covered` places.
pub fn files(facts: &Facts, covered: &[String], names: &[String]) -> bool {
    let places: Vec<(Root, Vec<String>)> = covered
        .iter()
        .filter_map(|c| match path::parse_with(text::cut(c), facts) {
            Parsed::Located(l) if !l.oversize => Some((l.root.clone(), l.parts.iter().map(|p| p.name.clone()).collect())),
            _ => None,
        })
        .collect();
    if places.is_empty() {
        return false;
    }
    names.iter().take(MAX_NAMES).any(|n| match path::parse_with(text::cut(n), facts) {
        Parsed::Located(l) if !l.oversize => l.each().any(|each| {
            each.readings(&[]).any(|r| places.iter().any(|(root, parts)| r.root.could_be(root) && r.parts.len() >= parts.len() && r.parts.iter().zip(parts).all(|(a, b)| a == b)))
        }),
        _ => false,
    })
}

/// Whether the key lies at or below any of the `covered` keys.
pub fn keys(sid: Option<&str>, covered: &[String], key: &str, link: bool) -> bool {
    let cut = text::cut(key);
    let k = registry::parse(cut, sid, link || text::too_long(cut));
    if k.ambiguous {
        return false;
    }
    covered.iter().any(|c| {
        let ck = registry::parse(text::cut(c), sid, false);
        !ck.ambiguous && ck.readings.iter().any(|cr| k.readings.iter().any(|er| er.hive.could_be(&cr.hive) && er.parts.starts_with(&cr.parts)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    /// A place is covered at the folder named and below it, in any spelling the
    /// path model reads as the same, and not beside it.
    #[test]
    fn a_file_is_covered_at_a_covered_folder_and_below_it() {
        let f = Facts::default();
        let covered = list(&[r"C:\Users\dev\.aws", r"C:\Users\dev\.ssh\id_ed25519"]);
        for name in [r"C:\Users\dev\.aws", r"C:\Users\dev\.aws\credentials", r"c:/users/DEV/.AWS/config", r"\\?\C:\Users\dev\.aws\x", r"C:\Users\dev\.ssh\id_ed25519", r"C:\Users\dev\.aws\credentials:stream"] {
            assert!(files(&f, &covered, &list(&[name])), "{name}");
        }
        for name in [r"C:\Users\dev\.awsx\credentials", r"C:\Users\dev\.ssh\id_ed25519.pub", r"C:\Users\dev", r"D:\Users\dev\.aws\credentials", r"C:\Users\other\.aws\x", "", "relative\\.aws"] {
            assert!(!files(&f, &covered, &list(&[name])), "{name}");
        }
        assert!(files(&f, &covered, &list(&[r"C:\x", r"C:\Users\dev\.aws\y"])), "any of the names");
        assert!(!files(&f, &[], &list(&[r"C:\Users\dev\.aws\y"])), "nothing is covered by an empty list");
    }

    /// What cannot be read is not shown to be covered: a name too long, the
    /// names past the first few, a covered place too long to be one.
    #[test]
    fn what_cannot_be_read_is_not_shown_to_be_covered() {
        let f = Facts::default();
        let covered = list(&[r"C:\Users\dev\.aws"]);
        let long = format!(r"C:\Users\dev\.aws\{}", "a".repeat(1 << 20));
        assert!(!files(&f, &covered, &[long]));
        let mut many: Vec<String> = (0..MAX_NAMES).map(|n| format!(r"C:\x\{n}")).collect();
        many.push(r"C:\Users\dev\.aws\y".to_owned());
        assert!(!files(&f, &covered, &many));
        let huge = format!(r"C:\{}", "a".repeat(1 << 20));
        assert!(!files(&f, &[huge], &list(&[r"C:\Users\dev\.aws\y"])));
    }

    /// A key is covered at the key named and below it, in any hive spelling of it.
    #[test]
    fn a_key_is_covered_at_a_covered_key_and_below_it() {
        let covered = list(&[r"HKLM\SOFTWARE\Vendor\Secrets"]);
        for key in [r"HKLM\SOFTWARE\Vendor\Secrets", r"HKLM\software\vendor\secrets\a\b", r"\REGISTRY\MACHINE\SOFTWARE\Vendor\Secrets\k", r"HKEY_LOCAL_MACHINE\SOFTWARE\Vendor\Secrets"] {
            assert!(keys(None, &covered, key, false), "{key}");
        }
        for key in [r"HKLM\SOFTWARE\Vendor", r"HKLM\SOFTWARE\Vendor\SecretsX", r"HKCU\SOFTWARE\Vendor\Secrets", ""] {
            assert!(!keys(None, &covered, key, false), "{key}");
        }
        assert!(!keys(None, &covered, r"HKLM\SOFTWARE\Vendor\Secrets\k", true), "a link could lead anywhere");
        assert!(!keys(None, &covered, "HKLM\\SOFTWARE\\Vendor\\Secrets\0\\k", false), "a NUL makes it more than one");
        assert!(keys(Some("S-1-5-21-1"), &list(&[r"HKCU\Software\Vendor"]), r"\REGISTRY\USER\S-1-5-21-1\Software\Vendor\k", false));
        assert!(keys(Some("S-1-5-21-1"), &list(&[r"HKCU\Software\Vendor"]), r"HKCU\Software\Vendor\k", false));
        assert!(!keys(None, &covered, &format!(r"HKLM\SOFTWARE\Vendor\Secrets\{}", "k".repeat(1 << 20)), false), "too long to read");
    }
}
