//! A rule's number is defined by one constant of this crate, read from its own
//! source: no two rules share a number, and the numbers kept for others are not
//! taken.

use std::collections::BTreeMap;
use std::path::Path;

/// Each `pub const NAME: &str = "R-NNN"` in the crate's non-test code that names
/// a rule, by number: the files and constants that define it.
fn definitions() -> BTreeMap<String, Vec<String>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in std::fs::read_dir(&dir).expect("the policy sources") {
        let path = entry.expect("an entry").path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("a source");
        let code = text.split("#[cfg(test)]").next().unwrap_or_default();
        for line in code.lines() {
            let Some(rest) = line.trim_start().strip_prefix("pub const ") else { continue };
            let Some((name, value)) = rest.split_once(": &str = \"R-") else { continue };
            if !name.contains("RULE") {
                continue;
            }
            let digits: String = value.chars().take_while(char::is_ascii_digit).collect();
            if digits.len() == 3 && value[3..].starts_with('"') {
                found.entry(format!("R-{digits}")).or_default().push(format!("{}::{name}", path.file_stem().map_or_else(String::new, |s| s.to_string_lossy().into_owned())));
            }
        }
    }
    found
}

/// Two rules never share a number: the kernel half of R-044 is the same rule as
/// its opens, so it is named from `traces::RULE` and defines none of its own.
#[test]
fn no_two_rules_are_defined_with_one_number() {
    let found = definitions();
    assert!(found.len() >= 30, "{} rules read: {found:?}", found.len());
    for (id, owners) in &found {
        assert_eq!(owners.len(), 1, "{id} is defined by more than one constant: {owners:?}");
    }
    for id in ["R-044", "R-045", "R-046", "R-100", "R-101", "R-102", "R-103"] {
        assert!(found.contains_key(id), "{id} is defined by no constant");
    }
}

/// The numbers kept, R-047 to R-049 unused and R-050 to R-099 for
/// Windows, are taken by no rule here but a Windows one, and nothing is
/// numbered above R-103 in the hundreds.
#[test]
fn the_numbers_kept_back_are_not_taken() {
    for id in definitions().keys() {
        let n: u32 = id[2..].parse().expect("a number");
        assert!(!(47..=49).contains(&n), "{id} is in the numbers kept");
        assert!(n <= 46 || (50..=99).contains(&n) || (100..=103).contains(&n), "{id} is outside the numbers in use: {n}");
    }
}
