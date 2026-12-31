//! The rule numbers Windows decisions cite.
//!
//! A rule macOS and Linux have keeps its number, named here from the module
//! that defines it, so that one rule is one string on every platform. A rule
//! only Windows has takes a number from R-050 up.

pub use crate::canary::RULE as DECOY;
pub use crate::footholds::SIGN_IN_RULE as SIGN_IN;
pub use crate::outside::{LAUNCHD_RULE as JOBS, OTHER_APP_RULE as ASKING_ANOTHER_APPLICATION};
pub use crate::persist::RULE as PLANTING;
pub use crate::privilege::RULE as ADMINISTRATOR;
pub use crate::reads::RULE as SCRIPT_READS;
pub use crate::tamper::RULE as GUARD_ITSELF;

/// The system's own store of credentials: Credential Manager's vault, the
/// registry's `SAM` and `SECURITY` hives (R-020).
pub const CREDENTIAL_STORE: &str = crate::KEYCHAIN_DB.rule;

/// A change to a setting that holds the system's own protections in place:
/// the firewall, the audit policy, an antivirus's exclusions. Its number is
/// the one decided for system settings on the other platforms, provisional
/// until that work lands.
pub const SYSTEM_SETTINGS: &str = "R-037";

/// Another process's memory or control, taken from a session. The number the
/// other platforms' work has decided for it, provisional until it lands.
pub const OTHER_PROCESS: &str = "R-033";

/// A session running code through a system tool built for something else:
/// a program Microsoft signs that loads, fetches or runs what it is given.
pub const PROXY_EXECUTION: &str = "R-050";

/// The rules only Windows has.
pub const WINDOWS_ONLY: [&str; 1] = [PROXY_EXECUTION];

/// The lowest number a rule only Windows has may take.
pub const FIRST_WINDOWS_ONLY: u32 = 50;

#[cfg(test)]
mod tests {
    use super::*;

    fn number(rule: &str) -> u32 {
        rule.strip_prefix("R-").and_then(|n| n.parse().ok()).unwrap_or_else(|| panic!("{rule} is not R- and a number"))
    }

    #[test]
    fn every_rule_is_named_as_the_others_are() {
        for rule in [DECOY, SIGN_IN, JOBS, ASKING_ANOTHER_APPLICATION, PLANTING, ADMINISTRATOR, SCRIPT_READS, GUARD_ITSELF, CREDENTIAL_STORE, SYSTEM_SETTINGS, PROXY_EXECUTION] {
            assert_eq!(rule.len(), 5, "{rule}");
            assert!(number(rule) > 0, "{rule}");
        }
    }

    /// The rules macOS and Linux have keep the numbers their own tables
    /// give them.
    #[test]
    fn a_rule_the_other_platforms_have_keeps_its_number() {
        assert_eq!(
            [PLANTING, JOBS, ASKING_ANOTHER_APPLICATION, ADMINISTRATOR, SIGN_IN, SCRIPT_READS, GUARD_ITSELF, DECOY, CREDENTIAL_STORE],
            ["R-013", "R-017", "R-018", "R-027", "R-028", "R-022", "R-008", "R-030", "R-020"]
        );
    }

    /// A rule only Windows has takes a number from R-050 up, clear of every
    /// number the other platforms' work has taken or reserved.
    #[test]
    fn a_rule_only_windows_has_is_numbered_from_050() {
        assert!(!WINDOWS_ONLY.is_empty());
        for rule in WINDOWS_ONLY {
            assert!(number(rule) >= FIRST_WINDOWS_ONLY, "{rule}");
        }
        let mut sorted = WINDOWS_ONLY.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), WINDOWS_ONLY.len(), "one number each");
    }
}
