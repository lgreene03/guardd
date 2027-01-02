//! Rule R-047: code from outside may not ask the Linux kernel for a module.
//! A kernel holds most of its features in modules and loads one when a program
//! first asks for the feature, whoever the program runs as, so a session can
//! reach kernel code the machine does not use. A session held by a profile
//! that judges it (`model::Profile::module_loads_judged`), a remote login's, a
//! listener's or content handler's child's or a package script's, is told or
//! refused by the setting. An agent's, a CI step's, and a process outside
//! every session are never judged.

use crate::{Credential, Protected, Tier};

pub const RULE: &str = "R-047";

/// What a block of the rule names. The credential's name is a label only: no
/// file is kept.
pub const MODULE: Protected = Protected { rule: RULE, what: "a kernel module", credential: Credential::Files, tier: Tier::Zero };

/// Why it is judged, in words a line ends with.
pub const REASON: &str = "code from outside may not have the kernel load a module, which adds kernel code the machine was not using";

/// What a refusal says, after what was done.
pub const REFUSED: &str = "the program may find the feature missing, with no word of Guard; if it was meant, use that feature once yourself outside the session";

/// What a notice says, after what was done.
pub const TOLD: &str = "Guard lets it through; if you did not expect it, look at what that session runs";

/// What a line says is left: the limits as plain facts.
pub const LIMITS: &str = "a module already loaded, or built into the kernel, is not covered, nor is one that something outside the session asks for, nor one the kernel asks for in a thread of its own, as its crypto layer does, so a module may load although Guard refused a request";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_words_carry_no_dash_and_are_plain() {
        for text in [REASON, REFUSED, TOLD, LIMITS, MODULE.what] {
            assert!(text.is_ascii(), "{text}");
        }
        assert_eq!(MODULE.rule, RULE);
    }

    /// What Guard says is of the request: the kernel's crypto layer asks for
    /// some modules from a thread in no session, so one may load all the same.
    #[test]
    fn a_refusal_is_never_called_a_module_not_loaded() {
        assert!(LIMITS.contains("a thread of its own") && LIMITS.contains("so a module may load although Guard refused a request"));
        assert!(!REFUSED.contains("not loaded") && !REFUSED.contains("load the module"));
    }
}
