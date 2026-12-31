//! The longest text the core reads, and the cut that keeps it so.

use policy::win::path::MAX_INPUT;

/// `s` cut to a few bytes past the longest name read, at a character boundary.
/// What is left is still longer than a name can be, so a decider reads it as a
/// name that is too long and judges it as the strictest there is; and no field
/// costs more to hold than that.
pub fn cut(s: &str) -> &str {
    let mut end = s.len().min(MAX_INPUT + 4);
    while !s.is_char_boundary(end) {
        end += 1;
    }
    &s[..end]
}

/// Whether `s` was longer than a name can be.
pub fn too_long(s: &str) -> bool {
    s.len() > MAX_INPUT
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A text within the limit is whole; a longer one is cut to just over it
    /// and is still too long, however its last character is cut.
    #[test]
    fn a_long_text_is_cut_and_is_still_too_long() {
        let short = "a".repeat(MAX_INPUT);
        assert_eq!(cut(&short).len(), MAX_INPUT);
        assert!(!too_long(&short));
        for filler in ["a", "\u{e9}", "\u{20ac}", "\u{1f600}"] {
            let long = filler.repeat(MAX_INPUT + 10);
            let c = cut(&long);
            assert!(c.len() > MAX_INPUT && c.len() <= MAX_INPUT + 8 && too_long(c), "{filler:?}: {}", c.len());
            assert!(long.starts_with(c));
        }
        assert_eq!(cut(""), "");
    }
}
