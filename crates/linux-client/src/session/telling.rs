//! Telling in the step's own log: each refusal guardd-linux recorded for
//! the session, as a workflow command line.
//!
//! A workflow command is one line on standard output, `::NAME
//! PROPERTIES::MESSAGE`; `error` and `warning` print the message and make an
//! annotation, which may carry a title. The
//! escaping is the one GitHub's own toolkit applies (`@actions/core`,
//! `command.ts`), as the action's `lib/commands.js` applies it: in a
//! message `%`, a carriage return and a line feed become `%25`, `%0D` and
//! `%0A`; in a property `:` and `,` also become `%3A` and `%2C`. The
//! pages opened for this do not state these rules, so they are unverified
//! until a run on GitHub shows them.
//!
//! A value from guardd-linux's record, a program or a path, is made visible
//! first: a backslash is doubled; every character that is not printable
//! ASCII, a space, or a letter or digit is written as `\u{HEX}`, and a byte
//! that is not UTF-8 as `\x{HEX}`. That covers every control, format and
//! separator character, whatever Unicode version the reader knows, so no
//! value can end a line, start a command of its own or reorder the text
//! around it. It is stricter than the action's `visible`, which escapes
//! those categories alone.
//!
//! These lines are a convenience, not the record: a session shares the
//! step's output, so it may print
//! workflow commands too, Guard's look-alikes or a `stop-commands` that
//! turns these lines to text. The record is guardd-linux's own.

use std::fmt::Write;

/// What a record names a program by where none could be read, as
/// `guardd-linux` names a path it could not read.
pub const UNKNOWN: &str = "(unknown)";

/// A value made visible: see the module's doc.
pub fn visible(value: &[u8]) -> String {
    let mut out = String::new();
    for chunk in value.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c == '\\' {
                out.push_str("\\\\");
            } else if c == ' ' || c.is_ascii_graphic() || (!c.is_ascii() && c.is_alphanumeric()) {
                out.push(c);
            } else {
                let _ = write!(out, "\\u{{{:X}}}", u32::from(c));
            }
        }
        for b in chunk.invalid() {
            let _ = write!(out, "\\x{{{b:X}}}");
        }
    }
    out
}

/// A refused program as a line names it: made visible, or [`UNKNOWN`] where
/// the record holds none, as one whose program could not be read may, so
/// that no line says a program was refused and names none.
pub fn program(value: &[u8]) -> String {
    if value.is_empty() { UNKNOWN.to_owned() } else { visible(value) }
}

/// A message's escaping.
pub fn escape_data(value: &str) -> String {
    value.replace('%', "%25").replace('\r', "%0D").replace('\n', "%0A")
}

/// A property's escaping.
pub fn escape_property(value: &str) -> String {
    escape_data(value).replace(':', "%3A").replace(',', "%2C")
}

/// One workflow command line with a title. The name is Guard's own.
pub fn command(name: &str, title: &str, message: &str) -> String {
    debug_assert!(matches!(name, "error" | "warning"));
    format!("::{name} title={}::{}", escape_property(title), escape_data(message))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every control, format and separator character is made visible, and a
    /// backslash doubled, so no value can end a line, start a command of its
    /// own or reorder the text around it; bytes that are not UTF-8 are shown
    /// as bytes.
    #[test]
    fn a_value_is_made_visible_whatever_it_holds() {
        assert_eq!(visible(b"/home/runner/work/_temp/a b.sh"), "/home/runner/work/_temp/a b.sh");
        assert_eq!(visible("/w/caf\u{e9}/\u{65e5}".as_bytes()), "/w/caf\u{e9}/\u{65e5}", "letters stay");
        assert_eq!(visible(b"a\nb\rc\0d\x1be"), "a\\u{A}b\\u{D}c\\u{0}d\\u{1B}e");
        assert_eq!(visible("x\u{202e}y\u{2028}z\u{2029}w\u{200b}v\u{a0}u".as_bytes()), "x\\u{202E}y\\u{2028}z\\u{2029}w\\u{200B}v\\u{A0}u");
        assert_eq!(visible(b"back\\slash"), "back\\\\slash");
        assert_eq!(visible(b"/a\xff\xfeb"), "/a\\x{FF}\\x{FE}b");
    }

    /// GitHub's toolkit's escaping: in a message `%`, CR and LF; in a
    /// property also `:` and `,`.
    #[test]
    fn data_and_properties_are_escaped_as_the_toolkit_escapes_them() {
        assert_eq!(escape_data("50% a\r\nb"), "50%25 a%0D%0Ab");
        assert_eq!(escape_property("a:b,c%\n"), "a%3Ab%2Cc%25%0A");
    }

    /// One line a refusal, never more, whatever the path holds, and a
    /// forged command in a path stays text after the command's own `::`.
    #[test]
    fn a_refusal_is_one_command_line() {
        let line = command("error", "Guard refused this step under R-026", "Guard refused /usr/bin/cat under R-026: /w/x\n::error::forged");
        assert_eq!(line, "::error title=Guard refused this step under R-026::Guard refused /usr/bin/cat under R-026: /w/x%0A::error::forged");
        assert!(!line.contains('\n'));
    }
}
