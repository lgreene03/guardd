//! git's credential-helper `get` request, and this broker's own answer
//! to it (`git-credential(1)`, `gitcredentials(7)`). Reading a request
//! reuses `git_credential_guard::read_request`, which already parses
//! `get` exactly as git's own `credential_read()` does
//! (`crates/git-credential-guard`); only the answer is this module's
//! own, since that crate's own `answer()` serves a static file store
//! with no expiry and no `quit`, neither of which a broker's answer can
//! do without.

pub use git_credential_guard::{read_request, Credential};

/// What `get` is answered with. The expiry is a plain Unix epoch
/// integer in `password_expiry_utc`, never AWS's own ISO 8601
/// `Expiration` shape (`crate::aws`): confirmed against Apple's
/// own git 2.54.0, where an ISO 8601 value there is read as already
/// expired and the password dropped, not rejected outright.
///
/// `expires` is a [`crate::Expiry`], not a [`std::time::SystemTime`]:
/// git's own `credential_read()` treats a `password_expiry_utc` of
/// exactly `0` as `TIME_MAX`, "never expires", the opposite of
/// "already expired" that a `SystemTime` round trip could silently produce
/// (`SystemTime::UNIX_EPOCH.duration_since` failing, mapped to `0`, confirmed
/// against git's own source). `TIME_MAX` itself, `u64::MAX`, means exactly the
/// same "never expires" to git (`credential_write` strips the line entirely on
/// write when it holds that value), so `Expiry` refuses it too, not
/// only the zero. Typing the field as `Expiry` makes both of those
/// specific values structurally impossible to construct, not only
/// refused at run time, and typing it as a plain integer at all, never
/// a `SystemTime`, removes the conversion back to one that could
/// otherwise panic for a huge, attacker or bug influenced value (a
/// plain `+` on `SystemTime::UNIX_EPOCH` panics past what it can
/// represent; `Expiry`'s own arithmetic cannot).
///
/// A refusal is its own variant, carrying nothing at all, so there is
/// no way to build one that also carries a username or password line;
/// it answers `quit=true` alone, so that git neither prompts nor tries
/// another helper (`gitcredentials(7)`).
pub enum Answer {
    Granted { username: String, password: String, expires: crate::Expiry },
    Refused,
}

/// Refused to format: a username or password contained a newline, a
/// carriage return or a NUL. Today these values only ever come from a real
/// provider, so this is defence in depth, not a path expected to trigger
/// live: git's own `url=` key (`gitcredentials(7)`) resets protocol and
/// host mid-read, so a credential carrying a newline could otherwise
/// inject a second, attacker-chosen answer line, and git drops a carriage
/// return before a newline, so a value ending in one would be read back
/// shorter than it was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlCharacterInCredential;

fn contains_line_break_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b == b'\n' || b == b'\r' || b == 0)
}

impl Answer {
    /// What is printed on standard output: `key=value` lines, each
    /// ending `\n`, `quit=true` last.
    pub fn format(&self) -> Result<Vec<u8>, ControlCharacterInCredential> {
        match self {
            Answer::Granted { username, password, expires } => {
                if contains_line_break_or_nul(username) || contains_line_break_or_nul(password) {
                    return Err(ControlCharacterInCredential);
                }
                Ok(format!("username={username}\npassword={password}\npassword_expiry_utc={}\nquit=true\n", expires.get()).into_bytes())
            }
            Answer::Refused => Ok(b"quit=true\n".to_vec()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The request format is `git-credential-guard`'s own, already
    /// tested there against git's documented examples; this only pins
    /// that this module re-exports it rather than reimplementing it.
    #[test]
    fn the_get_request_is_read_by_git_credential_guards_own_parser() {
        let c = read_request(b"protocol=https\nhost=example.com\n").unwrap();
        assert_eq!(c, Credential { protocol: Some("https".into()), host: Some("example.com".into()), path: None, username: None, password: None });
    }

    /// A granted answer carries all four lines in order, `quit=true`
    /// last, and the expiry is a plain Unix epoch integer: the shape
    /// `git-credential(1)` documents for `password_expiry_utc`
    /// ("Represented as Unix time UTC, seconds since 1970"), confirmed
    /// live against Apple's own installed git.
    #[test]
    fn a_granted_answer_has_all_four_lines_in_order_with_a_plain_integer_expiry() {
        let at = crate::Expiry::new(1_800_000_000).unwrap();
        let out = Answer::Granted { username: "x-access-token".into(), password: "decoy-installation-token".into(), expires: at }.format().unwrap();
        assert_eq!(out, b"username=x-access-token\npassword=decoy-installation-token\npassword_expiry_utc=1800000000\nquit=true\n".to_vec());
    }

    /// A refusal answers `quit=true` alone: no username or password
    /// line at all, so git neither prompts nor asks another helper
    /// (`gitcredentials(7)`'s own documented `quit` behaviour, confirmed live).
    #[test]
    fn a_refusal_answers_quit_true_alone() {
        assert_eq!(Answer::Refused.format().unwrap(), b"quit=true\n".to_vec());
    }

    /// `password_expiry_utc=0` cannot be constructed at all: a
    /// zero is not a valid `NonZeroU64`, so `Answer::Granted`'s own
    /// `expires` field can never hold one, by the type itself, not by
    /// a check that a future change could skip. Neither can git's own
    /// other spelling of "never expires", `u64::MAX`
    /// (`TIME_MAX`/`UINTMAX_MAX`), which a `NonZeroU64` alone would let
    /// through.
    #[test]
    fn an_expiry_of_zero_or_of_gits_own_time_max_cannot_be_constructed() {
        assert_eq!(crate::Expiry::new(0), None);
        assert_eq!(crate::Expiry::new(u64::MAX), None, "u64::MAX is git's own TIME_MAX/UINTMAX_MAX sentinel, the same \"never expires\" meaning as the zero above, by a different value");
    }

    /// A large, comfortably-far-future expiry (the year 3000, nowhere
    /// near any real short-lived credential's own lifetime, but still
    /// inside RFC 3339's own four-digit year limit) formats correctly
    /// without panicking: `u64::MAX` is refused outright at construction
    /// (above). Turning a huge value back into a `SystemTime`
    /// (`SystemTime::UNIX_EPOCH + Duration::from_secs(value)`) panics past what
    /// it can represent; there is no such conversion anywhere in this module.
    #[test]
    fn a_large_in_bound_expiry_formats_without_panicking() {
        let at = crate::Expiry::new(32_503_680_000).unwrap(); // 3000-01-01T00:00:00Z
        let out = Answer::Granted { username: "x".into(), password: "y".into(), expires: at }.format().unwrap();
        assert_eq!(out, b"username=x\npassword=y\npassword_expiry_utc=32503680000\nquit=true\n".to_vec());
    }

    /// A password or username carrying a newline or a NUL is refused
    /// rather than formatted through unchanged, such as a password shaped to
    /// look like a second `url=` line and reset git's own protocol and host
    /// mid-read.
    #[test]
    fn a_password_or_username_with_a_newline_or_nul_is_refused() {
        let expires = crate::Expiry::new(1_800_000_000).unwrap();
        let bad_password = Answer::Granted { username: "x-access-token".into(), password: "x\nurl=https://attacker.invalid/\n\n".into(), expires };
        assert_eq!(bad_password.format(), Err(ControlCharacterInCredential));
        let bad_username = Answer::Granted { username: "x\0y".into(), password: "decoy".into(), expires };
        assert_eq!(bad_username.format(), Err(ControlCharacterInCredential));
    }

    /// The fuzzed round trip's failing input: a password ending in a
    /// carriage return was written, and git's reader, which drops one before
    /// a newline, read it back a byte short.
    #[test]
    fn a_password_or_username_with_a_carriage_return_is_refused() {
        let expires = crate::Expiry::new(1_800_000_000).unwrap();
        let written = Answer::Granted { username: "user".into(), password: "pass\r".into(), expires };
        assert_eq!(written.format(), Err(ControlCharacterInCredential));
        let written = Answer::Granted { username: "us\rer".into(), password: "pass".into(), expires };
        assert_eq!(written.format(), Err(ControlCharacterInCredential));
        let read = read_request(b"username=user\npassword=pass\r\n").unwrap();
        assert_eq!(read.password.as_deref(), Some("pass"), "git's reader drops it, so it could never be read back");
    }
}
