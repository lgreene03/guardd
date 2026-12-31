//! Pure parse and format functions for the credential broker's three
//! wire surfaces: git's own
//! credential-helper protocol, AWS's `credential_process` JSON, and
//! `guard-cred`'s own socket to `guard-broker`. Nothing here opens a
//! socket, starts a process or reads a real secret: each module is a
//! pure function from bytes in to bytes out, host-tested against the
//! providers' own documented examples, so that the actual helper binary
//! (`guard-cred`, not built here) only has to wire these functions to
//! standard input, standard output and one socket.

pub mod aws;
pub mod git;
pub mod socket;

use serde::{Deserialize, Serialize};
use std::num::NonZeroU64;

/// RFC 3339's own largest representable year, `9999-12-31T23:59:59Z`,
/// as a Unix epoch second count: the upper bound [`Expiry`] enforces,
/// the one every file and wire of Guard's keeps.
pub const MAX_EXPIRY_UNIX_SECS: u64 = model::LATEST_UNIX;

/// A Unix epoch second count, bound below by [`NonZeroU64`] (git's own
/// `0`, "never expires") and above by [`MAX_EXPIRY_UNIX_SECS`] (git's
/// own `TIME_MAX`, a.k.a. `UINTMAX_MAX`, means exactly the same "never
/// expires" by a different value: `credential_write` in git's own
/// source strips `password_expiry_utc` entirely on write when it holds
/// that value). A value past this bound is also past the point where
/// `model::rfc3339_utc_from_unix_secs` can still produce a valid RFC
/// 3339 time, since that format's own year is four digits. No real
/// short-lived credential should ever need an expiry anywhere near
/// this far out, so both ends are checked once here, at construction,
/// rather than left for each of this crate's three wire surfaces to
/// remember independently.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Expiry(NonZeroU64);

impl Expiry {
    /// `None` for `0` or anything past [`MAX_EXPIRY_UNIX_SECS`].
    pub fn new(secs: u64) -> Option<Expiry> {
        let secs = NonZeroU64::new(secs)?;
        if secs.get() > MAX_EXPIRY_UNIX_SECS {
            return None;
        }
        Some(Expiry(secs))
    }

    /// The plain Unix epoch second count, for whichever provider's own
    /// formatter needs it (`crate::git`'s plain integer, `crate::aws`'s
    /// RFC 3339 string, or this socket's own wire `u64`).
    pub fn get(self) -> u64 {
        self.0.get()
    }
}

/// Serialised exactly as the underlying [`NonZeroU64`] would be: a
/// plain JSON integer, so a value already on the wire as a bare `u64`
/// (`socket::Answer::Granted`'s own `expires_unix`) is unaffected by
/// this type wrapping it.
impl Serialize for Expiry {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

/// Deserialised from a plain JSON integer, refused at this point, not
/// only later, if it is zero or past [`MAX_EXPIRY_UNIX_SECS`]: the
/// same two "never expires" sentinels [`Expiry::new`] refuses.
impl<'de> Deserialize<'de> for Expiry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let secs = NonZeroU64::deserialize(deserializer)?;
        Expiry::new(secs.get()).ok_or_else(|| serde::de::Error::custom("expiry is past RFC 3339's own largest representable year, 9999-12-31T23:59:59Z"))
    }
}

#[cfg(test)]
mod expiry_tests {
    use super::Expiry;

    /// Neither of git's own two spellings of "never expires" (a plain
    /// `0`, and `TIME_MAX`/`UINTMAX_MAX`, `u64::MAX`) can be
    /// constructed: the first because `NonZeroU64` itself refuses a
    /// zero, the second because [`Expiry::new`]'s own upper bound does.
    #[test]
    fn neither_of_gits_own_never_expires_sentinels_can_be_constructed() {
        assert_eq!(Expiry::new(0), None);
        assert_eq!(Expiry::new(u64::MAX), None);
    }

    /// The upper bound is exact: the largest four-digit-year Unix
    /// timestamp is accepted, one second past it is refused.
    #[test]
    fn the_upper_bound_is_exactly_the_largest_four_digit_year_second() {
        assert!(Expiry::new(super::MAX_EXPIRY_UNIX_SECS).is_some());
        assert_eq!(Expiry::new(super::MAX_EXPIRY_UNIX_SECS + 1), None);
    }
}

#[cfg(test)]
mod tests {
    use super::Expiry;

    /// The one fact this crate exists to keep straight, confirmed live against
    /// Apple's own git: git's own expiry is a plain Unix epoch integer, AWS's
    /// own `Expiration` is ISO 8601, and swapping either shape into the other
    /// provider's answer is exactly the footgun this crate must never
    /// reproduce. Code that swapped the two formatters would still pass
    /// every other test in this crate, but would fail this one.
    #[test]
    fn gits_expiry_and_awss_expiry_are_never_the_same_shape() {
        let at = Expiry::new(1_800_000_000).unwrap();

        let git_line = String::from_utf8(
            super::git::Answer::Granted {
                username: "x-access-token".into(),
                password: "decoy-installation-token".into(),
                expires: at,
            }
            .format()
            .unwrap(),
        )
        .unwrap();
        let git_expiry = git_line.lines().find(|l| l.starts_with("password_expiry_utc=")).unwrap().trim_start_matches("password_expiry_utc=");
        assert!(git_expiry.bytes().all(|b| b.is_ascii_digit()), "git's own expiry must be a plain Unix epoch integer: {git_expiry}");

        let aws_json = super::aws::format_success(&super::aws::Credential {
            access_key_id: "decoy-access-key".into(),
            secret_access_key: "decoy-secret-key".into(),
            session_token: "decoy-session-token".into(),
            expiration: at,
        });
        let v: serde_json::Value = serde_json::from_str(&aws_json).unwrap();
        let aws_expiry = v["Expiration"].as_str().unwrap();
        assert!(!aws_expiry.bytes().all(|b| b.is_ascii_digit()), "AWS's own Expiration must not be a plain integer: {aws_expiry}");
        assert!(aws_expiry.contains('T') && aws_expiry.ends_with('Z'), "AWS's own Expiration must be ISO 8601: {aws_expiry}");

        // The two shapes must never be interchangeable: wrong by
        // inspection alone, not only by a provider's own parser.
        assert_ne!(git_expiry, aws_expiry);
    }
}
