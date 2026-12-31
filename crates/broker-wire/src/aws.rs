//! AWS's `credential_process` JSON [AWS CLI, "Sourcing credentials with
//! an external process"; AWS SDKs, "Process credential provider"]: `Version` the
//! integer 1, `AccessKeyId`, `SecretAccessKey`, `SessionToken`, and
//! `Expiration` as an ISO 8601 time, the opposite of git's own plain
//! Unix epoch integer (`crate::git`): confirmed against AWS's own
//! documentation, so git's own plain integer form must never be used here. A
//! refusal prints nothing at all and exits non-zero [AWS CLI]; modelled here as
//! `Err(Refusal)`, a unit type carrying no fields at all, so there is nothing
//! for a binary wrapper to print by accident where it should print nothing.

use serde::Serialize;

/// The fixed `Version` AWS's own documentation names.
pub const VERSION: u32 = 1;

/// What a profile's `credential_process` would print on success.
/// `expiration` is a plain Unix epoch second count, as `crate::git`'s
/// own `Answer::Granted::expires` is, never a [`std::time::SystemTime`]:
/// the same [`crate::Expiry`] guarantee that makes git's
/// `password_expiry_utc` unable to hold a `0`, or `TIME_MAX`
/// (`u64::MAX`), is threaded through here too, so the two providers'
/// expiry fields share one honest, panic-free, bounded representation
/// rather than each holding its own `SystemTime` round trip. The upper
/// bound matters here specifically: past it,
/// `model::rfc3339_utc_from_unix_secs` below can no longer produce a
/// valid RFC 3339 time at all (that format's own year is four digits),
/// so `Expiry` never lets a value that far out reach this field to
/// begin with.
#[derive(Clone, PartialEq, Eq)]
pub struct Credential {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    pub expiration: crate::Expiry,
}

/// A hand-rolled `Debug` so that a stray `{:?}` can never print a real
/// access key, secret key or session token, as the derived `Debug` would.
impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("access_key_id", &"[redacted]")
            .field("secret_access_key", &"[redacted]")
            .field("session_token", &"[redacted]")
            .field("expiration", &self.expiration)
            .finish()
    }
}

#[derive(Serialize)]
struct Wire {
    #[serde(rename = "Version")]
    version: u32,
    #[serde(rename = "AccessKeyId")]
    access_key_id: String,
    #[serde(rename = "SecretAccessKey")]
    secret_access_key: String,
    #[serde(rename = "SessionToken")]
    session_token: String,
    #[serde(rename = "Expiration")]
    expiration: String,
}

/// The JSON printed on success, `Expiration` as RFC 3339 (one of ISO
/// 8601's own profiles), reusing `model::rfc3339_utc_from_unix_secs`:
/// the plain-seconds sibling of `model::rfc3339_utc`, which the rest of
/// this project already writes its own record timestamps with, chosen
/// here instead since it never turns `expiration` into a
/// [`std::time::SystemTime`] first, so a huge, attacker or bug
/// influenced value cannot panic on that conversion.
pub fn format_success(c: &Credential) -> String {
    let wire = Wire {
        version: VERSION,
        access_key_id: c.access_key_id.clone(),
        secret_access_key: c.secret_access_key.clone(),
        session_token: c.session_token.clone(),
        expiration: model::rfc3339_utc_from_unix_secs(c.expiration.get()),
    };
    serde_json::to_string(&wire).expect("a plain struct of strings and one integer always serialises")
}

/// A refusal carries nothing at all: not even a reason, since a
/// refusal's own words belong to the broker's decision log,
/// never to AWS's own standard output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal;

/// What is printed on standard output: `Ok` the JSON above, `Err` a
/// refusal that carries nothing a caller could print by mistake, so
/// that a success JSON with error fields is not even a shape this
/// function can return.
pub fn stdout(granted: Option<&Credential>) -> Result<String, Refusal> {
    granted.map(format_success).ok_or(Refusal)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoy() -> Credential {
        Credential {
            access_key_id: "decoy-access-key".into(),
            secret_access_key: "decoy-secret-key".into(),
            session_token: "decoy-session-token".into(),
            expiration: crate::Expiry::new(1_800_000_000).unwrap(),
        }
    }

    /// The field list of AWS's documentation: `Version` the
    /// integer 1, `AccessKeyId`, `SecretAccessKey`, `SessionToken`, and
    /// `Expiration` as an ISO 8601 string, never a bare integer (the
    /// opposite mistake from git's own, `crate::git`).
    #[test]
    fn a_granted_credential_has_the_documented_field_list() {
        let v: serde_json::Value = serde_json::from_str(&format_success(&decoy())).unwrap();
        assert_eq!(v["Version"], serde_json::json!(1));
        assert_eq!(v["AccessKeyId"], "decoy-access-key");
        assert_eq!(v["SecretAccessKey"], "decoy-secret-key");
        assert_eq!(v["SessionToken"], "decoy-session-token");
        let expiration = v["Expiration"].as_str().unwrap();
        assert!(expiration.contains('T') && expiration.ends_with('Z'), "ISO 8601, not git's own bare integer: {expiration}");
        assert!(!expiration.bytes().all(|b| b.is_ascii_digit()));
    }

    /// `stdout` is `Ok` the JSON for a credential, `Err` a refusal that
    /// carries nothing, so a refusal can never print a malformed JSON
    /// body: a refusal is a non-zero exit with nothing on standard output.
    #[test]
    fn a_refusal_is_a_distinct_value_carrying_nothing_not_a_json_body_with_error_fields() {
        assert!(stdout(Some(&decoy())).is_ok());
        assert_eq!(stdout(None), Err(Refusal));
    }

    /// A zero expiry, or git's own other "never expires" sentinel
    /// `u64::MAX` (`TIME_MAX`/`UINTMAX_MAX`), cannot be constructed at
    /// all: `expiration` is typed `crate::Expiry`, the same guarantee
    /// `crate::git::Answer::Granted` carries, and neither value is a
    /// valid one: `u64::MAX` would format as a 12-digit year, not valid RFC
    /// 3339 at all.
    #[test]
    fn an_expiry_of_zero_or_of_gits_own_time_max_cannot_be_constructed() {
        assert_eq!(crate::Expiry::new(0), None);
        assert_eq!(crate::Expiry::new(u64::MAX), None);
    }

    /// A large, comfortably-far-future expiry (the year 3000) formats
    /// without panicking, and still as a valid, four-digit-year RFC
    /// 3339 time. `u64::MAX` is refused outright at construction (above).
    #[test]
    fn a_large_in_bound_expiry_formats_without_panicking() {
        let mut c = decoy();
        c.expiration = crate::Expiry::new(32_503_680_000).unwrap(); // 3000-01-01T00:00:00Z
        let v: serde_json::Value = serde_json::from_str(&format_success(&c)).unwrap();
        let expiration = v["Expiration"].as_str().unwrap();
        assert!(expiration.contains('T') && expiration.ends_with('Z'), "{expiration}");
        let year = &expiration[..expiration.find('-').unwrap()];
        assert_eq!(year.len(), 4, "RFC 3339's own year is four digits, not an overflow's 12: {expiration}");
        assert_eq!(year, "3000");
    }

    /// A stray `{:?}` on a `Credential` can never print the real
    /// secret key, secret access key or session token, as the derived `Debug`
    /// would.
    #[test]
    fn debug_never_prints_the_real_secrets() {
        let printed = format!("{:?}", decoy());
        assert!(!printed.contains("decoy-access-key"));
        assert!(!printed.contains("decoy-secret-key"));
        assert!(!printed.contains("decoy-session-token"));
    }
}
