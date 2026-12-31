//! The key list, the release manifest and their signature files.
//!
//! Each is a small JSON file. The key list and the manifest are signed over
//! their exact bytes, so they are never rewritten once signed: no
//! canonical form is needed, and none is relied on. A signature file sits
//! beside the file it signs (`keys.json.sig`, `manifest.json.sig`) and
//! holds one entry for each key that signed it:
//!
//! ```json
//! {"signatures": [{"key": "<key id>", "sig": "<signature>"}]}
//! ```
//!
//! A key is a P-256 public key in its X9.63 form (65 bytes: 0x04, X, Y),
//! written as lowercase hexadecimal. Its id is the SHA-256 of those 65
//! bytes, in lowercase hexadecimal, and is always worked out from the key,
//! never taken from a file. A signature is ECDSA over the SHA-256 of the
//! signed file's bytes, in the DER form of X9.62, in lowercase hexadecimal:
//! what `openssl dgst -sha256 -sign` writes, and what the Security
//! framework's `kSecKeyAlgorithmECDSASignatureMessageX962SHA256` takes.
//!
//! The key list, signed by the root key in force (and, when it names a new
//! root, by that one as well):
//!
//! ```json
//! {"type": "guard-key-list", "format": 1, "product": "guard", "sequence": 2,
//!  "root": "<the root key from now on>", "release_keys": ["<key>"],
//!  "signed_unix": 1700000000, "expires_unix": 1731536000}
//! ```
//!
//! The manifest, signed by a release key the key list names:
//!
//! ```json
//! {"type": "guard-release-manifest", "format": 1, "product": "guard",
//!  "channel": "stable", "sequence": 7, "version": "0.0.1+0123456789ab",
//!  "archive_sha256": "<hex>", "archive_bytes": 12345678,
//!  "sums_sha256": "<hex>", "minimum_macos": "14.0",
//!  "signed_unix": 1700000000, "expires_unix": 1701209600}
//! ```
//!
//! Every field is required and no other is taken, so a file this build does
//! not fully understand is refused rather than half read; a new field means
//! a new `format`. A field named twice is refused too.

use serde::Deserialize;

use super::crypto::{self, P256_POINT};

/// The product every key list and manifest must name.
pub const PRODUCT: &str = "guard";
pub const KEY_LIST_TYPE: &str = "guard-key-list";
pub const MANIFEST_TYPE: &str = "guard-release-manifest";
/// The one format this build reads.
pub const FORMAT: u32 = 1;
/// The longest key list, manifest or signature file read, in bytes.
pub const MAX_FILE: u64 = 64 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyList {
    #[serde(rename = "type")]
    pub kind: String,
    pub format: u32,
    pub product: String,
    pub sequence: u64,
    pub root: String,
    pub release_keys: Vec<String>,
    pub signed_unix: u64,
    pub expires_unix: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    #[serde(rename = "type")]
    pub kind: String,
    pub format: u32,
    pub product: String,
    pub channel: String,
    pub sequence: u64,
    pub version: String,
    pub archive_sha256: String,
    pub archive_bytes: u64,
    pub sums_sha256: String,
    pub minimum_macos: String,
    pub signed_unix: u64,
    pub expires_unix: u64,
}

/// A signature file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signatures {
    pub signatures: Vec<Signature>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    /// The id of the key that made it, as the signer says; a hint for
    /// which key to try, checked by the signature itself.
    pub key: String,
    pub sig: String,
}

/// Lowercase hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The bytes lowercase hexadecimal spells, or None. Uppercase is refused, so
/// that each value has one spelling.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    fn digit(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    }
    let s = s.as_bytes();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.chunks(2).map(|p| Some(digit(p[0])? << 4 | digit(p[1])?)).collect()
}

/// Whether `s` is a SHA-256 in lowercase hexadecimal.
pub fn is_sha256(s: &str) -> bool {
    s.len() == 64 && unhex(s).is_some()
}

/// A key's id: the SHA-256 of its X9.63 form.
pub fn key_id(point: &[u8]) -> String {
    hex(&crypto::sha256(point))
}

/// The X9.63 form a key's hexadecimal spells, if it is the right length for
/// an uncompressed P-256 point.
pub fn point(s: &str) -> Option<Vec<u8>> {
    unhex(s).filter(|p| p.len() == P256_POINT && p[0] == 0x04)
}

/// A macOS version, such as `14.0` or `26.1.2`, as numbers; None if it is
/// not one.
fn version_parts(v: &str) -> Option<Vec<u32>> {
    let number = |p: &str| match !p.is_empty() && p.len() <= 6 && p.bytes().all(|b| b.is_ascii_digit()) {
        true => p.parse().ok(),
        false => None,
    };
    let parts: Option<Vec<u32>> = v.split('.').map(number).collect();
    parts.filter(|p| (1..=4).contains(&p.len()))
}

/// Whether macOS `running` is at least `minimum`; None if either is not a
/// version. A missing part counts as 0, so 14 is 14.0.
pub fn macos_at_least(running: &str, minimum: &str) -> Option<bool> {
    let (mut r, mut m) = (version_parts(running)?, version_parts(minimum)?);
    let n = r.len().max(m.len());
    r.resize(n, 0);
    m.resize(n, 0);
    Some(r >= m)
}

/// Whether `s` is a channel's name: lowercase letters, digits and hyphens.
pub fn is_channel(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hexadecimal_has_one_spelling() {
        assert_eq!(hex(&[0, 1, 0xab, 0xff]), "0001abff");
        assert_eq!(unhex("0001abff"), Some(vec![0, 1, 0xab, 0xff]));
        assert_eq!(unhex(""), Some(vec![]));
        assert_eq!(unhex("0001ABFF"), None, "uppercase");
        assert_eq!(unhex("abc"), None, "an odd length");
        assert_eq!(unhex("0g"), None);
        assert_eq!(unhex(" 00"), None);
        assert!(is_sha256(&"a".repeat(64)));
        assert!(!is_sha256(&"a".repeat(63)));
        assert!(!is_sha256(&"A".repeat(64)));
        assert!(point(&format!("04{}", "11".repeat(64))).is_some());
        assert!(point(&format!("02{}", "11".repeat(64))).is_none());
        assert!(point(&format!("04{}", "11".repeat(32))).is_none());
    }

    #[test]
    fn macos_versions_compare_by_number() {
        assert_eq!(macos_at_least("26.1", "14.0"), Some(true));
        assert_eq!(macos_at_least("14", "14.0"), Some(true));
        assert_eq!(macos_at_least("14.0", "14.0.1"), Some(false));
        assert_eq!(macos_at_least("13.7.4", "14.0"), Some(false));
        assert_eq!(macos_at_least("10.15", "10.9"), Some(true), "by number, not by text");
        assert_eq!(macos_at_least("26.1", "fourteen"), None);
        assert_eq!(macos_at_least("26.1", ""), None);
        assert_eq!(macos_at_least("26..1", "14.0"), None);
        assert_eq!(macos_at_least("26.-1", "14.0"), None);
        assert_eq!(macos_at_least("1.2.3.4.5", "14.0"), None);
    }

    #[test]
    fn channel_names_are_plain() {
        assert!(is_channel("stable"));
        assert!(is_channel("beta-2"));
        assert!(!is_channel(""));
        assert!(!is_channel("Stable"));
        assert!(!is_channel("sta ble"));
        assert!(!is_channel("stable\""));
    }
}
