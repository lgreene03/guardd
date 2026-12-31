//! The rules: whether a key list and a manifest may be taken, checked in
//! order. The key list against the root key in force; the manifest
//! against the key list; then sequence, product, channel, expiry and
//! macOS version. The archive's hash, and then `SHA256SUMS`'s, are checked
//! against the release this gives ([`Release::check_archive`],
//! [`Release::check_sums`]).
//!
//! Each signature is checked over the exact bytes of its file before the
//! file is parsed, so nothing unsigned is ever read as a key list or a
//! manifest. A file needs one good signature from a key it may be signed
//! by; a key list that names a new root needs one from the root in force
//! and one from the new root, as The Update Framework has for its root role.
//!
//! Sequences guard against rollback. A manifest's must be above the highest
//! installed, as every release has its own. A key list's may equal the
//! highest accepted, since one list stays in force across many releases,
//! but not be below it.

use std::fmt;

use super::crypto::PublicKey;
use super::format::{self, KeyList, Manifest, Signatures};
use crate::words;

/// Which signed file a refusal is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum What {
    KeyList,
    Manifest,
}

impl fmt::Display for What {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            What::KeyList => "the key list",
            What::Manifest => "the manifest",
        })
    }
}

/// What this Mac already trusts and has installed.
pub struct Trusted<'a> {
    /// The root key in force, in X9.63 form: the one compiled into `guard`.
    pub root: &'a [u8],
    /// The channel this Mac follows.
    pub channel: &'a str,
    /// The highest release sequence installed, 0 for none.
    pub installed_release: u64,
    /// The highest key list sequence accepted, 0 for none.
    pub installed_keys: u64,
    pub now_unix: u64,
    /// The running macOS's version, such as `26.1`.
    pub macos: &'a str,
}

/// The files, as read. A signature file is None when it does not exist.
pub struct Files<'a> {
    pub keys: &'a [u8],
    pub keys_sig: Option<&'a [u8]>,
    pub manifest: &'a [u8],
    pub manifest_sig: Option<&'a [u8]>,
}

/// A release whose key list and manifest passed every check. Its archive
/// and `SHA256SUMS` are checked against it next.
#[derive(Debug)]
pub struct Release {
    pub manifest: Manifest,
    pub keys: KeyList,
    /// The id of the release key that signed the manifest.
    pub release_key: String,
    /// The id of the root key in force once this key list is taken.
    pub root: String,
    /// The id of the root key this key list replaces, if it replaces one.
    pub previous_root: Option<String>,
}

impl Release {
    /// Whether the archive, by its SHA-256 and length, is the one the
    /// manifest names. Checked before the archive is unpacked.
    pub fn check_archive(&self, sha256: &str, bytes: u64) -> Result<(), Refusal> {
        if sha256 == self.manifest.archive_sha256 && bytes == self.manifest.archive_bytes {
            return Ok(());
        }
        Err(Refusal::ArchiveMismatch {
            expected: self.manifest.archive_sha256.clone(),
            expected_bytes: self.manifest.archive_bytes,
            found: sha256.to_owned(),
            found_bytes: bytes,
        })
    }

    /// Whether the unpacked payload's `SHA256SUMS`, by its SHA-256, is the
    /// one the manifest names.
    pub fn check_sums(&self, sha256: &str) -> Result<(), Refusal> {
        if sha256 == self.manifest.sums_sha256 {
            return Ok(());
        }
        Err(Refusal::SumsMismatch { expected: self.manifest.sums_sha256.clone(), found: sha256.to_owned() })
    }
}

/// Why a release is refused. Each has a short code for a program to read
/// ([`Refusal::code`]) and words for the developer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// This build of `guard` carries no root key.
    NoRootKey,
    Unreadable { file: String, why: String },
    MissingSignature(What),
    SignatureFile { what: What, why: String },
    /// A signature names a key the file may be signed by, and does not
    /// verify.
    BadSignature { what: What, key: String },
    NotSignedByRoot { root: String },
    KeyNotInList { keys: Vec<String> },
    RootChangeUnsigned { old: String, new: String },
    /// Signed, but not JSON of the format.
    Unparsable { what: What, why: String },
    /// Signed and parsed, but another type of file or another format.
    Unsupported { what: What, why: String },
    WrongProduct { what: What, found: String },
    WrongChannel { found: String, expected: String },
    OldSequence { what: What, found: u64, installed: u64 },
    Expired { what: What, expires_unix: u64, now_unix: u64 },
    /// Signed and parsed, but a value is not well formed.
    Invalid { what: What, why: String },
    BadKey { whose: String, why: String },
    MacosTooOld { minimum: String, running: String },
    ArchiveMismatch { expected: String, expected_bytes: u64, found: String, found_bytes: u64 },
    SumsMismatch { expected: String, found: String },
    /// The record of the latest time seen could not be trusted, read,
    /// parsed or kept, so no expiry can be judged against it.
    ClockRecord { file: String, why: String },
}

impl Refusal {
    /// A short, fixed name for the refusal, for a program to read.
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::NoRootKey => "no-root-key",
            Refusal::Unreadable { .. } => "unreadable",
            Refusal::MissingSignature(_) => "missing-signature",
            Refusal::SignatureFile { .. } => "bad-signature-file",
            Refusal::BadSignature { .. } => "bad-signature",
            Refusal::NotSignedByRoot { .. } => "not-signed-by-root",
            Refusal::KeyNotInList { .. } => "key-not-in-list",
            Refusal::RootChangeUnsigned { .. } => "root-change-unsigned",
            Refusal::Unparsable { .. } => "unparsable",
            Refusal::Unsupported { .. } => "unsupported",
            Refusal::WrongProduct { .. } => "wrong-product",
            Refusal::WrongChannel { .. } => "wrong-channel",
            Refusal::OldSequence { .. } => "old-sequence",
            Refusal::Expired { .. } => "expired",
            Refusal::Invalid { .. } => "invalid",
            Refusal::BadKey { .. } => "bad-key",
            Refusal::MacosTooOld { .. } => "macos-too-old",
            Refusal::ArchiveMismatch { .. } => "archive-mismatch",
            Refusal::SumsMismatch { .. } => "sums-mismatch",
            Refusal::ClockRecord { .. } => "clock-record",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::NoRootKey => write!(f, "this build of guard carries no update root key, so it can verify no release"),
            Refusal::Unreadable { file, why } => write!(f, "{file} could not be read: {why}"),
            Refusal::MissingSignature(what) => {
                write!(f, "{what} is not signed: its signature file is missing or holds no signature")
            }
            Refusal::SignatureFile { what, why } => write!(f, "{what}'s signature file does not parse: {why}"),
            Refusal::BadSignature { what, key } => {
                write!(f, "{what}'s signature by key {} does not verify over its bytes", shown(key))
            }
            Refusal::NotSignedByRoot { root } => {
                write!(f, "the key list is not signed by the root key in force, {}", shown(root))
            }
            Refusal::KeyNotInList { keys } => write!(
                f,
                "the manifest is signed only by keys the key list does not name: {}",
                keys.iter().map(|k| shown(k)).collect::<Vec<_>>().join(", ")
            ),
            Refusal::RootChangeUnsigned { old, new } => write!(
                f,
                "the key list replaces the root key {} with {}, but is not signed by both",
                shown(old),
                shown(new)
            ),
            Refusal::Unparsable { what, why } => write!(f, "{what} is signed but does not parse: {why}"),
            Refusal::Unsupported { what, why } => write!(f, "{what} is signed but {why}"),
            Refusal::WrongProduct { what, found } => {
                write!(f, "{what} is for {:?}, not {:?}", words::clean(found, words::NAME_LEN), format::PRODUCT)
            }
            Refusal::WrongChannel { found, expected } => write!(
                f,
                "the manifest is for the {:?} channel, and this Mac follows {expected:?}",
                words::clean(found, words::NAME_LEN)
            ),
            Refusal::OldSequence { what: What::Manifest, found, installed } => {
                write!(f, "the manifest's release {found} is not newer than release {installed}, already installed")
            }
            Refusal::OldSequence { what, found, installed } => {
                write!(f, "{what}'s sequence {found} is older than {installed}, already accepted")
            }
            Refusal::Expired { what, expires_unix, now_unix } => {
                write!(f, "{what} expired at unix time {expires_unix}, and it is now {now_unix}")
            }
            Refusal::Invalid { what, why } => write!(f, "{what} is signed but not well formed: {why}"),
            Refusal::BadKey { whose, why } => write!(f, "{whose} is not a P-256 public key: {why}"),
            Refusal::MacosTooOld { minimum, running } => write!(
                f,
                "the release needs macOS {} or later, and this Mac runs {running}",
                words::clean(minimum, words::NAME_LEN)
            ),
            Refusal::ArchiveMismatch { expected, expected_bytes, found, found_bytes } => write!(
                f,
                "the archive is not the one the manifest names: its SHA-256 is {found} over {found_bytes} bytes, \
                 and the manifest names {expected} over {expected_bytes} bytes"
            ),
            Refusal::SumsMismatch { expected, found } => write!(
                f,
                "SHA256SUMS is not the one the manifest names: its SHA-256 is {found}, and the manifest names {expected}"
            ),
            Refusal::ClockRecord { file, why } => write!(
                f,
                "the record of the latest time seen, {file}, cannot be used: {why}. No release is judged until root \
                 has put it right: with the system clock correct, remove the file and check again"
            ),
        }
    }
}

/// A key id as shown: an id is 64 hexadecimal digits, and anything else a
/// signature file names is not one.
fn shown(id: &str) -> String {
    if format::is_sha256(id) { id.to_owned() } else { "(not a key id)".to_owned() }
}

/// A key with its id.
struct Key {
    id: String,
    key: PublicKey,
}

impl Key {
    fn new(point: &[u8]) -> Result<Key, String> {
        Ok(Key { id: format::key_id(point), key: PublicKey::from_x963(point)? })
    }

    /// The key a file spells in hexadecimal, or why it is not one.
    fn spelled(s: &str) -> Result<Key, String> {
        let point = format::point(s).ok_or("not 65 bytes of an uncompressed point in lowercase hexadecimal")?;
        Key::new(&point)
    }
}

/// Why a file is not signed by any key it may be signed by.
enum Unsigned {
    /// No signature at all.
    Missing,
    /// No signature names one of the keys; these are the ones they name.
    NoKnownKey(Vec<String>),
    /// A signature names one of the keys and does not verify.
    Bad(String),
}

/// The key, among `keys`, whose signature in `sigs` verifies over `bytes`.
fn signed_by<'k>(bytes: &[u8], sigs: &Signatures, keys: &'k [Key]) -> Result<&'k Key, Unsigned> {
    if sigs.signatures.is_empty() {
        return Err(Unsigned::Missing);
    }
    let mut bad = None;
    for s in &sigs.signatures {
        let Some(k) = keys.iter().find(|k| k.id == s.key) else {
            continue;
        };
        match format::unhex(&s.sig) {
            Some(sig) if k.key.verify(bytes, &sig) => return Ok(k),
            _ => bad = bad.or_else(|| Some(k.id.clone())),
        }
    }
    Err(match bad {
        Some(id) => Unsigned::Bad(id),
        None => Unsigned::NoKnownKey(sigs.signatures.iter().map(|s| s.key.clone()).collect()),
    })
}

/// Why a file did not parse, in Guard's own words and its place: serde's
/// own message repeats what the file holds, an unknown field's name among
/// it, control characters and all, and an unsigned signature file is the
/// download's to choose.
fn why_not(e: &serde_json::Error) -> String {
    let what = match e.classify() {
        serde_json::error::Category::Data => "it is JSON, but not of its format: a field unknown, missing, named twice or of the wrong type",
        serde_json::error::Category::Eof => "it ends early",
        _ => "it is not JSON",
    };
    format!("{what}, at line {} column {}", e.line(), e.column())
}

/// A signature file, parsed: it is not itself signed, and only says which
/// key made each signature.
fn signatures(what: What, file: Option<&[u8]>) -> Result<Signatures, Refusal> {
    let file = file.ok_or(Refusal::MissingSignature(what))?;
    serde_json::from_slice(file).map_err(|e| Refusal::SignatureFile { what, why: why_not(&e) })
}

/// A signed file, parsed only after its signature has been checked.
fn parse<T: serde::de::DeserializeOwned>(what: What, bytes: &[u8]) -> Result<T, Refusal> {
    serde_json::from_slice(bytes).map_err(|e| Refusal::Unparsable { what, why: why_not(&e) })
}

/// The type, format and product every signed file names.
fn expect(what: What, kind: &str, wanted: &str, format: u32, product: &str) -> Result<(), Refusal> {
    if kind != wanted {
        let why = format!("is a {:?}, not a {wanted:?}", words::clean(kind, words::NAME_LEN));
        return Err(Refusal::Unsupported { what, why });
    }
    if format != format::FORMAT {
        let why = format!("is in format {format}, and this guard reads format {}", format::FORMAT);
        return Err(Refusal::Unsupported { what, why });
    }
    if product != format::PRODUCT {
        return Err(Refusal::WrongProduct { what, found: product.to_owned() });
    }
    Ok(())
}

/// A file's times: it must expire after it was signed, and not yet.
fn in_date(what: What, signed_unix: u64, expires_unix: u64, now_unix: u64) -> Result<(), Refusal> {
    if expires_unix <= signed_unix {
        return Err(Refusal::Invalid { what, why: "it expires before it was signed".into() });
    }
    if now_unix >= expires_unix {
        return Err(Refusal::Expired { what, expires_unix, now_unix });
    }
    Ok(())
}

/// Whether a release may be taken, by its key list and manifest.
pub fn verify(t: &Trusted<'_>, f: &Files<'_>) -> Result<Release, Refusal> {
    let root =
        Key::new(t.root).map_err(|why| Refusal::BadKey { whose: "the root key compiled into guard".into(), why })?;

    // The key list, signed by the root key in force, over its exact bytes.
    let sigs = signatures(What::KeyList, f.keys_sig)?;
    signed_by(f.keys, &sigs, std::slice::from_ref(&root)).map_err(|u| match u {
        Unsigned::Missing => Refusal::MissingSignature(What::KeyList),
        Unsigned::NoKnownKey(_) => Refusal::NotSignedByRoot { root: root.id.clone() },
        Unsigned::Bad(key) => Refusal::BadSignature { what: What::KeyList, key },
    })?;
    let list: KeyList = parse(What::KeyList, f.keys)?;
    expect(What::KeyList, &list.kind, format::KEY_LIST_TYPE, list.format, &list.product)?;
    let named = Key::spelled(&list.root).map_err(|why| Refusal::BadKey { whose: "the key list's root key".into(), why })?;
    // A new root: it must have signed the same bytes too.
    let previous_root = if named.id == root.id {
        None
    } else {
        signed_by(f.keys, &sigs, std::slice::from_ref(&named))
            .map_err(|_| Refusal::RootChangeUnsigned { old: root.id.clone(), new: named.id.clone() })?;
        Some(root.id.clone())
    };
    in_date(What::KeyList, list.signed_unix, list.expires_unix, t.now_unix)?;
    if list.sequence < t.installed_keys {
        return Err(Refusal::OldSequence { what: What::KeyList, found: list.sequence, installed: t.installed_keys });
    }
    if list.release_keys.is_empty() {
        return Err(Refusal::Invalid { what: What::KeyList, why: "it names no release key".into() });
    }
    let release_keys = list
        .release_keys
        .iter()
        .map(|k| Key::spelled(k))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|why| Refusal::BadKey { whose: "a release key in the key list".into(), why })?;

    // The manifest, signed by a release key the key list names, over its
    // exact bytes.
    let sigs = signatures(What::Manifest, f.manifest_sig)?;
    let by = signed_by(f.manifest, &sigs, &release_keys).map_err(|u| match u {
        Unsigned::Missing => Refusal::MissingSignature(What::Manifest),
        Unsigned::NoKnownKey(keys) => Refusal::KeyNotInList { keys },
        Unsigned::Bad(key) => Refusal::BadSignature { what: What::Manifest, key },
    })?;
    let release_key = by.id.clone();
    let m: Manifest = parse(What::Manifest, f.manifest)?;
    expect(What::Manifest, &m.kind, format::MANIFEST_TYPE, m.format, &m.product)?;
    if m.channel != t.channel {
        return Err(Refusal::WrongChannel { found: m.channel, expected: t.channel.to_owned() });
    }
    in_date(What::Manifest, m.signed_unix, m.expires_unix, t.now_unix)?;
    if m.sequence <= t.installed_release {
        return Err(Refusal::OldSequence { what: What::Manifest, found: m.sequence, installed: t.installed_release });
    }
    let invalid = |why: &str| Err(Refusal::Invalid { what: What::Manifest, why: why.to_owned() });
    if !format::is_sha256(&m.archive_sha256) {
        return invalid("its archive_sha256 is not a SHA-256 in lowercase hexadecimal");
    }
    if !format::is_sha256(&m.sums_sha256) {
        return invalid("its sums_sha256 is not a SHA-256 in lowercase hexadecimal");
    }
    if m.version.is_empty() || m.version.len() > 64 || !m.version.bytes().all(|b| b.is_ascii_graphic()) {
        return invalid("its version is not a short, printable name");
    }
    match format::macos_at_least(t.macos, &m.minimum_macos) {
        Some(true) => {}
        Some(false) => return Err(Refusal::MacosTooOld { minimum: m.minimum_macos, running: t.macos.to_owned() }),
        None if format::macos_at_least(&m.minimum_macos, &m.minimum_macos).is_none() => {
            return invalid("its minimum_macos is not a version such as 14.0");
        }
        None => {
            return Err(Refusal::Unreadable { file: "this Mac's macOS version".into(), why: format!("{:?}", t.macos) });
        }
    }
    Ok(Release { manifest: m, keys: list, release_key, root: named.id, previous_root })
}

#[cfg(all(test, target_os = "macos"))]
pub(super) mod tests {
    use super::super::crypto::{sha256, test_keys::TestKey};
    use super::*;
    use format::{hex, key_id};
    use serde_json::{Value, json};

    pub const NOW: u64 = 1_800_000_000;
    const DAY: u64 = 86_400;

    pub fn id(k: &TestKey) -> String {
        key_id(&k.public())
    }

    /// A signature file with one entry for each key, each signing `bytes`.
    pub fn sig_file(bytes: &[u8], keys: &[&TestKey]) -> Vec<u8> {
        let entries: Vec<Value> = keys.iter().map(|k| json!({"key": id(k), "sig": hex(&k.sign(bytes))})).collect();
        serde_json::to_vec(&json!({ "signatures": entries })).unwrap()
    }

    /// A release made with TEST keys only: a root key, a release key, a key
    /// list naming the release key and signed by the root, and a manifest
    /// signed by the release key, for an archive and `SHA256SUMS` of a few
    /// bytes each.
    pub struct Fixture {
        pub root: TestKey,
        pub release: TestKey,
        pub list: Value,
        pub manifest: Value,
        pub archive: Vec<u8>,
        pub sums: Vec<u8>,
    }

    impl Fixture {
        pub fn new() -> Fixture {
            let root = TestKey::generate();
            let release = TestKey::generate();
            let archive = b"a test archive's bytes".to_vec();
            let sums = b"a test payload's SHA256SUMS".to_vec();
            let list = json!({
                "type": "guard-key-list",
                "format": 1,
                "product": "guard",
                "sequence": 3,
                "root": hex(&root.public()),
                "release_keys": [hex(&release.public())],
                "signed_unix": NOW - DAY,
                "expires_unix": NOW + 365 * DAY,
            });
            let manifest = json!({
                "type": "guard-release-manifest",
                "format": 1,
                "product": "guard",
                "channel": "stable",
                "sequence": 10,
                "version": "0.0.1+0123456789ab",
                "archive_sha256": hex(&sha256(&archive)),
                "archive_bytes": archive.len(),
                "sums_sha256": hex(&sha256(&sums)),
                "minimum_macos": "14.0",
                "signed_unix": NOW - 100,
                "expires_unix": NOW + 14 * DAY,
            });
            Fixture { root, release, list, manifest, archive, sums }
        }

        pub fn trusted(&self) -> Vec<u8> {
            self.root.public()
        }
    }

    fn trusted(root: &[u8]) -> Trusted<'_> {
        Trusted { root, channel: "stable", installed_release: 9, installed_keys: 3, now_unix: NOW, macos: "26.1" }
    }

    fn bytes(v: &Value) -> Vec<u8> {
        serde_json::to_vec_pretty(v).unwrap()
    }

    /// Verify these files under the fixture's root and the usual installed
    /// state.
    fn run(fx: &Fixture, keys: &[u8], keys_sig: Option<&[u8]>, manifest: &[u8], manifest_sig: Option<&[u8]>) -> Result<Release, Refusal> {
        let root = fx.trusted();
        verify(&trusted(&root), &Files { keys, keys_sig, manifest, manifest_sig })
    }

    /// The fixture's key list and manifest, each signed by its usual key.
    fn run_signed(fx: &Fixture) -> Result<Release, Refusal> {
        let (k, m) = (bytes(&fx.list), bytes(&fx.manifest));
        run(fx, &k, Some(&sig_file(&k, &[&fx.root])), &m, Some(&sig_file(&m, &[&fx.release])))
    }

    /// With the manifest changed by `edit`, then signed by the release key.
    fn with_manifest(fx: &mut Fixture, edit: impl FnOnce(&mut Value)) -> Result<Release, Refusal> {
        edit(&mut fx.manifest);
        run_signed(fx)
    }

    /// With the key list changed by `edit`, then signed by the root key.
    fn with_list(fx: &mut Fixture, edit: impl FnOnce(&mut Value)) -> Result<Release, Refusal> {
        edit(&mut fx.list);
        run_signed(fx)
    }

    #[test]
    fn a_good_release_is_accepted() {
        let fx = Fixture::new();
        let r = run_signed(&fx).unwrap();
        assert_eq!((r.manifest.sequence, r.keys.sequence), (10, 3));
        assert_eq!(r.manifest.version, "0.0.1+0123456789ab");
        assert_eq!(r.release_key, id(&fx.release));
        assert_eq!(r.root, id(&fx.root));
        assert_eq!(r.previous_root, None);
        r.check_archive(&hex(&sha256(&fx.archive)), fx.archive.len() as u64).unwrap();
        r.check_sums(&hex(&sha256(&fx.sums))).unwrap();
    }

    /// A list may name several release keys; a manifest signed by any of
    /// them is taken, and so is one also signed by a key the list does not
    /// name, or carrying a bad signature beside a good one.
    #[test]
    fn any_listed_release_key_may_sign() {
        let mut fx = Fixture::new();
        let second = TestKey::generate();
        let stranger = TestKey::generate();
        fx.list["release_keys"] = json!([hex(&fx.release.public()), hex(&second.public())]);
        let (k, m) = (bytes(&fx.list), bytes(&fx.manifest));
        let ks = sig_file(&k, &[&fx.root]);
        let r = run(&fx, &k, Some(&ks), &m, Some(&sig_file(&m, &[&second]))).unwrap();
        assert_eq!(r.release_key, id(&second));
        let r = run(&fx, &k, Some(&ks), &m, Some(&sig_file(&m, &[&stranger, &fx.release]))).unwrap();
        assert_eq!(r.release_key, id(&fx.release));
        let bad_then_good = json!({"signatures": [
            {"key": id(&second), "sig": hex(&second.sign(b"other bytes"))},
            {"key": id(&fx.release), "sig": hex(&fx.release.sign(&m))},
        ]});
        let r = run(&fx, &k, Some(&ks), &m, Some(&bytes(&bad_then_good))).unwrap();
        assert_eq!(r.release_key, id(&fx.release));
    }

    #[test]
    fn a_bad_or_missing_signature_is_refused() {
        let fx = Fixture::new();
        let (k, m) = (bytes(&fx.list), bytes(&fx.manifest));
        let (ks, ms) = (sig_file(&k, &[&fx.root]), sig_file(&m, &[&fx.release]));

        // Missing: no signature file, or one that holds no signature.
        assert_eq!(run(&fx, &k, Some(&ks), &m, None).unwrap_err(), Refusal::MissingSignature(What::Manifest));
        let empty = br#"{"signatures": []}"#;
        assert_eq!(run(&fx, &k, Some(&ks), &m, Some(empty)).unwrap_err(), Refusal::MissingSignature(What::Manifest));
        assert_eq!(run(&fx, &k, None, &m, Some(&ms)).unwrap_err(), Refusal::MissingSignature(What::KeyList));
        assert_eq!(run(&fx, &k, Some(empty), &m, Some(&ms)).unwrap_err(), Refusal::MissingSignature(What::KeyList));

        // A signature file that is not one.
        for junk in [&b"not json"[..], b"{\"signatures\": [{\"key\": \"x\"}]}", b"{\"sigs\": []}", b""] {
            assert_eq!(run(&fx, &k, Some(&ks), &m, Some(junk)).unwrap_err().code(), "bad-signature-file");
            assert_eq!(run(&fx, &k, Some(junk), &m, Some(&ms)).unwrap_err().code(), "bad-signature-file");
        }

        // Bad: the file changed after it was signed, by one byte.
        let mut changed = m.clone();
        changed.push(b'\n');
        let bad = Refusal::BadSignature { what: What::Manifest, key: id(&fx.release) };
        assert_eq!(run(&fx, &k, Some(&ks), &changed, Some(&ms)).unwrap_err(), bad);
        let mut changed = k.clone();
        let at = changed.iter().position(|&b| b == b'3').unwrap();
        changed[at] = b'4';
        let bad_list = Refusal::BadSignature { what: What::KeyList, key: id(&fx.root) };
        assert_eq!(run(&fx, &changed, Some(&ks), &m, Some(&ms)).unwrap_err(), bad_list);

        // Bad: a signature over other bytes, one bit flipped, one that is not
        // hexadecimal, and the right key's name on another key's signature.
        let other = TestKey::generate();
        let flip = |mut s: Vec<u8>| {
            let last = s.len() - 1;
            s[last] ^= 1;
            s
        };
        for sig in [
            hex(&fx.release.sign(b"other bytes")),
            hex(&flip(fx.release.sign(&m))),
            "zz".to_owned(),
            hex(&other.sign(&m)),
        ] {
            let file = bytes(&json!({"signatures": [{"key": id(&fx.release), "sig": sig}]}));
            assert_eq!(run(&fx, &k, Some(&ks), &m, Some(&file)).unwrap_err(), bad);
        }
        let forged = bytes(&json!({"signatures": [{"key": id(&fx.root), "sig": hex(&other.sign(&k))}]}));
        assert_eq!(run(&fx, &k, Some(&forged), &m, Some(&ms)).unwrap_err(), bad_list);
    }

    #[test]
    fn a_key_not_in_the_list_is_refused() {
        let fx = Fixture::new();
        let (k, m) = (bytes(&fx.list), bytes(&fx.manifest));
        let ks = sig_file(&k, &[&fx.root]);
        let stranger = TestKey::generate();
        assert_eq!(
            run(&fx, &k, Some(&ks), &m, Some(&sig_file(&m, &[&stranger]))).unwrap_err(),
            Refusal::KeyNotInList { keys: vec![id(&stranger)] }
        );
        // The root key is not a release key.
        assert_eq!(
            run(&fx, &k, Some(&ks), &m, Some(&sig_file(&m, &[&fx.root]))).unwrap_err(),
            Refusal::KeyNotInList { keys: vec![id(&fx.root)] }
        );
        // A key the signature file names by an id that is no id.
        let odd = bytes(&json!({"signatures": [{"key": "release", "sig": hex(&fx.release.sign(&m))}]}));
        let refused = run(&fx, &k, Some(&ks), &m, Some(&odd)).unwrap_err();
        assert_eq!(refused, Refusal::KeyNotInList { keys: vec!["release".into()] });
        assert!(refused.to_string().ends_with("(not a key id)"), "{refused}");
    }

    #[test]
    fn a_key_list_not_signed_by_the_root_key_is_refused() {
        let fx = Fixture::new();
        let (k, m) = (bytes(&fx.list), bytes(&fx.manifest));
        let ms = sig_file(&m, &[&fx.release]);
        let not_root = Refusal::NotSignedByRoot { root: id(&fx.root) };
        for signer in [&fx.release, &TestKey::generate()] {
            assert_eq!(run(&fx, &k, Some(&sig_file(&k, &[signer])), &m, Some(&ms)).unwrap_err(), not_root);
        }
        // A key list naming a root of its own, signed by it alone.
        let mut fx = fx;
        let impostor = TestKey::generate();
        fx.list["root"] = json!(hex(&impostor.public()));
        let k = bytes(&fx.list);
        assert_eq!(run(&fx, &k, Some(&sig_file(&k, &[&impostor])), &m, Some(&ms)).unwrap_err(), not_root);
    }

    #[test]
    fn a_lower_or_equal_sequence_is_refused() {
        for (seq, installed) in [(9, 9), (5, 9), (0, 9)] {
            let mut fx = Fixture::new();
            let r = with_manifest(&mut fx, |m| m["sequence"] = json!(seq)).unwrap_err();
            assert_eq!(r, Refusal::OldSequence { what: What::Manifest, found: seq, installed });
        }
        let mut fx = Fixture::new();
        assert!(with_manifest(&mut fx, |m| m["sequence"] = json!(11)).is_ok(), "one above");
        let mut fx = Fixture::new();
        let r = with_list(&mut fx, |l| l["sequence"] = json!(2)).unwrap_err();
        assert_eq!(r, Refusal::OldSequence { what: What::KeyList, found: 2, installed: 3 });
        // A key list stays in force across releases, so its own sequence may
        // be the one already accepted.
        let mut fx = Fixture::new();
        assert!(with_list(&mut fx, |l| l["sequence"] = json!(3)).is_ok());
        assert!(with_list(&mut fx, |l| l["sequence"] = json!(4)).is_ok());
    }

    #[test]
    fn an_expired_file_is_refused() {
        for expires in [NOW, NOW - 1] {
            let mut fx = Fixture::new();
            let r = with_manifest(&mut fx, |m| m["expires_unix"] = json!(expires)).unwrap_err();
            assert_eq!(r, Refusal::Expired { what: What::Manifest, expires_unix: expires, now_unix: NOW });
            let mut fx = Fixture::new();
            let r = with_list(&mut fx, |l| l["expires_unix"] = json!(expires)).unwrap_err();
            assert_eq!(r, Refusal::Expired { what: What::KeyList, expires_unix: expires, now_unix: NOW });
        }
        let mut fx = Fixture::new();
        let r = with_manifest(&mut fx, |m| m["signed_unix"] = m["expires_unix"].clone()).unwrap_err();
        assert_eq!(r.code(), "invalid", "{r}");
    }

    #[test]
    fn another_channel_or_product_is_refused() {
        let mut fx = Fixture::new();
        let r = with_manifest(&mut fx, |m| m["channel"] = json!("beta")).unwrap_err();
        assert_eq!(r, Refusal::WrongChannel { found: "beta".into(), expected: "stable".into() });
        let mut fx = Fixture::new();
        let r = with_manifest(&mut fx, |m| m["product"] = json!("other-tool")).unwrap_err();
        assert_eq!(r, Refusal::WrongProduct { what: What::Manifest, found: "other-tool".into() });
        let mut fx = Fixture::new();
        let r = with_list(&mut fx, |l| l["product"] = json!("other-tool")).unwrap_err();
        assert_eq!(r, Refusal::WrongProduct { what: What::KeyList, found: "other-tool".into() });

        // Another type of file, or a format this build does not read.
        let mut fx = Fixture::new();
        let r = with_manifest(&mut fx, |m| m["type"] = json!("guard-key-list")).unwrap_err();
        assert_eq!(r.code(), "unsupported", "{r}");
        let mut fx = Fixture::new();
        let r = with_list(&mut fx, |l| l["format"] = json!(2)).unwrap_err();
        assert_eq!(r.code(), "unsupported", "{r}");
    }

    #[test]
    fn a_changed_archive_or_sums_is_refused() {
        let fx = Fixture::new();
        let r = run_signed(&fx).unwrap();
        let mut archive = fx.archive.clone();
        archive[0] ^= 1;
        let refused = r.check_archive(&hex(&sha256(&archive)), archive.len() as u64).unwrap_err();
        assert_eq!(refused.code(), "archive-mismatch");
        archive.push(0);
        assert_eq!(r.check_archive(&hex(&sha256(&archive)), archive.len() as u64).unwrap_err().code(), "archive-mismatch");
        let right = hex(&sha256(&fx.archive));
        assert_eq!(r.check_archive(&right, fx.archive.len() as u64 + 1).unwrap_err().code(), "archive-mismatch", "its length");
        assert_eq!(r.check_archive(&right.to_uppercase(), fx.archive.len() as u64).unwrap_err().code(), "archive-mismatch");
        let r2 = r.check_sums(&hex(&sha256(b"other sums"))).unwrap_err();
        assert_eq!(r2, Refusal::SumsMismatch { expected: hex(&sha256(&fx.sums)), found: hex(&sha256(b"other sums")) });
    }

    /// A good signature over bytes that are not a key list or manifest of
    /// this format: not JSON, cut short, with a field unknown, missing or
    /// named twice, or with more after the object.
    #[test]
    fn a_file_that_does_not_parse_after_a_good_signature_is_refused() {
        let fx = Fixture::new();
        let (k, m) = (bytes(&fx.list), bytes(&fx.manifest));
        let (ks, ms) = (sig_file(&k, &[&fx.root]), sig_file(&m, &[&fx.release]));
        let mut extra = fx.manifest.clone();
        extra["notes"] = json!("unknown field");
        let mut missing = fx.manifest.clone();
        missing.as_object_mut().unwrap().remove("archive_bytes");
        let mut negative = fx.manifest.clone();
        negative["sequence"] = json!(-1);
        let text = String::from_utf8(m.clone()).unwrap();
        let twice = text.replacen("\"channel\": \"stable\"", "\"channel\": \"stable\", \"channel\": \"beta\"", 1);
        assert_ne!(twice, text);
        let trailing = format!("{text}\n{{}}");
        for bad in [
            b"not json".to_vec(),
            m[..m.len() / 2].to_vec(),
            bytes(&extra),
            bytes(&missing),
            bytes(&negative),
            twice.into_bytes(),
            trailing.into_bytes(),
            Vec::new(),
        ] {
            let sig = sig_file(&bad, &[&fx.release]);
            let r = run(&fx, &k, Some(&ks), &bad, Some(&sig)).unwrap_err();
            assert!(matches!(r, Refusal::Unparsable { what: What::Manifest, .. }), "{r:?}");
        }
        for bad in [b"[]".to_vec(), b"{\"type\": \"guard-key-list\"}".to_vec()] {
            let sig = sig_file(&bad, &[&fx.root]);
            let r = run(&fx, &bad, Some(&sig), &m, Some(&ms)).unwrap_err();
            assert!(matches!(r, Refusal::Unparsable { what: What::KeyList, .. }), "{r:?}");
        }
        // The same bytes, unsigned or badly signed, are refused for their
        // signature: they are never parsed.
        assert_eq!(run(&fx, &k, Some(&ks), b"not json", None).unwrap_err(), Refusal::MissingSignature(What::Manifest));
        let r = run(&fx, &k, Some(&ks), b"not json", Some(&ms)).unwrap_err();
        assert_eq!(r.code(), "bad-signature");
    }

    /// The fuzzer's failing inputs: a signature file, which a download
    /// chooses and nothing signs, and a signed file, each refused with
    /// serde's own message, which printed the escape sequence or line break
    /// in an unknown field's name in Guard's words.
    #[test]
    fn a_file_that_does_not_parse_is_never_repeated() {
        let fx = Fixture::new();
        let (k, m) = (bytes(&fx.list), bytes(&fx.manifest));
        let ms = sig_file(&m, &[&fx.release]);
        let sigs = b"{\"\\u001b[2J\"\"signatures\":[]}";
        let r = run(&fx, &k, Some(&sigs[..]), &m, Some(&ms)).unwrap_err();
        assert_eq!(r.code(), "bad-signature-file");
        assert!(!r.to_string().chars().any(char::is_control), "{r}");
        assert!(r.to_string().ends_with("at line 1 column 12"), "{r}");
        let list = b"{\"x\\ny\": 1}";
        let r = run(&fx, list, Some(&sig_file(list, &[&fx.root])), &m, Some(&ms)).unwrap_err();
        assert_eq!(r.code(), "unparsable");
        assert!(!r.to_string().chars().any(char::is_control), "{r}");
    }

    #[test]
    fn a_root_change_needs_both_root_keys_signatures() {
        let mut fx = Fixture::new();
        let new_root = TestKey::generate();
        fx.list["root"] = json!(hex(&new_root.public()));
        let (k, m) = (bytes(&fx.list), bytes(&fx.manifest));
        let ms = sig_file(&m, &[&fx.release]);

        let old_only = run(&fx, &k, Some(&sig_file(&k, &[&fx.root])), &m, Some(&ms)).unwrap_err();
        assert_eq!(old_only, Refusal::RootChangeUnsigned { old: id(&fx.root), new: id(&new_root) });
        let new_only = run(&fx, &k, Some(&sig_file(&k, &[&new_root])), &m, Some(&ms)).unwrap_err();
        assert_eq!(new_only, Refusal::NotSignedByRoot { root: id(&fx.root) });
        // The new root's name on a signature it did not make.
        let forged = bytes(&json!({"signatures": [
            {"key": id(&fx.root), "sig": hex(&fx.root.sign(&k))},
            {"key": id(&new_root), "sig": hex(&fx.root.sign(&k))},
        ]}));
        assert_eq!(run(&fx, &k, Some(&forged), &m, Some(&ms)).unwrap_err().code(), "root-change-unsigned");

        for order in [[&fx.root, &new_root], [&new_root, &fx.root]] {
            let r = run(&fx, &k, Some(&sig_file(&k, &order)), &m, Some(&ms)).unwrap();
            assert_eq!(r.root, id(&new_root));
            assert_eq!(r.previous_root, Some(id(&fx.root)));
        }
        // A root that is not a P-256 public key.
        let mut fx = Fixture::new();
        let r = with_list(&mut fx, |l| l["root"] = json!("04")).unwrap_err();
        assert_eq!(r.code(), "bad-key", "{r}");
    }

    #[test]
    fn a_release_for_a_later_macos_is_refused() {
        let mut fx = Fixture::new();
        let r = with_manifest(&mut fx, |m| m["minimum_macos"] = json!("27.0")).unwrap_err();
        assert_eq!(r, Refusal::MacosTooOld { minimum: "27.0".into(), running: "26.1".into() });
        let mut fx = Fixture::new();
        assert!(with_manifest(&mut fx, |m| m["minimum_macos"] = json!("26.1")).is_ok());
        let mut fx = Fixture::new();
        assert_eq!(with_manifest(&mut fx, |m| m["minimum_macos"] = json!("latest")).unwrap_err().code(), "invalid");
        let fx = Fixture::new();
        let root = fx.trusted();
        let (k, m) = (bytes(&fx.list), bytes(&fx.manifest));
        let (ks, ms) = (sig_file(&k, &[&fx.root]), sig_file(&m, &[&fx.release]));
        let t = Trusted { macos: "unknown", ..trusted(&root) };
        let files = Files { keys: &k, keys_sig: Some(&ks), manifest: &m, manifest_sig: Some(&ms) };
        assert_eq!(verify(&t, &files).unwrap_err().code(), "unreadable");
    }

    /// Values that parse but are not well formed: hashes, the version, the
    /// release keys.
    #[test]
    fn values_that_are_not_well_formed_are_refused() {
        for (field, value) in [
            ("archive_sha256", json!("abc")),
            ("archive_sha256", json!("A".repeat(64))),
            ("sums_sha256", json!("")),
            ("version", json!("")),
            ("version", json!("0.0.1 beta")),
            ("version", json!("v".repeat(65))),
        ] {
            let mut fx = Fixture::new();
            let r = with_manifest(&mut fx, |m| m[field] = value.clone()).unwrap_err();
            assert_eq!(r.code(), "invalid", "{field} {value}: {r}");
        }
        let mut fx = Fixture::new();
        assert_eq!(with_list(&mut fx, |l| l["release_keys"] = json!([])).unwrap_err().code(), "invalid");
        let mut fx = Fixture::new();
        let r = with_list(&mut fx, |l| l["release_keys"] = json!(["04abcd"])).unwrap_err();
        assert_eq!(r.code(), "bad-key");
        let fx = Fixture::new();
        let mut short = fx.trusted();
        short.pop();
        let (k, m) = (bytes(&fx.list), bytes(&fx.manifest));
        let files = Files { keys: &k, keys_sig: Some(&k), manifest: &m, manifest_sig: Some(&m) };
        assert_eq!(verify(&trusted(&short), &files).unwrap_err().code(), "bad-key");
    }

    #[test]
    fn every_refusal_has_its_own_code_and_words() {
        let all = [
            Refusal::NoRootKey,
            Refusal::Unreadable { file: "f".into(), why: "w".into() },
            Refusal::MissingSignature(What::KeyList),
            Refusal::SignatureFile { what: What::KeyList, why: "w".into() },
            Refusal::BadSignature { what: What::KeyList, key: "k".into() },
            Refusal::NotSignedByRoot { root: "r".into() },
            Refusal::KeyNotInList { keys: vec![] },
            Refusal::RootChangeUnsigned { old: "o".into(), new: "n".into() },
            Refusal::Unparsable { what: What::KeyList, why: "w".into() },
            Refusal::Unsupported { what: What::KeyList, why: "w".into() },
            Refusal::WrongProduct { what: What::KeyList, found: "p".into() },
            Refusal::WrongChannel { found: "c".into(), expected: "s".into() },
            Refusal::OldSequence { what: What::KeyList, found: 1, installed: 2 },
            Refusal::Expired { what: What::KeyList, expires_unix: 1, now_unix: 2 },
            Refusal::Invalid { what: What::KeyList, why: "w".into() },
            Refusal::BadKey { whose: "k".into(), why: "w".into() },
            Refusal::MacosTooOld { minimum: "m".into(), running: "r".into() },
            Refusal::ArchiveMismatch { expected: "e".into(), expected_bytes: 1, found: "f".into(), found_bytes: 2 },
            Refusal::SumsMismatch { expected: "e".into(), found: "f".into() },
            Refusal::ClockRecord { file: "f".into(), why: "w".into() },
        ];
        let mut codes: Vec<&str> = all.iter().map(Refusal::code).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), all.len());
        for r in &all {
            let words = r.to_string();
            assert!(!words.is_empty() && !words.contains('\n'), "{words}");
        }
    }
}
