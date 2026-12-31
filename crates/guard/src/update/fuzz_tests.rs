//! The update verifier fed mutated files, with TEST keys only: the signature
//! files, which nothing signs, as a download gives them, and the key list
//! and manifest, each signed again after its change so the checks after
//! the signature are reached. Each is cut to the most `guard` reads of a
//! file.

use std::time::Duration;

use serde_json::Value;

use super::format;
use super::verify::tests::{Fixture, NOW, sig_file};
use super::verify::{Files, Refusal, Release, Trusted, verify};
use crate::fuzz::{self, Target};

/// A refusal's words, as `guard update verify` prints them: no control
/// character a file could have put there.
fn printable(r: &Refusal) {
    let text = r.to_string();
    assert!(!text.chars().any(char::is_control), "{:?} says {text:?}", r.code());
    assert!(!r.code().is_empty());
}

struct Signed {
    fx: Fixture,
    keys: Vec<u8>,
    keys_sig: Vec<u8>,
    manifest: Vec<u8>,
    manifest_sig: Vec<u8>,
}

fn signed() -> Signed {
    let fx = Fixture::new();
    let keys = serde_json::to_vec_pretty(&fx.list).unwrap();
    let manifest = serde_json::to_vec_pretty(&fx.manifest).unwrap();
    let keys_sig = sig_file(&keys, &[&fx.root]);
    let manifest_sig = sig_file(&manifest, &[&fx.release]);
    Signed { fx, keys, keys_sig, manifest, manifest_sig }
}

thread_local! {
    // Made on the fuzzing thread itself: a test key is not to be sent.
    static SIGNED: Signed = signed();
}

fn check(s: &Signed, files: &Files<'_>) -> Result<Release, Refusal> {
    let root = s.fx.trusted();
    let t = Trusted { root: &root, channel: "stable", installed_release: 9, installed_keys: 3, now_unix: NOW, macos: "26.1" };
    let r = verify(&t, files);
    if let Err(e) = &r {
        printable(e);
    }
    r
}

fn corpus_of(f: impl Fn(&Signed) -> Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    f(&signed())
}

/// The longest one case may take, however busy the host: a debug build signs
/// and checks signatures in tens of milliseconds, so a case this slow is a
/// hang or a cost that grows with its input, and a host too slow for it fails
/// the test and does not weaken it.
const EACH: Duration = Duration::from_secs(10);

/// A campaign over `corpus` of `cases` cases, every one of which must run
/// within the time budget.
fn target(name: &str, corpus: Vec<Vec<u8>>, cases: usize) -> Target {
    let mut t = Target::new(name, corpus).cases(cases).finish().before(|| SIGNED.with(|_| ()));
    t.each = EACH;
    t
}

/// The bound is one number and never measured, and a campaign that the
/// budget ends before its cases are done fails.
#[test]
fn a_cases_bound_is_fixed_and_a_campaign_must_finish() {
    let t = target("fixed", vec![b"x".to_vec()], 3);
    assert_eq!(t.each, Duration::from_secs(10));
    assert!(t.finish);
    assert_eq!(t.cases, 3);
}

/// A signature file, as a download gives it, is taken only when it holds
/// the root's own good signature, and no refusal of it prints what it held.
#[test]
fn a_signature_file_takes_only_a_good_signature() {
    let corpus = corpus_of(|s| vec![s.keys_sig.clone(), sig_file(&s.keys, &[&s.fx.root, &s.fx.release]), br#"{"signatures":[]}"#.to_vec()]);
    fuzz::run(target("guard-update-signatures", corpus, 1500), |bytes| {
        let bytes = &bytes[..bytes.len().min(format::MAX_FILE as usize)];
        SIGNED.with(|s| {
            let keys = check(s, &Files { keys: &s.keys, keys_sig: Some(bytes), manifest: &s.manifest, manifest_sig: Some(&s.manifest_sig) });
            if keys.is_ok() {
                let v: Value = serde_json::from_slice(bytes).unwrap();
                assert!(v["signatures"].as_array().is_some_and(|a| !a.is_empty()));
            }
            let _ = check(s, &Files { keys: &s.keys, keys_sig: Some(&s.keys_sig), manifest: &s.manifest, manifest_sig: Some(bytes) });
        });
    });
}

/// A key list signed by the root, whatever it says, is taken only well
/// formed, in date and not older than the one accepted.
#[test]
fn a_signed_key_list_is_taken_only_well_formed() {
    let corpus = corpus_of(|s| vec![s.keys.clone(), serde_json::to_vec(&s.fx.list).unwrap()]);
    fuzz::run(target("guard-update-key-list", corpus, 400), |bytes| {
        let bytes = &bytes[..bytes.len().min(format::MAX_FILE as usize)];
        SIGNED.with(|s| {
            let sig = sig_file(bytes, &[&s.fx.root]);
            let Ok(r) = check(s, &Files { keys: bytes, keys_sig: Some(&sig), manifest: &s.manifest, manifest_sig: Some(&s.manifest_sig) }) else { return };
            let k = &r.keys;
            assert!((k.kind.as_str(), k.format, k.product.as_str()) == (format::KEY_LIST_TYPE, format::FORMAT, format::PRODUCT));
            assert!(k.signed_unix < k.expires_unix && NOW < k.expires_unix && k.sequence >= 3);
            assert!(!k.release_keys.is_empty() && k.release_keys.iter().all(|key| format::point(key).is_some()));
        });
    });
}

/// A manifest signed by a release key, whatever it says, is taken only well
/// formed, for this channel, in date and newer than what is installed.
#[test]
fn a_signed_manifest_is_taken_only_well_formed() {
    let corpus = corpus_of(|s| vec![s.manifest.clone(), serde_json::to_vec(&s.fx.manifest).unwrap()]);
    fuzz::run(target("guard-update-manifest", corpus, 400), |bytes| {
        let bytes = &bytes[..bytes.len().min(format::MAX_FILE as usize)];
        SIGNED.with(|s| {
            let sig = sig_file(bytes, &[&s.fx.release]);
            let Ok(r) = check(s, &Files { keys: &s.keys, keys_sig: Some(&s.keys_sig), manifest: bytes, manifest_sig: Some(&sig) }) else { return };
            let m = &r.manifest;
            assert!((m.kind.as_str(), m.format, m.product.as_str(), m.channel.as_str()) == (format::MANIFEST_TYPE, format::FORMAT, format::PRODUCT, "stable"));
            assert!(m.signed_unix < m.expires_unix && NOW < m.expires_unix && m.sequence > 9);
            assert!(format::is_sha256(&m.archive_sha256) && format::is_sha256(&m.sums_sha256));
            assert!(!m.version.is_empty() && m.version.len() <= 64 && m.version.bytes().all(|b| b.is_ascii_graphic()));
            assert_eq!(format::macos_at_least("26.1", &m.minimum_macos), Some(true));
        });
    });
}

/// Hexadecimal has one spelling, a key is a point, a version is numbers.
#[test]
fn the_formats_small_readers_take_only_their_forms() {
    let corpus = ["0001abff", "04", "14.0", "26.1.2", "stable", "beta-2"].map(|s| s.as_bytes().to_vec()).to_vec();
    fuzz::run(Target::new("guard-update-format", corpus).finish(), |bytes| {
        let s = String::from_utf8_lossy(bytes);
        match format::unhex(&s) {
            Some(b) => assert_eq!(format::hex(&b), s),
            None => assert!(!s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))),
        }
        if let Some(p) = format::point(&s) {
            assert_eq!((p.len(), p[0]), (65, 4));
        }
        if format::macos_at_least(&s, "0").is_some() {
            assert!(s.split('.').count() <= 4 && s.split('.').all(|p| !p.is_empty() && p.len() <= 6 && p.bytes().all(|b| b.is_ascii_digit())), "{s:?}");
        }
        assert_eq!(format::is_channel(&s), !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));
    });
}
