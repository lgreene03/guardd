//! `guard update verify`: whether a release may be installed, from its
//! signed key list and manifest. The formats are in [`format`], the rules
//! in [`verify`]. It reads no network and changes nothing: it accepts, or
//! refuses with a reason.
//!
//! **The root key.** The root public key is to be compiled into `guard`.
//! The key scheme is not decided yet, so no real root key exists.
//! A build has a root key only when `GUARD_UPDATE_TEST_ROOT_KEY` holds a
//! TEST key's X9.63 form, in lowercase hexadecimal, as it is built; it then
//! says, every time it verifies, that it trusts a test key. A build without
//! one refuses every release. `packaging/make-payload.sh` and
//! `scripts/release.sh` refuse to build a payload with the variable set.

pub mod clock;
pub(crate) mod crypto;
pub mod format;
#[cfg(all(test, target_os = "macos"))]
mod fuzz_tests;
pub mod verify;

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use format::hex;
pub use verify::{Files, Refusal, Release, Trusted, What};

/// The root key built into this build, if any: only ever a TEST key, given at
/// build time. Never a real one.
const TEST_ROOT_KEY: Option<&str> = option_env!("GUARD_UPDATE_TEST_ROOT_KEY");

pub const USAGE: &str = "\
usage: guard update verify --keys FILE --manifest FILE --archive FILE
                           --channel NAME --installed-release N --installed-keys N
                           [--keys-sig FILE] [--manifest-sig FILE] [--sums FILE]
                           [--clock-mark FILE] [--json]

  Checks a release before it is installed, in order: the key list against
  the root key built into guard; the manifest against the release keys the
  key list names; the sequences against the highest already installed (0
  for none), the product, channel, expiry and macOS version; then the
  archive's SHA-256 and length, and SHA256SUMS's SHA-256 if given. Each
  signature file is FILE.sig unless named. Reads no network. Exit status 0
  if accepted, 1 if refused or misused; --json prints the outcome as JSON,
  with a refusal's code.

  Expiry is judged by the system clock alone, and nothing is written,
  unless --clock-mark FILE is given. FILE then records the latest time any
  check saw, as root's file of mode 600, and expiry is judged by the later
  of that and the system clock, so setting the clock back does not extend
  a release. The check brings FILE up to that time, never back. A missing
  FILE is made from the clock. One that cannot be trusted, read or parsed,
  or that cannot be written, refuses the release; with the clock right,
  root removes it and checks again.";

/// `guard update ...`.
pub fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("verify") => verify_cmd(&args[1..]),
        Some("help" | "-h" | "--help") => {
            println!("{USAGE}");
            Ok(())
        }
        _ => Err(USAGE.to_owned()),
    }
}

/// What `guard update verify` was asked to check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub keys: PathBuf,
    pub keys_sig: PathBuf,
    pub manifest: PathBuf,
    pub manifest_sig: PathBuf,
    pub archive: PathBuf,
    pub sums: Option<PathBuf>,
    pub channel: String,
    pub installed_release: u64,
    pub installed_keys: u64,
    pub clock_mark: Option<PathBuf>,
    pub json: bool,
}

/// `FILE.sig`.
fn sig_path(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(".sig");
    PathBuf::from(s)
}

impl Request {
    pub fn parse(args: &[String]) -> Result<Request, String> {
        let usage = || USAGE.to_owned();
        let (mut keys, mut keys_sig, mut manifest, mut manifest_sig, mut archive, mut sums) = (None, None, None, None, None, None);
        let (mut channel, mut installed_release, mut installed_keys, mut json) = (None, None, None, false);
        let mut clock_mark = None;
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let mut value = || it.next().cloned().ok_or_else(usage);
            let number = |v: String, flag: &str| v.parse::<u64>().map_err(|_| format!("{flag} takes a whole number, 0 for none"));
            match a.as_str() {
                "--keys" => keys = Some(PathBuf::from(value()?)),
                "--keys-sig" => keys_sig = Some(PathBuf::from(value()?)),
                "--manifest" => manifest = Some(PathBuf::from(value()?)),
                "--manifest-sig" => manifest_sig = Some(PathBuf::from(value()?)),
                "--archive" => archive = Some(PathBuf::from(value()?)),
                "--sums" => sums = Some(PathBuf::from(value()?)),
                "--clock-mark" => clock_mark = Some(PathBuf::from(value()?)),
                "--channel" => channel = Some(value()?),
                "--installed-release" => installed_release = Some(number(value()?, a)?),
                "--installed-keys" => installed_keys = Some(number(value()?, a)?),
                "--json" => json = true,
                _ => return Err(usage()),
            }
        }
        let (Some(keys), Some(manifest), Some(archive), Some(channel), Some(installed_release), Some(installed_keys)) =
            (keys, manifest, archive, channel, installed_release, installed_keys)
        else {
            return Err(usage());
        };
        if !format::is_channel(&channel) {
            return Err(format!("{channel:?} is not a channel's name: lowercase letters, digits and hyphens"));
        }
        Ok(Request {
            keys_sig: keys_sig.unwrap_or_else(|| sig_path(&keys)),
            manifest_sig: manifest_sig.unwrap_or_else(|| sig_path(&manifest)),
            keys,
            manifest,
            archive,
            sums,
            channel,
            installed_release,
            installed_keys,
            clock_mark,
            json,
        })
    }
}

fn unreadable(p: &Path, e: &io::Error) -> Refusal {
    Refusal::Unreadable { file: p.display().to_string(), why: e.to_string() }
}

/// A key list, manifest or signature file, read whole if it is no longer
/// than [`format::MAX_FILE`].
fn read_small(p: &Path) -> Result<Vec<u8>, Refusal> {
    let mut bytes = Vec::new();
    File::open(p)
        .and_then(|f| f.take(format::MAX_FILE + 1).read_to_end(&mut bytes))
        .map_err(|e| unreadable(p, &e))?;
    if bytes.len() as u64 > format::MAX_FILE {
        let why = format!("it is longer than {} bytes", format::MAX_FILE);
        return Err(Refusal::Unreadable { file: p.display().to_string(), why });
    }
    Ok(bytes)
}

/// A signature file, or None if there is none.
fn read_sig(p: &Path) -> Result<Option<Vec<u8>>, Refusal> {
    match p.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        _ => read_small(p).map(Some),
    }
}

/// The SHA-256 of a file, in hexadecimal, and its length.
fn digest_file(p: &Path) -> Result<(String, u64), Refusal> {
    let (d, n) = File::open(p).and_then(crypto::sha256_reader).map_err(|e| unreadable(p, &e))?;
    Ok((hex(&d), n))
}

/// Check the release `req` names against the root key `root`, at
/// `now_unix`, on macOS `macos`: the key list and manifest first, then the
/// archive, then `SHA256SUMS` if given. Nothing is hashed before the
/// signatures are good.
pub fn check(req: &Request, root: &[u8], now_unix: u64, macos: &str) -> Result<Release, Refusal> {
    let keys = read_small(&req.keys)?;
    let keys_sig = read_sig(&req.keys_sig)?;
    let manifest = read_small(&req.manifest)?;
    let manifest_sig = read_sig(&req.manifest_sig)?;
    let trusted = Trusted {
        root,
        channel: &req.channel,
        installed_release: req.installed_release,
        installed_keys: req.installed_keys,
        now_unix,
        macos,
    };
    let files = Files { keys: &keys, keys_sig: keys_sig.as_deref(), manifest: &manifest, manifest_sig: manifest_sig.as_deref() };
    let release = verify::verify(&trusted, &files)?;
    let (sha, bytes) = digest_file(&req.archive)?;
    release.check_archive(&sha, bytes)?;
    if let Some(sums) = &req.sums {
        release.check_sums(&digest_file(sums)?.0)?;
    }
    Ok(release)
}

/// The root key built in, in X9.63 form.
fn built_in_root() -> Result<Vec<u8>, Refusal> {
    let spelled = TEST_ROOT_KEY.ok_or(Refusal::NoRootKey)?;
    format::point(spelled.trim()).ok_or_else(|| Refusal::BadKey {
        whose: "the test root key given by GUARD_UPDATE_TEST_ROOT_KEY at build time".into(),
        why: "not 65 bytes of an uncompressed point in lowercase hexadecimal".into(),
    })
}

/// The running macOS's version, as `sw_vers` gives it.
fn macos_version() -> Option<String> {
    let out = std::process::Command::new("/usr/bin/sw_vers").arg("-productVersion").output().ok()?;
    let v = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (out.status.success() && !v.is_empty()).then_some(v)
}

/// The time a release is judged at: the system clock, `clock`, or, with a
/// clock record, the later of the two, which the record then takes. A clock
/// that reads nothing judges nothing, since time 0 would expire no release.
fn judged_at(req: &Request, clock: u64, read: clock::Reader) -> Result<clock::Judged, Refusal> {
    match &req.clock_mark {
        _ if clock == 0 => Err(Refusal::Unreadable {
            file: "the system clock".into(),
            why: "it reads before 1970 or could not be read".into(),
        }),
        None => Ok(clock::Judged { now: clock, clock, recorded: None }),
        Some(path) => clock::advance_with(path, clock, read)
            .map_err(|why| Refusal::ClockRecord { file: path.display().to_string(), why }),
    }
}

fn verify_cmd(args: &[String]) -> Result<(), String> {
    let req = Request::parse(args)?;
    let outcome = built_in_root().and_then(|root| {
        eprintln!(
            "guard: this build trusts a TEST root key, built in from GUARD_UPDATE_TEST_ROOT_KEY, so it verifies test releases only."
        );
        if req.clock_mark.is_some() {
            eprintln!("guard: this test build reads the clock record as a file of the user running it, not as root's.");
        }
        let judged = judged_at(&req, crate::time::now_unix(), clock::reader())?;
        if judged.clock_is_behind() {
            let (clock, seen) = (judged.clock, judged.now);
            eprintln!("guard: the system clock reads unix time {clock}, earlier than {seen}, a time already seen; judging by {seen}.");
        }
        let macos = macos_version().unwrap_or_default();
        check(&req, &root, judged.now, &macos)
    });
    report(&req, &outcome)
}

/// Say what was decided: on standard output, as words or JSON; a refusal
/// also on standard error, and as the command's failure.
fn report(req: &Request, outcome: &Result<Release, Refusal>) -> Result<(), String> {
    match outcome {
        Ok(r) if req.json => {
            println!("{}", accepted_json(req, r));
            Ok(())
        }
        Ok(r) => {
            print!("{}", accepted_words(req, r));
            Ok(())
        }
        Err(e) => {
            if req.json {
                println!("{}", serde_json::json!({"accepted": false, "refusal": e.code(), "reason": e.to_string()}));
            }
            Err(format!("refused ({}): {e}", e.code()))
        }
    }
}

pub fn accepted_json(req: &Request, r: &Release) -> serde_json::Value {
    let m = &r.manifest;
    serde_json::json!({
        "accepted": true,
        "test_root": true,
        "product": m.product,
        "channel": m.channel,
        "release_sequence": m.sequence,
        "version": m.version,
        "release_key": r.release_key,
        "manifest_expires_unix": m.expires_unix,
        "key_list_sequence": r.keys.sequence,
        "key_list_expires_unix": r.keys.expires_unix,
        "root": r.root,
        "previous_root": r.previous_root,
        "archive_sha256": m.archive_sha256,
        "archive_bytes": m.archive_bytes,
        "sums_sha256": m.sums_sha256,
        "sums_checked": req.sums.is_some(),
        "minimum_macos": m.minimum_macos,
    })
}

pub fn accepted_words(req: &Request, r: &Release) -> String {
    let m = &r.manifest;
    let mut s = format!("Accepted: release {}, guard {}, on the {} channel.\n", m.sequence, m.version, m.channel);
    s += &format!("  The manifest is signed by release key {} and expires at unix time {}.\n", r.release_key, m.expires_unix);
    s += &format!(
        "  The key list, sequence {}, is signed by the root key in force and expires at unix time {}.\n",
        r.keys.sequence, r.keys.expires_unix
    );
    if let Some(old) = &r.previous_root {
        s += &format!("  It replaces the root key {old} with {}, and both signed it.\n", r.root);
    }
    s += &format!("  The archive matches: {} bytes, SHA-256 {}.\n", m.archive_bytes, m.archive_sha256);
    s += match req.sums {
        Some(_) => "  SHA256SUMS matches.\n",
        None => "  SHA256SUMS was not given, so it is still to be checked against the manifest once unpacked.\n",
    };
    s
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::verify::tests::{Fixture, NOW, sig_file};
    use super::*;
    use std::fs;

    fn args(s: &[&str]) -> Vec<String> {
        s.iter().map(|a| (*a).to_owned()).collect()
    }

    /// A folder of its own for one test, emptied first.
    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("guard-update-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The fixture's release written out as files: `keys.json` and
    /// `manifest.json` with their `.sig` files, the archive and
    /// `SHA256SUMS`.
    fn write_release(fx: &Fixture, dir: &Path) {
        let k = serde_json::to_vec_pretty(&fx.list).unwrap();
        let m = serde_json::to_vec_pretty(&fx.manifest).unwrap();
        fs::write(dir.join("keys.json"), &k).unwrap();
        fs::write(dir.join("keys.json.sig"), sig_file(&k, &[&fx.root])).unwrap();
        fs::write(dir.join("manifest.json"), &m).unwrap();
        fs::write(dir.join("manifest.json.sig"), sig_file(&m, &[&fx.release])).unwrap();
        fs::write(dir.join("archive.tar.gz"), &fx.archive).unwrap();
        fs::write(dir.join("SHA256SUMS"), &fx.sums).unwrap();
    }

    fn request(dir: &Path, extra: &[&str]) -> Request {
        let p = |f: &str| dir.join(f).display().to_string();
        let mut a = args(&["--keys", &p("keys.json"), "--manifest", &p("manifest.json"), "--archive", &p("archive.tar.gz")]);
        a.extend(args(&["--channel", "stable", "--installed-release", "9", "--installed-keys", "3"]));
        a.extend(args(extra));
        Request::parse(&a).unwrap()
    }

    #[test]
    fn the_command_line_is_read_strictly() {
        let r = Request::parse(&args(&[
            "--keys", "k.json", "--manifest", "m.json", "--archive", "a.tgz", "--channel", "beta",
            "--installed-release", "0", "--installed-keys", "0",
        ]))
        .unwrap();
        assert_eq!(r.keys_sig, PathBuf::from("k.json.sig"));
        assert_eq!(r.manifest_sig, PathBuf::from("m.json.sig"));
        assert_eq!((r.sums, r.json, r.installed_release), (None, false, 0));
        assert_eq!(r.clock_mark, None, "no clock record unless one is named");

        let full = args(&[
            "--keys", "k", "--manifest", "m", "--archive", "a", "--channel", "stable", "--installed-release", "4",
            "--installed-keys", "2", "--keys-sig", "ks", "--manifest-sig", "ms", "--sums", "s", "--clock-mark", "c", "--json",
        ]);
        let r = Request::parse(&full).unwrap();
        assert_eq!((r.keys_sig, r.manifest_sig, r.sums), (PathBuf::from("ks"), PathBuf::from("ms"), Some(PathBuf::from("s"))));
        assert_eq!(r.clock_mark, Some(PathBuf::from("c")));
        assert!(r.json);

        // Each required flag left out, a flag with no value, one unknown, a
        // sequence that is not a number, and a channel that is not a name.
        for drop in ["--keys", "--manifest", "--archive", "--channel", "--installed-release", "--installed-keys"] {
            let at = full.iter().position(|a| a == drop).unwrap();
            let mut a = full.clone();
            a.drain(at..at + 2);
            assert!(Request::parse(&a).is_err(), "{drop}");
        }
        assert!(Request::parse(&args(&["--keys"])).is_err());
        assert!(Request::parse(&[full.clone(), args(&["--force"])].concat()).is_err());
        assert!(Request::parse(&[full.clone(), args(&["--clock-mark"])].concat()).is_err(), "a clock record needs a name");
        let mut a = full.clone();
        a[9] = "-1".into();
        assert!(Request::parse(&a).unwrap_err().contains("whole number"));
        let mut a = full.clone();
        a[7] = "Stable!".into();
        assert!(Request::parse(&a).unwrap_err().contains("channel"));
        assert!(run(&args(&["install"])).is_err(), "only verify is built");
    }

    /// The files on disk, as the command reads them: accepted whole;
    /// refused for a missing signature file, a changed archive, changed
    /// sums, and a file too long to be one.
    #[test]
    fn the_command_checks_files_on_disk() {
        let fx = Fixture::new();
        let dir = folder("files");
        write_release(&fx, &dir);
        let root = fx.trusted();

        let req = request(&dir, &["--sums", &dir.join("SHA256SUMS").display().to_string()]);
        let r = check(&req, &root, NOW, "26.1").unwrap();
        assert_eq!(r.manifest.sequence, 10);
        let json = accepted_json(&req, &r);
        assert_eq!((json["accepted"].as_bool(), json["test_root"].as_bool()), (Some(true), Some(true)));
        assert_eq!((json["release_sequence"].as_u64(), json["key_list_sequence"].as_u64()), (Some(10), Some(3)));
        assert_eq!(json["sums_checked"].as_bool(), Some(true));
        let words = accepted_words(&req, &r);
        assert!(words.starts_with("Accepted: release 10, guard 0.0.1+0123456789ab, on the stable channel."), "{words}");
        assert!(words.contains("SHA256SUMS matches."), "{words}");
        assert!(report(&req, &Ok(r)).is_ok());

        // Without --sums: accepted, saying SHA256SUMS is still to check.
        let bare = request(&dir, &[]);
        let r = check(&bare, &root, NOW, "26.1").unwrap();
        assert!(accepted_words(&bare, &r).contains("still to be checked"));

        fs::write(dir.join("SHA256SUMS"), b"changed").unwrap();
        assert_eq!(check(&req, &root, NOW, "26.1").unwrap_err().code(), "sums-mismatch");
        fs::write(dir.join("archive.tar.gz"), b"changed").unwrap();
        assert_eq!(check(&req, &root, NOW, "26.1").unwrap_err().code(), "archive-mismatch");
        fs::remove_file(dir.join("archive.tar.gz")).unwrap();
        assert_eq!(check(&req, &root, NOW, "26.1").unwrap_err().code(), "unreadable");

        write_release(&fx, &dir);
        fs::remove_file(dir.join("manifest.json.sig")).unwrap();
        let refused = check(&req, &root, NOW, "26.1").unwrap_err();
        assert_eq!(refused, Refusal::MissingSignature(What::Manifest));
        let said = report(&req, &Err(refused)).unwrap_err();
        assert!(said.starts_with("refused (missing-signature): the manifest is not signed"), "{said}");

        write_release(&fx, &dir);
        fs::write(dir.join("keys.json"), vec![b' '; format::MAX_FILE as usize + 1]).unwrap();
        assert_eq!(check(&req, &root, NOW, "26.1").unwrap_err().code(), "unreadable");
        fs::remove_file(dir.join("keys.json")).unwrap();
        assert_eq!(check(&req, &root, NOW, "26.1").unwrap_err().code(), "unreadable");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A release in date by the system clock but expired by the record of a
    /// later time stays expired: setting the clock back does not extend it.
    #[test]
    fn expiry_is_judged_by_the_later_of_the_clock_and_the_record() {
        const DAY: u64 = 86_400;
        let fx = Fixture::new();
        let dir = folder("clock");
        write_release(&fx, &dir);
        let root = fx.trusted();
        let mark = dir.join("update-clock.json");
        let req = request(&dir, &["--clock-mark", &mark.display().to_string()]);
        let judged = |clock| judged_at(&req, clock, clock::plain);
        let verdict = |j: clock::Judged| check(&req, &root, j.now, "26.1");

        // The manifest expires 14 days after NOW. At NOW there is no record: it
        // is made, and the release is in date.
        assert!(verdict(judged(NOW).unwrap()).is_ok());
        assert!(mark.exists());

        // A check at 20 days finds it expired, and records that time.
        let late = NOW + 20 * DAY;
        let refused = verdict(judged(late).unwrap()).unwrap_err();
        assert_eq!(refused.code(), "expired");

        // The clock is then set back to day 1. By the clock alone the release
        // is in date; by the record it is not.
        let back = NOW + DAY;
        assert!(check(&req, &root, back, "26.1").is_ok());
        let j = judged(back).unwrap();
        assert_eq!((j.now, j.clock, j.clock_is_behind()), (late, back, true));
        let refused = verdict(j).unwrap_err();
        assert_eq!(refused.code(), "expired");
        assert!(refused.to_string().contains(&format!("it is now {late}")), "{refused}");

        // Without a record named, the clock alone is used, and nothing is read.
        let bare = request(&dir, &[]);
        let j = judged_at(&bare, back, clock::plain).unwrap();
        assert_eq!((j.now, j.recorded), (back, None));

        // A record that cannot be used judges nothing, and names the file.
        fs::write(&mark, b"not a record").unwrap();
        let refused = judged(NOW).unwrap_err();
        assert_eq!(refused.code(), "clock-record");
        assert!(refused.to_string().contains(&mark.display().to_string()), "{refused}");

        // A clock that reads nothing judges nothing, with a record or without.
        assert_eq!(judged(0).unwrap_err().code(), "unreadable");
        assert_eq!(judged_at(&bare, 0, clock::plain).unwrap_err().code(), "unreadable");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A build carries a root key only if a test key was given at build
    /// time; the host tests are built without one, so this build has none
    /// and refuses every release, whatever it is given.
    #[test]
    fn a_build_without_a_test_root_key_refuses_everything() {
        if TEST_ROOT_KEY.is_some() {
            return;
        }
        assert_eq!(built_in_root().unwrap_err(), Refusal::NoRootKey);
        let fx = Fixture::new();
        let dir = folder("noroot");
        write_release(&fx, &dir);
        let p = |f: &str| dir.join(f).display().to_string();
        let a = args(&[
            "verify", "--keys", &p("keys.json"), "--manifest", &p("manifest.json"), "--archive", &p("archive.tar.gz"),
            "--channel", "stable", "--installed-release", "0", "--installed-keys", "0",
        ]);
        let said = run(&a).unwrap_err();
        assert!(said.starts_with("refused (no-root-key)"), "{said}");
        let _ = fs::remove_dir_all(&dir);
    }
}
