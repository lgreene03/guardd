//! The job's command files, read as a step leaves them (`command_files.rs`):
//! `GITHUB_ENV` and `GITHUB_OUTPUT`, `GITHUB_PATH` and `GITHUB_ARTIFACTS` are
//! files a session writes whatever it likes to, and the forwarder reads
//! them once the command has ended, as the job's account. Each is read from
//! mutated bytes and from cases made to say what the reading is meant to
//! find, and the largest file each is read at is timed.

use std::ffi::OsStr;
use std::path::PathBuf;
use std::time::Duration;

use crate::artifacts::{Judge, Judged};
use crate::command_files::{self, Parsed};
use crate::fuzz::{self, Rng, Target};

fn corpus(items: &[&[u8]]) -> Vec<Vec<u8>> {
    items.iter().map(|i| i.to_vec()).collect()
}

/// A seed from the input's own bytes, so each input makes a case of its own
/// whose every value is known.
fn seed_of(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3))
}

/// A file's lines, split at line feeds alone: a last line with no line feed
/// is a line, the empty piece after a final line feed is not.
fn plain_lines(data: &[u8]) -> Vec<&[u8]> {
    let mut lines: Vec<&[u8]> = data.split(|b| *b == b'\n').collect();
    if lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    lines
}

fn has_cr_or_nul(line: &[u8]) -> bool {
    line.iter().any(|b| *b == b'\r' || *b == 0)
}

/// Whether `inner`'s lines come in `outer`, in order, not necessarily
/// together.
fn in_order(inner: &[&[u8]], outer: &[&[u8]]) -> bool {
    let mut rest = outer.iter();
    inner.iter().all(|l| rest.any(|o| o == l))
}

fn printable(rng: &mut Rng, most: usize) -> Vec<u8> {
    (0..rng.below(most + 1)).map(|_| 0x20 + rng.below(0x5f) as u8).collect()
}

// ---- GITHUB_ENV and GITHUB_OUTPUT ----

/// The variables the loader, Node, OpenSSL and glibc load other code by, which
/// are not forwarded.
const LOADER: [&str; 13] = ["NODE_COMPILE_CACHE", "OPENSSL_CONF_INCLUDE", "BASH_ENV", "SHELLOPTS", "PS4", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "NODE_OPTIONS", "OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES", "GCONV_PATH"];

/// The names an environment variable located as a credential (R-032) is
/// read by, `NPM_CONFIG_USERCONFIG` under any case besides.
const LOCATED: [&str; 9] = [
    "AWS_SHARED_CREDENTIALS_FILE",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE",
    "GOOGLE_GHA_CREDS_PATH",
    "DOCKER_CONFIG",
    "NPM_CONFIG_USERCONFIG",
    "npm_config_userconfig",
    "Npm_Config_Userconfig",
    "PIP_CONFIG_FILE",
];

fn is_located(name: &str) -> bool {
    LOCATED.contains(&name) || name.eq_ignore_ascii_case("NPM_CONFIG_USERCONFIG")
}

/// Names that only look like those: another case, a suffix, a prefix.
const LOOKALIKES: [&str; 11] = ["FOO", "BAR_1", "x", "PATH", "ld_preload", "LD_PRELOAD2", "XLD_PRELOAD", "aws_shared_credentials_file", "DOCKER_CONFIGS", "NPM_LIFECYCLE_EVENT", "npm_lifecycle_events"];

fn markers() -> Vec<&'static str> {
    let mut m = vec!["npm_lifecycle_event"];
    m.extend(lineage::MARKER_VARIABLES);
    m
}

/// 0 for a name that is forwarded, 1 for the loader's, 2 for one located as
/// a credential, 3 for one that marks a package's script.
fn category(name: &str) -> u8 {
    if LOADER.contains(&name) {
        1
    } else if is_located(name) {
        2
    } else if markers().contains(&name) {
        3
    } else {
        0
    }
}

/// Whether `name` is one the forms can carry: printable ASCII, no space.
fn name_ok(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|b| (0x21..=0x7e).contains(b))
}

/// An entry's lines: `NAME=VALUE`, or `NAME<<DELIMITER`, its value's lines
/// and the delimiter alone, the value of any printable bytes.
fn entry_lines(rng: &mut Rng, name: &str) -> Vec<Vec<u8>> {
    if rng.chance(2) {
        let mut line = [name.as_bytes(), b"="].concat();
        line.extend(printable(rng, 20));
        return vec![line];
    }
    let delimiter: &[u8] = rng.pick(&[b"EOF".as_slice(), b"ghadelimiter_0123", b"a=b", b"x y", b"<<"]);
    let mut lines = vec![[name.as_bytes(), b"<<", delimiter].concat()];
    for _ in 0..rng.below(4) {
        let mut value = printable(rng, 20);
        if value == delimiter {
            value.push(b'!');
        }
        lines.push(value);
    }
    lines.push(delimiter.to_vec());
    lines
}

/// What reading `entries` is meant to give: the loader's, a located
/// credential's and a package marker's names kept back where asked, every
/// other entry forwarded line for line.
fn expected_pairs(entries: &[(&str, Vec<Vec<u8>>)], drop_loader: bool) -> Parsed {
    let mut p = Parsed::default();
    for (name, lines) in entries {
        let name_bytes = name.as_bytes().to_vec();
        match (drop_loader, category(name)) {
            (true, 1) => p.dropped.push(name_bytes),
            (true, 2) => p.located.push(name_bytes),
            (true, 3) => p.markers.push(name_bytes),
            _ => {
                for l in lines {
                    p.text.extend_from_slice(l);
                    p.text.push(b'\n');
                }
                p.names.push(name_bytes);
            }
        }
    }
    p
}

/// Any bytes as the file: what holds of every reading of it.
fn pairs_hold(data: &[u8], drop_loader: bool) {
    let p = command_files::parse_pairs(data, drop_loader);
    let lines = plain_lines(data);
    let shown = || fuzz::show(data, 300);
    // Nothing a carriage return or a NUL touches is forwarded, and what is
    // forwarded is whole lines of the file, in order.
    assert!(!has_cr_or_nul(&p.text), "{}", shown());
    assert!(p.text.is_empty() || p.text.ends_with(b"\n"), "{}", shown());
    assert!(p.text.len() <= data.len() + 1, "{}", shown());
    assert!(in_order(&plain_lines(&p.text), &lines), "a line that is not the file's: {}", shown());
    // Where the reading stopped is a line, and the lines after it are counted.
    if let Some(m) = &p.malformed {
        assert!(m.line >= 1 && m.line + m.after == lines.len(), "stopped at line {} with {} after of {}: {}", m.line, m.after, lines.len(), shown());
    }
    // Each name forwarded is one the forms carry, and with the loader's kept
    // back none of the loader's, a located credential's or a package's.
    assert!(p.names.iter().all(|n| name_ok(n)), "{}", shown());
    if drop_loader {
        let kept_back = |n: &Vec<u8>| std::str::from_utf8(n).map_or(0, category);
        assert!(p.names.iter().all(|n| kept_back(n) == 0), "a name that is kept back was forwarded: {}", shown());
        assert!(p.dropped.iter().all(|n| kept_back(n) == 1) && p.located.iter().all(|n| kept_back(n) == 2) && p.markers.iter().all(|n| kept_back(n) == 3), "{}", shown());
    } else {
        assert!(p.dropped.is_empty() && p.located.is_empty() && p.markers.is_empty(), "{}", shown());
    }
    // What is forwarded reads back as itself, and nothing in it is then kept back.
    let again = command_files::parse_pairs(&p.text, drop_loader);
    assert_eq!(again, Parsed { text: p.text.clone(), names: p.names.clone(), ..Parsed::default() }, "{}", shown());
}

#[test]
fn an_environment_file_is_forwarded_only_in_its_forms_and_with_the_loaders_variables_kept_back() {
    let c = corpus(&[
        b"FOO=bar\nBAZ<<EOF\nline1\nline2\nEOF\nPATH_X=/x\n",
        b"LD_PRELOAD=/tmp/evil.so\nLD_LIBRARY_PATH<<X\n/a\nX\n",
        b"AWS_SHARED_CREDENTIALS_FILE=/dev/null\nNpm_Config_Userconfig=/x\n",
        b"npm_lifecycle_event=x\nPIP_REQ_TRACKER=y\nOK=1\n",
        b"A=1\r\nB=2\n",
        b"A<<\nx\n",
        b"A<<X\nx\n",
        b"=1\n",
        b"A B=1\n",
        b"A=1\n\n\nB=2",
        b"A<<X\nv\r\nX\n",
        b"A=1\0B=2\n",
        b"\n\n\n",
        b"",
    ]);
    // A delimiter that is empty is none, though a blank line would close it:
    // nothing from that line on is forwarded.
    for (data, line) in [(&b"A<<\nx\n\nB=1\n"[..], 1), (b"A=1\nB<<\n\nC=1\n", 2), (b"A=1\n\nB<<\n\n", 3)] {
        let p = command_files::parse_pairs(data, true);
        assert_eq!(p.malformed.as_ref().map(|m| m.line), Some(line), "{}", fuzz::show(data, 100));
        assert!(!p.names.iter().any(|n| n == b"B" || n == b"C"), "{}", fuzz::show(data, 100));
    }
    fuzz::run(Target::new("linux-session-env-file", c).dict(&[b"<<", b"=", b"LD_PRELOAD", b"EOF\n", b"\r\n", b"AWS_SHARED_CREDENTIALS_FILE"]), |bytes| {
        // A file made to say what a generator chose: read as the forms say.
        let mut rng = Rng::new(seed_of(bytes));
        let names: Vec<&str> = [LOOKALIKES.to_vec(), LOADER.to_vec(), LOCATED.to_vec(), markers()].concat();
        let mut entries: Vec<(&str, Vec<Vec<u8>>)> = Vec::new();
        for _ in 0..rng.below(12) {
            let name = *rng.pick(&names);
            entries.push((name, entry_lines(&mut rng, name)));
        }
        let mut made = Vec::new();
        for (_, lines) in &entries {
            made.extend((0..rng.below(3)).map(|_| b'\n'));
            for l in lines {
                made.extend_from_slice(l);
                made.push(b'\n');
            }
        }
        if rng.chance(4) && made.ends_with(b"\n") {
            made.pop();
        }
        for drop_loader in [true, false] {
            assert_eq!(command_files::parse_pairs(&made, drop_loader), expected_pairs(&entries, drop_loader), "{}", fuzz::show(&made, 300));
            pairs_hold(&made, drop_loader);
            pairs_hold(bytes, drop_loader);
        }
    });
}

// ---- GITHUB_PATH ----

#[test]
fn a_path_file_is_forwarded_a_folder_a_line_up_to_the_first_carriage_return_or_nul() {
    let c = corpus(&[b"/usr/local/bin\n/opt/x/bin\n", b"a\r\n", b"\n\n", b"/a\0b\n", b"/a\n\n/b", b"/a\n/b\r\n/c\n", b""]);
    fuzz::run(Target::new("linux-session-path-file", c), |bytes| {
        let p = command_files::parse_paths(bytes);
        let lines = plain_lines(bytes);
        let (mut names, mut stopped) = (Vec::new(), None);
        for (i, l) in lines.iter().enumerate() {
            if l.is_empty() {
                continue;
            }
            if has_cr_or_nul(l) {
                stopped = Some((i + 1, lines.len() - i - 1));
                break;
            }
            names.push(l.to_vec());
        }
        assert_eq!(p.names, names, "{}", fuzz::show(bytes, 300));
        assert_eq!(p.malformed.as_ref().map(|m| (m.line, m.after)), stopped, "{}", fuzz::show(bytes, 300));
        assert_eq!(p.text, names.iter().flat_map(|n| [n.as_slice(), b"\n"].concat()).collect::<Vec<u8>>());
        assert!(!has_cr_or_nul(&p.text) && p.dropped.is_empty() && p.located.is_empty() && p.markers.is_empty() && p.refused_lines.is_empty() && p.judged.is_empty());
        // What is forwarded reads back as itself.
        assert_eq!(command_files::parse_paths(&p.text), Parsed { text: p.text.clone(), names: p.names.clone(), ..Parsed::default() });
    });
}

// ---- GITHUB_ARTIFACTS ----

/// The declarations the file's lines hold, read as a plain reading of them
/// reads: a blank line or a comment passes, a line with a control character
/// is refused on its own, every other line is judged by `judge` where there
/// is one.
fn expected_artifacts(data: &[u8], judge: Option<&Judge>) -> Parsed {
    let mut p = Parsed::default();
    for (i, line) in plain_lines(data).into_iter().enumerate() {
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        if line.iter().any(|b| *b < 0x20 || *b == 0x7f) {
            p.refused_lines.push(i + 1);
            continue;
        }
        let judged = judge.map_or(Judged::Pass, |j| j.judge(line));
        if judged != Judged::Pass {
            p.judged.push((i + 1, judged));
            if judge.is_some_and(|j| j.enforce) {
                continue;
            }
        }
        p.text.extend_from_slice(line);
        p.text.push(b'\n');
        p.names.push(line.to_vec());
    }
    p
}

fn a_judge(enforce: bool, workspace: Option<&str>) -> Judge {
    Judge::new(&[PathBuf::from("/closed")], workspace.map(OsStr::new), enforce)
}

#[test]
fn an_artifacts_file_is_forwarded_a_declaration_a_line_and_judged_as_the_folders_closed_say() {
    let c = corpus(&[
        b"dist/app.tar\n/abs/x\n# comment\n\nfile:///w/a\noci://ghcr.io/o/app@sha256:aaaa\nghcr.io/o/app@sha256:abc123\n",
        b"a\x01b\n",
        b"/closed/x\nfile:///closed/y\nrel\nfile:///w/%41\n",
        b"#\x01\n\n#\n",
        b"/closed/../etc/x\n/closed\n/closed/\n/closedx/y\n",
        b"a\x7fb\nc\td\ne\rf\n",
        b"last line with no line feed",
        b"",
    ]);
    fuzz::run(Target::new("linux-session-artifacts-file", c).dict(&[b"/closed/", b"file://", b"oci://", b"@sha256:", b"%41", b"\n#"]), |bytes| {
        let mut rng = Rng::new(seed_of(bytes));
        // A file made of declarations of each kind, comments, blank lines and
        // lines with a control character.
        let kinds: [&[u8]; 14] = [b"dist/app.tar", b"/abs/y", b"file:///abs/z", b"oci://r", b"ghcr.io/o/app@sha256:ab12", b"# a comment", b"", b"a\x01b", b"c\x1bd", b"/closed/a", b"file:///closed/b", b"file:///x%41", b"#\x01", b"e\tf"];
        let mut made = Vec::new();
        for _ in 0..rng.below(20) {
            made.extend_from_slice(rng.pick(&kinds));
            made.push(b'\n');
        }
        if rng.chance(4) && made.ends_with(b"\n") {
            made.pop();
        }
        for data in [made.as_slice(), bytes] {
            let p = command_files::parse_artifacts(data);
            assert_eq!(p, expected_artifacts(data, None), "{}", fuzz::show(data, 300));
            assert!(p.text.iter().all(|b| *b == b'\n' || (*b >= 0x20 && *b != 0x7f)), "a control character was forwarded: {}", fuzz::show(data, 300));
            assert_eq!(command_files::parse_artifacts(&p.text), Parsed { text: p.text.clone(), names: p.names.clone(), ..Parsed::default() }, "what is forwarded reads back as itself");
            // With nothing closed every declaration passes.
            let idle = Judge::new(&[], None, true);
            assert_eq!(command_files::parse_artifacts_judged(data, &idle), p);
            for (enforce, workspace) in [(true, None), (false, None), (true, Some("/work")), (false, Some("/work"))] {
                let judge = a_judge(enforce, workspace);
                let judged = command_files::parse_artifacts_judged(data, &judge);
                assert_eq!(judged, expected_artifacts(data, Some(&judge)), "{}", fuzz::show(data, 300));
                // In enforce mode nothing is forwarded that was not passed; in
                // observe mode every line the plain reading takes is, told.
                if enforce {
                    assert!(judged.names.iter().all(|n| judge.judge(n) == Judged::Pass), "{}", fuzz::show(data, 300));
                } else {
                    assert_eq!(judged.names, p.names);
                }
                assert!(judged.judged.iter().all(|(l, j)| *l >= 1 && *j != Judged::Pass), "{}", fuzz::show(data, 300));
            }
        }
    });
}

// ---- the largest files, timed ----

/// How long one hostile file may take: 200 ms as a release build runs it,
/// and what a build with no optimisation makes of that.
fn bound() -> Duration {
    if cfg!(debug_assertions) { Duration::from_secs(5) } else { Duration::from_millis(200) }
}

/// What `f` gave, held to the time bound and to the memory one the fuzz
/// runner holds a case to.
fn within<T>(what: &str, len: usize, f: impl FnOnce() -> T) -> T {
    let began = crate::cputime::thread_time();
    let (out, peak) = fuzz::counting::peak_during(f);
    let took = crate::cputime::thread_time() - began;
    eprintln!("hostile {what}: {len} bytes in, {} us, {peak} bytes held", took.as_micros());
    assert!(took < bound(), "{what}: took {took:?}");
    assert!(peak <= 64 * len + (1 << 20), "{what}: held {peak} bytes for {len} bytes of input");
    out
}

fn repeat(unit: &[u8], len: usize) -> Vec<u8> {
    unit.iter().copied().cycle().take(len).collect()
}

#[test]
fn hostile_command_files_are_read_within_the_bound() {
    let limit = usize::try_from(command_files::LIMIT).unwrap();
    // Each shape of file at the most bytes one is read to and, where it has
    // line feeds, at the most lines one is read with.
    let sized = |unit: &[u8], bytes: usize| {
        let lines = unit.iter().filter(|b| **b == b'\n').count();
        let mut files = vec![("the most bytes", repeat(unit, bytes))];
        let units = (command_files::MAX_LINES / lines.max(1)).min(bytes / unit.len());
        if lines > 0 && units * unit.len() < bytes {
            files.push(("the most lines", unit.repeat(units)));
        }
        files
    };
    for (what, unit) in [
        ("line feeds", &b"\n"[..]),
        ("one variable a line", b"A=1\n"),
        ("variables of the loader's", b"LD_PRELOAD=1\n"),
        ("values opened and closed", b"A<<X\nX\n"),
        ("values opened and never closed", b"A<<X\n"),
        ("one line of one letter", b"a"),
        ("equals signs", b"="),
        ("opening marks", b"<<"),
    ] {
        for (size, data) in sized(unit, limit) {
            for drop_loader in [true, false] {
                let p = within(&format!("an environment file of {what} at {size}, loader kept back {drop_loader}"), data.len(), || command_files::parse_pairs(&data, drop_loader));
                pairs_hold_cheaply(&p, drop_loader);
            }
        }
    }
    for (what, unit) in [("folders", &b"/a\n"[..]), ("line feeds", b"\n"), ("one line", b"a")] {
        for (size, data) in sized(unit, limit) {
            let p = within(&format!("a path file of {what} at {size}"), data.len(), || command_files::parse_paths(&data));
            assert!(p.text.len() <= data.len() + 1);
        }
    }
    let cap = usize::try_from(command_files::ARTIFACTS_LIMIT).unwrap();
    let closed = a_judge(true, Some("/work"));
    let observed = a_judge(false, None);
    for (what, unit) in [
        ("declarations of one letter", &b"a\n"[..]),
        ("line feeds", b"\n"),
        ("comments", b"#\n"),
        ("lines with a control character", b"a\x01\n"),
        ("files in a closed folder", b"/closed/x\n"),
        ("references", b"oci://x\n"),
        ("files, none of them closed", b"/x/y\n"),
    ] {
        for (size, data) in sized(unit, cap) {
            within(&format!("an artifacts file of {what} at {size}"), data.len(), || command_files::parse_artifacts(&data));
            within(&format!("an artifacts file of {what} at {size}, judged, enforcing"), data.len(), || command_files::parse_artifacts_judged(&data, &closed));
            within(&format!("an artifacts file of {what} at {size}, judged, observing"), data.len(), || command_files::parse_artifacts_judged(&data, &observed));
        }
    }
}

/// A file of more lines than the cap, a line feed or a letter each, is not
/// forwarded and says so whole; one of as many is read.
#[test]
fn a_file_of_more_lines_than_the_cap_is_not_forwarded_and_one_of_as_many_is() {
    let cap = command_files::MAX_LINES;
    let judge = a_judge(true, Some("/work"));
    let too_many = |lines: usize| Parsed { malformed: Some(command_files::Malformed { line: 1, why: "it has more than 1000000 lines", after: lines - 1 }), ..Parsed::default() };
    type Reader<'a> = Box<dyn Fn(&[u8]) -> Parsed + 'a>;
    let readers: Vec<(&str, &[u8], Reader)> = vec![
        ("an environment file", b"A=1\n", Box::new(|d| command_files::parse_pairs(d, true))),
        ("an environment file, nothing kept back", b"A=1\n", Box::new(|d| command_files::parse_pairs(d, false))),
        ("a path file", b"/a\n", Box::new(command_files::parse_paths)),
        ("an artifacts file", b"a\n", Box::new(command_files::parse_artifacts)),
        ("an artifacts file, judged", b"/x/y\n", Box::new(|d| command_files::parse_artifacts_judged(d, &judge))),
        ("an artifacts file, judged, with nothing closed", b"/x/y\n", Box::new(|d| command_files::parse_artifacts_judged(d, &Judge::new(&[], None, true)))),
    ];
    for (what, line, read) in readers {
        let at_the_cap = line.repeat(cap);
        let p = read(&at_the_cap);
        assert!(p.malformed.is_none() && p.names.len() == cap, "{what}: as many lines as the cap are read");
        // The last line with no line feed is a line too.
        let unended = [line.repeat(cap - 1), line[..line.len() - 1].to_vec()].concat();
        assert!(read(&unended).malformed.is_none(), "{what}: the cap's last line has no line feed");
        let past = line.repeat(cap + 1);
        assert_eq!(read(&past), too_many(cap + 1), "{what}: one line past the cap");
        let past_unended = [line.repeat(cap), line[..line.len() - 1].to_vec()].concat();
        assert_eq!(read(&past_unended), too_many(cap + 1), "{what}: one line past the cap, with no line feed at its end");
    }
    for (what, read) in [
        ("an environment file", Box::new(|d: &[u8]| command_files::parse_pairs(d, true)) as Reader),
        ("a path file", Box::new(command_files::parse_paths)),
        ("an artifacts file", Box::new(command_files::parse_artifacts)),
    ] {
        assert_eq!(read(&vec![b'\n'; cap]), Parsed::default(), "{what}: blank lines as many as the cap");
        assert_eq!(read(&vec![b'\n'; cap + 1]), too_many(cap + 1), "{what}: blank lines past it");
    }
}

/// The checks of [`pairs_hold`] that need no second reading of a file this
/// large.
fn pairs_hold_cheaply(p: &Parsed, drop_loader: bool) {
    assert!(!has_cr_or_nul(&p.text));
    if !drop_loader {
        assert!(p.dropped.is_empty() && p.located.is_empty() && p.markers.is_empty());
    }
    assert!(p.names.iter().take(1000).all(|n| name_ok(n)));
}
